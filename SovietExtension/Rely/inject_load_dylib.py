#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
inject_load_dylib.py

可靠地向 macOS Mach-O（thin / fat）写入 LC_LOAD_DYLIB。
用于替代在新版微信 fat + LC_CODE_SIGNATURE / chained fixups 场景下
可能“假成功”的经典 insert_dylib。

用法:
  python3 inject_load_dylib.py <dylib_path> <input_binary> <output_binary>
"""

from __future__ import annotations

import argparse
import os
import struct
import sys
from typing import List, Optional, Tuple


MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA

LC_SEGMENT_64 = 0x19
LC_CODE_SIGNATURE = 0x1D
LC_LOAD_DYLIB = 0x0C
LC_LOAD_WEAK_DYLIB = 0x18


def u32(data: bytes, off: int, be: bool = False) -> int:
    return struct.unpack_from(">I" if be else "<I", data, off)[0]


def align_up(value: int, alignment: int = 8) -> int:
    return (value + alignment - 1) & ~(alignment - 1)


def build_load_dylib_command(dylib_path: str) -> bytes:
    path_bytes = dylib_path.encode("utf-8") + b"\x00"
    name_offset = 24
    cmdsize = align_up(name_offset + len(path_bytes), 8)
    blob = bytearray(cmdsize)
    struct.pack_into("<II", blob, 0, LC_LOAD_DYLIB, cmdsize)
    # name offset, timestamp, current_version, compatibility_version
    struct.pack_into("<IIII", blob, 8, name_offset, 2, 0x10000, 0x10000)
    blob[name_offset : name_offset + len(path_bytes)] = path_bytes
    return bytes(blob)


def iter_load_commands(data: bytearray):
    ncmds = u32(data, 16)
    off = 32
    for _ in range(ncmds):
        cmd = u32(data, off)
        cmdsize = u32(data, off + 4)
        if cmdsize < 8 or off + cmdsize > len(data):
            raise ValueError(f"invalid load command at {off:#x}")
        yield off, cmd, cmdsize
        off += cmdsize


def first_text_section_fileoff(data: bytearray) -> Optional[int]:
    first = None
    for off, cmd, cmdsize in iter_load_commands(data):
        if cmd != LC_SEGMENT_64:
            continue
        nsects = u32(data, off + 64)
        so = off + 72
        for _ in range(nsects):
            segname = data[so + 16 : so + 32].split(b"\x00", 1)[0].decode("ascii", "replace")
            soff = u32(data, so + 48)
            if segname == "__TEXT" and soff > 0:
                if first is None or soff < first:
                    first = soff
            so += 80
    return first


def dylib_already_present(data: bytearray, dylib_path: str) -> bool:
    needle = dylib_path.encode("utf-8")
    short = b"SovietExtension.framework/SovietExtension"
    for off, cmd, cmdsize in iter_load_commands(data):
        if cmd not in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB):
            continue
        name_off = u32(data, off + 8)
        raw = data[off + name_off : off + cmdsize]
        path = raw.split(b"\x00", 1)[0]
        if path == needle or short in path:
            return True
    return False


def remove_code_signature_cmd(data: bytearray) -> bool:
    """删除 LC_CODE_SIGNATURE（通常位于末尾），为注入腾出逻辑空间并避免旧签名干扰。"""
    ncmds = u32(data, 16)
    sizeofcmds = u32(data, 20)
    header_end = 32 + sizeofcmds

    target_off = None
    target_size = None
    for off, cmd, cmdsize in iter_load_commands(data):
        if cmd == LC_CODE_SIGNATURE:
            target_off = off
            target_size = cmdsize

    if target_off is None or target_size is None:
        return False

    end = target_off + target_size
    if end > header_end:
        raise ValueError("LC_CODE_SIGNATURE exceeds sizeofcmds")

    # 将后续 LC 前移
    tail = data[end:header_end]
    data[target_off : target_off + len(tail)] = tail
    new_end = header_end - target_size
    data[new_end:header_end] = b"\x00" * target_size

    struct.pack_into("<II", data, 16, ncmds - 1, sizeofcmds - target_size)
    return True


def inject_thin(data: bytearray, dylib_path: str) -> str:
    magic = u32(data, 0)
    if magic != MH_MAGIC_64:
        raise ValueError(f"unsupported mach-o magic: {magic:#x}")

    if dylib_already_present(data, dylib_path):
        return "already-present"

    remove_code_signature_cmd(data)

    if dylib_already_present(data, dylib_path):
        return "already-present"

    lc = build_load_dylib_command(dylib_path)
    ncmds = u32(data, 16)
    sizeofcmds = u32(data, 20)
    header_end = 32 + sizeofcmds
    first_sect = first_text_section_fileoff(data)
    if first_sect is None:
        raise ValueError("no __TEXT section found")

    free = first_sect - header_end
    if free < len(lc):
        raise ValueError(f"not enough header padding: free={free}, need={len(lc)}")

    # 确保写入区是空闲 padding
    padding = data[header_end : header_end + len(lc)]
    if any(b != 0 for b in padding):
        raise ValueError("header padding is not empty; refusing to overwrite")

    data[header_end : header_end + len(lc)] = lc
    struct.pack_into("<II", data, 16, ncmds + 1, sizeofcmds + len(lc))
    return f"injected(free={free},cmdsize={len(lc)})"


def inject_file(input_path: str, output_path: str, dylib_path: str) -> List[str]:
    with open(input_path, "rb") as fp:
        raw = bytearray(fp.read())

    results: List[str] = []
    magic_be = u32(raw, 0, be=True)

    if magic_be in (FAT_MAGIC, FAT_CIGAM):
        be = magic_be == FAT_MAGIC
        nfat = u32(raw, 4, be=be)
        if nfat <= 0 or nfat > 8:
            raise ValueError(f"unexpected nfat={nfat}")
        for i in range(nfat):
            off = 8 + i * 20
            cputype = u32(raw, off, be=be)
            offset = u32(raw, off + 8, be=be)
            size = u32(raw, off + 12, be=be)
            if offset + size > len(raw):
                raise ValueError(f"fat slice #{i} out of range")
            slice_data = bytearray(raw[offset : offset + size])
            msg = inject_thin(slice_data, dylib_path)
            if len(slice_data) != size:
                raise ValueError("slice size changed unexpectedly")
            raw[offset : offset + size] = slice_data
            arch = {0x01000007: "x86_64", 0x0100000C: "arm64"}.get(cputype, hex(cputype))
            results.append(f"{arch}:{msg}")
    else:
        results.append(inject_thin(raw, dylib_path))

    out_dir = os.path.dirname(output_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    tmp_path = output_path + ".tmp"
    with open(tmp_path, "wb") as fp:
        fp.write(raw)
    os.replace(tmp_path, output_path)
    try:
        os.chmod(output_path, 0o755)
    except OSError:
        pass
    return results


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Inject LC_LOAD_DYLIB into Mach-O binary")
    parser.add_argument("dylib_path", help="Load path written into LC_LOAD_DYLIB")
    parser.add_argument("input_binary", help="Clean input Mach-O (usually WeChat_backup)")
    parser.add_argument("output_binary", help="Output Mach-O path (usually WeChat)")
    return parser.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    if not os.path.isfile(args.input_binary):
        print(f"input not found: {args.input_binary}", file=sys.stderr)
        return 2
    try:
        results = inject_file(args.input_binary, args.output_binary, args.dylib_path)
    except Exception as exc:  # noqa: BLE001 - CLI boundary
        print(f"inject failed: {exc}", file=sys.stderr)
        return 1

    print("inject_load_dylib ok")
    for item in results:
        print(f"  - {item}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
