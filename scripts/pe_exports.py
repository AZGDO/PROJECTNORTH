#!/usr/bin/env python3
"""Extract PE export names/ordinals into JSON without third-party packages.

Usage: python scripts/pe_exports.py path/to/binary.exe --out exports.json

The input binary is a local evidence artifact. The output contains interface
facts only: names, ordinals, RVAs, forwarder strings when present, and hashes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import pathlib
import struct
import sys


def u16(data: bytes, off: int) -> int:
    return struct.unpack_from("<H", data, off)[0]


def u32(data: bytes, off: int) -> int:
    return struct.unpack_from("<I", data, off)[0]


def cstring(data: bytes, off: int) -> str:
    end = data.index(b"\0", off)
    return data[off:end].decode("ascii", errors="replace")


def parse_exports(path: pathlib.Path) -> dict:
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError("not a PE file: missing MZ header")
    pe_off = u32(data, 0x3C)
    if data[pe_off:pe_off + 4] != b"PE\0\0":
        raise ValueError("not a PE file: missing PE signature")
    coff = pe_off + 4
    sections_count = u16(data, coff + 2)
    opt_size = u16(data, coff + 16)
    opt = coff + 20
    magic = u16(data, opt)
    if magic not in (0x10B, 0x20B):
        raise ValueError(f"unsupported optional-header magic {magic:#x}")
    is64 = magic == 0x20B
    export_dir_off = opt + (112 if is64 else 96)
    export_rva = u32(data, export_dir_off)
    export_size = u32(data, export_dir_off + 4)
    sections = []
    sec_off = opt + opt_size
    for index in range(sections_count):
        off = sec_off + index * 40
        sections.append({
            "name": data[off:off + 8].rstrip(b"\0").decode("ascii", errors="replace"),
            "virtual_size": u32(data, off + 8),
            "virtual_address": u32(data, off + 12),
            "raw_size": u32(data, off + 16),
            "raw_offset": u32(data, off + 20),
        })

    def rva_to_file(rva: int) -> int:
        for sec in sections:
            start = sec["virtual_address"]
            span = max(sec["virtual_size"], sec["raw_size"])
            if start <= rva < start + span:
                return sec["raw_offset"] + (rva - start)
        raise ValueError(f"RVA {rva:#x} not in any section")

    exports = []
    if export_rva:
        base = rva_to_file(export_rva)
        ordinal_base = u32(data, base + 16)
        address_count = u32(data, base + 20)
        name_count = u32(data, base + 24)
        functions_rva = u32(data, base + 28)
        names_rva = u32(data, base + 32)
        ordinals_rva = u32(data, base + 36)
        funcs = rva_to_file(functions_rva)
        names = rva_to_file(names_rva)
        ords = rva_to_file(ordinals_rva)
        export_end = export_rva + export_size
        for i in range(name_count):
            name_rva = u32(data, names + i * 4)
            name = cstring(data, rva_to_file(name_rva))
            ordinal_index = u16(data, ords + i * 2)
            func_rva = u32(data, funcs + ordinal_index * 4)
            forwarder = None
            if export_rva <= func_rva < export_end:
                forwarder = cstring(data, rva_to_file(func_rva))
            exports.append({
                "name": name,
                "ordinal": ordinal_base + ordinal_index,
                "rva": func_rva,
                "forwarder": forwarder,
            })
        exports.sort(key=lambda item: (item["ordinal"], item["name"]))
    return {
        "input": str(path),
        "sha256": hashlib.sha256(data).hexdigest(),
        "size": len(data),
        "pe64": is64,
        "export_count": len(exports),
        "exports": exports,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=pathlib.Path)
    parser.add_argument("--out", type=pathlib.Path)
    args = parser.parse_args()
    try:
        result = parse_exports(args.binary)
    except Exception as exc:
        print(f"pe_exports: {exc}", file=sys.stderr)
        return 1
    text = json.dumps(result, indent=2) + "\n"
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(text, encoding="utf-8")
    else:
        print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
