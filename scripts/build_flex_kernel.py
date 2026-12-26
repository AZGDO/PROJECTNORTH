#!/usr/bin/env python3
"""One-command automatic `flex --kernel` NT reimplementation generator + BOOTX64.EFI builder.

Pipeline:
  1. Locate local ntoskrnl.exe ($NORTH_NTOSKRNL, /tmp/flex-corpus/ntoskrnl.exe,
     analysis/corpus/ntoskrnl.exe, or C:\\Windows\\System32\\ntoskrnl.exe).
  2. Write roots file for the chosen profile (--profile core|drivers|full).
  3. Run `flex export <ntoskrnl> --base 0xfffff80000000000 --kernel --out <out_dir>`.
  4. Verify `fear_exports.tsv` and `fear_slice_report.tsv` (unresolved_roots=0).
  5. Emit compact `NTOSRDAT.BIN` (NRDT format) with rebased `.rdata`/`.data`/
     `ALMOSTRO`/`CACHEALI` sections for data-table-backed NT exports
     (RtlComputeCrc32, RtlSecondsSince1970ToTime, RtlTimeFieldsToTime, ...).
  6. Invoke `scripts/build_blood_efi.py --flex-kernel-dir <out_dir>` to compile
     and link all real `flex_nt_*` functions into `blood/build/BOOTX64.EFI`.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import struct
import subprocess
import sys
import time

import north_toolchain

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_OUT_DIR = ROOT / "blood" / "build" / "flex_ntoskrnl"
DEFAULT_EFI_OUT = ROOT / "blood" / "build" / "BOOTX64.EFI"
DEFAULT_BASE = 0xFFFFF80000000000

# Core rock-solid Windows 11 ntoskrnl.exe PE exports (41 roots -> 46 exported symbols,
# 57 total functions in transitive closure, unresolved_roots=0).
# Note:
#   - `RtlCheckBit` is a WDK inline macro (_bittest), not a PE export in ntoskrnl.exe.
#   - `RtlRandomEx` in Win11 26100 pulls in an 11,291-function transitive closure; pass
#     `--include-random` (or a custom `--roots-file`) to opt in explicitly.
CORE_ROOTS: list[str] = [
    "RtlInitUnicodeString",
    "RtlEqualUnicodeString",
    "RtlCompareUnicodeString",
    "RtlCopyUnicodeString",
    "RtlHashUnicodeString",
    "RtlInitAnsiString",
    "RtlInitString",
    "RtlAnsiStringToUnicodeSize",
    "RtlCopyMemory",
    "RtlMoveMemory",
    "RtlZeroMemory",
    "RtlFillMemory",
    "RtlCompareMemory",
    "memcpy",
    "memmove",
    "memcmp",
    "strlen",
    "wcslen",
    "RtlInitializeBitMap",
    "RtlSetBits",
    "RtlClearBits",
    "RtlAreBitsSet",
    "RtlAreBitsClear",
    "RtlNumberOfSetBits",
    "RtlFindClearBits",
    "RtlFindSetBits",
    "RtlFindClearBitsAndSet",
    "RtlFindMostSignificantBit",
    "RtlFindLeastSignificantBit",
    "RtlUpperChar",
    "RtlDowncaseUnicodeChar",
    "RtlUpcaseUnicodeChar",
    "RtlSecondsSince1970ToTime",
    "RtlTimeToSecondsSince1970",
    "RtlTimeFieldsToTime",
    "RtlTimeToTimeFields",
    "RtlComputeCrc32",
    "KeGetCurrentIrql",
    "KeQueryTimeIncrement",
    "ExVerifySuite",
    "RtlUTF8ToUnicodeN",
]

CORE_DRIVER_NAMES: tuple[str, ...] = (
    "beep.sys",
    "fs_rec.sys",
    "volume.sys",
    "partmgr.sys",
    "mountmgr.sys",
    "disk.sys",
    "storahci.sys",
)

RDATA_BUNDLE_SECTIONS: tuple[str, ...] = (".rdata", ".data", "ALMOSTRO", "CACHEALI")

# Tier A: Core 4 + Phase-0 RW/config sections (+ 4 KiB PE header) = 10 windows, ~1.01 MiB (fits 1.25 MiB g_flex_data_buf).
TIER_A_RDATA_SECTIONS: tuple[str, ...] = (
    ".rdata",
    "PROTDATA",
    ".data",
    "ALMOSTRO",
    "CACHEALI",
    "PAGEDATA",
    "PAGEVRFD",
    "INITDATA",
    "CFGRO",
)

# Tier B (full-boot): 4 KiB PE header + all 15 non-Pad non-code sections = 16 windows, ~1.93 MiB file / ~2.16 MiB RW BSS.
FULL_BOOT_RDATA_SECTIONS: tuple[str, ...] = (
    ".rdata",
    ".pdata",
    ".idata",
    ".edata",
    "PROTDATA",
    "GFIDS",
    ".data",
    "ALMOSTRO",
    "CACHEALI",
    "PAGEDATA",
    "PAGEVRFD",
    "INITDATA",
    "CFGRO",
    ".rsrc",
    ".reloc",
)

# Win11 26100 Phase-0 boot entrypoints (unioned with --export-closure in --profile full-boot).
FULL_BOOT_ROOTS: list[str] = [
    "KiSystemStartup=0xfffff80000b593e0",
    "KiInitializeBootStructures=0xfffff80000b66550",
    "KiInitializeKernel=0xfffff80000b66d40",
    "ExpInitializeExecutive=0xfffff80000c191c8",
    "MmInitSystem=0xfffff80000bec990",
    "MiInitNucleus=0xfffff80000c5d518",
    "HalInitSystem",
]


def find_default_ntoskrnl() -> pathlib.Path | None:
    env = os.environ.get("NORTH_NTOSKRNL", "").strip()
    candidates: list[pathlib.Path] = []
    if env:
        candidates.append(pathlib.Path(env).expanduser())
    candidates.extend([
        pathlib.Path("/tmp/flex-corpus/ntoskrnl.exe"),
        ROOT / "analysis" / "corpus" / "ntoskrnl.exe",
        pathlib.Path(r"C:\Windows\System32\ntoskrnl.exe"),
    ])
    for p in candidates:
        if p.is_file():
            return p.resolve()
    return None


def _pe_rva_to_off(raw: bytes, secs: list[tuple[str, int, int, int, int]], rva: int) -> int | None:
    for _, va, vs, rp, rs in secs:
        span = max(vs, rs)
        if va <= rva < va + span:
            off = rp + (rva - va)
            if off < len(raw):
                return off
    return None


def _parse_pe_sections(raw: bytes) -> tuple[int, int, list[tuple[str, int, int, int, int]]]:
    if len(raw) < 0x100 or raw[:2] != b"MZ":
        raise SystemExit("ERROR: invalid PE32+ file (missing MZ header)")
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    if raw[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise SystemExit("ERROR: invalid PE32+ signature")
    nsec = struct.unpack_from("<H", raw, e_lfanew + 6)[0]
    opt_size = struct.unpack_from("<H", raw, e_lfanew + 20)[0]
    opt = e_lfanew + 24
    num_rvas = struct.unpack_from("<I", raw, opt + 108)[0]
    sec_tbl = opt + opt_size
    secs: list[tuple[str, int, int, int, int]] = []
    for i in range(nsec):
        s = sec_tbl + i * 40
        name = raw[s : s + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vs, va, rs, rp = struct.unpack_from("<IIII", raw, s + 8)
        secs.append((name, va, vs, rp, rs))
    return opt, num_rvas, secs


def _collect_driver_imports(drivers_dir: pathlib.Path, ntos_exports: set[str]) -> list[str]:
    found: set[str] = set()
    for drv_name in CORE_DRIVER_NAMES:
        p = drivers_dir / drv_name
        if not p.is_file():
            continue
        raw = p.read_bytes()
        opt, num_rvas, secs = _parse_pe_sections(raw)
        if num_rvas <= 1:
            continue
        imp_rva = struct.unpack_from("<I", raw, opt + 112 + 8)[0]
        if imp_rva == 0:
            continue
        desc_off = _pe_rva_to_off(raw, secs, imp_rva)
        if desc_off is None:
            continue
        while desc_off + 20 <= len(raw):
            oft, _, _, name_rva, ft = struct.unpack_from("<IIIII", raw, desc_off)
            if oft == 0 and name_rva == 0 and ft == 0:
                break
            dll_off = _pe_rva_to_off(raw, secs, name_rva)
            if dll_off is not None:
                end = raw.find(b"\x00", dll_off)
                dll = raw[dll_off:end].decode("ascii", errors="ignore").lower() if end != -1 else ""
                if dll == "ntoskrnl.exe":
                    lookup = oft if oft != 0 else ft
                    l_off = _pe_rva_to_off(raw, secs, lookup)
                    if l_off is not None:
                        ti = 0
                        while l_off + ti * 8 + 8 <= len(raw):
                            tv = struct.unpack_from("<Q", raw, l_off + ti * 8)[0]
                            if tv == 0:
                                break
                            if (tv & (1 << 63)) == 0:
                                sym_off = _pe_rva_to_off(raw, secs, (tv & 0xFFFFFFFF) + 2)
                                if sym_off is not None:
                                    send = raw.find(b"\x00", sym_off)
                                    sym = raw[sym_off:send].decode("ascii", errors="ignore") if send != -1 else ""
                                    if sym and sym in ntos_exports:
                                        found.add(sym)
                            ti += 1
            desc_off += 20
    return sorted(found)


def _list_ntos_exports(ntos_path: pathlib.Path) -> set[str]:
    raw = ntos_path.read_bytes()
    opt, num_rvas, secs = _parse_pe_sections(raw)
    if num_rvas == 0:
        return set()
    exp_rva, exp_size = struct.unpack_from("<II", raw, opt + 112)
    if exp_rva == 0 or exp_size == 0:
        return set()
    exp_off = _pe_rva_to_off(raw, secs, exp_rva)
    if exp_off is None:
        return set()
    num_names = struct.unpack_from("<I", raw, exp_off + 24)[0]
    names_rva = struct.unpack_from("<I", raw, exp_off + 32)[0]
    names_off = _pe_rva_to_off(raw, secs, names_rva)
    if names_off is None:
        return set()
    out: set[str] = set()
    for i in range(num_names):
        nrva = struct.unpack_from("<I", raw, names_off + i * 4)[0]
        noff = _pe_rva_to_off(raw, secs, nrva)
        if noff is not None:
            end = raw.find(b"\x00", noff)
            if end != -1:
                out.add(raw[noff:end].decode("ascii", errors="ignore"))
    return out


def emit_nrdt_bundle(
    ntos_path: pathlib.Path,
    out_path: pathlib.Path,
    base_va: int,
    sections: tuple[str, ...] | None = RDATA_BUNDLE_SECTIONS,
    include_pe_header: bool = False,
    *,
    trim_trailing_zeros: bool = True,
    trim_all_sections: bool = False,
) -> tuple[int, int]:
    """Pack selected PE data sections (or all non-Pad sections when sections is None)
    plus an optional 4 KiB PE header into a compact NRDT binary loaded by
    hal_flex_load_data_bundle().

    By default, trailing zero bytes are stripped ONLY on sections that already have
    `mem_size > file_size` so zero extra bytes are consumed in `g_flex_rw_arena`.
    Pass `trim_all_sections=True` to strip trailing zeros from every section.
    """
    raw = ntos_path.read_bytes()
    _, _, secs = _parse_pe_sections(raw)
    entries: list[tuple[int, int, int, bytes]] = []
    if include_pe_header and len(raw) >= 0x1000:
        hdr_bytes = raw[:0x1000]
        if trim_all_sections:
            hdr_bytes = hdr_bytes.rstrip(b"\x00")
        entries.append((base_va, 0x1000, len(hdr_bytes), hdr_bytes))
    sec_set = set(sections) if sections is not None else None
    for name, va, vs, rp, rs in secs:
        if sec_set is None:
            if name.startswith("Pad"):
                continue
        elif name not in sec_set:
            continue
        payload = raw[rp : rp + rs] if rs > 0 and rp + rs <= len(raw) else b""
        mem_sz = max(vs, len(payload))
        if trim_all_sections or (trim_trailing_zeros and mem_sz > len(payload)):
            payload = payload.rstrip(b"\x00")
        file_sz = min(len(payload), mem_sz)
        entries.append((base_va + va, mem_sz, file_sz, payload[:file_sz]))
    header = bytearray()
    header += struct.pack("<II", 0x5444524E, len(entries))  # "NRDT"
    body = bytearray()
    base_data_off = 8 + len(entries) * 24
    for vbase, mem_sz, file_sz, payload in entries:
        cur_off = base_data_off + len(body)
        header += struct.pack("<QIIII", vbase, mem_sz, file_sz, cur_off, 0)
        body += payload
    blob = bytes(header) + bytes(body)
    out_path.write_bytes(blob)
    return len(entries), len(blob)


def resolve_rdata_tier(tier: str, profile: str) -> tuple[tuple[str, ...] | None, bool, str]:
    eff = tier if tier != "auto" else ("full-image" if profile == "full-boot" else "core")
    if eff == "full-image":
        return None, True, "full-image"
    if eff == "full-boot":
        return FULL_BOOT_RDATA_SECTIONS, True, "full-boot"
    if eff == "tier-a":
        return TIER_A_RDATA_SECTIONS, True, "tier-a"
    return RDATA_BUNDLE_SECTIONS, False, "core"


def has_phase0_boot_export(flex_dir: pathlib.Path | None) -> bool:
    """Return True if flex_dir/fear_exports_table.h exports flex_nt_KiInitializeBootStructures."""
    if flex_dir is None:
        return False
    hdr = flex_dir / "fear_exports_table.h"
    if not hdr.is_file():
        return False
    return "flex_nt_KiInitializeBootStructures" in hdr.read_text(encoding="utf-8", errors="ignore")


def verify_flex_exports(out_dir: pathlib.Path, requested_roots: list[str] | None) -> tuple[int, int, int]:
    """Parse fear_slice_report.tsv and fear_exports.tsv and verify unresolved_roots=0."""
    slice_path = out_dir / "fear_slice_report.tsv"
    exports_path = out_dir / "fear_exports.tsv"
    if not exports_path.is_file():
        raise SystemExit(f"ERROR: flex did not emit {exports_path}")

    unresolved_roots = 0
    reachable_funcs = 0
    total_funcs = 0
    if slice_path.is_file():
        for line in slice_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("# unresolved_roots="):
                unresolved_roots = int(line.split("=", 1)[1].strip())
            elif line.startswith("# reachable_funcs="):
                reachable_funcs = int(line.split("=", 1)[1].strip())
            elif line.startswith("# total_funcs="):
                total_funcs = int(line.split("=", 1)[1].strip())

    kept_by_name: dict[str, str] = {}
    kept_total = 0
    for line in exports_path.read_text(encoding="utf-8", errors="ignore").splitlines()[1:]:
        cols = line.split("\t")
        if len(cols) >= 7 and cols[6] == "1":
            kept_total += 1
            if cols[1]:
                kept_by_name[cols[1]] = cols[4]

    hdr_syms: set[str] = set()
    hdr_path = out_dir / "fear_exports_table.h"
    if hdr_path.is_file():
        hdr_txt = hdr_path.read_text(encoding="utf-8", errors="ignore")
        for m in re.finditer(r'\{\s*"([^"]+)"\s*,', hdr_txt):
            hdr_syms.add(m.group(1))

    if requested_roots:
        missing: list[str] = []
        for raw_root in requested_roots:
            # Support `Alias=0x...` / `Alias=sub_...` syntax as well as plain export names.
            root_name = raw_root.split("=", 1)[0].strip()
            if root_name.lower().startswith("0x"):
                root_name = f"sub_{root_name[2:].lower()}"
            elif root_name.startswith("f_sub_"):
                root_name = root_name[2:]
            if root_name not in kept_by_name and root_name not in hdr_syms:
                missing.append(raw_root)
        if missing:
            raise SystemExit(f"ERROR: requested root(s) missing from kept exports/table: {missing}")

    if unresolved_roots != 0:
        raise SystemExit(f"ERROR: flex reported unresolved_roots={unresolved_roots} (expected 0)")

    return kept_total, reachable_funcs, total_funcs


def read_flex_ordinals_count(out_dir: pathlib.Path) -> int:
    hdr = out_dir / "fear_exports_table.h"
    if not hdr.is_file():
        return 0
    txt = hdr.read_text(encoding="utf-8", errors="ignore")
    m = re.search(r"#define\s+FEAR_ORDINALS_COUNT\s+(\d+)u?", txt)
    return int(m.group(1)) if m else 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate flex --kernel NT Blood workspace and build BOOTX64.EFI")
    parser.add_argument("--ntoskrnl", type=pathlib.Path, default=None, help="Path to ntoskrnl.exe")
    parser.add_argument("--profile", choices=["core", "drivers", "full", "full-boot"], default="core")
    parser.add_argument("--drivers-dir", type=pathlib.Path, default=pathlib.Path(r"C:\Windows\System32\drivers"))
    parser.add_argument("--roots-file", type=pathlib.Path, default=None, help="Override profile with custom roots file")
    parser.add_argument("--include-random", action="store_true", help="Include RtlRandomEx in core profile (pulls in ~11k funcs)")
    parser.add_argument("--base", default=f"0x{DEFAULT_BASE:x}")
    parser.add_argument("--out-dir", type=pathlib.Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--efi-out", type=pathlib.Path, default=DEFAULT_EFI_OUT)
    parser.add_argument("--build-dir", type=pathlib.Path, default=None, help="Intermediate build directory forwarded to build_blood_efi.py")
    parser.add_argument("--cache-dir", type=pathlib.Path, default=None, help="Shared persistent cache directory forwarded to build_blood_efi.py")
    parser.add_argument("--rdata-out", type=pathlib.Path, default=None, help="Optional custom output path for NTOSRDAT.BIN (default: <out-dir>/NTOSRDAT.BIN)")
    parser.add_argument("--rdata-tier", choices=["auto", "core", "tier-a", "full-boot", "full-image"], default="auto", help="NRDT section tier: core (4 win), tier-a (10 win), full-boot (16 win), full-image (33 win incl. code+PE hdr), auto")
    parser.add_argument("--opt", default=None, help="Clang -O level forwarded to build_blood_efi.py (default: 2, or s with --size-opt)")
    parser.add_argument("--flex-opt", default=None, help="Optimization level for flex IR shards forwarded to build_blood_efi.py (default: 1, or z with --size-opt)")
    parser.add_argument("--size-opt", action="store_true", help="Optimize for binary size (--opt s --flex-opt z)")
    parser.add_argument("--strip-nrdt-zeros", action="store_true", help="Strip trailing zeros from all NRDT sections (check g_flex_rw_arena budget)")
    parser.add_argument("--workers", type=int, default=0, help="Parallel worker threads forwarded to build_blood_efi.py")
    parser.add_argument("--full-disasm", action="store_true", help="Opt-in full-binary llvm-objdump -d forwarded to build_blood_efi.py")
    parser.add_argument("--skip-flex-export", action="store_true", help="Reuse existing flex --kernel output in --out-dir without re-running flex export")
    parser.add_argument("--no-rdata", action="store_true", help="Skip emitting NTOSRDAT.BIN PE data bundle")
    parser.add_argument("--generate-only", action="store_true", help="Run flex export (+ data bundle) without building BOOTX64.EFI")
    args = parser.parse_args()

    ntos_path = args.ntoskrnl.resolve() if args.ntoskrnl else find_default_ntoskrnl()
    base_va = int(args.base, 0)
    out_dir = args.out_dir.resolve()
    out_dir.parent.mkdir(parents=True, exist_ok=True)

    if args.skip_flex_export:
        if not (out_dir / "fear_exports_table.h").is_file():
            raise SystemExit(f"ERROR: --skip-flex-export requires existing fear_exports_table.h in {out_dir}")
        kept_exports, reachable_funcs, total_funcs = verify_flex_exports(out_dir, None)
        ord_count = read_flex_ordinals_count(out_dir)
        ord_msg = f" | ordinals={ord_count}" if ord_count else ""
        print(
            f"[flex-kernel] reusing {out_dir} | kept_exports={kept_exports}{ord_msg} | "
            f"reachable_funcs={reachable_funcs}/{total_funcs} | unresolved_roots=0"
        )
    else:
        flex_exe = north_toolchain.require_tool("flex", north_toolchain.find_flex(), "set $FLEX or build ../site/flex")
        if ntos_path is None or not ntos_path.is_file():
            raise SystemExit(
                "ERROR: ntoskrnl.exe not found (set $NORTH_NTOSKRNL, pass --ntoskrnl, or place at /tmp/flex-corpus/ntoskrnl.exe)"
            )

        # Determine roots strategy.
        requested_roots: list[str] | None = None
        flex_cmd = [
            str(flex_exe),
            "export",
            str(ntos_path),
            "--base",
            f"0x{base_va:x}",
            "--kernel",
            "--out",
            str(out_dir),
        ]
        if args.roots_file is not None:
            rf = args.roots_file.resolve()
            if not rf.is_file():
                raise SystemExit(f"ERROR: --roots-file not found: {rf}")
            requested_roots = [l.strip() for l in rf.read_text(encoding="utf-8").splitlines() if l.strip() and not l.lstrip().startswith("#")]
            flex_cmd.extend(["--roots-file", str(rf)])
        elif args.profile == "core":
            requested_roots = list(CORE_ROOTS)
            if args.include_random:
                requested_roots.append("RtlRandomEx")
            roots_path = out_dir.parent / f"{out_dir.name}.roots.txt"
            roots_path.write_text("\n".join(requested_roots) + "\n", encoding="utf-8")
            flex_cmd.extend(["--roots-file", str(roots_path)])
        elif args.profile == "drivers":
            ntos_exports = _list_ntos_exports(ntos_path)
            drv_roots = _collect_driver_imports(args.drivers_dir, ntos_exports)
            if not drv_roots:
                raise SystemExit(f"ERROR: no ntoskrnl.exe imports found in {args.drivers_dir} (pass --drivers-dir)")
            requested_roots = drv_roots
            roots_path = out_dir.parent / f"{out_dir.name}.roots.txt"
            roots_path.write_text("\n".join(requested_roots) + "\n", encoding="utf-8")
            flex_cmd.extend(["--roots-file", str(roots_path)])
        elif args.profile == "full-boot":
            # Union of all PE code exports (--export-closure) + Win11 26100 Phase-0 boot VA roots.
            requested_roots = list(FULL_BOOT_ROOTS)
            roots_path = out_dir.parent / f"{out_dir.name}.roots.txt"
            roots_path.write_text("\n".join(requested_roots) + "\n", encoding="utf-8")
            flex_cmd.extend(["--export-closure", "--roots-file", str(roots_path)])
        else:  # full
            flex_cmd.append("--export-closure")

        print(f"[flex-kernel] profile={args.profile} ntoskrnl={ntos_path} base=0x{base_va:x}")
        t0 = time.perf_counter()
        r = subprocess.run(flex_cmd, capture_output=True, text=True)
        dt_ms = (time.perf_counter() - t0) * 1000.0
        if r.returncode != 0:
            print(r.stdout, file=sys.stderr)
            print(r.stderr, file=sys.stderr)
            raise SystemExit(f"ERROR: flex export failed ({r.returncode})")
        kept_exports, reachable_funcs, total_funcs = verify_flex_exports(out_dir, requested_roots)
        ord_count = read_flex_ordinals_count(out_dir)
        ord_msg = f" | ordinals={ord_count}" if ord_count else ""
        print(
            f"[flex-kernel] flex export ok in {dt_ms:.0f} ms | "
            f"kept_exports={kept_exports}{ord_msg} | reachable_funcs={reachable_funcs}/{total_funcs} | unresolved_roots=0 | post_patches=0"
        )

    if not args.no_rdata:
        nrdt_path = args.rdata_out.resolve() if args.rdata_out else (out_dir / "NTOSRDAT.BIN")
        nrdt_path.parent.mkdir(parents=True, exist_ok=True)
        secs_tuple, inc_hdr, tier_name = resolve_rdata_tier(args.rdata_tier, args.profile)
        if ntos_path is None or not ntos_path.is_file():
            if not nrdt_path.is_file():
                raise SystemExit("ERROR: ntoskrnl.exe not found to emit NTOSRDAT.BIN (pass --ntoskrnl or --no-rdata)")
        else:
            n_win, n_bytes = emit_nrdt_bundle(
                ntos_path,
                nrdt_path,
                base_va,
                sections=secs_tuple,
                include_pe_header=inc_hdr,
                trim_all_sections=args.strip_nrdt_zeros,
            )
            hdr_tag = "PE_HDR, " if inc_hdr else ""
            sec_desc = "all non-Pad PE sections" if secs_tuple is None else ", ".join(secs_tuple)
            print(
                f"[flex-kernel] emitted {nrdt_path} ({n_bytes} bytes, tier={tier_name}, "
                f"{n_win} windows: {hdr_tag}{sec_desc})"
            )

    if args.generate_only:
        return 0

    build_script = pathlib.Path(__file__).resolve().parent / "build_blood_efi.py"
    eff_opt = args.opt if args.opt is not None else ("s" if args.size_opt else "2")
    eff_flex_opt = args.flex_opt if args.flex_opt is not None else ("z" if args.size_opt else "1")
    efi_cmd = [
        sys.executable,
        str(build_script),
        "--flex-kernel-dir",
        str(out_dir),
        "--out",
        str(args.efi_out),
        "--opt",
        eff_opt,
        "--flex-opt",
        eff_flex_opt,
    ]
    if args.build_dir is not None:
        efi_cmd.extend(["--build-dir", str(args.build_dir)])
    if args.cache_dir is not None:
        efi_cmd.extend(["--cache-dir", str(args.cache_dir)])
    if args.workers > 0:
        efi_cmd.extend(["--workers", str(args.workers)])
    if args.full_disasm:
        efi_cmd.append("--full-disasm")
    print(f"[flex-kernel] running {' '.join(efi_cmd)}")
    rb = subprocess.run(efi_cmd)
    return rb.returncode


if __name__ == "__main__":
    raise SystemExit(main())
