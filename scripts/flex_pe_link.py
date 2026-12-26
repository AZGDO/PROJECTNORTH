#!/usr/bin/env python3
"""Drop-in `winload.efi`-bootable PE32+ `ntoskrnl_blood.exe` linker.

Pipeline (works identically on macOS and 16-core Linux x86-64 `vellum-ubuntu`):
  1. Compile a `flex --native-x64` Blood workspace + `blood/rt/flex_native_rt.{c,S}`
     into a relocatable intermediate PE32+ DLL (`payload.dll`) using `blood --emit ir`,
     parallel `clang --target=x86_64-pc-windows-msvc` (with shared SHA-256 `obj_cache`),
     and `lld-link /dll /noentry /nodefaultlib /dynamicbase /opt:ref /opt:icf`.
     (Caches `payload.dll` so `O(log N)` bisection across `--blood-range LO:HI` re-links
     ZERO objects and re-patches `ntoskrnl_blood.exe` in ~200 ms!)
  2. Merge `payload.dll`'s `.text`/`.rdata`/`.data`/`.xdata` sections into original
     Win11 `ntoskrnl.exe` at a uniform RVA shift (`delta_rva = orig_SizeOfImage - 0x1000`),
     preserving EVERY RIP-relative instruction and rebasing every `DIR64` relocation
     (while keeping `g_flex_image_base`'s preferred target at `ImageBase` + guaranteeing
     a `DIR64` relocation at `g_flex_image_base` for 100% KASLR safety!).
  3. Patch 5-byte `E9 rel32` trampolines at the original RVAs of selected `safe=1`
     functions from `fear_native_manifest.tsv` (with `±2 GiB` range check and zero
     overlap against existing `.reloc` entries; optional `--export-redirect-short` for
     `<5`-byte exports).
  4. Merge & sort `.pdata` (original + shifted Blood `RUNTIME_FUNCTION` entries, updating
     `IMAGE_DIRECTORY_ENTRY_EXCEPTION`), merge & block-sort `.reloc` -> `.breloc`
     (updating `IMAGE_DIRECTORY_ENTRY_BASERELOC`), append a 64-byte `.bmeta` (`"NBLD"`)
     metadata section for `PROJECTNORTH` KASLR verification, strip `SECURITY` signature,
     adjust `GUARD_CF` / `LoadConfig.GuardFlags` per `winload.efi` checklist, update
     `SizeOfImage` / `SizeOfCode`, and recompute exact 16-bit fold-with-carry PE CheckSum.
  5. Self-validate emitted `ntoskrnl_blood.exe` with `llvm-readobj`.
"""

from __future__ import annotations

import argparse
import array
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import hashlib
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import threading
import time

import build_blood_efi as bbe
import north_toolchain

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS_DIR.parent
DEFAULT_NTOSKRNL = pathlib.Path("/tmp/flex-corpus/ntoskrnl.exe")
DEFAULT_RT_DIR = ROOT / "blood" / "rt"
DEFAULT_BUILD_DIR = ROOT / "blood" / "build" / "dropin_link"
DEFAULT_CACHE_DIR = ROOT / "blood" / "build" / "obj_cache"

NATIVE_IR_POSTPASS_VERSION = "native_v2_notls"
TARGET_TRIPLE = "x86_64-pc-windows-msvc"

IMAGE_SCN_CNT_CODE = 0x00000020
IMAGE_SCN_CNT_INITIALIZED_DATA = 0x00000040
IMAGE_SCN_MEM_DISCARDABLE = 0x02000000
IMAGE_SCN_MEM_NOT_PAGED = 0x08000000
IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_READ = 0x40000000
IMAGE_SCN_MEM_WRITE = 0x80000000

IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY = 0x0080
IMAGE_DLLCHARACTERISTICS_GUARD_CF = 0x4000
# Exact GuardFlags bits to clear in IMAGE_LOAD_CONFIG_DIRECTORY64 (+0x90) per WINLOAD_PE_CHECKLIST.md:
# CF_INSTRUMENTED (0x100) | CF_FUNCTION_TABLE_PRESENT (0x400) |
# CF_EXPORT_SUPPRESSION_INFO_PRESENT (0x4000) | CF_ENABLE_EXPORT_SUPPRESSION (0x8000).
GUARD_CF_CLEAR_MASK = 0x0000C500

NBLD_META_MAGIC = 0x444C424E  # "NBLD"
NBLD_META_VERSION = 1

REQUIRED_RT_EXPORTS = (
    "g_flex_image_base",
    "g_flex_native_trap_count",
    "g_flex_native_last_trap_kind",
    "g_flex_native_p0_hooks",
)

EXPECTED_CORE_IMPORTS = (
    "hal.dll",
    "kdcom.dll",
    "ci.dll",
    "bootvid.dll",
    "pshed.dll",
    "clfs.sys",
    "ksecdd.sys",
    "cng.sys",
)


@dataclass
class SectionInfo:
    name: str
    vsize: int
    va: int
    rsize: int
    rptr: int
    chars: int


@dataclass
class ManifestEntry:
    rva: int
    size: int
    name: str
    export_sym: str
    native_sym: str
    safe: int
    reason: str
    preserve_rax: int = 0


def align_up(val: int, align: int) -> int:
    if align <= 1:
        return val
    return (val + align - 1) & ~(align - 1)


def pe_checksum(buf: bytes | bytearray, csum_off: int) -> int:
    """Exact Windows PE32+ 16-bit fold-with-carry OptionalHeader.CheckSum."""
    n = len(buf)
    raw = bytes(buf) if (n % 2 == 0) else (bytes(buf) + b"\x00")
    arr = array.array("H")
    arr.frombytes(raw)
    if sys.byteorder != "little":
        arr.byteswap()
    idx = csum_off // 2
    total = sum(arr) - arr[idx] - arr[idx + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (total + n) & 0xFFFFFFFF


def parse_pe(raw: bytes) -> dict:
    if len(raw) < 0x100 or raw[:2] != b"MZ":
        raise SystemExit("ERROR: invalid PE32+ binary (missing MZ)")
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    if raw[e_lfanew : e_lfanew + 4] != b"PE\x00\x00":
        raise SystemExit("ERROR: invalid PE32+ signature")
    machine, nsec = struct.unpack_from("<HH", raw, e_lfanew + 4)
    opt_size, coff_chars = struct.unpack_from("<HH", raw, e_lfanew + 20)
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", raw, opt)[0]
    if magic != 0x20B:
        raise SystemExit(f"ERROR: expected PE32+ (0x20B), got 0x{magic:x}")
    size_code, size_idata, size_udata, entry_rva = struct.unpack_from("<IIII", raw, opt + 4)
    image_base = struct.unpack_from("<Q", raw, opt + 24)[0]
    sec_align, file_align = struct.unpack_from("<II", raw, opt + 32)
    size_img, size_hdrs, checksum = struct.unpack_from("<III", raw, opt + 56)
    subsys, dll_chars = struct.unpack_from("<HH", raw, opt + 68)
    num_rvas = struct.unpack_from("<I", raw, opt + 108)[0]
    dds: list[tuple[int, int]] = []
    for i in range(min(num_rvas, 16)):
        dds.append(struct.unpack_from("<II", raw, opt + 112 + i * 8))
    sec_tbl = opt + opt_size
    secs: list[SectionInfo] = []
    for i in range(nsec):
        s = sec_tbl + i * 40
        name = raw[s : s + 8].rstrip(b"\x00").decode("ascii", errors="replace")
        vs, va, rs, rp = struct.unpack_from("<IIII", raw, s + 8)
        ch = struct.unpack_from("<I", raw, s + 36)[0]
        secs.append(SectionInfo(name=name, vsize=vs, va=va, rsize=rs, rptr=rp, chars=ch))
    return {
        "e_lfanew": e_lfanew,
        "machine": machine,
        "nsec": nsec,
        "opt_size": opt_size,
        "coff_chars": coff_chars,
        "opt": opt,
        "size_code": size_code,
        "size_idata": size_idata,
        "entry_rva": entry_rva,
        "image_base": image_base,
        "sec_align": sec_align,
        "file_align": file_align,
        "size_img": size_img,
        "size_hdrs": size_hdrs,
        "checksum": checksum,
        "subsys": subsys,
        "dll_chars": dll_chars,
        "num_rvas": num_rvas,
        "dds": dds,
        "sec_tbl": sec_tbl,
        "secs": secs,
    }


def rva_to_off(secs: list[SectionInfo], rva: int, raw_len: int) -> int | None:
    for s in secs:
        if s.va <= rva < s.va + s.rsize:
            off = s.rptr + (rva - s.va)
            if off < raw_len:
                return off
    return None


def parse_pe_exports(raw: bytes, pe: dict) -> dict[str, int]:
    """Return {export_name: rva} from PE32+ DataDirectory[0]."""
    if len(pe["dds"]) == 0:
        return {}
    exp_rva, exp_sz = pe["dds"][0]
    if exp_rva == 0 or exp_sz == 0:
        return {}
    off = rva_to_off(pe["secs"], exp_rva, len(raw))
    if off is None:
        return {}
    num_funcs, num_names, funcs_rva, names_rva, ords_rva = struct.unpack_from("<IIIII", raw, off + 20)
    funcs_off = rva_to_off(pe["secs"], funcs_rva, len(raw))
    names_off = rva_to_off(pe["secs"], names_rva, len(raw))
    ords_off = rva_to_off(pe["secs"], ords_rva, len(raw))
    if funcs_off is None or names_off is None or ords_off is None:
        return {}
    out: dict[str, int] = {}
    for i in range(num_names):
        nrva = struct.unpack_from("<I", raw, names_off + i * 4)[0]
        ord_idx = struct.unpack_from("<H", raw, ords_off + i * 2)[0]
        if ord_idx >= num_funcs:
            continue
        fn_rva = struct.unpack_from("<I", raw, funcs_off + ord_idx * 4)[0]
        noff = rva_to_off(pe["secs"], nrva, len(raw))
        if noff is not None:
            end = raw.find(b"\x00", noff)
            if end != -1:
                out[raw[noff:end].decode("ascii", errors="ignore")] = fn_rva
    return out


def parse_pe_relocs(raw: bytes, pe: dict) -> list[tuple[int, int]]:
    """Parse IMAGE_DIRECTORY_ENTRY_BASERELOC into [(rva, reloc_type), ...]."""
    if len(pe["dds"]) <= 5:
        return []
    rel_rva, rel_sz = pe["dds"][5]
    if rel_rva == 0 or rel_sz == 0:
        return []
    base_off = rva_to_off(pe["secs"], rel_rva, len(raw))
    if base_off is None:
        return []
    end_off = min(base_off + rel_sz, len(raw))
    out: list[tuple[int, int]] = []
    pos = base_off
    while pos + 8 <= end_off:
        page_rva, blk_sz = struct.unpack_from("<II", raw, pos)
        if blk_sz < 8 or pos + blk_sz > end_off:
            break
        n_ent = (blk_sz - 8) // 2
        for i in range(n_ent):
            entry = struct.unpack_from("<H", raw, pos + 8 + i * 2)[0]
            rtype = (entry >> 12) & 0xF
            roff = entry & 0xFFF
            if rtype == 0:  # IMAGE_REL_BASED_ABSOLUTE padding
                continue
            out.append((page_rva + roff, rtype))
        pos += blk_sz
    return out


def encode_pe_relocs(relocs: list[tuple[int, int]]) -> bytes:
    """Encode sorted, deduplicated [(rva, reloc_type), ...] into standard PE32+ .reloc blocks."""
    by_page: dict[int, list[tuple[int, int]]] = {}
    seen: set[tuple[int, int]] = set()
    for rva, rtype in relocs:
        if rtype == 0:
            continue
        key = (rva, rtype)
        if key in seen:
            continue
        seen.add(key)
        page = rva & ~0xFFF
        by_page.setdefault(page, []).append((rva & 0xFFF, rtype))

    out = bytearray()
    for page in sorted(by_page.keys()):
        ents = sorted(by_page[page])
        words = [(rt << 12) | roff for roff, rt in ents]
        if len(words) % 2 == 1:
            words.append(0)  # 4-byte block alignment padding (IMAGE_REL_BASED_ABSOLUTE)
        blk_sz = 8 + len(words) * 2
        out += struct.pack("<II", page, blk_sz)
        for w in words:
            out += struct.pack("<H", w)
    return bytes(out)


def parse_pe_dvrt_bytes(raw: bytes, pe: dict) -> set[int]:
    """Parse Win11 Dynamic Value Relocation Table (LoadConfig +0xE0/+0xE4) and return the set of
    all byte RVAs covered by DVRT Sym 3/4/5/7 and VA relocations so 5-byte E9 patches never overlap them."""
    if len(pe["dds"]) <= 10 or pe["dds"][10][0] == 0:
        return set()
    lc_off = rva_to_off(pe["secs"], pe["dds"][10][0], len(raw))
    if lc_off is None or lc_off + 0xE6 > len(raw):
        return set()
    dvrt_off = struct.unpack_from("<I", raw, lc_off + 0xE0)[0]
    dvrt_sec_1based = struct.unpack_from("<H", raw, lc_off + 0xE4)[0]
    if dvrt_sec_1based == 0 or dvrt_sec_1based > len(pe["secs"]):
        return set()
    sec = pe["secs"][dvrt_sec_1based - 1]
    base = sec.rptr + dvrt_off
    if base + 8 > len(raw):
        return set()
    ver, sz = struct.unpack_from("<II", raw, base)
    if ver != 1 or base + 8 + sz > len(raw):
        return set()

    covered: set[int] = set()

    def _add_blocks(b_start: int, b_end: int, entry_bytes: int, width: int) -> None:
        p = b_start
        while p + 8 <= b_end:
            page_rva, blk_sz = struct.unpack_from("<II", raw, p)
            if blk_sz < 8 or p + blk_sz > b_end:
                break
            cur = p + 8
            lim = p + blk_sz
            if entry_bytes == 4:
                while cur + 4 <= lim:
                    ent = struct.unpack_from("<I", raw, cur)[0]
                    if ent != 0:
                        r = page_rva + (ent & 0xFFF)
                        for k in range(width):
                            covered.add(r + k)
                    cur += 4
            else:
                while cur + 2 <= lim:
                    ent = struct.unpack_from("<H", raw, cur)[0]
                    roff = ent & 0xFFF
                    if ent != 0:
                        r = page_rva + roff
                        for k in range(width):
                            covered.add(r + k)
                    cur += 2
            p += blk_sz

    pos = base + 8
    end = base + 8 + sz
    while pos + 12 <= end:
        sym, bsz = struct.unpack_from("<QI", raw, pos)
        data_start = pos + 12
        data_end = data_start + bsz
        if bsz == 0 or data_end > end:
            break
        if sym == 3:  # GUARD_IMPORT_CONTROL_TRANSFER (4-byte entries, 6-byte call/jmp site)
            _add_blocks(data_start, data_end, 4, 6)
        elif sym == 4:  # GUARD_INDIR_CONTROL_TRANSFER (2-byte entries, 3-byte site)
            _add_blocks(data_start, data_end, 2, 3)
        elif sym == 5:  # GUARD_SWITCHTABLE_BRANCH (2-byte entries, 5-byte jmp site)
            _add_blocks(data_start, data_end, 2, 5)
        elif sym == 7:  # FUNCTION_OVERRIDE (FuncOverrideSize + records of OriginalRva/BDDOffset/RvaSize/BaseRelocSize)
            if data_start + 4 <= data_end:
                fo_sz = struct.unpack_from("<I", raw, data_start)[0]
                fp = data_start + 4
                fend = min(fp + fo_sz, data_end)
                while fp + 16 <= fend:
                    _orig_rva, _bdd_off, rva_sz, rel_sz = struct.unpack_from("<IIII", raw, fp)
                    rel_start = fp + 16 + rva_sz
                    rel_end = rel_start + rel_sz
                    if rel_end > fend:
                        break
                    _add_blocks(rel_start, rel_end, 2, 5)
                    fp = rel_end
        elif sym >= 0x10000:  # VA dynamic relocations (8-byte imm64 sites)
            _add_blocks(data_start, data_end, 2, 8)
        pos = data_end
    return covered


def parse_pe_pdata(raw: bytes, pe: dict) -> list[tuple[int, int, int]]:
    """Parse IMAGE_DIRECTORY_ENTRY_EXCEPTION into [(begin_rva, end_rva, unwind_rva), ...]."""
    if len(pe["dds"]) <= 3:
        return []
    pd_rva, pd_sz = pe["dds"][3]
    if pd_rva == 0 or pd_sz == 0:
        return []
    off = rva_to_off(pe["secs"], pd_rva, len(raw))
    if off is None:
        return []
    n_ent = pd_sz // 12
    out: list[tuple[int, int, int]] = []
    for i in range(n_ent):
        b, e, u = struct.unpack_from("<III", raw, off + i * 12)
        if b == 0 and e == 0 and u == 0:
            continue
        out.append((b, e, u))
    return out


def _parse_int_hex_or_dec(s: str) -> int:
    s = s.strip()
    if s.startswith(("0x", "0X")):
        return int(s, 16)
    if any(c in "abcdefABCDEF" for c in s):
        return int(s, 16)
    return int(s, 0)


def parse_native_manifest(path: pathlib.Path) -> list[ManifestEntry]:
    """Parse `fear_native_manifest.tsv` (`rva\\tsize\\tname\\texport_sym\\tnative_sym\\tsafe\\treason`)."""
    entries: list[ManifestEntry] = []
    for lineno, raw_line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        cols = raw_line.split("\t")
        if lineno == 1 and cols[0].strip().lower() == "rva":
            continue
        if len(cols) < 6:
            continue
        rva = _parse_int_hex_or_dec(cols[0])
        size = int(cols[1].strip(), 0)
        name = cols[2].strip()
        export_sym = cols[3].strip()
        native_sym = cols[4].strip()
        safe = int(cols[5].strip(), 0)
        reason = cols[6].strip() if len(cols) >= 7 else ""
        preserve_rax = int(cols[7].strip(), 0) if len(cols) >= 8 and cols[7].strip() else 0
        entries.append(
            ManifestEntry(
                rva=rva,
                size=size,
                name=name,
                export_sym=export_sym,
                native_sym=native_sym,
                safe=safe,
                reason=reason,
                preserve_rax=preserve_rax,
            )
        )
    return entries


def parse_rva_set(path: pathlib.Path | None) -> set[int]:
    """Parse a text/TSV file of hex or decimal RVAs (first column, `#` comments allowed)."""
    if path is None:
        return set()
    rvas: set[int] = set()
    for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        tok = re.split(r"[\s,]+", line, maxsplit=1)[0]
        if tok.lower() == "rva":
            continue
        rvas.add(_parse_int_hex_or_dec(tok))
    return rvas


def select_manifest_entries(
    entries: list[ManifestEntry],
    *,
    blood_names: str = "",
    blood_filter: str = "",
    blood_range: str = "",
    blood_count: int = 0,
    include_short_exports: bool = False,
    exclude_rvas: set[int] | None = None,
) -> list[ManifestEntry]:
    """Filter manifest entries to the selected subset to redirect into Blood `.btext`."""
    pool = [
        e
        for e in entries
        if (e.safe == 1 and e.size >= 5 and (e.native_sym or e.export_sym))
        or (include_short_exports and e.safe == 1 and e.size < 5 and bool(e.export_sym))
    ]
    if exclude_rvas:
        pool = [e for e in pool if e.rva not in exclude_rvas]
    # Keep deterministic RVA-ascending order so --blood-range LO:HI bisection is stable.
    pool.sort(key=lambda e: e.rva)

    if blood_names:
        wanted = {s.strip().lower() for s in blood_names.split(",") if s.strip()}
        pool = [
            e
            for e in pool
            if e.name.lower() in wanted
            or e.export_sym.lower() in wanted
            or e.native_sym.lower() in wanted
        ]

    if blood_filter:
        pat = re.compile(blood_filter)
        pool = [
            e
            for e in pool
            if pat.search(e.name) or pat.search(e.export_sym) or pat.search(e.native_sym)
        ]

    if blood_range:
        if ":" not in blood_range:
            raise SystemExit(f"ERROR: --blood-range must be LO:HI (got {blood_range!r})")
        lo_s, hi_s = blood_range.split(":", 1)
        lo = int(lo_s) if lo_s.strip() else 0
        hi = int(hi_s) if hi_s.strip() else len(pool)
        pool = pool[lo:hi]

    if blood_count > 0:
        pool = pool[:blood_count]

    return pool


_BLOOD_TLS_LOAD_ZERO_RE = re.compile(
    r"^(\s*(?:%base_in|%base_out)\s*=\s*)load\s+ptr,\s*ptr\s+%base_ptr,\s*align\s+\d+\s*$",
    re.MULTILINE,
)
_BLOOD_TLS_I64_ZERO_RE = re.compile(
    r"^(\s*(?:%wm_in|%css_fl(?:_[0-9a-zA-Z]+)?|%csr_fl(?:_[0-9a-zA-Z]+)?)\s*=\s*)load\s+i64,\s*ptr\s+%[a-zA-Z0-9_]+,\s*align\s+\d+\s*$",
    re.MULTILINE,
)
_BLOOD_TLS_STORE_RE = re.compile(
    r"^\s*store\s+i64\s+(?:0|%csr_sv(?:_[0-9a-zA-Z]+)?),\s*ptr\s+%(?:css_p|csr_p)(?:_[0-9a-zA-Z]+)?,\s*align\s+\d+\s*$",
    re.MULTILINE,
)
_BLOOD_EXPORT_HOOK_RE = re.compile(
    r"^\s*call\s+void\s+@__blood_export_(?:enter|leave)\([^)]*\)\s*$",
    re.MULTILINE,
)


def _neutralize_native_blood_tls(text: str) -> str:
    """Eliminate cross-CPU races from stripped Blood runtime TLS globals
    (@__blood_arena_base, @__blood_arena_wm, @__blood_rt_tls) inside flex_nb_/flex_nt_ wrappers."""
    text = _BLOOD_TLS_LOAD_ZERO_RE.sub(r"\1select i1 true, ptr null, ptr null", text)
    text = _BLOOD_TLS_I64_ZERO_RE.sub(r"\1add i64 0, 0", text)
    text = _BLOOD_TLS_STORE_RE.sub("  ; neutralized stripped Blood TLS store", text)
    text = _BLOOD_EXPORT_HOOK_RE.sub("  ; neutralized Blood export enter/leave hook", text)
    return text


def _process_native_ll(ll: pathlib.Path, dst_dir: pathlib.Path) -> tuple[str, str | None, int, int, str]:
    name = ll.name
    if name.endswith("-rt.ll") or "-glue_shard_" in name:
        return ("skip", None, 0, 0, "")
    if name.endswith("-entry.ll"):
        text = ll.read_text(encoding="utf-8", errors="strict")
        out_text, n_consts = bbe.extract_entry_consts_text(text, TARGET_TRIPLE, source_name="native_entry_consts")
        if n_consts > 0:
            out_name = f"{ll.stem}_consts.ll"
            out_bytes = out_text.encode("utf-8")
            (dst_dir / out_name).write_bytes(out_bytes)
            return ("entry", out_name, len(out_bytes), 0, hashlib.sha256(out_bytes).hexdigest())
        return ("skip", None, 0, 0, "")
    text = ll.read_text(encoding="utf-8", errors="strict")
    if bbe.is_std_only_shard(ll, text):
        return ("skip", None, 0, 0, "")
    stripped, tl_c, _ = bbe.strip_ir_text(text, TARGET_TRIPLE)
    stripped = _neutralize_native_blood_tls(stripped)
    out_bytes = stripped.encode("utf-8")
    (dst_dir / name).write_bytes(out_bytes)
    return ("keep", name, len(out_bytes), tl_c, hashlib.sha256(out_bytes).hexdigest())


def _emit_native_blood_shim(kept_ir: list[pathlib.Path], dst_ll: pathlib.Path, workers: int) -> pathlib.Path | None:
    """Emit freestanding LLVM IR shims for any `@__blood_drop_t_Str_*` / `@cstr_static$*`
    symbols referenced by native Blood IR shards (runtime `__blood_*` hooks live in `flex_native_rt.c`)."""
    drop_syms: set[str] = set()
    cstr_syms: set[str] = set()

    def _scan_one(p: pathlib.Path) -> tuple[set[str], set[str]]:
        txt = p.read_text(encoding="utf-8", errors="ignore")
        ds: set[str] = set()
        cs: set[str] = set()
        if "__blood_drop_t_Str_" in txt:
            ds.update(bbe.DROP_SHIM_RE.findall(txt))
        if "cstr_static$" in txt:
            cs.update(bbe.CSTR_SHIM_RE.findall(txt))
        return ds, cs

    if kept_ir:
        with ThreadPoolExecutor(max_workers=min(workers, len(kept_ir))) as pool:
            for ds, cs in pool.map(_scan_one, kept_ir):
                drop_syms.update(ds)
                cstr_syms.update(cs)

    if not drop_syms and not cstr_syms:
        return None

    lines = [
        '; Auto-generated freestanding Blood drop/cstr shims for native PE payload.dll',
        f'target triple = "{TARGET_TRIPLE}"',
        '',
    ]
    for sym in sorted(drop_syms):
        lines.append(f'define dso_local void @{sym}(ptr %p) nounwind {{ ret void }}')
    for sym in sorted(cstr_syms):
        lines.append(f'define dso_local ptr @"{sym}"(ptr %p, i64 %n) nounwind {{ ret ptr %p }}')

    dst_ll.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dst_ll


def build_payload_dll(
    *,
    flex_native_dir: pathlib.Path | None,
    rt_dir: pathlib.Path,
    extra_c_sources: list[pathlib.Path],
    export_syms: list[str],
    build_dir: pathlib.Path,
    cache_dir: pathlib.Path,
    opt: str,
    flex_opt: str,
    workers: int,
    no_ir_cache: bool = False,
) -> tuple[pathlib.Path, list[pathlib.Path], list[pathlib.Path]]:
    """Compile flex --native-x64 Blood IR + flex_native_rt.{c,S} into a cached relocatable PE32+ payload.dll.
    Returns (payload_dll_path, rt_objs, kept_ir_paths)."""
    t0 = time.perf_counter()
    clang_exe = north_toolchain.require_tool("clang", north_toolchain.find_clang(), "set $CLANG or install LLVM")
    lld_link_exe = north_toolchain.require_tool("lld-link", north_toolchain.find_lld_link(), "set $LLD_LINK or install LLD")
    objdump_exe = north_toolchain.require_tool("llvm-objdump", north_toolchain.find_llvm_objdump(), "set $LLVM_OBJDUMP")
    readobj_exe = north_toolchain.require_tool("llvm-readobj", north_toolchain.find_llvm_readobj(), "set $LLVM_READOBJ")

    cache_dir.mkdir(parents=True, exist_ok=True)
    obj_dir = build_dir / "payload_obj"
    if obj_dir.exists():
        shutil.rmtree(obj_dir)
    obj_dir.mkdir(parents=True, exist_ok=True)

    # 1. Compile freestanding native runtime C/asm units.
    rt_c_files: list[pathlib.Path] = []
    native_rt_c = rt_dir / "flex_native_rt.c"
    if native_rt_c.is_file():
        rt_c_files.append(native_rt_c)
    rt_c_files.extend(p.resolve() for p in extra_c_sources)
    if not rt_c_files:
        raise SystemExit(f"ERROR: flex_native_rt.c not found in {rt_dir} (and no --extra-c provided)")

    hdr_hash = hashlib.sha256()
    for hp in sorted(rt_dir.glob("*.h")):
        hdr_hash.update(hp.name.encode("utf-8"))
        hdr_hash.update(hp.read_bytes())
    hdr_digest = hdr_hash.digest()

    c_flags = [
        str(clang_exe),
        f"--target={TARGET_TRIPLE}",
        "-ffreestanding",
        "-fno-builtin",
        "-fno-stack-protector",
        "-mno-red-zone",
        "-march=x86-64",
        "-mno-avx",
        "-mno-sse",
        "-funwind-tables",
        f"-O{opt}",
        "-ffunction-sections",
        "-fdata-sections",
        f"-I{rt_dir}",
        "-Wall",
        "-Wextra",
        "-c",
    ]
    asm_flags = [
        str(clang_exe),
        f"--target={TARGET_TRIPLE}",
        "-ffreestanding",
        "-fno-stack-protector",
        "-mno-red-zone",
        "-march=x86-64",
        "-c",
    ]

    rt_jobs: list[tuple[list[str], pathlib.Path, pathlib.Path, bytes]] = []
    for src in rt_c_files:
        rt_jobs.append((c_flags, src, obj_dir / f"rt_{src.stem}.obj", hdr_digest))
    native_rt_s = rt_dir / "flex_native_rt.S"
    if native_rt_s.is_file():
        rt_jobs.append((asm_flags, native_rt_s, obj_dir / "rt_flex_native_rt_asm.obj", b""))

    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(rt_jobs)))) as pool:
        rt_hits = sum(
            1
            for f in pool.map(
                lambda j: bbe._compile_cached(j[0], j[1], j[2], cache_dir, extra_hash=j[3]),
                rt_jobs,
            )
            if f
        )
    rt_objs = [j[2] for j in rt_jobs]

    # 2. Optional Blood `--native-x64` IR emit + strip + parallel compile (cached!).
    ir_objs: list[pathlib.Path] = []
    kept_ir: list[pathlib.Path] = []
    if flex_native_dir is not None:
        blood_exe = north_toolchain.require_tool("blood", north_toolchain.find_blood(), "set $BLOOD or install Blood")
        flex_native_dir = flex_native_dir.resolve()
        src_hash = bbe._hash_flex_kernel_dir(flex_native_dir, blood_exe, workers)
        ir_raw_root = cache_dir / "native_ir_raw"
        ir_pe_root = cache_dir / "native_ir_pe"
        ir_raw_root.mkdir(parents=True, exist_ok=True)
        ir_pe_root.mkdir(parents=True, exist_ok=True)
        raw_cache = ir_raw_root / src_hash
        pe_key = hashlib.sha256(f"{NATIVE_IR_POSTPASS_VERSION}|{src_hash}|{TARGET_TRIPLE}".encode("utf-8")).hexdigest()
        pe_cache = ir_pe_root / pe_key
        manifest_path = pe_cache / "manifest.json"

        kept_hashes: dict[pathlib.Path, bytes] = {}
        cache_hit = False
        if not no_ir_cache and manifest_path.is_file():
            try:
                man = json.loads(manifest_path.read_text(encoding="utf-8"))
                ents = man.get("kept_files", [])
                if man.get("version") == NATIVE_IR_POSTPASS_VERSION and ents:
                    valid = True
                    paths: list[pathlib.Path] = []
                    hashes: dict[pathlib.Path, bytes] = {}
                    for it in ents:
                        cp = pe_cache / it["name"]
                        if not cp.is_file() or cp.stat().st_size != it["size"]:
                            valid = False
                            break
                        paths.append(cp)
                        hashes[cp] = bytes.fromhex(it["sha256"])
                    if valid:
                        kept_ir = paths
                        kept_hashes = hashes
                        cache_hit = True
            except Exception:
                cache_hit = False

        if cache_hit:
            print(f"[flex-pe-link] native Blood IR cache HIT ({pe_key[:12]}, {len(kept_ir)} shards)")
        else:
            raw_sentinel = ".complete.json"
            if not no_ir_cache and (raw_cache / raw_sentinel).is_file():
                raw_dir = raw_cache
                print(f"[flex-pe-link] raw Blood IR cache HIT ({src_hash[:12]}) — running parallel strip")
            else:
                t_b = time.perf_counter()
                raw_tmp = ir_raw_root / f".{src_hash}.{os.getpid()}.{threading.get_ident()}.tmp"
                if raw_tmp.exists():
                    shutil.rmtree(raw_tmp)
                raw_tmp.mkdir(parents=True, exist_ok=True)
                blood_db = build_dir / "blood_db_native"
                blood_db.mkdir(parents=True, exist_ok=True)
                env = os.environ.copy()
                env["BLOOD_CPU"] = "generic"
                print(f"[flex-pe-link] blood build fear_out.main ({flex_native_dir}) --emit ir --release --target {TARGET_TRIPLE}")
                bbe.run(
                    [
                        str(blood_exe),
                        "build",
                        "fear_out.main",
                        "--target", TARGET_TRIPLE,
                        "--emit", "ir",
                        "--release",
                        "--db", str(blood_db),
                        "-o", str(raw_tmp),
                    ],
                    cwd=flex_native_dir,
                    env=env,
                )
                print(f"  blood build done in {(time.perf_counter() - t_b)*1000:.0f} ms")
                (raw_tmp / raw_sentinel).write_text(
                    json.dumps({"src_hash": src_hash, "ll_count": len(list(raw_tmp.glob("*.ll")))}),
                    encoding="utf-8",
                )
                raw_dir = bbe._publish_dir_atomic(raw_tmp, raw_cache, raw_sentinel)

            t_p = time.perf_counter()
            ll_files = sorted(raw_dir.glob("*.ll"))
            pe_tmp = ir_pe_root / f".{pe_key}.{os.getpid()}.{threading.get_ident()}.tmp"
            if pe_tmp.exists():
                shutil.rmtree(pe_tmp)
            pe_tmp.mkdir(parents=True, exist_ok=True)
            with ThreadPoolExecutor(max_workers=min(workers, max(1, len(ll_files)))) as pool:
                post_res = list(pool.map(lambda ll: _process_native_ll(ll, pe_tmp), ll_files))

            man_ents: list[dict[str, object]] = []
            tl_tot = 0
            for status, out_name, out_sz, tl_c, sha_hex in post_res:
                tl_tot += tl_c
                if status != "skip":
                    assert out_name is not None
                    man_ents.append({"name": out_name, "size": out_sz, "sha256": sha_hex})
            (pe_tmp / "manifest.json").write_text(
                json.dumps({"version": NATIVE_IR_POSTPASS_VERSION, "src_hash": src_hash, "tl_stripped": tl_tot, "kept_files": man_ents}),
                encoding="utf-8",
            )
            pub_pe = bbe._publish_dir_atomic(pe_tmp, pe_cache, "manifest.json")
            for it in man_ents:
                p = pub_pe / str(it["name"])
                kept_ir.append(p)
                kept_hashes[p] = bytes.fromhex(str(it["sha256"]))
            print(f"  parallel strip done in {(time.perf_counter() - t_p)*1000:.0f} ms ({len(kept_ir)} shards, tl_stripped={tl_tot})")

        ir_cflags = [
            str(clang_exe),
            f"--target={TARGET_TRIPLE}",
            "-ffreestanding",
            "-fno-stack-protector",
            "-mno-red-zone",
            "-march=x86-64",
            "-mno-avx",
            "-funwind-tables",
            f"-O{flex_opt}",
            "-ffunction-sections",
            "-fdata-sections",
            "-Wno-override-module",
            "-c",
        ]
        ir_jobs = [(ll, obj_dir / f"nb_{ll.stem}.obj", kept_hashes.get(ll)) for ll in kept_ir]
        sched_jobs = sorted(ir_jobs, key=lambda j: j[0].stat().st_size, reverse=True)
        t_cc = time.perf_counter()
        with ThreadPoolExecutor(max_workers=min(workers, max(1, len(sched_jobs)))) as pool:
            ir_hits = sum(
                1
                for f in pool.map(
                    lambda j: bbe._compile_cached(ir_cflags, j[0], j[1], cache_dir, src_sha256=j[2]),
                    sched_jobs,
                )
                if f
            )
        ir_objs = [j[1] for j in ir_jobs]
        # Emit and compile freestanding Blood drop/cstr shims if referenced by kept IR.
        shim_ll = _emit_native_blood_shim(kept_ir, build_dir / "native_blood_shim.ll", workers=workers)
        if shim_ll is not None:
            shim_obj = obj_dir / "nb_native_blood_shim.obj"
            bbe._compile_cached(ir_cflags, shim_ll, shim_obj, cache_dir)
            ir_objs.append(shim_obj)
        print(f"[flex-pe-link] compiled {len(ir_objs)} Blood IR shards{' (+drop_shim)' if shim_ll else ''} in {(time.perf_counter()-t_cc)*1000:.0f} ms (hits={ir_hits}/{len(ir_jobs)}, rt_hits={rt_hits}/{len(rt_objs)})")

    # 3. Verify zero TLS across kept IR shards + rt_objs.
    ir_tls_hits = bbe.verify_ir_zero_tls(kept_ir, workers=workers)
    if ir_tls_hits:
        raise SystemExit("VERIFY FAILED: forbidden thread_local/addrspace(256) in native Blood IR:\n  " + "\n  ".join(ir_tls_hits[:10]))
    rt_tls_hits = bbe.scan_objs_for_gs58(objdump_exe, rt_objs)
    if rt_tls_hits:
        raise SystemExit("VERIFY FAILED: forbidden gs:0x58 in flex_native_rt objects:\n  " + "\n  ".join(rt_tls_hits[:10]))

    # 4. Content-hash cache `payload.dll` so bisection across `--blood-range` skips re-linking completely!
    all_objs = rt_objs + ir_objs
    uniq_exports = sorted(set(export_syms))
    def_lines = ["LIBRARY flex_blood_payload", "EXPORTS"]
    for rt_sym in REQUIRED_RT_EXPORTS:
        def_lines.append(f"  {rt_sym} DATA")
    for sym in uniq_exports:
        if sym not in REQUIRED_RT_EXPORTS:
            def_lines.append(f"  {sym}")
    def_text = "\n".join(def_lines) + "\n"

    ph = hashlib.sha256()
    ph.update(f"payload_dll_v2_align2m|{lld_link_exe}|".encode("utf-8"))
    ph.update(def_text.encode("utf-8"))
    ph.update(b"\0OBJS\0")
    for o in all_objs:
        ph.update(o.name.encode("utf-8"))
        ph.update(b":")
        ph.update(hashlib.sha256(o.read_bytes()).digest())
    pay_digest = ph.hexdigest()

    pay_cache_dir = cache_dir / "payload_dll_cache"
    pay_cache_dir.mkdir(parents=True, exist_ok=True)
    cached_dll = pay_cache_dir / f"{pay_digest}.dll"
    payload_dll = build_dir / "payload.dll"

    if cached_dll.is_file():
        bbe._link_or_copy(cached_dll, payload_dll)
        print(f"[flex-pe-link] payload.dll cache HIT ({pay_digest[:12]}, {payload_dll.stat().st_size:,} B) in {(time.perf_counter()-t0)*1000:.0f} ms")
        return payload_dll, rt_objs, kept_ir

    def_path = build_dir / "payload.def"
    def_path.write_text(def_text, encoding="utf-8")
    rsp_path = build_dir / "payload_objs.rsp"
    rsp_path.write_text("\n".join(f'"{o}"' if " " in str(o) else str(o) for o in all_objs) + "\n", encoding="utf-8")

    t_lnk = time.perf_counter()
    bbe.run([
        str(lld_link_exe),
        "/dll",
        "/driver",
        "/noentry",
        "/nodefaultlib",
        "/subsystem:native",
        "/machine:x64",
        "/fixed:no",
        "/dynamicbase",
        "/highentropyva",
        "/nxcompat",
        "/base:0x140000000",
        "/align:0x200000",
        "/filealign:0x1000",
        "/opt:ref",
        "/opt:icf",
        f"/def:{def_path}",
        f"/out:{payload_dll}",
        f"@{rsp_path}",
    ])
    # Verify zero PE imports in payload.dll.
    imp_out = bbe.run([str(readobj_exe), "--coff-imports", str(payload_dll)]).stdout
    if "Import {" in imp_out:
        raise SystemExit(f"ERROR: unexpected PE DLL imports in freestanding payload.dll:\n{imp_out}")

    tmp_dll = pay_cache_dir / f".{pay_digest}.{os.getpid()}.{threading.get_ident()}.tmp"
    shutil.copyfile(payload_dll, tmp_dll)
    tmp_dll.replace(cached_dll)
    print(f"[flex-pe-link] linked payload.dll ({payload_dll.stat().st_size:,} B, {len(uniq_exports)} exports) in {(time.perf_counter()-t_lnk)*1000:.0f} ms")
    return payload_dll, rt_objs, kept_ir


def _adjust_unwind_info_rvas(
    sec_buffers: list[tuple[SectionInfo, bytearray]],
    unwind_old_rva: int,
    delta_rva: int,
    visited: set[int],
) -> None:
    """Shift any exception handler RVA or chained RUNTIME_FUNCTION inside UNWIND_INFO by +delta_rva."""
    if unwind_old_rva in visited:
        return
    visited.add(unwind_old_rva)
    target_buf: bytearray | None = None
    off = 0
    for sec, buf in sec_buffers:
        if sec.va <= unwind_old_rva < sec.va + len(buf):
            target_buf = buf
            off = unwind_old_rva - sec.va
            break
    if target_buf is None or off + 4 > len(target_buf):
        return
    ver_flags = target_buf[off]
    flags = (ver_flags >> 3) & 0x1F
    code_cnt = target_buf[off + 2]
    codes_end = off + 4 + ((code_cnt + 1) & ~1) * 2
    if flags & 0x4:  # UNW_FLAG_CHAININFO
        if codes_end + 12 <= len(target_buf):
            cb, ce, cu = struct.unpack_from("<III", target_buf, codes_end)
            struct.pack_into("<III", target_buf, codes_end, cb + delta_rva, ce + delta_rva, cu + delta_rva)
            _adjust_unwind_info_rvas(sec_buffers, cu, delta_rva, visited)
    elif flags & 0x3:  # UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER
        if codes_end + 4 <= len(target_buf):
            handler_rva = struct.unpack_from("<I", target_buf, codes_end)[0]
            if handler_rva != 0:
                struct.pack_into("<I", target_buf, codes_end, handler_rva + delta_rva)


def _map_payload_sec_name(name: str, used: set[str]) -> str:
    preferred = {
        ".text": ".btext",
        ".rdata": ".brdata",
        ".data": ".bdata",
        ".xdata": ".bxdata",
        ".bss": ".bbss",
        ".pdata": ".bpdsrc",
    }.get(name, ".b" + name.lstrip(".")[:6])
    cand = preferred[:8]
    idx = 0
    while cand in used:
        idx += 1
        cand = f"{preferred[:6]}{idx}"[:8]
    used.add(cand)
    return cand


def _emit_ltcg_thunk(thunk_rva: int, target_rva: int, *, preserve_rax: bool = False) -> bytes:
    """Emit an 86-byte (or 88-byte with preserve_rax=True) MS-x64 -> /LTCG-safe thunk preserving
    RCX, RDX, R8, R9, R10, R11 (and optionally RAX for /LTCG helpers that never write RAX)
    while forwarding stack args a4..a7."""
    # Entry: RSP = 16n + 8, [RSP] = retaddr, [RSP + 0x28..0x40] = a4..a7
    if preserve_rax:
        # 7 pushes = 0x38 -> RSP = 16k; sub rsp, 0x40 -> 16m; entry_rsp = rsp + 0x78.
        head = (
            b"\x50"                              # push rax
            b"\x51"                              # push rcx
            b"\x52"                              # push rdx
            b"\x41\x50"                          # push r8
            b"\x41\x51"                          # push r9
            b"\x41\x52"                          # push r10
            b"\x41\x53"                          # push r11
            b"\x48\x83\xEC\x40"                  # sub rsp, 0x40 (16-byte aligned; entry_rsp = rsp + 0x78)
            b"\x4C\x8B\x9C\x24\xA0\x00\x00\x00"  # mov r11, [rsp + 0xa0] (a4)
            b"\x4C\x89\x5C\x24\x20"              # mov [rsp + 0x20], r11
            b"\x4C\x8B\x9C\x24\xA8\x00\x00\x00"  # mov r11, [rsp + 0xa8] (a5)
            b"\x4C\x89\x5C\x24\x28"              # mov [rsp + 0x28], r11
            b"\x4C\x8B\x9C\x24\xB0\x00\x00\x00"  # mov r11, [rsp + 0xb0] (a6)
            b"\x4C\x89\x5C\x24\x30"              # mov [rsp + 0x30], r11
            b"\x4C\x8B\x9C\x24\xB8\x00\x00\x00"  # mov r11, [rsp + 0xb8] (a7)
            b"\x4C\x89\x5C\x24\x38"              # mov [rsp + 0x38], r11
        )
    else:
        head = (
            b"\x51"                              # push rcx
            b"\x52"                              # push rdx
            b"\x41\x50"                          # push r8
            b"\x41\x51"                          # push r9
            b"\x41\x52"                          # push r10
            b"\x41\x53"                          # push r11
            b"\x48\x83\xEC\x48"                  # sub rsp, 0x48 (16-byte aligned; entry_rsp = rsp + 0x78)
            b"\x4C\x8B\x9C\x24\xA0\x00\x00\x00"  # mov r11, [rsp + 0xa0] (a4)
            b"\x4C\x89\x5C\x24\x20"              # mov [rsp + 0x20], r11
            b"\x4C\x8B\x9C\x24\xA8\x00\x00\x00"  # mov r11, [rsp + 0xa8] (a5)
            b"\x4C\x89\x5C\x24\x28"              # mov [rsp + 0x28], r11
            b"\x4C\x8B\x9C\x24\xB0\x00\x00\x00"  # mov r11, [rsp + 0xb0] (a6)
            b"\x4C\x89\x5C\x24\x30"              # mov [rsp + 0x30], r11
            b"\x4C\x8B\x9C\x24\xB8\x00\x00\x00"  # mov r11, [rsp + 0xb8] (a7)
            b"\x4C\x89\x5C\x24\x38"              # mov [rsp + 0x38], r11
        )
    call_rva = thunk_rva + len(head)
    rel32 = target_rva - (call_rva + 5)
    if not (-0x80000000 <= rel32 <= 0x7FFFFFFF):
        raise SystemExit(f"ERROR: .bthnk call rel32 out of ±2 GiB range: 0x{call_rva:x} -> 0x{target_rva:x}")
    if preserve_rax:
        tail = (
            b"\xE8" + struct.pack("<i", rel32) + # call flex_nb_XXXX
            b"\x48\x83\xC4\x40"                  # add rsp, 0x40
            b"\x41\x5B"                          # pop r11
            b"\x41\x5A"                          # pop r10
            b"\x41\x59"                          # pop r9
            b"\x41\x58"                          # pop r8
            b"\x5A"                              # pop rdx
            b"\x59"                              # pop rcx
            b"\x58"                              # pop rax
            b"\xC3"                              # ret
        )
    else:
        tail = (
            b"\xE8" + struct.pack("<i", rel32) + # call flex_nb_XXXX
            b"\x48\x83\xC4\x48"                  # add rsp, 0x48
            b"\x41\x5B"                          # pop r11
            b"\x41\x5A"                          # pop r10
            b"\x41\x59"                          # pop r9
            b"\x41\x58"                          # pop r8
            b"\x5A"                              # pop rdx
            b"\x59"                              # pop rcx
            b"\xC3"                              # ret
        )
    return head + tail


def merge_pe_dropin(
    *,
    base_ntoskrnl: pathlib.Path,
    payload_dll: pathlib.Path,
    selected_entries: list[ManifestEntry],
    out_path: pathlib.Path,
    export_redirect_short: bool = False,
    clear_guard_cf: bool = True,
    keep_orig_pdata: bool = False,
    bpdata_option2: bool = False,
    ltcg_preserve_regs: bool = False,
    ltcg_preserve_rax_rvas: set[int] | None = None,
) -> dict:
    """Merge relocatable payload.dll into base ntoskrnl.exe, patch selected E9 rel32 trampolines,
    merge & sort .pdata and .reloc, write .bmeta, update headers, and recompute PE CheckSum."""
    t0 = time.perf_counter()
    nt_raw = base_ntoskrnl.read_bytes()
    nt_pe = parse_pe(nt_raw)
    pay_raw = payload_dll.read_bytes()
    pay_pe = parse_pe(pay_raw)

    sec_align = nt_pe["sec_align"]
    file_align = nt_pe["file_align"]
    nt_base = nt_pe["image_base"]
    pay_base = pay_pe["image_base"]

    # 1. Strip trailing Authenticode signature (DD[4] SECURITY) cleanly at end of last raw section.
    orig_raw_end = max((s.rptr + s.rsize for s in nt_pe["secs"]), default=nt_pe["size_hdrs"])
    orig_raw_end = align_up(orig_raw_end, file_align)
    out = bytearray(nt_raw[:orig_raw_end])
    if len(out) < orig_raw_end:
        out.extend(b"\x00" * (orig_raw_end - len(out)))

    orig_end_rva = align_up(max(s.va + max(s.vsize, s.rsize) for s in nt_pe["secs"]), sec_align)
    # Win11 26100 MiInitNucleus (BugCheck 0x1A / 0x303030C & 0x303030D) requires:
    #  1) Zero VA gaps between consecutive sections.
    #  2) Any change in (Characteristics & 0xE0000000) MUST start on a 2 MiB (0x200000) boundary.
    #  3) Within a 2 MiB region, once DISCARDABLE (0x02000000) is seen, no non-discardable section may follow.
    # Insert a Microsoft-style uninitialized discardable Pad section up to the next 2 MiB boundary (matching Pad1..Pad4).
    LARGE_PAGE_ALIGN = 0x200000
    pay_start_rva = align_up(orig_end_rva, LARGE_PAGE_ALIGN)

    # 2. Extract payload exports, relocs, and pdata.
    pay_exports = parse_pe_exports(pay_raw, pay_pe)
    for req in REQUIRED_RT_EXPORTS:
        if req not in pay_exports:
            raise SystemExit(f"ERROR: payload.dll missing required runtime export: {req}")
    pay_relocs = parse_pe_relocs(pay_raw, pay_pe)
    pay_pdata = parse_pe_pdata(pay_raw, pay_pe)

    # 3. Select payload sections to append. Drop trailing .edata / .reloc / .pdata if they are at the end;
    #    if any metadata section lies between code/data sections, preserve it so RVA layout has zero gaps!
    drop_names = {".edata", ".reloc", ".pdata"}
    kept_pay_secs: list[SectionInfo] = list(pay_pe["secs"])
    while kept_pay_secs and kept_pay_secs[-1].name in drop_names:
        kept_pay_secs.pop()
    if not kept_pay_secs:
        raise SystemExit("ERROR: payload.dll contains no code/data sections")

    first_pay_rva = kept_pay_secs[0].va
    delta_rva = pay_start_rva - first_pay_rva
    if (delta_rva % LARGE_PAGE_ALIGN) != 0 and (pay_start_rva % LARGE_PAGE_ALIGN) != 0:
        raise SystemExit(f"ERROR: pay_start_rva 0x{pay_start_rva:x} not aligned to 2 MiB")
    if (delta_rva % sec_align) != 0:
        raise SystemExit(f"ERROR: delta_rva 0x{delta_rva:x} not aligned to sec_align 0x{sec_align:x}")

    # Copy each kept payload section into mutable bytearrays (padded to max(rsize, vsize) for reloc edits,
    # keeping initialized raw size aligned to file_align).
    pay_sec_bufs: list[tuple[SectionInfo, bytearray]] = []
    for s in kept_pay_secs:
        raw_slice = pay_raw[s.rptr : s.rptr + s.rsize] if s.rsize > 0 else b""
        buf = bytearray(align_up(len(raw_slice), file_align))
        buf[: len(raw_slice)] = raw_slice
        pay_sec_bufs.append((s, buf))

    def _find_pay_buf(old_rva: int, width: int) -> tuple[bytearray, int] | None:
        for s, buf in pay_sec_bufs:
            if s.va <= old_rva and (old_rva - s.va) + width <= len(buf):
                return buf, old_rva - s.va
        return None

    # 4. Rebase all payload relocations (keeping g_flex_image_base anchored at nt_base + 0!).
    g_base_pay_rva = pay_exports["g_flex_image_base"]
    shifted_pay_relocs: list[tuple[int, int]] = []
    saw_g_base_reloc = False

    for rel_rva, rtype in pay_relocs:
        loc = _find_pay_buf(rel_rva, 8 if rtype == 10 else 4)
        if loc is None:
            # Relocation belongs to a dropped trailing section (.edata/.pdata).
            continue
        buf, off = loc
        new_rel_rva = rel_rva + delta_rva
        if rtype == 10:  # IMAGE_REL_BASED_DIR64
            val = struct.unpack_from("<Q", buf, off)[0]
            target_old_rva = val - pay_base
            if rel_rva == g_base_pay_rva or target_old_rva < first_pay_rva:
                new_val = nt_base + target_old_rva
            else:
                new_val = nt_base + target_old_rva + delta_rva
            struct.pack_into("<Q", buf, off, new_val & 0xFFFFFFFFFFFFFFFF)
            shifted_pay_relocs.append((new_rel_rva, 10))
            if rel_rva == g_base_pay_rva:
                saw_g_base_reloc = True
        elif rtype == 3:  # IMAGE_REL_BASED_HIGHLOW
            val32 = struct.unpack_from("<I", buf, off)[0]
            target_old_rva = val32 - (pay_base & 0xFFFFFFFF)
            new_val32 = (nt_base + target_old_rva + (0 if target_old_rva < first_pay_rva else delta_rva)) & 0xFFFFFFFF
            struct.pack_into("<I", buf, off, new_val32)
            shifted_pay_relocs.append((new_rel_rva, 3))
        else:
            raise SystemExit(f"ERROR: unsupported payload relocation type {rtype} at RVA 0x{rel_rva:x}")

    # Guarantee g_flex_image_base holds nt_base (0x140000000) and has an explicit DIR64 relocation!
    gb_loc = _find_pay_buf(g_base_pay_rva, 8)
    if gb_loc is None:
        raise SystemExit(f"ERROR: g_flex_image_base (RVA 0x{g_base_pay_rva:x}) is not backed by raw data in payload.dll")
    struct.pack_into("<Q", gb_loc[0], gb_loc[1], nt_base)
    if not saw_g_base_reloc:
        shifted_pay_relocs.append((g_base_pay_rva + delta_rva, 10))

    # 5. Shift payload UNWIND_INFO handlers/chains + build merged sorted .pdata!
    orig_pdata = parse_pe_pdata(nt_raw, nt_pe)
    shifted_pay_pdata: list[tuple[int, int, int]] = []
    unwind_visited: set[int] = set()
    for b, e, u in pay_pdata:
        if b < first_pay_rva or e <= b:
            continue
        _adjust_unwind_info_rvas(pay_sec_bufs, u, delta_rva, unwind_visited)
        shifted_pay_pdata.append((b + delta_rva, e + delta_rva, u + delta_rva))

    merged_pdata = sorted(orig_pdata + shifted_pay_pdata, key=lambda x: (x[0], x[1]))
    bpdata_raw = bytearray()
    prev_begin = -1
    for b, e, u in merged_pdata:
        if b < prev_begin or e <= b:
            raise SystemExit(f"ERROR: invalid/unsorted .pdata entry begin=0x{b:x} end=0x{e:x} (prev=0x{prev_begin:x})")
        prev_begin = b
        bpdata_raw += struct.pack("<III", b, e, u)

    # Compute stock Win11 26100 CTXE DD[3] checksum so relocated `.bpdata` matches bit-exactly
    # without patching INIT code or `.rsrc` CTXE (BugCheck 0x13D P1=0x10).
    stock_dd3_sum: int | None = None
    if len(nt_pe["dds"]) > 3 and nt_pe["dds"][3][0] != 0 and nt_pe["dds"][3][1] >= 4:
        orig_dd3_rva, orig_dd3_sz = nt_pe["dds"][3]
        orig_dd3_off = rva_to_off(nt_pe["secs"], orig_dd3_rva, len(nt_raw))
        if orig_dd3_off is not None and orig_dd3_off + orig_dd3_sz <= len(nt_raw) and (orig_dd3_sz % 4) == 0:
            stock_dd3_sum = (orig_dd3_rva + sum(struct.unpack_from(f"<{orig_dd3_sz // 4}I", nt_raw, orig_dd3_off))) & 0xFFFFFFFF

    # 6. Patch 5-byte `E9 rel32` trampolines at original RVAs for selected manifest entries.
    orig_relocs = parse_pe_relocs(nt_raw, nt_pe)
    orig_reloc_bytes: set[int] = set()
    for rva, rt in orig_relocs:
        for x in range(rva, rva + (8 if rt == 10 else 4)):
            orig_reloc_bytes.add(x)
    orig_dvrt_bytes = parse_pe_dvrt_bytes(nt_raw, nt_pe)

    # Record original LoadConfig DVRT pointer (+0xE0/+0xE4) & any LoadConfig relocs we must strip
    # if clear_guard_cf zeros LoadConfig.GuardCFFunctionTable (+0x80).
    orig_dvrt_sec: int | None = None
    orig_dvrt_off: int | None = None
    cleared_reloc_rvas: set[int] = set()
    if len(nt_pe["dds"]) > 10 and nt_pe["dds"][10][0] != 0:
        lc_rva = nt_pe["dds"][10][0]
        lc_off = rva_to_off(nt_pe["secs"], lc_rva, len(out))
        if lc_off is not None:
            if lc_off + 0xE6 <= len(nt_raw):
                orig_dvrt_off = struct.unpack_from("<I", nt_raw, lc_off + 0xE0)[0]
                orig_dvrt_sec = struct.unpack_from("<H", nt_raw, lc_off + 0xE4)[0]
            if clear_guard_cf and lc_off + 0x94 <= len(out):
                # GuardCFFunctionTable (+0x80) is zeroed below; strip its DIR64 base relocation
                # so winload.efi/KASLR never relocates 0 -> (kaslr_base - 0x140000000)!
                cleared_reloc_rvas.add(lc_rva + 0x80)

    orig_relocs_kept = [(r, t) for (r, t) in orig_relocs if r not in cleared_reloc_rvas]
    stripped_guard_relocs = len(orig_relocs) - len(orig_relocs_kept)

    # Optional export table writer for <5-byte functions.
    nt_exports_map: dict[str, tuple[int, int]] = {}
    if export_redirect_short and nt_pe["dds"][0][0] != 0:
        exp_off = rva_to_off(nt_pe["secs"], nt_pe["dds"][0][0], len(out))
        if exp_off is not None:
            num_funcs, num_names, funcs_rva, names_rva, ords_rva = struct.unpack_from("<IIIII", out, exp_off + 20)
            funcs_off = rva_to_off(nt_pe["secs"], funcs_rva, len(out))
            names_off = rva_to_off(nt_pe["secs"], names_rva, len(out))
            ords_off = rva_to_off(nt_pe["secs"], ords_rva, len(out))
            if funcs_off is not None and names_off is not None and ords_off is not None:
                for i in range(num_names):
                    nrva = struct.unpack_from("<I", out, names_off + i * 4)[0]
                    ord_idx = struct.unpack_from("<H", out, ords_off + i * 2)[0]
                    if ord_idx < num_funcs:
                        noff = rva_to_off(nt_pe["secs"], nrva, len(out))
                        if noff is not None:
                            end = out.find(b"\x00", noff)
                            if end != -1:
                                ename = out[noff:end].decode("ascii", errors="ignore")
                                nt_exports_map[ename] = (funcs_off + ord_idx * 4, ord_idx)

    patched_count = 0
    short_redirect_count = 0
    rva_first_blood_fn = 0
    rva_ki_init_boot_structs = 0
    patched_rvas: set[int] = set()
    ltcg_patches: list[tuple[int, int, int, bool]] = []  # (foff, ent_rva, target_new_rva, ent_preserve_rax)

    for ent in selected_entries:
        sym = ent.native_sym if ent.native_sym in pay_exports else ent.export_sym
        if not sym or sym not in pay_exports:
            raise SystemExit(f"ERROR: selected manifest symbol not found in payload.dll: {ent.native_sym or ent.export_sym} (rva=0x{ent.rva:x})")
        target_new_rva = pay_exports[sym] + delta_rva
        if rva_first_blood_fn == 0:
            rva_first_blood_fn = target_new_rva
        if ent.name == "KiInitializeBootStructures" or ent.export_sym == "flex_nt_KiInitializeBootStructures" or ent.native_sym == "flex_nt_KiInitializeBootStructures":
            rva_ki_init_boot_structs = ent.rva

        if ent.size >= 5:
            if ent.rva in patched_rvas:
                continue
            foff = rva_to_off(nt_pe["secs"], ent.rva, len(out))
            if foff is None or foff + 5 > len(out):
                raise SystemExit(f"ERROR: manifest RVA 0x{ent.rva:x} ({ent.name}) does not map to raw bytes in ntoskrnl.exe")
            for b_rva in range(ent.rva, ent.rva + 5):
                if b_rva in orig_reloc_bytes:
                    raise SystemExit(f"ERROR: original .reloc entry overlaps 5-byte trampoline at RVA 0x{ent.rva:x} ({ent.name})")
                if b_rva in orig_dvrt_bytes:
                    raise SystemExit(f"ERROR: Win11 DVRT entry overlaps 5-byte trampoline at RVA 0x{ent.rva:x} ({ent.name})")
            if ltcg_preserve_regs:
                ltcg_patches.append((foff, ent.rva, target_new_rva, bool(ent.preserve_rax)))
            else:
                rel32 = target_new_rva - (ent.rva + 5)
                if not (-0x80000000 <= rel32 <= 0x7FFFFFFF):
                    raise SystemExit(f"ERROR: E9 rel32 out of ±2 GiB range at 0x{ent.rva:x} -> 0x{target_new_rva:x}")
                out[foff : foff + 5] = b"\xE9" + struct.pack("<i", rel32)
            patched_rvas.add(ent.rva)
            patched_count += 1
        elif export_redirect_short and ent.name in nt_exports_map:
            slot_off, _ = nt_exports_map[ent.name]
            struct.pack_into("<I", out, slot_off, target_new_rva)
            short_redirect_count += 1

    # Also locate KiInitializeBootStructures in payload exports if not already captured.
    if rva_ki_init_boot_structs == 0 and "flex_nt_KiInitializeBootStructures" in pay_exports:
        rva_ki_init_boot_structs = pay_exports["flex_nt_KiInitializeBootStructures"] + delta_rva

    # 7. Append Pad5 (if orig_end_rva is not 2 MiB-aligned) + kept payload sections + inter-section PadN
    #    so every RWX transition sits on a 2 MiB boundary with zero VA gaps (MiInitNucleus 0x303030C/0x303030D).
    used_names = {s.name for s in nt_pe["secs"]}
    new_sec_hdrs: list[SectionInfo] = []
    rva_btext = 0
    btext_size = 0
    extra_code_bytes = 0
    extra_idata_bytes = 0
    cur_rva = orig_end_rva

    if pay_start_rva > cur_rva:
        last_orig = nt_pe["secs"][-1]
        pad_rwx = last_orig.chars & 0xE0000000
        pad_disc = last_orig.chars & IMAGE_SCN_MEM_DISCARDABLE
        pad_name = "Pad5"
        pidx = 5
        while pad_name in used_names:
            pidx += 1
            pad_name = f"Pad{pidx}"
        used_names.add(pad_name)
        new_sec_hdrs.append(
            SectionInfo(
                name=pad_name,
                vsize=pay_start_rva - cur_rva,
                va=cur_rva,
                rsize=0,
                rptr=0,
                chars=pad_rwx | pad_disc | 0x00000080,  # IMAGE_SCN_CNT_UNINITIALIZED_DATA
            )
        )
        cur_rva = pay_start_rva

    for s, buf in pay_sec_bufs:
        sec_name = _map_payload_sec_name(s.name, used_names)
        new_va = s.va + delta_rva
        if new_va < cur_rva:
            raise SystemExit(f"ERROR: overlapping payload section {s.name}: 0x{new_va:x} < 0x{cur_rva:x}")
        # Fill any alignment gap between consecutive payload sections with a matching non-discardable Pad section.
        if new_va > cur_rva:
            prev_sh = new_sec_hdrs[-1]
            gp_name = f"BPad{len(new_sec_hdrs)}"[:8]
            while gp_name in used_names:
                gp_name = (gp_name[:6] + "x")[:8]
            used_names.add(gp_name)
            new_sec_hdrs.append(
                SectionInfo(
                    name=gp_name,
                    vsize=new_va - cur_rva,
                    va=cur_rva,
                    rsize=0,
                    rptr=0,
                    chars=(prev_sh.chars & 0xE8000000) | 0x00000080,
                )
            )
            cur_rva = new_va
        fpos = align_up(len(out), file_align)
        if len(out) < fpos:
            out.extend(b"\x00" * (fpos - len(out)))
        raw_sz = len(buf)
        out.extend(buf)
        vsz = max(s.vsize, raw_sz)
        # Mark all hot appended kernel sections MEM_NOT_PAGED (0x08000000) so Mm never pages them at DISPATCH_LEVEL.
        chars = (s.chars & ~IMAGE_SCN_MEM_DISCARDABLE) | IMAGE_SCN_MEM_NOT_PAGED
        if sec_name == ".btext":
            rva_btext = new_va
            btext_size = vsz
        if chars & IMAGE_SCN_CNT_CODE:
            extra_code_bytes += align_up(vsz, sec_align)
        elif chars & IMAGE_SCN_CNT_INITIALIZED_DATA:
            extra_idata_bytes += align_up(vsz, sec_align)
        new_sec_hdrs.append(SectionInfo(name=sec_name, vsize=vsz, va=new_va, rsize=raw_sz, rptr=fpos, chars=chars))
        cur_rva = align_up(new_va + vsz, sec_align)

    # Reserve trailing sorted `.pdata` slots for `.bthnk` stubs + optional 12-byte CTXE checksum sentinel.
    # Under `bpdata_option2=True`, omit the sentinel and NOP Win11 26100's CTXE DD[3] checksum branch
    # (`INIT 0xbf01c2`) so `0xbe40b0`/`0xbf7fd9` only walk real RUNTIME_FUNCTION entries.
    if bpdata_option2 and keep_orig_pdata:
        raise SystemExit("ERROR: --bpdata-option2 cannot be combined with --keep-orig-pdata")
    bthnk_pdata_count = len(ltcg_patches) if (ltcg_preserve_regs and ltcg_patches) else 0
    reserve_ctxe_sentinel = (not keep_orig_pdata) and (not bpdata_option2) and (stock_dd3_sum is not None)
    bpdata_tail_off = len(bpdata_raw)
    if bthnk_pdata_count or reserve_ctxe_sentinel:
        bpdata_raw += b"\x00" * ((bthnk_pdata_count + (1 if reserve_ctxe_sentinel else 0)) * 12)

    # 8. Align `.bpdata` to 2 MiB boundary (with matching Pad if RWX differs from last payload section).
    bpdata_rva = align_up(cur_rva, LARGE_PAGE_ALIGN)
    if bpdata_rva > cur_rva:
        prev_sh = new_sec_hdrs[-1]
        gp_name = f"BPad{len(new_sec_hdrs)}"[:8]
        while gp_name in used_names:
            gp_name = (gp_name[:6] + "p")[:8]
        used_names.add(gp_name)
        new_sec_hdrs.append(
            SectionInfo(
                name=gp_name,
                vsize=bpdata_rva - cur_rva,
                va=cur_rva,
                rsize=0,
                rptr=0,
                chars=(prev_sh.chars & 0xE8000000) | 0x00000080,
            )
        )
        cur_rva = bpdata_rva
    bpdata_fpos = align_up(len(out), file_align)
    if len(out) < bpdata_fpos:
        out.extend(b"\x00" * (bpdata_fpos - len(out)))
    bpdata_padded = bytearray(align_up(len(bpdata_raw), file_align))
    bpdata_padded[: len(bpdata_raw)] = bpdata_raw
    out.extend(bpdata_padded)
    new_sec_hdrs.append(
        SectionInfo(
            name=".bpdata",
            vsize=len(bpdata_raw),
            va=bpdata_rva,
            rsize=len(bpdata_padded),
            rptr=bpdata_fpos,
            chars=IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_NOT_PAGED,
        )
    )
    extra_idata_bytes += align_up(len(bpdata_raw), sec_align)
    cur_rva = align_up(bpdata_rva + len(bpdata_raw), sec_align)

    # 9. Append `.bmeta` (64-byte "NBLD" metadata header + 40-byte shared `.bthnk` UNWIND_INFO v1 structs).
    #    - offset +64 (20 B): preserve_rax=False (SizeOfProlog=14, ALLOC_SMALL 0x48, push r11,r10,r9,r8,rdx,rcx)
    #    - offset +84 (20 B): preserve_rax=True  (SizeOfProlog=15, ALLOC_SMALL 0x40, push r11,r10,r9,r8,rdx,rcx,rax)
    bmeta_rva = cur_rva
    bmeta_fpos = align_up(len(out), file_align)
    if len(out) < bmeta_fpos:
        out.extend(b"\x00" * (bmeta_fpos - len(out)))
    bmeta_payload = bytearray(104)
    struct.pack_into(
        "<IIIIIIIIIII",
        bmeta_payload,
        0,
        NBLD_META_MAGIC,
        NBLD_META_VERSION,
        patched_count + short_redirect_count,
        pay_exports["g_flex_image_base"] + delta_rva,
        pay_exports["g_flex_native_trap_count"] + delta_rva,
        pay_exports["g_flex_native_last_trap_kind"] + delta_rva,
        pay_exports["g_flex_native_p0_hooks"] + delta_rva,
        rva_btext,
        btext_size,
        rva_first_blood_fn,
        rva_ki_init_boot_structs,
    )
    bmeta_uw_no_rax = bmeta_rva + 64
    bmeta_uw_prax = bmeta_rva + 84
    bmeta_payload[64:84] = bytes([1, 14, 7, 0]) + struct.pack(
        "<8H",
        14 | (((8 << 4) | 2) << 8),
        10 | (11 << 8),
        8 | (10 << 8),
        6 | (9 << 8),
        4 | (8 << 8),
        2 | (2 << 8),
        1 | (1 << 8),
        0,
    )
    bmeta_payload[84:104] = bytes([1, 15, 8, 0]) + struct.pack(
        "<8H",
        15 | (((7 << 4) | 2) << 8),
        11 | (11 << 8),
        9 | (10 << 8),
        7 | (9 << 8),
        5 | (8 << 8),
        3 | (2 << 8),
        2 | (1 << 8),
        1 | (0 << 8),
    )
    bmeta_padded = bytearray(file_align)
    bmeta_padded[: len(bmeta_payload)] = bmeta_payload
    out.extend(bmeta_padded)
    new_sec_hdrs.append(
        SectionInfo(
            name=".bmeta",
            vsize=len(bmeta_payload),
            va=bmeta_rva,
            rsize=len(bmeta_padded),
            rptr=bmeta_fpos,
            chars=IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_NOT_PAGED,
        )
    )
    extra_idata_bytes += align_up(len(bmeta_payload), sec_align)
    cur_rva = align_up(bmeta_rva + len(bmeta_payload), sec_align)

    # 9b. Optional 2 MiB-aligned `.bthnk` RX section preserving volatile GPRs (RCX,RDX,R8,R9,R10,R11)
    #     for Win11 /LTCG callers that expect internal leaf callees not to clobber volatile regs.
    if ltcg_preserve_regs and ltcg_patches:
        large_align = 0x200000
        bthnk_rva = align_up(cur_rva, large_align)
        if bthnk_rva > cur_rva:
            gp_name = "BPadT"
            while gp_name in used_names:
                gp_name = (gp_name[:6] + "x")[:8]
            used_names.add(gp_name)
            new_sec_hdrs.append(
                SectionInfo(
                    name=gp_name,
                    vsize=bthnk_rva - cur_rva,
                    va=cur_rva,
                    rsize=0,
                    rptr=0,
                    chars=(new_sec_hdrs[-1].chars & 0xE8000000) | 0x00000080,
                )
            )
            cur_rva = bthnk_rva
        bthnk_raw = bytearray()
        rax_set = ltcg_preserve_rax_rvas or set()
        for stub_idx, (foff, ent_rva, target_new_rva, ent_prax) in enumerate(ltcg_patches):
            use_prax = ent_prax or (ent_rva in rax_set)
            stub_rva = bthnk_rva + len(bthnk_raw)
            stub = _emit_ltcg_thunk(stub_rva, target_new_rva, preserve_rax=use_prax)
            bthnk_raw.extend(stub)
            struct.pack_into(
                "<III",
                out,
                bpdata_fpos + bpdata_tail_off + stub_idx * 12,
                stub_rva,
                stub_rva + len(stub),
                bmeta_uw_prax if use_prax else bmeta_uw_no_rax,
            )
            rel32 = stub_rva - (ent_rva + 5)
            if not (-0x80000000 <= rel32 <= 0x7FFFFFFF):
                raise SystemExit(f"ERROR: E9 rel32 to .bthnk out of ±2 GiB range at 0x{ent_rva:x} -> 0x{stub_rva:x}")
            out[foff : foff + 5] = b"\xE9" + struct.pack("<i", rel32)
        bthnk_fpos = align_up(len(out), file_align)
        if len(out) < bthnk_fpos:
            out.extend(b"\x00" * (bthnk_fpos - len(out)))
        bthnk_padded = bytearray(align_up(len(bthnk_raw), file_align))
        bthnk_padded[: len(bthnk_raw)] = bthnk_raw
        out.extend(bthnk_padded)
        bthnk_chars = IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_NOT_PAGED
        new_sec_hdrs.append(
            SectionInfo(
                name=".bthnk",
                vsize=len(bthnk_raw),
                va=bthnk_rva,
                rsize=len(bthnk_padded),
                rptr=bthnk_fpos,
                chars=bthnk_chars,
            )
        )
        extra_code_bytes += align_up(len(bthnk_raw), sec_align)
        cur_rva = align_up(bthnk_rva + len(bthnk_raw), sec_align)
        breloc_aligned = align_up(cur_rva, large_align)
        if breloc_aligned > cur_rva:
            gp_name = "BPadR"
            while gp_name in used_names:
                gp_name = (gp_name[:6] + "x")[:8]
            used_names.add(gp_name)
            new_sec_hdrs.append(
                SectionInfo(
                    name=gp_name,
                    vsize=breloc_aligned - cur_rva,
                    va=cur_rva,
                    rsize=0,
                    rptr=0,
                    chars=(bthnk_chars & 0xE8000000) | 0x00000080,
                )
            )
            cur_rva = breloc_aligned

    # 10. Append `.breloc` (merged + block-sorted original + shifted payload relocations).
    merged_reloc_bytes = encode_pe_relocs(orig_relocs_kept + shifted_pay_relocs)
    breloc_rva = cur_rva
    breloc_fpos = align_up(len(out), file_align)
    if len(out) < breloc_fpos:
        out.extend(b"\x00" * (breloc_fpos - len(out)))
    breloc_padded = bytearray(align_up(len(merged_reloc_bytes), file_align))
    breloc_padded[: len(merged_reloc_bytes)] = merged_reloc_bytes
    out.extend(breloc_padded)
    new_sec_hdrs.append(
        SectionInfo(
            name=".breloc",
            vsize=len(merged_reloc_bytes),
            va=breloc_rva,
            rsize=len(breloc_padded),
            rptr=breloc_fpos,
            chars=IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_DISCARDABLE,
        )
    )
    extra_idata_bytes += align_up(len(merged_reloc_bytes), sec_align)
    final_size_of_image = align_up(breloc_rva + len(merged_reloc_bytes), sec_align)

    # 10b. Fill trailing 12-byte sorted CTXE DD[3] checksum sentinel inside `.bpdata` (never executed;
    #      BeginAddress lies at discardable `.breloc` tail `final_size_of_image - 4`).
    if reserve_ctxe_sentinel:
        bpdata_byte_len = len(bpdata_raw)
        sent_off = bpdata_fpos + bpdata_byte_len - 12
        prefix_u32_cnt = (bpdata_byte_len - 12) // 4
        cur_dd3_sum = (bpdata_rva + sum(struct.unpack_from(f"<{prefix_u32_cnt}I", out, bpdata_fpos))) & 0xFFFFFFFF
        sent_begin = final_size_of_image - 4
        sent_end = sent_begin + (2 if ((stock_dd3_sum - cur_dd3_sum - sent_begin - (sent_begin + 1)) & 1) else 1)
        sent_unwind = (stock_dd3_sum - cur_dd3_sum - sent_begin - sent_end) & 0xFFFFFFFF
        struct.pack_into("<III", out, sent_off, sent_begin, sent_end, sent_unwind)
        chk_dd3_sum = (bpdata_rva + sum(struct.unpack_from(f"<{bpdata_byte_len // 4}I", out, bpdata_fpos))) & 0xFFFFFFFF
        if chk_dd3_sum != stock_dd3_sum or (sent_unwind & 1) != 0 or not (sent_begin < sent_end <= final_size_of_image):
            raise SystemExit(
                f"ERROR: CTXE DD[3] sentinel mismatch: got=0x{chk_dd3_sum:x} expected=0x{stock_dd3_sum:x} "
                f"(begin=0x{sent_begin:x} end=0x{sent_end:x} unwind=0x{sent_unwind:x})"
            )

    if bpdata_option2:
        # Win11 26100 INIT 0x140bf01bd..0x140bf01c8:
        #   8b 43 04          mov eax, [rbx+4]
        #   3b c8             cmp ecx, eax
        #   0f 85 8a 5e 02 00 jne 0x140c16052   -> 6x NOP
        ctxe_jne_rva = 0xBF01C2
        ctxe_jne_foff = rva_to_off(nt_pe["secs"], ctxe_jne_rva, len(out))
        expected_jne = bytes.fromhex("0f858a5e0200")
        if ctxe_jne_foff is None or bytes(out[ctxe_jne_foff : ctxe_jne_foff + 6]) != expected_jne:
            got_hex = (
                bytes(out[ctxe_jne_foff : ctxe_jne_foff + 6]).hex()
                if ctxe_jne_foff is not None
                else "unmapped"
            )
            raise SystemExit(
                f"ERROR: --bpdata-option2 expected Win11 26100 CTXE jne {expected_jne.hex()} at "
                f"RVA 0x{ctxe_jne_rva:x} (foff={ctxe_jne_foff}), got {got_hex}"
            )
        out[ctxe_jne_foff : ctxe_jne_foff + 6] = b"\x90" * 6

    # 11. Verify free section-header slots in PE header and write updated headers.
    total_nsec = nt_pe["nsec"] + len(new_sec_hdrs)
    sec_end_off = nt_pe["sec_tbl"] + total_nsec * 40
    if sec_end_off > nt_pe["size_hdrs"]:
        raise SystemExit(
            f"ERROR: not enough header space for {total_nsec} sections ({sec_end_off} > SizeOfHeaders {nt_pe['size_hdrs']})"
        )

    # Write new COFF NumberOfSections.
    struct.pack_into("<H", out, nt_pe["e_lfanew"] + 6, total_nsec)
    # Write new section header entries.
    for idx, sh in enumerate(new_sec_hdrs):
        off = nt_pe["sec_tbl"] + (nt_pe["nsec"] + idx) * 40
        name_b = sh.name.encode("ascii")[:8].ljust(8, b"\x00")
        struct.pack_into(
            "<8sIIIIIIHHI",
            out,
            off,
            name_b,
            sh.vsize,
            sh.va,
            sh.rsize,
            sh.rptr,
            0,  # PointerToRelocations
            0,  # PointerToLinenumbers
            0,  # NumberOfRelocations
            0,  # NumberOfLinenumbers
            sh.chars,
        )

    opt = nt_pe["opt"]
    # Update SizeOfCode, SizeOfInitializedData, and SizeOfImage.
    struct.pack_into("<I", out, opt + 4, (nt_pe["size_code"] + extra_code_bytes) & 0xFFFFFFFF)
    struct.pack_into("<I", out, opt + 8, (nt_pe["size_idata"] + extra_idata_bytes) & 0xFFFFFFFF)
    struct.pack_into("<I", out, opt + 56, final_size_of_image)
    # Update DataDirectories: EXCEPTION (3), SECURITY (4 -> 0), BASERELOC (5).
    if not keep_orig_pdata:
        struct.pack_into("<II", out, opt + 112 + 3 * 8, bpdata_rva, len(bpdata_raw))
    struct.pack_into("<II", out, opt + 112 + 4 * 8, 0, 0)
    struct.pack_into("<II", out, opt + 112 + 5 * 8, breloc_rva, len(merged_reloc_bytes))

    # Clear GUARD_CF + FORCE_INTEGRITY in DllCharacteristics and clear CFG bits + GFIDS table/count
    # in LoadConfig while preserving SecurityCookie (+0x58) and DVRT (+0xE0/+0xE4).
    if clear_guard_cf:
        new_dll_chars = nt_pe["dll_chars"] & ~(IMAGE_DLLCHARACTERISTICS_GUARD_CF | IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY)
        struct.pack_into("<H", out, opt + 70, new_dll_chars)
        if len(nt_pe["dds"]) > 10 and nt_pe["dds"][10][0] != 0:
            lc_off = rva_to_off(nt_pe["secs"], nt_pe["dds"][10][0], len(out))
            if lc_off is not None and lc_off + 0x94 <= len(out):
                struct.pack_into("<QQ", out, lc_off + 0x80, 0, 0)  # GuardCFFunctionTable, GuardCFFunctionCount
                old_gf = struct.unpack_from("<I", out, lc_off + 0x90)[0]
                new_gf = old_gf & ~GUARD_CF_CLEAR_MASK
                struct.pack_into("<I", out, lc_off + 0x90, new_gf)

    # Recompute exact 16-bit fold-with-carry PE CheckSum.
    new_csum = pe_checksum(out, opt + 64)
    struct.pack_into("<I", out, opt + 64, new_csum)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(out)
    merge_ms = (time.perf_counter() - t0) * 1000.0

    return {
        "out_bytes": len(out),
        "size_of_image": final_size_of_image,
        "checksum": new_csum,
        "total_sections": total_nsec,
        "patched_e9": patched_count,
        "short_redirects": short_redirect_count,
        "orig_pdata": len(orig_pdata),
        "blood_pdata": len(shifted_pay_pdata),
        "orig_relocs": len(orig_relocs_kept),
        "stripped_guard_relocs": stripped_guard_relocs,
        "blood_relocs": len(shifted_pay_relocs),
        "orig_dvrt_sec": orig_dvrt_sec,
        "orig_dvrt_off": orig_dvrt_off,
        "g_flex_image_base_rva": pay_exports["g_flex_image_base"] + delta_rva,
        "btext_rva": rva_btext,
        "btext_size": btext_size,
        "bmeta_rva": bmeta_rva,
        "bpdata_rva": bpdata_rva,
        "breloc_rva": breloc_rva,
        "merge_ms": merge_ms,
    }


def validate_dropin_pe(out_path: pathlib.Path, info: dict, base_ntoskrnl: pathlib.Path | None = None) -> None:
    """Validate emitted ntoskrnl_blood.exe with llvm-readobj + full WINLOAD_PE_CHECKLIST.md invariants."""
    readobj = north_toolchain.require_tool("llvm-readobj", north_toolchain.find_llvm_readobj(), "set $LLVM_READOBJ")
    raw = out_path.read_bytes()
    pe = parse_pe(raw)
    calc_csum = pe_checksum(raw, pe["opt"] + 64)
    if calc_csum != pe["checksum"]:
        raise SystemExit(f"VALIDATE FAILED: CheckSum mismatch header=0x{pe['checksum']:08x} computed=0x{calc_csum:08x}")

    ro = bbe.run([
        str(readobj),
        "--file-headers",
        "--sections",
        "--coff-exports",
        "--coff-imports",
        "--coff-basereloc",
        str(out_path),
    ]).stdout

    for needle, desc in (
        ("IMAGE_FILE_MACHINE_AMD64", "AMD64 machine"),
        ("IMAGE_SUBSYSTEM_NATIVE", "NATIVE subsystem"),
        ("Magic: 0x20B", "PE32+ magic"),
        ("Name: .btext", ".btext section"),
        ("Name: .bpdata", ".bpdata section"),
        ("Name: .bmeta", ".bmeta section"),
        ("Name: .breloc", ".breloc section"),
    ):
        if needle not in ro:
            raise SystemExit(f"VALIDATE FAILED: missing {desc} ({needle}) in llvm-readobj output")

    import_dlls = {
        m.group(1).strip().lower()
        for m in re.finditer(r"^\s*Name:\s+([^\s]+\.(?:dll|sys))\s*$", ro, re.MULTILINE | re.IGNORECASE)
    }
    if base_ntoskrnl is not None and base_ntoskrnl.is_file():
        base_imp_out = bbe.run([str(readobj), "--coff-imports", str(base_ntoskrnl)]).stdout
        orig_dlls = {
            m.group(1).strip().lower()
            for m in re.finditer(r"^\s*Name:\s+([^\s]+\.(?:dll|sys))\s*$", base_imp_out, re.MULTILINE | re.IGNORECASE)
        }
        missing_dlls = sorted(orig_dlls - import_dlls)
        if missing_dlls:
            raise SystemExit(f"VALIDATE FAILED: missing original kernel import DLL(s): {missing_dlls}")
    else:
        for dll in ("pshed.dll", "bootvid.dll", "kdcom.dll", "ci.dll"):
            if dll not in import_dlls:
                raise SystemExit(f"VALIDATE FAILED: missing original kernel import {dll}")

    export_cnt = ro.count("Export {")
    if export_cnt < 3300:
        raise SystemExit(f"VALIDATE FAILED: expected >= 3300 exports, found {export_cnt}")

    # Verify all WINLOAD_PE_CHECKLIST.md Section 7 structural invariants.
    if pe["dds"][4] != (0, 0):
        raise SystemExit(f"VALIDATE FAILED: DD[4] SECURITY not zeroed: {pe['dds'][4]}")
    if pe["sec_tbl"] + pe["nsec"] * 40 > pe["size_hdrs"]:
        raise SystemExit("VALIDATE FAILED: section table exceeds SizeOfHeaders")
    prev_va = 0
    for s in pe["secs"]:
        if s.va <= prev_va or (s.va % pe["sec_align"]) != 0:
            raise SystemExit(f"VALIDATE FAILED: non-monotonic/unaligned section {s.name} VA=0x{s.va:x}")
        if s.va + s.vsize > pe["size_img"]:
            raise SystemExit(f"VALIDATE FAILED: section {s.name} exceeds SizeOfImage")
        if s.rsize > 0 and ((s.rptr % pe["file_align"]) != 0 or (s.rsize % pe["file_align"]) != 0 or s.rptr + s.rsize > len(raw)):
            raise SystemExit(f"VALIDATE FAILED: section {s.name} raw bounds/alignment invalid")
        if s.name in (".btext", ".brdata", ".bxdata", ".bdata", ".bpdata", ".bmeta") and (s.chars & IMAGE_SCN_MEM_NOT_PAGED) == 0:
            raise SystemExit(f"VALIDATE FAILED: hot appended section {s.name} missing IMAGE_SCN_MEM_NOT_PAGED")
        prev_va = s.va

    # Replicate Win11 26100 MiInitNucleus (0x1A / 0x303030C & 0x303030D) section layout verifier!
    # Pseudo-section 0 is the PE headers at VA 0 with protection READ (0x40000000).
    expected_va = pe["secs"][0].va
    prev_rwx = pe["secs"][0].chars & 0xE0000000
    saw_disc_in_2m = 0
    for s in pe["secs"]:
        if s.va != expected_va:
            raise SystemExit(f"VALIDATE FAILED: VA gap/overlap at {s.name}: VA=0x{s.va:x} expected=0x{expected_va:x}")
        span = max(s.vsize, s.rsize)
        if span == 0:
            raise SystemExit(f"VALIDATE FAILED: zero-span section {s.name}")
        rwx = s.chars & 0xE0000000
        if rwx != prev_rwx:
            if (s.va & 0x1FFFFF) != 0:
                raise SystemExit(
                    f"VALIDATE FAILED: MiInitNucleus 0x303030C at {s.name}: RWX 0x{prev_rwx:x}->0x{rwx:x} "
                    f"at non-2MiB-aligned VA 0x{s.va:x}"
                )
            prev_rwx = rwx
            saw_disc_in_2m = 0
        elif (s.va & 0x1FFFFF) == 0:
            saw_disc_in_2m = 0
        if s.chars & IMAGE_SCN_MEM_DISCARDABLE:
            saw_disc_in_2m = 1
        elif saw_disc_in_2m:
            raise SystemExit(
                f"VALIDATE FAILED: MiInitNucleus 0x303030D at {s.name}: non-discardable section after "
                f"discardable section within same 2 MiB region (VA=0x{s.va:x})"
            )
        expected_va = align_up(s.va + span, pe["sec_align"])

    # Verify g_flex_image_base DIR64 relocation is present in parsed .breloc,
    # and no dangling relocation targets a zeroed LoadConfig.GuardCFFunctionTable (+0x80)!
    relocs = parse_pe_relocs(raw, pe)
    reloc_set = set(relocs)
    gb_rva = info["g_flex_image_base_rva"]
    if (gb_rva, 10) not in reloc_set:
        raise SystemExit(f"VALIDATE FAILED: missing DIR64 relocation for g_flex_image_base at RVA 0x{gb_rva:x}")

    # Verify original DVRT in LoadConfig (+0xE0/+0xE4) matches base_ntoskrnl untouched,
    # and zeroed GuardCFFunctionTable (+0x80) has zero base relocations targeting it.
    if len(pe["dds"]) > 10 and pe["dds"][10][0] != 0:
        lc_rva = pe["dds"][10][0]
        lc_off = rva_to_off(pe["secs"], lc_rva, len(raw))
        if lc_off is not None and lc_off + 0x94 <= len(raw):
            gf_tbl = struct.unpack_from("<Q", raw, lc_off + 0x80)[0]
            if gf_tbl == 0 and any(r == lc_rva + 0x80 for r, _ in relocs):
                raise SystemExit(
                    f"VALIDATE FAILED: dangling relocation on zeroed LoadConfig.GuardCFFunctionTable at RVA 0x{lc_rva + 0x80:x}"
                )
        if lc_off is not None and lc_off + 0xE6 <= len(raw):
            dvrt_off = struct.unpack_from("<I", raw, lc_off + 0xE0)[0]
            dvrt_sec = struct.unpack_from("<H", raw, lc_off + 0xE4)[0]
            exp_dvrt_sec = info.get("orig_dvrt_sec")
            exp_dvrt_off = info.get("orig_dvrt_off")
            if base_ntoskrnl is not None and base_ntoskrnl.is_file():
                b_raw = base_ntoskrnl.read_bytes()
                b_pe = parse_pe(b_raw)
                if len(b_pe["dds"]) > 10 and b_pe["dds"][10][0] != 0:
                    b_lc_off = rva_to_off(b_pe["secs"], b_pe["dds"][10][0], len(b_raw))
                    if b_lc_off is not None and b_lc_off + 0xE6 <= len(b_raw):
                        exp_dvrt_off = struct.unpack_from("<I", b_raw, b_lc_off + 0xE0)[0]
                        exp_dvrt_sec = struct.unpack_from("<H", b_raw, b_lc_off + 0xE4)[0]
            if exp_dvrt_sec is not None and (dvrt_sec != exp_dvrt_sec or dvrt_off != exp_dvrt_off):
                raise SystemExit(
                    f"VALIDATE FAILED: DVRT pointer altered (sec={dvrt_sec} expected {exp_dvrt_sec}, "
                    f"off=0x{dvrt_off:x} expected 0x{exp_dvrt_off:x})"
                )

    # Verify merged .pdata is strictly sorted with zero overlaps!
    pdata = parse_pe_pdata(raw, pe)
    for i in range(1, len(pdata)):
        if pdata[i][0] < pdata[i - 1][0] or pdata[i][0] < pdata[i - 1][1]:
            raise SystemExit(f"VALIDATE FAILED: unsorted/overlapping .pdata at index {i}: 0x{pdata[i][0]:x} vs prev 0x{pdata[i-1][0]:x}..0x{pdata[i-1][1]:x}")

    print(
        f"VALIDATED: {out_path} ({info['out_bytes']:,} B, SizeOfImage=0x{info['size_of_image']:x}) | "
        f"CheckSum=0x{info['checksum']:08x} | sections={info['total_sections']} | "
        f"exports={export_cnt} | patched_e9={info['patched_e9']} | "
        f"pdata={len(pdata)} ({info['orig_pdata']}+{info['blood_pdata']}) sorted | "
        f"relocs={len(relocs)} (g_flex_image_base=0x{gb_rva:x} DIR64 ok) | "
        f"merge={info['merge_ms']:.0f} ms"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Link flex --native-x64 Blood code into drop-in winload.efi-bootable ntoskrnl_blood.exe")
    parser.add_argument("--base-ntoskrnl", type=pathlib.Path, default=DEFAULT_NTOSKRNL, help="Original Win11 ntoskrnl.exe")
    parser.add_argument("--flex-native-dir", type=pathlib.Path, default=None, help="Directory emitted by `flex --native-x64`")
    parser.add_argument("--manifest", type=pathlib.Path, default=None, help="Override path to fear_native_manifest.tsv")
    parser.add_argument("--rt-dir", type=pathlib.Path, default=DEFAULT_RT_DIR, help="Directory containing flex_native_rt.{c,S}")
    parser.add_argument("--extra-c", type=pathlib.Path, action="append", default=[], help="Optional extra C source(s) to compile into payload.dll")
    parser.add_argument("--payload-dll", type=pathlib.Path, default=None, help="Reuse a prebuilt payload.dll (skips compile/link; ultra-fast for bisection)")
    parser.add_argument("--link-all-safe", action="store_true", help="Link all safe=1 manifest symbols into payload.dll even when patching a smaller --blood-range subset (caches payload.dll for instant bisection)")
    parser.add_argument("--blood-all-safe", action="store_true", help="Patch all safe=1 manifest functions (default if no count/range/filter/names given)")
    parser.add_argument("--blood-count", type=int, default=0, help="Patch first N safe=1 manifest functions")
    parser.add_argument("--blood-range", default="", help="Patch slice LO:HI of safe=1 manifest functions (for O(log N) bisection)")
    parser.add_argument("--blood-filter", default="", help="Regex filter over manifest function names/symbols")
    parser.add_argument("--blood-names", default="", help="Comma-separated exact function/symbol names to patch")
    parser.add_argument("--exclude-rvas", type=pathlib.Path, default=None, help="File of hex/dec RVAs to exclude from selection")
    parser.add_argument("--export-redirect-short", action="store_true", help="Also redirect <5-byte safe exports directly in .edata")
    parser.add_argument("--keep-guard-cf", action="store_true", help="Do not clear GUARD_CF / LoadConfig.GuardFlags")
    parser.add_argument("--keep-orig-pdata", action="store_true", help="Keep DD[3] EXCEPTION pointing at original .pdata (avoids Win11 26100 BugCheck 0x13D while still appending sorted .bpdata)")
    parser.add_argument("--bpdata-option2", action="store_true", help="Enable native Win11 26100 .bpdata + .bthnk UNWIND_INFO by omitting the CTXE DD[3] sentinel and NOPing INIT 0xbf01c2")
    parser.add_argument("--ltcg-preserve-regs", action="store_true", help="Wrap E9 -> flex_nb_* through .bthnk stubs preserving RCX/RDX/R8/R9/R10/R11 for Win11 /LTCG callers")
    parser.add_argument("--ltcg-preserve-rax-rvas", type=pathlib.Path, default=None, help="File of hex/dec RVAs whose .bthnk stub should also save/restore RAX")
    parser.add_argument("--build-dir", type=pathlib.Path, default=DEFAULT_BUILD_DIR)
    parser.add_argument("--cache-dir", type=pathlib.Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--out", type=pathlib.Path, required=True, help="Output drop-in ntoskrnl_blood.exe path")
    parser.add_argument("--opt", default="2")
    parser.add_argument("--flex-opt", default="1")
    parser.add_argument("--workers", type=int, default=0)
    parser.add_argument("--no-ir-cache", action="store_true")
    parser.add_argument("--skip-validate", action="store_true")
    args = parser.parse_args()

    t_total = time.perf_counter()
    workers = args.workers if args.workers > 0 else (os.cpu_count() or 8)
    base_ntos = args.base_ntoskrnl.resolve()
    if not base_ntos.is_file():
        raise SystemExit(f"ERROR: base ntoskrnl.exe not found: {base_ntos}")

    manifest_path = args.manifest
    if manifest_path is None and args.flex_native_dir is not None:
        manifest_path = args.flex_native_dir.resolve() / "fear_native_manifest.tsv"
    if manifest_path is None or not manifest_path.is_file():
        raise SystemExit(f"ERROR: fear_native_manifest.tsv not found: {manifest_path}")

    all_entries = parse_native_manifest(manifest_path)
    exclude_rvas = parse_rva_set(args.exclude_rvas)
    selected = select_manifest_entries(
        all_entries,
        blood_names=args.blood_names,
        blood_filter=args.blood_filter,
        blood_range=args.blood_range,
        blood_count=args.blood_count,
        include_short_exports=args.export_redirect_short,
        exclude_rvas=exclude_rvas,
    )
    if not selected and not args.blood_range:
        raise SystemExit(f"ERROR: 0 manifest entries selected from {manifest_path} (total rows={len(all_entries)})")

    if args.payload_dll is not None:
        payload_dll = args.payload_dll.resolve()
        if not payload_dll.is_file():
            raise SystemExit(f"ERROR: --payload-dll not found: {payload_dll}")
    else:
        link_entries = (
            [e for e in all_entries if e.safe == 1 and (e.native_sym or e.export_sym)]
            if args.link_all_safe
            else selected
        )
        export_syms = [e.native_sym or e.export_sym for e in link_entries if (e.native_sym or e.export_sym)]
        # Always include KiInitializeBootStructures if present in manifest.
        for e in all_entries:
            if e.name == "KiInitializeBootStructures" and (e.native_sym or e.export_sym):
                export_syms.append(e.native_sym or e.export_sym)
        args.build_dir.mkdir(parents=True, exist_ok=True)
        payload_dll, _, _ = build_payload_dll(
            flex_native_dir=args.flex_native_dir,
            rt_dir=args.rt_dir.resolve(),
            extra_c_sources=args.extra_c,
            export_syms=export_syms,
            build_dir=args.build_dir.resolve(),
            cache_dir=args.cache_dir.resolve(),
            opt=args.opt,
            flex_opt=args.flex_opt,
            workers=workers,
            no_ir_cache=args.no_ir_cache,
        )

    info = merge_pe_dropin(
        base_ntoskrnl=base_ntos,
        payload_dll=payload_dll,
        selected_entries=selected,
        out_path=args.out.resolve(),
        export_redirect_short=args.export_redirect_short,
        clear_guard_cf=not args.keep_guard_cf,
        keep_orig_pdata=args.keep_orig_pdata,
        bpdata_option2=args.bpdata_option2,
        ltcg_preserve_regs=args.ltcg_preserve_regs,
        ltcg_preserve_rax_rvas=parse_rva_set(args.ltcg_preserve_rax_rvas),
    )
    if not args.skip_validate:
        validate_dropin_pe(args.out.resolve(), info, base_ntoskrnl=base_ntos)

    print(f"[flex-pe-link] DONE in {(time.perf_counter()-t_total)*1000:.0f} ms (selected={len(selected)}/{len(all_entries)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
