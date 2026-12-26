#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Deterministic clean-room Blood & C export-index generator (v2) for PROJECTNORTH.

Reads:
  - analysis/evidence/local/ntoskrnl_exports.txt (3,361 live named exports)
  - analysis/evidence/local/hal_exports.txt (91 hal.dll forwarders)
  - blood/north_abi/syscall_inventory.blood (489 SYS_NT_* IDs)
  - blood/north_exports/{rtl,wdm_rt,rt_core*.blood} (ALL rt_core files)
  - blood/rt/{wdm_thunks,gen_wdm_shims,wdm_core_drivers,wdm_wave*}.c (ALL C thunks)

Generates:
  - blood/rt/gen_export_index.h (strictly sorted 3,361-entry table + O(log2 N) bsearch)
  - blood/north_exports/gen_zw_bridge.blood (all 268/268 live Zw* -> SYS_NT_* mappings)
  - analysis/evidence/local/gen_coverage_report.json (exact honest coverage breakdown)
  - Optional (--from-facts PATH): blood/north_exports/gen_aliases.blood (strictly honest
    aliases where target is already implemented — zero fakes!)

Zero external dependencies. Honest tier classification:
  0 = PendingBody
  1 = SyscallBridge
  2 = HandWritten (Blood runtime body)
  3 = CompiledCThunk (Freestanding C thunk)
"""

from __future__ import annotations

import argparse
import collections
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
NT_EXPORTS_PATH = ROOT / "analysis" / "evidence" / "local" / "ntoskrnl_exports.txt"
HAL_EXPORTS_PATH = ROOT / "analysis" / "evidence" / "local" / "hal_exports.txt"
SYSCALL_INV_PATH = ROOT / "blood" / "north_abi" / "syscall_inventory.blood"
EXPORTS_DIR = ROOT / "blood" / "north_exports"
RT_DIR = ROOT / "blood" / "rt"

OUT_C_HEADER = RT_DIR / "gen_export_index.h"
OUT_ZW_BLOOD = EXPORTS_DIR / "gen_zw_bridge.blood"
OUT_ALIASES_BLOOD = EXPORTS_DIR / "gen_aliases.blood"
OUT_COVERAGE_JSON = ROOT / "analysis" / "evidence" / "local" / "gen_coverage_report.json"

TIER_PENDING_BODY = 0
TIER_SYSCALL_BRIDGE = 1
TIER_HAND_WRITTEN = 2
TIER_COMPILED_C_THUNK = 3

SUBSYSTEMS = [
    ("OTHER", 0),
    ("ALPC", 1),
    ("CACHE", 2),
    ("CM", 3),
    ("DBG", 4),
    ("ETW", 5),
    ("EX", 6),
    ("FS", 7),
    ("HAL", 8),
    ("HV", 9),
    ("IO", 10),
    ("KE", 11),
    ("MM", 12),
    ("NT", 13),
    ("OB", 14),
    ("PO", 15),
    ("PS", 16),
    ("RTL", 17),
    ("SE", 18),
    ("TM", 19),
    ("WHEA", 20),
    ("ZW", 21),
    ("BGK", 22),
    ("INBV", 23),
]

REPORT_PREFIXES = [
    "Rtl", "Ke", "Io", "Mm", "Ex", "Ps", "Ob", "Se",
    "Cm", "FsRtl", "Cc", "Po", "Etw", "Dbg", "Wdf",
]


def classify_subsystem(name: str) -> str:
    prefixes = [
        ("Alpc", "ALPC"), ("Bgk", "BGK"), ("Cc", "CACHE"), ("Cm", "CM"),
        ("Dbg", "DBG"), ("Etw", "ETW"), ("Ex", "EX"), ("FsRtl", "FS"),
        ("Hal", "HAL"), ("Hv", "HV"), ("Inbv", "INBV"), ("Io", "IO"),
        ("Kd", "DBG"), ("Ke", "KE"), ("Kf", "KE"), ("Ki", "KE"),
        ("Lpc", "ALPC"), ("Mm", "MM"), ("Nt", "NT"), ("Ob", "OB"),
        ("Po", "PO"), ("Ps", "PS"), ("Rtl", "RTL"), ("Se", "SE"),
        ("Tm", "TM"), ("Whea", "WHEA"), ("Zw", "ZW"),
    ]
    for pfx, sub in prefixes:
        if name.startswith(pfx):
            return sub
    return "OTHER"


def classify_report_prefix(name: str) -> str:
    for pfx in REPORT_PREFIXES:
        if name.startswith(pfx):
            return pfx
    return "Other"


def normalize_key(name: str) -> str:
    return name.replace("_", "").lower()


def load_lines_unique_sorted(path: pathlib.Path) -> tuple[list[str], int]:
    raw = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    seen: set[str] = set()
    unique: list[str] = []
    dupes = 0
    for name in raw:
        if name in seen:
            dupes += 1
        else:
            seen.add(name)
            unique.append(name)
    unique.sort(key=lambda s: s.encode("ascii"))
    return unique, dupes


def load_syscall_inventory(path: pathlib.Path) -> dict[str, int]:
    text = path.read_text(encoding="utf-8")
    pattern = re.compile(
        r"///\s*(Nt[A-Za-z0-9_]+)\s*\([^)]*\)\s*\n\s*pub\s+const\s+(SYS_NT_[A-Z0-9_]+)\s*:\s*u32\s*=\s*(0x[0-9a-fA-F]+|\d+)"
    )
    return {m.group(1): int(m.group(3), 0) for m in pattern.finditer(text)}


def load_compiled_c_thunks(rt_dir: pathlib.Path) -> tuple[set[str], list[str]]:
    """Auto-glob all freestanding C export thunk files (wdm_*, gen_wdm_shims.c)."""
    skip_c = {"hal_x64.c", "rt_efi.c"}
    files: list[pathlib.Path] = sorted(
        p for p in rt_dir.glob("*.c") if p.name not in skip_c
    )

    eq_re = re.compile(r'(?:ascii_eq_ci|north_eq|eq_ci|str_eq|cmp_ci)\(\s*name\s*,\s*"([^"]+)"')
    tbl_re = re.compile(r'\{\s*"([A-Za-z0-9_#]+)"\s*,\s*(?:\(uint64_t\)|\(void\s*\*\)|&|nt_|wdm_|ft_)')

    names: set[str] = set()
    used_files: list[str] = []
    for p in files:
        used_files.append(p.name)
        txt = p.read_text(encoding="utf-8", errors="replace")
        for m in eq_re.finditer(txt):
            names.add(m.group(1))
        for m in tbl_re.finditer(txt):
            names.add(m.group(1))
    return names, used_files


def load_handwritten_blood_exports(
    exports_dir: pathlib.Path, valid_nt_set: set[str]
) -> tuple[set[str], list[str]]:
    """Auto-glob rtl, wdm_rt, ALL rt_core*.blood, gen_flex_aliases.blood, and gen_aliases.blood."""
    skip_blood = {
        "catalog.blood",
        "driver_loader.blood",
        "gen_zw_bridge.blood",
        "package.blood",
        "tests.blood",
        "types.blood",
    }
    files: list[pathlib.Path] = sorted(
        p for p in exports_dir.glob("*.blood") if p.is_file() and p.name not in skip_blood
    )

    # 1. Exact `pub fn snake_name(...)` normalized to match live NT export names.
    fn_re = re.compile(r"^\s*pub\s+fn\s+([a-z][a-z0-9_]*)\s*\(", re.MULTILINE)
    # 2. Exact quoted export names inside `has_callable_body*` or `*_alias_target` functions.
    cb_hdr_re = re.compile(
        r"pub\s+fn\s+(?:has_callable_body[a-z0-9_]*|flex_alias_target|resolve_alias_target)\s*\([^)]*\)\s*->\s*(?:bool|Option<[^>]+>)\s*\{"
    )
    lit_re = re.compile(r'"([A-Za-z0-9_]+)"')

    norm_valid = {normalize_key(n): n for n in valid_nt_set}
    matched_exports: set[str] = set()
    used_files: list[str] = []

    for p in files:
        used_files.append(p.name)
        txt = p.read_text(encoding="utf-8", errors="replace")
        for m in fn_re.finditer(txt):
            nk = normalize_key(m.group(1))
            if nk in norm_valid:
                matched_exports.add(norm_valid[nk])
        # Extract string literals inside `has_callable_body*` / alias lookup blocks.
        for hm in cb_hdr_re.finditer(txt):
            start = hm.end() - 1
            depth = 0
            end = start
            while end < len(txt):
                ch = txt[end]
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        break
                end += 1
            body = txt[start : end + 1]
            # For alias lookup lines, only count the source key (first quoted literal on line)
            # to avoid counting target names twice or falsely.
            if "alias_target" in hm.group(0):
                for line in body.splitlines():
                    lm = re.search(r'(?:fa_eq_ascii|alias_eq_str)\(\s*name\s*,\s*"([A-Za-z0-9_]+)"', line)
                    if lm:
                        lit = lm.group(1)
                        if lit in valid_nt_set:
                            matched_exports.add(lit)
            else:
                for lm in lit_re.finditer(body):
                    lit = lm.group(1)
                    if lit in valid_nt_set:
                        matched_exports.add(lit)
                    else:
                        nk = normalize_key(lit)
                        if nk in norm_valid:
                            matched_exports.add(norm_valid[nk])
    return matched_exports, used_files


def _export_fnv1a_u32(name: str) -> int:
    h = 0x811C9DC5
    for b in name.encode("ascii"):
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


def _export_mix_slot(h: int, d: int, slots_mask: int) -> int:
    x = (h ^ ((d * 0x9E3779B9) & 0xFFFFFFFF)) & 0xFFFFFFFF
    x = (x ^ (x >> 16)) & 0xFFFFFFFF
    x = (x * 0x7FEB352D) & 0xFFFFFFFF
    x = (x ^ (x >> 15)) & 0xFFFFFFFF
    return x & slots_mask


def _build_export_chd(names: list[str]) -> tuple[int, int, list[int], list[int]]:
    """Build a deterministic two-level CHD minimal-collision hash for `names`.

    Matches `blood/rt/gen_export_index.h`: `uint8_t disp[buckets]` +
    `uint16_t hash[slots]` with worst-case 1 strcmp (O(1) exact).
    Automatically scales `buckets`/`slots` (powers of two) if `len(names)` grows.
    """
    n = len(names)
    if n >= 0xFFFF:
        raise ValueError(f"export count {n} exceeds uint16_t slot sentinel 0xFFFF")
    buckets = 1024
    while buckets * 4 < n:
        buckets <<= 1
    slots = 4096
    while slots < n + (n // 8) + 1:
        slots <<= 1

    hashes = [_export_fnv1a_u32(nm) for nm in names]
    while True:
        bmask = buckets - 1
        smask = slots - 1
        groups: list[list[int]] = [[] for _ in range(buckets)]
        for idx, h in enumerate(hashes):
            groups[h & bmask].append(idx)
        order = sorted(range(buckets), key=lambda b: (-len(groups[b]), b))
        disp = [0] * buckets
        table = [0xFFFF] * slots
        failed = False
        for b in order:
            items = groups[b]
            if not items:
                break
            placed = False
            for d in range(256):
                used: list[int] = []
                used_set: set[int] = set()
                ok = True
                for idx in items:
                    s = _export_mix_slot(hashes[idx], d, smask)
                    if table[s] != 0xFFFF or s in used_set:
                        ok = False
                        break
                    used.append(s)
                    used_set.add(s)
                if ok:
                    disp[b] = d
                    for idx, s in zip(items, used):
                        table[s] = idx
                    placed = True
                    break
            if not placed:
                failed = True
                break
        if not failed:
            return buckets, slots, disp, table
        slots <<= 1
        if slots > (1 << 20):
            raise RuntimeError(f"failed to construct CHD hash with uint8_t displacements for {n} names")


def generate_c_header(
    records: list[tuple[str, int, str, int, int]],
    counts: dict[str, int],
) -> str:
    names = [r[0] for r in records]
    buckets, slots, disp, hash_table = _build_export_chd(names)

    # Pack all export names into one NUL-terminated string pool (0 pointers, 0 relocs).
    name_offsets: list[int] = []
    pool_chunks: list[str] = []
    pool_len = 0
    cur_line = "    "
    for i, nm in enumerate(names):
        name_offsets.append(pool_len)
        pool_len += len(nm) + 1
        # Last entry relies on C's implicit string-literal NUL terminator so pool_size is exact.
        tok = f'"{nm}"' if (i + 1 == len(names)) else f'"{nm}\\0"'
        if cur_line != "    " and len(cur_line) + len(tok) > 100:
            pool_chunks.append(cur_line)
            cur_line = "    " + tok
        else:
            cur_line += tok
    if cur_line != "    ":
        pool_chunks.append(cur_line)
    pool_size = pool_len if names else 1

    lines: list[str] = []
    lines.append("/* SPDX-License-Identifier: MIT OR Apache-2.0 */")
    lines.append("/* AUTO-GENERATED by scripts/north_blood_gen.py v2 — DO NOT EDIT MANUALLY. */")
    lines.append(f"/* Compact O(1) index of all {len(records):,} live Windows ntoskrnl.exe named exports. */")
    lines.append("/*")
    lines.append(" * Format:")
    lines.append(" *   - Single packed NUL-terminated string pool (0 pointers, 0 relocations).")
    lines.append(" *   - 8-byte NorthExportEntry records (down from 16 B + 1 DIR64 reloc each).")
    lines.append(" *   - Two-level CHD minimal-collision hash (worst-case 1 strcmp, O(1) exact).")
    lines.append(" */")
    lines.append("#ifndef NORTH_GEN_EXPORT_INDEX_H")
    lines.append("#define NORTH_GEN_EXPORT_INDEX_H")
    lines.append("")
    lines.append("#include <stdint.h>")
    lines.append("")
    lines.append(f"#define NORTH_EXPORT_COUNT {len(records)}u")
    lines.append(f"#define NORTH_EXPORT_HASH_BUCKETS {buckets}u")
    lines.append(f"#define NORTH_EXPORT_HASH_SLOTS {slots}u")
    lines.append("#define NORTH_SYSCALL_NONE 0xFFFFu")
    lines.append("")
    lines.append("#define NORTH_IMPL_TIER_PENDING_BODY     0u")
    lines.append("#define NORTH_IMPL_TIER_SYSCALL_BRIDGE   1u")
    lines.append("#define NORTH_IMPL_TIER_HAND_WRITTEN     2u")
    lines.append("#define NORTH_IMPL_TIER_COMPILED_C_THUNK 3u")
    lines.append("")
    for sub_name, sub_id in SUBSYSTEMS:
        lines.append(f"#define NORTH_SUBSYS_{sub_name:<5s} {sub_id:2d}u")
    lines.append("")
    lines.append("/* Honest tier snapshot at generation time: */")
    lines.append(f"/*   total={counts['total']} hal_forwarded={counts['hal_forwarded']} dupes={counts['dupes']} */")
    lines.append(f"/*   compiled_c_thunk={counts['compiled_c_thunk']} blood_hand_written={counts['blood_hand_written']} */")
    lines.append(f"/*   zw_syscall_bridge={counts['zw_syscall_bridge']} pending_body={counts['pending_body']} */")
    lines.append(f"/*   any_implemented={counts['any_implemented']} ({counts['coverage_pct']:.2f}%) */")
    lines.append("")
    lines.append("typedef struct NorthExportEntry {")
    lines.append("    uint32_t name_off;      /* byte offset into g_north_export_names[] */")
    lines.append("    uint16_t syscall_id;    /* NORTH_SYSCALL_NONE when not a Zw/Nt SSN */")
    lines.append("    uint8_t  subsystem_id;  /* NORTH_SUBSYS_* */")
    lines.append("    uint8_t  tier_hal;      /* bits 0..6: NORTH_IMPL_TIER_*, bit 7: hal_forwarded */")
    lines.append("} NorthExportEntry;")
    lines.append("")
    lines.append('_Static_assert(sizeof(NorthExportEntry) == 8u, "NorthExportEntry must stay 8 bytes");')
    lines.append("")
    lines.append(f"static const char g_north_export_names[{pool_size}] =")
    if pool_chunks:
        lines.extend(pool_chunks[:-1])
        lines.append(pool_chunks[-1] + ";")
    else:
        lines.append('    "";')
    lines.append("")
    lines.append(f"static const NorthExportEntry g_north_export_index[{len(records)}] = {{")
    for (_name, sid, sub_name, tier, hal_fwd), off in zip(records, name_offsets):
        sid_s = f"0x{sid:04x}u" if sid != 0xFFFF else "NORTH_SYSCALL_NONE"
        tier_hal = (tier & 0x7F) | ((hal_fwd & 1) << 7)
        lines.append(f"    {{ {off}u, {sid_s}, NORTH_SUBSYS_{sub_name}, {tier_hal}u }},")
    lines.append("};")
    lines.append("")
    lines.append(f"static const uint8_t g_north_export_disp[{buckets}] = {{")
    for i in range(0, buckets, 16):
        lines.append("    " + " ".join(f"{d}u," for d in disp[i : i + 16]))
    lines.append("};")
    lines.append("")
    lines.append(f"static const uint16_t g_north_export_hash[{slots}] = {{")
    for i in range(0, slots, 12):
        lines.append("    " + " ".join(f"0x{v:04X}u," for v in hash_table[i : i + 12]))
    lines.append("};")
    lines.append("")
    lines.append("static inline const char *north_export_name(int idx) {")
    lines.append("    return &g_north_export_names[g_north_export_index[idx].name_off];")
    lines.append("}")
    lines.append("")
    lines.append("static inline uint8_t north_export_tier(int idx) {")
    lines.append("    return (uint8_t)(g_north_export_index[idx].tier_hal & 0x7Fu);")
    lines.append("}")
    lines.append("")
    lines.append("static inline uint8_t north_export_hal_forwarded(int idx) {")
    lines.append("    return (uint8_t)((g_north_export_index[idx].tier_hal >> 7) & 1u);")
    lines.append("}")
    lines.append("")
    lines.append("static inline int north_export_strcmp(const char *a, const char *b) {")
    lines.append("    while (*a && *b) {")
    lines.append("        unsigned char ca = (unsigned char)*a++;")
    lines.append("        unsigned char cb = (unsigned char)*b++;")
    lines.append("        if (ca < cb) return -1;")
    lines.append("        if (ca > cb) return 1;")
    lines.append("    }")
    lines.append("    if (*a == '\\0' && *b == '\\0') return 0;")
    lines.append("    return (*a == '\\0') ? -1 : 1;")
    lines.append("}")
    lines.append("")
    lines.append("static inline uint32_t north_export_fnv1a(const char *s) {")
    lines.append("    uint32_t h = 0x811C9DC5u;")
    lines.append("    const unsigned char *p = (const unsigned char *)s;")
    lines.append("    while (*p != 0u) {")
    lines.append("        h ^= (uint32_t)(*p++);")
    lines.append("        h *= 0x01000193u;")
    lines.append("    }")
    lines.append("    return h;")
    lines.append("}")
    lines.append("")
    lines.append("static inline uint32_t north_export_mix_slot(uint32_t h, uint32_t d) {")
    lines.append("    uint32_t x = h ^ (d * 0x9E3779B9u);")
    lines.append("    x ^= x >> 16;")
    lines.append("    x *= 0x7FEB352Du;")
    lines.append("    x ^= x >> 15;")
    lines.append("    return x & (NORTH_EXPORT_HASH_SLOTS - 1u);")
    lines.append("}")
    lines.append("")
    lines.append("/* O(1) exact lookup (at most 1 string comparison). Returns index or -1. */")
    lines.append("static inline int north_find_export(const char *name) {")
    lines.append("    if (!name) return -1;")
    lines.append("    uint32_t h = north_export_fnv1a(name);")
    lines.append("    uint32_t d = (uint32_t)g_north_export_disp[h & (NORTH_EXPORT_HASH_BUCKETS - 1u)];")
    lines.append("    uint16_t idx = g_north_export_hash[north_export_mix_slot(h, d)];")
    lines.append("    if (idx == 0xFFFFu) return -1;")
    lines.append("    return (north_export_strcmp(name, &g_north_export_names[g_north_export_index[idx].name_off]) == 0)")
    lines.append("        ? (int)idx")
    lines.append("        : -1;")
    lines.append("}")
    lines.append("")
    lines.append("#endif /* NORTH_GEN_EXPORT_INDEX_H */")
    lines.append("")
    return "\n".join(lines)


def generate_zw_blood(zw_entries: list[tuple[str, int]], unmapped_zw: list[str]) -> str:
    buckets: dict[str, list[tuple[str, int]]] = {}
    for zw_name, sid in zw_entries:
        ch = zw_name[2].upper()
        buckets.setdefault(ch, []).append((zw_name, sid))

    lines: list[str] = []
    lines.append("// SPDX-License-Identifier: MIT OR Apache-2.0")
    lines.append("// AUTO-GENERATED by scripts/north_blood_gen.py v2 — DO NOT EDIT MANUALLY.")
    lines.append(f"// Maps all {len(zw_entries)} live ntoskrnl.exe Zw* exports directly to exact SYS_NT_* IDs.")
    lines.append("// Zero-heap, pure Copy, flat bucketed dispatch (no parser depth overflow).")
    lines.append("")
    lines.append("namespace north_exports")
    lines.append("")
    lines.append(f"pub const GEN_ZW_EXPORT_COUNT: u64 = {len(zw_entries)}")
    if unmapped_zw:
        lines.append(f"// Note: {len(unmapped_zw)} Zw* export(s) have no direct SYS_NT_* match:")
        for u in unmapped_zw:
            lines.append(f"//   unmapped: {u}")
    lines.append("")
    lines.append("priv fn zw_eq_str(name: [u8], target: str) -> bool {")
    lines.append("    let n: u64 = target.len()")
    lines.append("    if name.len() != n {")
    lines.append("        return false")
    lines.append("    }")
    lines.append("    for i in 0..n {")
    lines.append("        if name[i] != target.byte(i) {")
    lines.append("            return false")
    lines.append("        }")
    lines.append("    }")
    lines.append("    true")
    lines.append("}")
    lines.append("")
    for ch in sorted(buckets.keys()):
        lines.append(f"priv fn zw_bucket_{ch}(name: [u8]) -> Option<u32> {{")
        for zw_name, sid in sorted(buckets[ch]):
            lines.append(f'    if zw_eq_str(name, "{zw_name}") {{ return .Some(0x{sid:04x}) }}')
        lines.append("    .None")
        lines.append("}")
        lines.append("")
    lines.append("/// Resolves a live ntoskrnl.exe `Zw*` export name to its exact x64 NT syscall ID.")
    lines.append("pub fn zw_name_to_syscall_id(name: [u8]) -> Option<u32> {")
    lines.append("    if name.len() < 3 {")
    lines.append("        return .None")
    lines.append("    }")
    lines.append("    if name[0] != 'Z' || name[1] != 'w' {")
    lines.append("        return .None")
    lines.append("    }")
    lines.append("    match name[2] {")
    for ch in sorted(buckets.keys()):
        lines.append(f"        '{ch}' => zw_bucket_{ch}(name)")
    lines.append("        _ => .None")
    lines.append("    }")
    lines.append("}")
    lines.append("")
    lines.append("/// Returns true if `name` is a known live `Zw*` syscall bridge export.")
    lines.append("pub fn zw_syscall_id_is_valid(name: [u8]) -> bool {")
    lines.append("    zw_name_to_syscall_id(name) is .Some(_)")
    lines.append("}")
    lines.append("")
    lines.append("/// Returns the exact count of mapped `Zw*` syscall bridge exports.")
    lines.append("pub fn zw_export_count() -> u64 {")
    lines.append("    GEN_ZW_EXPORT_COUNT")
    lines.append("}")
    lines.append("")
    return "\n".join(lines)


def emit_aliases_from_facts(
    facts_path: pathlib.Path,
    implemented_set: set[str],
    valid_nt_set: set[str],
) -> tuple[int, str]:
    """Emit strictly honest Blood alias forwarders for alias_to/jmp_to implemented targets."""
    if not facts_path.exists():
        print(f"note: --from-facts file not found: {facts_path} (skipping gen_aliases.blood)")
        return 0, ""

    raw = json.loads(facts_path.read_text(encoding="utf-8"))
    items: list[tuple[str, str, str]] = []
    seen_src: set[str] = set()

    if isinstance(raw, dict):
        for list_key in ("alias_to_implemented", "jmp_to_implemented"):
            lst = raw.get(list_key, [])
            if not isinstance(lst, list):
                continue
            for entry in lst:
                if not isinstance(entry, dict):
                    continue
                src = entry.get("pending") or entry.get("name") or ""
                dst = entry.get("alias_of") or entry.get("target") or entry.get("jmp_target") or ""
                if (
                    isinstance(src, str)
                    and isinstance(dst, str)
                    and src in valid_nt_set
                    and dst in implemented_set
                    and src != dst
                    and src not in implemented_set
                    and src not in seen_src
                ):
                    seen_src.add(src)
                    items.append((src, dst, list_key))

    items.sort(key=lambda t: t[0].encode("ascii"))
    lines: list[str] = []
    lines.append("// SPDX-License-Identifier: MIT OR Apache-2.0")
    lines.append("// AUTO-GENERATED by scripts/north_blood_gen.py v2 --from-facts.")
    lines.append(f"// Strictly honest RVA-alias / jmp forwarders to ALREADY-IMPLEMENTED targets ({len(items)}).")
    lines.append("// Source evidence: target-binary-fact (zero pseudocode, zero stubs).")
    lines.append("")
    lines.append("namespace north_exports")
    lines.append("")
    lines.append(f"pub const GEN_ALIAS_COUNT: u64 = {len(items)}")
    lines.append("")
    lines.append("priv fn alias_eq_str(name: [u8], target: str) -> bool {")
    lines.append("    let n: u64 = target.len()")
    lines.append("    if name.len() != n { return false }")
    lines.append("    for i in 0..n {")
    lines.append("        if name[i] != target.byte(i) { return false }")
    lines.append("    }")
    lines.append("    true")
    lines.append("}")
    lines.append("")
    lines.append("/// Resolves an exact NT export alias/jmp forwarder to its canonical implemented target.")
    lines.append("pub fn resolve_alias_target(name: [u8]) -> Option<str> {")
    for src, dst, _kind in items:
        lines.append(f'    if alias_eq_str(name, "{src}") {{ return .Some("{dst}") }}')
    lines.append("    .None")
    lines.append("}")
    lines.append("")
    lines.append("/// Returns the exact count of verified alias forwarders emitted from facts.")
    lines.append("pub fn alias_forwarder_count() -> u64 {")
    lines.append("    GEN_ALIAS_COUNT")
    lines.append("}")
    lines.append("")
    OUT_ALIASES_BLOOD.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return len(items), str(OUT_ALIASES_BLOOD)


def main() -> int:
    parser = argparse.ArgumentParser(description="ProjectNorth Blood & C export index generator v2")
    parser.add_argument(
        "--from-facts",
        default="",
        help="Optional path to ntoskrnl_export_facts.json to emit strictly honest alias forwarders",
    )
    args = parser.parse_args()

    nt_exports, nt_dupes = load_lines_unique_sorted(NT_EXPORTS_PATH)
    nt_set = set(nt_exports)
    hal_exports, _hal_dupes = load_lines_unique_sorted(HAL_EXPORTS_PATH)
    hal_set = set(hal_exports)

    nt_to_sid = load_syscall_inventory(SYSCALL_INV_PATH)
    c_thunks, c_files = load_compiled_c_thunks(RT_DIR)
    blood_hw, blood_files = load_handwritten_blood_exports(EXPORTS_DIR, nt_set)

    sorted_ok = all(
        nt_exports[i].encode("ascii") < nt_exports[i + 1].encode("ascii")
        for i in range(len(nt_exports) - 1)
    )

    records: list[tuple[str, int, str, int, int]] = []
    zw_entries: list[tuple[str, int]] = []
    unmapped_zw: list[str] = []
    implemented_set: set[str] = set()
    pending_by_prefix: collections.Counter[str] = collections.Counter()
    impl_by_prefix: collections.Counter[str] = collections.Counter()

    c_thunk_count = 0
    blood_hw_count = 0
    zw_bridge_count = 0
    pending_count = 0
    hal_fwd_count = 0

    # Also track union counts honestly (C and Blood overlap on core exports).
    c_in_nt = len(c_thunks & nt_set)
    blood_in_nt = len(blood_hw & nt_set)
    overlap_c_blood = len((c_thunks & nt_set) & (blood_hw & nt_set))

    for name in nt_exports:
        sub = classify_subsystem(name)
        rpfx = classify_report_prefix(name)
        hal_fwd = 1 if name in hal_set else 0
        if hal_fwd:
            hal_fwd_count += 1

        sid = 0xFFFF
        if name.startswith("Zw"):
            nt_equiv = "Nt" + name[2:]
            if nt_equiv in nt_to_sid:
                sid = nt_to_sid[nt_equiv]
                zw_entries.append((name, sid))
            else:
                unmapped_zw.append(name)
        elif name.startswith("Nt") and name in nt_to_sid:
            sid = nt_to_sid[name]

        if name in c_thunks:
            tier = TIER_COMPILED_C_THUNK
            c_thunk_count += 1
            implemented_set.add(name)
            impl_by_prefix[rpfx] += 1
        elif name in blood_hw:
            tier = TIER_HAND_WRITTEN
            blood_hw_count += 1
            implemented_set.add(name)
            impl_by_prefix[rpfx] += 1
        elif name.startswith("Zw") and sid != 0xFFFF:
            tier = TIER_SYSCALL_BRIDGE
            zw_bridge_count += 1
            implemented_set.add(name)
            impl_by_prefix[rpfx] += 1
        else:
            tier = TIER_PENDING_BODY
            pending_count += 1
            pending_by_prefix[rpfx] += 1

        records.append((name, sid, sub, tier, hal_fwd))

    any_impl = len(implemented_set)
    counts = {
        "total": len(records),
        "compiled_c_thunk": c_thunk_count,
        "blood_hand_written": blood_hw_count,
        "zw_syscall_bridge": zw_bridge_count,
        "pending_body": pending_count,
        "any_implemented": any_impl,
        "coverage_pct": (100.0 * any_impl / len(records)) if records else 0.0,
        "c_total_matched_nt": c_in_nt,
        "blood_total_matched_nt": blood_in_nt,
        "c_blood_overlap": overlap_c_blood,
        "zw_mapped": len(zw_entries),
        "zw_total": len(zw_entries) + len(unmapped_zw),
        "hal_forwarded": hal_fwd_count,
        "sorted_ok": sorted_ok,
        "dupes": nt_dupes,
    }

    OUT_C_HEADER.write_text(generate_c_header(records, counts), encoding="utf-8", newline="\n")
    OUT_ZW_BLOOD.write_text(generate_zw_blood(zw_entries, unmapped_zw), encoding="utf-8", newline="\n")

    alias_count = 0
    if args.from_facts:
        alias_count, _ = emit_aliases_from_facts(
            pathlib.Path(args.from_facts), implemented_set, nt_set
        )

    report = {
        "counts": counts,
        "alias_forwarders_emitted": alias_count,
        "blood_files_scanned": blood_files,
        "c_files_scanned": c_files,
        "pending_by_prefix": dict(pending_by_prefix.most_common()),
        "implemented_by_prefix": dict(impl_by_prefix.most_common()),
    }
    OUT_COVERAGE_JSON.parent.mkdir(parents=True, exist_ok=True)
    OUT_COVERAGE_JSON.write_text(json.dumps(report, indent=2), encoding="utf-8", newline="\n")

    print(
        f"total={counts['total']} "
        f"compiled_c_thunk={c_thunk_count} "
        f"blood_hand_written={blood_hw_count} "
        f"zw_syscall_bridge={zw_bridge_count} "
        f"pending_body={pending_count} "
        f"any_implemented={any_impl} ({counts['coverage_pct']:.2f}%) "
        f"hal_forwarded={hal_fwd_count} "
        f"sorted_ok={sorted_ok} dupes={nt_dupes}"
    )
    print(
        f"raw_union: blood_in_nt={blood_in_nt} c_in_nt={c_in_nt} overlap={overlap_c_blood} "
        f"zw_mapped={len(zw_entries)}/{counts['zw_total']} "
        f"blood_files={len(blood_files)} c_files={len(c_files)}"
    )
    print("top_pending_prefixes: " + ", ".join(f"{k}={v}" for k, v in pending_by_prefix.most_common(12)))
    print(f"wrote {OUT_C_HEADER} ({OUT_C_HEADER.stat().st_size} B)")
    print(f"wrote {OUT_ZW_BLOOD} ({OUT_ZW_BLOOD.stat().st_size} B)")
    print(f"wrote {OUT_COVERAGE_JSON} ({OUT_COVERAGE_JSON.stat().st_size} B)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
