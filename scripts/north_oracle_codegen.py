#!/usr/bin/env python3
"""Compile live Windows 10.0.26300 black-box oracle validation-order laws into Blood.

Reads gitignored local evidence JSONs:
  - analysis/evidence/local/win26300_auto_oracle.json (17,952 probes, v1)
  - analysis/evidence/local/win26300_auto_oracle_v2.json (6,104 probes, v2)

Emits:
  - blood/north_exec/oracle_precheck.blood (pure #![no_std] Blood match tables)

Clean-room provenance:
  Evidence class: black-box (observed externally on unmodified Windows 10.0.26300).
  Only emits *pre-handle* error invariants where null, invalid, and wrong_type
  handles all return the exact same error NTSTATUS before ObReferenceObjectByHandle.
  Never short-circuits valid handles so real kernel managers always run for valid calls.
"""

from __future__ import annotations

import collections
import json
import pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
V1_JSON = ROOT / "analysis/evidence/local/win26300_auto_oracle.json"
V2_JSON = ROOT / "analysis/evidence/local/win26300_auto_oracle_v2.json"
OUT_BLOOD = ROOT / "blood/north_exec/oracle_precheck.blood"

# Target APIs for which we emit a compact pre-handle checker function.
TARGET_APIS = [
    ("NtQueryVirtualMemory", "oracle_pre_query_vm"),
    ("NtQueryVolumeInformationFile", "oracle_pre_query_volume_info"),
    ("NtQueryInformationTransactionManager", "oracle_pre_query_tm"),
    ("NtQuerySection", "oracle_pre_query_section"),
    ("NtQueryKey", "oracle_pre_query_key"),
    ("NtQueryObject", "oracle_pre_query_object"),
    ("NtQueryInformationToken", "oracle_pre_query_token"),
    ("NtQueryInformationProcess", "oracle_pre_query_process"),
    ("NtQueryInformationThread", "oracle_pre_query_thread"),
    ("NtAlpcQueryInformation", "oracle_pre_alpc_query"),
    ("NtQueryMutant", "oracle_pre_query_mutant"),
    ("NtQueryValueKey", "oracle_pre_query_value_key"),
]


def fmt_hex(st_int: int) -> str:
    return f"0x{st_int >> 16:04X}_{st_int & 0xFFFF:04X}"


def compress_len_rule(len_to_st: dict[int, int], total_lens_for_cls: int) -> str | None:
    """Return a compact Blood expression returning NTSTATUS (or 0 to continue)."""
    if not len_to_st:
        return None
    all_sts = set(len_to_st.values())
    if len(all_sts) == 1 and len(len_to_st) == total_lens_for_cls:
        st = next(iter(all_sts))
        # Never collapse STATUS_INFO_LENGTH_MISMATCH unconditionally: an unprobed exact ABI size (e.g. 24 B or 48 B) may succeed!
        if st >= 0x8000_0000 and st != 0xC000_0004:
            return fmt_hex(st)

    # Check if all non-zero-excluded lengths return one dominant error status (e.g. 0xC0000004).
    by_st: dict[int, list[int]] = collections.defaultdict(list)
    for bl, st in sorted(len_to_st.items()):
        by_st[st].append(bl)

    # Emit exact length matches for error statuses (safe: never rejects unprobed lengths!).
    conds = []
    # Dominant error first? No, test exact lists for each status != 0.
    for st, bls in sorted(by_st.items(), key=lambda x: (-len(x[1]), x[0])):
        if st < 0x8000_0000:
            continue
        expr = " || ".join(f"buf_len == {b}" for b in sorted(bls))
        conds.append((expr, fmt_hex(st)))

    if not conds:
        return None
    parts = [f"if {expr} {{ {val} }}" for expr, val in conds]
    return " else ".join(parts) + " else { 0 }"


def emit_api_fn(api: str, fn_name: str, records: list) -> tuple[str, int]:
    # Group: cls -> blen -> handle_state -> status_int
    grid: dict[int, dict[int, dict[str, int]]] = collections.defaultdict(
        lambda: collections.defaultdict(dict)
    )
    for rec in records:
        if rec[0] != api:
            continue
        _, hs, cls, blen, st_hex, _ = rec
        grid[int(cls)][int(blen)][hs] = int(st_hex, 16)

    # Keep only (cls, blen) where null == invalid == wrong_type and status is an NTSTATUS error.
    pre_rules: dict[int, dict[int, int]] = collections.defaultdict(dict)
    rule_count = 0
    for cls, bl_map in sorted(grid.items()):
        for blen, hs_map in sorted(bl_map.items()):
            if {"null", "invalid", "wrong_type"}.issubset(hs_map.keys()):
                s0 = hs_map["null"]
                if s0 >= 0x8000_0000 and hs_map["invalid"] == s0 and hs_map["wrong_type"] == s0:
                    pre_rules[cls][blen] = s0
                    rule_count += 1

    # Also detect uniform trailing classes (e.g. cls >= N all returning same unconditional error).
    all_classes = sorted(pre_rules.keys())
    uniform_st: dict[int, int] = {}
    for cls in all_classes:
        bl_map = grid[cls]
        pr = pre_rules[cls]
        if len(pr) == len(bl_map) and len(set(pr.values())) == 1:
            uniform_st[cls] = next(iter(pr.values()))

    # Find largest uniform tail (cls >= tail_start -> tail_st)
    tail_start = None
    tail_st = None
    if all_classes:
        max_cls = max(grid.keys())
        if max_cls in uniform_st:
            cand_st = uniform_st[max_cls]
            cur = max_cls
            while cur >= 0 and cur in grid and uniform_st.get(cur) == cand_st:
                cur -= 1
            if max_cls - cur >= 4:
                tail_start = cur + 1
                tail_st = cand_st

    lines = [
        f"/// Exact pre-handle validation laws for {api} (live Windows 10.0.26300, {rule_count} (class,len) rules).",
        f"pub fn {fn_name}(cls: u64, buf_len: u64) -> u32 {{",
    ]
    if tail_start is not None and tail_st is not None:
        lines.append(f"    if cls >= {tail_start} {{ return {fmt_hex(tail_st)} }}")

    lines.append("    match cls {")
    for cls in all_classes:
        if tail_start is not None and cls >= tail_start:
            continue
        expr = compress_len_rule(pre_rules[cls], len(grid[cls]))
        if expr is not None:
            lines.append(f"        {cls} => {expr}")
    lines.append("        _ => 0")
    lines.append("    }")
    lines.append("}")
    lines.append("")
    return "\n".join(lines), rule_count


def main() -> int:
    v1 = json.loads(V1_JSON.read_text(encoding="utf-8"))
    v2 = json.loads(V2_JSON.read_text(encoding="utf-8"))
    all_recs = v1["records"] + v2["records"]

    out_lines = [
        "// SPDX-License-Identifier: MIT OR Apache-2.0",
        "// AUTO-GENERATED by scripts/north_oracle_codegen.py — do not edit by hand.",
        "// Evidence class: black-box (live Windows 10.0.26300 auto-oracle v1 + v2).",
        "// Encodes ONLY proven pre-handle invariants (null == invalid == wrong_type).",
        "",
        "namespace north_exec",
        "",
    ]

    total_rules = 0
    for api, fn_name in TARGET_APIS:
        body, cnt = emit_api_fn(api, fn_name, all_recs)
        out_lines.append(body)
        total_rules += cnt
        print(f"  {api:38s} -> {fn_name:30s} ({cnt:3d} pre-handle rules)")

    OUT_BLOOD.write_text("\n".join(out_lines), encoding="utf-8")
    print(f"Wrote {OUT_BLOOD} ({total_rules} total pre-handle rules across {len(TARGET_APIS)} APIs)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
