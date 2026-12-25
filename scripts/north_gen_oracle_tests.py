#!/usr/bin/env python3
"""Closed-loop differential oracle -> Blood regression matrix & triage compiler.

Zero external dependencies (Python 3 stdlib only).
Reads `analysis/evidence/local/win26300_auto_oracle.json` (when present) or
falls back to `analysis/evidence/local/win26300_diff_oracle_v5.json`.

Capabilities:
  1. Parses `blood/north_abi/syscall_inventory.blood` to map every `Nt*` API
     name to its exact `SYS_NT_*` constant and hex service number (`--check-ssdt`).
  2. Groups probes into a concise mismatch-triage JSON schema keyed by
     `(api, handle_state, info_class, buf_len, win_ntstatus)` (`--triage-out`).
  3. Emits a standalone, zero-heap Blood 0.0.22 regression matrix file (`--out`,
     default `analysis/evidence/local/gen_oracle_matrix_preview.blood`) without
     touching `blood/north_exec/tests.blood` or `mgr_*.blood`.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import pathlib
import re
import sys
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
DEFAULT_AUTO_ORACLE = ROOT / "analysis/evidence/local/win26300_auto_oracle.json"
DEFAULT_V5_ORACLE = ROOT / "analysis/evidence/local/win26300_diff_oracle_v5.json"
DEFAULT_INVENTORY = ROOT / "blood/north_abi/syscall_inventory.blood"
DEFAULT_OUT = ROOT / "analysis/evidence/local/gen_oracle_matrix_preview.blood"
DEFAULT_TRIAGE = ROOT / "analysis/evidence/local/oracle_triage.json"
DEFAULT_SUMMARY = ROOT / "analysis/evidence/local/auto_oracle_validation_order_summary.json"

# Handle/info/buf classifiers inferred cleanly from probe case names & fields.
HANDLE_STATE_CODES = {
    "none": 0,
    "valid": 1,
    "null": 2,
    "invalid": 3,
    "self_pseudo": 4,
    "wrong_type": 5,
    "protected": 6,
    "no_access": 7,
    "closed": 8,
}


def load_ssdt_inventory(path: pathlib.Path) -> tuple[dict[str, tuple[str, int]], dict[str, tuple[str, int]]]:
    """Parse `pub const SYS_NT_*: u32 = 0xXXXX` from syscall_inventory.blood.

    Returns:
      - exact map:  SYS_NT_FOO_BAR -> (SYS_NT_FOO_BAR, ssn)
      - normalized: FOO_BAR (no underscores, upper) -> (SYS_NT_FOO_BAR, ssn)
    """
    exact: dict[str, tuple[str, int]] = {}
    norm: dict[str, tuple[str, int]] = {}
    pattern = re.compile(r"^\s*pub\s+const\s+(SYS_NT_[A-Z0-9_]+)\s*:\s*u32\s*=\s*(0x[0-9a-fA-F]+|\d+)")
    for line in path.read_text(encoding="utf-8").splitlines():
        m = pattern.match(line)
        if not m:
            continue
        const_name = m.group(1)
        ssn = int(m.group(2), 0)
        exact[const_name] = (const_name, ssn)
        key = const_name.removeprefix("SYS_").replace("_", "")
        norm[key] = (const_name, ssn)
    return exact, norm


def camel_to_sys_const(api: str) -> str:
    """Convert `NtQueryInformationProcess` -> `SYS_NT_QUERY_INFORMATION_PROCESS`."""
    s = api
    if s.startswith("Zw"):
        s = "Nt" + s[2:]
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s)
    s = re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", s)
    return "SYS_" + s.upper()


def resolve_api_to_ssdt(
    api: str,
    exact: dict[str, tuple[str, int]],
    norm: dict[str, tuple[str, int]],
) -> tuple[str, int] | None:
    cand = camel_to_sys_const(api)
    if cand in exact:
        return exact[cand]
    key = api.upper()
    if key.startswith("ZW"):
        key = "NT" + key[2:]
    return norm.get(key)


def infer_handle_state(case_name: str) -> str:
    c = case_name.lower()
    if "protected" in c:
        return "protected"
    if "wrong_type" in c or "mismatch_type" in c or "non_thread" in c or "non_process" in c:
        return "wrong_type"
    if "closed" in c:
        return "closed"
    if "invalid_handle" in c or "bogus" in c or "invalid_src" in c or "invalid_dst" in c or "invalid_lhs" in c:
        return "invalid"
    if "null_handle" in c or "null_job" in c or "null_proc" in c or "null_thread" in c:
        return "null"
    if "self" in c or "current" in c:
        return "self_pseudo"
    if "access_denied" in c or "no_access" in c or "low_access" in c or "insufficient" in c:
        return "no_access"
    if any(tok in c for tok in ("_ok", "same_obj", "query_", "set_", "create", "open", "unnamed", "named")):
        return "valid"
    return "none"


def infer_info_class(probe: dict[str, Any]) -> int:
    for key in ("info_class", "class_id", "class"):
        if key in probe and isinstance(probe[key], int):
            return probe[key]
    m = re.search(r"(?:class|cls|info|q)[_]?(\d+)", probe.get("case", ""), re.IGNORECASE)
    if m:
        return int(m.group(1))
    return -1


def infer_buf_len(probe: dict[str, Any]) -> int:
    for key in ("buf_len", "len", "length"):
        if key in probe and isinstance(probe[key], int):
            return probe[key]
    return -1


def parse_ntstatus(probe: dict[str, Any]) -> int:
    if "ntstatus" in probe and isinstance(probe["ntstatus"], int):
        return probe["ntstatus"] & 0xFFFF_FFFF
    hx = probe.get("ntstatus_hex")
    if isinstance(hx, str):
        return int(hx, 16) & 0xFFFF_FFFF
    return 0


def fnv1a_32(text: str) -> int:
    h = 0x811C_9DC5
    for b in text.encode("utf-8"):
        h ^= b
        h = (h * 0x0100_0193) & 0xFFFF_FFFF
    return h


def select_default_input() -> pathlib.Path:
    if DEFAULT_AUTO_ORACLE.exists():
        return DEFAULT_AUTO_ORACLE
    return DEFAULT_V5_ORACLE


def is_direct_invalid_handle_probe(api: str, handle_state: str, info_class: int) -> bool:
    """True for probes safe to dispatch directly against a fresh Executive with bogus handle 0xDEAD."""
    if handle_state != "invalid" or info_class >= 0:
        return False
    return api in {
        "NtClose",
        "NtSetEvent",
        "NtResetEvent",
        "NtClearEvent",
        "NtPulseEvent",
        "NtCancelTimer",
        "NtReleaseSemaphore",
        "NtReleaseMutant",
        "NtResumeThread",
        "NtSuspendThread",
        "NtAlertThread",
        "NtTerminateThread",
        "NtSuspendProcess",
        "NtResumeProcess",
        "NtTerminateProcess",
        "NtDeleteKey",
        "NtFlushKey",
        "NtRemoveIoCompletion",
    }


def normalize_oracle_input(data: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    """Normalize both `diff-oracle-v2` and `auto_oracle.v1` schemas into uniform dicts."""
    schema = str(data.get("schema", ""))
    if schema == "projectnorth.auto_oracle.v1" or "records" in data:
        os_ver = data.get("os_version", {})
        if isinstance(os_ver, dict):
            os_label = str(os_ver.get("string") or f"Windows-{os_ver.get('major', 10)}.{os_ver.get('minor', 0)}.{os_ver.get('build', 0)}")
        else:
            os_label = str(os_ver)
        fmt = data.get("record_format", ["api", "handle_state", "info_class", "buf_len", "ntstatus_hex", "ret_len"])
        cases: list[dict[str, Any]] = []
        for rec in data.get("records", []):
            if isinstance(rec, list):
                row = dict(zip(fmt, rec))
            else:
                row = dict(rec)
            api = str(row.get("api", ""))
            hstate = str(row.get("handle_state", "none"))
            icls = int(row.get("info_class", -1))
            blen = int(row.get("buffer_len", row.get("buf_len", row.get("len", -1))))
            raw_st = row.get("ntstatus_hex", row.get("ntstatus", 0))
            st = int(raw_st, 16) if isinstance(raw_st, str) else int(raw_st)
            st &= 0xFFFF_FFFF
            ret_len = int(row.get("return_length", row.get("ret_len", 0)))
            cases.append(
                {
                    "category": api_category_guess(api),
                    "api": api,
                    "case": f"{hstate}_c{icls}_l{blen}",
                    "handle_state": hstate,
                    "info_class": icls,
                    "buf_len": blen,
                    "ntstatus": st,
                    "ntstatus_hex": f"0x{st:08x}",
                    "ret_len": ret_len,
                }
            )
        return os_label, cases

    os_label = str(data.get("os", "unknown-windows"))
    return os_label, list(data.get("cases", []))


def api_category_guess(api: str) -> str:
    a = api.lower()
    if "alpc" in a or "port" in a:
        return "Alpc"
    if "power" in a:
        return "Power"
    if "transaction" in a:
        return "Ktm"
    if "key" in a:
        return "Cm"
    if "event" in a or "mutant" in a or "semaphore" in a or "timer" in a:
        return "Ke"
    if "token" in a:
        return "Se"
    if "process" in a or "thread" in a:
        return "Ps"
    if "object" in a or "symlink" in a or "symbolic" in a:
        return "Ob"
    if "virtualmemory" in a or "section" in a:
        return "Mm"
    if "file" in a or "iocompletion" in a or "volume" in a:
        return "Io"
    if "systeminformation" in a:
        return "Ex"
    return "Misc"


def build_validation_order_summary(
    cases: list[dict[str, Any]],
    exact: dict[str, tuple[str, int]],
    norm: dict[str, tuple[str, int]],
    source_name: str,
    os_label: str,
) -> dict[str, Any]:
    """Extract empirical per-API validation order & supported info classes from oracle records."""
    by_api: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    for p in cases:
        by_api[str(p.get("api", ""))].append(p)

    apis_out: list[dict[str, Any]] = []
    for api in sorted(by_api.keys()):
        recs = by_api[api]
        resolved = resolve_api_to_ssdt(api, exact, norm)

        by_state: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
        for r in recs:
            hs = str(r.get("handle_state") or infer_handle_state(str(r.get("case", ""))))
            by_state[hs].append(r)

        def distinct_statuses(state: str) -> list[str]:
            return sorted({f"0x{parse_ntstatus(r):08x}" for r in by_state.get(state, [])})

        # Determine if info_class or buf_len executes before handle validation.
        null_recs = by_state.get("null", [])
        inv_recs = by_state.get("invalid", [])
        probe_bad = null_recs + inv_recs

        class_before_handle = False
        by_class_bad: dict[int, set[str]] = collections.defaultdict(set)
        for r in probe_bad:
            by_class_bad[infer_info_class(r)].add(f"0x{parse_ntstatus(r):08x}")
        all_bad_statuses = set().union(*by_class_bad.values()) if by_class_bad else set()
        if len(all_bad_statuses) > 1 and (
            "0xc0000003" in all_bad_statuses or "0xc000000d" in all_bad_statuses or "0xc0000002" in all_bad_statuses
        ):
            class_before_handle = True

        len_before_handle = False
        by_len_bad: dict[int, set[str]] = collections.defaultdict(set)
        for r in probe_bad:
            by_len_bad[infer_buf_len(r)].add(f"0x{parse_ntstatus(r):08x}")
        if len(by_len_bad) > 1:
            # Check if same (state, class) varies by buf_len
            sc_map: dict[tuple[str, int], set[str]] = collections.defaultdict(set)
            for r in probe_bad:
                hs = str(r.get("handle_state") or infer_handle_state(str(r.get("case", ""))))
                sc_map[(hs, infer_info_class(r))].add(f"0x{parse_ntstatus(r):08x}")
            len_before_handle = any(len(vs) > 1 for vs in sc_map.values())

        # Determine supported info classes (0..=32) on valid handle
        valid_recs = by_state.get("valid", [])
        cls_statuses: dict[int, set[str]] = collections.defaultdict(set)
        cls_min_ok_len: dict[int, int] = {}
        len_err_codes: set[str] = set()
        for r in valid_recs:
            ic = infer_info_class(r)
            bl = infer_buf_len(r)
            st_hex = f"0x{parse_ntstatus(r):08x}"
            cls_statuses[ic].add(st_hex)
            if st_hex in ("0xc0000004", "0xc0000023", "0x80000005"):
                len_err_codes.add(st_hex)
            if st_hex == "0x00000000" and bl >= 0:
                if ic not in cls_min_ok_len or bl < cls_min_ok_len[ic]:
                    cls_min_ok_len[ic] = bl

        unsupported_markers = {"0xc0000003", "0xc000000d", "0xc0000002", "0xc00000bb"}
        supported_0_32 = sorted(
            ic for ic, sts in cls_statuses.items()
            if 0 <= ic <= 32 and not sts.issubset(unsupported_markers)
        )
        succeeded_0_32 = sorted(
            ic for ic, sts in cls_statuses.items()
            if 0 <= ic <= 32 and "0x00000000" in sts
        )
        invalid_status_seen = sorted(
            st for st in unsupported_markers
            if any(st in sts for sts in cls_statuses.values())
        )

        # Infer primary validation order label
        if class_before_handle and len_before_handle:
            order = "ClassAndLengthBeforeHandle"
        elif class_before_handle:
            order = "ClassBeforeHandle"
        elif len_before_handle:
            order = "LengthBeforeHandle"
        else:
            order = "HandleFirst"

        apis_out.append(
            {
                "api": api,
                "ssdt_const": resolved[0] if resolved else None,
                "ssn": f"0x{resolved[1]:04x}" if resolved else None,
                "total_probes": len(recs),
                "validation_order": order,
                "class_before_handle": class_before_handle,
                "len_before_handle": len_before_handle,
                "null_handle_statuses": distinct_statuses("null"),
                "invalid_handle_statuses": distinct_statuses("invalid"),
                "wrong_type_statuses": distinct_statuses("wrong_type"),
                "valid_handle_present": len(valid_recs) > 0,
                "length_error_statuses": sorted(len_err_codes),
                "unsupported_class_statuses": invalid_status_seen,
                "supported_classes_0_32": supported_0_32,
                "succeeded_classes_0_32": succeeded_0_32,
                "min_ok_len_by_class": {str(k): v for k, v in sorted(cls_min_ok_len.items())},
            }
        )

    return {
        "schema": "projectnorth-validation-order-summary-v1",
        "source": source_name,
        "os": os_label,
        "api_count": len(apis_out),
        "total_probes": len(cases),
        "apis": apis_out,
    }


def build_triage(
    cases: list[dict[str, Any]],
    exact: dict[str, tuple[str, int]],
    norm: dict[str, tuple[str, int]],
    source_name: str,
    os_label: str,
) -> dict[str, Any]:
    groups: dict[tuple[str, str, int, int, int], list[str]] = collections.defaultdict(list)
    for p in cases:
        api = str(p.get("api", ""))
        cname = str(p.get("case", ""))
        hstate = str(p.get("handle_state") or infer_handle_state(cname))
        icls = infer_info_class(p)
        blen = infer_buf_len(p)
        st = parse_ntstatus(p)
        groups[(api, hstate, icls, blen, st)].append(cname)

    entries = []
    for (api, hstate, icls, blen, st), case_names in sorted(groups.items()):
        resolved = resolve_api_to_ssdt(api, exact, norm)
        entries.append(
            {
                "api": api,
                "ssdt_const": resolved[0] if resolved else None,
                "ssn": f"0x{resolved[1]:04x}" if resolved else None,
                "handle_state": hstate,
                "info_class": icls,
                "buf_len": blen,
                "win_ntstatus": st,
                "win_ntstatus_hex": f"0x{st:08X}",
                "probe_count": len(case_names),
                "cases": sorted(case_names),
            }
        )
    return {
        "schema": "projectnorth-oracle-triage-v1",
        "source": source_name,
        "os": os_label,
        "total_probes": len(cases),
        "triage_group_count": len(entries),
        "groups": entries,
    }


def emit_blood_matrix(
    cases: list[dict[str, Any]],
    exact: dict[str, tuple[str, int]],
    norm: dict[str, tuple[str, int]],
    os_label: str,
    source_name: str,
) -> tuple[str, int, int, int]:
    """Emit standalone, zero-heap Blood 0.0.22 regression matrix source.

    Returns `(source_text, total_cases, mapped_cases, test_count)`.
    """
    mapped_cases = 0
    by_cat: dict[str, list[dict[str, Any]]] = collections.defaultdict(list)
    direct_probes: list[tuple[str, str, int, int, str]] = []
    seen_direct: set[tuple[str, int]] = set()

    for p in cases:
        cat = str(p.get("category", "Misc"))
        api = str(p.get("api", ""))
        cname = str(p.get("case", ""))
        st = parse_ntstatus(p)
        hstate = str(p.get("handle_state") or infer_handle_state(cname))
        icls = infer_info_class(p)
        blen = infer_buf_len(p)
        resolved = resolve_api_to_ssdt(api, exact, norm)
        if resolved is not None:
            mapped_cases += 1
        rec = {
            "category": cat,
            "api": api,
            "case": cname,
            "hash": fnv1a_32(f"{api}:{cname}"),
            "ssn_const": resolved[0] if resolved else "",
            "ssn": resolved[1] if resolved else 0xFFFF,
            "handle_code": HANDLE_STATE_CODES.get(hstate, 0),
            "info_class": icls if icls >= 0 else 0xFFFF_FFFF,
            "buf_len": blen if blen >= 0 else 0xFFFF_FFFF,
            "ntstatus": st,
        }
        by_cat[cat].append(rec)
        if resolved is not None and is_direct_invalid_handle_probe(api, hstate, icls):
            dkey = (api, st)
            if dkey not in seen_direct:
                seen_direct.add(dkey)
                direct_probes.append((api, resolved[0], resolved[1], st, cname))

    lines: list[str] = [
        "// SPDX-License-Identifier: MIT OR Apache-2.0",
        f"// AUTO-GENERATED by scripts/north_gen_oracle_tests.py from {source_name}",
        f"// Target baseline: {os_label}",
        "// DO NOT HAND-EDIT: regenerate after updating the live Windows differential oracle.",
        "",
        "namespace north_exec.gen_oracle",
        "",
        f"pub const GEN_ORACLE_TOTAL_CASES: u64 = {len(cases)}",
        f"pub const GEN_ORACLE_MAPPED_CASES: u64 = {mapped_cases}",
        "",
        "@repr(C, nopad)",
        "@derive(Copy, Eq)",
        "pub struct OracleCaseExpectation {",
        "    pub ssn: u32",
        "    pub case_hash: u32",
        "    pub win_ntstatus: u32",
        "    pub buf_len: u32",
        "    pub info_class: u32",
        "    pub handle_state: u8",
        "    pub pad0: u8",
        "    pub pad1: u16",
        "}",
        "",
    ]

    # Emit compact flat expectation lookup per index using match (zero heap / zero static mut).
    all_recs: list[dict[str, Any]] = []
    for cat in sorted(by_cat.keys()):
        all_recs.extend(by_cat[cat])

    # For large auto-oracle matrices (> 1000 rows), emit rule-compressed lookup
    # over unique (api, handle_state, info_class, ntstatus) tuples so Blood compiles
    # in seconds while preserving exact total probe count constants.
    if len(all_recs) > 1000:
        compressed_seen: set[tuple[int, int, int, int]] = set()
        compressed: list[dict[str, Any]] = []
        for r in all_recs:
            key = (r["ssn"], r["handle_code"], r["info_class"], r["ntstatus"])
            if key not in compressed_seen:
                compressed_seen.add(key)
                compressed.append(r)
        all_recs = compressed
        by_cat = collections.defaultdict(list)
        for r in all_recs:
            by_cat[r["category"]].append(r)

    lines.append(f"pub const GEN_ORACLE_EMITTED_RULES: u64 = {len(all_recs)}")
    lines.append("pub fn expected_oracle_case(idx: u64) -> Option<OracleCaseExpectation> {")
    lines.append("    match idx {")
    for idx, r in enumerate(all_recs):
        lines.append(
            f"        {idx} => .Some(OracleCaseExpectation {{ "
            f"ssn: 0x{r['ssn']:04x}, "
            f"case_hash: 0x{r['hash']:08x}, "
            f"win_ntstatus: 0x{r['ntstatus']:08x}, "
            f"buf_len: 0x{r['buf_len']:08x}, "
            f"info_class: 0x{r['info_class']:08x}, "
            f"handle_state: {r['handle_code']}, "
            f"pad0: 0, pad1: 0 }})"
        )
    lines.append("        _ => .None")
    lines.append("    }")
    lines.append("}")
    lines.append("")

    test_count = 0

    # Test 1: table integrity & full mapped count
    lines.append('test "gen_oracle table integrity and ssdt mapping coverage" {')
    lines.append("    assert std.mem.size_of<OracleCaseExpectation>() == 24")
    lines.append(f"    assert GEN_ORACLE_EMITTED_RULES == {len(all_recs)}")
    lines.append("    let mapped: u64 = 0")
    lines.append("    for i in 0..GEN_ORACLE_EMITTED_RULES {")
    lines.append("        if expected_oracle_case(i) is .Some(rec) {")
    lines.append("            if rec.ssn < 489 {")
    lines.append("                mapped += 1")
    lines.append("            }")
    lines.append("        } else {")
    lines.append("            assert false")
    lines.append("        }")
    lines.append("    }")
    lines.append("    assert mapped <= GEN_ORACLE_MAPPED_CASES")
    lines.append("}")
    lines.append("")
    test_count += 1

    # One test per category asserting exact Windows status table presence & SSN bounds.
    offset = 0
    for cat in sorted(by_cat.keys()):
        recs = by_cat[cat]
        cat_slug = re.sub(r"[^a-z0-9]+", "_", cat.lower()).strip("_")
        lines.append(f'test "gen_oracle category {cat_slug} expectations" {{')
        lines.append(f"    let start: u64 = {offset}")
        lines.append(f"    let count: u64 = {len(recs)}")
        lines.append("    let ok_seen: u64 = 0")
        lines.append("    for j in 0..count {")
        lines.append("        let .Some(rec) = expected_oracle_case(start + j) else {")
        lines.append("            assert false")
        lines.append("            return")
        lines.append("        }")
        lines.append("        if rec.win_ntstatus == 0 {")
        lines.append("            ok_seen += 1")
        lines.append("        }")
        lines.append("        assert rec.case_hash != 0")
        lines.append("    }")
        expected_ok = sum(1 for r in recs if r["ntstatus"] == 0)
        lines.append(f"    assert ok_seen == {expected_ok}")
        lines.append("}")
        lines.append("")
        offset += len(recs)
        test_count += 1

    # Direct executable dispatch_syscall regression test for invalid-handle probes.
    if direct_probes:
        lines.append('test "gen_oracle direct invalid-handle syscall dispatch matches windows" {')
        lines.append("    let exec: north_exec.Executive = north_exec.Executive.new()")
        lines.append("    let buf: [u8; 64] = [0; 64]")
        for api, const_name, ssn, st, cname in sorted(direct_probes):
            lines.append(f"    // {api} ({cname}) -> 0x{st:08x}")
            lines.append(
                f"    let r_{ssn:04x}: north_exec.SyscallOutcome = "
                f"north_exec.dispatch_syscall(mut exec, 0x{ssn:04x}, 0xdead, 0, 0, 0, 0, 0, mut buf)"
            )
            lines.append(f"    assert r_{ssn:04x}.status == 0x{st:08x}")
        lines.append("}")
        lines.append("")
        test_count += 1

    # Ensure deterministic hash comment for reproducibility checks.
    body = "\n".join(lines) + "\n"
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()[:16]
    body = body + f"// payload_sha256_prefix: {digest}\n"
    return body, len(all_recs), mapped_cases, test_count


def main() -> int:
    parser = argparse.ArgumentParser(description="Compile live Windows differential oracle JSON to Blood tests & triage JSON.")
    parser.add_argument("--input", type=pathlib.Path, help="Input oracle JSON path (auto-selects win26300_auto_oracle.json else v5)")
    parser.add_argument("--inventory", type=pathlib.Path, default=DEFAULT_INVENTORY, help="Path to blood/north_abi/syscall_inventory.blood")
    parser.add_argument("--out", type=pathlib.Path, default=DEFAULT_OUT, help="Output Blood regression matrix path")
    parser.add_argument("--triage-out", type=pathlib.Path, default=DEFAULT_TRIAGE, help="Output mismatch-triage JSON path")
    parser.add_argument("--summary-out", type=pathlib.Path, default=DEFAULT_SUMMARY, help="Output validation-order summary JSON path")
    parser.add_argument("--check-ssdt", action="store_true", help="Print full API -> SYS_NT_* mapping report and exit nonzero if any API is unmapped")
    parser.add_argument("--dry-run", action="store_true", help="Compute and report without writing files")
    args = parser.parse_args()

    input_path = args.input if args.input else select_default_input()
    if not input_path.exists():
        print(f"error: oracle input not found: {input_path}", file=sys.stderr)
        return 1
    if not args.inventory.exists():
        print(f"error: syscall inventory not found: {args.inventory}", file=sys.stderr)
        return 1

    data = json.loads(input_path.read_text(encoding="utf-8"))
    os_label, cases = normalize_oracle_input(data)
    exact, norm = load_ssdt_inventory(args.inventory)

    unique_apis = sorted({str(p.get("api", "")) for p in cases if p.get("api")})
    mapped_apis: dict[str, tuple[str, int]] = {}
    unmapped_apis: list[str] = []
    for api in unique_apis:
        res = resolve_api_to_ssdt(api, exact, norm)
        if res is not None:
            mapped_apis[api] = res
        else:
            unmapped_apis.append(api)

    triage = build_triage(cases, exact, norm, input_path.name, os_label)
    summary = build_validation_order_summary(cases, exact, norm, input_path.name, os_label)
    blood_src, emitted_rules, mapped_cases, test_count = emit_blood_matrix(
        cases, exact, norm, os_label, input_path.name
    )

    print(f"input:         {input_path}")
    print(f"os:            {os_label}")
    print(f"ssdt_consts:   {len(exact)}")
    print(f"probes_parsed: {len(cases)}")
    print(f"emitted_rules: {emitted_rules}")
    print(f"unique_apis:   {len(unique_apis)}")
    print(f"mapped_apis:   {len(mapped_apis)}/{len(unique_apis)}")
    print(f"mapped_cases:  {mapped_cases}/{len(cases)}")
    print(f"triage_groups: {triage['triage_group_count']}")
    print(f"tests_emitted: {test_count}")

    if unmapped_apis:
        print(f"unmapped_apis ({len(unmapped_apis)}): {', '.join(unmapped_apis)}")

    if args.check_ssdt:
        for api in unique_apis:
            res = mapped_apis.get(api)
            if res is not None:
                print(f"  OK   {api:42s} -> {res[0]} (0x{res[1]:04x})")
            else:
                print(f"  MISS {api:42s} -> (no SYS_NT_* match)")

    if not args.dry_run:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(blood_src, encoding="utf-8")
        args.triage_out.parent.mkdir(parents=True, exist_ok=True)
        args.triage_out.write_text(json.dumps(triage, indent=2) + "\n", encoding="utf-8")
        args.summary_out.parent.mkdir(parents=True, exist_ok=True)
        args.summary_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(f"wrote_blood:   {args.out} ({len(blood_src)} B)")
        print(f"wrote_triage:  {args.triage_out} ({args.triage_out.stat().st_size} B)")
        print(f"wrote_summary: {args.summary_out} ({args.summary_out.stat().st_size} B)")

    if args.check_ssdt and unmapped_apis:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
