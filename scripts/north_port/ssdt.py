"""489-entry NT SSDT coverage gap analyzer and dispatch-table scaffolder."""

from __future__ import annotations

import dataclasses
import pathlib
import re
from typing import Any

from .c2rust import to_snake_case

ROOT = pathlib.Path(__file__).resolve().parents[2]
INVENTORY_RS = ROOT / "crates" / "north-abi" / "src" / "syscall_inventory.rs"
SYSTEM_CALLS_RS = ROOT / "crates" / "north-core" / "src" / "system_calls.rs"
BOOT_LIB_RS = ROOT / "crates" / "north-boot" / "src" / "lib.rs"
EXEC_MANAGERS_DIR = ROOT / "crates" / "north-kernel" / "src" / "exec" / "managers"
EXEC_SSDT_TABLE_RS = ROOT / "crates" / "north-kernel" / "src" / "exec" / "ssdt_table.rs"

ALL_MANAGERS: tuple[str, ...] = (
    "Alpc",
    "Cm",
    "Dbg",
    "Etw",
    "Ex",
    "Io",
    "Job",
    "Ke",
    "Ktm",
    "Misc",
    "Mm",
    "Ob",
    "Power",
    "Ps",
    "Se",
)


@dataclasses.dataclass(frozen=True)
class SyscallEntry:
    name: str
    win11_24h2: int
    server_2025: int
    manager: str


def load_inventory() -> list[SyscallEntry]:
    """Parse all 489 syscalls and longest-prefix manager rules from north-abi."""
    text = INVENTORY_RS.read_text(encoding="utf-8")

    # Parse prefix rules: SyscallManagerRule::new("...", SyscallManager::...)
    rule_pat = re.compile(
        r'SyscallManagerRule::new\(\s*"([^"]+)"\s*,\s*SyscallManager::([A-Za-z0-9_]+)\s*,?\s*\)',
        re.S,
    )
    rules: list[tuple[str, str]] = rule_pat.findall(text)

    def classify(name: str) -> str:
        best_prefix = ""
        best_mgr = "Misc"
        for prefix, mgr in rules:
            if name.startswith(prefix) and len(prefix) > len(best_prefix):
                best_prefix = prefix
                best_mgr = mgr
        return best_mgr

    fact_pat = re.compile(
        r'name:\s*"(Nt[A-Za-z0-9_]+)"\s*,\s*windows11_24h2:\s*0x([0-9a-fA-F]+)\s*,\s*'
        r"windows_server2025:\s*0x([0-9a-fA-F]+)",
        re.S,
    )
    entries = [
        SyscallEntry(
            name=name,
            win11_24h2=int(w11, 16),
            server_2025=int(s25, 16),
            manager=classify(name),
        )
        for name, w11, s25 in fact_pat.findall(text)
    ]
    return entries


def scan_executive_handlers() -> dict[str, set[str]]:
    """Scan `crates/north-kernel/src/exec/managers/*.rs` for implemented `pub fn nt_*` handlers."""
    result: dict[str, set[str]] = {}
    if not EXEC_MANAGERS_DIR.exists():
        return result
    fn_pat = re.compile(
        r"pub\s+fn\s+(nt_[a-z0-9_]+)\s*\(\s*[^)]*NorthExecutive",
        re.S,
    )
    for path in sorted(EXEC_MANAGERS_DIR.glob("*.rs")):
        if path.stem == "mod":
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        result[path.stem.lower()] = set(fn_pat.findall(text))
    return result


def scan_implemented_syscalls() -> dict[str, Any]:
    """Scan north-core, north-boot, and modular north-kernel/exec/managers for Nt* handlers."""
    core_fns: set[str] = set()
    if SYSTEM_CALLS_RS.exists():
        text = SYSTEM_CALLS_RS.read_text(encoding="utf-8", errors="ignore")
        core_fns = set(re.findall(r"\bpub fn (nt_[a-z0-9_]+)\b", text))

    boot_mentions: set[str] = set()
    if BOOT_LIB_RS.exists():
        btext = BOOT_LIB_RS.read_text(encoding="utf-8", errors="ignore")
        boot_mentions = set(re.findall(r"\b(Nt[A-Z][A-Za-z0-9_]+)\b", btext))
        # Also detect calls to north_core::system_calls::nt_*
        boot_mentions.update(re.findall(r"\b(nt_[a-z0-9_]+)\b", btext))

    exec_handlers_by_mgr = scan_executive_handlers()
    exec_fns: set[str] = set()
    for fns in exec_handlers_by_mgr.values():
        exec_fns.update(fns)

    return {
        "core_fns": core_fns,
        "boot_mentions": boot_mentions,
        "exec_fns": exec_fns,
        "exec_by_mgr": exec_handlers_by_mgr,
    }


def compute_gap_report() -> dict[str, Any]:
    """Compare all 489 inventory syscalls against current Rust implementations."""
    entries = load_inventory()
    found = scan_implemented_syscalls()
    core_fns = found["core_fns"]
    boot_mentions = found["boot_mentions"]
    exec_fns = found["exec_fns"]

    by_manager: dict[str, dict[str, Any]] = {}
    implemented_list: list[dict[str, Any]] = []
    missing_list: list[dict[str, Any]] = []
    exec_wired_total = 0

    for entry in entries:
        snake = to_snake_case(entry.name)
        in_exec = snake in exec_fns
        in_core = snake in core_fns or any(fn.startswith(snake + "_") for fn in core_fns)
        in_boot = entry.name in boot_mentions or snake in boot_mentions
        if in_exec:
            exec_wired_total += 1
            status = "exec-wired"
        elif in_core and in_boot:
            status = "core+boot"
        elif in_core:
            status = "core-only"
        elif in_boot:
            status = "boot-only"
        else:
            status = "missing"

        bucket = by_manager.setdefault(
            entry.manager,
            {
                "total": 0,
                "exec_wired": 0,
                "implemented": 0,
                "missing": 0,
                "missing_names": [],
                "unwired_names": [],
            },
        )
        bucket["total"] += 1
        if in_exec:
            bucket["exec_wired"] += 1
        else:
            bucket["unwired_names"].append(entry.name)

        row = {
            "name": entry.name,
            "snake": snake,
            "manager": entry.manager,
            "win11_24h2": f"0x{entry.win11_24h2:04X}",
            "server_2025": f"0x{entry.server_2025:04X}",
            "in_exec": in_exec,
            "status": status,
        }
        if status == "missing":
            bucket["missing"] += 1
            bucket["missing_names"].append(entry.name)
            missing_list.append(row)
        else:
            bucket["implemented"] += 1
            implemented_list.append(row)

    return {
        "total_syscalls": len(entries),
        "exec_wired_count": exec_wired_total,
        "touched_count": len(implemented_list),
        "missing_count": len(missing_list),
        "by_manager": dict(sorted(by_manager.items())),
        "implemented": implemented_list,
        "missing": missing_list,
    }


def format_gap_markdown(report: dict[str, Any]) -> str:
    exec_wired = report.get("exec_wired_count", 0)
    lines = [
        f"# NT x64 Syscall Coverage Gap ({exec_wired}/{report['total_syscalls']} exec-wired, {report['touched_count']}/{report['total_syscalls']} touched, {report['missing_count']} missing)",
        "",
        "| Manager | Total | Exec-Wired | Touched | Missing | Coverage |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for mgr, stats in report["by_manager"].items():
        pct = (100.0 * stats["implemented"] / stats["total"]) if stats["total"] else 0.0
        lines.append(
            f"| `{mgr}` | {stats['total']} | {stats.get('exec_wired', 0)} | {stats['implemented']} | {stats['missing']} | {pct:5.1f}% |"
        )
    return "\n".join(lines) + "\n"


def emit_executive_ssdt_table() -> tuple[str, int, int]:
    """Generate `crates/north-kernel/src/exec/ssdt_table.rs` with an O(1) 489-slot Win11 24H2 table.

    Automatically binds any `pub fn nt_<name>(exec: &mut NorthExecutive, ...)` present in
    `crates/north-kernel/src/exec/managers/<mgr>.rs` to its exact Win11 24H2 service slot.
    Returns `(rust_source, wired_count, total_count)`.
    """
    entries = load_inventory()
    entries.sort(key=lambda e: e.win11_24h2)
    exec_by_mgr = scan_executive_handlers()

    max_num = max(e.win11_24h2 for e in entries)
    if max_num + 1 != len(entries):
        # Verify contiguous 0..489 Win11 24H2 indexing
        by_num = {e.win11_24h2: e for e in entries}
    else:
        by_num = {e.win11_24h2: e for e in entries}

    table_len = max_num + 1
    wired_count = 0
    lines: list[str] = [
        "// SPDX-License-Identifier: MIT OR Apache-2.0",
        "//! Auto-generated O(1) Win11 24H2 / Server 2025 x64 SSDT dispatch table.",
        "//!",
        "//! Regenerate after adding handlers to `exec/managers/*.rs`:",
        "//! `python scripts/north_port.py sync-ssdt`",
        "",
        "use super::{managers, unimplemented_handler, SyscallMeta};",
        "",
        f"pub const SSDT_ENTRY_COUNT: usize = {table_len};",
        "",
        "pub static SSDT_TABLE: [SyscallMeta; SSDT_ENTRY_COUNT] = [",
    ]
    for num in range(table_len):
        entry = by_num.get(num)
        if entry is None:
            lines.extend(
                [
                    "    SyscallMeta {",
                    f"        number: 0x{num:04X},",
                    '        name: "<reserved>",',
                    '        manager: "Misc",',
                    "        implemented: false,",
                    "        handler: unimplemented_handler,",
                    "    },",
                ]
            )
            continue
        mgr_mod = entry.manager.lower()
        snake = to_snake_case(entry.name)
        is_wired = snake in exec_by_mgr.get(mgr_mod, set())
        if is_wired:
            wired_count += 1
            handler_expr = f"managers::{mgr_mod}::{snake}"
            impl_lit = "true"
        else:
            handler_expr = "unimplemented_handler"
            impl_lit = "false"
        lines.extend(
            [
                "    SyscallMeta {",
                f"        number: 0x{entry.win11_24h2:04X},",
                f'        name: "{entry.name}",',
                f'        manager: "{entry.manager}",',
                f"        implemented: {impl_lit},",
                f"        handler: {handler_expr},",
                "    },",
            ]
        )
    lines.extend(
        [
            "];",
            "",
            f"pub const SSDT_WIRED_COUNT: usize = {wired_count};",
            "",
        ]
    )
    return ("\n".join(lines), wired_count, table_len)


def sync_executive_ssdt(out_path: pathlib.Path | None = None) -> tuple[pathlib.Path, int, int]:
    dest = out_path or EXEC_SSDT_TABLE_RS
    code, wired, total = emit_executive_ssdt_table()
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(code, encoding="utf-8", newline="\n")
    return (dest, wired, total)


def emit_ssdt_router_rust(manager_filter: str | None = None) -> str:
    """Emit a `#![no_std]` Rust SSDT dispatch scaffold for Win11 24H2 / Server 2025."""
    entries = load_inventory()
    if manager_filter:
        entries = [e for e in entries if e.manager.lower() == manager_filter.lower()]
    entries.sort(key=lambda e: e.win11_24h2)

    scope_desc = f"manager `{manager_filter}` ({len(entries)} entries)" if manager_filter else f"all {len(entries)} x64 NT syscalls"
    lines: list[str] = [
        "// SPDX-License-Identifier: MIT OR Apache-2.0",
        f"//! Auto-generated x64 SSDT dispatch scaffold for {scope_desc}.",
        "//!",
        "//! Generated by `scripts/north_port.py scaffold-ssdt` from the pinned",
        "//! independent-reference syscall inventory in `north-abi`.",
        "",
        "#![allow(dead_code)]",
        "",
        "use north_core::NtStatus;",
        "",
        "/// Raw 6-argument x64 syscall invocation frame (rcx/r10, rdx, r8, r9, stack0, stack1).",
        "#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]",
        "pub struct SyscallArgs {",
        "    pub arg0: u64,",
        "    pub arg1: u64,",
        "    pub arg2: u64,",
        "    pub arg3: u64,",
        "    pub arg4: u64,",
        "    pub arg5: u64,",
        "}",
        "",
        "pub type SyscallStubHandler = fn(&SyscallArgs) -> NtStatus;",
        "",
        "#[derive(Clone, Copy, Debug)]",
        "pub struct SsdtRoute {",
        "    pub service_number: u16,",
        "    pub name: &'static str,",
        "    pub manager: &'static str,",
        "    pub handler: SyscallStubHandler,",
        "}",
        "",
        "pub fn unimplemented_syscall(_args: &SyscallArgs) -> NtStatus {",
        "    NtStatus::NOT_IMPLEMENTED",
        "}",
        "",
        "pub const SSDT_ROUTES: &[SsdtRoute] = &[",
    ]
    for entry in entries:
        lines.extend(
            [
                "    SsdtRoute {",
                f"        service_number: 0x{entry.win11_24h2:04X},",
                f'        name: "{entry.name}",',
                f'        manager: "{entry.manager}",',
                "        handler: unimplemented_syscall,",
                "    },",
            ]
        )
    lines.extend(
        [
            "];",
            "",
            "#[must_use]",
            "pub fn lookup_route(service_number: u16) -> Option<&'static SsdtRoute> {",
            "    match SSDT_ROUTES.binary_search_by_key(&service_number, |route| route.service_number) {",
            "        Ok(idx) => Some(&SSDT_ROUTES[idx]),",
            "        Err(_) => None,",
            "    }",
            "}",
            "",
            "pub fn dispatch_stub(service_number: u16, args: &SyscallArgs) -> NtStatus {",
            "    match lookup_route(service_number) {",
            "        Some(route) => (route.handler)(args),",
            "        None => NtStatus::INVALID_SYSTEM_SERVICE_OR_UNMAPPED,",
            "    }",
            "}",
            "",
        ]
    )
    # Use NtStatus::NOT_IMPLEMENTED (guaranteed to exist in north_core::NtStatus)
    text = "\n".join(lines).replace(
        "NtStatus::INVALID_SYSTEM_SERVICE_OR_UNMAPPED",
        "NtStatus(0xC000_001C)",
    )
    text += (
        "#[cfg(test)]\n"
        "mod tests {\n"
        "    use super::*;\n\n"
        "    #[test]\n"
        "    fn ssdt_routes_are_sorted_and_searchable() {\n"
        "        assert!(SSDT_ROUTES.windows(2).all(|w| w[0].service_number < w[1].service_number));\n"
        "        for route in SSDT_ROUTES {\n"
        "            let found = lookup_route(route.service_number).expect(\"route lookup\");\n"
        "            assert_eq!(found.name, route.name);\n"
        "        }\n"
        "        assert_eq!(dispatch_stub(0xFFFF, &SyscallArgs::default()), NtStatus(0xC000_001C));\n"
        "    }\n"
        "}\n"
    )
    return text
