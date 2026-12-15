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


def scan_implemented_syscalls() -> dict[str, set[str]]:
    """Scan north-core and north-boot for implemented Nt* function stems."""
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

    return {"core_fns": core_fns, "boot_mentions": boot_mentions}


def compute_gap_report() -> dict[str, Any]:
    """Compare all 489 inventory syscalls against current Rust implementations."""
    entries = load_inventory()
    found = scan_implemented_syscalls()
    core_fns = found["core_fns"]
    boot_mentions = found["boot_mentions"]

    by_manager: dict[str, dict[str, Any]] = {}
    implemented_list: list[dict[str, Any]] = []
    missing_list: list[dict[str, Any]] = []

    for entry in entries:
        snake = to_snake_case(entry.name)
        in_core = snake in core_fns or any(fn.startswith(snake + "_") for fn in core_fns)
        in_boot = entry.name in boot_mentions or snake in boot_mentions
        status = "core+boot" if (in_core and in_boot) else ("core-only" if in_core else ("boot-only" if in_boot else "missing"))

        bucket = by_manager.setdefault(
            entry.manager,
            {"total": 0, "implemented": 0, "missing": 0, "missing_names": []},
        )
        bucket["total"] += 1
        row = {
            "name": entry.name,
            "manager": entry.manager,
            "win11_24h2": f"0x{entry.win11_24h2:04X}",
            "server_2025": f"0x{entry.server_2025:04X}",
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
        "touched_count": len(implemented_list),
        "missing_count": len(missing_list),
        "by_manager": dict(sorted(by_manager.items())),
        "implemented": implemented_list,
        "missing": missing_list,
    }


def format_gap_markdown(report: dict[str, Any]) -> str:
    lines = [
        f"# NT x64 Syscall Coverage Gap ({report['touched_count']}/{report['total_syscalls']} touched, {report['missing_count']} missing)",
        "",
        "| Manager | Total | Touched | Missing | Coverage |",
        "|---|---:|---:|---:|---:|",
    ]
    for mgr, stats in report["by_manager"].items():
        pct = (100.0 * stats["implemented"] / stats["total"]) if stats["total"] else 0.0
        lines.append(
            f"| `{mgr}` | {stats['total']} | {stats['implemented']} | {stats['missing']} | {pct:5.1f}% |"
        )
    return "\n".join(lines) + "\n"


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
