#!/usr/bin/env python3
"""PROJECTNORTH Hydrogen Swarm Factory — conflict-free 15-way parallel porting orchestrator.

Turns the 489-entry Win11 24H2 / Server 2025 NT SSDT into 15 completely disjoint,
zero-conflict Hydrogen agent workpacks — one per NT manager file under
`crates/north-kernel/src/exec/managers/<mgr>.rs`.

Each Hydrogen agent:
  1. Edits ONLY its ~150-line manager file (never 20k-line monoliths);
  2. Runs `python scripts/north_port.py sync-ssdt` to auto-bind handlers into the
     O(1) 489-entry `NorthExecutive` SSDT table;
  3. Verifies in <2s with `north-kernel` unit tests + live Windows `ntdll.dll`
     differential oracle (`python scripts/north_port.py oracle --manager <Mgr>`).

Commands:
  status                         Live 15-manager SSDT wiring & wave dashboard
  plan [--json]                  Conflict-free wave plan across all 15 managers
  mission --manager <M>          Print one compact Hydrogen agent mission prompt
  emit-all [--out DIR]           Write all 15 mission packs to disk (default: target/hydrogen-missions)
  verify [--manager <M>]         Run sync-ssdt + north-kernel tests + live Windows oracle + repo validator
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import subprocess
import sys
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from north_port import ssdt  # noqa: E402
from north_port.c2rust import to_snake_case  # noqa: E402

WAVES: dict[int, tuple[str, list[str]]] = {
    1: (
        "Wave 1 — Boot-Critical Executive Core (8 parallel agents)",
        ["Ob", "Ke", "Ps", "Mm", "Io", "Cm", "Se", "Ex"],
    ),
    2: (
        "Wave 2 — IPC, Debugging & Job Sandboxing (3 parallel agents)",
        ["Alpc", "Dbg", "Job"],
    ),
    3: (
        "Wave 3 — Platform, Tracing, Transactions & Misc (4 parallel agents)",
        ["Power", "Etw", "Ktm", "Misc"],
    ),
}

MANAGER_HINTS: dict[str, str] = {
    "Ob": (
        "Reuse `exec.objects`, `exec.handles`, `exec.namespace`, and "
        "`crate::exec::contracts::object::OBJECT_INFO_CLASS_TABLE`."
    ),
    "Ke": (
        "Reuse `exec.events`, `exec.semaphores`, `exec.mutants`, `exec.timers`, "
        "`exec.scheduler`, and helpers in `north_core::system_calls`."
    ),
    "Ps": (
        "Reuse `exec.scheduler`, `exec.objects`, `exec.handles`, "
        "`crate::exec::contracts::process::PROCESS_INFO_CLASS_TABLE`, and "
        "`crate::exec::contracts::thread::THREAD_INFO_CLASS_TABLE`."
    ),
    "Mm": (
        "Reuse `exec.vm_space`, `exec.vm_table`, `exec.sections`, and "
        "`north_mm::virtual_memory` / `north_core::system_calls::nt_create_section`."
    ),
    "Io": (
        "Reuse `exec.files`, `exec.devices`, `exec.pending_io`, `exec.objects`, "
        "and `north_core::file`."
    ),
    "Cm": (
        "Reuse `exec.registry`, `exec.objects`, `exec.handles`, and `north_cm::RegistryHive`."
    ),
    "Se": (
        "Reuse `exec.objects`, `exec.handles`, `north_core::security`, and "
        "`crate::exec::contracts::token::TOKEN_INFO_CLASS_TABLE`."
    ),
    "Ex": (
        "Reuse `crate::exec::contracts::system::SYSTEM_INFO_CLASS_TABLE`, "
        "`exec.tick_count`, and `north_core` time/atom primitives."
    ),
    "Alpc": (
        "Reuse `north_core::port` (`PortObjectTable`, `PortMessage`) and add fields to "
        "`NorthExecutive` only via coordinated wave PR if needed; prefer local clean-room state."
    ),
    "Dbg": "Reuse `exec.objects` (`ObjectTypeTag::DebugObject`) and `exec.handles`.",
    "Job": "Reuse `exec.objects` (`ObjectTypeTag::Job`) and `exec.handles`.",
    "Power": "Implement deterministic clean-room status/query contracts with explicit `STATUS_PRIVILEGE_NOT_HELD` / `STATUS_NOT_SUPPORTED` validation.",
    "Etw": "Implement `NtTraceControl` and `NtTraceEvent` input validation and clean-room telemetry stubs.",
    "Ktm": "Implement transaction/resource-manager handle lifecycle over `exec.objects`/`exec.handles`.",
    "Misc": "Implement boot-entry, worker-factory, partition, and miscellaneous NT executive syscalls cleanly.",
}


def build_manager_inventory() -> dict[str, dict[str, Any]]:
    entries = ssdt.load_inventory()
    wired_by_mgr = ssdt.scan_executive_handlers()
    result: dict[str, dict[str, Any]] = {}
    for mgr in ssdt.ALL_MANAGERS:
        mgr_entries = sorted(
            (e for e in entries if e.manager == mgr),
            key=lambda e: e.win11_24h2,
        )
        wired_set = wired_by_mgr.get(mgr.lower(), set())
        wired_list = []
        todo_list = []
        for e in mgr_entries:
            snake = to_snake_case(e.name)
            item = {
                "name": e.name,
                "snake": snake,
                "win11_24h2": f"0x{e.win11_24h2:04X}",
                "server_2025": f"0x{e.server_2025:04X}",
            }
            if snake in wired_set:
                wired_list.append(item)
            else:
                todo_list.append(item)
        result[mgr] = {
            "manager": mgr,
            "file": f"crates/north-kernel/src/exec/managers/{mgr.lower()}.rs",
            "total": len(mgr_entries),
            "wired": len(wired_list),
            "remaining": len(todo_list),
            "wired_syscalls": wired_list,
            "remaining_syscalls": todo_list,
        }
    return result


def format_status(inv: dict[str, dict[str, Any]]) -> str:
    total_all = sum(m["total"] for m in inv.values())
    wired_all = sum(m["wired"] for m in inv.values())
    lines = [
        f"# PROJECTNORTH Hydrogen Swarm Factory ({wired_all}/{total_all} O(1) SSDT handlers wired)",
        "",
    ]
    for wave_num, (wave_title, mgrs) in WAVES.items():
        lines.append(f"## {wave_title}")
        lines.append("")
        lines.append("| Manager | File (Exclusive Scope) | Wired | Remaining | Total | Progress |")
        lines.append("|---|---|---:|---:|---:|---:|")
        for mgr in mgrs:
            m = inv[mgr]
            pct = (100.0 * m["wired"] / m["total"]) if m["total"] else 0.0
            lines.append(
                f"| `{mgr}` | `{m['file']}` | {m['wired']} | {m['remaining']} | {m['total']} | {pct:5.1f}% |"
            )
        lines.append("")
    return "\n".join(lines)


def build_mission_prompt(mgr: str, info: dict[str, Any], max_batch: int | None = None) -> str:
    remaining = info["remaining_syscalls"]
    target_list = remaining[:max_batch] if max_batch else remaining
    hint = MANAGER_HINTS.get(mgr, "Reuse `NorthExecutive` subsystem tables.")

    lines = [
        f"# Hydrogen Agent Mission: NT `{mgr}` Manager ({info['wired']}/{info['total']} wired -> +{len(target_list)} syscalls)",
        "",
        "## Rules (Mandatory)",
        "- Follow `AGENTS.md` strictly: clean-room Rust `#![no_std]` ONLY. Never copy ReactOS/Wine/decompiled code.",
        f"- **EXCLUSIVE FILE OWNERSHIP:** Edit ONLY `{info['file']}` (do NOT edit `system_calls.rs`, `north-boot/src/lib.rs`, or other managers' files).",
        "- Every syscall function MUST have the exact signature:",
        "  ```rust",
        "  pub fn nt_<snake_name>(",
        "      exec: &mut NorthExecutive,",
        "      mem: &mut dyn UserMemory,",
        "      args: &SyscallArgs,",
        "  ) -> NtStatus",
        "  ```",
        "- Prefer working, testable, status-accurate implementations first (polish later). Validate handles, pointers (`ACCESS_VIOLATION`), alignment (`DATATYPE_MISALIGNMENT`), access masks (`ACCESS_DENIED`), and lengths (`INFO_LENGTH_MISMATCH` / `BUFFER_TOO_SMALL`).",
        "- For any info-class syscall, run `python scripts/north_port.py probe --family <fam> --classes ...` against live Windows `ntdll.dll` instead of guessing.",
        "",
        "## Subsystem Context",
        f"- File: `{info['file']}`",
        f"- Reuse hint: {hint}",
        f"- Already wired ({info['wired']}): "
        + (", ".join(f"`{s['name']}`" for s in info["wired_syscalls"]) or "none"),
        "",
        f"## Target Syscalls to Implement ({len(target_list)} of {info['remaining']} remaining)",
    ]
    for sc in target_list:
        lines.append(f"- `{sc['win11_24h2']}` `{sc['name']}` -> `pub fn {sc['snake']}(...)`")
    lines.extend(
        [
            "",
            "## Fast 2-Second Verification Loop (Run Before Finishing)",
            "```powershell",
            "python scripts/north_port.py sync-ssdt",
            ".\\scripts\\dev.ps1 test north-kernel",
            f"python scripts/north_port.py oracle --manager {mgr}",
            "```",
            "- Add focused unit tests inside `#[cfg(test)] mod tests` at the bottom of your manager file covering both success and error paths (`INVALID_HANDLE`, `ACCESS_VIOLATION`, `ACCESS_DENIED`, `INFO_LENGTH_MISMATCH`).",
            "- Report: syscalls wired, tests added, and oracle pass count.",
            "",
        ]
    )
    return "\n".join(lines)


def cmd_status(_args: argparse.Namespace) -> int:
    inv = build_manager_inventory()
    print(format_status(inv), end="")
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    inv = build_manager_inventory()
    plan = {
        "waves": [
            {
                "wave": wave_num,
                "title": title,
                "parallel_agents": len(mgrs),
                "disjoint_files": [inv[m]["file"] for m in mgrs],
                "managers": [inv[m] for m in mgrs],
            }
            for wave_num, (title, mgrs) in WAVES.items()
        ]
    }
    if args.json:
        print(json.dumps(plan, indent=2, sort_keys=True))
    else:
        for w in plan["waves"]:
            rem = sum(m["remaining"] for m in w["managers"])
            print(
                f"Wave {w['wave']}: {w['parallel_agents']} parallel Hydrogen agents, "
                f"{rem} remaining syscalls, {len(w['disjoint_files'])} disjoint files"
            )
            for m in w["managers"]:
                print(
                    f"  - {m['manager']:5} ({m['wired']:2}/{m['total']:2} wired, {m['remaining']:2} todo) -> {m['file']}"
                )
    return 0


def _resolve_manager(name: str) -> str | None:
    for mgr in ssdt.ALL_MANAGERS:
        if mgr.lower() == name.lower():
            return mgr
    return None


def cmd_mission(args: argparse.Namespace) -> int:
    mgr = _resolve_manager(args.manager)
    if not mgr:
        print(f"unknown manager {args.manager!r}; valid: {', '.join(ssdt.ALL_MANAGERS)}", file=sys.stderr)
        return 2
    inv = build_manager_inventory()
    prompt = build_mission_prompt(mgr, inv[mgr], max_batch=args.limit)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(prompt, encoding="utf-8", newline="\n")
        print(f"wrote Hydrogen mission prompt -> {args.out}")
    else:
        print(prompt, end="")
    return 0


def cmd_emit_all(args: argparse.Namespace) -> int:
    inv = build_manager_inventory()
    out_dir: pathlib.Path = args.out
    out_dir.mkdir(parents=True, exist_ok=True)
    for wave_num, (_title, mgrs) in WAVES.items():
        for mgr in mgrs:
            prompt = build_mission_prompt(mgr, inv[mgr], max_batch=args.limit)
            dest = out_dir / f"wave{wave_num}_{mgr.lower()}.md"
            dest.write_text(prompt, encoding="utf-8", newline="\n")
    print(f"emitted 15 conflict-free Hydrogen agent mission packs -> {out_dir}")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    env = os.environ.copy()
    if not env.get("RUSTC_WRAPPER"):
        env["RUSTC_WRAPPER"] = "sccache"
        env.setdefault("SCCACHE_DIR", str(ROOT.parent / ".sccache"))
        env["CARGO_INCREMENTAL"] = "0"

    steps = [
        ("sync-ssdt", [sys.executable, "scripts/north_port.py", "sync-ssdt"]),
        ("cargo nextest -p north-kernel", ["cargo", "nextest", "run", "-p", "north-kernel"]),
        (
            "live Windows differential oracle",
            [sys.executable, "scripts/north_port.py", "oracle"]
            + (["--manager", args.manager] if args.manager else []),
        ),
        ("validate_repo.py", [sys.executable, "scripts/validate_repo.py"]),
    ]
    for label, cmd in steps:
        print(f"==> {label}")
        rc = subprocess.run(cmd, cwd=str(ROOT), env=env).returncode
        if rc != 0:
            print(f"FAILED at step: {label} (exit {rc})", file=sys.stderr)
            return rc
    print("ALL VERIFICATION GATES PASSED")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("status", help="Show 15-manager SSDT wiring dashboard").set_defaults(
        func=cmd_status
    )

    p_plan = sub.add_parser("plan", help="Show conflict-free parallel wave plan")
    p_plan.add_argument("--json", action="store_true")
    p_plan.set_defaults(func=cmd_plan)

    p_m = sub.add_parser("mission", help="Generate one Hydrogen agent mission prompt")
    p_m.add_argument("--manager", required=True)
    p_m.add_argument("--limit", type=int, help="Optional max syscall batch size")
    p_m.add_argument("--out", type=pathlib.Path)
    p_m.set_defaults(func=cmd_mission)

    p_all = sub.add_parser("emit-all", help="Emit all 15 disjoint Hydrogen mission packs")
    p_all.add_argument(
        "--out",
        type=pathlib.Path,
        default=ROOT / "target" / "hydrogen-missions",
    )
    p_all.add_argument("--limit", type=int)
    p_all.set_defaults(func=cmd_emit_all)

    p_ver = sub.add_parser("verify", help="Run full post-wave integration gate")
    p_ver.add_argument("--manager", help="Restrict oracle check to one manager")
    p_ver.set_defaults(func=cmd_verify)

    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
