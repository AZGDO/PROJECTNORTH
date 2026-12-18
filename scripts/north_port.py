#!/usr/bin/env python3
"""PROJECTNORTH clean-room porting automation & retranslation CLI.

Speeds up porting NT ABI surfaces and syscall contracts into `#![no_std]` Rust
while strictly preserving AGENTS.md clean-room separation:

Commands:
  c2rust            Translate public C ABI headers (structs/unions/enums/defines/
                    Nt* prototypes) into `#![no_std]` Rust + x64 layout tests.
  probe             Run live Windows `ntdll.dll` black-box sweep for an info-class
                    family -> Behavioral Contract IR JSON.
  contract2rust     Compile a Behavioral Contract IR JSON into `#![no_std]` Rust
                    contract tables + unit tests + optional `NT-*.toml` spec.
  auto-port         One-shot pipeline: live probe -> evidence JSON -> Rust module
                    -> optional `NT-*.toml` spec.
  harvest-all       Bulk-sweep all 5 core live Windows NT info-class families
                    into `crates/north-kernel/src/exec/contracts/` + evidence JSON.
  sync-ssdt         Regenerate the O(1) 489-entry Win11 24H2 SSDT jump table
                    in `crates/north-kernel/src/exec/ssdt_table.rs` from `managers/*.rs`.
  oracle            Run live side-by-side Windows ntdll vs NorthExecutive
                    differential parity suite (milliseconds, zero QEMU needed).
  ssdt-gap          Show 489-syscall coverage gap by NT manager.
  scaffold-ssdt     Generate a `#![no_std]` x64 SSDT stub router table.
  fast-decomp-facts Extract clean-room structural inventory facts via fast-decomp
                    (raw outputs stay under gitignored `target/north-analysis/`).
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from north_port import c2rust, contract2rust, fast_decomp_bridge, oracle, prober, ssdt  # noqa: E402


def cmd_c2rust(args: argparse.Namespace) -> int:
    source = args.input.read_text(encoding="utf-8")
    try:
        ir, rust_code = c2rust.translate_header_text(source, source_label=args.input.name)
    except c2rust.CleanRoomViolationError as exc:
        print(f"CLEAN-ROOM BLOCKED: {exc}", file=sys.stderr)
        return 2
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rust_code, encoding="utf-8", newline="\n")
        print(
            f"wrote {args.out} "
            f"({len(ir.constants)} consts, {len(ir.enums)} enums, "
            f"{len(ir.records)} structs/unions, {len(ir.syscalls)} syscalls)"
        )
    else:
        print(rust_code, end="")
    return 0


def cmd_probe(args: argparse.Namespace) -> int:
    class_ids = prober.parse_class_spec(args.classes)
    if not class_ids:
        print("no class IDs parsed from --classes", file=sys.stderr)
        return 2
    ir = prober.probe_family(args.family, class_ids)
    supported = sum(1 for c in ir["contracts"] if c["supported"])
    if args.out:
        prober.write_probe_ir(ir, args.out)
        print(
            f"probed {len(class_ids)} {args.family} classes "
            f"({supported} supported, {len(class_ids) - supported} unsupported/denied) -> {args.out}"
        )
    else:
        print(json.dumps(ir, indent=2, sort_keys=True))
    return 0


def cmd_contract2rust(args: argparse.Namespace) -> int:
    ir = contract2rust.load_ir(args.input)
    rust_code = contract2rust.emit_contract_rust(
        ir,
        table_ident=args.table_name,
        use_crate_prefix=args.crate_prefix,
    )
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rust_code, encoding="utf-8", newline="\n")
        print(f"wrote {args.out} ({len(ir.get('contracts', []))} class contracts)")
    else:
        print(rust_code, end="")

    if args.spec_out:
        if not args.spec_id:
            print("--spec-id is required when --spec-out is set", file=sys.stderr)
            return 2
        impl_rel = args.impl_rel or (
            str(args.out.resolve().relative_to(ROOT)).replace("\\", "/") if args.out else ""
        )
        ev_rel = str(args.input.resolve().relative_to(ROOT)).replace("\\", "/")
        spec_text = contract2rust.emit_spec_toml(
            ir,
            spec_id=args.spec_id,
            implementation_rel=impl_rel,
            evidence_rel=ev_rel,
            state=args.spec_state,
        )
        args.spec_out.parent.mkdir(parents=True, exist_ok=True)
        args.spec_out.write_text(spec_text, encoding="utf-8", newline="\n")
        print(f"wrote spec {args.spec_out}")
    return 0


def cmd_auto_port(args: argparse.Namespace) -> int:
    class_ids = prober.parse_class_spec(args.classes)
    if not class_ids:
        print("no class IDs parsed from --classes", file=sys.stderr)
        return 2
    ir = prober.probe_family(args.family, class_ids)
    prober.write_probe_ir(ir, args.evidence_out)

    rust_code = contract2rust.emit_contract_rust(
        ir,
        table_ident=args.table_name,
        use_crate_prefix=args.crate_prefix,
    )
    args.rust_out.parent.mkdir(parents=True, exist_ok=True)
    args.rust_out.write_text(rust_code, encoding="utf-8", newline="\n")

    supported = sum(1 for c in ir["contracts"] if c["supported"])
    print(
        f"auto-ported {args.family}: {len(class_ids)} classes "
        f"({supported} supported) -> {args.rust_out} & {args.evidence_out}"
    )

    if args.spec_out:
        spec_id = args.spec_id or args.spec_out.stem
        impl_rel = str(args.rust_out.resolve().relative_to(ROOT)).replace("\\", "/")
        ev_rel = str(args.evidence_out.resolve().relative_to(ROOT)).replace("\\", "/")
        spec_text = contract2rust.emit_spec_toml(
            ir,
            spec_id=spec_id,
            implementation_rel=impl_rel,
            evidence_rel=ev_rel,
            state=args.spec_state,
        )
        args.spec_out.parent.mkdir(parents=True, exist_ok=True)
        args.spec_out.write_text(spec_text, encoding="utf-8", newline="\n")
        print(f"wrote spec {args.spec_out}")
    return 0


def cmd_harvest_all(args: argparse.Namespace) -> int:
    families = (
        [f.strip() for f in args.families.split(",") if f.strip()]
        if args.families
        else list(prober.DEFAULT_HARVEST_RANGES.keys())
    )
    rust_dir: pathlib.Path = args.rust_dir
    ev_dir: pathlib.Path = args.evidence_dir
    rust_dir.mkdir(parents=True, exist_ok=True)
    ev_dir.mkdir(parents=True, exist_ok=True)

    total_probed = 0
    total_supported = 0
    generated: list[str] = []
    for fam in families:
        if fam not in prober.DEFAULT_HARVEST_RANGES:
            print(f"unknown family: {fam}", file=sys.stderr)
            return 2
        class_ids = prober.parse_class_spec(prober.DEFAULT_HARVEST_RANGES[fam])
        ir = prober.probe_family(fam, class_ids)
        ev_path = ev_dir / f"{fam}_info_classes.json"
        prober.write_probe_ir(ir, ev_path)

        rust_code = contract2rust.emit_contract_rust(
            ir,
            table_ident=f"{fam.upper()}_INFO_CLASS_TABLE",
            use_crate_prefix="north_core",
        )
        rs_path = rust_dir / f"{fam}.rs"
        rs_path.write_text(rust_code, encoding="utf-8", newline="\n")
        generated.append(fam)

        sup = sum(1 for c in ir["contracts"] if c["supported"])
        total_probed += len(class_ids)
        total_supported += sup
        print(
            f"  [{fam:7}] probed {len(class_ids):3} classes "
            f"({sup:3} supported, {len(class_ids) - sup:3} unsupported) -> {rs_path.relative_to(ROOT)}"
        )

    mod_path = rust_dir / "mod.rs"
    mod_path.write_text(
        contract2rust.emit_contracts_mod_rs(generated), encoding="utf-8", newline="\n"
    )
    print(
        f"harvest-all complete: {total_probed} classes probed ({total_supported} supported) "
        f"across {len(generated)} families -> {rust_dir.relative_to(ROOT)}"
    )
    return 0


def cmd_sync_ssdt(args: argparse.Namespace) -> int:
    dest, wired, total = ssdt.sync_executive_ssdt(args.out)
    print(f"synced O(1) SSDT table ({wired}/{total} handlers wired) -> {dest}")
    return 0


def cmd_oracle(args: argparse.Namespace) -> int:
    report = oracle.run_oracle(manager_filter=args.manager)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(oracle.format_oracle_report(report), end="")
    return 0 if report["failed_checks"] == 0 else 1


def cmd_ssdt_gap(args: argparse.Namespace) -> int:
    report = ssdt.compute_gap_report()
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(ssdt.format_gap_markdown(report), end="")
        if args.manager:
            mgr_key = next(
                (k for k in report["by_manager"] if k.lower() == args.manager.lower()),
                None,
            )
            if not mgr_key:
                print(f"unknown manager: {args.manager}", file=sys.stderr)
                return 2
            missing = report["by_manager"][mgr_key]["missing_names"]
            print(f"\nMissing in {mgr_key} ({len(missing)}):")
            for name in missing:
                print(f"  - {name}")
    return 0


def cmd_scaffold_ssdt(args: argparse.Namespace) -> int:
    code = ssdt.emit_ssdt_router_rust(manager_filter=args.manager)
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(code, encoding="utf-8", newline="\n")
        print(f"wrote SSDT scaffold -> {args.out}")
    else:
        print(code, end="")
    return 0


def cmd_fast_decomp_facts(args: argparse.Namespace) -> int:
    if args.diff:
        diff = fast_decomp_bridge.diff_inventories(args.diff[0], args.diff[1])
        print(json.dumps(diff, indent=2, sort_keys=True))
        return 0
    if not args.binary:
        print("--binary or --diff is required", file=sys.stderr)
        return 2
    facts = fast_decomp_bridge.extract_inventory_facts(
        args.binary,
        name_filter=args.name,
        jobs=args.jobs,
    )
    print(
        f"extracted {facts['function_count']} clean-room function facts "
        f"(sha256={facts['binary']['sha256'][:16]}...) -> {facts['saved_to']}"
    )
    if args.draft_spec:
        spec_id = args.spec_id or args.draft_spec.stem
        stub = fast_decomp_bridge.emit_draft_spec_stub(
            spec_id=spec_id,
            title=args.title or f"Draft inventory spec for {args.binary.name}",
            owner=args.owner,
            symbol_names=[f["name"] for f in facts["functions"] if f.get("name")],
            binary_sha256=facts["binary"]["sha256"],
            tool_version=facts["tool"]["version"],
        )
        args.draft_spec.parent.mkdir(parents=True, exist_ok=True)
        args.draft_spec.write_text(stub, encoding="utf-8", newline="\n")
        print(f"wrote draft spec stub -> {args.draft_spec}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="north_port",
        description="PROJECTNORTH clean-room porting automation and retranslator",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_c2r = sub.add_parser("c2rust", help="Translate public C ABI header to #![no_std] Rust")
    p_c2r.add_argument("input", type=pathlib.Path)
    p_c2r.add_argument("--out", type=pathlib.Path)
    p_c2r.set_defaults(func=cmd_c2rust)

    p_probe = sub.add_parser("probe", help="Live Windows black-box sweep for an info-class family")
    p_probe.add_argument(
        "--family",
        required=True,
        choices=sorted(prober.FAMILY_SYSCALL_NAME.keys()),
    )
    p_probe.add_argument("--classes", required=True, help="Class spec, e.g. 0..32 or 0,2,7,12..20")
    p_probe.add_argument("--out", type=pathlib.Path)
    p_probe.set_defaults(func=cmd_probe)

    p_c2rs = sub.add_parser("contract2rust", help="Compile Contract IR JSON to Rust + tests + spec")
    p_c2rs.add_argument("input", type=pathlib.Path)
    p_c2rs.add_argument("--out", type=pathlib.Path)
    p_c2rs.add_argument("--table-name")
    p_c2rs.add_argument("--crate-prefix", default="crate")
    p_c2rs.add_argument("--spec-out", type=pathlib.Path)
    p_c2rs.add_argument("--spec-id")
    p_c2rs.add_argument("--impl-rel")
    p_c2rs.add_argument("--spec-state", default="draft", choices=["draft", "specified"])
    p_c2rs.set_defaults(func=cmd_contract2rust)

    p_auto = sub.add_parser("auto-port", help="One-shot live probe -> Rust module -> spec")
    p_auto.add_argument(
        "--family",
        required=True,
        choices=sorted(prober.FAMILY_SYSCALL_NAME.keys()),
    )
    p_auto.add_argument("--classes", required=True)
    p_auto.add_argument("--evidence-out", type=pathlib.Path, required=True)
    p_auto.add_argument("--rust-out", type=pathlib.Path, required=True)
    p_auto.add_argument("--table-name")
    p_auto.add_argument("--crate-prefix", default="crate")
    p_auto.add_argument("--spec-out", type=pathlib.Path)
    p_auto.add_argument("--spec-id")
    p_auto.add_argument("--spec-state", default="draft", choices=["draft", "specified"])
    p_auto.set_defaults(func=cmd_auto_port)

    p_harv = sub.add_parser(
        "harvest-all",
        help="Bulk live-probe all 5 Windows NT info-class families into north-kernel contracts",
    )
    p_harv.add_argument(
        "--families",
        help="Comma-separated subset of families (default: object,process,thread,token,system)",
    )
    p_harv.add_argument(
        "--rust-dir",
        type=pathlib.Path,
        default=ROOT / "crates" / "north-kernel" / "src" / "exec" / "contracts",
    )
    p_harv.add_argument(
        "--evidence-dir",
        type=pathlib.Path,
        default=ROOT / "analysis" / "evidence" / "contracts",
    )
    p_harv.set_defaults(func=cmd_harvest_all)

    p_sync = sub.add_parser(
        "sync-ssdt",
        help="Regenerate O(1) 489-entry SSDT table from crates/north-kernel/src/exec/managers/*.rs",
    )
    p_sync.add_argument("--out", type=pathlib.Path)
    p_sync.set_defaults(func=cmd_sync_ssdt)

    p_ora = sub.add_parser(
        "oracle",
        help="Run live Windows ntdll vs NorthExecutive differential parity oracle",
    )
    p_ora.add_argument("--manager", help="Filter differential checks to one NT manager")
    p_ora.add_argument("--json", action="store_true")
    p_ora.set_defaults(func=cmd_oracle)

    p_gap = sub.add_parser("ssdt-gap", help="Report 489-syscall coverage gap per NT manager")
    p_gap.add_argument("--manager", help="List missing syscalls for one manager (e.g. Io, Mm, Ps)")
    p_gap.add_argument("--json", action="store_true")
    p_gap.set_defaults(func=cmd_ssdt_gap)

    p_scaf = sub.add_parser("scaffold-ssdt", help="Generate #![no_std] x64 SSDT stub router")
    p_scaf.add_argument("--manager", help="Restrict scaffold to one manager")
    p_scaf.add_argument("--out", type=pathlib.Path)
    p_scaf.set_defaults(func=cmd_scaffold_ssdt)

    p_fd = sub.add_parser("fast-decomp-facts", help="Clean-room fast-decomp inventory extractor")
    p_fd.add_argument("--binary", type=pathlib.Path)
    p_fd.add_argument("--name", help="Substring filter for function names")
    p_fd.add_argument("--jobs", type=int, default=4)
    p_fd.add_argument("--diff", nargs=2, type=pathlib.Path, metavar=("OLD_JSON", "NEW_JSON"))
    p_fd.add_argument("--draft-spec", type=pathlib.Path)
    p_fd.add_argument("--spec-id")
    p_fd.add_argument("--title")
    p_fd.add_argument("--owner", default="kernel")
    p_fd.set_defaults(func=cmd_fast_decomp_facts)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
