#!/usr/bin/env python3
"""Parallel N-way Windows 11 26100 KVM probe & k-ary bisection runner.

Runs up to 4 concurrent ephemeral CoW qcow2 boots (e.g. `-smp 2 -m 3G` each on
a 16-thread / 30 GiB Ryzen KVM host) with isolated run dirs, QMP sockets, and
dual serial logs (`COM1` KD, `COM2` `WIN11_DESKTOP_READY`).
"""

from __future__ import annotations

import argparse
import bisect
import concurrent.futures
import json
import pathlib
import sys
import time

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import flex_pe_link  # noqa: E402
import kvm_win11_bisect as kwb  # noqa: E402


def _build_symbolizer(
    base_ntoskrnl: pathlib.Path,
    payload_dll: pathlib.Path,
    out_pe: pathlib.Path,
    selected_entries: list[flex_pe_link.ManifestEntry],
    ltcg_preserve_regs: bool,
    ltcg_preserve_rax_rvas: set[int] | None = None,
):
    """Build a fast RVA -> symbol resolver covering stock ntoskrnl exports/.pdata, .bthnk, and .btext."""
    nt_raw = base_ntoskrnl.read_bytes()
    nt_pe = flex_pe_link.parse_pe(nt_raw)
    nt_exp_by_rva: list[tuple[int, str]] = sorted((r, n) for n, r in flex_pe_link.parse_pe_exports(nt_raw, nt_pe).items())
    nt_exp_rvas = [r for r, _ in nt_exp_by_rva]
    nt_pdata = sorted(flex_pe_link.parse_pe_pdata(nt_raw, nt_pe))
    nt_pd_begins = [b for b, _, _ in nt_pdata]

    pay_raw = payload_dll.read_bytes()
    pay_pe = flex_pe_link.parse_pe(pay_raw)
    pay_exp_by_name = flex_pe_link.parse_pe_exports(pay_raw, pay_pe)
    pay_exp_by_rva: list[tuple[int, str]] = sorted((r, n) for n, r in pay_exp_by_name.items())
    pay_exp_rvas = [r for r, _ in pay_exp_by_rva]
    pay_pdata = sorted(flex_pe_link.parse_pe_pdata(pay_raw, pay_pe))
    pay_pd_begins = [b for b, _, _ in pay_pdata]
    drop_names = {".edata", ".reloc", ".pdata"}
    kept_pay_secs = list(pay_pe["secs"])
    while kept_pay_secs and kept_pay_secs[-1].name in drop_names:
        kept_pay_secs.pop()
    first_pay_rva = kept_pay_secs[0].va if kept_pay_secs else 0x200000

    out_pe_raw = out_pe.read_bytes()
    out_pe_hdr = flex_pe_link.parse_pe(out_pe_raw[:0x4000])
    out_secs = out_pe_hdr["secs"]
    btext_sec = next((s for s in out_secs if s.name == ".btext"), None)
    btext_va = btext_sec.va if btext_sec is not None else 0
    btext_end = (btext_sec.va + max(btext_sec.vsize, btext_sec.rsize)) if btext_sec is not None else 0
    bthnk_sec = next((s for s in out_secs if s.name == ".bthnk"), None)
    bmeta_sec = next((s for s in out_secs if s.name == ".bmeta"), None)
    orig_end_rva = flex_pe_link.align_up(max(s.va + max(s.vsize, s.rsize) for s in nt_pe["secs"]), nt_pe["sec_align"])
    pay_start_rva = flex_pe_link.align_up(orig_end_rva, 0x200000)
    delta_rva = pay_start_rva - first_pay_rva
    ltcg_list = [e for e in selected_entries if e.size >= 5] if ltcg_preserve_regs else []
    rax_set = ltcg_preserve_rax_rvas or set()
    compact_bthnk = bmeta_sec is not None and bmeta_sec.vsize >= flex_pe_link.BMETA_COMPACT_SIZE
    bthnk_compact_hdr = (
        flex_pe_link.BTHNK_COMPACT_COMMON_NO_RAX_SIZE + flex_pe_link.BTHNK_COMPACT_COMMON_PRAX_SIZE
    )
    bthnk_offsets: list[int] = []
    bthnk_entries: list[tuple[int, flex_pe_link.ManifestEntry, bool]] = []
    bthnk_compact_targets: dict[int, list[flex_pe_link.ManifestEntry]] = {}
    if compact_bthnk:
        for e in ltcg_list:
            sym = e.native_sym if e.native_sym in pay_exp_by_name else e.export_sym
            if sym in pay_exp_by_name:
                bthnk_compact_targets.setdefault(pay_exp_by_name[sym] + delta_rva, []).append(e)
    else:
        seen_keys: set[tuple[str, bool]] = set()
        cur_off = 0
        for idx, e in enumerate(ltcg_list):
            is_prax = bool(e.preserve_rax) or (e.rva in rax_set)
            sym = e.native_sym if e.native_sym in pay_exp_by_name else e.export_sym
            key = (pay_exp_by_name.get(sym, sym), is_prax)
            if key in seen_keys:
                continue
            seen_keys.add(key)
            bthnk_offsets.append(cur_off)
            bthnk_entries.append((idx, e, is_prax))
            cur_off += 88 if is_prax else 86

    def _lookup_sorted(rvas: list[int], items: list[tuple[int, str]], target: int) -> tuple[int, str] | None:
        i = bisect.bisect_right(rvas, target) - 1
        if i >= 0:
            return items[i]
        return None

    def _lookup_pdata(begins: list[int], pd: list[tuple[int, int, int]], target: int) -> tuple[int, int] | None:
        i = bisect.bisect_right(begins, target) - 1
        if i >= 0 and pd[i][0] <= target < pd[i][1]:
            return pd[i][0], pd[i][1]
        return None

    def resolve_rva(rva: int) -> str | None:
        if rva < 0 or rva >= out_pe_hdr["size_img"]:
            return None
        if bthnk_sec is not None and bthnk_sec.va <= rva < bthnk_sec.va + bthnk_sec.vsize:
            off = rva - bthnk_sec.va
            if compact_bthnk:
                if off < flex_pe_link.BTHNK_COMPACT_COMMON_NO_RAX_SIZE:
                    return f".bthnk!common_no_rax+0x{off:x}"
                if off < bthnk_compact_hdr:
                    return f".bthnk!common_prax+0x{off - flex_pe_link.BTHNK_COMPACT_COMMON_NO_RAX_SIZE:x}"
                sidx = (off - bthnk_compact_hdr) // flex_pe_link.BTHNK_COMPACT_STUB_SIZE
                rem = (off - bthnk_compact_hdr) % flex_pe_link.BTHNK_COMPACT_STUB_SIZE
                stub_foff = bthnk_sec.rptr + bthnk_compact_hdr + sidx * flex_pe_link.BTHNK_COMPACT_STUB_SIZE
                if stub_foff + 5 <= len(out_pe_raw) and out_pe_raw[stub_foff] == 0x68:
                    delta32 = int.from_bytes(out_pe_raw[stub_foff + 1 : stub_foff + 5], "little", signed=True)
                    tgt_rva = bthnk_sec.va + delta32
                    hits = bthnk_compact_targets.get(tgt_rva, [])
                    if hits:
                        e = hits[0]
                        return f".bthnk[{sidx}]+0x{rem:x}->{e.native_sym or e.export_sym or e.name}(0x{e.rva:x})"
                    return f".bthnk[{sidx}]+0x{rem:x}->rva_0x{tgt_rva:x}"
                return f".bthnk+0x{off:x}"
            i = bisect.bisect_right(bthnk_offsets, off) - 1
            if 0 <= i < len(bthnk_entries):
                idx, e, is_prax = bthnk_entries[i]
                rem = off - bthnk_offsets[i]
                tag = ",prax" if is_prax else ""
                return f".bthnk[{idx}{tag}]+0x{rem:x}->{e.native_sym or e.export_sym or e.name}(0x{e.rva:x})"
            return f".bthnk+0x{off:x}"
        if btext_va and btext_va <= rva < btext_end:
            old_rva = rva - delta_rva
            pd = _lookup_pdata(pay_pd_begins, pay_pdata, old_rva)
            ex = _lookup_sorted(pay_exp_rvas, pay_exp_by_rva, old_rva)
            if pd is not None:
                pd_b, pd_e = pd
                if ex is not None and pd_b <= ex[0] < pd_e:
                    return f".btext:{ex[1]}+0x{old_rva - ex[0]:x}(pd=0x{pd_b:x}..0x{pd_e:x})"
                return f".btext:pd_0x{pd_b:x}+0x{old_rva - pd_b:x}(end=0x{pd_e:x})"
            if ex is not None and (old_rva - ex[0]) < 0x10000:
                return f".btext:{ex[1]}+0x{old_rva - ex[0]:x}"
            return f".btext+0x{rva - btext_va:x}"
        # Original ntoskrnl.exe range.
        pd = _lookup_pdata(nt_pd_begins, nt_pdata, rva)
        ex = _lookup_sorted(nt_exp_rvas, nt_exp_by_rva, rva)
        if pd is not None and ex is not None and pd[0] <= ex[0] < pd[1]:
            return f"nt!{ex[1]}+0x{rva - ex[0]:x}"
        if pd is not None:
            return f"nt!fn_0x{pd[0]:x}+0x{rva - pd[0]:x}(end=0x{pd[1]:x})"
        if ex is not None and (rva - ex[0]) < 0x4000:
            return f"nt!{ex[1]}+0x{rva - ex[0]:x}"
        return f"nt+0x{rva:x}"

    return resolve_rva


def _symbolize_diag(
    diag: dict,
    base_ntoskrnl: pathlib.Path,
    payload_dll: pathlib.Path,
    out_pe: pathlib.Path,
    selected_entries: list[flex_pe_link.ManifestEntry],
    ltcg_preserve_regs: bool,
    ltcg_preserve_rax_rvas: set[int] | None = None,
) -> dict:
    if not diag or not diag.get("nt_base"):
        return {}
    nt_base = int(diag["nt_base"], 16)
    size_img = int(diag.get("nt_size_of_image", "0x8000000"), 16)
    resolver = _build_symbolizer(
        base_ntoskrnl,
        payload_dll,
        out_pe,
        selected_entries,
        ltcg_preserve_regs,
        ltcg_preserve_rax_rvas=ltcg_preserve_rax_rvas,
    )
    summary_cpus: list[dict] = []
    for c in diag.get("cpus", []):
        regs = c.get("regs", {})
        rip_s = regs.get("rip", "")
        rip_sym = ""
        if rip_s:
            rip_v = int(rip_s, 16)
            if nt_base <= rip_v < nt_base + size_img:
                rip_sym = resolver(rip_v - nt_base) or ""
        stack_hits: list[str] = []
        for idx, qw_s in enumerate(c.get("stack_qwords", [])):
            v = int(qw_s, 16)
            if nt_base <= v < nt_base + size_img:
                sym = resolver(v - nt_base)
                if sym:
                    stack_hits.append(f"[rsp+0x{idx*8:03x}] {sym}")
        summary_cpus.append({
            "cpu": c.get("cpu"),
            "rip": rip_s,
            "rip_sym": rip_sym,
            "rsp": regs.get("rsp", ""),
            "cr2": regs.get("cr2", ""),
            "stack_hits": stack_hits[:24],
            "exception_records": c.get("exception_records", []),
            "contexts": c.get("contexts", []),
        })
    return {
        "nt_base": diag["nt_base"],
        "bugcheck_qwords": diag.get("bugcheck_qwords", []),
        "cpus": summary_cpus,
    }


def _parse_range_spec(spec: str, total: int) -> tuple[str, int, int]:
    """Parse `label=lo:hi` or `N` (prefix `0:N`) or `all` (`0:total`)."""
    spec = spec.strip()
    if "=" in spec:
        label, rng = spec.split("=", 1)
    else:
        rng = spec
        label = f"n_{spec}"
    if rng == "all":
        return (label if "=" in spec else f"n_{total}"), 0, total
    if ":" in rng:
        lo_s, hi_s = rng.split(":", 1)
        lo = int(lo_s) if lo_s else 0
        hi = int(hi_s) if hi_s else total
        lo = max(0, min(lo, total))
        hi = max(lo, min(hi, total))
        return label, lo, hi
    n = max(0, min(int(rng), total))
    return label, 0, n


def run_parallel_probes(
    *,
    base_disk: pathlib.Path,
    base_ntoskrnl: pathlib.Path,
    payload_dll: pathlib.Path,
    manifest_entries: list[flex_pe_link.ManifestEntry],
    work_dir: pathlib.Path,
    specs: list[tuple[str, int, int]],
    workers: int = 4,
    smp: int = 2,
    mem: str = "3G",
    timeout_s: int = 110,
    success_marker: str = "WIN11_DESKTOP_READY",
    f8_disable_sig: bool = True,
    keep_orig_pdata: bool = True,
    ltcg_preserve_regs: bool = True,
    ltcg_preserve_rax_rvas: set[int] | None = None,
    break_on_kd_break: bool = False,
    exclude_rvas: set[int] | None = None,
    extra_files: list[tuple[pathlib.Path, str]] | None = None,
) -> list[dict]:
    safe_entries = flex_pe_link.select_manifest_entries(manifest_entries, exclude_rvas=exclude_rvas)
    work_dir.mkdir(parents=True, exist_ok=True)
    results: list[dict] = []

    def _run_one(idx: int, label: str, lo: int, hi: int) -> dict:
        if idx > 0:
            time.sleep(0.35 * idx)
        sel = safe_entries[lo:hi]
        out_pe = work_dir / f"ntos_{label}.exe"
        t_m = time.perf_counter()
        merge_info = flex_pe_link.merge_pe_dropin(
            base_ntoskrnl=base_ntoskrnl,
            payload_dll=payload_dll,
            selected_entries=sel,
            out_path=out_pe,
            keep_orig_pdata=keep_orig_pdata,
            ltcg_preserve_regs=ltcg_preserve_regs,
            ltcg_preserve_rax_rvas=ltcg_preserve_rax_rvas,
        )
        merge_ms = (time.perf_counter() - t_m) * 1000.0
        res = kwb.boot_win11_kvm_once(
            base_disk=base_disk,
            ntoskrnl_blood=out_pe,
            work_dir=work_dir,
            run_label=label,
            mem=mem,
            smp=smp,
            timeout_s=timeout_s,
            success_marker=success_marker,
            alive_is_pass=False,
            f8_disable_sig=f8_disable_sig,
            break_on_kd_break=break_on_kd_break,
            extra_files=extra_files,
        )
        com2_path = pathlib.Path(res["com2_log"])
        markers: list[str] = []
        if com2_path.is_file():
            markers = [
                ln.strip()
                for ln in com2_path.read_text(encoding="utf-8", errors="replace").splitlines()
                if success_marker in ln
            ]
        stop_diag = res.get("stop_diag") or {}
        sym_diag = {}
        if not res["passed"] and stop_diag:
            try:
                sym_diag = _symbolize_diag(
                    stop_diag,
                    base_ntoskrnl,
                    payload_dll,
                    out_pe,
                    sel,
                    ltcg_preserve_regs,
                    ltcg_preserve_rax_rvas=ltcg_preserve_rax_rvas,
                )
                (work_dir / label / "diag.json").write_text(
                    json.dumps({"raw": stop_diag, "symbolized": sym_diag}, indent=2) + "\n",
                    encoding="utf-8",
                )
            except Exception as exc:
                sym_diag = {"error": str(exc)}
        rec = {
            "label": label,
            "range": f"{lo}:{hi}",
            "count": len(sel),
            "pe_path": str(out_pe),
            "pe_bytes": out_pe.stat().st_size,
            "checksum": hex(merge_info.get("checksum", 0)) if isinstance(merge_info.get("checksum"), int) else merge_info.get("checksum"),
            "merge_ms": round(merge_ms, 1),
            "passed": bool(res["passed"]),
            "reason": res["reason"],
            "elapsed_ms": round(res["elapsed_ms"], 1),
            "com1_bytes": res.get("com1_bytes", 0),
            "com2_bytes": res.get("com2_bytes", 0),
            "marker": markers[0] if markers else "",
            "screendump": res.get("screendump", ""),
            "stop_bugcheck": res.get("stop_bugcheck", ""),
            "stop_regs": res.get("stop_regs", ""),
            "sym_diag": sym_diag,
        }
        status = "PASS" if rec["passed"] else "FAIL"
        print(
            f"[probe {label}] {lo}:{hi} ({len(sel)} funcs) | merge={rec['merge_ms']:.0f}ms | "
            f"boot={rec['elapsed_ms']:.0f}ms | {status} ({rec['reason']}) | com1={rec['com1_bytes']}B | "
            f"bc={rec['stop_bugcheck']!r}",
            flush=True,
        )
        if sym_diag.get("cpus"):
            print(f"  DIAG nt_base={sym_diag.get('nt_base')} bc={sym_diag.get('bugcheck_qwords')}", flush=True)
            for cd in sym_diag["cpus"]:
                print(f"    cpu{cd['cpu']}: RIP={cd['rip']} ({cd['rip_sym']}) RSP={cd['rsp']} CR2={cd['cr2']}", flush=True)
                for er in cd.get("exception_records", [])[:3]:
                    print(f"      EXR@{er['rsp_off']}: code={er['code']} addr={er['addr']} info0={er['info0']} info1={er['info1']}", flush=True)
                for cx in cd.get("contexts", [])[:2]:
                    print(f"      CTX@{cx['rsp_off']}: {cx['regs']}", flush=True)
                for hit in cd.get("stack_hits", [])[:8]:
                    print(f"      {hit}", flush=True)
        if rec["marker"]:
            print(f"  COM2: {rec['marker']}", flush=True)
        return rec

    t0 = time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        futs = [ex.submit(_run_one, i, lbl, lo, hi) for i, (lbl, lo, hi) in enumerate(specs)]
        for fut in futs:
            results.append(fut.result())
    wall_s = time.perf_counter() - t0
    print(f"[parallel-probe] DONE {len(specs)} boots in {wall_s:.1f}s wall (workers={workers})", flush=True)
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Run N-way parallel Win11 26100 KVM probes")
    parser.add_argument("--base-disk", type=pathlib.Path, required=True)
    parser.add_argument("--base-ntoskrnl", type=pathlib.Path, required=True)
    parser.add_argument("--payload-dll", type=pathlib.Path, required=True)
    parser.add_argument("--manifest", type=pathlib.Path, required=True)
    parser.add_argument("--work-dir", type=pathlib.Path, required=True)
    parser.add_argument("--probes", nargs="+", required=True, help="List of `N`, `all`, or `label=lo:hi`")
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--smp", type=int, default=2)
    parser.add_argument("--mem", default="3G")
    parser.add_argument("--timeout", type=int, default=110)
    parser.add_argument("--success-marker", default="WIN11_DESKTOP_READY")
    parser.add_argument("--proof-dir", type=pathlib.Path, default=None, help="Directory containing desktop_ready.ps1 & proof_banner.ps1")
    parser.add_argument("--exclude-rvas", type=pathlib.Path, default=None, help="File of hex/dec RVAs to exclude before slicing --probes")
    parser.add_argument("--no-ltcg-preserve", action="store_true", help="Disable .bthnk volatile-GPR preservation thunks")
    parser.add_argument("--ltcg-preserve-rax-rvas", type=pathlib.Path, default=None, help="File of hex/dec RVAs whose .bthnk stub preserves RAX")
    parser.add_argument("--break-on-kd-break", action="store_true", help="Stop early and dump diag when KD 0x3030 hits COM1")
    parser.add_argument("--report-out", type=pathlib.Path, default=None)
    args = parser.parse_args()

    entries = flex_pe_link.parse_native_manifest(args.manifest.resolve())
    exclude_rvas = flex_pe_link.parse_rva_set(args.exclude_rvas)
    preserve_rax_rvas = flex_pe_link.parse_rva_set(args.ltcg_preserve_rax_rvas)
    safe_entries = flex_pe_link.select_manifest_entries(entries, exclude_rvas=exclude_rvas)
    print(f"[parallel-probe] pool={len(safe_entries)} (excluded={len(exclude_rvas)})", flush=True)
    specs = [_parse_range_spec(s, len(safe_entries)) for s in args.probes]

    extra_files = None
    if args.proof_dir is not None:
        pd = args.proof_dir.resolve()
        extra_files = [
            (pd / "desktop_ready.ps1", "/North/desktop_ready.ps1"),
            (pd / "proof_banner.ps1", "/North/proof_banner.ps1"),
        ]

    res = run_parallel_probes(
        base_disk=args.base_disk.resolve(),
        base_ntoskrnl=args.base_ntoskrnl.resolve(),
        payload_dll=args.payload_dll.resolve(),
        manifest_entries=entries,
        work_dir=args.work_dir.resolve(),
        specs=specs,
        workers=args.workers,
        smp=args.smp,
        mem=args.mem,
        timeout_s=args.timeout,
        success_marker=args.success_marker,
        ltcg_preserve_regs=not args.no_ltcg_preserve,
        ltcg_preserve_rax_rvas=preserve_rax_rvas,
        break_on_kd_break=args.break_on_kd_break,
        exclude_rvas=exclude_rvas,
        extra_files=extra_files,
    )
    out_json = args.report_out or (args.work_dir.resolve() / "parallel_report.json")
    out_json.write_text(json.dumps(res, indent=2) + "\n", encoding="utf-8")
    return 0 if any(r["passed"] for r in res) else 1


if __name__ == "__main__":
    raise SystemExit(main())
