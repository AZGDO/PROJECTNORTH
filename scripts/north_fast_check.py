#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Parallel isolated Blood workspace verifier using all host CPU threads.

Stages each `blood/north_*` package (plus its transitive `package.blood` path
deps) into an isolated directory with a dedicated `--db` store under
`blood/build/fast_check_db/<pkg>/` so zero `.blood` lock contention occurs and
an in-flight error in an unrelated package never blocks leaf checks.

Usage:
  python scripts/north_fast_check.py
  python scripts/north_fast_check.py --test
  python scripts/north_fast_check.py --only north_cm,north_mm --test
  python scripts/north_fast_check.py --changed
  python scripts/north_fast_check.py --workers 12
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parents[1]
BLOOD_DIR = ROOT / "blood"
STAGE_ROOT = BLOOD_DIR / "build" / "fast_check_db"
STAMPS_PATH = STAGE_ROOT / ".stamps.json"
DEFAULT_BLOOD_EXE = pathlib.Path(
    r"C:\Users\Admin\AppData\Local\Programs\Blood\bin\blood.exe"
)

DEP_PATH_RE = re.compile(r'path\s*:\s*"([^"]+)"')
TEST_SUMMARY_RE = re.compile(
    r"passed=(\d+)\s+failed=(\d+)\s+skipped=(\d+)\s+refused=(\d+)"
)


def discover_packages() -> dict[str, tuple[pathlib.Path, list[str]]]:
    """Return {pkg_name: (pkg_dir, [dep_pkg_names])} for all blood/north_*."""
    pkgs: dict[str, tuple[pathlib.Path, list[str]]] = {}
    for entry in sorted(BLOOD_DIR.iterdir()):
        if not entry.is_dir() or not entry.name.startswith("north_"):
            continue
        manifest = entry / "package.blood"
        if not manifest.exists():
            continue
        text = manifest.read_text(encoding="utf-8", errors="replace")
        deps: list[str] = []
        for m in DEP_PATH_RE.finditer(text):
            rel = m.group(1)
            dep_name = pathlib.Path(rel).name
            if dep_name and dep_name not in deps:
                deps.append(dep_name)
        pkgs[entry.name] = (entry, deps)
    return pkgs


def transitive_deps(
    pkg: str, pkgs: dict[str, tuple[pathlib.Path, list[str]]]
) -> list[str]:
    ordered: list[str] = []
    seen: set[str] = set()

    def visit(name: str) -> None:
        if name in seen or name not in pkgs:
            return
        seen.add(name)
        for d in pkgs[name][1]:
            visit(d)
        ordered.append(name)

    visit(pkg)
    return ordered


def max_source_mtime(
    pkg: str, pkgs: dict[str, tuple[pathlib.Path, list[str]]]
) -> float:
    latest = 0.0
    for name in transitive_deps(pkg, pkgs):
        pdir = pkgs[name][0]
        for f in pdir.glob("*.blood"):
            if not f.is_file():
                continue
            try:
                mt = f.stat().st_mtime
                if mt > latest:
                    latest = mt
            except OSError:
                pass
    return latest


def copy_blood_sources(src_dir: pathlib.Path, dst_dir: pathlib.Path) -> None:
    dst_dir.mkdir(parents=True, exist_ok=True)
    live_names: set[str] = set()
    for f in src_dir.glob("*.blood"):
        if not f.is_file():
            continue
        live_names.add(f.name)
        target = dst_dir / f.name
        if (
            not target.exists()
            or target.stat().st_size != f.stat().st_size
            or target.stat().st_mtime < f.stat().st_mtime
        ):
            shutil.copy2(f, target)
    # Remove stale deleted .blood files from previous staging runs.
    for old in dst_dir.glob("*.blood"):
        if old.is_file() and old.name not in live_names:
            try:
                old.unlink()
            except OSError:
                pass


def stage_package(
    pkg: str, pkgs: dict[str, tuple[pathlib.Path, list[str]]]
) -> tuple[pathlib.Path, pathlib.Path]:
    """Stage package + transitive deps into an isolated directory with own --db."""
    base = STAGE_ROOT / pkg
    db_dir = base / "db"
    closure = transitive_deps(pkg, pkgs)
    db_dir.mkdir(parents=True, exist_ok=True)

    if len(closure) == 1:
        # Leaf package: stage directly without workspace.blood for max speed.
        work_dir = base / "src"
        copy_blood_sources(pkgs[pkg][0], work_dir)
        return work_dir, db_dir

    ws_root = base / "ws"
    ws_root.mkdir(parents=True, exist_ok=True)
    members = ", ".join(f'"{name}"' for name in closure)
    ws_file = ws_root / "workspace.blood"
    desired_ws = f"Workspace {{\n    members: [{members}]\n}}\n"
    if not ws_file.exists() or ws_file.read_text(encoding="utf-8") != desired_ws:
        ws_file.write_text(desired_ws, encoding="utf-8")
    for name in closure:
        copy_blood_sources(pkgs[name][0], ws_root / name)
    return ws_root / pkg, db_dir


def first_error_snippet(output: str) -> str:
    for line in output.splitlines():
        s = line.strip()
        if s.startswith("[check]") or s.startswith("[load]") or s.startswith("error:"):
            return s[:120]
    for line in output.splitlines():
        s = line.strip()
        if s:
            return s[:120]
    return ""


def verify_one(
    pkg: str,
    pkgs: dict[str, tuple[pathlib.Path, list[str]]],
    blood_exe: pathlib.Path,
    run_tests: bool,
    timeout_s: int,
) -> dict:
    env = os.environ.copy()
    env["BLOOD_CPU"] = "generic"

    work_dir, db_dir = stage_package(pkg, pkgs)

    # 1. Check
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [str(blood_exe), "check", "--db", str(db_dir)],
            cwd=str(work_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        check_ms = (time.perf_counter() - t0) * 1000.0
        check_out = (proc.stdout or "") + "\n" + (proc.stderr or "")
        check_ok = proc.returncode == 0
    except subprocess.TimeoutExpired:
        check_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "pkg": pkg,
            "check_ms": check_ms,
            "test_ms": 0.0,
            "passed": 0,
            "failed": 0,
            "status": "TIMEOUT",
            "note": f"check exceeded {timeout_s}s",
        }

    if not check_ok:
        return {
            "pkg": pkg,
            "check_ms": check_ms,
            "test_ms": 0.0,
            "passed": 0,
            "failed": 0,
            "status": "CHECK_FAIL",
            "note": first_error_snippet(check_out),
        }

    if not run_tests:
        return {
            "pkg": pkg,
            "check_ms": check_ms,
            "test_ms": 0.0,
            "passed": 0,
            "failed": 0,
            "status": "PASS",
            "note": "",
        }

    # 2. Optional test
    t1 = time.perf_counter()
    try:
        tproc = subprocess.run(
            [str(blood_exe), "test", "--db", str(db_dir), "-k", f"{pkg}."],
            cwd=str(work_dir),
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        test_ms = (time.perf_counter() - t1) * 1000.0
        test_out = (tproc.stdout or "") + "\n" + (tproc.stderr or "")
        m = TEST_SUMMARY_RE.search(test_out)
        passed = int(m.group(1)) if m else 0
        failed = int(m.group(2)) if m else 0
        refused = int(m.group(4)) if m else 0
        if tproc.returncode == 0 and failed == 0 and refused == 0:
            status = "PASS"
            note = ""
        elif tproc.returncode == 2:
            status = "NO_TESTS"
            note = "0 matching tests"
        else:
            status = "TEST_FAIL"
            note = first_error_snippet(test_out)
    except subprocess.TimeoutExpired:
        test_ms = (time.perf_counter() - t1) * 1000.0
        return {
            "pkg": pkg,
            "check_ms": check_ms,
            "test_ms": test_ms,
            "passed": 0,
            "failed": 0,
            "status": "TIMEOUT",
            "note": f"test exceeded {timeout_s}s",
        }

    return {
        "pkg": pkg,
        "check_ms": check_ms,
        "test_ms": test_ms,
        "passed": passed,
        "failed": failed,
        "status": status,
        "note": note,
    }


def load_stamps() -> dict[str, float]:
    if not STAMPS_PATH.exists():
        return {}
    try:
        return json.loads(STAMPS_PATH.read_text(encoding="utf-8"))
    except Exception:
        return {}


def save_stamps(stamps: dict[str, float]) -> None:
    STAGE_ROOT.mkdir(parents=True, exist_ok=True)
    STAMPS_PATH.write_text(json.dumps(stamps, indent=2, sort_keys=True), encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Parallel isolated Blood package verifier")
    parser.add_argument("--blood", default=str(DEFAULT_BLOOD_EXE), help="Path to blood.exe")
    parser.add_argument("--only", default="", help="Comma-separated package names")
    parser.add_argument("--changed", action="store_true", help="Only check changed packages")
    parser.add_argument("--test", action="store_true", help="Also run `blood test` per package")
    parser.add_argument("--workers", type=int, default=os.cpu_count() or 12, help="Max worker threads")
    parser.add_argument("--timeout", type=int, default=120, help="Per-package timeout in seconds")
    args = parser.parse_args()

    blood_exe = pathlib.Path(args.blood)
    if not blood_exe.exists():
        print(f"error: blood executable not found: {blood_exe}", file=sys.stderr)
        return 2

    pkgs = discover_packages()
    if not pkgs:
        print("error: no blood/north_* packages found", file=sys.stderr)
        return 2

    selected = sorted(pkgs.keys())
    if args.only:
        req = [s.strip() for s in args.only.split(",") if s.strip()]
        unknown = [s for s in req if s not in pkgs]
        if unknown:
            print(f"error: unknown package(s): {', '.join(unknown)}", file=sys.stderr)
            return 2
        selected = req

    stamps = load_stamps()
    if args.changed:
        selected = [
            p for p in selected if max_source_mtime(p, pkgs) > stamps.get(p, 0.0)
        ]
        if not selected:
            print("All packages up to date (no changes since last passing stamp).")
            return 0

    workers = max(1, min(args.workers, len(selected)))
    print(
        f"Checking {len(selected)} package(s) in parallel "
        f"(workers={workers}, test={args.test}, isolated_db={STAGE_ROOT})"
    )

    wall_start = time.perf_counter()
    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futs = {
            pool.submit(verify_one, pkg, pkgs, blood_exe, args.test, args.timeout): pkg
            for pkg in selected
        }
        for fut in as_completed(futs):
            results.append(fut.result())
    wall_ms = (time.perf_counter() - wall_start) * 1000.0

    results.sort(key=lambda r: r["pkg"])
    seq_ms = sum(r["check_ms"] + r["test_ms"] for r in results)
    speedup = (seq_ms / wall_ms) if wall_ms > 0 else 1.0

    print("")
    print(f"{'PACKAGE':<16} {'CHECK_MS':>9} {'TEST_MS':>9} {'PASS/FAIL':>10} {'STATUS':<11} NOTE")
    print("-" * 92)
    pass_pkgs = 0
    for r in results:
        pf = f"{r['passed']}/{r['failed']}" if args.test else "-"
        print(
            f"{r['pkg']:<16} {r['check_ms']:>9.0f} {r['test_ms']:>9.0f} {pf:>10} {r['status']:<11} {r['note']}"
        )
        if r["status"] in ("PASS", "NO_TESTS"):
            pass_pkgs += 1
            stamps[r["pkg"]] = max_source_mtime(r["pkg"], pkgs)
    print("-" * 92)
    print(
        f"Summary: {pass_pkgs}/{len(results)} packages OK | "
        f"wall={wall_ms:.0f} ms | seq_sum={seq_ms:.0f} ms | speedup={speedup:.2f}x"
    )
    save_stamps(stamps)
    return 0


if __name__ == "__main__":
    sys.exit(main())
