#!/usr/bin/env python3
"""Tiered verification runner for PROJECTNORTH.

Tiers:
  --tier fast      : `blood test` in blood/ + `--profile core` flex EFI build + local QEMU boot (`66/66` + flex_kernel).
  --tier drivers   : Synthetic `.sys` driver verification + real Windows `.sys` (`--check-real-sys`/`--exec-real-sys`)
                     when `--win-drivers-dir` (or `$NORTH_WIN_DRIVERS_DIR` / Windows System32\\drivers) is present;
                     cleanly reports skipped real-sys corpus when absent locally (unless `--require-real-sys` is set).
  --tier full-kvm  : Full 3,312-export `flex --kernel` EFI build + fast compressed Ryzen KVM boot via `kvm_remote.py`.
  --tier all       : Run fast -> drivers -> full-kvm in sequence.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import platform
import subprocess
import sys
import time

import build_flex_kernel
import north_toolchain

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS_DIR.parent
BLOOD_DIR = ROOT / "blood"
DEFAULT_BUILD_DIR = BLOOD_DIR / "build"
DEFAULT_CACHE_DIR = DEFAULT_BUILD_DIR / "obj_cache"
DEFAULT_FULL_FLEX_DIR = pathlib.Path("/tmp/flex_full_final")
DEFAULT_KVM_HOST = os.environ.get("NORTH_KVM_HOST", "vellum-ubuntu")


def _run_step(name: str, cmd: list[str], *, cwd: pathlib.Path | None = None, env: dict[str, str] | None = None) -> tuple[bool, float]:
    print(f"\n=== [{name}] {' '.join(cmd)} ===")
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, cwd=cwd, env=env)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    status = "PASS" if proc.returncode == 0 else f"FAIL(rc={proc.returncode})"
    print(f"=== [{name}] {status} in {dt_ms:.0f} ms ===")
    return proc.returncode == 0, dt_ms


def _ensure_synthetic_drivers(results: list[tuple[str, str, float]]) -> bool:
    needed = ("north_test_drv.sys", "north_wdm_full.sys", "north_part_drv.sys")
    if all((DEFAULT_BUILD_DIR / n).is_file() for n in needed):
        return True
    ok, dt = _run_step(
        "build_test_sys",
        [sys.executable, str(SCRIPTS_DIR / "build_test_sys.py")],
        cwd=ROOT,
    )
    results.append(("build_test_sys", "PASS" if ok else "FAIL", dt))
    return ok


def _find_win_drivers_dir(explicit: pathlib.Path | None) -> pathlib.Path | None:
    candidates: list[pathlib.Path] = []
    if explicit is not None:
        candidates.append(explicit.expanduser())
    env_dir = os.environ.get("NORTH_WIN_DRIVERS_DIR", "").strip()
    if env_dir:
        candidates.append(pathlib.Path(env_dir).expanduser())
    if platform.system().lower() == "windows":
        candidates.append(pathlib.Path(r"C:\Windows\System32\drivers"))
    for d in candidates:
        if d.is_dir() and (d / "volume.sys").is_file() and (d / "beep.sys").is_file():
            return d.resolve()
    return None


def run_tier_fast(args: argparse.Namespace, results: list[tuple[str, str, float]]) -> bool:
    blood_exe = north_toolchain.require_tool("blood", north_toolchain.find_blood(), "set $BLOOD or install Blood")
    env = os.environ.copy()
    env["BLOOD_CPU"] = "generic"

    if not args.skip_blood_tests:
        test_cmd = [str(blood_exe), "test"]
        if args.build_dir.resolve() != DEFAULT_BUILD_DIR.resolve():
            test_db = args.build_dir / "blood_db_test"
            test_db.mkdir(parents=True, exist_ok=True)
            test_cmd.extend(["--db", str(test_db)])
        ok, dt = _run_step("fast:blood_test", test_cmd, cwd=BLOOD_DIR, env=env)
        results.append(("fast:blood_test", "PASS" if ok else "FAIL", dt))
        if not ok:
            return False

    if not _ensure_synthetic_drivers(results):
        return False

    core_flex_dir = args.build_dir / "flex_core"
    core_efi = args.build_dir / "BOOTX64_CORE.EFI"
    core_rdata = core_flex_dir / "NTOSRDAT.BIN"
    ntos = args.ntoskrnl.resolve() if args.ntoskrnl else build_flex_kernel.find_default_ntoskrnl()
    if ntos is None or not ntos.is_file():
        print("ERROR: --tier fast requires ntoskrnl.exe for --profile core (set $NORTH_NTOSKRNL or --ntoskrnl)", file=sys.stderr)
        results.append(("fast:build_core", "FAIL", 0.0))
        return False

    build_cmd = [
        sys.executable,
        str(SCRIPTS_DIR / "build_flex_kernel.py"),
        "--profile", "core",
        "--ntoskrnl", str(ntos),
        "--out-dir", str(core_flex_dir),
        "--efi-out", str(core_efi),
        "--build-dir", str(args.build_dir),
        "--cache-dir", str(args.cache_dir),
    ]
    if args.workers > 0:
        build_cmd.extend(["--workers", str(args.workers)])
    ok, dt = _run_step("fast:build_core", build_cmd, cwd=ROOT, env=env)
    results.append(("fast:build_core", "PASS" if ok else "FAIL", dt))
    if not ok:
        return False

    boot_cmd = [
        sys.executable,
        str(SCRIPTS_DIR / "run_blood_boot.py"),
        "--mode", "full",
        "--efi", str(core_efi),
        "--img", str(args.build_dir / "esp_core.img"),
        "--vars", str(args.build_dir / "OVMF_VARS_core.fd"),
        "--serial", str(args.build_dir / "serial_core.log"),
        "--expect-flex-kernel",
        "--flex-rdata", str(core_rdata),
    ]
    ok, dt = _run_step("fast:qemu_core", boot_cmd, cwd=ROOT, env=env)
    results.append(("fast:qemu_core", "PASS" if ok else "FAIL", dt))
    return ok


def run_tier_drivers(args: argparse.Namespace, results: list[tuple[str, str, float]]) -> bool:
    env = os.environ.copy()
    env["BLOOD_CPU"] = "generic"

    if not _ensure_synthetic_drivers(results):
        return False

    win_drv = _find_win_drivers_dir(args.win_drivers_dir)
    if win_drv is None and args.require_real_sys:
        print(
            "ERROR: --tier drivers --require-real-sys: no local Windows .sys drivers found "
            "(pass --win-drivers-dir or set $NORTH_WIN_DRIVERS_DIR)",
            file=sys.stderr,
        )
        results.append(("drivers:real_sys_corpus", "FAIL", 0.0))
        return False

    # Build core EFI if ntoskrnl.exe is available (so flex driver binds are exercised too), else default EFI.
    ntos = args.ntoskrnl.resolve() if args.ntoskrnl else build_flex_kernel.find_default_ntoskrnl()
    drv_efi = args.build_dir / "BOOTX64_DRIVERS.EFI"
    drv_rdata: pathlib.Path | None = None
    use_flex = ntos is not None and ntos.is_file()
    if use_flex:
        core_flex_dir = args.build_dir / "flex_core"
        drv_rdata = core_flex_dir / "NTOSRDAT.BIN"
        bcmd = [
            sys.executable,
            str(SCRIPTS_DIR / "build_flex_kernel.py"),
            "--profile", "core",
            "--ntoskrnl", str(ntos),
            "--out-dir", str(core_flex_dir),
            "--efi-out", str(drv_efi),
            "--build-dir", str(args.build_dir),
            "--cache-dir", str(args.cache_dir),
        ]
        if (core_flex_dir / "fear_exports_table.h").is_file() and drv_rdata.is_file():
            bcmd.append("--skip-flex-export")
        if args.workers > 0:
            bcmd.extend(["--workers", str(args.workers)])
    else:
        bcmd = [
            sys.executable,
            str(SCRIPTS_DIR / "build_blood_efi.py"),
            "--build-dir", str(args.build_dir),
            "--cache-dir", str(args.cache_dir),
            "--out", str(drv_efi),
        ]
        if args.workers > 0:
            bcmd.extend(["--workers", str(args.workers)])

    ok, dt = _run_step("drivers:build_efi", bcmd, cwd=ROOT, env=env)
    results.append(("drivers:build_efi", "PASS" if ok else "FAIL", dt))
    if not ok:
        return False

    boot_cmd = [
        sys.executable,
        str(SCRIPTS_DIR / "run_blood_boot.py"),
        "--mode", "full",
        "--efi", str(drv_efi),
        "--img", str(args.build_dir / "esp_drivers.img"),
        "--vars", str(args.build_dir / "OVMF_VARS_drivers.fd"),
        "--serial", str(args.build_dir / "serial_drivers.log"),
    ]
    if use_flex and drv_rdata is not None:
        boot_cmd.extend(["--expect-flex-kernel", "--flex-rdata", str(drv_rdata)])

    if win_drv is not None:
        boot_cmd.extend(["--check-real-sys", "--exec-real-sys", "--win-drivers-dir", str(win_drv)])
        ok, dt = _run_step("drivers:qemu_real_and_synth_sys", boot_cmd, cwd=ROOT, env=env)
        results.append(("drivers:qemu_real_and_synth_sys", "PASS" if ok else "FAIL", dt))
        return ok

    print(
        "[tier:drivers] NOTE: 0 real Windows .sys drivers found locally "
        "(pass --win-drivers-dir to enable --check-real-sys/--exec-real-sys); "
        "running synthetic .sys driver verification (north_test_drv, north_wdm_full, north_part_drv)."
    )
    results.append(("drivers:real_sys_corpus", "SKIP", 0.0))
    ok, dt = _run_step("drivers:qemu_synthetic_sys", boot_cmd, cwd=ROOT, env=env)
    results.append(("drivers:qemu_synthetic_sys", "PASS" if ok else "FAIL", dt))
    return ok


def run_tier_full_kvm(args: argparse.Namespace, results: list[tuple[str, str, float]]) -> bool:
    env = os.environ.copy()
    env["BLOOD_CPU"] = "generic"

    if not _ensure_synthetic_drivers(results):
        return False

    ntos = args.ntoskrnl.resolve() if args.ntoskrnl else build_flex_kernel.find_default_ntoskrnl()
    full_dir = args.flex_full_dir.resolve()
    full_efi = args.build_dir / "BOOTX64_FULL3312.EFI"
    eff_rdata_tier = "full-image" if args.rdata_tier == "auto" else args.rdata_tier
    secs_tuple, inc_hdr, tier_name = build_flex_kernel.resolve_rdata_tier(eff_rdata_tier, "full-boot")
    full_rdata = args.build_dir / f"NTOSRDAT_FULL3312_{tier_name}.BIN"
    has_phase0 = build_flex_kernel.has_phase0_boot_export(full_dir)
    expect_phase0 = args.expect_phase0_boot or (tier_name == "full-image" and has_phase0)
    min_exports = "3282" if has_phase0 else "3276"

    if args.native_remote:
        kvm_cmd = [
            sys.executable,
            str(SCRIPTS_DIR / "kvm_native_build.py"),
            "--host", args.kvm_host,
            "--mode", "full",
            "--mem", "512M",
            "--expect-flex-kernel",
            "--min-flex-exports", min_exports,
            "--min-flex-ordinals", "3312",
            "--rdata-tier", eff_rdata_tier,
            "--serial-out", str(args.build_dir / "serial_full_kvm.log"),
        ]
        if expect_phase0:
            kvm_cmd.append("--expect-phase0-boot")
        if (full_dir / "fear_exports_table.h").is_file():
            kvm_cmd.extend(["--flex-kernel-dir", str(full_dir)])
        else:
            kvm_cmd.extend(["--profile", "full-boot"])
        if ntos is not None and ntos.is_file():
            kvm_cmd.extend(["--ntoskrnl", str(ntos)])
        if args.kvm_tag:
            kvm_cmd.extend(["--tag", args.kvm_tag])
        if args.workers > 0:
            kvm_cmd.extend(["--workers", str(args.workers)])
        if args.full_disasm:
            kvm_cmd.append("--full-disasm")
        ok, dt = _run_step("full-kvm:native_remote_build_and_boot", kvm_cmd, cwd=ROOT, env=env)
        results.append(("full-kvm:native_remote_build_and_boot", "PASS" if ok else "FAIL", dt))
        return ok

    if (full_dir / "fear_exports_table.h").is_file():
        # Reuse existing full 3,312-export flex output (never mutating full_dir).
        if not full_rdata.is_file():
            if ntos is None or not ntos.is_file():
                print("ERROR: ntoskrnl.exe needed to emit NTOSRDAT.BIN for full-kvm tier", file=sys.stderr)
                results.append(("full-kvm:emit_rdata", "FAIL", 0.0))
                return False
            t0 = time.perf_counter()
            full_rdata.parent.mkdir(parents=True, exist_ok=True)
            n_win, n_bytes = build_flex_kernel.emit_nrdt_bundle(
                ntos,
                full_rdata,
                build_flex_kernel.DEFAULT_BASE,
                sections=secs_tuple,
                include_pe_header=inc_hdr,
            )
            dt = (time.perf_counter() - t0) * 1000.0
            print(f"[full-kvm] emitted {full_rdata} (tier={tier_name}, {n_bytes} bytes, {n_win} windows) in {dt:.0f} ms")
            results.append(("full-kvm:emit_rdata", "PASS", dt))

        bcmd = [
            sys.executable,
            str(SCRIPTS_DIR / "build_blood_efi.py"),
            "--flex-kernel-dir", str(full_dir),
            "--build-dir", str(args.build_dir),
            "--cache-dir", str(args.cache_dir),
            "--out", str(full_efi),
        ]
        if args.workers > 0:
            bcmd.extend(["--workers", str(args.workers)])
        if args.full_disasm:
            bcmd.append("--full-disasm")
        ok, dt = _run_step("full-kvm:build_efi_3312", bcmd, cwd=ROOT, env=env)
        results.append(("full-kvm:build_efi_3312", "PASS" if ok else "FAIL", dt))
        if not ok:
            return False
    else:
        if ntos is None or not ntos.is_file():
            print(f"ERROR: --flex-full-dir {full_dir} missing and ntoskrnl.exe not found", file=sys.stderr)
            results.append(("full-kvm:build_full", "FAIL", 0.0))
            return False
        gen_dir = args.build_dir / "flex_full"
        bcmd = [
            sys.executable,
            str(SCRIPTS_DIR / "build_flex_kernel.py"),
            "--profile", "full-boot",
            "--ntoskrnl", str(ntos),
            "--out-dir", str(gen_dir),
            "--rdata-out", str(full_rdata),
            "--rdata-tier", eff_rdata_tier,
            "--efi-out", str(full_efi),
            "--build-dir", str(args.build_dir),
            "--cache-dir", str(args.cache_dir),
        ]
        if args.workers > 0:
            bcmd.extend(["--workers", str(args.workers)])
        if args.full_disasm:
            bcmd.append("--full-disasm")
        ok, dt = _run_step("full-kvm:flex_and_build_3312", bcmd, cwd=ROOT, env=env)
        results.append(("full-kvm:flex_and_build_3312", "PASS" if ok else "FAIL", dt))
        if not ok:
            return False
        has_phase0 = build_flex_kernel.has_phase0_boot_export(gen_dir)
        expect_phase0 = args.expect_phase0_boot or (tier_name == "full-image" and has_phase0)
        min_exports = "3282" if has_phase0 else "3276"

    kvm_cmd = [
        sys.executable,
        str(SCRIPTS_DIR / "kvm_remote.py"),
        "--host", args.kvm_host,
        "--efi", str(full_efi),
        "--flex-rdata", str(full_rdata),
        "--mode", "full",
        "--mem", "512M",
        "--expect-flex-kernel",
        "--min-flex-exports", min_exports,
        "--min-flex-ordinals", "3312",
        "--serial-out", str(args.build_dir / "serial_full_kvm.log"),
    ]
    if expect_phase0:
        kvm_cmd.append("--expect-phase0-boot")
    if args.kvm_tag:
        kvm_cmd.extend(["--tag", args.kvm_tag])
    ok, dt = _run_step("full-kvm:remote_kvm_boot", kvm_cmd, cwd=ROOT, env=env)
    results.append(("full-kvm:remote_kvm_boot", "PASS" if ok else "FAIL", dt))
    return ok


def main() -> int:
    parser = argparse.ArgumentParser(description="Tiered verification runner for PROJECTNORTH")
    parser.add_argument("--tier", choices=["fast", "drivers", "full-kvm", "all"], required=True)
    parser.add_argument("--build-dir", type=pathlib.Path, default=DEFAULT_BUILD_DIR)
    parser.add_argument("--cache-dir", type=pathlib.Path, default=DEFAULT_CACHE_DIR)
    parser.add_argument("--ntoskrnl", type=pathlib.Path, default=None)
    parser.add_argument("--flex-full-dir", "--flex-kernel-dir", dest="flex_full_dir", type=pathlib.Path, default=DEFAULT_FULL_FLEX_DIR)
    parser.add_argument("--win-drivers-dir", type=pathlib.Path, default=None)
    parser.add_argument("--require-real-sys", action="store_true", help="Fail --tier drivers if real Windows .sys drivers are absent")
    parser.add_argument("--kvm-host", default=DEFAULT_KVM_HOST)
    parser.add_argument("--kvm-tag", default="", help="Optional remote tag passed to kvm_remote.py / kvm_native_build.py")
    parser.add_argument("--native-remote", action="store_true", help="Build + boot --tier full-kvm 100%% natively on the remote 16-core KVM host (0 B EFI upload)")
    parser.add_argument("--rdata-tier", choices=["auto", "core", "tier-a", "full-boot", "full-image"], default="auto", help="NRDT data section tier for full-kvm builds (auto -> full-image)")
    parser.add_argument("--expect-phase0-boot", action="store_true", help="Explicitly require Ring-0 PE introspection + KiInitializeBootStructures Phase-0 markers")
    parser.add_argument("--workers", type=int, default=0)
    parser.add_argument("--full-disasm", action="store_true")
    parser.add_argument("--skip-blood-tests", action="store_true")
    args = parser.parse_args()

    args.build_dir = args.build_dir.resolve()
    args.cache_dir = args.cache_dir.resolve()
    args.build_dir.mkdir(parents=True, exist_ok=True)
    args.cache_dir.mkdir(parents=True, exist_ok=True)

    t_wall = time.perf_counter()
    results: list[tuple[str, str, float]] = []
    ok = True
    if args.tier == "fast":
        ok = run_tier_fast(args, results)
    elif args.tier == "drivers":
        ok = run_tier_drivers(args, results)
    elif args.tier == "full-kvm":
        ok = run_tier_full_kvm(args, results)
    elif args.tier == "all":
        ok = run_tier_fast(args, results)
        if ok:
            ok = run_tier_drivers(args, results)
        if ok:
            ok = run_tier_full_kvm(args, results)

    wall_ms = (time.perf_counter() - t_wall) * 1000.0
    print("\n================ VERIFY TIERS SUMMARY ================")
    for name, status, dt in results:
        print(f"  {name:<34s} {status:<6s} {dt:>8.0f} ms")
    print(f"  {'TOTAL':<34s} {'PASS' if ok else 'FAIL':<6s} {wall_ms:>8.0f} ms")
    print("======================================================")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
