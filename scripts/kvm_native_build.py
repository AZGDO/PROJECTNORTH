#!/usr/bin/env python3
"""100% Native 16-Core Ryzen 7 (`vellum-ubuntu`) Build + KVM Boot Pipeline.

Eliminates uploading 78–112 MB `BOOTX64.EFI` binaries over the network:
  1. Delta-rsyncs `PROJECTNORTH` (excluding `.git/`, `blood/build/`, `blood/.blood/`)
     to `<host>:~/north-native/PROJECTNORTH/` (~0.2s on repeat runs).
  2. Optionally delta-rsyncs a pre-exported local `flex_kernel_dir` (e.g.
     `/tmp/flex_wave2_master` or `/tmp/flex_full_final`) to
     `<host>:~/north-native/flex_dirs/<name>/` (or runs native Linux x86-64
     `~/flex-verify/flex` on the KVM host for `--profile core|full|full-boot`!).
  3. Compiles + links `BOOTX64.EFI` (and synthetic `.sys` test drivers if needed)
     natively on the 16-core Ryzen 7 using `~/.blood/bin/blood` + `/usr/bin/clang`
     + `~/local-lld/usr/bin/lld-link` with persistent `~/north-native/obj_cache`.
  4. Packs the FAT32 ESP locally in <0.1s and boots `-accel kvm -smp 4 -m 512M`
     via `run_blood_boot.py`, returning the full marker pass/fail verdict.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import re
import shlex
import subprocess
import sys
import tempfile
import time

import build_flex_kernel

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS_DIR.parent
DEFAULT_HOST = os.environ.get("NORTH_KVM_HOST", "vellum-ubuntu")
DEFAULT_REMOTE_ROOT = "~/north-native"
SSH_CONTROL_PATH = "/tmp/north_cm_%C"


def _ssh_base_args() -> list[str]:
    return [
        "ssh",
        "-o", "ControlMaster=auto",
        "-o", "ControlPersist=120",
        "-o", f"ControlPath={SSH_CONTROL_PATH}",
    ]


def _rsync_ssh_arg() -> str:
    return " ".join(_ssh_base_args())


def _remote_dir_expr(remote_dir: str) -> str:
    if remote_dir == "~":
        return '"$HOME"'
    if remote_dir.startswith("~/"):
        return f'"$HOME/"{shlex.quote(remote_dir[2:])}'
    return shlex.quote(remote_dir)


def _rsync_remote_dest(host: str, remote_dir: str, subpath: str = "") -> str:
    base = remote_dir.rstrip("/")
    if subpath:
        base = f"{base}/{subpath.lstrip('/')}"
    return f"{host}:{base}"


def _run_checked(cmd: list[str], label: str) -> float:
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    if proc.returncode != 0:
        print(f"ERROR: {label} failed ({proc.returncode}): {' '.join(cmd)}", file=sys.stderr)
        if proc.stdout:
            print(proc.stdout, file=sys.stderr)
        if proc.stderr:
            print(proc.stderr, file=sys.stderr)
        raise SystemExit(proc.returncode)
    return dt_ms


def run_native_remote(
    *,
    host: str = DEFAULT_HOST,
    remote_root: str = DEFAULT_REMOTE_ROOT,
    profile: str = "none",
    flex_kernel_dir: pathlib.Path | None = None,
    ntoskrnl: pathlib.Path | None = None,
    flex_rdata: pathlib.Path | None = None,
    dropin_ntoskrnl: pathlib.Path | None = None,
    dropin_flex_native_dir: pathlib.Path | None = None,
    dropin_blood_count: int = 0,
    dropin_blood_range: str = "",
    dropin_blood_filter: str = "",
    rdata_tier: str = "auto",
    mode: str = "full",
    mem: str = "512M",
    esp_mib: int = 0,
    timeout: int = 30,
    expect_flex_kernel: bool = False,
    expect_phase0_boot: bool = False,
    expect_dropin_ntoskrnl: bool = False,
    min_flex_exports: int = 0,
    min_flex_ordinals: int = 0,
    opt: str = "2",
    flex_opt: str = "1",
    workers: int = 0,
    full_disasm: bool = False,
    tag: str = "",
    serial_out: pathlib.Path | None = None,
    build_only: bool = False,
    force_local_flex: bool = False,
) -> int:
    t_all = time.perf_counter()
    rroot_expr = _remote_dir_expr(remote_root)

    if flex_kernel_dir is not None:
        flex_kernel_dir = flex_kernel_dir.resolve()
        if not (flex_kernel_dir / "fear_exports_table.h").is_file():
            print(f"ERROR: --flex-kernel-dir missing fear_exports_table.h: {flex_kernel_dir}", file=sys.stderr)
            return 1

    if tag:
        safe_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", tag)
    elif flex_kernel_dir is not None:
        safe_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", flex_kernel_dir.name)
    elif profile != "none":
        safe_tag = f"profile_{profile}"
    else:
        safe_tag = "default"

    # 1. Ensure remote directories exist and probe whether native ~/flex-verify/flex exists.
    t_sync = time.perf_counter()
    probe = subprocess.run(
        [
            *_ssh_base_args(),
            host,
            f"RROOT={rroot_expr}; mkdir -p \"$RROOT/PROJECTNORTH\" \"$RROOT/build\" \"$RROOT/obj_cache\" \"$RROOT/flex_dirs\" \"$RROOT/rdata\" \"$RROOT/dropin\" \"$RROOT/corpus\"; "
            f"[ -x \"$HOME/flex-verify/flex\" ] && echo __HAS_REMOTE_FLEX=1 || echo __HAS_REMOTE_FLEX=0",
        ],
        capture_output=True,
        text=True,
    )
    if probe.returncode != 0:
        print(f"ERROR: ssh probe to {host} failed:\n{probe.stderr}", file=sys.stderr)
        return probe.returncode
    has_remote_flex = "__HAS_REMOTE_FLEX=1" in probe.stdout

    # 2. Fast delta rsync of PROJECTNORTH sources (excluding build artifacts, .git, .blood).
    rsync_repo_cmd = [
        "rsync",
        "-az",
        "--delete",
        "-e", _rsync_ssh_arg(),
        "--exclude=.git/",
        "--exclude=blood/build/",
        "--exclude=blood/.blood/",
        "--exclude=__pycache__/",
        "--exclude=*.pyc",
        "--exclude=.DS_Store",
        f"{ROOT}/",
        _rsync_remote_dest(host, remote_root, "PROJECTNORTH/"),
    ]
    repo_sync_ms = _run_checked(rsync_repo_cmd, "rsync PROJECTNORTH")

    # 3. Sync pre-exported flex_kernel_dir or prepare native flex export on remote.
    remote_flex_dir_expr = ""
    remote_use_native_flex = False
    flex_sync_ms = 0.0
    rdata_sync_ms = 0.0
    remote_rdata_expr = ""

    eff_ntos = ntoskrnl.resolve() if ntoskrnl is not None else build_flex_kernel.find_default_ntoskrnl()

    if flex_kernel_dir is not None:
        flex_dest_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", flex_kernel_dir.name)
        rsync_flex_cmd = [
            "rsync",
            "-az",
            "--delete",
            "-e", _rsync_ssh_arg(),
            "--exclude=.blood/",
            "--exclude=.DS_Store",
            f"{flex_kernel_dir}/",
            _rsync_remote_dest(host, remote_root, f"flex_dirs/{flex_dest_name}/"),
        ]
        flex_sync_ms = _run_checked(rsync_flex_cmd, f"rsync flex dir {flex_kernel_dir.name}")
        remote_flex_dir_expr = f'"$RROOT/flex_dirs/"{shlex.quote(flex_dest_name)}'
    elif profile != "none":
        if has_remote_flex and not force_local_flex:
            if eff_ntos is None or not eff_ntos.is_file():
                print("ERROR: --profile requires local ntoskrnl.exe (pass --ntoskrnl or place at /tmp/flex-corpus/ntoskrnl.exe)", file=sys.stderr)
                return 1
            flex_sync_ms = _run_checked(
                ["rsync", "-az", "-e", _rsync_ssh_arg(), str(eff_ntos), _rsync_remote_dest(host, remote_root, "corpus/ntoskrnl.exe")],
                "rsync ntoskrnl.exe for native remote flex",
            )
            remote_use_native_flex = True
            remote_flex_dir_expr = f'"$RROOT/flex_dirs/"{shlex.quote(f"native_{safe_tag}")}'
        else:
            # Generate flex workspace locally, then delta-rsync only the generated .blood files to remote.
            if eff_ntos is None or not eff_ntos.is_file():
                print("ERROR: --profile requires ntoskrnl.exe (pass --ntoskrnl or place at /tmp/flex-corpus/ntoskrnl.exe)", file=sys.stderr)
                return 1
            local_stage = pathlib.Path(tempfile.gettempdir()) / f"north_native_flex_{safe_tag}"
            local_stage.mkdir(parents=True, exist_ok=True)
            gen_cmd = [
                sys.executable,
                str(SCRIPTS_DIR / "build_flex_kernel.py"),
                "--profile", profile,
                "--ntoskrnl", str(eff_ntos),
                "--out-dir", str(local_stage),
                "--rdata-tier", rdata_tier,
                "--generate-only",
            ]
            gen_ms = _run_checked(gen_cmd, f"local flex export ({profile})")
            flex_sync_ms = gen_ms + _run_checked(
                [
                    "rsync", "-az", "--delete", "-e", _rsync_ssh_arg(), "--exclude=.blood/", "--exclude=.DS_Store",
                    f"{local_stage}/",
                    _rsync_remote_dest(host, remote_root, f"flex_dirs/local_{safe_tag}/"),
                ],
                f"rsync generated flex dir ({profile})",
            )
            remote_flex_dir_expr = f'"$RROOT/flex_dirs/"{shlex.quote(f"local_{safe_tag}")}'
            if flex_rdata is None and (local_stage / "NTOSRDAT.BIN").is_file():
                remote_rdata_expr = f'"$RROOT/flex_dirs/"{shlex.quote(f"local_{safe_tag}")}"/NTOSRDAT.BIN"'

    has_phase0_export = (profile == "full-boot") or build_flex_kernel.has_phase0_boot_export(flex_kernel_dir)
    eff_rdata_tier_arg = rdata_tier
    if eff_rdata_tier_arg == "auto" and has_phase0_export:
        eff_rdata_tier_arg = "full-image"
    secs_tuple, inc_hdr, resolved_tier_name = build_flex_kernel.resolve_rdata_tier(eff_rdata_tier_arg, profile)
    eff_expect_phase0 = expect_phase0_boot or (resolved_tier_name == "full-image" and has_phase0_export)

    # 4. Stage NTOSRDAT.BIN if needed (when not already generated inside remote_flex_dir).
    need_rdata = (flex_rdata is not None) or (
        (flex_kernel_dir is not None or expect_flex_kernel) and not remote_use_native_flex and not remote_rdata_expr
    )
    if need_rdata:
        rdata_src = flex_rdata.resolve() if flex_rdata is not None else None
        tmp_rdata_file: pathlib.Path | None = None
        if rdata_src is None:
            if flex_kernel_dir is not None and (flex_kernel_dir / "NTOSRDAT.BIN").is_file() and eff_rdata_tier_arg == "auto":
                rdata_src = (flex_kernel_dir / "NTOSRDAT.BIN").resolve()
            elif eff_ntos is not None and eff_ntos.is_file():
                tmp_rdata_file = pathlib.Path(tempfile.gettempdir()) / f"north_native_nrdt_{resolved_tier_name}.bin"
                n_win, n_bytes = build_flex_kernel.emit_nrdt_bundle(
                    eff_ntos,
                    tmp_rdata_file,
                    build_flex_kernel.DEFAULT_BASE,
                    sections=secs_tuple,
                    include_pe_header=inc_hdr,
                )
                print(f"[kvm-native] prepared NTOSRDAT.BIN (tier={resolved_tier_name}, {n_win} windows, {n_bytes:,} B)")
                rdata_src = tmp_rdata_file
        if rdata_src is not None and rdata_src.is_file():
            rdata_remote_name = f"NTOSRDAT_{safe_tag}_{resolved_tier_name}.BIN"
            rdata_sync_ms = _run_checked(
                ["rsync", "-az", "-e", _rsync_ssh_arg(), str(rdata_src), _rsync_remote_dest(host, remote_root, f"rdata/{rdata_remote_name}")],
                "rsync NTOSRDAT.BIN",
            )
            remote_rdata_expr = f'"$RROOT/rdata/"{shlex.quote(rdata_remote_name)}'

    # 4b. Stage optional drop-in PE32+ ntoskrnl_blood.exe -> /NORTH/NTOSBLD.EXE
    #     (either prebuilt local PE via --dropin-ntoskrnl, or linked natively on remote via --dropin-flex-native-dir).
    remote_dropin_expr = ""
    remote_dropin_native_dir_expr = ""
    dropin_sync_ms = 0.0
    if dropin_ntoskrnl is not None:
        dropin_src = dropin_ntoskrnl.resolve()
        if not dropin_src.is_file():
            print(f"ERROR: --dropin-ntoskrnl file not found: {dropin_src}", file=sys.stderr)
            return 1
        dropin_remote_name = f"NTOSBLD_{safe_tag}.EXE"
        dropin_sync_ms = _run_checked(
            ["rsync", "-az", "-e", _rsync_ssh_arg(), str(dropin_src), _rsync_remote_dest(host, remote_root, f"dropin/{dropin_remote_name}")],
            "rsync drop-in NTOSBLD.EXE",
        )
        remote_dropin_expr = f'"$RROOT/dropin/"{shlex.quote(dropin_remote_name)}'
    elif dropin_flex_native_dir is not None:
        dn_dir = dropin_flex_native_dir.resolve()
        if not (dn_dir / "fear_native_manifest.tsv").is_file():
            print(f"ERROR: --dropin-flex-native-dir missing fear_native_manifest.tsv: {dn_dir}", file=sys.stderr)
            return 1
        if eff_ntos is None or not eff_ntos.is_file():
            print("ERROR: --dropin-flex-native-dir requires local ntoskrnl.exe", file=sys.stderr)
            return 1
        dn_name = re.sub(r"[^A-Za-z0-9_.-]+", "_", dn_dir.name)
        t_dn = time.perf_counter()
        _run_checked(
            ["rsync", "-az", "-e", _rsync_ssh_arg(), str(eff_ntos), _rsync_remote_dest(host, remote_root, "corpus/ntoskrnl.exe")],
            "rsync ntoskrnl.exe for native remote flex_pe_link",
        )
        _run_checked(
            [
                "rsync", "-az", "--delete", "-e", _rsync_ssh_arg(),
                "--exclude=.blood/", "--exclude=.DS_Store",
                f"{dn_dir}/",
                _rsync_remote_dest(host, remote_root, f"flex_dirs/{dn_name}/"),
            ],
            f"rsync native-x64 dir {dn_dir.name}",
        )
        dropin_sync_ms = (time.perf_counter() - t_dn) * 1000.0
        remote_dropin_native_dir_expr = f'"$RROOT/flex_dirs/"{shlex.quote(dn_name)}'
        remote_dropin_expr = f'"$RROOT/dropin/"{shlex.quote(f"NTOSBLD_{safe_tag}.EXE")}'

    sync_ms = (time.perf_counter() - t_sync) * 1000.0
    print(
        f"[kvm-native] sync -> {host} done in {sync_ms:.0f} ms "
        f"(repo={repo_sync_ms:.0f} ms, flex={flex_sync_ms:.0f} ms, rdata={rdata_sync_ms:.0f} ms, dropin={dropin_sync_ms:.0f} ms, "
        f"remote_flex={'native' if remote_use_native_flex else ('synced' if remote_flex_dir_expr else 'none')})"
    )

    # 5. Build natively on 16-core Ryzen 7 + pack ESP + boot KVM.
    remote_lines: list[str] = [
        "set -e",
        'export PATH="$HOME/.blood/bin:$PATH"',
        f"RROOT={rroot_expr}",
        'REPO="$RROOT/PROJECTNORTH"',
        f'BDIR="$RROOT/build/"{shlex.quote(safe_tag)}',
        'CACHE="$RROOT/obj_cache"',
        f'EFI="$RROOT/build/"{shlex.quote(f"BOOTX64_{safe_tag}.EFI")}',
        'mkdir -p "$BDIR" "$CACHE"',
        'cd "$REPO"',
    ]
    if mode == "full":
        remote_lines.append(
            'if [ ! -f "$REPO/blood/build/north_test_drv.sys" ] || [ ! -f "$REPO/blood/build/north_wdm_full.sys" ] || [ ! -f "$REPO/blood/build/north_part_drv.sys" ]; then '
            'python3 -u scripts/build_test_sys.py; fi'
        )

    remote_lines.append('echo "__NORTH_NATIVE_BUILD_START__=$(date +%s%3N)"')
    if remote_use_native_flex:
        bfk_parts = [
            "python3", "-u", "scripts/build_flex_kernel.py",
            "--profile", shlex.quote(profile),
            "--ntoskrnl", '"$RROOT/corpus/ntoskrnl.exe"',
            "--out-dir", remote_flex_dir_expr,
            "--efi-out", '"$EFI"',
            "--build-dir", '"$BDIR"',
            "--cache-dir", '"$CACHE"',
            "--rdata-tier", shlex.quote(rdata_tier),
            "--opt", shlex.quote(opt),
            "--flex-opt", shlex.quote(flex_opt),
        ]
        if workers > 0:
            bfk_parts.extend(["--workers", str(workers)])
        if full_disasm:
            bfk_parts.append("--full-disasm")
        remote_lines.append(" ".join(bfk_parts))
        remote_rdata_expr = f"{remote_flex_dir_expr}/NTOSRDAT.BIN"
    else:
        bbe_parts = [
            "python3", "-u", "scripts/build_blood_efi.py",
            "--build-dir", '"$BDIR"',
            "--cache-dir", '"$CACHE"',
            "--out", '"$EFI"',
            "--opt", shlex.quote(opt),
            "--flex-opt", shlex.quote(flex_opt),
        ]
        if remote_flex_dir_expr:
            bbe_parts.extend(["--flex-kernel-dir", remote_flex_dir_expr])
        if workers > 0:
            bbe_parts.extend(["--workers", str(workers)])
        if full_disasm:
            bbe_parts.append("--full-disasm")
        remote_lines.append(" ".join(bbe_parts))
    if remote_dropin_native_dir_expr:
        fpl_parts = [
            "python3", "-u", "scripts/flex_pe_link.py",
            "--base-ntoskrnl", '"$RROOT/corpus/ntoskrnl.exe"',
            "--flex-native-dir", remote_dropin_native_dir_expr,
            "--build-dir", '"$BDIR/dropin_link"',
            "--cache-dir", '"$CACHE"',
            "--out", remote_dropin_expr,
            "--opt", shlex.quote(opt),
            "--flex-opt", shlex.quote(flex_opt),
        ]
        if dropin_blood_count > 0:
            fpl_parts.extend(["--blood-count", str(dropin_blood_count)])
        if dropin_blood_range:
            fpl_parts.extend(["--blood-range", shlex.quote(dropin_blood_range)])
        if dropin_blood_filter:
            fpl_parts.extend(["--blood-filter", shlex.quote(dropin_blood_filter)])
        if workers > 0:
            fpl_parts.extend(["--workers", str(workers)])
        remote_lines.append(" ".join(fpl_parts))

    remote_lines.append('echo "__NORTH_NATIVE_BUILD_END__=$(date +%s%3N)"')

    if not build_only:
        remote_lines.append('echo "__NORTH_NATIVE_BOOT_START__=$(date +%s%3N)"')
        boot_parts = [
            "python3", "-u", "scripts/run_blood_boot.py",
            "--mode", shlex.quote(mode),
            "--accel", "kvm",
            "--mem", shlex.quote(mem),
            "--esp-mib", str(esp_mib),
            "--timeout", str(timeout),
            "--efi", '"$EFI"',
            "--img", '"$BDIR/esp.img"',
            "--vars", '"$BDIR/OVMF_VARS.fd"',
            "--serial", '"$BDIR/serial.log"',
        ]
        if expect_flex_kernel or bool(remote_flex_dir_expr):
            boot_parts.append("--expect-flex-kernel")
        if eff_expect_phase0:
            boot_parts.append("--expect-phase0-boot")
        if expect_dropin_ntoskrnl:
            boot_parts.append("--expect-dropin-ntoskrnl")
        if min_flex_exports > 0:
            boot_parts.extend(["--min-flex-exports", str(min_flex_exports)])
        if min_flex_ordinals > 0:
            boot_parts.extend(["--min-flex-ordinals", str(min_flex_ordinals)])
        if remote_rdata_expr:
            boot_parts.extend(["--flex-rdata", remote_rdata_expr])
        if remote_dropin_expr:
            boot_parts.extend(["--dropin-ntoskrnl", remote_dropin_expr])
        remote_lines.append("BOOT_RC=0")
        remote_lines.append(" ".join(boot_parts) + " || BOOT_RC=$?")
        remote_lines.append('printf "\\n__NORTH_NATIVE_BOOT_END__=%s\\n" "$(date +%s%3N)"')
        remote_lines.append('exit "$BOOT_RC"')

    remote_script = "\n".join(remote_lines)
    t_remote = time.perf_counter()
    proc = subprocess.Popen(
        [*_ssh_base_args(), host, "bash -s"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(remote_script + "\n")
    proc.stdin.close()

    captured: list[str] = []
    markers_ts: dict[str, int] = {}
    for line in proc.stdout:
        stripped = line.strip()
        if stripped.startswith("__NORTH_NATIVE_") and "=" in stripped:
            k, v = stripped.split("=", 1)
            try:
                markers_ts[k] = int(v)
            except ValueError:
                pass
            continue
        sys.stdout.write(line)
        sys.stdout.flush()
        captured.append(line)
    rc = proc.wait()
    remote_ms = (time.perf_counter() - t_remote) * 1000.0
    total_ms = (time.perf_counter() - t_all) * 1000.0

    if serial_out is not None:
        full_out = "".join(captured)
        start_tok = "--- SERIAL OUTPUT START ---\n"
        end_tok = "--- SERIAL OUTPUT END ---"
        s_idx = full_out.find(start_tok)
        e_idx = full_out.find(end_tok)
        serial_body = full_out[s_idx + len(start_tok) : e_idx] if (s_idx != -1 and e_idx != -1 and e_idx > s_idx) else full_out
        serial_out.parent.mkdir(parents=True, exist_ok=True)
        serial_out.write_text(serial_body, encoding="utf-8")

    b_ms = (
        markers_ts["__NORTH_NATIVE_BUILD_END__"] - markers_ts["__NORTH_NATIVE_BUILD_START__"]
        if ("__NORTH_NATIVE_BUILD_END__" in markers_ts and "__NORTH_NATIVE_BUILD_START__" in markers_ts)
        else 0
    )
    k_ms = (
        markers_ts["__NORTH_NATIVE_BOOT_END__"] - markers_ts["__NORTH_NATIVE_BOOT_START__"]
        if ("__NORTH_NATIVE_BOOT_END__" in markers_ts and "__NORTH_NATIVE_BOOT_START__" in markers_ts)
        else 0
    )
    verdict = "PASS" if rc == 0 else f"FAIL(rc={rc})"
    print(
        f"[kvm-native] host={host} | sync={sync_ms:.0f} ms (efi_upload=0 B!) | "
        f"native_build={b_ms} ms | esp+kvm_boot={k_ms} ms | remote={remote_ms:.0f} ms | "
        f"total={total_ms:.0f} ms | verdict={verdict}"
    )
    return rc


def main() -> int:
    parser = argparse.ArgumentParser(description="100% native 16-core Ryzen 7 build + KVM boot pipeline")
    parser.add_argument("--host", default=DEFAULT_HOST, help="Remote Linux KVM host (default: vellum-ubuntu)")
    parser.add_argument("--remote-root", default=DEFAULT_REMOTE_ROOT, help="Remote workspace root (default: ~/north-native)")
    parser.add_argument("--profile", choices=["none", "core", "full", "full-boot"], default="none", help="Flex profile to export & build")
    parser.add_argument("--flex-kernel-dir", type=pathlib.Path, default=None, help="Pre-exported local flex --kernel directory to sync & build natively on remote")
    parser.add_argument("--ntoskrnl", type=pathlib.Path, default=None, help="Path to local ntoskrnl.exe (for NTOSRDAT.BIN / flex export)")
    parser.add_argument("--flex-rdata", type=pathlib.Path, default=None, help="Prebuilt local NTOSRDAT.BIN to sync")
    parser.add_argument("--dropin-ntoskrnl", type=pathlib.Path, default=None, help="Drop-in PE32+ ntoskrnl_blood.exe to stage into /NORTH/NTOSBLD.EXE")
    parser.add_argument("--dropin-flex-native-dir", type=pathlib.Path, default=None, help="Sync flex --native-x64 dir and link NTOSBLD.EXE natively on the 16-core KVM host (0 B PE upload)")
    parser.add_argument("--dropin-blood-count", type=int, default=0)
    parser.add_argument("--dropin-blood-range", default="")
    parser.add_argument("--dropin-blood-filter", default="")
    parser.add_argument("--rdata-tier", choices=["auto", "core", "tier-a", "full-boot", "full-image"], default="auto")
    parser.add_argument("--mode", choices=["stub", "full"], default="full")
    parser.add_argument("--mem", default="512M")
    parser.add_argument("--esp-mib", type=int, default=0)
    parser.add_argument("--timeout", type=int, default=30)
    parser.add_argument("--expect-flex-kernel", action="store_true")
    parser.add_argument("--expect-phase0-boot", action="store_true")
    parser.add_argument("--expect-dropin-ntoskrnl", action="store_true")
    parser.add_argument("--min-flex-exports", type=int, default=0)
    parser.add_argument("--min-flex-ordinals", type=int, default=0)
    parser.add_argument("--opt", default="2")
    parser.add_argument("--flex-opt", default="1")
    parser.add_argument("--workers", type=int, default=0)
    parser.add_argument("--full-disasm", action="store_true")
    parser.add_argument("--tag", default="")
    parser.add_argument("--serial-out", type=pathlib.Path, default=None)
    parser.add_argument("--build-only", action="store_true")
    parser.add_argument("--force-local-flex", action="store_true", help="Run flex export locally even if remote ~/flex-verify/flex exists")
    args = parser.parse_args()

    return run_native_remote(
        host=args.host,
        remote_root=args.remote_root,
        profile=args.profile,
        flex_kernel_dir=args.flex_kernel_dir,
        ntoskrnl=args.ntoskrnl,
        flex_rdata=args.flex_rdata,
        dropin_ntoskrnl=args.dropin_ntoskrnl,
        dropin_flex_native_dir=args.dropin_flex_native_dir,
        dropin_blood_count=args.dropin_blood_count,
        dropin_blood_range=args.dropin_blood_range,
        dropin_blood_filter=args.dropin_blood_filter,
        rdata_tier=args.rdata_tier,
        mode=args.mode,
        mem=args.mem,
        esp_mib=args.esp_mib,
        timeout=args.timeout,
        expect_flex_kernel=args.expect_flex_kernel,
        expect_phase0_boot=args.expect_phase0_boot,
        expect_dropin_ntoskrnl=args.expect_dropin_ntoskrnl,
        min_flex_exports=args.min_flex_exports,
        min_flex_ordinals=args.min_flex_ordinals,
        opt=args.opt,
        flex_opt=args.flex_opt,
        workers=args.workers,
        full_disasm=args.full_disasm,
        tag=args.tag,
        serial_out=args.serial_out,
        build_only=args.build_only,
        force_local_flex=args.force_local_flex,
    )


if __name__ == "__main__":
    raise SystemExit(main())
