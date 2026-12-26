#!/usr/bin/env python3
"""Fast remote KVM verification runner for PROJECTNORTH BOOTX64.EFI.

Uploads ONLY changed payload files (BOOTX64.EFI, optional NTOSRDAT.BIN, helper
scripts, and requested .sys drivers) over a single streaming zstd/gzip tar pipe
to a remote Linux KVM host (default: `vellum-ubuntu:~/north-kvm/`), packs the
FAT32 ESP locally on the KVM host in <1s using `run_blood_boot.py`, boots
`-accel kvm -smp 4 -m 512M`, and returns the full marker pass/fail verdict.
"""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import gzip
import hashlib
import io
import os
import pathlib
import re
import shlex
import subprocess
import sys
import tarfile
import threading
import time

import north_toolchain

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS_DIR.parent
DEFAULT_EFI = ROOT / "blood" / "build" / "BOOTX64.EFI"
DEFAULT_FLEX_RDATA = ROOT / "blood" / "build" / "flex_ntoskrnl" / "NTOSRDAT.BIN"
DEFAULT_HOST = os.environ.get("NORTH_KVM_HOST", "vellum-ubuntu")
DEFAULT_REMOTE_DIR = "~/north-kvm"
SSH_CONTROL_PATH = "/tmp/north_cm_%C"


def _ssh_base_args() -> list[str]:
    return [
        "ssh",
        "-o", "ControlMaster=auto",
        "-o", "ControlPersist=120",
        "-o", f"ControlPath={SSH_CONTROL_PATH}",
    ]

SYNTHETIC_SYS_NAMES = (
    "north_test_drv.sys",
    "north_wdm_full.sys",
    "north_part_drv.sys",
)

REAL_SYS_CHECK_NAMES = (
    "beep.sys",
    "fs_rec.sys",
    "3ware.sys",
    "amdsata.sys",
    "nvstor.sys",
    "storahci.sys",
    "hidusb.sys",
    "volume.sys",
    "kbdclass.sys",
    "mouclass.sys",
    "disk.sys",
    "partmgr.sys",
    "mountmgr.sys",
    "volmgr.sys",
)

REAL_SYS_EXEC_NAMES = ("volume.sys", "beep.sys")


def _remote_dir_expr(remote_dir: str) -> str:
    """Return a shell-safe expression for remote_dir preserving leading ~ expansion."""
    if remote_dir == "~":
        return '"$HOME"'
    if remote_dir.startswith("~/"):
        rest = remote_dir[2:]
        return f'"$HOME/"{shlex.quote(rest)}'
    return shlex.quote(remote_dir)


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            chunk = f.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _find_test_sys(name: str, test_sys_dir: pathlib.Path | None, efi_path: pathlib.Path) -> pathlib.Path | None:
    candidates: list[pathlib.Path] = []
    if test_sys_dir is not None:
        candidates.append(test_sys_dir / name)
    candidates.extend([
        ROOT / "blood" / "build" / name,
        efi_path.parent / name,
    ])
    for p in candidates:
        if p.is_file():
            return p
    return None


def _probe_remote(host: str, remote_dir: str, rel_paths: list[str]) -> tuple[bool, dict[str, str]]:
    """Single SSH round-trip to ensure remote_dir exists, detect zstd, and read existing SHA-256 hashes."""
    rdir_expr = _remote_dir_expr(remote_dir)
    quoted_files = " ".join(shlex.quote(r) for r in rel_paths)
    probe_cmd = (
        f"RDIR={rdir_expr}; mkdir -p \"$RDIR\"; "
        f"command -v zstd >/dev/null 2>&1 && echo __HAS_ZSTD=1 || echo __HAS_ZSTD=0; "
        f"cd \"$RDIR\" && sha256sum -- {quoted_files} 2>/dev/null || true"
    )
    proc = subprocess.run([*_ssh_base_args(), host, probe_cmd], capture_output=True, text=True)
    if proc.returncode != 0:
        print(f"ERROR: ssh probe to {host} failed ({proc.returncode}):", file=sys.stderr)
        if proc.stderr:
            print(proc.stderr.strip(), file=sys.stderr)
        raise SystemExit(proc.returncode)
    has_zstd = False
    hashes: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line == "__HAS_ZSTD=1":
            has_zstd = True
            continue
        if line == "__HAS_ZSTD=0":
            has_zstd = False
            continue
        parts = line.split(None, 1)
        if len(parts) == 2 and len(parts[0]) == 64:
            digest, fname = parts
            hashes[fname.lstrip("*")] = digest.lower()
    return has_zstd, hashes


def _write_tar_stream(fileobj, items: list[tuple[str, pathlib.Path]]) -> int:
    """Stream clean POSIX tar archive (no macOS xattrs/AppleDouble) into fileobj. Returns raw payload bytes."""
    raw_total = 0
    with tarfile.open(fileobj=fileobj, mode="w|", format=tarfile.PAX_FORMAT) as tf:
        for rel, src in items:
            st = src.stat()
            ti = tarfile.TarInfo(name=rel)
            ti.size = st.st_size
            ti.mtime = int(st.st_mtime)
            ti.mode = 0o755 if rel.endswith(".py") else 0o644
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            with src.open("rb") as f:
                tf.addfile(ti, f)
            raw_total += st.st_size
    return raw_total


class _CountingSink:
    def __init__(self, inner) -> None:
        self._inner = inner
        self.bytes_written = 0

    def write(self, data: bytes) -> int:
        n = self._inner.write(data)
        self.bytes_written += len(data)
        return n

    def flush(self) -> None:
        self._inner.flush()


def _stream_upload(
    host: str,
    remote_dir: str,
    items: list[tuple[str, pathlib.Path]],
    use_zstd: bool,
    zstd_exe: pathlib.Path | None,
) -> tuple[int, int, str]:
    """Stream compressed tar of changed files directly into remote_dir. Returns (raw_bytes, wire_bytes, comp_name)."""
    rdir_expr = _remote_dir_expr(remote_dir)
    if use_zstd and zstd_exe is not None:
        remote_cmd = f"set -e; RDIR={rdir_expr}; mkdir -p \"$RDIR\"; cd \"$RDIR\"; zstd -dc | tar -xf -"
        comp_proc = subprocess.Popen(
            [str(zstd_exe), "-3", "-T0", "-c"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        ssh_proc = subprocess.Popen(
            [*_ssh_base_args(), host, remote_cmd],
            stdin=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert comp_proc.stdin is not None and comp_proc.stdout is not None and ssh_proc.stdin is not None

        raw_holder = [0]
        writer_err: list[BaseException] = []

        def _writer() -> None:
            try:
                raw_holder[0] = _write_tar_stream(comp_proc.stdin, items)
            except BaseException as exc:
                writer_err.append(exc)
            finally:
                try:
                    comp_proc.stdin.close()
                except OSError:
                    pass

        t = threading.Thread(target=_writer, daemon=True)
        t.start()
        wire_bytes = 0
        try:
            while True:
                chunk = comp_proc.stdout.read(262144)
                if not chunk:
                    break
                ssh_proc.stdin.write(chunk)
                wire_bytes += len(chunk)
        finally:
            try:
                ssh_proc.stdin.close()
            except OSError:
                pass
            comp_proc.stdout.close()

        t.join()
        comp_err = comp_proc.stderr.read().decode("utf-8", errors="replace") if comp_proc.stderr else ""
        ssh_err = ssh_proc.stderr.read().decode("utf-8", errors="replace") if ssh_proc.stderr else ""
        comp_rc = comp_proc.wait()
        ssh_rc = ssh_proc.wait()
        if writer_err:
            raise writer_err[0]
        if comp_rc != 0 or ssh_rc != 0:
            raise SystemExit(
                f"ERROR: zstd upload failed (zstd_rc={comp_rc}, ssh_rc={ssh_rc})\n{comp_err}\n{ssh_err}"
            )
        return raw_holder[0], wire_bytes, "zstd"

    # Fallback: streaming gzip level 1 (stdlib zlib -> remote gzip -dc | tar -xf -).
    remote_cmd = f"set -e; RDIR={rdir_expr}; mkdir -p \"$RDIR\"; cd \"$RDIR\"; gzip -dc | tar -xf -"
    ssh_proc = subprocess.Popen(
        [*_ssh_base_args(), host, remote_cmd],
        stdin=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert ssh_proc.stdin is not None
    sink = _CountingSink(ssh_proc.stdin)
    raw_total = 0
    try:
        with gzip.GzipFile(fileobj=sink, mode="wb", compresslevel=1) as gz:
            raw_total = _write_tar_stream(gz, items)
    finally:
        try:
            ssh_proc.stdin.close()
        except OSError:
            pass
    ssh_err = ssh_proc.stderr.read().decode("utf-8", errors="replace") if ssh_proc.stderr else ""
    ssh_rc = ssh_proc.wait()
    if ssh_rc != 0:
        raise SystemExit(f"ERROR: gzip upload failed (ssh_rc={ssh_rc})\n{ssh_err}")
    return raw_total, sink.bytes_written, "gzip"


def run_remote_kvm(
    *,
    host: str = DEFAULT_HOST,
    remote_dir: str = DEFAULT_REMOTE_DIR,
    efi_path: pathlib.Path = DEFAULT_EFI,
    flex_rdata: pathlib.Path | None = None,
    dropin_ntoskrnl: pathlib.Path | None = None,
    mode: str = "full",
    mem: str = "512M",
    esp_mib: int = 0,
    timeout: int = 30,
    expect_flex_kernel: bool = False,
    expect_phase0_boot: bool = False,
    expect_dropin_ntoskrnl: bool = False,
    min_flex_exports: int = 0,
    min_flex_ordinals: int = 0,
    check_real_sys: bool = False,
    exec_real_sys: bool = False,
    win_drivers_dir: pathlib.Path | None = None,
    test_sys_dir: pathlib.Path | None = None,
    serial_out: pathlib.Path | None = None,
    tag: str = "",
    compressor: str = "auto",
) -> int:
    t_all = time.perf_counter()
    efi_path = efi_path.resolve()
    if not efi_path.is_file():
        print(f"ERROR: EFI binary not found: {efi_path}", file=sys.stderr)
        return 1

    # Sanitize tag / artifact naming so concurrent or distinct runs do not clobber each other.
    if tag:
        safe_tag = re.sub(r"[^A-Za-z0-9_.-]+", "_", tag)
        efi_remote_name = f"BOOTX64_{safe_tag}.EFI"
        run_stem = safe_tag
    else:
        efi_remote_name = efi_path.name
        run_stem = re.sub(r"[^A-Za-z0-9_.-]+", "_", efi_path.stem)

    upload_map: dict[str, pathlib.Path] = {
        "north_toolchain.py": SCRIPTS_DIR / "north_toolchain.py",
        "run_blood_boot.py": SCRIPTS_DIR / "run_blood_boot.py",
        efi_remote_name: efi_path,
    }

    if mode == "full":
        for sys_name in SYNTHETIC_SYS_NAMES:
            sp = _find_test_sys(sys_name, test_sys_dir, efi_path)
            if sp is None:
                print(
                    f"ERROR: synthetic test driver missing: {sys_name} (run scripts/build_test_sys.py first)",
                    file=sys.stderr,
                )
                return 1
            upload_map[sys_name] = sp

    eff_rdata = flex_rdata.resolve() if flex_rdata is not None else None
    if eff_rdata is None and expect_flex_kernel:
        for cand in (efi_path.parent / "NTOSRDAT.BIN", DEFAULT_FLEX_RDATA):
            if cand.is_file():
                eff_rdata = cand.resolve()
                break
    if eff_rdata is not None:
        if not eff_rdata.is_file():
            print(f"ERROR: --flex-rdata file not found: {eff_rdata}", file=sys.stderr)
            return 1
        upload_map["NTOSRDAT.BIN"] = eff_rdata

    eff_dropin = dropin_ntoskrnl.resolve() if dropin_ntoskrnl is not None else None
    dropin_remote_name = ""
    if eff_dropin is not None:
        if not eff_dropin.is_file():
            print(f"ERROR: --dropin-ntoskrnl file not found: {eff_dropin}", file=sys.stderr)
            return 1
        dropin_remote_name = f"NTOSBLD_{run_stem}.EXE" if tag else "NTOSBLD.EXE"
        upload_map[dropin_remote_name] = eff_dropin

    remote_win_drv = False
    if mode == "full" and (check_real_sys or exec_real_sys):
        if win_drivers_dir is None or not win_drivers_dir.is_dir():
            print("ERROR: --check-real-sys/--exec-real-sys requires --win-drivers-dir", file=sys.stderr)
            return 1
        needed_drv: list[str] = []
        if check_real_sys:
            needed_drv.extend(REAL_SYS_CHECK_NAMES)
        if exec_real_sys:
            for n in REAL_SYS_EXEC_NAMES:
                if n not in needed_drv:
                    needed_drv.append(n)
        for fname in needed_drv:
            p = win_drivers_dir / fname
            if not p.is_file():
                print(f"ERROR: real driver not found: {p}", file=sys.stderr)
                return 1
            upload_map[f"win_drivers/{fname}"] = p.resolve()
        remote_win_drv = True

    # 1. Hash local files & probe remote hashes in parallel/fast path.
    t_up = time.perf_counter()
    rel_keys = sorted(upload_map.keys())
    with ThreadPoolExecutor(max_workers=min(8, len(rel_keys))) as pool:
        local_hash_list = list(pool.map(lambda k: _sha256_file(upload_map[k]), rel_keys))
    local_hashes = dict(zip(rel_keys, local_hash_list))

    remote_has_zstd, remote_hashes = _probe_remote(host, remote_dir, rel_keys)
    to_upload = [(rel, upload_map[rel]) for rel in rel_keys if remote_hashes.get(rel) != local_hashes[rel]]

    raw_bytes = 0
    wire_bytes = 0
    comp_used = "cached"
    if to_upload:
        local_zstd = north_toolchain.find_zstd()
        use_zstd = (compressor in ("auto", "zstd")) and remote_has_zstd and (local_zstd is not None)
        if compressor == "zstd" and not use_zstd:
            print("  note: zstd requested but unavailable on local or remote host; falling back to gzip")
        raw_bytes, wire_bytes, comp_used = _stream_upload(
            host, remote_dir, to_upload, use_zstd=use_zstd, zstd_exe=local_zstd
        )
    upload_ms = (time.perf_counter() - t_up) * 1000.0
    if to_upload:
        ratio = (raw_bytes / wire_bytes) if wire_bytes > 0 else 1.0
        mib_s = (raw_bytes / (1024 * 1024)) / max(upload_ms / 1000.0, 1e-6)
        print(
            f"[kvm-remote] uploaded {len(to_upload)}/{len(rel_keys)} file(s) via {comp_used}: "
            f"{raw_bytes:,} B -> {wire_bytes:,} B ({ratio:.2f}x) in {upload_ms:.0f} ms ({mib_s:.1f} MiB/s eff)"
        )
    else:
        print(f"[kvm-remote] all {len(rel_keys)} file(s) already up to date on {host} (checked in {upload_ms:.0f} ms)")

    # 2. Pack FAT32 ESP locally on KVM host + boot QEMU KVM.
    rdir_expr = _remote_dir_expr(remote_dir)
    boot_args = [
        "python3",
        "-u",
        '"$RDIR/run_blood_boot.py"',
        "--efi",
        f'"$RDIR/"{shlex.quote(efi_remote_name)}',
        "--img",
        f'"$RDIR/"{shlex.quote(f"esp_{run_stem}.img")}',
        "--vars",
        f'"$RDIR/"{shlex.quote(f"OVMF_VARS_{run_stem}.fd")}',
        "--serial",
        f'"$RDIR/"{shlex.quote(f"serial_{run_stem}.log")}',
        "--test-sys-dir",
        '"$RDIR"',
        "--mode",
        shlex.quote(mode),
        "--accel",
        "kvm",
        "--mem",
        shlex.quote(mem),
        "--esp-mib",
        str(esp_mib),
        "--timeout",
        str(timeout),
    ]
    if expect_flex_kernel:
        boot_args.append("--expect-flex-kernel")
    if expect_phase0_boot:
        boot_args.append("--expect-phase0-boot")
    if expect_dropin_ntoskrnl:
        boot_args.append("--expect-dropin-ntoskrnl")
    if min_flex_exports > 0:
        boot_args.extend(["--min-flex-exports", str(min_flex_exports)])
    if min_flex_ordinals > 0:
        boot_args.extend(["--min-flex-ordinals", str(min_flex_ordinals)])
    if eff_rdata is not None:
        boot_args.extend(["--flex-rdata", '"$RDIR/NTOSRDAT.BIN"'])
    if dropin_remote_name:
        boot_args.extend(["--dropin-ntoskrnl", f'"$RDIR/"{shlex.quote(dropin_remote_name)}'])
    if check_real_sys:
        boot_args.append("--check-real-sys")
    if exec_real_sys:
        boot_args.append("--exec-real-sys")
    if remote_win_drv:
        boot_args.extend(["--win-drivers-dir", '"$RDIR/win_drivers"'])

    remote_boot_cmd = f"RDIR={rdir_expr}; " + " ".join(boot_args)
    t_boot = time.perf_counter()
    proc = subprocess.Popen(
        [*_ssh_base_args(), host, remote_boot_cmd],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )
    assert proc.stdout is not None
    captured: list[str] = []
    for line in proc.stdout:
        sys.stdout.write(line)
        sys.stdout.flush()
        captured.append(line)
    rc = proc.wait()
    boot_ms = (time.perf_counter() - t_boot) * 1000.0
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

    verdict = "PASS" if rc == 0 else f"FAIL(rc={rc})"
    print(
        f"[kvm-remote] host={host} | upload={upload_ms:.0f} ms ({comp_used}) | "
        f"esp+kvm_boot={boot_ms:.0f} ms | total={total_ms:.0f} ms | verdict={verdict}"
    )
    return rc


def main() -> int:
    parser = argparse.ArgumentParser(description="Fast compressed upload + remote Ryzen KVM verification runner")
    parser.add_argument("--host", default=DEFAULT_HOST, help="SSH host for KVM verification (default: vellum-ubuntu)")
    parser.add_argument("--remote-dir", default=DEFAULT_REMOTE_DIR, help="Remote staging directory (default: ~/north-kvm)")
    parser.add_argument("--efi", type=pathlib.Path, default=DEFAULT_EFI, help="Path to local BOOTX64.EFI")
    parser.add_argument("--flex-rdata", type=pathlib.Path, default=None, help="Path to local NTOSRDAT.BIN")
    parser.add_argument("--dropin-ntoskrnl", type=pathlib.Path, default=None, help="Path to drop-in PE32+ ntoskrnl_blood.exe to stage into /NORTH/NTOSBLD.EXE")
    parser.add_argument("--mode", choices=["stub", "full"], default="full")
    parser.add_argument("--mem", default="512M", help="QEMU RAM size on KVM host (default: 512M)")
    parser.add_argument("--esp-mib", type=int, default=0, help="ESP size in MiB (0 = auto-size)")
    parser.add_argument("--timeout", type=int, default=30, help="QEMU KVM timeout in seconds (default: 30)")
    parser.add_argument("--expect-flex-kernel", action="store_true", help="Assert flex_kernel Ring-0 serial marker")
    parser.add_argument("--expect-phase0-boot", action="store_true", help="Assert Ring-0 PE self-introspection and KiInitializeBootStructures Phase-0 boot markers")
    parser.add_argument("--expect-dropin-ntoskrnl", action="store_true", help="Assert live KASLR drop-in ntoskrnl_blood.exe Ring-0 execution marker")
    parser.add_argument("--min-flex-exports", type=int, default=0)
    parser.add_argument("--min-flex-ordinals", type=int, default=0)
    parser.add_argument("--check-real-sys", action="store_true")
    parser.add_argument("--exec-real-sys", action="store_true")
    parser.add_argument("--win-drivers-dir", type=pathlib.Path, default=None)
    parser.add_argument("--test-sys-dir", type=pathlib.Path, default=None)
    parser.add_argument("--serial-out", type=pathlib.Path, default=None, help="Save captured guest serial log locally")
    parser.add_argument("--tag", default="", help="Optional remote filename tag to isolate concurrent runs")
    parser.add_argument("--compressor", choices=["auto", "zstd", "gzip"], default="auto")
    parser.add_argument("--native-remote", action="store_true", help="Build + link + boot 100%% natively on the remote 16-core KVM host (0 B EFI upload via kvm_native_build.py)")
    parser.add_argument("--remote-root", default="~/north-native", help="Remote workspace root for --native-remote (default: ~/north-native)")
    parser.add_argument("--profile", choices=["none", "core", "full", "full-boot"], default="none", help="Flex profile for --native-remote")
    parser.add_argument("--flex-kernel-dir", type=pathlib.Path, default=None, help="Pre-exported local flex --kernel dir for --native-remote")
    parser.add_argument("--ntoskrnl", type=pathlib.Path, default=None, help="Local ntoskrnl.exe for --native-remote")
    parser.add_argument("--rdata-tier", choices=["auto", "core", "tier-a", "full-boot", "full-image"], default="auto", help="NRDT section tier for --native-remote")
    parser.add_argument("--opt", default="2", help="Optimization level for --native-remote")
    parser.add_argument("--flex-opt", default="1", help="Flex IR opt level for --native-remote")
    args = parser.parse_args()

    if args.native_remote:
        import kvm_native_build

        return kvm_native_build.run_native_remote(
            host=args.host,
            remote_root=args.remote_root,
            profile=args.profile,
            flex_kernel_dir=args.flex_kernel_dir,
            ntoskrnl=args.ntoskrnl,
            flex_rdata=args.flex_rdata,
            dropin_ntoskrnl=args.dropin_ntoskrnl,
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
            tag=args.tag,
            serial_out=args.serial_out,
        )

    return run_remote_kvm(
        host=args.host,
        remote_dir=args.remote_dir,
        efi_path=args.efi,
        flex_rdata=args.flex_rdata,
        dropin_ntoskrnl=args.dropin_ntoskrnl,
        mode=args.mode,
        mem=args.mem,
        esp_mib=args.esp_mib,
        timeout=args.timeout,
        expect_flex_kernel=args.expect_flex_kernel,
        expect_phase0_boot=args.expect_phase0_boot,
        expect_dropin_ntoskrnl=args.expect_dropin_ntoskrnl,
        min_flex_exports=args.min_flex_exports,
        min_flex_ordinals=args.min_flex_ordinals,
        check_real_sys=args.check_real_sys,
        exec_real_sys=args.exec_real_sys,
        win_drivers_dir=args.win_drivers_dir,
        test_sys_dir=args.test_sys_dir,
        serial_out=args.serial_out,
        tag=args.tag,
        compressor=args.compressor,
    )


if __name__ == "__main__":
    raise SystemExit(main())
