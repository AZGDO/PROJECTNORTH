#!/usr/bin/env python3
"""Windows 11 KVM runner & O(log N) automated BugCheck bisector for `ntoskrnl_blood.exe`.

Safety guarantees:
  - NEVER touches host NTFS partitions or raw `/dev/*` block devices (explicitly rejected).
  - ALWAYS operates on an ephemeral CoW overlay (`qemu-img create -f qcow2 -b <base>` or
    ephemeral copy) — the base disk image is strictly read-only.

Modes:
  1. `--dry-run-pe-test`: Validates `ntoskrnl_blood.exe` end-to-end RIGHT NOW on `vellum-ubuntu`
     via `PROJECTNORTH`'s live Ring-0 KASLR drop-in PE loader (`kvm_native_build.py --dropin-ntoskrnl
     --expect-dropin-ntoskrnl`), plus optional `--bisect` over `--blood-range LO:HI`.
  2. Full Windows 11 KVM boot & O(log N) BugCheck bisection (`--base-disk <win11.qcow2>`):
     - Builds/caches `payload.dll` ONCE via `flex_pe_link.py --link-all-safe`.
     - Re-patches `ntoskrnl_blood.exe` for each `[0:mid)` prefix in ~200 ms (`--payload-dll`).
     - Injects `ntoskrnl_blood.exe` -> `\\Windows\\System32\\ntoskrnl.exe` into an ephemeral CoW
       overlay (user-space `guestfish` / `ntfs-3g` / UEFI helper disk — zero sudo).
     - Boots QEMU/KVM (`-accel kvm -cpu host -smp 4 -m 4G -machine q35` + OVMF + serial + QMP),
       captures QMP `screendump` converted to pure-Python PNG, classifies PASS vs BugCheck,
       and pinpoints any single failing function VA in `ceil(log2(N))` boots!
"""

from __future__ import annotations

import argparse
import json
import math
import os
import pathlib
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
import zlib

import flex_pe_link
import kvm_native_build
import north_toolchain

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parent
ROOT = SCRIPTS_DIR.parent
DEFAULT_HOST = os.environ.get("NORTH_KVM_HOST", "vellum-ubuntu")
DEFAULT_WORK_DIR = pathlib.Path("/tmp/win11_bisect_work")

BUGCHECK_PATTERNS = (
    "*** Fatal System Error",
    "BugCheck ",
    "KEBUGCHECK",
    "A problem has been detected",
    "Triple fault",
    "NORTH: exception vector",
    "FAIL: missing",
    "traps 0 FAIL",
)


def _ppm_to_png(ppm_path: pathlib.Path, png_path: pathlib.Path) -> bool:
    """Pure-Python P6 PPM -> RGB PNG converter (zero Pillow dependency)."""
    try:
        data = ppm_path.read_bytes()
    except OSError:
        return False
    if not data.startswith(b"P6"):
        return False
    # Parse header tokens (magic, width, height, maxval), skipping # comments.
    i = 2
    n = len(data)
    tokens: list[bytes] = []
    while len(tokens) < 3 and i < n:
        while i < n and data[i] in b" \t\r\n":
            i += 1
        if i < n and data[i : i + 1] == b"#":
            nl = data.find(b"\n", i)
            i = n if nl == -1 else nl + 1
            continue
        start = i
        while i < n and data[i] not in b" \t\r\n":
            i += 1
        if i > start:
            tokens.append(data[start:i])
    if len(tokens) < 3 or i >= n:
        return False
    # Exactly one whitespace char separates maxval from raw RGB bytes.
    i += 1
    w, h, maxval = int(tokens[0]), int(tokens[1]), int(tokens[2])
    if w <= 0 or h <= 0 or maxval != 255:
        return False
    stride = w * 3
    if i + h * stride > n:
        return False
    raw_rows = bytearray()
    for y in range(h):
        raw_rows.append(0)  # PNG filter type 0 (None)
        row_off = i + y * stride
        raw_rows.extend(data[row_off : row_off + stride])

    def _chunk(ctype: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)  # 8-bit RGB
    idat = zlib.compress(bytes(raw_rows), level=6)
    png = b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", idat) + _chunk(b"IEND", b"")
    png_path.parent.mkdir(parents=True, exist_ok=True)
    png_path.write_bytes(png)
    return True


def _qmp_screendump(sock_path: pathlib.Path, out_png: pathlib.Path) -> bool:
    """Connect to a live QEMU QMP Unix socket and capture a screendump PNG."""
    if not sock_path.exists():
        return False
    ppm_path = out_png.with_suffix(".ppm")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    try:
        s.connect(str(sock_path))
        s.recv(4096)  # QMP greeting
        s.sendall(b'{"execute":"qmp_capabilities"}\n')
        s.recv(4096)
        cmd = json.dumps({"execute": "screendump", "arguments": {"filename": str(ppm_path)}}) + "\n"
        s.sendall(cmd.encode("utf-8"))
        s.recv(4096)
    except OSError:
        return False
    finally:
        s.close()
    if ppm_path.is_file():
        ok = _ppm_to_png(ppm_path, out_png)
        try:
            ppm_path.unlink()
        except OSError:
            pass
        return ok
    return False


def _find_ntfs_partition_span(raw_img: pathlib.Path) -> tuple[int, int] | None:
    """Locate the (byte_offset, byte_size) of the primary Windows NTFS partition in a raw MBR/GPT disk image."""
    with raw_img.open("rb") as f:
        mbr = f.read(512)
        if len(mbr) < 512 or mbr[510:512] != b"\x55\xAA":
            return None
        # Check for protective GPT header at LBA 1.
        is_gpt = any(mbr[446 + i * 16 + 4] == 0xEE for i in range(4))
        if is_gpt:
            hdr = f.read(512)
            if hdr[:8] == b"EFI PART":
                part_lba = struct.unpack_from("<Q", hdr, 72)[0]
                num_parts, ent_sz = struct.unpack_from("<II", hdr, 80)
                f.seek(part_lba * 512)
                tbl = f.read(num_parts * ent_sz)
                # Microsoft Basic Data GUID: EBD0A0A2-B9E5-4433-87C0-68B6B72699C7
                ms_basic_guid = bytes.fromhex("a2a0d0ebe5b9334487c068b6b72699c7")
                best: tuple[int, int] | None = None
                for idx in range(num_parts):
                    ent = tbl[idx * ent_sz : (idx + 1) * ent_sz]
                    if len(ent) < 56:
                        break
                    if ent[:16] == ms_basic_guid:
                        first_lba, last_lba = struct.unpack_from("<QQ", ent, 32)
                        if last_lba < first_lba:
                            continue
                        off = first_lba * 512
                        sz = (last_lba - first_lba + 1) * 512
                        f.seek(off + 3)
                        if f.read(8) == b"NTFS    ":
                            # Prefer the largest NTFS partition (OS volume C:, not tiny WinRE recovery).
                            if best is None or sz > best[1]:
                                best = (off, sz)
                if best is not None:
                    return best
        # Fallback: legacy MBR NTFS partition (type 0x07).
        for i in range(4):
            pe = mbr[446 + i * 16 : 462 + i * 16]
            if pe[4] == 0x07:
                lba, sectors = struct.unpack_from("<II", pe, 8)
                return lba * 512, sectors * 512
    return None


def _find_ntfs_partition_offset(raw_img: pathlib.Path) -> int | None:
    span = _find_ntfs_partition_span(raw_img)
    return span[0] if span is not None else None


def _assert_safe_base_disk(base_disk: pathlib.Path) -> pathlib.Path:
    """Strictly refuse raw block devices or host NTFS partitions."""
    resolved = base_disk.resolve()
    s = str(resolved)
    if s.startswith("/dev/") or not resolved.is_file():
        raise SystemExit(
            f"SAFETY REFUSAL: --base-disk must be a regular disk image file (never /dev/* or host NTFS): {base_disk}"
        )
    return resolved


def _start_qsd_fuse(
    qsd_exe: str,
    overlay_path: pathlib.Path,
    mount_file: pathlib.Path,
    *,
    is_qcow2: bool,
    writable: bool,
    part_offset: int | None = None,
    part_size: int | None = None,
) -> subprocess.Popen:
    mount_file.touch(exist_ok=True)
    ro_str = "off" if writable else "on"
    cmd = [
        qsd_exe,
        "--blockdev", f"driver=file,node-name=file0,filename={overlay_path},read-only={ro_str}",
    ]
    top_node = "file0"
    if is_qcow2:
        cmd.extend(["--blockdev", f"driver=qcow2,node-name=qcow0,file=file0,read-only={ro_str}"])
        top_node = "qcow0"
    if part_offset is not None and part_size is not None:
        cmd.extend([
            "--blockdev",
            f"driver=raw,node-name=part0,file={top_node},offset={part_offset},size={part_size},read-only={ro_str}",
        ])
        top_node = "part0"
    cmd.extend([
        "--export",
        f"type=fuse,id=exp0,node-name={top_node},mountpoint={mount_file},writable={'on' if writable else 'off'}",
    ])
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    # Wait up to 3s for FUSE file to report non-zero size.
    deadline = time.perf_counter() + 3.0
    while time.perf_counter() < deadline:
        if proc.poll() is not None:
            err = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
            raise SystemExit(f"ERROR: qemu-storage-daemon exited early ({proc.returncode}):\n{err}")
        try:
            if mount_file.stat().st_size > 0:
                return proc
        except OSError:
            pass
        time.sleep(0.05)
    proc.terminate()
    raise SystemExit(f"ERROR: timed out waiting for qemu-storage-daemon FUSE export on {mount_file}")


def _stop_qsd_fuse(proc: subprocess.Popen, mount_file: pathlib.Path) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    try:
        mount_file.unlink()
    except OSError:
        pass


def _inject_ntoskrnl_into_overlay(
    overlay_path: pathlib.Path,
    ntoskrnl_blood: pathlib.Path,
    method: str = "auto",
    target_ntfs_path: str = "/Windows/System32/ntoskrnl.exe",
    extra_files: list[tuple[pathlib.Path, str]] | None = None,
) -> None:
    """Inject ntoskrnl_blood.exe -> \\Windows\\System32\\ntoskrnl.exe inside an ephemeral overlay without sudo."""
    qsd = shutil.which("qemu-storage-daemon")
    ntfscp = shutil.which("ntfscp") or ("/usr/sbin/ntfscp" if pathlib.Path("/usr/sbin/ntfscp").is_file() else None)
    guestfish = shutil.which("guestfish")
    ntfs3g = shutil.which("ntfs-3g")
    fusermount = shutil.which("fusermount3") or shutil.which("fusermount")
    is_qcow2 = overlay_path.suffix.lower() == ".qcow2"

    # Preferred zero-sudo qcow2/raw path: qemu-storage-daemon FUSE partition slice + pure-userspace ntfscp (~50 ms!).
    if method in ("auto", "qsd-ntfscp") and qsd and ntfscp and pathlib.Path("/dev/fuse").exists():
        virt_disk = overlay_path.parent / f".qsd_disk_{os.getpid()}.raw"
        virt_part = overlay_path.parent / f".qsd_part_{os.getpid()}.raw"
        p_probe = _start_qsd_fuse(qsd, overlay_path, virt_disk, is_qcow2=is_qcow2, writable=False)
        try:
            span = _find_ntfs_partition_span(virt_disk)
        finally:
            _stop_qsd_fuse(p_probe, virt_disk)
        if span is None:
            raise SystemExit(f"ERROR: no NTFS partition found inside overlay: {overlay_path}")
        part_off, part_sz = span
        p_rw = _start_qsd_fuse(
            qsd, overlay_path, virt_part, is_qcow2=is_qcow2, writable=True, part_offset=part_off, part_size=part_sz
        )
        try:
            res = subprocess.run(
                [ntfscp, str(virt_part), str(ntoskrnl_blood), target_ntfs_path],
                capture_output=True,
                text=True,
            )
            if res.returncode != 0:
                raise SystemExit(f"ERROR: ntfscp failed ({res.returncode}):\n{res.stdout}\n{res.stderr}")
            for src_f, dst_ntfs in (extra_files or []):
                res_e = subprocess.run(
                    [ntfscp, str(virt_part), str(src_f), dst_ntfs],
                    capture_output=True,
                    text=True,
                )
                if res_e.returncode != 0:
                    raise SystemExit(f"ERROR: ntfscp extra file {dst_ntfs} failed ({res_e.returncode}):\n{res_e.stdout}\n{res_e.stderr}")
        finally:
            _stop_qsd_fuse(p_rw, virt_part)
        return

    if method in ("auto", "guestfish") and guestfish:
        proc = subprocess.run(
            [
                guestfish,
                "-a", str(overlay_path),
                "-i",
                "upload", str(ntoskrnl_blood), target_ntfs_path,
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            return
        if method == "guestfish":
            raise SystemExit(f"ERROR: guestfish upload failed:\n{proc.stderr}")

    if method in ("auto", "ntfs-3g") and ntfs3g and fusermount and not is_qcow2:
        off = _find_ntfs_partition_offset(overlay_path)
        if off is None:
            raise SystemExit(f"ERROR: no NTFS partition found in raw overlay: {overlay_path}")
        mnt = overlay_path.parent / f"mnt_{os.getpid()}"
        mnt.mkdir(parents=True, exist_ok=True)
        try:
            subprocess.run(
                [ntfs3g, "-o", f"offset={off}", str(overlay_path), str(mnt)],
                check=True,
                capture_output=True,
                text=True,
            )
            dst = mnt / target_ntfs_path.lstrip("/")
            if not dst.parent.is_dir():
                raise SystemExit(f"ERROR: target directory not found inside mounted overlay: {dst.parent}")
            shutil.copyfile(ntoskrnl_blood, dst)
        finally:
            subprocess.run([fusermount, "-u", str(mnt)], capture_output=True)
            try:
                mnt.rmdir()
            except OSError:
                pass
        return

    raise SystemExit(
        "ERROR: no supported user-space NTFS injector available (need qemu-storage-daemon+ntfscp, guestfish, or ntfs-3g)"
    )


def boot_win11_kvm_once(
    *,
    base_disk: pathlib.Path,
    ntoskrnl_blood: pathlib.Path,
    work_dir: pathlib.Path,
    run_label: str,
    mem: str = "4G",
    smp: int = 4,
    cpu: str = "host",
    timeout_s: int = 90,
    success_marker: str = "",
    alive_is_pass: bool = True,
    inject_method: str = "auto",
    ovmf_code_override: pathlib.Path | None = None,
    ovmf_vars_override: pathlib.Path | None = None,
    swtpm_state_dir: pathlib.Path | None = None,
    disk_bus: str = "sata",
    no_reboot: bool = True,
    f8_disable_sig: bool = False,
    keep_overlay: bool = False,
    break_on_kd_break: bool = False,
    post_marker_settle_s: float = 2.0,
    extra_files: list[tuple[pathlib.Path, str]] | None = None,
) -> dict:
    """Create ephemeral CoW overlay from base_disk, inject ntoskrnl_blood.exe, boot QEMU/KVM
    with dual serial ports (COM1=kdcom.dll, COM2=plaintext status/WIN11_DESKTOP_READY),
    capture QMP screendump PNG, and classify PASS vs BugCheck."""
    base_disk = _assert_safe_base_disk(base_disk)
    qemu_exe = north_toolchain.require_tool("qemu-system-x86_64", north_toolchain.find_qemu(), "install qemu")
    qemu_img = shutil.which("qemu-img")
    ovmf_code, ovmf_vars_tpl = north_toolchain.find_ovmf()
    if ovmf_code_override is not None:
        ovmf_code = ovmf_code_override.resolve()
    if ovmf_vars_override is not None:
        ovmf_vars_tpl = ovmf_vars_override.resolve()
    if ovmf_code is None or ovmf_vars_tpl is None:
        raise SystemExit("ERROR: OVMF firmware not found")

    run_dir = work_dir / run_label
    if run_dir.exists():
        shutil.rmtree(run_dir)
    run_dir.mkdir(parents=True, exist_ok=True)

    is_raw = base_disk.suffix.lower() in (".img", ".raw")
    use_raw_cow = is_raw and (inject_method == "ntfs-3g")
    overlay = run_dir / ("overlay.raw" if use_raw_cow else "overlay.qcow2")
    vars_fd = run_dir / "OVMF_VARS.fd"
    com1_log = run_dir / "com1.log"
    com2_log = run_dir / "com2.log"
    qmp_sock = run_dir / "qmp.sock"
    shot_png = run_dir / "screendump.png"
    swtpm_proc: subprocess.Popen | None = None

    t0 = time.perf_counter()
    try:
        if use_raw_cow:
            # Reflink CoW copy on btrfs/xfs/apfs (instant), fallback to regular copy; base disk untouched.
            cp_proc = subprocess.run(["cp", "--reflink=auto", str(base_disk), str(overlay)], capture_output=True)
            if cp_proc.returncode != 0:
                shutil.copyfile(base_disk, overlay)
            drive_fmt = "raw"
        else:
            if not qemu_img:
                raise SystemExit("ERROR: qemu-img not found")
            backing_fmt = "raw" if is_raw else "qcow2"
            subprocess.run(
                [qemu_img, "create", "-f", "qcow2", "-F", backing_fmt, "-b", str(base_disk), str(overlay)],
                check=True,
                capture_output=True,
                text=True,
            )
            drive_fmt = "qcow2"

        t_inj = time.perf_counter()
        _inject_ntoskrnl_into_overlay(overlay, ntoskrnl_blood, method=inject_method, extra_files=extra_files)
        inject_ms = (time.perf_counter() - t_inj) * 1000.0
        vars_fd.write_bytes(ovmf_vars_tpl.read_bytes())

        cmd = [
            str(qemu_exe),
            "-machine", "q35",
            "-accel", "kvm",
            "-cpu", cpu,
            "-smp", str(smp),
            "-m", mem,
            "-rtc", "base=utc",
            "-vga", "std",
            "-display", "none",
            "-nic", "none",
        ]
        if no_reboot:
            cmd.extend(["-no-reboot", "-no-shutdown"])
        cmd.extend([
            "-drive", f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
            "-drive", f"if=pflash,format=raw,file={vars_fd}",
        ])
        if disk_bus == "virtio":
            cmd.extend(["-drive", f"format={drive_fmt},file={overlay},if=virtio"])
        elif disk_bus == "nvme":
            cmd.extend([
                "-drive", f"id=osdisk,format={drive_fmt},file={overlay},if=none",
                "-device", "nvme,drive=osdisk,serial=north0",
            ])
        elif disk_bus == "ide":
            cmd.extend(["-drive", f"format={drive_fmt},file={overlay},if=ide"])
        else:  # sata / ahci (default on q35)
            cmd.extend([
                "-drive", f"id=osdisk,format={drive_fmt},file={overlay},if=none",
                "-device", "ide-hd,drive=osdisk,bus=ide.0",
            ])

        if swtpm_state_dir is not None and swtpm_state_dir.is_dir():
            swtpm_exe = shutil.which("swtpm")
            if swtpm_exe:
                tpm_dir = run_dir / "tpm"
                shutil.copytree(swtpm_state_dir, tpm_dir)
                tpm_sock = run_dir / "swtpm.sock"
                swtpm_proc = subprocess.Popen(
                    [swtpm_exe, "socket", "--tpm2", "--tpmstate", f"dir={tpm_dir}", "--ctrl", f"type=unixio,path={tpm_sock}"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                deadline_tpm = time.perf_counter() + 2.0
                while time.perf_counter() < deadline_tpm and not tpm_sock.exists():
                    time.sleep(0.05)
                cmd.extend([
                    "-chardev", f"socket,id=chrtpm,path={tpm_sock}",
                    "-tpmdev", "emulator,id=tpm0,chardev=chrtpm",
                    "-device", "tpm-tis,tpmdev=tpm0",
                ])

        # COM1 = kdcom.dll kernel debugger stream; COM2 = plaintext guest status (WIN11_DESKTOP_READY).
        cmd.extend([
            "-serial", f"file:{com1_log}",
            "-serial", f"file:{com2_log}",
            "-qmp", f"unix:{qmp_sock},server=on,wait=off",
        ])

        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        def _qmp_exec(obj: dict) -> str:
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(5.0)
            try:
                s.connect(str(qmp_sock))
                s.recv(4096)
                s.sendall(b'{"execute":"qmp_capabilities"}\n')
                s.recv(4096)
                s.sendall((json.dumps(obj) + "\n").encode("utf-8"))
                buf = b""
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
                    for line in buf.splitlines():
                        if b'"return"' in line or b'"error"' in line:
                            return line.decode("utf-8", errors="replace")
                return buf.decode("utf-8", errors="replace")
            except OSError:
                return ""
            finally:
                s.close()

        def _hmc(cmd_line: str) -> str:
            raw = _qmp_exec({"execute": "human-monitor-command", "arguments": {"command-line": cmd_line}})
            try:
                return str(json.loads(raw).get("return", ""))
            except Exception:
                return ""

        def _parse_hex_qwords(text: str) -> list[int]:
            vals: list[int] = []
            for ln in text.splitlines():
                if ":" not in ln:
                    continue
                rhs = ln.split(":", 1)[1]
                for tok in rhs.split():
                    if tok.startswith("0x"):
                        try:
                            vals.append(int(tok, 16))
                        except ValueError:
                            pass
            return vals

        def _qmp_hmc_cpu(cpu_idx: int, cmds: list[str]) -> list[str]:
            """Execute multiple HMP commands on a single QMP connection so `cpu N` persists."""
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.settimeout(5.0)
            outs: list[str] = []
            try:
                s.connect(str(qmp_sock))
                s.recv(4096)
                s.sendall(b'{"execute":"qmp_capabilities"}\n')
                s.recv(4096)
                for cmd_line in [f"cpu {cpu_idx}"] + cmds:
                    payload = json.dumps({"execute": "human-monitor-command", "arguments": {"command-line": cmd_line}}) + "\n"
                    s.sendall(payload.encode("utf-8"))
                    buf = b""
                    line_hit = ""
                    while True:
                        chunk = s.recv(65536)
                        if not chunk:
                            break
                        buf += chunk
                        for line in buf.splitlines():
                            if b'"return"' in line or b'"error"' in line:
                                line_hit = line.decode("utf-8", errors="replace")
                                break
                        if line_hit:
                            break
                    try:
                        outs.append(str(json.loads(line_hit).get("return", "")))
                    except Exception:
                        outs.append("")
            except OSError:
                return [""] * (len(cmds) + 1)
            finally:
                s.close()
            return outs[1:]

        def _capture_diag(reason_tag: str) -> tuple[str, str, dict]:
            """Capture multi-CPU registers, KiBugCheckData, stack qwords, and disassembly via QMP/HMP."""
            pe_size_img = 0x08000000
            try:
                pe_hdr = flex_pe_link.parse_pe(ntoskrnl_blood.read_bytes()[:0x4000])
                pe_size_img = int(pe_hdr.get("size_img", pe_size_img))
            except Exception:
                pass
            cpus_diag: list[dict] = []
            nt_base_found = 0
            bc_raw = ""
            bc_qwords: list[int] = []
            for cpu_idx in range(max(1, smp)):
                raw_reg_full = _qmp_hmc_cpu(cpu_idx, ["info registers"])[0]
                raw_reg = raw_reg_full.split("ES =")[0].strip()
                if not raw_reg:
                    continue
                reg_map: dict[str, str] = {}
                for rn in ("RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15", "RIP", "RFL", "CR2", "CR3"):
                    m_r = re.search(rf"\b{rn}\s*=\s*([0-9a-fA-F]+)", raw_reg)
                    if m_r:
                        reg_map[rn.lower()] = "0x" + m_r.group(1).lower()
                rip_v = int(reg_map["rip"], 16) if "rip" in reg_map else 0
                rsp_v = int(reg_map["rsp"], 16) if "rsp" in reg_map else 0
                if nt_base_found == 0 and rip_v > 0xFFFFF80000000000:
                    scan_limit = -max(0x02000000, ((pe_size_img + 0x1FFFFF) & ~0x1FFFFF) + 0x200000)
                    for off in range(0, scan_limit, -0x200000):
                        cand = (rip_v & ~0x1FFFFF) + off
                        if "5a4d" in _qmp_hmc_cpu(cpu_idx, [f"x /1hx 0x{cand:x}"])[0].lower():
                            if cand <= rip_v < cand + pe_size_img:
                                el_raw = _qmp_hmc_cpu(cpu_idx, [f"x /1wx 0x{cand + 0x3c:x}"])[0]
                                el_vals = _parse_hex_qwords(el_raw)
                                if el_vals and 0x40 <= el_vals[0] < 0x1000:
                                    chk = _qmp_hmc_cpu(cpu_idx, [f"x /1wx 0x{cand + el_vals[0]:x}", f"x /1wx 0x{cand + el_vals[0] + 0x50:x}"])
                                    sig_ok = "00004550" in chk[0].lower()
                                    sz_vals = _parse_hex_qwords(chk[1])
                                    if sig_ok and sz_vals and sz_vals[0] == pe_size_img:
                                        nt_base_found = cand
                                        bc_raw = _qmp_hmc_cpu(cpu_idx, [f"x /6gx 0x{cand + 0xF46BE0:x}"])[0].replace("\r", " ").strip()
                                        bc_qwords = _parse_hex_qwords(bc_raw)
                                        break
                if nt_base_found == 0 and com1_log.is_file():
                    try:
                        cb = com1_log.read_bytes()
                        pos_k = 0
                        while True:
                            ik = cb.find(b"0000\x07\x00", pos_k)
                            if ik == -1 or ik + 0x40 > len(cb):
                                break
                            pos_k = ik + 16
                            plen_k = struct.unpack_from("<H", cb, ik + 6)[0]
                            pb_k = cb[ik + 16 : ik + 16 + plen_k]
                            if len(pb_k) >= 0x20 and struct.unpack_from("<I", pb_k, 0)[0] == 0x3031:
                                pc_k = struct.unpack_from("<Q", pb_k, 0x18)[0]
                                if pc_k > 0xFFFFF80000000000:
                                    nt_base_found = pc_k - 0x4FE005
                                    bc_raw = _qmp_hmc_cpu(cpu_idx, [f"x /6gx 0x{nt_base_found + 0xF46BE0:x}"])[0].replace("\r", " ").strip()
                                    bc_qwords = _parse_hex_qwords(bc_raw)
                                    break
                    except OSError:
                        pass
                extra = _qmp_hmc_cpu(
                    cpu_idx,
                    [
                        f"x /256gx 0x{rsp_v:x}" if rsp_v > 0xFFFF000000000000 else "x /1bx 0",
                        f"x /16bx 0x{rip_v:x}" if rip_v > 0xFFFF000000000000 else "x /1bx 0",
                    ],
                )
                stack_raw = extra[0] if rsp_v > 0xFFFF000000000000 else ""
                code_raw = extra[1] if rip_v > 0xFFFF000000000000 else ""
                stack_qwords = _parse_hex_qwords(stack_raw)
                ex_records: list[dict] = []
                ctx_records: list[dict] = []
                # In KiDispatchException / BugCheck frames, dereference unique stack pointers inside [rsp, rsp+0x4000)
                # that look like EXCEPTION_RECORD (NTSTATUS code + nt/btext addr) or CONTEXT (ContextFlags 0x001000xx).
                if rsp_v > 0xFFFF000000000000 and cpu_idx == 0:
                    seen_p: set[int] = set()
                    for s_i, ptr in enumerate(stack_qwords):
                        if ptr in seen_p or not (rsp_v <= ptr < rsp_v + 0x4000) or (ptr & 0xF) != 0:
                            continue
                        seen_p.add(ptr)
                        if len(seen_p) > 24:
                            break
                        peek = _qmp_hmc_cpu(cpu_idx, [f"x /6gx 0x{ptr:x}"])[0]
                        pq = _parse_hex_qwords(peek)
                        if len(pq) >= 6:
                            code32 = pq[0] & 0xFFFFFFFF
                            # EXCEPTION_RECORD: ExceptionCode (0xC0xxxxxx / 0x80xxxxxx), ExceptionAddress at +0x10.
                            if code32 in (0xC0000005, 0xC0000096, 0xC000001D, 0xC0000094, 0xC00000FD, 0xC0000409, 0xC0000420, 0x80000003, 0x80000004, 0x80000002) and pq[2] > 0xFFFFF80000000000:
                                ex_records.append({
                                    "rsp_off": f"0x{s_i*8:x}",
                                    "ptr": hex(ptr),
                                    "code": hex(code32),
                                    "flags": hex(pq[0] >> 32),
                                    "addr": hex(pq[2]),
                                    "nparams": pq[3] & 0xFFFFFFFF,
                                    "info0": hex(pq[4]),
                                    "info1": hex(pq[5]),
                                })
                            # CONTEXT (x64): ContextFlags at +0x30 has 0x00100000 (CONTEXT_AMD64).
                            else:
                                cf_raw = _qmp_hmc_cpu(cpu_idx, [f"x /1wx 0x{ptr+0x30:x}"])[0]
                                cfq = _parse_hex_qwords(cf_raw)
                                if cfq and (cfq[0] & 0xFFF00000) == 0x00100000:
                                    cr = _parse_hex_qwords(_qmp_hmc_cpu(cpu_idx, [f"x /17gx 0x{ptr+0x78:x}"])[0])
                                    if len(cr) >= 17:
                                        names = ("rax","rcx","rdx","rbx","rsp","rbp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15","rip")
                                        ctx_records.append({
                                            "rsp_off": f"0x{s_i*8:x}",
                                            "ptr": hex(ptr),
                                            "flags": hex(cfq[0]),
                                            "regs": {names[k]: hex(cr[k]) for k in range(17)},
                                        })
                cpus_diag.append({
                    "cpu": cpu_idx,
                    "regs": reg_map,
                    "stack_qwords": [hex(v) for v in stack_qwords],
                    "code_bytes": code_raw.replace("\r", "").strip(),
                    "raw_regs": raw_reg,
                    "exception_records": ex_records,
                    "contexts": ctx_records,
                })
            primary = cpus_diag[0]["raw_regs"] if cpus_diag else ""
            diag_obj = {
                "trigger": reason_tag,
                "nt_base": hex(nt_base_found) if nt_base_found else "",
                "nt_size_of_image": hex(pe_size_img),
                "bugcheck_raw": bc_raw,
                "bugcheck_qwords": [hex(v) for v in bc_qwords],
                "cpus": cpus_diag,
            }
            return primary, bc_raw, diag_obj

        if f8_disable_sig:
            # Deterministically dismiss Win11 Recovery 0xc0000428 -> F8 -> Startup Settings -> 7 (Disable driver signature enforcement).
            probe = run_dir / ".f8_probe.png"
            t_wait = time.perf_counter()
            saw_rec = False
            while time.perf_counter() - t_wait < 30.0:
                if proc.poll() is not None:
                    break
                if _qmp_screendump(qmp_sock, probe):
                    sz = probe.stat().st_size
                    if not saw_rec and 15000 <= sz <= 25000:
                        saw_rec = True
                        _qmp_exec({"execute": "send-key", "arguments": {"keys": [{"type": "qcode", "data": "f8"}]}})
                    elif saw_rec and sz >= 27000:
                        _qmp_exec({"execute": "send-key", "arguments": {"keys": [{"type": "qcode", "data": "7"}]}})
                        break
                time.sleep(0.5)
            try:
                probe.unlink()
            except OSError:
                pass

        deadline = time.perf_counter() + float(timeout_s)
        next_snap = time.perf_counter() + 5.0
        bugcheck_hit = ""
        success_hit = False
        exited_early = False
        shot_ok = False
        stop_regs = ""
        stop_bc = ""
        stop_diag: dict = {}

        def _scan_logs() -> tuple[str, bool]:
            bc = ""
            ok = False
            for log_p in (com2_log, com1_log):
                if not log_p.is_file():
                    continue
                txt = log_p.read_text(encoding="utf-8", errors="replace")
                if not bc:
                    for pat in BUGCHECK_PATTERNS:
                        if pat in txt:
                            bc = pat
                            break
                if success_marker and log_p == com2_log and success_marker in txt:
                    ok = True
            return bc, ok

        try:
            while time.perf_counter() < deadline:
                if proc.poll() is not None:
                    exited_early = True
                    break
                bugcheck_hit, success_hit = _scan_logs()
                if bugcheck_hit or success_hit:
                    if success_hit and post_marker_settle_s > 0:
                        time.sleep(post_marker_settle_s)  # Let desktop/proof windows fully render before screenshot.
                    break
                if no_reboot:
                    st = _qmp_exec({"execute": "query-status"})
                    if '"shutdown"' in st or '"paused"' in st or '"running": false' in st:
                        exited_early = True
                        stop_regs, stop_bc, stop_diag = _capture_diag("halted")
                        break
                if break_on_kd_break and com1_log.is_file():
                    try:
                        cb_brk = com1_log.read_bytes()
                        if b"0000\x07\x00" in cb_brk and b"\x30\x30\x00\x00\x01\x00\x00\x00" in cb_brk:
                            _qmp_exec({"execute": "stop"})
                            stop_regs, stop_bc, stop_diag = _capture_diag("kd_0x3030_break")
                            bugcheck_hit = "kd_0x3030_break"
                            break
                    except OSError:
                        pass
                now = time.perf_counter()
                if now >= next_snap:
                    if _qmp_screendump(qmp_sock, shot_png):
                        shot_ok = True
                    next_snap = now + 5.0
                time.sleep(0.4)
            # Capture final QMP screendump (and live CPU/stack state on hang/timeout) before stopping QEMU.
            if proc.poll() is None:
                if _qmp_screendump(qmp_sock, shot_png):
                    shot_ok = True
                if not success_hit and not stop_diag:
                    _qmp_exec({"execute": "stop"})
                    stop_regs, stop_bc, stop_diag = _capture_diag("timeout_or_bugcheck")
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()

        bc_final, ok_final = _scan_logs()
        if not bugcheck_hit:
            bugcheck_hit = bc_final
        if ok_final:
            success_hit = True

        passed = (not bugcheck_hit) and (success_hit or (alive_is_pass and not exited_early))
        reason = "ok"
        if bugcheck_hit:
            reason = f"bugcheck:{bugcheck_hit}"
        elif exited_early and not success_hit:
            reason = f"early_exit(rc={proc.returncode})"
        elif not passed:
            reason = "missing_success_marker"

        return {
            "passed": passed,
            "reason": reason,
            "inject_ms": round(inject_ms, 1),
            "elapsed_ms": (time.perf_counter() - t0) * 1000.0,
            "screendump": str(shot_png) if shot_ok else "",
            "com1_log": str(com1_log),
            "com2_log": str(com2_log),
            "com1_bytes": com1_log.stat().st_size if com1_log.is_file() else 0,
            "com2_bytes": com2_log.stat().st_size if com2_log.is_file() else 0,
            "stop_regs": stop_regs,
            "stop_bugcheck": stop_bc,
            "stop_diag": stop_diag,
        }
    finally:
        if swtpm_proc is not None and swtpm_proc.poll() is None:
            swtpm_proc.terminate()
            try:
                swtpm_proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                swtpm_proc.kill()
                swtpm_proc.wait()
        if not keep_overlay and overlay.exists():
            try:
                overlay.unlink()
            except OSError:
                pass


def run_dry_run_pe_test(
    *,
    host: str,
    ntoskrnl_blood: pathlib.Path,
    flex_kernel_dir: pathlib.Path | None,
    rdata_tier: str,
    tag: str,
    serial_out: pathlib.Path | None,
) -> dict:
    """Validate ntoskrnl_blood.exe live on vellum-ubuntu via PROJECTNORTH's Ring-0 KASLR loader."""
    t0 = time.perf_counter()
    rc = kvm_native_build.run_native_remote(
        host=host,
        flex_kernel_dir=flex_kernel_dir,
        dropin_ntoskrnl=ntoskrnl_blood,
        rdata_tier=rdata_tier,
        mode="full",
        mem="512M",
        expect_flex_kernel=(flex_kernel_dir is not None),
        expect_dropin_ntoskrnl=True,
        tag=tag,
        serial_out=serial_out,
    )
    return {
        "passed": rc == 0,
        "reason": "ok" if rc == 0 else f"dropin_kvm_fail(rc={rc})",
        "elapsed_ms": (time.perf_counter() - t0) * 1000.0,
    }


def run_bisect(
    *,
    base_ntoskrnl: pathlib.Path,
    manifest_entries: list[flex_pe_link.ManifestEntry],
    payload_dll: pathlib.Path,
    work_dir: pathlib.Path,
    tester_fn,
    export_redirect_short: bool = False,
    clear_guard_cf: bool = True,
    keep_orig_pdata: bool = False,
) -> dict:
    """O(log N) binary search over prefix ranges `[0:mid)` of safe manifest entries.
    Reuses cached `payload.dll` so each step re-patches `ntoskrnl_blood.exe` in ~200 ms."""
    safe_entries = flex_pe_link.select_manifest_entries(
        manifest_entries,
        include_short_exports=export_redirect_short,
    )
    n = len(safe_entries)
    if n == 0:
        raise SystemExit("ERROR: 0 safe=1 entries in manifest to bisect")

    history: list[dict] = []
    step_no = 0

    def _eval_slice(lo: int, hi: int, label: str) -> bool:
        nonlocal step_no
        step_no += 1
        subset = safe_entries[lo:hi]
        out_pe = work_dir / f"ntoskrnl_step{step_no:02d}_{lo}_{hi}.exe"
        merge_info = flex_pe_link.merge_pe_dropin(
            base_ntoskrnl=base_ntoskrnl,
            payload_dll=payload_dll,
            selected_entries=subset,
            out_path=out_pe,
            export_redirect_short=export_redirect_short,
            clear_guard_cf=clear_guard_cf,
            keep_orig_pdata=keep_orig_pdata,
        )
        res = tester_fn(out_pe, lo, hi, label)
        rec = {
            "step": step_no,
            "label": label,
            "range": f"{lo}:{hi}",
            "count": len(subset),
            "merge_ms": round(merge_info["merge_ms"], 1),
            "passed": bool(res["passed"]),
            "reason": res.get("reason", ""),
            "elapsed_ms": round(res.get("elapsed_ms", 0.0), 1),
        }
        history.append(rec)
        print(
            f"[bisect step {step_no:2d}] range={lo}:{hi} ({len(subset)} funcs) | "
            f"merge={rec['merge_ms']:.0f} ms | boot={rec['elapsed_ms']:.0f} ms | "
            f"verdict={'PASS' if rec['passed'] else 'FAIL'} ({rec['reason']})"
        )
        return rec["passed"]

    print(f"[bisect] starting O(log N) search over N={n} safe Blood functions (max ~{math.ceil(math.log2(max(n, 2))) + 2} boots)")

    # 1. Test full set [0:N).
    if _eval_slice(0, n, "full"):
        report = {"status": "ALL_PASS", "total_safe": n, "culprit": None, "steps": history}
        print(f"[bisect] ALL {n}/{n} safe Blood functions PASSED!")
        return report

    # 2. Test empty baseline [0:0) to verify merged PE structure boots cleanly with 0 trampolines.
    if not _eval_slice(0, 0, "baseline_0"):
        report = {"status": "BASELINE_PE_FAIL", "total_safe": n, "culprit": None, "steps": history}
        print("[bisect] FAIL: baseline [0:0) (0 trampolines) failed — check PE headers/relocs/LoadConfig!", file=sys.stderr)
        return report

    # 3. Binary search invariant: [0:lo) PASSES, [0:hi) FAILS.
    lo, hi = 0, n
    while hi - lo > 1:
        mid = (lo + hi) // 2
        if _eval_slice(0, mid, f"prefix_{mid}"):
            lo = mid
        else:
            hi = mid

    culprit = safe_entries[lo]
    # 4. Standalone confirmation on single function [lo:lo+1).
    single_pass = _eval_slice(lo, lo + 1, f"confirm_single_{lo}")
    report = {
        "status": "CULPRIT_FOUND",
        "total_safe": n,
        "culprit_index": lo,
        "culprit": {
            "rva": f"0x{culprit.rva:08x}",
            "size": culprit.size,
            "name": culprit.name,
            "export_sym": culprit.export_sym,
            "native_sym": culprit.native_sym,
            "standalone_reproduced": not single_pass,
        },
        "steps": history,
    }
    print(
        f"[bisect] PINPOINTED CULPRIT in {len(history)} boots: "
        f"idx={lo} rva=0x{culprit.rva:08x} name={culprit.name} sym={culprit.native_sym or culprit.export_sym} "
        f"(standalone_repro={not single_pass})"
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Windows 11 KVM runner & O(log N) BugCheck bisector for ntoskrnl_blood.exe")
    parser.add_argument("--base-ntoskrnl", type=pathlib.Path, default=flex_pe_link.DEFAULT_NTOSKRNL)
    parser.add_argument("--flex-native-dir", type=pathlib.Path, default=None, help="Directory emitted by `flex --native-x64`")
    parser.add_argument("--manifest", type=pathlib.Path, default=None, help="Override path to fear_native_manifest.tsv")
    parser.add_argument("--rt-dir", type=pathlib.Path, default=flex_pe_link.DEFAULT_RT_DIR)
    parser.add_argument("--payload-dll", type=pathlib.Path, default=None, help="Prebuilt relocatable payload.dll")
    parser.add_argument("--ntoskrnl-blood", type=pathlib.Path, default=None, help="Prebuilt drop-in ntoskrnl_blood.exe (for single boot / --dry-run-pe-test)")
    parser.add_argument("--base-disk", type=pathlib.Path, default=None, help="Read-only base Windows 11 .qcow2/.img disk (NEVER /dev/*)")
    parser.add_argument("--host", default=DEFAULT_HOST, help="KVM host for --dry-run-pe-test (default: vellum-ubuntu)")
    parser.add_argument("--dry-run-pe-test", action="store_true", help="Validate ntoskrnl_blood.exe live on vellum-ubuntu via PROJECTNORTH's Ring-0 KASLR PE loader")
    parser.add_argument("--dry-run-flex-dir", type=pathlib.Path, default=None, help="Optional flex_kernel_dir for PROJECTNORTH during --dry-run-pe-test")
    parser.add_argument("--rdata-tier", choices=["auto", "core", "tier-a", "full-boot", "full-image"], default="core")
    parser.add_argument("--bisect", action="store_true", help="Run O(log N) binary search over safe manifest functions")
    parser.add_argument("--simulate-fault-idx", type=int, default=-1, help="Self-test the O(log N) bisector by simulating a BugCheck whenever index K is in [lo:hi)")
    parser.add_argument("--inject-method", choices=["auto", "qsd-ntfscp", "guestfish", "ntfs-3g"], default="auto")
    parser.add_argument("--ovmf-code", type=pathlib.Path, default=None, help="Override OVMF_CODE.fd path")
    parser.add_argument("--ovmf-vars", type=pathlib.Path, default=None, help="Override OVMF_VARS.fd template path (copied per ephemeral run)")
    parser.add_argument("--swtpm-dir", type=pathlib.Path, default=None, help="Optional swtpm state directory (copied per ephemeral run)")
    parser.add_argument("--disk-bus", choices=["sata", "virtio", "nvme", "ide"], default="sata")
    parser.add_argument("--mem", default="4G")
    parser.add_argument("--smp", type=int, default=4)
    parser.add_argument("--cpu", default="host", help="QEMU -cpu argument (default: host)")
    parser.add_argument("--timeout", type=int, default=90)
    parser.add_argument("--success-marker", default="")
    parser.add_argument("--require-marker", action="store_true", help="Require --success-marker on COM2 to pass (disable alive_is_pass)")
    parser.add_argument("--f8-disable-sig", action="store_true", help="Deterministically press F8 -> 7 on Win11 Recovery 0xc0000428 screen")
    parser.add_argument("--keep-orig-pdata", action="store_true", help="Keep DD[3] EXCEPTION pointing at original .pdata during --bisect")
    parser.add_argument("--allow-reboot", action="store_true", help="Do not pass -no-reboot to QEMU")
    parser.add_argument("--work-dir", type=pathlib.Path, default=DEFAULT_WORK_DIR)
    parser.add_argument("--cache-dir", type=pathlib.Path, default=flex_pe_link.DEFAULT_CACHE_DIR)
    parser.add_argument("--tag", default="dropin_test")
    parser.add_argument("--report-out", type=pathlib.Path, default=None)
    parser.add_argument("--keep-overlay", action="store_true")
    args = parser.parse_args()

    work_dir = args.work_dir.resolve()
    work_dir.mkdir(parents=True, exist_ok=True)

    # Single-shot --dry-run-pe-test on a prebuilt ntoskrnl_blood.exe (no bisect).
    if args.dry_run_pe_test and not args.bisect:
        if args.ntoskrnl_blood is None or not args.ntoskrnl_blood.is_file():
            raise SystemExit("ERROR: --dry-run-pe-test requires --ntoskrnl-blood <path> (or combine with --bisect --flex-native-dir)")
        res = run_dry_run_pe_test(
            host=args.host,
            ntoskrnl_blood=args.ntoskrnl_blood.resolve(),
            flex_kernel_dir=args.dry_run_flex_dir,
            rdata_tier=args.rdata_tier,
            tag=args.tag,
            serial_out=work_dir / f"serial_{args.tag}.log",
        )
        print(f"[win11-bisect] dry-run-pe-test verdict={'PASS' if res['passed'] else 'FAIL'} ({res['reason']}, {res['elapsed_ms']:.0f} ms)")
        return 0 if res["passed"] else 1

    alive_is_pass = not (args.require_marker and bool(args.success_marker))

    # Single-shot Windows 11 KVM boot on a prebuilt ntoskrnl_blood.exe (no bisect).
    if args.base_disk is not None and not args.bisect:
        if args.ntoskrnl_blood is None or not args.ntoskrnl_blood.is_file():
            raise SystemExit("ERROR: single Win11 KVM boot requires --ntoskrnl-blood <path>")
        res = boot_win11_kvm_once(
            base_disk=args.base_disk,
            ntoskrnl_blood=args.ntoskrnl_blood.resolve(),
            work_dir=work_dir,
            run_label=args.tag,
            mem=args.mem,
            smp=args.smp,
            cpu=args.cpu,
            timeout_s=args.timeout,
            success_marker=args.success_marker,
            alive_is_pass=alive_is_pass,
            inject_method=args.inject_method,
            ovmf_code_override=args.ovmf_code,
            ovmf_vars_override=args.ovmf_vars,
            swtpm_state_dir=args.swtpm_dir,
            disk_bus=args.disk_bus,
            no_reboot=not args.allow_reboot,
            f8_disable_sig=args.f8_disable_sig,
            keep_overlay=args.keep_overlay,
        )
        print(
            f"[win11-bisect] single boot verdict={'PASS' if res['passed'] else 'FAIL'} "
            f"({res['reason']}, inject={res.get('inject_ms', 0):.0f} ms, total={res['elapsed_ms']:.0f} ms, "
            f"com1={res.get('com1_bytes', 0)}B, com2={res.get('com2_bytes', 0)}B, shot={res['screendump']})"
        )
        if res.get("stop_bugcheck"):
            print(f"[win11-bisect] KiBugCheckData: {res['stop_bugcheck']}")
        return 0 if res["passed"] else 1

    if not args.bisect:
        parser.error("Specify --dry-run-pe-test, --base-disk, or --bisect")

    # Bisection mode: load manifest + ensure payload.dll is built once.
    manifest_path = args.manifest
    if manifest_path is None and args.flex_native_dir is not None:
        manifest_path = args.flex_native_dir.resolve() / "fear_native_manifest.tsv"
    if manifest_path is None or not manifest_path.is_file():
        raise SystemExit(f"ERROR: --bisect requires fear_native_manifest.tsv (got {manifest_path})")
    manifest_entries = flex_pe_link.parse_native_manifest(manifest_path)

    if args.payload_dll is not None:
        payload_dll = args.payload_dll.resolve()
    else:
        safe_all = flex_pe_link.select_manifest_entries(manifest_entries)
        export_syms = [e.native_sym or e.export_sym for e in safe_all if (e.native_sym or e.export_sym)]
        payload_dll, _, _ = flex_pe_link.build_payload_dll(
            flex_native_dir=args.flex_native_dir,
            rt_dir=args.rt_dir.resolve(),
            extra_c_sources=[],
            export_syms=export_syms,
            build_dir=work_dir / "payload_build",
            cache_dir=args.cache_dir.resolve(),
            opt="2",
            flex_opt="1",
            workers=os.cpu_count() or 8,
        )

    if args.simulate_fault_idx >= 0:
        fault_k = args.simulate_fault_idx

        def _sim_tester(pe_path: pathlib.Path, lo: int, hi: int, label: str) -> dict:
            t0 = time.perf_counter()
            raw = pe_path.read_bytes()
            pe = flex_pe_link.parse_pe(raw)
            assert flex_pe_link.pe_checksum(raw, pe["opt"] + 64) == pe["checksum"]
            hit = lo <= fault_k < hi
            return {
                "passed": not hit,
                "reason": f"simulated_bugcheck(idx={fault_k})" if hit else "ok",
                "elapsed_ms": (time.perf_counter() - t0) * 1000.0,
            }

        tester = _sim_tester
    elif args.dry_run_pe_test:
        def _dry_tester(pe_path: pathlib.Path, lo: int, hi: int, label: str) -> dict:
            return run_dry_run_pe_test(
                host=args.host,
                ntoskrnl_blood=pe_path,
                flex_kernel_dir=args.dry_run_flex_dir,
                rdata_tier=args.rdata_tier,
                tag=f"{args.tag}_{label}",
                serial_out=work_dir / f"serial_{label}.log",
            )

        tester = _dry_tester
    else:
        if args.base_disk is None:
            raise SystemExit("ERROR: --bisect requires --base-disk, --dry-run-pe-test, or --simulate-fault-idx")

        def _kvm_tester(pe_path: pathlib.Path, lo: int, hi: int, label: str) -> dict:
            return boot_win11_kvm_once(
                base_disk=args.base_disk,
                ntoskrnl_blood=pe_path,
                work_dir=work_dir,
                run_label=label,
                mem=args.mem,
                smp=args.smp,
                cpu=args.cpu,
                timeout_s=args.timeout,
                success_marker=args.success_marker,
                alive_is_pass=alive_is_pass,
                inject_method=args.inject_method,
                ovmf_code_override=args.ovmf_code,
                ovmf_vars_override=args.ovmf_vars,
                swtpm_state_dir=args.swtpm_dir,
                disk_bus=args.disk_bus,
                no_reboot=not args.allow_reboot,
                f8_disable_sig=args.f8_disable_sig,
                keep_overlay=args.keep_overlay,
            )

        tester = _kvm_tester

    report = run_bisect(
        base_ntoskrnl=args.base_ntoskrnl.resolve(),
        manifest_entries=manifest_entries,
        payload_dll=payload_dll,
        work_dir=work_dir,
        tester_fn=tester,
        keep_orig_pdata=args.keep_orig_pdata,
    )
    rep_path = args.report_out or (work_dir / "bisect_report.json")
    rep_path.parent.mkdir(parents=True, exist_ok=True)
    rep_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"[win11-bisect] report written -> {rep_path}")
    return 0 if report["status"] in ("ALL_PASS", "CULPRIT_FOUND") else 1


if __name__ == "__main__":
    raise SystemExit(main())
