#!/usr/bin/env python3
"""Build and execute the PROJECTNORTH UEFI bare-metal boot proof in QEMU.

The script is intended for Linux or WSL with `qemu-system-x86_64`, OVMF, and
mtools installed. It exits nonzero unless the serial log contains the complete
proof marker sequence.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
PROOF_MARKERS = [
    "NORTH boot proof 0.1",
    "NORTH: ExitBootServices ok",
    "NORTH: cpu tables loaded int3_count 1",
    "NORTH: cpu int3 handled",
    "NORTH: paging cr3 active",
    "NORTH: usable frames ",
    "NORTH: acpi rsdp rev2 ",
    "NORTH: acpi xsdt entries ",
    "NORTH: madt lapic ",
    "NORTH: apic timer lapic",
    "NORTH: hpet lapic_hz ",
    "NORTH: irq dispatcher timer base ",
    "NORTH: paging memory probe ok1 ",
    "NORTH: frame lifecycle alloc ",
    "NORTH: proof complete",
    "NORTH: process address space isolated1 root 0x",
    "NORTH: process address teardown ok1 root 0x",
    "NORTH: syscall msr configured",
    "NORTH: kernel context roundtrip seen1",
    "NORTH: kernel wait wakeup ok1 waiting1 terminated1",
    "NORTH: preemptive context switches a1 b1 switches",
    "NORTH: demand fault resolved cr2 0xc0200000 rip 0x",
    "NORTH: demand paging read ok1",
    "NORTH: write fault resolved cr2 0xc0201000 error 0x3",
    "NORTH: write protect fault ok1",
    "NORTH: syscall user_copy ok",
    "NORTH: syscall ring3 roundtrip count 2",
    "NORTH: object syscall query event type0 signaled1",
    "NORTH: object syscall wait proof ok",
    "NORTH: object syscall semaphore wait proof ok",
    "NORTH: object syscall semaphore release proof ok",
    "NORTH: object syscall semaphore query proof ok",
    "NORTH: object syscall mutant wait proof ok",
    "NORTH: object syscall multiwait proof ok",
    "NORTH: object syscall multiwait timeout proof ok",
    "NORTH: object syscall duplicate marshal proof ok",
    "NORTH: object syscall duplicate wait proof ok",
    "NORTH: object syscall duplicate access proof ok",
    "NORTH: object syscall clear proof ok",
    "NORTH: object syscall reset proof ok",
    "NORTH: object syscall symlink create proof ok",
    "NORTH: object syscall symlink open proof ok",
    "NORTH: object syscall symlink query proof ok",
    "NORTH: object syscall name query proof ok",
    "NORTH: object syscall type query proof ok",
    "NORTH: syscall system information query proof ok",
    "NORTH: object syscall directory query proof ok",
    "NORTH: syscall thread process query proof ok",
    "NORTH: registry syscall create key proof ok",
    "NORTH: registry syscall set value proof ok",
    "NORTH: registry syscall query value proof ok",
    "NORTH: registry syscall open key proof ok",
    "NORTH: registry syscall enumerate key proof ok",
    "NORTH: registry syscall delete key proof ok",
    "NORTH: registry syscall enumerate value proof ok",
    "NORTH: registry syscall delete value proof ok",
    "NORTH: file syscall create proof ok",
    "NORTH: file syscall query directory proof ok",
    "NORTH: token syscall open proof ok",
    "NORTH: token syscall query proof ok",
    "NORTH: registry syscall query multiple value proof ok",
    "NORTH: file syscall device io control proof ok",
    "NORTH: file syscall fs control proof ok",
    "NORTH: file syscall lock proof ok",
    "NORTH: file syscall unlock proof ok",
    "NORTH: io completion create proof ok",
    "NORTH: io completion set proof ok",
    "NORTH: io completion remove proof ok",
    "NORTH: keyed event create proof ok",
    "NORTH: keyed event wait timeout proof ok",
    "NORTH: keyed event release timeout proof ok",
    "NORTH: io completion query proof ok",
    "NORTH: cancel io file proof ok",
    "NORTH: mailslot create proof ok",
    "NORTH: named pipe create proof ok",
    "NORTH: registry initialize proof ok",
    "NORTH: blocking wait timeout proof ok",
    "NORTH: blocking wait proof ok",
    "NORTH: blocking signal-and-wait proof ok",
    "NORTH: power information proof ok",
    "NORTH: privilege check proof ok",
    "NORTH: impersonate anonymous token proof ok",
    "NORTH: impersonate client of port proof ok",
    "NORTH: shutdown worker factory proof ok",
    "NORTH: reserve object proof ok",
    "NORTH: create job set proof ok",
    "NORTH: open session proof ok",
    "NORTH: transaction outcome proof ok",
    "NORTH: power action proof ok",
    "NORTH: allocate uuids proof ok",
    "NORTH: create transaction proof ok",
    "NORTH: mui registry proof ok",
    "NORTH: transaction manager proof ok",
    "NORTH: partition proof ok",
    "NORTH: enclave proof ok",
    "NORTH: interval profile proof ok",
    "NORTH: trace control proof ok",
    "NORTH: process suspend validation proof ok",
    "NORTH: next process proof ok",
    "NORTH: transaction manager query proof ok",
    "NORTH: next thread proof ok",
    "NORTH: job assignment proof ok",
    "NORTH: object syscall multiwait block timeout proof ok",
    "NORTH: object syscall multiwait wake proof ok",
    "NORTH: delay execution proof ok",
    "NORTH: create token proof ok",
    "NORTH: freeze registry proof ok",
    "NORTH: thaw registry proof ok",
    "NORTH: service audit alarm proof ok",
    "NORTH: job query proof ok",
    "NORTH: license value proof ok",
    "NORTH: debug continue proof ok",
    "NORTH: ui language commit proof ok",
    "NORTH: debug filter query proof ok",
    "NORTH: debug filter set proof ok",
    "NORTH: paging file proof ok",
    "NORTH: serialize boot proof ok",
    "NORTH: enable last known good proof ok",
    "NORTH: disable last known good proof ok",
    "NORTH: flush write buffer proof ok",
    "NORTH: hard error proof ok",
    "NORTH: sysenv enumeration proof ok",
    "NORTH: boot entry order proof ok",
    "NORTH: boot entries enumeration proof ok",
    "NORTH: keys compact proof ok",
    "NORTH: system time set proof ok",
    "NORTH: instruction cache flush proof ok",
    "NORTH: processor number proof ok",
    "NORTH: display string proof ok",
    "NORTH: default locale proof ok",
    "NORTH: default ui language proof ok",
    "NORTH: install ui language proof ok",
    "NORTH: debug removal proof ok",
    "NORTH: debug attach proof ok",
    "NORTH: system environment set proof ok",
    "NORTH: system environment proof ok",
    "NORTH: thread token ex proof ok",
    "NORTH: key compress proof ok",
    "NORTH: job membership proof ok",
    "NORTH: thread information set proof ok",
    "NORTH: token ex open proof ok",
    "NORTH: section extend proof ok",
    "NORTH: groups adjust proof ok",
    "NORTH: section query proof ok",
    "NORTH: named section create proof ok",
    "NORTH: section open proof ok",
    "NORTH: yield proof ok",
    "NORTH: synchronous port wakeup proof ok",
    "NORTH: blocking lpc receive wakeup proof ok",
    "NORTH: blocking lpc listen wakeup proof ok",
    "NORTH: lpc listen close wakeup proof ok",
    "NORTH: test alert proof ok",
    "NORTH: alert thread proof ok",
    "NORTH: atom query proof ok",
    "NORTH: token duplicate proof ok",
    "NORTH: key information proof ok",
    "NORTH: volume query proof ok",
    "NORTH: timer2 create proof ok",
    "NORTH: thread open proof ok",
    "NORTH: process open proof ok",
    "NORTH: debug object create proof ok",
    "NORTH: job create proof ok",
    "NORTH: job open proof ok",
        "NORTH: cancel io file ex proof ok",
    "NORTH: io completion open proof ok",
    "NORTH: keyed event open proof ok",
    "NORTH: io completion query proof ok",
    "NORTH: luid allocate proof ok",
    "NORTH: atom add proof ok",
    "NORTH: atom find proof ok",
    "NORTH: atom delete proof ok",
    "NORTH: access check proof ok",
    "NORTH: token adjust privileges proof ok",
    "NORTH: file syscall write proof ok",
    "NORTH: file syscall read proof ok",
    "NORTH: file syscall query information proof ok",
    "NORTH: file syscall set information proof ok",
    "NORTH: file syscall open proof ok",
    "NORTH: file syscall delete proof ok",
    "NORTH: registry syscall query key proof ok",
    "NORTH: query system time proof ok",
    "NORTH: query performance counter proof ok",
    "NORTH: read virtual memory proof ok",
    "NORTH: write virtual memory proof ok",
    "NORTH: query attributes file proof ok",
    "NORTH: flush buffers file proof ok",
    "NORTH: query full attributes file proof ok",
    "NORTH: flush key proof ok",
    "NORTH: perf syscall cycles",
    "NORTH: object syscall permanence proof ok",
    "NORTH: object syscall set previous proof ok",
    "NORTH: object syscall pulse proof ok",
    "NORTH: object syscall named event proof ok",
    "NORTH: object syscall open event proof ok",
    "NORTH: object syscall named semaphore proof ok",
    "NORTH: object syscall open semaphore proof ok",
    "NORTH: object syscall named mutant proof ok",
    "NORTH: object syscall open mutant proof ok",
    "NORTH: object syscall mutant query proof ok",
    "NORTH: object syscall named timer proof ok",
    "NORTH: object syscall open timer proof ok",
    "NORTH: object syscall timer wait proof ok",
    "NORTH: object syscall timer periodic proof ok",
    "NORTH: object syscall timer set state proof ok",
    "NORTH: object syscall timer query proof ok",
    "NORTH: object syscall signal-and-wait proof ok",
    "NORTH: object syscall timer cancel proof ok",
    "NORTH: object syscall timer cancel state proof ok",
    "NORTH: object syscall wait timeout proof ok",
    "NORTH: object syscall invalid handle proof ok",
    "NORTH: object syscall close proof ok",
    "NORTH: object syscall security query proof ok",
    "NORTH: object syscall security set proof ok",
    "NORTH: object syscall basic query proof ok",
    "NORTH: object syscall handle flags proof ok",
    "NORTH: memory syscall allocate proof ok",
    "NORTH: memory syscall query proof ok",
    "NORTH: memory syscall protect proof ok",
    "NORTH: memory syscall section map proof ok",
    "NORTH: memory syscall section unmap proof ok",
    "NORTH: object syscall directory create proof ok",
    "NORTH: object syscall directory open proof ok",
    "NORTH: memory syscall free proof ok",
    "NORTH: object security descriptor marshaling proof ok",
    "NORTH: exception vector 0 error 0x0 rip 0x",
    "NORTH: controlled bugcheck exception",
]


def require(command: str) -> str:
    path = shutil.which(command)
    if path is None:
        raise RuntimeError(f"required command not found in PATH: {command}")
    return path


def cargo_command() -> str:
    cargo = shutil.which("cargo")
    if cargo:
        return cargo
    local = pathlib.Path.home() / ".cargo/bin/cargo"
    if local.exists():
        return str(local)
    raise RuntimeError("cargo not found in PATH or ~/.cargo/bin")


def run(command: list[str], **kwargs) -> subprocess.CompletedProcess[str]:
    print("+", " ".join(command))
    return subprocess.run(command, check=True, text=True, **kwargs)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--workdir", type=pathlib.Path, help="temporary build/run directory")
    parser.add_argument("--evidence", type=pathlib.Path, help="write a sanitized proof evidence log")
    parser.add_argument("--timeout", type=int, default=20, help="QEMU timeout in seconds")
    args = parser.parse_args()

    require("qemu-system-x86_64")
    require("mformat")
    require("mmd")
    require("mcopy")
    require("dd")
    ovmf_code_candidates = [
        pathlib.Path("/usr/share/OVMF/OVMF_CODE_4M.fd"),
        pathlib.Path("/usr/share/OVMF/OVMF_CODE.fd"),
    ]
    ovmf_code = next((path for path in ovmf_code_candidates if path.exists()), None)
    if ovmf_code is None:
        raise RuntimeError("OVMF code firmware not found")
    ovmf_vars_candidates = [
        pathlib.Path("/usr/share/OVMF/OVMF_VARS_4M.fd"),
        pathlib.Path("/usr/share/OVMF/OVMF_VARS.fd"),
    ]
    ovmf_vars = next((path for path in ovmf_vars_candidates if path.exists()), None)

    env = os.environ.copy()
    env.setdefault("CARGO_TARGET_DIR", "/tmp/projectnorth-uefi-target")
    run([
        cargo_command(),
        "build",
        "-p",
        "north-boot",
        "--bin",
        "north-boot",
        "--target",
        "x86_64-unknown-uefi",
        "--release",
        "--features",
        "uefi-boot",
    ], cwd=ROOT, env=env)

    efi = pathlib.Path(env["CARGO_TARGET_DIR"]) / "x86_64-unknown-uefi/release/north-boot.efi"
    if not efi.exists():
        raise RuntimeError(f"built boot image missing: {efi}")

    if args.workdir:
        workdir = args.workdir
        shutil.rmtree(workdir, ignore_errors=True)
        workdir.mkdir(parents=True)
        return run_proof(workdir, efi, ovmf_code, ovmf_vars, args)
    with tempfile.TemporaryDirectory(prefix="north-boot-proof-") as temporary:
        return run_proof(pathlib.Path(temporary), efi, ovmf_code, ovmf_vars, args)


def run_proof(
    workdir: pathlib.Path,
    efi: pathlib.Path,
    ovmf_code: pathlib.Path,
    ovmf_vars: pathlib.Path | None,
    args: argparse.Namespace,
) -> int:
    esp_image = workdir / "esp.img"
    serial_log = workdir / "serial.log"
    qemu_log = workdir / "qemu.log"
    run(["dd", "if=/dev/zero", f"of={esp_image}", "bs=1M", "count=64", "status=none"])
    run(["mformat", "-i", str(esp_image), "-F", "::"])
    run(["mmd", "-i", str(esp_image), "::EFI"])
    run(["mmd", "-i", str(esp_image), "::EFI/BOOT"])
    run(["mcopy", "-i", str(esp_image), str(efi), "::EFI/BOOT/BOOTX64.EFI"])

    qemu = [
        "qemu-system-x86_64",
        "-machine",
        "q35",
        "-m",
        "128M",
        "-display",
        "none",
        "-no-reboot",
        "-drive",
        f"if=pflash,format=raw,readonly=on,file={ovmf_code}",
    ]
    if ovmf_vars is not None:
        vars_copy = workdir / "OVMF_VARS.fd"
        shutil.copyfile(ovmf_vars, vars_copy)
        qemu.extend(["-drive", f"if=pflash,format=raw,file={vars_copy}"])
    qemu.extend([
        "-drive",
        f"format=raw,file={esp_image}",
        "-serial",
        f"file:{serial_log}",
    ])
    with qemu_log.open("w", encoding="utf-8") as log:
        try:
            subprocess.run(qemu, stdout=log, stderr=log, timeout=args.timeout, check=False)
        except subprocess.TimeoutExpired:
            pass

    serial = serial_log.read_text(errors="replace") if serial_log.exists() else ""
    missing = [marker for marker in PROOF_MARKERS if marker not in serial]
    print(serial)
    if missing:
        print(f"boot proof missing markers: {missing}", file=sys.stderr)
        return 1

    if args.evidence:
        evidence = args.evidence
        evidence.parent.mkdir(parents=True, exist_ok=True)
        lines = [line for line in serial.replace("\r", "").splitlines() if line.startswith("NORTH")]
        display_command = " ".join(qemu).replace(str(workdir), "$WORKDIR")
        evidence.write_text(
            "PROJECTNORTH QEMU UEFI boot proof\n"
            f"command: {display_command}\n"
            "result: PASS\n"
            "--- serial markers ---\n" + "\n".join(lines) + "\n",
            encoding="utf-8",
        )
        print(f"evidence written: {evidence}")
    print("boot proof passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
