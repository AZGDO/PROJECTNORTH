"""Live Windows vs. `NorthExecutive` differential syscall oracle.

Builds/launches `north-oracle` (`NorthExecutive` in host mode) once and runs
side-by-side differential comparisons against real local Windows `ntdll.dll`
(and recorded contract IRs) in milliseconds.
"""

from __future__ import annotations

import ctypes
import dataclasses
import json
import os
import pathlib
import subprocess
import sys
from typing import Any

from . import prober

ROOT = pathlib.Path(__file__).resolve().parents[2]
USER_BASE = 0x0010_0000
CURRENT_PROCESS = 0xFFFF_FFFF_FFFF_FFFF
CURRENT_THREAD = 0xFFFF_FFFF_FFFF_FFFE


@dataclasses.dataclass
class DiffCase:
    manager: str
    syscall: str
    description: str
    windows_status: int
    north_status: int
    passed: bool
    note: str = ""


class NorthOracleClient:
    """Persistent stdin/stdout IPC client to `north-oracle.exe`."""

    def __init__(self, binary_path: pathlib.Path) -> None:
        self.proc = subprocess.Popen(
            [str(binary_path)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def _cmd(self, line: str) -> str:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.write(line + "\n")
        self.proc.stdin.flush()
        resp = self.proc.stdout.readline()
        if not resp:
            err = self.proc.stderr.read() if self.proc.stderr else ""
            raise RuntimeError(f"north-oracle exited unexpectedly: {err}")
        return resp.strip()

    def reset(self) -> None:
        resp = self._cmd("RESET")
        if not resp.startswith("OK"):
            raise RuntimeError(f"RESET failed: {resp}")

    def stats(self) -> tuple[int, int]:
        resp = self._cmd("STATS")
        parts = resp.split()
        return (int(parts[1]), int(parts[2]))

    def write(self, addr: int, data: bytes) -> None:
        resp = self._cmd(f"WRITE 0x{addr:X} {data.hex().upper()}")
        if not resp.startswith("OK"):
            raise RuntimeError(f"WRITE failed: {resp}")

    def read(self, addr: int, length: int) -> bytes:
        resp = self._cmd(f"READ 0x{addr:X} {length}")
        if not resp.startswith("BYTES "):
            raise RuntimeError(f"READ failed: {resp}")
        return bytes.fromhex(resp.split(" ", 1)[1])

    def call(self, name_or_num: str | int, *args: int) -> int:
        target = f"0x{name_or_num:X}" if isinstance(name_or_num, int) else name_or_num
        arg_str = " ".join(f"0x{a & 0xFFFF_FFFF_FFFF_FFFF:X}" for a in args)
        resp = self._cmd(f"CALL {target} {arg_str}".strip())
        if not resp.startswith("STATUS "):
            raise RuntimeError(f"CALL {target} failed: {resp}")
        return int(resp.split()[1], 16)

    def close(self) -> None:
        try:
            if self.proc.stdin:
                self.proc.stdin.write("QUIT\n")
                self.proc.stdin.flush()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=5)
        finally:
            for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass


def ensure_oracle_binary() -> pathlib.Path:
    """Build `north-oracle` via cargo (with sccache if present) and return binary path."""
    env = os.environ.copy()
    if not env.get("RUSTC_WRAPPER"):
        env["RUSTC_WRAPPER"] = "sccache"
        env.setdefault("SCCACHE_DIR", str(ROOT.parent / ".sccache"))
        env["CARGO_INCREMENTAL"] = "0"
    proc = subprocess.run(
        [
            "cargo",
            "build",
            "-p",
            "north-kernel",
            "--bin",
            "north-oracle",
            "--features",
            "host-oracle",
            "--quiet",
        ],
        cwd=str(ROOT),
        env=env,
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"failed to build north-oracle:\n{proc.stderr}")
    suffix = ".exe" if sys.platform == "win32" else ""
    bin_path = ROOT / "target" / "debug" / f"north-oracle{suffix}"
    if not bin_path.exists():
        raise RuntimeError(f"built binary not found at {bin_path}")
    return bin_path


def _run_info_class_diff(
    client: NorthOracleClient,
    manager: str,
    family: str,
    ir_path: pathlib.Path,
) -> list[DiffCase]:
    """Compare NorthExecutive info-class status codes against harvested live Windows IR."""
    cases: list[DiffCase] = []
    if not ir_path.exists():
        return cases
    ir = json.loads(ir_path.read_text(encoding="utf-8"))
    syscall = ir["syscall"]
    client.reset()

    # Obtain handle inside NorthExecutive for families that require one
    handle: int | None = None
    if family == "process":
        handle = CURRENT_PROCESS
    elif family == "thread":
        handle = CURRENT_THREAD
    elif family == "object":
        h_ptr = USER_BASE + 0x100
        st = client.call("NtCreateEvent", h_ptr, 0x001F_0003, 0, 0, 0)
        if st != 0:
            raise RuntimeError(f"North NtCreateEvent failed: 0x{st:08X}")
        handle = int.from_bytes(client.read(h_ptr, 8), "little")
    elif family == "token":
        h_ptr = USER_BASE + 0x100
        st = client.call("NtOpenProcessToken", CURRENT_PROCESS, 0x0008, h_ptr)
        if st != 0:
            raise RuntimeError(f"North NtOpenProcessToken failed: 0x{st:08X}")
        handle = int.from_bytes(client.read(h_ptr, 8), "little")

    out_addr = USER_BASE + 0x1000
    ret_addr = USER_BASE + 0x0800

    def invoke(class_id: int, buf_len: int, misalign: int = 0) -> int:
        addr = out_addr + misalign
        if family == "system":
            return client.call(syscall, class_id, addr, buf_len, ret_addr)
        assert handle is not None
        return client.call(syscall, handle, class_id, addr, buf_len, ret_addr)

    for entry in ir.get("contracts", []):
        cid = int(entry["class_id"])
        cname = entry["name"]
        if not entry["supported"]:
            expected = int(entry["unsupported_status"])
            got = invoke(cid, 64)
            cases.append(
                DiffCase(
                    manager=manager,
                    syscall=syscall,
                    description=f"class {cid} ({cname}) unsupported status",
                    windows_status=expected,
                    north_status=got,
                    passed=(got == expected),
                )
            )
            continue

        rule = entry["length_rule"]
        kind = rule["kind"]
        len_err = int(entry.get("length_error", 0xC000_0004))
        ok_len = (
            int(rule["length"])
            if kind == "exact"
            else (
                int(rule["lengths"][0])
                if kind == "exact_one_of"
                else (int(rule["min"]) if kind == "min" else 64)
            )
        )
        # Skip buffers larger than our 60 KiB scratch slice
        if ok_len > 32768:
            continue

        got_ok = invoke(cid, ok_len)
        cases.append(
            DiffCase(
                manager=manager,
                syscall=syscall,
                description=f"class {cid} ({cname}) valid len={ok_len}",
                windows_status=0,
                north_status=got_ok,
                passed=(got_ok == 0),
            )
        )
        if ok_len > 0 and kind in ("exact", "exact_one_of", "min"):
            got_short = invoke(cid, ok_len - 1)
            cases.append(
                DiffCase(
                    manager=manager,
                    syscall=syscall,
                    description=f"class {cid} ({cname}) short len={ok_len - 1}",
                    windows_status=len_err,
                    north_status=got_short,
                    passed=(got_short == len_err),
                )
            )
    return cases


def _run_live_ntdll_lifecycle_diff(client: NorthOracleClient) -> list[DiffCase]:
    """Run live side-by-side syscalls against real Windows ntdll.dll AND NorthExecutive."""
    cases: list[DiffCase] = []
    if sys.platform != "win32":
        return cases

    from ctypes import wintypes as wt

    nt = ctypes.windll.ntdll
    nt.NtCreateEvent.argtypes = [wt.LPVOID, wt.ULONG, wt.LPVOID, wt.ULONG, ctypes.c_ubyte]
    nt.NtCreateEvent.restype = wt.ULONG
    nt.NtSetEvent.argtypes = [wt.HANDLE, wt.LPVOID]
    nt.NtSetEvent.restype = wt.ULONG
    nt.NtResetEvent.argtypes = [wt.HANDLE, wt.LPVOID]
    nt.NtResetEvent.restype = wt.ULONG
    nt.NtPulseEvent.argtypes = [wt.HANDLE, wt.LPVOID]
    nt.NtPulseEvent.restype = wt.ULONG
    nt.NtClearEvent.argtypes = [wt.HANDLE]
    nt.NtClearEvent.restype = wt.ULONG
    nt.NtClose.argtypes = [wt.HANDLE]
    nt.NtClose.restype = wt.ULONG
    nt.NtCreateSemaphore.argtypes = [wt.LPVOID, wt.ULONG, wt.LPVOID, wt.LONG, wt.LONG]
    nt.NtCreateSemaphore.restype = wt.ULONG
    nt.NtReleaseSemaphore.argtypes = [wt.HANDLE, wt.LONG, wt.LPVOID]
    nt.NtReleaseSemaphore.restype = wt.ULONG
    nt.NtCreateMutant.argtypes = [wt.LPVOID, wt.ULONG, wt.LPVOID, ctypes.c_ubyte]
    nt.NtCreateMutant.restype = wt.ULONG
    nt.NtReleaseMutant.argtypes = [wt.HANDLE, wt.LPVOID]
    nt.NtReleaseMutant.restype = wt.ULONG
    nt.NtAllocateVirtualMemory.argtypes = [
        wt.HANDLE,
        wt.LPVOID,
        ctypes.c_size_t,
        wt.LPVOID,
        wt.ULONG,
        wt.ULONG,
    ]
    nt.NtAllocateVirtualMemory.restype = wt.ULONG
    nt.NtFreeVirtualMemory.argtypes = [wt.HANDLE, wt.LPVOID, wt.LPVOID, wt.ULONG]
    nt.NtFreeVirtualMemory.restype = wt.ULONG
    nt.NtQueryPerformanceCounter.argtypes = [wt.LPVOID, wt.LPVOID]
    nt.NtQueryPerformanceCounter.restype = wt.ULONG
    nt.NtQuerySystemTime.argtypes = [wt.LPVOID]
    nt.NtQuerySystemTime.restype = wt.ULONG
    nt.NtOpenThreadToken.argtypes = [wt.HANDLE, wt.ULONG, ctypes.c_ubyte, wt.LPVOID]
    nt.NtOpenThreadToken.restype = wt.ULONG
    nt.NtQueryDefaultLocale.argtypes = [ctypes.c_ubyte, wt.LPVOID]
    nt.NtQueryDefaultLocale.restype = wt.ULONG

    client.reset()

    def record(mgr: str, sc: str, desc: str, win_st: int, north_st: int) -> None:
        win_st &= 0xFFFF_FFFF
        north_st &= 0xFFFF_FFFF
        cases.append(DiffCase(mgr, sc, desc, win_st, north_st, win_st == north_st))

    # 1. Event create -> set -> reset -> pulse -> clear -> close -> double-close
    w_ev = wt.HANDLE()
    w_st = nt.NtCreateEvent(ctypes.byref(w_ev), 0x001F_0003, None, 0, 0)
    n_ev_ptr = USER_BASE + 0x100
    n_prev_ptr = USER_BASE + 0x108
    n_st = client.call("NtCreateEvent", n_ev_ptr, 0x001F_0003, 0, 0, 0)
    record("Ke", "NtCreateEvent", "create notification event", w_st, n_st)
    n_ev = int.from_bytes(client.read(n_ev_ptr, 8), "little")

    w_prev = wt.LONG(99)
    record(
        "Ke",
        "NtSetEvent",
        "set event (prev=0)",
        nt.NtSetEvent(w_ev, ctypes.byref(w_prev)),
        client.call("NtSetEvent", n_ev, n_prev_ptr),
    )
    record(
        "Ke",
        "NtResetEvent",
        "reset event (prev=1)",
        nt.NtResetEvent(w_ev, ctypes.byref(w_prev)),
        client.call("NtResetEvent", n_ev, n_prev_ptr),
    )
    record(
        "Ke",
        "NtPulseEvent",
        "pulse event",
        nt.NtPulseEvent(w_ev, ctypes.byref(w_prev)),
        client.call("NtPulseEvent", n_ev, n_prev_ptr),
    )
    record(
        "Ke",
        "NtClearEvent",
        "clear event",
        nt.NtClearEvent(w_ev),
        client.call("NtClearEvent", n_ev),
    )
    record("Ob", "NtClose", "close valid event handle", nt.NtClose(w_ev), client.call("NtClose", n_ev))
    record(
        "Ob",
        "NtClose",
        "close invalid handle 0xDEAD00",
        nt.NtClose(wt.HANDLE(0xDEAD00)),
        client.call("NtClose", 0xDEAD00),
    )

    # 2. Semaphore create -> release -> overflow -> close
    w_sem = wt.HANDLE()
    record(
        "Ke",
        "NtCreateSemaphore",
        "create semaphore (0, max=2)",
        nt.NtCreateSemaphore(ctypes.byref(w_sem), 0x001F_0003, None, 0, 2),
        client.call("NtCreateSemaphore", n_ev_ptr, 0x001F_0003, 0, 0, 2),
    )
    n_sem = int.from_bytes(client.read(n_ev_ptr, 8), "little")
    record(
        "Ke",
        "NtReleaseSemaphore",
        "release +1 within max",
        nt.NtReleaseSemaphore(w_sem, 1, ctypes.byref(w_prev)),
        client.call("NtReleaseSemaphore", n_sem, 1, n_prev_ptr),
    )
    record(
        "Ke",
        "NtReleaseSemaphore",
        "release +5 exceeds max (STATUS_SEMAPHORE_LIMIT_EXCEEDED)",
        nt.NtReleaseSemaphore(w_sem, 5, ctypes.byref(w_prev)),
        client.call("NtReleaseSemaphore", n_sem, 5, n_prev_ptr),
    )
    nt.NtClose(w_sem)
    client.call("NtClose", n_sem)

    # 3. Mutant create -> release -> release unowned -> close
    w_mut = wt.HANDLE()
    record(
        "Ke",
        "NtCreateMutant",
        "create owned mutant",
        nt.NtCreateMutant(ctypes.byref(w_mut), 0x001F_0001, None, 1),
        client.call("NtCreateMutant", n_ev_ptr, 0x001F_0001, 0, 1),
    )
    n_mut = int.from_bytes(client.read(n_ev_ptr, 8), "little")
    record(
        "Ke",
        "NtReleaseMutant",
        "release owned mutant",
        nt.NtReleaseMutant(w_mut, ctypes.byref(w_prev)),
        client.call("NtReleaseMutant", n_mut, n_prev_ptr),
    )
    record(
        "Ke",
        "NtReleaseMutant",
        "release unowned mutant (STATUS_MUTANT_NOT_OWNED)",
        nt.NtReleaseMutant(w_mut, ctypes.byref(w_prev)),
        client.call("NtReleaseMutant", n_mut, n_prev_ptr),
    )
    nt.NtClose(w_mut)
    client.call("NtClose", n_mut)

    # 4. VirtualMemory allocate -> free
    w_base = ctypes.c_void_p(0)
    w_size = ctypes.c_size_t(0x2000)
    n_base_ptr = USER_BASE + 0x200
    n_size_ptr = USER_BASE + 0x208
    client.write(n_base_ptr, (0).to_bytes(8, "little"))
    client.write(n_size_ptr, (0x2000).to_bytes(8, "little"))
    record(
        "Mm",
        "NtAllocateVirtualMemory",
        "allocate 8KiB RW MEM_RESERVE|MEM_COMMIT",
        nt.NtAllocateVirtualMemory(
            wt.HANDLE(-1), ctypes.byref(w_base), 0, ctypes.byref(w_size), 0x3000, 0x04
        ),
        client.call("NtAllocateVirtualMemory", CURRENT_PROCESS, n_base_ptr, 0, n_size_ptr, 0x3000, 0x04),
    )
    w_free_size = ctypes.c_size_t(0)
    client.write(n_size_ptr, (0).to_bytes(8, "little"))
    record(
        "Mm",
        "NtFreeVirtualMemory",
        "release allocated region",
        nt.NtFreeVirtualMemory(wt.HANDLE(-1), ctypes.byref(w_base), ctypes.byref(w_free_size), 0x8000),
        client.call("NtFreeVirtualMemory", CURRENT_PROCESS, n_base_ptr, n_size_ptr, 0x8000),
    )

    # 5. Time, QPC, Locale, ThreadToken
    w_qpc = ctypes.c_int64(0)
    w_freq = ctypes.c_int64(0)
    record(
        "Ke",
        "NtQueryPerformanceCounter",
        "query QPC + freq",
        nt.NtQueryPerformanceCounter(ctypes.byref(w_qpc), ctypes.byref(w_freq)),
        client.call("NtQueryPerformanceCounter", USER_BASE + 0x300, USER_BASE + 0x308),
    )
    record(
        "Ke",
        "NtQuerySystemTime",
        "query system time",
        nt.NtQuerySystemTime(ctypes.byref(w_qpc)),
        client.call("NtQuerySystemTime", USER_BASE + 0x310),
    )
    w_tok = wt.HANDLE()
    record(
        "Se",
        "NtOpenThreadToken",
        "primary thread has no impersonation token (STATUS_NO_TOKEN)",
        nt.NtOpenThreadToken(wt.HANDLE(-2), 0x0008, 1, ctypes.byref(w_tok)),
        client.call("NtOpenThreadToken", CURRENT_THREAD, 0x0008, 1, USER_BASE + 0x320),
    )
    w_loc = wt.ULONG(0)
    record(
        "Ex",
        "NtQueryDefaultLocale",
        "query default user locale",
        nt.NtQueryDefaultLocale(1, ctypes.byref(w_loc)),
        client.call("NtQueryDefaultLocale", 1, USER_BASE + 0x330),
    )

    return cases


def run_oracle(manager_filter: str | None = None) -> dict[str, Any]:
    bin_path = ensure_oracle_binary()
    client = NorthOracleClient(bin_path)
    try:
        wired, total = client.stats()
        cases: list[DiffCase] = []
        ev_dir = ROOT / "analysis" / "evidence" / "contracts"
        family_mgr = [
            ("Ob", "object", ev_dir / "object_info_classes.json"),
            ("Ps", "process", ev_dir / "process_info_classes.json"),
            ("Ps", "thread", ev_dir / "thread_info_classes.json"),
            ("Ex", "system", ev_dir / "system_info_classes.json"),
            ("Se", "token", ev_dir / "token_info_classes.json"),
        ]
        for mgr, fam, path in family_mgr:
            if manager_filter and mgr.lower() != manager_filter.lower():
                continue
            cases.extend(_run_info_class_diff(client, mgr, fam, path))

        lifecycle = _run_live_ntdll_lifecycle_diff(client)
        if manager_filter:
            lifecycle = [c for c in lifecycle if c.manager.lower() == manager_filter.lower()]
        cases.extend(lifecycle)
    finally:
        client.close()

    by_mgr: dict[str, dict[str, int]] = {}
    failures: list[dict[str, Any]] = []
    for c in cases:
        b = by_mgr.setdefault(c.manager, {"passed": 0, "failed": 0, "total": 0})
        b["total"] += 1
        if c.passed:
            b["passed"] += 1
        else:
            b["failed"] += 1
            failures.append(
                {
                    "manager": c.manager,
                    "syscall": c.syscall,
                    "description": c.description,
                    "windows_status": f"0x{c.windows_status:08X}",
                    "north_status": f"0x{c.north_status:08X}",
                }
            )

    passed_total = sum(1 for c in cases if c.passed)
    return {
        "ssdt_wired": wired,
        "ssdt_total": total,
        "total_checks": len(cases),
        "passed_checks": passed_total,
        "failed_checks": len(cases) - passed_total,
        "by_manager": dict(sorted(by_mgr.items())),
        "failures": failures,
    }


def format_oracle_report(report: dict[str, Any]) -> str:
    lines = [
        f"# Live Windows vs. NorthExecutive Differential Oracle",
        f"SSDT wired: {report['ssdt_wired']}/{report['ssdt_total']} | "
        f"Differential checks: {report['passed_checks']}/{report['total_checks']} passed "
        f"({report['failed_checks']} failed)",
        "",
        "| Manager | Passed | Failed | Total | Parity |",
        "|---|---:|---:|---:|---:|",
    ]
    for mgr, st in report["by_manager"].items():
        pct = (100.0 * st["passed"] / st["total"]) if st["total"] else 0.0
        lines.append(
            f"| `{mgr}` | {st['passed']} | {st['failed']} | {st['total']} | {pct:5.1f}% |"
        )
    if report["failures"]:
        lines.append("\n### First Divergences")
        for f in report["failures"][:15]:
            lines.append(
                f"- [{f['manager']}] `{f['syscall']}` ({f['description']}): "
                f"Windows={f['windows_status']} vs North={f['north_status']}"
            )
    return "\n".join(lines) + "\n"
