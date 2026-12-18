#!/usr/bin/env python3
"""Unit and integration tests for `scripts/north_port.py` and `scripts/north_port/`."""

from __future__ import annotations

import json
import pathlib
import subprocess
import sys
import tempfile
import tomllib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

from north_port import c2rust, contract2rust, fast_decomp_bridge, oracle, prober, ssdt  # noqa: E402
import north_factory  # noqa: E402
import validate_repo  # noqa: E402


SAMPLE_NT_HEADER = r"""
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#define STATUS_INFO_LENGTH_MISMATCH ((NTSTATUS)0xC0000004L)
#define PROCESS_QUERY_INFORMATION (0x0400)
#define PROCESS_QUERY_LIMITED_INFORMATION (0x1000)
#define PROCESS_QUERY_ANY (PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION)

typedef enum _PROCESSINFOCLASS {
    ProcessBasicInformation = 0,
    ProcessQuotaLimits,
    ProcessIoCounters = 2,
    ProcessDebugPort = 7,
} PROCESSINFOCLASS;

typedef struct _PROCESS_BASIC_INFORMATION {
    NTSTATUS ExitStatus;
    PVOID PebBaseAddress;
    KAFFINITY AffinityMask;
    KPRIORITY BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFORMATION, *PPROCESS_BASIC_INFORMATION;

typedef struct _THREAD_LAST_SYSCALL_INFO {
    PVOID FirstArgument;
    USHORT SystemCallNumber;
    USHORT Reserved[3];
    ULONG64 WaitTime;
} THREAD_LAST_SYSCALL_INFO;

typedef struct _NESTED_SAMPLE {
    ULONG Flags;
    union {
        ULONG Raw;
        struct {
            USHORT Low;
            USHORT High;
        } Parts;
    } Data;
} NESTED_SAMPLE;

NTSYSCALLAPI
NTSTATUS
NTAPI
NtQueryInformationProcess(
    _In_ HANDLE ProcessHandle,
    _In_ PROCESSINFOCLASS ProcessInformationClass,
    _Out_writes_bytes_(ProcessInformationLength) PVOID ProcessInformation,
    _In_ ULONG ProcessInformationLength,
    _Out_opt_ PULONG ReturnLength
);
"""


class TestC2Rust(unittest.TestCase):
    def test_translates_structs_enums_defines_and_syscalls_with_exact_x64_layout(self) -> None:
        ir, rust_code = c2rust.translate_header_text(SAMPLE_NT_HEADER, source_label="sample_nt.h")

        const_map = {c.name: c.value for c in ir.constants}
        self.assertEqual(const_map["STATUS_INFO_LENGTH_MISMATCH"], 0xC000_0004)
        self.assertEqual(const_map["PROCESS_QUERY_ANY"], 0x1400)

        rec_map = {r.name: r for r in ir.records}
        pbi = rec_map["ProcessBasicInformation"]
        self.assertEqual(pbi.size, 48)
        self.assertEqual(pbi.align, 8)
        offsets = {f.rust_name: f.offset for f in pbi.fields}
        self.assertEqual(
            offsets,
            {
                "exit_status": 0,
                "peb_base_address": 8,
                "affinity_mask": 16,
                "base_priority": 24,
                "unique_process_id": 32,
                "inherited_from_unique_process_id": 40,
            },
        )

        last_sc = rec_map["ThreadLastSyscallInfo"]
        self.assertEqual(last_sc.size, 24)
        self.assertEqual({f.rust_name: f.offset for f in last_sc.fields}, {
            "first_argument": 0,
            "system_call_number": 8,
            "reserved": 10,
            "wait_time": 16,
        })

        self.assertEqual(len(ir.syscalls), 1)
        sc = ir.syscalls[0]
        self.assertEqual(sc.name, "NtQueryInformationProcess")
        self.assertEqual(len(sc.params), 5)
        self.assertEqual(sc.params[0].direction, "In")
        self.assertEqual(sc.params[2].direction, "Out")
        self.assertTrue(sc.params[4].optional)
        self.assertIsNotNone(sc.win11_24h2)
        self.assertIsNotNone(sc.server_2025)

        # Compile and execute generated Rust layout tests with rustc!
        with tempfile.TemporaryDirectory() as tmp:
            rs_path = pathlib.Path(tmp) / "gen_abi.rs"
            exe_path = pathlib.Path(tmp) / ("gen_abi_test.exe" if sys.platform == "win32" else "gen_abi_test")
            rs_path.write_text(rust_code, encoding="utf-8")
            compile_proc = subprocess.run(
                ["rustc", "--edition", "2021", "--test", str(rs_path), "-o", str(exe_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                compile_proc.returncode,
                0,
                f"generated Rust failed to compile:\n{compile_proc.stderr}\n---\n{rust_code}",
            )
            run_proc = subprocess.run([str(exe_path)], capture_output=True, text=True, check=False)
            self.assertEqual(run_proc.returncode, 0, run_proc.stdout + run_proc.stderr)

    def test_rejects_c_function_bodies_for_clean_room_policy(self) -> None:
        bad = "NTSTATUS NtFake(HANDLE h) { return 0; }"
        with self.assertRaises(c2rust.CleanRoomViolationError):
            c2rust.translate_header_text(bad)


class TestContract2Rust(unittest.TestCase):
    def test_emits_valid_rust_and_schema_valid_spec_toml(self) -> None:
        sample_ir = {
            "schema_version": 1,
            "evidence_class": "black-box",
            "family": "process",
            "syscall": "NtQueryInformationProcess",
            "host_os": {"build": 26100},
            "contracts": [
                {
                    "class_id": 0,
                    "name": "ProcessBasicInformation",
                    "supported": True,
                    "unsupported_status": None,
                    "length_rule": {"kind": "exact_one_of", "lengths": [48, 64]},
                    "length_error": 0xC000_0004,
                    "alignment": 4,
                    "required_access_any": 0x1400,
                    "validation_order": "AlignmentThenAccessThenLength",
                },
                {
                    "class_id": 7,
                    "name": "ProcessDebugPort",
                    "supported": True,
                    "unsupported_status": None,
                    "length_rule": {"kind": "exact", "length": 8},
                    "length_error": 0xC000_0004,
                    "alignment": 4,
                    "required_access_any": 0x0400,
                    "validation_order": "AccessThenLength",
                },
                {
                    "class_id": 99,
                    "name": "ProcessClass99",
                    "supported": False,
                    "unsupported_status": 0xC000_0003,
                    "length_rule": {"kind": "any"},
                    "length_error": 0xC000_0004,
                    "alignment": 1,
                    "required_access_any": 0,
                    "validation_order": "AccessThenLength",
                },
            ],
        }
        rust_code = contract2rust.emit_contract_rust(sample_ir)
        self.assertIn("pub const PROCESS_INFO_CLASS_TABLE: InfoClassTable", rust_code)
        self.assertIn("LengthRule::ExactOneOf", rust_code)
        self.assertIn("NtStatus::INVALID_INFO_CLASS", rust_code)

        spec_toml = contract2rust.emit_spec_toml(
            sample_ir,
            spec_id="NT-PS-9999",
            implementation_rel="crates/north-core/src/contract.rs",
            evidence_rel="analysis/evidence/NT-PS-9999-test.json",
            state="draft",
        )
        parsed = tomllib.loads(spec_toml)
        missing = validate_repo.SPEC_REQUIRED - parsed.keys()
        self.assertEqual(missing, set())
        self.assertIn(parsed["state"], validate_repo.SPEC_STATES)
        self.assertIn(parsed["evidence_class"], validate_repo.EVIDENCE_CLASSES)


class TestSsdtAndFastDecomp(unittest.TestCase):
    def test_ssdt_gap_matches_north_abi_489_inventory(self) -> None:
        report = ssdt.compute_gap_report()
        self.assertEqual(report["total_syscalls"], 489)
        self.assertEqual(report["by_manager"]["Ob"]["total"], 18)
        self.assertEqual(report["by_manager"]["Mm"]["total"], 44)
        self.assertEqual(report["by_manager"]["Ps"]["total"], 38)
        self.assertEqual(report["by_manager"]["Io"]["total"], 52)
        self.assertEqual(report["by_manager"]["Ke"]["total"], 74)
        self.assertEqual(report["by_manager"]["Misc"]["total"], 38)

        scaffold = ssdt.emit_ssdt_router_rust(manager_filter="Ob")
        self.assertIn("NtClose", scaffold)
        self.assertIn("pub const SSDT_ROUTES: &[SsdtRoute]", scaffold)

    def test_fast_decomp_diff_and_draft_stub(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p1 = pathlib.Path(tmp) / "old.json"
            p2 = pathlib.Path(tmp) / "new.json"
            p1.write_text(json.dumps({"binary": {"filename": "a"}, "functions": [{"name": "NtA"}, {"name": "NtB"}]}))
            p2.write_text(json.dumps({"binary": {"filename": "b"}, "functions": [{"name": "NtB"}, {"name": "NtC"}]}))
            diff = fast_decomp_bridge.diff_inventories(p1, p2)
            self.assertEqual(diff["added"], ["NtC"])
            self.assertEqual(diff["removed"], ["NtA"])
            self.assertEqual(diff["unchanged_count"], 1)

        stub = fast_decomp_bridge.emit_draft_spec_stub(
            spec_id="NT-KE-9999",
            title="Test draft",
            owner="kernel",
            symbol_names=["NtTestOne", "NtTestTwo"],
            binary_sha256="0" * 64,
            tool_version="0.1.0",
        )
        parsed = tomllib.loads(stub)
        self.assertEqual(parsed["state"], "draft")
        self.assertEqual(parsed["evidence_class"], "decompiler-derived")
        self.assertEqual(validate_repo.SPEC_REQUIRED - parsed.keys(), set())


class TestProberHelpers(unittest.TestCase):
    def test_parse_class_spec(self) -> None:
        self.assertEqual(prober.parse_class_spec("0..3,7,10..=12"), [0, 1, 2, 7, 10, 11, 12])

    @unittest.skipUnless(sys.platform == "win32", "live Windows ntdll probe only runs on Windows")
    def test_live_object_basic_info_probe(self) -> None:
        ir = prober.probe_family("object", [0])
        self.assertEqual(len(ir["contracts"]), 1)
        c0 = ir["contracts"][0]
        self.assertTrue(c0["supported"])
        self.assertEqual(c0["length_rule"], {"kind": "exact", "length": 56})
        self.assertEqual(c0["alignment"], 4)


class TestExecutiveFactoryAndOracle(unittest.TestCase):
    def test_executive_ssdt_table_and_15_disjoint_managers(self) -> None:
        code, wired, total = ssdt.emit_executive_ssdt_table()
        self.assertEqual(total, 489)
        self.assertGreaterEqual(wired, 35)
        self.assertIn("pub static SSDT_TABLE: [SyscallMeta; SSDT_ENTRY_COUNT]", code)

        inv = north_factory.build_manager_inventory()
        self.assertEqual(len(inv), 15)
        files = [m["file"] for m in inv.values()]
        self.assertEqual(len(files), len(set(files)))
        mission = north_factory.build_mission_prompt("Mm", inv["Mm"], max_batch=5)
        self.assertIn("crates/north-kernel/src/exec/managers/mm.rs", mission)
        self.assertIn("python scripts/north_port.py sync-ssdt", mission)

    @unittest.skipUnless(sys.platform == "win32", "live Windows differential oracle runs on Windows")
    def test_live_windows_differential_oracle_passes_zero_failures(self) -> None:
        report = oracle.run_oracle()
        self.assertEqual(report["ssdt_total"], 489)
        self.assertGreaterEqual(report["total_checks"], 500)
        self.assertEqual(
            report["failed_checks"],
            0,
            f"differential oracle divergences: {report['failures'][:5]}",
        )


if __name__ == "__main__":
    unittest.main()
