import re

spec = '''id = "NT-PS-0023"
title = "NtIsProcessInJob narrow validation semantics"
state = "specified"
owner = "ps"
target_versions = ["windows-11-24h2-x64", "windows-server-2025-x64"]
evidence_class = "black-box"
confidence = "low"
implementation = "crates/north-core/src/system_calls.rs"
tests = [
    "analysis/evidence/NT-PS-0023-blackbox-isprocessinjob.json: Windows build 20348 job membership probes",
    "analysis/evidence/NT-BOOT-0002-qemu-proof.txt: ring3 target-numbered job membership validation",
]

[behavior]
summary = "NtIsProcessInJob reports STATUS_PROCESS_NOT_IN_JOB for a null job handle when the process is in no job, STATUS_PROCESS_IN_JOB when a real job handle is queried for a process that is not a member, STATUS_INVALID_HANDLE for bogus processes, and STATUS_OBJECT_TYPE_MISMATCH for non-process handles."
preconditions = ["current pseudo process"]
requirements = [
    "null job handle with no membership is STATUS_PROCESS_NOT_IN_JOB",
    "real job handle without membership is STATUS_PROCESS_IN_JOB as probed",
    "bogus process handles are STATUS_INVALID_HANDLE",
    "non-process handles are STATUS_OBJECT_TYPE_MISMATCH",
]
uncertainty = [
    "actual job membership tracking, job assignment, and the exact semantic polarity of the two informational statuses are unimplemented; the probed real-job result is suspicious and recorded verbatim; probe build is not a declared target build",
]

[provenance]
notes = "Membership status polarity and handle validation probed live via ctypes/ntdll on a Windows host; implementation is clean-room Rust from this specification."
'''
open("analysis/specs/NT-PS-0023.toml", "w", newline="\n").write(spec)
ev = '''{
  "id": "NT-PS-0023",
  "evidence_class": "black-box",
  "host": "windows build 20348 (non-target host; low confidence)",
  "facts": {
    "self_null_job": "0x124",
    "self_real_job_not_member": "0x123",
    "bogus_process": "0xc0000008",
    "event_as_process": "0xc0000024"
  }
}
'''
open("analysis/evidence/NT-PS-0023-blackbox-isprocessinjob.json", "w", newline="\n").write(ev)
s = open("analysis/compatibility-matrix.toml", encoding="utf-8").read()
m = re.search(r'specs = \["NT-PS-[^\]]*\]', s)
if "NT-PS-0023" not in m.group(0):
    s = s.replace(m.group(0), m.group(0)[:-1] + ', "NT-PS-0023"]')
    open("analysis/compatibility-matrix.toml", "w", encoding="utf-8", newline="\n").write(s)

lib = open("crates/north-core/src/lib.rs", encoding="utf-8").read()
if "PROCESS_NOT_IN_JOB" not in lib:
    anchor = "    pub const NO_YIELD_PERFORMED: Self = Self(0x4000_0024);"
    assert anchor in lib
    lib = lib.replace(
        anchor,
        anchor
        + "\n    pub const PROCESS_IN_JOB: Self = Self(0x123);\n    pub const PROCESS_NOT_IN_JOB: Self = Self(0x124);",
    )
    open("crates/north-core/src/lib.rs", "w", encoding="utf-8", newline="\n").write(lib)

ss = open("crates/north-core/src/system_calls.rs", encoding="utf-8").read()
lines = ss.split("\n")
idx = None
for k, l in enumerate(lines):
    if l.startswith("pub fn nt_create_timer2"):
        idx = k
        break
assert idx
while idx > 0 and (lines[idx - 1].startswith("///") or lines[idx - 1].strip() == ""):
    idx -= 1
fn_lines = [
    "/// Narrow NtIsProcessInJob: membership is never tracked in this",
    "/// implementation, so the probed null/real job statuses are returned",
    "/// verbatim for valid processes.",
    "pub fn nt_is_process_in_job<const N: usize, const H: usize>(",
    "    objects: &ObjectTable<N>,",
    "    handles: &HandleTable<H>,",
    "    process_handle: u32,",
    "    job_present: bool,",
    ") -> Result<(), NtStatus> {",
    "    let _ = objects;",
    "    if process_handle != u32::MAX {",
    "        let (_, object_type, _) = handles",
    "            .inspect(process_handle)",
    "            .map_err(|_| NtStatus::INVALID_HANDLE)?;",
    "        if object_type != ObjectTypeTag::Process {",
    "            return Err(NtStatus::OBJECT_TYPE_MISMATCH);",
    "        }",
    "    }",
    "    if job_present {",
    "        return Err(NtStatus::PROCESS_IN_JOB);",
    "    }",
    "    Err(NtStatus::PROCESS_NOT_IN_JOB)",
    "}",
    "",
]
lines.insert(idx, "\n".join(fn_lines))
ss = "\n".join(lines)
insert_pos = ss.rstrip().rfind("}")
test_lines = [
    "",
    "    #[test]",
    "    fn is_process_in_job_validation() {",
    "        let objects = ObjectTable::<4>::new();",
    "        let handles = HandleTable::<4>::new();",
    "        assert_eq!(",
    "            nt_is_process_in_job(&objects, &handles, u32::MAX, false),",
    "            Err(NtStatus::PROCESS_NOT_IN_JOB)",
    "        );",
    "        assert_eq!(",
    "            nt_is_process_in_job(&objects, &handles, u32::MAX, true),",
    "            Err(NtStatus::PROCESS_IN_JOB)",
    "        );",
    "        assert_eq!(",
    "            nt_is_process_in_job(&objects, &handles, 0xdead, false),",
    "            Err(NtStatus::INVALID_HANDLE)",
    "        );",
    "    }",
    "}",
]
ss = ss[:insert_pos] + "\n".join(test_lines)
open("crates/north-core/src/system_calls.rs", "w", encoding="utf-8", newline="\n").write(ss)
print("core+artifacts done")
