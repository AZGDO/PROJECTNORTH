import re

spec = '''id = "NT-PS-0024"
title = "NtDebugActiveProcess narrow validation semantics"
state = "specified"
owner = "ps"
target_versions = ["windows-11-24h2-x64", "windows-server-2025-x64"]
evidence_class = "black-box"
confidence = "low"
implementation = "crates/north-core/src/system_calls.rs"
tests = [
    "analysis/evidence/NT-PS-0024-blackbox-debugactive.json: Windows build 20348 debug attachment probes",
    "analysis/evidence/NT-BOOT-0002-qemu-proof.txt: ring3 target-numbered debug attachment validation",
]

[behavior]
summary = "NtDebugActiveProcess validates the process handle first: bogus processes are STATUS_INVALID_HANDLE regardless of the debug object, and attaching to the current pseudo process is STATUS_ACCESS_DENIED even before debug object validation."
preconditions = ["created debug object"]
requirements = [
    "bogus process handles are STATUS_INVALID_HANDLE",
    "attaching the current pseudo process is STATUS_ACCESS_DENIED",
]
uncertainty = [
    "actual target-process attachment, debug message dispatch, and debug object validation ordering beyond the probed matrix are unimplemented; probe build is not a declared target build",
]

[provenance]
notes = "Process-first validation ordering and self-attachment denial probed live via ctypes/ntdll on a Windows host; implementation is clean-room Rust from this specification."
'''
open("analysis/specs/NT-PS-0024.toml", "w", newline="\n").write(spec)
ev = '''{
  "id": "NT-PS-0024",
  "evidence_class": "black-box",
  "host": "windows build 20348 (non-target host; low confidence)",
  "facts": {
    "pseudo_process_valid_debug": "0xc0000022",
    "pseudo_process_event_as_debug": "0xc0000022",
    "bogus_process_valid_debug": "0xc0000008",
    "bogus_process_bogus_debug": "0xc0000008"
  }
}
'''
open("analysis/evidence/NT-PS-0024-blackbox-debugactive.json", "w", newline="\n").write(ev)
s = open("analysis/compatibility-matrix.toml", encoding="utf-8").read()
m = re.search(r'specs = \["NT-PS-[^\]]*\]', s)
if "NT-PS-0024" not in m.group(0):
    s = s.replace(m.group(0), m.group(0)[:-1] + ', "NT-PS-0024"]')
    open("analysis/compatibility-matrix.toml", "w", encoding="utf-8", newline="\n").write(s)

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
    "/// Narrow NtDebugActiveProcess: the process handle is validated first as",
    "/// probed, and attaching the pseudo process is always STATUS_ACCESS_DENIED.",
    "pub fn nt_debug_active_process<const N: usize, const H: usize>(",
    "    objects: &ObjectTable<N>,",
    "    handles: &HandleTable<H>,",
    "    process_handle: u32,",
    "    debug_handle: u32,",
    ") -> Result<(), NtStatus> {",
    "    let _ = objects;",
    "    if process_handle == u32::MAX {",
    "        return Err(NtStatus::ACCESS_DENIED);",
    "    }",
    "    let (_, process_type, _) = handles",
    "        .inspect(process_handle)",
    "        .map_err(|_| NtStatus::INVALID_HANDLE)?;",
    "    if process_type != ObjectTypeTag::Process {",
    "        return Err(NtStatus::OBJECT_TYPE_MISMATCH);",
    "    }",
    "    let (_, debug_type, _) = handles",
    "        .inspect(debug_handle)",
    "        .map_err(|_| NtStatus::INVALID_HANDLE)?;",
    "    if debug_type != ObjectTypeTag::DebugObject {",
    "        return Err(NtStatus::OBJECT_TYPE_MISMATCH);",
    "    }",
    "    Err(NtStatus::NOT_IMPLEMENTED)",
    "}",
    "",
]
lines.insert(idx, "\n".join(fn_lines))
ss = "\n".join(lines)
insert_pos = ss.rstrip().rfind("}")
test_lines = [
    "",
    "    #[test]",
    "    fn debug_active_process_validation() {",
    "        let objects = ObjectTable::<4>::new();",
    "        let handles = HandleTable::<4>::new();",
    "        assert_eq!(",
    "            nt_debug_active_process(&objects, &handles, u32::MAX, 0),",
    "            Err(NtStatus::ACCESS_DENIED)",
    "        );",
    "        assert_eq!(",
    "            nt_debug_active_process(&objects, &handles, 0xdead, 0xdead),",
    "            Err(NtStatus::INVALID_HANDLE)",
    "        );",
    "    }",
    "}",
]
ss = ss[:insert_pos] + "\n".join(test_lines)
open("crates/north-core/src/system_calls.rs", "w", encoding="utf-8", newline="\n").write(ss)
print("core+artifacts done")
