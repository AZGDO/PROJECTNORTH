import re

spec = '''id = "NT-SE-0015"
title = "NtOpenThreadTokenEx narrow validation semantics"
state = "specified"
owner = "se"
target_versions = ["windows-11-24h2-x64", "windows-server-2025-x64"]
evidence_class = "black-box"
confidence = "low"
implementation = "crates/north-core/src/system_calls.rs"
tests = [
    "analysis/evidence/NT-SE-0015-blackbox-openthreadtokenex.json: Windows build 20348 thread token probes",
    "analysis/evidence/NT-BOOT-0002-qemu-proof.txt: ring3 target-numbered thread token validation",
]

[behavior]
summary = "NtOpenThreadTokenEx returns STATUS_NO_TOKEN for a thread without an impersonation token, STATUS_INVALID_HANDLE for bogus thread handles, STATUS_ACCESS_VIOLATION for a null output pointer, and STATUS_OBJECT_TYPE_MISMATCH for non-thread handles."
preconditions = ["current pseudo thread without impersonation"]
requirements = [
    "thread without impersonation is STATUS_NO_TOKEN",
    "bogus thread handles are STATUS_INVALID_HANDLE",
    "null output is STATUS_ACCESS_VIOLATION",
    "non-thread handles are STATUS_OBJECT_TYPE_MISMATCH",
]
uncertainty = [
    "impersonation token opening, open-as-self semantics, and handle attribute propagation are unimplemented; probe build is not a declared target build",
]

[provenance]
notes = "No-token status, null-output rejection, and handle validation probed live via ctypes/ntdll on a Windows host; implementation is clean-room Rust from this specification."
'''
open("analysis/specs/NT-SE-0015.toml", "w", newline="\n").write(spec)
ev = '''{
  "id": "NT-SE-0015",
  "evidence_class": "black-box",
  "host": "windows build 20348 (non-target host; low confidence)",
  "facts": {
    "self_no_impersonation": "0xc000007c",
    "bogus_thread": "0xc0000008",
    "null_output": "0xc0000005",
    "event_as_thread": "0xc0000024"
  }
}
'''
open("analysis/evidence/NT-SE-0015-blackbox-openthreadtokenex.json", "w", newline="\n").write(ev)
s = open("analysis/compatibility-matrix.toml", encoding="utf-8").read()
m = re.search(r'specs = \["NT-SE-[^\]]*\]', s)
if "NT-SE-0015" not in m.group(0):
    s = s.replace(m.group(0), m.group(0)[:-1] + ', "NT-SE-0015"]')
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
    "/// Narrow NtOpenThreadTokenEx: impersonation tokens are never assigned in",
    "/// this implementation, so valid threads are STATUS_NO_TOKEN as probed.",
    "pub fn nt_open_thread_token_ex<const N: usize, const H: usize>(",
    "    objects: &ObjectTable<N>,",
    "    handles: &HandleTable<H>,",
    "    thread_handle: u32,",
    "    output_present: bool,",
    ") -> Result<(), NtStatus> {",
    "    let _ = objects;",
    "    if !output_present {",
    "        return Err(NtStatus::ACCESS_VIOLATION);",
    "    }",
    "    if thread_handle != u32::MAX - 1 {",
    "        let (_, object_type, _) = handles",
    "            .inspect(thread_handle)",
    "            .map_err(|_| NtStatus::INVALID_HANDLE)?;",
    "        if object_type != ObjectTypeTag::Thread {",
    "            return Err(NtStatus::OBJECT_TYPE_MISMATCH);",
    "        }",
    "    }",
    "    Err(NtStatus::NO_TOKEN)",
    "}",
    "",
]
lines.insert(idx, "\n".join(fn_lines))
ss = "\n".join(lines)
insert_pos = ss.rstrip().rfind("}")
test_lines = [
    "",
    "    #[test]",
    "    fn open_thread_token_ex_validation() {",
    "        let objects = ObjectTable::<4>::new();",
    "        let handles = HandleTable::<4>::new();",
    "        assert_eq!(",
    "            nt_open_thread_token_ex(&objects, &handles, u32::MAX - 1, true),",
    "            Err(NtStatus::NO_TOKEN)",
    "        );",
    "        assert_eq!(",
    "            nt_open_thread_token_ex(&objects, &handles, u32::MAX - 1, false),",
    "            Err(NtStatus::ACCESS_VIOLATION)",
    "        );",
    "        assert_eq!(",
    "            nt_open_thread_token_ex(&objects, &handles, 0xdead, true),",
    "            Err(NtStatus::INVALID_HANDLE)",
    "        );",
    "    }",
    "}",
]
ss = ss[:insert_pos] + "\n".join(test_lines)
open("crates/north-core/src/system_calls.rs", "w", encoding="utf-8", newline="\n").write(ss)
print("core+artifacts done")
