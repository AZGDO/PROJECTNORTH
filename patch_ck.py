import re

spec = '''id = "NT-CM-0012"
title = "NtCompressKey narrow validation semantics"
state = "specified"
owner = "cm"
target_versions = ["windows-11-24h2-x64", "windows-server-2025-x64"]
evidence_class = "black-box"
confidence = "low"
implementation = "crates/north-core/src/system_calls.rs"
tests = [
    "analysis/evidence/NT-CM-0012-blackbox-compresskey.json: Windows build 20348 key compression probes",
    "analysis/evidence/NT-BOOT-0002-qemu-proof.txt: ring3 target-numbered key compression validation",
]

[behavior]
summary = "NtCompressKey rejects compression on a key opened without the required access as STATUS_ACCESS_DENIED, bogus handles as STATUS_INVALID_HANDLE, and non-key handles as STATUS_OBJECT_TYPE_MISMATCH."
preconditions = ["opened registry key"]
requirements = [
    "compression without write access is STATUS_ACCESS_DENIED",
    "bogus handles are STATUS_INVALID_HANDLE",
    "non-key handles are STATUS_OBJECT_TYPE_MISMATCH",
]
uncertainty = [
    "successful compression semantics and required access-mask specifics are unimplemented; probe build is not a declared target build",
]

[provenance]
notes = "Access denial and handle validation probed live via ctypes/ntdll on a Windows host; implementation is clean-room Rust from this specification."
'''
open("analysis/specs/NT-CM-0012.toml", "w", newline="\n").write(spec)
ev = '''{
  "id": "NT-CM-0012",
  "evidence_class": "black-box",
  "host": "windows build 20348 (non-target host; low confidence)",
  "facts": {
    "valid_read_only_key": "0xc0000022",
    "bogus_handle": "0xc0000008",
    "event_as_key": "0xc0000024"
  }
}
'''
open("analysis/evidence/NT-CM-0012-blackbox-compresskey.json", "w", newline="\n").write(ev)
s = open("analysis/compatibility-matrix.toml", encoding="utf-8").read()
m = re.search(r'specs = \["NT-CM-[^\]]*\]', s)
if "NT-CM-0012" not in m.group(0):
    s = s.replace(m.group(0), m.group(0)[:-1] + ', "NT-CM-0012"]')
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
    "/// Narrow NtCompressKey: compression is unsupported, so valid keys are",
    "/// STATUS_ACCESS_DENIED exactly as probed for read-only opens.",
    "pub fn nt_compress_key<const N: usize, const H: usize>(",
    "    objects: &ObjectTable<N>,",
    "    handles: &HandleTable<H>,",
    "    handle: u32,",
    ") -> Result<(), NtStatus> {",
    "    let _ = objects;",
    "    let (_, object_type, _) = handles",
    "        .inspect(handle)",
    "        .map_err(|_| NtStatus::INVALID_HANDLE)?;",
    "    if object_type != ObjectTypeTag::Key {",
    "        return Err(NtStatus::OBJECT_TYPE_MISMATCH);",
    "    }",
    "    Err(NtStatus::ACCESS_DENIED)",
    "}",
    "",
]
lines.insert(idx, "\n".join(fn_lines))
ss = "\n".join(lines)
insert_pos = ss.rstrip().rfind("}")
test_lines = [
    "",
    "    #[test]",
    "    fn compress_key_validation() {",
    "        let mut objects = ObjectTable::<4>::new();",
    "        let mut handles = HandleTable::<4>::new();",
    "        let object = objects.create(ObjectTypeTag::Key).unwrap();",
    "        let handle = handles.open(&mut objects, object, ObjectTypeTag::Key, 0x20019).unwrap();",
    "        assert_eq!(",
    "            nt_compress_key(&objects, &handles, handle),",
    "            Err(NtStatus::ACCESS_DENIED)",
    "        );",
    "        assert_eq!(",
    "            nt_compress_key(&objects, &handles, 0xdead),",
    "            Err(NtStatus::INVALID_HANDLE)",
    "        );",
    "    }",
    "}",
]
ss = ss[:insert_pos] + "\n".join(test_lines)
open("crates/north-core/src/system_calls.rs", "w", encoding="utf-8", newline="\n").write(ss)
print("core+artifacts done")
