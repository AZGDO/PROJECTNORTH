import re

spec = '''id = "NT-KE-0033"
title = "NtSetSystemEnvironmentValue narrow validation semantics"
state = "specified"
owner = "ke"
target_versions = ["windows-11-24h2-x64", "windows-server-2025-x64"]
evidence_class = "black-box"
confidence = "low"
implementation = "crates/north-core/src/system_calls.rs"
tests = [
    "analysis/evidence/NT-KE-0033-blackbox-setsysenv.json: Windows build 20348 system environment set probes",
    "analysis/evidence/NT-BOOT-0002-qemu-proof.txt: ring3 target-numbered system environment set validation",
]

[behavior]
summary = "NtSetSystemEnvironmentValue rejects null name or value strings as STATUS_ACCESS_VIOLATION before the privilege check, and callers without SeSystemEnvironmentPrivilege receive STATUS_PRIVILEGE_NOT_HELD for any well-formed set."
preconditions = ["caller without system environment privilege"]
requirements = [
    "null name or value string is STATUS_ACCESS_VIOLATION checked before privilege",
    "well-formed sets without privilege are STATUS_PRIVILEGE_NOT_HELD",
]
uncertainty = [
    "privileged variable mutation, store persistence, and deletion-by-empty-value semantics are unimplemented; probe build is not a declared target build",
]

[provenance]
notes = "Privilege rejection and null-string ordering probed live via ctypes/ntdll on a Windows host; implementation is clean-room Rust from this specification."
'''
open("analysis/specs/NT-KE-0033.toml", "w", newline="\n").write(spec)
ev = '''{
  "id": "NT-KE-0033",
  "evidence_class": "black-box",
  "host": "windows build 20348 (non-target host; low confidence)",
  "facts": {
    "valid_set_unprivileged": "0xc0000061",
    "null_name": "0xc0000005",
    "null_value": "0xc0000005"
  }
}
'''
open("analysis/evidence/NT-KE-0033-blackbox-setsysenv.json", "w", newline="\n").write(ev)
s = open("analysis/compatibility-matrix.toml", encoding="utf-8").read()
m = re.search(r'specs = \["NT-KE-[^\]]*\]', s)
if "NT-KE-0033" not in m.group(0):
    s = s.replace(m.group(0), m.group(0)[:-1] + ', "NT-KE-0033"]')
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
    "/// Narrow NtSetSystemEnvironmentValue: the proof context holds no system",
    "/// environment privilege, so well-formed sets are STATUS_PRIVILEGE_NOT_HELD",
    "/// after null-string validation as probed.",
    "pub fn nt_set_system_environment_value(",
    "    name_present: bool,",
    "    value_present: bool,",
    ") -> Result<(), NtStatus> {",
    "    if !name_present || !value_present {",
    "        return Err(NtStatus::ACCESS_VIOLATION);",
    "    }",
    "    Err(NtStatus::PRIVILEGE_NOT_HELD)",
    "}",
    "",
]
lines.insert(idx, "\n".join(fn_lines))
ss = "\n".join(lines)
insert_pos = ss.rstrip().rfind("}")
test_lines = [
    "",
    "    #[test]",
    "    fn set_system_environment_value_validation() {",
    "        assert_eq!(",
    "            nt_set_system_environment_value(true, true),",
    "            Err(NtStatus::PRIVILEGE_NOT_HELD)",
    "        );",
    "        assert_eq!(",
    "            nt_set_system_environment_value(false, true),",
    "            Err(NtStatus::ACCESS_VIOLATION)",
    "        );",
    "        assert_eq!(",
    "            nt_set_system_environment_value(true, false),",
    "            Err(NtStatus::ACCESS_VIOLATION)",
    "        );",
    "    }",
    "}",
]
ss = ss[:insert_pos] + "\n".join(test_lines)
open("crates/north-core/src/system_calls.rs", "w", encoding="utf-8", newline="\n").write(ss)
print("core+artifacts done")
