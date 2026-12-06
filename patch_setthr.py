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
    "/// Narrow NtSetInformationThread: class validity is checked before the",
    "/// handle exactly as probed; class 3 accepts a four-byte write as a no-op.",
    "pub fn nt_set_information_thread<const N: usize, const H: usize>(",
    "    objects: &ObjectTable<N>,",
    "    handles: &HandleTable<H>,",
    "    handle: u32,",
    "    information_class: u32,",
    "    buffer_present: bool,",
    "    length: usize,",
    ") -> Result<(), NtStatus> {",
    "    let _ = objects;",
    "    match information_class {",
    "        2 | 9 => return Err(NtStatus::INVALID_PARAMETER),",
    "        3 | 4 | 10 | 17 => {}",
    "        _ => return Err(NtStatus::INVALID_INFO_CLASS),",
    "    }",
    "    if !buffer_present {",
    "        return Err(NtStatus::ACCESS_VIOLATION);",
    "    }",
    "    if information_class != 3 || length != 4 {",
    "        return Err(NtStatus::INFO_LENGTH_MISMATCH);",
    "    }",
    "    if handle == u32::MAX - 1 {",
    "        return Ok(());",
    "    }",
    "    let (_, object_type, _) = handles",
    "        .inspect(handle)",
    "        .map_err(|_| NtStatus::INVALID_HANDLE)?;",
    "    if object_type != ObjectTypeTag::Thread {",
    "        return Err(NtStatus::OBJECT_TYPE_MISMATCH);",
    "    }",
    "    Ok(())",
    "}",
    "",
]
lines.insert(idx, "\n".join(fn_lines))
ss = "\n".join(lines)
insert_pos = ss.rstrip().rfind("}")
test_lines = [
    "",
    "    #[test]",
    "    fn set_information_thread_validation() {",
    "        let objects = ObjectTable::<4>::new();",
    "        let handles = HandleTable::<4>::new();",
    "        assert!(nt_set_information_thread(&objects, &handles, u32::MAX - 1, 3, true, 4).is_ok());",
    "        assert_eq!(",
    "            nt_set_information_thread(&objects, &handles, 0xdead, 99, true, 4),",
    "            Err(NtStatus::INVALID_INFO_CLASS)",
    "        );",
    "        assert_eq!(",
    "            nt_set_information_thread(&objects, &handles, u32::MAX - 1, 3, false, 4),",
    "            Err(NtStatus::ACCESS_VIOLATION)",
    "        );",
    "        assert_eq!(",
    "            nt_set_information_thread(&objects, &handles, u32::MAX - 1, 3, true, 8),",
    "            Err(NtStatus::INFO_LENGTH_MISMATCH)",
    "        );",
    "        assert_eq!(",
    "            nt_set_information_thread(&objects, &handles, 0xdead, 3, true, 4),",
    "            Err(NtStatus::INVALID_HANDLE)",
    "        );",
    "    }",
    "}",
]
ss = ss[:insert_pos] + "\n".join(test_lines)
open("crates/north-core/src/system_calls.rs", "w", encoding="utf-8", newline="\n").write(ss)
print("core done")
