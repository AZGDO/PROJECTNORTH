s = open("crates/north-boot/src/lib.rs", encoding="utf-8").read()
anchor = "const SYSCALL_CREATE_TIMER2_SERVICE: u64 = 0xcc;"
assert anchor in s
s = s.replace(anchor, anchor + "\nconst SYSCALL_SET_INFORMATION_THREAD_SERVICE: u64 = 0xd;")
needle = "    if service == SYSCALL_ADJUST_PRIVILEGES_TOKEN_SERVICE {"
arm = """    if service == SYSCALL_SET_INFORMATION_THREAD_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let length = usize::try_from(argument3).unwrap_or(0);
        let buffer_present = argument2 != 0;
        if buffer_present && !unsafe { probe_user_memory(root, argument2, length.min(4)) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_set_information_thread(
            objects,
            handles,
            argument0 as u32,
            argument1 as u32,
            buffer_present,
            length,
        ) {
            Ok(()) => {
                serial::print_str(
                    "NORTH: thread information set proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
"""
assert needle in s
s = s.replace(needle, arm + needle, 1)
i = s.find("let code = [")
end = s.find("];", i)
body_lines = s[i:end].split("\n")
idx = None
for k, l in enumerate(body_lines):
    if "mov r8, 48 (exact length)" in l:
        idx = k
        break
assert idx
start = idx
while start > 0 and not ("0x0b, //" in body_lines[start - 1] and "ud2" in body_lines[start - 1]):
    start -= 1
parts = []


def sti(handle_bytes, cls, bufptr, length, label):
    out = []
    out.append(handle_bytes)
    out.append("        0xba, %02x, 0x00, 0x00, 0x00, // mov edx, information class (%s)\n" % (cls, label))
    if bufptr:
        out.append("        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01,\n        0x00, 0x00, // mov r8, info scratch\n")
    else:
        out.append("        0x4d, 0x31, 0xc0, // xor r8, r8 (null information buffer)\n")
    out.append("        0x49, 0xc7, 0xc1, %02x, 0x00, 0x00, 0x00, // mov r9, information length\n" % length)
    out.append("        0xb8, 0x0d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_THREAD_SERVICE\n        0x0f, 0x05, // syscall\n")
    return "".join(out)


pseudo = "        0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff, 0xff, // mov r10, -2 (pseudo thread)\n"
bogus = "        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead\n"
parts.append(sti(pseudo, 3, True, 4, "valid thread information set"))
parts.append("        0x85, 0xc0, 0x74, 0x02, 0x0f,\n        0x0b, // test eax, eax / jz past ud2 / ud2 if thread information set failed\n")
parts.append(sti(pseudo, 99, True, 4, "invalid class"))
parts.append("        0x3d, 0x03, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n        0x0b, // cmp eax, STATUS_INVALID_INFO_CLASS / jz past ud2 / ud2 if invalid-class thread set was not rejected\n")
parts.append(sti(pseudo, 3, False, 4, "null information buffer"))
parts.append("        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-buffer thread set was not rejected\n")
parts.append(sti(pseudo, 3, True, 8, "wrong length"))
parts.append("        0x3d, 0x04, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n        0x0b, // cmp eax, STATUS_INFO_LENGTH_MISMATCH / jz past ud2 / ud2 if wrong-length thread set was not rejected\n")
parts.append(sti(bogus, 3, True, 4, "bogus handle"))
parts.append("        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus thread set was not rejected\n")
body_lines.insert(start, "".join(parts))
s = s[:i] + "\n".join(body_lines) + s[end:]
open("crates/north-boot/src/lib.rs", "w", encoding="utf-8", newline="\n").write(s)
print("arm+proof done")
