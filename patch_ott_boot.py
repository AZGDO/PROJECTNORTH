s = open("crates/north-boot/src/lib.rs", encoding="utf-8").read()
anchor = "const SYSCALL_OPEN_PROCESS_TOKEN_EX_SERVICE: u64 = 0x134;"
assert anchor in s
s = s.replace(anchor, anchor + "\nconst SYSCALL_OPEN_THREAD_TOKEN_EX_SERVICE: u64 = 0x2f;")
needle = "    if service == SYSCALL_OPEN_PROCESS_TOKEN_EX_SERVICE {"
arm = """    if service == SYSCALL_OPEN_THREAD_TOKEN_EX_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output_pointer = unsafe { syscall_user_stack_argument(root, 4) }.unwrap_or(0);
        let output_present = output_pointer != 0;
        if output_present && !unsafe { probe_user_writable_memory(root, output_pointer, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_open_thread_token_ex(
            objects,
            handles,
            argument0 as u32,
            output_present,
        ) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::NO_TOKEN {
                    serial::print_str(
                        "NORTH: thread token ex proof ok
",
                    );
                }
                u64::from(status.0)
            }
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
outsetup = (
    "        0x48, 0xc7, 0x44, 0x24, 0x28, 0x18, 0x2a, 0x00,\n"
    "        0x00, // mov qword [rsp + 0x28], token ex output cell low\n"
    "        0x48, 0xc7, 0x44, 0x24, 0x2c, 0x01, 0x00, 0x00,\n"
    "        0x00, // mov qword [rsp + 0x2c], token ex output cell high\n"
)
nullout = (
    "        0x31, 0xc0, // xor eax, eax\n"
    "        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (null output)\n"
)
# valid pseudo thread -> NO_TOKEN
parts.append(
    "        0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff, 0xff, // mov r10, -2 (pseudo thread)\n"
    "        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, TOKEN_QUERY\n"
    "        0x4d, 0x31, 0xc0, // xor r8, r8 (open as self false)\n"
    "        0x4d, 0x31, 0xc9, // xor r9, r9 (no handle attributes)\n"
    + outsetup
    + "        0xb8, 0x2f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_THREAD_TOKEN_EX_SERVICE\n"
    "        0x0f, 0x05, // syscall\n"
    "        0x3d, 0x7c, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n"
    "        0x0b, // cmp eax, STATUS_NO_TOKEN / jz past ud2 / ud2 if thread token ex was not no-token\n"
)
# bogus thread
parts.append(
    "        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead\n"
    "        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, TOKEN_QUERY\n"
    "        0x4d, 0x31, 0xc0, // xor r8, r8\n"
    "        0x4d, 0x31, 0xc9, // xor r9, r9\n"
    + outsetup
    + "        0xb8, 0x2f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_THREAD_TOKEN_EX_SERVICE\n"
    "        0x0f, 0x05, // syscall\n"
    "        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n"
    "        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus thread token ex was not rejected\n"
)
# null output
parts.append(
    "        0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff, 0xff, // mov r10, -2 (pseudo thread)\n"
    "        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, TOKEN_QUERY\n"
    "        0x4d, 0x31, 0xc0, // xor r8, r8\n"
    "        0x4d, 0x31, 0xc9, // xor r9, r9\n"
    + nullout
    + "        0xb8, 0x2f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_THREAD_TOKEN_EX_SERVICE\n"
    "        0x0f, 0x05, // syscall\n"
    "        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n"
    "        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-out thread token ex was not rejected\n"
)
body_lines.insert(start, "".join(parts))
s = s[:i] + "\n".join(body_lines) + s[end:]
open("crates/north-boot/src/lib.rs", "w", encoding="utf-8", newline="\n").write(s)
print("arm+proof done")
