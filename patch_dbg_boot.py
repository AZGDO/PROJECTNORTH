s = open("crates/north-boot/src/lib.rs", encoding="utf-8").read()
anchor = "const SYSCALL_CREATE_DEBUG_OBJECT_SERVICE: u64 = 0xab;"
assert anchor in s
s = s.replace(anchor, anchor + "\nconst SYSCALL_DEBUG_ACTIVE_PROCESS_SERVICE: u64 = 0xd6;")
needle = "    if service == SYSCALL_CREATE_DEBUG_OBJECT_SERVICE {"
arm = """    if service == SYSCALL_DEBUG_ACTIVE_PROCESS_SERVICE {
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_debug_active_process(
            objects,
            handles,
            argument0 as u32,
            argument1 as u32,
        ) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::ACCESS_DENIED {
                    serial::print_str(
                        "NORTH: debug attach proof ok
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
parts.append(
    "        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, -1 (pseudo process)\n"
    "        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1 (debug object handle placeholder)\n"
    "        0xb8, 0xd6, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DEBUG_ACTIVE_PROCESS_SERVICE\n"
    "        0x0f, 0x05, // syscall\n"
    "        0x3d, 0x22, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n"
    "        0x0b, // cmp eax, STATUS_ACCESS_DENIED / jz past ud2 / ud2 if self debug attachment was not denied\n"
)
parts.append(
    "        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead\n"
    "        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1\n"
    "        0xb8, 0xd6, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DEBUG_ACTIVE_PROCESS_SERVICE\n"
    "        0x0f, 0x05, // syscall\n"
    "        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n"
    "        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus debug attachment was not rejected\n"
)
body_lines.insert(start, "".join(parts))
s = s[:i] + "\n".join(body_lines) + s[end:]
open("crates/north-boot/src/lib.rs", "w", encoding="utf-8", newline="\n").write(s)
print("arm+proof done")
