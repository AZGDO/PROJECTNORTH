s = open("crates/north-boot/src/lib.rs", encoding="utf-8").read()
anchor = "const SYSCALL_CREATE_TIMER2_SERVICE: u64 = 0xcc;"
assert anchor in s
s = s.replace(anchor, anchor + "\nconst SYSCALL_COMPRESS_KEY_SERVICE: u64 = 0xa3;")
needle = "    if service == SYSCALL_ADJUST_PRIVILEGES_TOKEN_SERVICE {"
arm = """    if service == SYSCALL_COMPRESS_KEY_SERVICE {
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_compress_key(objects, handles, argument0 as u32) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::ACCESS_DENIED {
                    serial::print_str(
                        "NORTH: key compress proof ok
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
# inline key creation with unique name \\nck, output cell 0x2a28
parts.append(
    "        0x48, 0xb8, 0x5c, 0x00, 0x6e, 0x00, 0x63, 0x00, 0x6b, 0x00, // mov rax, UTF16 \"\\\\nck\"\n"
    "        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,\n"
    "        0x00, // mov [USER_STACK_TOP - 760], rax (registry path bytes)\n"
    "        0x48, 0xb8, 0x08, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00,\n"
    "        0x00, // mov rax, (maximum_length 10 << 16) | length 8\n"
    "        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,\n"
    "        0x00, // mov [USER_STACK_TOP - 784], rax (path UNICODE_STRING header)\n"
    "        0x48, 0xb8, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,\n"
    "        0x00, // mov rax, USER_STACK_TOP - 760\n"
    "        0x48, 0xa3, 0xf8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,\n"
    "        0x00, // mov [USER_STACK_TOP - 776], rax (path buffer pointer)\n"
    "        0x48, 0xc7, 0xc0, 0x30, 0x00, 0x00, 0x00, // mov rax, 48\n"
    "        0x48, 0xa3, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,\n"
    "        0x00, // mov [USER_STACK_TOP - 840], rax (OBJECT_ATTRIBUTES length)\n"
    "        0x31, 0xc0, // xor eax, eax\n"
    "        0x48, 0xa3, 0xc0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,\n"
    "        0x00, // mov [USER_STACK_TOP - 832], rax (null root)\n"
    "        0x48, 0xa3, 0xd8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,\n"
    "        0x00, // mov [USER_STACK_TOP - 808], rax (null security descriptor)\n"
    "        0x48, 0xa3, 0xe0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,\n"
    "        0x00, // mov [USER_STACK_TOP - 800], rax (null security qos)\n"
    "        0x48, 0xb8, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,\n"
    "        0x00, // mov rax, USER_STACK_TOP - 784\n"
    "        0x48, 0xa3, 0xc8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,\n"
    "        0x00, // mov [USER_STACK_TOP - 824], rax (ObjectName pointer)\n"
    "        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,\n"
    "        0x00, // mov rax, OBJ_CASE_INSENSITIVE\n"
    "        0x48, 0xa3, 0xd0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,\n"
    "        0x00, // mov [USER_STACK_TOP - 816], rax (attributes)\n"
    "        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,\n"
    "        0x00, // mov rax, USER_STACK_TOP - 960 (disposition output)\n"
    "        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (seventh argument)\n"
    "        0x49, 0xba, 0x28, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,\n"
    "        0x00, // mov r10, compress key handle output cell\n"
    "        0xba, 0x3f, 0x00, 0x0f, 0x00, // mov edx, REGISTRY_KEY_ALL_ACCESS\n"
    "        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,\n"
    "        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)\n"
    "        0xb8, 0x1d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_KEY_SERVICE\n"
    "        0x0f, 0x05, // syscall\n"
    "        0x85, 0xc0, 0x74, 0x02, 0x0f,\n"
    "        0x0b, // test eax, eax / jz past ud2 / ud2 if compress-probe key creation failed\n"
)
# compress valid key -> ACCESS_DENIED
parts.append(
    "        0xa1, 0x28, 0x2a, 0x00, 0x00, 0x00, 0x01,\n"
    "        0x00, 0x00, // mov eax, [compress key handle output cell]\n"
    "        0x41, 0x89, 0xc2, // mov r10d, eax\n"
    "        0xb8, 0xa3, 0x00, 0x00, 0x00, // mov eax, SYSCALL_COMPRESS_KEY_SERVICE\n"
    "        0x0f, 0x05, // syscall\n"
    "        0x3d, 0x22, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n"
    "        0x0b, // cmp eax, STATUS_ACCESS_DENIED / jz past ud2 / ud2 if key compression was not denied\n"
)
# bogus handle
parts.append(
    "        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead\n"
    "        0xb8, 0xa3, 0x00, 0x00, 0x00, // mov eax, SYSCALL_COMPRESS_KEY_SERVICE\n"
    "        0x0f, 0x05, // syscall\n"
    "        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n"
    "        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus key compression was not rejected\n"
)
body_lines.insert(start, "".join(parts))
s = s[:i] + "\n".join(body_lines) + s[end:]
open("crates/north-boot/src/lib.rs", "w", encoding="utf-8", newline="\n").write(s)
print("arm+proof done")
