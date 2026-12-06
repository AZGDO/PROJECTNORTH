s = open("crates/north-boot/src/lib.rs", encoding="utf-8").read()
anchor = "const SYSCALL_QUERY_SYSTEM_ENVIRONMENT_VALUE_SERVICE: u64 = 0x16c;"
assert anchor in s
s = s.replace(anchor, anchor + "\nconst SYSCALL_SET_SYSTEM_ENVIRONMENT_VALUE_SERVICE: u64 = 0x1ba;")
needle = "    if service == SYSCALL_QUERY_SYSTEM_ENVIRONMENT_VALUE_SERVICE {"
arm = """    if service == SYSCALL_SET_SYSTEM_ENVIRONMENT_VALUE_SERVICE {
        return match north_core::system_calls::nt_set_system_environment_value(
            argument0 != 0,
            argument1 != 0,
        ) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::PRIVILEGE_NOT_HELD {
                    serial::print_str(
                        "NORTH: system environment set proof ok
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
    "        0x49, 0xba, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01,\n"
    "        0x00, 0x00, // mov r10, environment name scratch\n"
    "        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01,\n"
    "        0x00, 0x00, // mov rdx, environment value scratch\n"
    "        0xb8, 0xba, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SET_SYSTEM_ENVIRONMENT_VALUE_SERVICE\n"
    "        0x0f, 0x05, // syscall\n"
    "        0x3d, 0x61, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n"
    "        0x0b, // cmp eax, STATUS_PRIVILEGE_NOT_HELD / jz past ud2 / ud2 if environment set was not privilege-rejected\n"
)
parts.append(
    "        0x4d, 0x31, 0xd2, // xor r10, r10 (null name)\n"
    "        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01,\n"
    "        0x00, 0x00, // mov rdx, environment value scratch\n"
    "        0xb8, 0xba, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SET_SYSTEM_ENVIRONMENT_VALUE_SERVICE\n"
    "        0x0f, 0x05, // syscall\n"
    "        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n"
    "        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-name environment set was not rejected\n"
)
body_lines.insert(start, "".join(parts))
s = s[:i] + "\n".join(body_lines) + s[end:]
open("crates/north-boot/src/lib.rs", "w", encoding="utf-8", newline="\n").write(s)
print("arm+proof done")
