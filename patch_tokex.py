
s=open('crates/north-boot/src/lib.rs',encoding='utf-8').read()
anchor='const SYSCALL_OPEN_PROCESS_TOKEN_SERVICE: u64 = 0x133;'
assert anchor in s
s=s.replace(anchor,anchor+'\nconst SYSCALL_OPEN_PROCESS_TOKEN_EX_SERVICE: u64 = 0x134;')
needle='    if service == SYSCALL_OPEN_PROCESS_TOKEN_SERVICE {'
arm="""    if service == SYSCALL_OPEN_PROCESS_TOKEN_EX_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument3 == 0 || !unsafe { probe_user_writable_memory(root, argument3, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_open_process_token_ex(
            objects,
            handles,
            argument0 as u32,
            argument1 as u32,
            argument2 as u32,
        ) {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument3, bytes.as_ptr(), 4) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: token ex open proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
"""
assert needle in s
s=s.replace(needle,arm+needle,1)
i=s.find('let code = [')
end=s.find('];',i)
body_lines=s[i:end].split('\n')
idx=None
for k,l in enumerate(body_lines):
    if 'mov r8, 48 (exact length)' in l:
        idx=k
        break
assert idx
start=idx
while start>0 and not ('0x0b, //' in body_lines[start-1] and 'ud2' in body_lines[start-1]):
    start-=1
parts=[]
parts.append('        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, -1 (pseudo process)\n        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, TOKEN_QUERY\n        0x41, 0xb8, 0x03, 0x00, 0x00, 0x00, // mov r8d, 3 (handle attributes)\n        0x49, 0xb9, 0x18, 0x2a, 0x00, 0x00, 0x00, 0x01,\n        0x00, 0x00, // mov r9, token ex output cell\n        0xb8, 0x34, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_PROCESS_TOKEN_EX_SERVICE\n        0x0f, 0x05, // syscall\n        0x85, 0xc0, 0x74, 0x02, 0x0f,\n        0x0b, // test eax, eax / jz past ud2 / ud2 if token ex open failed\n')
parts.append('        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead\n        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, TOKEN_QUERY\n        0x4d, 0x31, 0xc0, // xor r8, r8\n        0x49, 0xb9, 0x18, 0x2a, 0x00, 0x00, 0x00, 0x01,\n        0x00, 0x00, // mov r9, token ex output cell\n        0xb8, 0x34, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_PROCESS_TOKEN_EX_SERVICE\n        0x0f, 0x05, // syscall\n        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus token ex open was not rejected\n')
parts.append('        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, -1\n        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, TOKEN_QUERY\n        0x4d, 0x31, 0xc0, // xor r8, r8\n        0x4d, 0x31, 0xc9, // xor r9, r9 (null output)\n        0xb8, 0x34, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_PROCESS_TOKEN_EX_SERVICE\n        0x0f, 0x05, // syscall\n        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-out token ex open was not rejected\n')
body_lines.insert(start,''.join(parts))
s=s[:i]+'\n'.join(body_lines)+s[end:]
open('crates/north-boot/src/lib.rs','w',encoding='utf-8',newline='\n').write(s)
print('arm+proof done')
