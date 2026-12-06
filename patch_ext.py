
s=open('crates/north-boot/src/lib.rs',encoding='utf-8').read()
anchor='const SYSCALL_CREATE_TIMER2_SERVICE: u64 = 0xcc;'
assert anchor in s
s=s.replace(anchor,anchor+'\nconst SYSCALL_EXTEND_SECTION_SERVICE: u64 = 0xeb;')
needle='    if service == SYSCALL_ADJUST_PRIVILEGES_TOKEN_SERVICE {'
arm="""    if service == SYSCALL_EXTEND_SECTION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if !unsafe { probe_user_memory(root, argument1, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_extend_section(objects, handles, argument0 as u32) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::ACCESS_DENIED {
                    serial::print_str(
                        "NORTH: section extend proof ok
",
                    );
                }
                u64::from(status.0)
            }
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
parts.append('        0x48, 0xb8, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,\n        0x00, 0x00, // mov rax, 4096\n        0x48, 0xa3, 0x10, 0x2a, 0x00, 0x00, 0x00, 0x01,\n        0x00, 0x00, // mov [section size cell], rax\n        0x48, 0xc7, 0x44, 0x24, 0x28, 0x40, 0x00, 0x00,\n        0x00, // mov qword [rsp + 0x28], 0x40 (PAGE_READWRITE)\n        0x31, 0xc0, // xor eax, eax\n        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax\n        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax\n        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01,\n        0x00, 0x00, // mov r10, extend section handle output\n        0xba, 0x0f, 0x00, 0x1f, 0x00, // mov edx, SECTION_ALL_ACCESS\n        0x4d, 0x31, 0xc0, // xor r8, r8\n        0x49, 0xb9, 0x10, 0x2a, 0x00, 0x00, 0x00, 0x01,\n        0x00, 0x00, // mov r9, section size cell\n        0xb8, 0x4a, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_SECTION_SERVICE\n        0x0f, 0x05, // syscall\n        0x85, 0xc0, 0x74, 0x02, 0x0f,\n        0x0b, // test eax, eax / jz past ud2 / ud2 if extend probe section creation failed\n')
parts.append('        0xa1, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01,\n        0x00, 0x00, // mov eax, [extend section handle output]\n        0x41, 0x89, 0xc2, // mov r10d, eax\n        0x48, 0xba, 0x10, 0x2a, 0x00, 0x00, 0x00, 0x01,\n        0x00, 0x00, // mov rdx, section size cell\n        0xb8, 0xeb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EXTEND_SECTION_SERVICE\n        0x0f, 0x05, // syscall\n        0x3d, 0x22, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n        0x0b, // cmp eax, STATUS_ACCESS_DENIED / jz past ud2 / ud2 if section extend was not denied\n')
parts.append('        0xa1, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01,\n        0x00, 0x00, // mov eax, [extend section handle output]\n        0x41, 0x89, 0xc2, // mov r10d, eax\n        0x31, 0xd2, // xor edx, edx (null size pointer)\n        0xb8, 0xeb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EXTEND_SECTION_SERVICE\n        0x0f, 0x05, // syscall\n        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-size extend was not rejected\n')
parts.append('        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead\n        0x48, 0xba, 0x10, 0x2a, 0x00, 0x00, 0x00, 0x01,\n        0x00, 0x00, // mov rdx, section size cell\n        0xb8, 0xeb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EXTEND_SECTION_SERVICE\n        0x0f, 0x05, // syscall\n        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,\n        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus extend was not rejected\n')
body_lines.insert(start,''.join(parts))
s=s[:i]+'\n'.join(body_lines)+s[end:]
open('crates/north-boot/src/lib.rs','w',encoding='utf-8',newline='\n').write(s)
print('arm+proof done')
