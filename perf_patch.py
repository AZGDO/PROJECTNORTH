import re
p='crates/north-boot/src/lib.rs'
s=open(p,encoding='utf-8').read()

# 1) tick counter static + increment in lapic timer interrupt
anchor='unsafe extern "sysv64" fn north_lapic_timer_interrupt(frame_rsp: u64) -> u64 {'
assert s.count(anchor)==1, ('anchor1',s.count(anchor))
s=s.replace(anchor,'static mut NORTH_BOOT_TICKS: u64 = 0;\n\n'+anchor+'\n    unsafe {\n        let ticks = core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS));\n        core::ptr::write_volatile(core::ptr::addr_of_mut!(NORTH_BOOT_TICKS), ticks.wrapping_add(1));\n    }',1)

# 2) syscall constant
anchor='const SYSCALL_QUERY_KEY_SERVICE: u64 = 0x16;'
assert s.count(anchor)==1, 'anchor2'
s=s.replace(anchor,anchor+'\nconst SYSCALL_QUERY_SYSTEM_TIME_SERVICE: u64 = 0x5a;',1)

# 3) dispatch arm before query key
qk='    if service == SYSCALL_QUERY_KEY_SERVICE {'
assert s.count(qk)==1, 'anchor3'
arm='''    if service == SYSCALL_QUERY_SYSTEM_TIME_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if !unsafe { probe_user_writable_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let ticks = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS)) };
        let time_100ns = north_core::system_calls::encode_system_time_100ns(ticks);
        unsafe {
            write_user_memory(
                root,
                argument0,
                core::ptr::addr_of!(time_100ns).cast::<u8>(),
                8,
            );
        }
        serial::print_str("NORTH: query system time proof ok\\n");
        return u64::from(north_core::NtStatus::SUCCESS.0);
    }
'''
s=s.replace(qk,arm+qk,1)

# 4) perf print in fatal exception path
anchor2='''    serial::print_fmt(format_args!(
        "NORTH: exception vector {vector} error {error_code:#x} rip {rip:#x}\\n"
    ));
    serial::print_str("NORTH: controlled bugcheck exception\\n");'''
assert s.count(anchor2)==1, 'anchor4'
perfprint='''    serial::print_fmt(format_args!(
        "NORTH: exception vector {vector} error {error_code:#x} rip {rip:#x}\\n"
    ));
    let perf_root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
    let mut perf: u64 = 0;
    unsafe {
        copy_user_memory(
            perf_root,
            USER_STACK_TOP - 1000,
            core::ptr::addr_of_mut!(perf).cast::<u8>(),
            8,
        );
    }
    if perf != 0 {
        serial::print_fmt(format_args!("NORTH: perf syscall cycles {perf:#x}\\n"));
    }
    serial::print_str("NORTH: controlled bugcheck exception\\n");'''
s=s.replace(anchor2,perfprint,1)

# check read_cr3 and CR3_ADDRESS_MASK names exist
assert 'fn read_cr3' in s or 'read_cr3()' in s, 'read_cr3 missing'
assert 'CR3_ADDRESS_MASK' in s, 'cr3 mask missing'

# 5) machine proof bytes before terminal div
anchor3='''        0x0f, 0x0b, // ud2 if bogus key class was not rejected
        0x31, 0xc0, // xor eax, eax
        0x31, 0xd2, // xor edx, edx
        0xf7, 0xf0, // div eax: controlled terminal exception after object proof'''
assert s.count(anchor3)==1, ('anchor5', s.count(anchor3))
proof='''        0x0f, 0x0b, // ud2 if bogus key class was not rejected
        0x49, 0x89, 0xe2, // mov r10, rsp (system time output scratch)
        0xb8, 0x5a, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_TIME_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if system time query failed
        0x0f, 0x31, // rdtsc (measurement start)
        0x48, 0xc1, 0xe2, 0x20, // shl rdx, 32
        0x48, 0x09, 0xd0, // or rax, rdx
        0x48, 0x89, 0xc3, // mov rbx, rax
        0x41, 0xbc, 0x00, 0x01, 0x00, 0x00, // mov r12d, 256 (iterations)
        0x49, 0x89, 0xe2, // mov r10, rsp (measurement loop output)
        0xb8, 0x5a, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_TIME_SERVICE
        0x0f, 0x05, // syscall
        0x41, 0xff, 0xcc, // dec r12d
        0x75, 0xf1, // jnz measurement loop
        0x0f, 0x31, // rdtsc (measurement end)
        0x48, 0xc1, 0xe2, 0x20, // shl rdx, 32
        0x48, 0x09, 0xd0, // or rax, rdx
        0x48, 0x29, 0xd8, // sub rax, rbx (total cycles)
        0x48, 0xa3, 0x18, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 1000], rax (perf measurement output)
        0x31, 0xc0, // xor eax, eax
        0x31, 0xd2, // xor edx, edx
        0xf7, 0xf0, // div eax: controlled terminal exception after object proof'''
s=s.replace(anchor3,proof,1)

open(p,'w',encoding='utf-8',newline='\n').write(s)
print('boot patched')

# byte size check: count bytes in proof array stripping comments
m=re.search(r'0x0f, 0x05, // syscall\n        0x48, 0x3d', s)
arr_start=s.find('    let code: [u8')
if arr_start<0:
    # find array end marker '];\n    if code.len()'
    pass
endm=s.find('];\n    if code.len() > 16384')
if endm>0:
    # find nearest '[' backwards
    open_bracket=s.rfind('[',0,endm)
    region=s[open_bracket:endm]
    region=re.sub(r'//[^\n]*','',region)
    count=len(re.findall(r'0x[0-9a-fA-F]{2}',region))
    print('proof bytes total:',count,'limit 16384')
    assert count<16384, 'PROOF TOO BIG'

# 6) markers
p2='scripts/run_boot_proof.py'
s2=open(p2,encoding='utf-8').read()
a='        "NORTH: registry syscall query key proof ok"'
assert a in s2, 'marker anchor'
if '"NORTH: query system time proof ok"' not in s2:
    s2=s2.replace(a,a+',\n        "NORTH: query system time proof ok",\n        "NORTH: perf syscall cycles"',1)
open(p2,'w',encoding='utf-8',newline='\n').write(s2)
print('markers added')

# 7) core function
p3='crates/north-core/src/system_calls.rs'
s3=open(p3,encoding='utf-8').read()
if 'encode_system_time_100ns' not in s3:
    fn='''
/// Converts elapsed one-millisecond boot ticks into 100-nanosecond units.
///
/// Narrow proof-domain time base: ticks are boot-relative LAPIC timer ticks,
/// not wall-clock FILETIME. Marked in the NT-PERF-0001 uncertainty block.
#[must_use]
pub const fn encode_system_time_100ns(elapsed_ticks: u64) -> u64 {
    elapsed_ticks.wrapping_mul(10_000)
}
'''
    anchor='pub fn nt_query_key'
    idx=s3.find(anchor)
    assert idx>0, 'core anchor'
    # insert before the function: backtrack to preceding newline-prefixed doc/comment start: simply insert before 'pub fn nt_query_key'
    s3=s3[:idx].rstrip('\n')+'\n'+fn+'\n'+s3[idx:]
    open(p3,'w',encoding='utf-8',newline='\n').write(s3)
    print('core fn added')

# 8) host test
if 'system_time_encoding_uses_100ns_units' not in s3:
    test='''
    #[test]
    fn system_time_encoding_uses_100ns_units() {
        assert_eq!(encode_system_time_100ns(0), 0);
        assert_eq!(encode_system_time_100ns(1), 10_000);
        assert_eq!(encode_system_time_100ns(3), 30_000);
        assert_eq!(encode_system_time_100ns(u64::MAX), u64::MAX.wrapping_mul(10_000));
    }
'''
    # append inside tests module: find last '    }\n}' of tests mod — append before final closing brace of file
    tail=s3.rfind('\n}')
    s3=s3[:tail]+'\n'+test+s3[tail:]
    open(p3,'w',encoding='utf-8',newline='\n').write(s3)
    print('host test added')

print('perf patch all done')
