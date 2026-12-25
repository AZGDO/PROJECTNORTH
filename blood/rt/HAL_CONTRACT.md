# PROJECTNORTH Blood Runtime / HAL FFI Contract (`blood/rt/`)

This document defines the exact C ABI contract between `blood/rt/{rt_efi.c,hal_x64.c,hal_stubs.S}` and Blood packages calling `extern service Hal`.

Target ABI: `x86_64-unknown-uefi` (Microsoft x64 calling convention: `rcx, rdx, r8, r9`, 32-byte shadow space, 16-byte stack alignment).

## Shared `@repr(C)` Struct Layouts

| C struct (`north_rt.h`) | Size | Alignment | Fields |
|---|---:|---:|---|
| `HalCpuidResult` | 16 B | 4 B | `eax: u32, ebx: u32, ecx: u32, edx: u32` |
| `HalExceptionInfo` | 72 B | 8 B | `vector: u64, error_code: u64, rip: u64, cs: u64, rflags: u64, rsp: u64, ss: u64, cr2: u64, count: u64` |
| `HalKernelContext` | 88 B | 8 B | `r15, r14, r13, r12, rdi, rsi, rbx, rbp, rsp, rip, rflags` (all `u64`) |
| `HalDescriptorTablePtr` | 10 B | 1 B | `limit: u16, base: u64` (packed) |
| `HalRing3ProofParams` | 48 B | 8 B | `entry_rip, user_rsp, user_cs, user_ss, user_rflags, kernel_rsp` (all `u64`) |
| `HalMemoryMapResult` | 40 B | 8 B | `status: u64, map_size: u64, map_key: u64, descriptor_size: u64, descriptor_version: u32, reserved: u32` |

Note for Blood `extern service` parameter passing:
- `s: S` passes `const S *`
- `mut s: S` passes `S *`
- `[u8]` passes `(const uint8_t *ptr, size_t len)`
- `std.ffi.CStr` (`c"..."`) passes `const char *`

## Symbol Table (`extern service Hal`)

### Port I/O & MMIO
| Symbol | C Signature | Blood Signature |
|---|---|---|
| `hal_inb` | `uint8_t hal_inb(uint16_t port)` | `fn inb(port: u16) -> u8 = "hal_inb";` |
| `hal_outb` | `void hal_outb(uint16_t port, uint8_t val)` | `fn outb(port: u16, val: u8) = "hal_outb";` |
| `hal_inw` | `uint16_t hal_inw(uint16_t port)` | `fn inw(port: u16) -> u16 = "hal_inw";` |
| `hal_outw` | `void hal_outw(uint16_t port, uint16_t val)` | `fn outw(port: u16, val: u16) = "hal_outw";` |
| `hal_inl` | `uint32_t hal_inl(uint16_t port)` | `fn inl(port: u16) -> u32 = "hal_inl";` |
| `hal_outl` | `void hal_outl(uint16_t port, uint32_t val)` | `fn outl(port: u16, val: u32) = "hal_outl";` |
| `hal_mmio_read8` | `uint8_t hal_mmio_read8(uint64_t addr)` | `fn mmio_read8(addr: u64) -> u8 = "hal_mmio_read8";` |
| `hal_mmio_read16` | `uint16_t hal_mmio_read16(uint64_t addr)` | `fn mmio_read16(addr: u64) -> u16 = "hal_mmio_read16";` |
| `hal_mmio_read32` | `uint32_t hal_mmio_read32(uint64_t addr)` | `fn mmio_read32(addr: u64) -> u32 = "hal_mmio_read32";` |
| `hal_mmio_read64` | `uint64_t hal_mmio_read64(uint64_t addr)` | `fn mmio_read64(addr: u64) -> u64 = "hal_mmio_read64";` |
| `hal_mmio_write8` | `void hal_mmio_write8(uint64_t addr, uint8_t val)` | `fn mmio_write8(addr: u64, val: u8) = "hal_mmio_write8";` |
| `hal_mmio_write16` | `void hal_mmio_write16(uint64_t addr, uint16_t val)` | `fn mmio_write16(addr: u64, val: u16) = "hal_mmio_write16";` |
| `hal_mmio_write32` | `void hal_mmio_write32(uint64_t addr, uint32_t val)` | `fn mmio_write32(addr: u64, val: u32) = "hal_mmio_write32";` |
| `hal_mmio_write64` | `void hal_mmio_write64(uint64_t addr, uint64_t val)` | `fn mmio_write64(addr: u64, val: u64) = "hal_mmio_write64";` |

### CPU, MSRs, Control & Segment Registers
| Symbol | C Signature | Blood Signature |
|---|---|---|
| `hal_cpuid` | `void hal_cpuid(uint32_t leaf, uint32_t subleaf, HalCpuidResult *out)` | `fn cpuid(leaf: u32, subleaf: u32, mut out: HalCpuidResult) = "hal_cpuid";` |
| `hal_rdmsr` | `uint64_t hal_rdmsr(uint32_t msr)` | `fn rdmsr(msr: u32) -> u64 = "hal_rdmsr";` |
| `hal_wrmsr` | `void hal_wrmsr(uint32_t msr, uint64_t val)` | `fn wrmsr(msr: u32, val: u64) = "hal_wrmsr";` |
| `hal_read_cr0/cr2/cr3/cr4` | `uint64_t hal_read_crN(void)` | `fn read_crN() -> u64 = "hal_read_crN";` |
| `hal_write_cr0/cr3/cr4` | `void hal_write_crN(uint64_t val)` | `fn write_crN(val: u64) = "hal_write_crN";` |
| `hal_invlpg` | `void hal_invlpg(uint64_t addr)` | `fn invlpg(addr: u64) = "hal_invlpg";` |
| `hal_lgdt` | `void hal_lgdt(const void *gdtr)` | `fn lgdt(gdtr_addr: u64) = "hal_lgdt";` |
| `hal_lgdt_sel` | `void hal_lgdt_sel(const void *gdtr, uint16_t cs, uint16_t ds)` | `fn lgdt_sel(gdtr_addr: u64, cs: u16, ds: u16) = "hal_lgdt_sel";` |
| `hal_lidt` | `void hal_lidt(const void *idtr)` | `fn lidt(idtr_addr: u64) = "hal_lidt";` |
| `hal_ltr` | `void hal_ltr(uint16_t sel)` | `fn ltr(sel: u16) = "hal_ltr";` |
| `hal_sgdt` | `void hal_sgdt(void *gdtr_out)` | `fn sgdt(out_addr: u64) = "hal_sgdt";` |
| `hal_sidt` | `void hal_sidt(void *idtr_out)` | `fn sidt(out_addr: u64) = "hal_sidt";` |
| `hal_cli` / `hal_sti` / `hal_hlt` / `hal_pause` | `void hal_op(void)` | `fn op() = "hal_op";` |
| `hal_halt_forever` | `void hal_halt_forever(void)` (noreturn) | `fn halt_forever() = "hal_halt_forever";` |
| `hal_rdtsc` | `uint64_t hal_rdtsc(void)` | `fn rdtsc() -> u64 = "hal_rdtsc";` |
| `hal_read_cs/ds/ss` | `uint16_t hal_read_seg(void)` | `fn read_seg() -> u16 = "hal_read_seg";` |
| `hal_read_rflags` | `uint64_t hal_read_rflags(void)` | `fn read_rflags() -> u64 = "hal_read_rflags";` |
| `hal_read_gs_base` | `uint64_t hal_read_gs_base(void)` | `fn read_gs_base() -> u64 = "hal_read_gs_base";` |
| `hal_write_gs_base` | `void hal_write_gs_base(uint64_t val)` | `fn write_gs_base(val: u64) = "hal_write_gs_base";` |
| `hal_write_kernel_gs_base` | `void hal_write_kernel_gs_base(uint64_t val)` | `fn write_kernel_gs_base(val: u64) = "hal_write_kernel_gs_base";` |

### COM1 Serial (`0x3F8`)
| Symbol | C Signature | Blood Signature |
|---|---|---|
| `hal_serial_init` | `void hal_serial_init(void)` | `fn serial_init() = "hal_serial_init";` |
| `hal_serial_write_byte` | `void hal_serial_write_byte(uint8_t b)` | `fn serial_write_byte(b: u8) = "hal_serial_write_byte";` |
| `hal_serial_write_str` | `void hal_serial_write_str(const uint8_t *ptr, size_t len)` | `fn serial_write_str(s: [u8]) = "hal_serial_write_str";` |
| `hal_serial_write_cstr` | `void hal_serial_write_cstr(const char *s)` | `fn serial_write_cstr(s: std.ffi.CStr) = "hal_serial_write_cstr";` |
| `hal_serial_write_hex64` | `void hal_serial_write_hex64(uint64_t v)` | `fn serial_write_hex64(v: u64) = "hal_serial_write_hex64";` |
| `hal_serial_write_dec64` | `void hal_serial_write_dec64(uint64_t v)` | `fn serial_write_dec64(v: u64) = "hal_serial_write_dec64";` |
| `hal_serial_write_u64_dec` | `void hal_serial_write_u64_dec(uint64_t v)` | `fn serial_write_u64_dec(v: u64) = "hal_serial_write_u64_dec";` |

### Static `.bss` Arenas & Memory Helpers
| Symbol | C Signature | Blood Signature |
|---|---|---|
| `hal_kernel_bss_ptr` | `uint64_t hal_kernel_bss_ptr(void)` | `fn kernel_bss_ptr() -> u64 = "hal_kernel_bss_ptr";` |
| `hal_kernel_bss_size` | `uint64_t hal_kernel_bss_size(void)` | `fn kernel_bss_size() -> u64 = "hal_kernel_bss_size";` (512 KiB, 16 B aligned) |
| `hal_pt_pool_ptr` | `uint64_t hal_pt_pool_ptr(void)` | `fn pt_pool_ptr() -> u64 = "hal_pt_pool_ptr";` |
| `hal_pt_pool_size` | `uint64_t hal_pt_pool_size(void)` | `fn pt_pool_size() -> u64 = "hal_pt_pool_size";` (256 KiB, 4 KiB aligned) |
| `hal_mem_zero` | `void hal_mem_zero(uint64_t ptr, uint64_t len)` | `fn mem_zero(ptr: u64, len: u64) = "hal_mem_zero";` |
| `hal_mem_copy` | `void hal_mem_copy(uint64_t dst, uint64_t src, uint64_t len)` | `fn mem_copy(dst: u64, src: u64, len: u64) = "hal_mem_copy";` |

### Page Fault, PIC/APIC/HPET, Context Switch & Ring-3 / Syscall
| Symbol | C Signature | Blood Signature |
|---|---|---|
| `hal_get_pf_count` | `uint64_t hal_get_pf_count(void)` | `fn get_pf_count() -> u64 = "hal_get_pf_count";` |
| `hal_get_last_pf_cr2` | `uint64_t hal_get_last_pf_cr2(void)` | `fn get_last_pf_cr2() -> u64 = "hal_get_last_pf_cr2";` |
| `hal_get_last_pf_error` | `uint64_t hal_get_last_pf_error(void)` | `fn get_last_pf_error() -> u64 = "hal_get_last_pf_error";` |
| `hal_set_pf_handler` | `void hal_set_pf_handler(uint64_t fn_ptr)` | `fn set_pf_handler(fn_ptr: u64) = "hal_set_pf_handler";` (`fn(cr2, err, rip) -> u64`, non-zero = resolved & `iretq`) |
| `hal_mask_pic` | `void hal_mask_pic(void)` | `fn mask_pic() = "hal_mask_pic";` |
| `hal_read_apic_base` | `uint64_t hal_read_apic_base(void)` | `fn read_apic_base() -> u64 = "hal_read_apic_base";` |
| `hal_lapic_eoi` | `void hal_lapic_eoi(void)` | `fn lapic_eoi() = "hal_lapic_eoi";` |
| `hal_enable_apic_timer` | `void hal_enable_apic_timer(uint8_t vec, uint32_t init, uint32_t div)` | `fn enable_apic_timer(vec: u8, init_count: u32, divider: u32) = "hal_enable_apic_timer";` |
| `hal_hpet_read_counter` | `uint64_t hal_hpet_read_counter(uint64_t hpet_base)` | `fn hpet_read_counter(hpet_base: u64) -> u64 = "hal_hpet_read_counter";` |
| `hal_hpet_read_period_fs` | `uint64_t hal_hpet_read_period_fs(uint64_t hpet_base)` | `fn hpet_read_period_fs(hpet_base: u64) -> u64 = "hal_hpet_read_period_fs";` |
| `hal_set_syscall_msrs` | `void hal_set_syscall_msrs(uint64_t efer, uint64_t star, uint64_t lstar, uint64_t sfmask)` | `fn set_syscall_msrs(efer: u64, star: u64, lstar: u64, sfmask: u64) = "hal_set_syscall_msrs";` |
| `hal_syscall_entry_addr` | `uint64_t hal_syscall_entry_addr(void)` | `fn syscall_entry_addr() -> u64 = "hal_syscall_entry_addr";` |
| `hal_enter_ring3` | `uint64_t hal_enter_ring3(uint64_t entry, uint64_t user_rsp, uint64_t kstack_rsp, uint64_t ucs, uint64_t uds)` | `fn enter_ring3(entry: u64, user_rsp: u64, kstack_rsp: u64, ucs: u64, uds: u64) -> u64 = "hal_enter_ring3";` |
| `hal_return_from_ring3` | `void hal_return_from_ring3(uint64_t status)` | `fn return_from_ring3(status: u64) = "hal_return_from_ring3";` |
| `hal_cpu_tables_test_context_switch` | `uint64_t hal_cpu_tables_test_context_switch(void)` | `fn cpu_tables_test_context_switch() -> u64 = "hal_cpu_tables_test_context_switch";` |
| `hal_exec_fiber_init` | `void hal_exec_fiber_init(void)` | `fn exec_fiber_init() = "hal_exec_fiber_init";` (starts single persistent `Executive` fiber on 1 MiB `.bss` stack) |
| `hal_exec_fiber_mark_ready` | `void hal_exec_fiber_mark_ready(void)` | `fn exec_fiber_mark_ready() = "hal_exec_fiber_mark_ready";` |
| `hal_exec_fiber_yield_recv` | `void hal_exec_fiber_yield_recv(HalExecReq *out)` | `fn exec_fiber_yield_recv(mut out: HalExecReq) = "hal_exec_fiber_yield_recv";` |
| `hal_exec_fiber_set_reply` | `void hal_exec_fiber_set_reply(uint64_t st, uint64_t v0, uint64_t v1, uint64_t bw)` | `fn exec_fiber_set_reply(st: u64, v0: u64, v1: u64, bw: u64) = "hal_exec_fiber_set_reply";` |
| `hal_exec_call` | `void hal_exec_call(uint64_t num, ..., HalExecReply *out)` | `fn exec_call(num: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, mut out: HalExecReply) = "hal_exec_call";` |
| `hal_exec_buf_write` | `void hal_exec_buf_write(uint64_t off, const uint8_t *src, size_t len)` | `fn exec_buf_write(off: u64, src: [u8]) = "hal_exec_buf_write";` |
| `hal_exec_buf_read` | `void hal_exec_buf_read(uint64_t off, uint8_t *dst, size_t len)` | `fn exec_buf_read(off: u64, mut dst: [u8]) = "hal_exec_buf_read";` |
| `hal_exec_get_instance_count` | `uint64_t hal_exec_get_instance_count(void)` | `fn exec_get_instance_count() -> u64 = "hal_exec_get_instance_count";` |
| `hal_exec_get_dispatch_count` | `uint64_t hal_exec_get_dispatch_count(void)` | `fn exec_get_dispatch_count() -> u64 = "hal_exec_get_dispatch_count";` |
| `hal_run_ring3_batch_proof` | `uint64_t hal_run_ring3_batch_proof(uint64_t code, uint64_t sp, uint64_t ksp, const HalRing3BatchNums *n)` | `fn run_ring3_batch_proof(code: u64, sp: u64, ksp: u64, nums: HalRing3BatchNums) -> u64 = "hal_run_ring3_batch_proof";` |
| `hal_ring3_get_event_handle` | `uint64_t hal_ring3_get_event_handle(void)` | `fn ring3_get_event_handle() -> u64 = "hal_ring3_get_event_handle";` |
| `hal_ring3_get_luid1` | `uint64_t hal_ring3_get_luid1(void)` | `fn ring3_get_luid1() -> u64 = "hal_ring3_get_luid1";` |
| `hal_ring3_get_batch_mask` | `uint64_t hal_ring3_get_batch_mask(void)` | `fn ring3_get_batch_mask() -> u64 = "hal_ring3_get_batch_mask";` |

### Exceptions, Interrupts, Context Switch, Ring-3 & Syscall Hook
| Symbol | C Signature | Blood Signature |
|---|---|---|
| `hal_install_default_idt` | `void hal_install_default_idt(void)` | `fn install_default_idt() = "hal_install_default_idt";` |
| `hal_trigger_int3` | `void hal_trigger_int3(void)` | `fn trigger_int3() = "hal_trigger_int3";` |
| `hal_trigger_div0` | `void hal_trigger_div0(void)` | `fn trigger_div0() = "hal_trigger_div0";` |
| `hal_get_int3_count` | `uint64_t hal_get_int3_count(void)` | `fn get_int3_count() -> u64 = "hal_get_int3_count";` |
| `hal_get_timer_ticks` | `uint64_t hal_get_timer_ticks(void)` | `fn get_timer_ticks() -> u64 = "hal_get_timer_ticks";` |
| `hal_get_last_exception` | `void hal_get_last_exception(HalExceptionInfo *out)` | `fn get_last_exception(mut out: HalExceptionInfo) = "hal_get_last_exception";` |
| `hal_context_switch` | `void hal_context_switch(HalKernelContext *old, const HalKernelContext *new)` | `fn context_switch(mut old_ctx: HalKernelContext, new_ctx: HalKernelContext) = "hal_context_switch";` |
| `hal_enter_ring3_proof` | `uint64_t hal_enter_ring3_proof(const HalRing3ProofParams *p)` | `fn enter_ring3_proof(p: HalRing3ProofParams) -> u64 = "hal_enter_ring3_proof";` |
| `hal_set_syscall_handler` | `void hal_set_syscall_handler(uint64_t fn_ptr)` | `fn set_syscall_handler(fn_ptr: u64) = "hal_set_syscall_handler";` |

### EFI BootServices Indirect-Call Trampolines
| Symbol | C Signature | Blood Signature |
|---|---|---|
| `hal_efi_set_watchdog` | `uint64_t hal_efi_set_watchdog(uint64_t fn_addr, uint64_t seconds)` | `fn efi_set_watchdog(fn_addr: u64, seconds: u64) -> u64 = "hal_efi_set_watchdog";` |
| `hal_efi_get_memory_map` | `void hal_efi_get_memory_map(uint64_t fn_addr, uint64_t buf_addr, uint64_t buf_len, HalMemoryMapResult *out)` | `fn efi_get_memory_map(fn_addr: u64, buf_addr: u64, buf_len: u64, mut out: HalMemoryMapResult) = "hal_efi_get_memory_map";` |
| `hal_efi_exit_boot_services` | `uint64_t hal_efi_exit_boot_services(uint64_t fn_addr, uint64_t image_handle, uint64_t map_key)` | `fn efi_exit_boot_services(fn_addr: u64, image_handle: u64, map_key: u64) -> u64 = "hal_efi_exit_boot_services";` |
| `hal_get_boot_mmap_buffer` | `uint64_t hal_get_boot_mmap_buffer(void)` | `fn get_boot_mmap_buffer() -> u64 = "hal_get_boot_mmap_buffer";` |
| `hal_get_boot_mmap_capacity` | `uint64_t hal_get_boot_mmap_capacity(void)` | `fn get_boot_mmap_capacity() -> u64 = "hal_get_boot_mmap_capacity";` |
