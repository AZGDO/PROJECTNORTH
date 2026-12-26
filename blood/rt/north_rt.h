/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Shared freestanding runtime & HAL header for PROJECTNORTH Blood->UEFI kernel. */
#ifndef PROJECTNORTH_RT_H
#define PROJECTNORTH_RT_H

#include <stdint.h>
#include <stddef.h>

#define HAL_COM1_PORT 0x3F8u
#define HAL_KERNEL_CS 0x08u
#define HAL_KERNEL_DS 0x10u

/* Returned by hal_cpuid(). Matches Blood @repr(C) struct CpuidRegs. */
typedef struct HalCpuidResult {
    uint32_t eax;
    uint32_t ebx;
    uint32_t ecx;
    uint32_t edx;
} HalCpuidResult;

/* Captured exception / interrupt snapshot exposed to Blood. */
typedef struct HalExceptionInfo {
    uint64_t vector;
    uint64_t error_code;
    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
    uint64_t rsp;
    uint64_t ss;
    uint64_t cr2;
    uint64_t count;
} HalExceptionInfo;

/* Callee-saved context for cooperative/preemptive kernel thread switching.
 * Exact byte offsets used in hal_stubs.S:
 *   0:r15  8:r14  16:r13  24:r12  32:rdi  40:rsi
 *  48:rbx 56:rbp  64:rsp  72:rip  80:rflags
 */
typedef struct HalKernelContext {
    uint64_t r15;
    uint64_t r14;
    uint64_t r13;
    uint64_t r12;
    uint64_t rdi;
    uint64_t rsi;
    uint64_t rbx;
    uint64_t rbp;
    uint64_t rsp;
    uint64_t rip;
    uint64_t rflags;
} HalKernelContext;

/* 10-byte GDTR/IDTR operand. */
typedef struct __attribute__((packed)) HalDescriptorTablePtr {
    uint16_t limit;
    uint64_t base;
} HalDescriptorTablePtr;

/* Parameters for transitioning into ring-3 proof payload. */
typedef struct HalRing3ProofParams {
    uint64_t entry_rip;
    uint64_t user_rsp;
    uint64_t user_cs;
    uint64_t user_ss;
    uint64_t user_rflags;
    uint64_t kernel_rsp;
} HalRing3ProofParams;

/* Stack frame pushed by hal_stubs.S before calling hal_exception_dispatch(). */
typedef struct HalInterruptFrame {
    uint64_t r15;
    uint64_t r14;
    uint64_t r13;
    uint64_t r12;
    uint64_t r11;
    uint64_t r10;
    uint64_t r9;
    uint64_t r8;
    uint64_t rdi;
    uint64_t rsi;
    uint64_t rbp;
    uint64_t rdx;
    uint64_t rcx;
    uint64_t rbx;
    uint64_t rax;
    uint64_t vector;
    uint64_t error_code;
    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
    uint64_t rsp;
    uint64_t ss;
} HalInterruptFrame;

/* Syscall & page-fault handler callbacks registered by Wave 4 north_exec/north_boot. */
typedef uint64_t (*HalSyscallHandler)(
    uint64_t num,
    uint64_t a1,
    uint64_t a2,
    uint64_t a3,
    uint64_t a4,
    uint64_t a5,
    uint64_t a6
);

/* Return non-zero if the page fault was resolved and execution should retry. */
typedef uint64_t (*HalPfHandler)(
    uint64_t cr2,
    uint64_t error_code,
    uint64_t rip
);

/* Result returned by hal_efi_get_memory_map() helper. */
typedef struct HalMemoryMapResult {
    uint64_t status;
    uint64_t map_size;
    uint64_t map_key;
    uint64_t descriptor_size;
    uint32_t descriptor_version;
    uint32_t reserved;
} HalMemoryMapResult;

/* Assembly stubs (hal_stubs.S) */
void hal_asm_trigger_int3(void);
void hal_asm_trigger_div0(void);
void hal_asm_lgdt(const void *gdtr);
void hal_asm_lgdt_sel(const void *gdtr, uint16_t code_sel, uint16_t data_sel);
void hal_asm_lidt(const void *idtr);
void hal_asm_ltr(uint16_t selector);
void hal_asm_sgdt(void *gdtr_out);
void hal_asm_sidt(void *idtr_out);
void hal_asm_context_switch(HalKernelContext *old_ctx, const HalKernelContext *new_ctx);
uint64_t hal_asm_enter_ring3_proof(const HalRing3ProofParams *params);
void hal_asm_return_from_ring3(uint64_t result) __attribute__((noreturn));
void hal_asm_syscall_entry(void);
extern const uint8_t hal_div0_fault_ip[];
extern const uint8_t hal_div0_resume_ip[];

extern void hal_isr_vec0(void);
extern void hal_isr_vec3(void);
extern void hal_isr_vec6(void);
extern void hal_isr_vec8(void);
extern void hal_isr_vec13(void);
extern void hal_isr_vec14(void);
extern void hal_isr_vec32(void);
extern void hal_isr_vec255(void);
extern void hal_isr_default(void);
extern void hal_isr_ipi_ack(void);
extern void hal_isr_ap_noop(void);
extern void hal_isr_tlb_shootdown(void);
extern void hal_isr_ap_work(void);

/* C exception/syscall entrypoints called from hal_stubs.S */
void hal_exception_dispatch(HalInterruptFrame *frame);
uint64_t hal_syscall_dispatch(
    uint64_t num,
    uint64_t a1,
    uint64_t a2,
    uint64_t a3,
    uint64_t a4,
    uint64_t a5,
    uint64_t a6
);

/* Serial helpers (hal_x64.c) */
void hal_serial_init(void);
void hal_serial_write_byte(uint8_t byte);
void hal_serial_write_str(const uint8_t *ptr, size_t len);
void hal_serial_write_cstr(const char *s);
void hal_serial_write_hex64(uint64_t value);
void hal_serial_write_hex8(uint8_t value);
void hal_serial_write_dec64(uint64_t value);
void hal_serial_write_u64_dec(uint64_t value);

/* Static .bss arenas & memory helpers (hal_x64.c) */
uint64_t hal_kernel_bss_ptr(void);
uint64_t hal_kernel_bss_size(void);
uint64_t hal_pt_pool_ptr(void);
uint64_t hal_pt_pool_size(void);
void hal_mem_zero(uint64_t ptr, uint64_t len);
void hal_mem_copy(uint64_t dst, uint64_t src, uint64_t len);

/* Page-fault, PIC/APIC/HPET, syscall/ring-3 & context-switch helpers */
uint64_t hal_get_pf_count(void);
uint64_t hal_get_last_pf_cr2(void);
uint64_t hal_get_last_pf_error(void);
void hal_set_pf_handler(uint64_t fn_ptr);
void hal_mask_pic(void);
uint64_t hal_read_apic_base(void);
void hal_lapic_eoi(void);
void hal_enable_apic_timer(uint8_t vector, uint32_t init_count, uint32_t divider);
uint64_t hal_hpet_read_counter(uint64_t hpet_base);
uint64_t hal_hpet_read_period_fs(uint64_t hpet_base);
void hal_set_syscall_msrs(uint64_t efer, uint64_t star, uint64_t lstar, uint64_t sfmask);
uint64_t hal_syscall_entry_addr(void);
uint64_t hal_enter_ring3(uint64_t entry, uint64_t user_rsp, uint64_t kstack_rsp, uint64_t ucs, uint64_t uds);
void hal_return_from_ring3(uint64_t status) __attribute__((noreturn));
uint64_t hal_cpu_tables_test_context_switch(void);

/* Hardware proof helpers for Wave 4 north_boot */
uint64_t hal_exec_scratch_ptr(void);
uint64_t hal_exec_scratch_size(void);
void hal_install_gdt_and_tss(uint64_t kstack_rsp);
uint64_t hal_calibrate_lapic_with_hpet(uint64_t lapic_base, uint64_t hpet_base);
uint64_t hal_run_pf_proof(uint64_t pt_demand_addr, uint64_t demand_frame, uint64_t wp_frame);
uint64_t hal_run_ring3_syscall_proof(
    uint64_t user_code_va,
    uint64_t user_stack_top,
    uint64_t kstack_rsp,
    uint64_t exec_syscall_fn,
    uint64_t syscall_num
);
uint64_t hal_call_fn3(uint64_t fn_ptr, uint64_t a1, uint64_t a2, uint64_t a3);
/* Persistent Executive fiber RPC structs (single shared Executive across ring-0 & ring-3). */
typedef struct HalExecReq {
    uint64_t num;
    uint64_t a1;
    uint64_t a2;
    uint64_t a3;
    uint64_t a4;
    uint64_t a5;
    uint64_t a6;
} HalExecReq;

typedef struct HalExecReply {
    uint64_t status;
    uint64_t value0;
    uint64_t value1;
    uint64_t bytes_written;
    uint64_t dispatch_count;
} HalExecReply;

typedef struct HalRing3BatchNums {
    uint32_t sys_create_event;
    uint32_t sys_set_event;
    uint32_t sys_alloc_luid;
    uint32_t sys_alloc_sem;
    uint32_t sys_query_proc;
    uint32_t sys_create_dir;
    uint32_t sys_open_token;
    uint32_t sys_create_key;
    uint32_t dir_name_len;
    uint32_t key_name_len;
} HalRing3BatchNums;

uint64_t hal_ring3_kstack_top(void);
uint64_t hal_get_last_pf_rip(void);
uint64_t hal_asm_call_on_stack(uint64_t stack_top, uint64_t fn_ptr);

/* Persistent Executive fiber API */
void hal_exec_fiber_init(void);
void hal_exec_fiber_yield_recv(HalExecReq *out);
void hal_exec_fiber_set_reply(uint64_t status, uint64_t value0, uint64_t value1, uint64_t bytes_written);
void hal_exec_fiber_mark_ready(void);
void hal_exec_call(
    uint64_t num,
    uint64_t a1,
    uint64_t a2,
    uint64_t a3,
    uint64_t a4,
    uint64_t a5,
    uint64_t a6,
    HalExecReply *out
);
void hal_exec_buf_write(uint64_t off, const uint8_t *src, size_t len);
void hal_exec_buf_read(uint64_t off, uint8_t *dst, size_t len);
uint64_t hal_exec_get_instance_count(void);
uint64_t hal_exec_get_dispatch_count(void);
uint64_t hal_run_ring3_batch_proof(
    uint64_t user_code_va,
    uint64_t user_stack_top,
    uint64_t kstack_rsp,
    const HalRing3BatchNums *nums
);
uint64_t hal_ring3_get_event_handle(void);
uint64_t hal_ring3_get_luid1(void);
uint64_t hal_ring3_get_batch_mask(void);
uint64_t hal_run_cont1_proofs(void);
uint64_t hal_run_ring3_kusd_proof(
    uint64_t user_code_va,
    uint64_t user_stack_top,
    uint64_t kstack_rsp,
    uint32_t expected_build,
    uint32_t expected_major,
    uint64_t expected_qpc_hz
);

/* Live PE32+ .sys driver execution result (wdm_thunks.c) */
typedef struct HalSysDrvResult {
    uint32_t entry_status;
    uint32_t ioctl_status;
    uint32_t irp_status;
    uint32_t stage_error;
    uint64_t create_count;
    uint64_t complete_count;
    uint64_t delete_count;
    uint64_t irp_info;
    uint64_t ok;
} HalSysDrvResult;

typedef struct HalSysImportCheck {
    uint32_t total;
    uint32_t resolved;
    uint32_t unresolved;
    uint32_t stage_error;
    uint32_t dir64_relocs;
    uint32_t pdata_entries;
} HalSysImportCheck;

typedef struct HalRealSysExecResult {
    uint32_t entry_status;
    uint32_t stage_error;
    uint32_t image_size;
    uint32_t dev_type;
    uint64_t image_base;
    uint64_t entry_va;
    uint64_t add_device_va;
    uint64_t unload_va;
    uint64_t create_count;
    uint64_t ok;
} HalRealSysExecResult;

uint64_t hal_sys_raw_buf_ptr(void);
uint64_t hal_sys_raw_buf_size(void);
uint64_t hal_wdm_thunk_count(void);
uint64_t hal_wdm_total_c_exports(void);
void hal_load_and_run_sys_driver(uint64_t raw_ptr, uint64_t raw_len, HalSysDrvResult *out);
void hal_load_and_run_wdm_full(uint64_t raw_ptr, uint64_t raw_len, HalSysDrvResult *out);
void hal_load_and_run_part_drv(uint64_t raw_ptr, uint64_t raw_len, HalSysDrvResult *out);
void hal_verify_pe_sys_imports(uint64_t raw_ptr, uint64_t raw_len, HalSysImportCheck *out);
void hal_exec_real_sys_driver(uint64_t raw_ptr, uint64_t raw_len, HalRealSysExecResult *out);

/* Multi-core x86-64 SMP AP boot & IPI helpers (hal_x64.c) */
typedef void (*HalApFlexFn)(uint32_t cpu_id);
void hal_smp_init(uint64_t lapic_base);
uint64_t hal_smp_boot_one_ap(uint64_t lapic_base, uint32_t target_ap_apic_id, uint32_t stack_slot);
uint64_t hal_smp_boot_ap(uint64_t lapic_base, uint32_t target_ap_apic_id);
uint64_t hal_smp_send_ipi_broadcast_and_wait(uint64_t lapic_base, uint64_t expected_acks);
uint64_t hal_smp_tlb_shootdown_and_wait(uint64_t lapic_base, uint64_t va, uint64_t expected_acks);
uint64_t hal_smp_run_ap_work_and_verify(uint64_t lapic_base, uint64_t expected_done);
uint64_t hal_smp_run_flex_all_cpus(HalApFlexFn fn);
uint64_t hal_smp_get_ap_work_out(uint32_t apic_id);
uint64_t hal_smp_get_online_count(void);
uint64_t hal_smp_get_ap_apic_id(void);
uint64_t hal_smp_get_ipi_ack_count(void);
uint64_t hal_smp_get_tlb_ack_count(void);

/* Per-CPU NT x64 KPCR / KPRCB / ETHREAD / EPROCESS helpers (hal_x64.c) */
uint64_t hal_get_kpcr_addr(uint32_t cpu_id);
uint64_t hal_get_boot_thread_addr(uint32_t cpu_id);
uint64_t hal_get_boot_process_addr(void);

/* Control & halt */
void hal_pause(void);
uint64_t hal_rdtsc(void);
void hal_halt_forever(void) __attribute__((noreturn));

/* flex --fear-kernel freestanding extern service Hal bridge (hal_x64.c).
 * Matches emit/kernel_prelude/fear_prelude_kernel.blood exactly.
 */
uint8_t  hal_flex_load_u8(uint64_t addr);
uint16_t hal_flex_load_u16(uint64_t addr);
uint32_t hal_flex_load_u32(uint64_t addr);
uint64_t hal_flex_load_u64(uint64_t addr);
void     hal_flex_store_u8(uint64_t addr, uint8_t val);
void     hal_flex_store_u16(uint64_t addr, uint16_t val);
void     hal_flex_store_u32(uint64_t addr, uint32_t val);
void     hal_flex_store_u64(uint64_t addr, uint64_t val);
uint8_t  hal_flex_cmpxchg_u8(uint64_t addr, uint8_t expected, uint8_t desired);
uint16_t hal_flex_cmpxchg_u16(uint64_t addr, uint16_t expected, uint16_t desired);
uint32_t hal_flex_cmpxchg_u32(uint64_t addr, uint32_t expected, uint32_t desired);
uint64_t hal_flex_cmpxchg_u64(uint64_t addr, uint64_t expected, uint64_t desired);
uint8_t  hal_flex_xadd_u8(uint64_t addr, uint8_t val);
uint16_t hal_flex_xadd_u16(uint64_t addr, uint16_t val);
uint32_t hal_flex_xadd_u32(uint64_t addr, uint32_t val);
uint64_t hal_flex_xadd_u64(uint64_t addr, uint64_t val);
uint8_t  hal_flex_xchg_u8(uint64_t addr, uint8_t val);
uint16_t hal_flex_xchg_u16(uint64_t addr, uint16_t val);
uint32_t hal_flex_xchg_u32(uint64_t addr, uint32_t val);
uint64_t hal_flex_xchg_u64(uint64_t addr, uint64_t val);
uint8_t  hal_flex_lock_rmw_u8(uint32_t op, uint64_t addr, uint8_t val);
uint16_t hal_flex_lock_rmw_u16(uint32_t op, uint64_t addr, uint16_t val);
uint32_t hal_flex_lock_rmw_u32(uint32_t op, uint64_t addr, uint32_t val);
uint64_t hal_flex_lock_rmw_u64(uint32_t op, uint64_t addr, uint64_t val);
uint64_t hal_flex_lock_bt_u16(uint32_t op, uint64_t addr, uint64_t bit);
uint64_t hal_flex_lock_bt_u32(uint32_t op, uint64_t addr, uint64_t bit);
uint64_t hal_flex_lock_bt_u64(uint32_t op, uint64_t addr, uint64_t bit);
void     hal_flex_mfence(void);
uint64_t hal_flex_cmpxchg16b(uint64_t addr, uint64_t exp_lo, uint64_t exp_hi, uint64_t des_lo, uint64_t des_hi);
uint64_t hal_flex_cmpxchg16b_old_lo(void);
uint64_t hal_flex_cmpxchg16b_old_hi(void);
uint32_t hal_flex_cpuid_reg(uint32_t leaf, uint32_t subleaf, uint32_t reg);
uint64_t hal_rdmsr(uint32_t msr);
void     hal_wrmsr(uint32_t msr, uint64_t val);
uint64_t hal_read_cr0(void);
uint64_t hal_read_cr2(void);
uint64_t hal_read_cr3(void);
uint64_t hal_read_cr4(void);
uint64_t hal_read_cr8(void);
void     hal_write_cr0(uint64_t val);
void     hal_write_cr3(uint64_t val);
void     hal_write_cr4(uint64_t val);
void     hal_write_cr8(uint64_t val);
uint32_t hal_flex_in(uint16_t port, uint8_t width);
void     hal_flex_out(uint16_t port, uint32_t val, uint8_t width);
void     hal_cli(void);
void     hal_sti(void);
void     hal_flex_lgdt(uint64_t addr);
void     hal_flex_lidt(uint64_t addr);
void     hal_flex_invlpg(uint64_t addr);
uint64_t hal_read_gs_base(void);
void     hal_write_gs_base(uint64_t val);
uint64_t hal_read_fs_base(void);
void     hal_write_fs_base(uint64_t val);
void     hal_flex_swapgs(void);
uint64_t hal_flex_xgetbv(uint32_t idx);
uint64_t hal_flex_rdrand(void);
void     hal_flex_trap(uint64_t kind);
uint64_t hal_flex_kstack_enter(void);
void     hal_flex_kstack_leave(uint64_t sp);
void     hal_flex_set_image_window(uint64_t virt_base, uint64_t real_base, uint64_t size);
uint64_t hal_flex_data_buf_ptr(void);
uint64_t hal_flex_data_buf_size(void);
uint64_t hal_flex_load_data_bundle(uint64_t buf_ptr, uint64_t buf_len);
uint64_t hal_flex_data_window_count(void);
uint64_t hal_flex_rw_arena_used(void);
uint64_t hal_flex_addr_is_mapped(uint64_t addr);
uint64_t hal_flex_push_window(uint64_t virt_base, uint64_t real_base, uint64_t size);
void     hal_flex_pop_window(void);
void     hal_flex_phase0_sandbox_enter(uint64_t kpcr_va, uint64_t kgdt_va, uint64_t kidt_va);
void     hal_flex_phase0_sandbox_leave(void);
uint64_t hal_flex_phase0_get_msr(uint32_t msr, uint32_t *was_written_out);
uint64_t hal_flex_phase0_get_msr_writes(void);
uint64_t hal_flex_phase0_get_cr_writes(void);
uint32_t hal_flex_kstack_mask_snapshot(void);
uint64_t hal_flex_get_trap_count(void);
uint64_t hal_flex_get_last_trap_kind(void);
uint64_t hal_run_flex_kernel_proof(void);

/* Wave 3: Dynamic UEFI physical allocator, hardware 4-level CR3 mapper & drop-in KASLR loader */
uint64_t hal_phys_alloc_contiguous(uint64_t bytes);
uint64_t hal_phys_free_bytes(void);
uint64_t hal_cr3_map_range(uint64_t va, uint64_t pa, uint64_t size, uint64_t flags);
uint64_t hal_cr3_virt_to_phys(uint64_t va);
void     hal_flex_phase0_get_native_hooks(void *hooks_out);
void     hal_dropin_stage_raw(uint64_t raw_pa, uint64_t raw_len);
uint64_t hal_dropin_run_staged_proof(void);
uint64_t hal_run_dropin_ntoskrnl_proof(uint64_t raw_pa, uint64_t raw_len);

/* flex --fear-kernel NT export table registration & resolver (wdm_thunks.c) */
typedef struct NorthFlexExportEntry {
    const char *name;
    uint32_t ordinal;
    uint64_t addr;
} NorthFlexExportEntry;

#ifndef NORTH_FLEX_ORDINAL_ENTRY_DEFINED
#define NORTH_FLEX_ORDINAL_ENTRY_DEFINED
typedef struct NorthFlexOrdinalEntry {
    uint32_t ordinal;
    uint64_t addr;
} NorthFlexOrdinalEntry;
#endif

void     hal_register_flex_exports(const NorthFlexExportEntry *table, uint64_t count);
void     hal_register_flex_ordinals(const NorthFlexOrdinalEntry *table, uint64_t count);
uint64_t north_flex_kernel_shim_count(void);
uint64_t north_flex_kernel_ordinal_count(void);
uint64_t north_find_flex_kernel_shim(const char *name);
uint64_t north_find_flex_kernel_ordinal(uint32_t ordinal);
uint64_t north_find_flex_kernel_export_direct(const char *name);
uint64_t hal_flex_get_driver_bind_count(void);
uint64_t hal_flex_get_driver_ordinal_bind_count(void);
uint64_t hal_flex_get_driver_total_imports(void);
uint64_t hal_flex_shim_count(void);

/* Freestanding memory primitives (rt_efi.c) */
void *memcpy(void *dst, const void *src, size_t n);
void *memmove(void *dst, const void *src, size_t n);
void *memset(void *dst, int c, size_t n);
int memcmp(const void *a, const void *b, size_t n);

#endif /* PROJECTNORTH_RT_H */
