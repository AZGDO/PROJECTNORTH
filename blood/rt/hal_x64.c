/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Thin volatile/port/CPU/serial/IDT HAL C shim for Blood extern service Hal.
 * Compiled with:
 *   clang --target=x86_64-unknown-uefi -ffreestanding -fno-stack-protector
 *         -mno-red-zone -march=x86-64 -mno-avx -mno-sse -O2 -c hal_x64.c
 */
#include "north_rt.h"
#include "flex_native_rt.h"

/* ---------- Mutable HAL state (ring-0 single-core bootstrap) ---------- */

static volatile uint64_t g_int3_count = 0;
static volatile uint64_t g_timer_ticks = 0;
static volatile uint64_t g_pf_count = 0;
static volatile uint64_t g_last_pf_cr2 = 0;
static volatile uint64_t g_last_pf_error = 0;
static volatile uint8_t g_div0_controlled = 0;
static volatile uint8_t g_apic_timer_vector = 0;
static HalExceptionInfo g_last_exception = { 0 };
static HalSyscallHandler g_syscall_handler = NULL;
static HalPfHandler g_pf_handler = NULL;

/* Static zero-initialized .bss arenas for Blood Executive & page tables.
 * Kept in .bss so BOOTX64.EFI remains compact on disk.
 */
static uint8_t g_kernel_bss[1024u * 1024u] __attribute__((aligned(16)));
static uint8_t g_pt_pool[256u * 1024u] __attribute__((aligned(4096)));
static uint8_t g_ctx_stack[16u * 1024u] __attribute__((aligned(16)));
static uint8_t g_ring3_kstack[2048u * 1024u] __attribute__((aligned(16)));
static uint8_t g_exec_scratch[1024u] __attribute__((aligned(16)));

/* 64-bit GDT + TSS matching SYSRET_BASE_SELECTOR = 0x10 (UD=0x1B, UC=0x23). */
typedef struct __attribute__((packed)) Tss64 {
    uint32_t reserved0;
    uint64_t rsp0;
    uint64_t rsp1;
    uint64_t rsp2;
    uint64_t reserved1;
    uint64_t ist[7];
    uint64_t reserved2;
    uint16_t reserved3;
    uint16_t iomap_base;
} Tss64;

static uint64_t g_gdt[7] __attribute__((aligned(16)));
static Tss64 g_tss __attribute__((aligned(16)));

static volatile uint64_t g_pf_proof_pt_addr = 0;
static volatile uint64_t g_pf_proof_demand_frame = 0;
static volatile uint64_t g_pf_proof_wp_frame = 0;
static volatile uint64_t g_pf_proof_demand_rip = 0;
static volatile uint64_t g_pf_proof_demand_seen = 0;
static volatile uint64_t g_pf_proof_wp_seen = 0;
static volatile uint64_t g_pf_proof_wp_err = 0;
static volatile uint64_t g_last_pf_rip = 0;

typedef uint64_t (*Ring3ExecSyscallFn)(uint64_t num);
static Ring3ExecSyscallFn g_ring3_exec_fn = NULL;
static volatile uint64_t g_ring3_syscall_count = 0;
static volatile uint64_t g_ring3_first_status = 0xFFFFFFFFULL;

/* Persistent single Executive fiber state (lives on g_kernel_bss 1 MiB stack). */
static HalKernelContext g_exec_fiber_ctx;
static HalKernelContext g_exec_caller_ctx;
static HalExecReq g_exec_req;
static HalExecReply g_exec_reply;
static volatile uint64_t g_exec_instance_count = 0;
static volatile uint64_t g_exec_dispatch_count = 0;
static volatile uint8_t g_exec_fiber_ready = 0;

static HalRing3BatchNums g_batch_nums;
static volatile uint64_t g_batch_event_handle = 0;
static volatile uint64_t g_batch_luid1 = 0;
static volatile uint64_t g_batch_mask = 0;

/* Per-CPU NT x64 KPCR / KPRCB + minimal ETHREAD / EPROCESS layout.
 * Preserves PROJECTNORTH hal_stubs.S syscall offsets verbatim:
 *   gs:[0x00] = self_compat (HalCpuLocal.self)
 *   gs:[0x08] = kernel_rsp0 (hal_stubs.S mov %gs:8, %rsp)
 *   gs:[0x10] = user_rsp_scratch (hal_stubs.S mov %rsp, %gs:16; matches NT KPCR.UserRsp)
 * Plus canonical Windows 11 26100 x64 KPCR / KPRCB fields:
 *   gs:[0x18] = KPCR.Self
 *   gs:[0x20] = KPCR.CurrentPrcb (&kpcr[0x180])
 *   gs:[0x38] = KPCR.IdtBase
 *   gs:[0x50] = KPCR.Irql
 *   gs:[0x180] = KPCR.Prcb (MxCsr +0x00, LegacyNumber +0x04, CurrentThread +0x08,
 *                           IdleThread +0x18, NestingLevel +0x20, Number +0x24,
 *                           RspBase +0x28, Group +0xD0, GroupIndex +0xD1, GroupSetMember +0xD8)
 */
#define NORTH_MAX_CPUS 8u
#define NORTH_KPCR_SIZE 1024u
#define NORTH_ETHREAD_SIZE 2048u
#define NORTH_EPROCESS_SIZE 2048u

static uint8_t g_kpcr[NORTH_MAX_CPUS][NORTH_KPCR_SIZE] __attribute__((aligned(64)));
static uint8_t g_boot_ethread[NORTH_MAX_CPUS][NORTH_ETHREAD_SIZE] __attribute__((aligned(64)));
static uint8_t g_boot_eprocess[NORTH_EPROCESS_SIZE] __attribute__((aligned(64)));
static HalKernelContext g_ctx_main;
static HalKernelContext g_ctx_worker;
static volatile uint64_t g_ctx_switch_seen = 0;

/* 256-entry IDT (16 bytes per gate = 4096 bytes) */
typedef struct __attribute__((packed)) IdtGate {
    uint16_t offset_low;
    uint16_t selector;
    uint8_t  ist;
    uint8_t  type_attr;
    uint16_t offset_mid;
    uint32_t offset_high;
    uint32_t reserved;
} IdtGate;

static IdtGate g_idt[256] __attribute__((aligned(16)));

static void idt_set_gate(uint8_t vec, uint64_t handler, uint16_t sel, uint8_t attr) {
    g_idt[vec].offset_low  = (uint16_t)(handler & 0xFFFFu);
    g_idt[vec].selector    = sel;
    g_idt[vec].ist         = 0;
    g_idt[vec].type_attr   = attr;
    g_idt[vec].offset_mid  = (uint16_t)((handler >> 16) & 0xFFFFu);
    g_idt[vec].offset_high = (uint32_t)((handler >> 32) & 0xFFFFFFFFu);
    g_idt[vec].reserved    = 0;
}

/* ---------- Port I/O ---------- */

uint8_t hal_inb(uint16_t port) {
    uint8_t v;
    __asm__ volatile("inb %1, %0" : "=a"(v) : "Nd"(port) : "memory");
    return v;
}

void hal_outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port) : "memory");
}

uint16_t hal_inw(uint16_t port) {
    uint16_t v;
    __asm__ volatile("inw %1, %0" : "=a"(v) : "Nd"(port) : "memory");
    return v;
}

void hal_outw(uint16_t port, uint16_t val) {
    __asm__ volatile("outw %0, %1" : : "a"(val), "Nd"(port) : "memory");
}

uint32_t hal_inl(uint16_t port) {
    uint32_t v;
    __asm__ volatile("inl %1, %0" : "=a"(v) : "Nd"(port) : "memory");
    return v;
}

void hal_outl(uint16_t port, uint32_t val) {
    __asm__ volatile("outl %0, %1" : : "a"(val), "Nd"(port) : "memory");
}

/* ---------- Volatile MMIO ---------- */

uint8_t hal_mmio_read8(uint64_t addr) {
    return *(const volatile uint8_t *)(uintptr_t)addr;
}

uint16_t hal_mmio_read16(uint64_t addr) {
    return *(const volatile uint16_t *)(uintptr_t)addr;
}

uint32_t hal_mmio_read32(uint64_t addr) {
    return *(const volatile uint32_t *)(uintptr_t)addr;
}

uint64_t hal_mmio_read64(uint64_t addr) {
    return *(const volatile uint64_t *)(uintptr_t)addr;
}

void hal_mmio_write8(uint64_t addr, uint8_t val) {
    *(volatile uint8_t *)(uintptr_t)addr = val;
}

void hal_mmio_write16(uint64_t addr, uint16_t val) {
    *(volatile uint16_t *)(uintptr_t)addr = val;
}

void hal_mmio_write32(uint64_t addr, uint32_t val) {
    *(volatile uint32_t *)(uintptr_t)addr = val;
}

void hal_mmio_write64(uint64_t addr, uint64_t val) {
    *(volatile uint64_t *)(uintptr_t)addr = val;
}

/* ---------- CPUID, MSRs, Control & Segment Registers ---------- */

void hal_cpuid(uint32_t leaf, uint32_t subleaf, HalCpuidResult *out) {
    uint32_t a, b, c, d;
    __asm__ volatile("cpuid"
                     : "=a"(a), "=b"(b), "=c"(c), "=d"(d)
                     : "a"(leaf), "c"(subleaf));
    if (out) {
        out->eax = a;
        out->ebx = b;
        out->ecx = c;
        out->edx = d;
    }
}

/* ---------- Phase-0 Hardware-Register Sandbox (BSP-only, IF=0) ----------
 * Keeps PROJECTNORTH's live CR0/CR3/CR4/CR8/GDT/IDT/STAR/LSTAR/SFMASK/interrupts
 * 100% intact while decompiled Win11 ntoskrnl Phase-0 init runs natively in Ring-0
 * with real hardware CPUID, RDTSC, and canonical IA32_GS_BASE.
 * Zero effect when g_flex_phase0_sandbox == 0 (all normal boot & SMP execution).
 */
#define FLEX_P0_MAX_MSRS 64u
#define FLEX_P0_DP_MAX 64u
static volatile uint8_t g_flex_phase0_sandbox = 0u;
static uint64_t g_p0_dp_va[FLEX_P0_DP_MAX];
static uint8_t  g_p0_dp_pages[FLEX_P0_DP_MAX][4096] __attribute__((aligned(4096)));
static uint32_t g_p0_dp_count = 0u;
static uint64_t g_p0_saved_rflags = 0u;
static uint64_t g_p0_saved_gs_base = 0u;
static uint64_t g_p0_saved_fs_base = 0u;
static uint64_t g_p0_saved_cr8 = 0u;
static uint64_t g_p0_cr0 = 0u;
static uint64_t g_p0_cr2 = 0u;
static uint64_t g_p0_cr3 = 0u;
static uint64_t g_p0_cr4 = 0u;
static uint64_t g_p0_cr8 = 0u;
static uint64_t g_p0_gs_base = 0u;
static uint64_t g_p0_fs_base = 0u;
static uint64_t g_p0_gdtr_base = 0u;
static uint64_t g_p0_idtr_base = 0u;
static uint32_t g_p0_msr_keys[FLEX_P0_MAX_MSRS];
static uint64_t g_p0_msr_vals[FLEX_P0_MAX_MSRS];
static uint32_t g_p0_msr_count = 0u;
static uint64_t g_p0_msr_writes = 0u;
static uint64_t g_p0_cr_writes = 0u;
static uint32_t g_p0_pm_timer = 0x1000u;

static inline uint64_t hal_rdmsr_raw(uint32_t msr) {
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

static inline void hal_wrmsr_raw(uint32_t msr, uint64_t val) {
    uint32_t lo = (uint32_t)(val & 0xFFFFFFFFu);
    uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi) : "memory");
}

static inline uint64_t hal_read_cr0_raw(void) {
    uint64_t v;
    __asm__ volatile("mov %%cr0, %0" : "=r"(v));
    return v;
}

static inline uint64_t hal_read_cr2_raw(void) {
    uint64_t v;
    __asm__ volatile("mov %%cr2, %0" : "=r"(v));
    return v;
}

static inline uint64_t hal_read_cr3_raw(void) {
    uint64_t v;
    __asm__ volatile("mov %%cr3, %0" : "=r"(v));
    return v;
}

static inline uint64_t hal_read_cr4_raw(void) {
    uint64_t v;
    __asm__ volatile("mov %%cr4, %0" : "=r"(v));
    return v;
}

static inline uint64_t hal_read_cr8_raw(void) {
    uint64_t v;
    __asm__ volatile("mov %%cr8, %0" : "=r"(v));
    return v;
}

static inline int hal_is_canonical_va(uint64_t va) {
    uint64_t hi = va >> 47;
    return (hi == 0ULL) || (hi == 0x1FFFFULL);
}

static uint64_t hal_p0_rdmsr(uint32_t msr) {
    if (msr == 0xC0000101u) return hal_rdmsr_raw(0xC0000101u);
    if (msr == 0xC0000100u) return g_p0_fs_base;
    for (uint32_t i = 0u; i < g_p0_msr_count; i++) {
        if (g_p0_msr_keys[i] == msr) {
            return g_p0_msr_vals[i];
        }
    }
    if (msr == 0xC0000080u) return hal_rdmsr_raw(0xC0000080u); /* IA32_EFER */
    if (msr == 0x0000001Bu) return hal_rdmsr_raw(0x0000001Bu); /* IA32_APIC_BASE */
    if (msr == 0x00000277u) return hal_rdmsr_raw(0x00000277u); /* IA32_PAT */
    if (msr == 0x000000FEu) return 0x0508ULL;                  /* IA32_MTRRCAP */
    if (msr == 0x0000010Au) return 0x001FULL;                  /* IA32_ARCH_CAPABILITIES */
    if (msr == 0x000001A0u) return 0x00850089ULL;              /* IA32_MISC_ENABLE */
    if (msr == 0x000002FFu) return 0x0C06ULL;                  /* IA32_MTRR_DEF_TYPE */
    if (msr == 0x00000803u) return 0x00050014ULL;              /* x2APIC Version */
    if (msr == 0x0000080Fu) return 0x01FFULL;                  /* x2APIC SVR */
    if (msr >= 0x00000832u && msr <= 0x00000837u) return 0x00010000ULL;
    return 0ULL;
}

static void hal_p0_wrmsr(uint32_t msr, uint64_t val) {
    g_p0_msr_writes += 1u;
    if (msr == 0xC0000101u) {
        g_p0_gs_base = val;
        if (hal_is_canonical_va(val)) {
            hal_wrmsr_raw(0xC0000101u, val);
        }
        return;
    }
    if (msr == 0xC0000100u) {
        g_p0_fs_base = val;
        return;
    }
    for (uint32_t i = 0u; i < g_p0_msr_count; i++) {
        if (g_p0_msr_keys[i] == msr) {
            g_p0_msr_vals[i] = val;
            return;
        }
    }
    if (g_p0_msr_count < FLEX_P0_MAX_MSRS) {
        g_p0_msr_keys[g_p0_msr_count] = msr;
        g_p0_msr_vals[g_p0_msr_count] = val;
        g_p0_msr_count += 1u;
    }
}

void hal_flex_phase0_sandbox_enter(uint64_t kpcr_va, uint64_t kgdt_va, uint64_t kidt_va) {
    uint64_t rflags;
    __asm__ volatile("pushfq; popq %0" : "=r"(rflags));
    __asm__ volatile("cli" : : : "memory");
    g_p0_saved_rflags  = rflags;
    g_p0_saved_gs_base = hal_rdmsr_raw(0xC0000101u);
    g_p0_saved_fs_base = hal_rdmsr_raw(0xC0000100u);
    g_p0_saved_cr8     = hal_read_cr8_raw();
    g_p0_cr0 = hal_read_cr0_raw();
    g_p0_cr2 = 0u;
    g_p0_cr3 = hal_read_cr3_raw();
    g_p0_cr4 = hal_read_cr4_raw();
    g_p0_cr8 = 0u;
    g_p0_gs_base = kpcr_va;
    g_p0_fs_base = 0u;
    g_p0_gdtr_base = kgdt_va;
    g_p0_idtr_base = kidt_va;
    g_p0_msr_count = 0u;
    g_p0_msr_writes = 0u;
    g_p0_cr_writes = 0u;
    g_p0_dp_count = 0u;
    g_p0_pm_timer = 0x1000u;
    if (hal_is_canonical_va(kpcr_va)) {
        hal_wrmsr_raw(0xC0000101u, kpcr_va);
    }
    g_flex_phase0_sandbox = 1u;
    __sync_synchronize();
}

void hal_flex_phase0_sandbox_leave(void) {
    __sync_synchronize();
    g_flex_phase0_sandbox = 0u;
    hal_wrmsr_raw(0xC0000101u, g_p0_saved_gs_base);
    hal_wrmsr_raw(0xC0000100u, g_p0_saved_fs_base);
    __asm__ volatile("mov %0, %%cr8" : : "r"(g_p0_saved_cr8) : "memory");
    if ((g_p0_saved_rflags & (1ULL << 9)) != 0u) {
        __asm__ volatile("sti" : : : "memory");
    }
}

uint64_t hal_flex_phase0_get_msr(uint32_t msr, uint32_t *was_written_out) {
    for (uint32_t i = 0u; i < g_p0_msr_count; i++) {
        if (g_p0_msr_keys[i] == msr) {
            if (was_written_out) *was_written_out = 1u;
            return g_p0_msr_vals[i];
        }
    }
    if (was_written_out) *was_written_out = 0u;
    return 0u;
}

uint64_t hal_flex_phase0_get_msr_writes(void) {
    return g_p0_msr_writes;
}

uint64_t hal_flex_phase0_get_cr_writes(void) {
    return g_p0_cr_writes;
}

uint64_t hal_rdmsr(uint32_t msr) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) {
        return hal_p0_rdmsr(msr);
    }
    return hal_rdmsr_raw(msr);
}

void hal_wrmsr(uint32_t msr, uint64_t val) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) {
        hal_p0_wrmsr(msr, val);
        return;
    }
    hal_wrmsr_raw(msr, val);
}

uint64_t hal_read_cr0(void) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) return g_p0_cr0;
    return hal_read_cr0_raw();
}

uint64_t hal_read_cr2(void) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) return g_p0_cr2;
    return hal_read_cr2_raw();
}

uint64_t hal_read_cr3(void) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) return g_p0_cr3;
    return hal_read_cr3_raw();
}

uint64_t hal_read_cr4(void) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) return g_p0_cr4;
    return hal_read_cr4_raw();
}

void hal_write_cr0(uint64_t val) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) {
        g_p0_cr0 = val;
        g_p0_cr_writes += 1u;
        return;
    }
    __asm__ volatile("mov %0, %%cr0" : : "r"(val) : "memory");
}

void hal_write_cr3(uint64_t val) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) {
        g_p0_cr3 = val;
        g_p0_cr_writes += 1u;
        return;
    }
    __asm__ volatile("mov %0, %%cr3" : : "r"(val) : "memory");
}

void hal_write_cr4(uint64_t val) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) {
        g_p0_cr4 = val;
        g_p0_cr_writes += 1u;
        return;
    }
    __asm__ volatile("mov %0, %%cr4" : : "r"(val) : "memory");
}

void hal_invlpg(uint64_t addr) {
    __asm__ volatile("invlpg (%0)" : : "r"(addr) : "memory");
}

void hal_lgdt(const void *gdtr) {
    hal_asm_lgdt(gdtr);
}

void hal_lgdt_sel(const void *gdtr, uint16_t code_sel, uint16_t data_sel) {
    hal_asm_lgdt_sel(gdtr, code_sel, data_sel);
}

void hal_lidt(const void *idtr) {
    hal_asm_lidt(idtr);
}

void hal_ltr(uint16_t selector) {
    hal_asm_ltr(selector);
}

void hal_sgdt(void *gdtr_out) {
    hal_asm_sgdt(gdtr_out);
}

void hal_sidt(void *idtr_out) {
    hal_asm_sidt(idtr_out);
}

void hal_cli(void) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) return;
    __asm__ volatile("cli" : : : "memory");
}
void hal_sti(void) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) return;
    __asm__ volatile("sti" : : : "memory");
}
void hal_hlt(void) { __asm__ volatile("hlt" : : : "memory"); }
void hal_pause(void) { __asm__ volatile("pause" : : : "memory"); }

uint64_t hal_rdtsc(void) {
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

uint16_t hal_read_cs(void) {
    uint16_t v;
    __asm__ volatile("mov %%cs, %0" : "=r"(v));
    return v;
}

uint16_t hal_read_ds(void) {
    uint16_t v;
    __asm__ volatile("mov %%ds, %0" : "=r"(v));
    return v;
}

uint16_t hal_read_ss(void) {
    uint16_t v;
    __asm__ volatile("mov %%ss, %0" : "=r"(v));
    return v;
}

uint64_t hal_read_rflags(void) {
    uint64_t v;
    __asm__ volatile("pushfq; popq %0" : "=r"(v));
    return v;
}

uint64_t hal_read_gs_base(void) {
    return hal_rdmsr(0xC0000101u);
}

void hal_write_gs_base(uint64_t val) {
    hal_wrmsr(0xC0000101u, val);
}

void hal_write_kernel_gs_base(uint64_t val) {
    hal_wrmsr(0xC0000102u, val);
}

void hal_halt_forever(void) {
    __asm__ volatile("cli" : : : "memory");
    for (;;) {
        hal_hlt();
    }
}

/* ---------- COM1 Serial ---------- */

void hal_serial_init(void) {
    hal_outb(HAL_COM1_PORT + 1u, 0x00u);
    hal_outb(HAL_COM1_PORT + 3u, 0x80u);
    hal_outb(HAL_COM1_PORT + 0u, 0x01u);
    hal_outb(HAL_COM1_PORT + 1u, 0x00u);
    hal_outb(HAL_COM1_PORT + 3u, 0x03u);
    hal_outb(HAL_COM1_PORT + 2u, 0xC7u);
    hal_outb(HAL_COM1_PORT + 4u, 0x03u);
}

void hal_serial_write_byte(uint8_t byte) {
    for (uint32_t i = 0; i < 100000u; i++) {
        if ((hal_inb(HAL_COM1_PORT + 5u) & 0x20u) != 0) {
            break;
        }
        hal_pause();
    }
    hal_outb(HAL_COM1_PORT, byte);
}

void hal_serial_write_str(const uint8_t *ptr, size_t len) {
    if (!ptr) return;
    for (size_t i = 0; i < len; i++) {
        uint8_t b = ptr[i];
        if (b == '\n') hal_serial_write_byte('\r');
        hal_serial_write_byte(b);
    }
}

void hal_serial_write_cstr(const char *s) {
    if (!s) return;
    while (*s != '\0') {
        uint8_t b = (uint8_t)*s++;
        if (b == '\n') hal_serial_write_byte('\r');
        hal_serial_write_byte(b);
    }
}

void hal_serial_write_hex64(uint64_t value) {
    static const char hex[] = "0123456789abcdef";
    char buf[16];
    int started = 0;
    for (int i = 15; i >= 0; i--) {
        uint8_t nib = (uint8_t)((value >> (i * 4)) & 0xFu);
        if (nib != 0 || started || i == 0) {
            buf[15 - i] = hex[nib];
            if (!started) {
                started = 1;
                hal_serial_write_byte((uint8_t)hex[nib]);
            } else {
                hal_serial_write_byte((uint8_t)hex[nib]);
            }
        }
    }
    (void)buf;
}

void hal_serial_write_hex8(uint8_t value) {
    static const char hex[] = "0123456789abcdef";
    hal_serial_write_byte((uint8_t)hex[(value >> 4) & 0xFu]);
    hal_serial_write_byte((uint8_t)hex[value & 0xFu]);
}

void hal_serial_write_dec64(uint64_t value) {
    char buf[20];
    int len = 0;
    if (value == 0) {
        hal_serial_write_byte('0');
        return;
    }
    while (value > 0 && len < 20) {
        buf[len++] = (char)('0' + (value % 10u));
        value /= 10u;
    }
    for (int i = len - 1; i >= 0; i--) {
        hal_serial_write_byte((uint8_t)buf[i]);
    }
}

void hal_serial_write_u64_dec(uint64_t value) {
    hal_serial_write_dec64(value);
}

/* ---------- Static .bss Arenas & Memory Helpers ---------- */

uint64_t hal_kernel_bss_ptr(void) {
    return (uint64_t)(uintptr_t)&g_kernel_bss[0];
}

uint64_t hal_kernel_bss_size(void) {
    return (uint64_t)sizeof(g_kernel_bss);
}

uint64_t hal_pt_pool_ptr(void) {
    return (uint64_t)(uintptr_t)&g_pt_pool[0];
}

uint64_t hal_pt_pool_size(void) {
    return (uint64_t)sizeof(g_pt_pool);
}

void hal_mem_zero(uint64_t ptr, uint64_t len) {
    if (ptr == 0 || len == 0) return;
    memset((void *)(uintptr_t)ptr, 0, (size_t)len);
}

void hal_mem_copy(uint64_t dst, uint64_t src, uint64_t len) {
    if (dst == 0 || src == 0 || len == 0) return;
    memmove((void *)(uintptr_t)dst, (const void *)(uintptr_t)src, (size_t)len);
}

/* ---------- IDT, Exceptions, Context Switch, Ring-3 ---------- */

void hal_install_default_idt(void) {
    uint16_t cs = hal_read_cs();
    const uint8_t int_gate = 0x8Eu; /* Present | DPL0 | 64-bit Interrupt Gate */
    for (uint32_t v = 0; v < 256u; v++) {
        idt_set_gate((uint8_t)v, (uint64_t)(uintptr_t)hal_isr_default, cs, int_gate);
    }
    idt_set_gate(0u,   (uint64_t)(uintptr_t)hal_isr_vec0,   cs, int_gate);
    idt_set_gate(3u,   (uint64_t)(uintptr_t)hal_isr_vec3,   cs, int_gate);
    idt_set_gate(6u,   (uint64_t)(uintptr_t)hal_isr_vec6,   cs, int_gate);
    idt_set_gate(8u,   (uint64_t)(uintptr_t)hal_isr_vec8,   cs, int_gate);
    idt_set_gate(13u,  (uint64_t)(uintptr_t)hal_isr_vec13,  cs, int_gate);
    idt_set_gate(14u,  (uint64_t)(uintptr_t)hal_isr_vec14,  cs, int_gate);
    idt_set_gate(32u,  (uint64_t)(uintptr_t)hal_isr_vec32,  cs, int_gate);
    idt_set_gate(255u, (uint64_t)(uintptr_t)hal_isr_vec255, cs, int_gate);

    HalDescriptorTablePtr idtr;
    idtr.limit = (uint16_t)(sizeof(g_idt) - 1u);
    idtr.base  = (uint64_t)(uintptr_t)&g_idt[0];
    hal_asm_lidt(&idtr);
}

void hal_exception_dispatch(HalInterruptFrame *frame) {
    uint64_t vec = frame->vector;
    uint64_t cr2 = (vec == 14u) ? hal_read_cr2_raw() : 0u;

    g_last_exception.vector = vec;
    g_last_exception.error_code = frame->error_code;
    g_last_exception.rip = frame->rip;
    g_last_exception.cs = frame->cs;
    g_last_exception.rflags = frame->rflags;
    g_last_exception.rsp = frame->rsp;
    g_last_exception.ss = frame->ss;
    g_last_exception.cr2 = cr2;
    g_last_exception.count += 1u;

    if (vec == 3u) {
        g_int3_count += 1u;
        return;
    }

    if (vec == 32u || (g_apic_timer_vector != 0u && vec == (uint64_t)g_apic_timer_vector)) {
        g_timer_ticks += 1u;
        if (g_apic_timer_vector != 0u) {
            hal_lapic_eoi();
        }
        return;
    }

    if (vec == 255u) {
        return;
    }

    if (vec == 14u) {
        g_pf_count += 1u;
        g_last_pf_cr2 = cr2;
        g_last_pf_error = frame->error_code;
        g_last_pf_rip = frame->rip;
        if (g_pf_handler != NULL) {
            if (g_pf_handler(cr2, frame->error_code, frame->rip) != 0u) {
                return;
            }
        }
    }

    hal_serial_write_cstr("NORTH: exception vector ");
    hal_serial_write_dec64(vec);
    hal_serial_write_cstr(" error 0x");
    hal_serial_write_hex64(frame->error_code);
    hal_serial_write_cstr(" rip 0x");
    hal_serial_write_hex64(frame->rip);
    if (vec == 14u) {
        hal_serial_write_cstr(" cr2 0x");
        hal_serial_write_hex64(cr2);
    }
    hal_serial_write_cstr("\n");

    if (vec == 0u && g_div0_controlled != 0u &&
        frame->rip == (uint64_t)(uintptr_t)&hal_div0_fault_ip[0]) {
        g_div0_controlled = 0u;
        frame->rip = (uint64_t)(uintptr_t)&hal_div0_resume_ip[0];
        return;
    }

    hal_serial_write_cstr("NORTH: controlled bugcheck exception\n");
    hal_halt_forever();
}

void hal_trigger_int3(void) {
    hal_asm_trigger_int3();
}

void hal_trigger_div0(void) {
    g_div0_controlled = 1u;
    hal_asm_trigger_div0();
}

uint64_t hal_get_int3_count(void) {
    return g_int3_count;
}

uint64_t hal_get_timer_ticks(void) {
    return g_timer_ticks;
}

void hal_get_last_exception(HalExceptionInfo *out) {
    if (out) {
        *out = g_last_exception;
    }
}

uint64_t hal_get_pf_count(void) {
    return g_pf_count;
}

uint64_t hal_get_last_pf_cr2(void) {
    return g_last_pf_cr2;
}

uint64_t hal_get_last_pf_error(void) {
    return g_last_pf_error;
}

void hal_set_pf_handler(uint64_t fn_ptr) {
    g_pf_handler = (HalPfHandler)(uintptr_t)fn_ptr;
}

/* ---------- Legacy PIC, Local APIC & HPET ---------- */

static inline void io_wait(void) {
    hal_outb(0x80u, 0u);
}

void hal_mask_pic(void) {
    /* Remap 8259 PIC IRQs to 0x20..0x2F so they never alias CPU exceptions,
     * then mask all lines on both master and slave controllers.
     */
    hal_outb(0x20u, 0x11u); io_wait();
    hal_outb(0xA0u, 0x11u); io_wait();
    hal_outb(0x21u, 0x20u); io_wait();
    hal_outb(0xA1u, 0x28u); io_wait();
    hal_outb(0x21u, 0x04u); io_wait();
    hal_outb(0xA1u, 0x02u); io_wait();
    hal_outb(0x21u, 0x01u); io_wait();
    hal_outb(0xA1u, 0x01u); io_wait();
    hal_outb(0x21u, 0xFFu);
    hal_outb(0xA1u, 0xFFu);
}

uint64_t hal_read_apic_base(void) {
    return hal_rdmsr(0x1Bu);
}

void hal_lapic_eoi(void) {
    uint64_t base = hal_read_apic_base() & 0xFFFFF000ULL;
    if (base == 0u) base = 0xFEE00000ULL;
    hal_mmio_write32(base + 0xB0u, 0u);
}

void hal_enable_apic_timer(uint8_t vector, uint32_t init_count, uint32_t divider) {
    uint64_t apic_msr = hal_read_apic_base();
    if ((apic_msr & (1ULL << 11)) == 0u) {
        apic_msr |= (1ULL << 11);
        hal_wrmsr(0x1Bu, apic_msr);
    }
    uint64_t base = apic_msr & 0xFFFFF000ULL;
    if (base == 0u) base = 0xFEE00000ULL;

    /* Ensure the chosen vector routes to the timer ISR stub. */
    if (vector != 32u) {
        idt_set_gate(vector, (uint64_t)(uintptr_t)hal_isr_vec32, hal_read_cs(), 0x8Eu);
    }
    g_apic_timer_vector = vector;

    /* Spurious Interrupt Vector Register: enable APIC (bit 8) | vector 0xFF. */
    hal_mmio_write32(base + 0xF0u, 0x1FFu);
    /* Divide Configuration Register. */
    hal_mmio_write32(base + 0x3E0u, divider);
    /* LVT Timer Register: periodic mode (bit 17) | vector. */
    hal_mmio_write32(base + 0x320u, (uint32_t)vector | (1u << 17));
    /* Initial Count Register (starts counting down). */
    hal_mmio_write32(base + 0x380u, init_count);
}

uint64_t hal_hpet_read_counter(uint64_t hpet_base) {
    if (hpet_base == 0u) return 0u;
    return hal_mmio_read64(hpet_base + 0xF0u);
}

uint64_t hal_hpet_read_period_fs(uint64_t hpet_base) {
    if (hpet_base == 0u) return 0u;
    uint64_t cap = hal_mmio_read64(hpet_base + 0x00u);
    return (cap >> 32) & 0xFFFFFFFFULL;
}

/* ---------- Context Switch & Ring-3 / Syscall ---------- */

void hal_context_switch(HalKernelContext *old_ctx, const HalKernelContext *new_ctx) {
    hal_asm_context_switch(old_ctx, new_ctx);
}

static void ctx_switch_worker_entry(void) {
    g_ctx_switch_seen = 1u;
    hal_asm_context_switch(&g_ctx_worker, &g_ctx_main);
    hal_halt_forever();
}

uint64_t hal_cpu_tables_test_context_switch(void) {
    g_ctx_switch_seen = 0u;
    memset(&g_ctx_main, 0, sizeof(g_ctx_main));
    memset(&g_ctx_worker, 0, sizeof(g_ctx_worker));
    uint64_t top = (uint64_t)(uintptr_t)&g_ctx_stack[sizeof(g_ctx_stack)];
    top &= ~0xFULL;
    /* Reserve 32B shadow space + 8B return-slot alignment so worker sees rsp % 16 == 8. */
    g_ctx_worker.rsp = top - 40u;
    g_ctx_worker.rip = (uint64_t)(uintptr_t)&ctx_switch_worker_entry;
    g_ctx_worker.rflags = 0x2u;
    hal_asm_context_switch(&g_ctx_main, &g_ctx_worker);
    return g_ctx_switch_seen;
}

void hal_set_syscall_msrs(uint64_t efer, uint64_t star, uint64_t lstar, uint64_t sfmask) {
    hal_wrmsr(0xC0000080u, efer);
    hal_wrmsr(0xC0000081u, star);
    hal_wrmsr(0xC0000082u, lstar);
    hal_wrmsr(0xC0000084u, sfmask);
}

uint64_t hal_syscall_entry_addr(void) {
    return (uint64_t)(uintptr_t)&hal_asm_syscall_entry;
}

static void hal_init_kpcr_cpu(uint32_t cpu_id, uint64_t kstack_top, uint64_t kstack_limit, uint64_t idt_base) {
    uint32_t idx = cpu_id & (NORTH_MAX_CPUS - 1u);
    uint8_t *kpcr = &g_kpcr[idx][0];
    uint8_t *ethread = &g_boot_ethread[idx][0];
    uint8_t *eprocess = &g_boot_eprocess[0];

    if (idx == 0u) {
        memset(eprocess, 0, NORTH_EPROCESS_SIZE);
    }
    memset(kpcr, 0, NORTH_KPCR_SIZE);
    memset(ethread, 0, NORTH_ETHREAD_SIZE);

    /* Minimal Win11 26100 KTHREAD / ETHREAD fields read by decompiled ntoskrnl exports. */
    *(uint64_t *)(ethread + 0x030u) = kstack_limit;                 /* KTHREAD.StackLimit */
    *(uint64_t *)(ethread + 0x038u) = kstack_top;                   /* KTHREAD.StackBase */
    *(uint64_t *)(ethread + 0x0B8u) = (uint64_t)(uintptr_t)eprocess;/* KTHREAD.ApcState.Process */
    *(uint64_t *)(ethread + 0x220u) = (uint64_t)(uintptr_t)eprocess;/* KTHREAD.Process */
    *(uint64_t *)(ethread + 0x510u) = (uint64_t)(4u + idx * 4u);    /* ETHREAD.Cid.UniqueThread */
    *(uint64_t *)(ethread + 0x698u) = 0u;                           /* ETHREAD.Silo (host silo) */

    uint64_t kpcr_va = (uint64_t)(uintptr_t)kpcr;
    uint64_t prcb_va = kpcr_va + 0x180u;

    /* PROJECTNORTH hal_stubs.S syscall header + NT x64 KPCR fields. */
    *(uint64_t *)(kpcr + 0x000u) = kpcr_va;                         /* HalCpuLocal.self */
    *(uint64_t *)(kpcr + 0x008u) = kstack_top;                      /* HalCpuLocal.kernel_rsp0 */
    *(uint64_t *)(kpcr + 0x010u) = 0u;                              /* HalCpuLocal.user_rsp_scratch / KPCR.UserRsp */
    *(uint64_t *)(kpcr + 0x018u) = kpcr_va;                         /* KPCR.Self */
    *(uint64_t *)(kpcr + 0x020u) = prcb_va;                         /* KPCR.CurrentPrcb */
    *(uint64_t *)(kpcr + 0x038u) = idt_base;                        /* KPCR.IdtBase */
    *(uint8_t  *)(kpcr + 0x050u) = 0u;                              /* KPCR.Irql (PASSIVE_LEVEL) */

    /* KPCR.Prcb @ +0x180 */
    uint8_t *prcb = kpcr + 0x180u;
    *(uint32_t *)(prcb + 0x000u) = 0x1F80u;                         /* KPRCB.MxCsr */
    *(uint8_t  *)(prcb + 0x004u) = (uint8_t)idx;                    /* KPRCB.LegacyNumber */
    *(uint64_t *)(prcb + 0x008u) = (uint64_t)(uintptr_t)ethread;    /* KPRCB.CurrentThread (gs:[0x188]) */
    *(uint64_t *)(prcb + 0x010u) = 0u;                              /* KPRCB.NextThread */
    *(uint64_t *)(prcb + 0x018u) = (uint64_t)(uintptr_t)ethread;    /* KPRCB.IdleThread */
    *(uint8_t  *)(prcb + 0x020u) = 0u;                              /* KPRCB.NestingLevel (gs:[0x1A0]) */
    *(uint32_t *)(prcb + 0x024u) = idx;                             /* KPRCB.Number */
    *(uint64_t *)(prcb + 0x028u) = kstack_top;                      /* KPRCB.RspBase */
    *(uint8_t  *)(prcb + 0x0D0u) = 0u;                              /* KPRCB.Group */
    *(uint8_t  *)(prcb + 0x0D1u) = (uint8_t)idx;                    /* KPRCB.GroupIndex */
    *(uint64_t *)(prcb + 0x0D8u) = 1ULL << idx;                     /* KPRCB.GroupSetMember */

    hal_write_gs_base(kpcr_va);
}

uint64_t hal_get_kpcr_addr(uint32_t cpu_id) {
    return (uint64_t)(uintptr_t)&g_kpcr[cpu_id & (NORTH_MAX_CPUS - 1u)][0];
}

uint64_t hal_get_boot_thread_addr(uint32_t cpu_id) {
    return (uint64_t)(uintptr_t)&g_boot_ethread[cpu_id & (NORTH_MAX_CPUS - 1u)][0];
}

uint64_t hal_get_boot_process_addr(void) {
    return (uint64_t)(uintptr_t)&g_boot_eprocess[0];
}

uint64_t hal_enter_ring3(uint64_t entry, uint64_t user_rsp, uint64_t kstack_rsp, uint64_t ucs, uint64_t uds) {
    if (kstack_rsp == 0u) {
        kstack_rsp = ((uint64_t)(uintptr_t)&g_ring3_kstack[sizeof(g_ring3_kstack)]) & ~0xFULL;
    }
    uint64_t saved_gs = hal_read_gs_base();
    uint64_t saved_kgs = hal_rdmsr(0xC0000102u);

    uint8_t *kpcr0 = &g_kpcr[0][0];
    if (*(uint64_t *)(kpcr0 + 0x018u) != (uint64_t)(uintptr_t)kpcr0) {
        hal_init_kpcr_cpu(0u, kstack_rsp, (uint64_t)(uintptr_t)&g_ring3_kstack[0], (uint64_t)(uintptr_t)&g_idt[0]);
    }
    *(uint64_t *)(kpcr0 + 0x008u) = kstack_rsp;
    *(uint64_t *)(kpcr0 + 0x010u) = user_rsp;
    /* hal_asm_enter_ring3_proof executes `swapgs` right before `iretq`,
     * leaving GS_BASE=0 in ring-3 and KERNEL_GS_BASE=&g_kpcr[0]
     * so `syscall`'s `swapgs` brings back the kernel KPCR / CpuLocalState.
     */
    hal_write_gs_base((uint64_t)(uintptr_t)kpcr0);
    hal_write_kernel_gs_base(0u);

    HalRing3ProofParams params;
    params.entry_rip = entry;
    params.user_rsp = user_rsp;
    params.user_cs = ucs;
    params.user_ss = uds;
    params.user_rflags = 0x2u;
    params.kernel_rsp = kstack_rsp;

    uint64_t res = hal_asm_enter_ring3_proof(&params);

    hal_write_gs_base(saved_gs);
    hal_write_kernel_gs_base(saved_kgs);
    return res;
}

void hal_return_from_ring3(uint64_t status) {
    hal_asm_return_from_ring3(status);
}

uint64_t hal_enter_ring3_proof(const HalRing3ProofParams *params) {
    return hal_asm_enter_ring3_proof(params);
}

/* ---------- Wave 4 Hardware Proof Helpers ---------- */

uint64_t hal_exec_scratch_ptr(void) {
    return (uint64_t)(uintptr_t)&g_exec_scratch[0];
}

uint64_t hal_exec_scratch_size(void) {
    return (uint64_t)sizeof(g_exec_scratch);
}

uint64_t hal_ring3_kstack_top(void) {
    return ((uint64_t)(uintptr_t)&g_ring3_kstack[sizeof(g_ring3_kstack)]) & ~0xFULL;
}

uint64_t hal_get_last_pf_rip(void) {
    return g_last_pf_rip;
}

void hal_install_gdt_and_tss(uint64_t kstack_rsp) {
    if (kstack_rsp == 0u) {
        kstack_rsp = hal_ring3_kstack_top();
    }
    memset(&g_tss, 0, sizeof(g_tss));
    g_tss.rsp0 = kstack_rsp;
    g_tss.iomap_base = (uint16_t)sizeof(g_tss);

    uint64_t tss_base = (uint64_t)(uintptr_t)&g_tss;
    uint64_t tss_limit = (uint64_t)(sizeof(g_tss) - 1u);

    g_gdt[0] = 0x0000000000000000ULL; /* 0x00 Null */
    g_gdt[1] = 0x00AF9A000000FFFFULL; /* 0x08 Kernel Code 64 */
    g_gdt[2] = 0x00CF92000000FFFFULL; /* 0x10 Kernel Data 64 */
    g_gdt[3] = 0x00CFF2000000FFFFULL; /* 0x18 User Data 64 (0x1B) */
    g_gdt[4] = 0x00AFFA000000FFFFULL; /* 0x20 User Code 64 (0x23) */
    /* 0x28 16-byte Available 64-bit TSS descriptor */
    g_gdt[5] = (tss_limit & 0xFFFFULL)
             | ((tss_base & 0xFFFFFFULL) << 16)
             | (0x89ULL << 40)
             | (((tss_limit >> 16) & 0xFULL) << 48)
             | (((tss_base >> 24) & 0xFFULL) << 56);
    g_gdt[6] = (tss_base >> 32) & 0xFFFFFFFFULL;

    HalDescriptorTablePtr gdtr;
    gdtr.limit = (uint16_t)(sizeof(g_gdt) - 1u);
    gdtr.base = (uint64_t)(uintptr_t)&g_gdt[0];
    hal_asm_lgdt_sel(&gdtr, 0x08u, 0x10u);
    hal_asm_ltr(0x28u);

    /* Establish BSP Ring-0 NT KPCR / KPRCB in IA32_GS_BASE right after segment reload. */
    hal_init_kpcr_cpu(0u, kstack_rsp, (uint64_t)(uintptr_t)&g_ring3_kstack[0], (uint64_t)(uintptr_t)&g_idt[0]);
}

uint64_t hal_calibrate_lapic_with_hpet(uint64_t lapic_base, uint64_t hpet_base) {
    if (lapic_base == 0u) return 0u;
    uint64_t apic_msr = hal_read_apic_base();
    if ((apic_msr & (1ULL << 11)) == 0u) {
        hal_wrmsr(0x1Bu, apic_msr | (1ULL << 11));
    }
    hal_mmio_write32(lapic_base + 0xF0u, 0x1FFu);
    hal_mmio_write32(lapic_base + 0x3E0u, 0x3u); /* Divide by 16 */
    hal_mmio_write32(lapic_base + 0x320u, (1u << 16) | 0x20u); /* Masked */

    if (hpet_base != 0u) {
        uint64_t period_fs = hal_hpet_read_period_fs(hpet_base);
        if (period_fs != 0u) {
            /* Enable HPET main counter (GENERAL_CONFIG bit 0). */
            uint64_t cfg = hal_mmio_read64(hpet_base + 0x10u);
            hal_mmio_write64(hpet_base + 0x10u, cfg | 1ULL);

            /* Measure 5 ms window (5_000_000_000_000 fs). */
            uint64_t target_ticks = 5000000000000ULL / period_fs;
            if (target_ticks == 0u) target_ticks = 1u;

            uint64_t start_hpet = hal_hpet_read_counter(hpet_base);
            hal_mmio_write32(lapic_base + 0x380u, 0xFFFFFFFFu);
            for (uint32_t guard = 0; guard < 50000000u; guard++) {
                uint64_t now = hal_hpet_read_counter(hpet_base);
                if (now - start_hpet >= target_ticks) {
                    break;
                }
                hal_pause();
            }
            uint32_t cur = hal_mmio_read32(lapic_base + 0x390u);
            uint64_t elapsed = (uint64_t)(0xFFFFFFFFu - cur);
            hal_mmio_write32(lapic_base + 0x380u, 0u);
            if (elapsed > 0u) {
                /* Convert 5 ms elapsed ticks (at divider 16) to Hz. */
                return elapsed * 200ULL;
            }
        }
    }
    return 62500000ULL;
}

static uint64_t pf_proof_handler(uint64_t cr2, uint64_t error_code, uint64_t rip) {
    volatile uint64_t *pt = (volatile uint64_t *)(uintptr_t)g_pf_proof_pt_addr;
    if (cr2 == 0xC0200000ULL && (error_code & 1ULL) == 0u) {
        pt[0] = (g_pf_proof_demand_frame & 0x000FFFFFFFFFF000ULL) | 0x3ULL; /* P | RW */
        hal_invlpg(0xC0200000ULL);
        g_pf_proof_demand_rip = rip;
        g_pf_proof_demand_seen = 1u;
        return 1u;
    }
    if (cr2 == 0xC0201000ULL && (error_code & 3ULL) == 3ULL) {
        pt[1] = (g_pf_proof_wp_frame & 0x000FFFFFFFFFF000ULL) | 0x3ULL; /* P | RW */
        hal_invlpg(0xC0201000ULL);
        g_pf_proof_wp_err = error_code;
        g_pf_proof_wp_seen = 1u;
        return 1u;
    }
    return 0u;
}

uint64_t hal_run_pf_proof(uint64_t pt_demand_addr, uint64_t demand_frame, uint64_t wp_frame) {
    g_pf_proof_pt_addr = pt_demand_addr;
    g_pf_proof_demand_frame = demand_frame;
    g_pf_proof_wp_frame = wp_frame;
    g_pf_proof_demand_seen = 0u;
    g_pf_proof_wp_seen = 0u;
    g_pf_proof_demand_rip = 0u;
    g_pf_proof_wp_err = 0u;

    /* Pre-populate demand backing frame with known magic. */
    const uint64_t demand_magic = 0x4E4F52544844454DULL; /* "NORTHDEM" */
    const uint64_t wp_magic = 0x4E4F525448575254ULL;     /* "NORTHWRT" */
    *(volatile uint64_t *)(uintptr_t)demand_frame = demand_magic;
    *(volatile uint64_t *)(uintptr_t)wp_frame = 0ULL;

    /* Enable CR0.WP (bit 16) so supervisor writes to RO pages fault with error 0x3. */
    uint64_t cr0 = hal_read_cr0();
    hal_write_cr0(cr0 | (1ULL << 16));

    hal_set_pf_handler((uint64_t)(uintptr_t)&pf_proof_handler);

    /* 1. Demand fault: read unmapped 0xC0200000. */
    uint64_t read_val = *(volatile uint64_t *)(uintptr_t)0xC0200000ULL;
    if (g_pf_proof_demand_seen == 0u || read_val != demand_magic) {
        return 0u;
    }
    hal_serial_write_cstr("NORTH: demand fault resolved cr2 0xc0200000 rip 0x");
    hal_serial_write_hex64(g_pf_proof_demand_rip);
    hal_serial_write_cstr("\n");
    hal_serial_write_cstr("NORTH: demand paging read ok1\n");

    /* 2. Write-protect fault: write read-only 0xC0201000. */
    *(volatile uint64_t *)(uintptr_t)0xC0201000ULL = wp_magic;
    uint64_t wp_val = *(volatile uint64_t *)(uintptr_t)0xC0201000ULL;
    if (g_pf_proof_wp_seen == 0u || g_pf_proof_wp_err != 3ULL || wp_val != wp_magic) {
        return 0u;
    }
    hal_serial_write_cstr("NORTH: write fault resolved cr2 0xc0201000 error 0x3\n");
    hal_serial_write_cstr("NORTH: write protect fault ok1\n");

    return 1u;
}

static uint64_t ring3_proof_syscall_handler(
    uint64_t num,
    uint64_t a1,
    uint64_t a2,
    uint64_t a3,
    uint64_t a4,
    uint64_t a5,
    uint64_t a6
) {
    (void)a2; (void)a3; (void)a4; (void)a5; (void)a6;
    g_ring3_syscall_count += 1u;
    if (num == 0xFFFFULL) {
        g_ring3_first_status = a1;
        hal_return_from_ring3((a1 == 0u) ? g_ring3_syscall_count : 0u);
    }
    if (g_ring3_exec_fn != NULL) {
        return g_ring3_exec_fn(num);
    }
    return 0xC0000002ULL;
}

uint64_t hal_run_ring3_syscall_proof(
    uint64_t user_code_va,
    uint64_t user_stack_top,
    uint64_t kstack_rsp,
    uint64_t exec_syscall_fn,
    uint64_t syscall_num
) {
    g_ring3_exec_fn = (Ring3ExecSyscallFn)(uintptr_t)exec_syscall_fn;
    g_ring3_syscall_count = 0u;
    g_ring3_first_status = 0xFFFFFFFFULL;

    /* Emit 21-byte pure x86-64 ring-3 proof payload:
     *   mov eax, syscall_num
     *   xor r10d, r10d
     *   syscall
     *   mov r10, rax
     *   mov eax, 0xFFFF
     *   syscall
     *   hlt
     */
    uint8_t *code = (uint8_t *)(uintptr_t)user_code_va;
    code[0]  = 0xB8u;
    code[1]  = (uint8_t)(syscall_num & 0xFFu);
    code[2]  = (uint8_t)((syscall_num >> 8) & 0xFFu);
    code[3]  = (uint8_t)((syscall_num >> 16) & 0xFFu);
    code[4]  = (uint8_t)((syscall_num >> 24) & 0xFFu);
    code[5]  = 0x45u; code[6] = 0x31u; code[7] = 0xD2u; /* xor r10d, r10d */
    code[8]  = 0x0Fu; code[9] = 0x05u;                  /* syscall */
    code[10] = 0x49u; code[11] = 0x89u; code[12] = 0xC2u; /* mov r10, rax */
    code[13] = 0xB8u; code[14] = 0xFFu; code[15] = 0xFFu; code[16] = 0x00u; code[17] = 0x00u;
    code[18] = 0x0Fu; code[19] = 0x05u;                 /* syscall */
    code[20] = 0xF4u;                                   /* hlt */

    /* Mask periodic LAPIC timer after ticks are verified so ring-3 proof runs deterministically. */
    uint64_t apic_base = hal_read_apic_base() & 0xFFFFF000ULL;
    if (apic_base == 0u) apic_base = 0xFEE00000ULL;
    hal_mmio_write32(apic_base + 0x320u, (1u << 16) | 0x20u);
    hal_mmio_write32(apic_base + 0x380u, 0u);
    g_apic_timer_vector = 0u;

    g_syscall_handler = &ring3_proof_syscall_handler;
    return hal_enter_ring3(user_code_va, user_stack_top, kstack_rsp, 0x23u, 0x1Bu);
}

typedef uint64_t (*HalFn3)(uint64_t, uint64_t, uint64_t);
uint64_t hal_call_fn3(uint64_t fn_ptr, uint64_t a1, uint64_t a2, uint64_t a3) {
    if (fn_ptr == 0u) return 0u;
    HalFn3 fn = (HalFn3)(uintptr_t)fn_ptr;
    return fn(a1, a2, a3);
}

extern void north_boot_exec_fiber_main(void);
extern uint64_t north_boot_cont1_proofs(void);

uint64_t hal_run_cont1_proofs(void) {
    return hal_asm_call_on_stack(hal_ring3_kstack_top(), (uint64_t)(uintptr_t)&north_boot_cont1_proofs);
}

/* ---------- Persistent Single Executive Fiber ---------- */

void hal_exec_fiber_mark_ready(void) {
    g_exec_instance_count += 1u;
    g_exec_fiber_ready = 1u;
}

void hal_exec_fiber_init(void) {
    if (g_exec_fiber_ready != 0u) {
        return;
    }
    memset(&g_exec_fiber_ctx, 0, sizeof(g_exec_fiber_ctx));
    memset(&g_exec_caller_ctx, 0, sizeof(g_exec_caller_ctx));
    memset(&g_exec_req, 0, sizeof(g_exec_req));
    memset(&g_exec_reply, 0, sizeof(g_exec_reply));

    uint64_t top = (uint64_t)(uintptr_t)&g_kernel_bss[sizeof(g_kernel_bss)];
    top &= ~0xFULL;
    /* MS x64 ABI: rsp % 16 == 8 on function entry (32B shadow + 8B fake ret). */
    g_exec_fiber_ctx.rsp = top - 40u;
    g_exec_fiber_ctx.rip = (uint64_t)(uintptr_t)&north_boot_exec_fiber_main;
    g_exec_fiber_ctx.rflags = 0x2u;

    /* Run fiber until it creates the single Executive and yields back. */
    hal_asm_context_switch(&g_exec_caller_ctx, &g_exec_fiber_ctx);
}

void hal_exec_fiber_yield_recv(HalExecReq *out) {
    hal_asm_context_switch(&g_exec_fiber_ctx, &g_exec_caller_ctx);
    if (out) {
        *out = g_exec_req;
    }
}

void hal_exec_fiber_set_reply(uint64_t status, uint64_t value0, uint64_t value1, uint64_t bytes_written) {
    g_exec_dispatch_count += 1u;
    g_exec_reply.status = status;
    g_exec_reply.value0 = value0;
    g_exec_reply.value1 = value1;
    g_exec_reply.bytes_written = bytes_written;
    g_exec_reply.dispatch_count = g_exec_dispatch_count;
}

void hal_exec_call(
    uint64_t num,
    uint64_t a1,
    uint64_t a2,
    uint64_t a3,
    uint64_t a4,
    uint64_t a5,
    uint64_t a6,
    HalExecReply *out
) {
    if (g_exec_fiber_ready == 0u) {
        hal_exec_fiber_init();
    }
    g_exec_req.num = num;
    g_exec_req.a1 = a1;
    g_exec_req.a2 = a2;
    g_exec_req.a3 = a3;
    g_exec_req.a4 = a4;
    g_exec_req.a5 = a5;
    g_exec_req.a6 = a6;
    hal_asm_context_switch(&g_exec_caller_ctx, &g_exec_fiber_ctx);
    if (out) {
        *out = g_exec_reply;
    }
}

void hal_exec_buf_write(uint64_t off, const uint8_t *src, size_t len) {
    if (!src || off >= sizeof(g_exec_scratch)) return;
    if (off + len > sizeof(g_exec_scratch)) len = sizeof(g_exec_scratch) - (size_t)off;
    memcpy(&g_exec_scratch[off], src, len);
}

void hal_exec_buf_read(uint64_t off, uint8_t *dst, size_t len) {
    if (!dst || off >= sizeof(g_exec_scratch)) return;
    if (off + len > sizeof(g_exec_scratch)) len = sizeof(g_exec_scratch) - (size_t)off;
    memcpy(dst, &g_exec_scratch[off], len);
}

uint64_t hal_exec_get_instance_count(void) {
    return g_exec_instance_count;
}

uint64_t hal_exec_get_dispatch_count(void) {
    return g_exec_dispatch_count;
}

static uint64_t ring3_batch_syscall_handler(
    uint64_t num,
    uint64_t a1,
    uint64_t a2,
    uint64_t a3,
    uint64_t a4,
    uint64_t a5,
    uint64_t a6
) {
    g_ring3_syscall_count += 1u;
    if (num == 0xFFFFULL) {
        hal_return_from_ring3(g_ring3_syscall_count);
    }
    if (num == (uint64_t)g_batch_nums.sys_create_dir && g_batch_nums.dir_name_len > 0u) {
        size_t dlen = (size_t)g_batch_nums.dir_name_len;
        if (dlen > 64u) dlen = 64u;
        memcpy(&g_exec_scratch[0], &g_exec_scratch[128], dlen);
    }
    if (num == (uint64_t)g_batch_nums.sys_create_key && g_batch_nums.key_name_len > 0u) {
        size_t klen = (size_t)g_batch_nums.key_name_len;
        if (klen > 64u) klen = 64u;
        memcpy(&g_exec_scratch[0], &g_exec_scratch[192], klen);
    }
    HalExecReply rep;
    memset(&rep, 0, sizeof(rep));
    hal_exec_call(num, a1, a2, a3, a4, a5, a6, &rep);

    if (num == (uint64_t)g_batch_nums.sys_create_event && rep.status == 0u) {
        g_batch_event_handle = rep.value0;
        g_batch_mask |= (1ULL << 0);
        return rep.value0; /* Return handle to ring-3 payload in rax -> r12. */
    }
    if (num == (uint64_t)g_batch_nums.sys_set_event && rep.status == 0u) {
        g_batch_mask |= (1ULL << 1);
    }
    if (num == (uint64_t)g_batch_nums.sys_alloc_luid && rep.status == 0u) {
        g_batch_luid1 = rep.value0;
        g_batch_mask |= (1ULL << 2);
    }
    if (num == (uint64_t)g_batch_nums.sys_alloc_sem && rep.status == 0u) {
        g_batch_mask |= (1ULL << 3);
    }
    if (num == (uint64_t)g_batch_nums.sys_query_proc && rep.status == 0u) {
        g_batch_mask |= (1ULL << 4);
    }
    if (num == (uint64_t)g_batch_nums.sys_create_dir && rep.status == 0u) {
        g_batch_mask |= (1ULL << 5);
    }
    if (num == (uint64_t)g_batch_nums.sys_open_token && rep.status == 0u) {
        g_batch_mask |= (1ULL << 6);
    }
    if (num == (uint64_t)g_batch_nums.sys_create_key && rep.status == 0u) {
        g_batch_mask |= (1ULL << 7);
    }
    return rep.status;
}

static size_t emit_mov_eax(uint8_t *c, size_t p, uint32_t v) {
    c[p++] = 0xB8u;
    c[p++] = (uint8_t)(v & 0xFFu);
    c[p++] = (uint8_t)((v >> 8) & 0xFFu);
    c[p++] = (uint8_t)((v >> 16) & 0xFFu);
    c[p++] = (uint8_t)((v >> 24) & 0xFFu);
    return p;
}

static size_t emit_mov_r10d(uint8_t *c, size_t p, uint32_t v) {
    /* mov r10d, imm32: 41 BA imm32 */
    c[p++] = 0x41u; c[p++] = 0xBAu;
    c[p++] = (uint8_t)(v & 0xFFu);
    c[p++] = (uint8_t)((v >> 8) & 0xFFu);
    c[p++] = (uint8_t)((v >> 16) & 0xFFu);
    c[p++] = (uint8_t)((v >> 24) & 0xFFu);
    return p;
}

static size_t emit_mov_edx(uint8_t *c, size_t p, uint32_t v) {
    c[p++] = 0xBAu;
    c[p++] = (uint8_t)(v & 0xFFu);
    c[p++] = (uint8_t)((v >> 8) & 0xFFu);
    c[p++] = (uint8_t)((v >> 16) & 0xFFu);
    c[p++] = (uint8_t)((v >> 24) & 0xFFu);
    return p;
}

static size_t emit_mov_r8d(uint8_t *c, size_t p, uint32_t v) {
    /* mov r8d, imm32: 41 B8 imm32 */
    c[p++] = 0x41u; c[p++] = 0xB8u;
    c[p++] = (uint8_t)(v & 0xFFu);
    c[p++] = (uint8_t)((v >> 8) & 0xFFu);
    c[p++] = (uint8_t)((v >> 16) & 0xFFu);
    c[p++] = (uint8_t)((v >> 24) & 0xFFu);
    return p;
}

static size_t emit_mov_r9d(uint8_t *c, size_t p, uint32_t v) {
    /* mov r9d, imm32: 41 B9 imm32 */
    c[p++] = 0x41u; c[p++] = 0xB9u;
    c[p++] = (uint8_t)(v & 0xFFu);
    c[p++] = (uint8_t)((v >> 8) & 0xFFu);
    c[p++] = (uint8_t)((v >> 16) & 0xFFu);
    c[p++] = (uint8_t)((v >> 24) & 0xFFu);
    return p;
}

static size_t emit_syscall(uint8_t *c, size_t p) {
    c[p++] = 0x0Fu; c[p++] = 0x05u;
    return p;
}

uint64_t hal_run_ring3_batch_proof(
    uint64_t user_code_va,
    uint64_t user_stack_top,
    uint64_t kstack_rsp,
    const HalRing3BatchNums *nums
) {
    if (!nums) return 0u;
    g_batch_nums = *nums;
    g_batch_event_handle = 0u;
    g_batch_luid1 = 0u;
    g_batch_mask = 0u;
    g_ring3_syscall_count = 0u;

    /* Mask periodic LAPIC timer so batch executes deterministically. */
    uint64_t apic_base = hal_read_apic_base() & 0xFFFFF000ULL;
    if (apic_base == 0u) apic_base = 0xFEE00000ULL;
    hal_mmio_write32(apic_base + 0x320u, (1u << 16) | 0x20u);
    hal_mmio_write32(apic_base + 0x380u, 0u);
    g_apic_timer_vector = 0u;

    uint8_t *c = (uint8_t *)(uintptr_t)user_code_va;
    size_t p = 0;

    /* 1. Ke: NtCreateEvent(0,0,0,0) -> returns event handle in rax */
    p = emit_mov_r10d(c, p, 0u);
    p = emit_mov_edx(c, p, 0u);
    p = emit_mov_r8d(c, p, 0u);
    p = emit_mov_r9d(c, p, 0u);
    p = emit_mov_eax(c, p, nums->sys_create_event);
    p = emit_syscall(c, p);

    /* 2. Ke: NtSetEvent(rax=ev_h) */
    c[p++] = 0x49u; c[p++] = 0x89u; c[p++] = 0xC2u; /* mov r10, rax */
    p = emit_mov_edx(c, p, 0u);
    p = emit_mov_eax(c, p, nums->sys_set_event);
    p = emit_syscall(c, p);

    /* 3. Ex: NtAllocateLocallyUniqueId() */
    p = emit_mov_r10d(c, p, 0u);
    p = emit_mov_eax(c, p, nums->sys_alloc_luid);
    p = emit_syscall(c, p);

    /* 4. Ke: NtCreateSemaphore(0, 1, 4) */
    p = emit_mov_r10d(c, p, 0u);
    p = emit_mov_edx(c, p, 1u);
    p = emit_mov_r8d(c, p, 4u);
    p = emit_mov_eax(c, p, nums->sys_alloc_sem);
    p = emit_syscall(c, p);

    /* 5. Ps: NtQueryInformationProcess(-1, 0, 0x1000, 48) */
    /* mov r10, -1 (0xFFFFFFFFFFFFFFFF): 49 C7 C2 FF FF FF FF */
    c[p++] = 0x49u; c[p++] = 0xC7u; c[p++] = 0xC2u;
    c[p++] = 0xFFu; c[p++] = 0xFFu; c[p++] = 0xFFu; c[p++] = 0xFFu;
    p = emit_mov_edx(c, p, 0u);
    p = emit_mov_r8d(c, p, 0x1000u);
    p = emit_mov_r9d(c, p, 48u);
    p = emit_mov_eax(c, p, nums->sys_query_proc);
    p = emit_syscall(c, p);

    /* 6. Ob: NtCreateDirectoryObject(DIRECTORY_ALL_ACCESS, 0, dir_name_len, OBJ_CASE_INSENSITIVE) */
    p = emit_mov_r10d(c, p, 0x000F000Fu);
    p = emit_mov_edx(c, p, 0u);
    p = emit_mov_r8d(c, p, nums->dir_name_len);
    p = emit_mov_r9d(c, p, 0x40u);
    p = emit_mov_eax(c, p, nums->sys_create_dir);
    p = emit_syscall(c, p);

    /* 7. Se: NtOpenProcessToken(-1, TOKEN_ALL_ACCESS) */
    c[p++] = 0x49u; c[p++] = 0xC7u; c[p++] = 0xC2u;
    c[p++] = 0xFFu; c[p++] = 0xFFu; c[p++] = 0xFFu; c[p++] = 0xFFu;
    p = emit_mov_edx(c, p, 0x000F01FFu);
    p = emit_mov_eax(c, p, nums->sys_open_token);
    p = emit_syscall(c, p);

    /* 8. Cm: NtCreateKey(0, 0, key_name_len, 0) */
    p = emit_mov_r10d(c, p, 0u);
    p = emit_mov_edx(c, p, 0u);
    p = emit_mov_r8d(c, p, nums->key_name_len);
    p = emit_mov_r9d(c, p, 0u);
    p = emit_mov_eax(c, p, nums->sys_create_key);
    p = emit_syscall(c, p);

    /* 9. Completion sentinel: syscall 0xFFFF -> unwind to ring-0 */
    p = emit_mov_eax(c, p, 0xFFFFu);
    p = emit_syscall(c, p);
    c[p++] = 0xF4u; /* hlt safety */

    g_syscall_handler = &ring3_batch_syscall_handler;
    return hal_enter_ring3(user_code_va, user_stack_top, kstack_rsp, 0x23u, 0x1Bu);
}

uint64_t hal_ring3_get_event_handle(void) {
    return g_batch_event_handle;
}

uint64_t hal_ring3_get_luid1(void) {
    return g_batch_luid1;
}

uint64_t hal_ring3_get_batch_mask(void) {
    return g_batch_mask;
}

static volatile uint32_t g_kusd_exp_build = 0;
static volatile uint32_t g_kusd_exp_major = 0;
static volatile uint64_t g_kusd_exp_qpc_hz = 0;

static uint64_t ring3_kusd_syscall_handler(
    uint64_t num,
    uint64_t a1,
    uint64_t a2,
    uint64_t a3,
    uint64_t a4,
    uint64_t a5,
    uint64_t a6
) {
    (void)a5; (void)a6;
    if (num == 0xFFFEULL) {
        uint32_t build = (uint32_t)(a1 & 0xFFFFFFFFULL);
        uint32_t major = (uint32_t)(a2 & 0xFFFFFFFFULL);
        uint64_t qpc_hz = a3;
        uint32_t high1 = (uint32_t)(a4 & 0xFFFFFFFFULL);
        uint32_t high2 = (uint32_t)((a4 >> 32) & 0xFFFFFFFFULL);
        uint64_t ok = (build == g_kusd_exp_build
                    && major == g_kusd_exp_major
                    && qpc_hz == g_kusd_exp_qpc_hz
                    && high1 == high2) ? 1u : 0u;
        hal_return_from_ring3(ok);
    }
    return 0xC0000002ULL;
}

uint64_t hal_run_ring3_kusd_proof(
    uint64_t user_code_va,
    uint64_t user_stack_top,
    uint64_t kstack_rsp,
    uint32_t expected_build,
    uint32_t expected_major,
    uint64_t expected_qpc_hz
) {
    g_kusd_exp_build = expected_build;
    g_kusd_exp_major = expected_major;
    g_kusd_exp_qpc_hz = expected_qpc_hz;

    /* Emit pure x86-64 ring-3 reader of 0x7FFE_0000 (KUSER_SHARED_DATA):
     *   mov edi, 0x7FFE0000      ; BF 00 00 FE 7F
     *   mov r10d, [rdi + 0x260]  ; 44 8B 97 60 02 00 00  (NtBuildNumber)
     *   mov edx,  [rdi + 0x26C]  ; 8B 97 6C 02 00 00     (NtMajorVersion)
     *   mov r8,   [rdi + 0x300]  ; 4C 8B 87 00 03 00 00  (QpcFrequency)
     *   mov r9,   [rdi + 0x018]  ; 4C 8B 4F 18           (High1Time | High2Time<<32)
     *   mov eax,  0xFFFE         ; B8 FE FF 00 00
     *   syscall                  ; 0F 05
     *   hlt                      ; F4
     */
    uint8_t *c = (uint8_t *)(uintptr_t)user_code_va;
    size_t p = 0;
    c[p++] = 0xBFu; c[p++] = 0x00u; c[p++] = 0x00u; c[p++] = 0xFEu; c[p++] = 0x7Fu;
    c[p++] = 0x44u; c[p++] = 0x8Bu; c[p++] = 0x97u;
    c[p++] = 0x60u; c[p++] = 0x02u; c[p++] = 0x00u; c[p++] = 0x00u;
    c[p++] = 0x8Bu; c[p++] = 0x97u;
    c[p++] = 0x6Cu; c[p++] = 0x02u; c[p++] = 0x00u; c[p++] = 0x00u;
    c[p++] = 0x4Cu; c[p++] = 0x8Bu; c[p++] = 0x87u;
    c[p++] = 0x00u; c[p++] = 0x03u; c[p++] = 0x00u; c[p++] = 0x00u;
    c[p++] = 0x4Cu; c[p++] = 0x8Bu; c[p++] = 0x4Fu; c[p++] = 0x18u;
    p = emit_mov_eax(c, p, 0xFFFEu);
    p = emit_syscall(c, p);
    c[p++] = 0xF4u;

    g_syscall_handler = &ring3_kusd_syscall_handler;
    return hal_enter_ring3(user_code_va, user_stack_top, kstack_rsp, 0x23u, 0x1Bu);
}

void hal_set_syscall_handler(uint64_t handler_ptr) {
    g_syscall_handler = (HalSyscallHandler)(uintptr_t)handler_ptr;
}

uint64_t hal_syscall_dispatch(
    uint64_t num,
    uint64_t a1,
    uint64_t a2,
    uint64_t a3,
    uint64_t a4,
    uint64_t a5,
    uint64_t a6
) {
    if (g_syscall_handler) {
        return g_syscall_handler(num, a1, a2, a3, a4, a5, a6);
    }
    return 0xC0000002ULL; /* STATUS_NOT_IMPLEMENTED */
}

/* ---------- Thin EFI ABI indirect-call trampolines ---------- */
/* Blood does not expose raw indirect C function-pointer calls from addresses.
 * Blood reads BootServices offsets directly and invokes these MS-x64 trampolines.
 */

typedef uint64_t (*EfiSetWatchdogFn)(uint64_t timeout, uint64_t code, uint64_t data_size, void *data);
typedef uint64_t (*EfiGetMemoryMapFn)(uint64_t *size, void *map, uint64_t *key, uint64_t *desc_size, uint32_t *desc_ver);
typedef uint64_t (*EfiExitBootServicesFn)(uint64_t image_handle, uint64_t map_key);

uint64_t hal_efi_set_watchdog(uint64_t fn_addr, uint64_t seconds) {
    if (fn_addr == 0) return 1u;
    EfiSetWatchdogFn fn = (EfiSetWatchdogFn)(uintptr_t)fn_addr;
    return fn(seconds, 0u, 0u, NULL);
}

static uint8_t g_boot_mmap_buf[32768] __attribute__((aligned(16)));
static uint64_t g_boot_mmap_size = 0u;
static uint64_t g_boot_mmap_desc_size = 0u;

void hal_efi_get_memory_map(uint64_t fn_addr, uint64_t buf_addr, uint64_t buf_len, HalMemoryMapResult *out) {
    uint64_t size = buf_len;
    uint64_t key = 0;
    uint64_t desc_size = 0;
    uint32_t desc_ver = 0;
    uint64_t status = 1u;
    if (fn_addr != 0 && buf_addr != 0) {
        EfiGetMemoryMapFn fn = (EfiGetMemoryMapFn)(uintptr_t)fn_addr;
        status = fn(&size, (void *)(uintptr_t)buf_addr, &key, &desc_size, &desc_ver);
        if (status == 0u && buf_addr == (uint64_t)(uintptr_t)&g_boot_mmap_buf[0] && desc_size >= 40u) {
            g_boot_mmap_size = (size <= sizeof(g_boot_mmap_buf)) ? size : (uint64_t)sizeof(g_boot_mmap_buf);
            g_boot_mmap_desc_size = desc_size;
        }
    }
    if (out) {
        out->status = status;
        out->map_size = size;
        out->map_key = key;
        out->descriptor_size = desc_size;
        out->descriptor_version = desc_ver;
        out->reserved = 0u;
    }
}

uint64_t hal_get_boot_mmap_buffer(void) {
    return (uint64_t)(uintptr_t)&g_boot_mmap_buf[0];
}

uint64_t hal_get_boot_mmap_capacity(void) {
    return (uint64_t)sizeof(g_boot_mmap_buf);
}

/* ---------- Dynamic UEFI Conventional-Memory Physical Allocator ----------
 * Zero static .bss bloat on default/core builds: carves 4 KiB-aligned contiguous
 * RAM directly from saved UEFI EfiConventionalMemory (Type == 7) spans inside
 * identity-mapped [0x02000000 .. 0xB0000000), avoiding the 0x7FE00000..0x80000000
 * Ring-3 KUSER_SHARED_DATA split-PT window.
 */
#define NORTH_PHYS_MAX_SPANS 32u
typedef struct NorthPhysSpan {
    uint64_t base;
    uint64_t end;
} NorthPhysSpan;

static NorthPhysSpan g_phys_spans[NORTH_PHYS_MAX_SPANS];
static uint32_t g_phys_span_count = 0u;
static uint8_t  g_phys_inited = 0u;

static void phys_add_span_clamped(uint64_t lo, uint64_t hi) {
    const uint64_t min_pa = 0x02000000ULL; /* > 32 MiB: keep low firmware/SMP trampoline untouched */
    const uint64_t max_pa = 0xB0000000ULL; /* < Q35 PCIe ECAM & 0xC0200000 demand-fault proof */
    if (lo < min_pa) lo = min_pa;
    if (hi > max_pa) hi = max_pa;
    lo = (lo + 0xFFFULL) & ~0xFFFULL;
    hi = hi & ~0xFFFULL;
    if (hi <= lo) return;

    /* Split around Ring-3 KUSER_SHARED_DATA split-PT window [0x7FE00000..0x80000000). */
    const uint64_t kusd_lo = 0x7FE00000ULL;
    const uint64_t kusd_hi = 0x80000000ULL;
    if (lo < kusd_hi && hi > kusd_lo) {
        if (lo < kusd_lo) phys_add_span_clamped(lo, kusd_lo);
        if (hi > kusd_hi) phys_add_span_clamped(kusd_hi, hi);
        return;
    }

    /* Belt-and-suspenders: never overlap our own BOOTX64.EFI .bss variables. */
    uint64_t self_a = (uint64_t)(uintptr_t)&g_boot_mmap_buf[0];
    uint64_t self_b = (uint64_t)(uintptr_t)&g_pt_pool[0];
    if ((self_a >= lo && self_a < hi) || (self_b >= lo && self_b < hi)) {
        return;
    }

    /* Coalesce with an existing adjacent span if possible. */
    for (uint32_t i = 0u; i < g_phys_span_count; i++) {
        if (g_phys_spans[i].end == lo) {
            g_phys_spans[i].end = hi;
            return;
        }
        if (hi == g_phys_spans[i].base) {
            g_phys_spans[i].base = lo;
            return;
        }
    }

    uint64_t sz = hi - lo;
    if (g_phys_span_count < NORTH_PHYS_MAX_SPANS) {
        g_phys_spans[g_phys_span_count].base = lo;
        g_phys_spans[g_phys_span_count].end  = hi;
        g_phys_span_count += 1u;
        return;
    }
    /* Replace smallest span if this one is larger. */
    uint32_t min_idx = 0u;
    uint64_t min_sz = g_phys_spans[0].end - g_phys_spans[0].base;
    for (uint32_t i = 1u; i < g_phys_span_count; i++) {
        uint64_t cur_sz = g_phys_spans[i].end - g_phys_spans[i].base;
        if (cur_sz < min_sz) {
            min_sz = cur_sz;
            min_idx = i;
        }
    }
    if (sz > min_sz) {
        g_phys_spans[min_idx].base = lo;
        g_phys_spans[min_idx].end  = hi;
    }
}

static void phys_alloc_init(void) {
    if (g_phys_inited != 0u) return;
    g_phys_inited = 1u;
    g_phys_span_count = 0u;
    if (g_boot_mmap_size == 0u || g_boot_mmap_desc_size < 40u) {
        return;
    }
    for (uint64_t off = 0u; off + g_boot_mmap_desc_size <= g_boot_mmap_size; off += g_boot_mmap_desc_size) {
        const uint8_t *d = &g_boot_mmap_buf[off];
        uint32_t mtype  = *(const uint32_t *)(d + 0u);
        uint64_t pstart = *(const uint64_t *)(d + 8u);
        uint64_t npages = *(const uint64_t *)(d + 24u);
        if (mtype != 7u || npages == 0u) continue; /* EfiConventionalMemory */
        if (npages > (0x100000000ULL / 4096ULL)) continue;
        uint64_t bytes = npages * 4096ULL;
        uint64_t pend = pstart + bytes;
        if (pend <= pstart) continue;
        phys_add_span_clamped(pstart, pend);
    }
}

uint64_t hal_phys_alloc_contiguous(uint64_t bytes) {
    if (bytes == 0u) return 0u;
    phys_alloc_init();
    uint64_t aligned = (bytes + 0xFFFULL) & ~0xFFFULL;
    if (aligned < bytes) return 0u;

    /* Small allocations (< 64 KiB) use best-fit so we preserve the largest contiguous span
     * for big PE images; large allocations use largest-fit.
     */
    int pick = -1;
    uint64_t pick_sz = 0u;
    int prefer_small = (aligned < 65536ULL) ? 1 : 0;
    for (uint32_t i = 0u; i < g_phys_span_count; i++) {
        uint64_t avail = g_phys_spans[i].end - g_phys_spans[i].base;
        if (avail < aligned) continue;
        if (pick < 0 ||
            (prefer_small && avail < pick_sz) ||
            (!prefer_small && avail > pick_sz)) {
            pick = (int)i;
            pick_sz = avail;
        }
    }
    if (pick < 0) return 0u;
    uint64_t pa = g_phys_spans[pick].base;
    g_phys_spans[pick].base += aligned;
    return pa;
}

uint64_t hal_phys_free_bytes(void) {
    phys_alloc_init();
    uint64_t total = 0u;
    for (uint32_t i = 0u; i < g_phys_span_count; i++) {
        total += (g_phys_spans[i].end - g_phys_spans[i].base);
    }
    return total;
}

/* ---------- Real Hardware 4-Level x86-64 CR3 Page Table Mapper ---------- */
#define NORTH_CR3_FALLBACK_PTS 16u
static uint8_t g_cr3_fallback_pts[NORTH_CR3_FALLBACK_PTS][4096] __attribute__((aligned(4096)));
static uint32_t g_cr3_fallback_used = 0u;

static uint64_t hal_cr3_alloc_pt_page(void) {
    uint64_t pa = hal_phys_alloc_contiguous(4096ULL);
    if (pa == 0u && g_cr3_fallback_used < NORTH_CR3_FALLBACK_PTS) {
        pa = (uint64_t)(uintptr_t)&g_cr3_fallback_pts[g_cr3_fallback_used++][0];
    }
    if (pa != 0u) {
        memset((void *)(uintptr_t)pa, 0, 4096u);
    }
    return pa;
}

uint64_t hal_cr3_map_range(uint64_t va, uint64_t pa, uint64_t size, uint64_t flags) {
    if (size == 0u) return 0u;
    if ((va & 0xFFFULL) != 0u || (pa & 0xFFFULL) != 0u) return 0u;
    if (!hal_is_canonical_va(va)) return 0u;
    uint64_t aligned_sz = (size + 0xFFFULL) & ~0xFFFULL;
    if (aligned_sz < size) return 0u;

    uint64_t pml4_pa = hal_read_cr3_raw() & 0x000FFFFFFFFFF000ULL;
    if (pml4_pa == 0u) return 0u;
    volatile uint64_t *pml4 = (volatile uint64_t *)(uintptr_t)pml4_pa;

    uint64_t pte_flags = (flags != 0u) ? (flags | 0x1ULL) : 0x3ULL;
    if ((pte_flags & (1ULL << 63)) != 0u && (hal_rdmsr_raw(0xC0000080u) & 0x800ULL) == 0u) {
        pte_flags &= ~(1ULL << 63);
    }
    uint64_t branch_flags = 0x3ULL | (pte_flags & 0x4ULL); /* P | RW [| U] */

    for (uint64_t off = 0u; off < aligned_sz; off += 0x1000ULL) {
        uint64_t cur_va = va + off;
        uint64_t cur_pa = pa + off;
        uint64_t i4 = (cur_va >> 39) & 0x1FFULL;
        uint64_t i3 = (cur_va >> 30) & 0x1FFULL;
        uint64_t i2 = (cur_va >> 21) & 0x1FFULL;
        uint64_t i1 = (cur_va >> 12) & 0x1FFULL;

        uint64_t e4 = pml4[i4];
        if ((e4 & 0x1ULL) == 0u) {
            uint64_t npa = hal_cr3_alloc_pt_page();
            if (npa == 0u) return 0u;
            e4 = (npa & 0x000FFFFFFFFFF000ULL) | branch_flags;
            pml4[i4] = e4;
        } else if ((branch_flags & 0x4ULL) != 0u && (e4 & 0x4ULL) == 0u) {
            e4 |= 0x4ULL;
            pml4[i4] = e4;
        }
        volatile uint64_t *pdpt = (volatile uint64_t *)(uintptr_t)(e4 & 0x000FFFFFFFFFF000ULL);

        uint64_t e3 = pdpt[i3];
        if ((e3 & 0x1ULL) == 0u) {
            uint64_t npa = hal_cr3_alloc_pt_page();
            if (npa == 0u) return 0u;
            e3 = (npa & 0x000FFFFFFFFFF000ULL) | branch_flags;
            pdpt[i3] = e3;
        } else {
            if ((e3 & 0x80ULL) != 0u) return 0u; /* Refuse to clobber 1 GiB huge page */
            if ((branch_flags & 0x4ULL) != 0u && (e3 & 0x4ULL) == 0u) {
                e3 |= 0x4ULL;
                pdpt[i3] = e3;
            }
        }
        volatile uint64_t *pd = (volatile uint64_t *)(uintptr_t)(e3 & 0x000FFFFFFFFFF000ULL);

        uint64_t e2 = pd[i2];
        if ((e2 & 0x1ULL) == 0u) {
            uint64_t npa = hal_cr3_alloc_pt_page();
            if (npa == 0u) return 0u;
            e2 = (npa & 0x000FFFFFFFFFF000ULL) | branch_flags;
            pd[i2] = e2;
        } else {
            if ((e2 & 0x80ULL) != 0u) return 0u; /* Refuse to clobber 2 MiB huge page */
            if ((branch_flags & 0x4ULL) != 0u && (e2 & 0x4ULL) == 0u) {
                e2 |= 0x4ULL;
                pd[i2] = e2;
            }
        }
        volatile uint64_t *pt = (volatile uint64_t *)(uintptr_t)(e2 & 0x000FFFFFFFFFF000ULL);
        pt[i1] = (cur_pa & 0x000FFFFFFFFFF000ULL) | pte_flags;
    }

    __sync_synchronize();
    if (aligned_sz <= 0x10000ULL) {
        for (uint64_t off = 0u; off < aligned_sz; off += 0x1000ULL) {
            hal_invlpg(va + off);
        }
    } else {
        uint64_t cur_cr3 = hal_read_cr3_raw();
        __asm__ volatile("mov %0, %%cr3" : : "r"(cur_cr3) : "memory");
    }
    return aligned_sz;
}

uint64_t hal_cr3_virt_to_phys(uint64_t va) {
    if (!hal_is_canonical_va(va)) return 0u;
    uint64_t pml4_pa = hal_read_cr3_raw() & 0x000FFFFFFFFFF000ULL;
    if (pml4_pa == 0u) return 0u;
    const volatile uint64_t *pml4 = (const volatile uint64_t *)(uintptr_t)pml4_pa;
    uint64_t e4 = pml4[(va >> 39) & 0x1FFULL];
    if ((e4 & 0x1ULL) == 0u) return 0u;
    const volatile uint64_t *pdpt = (const volatile uint64_t *)(uintptr_t)(e4 & 0x000FFFFFFFFFF000ULL);
    uint64_t e3 = pdpt[(va >> 30) & 0x1FFULL];
    if ((e3 & 0x1ULL) == 0u) return 0u;
    if ((e3 & 0x80ULL) != 0u) {
        return (e3 & 0x000FFFFFC0000000ULL) | (va & 0x3FFFFFFFULL);
    }
    const volatile uint64_t *pd = (const volatile uint64_t *)(uintptr_t)(e3 & 0x000FFFFFFFFFF000ULL);
    uint64_t e2 = pd[(va >> 21) & 0x1FFULL];
    if ((e2 & 0x1ULL) == 0u) return 0u;
    if ((e2 & 0x80ULL) != 0u) {
        return (e2 & 0x000FFFFFFFE00000ULL) | (va & 0x1FFFFFULL);
    }
    const volatile uint64_t *pt = (const volatile uint64_t *)(uintptr_t)(e2 & 0x000FFFFFFFFFF000ULL);
    uint64_t e1 = pt[(va >> 12) & 0x1FFULL];
    if ((e1 & 0x1ULL) == 0u) return 0u;
    return (e1 & 0x000FFFFFFFFFF000ULL) | (va & 0xFFFULL);
}

uint64_t hal_efi_exit_boot_services(uint64_t fn_addr, uint64_t image_handle, uint64_t map_key) {
    if (fn_addr == 0) return 1u;
    EfiExitBootServicesFn fn = (EfiExitBootServicesFn)(uintptr_t)fn_addr;
    return fn(image_handle, map_key);
}

/* ---------- True Multi-Core x86-64 SMP AP Boot (INIT-SIPI-SIPI) ---------- */

#define SMP_TRAMPOLINE_ADDR 0x8000ULL
#define SMP_PARAMS_ADDR     0x8200ULL
#define SMP_GDT_ADDR        0x8300ULL
#define SMP_GDTR_ADDR       0x8320ULL

static uint8_t g_ap_stacks[4][65536] __attribute__((aligned(16)));
static IdtGate g_ap_idt[256] __attribute__((aligned(16)));
static volatile uint64_t g_smp_online_count = 1u;
static volatile uint64_t g_ap_apic_id = 0xFFFFFFFFULL;
volatile uint64_t g_ipi_ack_count = 0u;
volatile uint64_t g_tlb_ack_count = 0u;
volatile uint64_t g_shootdown_va = 0u;
volatile uint64_t g_ap_work_arg[8] = { 0 };
volatile uint64_t g_ap_work_out[8] = { 0 };
volatile uint64_t g_ap_work_done = 0u;
volatile uint64_t g_lapic_base_va = 0xFEE00000ULL;
static volatile uint64_t g_ap_flex_fn_ptr = 0u;
static volatile uint64_t g_ap_flex_epoch = 0u;
static volatile uint64_t g_ap_flex_done = 0u;
static volatile uint64_t g_smp_bsp_cr0 = 0u;
static volatile uint64_t g_smp_bsp_cr4 = 0u;

static void ap_idt_set_gate(uint8_t vec, uint64_t handler, uint16_t sel, uint8_t attr) {
    g_ap_idt[vec].offset_low  = (uint16_t)(handler & 0xFFFFu);
    g_ap_idt[vec].selector    = sel;
    g_ap_idt[vec].ist         = 0;
    g_ap_idt[vec].type_attr   = attr;
    g_ap_idt[vec].offset_mid  = (uint16_t)((handler >> 16) & 0xFFFFu);
    g_ap_idt[vec].offset_high = (uint32_t)((handler >> 32) & 0xFFFFFFFFu);
    g_ap_idt[vec].reserved    = 0;
}

void hal_ap_entry64(void) {
    /* Mirror BSP CR0 (clear EM/TS, enable MP/NE/WP/CD=0/NW=0) and CR4 (PAE | OSFXSR | OSXMMEXCPT)
     * so APs support SSE/SSE2 instructions emitted by Blood-compiled flex_nt_* functions! */
    uint64_t ap_cr0 = hal_read_cr0();
    ap_cr0 &= ~((1ULL << 2) | (1ULL << 3) | (1ULL << 29) | (1ULL << 30)); /* clear EM, TS, NW, CD */
    ap_cr0 |= (1ULL << 1) | (1ULL << 5); /* set MP, NE */
    if (g_smp_bsp_cr0 & (1ULL << 16)) {
        ap_cr0 |= (1ULL << 16); /* mirror WP */
    }
    hal_write_cr0(ap_cr0);

    uint64_t ap_cr4 = hal_read_cr4() | (1ULL << 5) | (1ULL << 9) | (1ULL << 10); /* PAE | OSFXSR | OSXMMEXCPT */
    if (g_smp_bsp_cr4 != 0u) {
        ap_cr4 |= (g_smp_bsp_cr4 & ((1ULL << 9) | (1ULL << 10) | (1ULL << 16) | (1ULL << 18)));
    }
    hal_write_cr4(ap_cr4);

    HalDescriptorTablePtr idtr;
    idtr.limit = (uint16_t)(sizeof(g_ap_idt) - 1u);
    idtr.base  = (uint64_t)(uintptr_t)&g_ap_idt[0];
    hal_asm_lidt(&idtr);

    /* Ensure AP Local APIC is enabled so Fixed IPI vector 0x40 is delivered. */
    uint64_t apic_msr = hal_read_apic_base();
    if ((apic_msr & (1ULL << 11)) == 0u) {
        hal_wrmsr(0x1Bu, apic_msr | (1ULL << 11));
    }
    uint64_t lapic = apic_msr & 0xFFFFF000ULL;
    if (lapic == 0u) lapic = 0xFEE00000ULL;
    hal_mmio_write32(lapic + 0xF0u, 0x1FFu);

    HalCpuidResult regs;
    hal_cpuid(1u, 0u, &regs);
    uint32_t ap_id = (regs.ebx >> 24) & 0xFFu;
    uint32_t stack_idx = ap_id & 3u;
    uint64_t ap_stack_base = (uint64_t)(uintptr_t)&g_ap_stacks[stack_idx][0];
    uint64_t ap_stack_top = ((uint64_t)(uintptr_t)&g_ap_stacks[stack_idx][sizeof(g_ap_stacks[stack_idx])]) & ~0xFULL;
    hal_init_kpcr_cpu(ap_id, ap_stack_top, ap_stack_base, (uint64_t)(uintptr_t)&g_ap_idt[0]);

    g_ap_apic_id = (uint64_t)ap_id;
    __sync_synchronize();
    __sync_fetch_and_add(&g_smp_online_count, 1u);

    /* Race-free AP wait & flex workload loop (cli -> check epoch -> sti; hlt). */
    uint64_t last_epoch = 0u;
    for (;;) {
        __asm__ volatile("cli" : : : "memory");
        uint64_t cur = __atomic_load_n(&g_ap_flex_epoch, __ATOMIC_ACQUIRE);
        if (cur != last_epoch) {
            last_epoch = cur;
            __asm__ volatile("sti" : : : "memory");
            /* Refresh AP TLB so any newly mapped high-half CR3 KASLR pages are immediately visible. */
            uint64_t ap_cr3 = hal_read_cr3_raw();
            __asm__ volatile("mov %0, %%cr3" : : "r"(ap_cr3) : "memory");
            HalApFlexFn fn = (HalApFlexFn)(uintptr_t)__atomic_load_n(&g_ap_flex_fn_ptr, __ATOMIC_ACQUIRE);
            if (fn != NULL) {
                fn(ap_id);
            }
            __atomic_add_fetch(&g_ap_flex_done, 1u, __ATOMIC_SEQ_CST);
            continue;
        }
        __asm__ volatile("sti; hlt" : : : "memory");
    }
}

static void lapic_wait_icr_idle(uint64_t lapic_base) {
    for (uint32_t i = 0; i < 1000000u; i++) {
        if ((hal_mmio_read32(lapic_base + 0x300u) & (1u << 12)) == 0u) {
            return;
        }
        hal_pause();
    }
}

static void lapic_send_ipi(uint64_t lapic_base, uint32_t target_apic_id, uint32_t icr_lo) {
    lapic_wait_icr_idle(lapic_base);
    hal_mmio_write32(lapic_base + 0x310u, target_apic_id << 24);
    hal_mmio_write32(lapic_base + 0x300u, icr_lo);
    lapic_wait_icr_idle(lapic_base);
}

static void smp_delay_pauses(uint32_t count) {
    for (uint32_t i = 0; i < count; i++) {
        hal_pause();
    }
}

void hal_smp_init(uint64_t lapic_base) {
    if (lapic_base == 0u) lapic_base = 0xFEE00000ULL;
    g_lapic_base_va = lapic_base;
    g_smp_online_count = 1u;
    g_ap_apic_id = 0xFFFFFFFFULL;
    g_ipi_ack_count = 0u;
    g_tlb_ack_count = 0u;
    g_shootdown_va = 0u;
    g_ap_work_done = 0u;
    g_ap_flex_fn_ptr = 0u;
    g_ap_flex_epoch = 0u;
    g_ap_flex_done = 0u;
    g_smp_bsp_cr0 = hal_read_cr0();
    g_smp_bsp_cr4 = hal_read_cr4();
    memset((void *)g_ap_work_arg, 0, sizeof(g_ap_work_arg));
    memset((void *)g_ap_work_out, 0, sizeof(g_ap_work_out));

    /* AP trampoline GDT uses selector 0x18 for 64-bit code segment. */
    for (uint32_t v = 0; v < 256u; v++) {
        ap_idt_set_gate((uint8_t)v, (uint64_t)(uintptr_t)&hal_isr_ap_noop, 0x18u, 0x8Eu);
    }
    ap_idt_set_gate(0u,    (uint64_t)(uintptr_t)&hal_isr_vec0,  0x18u, 0x8Eu);
    ap_idt_set_gate(6u,    (uint64_t)(uintptr_t)&hal_isr_vec6,  0x18u, 0x8Eu);
    ap_idt_set_gate(8u,    (uint64_t)(uintptr_t)&hal_isr_vec8,  0x18u, 0x8Eu);
    ap_idt_set_gate(13u,   (uint64_t)(uintptr_t)&hal_isr_vec13, 0x18u, 0x8Eu);
    ap_idt_set_gate(14u,   (uint64_t)(uintptr_t)&hal_isr_vec14, 0x18u, 0x8Eu);
    ap_idt_set_gate(0x40u, (uint64_t)(uintptr_t)&hal_isr_ipi_ack, 0x18u, 0x8Eu);
    ap_idt_set_gate(0x41u, (uint64_t)(uintptr_t)&hal_isr_tlb_shootdown, 0x18u, 0x8Eu);
    ap_idt_set_gate(0x42u, (uint64_t)(uintptr_t)&hal_isr_ap_work, 0x18u, 0x8Eu);

    /* Position-independent 16-bit -> 32-bit -> 64-bit AP trampoline copied to 0x8000.
     *   0x8000: 16-bit real mode (SIPI vector 0x08 -> CS=0x0800, IP=0x0000)
     *   0x8030: 32-bit protected mode (enable PAE, load CR3, set EFER.LME|NXE, enable PG)
     *   0x8080: 64-bit long mode (load per-AP stack, call hal_ap_entry64)
     *   0x8200: params { cr3, stack_top, entry64, efer_bits }
     *   0x8300: GDT (null, code32, data, code64)
     *   0x8320: GDTR (limit=31, base=0x8300)
     */
    static const uint8_t code16[0x22] = {
        0xFA,                               /* cli */
        0xFC,                               /* cld */
        0x31, 0xC0,                         /* xor ax, ax */
        0x8E, 0xD8,                         /* mov ds, ax */
        0x8E, 0xC0,                         /* mov es, ax */
        0x8E, 0xD0,                         /* mov ss, ax */
        0x66, 0x0F, 0x01, 0x16, 0x20, 0x83, /* o32 lgdt [0x8320] */
        0x0F, 0x20, 0xC0,                   /* mov eax, cr0 */
        0x66, 0x83, 0xC8, 0x01,             /* or eax, 1 */
        0x0F, 0x22, 0xC0,                   /* mov cr0, eax */
        0x66, 0xEA, 0x30, 0x80, 0x00, 0x00, 0x08, 0x00 /* ljmp 0x08:0x8030 */
    };
    static const uint8_t code32[0x3F] = {
        0x66, 0xB8, 0x10, 0x00,             /* mov ax, 0x10 */
        0x8E, 0xD8,                         /* mov ds, ax */
        0x8E, 0xC0,                         /* mov es, ax */
        0x8E, 0xD0,                         /* mov ss, ax */
        0x8E, 0xE0,                         /* mov fs, ax */
        0x8E, 0xE8,                         /* mov gs, ax */
        0x0F, 0x20, 0xE0,                   /* mov eax, cr4 */
        0x0C, 0x20,                         /* or al, 0x20 (CR4.PAE) */
        0x0F, 0x22, 0xE0,                   /* mov cr4, eax */
        0xA1, 0x00, 0x82, 0x00, 0x00,       /* mov eax, [0x8200] (CR3) */
        0x0F, 0x22, 0xD8,                   /* mov cr3, eax */
        0xB9, 0x80, 0x00, 0x00, 0xC0,       /* mov ecx, 0xC0000080 (IA32_EFER) */
        0x0F, 0x32,                         /* rdmsr */
        0x0B, 0x05, 0x18, 0x82, 0x00, 0x00, /* or eax, [0x8218] (LME | BSP NXE) */
        0x0F, 0x30,                         /* wrmsr */
        0x0F, 0x20, 0xC0,                   /* mov eax, cr0 */
        0x0D, 0x01, 0x00, 0x00, 0x80,       /* or eax, 0x80000001 (PG | PE) */
        0x0F, 0x22, 0xC0,                   /* mov cr0, eax */
        0xEA, 0x80, 0x80, 0x00, 0x00, 0x18, 0x00 /* ljmp 0x18:0x8080 */
    };
    static const uint8_t code64[0x2C] = {
        0x66, 0xB8, 0x10, 0x00,             /* mov ax, 0x10 */
        0x8E, 0xD8,                         /* mov ds, ax */
        0x8E, 0xC0,                         /* mov es, ax */
        0x8E, 0xD0,                         /* mov ss, ax */
        0x8E, 0xE0,                         /* mov fs, ax */
        0x8E, 0xE8,                         /* mov gs, ax */
        0x48, 0x8B, 0x24, 0x25, 0x08, 0x82, 0x00, 0x00, /* mov rsp, [0x8208] */
        0x48, 0x83, 0xE4, 0xF0,             /* and rsp, -16 */
        0x48, 0x83, 0xEC, 0x20,             /* sub rsp, 32 */
        0x48, 0x8B, 0x04, 0x25, 0x10, 0x82, 0x00, 0x00, /* mov rax, [0x8210] */
        0xFF, 0xD0,                         /* call rax */
        0xFA,                               /* cli */
        0xF4,                               /* hlt */
        0xEB, 0xFD                          /* jmp $-1 */
    };

    memset((void *)(uintptr_t)SMP_TRAMPOLINE_ADDR, 0, 4096u);
    memcpy((void *)(uintptr_t)(SMP_TRAMPOLINE_ADDR + 0x00u), code16, sizeof(code16));
    memcpy((void *)(uintptr_t)(SMP_TRAMPOLINE_ADDR + 0x30u), code32, sizeof(code32));
    memcpy((void *)(uintptr_t)(SMP_TRAMPOLINE_ADDR + 0x80u), code64, sizeof(code64));

    volatile uint64_t *params = (volatile uint64_t *)(uintptr_t)SMP_PARAMS_ADDR;
    params[0] = hal_read_cr3();
    params[1] = ((uint64_t)(uintptr_t)&g_ap_stacks[0][sizeof(g_ap_stacks[0])]) & ~0xFULL;
    params[2] = (uint64_t)(uintptr_t)&hal_ap_entry64;
    params[3] = (hal_rdmsr(0xC0000080u) & 0x800ULL) | 0x100ULL; /* LME | BSP NXE */

    volatile uint64_t *gdt = (volatile uint64_t *)(uintptr_t)SMP_GDT_ADDR;
    gdt[0] = 0x0000000000000000ULL; /* 0x00 Null */
    gdt[1] = 0x00CF9A000000FFFFULL; /* 0x08 32-bit flat Code */
    gdt[2] = 0x00CF92000000FFFFULL; /* 0x10 Flat Data */
    gdt[3] = 0x00AF9A000000FFFFULL; /* 0x18 64-bit Code */

    struct __attribute__((packed)) {
        uint16_t limit;
        uint32_t base;
    } *gdtr = (void *)(uintptr_t)SMP_GDTR_ADDR;
    gdtr->limit = 31u;
    gdtr->base = (uint32_t)SMP_GDT_ADDR;

    /* Ensure BSP Local APIC is enabled before sending INIT/SIPI/IPI. */
    uint64_t apic_msr = hal_read_apic_base();
    if ((apic_msr & (1ULL << 11)) == 0u) {
        hal_wrmsr(0x1Bu, apic_msr | (1ULL << 11));
    }
    hal_mmio_write32(lapic_base + 0xF0u, 0x1FFu);
    __sync_synchronize();
}

uint64_t hal_smp_boot_one_ap(uint64_t lapic_base, uint32_t target_ap_apic_id, uint32_t stack_slot) {
    if (lapic_base == 0u) lapic_base = 0xFEE00000ULL;
    uint64_t cr3 = hal_read_cr3();
    if (cr3 == 0u || cr3 > 0xFFFFFFFFULL) {
        return g_smp_online_count;
    }
    uint32_t slot = stack_slot & 3u;
    volatile uint64_t *params = (volatile uint64_t *)(uintptr_t)SMP_PARAMS_ADDR;
    params[0] = cr3;
    params[1] = ((uint64_t)(uintptr_t)&g_ap_stacks[slot][sizeof(g_ap_stacks[slot])]) & ~0xFULL;
    uint64_t expected = g_smp_online_count + 1u;
    __sync_synchronize();

    lapic_send_ipi(lapic_base, target_ap_apic_id, 0x0000C500u);
    smp_delay_pauses(500000u);
    lapic_send_ipi(lapic_base, target_ap_apic_id, 0x00008500u);
    smp_delay_pauses(100000u);
    lapic_send_ipi(lapic_base, target_ap_apic_id, 0x00004608u);

    for (uint32_t i = 0; i < 5000000u; i++) {
        if (g_smp_online_count >= expected) {
            return g_smp_online_count;
        }
        hal_pause();
    }

    lapic_send_ipi(lapic_base, target_ap_apic_id, 0x00004608u);
    for (uint32_t i = 0; i < 50000000u; i++) {
        if (g_smp_online_count >= expected) {
            return g_smp_online_count;
        }
        hal_pause();
    }
    return g_smp_online_count;
}

uint64_t hal_smp_boot_ap(uint64_t lapic_base, uint32_t target_ap_apic_id) {
    hal_smp_init(lapic_base);
    return hal_smp_boot_one_ap(lapic_base, target_ap_apic_id, 1u);
}

uint64_t hal_smp_send_ipi_broadcast_and_wait(uint64_t lapic_base, uint64_t expected_acks) {
    if (lapic_base == 0u) lapic_base = 0xFEE00000ULL;
    g_ipi_ack_count = 0u;
    __sync_synchronize();

    /* Fixed IPI vector 0x40, Assert, Edge, Shorthand = All Excluding Self (0x000C4040). */
    lapic_wait_icr_idle(lapic_base);
    hal_mmio_write32(lapic_base + 0x310u, 0u);
    hal_mmio_write32(lapic_base + 0x300u, 0x000C4040u);
    lapic_wait_icr_idle(lapic_base);

    for (uint32_t i = 0; i < 50000000u; i++) {
        if (g_ipi_ack_count >= expected_acks) {
            return g_ipi_ack_count;
        }
        hal_pause();
    }
    return g_ipi_ack_count;
}

uint64_t hal_smp_tlb_shootdown_and_wait(uint64_t lapic_base, uint64_t va, uint64_t expected_acks) {
    if (lapic_base == 0u) lapic_base = 0xFEE00000ULL;
    g_shootdown_va = va;
    g_tlb_ack_count = 0u;
    __sync_synchronize();

    /* Local BSP invalidation + Fixed IPI vector 0x41 All Excluding Self (0x000C4041). */
    hal_invlpg(va);
    lapic_wait_icr_idle(lapic_base);
    hal_mmio_write32(lapic_base + 0x310u, 0u);
    hal_mmio_write32(lapic_base + 0x300u, 0x000C4041u);
    lapic_wait_icr_idle(lapic_base);

    for (uint32_t i = 0; i < 50000000u; i++) {
        if (g_tlb_ack_count >= expected_acks) {
            return g_tlb_ack_count;
        }
        hal_pause();
    }
    return g_tlb_ack_count;
}

uint64_t hal_smp_run_ap_work_and_verify(uint64_t lapic_base, uint64_t expected_done) {
    if (lapic_base == 0u) lapic_base = 0xFEE00000ULL;
    g_ap_work_done = 0u;
    for (uint32_t i = 0; i < 8u; i++) {
        g_ap_work_arg[i] = 0u;
        g_ap_work_out[i] = 0u;
    }
    g_ap_work_arg[1] = 0x1111111122222222ULL;
    g_ap_work_arg[2] = 0x3333333344444444ULL;
    g_ap_work_arg[3] = 0x5555555566666666ULL;
    __sync_synchronize();

    /* Fixed IPI vector 0x42 All Excluding Self (0x000C4042). */
    lapic_wait_icr_idle(lapic_base);
    hal_mmio_write32(lapic_base + 0x310u, 0u);
    hal_mmio_write32(lapic_base + 0x300u, 0x000C4042u);
    lapic_wait_icr_idle(lapic_base);

    for (uint32_t i = 0; i < 50000000u; i++) {
        if (g_ap_work_done >= expected_done) {
            break;
        }
        hal_pause();
    }
    if (g_ap_work_done != expected_done) {
        return 0u;
    }
    uint64_t verified = 0u;
    for (uint64_t id = 1u; id <= 3u; id++) {
        uint64_t expect = (g_ap_work_arg[id] * 0x9E3779B97F4A7C15ULL) ^ id;
        if (g_ap_work_out[id] == expect) {
            verified += 1u;
        }
    }
    return verified;
}

uint64_t hal_smp_run_flex_all_cpus(HalApFlexFn fn) {
    if (!fn) return 0u;
    uint64_t online = g_smp_online_count;
    uint64_t expected_aps = (online > 1u) ? (online - 1u) : 0u;
    if (expected_aps > 0u) {
        uint64_t lapic_base = g_lapic_base_va;
        if (lapic_base == 0u) lapic_base = 0xFEE00000ULL;
        __atomic_store_n(&g_ap_flex_done, 0u, __ATOMIC_RELEASE);
        __atomic_store_n(&g_ap_flex_fn_ptr, (uint64_t)(uintptr_t)fn, __ATOMIC_RELEASE);
        __atomic_add_fetch(&g_ap_flex_epoch, 1u, __ATOMIC_SEQ_CST);
        /* Broadcast Fixed IPI vector 0x40 (All Excluding Self) to wake all APs from hlt. */
        lapic_wait_icr_idle(lapic_base);
        hal_mmio_write32(lapic_base + 0x310u, 0u);
        hal_mmio_write32(lapic_base + 0x300u, 0x000C4040u);
        lapic_wait_icr_idle(lapic_base);
    }
    /* Execute BSP workload concurrently with all APs! */
    fn(0u);
    if (expected_aps > 0u) {
        for (uint32_t i = 0u; i < 500000000u; i++) {
            if (__atomic_load_n(&g_ap_flex_done, __ATOMIC_ACQUIRE) >= expected_aps) {
                break;
            }
            hal_pause();
        }
        return 1u + __atomic_load_n(&g_ap_flex_done, __ATOMIC_ACQUIRE);
    }
    return 1u;
}

uint64_t hal_smp_get_ap_work_out(uint32_t apic_id) {
    return g_ap_work_out[apic_id & 7u];
}

uint64_t hal_smp_get_online_count(void) {
    return g_smp_online_count;
}

uint64_t hal_smp_get_ap_apic_id(void) {
    return g_ap_apic_id;
}

uint64_t hal_smp_get_ipi_ack_count(void) {
    return g_ipi_ack_count;
}

uint64_t hal_smp_get_tlb_ack_count(void) {
    return g_tlb_ack_count;
}

/* ---------- flex --fear-kernel Hardware HAL Bridge ----------
 * Exact C ABI contract matching emit/kernel_prelude/fear_prelude_kernel.blood.
 */

typedef struct FlexMemWindow {
    uint64_t virt_base;
    uint64_t real_base;
    uint64_t file_size;
    uint64_t mem_size;
} FlexMemWindow;

#define FLEX_MAX_WINDOWS 48u
#define FLEX_DATA_BUF_SIZE (14u * 1024u * 1024u)
#define FLEX_RW_ARENA_SIZE (4u * 1024u * 1024u)
static FlexMemWindow g_flex_windows[FLEX_MAX_WINDOWS];
static volatile uint32_t g_flex_window_count = 0u;
/* 14 MiB static .bss buffer for optional /NORTH/NTOSRDAT.BIN PE bundle (0 B on disk).
 * Supports core (4 win, 991 KiB), Tier-A (10 win, 1.06 MiB), Tier-B (16 win, 2.02 MiB),
 * AND full Win11 26100 ntoskrnl.exe PE image (~12.5 MiB, all non-Pad sections) for live Phase-0 boot.
 */
static uint8_t g_flex_data_buf[FLEX_DATA_BUF_SIZE] __attribute__((aligned(4096)));
/* 4 MiB static .bss RW arena backing PE sections with mem_size > file_size (.data/ALMOSTRO/CACHEALI/
 * PAGEDATA/INITDATA + zero-initialized .bss tails so stateful flex_nt_* functions can mutate NT globals).
 */
static uint8_t g_flex_rw_arena[FLEX_RW_ARENA_SIZE] __attribute__((aligned(4096)));
static volatile uint64_t g_flex_rw_arena_used = 0u;
/* Fallback zeroed 8-byte sink if an oversized bundle ever exceeds g_flex_rw_arena. */
static uint64_t g_flex_bss_zero = 0u;
static volatile uint64_t g_flex_trap_count = 0u;
static volatile uint64_t g_flex_last_trap_kind = 0u;

void hal_flex_set_image_window(uint64_t virt_base, uint64_t real_base, uint64_t size) {
    g_flex_windows[0].virt_base = virt_base;
    g_flex_windows[0].real_base = real_base;
    g_flex_windows[0].file_size = size;
    g_flex_windows[0].mem_size = size;
    if (size != 0u && g_flex_window_count == 0u) {
        g_flex_window_count = 1u;
    } else if (size == 0u && g_flex_window_count == 1u) {
        g_flex_window_count = 0u;
    }
}

uint64_t hal_flex_data_buf_ptr(void) {
    return (uint64_t)(uintptr_t)&g_flex_data_buf[0];
}

uint64_t hal_flex_data_buf_size(void) {
    return (uint64_t)sizeof(g_flex_data_buf);
}

uint64_t hal_flex_data_window_count(void) {
    return (uint64_t)g_flex_window_count;
}

uint64_t hal_flex_rw_arena_used(void) {
    return g_flex_rw_arena_used;
}

static inline uint64_t flex_translate_addr(uint64_t addr, int *is_bss_zero);

uint64_t hal_flex_load_data_bundle(uint64_t buf_ptr, uint64_t buf_len) {
    if (buf_ptr == 0u || buf_len < 8u) return 0u;
    const uint8_t *p = (const uint8_t *)(uintptr_t)buf_ptr;
    uint32_t magic = *(const uint32_t *)(p + 0u);
    uint32_t count = *(const uint32_t *)(p + 4u);
    if (magic != 0x5444524Eu) return 0u; /* "NRDT" */
    if (count > FLEX_MAX_WINDOWS) count = FLEX_MAX_WINDOWS;
    if (8u + (uint64_t)count * 24u > buf_len) return 0u;
    uint32_t loaded = 0u;
    uint64_t rw_pos = 0u;
    for (uint32_t i = 0u; i < count; i++) {
        const uint8_t *e = p + 8u + (uint64_t)i * 24u;
        uint64_t virt_base = *(const uint64_t *)(e + 0u);
        uint32_t mem_size = *(const uint32_t *)(e + 8u);
        uint32_t file_size = *(const uint32_t *)(e + 12u);
        uint32_t file_off = *(const uint32_t *)(e + 16u);
        if (virt_base == 0u || mem_size == 0u) continue;
        if (file_size > mem_size) file_size = mem_size;
        if ((uint64_t)file_off + (uint64_t)file_size > buf_len) continue;
        uint64_t real_base = buf_ptr + (uint64_t)file_off;
        uint64_t backed_file_sz = (uint64_t)file_size;
        if (mem_size > file_size) {
            uint64_t aligned = (rw_pos + 4095u) & ~4095ULL;
            if (aligned + (uint64_t)mem_size <= (uint64_t)FLEX_RW_ARENA_SIZE) {
                uint8_t *dst = &g_flex_rw_arena[aligned];
                if (file_size > 0u) {
                    memcpy(dst, (const void *)(uintptr_t)real_base, (size_t)file_size);
                }
                memset(dst + file_size, 0, (size_t)(mem_size - file_size));
                real_base = (uint64_t)(uintptr_t)dst;
                backed_file_sz = (uint64_t)mem_size;
                rw_pos = aligned + (uint64_t)mem_size;
            }
        }
        g_flex_windows[loaded].virt_base = virt_base;
        g_flex_windows[loaded].real_base = real_base;
        g_flex_windows[loaded].file_size = backed_file_sz;
        g_flex_windows[loaded].mem_size = (uint64_t)mem_size;
        loaded += 1u;
    }
    g_flex_rw_arena_used = rw_pos;
    g_flex_window_count = loaded;
    __sync_synchronize();

    /* Real Ring-0 winload-style PE32+ DIR64 relocation pass:
     * When Tier-B NRDT maps the PE header (0xFFFFF80000000000) and .reloc section,
     * rebase all DIR64 pointers inside mapped data sections (.rdata/.data/ALMOSTRO/
     * CACHEALI/PAGEDATA/INITDATA/CFGRO) from link-time ImageBase (0x140000000) to
     * canonical Ring-0 base (0xFFFFF80000000000). Idempotent via OptionalHeader.ImageBase.
     */
    const uint64_t pe_base = 0xFFFFF80000000000ULL;
    if (hal_flex_addr_is_mapped(pe_base) != 0u &&
        hal_flex_load_u16(pe_base) == 0x5A4Du) {
        uint32_t lfanew = hal_flex_load_u32(pe_base + 0x3Cu);
        if (lfanew <= 0x800u && hal_flex_load_u32(pe_base + lfanew) == 0x00004550u) {
            uint64_t opt = pe_base + (uint64_t)lfanew + 24u;
            uint16_t magic = hal_flex_load_u16(opt);
            uint32_t nrvas = hal_flex_load_u32(opt + 108u);
            if (magic == 0x020Bu && nrvas > 5u) {
                uint64_t orig_base = hal_flex_load_u64(opt + 24u);
                uint32_t reloc_rva = hal_flex_load_u32(opt + 112u + 5u * 8u);
                uint32_t reloc_sz  = hal_flex_load_u32(opt + 112u + 5u * 8u + 4u);
                if (orig_base != pe_base && reloc_rva != 0u && reloc_sz >= 8u &&
                    hal_flex_addr_is_mapped(pe_base + (uint64_t)reloc_rva) != 0u) {
                    uint64_t delta = pe_base - orig_base;
                    uint64_t cur = pe_base + (uint64_t)reloc_rva;
                    uint64_t end = cur + (uint64_t)reloc_sz;
                    uint64_t applied = 0u;
                    while (cur + 8u <= end) {
                        uint32_t page_rva = hal_flex_load_u32(cur + 0u);
                        uint32_t blk_sz   = hal_flex_load_u32(cur + 4u);
                        if (blk_sz < 8u || cur + (uint64_t)blk_sz > end) break;
                        uint32_t nent = (blk_sz - 8u) / 2u;
                        for (uint32_t ri = 0u; ri < nent; ri++) {
                            uint16_t ent = hal_flex_load_u16(cur + 8u + (uint64_t)ri * 2u);
                            uint16_t rtype = (uint16_t)(ent >> 12);
                            uint16_t roff  = (uint16_t)(ent & 0x0FFFu);
                            if (rtype == 10u) { /* IMAGE_REL_BASED_DIR64 */
                                uint64_t tva = pe_base + (uint64_t)page_rva + (uint64_t)roff;
                                int bz = 0;
                                uint64_t mapped = flex_translate_addr(tva, &bz);
                                if (!bz && mapped != tva && mapped >= 0x1000ULL) {
                                    uint64_t v = *(volatile uint64_t *)(uintptr_t)mapped;
                                    *(volatile uint64_t *)(uintptr_t)mapped = v + delta;
                                    applied += 1u;
                                }
                            }
                        }
                        cur += (uint64_t)blk_sz;
                    }
                    hal_flex_store_u64(opt + 24u, pe_base);
                    hal_serial_write_cstr("NORTH: flex_rdata_relocs dir64 ");
                    hal_serial_write_dec64(applied);
                    hal_serial_write_cstr(" ok\n");
                }
            }
        }
    }
    return (uint64_t)loaded;
}

uint64_t hal_flex_addr_is_mapped(uint64_t addr) {
    uint32_t count = g_flex_window_count;
    for (uint32_t i = 0u; i < count; i++) {
        uint64_t vbase = g_flex_windows[i].virt_base;
        uint64_t msize = g_flex_windows[i].mem_size;
        if (msize != 0u && addr >= vbase && (addr - vbase) < msize) {
            return 1u;
        }
    }
    return 0u;
}

uint64_t hal_flex_push_window(uint64_t virt_base, uint64_t real_base, uint64_t size) {
    uint32_t idx = g_flex_window_count;
    if (idx >= FLEX_MAX_WINDOWS || virt_base == 0u || real_base == 0u || size == 0u) {
        return 0u;
    }
    g_flex_windows[idx].virt_base = virt_base;
    g_flex_windows[idx].real_base = real_base;
    g_flex_windows[idx].file_size = size;
    g_flex_windows[idx].mem_size  = size;
    __sync_synchronize();
    g_flex_window_count = idx + 1u;
    return 1u;
}

void hal_flex_pop_window(void) {
    uint32_t count = g_flex_window_count;
    if (count > 0u) {
        g_flex_window_count = count - 1u;
        __sync_synchronize();
    }
}

static inline uint64_t flex_translate_addr(uint64_t addr, int *is_bss_zero) {
    uint32_t count = g_flex_window_count;
    for (uint32_t i = 0u; i < count; i++) {
        uint64_t vbase = g_flex_windows[i].virt_base;
        uint64_t msize = g_flex_windows[i].mem_size;
        if (msize != 0u && addr >= vbase && (addr - vbase) < msize) {
            uint64_t off = addr - vbase;
            if (off < g_flex_windows[i].file_size) {
                if (is_bss_zero) *is_bss_zero = 0;
                return g_flex_windows[i].real_base + off;
            }
            if (is_bss_zero) *is_bss_zero = 1;
            return (uint64_t)(uintptr_t)&g_flex_bss_zero;
        }
    }
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) {
        /* On-demand zeroed 4 KiB pages strictly for NT x64 self-map PT/PD/PDPT/PML4
         * hierarchy (0xFFFFF680..0xFFFFF700) and Phase-0 boot/HAL VA scratch
         * (0xFFFFF78040000000..0xFFFFF78080000000, 0xFFFFF801..0xFFFFF803).
         * Never shadows 0xFFFFF80000000000..0xFFFFF80001500000 (real ntoskrnl PE image).
         */
        int in_selfmap = (addr >= 0xFFFFF68000000000ULL && addr < 0xFFFFF70000000000ULL);
        int in_hal_va  = (addr >= 0xFFFFF78040000000ULL && addr < 0xFFFFF78080000000ULL);
        int in_boot_va = (addr >= 0xFFFFF80100000000ULL && addr < 0xFFFFF80300000000ULL);
        if (in_selfmap || in_hal_va || in_boot_va) {
            uint64_t pva = addr & ~0xFFFULL;
            uint64_t poff = addr & 0xFFFULL;
            for (uint32_t j = 0u; j < g_p0_dp_count; j++) {
                if (g_p0_dp_va[j] == pva) {
                    if (is_bss_zero) *is_bss_zero = 0;
                    return (uint64_t)(uintptr_t)&g_p0_dp_pages[j][poff];
                }
            }
            if (g_p0_dp_count < FLEX_P0_DP_MAX) {
                uint32_t slot = g_p0_dp_count++;
                g_p0_dp_va[slot] = pva;
                memset(&g_p0_dp_pages[slot][0], 0, 4096u);
                if (is_bss_zero) *is_bss_zero = 0;
                return (uint64_t)(uintptr_t)&g_p0_dp_pages[slot][poff];
            }
        }
    }
    if (is_bss_zero) *is_bss_zero = 0;
    return addr;
}

uint8_t hal_flex_load_u8(uint64_t addr) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz) return 0u;
    if (mapped < 0x1000ULL) return 0u;
    return *(const volatile uint8_t *)(uintptr_t)mapped;
}

uint16_t hal_flex_load_u16(uint64_t addr) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz) return 0u;
    if (mapped < 0x1000ULL) return 0u;
    return *(const volatile uint16_t *)(uintptr_t)mapped;
}

uint32_t hal_flex_load_u32(uint64_t addr) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz) return 0u;
    if (mapped < 0x1000ULL) return 0u;
    return *(const volatile uint32_t *)(uintptr_t)mapped;
}

uint64_t hal_flex_load_u64(uint64_t addr) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz) return 0u;
    if (mapped < 0x1000ULL) return 0u;
    return *(const volatile uint64_t *)(uintptr_t)mapped;
}

void hal_flex_store_u8(uint64_t addr, uint8_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return;
    *(volatile uint8_t *)(uintptr_t)mapped = val;
}

void hal_flex_store_u16(uint64_t addr, uint16_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return;
    *(volatile uint16_t *)(uintptr_t)mapped = val;
}

void hal_flex_store_u32(uint64_t addr, uint32_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return;
    *(volatile uint32_t *)(uintptr_t)mapped = val;
}

void hal_flex_store_u64(uint64_t addr, uint64_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return;
    *(volatile uint64_t *)(uintptr_t)mapped = val;
}

/* ---------- Hardware SMP Atomic Hal Primitives for flex --kernel ---------- */

uint8_t hal_flex_cmpxchg_u8(uint64_t addr, uint8_t expected, uint8_t desired) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    __atomic_compare_exchange_n((volatile uint8_t *)(uintptr_t)mapped, &expected, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}

uint16_t hal_flex_cmpxchg_u16(uint64_t addr, uint16_t expected, uint16_t desired) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    __atomic_compare_exchange_n((volatile uint16_t *)(uintptr_t)mapped, &expected, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}

uint32_t hal_flex_cmpxchg_u32(uint64_t addr, uint32_t expected, uint32_t desired) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    __atomic_compare_exchange_n((volatile uint32_t *)(uintptr_t)mapped, &expected, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}

uint64_t hal_flex_cmpxchg_u64(uint64_t addr, uint64_t expected, uint64_t desired) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    __atomic_compare_exchange_n((volatile uint64_t *)(uintptr_t)mapped, &expected, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return expected;
}

uint8_t hal_flex_xadd_u8(uint64_t addr, uint8_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    return __atomic_fetch_add((volatile uint8_t *)(uintptr_t)mapped, val, __ATOMIC_SEQ_CST);
}

uint16_t hal_flex_xadd_u16(uint64_t addr, uint16_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    return __atomic_fetch_add((volatile uint16_t *)(uintptr_t)mapped, val, __ATOMIC_SEQ_CST);
}

uint32_t hal_flex_xadd_u32(uint64_t addr, uint32_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    return __atomic_fetch_add((volatile uint32_t *)(uintptr_t)mapped, val, __ATOMIC_SEQ_CST);
}

uint64_t hal_flex_xadd_u64(uint64_t addr, uint64_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    return __atomic_fetch_add((volatile uint64_t *)(uintptr_t)mapped, val, __ATOMIC_SEQ_CST);
}

uint8_t hal_flex_xchg_u8(uint64_t addr, uint8_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    return __atomic_exchange_n((volatile uint8_t *)(uintptr_t)mapped, val, __ATOMIC_SEQ_CST);
}

uint16_t hal_flex_xchg_u16(uint64_t addr, uint16_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    return __atomic_exchange_n((volatile uint16_t *)(uintptr_t)mapped, val, __ATOMIC_SEQ_CST);
}

uint32_t hal_flex_xchg_u32(uint64_t addr, uint32_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    return __atomic_exchange_n((volatile uint32_t *)(uintptr_t)mapped, val, __ATOMIC_SEQ_CST);
}

uint64_t hal_flex_xchg_u64(uint64_t addr, uint64_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    return __atomic_exchange_n((volatile uint64_t *)(uintptr_t)mapped, val, __ATOMIC_SEQ_CST);
}

uint8_t hal_flex_lock_rmw_u8(uint32_t op, uint64_t addr, uint8_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    volatile uint8_t *p = (volatile uint8_t *)(uintptr_t)mapped;
    switch (op) {
        case 0u: return __atomic_fetch_add(p, val, __ATOMIC_SEQ_CST);
        case 1u: return __atomic_fetch_sub(p, val, __ATOMIC_SEQ_CST);
        case 2u: return __atomic_fetch_and(p, val, __ATOMIC_SEQ_CST);
        case 3u: return __atomic_fetch_or(p, val, __ATOMIC_SEQ_CST);
        case 4u: return __atomic_fetch_xor(p, val, __ATOMIC_SEQ_CST);
        default: return 0u;
    }
}

uint16_t hal_flex_lock_rmw_u16(uint32_t op, uint64_t addr, uint16_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    volatile uint16_t *p = (volatile uint16_t *)(uintptr_t)mapped;
    switch (op) {
        case 0u: return __atomic_fetch_add(p, val, __ATOMIC_SEQ_CST);
        case 1u: return __atomic_fetch_sub(p, val, __ATOMIC_SEQ_CST);
        case 2u: return __atomic_fetch_and(p, val, __ATOMIC_SEQ_CST);
        case 3u: return __atomic_fetch_or(p, val, __ATOMIC_SEQ_CST);
        case 4u: return __atomic_fetch_xor(p, val, __ATOMIC_SEQ_CST);
        default: return 0u;
    }
}

uint32_t hal_flex_lock_rmw_u32(uint32_t op, uint64_t addr, uint32_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    volatile uint32_t *p = (volatile uint32_t *)(uintptr_t)mapped;
    switch (op) {
        case 0u: return __atomic_fetch_add(p, val, __ATOMIC_SEQ_CST);
        case 1u: return __atomic_fetch_sub(p, val, __ATOMIC_SEQ_CST);
        case 2u: return __atomic_fetch_and(p, val, __ATOMIC_SEQ_CST);
        case 3u: return __atomic_fetch_or(p, val, __ATOMIC_SEQ_CST);
        case 4u: return __atomic_fetch_xor(p, val, __ATOMIC_SEQ_CST);
        default: return 0u;
    }
}

uint64_t hal_flex_lock_rmw_u64(uint32_t op, uint64_t addr, uint64_t val) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    volatile uint64_t *p = (volatile uint64_t *)(uintptr_t)mapped;
    switch (op) {
        case 0u: return __atomic_fetch_add(p, val, __ATOMIC_SEQ_CST);
        case 1u: return __atomic_fetch_sub(p, val, __ATOMIC_SEQ_CST);
        case 2u: return __atomic_fetch_and(p, val, __ATOMIC_SEQ_CST);
        case 3u: return __atomic_fetch_or(p, val, __ATOMIC_SEQ_CST);
        case 4u: return __atomic_fetch_xor(p, val, __ATOMIC_SEQ_CST);
        default: return 0u;
    }
}

static inline uint64_t flex_bt_word_offset(uint64_t bit, uint32_t shift) {
    int64_t sbit = (int64_t)bit;
    if (sbit >= 0) {
        return (uint64_t)sbit >> shift;
    }
    /* Portable arithmetic right shift (floor division by 2^shift) without UB. */
    return (uint64_t)(-1LL - (int64_t)((~(uint64_t)sbit) >> shift));
}

uint64_t hal_flex_lock_bt_u16(uint32_t op, uint64_t addr, uint64_t bit) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    uint64_t w_off = flex_bt_word_offset(bit, 4u);
    uint64_t target = mapped + (w_off << 1u);
    if (target < 0x1000ULL) return 0u;
    uint16_t mask = (uint16_t)(1u << (bit & 15u));
    volatile uint16_t *p = (volatile uint16_t *)(uintptr_t)target;
    uint16_t old;
    switch (op) {
        case 0u: old = __atomic_fetch_or(p, mask, __ATOMIC_SEQ_CST); break;
        case 1u: old = __atomic_fetch_and(p, (uint16_t)(~mask), __ATOMIC_SEQ_CST); break;
        case 2u: old = __atomic_fetch_xor(p, mask, __ATOMIC_SEQ_CST); break;
        default: return 0u;
    }
    return ((old & mask) != 0u) ? 1u : 0u;
}

uint64_t hal_flex_lock_bt_u32(uint32_t op, uint64_t addr, uint64_t bit) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    uint64_t w_off = flex_bt_word_offset(bit, 5u);
    uint64_t target = mapped + (w_off << 2u);
    if (target < 0x1000ULL) return 0u;
    uint32_t mask = 1u << (bit & 31u);
    volatile uint32_t *p = (volatile uint32_t *)(uintptr_t)target;
    uint32_t old;
    switch (op) {
        case 0u: old = __atomic_fetch_or(p, mask, __ATOMIC_SEQ_CST); break;
        case 1u: old = __atomic_fetch_and(p, ~mask, __ATOMIC_SEQ_CST); break;
        case 2u: old = __atomic_fetch_xor(p, mask, __ATOMIC_SEQ_CST); break;
        default: return 0u;
    }
    return ((old & mask) != 0u) ? 1u : 0u;
}

uint64_t hal_flex_lock_bt_u64(uint32_t op, uint64_t addr, uint64_t bit) {
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return 0u;
    uint64_t w_off = flex_bt_word_offset(bit, 6u);
    uint64_t target = mapped + (w_off << 3u);
    if (target < 0x1000ULL) return 0u;
    uint64_t mask = 1ULL << (bit & 63u);
    volatile uint64_t *p = (volatile uint64_t *)(uintptr_t)target;
    uint64_t old;
    switch (op) {
        case 0u: old = __atomic_fetch_or(p, mask, __ATOMIC_SEQ_CST); break;
        case 1u: old = __atomic_fetch_and(p, ~mask, __ATOMIC_SEQ_CST); break;
        case 2u: old = __atomic_fetch_xor(p, mask, __ATOMIC_SEQ_CST); break;
        default: return 0u;
    }
    return ((old & mask) != 0u) ? 1u : 0u;
}

void hal_flex_mfence(void) {
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}

typedef struct __attribute__((aligned(64))) FlexCmpxchg16bSlot {
    uint64_t old_lo;
    uint64_t old_hi;
} FlexCmpxchg16bSlot;

#define FLEX_MAX_CPU_SLOTS 64u
static FlexCmpxchg16bSlot g_flex_c16b_slots[FLEX_MAX_CPU_SLOTS];

static inline uint32_t flex_apic_slot(void) {
    HalCpuidResult r;
    hal_cpuid(1u, 0u, &r);
    return (r.ebx >> 24) & (FLEX_MAX_CPU_SLOTS - 1u);
}

uint64_t hal_flex_cmpxchg16b(uint64_t addr, uint64_t exp_lo, uint64_t exp_hi, uint64_t des_lo, uint64_t des_hi) {
    uint32_t slot = flex_apic_slot();
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL || (mapped & 15ULL) != 0ULL) {
        g_flex_c16b_slots[slot].old_lo = 0u;
        g_flex_c16b_slots[slot].old_hi = 0u;
        return 0u;
    }
    uint64_t old_lo = exp_lo;
    uint64_t old_hi = exp_hi;
    uint64_t ok_reg = des_hi;
    __asm__ volatile(
        "pushq %%rbx\n\t"
        "movq %[dlo], %%rbx\n\t"
        "lock cmpxchg16b (%[ptr])\n\t"
        "popq %%rbx\n\t"
        "sete %%cl\n\t"
        "movzbl %%cl, %%ecx"
        : "+a"(old_lo), "+d"(old_hi), "+c"(ok_reg)
        : [ptr] "S"(mapped), [dlo] "D"(des_lo)
        : "memory", "cc"
    );
    g_flex_c16b_slots[slot].old_lo = old_lo;
    g_flex_c16b_slots[slot].old_hi = old_hi;
    return ok_reg;
}

uint64_t hal_flex_cmpxchg16b_old_lo(void) {
    return g_flex_c16b_slots[flex_apic_slot()].old_lo;
}

uint64_t hal_flex_cmpxchg16b_old_hi(void) {
    return g_flex_c16b_slots[flex_apic_slot()].old_hi;
}

uint32_t hal_flex_cpuid_reg(uint32_t leaf, uint32_t subleaf, uint32_t reg) {
    HalCpuidResult r;
    hal_cpuid(leaf, subleaf, &r);
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) {
        /* Keep real hardware CPU vendor/family/model/topology while ensuring baseline
         * Win11 26100 (24H2) x86-64-v2 CPUID feature bits (CMPXCHG16B, SSE4.1/4.2,
         * POPCNT, LAHF_LM, PREFETCHW, NX, SYSCALL, LM) that QEMU's default `-cpu qemu64`
         * omits even when the host Ryzen silicon natively supports them.
         */
        if (leaf == 1u) {
            r.ecx |= (1u << 13) | (1u << 19) | (1u << 20) | (1u << 23);
            r.edx |= 0x0789F3FDu;
        } else if (leaf == 0x80000001u) {
            r.ecx |= (1u << 0) | (1u << 8);
            r.edx |= (1u << 11) | (1u << 20) | (1u << 29);
        }
    }
    switch (reg) {
        case 0u: return r.eax;
        case 1u: return r.ebx;
        case 2u: return r.ecx;
        case 3u: return r.edx;
        default: return 0u;
    }
}

uint64_t hal_read_cr8(void) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) return g_p0_cr8;
    return hal_read_cr8_raw();
}

void hal_write_cr8(uint64_t val) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) {
        g_p0_cr8 = val & 0xFu;
        g_p0_cr_writes += 1u;
        return;
    }
    __asm__ volatile("mov %0, %%cr8" : : "r"(val) : "memory");
}

uint32_t hal_flex_in(uint16_t port, uint8_t width) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) {
        if (port == 0x0408u) {
            g_p0_pm_timer += 358u;
            return g_p0_pm_timer & 0x00FFFFFFu;
        }
        return 0u;
    }
    switch (width) {
        case 1u: return (uint32_t)hal_inb(port);
        case 2u: return (uint32_t)hal_inw(port);
        case 4u: return hal_inl(port);
        default: return 0u;
    }
}

void hal_flex_out(uint16_t port, uint32_t val, uint8_t width) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) {
        (void)port; (void)val; (void)width;
        return;
    }
    switch (width) {
        case 1u: hal_outb(port, (uint8_t)val); break;
        case 2u: hal_outw(port, (uint16_t)val); break;
        case 4u: hal_outl(port, val); break;
        default: break;
    }
}

void hal_flex_lgdt(uint64_t addr) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) {
        (void)addr;
        return;
    }
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return;
    __asm__ volatile("lgdt (%0)" : : "r"(mapped) : "memory");
}

void hal_flex_lidt(uint64_t addr) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) {
        (void)addr;
        return;
    }
    int bz = 0;
    uint64_t mapped = flex_translate_addr(addr, &bz);
    if (bz || mapped < 0x1000ULL) return;
    hal_asm_lidt((const void *)(uintptr_t)mapped);
}

void hal_flex_invlpg(uint64_t addr) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) {
        (void)addr;
        return;
    }
    if (addr < 0x1000ULL) return;
    hal_invlpg(addr);
}

uint64_t hal_read_fs_base(void) {
    return hal_rdmsr(0xC0000100u);
}

void hal_write_fs_base(uint64_t val) {
    hal_wrmsr(0xC0000100u, val);
}

void hal_flex_swapgs(void) {
    if (__builtin_expect(g_flex_phase0_sandbox != 0u, 0)) return;
    __asm__ volatile("swapgs" : : : "memory");
}

uint64_t hal_flex_xgetbv(uint32_t idx) {
    if ((hal_read_cr4() & (1ULL << 18)) == 0u) {
        return 0u;
    }
    uint32_t lo = 0u, hi = 0u;
    __asm__ volatile(
        ".byte 0x0f, 0x01, 0xd0" /* xgetbv */
        : "=a"(lo), "=d"(hi)
        : "c"(idx)
    );
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

uint64_t hal_flex_rdrand(void) {
    HalCpuidResult r;
    hal_cpuid(1u, 0u, &r);
    if ((r.ecx & (1u << 30)) != 0u) {
        uint64_t val = 0u;
        uint8_t ok = 0u;
        for (uint32_t retry = 0u; retry < 10u; retry++) {
            __asm__ volatile(
                ".byte 0x48, 0x0f, 0xc7, 0xf0\n\t" /* rdrand %rax */
                "setc %1"
                : "=a"(val), "=q"(ok)
                :
                : "cc"
            );
            if (ok != 0u) {
                return val;
            }
        }
    }
    uint64_t z = hal_rdtsc() + 0x9E3779B97F4A7C15ULL;
    z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
    z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
    return z ^ (z >> 31);
}

void hal_flex_trap(uint64_t kind) {
    uint64_t cnt = __atomic_add_fetch(&g_flex_trap_count, 1u, __ATOMIC_SEQ_CST);
    __atomic_store_n(&g_flex_last_trap_kind, kind, __ATOMIC_RELEASE);
    hal_serial_write_cstr("NORTH: flex_trap kind 0x");
    hal_serial_write_hex64(kind);
    hal_serial_write_cstr(" count ");
    hal_serial_write_dec64(cnt);
    hal_serial_write_cstr("\n");
}

uint64_t hal_flex_get_trap_count(void) {
    return __atomic_load_n(&g_flex_trap_count, __ATOMIC_ACQUIRE);
}

uint64_t hal_flex_get_last_trap_kind(void) {
    return __atomic_load_n(&g_flex_last_trap_kind, __ATOMIC_ACQUIRE);
}

/* Lock-free SMP-safe nested guest stack pool for flex --fear-kernel MS-x64 ABI entry trampolines:
 * 32 64 KiB frames (2 MiB total in .bss, 0 B on disk) with 128-byte shadow/arg headroom above sp
 * so deep Phase-0 Win11 ntoskrnl call chains (KiInitializeBootStructures) have full stack headroom.
 */
#define FLEX_KSTACK_SLOTS 32u
#define FLEX_KSTACK_STRIDE 65536u
#define FLEX_KSTACK_HEADROOM 128u
static uint8_t __attribute__((aligned(16))) g_flex_kstack_pool[FLEX_KSTACK_SLOTS * FLEX_KSTACK_STRIDE];
static uint32_t g_flex_kstack_mask = 0u;

uint64_t hal_flex_kstack_enter(void) {
    uint32_t slot = FLEX_KSTACK_SLOTS - 1u;
    uint32_t cur = __atomic_load_n(&g_flex_kstack_mask, __ATOMIC_RELAXED);
    for (;;) {
        uint32_t free_bits = ~cur;
        if (free_bits == 0u) {
            slot = FLEX_KSTACK_SLOTS - 1u;
            break;
        }
        uint32_t cand = (uint32_t)__builtin_ctz(free_bits);
        uint32_t next = cur | (1u << cand);
        if (__atomic_compare_exchange_n(&g_flex_kstack_mask, &cur, next, 0, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            slot = cand;
            break;
        }
    }
    uintptr_t top = (uintptr_t)&g_flex_kstack_pool[(slot + 1u) * FLEX_KSTACK_STRIDE - FLEX_KSTACK_HEADROOM];
    return (uint64_t)(top & ~0xFULL);
}

void hal_flex_kstack_leave(uint64_t sp) {
    uintptr_t base = (uintptr_t)g_flex_kstack_pool;
    uintptr_t p = (uintptr_t)sp;
    if (p >= base && p < base + (FLEX_KSTACK_SLOTS * FLEX_KSTACK_STRIDE)) {
        uint32_t slot = (uint32_t)((p - base) / FLEX_KSTACK_STRIDE);
        if (slot < FLEX_KSTACK_SLOTS) {
            __atomic_fetch_and(&g_flex_kstack_mask, ~(1u << slot), __ATOMIC_RELEASE);
        }
    }
}

uint32_t hal_flex_kstack_mask_snapshot(void) {
    return __atomic_load_n(&g_flex_kstack_mask, __ATOMIC_ACQUIRE);
}

static uint64_t hal_p0_read_cr_idx(uint32_t idx) {
    switch (idx) {
        case 0u: return hal_read_cr0();
        case 2u: return hal_read_cr2();
        case 3u: return hal_read_cr3();
        case 4u: return hal_read_cr4();
        case 8u: return hal_read_cr8();
        default: return 0u;
    }
}

static void hal_p0_write_cr_idx(uint32_t idx, uint64_t val) {
    switch (idx) {
        case 0u: hal_write_cr0(val); break;
        case 3u: hal_write_cr3(val); break;
        case 4u: hal_write_cr4(val); break;
        case 8u: hal_write_cr8(val); break;
        default: break;
    }
}

void hal_flex_phase0_get_native_hooks(void *hooks_out) {
    if (!hooks_out) return;
    FlexNativeP0Hooks *h = (FlexNativeP0Hooks *)hooks_out;
    h->rdmsr     = &hal_rdmsr;
    h->wrmsr     = &hal_wrmsr;
    h->read_cr   = &hal_p0_read_cr_idx;
    h->write_cr  = &hal_p0_write_cr_idx;
    h->cpuid_reg = &hal_flex_cpuid_reg;
    h->cli       = &hal_cli;
    h->sti       = &hal_sti;
    h->port_in   = &hal_flex_in;
    h->port_out  = &hal_flex_out;
    h->lgdt      = &hal_flex_lgdt;
    h->lidt      = &hal_flex_lidt;
    h->invlpg    = &hal_flex_invlpg;
    h->swapgs    = &hal_flex_swapgs;
}
