/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Thin volatile/port/CPU/serial/IDT HAL C shim for Blood extern service Hal.
 * Compiled with:
 *   clang --target=x86_64-unknown-uefi -ffreestanding -fno-stack-protector
 *         -mno-red-zone -march=x86-64 -mno-avx -mno-sse -O2 -c hal_x64.c
 */
#include "north_rt.h"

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

typedef struct HalCpuLocal {
    uint64_t self;
    uint64_t kernel_rsp0;
    uint64_t user_rsp_scratch;
    uint64_t cpu_index;
} HalCpuLocal;

static HalCpuLocal g_default_cpu_local __attribute__((aligned(16)));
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

uint64_t hal_rdmsr(uint32_t msr) {
    uint32_t lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(msr));
    return ((uint64_t)hi << 32) | (uint64_t)lo;
}

void hal_wrmsr(uint32_t msr, uint64_t val) {
    uint32_t lo = (uint32_t)(val & 0xFFFFFFFFu);
    uint32_t hi = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(lo), "d"(hi) : "memory");
}

uint64_t hal_read_cr0(void) {
    uint64_t v;
    __asm__ volatile("mov %%cr0, %0" : "=r"(v));
    return v;
}

uint64_t hal_read_cr2(void) {
    uint64_t v;
    __asm__ volatile("mov %%cr2, %0" : "=r"(v));
    return v;
}

uint64_t hal_read_cr3(void) {
    uint64_t v;
    __asm__ volatile("mov %%cr3, %0" : "=r"(v));
    return v;
}

uint64_t hal_read_cr4(void) {
    uint64_t v;
    __asm__ volatile("mov %%cr4, %0" : "=r"(v));
    return v;
}

void hal_write_cr0(uint64_t val) {
    __asm__ volatile("mov %0, %%cr0" : : "r"(val) : "memory");
}

void hal_write_cr3(uint64_t val) {
    __asm__ volatile("mov %0, %%cr3" : : "r"(val) : "memory");
}

void hal_write_cr4(uint64_t val) {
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

void hal_cli(void) { __asm__ volatile("cli" : : : "memory"); }
void hal_sti(void) { __asm__ volatile("sti" : : : "memory"); }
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
    hal_cli();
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
    uint64_t cr2 = (vec == 14u) ? hal_read_cr2() : 0u;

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

uint64_t hal_enter_ring3(uint64_t entry, uint64_t user_rsp, uint64_t kstack_rsp, uint64_t ucs, uint64_t uds) {
    if (kstack_rsp == 0u) {
        kstack_rsp = ((uint64_t)(uintptr_t)&g_ring3_kstack[sizeof(g_ring3_kstack)]) & ~0xFULL;
    }
    uint64_t saved_gs = hal_read_gs_base();
    uint64_t saved_kgs = hal_rdmsr(0xC0000102u);

    g_default_cpu_local.self = (uint64_t)(uintptr_t)&g_default_cpu_local;
    g_default_cpu_local.kernel_rsp0 = kstack_rsp;
    g_default_cpu_local.user_rsp_scratch = user_rsp;
    g_default_cpu_local.cpu_index = 0u;
    /* hal_asm_enter_ring3_proof executes `swapgs` right before `iretq`,
     * leaving GS_BASE=0 in ring-3 and KERNEL_GS_BASE=&g_default_cpu_local
     * so `syscall`'s `swapgs` brings back the kernel CpuLocalState.
     */
    hal_write_gs_base((uint64_t)(uintptr_t)&g_default_cpu_local);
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

void hal_efi_get_memory_map(uint64_t fn_addr, uint64_t buf_addr, uint64_t buf_len, HalMemoryMapResult *out) {
    uint64_t size = buf_len;
    uint64_t key = 0;
    uint64_t desc_size = 0;
    uint32_t desc_ver = 0;
    uint64_t status = 1u;
    if (fn_addr != 0 && buf_addr != 0) {
        EfiGetMemoryMapFn fn = (EfiGetMemoryMapFn)(uintptr_t)fn_addr;
        status = fn(&size, (void *)(uintptr_t)buf_addr, &key, &desc_size, &desc_ver);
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

static uint8_t g_boot_mmap_buf[32768] __attribute__((aligned(16)));

uint64_t hal_get_boot_mmap_buffer(void) {
    return (uint64_t)(uintptr_t)&g_boot_mmap_buf[0];
}

uint64_t hal_get_boot_mmap_capacity(void) {
    return (uint64_t)sizeof(g_boot_mmap_buf);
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

static uint8_t g_ap_stacks[4][4096] __attribute__((aligned(16)));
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
    g_ap_apic_id = (uint64_t)((regs.ebx >> 24) & 0xFFu);
    __sync_synchronize();
    __sync_fetch_and_add(&g_smp_online_count, 1u);

    __asm__ volatile("sti" : : : "memory");
    for (;;) {
        __asm__ volatile("hlt" : : : "memory");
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
    memset((void *)g_ap_work_arg, 0, sizeof(g_ap_work_arg));
    memset((void *)g_ap_work_out, 0, sizeof(g_ap_work_out));

    /* AP trampoline GDT uses selector 0x18 for 64-bit code segment. */
    for (uint32_t v = 0; v < 256u; v++) {
        ap_idt_set_gate((uint8_t)v, (uint64_t)(uintptr_t)&hal_isr_ap_noop, 0x18u, 0x8Eu);
    }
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
