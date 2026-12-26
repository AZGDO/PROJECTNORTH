/* SPDX-License-Identifier: MIT OR Apache-2.0 */
/* Shared Wave 3 ABI definitions between flex_native_rt.c (linked into drop-in
 * ntoskrnl_blood.exe) and PROJECTNORTH's Ring-0 KASLR drop-in PE loader.
 */
#ifndef PROJECTNORTH_FLEX_NATIVE_RT_H
#define PROJECTNORTH_FLEX_NATIVE_RT_H

#include <stdint.h>
#include <stddef.h>

/* Optional Ring-0 Phase-0 hardware-register hook table.
 * NULL during real Windows/winload.efi boot (0 overhead raw hardware execution).
 * Installed temporarily by PROJECTNORTH's KVM harness only during isolated
 * Phase-0 KiInitializeBootStructures verification at KASLR base.
 */
typedef struct FlexNativeP0Hooks {
    uint64_t (*rdmsr)(uint32_t msr);
    void     (*wrmsr)(uint32_t msr, uint64_t val);
    uint64_t (*read_cr)(uint32_t idx);
    void     (*write_cr)(uint32_t idx, uint64_t val);
    uint32_t (*cpuid_reg)(uint32_t leaf, uint32_t subleaf, uint32_t reg);
    void     (*cli)(void);
    void     (*sti)(void);
    uint32_t (*port_in)(uint16_t port, uint8_t width);
    void     (*port_out)(uint16_t port, uint32_t val, uint8_t width);
    void     (*lgdt)(uint64_t addr);
    void     (*lidt)(uint64_t addr);
    void     (*invlpg)(uint64_t addr);
    void     (*swapgs)(void);
} FlexNativeP0Hooks;

/* Stack-local out-param for IRQ/SMP-reentrant lock cmpxchg16b. */
typedef struct FlexNativeC16bOut {
    uint64_t old_lo;
    uint64_t old_hi;
} FlexNativeC16bOut;

/* 64-byte read-only .bmeta metadata section emitted by scripts/flex_pe_link.py
 * (keeps original Win11 .edata 3,390 exports 100% untouched).
 */
#define FLEX_BMETA_MAGIC 0x444C424Eu /* "NBLD" */

typedef struct FlexDropinBmeta {
    uint32_t magic;
    uint32_t version;
    uint32_t blood_funcs_count;
    uint32_t rva_g_flex_image_base;
    uint32_t rva_g_flex_native_trap_count;
    uint32_t rva_g_flex_native_last_trap_kind;
    uint32_t rva_g_flex_native_p0_hooks;
    uint32_t rva_btext;
    uint32_t btext_size;
    uint32_t rva_first_blood_fn;
    uint32_t rva_ki_init_boot_structs;
    uint32_t reserved[5];
} FlexDropinBmeta;

/* Standalone CPU flags read helper for `pushfq` lowering in `--native-x64`. */
uint64_t hal_read_rflags(void);

#endif /* PROJECTNORTH_FLEX_NATIVE_RT_H */
