// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86-64 CPU control-table construction and loading.
//!
//! These tables are internal PROJECTNORTH CPU state, not a Windows loader ABI.
//! The bit layouts are architectural x86-64 facts.

use core::mem::size_of;

pub const KERNEL_CODE_SELECTOR: u16 = 0x08;
pub const KERNEL_DATA_SELECTOR: u16 = 0x10;
pub const TSS_SELECTOR: u16 = 0x18;
pub const SYSRET_BASE_SELECTOR: u16 = 0x28;
pub const USER_DATA_SELECTOR: u16 = 0x30;
pub const USER_CODE_SELECTOR: u16 = 0x38;
pub const KERNEL_GDT_ENTRIES: usize = 8;
pub const IDT_VECTORS: usize = 256;

const SEGMENT_TYPE_CODE: u8 = 0x10 | 0x2 | 0x8;
const SEGMENT_TYPE_DATA: u8 = 0x10 | 0x2;
const SEGMENT_TYPE_TSS64_AVAILABLE: u8 = 0x9;

const fn segment_descriptor(
    base: u32,
    limit: u32,
    segment_type: u8,
    ring: u8,
    granularity: bool,
    segment_mode: u8,
    long_mode: bool,
) -> u64 {
    let mut limit = limit;
    let mut granular = granularity;
    if limit >= 0x10_0000 {
        limit >>= 12;
        granular = true;
    }

    let mut entry = 0u64;
    entry |= (limit & 0xffff) as u64;
    entry |= ((base & 0xffff) as u64) << 16;
    entry |= (((base >> 16) & 0xff) as u64) << 32;
    entry |= ((segment_type & 0x1f) as u64) << 40;
    entry |= ((ring & 3) as u64) << 45;
    if segment_type != 0 {
        entry |= 1 << 47;
    }
    entry |= (((limit >> 16) & 0xf) as u64) << 48;
    entry |= ((segment_mode & 1) as u64) << 52;
    if long_mode {
        entry |= 1 << 53;
    }
    if segment_mode & 2 != 0 {
        entry |= 1 << 54;
    }
    if granular {
        entry |= 1 << 55;
    }
    entry |= (((base >> 24) & 0xff) as u64) << 56;
    entry
}

/// Hardware x86-64 task-state segment.
///
/// The hardware layout places unaligned 64-bit fields after a four-byte
/// reserved field, so this type is byte-backed to make the exact layout
/// impossible to misuse as a normally aligned Rust struct.
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct TaskStateSegment {
    bytes: [u8; 104],
}

impl TaskStateSegment {
    /// Create a zeroed TSS whose I/O-permission bitmap base points just beyond
    /// the architectural structure, disabling the bitmap.
    #[must_use]
    pub const fn new() -> Self {
        let mut bytes = [0u8; 104];
        bytes[0x66] = 104;
        Self { bytes }
    }

    fn write_u64(&mut self, offset: usize, value: u64) {
        self.bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    pub fn set_rsp0(&mut self, value: u64) {
        self.write_u64(0x04, value);
    }

    pub fn set_ist(&mut self, index: usize, value: u64) {
        assert!((1..=7).contains(&index));
        self.write_u64(0x24 + (index - 1) * 8, value);
    }

    #[must_use]
    pub fn byte(&self, offset: usize) -> u8 {
        self.bytes[offset]
    }
}

impl Default for TaskStateSegment {
    fn default() -> Self {
        Self::new()
    }
}

const _: () = assert!(size_of::<TaskStateSegment>() == 104);
const _: () = assert!(core::mem::offset_of!(TaskStateSegment, bytes) == 0);

/// Construct a 64-bit TSS descriptor split into low/high architectural words.
#[must_use]
pub const fn tss64_descriptor(base: u64, limit: u32) -> (u64, u64) {
    (
        segment_descriptor(
            base as u32,
            limit,
            SEGMENT_TYPE_TSS64_AVAILABLE,
            0,
            false,
            0,
            false,
        ),
        base >> 32,
    )
}

/// Initialize the PROJECTNORTH GDT: null, 64-bit kernel code/data, a two-word
/// TSS descriptor, an unused SYSRET arithmetic base slot, and user data/code.
/// The user ordering is architectural: SYSRET derives SS from `SYSRET_BASE + 8`
/// and CS from `SYSRET_BASE + 16`.
pub fn initialize_kernel_gdt(gdt: &mut [u64; KERNEL_GDT_ENTRIES], tss: &TaskStateSegment) {
    gdt[0] = 0;
    gdt[usize::from(KERNEL_CODE_SELECTOR / 8)] =
        segment_descriptor(0, 0, SEGMENT_TYPE_CODE, 0, false, 0, true);
    gdt[usize::from(KERNEL_DATA_SELECTOR / 8)] =
        segment_descriptor(0, 0, SEGMENT_TYPE_DATA, 0, false, 0, true);

    let tss_base = core::ptr::from_ref(tss) as u64;
    let (low, high) = tss64_descriptor(tss_base, size_of::<TaskStateSegment>() as u32 - 1);
    let tss_index = usize::from(TSS_SELECTOR / 8);
    gdt[tss_index] = low;
    gdt[tss_index + 1] = high;
    gdt[usize::from(SYSRET_BASE_SELECTOR / 8)] = 0;
    gdt[usize::from(USER_DATA_SELECTOR / 8)] =
        segment_descriptor(0, 0, SEGMENT_TYPE_DATA, 3, false, 0, false);
    gdt[usize::from(USER_CODE_SELECTOR / 8)] =
        segment_descriptor(0, 0, SEGMENT_TYPE_CODE, 3, false, 0, true);
}

/// x86-64 interrupt/trap gate descriptor.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct InterruptGateDescriptor {
    pub offset_low: u16,
    pub selector: u16,
    pub ist: u8,
    pub type_attributes: u8,
    pub offset_middle: u16,
    pub offset_high: u32,
    pub zero: u32,
}

impl InterruptGateDescriptor {
    pub const INTERRUPT_GATE: u8 = 0x0e;
    pub const TRAP_GATE: u8 = 0x0f;

    /// Construct an interrupt or trap gate. `ist` must be 0..=7 and `dpl` 0..=3.
    #[must_use]
    pub const fn new(
        handler: u64,
        selector: u16,
        ist: u8,
        dpl: u8,
        gate_type: u8,
        present: bool,
    ) -> Self {
        assert!(ist <= 7);
        assert!(dpl <= 3);
        assert!(gate_type == Self::INTERRUPT_GATE || gate_type == Self::TRAP_GATE);
        Self {
            offset_low: handler as u16,
            selector,
            ist: ist & 7,
            type_attributes: ((present as u8) << 7) | (dpl << 5) | gate_type,
            offset_middle: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            zero: 0,
        }
    }
}

const _: () = assert!(size_of::<InterruptGateDescriptor>() == 16);
const _: () = assert!(core::mem::offset_of!(InterruptGateDescriptor, offset_low) == 0);
const _: () = assert!(core::mem::offset_of!(InterruptGateDescriptor, selector) == 2);
const _: () = assert!(core::mem::offset_of!(InterruptGateDescriptor, ist) == 4);
const _: () = assert!(core::mem::offset_of!(InterruptGateDescriptor, type_attributes) == 5);
const _: () = assert!(core::mem::offset_of!(InterruptGateDescriptor, offset_middle) == 6);
const _: () = assert!(core::mem::offset_of!(InterruptGateDescriptor, offset_high) == 8);
const _: () = assert!(core::mem::offset_of!(InterruptGateDescriptor, zero) == 12);

/// Install one gate in a full architectural IDT.
pub fn install_idt_gate(
    idt: &mut [InterruptGateDescriptor; IDT_VECTORS],
    vector: u8,
    gate: InterruptGateDescriptor,
) {
    idt[usize::from(vector)] = gate;
}

/// x86-64 LGDT/LIDT table descriptor.
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TableDescriptor {
    pub limit: u16,
    pub base: u64,
}

const _: () = assert!(size_of::<TableDescriptor>() == 10);

/// Load the PROJECTNORTH ring-zero GDT, activate its TSS, and reload selectors.
///
/// # Safety
/// The caller must be executing in ring zero on an x86-64 processor. `gdt` and
/// the TSS it references must remain valid for as long as the table is active,
/// and no other CPU may depend on the old table state. Interrupt-safe kernel
/// entry state must already be established or interrupts must be disabled.
#[cfg(target_arch = "x86_64")]
pub unsafe fn load_kernel_gdt(gdt: &[u64; KERNEL_GDT_ENTRIES]) {
    let descriptor = TableDescriptor {
        limit: (size_of::<u64>() * KERNEL_GDT_ENTRIES - 1) as u16,
        base: core::ptr::from_ref(gdt) as u64,
    };
    unsafe {
        core::arch::asm!(
            "lgdt [{0}]",
            "mov ax, 0x18",
            "ltr ax",
            "push 0x08",
            "lea rax, [rip + 2f]",
            "push rax",
            "retfq",
            "2:",
            "mov ax, 0x10",
            "mov ss, ax",
            "mov ds, ax",
            "mov es, ax",
            in(reg) &descriptor,
            out("rax") _,
        );
    }
}

/// Load a full architectural IDT.
///
/// # Safety
/// The caller must be executing in ring zero. `idt` must contain valid gates
/// for every exception/interrupt that can be delivered and must remain valid
/// while the IDT is active. Interrupts should normally be disabled while the
/// table is replaced.
#[cfg(target_arch = "x86_64")]
pub unsafe fn load_idt(idt: &[InterruptGateDescriptor; IDT_VECTORS]) {
    let descriptor = TableDescriptor {
        limit: (size_of::<InterruptGateDescriptor>() * IDT_VECTORS - 1) as u16,
        base: core::ptr::from_ref(idt) as u64,
    };
    unsafe { core::arch::asm!("lidt [{0}]", in(reg) &descriptor, options(nostack)) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tss_hardware_layout_is_exact() {
        let tss = TaskStateSegment::new();
        assert_eq!(size_of::<TaskStateSegment>(), 104);
        assert_eq!(tss.byte(0x66), 104);
        assert_eq!(tss.byte(0x67), 0);
    }

    #[test]
    fn tss_setters_use_hardware_offsets() {
        let mut tss = TaskStateSegment::new();
        tss.set_rsp0(0x1122_3344_5566_7788);
        tss.set_ist(1, 0xaabb_ccdd_eeff_0011);
        assert_eq!(
            &tss.bytes[0x04..0x0c],
            &0x1122_3344_5566_7788u64.to_le_bytes()
        );
        assert_eq!(
            &tss.bytes[0x24..0x2c],
            &0xaabb_ccdd_eeff_0011u64.to_le_bytes()
        );
    }

    #[test]
    fn gdt_contains_expected_selectors() {
        assert_eq!(KERNEL_CODE_SELECTOR, 0x08);
        assert_eq!(KERNEL_DATA_SELECTOR, 0x10);
        assert_eq!(TSS_SELECTOR, 0x18);
        assert_eq!(KERNEL_GDT_ENTRIES, 8);
        assert_eq!(SYSRET_BASE_SELECTOR + 8, USER_DATA_SELECTOR);
        assert_eq!(SYSRET_BASE_SELECTOR + 16, USER_CODE_SELECTOR);

        let tss = TaskStateSegment::new();
        let mut gdt = [0u64; KERNEL_GDT_ENTRIES];
        initialize_kernel_gdt(&mut gdt, &tss);

        assert_eq!(gdt[0], 0);
        assert_eq!((gdt[1] >> 40) & 0x1f, u64::from(SEGMENT_TYPE_CODE));
        assert_eq!((gdt[1] >> 53) & 1, 1);
        assert_eq!((gdt[2] >> 40) & 0x1f, u64::from(SEGMENT_TYPE_DATA));
        assert_eq!(
            (gdt[3] >> 40) & 0x1f,
            u64::from(SEGMENT_TYPE_TSS64_AVAILABLE)
        );
        assert_eq!(
            gdt[3] & 0xffff,
            u64::from(size_of::<TaskStateSegment>() as u32 - 1)
        );
        assert_eq!(gdt[4], core::ptr::from_ref(&tss) as u64 >> 32);
        assert_eq!(gdt[5], 0);
        assert_eq!((gdt[6] >> 45) & 3, 3);
        assert_eq!((gdt[6] >> 40) & 0x1f, u64::from(SEGMENT_TYPE_DATA));
        assert_eq!((gdt[7] >> 45) & 3, 3);
        assert_eq!((gdt[7] >> 40) & 0x1f, u64::from(SEGMENT_TYPE_CODE));
        assert_eq!((gdt[7] >> 53) & 1, 1);
    }

    #[test]
    fn interrupt_gate_layout_matches_architecture() {
        let gate = InterruptGateDescriptor::new(
            0x1122_3344_5566_7788,
            KERNEL_CODE_SELECTOR,
            2,
            0,
            InterruptGateDescriptor::INTERRUPT_GATE,
            true,
        );
        assert_eq!(gate.offset_low, 0x7788);
        assert_eq!(gate.selector, KERNEL_CODE_SELECTOR);
        assert_eq!(gate.ist, 2);
        assert_eq!(gate.type_attributes, 0x8e);
        assert_eq!(gate.offset_middle, 0x5566);
        assert_eq!(gate.offset_high, 0x1122_3344);
        assert_eq!(gate.zero, 0);
    }

    #[test]
    fn table_descriptor_layout_is_exact() {
        let descriptor = TableDescriptor {
            limit: 0x1234,
            base: 0x1122_3344_5566_7788,
        };
        let bytes = core::ptr::from_ref(&descriptor).cast::<u8>();
        unsafe {
            assert_eq!(core::ptr::read_unaligned(bytes), 0x34);
            assert_eq!(core::ptr::read_unaligned(bytes.add(1)), 0x12);
            assert_eq!(core::ptr::read_unaligned(bytes.add(2)), 0x88);
        }
    }
}
