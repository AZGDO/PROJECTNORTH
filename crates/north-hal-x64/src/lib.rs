// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86-64 hardware abstraction nucleus.
//!
//! Only data contracts live here initially. Interrupt, paging, timer, and SMP
//! implementation must be added behind small audited unsafe modules.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

/// x86-64 architectural feature relevant to kernel policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum X64Feature {
    Apic,
    X2Apic,
    TscDeadline,
    InvariantTsc,
    Pcid,
    Invpcid,
    Nx,
    Smep,
    Smap,
    Xsave,
    Avx,
    Avx2,
    Avx512,
}

/// IRQL values use the NT numeric ordering. This is an architecture-facing
/// representation, not yet a complete implementation of NT dispatch semantics.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
pub struct Irql(pub u8);

impl Irql {
    pub const PASSIVE: Self = Self(0);
    pub const APC: Self = Self(1);
    pub const DISPATCH: Self = Self(2);
    pub const DEVICE_INTERRUPT_BASE: Self = Self(3);
    pub const CLOCK: Self = Self(13);
    pub const IPI: Self = Self(14);
    pub const HIGH: Self = Self(15);
}

/// Memory-map entry passed from the boot environment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootMemoryDescriptor {
    pub physical_start: u64,
    pub page_count: u64,
    pub kind: BootMemoryKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootMemoryKind {
    Usable,
    Reserved,
    AcpiReclaim,
    AcpiNvs,
    Mmio,
    KernelImage,
    BootServices,
    LoaderData,
    Bad,
}

#[cfg(test)]
mod tests {
    use super::Irql;

    #[test]
    fn irql_ordering() {
        assert!(Irql::PASSIVE < Irql::APC);
        assert!(Irql::APC < Irql::DISPATCH);
        assert!(Irql::DISPATCH < Irql::CLOCK);
        assert!(Irql::CLOCK < Irql::IPI);
        assert!(Irql::IPI < Irql::HIGH);
    }
}
