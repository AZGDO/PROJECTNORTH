// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86-64 hardware abstraction nucleus.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod context;

pub mod acpi;
pub mod apic;
pub mod cpu_local;
pub mod cpu_tables;
pub mod paging;
pub mod syscall;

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

#[cfg(target_arch = "x86_64")]
use core::arch::x86_64::__cpuid_count;

#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CpuidResult {
    pub eax: u32,
    pub ebx: u32,
    pub ecx: u32,
    pub edx: u32,
}

/// Execute CPUID. CPUID is architecturally available on all x86-64 processors.
#[cfg(target_arch = "x86_64")]
#[must_use]
pub fn cpuid(leaf: u32, subleaf: u32) -> CpuidResult {
    let result = __cpuid_count(leaf, subleaf);
    CpuidResult {
        eax: result.eax,
        ebx: result.ebx,
        ecx: result.ecx,
        edx: result.edx,
    }
}

#[cfg(target_arch = "x86_64")]
#[must_use]
pub fn feature_supported(feature: X64Feature) -> bool {
    let max_basic = cpuid(0, 0).eax;
    let basic1 = (max_basic >= 1).then(|| cpuid(1, 0));
    let basic7 = (max_basic >= 7).then(|| cpuid(7, 0));
    let max_extended = cpuid(0x8000_0000, 0).eax;
    let extended1 = (max_extended >= 0x8000_0001).then(|| cpuid(0x8000_0001, 0));
    let extended7 = (max_extended >= 0x8000_0007).then(|| cpuid(0x8000_0007, 0));
    match feature {
        X64Feature::Apic => basic1.is_some_and(|r| r.edx & (1 << 9) != 0),
        X64Feature::X2Apic => basic1.is_some_and(|r| r.ecx & (1 << 21) != 0),
        X64Feature::TscDeadline => basic1.is_some_and(|r| r.ecx & (1 << 24) != 0),
        X64Feature::InvariantTsc => extended7.is_some_and(|r| r.edx & (1 << 8) != 0),
        X64Feature::Pcid => basic1.is_some_and(|r| r.ecx & (1 << 17) != 0),
        X64Feature::Invpcid => basic7.is_some_and(|r| r.ebx & (1 << 10) != 0),
        X64Feature::Nx => extended1.is_some_and(|r| r.edx & (1 << 29) != 0),
        X64Feature::Smep => basic7.is_some_and(|r| r.ebx & (1 << 7) != 0),
        X64Feature::Smap => basic7.is_some_and(|r| r.ebx & (1 << 20) != 0),
        X64Feature::Xsave => basic1.is_some_and(|r| r.ecx & (1 << 26) != 0),
        X64Feature::Avx => basic1.is_some_and(|r| r.ecx & (1 << 28) != 0),
        X64Feature::Avx2 => basic7.is_some_and(|r| r.ebx & (1 << 5) != 0),
        X64Feature::Avx512 => basic7.is_some_and(|r| r.ebx & (1 << 16) != 0),
    }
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
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootMemoryDescriptor {
    pub physical_start: u64,
    pub page_count: u64,
    pub kind: BootMemoryKind,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootMemoryKind {
    Usable = 0,
    Reserved = 1,
    AcpiReclaim = 2,
    AcpiNvs = 3,
    Mmio = 4,
    KernelImage = 5,
    BootServices = 6,
    LoaderData = 7,
    Bad = 8,
}

const _: () = assert!(core::mem::size_of::<BootMemoryDescriptor>() == 24);
const _: () = assert!(core::mem::offset_of!(BootMemoryDescriptor, physical_start) == 0);
const _: () = assert!(core::mem::offset_of!(BootMemoryDescriptor, page_count) == 8);
const _: () = assert!(core::mem::offset_of!(BootMemoryDescriptor, kind) == 16);

/// Architectural control-register bits used by the x64 nucleus.
pub mod cr4 {
    pub const PAE: u64 = 1 << 5;
    pub const PGE: u64 = 1 << 7;
    pub const OSXSAVE: u64 = 1 << 18;
    pub const SMEP: u64 = 1 << 20;
    pub const SMAP: u64 = 1 << 21;
    pub const PCIDE: u64 = 1 << 17;
}

pub mod efer {
    pub const SCE: u64 = 1 << 0;
    pub const LME: u64 = 1 << 8;
    pub const LMA: u64 = 1 << 10;
    pub const NXE: u64 = 1 << 11;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn irql_ordering() {
        assert!(Irql::PASSIVE < Irql::APC);
        assert!(Irql::APC < Irql::DISPATCH);
        assert!(Irql::DISPATCH < Irql::CLOCK);
        assert!(Irql::CLOCK < Irql::IPI);
        assert!(Irql::IPI < Irql::HIGH);
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn cpuid_leaf_zero_has_vendor_and_limit() {
        let leaf0 = cpuid(0, 0);
        assert_ne!(leaf0.ebx, 0);
        assert_ne!(leaf0.eax, 0);
        let _ = feature_supported(X64Feature::Nx);
    }

    #[test]
    fn boot_memory_descriptor_layout_is_stable() {
        assert_eq!(core::mem::size_of::<BootMemoryDescriptor>(), 24);
        assert_eq!(BootMemoryKind::Bad as u32, 8);
    }
}
