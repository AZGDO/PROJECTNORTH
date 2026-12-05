// SPDX-License-Identifier: MIT OR Apache-2.0
//! PROJECTNORTH kernel composition root.
//!
//! This crate currently defines initialization milestones only. Real CPU entry,
//! memory management, scheduling, object management, driver loading, and syscall
//! dispatch are roadmap items with explicit compatibility gates.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod image_hardware;
pub mod kernel_thread;
pub mod preemptive;

use north_hal_x64::BootMemoryDescriptor;
use north_mm::memory_map_stats;

/// Initial target string shared with inventory and documentation tooling.
pub const INITIAL_WINDOWS_TARGET: &str = north_core::target::INITIAL_WINDOWS_TARGET;

/// External syscall inventory fact used by coverage scaffolding.
pub const EXTERNAL_NT_SYSCALL_COUNT: usize =
    north_abi::EXTERNAL_NT_SYSCALL_COUNT_SERVER2025_WIN11_25H2;

/// Versioned handoff from the North boot loader.
///
/// This is an internal PROJECTNORTH ABI. It is not intended to replicate the
/// private Microsoft winload-to-ntoskrnl handoff unless a future targeted
/// compatibility specification explicitly requires that.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootHandoff {
    pub magic: u64,
    pub abi_version: u32,
    pub flags: u32,
    pub memory_descriptors: *const BootMemoryDescriptor,
    pub memory_descriptor_count: usize,
    pub acpi_rsdp_physical: u64,
    pub serial_port: u16,
    pub reserved: [u64; 10],
}

pub const BOOT_HANDOFF_MAGIC: u64 = u64::from_le_bytes(*b"NORTH_BK");
pub const BOOT_HANDOFF_ABI_VERSION: u32 = 1;

const _: () = assert!(core::mem::size_of::<BootHandoff>() == 128);
const _: () = assert!(core::mem::offset_of!(BootHandoff, memory_descriptors) == 16);
const _: () = assert!(core::mem::offset_of!(BootHandoff, memory_descriptor_count) == 24);
const _: () = assert!(core::mem::offset_of!(BootHandoff, acpi_rsdp_physical) == 32);
const _: () = assert!(core::mem::offset_of!(BootHandoff, serial_port) == 40);
const _: () = assert!(core::mem::offset_of!(BootHandoff, reserved) == 48);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BootHandoffError {
    BadMagic,
    UnsupportedAbiVersion,
    NullMemoryMap,
    MisalignedMemoryMap,
    NoUsableMemory,
}

/// Kernel initialization phase checkpoints used by early serial diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum InitPhase {
    HandoffValidated,
    DebugOutputReady,
    CpuNucleusReady,
    PhysicalMemoryReady,
    VirtualMemoryReady,
    SchedulerReady,
    ExecutiveReady,
    ObjectManagerReady,
    ProcessManagerReady,
    IoManagerReady,
    BootDriversReady,
    InitialProcessReady,
}

/// Validate only fields that can be checked without dereferencing memory.
#[must_use]
pub fn validate_boot_handoff_static(handoff: &BootHandoff) -> bool {
    handoff.magic == BOOT_HANDOFF_MAGIC
        && handoff.abi_version == BOOT_HANDOFF_ABI_VERSION
        && (handoff.memory_descriptor_count == 0 || !handoff.memory_descriptors.is_null())
}

fn static_error(handoff: &BootHandoff) -> Option<BootHandoffError> {
    if handoff.magic != BOOT_HANDOFF_MAGIC {
        return Some(BootHandoffError::BadMagic);
    }
    if handoff.abi_version != BOOT_HANDOFF_ABI_VERSION {
        return Some(BootHandoffError::UnsupportedAbiVersion);
    }
    if handoff.memory_descriptor_count != 0 && handoff.memory_descriptors.is_null() {
        return Some(BootHandoffError::NullMemoryMap);
    }
    None
}

/// Borrow the boot memory descriptor slice after validating handoff metadata.
///
/// # Safety
/// The caller must establish that the handoff and descriptor memory remain
/// valid and immutable for the returned lifetime. This routine validates only
/// metadata; it cannot prove that a malicious or corrupt boot loader supplied
/// a dereferenceable pointer.
pub unsafe fn boot_memory_descriptors(
    handoff: &BootHandoff,
) -> Result<&[BootMemoryDescriptor], BootHandoffError> {
    if let Some(error) = static_error(handoff) {
        return Err(error);
    }
    if handoff.memory_descriptor_count == 0 {
        return Ok(&[]);
    }
    if (handoff.memory_descriptors as usize) % core::mem::align_of::<BootMemoryDescriptor>() != 0 {
        return Err(BootHandoffError::MisalignedMemoryMap);
    }
    let descriptors = unsafe {
        core::slice::from_raw_parts(handoff.memory_descriptors, handoff.memory_descriptor_count)
    };
    if memory_map_stats(descriptors).is_none() {
        return Err(BootHandoffError::NoUsableMemory);
    }
    Ok(descriptors)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_handoff_validation() {
        let handoff = BootHandoff {
            magic: BOOT_HANDOFF_MAGIC,
            abi_version: BOOT_HANDOFF_ABI_VERSION,
            flags: 0,
            memory_descriptors: core::ptr::null(),
            memory_descriptor_count: 0,
            acpi_rsdp_physical: 0,
            serial_port: 0x3f8,
            reserved: [0; 10],
        };
        assert!(validate_boot_handoff_static(&handoff));
    }

    fn descriptor(
        start: u64,
        pages: u64,
        kind: north_hal_x64::BootMemoryKind,
    ) -> BootMemoryDescriptor {
        BootMemoryDescriptor {
            physical_start: start,
            page_count: pages,
            kind,
        }
    }

    fn handoff(memory_descriptors: *const BootMemoryDescriptor, count: usize) -> BootHandoff {
        BootHandoff {
            magic: BOOT_HANDOFF_MAGIC,
            abi_version: BOOT_HANDOFF_ABI_VERSION,
            flags: 0,
            memory_descriptors,
            memory_descriptor_count: count,
            acpi_rsdp_physical: 0,
            serial_port: 0x3f8,
            reserved: [0; 10],
        }
    }

    #[test]
    fn boot_memory_descriptors_are_borrowed_after_validation() {
        let descriptors = [
            descriptor(0x1000, 2, north_hal_x64::BootMemoryKind::Usable),
            descriptor(0x3000, 2, north_hal_x64::BootMemoryKind::Reserved),
        ];
        let handoff = handoff(descriptors.as_ptr(), descriptors.len());
        let borrowed = unsafe { boot_memory_descriptors(&handoff) }.unwrap();
        assert_eq!(borrowed, descriptors);
    }

    #[test]
    fn boot_memory_descriptors_reject_invalid_inputs() {
        let usable = [descriptor(0x1000, 2, north_hal_x64::BootMemoryKind::Usable)];
        let reserved = [descriptor(
            0x1000,
            2,
            north_hal_x64::BootMemoryKind::Reserved,
        )];

        let mut bad_magic = handoff(usable.as_ptr(), usable.len());
        bad_magic.magic = 0;
        assert_eq!(
            unsafe { boot_memory_descriptors(&bad_magic) },
            Err(BootHandoffError::BadMagic)
        );

        let null_map = handoff(core::ptr::null(), 1);
        assert_eq!(
            unsafe { boot_memory_descriptors(&null_map) },
            Err(BootHandoffError::NullMemoryMap)
        );

        let misaligned = handoff(
            (usable.as_ptr() as usize + 1) as *const BootMemoryDescriptor,
            1,
        );
        assert_eq!(
            unsafe { boot_memory_descriptors(&misaligned) },
            Err(BootHandoffError::MisalignedMemoryMap)
        );

        let unusable = handoff(reserved.as_ptr(), reserved.len());
        assert_eq!(
            unsafe { boot_memory_descriptors(&unusable) },
            Err(BootHandoffError::NoUsableMemory)
        );
    }
}
