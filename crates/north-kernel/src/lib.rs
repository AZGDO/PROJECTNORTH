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
    DescriptorOutOfRange,
    OverlappingUsableMemory,
}

/// Validated, normalized snapshot of a boot memory map.
///
/// Descriptor order is not semantic: consumers must not assume the map is
/// sorted by address, and this snapshot does not sort it. Each descriptor is
/// checked for page-count overflow and address-space overflow, and usable
/// ranges must not overlap (overlap is an error, not silently merged).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BootMemorySnapshot<const N: usize> {
    descriptors: [BootMemoryDescriptor; N],
    len: usize,
}

impl<const N: usize> BootMemorySnapshot<N> {
    #[must_use]
    pub fn from_descriptors(
        descriptors: &[BootMemoryDescriptor],
    ) -> Result<Self, BootHandoffError> {
        if descriptors.len() > N {
            return Err(BootHandoffError::NoUsableMemory);
        }
        let mut snapshot = Self {
            descriptors: [BootMemoryDescriptor {
                physical_start: 0,
                page_count: 0,
                kind: north_hal_x64::BootMemoryKind::Reserved,
            }; N],
            len: descriptors.len(),
        };
        snapshot.descriptors[..descriptors.len()].copy_from_slice(descriptors);
        validate_memory_descriptors(&snapshot.descriptors[..snapshot.len])?;
        Ok(snapshot)
    }

    #[must_use]
    pub fn descriptors(&self) -> &[BootMemoryDescriptor] {
        &self.descriptors[..self.len]
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

/// Validate a memory descriptor list without dereferencing anything: every
/// descriptor's byte range must fit in the address space, and usable ranges
/// must be pairwise disjoint.
pub fn validate_memory_descriptors(
    descriptors: &[BootMemoryDescriptor],
) -> Result<(), BootHandoffError> {
    for (index, descriptor) in descriptors.iter().enumerate() {
        let Some(byte_len) = descriptor.page_count.checked_mul(north_mm::PAGE_SIZE) else {
            return Err(BootHandoffError::DescriptorOutOfRange);
        };
        if descriptor.physical_start.checked_add(byte_len).is_none() {
            return Err(BootHandoffError::DescriptorOutOfRange);
        }
        if descriptor.kind == north_hal_x64::BootMemoryKind::Usable {
            let end = descriptor.physical_start + byte_len;
            for other in &descriptors[..index] {
                if other.kind != north_hal_x64::BootMemoryKind::Usable {
                    continue;
                }
                let other_end = other.physical_start + other.page_count * north_mm::PAGE_SIZE;
                if descriptor.physical_start < other_end && end > other.physical_start {
                    return Err(BootHandoffError::OverlappingUsableMemory);
                }
            }
        }
    }
    Ok(())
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
    validate_memory_descriptors(descriptors)?;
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

    #[test]
    fn empty_memory_map_is_structurally_valid_but_unusable() {
        // Zero descriptors is a valid (empty) borrow; the boot path rejects
        // it later because memory_map_stats finds no usable frames.
        assert_eq!(
            unsafe { boot_memory_descriptors(&handoff(core::ptr::null(), 0)) },
            Ok(&[] as &[BootMemoryDescriptor])
        );
        assert!(memory_map_stats(&[]).is_none());
        assert_eq!(validate_memory_descriptors(&[]), Ok(()));
        let snapshot = BootMemorySnapshot::<4>::from_descriptors(&[]).unwrap();
        assert!(snapshot.is_empty());
        assert_eq!(snapshot.len(), 0);
    }

    #[test]
    fn descriptor_order_is_not_assumed() {
        // Same map, usable entry first vs last: identical statistics.
        let forward = [
            descriptor(0x1000, 2, north_hal_x64::BootMemoryKind::Usable),
            descriptor(0x3000, 2, north_hal_x64::BootMemoryKind::Reserved),
            descriptor(0x9000, 4, north_hal_x64::BootMemoryKind::Usable),
        ];
        let mut reversed = forward;
        reversed.reverse();
        let a = memory_map_stats(&forward).unwrap();
        let b = memory_map_stats(&reversed).unwrap();
        assert_eq!(a.usable_frames, b.usable_frames);
        assert_eq!(a.lowest_frame, b.lowest_frame);
        assert_eq!(a.highest_exclusive_frame, b.highest_exclusive_frame);
    }

    #[test]
    fn overlapping_usable_ranges_are_rejected() {
        let overlapping = [
            descriptor(0x1000, 3, north_hal_x64::BootMemoryKind::Usable),
            descriptor(0x2000, 2, north_hal_x64::BootMemoryKind::Usable),
        ];
        assert_eq!(
            unsafe { boot_memory_descriptors(&handoff(overlapping.as_ptr(), overlapping.len())) },
            Err(BootHandoffError::OverlappingUsableMemory)
        );
        assert_eq!(
            validate_memory_descriptors(&overlapping),
            Err(BootHandoffError::OverlappingUsableMemory)
        );
        // Adjacent usable ranges are fine.
        let adjacent = [
            descriptor(0x1000, 2, north_hal_x64::BootMemoryKind::Usable),
            descriptor(0x3000, 2, north_hal_x64::BootMemoryKind::Usable),
        ];
        assert_eq!(validate_memory_descriptors(&adjacent), Ok(()));
        // Overlap with a Reserved descriptor is not an overlap error: only
        // usable-vs-usable matters for this check.
        let reserved_overlap = [
            descriptor(0x1000, 2, north_hal_x64::BootMemoryKind::Usable),
            descriptor(0x1000, 2, north_hal_x64::BootMemoryKind::Reserved),
        ];
        assert_eq!(validate_memory_descriptors(&reserved_overlap), Ok(()));
    }

    #[test]
    fn out_of_range_descriptors_are_rejected() {
        // End address overflows the 64-bit space.
        let overflow = [descriptor(
            u64::MAX - 0x1000,
            2,
            north_hal_x64::BootMemoryKind::Usable,
        )];
        assert_eq!(
            validate_memory_descriptors(&overflow),
            Err(BootHandoffError::DescriptorOutOfRange)
        );
        // Page count times page size overflows.
        let huge = [descriptor(
            0x1000,
            u64::MAX / 2,
            north_hal_x64::BootMemoryKind::Reserved,
        )];
        assert_eq!(
            validate_memory_descriptors(&huge),
            Err(BootHandoffError::DescriptorOutOfRange)
        );
        assert_eq!(
            unsafe { boot_memory_descriptors(&handoff(overflow.as_ptr(), 1)) },
            Err(BootHandoffError::DescriptorOutOfRange)
        );
    }

    #[test]
    fn snapshot_round_trips_every_field_and_rejects_oversize() {
        let descriptors = [
            descriptor(0x1000, 2, north_hal_x64::BootMemoryKind::Usable),
            descriptor(0x8000, 3, north_hal_x64::BootMemoryKind::Reserved),
        ];
        let snapshot = BootMemorySnapshot::<4>::from_descriptors(&descriptors).unwrap();
        assert_eq!(snapshot.len(), 2);
        assert!(!snapshot.is_empty());
        assert_eq!(snapshot.descriptors(), &descriptors);
        for (original, copied) in descriptors.iter().zip(snapshot.descriptors()) {
            assert_eq!(original.physical_start, copied.physical_start);
            assert_eq!(original.page_count, copied.page_count);
            assert_eq!(original.kind, copied.kind);
        }
        // Capacity is enforced, not truncated.
        assert!(BootMemorySnapshot::<1>::from_descriptors(&descriptors).is_err());
        // Order is preserved exactly, unsorted.
        let mut reversed = descriptors;
        reversed.reverse();
        let reversed_snapshot = BootMemorySnapshot::<4>::from_descriptors(&reversed).unwrap();
        assert_eq!(reversed_snapshot.descriptors(), &reversed);
    }
}
