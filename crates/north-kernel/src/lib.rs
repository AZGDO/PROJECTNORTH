// SPDX-License-Identifier: MIT OR Apache-2.0
//! PROJECTNORTH kernel composition root.
//!
//! This crate currently defines initialization milestones only. Real CPU entry,
//! memory management, scheduling, object management, driver loading, and syscall
//! dispatch are roadmap items with explicit compatibility gates.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

use north_hal_x64::BootMemoryDescriptor;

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
}
