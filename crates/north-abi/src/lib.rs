// SPDX-License-Identifier: MIT OR Apache-2.0
//! Versioned NT ABI metadata.
//!
//! Generated inventory data will live beside these types. Do not hard-code
//! syscall behavior here unless it is tied to a target-versioned spec.

#![no_std]

pub mod object_abi;
pub mod pe;
pub mod syscall_inventory;

/// Compatibility state mirrored by machine-readable matrices.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum CompatibilityState {
    Missing,
    Specified,
    Partial,
    Implemented,
    BlackBoxPass,
    DriverPass,
    ParityClaimed,
    VersionedOut,
    NotApplicable,
}

/// Manager responsible for a syscall or kernel export.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Manager {
    Alpc,
    Cache,
    Configuration,
    Debug,
    Executive,
    Io,
    Kernel,
    Memory,
    Object,
    Power,
    Process,
    Security,
    Transaction,
    Trace,
    Other,
}

/// Metadata for one syscall table entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct SyscallMetadata {
    pub name: &'static str,
    pub manager: Manager,
    pub parameter_count: u8,
    pub target_versions: &'static [&'static str],
    pub state: CompatibilityState,
}

/// External inventory fact, not implementation status: the current referenced
/// x64 NT table has 489 entries for Server 2025 / Windows 11 25H2.
pub const EXTERNAL_NT_SYSCALL_COUNT_SERVER2025_WIN11_25H2: usize = 489;

/// win32k is explicitly outside the initial ntoskrnl compatibility scope.
pub const EXTERNAL_WIN32K_SYSCALL_COUNT_SERVER2025: usize = 1480;
pub const EXTERNAL_WIN32K_SYSCALL_COUNT_WIN11_25H2: usize = 1485;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn external_counts_are_recorded() {
        assert_eq!(EXTERNAL_NT_SYSCALL_COUNT_SERVER2025_WIN11_25H2, 489);
        assert_eq!(EXTERNAL_WIN32K_SYSCALL_COUNT_SERVER2025, 1480);
        assert_eq!(EXTERNAL_WIN32K_SYSCALL_COUNT_WIN11_25H2, 1485);
    }
}
