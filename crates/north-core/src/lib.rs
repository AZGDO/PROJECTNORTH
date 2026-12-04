// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared target-independent NT primitives.
//!
//! This crate intentionally starts small. ABI layout and behavioral semantics
//! must be linked to specification IDs as implementation grows.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

/// Windows NTSTATUS value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
pub struct NtStatus(pub u32);

impl NtStatus {
    pub const SUCCESS: Self = Self(0x0000_0000);
    pub const INVALID_PARAMETER: Self = Self(0xC000_000D);
    pub const ACCESS_VIOLATION: Self = Self(0xC000_0005);
    pub const INVALID_HANDLE: Self = Self(0xC000_0008);
    pub const OBJECT_NAME_NOT_FOUND: Self = Self(0xC000_0034);
    pub const OBJECT_TYPE_MISMATCH: Self = Self(0xC000_0024);
    pub const UNSUCCESSFUL: Self = Self(0xC000_0001);

    #[must_use]
    pub const fn severity(self) -> u32 {
        self.0 >> 30
    }

    #[must_use]
    pub const fn is_success(self) -> bool {
        (self.0 as i32) >= 0
    }
}

/// Boolean representation used by many NT ABIs.
pub type NtBoolean = u8;
pub type NtHandle = usize;
pub type NtAccessMask = u32;
pub type NtLargeInteger = i64;

/// Object attributes as passed across NT native interfaces.
///
/// The layout assertion covers x86-64 Windows ABI expectations for the fields
/// represented here. Pointer-sized fields use `usize` until the final ABI crate
/// replaces them with exact serialized forms.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ObjectAttributes {
    pub length: u32,
    pub root_directory: usize,
    pub object_name: usize,
    pub attributes: u32,
    pub security_descriptor: usize,
    pub security_quality_of_service: usize,
}

const _: () = assert!(core::mem::size_of::<ObjectAttributes>() == 48);

/// Compile-time target feature facts for the initial compatibility profile.
pub mod target {
    pub const ARCH_X86_64: bool = true;
    pub const INITIAL_WINDOWS_TARGET: &str = "windows-11-24h2-server-2025-x64";
    pub const ROLLING_WINDOWS_TARGET: &str = "windows-11-25h2-x64";
}

#[cfg(test)]
mod tests {
    use super::NtStatus;

    #[test]
    fn status_classification() {
        assert!(NtStatus::SUCCESS.is_success());
        assert!(!NtStatus::INVALID_PARAMETER.is_success());
        assert_eq!(NtStatus::INVALID_PARAMETER.severity(), 3);
    }
}
