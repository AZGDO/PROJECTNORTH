// SPDX-License-Identifier: MIT OR Apache-2.0
//! Shared target-independent NT primitives.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod contract;
pub mod dispatcher;
pub mod executive_sync;
pub mod file;
pub(crate) mod hash_index;
pub mod multiwait;
pub mod object;
pub mod object_namespace;
pub mod port;
pub mod scheduler;
pub mod security;
pub mod sync;
pub mod system_calls;
pub mod system_service;

/// Windows NTSTATUS value.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
#[repr(transparent)]
pub struct NtStatus(pub u32);

impl NtStatus {
    pub const SUCCESS: Self = Self(0x0000_0000);
    pub const WAIT_0: Self = Self(0x0000_0000);
    pub const TIMEOUT: Self = Self(0x0000_0102);
    pub const PENDING: Self = Self(0x0000_0103);
    pub const ABANDONED_WAIT_0: Self = Self(0x0000_0080);
    pub const MORE_PROCESSING_REQUIRED: Self = Self(0x0000_0016);
    pub const BUFFER_TOO_SMALL: Self = Self(0xC000_0023);
    pub const NO_TOKEN: Self = Self(0xC000_007C);
    pub const CANT_OPEN_ANONYMOUS: Self = Self(0xC000_00A6);
    pub const OBJECT_TYPE_MISMATCH: Self = Self(0xC000_0024);
    pub const OBJECT_NAME_INVALID: Self = Self(0xC000_0033);
    pub const OBJECT_NAME_NOT_FOUND: Self = Self(0xC000_0034);
    pub const NOT_FOUND: Self = Self(0xC000_0225);
    pub const OBJECT_NAME_COLLISION: Self = Self(0xC000_0035);
    pub const OBJECT_PATH_NOT_FOUND: Self = Self(0xC000_003A);
    pub const PORT_DISCONNECTED: Self = Self(0xC000_0037);
    pub const PORT_CONNECTION_REFUSED: Self = Self(0xC000_0041);
    pub const PORT_CLOSED: Self = Self(0xC000_0700);
    pub const PORT_REPLY_MESSAGE_MISMATCH: Self = Self(0xC000_0702);
    pub const REPLY_MESSAGE_MISMATCH: Self = Self(0xC000_021F);
    pub const OBJECTID_NOT_FOUND: Self = Self(0xC000_02F0);
    pub const OBJECT_PATH_SYNTAX_INVALID: Self = Self(0xC000_003B);
    pub const PIPE_NOT_AVAILABLE: Self = Self(0xC000_00AB);
    pub const INVALID_CID: Self = Self(0xC000_000B);
    pub const NO_YIELD_PERFORMED: Self = Self(0x4000_0024);
    pub const PROCESS_IN_JOB: Self = Self(0x123);
    pub const PROCESS_NOT_IN_JOB: Self = Self(0x124);
    pub const PRIVILEGE_NOT_HELD: Self = Self(0xC000_0061);
    pub const DEBUGGER_INACTIVE: Self = Self(0xC000_0353);
    pub const INVALID_PARAMETER_1: Self = Self(0xC000_00EF);
    pub const INVALID_PARAMETER_2: Self = Self(0xC000_00F0);
    pub const INVALID_PARAMETER_3: Self = Self(0xC000_00F1);
    pub const INVALID_PARAMETER_4: Self = Self(0xC000_00F2);
    pub const INVALID_PARAMETER_5: Self = Self(0xC000_00F3);
    pub const INVALID_PARAMETER_6: Self = Self(0xC000_00F4);
    pub const INVALID_PARAMETER_7: Self = Self(0xC000_00F5);
    pub const INVALID_PARAMETER_8: Self = Self(0xC000_00F6);
    pub const INVALID_PARAMETER_MIX: Self = Self(0xC000_0030);
    pub const OBJECT_PATH_SYNTAX_BAD: Self = Self(0xC000_003B);
    pub const UNSUCCESSFUL: Self = Self(0xC000_0001);
    pub const NOT_IMPLEMENTED: Self = Self(0xC000_0002);
    pub const INVALID_INFO_CLASS: Self = Self(0xC000_0003);
    pub const INFO_LENGTH_MISMATCH: Self = Self(0xC000_0004);
    pub const ACCESS_VIOLATION: Self = Self(0xC000_0005);
    pub const DATATYPE_MISALIGNMENT: Self = Self(0x8000_0002);
    pub const PARTIAL_COPY: Self = Self(0x8000_000D);
    pub const NOT_ALL_ASSIGNED: Self = Self(0x0000_0106);
    pub const LOCK_NOT_GRANTED: Self = Self(0xC000_0055);
    pub const INVALID_HANDLE: Self = Self(0xC000_0008);
    pub const INVALID_PARAMETER: Self = Self(0xC000_000D);
    pub const FILE_SYSTEM_CONTROL_REJECTED: Self = Self(0xC000_00E2);
    pub const NO_MORE_FILES: Self = Self(0x8000_0006);
    pub const NO_MEMORY: Self = Self(0xC000_0017);
    pub const CONFLICTING_ADDRESSES: Self = Self(0xC000_0018);
    pub const MEMORY_NOT_ALLOCATED: Self = Self(0xC000_00A0);
    pub const SHARING_VIOLATION: Self = Self(0xC000_0043);
    pub const MUTANT_NOT_OWNED: Self = Self(0xC000_0046);
    pub const SEMAPHORE_LIMIT_EXCEEDED: Self = Self(0xC000_0047);
    pub const FREE_VM_NOT_AT_BASE: Self = Self(0xC000_009F);
    pub const UNABLE_TO_FREE_VM: Self = Self(0xC000_001A);
    pub const NOT_COMMITTED: Self = Self(0xC000_002D);
    pub const INVALID_PAGE_PROTECTION: Self = Self(0xC000_0045);
    pub const NOT_MAPPED_VIEW: Self = Self(0xC000_0019);
    pub const INVALID_VIEW_SIZE: Self = Self(0xC000_001F);
    pub const MAPPED_ALIGNMENT: Self = Self(0xC000_0220);
    pub const NOT_SUPPORTED: Self = Self(0xC000_00BB);
    pub const ACCESS_DENIED: Self = Self(0xC000_0022);
    pub const UNKNOWN_REVISION: Self = Self(0xC000_0058);
    pub const INVALID_SECURITY_DESCR: Self = Self(0xC000_0079);
    pub const HANDLE_NOT_CLOSABLE: Self = Self(0xC000_0235);
    pub const INSUFFICIENT_RESOURCES: Self = Self(0xC000_009A);
    pub const BAD_IMPERSONATION_LEVEL: Self = Self(0xC000_00A5);
    pub const INVALID_ALIGNMENT: Self = Self(0xC000_0270);
    pub const END_OF_FILE: Self = Self(0xC000_0011);
    pub const NO_MORE_ENTRIES: Self = Self(0x8000_001A);
    pub const CANNOT_DELETE: Self = Self(0xC000_0121);

    #[must_use]
    pub const fn severity(self) -> u32 {
        self.0 >> 30
    }

    #[must_use]
    pub const fn facility(self) -> u32 {
        (self.0 >> 16) & 0xfff
    }

    #[must_use]
    pub const fn code(self) -> u16 {
        (self.0 & 0xffff) as u16
    }

    #[must_use]
    pub const fn is_customer_defined(self) -> bool {
        self.0 & 0x2000_0000 != 0
    }

    #[must_use]
    pub const fn is_success(self) -> bool {
        (self.0 as i32) >= 0
    }

    #[must_use]
    pub const fn is_informational(self) -> bool {
        self.severity() == 1
    }

    #[must_use]
    pub const fn is_warning(self) -> bool {
        self.severity() == 2
    }

    #[must_use]
    pub const fn is_error(self) -> bool {
        self.severity() == 3
    }
}

/// Boolean representation used by many NT ABIs.
pub type NtBoolean = u8;
pub type NtHandle = usize;
pub type NtAccessMask = u32;
pub type NtLargeInteger = i64;
pub type NtUnicodeChar = u16;

pub const NT_HANDLE_INVALID: NtHandle = usize::MAX;

pub mod access {
    pub const DELETE: u32 = 0x0001_0000;
    pub const READ_CONTROL: u32 = 0x0002_0000;
    pub const WRITE_DAC: u32 = 0x0004_0000;
    pub const WRITE_OWNER: u32 = 0x0008_0000;
    pub const SYNCHRONIZE: u32 = 0x0010_0000;
    pub const STANDARD_RIGHTS_REQUIRED: u32 = 0x000f_0000;
    pub const STANDARD_RIGHTS_ALL: u32 = 0x001f_0000;
    pub const SPECIFIC_RIGHTS_ALL: u32 = 0x0000_ffff;
    pub const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
    pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    pub const GENERIC_READ: u32 = 0x8000_0000;
    pub const GENERIC_WRITE: u32 = 0x4000_0000;
    pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
    pub const GENERIC_ALL: u32 = 0x1000_0000;
}

/// UTF-16 string view used by NT native interfaces.
///
/// `length` and `maximum_length` are byte counts, excluding a terminator.
/// The raw buffer representation matches the public WDK `UNICODE_STRING`
/// contract; ownership remains with the caller.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut NtUnicodeChar,
}

unsafe impl Send for UnicodeString {}
unsafe impl Sync for UnicodeString {}

impl UnicodeString {
    pub const EMPTY: Self = Self {
        length: 0,
        maximum_length: 0,
        buffer: core::ptr::null_mut(),
    };

    /// Constructs a string view from caller-owned UTF-16 storage.
    ///
    /// # Safety
    /// `buffer` must remain valid for `len` bytes for the lifetime of the use.
    /// `len` and `maximum_len` must be even, `len <= maximum_len`, and both
    /// must fit in the ABI's 16-bit byte-count fields.
    pub unsafe fn from_parts(
        buffer: *mut NtUnicodeChar,
        len: usize,
        maximum_len: usize,
    ) -> Result<Self, NtStatus> {
        if len % 2 != 0 || maximum_len % 2 != 0 || len > maximum_len {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if len > u16::MAX as usize || maximum_len > u16::MAX as usize {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if len != 0 && buffer.is_null() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(Self {
            length: len as u16,
            maximum_length: maximum_len as u16,
            buffer,
        })
    }

    #[must_use]
    pub const fn len_bytes(&self) -> usize {
        self.length as usize
    }

    #[must_use]
    pub const fn len_chars(&self) -> usize {
        self.length as usize / 2
    }

    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.length == 0
    }
}

const _: () = assert!(core::mem::size_of::<UnicodeString>() == 16);
const _: () = assert!(core::mem::align_of::<UnicodeString>() == 8);

/// Object attributes as passed across NT native interfaces.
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

pub const OBJ_INHERIT: u32 = 0x0000_0002;
pub const OBJ_PERMANENT: u32 = 0x0000_0010;
pub const OBJ_EXCLUSIVE: u32 = 0x0000_0020;
pub const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
pub const OBJ_OPENIF: u32 = 0x0000_0080;
pub const OBJ_OPENLINK: u32 = 0x0000_0100;
pub const OBJ_KERNEL_HANDLE: u32 = 0x0000_0200;
pub const OBJ_FORCE_ACCESS_CHECK: u32 = 0x0000_0400;
pub const OBJ_VALID_ATTRIBUTES: u32 = 0x0000_07f2;

impl ObjectAttributes {
    pub fn validate(&self) -> Result<(), NtStatus> {
        if self.length as usize != core::mem::size_of::<Self>() {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        if self.attributes & !OBJ_VALID_ATTRIBUTES != 0 {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        Ok(())
    }
}

const _: () = assert!(core::mem::size_of::<ObjectAttributes>() == 48);
const _: () = assert!(core::mem::offset_of!(ObjectAttributes, root_directory) == 8);
const _: () = assert!(core::mem::offset_of!(ObjectAttributes, object_name) == 16);
const _: () = assert!(core::mem::offset_of!(ObjectAttributes, security_descriptor) == 32);
const _: () = assert!(core::mem::offset_of!(ObjectAttributes, security_quality_of_service) == 40);

/// Windows file-time quantum: 100 ns.
pub const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
/// Ticks between 1601-01-01 and 1970-01-01.
pub const FILETIME_UNIX_EPOCH_OFFSET: u64 = 11_644_473_600 * FILETIME_TICKS_PER_SECOND;

#[must_use]
pub const fn unix_time_to_filetime(seconds: i64, nanoseconds: u32) -> Option<u64> {
    if nanoseconds >= 1_000_000_000 {
        return None;
    }
    let sec_ticks = (seconds as i128) * (FILETIME_TICKS_PER_SECOND as i128)
        + FILETIME_UNIX_EPOCH_OFFSET as i128;
    let sub_ticks = ((nanoseconds as u64) / 100) as i128;
    let total = sec_ticks + sub_ticks;
    if total < 0 || total > u64::MAX as i128 {
        None
    } else {
        Some(total as u64)
    }
}

#[must_use]
pub const fn filetime_to_unix_time(filetime: u64) -> (i64, u32) {
    let ticks = filetime as i128 - FILETIME_UNIX_EPOCH_OFFSET as i128;
    let seconds = ticks.div_euclid(FILETIME_TICKS_PER_SECOND as i128) as i64;
    let rem = ticks.rem_euclid(FILETIME_TICKS_PER_SECOND as i128) as u64;
    (seconds, (rem * 100) as u32)
}

/// Compile-time target feature facts for the initial compatibility profile.
pub mod target {
    pub const ARCH_X86_64: bool = true;
    pub const INITIAL_WINDOWS_TARGET: &str = "windows-11-24h2-server-2025-x64";
    pub const ROLLING_WINDOWS_TARGET: &str = "windows-11-25h2-x64";
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_classification() {
        assert!(NtStatus::SUCCESS.is_success());
        assert!(!NtStatus::INVALID_PARAMETER.is_success());
        assert_eq!(NtStatus::INVALID_PARAMETER.severity(), 3);
        assert_eq!(NtStatus::INVALID_PARAMETER.facility(), 0);
        assert_eq!(NtStatus::INVALID_PARAMETER.code(), 0x000d);
        assert!(NtStatus::INVALID_PARAMETER.is_error());
        assert!(!NtStatus::SUCCESS.is_customer_defined());
    }

    #[test]
    fn unicode_string_layout_and_validation() {
        let mut data = [u16::from(b'A'), u16::from(b'B')];
        let value = unsafe {
            UnicodeString::from_parts(data.as_mut_ptr(), 4, 4).expect("valid unicode string")
        };
        assert_eq!(value.len_bytes(), 4);
        assert_eq!(value.len_chars(), 2);
        assert!(!value.is_empty());
        assert!(unsafe { UnicodeString::from_parts(data.as_mut_ptr(), 3, 4) }.is_err());
        assert!(unsafe { UnicodeString::from_parts(data.as_mut_ptr(), 6, 4) }.is_err());
        assert!(unsafe { UnicodeString::from_parts(core::ptr::null_mut(), 2, 2) }.is_err());
    }

    #[test]
    fn object_attribute_validation() {
        let attributes = ObjectAttributes {
            length: 48,
            attributes: OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE,
            ..ObjectAttributes::default()
        };
        assert!(attributes.validate().is_ok());
        assert!(ObjectAttributes::default().validate().is_err());
        assert!(ObjectAttributes {
            length: 48,
            attributes: 0x8000_0000,
            ..ObjectAttributes::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn filetime_epoch_conversion() {
        assert_eq!(
            unix_time_to_filetime(0, 0),
            Some(FILETIME_UNIX_EPOCH_OFFSET)
        );
        let filetime = unix_time_to_filetime(1_700_000_000, 123_456_700).unwrap();
        assert_eq!(
            filetime_to_unix_time(filetime),
            (1_700_000_000, 123_456_700)
        );
        assert_eq!(unix_time_to_filetime(0, 1_000_000_000), None);
        assert_eq!(filetime_to_unix_time(0).0, -11_644_473_600);
    }
}
