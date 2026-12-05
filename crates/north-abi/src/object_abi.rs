// SPDX-License-Identifier: MIT OR Apache-2.0
//! Documented object-manager ABI structures for x64.
//!
//! These are layout and structural-validation foundations only; they do not
//! implement user-memory probing or object-name lookup semantics.

pub const OBJ_INHERIT: u32 = 0x0000_0002;
pub const OBJ_PERMANENT: u32 = 0x0000_0010;
pub const OBJ_EXCLUSIVE: u32 = 0x0000_0020;
pub const OBJ_CASE_INSENSITIVE: u32 = 0x0000_0040;
pub const OBJ_OPENIF: u32 = 0x0000_0080;
pub const OBJ_OPENLINK: u32 = 0x0000_0100;
pub const OBJ_KERNEL_HANDLE: u32 = 0x0000_0200;
pub const OBJ_FORCE_ACCESS_CHECK: u32 = 0x0000_0400;
pub const OBJ_IGNORE_IMPERSONATED_DEVICEMAP: u32 = 0x0000_0800;
pub const OBJ_DONT_REPARSE: u32 = 0x0000_1000;

pub const UNICODE_STRING_MAX_BYTES: u16 = 0xfffe;

/// Documented x64 UNICODE_STRING layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnicodeString {
    pub length: u16,
    pub maximum_length: u16,
    pub buffer: *mut u16,
}

unsafe impl Send for UnicodeString {}
unsafe impl Sync for UnicodeString {}

impl UnicodeString {
    pub const fn empty() -> Self {
        Self {
            length: 0,
            maximum_length: 0,
            buffer: core::ptr::null_mut(),
        }
    }

    #[must_use]
    pub fn structurally_valid(&self) -> bool {
        self.length % 2 == 0
            && self.maximum_length % 2 == 0
            && self.length <= self.maximum_length
            && (self.length == 0 || !self.buffer.is_null())
            && (self.buffer.is_null()
                || self.buffer.align_offset(core::mem::align_of::<u16>()) == 0)
    }
}

impl Default for UnicodeString {
    fn default() -> Self {
        Self::empty()
    }
}

/// Documented x64 OBJECT_ATTRIBUTES layout.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjectAttributes {
    pub length: u32,
    pub root_directory: usize,
    pub object_name: *mut UnicodeString,
    pub attributes: u32,
    pub security_descriptor: *mut core::ffi::c_void,
    pub security_quality_of_service: *mut core::ffi::c_void,
}

unsafe impl Send for ObjectAttributes {}
unsafe impl Sync for ObjectAttributes {}

impl ObjectAttributes {
    pub const fn empty() -> Self {
        Self {
            length: core::mem::size_of::<Self>() as u32,
            root_directory: 0,
            object_name: core::ptr::null_mut(),
            attributes: 0,
            security_descriptor: core::ptr::null_mut(),
            security_quality_of_service: core::ptr::null_mut(),
        }
    }

    #[must_use]
    pub fn structurally_valid(&self) -> bool {
        self.length as usize == core::mem::size_of::<Self>()
    }
}

impl Default for ObjectAttributes {
    fn default() -> Self {
        Self::empty()
    }
}

const _: () = assert!(core::mem::size_of::<UnicodeString>() == 16);
const _: () = assert!(core::mem::align_of::<UnicodeString>() == 8);
const _: () = assert!(core::mem::size_of::<ObjectAttributes>() == 48);
const _: () = assert!(core::mem::align_of::<ObjectAttributes>() == 8);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documented_x64_layout_sizes_are_exact() {
        assert_eq!(core::mem::size_of::<UnicodeString>(), 16);
        assert_eq!(core::mem::size_of::<ObjectAttributes>(), 48);
        assert_eq!(core::mem::align_of::<ObjectAttributes>(), 8);
    }

    #[test]
    fn unicode_string_validation_checks_even_lengths_bounds_and_null() {
        let mut text = [0x0041u16, 0];
        let valid = UnicodeString {
            length: 2,
            maximum_length: 4,
            buffer: text.as_mut_ptr(),
        };
        assert!(valid.structurally_valid());
        assert!(!UnicodeString { length: 3, ..valid }.structurally_valid());
        assert!(!UnicodeString { length: 6, ..valid }.structurally_valid());
        assert!(!UnicodeString {
            buffer: core::ptr::null_mut(),
            ..valid
        }
        .structurally_valid());
        assert!(UnicodeString::empty().structurally_valid());
    }

    #[test]
    fn object_attributes_length_must_equal_documented_x64_size() {
        let attributes = ObjectAttributes::empty();
        assert!(attributes.structurally_valid());
        assert_eq!(attributes.length, 48);
        assert!(!ObjectAttributes {
            length: 44,
            ..attributes
        }
        .structurally_valid());
    }
}
