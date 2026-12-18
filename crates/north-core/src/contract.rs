// SPDX-License-Identifier: MIT OR Apache-2.0
//! Data-driven NT information-class and syscall contract engine.
//!
//! Replaces hand-written per-class match ladders with compact `const` tables
//! generated from clean-room behavioral specifications and black-box Windows
//! probes (see `scripts/north_port.py`).

use crate::NtStatus;

/// Accepted buffer-length constraint for an NT query or set information class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LengthRule {
    /// Buffer length must equal this exact byte count.
    Exact(usize),
    /// Buffer length must match one of these exact byte counts (e.g. 16 or 24).
    ExactOneOf(&'static [usize]),
    /// Buffer length must be at least this many bytes.
    Min(usize),
    /// Any buffer length is accepted by the length gate.
    Any,
}

impl LengthRule {
    #[must_use]
    pub const fn matches(self, length: usize) -> bool {
        match self {
            Self::Exact(expected) => length == expected,
            Self::ExactOneOf(allowed) => {
                let mut idx = 0;
                while idx < allowed.len() {
                    if allowed[idx] == length {
                        return true;
                    }
                    idx += 1;
                }
                false
            }
            Self::Min(min_len) => length >= min_len,
            Self::Any => true,
        }
    }

    /// Minimum byte count accepted by this rule, if bounded.
    #[must_use]
    pub const fn min_required(self) -> usize {
        match self {
            Self::Exact(expected) => expected,
            Self::ExactOneOf(allowed) => {
                if allowed.is_empty() {
                    return 0;
                }
                let mut min = allowed[0];
                let mut idx = 1;
                while idx < allowed.len() {
                    if allowed[idx] < min {
                        min = allowed[idx];
                    }
                    idx += 1;
                }
                min
            }
            Self::Min(min_len) => min_len,
            Self::Any => 0,
        }
    }
}

/// Validation precedence order observed for an information-class family.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidationOrder {
    /// Validate buffer alignment, then handle access, then buffer length.
    AlignmentThenAccessThenLength,
    /// Validate handle access, then buffer length (no alignment pre-check).
    AccessThenLength,
    /// Validate buffer length before handle access.
    LengthThenAccess,
}

/// Declarative contract for one NT query/set information class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InfoClassContract {
    pub class_id: u32,
    pub name: &'static str,
    pub length_rule: LengthRule,
    pub length_error: NtStatus,
    pub alignment: usize,
    /// If non-zero, at least one bit in this mask must be present in the handle access.
    pub required_access_any: u32,
    /// If non-zero, every bit in this mask must be present in the handle access.
    pub required_access_all: u32,
    pub validation_order: ValidationOrder,
    /// When `Some(status)`, the class is known-unsupported and returns `status`.
    pub unsupported_status: Option<NtStatus>,
}

impl InfoClassContract {
    #[must_use]
    pub const fn access_allowed(&self, granted_access: u32) -> bool {
        let all_ok = (granted_access & self.required_access_all) == self.required_access_all;
        let any_ok =
            self.required_access_any == 0 || (granted_access & self.required_access_any) != 0;
        all_ok && any_ok
    }

    #[must_use]
    pub const fn alignment_ok(&self, address: usize) -> bool {
        if self.alignment <= 1 {
            return true;
        }
        address % self.alignment == 0
    }

    pub const fn validate_length(&self, length: usize) -> Result<(), NtStatus> {
        if let Some(status) = self.unsupported_status {
            return Err(status);
        }
        if self.length_rule.matches(length) {
            Ok(())
        } else {
            Err(self.length_error)
        }
    }

    pub const fn validate_access(&self, granted_access: u32) -> Result<(), NtStatus> {
        if let Some(status) = self.unsupported_status {
            return Err(status);
        }
        if self.access_allowed(granted_access) {
            Ok(())
        } else {
            Err(NtStatus::ACCESS_DENIED)
        }
    }

    pub const fn validate_alignment(&self, address: usize) -> Result<(), NtStatus> {
        if self.alignment_ok(address) {
            Ok(())
        } else {
            Err(NtStatus::DATATYPE_MISALIGNMENT)
        }
    }

    /// Validates alignment, access, and length in the contract's exact order.
    pub const fn validate_query(
        &self,
        granted_access: u32,
        buffer_address: usize,
        buffer_len: usize,
    ) -> Result<(), NtStatus> {
        if let Some(status) = self.unsupported_status {
            return Err(status);
        }
        match self.validation_order {
            ValidationOrder::AlignmentThenAccessThenLength => {
                if let Err(err) = self.validate_alignment(buffer_address) {
                    return Err(err);
                }
                if let Err(err) = self.validate_access(granted_access) {
                    return Err(err);
                }
                self.validate_length(buffer_len)
            }
            ValidationOrder::AccessThenLength => {
                if let Err(err) = self.validate_access(granted_access) {
                    return Err(err);
                }
                self.validate_length(buffer_len)
            }
            ValidationOrder::LengthThenAccess => {
                if let Err(err) = self.validate_length(buffer_len) {
                    return Err(err);
                }
                self.validate_access(granted_access)
            }
        }
    }
}

/// Collection of information-class contracts for one NT syscall family.
#[derive(Clone, Copy, Debug)]
pub struct InfoClassTable {
    pub family: &'static str,
    pub unknown_class_status: NtStatus,
    pub entries: &'static [InfoClassContract],
}

impl InfoClassTable {
    #[inline(always)]
    #[must_use]
    pub const fn lookup(&self, class_id: u32) -> Option<&'static InfoClassContract> {
        // Fast path: direct index if entries are densely ordered from 0.
        let idx_direct = class_id as usize;
        if idx_direct < self.entries.len() && self.entries[idx_direct].class_id == class_id {
            return Some(&self.entries[idx_direct]);
        }
        // O(log N) binary search for sorted tables (prober/harvest always emits sorted IDs),
        // with fallback scan if an ad-hoc table is unsorted.
        let mut lo = 0usize;
        let mut hi = self.entries.len();
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let mid_id = self.entries[mid].class_id;
            if mid_id == class_id {
                return Some(&self.entries[mid]);
            }
            if mid_id < class_id {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut idx = 0;
        while idx < self.entries.len() {
            if self.entries[idx].class_id == class_id {
                return Some(&self.entries[idx]);
            }
            idx += 1;
        }
        None
    }

    pub const fn validate_length(&self, class_id: u32, length: usize) -> Result<(), NtStatus> {
        match self.lookup(class_id) {
            Some(contract) => contract.validate_length(length),
            None => Err(self.unknown_class_status),
        }
    }

    pub const fn validate_access(
        &self,
        class_id: u32,
        granted_access: u32,
    ) -> Result<(), NtStatus> {
        match self.lookup(class_id) {
            Some(contract) => contract.validate_access(granted_access),
            None => Err(self.unknown_class_status),
        }
    }

    pub const fn validate_query(
        &self,
        class_id: u32,
        granted_access: u32,
        buffer_address: usize,
        buffer_len: usize,
    ) -> Result<&'static InfoClassContract, NtStatus> {
        match self.lookup(class_id) {
            Some(contract) => {
                match contract.validate_query(granted_access, buffer_address, buffer_len) {
                    Ok(()) => Ok(contract),
                    Err(err) => Err(err),
                }
            }
            None => Err(self.unknown_class_status),
        }
    }
}

/// Sparse field-write descriptor for preserving padding bytes in output buffers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SparseWrite<'a> {
    pub offset: usize,
    pub bytes: &'a [u8],
}

/// Writes sparse field slices into `output` without clobbering unmentioned
/// padding bytes, setting `*return_length = output.len()`.
pub fn write_sparse_fields(
    output: &mut [u8],
    writes: &[SparseWrite<'_>],
    return_length: &mut usize,
) -> NtStatus {
    for write in writes {
        let Some(end) = write.offset.checked_add(write.bytes.len()) else {
            return NtStatus::INFO_LENGTH_MISMATCH;
        };
        if end > output.len() {
            return NtStatus::INFO_LENGTH_MISMATCH;
        }
    }
    for write in writes {
        let end = write.offset + write.bytes.len();
        output[write.offset..end].copy_from_slice(write.bytes);
    }
    *return_length = output.len();
    NtStatus::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_EXACT_TWO: &[usize] = &[16, 24];
    const SAMPLE_CONTRACTS: &[InfoClassContract] = &[
        InfoClassContract {
            class_id: 0,
            name: "SampleBasic",
            length_rule: LengthRule::Exact(48),
            length_error: NtStatus::INFO_LENGTH_MISMATCH,
            alignment: 4,
            required_access_any: 0x1400,
            required_access_all: 0,
            validation_order: ValidationOrder::AlignmentThenAccessThenLength,
            unsupported_status: None,
        },
        InfoClassContract {
            class_id: 21,
            name: "SampleDualLength",
            length_rule: LengthRule::ExactOneOf(SAMPLE_EXACT_TWO),
            length_error: NtStatus::INFO_LENGTH_MISMATCH,
            alignment: 4,
            required_access_any: 0x0008,
            required_access_all: 0,
            validation_order: ValidationOrder::AlignmentThenAccessThenLength,
            unsupported_status: None,
        },
        InfoClassContract {
            class_id: 27,
            name: "SampleVariable",
            length_rule: LengthRule::Min(16),
            length_error: NtStatus::INFO_LENGTH_MISMATCH,
            alignment: 1,
            required_access_any: 0x1000,
            required_access_all: 0,
            validation_order: ValidationOrder::AccessThenLength,
            unsupported_status: None,
        },
        InfoClassContract {
            class_id: 99,
            name: "SampleUnsupported",
            length_rule: LengthRule::Any,
            length_error: NtStatus::INFO_LENGTH_MISMATCH,
            alignment: 1,
            required_access_any: 0,
            required_access_all: 0,
            validation_order: ValidationOrder::AccessThenLength,
            unsupported_status: Some(NtStatus::INVALID_INFO_CLASS),
        },
    ];

    const SAMPLE_TABLE: InfoClassTable = InfoClassTable {
        family: "SampleFamily",
        unknown_class_status: NtStatus::INVALID_INFO_CLASS,
        entries: SAMPLE_CONTRACTS,
    };

    #[test]
    fn table_validates_alignment_access_and_length_in_order() {
        // Misaligned buffer fails before access or length on AlignmentThenAccessThenLength.
        assert_eq!(
            SAMPLE_TABLE.validate_query(0, 0, 0x1001, 1),
            Err(NtStatus::DATATYPE_MISALIGNMENT)
        );
        // Aligned buffer with insufficient access fails before length.
        assert_eq!(
            SAMPLE_TABLE.validate_query(0, 0, 0x1000, 1),
            Err(NtStatus::ACCESS_DENIED)
        );
        // Aligned buffer with valid access but wrong length returns INFO_LENGTH_MISMATCH.
        assert_eq!(
            SAMPLE_TABLE.validate_query(0, 0x1000, 0x1000, 44),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        // Exact match succeeds.
        assert!(SAMPLE_TABLE.validate_query(0, 0x0400, 0x1000, 48).is_ok());
    }

    #[test]
    fn dual_length_and_min_length_rules_work() {
        assert!(SAMPLE_TABLE.validate_query(21, 0x0008, 0x1000, 16).is_ok());
        assert!(SAMPLE_TABLE.validate_query(21, 0x0008, 0x1000, 24).is_ok());
        assert_eq!(
            SAMPLE_TABLE.validate_query(21, 0x0008, 0x1000, 20),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        assert_eq!(
            SAMPLE_TABLE.validate_query(27, 0x1000, 0x1001, 15),
            Err(NtStatus::INFO_LENGTH_MISMATCH)
        );
        assert!(SAMPLE_TABLE.validate_query(27, 0x1000, 0x1001, 64).is_ok());
        assert_eq!(
            SAMPLE_TABLE.validate_query(99, 0x1fff, 0x1000, 64),
            Err(NtStatus::INVALID_INFO_CLASS)
        );
        assert_eq!(
            SAMPLE_TABLE.validate_query(500, 0x1fff, 0x1000, 64),
            Err(NtStatus::INVALID_INFO_CLASS)
        );
    }

    #[test]
    fn sparse_writes_preserve_padding_bytes() {
        let mut buf = [0xA5u8; 16];
        let mut ret_len = 0usize;
        let first = 0x1122_3344_5566_7788u64.to_le_bytes();
        let num = 0x0048u16.to_le_bytes();
        let status = write_sparse_fields(
            &mut buf,
            &[
                SparseWrite {
                    offset: 0,
                    bytes: &first,
                },
                SparseWrite {
                    offset: 8,
                    bytes: &num,
                },
            ],
            &mut ret_len,
        );
        assert_eq!(status, NtStatus::SUCCESS);
        assert_eq!(ret_len, 16);
        assert_eq!(&buf[0..8], &first);
        assert_eq!(&buf[8..10], &num);
        assert_eq!(&buf[10..16], &[0xA5; 6]);
    }
}
