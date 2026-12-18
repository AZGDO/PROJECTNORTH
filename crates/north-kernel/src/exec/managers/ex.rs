// SPDX-License-Identifier: MIT OR Apache-2.0
//! Executive (`Ex`) modular syscall handlers for `NorthExecutive`.
//!
//! Disjoint manager file: Hydrogen agents working on `Ex` syscalls edit ONLY this file
//! and then run `python scripts/north_port.py sync-ssdt`.

use crate::exec::contracts::system::SYSTEM_INFO_CLASS_TABLE;
use crate::exec::{NorthExecutive, SyscallArgs, UserMemory};
use north_core::NtStatus;

/// `NtQuerySystemInformation(SystemInformationClass, SystemInformation, SystemInformationLength, ReturnLength)`
pub fn nt_query_system_information(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let class_id = args.arg0 as u32;
    let buf_addr = args.arg1;
    let buf_len = args.arg2 as usize;
    let retlen_ptr = args.arg3;

    let contract = match SYSTEM_INFO_CLASS_TABLE.validate_query(
        class_id,
        0x001F_FFFF,
        buf_addr as usize,
        buf_len,
    ) {
        Ok(c) => c,
        Err(status) => {
            if let Some(c) = SYSTEM_INFO_CLASS_TABLE.lookup(class_id) {
                let min_req = c.length_rule.min_required() as u32;
                if min_req > 0 {
                    let _ = mem.write_optional_return_length(retlen_ptr, min_req);
                }
            }
            return status;
        }
    };

    if buf_len > 0 && buf_addr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }

    match class_id {
        // SystemBasicInformation (64 bytes on x64)
        0 => {
            let mut out = [0u8; 64];
            out[4..8].copy_from_slice(&156_250u32.to_le_bytes()); // TimerResolution
            out[8..12].copy_from_slice(&4096u32.to_le_bytes()); // PageSize
            out[12..16].copy_from_slice(&65_536u32.to_le_bytes()); // NumberOfPhysicalPages
            out[16..20].copy_from_slice(&1u32.to_le_bytes()); // LowestPhysicalPageNumber
            out[20..24].copy_from_slice(&65_535u32.to_le_bytes()); // HighestPhysicalPageNumber
            out[24..28].copy_from_slice(&0x10000u32.to_le_bytes()); // AllocationGranularity
            out[32..40].copy_from_slice(&0x0001_0000u64.to_le_bytes()); // MinimumUserModeAddress
            out[40..48].copy_from_slice(&0x0000_7FFF_FFFE_FFFFu64.to_le_bytes()); // MaximumUserModeAddress
            out[48..56].copy_from_slice(&1u64.to_le_bytes()); // ActiveProcessorsAffinityMask
            out[56] = 1; // NumberOfProcessors
            if let Err(err) = mem.write_bytes(buf_addr, &out) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 64);
            NtStatus::SUCCESS
        }
        // SystemProcessorInformation (12 bytes)
        1 => {
            let mut out = [0u8; 12];
            out[0..2].copy_from_slice(&9u16.to_le_bytes()); // PROCESSOR_ARCHITECTURE_AMD64
            out[2..4].copy_from_slice(&6u16.to_le_bytes()); // ProcessorLevel
            if let Err(err) = mem.write_bytes(buf_addr, &out) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 12);
            NtStatus::SUCCESS
        }
        // SystemTimeOfDayInformation (48 bytes)
        3 => {
            let mut out = [0u8; 48];
            const BASE_FILETIME: u64 = 134_116_992_000_000_000;
            out[0..8].copy_from_slice(&BASE_FILETIME.to_le_bytes());
            out[8..16].copy_from_slice(&BASE_FILETIME.wrapping_add(exec.tick_count).to_le_bytes());
            let write_len = buf_len.min(out.len());
            if let Err(err) = mem.write_bytes(buf_addr, &out[..write_len]) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, write_len as u32);
            NtStatus::SUCCESS
        }
        // SystemKernelDebuggerInformation (2 bytes)
        35 => {
            if let Err(err) = mem.write_bytes(buf_addr, &[0, 1]) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 2);
            NtStatus::SUCCESS
        }
        _ => {
            let write_len = contract.length_rule.min_required().min(buf_len);
            let zeros = [0u8; 64];
            let mut written = 0usize;
            while written < write_len {
                let chunk = (write_len - written).min(zeros.len());
                if let Err(err) = mem.write_bytes(buf_addr + written as u64, &zeros[..chunk]) {
                    return err;
                }
                written += chunk;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, write_len as u32);
            NtStatus::SUCCESS
        }
    }
}

/// `NtQueryDefaultLocale(UserProfile, DefaultLocaleId)`
pub fn nt_query_default_locale(
    _exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let out_ptr = args.arg1;
    if out_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    if let Err(err) = mem.write_u32(out_ptr, 0x0409) {
        return err;
    }
    NtStatus::SUCCESS
}

/// `NtQueryDefaultUILanguage(DefaultUILanguageId)`
pub fn nt_query_default_ui_language(
    _exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let out_ptr = args.arg0;
    if out_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    if let Err(err) = mem.write_bytes(out_ptr, &0x0409u16.to_le_bytes()) {
        return err;
    }
    NtStatus::SUCCESS
}

/// `NtQueryInstallUILanguage(InstallUILanguageId)`
pub fn nt_query_install_ui_language(
    _exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let out_ptr = args.arg0;
    if out_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    if let Err(err) = mem.write_bytes(out_ptr, &0x0409u16.to_le_bytes()) {
        return err;
    }
    NtStatus::SUCCESS
}
