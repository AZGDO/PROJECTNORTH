// SPDX-License-Identifier: MIT OR Apache-2.0
//! Process & Thread Manager (`Ps`) modular syscall handlers for `NorthExecutive`.
//!
//! Disjoint manager file: Hydrogen agents working on `Ps` syscalls edit ONLY this file
//! and then run `python scripts/north_port.py sync-ssdt`.

use crate::exec::contracts::process::PROCESS_INFO_CLASS_TABLE;
use crate::exec::contracts::thread::THREAD_INFO_CLASS_TABLE;
use crate::exec::{NorthExecutive, SyscallArgs, UserMemory};
use north_core::NtStatus;

fn zero_fill(mem: &mut dyn UserMemory, addr: u64, len: usize) -> Result<(), NtStatus> {
    let zeros = [0u8; 64];
    let mut written = 0usize;
    while written < len {
        let chunk = (len - written).min(zeros.len());
        mem.write_bytes(addr + written as u64, &zeros[..chunk])?;
        written += chunk;
    }
    Ok(())
}

/// `NtQueryInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength, ReturnLength)`
pub fn nt_query_information_process(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let handle = args.arg0;
    let class_id = args.arg1 as u32;
    let buf_addr = args.arg2;
    let buf_len = args.arg3 as usize;
    let retlen_ptr = args.arg4;

    let granted_access = match exec.resolve_process_access(handle) {
        Ok(access) => access,
        Err(status) => return status,
    };

    let contract = match PROCESS_INFO_CLASS_TABLE.validate_query(
        class_id,
        granted_access,
        buf_addr as usize,
        buf_len,
    ) {
        Ok(c) => c,
        Err(status) => {
            if let Some(c) = PROCESS_INFO_CLASS_TABLE.lookup(class_id) {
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
        // ProcessBasicInformation (48B or 64B extended)
        0 => {
            let mut out = [0u8; 64];
            // ExitStatus = STATUS_PENDING (0x00000103)
            out[0..4].copy_from_slice(&NtStatus::PENDING.0.to_le_bytes());
            out[8..16].copy_from_slice(&exec.peb_base_address.to_le_bytes());
            out[16..24].copy_from_slice(&1u64.to_le_bytes()); // AffinityMask
            out[24..28].copy_from_slice(&8i32.to_le_bytes()); // BasePriority
            out[32..40].copy_from_slice(&exec.current_process_id.to_le_bytes());
            out[40..48].copy_from_slice(&exec.inherited_from_pid.to_le_bytes());
            let write_len = buf_len.min(out.len());
            if let Err(err) = mem.write_bytes(buf_addr, &out[..write_len]) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, write_len as u32);
            NtStatus::SUCCESS
        }
        // ProcessTimes (32 bytes)
        4 => {
            let mut out = [0u8; 32];
            let creation: u64 = 134_116_992_000_000_000;
            out[0..8].copy_from_slice(&creation.to_le_bytes());
            out[16..24].copy_from_slice(&(exec.tick_count * 100).to_le_bytes());
            if let Err(err) = mem.write_bytes(buf_addr, &out) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 32);
            NtStatus::SUCCESS
        }
        // ProcessDebugPort (8 bytes) / ProcessWow64Information (8 bytes)
        7 | 26 => {
            if let Err(err) = mem.write_u64(buf_addr, 0) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 8);
            NtStatus::SUCCESS
        }
        // ProcessSessionInformation (4 bytes)
        12 => {
            if let Err(err) = mem.write_u32(buf_addr, exec.current_session_id) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 4);
            NtStatus::SUCCESS
        }
        // ProcessIoPriority (4 bytes)
        33 => {
            if let Err(err) = mem.write_u32(buf_addr, exec.process_io_priority) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 4);
            NtStatus::SUCCESS
        }
        // ProcessExecuteFlags (4 bytes)
        34 => {
            if let Err(err) = mem.write_u32(buf_addr, exec.process_execute_flags) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 4);
            NtStatus::SUCCESS
        }
        // ProcessPriorityBoost (4 bytes)
        39 => {
            if let Err(err) = mem.write_u32(buf_addr, exec.process_priority_boost) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 4);
            NtStatus::SUCCESS
        }
        // All other live-harvested Windows-supported classes: validated length/access/alignment
        _ => {
            let write_len = contract.length_rule.min_required().min(buf_len);
            if let Err(err) = zero_fill(mem, buf_addr, write_len) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, write_len as u32);
            NtStatus::SUCCESS
        }
    }
}

/// `NtSetInformationProcess(ProcessHandle, ProcessInformationClass, ProcessInformation, ProcessInformationLength)`
pub fn nt_set_information_process(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let handle = args.arg0;
    let class_id = args.arg1 as u32;
    let buf_addr = args.arg2;
    let buf_len = args.arg3 as usize;

    let granted = match exec.resolve_process_access(handle) {
        Ok(a) => a,
        Err(status) => return status,
    };
    const PROCESS_SET_INFORMATION: u32 = 0x0200;
    if granted & PROCESS_SET_INFORMATION == 0 {
        return NtStatus::ACCESS_DENIED;
    }

    match class_id {
        33 => {
            if buf_len != 4 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            match mem.read_u32(buf_addr) {
                Ok(v) if v <= 4 => {
                    exec.process_io_priority = v;
                    NtStatus::SUCCESS
                }
                Ok(_) => NtStatus::INVALID_PARAMETER,
                Err(err) => err,
            }
        }
        34 => {
            if buf_len != 4 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            match mem.read_u32(buf_addr) {
                Ok(v) => {
                    exec.process_execute_flags = v;
                    NtStatus::SUCCESS
                }
                Err(err) => err,
            }
        }
        39 => {
            if buf_len != 4 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            match mem.read_u32(buf_addr) {
                Ok(v) => {
                    exec.process_priority_boost = u32::from(v != 0);
                    NtStatus::SUCCESS
                }
                Err(err) => err,
            }
        }
        _ => NtStatus::INVALID_INFO_CLASS,
    }
}

/// `NtQueryInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength, ReturnLength)`
pub fn nt_query_information_thread(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let handle = args.arg0;
    let class_id = args.arg1 as u32;
    let buf_addr = args.arg2;
    let buf_len = args.arg3 as usize;
    let retlen_ptr = args.arg4;

    let granted_access = match exec.resolve_thread_access(handle) {
        Ok(access) => access,
        Err(status) => return status,
    };

    let contract = match THREAD_INFO_CLASS_TABLE.validate_query(
        class_id,
        granted_access,
        buf_addr as usize,
        buf_len,
    ) {
        Ok(c) => c,
        Err(status) => {
            if let Some(c) = THREAD_INFO_CLASS_TABLE.lookup(class_id) {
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
        // ThreadBasicInformation (48 bytes)
        0 => {
            let mut out = [0u8; 48];
            out[0..4].copy_from_slice(&NtStatus::PENDING.0.to_le_bytes());
            out[8..16].copy_from_slice(&exec.teb_base_address.to_le_bytes());
            out[16..24].copy_from_slice(&exec.current_process_id.to_le_bytes());
            out[24..32].copy_from_slice(&exec.current_thread_id.to_le_bytes());
            out[32..40].copy_from_slice(&1u64.to_le_bytes());
            out[40..44].copy_from_slice(&8i32.to_le_bytes());
            out[44..48].copy_from_slice(&8i32.to_le_bytes());
            if let Err(err) = mem.write_bytes(buf_addr, &out) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 48);
            NtStatus::SUCCESS
        }
        // ThreadPriorityBoost (4 bytes)
        12 => {
            if let Err(err) = mem.write_u32(buf_addr, exec.thread_priority_boost) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 4);
            NtStatus::SUCCESS
        }
        // ThreadHideFromDebugger (1 byte)
        17 => {
            if let Err(err) = mem.write_bytes(buf_addr, &[u8::from(exec.thread_hide_from_debugger)])
            {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 1);
            NtStatus::SUCCESS
        }
        // ThreadLastSystemCall (16 or 24 bytes)
        21 => {
            let mut out = [0u8; 24];
            out[0..8].copy_from_slice(&exec.last_syscall_arg0.to_le_bytes());
            out[8..10].copy_from_slice(&exec.last_syscall_number.to_le_bytes());
            let write_len = buf_len.min(out.len());
            if let Err(err) = mem.write_bytes(buf_addr, &out[..write_len]) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, write_len as u32);
            NtStatus::SUCCESS
        }
        // ThreadIoPriority (4 bytes)
        22 => {
            if let Err(err) = mem.write_u32(buf_addr, exec.thread_io_priority) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 4);
            NtStatus::SUCCESS
        }
        // ThreadCycleTime (16 bytes)
        23 => {
            let mut out = [0u8; 16];
            out[0..8].copy_from_slice(&(exec.tick_count.wrapping_mul(1024)).to_le_bytes());
            out[8..16].copy_from_slice(&exec.tick_count.to_le_bytes());
            if let Err(err) = mem.write_bytes(buf_addr, &out) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 16);
            NtStatus::SUCCESS
        }
        // ThreadPagePriority (4 bytes)
        24 => {
            if let Err(err) = mem.write_u32(buf_addr, exec.thread_page_priority) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 4);
            NtStatus::SUCCESS
        }
        _ => {
            let write_len = contract.length_rule.min_required().min(buf_len);
            if let Err(err) = zero_fill(mem, buf_addr, write_len) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, write_len as u32);
            NtStatus::SUCCESS
        }
    }
}

/// `NtSetInformationThread(ThreadHandle, ThreadInformationClass, ThreadInformation, ThreadInformationLength)`
pub fn nt_set_information_thread(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let handle = args.arg0;
    let class_id = args.arg1 as u32;
    let buf_addr = args.arg2;
    let buf_len = args.arg3 as usize;

    let granted = match exec.resolve_thread_access(handle) {
        Ok(a) => a,
        Err(status) => return status,
    };
    const THREAD_SET_INFORMATION: u32 = 0x0020;
    if granted & THREAD_SET_INFORMATION == 0 {
        return NtStatus::ACCESS_DENIED;
    }

    match class_id {
        12 => {
            if buf_len != 4 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            match mem.read_u32(buf_addr) {
                Ok(v) => {
                    exec.thread_priority_boost = u32::from(v != 0);
                    NtStatus::SUCCESS
                }
                Err(err) => err,
            }
        }
        17 => {
            if buf_len != 0 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            exec.thread_hide_from_debugger = true;
            NtStatus::SUCCESS
        }
        22 => {
            if buf_len != 4 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            match mem.read_u32(buf_addr) {
                Ok(v) if v <= 4 => {
                    exec.thread_io_priority = v;
                    NtStatus::SUCCESS
                }
                Ok(_) => NtStatus::INVALID_PARAMETER,
                Err(err) => err,
            }
        }
        24 => {
            if buf_len != 4 {
                return NtStatus::INFO_LENGTH_MISMATCH;
            }
            match mem.read_u32(buf_addr) {
                Ok(v) if v <= 5 => {
                    exec.thread_page_priority = v;
                    NtStatus::SUCCESS
                }
                Ok(_) => NtStatus::INVALID_PARAMETER,
                Err(err) => err,
            }
        }
        _ => NtStatus::INVALID_INFO_CLASS,
    }
}
