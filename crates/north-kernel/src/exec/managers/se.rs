// SPDX-License-Identifier: MIT OR Apache-2.0
//! Security Reference Monitor (`Se`) modular syscall handlers for `NorthExecutive`.
//!
//! Disjoint manager file: Hydrogen agents working on `Se` syscalls edit ONLY this file
//! and then run `python scripts/north_port.py sync-ssdt`.

use crate::exec::contracts::token::TOKEN_INFO_CLASS_TABLE;
use crate::exec::{NorthExecutive, SyscallArgs, UserMemory, DEFAULT_TOKEN_ACCESS};
use north_core::object::ObjectTypeTag;
use north_core::NtStatus;

fn open_token_handle(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    desired_access: u32,
    out_handle_ptr: u64,
) -> NtStatus {
    if out_handle_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let granted = if desired_access == 0 || desired_access == north_core::access::MAXIMUM_ALLOWED {
        DEFAULT_TOKEN_ACCESS
    } else {
        desired_access
    };
    let obj = match exec.objects.create(ObjectTypeTag::Token) {
        Ok(id) => id,
        Err(err) => return NorthExecutive::object_error_status(err),
    };
    let handle = match exec
        .handles
        .open(&mut exec.objects, obj, ObjectTypeTag::Token, granted)
    {
        Ok(h) => h,
        Err(err) => {
            let _ = exec.objects.dereference(obj, ObjectTypeTag::Token);
            return NorthExecutive::object_error_status(err);
        }
    };
    let _ = exec.objects.dereference(obj, ObjectTypeTag::Token);
    if let Err(err) = mem.write_u64(out_handle_ptr, u64::from(handle)) {
        let _ = exec.handles.close(&mut exec.objects, handle);
        return err;
    }
    NtStatus::SUCCESS
}

/// `NtOpenProcessToken(ProcessHandle, DesiredAccess, TokenHandle)`
pub fn nt_open_process_token(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    if exec.resolve_process_access(args.arg0).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    open_token_handle(exec, mem, args.arg1 as u32, args.arg2)
}

/// `NtOpenProcessTokenEx(ProcessHandle, DesiredAccess, HandleAttributes, TokenHandle)`
pub fn nt_open_process_token_ex(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    if exec.resolve_process_access(args.arg0).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    open_token_handle(exec, mem, args.arg1 as u32, args.arg3)
}

/// `NtOpenThreadToken(ThreadHandle, DesiredAccess, OpenAsSelf, TokenHandle)`
pub fn nt_open_thread_token(
    exec: &mut NorthExecutive,
    _mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    if exec.resolve_thread_access(args.arg0).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    // Primary threads without an active impersonation token return STATUS_NO_TOKEN.
    NtStatus::NO_TOKEN
}

/// `NtOpenThreadTokenEx(ThreadHandle, DesiredAccess, OpenAsSelf, HandleAttributes, TokenHandle)`
pub fn nt_open_thread_token_ex(
    exec: &mut NorthExecutive,
    _mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    if exec.resolve_thread_access(args.arg0).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    NtStatus::NO_TOKEN
}

/// `NtQueryInformationToken(TokenHandle, TokenInformationClass, TokenInformation, TokenInformationLength, ReturnLength)`
pub fn nt_query_information_token(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let raw_handle = args.arg0;
    let class_id = args.arg1 as u32;
    let buf_addr = args.arg2;
    let buf_len = args.arg3 as usize;
    let retlen_ptr = args.arg4;

    let granted_access = match exec.resolve_token_access(raw_handle) {
        Ok(a) => a,
        Err(status) => return status,
    };

    let contract = match TOKEN_INFO_CLASS_TABLE.validate_query(
        class_id,
        granted_access,
        buf_addr as usize,
        buf_len,
    ) {
        Ok(c) => c,
        Err(status) => {
            if let Some(c) = TOKEN_INFO_CLASS_TABLE.lookup(class_id) {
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
        // TokenType (4 bytes): TokenPrimary = 1
        8 => {
            if let Err(err) = mem.write_u32(buf_addr, 1) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 4);
            NtStatus::SUCCESS
        }
        // TokenSessionId (4 bytes)
        12 => {
            if let Err(err) = mem.write_u32(buf_addr, exec.current_session_id) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 4);
            NtStatus::SUCCESS
        }
        // TokenElevationType (4 bytes): TokenElevationTypeDefault = 1
        18 => {
            if let Err(err) = mem.write_u32(buf_addr, 1) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 4);
            NtStatus::SUCCESS
        }
        // TokenElevation (4 bytes) / TokenIsAppContainer (4 bytes)
        20 | 29 => {
            if let Err(err) = mem.write_u32(buf_addr, 0) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 4);
            NtStatus::SUCCESS
        }
        // TokenStatistics (56 bytes)
        10 => {
            let mut out = [0u8; 56];
            out[0..8].copy_from_slice(&0x0000_03E7u64.to_le_bytes()); // TokenId
            out[8..16].copy_from_slice(&0x0000_03E7u64.to_le_bytes()); // AuthenticationId
            out[24..28].copy_from_slice(&1u32.to_le_bytes()); // TokenType = TokenPrimary
            if let Err(err) = mem.write_bytes(buf_addr, &out) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 56);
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
