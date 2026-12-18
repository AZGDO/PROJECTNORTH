// SPDX-License-Identifier: MIT OR Apache-2.0
//! Object Manager (`Ob`) modular syscall handlers for `NorthExecutive`.
//!
//! Disjoint manager file: Hydrogen agents working on `Ob` syscalls edit ONLY this file
//! and then run `python scripts/north_port.py sync-ssdt`.

use crate::exec::contracts::object::OBJECT_INFO_CLASS_TABLE;
use crate::exec::{
    NorthExecutive, SyscallArgs, UserMemory, CURRENT_PROCESS_HANDLE, CURRENT_THREAD_HANDLE,
};
use north_core::object::HandleValue;
use north_core::system_calls::{
    nt_close as core_close, HANDLE_FLAG_INHERIT, HANDLE_FLAG_PROTECT_FROM_CLOSE,
};
use north_core::NtStatus;

const DUPLICATE_CLOSE_SOURCE: u32 = 0x0001;
const DUPLICATE_SAME_ACCESS: u32 = 0x0002;
const DUPLICATE_SAME_ATTRIBUTES: u32 = 0x0004;

/// `NtClose(HANDLE Handle)`
pub fn nt_close(
    exec: &mut NorthExecutive,
    _mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let Ok(handle) = HandleValue::try_from(args.arg0) else {
        return NtStatus::INVALID_HANDLE;
    };
    core_close(&mut exec.objects, &mut exec.handles, handle)
}

/// `NtDuplicateObject(SourceProcess, SourceHandle, TargetProcess, TargetHandle, DesiredAccess, HandleAttributes, Options)`
pub fn nt_duplicate_object(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let source_proc = args.arg0;
    let source_handle_raw = args.arg1;
    let target_proc = args.arg2;
    let target_handle_ptr = args.arg3;
    let desired_access = args.arg4 as u32;
    let handle_attributes = args.arg5 as u32;
    let options = args.arg(6) as u32;
    let _ = handle_attributes;

    if exec.resolve_process_access(source_proc).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    if target_proc != 0 && exec.resolve_process_access(target_proc).is_err() {
        return NtStatus::INVALID_HANDLE;
    }

    // Handle pseudo-handles (-1 process, -2 thread) by creating real backing objects if needed
    if source_handle_raw == CURRENT_PROCESS_HANDLE || source_handle_raw == CURRENT_THREAD_HANDLE {
        if target_handle_ptr == 0 {
            return NtStatus::SUCCESS;
        }
        let tag = if source_handle_raw == CURRENT_PROCESS_HANDLE {
            north_core::object::ObjectTypeTag::Process
        } else {
            north_core::object::ObjectTypeTag::Thread
        };
        let access = if options & DUPLICATE_SAME_ACCESS != 0 {
            0x001F_FFFF
        } else {
            desired_access
        };
        let obj = match exec.objects.create(tag) {
            Ok(id) => id,
            Err(err) => return NorthExecutive::object_error_status(err),
        };
        let dup = match exec.handles.open(&mut exec.objects, obj, tag, access) {
            Ok(h) => h,
            Err(err) => {
                let _ = exec.objects.dereference(obj, tag);
                return NorthExecutive::object_error_status(err);
            }
        };
        // Drop creator reference so handle owns object lifetime
        let _ = exec.objects.dereference(obj, tag);
        if let Err(err) = mem.write_u64(target_handle_ptr, u64::from(dup)) {
            let _ = exec.handles.close(&mut exec.objects, dup);
            return err;
        }
        return NtStatus::SUCCESS;
    }

    let Ok(source_handle) = HandleValue::try_from(source_handle_raw) else {
        return NtStatus::INVALID_HANDLE;
    };
    let (obj, tag, orig_access) = match exec.handles.inspect(source_handle) {
        Ok(tuple) => tuple,
        Err(err) => return NorthExecutive::object_error_status(err),
    };
    let orig_attrs = exec.handles.attributes(source_handle).unwrap_or(0);
    let granted = if options & DUPLICATE_SAME_ACCESS != 0 {
        orig_access
    } else {
        desired_access
    };

    if target_handle_ptr != 0 {
        let dup = match exec.handles.open(&mut exec.objects, obj, tag, granted) {
            Ok(h) => h,
            Err(err) => return NorthExecutive::object_error_status(err),
        };
        if options & DUPLICATE_SAME_ATTRIBUTES != 0 {
            let _ = exec.handles.set_attributes(dup, orig_attrs);
        }
        if let Err(err) = mem.write_u64(target_handle_ptr, u64::from(dup)) {
            let _ = exec.handles.close(&mut exec.objects, dup);
            return err;
        }
    }

    if options & DUPLICATE_CLOSE_SOURCE != 0 {
        let _ = exec.handles.close(&mut exec.objects, source_handle);
    }
    NtStatus::SUCCESS
}

/// `NtQueryObject(Handle, ObjectInformationClass, ObjectInformation, ObjectInformationLength, ReturnLength)`
pub fn nt_query_object(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let raw_handle = args.arg0;
    let class_id = args.arg1 as u32;
    let buf_addr = args.arg2;
    let buf_len = args.arg3 as usize;
    let retlen_ptr = args.arg4;

    // Class 3 (ObjectTypesInformation) accepts NULL handle on Windows.
    let (obj_idx, tag, granted_access, attrs) = if class_id == 3 && raw_handle == 0 {
        (
            0usize,
            north_core::object::ObjectTypeTag::Directory,
            0x001F_FFFFu32,
            0u32,
        )
    } else {
        let Ok(handle) = HandleValue::try_from(raw_handle) else {
            return NtStatus::INVALID_HANDLE;
        };
        let Ok((idx, tag, access)) = exec.handles.inspect(handle) else {
            return NtStatus::INVALID_HANDLE;
        };
        let attrs = exec.handles.attributes(handle).unwrap_or(0);
        (idx, tag, access, attrs)
    };

    // Data-driven validation from live-harvested Windows contract table!
    let contract = match OBJECT_INFO_CLASS_TABLE.validate_query(
        class_id,
        granted_access,
        buf_addr as usize,
        buf_len,
    ) {
        Ok(c) => c,
        Err(status) => {
            if let Some(c) = OBJECT_INFO_CLASS_TABLE.lookup(class_id) {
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
        // ObjectBasicInformation (56 bytes)
        0 => {
            let mut out = [0u8; 56];
            out[0..4].copy_from_slice(&attrs.to_le_bytes());
            out[4..8].copy_from_slice(&granted_access.to_le_bytes());
            let handles = exec.handles.handle_count_for_object(obj_idx, tag) as u32;
            let refs = exec.objects.references(obj_idx, tag).unwrap_or(1);
            out[8..12].copy_from_slice(&handles.to_le_bytes());
            out[12..16].copy_from_slice(&refs.to_le_bytes());
            if let Err(err) = mem.write_bytes(buf_addr, &out) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 56);
            NtStatus::SUCCESS
        }
        // ObjectHandleFlagInformation (2 bytes)
        4 => {
            let out = [
                u8::from(attrs & HANDLE_FLAG_INHERIT != 0),
                u8::from(attrs & HANDLE_FLAG_PROTECT_FROM_CLOSE != 0),
            ];
            if let Err(err) = mem.write_bytes(buf_addr, &out) {
                return err;
            }
            let _ = mem.write_optional_return_length(retlen_ptr, 2);
            NtStatus::SUCCESS
        }
        // Remaining harvested classes: zero-fill validated minimum length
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

/// `NtSetInformationObject(Handle, ObjectInformationClass, ObjectInformation, ObjectInformationLength)`
pub fn nt_set_information_object(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let Ok(handle) = HandleValue::try_from(args.arg0) else {
        return NtStatus::INVALID_HANDLE;
    };
    let class_id = args.arg1 as u32;
    let buf_addr = args.arg2;
    let buf_len = args.arg3 as usize;

    if class_id != 4 {
        return NtStatus::INVALID_INFO_CLASS;
    }
    if buf_len != 2 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let mut flags = [0u8; 2];
    if let Err(err) = mem.read_bytes(buf_addr, &mut flags) {
        return err;
    }
    let mut attrs = 0u32;
    if flags[0] != 0 {
        attrs |= HANDLE_FLAG_INHERIT;
    }
    if flags[1] != 0 {
        attrs |= HANDLE_FLAG_PROTECT_FROM_CLOSE;
    }
    match exec.handles.set_attributes(handle, attrs) {
        Ok(()) => NtStatus::SUCCESS,
        Err(err) => NorthExecutive::object_error_status(err),
    }
}

/// `NtCompareObjects(FirstObjectHandle, SecondObjectHandle)`
pub fn nt_compare_objects(
    exec: &mut NorthExecutive,
    _mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let Ok(h1) = HandleValue::try_from(args.arg0) else {
        return NtStatus::INVALID_HANDLE;
    };
    let Ok(h2) = HandleValue::try_from(args.arg1) else {
        return NtStatus::INVALID_HANDLE;
    };
    let Ok((o1, t1, _)) = exec.handles.inspect(h1) else {
        return NtStatus::INVALID_HANDLE;
    };
    let Ok((o2, t2, _)) = exec.handles.inspect(h2) else {
        return NtStatus::INVALID_HANDLE;
    };
    if o1 == o2 && t1 == t2 {
        NtStatus::SUCCESS
    } else {
        NtStatus(0xC000_0237) // STATUS_NOT_SAME_OBJECT
    }
}
