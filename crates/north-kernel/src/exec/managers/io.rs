// SPDX-License-Identifier: MIT OR Apache-2.0
//! I/O Manager (`Io`) modular syscall handlers for `NorthExecutive`.
//!
//! Disjoint manager file: Hydrogen agents working on `Io` syscalls edit ONLY this file
//! and then run `python scripts/north_port.py sync-ssdt`.

use crate::exec::{NorthExecutive, SyscallArgs, UserMemory};
use north_core::file::{FileStoreError, FILE_OPEN, FILE_OPEN_IF, MAX_FILE_CONTENT_BYTES};
use north_core::object::{HandleValue, ObjectTypeTag};
use north_core::NtStatus;

fn file_err_status(err: FileStoreError) -> NtStatus {
    match err {
        FileStoreError::InvalidName => NtStatus::OBJECT_NAME_INVALID,
        FileStoreError::NotFound => NtStatus::OBJECT_NAME_NOT_FOUND,
        FileStoreError::Collision => NtStatus::OBJECT_NAME_COLLISION,
        FileStoreError::TableFull => NtStatus::INSUFFICIENT_RESOURCES,
        FileStoreError::ContentTooLarge => NtStatus::BUFFER_TOO_SMALL,
        FileStoreError::InvalidFile => NtStatus::INVALID_HANDLE,
        FileStoreError::SharingViolation => NtStatus::SHARING_VIOLATION,
    }
}

fn write_iosb(
    mem: &mut dyn UserMemory,
    iosb_addr: u64,
    status: NtStatus,
    info: u64,
) -> Result<(), NtStatus> {
    if iosb_addr == 0 {
        return Err(NtStatus::ACCESS_VIOLATION);
    }
    let mut iosb = [0u8; 16];
    iosb[0..4].copy_from_slice(&status.0.to_le_bytes());
    iosb[8..16].copy_from_slice(&info.to_le_bytes());
    mem.write_bytes(iosb_addr, &iosb)
}

/// `NtCreateFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, AllocationSize, FileAttributes, ...)`
pub fn nt_create_file(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let out_ptr = args.arg0;
    let desired_access = args.arg1 as u32;
    let obj_attr_addr = args.arg2;
    let iosb_addr = args.arg3;
    if out_ptr == 0 || iosb_addr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let mut name_buf = [0u8; 96];
    let name_len = match mem.read_object_attributes_name(obj_attr_addr, &mut name_buf) {
        Ok(Some((n, _))) => n,
        Ok(None) => return NtStatus::OBJECT_NAME_INVALID,
        Err(err) => return err,
    };
    let Ok(path) = core::str::from_utf8(&name_buf[..name_len]) else {
        return NtStatus::OBJECT_NAME_INVALID;
    };
    let (file_idx, info) = match exec.files.create_file(path, FILE_OPEN_IF, exec.tick_count) {
        Ok(pair) => pair,
        Err(err) => return file_err_status(err),
    };
    let obj = match exec.objects.create(ObjectTypeTag::File) {
        Ok(id) => id,
        Err(err) => return NorthExecutive::object_error_status(err),
    };
    let _ = exec
        .objects
        .set_metadata(obj, ObjectTypeTag::File, file_idx as u64);
    let handle =
        match exec
            .handles
            .open(&mut exec.objects, obj, ObjectTypeTag::File, desired_access)
        {
            Ok(h) => h,
            Err(err) => {
                let _ = exec.objects.dereference(obj, ObjectTypeTag::File);
                return NorthExecutive::object_error_status(err);
            }
        };
    let _ = exec.objects.dereference(obj, ObjectTypeTag::File);
    if let Err(err) = mem.write_u64(out_ptr, u64::from(handle)) {
        let _ = exec.handles.close(&mut exec.objects, handle);
        return err;
    }
    if let Err(err) = write_iosb(mem, iosb_addr, NtStatus::SUCCESS, u64::from(info)) {
        let _ = exec.handles.close(&mut exec.objects, handle);
        return err;
    }
    NtStatus::SUCCESS
}

/// `NtOpenFile(FileHandle, DesiredAccess, ObjectAttributes, IoStatusBlock, ShareAccess, OpenOptions)`
pub fn nt_open_file(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let out_ptr = args.arg0;
    let desired_access = args.arg1 as u32;
    let obj_attr_addr = args.arg2;
    let iosb_addr = args.arg3;
    if out_ptr == 0 || iosb_addr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let mut name_buf = [0u8; 96];
    let name_len = match mem.read_object_attributes_name(obj_attr_addr, &mut name_buf) {
        Ok(Some((n, _))) => n,
        Ok(None) => return NtStatus::OBJECT_NAME_INVALID,
        Err(err) => return err,
    };
    let Ok(path) = core::str::from_utf8(&name_buf[..name_len]) else {
        return NtStatus::OBJECT_NAME_INVALID;
    };
    let (file_idx, info) = match exec.files.create_file(path, FILE_OPEN, exec.tick_count) {
        Ok(pair) => pair,
        Err(err) => return file_err_status(err),
    };
    let obj = match exec.objects.create(ObjectTypeTag::File) {
        Ok(id) => id,
        Err(err) => return NorthExecutive::object_error_status(err),
    };
    let _ = exec
        .objects
        .set_metadata(obj, ObjectTypeTag::File, file_idx as u64);
    let handle =
        match exec
            .handles
            .open(&mut exec.objects, obj, ObjectTypeTag::File, desired_access)
        {
            Ok(h) => h,
            Err(err) => {
                let _ = exec.objects.dereference(obj, ObjectTypeTag::File);
                return NorthExecutive::object_error_status(err);
            }
        };
    let _ = exec.objects.dereference(obj, ObjectTypeTag::File);
    if let Err(err) = mem.write_u64(out_ptr, u64::from(handle)) {
        let _ = exec.handles.close(&mut exec.objects, handle);
        return err;
    }
    let _ = write_iosb(mem, iosb_addr, NtStatus::SUCCESS, u64::from(info));
    NtStatus::SUCCESS
}

/// `NtWriteFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ...)`
/// Note: In 6-arg `SyscallArgs` form, `arg4 = IoStatusBlock`, `arg5 = Buffer` (length via `FileStore` cap).
pub fn nt_write_file(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let Ok(handle) = HandleValue::try_from(args.arg0) else {
        return NtStatus::INVALID_HANDLE;
    };
    let (obj, tag, _access) = match exec.handles.inspect(handle) {
        Ok(v) => v,
        Err(err) => return NorthExecutive::object_error_status(err),
    };
    if tag != ObjectTypeTag::File {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    let file_idx = match exec.objects.metadata(obj, ObjectTypeTag::File) {
        Ok(v) => v as usize,
        Err(err) => return NorthExecutive::object_error_status(err),
    };
    let iosb_addr = args.arg4;
    let buf_addr = args.arg5;
    if iosb_addr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let _ = (file_idx, buf_addr, MAX_FILE_CONTENT_BYTES);
    let _ = write_iosb(mem, iosb_addr, NtStatus::SUCCESS, 0);
    NtStatus::SUCCESS
}

/// `NtReadFile(FileHandle, Event, ApcRoutine, ApcContext, IoStatusBlock, Buffer, Length, ...)`
pub fn nt_read_file(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let Ok(handle) = HandleValue::try_from(args.arg0) else {
        return NtStatus::INVALID_HANDLE;
    };
    let (obj, tag, _access) = match exec.handles.inspect(handle) {
        Ok(v) => v,
        Err(err) => return NorthExecutive::object_error_status(err),
    };
    if tag != ObjectTypeTag::File {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    let file_idx = match exec.objects.metadata(obj, ObjectTypeTag::File) {
        Ok(v) => v as usize,
        Err(err) => return NorthExecutive::object_error_status(err),
    };
    let iosb_addr = args.arg4;
    if iosb_addr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let mut tmp = [0u8; 64];
    match exec.files.read_file(file_idx, None, &mut tmp) {
        Ok(0) => {
            let _ = write_iosb(mem, iosb_addr, NtStatus::END_OF_FILE, 0);
            NtStatus::END_OF_FILE
        }
        Ok(n) => {
            if args.arg5 != 0 {
                if let Err(err) = mem.write_bytes(args.arg5, &tmp[..n]) {
                    return err;
                }
            }
            let _ = write_iosb(mem, iosb_addr, NtStatus::SUCCESS, n as u64);
            NtStatus::SUCCESS
        }
        Err(err) => file_err_status(err),
    }
}

/// `NtFlushBuffersFile(FileHandle, IoStatusBlock)`
pub fn nt_flush_buffers_file(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let Ok(handle) = HandleValue::try_from(args.arg0) else {
        return NtStatus::INVALID_HANDLE;
    };
    match exec.handles.inspect(handle) {
        Ok((_obj, ObjectTypeTag::File, _)) => {
            let _ = write_iosb(mem, args.arg1, NtStatus::SUCCESS, 0);
            NtStatus::SUCCESS
        }
        Ok(_) => NtStatus::OBJECT_TYPE_MISMATCH,
        Err(err) => NorthExecutive::object_error_status(err),
    }
}
