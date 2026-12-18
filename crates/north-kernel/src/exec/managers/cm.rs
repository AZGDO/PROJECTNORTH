// SPDX-License-Identifier: MIT OR Apache-2.0
//! Configuration Manager / Registry (`Cm`) modular syscall handlers for `NorthExecutive`.
//!
//! Disjoint manager file: Hydrogen agents working on `Cm` syscalls edit ONLY this file
//! and then run `python scripts/north_port.py sync-ssdt`.

use crate::exec::{NorthExecutive, SyscallArgs, UserMemory};
use north_cm::{RegistryError, RegistryHive};
use north_core::object::{HandleValue, ObjectTypeTag};
use north_core::NtStatus;

fn reg_err_status(err: RegistryError) -> NtStatus {
    match err {
        RegistryError::InvalidName => NtStatus::OBJECT_NAME_INVALID,
        RegistryError::NotFound => NtStatus::OBJECT_NAME_NOT_FOUND,
        RegistryError::TableFull => NtStatus::INSUFFICIENT_RESOURCES,
        RegistryError::KeyInUse => NtStatus::CANNOT_DELETE,
        RegistryError::InvalidKey => NtStatus::INVALID_HANDLE,
        RegistryError::ValueTooLarge => NtStatus::BUFFER_TOO_SMALL,
    }
}

/// `NtCreateKey(KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex, Class, CreateOptions)`
pub fn nt_create_key(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let out_ptr = args.arg0;
    let desired_access = args.arg1 as u32;
    let obj_attr_addr = args.arg2;
    if out_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let mut name_buf = [0u8; 64];
    let name_len = match mem.read_object_attributes_name(obj_attr_addr, &mut name_buf) {
        Ok(Some((n, _))) => n,
        Ok(None) => return NtStatus::OBJECT_NAME_INVALID,
        Err(err) => return err,
    };
    let Ok(name) = core::str::from_utf8(&name_buf[..name_len]) else {
        return NtStatus::OBJECT_NAME_INVALID;
    };
    let root = RegistryHive::<32, 64>::root_key();
    let key_idx = match exec.registry.create_key(root, name) {
        Ok(k) => k,
        Err(err) => return reg_err_status(err),
    };
    let obj = match exec.objects.create(ObjectTypeTag::Key) {
        Ok(id) => id,
        Err(err) => return NorthExecutive::object_error_status(err),
    };
    let _ = exec
        .objects
        .set_metadata(obj, ObjectTypeTag::Key, key_idx as u64);
    let handle = match exec
        .handles
        .open(&mut exec.objects, obj, ObjectTypeTag::Key, desired_access)
    {
        Ok(h) => h,
        Err(err) => {
            let _ = exec.objects.dereference(obj, ObjectTypeTag::Key);
            return NorthExecutive::object_error_status(err);
        }
    };
    let _ = exec.objects.dereference(obj, ObjectTypeTag::Key);
    if let Err(err) = mem.write_u64(out_ptr, u64::from(handle)) {
        let _ = exec.handles.close(&mut exec.objects, handle);
        return err;
    }
    NtStatus::SUCCESS
}

/// `NtOpenKey(KeyHandle, DesiredAccess, ObjectAttributes)`
pub fn nt_open_key(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let out_ptr = args.arg0;
    let desired_access = args.arg1 as u32;
    let obj_attr_addr = args.arg2;
    if out_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let mut name_buf = [0u8; 64];
    let name_len = match mem.read_object_attributes_name(obj_attr_addr, &mut name_buf) {
        Ok(Some((n, _))) => n,
        Ok(None) => return NtStatus::OBJECT_NAME_INVALID,
        Err(err) => return err,
    };
    let Ok(path) = core::str::from_utf8(&name_buf[..name_len]) else {
        return NtStatus::OBJECT_NAME_INVALID;
    };
    let key_idx = match exec.registry.open_key(path) {
        Ok(k) => k,
        Err(err) => return reg_err_status(err),
    };
    let obj = match exec.objects.create(ObjectTypeTag::Key) {
        Ok(id) => id,
        Err(err) => return NorthExecutive::object_error_status(err),
    };
    let _ = exec
        .objects
        .set_metadata(obj, ObjectTypeTag::Key, key_idx as u64);
    let handle = match exec
        .handles
        .open(&mut exec.objects, obj, ObjectTypeTag::Key, desired_access)
    {
        Ok(h) => h,
        Err(err) => {
            let _ = exec.objects.dereference(obj, ObjectTypeTag::Key);
            return NorthExecutive::object_error_status(err);
        }
    };
    let _ = exec.objects.dereference(obj, ObjectTypeTag::Key);
    if let Err(err) = mem.write_u64(out_ptr, u64::from(handle)) {
        let _ = exec.handles.close(&mut exec.objects, handle);
        return err;
    }
    NtStatus::SUCCESS
}

/// `NtOpenKeyEx(KeyHandle, DesiredAccess, ObjectAttributes, OpenOptions)`
pub fn nt_open_key_ex(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    nt_open_key(exec, mem, args)
}

/// `NtSetValueKey(KeyHandle, ValueName, TitleIndex, Type, Data, DataSize)`
pub fn nt_set_value_key(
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
    if tag != ObjectTypeTag::Key {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    let key_idx = match exec.objects.metadata(obj, ObjectTypeTag::Key) {
        Ok(v) => v as usize,
        Err(err) => return NorthExecutive::object_error_status(err),
    };
    let mut name_buf = [0u8; 64];
    let name_len = match mem.read_unicode_ascii(args.arg1, &mut name_buf) {
        Ok(n) => n,
        Err(err) => return err,
    };
    let Ok(name) = core::str::from_utf8(&name_buf[..name_len]) else {
        return NtStatus::INVALID_PARAMETER;
    };
    let value_type = args.arg3 as u32;
    let data_addr = args.arg4;
    let data_len = args.arg5 as usize;
    if data_len > north_cm::MAX_VALUE_BYTES {
        return NtStatus::BUFFER_TOO_SMALL;
    }
    let mut data_buf = [0u8; north_cm::MAX_VALUE_BYTES];
    if data_len > 0 {
        if let Err(err) = mem.read_bytes(data_addr, &mut data_buf[..data_len]) {
            return err;
        }
    }
    match exec
        .registry
        .set_value(key_idx, name, value_type, &data_buf[..data_len])
    {
        Ok(()) => NtStatus::SUCCESS,
        Err(err) => reg_err_status(err),
    }
}

/// `NtDeleteKey(KeyHandle)`
pub fn nt_delete_key(
    exec: &mut NorthExecutive,
    _mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let Ok(handle) = HandleValue::try_from(args.arg0) else {
        return NtStatus::INVALID_HANDLE;
    };
    let (obj, tag, _access) = match exec.handles.inspect(handle) {
        Ok(v) => v,
        Err(err) => return NorthExecutive::object_error_status(err),
    };
    if tag != ObjectTypeTag::Key {
        return NtStatus::OBJECT_TYPE_MISMATCH;
    }
    let key_idx = match exec.objects.metadata(obj, ObjectTypeTag::Key) {
        Ok(v) => v as usize,
        Err(err) => return NorthExecutive::object_error_status(err),
    };
    match exec.registry.delete_key(key_idx) {
        Ok(()) => NtStatus::SUCCESS,
        Err(err) => reg_err_status(err),
    }
}
