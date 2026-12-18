// SPDX-License-Identifier: MIT OR Apache-2.0
//! Memory Manager (`Mm`) modular syscall handlers for `NorthExecutive`.
//!
//! Disjoint manager file: Hydrogen agents working on `Mm` syscalls edit ONLY this file
//! and then run `python scripts/north_port.py sync-ssdt`.

use crate::exec::{NorthExecutive, SyscallArgs, UserMemory};
use north_core::system_calls::nt_create_section as core_create_section;
use north_core::NtStatus;

/// `NtAllocateVirtualMemory(ProcessHandle, BaseAddress, ZeroBits, RegionSize, AllocationType, Protect)`
pub fn nt_allocate_virtual_memory(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    if exec.resolve_process_access(args.arg0).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let base_ptr = args.arg1;
    let size_ptr = args.arg3;
    let alloc_type = args.arg4 as u32;
    let protect = args.arg5 as u32;

    if base_ptr == 0 || size_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let req_base = match mem.read_u64(base_ptr) {
        Ok(v) => v,
        Err(err) => return err,
    };
    let req_size = match mem.read_u64(size_ptr) {
        Ok(v) => v,
        Err(err) => return err,
    };

    match exec
        .vm_table
        .allocate(&mut exec.vm_space, req_base, req_size, alloc_type, protect)
    {
        Ok(alloc) => {
            if let Err(err) = mem.write_u64(base_ptr, alloc.base) {
                return err;
            }
            if let Err(err) = mem.write_u64(size_ptr, alloc.size) {
                return err;
            }
            NtStatus::SUCCESS
        }
        Err(status) => status,
    }
}

/// `NtFreeVirtualMemory(ProcessHandle, BaseAddress, RegionSize, FreeType)`
pub fn nt_free_virtual_memory(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    if exec.resolve_process_access(args.arg0).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let base_ptr = args.arg1;
    let size_ptr = args.arg2;
    let free_type = args.arg3 as u32;

    if base_ptr == 0 || size_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let req_base = match mem.read_u64(base_ptr) {
        Ok(v) => v,
        Err(err) => return err,
    };
    let req_size = match mem.read_u64(size_ptr) {
        Ok(v) => v,
        Err(err) => return err,
    };

    match exec
        .vm_table
        .free(&mut exec.vm_space, req_base, req_size, free_type)
    {
        Ok(freed) => {
            let _ = mem.write_u64(base_ptr, freed.base);
            let _ = mem.write_u64(size_ptr, freed.size);
            NtStatus::SUCCESS
        }
        Err(status) => status,
    }
}

/// `NtProtectVirtualMemory(ProcessHandle, BaseAddress, RegionSize, NewProtect, OldProtect)`
pub fn nt_protect_virtual_memory(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    if exec.resolve_process_access(args.arg0).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let base_ptr = args.arg1;
    let size_ptr = args.arg2;
    let new_protect = args.arg3 as u32;
    let old_protect_ptr = args.arg4;

    if base_ptr == 0 || size_ptr == 0 || old_protect_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let req_base = match mem.read_u64(base_ptr) {
        Ok(v) => v,
        Err(err) => return err,
    };
    let req_size = match mem.read_u64(size_ptr) {
        Ok(v) => v,
        Err(err) => return err,
    };

    match exec.vm_table.protect(req_base, req_size, new_protect) {
        Ok((alloc, old_prot)) => {
            let _ = mem.write_u64(base_ptr, alloc.base);
            let _ = mem.write_u64(size_ptr, alloc.size);
            if let Err(err) = mem.write_u32(old_protect_ptr, old_prot) {
                return err;
            }
            NtStatus::SUCCESS
        }
        Err(status) => status,
    }
}

/// `NtQueryVirtualMemory(ProcessHandle, BaseAddress, MemoryInformationClass, MemoryInformation, MemoryInformationLength, ReturnLength)`
pub fn nt_query_virtual_memory(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    if exec.resolve_process_access(args.arg0).is_err() {
        return NtStatus::INVALID_HANDLE;
    }
    let query_addr = args.arg1;
    let class_id = args.arg2 as u32;
    let buf_addr = args.arg3;
    let buf_len = args.arg4 as usize;
    let retlen_ptr = args.arg5;

    if class_id != 0 {
        return NtStatus::INVALID_INFO_CLASS;
    }
    if buf_len < 48 {
        let _ = mem.write_optional_return_length(retlen_ptr, 48);
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let (base, alloc_base, alloc_prot, region_size, state, protect, mem_type) =
        exec.vm_table.query_basic(&exec.vm_space, query_addr);
    let mut out = [0u8; 48];
    out[0..8].copy_from_slice(&base.to_le_bytes());
    out[8..16].copy_from_slice(&alloc_base.to_le_bytes());
    out[16..20].copy_from_slice(&alloc_prot.to_le_bytes());
    out[24..32].copy_from_slice(&region_size.to_le_bytes());
    out[32..36].copy_from_slice(&state.to_le_bytes());
    out[36..40].copy_from_slice(&protect.to_le_bytes());
    out[40..44].copy_from_slice(&mem_type.to_le_bytes());
    if let Err(err) = mem.write_bytes(buf_addr, &out) {
        return err;
    }
    let _ = mem.write_optional_return_length(retlen_ptr, 48);
    NtStatus::SUCCESS
}

/// `NtCreateSection(SectionHandle, DesiredAccess, ObjectAttributes, MaximumSize, SectionPageProtection, AllocationAttributes)`
pub fn nt_create_section(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let out_ptr = args.arg0;
    let desired_access = args.arg1 as u32;
    let max_size_ptr = args.arg3;
    let protect = args.arg4 as u32;

    if out_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let size = if max_size_ptr != 0 {
        match mem.read_u64(max_size_ptr) {
            Ok(v) => v,
            Err(err) => return err,
        }
    } else {
        4096
    };
    let (handle, _obj) = match core_create_section(
        &mut exec.objects,
        &mut exec.handles,
        &mut exec.sections,
        desired_access,
        size,
        protect,
        None,
    ) {
        Ok(pair) => pair,
        Err(status) => return status,
    };
    if let Err(err) = mem.write_u64(out_ptr, u64::from(handle)) {
        let _ = exec.handles.close(&mut exec.objects, handle);
        return err;
    }
    NtStatus::SUCCESS
}
