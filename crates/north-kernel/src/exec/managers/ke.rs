// SPDX-License-Identifier: MIT OR Apache-2.0
//! Kernel / Dispatcher (`Ke`) modular syscall handlers for `NorthExecutive`.
//!
//! Disjoint manager file: Hydrogen agents working on `Ke` syscalls edit ONLY this file
//! and then run `python scripts/north_port.py sync-ssdt`.

use crate::exec::{NorthExecutive, SyscallArgs, UserMemory};
use north_core::object::HandleValue;
use north_core::system_calls::{
    nt_clear_event as core_clear_event, nt_create_event as core_create_event,
    nt_create_mutant as core_create_mutant, nt_create_semaphore as core_create_semaphore,
    nt_pulse_event as core_pulse_event, nt_query_event_state,
    nt_release_mutant_with_previous as core_release_mutant_with_previous,
    nt_release_semaphore as core_release_semaphore, nt_reset_event as core_reset_event,
    nt_set_event as core_set_event, nt_wait_event,
};
use north_core::NtStatus;

/// `NtCreateEvent(EventHandle, DesiredAccess, ObjectAttributes, EventType, InitialState)`
pub fn nt_create_event(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let out_ptr = args.arg0;
    let desired_access = args.arg1 as u32;
    let event_type = args.arg3 as u32;
    let initial_state = (args.arg4 & 0xFF) != 0;

    if out_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let (handle, _obj) = match core_create_event(
        &mut exec.objects,
        &mut exec.handles,
        &mut exec.events,
        desired_access,
        event_type,
        initial_state,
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

/// `NtSetEvent(EventHandle, PreviousState)`
pub fn nt_set_event(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let Ok(handle) = HandleValue::try_from(args.arg0) else {
        return NtStatus::INVALID_HANDLE;
    };
    let prev_ptr = args.arg1;
    let prev_signaled = nt_query_event_state(&exec.objects, &exec.handles, &exec.events, handle)
        .map(|(_, signaled)| signaled)
        .unwrap_or(false);
    let status = core_set_event(
        &mut exec.objects,
        &exec.handles,
        &mut exec.events,
        &mut exec.scheduler,
        handle,
    );
    if status == NtStatus::SUCCESS && prev_ptr != 0 {
        if let Err(err) = mem.write_u32(prev_ptr, u32::from(prev_signaled)) {
            return err;
        }
    }
    status
}

/// `NtResetEvent(EventHandle, PreviousState)`
pub fn nt_reset_event(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let Ok(handle) = HandleValue::try_from(args.arg0) else {
        return NtStatus::INVALID_HANDLE;
    };
    let prev_ptr = args.arg1;
    match core_reset_event(&mut exec.objects, &exec.handles, &mut exec.events, handle) {
        Ok(prev) => {
            if prev_ptr != 0 {
                if let Err(err) = mem.write_u32(prev_ptr, u32::from(prev)) {
                    return err;
                }
            }
            NtStatus::SUCCESS
        }
        Err(status) => status,
    }
}

/// `NtClearEvent(EventHandle)`
pub fn nt_clear_event(
    exec: &mut NorthExecutive,
    _mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let Ok(handle) = HandleValue::try_from(args.arg0) else {
        return NtStatus::INVALID_HANDLE;
    };
    core_clear_event(&mut exec.objects, &exec.handles, &mut exec.events, handle)
}

/// `NtPulseEvent(EventHandle, PreviousState)`
pub fn nt_pulse_event(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let Ok(handle) = HandleValue::try_from(args.arg0) else {
        return NtStatus::INVALID_HANDLE;
    };
    let prev_ptr = args.arg1;
    match core_pulse_event(
        &mut exec.objects,
        &exec.handles,
        &mut exec.events,
        &mut exec.scheduler,
        handle,
    ) {
        Ok(prev) => {
            if prev_ptr != 0 {
                if let Err(err) = mem.write_u32(prev_ptr, u32::from(prev)) {
                    return err;
                }
            }
            NtStatus::SUCCESS
        }
        Err(status) => status,
    }
}

/// `NtQueryEvent(EventHandle, EventInformationClass, EventInformation, EventInformationLength, ReturnLength)`
pub fn nt_query_event(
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
    let retlen_ptr = args.arg4;

    if class_id != 0 {
        return NtStatus::INVALID_INFO_CLASS;
    }
    if buf_len != 8 {
        return NtStatus::INFO_LENGTH_MISMATCH;
    }
    let (is_notification, signaled) =
        match nt_query_event_state(&exec.objects, &exec.handles, &exec.events, handle) {
            Ok(pair) => pair,
            Err(status) => return status,
        };
    let mut out = [0u8; 8];
    let ev_type = if is_notification { 0u32 } else { 1u32 };
    out[0..4].copy_from_slice(&ev_type.to_le_bytes());
    out[4..8].copy_from_slice(&u32::from(signaled).to_le_bytes());
    if let Err(err) = mem.write_bytes(buf_addr, &out) {
        return err;
    }
    let _ = mem.write_optional_return_length(retlen_ptr, 8);
    NtStatus::SUCCESS
}

/// `NtCreateSemaphore(SemaphoreHandle, DesiredAccess, ObjectAttributes, InitialCount, MaximumCount)`
pub fn nt_create_semaphore(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let out_ptr = args.arg0;
    let desired_access = args.arg1 as u32;
    let initial = args.arg3 as u32;
    let maximum = args.arg4 as u32;

    if out_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let (handle, _obj) = match core_create_semaphore(
        &mut exec.objects,
        &mut exec.handles,
        &mut exec.semaphores,
        desired_access,
        initial,
        maximum,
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

/// `NtReleaseSemaphore(SemaphoreHandle, ReleaseCount, PreviousCount)`
pub fn nt_release_semaphore(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let Ok(handle) = HandleValue::try_from(args.arg0) else {
        return NtStatus::INVALID_HANDLE;
    };
    let release_count = args.arg1 as u32;
    let prev_ptr = args.arg2;
    match core_release_semaphore(
        &mut exec.objects,
        &exec.handles,
        &mut exec.semaphores,
        &mut exec.scheduler,
        handle,
        release_count,
    ) {
        Ok(prev) => {
            if prev_ptr != 0 {
                if let Err(err) = mem.write_u32(prev_ptr, prev) {
                    return err;
                }
            }
            NtStatus::SUCCESS
        }
        Err(status) => status,
    }
}

/// `NtCreateMutant(MutantHandle, DesiredAccess, ObjectAttributes, InitialOwner)`
pub fn nt_create_mutant(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let out_ptr = args.arg0;
    let desired_access = args.arg1 as u32;
    let initial_owner = (args.arg3 & 0xFF) != 0;

    if out_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    let (handle, _obj) = match core_create_mutant(
        &mut exec.objects,
        &mut exec.handles,
        &mut exec.mutants,
        &exec.scheduler,
        desired_access,
        initial_owner,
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

/// `NtReleaseMutant(MutantHandle, PreviousCount)`
pub fn nt_release_mutant(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let Ok(handle) = HandleValue::try_from(args.arg0) else {
        return NtStatus::INVALID_HANDLE;
    };
    let prev_ptr = args.arg1;
    let (status, prev) = core_release_mutant_with_previous(
        &mut exec.objects,
        &exec.handles,
        &mut exec.mutants,
        &mut exec.scheduler,
        handle,
    );
    if status == NtStatus::SUCCESS && prev_ptr != 0 {
        if let Some(prev_count) = prev {
            if let Err(err) = mem.write_u32(prev_ptr, prev_count as u32) {
                return err;
            }
        }
    }
    status
}

/// `NtWaitForSingleObject(Handle, Alertable, Timeout)`
pub fn nt_wait_for_single_object(
    exec: &mut NorthExecutive,
    _mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let Ok(handle) = HandleValue::try_from(args.arg0) else {
        return NtStatus::INVALID_HANDLE;
    };
    nt_wait_event(
        &mut exec.objects,
        &exec.handles,
        &mut exec.events,
        &mut exec.scheduler,
        handle,
    )
}

/// `NtYieldExecution()`
pub fn nt_yield_execution(
    exec: &mut NorthExecutive,
    _mem: &mut dyn UserMemory,
    _args: &SyscallArgs,
) -> NtStatus {
    match exec.scheduler.yield_current() {
        Ok(_) => NtStatus::SUCCESS,
        Err(_) => NtStatus::NO_YIELD_PERFORMED,
    }
}

/// `NtQueryPerformanceCounter(PerformanceCounter, PerformanceFrequency)`
pub fn nt_query_performance_counter(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let counter_ptr = args.arg0;
    let freq_ptr = args.arg1;
    if counter_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    if let Err(err) = mem.write_u64(counter_ptr, exec.tick_count.wrapping_mul(10_000)) {
        return err;
    }
    if freq_ptr != 0 {
        if let Err(err) = mem.write_u64(freq_ptr, 10_000_000) {
            return err;
        }
    }
    NtStatus::SUCCESS
}

/// `NtQuerySystemTime(SystemTime)`
pub fn nt_query_system_time(
    exec: &mut NorthExecutive,
    mem: &mut dyn UserMemory,
    args: &SyscallArgs,
) -> NtStatus {
    let time_ptr = args.arg0;
    if time_ptr == 0 {
        return NtStatus::ACCESS_VIOLATION;
    }
    // 2026-01-01 00:00:00 UTC in 100ns FILETIME ticks + monotonic tick delta
    const BASE_FILETIME: u64 = 134_116_992_000_000_000;
    if let Err(err) = mem.write_u64(time_ptr, BASE_FILETIME.wrapping_add(exec.tick_count)) {
        return err;
    }
    NtStatus::SUCCESS
}
