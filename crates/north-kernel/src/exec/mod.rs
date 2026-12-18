// SPDX-License-Identifier: MIT OR Apache-2.0
//! Modular `#![no_std]` PROJECTNORTH NT Executive and O(1) 489-entry x64 SSDT runtime.
//!
//! Architectural design:
//! - One unified `NorthExecutive` composes all kernel subsystem tables (`Ob`, `Ke`,
//!   `Ps`, `Mm`, `Io`, `Cm`, `Se`, `Ex`, `Alpc`, etc.) without duplicating state in
//!   `north-boot/src/lib.rs` or giant const-generic signatures in `system_calls.rs`.
//! - All 489 Windows 11 24H2 / Server 2025 x64 syscalls route in O(1) through
//!   `ssdt_table::SSDT_TABLE` to 15 completely disjoint per-manager modules under
//!   `exec/managers/*.rs`, enabling 15 parallel agents with zero merge conflicts.
//! - User-mode buffer access goes through the `UserMemory` trait so the exact same
//!   `#![no_std]` syscall implementations run in host unit tests, the live Windows
//!   differential oracle (`north-oracle`), and bare-metal UEFI/QEMU (`north-boot`).

pub mod contracts;
pub mod managers;
pub mod ssdt_table;

use north_cm::RegistryHive;
use north_core::file::FileStore;
use north_core::object::{HandleTable, HandleValue, ObjectError, ObjectTable, ObjectTypeTag};
use north_core::object_namespace::ObjectDirectory;
use north_core::port::PortObjectTable;
use north_core::scheduler::Scheduler;
use north_core::system_calls::{
    DirectoryObjectTable, EventObjectTable, MutantObjectTable, SectionObjectTable,
    SemaphoreObjectTable, SymbolicLinkObjectTable, TimerObjectTable,
};
use north_core::system_service::{
    SystemServiceNumber, SystemServiceTableKind, CANONICAL_SERVICE_MASK,
};
use north_core::NtStatus;
use north_io::{DeviceStack, PendingIoQueue};
use north_mm::virtual_memory::VirtualMemoryTable;
use north_mm::virtual_space::VirtualSpaceAllocator;

/// Windows x64 pseudo-handles.
pub const CURRENT_PROCESS_HANDLE: u64 = u64::MAX; // -1
pub const CURRENT_THREAD_HANDLE: u64 = u64::MAX - 1; // -2
pub const CURRENT_PROCESS_TOKEN_HANDLE: u64 = u64::MAX - 3; // -4
pub const CURRENT_THREAD_TOKEN_HANDLE: u64 = u64::MAX - 4; // -5

/// Highest canonical user-mode address on 4-level x64 paging.
pub const MAX_USER_ADDRESS: u64 = 0x0000_7FFF_FFFF_0000;

/// Full access mask granted to current-process / current-thread pseudo-handles.
pub const PSEUDO_PROCESS_FULL_ACCESS: u32 = 0x001F_FFFF;
pub const PSEUDO_THREAD_FULL_ACCESS: u32 = 0x001F_FFFF;
pub const DEFAULT_TOKEN_ACCESS: u32 = 0x000F_01FF;

/// Raw x64 syscall arguments (rcx/r10, rdx, r8, r9, plus up to 8 stack parameters).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SyscallArgs {
    pub arg0: u64,
    pub arg1: u64,
    pub arg2: u64,
    pub arg3: u64,
    pub arg4: u64,
    pub arg5: u64,
    pub extra: [u64; 6],
}

impl SyscallArgs {
    #[must_use]
    pub const fn new(arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> Self {
        Self {
            arg0,
            arg1,
            arg2,
            arg3,
            arg4,
            arg5,
            extra: [0; 6],
        }
    }

    #[must_use]
    pub const fn from_slice(raw: &[u64]) -> Self {
        const fn at(slice: &[u64], idx: usize) -> u64 {
            if idx < slice.len() {
                slice[idx]
            } else {
                0
            }
        }
        Self {
            arg0: at(raw, 0),
            arg1: at(raw, 1),
            arg2: at(raw, 2),
            arg3: at(raw, 3),
            arg4: at(raw, 4),
            arg5: at(raw, 5),
            extra: [
                at(raw, 6),
                at(raw, 7),
                at(raw, 8),
                at(raw, 9),
                at(raw, 10),
                at(raw, 11),
            ],
        }
    }

    #[must_use]
    pub const fn arg(&self, index: usize) -> u64 {
        match index {
            0 => self.arg0,
            1 => self.arg1,
            2 => self.arg2,
            3 => self.arg3,
            4 => self.arg4,
            5 => self.arg5,
            6..=11 => self.extra[index - 6],
            _ => 0,
        }
    }
}

/// Abstract user-mode memory interface shared by host tests, differential oracle,
/// and bare-metal ring-3 syscall entry.
pub trait UserMemory {
    fn read_bytes(&self, addr: u64, dst: &mut [u8]) -> Result<(), NtStatus>;
    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), NtStatus>;

    fn read_u32(&self, addr: u64) -> Result<u32, NtStatus> {
        let mut buf = [0u8; 4];
        self.read_bytes(addr, &mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn write_u32(&mut self, addr: u64, value: u32) -> Result<(), NtStatus> {
        self.write_bytes(addr, &value.to_le_bytes())
    }

    fn read_u64(&self, addr: u64) -> Result<u64, NtStatus> {
        let mut buf = [0u8; 8];
        self.read_bytes(addr, &mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn write_u64(&mut self, addr: u64, value: u64) -> Result<(), NtStatus> {
        self.write_bytes(addr, &value.to_le_bytes())
    }

    /// Write an optional `PULONG ReturnLength` pointer (no-op if `addr == 0`).
    fn write_optional_return_length(&mut self, addr: u64, value: u32) -> Result<(), NtStatus> {
        if addr == 0 {
            return Ok(());
        }
        self.write_u32(addr, value)
    }

    /// Read a `UNICODE_STRING` (16 bytes on x64) into an ASCII buffer for internal table keys.
    fn read_unicode_ascii(&self, unicode_str_addr: u64, out: &mut [u8]) -> Result<usize, NtStatus> {
        if unicode_str_addr == 0 {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let mut hdr = [0u8; 16];
        self.read_bytes(unicode_str_addr, &mut hdr)?;
        let len_bytes = u16::from_le_bytes([hdr[0], hdr[1]]) as usize;
        let max_bytes = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
        let buf_ptr = u64::from_le_bytes([
            hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
        ]);
        if len_bytes % 2 != 0 || max_bytes % 2 != 0 || len_bytes > max_bytes {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let char_count = len_bytes / 2;
        if char_count > out.len() {
            return Err(NtStatus::OBJECT_NAME_INVALID);
        }
        if char_count == 0 {
            return Ok(0);
        }
        if buf_ptr == 0 {
            return Err(NtStatus::ACCESS_VIOLATION);
        }
        let mut idx = 0;
        while idx < char_count {
            let mut ch = [0u8; 2];
            self.read_bytes(buf_ptr + (idx * 2) as u64, &mut ch)?;
            let code_unit = u16::from_le_bytes(ch);
            out[idx] = if code_unit <= 0x7f {
                code_unit as u8
            } else {
                b'?'
            };
            idx += 1;
        }
        Ok(char_count)
    }

    /// Read `ObjectAttributes.ObjectName` (x64 offset +16) as ASCII if present.
    fn read_object_attributes_name(
        &self,
        obj_attr_addr: u64,
        out: &mut [u8],
    ) -> Result<Option<(usize, u32)>, NtStatus> {
        if obj_attr_addr == 0 {
            return Ok(None);
        }
        let mut raw = [0u8; 48];
        self.read_bytes(obj_attr_addr, &mut raw)?;
        let length = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
        if length != 48 {
            return Err(NtStatus::INVALID_PARAMETER);
        }
        let name_ptr = u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let attrs = u32::from_le_bytes([raw[24], raw[25], raw[26], raw[27]]);
        if name_ptr == 0 {
            return Ok(None);
        }
        let n = self.read_unicode_ascii(name_ptr, out)?;
        Ok(Some((n, attrs)))
    }
}

/// Safe `#![no_std]` virtual-buffer `UserMemory` implementation for host tests and `north-oracle`.
pub struct SliceUserMemory<'a> {
    pub base: u64,
    pub buffer: &'a mut [u8],
}

impl<'a> SliceUserMemory<'a> {
    pub fn new(base: u64, buffer: &'a mut [u8]) -> Self {
        Self { base, buffer }
    }

    fn resolve_range(&self, addr: u64, len: usize) -> Result<core::ops::Range<usize>, NtStatus> {
        if len == 0 {
            return Ok(0..0);
        }
        if addr == 0 || addr >= MAX_USER_ADDRESS {
            return Err(NtStatus::ACCESS_VIOLATION);
        }
        let Some(offset) = addr.checked_sub(self.base) else {
            return Err(NtStatus::ACCESS_VIOLATION);
        };
        let Ok(start) = usize::try_from(offset) else {
            return Err(NtStatus::ACCESS_VIOLATION);
        };
        let Some(end) = start.checked_add(len) else {
            return Err(NtStatus::ACCESS_VIOLATION);
        };
        if end > self.buffer.len() {
            return Err(NtStatus::ACCESS_VIOLATION);
        }
        Ok(start..end)
    }
}

impl UserMemory for SliceUserMemory<'_> {
    fn read_bytes(&self, addr: u64, dst: &mut [u8]) -> Result<(), NtStatus> {
        let range = self.resolve_range(addr, dst.len())?;
        dst.copy_from_slice(&self.buffer[range]);
        Ok(())
    }

    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), NtStatus> {
        let range = self.resolve_range(addr, src.len())?;
        self.buffer[range].copy_from_slice(src);
        Ok(())
    }
}

/// Bare-metal ring-3 pointer adapter for `north-boot` syscall dispatch.
///
/// Validates canonical user-mode range bounds before touching memory.
pub struct RawUserMemory;

impl RawUserMemory {
    fn check_user_range(addr: u64, len: usize) -> Result<(), NtStatus> {
        if len == 0 {
            return Ok(());
        }
        if addr == 0 || addr >= MAX_USER_ADDRESS {
            return Err(NtStatus::ACCESS_VIOLATION);
        }
        let Some(end) = addr.checked_add(len as u64) else {
            return Err(NtStatus::ACCESS_VIOLATION);
        };
        if end > MAX_USER_ADDRESS {
            return Err(NtStatus::ACCESS_VIOLATION);
        }
        Ok(())
    }
}

impl UserMemory for RawUserMemory {
    fn read_bytes(&self, addr: u64, dst: &mut [u8]) -> Result<(), NtStatus> {
        Self::check_user_range(addr, dst.len())?;
        if !dst.is_empty() {
            // SAFETY: Caller has validated that `addr..addr+len` is mapped user memory
            // in the active CR3 address space (or guarded by kernel page-fault recovery).
            unsafe {
                core::ptr::copy_nonoverlapping(addr as *const u8, dst.as_mut_ptr(), dst.len());
            }
        }
        Ok(())
    }

    fn write_bytes(&mut self, addr: u64, src: &[u8]) -> Result<(), NtStatus> {
        Self::check_user_range(addr, src.len())?;
        if !src.is_empty() {
            // SAFETY: Caller has validated that `addr..addr+len` is writable user memory
            // in the active CR3 address space (or guarded by kernel page-fault recovery).
            unsafe {
                core::ptr::copy_nonoverlapping(src.as_ptr(), addr as *mut u8, src.len());
            }
        }
        Ok(())
    }
}

/// Uniform handler signature for all 489 x64 NT syscalls in `NorthExecutive`.
pub type SyscallFn = fn(&mut NorthExecutive, &mut dyn UserMemory, &SyscallArgs) -> NtStatus;

/// Metadata and function pointer for one slot in the 489-entry Win11 24H2 SSDT.
#[derive(Clone, Copy)]
pub struct SyscallMeta {
    pub number: u16,
    pub name: &'static str,
    pub manager: &'static str,
    pub implemented: bool,
    pub handler: SyscallFn,
}

/// Default handler for syscalls not yet implemented in `exec/managers/*.rs`.
pub fn unimplemented_handler(
    _exec: &mut NorthExecutive,
    _mem: &mut dyn UserMemory,
    _args: &SyscallArgs,
) -> NtStatus {
    NtStatus::NOT_IMPLEMENTED
}

/// Unified `#![no_std]` NT Executive state shared across all 15 syscall managers.
pub struct NorthExecutive {
    pub objects: ObjectTable<64>,
    pub handles: HandleTable<64>,
    pub namespace: ObjectDirectory<32>,
    pub directories: DirectoryObjectTable<8, 16>,
    pub symlinks: SymbolicLinkObjectTable<16>,
    pub events: EventObjectTable<16, 4>,
    pub semaphores: SemaphoreObjectTable<8, 4>,
    pub mutants: MutantObjectTable<8, 4>,
    pub timers: TimerObjectTable<8, 4>,
    pub sections: SectionObjectTable<8>,
    pub ports: PortObjectTable<8, 16, 8>,
    pub scheduler: Scheduler<16>,
    pub files: FileStore<16>,
    pub registry: RegistryHive<32, 64>,
    pub devices: DeviceStack<8>,
    pub pending_io: PendingIoQueue<8>,
    pub vm_space: VirtualSpaceAllocator<32>,
    pub vm_table: VirtualMemoryTable<16, 64>,
    pub next_luid: u64,
    pub privileges_mask: u64,
    pub impersonation_active: bool,
    pub current_process_id: u64,
    pub inherited_from_pid: u64,
    pub current_thread_id: u64,
    pub current_session_id: u32,
    pub peb_base_address: u64,
    pub teb_base_address: u64,
    pub process_priority_boost: u32,
    pub process_io_priority: u32,
    pub process_execute_flags: u32,
    pub thread_priority_boost: u32,
    pub thread_io_priority: u32,
    pub thread_page_priority: u32,
    pub thread_hide_from_debugger: bool,
    pub tick_count: u64,
    pub last_syscall_number: u16,
    pub last_syscall_arg0: u64,
    pub dispatch_count: u64,
}

impl NorthExecutive {
    /// Construct a fresh executive instance with a 64 MiB default user virtual window
    /// (`0x0001_0000..0x0401_0000`) and a booted initial thread.
    #[must_use]
    pub fn new() -> Self {
        let mut scheduler = Scheduler::new();
        if let Ok(tid) = scheduler.spawn(8, 10) {
            let _ = scheduler.schedule_next();
            let _ = tid;
        }
        let vm_space = VirtualSpaceAllocator::new(0x10, 0x4000)
            .expect("valid default user virtual address range");
        Self {
            objects: ObjectTable::new(),
            handles: HandleTable::new(),
            namespace: ObjectDirectory::new(true),
            directories: DirectoryObjectTable::new(),
            symlinks: SymbolicLinkObjectTable::new(),
            events: EventObjectTable::new(),
            semaphores: SemaphoreObjectTable::new(),
            mutants: MutantObjectTable::new(),
            timers: TimerObjectTable::new(),
            sections: SectionObjectTable::new(),
            ports: PortObjectTable::new(),
            scheduler,
            files: FileStore::new(true),
            registry: RegistryHive::new(true),
            devices: DeviceStack::new(),
            pending_io: PendingIoQueue::new(),
            vm_space,
            vm_table: VirtualMemoryTable::new(),
            next_luid: 0x0001_0000,
            privileges_mask: 0x0000_0000_0010_0000,
            impersonation_active: false,
            current_process_id: 4,
            inherited_from_pid: 0,
            current_thread_id: 8,
            current_session_id: 1,
            peb_base_address: 0x0000_0000_7FF0_0000,
            teb_base_address: 0x0000_0000_7FF0_2000,
            process_priority_boost: 0,
            process_io_priority: 2,
            process_execute_flags: 0x0000_0020,
            thread_priority_boost: 0,
            thread_io_priority: 2,
            thread_page_priority: 5,
            thread_hide_from_debugger: false,
            tick_count: 1,
            last_syscall_number: 0,
            last_syscall_arg0: 0,
            dispatch_count: 0,
        }
    }

    /// O(1) Win11 24H2 / Server 2025 x64 SSDT syscall dispatch.
    pub fn dispatch_syscall(
        &mut self,
        mem: &mut dyn UserMemory,
        raw_service_number: u32,
        args: &SyscallArgs,
    ) -> NtStatus {
        if raw_service_number & !CANONICAL_SERVICE_MASK != 0 {
            return NtStatus(0xC000_001C); // STATUS_INVALID_SYSTEM_SERVICE
        }
        let Some(number) = SystemServiceNumber::new(raw_service_number) else {
            return NtStatus(0xC000_001C);
        };
        if number.table() != SystemServiceTableKind::Nt {
            return NtStatus(0xC000_001C);
        }
        let index = usize::from(number.index());
        let Some(meta) = ssdt_table::SSDT_TABLE.get(index) else {
            return NtStatus(0xC000_001C);
        };
        self.dispatch_count = self.dispatch_count.wrapping_add(1);
        self.tick_count = self.tick_count.wrapping_add(1);
        self.last_syscall_number = meta.number;
        self.last_syscall_arg0 = args.arg0;
        (meta.handler)(self, mem, args)
    }

    /// Look up a syscall slot by exact NT name (e.g. `"NtQueryInformationProcess"`).
    #[must_use]
    pub fn lookup_by_name(name: &str) -> Option<&'static SyscallMeta> {
        ssdt_table::SSDT_TABLE
            .iter()
            .find(|entry| entry.name == name)
    }

    /// Look up a syscall slot by Win11 24H2 service number.
    #[must_use]
    pub fn lookup_by_number(number: u16) -> Option<&'static SyscallMeta> {
        ssdt_table::SSDT_TABLE.get(usize::from(number))
    }

    /// Returns `(wired_handler_count, total_ssdt_entries)`.
    #[must_use]
    pub const fn coverage_stats() -> (usize, usize) {
        (ssdt_table::SSDT_WIRED_COUNT, ssdt_table::SSDT_ENTRY_COUNT)
    }

    /// Resolve a process handle (pseudo `-1` or handle table entry) to its granted access.
    pub fn resolve_process_access(&self, raw_handle: u64) -> Result<u32, NtStatus> {
        if raw_handle == CURRENT_PROCESS_HANDLE {
            return Ok(PSEUDO_PROCESS_FULL_ACCESS);
        }
        let Ok(handle) = HandleValue::try_from(raw_handle) else {
            return Err(NtStatus::INVALID_HANDLE);
        };
        match self.handles.inspect(handle) {
            Ok((_obj, ObjectTypeTag::Process, access)) => Ok(access),
            Ok(_) => Err(NtStatus::OBJECT_TYPE_MISMATCH),
            Err(_) => Err(NtStatus::INVALID_HANDLE),
        }
    }

    /// Resolve a thread handle (pseudo `-2` or handle table entry) to its granted access.
    pub fn resolve_thread_access(&self, raw_handle: u64) -> Result<u32, NtStatus> {
        if raw_handle == CURRENT_THREAD_HANDLE {
            return Ok(PSEUDO_THREAD_FULL_ACCESS);
        }
        let Ok(handle) = HandleValue::try_from(raw_handle) else {
            return Err(NtStatus::INVALID_HANDLE);
        };
        match self.handles.inspect(handle) {
            Ok((_obj, ObjectTypeTag::Thread, access)) => Ok(access),
            Ok(_) => Err(NtStatus::OBJECT_TYPE_MISMATCH),
            Err(_) => Err(NtStatus::INVALID_HANDLE),
        }
    }

    /// Resolve a token handle (pseudo `-4`/`-5` or handle table entry) to its granted access.
    pub fn resolve_token_access(&self, raw_handle: u64) -> Result<u32, NtStatus> {
        if raw_handle == CURRENT_PROCESS_TOKEN_HANDLE || raw_handle == CURRENT_THREAD_TOKEN_HANDLE {
            return Ok(DEFAULT_TOKEN_ACCESS);
        }
        let Ok(handle) = HandleValue::try_from(raw_handle) else {
            return Err(NtStatus::INVALID_HANDLE);
        };
        match self.handles.inspect(handle) {
            Ok((_obj, ObjectTypeTag::Token, access)) => Ok(access),
            Ok(_) => Err(NtStatus::OBJECT_TYPE_MISMATCH),
            Err(_) => Err(NtStatus::INVALID_HANDLE),
        }
    }

    /// Map `ObjectError` to canonical NTSTATUS.
    #[must_use]
    pub const fn object_error_status(err: ObjectError) -> NtStatus {
        match err {
            ObjectError::InvalidHandle | ObjectError::InvalidObject => NtStatus::INVALID_HANDLE,
            ObjectError::TypeMismatch => NtStatus::OBJECT_TYPE_MISMATCH,
            ObjectError::AccessDenied => NtStatus::ACCESS_DENIED,
            ObjectError::TableFull | ObjectError::HandleTableFull => {
                NtStatus::INSUFFICIENT_RESOURCES
            }
            ObjectError::ReferenceOverflow => NtStatus::UNSUCCESSFUL,
            ObjectError::SecurityDescriptorTooLarge | ObjectError::Security(_) => {
                NtStatus::INVALID_SECURITY_DESCR
            }
        }
    }
}

impl Default for NorthExecutive {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssdt_table_has_489_contiguous_entries_and_wired_core_handlers() {
        let (wired, total) = NorthExecutive::coverage_stats();
        assert_eq!(total, 489);
        assert!(wired >= 30, "expected >= 30 wired handlers, got {wired}");
        for (idx, meta) in ssdt_table::SSDT_TABLE.iter().enumerate() {
            assert_eq!(usize::from(meta.number), idx);
        }
    }

    #[test]
    fn executive_end_to_end_event_process_vm_and_registry_syscalls() {
        let mut exec = NorthExecutive::new();
        let mut raw_mem = [0u8; 4096];
        let base = 0x0010_0000u64;
        let mut mem = SliceUserMemory::new(base, &mut raw_mem);

        // 1) NtCreateEvent -> handle written at base + 0x00
        let create_event = NorthExecutive::lookup_by_name("NtCreateEvent")
            .unwrap()
            .number;
        assert_eq!(
            exec.dispatch_syscall(
                &mut mem,
                u32::from(create_event),
                &SyscallArgs::new(base, 0x001F_0003, 0, 1, 0, 0),
            ),
            NtStatus::SUCCESS
        );
        let event_handle = mem.read_u64(base).unwrap();
        assert_ne!(event_handle, 0);

        // 2) NtQueryObject(ObjectBasicInformation = 0, len = 56) on that event handle
        let query_obj = NorthExecutive::lookup_by_name("NtQueryObject")
            .unwrap()
            .number;
        let out_addr = base + 0x100;
        let retlen_addr = base + 0x200;
        assert_eq!(
            exec.dispatch_syscall(
                &mut mem,
                u32::from(query_obj),
                &SyscallArgs::new(event_handle, 0, out_addr, 56, retlen_addr, 0),
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(mem.read_u32(retlen_addr).unwrap(), 56);

        // 3) NtQueryInformationProcess(-1, ProcessBasicInformation = 0, len = 48)
        let query_proc = NorthExecutive::lookup_by_name("NtQueryInformationProcess")
            .unwrap()
            .number;
        assert_eq!(
            exec.dispatch_syscall(
                &mut mem,
                u32::from(query_proc),
                &SyscallArgs::new(CURRENT_PROCESS_HANDLE, 0, out_addr, 48, retlen_addr, 0),
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(mem.read_u32(retlen_addr).unwrap(), 48);
        assert_eq!(mem.read_u64(out_addr + 32).unwrap(), 4); // UniqueProcessId

        // 4) NtAllocateVirtualMemory(-1, &base_addr, 0, &region_size, MEM_RESERVE|MEM_COMMIT, PAGE_READWRITE)
        let alloc_vm = NorthExecutive::lookup_by_name("NtAllocateVirtualMemory")
            .unwrap()
            .number;
        let vm_base_ptr = base + 0x300;
        let vm_size_ptr = base + 0x308;
        mem.write_u64(vm_base_ptr, 0).unwrap();
        mem.write_u64(vm_size_ptr, 0x2000).unwrap();
        assert_eq!(
            exec.dispatch_syscall(
                &mut mem,
                u32::from(alloc_vm),
                &SyscallArgs::new(
                    CURRENT_PROCESS_HANDLE,
                    vm_base_ptr,
                    0,
                    vm_size_ptr,
                    0x3000,
                    0x04,
                ),
            ),
            NtStatus::SUCCESS
        );
        let allocated_base = mem.read_u64(vm_base_ptr).unwrap();
        assert_ne!(allocated_base, 0);
        assert_eq!(mem.read_u64(vm_size_ptr).unwrap(), 0x2000);

        // 5) NtClose(event_handle)
        let close_num = NorthExecutive::lookup_by_name("NtClose").unwrap().number;
        assert_eq!(
            exec.dispatch_syscall(
                &mut mem,
                u32::from(close_num),
                &SyscallArgs::new(event_handle, 0, 0, 0, 0, 0),
            ),
            NtStatus::SUCCESS
        );
        // Double close fails with STATUS_INVALID_HANDLE
        assert_eq!(
            exec.dispatch_syscall(
                &mut mem,
                u32::from(close_num),
                &SyscallArgs::new(event_handle, 0, 0, 0, 0, 0),
            ),
            NtStatus::INVALID_HANDLE
        );
    }
}
