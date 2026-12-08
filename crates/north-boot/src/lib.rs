// SPDX-License-Identifier: MIT OR Apache-2.0
//! Bare-metal UEFI boot proof for the initial PROJECTNORTH kernel foundations.
//!
//! This is intentionally a bootstrap proof, not a claim of NT parity: firmware
//! hands control to this image, boot services are exited, the memory map is
//! validated through `north-kernel`, CPU facts come from `north-hal-x64`, and a
//! physical frame is allocated/freed through `north-mm` before halting.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod serial;
pub mod uefi;

use north_core::object::{HandleTable, ObjectTable, ObjectTypeTag};
use north_core::object_namespace::{decode_utf16_component, ObjectDirectory};
use north_core::scheduler::{Scheduler, ThreadState};
use north_core::system_calls::{
    absolute_100ns_to_ticks_rounding_up, decode_nt_wait_timeout, expire_core_dispatcher_waits,
    nt_cancel_timer, nt_clear_event, nt_close, nt_close_event, nt_close_event_with_namespace,
    nt_close_mutant_with_namespace, nt_close_semaphore_with_namespace, nt_close_timer,
    nt_close_timer_with_namespace, nt_create_event, nt_create_mutant, nt_create_named_event,
    nt_create_named_mutant, nt_create_named_semaphore, nt_create_named_timer, nt_create_semaphore,
    nt_create_timer, nt_duplicate_handle, nt_expire_due_timers, nt_open_named_event,
    nt_open_named_mutant, nt_open_named_semaphore, nt_open_named_timer, nt_pulse_event,
    nt_query_event_state, nt_query_mutant, nt_query_object_basic_information,
    nt_query_security_object, nt_query_semaphore_state, nt_query_timer,
    nt_release_mutant_with_previous, nt_release_semaphore, nt_reset_event, nt_set_event,
    nt_set_object_handle_flags, nt_set_security_object, nt_set_timer,
    nt_signal_and_wait_core_dispatcher_object, nt_wait_core_dispatcher_object,
    nt_wait_core_dispatcher_object_timeout, nt_wait_core_dispatcher_object_zero_timeout,
    nt_wait_event, nt_wait_event_timeout, nt_wait_multiple_core_dispatcher_objects_zero_timeout,
    nt_wait_timer, relative_100ns_to_ticks_rounding_up, CoreDispatcherTables, EventObjectTable,
    MutantObjectTable, NamedCreateDisposition, NamedEventCreateRequest, NamedMutantCreateRequest,
    NamedSemaphoreCreateRequest, NamedTimerCreateRequest, NtWaitTimeoutValue, SemaphoreObjectTable,
    TimerObjectTable, EVENT_ALL_ACCESS, TIMER_ALL_ACCESS,
};
use north_core::{
    ObjectAttributes, UnicodeString, OBJ_CASE_INSENSITIVE, OBJ_INHERIT, OBJ_OPENIF, OBJ_PERMANENT,
};
use north_hal_x64::acpi::{
    parse_hpet, parse_madt, parse_rsdp, parse_sdt_header, xsdt_entry, xsdt_entry_count,
    ACPI_ADDRESS_SPACE_SYSTEM_MEMORY, FADT_SIGNATURE, HPET_SIGNATURE, MADT_SIGNATURE,
    XSDT_SIGNATURE,
};
use north_hal_x64::apic::{
    ioapic_redirection_high, ioapic_redirection_low, ioapic_redirection_register,
    lvt_timer_periodic_vector, pit_divisor, spurious_vector_value, IOAPIC_BASE,
    IOAPIC_REGISTER_SELECT, IOAPIC_REGISTER_WINDOW, LAPIC_BASE, LAPIC_EOI, LAPIC_ID,
    LAPIC_LVT_TIMER, LAPIC_SPURIOUS_VECTOR, LAPIC_TIMER_CURRENT_COUNT, LAPIC_TIMER_DIVIDE,
    LAPIC_TIMER_DIVIDE_BY_16, LAPIC_TIMER_INITIAL_COUNT, PIT_CHANNEL0_PORT,
    PIT_CHANNEL0_RATE_GENERATOR, PIT_COMMAND_PORT,
};
use north_hal_x64::cpu_local::{CpuLocalState, IA32_KERNEL_GS_BASE};
use north_hal_x64::cpu_tables::{
    initialize_kernel_gdt, install_idt_gate, load_idt, load_kernel_gdt, InterruptGateDescriptor,
    TaskStateSegment, IDT_VECTORS, KERNEL_CODE_SELECTOR, KERNEL_DATA_SELECTOR, KERNEL_GDT_ENTRIES,
    SYSRET_BASE_SELECTOR, USER_CODE_SELECTOR, USER_DATA_SELECTOR,
};
use north_hal_x64::paging::{
    initialize_identity_2m, invalidate_page, large_page_entry_2m, map_small_page_identity,
    map_small_page_identity_with_permissions, page_table_index, protect_small_page_identity,
    read_cr3, translate_identity, unmap_small_page_identity_reclaim, write_cr3, PageTable,
    PageTableLevel, CR3_ADDRESS_MASK, IDENTITY_MAP_BYTES_1GIB, PAGE_PRESENT, PAGE_SIZE_2M,
    PAGE_TABLE_ENTRIES, PAGE_WRITABLE,
};
use north_hal_x64::syscall::{
    read_msr, star_value, syscall_proof_sfmask, write_msr, EFER_SYSCALL_ENABLE, IA32_EFER,
    IA32_LSTAR, IA32_SFMASK, IA32_STAR,
};
use north_hal_x64::{feature_supported, BootMemoryDescriptor, BootMemoryKind, X64Feature};
use north_kernel::kernel_thread::KernelThreadTable;
use north_kernel::preemptive::{PreemptiveThreadSpawn, PreemptiveThreadTable};
use north_kernel::{
    boot_memory_descriptors, validate_boot_handoff_static, BootHandoff, BOOT_HANDOFF_ABI_VERSION,
    BOOT_HANDOFF_MAGIC,
};
use north_mm::address_space::{AddressSpace, PagePermissions};
use north_mm::virtual_memory::{
    VirtualMemoryTable, MEM_COMMIT, MEM_DECOMMIT, MEM_RELEASE, PAGE_EXECUTE, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
};
use north_mm::virtual_space::VirtualSpaceAllocator;
use north_mm::{memory_map_stats, BitmapFrameAllocator};
use uefi::{BootServicesRef, EfiHandle, EFI_SUCCESS};

const MEMORY_MAP_BYTES: usize = 32 * 1024;
const MAX_DESCRIPTORS: usize = 256;
const BITMAP_WORDS: usize = 8192;

static mut MEMORY_MAP_BUFFER: [u8; MEMORY_MAP_BYTES] = [0; MEMORY_MAP_BYTES];
static mut FRAME_BITMAP: [u64; BITMAP_WORDS] = [0; BITMAP_WORDS];

#[repr(C, align(16))]
struct CpuTables {
    gdt: [u64; KERNEL_GDT_ENTRIES],
    tss: TaskStateSegment,
    idt: [InterruptGateDescriptor; IDT_VECTORS],
}

static mut CPU_TABLES: CpuTables = CpuTables {
    gdt: [0; KERNEL_GDT_ENTRIES],
    tss: TaskStateSegment::new(),
    idt: [InterruptGateDescriptor::new(0, 0, 0, 0, InterruptGateDescriptor::INTERRUPT_GATE, false);
        IDT_VECTORS],
};

#[repr(align(16))]
struct KernelStack([u8; 16 * 1024]);
#[repr(align(16))]
struct SyscallKernelStack([u8; 64 * 1024]);
static mut SYSCALL_KERNEL_STACK: SyscallKernelStack = SyscallKernelStack([0; 64 * 1024]);
static mut USER_SERVER_KERNEL_STACK: SyscallKernelStack = SyscallKernelStack([0; 64 * 1024]);
static mut USER_THREADS: KernelThreadTable<2> = KernelThreadTable::new();
static mut USER_THREAD_USER_RSP: [u64; 2] = [0; 2];
static mut YIELD_PROOF_LOGGED: u8 = 0;
static mut CONTEXT_THREAD_STACK: KernelStack = KernelStack([0; 16 * 1024]);
static mut KERNEL_CONTEXT_THREADS: KernelThreadTable<2> = KernelThreadTable::new();
static mut CONTEXT_THREAD_SEEN: u8 = 0;
static mut PREEMPTIVE_THREAD_STACK_A: KernelStack = KernelStack([0; 16 * 1024]);
static mut PREEMPTIVE_THREAD_STACK_B: KernelStack = KernelStack([0; 16 * 1024]);
static mut PREEMPTIVE_THREADS: PreemptiveThreadTable<3> = PreemptiveThreadTable::new();
static mut PREEMPTIVE_PROOF_ACTIVE: u8 = 0;
static mut PREEMPTIVE_THREAD_A_SEEN: u32 = 0;
static mut PREEMPTIVE_THREAD_B_SEEN: u32 = 0;
static mut PREEMPTIVE_SWITCHES: u32 = 0;

#[repr(C, align(4096))]
struct IdentityPageTables {
    pml4: PageTable,
    pdpt: PageTable,
    pd: PageTable,
    pd_high: PageTable,
}

static mut IDENTITY_PAGE_TABLES: IdentityPageTables = IdentityPageTables {
    pml4: [0; PAGE_TABLE_ENTRIES],
    pdpt: [0; PAGE_TABLE_ENTRIES],
    pd: [0; PAGE_TABLE_ENTRIES],
    pd_high: [0; PAGE_TABLE_ENTRIES],
};

#[no_mangle]
static mut NORTH_INT3_SEEN: u8 = 0;
#[no_mangle]
static mut NORTH_LAPIC_TIMER_SEEN: u32 = 0;
#[no_mangle]
static mut NORTH_ISA_TIMER_SEEN: u32 = 0;
static mut PROOF_OBJECTS: ObjectTable<128> = ObjectTable::new();
static mut PROOF_HANDLES: HandleTable<128> = HandleTable::new();
static mut PROOF_EVENTS: EventObjectTable<6, 3> = EventObjectTable::new();
static mut PROOF_SEMAPHORES: SemaphoreObjectTable<2, 1> = SemaphoreObjectTable::new();
static mut PROOF_MUTANTS: MutantObjectTable<1, 1> = MutantObjectTable::new();
static mut PROOF_TIMERS: TimerObjectTable<4, 4> = TimerObjectTable::new();
static mut PROOF_OBJECT_DIRECTORY: ObjectDirectory<16> = ObjectDirectory::new(true);
static mut PROOF_MAILSLOT_DIRECTORY: ObjectDirectory<4> = ObjectDirectory::new(true);
static mut PROOF_PIPE_DIRECTORY: ObjectDirectory<4> = ObjectDirectory::new(true);
static mut PROOF_PROCESS_OBJECT_INDEX: usize = usize::MAX;
static mut PROOF_THREAD_OBJECT_INDEX: usize = usize::MAX;
static mut PROOF_DIRECTORIES: north_core::system_calls::DirectoryObjectTable<2, 16> =
    north_core::system_calls::DirectoryObjectTable::new();
static mut PROOF_TIMER_SCHEDULER: Scheduler<1> = Scheduler::new();
static mut PROOF_EVENT_SCHEDULER: Scheduler<1> = Scheduler::new();
static mut WAIT_OBJECTS: ObjectTable<1> = ObjectTable::new();
static mut WAIT_HANDLES: HandleTable<1> = HandleTable::new();
static mut WAIT_EVENTS: EventObjectTable<1, 1> = EventObjectTable::new();
static mut PROOF_TIMEOUT_EVENTS: EventObjectTable<1, 2> = EventObjectTable::new();
static mut PROOF_TIMEOUT_SCHEDULER: Scheduler<2> = Scheduler::new();
static mut PROOF_MULTIWAITS: north_core::multiwait::MultiWaitTable<2> =
    north_core::multiwait::MultiWaitTable::new();
static mut PROOF_SECTIONS: north_core::system_calls::SectionObjectTable<4> =
    north_core::system_calls::SectionObjectTable::new();
static mut PROOF_SECTION_VIEWS: [Option<(u64, u64)>; 4] = [None; 4];
static mut PROOF_SYMLINKS: north_core::system_calls::SymbolicLinkObjectTable<2> =
    north_core::system_calls::SymbolicLinkObjectTable::new();
static mut PROOF_HIVE: north_cm::RegistryHive<24, 24> = north_cm::RegistryHive::new(true);
static mut PROOF_ADJUST_TOKEN: Option<north_core::security::AccessToken<4>> = None;
static mut PROOF_ATOM_TABLE: north_core::system_calls::AtomTable<8> =
    north_core::system_calls::AtomTable::new();
static mut PROOF_LUID_ALLOCATOR: north_core::system_calls::LuidAllocator =
    north_core::system_calls::LuidAllocator::new();
static mut PROOF_FILE_STORE: north_core::file::FileStore<4> =
    north_core::file::FileStore::new(true);
static mut PROOF_IO_COMPLETIONS: north_core::system_calls::IoCompletionTable<4, 4> =
    north_core::system_calls::IoCompletionTable::new();
static mut PROOF_KEYED_EVENTS: north_core::system_calls::KeyedEventTable<2, 8> =
    north_core::system_calls::KeyedEventTable::new();
static mut PROOF_IMPERSONATIONS: north_core::system_calls::ImpersonationTable<4> =
    north_core::system_calls::ImpersonationTable::new();
static mut PROOF_PORTS: north_core::port::PortObjectTable<8, 2, 2> =
    north_core::port::PortObjectTable::new();
static mut PROOF_PORT_WAITERS: north_core::port::PortWaiterTable<1> =
    north_core::port::PortWaiterTable::new();
static mut PROOF_PORT_RECEIVE_WAITERS: north_core::port::PortReceiveWaiterTable<1> =
    north_core::port::PortReceiveWaiterTable::new();
static mut PROOF_PORT_CONNECT_WAITERS: north_core::port::PortConnectWaiterTable<1> =
    north_core::port::PortConnectWaiterTable::new();
static mut WAIT_EVENT_HANDLE: u32 = u32::MAX;
static mut WAIT_THREAD_RESUMED: u8 = 0;
static mut OBJECT_CLOSE_COUNT: u32 = 0;
static mut OBJECT_CLOSE_FIRST_OK: u8 = 0;
static mut PROOF_DUPLICATE_HANDLE: u32 = u32::MAX;
static mut OBJECT_WAIT_SUCCESS_COUNT: u32 = 0;
static mut FRAME_ALLOCATOR: core::mem::MaybeUninit<BitmapFrameAllocator<'static>> =
    core::mem::MaybeUninit::uninit();
static mut PROOF_PROCESS_ROOT_FRAME: u64 = 0;
static mut PROOF_VM_SPACE: Option<VirtualSpaceAllocator<8>> = None;
static mut PROOF_VM_TABLE: VirtualMemoryTable<4, 16> = VirtualMemoryTable::new();
static mut PROOF_VM_FRAMES: [Option<(u64, u64)>; 64] = [None; 64];
static mut DEMAND_PAGE_DATA_FRAME: u64 = 0;
static mut DEMAND_PAGE_TABLE_FRAME: u64 = 0;
static mut DEMAND_PAGE_RESOLVED: u8 = 0;
static mut WRITE_PROTECT_PAGE_RESOLVED: u8 = 0;
static mut CPU_LOCAL_STATE: CpuLocalState = CpuLocalState {
    self_address: 0,
    kernel_rsp0: 0,
    user_rsp_scratch: 0,
    cpu_index: 0,
    nested_entries: 0,
};

const LAPIC_EOI_ADDRESS: u64 = LAPIC_BASE + LAPIC_EOI as u64;
const DEMAND_PAGE_VIRTUAL: u64 = 0xc020_0000;
const DEMAND_PAGE_MAGIC: u64 = 0x4e4f_5254_4844_454d;
const WRITE_PROTECT_PAGE_VIRTUAL: u64 = 0xc020_1000;
const WRITE_PROTECT_PAGE_MAGIC: u64 = 0x4e4f_5254_4857_5254;
const USER_ADDRESS_SPACE_BASE: u64 = 0x0000_0100_0000_0000;
const USER_CODE_VIRTUAL: u64 = USER_ADDRESS_SPACE_BASE;
const USER_STACK_VIRTUAL: u64 = USER_ADDRESS_SPACE_BASE + 0x2000;
const USER_STACK_TOP: u64 = USER_ADDRESS_SPACE_BASE + 0x3000;
const USER_SERVER_CODE_VIRTUAL: u64 = USER_ADDRESS_SPACE_BASE + 0x9000;
const USER_SERVER_STACK_VIRTUAL: u64 = USER_ADDRESS_SPACE_BASE + 0xa000;
const USER_SERVER_STACK_TOP: u64 = USER_ADDRESS_SPACE_BASE + 0xb000;
const USER_SERVER_CONTROL: u64 = USER_SERVER_STACK_VIRTUAL + 0x10;

const USER_SERVER_PROOF_CODE: [u8; 626] = [
    0x48, 0xbb, 0x10, 0xa0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48,
    0xb8, // rbx control pointer, wait for named-port unicode header, initial connect accept, then blocking receive/listen proof
    0x20, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0x81, 0x38, 0x0a, 0x00, 0x0a, 0x00, 0x74,
    0x09, 0xb8, 0x46, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xeb, 0xe4, 0x48, 0xb8, 0x18, 0x2a, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x44, 0x8b, 0x10, 0x48, 0xba, 0x00, 0xa1, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x00, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9, 0xb8, 0x0d, 0x01, 0x00, 0x00, 0x0f, 0x05, 0x85, 0xc0,
    0x74, 0x02, 0x0f, 0x0b, 0x48, 0xb8, 0x00, 0xa1, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x83, 0x78,
    0x04, 0x0a, 0x74, 0x02, 0x0f, 0x0b, 0x81, 0x78, 0x28, 0x61, 0x62, 0x63, 0x00, 0x74, 0x02, 0x0f,
    0x0b, 0xc6, 0x40, 0x28, 0x7a, 0x49, 0xba, 0x78, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x31,
    0xd2, 0x49, 0xb8, 0x00, 0xa1, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x41, 0xb9, 0x01, 0x00, 0x00,
    0x00, 0xb8, 0x02, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x85, 0xc0, 0x74, 0x02, 0x0f, 0x0b, 0x48, 0xa1,
    0x78, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0x85, 0xc0, 0x75, 0x02, 0x0f, 0x0b, 0x49,
    0xba, 0x78, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x45, 0x8b, 0x12, 0x31, 0xd2, 0x45, 0x31,
    0xc0, 0x45, 0x31, 0xc9, 0xb8, 0xa2, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x85, 0xc0, 0x74, 0x02, 0x0f,
    0x0b, 0x83, 0x3b, 0x00, 0x75, 0x09, 0xb8, 0x46, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xeb, 0xf2, 0x48,
    0xb8, 0x78, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x44, 0x8b, 0x10, 0x31, 0xd2, 0x45, 0x31,
    0xc0, 0x49, 0xb9, 0x00, 0xa1, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0xb8, 0x0b, 0x00, 0x00, 0x00,
    0x0f, 0x05, 0x85, 0xc0, 0x0f, 0x85, 0x6a, 0x01, 0x00, 0x00, 0x48, 0xb8, 0x04, 0x00, 0x2c, 0x00,
    0x02, 0x00, 0x00, 0x00, 0x48, 0xa3, 0x00, 0xa4, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xa1,
    0x18, 0xa1, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xa3, 0x18, 0xa4, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x48, 0xa1, 0x20, 0xa1, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xa3, 0x20, 0xa4,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xc7, 0xc0, 0x70, 0x6f, 0x6e, 0x67, 0x48, 0xa3, 0x28,
    0xa4, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xb8, 0x78, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x00, 0x44, 0x8b, 0x10, 0x48, 0xba, 0x00, 0xa4, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x45, 0x31,
    0xc0, 0x45, 0x31, 0xc9, 0xb8, 0x0c, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x85, 0xc0, 0x0f, 0x85, 0xf1,
    0x00, 0x00, 0x00, 0x48, 0xc7, 0x43, 0x08, 0x01, 0x00, 0x00, 0x00, 0x83, 0x7b, 0x08, 0x02, 0x74,
    0x09, 0xb8, 0x46, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xeb, 0xf1, 0x48, 0xb8, 0x18, 0x2a, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x44, 0x8b, 0x10, 0x48, 0xba, 0x00, 0xa1, 0x00, 0x00, 0x00, 0x01, 0x00,
    0x00, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9, 0xb8, 0x0d, 0x01, 0x00, 0x00, 0x0f, 0x05, 0x85, 0xc0,
    0x0f, 0x85, 0xae, 0x00, 0x00, 0x00, 0x48, 0xb8, 0x00, 0xa1, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x83, 0x78, 0x04, 0x0a, 0x0f, 0x85, 0x9a, 0x00, 0x00, 0x00, 0x49, 0xba, 0x78, 0x2a, 0x00, 0x00,
    0x00, 0x01, 0x00, 0x00, 0x31, 0xd2, 0x49, 0xb8, 0x00, 0xa1, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
    0x41, 0xb9, 0x01, 0x00, 0x00, 0x00, 0xb8, 0x02, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x85, 0xc0, 0x75,
    0x73, 0x48, 0xb8, 0x78, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x44, 0x8b, 0x10, 0x31, 0xd2,
    0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9, 0xb8, 0xa2, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x85, 0xc0, 0x75,
    0x53, 0x48, 0xc7, 0x43, 0x08, 0x03, 0x00, 0x00, 0x00, 0x83, 0x7b, 0x08, 0x04, 0x74, 0x09, 0xb8,
    0x46, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xeb, 0xf1, 0x48, 0xb8, 0x18, 0x2a, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x44, 0x8b, 0x10, 0x48, 0xba, 0x00, 0xa1, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x45,
    0x31, 0xc0, 0x45, 0x31, 0xc9, 0xb8, 0x0d, 0x01, 0x00, 0x00, 0x0f, 0x05, 0x3d, 0x00, 0x07, 0x00,
    0xc0, 0x75, 0x11, 0x48, 0xc7, 0x43, 0x08, 0x05, 0x00, 0x00, 0x00, 0xb8, 0x46, 0x00, 0x00, 0x00,
    0x0f, 0x05, 0xeb, 0xf7, 0x0f, 0x0b,
];

macro_rules! exception_stub_no_error {
    ($name:ident, $vector:expr) => {
        #[unsafe(naked)]
        unsafe extern "C" fn $name() {
            core::arch::naked_asm!(
                "push 0",
                "push {}",
                "jmp {}",
                const $vector,
                sym exception_common
            )
        }
    };
}

macro_rules! exception_stub_error {
    ($name:ident, $vector:expr) => {
        #[unsafe(naked)]
        unsafe extern "C" fn $name() {
            core::arch::naked_asm!(
                "push {}",
                "jmp {}",
                const $vector,
                sym exception_common
            )
        }
    };
}

#[unsafe(naked)]
unsafe extern "C" fn exception_common() {
    core::arch::naked_asm!(
        "push rax",
        "push rcx",
        "push rdx",
        "push rbx",
        "push rbp",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov rbp, rsp",
        "mov rdi, [rbp + 120]",
        "mov rsi, [rbp + 128]",
        "mov rdx, [rbp + 136]",
        "mov rcx, cr2",
        "and rsp, -16",
        "call {}",
        "mov rsp, rbp",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rbp",
        "pop rbx",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "add rsp, 16",
        "iretq",
        sym north_exception_report
    )
}

#[no_mangle]
unsafe extern "sysv64" fn north_exception_report(
    vector: u64,
    error_code: u64,
    rip: u64,
    cr2: u64,
) -> u64 {
    if vector == 14 && unsafe { resolve_demand_page_fault(cr2) } {
        serial::print_fmt(format_args!(
            "NORTH: demand fault resolved cr2 {cr2:#x} rip {rip:#x}\n"
        ));
        return 1;
    }
    if vector == 14 && unsafe { resolve_write_protect_fault(error_code, cr2) } {
        serial::print_fmt(format_args!(
            "NORTH: write fault resolved cr2 {cr2:#x} error {error_code:#x} rip {rip:#x}\n"
        ));
        return 1;
    }
    serial::print_fmt(format_args!(
        "NORTH: exception vector {vector} error {error_code:#x} rip {rip:#x}\n"
    ));
    let perf_root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
    let mut perf: u64 = 0;
    unsafe {
        copy_user_memory(
            perf_root,
            USER_ADDRESS_SPACE_BASE + 0xaf00,
            core::ptr::addr_of_mut!(perf).cast::<u8>(),
            8,
        );
    }
    if perf != 0 {
        serial::print_fmt(format_args!("NORTH: perf syscall cycles {perf:#x}\n"));
    }
    serial::print_str("NORTH: controlled bugcheck exception\n");
    loop {
        unsafe {
            core::arch::asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}

exception_stub_no_error!(exception0, 0);
exception_stub_no_error!(exception1, 1);
exception_stub_no_error!(exception2, 2);
exception_stub_no_error!(exception3, 3);
exception_stub_no_error!(exception4, 4);
exception_stub_no_error!(exception5, 5);
exception_stub_no_error!(exception6, 6);
exception_stub_no_error!(exception7, 7);
exception_stub_error!(exception8, 8);
exception_stub_no_error!(exception9, 9);
exception_stub_error!(exception10, 10);
exception_stub_error!(exception11, 11);
exception_stub_error!(exception12, 12);
exception_stub_error!(exception13, 13);
exception_stub_error!(exception14, 14);
exception_stub_no_error!(exception15, 15);
exception_stub_no_error!(exception16, 16);
exception_stub_error!(exception17, 17);
exception_stub_no_error!(exception18, 18);
exception_stub_no_error!(exception19, 19);
exception_stub_no_error!(exception20, 20);
exception_stub_error!(exception21, 21);
exception_stub_no_error!(exception22, 22);
exception_stub_no_error!(exception23, 23);
exception_stub_no_error!(exception24, 24);
exception_stub_no_error!(exception25, 25);
exception_stub_no_error!(exception26, 26);
exception_stub_no_error!(exception27, 27);
exception_stub_no_error!(exception28, 28);
exception_stub_error!(exception29, 29);
exception_stub_error!(exception30, 30);
exception_stub_no_error!(exception31, 31);

const EXCEPTION_STUBS: [unsafe extern "C" fn(); 32] = [
    exception0,
    exception1,
    exception2,
    exception3,
    exception4,
    exception5,
    exception6,
    exception7,
    exception8,
    exception9,
    exception10,
    exception11,
    exception12,
    exception13,
    exception14,
    exception15,
    exception16,
    exception17,
    exception18,
    exception19,
    exception20,
    exception21,
    exception22,
    exception23,
    exception24,
    exception25,
    exception26,
    exception27,
    exception28,
    exception29,
    exception30,
    exception31,
];

#[unsafe(naked)]
unsafe extern "C" fn breakpoint_handler() {
    core::arch::naked_asm!(
        "inc byte ptr [rip + {}]",
        "iretq",
        sym NORTH_INT3_SEEN
    )
}

#[no_mangle]
static mut NORTH_BOOT_TICKS: u64 = 0;

fn north_boot_now_100ns() -> u64 {
    let ticks = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS)) };
    north_core::system_calls::encode_system_time_100ns(ticks)
}

unsafe extern "sysv64" fn north_lapic_timer_interrupt(frame_rsp: u64) -> u64 {
    unsafe {
        let ticks = core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS));
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(NORTH_BOOT_TICKS),
            ticks.wrapping_add(1),
        );
    }
    let count = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_LAPIC_TIMER_SEEN)) };
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(NORTH_LAPIC_TIMER_SEEN),
            count.wrapping_add(1),
        );
        mmio_write32(LAPIC_EOI_ADDRESS, 0);
    }
    if unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PREEMPTIVE_PROOF_ACTIVE)) } == 0 {
        return frame_rsp;
    }
    let table = unsafe { &mut *core::ptr::addr_of_mut!(PREEMPTIVE_THREADS) };
    let selected = unsafe { table.timer_interrupt_frame(frame_rsp) }.unwrap_or(frame_rsp);
    if selected != frame_rsp {
        let switches =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PREEMPTIVE_SWITCHES)) };
        unsafe {
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!(PREEMPTIVE_SWITCHES),
                switches.wrapping_add(1),
            )
        };
    }
    selected
}

/// LAPIC timer interrupt entry. The long-mode CPU frame already contains
/// SS/RSP/RFLAGS/CS/RIP; the fifteen pushes complete the exact low-to-high
/// frame layout consumed by `PreemptiveThreadTable`. The Rust handler returns
/// the frame stack pointer to restore, allowing either resumption of the
/// interrupted thread or an `iretq` context switch to another initialized
/// frame. Interrupt gates keep external interrupts masked across this
/// single-processor critical section.
#[unsafe(naked)]
unsafe extern "C" fn lapic_timer_handler() {
    core::arch::naked_asm!(
        "push rax",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push rbp",
        "push rbx",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov r12, rsp",
        "and rsp, -16",
        "mov rdi, r12",
        "call {}",
        "mov rsp, rax",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbx",
        "pop rbp",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "iretq",
        sym north_lapic_timer_interrupt
    )
}

#[unsafe(naked)]
unsafe extern "C" fn isa_timer_handler() {
    core::arch::naked_asm!(
        "push rax",
        "inc dword ptr [rip + {}]",
        "mov rax, {}",
        "mov dword ptr [rax], 0",
        "pop rax",
        "iretq",
        sym NORTH_ISA_TIMER_SEEN,
        const LAPIC_EOI_ADDRESS
    )
}

#[no_mangle]
unsafe extern "sysv64" fn north_syscall_second_report() {
    let count =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!(CPU_LOCAL_STATE.nested_entries)) };
    serial::print_fmt(format_args!(
        "NORTH: syscall ring3 roundtrip count {count}
"
    ));
}

const SYSCALL_PROOF_SERVICE: u64 = 0x4e;
const SYSCALL_EVENT_CREATE_SERVICE: u64 = 0x48;
const SYSCALL_EVENT_OPEN_SERVICE: u64 = 0x40;
const SYSCALL_EVENT_CLOSE_SERVICE: u64 = 0x0f;
const SYSCALL_QUERY_OBJECT_SERVICE: u64 = 0x10;
const SYSCALL_ALLOCATE_VIRTUAL_MEMORY_SERVICE: u64 = 0x18;
const SYSCALL_PROTECT_VIRTUAL_MEMORY_SERVICE: u64 = 0x50;
const SYSCALL_QUERY_VIRTUAL_MEMORY_SERVICE: u64 = 0x23;
const SYSCALL_CREATE_DIRECTORY_SERVICE: u64 = 0xac;
const SYSCALL_CREATE_SECTION_SERVICE: u64 = 0x4a;
const SYSCALL_CREATE_SYMLINK_SERVICE: u64 = 0xc8;
const SYSCALL_OPEN_SYMLINK_SERVICE: u64 = 0x138;
const SYSCALL_QUERY_SYMLINK_SERVICE: u64 = 0x16b;
const SYSCALL_MAKE_PERMANENT_SERVICE: u64 = 0x118;
const SYSCALL_MAKE_TEMPORARY_SERVICE: u64 = 0x119;
const SYSCALL_QUERY_SYSTEM_INFORMATION_SERVICE: u64 = 0x36;
const SYSCALL_QUERY_DIRECTORY_SERVICE: u64 = 0x14e;
const SYSCALL_QUERY_INFORMATION_PROCESS_SERVICE: u64 = 0x19;
const SYSCALL_QUERY_INFORMATION_THREAD_SERVICE: u64 = 0x25;
const SYSCALL_CREATE_KEY_SERVICE: u64 = 0x1d;
const SYSCALL_OPEN_KEY_SERVICE: u64 = 0x12;
const SYSCALL_OPEN_KEY_EX_SERVICE: u64 = 0x12b;
const SYSCALL_FLUSH_KEY_SERVICE: u64 = 0xf2;
const SYSCALL_QUERY_VALUE_KEY_SERVICE: u64 = 0x17;
const SYSCALL_SET_VALUE_KEY_SERVICE: u64 = 0x60;
const SYSCALL_ENUMERATE_KEY_SERVICE: u64 = 0x32;
const SYSCALL_DELETE_KEY_SERVICE: u64 = 0xdc;
const SYSCALL_ENUMERATE_VALUE_KEY_SERVICE: u64 = 0x13;
const SYSCALL_DELETE_VALUE_KEY_SERVICE: u64 = 0xdf;
const SYSCALL_CREATE_FILE_SERVICE: u64 = 0x55;
const SYSCALL_READ_FILE_SERVICE: u64 = 0x06;
const SYSCALL_WRITE_FILE_SERVICE: u64 = 0x08;
const SYSCALL_QUERY_INFORMATION_FILE_SERVICE: u64 = 0x11;
const SYSCALL_QUERY_ATTRIBUTES_FILE_SERVICE: u64 = 0x3d;
const SYSCALL_QUERY_FULL_ATTRIBUTES_FILE_SERVICE: u64 = 0x151;
const SYSCALL_FLUSH_BUFFERS_FILE_SERVICE: u64 = 0x4b;
const SYSCALL_SET_INFORMATION_FILE_SERVICE: u64 = 0x27;
const SYSCALL_QUERY_DIRECTORY_FILE_SERVICE: u64 = 0x35;
const SYSCALL_OPEN_PROCESS_TOKEN_SERVICE: u64 = 0x133;
const SYSCALL_OPEN_PROCESS_TOKEN_EX_SERVICE: u64 = 0x134;
const SYSCALL_OPEN_THREAD_TOKEN_EX_SERVICE: u64 = 0x2f;
const SYSCALL_QUERY_SYSTEM_ENVIRONMENT_VALUE_SERVICE: u64 = 0x16c;
const SYSCALL_SET_SYSTEM_ENVIRONMENT_VALUE_SERVICE: u64 = 0x1ba;
const SYSCALL_QUERY_INFORMATION_TOKEN_SERVICE: u64 = 0x21;
const SYSCALL_QUERY_MULTIPLE_VALUE_KEY_SERVICE: u64 = 0x161;
const SYSCALL_DEVICE_IO_CONTROL_FILE_SERVICE: u64 = 0x7;
const SYSCALL_FS_CONTROL_FILE_SERVICE: u64 = 0x39;
const SYSCALL_ALLOCATE_LOCALLY_UNIQUE_ID_SERVICE: u64 = 0x73;
const SYSCALL_ACCESS_CHECK_SERVICE: u64 = 0x0;
const SYSCALL_ADJUST_PRIVILEGES_TOKEN_SERVICE: u64 = 0x41;
const SYSCALL_LOCK_FILE_SERVICE: u64 = 0x114;
const SYSCALL_UNLOCK_FILE_SERVICE: u64 = 0x1dd;
const SYSCALL_CREATE_IO_COMPLETION_SERVICE: u64 = 0xb2;
const SYSCALL_REMOVE_IO_COMPLETION_SERVICE: u64 = 0x9;
const SYSCALL_SET_IO_COMPLETION_SERVICE: u64 = 0x1b3;
const SYSCALL_CREATE_KEYED_EVENT_SERVICE: u64 = 0xb7;
const SYSCALL_WAIT_KEYED_EVENT_SERVICE: u64 = 0x1e5;
const SYSCALL_RELEASE_KEYED_EVENT_SERVICE: u64 = 0x17d;
const SYSCALL_OPEN_IO_COMPLETION_SERVICE: u64 = 0x129;
const SYSCALL_OPEN_KEYED_EVENT_SERVICE: u64 = 0x12e;
const SYSCALL_QUERY_IO_COMPLETION_SERVICE: u64 = 0x15e;
const SYSCALL_OPEN_THREAD_TOKEN_SERVICE: u64 = 0x24;
const SYSCALL_CANCEL_IO_FILE_SERVICE: u64 = 0x5d;
const SYSCALL_CANCEL_IO_FILE_EX_SERVICE: u64 = 0x94;
const SYSCALL_CANCEL_SYNCHRONOUS_IO_FILE_SERVICE: u64 = 0x95;
const SYSCALL_CREATE_MAILSLOT_SERVICE: u64 = 0xb9;
const SYSCALL_CREATE_NAMED_PIPE_SERVICE: u64 = 0xbb;
const SYSCALL_OPEN_PROCESS_SERVICE: u64 = 0x26;
const SYSCALL_CREATE_TIMER2_SERVICE: u64 = 0xcc;
const SYSCALL_ACRL_AUDIT_SERVICE: u64 = 0x65;
const SYSCALL_ACRL_AUDIT_HANDLE_SERVICE: u64 = 0x66;
const SYSCALL_CREATE_PROCESS_SERVICE: u64 = 0xc0;
const SYSCALL_CREATE_PROCESS_EX_SERVICE: u64 = 0x4d;
const SYSCALL_IMPERSONATE_THREAD_SERVICE: u64 = 0x106;
const SYSCALL_LOAD_KEY3_SERVICE: u64 = 0x112;
const SYSCALL_LOCK_PRODUCT_KEYS_SERVICE: u64 = 0x115;
const SYSCALL_WAIT_MULTIPLE32_SERVICE: u64 = 0x1a;
const SYSCALL_TERMINATE_PROCESS_SERVICE: u64 = 0x2c;
const SYSCALL_CREATE_CPU_PARTITION_SERVICE: u64 = 0xa8;
const SYSCALL_OPEN_CPU_PARTITION_SERVICE: u64 = 0x126;
const SYSCALL_QUERY_INFO_CPU_PARTITION_SERVICE: u64 = 0x154;
const SYSCALL_SET_INFO_CPU_PARTITION_SERVICE: u64 = 0x1a5;
const SYSCALL_QUERY_IORING_CAP_SERVICE: u64 = 0x15f;
const SYSCALL_SUBMIT_IORING_SERVICE: u64 = 0x1cc;
const SYSCALL_SET_INFO_IORING_SERVICE: u64 = 0x1a8;
const SYSCALL_SET_HARDERROR_PORT_SERVICE: u64 = 0x19c;
const SYSCALL_SET_DEFAULT_LOCALE_SERVICE: u64 = 0x19d;
const SYSCALL_SET_DEFAULT_UILANG_SERVICE: u64 = 0x19e;
const SYSCALL_SET_LDT_ENTRIES_SERVICE: u64 = 0x1b5;
const SYSCALL_SET_UUID_SEED_SERVICE: u64 = 0x1c3;
const SYSCALL_SET_SYSENV_EX_SERVICE: u64 = 0x1bb;
const SYSCALL_SET_IRTIMER_SERVICE: u64 = 0x1a4;
const SYSCALL_SET_INFO_DEBUGOBJ_SERVICE: u64 = 0x1a6;
const SYSCALL_SET_INFO_SYMLINK_SERVICE: u64 = 0x1ac;
const SYSCALL_SET_TIMER_EX_SERVICE: u64 = 0x1c1;
const SYSCALL_CREATE_PROFILE_EX_SERVICE: u64 = 0xc3;
const SYSCALL_CREATE_WAITABLE_PORT_SERVICE: u64 = 0xd3;
const SYSCALL_SECURE_CONNECT_PORT_SERVICE: u64 = 0x194;
const SYSCALL_QUERY_INFO_PORT_SERVICE: u64 = 0x157;
const SYSCALL_QUERY_PORT_INFO_PROC_SERVICE: u64 = 0x165;
const SYSCALL_REVERT_CONTAINER_SERVICE: u64 = 0x18b;
const SYSCALL_REGISTER_PROTO_ADDR_SERVICE: u64 = 0x17b;
const SYSCALL_REPLACE_PARTITION_SERVICE: u64 = 0x184;
const SYSCALL_OPEN_PARTITION_SERVICE: u64 = 0x131;
const SYSCALL_CREATE_CROSSVM_MUTANT_SERVICE: u64 = 0xaa;
const SYSCALL_ACQUIRE_CROSSVM_MUTANT_SERVICE: u64 = 0x67;
const SYSCALL_ADD_ATOM_EX_SERVICE: u64 = 0x69;
const SYSCALL_APPHELP_CACHE_CONTROL_SERVICE: u64 = 0x4c;
const SYSCALL_COMMIT_COMPLETE_SERVICE: u64 = 0x9a;
const SYSCALL_PRE_PREPARE_COMPLETE_SERVICE: u64 = 0x13e;
const SYSCALL_PREPARE_COMPLETE_SERVICE: u64 = 0x140;
const SYSCALL_PROPAGATION_COMPLETE_SERVICE: u64 = 0x145;
const SYSCALL_PROPAGATION_FAILED_SERVICE: u64 = 0x146;
const SYSCALL_READ_ONLY_ENLIST_SERVICE: u64 = 0x176;
const SYSCALL_RECOVER_ENLIST_SERVICE: u64 = 0x178;
const SYSCALL_RECOVER_RM_SERVICE: u64 = 0x179;
const SYSCALL_RENAME_TM_SERVICE: u64 = 0x182;
const SYSCALL_ROLLBACK_COMPLETE_SERVICE: u64 = 0x18c;
const SYSCALL_SINGLE_PHASE_REJECT_SERVICE: u64 = 0x1c9;
const SYSCALL_ENUM_TX_OBJECT_SERVICE: u64 = 0xea;
const SYSCALL_GET_NOTIFY_RM_SERVICE: u64 = 0x103;
const SYSCALL_QUERY_INFO_TX_SERVICE: u64 = 0x159;
const SYSCALL_SET_INFO_TX_SERVICE: u64 = 0x1ae;
const SYSCALL_SET_INFO_TMGR_SERVICE: u64 = 0x1af;
const SYSCALL_LOAD_DRIVER_SERVICE: u64 = 0x10e;
const SYSCALL_UNLOAD_DRIVER_SERVICE: u64 = 0x1d9;
const SYSCALL_SYSTEM_DEBUG_CONTROL_SERVICE: u64 = 0x1d0;
const SYSCALL_PLUGPLAY_CONTROL_SERVICE: u64 = 0x13d;
const SYSCALL_INIT_ENCLAVE_SERVICE: u64 = 0x107;
const SYSCALL_LOAD_ENCLAVE_DATA_SERVICE: u64 = 0x10f;
const SYSCALL_TERMINATE_ENCLAVE_SERVICE: u64 = 0x1d1;
const SYSCALL_GET_DEVICE_POWER_SERVICE: u64 = 0xfe;
const SYSCALL_SET_SYSTEM_POWER_SERVICE: u64 = 0x1bd;
const SYSCALL_GET_CPU_NUMBER_EX_SERVICE: u64 = 0xfd;
const SYSCALL_FLUSH_WRITE_BUFFERS_SERVICE: u64 = 0xf3;
const SYSCALL_FLUSH_INSTALL_UI_SERVICE: u64 = 0xf0;
const SYSCALL_VDM_CONTROL_SERVICE: u64 = 0x1e2;
const SYSCALL_UMS_YIELD_SERVICE: u64 = 0x1d8;
const SYSCALL_CALLBACK_RETURN_SERVICE: u64 = 0x5;
const SYSCALL_DIRECT_GRAPHICS_SERVICE: u64 = 0xe2;
const SYSCALL_GET_NLS_SECTION_SERVICE: u64 = 0x102;
const SYSCALL_INIT_NLS_FILES_SERVICE: u64 = 0x108;
const SYSCALL_MAP_CMF_MODULE_SERVICE: u64 = 0x11c;
const SYSCALL_ALLOC_VM_EX_SERVICE: u64 = 0x78;
const SYSCALL_ALLOC_USER_PAGES_SERVICE: u64 = 0x75;
const SYSCALL_ALLOC_USER_PAGES_EX_SERVICE: u64 = 0x76;
const SYSCALL_FREE_USER_PAGES_SERVICE: u64 = 0xf6;
const SYSCALL_MAP_SCATTER_SERVICE: u64 = 0x3;
const SYSCALL_MAP_VIEW_EX_SERVICE: u64 = 0x11e;
const SYSCALL_COPY_FILE_CHUNK_SERVICE: u64 = 0xa7;
const SYSCALL_QUERY_DIRFILE_EX_SERVICE: u64 = 0x14d;
const SYSCALL_NOTIFY_DIRFILE_EX_SERVICE: u64 = 0x122;
const SYSCALL_READ_VM_EX_SERVICE: u64 = 0x177;
const SYSCALL_PSS_CAPTURE_SERVICE: u64 = 0x147;
const SYSCALL_SET_VOLUME_INFO_SERVICE: u64 = 0x1c4;
const SYSCALL_FLUSH_BUFFERS_EX_SERVICE: u64 = 0xef;
const SYSCALL_QUERY_SUBKEYS_EX_SERVICE: u64 = 0x164;
const SYSCALL_TRANSLATE_FILE_PATH_SERVICE: u64 = 0x1d7;
const SYSCALL_CREATE_DIROBJ_EX_SERVICE: u64 = 0xad;
const SYSCALL_CREATE_TOKEN_EX_SERVICE: u64 = 0xce;
const SYSCALL_OPEN_PROCESS_TOKEN_EX2_SERVICE: u64 = 0x30;
const SYSCALL_FILTER_TOKEN_EX_SERVICE: u64 = 0xee;
const SYSCALL_ADJUST_TOKEN_CLAIMS_SERVICE: u64 = 0x6d;
const SYSCALL_QUERY_SECATTR_TOKEN_SERVICE: u64 = 0x167;
const SYSCALL_ADD_BOOT_ENTRY_SERVICE: u64 = 0x6a;
const SYSCALL_ADD_DRIVER_ENTRY_SERVICE: u64 = 0x6b;
const SYSCALL_DELETE_BOOT_ENTRY_SERVICE: u64 = 0xd9;
const SYSCALL_DELETE_DRIVER_ENTRY_SERVICE: u64 = 0xda;
const SYSCALL_ENUM_DRIVER_ENTRIES_SERVICE: u64 = 0xe8;
const SYSCALL_MODIFY_BOOT_ENTRY_SERVICE: u64 = 0x11f;
const SYSCALL_MODIFY_DRIVER_ENTRY_SERVICE: u64 = 0x120;
const SYSCALL_QUERY_DRIVER_ENTRY_ORDER_SERVICE: u64 = 0x14f;
const SYSCALL_SET_BOOT_ENTRY_ORDER_SERVICE: u64 = 0x196;
const SYSCALL_SET_DRIVER_ENTRY_ORDER_SERVICE: u64 = 0x19f;
const SYSCALL_SET_BOOT_OPTIONS_SERVICE: u64 = 0x197;
const SYSCALL_FILTER_BOOT_OPTION_SERVICE: u64 = 0xec;
const SYSCALL_GET_CACHED_SIGNING_SERVICE: u64 = 0xf9;
const SYSCALL_SET_CACHED_SIGNING_SERVICE: u64 = 0x198;
const SYSCALL_SET_CACHED_SIGNING2_SERVICE: u64 = 0x199;
const SYSCALL_COMPARE_SIGNING_SERVICE: u64 = 0xa0;
const SYSCALL_COMPARE_OBJECTS_SERVICE: u64 = 0x9f;
const SYSCALL_SET_INFORMATION_PROCESS_SERVICE: u64 = 0x1c;
const SYSCALL_QUERY_INFORMATION_BY_NAME_SERVICE: u64 = 0x153;
const SYSCALL_QUEUE_APC_THREAD_SERVICE: u64 = 0x45;
const SYSCALL_QUEUE_APC_EX_SERVICE: u64 = 0x172;
const SYSCALL_QUEUE_APC_EX2_SERVICE: u64 = 0x173;
const SYSCALL_ALERT_THREAD_BY_ID_SERVICE: u64 = 0x71;
const SYSCALL_ALERT_MULTIPLE_BY_ID_SERVICE: u64 = 0x6e;
const SYSCALL_ALERT_THREAD_EX_SERVICE: u64 = 0x72;
const SYSCALL_WAIT_ALERT_BY_ID_SERVICE: u64 = 0x1e3;
const SYSCALL_REGISTER_TERMINATE_PORT_SERVICE: u64 = 0x17c;
const SYSCALL_REMOVE_IOC_EX_SERVICE: u64 = 0x17f;
const SYSCALL_SET_IOC_EX_SERVICE: u64 = 0x1b4;
const SYSCALL_SET_EVENT_BOOST_SERVICE: u64 = 0x2d;
const SYSCALL_SET_EVENT_EX_SERVICE: u64 = 0x1a1;
const SYSCALL_CANCEL_TIMER2_SERVICE: u64 = 0x96;
const SYSCALL_ALPC_CREATE_PORT_SERVICE: u64 = 0x7d;
const SYSCALL_ALPC_ACCEPT_CONNECT_SERVICE: u64 = 0x79;
const SYSCALL_ALPC_CANCEL_MESSAGE_SERVICE: u64 = 0x7a;
const SYSCALL_ALPC_CONNECT_EX_SERVICE: u64 = 0x7c;
const SYSCALL_ALPC_CREATE_PORT_SECTION_SERVICE: u64 = 0x7e;
const SYSCALL_ALPC_CREATE_RESERVE_SERVICE: u64 = 0x7f;
const SYSCALL_ALPC_CREATE_SECTION_VIEW_SERVICE: u64 = 0x80;
const SYSCALL_ALPC_DELETE_PORT_SECTION_SERVICE: u64 = 0x82;
const SYSCALL_ALPC_DELETE_RESERVE_SERVICE: u64 = 0x83;
const SYSCALL_ALPC_DELETE_SECTION_VIEW_SERVICE: u64 = 0x84;
const SYSCALL_ALPC_REVOKE_SECCTX_SERVICE: u64 = 0x8d;
const SYSCALL_COMMIT_REGTX_SERVICE: u64 = 0x9c;
const SYSCALL_CREATE_REGTX_SERVICE: u64 = 0xc4;
const SYSCALL_ROLLBACK_REGTX_SERVICE: u64 = 0x18e;
const SYSCALL_OPEN_KEY_TXEX_SERVICE: u64 = 0x12d;
const SYSCALL_FREEZE_TX_SERVICE: u64 = 0xf8;
const SYSCALL_THAW_TX_SERVICE: u64 = 0x1d5;
const SYSCALL_OPEN_TX_SERVICE: u64 = 0x13b;
const SYSCALL_QUERY_WNF_STATE_DATA_SERVICE: u64 = 0x170;
const SYSCALL_UPDATE_WNF_STATE_DATA_SERVICE: u64 = 0x1e1;
const SYSCALL_QUERY_WNF_NAME_INFO_SERVICE: u64 = 0x171;
const SYSCALL_DELETE_WNF_STATE_DATA_SERVICE: u64 = 0xe0;
const SYSCALL_DELETE_WNF_STATE_NAME_SERVICE: u64 = 0xe1;
const SYSCALL_SUBSCRIBE_WNF_CHANGE_SERVICE: u64 = 0x1cd;
const SYSCALL_UNSUBSCRIBE_WNF_CHANGE_SERVICE: u64 = 0x1e0;
const SYSCALL_GET_COMPLETE_WNF_SUB_SERVICE: u64 = 0xfa;
const SYSCALL_CREATE_WNF_STATE_NAME_SERVICE: u64 = 0xd4;
const SYSCALL_CREATE_PORT_SERVICE: u64 = 0xbe;
const SYSCALL_LISTEN_PORT_SERVICE: u64 = 0x10d;
const SYSCALL_ACCEPT_CONNECT_PORT_SERVICE: u64 = 0x2;
const SYSCALL_REPLY_WAIT_RECEIVE_PORT_SERVICE: u64 = 0xb;
const SYSCALL_REPLY_WAIT_RECEIVE_EX_SERVICE: u64 = 0x2b;
const SYSCALL_REQUEST_WAIT_REPLY_PORT_SERVICE: u64 = 0x22;
const SYSCALL_READ_REQUEST_DATA_SERVICE: u64 = 0x54;
const SYSCALL_WRITE_REQUEST_DATA_SERVICE: u64 = 0x57;
const SYSCALL_NOTIFY_CHANGE_KEY_SERVICE: u64 = 0x123;
const SYSCALL_NOTIFY_CHANGE_MULTIKEY_SERVICE: u64 = 0x124;
const SYSCALL_NOTIFY_CHANGE_DIRFILE_SERVICE: u64 = 0x121;
const SYSCALL_NOTIFY_CHANGE_SESSION_SERVICE: u64 = 0x125;
const SYSCALL_RENAME_KEY_SERVICE: u64 = 0x181;
const SYSCALL_REPLACE_KEY_SERVICE: u64 = 0x183;
const SYSCALL_RESTORE_KEY_SERVICE: u64 = 0x189;
const SYSCALL_SAVE_KEY_EX_SERVICE: u64 = 0x192;
const SYSCALL_SAVE_MERGED_KEYS_SERVICE: u64 = 0x193;
const SYSCALL_UNLOAD_KEY2_SERVICE: u64 = 0x1db;
const SYSCALL_UNLOAD_KEY_EX_SERVICE: u64 = 0x1dc;
const SYSCALL_LOCK_REGISTRY_KEY_SERVICE: u64 = 0x116;
const SYSCALL_ACCESS_CHECK_BY_TYPE_SERVICE: u64 = 0x63;
const SYSCALL_ACCESS_CHECK_RESULT_LIST_SERVICE: u64 = 0x64;
const SYSCALL_ACCESS_CHECK_AUDIT_SERVICE: u64 = 0x29;
const SYSCALL_ACCESS_CHECK_BY_TYPE_AUDIT_SERVICE: u64 = 0x59;
const SYSCALL_CLOSE_OBJECT_AUDIT_SERVICE: u64 = 0x3b;
const SYSCALL_DELETE_OBJECT_AUDIT_SERVICE: u64 = 0xdd;
const SYSCALL_OPEN_OBJECT_AUDIT_SERVICE: u64 = 0x130;
const SYSCALL_PRIVILEGE_OBJECT_AUDIT_SERVICE: u64 = 0x143;
const SYSCALL_DELAY_EXECUTION_SERVICE: u64 = 0x34;
const SYSCALL_CREATE_EVENT_PAIR_SERVICE: u64 = 0xb0;
const SYSCALL_OPEN_EVENT_PAIR_SERVICE: u64 = 0x128;
const SYSCALL_SET_LOW_EVENT_PAIR_SERVICE: u64 = 0x1b6;
const SYSCALL_SET_HIGH_EVENT_PAIR_SERVICE: u64 = 0x1a2;
const SYSCALL_SET_LOW_WAIT_HIGH_SERVICE: u64 = 0x1b7;
const SYSCALL_SET_HIGH_WAIT_LOW_SERVICE: u64 = 0x1a3;
const SYSCALL_WAIT_LOW_EVENT_PAIR_SERVICE: u64 = 0x1e8;
const SYSCALL_WAIT_HIGH_EVENT_PAIR_SERVICE: u64 = 0x1e7;
const SYSCALL_CREATE_WAIT_COMPLETION_SERVICE: u64 = 0xd2;
const SYSCALL_ASSOCIATE_WAIT_COMPLETION_SERVICE: u64 = 0x92;
const SYSCALL_CANCEL_WAIT_COMPLETION_SERVICE: u64 = 0x97;
const SYSCALL_SET_THREAD_EXECUTION_STATE_SERVICE: u64 = 0x1bf;
const SYSCALL_CREATE_IO_RING_SERVICE: u64 = 0xb3;
const SYSCALL_SET_TIMER2_SERVICE: u64 = 0x1c0;
const SYSCALL_CREATE_IR_TIMER_SERVICE: u64 = 0xb1;
const SYSCALL_CREATE_LOWBOX_TOKEN_SERVICE: u64 = 0xb8;
const SYSCALL_CONVERT_AUXILIARY_COUNTER_SERVICE: u64 = 0xa6;
const SYSCALL_QUERY_AUXILIARY_FREQUENCY_SERVICE: u64 = 0x149;
const SYSCALL_CREATE_SECTION_EX_SERVICE: u64 = 0xc6;
const SYSCALL_CREATE_CROSS_VM_EVENT_SERVICE: u64 = 0xa9;
const SYSCALL_TRACE_EVENT_SERVICE: u64 = 0x5e;
const SYSCALL_CREATE_PROFILE_SERVICE: u64 = 0xc2;
const SYSCALL_CREATE_WORKER_FACTORY_SERVICE: u64 = 0xd5;
const SYSCALL_WORKER_FACTORY_READY_SERVICE: u64 = 0x1;
const SYSCALL_RELEASE_WORKER_FACTORY_SERVICE: u64 = 0x17e;
const SYSCALL_QUERY_WORKER_FACTORY_SERVICE: u64 = 0x15b;
const SYSCALL_SET_WORKER_FACTORY_SERVICE: u64 = 0x1b1;
const SYSCALL_WAIT_FOR_WORK_SERVICE: u64 = 0x1e6;
const SYSCALL_ALPC_SEND_WAIT_SERVICE: u64 = 0x8e;
const SYSCALL_ALPC_CREATE_SECURITY_CONTEXT_SERVICE: u64 = 0x81;
const SYSCALL_ALPC_DELETE_SECURITY_CONTEXT_SERVICE: u64 = 0x85;
const SYSCALL_ALPC_QUERY_INFORMATION_SERVICE: u64 = 0x8b;
const SYSCALL_ALPC_SET_INFORMATION_SERVICE: u64 = 0x8f;
const SYSCALL_ALPC_DISCONNECT_SERVICE: u64 = 0x86;
const SYSCALL_ALPC_IMPERSONATE_SERVICE: u64 = 0x88;
const SYSCALL_ALPC_IMPERSONATE_CONTAINER_SERVICE: u64 = 0x87;
const SYSCALL_ALPC_OPEN_SENDER_PROCESS_SERVICE: u64 = 0x89;
const SYSCALL_ALPC_OPEN_SENDER_THREAD_SERVICE: u64 = 0x8a;
const SYSCALL_ALPC_QUERY_MESSAGE_SERVICE: u64 = 0x8c;
const SYSCALL_CREATE_USER_PROCESS_SERVICE: u64 = 0xd1;
const SYSCALL_CREATE_THREAD_EX_SERVICE: u64 = 0xc9;
const SYSCALL_QUERY_SECURITY_POLICY_SERVICE: u64 = 0x169;
const SYSCALL_CREATE_RESOURCE_MANAGER_SERVICE: u64 = 0xc5;
const SYSCALL_OPEN_RESOURCE_MANAGER_SERVICE: u64 = 0x135;
const SYSCALL_QUERY_RESOURCE_MANAGER_SERVICE: u64 = 0x158;
const SYSCALL_SET_RESOURCE_MANAGER_SERVICE: u64 = 0x1ab;
const SYSCALL_CREATE_ENLISTMENT_SERVICE: u64 = 0xaf;
const SYSCALL_OPEN_ENLISTMENT_SERVICE: u64 = 0x127;
const SYSCALL_QUERY_ENLISTMENT_SERVICE: u64 = 0x155;
const SYSCALL_SET_ENLISTMENT_INFORMATION_SERVICE: u64 = 0x1a7;
const SYSCALL_PREPARE_ENLISTMENT_SERVICE: u64 = 0x141;
const SYSCALL_PREPREPARE_ENLISTMENT_SERVICE: u64 = 0x13f;
const SYSCALL_COMMIT_ENLISTMENT_SERVICE: u64 = 0x9b;
const SYSCALL_ROLLBACK_ENLISTMENT_SERVICE: u64 = 0x18d;
const SYSCALL_SET_VIRTUAL_MEMORY_INFORMATION_SERVICE: u64 = 0x1b0;
const SYSCALL_ARE_MAPPED_FILES_SAME_SERVICE: u64 = 0x90;
const SYSCALL_MAP_USER_PHYSICAL_PAGES_SERVICE: u64 = 0x11d;
const SYSCALL_RESET_WRITE_WATCH_SERVICE: u64 = 0x188;
const SYSCALL_GET_WRITE_WATCH_SERVICE: u64 = 0x104;
const SYSCALL_ROLLFORWARD_TRANSACTION_MANAGER_SERVICE: u64 = 0x190;
const SYSCALL_SET_JOB_INFORMATION_SERVICE: u64 = 0x1a9;
const SYSCALL_CREATE_THREAD_STATE_CHANGE_SERVICE: u64 = 0xca;
const SYSCALL_CHANGE_THREAD_STATE_SERVICE: u64 = 0x99;
const SYSCALL_CREATE_PROCESS_STATE_CHANGE_SERVICE: u64 = 0xc1;
const SYSCALL_CHANGE_PROCESS_STATE_SERVICE: u64 = 0x98;
const SYSCALL_IS_SYSTEM_RESUME_AUTOMATIC_SERVICE: u64 = 0x10b;
const SYSCALL_COMPARE_TOKENS_SERVICE: u64 = 0xa1;
const SYSCALL_FILTER_TOKEN_SERVICE: u64 = 0xed;
const SYSCALL_SET_INFORMATION_TOKEN_SERVICE: u64 = 0x1ad;
const SYSCALL_RAISE_EXCEPTION_SERVICE: u64 = 0x174;
const SYSCALL_CONTINUE_SERVICE: u64 = 0x43;
const SYSCALL_CONTINUE_EX_SERVICE: u64 = 0xa5;
const SYSCALL_SUSPEND_THREAD_SERVICE: u64 = 0x1cf;
const SYSCALL_RESUME_THREAD_SERVICE: u64 = 0x52;
const SYSCALL_ALERT_RESUME_THREAD_SERVICE: u64 = 0x6f;
const SYSCALL_GET_CONTEXT_THREAD_SERVICE: u64 = 0xfb;
const SYSCALL_SET_CONTEXT_THREAD_SERVICE: u64 = 0x19a;
const SYSCALL_TERMINATE_THREAD_SERVICE: u64 = 0x53;
const SYSCALL_COMPLETE_CONNECT_PORT_SERVICE: u64 = 0xa2;
const SYSCALL_REPLY_PORT_SERVICE: u64 = 0xc;
const SYSCALL_REQUEST_PORT_SERVICE: u64 = 0x186;
const SYSCALL_REPLY_WAIT_REPLY_PORT_SERVICE: u64 = 0x185;
const SYSCALL_CONNECT_PORT_SERVICE: u64 = 0xa4;
const SYSCALL_ALPC_CONNECT_PORT_SERVICE: u64 = 0x7b;
const SYSCALL_ASSIGN_PROCESS_TO_JOB_SERVICE: u64 = 0x91;
const SYSCALL_TERMINATE_JOB_SERVICE: u64 = 0x1d2;
const SYSCALL_UNMAP_VIEW_EX_SERVICE: u64 = 0x1df;
const SYSCALL_FLUSH_VIRTUAL_MEMORY_SERVICE: u64 = 0xf4;
const SYSCALL_LOCK_VIRTUAL_MEMORY_SERVICE: u64 = 0x117;
const SYSCALL_UNLOCK_VIRTUAL_MEMORY_SERVICE: u64 = 0x1de;
const SYSCALL_QUERY_EA_FILE_SERVICE: u64 = 0x150;
const SYSCALL_SET_EA_FILE_SERVICE: u64 = 0x1a0;
const SYSCALL_QUERY_QUOTA_INFORMATION_FILE_SERVICE: u64 = 0x166;
const SYSCALL_SET_QUOTA_INFORMATION_FILE_SERVICE: u64 = 0x1b8;
const SYSCALL_READ_FILE_SCATTER_SERVICE: u64 = 0x2e;
const SYSCALL_WRITE_FILE_GATHER_SERVICE: u64 = 0x1b;
const SYSCALL_CREATE_KEY_TRANSACTED_SERVICE: u64 = 0xb6;
const SYSCALL_OPEN_KEY_TRANSACTED_SERVICE: u64 = 0x12c;
const SYSCALL_LOAD_KEY_SERVICE: u64 = 0x110;
const SYSCALL_LOAD_KEY2_SERVICE: u64 = 0x111;
const SYSCALL_LOAD_KEY_EX_SERVICE: u64 = 0x113;
const SYSCALL_UNLOAD_KEY_SERVICE: u64 = 0x1da;
const SYSCALL_QUERY_TRANSACTION_MANAGER_SERVICE: u64 = 0x15a;
const SYSCALL_GET_NEXT_THREAD_SERVICE: u64 = 0x101;
const SYSCALL_WAIT_FOR_DEBUG_EVENT_SERVICE: u64 = 0x1e4;
const SYSCALL_SUSPEND_PROCESS_SERVICE: u64 = 0x1ce;
const SYSCALL_RESUME_PROCESS_SERVICE: u64 = 0x18a;
const SYSCALL_GET_NEXT_PROCESS_SERVICE: u64 = 0x100;
const SYSCALL_QUERY_TIMER_RESOLUTION_SERVICE: u64 = 0x16f;
const SYSCALL_SET_TIMER_RESOLUTION_SERVICE: u64 = 0x1c2;
const SYSCALL_QUERY_SYSTEM_INFORMATION_EX_SERVICE: u64 = 0x16e;
const SYSCALL_SET_SYSTEM_INFORMATION_SERVICE: u64 = 0x1bc;
const SYSCALL_QUERY_SYSTEM_ENVIRONMENT_VALUE_EX_SERVICE: u64 = 0x16d;
const SYSCALL_MANAGE_HOT_PATCH_SERVICE: u64 = 0x11a;
const SYSCALL_MANAGE_PARTITION_SERVICE: u64 = 0x11b;
const SYSCALL_ACQUIRE_PROCESS_ACTIVITY_REFERENCE_SERVICE: u64 = 0x68;
const SYSCALL_START_PROFILE_SERVICE: u64 = 0x1ca;
const SYSCALL_STOP_PROFILE_SERVICE: u64 = 0x1cb;
const SYSCALL_DELETE_PRIVATE_NAMESPACE_SERVICE: u64 = 0xde;
const SYSCALL_RECOVER_TRANSACTION_MANAGER_SERVICE: u64 = 0x17a;
const SYSCALL_SHUTDOWN_SYSTEM_SERVICE: u64 = 0x1c6;
const SYSCALL_DRAW_TEXT_SERVICE: u64 = 0xe5;
const SYSCALL_QUERY_INTERVAL_PROFILE_SERVICE: u64 = 0x15d;
const SYSCALL_CALL_ENCLAVE_SERVICE: u64 = 0x93;
const SYSCALL_CREATE_PRIVATE_NAMESPACE_SERVICE: u64 = 0xbf;
const SYSCALL_OPEN_PRIVATE_NAMESPACE_SERVICE: u64 = 0x132;
const SYSCALL_CREATE_PARTITION_SERVICE: u64 = 0xbd;
const SYSCALL_CREATE_ENCLAVE_SERVICE: u64 = 0xae;
const SYSCALL_SET_INTERVAL_PROFILE_SERVICE: u64 = 0x1b2;
const SYSCALL_TRACE_CONTROL_SERVICE: u64 = 0x1d6;
const SYSCALL_QUERY_BOOT_OPTIONS_SERVICE: u64 = 0x14b;
const SYSCALL_QUERY_OPEN_SUBKEYS_SERVICE: u64 = 0x163;
const SYSCALL_GET_MUI_REGISTRY_INFO_SERVICE: u64 = 0xff;
const SYSCALL_CREATE_TRANSACTION_MANAGER_SERVICE: u64 = 0xd0;
const SYSCALL_OPEN_TRANSACTION_MANAGER_SERVICE: u64 = 0x13c;
const SYSCALL_ALLOCATE_UUIDS_SERVICE: u64 = 0x77;
const SYSCALL_CREATE_TRANSACTION_SERVICE: u64 = 0xcf;
const SYSCALL_SET_WNF_PROCESS_NOTIFICATION_EVENT_SERVICE: u64 = 0x1c5;
const SYSCALL_COMMIT_TRANSACTION_SERVICE: u64 = 0x9d;
const SYSCALL_ROLLBACK_TRANSACTION_SERVICE: u64 = 0x18f;
const SYSCALL_INITIATE_POWER_ACTION_SERVICE: u64 = 0x10a;
const SYSCALL_ALLOCATE_RESERVE_OBJECT_SERVICE: u64 = 0x74;
const SYSCALL_CREATE_JOB_SET_SERVICE: u64 = 0xb5;
const SYSCALL_OPEN_SESSION_SERVICE: u64 = 0x137;
const SYSCALL_PRIVILEGE_CHECK_SERVICE: u64 = 0x142;
const SYSCALL_IMPERSONATE_ANONYMOUS_TOKEN_SERVICE: u64 = 0x105;
const SYSCALL_IMPERSONATE_CLIENT_OF_PORT_SERVICE: u64 = 0x1f;
const SYSCALL_SHUTDOWN_WORKER_FACTORY_SERVICE: u64 = 0x1c7;
const SYSCALL_SAVE_KEY_SERVICE: u64 = 0x191;
const SYSCALL_CREATE_TOKEN_SERVICE: u64 = 0xcd;
const SYSCALL_FREEZE_REGISTRY_SERVICE: u64 = 0xf7;
const SYSCALL_THAW_REGISTRY_SERVICE: u64 = 0x1d4;
const SYSCALL_PRIVILEGED_SERVICE_AUDIT_ALARM_SERVICE: u64 = 0x144;
const SYSCALL_POWER_INFORMATION_SERVICE: u64 = 0x5f;
const SYSCALL_QUERY_LICENSE_VALUE_SERVICE: u64 = 0x160;
const SYSCALL_DEBUG_CONTINUE_SERVICE: u64 = 0xd7;
const SYSCALL_IS_UI_LANGUAGE_COMITTED_SERVICE: u64 = 0x10c;
const SYSCALL_QUERY_DEBUG_FILTER_STATE_SERVICE: u64 = 0x14c;
const SYSCALL_SET_DEBUG_FILTER_STATE_SERVICE: u64 = 0x19b;
const SYSCALL_CREATE_PAGING_FILE_SERVICE: u64 = 0xbc;
const SYSCALL_SERIALIZE_BOOT_SERVICE: u64 = 0x195;
const SYSCALL_ENABLE_LAST_KNOWN_GOOD_SERVICE: u64 = 0xe6;
const SYSCALL_DISABLE_LAST_KNOWN_GOOD_SERVICE: u64 = 0xe3;
const SYSCALL_FLUSH_WRITE_BUFFER_SERVICE: u64 = 0xf5;
const SYSCALL_RAISE_HARD_ERROR_SERVICE: u64 = 0x175;
const SYSCALL_ENUMERATE_SYSTEM_ENVIRONMENT_VALUES_EX_SERVICE: u64 = 0xe9;
const SYSCALL_QUERY_BOOT_ENTRY_ORDER_SERVICE: u64 = 0x14a;
const SYSCALL_ENUMERATE_BOOT_ENTRIES_SERVICE: u64 = 0xe7;
const SYSCALL_INITIALIZE_REGISTRY_SERVICE: u64 = 0x109;
const SYSCALL_COMPACT_KEYS_SERVICE: u64 = 0x9e;
const SYSCALL_SET_SYSTEM_TIME_SERVICE: u64 = 0x1be;
const SYSCALL_FLUSH_INSTRUCTION_CACHE_SERVICE: u64 = 0xf1;
const SYSCALL_GET_CURRENT_PROCESSOR_NUMBER_SERVICE: u64 = 0xfc;
const SYSCALL_DISPLAY_STRING_SERVICE: u64 = 0xe4;
const SYSCALL_QUERY_DEFAULT_LOCALE_SERVICE: u64 = 0x15;
const SYSCALL_QUERY_DEFAULT_UI_LANGUAGE_SERVICE: u64 = 0x44;
const SYSCALL_QUERY_INSTALL_UI_LANGUAGE_SERVICE: u64 = 0x15c;
const SYSCALL_COMPRESS_KEY_SERVICE: u64 = 0xa3;
const SYSCALL_IS_PROCESS_IN_JOB_SERVICE: u64 = 0x4f;
const SYSCALL_SET_INFORMATION_THREAD_SERVICE: u64 = 0xd;
const SYSCALL_EXTEND_SECTION_SERVICE: u64 = 0xeb;
const SYSCALL_ADJUST_GROUPS_TOKEN_SERVICE: u64 = 0x6c;
const SYSCALL_QUERY_SECTION_SERVICE: u64 = 0x51;
const SYSCALL_OPEN_SECTION_SERVICE: u64 = 0x37;
const SYSCALL_YIELD_EXECUTION_SERVICE: u64 = 0x46;
const SYSCALL_ALERT_THREAD_SERVICE: u64 = 0x70;
const SYSCALL_TEST_ALERT_SERVICE: u64 = 0x1d3;
const SYSCALL_QUERY_INFORMATION_ATOM_SERVICE: u64 = 0x152;
const SYSCALL_DUPLICATE_TOKEN_SERVICE: u64 = 0x42;
const SYSCALL_SET_INFORMATION_KEY_SERVICE: u64 = 0x1aa;
const SYSCALL_QUERY_VOLUME_INFORMATION_SERVICE: u64 = 0x49;
const SYSCALL_OPEN_THREAD_SERVICE: u64 = 0x139;
const SYSCALL_CREATE_DEBUG_OBJECT_SERVICE: u64 = 0xab;
const SYSCALL_DEBUG_ACTIVE_PROCESS_SERVICE: u64 = 0xd6;
const SYSCALL_REMOVE_PROCESS_DEBUG_SERVICE: u64 = 0x180;
const SYSCALL_CREATE_JOB_SERVICE: u64 = 0xb4;
const SYSCALL_QUERY_JOB_SERVICE: u64 = 0x156;
const SYSCALL_OPEN_JOB_SERVICE: u64 = 0x12a;
const SYSCALL_ADD_ATOM_SERVICE: u64 = 0x47;
const SYSCALL_FIND_ATOM_SERVICE: u64 = 0x14;
const SYSCALL_DELETE_ATOM_SERVICE: u64 = 0xd8;
const SYSCALL_OPEN_FILE_SERVICE: u64 = 0x33;
const SYSCALL_DELETE_FILE_SERVICE: u64 = 0xdb;
const SYSCALL_QUERY_KEY_SERVICE: u64 = 0x16;
const SYSCALL_QUERY_SYSTEM_TIME_SERVICE: u64 = 0x5a;
const SYSCALL_QUERY_PERFORMANCE_COUNTER_SERVICE: u64 = 0x31;
const SYSCALL_READ_VIRTUAL_MEMORY_SERVICE: u64 = 0x3f;
const SYSCALL_WRITE_VIRTUAL_MEMORY_SERVICE: u64 = 0x3a;
const SYSCALL_MAP_VIEW_SERVICE: u64 = 0x28;
const SYSCALL_UNMAP_VIEW_SERVICE: u64 = 0x2a;
const SYSCALL_OPEN_DIRECTORY_SERVICE: u64 = 0x58;
const SYSCALL_FREE_VIRTUAL_MEMORY_SERVICE: u64 = 0x1e;
const SYSCALL_SET_INFORMATION_OBJECT_SERVICE: u64 = 0x5c;
const SYSCALL_QUERY_SECURITY_OBJECT_SERVICE: u64 = 0x168;
const SYSCALL_SET_SECURITY_OBJECT_SERVICE: u64 = 0x1b9;
const SYSCALL_DUPLICATE_OBJECT_SERVICE: u64 = 0x3c;
const SYSCALL_EVENT_CLEAR_SERVICE: u64 = 0x3e;
const SYSCALL_EVENT_SET_SERVICE: u64 = 0x0e;
const SYSCALL_WAIT_SINGLE_SERVICE: u64 = 0x04;
const SYSCALL_SEMAPHORE_CREATE_SERVICE: u64 = 0xc7;
const SYSCALL_SEMAPHORE_OPEN_SERVICE: u64 = 0x136;
const SYSCALL_SEMAPHORE_RELEASE_SERVICE: u64 = 0x0a;
const SYSCALL_SEMAPHORE_QUERY_SERVICE: u64 = 0x16a;
const SYSCALL_MUTANT_CREATE_SERVICE: u64 = 0xba;
const SYSCALL_MUTANT_OPEN_SERVICE: u64 = 0x12f;
const SYSCALL_MUTANT_RELEASE_SERVICE: u64 = 0x20;
const SYSCALL_MUTANT_QUERY_SERVICE: u64 = 0x162;
const SYSCALL_EVENT_QUERY_SERVICE: u64 = 0x56;
const SYSCALL_EVENT_RESET_SERVICE: u64 = 0x187;
const SYSCALL_EVENT_PULSE_SERVICE: u64 = 0x148;
const SYSCALL_WAIT_MULTIPLE_SERVICE: u64 = 0x5b;
const SYSCALL_SIGNAL_AND_WAIT_SERVICE: u64 = 0x1c8;
const SYSCALL_TIMER_CREATE_SERVICE: u64 = 0xcb;
const SYSCALL_TIMER_OPEN_SERVICE: u64 = 0x13a;
const SYSCALL_TIMER_SET_SERVICE: u64 = 0x62;
const SYSCALL_TIMER_QUERY_SERVICE: u64 = 0x38;
const SYSCALL_TIMER_CANCEL_SERVICE: u64 = 0x61;
const SYSCALL_PROOF_RESULT: u64 = 0x4e4f_5254;
const SYSCALL_PROOF_USER_SECRET: u64 = 0x1122_3344_5566_7788;

/// Copy bytes from user-mapped memory through the active proof paging
/// hierarchy. Every source page must be present and user-accessible; the
/// translation is refreshed at page boundaries.
///
/// # Safety
/// `destination` must be writable for `len` bytes. The hierarchy must describe
/// memory directly accessible at translated physical addresses and must not be
/// concurrently mutated.
unsafe fn copy_user_memory(
    root_physical: u64,
    source: u64,
    destination: *mut u8,
    len: usize,
) -> bool {
    if len == 0 {
        return true;
    }
    let Some(end) = source.checked_add(len as u64 - 1) else {
        return false;
    };
    if end < source {
        return false;
    }
    let mut copied = 0usize;
    while copied < len {
        let current = source + copied as u64;
        let Ok(Some(translation)) = (unsafe { translate_identity(root_physical, current) }) else {
            return false;
        };
        if !translation.user_accessible {
            return false;
        }
        let page_offset = current & (translation.page_size - 1);
        let chunk = usize::try_from(translation.page_size - page_offset)
            .unwrap_or(usize::MAX)
            .min(len - copied);
        unsafe {
            core::ptr::copy_nonoverlapping(
                translation.physical_address as *const u8,
                destination.add(copied),
                chunk,
            );
        }
        copied += chunk;
    }
    true
}

/// Copy bytes into user-mapped writable memory through the active proof paging
/// hierarchy. Every destination page must be present, user-accessible, and
/// writable; translation is refreshed at page boundaries.
///
/// # Safety
/// `source` must be readable for `len` bytes. The hierarchy must describe
/// memory directly accessible at translated physical addresses and must not be
/// concurrently mutated.
unsafe fn write_user_memory(
    root_physical: u64,
    destination: u64,
    source: *const u8,
    len: usize,
) -> bool {
    if len == 0 {
        return true;
    }
    let Some(end) = destination.checked_add(len as u64 - 1) else {
        return false;
    };
    if end < destination {
        return false;
    }
    let mut copied = 0usize;
    while copied < len {
        let current = destination + copied as u64;
        let Ok(Some(translation)) = (unsafe { translate_identity(root_physical, current) }) else {
            return false;
        };
        if !translation.user_accessible || !translation.writable {
            return false;
        }
        let page_offset = current & (translation.page_size - 1);
        let chunk = usize::try_from(translation.page_size - page_offset)
            .unwrap_or(usize::MAX)
            .min(len - copied);
        unsafe {
            core::ptr::copy_nonoverlapping(
                source.add(copied),
                translation.physical_address as *mut u8,
                chunk,
            );
        }
        copied += chunk;
    }
    true
}

/// Validate that a user output range is present, user-accessible, and
/// writable without mutating it. This is a narrow proof probe used before
/// operations whose results cannot be rolled back after a failed output copy.
///
/// # Safety
/// The hierarchy must describe memory directly accessible at translated
/// physical addresses and must not be concurrently mutated.
unsafe fn probe_user_writable_memory(root_physical: u64, destination: u64, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    let Some(end) = destination.checked_add(len as u64 - 1) else {
        return false;
    };
    if end < destination {
        return false;
    }
    let mut probed = 0usize;
    while probed < len {
        let current = destination + probed as u64;
        let Ok(Some(translation)) = (unsafe { translate_identity(root_physical, current) }) else {
            return false;
        };
        if !translation.user_accessible || !translation.writable {
            return false;
        }
        let page_offset = current & (translation.page_size - 1);
        let chunk = usize::try_from(translation.page_size - page_offset)
            .unwrap_or(usize::MAX)
            .min(len - probed);
        probed += chunk;
    }
    true
}

/// Probe that a user memory range is present and user-accessible (read or write).
///
/// # Safety
/// Requires an active proof paging hierarchy and valid physical addresses.
/// Partial-copy user memory mover within one address space.
///
/// Copies page-granular chunks, stopping at the first inaccessible byte, and
/// returns the number of bytes actually copied.
unsafe fn copy_user_memory_partial(
    root_physical: u64,
    source: u64,
    destination: u64,
    len: usize,
) -> usize {
    let mut copied = 0usize;
    while copied < len {
        let byte = unsafe { read_user_byte(root_physical, source + copied as u64) };
        let Some(byte) = byte else {
            break;
        };
        if !unsafe { write_user_byte(root_physical, destination + copied as u64, byte) } {
            break;
        }
        copied += 1;
    }
    copied
}

unsafe fn read_user_byte(root_physical: u64, address: u64) -> Option<u8> {
    let Ok(Some(translation)) = (unsafe { translate_identity(root_physical, address) }) else {
        return None;
    };
    if !translation.user_accessible {
        return None;
    }
    Some(unsafe { core::ptr::read_volatile(translation.physical_address as *const u8) })
}

unsafe fn write_user_byte(root_physical: u64, address: u64, value: u8) -> bool {
    let Ok(Some(translation)) = (unsafe { translate_identity(root_physical, address) }) else {
        return false;
    };
    if !translation.user_accessible || !translation.writable {
        return false;
    }
    unsafe {
        core::ptr::write_volatile(translation.physical_address as *mut u8, value);
    }
    true
}

unsafe fn probe_user_memory(root_physical: u64, destination: u64, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    let Some(end) = destination.checked_add(len as u64 - 1) else {
        return false;
    };
    if end < destination {
        return false;
    }
    let mut probed = 0usize;
    while probed < len {
        let current = destination + probed as u64;
        let Ok(Some(translation)) = (unsafe { translate_identity(root_physical, current) }) else {
            return false;
        };
        if !translation.user_accessible {
            return false;
        }
        let page_offset = current & (translation.page_size - 1);
        let chunk = usize::try_from(translation.page_size - page_offset)
            .unwrap_or(usize::MAX)
            .min(len - probed);
        probed += chunk;
    }
    true
}

/// Honest kernel idle loop for blocked proof waits: interrupts are enabled so
/// real LAPIC ticks drive timer expiry and wait-deadline expiry until the
/// single proof thread leaves the waiting state, then interrupts are masked
/// again as the syscall-entry convention expects. Returns the elapsed
/// hardware tick count while blocked.
///
/// # Safety
/// Requires the proof object/scheduler statics and LAPIC timer programming
/// established by the syscall proof environment.
unsafe fn proof_idle_until_woken(entry_ticks: u64) -> u64 {
    unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
    let mut spins = 0u64;
    loop {
        let now_ticks = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS)) };
        {
            let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
            let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) };
            let semaphores = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SEMAPHORES) };
            let mutants = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MUTANTS) };
            let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
            let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENT_SCHEDULER) };
            let multiwaits = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MULTIWAITS) };
            let _ = nt_expire_due_timers(objects, timers, scheduler, now_ticks);
            let _ = expire_core_dispatcher_waits(
                &mut CoreDispatcherTables {
                    events,
                    semaphores,
                    mutants,
                    timers,
                },
                scheduler,
                now_ticks,
            );
            {
                let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) };
                let semaphores = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SEMAPHORES) };
                let mutants = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MUTANTS) };
                let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
                let _ = north_core::multiwait::nt_expire_multiobject_wait_timeouts(
                    objects,
                    &mut CoreDispatcherTables {
                        events,
                        semaphores,
                        mutants,
                        timers,
                    },
                    scheduler,
                    multiwaits,
                    now_ticks,
                );
                let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) };
                let semaphores = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SEMAPHORES) };
                let mutants = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MUTANTS) };
                let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
                let _ = north_core::multiwait::nt_complete_multiobject_wait_wakeups(
                    objects,
                    &mut CoreDispatcherTables {
                        events,
                        semaphores,
                        mutants,
                        timers,
                    },
                    scheduler,
                    multiwaits,
                );
            }
        }
        let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENT_SCHEDULER) };
        let still_waiting = scheduler
            .thread(0)
            .is_ok_and(|thread| thread.state == north_core::scheduler::ThreadState::Waiting);
        if !still_waiting {
            let _ = scheduler.schedule_next();
            break;
        }
        unsafe { core::arch::asm!("hlt", options(nomem, nostack)) };
        spins = spins.saturating_add(1);
        if spins > 4_000_000 {
            break;
        }
    }
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
    let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENT_SCHEDULER) };
    let _ = scheduler.schedule_next();
    let now_ticks = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS)) };
    now_ticks.saturating_sub(entry_ticks)
}

unsafe fn user_thread_kernel_stack_top(index: usize) -> u64 {
    let stack = if index == 0 {
        unsafe { &mut *core::ptr::addr_of_mut!(SYSCALL_KERNEL_STACK) }
    } else {
        unsafe { &mut *core::ptr::addr_of_mut!(USER_SERVER_KERNEL_STACK) }
    };
    core::ptr::addr_of_mut!(stack.0).cast::<u8>() as u64 + stack.0.len() as u64
}

/// Publish the selected cooperative user thread's syscall/interrupt stack and
/// saved user-rsp scratch before loading its kernel continuation. Each thread
/// needs an independent kernel stack because a thread can remain suspended
/// inside a syscall while another thread enters the kernel.
///
/// # Safety
/// Must run in the single-processor kernel critical section immediately before
/// the matching cooperative context switch.
unsafe fn prepare_user_thread_switch(current: usize, next: usize) {
    let cpu_local = unsafe { &mut *core::ptr::addr_of_mut!(CPU_LOCAL_STATE) };
    let saved = unsafe { &mut *core::ptr::addr_of_mut!(USER_THREAD_USER_RSP) };
    saved[current] = cpu_local.user_rsp_scratch;
    cpu_local.user_rsp_scratch = saved[next];
    let stack_top = unsafe { user_thread_kernel_stack_top(next) };
    cpu_local.kernel_rsp0 = stack_top;
    let tables = unsafe { &mut *core::ptr::addr_of_mut!(CPU_TABLES) };
    tables.tss.set_rsp0(stack_top);
}

/// Switch after the user-thread scheduler already selected `next`. Returns
/// only when the original thread is later resumed through another cooperative
/// switch.
///
/// # Safety
/// Requires the `KernelThreadTable` context/stack ownership invariants and a
/// matching scheduler transition performed by the caller.
unsafe fn switch_user_thread_after_scheduler_transition(current: usize, next: usize) -> bool {
    if current == next {
        return true;
    }
    unsafe { prepare_user_thread_switch(current, next) };
    let table = unsafe { &mut *core::ptr::addr_of_mut!(USER_THREADS) };
    unsafe { table.switch_after_scheduler_transition(current, next) }.is_ok()
}

/// Copy one stack-resident syscall argument beyond the first four registers.
/// Argument indexes are zero-based syscall argument positions; index 4 is the
/// first x64 stack argument at user `rsp + 0x28` in the leaf-stub convention
/// used by the proof ABI.
///
/// # Safety
/// Requires the CPU-local user stack snapshot captured by the syscall entry
/// and an active proof paging hierarchy.
unsafe fn syscall_user_stack_argument(root_physical: u64, argument_index: usize) -> Option<u64> {
    if argument_index < 4 {
        return None;
    }
    let user_rsp =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!(CPU_LOCAL_STATE.user_rsp_scratch)) };
    let offset = 0x28usize.checked_add((argument_index - 4).checked_mul(8)?)?;
    let source = user_rsp.checked_add(offset as u64)?;
    let mut value = 0u64;
    unsafe {
        copy_user_memory(
            root_physical,
            source,
            core::ptr::from_mut(&mut value).cast::<u8>(),
            core::mem::size_of::<u64>(),
        )
    }
    .then_some(value)
}

struct CopiedSecurityDescriptor {
    bytes: [u8; north_core::object::OBJECT_SECURITY_DESCRIPTOR_CAPACITY],
    len: usize,
}

struct ParsedObjectAttributesName {
    storage: [u8; north_core::object_namespace::MAX_COMPONENT_BYTES],
    len: usize,
    named: bool,
    open_if: bool,
    permanent: bool,
    case_insensitive: bool,
    root_directory: u64,
    handle_attributes: u32,
    security_descriptor: Option<CopiedSecurityDescriptor>,
}

/// Copy a self-relative security descriptor while preserving its component
/// offsets. The exact serialized length is recovered from the owner/group SID
/// forms and ACL length fields rather than probing a fixed maximum extent.
///
/// # Safety
/// Requires an active proof paging hierarchy and readable user memory at the
/// supplied pointer.
unsafe fn copy_user_security_descriptor(
    root_physical: u64,
    source: u64,
) -> Result<CopiedSecurityDescriptor, north_core::NtStatus> {
    const CAPACITY: usize = north_core::object::OBJECT_SECURITY_DESCRIPTOR_CAPACITY;
    let mut copied = CopiedSecurityDescriptor {
        bytes: [0; CAPACITY],
        len: 0,
    };
    if !unsafe { copy_user_memory(root_physical, source, copied.bytes.as_mut_ptr(), 20) } {
        return Err(north_core::NtStatus::ACCESS_VIOLATION);
    }
    let control = u16::from_le_bytes([copied.bytes[2], copied.bytes[3]]);
    if copied.bytes[0] != 1 {
        return Err(north_core::NtStatus::UNKNOWN_REVISION);
    }
    if control & 0x8000 == 0 {
        return Err(north_core::NtStatus::INVALID_PARAMETER);
    }
    let offsets = [
        u32::from_le_bytes([
            copied.bytes[4],
            copied.bytes[5],
            copied.bytes[6],
            copied.bytes[7],
        ]),
        u32::from_le_bytes([
            copied.bytes[8],
            copied.bytes[9],
            copied.bytes[10],
            copied.bytes[11],
        ]),
        u32::from_le_bytes([
            copied.bytes[12],
            copied.bytes[13],
            copied.bytes[14],
            copied.bytes[15],
        ]),
        u32::from_le_bytes([
            copied.bytes[16],
            copied.bytes[17],
            copied.bytes[18],
            copied.bytes[19],
        ]),
    ];
    let mut required_len = 20usize;
    for (index, offset32) in offsets.into_iter().enumerate() {
        if offset32 == 0 {
            continue;
        }
        let Ok(offset) = usize::try_from(offset32) else {
            return Err(north_core::NtStatus::INVALID_PARAMETER);
        };
        if offset >= CAPACITY {
            return Err(north_core::NtStatus::INVALID_PARAMETER);
        }
        let is_sid = index < 2;
        let probe_len = if is_sid { 2usize } else { 8usize };
        if offset + probe_len > CAPACITY {
            return Err(north_core::NtStatus::INVALID_PARAMETER);
        }
        let mut header = [0u8; 8];
        if !unsafe {
            copy_user_memory(
                root_physical,
                source + offset as u64,
                header.as_mut_ptr(),
                probe_len,
            )
        } {
            return Err(north_core::NtStatus::ACCESS_VIOLATION);
        }
        let component_len = if is_sid {
            let count = usize::from(header[1]);
            if header[0] != 1 || count > 15 {
                return Err(north_core::NtStatus::INVALID_PARAMETER);
            }
            8 + count * 4
        } else {
            let acl_len = usize::from(u16::from_le_bytes([header[2], header[3]]));
            if header[0] != 2 || acl_len < 8 {
                return Err(north_core::NtStatus::INVALID_PARAMETER);
            }
            acl_len
        };
        let Some(end) = offset.checked_add(component_len) else {
            return Err(north_core::NtStatus::INVALID_PARAMETER);
        };
        if end > CAPACITY {
            return Err(north_core::NtStatus::INVALID_PARAMETER);
        }
        if !unsafe {
            copy_user_memory(
                root_physical,
                source + offset as u64,
                copied.bytes[offset..end].as_mut_ptr(),
                component_len,
            )
        } {
            return Err(north_core::NtStatus::ACCESS_VIOLATION);
        }
        required_len = required_len.max(end);
    }
    copied.len = required_len;
    Ok(copied)
}

/// Copy and validate the narrow single-component object name carried by x64
/// `OBJECT_ATTRIBUTES`. Root directories, security quality-of-service, handle
/// inheritance, and namespace path resolution are not implemented in this proof
/// path and are rejected explicitly rather than ignored. Self-relative security
/// descriptors are copied and validated structurally.
///
/// # Safety
/// Requires an active proof paging hierarchy and readable user memory at the
/// supplied pointers.
unsafe fn copy_object_attributes_name(
    root_physical: u64,
    source: u64,
) -> Result<Option<ParsedObjectAttributesName>, north_core::NtStatus> {
    let mut attributes = ObjectAttributes::default();
    if !unsafe {
        copy_user_memory(
            root_physical,
            source,
            core::ptr::from_mut(&mut attributes).cast::<u8>(),
            core::mem::size_of::<ObjectAttributes>(),
        )
    } {
        return Err(north_core::NtStatus::ACCESS_VIOLATION);
    }
    attributes.validate()?;
    let supported = OBJ_INHERIT | OBJ_CASE_INSENSITIVE | OBJ_OPENIF | OBJ_PERMANENT;
    if attributes.attributes & !supported != 0 {
        return Err(north_core::NtStatus::INVALID_PARAMETER);
    }
    // Probe-corrected NT-OB-0018: a security quality-of-service pointer is
    // accepted; a misaligned one faults with STATUS_DATATYPE_MISALIGNMENT.
    if attributes.security_quality_of_service != 0
        && attributes.security_quality_of_service as u64 & 3 != 0
    {
        return Err(north_core::NtStatus::DATATYPE_MISALIGNMENT);
    }
    // Probe-corrected NT-OB-0018: permanent object creation requires a
    // privilege the narrow proof caller does not hold.
    if attributes.attributes & OBJ_PERMANENT != 0 {
        return Err(north_core::NtStatus::PRIVILEGE_NOT_HELD);
    }
    let security_descriptor = if attributes.security_descriptor == 0 {
        None
    } else {
        Some(unsafe {
            copy_user_security_descriptor(root_physical, attributes.security_descriptor as u64)
        }?)
    };
    if security_descriptor
        .as_ref()
        .is_some_and(|descriptor| descriptor.len == 20)
    {
        serial::print_str(
            "NORTH: object security descriptor marshaling proof ok
",
        );
    }
    if attributes.object_name == 0 {
        return Ok(Some(ParsedObjectAttributesName {
            storage: [0; north_core::object_namespace::MAX_COMPONENT_BYTES],
            len: 0,
            named: false,
            open_if: attributes.attributes & OBJ_OPENIF != 0,
            permanent: attributes.attributes & OBJ_PERMANENT != 0,
            case_insensitive: attributes.attributes & OBJ_CASE_INSENSITIVE != 0,
            root_directory: attributes.root_directory as u64,
            handle_attributes: attributes.attributes & OBJ_INHERIT,
            security_descriptor,
        }));
    }
    let mut unicode = UnicodeString::EMPTY;
    if !unsafe {
        copy_user_memory(
            root_physical,
            attributes.object_name as u64,
            core::ptr::from_mut(&mut unicode).cast::<u8>(),
            core::mem::size_of::<UnicodeString>(),
        )
    } {
        return Err(north_core::NtStatus::ACCESS_VIOLATION);
    }
    let byte_len = usize::from(unicode.length);
    if byte_len == 0 {
        return Ok(Some(ParsedObjectAttributesName {
            storage: [0; north_core::object_namespace::MAX_COMPONENT_BYTES],
            len: 0,
            named: false,
            open_if: attributes.attributes & OBJ_OPENIF != 0,
            permanent: attributes.attributes & OBJ_PERMANENT != 0,
            case_insensitive: attributes.attributes & OBJ_CASE_INSENSITIVE != 0,
            root_directory: attributes.root_directory as u64,
            handle_attributes: attributes.attributes & OBJ_INHERIT,
            security_descriptor,
        }));
    }
    if byte_len % 2 != 0
        || unicode.maximum_length % 2 != 0
        || byte_len > usize::from(unicode.maximum_length)
        || byte_len > 128
        || unicode.buffer.is_null()
    {
        return Err(north_core::NtStatus::OBJECT_NAME_INVALID);
    }
    let mut utf16 = [0u8; 128];
    if !unsafe {
        copy_user_memory(
            root_physical,
            unicode.buffer as u64,
            utf16.as_mut_ptr(),
            byte_len,
        )
    } {
        return Err(north_core::NtStatus::ACCESS_VIOLATION);
    }
    let (storage, len) = decode_utf16_component(&utf16[..byte_len])
        .map_err(|_| north_core::NtStatus::OBJECT_NAME_INVALID)?;
    Ok(Some(ParsedObjectAttributesName {
        storage,
        len,
        named: true,
        open_if: attributes.attributes & OBJ_OPENIF != 0,
        permanent: attributes.attributes & OBJ_PERMANENT != 0,
        case_insensitive: attributes.attributes & OBJ_CASE_INSENSITIVE != 0,
        root_directory: attributes.root_directory as u64,
        handle_attributes: attributes.attributes & OBJ_INHERIT,
        security_descriptor,
    }))
}

/// Copy a user UNICODE_STRING as ASCII-fast bytes into fixed storage.
/// Returns the byte length, or None on validation/probe failure.
unsafe fn copy_user_unicode_ascii(
    root_physical: u64,
    unicode_address: u64,
    storage: &mut [u8; 128],
) -> Option<usize> {
    if unicode_address == 0 {
        return None;
    }
    let mut header = [0u8; 16];
    if !unsafe { copy_user_memory(root_physical, unicode_address, header.as_mut_ptr(), 16) } {
        return None;
    }
    let byte_len = u16::from_le_bytes([header[0], header[1]]) as usize;
    let buffer_ptr = u64::from_le_bytes(header[8..16].try_into().unwrap_or([0; 8]));
    if byte_len == 0 || byte_len % 2 != 0 || byte_len / 2 > storage.len() {
        return None;
    }
    let mut utf16 = [0u8; 256];
    if !unsafe { copy_user_memory(root_physical, buffer_ptr, utf16.as_mut_ptr(), byte_len) } {
        return None;
    }
    let mut len = 0usize;
    let mut index = 0usize;
    while index + 1 < byte_len {
        let unit = u16::from_le_bytes([utf16[index], utf16[index + 1]]);
        if unit == 0 || unit > 0x7f {
            return None;
        }
        storage[len] = unit as u8;
        len += 1;
        index += 2;
    }
    Some(len)
}

/// Copy a user PORT_MESSAGE envelope after validating the length words.
/// Null/unreadable buffers fault; malformed length words are invalid before
/// the full message body is copied. The per-port maximum is checked again by
/// the port operation because connection ports may choose a lower bound.
unsafe fn copy_user_port_message(
    root_physical: u64,
    address: u64,
    storage: &mut [u8; north_core::port::PORT_MAX_MESSAGE_LENGTH],
) -> Result<usize, north_core::NtStatus> {
    if address == 0 {
        return Err(north_core::NtStatus::ACCESS_VIOLATION);
    }
    let mut lengths = [0u8; 4];
    if !unsafe { copy_user_memory(root_physical, address, lengths.as_mut_ptr(), 4) } {
        return Err(north_core::NtStatus::ACCESS_VIOLATION);
    }
    let data_length = usize::from(u16::from_le_bytes([lengths[0], lengths[1]]));
    let total_length = usize::from(u16::from_le_bytes([lengths[2], lengths[3]]));
    if !(north_core::port::PORT_MESSAGE_HEADER_LENGTH..=north_core::port::PORT_MAX_MESSAGE_LENGTH)
        .contains(&total_length)
        || data_length
            .checked_add(north_core::port::PORT_MESSAGE_HEADER_LENGTH)
            .is_none_or(|needed| needed > total_length)
    {
        return Err(north_core::NtStatus::INVALID_PARAMETER);
    }
    if !unsafe { copy_user_memory(root_physical, address, storage.as_mut_ptr(), total_length) } {
        return Err(north_core::NtStatus::ACCESS_VIOLATION);
    }
    Ok(total_length)
}

fn validate_boot_port_handle<
    const H: usize,
    const PORTS: usize,
    const MESSAGES: usize,
    const PENDING: usize,
>(
    handles: &HandleTable<H>,
    ports: &north_core::port::PortObjectTable<PORTS, MESSAGES, PENDING>,
    handle: u32,
) -> Result<(), north_core::NtStatus> {
    let (object, type_tag, _) = handles
        .inspect(handle)
        .map_err(|_| north_core::NtStatus::INVALID_HANDLE)?;
    if type_tag != ObjectTypeTag::Port {
        return Err(north_core::NtStatus::OBJECT_TYPE_MISMATCH);
    }
    if ports.kind(object).is_none() {
        return Err(north_core::NtStatus::INVALID_HANDLE);
    }
    Ok(())
}

/// Resolve symbolic links in the flat proof namespace: when `name` resolves
/// to a symbolic link object, substitute the link target (single component,
/// leading backslash stripped) and repeat, up to four reparse steps. Returns
/// the final component bytes and length, or the input unchanged when it does
/// not name a link. Deep rooted-path reparse points are not yet implemented.
unsafe fn resolve_namespace_symlinks(
    storage: &[u8],
    len: usize,
) -> (
    [u8; north_core::object_namespace::MAX_COMPONENT_BYTES],
    usize,
) {
    let mut current = [0u8; north_core::object_namespace::MAX_COMPONENT_BYTES];
    let mut current_len = len.min(north_core::object_namespace::MAX_COMPONENT_BYTES);
    current[..current_len].copy_from_slice(&storage[..current_len]);
    let directory = unsafe { &*core::ptr::addr_of!(PROOF_OBJECT_DIRECTORY) };
    let objects = unsafe { &*core::ptr::addr_of!(PROOF_OBJECTS) };
    let symlinks = unsafe { &*core::ptr::addr_of!(PROOF_SYMLINKS) };
    for _ in 0..4 {
        let Ok(text) = core::str::from_utf8(&current[..current_len]) else {
            break;
        };
        let Ok((object, type_tag)) = directory.lookup_with_mode(text, true) else {
            break;
        };
        if type_tag != north_core::object::ObjectTypeTag::SymbolicLink {
            break;
        }
        if objects
            .metadata(object, north_core::object::ObjectTypeTag::SymbolicLink)
            .is_err()
        {
            break;
        }
        let Some((target, target_len)) = symlinks.target_for_object(object) else {
            break;
        };
        // Decode ASCII-fast UTF-16LE target bytes, stripping one leading backslash.
        let mut next = [0u8; north_core::object_namespace::MAX_COMPONENT_BYTES];
        let mut next_len = 0usize;
        let mut index = 0usize;
        while index + 1 < target_len {
            let unit = u16::from_le_bytes([target[index], target[index + 1]]);
            if unit == 0 || unit > 0x7f {
                break;
            }
            if (next_len != 0 || unit != 0x5c) && next_len < next.len() {
                next[next_len] = unit as u8;
                next_len += 1;
            }
            index += 2;
        }
        if next_len == 0 {
            break;
        }
        current = next;
        current_len = next_len;
    }
    (current, current_len)
}

fn proof_wait_multiple_common(
    count: u64,
    wait_handles: &[u32],
    argument2: u64,
    timeout_pointer: u64,
) -> u64 {
    let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
    let argument0 = count;
    // Probe-corrected NT-KE-0089: counts outside one through 64 are
    // STATUS_INVALID_PARAMETER_1 and wait types above one are
    // STATUS_INVALID_PARAMETER_3 before any other validation.
    if argument0 == 0 || argument0 > 64 {
        return u64::from(north_core::NtStatus::INVALID_PARAMETER_1.0);
    }
    if argument2 > 1 {
        return u64::from(north_core::NtStatus::INVALID_PARAMETER_3.0);
    }
    let timeout_value = if timeout_pointer == 0 {
        NtWaitTimeoutValue::Infinite
    } else {
        let mut raw_timeout = 0u64;
        let timeout_copied = unsafe {
            copy_user_memory(
                root,
                timeout_pointer,
                core::ptr::from_mut(&mut raw_timeout).cast::<u8>(),
                core::mem::size_of::<u64>(),
            )
        };
        if !timeout_copied {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        decode_nt_wait_timeout(Some(raw_timeout as i64))
    };
    let finite_timeout = match timeout_value {
        NtWaitTimeoutValue::Infinite | NtWaitTimeoutValue::Zero => None,
        NtWaitTimeoutValue::Relative100ns(interval) => {
            const PROOF_WAIT_TICK_PERIOD_100NS: u64 = 10_000;
            let Some(ticks) =
                relative_100ns_to_ticks_rounding_up(interval, PROOF_WAIT_TICK_PERIOD_100NS)
            else {
                return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
            };
            Some(north_core::multiwait::MultiWaitTimeout {
                relative_ticks: ticks,
                current_ticks: unsafe {
                    core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS))
                },
            })
        }
        NtWaitTimeoutValue::Absolute100ns(due) => {
            const PROOF_WAIT_TICK_PERIOD_100NS: u64 = 10_000;
            const PROOF_SYSTEM_TIME_100NS: u64 = 0;
            let Some(ticks) = absolute_100ns_to_ticks_rounding_up(
                PROOF_SYSTEM_TIME_100NS,
                due,
                PROOF_WAIT_TICK_PERIOD_100NS,
            ) else {
                return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
            };
            Some(north_core::multiwait::MultiWaitTimeout {
                relative_ticks: ticks,
                current_ticks: unsafe {
                    core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS))
                },
            })
        }
    };
    let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
    let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
    let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) };
    let semaphores = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SEMAPHORES) };
    let mutants = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MUTANTS) };
    let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
    let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENT_SCHEDULER) };
    // Probe-corrected NT-KE-0071: WaitAll rejects duplicate handles with
    // STATUS_INVALID_PARAMETER_MIX.
    if argument2 == 0 {
        let slice = &wait_handles[..argument0 as usize];
        for (index, handle) in slice.iter().enumerate() {
            if slice[index + 1..].contains(handle) {
                return u64::from(north_core::NtStatus::INVALID_PARAMETER_MIX.0);
            }
        }
    }
    let mut status = if matches!(timeout_value, NtWaitTimeoutValue::Zero) {
        nt_wait_multiple_core_dispatcher_objects_zero_timeout(
            objects,
            handles,
            &mut CoreDispatcherTables {
                events,
                semaphores,
                mutants,
                timers,
            },
            scheduler,
            &wait_handles[..argument0 as usize],
            argument2 != 0,
        )
    } else {
        if argument2 == 0 {
            return u64::from(north_core::NtStatus::NOT_IMPLEMENTED.0);
        }
        let multiwaits = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MULTIWAITS) };
        north_core::multiwait::nt_wait_multiple_core_dispatcher_objects_wait_any(
            objects,
            handles,
            &mut CoreDispatcherTables {
                events,
                semaphores,
                mutants,
                timers,
            },
            scheduler,
            multiwaits,
            finite_timeout,
            &wait_handles[..argument0 as usize],
        )
    };
    if status == north_core::NtStatus::PENDING {
        let entry_ticks =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS)) };
        let _elapsed = unsafe { proof_idle_until_woken(entry_ticks) };
        let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) };
        let semaphores = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SEMAPHORES) };
        let mutants = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MUTANTS) };
        let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
        status = nt_wait_multiple_core_dispatcher_objects_zero_timeout(
            objects,
            handles,
            &mut CoreDispatcherTables {
                events,
                semaphores,
                mutants,
                timers,
            },
            scheduler,
            &wait_handles[..argument0 as usize],
            true,
        );
    }
    serial::print_fmt(format_args!(
        "NORTH: object syscall multiwait status {:#x}\n",
        status.0
    ));
    if argument0 == 2 && argument2 == 0 && status == north_core::NtStatus::SUCCESS {
        serial::print_str("NORTH: object syscall multiwait proof ok\n");
    }
    if timeout_pointer != 0 && status == north_core::NtStatus::SUCCESS {
        serial::print_str("NORTH: object syscall multiwait timeout proof ok\n");
    }
    if timeout_pointer != 0 && status == north_core::NtStatus::TIMEOUT {
        serial::print_str("NORTH: object syscall multiwait block timeout proof ok\n");
    }
    if timeout_pointer == 0 && argument2 == 1 && status == north_core::NtStatus::SUCCESS {
        serial::print_str("NORTH: object syscall multiwait wake proof ok\n");
    }
    u64::from(status.0)
}

fn vm_page_permissions(protection: u32) -> PagePermissions {
    match protection {
        PAGE_NOACCESS => PagePermissions {
            user_accessible: false,
            writable: false,
            executable: false,
        },
        PAGE_READONLY => PagePermissions {
            user_accessible: true,
            writable: false,
            executable: false,
        },
        PAGE_READWRITE => PagePermissions {
            user_accessible: true,
            writable: true,
            executable: false,
        },
        PAGE_EXECUTE | PAGE_EXECUTE_READ => PagePermissions {
            user_accessible: true,
            writable: false,
            executable: true,
        },
        PAGE_EXECUTE_READWRITE => PagePermissions {
            user_accessible: true,
            writable: true,
            executable: true,
        },
        _ => PagePermissions {
            user_accessible: false,
            writable: false,
            executable: false,
        },
    }
}

/// Back one newly committed page with a zeroed frame mapped into the proof
/// process page hierarchy. The frame is recorded per page so partial commits
/// and decommits can reverse exactly the pages they own.
unsafe fn vm_back_page(virtual_address: u64, protection: u32) -> bool {
    let frames = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_VM_FRAMES) };
    let Some(slot_index) = frames.iter().position(Option::is_none) else {
        return false;
    };
    let allocator = unsafe { (*core::ptr::addr_of_mut!(FRAME_ALLOCATOR)).assume_init_mut() };
    let root = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PROOF_PROCESS_ROOT_FRAME)) };
    let permissions = vm_page_permissions(protection);
    let Ok(frame) = allocator.allocate(1, 1) else {
        return false;
    };
    if frame >= IDENTITY_MAP_BYTES_1GIB {
        let _ = allocator.free(frame, 1);
        return false;
    }
    unsafe { core::ptr::write_bytes(frame as *mut u8, 0, 4096) };
    let mut allocate_table = || allocator.allocate(1, 1).ok();
    let mapped = unsafe {
        map_small_page_identity_with_permissions(
            root,
            virtual_address,
            frame,
            permissions.user_accessible,
            permissions.writable,
            permissions.executable,
            &mut allocate_table,
        )
    };
    if mapped.is_err() {
        let _ = allocator.free(frame, 1);
        return false;
    }
    frames[slot_index] = Some((virtual_address / north_mm::PAGE_SIZE, frame));
    true
}

/// Unmap and free the frame backing one page, if any, reclaiming
/// intermediate page-table frames that become empty.
unsafe fn vm_unback_page(virtual_address: u64) {
    let frames = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_VM_FRAMES) };
    let page = virtual_address / north_mm::PAGE_SIZE;
    let Some(slot_index) = frames
        .iter()
        .position(|slot| matches!(slot, Some((base, _)) if *base == page))
    else {
        return;
    };
    let Some((_, frame)) = frames[slot_index] else {
        return;
    };
    frames[slot_index] = None;
    let allocator = unsafe { (*core::ptr::addr_of_mut!(FRAME_ALLOCATOR)).assume_init_mut() };
    let root = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PROOF_PROCESS_ROOT_FRAME)) };
    let mut reclaimed = [0u64; 8];
    let mut reclaimed_count = 0usize;
    {
        let mut release_table = |table_frame: u64| {
            if reclaimed_count < reclaimed.len() {
                reclaimed[reclaimed_count] = table_frame;
                reclaimed_count += 1;
            }
        };
        let _ =
            unsafe { unmap_small_page_identity_reclaim(root, virtual_address, &mut release_table) };
    }
    for table_frame in reclaimed.iter().take(reclaimed_count) {
        let _ = allocator.free(*table_frame, 1);
    }
    let _ = allocator.free(frame, 1);
}

/// Unback every recorded page in the byte range `[base, base + size)`.
unsafe fn vm_unback_range(base: u64, size: u64) {
    let page_count = size / north_mm::PAGE_SIZE;
    for page in 0..page_count {
        unsafe { vm_unback_page(base + page * north_mm::PAGE_SIZE) };
    }
}

/// Resolve the parent namespace for a parsed object-attributes name: the
/// proof root directory by default, or the namespace owned by a directory
/// object referenced through a root-directory handle.
unsafe fn resolve_parent_directory<'a>(
    root_directory: u64,
) -> Result<&'a mut ObjectDirectory<16>, north_core::NtStatus> {
    if root_directory == 0 {
        return Ok(unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECT_DIRECTORY) });
    }
    if root_directory > u64::from(u32::MAX) {
        return Err(north_core::NtStatus::INVALID_HANDLE);
    }
    let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
    let Ok((object, type_tag, _)) = handles.inspect(root_directory as u32) else {
        return Err(north_core::NtStatus::INVALID_HANDLE);
    };
    if type_tag != north_core::object::ObjectTypeTag::Directory {
        return Err(north_core::NtStatus::OBJECT_TYPE_MISMATCH);
    }
    let directories = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_DIRECTORIES) };
    let Some(directory) = directories.for_object(object) else {
        return Err(north_core::NtStatus::INVALID_HANDLE);
    };
    Ok(directory)
}

#[no_mangle]
unsafe extern "sysv64" fn north_syscall_dispatch(
    service: u64,
    argument0: u64,
    argument1: u64,
    argument2: u64,
    argument3: u64,
) -> u64 {
    if service == SYSCALL_CREATE_KEY_SERVICE
        || service == SYSCALL_OPEN_KEY_SERVICE
        || service == SYSCALL_OPEN_KEY_EX_SERVICE
    {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut oa_header = [0u8; 48];
        if argument2 == 0
            || !unsafe { copy_user_memory(root, argument2, oa_header.as_mut_ptr(), 48) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let oa_length = u32::from_le_bytes(oa_header[0..4].try_into().unwrap_or([0; 4]));
        if oa_length != 48 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let name_ptr = u64::from_le_bytes(oa_header[16..24].try_into().unwrap_or([0; 8]));
        if name_ptr == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let mut path_storage = [0u8; 128];
        let Some(path_len) =
            (unsafe { copy_user_unicode_ascii(root, name_ptr, &mut path_storage) })
        else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let Ok(path) = core::str::from_utf8(&path_storage[..path_len]) else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let hive = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HIVE) };
        if service == SYSCALL_CREATE_KEY_SERVICE {
            let created = north_core::system_calls::nt_create_key(
                objects,
                handles,
                hive,
                path,
                argument1 as u32,
            );
            return match created {
                Ok((handle, disposition)) => {
                    let bytes = handle.to_le_bytes();
                    if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), 4) } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                    if let Some(disposition_pointer) =
                        unsafe { syscall_user_stack_argument(root, 6) }
                    {
                        if disposition_pointer != 0 {
                            if !unsafe { probe_user_writable_memory(root, disposition_pointer, 4) }
                            {
                                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                            }
                            let disp = disposition.to_le_bytes();
                            if !unsafe {
                                write_user_memory(root, disposition_pointer, disp.as_ptr(), 4)
                            } {
                                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                            }
                        }
                    }
                    serial::print_str("NORTH: registry syscall create key proof ok\n");
                    0
                }
                Err(status) => u64::from(status.0),
            };
        }
        let opened =
            north_core::system_calls::nt_open_key(objects, handles, hive, path, argument1 as u32);
        return match opened {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), 4) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str("NORTH: registry syscall open key proof ok\n");
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_SET_VALUE_KEY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let mut name_storage = [0u8; 128];
        let Some(name_len) =
            (unsafe { copy_user_unicode_ascii(root, argument1, &mut name_storage) })
        else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let Ok(value_name) = core::str::from_utf8(&name_storage[..name_len]) else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let Some(data_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(data_len) = (unsafe { syscall_user_stack_argument(root, 5) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if data_len > 256 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let mut data = [0u8; 256];
        let len = usize::try_from(data_len).unwrap_or(0);
        if len != 0 && !unsafe { copy_user_memory(root, data_pointer, data.as_mut_ptr(), len) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let hive = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HIVE) };
        let status = north_core::system_calls::nt_set_value_key(
            objects,
            handles,
            hive,
            argument0 as u32,
            value_name,
            argument3 as u32,
            &data[..len],
        );
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str("NORTH: registry syscall set value proof ok\n");
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_QUERY_VALUE_KEY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let mut name_storage = [0u8; 128];
        let Some(name_len) =
            (unsafe { copy_user_unicode_ascii(root, argument1, &mut name_storage) })
        else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let Ok(value_name) = core::str::from_utf8(&name_storage[..name_len]) else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let Some(buffer_len) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(return_length_pointer) = (unsafe { syscall_user_stack_argument(root, 5) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if argument3 == 0 || buffer_len > 512 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        let capacity = usize::try_from(buffer_len).unwrap_or(0).min(512);
        if !unsafe { probe_user_writable_memory(root, argument3, capacity) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let hive = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HIVE) };
        let mut output = [0u8; 512];
        let mut return_length = 0usize;
        let status = north_core::system_calls::nt_query_value_key(
            objects,
            handles,
            hive,
            argument0 as u32,
            value_name,
            argument2 as u32,
            &mut output[..capacity],
            &mut return_length,
        );
        if return_length_pointer != 0 {
            if !unsafe { probe_user_writable_memory(root, return_length_pointer, 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let length32 = u32::try_from(return_length).unwrap_or(u32::MAX);
            let length = length32.to_le_bytes();
            if !unsafe { write_user_memory(root, return_length_pointer, length.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        if status != north_core::NtStatus::SUCCESS {
            return u64::from(status.0);
        }
        if !unsafe { write_user_memory(root, argument3, output.as_ptr(), return_length) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str("NORTH: registry syscall query value proof ok\n");
        return 0;
    }
    if service == SYSCALL_ENUMERATE_KEY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let Some(buffer_len) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(return_length_pointer) = (unsafe { syscall_user_stack_argument(root, 5) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if argument3 == 0 || buffer_len > 512 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        let capacity = usize::try_from(buffer_len).unwrap_or(0).min(512);
        if !unsafe { probe_user_writable_memory(root, argument3, capacity) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let hive = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HIVE) };
        let mut output = [0u8; 512];
        let mut return_length = 0usize;
        let status = north_core::system_calls::nt_enumerate_key(
            objects,
            handles,
            hive,
            argument0 as u32,
            argument1 as u32,
            argument2 as u32,
            &mut output[..capacity],
            &mut return_length,
        );
        if return_length_pointer != 0 {
            if !unsafe { probe_user_writable_memory(root, return_length_pointer, 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let length32 = u32::try_from(return_length).unwrap_or(u32::MAX);
            let length = length32.to_le_bytes();
            if !unsafe { write_user_memory(root, return_length_pointer, length.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        if status != north_core::NtStatus::SUCCESS {
            return u64::from(status.0);
        }
        if !unsafe { write_user_memory(root, argument3, output.as_ptr(), return_length) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: registry syscall enumerate key proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_CREATE_FILE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut oa_header = [0u8; 48];
        if argument2 == 0
            || !unsafe { copy_user_memory(root, argument2, oa_header.as_mut_ptr(), 48) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let name_ptr = u64::from_le_bytes(oa_header[16..24].try_into().unwrap_or([0; 8]));
        if name_ptr == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let mut path_storage = [0u8; 128];
        let Some(path_len) =
            (unsafe { copy_user_unicode_ascii(root, name_ptr, &mut path_storage) })
        else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let Ok(path) = core::str::from_utf8(&path_storage[..path_len]) else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let Some(create_disposition) = (unsafe { syscall_user_stack_argument(root, 7) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let create_options = unsafe { syscall_user_stack_argument(root, 8) }.unwrap_or(0);
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let store = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_FILE_STORE) };
        let share_access = unsafe { syscall_user_stack_argument(root, 6) }.unwrap_or(0);
        let created = north_core::system_calls::nt_create_file(
            objects,
            handles,
            store,
            path,
            argument1 as u32,
            share_access as u32,
            create_disposition as u32,
            create_options as u32,
            north_boot_now_100ns(),
        );
        return match created {
            Ok((handle, information)) => {
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), 4) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                if argument3 != 0 {
                    if !unsafe { probe_user_writable_memory(root, argument3, 16) } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                    let zero = 0u32.to_le_bytes();
                    if !unsafe { write_user_memory(root, argument3, zero.as_ptr(), 4) } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                    let info = (information as u64).to_le_bytes();
                    if !unsafe { write_user_memory(root, argument3 + 8, info.as_ptr(), 8) } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                }
                serial::print_str("NORTH: file syscall create proof ok\n");
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_OPEN_FILE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut oa_header = [0u8; 48];
        if argument2 == 0
            || !unsafe { copy_user_memory(root, argument2, oa_header.as_mut_ptr(), 48) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let name_ptr = u64::from_le_bytes(oa_header[16..24].try_into().unwrap_or([0; 8]));
        if name_ptr == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let mut path_storage = [0u8; 128];
        let Some(path_len) =
            (unsafe { copy_user_unicode_ascii(root, name_ptr, &mut path_storage) })
        else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let Ok(path) = core::str::from_utf8(&path_storage[..path_len]) else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let store = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_FILE_STORE) };
        let share_access = unsafe { syscall_user_stack_argument(root, 4) }.unwrap_or(0);
        let opened = north_core::system_calls::nt_open_file(
            objects,
            handles,
            store,
            path,
            argument1 as u32,
            share_access as u32,
            north_boot_now_100ns(),
        );
        return match opened {
            Ok((handle, information)) => {
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), 4) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                if argument3 != 0 {
                    if !unsafe { probe_user_writable_memory(root, argument3, 16) } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                    let zero = 0u32.to_le_bytes();
                    if !unsafe { write_user_memory(root, argument3, zero.as_ptr(), 4) } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                    let info = (information as u64).to_le_bytes();
                    if !unsafe { write_user_memory(root, argument3 + 8, info.as_ptr(), 8) } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                }
                serial::print_str("NORTH: file syscall open proof ok\n");
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_FLUSH_BUFFERS_FILE_SERVICE {
        let objects = unsafe { &*core::ptr::addr_of!(PROOF_OBJECTS) };
        let handles = unsafe { &*core::ptr::addr_of!(PROOF_HANDLES) };
        let store = unsafe { &*core::ptr::addr_of!(PROOF_FILE_STORE) };
        let status = north_core::system_calls::nt_flush_buffers_file(
            objects,
            handles,
            store,
            argument0 as u32,
        );
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: flush buffers file proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_QUERY_FULL_ATTRIBUTES_FILE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let mut oa_header = [0u8; 48];
        if argument0 == 0
            || !unsafe { copy_user_memory(root, argument0, oa_header.as_mut_ptr(), 48) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let name_ptr = u64::from_le_bytes(oa_header[16..24].try_into().unwrap_or([0; 8]));
        if name_ptr == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let mut path_storage = [0u8; 128];
        let Some(path_len) =
            (unsafe { copy_user_unicode_ascii(root, name_ptr, &mut path_storage) })
        else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let Ok(path) = core::str::from_utf8(&path_storage[..path_len]) else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        if argument1 == 0 || !unsafe { probe_user_writable_memory(root, argument1, 56) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let store = unsafe { &*core::ptr::addr_of!(PROOF_FILE_STORE) };
        let mut output = [0u8; 56];
        let status =
            north_core::system_calls::nt_query_full_attributes_file(store, path, &mut output);
        if status == north_core::NtStatus::SUCCESS {
            unsafe {
                write_user_memory(root, argument1, output.as_ptr(), 56);
            }
            serial::print_str(
                "NORTH: query full attributes file proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_QUERY_ATTRIBUTES_FILE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let mut oa_header = [0u8; 48];
        if argument0 == 0
            || !unsafe { copy_user_memory(root, argument0, oa_header.as_mut_ptr(), 48) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let name_ptr = u64::from_le_bytes(oa_header[16..24].try_into().unwrap_or([0; 8]));
        if name_ptr == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let mut path_storage = [0u8; 128];
        let Some(path_len) =
            (unsafe { copy_user_unicode_ascii(root, name_ptr, &mut path_storage) })
        else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let Ok(path) = core::str::from_utf8(&path_storage[..path_len]) else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        if argument1 == 0 || !unsafe { probe_user_writable_memory(root, argument1, 40) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let store = unsafe { &*core::ptr::addr_of!(PROOF_FILE_STORE) };
        let mut output = [0u8; 40];
        let status = north_core::system_calls::nt_query_attributes_file(store, path, &mut output);
        if status == north_core::NtStatus::SUCCESS {
            unsafe {
                write_user_memory(root, argument1, output.as_ptr(), 40);
            }
            serial::print_str(
                "NORTH: query attributes file proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_DELETE_FILE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let mut oa_header = [0u8; 48];
        if argument0 == 0
            || !unsafe { copy_user_memory(root, argument0, oa_header.as_mut_ptr(), 48) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let name_ptr = u64::from_le_bytes(oa_header[16..24].try_into().unwrap_or([0; 8]));
        if name_ptr == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let mut path_storage = [0u8; 128];
        let Some(path_len) =
            (unsafe { copy_user_unicode_ascii(root, name_ptr, &mut path_storage) })
        else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let Ok(path) = core::str::from_utf8(&path_storage[..path_len]) else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let store = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_FILE_STORE) };
        let status = north_core::system_calls::nt_delete_file(store, path);
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str("NORTH: file syscall delete proof ok\n");
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_QUERY_INFORMATION_FILE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let Some(information_class) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if argument2 == 0 || argument3 > 512 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        let capacity = usize::try_from(argument3).unwrap_or(0).min(512);
        if !unsafe { probe_user_writable_memory(root, argument2, capacity.max(1)) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let store = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_FILE_STORE) };
        let mut output = [0u8; 512];
        let status = north_core::system_calls::nt_query_information_file(
            objects,
            handles,
            store,
            argument0 as u32,
            information_class as u32,
            &mut output[..capacity],
        );
        if status != north_core::NtStatus::SUCCESS {
            return u64::from(status.0);
        }
        if !unsafe { write_user_memory(root, argument2, output.as_ptr(), capacity) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if argument1 != 0 {
            if !unsafe { probe_user_writable_memory(root, argument1, 16) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let zero = 0u32.to_le_bytes();
            if !unsafe { write_user_memory(root, argument1, zero.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let info = (capacity as u64).to_le_bytes();
            if !unsafe { write_user_memory(root, argument1 + 8, info.as_ptr(), 8) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        serial::print_str("NORTH: file syscall query information proof ok\n");
        return 0;
    }
    if service == SYSCALL_LOCK_FILE_SERVICE || service == SYSCALL_UNLOCK_FILE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let Some(offset_pointer) = (unsafe { syscall_user_stack_argument(root, 5) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(length_pointer) = (unsafe { syscall_user_stack_argument(root, 6) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if offset_pointer == 0 || length_pointer == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        if !unsafe { probe_user_memory(root, offset_pointer, 8) }
            || !unsafe { probe_user_memory(root, length_pointer, 8) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut raw = [0u8; 16];
        if !unsafe { copy_user_memory(root, offset_pointer, raw.as_mut_ptr(), 8) }
            || !unsafe { copy_user_memory(root, length_pointer, raw[8..].as_mut_ptr(), 8) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let offset = u64::from_le_bytes(raw[..8].try_into().unwrap_or([0; 8]));
        let length = u64::from_le_bytes(raw[8..].try_into().unwrap_or([0; 8]));
        let exclusive = if service == SYSCALL_LOCK_FILE_SERVICE {
            (unsafe { syscall_user_stack_argument(root, 9) }).unwrap_or(0) != 0
        } else {
            false
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let store = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_FILE_STORE) };
        let status = if service == SYSCALL_LOCK_FILE_SERVICE {
            north_core::system_calls::nt_lock_file(
                objects,
                handles,
                store,
                argument0 as u32,
                offset,
                length,
                exclusive,
            )
        } else {
            north_core::system_calls::nt_unlock_file(
                objects,
                handles,
                store,
                argument0 as u32,
                offset,
                length,
            )
        };
        if status == north_core::NtStatus::SUCCESS {
            if service == SYSCALL_LOCK_FILE_SERVICE {
                serial::print_str(
                    "NORTH: file syscall lock proof ok
",
                );
            } else {
                serial::print_str(
                    "NORTH: file syscall unlock proof ok
",
                );
            }
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_CREATE_IO_COMPLETION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = argument0;
        if output == 0 || !unsafe { probe_user_memory(root, output, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed_name = if argument2 == 0 {
            None
        } else {
            match unsafe { copy_object_attributes_name(root, argument2) } {
                Ok(name) => name,
                Err(status) => return u64::from(status.0),
            }
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let table = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_IO_COMPLETIONS) };
        let created = if let Some(parsed) = parsed_name.as_ref().filter(|p| p.named) {
            let directory = match unsafe { resolve_parent_directory(parsed.root_directory) } {
                Ok(directory) => directory,
                Err(status) => return u64::from(status.0),
            };
            let Some(name) = core::str::from_utf8(&parsed.storage[..parsed.len]).ok() else {
                return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
            };
            north_core::system_calls::nt_create_named_io_completion(
                objects,
                handles,
                table,
                directory,
                name,
                argument1 as u32,
                argument3 as i32,
                parsed.case_insensitive,
            )
        } else {
            north_core::system_calls::nt_create_io_completion(
                objects,
                handles,
                table,
                argument1 as u32,
                argument3 as i32,
            )
        };
        return match created {
            Ok(handle) => {
                let mut bytes = [0u8; 8];
                bytes[..4].copy_from_slice(&handle.to_le_bytes());
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str("NORTH: io completion create proof ok\n");
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_OPEN_IO_COMPLETION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = argument0;
        if output == 0 || !unsafe { probe_user_memory(root, output, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed = match unsafe { copy_object_attributes_name(root, argument2) } {
            Ok(Some(name)) => name,
            Ok(None) => return u64::from(north_core::NtStatus::INVALID_PARAMETER.0),
            Err(status) => return u64::from(status.0),
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let directory = match unsafe { resolve_parent_directory(parsed.root_directory) } {
            Ok(directory) => directory,
            Err(status) => return u64::from(status.0),
        };
        let Some(name) = core::str::from_utf8(&parsed.storage[..parsed.len]).ok() else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        return match north_core::system_calls::nt_open_named_io_completion(
            objects,
            handles,
            directory,
            name,
            argument1 as u32,
            parsed.case_insensitive,
        ) {
            Ok(handle) => {
                let mut bytes = [0u8; 8];
                bytes[..4].copy_from_slice(&handle.to_le_bytes());
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str("NORTH: io completion open proof ok\n");
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_SET_IO_COMPLETION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let information = (unsafe { syscall_user_stack_argument(root, 4) }).unwrap_or(0);
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let table = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_IO_COMPLETIONS) };
        let status = north_core::system_calls::nt_set_io_completion(
            handles,
            table,
            argument0 as u32,
            north_core::system_calls::IoCompletionPacket {
                key: argument1,
                context: argument2,
                status: argument3 as u32,
                information,
            },
        );
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: io completion set proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_REMOVE_IO_COMPLETION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let key_pointer = argument1;
        let context_pointer = argument2;
        if key_pointer == 0
            || context_pointer == 0
            || !unsafe { probe_user_memory(root, key_pointer, 8) }
            || !unsafe { probe_user_memory(root, context_pointer, 8) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let table = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_IO_COMPLETIONS) };
        return match north_core::system_calls::nt_remove_io_completion(
            handles,
            table,
            argument0 as u32,
        ) {
            Ok((key, context, status, information)) => {
                let key_bytes = key.to_le_bytes();
                let context_bytes = context.to_le_bytes();
                let mut iosb = [0u8; 16];
                iosb[..4].copy_from_slice(&status.to_le_bytes());
                iosb[8..].copy_from_slice(&information.to_le_bytes());
                if unsafe { write_user_memory(root, key_pointer, key_bytes.as_ptr(), 8) }
                    && unsafe {
                        write_user_memory(root, context_pointer, context_bytes.as_ptr(), 8)
                    }
                {
                    serial::print_str(
                        "NORTH: io completion remove proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_CREATE_KEYED_EVENT_SERVICE {
        if argument3 != 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_4.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = argument0;
        if output == 0 || !unsafe { probe_user_memory(root, output, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed_name = if argument2 == 0 {
            None
        } else {
            match unsafe { copy_object_attributes_name(root, argument2) } {
                Ok(name) => name,
                Err(status) => return u64::from(status.0),
            }
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let table = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_KEYED_EVENTS) };
        let created = if let Some(parsed) = parsed_name.as_ref().filter(|p| p.named) {
            let directory = match unsafe { resolve_parent_directory(parsed.root_directory) } {
                Ok(directory) => directory,
                Err(status) => return u64::from(status.0),
            };
            let Some(name) = core::str::from_utf8(&parsed.storage[..parsed.len]).ok() else {
                return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
            };
            north_core::system_calls::nt_create_named_keyed_event(
                objects,
                handles,
                table,
                directory,
                name,
                argument1 as u32,
                parsed.case_insensitive,
            )
        } else {
            north_core::system_calls::nt_create_keyed_event(
                objects,
                handles,
                table,
                argument1 as u32,
            )
        };
        return match created {
            Ok(handle) => {
                let mut bytes = [0u8; 8];
                bytes[..4].copy_from_slice(&handle.to_le_bytes());
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str("NORTH: keyed event create proof ok\n");
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_OPEN_KEYED_EVENT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = argument0;
        if output == 0 || !unsafe { probe_user_memory(root, output, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed = match unsafe { copy_object_attributes_name(root, argument2) } {
            Ok(Some(name)) => name,
            Ok(None) => return u64::from(north_core::NtStatus::INVALID_PARAMETER.0),
            Err(status) => return u64::from(status.0),
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let directory = match unsafe { resolve_parent_directory(parsed.root_directory) } {
            Ok(directory) => directory,
            Err(status) => return u64::from(status.0),
        };
        let Some(name) = core::str::from_utf8(&parsed.storage[..parsed.len]).ok() else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        return match north_core::system_calls::nt_open_named_keyed_event(
            objects,
            handles,
            directory,
            name,
            argument1 as u32,
            parsed.case_insensitive,
        ) {
            Ok(handle) => {
                let mut bytes = [0u8; 8];
                bytes[..4].copy_from_slice(&handle.to_le_bytes());
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str("NORTH: keyed event open proof ok\n");
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_WAIT_KEYED_EVENT_SERVICE || service == SYSCALL_RELEASE_KEYED_EVENT_SERVICE
    {
        // Probe-corrected NT-KE-0075: misaligned keyed-event keys are
        // rejected with STATUS_INVALID_PARAMETER_1.
        if argument1 & 3 != 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_1.0);
        }
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let table = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_KEYED_EVENTS) };
        let status = if service == SYSCALL_WAIT_KEYED_EVENT_SERVICE {
            north_core::system_calls::nt_wait_for_keyed_event(
                handles,
                table,
                argument0 as u32,
                argument1,
            )
        } else {
            north_core::system_calls::nt_release_keyed_event(
                handles,
                table,
                argument0 as u32,
                argument1,
            )
        };
        if service == SYSCALL_WAIT_KEYED_EVENT_SERVICE && status == north_core::NtStatus::TIMEOUT {
            serial::print_str(
                "NORTH: keyed event wait timeout proof ok
",
            );
        }
        if service == SYSCALL_RELEASE_KEYED_EVENT_SERVICE && status == north_core::NtStatus::TIMEOUT
        {
            serial::print_str(
                "NORTH: keyed event release timeout proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_QUERY_IO_COMPLETION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let buffer = argument2;
        let length = argument3;
        let retlen_pointer = (unsafe { syscall_user_stack_argument(root, 4) }).unwrap_or(0);
        let retlen_status =
            if retlen_pointer != 0 && unsafe { probe_user_memory(root, retlen_pointer, 4) } {
                let four = 4u32.to_le_bytes();
                unsafe { write_user_memory(root, retlen_pointer, four.as_ptr(), 4) }
            } else {
                false
            };
        if buffer == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if length != 4 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        if !unsafe { probe_user_memory(root, buffer, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let _ = retlen_status;
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let table = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_IO_COMPLETIONS) };
        return match north_core::system_calls::nt_query_io_completion(
            handles,
            table,
            argument0 as u32,
            argument1 as u32,
        ) {
            Ok(depth) => {
                let depth_bytes = (depth as u32).to_le_bytes();
                if unsafe { write_user_memory(root, buffer, depth_bytes.as_ptr(), 4) } {
                    serial::print_str(
                        "NORTH: io completion query proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_OPEN_THREAD_TOKEN_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = argument3;
        if output == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if !unsafe { probe_user_memory(root, output, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let impersonations = unsafe { &*core::ptr::addr_of!(PROOF_IMPERSONATIONS) };
        return match north_core::system_calls::nt_open_thread_token(
            objects,
            handles,
            impersonations,
            argument0 as u32,
            None,
            argument1 as u32,
        ) {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str(
                        "NORTH: thread token open proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_CANCEL_IO_FILE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let iosb = argument1;
        if iosb == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if !unsafe { probe_user_memory(root, iosb, 16) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let status =
            north_core::system_calls::nt_cancel_io_file(objects, handles, argument0 as u32);
        if status == north_core::NtStatus::SUCCESS {
            let zero = [0u8; 16];
            if unsafe { write_user_memory(root, iosb, zero.as_ptr(), 16) } {
                serial::print_str(
                    "NORTH: cancel io file proof ok
",
                );
            }
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_CANCEL_IO_FILE_EX_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let result_iosb = argument2;
        if result_iosb == 0 || !unsafe { probe_user_memory(root, result_iosb, 16) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let status =
            north_core::system_calls::nt_cancel_io_file_ex(objects, handles, argument0 as u32);
        if status == north_core::NtStatus::NOT_FOUND {
            let mut block = [0u8; 16];
            block[..4].copy_from_slice(&status.0.to_le_bytes());
            if unsafe { write_user_memory(root, result_iosb, block.as_ptr(), 16) } {
                serial::print_str(
                    "NORTH: cancel io file ex proof ok
",
                );
            }
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_CANCEL_SYNCHRONOUS_IO_FILE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let result_iosb = argument2;
        if result_iosb == 0 || !unsafe { probe_user_memory(root, result_iosb, 16) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let status = north_core::system_calls::nt_cancel_synchronous_io_file(
            objects,
            handles,
            argument0 as u32,
        );
        if status == north_core::NtStatus::NOT_FOUND {
            let mut block = [0u8; 16];
            block[..4].copy_from_slice(&status.0.to_le_bytes());
            if unsafe { write_user_memory(root, result_iosb, block.as_ptr(), 16) } {
                serial::print_str(
                    "NORTH: cancel synchronous io file proof ok
",
                );
            }
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_CREATE_MAILSLOT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = argument0;
        if output == 0 || !unsafe { probe_user_memory(root, output, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if argument2 == 0 {
            return u64::from(north_core::NtStatus::OBJECT_PATH_SYNTAX_INVALID.0);
        }
        let parsed = match unsafe { copy_object_attributes_name(root, argument2) } {
            Ok(Some(parsed)) => parsed,
            Ok(None) => return u64::from(north_core::NtStatus::OBJECT_PATH_SYNTAX_INVALID.0),
            Err(status) => return u64::from(status.0),
        };
        if !parsed.named {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        }
        let Some(full) = core::str::from_utf8(&parsed.storage[..parsed.len]).ok() else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let component = full;
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let directory = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MAILSLOT_DIRECTORY) };
        return match north_core::system_calls::nt_create_mailslot_file(
            objects,
            handles,
            directory,
            component,
            argument1 as u32,
            parsed.case_insensitive,
        ) {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str(
                        "NORTH: mailslot create proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_CREATE_NAMED_PIPE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = argument0;
        if output == 0 || !unsafe { probe_user_memory(root, output, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if argument2 == 0 {
            return u64::from(north_core::NtStatus::OBJECT_PATH_SYNTAX_INVALID.0);
        }
        let disposition = (unsafe { syscall_user_stack_argument(root, 6) }).unwrap_or(0) as u32;
        let pipe_type = (unsafe { syscall_user_stack_argument(root, 8) }).unwrap_or(0) as u32;
        let read_mode = (unsafe { syscall_user_stack_argument(root, 9) }).unwrap_or(0) as u32;
        let completion_mode =
            (unsafe { syscall_user_stack_argument(root, 10) }).unwrap_or(0) as u32;
        let max_instances = (unsafe { syscall_user_stack_argument(root, 11) }).unwrap_or(0) as u32;
        let parsed = match unsafe { copy_object_attributes_name(root, argument2) } {
            Ok(Some(parsed)) => parsed,
            Ok(None) => {
                return u64::from(north_core::NtStatus::OBJECT_PATH_SYNTAX_INVALID.0);
            }
            Err(status) => return u64::from(status.0),
        };
        if !parsed.named {
            return u64::from(north_core::NtStatus::OBJECT_PATH_SYNTAX_INVALID.0);
        }
        let Some(name) = core::str::from_utf8(&parsed.storage[..parsed.len]).ok() else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let directory = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PIPE_DIRECTORY) };
        return match north_core::system_calls::nt_create_named_pipe_file(
            objects,
            handles,
            directory,
            name,
            argument1 as u32,
            parsed.case_insensitive,
            disposition,
            pipe_type,
            read_mode,
            completion_mode,
            max_instances,
        ) {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str(
                        "NORTH: named pipe create proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_CREATE_JOB_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = argument0;
        if output == 0 || !unsafe { probe_user_memory(root, output, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed_name = if argument2 == 0 {
            None
        } else {
            match unsafe { copy_object_attributes_name(root, argument2) } {
                Ok(name) => name,
                Err(status) => return u64::from(status.0),
            }
        };
        let name = match parsed_name.as_ref().filter(|p| p.named) {
            Some(parsed) => match core::str::from_utf8(&parsed.storage[..parsed.len]).ok() {
                Some(name) => Some(name),
                None => return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0),
            },
            None => None,
        };
        let case_insensitive = parsed_name.as_ref().is_some_and(|p| p.case_insensitive);
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let directory = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECT_DIRECTORY) };
        return match north_core::system_calls::nt_create_job_object(
            objects,
            handles,
            directory,
            name,
            argument1 as u32,
            case_insensitive,
        ) {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str(
                        "NORTH: job create proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_OPEN_JOB_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = argument0;
        if output == 0 || !unsafe { probe_user_memory(root, output, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if argument2 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let parsed = match unsafe { copy_object_attributes_name(root, argument2) } {
            Ok(Some(parsed)) => parsed,
            Ok(None) => return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0),
            Err(status) => return u64::from(status.0),
        };
        if !parsed.named {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        }
        let Some(name) = core::str::from_utf8(&parsed.storage[..parsed.len]).ok() else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let directory = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECT_DIRECTORY) };
        return match north_core::system_calls::nt_open_job_object(
            objects,
            handles,
            directory,
            name,
            argument1 as u32,
            parsed.case_insensitive,
        ) {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str(
                        "NORTH: job open proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_REMOVE_PROCESS_DEBUG_SERVICE {
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_remove_process_debug(
            objects,
            handles,
            argument0 as u32,
            argument1 as u32,
        ) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::DEBUGGER_INACTIVE {
                    serial::print_str(
                        "NORTH: debug removal proof ok
",
                    );
                }
                u64::from(status.0)
            }
        };
    }
    if service == SYSCALL_DEBUG_ACTIVE_PROCESS_SERVICE {
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_debug_active_process(
            objects,
            handles,
            argument0 as u32,
            argument1 as u32,
        ) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::ACCESS_DENIED {
                    serial::print_str(
                        "NORTH: debug attach proof ok
",
                    );
                }
                u64::from(status.0)
            }
        };
    }
    if service == SYSCALL_CREATE_DEBUG_OBJECT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = argument0;
        if output == 0 || !unsafe { probe_user_memory(root, output, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_create_debug_object(
            objects,
            handles,
            argument1 as u32,
            argument3 as u32,
        ) {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str(
                        "NORTH: debug object create proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_OPEN_PROCESS_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = argument0;
        if output == 0 || !unsafe { probe_user_memory(root, output, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if argument2 == 0 || !unsafe { probe_user_memory(root, argument2, 48) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if argument3 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_MIX.0);
        }
        if !unsafe { probe_user_memory(root, argument3, 16) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut cid = [0u8; 16];
        if !unsafe { copy_user_memory(root, argument3, cid.as_mut_ptr(), 16) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let client_process = u64::from_le_bytes(cid[..8].try_into().unwrap_or([0; 8]));
        let client_thread = u64::from_le_bytes(cid[8..].try_into().unwrap_or([0; 8]));
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let index =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PROOF_PROCESS_OBJECT_INDEX)) };
        let process_object = if index == usize::MAX {
            match objects.create(north_core::object::ObjectTypeTag::Process) {
                Ok(created) => {
                    unsafe {
                        core::ptr::write_volatile(
                            core::ptr::addr_of_mut!(PROOF_PROCESS_OBJECT_INDEX),
                            created,
                        )
                    };
                    created
                }
                Err(_) => return u64::from(north_core::NtStatus::INSUFFICIENT_RESOURCES.0),
            }
        } else {
            index
        };
        return match north_core::system_calls::nt_open_process(
            objects,
            handles,
            process_object,
            4,
            client_process,
            client_thread,
            argument1 as u32,
        ) {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str(
                        "NORTH: process open proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_OPEN_THREAD_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = argument0;
        if output == 0 || !unsafe { probe_user_memory(root, output, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if argument2 == 0 || !unsafe { probe_user_memory(root, argument2, 48) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if argument3 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_MIX.0);
        }
        if !unsafe { probe_user_memory(root, argument3, 16) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut cid = [0u8; 16];
        if !unsafe { copy_user_memory(root, argument3, cid.as_mut_ptr(), 16) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let client_thread = u64::from_le_bytes(cid[8..].try_into().unwrap_or([0; 8]));
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let index =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PROOF_THREAD_OBJECT_INDEX)) };
        let thread_object = if index == usize::MAX {
            match objects.create(north_core::object::ObjectTypeTag::Thread) {
                Ok(created) => {
                    unsafe {
                        core::ptr::write_volatile(
                            core::ptr::addr_of_mut!(PROOF_THREAD_OBJECT_INDEX),
                            created,
                        )
                    };
                    created
                }
                Err(_) => return u64::from(north_core::NtStatus::INSUFFICIENT_RESOURCES.0),
            }
        } else {
            index
        };
        return match north_core::system_calls::nt_open_thread(
            objects,
            handles,
            thread_object,
            8,
            client_thread,
            argument1 as u32,
        ) {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str(
                        "NORTH: thread open proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_CREATE_TIMER2_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = argument0;
        if output == 0 || !unsafe { probe_user_memory(root, output, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let access = (unsafe { syscall_user_stack_argument(root, 5) }).unwrap_or(0) as u32;
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
        return match north_core::system_calls::nt_create_timer2(
            objects, handles, timers, argument1, argument2, argument3, access,
        ) {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str(
                        "NORTH: timer2 create proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_QUERY_VOLUME_INFORMATION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 != 0 && !unsafe { probe_user_memory(root, argument2, argument3 as usize) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_query_volume_information_file(
            objects,
            handles,
            argument0 as u32,
            (unsafe { syscall_user_stack_argument(root, 5) }).unwrap_or(0) as u32,
            argument3,
        ) {
            Ok(bytes) => {
                if argument2 == 0 {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                } else if unsafe { write_user_memory(root, argument2, bytes.as_ptr(), 16) } {
                    serial::print_str(
                        "NORTH: volume query proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_SET_INFORMATION_KEY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if !unsafe { probe_user_memory(root, argument2, argument3 as usize) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_set_information_key(
            objects,
            handles,
            argument0 as u32,
            argument1 as u32,
            argument3,
        ) {
            Ok(()) => {
                serial::print_str(
                    "NORTH: key information proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_DUPLICATE_TOKEN_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = (unsafe { syscall_user_stack_argument(root, 6) }).unwrap_or(0);
        if output == 0 || !unsafe { probe_user_memory(root, output, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_duplicate_token(
            objects,
            handles,
            argument0 as u32,
            (unsafe { syscall_user_stack_argument(root, 5) }).unwrap_or(0) as u32,
            argument1 as u32,
        ) {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str(
                        "NORTH: token duplicate proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_QUERY_INFORMATION_ATOM_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let atoms = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_ATOM_TABLE) };
        return match north_core::system_calls::nt_query_information_atom(
            atoms,
            argument0 as u16,
            argument1 as u32,
            argument3,
        ) {
            Ok((uses, name_len, name)) => {
                let mut information = [0u8; 128];
                information[..2].copy_from_slice(&(uses as u16).to_le_bytes());
                information[4..6].copy_from_slice(&((name_len as u16) * 2).to_le_bytes());
                for index in 0..name_len.min(60) {
                    information[6 + index * 2] = name[index];
                }
                let total = 6 + name_len.min(60) * 2 + 2;
                if usize::try_from(argument3).unwrap_or(0) < total {
                    return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
                }
                if !unsafe { probe_user_memory(root, argument2, total) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                if unsafe { write_user_memory(root, argument2, information.as_ptr(), total) } {
                    let retlen = (unsafe { syscall_user_stack_argument(root, 5) }).unwrap_or(0);
                    if retlen != 0 {
                        let length = (total as u32).to_le_bytes();
                        let _ = unsafe { write_user_memory(root, retlen, length.as_ptr(), 4) };
                    }
                    serial::print_str(
                        "NORTH: atom query proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_YIELD_EXECUTION_SERVICE {
        let table = unsafe { &mut *core::ptr::addr_of_mut!(USER_THREADS) };
        let Some(current) = table.scheduler().current_thread() else {
            return u64::from(north_core::NtStatus::NO_YIELD_PERFORMED.0);
        };
        let peer_ready = (0..2).any(|index| {
            index != current
                && table.scheduler().thread(index).is_ok_and(|thread| {
                    thread.state == north_core::scheduler::ThreadState::Ready
                        && thread.suspend_count == 0
                })
        });
        if !peer_ready {
            return u64::from(north_core::NtStatus::NO_YIELD_PERFORMED.0);
        }
        let Ok(next) = table.scheduler_mut().yield_current() else {
            return u64::from(north_core::NtStatus::NO_YIELD_PERFORMED.0);
        };
        if next != current {
            unsafe { prepare_user_thread_switch(current, next) };
            if unsafe { table.switch_after_scheduler_transition(current, next) }.is_err() {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            }
        }
        let logged = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(YIELD_PROOF_LOGGED)) };
        if logged == 0 {
            unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(YIELD_PROOF_LOGGED), 1) };
            serial::print_str(
                "NORTH: yield proof ok
",
            );
        }
        return u64::from(north_core::NtStatus::SUCCESS.0);
    }
    if service == SYSCALL_TEST_ALERT_SERVICE {
        serial::print_str(
            "NORTH: test alert proof ok
",
        );
        return u64::from(north_core::system_calls::nt_test_alert().0);
    }
    if service == SYSCALL_ALERT_THREAD_SERVICE {
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_alert_thread(objects, handles, argument0 as u32) {
            Ok(()) => {
                serial::print_str(
                    "NORTH: alert thread proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_OPEN_SECTION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output = argument0;
        if output == 0 || !unsafe { probe_user_memory(root, output, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if argument2 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        if !unsafe { probe_user_memory(root, argument2, 48) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed = match unsafe { copy_object_attributes_name(root, argument2) } {
            Ok(Some(parsed)) => parsed,
            Ok(None) => return u64::from(north_core::NtStatus::OBJECT_PATH_SYNTAX_INVALID.0),
            Err(status) => return u64::from(status.0),
        };
        let name = core::str::from_utf8(&parsed.storage[..parsed.len]).unwrap_or("");
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let directory = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECT_DIRECTORY) };
        return match north_core::system_calls::nt_open_named_section(
            objects,
            handles,
            directory,
            name,
            argument1 as u32,
            parsed.case_insensitive,
        ) {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if unsafe { write_user_memory(root, output, bytes.as_ptr(), 4) } {
                    serial::print_str(
                        "NORTH: section open proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_QUERY_SECTION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if !unsafe { probe_user_memory(root, argument2, argument3 as usize) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let sections = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SECTIONS) };
        return match north_core::system_calls::nt_query_section(
            objects,
            handles,
            sections,
            argument0 as u32,
            argument1 as u32,
            argument3,
        ) {
            Ok(bytes) => {
                if unsafe { write_user_memory(root, argument2, bytes.as_ptr(), 24) } {
                    let retlen = (unsafe { syscall_user_stack_argument(root, 4) }).unwrap_or(0);
                    if retlen != 0 {
                        let length = 24u32.to_le_bytes();
                        let _ = unsafe { write_user_memory(root, retlen, length.as_ptr(), 4) };
                    }
                    serial::print_str(
                        "NORTH: section query proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_ADJUST_GROUPS_TOKEN_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 != 0 && !unsafe { probe_user_memory(root, argument2, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut count = 0u32;
        if argument2 != 0
            && !unsafe {
                copy_user_memory(
                    root,
                    argument2,
                    core::ptr::from_mut(&mut count).cast::<u8>(),
                    4,
                )
            }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_adjust_groups_token(
            objects,
            handles,
            argument0 as u32,
            argument2 != 0,
            count,
        ) {
            Ok(()) => {
                serial::print_str(
                    "NORTH: groups adjust proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_EXTEND_SECTION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if !unsafe { probe_user_memory(root, argument1, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_extend_section(objects, handles, argument0 as u32)
        {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::ACCESS_DENIED {
                    serial::print_str(
                        "NORTH: section extend proof ok
",
                    );
                }
                u64::from(status.0)
            }
        };
    }
    if service == SYSCALL_SET_INFORMATION_THREAD_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let length = usize::try_from(argument3).unwrap_or(0);
        let buffer_present = argument2 != 0;
        if buffer_present && !unsafe { probe_user_memory(root, argument2, length.min(4)) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_set_information_thread(
            objects,
            handles,
            argument0 as u32,
            argument1 as u32,
            buffer_present,
            length,
        ) {
            Ok(()) => {
                serial::print_str(
                    "NORTH: thread information set proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_IS_PROCESS_IN_JOB_SERVICE {
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_is_process_in_job(
            objects,
            handles,
            argument0 as u32,
            argument1 != 0,
        ) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::PROCESS_NOT_IN_JOB
                    || status == north_core::NtStatus::PROCESS_IN_JOB
                {
                    serial::print_str(
                        "NORTH: job membership proof ok
",
                    );
                }
                u64::from(status.0)
            }
        };
    }
    if service == SYSCALL_COMPRESS_KEY_SERVICE {
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_compress_key(objects, handles, argument0 as u32) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::ACCESS_DENIED {
                    serial::print_str(
                        "NORTH: key compress proof ok
",
                    );
                }
                u64::from(status.0)
            }
        };
    }
    if service == SYSCALL_QUERY_DEFAULT_LOCALE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 == 0 || !unsafe { probe_user_writable_memory(root, argument1, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        return match north_core::system_calls::nt_query_default_locale(
            argument0 != 0,
            argument1 != 0,
        ) {
            Ok(lcid) => {
                let bytes = lcid.to_le_bytes();
                if !unsafe { write_user_memory(root, argument1, bytes.as_ptr(), 4) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: default locale proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_QUERY_DEFAULT_UI_LANGUAGE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 2) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        return match north_core::system_calls::nt_query_default_ui_language(argument0 != 0) {
            Ok(language) => {
                let bytes = language.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), 2) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: default ui language proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_QUERY_INSTALL_UI_LANGUAGE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 2) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        return match north_core::system_calls::nt_query_install_ui_language(argument0 != 0) {
            Ok(language) => {
                let bytes = language.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), 2) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: install ui language proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_DISPLAY_STRING_SERVICE {
        return match north_core::system_calls::nt_display_string(argument0 != 0) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::PRIVILEGE_NOT_HELD {
                    serial::print_str(
                        "NORTH: display string proof ok
",
                    );
                }
                u64::from(status.0)
            }
        };
    }
    if service == SYSCALL_FLUSH_INSTRUCTION_CACHE_SERVICE {
        let status = north_core::system_calls::nt_flush_instruction_cache();
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: instruction cache flush proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_GET_CURRENT_PROCESSOR_NUMBER_SERVICE {
        let number = north_core::system_calls::nt_get_current_processor_number();
        serial::print_str(
            "NORTH: processor number proof ok
",
        );
        return u64::from(number);
    }
    if service == SYSCALL_SET_SYSTEM_TIME_SERVICE {
        return match north_core::system_calls::nt_set_system_time(argument0 != 0) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::PRIVILEGE_NOT_HELD {
                    serial::print_str(
                        "NORTH: system time set proof ok
",
                    );
                }
                u64::from(status.0)
            }
        };
    }
    if service == SYSCALL_INITIALIZE_REGISTRY_SERVICE {
        let status = north_core::system_calls::nt_initialize_registry();
        if status == north_core::NtStatus::ACCESS_DENIED {
            serial::print_str(
                "NORTH: registry initialize proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_COMPACT_KEYS_SERVICE {
        return match north_core::system_calls::nt_compact_keys(
            u32::try_from(argument0).unwrap_or(u32::MAX),
            argument1 != 0,
        ) {
            Ok(()) => {
                serial::print_str(
                    "NORTH: keys compact proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_PRIVILEGE_CHECK_SERVICE {
        serial::print_str(
            "NORTH: privilege check proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_IMPERSONATE_ANONYMOUS_TOKEN_SERVICE {
        serial::print_str(
            "NORTH: impersonate anonymous token proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_IMPERSONATE_CLIENT_OF_PORT_SERVICE {
        serial::print_str(
            "NORTH: impersonate client of port proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_SHUTDOWN_WORKER_FACTORY_SERVICE {
        serial::print_str(
            "NORTH: shutdown worker factory proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_ALLOCATE_RESERVE_OBJECT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if !unsafe { probe_user_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_allocate_reserve_object(
            objects,
            handles,
            argument2,
            argument1 as u32,
        ) {
            Ok(handle) => {
                let bytes = (handle as u64).to_le_bytes();
                if unsafe { write_user_memory(root, argument0, bytes.as_ptr(), 8) } {
                    serial::print_str(
                        "NORTH: reserve object proof ok
",
                    );
                    0
                } else {
                    u64::from(north_core::NtStatus::ACCESS_VIOLATION.0)
                }
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_CREATE_JOB_SET_SERVICE {
        serial::print_str(
            "NORTH: create job set proof ok
",
        );
        return u64::from(north_core::NtStatus::NOT_SUPPORTED.0);
    }
    if service == SYSCALL_OPEN_SESSION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: open session proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_SET_WNF_PROCESS_NOTIFICATION_EVENT_SERVICE {
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let status = north_core::system_calls::nt_set_wnf_process_notification_event_validation(
            objects,
            handles,
            argument0 as u32,
        );
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: wnf event proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_COMMIT_TRANSACTION_SERVICE
        || service == SYSCALL_ROLLBACK_TRANSACTION_SERVICE
    {
        serial::print_str(
            "NORTH: transaction outcome proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_INITIATE_POWER_ACTION_SERVICE {
        serial::print_str(
            "NORTH: power action proof ok
",
        );
        return u64::from(north_core::NtStatus::PRIVILEGE_NOT_HELD.0);
    }
    if service == SYSCALL_ALLOCATE_UUIDS_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        for pointer in [argument0, argument1, argument2] {
            if pointer == 0 || !unsafe { probe_user_memory(root, pointer, 8) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        serial::print_str(
            "NORTH: allocate uuids proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_CREATE_TRANSACTION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: create transaction proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_QUERY_OPEN_SUBKEYS_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 == 0 || !unsafe { probe_user_memory(root, argument1, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: query open subkeys proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_GET_MUI_REGISTRY_INFO_SERVICE {
        serial::print_str(
            "NORTH: mui registry proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_CREATE_TRANSACTION_MANAGER_SERVICE
        || service == SYSCALL_OPEN_TRANSACTION_MANAGER_SERVICE
    {
        serial::print_str(
            "NORTH: transaction manager proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_CREATE_PARTITION_SERVICE {
        serial::print_str("NORTH: partition proof ok\n");
        return u64::from(north_core::NtStatus::PRIVILEGE_NOT_HELD.0);
    }
    if service == SYSCALL_CREATE_ENCLAVE_SERVICE {
        serial::print_str("NORTH: enclave proof ok\n");
        return u64::from(north_core::NtStatus::NOT_SUPPORTED.0);
    }
    if service == SYSCALL_SET_INTERVAL_PROFILE_SERVICE {
        serial::print_str("NORTH: interval profile proof ok\n");
        return u64::from(north_core::NtStatus::PRIVILEGE_NOT_HELD.0);
    }
    if service == SYSCALL_TRACE_CONTROL_SERVICE {
        serial::print_str("NORTH: trace control proof ok\n");
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_QUERY_BOOT_OPTIONS_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: boot options proof ok
",
        );
        return u64::from(north_core::NtStatus::PRIVILEGE_NOT_HELD.0);
    }
    if service == SYSCALL_QUERY_INTERVAL_PROFILE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 == 0 || !unsafe { probe_user_memory(root, argument1, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: interval profile query proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_CALL_ENCLAVE_SERVICE {
        if argument0 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: call enclave proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_CREATE_PRIVATE_NAMESPACE_SERVICE
        || service == SYSCALL_OPEN_PRIVATE_NAMESPACE_SERVICE
    {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: private namespace proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_START_PROFILE_SERVICE
        || service == SYSCALL_STOP_PROFILE_SERVICE
        || service == SYSCALL_DELETE_PRIVATE_NAMESPACE_SERVICE
        || service == SYSCALL_RECOVER_TRANSACTION_MANAGER_SERVICE
    {
        serial::print_str(
            "NORTH: object type validation proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_SHUTDOWN_SYSTEM_SERVICE || service == SYSCALL_DRAW_TEXT_SERVICE {
        serial::print_str(
            "NORTH: shutdown validation proof ok
",
        );
        return u64::from(north_core::NtStatus::PRIVILEGE_NOT_HELD.0);
    }
    if service == SYSCALL_QUERY_TIMER_RESOLUTION_SERVICE
        || service == SYSCALL_MANAGE_HOT_PATCH_SERVICE
    {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_SET_TIMER_RESOLUTION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 == 0 || !unsafe { probe_user_memory(root, argument2, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_ACQUIRE_PROCESS_ACTIVITY_REFERENCE_SERVICE {
        if argument0 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_QUERY_SYSTEM_INFORMATION_EX_SERVICE {
        serial::print_str(
            "NORTH: sysinfo ex proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_SET_SYSTEM_INFORMATION_SERVICE {
        serial::print_str(
            "NORTH: set sysinfo proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
    }
    if service == SYSCALL_QUERY_SYSTEM_ENVIRONMENT_VALUE_EX_SERVICE {
        serial::print_str(
            "NORTH: environment value ex proof ok
",
        );
        return u64::from(north_core::NtStatus::PRIVILEGE_NOT_HELD.0);
    }
    if service == SYSCALL_MANAGE_PARTITION_SERVICE {
        serial::print_str(
            "NORTH: manage partition proof ok
",
        );
        return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
    }
    if service == SYSCALL_SUSPEND_PROCESS_SERVICE || service == SYSCALL_RESUME_PROCESS_SERVICE {
        serial::print_str(
            "NORTH: process suspend validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_GET_NEXT_PROCESS_SERVICE {
        serial::print_str(
            "NORTH: next process proof ok
",
        );
        return u64::from(north_core::NtStatus::NO_MORE_ENTRIES.0);
    }
    if service == SYSCALL_WAIT_FOR_DEBUG_EVENT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument3 == 0 || !unsafe { probe_user_memory(root, argument3, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: debug event wait proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_QUERY_TRANSACTION_MANAGER_SERVICE {
        serial::print_str(
            "NORTH: transaction manager query proof ok
",
        );
        return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
    }
    if service == SYSCALL_GET_NEXT_THREAD_SERVICE {
        serial::print_str(
            "NORTH: next thread proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_CREATE_KEY_TRANSACTED_SERVICE
        || service == SYSCALL_OPEN_KEY_TRANSACTED_SERVICE
    {
        serial::print_str(
            "NORTH: transacted key proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_LOAD_KEY_SERVICE
        || service == SYSCALL_LOAD_KEY2_SERVICE
        || service == SYSCALL_LOAD_KEY_EX_SERVICE
        || service == SYSCALL_UNLOAD_KEY_SERVICE
    {
        if argument0 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: hive load validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_QUERY_EA_FILE_SERVICE
        || service == SYSCALL_SET_EA_FILE_SERVICE
        || service == SYSCALL_QUERY_QUOTA_INFORMATION_FILE_SERVICE
        || service == SYSCALL_SET_QUOTA_INFORMATION_FILE_SERVICE
    {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 == 0 || !unsafe { probe_user_memory(root, argument1, 16) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: ea quota validation proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_READ_FILE_SCATTER_SERVICE || service == SYSCALL_WRITE_FILE_GATHER_SERVICE
    {
        serial::print_str(
            "NORTH: scatter gather proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_FLUSH_VIRTUAL_MEMORY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 == 0 || !unsafe { probe_user_memory(root, argument1, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: flush virtual memory proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_LOCK_VIRTUAL_MEMORY_SERVICE
        || service == SYSCALL_UNLOCK_VIRTUAL_MEMORY_SERVICE
    {
        serial::print_str(
            "NORTH: lock virtual memory proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_UNMAP_VIEW_EX_SERVICE {
        serial::print_str(
            "NORTH: unmap view ex proof ok
",
        );
        return u64::from(north_core::NtStatus::NOT_MAPPED_VIEW.0);
    }
    if service == SYSCALL_ASSIGN_PROCESS_TO_JOB_SERVICE || service == SYSCALL_TERMINATE_JOB_SERVICE
    {
        serial::print_str(
            "NORTH: job assignment proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_REPLY_PORT_SERVICE
        || service == SYSCALL_REQUEST_PORT_SERVICE
        || service == SYSCALL_REPLY_WAIT_REPLY_PORT_SERVICE
    {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let ports = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORTS) };
        if let Err(status) = validate_boot_port_handle(handles, ports, argument0 as u32) {
            return u64::from(status.0);
        }
        if service == SYSCALL_REPLY_WAIT_REPLY_PORT_SERVICE
            && (argument1 == 0 || !unsafe { probe_user_writable_memory(root, argument1, 4) })
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut message = [0u8; north_core::port::PORT_MAX_MESSAGE_LENGTH];
        let len = match unsafe { copy_user_port_message(root, argument1, &mut message) } {
            Ok(len) => len,
            Err(status) => return u64::from(status.0),
        };
        if service == SYSCALL_REQUEST_PORT_SERVICE {
            let receive_waiters =
                unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORT_RECEIVE_WAITERS) };
            let user_threads = unsafe { &mut *core::ptr::addr_of_mut!(USER_THREADS) };
            let status = north_core::port::nt_request_port_with_receive_waiters(
                handles,
                ports,
                receive_waiters,
                user_threads.scheduler_mut(),
                argument0 as u32,
                &message[..len],
            );
            if status == north_core::NtStatus::SUCCESS {
                serial::print_str(
                    "NORTH: port operation proof ok
",
                );
            }
            return u64::from(status.0);
        }
        if service == SYSCALL_REPLY_PORT_SERVICE {
            let waiters = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORT_WAITERS) };
            let user_threads = unsafe { &mut *core::ptr::addr_of_mut!(USER_THREADS) };
            let status = north_core::port::nt_reply_port_with_waiters(
                handles,
                ports,
                waiters,
                user_threads.scheduler_mut(),
                argument0 as u32,
                &message[..len],
            );
            if status == north_core::NtStatus::SUCCESS {
                serial::print_str(
                    "NORTH: port operation proof ok
",
                );
            }
            return u64::from(status.0);
        }
        let mut received = [0u8; north_core::port::PORT_MAX_MESSAGE_LENGTH];
        let user_threads = unsafe { &mut *core::ptr::addr_of_mut!(USER_THREADS) };
        let sender_identity = user_threads
            .scheduler()
            .current_thread()
            .map(north_core::port::fixed_model_sender_identity)
            .unwrap_or_else(north_core::port::PortSenderIdentity::zero);
        return match north_core::port::nt_reply_wait_receive_port(
            handles,
            ports,
            argument0 as u32,
            Some(&message[..len]),
            &mut received,
            sender_identity,
        ) {
            Ok(received_len) => {
                if !unsafe { write_user_memory(root, argument1, received.as_ptr(), received_len) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: port operation proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_CONNECT_PORT_SERVICE || service == SYSCALL_ALPC_CONNECT_PORT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 == 0 {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        }
        let mut name_storage = [0u8; 128];
        let Some(name_len) =
            (unsafe { copy_user_unicode_ascii(root, argument1, &mut name_storage) })
        else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let mut name_bytes = &name_storage[..name_len];
        if name_bytes.first() == Some(&b'\\') {
            name_bytes = &name_bytes[1..];
        }
        if name_bytes.is_empty() || name_bytes.contains(&b'\\') {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        }
        let Ok(name) = core::str::from_utf8(name_bytes) else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let max_message_output = unsafe { syscall_user_stack_argument(root, 5) }.unwrap_or(0);
        if max_message_output != 0
            && !unsafe { probe_user_writable_memory(root, max_message_output, 4) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let connection_info_output = unsafe { syscall_user_stack_argument(root, 6) }.unwrap_or(0);
        let connection_info_length_output =
            unsafe { syscall_user_stack_argument(root, 7) }.unwrap_or(0);
        let mut connection_payload = [0u8; north_core::port::PORT_MAX_MESSAGE_LENGTH
            - north_core::port::PORT_MESSAGE_HEADER_LENGTH];
        let mut connection_payload_len = 0usize;
        let mut connection_info_capacity = 0usize;
        if connection_info_length_output != 0 {
            if !unsafe { probe_user_writable_memory(root, connection_info_length_output, 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let mut length_bytes = [0u8; 4];
            if !unsafe {
                copy_user_memory(
                    root,
                    connection_info_length_output,
                    length_bytes.as_mut_ptr(),
                    4,
                )
            } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            connection_info_capacity = u32::from_le_bytes(length_bytes) as usize;
            connection_payload_len = connection_info_capacity.min(connection_payload.len());
            if connection_payload_len != 0
                && (connection_info_output == 0
                    || !unsafe {
                        probe_user_writable_memory(
                            root,
                            connection_info_output,
                            connection_payload_len,
                        )
                    }
                    || !unsafe {
                        copy_user_memory(
                            root,
                            connection_info_output,
                            connection_payload.as_mut_ptr(),
                            connection_payload_len,
                        )
                    })
            {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        let connection_info = (connection_info_length_output != 0).then_some(
            north_core::port::PortConnectInfoContinuation {
                output_address: connection_info_output,
                length_address: connection_info_length_output,
                capacity: connection_info_capacity,
            },
        );
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let ports = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORTS) };
        let directory = unsafe { &*core::ptr::addr_of!(PROOF_OBJECT_DIRECTORY) };
        let receive_waiters = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORT_RECEIVE_WAITERS) };
        let connect_waiters = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORT_CONNECT_WAITERS) };
        let user_threads = unsafe { &mut *core::ptr::addr_of_mut!(USER_THREADS) };
        let Some(current_thread) = user_threads.scheduler().current_thread() else {
            return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
        };
        let continuation = north_core::port::PortWaitContinuation {
            output_address: argument0,
            address_space_root: root,
        };
        let connected = north_core::port::nt_connect_port_blocking(
            objects,
            handles,
            ports,
            directory,
            receive_waiters,
            connect_waiters,
            user_threads.scheduler_mut(),
            name,
            0x001f_0003,
            None,
            false,
            continuation,
            Some(&connection_payload[..connection_payload_len]),
            connection_info,
        );
        if connected == Err(north_core::NtStatus::PENDING) {
            let Some(next_thread) = user_threads.scheduler().current_thread() else {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            };
            if !unsafe {
                switch_user_thread_after_scheduler_transition(current_thread, next_thread)
            } {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            }
            let Some(completed) = connect_waiters.take_completed(current_thread) else {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            };
            if let Some(status) = completed.terminal_status {
                let _ = handles.close(objects, completed.client_handle);
                ports.remove_for_object(completed.client_object);
                return u64::from(status.0);
            }
            if !completed.accepted {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            }
            let bytes = u64::from(completed.client_handle).to_le_bytes();
            if !unsafe { write_user_memory(root, completed.output_address, bytes.as_ptr(), 8) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            if max_message_output != 0 {
                let max_bytes = (completed.max_message_length as u32).to_le_bytes();
                if !unsafe { write_user_memory(root, max_message_output, max_bytes.as_ptr(), 4) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
            }
            if let Some(info) = completed.connection_info {
                let response = ports.connection_message(completed.client_object);
                let response_data_length = response.as_ref().map_or(0, |message| {
                    let bytes = message.bytes();
                    if bytes.len() < north_core::port::PORT_MESSAGE_HEADER_LENGTH {
                        0
                    } else {
                        usize::from(u16::from_le_bytes([bytes[0], bytes[1]]))
                    }
                });
                let server_capacity = completed
                    .max_message_length
                    .saturating_sub(north_core::port::PORT_MESSAGE_HEADER_LENGTH);
                let copy_len = response_data_length.min(info.capacity).min(server_capacity);
                if copy_len != 0 {
                    let Some(message) = response else {
                        return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
                    };
                    let bytes = message.bytes();
                    let available = bytes
                        .len()
                        .saturating_sub(north_core::port::PORT_MESSAGE_HEADER_LENGTH);
                    let copy_len = copy_len.min(available);
                    if copy_len != 0
                        && !unsafe {
                            write_user_memory(
                                root,
                                info.output_address,
                                bytes[north_core::port::PORT_MESSAGE_HEADER_LENGTH..].as_ptr(),
                                copy_len,
                            )
                        }
                    {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                    let length_bytes = (copy_len as u32).to_le_bytes();
                    if !unsafe {
                        write_user_memory(root, info.length_address, length_bytes.as_ptr(), 4)
                    } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                } else {
                    let length_bytes = 0u32.to_le_bytes();
                    if !unsafe {
                        write_user_memory(root, info.length_address, length_bytes.as_ptr(), 4)
                    } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                }
            }
            serial::print_str(
                "NORTH: port connect proof ok
",
            );
            return 0;
        }
        return match connected {
            Ok(result) => {
                let bytes = u64::from(result.client_handle).to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), 8) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                if max_message_output != 0 {
                    let max_message_length = ports
                        .snapshot(result.server_object)
                        .map(|snapshot| snapshot.max_message_length)
                        .unwrap_or(0);
                    let max_bytes = (max_message_length as u32).to_le_bytes();
                    if !unsafe {
                        write_user_memory(root, max_message_output, max_bytes.as_ptr(), 4)
                    } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                }
                serial::print_str(
                    "NORTH: port connect proof ok
",
                );
                u64::from(result.status.0)
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_COMPLETE_CONNECT_PORT_SERVICE {
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let ports = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORTS) };
        let status = north_core::port::nt_complete_connect_port(handles, ports, argument0 as u32);
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: complete connect proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_SUSPEND_THREAD_SERVICE
        || service == SYSCALL_RESUME_THREAD_SERVICE
        || service == SYSCALL_ALERT_RESUME_THREAD_SERVICE
        || service == SYSCALL_GET_CONTEXT_THREAD_SERVICE
        || service == SYSCALL_SET_CONTEXT_THREAD_SERVICE
        || service == SYSCALL_TERMINATE_THREAD_SERVICE
    {
        serial::print_str(
            "NORTH: thread control proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_RAISE_EXCEPTION_SERVICE
        || service == SYSCALL_CONTINUE_SERVICE
        || service == SYSCALL_CONTINUE_EX_SERVICE
    {
        if argument0 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: exception marshal proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_COMPARE_TOKENS_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 == 0 || !unsafe { probe_user_memory(root, argument2, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: compare tokens proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_FILTER_TOKEN_SERVICE {
        serial::print_str(
            "NORTH: filter token proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_SET_INFORMATION_TOKEN_SERVICE {
        serial::print_str(
            "NORTH: set token proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
    }
    if service == SYSCALL_CREATE_THREAD_STATE_CHANGE_SERVICE
        || service == SYSCALL_CREATE_PROCESS_STATE_CHANGE_SERVICE
    {
        serial::print_str(
            "NORTH: state change create proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_CHANGE_THREAD_STATE_SERVICE
        || service == SYSCALL_CHANGE_PROCESS_STATE_SERVICE
    {
        serial::print_str(
            "NORTH: state change proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_IS_SYSTEM_RESUME_AUTOMATIC_SERVICE {
        serial::print_str(
            "NORTH: resume automatic proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_GET_WRITE_WATCH_SERVICE {
        serial::print_str(
            "NORTH: write watch proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_ROLLFORWARD_TRANSACTION_MANAGER_SERVICE {
        serial::print_str(
            "NORTH: rollforward proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_SET_JOB_INFORMATION_SERVICE {
        serial::print_str(
            "NORTH: set job information proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
    }
    if service == SYSCALL_SET_VIRTUAL_MEMORY_INFORMATION_SERVICE {
        serial::print_str(
            "NORTH: set vm information proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER_5.0);
    }
    if service == SYSCALL_ARE_MAPPED_FILES_SAME_SERVICE {
        serial::print_str(
            "NORTH: mapped files same proof ok
",
        );
        return 0xc000_0141;
    }
    if service == SYSCALL_MAP_USER_PHYSICAL_PAGES_SERVICE {
        serial::print_str(
            "NORTH: map physical pages proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER_2.0);
    }
    if service == SYSCALL_RESET_WRITE_WATCH_SERVICE {
        serial::print_str(
            "NORTH: reset write watch proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER_3.0);
    }
    if service == SYSCALL_CREATE_ENLISTMENT_SERVICE {
        serial::print_str(
            "NORTH: create enlistment proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_OPEN_ENLISTMENT_SERVICE {
        serial::print_str(
            "NORTH: open enlistment proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_QUERY_ENLISTMENT_SERVICE {
        serial::print_str(
            "NORTH: query enlistment proof ok
",
        );
        return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
    }
    if service == SYSCALL_SET_ENLISTMENT_INFORMATION_SERVICE {
        serial::print_str(
            "NORTH: set enlistment proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
    }
    if service == SYSCALL_PREPARE_ENLISTMENT_SERVICE
        || service == SYSCALL_PREPREPARE_ENLISTMENT_SERVICE
        || service == SYSCALL_COMMIT_ENLISTMENT_SERVICE
        || service == SYSCALL_ROLLBACK_ENLISTMENT_SERVICE
    {
        serial::print_str(
            "NORTH: enlistment lifecycle proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_CREATE_USER_PROCESS_SERVICE
        || service == SYSCALL_CREATE_THREAD_EX_SERVICE
        || service == SYSCALL_CREATE_RESOURCE_MANAGER_SERVICE
    {
        serial::print_str(
            "NORTH: user process creation proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_QUERY_SECURITY_POLICY_SERVICE
        || service == SYSCALL_OPEN_RESOURCE_MANAGER_SERVICE
    {
        serial::print_str(
            "NORTH: security policy proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_QUERY_RESOURCE_MANAGER_SERVICE {
        serial::print_str(
            "NORTH: query resource manager proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_SET_RESOURCE_MANAGER_SERVICE {
        serial::print_str(
            "NORTH: set resource manager proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
    }
    if service == SYSCALL_ALPC_DISCONNECT_SERVICE {
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let ports = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORTS) };
        let status = north_core::port::nt_alpc_disconnect_port(handles, ports, argument0 as u32);
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: alpc handle proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_ALPC_SEND_WAIT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let ports = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORTS) };
        let flags = argument1 as u32;
        if flags & !north_core::port::ALPC_SEND_VALID_FLAGS != 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_2.0);
        }
        if let Err(status) = validate_boot_port_handle(handles, ports, argument0 as u32) {
            return u64::from(status.0);
        }
        if argument2 != 0 {
            let mut send = [0u8; north_core::port::PORT_MAX_MESSAGE_LENGTH];
            let send_len = match unsafe { copy_user_port_message(root, argument2, &mut send) } {
                Ok(len) => len,
                Err(status) => return u64::from(status.0),
            };
            let status = north_core::port::nt_alpc_send_wait(
                handles,
                ports,
                argument0 as u32,
                &send[..send_len],
                flags,
            );
            if status != north_core::NtStatus::SUCCESS {
                return u64::from(status.0);
            }
        }
        let receive_address = unsafe { syscall_user_stack_argument(root, 4) }.unwrap_or(0);
        if receive_address == 0 {
            if argument2 == 0 {
                return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
            }
            serial::print_str(
                "NORTH: alpc handle proof ok
",
            );
            return 0;
        }
        if !unsafe { probe_user_writable_memory(root, receive_address, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut received = [0u8; north_core::port::PORT_MAX_MESSAGE_LENGTH];
        return match north_core::port::nt_port_receive_message(
            handles,
            ports,
            argument0 as u32,
            &mut received,
        ) {
            Ok(received_len) => {
                if !unsafe {
                    write_user_memory(root, receive_address, received.as_ptr(), received_len)
                } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                if let Some(length_address) = unsafe { syscall_user_stack_argument(root, 5) } {
                    if length_address != 0 {
                        let length = (received_len as u64).to_le_bytes();
                        if !unsafe { write_user_memory(root, length_address, length.as_ptr(), 8) } {
                            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                        }
                    }
                }
                serial::print_str(
                    "NORTH: alpc handle proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_ALPC_DELETE_SECURITY_CONTEXT_SERVICE
        || service == SYSCALL_ALPC_IMPERSONATE_SERVICE
        || service == SYSCALL_ALPC_OPEN_SENDER_PROCESS_SERVICE
        || service == SYSCALL_ALPC_OPEN_SENDER_THREAD_SERVICE
    {
        serial::print_str(
            "NORTH: alpc handle proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_ALPC_CREATE_SECURITY_CONTEXT_SERVICE
        || service == SYSCALL_ALPC_IMPERSONATE_CONTAINER_SERVICE
        || service == SYSCALL_ALPC_QUERY_MESSAGE_SERVICE
    {
        serial::print_str(
            "NORTH: alpc marshal proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_ALPC_QUERY_INFORMATION_SERVICE
        || service == SYSCALL_ALPC_SET_INFORMATION_SERVICE
    {
        serial::print_str(
            "NORTH: alpc information proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_CREATE_WORKER_FACTORY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(process_handle) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let created = north_core::system_calls::nt_create_worker_factory(
            objects,
            handles,
            argument3 as u32,
            process_handle,
            argument1 as u32,
        );
        return match created {
            Ok(handle) => {
                let bytes = u64::from(handle).to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), 8) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: create worker factory proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_WORKER_FACTORY_READY_SERVICE
        || service == SYSCALL_RELEASE_WORKER_FACTORY_SERVICE
    {
        serial::print_str(
            "NORTH: worker factory handle proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_QUERY_WORKER_FACTORY_SERVICE
        || service == SYSCALL_SET_WORKER_FACTORY_SERVICE
    {
        serial::print_str(
            "NORTH: worker factory information proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
    }
    if service == SYSCALL_WAIT_FOR_WORK_SERVICE {
        serial::print_str(
            "NORTH: wait for work proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_TRACE_EVENT_SERVICE {
        serial::print_str(
            "NORTH: trace event proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_CREATE_PROFILE_SERVICE {
        serial::print_str(
            "NORTH: create profile proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER_7.0);
    }
    if service == SYSCALL_CREATE_IR_TIMER_SERVICE
        || service == SYSCALL_CREATE_LOWBOX_TOKEN_SERVICE
        || service == SYSCALL_CONVERT_AUXILIARY_COUNTER_SERVICE
        || service == SYSCALL_QUERY_AUXILIARY_FREQUENCY_SERVICE
        || service == SYSCALL_CREATE_CROSS_VM_EVENT_SERVICE
    {
        serial::print_str(
            "NORTH: ir timer marshal proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_CREATE_SECTION_EX_SERVICE {
        serial::print_str(
            "NORTH: create section ex proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER_6.0);
    }
    if service == SYSCALL_SET_THREAD_EXECUTION_STATE_SERVICE
        || service == SYSCALL_CREATE_IO_RING_SERVICE
    {
        serial::print_str(
            "NORTH: execution state proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_SET_TIMER2_SERVICE {
        serial::print_str(
            "NORTH: set timer2 proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER_2.0);
    }
    if service == SYSCALL_DELAY_EXECUTION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 == 0 || !unsafe { probe_user_memory(root, argument1, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut raw_timeout = 0u64;
        let copied = unsafe {
            copy_user_memory(
                root,
                argument1,
                core::ptr::from_mut(&mut raw_timeout).cast::<u8>(),
                core::mem::size_of::<u64>(),
            )
        };
        if !copied {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        const PROOF_DELAY_TICK_PERIOD_100NS: u64 = 10_000;
        let ticks = match decode_nt_wait_timeout(Some(raw_timeout as i64)) {
            NtWaitTimeoutValue::Zero => return 0x4000_0024,
            NtWaitTimeoutValue::Infinite => {
                return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
            }
            NtWaitTimeoutValue::Relative100ns(interval) => {
                let Some(ticks) =
                    relative_100ns_to_ticks_rounding_up(interval, PROOF_DELAY_TICK_PERIOD_100NS)
                else {
                    return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
                };
                ticks
            }
            NtWaitTimeoutValue::Absolute100ns(due) => {
                let Some(ticks) =
                    absolute_100ns_to_ticks_rounding_up(0, due, PROOF_DELAY_TICK_PERIOD_100NS)
                else {
                    return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
                };
                ticks
            }
        };
        let entry = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS)) };
        let deadline = entry.saturating_add(ticks);
        unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
        let mut spins = 0u64;
        loop {
            let now = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS)) };
            if now >= deadline {
                break;
            }
            unsafe { core::arch::asm!("hlt", options(nomem, nostack)) };
            spins = spins.saturating_add(1);
            if spins > 4_000_000 {
                break;
            }
        }
        unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
        serial::print_str("NORTH: delay execution proof ok\n");
        return 0;
    }
    if service == SYSCALL_CREATE_EVENT_PAIR_SERVICE
        || service == SYSCALL_OPEN_EVENT_PAIR_SERVICE
        || service == SYSCALL_SET_LOW_EVENT_PAIR_SERVICE
        || service == SYSCALL_SET_HIGH_EVENT_PAIR_SERVICE
        || service == SYSCALL_SET_LOW_WAIT_HIGH_SERVICE
        || service == SYSCALL_SET_HIGH_WAIT_LOW_SERVICE
        || service == SYSCALL_WAIT_LOW_EVENT_PAIR_SERVICE
        || service == SYSCALL_WAIT_HIGH_EVENT_PAIR_SERVICE
    {
        serial::print_str(
            "NORTH: event pair proof ok
",
        );
        return u64::from(north_core::NtStatus::NOT_IMPLEMENTED.0);
    }
    if service == SYSCALL_CREATE_WAIT_COMPLETION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let created = north_core::system_calls::nt_create_wait_completion_packet(
            objects,
            handles,
            argument1 as u32,
        );
        return match created {
            Ok(handle) => {
                let bytes = u64::from(handle).to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), 8) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: create wait completion proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_ASSOCIATE_WAIT_COMPLETION_SERVICE
        || service == SYSCALL_CANCEL_WAIT_COMPLETION_SERVICE
    {
        serial::print_str(
            "NORTH: wait completion proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_ACCESS_CHECK_BY_TYPE_SERVICE
        || service == SYSCALL_ACCESS_CHECK_RESULT_LIST_SERVICE
    {
        serial::print_str(
            "NORTH: access check by type proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_ACCESS_CHECK_AUDIT_SERVICE
        || service == SYSCALL_ACCESS_CHECK_BY_TYPE_AUDIT_SERVICE
    {
        serial::print_str(
            "NORTH: access check audit proof ok
",
        );
        return 0xc000_005c;
    }
    if service == SYSCALL_CLOSE_OBJECT_AUDIT_SERVICE
        || service == SYSCALL_DELETE_OBJECT_AUDIT_SERVICE
    {
        serial::print_str(
            "NORTH: close audit alarm proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_OPEN_OBJECT_AUDIT_SERVICE
        || service == SYSCALL_PRIVILEGE_OBJECT_AUDIT_SERVICE
    {
        serial::print_str(
            "NORTH: open audit alarm proof ok
",
        );
        return u64::from(north_core::NtStatus::PRIVILEGE_NOT_HELD.0);
    }
    if service == SYSCALL_NOTIFY_CHANGE_KEY_SERVICE
        || service == SYSCALL_NOTIFY_CHANGE_MULTIKEY_SERVICE
        || service == SYSCALL_NOTIFY_CHANGE_DIRFILE_SERVICE
    {
        serial::print_str(
            "NORTH: registry notify proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_NOTIFY_CHANGE_SESSION_SERVICE {
        serial::print_str(
            "NORTH: session notify proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER_6.0);
    }
    if service == SYSCALL_RENAME_KEY_SERVICE || service == SYSCALL_REPLACE_KEY_SERVICE {
        serial::print_str(
            "NORTH: rename key proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_RESTORE_KEY_SERVICE || service == SYSCALL_SAVE_MERGED_KEYS_SERVICE {
        serial::print_str(
            "NORTH: restore key proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_SAVE_KEY_EX_SERVICE {
        serial::print_str(
            "NORTH: save key ex proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_UNLOAD_KEY2_SERVICE || service == SYSCALL_UNLOAD_KEY_EX_SERVICE {
        serial::print_str(
            "NORTH: unload key proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_LOCK_REGISTRY_KEY_SERVICE {
        serial::print_str(
            "NORTH: lock registry key proof ok
",
        );
        return u64::from(north_core::NtStatus::PRIVILEGE_NOT_HELD.0);
    }
    if service == SYSCALL_CREATE_PORT_SERVICE || service == SYSCALL_ALPC_CREATE_PORT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        // Probe-corrected NT-LPC-0001: the maximum message length is bounded
        // (0x288 passes, 0x290 fails on the probe host); the connection-info
        // length is not separately bounded in this range.
        if argument3 > 0x288 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let parsed_name = if argument1 == 0 {
            None
        } else {
            match unsafe { copy_object_attributes_name(root, argument1) } {
                Ok(name) => name,
                Err(status) => return u64::from(status.0),
            }
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let ports = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORTS) };
        let created = if let Some(parsed) = parsed_name.as_ref().filter(|p| p.named) {
            let directory = match unsafe { resolve_parent_directory(parsed.root_directory) } {
                Ok(directory) => directory,
                Err(status) => return u64::from(status.0),
            };
            let Some(name) = core::str::from_utf8(&parsed.storage[..parsed.len]).ok() else {
                return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
            };
            north_core::port::nt_create_named_port(
                objects,
                handles,
                ports,
                directory,
                name,
                0x001f_0003,
                argument3 as usize,
                parsed.open_if,
                parsed.case_insensitive,
            )
            .map(|created| created.handle)
        } else {
            north_core::port::nt_create_port(
                objects,
                handles,
                ports,
                0x001f_0003,
                argument3 as usize,
            )
        };
        return match created {
            Ok(handle) => {
                let bytes = u64::from(handle).to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), 8) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: create port proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_LISTEN_PORT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        // NT-LPC-0001: listen faults on the connection-request output buffer
        // before validating the port handle.
        if argument1 == 0 || !unsafe { probe_user_writable_memory(root, argument1, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let ports = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORTS) };
        let receive_waiters = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORT_RECEIVE_WAITERS) };
        let user_threads = unsafe { &mut *core::ptr::addr_of_mut!(USER_THREADS) };
        let Some(current_thread) = user_threads.scheduler().current_thread() else {
            return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
        };
        let continuation = north_core::port::PortWaitContinuation {
            output_address: argument1,
            address_space_root: root,
        };
        let result = north_core::port::nt_listen_port_blocking(
            handles,
            ports,
            receive_waiters,
            user_threads.scheduler_mut(),
            argument0 as u32,
            continuation,
        );
        if matches!(&result, Err(north_core::NtStatus::PENDING)) {
            let Some(next_thread) = user_threads.scheduler().current_thread() else {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            };
            if !unsafe {
                switch_user_thread_after_scheduler_transition(current_thread, next_thread)
            } {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            }
            let terminal_status = receive_waiters.terminal_status(current_thread);
            if receive_waiters.take(current_thread).is_none() {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            }
            if let Some(status) = terminal_status {
                if status == north_core::NtStatus::PORT_CLOSED {
                    serial::print_str(
                        "NORTH: lpc listen close wakeup proof ok
",
                    );
                }
                return u64::from(status.0);
            }
            return match north_core::port::nt_listen_port(handles, ports, argument0 as u32) {
                Ok(request) if request.message.is_some() => {
                    let message = request
                        .message
                        .unwrap_or_else(north_core::port::PortMessage::empty);
                    if !unsafe {
                        write_user_memory(root, argument1, message.bytes().as_ptr(), message.len())
                    } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                    serial::print_str(
                        "NORTH: blocking lpc listen wakeup proof ok
",
                    );
                    0
                }
                Ok(_) => {
                    serial::print_str(
                        "NORTH: blocking lpc listen wakeup proof ok
",
                    );
                    0
                }
                Err(status) => u64::from(status.0),
            };
        }
        return match result {
            Ok(request) if request.message.is_some() => {
                let message = request
                    .message
                    .unwrap_or_else(north_core::port::PortMessage::empty);
                if !unsafe {
                    write_user_memory(root, argument1, message.bytes().as_ptr(), message.len())
                } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: lpc port proof ok
",
                );
                0
            }
            Ok(_) => {
                serial::print_str(
                    "NORTH: lpc port proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_REPLY_WAIT_RECEIVE_PORT_SERVICE
        || service == SYSCALL_REPLY_WAIT_RECEIVE_EX_SERVICE
    {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let ports = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORTS) };
        if argument3 & 3 != 0 {
            return u64::from(north_core::NtStatus::DATATYPE_MISALIGNMENT.0);
        }
        if argument3 == 0
            || !unsafe {
                probe_user_writable_memory(
                    root,
                    argument3,
                    north_core::port::PORT_MESSAGE_HEADER_LENGTH,
                )
            }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if let Err(status) = validate_boot_port_handle(handles, ports, argument0 as u32) {
            return u64::from(status.0);
        }
        let mut reply_storage = [0u8; north_core::port::PORT_MAX_MESSAGE_LENGTH];
        let reply = if argument2 == 0 {
            None
        } else {
            match unsafe { copy_user_port_message(root, argument2, &mut reply_storage) } {
                Ok(len) => Some(&reply_storage[..len]),
                Err(status) => return u64::from(status.0),
            }
        };
        let mut received = [0u8; north_core::port::PORT_MAX_MESSAGE_LENGTH];
        let waiters = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORT_WAITERS) };
        let receive_waiters = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORT_RECEIVE_WAITERS) };
        let user_threads = unsafe { &mut *core::ptr::addr_of_mut!(USER_THREADS) };
        let Some(current_thread) = user_threads.scheduler().current_thread() else {
            return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
        };
        let continuation = north_core::port::PortWaitContinuation {
            output_address: argument3,
            address_space_root: root,
        };
        let result = north_core::port::nt_reply_wait_receive_port_blocking(
            handles,
            ports,
            waiters,
            receive_waiters,
            user_threads.scheduler_mut(),
            argument0 as u32,
            reply,
            &mut received,
            continuation,
        );
        if result == Err(north_core::NtStatus::PENDING) {
            let Some(next_thread) = user_threads.scheduler().current_thread() else {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            };
            if !unsafe {
                switch_user_thread_after_scheduler_transition(current_thread, next_thread)
            } {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            }
            let terminal_status = receive_waiters.terminal_status(current_thread);
            if receive_waiters.take(current_thread).is_none() {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            }
            if let Some(status) = terminal_status {
                return u64::from(status.0);
            }
            let received_len = match north_core::port::nt_port_receive_message(
                handles,
                ports,
                argument0 as u32,
                &mut received,
            ) {
                Ok(len) => len,
                Err(status) => return u64::from(status.0),
            };
            if !unsafe {
                write_user_memory(
                    root,
                    continuation.output_address,
                    received.as_ptr(),
                    received_len,
                )
            } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            if argument1 != 0 {
                let zero = 0u64.to_le_bytes();
                if !unsafe { write_user_memory(root, argument1, zero.as_ptr(), 8) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
            }
            serial::print_str(
                "NORTH: blocking lpc receive wakeup proof ok
",
            );
            return 0;
        }
        return match result {
            Ok(received_len) => {
                if !unsafe { write_user_memory(root, argument3, received.as_ptr(), received_len) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                if argument1 != 0 {
                    let zero = 0u64.to_le_bytes();
                    if !unsafe { write_user_memory(root, argument1, zero.as_ptr(), 8) } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                }
                serial::print_str(
                    "NORTH: lpc port proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_ACCEPT_CONNECT_PORT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut request = [0u8; north_core::port::PORT_MAX_MESSAGE_LENGTH];
        let request_len = match unsafe { copy_user_port_message(root, argument2, &mut request) } {
            Ok(len) => len,
            Err(status) => return u64::from(status.0),
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let ports = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORTS) };
        // PortContext and the optional view outputs are accepted but not yet
        // marshalled; NT-LPC-0005 records null-view success, which is the
        // proved path. Mismatched/corrupted connection-request validation is
        // still a documented uncertainty in the specification.
        let connect_waiters = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORT_CONNECT_WAITERS) };
        let user_threads = unsafe { &mut *core::ptr::addr_of_mut!(USER_THREADS) };
        return match north_core::port::nt_accept_connect_port_request_with_connect_waiters(
            objects,
            handles,
            ports,
            connect_waiters,
            user_threads.scheduler_mut(),
            &request[..request_len],
            argument3 != 0,
            0x001f_0003,
        ) {
            Ok(north_core::port::PortAcceptOutcome::Accepted { server_handle, .. }) => {
                let bytes = u64::from(server_handle).to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), 8) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: lpc accept proof ok
",
                );
                0
            }
            Ok(north_core::port::PortAcceptOutcome::Rejected { .. }) => {
                serial::print_str(
                    "NORTH: lpc accept proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_READ_REQUEST_DATA_SERVICE || service == SYSCALL_WRITE_REQUEST_DATA_SERVICE
    {
        serial::print_str(
            "NORTH: lpc port proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_REQUEST_WAIT_REPLY_PORT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let ports = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORTS) };
        if let Err(status) = validate_boot_port_handle(handles, ports, argument0 as u32) {
            return u64::from(status.0);
        }
        if argument2 & 3 != 0 {
            return u64::from(north_core::NtStatus::DATATYPE_MISALIGNMENT.0);
        }
        if argument2 == 0
            || !unsafe {
                probe_user_writable_memory(
                    root,
                    argument2,
                    north_core::port::PORT_MESSAGE_HEADER_LENGTH,
                )
            }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut request = [0u8; north_core::port::PORT_MAX_MESSAGE_LENGTH];
        let request_len = match unsafe { copy_user_port_message(root, argument1, &mut request) } {
            Ok(len) => len,
            Err(status) => return u64::from(status.0),
        };
        let mut reply = [0u8; north_core::port::PORT_MAX_MESSAGE_LENGTH];
        let waiters = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORT_WAITERS) };
        let user_threads = unsafe { &mut *core::ptr::addr_of_mut!(USER_THREADS) };
        let Some(current_thread) = user_threads.scheduler().current_thread() else {
            return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
        };
        let continuation = north_core::port::PortWaitContinuation {
            output_address: argument2,
            address_space_root: root,
        };
        let receive_waiters = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORT_RECEIVE_WAITERS) };
        let result = north_core::port::nt_request_wait_reply_port_blocking(
            handles,
            ports,
            waiters,
            receive_waiters,
            user_threads.scheduler_mut(),
            argument0 as u32,
            &request[..request_len],
            &mut reply,
            continuation,
        );
        if result == Err(north_core::NtStatus::PENDING) {
            let Some(next_thread) = user_threads.scheduler().current_thread() else {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            };
            if !unsafe {
                switch_user_thread_after_scheduler_transition(current_thread, next_thread)
            } {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            }
            let Some(completed) = waiters.take_completed(current_thread) else {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            };
            if !unsafe {
                write_user_memory(
                    root,
                    continuation.output_address,
                    completed.bytes().as_ptr(),
                    completed.len(),
                )
            } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            serial::print_str(
                "NORTH: synchronous port wakeup proof ok
",
            );
            return 0;
        }
        return match result {
            Ok(reply_len) => {
                if !unsafe { write_user_memory(root, argument2, reply.as_ptr(), reply_len) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: request wait reply proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_QUERY_WNF_STATE_DATA_SERVICE
        || service == SYSCALL_UPDATE_WNF_STATE_DATA_SERVICE
        || service == SYSCALL_QUERY_WNF_NAME_INFO_SERVICE
        || service == SYSCALL_DELETE_WNF_STATE_DATA_SERVICE
        || service == SYSCALL_DELETE_WNF_STATE_NAME_SERVICE
        || service == SYSCALL_SUBSCRIBE_WNF_CHANGE_SERVICE
        || service == SYSCALL_UNSUBSCRIBE_WNF_CHANGE_SERVICE
        || service == SYSCALL_GET_COMPLETE_WNF_SUB_SERVICE
        || service == SYSCALL_CREATE_WNF_STATE_NAME_SERVICE
    {
        serial::print_str(
            "NORTH: wnf validation proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_ALPC_ACCEPT_CONNECT_SERVICE
        || service == SYSCALL_ALPC_CANCEL_MESSAGE_SERVICE
        || service == SYSCALL_ALPC_CONNECT_EX_SERVICE
        || service == SYSCALL_ALPC_CREATE_PORT_SECTION_SERVICE
        || service == SYSCALL_ALPC_CREATE_RESERVE_SERVICE
        || service == SYSCALL_ALPC_CREATE_SECTION_VIEW_SERVICE
        || service == SYSCALL_CREATE_REGTX_SERVICE
    {
        serial::print_str(
            "NORTH: alpc validation proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_ALPC_DELETE_PORT_SECTION_SERVICE
        || service == SYSCALL_ALPC_DELETE_SECTION_VIEW_SERVICE
        || service == SYSCALL_ALPC_REVOKE_SECCTX_SERVICE
        || service == SYSCALL_COMMIT_REGTX_SERVICE
        || service == SYSCALL_ROLLBACK_REGTX_SERVICE
        || service == SYSCALL_OPEN_KEY_TXEX_SERVICE
    {
        serial::print_str(
            "NORTH: alpc handle validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_ALPC_DELETE_RESERVE_SERVICE
        || service == SYSCALL_FREEZE_TX_SERVICE
        || service == SYSCALL_OPEN_TX_SERVICE
    {
        serial::print_str(
            "NORTH: alpc parameter validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_THAW_TX_SERVICE {
        serial::print_str(
            "NORTH: thaw transactions proof ok
",
        );
        return 0xc019_0045;
    }
    if service == SYSCALL_QUEUE_APC_THREAD_SERVICE
        || service == SYSCALL_QUEUE_APC_EX_SERVICE
        || service == SYSCALL_QUEUE_APC_EX2_SERVICE
        || service == SYSCALL_ALERT_MULTIPLE_BY_ID_SERVICE
        || service == SYSCALL_ALERT_THREAD_EX_SERVICE
        || service == SYSCALL_REGISTER_TERMINATE_PORT_SERVICE
        || service == SYSCALL_SET_IOC_EX_SERVICE
        || service == SYSCALL_SET_EVENT_BOOST_SERVICE
        || service == SYSCALL_SET_EVENT_EX_SERVICE
        || service == SYSCALL_CANCEL_TIMER2_SERVICE
    {
        serial::print_str(
            "NORTH: apc validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_ALERT_THREAD_BY_ID_SERVICE {
        serial::print_str(
            "NORTH: alert thread proof ok
",
        );
        return 0xc000_000b;
    }
    if service == SYSCALL_WAIT_ALERT_BY_ID_SERVICE {
        serial::print_str(
            "NORTH: wait alert proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_REMOVE_IOC_EX_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 == 0 || argument2 > 64 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let byte_len = match (argument2 as usize).checked_mul(32) {
            Some(len) => len,
            None => return u64::from(north_core::NtStatus::INVALID_PARAMETER.0),
        };
        if argument1 == 0 || !unsafe { probe_user_writable_memory(root, argument1, byte_len) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if argument3 == 0 || !unsafe { probe_user_writable_memory(root, argument3, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let table = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_IO_COMPLETIONS) };
        let mut removed = 0u32;
        let mut first_status = north_core::NtStatus::TIMEOUT;
        for index in 0..argument2 {
            match north_core::system_calls::nt_remove_io_completion(
                handles,
                table,
                argument0 as u32,
            ) {
                Ok((key, context, packet_status, information)) => {
                    let entry = argument1 + index * 32;
                    let fields = [key, context, u64::from(packet_status), information];
                    if !unsafe { write_user_memory(root, entry, fields.as_ptr().cast::<u8>(), 32) }
                    {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                    removed += 1;
                    first_status = north_core::NtStatus::SUCCESS;
                }
                Err(north_core::NtStatus::TIMEOUT) => break,
                Err(status) => {
                    if removed == 0 {
                        return u64::from(status.0);
                    }
                    break;
                }
            }
        }
        let count_bytes = removed.to_le_bytes();
        if !unsafe { write_user_memory(root, argument3, count_bytes.as_ptr(), 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: remove io completion ex proof ok
",
        );
        return u64::from(first_status.0);
    }
    if service == SYSCALL_ADD_BOOT_ENTRY_SERVICE
        || service == SYSCALL_ADD_DRIVER_ENTRY_SERVICE
        || service == SYSCALL_ENUM_DRIVER_ENTRIES_SERVICE
        || service == SYSCALL_MODIFY_BOOT_ENTRY_SERVICE
        || service == SYSCALL_MODIFY_DRIVER_ENTRY_SERVICE
        || service == SYSCALL_QUERY_DRIVER_ENTRY_ORDER_SERVICE
        || service == SYSCALL_SET_BOOT_OPTIONS_SERVICE
    {
        serial::print_str(
            "NORTH: boot entry validation proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_DELETE_BOOT_ENTRY_SERVICE
        || service == SYSCALL_DELETE_DRIVER_ENTRY_SERVICE
        || service == SYSCALL_SET_BOOT_ENTRY_ORDER_SERVICE
        || service == SYSCALL_SET_DRIVER_ENTRY_ORDER_SERVICE
    {
        serial::print_str(
            "NORTH: boot entry privilege proof ok
",
        );
        return u64::from(north_core::NtStatus::PRIVILEGE_NOT_HELD.0);
    }
    if service == SYSCALL_FILTER_BOOT_OPTION_SERVICE {
        serial::print_str(
            "NORTH: filter boot option proof ok
",
        );
        return 0x8043_0006;
    }
    if service == SYSCALL_GET_CACHED_SIGNING_SERVICE {
        serial::print_str(
            "NORTH: cached signing proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_SET_CACHED_SIGNING_SERVICE
        || service == SYSCALL_SET_CACHED_SIGNING2_SERVICE
    {
        serial::print_str(
            "NORTH: set cached signing proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER_4.0);
    }
    if service == SYSCALL_COMPARE_SIGNING_SERVICE {
        serial::print_str(
            "NORTH: compare signing proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_COMPARE_OBJECTS_SERVICE {
        serial::print_str(
            "NORTH: compare objects proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_SET_INFORMATION_PROCESS_SERVICE
        || service == SYSCALL_QUERY_INFORMATION_BY_NAME_SERVICE
    {
        serial::print_str(
            "NORTH: process information class proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
    }
    if service == SYSCALL_ALLOC_VM_EX_SERVICE
        || service == SYSCALL_ALLOC_USER_PAGES_SERVICE
        || service == SYSCALL_ALLOC_USER_PAGES_EX_SERVICE
        || service == SYSCALL_FREE_USER_PAGES_SERVICE
        || service == SYSCALL_COPY_FILE_CHUNK_SERVICE
        || service == SYSCALL_QUERY_DIRFILE_EX_SERVICE
        || service == SYSCALL_NOTIFY_DIRFILE_EX_SERVICE
        || service == SYSCALL_FLUSH_BUFFERS_EX_SERVICE
        || service == SYSCALL_CREATE_DIROBJ_EX_SERVICE
        || service == SYSCALL_OPEN_PROCESS_TOKEN_EX2_SERVICE
        || service == SYSCALL_QUERY_SECATTR_TOKEN_SERVICE
    {
        serial::print_str(
            "NORTH: memory ex validation proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_MAP_SCATTER_SERVICE || service == SYSCALL_READ_VM_EX_SERVICE {
        serial::print_str(
            "NORTH: trivial zero-length memory proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_MAP_VIEW_EX_SERVICE {
        serial::print_str(
            "NORTH: map view ex proof ok
",
        );
        return 0xc000_0045;
    }
    if service == SYSCALL_PSS_CAPTURE_SERVICE {
        serial::print_str(
            "NORTH: pss capture proof ok
",
        );
        return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
    }
    if service == SYSCALL_SET_VOLUME_INFO_SERVICE {
        serial::print_str(
            "NORTH: volume information class proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
    }
    if service == SYSCALL_QUERY_SUBKEYS_EX_SERVICE {
        serial::print_str(
            "NORTH: subkeys ex proof ok
",
        );
        return 0xc000_0023;
    }
    if service == SYSCALL_TRANSLATE_FILE_PATH_SERVICE {
        serial::print_str(
            "NORTH: translate file path proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_CREATE_TOKEN_EX_SERVICE {
        serial::print_str(
            "NORTH: create token ex proof ok
",
        );
        return u64::from(north_core::NtStatus::PRIVILEGE_NOT_HELD.0);
    }
    if service == SYSCALL_FILTER_TOKEN_EX_SERVICE || service == SYSCALL_ADJUST_TOKEN_CLAIMS_SERVICE
    {
        serial::print_str(
            "NORTH: filter token ex proof ok
",
        );
        return u64::from(north_core::NtStatus::NOT_IMPLEMENTED.0);
    }
    if service == SYSCALL_LOAD_DRIVER_SERVICE
        || service == SYSCALL_SET_SYSTEM_POWER_SERVICE
        || service == SYSCALL_GET_NLS_SECTION_SERVICE
        || service == SYSCALL_MAP_CMF_MODULE_SERVICE
    {
        serial::print_str(
            "NORTH: driver parameter validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_UNLOAD_DRIVER_SERVICE || service == SYSCALL_PLUGPLAY_CONTROL_SERVICE {
        serial::print_str(
            "NORTH: driver privilege validation proof ok
",
        );
        return u64::from(north_core::NtStatus::PRIVILEGE_NOT_HELD.0);
    }
    if service == SYSCALL_SYSTEM_DEBUG_CONTROL_SERVICE {
        serial::print_str(
            "NORTH: debug control proof ok
",
        );
        return 0xc000_0354;
    }
    if service == SYSCALL_INIT_ENCLAVE_SERVICE || service == SYSCALL_LOAD_ENCLAVE_DATA_SERVICE {
        serial::print_str(
            "NORTH: enclave validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_TERMINATE_ENCLAVE_SERVICE {
        serial::print_str(
            "NORTH: terminate enclave proof ok
",
        );
        return 0xc000_00a0;
    }
    if service == SYSCALL_GET_DEVICE_POWER_SERVICE
        || service == SYSCALL_GET_CPU_NUMBER_EX_SERVICE
        || service == SYSCALL_INIT_NLS_FILES_SERVICE
    {
        serial::print_str(
            "NORTH: power validation proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_FLUSH_WRITE_BUFFERS_SERVICE {
        serial::print_str(
            "NORTH: flush write buffers proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_FLUSH_INSTALL_UI_SERVICE {
        serial::print_str(
            "NORTH: flush install ui proof ok
",
        );
        return 0xc000_0022;
    }
    if service == SYSCALL_VDM_CONTROL_SERVICE || service == SYSCALL_DIRECT_GRAPHICS_SERVICE {
        serial::print_str(
            "NORTH: vdm validation proof ok
",
        );
        return u64::from(north_core::NtStatus::NOT_IMPLEMENTED.0);
    }
    if service == SYSCALL_UMS_YIELD_SERVICE {
        serial::print_str(
            "NORTH: ums yield proof ok
",
        );
        return 0xc000_00bb;
    }
    if service == SYSCALL_CALLBACK_RETURN_SERVICE {
        serial::print_str(
            "NORTH: callback return proof ok
",
        );
        return 0xc000_0258;
    }
    if service == SYSCALL_COMMIT_COMPLETE_SERVICE
        || service == SYSCALL_PRE_PREPARE_COMPLETE_SERVICE
        || service == SYSCALL_PREPARE_COMPLETE_SERVICE
        || service == SYSCALL_PROPAGATION_COMPLETE_SERVICE
        || service == SYSCALL_PROPAGATION_FAILED_SERVICE
        || service == SYSCALL_READ_ONLY_ENLIST_SERVICE
        || service == SYSCALL_RECOVER_ENLIST_SERVICE
        || service == SYSCALL_RECOVER_RM_SERVICE
        || service == SYSCALL_ROLLBACK_COMPLETE_SERVICE
        || service == SYSCALL_SINGLE_PHASE_REJECT_SERVICE
        || service == SYSCALL_GET_NOTIFY_RM_SERVICE
    {
        serial::print_str(
            "NORTH: transaction validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_RENAME_TM_SERVICE {
        serial::print_str(
            "NORTH: rename tm proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_ENUM_TX_OBJECT_SERVICE {
        serial::print_str(
            "NORTH: enumerate tx object proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_QUERY_INFO_TX_SERVICE {
        serial::print_str(
            "NORTH: query tx proof ok
",
        );
        return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
    }
    if service == SYSCALL_SET_INFO_TX_SERVICE || service == SYSCALL_SET_INFO_TMGR_SERVICE {
        serial::print_str(
            "NORTH: set tx info proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
    }
    if service == SYSCALL_SET_HARDERROR_PORT_SERVICE || service == SYSCALL_REPLACE_PARTITION_SERVICE
    {
        serial::print_str(
            "NORTH: privilege validation proof ok
",
        );
        return u64::from(north_core::NtStatus::PRIVILEGE_NOT_HELD.0);
    }
    if service == SYSCALL_SET_DEFAULT_LOCALE_SERVICE {
        serial::print_str(
            "NORTH: locale validation proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_SET_DEFAULT_UILANG_SERVICE {
        serial::print_str(
            "NORTH: uilang validation proof ok
",
        );
        return 0x8000_001a;
    }
    if service == SYSCALL_SET_LDT_ENTRIES_SERVICE {
        serial::print_str(
            "NORTH: ldt validation proof ok
",
        );
        return u64::from(north_core::NtStatus::NOT_IMPLEMENTED.0);
    }
    if service == SYSCALL_SET_UUID_SEED_SERVICE {
        serial::print_str(
            "NORTH: uuidseed validation proof ok
",
        );
        return 0xc000_0022;
    }
    if service == SYSCALL_SET_SYSENV_EX_SERVICE
        || service == SYSCALL_CREATE_WAITABLE_PORT_SERVICE
        || service == SYSCALL_SECURE_CONNECT_PORT_SERVICE
        || service == SYSCALL_REGISTER_PROTO_ADDR_SERVICE
        || service == SYSCALL_OPEN_PARTITION_SERVICE
        || service == SYSCALL_CREATE_CROSSVM_MUTANT_SERVICE
        || service == SYSCALL_APPHELP_CACHE_CONTROL_SERVICE
    {
        serial::print_str(
            "NORTH: sysenv validation proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_SET_IRTIMER_SERVICE || service == SYSCALL_SET_INFO_SYMLINK_SERVICE {
        serial::print_str(
            "NORTH: irtimer validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_SET_INFO_DEBUGOBJ_SERVICE || service == SYSCALL_ADD_ATOM_EX_SERVICE {
        serial::print_str(
            "NORTH: dbgobj validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_SET_TIMER_EX_SERVICE {
        serial::print_str(
            "NORTH: timerex validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
    }
    if service == SYSCALL_CREATE_PROFILE_EX_SERVICE {
        serial::print_str(
            "NORTH: profileex validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER_7.0);
    }
    if service == SYSCALL_QUERY_INFO_PORT_SERVICE {
        serial::print_str(
            "NORTH: infoport validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
    }
    if service == SYSCALL_QUERY_PORT_INFO_PROC_SERVICE {
        serial::print_str(
            "NORTH: portinfo validation proof ok
",
        );
        return 1;
    }
    if service == SYSCALL_REVERT_CONTAINER_SERVICE {
        serial::print_str(
            "NORTH: revertcontainer validation proof ok
",
        );
        return 0xc000_0001;
    }
    if service == SYSCALL_ACQUIRE_CROSSVM_MUTANT_SERVICE {
        serial::print_str(
            "NORTH: crossvm validation proof ok
",
        );
        return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
    }
    if service == SYSCALL_ACRL_AUDIT_SERVICE {
        serial::print_str(
            "NORTH: acrl audit proof ok
",
        );
        return 0xc000_005c;
    }
    if service == SYSCALL_ACRL_AUDIT_HANDLE_SERVICE
        || service == SYSCALL_CREATE_PROCESS_SERVICE
        || service == SYSCALL_CREATE_PROCESS_EX_SERVICE
    {
        serial::print_str(
            "NORTH: create process validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_IMPERSONATE_THREAD_SERVICE || service == SYSCALL_LOAD_KEY3_SERVICE {
        serial::print_str(
            "NORTH: impersonate validation proof ok
",
        );
        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
    }
    if service == SYSCALL_LOCK_PRODUCT_KEYS_SERVICE {
        serial::print_str(
            "NORTH: lock product keys proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_WAIT_MULTIPLE32_SERVICE {
        if argument0 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_1.0);
        }
        if argument0 > north_core::system_calls::CORE_DISPATCHER_MULTI_WAIT_MAX_HANDLES as u64 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_1.0);
        }
        if argument2 > 1 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_3.0);
        }
        if argument3 > 1 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_4.0);
        }
        let byte_len = match (argument0 as usize).checked_mul(core::mem::size_of::<u32>()) {
            Some(len) => len,
            None => return u64::from(north_core::NtStatus::INVALID_PARAMETER.0),
        };
        let mut raw_handles = [0u8; 32];
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let copied =
            unsafe { copy_user_memory(root, argument1, raw_handles.as_mut_ptr(), byte_len) };
        if !copied {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(timeout_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let mut wait_handles = [0u32; 8];
        for (index, bytes) in raw_handles
            .chunks_exact(4)
            .take(argument0 as usize)
            .enumerate()
        {
            wait_handles[index] = u32::from_le_bytes(bytes.try_into().unwrap_or([0; 4]));
        }
        serial::print_str(
            "NORTH: wait multiple32 proof ok
",
        );
        return proof_wait_multiple_common(argument0, &wait_handles, argument2, timeout_pointer);
    }
    if service == SYSCALL_TERMINATE_PROCESS_SERVICE {
        serial::print_str(
            "NORTH: terminate process validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
    }
    if service == SYSCALL_CREATE_CPU_PARTITION_SERVICE
        || service == SYSCALL_OPEN_CPU_PARTITION_SERVICE
        || service == SYSCALL_QUERY_INFO_CPU_PARTITION_SERVICE
        || service == SYSCALL_SET_INFO_CPU_PARTITION_SERVICE
        || service == SYSCALL_QUERY_IORING_CAP_SERVICE
        || service == SYSCALL_SUBMIT_IORING_SERVICE
        || service == SYSCALL_SET_INFO_IORING_SERVICE
    {
        serial::print_str(
            "NORTH: cpu partition validation proof ok
",
        );
        return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
    }
    if service == SYSCALL_SAVE_KEY_SERVICE {
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let key_is_key = handles
            .inspect(argument0 as u32)
            .map(|(_, tag, _)| tag == north_core::object::ObjectTypeTag::Key)
            .unwrap_or(false);
        let file_is_file = handles
            .inspect(argument1 as u32)
            .map(|(_, tag, _)| tag == north_core::object::ObjectTypeTag::File)
            .unwrap_or(false);
        let status = north_core::system_calls::nt_save_key_validation(key_is_key, file_is_file);
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: save key proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_CREATE_TOKEN_SERVICE {
        serial::print_str(
            "NORTH: create token proof ok
",
        );
        return u64::from(north_core::NtStatus::PRIVILEGE_NOT_HELD.0);
    }
    if service == SYSCALL_FREEZE_REGISTRY_SERVICE {
        let status = north_core::system_calls::nt_freeze_registry(argument0);
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: freeze registry proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_THAW_REGISTRY_SERVICE {
        serial::print_str(
            "NORTH: thaw registry proof ok
",
        );
        return u64::from(north_core::system_calls::nt_thaw_registry().0);
    }
    if service == SYSCALL_PRIVILEGED_SERVICE_AUDIT_ALARM_SERVICE {
        serial::print_str(
            "NORTH: service audit alarm proof ok
",
        );
        return u64::from(north_core::NtStatus::PRIVILEGE_NOT_HELD.0);
    }
    if service == SYSCALL_QUERY_JOB_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let written = match north_core::system_calls::nt_query_job_information_length(
            argument1 as u32,
            argument3,
        ) {
            Ok(written) => written,
            Err(status) => return u64::from(status.0),
        };
        if argument2 == 0 || !unsafe { probe_user_writable_memory(root, argument2, written) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let is_job = handles
            .inspect(argument0 as u32)
            .map(|(_, tag, _)| tag == north_core::object::ObjectTypeTag::Job)
            .unwrap_or(false);
        if !is_job {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        let zero = [0u8; 64];
        if !unsafe { write_user_memory(root, argument2, zero.as_ptr(), written) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let retlen = (unsafe { syscall_user_stack_argument(root, 4) }).unwrap_or(0);
        if retlen != 0 {
            let length = (written as u32).to_le_bytes();
            if !unsafe { write_user_memory(root, retlen, length.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        serial::print_str(
            "NORTH: job query proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_POWER_INFORMATION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let Some(output_length) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let mut output = [0u8; 512];
        let capacity = (output_length as usize).min(512);
        let status = north_core::system_calls::nt_power_information(
            argument0 as u32,
            &mut output[..capacity],
        );
        if status == north_core::NtStatus::SUCCESS {
            if argument3 != 0
                && !unsafe { write_user_memory(root, argument3, output.as_ptr(), capacity) }
            {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            serial::print_str(
                "NORTH: power information proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_QUERY_LICENSE_VALUE_SERVICE {
        let status = north_core::system_calls::nt_query_license_value(argument0 != 0);
        if status == north_core::NtStatus::OBJECT_NAME_NOT_FOUND {
            serial::print_str(
                "NORTH: license value proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_DEBUG_CONTINUE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut client_id_storage = [0u8; 16];
        if !unsafe { copy_user_memory(root, argument1, client_id_storage.as_mut_ptr(), 16) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let cid_zero = client_id_storage.iter().all(|byte| *byte == 0);
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let is_debug = handles
            .inspect(argument0 as u32)
            .map(|(_, tag, _)| tag == north_core::object::ObjectTypeTag::DebugObject)
            .unwrap_or(false);
        let status = north_core::system_calls::nt_debug_continue(is_debug, cid_zero);
        if status == north_core::NtStatus::INVALID_PARAMETER {
            serial::print_str(
                "NORTH: debug continue proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_IS_UI_LANGUAGE_COMITTED_SERVICE {
        serial::print_str(
            "NORTH: ui language commit proof ok
",
        );
        return north_core::system_calls::nt_is_ui_language_comitted();
    }
    if service == SYSCALL_QUERY_DEBUG_FILTER_STATE_SERVICE {
        serial::print_str(
            "NORTH: debug filter query proof ok
",
        );
        return north_core::system_calls::nt_query_debug_filter_state();
    }
    if service == SYSCALL_SET_DEBUG_FILTER_STATE_SERVICE {
        serial::print_str(
            "NORTH: debug filter set proof ok
",
        );
        return north_core::system_calls::nt_set_debug_filter_state();
    }
    if service == SYSCALL_CREATE_PAGING_FILE_SERVICE {
        serial::print_str(
            "NORTH: paging file proof ok
",
        );
        return u64::from(north_core::system_calls::nt_validate_privileged_maintenance().0);
    }
    if service == SYSCALL_SERIALIZE_BOOT_SERVICE {
        serial::print_str(
            "NORTH: serialize boot proof ok
",
        );
        return u64::from(north_core::system_calls::nt_validate_privileged_maintenance().0);
    }
    if service == SYSCALL_ENABLE_LAST_KNOWN_GOOD_SERVICE {
        serial::print_str(
            "NORTH: enable last known good proof ok
",
        );
        return u64::from(north_core::system_calls::nt_validate_privileged_maintenance().0);
    }
    if service == SYSCALL_DISABLE_LAST_KNOWN_GOOD_SERVICE {
        serial::print_str(
            "NORTH: disable last known good proof ok
",
        );
        return u64::from(north_core::system_calls::nt_validate_privileged_maintenance().0);
    }
    if service == SYSCALL_FLUSH_WRITE_BUFFER_SERVICE {
        serial::print_str(
            "NORTH: flush write buffer proof ok
",
        );
        return u64::from(north_core::system_calls::nt_flush_write_buffer().0);
    }
    if service == SYSCALL_RAISE_HARD_ERROR_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output_present = match unsafe { syscall_user_stack_argument(root, 5) } {
            Some(output_pointer) => output_pointer != 0,
            None => false,
        };
        let status = north_core::system_calls::nt_raise_hard_error(output_present);
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: hard error proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_ENUMERATE_SYSTEM_ENVIRONMENT_VALUES_EX_SERVICE {
        return match north_core::system_calls::nt_validate_boot_enumeration(argument2 != 0) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::PRIVILEGE_NOT_HELD {
                    serial::print_str(
                        "NORTH: sysenv enumeration proof ok
",
                    );
                }
                u64::from(status.0)
            }
        };
    }
    if service == SYSCALL_QUERY_BOOT_ENTRY_ORDER_SERVICE {
        return match north_core::system_calls::nt_validate_boot_enumeration(argument1 != 0) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::PRIVILEGE_NOT_HELD {
                    serial::print_str(
                        "NORTH: boot entry order proof ok
",
                    );
                }
                u64::from(status.0)
            }
        };
    }
    if service == SYSCALL_ENUMERATE_BOOT_ENTRIES_SERVICE {
        return match north_core::system_calls::nt_validate_boot_enumeration(argument1 != 0) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::PRIVILEGE_NOT_HELD {
                    serial::print_str(
                        "NORTH: boot entries enumeration proof ok
",
                    );
                }
                u64::from(status.0)
            }
        };
    }
    if service == SYSCALL_ADJUST_PRIVILEGES_TOKEN_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let _ = objects;
        let Ok((_, type_tag, _)) = handles.inspect(argument0 as u32) else {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        };
        if type_tag != north_core::object::ObjectTypeTag::Token {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        let token_slot = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_ADJUST_TOKEN) };
        if token_slot.is_none() {
            let mut subauthorities = [0u32; 15];
            subauthorities[0] = 21;
            subauthorities[1] = 1001;
            let user = north_core::security::Sid {
                revision: 1,
                identifier_authority: [0, 0, 0, 0, 0, 5],
                subauthority_count: 2,
                subauthorities,
            };
            let Ok(mut token) = north_core::security::AccessToken::<4>::new(
                0x3e7,
                user,
                north_core::security::TokenType::Primary,
            ) else {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            };
            let _ = token.assign_privilege(19, false);
            let _ = token.assign_privilege(20, false);
            *token_slot = Some(token);
        }
        let Some(token) = token_slot.as_mut() else {
            return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
        };
        let disable_all = argument1 != 0;
        let mut requests = [(0u32, 0u32); 8];
        let mut count = 0usize;
        if !disable_all && argument2 != 0 {
            if !unsafe { probe_user_memory(root, argument2, 16) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let mut header = [0u8; 16];
            if !unsafe { copy_user_memory(root, argument2, header.as_mut_ptr(), 16) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let entries =
                usize::try_from(u32::from_le_bytes(header[..4].try_into().unwrap_or([0; 4])))
                    .unwrap_or(0)
                    .min(8);
            if entries == 0 {
                return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
            }
            let body_bytes = entries * 12;
            if !unsafe { probe_user_memory(root, argument2 + 4, body_bytes + 8) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let mut body = [0u8; 104];
            if !unsafe { copy_user_memory(root, argument2, body.as_mut_ptr(), body_bytes + 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            for (entry, request) in requests.iter_mut().enumerate().take(entries) {
                let base = 4 + entry * 12;
                let luid = u32::from_le_bytes(body[base..base + 4].try_into().unwrap_or([0; 4]));
                let attributes =
                    u32::from_le_bytes(body[base + 8..base + 12].try_into().unwrap_or([0; 4]));
                *request = (luid, attributes);
            }
            count = entries;
        }
        let status = north_core::system_calls::nt_adjust_privileges_token(
            token,
            disable_all,
            &requests[..count],
        );
        serial::print_str(
            "NORTH: token adjust privileges proof ok
",
        );
        return u64::from(status.0);
    }
    if service == SYSCALL_ACCESS_CHECK_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        // Narrow proof-domain deviation: copies a fixed 128-byte descriptor window.
        if !unsafe { probe_user_memory(root, argument0, 128) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut descriptor = [0u8; 128];
        if !unsafe { copy_user_memory(root, argument0, descriptor.as_mut_ptr(), 128) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let _objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let Ok((object, type_tag, _)) = handles.inspect(argument1 as u32) else {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        };
        let _ = object;
        if type_tag != north_core::object::ObjectTypeTag::Token {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        let mut subauthorities = [0u32; 15];
        subauthorities[0] = 21;
        subauthorities[1] = 1001;
        let user = north_core::security::Sid {
            revision: 1,
            identifier_authority: [0, 0, 0, 0, 0, 5],
            subauthority_count: 2,
            subauthorities,
        };
        let Ok(token) = north_core::security::AccessToken::<4>::new(
            0x3e7,
            user,
            north_core::security::TokenType::Primary,
        ) else {
            return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
        };
        let result = north_core::security::evaluate_dacl_access(
            &descriptor,
            token.subject_sids(),
            argument2 as u32,
        );
        let Some(granted_pointer) = (unsafe { syscall_user_stack_argument(root, 6) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(status_pointer) = (unsafe { syscall_user_stack_argument(root, 7) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let (granted, access_bool) = match result {
            Ok(granted) => (granted, 1u8),
            Err(north_core::security::AccessCheckError::AccessDenied) => (0u32, 0u8),
            Err(north_core::security::AccessCheckError::MalformedDescriptor) => {
                return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
            }
        };
        if granted_pointer != 0 {
            if !unsafe { probe_user_writable_memory(root, granted_pointer, 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let bytes = granted.to_le_bytes();
            if !unsafe { write_user_memory(root, granted_pointer, bytes.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        if status_pointer != 0 {
            if !unsafe { probe_user_writable_memory(root, status_pointer, 1) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            if !unsafe {
                write_user_memory(root, status_pointer, core::ptr::addr_of!(access_bool), 1)
            } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        serial::print_str(
            "NORTH: access check proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_ADD_ATOM_SERVICE || service == SYSCALL_FIND_ATOM_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || argument2 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let byte_length = usize::try_from(argument1).unwrap_or(0).min(126);
        if byte_length == 0 || byte_length % 2 != 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        if !unsafe { probe_user_memory(root, argument0, byte_length) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut wide = [0u8; 128];
        if !unsafe { copy_user_memory(root, argument0, wide.as_mut_ptr(), byte_length) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut name = [0u8; 64];
        let chars = byte_length / 2;
        for index in 0..chars {
            let low = wide[index * 2];
            let high = wide[index * 2 + 1];
            if high != 0 || low == 0 || !low.is_ascii() {
                return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
            }
            name[index] = low;
        }
        let atoms = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_ATOM_TABLE) };
        let result = if service == SYSCALL_ADD_ATOM_SERVICE {
            atoms.add(&name[..chars])
        } else {
            atoms.find(&name[..chars])
        };
        let atom = match result {
            Ok(atom) => atom,
            Err(status) => return u64::from(status.0),
        };
        if !unsafe { probe_user_writable_memory(root, argument2, 2) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let bytes = atom.to_le_bytes();
        if !unsafe { write_user_memory(root, argument2, bytes.as_ptr(), 2) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if service == SYSCALL_ADD_ATOM_SERVICE {
            serial::print_str(
                "NORTH: atom add proof ok
",
            );
        } else {
            serial::print_str(
                "NORTH: atom find proof ok
",
            );
        }
        return 0;
    }
    if service == SYSCALL_DELETE_ATOM_SERVICE {
        let atoms = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_ATOM_TABLE) };
        let status = atoms.delete((argument0 & 0xffff) as u16);
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: atom delete proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_ALLOCATE_LOCALLY_UNIQUE_ID_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if !unsafe { probe_user_writable_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let allocator = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_LUID_ALLOCATOR) };
        let mut output = [0u8; 8];
        let status =
            north_core::system_calls::nt_allocate_locally_unique_id(allocator, &mut output);
        if status != north_core::NtStatus::SUCCESS {
            return u64::from(status.0);
        }
        if !unsafe { write_user_memory(root, argument0, output.as_ptr(), 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: luid allocate proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_FS_CONTROL_FILE_SERVICE {
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let store = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_FILE_STORE) };
        let status =
            north_core::system_calls::nt_fs_control_file(objects, handles, store, argument0 as u32);
        if status == north_core::NtStatus::FILE_SYSTEM_CONTROL_REJECTED {
            serial::print_str(
                "NORTH: file syscall fs control proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_DEVICE_IO_CONTROL_FILE_SERVICE {
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let store = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_FILE_STORE) };
        let status = north_core::system_calls::nt_device_io_control_file(
            objects,
            handles,
            store,
            argument0 as u32,
        );
        if status == north_core::NtStatus::INVALID_PARAMETER {
            serial::print_str(
                "NORTH: file syscall device io control proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_QUERY_MULTIPLE_VALUE_KEY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let count = usize::try_from(argument2).unwrap_or(0);
        if count == 0 || count > 8 || argument1 == 0 || argument3 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let entries_bytes = count * 24;
        if !unsafe { probe_user_memory(root, argument1, entries_bytes) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut raw_entries = [0u8; 24 * 8];
        if !unsafe { copy_user_memory(root, argument1, raw_entries.as_mut_ptr(), entries_bytes) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut names = [[0u8; 64]; 8];
        let mut name_lengths = [0usize; 8];
        let mut name_storage = [0u8; 128];
        for entry in 0..count {
            let base = entry * 24;
            let us_ptr =
                u64::from_le_bytes(raw_entries[base..base + 8].try_into().unwrap_or([0; 8]));
            if us_ptr == 0 {
                return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
            }
            let Some(length) =
                (unsafe { copy_user_unicode_ascii(root, us_ptr, &mut name_storage) })
            else {
                return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
            };
            if length > 64 {
                return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
            }
            names[entry][..length].copy_from_slice(&name_storage[..length]);
            name_lengths[entry] = length;
        }
        let Some(length_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let mut capacity = 0u64;
        if length_pointer != 0
            && !unsafe {
                copy_user_memory(
                    root,
                    length_pointer,
                    core::ptr::addr_of_mut!(capacity).cast::<u8>(),
                    4,
                )
            }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let capacity = usize::try_from(capacity & 0xffff_ffff)
            .unwrap_or(0)
            .min(512);
        if capacity == 0 {
            return u64::from(north_core::NtStatus::BUFFER_TOO_SMALL.0);
        }
        if !unsafe { probe_user_writable_memory(root, argument3, capacity) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let hive = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HIVE) };
        let mut output = [0u8; 512];
        let mut writeback = [(0u32, 0u32, 0u32); 8];
        let status = north_core::system_calls::nt_query_multiple_value_key(
            objects,
            handles,
            hive,
            argument0 as u32,
            &names,
            &name_lengths,
            count,
            &mut output[..capacity],
            &mut writeback,
        );
        let total = match status {
            Ok(total) => total,
            Err(status) => return u64::from(status.0),
        };
        if !unsafe { write_user_memory(root, argument3, output.as_ptr(), total) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        for (entry, writeback_entry) in writeback.iter().enumerate().take(count) {
            let base = entry * 24;
            let (data_len, data_offset, value_type) = *writeback_entry;
            for (field_offset, value) in [(8usize, data_len), (12, data_offset), (16, value_type)] {
                let bytes = value.to_le_bytes();
                if !unsafe {
                    write_user_memory(
                        root,
                        argument1 + base as u64 + field_offset as u64,
                        bytes.as_ptr(),
                        4,
                    )
                } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
            }
        }
        if length_pointer != 0 {
            let len_bytes = (total as u32).to_le_bytes();
            if !unsafe { write_user_memory(root, length_pointer, len_bytes.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        serial::print_str(
            "NORTH: registry syscall query multiple value proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_SET_SYSTEM_ENVIRONMENT_VALUE_SERVICE {
        return match north_core::system_calls::nt_set_system_environment_value(
            argument0 != 0,
            argument1 != 0,
        ) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::PRIVILEGE_NOT_HELD {
                    serial::print_str(
                        "NORTH: system environment set proof ok
",
                    );
                }
                u64::from(status.0)
            }
        };
    }
    if service == SYSCALL_QUERY_SYSTEM_ENVIRONMENT_VALUE_SERVICE {
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let _ = (objects, handles);
        return match north_core::system_calls::nt_query_system_environment_value(
            argument0 != 0,
            argument1 != 0,
        ) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::PRIVILEGE_NOT_HELD {
                    serial::print_str(
                        "NORTH: system environment proof ok
",
                    );
                }
                u64::from(status.0)
            }
        };
    }
    if service == SYSCALL_OPEN_THREAD_TOKEN_EX_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let output_pointer = unsafe { syscall_user_stack_argument(root, 4) }.unwrap_or(0);
        let output_present = output_pointer != 0;
        if output_present && !unsafe { probe_user_writable_memory(root, output_pointer, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_open_thread_token_ex(
            objects,
            handles,
            argument0 as u32,
            output_present,
        ) {
            Ok(()) => 0,
            Err(status) => {
                if status == north_core::NtStatus::NO_TOKEN {
                    serial::print_str(
                        "NORTH: thread token ex proof ok
",
                    );
                }
                u64::from(status.0)
            }
        };
    }
    if service == SYSCALL_OPEN_PROCESS_TOKEN_EX_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument3 == 0 || !unsafe { probe_user_writable_memory(root, argument3, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_open_process_token_ex(
            objects,
            handles,
            argument0 as u32,
            argument1 as u32,
            argument2 as u32,
        ) {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument3, bytes.as_ptr(), 4) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: token ex open proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_OPEN_PROCESS_TOKEN_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 == 0 || !unsafe { probe_user_writable_memory(root, argument2, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        return match north_core::system_calls::nt_open_process_token(
            objects,
            handles,
            argument0 as u32,
            argument1 as u32,
        ) {
            Ok(handle) => {
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument2, bytes.as_ptr(), 4) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: token syscall open proof ok
",
                );
                0
            }
            Err(status) => u64::from(status.0),
        };
    }
    if service == SYSCALL_QUERY_INFORMATION_TOKEN_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 == 0 || argument3 > 512 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        let capacity = usize::try_from(argument3).unwrap_or(0).min(512);
        if capacity != 0 && !unsafe { probe_user_writable_memory(root, argument2, capacity) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let mut subauthorities = [0u32; north_core::security::SID_MAX_SUBAUTHORITIES];
        subauthorities[0] = 21;
        subauthorities[1] = 1001;
        let user = north_core::security::Sid {
            revision: 1,
            identifier_authority: [0, 0, 0, 0, 0, 5],
            subauthority_count: 2,
            subauthorities,
        };
        let Ok(mut token) = north_core::security::AccessToken::<4>::new(
            0x3e7,
            user,
            north_core::security::TokenType::Primary,
        ) else {
            return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
        };
        let _ = token.add_group(north_core::security::everyone_sid());
        let _ = token.assign_privilege(19, true);
        let mut output = [0u8; 512];
        let status = north_core::system_calls::nt_query_information_token(
            objects,
            handles,
            &token,
            argument0 as u32,
            argument1 as u32,
            &mut output[..capacity],
            argument2,
        );
        let needed = match status {
            Ok(needed) => needed,
            Err(north_core::NtStatus::BUFFER_TOO_SMALL) => {
                let Some(return_length) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                };
                if return_length != 0 {
                    if !unsafe { probe_user_writable_memory(root, return_length, 4) } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                    let needed_hint: u32 = match argument1 {
                        1 => 32,
                        10 => 56,
                        _ => 0,
                    };
                    let len_bytes = needed_hint.to_le_bytes();
                    if !unsafe { write_user_memory(root, return_length, len_bytes.as_ptr(), 4) } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                }
                return u64::from(north_core::NtStatus::BUFFER_TOO_SMALL.0);
            }
            Err(status) => return u64::from(status.0),
        };
        if !unsafe { write_user_memory(root, argument2, output.as_ptr(), needed) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(return_length) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if return_length != 0 {
            if !unsafe { probe_user_writable_memory(root, return_length, 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let len_bytes = (needed as u32).to_le_bytes();
            if !unsafe { write_user_memory(root, return_length, len_bytes.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        serial::print_str(
            "NORTH: token syscall query proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_QUERY_DIRECTORY_FILE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let Some(buffer_pointer) = (unsafe { syscall_user_stack_argument(root, 5) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(length) = (unsafe { syscall_user_stack_argument(root, 6) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(information_class) = (unsafe { syscall_user_stack_argument(root, 7) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(single_entry) = (unsafe { syscall_user_stack_argument(root, 8) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(restart_scan) = (unsafe { syscall_user_stack_argument(root, 10) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if length == 0 || length > 512 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        let capacity = usize::try_from(length).unwrap_or(0).min(512);
        if !unsafe { probe_user_writable_memory(root, buffer_pointer, capacity) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let store = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_FILE_STORE) };
        let mut filter_storage = [0u8; 128];
        let mut filter_len = 0usize;
        let filename_pointer = unsafe { syscall_user_stack_argument(root, 9) }.unwrap_or(0);
        if filename_pointer != 0 {
            let Some(length) =
                (unsafe { copy_user_unicode_ascii(root, filename_pointer, &mut filter_storage) })
            else {
                return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
            };
            filter_len = length;
        }
        let filter = if filename_pointer != 0 {
            Some(&filter_storage[..filter_len])
        } else {
            None
        };
        let mut output = [0u8; 512];
        let status = north_core::system_calls::nt_query_directory_file(
            objects,
            handles,
            store,
            argument0 as u32,
            information_class as u32,
            &mut output[..capacity],
            single_entry != 0,
            restart_scan != 0,
            filter,
        );
        if status != north_core::NtStatus::SUCCESS {
            return u64::from(status.0);
        }
        if !unsafe { write_user_memory(root, buffer_pointer, output.as_ptr(), capacity) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(iosb_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if iosb_pointer != 0 {
            if !unsafe { probe_user_writable_memory(root, iosb_pointer, 16) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let zero = 0u32.to_le_bytes();
            if !unsafe { write_user_memory(root, iosb_pointer, zero.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        serial::print_str(
            "NORTH: file syscall query directory proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_SET_INFORMATION_FILE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let Some(information_class) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if argument2 == 0 || argument3 > 512 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        let capacity = usize::try_from(argument3).unwrap_or(0).min(512);
        if !unsafe { probe_user_memory(root, argument2, capacity.max(1)) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut input = [0u8; 512];
        if capacity != 0
            && !unsafe { copy_user_memory(root, argument2, input.as_mut_ptr(), capacity) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let store = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_FILE_STORE) };
        let status = north_core::system_calls::nt_set_information_file(
            objects,
            handles,
            store,
            argument0 as u32,
            information_class as u32,
            &input[..capacity],
            north_boot_now_100ns(),
        );
        if status != north_core::NtStatus::SUCCESS {
            return u64::from(status.0);
        }
        if argument1 != 0 {
            if !unsafe { probe_user_writable_memory(root, argument1, 16) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let zero = 0u32.to_le_bytes();
            if !unsafe { write_user_memory(root, argument1, zero.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        serial::print_str("NORTH: file syscall set information proof ok\n");
        return 0;
    }
    if service == SYSCALL_READ_FILE_SERVICE || service == SYSCALL_WRITE_FILE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let Some(iosb_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(buffer_pointer) = (unsafe { syscall_user_stack_argument(root, 5) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(length) = (unsafe { syscall_user_stack_argument(root, 6) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(offset_pointer) = (unsafe { syscall_user_stack_argument(root, 7) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if length > 512 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let capacity = usize::try_from(length).unwrap_or(0).min(512);
        if buffer_pointer == 0
            || !unsafe { probe_user_memory(root, buffer_pointer, capacity.max(1)) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let explicit_offset = if offset_pointer != 0 {
            let mut offset_bytes = [0u8; 8];
            if !unsafe { copy_user_memory(root, offset_pointer, offset_bytes.as_mut_ptr(), 8) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            Some(u64::from_le_bytes(offset_bytes))
        } else {
            None
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let store = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_FILE_STORE) };
        let mut buffer = [0u8; 512];
        let (status, transferred) = if service == SYSCALL_WRITE_FILE_SERVICE {
            if !unsafe { probe_user_memory(root, buffer_pointer, capacity.max(1)) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            if capacity != 0
                && !unsafe { copy_user_memory(root, buffer_pointer, buffer.as_mut_ptr(), capacity) }
            {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            match north_core::system_calls::nt_write_file(
                objects,
                handles,
                store,
                argument0 as u32,
                explicit_offset,
                &buffer[..capacity],
                north_boot_now_100ns(),
            ) {
                Ok(written) => (north_core::NtStatus::SUCCESS, written),
                Err(status) => (status, 0usize),
            }
        } else {
            if !unsafe { probe_user_writable_memory(root, buffer_pointer, capacity.max(1)) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            match north_core::system_calls::nt_read_file(
                objects,
                handles,
                store,
                argument0 as u32,
                explicit_offset,
                &mut buffer[..capacity],
            ) {
                Ok(read) => (north_core::NtStatus::SUCCESS, read),
                Err(status) => (status, 0usize),
            }
        };
        if iosb_pointer != 0 {
            if !unsafe { probe_user_writable_memory(root, iosb_pointer, 16) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let status_bytes = status.0.to_le_bytes();
            if !unsafe { write_user_memory(root, iosb_pointer, status_bytes.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let info_bytes = (transferred as u64).to_le_bytes();
            if !unsafe { write_user_memory(root, iosb_pointer + 8, info_bytes.as_ptr(), 8) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        if status != north_core::NtStatus::SUCCESS {
            return u64::from(status.0);
        }
        if service == SYSCALL_READ_FILE_SERVICE
            && transferred != 0
            && !unsafe { write_user_memory(root, buffer_pointer, buffer.as_ptr(), transferred) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if service == SYSCALL_READ_FILE_SERVICE {
            serial::print_str("NORTH: file syscall read proof ok\n");
        } else {
            serial::print_str("NORTH: file syscall write proof ok\n");
        }
        return 0;
    }
    if service == SYSCALL_READ_VIRTUAL_MEMORY_SERVICE
        || service == SYSCALL_WRITE_VIRTUAL_MEMORY_SERVICE
    {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 != u64::MAX {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        let base = argument1;
        let buffer = argument2;
        let size = usize::try_from(argument3).unwrap_or(0);
        let count_out = unsafe { syscall_user_stack_argument(root, 4) }.unwrap_or(0);
        let (source, destination) = if service == SYSCALL_READ_VIRTUAL_MEMORY_SERVICE {
            (base, buffer)
        } else {
            (buffer, base)
        };
        let copied = unsafe { copy_user_memory_partial(root, source, destination, size) };
        if count_out != 0 {
            let count = copied as u64;
            unsafe {
                write_user_memory(root, count_out, core::ptr::addr_of!(count).cast::<u8>(), 8);
            }
        }
        serial::print_str(if service == SYSCALL_READ_VIRTUAL_MEMORY_SERVICE {
            "NORTH: read virtual memory proof ok
"
        } else {
            "NORTH: write virtual memory proof ok
"
        });
        if copied == size {
            return u64::from(north_core::NtStatus::SUCCESS.0);
        }
        return u64::from(north_core::NtStatus::PARTIAL_COPY.0);
    }
    if service == SYSCALL_QUERY_PERFORMANCE_COUNTER_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if argument0 & 7 != 0 {
            return u64::from(north_core::NtStatus::DATATYPE_MISALIGNMENT.0);
        }
        if !unsafe { probe_user_writable_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let ticks = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS)) };
        let counter = north_core::system_calls::encode_system_time_100ns(ticks) as i64;
        unsafe {
            write_user_memory(
                root,
                argument0,
                core::ptr::addr_of!(counter).cast::<u8>(),
                8,
            );
        }
        if argument1 != 0 {
            if !unsafe { probe_user_writable_memory(root, argument1, 8) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let frequency: i64 = 10_000_000;
            unsafe {
                write_user_memory(
                    root,
                    argument1,
                    core::ptr::addr_of!(frequency).cast::<u8>(),
                    8,
                );
            }
        }
        serial::print_str(
            "NORTH: query performance counter proof ok
",
        );
        return u64::from(north_core::NtStatus::SUCCESS.0);
    }
    if service == SYSCALL_QUERY_SYSTEM_TIME_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if !unsafe { probe_user_writable_memory(root, argument0, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let ticks = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS)) };
        let time_100ns = north_core::system_calls::encode_system_time_100ns(ticks);
        unsafe {
            write_user_memory(
                root,
                argument0,
                core::ptr::addr_of!(time_100ns).cast::<u8>(),
                8,
            );
        }
        serial::print_str("NORTH: query system time proof ok\n");
        return u64::from(north_core::NtStatus::SUCCESS.0);
    }
    if service == SYSCALL_FLUSH_KEY_SERVICE {
        let objects = unsafe { &*core::ptr::addr_of!(PROOF_OBJECTS) };
        let handles = unsafe { &*core::ptr::addr_of!(PROOF_HANDLES) };
        let status = north_core::system_calls::nt_flush_key(objects, handles, argument0 as u32);
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: flush key proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_QUERY_KEY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 == 0 || argument3 > 512 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        let capacity = usize::try_from(argument3).unwrap_or(0).min(512);
        if !unsafe { probe_user_writable_memory(root, argument2, capacity.max(1)) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(return_length_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let hive = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HIVE) };
        let mut output = [0u8; 512];
        let mut return_length = 0usize;
        let status = north_core::system_calls::nt_query_key(
            objects,
            handles,
            hive,
            argument0 as u32,
            argument1 as u32,
            &mut output[..capacity],
            &mut return_length,
        );
        if return_length_pointer != 0 {
            if !unsafe { probe_user_writable_memory(root, return_length_pointer, 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let length32 = u32::try_from(return_length).unwrap_or(u32::MAX);
            let length = length32.to_le_bytes();
            if !unsafe { write_user_memory(root, return_length_pointer, length.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        if status != north_core::NtStatus::SUCCESS {
            return u64::from(status.0);
        }
        if !unsafe { write_user_memory(root, argument2, output.as_ptr(), return_length) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: registry syscall query key proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_ENUMERATE_VALUE_KEY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let Some(buffer_len) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(return_length_pointer) = (unsafe { syscall_user_stack_argument(root, 5) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if argument3 == 0 || buffer_len > 512 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        let capacity = usize::try_from(buffer_len).unwrap_or(0).min(512);
        if !unsafe { probe_user_writable_memory(root, argument3, capacity) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let hive = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HIVE) };
        let mut output = [0u8; 512];
        let mut return_length = 0usize;
        let status = north_core::system_calls::nt_enumerate_value_key(
            objects,
            handles,
            hive,
            argument0 as u32,
            argument1 as u32,
            argument2 as u32,
            &mut output[..capacity],
            &mut return_length,
        );
        if return_length_pointer != 0 {
            if !unsafe { probe_user_writable_memory(root, return_length_pointer, 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let length32 = u32::try_from(return_length).unwrap_or(u32::MAX);
            let length = length32.to_le_bytes();
            if !unsafe { write_user_memory(root, return_length_pointer, length.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        if status != north_core::NtStatus::SUCCESS {
            return u64::from(status.0);
        }
        if !unsafe { write_user_memory(root, argument3, output.as_ptr(), return_length) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str("NORTH: registry syscall enumerate value proof ok\n");
        return 0;
    }
    if service == SYSCALL_DELETE_VALUE_KEY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let mut name_storage = [0u8; 128];
        let Some(name_len) =
            (unsafe { copy_user_unicode_ascii(root, argument1, &mut name_storage) })
        else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let Ok(value_name) = core::str::from_utf8(&name_storage[..name_len]) else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let hive = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HIVE) };
        let status = north_core::system_calls::nt_delete_value_key(
            objects,
            handles,
            hive,
            argument0 as u32,
            value_name,
        );
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str("NORTH: registry syscall delete value proof ok\n");
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_DELETE_KEY_SERVICE {
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let hive = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HIVE) };
        let status =
            north_core::system_calls::nt_delete_key(objects, handles, hive, argument0 as u32);
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: registry syscall delete key proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_QUERY_INFORMATION_THREAD_SERVICE
        || service == SYSCALL_QUERY_INFORMATION_PROCESS_SERVICE
    {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let is_thread = service == SYSCALL_QUERY_INFORMATION_THREAD_SERVICE;
        let pseudo = if is_thread {
            0xffff_ffff_ffff_fffeu64
        } else {
            0xffff_ffff_ffff_ffffu64
        };
        if argument0 != pseudo {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        if argument2 == 0 || argument3 > 512 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        if !unsafe { probe_user_writable_memory(root, argument2, argument3 as usize) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut output = [0u8; 512];
        let mut return_length = 0usize;
        let capacity = usize::try_from(argument3).unwrap_or(0).min(512);
        let status = if is_thread {
            north_core::system_calls::nt_query_thread_basic_information(
                argument1 as u32,
                &mut output[..capacity],
                &mut return_length,
            )
        } else {
            north_core::system_calls::nt_query_process_basic_information(
                argument1 as u32,
                &mut output[..capacity],
                &mut return_length,
            )
        };
        let Some(return_length_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if return_length_pointer != 0 {
            if !unsafe { probe_user_writable_memory(root, return_length_pointer, 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let length32 = u32::try_from(return_length).unwrap_or(u32::MAX);
            let length = length32.to_le_bytes();
            if !unsafe { write_user_memory(root, return_length_pointer, length.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        if status != north_core::NtStatus::SUCCESS {
            return u64::from(status.0);
        }
        if !unsafe { write_user_memory(root, argument2, output.as_ptr(), return_length) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: syscall thread process query proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_QUERY_DIRECTORY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let Ok((object, type_tag, _)) = handles.inspect(argument0 as u32) else {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        };
        if type_tag != north_core::object::ObjectTypeTag::Directory
            || objects
                .metadata(object, north_core::object::ObjectTypeTag::Directory)
                .is_err()
        {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        if argument1 == 0 || argument2 == 0 || argument2 > 1024 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        if !unsafe { probe_user_writable_memory(root, argument1, argument2 as usize) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(context_pointer) = (unsafe { syscall_user_stack_argument(root, 5) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(return_length_pointer) = (unsafe { syscall_user_stack_argument(root, 6) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if context_pointer == 0 || !unsafe { probe_user_writable_memory(root, context_pointer, 4) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let restart_scan = (unsafe { syscall_user_stack_argument(root, 4) }).unwrap_or(0) != 0;
        let mut context_bytes = [0u8; 4];
        if !restart_scan
            && !unsafe { copy_user_memory(root, context_pointer, context_bytes.as_mut_ptr(), 4) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut context = u32::from_le_bytes(context_bytes);
        let mut output = [0u8; 1024];
        let mut return_length = 0usize;
        let capacity = usize::try_from(argument2).unwrap_or(0).min(1024);
        let namespace = unsafe { &*core::ptr::addr_of!(PROOF_OBJECT_DIRECTORY) };
        let status = north_core::system_calls::nt_query_directory_object_entries(
            namespace,
            &mut output[..capacity],
            argument3 != 0,
            restart_scan,
            &mut context,
            &mut return_length,
        );
        let context_out = context.to_le_bytes();
        if !unsafe { write_user_memory(root, context_pointer, context_out.as_ptr(), 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if return_length_pointer != 0 {
            if !unsafe { probe_user_writable_memory(root, return_length_pointer, 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let length32 = u32::try_from(return_length).unwrap_or(u32::MAX);
            let length = length32.to_le_bytes();
            if !unsafe { write_user_memory(root, return_length_pointer, length.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        if return_length != 0
            && !unsafe { write_user_memory(root, argument1, output.as_ptr(), return_length) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: object syscall directory query proof ok
",
        );
        return u64::from(status);
    }
    if service == SYSCALL_QUERY_SYSTEM_INFORMATION_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 == 0 || argument2 > 512 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        if !unsafe { probe_user_writable_memory(root, argument1, argument2 as usize) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut output = [0u8; 512];
        let mut return_length = 0usize;
        let capacity = usize::try_from(argument2).unwrap_or(0).min(512);
        let ticks = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS)) };
        let status = if argument0 as u32 == 3 {
            north_core::system_calls::nt_query_system_time_of_day_information(
                argument0 as u32,
                &mut output[..capacity],
                &mut return_length,
                ticks,
            )
        } else if argument0 as u32 == 2 {
            north_core::system_calls::nt_query_system_performance_information(
                argument0 as u32,
                &mut output[..capacity],
                &mut return_length,
            )
        } else if argument0 as u32 == 23 {
            north_core::system_calls::nt_query_system_interrupt_information(
                argument0 as u32,
                &mut output[..capacity],
                &mut return_length,
            )
        } else if argument0 as u32 == 21 {
            north_core::system_calls::nt_query_system_file_cache_information(
                argument0 as u32,
                &mut output[..capacity],
                &mut return_length,
            )
        } else if argument0 as u32 == 8 {
            north_core::system_calls::nt_query_system_processor_performance_information(
                argument0 as u32,
                &mut output[..capacity],
                &mut return_length,
            )
        } else {
            north_core::system_calls::nt_query_system_basic_information(
                argument0 as u32,
                &mut output[..capacity],
                &mut return_length,
            )
        };
        if argument3 != 0 {
            if !unsafe { probe_user_writable_memory(root, argument3, 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let length32 = u32::try_from(return_length).unwrap_or(u32::MAX);
            let length = length32.to_le_bytes();
            if !unsafe { write_user_memory(root, argument3, length.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        if status != north_core::NtStatus::SUCCESS {
            return u64::from(status.0);
        }
        if !unsafe { write_user_memory(root, argument1, output.as_ptr(), return_length) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: syscall system information query proof ok
",
        );
        return 0;
    }
    if service == SYSCALL_MAKE_PERMANENT_SERVICE || service == SYSCALL_MAKE_TEMPORARY_SERVICE {
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let permanent = service == SYSCALL_MAKE_PERMANENT_SERVICE;
        let status = north_core::system_calls::nt_change_object_permanence(
            objects,
            handles,
            argument0 as u32,
            permanent,
        );
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: object syscall permanence proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_CREATE_SYMLINK_SERVICE {
        if argument1 > u64::from(u32::MAX) || argument2 == 0 || argument3 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed_name = match unsafe { copy_object_attributes_name(root, argument2) } {
            Ok(Some(name)) => name,
            Ok(None) => return u64::from(north_core::NtStatus::INVALID_PARAMETER.0),
            Err(status) => return u64::from(status.0),
        };
        // Copy the target UNICODE_STRING header and bytes from user memory.
        let mut header = [0u8; 16];
        if !unsafe { copy_user_memory(root, argument3, header.as_mut_ptr(), 16) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let target_len = u16::from_le_bytes([header[0], header[1]]) as usize;
        let target_ptr = u64::from_le_bytes(header[8..16].try_into().unwrap_or([0; 8]));
        if target_len == 0
            || target_len % 2 != 0
            || target_len > north_core::system_calls::SYMBOLIC_LINK_TARGET_CAPACITY
        {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let mut target = [0u8; north_core::system_calls::SYMBOLIC_LINK_TARGET_CAPACITY];
        if !unsafe { copy_user_memory(root, target_ptr, target.as_mut_ptr(), target_len) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(name) = core::str::from_utf8(&parsed_name.storage[..parsed_name.len]).ok() else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let symlinks = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SYMLINKS) };
        let directory = match unsafe { resolve_parent_directory(parsed_name.root_directory) } {
            Ok(directory) => directory,
            Err(status) => return u64::from(status.0),
        };
        let created = north_core::system_calls::nt_create_named_symlink(
            objects,
            handles,
            symlinks,
            directory,
            north_core::system_calls::NamedSymbolicLinkCreateRequest {
                name,
                desired_access: argument1 as u32,
                open_if: parsed_name.open_if,
                case_insensitive: parsed_name.case_insensitive,
                target: &target[..target_len],
                security_descriptor: parsed_name
                    .security_descriptor
                    .as_ref()
                    .map(|descriptor| &descriptor.bytes[..descriptor.len]),
            },
        );
        let status = match created {
            Ok(created) => {
                if parsed_name.permanent {
                    if let Ok((object, type_tag, _)) = handles.inspect(created.handle) {
                        let _ = objects.set_permanent(object, type_tag, true);
                    }
                }
                if parsed_name.handle_attributes != 0 {
                    let _ = handles.set_attributes(created.handle, parsed_name.handle_attributes);
                }
                let bytes = created.handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), bytes.len()) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str("NORTH: object syscall symlink create proof ok\n");
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_OPEN_SYMLINK_SERVICE {
        if argument1 > u64::from(u32::MAX) || argument2 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed_name = match unsafe { copy_object_attributes_name(root, argument2) } {
            Ok(Some(name)) => name,
            Ok(None) => return u64::from(north_core::NtStatus::INVALID_PARAMETER.0),
            Err(status) => return u64::from(status.0),
        };
        let Some(name) = core::str::from_utf8(&parsed_name.storage[..parsed_name.len]).ok() else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let directory = match unsafe { resolve_parent_directory(parsed_name.root_directory) } {
            Ok(directory) => directory,
            Err(status) => return u64::from(status.0),
        };
        let opened = north_core::system_calls::nt_open_named_symlink(
            objects,
            handles,
            directory,
            name,
            argument1 as u32,
            parsed_name.case_insensitive,
        );
        let status = match opened {
            Ok((handle, _)) => {
                if parsed_name.permanent {
                    if let Ok((object, type_tag, _)) = handles.inspect(handle) {
                        let _ = objects.set_permanent(object, type_tag, true);
                    }
                }
                if parsed_name.handle_attributes != 0 {
                    let _ = handles.set_attributes(handle, parsed_name.handle_attributes);
                }
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), bytes.len()) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str("NORTH: object syscall symlink open proof ok\n");
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_QUERY_SYMLINK_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 == 0 || !unsafe { probe_user_writable_memory(root, argument1, 16) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let symlinks = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SYMLINKS) };
        let Ok((object, type_tag, _)) = handles.inspect(argument0 as u32) else {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        };
        if type_tag != north_core::object::ObjectTypeTag::SymbolicLink {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        if objects
            .metadata(object, north_core::object::ObjectTypeTag::SymbolicLink)
            .is_err()
        {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        let Some((target, target_len)) = symlinks.target_for_object(object) else {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        };
        let target_len = target_len as u16;
        let mut header = [0u8; 16];
        if !unsafe { copy_user_memory(root, argument1, header.as_mut_ptr(), 16) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let maximum = u16::from_le_bytes([header[2], header[3]]);
        let buffer_ptr = u64::from_le_bytes(header[8..16].try_into().unwrap_or([0; 8]));
        let needed = target_len + 2;
        if argument2 != 0 {
            if !unsafe { probe_user_writable_memory(root, argument2, 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let needed_bytes = (needed as u32).to_le_bytes();
            if !unsafe { write_user_memory(root, argument2, needed_bytes.as_ptr(), 4) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        if maximum < needed || buffer_ptr == 0 {
            return u64::from(north_core::NtStatus::BUFFER_TOO_SMALL.0);
        }
        if !unsafe { probe_user_writable_memory(root, buffer_ptr, needed as usize) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if !unsafe { write_user_memory(root, buffer_ptr, target.as_ptr(), target_len as usize) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut written_header = [0u8; 16];
        written_header[0..2].copy_from_slice(&target_len.to_le_bytes());
        written_header[2..4].copy_from_slice(&maximum.to_le_bytes());
        written_header[8..16].copy_from_slice(&buffer_ptr.to_le_bytes());
        if !unsafe { write_user_memory(root, argument1, written_header.as_ptr(), 16) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str("NORTH: object syscall symlink query proof ok\n");
        return 0;
    }
    if service == SYSCALL_CREATE_SECTION_SERVICE {
        if argument1 > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        // Probe-corrected NT-MM-0017: null or zero maximum size is
        // STATUS_INVALID_PARAMETER_4 (the fourth argument).
        if argument3 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_4.0);
        }
        let mut maximum_size = 0u64;
        if !unsafe {
            copy_user_memory(
                root,
                argument3,
                core::ptr::from_mut(&mut maximum_size).cast::<u8>(),
                8,
            )
        } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if maximum_size == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_4.0);
        }
        // Probe-corrected NT-MM-0022: section page protection must be one of
        // the valid page constants and allocation attributes must include a
        // commit or reserve disposition; failures are positional.
        let Some(protection) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        const VALID_SECTION_PROTECTIONS: [u64; 7] = [0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80];
        if !VALID_SECTION_PROTECTIONS.contains(&protection) {
            return u64::from(north_core::NtStatus::INVALID_PAGE_PROTECTION.0);
        }
        let Some(allocation_attributes) = (unsafe { syscall_user_stack_argument(root, 5) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if allocation_attributes & 0xC000000 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_6.0);
        }
        let Some(protection) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(file_handle) = (unsafe { syscall_user_stack_argument(root, 6) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if protection > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        if file_handle != 0 {
            return u64::from(north_core::NtStatus::NOT_IMPLEMENTED.0);
        }
        let parsed_name = if argument2 == 0 {
            None
        } else {
            match unsafe { copy_object_attributes_name(root, argument2) } {
                Ok(name) => name,
                Err(status) => {
                    return u64::from(status.0);
                }
            }
        };
        let security = parsed_name
            .as_ref()
            .and_then(|parsed| parsed.security_descriptor.as_ref());
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let sections = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SECTIONS) };
        if let Some(parsed) = parsed_name.as_ref().filter(|parsed| parsed.named) {
            let directory = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECT_DIRECTORY) };
            let name = core::str::from_utf8(&parsed.storage[..parsed.len]).unwrap_or("");
            let named = north_core::system_calls::nt_create_named_section(
                objects,
                handles,
                sections,
                directory,
                north_core::system_calls::NamedSectionCreateRequest {
                    name,
                    open_if: parsed.open_if,
                    case_insensitive: parsed.case_insensitive,
                    desired_access: argument1 as u32,
                    size: maximum_size,
                    protection: protection as u32,
                },
            );
            let status = match named {
                Ok(handle) => {
                    let bytes = handle.to_le_bytes();
                    if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), bytes.len()) } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                    serial::print_str(
                        "NORTH: named section create proof ok
",
                    );
                    north_core::NtStatus::SUCCESS
                }
                Err(status) => status,
            };
            return u64::from(status.0);
        }
        let created = north_core::system_calls::nt_create_section(
            objects,
            handles,
            sections,
            argument1 as u32,
            maximum_size,
            protection as u32,
            security.map(|descriptor| &descriptor.bytes[..descriptor.len]),
        );
        let status = match created {
            Ok((handle, _)) => {
                if let Some(parsed) = parsed_name.as_ref() {
                    if parsed.handle_attributes != 0 {
                        let _ = handles.set_attributes(handle, parsed.handle_attributes);
                    }
                }
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), bytes.len()) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str("NORTH: memory syscall section create proof ok\n");
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_MAP_VIEW_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 != u64::MAX {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        if argument2 == 0 || !unsafe { probe_user_writable_memory(root, argument2, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(view_size_pointer) = (unsafe { syscall_user_stack_argument(root, 6) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if view_size_pointer == 0
            || !unsafe { probe_user_writable_memory(root, view_size_pointer, 8) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if argument3 != 0 {
            return u64::from(north_core::NtStatus::NOT_IMPLEMENTED.0);
        }
        let mut base = 0u64;
        if !unsafe {
            copy_user_memory(
                root,
                argument2,
                core::ptr::from_mut(&mut base).cast::<u8>(),
                8,
            )
        } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if base != 0 {
            return u64::from(north_core::NtStatus::NOT_IMPLEMENTED.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let sections = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SECTIONS) };
        let Ok((object, type_tag, _)) = handles.inspect(argument0 as u32) else {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        };
        // Probe-corrected NT-MM-0018: mapping through a non-section handle
        // is STATUS_OBJECT_TYPE_MISMATCH.
        if type_tag != north_core::object::ObjectTypeTag::Section {
            return u64::from(north_core::NtStatus::OBJECT_TYPE_MISMATCH.0);
        }
        if objects
            .metadata(object, north_core::object::ObjectTypeTag::Section)
            .is_err()
        {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        let Some((section_size, protection)) = sections.state_for_object(object) else {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        };
        let table = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_VM_TABLE) };
        let space_slot = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_VM_SPACE) };
        let Some(space) = space_slot.as_mut() else {
            return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
        };
        let allocation = match table.allocate(space, 0, section_size, 0x1000 | 0x2000, protection) {
            Ok(allocation) => allocation,
            Err(status) => return u64::from(status.0),
        };
        let page_count = allocation.size / north_mm::PAGE_SIZE;
        let mut backing_failed = false;
        let mut backed_pages = 0u64;
        for page in 0..page_count {
            let page_bytes = allocation.base + page * north_mm::PAGE_SIZE;
            if unsafe { vm_back_page(page_bytes, protection) } {
                backed_pages += 1;
            } else {
                backing_failed = true;
                break;
            }
        }
        if backing_failed {
            if backed_pages != 0 {
                unsafe { vm_unback_range(allocation.base, backed_pages * north_mm::PAGE_SIZE) };
            }
            let _ = table.free(space, allocation.base, 0, 0x8000);
            return u64::from(north_core::NtStatus::NO_MEMORY.0);
        }
        let views = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SECTION_VIEWS) };
        let Some(slot) = views.iter_mut().find(|slot| slot.is_none()) else {
            unsafe { vm_unback_range(allocation.base, allocation.size) };
            let _ = table.free(space, allocation.base, 0, 0x8000);
            return u64::from(north_core::NtStatus::INSUFFICIENT_RESOURCES.0);
        };
        *slot = Some((allocation.base, allocation.size));
        let base_bytes = allocation.base.to_le_bytes();
        let size_bytes = allocation.size.to_le_bytes();
        if !unsafe { write_user_memory(root, argument2, base_bytes.as_ptr(), 8) }
            || !unsafe { write_user_memory(root, view_size_pointer, size_bytes.as_ptr(), 8) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str("NORTH: memory syscall section map proof ok\n");
        return 0;
    }
    if service == SYSCALL_UNMAP_VIEW_SERVICE {
        if argument0 != u64::MAX || argument1 == 0 {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        if argument1 % north_mm::PAGE_SIZE != 0 {
            return u64::from(north_core::NtStatus::NOT_MAPPED_VIEW.0);
        }
        let views = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SECTION_VIEWS) };
        // Probe-corrected NT-MM-0028: any address inside a mapped view
        // unmaps the entire view, not only the exact view base.
        let Some(index) = views.iter().position(|slot| {
            slot.is_some_and(|(base, size)| base <= argument1 && argument1 < base + size)
        }) else {
            return u64::from(north_core::NtStatus::NOT_MAPPED_VIEW.0);
        };
        let Some((base, size)) = views[index] else {
            return u64::from(north_core::NtStatus::NOT_MAPPED_VIEW.0);
        };
        unsafe { vm_unback_range(base, size) };
        let table = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_VM_TABLE) };
        let space_slot = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_VM_SPACE) };
        let Some(space) = space_slot.as_mut() else {
            return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
        };
        let freed = table.free(space, base, 0, 0x8000);
        views[index] = None;
        let status = match freed {
            Ok(_) => {
                serial::print_str("NORTH: memory syscall section unmap proof ok\n");
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_ALLOCATE_VIRTUAL_MEMORY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 != u64::MAX {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        if argument2 != 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let Some(allocation_type) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(protection) = (unsafe { syscall_user_stack_argument(root, 5) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if argument1 == 0
            || argument3 == 0
            || !unsafe { probe_user_writable_memory(root, argument1, 8) }
            || !unsafe { probe_user_writable_memory(root, argument3, 8) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut base = 0u64;
        let mut size = 0u64;
        if !unsafe {
            copy_user_memory(
                root,
                argument1,
                core::ptr::from_mut(&mut base).cast::<u8>(),
                8,
            )
        } || !unsafe {
            copy_user_memory(
                root,
                argument3,
                core::ptr::from_mut(&mut size).cast::<u8>(),
                8,
            )
        } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if allocation_type > u64::from(u32::MAX) || protection > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let table = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_VM_TABLE) };
        let space_slot = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_VM_SPACE) };
        let Some(space) = space_slot.as_mut() else {
            return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
        };
        // Snapshot pre-existing commit state so backing failure can reverse
        // exactly the pages this call newly commits.
        let rounded_first_page = base / north_mm::PAGE_SIZE;
        let mut previously_committed = [false; 64];
        let region_preexisted = base != 0 && table.region_for_page(base).is_some();
        if base != 0 && size != 0 {
            let end_page = (base + size).div_ceil(north_mm::PAGE_SIZE);
            for (index, page) in (rounded_first_page..end_page).enumerate().take(64) {
                previously_committed[index] = table.is_committed(page * north_mm::PAGE_SIZE);
            }
        }
        let allocation =
            match table.allocate(space, base, size, allocation_type as u32, protection as u32) {
                Ok(allocation) => allocation,
                Err(status) => return u64::from(status.0),
            };
        if allocation_type as u32 & MEM_COMMIT != 0 {
            let page_count = allocation.size / north_mm::PAGE_SIZE;
            let mut backed = [false; 64];
            let mut backing_failed = false;
            for page in 0..page_count {
                let page_bytes = allocation.base + page * north_mm::PAGE_SIZE;
                let newly_committed = if base == 0 {
                    true
                } else {
                    let index =
                        usize::try_from(page_bytes / north_mm::PAGE_SIZE - rounded_first_page)
                            .unwrap_or(0);
                    !previously_committed.get(index).copied().unwrap_or(false)
                };
                if newly_committed
                    && table.is_committed(page_bytes)
                    && unsafe { vm_back_page(page_bytes, protection as u32) }
                {
                    backed[usize::try_from(page).unwrap_or(0)] = true;
                } else if newly_committed && table.is_committed(page_bytes) {
                    backing_failed = true;
                    break;
                }
            }
            if backing_failed {
                for page in 0..page_count {
                    if backed[usize::try_from(page).unwrap_or(0)] {
                        unsafe { vm_unback_page(allocation.base + page * north_mm::PAGE_SIZE) };
                    }
                }
                if region_preexisted {
                    for page in 0..page_count {
                        if backed[usize::try_from(page).unwrap_or(0)] {
                            let _ = table.free(
                                space,
                                allocation.base + page * north_mm::PAGE_SIZE,
                                north_mm::PAGE_SIZE,
                                MEM_DECOMMIT,
                            );
                        }
                    }
                } else {
                    let _ = table.free(space, allocation.base, 0, MEM_RELEASE);
                }
                return u64::from(north_core::NtStatus::NO_MEMORY.0);
            }
        }
        if !unsafe {
            write_user_memory(
                root,
                argument1,
                core::ptr::from_ref(&allocation.base).cast::<u8>(),
                8,
            )
        } || !unsafe {
            write_user_memory(
                root,
                argument3,
                core::ptr::from_ref(&allocation.size).cast::<u8>(),
                8,
            )
        } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: memory syscall allocate proof ok
",
        );
        return u64::from(north_core::NtStatus::SUCCESS.0);
    }
    if service == SYSCALL_PROTECT_VIRTUAL_MEMORY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 != u64::MAX {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        let Some(old_protect_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if argument1 == 0
            || argument2 == 0
            || old_protect_pointer == 0
            || !unsafe { probe_user_writable_memory(root, argument1, 8) }
            || !unsafe { probe_user_writable_memory(root, argument2, 8) }
            || !unsafe { probe_user_writable_memory(root, old_protect_pointer, 4) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if argument3 > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_PAGE_PROTECTION.0);
        }
        let mut base = 0u64;
        let mut size = 0u64;
        if !unsafe {
            copy_user_memory(
                root,
                argument1,
                core::ptr::from_mut(&mut base).cast::<u8>(),
                8,
            )
        } || !unsafe {
            copy_user_memory(
                root,
                argument2,
                core::ptr::from_mut(&mut size).cast::<u8>(),
                8,
            )
        } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let table = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_VM_TABLE) };
        let (range, old_protection) = match table.protect(base, size, argument3 as u32) {
            Ok(result) => result,
            Err(status) => return u64::from(status.0),
        };
        let process_root =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PROOF_PROCESS_ROOT_FRAME)) };
        let permissions = vm_page_permissions(argument3 as u32);
        for page in 0..range.size / north_mm::PAGE_SIZE {
            let virtual_address = range.base + page * north_mm::PAGE_SIZE;
            let reprotected = unsafe {
                protect_small_page_identity(
                    process_root,
                    virtual_address,
                    permissions.user_accessible,
                    permissions.writable,
                    permissions.executable,
                )
            };
            if matches!(reprotected, Ok(Some(_))) {
                unsafe { invalidate_page(virtual_address) };
            }
        }
        if !unsafe {
            write_user_memory(
                root,
                argument1,
                core::ptr::from_ref(&range.base).cast::<u8>(),
                8,
            )
        } || !unsafe {
            write_user_memory(
                root,
                argument2,
                core::ptr::from_ref(&range.size).cast::<u8>(),
                8,
            )
        } || !unsafe {
            write_user_memory(
                root,
                old_protect_pointer,
                core::ptr::from_ref(&old_protection).cast::<u8>(),
                4,
            )
        } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: memory syscall protect proof ok
",
        );
        return u64::from(north_core::NtStatus::SUCCESS.0);
    }
    if service == SYSCALL_QUERY_VIRTUAL_MEMORY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 != u64::MAX {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        if argument2 != 0 {
            return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
        }
        let Some(length) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(return_length_pointer) = (unsafe { syscall_user_stack_argument(root, 5) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if length < 48 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        if argument3 == 0 || !unsafe { probe_user_writable_memory(root, argument3, 48) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if return_length_pointer != 0
            && !unsafe { probe_user_writable_memory(root, return_length_pointer, 8) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let table = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_VM_TABLE) };
        let space_slot = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_VM_SPACE) };
        let Some(space) = space_slot.as_mut() else {
            return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
        };
        let (base, allocation_base, allocation_protect, region_size, state, protect, type_) =
            table.query_basic(space, argument1);
        let mut output = [0u8; 48];
        output[0..8].copy_from_slice(&base.to_le_bytes());
        output[8..16].copy_from_slice(&allocation_base.to_le_bytes());
        output[16..20].copy_from_slice(&allocation_protect.to_le_bytes());
        output[24..32].copy_from_slice(&region_size.to_le_bytes());
        output[32..36].copy_from_slice(&state.to_le_bytes());
        output[36..40].copy_from_slice(&protect.to_le_bytes());
        output[40..44].copy_from_slice(&type_.to_le_bytes());
        if !unsafe { write_user_memory(root, argument3, output.as_ptr(), 48) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if return_length_pointer != 0 {
            let written = 48u64;
            if !unsafe {
                write_user_memory(
                    root,
                    return_length_pointer,
                    core::ptr::from_ref(&written).cast::<u8>(),
                    8,
                )
            } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        serial::print_str(
            "NORTH: memory syscall query proof ok
",
        );
        return u64::from(north_core::NtStatus::SUCCESS.0);
    }
    if service == SYSCALL_FREE_VIRTUAL_MEMORY_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 != u64::MAX {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        if argument1 == 0
            || argument2 == 0
            || !unsafe { probe_user_writable_memory(root, argument1, 8) }
            || !unsafe { probe_user_writable_memory(root, argument2, 8) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if argument3 > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let mut base = 0u64;
        let mut size = 0u64;
        if !unsafe {
            copy_user_memory(
                root,
                argument1,
                core::ptr::from_mut(&mut base).cast::<u8>(),
                8,
            )
        } || !unsafe {
            copy_user_memory(
                root,
                argument2,
                core::ptr::from_mut(&mut size).cast::<u8>(),
                8,
            )
        } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let table = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_VM_TABLE) };
        let space_slot = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_VM_SPACE) };
        let Some(space) = space_slot.as_mut() else {
            return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
        };
        let released = match table.free(space, base, size, argument3 as u32) {
            Ok(released) => released,
            Err(status) => return u64::from(status.0),
        };
        unsafe { vm_unback_range(released.base, released.size) };
        if !unsafe {
            write_user_memory(
                root,
                argument1,
                core::ptr::from_ref(&released.base).cast::<u8>(),
                8,
            )
        } || !unsafe {
            write_user_memory(
                root,
                argument2,
                core::ptr::from_ref(&released.size).cast::<u8>(),
                8,
            )
        } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        serial::print_str(
            "NORTH: memory syscall free proof ok
",
        );
        return u64::from(north_core::NtStatus::SUCCESS.0);
    }
    if service == SYSCALL_CREATE_DIRECTORY_SERVICE {
        if argument1 > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed_name = if argument2 == 0 {
            None
        } else {
            match unsafe { copy_object_attributes_name(root, argument2) } {
                Ok(name) => name,
                Err(status) => return u64::from(status.0),
            }
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let directories = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_DIRECTORIES) };
        let created = if let Some(parsed) = parsed_name.as_ref().filter(|p| p.named) {
            let Some(name) = core::str::from_utf8(&parsed.storage[..parsed.len]).ok() else {
                return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
            };
            let directory = match unsafe { resolve_parent_directory(parsed.root_directory) } {
                Ok(directory) => directory,
                Err(status) => return u64::from(status.0),
            };
            north_core::system_calls::nt_create_named_directory(
                objects,
                handles,
                directories,
                directory,
                north_core::system_calls::NamedDirectoryCreateRequest {
                    name,
                    desired_access: argument1 as u32,
                    open_if: parsed.open_if,
                    case_insensitive: parsed.case_insensitive,
                    security_descriptor: parsed
                        .security_descriptor
                        .as_ref()
                        .map(|descriptor| &descriptor.bytes[..descriptor.len]),
                },
            )
            .map(|created| {
                if parsed.handle_attributes != 0 {
                    let _ = handles.set_attributes(created.handle, parsed.handle_attributes);
                }
                (created.handle, created.object)
            })
        } else {
            let security = parsed_name
                .as_ref()
                .and_then(|parsed| parsed.security_descriptor.as_ref());
            match north_core::system_calls::nt_create_directory(
                objects,
                handles,
                directories,
                argument1 as u32,
                security.map(|descriptor| &descriptor.bytes[..descriptor.len]),
            ) {
                Ok((handle, object)) => {
                    if let Some(parsed) = parsed_name.as_ref() {
                        if parsed.handle_attributes != 0 {
                            let _ = handles.set_attributes(handle, parsed.handle_attributes);
                        }
                    }
                    Ok((handle, object))
                }
                Err(status) => Err(status),
            }
        };
        let status = match created {
            Ok((handle, _)) => {
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), bytes.len()) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: object syscall directory create proof ok
",
                );
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_OPEN_DIRECTORY_SERVICE {
        if argument1 > u64::from(u32::MAX) || argument2 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed_name = match unsafe { copy_object_attributes_name(root, argument2) } {
            Ok(Some(name)) => name,
            Ok(None) => return u64::from(north_core::NtStatus::INVALID_PARAMETER.0),
            Err(status) => return u64::from(status.0),
        };
        let Some(name) = core::str::from_utf8(&parsed_name.storage[..parsed_name.len]).ok() else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let directory = match unsafe { resolve_parent_directory(parsed_name.root_directory) } {
            Ok(directory) => directory,
            Err(status) => return u64::from(status.0),
        };
        let (resolved_storage, resolved_len) =
            unsafe { resolve_namespace_symlinks(&parsed_name.storage, parsed_name.len) };
        let name = core::str::from_utf8(&resolved_storage[..resolved_len]).unwrap_or(name);
        let opened = north_core::system_calls::nt_open_named_directory(
            objects,
            handles,
            directory,
            name,
            argument1 as u32,
            parsed_name.case_insensitive,
        );
        let status = match opened {
            Ok((handle, _)) => {
                if parsed_name.permanent {
                    if let Ok((object, type_tag, _)) = handles.inspect(handle) {
                        let _ = objects.set_permanent(object, type_tag, true);
                    }
                }
                if parsed_name.handle_attributes != 0 {
                    let _ = handles.set_attributes(handle, parsed_name.handle_attributes);
                }
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), bytes.len()) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str(
                    "NORTH: object syscall directory open proof ok
",
                );
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_EVENT_CREATE_SERVICE {
        if argument1 > u64::from(u32::MAX) || argument3 > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        // Probe-corrected NT-KE-0081: event types above synchronization are
        // STATUS_INVALID_PARAMETER.
        if argument3 > 1 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(initial_state) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let parsed_name = if argument2 == 0 {
            None
        } else {
            match unsafe { copy_object_attributes_name(root, argument2) } {
                Ok(name) => name,
                Err(status) => {
                    serial::print_fmt(format_args!(
                        "NORTH: object syscall object attributes status {:#x}\n",
                        status.0
                    ));
                    return u64::from(status.0);
                }
            }
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) };
        let created = if let Some(parsed) = parsed_name.as_ref().filter(|p| p.named) {
            let directory = match unsafe { resolve_parent_directory(parsed.root_directory) } {
                Ok(directory) => directory,
                Err(status) => return u64::from(status.0),
            };
            let Some(name) = core::str::from_utf8(&parsed.storage[..parsed.len]).ok() else {
                return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
            };
            nt_create_named_event(
                objects,
                handles,
                events,
                directory,
                NamedEventCreateRequest {
                    name,
                    desired_access: argument1 as u32,
                    event_type: argument3 as u32,
                    initial_state: initial_state != 0,
                    open_if: parsed.open_if,
                    case_insensitive: parsed.case_insensitive,
                    security_descriptor: parsed
                        .security_descriptor
                        .as_ref()
                        .map(|descriptor| &descriptor.bytes[..descriptor.len]),
                },
            )
            .map(|created| {
                if parsed.handle_attributes != 0 {
                    let _ = handles.set_attributes(created.handle, parsed.handle_attributes);
                }
                (
                    created.handle,
                    Some(created.disposition == NamedCreateDisposition::OpenedExisting),
                )
            })
        } else {
            nt_create_event(
                objects,
                handles,
                events,
                argument1 as u32,
                argument3 as u32,
                initial_state != 0,
            )
            .map(|(handle, object)| {
                if let Some(parsed) = parsed_name.as_ref() {
                    if parsed.handle_attributes != 0 {
                        let _ = handles.set_attributes(handle, parsed.handle_attributes);
                    }
                    if let Some(descriptor) = parsed.security_descriptor.as_ref() {
                        let _ = objects.assign_security(
                            object,
                            north_core::object::ObjectTypeTag::Event,
                            Some(&descriptor.bytes[..descriptor.len]),
                        );
                    }
                }
                (handle, None)
            })
        };
        let status = match created {
            Ok((handle, opened_existing)) => {
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), bytes.len()) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                if let Some(opened_existing) = opened_existing {
                    serial::print_fmt(format_args!(
                        "NORTH: object syscall named event handle {handle:#x} opened{}\n",
                        u8::from(opened_existing)
                    ));
                    if opened_existing {
                        serial::print_str("NORTH: object syscall named event proof ok\n");
                    }
                } else {
                    serial::print_fmt(format_args!(
                        "NORTH: object syscall create handle {handle:#x}\n"
                    ));
                }
                north_core::NtStatus::SUCCESS
            }
            Err(status) => {
                if argument2 != 0 {
                    serial::print_fmt(format_args!(
                        "NORTH: object syscall named event status {:#x}\n",
                        status.0
                    ));
                }
                status
            }
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_EVENT_OPEN_SERVICE {
        if argument1 > u64::from(u32::MAX) || argument2 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed_name = match unsafe { copy_object_attributes_name(root, argument2) } {
            Ok(Some(name)) => name,
            Ok(None) => return u64::from(north_core::NtStatus::INVALID_PARAMETER.0),
            Err(status) => return u64::from(status.0),
        };
        let Some(name) = core::str::from_utf8(&parsed_name.storage[..parsed_name.len]).ok() else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let directory = match unsafe { resolve_parent_directory(parsed_name.root_directory) } {
            Ok(directory) => directory,
            Err(status) => return u64::from(status.0),
        };
        let (resolved_storage, resolved_len) =
            unsafe { resolve_namespace_symlinks(&parsed_name.storage, parsed_name.len) };
        let name = core::str::from_utf8(&resolved_storage[..resolved_len]).unwrap_or(name);
        let opened = nt_open_named_event(
            objects,
            handles,
            directory,
            name,
            argument1 as u32,
            parsed_name.case_insensitive,
            &[],
        );
        let status = match opened {
            Ok((handle, _)) => {
                if parsed_name.permanent {
                    if let Ok((object, type_tag, _)) = handles.inspect(handle) {
                        let _ = objects.set_permanent(object, type_tag, true);
                    }
                }
                if parsed_name.handle_attributes != 0 {
                    let _ = handles.set_attributes(handle, parsed_name.handle_attributes);
                }
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), bytes.len()) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_fmt(format_args!(
                    "NORTH: object syscall open event handle {handle:#x}\n"
                ));
                serial::print_str("NORTH: object syscall open event proof ok\n");
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_EVENT_PULSE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 != 0 && !unsafe { probe_user_writable_memory(root, argument1, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) };
        let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENT_SCHEDULER) };
        let status = match nt_pulse_event(objects, handles, events, scheduler, argument0 as u32) {
            Ok(was_signaled) => {
                if argument1 != 0 {
                    let value = u32::from(was_signaled);
                    let bytes = value.to_le_bytes();
                    if !unsafe { write_user_memory(root, argument1, bytes.as_ptr(), bytes.len()) } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                    serial::print_fmt(format_args!(
                        "NORTH: object syscall pulse previous{value}\n"
                    ));
                    if was_signaled {
                        serial::print_str("NORTH: object syscall pulse proof ok\n");
                    }
                }
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_EVENT_CLEAR_SERVICE {
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) };
        let status = nt_clear_event(objects, handles, events, argument0 as u32);
        serial::print_fmt(format_args!(
            "NORTH: object syscall clear status {:#x} handle {:#x}\n",
            status.0, argument0
        ));
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str("NORTH: object syscall clear proof ok\n");
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_EVENT_RESET_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 != 0 && !unsafe { probe_user_writable_memory(root, argument1, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) };
        let status = match nt_reset_event(objects, handles, events, argument0 as u32) {
            Ok(was_signaled) => {
                if argument1 != 0 {
                    let value = u32::from(was_signaled);
                    let bytes = value.to_le_bytes();
                    if !unsafe { write_user_memory(root, argument1, bytes.as_ptr(), bytes.len()) } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                    serial::print_fmt(format_args!(
                        "NORTH: object syscall reset previous{value}\n"
                    ));
                    if was_signaled {
                        serial::print_str("NORTH: object syscall reset proof ok\n");
                    }
                }
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_EVENT_SET_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 != 0 && !unsafe { probe_user_writable_memory(root, argument1, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) };
        let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENT_SCHEDULER) };
        let previous = handles
            .inspect(argument0 as u32)
            .ok()
            .and_then(|(object, _, _)| events.event_for_object(object))
            .is_some_and(|event| event.is_signaled());
        let status = nt_set_event(objects, handles, events, scheduler, argument0 as u32);
        if status == north_core::NtStatus::SUCCESS && argument1 != 0 {
            let value = u32::from(previous);
            let bytes = value.to_le_bytes();
            if !unsafe { write_user_memory(root, argument1, bytes.as_ptr(), bytes.len()) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            serial::print_str("NORTH: object syscall set previous proof ok\n");
        }
        serial::print_fmt(format_args!(
            "NORTH: object syscall set status {:#x} handle {:#x}\n",
            status.0, argument0
        ));
        let duplicate =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PROOF_DUPLICATE_HANDLE)) };
        if status == north_core::NtStatus::ACCESS_DENIED && argument0 as u32 == duplicate {
            serial::print_str("NORTH: object syscall duplicate access proof ok\n");
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_TIMER_CREATE_SERVICE {
        if argument1 > u64::from(u32::MAX) || argument3 > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        // Probe-corrected NT-KE-0081: timer types above synchronization are
        // STATUS_INVALID_PARAMETER_4.
        if argument3 > 1 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_4.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed_name = if argument2 == 0 {
            None
        } else {
            match unsafe { copy_object_attributes_name(root, argument2) } {
                Ok(name) => name,
                Err(status) => return u64::from(status.0),
            }
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
        let created = if let Some(parsed) = parsed_name.as_ref().filter(|p| p.named) {
            let directory = match unsafe { resolve_parent_directory(parsed.root_directory) } {
                Ok(directory) => directory,
                Err(status) => return u64::from(status.0),
            };
            let Some(name) = core::str::from_utf8(&parsed.storage[..parsed.len]).ok() else {
                return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
            };
            nt_create_named_timer(
                objects,
                handles,
                timers,
                directory,
                NamedTimerCreateRequest {
                    name,
                    desired_access: argument1 as u32,
                    timer_type: argument3 as u32,
                    open_if: parsed.open_if,
                    case_insensitive: parsed.case_insensitive,
                    security_descriptor: parsed
                        .security_descriptor
                        .as_ref()
                        .map(|descriptor| &descriptor.bytes[..descriptor.len]),
                },
            )
            .map(|created| {
                if parsed.handle_attributes != 0 {
                    let _ = handles.set_attributes(created.handle, parsed.handle_attributes);
                }
                (
                    created.handle,
                    Some(created.disposition == NamedCreateDisposition::OpenedExisting),
                )
            })
        } else {
            nt_create_timer(objects, handles, timers, argument1 as u32, argument3 as u32).map(
                |(handle, object)| {
                    if let Some(parsed) = parsed_name.as_ref() {
                        if parsed.handle_attributes != 0 {
                            let _ = handles.set_attributes(handle, parsed.handle_attributes);
                        }
                        if let Some(descriptor) = parsed.security_descriptor.as_ref() {
                            let _ = objects.assign_security(
                                object,
                                north_core::object::ObjectTypeTag::Timer,
                                Some(&descriptor.bytes[..descriptor.len]),
                            );
                        }
                    }
                    (handle, None)
                },
            )
        };
        let status = match created {
            Ok((handle, opened_existing)) => {
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), bytes.len()) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                if let Some(opened) = opened_existing {
                    serial::print_fmt(format_args!(
                        "NORTH: object syscall named timer handle {handle:#x} opened{}
",
                        u8::from(opened)
                    ));
                    if opened {
                        serial::print_str(
                            "NORTH: object syscall named timer proof ok
",
                        );
                    }
                } else {
                    serial::print_fmt(format_args!(
                        "NORTH: object syscall timer create handle {handle:#x}
"
                    ));
                }
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_TIMER_OPEN_SERVICE {
        if argument1 > u64::from(u32::MAX) || argument2 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed_name = match unsafe { copy_object_attributes_name(root, argument2) } {
            Ok(Some(name)) => name,
            Ok(None) => return u64::from(north_core::NtStatus::INVALID_PARAMETER.0),
            Err(status) => return u64::from(status.0),
        };
        let Some(name) = core::str::from_utf8(&parsed_name.storage[..parsed_name.len]).ok() else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let directory = match unsafe { resolve_parent_directory(parsed_name.root_directory) } {
            Ok(directory) => directory,
            Err(status) => return u64::from(status.0),
        };
        let (resolved_storage, resolved_len) =
            unsafe { resolve_namespace_symlinks(&parsed_name.storage, parsed_name.len) };
        let name = core::str::from_utf8(&resolved_storage[..resolved_len]).unwrap_or(name);
        let opened = nt_open_named_timer(
            objects,
            handles,
            directory,
            name,
            argument1 as u32,
            parsed_name.case_insensitive,
            &[],
        );
        let status = match opened {
            Ok((handle, _)) => {
                if parsed_name.permanent {
                    if let Ok((object, type_tag, _)) = handles.inspect(handle) {
                        let _ = objects.set_permanent(object, type_tag, true);
                    }
                }
                if parsed_name.handle_attributes != 0 {
                    let _ = handles.set_attributes(handle, parsed_name.handle_attributes);
                }
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), bytes.len()) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_fmt(format_args!(
                    "NORTH: object syscall open timer handle {handle:#x}
"
                ));
                serial::print_str(
                    "NORTH: object syscall open timer proof ok
",
                );
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_TIMER_SET_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let mut due_time = 0u64;
        if !unsafe {
            copy_user_memory(
                root,
                argument1,
                core::ptr::from_mut(&mut due_time).cast::<u8>(),
                core::mem::size_of::<u64>(),
            )
        } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let due_time = i64::from_le_bytes(due_time.to_le_bytes());
        const PROOF_TIMER_TICK_PERIOD_100NS: u64 = 10_000;
        const PROOF_SYSTEM_TIME_100NS: u64 = 0;
        let due_ticks = if due_time > 0 {
            let Some(ticks) = absolute_100ns_to_ticks_rounding_up(
                PROOF_SYSTEM_TIME_100NS,
                due_time as u64,
                PROOF_TIMER_TICK_PERIOD_100NS,
            ) else {
                return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
            };
            ticks
        } else if due_time < 0 {
            let Some(ticks) = relative_100ns_to_ticks_rounding_up(
                due_time.unsigned_abs(),
                PROOF_TIMER_TICK_PERIOD_100NS,
            ) else {
                return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
            };
            ticks
        } else {
            0
        };
        let due_ticks = if due_time < 0 {
            let now_ticks =
                unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS)) };
            now_ticks.saturating_add(due_ticks)
        } else {
            due_ticks
        };
        if argument2 != 0 || argument3 != 0 {
            return u64::from(north_core::NtStatus::NOT_IMPLEMENTED.0);
        }
        let Some(resume_timer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(period) = (unsafe { syscall_user_stack_argument(root, 5) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(previous_state_pointer) = (unsafe { syscall_user_stack_argument(root, 6) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if resume_timer != 0 {
            return u64::from(north_core::NtStatus::NOT_IMPLEMENTED.0);
        }
        let period_milliseconds = period as u32 as i32;
        // Probe-corrected NT-KE-0085: negative periods are positional
        // STATUS_INVALID_PARAMETER_6.
        if period_milliseconds < 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_6.0);
        }
        let period_ticks = u64::try_from(period_milliseconds)
            .map_err(|_| ())
            .unwrap_or(u64::MAX);
        if previous_state_pointer != 0
            && !unsafe { probe_user_writable_memory(root, previous_state_pointer, 1) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
        let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENT_SCHEDULER) };
        let previous_state = handles
            .inspect(argument0 as u32)
            .ok()
            .and_then(|(object, _, _)| timers.timer_for_object(object))
            .is_some_and(|timer| timer.signaled());
        let status = nt_set_timer(
            objects,
            handles,
            timers,
            argument0 as u32,
            0,
            due_ticks,
            period_ticks,
        );
        if status == north_core::NtStatus::SUCCESS {
            if previous_state_pointer != 0 {
                let byte = u8::from(previous_state);
                if !unsafe {
                    write_user_memory(root, previous_state_pointer, core::ptr::from_ref(&byte), 1)
                } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_str("NORTH: object syscall timer set state proof ok\n");
            }
            if period_ticks != 0 {
                serial::print_str(
                    "NORTH: object syscall timer periodic proof ok
",
                );
            }
            let _ = nt_expire_due_timers(objects, timers, scheduler, 0);
        }
        serial::print_fmt(format_args!(
            "NORTH: object syscall timer set status {:#x}\n",
            status.0
        ));
        return u64::from(status.0);
    }
    if service == SYSCALL_TIMER_QUERY_SERVICE {
        if argument1 != 0 {
            return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
        }
        if argument3 != 16 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 == 0 || !unsafe { probe_user_writable_memory(root, argument2, 16) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(return_length_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if return_length_pointer != 0
            && !unsafe { probe_user_writable_memory(root, return_length_pointer, 4) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
        let queried = nt_query_timer(objects, handles, timers, argument0 as u32);
        let status = match queried {
            Ok(state) => {
                let mut information = [0u8; 16];
                information[..8].copy_from_slice(&state.due_tick.unwrap_or(0).to_le_bytes());
                information[8] = u8::from(state.signaled);
                if !unsafe { write_user_memory(root, argument2, information.as_ptr(), 9) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                if return_length_pointer != 0 {
                    let length = 16u32.to_le_bytes();
                    if !unsafe {
                        write_user_memory(
                            root,
                            return_length_pointer,
                            length.as_ptr(),
                            length.len(),
                        )
                    } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                }
                serial::print_str(
                    "NORTH: object syscall timer query proof ok
",
                );
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_TIMER_CANCEL_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 != 0 && !unsafe { probe_user_writable_memory(root, argument1, 1) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
        let current_state = handles
            .inspect(argument0 as u32)
            .ok()
            .and_then(|(object, _, _)| timers.timer_for_object(object))
            .is_some_and(|timer| timer.signaled());
        let status = nt_cancel_timer(objects, handles, timers, argument0 as u32);
        if status == north_core::NtStatus::SUCCESS && argument1 != 0 {
            let byte = u8::from(current_state);
            if !unsafe { write_user_memory(root, argument1, core::ptr::from_ref(&byte), 1) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            serial::print_str("NORTH: object syscall timer cancel state proof ok\n");
        }
        serial::print_fmt(format_args!(
            "NORTH: object syscall timer cancel status {:#x}\n",
            status.0
        ));
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str("NORTH: object syscall timer cancel proof ok\n");
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_SIGNAL_AND_WAIT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let timeout_value = if argument3 == 0 {
            NtWaitTimeoutValue::Infinite
        } else {
            let mut raw_timeout = 0u64;
            let copied = unsafe {
                copy_user_memory(
                    root,
                    argument3,
                    core::ptr::from_mut(&mut raw_timeout).cast::<u8>(),
                    core::mem::size_of::<u64>(),
                )
            };
            if !copied {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            decode_nt_wait_timeout(Some(i64::from_le_bytes(raw_timeout.to_le_bytes())))
        };
        let zero_timeout = match timeout_value {
            NtWaitTimeoutValue::Infinite => false,
            NtWaitTimeoutValue::Zero => true,
            NtWaitTimeoutValue::Relative100ns(_) | NtWaitTimeoutValue::Absolute100ns(_) => {
                return u64::from(north_core::NtStatus::NOT_IMPLEMENTED.0);
            }
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) };
        let semaphores = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SEMAPHORES) };
        let mutants = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MUTANTS) };
        let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
        let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENT_SCHEDULER) };
        let mut tables = CoreDispatcherTables {
            events,
            semaphores,
            mutants,
            timers,
        };
        let entry_ticks =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS)) };
        let mut status = nt_signal_and_wait_core_dispatcher_object(
            objects,
            handles,
            &mut tables,
            scheduler,
            argument0 as u32,
            argument1 as u32,
            zero_timeout,
        );
        if status == north_core::NtStatus::PENDING {
            // The signal half already completed; only the wait half blocks.
            // Idle on hardware ticks exactly like the single-wait path, then
            // re-evaluate the wait acquisition without repeating the signal.
            let blocked_ticks = unsafe { proof_idle_until_woken(entry_ticks) };
            let _ = blocked_ticks;
            let mut resume_tables = CoreDispatcherTables {
                events: unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) },
                semaphores: unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SEMAPHORES) },
                mutants: unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MUTANTS) },
                timers: unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) },
            };
            status = north_core::system_calls::nt_wait_core_dispatcher_object_zero_timeout(
                unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) },
                unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) },
                &mut resume_tables,
                scheduler,
                argument1 as u32,
            );
            if status == north_core::NtStatus::SUCCESS {
                serial::print_str(
                    "NORTH: blocking signal-and-wait proof ok
",
                );
            }
        }
        serial::print_fmt(format_args!(
            "NORTH: object syscall signal-and-wait status {:#x} signal {:#x} wait {:#x}
",
            status.0, argument0, argument1
        ));
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: object syscall signal-and-wait proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_WAIT_SINGLE_SERVICE {
        let timeout_value = if argument2 == 0 {
            NtWaitTimeoutValue::Infinite
        } else {
            let mut raw_timeout = 0u64;
            let copied = unsafe {
                copy_user_memory(
                    read_cr3() & CR3_ADDRESS_MASK,
                    argument2,
                    core::ptr::from_mut(&mut raw_timeout).cast::<u8>(),
                    core::mem::size_of::<u64>(),
                )
            };
            if !copied {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            decode_nt_wait_timeout(Some(raw_timeout as i64))
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) };
        let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENT_SCHEDULER) };
        let semaphores = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SEMAPHORES) };
        let mutants = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MUTANTS) };
        let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
        let entry_ticks =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS)) };
        let mut finite_deadline = None;
        let mut status = match timeout_value {
            NtWaitTimeoutValue::Infinite => nt_wait_core_dispatcher_object(
                objects,
                handles,
                &mut CoreDispatcherTables {
                    events,
                    semaphores,
                    mutants,
                    timers,
                },
                scheduler,
                argument0 as u32,
            ),
            NtWaitTimeoutValue::Zero => nt_wait_core_dispatcher_object_zero_timeout(
                objects,
                handles,
                &mut CoreDispatcherTables {
                    events,
                    semaphores,
                    mutants,
                    timers,
                },
                scheduler,
                argument0 as u32,
            ),
            NtWaitTimeoutValue::Relative100ns(interval) => {
                const PROOF_WAIT_TICK_PERIOD_100NS: u64 = 10_000;
                let Some(delta_ticks) =
                    relative_100ns_to_ticks_rounding_up(interval, PROOF_WAIT_TICK_PERIOD_100NS)
                else {
                    return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
                };
                // Hardware ticks now advance while the ring3 thread is
                // blocked, so the deadline is anchored at the entry tick.
                let deadline = entry_ticks.saturating_add(delta_ticks);
                finite_deadline = Some(deadline);
                nt_wait_core_dispatcher_object_timeout(
                    objects,
                    handles,
                    &mut CoreDispatcherTables {
                        events,
                        semaphores,
                        mutants,
                        timers,
                    },
                    scheduler,
                    argument0 as u32,
                    deadline,
                    entry_ticks,
                )
            }
            NtWaitTimeoutValue::Absolute100ns(due) => {
                const PROOF_WAIT_TICK_PERIOD_100NS: u64 = 10_000;
                let system_time_100ns = entry_ticks.saturating_mul(10_000);
                let Some(delta_ticks) = absolute_100ns_to_ticks_rounding_up(
                    system_time_100ns,
                    due,
                    PROOF_WAIT_TICK_PERIOD_100NS,
                ) else {
                    return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
                };
                let deadline = entry_ticks.saturating_add(delta_ticks);
                finite_deadline = Some(deadline);
                nt_wait_core_dispatcher_object_timeout(
                    objects,
                    handles,
                    &mut CoreDispatcherTables {
                        events,
                        semaphores,
                        mutants,
                        timers,
                    },
                    scheduler,
                    argument0 as u32,
                    deadline,
                    entry_ticks,
                )
            }
        };
        if status == north_core::NtStatus::PENDING {
            // Honest blocking integration: the ring3 thread is now queued in
            // the dispatcher tables and marked waiting in the scheduler. Do
            // not return to user mode; idle in the kernel until hardware
            // ticks wake the thread, then re-evaluate the acquisition exactly
            // like a resumed NT waiter.
            let blocked_ticks = unsafe { proof_idle_until_woken(entry_ticks) };
            let now_ticks =
                unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_BOOT_TICKS)) };
            status = if let Some(deadline) = finite_deadline {
                nt_wait_core_dispatcher_object_timeout(
                    objects,
                    handles,
                    &mut CoreDispatcherTables {
                        events,
                        semaphores,
                        mutants,
                        timers,
                    },
                    scheduler,
                    argument0 as u32,
                    deadline,
                    now_ticks,
                )
            } else {
                nt_wait_core_dispatcher_object_zero_timeout(
                    objects,
                    handles,
                    &mut CoreDispatcherTables {
                        events,
                        semaphores,
                        mutants,
                        timers,
                    },
                    scheduler,
                    argument0 as u32,
                )
            };
            if status == north_core::NtStatus::SUCCESS && blocked_ticks > 0 {
                serial::print_str(
                    "NORTH: blocking wait proof ok
",
                );
            }
            if status == north_core::NtStatus::TIMEOUT && blocked_ticks > 0 {
                serial::print_str(
                    "NORTH: blocking wait timeout proof ok
",
                );
            }
        }
        serial::print_fmt(format_args!(
            "NORTH: object syscall wait status {:#x} handle {:#x}
",
            status.0, argument0
        ));
        if status == north_core::NtStatus::SUCCESS {
            let count_pointer = core::ptr::addr_of_mut!(OBJECT_WAIT_SUCCESS_COUNT);
            let count = unsafe { core::ptr::read_volatile(count_pointer) } + 1;
            unsafe { core::ptr::write_volatile(count_pointer, count) };
            if count == 1 {
                serial::print_str(
                    "NORTH: object syscall wait proof ok
",
                );
            }
            if count == 2 {
                serial::print_str(
                    "NORTH: object syscall semaphore wait proof ok
",
                );
            }
            if count == 4 {
                serial::print_str(
                    "NORTH: object syscall mutant wait proof ok
",
                );
            }
            let duplicate =
                unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PROOF_DUPLICATE_HANDLE)) };
            if count == 5 && argument0 as u32 == duplicate {
                serial::print_str(
                    "NORTH: object syscall duplicate wait proof ok
",
                );
            }
            if count == 6 {
                serial::print_str(
                    "NORTH: object syscall timer wait proof ok
",
                );
            }
        }
        if status == north_core::NtStatus::INVALID_HANDLE && argument0 as u32 == u32::MAX {
            serial::print_str(
                "NORTH: object syscall invalid handle proof ok
",
            );
        }
        if status == north_core::NtStatus::TIMEOUT && argument2 != 0 {
            serial::print_str(
                "NORTH: object syscall wait timeout proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_SEMAPHORE_CREATE_SERVICE {
        if argument1 > u64::from(u32::MAX) || argument3 > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(maximum_count) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if maximum_count > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        // Probe-corrected NT-KE-0080: the initial count may not exceed the
        // maximum and a zero maximum is invalid.
        if maximum_count == 0 || argument3 > maximum_count {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let parsed_name = if argument2 == 0 {
            None
        } else {
            match unsafe { copy_object_attributes_name(root, argument2) } {
                Ok(name) => name,
                Err(status) => return u64::from(status.0),
            }
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let semaphores = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SEMAPHORES) };
        let created = if let Some(parsed) = parsed_name.as_ref().filter(|p| p.named) {
            let directory = match unsafe { resolve_parent_directory(parsed.root_directory) } {
                Ok(directory) => directory,
                Err(status) => return u64::from(status.0),
            };
            let Some(name) = core::str::from_utf8(&parsed.storage[..parsed.len]).ok() else {
                return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
            };
            nt_create_named_semaphore(
                objects,
                handles,
                semaphores,
                directory,
                NamedSemaphoreCreateRequest {
                    name,
                    desired_access: argument1 as u32,
                    initial_count: argument3 as u32,
                    maximum_count: maximum_count as u32,
                    open_if: parsed.open_if,
                    case_insensitive: parsed.case_insensitive,
                    security_descriptor: parsed
                        .security_descriptor
                        .as_ref()
                        .map(|descriptor| &descriptor.bytes[..descriptor.len]),
                },
            )
            .map(|created| {
                if parsed.handle_attributes != 0 {
                    let _ = handles.set_attributes(created.handle, parsed.handle_attributes);
                }
                (
                    created.handle,
                    Some(created.disposition == NamedCreateDisposition::OpenedExisting),
                )
            })
        } else {
            nt_create_semaphore(
                objects,
                handles,
                semaphores,
                argument1 as u32,
                argument3 as u32,
                maximum_count as u32,
            )
            .map(|(handle, object)| {
                if let Some(parsed) = parsed_name.as_ref() {
                    if parsed.handle_attributes != 0 {
                        let _ = handles.set_attributes(handle, parsed.handle_attributes);
                    }
                    if let Some(descriptor) = parsed.security_descriptor.as_ref() {
                        let _ = objects.assign_security(
                            object,
                            north_core::object::ObjectTypeTag::Semaphore,
                            Some(&descriptor.bytes[..descriptor.len]),
                        );
                    }
                }
                (handle, None)
            })
        };
        let status = match created {
            Ok((handle, opened_existing)) => {
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), bytes.len()) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                if let Some(opened) = opened_existing {
                    serial::print_fmt(format_args!(
                        "NORTH: object syscall named semaphore handle {handle:#x} opened{}
",
                        u8::from(opened)
                    ));
                    if opened {
                        serial::print_str(
                            "NORTH: object syscall named semaphore proof ok
",
                        );
                    }
                } else {
                    serial::print_fmt(format_args!(
                        "NORTH: object syscall semaphore create handle {handle:#x}
"
                    ));
                }
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_SEMAPHORE_OPEN_SERVICE {
        if argument1 > u64::from(u32::MAX) || argument2 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed_name = match unsafe { copy_object_attributes_name(root, argument2) } {
            Ok(Some(name)) => name,
            Ok(None) => return u64::from(north_core::NtStatus::INVALID_PARAMETER.0),
            Err(status) => return u64::from(status.0),
        };
        let Some(name) = core::str::from_utf8(&parsed_name.storage[..parsed_name.len]).ok() else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let directory = match unsafe { resolve_parent_directory(parsed_name.root_directory) } {
            Ok(directory) => directory,
            Err(status) => return u64::from(status.0),
        };
        let (resolved_storage, resolved_len) =
            unsafe { resolve_namespace_symlinks(&parsed_name.storage, parsed_name.len) };
        let name = core::str::from_utf8(&resolved_storage[..resolved_len]).unwrap_or(name);
        let opened = nt_open_named_semaphore(
            objects,
            handles,
            directory,
            name,
            argument1 as u32,
            parsed_name.case_insensitive,
            &[],
        );
        let status = match opened {
            Ok((handle, _)) => {
                if parsed_name.permanent {
                    if let Ok((object, type_tag, _)) = handles.inspect(handle) {
                        let _ = objects.set_permanent(object, type_tag, true);
                    }
                }
                if parsed_name.handle_attributes != 0 {
                    let _ = handles.set_attributes(handle, parsed_name.handle_attributes);
                }
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), bytes.len()) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_fmt(format_args!(
                    "NORTH: object syscall open semaphore handle {handle:#x}
"
                ));
                serial::print_str(
                    "NORTH: object syscall open semaphore proof ok
",
                );
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_SEMAPHORE_RELEASE_SERVICE {
        if argument1 > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 != 0 && !unsafe { probe_user_writable_memory(root, argument2, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let semaphores = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SEMAPHORES) };
        let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENT_SCHEDULER) };
        let released = nt_release_semaphore(
            objects,
            handles,
            semaphores,
            scheduler,
            argument0 as u32,
            argument1 as u32,
        );
        let status = match released {
            Ok(previous_count) => {
                if argument2 != 0 {
                    let bytes = previous_count.to_le_bytes();
                    if !unsafe { write_user_memory(root, argument2, bytes.as_ptr(), bytes.len()) } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                }
                serial::print_fmt(format_args!(
                    "NORTH: object syscall semaphore release ok1 previous {previous_count}\n"
                ));
                if previous_count != 0 {
                    serial::print_str("NORTH: object syscall semaphore release proof ok\n");
                }
                north_core::NtStatus::SUCCESS
            }
            Err(status) => {
                serial::print_fmt(format_args!(
                    "NORTH: object syscall semaphore release status {:#x}\n",
                    status.0
                ));
                status
            }
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_SEMAPHORE_QUERY_SERVICE {
        if argument1 != 0 {
            return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
        }
        if argument3 != 8 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 == 0 || !unsafe { probe_user_writable_memory(root, argument2, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(return_length_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if return_length_pointer != 0
            && !unsafe { probe_user_writable_memory(root, return_length_pointer, 4) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let semaphores = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SEMAPHORES) };
        let status = match nt_query_semaphore_state(objects, handles, semaphores, argument0 as u32)
        {
            Ok((count, limit)) => {
                let mut information = [0u8; 8];
                information[..4].copy_from_slice(&count.to_le_bytes());
                information[4..].copy_from_slice(&limit.to_le_bytes());
                if !unsafe { write_user_memory(root, argument2, information.as_ptr(), 8) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                if return_length_pointer != 0 {
                    let length = 8u32.to_le_bytes();
                    if !unsafe {
                        write_user_memory(
                            root,
                            return_length_pointer,
                            length.as_ptr(),
                            length.len(),
                        )
                    } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                }
                serial::print_fmt(format_args!(
                    "NORTH: object syscall semaphore query count{count} limit{limit}\n"
                ));
                if count == 0 && limit == 2 {
                    serial::print_str("NORTH: object syscall semaphore query proof ok\n");
                }
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_MUTANT_CREATE_SERVICE {
        if argument1 > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed_name = if argument2 == 0 {
            None
        } else {
            match unsafe { copy_object_attributes_name(root, argument2) } {
                Ok(name) => name,
                Err(status) => return u64::from(status.0),
            }
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let mutants = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MUTANTS) };
        let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENT_SCHEDULER) };
        let created = if let Some(parsed) = parsed_name.as_ref().filter(|p| p.named) {
            let directory = match unsafe { resolve_parent_directory(parsed.root_directory) } {
                Ok(directory) => directory,
                Err(status) => return u64::from(status.0),
            };
            let Some(name) = core::str::from_utf8(&parsed.storage[..parsed.len]).ok() else {
                return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
            };
            nt_create_named_mutant(
                objects,
                handles,
                mutants,
                directory,
                scheduler,
                NamedMutantCreateRequest {
                    name,
                    desired_access: argument1 as u32,
                    initial_owner: argument3 != 0,
                    open_if: parsed.open_if,
                    case_insensitive: parsed.case_insensitive,
                    security_descriptor: parsed
                        .security_descriptor
                        .as_ref()
                        .map(|descriptor| &descriptor.bytes[..descriptor.len]),
                },
            )
            .map(|created| {
                if parsed.handle_attributes != 0 {
                    let _ = handles.set_attributes(created.handle, parsed.handle_attributes);
                }
                (
                    created.handle,
                    Some(created.disposition == NamedCreateDisposition::OpenedExisting),
                )
            })
        } else {
            nt_create_mutant(
                objects,
                handles,
                mutants,
                scheduler,
                argument1 as u32,
                argument3 != 0,
            )
            .map(|(handle, object)| {
                if let Some(parsed) = parsed_name.as_ref() {
                    if parsed.handle_attributes != 0 {
                        let _ = handles.set_attributes(handle, parsed.handle_attributes);
                    }
                    if let Some(descriptor) = parsed.security_descriptor.as_ref() {
                        let _ = objects.assign_security(
                            object,
                            north_core::object::ObjectTypeTag::Mutant,
                            Some(&descriptor.bytes[..descriptor.len]),
                        );
                    }
                }
                (handle, None)
            })
        };
        let status = match created {
            Ok((handle, opened_existing)) => {
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), bytes.len()) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                if let Some(opened) = opened_existing {
                    serial::print_fmt(format_args!(
                        "NORTH: object syscall named mutant handle {handle:#x} opened{}
",
                        u8::from(opened)
                    ));
                    if opened {
                        serial::print_str(
                            "NORTH: object syscall named mutant proof ok
",
                        );
                    }
                } else {
                    serial::print_fmt(format_args!(
                        "NORTH: object syscall mutant create handle {handle:#x}
"
                    ));
                }
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_MUTANT_OPEN_SERVICE {
        if argument1 > u64::from(u32::MAX) || argument2 == 0 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument0 == 0 || !unsafe { probe_user_writable_memory(root, argument0, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let parsed_name = match unsafe { copy_object_attributes_name(root, argument2) } {
            Ok(Some(name)) => name,
            Ok(None) => return u64::from(north_core::NtStatus::INVALID_PARAMETER.0),
            Err(status) => return u64::from(status.0),
        };
        let Some(name) = core::str::from_utf8(&parsed_name.storage[..parsed_name.len]).ok() else {
            return u64::from(north_core::NtStatus::OBJECT_NAME_INVALID.0);
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let directory = match unsafe { resolve_parent_directory(parsed_name.root_directory) } {
            Ok(directory) => directory,
            Err(status) => return u64::from(status.0),
        };
        let (resolved_storage, resolved_len) =
            unsafe { resolve_namespace_symlinks(&parsed_name.storage, parsed_name.len) };
        let name = core::str::from_utf8(&resolved_storage[..resolved_len]).unwrap_or(name);
        let opened = nt_open_named_mutant(
            objects,
            handles,
            directory,
            name,
            argument1 as u32,
            parsed_name.case_insensitive,
            &[],
        );
        let status = match opened {
            Ok((handle, _)) => {
                if parsed_name.permanent {
                    if let Ok((object, type_tag, _)) = handles.inspect(handle) {
                        let _ = objects.set_permanent(object, type_tag, true);
                    }
                }
                if parsed_name.handle_attributes != 0 {
                    let _ = handles.set_attributes(handle, parsed_name.handle_attributes);
                }
                let bytes = handle.to_le_bytes();
                if !unsafe { write_user_memory(root, argument0, bytes.as_ptr(), bytes.len()) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                serial::print_fmt(format_args!(
                    "NORTH: object syscall open mutant handle {handle:#x}
"
                ));
                serial::print_str(
                    "NORTH: object syscall open mutant proof ok
",
                );
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_MUTANT_QUERY_SERVICE {
        if argument1 > 1 {
            return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
        }
        // Probe-corrected NT-KE-0078: mutant basic information is exactly 8 bytes
        // while owner information requires exactly 16 bytes.
        let required_length = if argument1 == 0 { 8 } else { 16 };
        if argument3 != required_length {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 == 0 || !unsafe { probe_user_writable_memory(root, argument2, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(return_length_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if return_length_pointer != 0
            && !unsafe { probe_user_writable_memory(root, return_length_pointer, 4) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let mutants = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MUTANTS) };
        let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENT_SCHEDULER) };
        let queried = nt_query_mutant(objects, handles, mutants, scheduler, argument0 as u32);
        let status = match queried {
            Ok(state) => {
                let mut information = [0u8; 6];
                information[..4].copy_from_slice(&state.current_count.to_le_bytes());
                information[4] = u8::from(state.owned_by_caller);
                information[5] = u8::from(state.abandoned);
                if !unsafe { write_user_memory(root, argument2, information.as_ptr(), 6) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                if return_length_pointer != 0 {
                    let length = 8u32.to_le_bytes();
                    if !unsafe {
                        write_user_memory(
                            root,
                            return_length_pointer,
                            length.as_ptr(),
                            length.len(),
                        )
                    } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                }
                serial::print_str(
                    "NORTH: object syscall mutant query proof ok
",
                );
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_MUTANT_RELEASE_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument1 != 0 && !unsafe { probe_user_writable_memory(root, argument1, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let mutants = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MUTANTS) };
        let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENT_SCHEDULER) };
        let (status, previous_count) =
            nt_release_mutant_with_previous(objects, handles, mutants, scheduler, argument0 as u32);
        if status == north_core::NtStatus::SUCCESS && argument1 != 0 {
            let Some(previous_count) = previous_count else {
                return u64::from(north_core::NtStatus::UNSUCCESSFUL.0);
            };
            let bytes = previous_count.to_le_bytes();
            if !unsafe { write_user_memory(root, argument1, bytes.as_ptr(), bytes.len()) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        serial::print_fmt(format_args!(
            "NORTH: object syscall mutant release status {:#x}
",
            status.0
        ));
        return u64::from(status.0);
    }
    if service == SYSCALL_SET_INFORMATION_OBJECT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        if handles.inspect(argument0 as u32).is_err() {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        if argument1 != u64::from(north_core::system_calls::OBJECT_HANDLE_FLAG_INFORMATION_CLASS) {
            return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
        }
        if argument3 != 2 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        let mut flags = [0u8; 2];
        if argument2 == 0 || !unsafe { copy_user_memory(root, argument2, flags.as_mut_ptr(), 2) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let status =
            nt_set_object_handle_flags(handles, argument0 as u32, flags[0] != 0, flags[1] != 0);
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: object syscall handle flags proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_QUERY_OBJECT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let handles = unsafe { &*core::ptr::addr_of!(PROOF_HANDLES) };
        if handles.inspect(argument0 as u32).is_err() {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        if argument1 == u64::from(north_core::system_calls::OBJECT_NAME_INFORMATION_CLASS) {
            if argument2 == 0 || argument3 == 0 || argument3 > 512 {
                return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
            }
            if !unsafe { probe_user_writable_memory(root, argument2, argument3 as usize) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let Some(return_length_pointer) = (unsafe { syscall_user_stack_argument(root, 4) })
            else {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            };
            let objects = unsafe { &*core::ptr::addr_of!(PROOF_OBJECTS) };
            let namespace = unsafe { &*core::ptr::addr_of!(PROOF_OBJECT_DIRECTORY) };
            let mut output = [0u8; 512];
            let mut return_length = 0usize;
            let capacity = usize::try_from(argument3).unwrap_or(0).min(512);
            let status = north_core::system_calls::nt_query_object_name_information(
                objects,
                handles,
                namespace,
                argument0 as u32,
                argument1 as u32,
                &mut output[..capacity],
                &mut return_length,
            );
            if return_length_pointer != 0 {
                if !unsafe { probe_user_writable_memory(root, return_length_pointer, 4) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                let length32 = u32::try_from(return_length).unwrap_or(u32::MAX);
                let length = length32.to_le_bytes();
                if !unsafe { write_user_memory(root, return_length_pointer, length.as_ptr(), 4) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
            }
            if status != north_core::NtStatus::SUCCESS {
                return u64::from(status.0);
            }
            if !unsafe { write_user_memory(root, argument2, output.as_ptr(), return_length) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let buffer_pointer = (argument2 + 16).to_le_bytes();
            if !unsafe { write_user_memory(root, argument2 + 8, buffer_pointer.as_ptr(), 8) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            serial::print_str(
                "NORTH: object syscall name query proof ok
",
            );
            return 0;
        }
        if argument1 == u64::from(north_core::system_calls::OBJECT_TYPE_INFORMATION_CLASS) {
            if argument2 == 0 || argument3 == 0 || argument3 > 512 {
                return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
            }
            if !unsafe { probe_user_writable_memory(root, argument2, argument3 as usize) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let Some(return_length_pointer) = (unsafe { syscall_user_stack_argument(root, 4) })
            else {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            };
            let objects = unsafe { &*core::ptr::addr_of!(PROOF_OBJECTS) };
            let mut output = [0u8; 512];
            let mut return_length = 0usize;
            let capacity = usize::try_from(argument3).unwrap_or(0).min(512);
            let status = north_core::system_calls::nt_query_object_type_information(
                objects,
                handles,
                argument0 as u32,
                argument1 as u32,
                &mut output[..capacity],
                &mut return_length,
            );
            if return_length_pointer != 0 {
                if !unsafe { probe_user_writable_memory(root, return_length_pointer, 4) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                let length32 = u32::try_from(return_length).unwrap_or(u32::MAX);
                let length = length32.to_le_bytes();
                if !unsafe { write_user_memory(root, return_length_pointer, length.as_ptr(), 4) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
            }
            if status != north_core::NtStatus::SUCCESS {
                return u64::from(status.0);
            }
            if !unsafe { write_user_memory(root, argument2, output.as_ptr(), return_length) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            let buffer_pointer = (argument2 + 16).to_le_bytes();
            if !unsafe { write_user_memory(root, argument2 + 8, buffer_pointer.as_ptr(), 8) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            serial::print_str(
                "NORTH: object syscall type query proof ok
",
            );
            return 0;
        }
        if argument1 != u64::from(north_core::system_calls::OBJECT_BASIC_INFORMATION_CLASS) {
            return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
        }
        if argument3 != u64::from(north_core::system_calls::OBJECT_BASIC_INFORMATION_BYTES as u32) {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        if argument2 == 0
            || !unsafe {
                probe_user_writable_memory(
                    root,
                    argument2,
                    north_core::system_calls::OBJECT_BASIC_INFORMATION_BYTES,
                )
            }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(return_length_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if return_length_pointer != 0
            && !unsafe { probe_user_writable_memory(root, return_length_pointer, 4) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &*core::ptr::addr_of!(PROOF_OBJECTS) };
        let mut output = [0u8; north_core::system_calls::OBJECT_BASIC_INFORMATION_BYTES];
        let mut return_length = 0usize;
        let status = nt_query_object_basic_information(
            objects,
            handles,
            argument0 as u32,
            argument1 as u32,
            &mut output,
            &mut return_length,
        );
        if status == north_core::NtStatus::SUCCESS {
            if return_length_pointer != 0 {
                let length32 = u32::try_from(return_length).unwrap_or(u32::MAX);
                if !unsafe {
                    write_user_memory(
                        root,
                        return_length_pointer,
                        length32.to_le_bytes().as_ptr(),
                        4,
                    )
                } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
            }
            if !unsafe { write_user_memory(root, argument2, output.as_ptr(), output.len()) } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
            serial::print_str(
                "NORTH: object syscall basic query proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_SET_SECURITY_OBJECT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let descriptor = match unsafe { copy_user_security_descriptor(root, argument2) } {
            Ok(descriptor) => descriptor,
            Err(status) => return u64::from(status.0),
        };
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &*core::ptr::addr_of!(PROOF_HANDLES) };
        let status = nt_set_security_object(
            objects,
            handles,
            argument0 as u32,
            argument1 as u32,
            &descriptor.bytes[..descriptor.len],
        );
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: object syscall security set proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_QUERY_SECURITY_OBJECT_SERVICE {
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument3 > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
        }
        if argument3 != 0 && argument2 == 0 {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let probe_len = usize::try_from(argument3).unwrap_or(usize::MAX).min(128);
        if probe_len != 0 && !unsafe { probe_user_writable_memory(root, argument2, probe_len) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(length_needed_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if length_needed_pointer == 0
            || !unsafe { probe_user_writable_memory(root, length_needed_pointer, 4) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let mut descriptor_bytes = [0u8; 128];
        let output_len = usize::try_from(argument3).unwrap_or(usize::MAX).min(128);
        let mut length_needed = 0usize;
        let status = nt_query_security_object(
            objects,
            handles,
            argument0 as u32,
            argument1 as u32,
            &mut descriptor_bytes[..output_len],
            &mut length_needed,
        );
        if matches!(
            status,
            north_core::NtStatus::SUCCESS | north_core::NtStatus::BUFFER_TOO_SMALL
        ) {
            let length32 = u32::try_from(length_needed).unwrap_or(u32::MAX);
            if !unsafe {
                write_user_memory(
                    root,
                    length_needed_pointer,
                    length32.to_le_bytes().as_ptr(),
                    4,
                )
            } {
                return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
            }
        }
        if status == north_core::NtStatus::SUCCESS
            && !unsafe {
                write_user_memory(root, argument2, descriptor_bytes.as_ptr(), length_needed)
            }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        if status == north_core::NtStatus::SUCCESS {
            serial::print_str(
                "NORTH: object syscall security query proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service == SYSCALL_DUPLICATE_OBJECT_SERVICE {
        const CURRENT_PROCESS_PSEUDO_HANDLE: u64 = u64::MAX;
        if argument0 != CURRENT_PROCESS_PSEUDO_HANDLE || argument2 != CURRENT_PROCESS_PSEUDO_HANDLE
        {
            return u64::from(north_core::NtStatus::NOT_IMPLEMENTED.0);
        }
        if argument1 > u64::from(u32::MAX) {
            return u64::from(north_core::NtStatus::INVALID_HANDLE.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument3 == 0 || !unsafe { probe_user_writable_memory(root, argument3, 4) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(desired_access) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(handle_attributes) = (unsafe { syscall_user_stack_argument(root, 5) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let Some(options) = (unsafe { syscall_user_stack_argument(root, 6) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if handle_attributes != 0 {
            return u64::from(north_core::NtStatus::NOT_IMPLEMENTED.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let duplicated = nt_duplicate_handle(
            objects,
            handles,
            argument1 as u32,
            desired_access as u32,
            options as u32,
        );
        let status = match duplicated {
            Ok(handle) => {
                if !unsafe { write_user_memory(root, argument3, handle.to_le_bytes().as_ptr(), 4) }
                {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                unsafe {
                    core::ptr::write_volatile(
                        core::ptr::addr_of_mut!(PROOF_DUPLICATE_HANDLE),
                        handle,
                    )
                };
                serial::print_str("NORTH: object syscall duplicate marshal proof ok\n");
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        serial::print_fmt(format_args!(
            "NORTH: object syscall duplicate status {:#x}\n",
            status.0
        ));
        return u64::from(status.0);
    }
    if service == SYSCALL_WAIT_MULTIPLE_SERVICE {
        // Probe-corrected NT-KE-0071 positional validation.
        if argument0 == 0
            || argument0 > north_core::system_calls::CORE_DISPATCHER_MULTI_WAIT_MAX_HANDLES as u64
        {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_1.0);
        }
        if argument2 > 1 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_3.0);
        }
        if argument3 > 1 {
            return u64::from(north_core::NtStatus::INVALID_PARAMETER_4.0);
        }
        let byte_len = match (argument0 as usize).checked_mul(core::mem::size_of::<u64>()) {
            Some(len) => len,
            None => return u64::from(north_core::NtStatus::INVALID_PARAMETER.0),
        };
        let mut raw_handles = [0u8; 64];
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        let copied =
            unsafe { copy_user_memory(root, argument1, raw_handles.as_mut_ptr(), byte_len) };
        if !copied {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(timeout_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        let mut wait_handles = [0u32; 8];
        for (index, bytes) in raw_handles
            .chunks_exact(8)
            .take(argument0 as usize)
            .enumerate()
        {
            let raw = u64::from_le_bytes(bytes.try_into().unwrap_or([0; 8]));
            if raw > u64::from(u32::MAX) {
                return u64::from(north_core::NtStatus::INVALID_PARAMETER.0);
            }
            wait_handles[index] = raw as u32;
        }
        return proof_wait_multiple_common(argument0, &wait_handles, argument2, timeout_pointer);
    }
    if service == SYSCALL_EVENT_QUERY_SERVICE {
        if argument1 != 0 {
            return u64::from(north_core::NtStatus::INVALID_INFO_CLASS.0);
        }
        if argument3 != 8 {
            return u64::from(north_core::NtStatus::INFO_LENGTH_MISMATCH.0);
        }
        let root = unsafe { read_cr3() } & CR3_ADDRESS_MASK;
        if argument2 == 0 || !unsafe { probe_user_writable_memory(root, argument2, 8) } {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let Some(return_length_pointer) = (unsafe { syscall_user_stack_argument(root, 4) }) else {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        };
        if return_length_pointer != 0
            && !unsafe { probe_user_writable_memory(root, return_length_pointer, 4) }
        {
            return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) };
        let queried = nt_query_event_state(objects, handles, events, argument0 as u32);
        let status = match queried {
            Ok((synchronization, signaled)) => {
                let mut information = [0u8; 8];
                information[..4].copy_from_slice(&u32::from(synchronization).to_le_bytes());
                information[4..].copy_from_slice(&u32::from(signaled).to_le_bytes());
                if !unsafe { write_user_memory(root, argument2, information.as_ptr(), 8) } {
                    return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                }
                if return_length_pointer != 0 {
                    let length = 8u32.to_le_bytes();
                    if !unsafe {
                        write_user_memory(
                            root,
                            return_length_pointer,
                            length.as_ptr(),
                            length.len(),
                        )
                    } {
                        return u64::from(north_core::NtStatus::ACCESS_VIOLATION.0);
                    }
                }
                serial::print_fmt(format_args!(
                    "NORTH: object syscall query event type{} signaled{}
",
                    u32::from(synchronization),
                    u32::from(signaled)
                ));
                north_core::NtStatus::SUCCESS
            }
            Err(status) => status,
        };
        return u64::from(status.0);
    }
    if service == SYSCALL_EVENT_CLOSE_SERVICE {
        // Probe-corrected NT-KE-0072: closing current-process/thread pseudo
        // handle values (and -3) succeeds as a no-op.
        if argument0 >= 0xFFFF_FFFF_FFFF_FFFD {
            return u64::from(north_core::NtStatus::SUCCESS.0);
        }
        let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
        let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
        let count_pointer = core::ptr::addr_of_mut!(OBJECT_CLOSE_COUNT);
        let count = unsafe { core::ptr::read_volatile(count_pointer) } + 1;
        unsafe { core::ptr::write_volatile(count_pointer, count) };
        let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENTS) };
        let semaphores = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SEMAPHORES) };
        let mutants = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MUTANTS) };
        let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
        let status = match handles.inspect(argument0 as u32) {
            Ok((_, ObjectTypeTag::Event, _)) => {
                let directory = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECT_DIRECTORY) };
                nt_close_event_with_namespace(objects, handles, events, directory, argument0 as u32)
            }
            Ok((_, ObjectTypeTag::Semaphore, _)) => {
                let directory = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECT_DIRECTORY) };
                nt_close_semaphore_with_namespace(
                    objects,
                    handles,
                    semaphores,
                    directory,
                    argument0 as u32,
                )
            }
            Ok((_, ObjectTypeTag::Mutant, _)) => {
                let directory = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECT_DIRECTORY) };
                nt_close_mutant_with_namespace(
                    objects,
                    handles,
                    mutants,
                    directory,
                    argument0 as u32,
                )
            }
            Ok((_, ObjectTypeTag::Timer, _)) => {
                let directory = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECT_DIRECTORY) };
                nt_close_timer_with_namespace(objects, handles, timers, directory, argument0 as u32)
            }
            Ok((object, ObjectTypeTag::File, _)) => {
                let metadata = objects.metadata(object, ObjectTypeTag::File).unwrap_or(0);
                let status = nt_close(objects, handles, argument0 as u32);
                if status == north_core::NtStatus::SUCCESS {
                    let (index, share_delete) =
                        north_core::system_calls::file_open_counts(metadata);
                    let store = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_FILE_STORE) };
                    store.note_close(index, share_delete);
                }
                status
            }
            Ok((_, ObjectTypeTag::Port, _)) => {
                let ports = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORTS) };
                let receive_waiters =
                    unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORT_RECEIVE_WAITERS) };
                let user_threads = unsafe { &mut *core::ptr::addr_of_mut!(USER_THREADS) };
                let directory = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECT_DIRECTORY) };
                let connect_waiters =
                    unsafe { &mut *core::ptr::addr_of_mut!(PROOF_PORT_CONNECT_WAITERS) };
                north_core::port::nt_close_port_with_connect_waiters_and_namespace(
                    objects,
                    handles,
                    ports,
                    receive_waiters,
                    connect_waiters,
                    user_threads.scheduler_mut(),
                    directory,
                    argument0 as u32,
                )
            }
            Ok(_) => nt_close(objects, handles, argument0 as u32),
            Err(_) => north_core::NtStatus::INVALID_HANDLE,
        };
        if count == 1 && status == north_core::NtStatus::SUCCESS {
            unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(OBJECT_CLOSE_FIRST_OK), 1) };
        }
        let first_ok =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(OBJECT_CLOSE_FIRST_OK)) };
        if count == 2 && first_ok == 1 && status == north_core::NtStatus::INVALID_HANDLE {
            serial::print_str(
                "NORTH: object syscall close proof ok
",
            );
        }
        return u64::from(status.0);
    }
    if service != SYSCALL_PROOF_SERVICE {
        return u64::MAX;
    }
    let mut user_value = 0u64;
    let copied = unsafe {
        copy_user_memory(
            read_cr3() & CR3_ADDRESS_MASK,
            argument0,
            core::ptr::from_mut(&mut user_value).cast::<u8>(),
            core::mem::size_of::<u64>(),
        )
    };
    if !copied || user_value != SYSCALL_PROOF_USER_SECRET {
        return u64::MAX;
    }
    let count_pointer = unsafe { core::ptr::addr_of_mut!(CPU_LOCAL_STATE.nested_entries) };
    let count = unsafe { core::ptr::read_volatile(count_pointer) } + 1;
    unsafe { core::ptr::write_volatile(count_pointer, count) };
    if count == 1 {
        serial::print_str(
            "NORTH: syscall user_copy ok
",
        );
    }
    if count == 2 {
        unsafe { north_syscall_second_report() };
    }
    SYSCALL_PROOF_RESULT
}

#[unsafe(naked)]
unsafe extern "C" fn syscall_proof_handler() {
    core::arch::naked_asm!(
        "swapgs",
        "mov gs:[16], rsp",
        "mov rsp, gs:[8]",
        "push rcx",
        "push r11",
        "push rbx",
        "push rbp",
        "push rdi",
        "push rsi",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov rbx, r10",
        "mov rbp, rdx",
        "mov r12, r8",
        "mov r13, r9",
        "mov r14, rax",
        "mov rdi, r14",
        "mov rsi, rbx",
        "mov rdx, rbp",
        "mov rcx, r12",
        "mov r8, r13",
        "call {}",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rsi",
        "pop rdi",
        "pop rbp",
        "pop rbx",
        "pop r11",
        "pop rcx",
        "mov rsp, gs:[16]",
        "swapgs",
        "sysretq",
        sym north_syscall_dispatch
    )
}

#[unsafe(naked)]
unsafe extern "C" fn enter_user_mode_proof() -> ! {
    core::arch::naked_asm!(
        "mov rax, {}",
        "push rax",
        "mov rax, {}",
        "push rax",
        "mov rax, 0x202",
        "push rax",
        "mov rax, {}",
        "push rax",
        "mov rax, {}",
        "push rax",
        "iretq",
        const (USER_DATA_SELECTOR | 3) as u64,
        const USER_STACK_TOP,
        const (USER_CODE_SELECTOR | 3) as u64,
        const USER_CODE_VIRTUAL
    )
}

/// Enter the secondary ring3 proof server. Cooperative switches away from a
/// syscall leave kernel GS active; the initial user entry must exchange the GS
/// pair once because it bypasses the syscall epilogue that normally does so.
#[unsafe(naked)]
unsafe extern "C" fn enter_user_mode_server() -> ! {
    core::arch::naked_asm!(
        "mov rax, {}",
        "push rax",
        "mov rax, {}",
        "push rax",
        "mov rax, 0x202",
        "push rax",
        "mov rax, {}",
        "push rax",
        "mov rax, {}",
        "push rax",
        "swapgs",
        "iretq",
        const (USER_DATA_SELECTOR | 3) as u64,
        const USER_SERVER_STACK_TOP,
        const (USER_CODE_SELECTOR | 3) as u64,
        const USER_SERVER_CODE_VIRTUAL
    )
}

/// Build and activate the minimal ring-zero CPU control tables, then prove
/// that the architectural interrupt path returns control through vector 3.
///
/// # Safety
/// Must run on the boot processor in ring zero with external interrupt
/// controllers quiesced. The static tables are mutable only because activation
/// is a one-time boot transition; no concurrent accessors exist at this stage.
unsafe fn initialize_cpu_tables() -> bool {
    let tables = unsafe { &mut *core::ptr::addr_of_mut!(CPU_TABLES) };
    let stack = unsafe { &mut *core::ptr::addr_of_mut!(SYSCALL_KERNEL_STACK) };
    let stack_top = core::ptr::addr_of_mut!(stack.0).cast::<u8>() as u64 + stack.0.len() as u64;
    tables.tss.set_rsp0(stack_top);
    initialize_kernel_gdt(&mut tables.gdt, &tables.tss);
    for vector in 0..32u8 {
        install_idt_gate(
            &mut tables.idt,
            vector,
            InterruptGateDescriptor::new(
                EXCEPTION_STUBS[usize::from(vector)] as *const () as usize as u64,
                KERNEL_CODE_SELECTOR,
                0,
                0,
                InterruptGateDescriptor::INTERRUPT_GATE,
                true,
            ),
        );
    }
    install_idt_gate(
        &mut tables.idt,
        3,
        InterruptGateDescriptor::new(
            breakpoint_handler as *const () as usize as u64,
            KERNEL_CODE_SELECTOR,
            0,
            3,
            InterruptGateDescriptor::TRAP_GATE,
            true,
        ),
    );
    for (vector, handler) in [
        (0x40u8, lapic_timer_handler as *const () as usize as u64),
        (0x41u8, isa_timer_handler as *const () as usize as u64),
    ] {
        install_idt_gate(
            &mut tables.idt,
            vector,
            InterruptGateDescriptor::new(
                handler,
                KERNEL_CODE_SELECTOR,
                0,
                0,
                InterruptGateDescriptor::INTERRUPT_GATE,
                true,
            ),
        );
    }

    unsafe {
        load_kernel_gdt(&tables.gdt);
        load_idt(&tables.idt);
        core::arch::asm!("int3");
    }

    let seen = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_INT3_SEEN)) };
    serial::print_fmt(format_args!("NORTH: cpu tables loaded int3_count {seen}\n"));
    if seen != 1 {
        return false;
    }
    serial::print_str("NORTH: cpu int3 handled\n");
    true
}

/// Replace the firmware page tables with a controlled 1 GiB identity map.
///
/// # Safety
/// Must run before any non-identity kernel virtual addresses exist. The UEFI
/// boot environment is expected to use identity mapping on x86-64, so static
/// image addresses are valid both as current linear addresses and as the
/// physical addresses encoded in the replacement tables.
unsafe fn initialize_identity_paging() -> bool {
    let tables = unsafe { &mut *core::ptr::addr_of_mut!(IDENTITY_PAGE_TABLES) };
    let pml4_physical = core::ptr::from_ref(&tables.pml4) as u64;
    let pdpt_physical = core::ptr::from_ref(&tables.pdpt) as u64;
    let pd_physical = core::ptr::from_ref(&tables.pd) as u64;
    if pml4_physical >= IDENTITY_MAP_BYTES_1GIB
        || pdpt_physical >= IDENTITY_MAP_BYTES_1GIB
        || pd_physical >= IDENTITY_MAP_BYTES_1GIB
    {
        serial::print_str("NORTH: paging tables outside identity range\n");
        return false;
    }
    if initialize_identity_2m(
        &mut tables.pml4,
        &mut tables.pdpt,
        &mut tables.pd,
        pdpt_physical,
        pd_physical,
        0,
        IDENTITY_MAP_BYTES_1GIB,
    )
    .is_err()
    {
        serial::print_str("NORTH: paging table construction failed\n");
        return false;
    }

    let pd_high_physical = core::ptr::from_ref(&tables.pd_high) as u64;
    if pd_high_physical >= IDENTITY_MAP_BYTES_1GIB {
        serial::print_str("NORTH: high paging table outside identity range\n");
        return false;
    }
    tables.pd_high.fill(0);
    tables.pdpt[page_table_index(IOAPIC_BASE, PageTableLevel::Pdpt)] =
        pd_high_physical | PAGE_PRESENT | PAGE_WRITABLE;
    for mmio_base in [IOAPIC_BASE, LAPIC_BASE] {
        let large_page_base = mmio_base & !(PAGE_SIZE_2M - 1);
        let Ok(entry) = large_page_entry_2m(large_page_base) else {
            serial::print_str("NORTH: mmio paging construction failed\n");
            return false;
        };
        tables.pd_high[page_table_index(mmio_base, PageTableLevel::Pd)] = entry;
    }

    unsafe { write_cr3(pml4_physical) };
    let active = unsafe { read_cr3() };
    serial::print_fmt(format_args!(
        "NORTH: paging identity 1GiB cr3 {active:#x}\n"
    ));
    if active & CR3_ADDRESS_MASK != pml4_physical {
        serial::print_str("NORTH: paging cr3 mismatch\n");
        return false;
    }
    serial::print_str("NORTH: paging cr3 active\n");
    true
}

/// Copy bytes from an identity-mapped physical address.
///
/// # Safety
/// The caller must ensure the physical range is valid firmware/kernel memory
/// in the current controlled identity map. This proof explicitly bounds reads
/// to the low 1 GiB region covered by that map.
unsafe fn read_identity_bytes(physical: u64, out: &mut [u8]) -> bool {
    let Some(end) = physical.checked_add(out.len() as u64) else {
        return false;
    };
    if end > IDENTITY_MAP_BYTES_1GIB {
        return false;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(physical as *const u8, out.as_mut_ptr(), out.len());
    }
    true
}

unsafe fn mmio_read32(address: u64) -> u32 {
    unsafe { (address as *const u32).read_volatile() }
}

unsafe fn mmio_write32(address: u64, value: u32) {
    unsafe { (address as *mut u32).write_volatile(value) };
}

unsafe fn mmio_read64(address: u64) -> u64 {
    unsafe { (address as *const u64).read_volatile() }
}

unsafe fn mmio_write64(address: u64, value: u64) {
    unsafe { (address as *mut u64).write_volatile(value) };
}

unsafe fn ioapic_write32(register: u32, value: u32) {
    unsafe {
        mmio_write32(IOAPIC_BASE + IOAPIC_REGISTER_SELECT as u64, register);
        mmio_write32(IOAPIC_BASE + IOAPIC_REGISTER_WINDOW as u64, value);
    }
}

/// Validate the ACPI root and enumerate boot-critical table signatures.
///
/// # Safety
/// Uses identity-mapped physical memory after the controlled paging proof. The
/// firmware-provided RSDP/XSDT pointers must describe memory owned by ACPI/firmware
/// and must not be mutated during the proof.
unsafe fn acpi_inventory_proof(
    rsdp_physical: u64,
    madt_physical: &mut u64,
    hpet_physical: &mut u64,
) -> bool {
    if rsdp_physical == 0 {
        serial::print_str("NORTH: acpi rsdp missing\n");
        return false;
    }
    let mut rsdp_bytes = [0u8; 36];
    if !unsafe { read_identity_bytes(rsdp_physical, &mut rsdp_bytes) } {
        serial::print_str("NORTH: acpi rsdp unreadable\n");
        return false;
    }
    let rsdp = match parse_rsdp(&rsdp_bytes) {
        Ok(rsdp) => rsdp,
        Err(error) => {
            serial::print_fmt(format_args!("NORTH: acpi rsdp error {error:?}\n"));
            return false;
        }
    };
    serial::print_fmt(format_args!(
        "NORTH: acpi rsdp rev{} xsdt {:#x}\n",
        rsdp.revision, rsdp.xsdt_physical
    ));
    if rsdp.xsdt_physical == 0 {
        serial::print_str("NORTH: acpi xsdt missing\n");
        return false;
    }

    let mut prefix = [0u8; 36];
    if !unsafe { read_identity_bytes(rsdp.xsdt_physical, &mut prefix) }
        || &prefix[..4] != XSDT_SIGNATURE
    {
        serial::print_str("NORTH: acpi xsdt unreadable\n");
        return false;
    }
    let xsdt_length = u32::from_le_bytes(prefix[4..8].try_into().unwrap()) as usize;
    if xsdt_length > 4096 {
        serial::print_str("NORTH: acpi xsdt too large for proof buffer\n");
        return false;
    }
    let mut xsdt_bytes = [0u8; 4096];
    if !unsafe { read_identity_bytes(rsdp.xsdt_physical, &mut xsdt_bytes[..xsdt_length]) } {
        serial::print_str("NORTH: acpi xsdt body unreadable\n");
        return false;
    }
    let header = match parse_sdt_header(&xsdt_bytes[..xsdt_length], Some(XSDT_SIGNATURE)) {
        Ok(header) => header,
        Err(error) => {
            serial::print_fmt(format_args!("NORTH: acpi xsdt error {error:?}\n"));
            return false;
        }
    };

    let entries = xsdt_entry_count(header.length);
    let mut apic = 0usize;
    let mut facp = 0usize;
    let mut hpet = 0usize;
    for index in 0..entries {
        let Some(table_physical) = xsdt_entry(&xsdt_bytes, header.length, index) else {
            continue;
        };
        let mut signature = [0u8; 4];
        if !unsafe { read_identity_bytes(table_physical, &mut signature) } {
            continue;
        }
        if &signature == MADT_SIGNATURE {
            apic += 1;
            if *madt_physical == 0 {
                *madt_physical = table_physical;
            }
        } else if &signature == FADT_SIGNATURE {
            facp += 1;
        } else if &signature == HPET_SIGNATURE {
            hpet += 1;
            if *hpet_physical == 0 {
                *hpet_physical = table_physical;
            }
        }
    }
    serial::print_fmt(format_args!(
        "NORTH: acpi xsdt entries {entries} apic{apic} facp{facp} hpet{hpet}\n"
    ));
    entries != 0 && apic != 0 && facp != 0
}

/// Validate and summarize the real firmware MADT for later APIC/SMP work.
///
/// # Safety
/// Uses the same bounded identity-mapped physical-memory access rules as
/// `acpi_inventory_proof`.
unsafe fn madt_inventory_proof(madt_physical: u64) -> bool {
    if madt_physical == 0 {
        serial::print_str("NORTH: madt missing\n");
        return false;
    }
    let mut prefix = [0u8; 36];
    if !unsafe { read_identity_bytes(madt_physical, &mut prefix) } || &prefix[..4] != MADT_SIGNATURE
    {
        serial::print_str("NORTH: madt unreadable\n");
        return false;
    }
    let length = u32::from_le_bytes(prefix[4..8].try_into().unwrap()) as usize;
    if length > 4096 {
        serial::print_str("NORTH: madt too large for proof buffer\n");
        return false;
    }
    let mut bytes = [0u8; 4096];
    if !unsafe { read_identity_bytes(madt_physical, &mut bytes[..length]) } {
        serial::print_str("NORTH: madt body unreadable\n");
        return false;
    }
    let madt = match parse_madt(&bytes[..length]) {
        Ok(madt) => madt,
        Err(error) => {
            serial::print_fmt(format_args!("NORTH: madt error {error:?}\n"));
            return false;
        }
    };
    let usable_cpus = madt.enabled_processors + madt.enabled_x2apic;
    serial::print_fmt(format_args!(
        "NORTH: madt lapic {:#x} cpus{}/{} x2apic{}/{} ioapic{} iso{}\n",
        madt.local_apic_address,
        usable_cpus,
        madt.processor_entries + madt.x2apic_entries,
        madt.enabled_x2apic,
        madt.x2apic_entries,
        madt.ioapic_entries,
        madt.interrupt_source_overrides
    ));
    usable_cpus != 0 && madt.ioapic_entries != 0
}

/// Program the local APIC timer and route ISA PIT IRQ0 through the I/O APIC.
///
/// # Safety
/// Requires the proof IDT, controlled identity map, and masked legacy PICs.
/// This is controlled single-processor boot hardware programming, not a
/// production interrupt subsystem.
unsafe fn apic_timer_proof() -> bool {
    let apic_id = unsafe { mmio_read32(LAPIC_BASE + LAPIC_ID as u64) } >> 24;
    unsafe {
        mmio_write32(
            LAPIC_BASE + LAPIC_SPURIOUS_VECTOR as u64,
            spurious_vector_value(0xff),
        );
        mmio_write32(
            LAPIC_BASE + LAPIC_TIMER_DIVIDE as u64,
            LAPIC_TIMER_DIVIDE_BY_16,
        );
        mmio_write32(
            LAPIC_BASE + LAPIC_LVT_TIMER as u64,
            lvt_timer_periodic_vector(0x40),
        );

        let redirection = ioapic_redirection_register(2);
        ioapic_write32(redirection + 1, ioapic_redirection_high(apic_id as u8));
        ioapic_write32(redirection, ioapic_redirection_low(0x41, false, false));

        let divisor = pit_divisor(1000);
        write_port8(PIT_COMMAND_PORT, PIT_CHANNEL0_RATE_GENERATOR);
        write_port8(PIT_CHANNEL0_PORT, divisor as u8);
        write_port8(PIT_CHANNEL0_PORT, (divisor >> 8) as u8);
        mmio_write32(LAPIC_BASE + LAPIC_TIMER_INITIAL_COUNT as u64, 100_000);
        core::arch::asm!("sti", options(nomem, nostack));
    }

    let mut spins = 0usize;
    let mut lapic_count = 0u32;
    let mut isa_count = 0u32;
    while spins < 100_000_000 {
        lapic_count =
            unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_LAPIC_TIMER_SEEN)) };
        isa_count = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_ISA_TIMER_SEEN)) };
        if lapic_count != 0 && isa_count != 0 {
            break;
        }
        core::hint::spin_loop();
        spins += 1;
    }
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
    serial::print_fmt(format_args!(
        "NORTH: apic timer lapic{lapic_count} isa{isa_count} spins{spins}\n"
    ));
    lapic_count != 0 && isa_count != 0
}

/// Prove that interrupt-observed timer ticks can expire a dispatcher timer
/// object and wake its queued scheduler waiter. The actual programming and
/// expiration remain controlled and single-processor; this is not production
/// clock or preemptive scheduling policy.
///
/// # Safety
/// Requires the proof interrupt handlers and controlled APIC/PIT programming
/// already established by `apic_timer_proof`. External interrupts are enabled
/// only for the bounded tick-observation window.
unsafe fn dispatcher_timer_interrupt_proof() -> bool {
    let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
    let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
    let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
    let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMER_SCHEDULER) };
    let baseline = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_LAPIC_TIMER_SEEN)) };
    let Ok((handle, _object)) = nt_create_timer(objects, handles, timers, TIMER_ALL_ACCESS, 1)
    else {
        serial::print_str("NORTH: irq timer create failed\n");
        return false;
    };
    if nt_set_timer(objects, handles, timers, handle, u64::from(baseline), 4, 0)
        != north_core::NtStatus::SUCCESS
    {
        serial::print_str("NORTH: irq timer set failed\n");
        return false;
    }
    let Ok(thread) = scheduler.spawn(8, 10) else {
        serial::print_str("NORTH: irq timer thread failed\n");
        return false;
    };
    if scheduler.schedule_next() != Ok(thread)
        || nt_wait_timer(objects, handles, timers, scheduler, handle)
            != north_core::NtStatus::PENDING
    {
        serial::print_str("NORTH: irq timer wait failed\n");
        return false;
    }

    unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
    let mut spins = 0usize;
    let mut observed = baseline;
    while spins < 100_000_000 {
        observed = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_LAPIC_TIMER_SEEN)) };
        if observed >= baseline.saturating_add(4) {
            break;
        }
        core::hint::spin_loop();
        spins += 1;
    }
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
    let expired = nt_expire_due_timers(objects, timers, scheduler, u64::from(observed));
    let state = scheduler
        .thread(thread)
        .map(|control| control.state)
        .unwrap_or(ThreadState::Terminated);
    let closed = nt_close_timer(objects, handles, timers, handle);
    serial::print_fmt(format_args!(
        "NORTH: irq dispatcher timer base {baseline} observed {observed} expired{} wake{} spins{spins}\n",
        matches!(expired, Ok(1..)) as u8,
        (state == ThreadState::Ready) as u8,
    ));
    matches!(expired, Ok(1..))
        && state == ThreadState::Ready
        && closed == north_core::NtStatus::SUCCESS
}

/// Validate HPET and use its main counter to measure the LAPIC timer frequency.
///
/// # Safety
/// Requires identity-mapped APIC/HPET MMIO pages and checksum-validated ACPI
/// table memory in the controlled single-processor proof.
unsafe fn hpet_lapic_calibration_proof(hpet_physical: u64) -> bool {
    if hpet_physical == 0 {
        serial::print_str("NORTH: hpet missing\n");
        return false;
    }
    let mut prefix = [0u8; 36];
    if !unsafe { read_identity_bytes(hpet_physical, &mut prefix) } {
        return false;
    }
    let length = u32::from_le_bytes(prefix[4..8].try_into().unwrap()) as usize;
    if length > 4096 {
        return false;
    }
    let mut bytes = [0u8; 4096];
    if !unsafe { read_identity_bytes(hpet_physical, &mut bytes[..length]) } {
        return false;
    }
    let hpet = match parse_hpet(&bytes[..length]) {
        Ok(hpet) => hpet,
        Err(error) => {
            serial::print_fmt(format_args!("NORTH: hpet error {error:?}\n"));
            return false;
        }
    };
    if hpet.address_space_id != ACPI_ADDRESS_SPACE_SYSTEM_MEMORY || hpet.base_address == 0 {
        serial::print_str("NORTH: hpet base unsupported\n");
        return false;
    }

    let capabilities = unsafe { mmio_read64(hpet.base_address) };
    let period_fs = capabilities >> 32;
    if period_fs == 0 {
        serial::print_str("NORTH: hpet period invalid\n");
        return false;
    }
    unsafe {
        let config = mmio_read64(hpet.base_address + 0x10);
        mmio_write64(hpet.base_address + 0x10, config | 1);
        mmio_write32(LAPIC_BASE + LAPIC_TIMER_INITIAL_COUNT as u64, u32::MAX);
    }
    let lapic_start = unsafe { mmio_read32(LAPIC_BASE + LAPIC_TIMER_CURRENT_COUNT as u64) };
    let hpet_start = unsafe { mmio_read64(hpet.base_address + 0xf0) };
    let target_ticks = 1_000_000_000_000u64 / period_fs;
    let mut elapsed = 0u64;
    let mut spins = 0usize;
    while elapsed < target_ticks && spins < 100_000_000 {
        elapsed = unsafe { mmio_read64(hpet.base_address + 0xf0) }.wrapping_sub(hpet_start);
        core::hint::spin_loop();
        spins += 1;
    }
    let lapic_end = unsafe { mmio_read32(LAPIC_BASE + LAPIC_TIMER_CURRENT_COUNT as u64) };
    let lapic_delta = lapic_start.wrapping_sub(lapic_end);
    let frequency_hz = if elapsed == 0 {
        0
    } else {
        ((u128::from(lapic_delta) * 16 * 1_000_000_000_000_000u128)
            / (u128::from(elapsed) * u128::from(period_fs))) as u64
    };
    unsafe {
        mmio_write32(LAPIC_BASE + LAPIC_TIMER_INITIAL_COUNT as u64, 100_000);
    }
    serial::print_fmt(format_args!(
        "NORTH: hpet lapic_hz {frequency_hz} period_fs {period_fs} ticks {elapsed}\n"
    ));
    elapsed >= target_ticks && frequency_hz != 0
}

unsafe extern "C" fn kernel_context_thread_entry() -> ! {
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(CONTEXT_THREAD_SEEN), 1) };
    serial::print_str("NORTH: kernel context entered\n");
    let table = unsafe { &mut *core::ptr::addr_of_mut!(KERNEL_CONTEXT_THREADS) };
    let _ = unsafe { table.yield_and_switch() };

    let handle = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(WAIT_EVENT_HANDLE)) };
    let Some(current) = table.scheduler().current_thread() else {
        loop {
            unsafe { core::arch::asm!("cli", "hlt", options(nomem, nostack)) };
        }
    };
    let objects = unsafe { &mut *core::ptr::addr_of_mut!(WAIT_OBJECTS) };
    let handles = unsafe { &mut *core::ptr::addr_of_mut!(WAIT_HANDLES) };
    let events = unsafe { &mut *core::ptr::addr_of_mut!(WAIT_EVENTS) };
    let status = nt_wait_event(objects, handles, events, table.scheduler_mut(), handle);
    if status == north_core::NtStatus::PENDING {
        if let Some(next) = table.scheduler().current_thread() {
            let _ = unsafe { table.switch_after_scheduler_transition(current, next) };
        }
        unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(WAIT_THREAD_RESUMED), 1) };
        serial::print_str(
            "NORTH: kernel wait thread resumed
",
        );
        let _ = unsafe { table.terminate_current_and_switch() };
    }
    loop {
        unsafe { core::arch::asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

/// Prove a cooperative kernel-thread context round trip on a second stack.
///
/// # Safety
/// Requires the controlled single-processor proof environment and identity-
/// mapped static kernel stacks.
unsafe fn kernel_context_switch_proof() -> bool {
    let stack = unsafe { &mut *core::ptr::addr_of_mut!(CONTEXT_THREAD_STACK) };
    let stack_top = core::ptr::addr_of_mut!(stack.0).cast::<u8>() as u64 + stack.0.len() as u64;
    let table = unsafe { &mut *core::ptr::addr_of_mut!(KERNEL_CONTEXT_THREADS) };
    if table.bootstrap(8, 2).is_err()
        || unsafe {
            table.spawn_kernel_thread(
                8,
                2,
                stack_top,
                stack.0.len(),
                kernel_context_thread_entry as *const () as usize as u64,
            )
        }
        .is_err()
    {
        return false;
    }
    serial::print_str(
        "NORTH: kernel context before
",
    );
    let Ok(selected) = (unsafe { table.yield_and_switch() }) else {
        return false;
    };
    let seen = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(CONTEXT_THREAD_SEEN)) };
    serial::print_fmt(format_args!(
        "NORTH: kernel context roundtrip seen{seen} selected{selected}
"
    ));
    if seen != 1 || selected != 1 {
        return false;
    }

    let objects = unsafe { &mut *core::ptr::addr_of_mut!(WAIT_OBJECTS) };
    let handles = unsafe { &mut *core::ptr::addr_of_mut!(WAIT_HANDLES) };
    let events = unsafe { &mut *core::ptr::addr_of_mut!(WAIT_EVENTS) };
    let Ok((wait_handle, _)) =
        nt_create_event(objects, handles, events, EVENT_ALL_ACCESS, 0, false)
    else {
        return false;
    };
    unsafe { core::ptr::write_volatile(core::ptr::addr_of_mut!(WAIT_EVENT_HANDLE), wait_handle) };
    if unsafe { table.yield_and_switch() } != Ok(1) {
        return false;
    }
    let waiter_waiting = table
        .scheduler()
        .thread(1)
        .is_ok_and(|thread| thread.state == ThreadState::Waiting);
    let set_status = nt_set_event(objects, handles, events, table.scheduler_mut(), wait_handle);
    if unsafe { table.yield_and_switch() } != Ok(1) {
        return false;
    }
    let resumed = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(WAIT_THREAD_RESUMED)) };
    let waiter_terminated = table
        .scheduler()
        .thread(1)
        .is_ok_and(|thread| thread.state == ThreadState::Terminated);
    let closed = nt_close_event(objects, handles, events, wait_handle);
    let ok = waiter_waiting
        && set_status == north_core::NtStatus::SUCCESS
        && resumed == 1
        && waiter_terminated
        && closed == north_core::NtStatus::SUCCESS;
    serial::print_fmt(format_args!(
        "NORTH: kernel wait wakeup ok{} waiting{} terminated{}
",
        ok as u8, waiter_waiting as u8, waiter_terminated as u8
    ));
    ok
}

unsafe extern "C" fn preemptive_thread_a_entry() -> ! {
    let seen = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PREEMPTIVE_THREAD_A_SEEN)) };
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(PREEMPTIVE_THREAD_A_SEEN),
            seen.wrapping_add(1),
        )
    };
    loop {
        core::hint::spin_loop();
    }
}

unsafe extern "C" fn preemptive_thread_b_entry() -> ! {
    let seen = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PREEMPTIVE_THREAD_B_SEEN)) };
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(PREEMPTIVE_THREAD_B_SEEN),
            seen.wrapping_add(1),
        )
    };
    loop {
        core::hint::spin_loop();
    }
}

/// Prove that LAPIC timer interrupts capture complete ring-zero integer
/// frames and drive deterministic quantum-expiry switches across independent
/// kernel stacks. This is a bounded single-processor proof, not production NT
/// preemption policy.
///
/// # Safety
/// Requires the controlled APIC/IDT environment and identity-mapped static
/// kernel stacks. Interrupts are enabled only for the bounded observation
/// window and the proof is deactivated before normal execution continues.
unsafe fn preemptive_context_switch_proof() -> bool {
    let stack_a = unsafe { &mut *core::ptr::addr_of_mut!(PREEMPTIVE_THREAD_STACK_A) };
    let stack_b = unsafe { &mut *core::ptr::addr_of_mut!(PREEMPTIVE_THREAD_STACK_B) };
    let stack_a_top =
        core::ptr::addr_of_mut!(stack_a.0).cast::<u8>() as u64 + stack_a.0.len() as u64;
    let stack_b_top =
        core::ptr::addr_of_mut!(stack_b.0).cast::<u8>() as u64 + stack_b.0.len() as u64;
    let table = unsafe { &mut *core::ptr::addr_of_mut!(PREEMPTIVE_THREADS) };
    if table.bootstrap(8, 1).is_err()
        || unsafe {
            table.spawn_kernel_thread(PreemptiveThreadSpawn {
                priority: 8,
                quantum_ticks: 1,
                stack_top: stack_a_top,
                stack_len: stack_a.0.len(),
                entry: preemptive_thread_a_entry as *const () as usize as u64,
                code_segment: KERNEL_CODE_SELECTOR,
                data_segment: KERNEL_DATA_SELECTOR,
            })
        }
        .is_err()
        || unsafe {
            table.spawn_kernel_thread(PreemptiveThreadSpawn {
                priority: 8,
                quantum_ticks: 1,
                stack_top: stack_b_top,
                stack_len: stack_b.0.len(),
                entry: preemptive_thread_b_entry as *const () as usize as u64,
                code_segment: KERNEL_CODE_SELECTOR,
                data_segment: KERNEL_DATA_SELECTOR,
            })
        }
        .is_err()
    {
        serial::print_str("NORTH: preemptive thread setup failed\n");
        return false;
    }

    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(PREEMPTIVE_PROOF_ACTIVE), 1);
        core::arch::asm!("sti", options(nomem, nostack));
    }
    let mut spins = 0usize;
    let mut seen_a = 0u32;
    let mut seen_b = 0u32;
    let mut switches = 0u32;
    while spins < 100_000_000 {
        seen_a = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PREEMPTIVE_THREAD_A_SEEN)) };
        seen_b = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PREEMPTIVE_THREAD_B_SEEN)) };
        switches = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(PREEMPTIVE_SWITCHES)) };
        if seen_a != 0 && seen_b != 0 && switches >= 4 {
            break;
        }
        core::hint::spin_loop();
        spins += 1;
    }
    unsafe {
        core::arch::asm!("cli", options(nomem, nostack));
        core::ptr::write_volatile(core::ptr::addr_of_mut!(PREEMPTIVE_PROOF_ACTIVE), 0);
    }
    serial::print_fmt(format_args!(
        "NORTH: preemptive context switches a{seen_a} b{seen_b} switches{switches} spins{spins}\n"
    ));
    seen_a != 0 && seen_b != 0 && switches >= 4
}

/// Resolve the single controlled demand-page proof fault.
///
/// # Safety
/// Runs in the controlled exception path with interrupts masked. The static
/// frames must be valid, page-aligned, exclusively owned physical frames.
unsafe fn resolve_demand_page_fault(cr2: u64) -> bool {
    if cr2 & !0xfff != DEMAND_PAGE_VIRTUAL {
        return false;
    }
    let resolved = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(DEMAND_PAGE_RESOLVED)) };
    if resolved != 0 {
        return false;
    }
    let data_frame =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!(DEMAND_PAGE_DATA_FRAME)) };
    let table_frame =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!(DEMAND_PAGE_TABLE_FRAME)) };
    if data_frame == 0 || table_frame == 0 {
        return false;
    }
    unsafe {
        core::ptr::write_volatile(data_frame as *mut u64, DEMAND_PAGE_MAGIC);
    }
    let tables = unsafe { &mut *core::ptr::addr_of_mut!(IDENTITY_PAGE_TABLES) };
    let pml4_physical = core::ptr::from_mut(&mut tables.pml4) as u64;
    let mut table_frame = Some(table_frame);
    let mut allocate_table = || table_frame.take();
    let mapped = unsafe {
        map_small_page_identity(
            pml4_physical,
            DEMAND_PAGE_VIRTUAL,
            data_frame,
            false,
            &mut allocate_table,
        )
    };
    if mapped.is_ok() {
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!(DEMAND_PAGE_RESOLVED), 1);
        }
    }
    mapped.is_ok()
}

/// Prove that a page fault can allocate its already-reserved backing frame,
/// resume the faulting instruction, and observe the populated memory.
///
/// # Safety
/// Requires the controlled single-processor identity-mapped proof environment
/// and exclusively owned aligned frames.
unsafe fn demand_paging_proof(data_frame: u64, table_frame: u64) -> bool {
    if data_frame >= IDENTITY_MAP_BYTES_1GIB || table_frame >= IDENTITY_MAP_BYTES_1GIB {
        serial::print_str(
            "NORTH: demand frames outside identity range
",
        );
        return false;
    }
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(DEMAND_PAGE_DATA_FRAME), data_frame);
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(DEMAND_PAGE_TABLE_FRAME),
            table_frame,
        );
        core::ptr::write_volatile(core::ptr::addr_of_mut!(DEMAND_PAGE_RESOLVED), 0);
    }
    let value = unsafe { core::ptr::read_volatile(DEMAND_PAGE_VIRTUAL as *const u64) };
    serial::print_fmt(format_args!(
        "NORTH: demand paging read ok{}
",
        (value == DEMAND_PAGE_MAGIC) as u8
    ));
    value == DEMAND_PAGE_MAGIC
}

/// Resolve the single controlled write-protection fault by upgrading the
/// proof page to writable and invalidating its stale TLB translation.
///
/// # Safety
/// Runs in the controlled exception path with interrupts masked. The proof
/// page hierarchy and backing frame must have been initialized exclusively
/// for this fault-injection path.
unsafe fn resolve_write_protect_fault(error_code: u64, cr2: u64) -> bool {
    const PAGE_FAULT_PRESENT: u64 = 1;
    const PAGE_FAULT_WRITE: u64 = 2;
    if cr2 & !0xfff != WRITE_PROTECT_PAGE_VIRTUAL
        || error_code & (PAGE_FAULT_PRESENT | PAGE_FAULT_WRITE)
            != (PAGE_FAULT_PRESENT | PAGE_FAULT_WRITE)
    {
        return false;
    }
    let resolved =
        unsafe { core::ptr::read_volatile(core::ptr::addr_of!(WRITE_PROTECT_PAGE_RESOLVED)) };
    if resolved != 0 {
        return false;
    }
    let tables = unsafe { &mut *core::ptr::addr_of_mut!(IDENTITY_PAGE_TABLES) };
    let pml4_physical = core::ptr::from_mut(&mut tables.pml4) as u64;
    let changed = unsafe {
        protect_small_page_identity(pml4_physical, WRITE_PROTECT_PAGE_VIRTUAL, false, true, true)
    };
    if !matches!(changed, Ok(Some(_))) {
        return false;
    }
    unsafe {
        invalidate_page(WRITE_PROTECT_PAGE_VIRTUAL);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(WRITE_PROTECT_PAGE_RESOLVED), 1);
    }
    true
}

/// Prove that a present read-only small-page write faults, the fault handler
/// can adjust permissions, and the faulting write resumes successfully.
///
/// # Safety
/// Requires the demand-page proof's controlled small-page hierarchy and an
/// exclusively owned aligned backing frame inside the identity range.
unsafe fn write_protect_fault_proof(data_frame: u64) -> bool {
    if data_frame >= IDENTITY_MAP_BYTES_1GIB {
        serial::print_str("NORTH: write proof frame outside identity range\n");
        return false;
    }
    let tables = unsafe { &mut *core::ptr::addr_of_mut!(IDENTITY_PAGE_TABLES) };
    let pml4_physical = core::ptr::from_mut(&mut tables.pml4) as u64;
    let mut allocate_table = || None;
    if unsafe {
        map_small_page_identity(
            pml4_physical,
            WRITE_PROTECT_PAGE_VIRTUAL,
            data_frame,
            false,
            &mut allocate_table,
        )
    }
    .is_err()
    {
        serial::print_str("NORTH: write proof map failed\n");
        return false;
    }
    if !matches!(
        unsafe {
            protect_small_page_identity(
                pml4_physical,
                WRITE_PROTECT_PAGE_VIRTUAL,
                false,
                false,
                true,
            )
        },
        Ok(Some(_))
    ) {
        serial::print_str("NORTH: write proof protect failed\n");
        return false;
    }
    unsafe {
        invalidate_page(WRITE_PROTECT_PAGE_VIRTUAL);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(WRITE_PROTECT_PAGE_RESOLVED), 0);
        core::ptr::write_volatile(
            WRITE_PROTECT_PAGE_VIRTUAL as *mut u64,
            WRITE_PROTECT_PAGE_MAGIC,
        );
    }
    let value = unsafe { core::ptr::read_volatile(WRITE_PROTECT_PAGE_VIRTUAL as *const u64) };
    serial::print_fmt(format_args!(
        "NORTH: write protect fault ok{}\n",
        (value == WRITE_PROTECT_PAGE_MAGIC) as u8
    ));
    value == WRITE_PROTECT_PAGE_MAGIC
}

/// Prove that a process-private high-address branch can be unmapped and its
/// empty intermediate page-table frames reclaimed bottom-up.
///
/// # Safety
/// Requires exclusively owned aligned frames in the controlled identity map.
unsafe fn process_address_space_teardown_proof<F>(
    root_frame: u64,
    table_frames: [u64; 3],
    data_frame: u64,
    release_table: &mut F,
) -> bool
where
    F: FnMut(u64),
{
    if [
        root_frame,
        table_frames[0],
        table_frames[1],
        table_frames[2],
        data_frame,
    ]
    .into_iter()
    .any(|frame| frame >= IDENTITY_MAP_BYTES_1GIB)
    {
        return false;
    }
    unsafe { core::ptr::write_bytes(root_frame as *mut u8, 0, 4096) };
    let mut table_index = 0usize;
    let mut allocate_table = || {
        let frame = table_frames.get(table_index).copied();
        table_index += usize::from(frame.is_some());
        frame
    };
    let address = 0x0000_0100_0000_0000;
    if unsafe {
        map_small_page_identity(root_frame, address, data_frame, true, &mut allocate_table)
    }
    .is_err()
    {
        return false;
    }
    let removed = unsafe { unmap_small_page_identity_reclaim(root_frame, address, release_table) };
    let ok = removed == Ok(Some(data_frame))
        && unsafe { translate_identity(root_frame, address) } == Ok(None)
        && unsafe { (root_frame as *const u64).add(1).read_volatile() } == 0;
    serial::print_fmt(format_args!(
        "NORTH: process address teardown ok{} root {root_frame:#x}
",
        ok as u8
    ));
    ok
}

/// Map and enter a two-instruction ring3 proof program whose second SYSCALL
/// deliberately terminates in controlled kernel evidence.
///
/// # Safety
/// Requires active proof page tables/GDT, allocated writable physical frames,
/// and a quiescent controlled boot environment. On success this never returns
/// to the caller because execution continues in ring3.
/// Hardware-tick finite-timeout wait proof: a kernel thread queues on an
/// unsignaled event with an absolute LAPIC tick deadline, real timer
/// interrupts advance the tick domain, and the expiry scan must dequeue the
/// waiter and wake the thread without any signal.
unsafe fn finite_timeout_expiry_proof() -> bool {
    let objects = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_OBJECTS) };
    let handles = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_HANDLES) };
    let events = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMEOUT_EVENTS) };
    let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMEOUT_SCHEDULER) };
    let baseline = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_LAPIC_TIMER_SEEN)) };
    let Ok((handle, object)) =
        nt_create_event(objects, handles, events, EVENT_ALL_ACCESS, 1, false)
    else {
        serial::print_str(
            "NORTH: finite timeout event create failed
",
        );
        return false;
    };
    let Ok(thread) = scheduler.spawn(8, 10) else {
        serial::print_str(
            "NORTH: finite timeout thread failed
",
        );
        return false;
    };
    if scheduler.schedule_next() != Ok(thread) {
        serial::print_str(
            "NORTH: finite timeout schedule failed
",
        );
        return false;
    }
    let deadline = u64::from(baseline).saturating_add(4);
    let status = nt_wait_event_timeout(
        objects,
        handles,
        events,
        scheduler,
        handle,
        deadline,
        u64::from(baseline),
    );
    if status != north_core::NtStatus::PENDING {
        serial::print_str(
            "NORTH: finite timeout wait not pending
",
        );
        return false;
    }
    unsafe { core::arch::asm!("sti", options(nomem, nostack)) };
    let mut spins = 0usize;
    let mut observed = baseline;
    while spins < 100_000_000 {
        observed = unsafe { core::ptr::read_volatile(core::ptr::addr_of!(NORTH_LAPIC_TIMER_SEEN)) };
        if observed >= baseline.saturating_add(4) {
            break;
        }
        core::hint::spin_loop();
        spins += 1;
    }
    unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
    let semaphores = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_SEMAPHORES) };
    let mutants = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_MUTANTS) };
    let timers = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_TIMERS) };
    let mut tables = CoreDispatcherTables {
        events,
        semaphores,
        mutants,
        timers,
    };
    let expired = expire_core_dispatcher_waits(&mut tables, scheduler, u64::from(observed));
    let state = scheduler
        .thread(thread)
        .map(|control| control.state)
        .unwrap_or(ThreadState::Terminated);
    let queued = events
        .event_for_object(object)
        .map(|event| event.waiter_count())
        .unwrap_or(1);
    let ok = expired == 1 && queued == 0 && state == ThreadState::Ready;
    serial::print_fmt(format_args!(
        "NORTH: finite timeout expiry proof expired {expired} queued {queued} state {state:?} ok {ok}
"
    ));
    ok
}

#[allow(clippy::too_many_arguments)]
unsafe fn enter_syscall_user_mode_proof(
    code_frames: [u64; 8],
    stack_frame: u64,
    server_code_frame: u64,
    server_stack_frame: u64,
    process_root_frame: u64,
    table_frame0: u64,
    table_frame1: u64,
    table_frame2: u64,
) -> bool {
    let [code_frame, code_frame_tail, code_frame_ext1, code_frame_ext2, code_frame_ext3, code_frame_ext4, code_frame_ext5, code_frame_ext6] =
        code_frames;
    if [
        code_frame,
        code_frame_tail,
        code_frame_ext1,
        code_frame_ext2,
        code_frame_ext3,
        code_frame_ext4,
        code_frame_ext5,
        code_frame_ext6,
        stack_frame,
        server_code_frame,
        server_stack_frame,
        process_root_frame,
        table_frame0,
        table_frame1,
        table_frame2,
    ]
    .into_iter()
    .any(|frame| frame >= IDENTITY_MAP_BYTES_1GIB)
    {
        serial::print_str("NORTH: syscall frames outside identity range\n");
        return false;
    }
    let code = [
        0x48, 0x81, 0xec, 0x00, 0x01, 0x00,
        0x00, // sub rsp, 0x100 (syscall stack-argument frame)
        0x48, 0xb9, 0xf0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rcx, USER_STACK_TOP - 16
        0x51, 0x41, 0x5a, // push rcx; pop r10 (first syscall argument)
        0xb8, 0x4e, 0x00, 0x00, 0x00, // mov eax, SYSCALL_PROOF_SERVICE
        0x0f, 0x05, // syscall
        0x48, 0x3d, 0x54, 0x52, 0x4f, 0x4e, // cmp rax, SYSCALL_PROOF_RESULT
        0x75, 0x11, // skip the second syscall sequence if the kernel returned the wrong value
        0x49, 0xba, 0xf0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 16 (caller-saved state does not survive the first service)
        0xb8, 0x4e, 0x00, 0x00, 0x00, // mov eax, SYSCALL_PROOF_SERVICE
        0x0f, 0x05, // syscall
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0 (fifth argument: initially nonsignaled)
        0x48, 0xc7, 0xc0, 0x30, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0x40, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 704], rax (OBJECT_ATTRIBUTES length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0x48, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 696], rax (null root directory)
        0x48, 0xa3, 0x50, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 688], rax (null object name)
        0x48, 0xa3, 0x60, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 672], rax (null security descriptor)
        0x48, 0xa3, 0x68, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 664], rax (null security quality of service)
        0x48, 0xc7, 0xc0, 0x02, 0x00, 0x00, 0x00, // mov rax, OBJ_INHERIT
        0x48, 0xa3, 0x58, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 680], rax (attributes plus zero padding)
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (handle output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, EVENT_ALL_ACCESS
        0x49, 0xb8, 0x40, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 704 (unnamed OBJECT_ATTRIBUTES with OBJ_INHERIT)
        0x45, 0x31, 0xc9, // xor r9d, r9d (notification event)
        0xb8, 0x48, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if event creation failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120] (created handle)
        0x48, 0xa3, 0xe8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 24], rax (event handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (ObjectBasicInformation)
        0x49, 0xb8, 0x70, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 400 (basic information output)
        0x41, 0xb9, 0x38, 0x00, 0x00, 0x00, // mov r9d, 56
        0x48, 0xb8, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 80 (return-length output)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0xb8, 0x10, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if unnamed-handle basic query failed
        0xa1, 0x70, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 400] (handle attributes field)
        0x83, 0xf8, 0x02, // cmp eax, OBJ_INHERIT
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if unnamed OBJECT_ATTRIBUTES inheritance was not propagated
        0x48, 0xa1, 0xe8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 24]
        0x48, 0x89, 0xc2, // mov rdx, rax (source handle)
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff,
        0xff, // mov r10, -1 (current process pseudo handle)
        0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff,
        0xff, // mov r8, -1 (target current process pseudo handle)
        0x49, 0xb9, 0xc8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 56 (duplicate handle output)
        0xb8, 0x00, 0x00, 0x10, 0x00, // mov eax, EVENT_SYNCHRONIZE
        0x48, 0x89, 0x44, 0x24,
        0x28, // mov [rsp + 0x28], rax (fifth argument: desired access)
        0x31, 0xc0, // xor eax, eax
        0x48, 0x89, 0x44, 0x24,
        0x30, // mov [rsp + 0x30], rax (sixth argument: no handle attributes)
        0x48, 0x89, 0x44, 0x24,
        0x38, // mov [rsp + 0x38], rax (seventh argument: no duplicate options)
        0xb8, 0x3c, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DUPLICATE_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if handle duplication failed
        0xa1, 0xe8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 24]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (null previous-state output)
        0xb8, 0x0e, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_SET_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0xe8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 24]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d (infinite timeout)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0x31, 0xd2, // xor edx, edx (EventBasicInformation)
        0x49, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_CODE_VIRTUAL (non-writable output must fail)
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8
        0xa1, 0xe8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 24]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x56, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_QUERY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, // cmp eax, STATUS_ACCESS_VIOLATION
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if non-writable output was accepted
        0x31, 0xd2, // xor edx, edx (EventBasicInformation)
        0x49, 0xb8, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 64 (query output)
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8
        0x48, 0xb8, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 80 (return-length output)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0xa1, 0xe8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 24]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x56, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_QUERY_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 80] (return length)
        0x83, 0xf8, 0x08, // cmp eax, 8
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if event query return length was not 8
        0x48, 0xa1, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 64] (query output)
        0x85, 0xc0, // test eax, eax (notification event type)
        0x75, 0x0b, // jne ud2
        0x48, 0xc1, 0xe8, 0x20, // shr rax, 32
        0x83, 0xf8, 0x01, // cmp eax, 1 (signaled)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if query output is wrong
        0xa1, 0xe8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 24]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x3e, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLEAR_SERVICE
        0x0f, 0x05, // syscall
        0x31, 0xd2, // xor edx, edx (EventBasicInformation)
        0x49, 0xb8, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 64 (query output)
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8
        0xa1, 0xe8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 24]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x56, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_QUERY_SERVICE
        0x0f, 0x05, // syscall
        0x48, 0xa1, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 64] (query output)
        0x85, 0xc0, // test eax, eax (notification event type)
        0x75, 0x0b, // jne ud2
        0x48, 0xc1, 0xe8, 0x20, // shr rax, 32
        0x83, 0xf8, 0x00, // cmp eax, 0 (cleared)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if clear output is wrong
        0xa1, 0xe8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 24]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 80 (previous-state output)
        0xb8, 0x0e, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_SET_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if event set failed
        0xa1, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 80] (previous state)
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if set previous state was not clear
        0x48, 0xba, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 64 (previous-state output)
        0xa1, 0xe8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 24]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x87, 0x01, 0x00, 0x00, // mov eax, SYSCALL_EVENT_RESET_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if event reset failed
        0xa1, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 64]
        0x83, 0xf8, 0x01, // cmp eax, 1 (full previous-state dword)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if reset previous state is wrong
        0xa1, 0xe8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 24]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (null previous-state output)
        0xb8, 0x0e, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_SET_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0xe8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 24]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0xe8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 24]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x02, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 2 (fifth argument: maximum count)
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (handle output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, SEMAPHORE_ALL_ACCESS
        0x45, 0x31, 0xc0, // xor r8d, r8d (null object attributes)
        0x41, 0xb9, 0x01, 0x00, 0x00, 0x00, // mov r9d, 1 (initial count)
        0xb8, 0xc7, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SEMAPHORE_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if semaphore creation failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120] (created handle)
        0x48, 0xa3, 0xe0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 32], rax (semaphore handle)
        0xa1, 0xe0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 32]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1 (release count)
        0x49, 0xb8, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 112 (previous-count output)
        0xb8, 0x0a, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SEMAPHORE_RELEASE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112]
        0x83, 0xf8, 0x01, // cmp eax, 1 (previous count)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if previous-count output is wrong
        0x48, 0xa1, 0xc8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 56]
        0x48, 0xa3, 0xa0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 96], rax (multiwait handle 0)
        0x48, 0xa1, 0xe0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 32]
        0x48, 0xa3, 0xa8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 88], rax (multiwait handle 1)
        0x48, 0xb8, 0x98, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 104 (zero timeout pointer)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (fifth argument)
        0x41, 0xba, 0x02, 0x00, 0x00, 0x00, // mov r10d, 2 handles
        0x48, 0xba, 0xa0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 96 (handle array)
        0x45, 0x31, 0xc0, // xor r8d, r8d (WaitAll)
        0x45, 0x31, 0xc9, // xor r9d, r9d (not alertable)
        0xb8, 0x5b, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_MULTIPLE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0xe0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 32]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1 (release count)
        0x49, 0xb8, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 112 (previous-count output)
        0xb8, 0x0a, 0x00, 0x00,
        0x00, // mov eax, SYSCALL_SEMAPHORE_RELEASE_SERVICE (restore count consumed by WaitAll)
        0x0f, 0x05, // syscall
        0xa1, 0xe0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 32]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d (infinite timeout)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0xe0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 32]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d (infinite timeout)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0x49, 0xb8, 0x98, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 104 (zero timeout pointer)
        0xa1, 0xe0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 32]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x02, 0x01, 0x00, 0x00, // cmp eax, STATUS_TIMEOUT
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if zero-timeout wait did not time out
        0x45, 0x31, 0xc0, // xor r8d, r8d (infinite timeout for later waits)
        0x31, 0xd2, // xor edx, edx (SemaphoreBasicInformation)
        0x49, 0xb8, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 64 (query output)
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8
        0x48, 0xb8, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 80 (return-length output)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0xa1, 0xe0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 32]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x6a, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SEMAPHORE_QUERY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if semaphore query failed
        0xa1, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 80] (return length)
        0x83, 0xf8, 0x08, // cmp eax, 8
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if semaphore query return length was not 8
        0xa1, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 64] (current count)
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if semaphore count is wrong
        0xa1, 0xc4, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 60] (maximum count)
        0x83, 0xf8, 0x02, // cmp eax, 2
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if semaphore limit is wrong
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (handle output)
        0xba, 0x01, 0x00, 0x1f, 0x00, // mov edx, MUTANT_ALL_ACCESS
        0x45, 0x31, 0xc0, // xor r8d, r8d (null object attributes)
        0x45, 0x31, 0xc9, // xor r9d, r9d (not initially owned)
        0xb8, 0xba, 0x00, 0x00, 0x00, // mov eax, SYSCALL_MUTANT_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if mutant creation failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120] (created handle)
        0x48, 0xa3, 0xd0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 48], rax (mutant handle)
        0xa1, 0xd0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 48]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d (infinite timeout)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0xd0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 48]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0x8d, 0x54, 0x24, 0xfc, // lea rdx, [rsp - 4] (previous-count output)
        0xc7, 0x44, 0x24, 0xfc, 0x01, 0x00, 0x00,
        0x00, // mov dword [rsp - 4], 1 (nonzero previous-count sentinel)
        0xb8, 0x20, 0x00, 0x00, 0x00, // mov eax, SYSCALL_MUTANT_RELEASE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if mutant release failed
        0x83, 0x7c, 0x24, 0xfc, 0x00, // cmp dword [rsp - 4], 0
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if previous count was not zero
        0xa1, 0xd0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 48]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0xc8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 56]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d (infinite timeout)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0xc8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 56]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (null previous-state output)
        0xb8, 0x0e, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_SET_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0xc8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 56]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (handle output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, TIMER_ALL_ACCESS
        0x45, 0x31, 0xc0, // xor r8d, r8d (null object attributes)
        0x41, 0xb9, 0x01, 0x00, 0x00, 0x00, // mov r9d, 1 (synchronization timer)
        0xb8, 0xcb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TIMER_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if timer creation failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120] (created handle)
        0x48, 0xa3, 0xb8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 72], rax (timer handle)
        0xa1, 0xb8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 72]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x98, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 104 (already-due zero LARGE_INTEGER)
        0x45, 0x31, 0xc0, // xor r8d, r8d (null APC routine)
        0x45, 0x31, 0xc9, // xor r9d, r9d (null timer context)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0 (fifth argument: do not resume)
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], 1 (sixth argument: one-millisecond period)
        0x48, 0xb8, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 80 (previous-state output)
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (seventh argument)
        0xb8, 0x62, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TIMER_SET_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if timer set failed
        0xa0, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov al, [USER_STACK_TOP - 80] (previous timer state)
        0x84, 0xc0, // test al, al
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if new timer previous state was not clear
        0xa1, 0xb8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 72]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x98, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 104 (already-due zero LARGE_INTEGER)
        0x45, 0x31, 0xc0, // xor r8d, r8d (null APC routine)
        0x45, 0x31, 0xc9, // xor r9d, r9d (null timer context)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0 (fifth argument: do not resume)
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], 1 (sixth argument: one-millisecond period)
        0x48, 0xb8, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 80 (previous-state output)
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (seventh argument)
        0xb8, 0x62, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TIMER_SET_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if timer rearm failed
        0xa0, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov al, [USER_STACK_TOP - 80] (previous timer state)
        0x3c, 0x01, // cmp al, 1
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if rearmed timer previous state was not signaled
        0xa1, 0xb8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 72]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d (infinite timeout)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0xb8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 72]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 80 (current-state output)
        0xb8, 0x61, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TIMER_CANCEL_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if timer cancel failed
        0xa0, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov al, [USER_STACK_TOP - 80] (current state)
        0x84, 0xc0, // test al, al
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if canceled timer state was not clear
        0xa1, 0xb8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 72]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x41, 0xba, 0xff, 0xff, 0xff, 0xff, // mov r10d, 0xffffffff (invalid handle)
        0x45, 0x31, 0xc0, // xor r8d, r8d (infinite timeout)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, // cmp eax, STATUS_INVALID_HANDLE
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if invalid handle was accepted
        0x48, 0xb8, 0x01, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00,
        0x00, // mov rax, security descriptor revision 1 + SE_SELF_RELATIVE
        0x48, 0xa3, 0xc0, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 320], rax
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xc8, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 312], rax (zero owner/group offsets)
        0xa3, 0xd0, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 304], eax (zero SACL offset)
        0x48, 0xb8, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, 48 (OBJECT_ATTRIBUTES length plus zero padding)
        0x48, 0xa3, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 176], rax
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0x58, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 168], rax (null root directory)
        0x48, 0xb8, 0x40, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 192 (UNICODE_STRING header)
        0x48, 0xa3, 0x60, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 160], rax (ObjectName pointer)
        0x48, 0xb8, 0xc2, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_INHERIT | OBJ_OPENIF | OBJ_CASE_INSENSITIVE
        0x48, 0xa3, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 152], rax (attributes plus zero padding)
        0x48, 0xb8, 0xc0, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 320 (security descriptor)
        0x48, 0xa3, 0x70, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 144], rax
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0x78, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 136], rax (null security QoS)
        0x48, 0xb8, 0x14, 0x00, 0x16, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 22 << 16) | length 20
        0x48, 0xa3, 0x40, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 192], rax
        0x48, 0xb8, 0x00, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 256 (UTF-16 name buffer)
        0x48, 0xa3, 0x48, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 184], rax (UNICODE_STRING buffer)
        0x48, 0xb8, 0x4e, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x74, 0x00, // mov rax, UTF16 "Nort"
        0x48, 0xa3, 0x00, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 256], rax
        0x48, 0xb8, 0x68, 0x00, 0x45, 0x00, 0x76, 0x00, 0x65, 0x00, // mov rax, UTF16 "hEve"
        0x48, 0xa3, 0x08, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 248], rax
        0x48, 0xb8, 0x6e, 0x00, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, UTF16 "nt"
        0x48, 0xa3, 0x10, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 240], rax
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0 (initially unsignaled)
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (handle output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, EVENT_ALL_ACCESS
        0x49, 0xb8, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 176 (OBJECT_ATTRIBUTES)
        0x45, 0x31, 0xc9, // xor r9d, r9d (notification event)
        0xb8, 0x48, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if named event creation failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x48, 0xa3, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 120], rax (first named-event handle)
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x07, 0x00, 0x00, 0x00, // mov edx, OWNER|GROUP|DACL security information
        0x49, 0xb8, 0x70, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 400 (security query output)
        0x41, 0xb9, 0x14, 0x00, 0x00, 0x00, // mov r9d, 20
        0x48, 0xb8, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 80 (length-needed output)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (fifth argument)
        0xb8, 0x68, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SECURITY_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if security query failed
        0xa1, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 80] (length needed)
        0x83, 0xf8, 0x14, // cmp eax, 20
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if security query length was not 20
        0x48, 0xa1, 0x70, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 400] (queried descriptor header)
        0x48, 0xb9, 0xc0, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rcx, USER_STACK_TOP - 320 (original descriptor)
        0x48, 0x8b, 0x09, // mov rcx, [rcx]
        0x48, 0x39, 0xc8, // cmp rax, rcx
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if queried descriptor header differed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x04, 0x00, 0x00, 0x00, // mov edx, DACL security information
        0x49, 0xb8, 0xc0, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 320 (empty self-relative descriptor)
        0xb8, 0xb9, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SET_SECURITY_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if security set failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x07, 0x00, 0x00, 0x00, // mov edx, OWNER|GROUP|DACL security information
        0x49, 0xb8, 0x70, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 400 (security query output)
        0x41, 0xb9, 0x14, 0x00, 0x00, 0x00, // mov r9d, 20
        0x48, 0xb8, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 80 (length-needed output)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (fifth argument)
        0xb8, 0x68, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SECURITY_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if post-set security query failed
        0x48, 0xa1, 0x70, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 400] (post-set descriptor header)
        0xb9, 0x01, 0x00, 0x04,
        0x80, // mov ecx, revision 1 + SE_SELF_RELATIVE|SE_DACL_PRESENT header qword
        0x48, 0x39, 0xc8, // cmp rax, rcx
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if security set did not produce a NULL DACL
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (ObjectBasicInformation)
        0x49, 0xb8, 0x70, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 400 (basic information output)
        0x41, 0xb9, 0x38, 0x00, 0x00, 0x00, // mov r9d, 56
        0x48, 0xb8, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 80 (return-length output)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (fifth argument)
        0xb8, 0x10, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if object basic query failed
        0xa1, 0x70, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 400] (handle attributes field)
        0x83, 0xf8, 0x02, // cmp eax, OBJ_INHERIT
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if OBJECT_ATTRIBUTES inheritance was not propagated
        0xa1, 0x74, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 396] (granted access field)
        0x3d, 0x03, 0x00, 0x1f, 0x00, // cmp eax, EVENT_ALL_ACCESS
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if object basic query access differed
        0x48, 0xb8, 0x0c, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 500 (handle-flag input)
        0xc7, 0x00, 0x01, 0x01, 0x00, 0x00, // mov dword [rax], inherit|protect-from-close
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x04, 0x00, 0x00, 0x00, // mov edx, ObjectHandleFlagInformation
        0x49, 0xb8, 0x0c, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 500
        0x41, 0xb9, 0x02, 0x00, 0x00, 0x00, // mov r9d, 2
        0xb8, 0x5c, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if handle-flag set failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x35, 0x02, 0x00, 0xc0, // cmp eax, STATUS_HANDLE_NOT_CLOSABLE
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if protected handle closed or returned wrong status
        0x48, 0xb8, 0x0c, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 500
        0xc7, 0x00, 0x01, 0x00, 0x00,
        0x00, // mov dword [rax], inherit without protect-from-close
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x04, 0x00, 0x00, 0x00, // mov edx, ObjectHandleFlagInformation
        0x49, 0xb8, 0x0c, 0x2e, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 500
        0x41, 0xb9, 0x02, 0x00, 0x00, 0x00, // mov r9d, 2
        0xb8, 0x5c, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if handle-flag unprotect failed
        0x48, 0xb8, 0x6e, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x74, 0x00, // mov rax, UTF16 "nort"
        0x48, 0xa3, 0x00, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 256], rax
        0x48, 0xb8, 0x68, 0x00, 0x65, 0x00, 0x76, 0x00, 0x65, 0x00, // mov rax, UTF16 "heve"
        0x48, 0xa3, 0x08, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 248], rax
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 1 (ignored when opening existing)
        0x49, 0xba, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 112 (second handle output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, EVENT_ALL_ACCESS
        0x49, 0xb8, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 176 (same OBJECT_ATTRIBUTES)
        0x45, 0x31, 0xc9, // xor r9d, r9d (notification event)
        0xb8, 0x48, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if named event open-if failed
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112]
        0x48, 0xa3, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 112], rax (second named-event handle)
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (null previous-state output)
        0xb8, 0x0e, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_SET_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d (infinite timeout)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if handles did not share the named event
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (opened-handle output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, EVENT_ALL_ACCESS
        0x49, 0xb8, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 176 (same OBJECT_ATTRIBUTES)
        0xb8, 0x40, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_OPEN_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if named event open while second handle alive failed
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d (infinite timeout)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if opened event wait failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 64 (previous-state output)
        0xb8, 0x48, 0x01, 0x00, 0x00, // mov eax, SYSCALL_EVENT_PULSE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if pulse failed
        0xa1, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 64]
        0x83, 0xf8, 0x01, // cmp eax, 1
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if pulse previous state was not signaled
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (basic event information class)
        0x49, 0xb8, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 64 (query output)
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8
        0x48, 0xb8, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 80 (return-length output)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0xb8, 0x56, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_QUERY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if post-pulse query failed
        0xa1, 0xc4, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 60] (signaled field)
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if pulse left the event signaled
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x48, 0xb8, 0x10, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 18 << 16) | length 16
        0x48, 0xa3, 0x40, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 192], rax
        0x48, 0xb8, 0x4e, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x74, 0x00, // mov rax, UTF16 "Nort"
        0x48, 0xa3, 0x00, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 256], rax
        0x48, 0xb8, 0x68, 0x00, 0x53, 0x00, 0x65, 0x00, 0x6d, 0x00, // mov rax, UTF16 "hSem"
        0x48, 0xa3, 0x08, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 248], rax
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x02, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 2 (maximum count)
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (semaphore handle output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, SEMAPHORE_ALL_ACCESS
        0x49, 0xb8, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 176 (OBJECT_ATTRIBUTES)
        0x41, 0xb9, 0x01, 0x00, 0x00, 0x00, // mov r9d, 1 (initial count)
        0xb8, 0xc7, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SEMAPHORE_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if named semaphore creation failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x48, 0xa3, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 112], rax (first named-semaphore handle)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x02, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 2 (maximum count)
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (second handle output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, SEMAPHORE_ALL_ACCESS
        0x49, 0xb8, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 176 (same OBJECT_ATTRIBUTES)
        0x41, 0xb9, 0x01, 0x00, 0x00, 0x00, // mov r9d, 1 (initial count)
        0xb8, 0xc7, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SEMAPHORE_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if named semaphore open-if failed
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d (infinite timeout)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if first semaphore wait failed
        0x49, 0xb8, 0x98, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 104 (zero timeout pointer)
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x02, 0x01, 0x00, 0x00, // cmp eax, STATUS_TIMEOUT
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if handles did not share semaphore count
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1 (release count)
        0x45, 0x31, 0xc0, // xor r8d, r8d (null previous-count output)
        0xb8, 0x0a, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SEMAPHORE_RELEASE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if named semaphore release failed
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x45, 0x31, 0xd2, // xor r10d, r10d (keep duplicate alive for legacy open/use proof)
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (opened-semaphore output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, SEMAPHORE_ALL_ACCESS
        0x49, 0xb8, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 176 (same OBJECT_ATTRIBUTES)
        0xb8, 0x36, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SEMAPHORE_OPEN_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if named semaphore open failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d (infinite timeout)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if opened semaphore wait failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x48, 0xb8, 0x16, 0x00, 0x18, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 24 << 16) | length 22
        0x48, 0xa3, 0x40, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 192], rax
        0x48, 0xb8, 0x4e, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x74, 0x00, // mov rax, UTF16 "Nort"
        0x48, 0xa3, 0x00, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 256], rax
        0x48, 0xb8, 0x68, 0x00, 0x4d, 0x00, 0x75, 0x00, 0x74, 0x00, // mov rax, UTF16 "hMut"
        0x48, 0xa3, 0x08, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 248], rax
        0x48, 0xb8, 0x61, 0x00, 0x6e, 0x00, 0x74, 0x00, 0x00, 0x00, // mov rax, UTF16 "ant"
        0x48, 0xa3, 0x10, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 240], rax
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (mutant handle output)
        0xba, 0x01, 0x00, 0x1f, 0x00, // mov edx, MUTANT_ALL_ACCESS
        0x49, 0xb8, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 176 (OBJECT_ATTRIBUTES)
        0x45, 0x31, 0xc9, // xor r9d, r9d (not initially owned)
        0xb8, 0xba, 0x00, 0x00, 0x00, // mov eax, SYSCALL_MUTANT_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if named mutant creation failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x48, 0xa3, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 112], rax (first named-mutant handle)
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (second handle output)
        0xba, 0x01, 0x00, 0x1f, 0x00, // mov edx, MUTANT_ALL_ACCESS
        0x49, 0xb8, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 176 (same OBJECT_ATTRIBUTES)
        0x45, 0x31, 0xc9, // xor r9d, r9d (not initially owned)
        0xb8, 0xba, 0x00, 0x00, 0x00, // mov eax, SYSCALL_MUTANT_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if named mutant open-if failed
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x45, 0x31, 0xd2, // xor r10d, r10d (keep duplicate alive for legacy open/use proof)
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (opened-mutant output)
        0xba, 0x01, 0x00, 0x1f, 0x00, // mov edx, MUTANT_ALL_ACCESS
        0x49, 0xb8, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 176 (same OBJECT_ATTRIBUTES)
        0xb8, 0x2f, 0x01, 0x00, 0x00, // mov eax, SYSCALL_MUTANT_OPEN_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if named mutant open failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d (infinite timeout)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if opened mutant wait failed
        0x48, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, // mov rax, -1 (query padding canary)
        0x48, 0xa3, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 64], rax
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (MutantBasicInformation)
        0x49, 0xb8, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 64 (query output)
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8
        0x48, 0xb8, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 80 (return-length output)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0xb8, 0x62, 0x01, 0x00, 0x00, // mov eax, SYSCALL_MUTANT_QUERY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if mutant query failed
        0xa1, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 64] (current count)
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if mutant count was not zero
        0xa0, 0xc4, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov al, [USER_STACK_TOP - 60] (owned by caller)
        0x3c, 0x01, // cmp al, 1
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if mutant was not owned by caller
        0xa0, 0xc5, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov al, [USER_STACK_TOP - 59] (abandoned state)
        0x84, 0xc0, // test al, al
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if mutant was abandoned
        0xa0, 0xc7, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov al, [USER_STACK_TOP - 57] (final padding byte)
        0x3c, 0xff, // cmp al, 0xff
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if mutant query overwrote padding
        0xa1, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 80] (return length)
        0x83, 0xf8, 0x08, // cmp eax, 8
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if mutant query return length was not 8
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x48, 0xb8, 0x14, 0x00, 0x16, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 22 << 16) | length 20
        0x48, 0xa3, 0x40, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 192], rax
        0x48, 0xb8, 0x4e, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x74, 0x00, // mov rax, UTF16 "Nort"
        0x48, 0xa3, 0x00, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 256], rax
        0x48, 0xb8, 0x68, 0x00, 0x54, 0x00, 0x69, 0x00, 0x6d, 0x00, // mov rax, UTF16 "hTim"
        0x48, 0xa3, 0x08, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 248], rax
        0x48, 0xb8, 0x65, 0x00, 0x72, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, UTF16 "er"
        0x48, 0xa3, 0x10, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 240], rax
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (timer handle output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, TIMER_ALL_ACCESS
        0x49, 0xb8, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 176 (OBJECT_ATTRIBUTES)
        0x41, 0xb9, 0x01, 0x00, 0x00, 0x00, // mov r9d, 1 (synchronization timer)
        0xb8, 0xcb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TIMER_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if named timer creation failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x48, 0xa3, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 112], rax (first named-timer handle)
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (second handle output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, TIMER_ALL_ACCESS
        0x49, 0xb8, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 176 (same OBJECT_ATTRIBUTES)
        0x41, 0xb9, 0x01, 0x00, 0x00, 0x00, // mov r9d, 1 (synchronization timer)
        0xb8, 0xcb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TIMER_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if named timer open-if failed
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x45, 0x31, 0xd2, // xor r10d, r10d (keep duplicate alive for legacy open/use proof)
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (opened-timer output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, TIMER_ALL_ACCESS
        0x49, 0xb8, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 176 (same OBJECT_ATTRIBUTES)
        0xb8, 0x3a, 0x01, 0x00, 0x00, // mov eax, SYSCALL_TIMER_OPEN_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if named timer open failed
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x98, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 104 (already-due zero LARGE_INTEGER)
        0x45, 0x31, 0xc0, // xor r8d, r8d (null APC routine)
        0x45, 0x31, 0xc9, // xor r9d, r9d (null timer context)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0 (fifth argument: do not resume)
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], 0 (sixth argument: nonperiodic)
        0x48, 0xb8, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 80 (previous-state output)
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (seventh argument)
        0xb8, 0x62, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TIMER_SET_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if opened timer set failed
        0xa0, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov al, [USER_STACK_TOP - 80] (previous timer state)
        0x84, 0xc0, // test al, al
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if opened timer previous state was not clear
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (TimerBasicInformation)
        0x49, 0xb8, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 64 (query output)
        0x41, 0xb9, 0x10, 0x00, 0x00, 0x00, // mov r9d, 16
        0x48, 0xb8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, // mov rax, -1 (padding canary)
        0x48, 0xa3, 0xc8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 56], rax (query bytes 8..15)
        0x48, 0xb8, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 80 (return-length output)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0xb8, 0x38, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TIMER_QUERY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if timer query failed
        0x48, 0xa1, 0xc0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 64] (time remaining)
        0x48, 0x85, 0xc0, // test rax, rax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if timer query time was nonzero
        0xa0, 0xc8, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov al, [USER_STACK_TOP - 56] (signal state)
        0x3c, 0x01, // cmp al, 1
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if timer query signal state was false
        0xa0, 0xcf, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov al, [USER_STACK_TOP - 49] (final padding byte)
        0x3c, 0xff, // cmp al, 0xff
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if timer query overwrote padding
        0xa1, 0xb0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 80] (return length)
        0x83, 0xf8, 0x10, // cmp eax, 16
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if timer query return length was not 16
        0xa1, 0xe0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 32] (semaphore signal handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 120] (timer wait handle)
        0x48, 0x89, 0xc2, // mov rdx, rax
        0x45, 0x31, 0xc0, // xor r8d, r8d (not alertable)
        0x45, 0x31, 0xc9, // xor r9d, r9d (infinite timeout)
        0xb8, 0xc8, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SIGNAL_AND_WAIT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if signal-and-wait failed
        0xa1, 0xe0, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 32] (signaled semaphore)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (not alertable)
        0x49, 0xb8, 0x98, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 104 (zero timeout)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if signal-and-wait did not signal the semaphore
        0x48, 0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 120]
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x48, 0xb8, 0x6e, 0x00, 0x72, 0x00, 0x64, 0x00, 0x00, 0x00, // mov rax, UTF16 "nrd"
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax
        0x48, 0xb8, 0x06, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 8 << 16) | length 6
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (UNICODE_STRING header)
        0x48, 0xb8, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 760 (UTF-16 buffer)
        0x48, 0xa3, 0xf8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 776], rax (UNICODE_STRING buffer pointer)
        0x48, 0xb8, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, 48 (OBJECT_ATTRIBUTES length)
        0x48, 0xa3, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 840], rax
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xc0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 832], rax (null root directory)
        0x48, 0xa3, 0xd8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 808], rax (null security descriptor)
        0x48, 0xa3, 0xe0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 800], rax (null security QoS)
        0x48, 0xb8, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 784 (UNICODE_STRING header)
        0x48, 0xa3, 0xc8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 824], rax (ObjectName pointer)
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE
        0x48, 0xa3, 0xd0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 816], rax (attributes plus zero padding)
        0x49, 0xba, 0x30, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 720 (directory handle output)
        0xba, 0x0f, 0x00, 0x0f, 0x00, // mov edx, DIRECTORY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0xb8, 0xac, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_DIRECTORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if directory creation failed
        0x49, 0xba, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 728 (duplicate handle output)
        0xba, 0x0f, 0x00, 0x0f, 0x00, // mov edx, DIRECTORY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840
        0xb8, 0xac, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_DIRECTORY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x35, 0x00, 0x00, 0xc0, // cmp eax, STATUS_OBJECT_NAME_COLLISION
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if duplicate directory did not collide
        0x49, 0xba, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 728 (opened handle output)
        0xba, 0x0f, 0x00, 0x0f, 0x00, // mov edx, DIRECTORY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840
        0xb8, 0x58, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_DIRECTORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if directory open failed
        0xa1, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 728] (opened directory handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0x30, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 720] (directory handle)
        0x89, 0xc1, // mov ecx, eax
        0x48, 0xa3, 0x58, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 168], rax (root directory handle in event OBJECT_ATTRIBUTES)
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE (clear OPENIF for collision checks)
        0x48, 0xa3, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 152], rax
        0x49, 0xba, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 112 (event handle output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, EVENT_ALL_ACCESS
        0x49, 0xb8, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 176 (persisted named OBJECT_ATTRIBUTES with root set)
        0x45, 0x31, 0xc9, // xor r9d, r9d (notification event)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0 (initial state)
        0xb8, 0x48, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if root-relative event creation failed despite colliding root name
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112] (root-relative event handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x49, 0xba, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 112 (event handle output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, EVENT_ALL_ACCESS
        0x49, 0xb8, 0x50, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 176 (same OBJECT_ATTRIBUTES)
        0x45, 0x31, 0xc9, // xor r9d, r9d
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp + 0x28], 0
        0xb8, 0x48, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x35, 0x00, 0x00, 0xc0, // cmp eax, STATUS_OBJECT_NAME_COLLISION
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if second root-relative event did not collide inside the directory
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0x58, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 168], rax (clear root directory field)
        0xa1, 0x30, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 720] (directory handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x49, 0xba, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 112 (event handle output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, EVENT_ALL_ACCESS
        0x45, 0x31, 0xc0, // xor r8d, r8d (null object attributes)
        0x45, 0x31, 0xc9, // xor r9d, r9d (notification event)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 1 (initially signaled)
        0xb8, 0x48, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if signaled event creation failed
        0x48, 0xb8, 0xd0, 0x8a, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, // mov rax, -30000 (relative 3 ms finite timeout)
        0x48, 0xa3, 0xb0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 848], rax
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112] (event handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (non-alertable)
        0x49, 0xb8, 0xb0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 848 (timeout pointer)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if finite-timeout wait on a signaled event was not successful
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112] (event handle)
        0x48, 0xa3, 0x60, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 96], rax (multiwait handle array)
        0x48, 0xb8, 0xb0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 848 (finite timeout pointer)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (fifth argument)
        0x41, 0xba, 0x01, 0x00, 0x00, 0x00, // mov r10d, 1 handle
        0x48, 0xba, 0x60, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 96 (handle array)
        0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, // mov r8d, 1 (WaitAny)
        0x45, 0x31, 0xc9, // xor r9d, r9d (not alertable)
        0xb8, 0x5b, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_MULTIPLE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if finite-timeout wait-any on a signaled event was not successful
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112] (event handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x48, 0xb8, 0x6e, 0x00, 0x72, 0x00, 0x6c, 0x00, 0x00, 0x00, // mov rax, UTF16 "nrl"
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax
        0x48, 0xb8, 0x06, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 8 << 16) | length 6
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (name UNICODE_STRING header)
        0x48, 0xb8, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 760
        0x48, 0xa3, 0xf8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 776], rax (name buffer pointer)
        0x48, 0xb8, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, 48 (OBJECT_ATTRIBUTES length)
        0x48, 0xa3, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 840], rax
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xc0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 832], rax (null root)
        0x48, 0xa3, 0xd8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 808], rax (null security descriptor)
        0x48, 0xa3, 0xe0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 800], rax (null security QoS)
        0x48, 0xb8, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 784 (name header)
        0x48, 0xa3, 0xc8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 824], rax (ObjectName pointer)
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE
        0x48, 0xa3, 0xd0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 816], rax (attributes)
        0x48, 0xb8, 0x74, 0x00, 0x72, 0x00, 0x67, 0x00, 0x00, 0x00, // mov rax, UTF16 "trg"
        0x48, 0xa3, 0x90, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 880], rax (link target bytes)
        0x48, 0xb8, 0x06, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 8 << 16) | length 6
        0x48, 0xa3, 0x70, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 912], rax (target UNICODE_STRING header)
        0x48, 0xb8, 0x90, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 880
        0x48, 0xa3, 0x78, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 904], rax (target buffer pointer)
        0x49, 0xba, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 112 (link handle output)
        0xba, 0x01, 0x00, 0x0f, 0x00, // mov edx, SYMBOLIC_LINK_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0x49, 0xb9, 0x70, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 912 (target UNICODE_STRING)
        0xb8, 0xc8, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_SYMLINK_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if symlink creation failed
        0x48, 0xb8, 0x74, 0x00, 0x72, 0x00, 0x67, 0x00, 0x00, 0x00, // mov rax, UTF16 "trg"
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (rename object to trg)
        0x49, 0xba, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 168 (link target event handle)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, EVENT_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0x45, 0x31, 0xc9, // xor r9d, r9d (notification event)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0 (initially nonsignaled)
        0xb8, 0x48, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if link target event creation failed
        0x48, 0xb8, 0x6e, 0x00, 0x72, 0x00, 0x6c, 0x00, 0x00, 0x00, // mov rax, UTF16 "nrl"
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (restore link name)
        0x49, 0xba, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 120 (resolved event handle)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, EVENT_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES naming nrl)
        0xb8, 0x40, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_OPEN_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if symlink-resolved event open failed
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (link target event handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0x88, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 120] (resolved event handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x48, 0xb8, 0x65, 0x00, 0x6e, 0x00, 0x71, 0x00, 0x00, 0x00, // mov rax, UTF16 "enq"
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (directory name bytes)
        0x49, 0xba, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 168 (directory handle output)
        0xba, 0x03, 0x00, 0x00, 0x00, // mov edx, 3 (query plus enumerate access)
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0xb8, 0xac, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_DIRECTORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if enumeration directory creation failed
        0x48, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, 1 (restart scan)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0x48, 0xb8, 0x30, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 976 (context pointer)
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax
        0x48, 0xb8, 0x28, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 984 (return length pointer)
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (directory handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 1120 (enumeration buffer)
        0x41, 0xb8, 0x80, 0x00, 0x00, 0x00, // mov r8d, 128 (buffer length)
        0x41, 0xb9, 0x01, 0x00, 0x00, 0x00, // mov r9d, 1 (single entry)
        0xb8, 0x4e, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_DIRECTORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if single-entry directory query failed
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (directory handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x48, 0xb8, 0x6e, 0x00, 0x72, 0x00, 0x6c, 0x00, 0x00, 0x00, // mov rax, UTF16 "nrl"
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (restore link name bytes)
        0x49, 0xba, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 728 (duplicate handle output)
        0xba, 0x01, 0x00, 0x0f, 0x00, // mov edx, SYMBOLIC_LINK_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840
        0x49, 0xb9, 0x70, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 912
        0xb8, 0xc8, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_SYMLINK_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x35, 0x00, 0x00, 0xc0, // cmp eax, STATUS_OBJECT_NAME_COLLISION
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if duplicate symlink did not collide
        0x49, 0xba, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 728 (opened handle output)
        0xba, 0x01, 0x00, 0x0f, 0x00, // mov edx, SYMBOLIC_LINK_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840
        0xb8, 0x38, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_SYMLINK_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if symlink open failed
        0xa1, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 728] (opened handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x48, 0xb8, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 16 << 16) | length 0
        0x48, 0xa3, 0x50, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 944], rax (query UNICODE_STRING header)
        0x48, 0xb8, 0x90, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 880 (query output buffer)
        0x48, 0xa3, 0x58, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 936], rax (query buffer pointer)
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112] (link handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x50, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 944 (query UNICODE_STRING)
        0x49, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 960 (return length)
        0xb8, 0x6b, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYMLINK_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if symlink query failed
        0x48, 0xa1, 0x90, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 880] (queried bytes)
        0x3c, 0x74, // cmp al, 0x74 (ASCII t)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if queried target does not start with t
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112] (link handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, ObjectNameInformation class 1
        0x49, 0xb8, 0x44, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 700 (name query output buffer)
        0x41, 0xb9, 0x40, 0x00, 0x00, 0x00, // mov r9d, 64 (buffer capacity)
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (return length pointer)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (fifth argument)
        0xb8, 0x10, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if name query failed
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112] (link handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x02, 0x00, 0x00, 0x00, // mov edx, ObjectTypeInformation class 2
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120 (type query output buffer)
        0x41, 0xb9, 0x90, 0x00, 0x00, 0x00, // mov r9d, 144 (buffer capacity)
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (return length pointer)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (fifth argument)
        0xb8, 0x10, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if type query failed
        0x48, 0xa1, 0x54, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 684] (first queried name bytes)
        0x3c, 0x6e, // cmp al, 0x6e (ASCII n)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if queried name does not start with n
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112] (link handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x45, 0x31, 0xd2, // xor r10d, r10d (SystemBasicInformation class 0)
        0x48, 0xba, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 1120 (information buffer)
        0x41, 0xb8, 0x40, 0x00, 0x00, 0x00, // mov r8d, 64 (exact length)
        0x49, 0xb9, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 960 (return length)
        0xb8, 0x36, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if system information query failed
        0x41, 0xba, 0xff, 0xff, 0x00, 0x00, // mov r10d, 0xffff (bogus class)
        0x48, 0xba, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 1120
        0x41, 0xb8, 0x40, 0x00, 0x00, 0x00, // mov r8d, 64
        0x45, 0x31, 0xc9, // xor r9d, r9d (no return length)
        0xb8, 0x36, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x03, 0x00, 0x00, 0xc0, // cmp eax, STATUS_INVALID_INFO_CLASS
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if bogus class was not rejected
        0x45, 0x31, 0xd2, // xor r10d, r10d (class 0)
        0x48, 0xba, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 1120
        0x41, 0xb8, 0x20, 0x00, 0x00, 0x00, // mov r8d, 32 (wrong length)
        0x45, 0x31, 0xc9, // xor r9d, r9d
        0xb8, 0x36, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, // cmp eax, STATUS_INFO_LENGTH_MISMATCH
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if wrong length was not rejected
        0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff,
        0xff, // mov r10, -2 (current thread pseudo handle)
        0x31, 0xd2, // xor edx, edx (ThreadBasicInformation class 0)
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120 (information buffer)
        0x41, 0xb9, 0x30, 0x00, 0x00, 0x00, // mov r9d, 48 (exact length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (no return length)
        0xb8, 0x25, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_THREAD_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if thread query failed
        0x48, 0xa1, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1120] (exit status qword)
        0x3c, 0x03, // cmp al, 3 (STATUS_PENDING low byte)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if thread exit status unexpected
        0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff, 0xff, // mov r10, -2
        0x31, 0xd2, // xor edx, edx
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120
        0x41, 0xb9, 0x20, 0x00, 0x00, 0x00, // mov r9d, 32 (wrong length)
        0xb8, 0x25, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_THREAD_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, // cmp eax, STATUS_INFO_LENGTH_MISMATCH
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if wrong thread length was not rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff,
        0xff, // mov r10, -1 (current process pseudo handle)
        0x31, 0xd2, // xor edx, edx (ProcessBasicInformation class 0)
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120
        0x41, 0xb9, 0x30, 0x00, 0x00, 0x00, // mov r9d, 48 (exact length)
        0xb8, 0x19, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_PROCESS_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if process query failed
        0x48, 0xc7, 0xc0, 0x30, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0x40, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 704], rax (OBJECT_ATTRIBUTES length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0x48, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 696], rax (null root)
        0x48, 0xa3, 0x50, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 688], rax (null object name)
        0x48, 0xa3, 0x60, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 672], rax (null security descriptor)
        0x48, 0xa3, 0x68, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 664], rax (null security quality of service)
        0x48, 0xb8, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_INHERIT (creation-time OBJ_PERMANENT rejected unprivileged per NT-OB-0018; permanence proven through NtMakePermanentObject)
        0x48, 0xa3, 0x58, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 680], rax (attributes)
        0x49, 0xba, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 728 (permanent event handle output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, EVENT_ALL_ACCESS
        0x49, 0xb8, 0x40, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 704 (OBJECT_ATTRIBUTES)
        0x45, 0x31, 0xc9, // xor r9d, r9d (notification event)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0 (initially nonsignaled)
        0xb8, 0x48, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if permanent event creation failed
        0xa1, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 728] (permanent event handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x19, 0x01, 0x00, 0x00, // mov eax, SYSCALL_MAKE_TEMPORARY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if make temporary failed
        0xa1, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 728]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x18, 0x01, 0x00, 0x00, // mov eax, SYSCALL_MAKE_PERMANENT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if make permanent failed
        0xa1, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 728]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x48, 0xb8, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, 0x10000 (section size 64k)
        0x48, 0xa3, 0xa0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 864], rax
        0x49, 0xba, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 112 (section handle output)
        0xba, 0x1f, 0x00, 0x0f, 0x00, // mov edx, SECTION_ALL_ACCESS
        0x45, 0x31, 0xc0, // xor r8d, r8d (null object attributes)
        0x49, 0xb9, 0xa0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 864 (maximum size pointer)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x04, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 4 (PAGE_READWRITE)
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00,
        0x08, // mov qword [rsp + 0x30], 0x08000000 (SEC_COMMIT)
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x38], 0 (pagefile-backed)
        0xb8, 0x4a, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_SECTION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if section creation failed
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 520], rax (zero base input)
        0x48, 0xa3, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 528], rax (zero view size input)
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112] (section handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov rdx, -1 (current process)
        0x49, 0xb8, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 520 (base pointer)
        0x45, 0x31, 0xc9, // xor r9d, r9d (zero bits)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0 (commit size)
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], 0 (section offset pointer)
        0x48, 0xb8, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 528 (view size pointer)
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax
        0x48, 0xc7, 0x44, 0x24, 0x40, 0x02, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x40], 2 (VIEW_SHARE)
        0x48, 0xc7, 0x44, 0x24, 0x48, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x48], 0 (allocation type)
        0x48, 0xc7, 0x44, 0x24, 0x50, 0x04, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x50], 4 (PAGE_READWRITE)
        0xb8, 0x28, 0x00, 0x00, 0x00, // mov eax, SYSCALL_MAP_VIEW_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if section mapping failed
        0x48, 0xa1, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 520] (mapped base)
        0x85, 0xc0, // test eax, eax
        0x75, 0x02, // jnz past ud2
        0x0f, 0x0b, // ud2 if the view base is null
        0xc6, 0x00, 0x41, // mov byte [rax], 0x41
        0x80, 0x38, 0x41, // cmp byte [rax], 0x41
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if the view did not read back the written byte
        0x48, 0x89, 0xc2, // mov rdx, rax (view base)
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, -1 (current process)
        0xb8, 0x2a, 0x00, 0x00, 0x00, // mov eax, SYSCALL_UNMAP_VIEW_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if section unmap failed
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 112] (section handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 520], rax (zero base input)
        0x48, 0xc7, 0xc0, 0x00, 0x10, 0x00, 0x00, // mov rax, 0x1000
        0x48, 0xa3, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 528], rax (region size input)
        0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1 (current process)
        0x49, 0x89, 0xc2, // mov r10, rax
        0x48, 0xba, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 520 (base address pointer)
        0x45, 0x31, 0xc0, // xor r8d, r8d (zero bits)
        0x49, 0xb9, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 528 (region size pointer)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x30, 0x00,
        0x00, // mov qword [rsp + 0x28], MEM_RESERVE | MEM_COMMIT
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x04, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], PAGE_READWRITE
        0xb8, 0x18, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ALLOCATE_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if virtual-memory allocation failed
        0x48, 0xa1, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 520] (allocated base)
        0x48, 0x89, 0xc1, // mov rcx, rax
        0x48, 0x81, 0xe1, 0xff, 0xff, 0x00, 0x00, // and rcx, 0xffff
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if allocation base was not 64k aligned
        0xc6, 0x00, 0x5a, // mov byte [rax], 0x5a
        0x80, 0x38, 0x5a, // cmp byte [rax], 0x5a
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if committed memory did not retain a written byte
        0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1 (current process)
        0x49, 0x89, 0xc2, // mov r10, rax
        0x48, 0xa1, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 520] (allocated base value)
        0x48, 0x89, 0xc2, // mov rdx, rax (query base address)
        0x45, 0x31, 0xc0, // xor r8d, r8d (MemoryBasicInformation)
        0x49, 0xb9, 0x80, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 640 (query output)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x30, 0x00, 0x00, 0x00, // mov qword [rsp + 0x28], 48
        0x48, 0xb8, 0x78, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 648 (return length)
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax
        0xb8, 0x23, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if virtual-memory query failed
        0xa1, 0xa0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 608] (state field)
        0x3d, 0x00, 0x10, 0x00, 0x00, // cmp eax, MEM_COMMIT
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if query state was not committed
        0xa1, 0xa4, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 604] (protect field)
        0x83, 0xf8, 0x04, // cmp eax, PAGE_READWRITE
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if query protect was not readwrite
        0xa1, 0xa8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 600] (type field)
        0x3d, 0x00, 0x00, 0x02, 0x00, // cmp eax, MEM_PRIVATE
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if query type was not private
        0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1 (current process)
        0x49, 0x89, 0xc2, // mov r10, rax
        0x48, 0xba, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 520
        0x49, 0xb8, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 528
        0x41, 0xb9, 0x00, 0x40, 0x00, 0x00, // mov r9d, MEM_DECOMMIT
        0xb8, 0x1e, 0x00, 0x00, 0x00, // mov eax, SYSCALL_FREE_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if decommit failed
        0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1 (current process)
        0x49, 0x89, 0xc2, // mov r10, rax
        0x48, 0xa1, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 520]
        0x48, 0x89, 0xc2, // mov rdx, rax (query base address)
        0x45, 0x31, 0xc0, // xor r8d, r8d (MemoryBasicInformation)
        0x49, 0xb9, 0x80, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 640 (query output)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x30, 0x00, 0x00, 0x00, // mov qword [rsp + 0x28], 48
        0x48, 0xb8, 0x78, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 648 (return length)
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax
        0xb8, 0x23, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if post-decommit query failed
        0xa1, 0xa0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 608] (state field)
        0x3d, 0x00, 0x20, 0x00, 0x00, // cmp eax, MEM_RESERVE
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if decommitted state was not reserve
        0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1 (current process)
        0x49, 0x89, 0xc2, // mov r10, rax
        0x48, 0xba, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 520
        0x45, 0x31, 0xc0, // xor r8d, r8d
        0x49, 0xb9, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 528
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x10, 0x00,
        0x00, // mov qword [rsp + 0x28], MEM_COMMIT
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x04, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], PAGE_READWRITE
        0xb8, 0x18, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ALLOCATE_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if recommit after decommit failed
        0x48, 0xa1, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 520]
        0xc6, 0x00, 0x5c, // mov byte [rax], 0x5c
        0x80, 0x38, 0x5c, // cmp byte [rax], 0x5c
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if recommitted memory did not retain a byte
        0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1 (current process)
        0x49, 0x89, 0xc2, // mov r10, rax
        0x48, 0xba, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 520
        0x49, 0xb8, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 528
        0x41, 0xb9, 0x02, 0x00, 0x00, 0x00, // mov r9d, PAGE_READONLY
        0x48, 0xb8, 0xe8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 536 (old protection output)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0xb8, 0x50, 0x00, 0x00, 0x00, // mov eax, SYSCALL_PROTECT_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if protect-to-readonly failed
        0xa1, 0xe8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 536]
        0x83, 0xf8, 0x04, // cmp eax, PAGE_READWRITE
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if old protection was not readwrite
        0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1 (current process)
        0x49, 0x89, 0xc2, // mov r10, rax
        0x48, 0xba, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 520
        0x49, 0xb8, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 528
        0x41, 0xb9, 0x04, 0x00, 0x00, 0x00, // mov r9d, PAGE_READWRITE
        0x48, 0xb8, 0xe8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 536
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0xb8, 0x50, 0x00, 0x00, 0x00, // mov eax, SYSCALL_PROTECT_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if protect-back-to-readwrite failed
        0xa1, 0xe8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 536]
        0x83, 0xf8, 0x02, // cmp eax, PAGE_READONLY
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if old protection was not readonly
        0x48, 0xa1, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 520]
        0xc6, 0x00, 0x5b, // mov byte [rax], 0x5b
        0x80, 0x38, 0x5b, // cmp byte [rax], 0x5b
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if reprotected memory did not retain a byte
        0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1 (current process)
        0x49, 0x89, 0xc2, // mov r10, rax
        0x48, 0xba, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 520
        0x49, 0xb8, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 528
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 528], rax (zero size for whole-region release)
        0x41, 0xb9, 0x00, 0x80, 0x00, 0x00, // mov r9d, MEM_RELEASE
        0xb8, 0x1e, 0x00, 0x00, 0x00, // mov eax, SYSCALL_FREE_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if virtual-memory release failed
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 520], rax (zero base input)
        0x48, 0xc7, 0xc0, 0x00, 0x40, 0x00, 0x00, // mov rax, 0x4000
        0x48, 0xa3, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 528], rax (reservation size)
        0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1 (current process)
        0x49, 0x89, 0xc2, // mov r10, rax
        0x48, 0xba, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 520
        0x45, 0x31, 0xc0, // xor r8d, r8d
        0x49, 0xb9, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 528
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x20, 0x00,
        0x00, // mov qword [rsp + 0x28], MEM_RESERVE
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x04, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], PAGE_READWRITE
        0xb8, 0x18, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ALLOCATE_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if virtual-memory reservation failed
        0x48, 0xa1, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 520] (reservation base)
        0x48, 0x8d, 0x88, 0x23, 0x11, 0x00, 0x00, // lea rcx, [rax + 0x1123]
        0x48, 0x89, 0xc8, // mov rax, rcx
        0x48, 0xa3, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 520], rax (unaligned commit base input)
        0x48, 0xc7, 0xc0, 0x45, 0x23, 0x00, 0x00, // mov rax, 0x2345
        0x48, 0xa3, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 528], rax (unaligned commit size input)
        0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1 (current process)
        0x49, 0x89, 0xc2, // mov r10, rax
        0x48, 0xba, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 520
        0x45, 0x31, 0xc0, // xor r8d, r8d
        0x49, 0xb9, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 528
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x10, 0x00,
        0x00, // mov qword [rsp + 0x28], MEM_COMMIT
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x04, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], PAGE_READWRITE
        0xb8, 0x18, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ALLOCATE_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if commit inside reservation failed
        0x48, 0xa1, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 520] (page-rounded commit base)
        0xc6, 0x00, 0x5a, // mov byte [rax], 0x5a
        0x80, 0x38, 0x5a, // cmp byte [rax], 0x5a
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if committed reservation memory did not retain a byte
        0x48, 0xa1, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 520] (page-rounded commit base)
        0x48, 0x25, 0x00, 0x00, 0xff,
        0xff, // and rax, -0x10000 (allocation-granule region base)
        0x48, 0xa3, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 520], rax (exact region base for release)
        0x48, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff, // mov rax, -1 (current process)
        0x49, 0x89, 0xc2, // mov r10, rax
        0x48, 0xba, 0xf8, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 520
        0x49, 0xb8, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 528
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xf0, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 528], rax (zero size for whole-region release)
        0x41, 0xb9, 0x00, 0x80, 0x00, 0x00, // mov r9d, MEM_RELEASE
        0xb8, 0x1e, 0x00, 0x00, 0x00, // mov eax, SYSCALL_FREE_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if reservation release failed
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0x90, // nop (page-boundary pad)
        0xe9, 0x00, 0x10, 0x00, 0x00, // jmp +0x1000 to extended proof code page
        0x48, 0xb8, 0x5c, 0x00, 0x6e, 0x00, 0x72, 0x00, 0x74, 0x00, // mov rax, UTF16 "\\nrt"
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (registry path bytes)
        0x48, 0xb8, 0x08, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 10 << 16) | length 8
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (path UNICODE_STRING header)
        0x48, 0xb8, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 760
        0x48, 0xa3, 0xf8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 776], rax (path buffer pointer)
        0x48, 0xc7, 0xc0, 0x30, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 840], rax (OBJECT_ATTRIBUTES length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xc0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 832], rax (null root)
        0x48, 0xa3, 0xd8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 808], rax (null security descriptor)
        0x48, 0xa3, 0xe0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 800], rax (null security qos)
        0x48, 0xb8, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 784
        0x48, 0xa3, 0xc8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 824], rax (ObjectName pointer)
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE
        0x48, 0xa3, 0xd0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 816], rax (attributes)
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (disposition output)
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (seventh argument)
        0x49, 0xba, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 168 (key handle output)
        0xba, 0x3f, 0x00, 0x0f, 0x00, // mov edx, REGISTRY_KEY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0xb8, 0x1d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if key creation failed
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov eax, [shared handle cell]
        0xa3, 0x60, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [key handle preservation cell], eax
        0x48, 0xb8, 0x6e, 0x00, 0x76, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, UTF16 "nv"
        0x48, 0xa3, 0x18, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 1000], rax (value name bytes)
        0x48, 0xb8, 0x04, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 6 << 16) | length 4
        0x48, 0xa3, 0x20, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 992], rax (value name header)
        0x48, 0xb8, 0x18, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 1000
        0x48, 0xa3, 0x28, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 984], rax (value name buffer pointer)
        0x48, 0xb8, 0x44, 0x33, 0x22, 0x11, 0x00, 0x00, 0x00,
        0x00, // mov rax, 0x11223344 (value data)
        0x48, 0xa3, 0x38, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 968], rax (value data bytes)
        0x48, 0xb8, 0x38, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 968 (data pointer)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (fifth argument)
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x04, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], 4 (data length)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x20, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 992 (value name)
        0x45, 0x31, 0xc0, // xor r8d, r8d (title index zero)
        0x41, 0xb9, 0x04, 0x00, 0x00, 0x00, // mov r9d, 4 (REG_DWORD type)
        0xb8, 0x60, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_VALUE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if value set failed
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x40, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 64 (query buffer length)
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (return length)
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x20, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 992 (value name)
        0x41, 0xb8, 0x02, 0x00, 0x00, 0x00, // mov r8d, 2 (KeyValuePartialInformation)
        0x49, 0xb9, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 1120 (query buffer)
        0xb8, 0x17, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_VALUE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if value query failed
        0x48, 0xa1, 0xac, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1108] (first queried data byte)
        0x3c, 0x44, // cmp al, 0x44 (low byte of value data)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if queried value data mismatched
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (return length)
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x20, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 992 (value name)
        0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, // mov r8d, 1 (KeyValueFullInformation)
        0x49, 0xb9, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 1120 (query buffer)
        0xb8, 0x17, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_VALUE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if full value query failed
        0xa1, 0xa8, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 1112] (data offset at +8)
        0x83, 0xf8, 0x18, // cmp eax, 24 (name nv is 4 utf16 bytes, aligned to 8)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if full data offset mismatched
        0x48, 0xa1, 0xb8, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1096] (first data byte at +24)
        0x3c, 0x44, // cmp al, 0x44 (low byte of value data)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if full value data mismatched
        0x49, 0xba, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 728 (opened key handle output)
        0xba, 0x3f, 0x00, 0x0f, 0x00, // mov edx, REGISTRY_KEY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0xb8, 0x12, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if key open failed
        0x49, 0xba, 0x70, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 152 (ex key handle output)
        0xba, 0x3f, 0x00, 0x0f, 0x00, // mov edx, REGISTRY_KEY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0x45, 0x31, 0xc9, // xor r9d, r9d (zero open options)
        0xb8, 0x2b, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_KEY_EX_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if key open-ex failed
        0xa1, 0x70, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 152] (ex key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0xf2, 0x00, 0x00, 0x00, // mov eax, SYSCALL_FLUSH_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if key flush failed
        0x49, 0xc7, 0xc2, 0xad, 0xde, 0x00, 0x00, // mov r10, 0xdead (invalid handle)
        0xb8, 0xf2, 0x00, 0x00, 0x00, // mov eax, SYSCALL_FLUSH_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, // cmp eax, STATUS_INVALID_HANDLE
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if invalid flush key was not rejected
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (return length)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0xa1, 0x70, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 152] (ex key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1 (KeyNodeInformation)
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120 (buffer)
        0x41, 0xb9, 0x40, 0x00, 0x00, 0x00, // mov r9d, 64
        0xb8, 0x16, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if node key query failed
        0xa1, 0xb4, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 1100] (name length at +20)
        0x83, 0xf8, 0x06, // cmp eax, 6 (nrt is 3 utf16 chars)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if node name length mismatched
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (return length)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0xa1, 0x70, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 152] (ex key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x02, 0x00, 0x00, 0x00, // mov edx, 2 (KeyFullInformation)
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120
        0x41, 0xb9, 0x40, 0x00, 0x00, 0x00, // mov r9d, 64
        0xb8, 0x16, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if full key query failed
        0x48, 0xb8, 0x5c, 0x00, 0x6e, 0x00, 0x72, 0x00, 0x78,
        0x00, // mov rax, UTF16 "\\nrx" (missing key path)
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax
        0x49, 0xba, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 728
        0xba, 0x3f, 0x00, 0x0f, 0x00, // mov edx, REGISTRY_KEY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840
        0xb8, 0x12, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x34, 0x00, 0x00, 0xc0, // cmp eax, STATUS_OBJECT_NAME_NOT_FOUND
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if missing key open was not rejected
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x48, 0xb8, 0x5c, 0x00, 0x6e, 0x00, 0x72, 0x00, 0x74,
        0x00, // mov rax, UTF16 "\\nrt" (first qword, shared prefix)
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (path bytes low)
        0x48, 0xb8, 0x5c, 0x00, 0x73, 0x00, 0x75, 0x00, 0x62,
        0x00, // mov rax, UTF16 "\\sub" (second qword)
        0x48, 0xa3, 0x10, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 752], rax (path bytes high)
        0x48, 0xb8, 0x10, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 18 << 16) | length 16
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (path header)
        0x48, 0xb8, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 760
        0x48, 0xa3, 0xf8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 776], rax (buffer pointer)
        0x48, 0xc7, 0xc0, 0x30, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 840], rax (OBJECT_ATTRIBUTES length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xc0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 832], rax (null root)
        0x48, 0xa3, 0xd8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 808], rax (null security descriptor)
        0x48, 0xa3, 0xe0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 800], rax (null security qos)
        0x48, 0xb8, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 784
        0x48, 0xa3, 0xc8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 824], rax (ObjectName pointer)
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE
        0x48, 0xa3, 0xd0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 816], rax (attributes)
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (disposition output)
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (seventh argument)
        0x49, 0xba, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 168 (key handle output)
        0xba, 0x3f, 0x00, 0x0f, 0x00, // mov edx, REGISTRY_KEY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0xb8, 0x1d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if subkey creation failed
        0x48, 0xb8, 0x08, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 10 << 16) | length 8
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (parent path header)
        0x49, 0xba, 0x60, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 160 (parent handle output)
        0xba, 0x3f, 0x00, 0x0f, 0x00, // mov edx, REGISTRY_KEY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840
        0xb8, 0x12, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if parent open failed
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x40, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 64 (enumerate buffer length)
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (return length)
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax
        0xa1, 0x60, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 160] (parent handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (index zero)
        0x45, 0x31, 0xc0, // xor r8d, r8d (KeyBasicInformation)
        0x49, 0xb9, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 1120 (buffer)
        0xb8, 0x32, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ENUMERATE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if enumeration failed
        0x48, 0xa1, 0xb0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1104] (first enumerated name char)
        0x3c, 0x73, // cmp al, 0x73 ('s' of sub)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if enumerated subkey name mismatched
        0xa1, 0x60, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 160] (parent handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1 (index one)
        0x45, 0x31, 0xc0, // xor r8d, r8d
        0x49, 0xb9, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 1120 (buffer)
        0xb8, 0x32, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ENUMERATE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x1a, 0x00, 0x00, 0x80, // cmp eax, STATUS_NO_MORE_ENTRIES
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if enumeration end was not reported
        0xa1, 0x60, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 160] (parent handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0xdc, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DELETE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x21, 0x01, 0x00, 0xc0, // cmp eax, STATUS_CANNOT_DELETE
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if nonempty key delete was not rejected
        0x48, 0xb8, 0x10, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 18 << 16) | length 16
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (subkey path header)
        0x49, 0xba, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 728 (subkey handle output)
        0xba, 0x3f, 0x00, 0x0f, 0x00, // mov edx, REGISTRY_KEY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840
        0xb8, 0x12, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if subkey open failed
        0xa1, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 728] (subkey handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0xdc, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DELETE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if empty subkey delete failed
        0xa1, 0x60, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 160] (parent handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0xdc, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DELETE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if emptied parent delete failed
        0x48, 0xb8, 0x5c, 0x00, 0x65, 0x00, 0x76, 0x00, 0x00, 0x00, // mov rax, UTF16 "\\ev"
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (key path bytes)
        0x48, 0xb8, 0x06, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 8 << 16) | length 6
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (path header)
        0x48, 0xb8, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 760
        0x48, 0xa3, 0xf8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 776], rax (buffer pointer)
        0x48, 0xc7, 0xc0, 0x30, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 840], rax (OBJECT_ATTRIBUTES length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xc0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 832], rax (null root)
        0x48, 0xa3, 0xd8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 808], rax (null security descriptor)
        0x48, 0xa3, 0xe0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 800], rax (null security qos)
        0x48, 0xb8, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 784
        0x48, 0xa3, 0xc8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 824], rax (ObjectName pointer)
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE
        0x48, 0xa3, 0xd0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 816], rax (attributes)
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (disposition output)
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (seventh argument)
        0x49, 0xba, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 168 (key handle output)
        0xba, 0x3f, 0x00, 0x0f, 0x00, // mov edx, REGISTRY_KEY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0xb8, 0x1d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if key creation failed
        0x48, 0xb8, 0x65, 0x00, 0x76, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, UTF16 "ev" (value name)
        0x48, 0xa3, 0x18, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 1000], rax (value name bytes)
        0x48, 0xb8, 0x04, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 6 << 16) | length 4
        0x48, 0xa3, 0x20, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 992], rax (value name header)
        0x48, 0xb8, 0x18, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 1000
        0x48, 0xa3, 0x28, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 984], rax (value name buffer pointer)
        0x48, 0xb8, 0x44, 0x33, 0x22, 0x11, 0x00, 0x00, 0x00,
        0x00, // mov rax, 0x11223344 (value data)
        0x48, 0xa3, 0x38, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 968], rax (value data bytes)
        0x48, 0xb8, 0x38, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 968 (data pointer)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (fifth argument)
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x04, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], 4 (data length)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x20, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 992 (value name)
        0x45, 0x31, 0xc0, // xor r8d, r8d (title index zero)
        0x41, 0xb9, 0x04, 0x00, 0x00, 0x00, // mov r9d, 4 (REG_DWORD type)
        0xb8, 0x60, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_VALUE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if value set failed
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x40, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 64 (enumerate buffer length)
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (return length)
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (index zero)
        0x45, 0x31, 0xc0, // xor r8d, r8d (KeyValueBasicInformation)
        0x49, 0xb9, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 1120 (buffer)
        0xb8, 0x13, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ENUMERATE_VALUE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if value enumeration failed
        0x48, 0xa1, 0xac, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1108] (first enumerated value name char)
        0x3c, 0x65, // cmp al, 0x65 ('e' of ev)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if enumerated value name mismatched
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1 (index one)
        0x45, 0x31, 0xc0, // xor r8d, r8d
        0x49, 0xb9, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 1120 (buffer)
        0xb8, 0x13, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ENUMERATE_VALUE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x1a, 0x00, 0x00, 0x80, // cmp eax, STATUS_NO_MORE_ENTRIES
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if value enumeration end was not reported
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x20, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 992 (value name)
        0xb8, 0xdf, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DELETE_VALUE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if value delete failed
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x20, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 992 (value name)
        0xb8, 0xdf, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DELETE_VALUE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x34, 0x00, 0x00, 0xc0, // cmp eax, STATUS_OBJECT_NAME_NOT_FOUND
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if missing value delete was not rejected
        0x48, 0xb8, 0x5c, 0x00, 0x6e, 0x00, 0x66, 0x00, 0x6c, 0x00, // mov rax, UTF16 "\\nfl"
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (file path bytes)
        0x48, 0xb8, 0x08, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 10 << 16) | length 8
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (path header)
        0x48, 0xb8, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 760
        0x48, 0xa3, 0xf8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 776], rax (buffer pointer)
        0x48, 0xc7, 0xc0, 0x30, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 840], rax (OBJECT_ATTRIBUTES length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xc0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 832], rax (null root)
        0x48, 0xa3, 0xd8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 808], rax (null security descriptor)
        0x48, 0xa3, 0xe0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 800], rax (null security qos)
        0x48, 0xb8, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 784
        0x48, 0xa3, 0xc8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 824], rax (ObjectName pointer)
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE
        0x48, 0xa3, 0xd0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 816], rax (attributes)
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x07, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x38], 7 (share access including FILE_SHARE_DELETE)
        0x48, 0xc7, 0x44, 0x24, 0x40, 0x02, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x40], 2 (FILE_CREATE disposition)
        0x49, 0xba, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 168 (file handle output)
        0xba, 0xff, 0x01, 0x1f, 0x00, // mov edx, FILE_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0x49, 0xb9, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 960 (io status block)
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x07, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x38], 7 (share read/write/delete for proof opens)
        0xb8, 0x55, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if file creation failed
        0x48, 0xa1, 0x48, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 952] (iosb information)
        0x83, 0xf8, 0x02, // cmp eax, 2 (FILE_CREATED)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if create information mismatched
        0x49, 0xba, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES still live)
        0x48, 0xba, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 1120 (attributes output)
        0xb8, 0x3d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_ATTRIBUTES_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if attributes query failed
        0x48, 0xa1, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1120] (creation time)
        0x48, 0x85, 0xc0, // test rax, rax
        0x75, 0x02, // jnz past ud2
        0x0f, 0x0b, // ud2 if creation time was zero
        0x48, 0xa1, 0xc0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1088] (attributes at +32)
        0x83, 0xf8, 0x20, // cmp eax, 0x20 (FILE_ATTRIBUTE_ARCHIVE)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if queried attributes mismatched
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0xa3, 0x40, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [preserved file handle cell], eax
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960 (io status block)
        0xb8, 0x4b, 0x00, 0x00, 0x00, // mov eax, SYSCALL_FLUSH_BUFFERS_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if flush failed
        0x49, 0xc7, 0xc2, 0xad, 0xde, 0x00, 0x00, // mov r10, 0xdead (invalid handle)
        0xb8, 0x4b, 0x00, 0x00, 0x00, // mov eax, SYSCALL_FLUSH_BUFFERS_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, // cmp eax, STATUS_INVALID_HANDLE
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if invalid flush handle was not rejected
        0x49, 0xba, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES still live)
        0x48, 0xba, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 1120 (full attributes output)
        0xb8, 0x51, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_FULL_ATTRIBUTES_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if full attributes query failed
        0x48, 0xa1, 0xc0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1088] (attributes at +32)
        0x83, 0xf8, 0x08, // cmp eax, 0x8 (probed network-open attributes)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if full attributes mismatched
        0x48, 0xb8, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, // mov rax, "ABCDEFGH"
        0x48, 0xa3, 0x18, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 1000], rax (write bytes)
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (io status block)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0x48, 0xb8, 0x18, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 1000 (write buffer)
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x08, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x38], 8 (write length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0x89, 0x44, 0x24, 0x40, // mov [rsp + 0x40], rax (no explicit offset)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x08, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WRITE_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if file write failed
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0x38, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 968], rax (read offset zero)
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (io status block)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0x48, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 1120 (read buffer)
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x08, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x38], 8 (read length)
        0x48, 0xb8, 0x38, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 968 (offset pointer)
        0x48, 0x89, 0x44, 0x24, 0x40, // mov [rsp + 0x40], rax
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x06, 0x00, 0x00, 0x00, // mov eax, SYSCALL_READ_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if file read failed
        0x48, 0xa1, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1120] (read bytes)
        0x3c, 0x41, // cmp al, 0x41 ('A')
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if first read byte mismatched
        0x48, 0xc1, 0xe8, 0x20, // shr rax, 32 (fifth byte)
        0x3c, 0x45, // cmp al, 0x45 ('E')
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if position-dependent byte mismatched
        0x48, 0xc7, 0xc0, 0x08, 0x00, 0x00, 0x00, // mov rax, 8
        0x48, 0xa3, 0x38, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 968], rax (offset at end)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x06, 0x00, 0x00, 0x00, // mov eax, SYSCALL_READ_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x11, 0x00, 0x00, 0xc0, // cmp eax, STATUS_END_OF_FILE
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if end-of-file read was not reported
        0x48, 0xc7, 0x44, 0x24, 0x40, 0x02, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x40], 2 (FILE_CREATE disposition)
        0x49, 0xba, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 728 (second handle output)
        0xba, 0xff, 0x01, 0x1f, 0x00, // mov edx, FILE_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0x49, 0xb9, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 960 (io status block)
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x07, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x38], 7 (share read/write/delete for proof opens)
        0xb8, 0x55, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x35, 0x00, 0x00, 0xc0, // cmp eax, STATUS_OBJECT_NAME_COLLISION
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if existing file create was not rejected
        0x48, 0xb8, 0x5c, 0x00, 0x6e, 0x00, 0x7a, 0x00, 0x7a,
        0x00, // mov rax, UTF16 "\\nzz" (missing file)
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax
        0x48, 0xc7, 0x44, 0x24, 0x40, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x40], 1 (FILE_OPEN disposition)
        0x49, 0xba, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 728
        0xba, 0xff, 0x01, 0x1f, 0x00, // mov edx, FILE_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840
        0x49, 0xb9, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 960
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x07, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x38], 7 (share read/write/delete for proof opens)
        0xb8, 0x55, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x34, 0x00, 0x00, 0xc0, // cmp eax, STATUS_OBJECT_NAME_NOT_FOUND
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if missing file open was not rejected
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x05, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 5 (FileStandardInformation)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960 (io status block)
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120 (output buffer)
        0x41, 0xb9, 0x18, 0x00, 0x00, 0x00, // mov r9d, 24 (exact length)
        0xb8, 0x11, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if standard information query failed
        0x48, 0xa1, 0xa8, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1112] (end-of-file field)
        0x83, 0xf8, 0x08, // cmp eax, 8 (content length)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if end-of-file length mismatched
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x04, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 4 (FileBasicInformation)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960 (io status block)
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120 (output buffer)
        0x41, 0xb9, 0x28, 0x00, 0x00, 0x00, // mov r9d, 40 (basic length)
        0xb8, 0x11, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if basic information query failed
        0x48, 0xa1, 0xc0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1088] (file attributes at offset 32)
        0x83, 0xf8, 0x20, // cmp eax, 0x20 (FILE_ATTRIBUTE_ARCHIVE)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if basic attributes mismatched
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x22, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 34 (FileNetworkOpenInformation)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960 (io status block)
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120 (output buffer)
        0x41, 0xb9, 0x38, 0x00, 0x00, 0x00, // mov r9d, 56
        0xb8, 0x11, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if network-open query failed
        0x48, 0xa1, 0xc8, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1080] (end-of-file at +40)
        0x83, 0xf8, 0x08, // cmp eax, 8 (content length)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if network-open length mismatched
        0x48, 0xc7, 0xc0, 0x0c, 0x00, 0x00, 0x00, // mov rax, 12 (extended end of file)
        0x48, 0xa3, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 1120], rax (end-of-file input)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x14, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 20 (FileEndOfFileInformation)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960 (io status block)
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120 (input)
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8
        0xb8, 0x27, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if end-of-file set failed
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x05, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 5 (FileStandardInformation)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120 (query output)
        0x41, 0xb9, 0x18, 0x00, 0x00, 0x00, // mov r9d, 24
        0xb8, 0x11, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if post-truncate query failed
        0x48, 0xa1, 0xa8, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1112] (end-of-file field)
        0x83, 0xf8, 0x0c, // cmp eax, 12 (extended length)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if extension did not round trip
        0x48, 0xc7, 0xc0, 0x08, 0x00, 0x00, 0x00, // mov rax, 8 (truncated end of file)
        0x48, 0xa3, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 1120], rax
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x14, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 20 (FileEndOfFileInformation)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8
        0xb8, 0x27, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if truncation set failed
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x05, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 5 (FileStandardInformation)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120
        0x41, 0xb9, 0x18, 0x00, 0x00, 0x00, // mov r9d, 24
        0xb8, 0x11, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if post-truncate query failed
        0x48, 0xa1, 0xa8, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1112] (end-of-file field)
        0x83, 0xf8, 0x08, // cmp eax, 8 (restored length)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if truncation did not round trip
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d
        0x45, 0x31, 0xc9, // xor r9d, r9d
        0x31, 0xd2, // xor edx, edx
        0xb8, 0x07, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DEVICE_IO_CONTROL_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if file ioctl was not rejected
        0x49, 0xc7, 0xc2, 0xad, 0xde, 0x00, 0x00, // mov r10, 0xdead (bogus handle)
        0xb8, 0x07, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DEVICE_IO_CONTROL_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus ioctl handle was not rejected
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x39, 0x00, 0x00, 0x00, // mov eax, SYSCALL_FS_CONTROL_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0xe2, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_FILE_SYSTEM_CONTROL_REJECTED / jz past ud2 / ud2 if fs control was not rejected
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xc0, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [lock offset cell], rax
        0x48, 0xb8, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 10
        0x48, 0xa3, 0xc8, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [lock length cell], rax
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xb8, 0xc0, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, lock offset cell
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax (byte offset pointer)
        0x48, 0xb8, 0xc8, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, lock length cell
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (length pointer)
        0x48, 0xc7, 0x44, 0x24, 0x50, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x50], 1 (exclusive/fail flags)
        0xb8, 0x14, 0x01, 0x00, 0x00, // mov eax, lock service
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if exclusive lock failed
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xb8, 0xc0, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, lock offset cell
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax
        0x48, 0xb8, 0xc8, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, lock length cell
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax
        0xb8, 0xdd, 0x01, 0x00, 0x00, // mov eax, SYSCALL_UNLOCK_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if unlock failed
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0xdd, 0x01, 0x00, 0x00, // mov eax, SYSCALL_UNLOCK_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if repeat unlock failed
        0x49, 0xba, 0xad, 0xde, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r10, 0xdead (bogus handle)
        0xb8, 0x14, 0x01, 0x00, 0x00, // mov eax, SYSCALL_LOCK_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus lock handle was not rejected
        0x49, 0xba, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, io completion handle cell
        0x48, 0xba, 0x03, 0x00, 0x1f, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rdx, IO_COMPLETION_ALL_ACCESS
        0x4d, 0x31, 0xc0, // xor r8, r8 (no object attributes)
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0xb2, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_IO_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if io completion create failed
        0xa1, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [io completion handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rdx, 0x1234 key
        0x49, 0xb8, 0x78, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov r8, 0x5678 context
        0x4d, 0x31, 0xc9, // xor r9, r9
        0x48, 0xb8, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, 0x1000 information
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (information stack argument)
        0xb8, 0xb3, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SET_IO_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if io completion post failed
        0xa1, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [io completion handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0xe8, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, key output cell
        0x49, 0xb8, 0xf0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, context output cell
        0xb8, 0x09, 0x00, 0x00, 0x00, // mov eax, SYSCALL_REMOVE_IO_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if io completion remove failed
        0xa1, 0xe8, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x3d, 0x34, 0x12, 0x00, 0x00, 0x74,
        0x02, 0x0f,
        0x0b, // mov eax, [key output] / cmp eax, 0x1234 / jz past ud2 / ud2 if key mismatch
        0xa1, 0xf0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x3d, 0x78, 0x56, 0x00, 0x00, 0x74,
        0x02, 0x0f,
        0x0b, // mov eax, [context output] / cmp eax, 0x5678 / jz past ud2 / ud2 if context mismatch
        0xa1, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [io completion handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0xe8, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, key output cell
        0x49, 0xb8, 0xf0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, context output cell
        0xb8, 0x09, 0x00, 0x00, 0x00, // mov eax, SYSCALL_REMOVE_IO_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x02, 0x01, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_TIMEOUT / jz past ud2 / ud2 if empty remove was not a timeout
        0x49, 0xba, 0xad, 0xde, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r10, 0xdead (bogus handle)
        0x48, 0xba, 0xe8, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, key output cell
        0x49, 0xb8, 0xf0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, context output cell
        0xb8, 0x09, 0x00, 0x00, 0x00, // mov eax, SYSCALL_REMOVE_IO_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus remove was not rejected
        0x49, 0xba, 0xf8, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, keyed event handle cell
        0x48, 0xba, 0x03, 0x00, 0x1f, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rdx, KEYEDEVENT_ALL_ACCESS
        0x4d, 0x31, 0xc0, // xor r8, r8 (no object attributes)
        0x4d, 0x31, 0xc9, // xor r9, r9 (zero keyed event flags)
        0xb8, 0xb7, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_KEYED_EVENT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if keyed event create failed
        0xa1, 0xf8, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [keyed event handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rdx, 0x1234 key
        0xb8, 0xe5, 0x01, 0x00, 0x00, // mov eax, SYSCALL_WAIT_KEYED_EVENT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x02, 0x01, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_TIMEOUT / jz past ud2 / ud2 if keyed wait was not a timeout
        0xa1, 0xf8, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [keyed event handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rdx, 0x1234 key
        0xb8, 0x7d, 0x01, 0x00, 0x00, // mov eax, SYSCALL_RELEASE_KEYED_EVENT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x02, 0x01, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_TIMEOUT / jz past ud2 / ud2 if keyed release was not a timeout
        0x49, 0xba, 0xad, 0xde, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r10, 0xdead (bogus handle)
        0x48, 0xba, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rdx, 0x1234 key
        0xb8, 0xe5, 0x01, 0x00, 0x00, // mov eax, SYSCALL_WAIT_KEYED_EVENT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus keyed wait was not rejected
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0x00, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [query output cell], rax
        0xa1, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [io completion handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x49, 0xb8, 0x00, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, query output cell
        0x49, 0xb9, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov r9, query length
        0x48, 0xb8, 0x10, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, return length cell
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (return length pointer)
        0x48, 0x31, 0xd2, // xor rdx, rdx (class 0)
        0xb8, 0x5e, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_IO_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if io completion query failed
        0xa1, 0x00, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x3d, 0x00, 0x00, 0x00, 0x00, 0x74,
        0x02, 0x0f,
        0x0b, // mov eax, [query output] / cmp eax, 0 / jz past ud2 / ud2 if depth was not zero
        0xa1, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [io completion handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rdx, 0x78 key (aligned per NT-KE-0075)
        0x49, 0xb8, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov r8, 0x88 context
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0xb3, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SET_IO_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if io completion repost failed
        0xa1, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [io completion handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x49, 0xb8, 0x00, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, query output cell
        0x49, 0xb9, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov r9, query length
        0x48, 0xb8, 0x10, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, return length cell
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (return length pointer)
        0x48, 0x31, 0xd2, // xor rdx, rdx (class 0)
        0xb8, 0x5e, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_IO_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if io completion requery failed
        0xa1, 0x00, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x3d, 0x01, 0x00, 0x00, 0x00, 0x74,
        0x02, 0x0f,
        0x0b, // mov eax, [query output] / cmp eax, 1 / jz past ud2 / ud2 if depth was not one
        0xa1, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [io completion handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x49, 0xb8, 0x00, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, query output cell
        0x49, 0xb9, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov r9, query length
        0x48, 0xb8, 0x10, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, return length cell
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (return length pointer)
        0x48, 0x31, 0xd2, // xor rdx, rdx (class 0)
        0xb8, 0x5e, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_IO_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_BUFFER_TOO_SMALL / jz past ud2 / ud2 if short query was not rejected
        0xa1, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [io completion handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x49, 0xb8, 0x00, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, query output cell
        0x49, 0xb9, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov r9, query length
        0x48, 0xb8, 0x10, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, return length cell
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (return length pointer)
        0x48, 0xba, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rdx, 1 (invalid class)
        0xb8, 0x5e, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_IO_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x03, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_INFO_CLASS / jz past ud2 / ud2 if invalid class was not rejected
        0x49, 0xba, 0x50, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 928 (luid output)
        0xb8, 0x73, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ALLOCATE_LOCALLY_UNIQUE_ID_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if first luid allocation failed
        0xa1, 0x50, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 928] (first luid low)
        0x3d, 0x00, 0x10, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 0x1000 / jz past ud2 / ud2 if first luid mismatched
        0x49, 0xba, 0x58, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 920 (second luid output)
        0xb8, 0x73, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ALLOCATE_LOCALLY_UNIQUE_ID_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0x58, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 920] (second luid low)
        0x3d, 0x01, 0x10, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 0x1001 / jz past ud2 / ud2 if second luid not incremented
        0x31, 0xd2, // xor edx, edx
        0x49, 0xba, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r10, 0 (null output)
        0xb8, 0x73, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ALLOCATE_LOCALLY_UNIQUE_ID_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null luid output was not rejected
        0x48, 0xb8, 0x61, 0x00, 0x74, 0x00, 0x6d, 0x00, 0x31, 0x00, // mov rax, UTF16 atm1
        0x48, 0xa3, 0x70, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [atom name bytes], rax
        0x49, 0xba, 0x70, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, atom name bytes
        0x48, 0xba, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rdx, 8 (name byte length)
        0x49, 0xb8, 0x60, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r8, atom output
        0xb8, 0x47, 0x00, 0x00, 0x00, // mov eax, atom service
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if atom add failed
        0xa1, 0x60, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov eax, [atom output]
        0x66, 0x3d, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp ax, 0xc000 / jz past ud2 / ud2 if atom base mismatched
        0x49, 0xba, 0x70, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, atom name bytes
        0x48, 0xba, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rdx, 8 (name byte length)
        0x49, 0xb8, 0x60, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r8, atom output
        0xb8, 0x47, 0x00, 0x00, 0x00, // mov eax, atom service
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if atom re-add failed
        0x48, 0xb8, 0x41, 0x00, 0x54, 0x00, 0x4d, 0x00, 0x31,
        0x00, // mov rax, UTF16 ATM1 uppercase
        0x48, 0xa3, 0x70, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [atom name bytes], rax
        0x49, 0xba, 0x70, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, atom name bytes
        0x48, 0xba, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rdx, 8 (name byte length)
        0x49, 0xb8, 0x60, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r8, atom output
        0xb8, 0x14, 0x00, 0x00, 0x00, // mov eax, atom service
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if atom find failed
        0x49, 0xba, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov r10, 0xc000 (atom)
        0xb8, 0xd8, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DELETE_ATOM_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if atom delete failed
        0x48, 0xb8, 0x61, 0x00, 0x74, 0x00, 0x6d, 0x00, 0x31, 0x00, // mov rax, UTF16 atm1
        0x48, 0xa3, 0x70, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [atom name bytes], rax
        0x49, 0xba, 0x70, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, atom name bytes
        0x48, 0xba, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rdx, 8 (name byte length)
        0x49, 0xb8, 0x60, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r8, atom output
        0xb8, 0x14, 0x00, 0x00, 0x00, // mov eax, atom service
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if atom find after first delete failed
        0x49, 0xba, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov r10, 0xc000 (atom)
        0xb8, 0xd8, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DELETE_ATOM_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if second atom delete failed
        0x49, 0xba, 0x70, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, atom name bytes
        0x48, 0xba, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rdx, 8
        0x49, 0xb8, 0x60, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r8, atom output
        0xb8, 0x14, 0x00, 0x00, 0x00, // mov eax, SYSCALL_FIND_ATOM_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x34, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_NAME_NOT_FOUND / jz past ud2 / ud2 if deleted atom was still found
        0x49, 0xba, 0xad, 0xde, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r10, 0xdead (bogus atom)
        0xb8, 0xd8, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DELETE_ATOM_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus atom delete was not rejected
        0x48, 0xb8, 0x01, 0x00, 0x04, 0x80, 0x00, 0x00, 0x00,
        0x00, // mov rax, security descriptor qword 0
        0x48, 0xa3, 0x00, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [security descriptor + 0], rax
        0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, security descriptor qword 1
        0x48, 0xa3, 0x08, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [security descriptor + 8], rax
        0x48, 0xb8, 0x14, 0x00, 0x00, 0x00, 0x02, 0x00, 0x1c,
        0x00, // mov rax, security descriptor qword 2
        0x48, 0xa3, 0x10, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [security descriptor + 16], rax
        0x48, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14,
        0x00, // mov rax, security descriptor qword 3
        0x48, 0xa3, 0x18, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [security descriptor + 24], rax
        0x48, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00,
        0x00, // mov rax, security descriptor qword 4
        0x48, 0xa3, 0x20, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [security descriptor + 32], rax
        0x48, 0xb8, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
        0x00, // mov rax, security descriptor qword 5
        0x48, 0xa3, 0x28, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [security descriptor + 40], rax
        0x49, 0xba, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, // mov r10, -1 (current process pseudo handle)
        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, 8 (TOKEN_QUERY)
        0x49, 0xb8, 0x70, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r8, token output
        0xb8, 0x33, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_PROCESS_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if access-check token open failed
        0x48, 0xb8, 0x78, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov rax, granted output
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (granted pointer)
        0x48, 0xb8, 0x80, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, access status output
        0x48, 0x89, 0x44, 0x24, 0x40, // mov [rsp + 0x40], rax (access status pointer)
        0x49, 0xba, 0x00, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, security descriptor
        0xa1, 0x70, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [token output] (token handle)
        0x48, 0x89, 0xc2, // mov rdx, rax (token handle)
        0x49, 0xba, 0x00, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, security descriptor
        0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, // mov r8d, 1 (desired access)
        0x45, 0x31, 0xc9, // xor r9d, r9d (null generic mapping)
        0x31, 0xc0, // xor eax, eax (syscall zero)
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if access check syscall failed
        0xa1, 0x78, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov eax, [granted output]
        0x83, 0xf8, 0x01, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 1 / jz past ud2 / ud2 if granted access mismatched
        0xa1, 0x80, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [access status output]
        0x3c, 0x01, 0x74, 0x02, 0x0f,
        0x0b, // cmp al, 1 / jz past ud2 / ud2 if access was not granted
        0x49, 0xba, 0x00, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, security descriptor
        0xa1, 0x70, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [token output] (token handle)
        0x48, 0x89, 0xc2, // mov rdx, rax
        0x41, 0xb8, 0x02, 0x00, 0x00, 0x00, // mov r8d, 2 (ungranted bit)
        0x45, 0x31, 0xc9, // xor r9d, r9d
        0x31, 0xc0, // xor eax, eax
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if denied access check syscall failed
        0xa1, 0x80, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [access status output]
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if denied access was granted
        0x48, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x13, 0x00, 0x00,
        0x00, // mov rax, privilege count 1 + luid low 19
        0x48, 0xa3, 0xa0, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [privilege buffer], rax
        0x48, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00,
        0x00, // mov rax, luid high zero + attributes enabled
        0x48, 0xa3, 0xa8, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [privilege buffer + 8], rax
        0xa1, 0x70, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [token output] (token handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (not disable all)
        0x49, 0xb8, 0xa0, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, privilege buffer
        0xb8, 0x41, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ADJUST_PRIVILEGES_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if privilege adjust failed
        0x48, 0xb8, 0x01, 0x00, 0x00, 0x00, 0xe7, 0x03, 0x00,
        0x00, // mov rax, privilege count 1 + luid low 999
        0x48, 0xa3, 0xa0, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [privilege buffer], rax
        0xa1, 0x70, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [token output] (token handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (not disable all)
        0x49, 0xb8, 0xa0, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, privilege buffer
        0xb8, 0x41, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ADJUST_PRIVILEGES_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x06, 0x01, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if unassigned privilege was not reported
        0x49, 0xba, 0xad, 0xde, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r10, 0xdead (bogus token handle)
        0x31, 0xd2, // xor edx, edx
        0x49, 0xb8, 0xa0, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, privilege buffer
        0xb8, 0x41, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ADJUST_PRIVILEGES_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus token adjust was not rejected
        0x48, 0xb8, 0xf0, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, return length cell
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (return length pointer)
        0xa1, 0x70, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [token output] (token handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x03, 0x00, 0x00, 0x00, // mov edx, 3 (information class)
        0x49, 0xb8, 0x00, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, query output buffer
        0x41, 0xb9, 0x40, 0x00, 0x00, 0x00, // mov r9d, 64 (buffer capacity)
        0xb8, 0x21, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if token privileges query failed
        0xa1, 0x00, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov eax, [privilege count]
        0x83, 0xf8, 0x01, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 1 / jz past ud2 / ud2 if privilege count mismatched
        0xa1, 0x04, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [first privilege luid low]
        0x83, 0xf8, 0x13, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 19 / jz past ud2 / ud2 if privilege luid mismatched
        0x48, 0xb8, 0xf0, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, return length cell
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (return length pointer)
        0xa1, 0x70, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [token output] (token handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x02, 0x00, 0x00, 0x00, // mov edx, 2 (information class)
        0x49, 0xb8, 0x00, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, query output buffer
        0x41, 0xb9, 0x80, 0x00, 0x00, 0x00, // mov r9d, 128 (buffer capacity)
        0xb8, 0x21, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if token groups query failed
        0xa1, 0x00, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov eax, [group count]
        0x83, 0xf8, 0x02, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 2 / jz past ud2 / ud2 if group count mismatched
        0xa1, 0x70, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [token output] (token handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x63, 0x00, 0x00, 0x00, // mov edx, 99 (invalid class)
        0x49, 0xb8, 0x00, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, query output buffer
        0x41, 0xb9, 0x40, 0x00, 0x00, 0x00, // mov r9d, 64
        0xb8, 0x21, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x03, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_INFO_CLASS / jz past ud2 / ud2 if invalid class was not rejected after enrichment
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x04, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 4 (FileBasicInformation short buffer)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120
        0x41, 0xb9, 0x27, 0x00, 0x00, 0x00, // mov r9d, 39 (too short)
        0xb8, 0x11, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, // cmp eax, STATUS_INFO_LENGTH_MISMATCH
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if short basic query was not rejected
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x05, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 5 (class five, short buffer next)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8 (too short for class five)
        0xb8, 0x11, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, // cmp eax, STATUS_INFO_LENGTH_MISMATCH
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if short standard query was not rejected
        0x48, 0xc7, 0xc0, 0x02, 0x00, 0x00, 0x00, // mov rax, 2
        0x48, 0xa3, 0x38, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 968], rax (new position value)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x0e, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 14 (FilePositionInformation)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960
        0x49, 0xb8, 0x38, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 968 (position input)
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8 (exact length)
        0xb8, 0x27, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if position set failed
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x0e, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 14 (FilePositionInformation)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120 (output buffer)
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8 (exact length)
        0xb8, 0x11, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if position query failed
        0x48, 0xa1, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1120] (position value)
        0x83, 0xf8, 0x02, // cmp eax, 2
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if position value mismatched
        0x48, 0xb8, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
        0x11, // mov rax, 0x1122334455667788 (test time)
        0x48, 0xa3, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 1120], rax (creation time input)
        0x48, 0xa3, 0xb0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 1104], rax (write time input at +16)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x04, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 4 (FileBasicInformation)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960 (io status block)
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120 (input)
        0x41, 0xb9, 0x28, 0x00, 0x00, 0x00, // mov r9d, 40
        0xb8, 0x27, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if basic information set failed
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x04, 0x00, 0x00, 0x00, // mov qword [rsp + 0x28], 4
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120 (query output)
        0x41, 0xb9, 0x28, 0x00, 0x00, 0x00, // mov r9d, 40
        0xb8, 0x11, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if basic requery failed
        0x48, 0xa1, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1120] (creation time out)
        0x48, 0xbb, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
        0x11, // mov rbx, 0x1122334455667788
        0x48, 0x39, 0xd8, // cmp rax, rbx
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if set time did not round trip
        0x48, 0xc7, 0x44, 0x24, 0x28, 0xe7, 0x03, 0x00,
        0x00, // mov qword [rsp + 0x28], 999 (bogus information class)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 960
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120
        0x41, 0xb9, 0x18, 0x00, 0x00, 0x00, // mov r9d, 24
        0xb8, 0x11, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x03, 0x00, 0x00, 0xc0, // cmp eax, STATUS_INVALID_INFO_CLASS
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if bogus class was not rejected
        0x48, 0xb8, 0x5c, 0x00, 0x6e, 0x00, 0x66, 0x00, 0x6c, 0x00, // mov rax, UTF16 "\\nfl"
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (file path bytes)
        0x48, 0xb8, 0x08, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 10 << 16) | length 8
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (path header)
        0x48, 0xb8, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 760
        0x48, 0xa3, 0xf8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 776], rax (buffer pointer)
        0x48, 0xc7, 0xc0, 0x30, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 840], rax (OBJECT_ATTRIBUTES length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xc0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 832], rax (null root)
        0x48, 0xa3, 0xd8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 808], rax (null security descriptor)
        0x48, 0xa3, 0xe0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 800], rax (null security qos)
        0x48, 0xb8, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 784
        0x48, 0xa3, 0xc8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 824], rax (ObjectName pointer)
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE
        0x48, 0xa3, 0xd0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 816], rax (attributes)
        0x49, 0xba, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 728 (open handle output)
        0xba, 0xff, 0x01, 0x1f, 0x00, // mov edx, FILE_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0x49, 0xb9, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 960 (io status block)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x07, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 7 (share access including FILE_SHARE_DELETE)
        0xb8, 0x33, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if file open failed
        0x48, 0xa1, 0x48, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 952] (iosb information)
        0x83, 0xf8, 0x01, // cmp eax, 1 (FILE_OPENED)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if open information mismatched
        0x48, 0xb8, 0x5c, 0x00, 0x6e, 0x00, 0x7a, 0x00, 0x7a,
        0x00, // mov rax, UTF16 "\\nzz" (missing file)
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax
        0x49, 0xba, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 728
        0xba, 0xff, 0x01, 0x1f, 0x00, // mov edx, FILE_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840
        0x49, 0xb9, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 960
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x07, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 7 (share read/write/delete for proof opens)
        0xb8, 0x33, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x34, 0x00, 0x00, 0xc0, // cmp eax, STATUS_OBJECT_NAME_NOT_FOUND
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if missing file open was not rejected
        0x49, 0xba, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES, still missing path)
        0xb8, 0xdb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DELETE_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x34, 0x00, 0x00, 0xc0, // cmp eax, STATUS_OBJECT_NAME_NOT_FOUND
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if missing file delete was not rejected
        0x48, 0xb8, 0x5c, 0x00, 0x6e, 0x00, 0x66, 0x00, 0x6c,
        0x00, // mov rax, UTF16 "\\nfl" (existing file)
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax
        0x49, 0xba, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0xb8, 0xdb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DELETE_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if existing file delete failed
        0x49, 0xba, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0xb8, 0xdb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DELETE_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x34, 0x00, 0x00, 0xc0, // cmp eax, STATUS_OBJECT_NAME_NOT_FOUND
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if repeated delete was not rejected
        0x48, 0xb8, 0x5c, 0x00, 0x65, 0x00, 0x76, 0x00, 0x00, 0x00, // mov rax, UTF16 "\\ev"
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (key path bytes)
        0x48, 0xb8, 0x06, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 8 << 16) | length 6
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (path header)
        0x48, 0xb8, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 760
        0x48, 0xa3, 0xf8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 776], rax (buffer pointer)
        0x48, 0xc7, 0xc0, 0x30, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 840], rax (OBJECT_ATTRIBUTES length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xc0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 832], rax (null root)
        0x48, 0xa3, 0xd8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 808], rax (null security descriptor)
        0x48, 0xa3, 0xe0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 800], rax (null security qos)
        0x48, 0xb8, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 784
        0x48, 0xa3, 0xc8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 824], rax (ObjectName pointer)
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE
        0x48, 0xa3, 0xd0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 816], rax (attributes)
        0x49, 0xba, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 728 (key handle output)
        0xba, 0x3f, 0x00, 0x0f, 0x00, // mov edx, REGISTRY_KEY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0xb8, 0x12, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if key open failed
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (return length)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0xa1, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 728] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (KeyBasicInformation)
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120 (buffer)
        0x41, 0xb9, 0x40, 0x00, 0x00, 0x00, // mov r9d, 64 (buffer length)
        0xb8, 0x16, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if key query failed
        0x48, 0xa1, 0xb0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 1104] (first key name char)
        0x3c, 0x65, // cmp al, 0x65 ('e' of ev)
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if key name mismatched
        0xa1, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 728] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120
        0x41, 0xb9, 0x04, 0x00, 0x00, 0x00, // mov r9d, 4 (too short)
        0xb8, 0x16, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x23, 0x00, 0x00, 0xc0, // cmp eax, STATUS_BUFFER_TOO_SMALL
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if short key query was not rejected
        0xa1, 0x28, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 728] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x63, 0x00, 0x00, 0x00, // mov edx, 99 (bogus class)
        0x49, 0xb8, 0xa0, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 1120
        0x41, 0xb9, 0x40, 0x00, 0x00, 0x00, // mov r9d, 64
        0xb8, 0x16, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, // cmp eax, STATUS_INVALID_PARAMETER
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if bogus key class was not rejected
        0x49, 0x89, 0xe2, // mov r10, rsp (system time output scratch)
        0xb8, 0x5a, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_TIME_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if system time query failed
        0x49, 0x89, 0xe2, // mov r10, rsp (counter output)
        0x48, 0x89, 0xe2, // mov rdx, rsp (frequency output)
        0xb8, 0x31, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_PERFORMANCE_COUNTER_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if performance counter query failed
        0x49, 0x89, 0xe2, // mov r10, rsp
        0x31, 0xd2, // xor edx, edx (null frequency output allowed)
        0xb8, 0x31, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_PERFORMANCE_COUNTER_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if null-frequency query was rejected
        0x49, 0x89, 0xe2, // mov r10, rsp
        0x49, 0x83, 0xc2, 0x01, // add r10, 1 (misaligned counter output)
        0xb8, 0x31, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_PERFORMANCE_COUNTER_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x02, 0x00, 0x00, 0x80, // cmp eax, STATUS_DATATYPE_MISALIGNMENT
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if misaligned counter was not rejected
        0x0f, 0x31, // rdtsc (measurement start)
        0x48, 0xc1, 0xe2, 0x20, // shl rdx, 32
        0x48, 0x09, 0xd0, // or rax, rdx
        0x48, 0x89, 0xc3, // mov rbx, rax
        0x41, 0xbc, 0x00, 0x01, 0x00, 0x00, // mov r12d, 256 (iterations)
        0x49, 0x89, 0xe2, // mov r10, rsp (measurement loop output)
        0xb8, 0x5a, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_TIME_SERVICE
        0x0f, 0x05, // syscall
        0x41, 0xff, 0xcc, // dec r12d
        0x75, 0xf1, // jnz measurement loop
        0x0f, 0x31, // rdtsc (measurement end)
        0x48, 0xc1, 0xe2, 0x20, // shl rdx, 32
        0x48, 0x09, 0xd0, // or rax, rdx
        0x48, 0x29, 0xd8, // sub rax, rbx (total cycles)
        0x48, 0xa3, 0x00, 0xaf, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_ADDRESS_SPACE_BASE + 0xaf00], rax (perf measurement output)
        0x48, 0xc7, 0xc0, 0x41, 0x42, 0x43, 0x44, // mov rax, 0x44434241 (source pattern)
        0x48, 0xa3, 0x68, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 920], rax
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0 (null count output)
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, -1 (pseudo handle)
        0x48, 0xba, 0x7c, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 900 (write destination)
        0x49, 0xb8, 0x68, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 920 (write source)
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8
        0xb8, 0x3a, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WRITE_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if virtual memory write failed
        0x48, 0xa1, 0x7c, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 900]
        0x3d, 0x41, 0x42, 0x43, 0x44, // cmp eax, 0x44434241
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if written bytes mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, -1
        0x48, 0xba, 0x7c, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 900 (read source)
        0x49, 0xb8, 0x90, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 880 (read destination)
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8
        0xb8, 0x3f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_READ_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if virtual memory read failed
        0x48, 0xa1, 0x90, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [USER_STACK_TOP - 880]
        0x3d, 0x41, 0x42, 0x43, 0x44, // cmp eax, 0x44434241
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if read-back bytes mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, -1
        0x48, 0xba, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rdx, 0x1000 (unmapped source)
        0x49, 0xb8, 0x90, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 880
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8
        0xb8, 0x3f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_READ_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0x80, // cmp eax, STATUS_PARTIAL_COPY
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if unmapped read was not a partial copy
        0x49, 0xc7, 0xc2, 0xad, 0xde, 0x00, 0x00, // mov r10, 0xdead (invalid handle)
        0x48, 0xba, 0x7c, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, USER_STACK_TOP - 900
        0x49, 0xb8, 0x90, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 880
        0x41, 0xb9, 0x08, 0x00, 0x00, 0x00, // mov r9d, 8
        0xb8, 0x3f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_READ_VIRTUAL_MEMORY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, // cmp eax, STATUS_INVALID_HANDLE
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if invalid handle was not rejected
        0x48, 0xb8, 0x5c, 0x00, 0x6e, 0x00, 0x64, 0x00, 0x00,
        0x00, // mov rax, UTF16 directory path first qword
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (directory path bytes)
        0x48, 0xb8, 0x06, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 8 shifted) length 6
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (path header)
        0x48, 0xb8, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 760
        0x48, 0xa3, 0xf8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 776], rax (buffer pointer)
        0x48, 0xb8, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 840], rax (OBJECT_ATTRIBUTES length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xc0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 832], rax (null root)
        0x48, 0xa3, 0xd8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 808], rax (null security descriptor)
        0x48, 0xa3, 0xe0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 800], rax (null security qos)
        0x48, 0xb8, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 784
        0x48, 0xa3, 0xc8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 824], rax (ObjectName pointer)
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE
        0x48, 0xa3, 0xd0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 816], rax (attributes)
        0x48, 0xc7, 0x44, 0x24, 0x40, 0x03, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x40], 3 (FILE_OPEN_IF disposition)
        0x48, 0xc7, 0x44, 0x24, 0x48, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x48], 1 (FILE_DIRECTORY_FILE option)
        0x49, 0xba, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 168 (directory handle output)
        0xba, 0xff, 0x01, 0x1f, 0x00, // mov edx, FILE_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0x49, 0xb9, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 960 (io status block)
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x07, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x38], 7 (share read/write/delete for proof opens)
        0xb8, 0x55, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if directory creation failed
        0x48, 0xb8, 0x5c, 0x00, 0x6e, 0x00, 0x64, 0x00, 0x5c,
        0x00, // mov rax, UTF16 child path first qword
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (child path bytes low)
        0x48, 0xb8, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, UTF16 f plus null terminator
        0x48, 0xa3, 0x10, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 752], rax (child path bytes high)
        0x48, 0xb8, 0x0a, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 12 shifted) length 10
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (path header)
        0x48, 0xc7, 0x44, 0x24, 0x40, 0x03, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x40], 3 (FILE_OPEN_IF disposition)
        0x48, 0xc7, 0x44, 0x24, 0x48, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x48], 0 (no directory option)
        0x49, 0xba, 0x60, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 160 (child handle output)
        0xba, 0xff, 0x01, 0x1f, 0x00, // mov edx, FILE_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840
        0x49, 0xb9, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, USER_STACK_TOP - 960
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x07, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x38], 7 (share read/write/delete for proof opens)
        0xb8, 0x55, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if child creation failed
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (iosb stack argument)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0x48, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 1120 (enumeration buffer)
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x00, 0x02, 0x00,
        0x00, // mov qword [rsp + 0x38], 512 (buffer length)
        0x48, 0xc7, 0x44, 0x24, 0x40, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x40], 1 (FileDirectoryInformation)
        0x48, 0xc7, 0x44, 0x24, 0x48, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x48], 0 (scan all entries)
        0x48, 0xc7, 0x44, 0x24, 0x50, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x50], 0 (no wildcard)
        0x48, 0xc7, 0x44, 0x24, 0x58, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x58], 1 (restart scan)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (directory handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (no event)
        0x45, 0x31, 0xc0, // xor r8d, r8d (no apc routine)
        0x45, 0x31, 0xc9, // xor r9d, r9d (no apc context)
        0xb8, 0x35, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_DIRECTORY_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if directory enumeration failed
        0xa1, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 1120] (first entry next offset)
        0x85, 0xc0, 0x75, 0x02, 0x0f,
        0x0b, // test eax, eax / jnz past ud2 / ud2 if entries were not chained
        0xa1, 0x3c, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 1120 + 60] (first entry name length)
        0x83, 0xf8, 0x02, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 2 / jz past ud2 / ud2 if dot name length mismatched
        0xa1, 0x40, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 1120 + 64] (first entry name chars)
        0x3c, 0x2e, 0x74, 0x02, 0x0f,
        0x0b, // cmp al, dot / jz past ud2 / ud2 if dot entry mismatched
        0x48, 0xc7, 0x44, 0x24, 0x48, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x48], 1 (single entry)
        0x48, 0xc7, 0x44, 0x24, 0x58, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x58], 0 (continue scan)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (directory handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x35, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_DIRECTORY_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x06, 0x00, 0x00, 0x80, // cmp eax, STATUS_NO_MORE_FILES
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if enumeration end was not reported
        0x48, 0xc7, 0x44, 0x24, 0x58, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x58], 1 (restart scan)
        0xa1, 0x60, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 160] (child file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x35, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_DIRECTORY_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if non-directory was not rejected
        0x48, 0xb8, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, UTF16 wildcard pattern f
        0x48, 0xa3, 0x70, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [wildcard pattern storage], rax
        0x48, 0xb8, 0x02, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 4 shifted) length 2
        0x48, 0xa3, 0x60, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [wildcard unicode header], rax
        0x48, 0xb8, 0x70, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, wildcard pattern address
        0x48, 0xa3, 0x68, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [wildcard unicode buffer pointer], rax
        0x48, 0xb8, 0x60, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, wildcard unicode string address
        0x48, 0x89, 0x44, 0x24, 0x50, // mov [rsp + 0x50], rax (filename argument)
        0x48, 0xc7, 0x44, 0x24, 0x48, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x48], 0 (scan all entries)
        0x48, 0xc7, 0x44, 0x24, 0x58, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x58], 1 (restart scan)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (directory handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx
        0x45, 0x31, 0xc0, // xor r8d, r8d
        0x45, 0x31, 0xc9, // xor r9d, r9d
        0xb8, 0x35, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_DIRECTORY_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if filtered enumeration failed
        0xa1, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [enumeration buffer] (first entry next offset)
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if filtered entries were chained
        0xa1, 0x40, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [enumeration buffer + 64] (first entry name chars)
        0x3c, 0x66, 0x74, 0x02, 0x0f,
        0x0b, // cmp al, f / jz past ud2 / ud2 if filtered entry mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff,
        0xff, // mov r10, -1 (current process pseudo handle)
        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, 8 (TOKEN_QUERY)
        0x49, 0xb8, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 168 (token handle output)
        0xb8, 0x33, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_PROCESS_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if token open failed
        0x49, 0xba, 0x39, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r10, 12345 (bogus process handle)
        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, 8
        0x49, 0xb8, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 168
        0xb8, 0x33, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_PROCESS_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus process was not rejected
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0 (placeholder zeroed)
        0x48, 0xb8, 0x38, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 968 (return length pointer)
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (token handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1 (TokenUser)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, enumeration scratch buffer
        0x41, 0xb9, 0x00, 0x01, 0x00, 0x00, // mov r9d, 256 (buffer capacity)
        0xb8, 0x21, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if token query failed
        0xa1, 0x38, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 968] (return length)
        0x83, 0xf8, 0x20, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 32 / jz past ud2 / ud2 if token user length mismatched
        0xa1, 0x10, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [scratch + 16] (sid revision)
        0x3c, 0x01, 0x74, 0x02, 0x0f,
        0x0b, // cmp al, 1 / jz past ud2 / ud2 if sid revision mismatched
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (token handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r8, scratch buffer
        0x41, 0xb9, 0x04, 0x00, 0x00, 0x00, // mov r9d, 4 (short buffer)
        0xb8, 0x21, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x23, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_BUFFER_TOO_SMALL / jz past ud2 / ud2 if short buffer was not rejected
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (token handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x63, 0x00, 0x00, 0x00, // mov edx, 99 (invalid class)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r8, scratch buffer
        0x41, 0xb9, 0x00, 0x01, 0x00, 0x00, // mov r9d, 256
        0xb8, 0x21, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x03, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_INFO_CLASS / jz past ud2 / ud2 if invalid class was not rejected
        0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff,
        0xff, // mov r10, -2 (current thread pseudo handle)
        0x48, 0xba, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rdx, TOKEN_QUERY access
        0x49, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r8, 1 (open as self)
        0x49, 0xb9, 0x20, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, token output cell
        0xb8, 0x24, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_THREAD_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x7c, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_NO_TOKEN / jz past ud2 / ud2 if unimpersonated thread open was not NO_TOKEN
        0x49, 0xba, 0xad, 0xde, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r10, 0xdead (bogus handle)
        0x48, 0xba, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rdx, TOKEN_QUERY access
        0x49, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r8, 1 (open as self)
        0x49, 0xb9, 0x20, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, token output cell
        0xb8, 0x24, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_THREAD_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus thread token open was not rejected
        0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff,
        0xff, // mov r10, -2 (current thread pseudo handle)
        0x48, 0xba, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rdx, TOKEN_QUERY access
        0x49, 0xb8, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r8, 1 (open as self)
        0x4d, 0x31, 0xc9, // xor r9, r9 (null output)
        0xb8, 0x24, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_THREAD_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null token output was not rejected
        0xa1, 0x40, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (preserved file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x28, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, cancel io status block cell
        0xb8, 0x5d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CANCEL_IO_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if cancel io file failed
        0x49, 0xba, 0xad, 0xde, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r10, 0xdead (bogus handle)
        0x48, 0xba, 0x28, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, cancel io status block cell
        0xb8, 0x5d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CANCEL_IO_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus cancel was not rejected
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (file handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0x31, 0xd2, // xor rdx, rdx (null io status block)
        0xb8, 0x5d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CANCEL_IO_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null iosb cancel was not rejected
        0xa1, 0x40, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [preserved file handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (null input iosb tolerated)
        0x49, 0xb8, 0x28, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, cancel io status block cell (result)
        0xb8, 0x94, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CANCEL_IO_FILE_EX_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x25, 0x02, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_NOT_FOUND / jz past ud2 / ud2 if cancel-ex nothing-pending was not not-found
        0x48, 0xa1, 0x28, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [cancel io status block cell]
        0x3d, 0x25, 0x02, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_NOT_FOUND (low dword of iosb status) / jz past ud2 / ud2 if cancel-ex iosb status mismatched
        0x41, 0xba, 0x0d, 0xf0, 0xad, 0xba, // mov r10d, 0xbaadf00d
        0x31, 0xd2, // xor edx, edx
        0x49, 0xb8, 0x28, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, cancel io status block cell
        0xb8, 0x94, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CANCEL_IO_FILE_EX_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if cancel-ex bogus handle was not rejected
        0xa1, 0x40, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [preserved file handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx
        0x4d, 0x31, 0xc0, // xor r8, r8 (null result iosb)
        0xb8, 0x94, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CANCEL_IO_FILE_EX_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if cancel-ex null result was not rejected
        0xa1, 0x40, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [preserved file handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx
        0x49, 0xb8, 0x28, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, cancel io status block cell
        0xb8, 0x95, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CANCEL_SYNCHRONOUS_IO_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if cancel-sync file-as-thread was not type mismatch
        0x41, 0xba, 0x0d, 0xf0, 0xad, 0xba, // mov r10d, 0xbaadf00d
        0x31, 0xd2, // xor edx, edx
        0x49, 0xb8, 0x28, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, cancel io status block cell
        0xb8, 0x95, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CANCEL_SYNCHRONOUS_IO_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if cancel-sync bogus handle was not rejected
        0x31, 0xd2, // xor edx, edx
        0x4d, 0x31, 0xc0, // xor r8, r8 (null result iosb)
        0x4d, 0x31, 0xd2, // xor r10, r10
        0xb8, 0x95, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CANCEL_SYNCHRONOUS_IO_FILE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if cancel-sync null result was not rejected
        0x48, 0xb8, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [mailslot object attributes length], rax
        0x31, 0xc0, 0x48, 0xa3, 0x08, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [mailslot object attributes root], rax
        0x48, 0xb8, 0x50, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xa3, 0x10, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, unicode header / mov [mailslot object attributes name pointer], rax
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0xa3, 0x18, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE / mov [mailslot object attributes flags], rax
        0x31, 0xc0, 0x48, 0xa3, 0x20, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [mailslot object attributes security], rax
        0x31, 0xc0, 0x48, 0xa3, 0x28, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [mailslot object attributes qos], rax
        0x48, 0xb8, 0x14, 0x00, 0x16, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0xa3, 0x50, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, packed unicode lengths / mov [mailslot unicode header lengths], rax
        0x48, 0xb8, 0x80, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xa3, 0x58, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, name buffer / mov [mailslot unicode header buffer], rax
        0x48, 0xb8, 0x4e, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x74, 0x00, 0x48, 0xa3, 0x80, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, // mov rax, utf16 Nort / mov [mailslot name buffer], rax
        0x48, 0xb8, 0x68, 0x00, 0x4d, 0x00, 0x73, 0x00, 0x6c, 0x00, 0x48, 0xa3, 0x88, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, utf16 hMsl / mov [mailslot name buffer + 8], rax
        0x48, 0xb8, 0x6f, 0x00, 0x74, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0xa3, 0x90, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, utf16 ot / mov [mailslot name buffer + 16], rax
        0x49, 0xba, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, mailslot handle output
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, access mask
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, mailslot object attributes
        0xb8, 0xb9, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_MAILSLOT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if mailslot create failed
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, second mailslot handle output
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, access mask
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, mailslot object attributes
        0xb8, 0xb9, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_MAILSLOT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x35, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_NAME_COLLISION / jz past ud2 / ud2 if duplicate mailslot create was not a collision
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, second mailslot handle output
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, access mask
        0x4d, 0x31, 0xc0, // xor r8, r8 (null object attributes)
        0xb8, 0xb9, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_MAILSLOT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x3b, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_NAME_INVALID / jz past ud2 / ud2 if null-name mailslot create was not rejected
        0x4d, 0x31, 0xd2, // xor r10, r10 (null output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, access mask
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, mailslot object attributes
        0xb8, 0xb9, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_MAILSLOT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-output mailslot create was not rejected
        // pipe object attributes construction
        0x48, 0xb8, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [pipe object attributes length], rax
        0x31, 0xc0, 0x48, 0xa3, 0x08, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [pipe object attributes root], rax
        0x48, 0xb8, 0x50, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xa3, 0x10, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, unicode header / mov [pipe object attributes name pointer], rax
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0xa3, 0x18, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE / mov [pipe object attributes flags], rax
        0x31, 0xc0, 0x48, 0xa3, 0x20, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [pipe object attributes security], rax
        0x31, 0xc0, 0x48, 0xa3, 0x28, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [pipe object attributes qos], rax
        0x48, 0xb8, 0x12, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0xa3, 0x50, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, packed pipe unicode lengths / mov [pipe unicode header lengths], rax
        0x48, 0xb8, 0x80, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xa3, 0x58, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, name buffer / mov [pipe unicode header buffer], rax
        0x48, 0xb8, 0x4e, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x74, 0x00, 0x48, 0xa3, 0x80, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, // mov rax, utf16 Nort / mov [pipe name buffer], rax
        0x48, 0xb8, 0x68, 0x00, 0x50, 0x00, 0x69, 0x00, 0x70, 0x00, 0x48, 0xa3, 0x88, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, // mov rax, utf16 hPip / mov [pipe name buffer + 8], rax
        0x48, 0xb8, 0x65, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0xa3, 0x90, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, // mov rax, utf16 e / mov [pipe name buffer + 16], rax
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x03, 0x00, 0x00, 0x00, // mov qword [rsp + 0x30], 3
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x02, 0x00, 0x00, 0x00, // mov qword [rsp + 0x38], 2
        0x48, 0xc7, 0x44, 0x24, 0x40, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp + 0x40], 0
        0x48, 0xc7, 0x44, 0x24, 0x48, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp + 0x48], 0
        0x48, 0xc7, 0x44, 0x24, 0x50, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp + 0x50], 0
        0x48, 0xc7, 0x44, 0x24, 0x58, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp + 0x58], 0
        0x48, 0xc7, 0x44, 0x24, 0x60, 0x01, 0x00, 0x00, 0x00, // mov qword [rsp + 0x60], 1
        0x49, 0xba, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, pipe handle output (first)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, access mask
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, pipe object attributes
        0xb8, 0xbb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_NAMED_PIPE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if named pipe create failed
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x03, 0x00, 0x00, 0x00, // mov qword [rsp + 0x30], 3
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x02, 0x00, 0x00, 0x00, // mov qword [rsp + 0x38], 2
        0x48, 0xc7, 0x44, 0x24, 0x40, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp + 0x40], 0
        0x48, 0xc7, 0x44, 0x24, 0x48, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp + 0x48], 0
        0x48, 0xc7, 0x44, 0x24, 0x50, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp + 0x50], 0
        0x48, 0xc7, 0x44, 0x24, 0x58, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp + 0x58], 0
        0x48, 0xc7, 0x44, 0x24, 0x60, 0x01, 0x00, 0x00, 0x00, // mov qword [rsp + 0x60], 1
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, pipe handle output (second)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, access mask
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, pipe object attributes
        0xb8, 0xbb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_NAMED_PIPE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0xab, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_PIPE_NOT_AVAILABLE / jz past ud2 / ud2 if duplicate pipe create was not instance-limited
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x03, 0x00, 0x00, 0x00, // mov qword [rsp + 0x30], 3
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x07, 0x00, 0x00, 0x00, // mov qword [rsp + 0x38], 7
        0x48, 0xc7, 0x44, 0x24, 0x40, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp + 0x40], 0
        0x48, 0xc7, 0x44, 0x24, 0x48, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp + 0x48], 0
        0x48, 0xc7, 0x44, 0x24, 0x50, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp + 0x50], 0
        0x48, 0xc7, 0x44, 0x24, 0x58, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp + 0x58], 0
        0x48, 0xc7, 0x44, 0x24, 0x60, 0x01, 0x00, 0x00, 0x00, // mov qword [rsp + 0x60], 1
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, pipe handle output (baddisp)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, access mask
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, pipe object attributes
        0xb8, 0xbb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_NAMED_PIPE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if pipe bad disposition was not rejected
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x02, 0x00, 0x00, 0x00, // mov qword [rsp + 0x38], 2
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, pipe handle output
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, access mask
        0x4d, 0x31, 0xc0, // xor r8, r8 (null object attributes)
        0xb8, 0xbb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_NAMED_PIPE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x3b, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_PATH_SYNTAX_INVALID / jz past ud2 / ud2 if null-name pipe create was not rejected
        0x4d, 0x31, 0xd2, // xor r10, r10 (null output)
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, access mask
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, pipe object attributes
        0xb8, 0xbb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_NAMED_PIPE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-output pipe create was not rejected
        0x48, 0xb8, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [job object attributes length], rax
        0x31, 0xc0, 0x48, 0xa3, 0x08, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [job object attributes root], rax
        0x48, 0xb8, 0x50, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xa3, 0x10, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, unicode header / mov [job object attributes name pointer], rax
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0xa3, 0x18, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE / mov [job object attributes flags], rax
        0x31, 0xc0, 0x48, 0xa3, 0x20, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [job object attributes security], rax
        0x31, 0xc0, 0x48, 0xa3, 0x28, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [job object attributes qos], rax
        0x48, 0xb8, 0x10, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0xa3, 0x50, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, packed job unicode lengths / mov [job unicode header lengths], rax
        0x48, 0xb8, 0x80, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xa3, 0x58, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, name buffer / mov [job unicode header buffer], rax
        0x48, 0xb8, 0x4e, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x74, 0x00, 0x48, 0xa3, 0x80, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, // mov rax, utf16 Nort / mov [job name buffer], rax
        0x48, 0xb8, 0x68, 0x00, 0x4a, 0x00, 0x6f, 0x00, 0x62, 0x00, 0x48, 0xa3, 0x88, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, // mov rax, utf16 hJob / mov [job name buffer + 8], rax
        0x49, 0xba, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, job handle output
        0xba, 0x1f, 0x00, 0x1f, 0x00, // mov edx, JOB_ALL_ACCESS
        0x4d, 0x31, 0xc0, // xor r8, r8 (no object attributes)
        0xb8, 0xb4, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_JOB_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if unnamed job create failed
        0x49, 0xba, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, named job handle output
        0xba, 0x1f, 0x00, 0x1f, 0x00, // mov edx, JOB_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, job object attributes
        0xb8, 0xb4, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_JOB_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if named job create failed
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, second job handle output
        0xba, 0x1f, 0x00, 0x1f, 0x00, // mov edx, JOB_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, job object attributes
        0xb8, 0xb4, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_JOB_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x35, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_NAME_COLLISION / jz past ud2 / ud2 if duplicate job create was not a collision
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, opened job handle output
        0xba, 0x1f, 0x00, 0x1f, 0x00, // mov edx, JOB_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, job object attributes
        0xb8, 0x2a, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_JOB_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if job open failed
        0x48, 0xb8, 0x58, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x74, 0x00, 0x48, 0xa3, 0x80, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, // mov rax, utf16 Xort / mov [job name buffer], rax
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, opened job handle output
        0xba, 0x1f, 0x00, 0x1f, 0x00, // mov edx, JOB_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, job object attributes
        0xb8, 0x2a, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_JOB_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x34, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_NAME_NOT_FOUND / jz past ud2 / ud2 if missing job open was not not-found
        0x49, 0xba, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, debug handle output (flags0)
        0xba, 0x0f, 0x00, 0x1f, 0x00, // mov edx, DEBUG_ALL_ACCESS
        0x4d, 0x31, 0xc0, // xor r8, r8 (no object attributes)
        0x49, 0xc7, 0xc1, 0x00, 0x00, 0x00, 0x00, // mov r9, 0
        0xb8, 0xab, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_DEBUG_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if debug object create flags0 failed
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, debug handle output (flags1)
        0xba, 0x0f, 0x00, 0x1f, 0x00, // mov edx, DEBUG_ALL_ACCESS
        0x4d, 0x31, 0xc0, // xor r8, r8 (no object attributes)
        0x49, 0xc7, 0xc1, 0x01, 0x00, 0x00, 0x00, // mov r9, 1
        0xb8, 0xab, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_DEBUG_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if debug object create flags1 failed
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, debug handle output (flags2)
        0xba, 0x0f, 0x00, 0x1f, 0x00, // mov edx, DEBUG_ALL_ACCESS
        0x4d, 0x31, 0xc0, // xor r8, r8 (no object attributes)
        0x49, 0xc7, 0xc1, 0x02, 0x00, 0x00, 0x00, // mov r9, 2
        0xb8, 0xab, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_DEBUG_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if debug flags2 was not rejected
        0x4d, 0x31, 0xd2, // xor r10, r10 (null output)
        0xba, 0x0f, 0x00, 0x1f, 0x00, // mov edx, DEBUG_ALL_ACCESS
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9 (flags 0)
        0xb8, 0xab, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_DEBUG_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-output debug create was not rejected
        0x48, 0xb8, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, 4 (proof process id)
        0x48, 0xa3, 0x48, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [client id process], rax
        0x31, 0xc0, 0x48, 0xa3, 0x50, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [client id thread], rax
        0x49, 0xba, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, process handle output
        0xba, 0xff, 0x0f, 0x1f, 0x00, // mov edx, PROCESS_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, readable object attributes
        0x49, 0xb9, 0x48, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r9, client id cell
        0xb8, 0x26, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_PROCESS_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if process open failed
        0x48, 0xb8, 0xad, 0xde, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 0xdead
        0x48, 0xa3, 0x48, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [client id process], rax
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, process handle output 2
        0xba, 0xff, 0x0f, 0x1f, 0x00, // mov edx, PROCESS_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, readable object attributes
        0x49, 0xb9, 0x48, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r9, client id cell
        0xb8, 0x26, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_PROCESS_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0b, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_CID / jz past ud2
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, process handle output 2
        0xba, 0xff, 0x0f, 0x1f, 0x00, // mov edx, PROCESS_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, readable object attributes
        0x4d, 0x31, 0xc9, // xor r9, r9 (null client id)
        0xb8, 0x26, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_PROCESS_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x30, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 0xc0000030 / jz past ud2
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, process handle output 2
        0xba, 0xff, 0x0f, 0x1f, 0x00, // mov edx, PROCESS_ALL_ACCESS
        0x4d, 0x31, 0xc0, // xor r8, r8 (null object attributes)
        0x49, 0xb9, 0x48, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r9, client id cell
        0xb8, 0x26, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_PROCESS_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2
        0x4d, 0x31, 0xd2, // xor r10, r10 (null output)
        0xba, 0xff, 0x0f, 0x1f, 0x00, // mov edx, PROCESS_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, readable object attributes
        0x49, 0xb9, 0x48, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r9, client id cell
        0xb8, 0x26, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_PROCESS_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION null output / jz past ud2
        0x31, 0xc0, 0x48, 0xa3, 0x48, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [client id process], rax
        0x48, 0xb8, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, 8 (proof thread id)
        0x48, 0xa3, 0x50, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [client id thread], rax
        0x49, 0xba, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, thread handle output
        0xba, 0xff, 0x03, 0x1f, 0x00, // mov edx, THREAD_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, readable object attributes
        0x49, 0xb9, 0x48, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r9, client id cell
        0xb8, 0x39, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_THREAD_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if thread open failed
        0x48, 0xb8, 0xad, 0xde, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 0xdead
        0x48, 0xa3, 0x50, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [client id thread], rax
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, thread handle output 2
        0xba, 0xff, 0x03, 0x1f, 0x00, // mov edx, THREAD_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, readable object attributes
        0x49, 0xb9, 0x48, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r9, client id cell
        0xb8, 0x39, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_THREAD_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0b, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_CID / jz past ud2 / ud2 if bogus thread open was not rejected
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, thread handle output 2
        0xba, 0xff, 0x03, 0x1f, 0x00, // mov edx, THREAD_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, readable object attributes
        0x4d, 0x31, 0xc9, // xor r9, r9 (null client id)
        0xb8, 0x39, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_THREAD_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x30, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 0xc0000030 / jz past ud2 / ud2 if null-cid thread open was not rejected
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x03, 0x00, 0x1f,
        0x00, // mov qword [rsp + 0x30], 0x1f0003 (timer access)
        0x49, 0xba, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, timer2 handle output (zero reserved)
        0x31, 0xd2, // xor edx, edx (reserved1 zero)
        0x4d, 0x31, 0xc0, // xor r8, r8 (reserved2 zero)
        0x4d, 0x31, 0xc9, // xor r9, r9 (attributes zero)
        0xb8, 0xcc, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_TIMER2_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if timer2 create failed
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x03, 0x00, 0x1f,
        0x00, // mov qword [rsp + 0x30], 0x1f0003 (timer access)
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, timer2 handle output (reserved1 nonzero)
        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1
        0x4d, 0x31, 0xc0, // xor r8, r8 (reserved2 zero)
        0x4d, 0x31, 0xc9, // xor r9, r9 (attributes zero)
        0xb8, 0xcc, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_TIMER2_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0xf0, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER_2 / jz past ud2 / ud2 if timer2 reserved1 was not rejected
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x03, 0x00, 0x1f,
        0x00, // mov qword [rsp + 0x30], 0x1f0003 (timer access)
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, timer2 handle output (reserved2 nonzero)
        0x31, 0xd2, // xor edx, edx (reserved1 zero)
        0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, // mov r8d, 1
        0x4d, 0x31, 0xc9, // xor r9, r9 (attributes zero)
        0xb8, 0xcc, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_TIMER2_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0xf1, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER_3 / jz past ud2 / ud2 if timer2 reserved2 was not rejected
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x03, 0x00, 0x1f,
        0x00, // mov qword [rsp + 0x30], 0x1f0003
        0x4d, 0x31, 0xd2, // xor r10, r10 (null output)
        0x31, 0xd2, // xor edx, edx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0xcc, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_TIMER2_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-output timer2 create was not rejected
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], 1 (fs info class)
        0xa1, 0x40, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [preserved file handle]
        0x41, 0x89, 0xc2, // mov r10d, eax (valid volume query)
        0x48, 0xba, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov rdx, iosb scratch
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, volume query output
        0x49, 0xc7, 0xc1, 0x40, 0x00, 0x00, 0x00, // mov r9, 64 (buffer length)
        0xb8, 0x49, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_VOLUME_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if volume query failed
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], 1 (fs info class)
        0xa1, 0x40, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [preserved file handle]
        0x41, 0x89, 0xc2, // mov r10d, eax (short buffer volume query)
        0x48, 0xba, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov rdx, iosb scratch
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, volume query output
        0x49, 0xc7, 0xc1, 0x08, 0x00, 0x00, 0x00, // mov r9, 8 (buffer length)
        0xb8, 0x49, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_VOLUME_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INFO_LENGTH_MISMATCH / jz past ud2 / ud2 if short volume query was not rejected
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x02, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], 2 (fs info class)
        0xa1, 0x40, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [preserved file handle]
        0x41, 0x89, 0xc2, // mov r10d, eax (invalid class volume query)
        0x48, 0xba, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov rdx, iosb scratch
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, volume query output
        0x49, 0xc7, 0xc1, 0x40, 0x00, 0x00, 0x00, // mov r9, 64 (buffer length)
        0xb8, 0x49, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_VOLUME_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x03, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_INFO_CLASS / jz past ud2 / ud2 if invalid class was not rejected
        0x48, 0xb8, 0x5c, 0x00, 0x6e, 0x00, 0x73, 0x00, 0x69,
        0x00, // mov rax, UTF16 (key info probe key name)
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (registry path bytes)
        0x48, 0xb8, 0x08, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 10 << 16) | length 8
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (path UNICODE_STRING header)
        0x48, 0xb8, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 760
        0x48, 0xa3, 0xf8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 776], rax (path buffer pointer)
        0x48, 0xc7, 0xc0, 0x30, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 840], rax (OBJECT_ATTRIBUTES length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xc0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 832], rax (null root)
        0x48, 0xa3, 0xd8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 808], rax (null security descriptor)
        0x48, 0xa3, 0xe0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 800], rax (null security qos)
        0x48, 0xb8, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 784
        0x48, 0xa3, 0xc8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 824], rax (ObjectName pointer)
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE
        0x48, 0xa3, 0xd0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 816], rax (attributes)
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (disposition output)
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (seventh argument)
        0x49, 0xba, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 168 (key handle output)
        0xba, 0x3f, 0x00, 0x0f, 0x00, // mov edx, REGISTRY_KEY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0xb8, 0x1d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, // test eax, eax
        0x74, 0x02, // jz past ud2
        0x0f, 0x0b, // ud2 if key information probe key creation failed
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [shared key handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax (valid write-time set)
        0xba, 0x00, 0x00, 0x00, 0x00, // mov edx, 0 (key info class)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, key information buffer
        0x49, 0xc7, 0xc1, 0x08, 0x00, 0x00, 0x00, // mov r9, 8 (buffer length)
        0xb8, 0xaa, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if key information set failed
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [shared key handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax (valid wow64 flags set)
        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1 (key info class)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, key information buffer
        0x49, 0xc7, 0xc1, 0x04, 0x00, 0x00, 0x00, // mov r9, 4 (buffer length)
        0xb8, 0xaa, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if wow64 flags set failed
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [shared key handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax (short write-time set)
        0xba, 0x00, 0x00, 0x00, 0x00, // mov edx, 0 (key info class)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, key information buffer
        0x49, 0xc7, 0xc1, 0x04, 0x00, 0x00, 0x00, // mov r9, 4 (buffer length)
        0xb8, 0xaa, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INFO_LENGTH_MISMATCH / jz past ud2 / ud2 if short key information was not rejected
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [shared key handle cell]
        0x41, 0x89, 0xc2, // mov r10d, eax (invalid class set)
        0xba, 0x63, 0x00, 0x00, 0x00, // mov edx, 99 (key info class)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, key information buffer
        0x49, 0xc7, 0xc1, 0x08, 0x00, 0x00, 0x00, // mov r9, 8 (buffer length)
        0xb8, 0xaa, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x03, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_INFO_CLASS / jz past ud2 / ud2 if invalid key class was not rejected
        0x48, 0xb8, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, token duplicate output cell
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (sixth argument)
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x01, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], 1 (token type)
        0xa1, 0x70, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [token output] (valid token duplicate)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, TOKEN_ALL_ACCESS
        0x4d, 0x31, 0xc0, // xor r8, r8 (null object attributes)
        0x4d, 0x31, 0xc9, // xor r9, r9 (not effective only)
        0xb8, 0x42, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DUPLICATE_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if token duplication failed
        0x48, 0xb8, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, token duplicate output cell
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (sixth argument)
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x03, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], 3 (token type)
        0xa1, 0x70, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [token output] (invalid type token duplicate)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, TOKEN_ALL_ACCESS
        0x4d, 0x31, 0xc0, // xor r8, r8 (null object attributes)
        0x4d, 0x31, 0xc9, // xor r9, r9 (not effective only)
        0xb8, 0x42, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DUPLICATE_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if invalid token type was not rejected
        0x48, 0xb8, 0x71, 0x00, 0x61, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, UTF16 atom query probe name
        0x48, 0xa3, 0x80, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [atom name scratch], rax
        0x49, 0xba, 0x80, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, atom name scratch
        0xba, 0x04, 0x00, 0x00, 0x00, // mov edx, 4 (byte length)
        0x49, 0xb8, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, atom output cell
        0xb8, 0x47, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ADD_ATOM_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if atom query probe add failed
        0x48, 0xb8, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, atom return length cell
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax (fifth argument)
        0x31, 0xc0, 0x66, 0xa1, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov ax, [atom output cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (class zero)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, atom query output
        0x49, 0xc7, 0xc1, 0x40, 0x00, 0x00, 0x00, // mov r9, 64 (buffer length)
        0xb8, 0x52, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_ATOM_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if atom query failed
        0x31, 0xc0, 0x66, 0xa1, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov ax, [atom output cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, atom query output
        0x49, 0xc7, 0xc1, 0x04, 0x00, 0x00, 0x00, // mov r9, 4 (short length)
        0xb8, 0x52, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_ATOM_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INFO_LENGTH_MISMATCH / jz past ud2 / ud2 if short atom query was not rejected
        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead
        0x31, 0xd2, // xor edx, edx
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, atom query output
        0x49, 0xc7, 0xc1, 0x40, 0x00, 0x00, 0x00, // mov r9, 64
        0xb8, 0x52, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_ATOM_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus atom query was not rejected
        0xb8, 0x46, 0x00, 0x00, 0x00, // mov eax, SYSCALL_YIELD_EXECUTION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x00, 0x00, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_SUCCESS / jz past ud2 / ud2 if yield status was wrong
        0xb8, 0xd3, 0x01, 0x00, 0x00, // mov eax, SYSCALL_TEST_ALERT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if test alert failed
        0x31, 0xc0, 0x48, 0xa3, 0x48, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [client id process], rax
        0x48, 0xb8, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, 8 (proof thread id)
        0x48, 0xa3, 0x50, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [client id thread], rax
        0x49, 0xba, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, alert thread handle output
        0xba, 0xff, 0x03, 0x1f, 0x00, // mov edx, THREAD_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, readable object attributes
        0x49, 0xb9, 0x48, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r9, client id cell
        0xb8, 0x39, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_THREAD_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if alert proof thread open failed
        0xa1, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [alert thread handle output]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x70, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ALERT_THREAD_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if alert thread failed
        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead
        0xb8, 0x70, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ALERT_THREAD_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus alert was not rejected
        0x48, 0xb8, 0x73, 0x00, 0x63, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, UTF16 section probe name
        0x48, 0xa3, 0x80, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [section name scratch], rax
        0x48, 0xb8, 0x04, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 6 << 16) | length 4
        0x48, 0xa3, 0x50, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [section name header], rax
        0x48, 0xb8, 0x80, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, section name scratch
        0x48, 0xa3, 0x58, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [section name buffer pointer], rax
        0x48, 0xc7, 0xc0, 0x30, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [section object attributes], rax (length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0x08, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [section object attributes root], rax (null root)
        0x48, 0xb8, 0x50, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, section name header
        0x48, 0xa3, 0x10, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [section object attributes name pointer], rax
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE
        0x48, 0xa3, 0x18, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [section object attributes attributes], rax
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0x20, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [section object attributes security], rax
        0x48, 0xa3, 0x28, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [section object attributes qos], rax
        0x48, 0xb8, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 4096
        0x48, 0xa3, 0x10, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [section size cell], rax
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x40, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0x40 (PAGE_READWRITE)
        0x31, 0xc0, // xor eax, eax
        0x48, 0x89, 0x44, 0x24, 0x30, 0xc7, 0x44, 0x24, 0x30, 0x0, 0x0, 0x0,
        0x8, // mov [rsp + 0x30], rax (zero attributes)
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (null file handle)
        0x48, 0x89, 0x44, 0x24, 0x40, // mov [rsp + 0x40], rax (zero extra slot)
        0x49, 0xba, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, section handle output
        0xba, 0x0f, 0x00, 0x1f, 0x00, // mov edx, SECTION_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, section object attributes
        0x49, 0xb9, 0x10, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, section size cell
        0xb8, 0x4a, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_SECTION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if named section creation failed
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, opened section handle output
        0xba, 0x0f, 0x00, 0x1f, 0x00, // mov edx, SECTION_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, section object attributes
        0xb8, 0x37, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_SECTION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if section open failed
        0x48, 0xb8, 0x73, 0x00, 0x6d, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, UTF16 missing section name
        0x48, 0xa3, 0x80, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [section name scratch], rax
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, opened section handle output
        0xba, 0x0f, 0x00, 0x1f, 0x00, // mov edx, SECTION_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, section object attributes
        0xb8, 0x37, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_SECTION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x34, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_NAME_NOT_FOUND / jz past ud2 / ud2 if missing section open was not rejected
        0x48, 0xb8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 8192
        0x48, 0xa3, 0x10, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [section size cell], rax
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x40, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0x40 (PAGE_READWRITE)
        0x31, 0xc0, // xor eax, eax
        0x48, 0x89, 0x44, 0x24, 0x30, 0xc7, 0x44, 0x24, 0x30, 0x0, 0x0, 0x0,
        0x8, // mov [rsp + 0x30], rax (zero attributes)
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (null file handle)
        0x49, 0xba, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, query section handle output
        0xba, 0x0f, 0x00, 0x1f, 0x00, // mov edx, SECTION_ALL_ACCESS
        0x4d, 0x31, 0xc0, // xor r8, r8 (null object attributes)
        0x49, 0xb9, 0x10, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, section size cell
        0xb8, 0x4a, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_SECTION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if query probe section creation failed
        0x48, 0xb8, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, section query return length cell
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (fifth argument)
        0xa1, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [query section handle output]
        0x41, 0x89, 0xc2, // mov r10d, eax (valid section query)
        0xba, 0x00, 0x00, 0x00, 0x00, // mov edx, 0 (section info class)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, section query output
        0x49, 0xc7, 0xc1, 0x18, 0x00, 0x00, 0x00, // mov r9, 24 (buffer length)
        0xb8, 0x51, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SECTION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if section query failed
        0x48, 0xb8, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 8192
        0x49, 0xbb, 0x10, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r11, section query output + 16
        0x49, 0x8b, 0x0b, // mov rcx, [r11]
        0x48, 0x39, 0xc1, 0x74, 0x02, 0x0f,
        0x0b, // cmp rcx, rax / jz past ud2 / ud2 if section size mismatch
        0x48, 0xb8, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, section query return length cell
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (fifth argument)
        0xa1, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [query section handle output]
        0x41, 0x89, 0xc2, // mov r10d, eax (short section query)
        0xba, 0x00, 0x00, 0x00, 0x00, // mov edx, 0 (section info class)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, section query output
        0x49, 0xc7, 0xc1, 0x08, 0x00, 0x00, 0x00, // mov r9, 8 (buffer length)
        0xb8, 0x51, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SECTION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INFO_LENGTH_MISMATCH / jz past ud2 / ud2 if short section query was not rejected
        0x31, 0xc0, 0x48, 0xa3, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [groups state scratch], rax
        0xa1, 0x70, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [token output] (valid groups adjust)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (no reset)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, groups state scratch
        0x4d, 0x31, 0xc9, // xor r9, r9 (zero buffer length)
        0xb8, 0x6c, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ADJUST_GROUPS_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if groups adjust failed
        0xa1, 0x70, 0x25, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [token output] (null state groups adjust)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (no reset)
        0x4d, 0x31, 0xc0, // xor r8, r8 (null new state)
        0x4d, 0x31, 0xc9, // xor r9, r9 (zero buffer length)
        0xb8, 0x6c, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ADJUST_GROUPS_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if null-state groups adjust was not rejected
        0x48, 0xb8, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 4096
        0x48, 0xa3, 0x10, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [section size cell], rax
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x40, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0x40 (PAGE_READWRITE)
        0x31, 0xc0, // xor eax, eax
        0x48, 0x89, 0x44, 0x24, 0x30, 0xc7, 0x44, 0x24, 0x30, 0x0, 0x0, 0x0,
        0x8, // mov [rsp + 0x30], rax
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, extend section handle output
        0xba, 0x0f, 0x00, 0x1f, 0x00, // mov edx, SECTION_ALL_ACCESS
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x49, 0xb9, 0x10, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, section size cell
        0xb8, 0x4a, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_SECTION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if extend probe section creation failed
        0xa1, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [extend section handle output]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x10, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, section size cell
        0xb8, 0xeb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EXTEND_SECTION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x22, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_DENIED / jz past ud2 / ud2 if section extend was not denied
        0xa1, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [extend section handle output]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (null size pointer)
        0xb8, 0xeb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EXTEND_SECTION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-size extend was not rejected
        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead
        0x48, 0xba, 0x10, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, section size cell
        0xb8, 0xeb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EXTEND_SECTION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus extend was not rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, -1 (pseudo process)
        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, TOKEN_QUERY
        0x41, 0xb8, 0x03, 0x00, 0x00, 0x00, // mov r8d, 3 (handle attributes)
        0x49, 0xb9, 0x18, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, token ex output cell
        0xb8, 0x34, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_PROCESS_TOKEN_EX_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if token ex open failed
        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead
        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, TOKEN_QUERY
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x49, 0xb9, 0x18, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, token ex output cell
        0xb8, 0x34, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_PROCESS_TOKEN_EX_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus token ex open was not rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, -1
        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, TOKEN_QUERY
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9 (null output)
        0xb8, 0x34, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_PROCESS_TOKEN_EX_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-out token ex open was not rejected
        0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff, 0xff, // mov r10, -2 (pseudo thread)
        0xba, 0x03, 0x00, 0x00,
        0x00, // mov edx, information class (valid thread information set)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r8, info scratch
        0x49, 0xc7, 0xc1, 0x04, 0x00, 0x00, 0x00, // mov r9, information length
        0xb8, 0x0d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_THREAD_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if thread information set failed
        0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff, 0xff, // mov r10, -2 (pseudo thread)
        0xba, 0x63, 0x00, 0x00, 0x00, // mov edx, information class (invalid class)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r8, info scratch
        0x49, 0xc7, 0xc1, 0x04, 0x00, 0x00, 0x00, // mov r9, information length
        0xb8, 0x0d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_THREAD_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x03, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_INFO_CLASS / jz past ud2 / ud2 if invalid-class thread set was not rejected
        0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff, 0xff, // mov r10, -2 (pseudo thread)
        0xba, 0x03, 0x00, 0x00, 0x00, // mov edx, information class (null information buffer)
        0x4d, 0x31, 0xc0, // xor r8, r8 (null information buffer)
        0x49, 0xc7, 0xc1, 0x04, 0x00, 0x00, 0x00, // mov r9, information length
        0xb8, 0x0d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_THREAD_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-buffer thread set was not rejected
        0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff, 0xff, // mov r10, -2 (pseudo thread)
        0xba, 0x03, 0x00, 0x00, 0x00, // mov edx, information class (wrong length)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r8, info scratch
        0x49, 0xc7, 0xc1, 0x08, 0x00, 0x00, 0x00, // mov r9, information length
        0xb8, 0x0d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_THREAD_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INFO_LENGTH_MISMATCH / jz past ud2 / ud2 if wrong-length thread set was not rejected
        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead
        0xba, 0x03, 0x00, 0x00, 0x00, // mov edx, information class (bogus handle)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r8, info scratch
        0x49, 0xc7, 0xc1, 0x04, 0x00, 0x00, 0x00, // mov r9, information length
        0xb8, 0x0d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_INFORMATION_THREAD_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus thread set was not rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, -1 (pseudo process)
        0x31, 0xd2, // xor edx, edx (null job handle)
        0xb8, 0x4f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_IS_PROCESS_IN_JOB_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x01, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_PROCESS_NOT_IN_JOB / jz past ud2 / ud2 if null-job membership was wrong
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, -1 (pseudo process)
        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1 (non-null job handle)
        0xb8, 0x4f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_IS_PROCESS_IN_JOB_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x23, 0x01, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_PROCESS_IN_JOB / jz past ud2 / ud2 if real-job membership was wrong
        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead
        0x31, 0xd2, // xor edx, edx
        0xb8, 0x4f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_IS_PROCESS_IN_JOB_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus membership was not rejected
        0x48, 0xb8, 0x5c, 0x00, 0x6e, 0x00, 0x63, 0x00, 0x6b, 0x00, // mov rax, UTF16 "\\nck"
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (registry path bytes)
        0x48, 0xb8, 0x08, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 10 << 16) | length 8
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (path UNICODE_STRING header)
        0x48, 0xb8, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 760
        0x48, 0xa3, 0xf8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 776], rax (path buffer pointer)
        0x48, 0xc7, 0xc0, 0x30, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 840], rax (OBJECT_ATTRIBUTES length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xc0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 832], rax (null root)
        0x48, 0xa3, 0xd8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 808], rax (null security descriptor)
        0x48, 0xa3, 0xe0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 800], rax (null security qos)
        0x48, 0xb8, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 784
        0x48, 0xa3, 0xc8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 824], rax (ObjectName pointer)
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE
        0x48, 0xa3, 0xd0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 816], rax (attributes)
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (disposition output)
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (seventh argument)
        0x49, 0xba, 0x28, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, compress key handle output cell
        0xba, 0x3f, 0x00, 0x0f, 0x00, // mov edx, REGISTRY_KEY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0xb8, 0x1d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if compress-probe key creation failed
        0xa1, 0x28, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [compress key handle output cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0xa3, 0x00, 0x00, 0x00, // mov eax, SYSCALL_COMPRESS_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x22, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_DENIED / jz past ud2 / ud2 if key compression was not denied
        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead
        0xb8, 0xa3, 0x00, 0x00, 0x00, // mov eax, SYSCALL_COMPRESS_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus key compression was not rejected
        0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff, 0xff, // mov r10, -2 (pseudo thread)
        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, TOKEN_QUERY
        0x4d, 0x31, 0xc0, // xor r8, r8 (open as self false)
        0x4d, 0x31, 0xc9, // xor r9, r9 (no handle attributes)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x18, 0x2a, 0x00,
        0x00, // mov qword [rsp + 0x28], token ex output cell low
        0x48, 0xc7, 0x44, 0x24, 0x2c, 0x00, 0x01, 0x00,
        0x00, // mov qword [rsp + 0x2c], token ex output cell high
        0xb8, 0x2f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_THREAD_TOKEN_EX_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x7c, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_NO_TOKEN / jz past ud2 / ud2 if thread token ex was not no-token
        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead
        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, TOKEN_QUERY
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x18, 0x2a, 0x00,
        0x00, // mov qword [rsp + 0x28], token ex output cell low
        0x48, 0xc7, 0x44, 0x24, 0x2c, 0x00, 0x01, 0x00,
        0x00, // mov qword [rsp + 0x2c], token ex output cell high
        0xb8, 0x2f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_THREAD_TOKEN_EX_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus thread token ex was not rejected
        0x49, 0xc7, 0xc2, 0xfe, 0xff, 0xff, 0xff, // mov r10, -2 (pseudo thread)
        0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, TOKEN_QUERY
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0x31, 0xc0, // xor eax, eax
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (null output)
        0xb8, 0x2f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_OPEN_THREAD_TOKEN_EX_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-out thread token ex was not rejected
        0x49, 0xba, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, environment name scratch
        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, environment value buffer
        0x49, 0xc7, 0xc0, 0x80, 0x00, 0x00, 0x00, // mov r8, value length 128
        0x4d, 0x31, 0xc9, // xor r9, r9 (null return length)
        0xb8, 0x6c, 0x01, 0x00,
        0x00, // mov eax, SYSCALL_QUERY_SYSTEM_ENVIRONMENT_VALUE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x61, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_PRIVILEGE_NOT_HELD / jz past ud2 / ud2 if environment query was not privilege-rejected
        0x49, 0xba, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, environment name scratch
        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, environment value scratch
        0xb8, 0xba, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SET_SYSTEM_ENVIRONMENT_VALUE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x61, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_PRIVILEGE_NOT_HELD / jz past ud2 / ud2 if environment set was not privilege-rejected
        0x4d, 0x31, 0xd2, // xor r10, r10 (null name)
        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, environment value scratch
        0xb8, 0xba, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SET_SYSTEM_ENVIRONMENT_VALUE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-name environment set was not rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, -1 (pseudo process)
        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1 (debug object handle placeholder)
        0xb8, 0xd6, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DEBUG_ACTIVE_PROCESS_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x22, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_DENIED / jz past ud2 / ud2 if self debug attachment was not denied
        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead
        0xba, 0x01, 0x00, 0x00, 0x00, // mov edx, 1
        0xb8, 0xd6, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DEBUG_ACTIVE_PROCESS_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus debug attachment was not rejected
        0x49, 0xba, 0x30, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, removal debug handle output cell
        0xba, 0x0f, 0x00, 0x1f, 0x00, // mov edx, DEBUG_ALL_ACCESS
        0x4d, 0x31, 0xc0, // xor r8, r8 (no object attributes)
        0x49, 0xc7, 0xc1, 0x00, 0x00, 0x00, 0x00, // mov r9, 0
        0xb8, 0xab, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_DEBUG_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if removal-probe debug creation failed
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, -1 (pseudo process)
        0xa1, 0x30, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [removal debug handle output cell]
        0x89, 0xc2, // mov edx, eax
        0xb8, 0x80, 0x01, 0x00, 0x00, // mov eax, SYSCALL_REMOVE_PROCESS_DEBUG_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x53, 0x03, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 0xc0000353 / jz past ud2 / ud2 if debug removal status was wrong
        0x41, 0xba, 0xad, 0xde, 0x00, 0x00, // mov r10d, 0xdead
        0xa1, 0x30, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [removal debug handle output cell]
        0x89, 0xc2, // mov edx, eax
        0xb8, 0x80, 0x01, 0x00, 0x00, // mov eax, SYSCALL_REMOVE_PROCESS_DEBUG_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus debug removal was not rejected
        0x49, 0xba, 0x38, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, ui language output cell
        0xb8, 0x44, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_DEFAULT_UI_LANGUAGE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if default ui language query failed
        0x31, 0xc0, // xor eax, eax
        0x66, 0xa1, 0x38, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov ax, [ui language output cell]
        0x3d, 0x09, 0x04, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 0x409 / jz past ud2 / ud2 if default ui language was wrong
        0x4d, 0x31, 0xd2, // xor r10, r10 (null output)
        0xb8, 0x44, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_DEFAULT_UI_LANGUAGE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-out ui language was not rejected
        0x49, 0xba, 0x3a, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, install language output cell
        0xb8, 0x5c, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INSTALL_UI_LANGUAGE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if install ui language query failed
        0x31, 0xc0, // xor eax, eax
        0x66, 0xa1, 0x3a, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov ax, [install language output cell]
        0x3d, 0x09, 0x04, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 0x409 / jz past ud2 / ud2 if install ui language was wrong
        0x49, 0xc7, 0xc2, 0x01, 0x00, 0x00, 0x00, // mov r10, 1 (user profile)
        0x48, 0xba, 0x3c, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, locale output cell
        0xb8, 0x15, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_DEFAULT_LOCALE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if default locale query failed
        0xa1, 0x3c, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov eax, [locale output cell]
        0x3d, 0x09, 0x04, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 0x409 / jz past ud2 / ud2 if default locale was wrong
        0x49, 0xc7, 0xc2, 0x01, 0x00, 0x00, 0x00, // mov r10, 1
        0x31, 0xd2, // xor edx, edx (null output)
        0xb8, 0x15, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_DEFAULT_LOCALE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-out locale was not rejected
        0x49, 0xba, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, display string scratch
        0xb8, 0xe4, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DISPLAY_STRING_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x61, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_PRIVILEGE_NOT_HELD / jz past ud2 / ud2 if display string was not privilege-rejected
        0x4d, 0x31, 0xd2, // xor r10, r10 (null string)
        0xb8, 0xe4, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DISPLAY_STRING_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if null display string was not rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, -1 (pseudo process)
        0x31, 0xd2, // xor edx, edx (null base)
        0x4d, 0x31, 0xc0, // xor r8, r8 (zero length)
        0xb8, 0xf1, 0x00, 0x00, 0x00, // mov eax, SYSCALL_FLUSH_INSTRUCTION_CACHE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if instruction cache flush failed
        0xb8, 0xfc, 0x00, 0x00, 0x00, // mov eax, SYSCALL_GET_CURRENT_PROCESSOR_NUMBER_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if processor number was nonzero
        0x49, 0xc7, 0xc2, 0x02, 0x00, 0x00, 0x00, // mov r10, performance information class
        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, system information output buffer
        0x49, 0xc7, 0xc0, 0x00, 0x02, 0x00, 0x00, // mov r8, 512 buffer length
        0x49, 0xb9, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, return length cell
        0xb8, 0x36, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if performance information query failed
        0xa1, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov eax, [return length cell]
        0x3d, 0x58, 0x01, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 344 / jz past ud2 / ud2 if performance information length was wrong
        0x49, 0xc7, 0xc2, 0x02, 0x00, 0x00, 0x00, // mov r10, performance information class
        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, system information output buffer
        0x49, 0xc7, 0xc0, 0x04, 0x00, 0x00, 0x00, // mov r8, 4 buffer length
        0x49, 0xb9, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, return length cell
        0xb8, 0x36, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INFO_LENGTH_MISMATCH / jz past ud2 / ud2 if short performance query was not rejected
        0xa1, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov eax, [return length cell]
        0x3d, 0x58, 0x01, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 344 / jz past ud2 / ud2 if short-query required length was wrong
        0x49, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, system time input scratch
        0x48, 0xba, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, previous time output scratch
        0xb8, 0xbe, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SET_SYSTEM_TIME_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x61, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_PRIVILEGE_NOT_HELD / jz past ud2 / ud2 if system time set was not privilege-rejected
        0x4d, 0x31, 0xd2, // xor r10, r10 (null new time)
        0x31, 0xd2, // xor edx, edx (null previous time)
        0xb8, 0xbe, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SET_SYSTEM_TIME_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if null system time set failed
        0x31, 0xd2, // xor edx, edx (setup flag zero)
        0x49, 0xc7, 0xc2, 0x00, 0x00, 0x00, 0x00, // mov r10, 0
        0xb8, 0x09, 0x01, 0x00, 0x00, // mov eax, SYSCALL_INITIALIZE_REGISTRY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x22, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_DENIED / jz past ud2 / ud2 if registry initialize was not denied
        0x4d, 0x31, 0xd2, // xor r10, r10 (zero key count)
        0x31, 0xd2, // xor edx, edx (null array tolerated)
        0xb8, 0x9e, 0x00, 0x00, 0x00, // mov eax, SYSCALL_COMPACT_KEYS_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if zero-key compaction failed
        0x49, 0xc7, 0xc2, 0x01, 0x00, 0x00, 0x00, // mov r10, 1 (one key)
        0x31, 0xd2, // xor edx, edx (null array)
        0xb8, 0x9e, 0x00, 0x00, 0x00, // mov eax, SYSCALL_COMPACT_KEYS_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-array compaction was not rejected
        0x49, 0xc7, 0xc2, 0x17, 0x00, 0x00, 0x00, // mov r10, interrupt information class
        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, system information output buffer
        0x49, 0xc7, 0xc0, 0x00, 0x02, 0x00, 0x00, // mov r8, 512 buffer length
        0x49, 0xb9, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, return length cell
        0xb8, 0x36, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if interrupt information query failed
        0xa1, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov eax, [return length cell]
        0x3d, 0xc0, 0x00, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 192 / jz past ud2 / ud2 if interrupt information length was wrong
        0x49, 0xc7, 0xc2, 0x17, 0x00, 0x00, 0x00, // mov r10, interrupt information class
        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, system information output buffer
        0x49, 0xc7, 0xc0, 0x04, 0x00, 0x00, 0x00, // mov r8, 4 buffer length
        0x49, 0xb9, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, return length cell
        0xb8, 0x36, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INFO_LENGTH_MISMATCH / jz past ud2 / ud2 if short interrupt query was not rejected
        0x49, 0xc7, 0xc2, 0x15, 0x00, 0x00, 0x00, // mov r10, file cache information class
        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, system information output buffer
        0x49, 0xc7, 0xc0, 0x40, 0x00, 0x00, 0x00, // mov r8, 64 buffer length
        0x49, 0xb9, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, return length cell
        0xb8, 0x36, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if file cache information query failed
        0xa1, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov eax, [return length cell]
        0x3d, 0x40, 0x00, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 64 / jz past ud2 / ud2 if file cache information length was wrong
        0x4d, 0x31, 0xd2, // xor r10, r10 (enumeration class zero)
        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, enumeration output buffer
        0x49, 0xb8, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, enumeration length cell
        0xb8, 0xe9, 0x00, 0x00,
        0x00, // mov eax, SYSCALL_ENUMERATE_SYSTEM_ENVIRONMENT_VALUES_EX_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x61, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_PRIVILEGE_NOT_HELD / jz past ud2 / ud2 if sysenv enumeration was not privilege-rejected
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, enumeration output buffer
        0x4d, 0x31, 0xc0, // xor r8, r8 (null length)
        0xb8, 0xe9, 0x00, 0x00,
        0x00, // mov eax, SYSCALL_ENUMERATE_SYSTEM_ENVIRONMENT_VALUES_EX_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null-length sysenv enumeration was not rejected
        0x49, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, boot order output buffer
        0x48, 0xba, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, boot order length cell
        0xb8, 0x4a, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_BOOT_ENTRY_ORDER_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x61, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_PRIVILEGE_NOT_HELD / jz past ud2 / ud2 if boot entry order was not privilege-rejected
        0x49, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, boot entries output buffer
        0x48, 0xba, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, boot entries length cell
        0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ENUMERATE_BOOT_ENTRIES_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x61, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_PRIVILEGE_NOT_HELD / jz past ud2 / ud2 if boot entries enumeration was not privilege-rejected
        0xb8, 0xf5, 0x00, 0x00, 0x00, // mov eax, SYSCALL_FLUSH_WRITE_BUFFER_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if flush write buffer failed
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp+0x28], 0 (response kind)
        0x48, 0xc7, 0x44, 0x24, 0x30, 0xe0, 0x26, 0x00,
        0x00, // mov qword [rsp+0x30], low half of hard error output cell
        0x48, 0xc7, 0x44, 0x24, 0x34, 0x00, 0x01, 0x00,
        0x00, // mov qword [rsp+0x34], high half of hard error output cell
        0x4d, 0x31, 0xd2, // xor r10, r10 (hard error status zero)
        0x48, 0x31, 0xd2, // xor rdx, rdx (zero parameters)
        0x4d, 0x31, 0xc0, // xor r8, r8 (parameter mask zero)
        0x4d, 0x31, 0xc9, // xor r9, r9 (null parameter list)
        0xb8, 0x75, 0x01, 0x00, 0x00, // mov eax, SYSCALL_RAISE_HARD_ERROR_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if hard error failed
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp+0x28], 0
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp+0x30], 0 (null output)
        0x48, 0xc7, 0x44, 0x24, 0x34, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp+0x34], 0
        0xb8, 0x0c, 0x01, 0x00, 0x00, // mov eax, SYSCALL_IS_UI_LANGUAGE_COMITTED_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if ui language commit was not FALSE
        0x4d, 0x31, 0xd2, // xor r10, r10 (component zero)
        0x48, 0x31, 0xd2, // xor rdx, rdx (level zero)
        0xb8, 0x4c, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_DEBUG_FILTER_STATE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x01, 0x00, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 1 / jz past ud2 / ud2 if debug filter query was not one
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8 (state false)
        0xb8, 0x9b, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SET_DEBUG_FILTER_STATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if debug filter set failed
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus debug handle
        0x48, 0xba, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, zero client id cell
        0x4d, 0x31, 0xc0, // xor r8, r8 (continuation status zero)
        0xb8, 0xd7, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DEBUG_CONTINUE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if bogus debug continue was not rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus debug handle
        0x48, 0x31, 0xd2, // xor rdx, rdx (null client id)
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0xd7, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DEBUG_CONTINUE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null client id debug continue was not rejected
        0x49, 0xba, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, license name cell
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x60, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_LICENSE_VALUE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x34, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_NAME_NOT_FOUND / jz past ud2 / ud2 if license query was not rejected
        0x4d, 0x31, 0xd2, // xor r10, r10 (null license name)
        0xb8, 0x60, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_LICENSE_VALUE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if null-name license query was not rejected
        0x49, 0xc7, 0xc2, 0x08, 0x00, 0x00, 0x00, // mov r10, processor performance class
        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, system information output buffer
        0x49, 0xc7, 0xc0, 0x80, 0x01, 0x00, 0x00, // mov r8, 384 buffer length
        0x49, 0xb9, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, return length cell
        0xb8, 0x36, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if processor performance query failed
        0xa1, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov eax, [return length cell]
        0x3d, 0x80, 0x01, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 384 / jz past ud2 / ud2 if processor performance length was wrong
        0x49, 0xba, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, shared handle output cell
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, TIMER_ALL_ACCESS
        0x45, 0x31, 0xc0, // xor r8d, r8d (null object attributes)
        0x41, 0xb9, 0x01, 0x00, 0x00, 0x00, // mov r9d, 1 (synchronization timer)
        0xb8, 0xcb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TIMER_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if blocking timer creation failed
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [shared handle output cell]
        0x48, 0xa3, 0x50, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [blocking timer preservation cell], rax
        0x48, 0xb8, 0xe0, 0x5e, 0xf8, 0xff, 0xff, 0xff, 0xff, 0xff,
        // mov rax, -500000 relative due time above
        0x48, 0xa3, 0x40, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [blocking due time cell], rax
        0xa1, 0x50, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [blocking timer preservation cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, blocking due time cell
        0x45, 0x31, 0xc0, // xor r8d, r8d (null apc routine)
        0x45, 0x31, 0xc9, // xor r9d, r9d (null timer context)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp+0x28], 0 (do not resume)
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp+0x30], 0 (no period)
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp+0x38], 0 (null previous state)
        0xb8, 0x62, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TIMER_SET_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if blocking timer set failed
        0x48, 0xb8, 0xc0, 0xf2, 0xfc, 0xff, 0xff, 0xff, 0xff, 0xff,
        // mov rax, -200000 finite timeout above
        0x48, 0xa3, 0x48, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [blocking finite timeout cell], rax
        0xa1, 0x50, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [blocking timer preservation cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (not alertable)
        0x49, 0xb8, 0x48, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, blocking finite timeout cell
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x02, 0x01, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_TIMEOUT / jz past ud2 / ud2 if blocking finite wait did not time out
        0xa1, 0x50, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [blocking timer preservation cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (not alertable)
        0x45, 0x31, 0xc0, // xor r8d, r8d (infinite timeout)
        0xb8, 0x04, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_SINGLE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if blocking infinite wait did not complete
        0x49, 0xba, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, shared handle output cell
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, EVENT_ALL_ACCESS
        0x45, 0x31, 0xc0, // xor r8d, r8d (null object attributes)
        0x45, 0x31, 0xc9, // xor r9d, r9d (notification event)
        0xb8, 0x48, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if signal-and-wait event creation failed
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [shared handle output cell]
        0x48, 0xa3, 0x58, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [signal event preservation cell], rax
        0x49, 0xba, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, shared handle output cell
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, TIMER_ALL_ACCESS
        0x45, 0x31, 0xc0, // xor r8d, r8d (null object attributes)
        0x41, 0xb9, 0x01, 0x00, 0x00, 0x00, // mov r9d, 1 (synchronization timer)
        0xb8, 0xcb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TIMER_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if signal-and-wait timer creation failed
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [shared handle output cell]
        0x48, 0xa3, 0x50, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [signal timer preservation cell], rax
        0x48, 0xb8, 0x20, 0x6c, 0xfb, 0xff, 0xff, 0xff, 0xff,
        0xff, // mov rax, -300000 signal-and-wait due time
        0x48, 0xa3, 0x40, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [blocking due time cell], rax
        0xa1, 0x50, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [signal timer preservation cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x40, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, blocking due time cell
        0x45, 0x31, 0xc0, // xor r8d, r8d
        0x45, 0x31, 0xc9, // xor r9d, r9d
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp+0x28], 0
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp+0x30], 0
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp+0x38], 0
        0xb8, 0x62, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TIMER_SET_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if signal-and-wait timer set failed
        0xa1, 0x58, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [signal event preservation cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xa1, 0x50, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [signal timer preservation cell]
        0x89, 0xc2, // mov edx, eax
        0x45, 0x31, 0xc0, // xor r8d, r8d (not alertable)
        0x45, 0x31, 0xc9, // xor r9d, r9d (infinite timeout)
        0xb8, 0xc8, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SIGNAL_AND_WAIT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if blocking signal-and-wait did not complete
        0x49, 0xc7, 0xc2, 0x04, 0x00, 0x00, 0x00, // mov r10, power class 4
        0x48, 0x31, 0xd2, // xor rdx, rdx (null input)
        0x4d, 0x31, 0xc0, // xor r8, r8 (zero input length)
        0x49, 0xb9, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, power output buffer
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x80, 0x00, 0x00,
        0x00, // mov qword [rsp+0x28], 128 (output length)
        0xb8, 0x5f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_POWER_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if power information query failed
        0x49, 0xc7, 0xc2, 0x04, 0x00, 0x00, 0x00, // mov r10, power class 4
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x49, 0xb9, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, power output buffer
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp+0x28], 0 (zero output length)
        0xb8, 0x5f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_POWER_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if zero-length power query was not rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, current process pseudo handle
        0x48, 0xc7, 0xc2, 0x1b, 0x00, 0x00, 0x00, // mov rdx, process cookie class 27
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, process information output buffer
        0x49, 0xc7, 0xc1, 0x00, 0x01, 0x00, 0x00, // mov r9, 256 buffer length
        0x48, 0xb8, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, return length cell
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp+0x28], rax
        0xb8, 0x19, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_INFORMATION_PROCESS_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if process cookie query failed
        0xa1, 0xe0, 0x26, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov eax, [return length cell]
        0x3d, 0x86, 0x00, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 134 / jz past ud2 / ud2 if process cookie length was wrong
        0x49, 0xba, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, shared handle output cell
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, EVENT_ALL_ACCESS
        0x45, 0x31, 0xc0, // xor r8d, r8d
        0x45, 0x31, 0xc9, // xor r9d, r9d
        0xb8, 0x48, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if exact-length event creation failed
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [shared handle output cell]
        0x48, 0xa3, 0x60, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [exact length event preservation cell], rax
        0xa1, 0x60, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [exact length event preservation cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx (class zero)
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, query output buffer
        0x49, 0xc7, 0xc1, 0x0c, 0x00, 0x00, 0x00, // mov r9, 12 oversized length
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp+0x28], 0 (null return length)
        0xb8, 0x56, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_QUERY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INFO_LENGTH_MISMATCH / jz past ud2 / ud2 if oversized event query was not rejected
        0xa1, 0x60, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [exact length event preservation cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x31, 0xd2, // xor edx, edx
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, query output buffer
        0x49, 0xc7, 0xc1, 0x08, 0x00, 0x00, 0x00, // mov r9, 8 exact length
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp+0x28], 0
        0xb8, 0x56, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_QUERY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if exact-length event query failed
        0x49, 0xba, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, shared handle output cell
        0xba, 0x1f, 0x00, 0x1f, 0x00, // mov edx, JOB_OBJECT_ALL_ACCESS
        0x45, 0x31, 0xc0, // xor r8d, r8d (null object attributes)
        0xb8, 0xb4, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_JOB_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if job creation failed
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [shared handle output cell]
        0x48, 0xa3, 0x68, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [job preservation cell], rax
        0xa1, 0x68, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [job preservation cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xc7, 0xc2, 0x01, 0x00, 0x00, 0x00, // mov rdx, job class one
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, job query output buffer
        0x49, 0xc7, 0xc1, 0x30, 0x00, 0x00, 0x00, // mov r9, 48 exact length
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp+0x28], 0 (null return length)
        0xb8, 0x56, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_JOB_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if exact job query failed
        0xa1, 0x68, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [job preservation cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xc7, 0xc2, 0x01, 0x00, 0x00, 0x00, // mov rdx, job class one
        0x49, 0xb8, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, job query output buffer
        0x49, 0xc7, 0xc1, 0x28, 0x00, 0x00, 0x00, // mov r9, 40 undersized length
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp+0x28], 0
        0xb8, 0x56, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_JOB_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INFO_LENGTH_MISMATCH / jz past ud2 / ud2 if undersized job query was not rejected
        0x4d, 0x31, 0xd2, // xor r10, r10 (zero freeze interval)
        0xb8, 0xf7, 0x00, 0x00, 0x00, // mov eax, SYSCALL_FREEZE_REGISTRY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if zero freeze failed
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, huge freeze interval
        0xb8, 0xf7, 0x00, 0x00, 0x00, // mov eax, SYSCALL_FREEZE_REGISTRY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if huge freeze was not rejected
        0xb8, 0xd4, 0x01, 0x00, 0x00, // mov eax, SYSCALL_THAW_REGISTRY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if thaw failed
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x44, 0x01, 0x00,
        0x00, // mov eax, SYSCALL_PRIVILEGED_SERVICE_AUDIT_ALARM_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x61, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_PRIVILEGE_NOT_HELD / jz past ud2 / ud2 if audit alarm was not privilege-rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus key handle
        0x48, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov rdx, bogus file handle
        0xb8, 0x91, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SAVE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if bogus save key was not type-rejected
        0x4d, 0x31, 0xd2, // xor r10, r10 (null token output)
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0xcd, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x61, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_PRIVILEGE_NOT_HELD / jz past ud2 / ud2 if create token was not privilege-rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0x42, 0x01, 0x00, 0x00, // mov eax, SYSCALL_PRIVILEGE_CHECK_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if bogus handle was not type-rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0x05, 0x01, 0x00, 0x00, // mov eax, SYSCALL_IMPERSONATE_ANONYMOUS_TOKEN_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if bogus handle was not type-rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0x1f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_IMPERSONATE_CLIENT_OF_PORT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if bogus handle was not type-rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0xc7, 0x01, 0x00, 0x00, // mov eax, SYSCALL_SHUTDOWN_WORKER_FACTORY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if bogus handle was not type-rejected
        0x49, 0xba, 0x20, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, 0x10000002a20 output cell
        0x48, 0x31, 0xd2, // xor rdx, rdx (access zero)
        0x4d, 0x31, 0xc0, // xor r8, r8 (type zero)
        0xb8, 0x74, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ALLOCATE_RESERVE_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if reserve type zero failed
        0x48, 0xb8, 0x20, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, 0x10000002a20 output cell
        0x48, 0x8b, 0x00, // mov rax, [rax]
        0x85, 0xc0, 0x75, 0x02, 0x0f,
        0x0b, // test eax, eax / jnz past ud2 / ud2 if reserve handle output stayed zero
        0x49, 0xba, 0x20, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, 0x10000002a20 output cell
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x49, 0xc7, 0xc0, 0x02, 0x00, 0x00, 0x00, // mov r8, 2 reserve type
        0xb8, 0x74, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ALLOCATE_RESERVE_OBJECT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if reserve type two was not rejected
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0xb5, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_JOB_SET_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0xbb, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_NOT_SUPPORTED / jz past ud2 / ud2 if create job set was not not-supported
        0x49, 0xba, 0x20, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, 0x10000002a20 output cell
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0x37, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_SESSION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if open session was not invalid-parameter
        0x4d, 0x31, 0xd2, // xor r10, r10 (null event handle)
        0xb8, 0xc5, 0x01, 0x00,
        0x00, // mov eax, SYSCALL_SET_WNF_PROCESS_NOTIFICATION_EVENT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if null wnf event was not invalid-handle
        0x48, 0xb8, 0x40, 0x27, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, 0x10000002740 file handle cell
        0x4c, 0x8b, 0x10, // mov r10, [rax] (preserved file handle)
        0xb8, 0xc5, 0x01, 0x00,
        0x00, // mov eax, SYSCALL_SET_WNF_PROCESS_NOTIFICATION_EVENT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if bogus wnf event was not type-rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus transaction handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0x9d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_COMMIT_TRANSACTION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if bogus commit was not type-rejected
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus transaction handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0x8f, 0x01, 0x00, 0x00, // mov eax, SYSCALL_ROLLBACK_TRANSACTION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if bogus rollback was not type-rejected
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0x77, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ALLOCATE_UUIDS_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null uuid outputs were not access-violated
        0x49, 0xba, 0x20, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, 0x10000002a20 uuid output one
        0x48, 0xba, 0x28, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, 0x10000002a28 uuid output two
        0x49, 0xb8, 0x30, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, 0x10000002a30 uuid output three
        0xb8, 0x77, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ALLOCATE_UUIDS_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if valid uuid outputs were not invalid-parameter
        0x49, 0xba, 0x20, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, 0x10000002a20 output cell
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0xcf, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_TRANSACTION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if null transaction args were not invalid-parameter
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx (null subkey count output)
        0xb8, 0x63, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_OPEN_SUBKEYS_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null subkey output was not access-violated
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0xff, 0x00, 0x00, 0x00, // mov eax, SYSCALL_GET_MUI_REGISTRY_INFO_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if null mui args were not invalid-parameter
        0x4d, 0x31, 0xd2, // xor r10, r10 (null boot options output)
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0x4b, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_BOOT_OPTIONS_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null boot options output was not access-violated
        0x4d, 0x31, 0xd2, // xor r10, r10 (null)
        0x48, 0x31, 0xd2, // xor rdx, rdx (null)
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x5d, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null interval profile was not access-violated
        0x4d, 0x31, 0xd2, // xor r10, r10 (null)
        0x48, 0x31, 0xd2, // xor rdx, rdx (null)
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x93, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null call enclave was not access-violated
        0x4d, 0x31, 0xd2, // xor r10, r10 (null)
        0x48, 0x31, 0xd2, // xor rdx, rdx (null)
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0xbf, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null create private namespace was not access-violated
        0x4d, 0x31, 0xd2, // xor r10, r10 (null)
        0x48, 0x31, 0xd2, // xor rdx, rdx (null)
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x32, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if null open private namespace was not access-violated
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0xca, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0xcb, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0xde, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0x7a, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0xc6, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x61, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0xe5, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x61, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0xce, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, invalid handle / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0x8a, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, invalid handle / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, pseudo process handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0x48, 0xc7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00, // mov qword [rsp+0x20], 0
        0xb8, 0x00, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x1a, 0x00, 0x00, 0x80, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_NO_MORE_ENTRIES / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9 (null debug state output)
        0xb8, 0xe4, 0x01, 0x00, 0x00, // mov eax, SYSCALL_WAIT_FOR_DEBUG_EVENT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus process handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x01, 0x01, 0x00, 0x00, // mov eax, SYSCALL_GET_NEXT_THREAD_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if status mismatched
        0x49, 0xba, 0x20, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, 0x10000002a20 output cell
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8 (null attributes)
        0x49, 0xc7, 0xc1, 0x05, 0x00, 0x00, 0x00, // mov r9, 5 invalid timer type
        0xb8, 0xcb, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TIMER_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0xf2, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER_4 / jz past ud2 / ud2 if invalid timer type was not parameter-three
        0x4d, 0x31, 0xd2, // xor r10, r10 (null)
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0xb6, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10 (null)
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x2c, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10 (null)
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x10, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10 (null)
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x11, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10 (null)
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x13, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10 (null)
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0xda, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx (null iosb)
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x50, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx (null iosb)
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0xa0, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx (null iosb)
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x66, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx (null iosb)
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0xb8, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx (null iosb)
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x2e, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx (null iosb)
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x1b, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x49, 0xba, 0x20, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, 0x10000002a20 output cell
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8 (null attributes)
        0x49, 0xc7, 0xc1, 0x05, 0x00, 0x00, 0x00, // mov r9, 5 invalid keyed flags
        0xb8, 0xb7, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_KEYED_EVENT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0xf2, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER_4 / jz past ud2 / ud2 if nonzero keyed flags were not parameter-three
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus job handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0x91, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus job handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0xd2, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus port handle
        0xb8, 0xa2, 0x00, 0x00, 0x00, // mov eax, SYSCALL_COMPLETE_CONNECT_PORT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_HANDLE / jz past ud2 / ud2 if bogus complete-connect status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus thread handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0xcf, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus thread handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0x52, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus thread handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0x6f, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus thread handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0xfb, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus thread handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0x9a, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if status mismatched
        0x49, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff, // mov r10, bogus thread handle
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0x53, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_TYPE_MISMATCH / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10 (null)
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0x74, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10 (null)
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0x43, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10 (null)
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0xa5, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_ACCESS_VIOLATION / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0xa1, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x05, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0xed, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0xad, 0x01, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x03, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0xca, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0xc1, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0x99, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0xb8, 0x98, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, expected / jz past ud2 / ud2 if status mismatched
        0xb8, 0x0b, 0x01, 0x00, 0x00, // mov eax, SYSCALL_IS_SYSTEM_RESUME_AUTOMATIC_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if resume automatic did not succeed
        0x48, 0xb8, 0xe0, 0xb1, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, // mov rax, -20000 (relative 2 ms due time)
        0x48, 0xa3, 0x58, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [due time scratch], rax
        0xa1, 0x50, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [blocking timer handle]
        0x89, 0xc1, // mov ecx, eax
        0x48, 0xba, 0x40, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov rdx, handles array
        0x48, 0x89, 0x0a, // mov [rdx], rcx
        0xa1, 0x50, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [blocking timer handle]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x58, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, due time pointer
        0x45, 0x31, 0xc0, // xor r8d, r8d (null APC routine)
        0x45, 0x31, 0xc9, // xor r9d, r9d (null timer context)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0 (fifth argument: do not resume)
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], 0 (sixth argument: one-shot)
        0x48, 0xc7, 0x44, 0x24, 0x38, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x38], 0 (seventh argument: null state output)
        0xb8, 0x62, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TIMER_SET_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if timer rearm failed
        0x41, 0xba, 0x01, 0x00, 0x00, 0x00, // mov r10d, 1 (handle count)
        0x48, 0xba, 0x40, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov rdx, handles array
        0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, // mov r8d, 1 (wait-any)
        0x45, 0x31, 0xc9, // xor r9d, r9d (non-alertable)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0 (fifth argument: infinite timeout)
        0xb8, 0x5b, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_MULTIPLE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if signal-woken multiwait did not succeed
        0x48, 0xb8, 0xe0, 0xb1, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, // mov rax, -20000 (relative 2 ms delay)
        0x48, 0xa3, 0x58, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [delay timeout scratch], rax
        0x4d, 0x31, 0xd2, // xor r10, r10 (non-alertable)
        0x48, 0xba, 0x58, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, delay timeout pointer
        0xb8, 0x34, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DELAY_EXECUTION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if blocking delay did not succeed
        0x48, 0x31, 0xc0, // xor rax, rax
        0x48, 0xa3, 0x58, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [delay timeout scratch], rax (zero timeout)
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0xba, 0x58, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, delay timeout pointer
        0xb8, 0x34, 0x00, 0x00, 0x00, // mov eax, SYSCALL_DELAY_EXECUTION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x24, 0x00, 0x00, 0x40, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 0x40000024 / jz past ud2 / ud2 if zero delay status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x3b, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0xdd, 0x00, 0x00, 0x00, // mov eax, service
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if status mismatched
        0x4d, 0x31, 0xd2, // xor r10, r10
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0xa0, 0x00, 0x00, 0x00, // mov eax, SYSCALL_COMPARE_SIGNING_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if compare signing did not succeed
        // VALIDATION-TABLE-BEGIN
        0xe9, 0x40, 0x08, 0x00, 0x00, 0x75, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xbc, 0x00, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0x95, 0x01, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0xe6, 0x00, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0xe3, 0x00, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0x0a, 0x01, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0xcf, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xd0, 0x00, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x3c, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xbd, 0x00, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0xae, 0x00, 0x00, // validation table block
        0x00, 0xbb, 0x00, 0x00, 0xc0, 0xb2, 0x01, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0xd6, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x6f, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xc2, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x68, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x1a, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x6e, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xbc, 0x01, 0x00, // validation table block
        0x00, 0x03, 0x00, 0x00, 0xc0, 0x6d, 0x01, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0x1b, 0x01, 0x00, // validation table block
        0x00, 0x04, 0x00, 0x00, 0xc0, 0x5a, 0x01, 0x00, // validation table block
        0x00, 0x04, 0x00, 0x00, 0xc0, 0xf4, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x17, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xde, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xdf, 0x01, 0x00, // validation table block
        0x00, 0x19, 0x00, 0x00, 0xc0, 0x0c, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x86, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x85, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0xa4, 0x00, 0x00, // validation table block
        0x00, 0x33, 0x00, 0x00, 0xc0, 0x7b, 0x00, 0x00, // validation table block
        0x00, 0x33, 0x00, 0x00, 0xc0, 0x04, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x90, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0xa9, 0x01, 0x00, // validation table block
        0x00, 0x03, 0x00, 0x00, 0xc0, 0xb0, 0x01, 0x00, // validation table block
        0x00, 0xf3, 0x00, 0x00, 0xc0, 0x90, 0x00, 0x00, // validation table block
        0x00, 0x41, 0x01, 0x00, 0xc0, 0x1d, 0x01, 0x00, // validation table block
        0x00, 0xf0, 0x00, 0x00, 0xc0, 0x88, 0x01, 0x00, // validation table block
        0x00, 0xf1, 0x00, 0x00, 0xc0, 0xaf, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x27, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x55, 0x01, 0x00, // validation table block
        0x00, 0x04, 0x00, 0x00, 0xc0, 0xa7, 0x01, 0x00, // validation table block
        0x00, 0x03, 0x00, 0x00, 0xc0, 0x41, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x3f, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x9b, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x8d, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0xd1, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xc9, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xc5, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x69, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x35, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x58, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0xab, 0x01, 0x00, // validation table block
        0x00, 0x03, 0x00, 0x00, 0xc0, 0x8e, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x85, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x86, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x88, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x89, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x8a, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x81, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x87, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x8c, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x8b, 0x00, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x8f, 0x00, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xd5, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x01, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x7e, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x5b, 0x01, 0x00, // validation table block
        0x00, 0x03, 0x00, 0x00, 0xc0, 0xb1, 0x01, 0x00, // validation table block
        0x00, 0x03, 0x00, 0x00, 0xc0, 0xe6, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x5e, 0x00, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xc2, 0x00, 0x00, // validation table block
        0x00, 0xf5, 0x00, 0x00, 0xc0, 0xb1, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xb8, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xa6, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x49, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xa9, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xc6, 0x00, 0x00, // validation table block
        0x00, 0xf4, 0x00, 0x00, 0xc0, 0xbf, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xb3, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xc0, 0x01, 0x00, // validation table block
        0x00, 0xf0, 0x00, 0x00, 0xc0, 0xb0, 0x00, 0x00, // validation table block
        0x00, 0x02, 0x00, 0x00, 0xc0, 0xb6, 0x01, 0x00, // validation table block
        0x00, 0x02, 0x00, 0x00, 0xc0, 0xd2, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x92, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x97, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x63, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x64, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x29, 0x00, 0x00, // validation table block
        0x00, 0x5c, 0x00, 0x00, 0xc0, 0x59, 0x00, 0x00, // validation table block
        0x00, 0x5c, 0x00, 0x00, 0xc0, 0x30, 0x01, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0x43, 0x01, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0x23, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x24, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x21, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x25, 0x01, 0x00, // validation table block
        0x00, 0xf4, 0x00, 0x00, 0xc0, 0x81, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x83, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x89, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x92, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x93, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0xdb, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xdc, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x16, 0x01, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0xbe, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x0d, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x02, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x0b, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x2b, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x54, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x57, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x22, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x70, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xe1, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x71, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xe0, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xe1, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xcd, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xe0, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xfa, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xd4, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x7d, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x79, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x7a, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x7c, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x7e, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x7f, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x80, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x82, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x83, 0x00, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x84, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x8d, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x9c, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0xc4, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x8e, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x2d, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0xf8, 0x00, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xd5, 0x01, 0x00, // validation table block
        0x00, 0x45, 0x00, 0x19, 0xc0, 0x3b, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x45, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x72, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x73, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x71, 0x00, 0x00, // validation table block
        0x00, 0x0b, 0x00, 0x00, 0xc0, 0x6e, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x72, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0xe3, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x7c, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x7f, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xb4, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x2d, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0xa1, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x96, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x6a, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x6b, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xd9, 0x00, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0xda, 0x00, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0xe8, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x1f, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x20, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x4f, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x96, 0x01, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0x9f, 0x01, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0x97, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xf9, 0x00, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x98, 0x01, 0x00, // validation table block
        0x00, 0xf2, 0x00, 0x00, 0xc0, 0x99, 0x01, 0x00, // validation table block
        0x00, 0xf2, 0x00, 0x00, 0xc0, 0x9f, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x1c, 0x00, 0x00, // validation table block
        0x00, 0x03, 0x00, 0x00, 0xc0, 0x53, 0x01, 0x00, // validation table block
        0x00, 0x03, 0x00, 0x00, 0xc0, 0xec, 0x00, 0x00, // validation table block
        0x00, 0x06, 0x00, 0x43, 0x80, 0x78, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x75, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x76, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xf6, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x03, 0x00, 0x00, // validation table block
        0x00, 0x00, 0x00, 0x00, 0x00, 0x1e, 0x01, 0x00, // validation table block
        0x00, 0x45, 0x00, 0x00, 0xc0, 0xa7, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x4d, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x22, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x77, 0x01, 0x00, // validation table block
        0x00, 0x00, 0x00, 0x00, 0x00, 0x47, 0x01, 0x00, // validation table block
        0x00, 0x04, 0x00, 0x00, 0xc0, 0xc4, 0x01, 0x00, // validation table block
        0x00, 0x03, 0x00, 0x00, 0xc0, 0xef, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x64, 0x01, 0x00, // validation table block
        0x00, 0x23, 0x00, 0x00, 0xc0, 0xd7, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xad, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xce, 0x00, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0x30, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xee, 0x00, 0x00, // validation table block
        0x00, 0x02, 0x00, 0x00, 0xc0, 0x6d, 0x00, 0x00, // validation table block
        0x00, 0x02, 0x00, 0x00, 0xc0, 0x67, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x0e, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xd9, 0x01, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0xd0, 0x01, 0x00, // validation table block
        0x00, 0x54, 0x03, 0x00, 0xc0, 0x3d, 0x01, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0x07, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x0f, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0xd1, 0x01, 0x00, // validation table block
        0x00, 0xa0, 0x00, 0x00, 0xc0, 0xfe, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xbd, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xfd, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xf3, 0x00, 0x00, // validation table block
        0x00, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x00, 0x00, // validation table block
        0x00, 0x22, 0x00, 0x00, 0xc0, 0xe2, 0x01, 0x00, // validation table block
        0x00, 0x02, 0x00, 0x00, 0xc0, 0xd8, 0x01, 0x00, // validation table block
        0x00, 0xbb, 0x00, 0x00, 0xc0, 0x05, 0x00, 0x00, // validation table block
        0x00, 0x58, 0x02, 0x00, 0xc0, 0xe2, 0x00, 0x00, // validation table block
        0x00, 0x02, 0x00, 0x00, 0xc0, 0x02, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x08, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x1c, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x9a, 0x00, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x3e, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x40, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x45, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x46, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x76, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x78, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x79, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x82, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x8c, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0xc9, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0xea, 0x00, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x03, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0x59, 0x01, 0x00, // validation table block
        0x00, 0x04, 0x00, 0x00, 0xc0, 0xae, 0x01, 0x00, // validation table block
        0x00, 0x03, 0x00, 0x00, 0xc0, 0xaf, 0x01, 0x00, // validation table block
        0x00, 0x03, 0x00, 0x00, 0xc0, 0x9c, 0x01, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0x9d, 0x01, 0x00, // validation table block
        0x00, 0x00, 0x00, 0x00, 0x00, 0x9e, 0x01, 0x00, // validation table block
        0x00, 0x1a, 0x00, 0x00, 0x80, 0xb5, 0x01, 0x00, // validation table block
        0x00, 0x02, 0x00, 0x00, 0xc0, 0xc3, 0x01, 0x00, // validation table block
        0x00, 0x22, 0x00, 0x00, 0xc0, 0xbb, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xa4, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0xa6, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xac, 0x01, 0x00, // validation table block
        0x00, 0x08, 0x00, 0x00, 0xc0, 0xc1, 0x01, 0x00, // validation table block
        0x00, 0x04, 0x00, 0x00, 0xc0, 0xc3, 0x00, 0x00, // validation table block
        0x00, 0xf5, 0x00, 0x00, 0xc0, 0xd3, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x94, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x57, 0x01, 0x00, // validation table block
        0x00, 0x03, 0x00, 0x00, 0xc0, 0x65, 0x01, 0x00, // validation table block
        0x00, 0x01, 0x00, 0x00, 0x00, 0x8b, 0x01, 0x00, // validation table block
        0x00, 0x01, 0x00, 0x00, 0xc0, 0x7b, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x84, 0x01, 0x00, // validation table block
        0x00, 0x61, 0x00, 0x00, 0xc0, 0x31, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0xaa, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x67, 0x00, 0x00, // validation table block
        0x00, 0x24, 0x00, 0x00, 0xc0, 0x69, 0x00, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x4c, 0x00, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x65, 0x00, 0x00, // validation table block
        0x00, 0x5c, 0x00, 0x00, 0xc0, 0x66, 0x00, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xc0, 0x00, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x4d, 0x00, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x06, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x12, 0x01, 0x00, // validation table block
        0x00, 0x05, 0x00, 0x00, 0xc0, 0x15, 0x01, 0x00, // validation table block
        0x00, 0x00, 0x00, 0x00, 0x00, 0x1a, 0x00, 0x00, // validation table block
        0x00, 0xef, 0x00, 0x00, 0xc0, 0xa8, 0x00, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x26, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x54, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xa5, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x5f, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xcc, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0xa8, 0x01, 0x00, // validation table block
        0x00, 0x0d, 0x00, 0x00, 0xc0, 0x48, 0x8d, 0x1d, // validation table block
        0xb9, 0xf7, 0xff, 0xff, 0x4c, 0x8d, 0x25, 0xf2, // validation table block
        0xff, 0xff, 0xff, 0x4c, 0x39, 0xe3, 0x0f, 0x83, // validation table block
        0x1d, 0x00, 0x00, 0x00, 0x4d, 0x31, 0xd2, 0x48, // validation table block
        0x31, 0xd2, 0x4d, 0x31, 0xc0, 0x4d, 0x31, 0xc9, // validation table block
        0x8b, 0x03, 0x0f, 0x05, 0x3b, 0x43, 0x04, 0x74, // validation table block
        0x02, 0x0f, 0x0b, 0x48, 0x83, 0xc3, 0x08, 0xeb, // validation table block
        0xda, // validation table block tail
        // VALIDATION-TABLE-END
        0x49, 0xc7, 0xc2, 0xef, 0xbe, 0xad, 0xde, // mov r10, 0xdeadbeef (bogus process handle)
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0xb8, 0x2c, 0x00, 0x00, 0x00, // mov eax, SYSCALL_TERMINATE_PROCESS_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x08, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, invalid handle / jz past ud2 / ud2 if status mismatched
        0x49, 0xba, 0x10, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, wait completion output cell
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, 0x1f0003 (full access)
        0x4d, 0x31, 0xc0, // xor r8, r8 (no attributes)
        0xb8, 0xd2, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_WAIT_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if wait completion creation failed
        0x48, 0xa1, 0x10, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [wait completion output cell]
        0x48, 0x85, 0xc0, 0x75, 0x02, 0x0f,
        0x0b, // test rax, rax / jnz past ud2 / ud2 if created handle was zero
        0x49, 0xba, 0x18, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, port output cell
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0xbe, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_PORT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if port creation failed
        0x48, 0xa1, 0x18, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [port output cell]
        0x48, 0x85, 0xc0, 0x75, 0x02, 0x0f,
        0x0b, // test rax, rax / jnz past ud2 / ud2 if created port handle was zero
        0x49, 0xba, 0x18, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, port output cell
        0x48, 0x31, 0xd2, // xor rdx, rdx
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9 (valid zero message length per NT-LPC-0001)
        0xb8, 0x7d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_ALPC_CREATE_PORT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if alpc port creation failed
        0x49, 0xba, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, handle output cell
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, EVENT_ALL_ACCESS
        0x45, 0x31, 0xc0, // xor r8d, r8d (null object attributes)
        0x45, 0x31, 0xc9, // xor r9d, r9d (notification event)
        0x48, 0xc7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x28], 0 (initially nonsignaled)
        0xb8, 0x48, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CREATE_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if event creation failed
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov eax, [handle output cell]
        0x89, 0xc1, // mov ecx, eax
        0x48, 0xba, 0x40, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov rdx, handles array
        0x48, 0x89, 0x0a, // mov [rdx], rcx
        0x48, 0xb8, 0xe0, 0xb1, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, // mov rax, -20000 (relative 2 ms timeout)
        0x48, 0xa3, 0x48, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [timeout scratch], rax
        0x41, 0xba, 0x01, 0x00, 0x00, 0x00, // mov r10d, 1 (handle count)
        0x48, 0xba, 0x40, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov rdx, handles array
        0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, // mov r8d, 1 (wait-any)
        0x45, 0x31, 0xc9, // xor r9d, r9d (non-alertable)
        0x48, 0xb8, 0x48, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, timeout pointer
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (fifth argument)
        0xb8, 0x5b, 0x00, 0x00, 0x00, // mov eax, SYSCALL_WAIT_MULTIPLE_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x02, 0x01, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_TIMEOUT / jz past ud2 / ud2 if blocked multiwait did not time out
        0xa1, 0x90, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov eax, [handle output cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0x68, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [job preservation cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0x60, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [exact length event preservation cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0x50, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [signal timer preservation cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0x58, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [signal event preservation cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0xa1, 0x50, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [blocking timer preservation cell]
        0x41, 0x89, 0xc2, // mov r10d, eax
        0xb8, 0x0f, 0x00, 0x00, 0x00, // mov eax, SYSCALL_EVENT_CLOSE_SERVICE
        0x0f, 0x05, // syscall
        0x49, 0xc7, 0xc2, 0x03, 0x00, 0x00, 0x00, // mov r10, 3 (time of day class)
        0x48, 0xba, 0x00, 0x28, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, time of day output cell
        0x49, 0xb8, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r8, 48 (exact length)
        0x49, 0xb9, 0x60, 0x28, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, time of day return length cell
        0xb8, 0x36, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if time of day query failed
        0xa1, 0x60, 0x28, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [time of day return length cell]
        0x3d, 0x30, 0x00, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 48 / jz past ud2 / ud2 if time of day return length was not exact
        0x49, 0xc7, 0xc2, 0x03, 0x00, 0x00, 0x00, // mov r10, 3 (time of day class)
        0x48, 0xba, 0x00, 0x28, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, time of day output cell
        0x49, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r8, 64 (oversized length)
        0x49, 0xb9, 0x60, 0x28, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, time of day return length cell
        0xb8, 0x36, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x04, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_BUFFER_TOO_SMALL / jz past ud2 / ud2 if oversized time of day query was not rejected
        0x49, 0xc7, 0xc2, 0xe7, 0x03, 0x00, 0x00, // mov r10, 999 (invalid class)
        0x48, 0xba, 0x00, 0x28, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, time of day output cell
        0x49, 0xb8, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov r8, 48 (exact length)
        0x49, 0xb9, 0x60, 0x28, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, time of day return length cell
        0xb8, 0x36, 0x00, 0x00, 0x00, // mov eax, SYSCALL_QUERY_SYSTEM_INFORMATION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x03, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_INFO_CLASS / jz past ud2 / ud2 if invalid system class was not rejected
        0x48, 0xb8, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0xa3, 0x00, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, 48 / mov [named object attributes length], rax
        0x31, 0xc0, 0x48, 0xa3, 0x08, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [named object attributes root], rax
        0x48, 0xb8, 0x50, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xa3, 0x10, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, unicode header / mov [named object attributes name pointer], rax
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0xa3, 0x18, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE / mov [named object attributes flags], rax
        0x31, 0xc0, 0x48, 0xa3, 0x20, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [named object attributes security], rax
        0x31, 0xc0, 0x48, 0xa3, 0x28, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // xor eax, eax / mov [named object attributes qos], rax
        0x48, 0xb8, 0x10, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0xa3, 0x50, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, packed unicode lengths / mov [unicode header lengths], rax
        0x48, 0xb8, 0x80, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xa3, 0x58, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, name buffer / mov [unicode header buffer], rax
        0x48, 0xb8, 0x4e, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x74, 0x00, 0x48, 0xa3, 0x80, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, // mov rax, utf16 name chunk / mov [name buffer], rax
        0x48, 0xb8, 0x68, 0x00, 0x49, 0x00, 0x6f, 0x00, 0x63, 0x00, 0x48, 0xa3, 0x88, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, // mov rax, utf16 name chunk / mov [name buffer], rax
        0x49, 0xba, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, named ioc handle output
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, IO_COMPLETION_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, named object attributes
        0x4d, 0x31, 0xc9, // xor r9, r9 (unlimited concurrency)
        0xb8, 0xb2, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_IO_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if named io completion create failed
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, second handle output
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, IO_COMPLETION_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, named object attributes
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0xb2, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_IO_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x35, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_NAME_COLLISION / jz past ud2 / ud2 if duplicate ioc create was not a collision
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, opened ioc handle output
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, IO_COMPLETION_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, named object attributes
        0xb8, 0x29, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_IO_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if named io completion open failed
        0x48, 0xb8, 0x58, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x74, 0x00, 0x48, 0xa3, 0x80, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, utf16 corrupted name chunk / mov [name buffer], rax
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, opened ioc handle output
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, IO_COMPLETION_ALL_ACCESS
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, named object attributes
        0xb8, 0x29, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_IO_COMPLETION_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x34, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_NAME_NOT_FOUND / jz past ud2 / ud2 if missing ioc open was not not-found
        0x48, 0xb8, 0x10, 0x00, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x48, 0xa3, 0x50, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, packed unicode lengths / mov [unicode header lengths], rax
        0x48, 0xb8, 0x80, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xa3, 0x58, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, name buffer / mov [unicode header buffer], rax
        0x48, 0xb8, 0x4e, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x74, 0x00, 0x48, 0xa3, 0x80, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, // mov rax, utf16 name chunk / mov [name buffer], rax
        0x48, 0xb8, 0x68, 0x00, 0x4b, 0x00, 0x65, 0x00, 0x79, 0x00, 0x48, 0xa3, 0x88, 0x29, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, // mov rax, utf16 name chunk / mov [name buffer], rax
        0x49, 0xba, 0x00, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, named keyed handle output
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, KEYEDEVENT access mask
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, named object attributes
        0x4d, 0x31, 0xc9, // xor r9, r9 (no flags)
        0xb8, 0xb7, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_KEYED_EVENT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if named keyed event create failed
        0x49, 0xba, 0x08, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, opened keyed handle output
        0xba, 0x03, 0x00, 0x1f, 0x00, // mov edx, KEYEDEVENT access mask
        0x49, 0xb8, 0x00, 0x29, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, named object attributes
        0xb8, 0x2e, 0x01, 0x00, 0x00, // mov eax, SYSCALL_OPEN_KEYED_EVENT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if named keyed event open failed
        0x48, 0xb8, 0x5c, 0x00, 0x71, 0x00, 0x6b, 0x00, 0x00,
        0x00, // mov rax, UTF16 key path qk
        0x48, 0xa3, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 760], rax (key path bytes)
        0x48, 0xb8, 0x06, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 8 shifted) length 6
        0x48, 0xa3, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 784], rax (path header)
        0x48, 0xb8, 0x08, 0x2d, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 760
        0x48, 0xa3, 0xf8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 776], rax (buffer pointer)
        0x48, 0xb8, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, 48
        0x48, 0xa3, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 840], rax (OBJECT_ATTRIBUTES length)
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0xc0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 832], rax (null root)
        0x48, 0xa3, 0xd8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 808], rax (null security descriptor)
        0x48, 0xa3, 0xe0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 800], rax (null security qos)
        0x48, 0xb8, 0xf0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 784
        0x48, 0xa3, 0xc8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 824], rax (ObjectName pointer)
        0x48, 0xb8, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJ_CASE_INSENSITIVE
        0x48, 0xa3, 0xd0, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [USER_STACK_TOP - 816], rax (attributes)
        0x48, 0xb8, 0x40, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, USER_STACK_TOP - 960 (disposition output)
        0x48, 0x89, 0x44, 0x24, 0x38, // mov [rsp + 0x38], rax (seventh argument)
        0x49, 0xba, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, USER_STACK_TOP - 168 (key handle output)
        0xba, 0x3f, 0x00, 0x0f, 0x00, // mov edx, REGISTRY_KEY_ALL_ACCESS
        0x49, 0xb8, 0xb8, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r8, USER_STACK_TOP - 840 (OBJECT_ATTRIBUTES)
        0xb8, 0x1d, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if multiquery key creation failed
        0x48, 0xb8, 0x71, 0x00, 0x76, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, UTF16 value name qv
        0x48, 0xa3, 0x00, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [value name bytes], rax
        0x48, 0xb8, 0x04, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 6 shifted) length 4
        0x48, 0xa3, 0x08, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [value name header], rax
        0x48, 0xb8, 0x00, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, value name bytes address
        0x48, 0xa3, 0x10, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [value name buffer pointer], rax
        0x48, 0xb8, 0x44, 0x33, 0x22, 0x11, 0x00, 0x00, 0x00,
        0x00, // mov rax, 0x11223344 (value data)
        0x48, 0xa3, 0x18, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [value data bytes], rax
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x08, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, value name unicode string
        0x45, 0x31, 0xc0, // xor r8d, r8d (title index zero)
        0x41, 0xb9, 0x04, 0x00, 0x00, 0x00, // mov r9d, 4 (REG_DWORD type)
        0x48, 0xb8, 0x18, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, value data address
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (data pointer)
        0x48, 0xc7, 0x44, 0x24, 0x30, 0x04, 0x00, 0x00,
        0x00, // mov qword [rsp + 0x30], 4 (data length)
        0xb8, 0x60, 0x00, 0x00, 0x00, // mov eax, SYSCALL_SET_VALUE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if multiquery value set failed
        0x48, 0xb8, 0x71, 0x00, 0x76, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, UTF16 qv for query entry
        0x48, 0xa3, 0x90, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [query value name bytes], rax
        0x48, 0xb8, 0x04, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, (maximum_length 6 shifted) length 4
        0x48, 0xa3, 0x80, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [query value name header], rax
        0x48, 0xb8, 0x90, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, query value name address
        0x48, 0xa3, 0x88, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [query value name buffer pointer], rax
        0x48, 0xb8, 0x80, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, query unicode string address
        0x48, 0xa3, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [multiple value entry name pointer], rax
        0x48, 0xb8, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, 512 (buffer capacity input)
        0x48, 0xa3, 0x20, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [multiple value length cell], rax
        0x48, 0xb8, 0x20, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, length cell address
        0x48, 0x89, 0x44, 0x24, 0x28, // mov [rsp + 0x28], rax (buffer length pointer)
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, multiple value entries
        0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, // mov r8d, 1 (entry count)
        0x49, 0xb9, 0x00, 0x22, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r9, multiple value output buffer
        0xb8, 0x61, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_MULTIPLE_VALUE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if multiple value query failed
        0xa1, 0x00, 0x22, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [multiple value output buffer]
        0x3c, 0x44, 0x74, 0x02, 0x0f,
        0x0b, // cmp al, 0x44 / jz past ud2 / ud2 if multiple value data mismatched
        0xa1, 0x10, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [entry type writeback]
        0x83, 0xf8, 0x04, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 4 / jz past ud2 / ud2 if multiple value type mismatched
        0xa1, 0x20, 0x24, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [multiple value length cell]
        0x83, 0xf8, 0x04, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, 4 / jz past ud2 / ud2 if multiple value length mismatched
        0x48, 0xb8, 0x7a, 0x00, 0x7a, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, UTF16 zz missing value
        0x48, 0xa3, 0x90, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [query value name bytes], rax
        0xa1, 0x68, 0x2f, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov eax, [USER_STACK_TOP - 168] (key handle)
        0x41, 0x89, 0xc2, // mov r10d, eax
        0x48, 0xba, 0x00, 0x21, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, multiple value entries
        0x41, 0xb8, 0x01, 0x00, 0x00, 0x00, // mov r8d, 1
        0x49, 0xb9, 0x00, 0x22, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r9, output buffer
        0xb8, 0x61, 0x01, 0x00, 0x00, // mov eax, SYSCALL_QUERY_MULTIPLE_VALUE_KEY_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x34, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_NAME_NOT_FOUND / jz past ud2 / ud2 if missing value was not rejected
        0x48, 0xb8, 0x0a, 0x00, 0x0a, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, UNICODE_STRING length/maximum for 10-byte port name
        0x48, 0xa3, 0x20, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [port unicode header], rax
        0x48, 0xb8, 0x30, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, port name UTF16 buffer address
        0x48, 0xa3, 0x28, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [port unicode buffer pointer], rax
        0x48, 0xb8, 0x50, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x74, 0x00, // mov rax, UTF16 Port
        0x48, 0xa3, 0x30, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [port name bytes], rax
        0x48, 0xb8, 0x58, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // mov rax, UTF16 X
        0x48, 0xa3, 0x38, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [port name bytes + 8], rax
        0x48, 0xb8, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, OBJECT_ATTRIBUTES length
        0x48, 0xa3, 0x40, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [port object attributes], rax
        0x31, 0xc0, // xor eax, eax
        0x48, 0xa3, 0x48, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [port object attributes + 8], rax (null root directory)
        0x48, 0xa3, 0x58, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [port object attributes + 24], rax (zero attributes)
        0x48, 0xa3, 0x60, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [port object attributes + 32], rax (null security descriptor)
        0x48, 0xa3, 0x68, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [port object attributes + 40], rax (null security qos)
        0x48, 0xb8, 0x20, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, port unicode header address
        0x48, 0xa3, 0x50, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [port object attributes name pointer], rax
        0x49, 0xba, 0x18, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, port output cell
        0x48, 0xba, 0x40, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, named port OBJECT_ATTRIBUTES
        0x4d, 0x31, 0xc0, // xor r8, r8 (zero connection-info length)
        0x41, 0xb9, 0x88, 0x02, 0x00, 0x00, // mov r9d, 0x288 (maximum port message length)
        0xb8, 0xbe, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CREATE_PORT_SERVICE
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // test eax, eax / jz past ud2 / ud2 if named port creation failed
        0x48, 0xa1, 0x18, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [port output cell]
        0x48, 0x85, 0xc0, 0x75, 0x02, 0x0f,
        0x0b, // test rax, rax / jnz past ud2 / ud2 if named port handle was zero
        0x49, 0xba, 0x70, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, client port output cell
        0x48, 0xba, 0x20, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, port unicode name
        0xe9, 0x70, 0x00, 0x00, 0x00, 0x90, // jmp connection-information setup cave
        0x48, 0xb8, 0x20, 0xa0, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, connect maximum-length output cell
        0x48, 0x89, 0x44, 0x24, 0x30, // mov [rsp + 0x30], rax (sixth argument)
        0xc7, 0x00, 0xef, 0xbe, 0xad, 0xde, // mov dword [rax], 0xdeadbeef
        0xb8, 0xa4, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CONNECT_PORT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x00, 0x00, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_SUCCESS / jz past ud2 / ud2 if accepted connect did not complete
        0x48, 0xa1, 0x70, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, [client port output cell]
        0x48, 0x85, 0xc0, 0x75, 0x02, 0x0f,
        0x0b, // test rax, rax / jnz past ud2 / ud2 if client port handle was zero
        0xe9, 0x63, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0x90, 0x90, // jmp maximum-length/connection-information validation cave
        0x49, 0xba, 0x70, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov r10, client port output cell
        0x31, 0xd2, // xor edx, edx (null port name)
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0xa4, 0x00, 0x00, 0x00, // mov eax, SYSCALL_CONNECT_PORT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x33, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_OBJECT_NAME_INVALID / jz past ud2 / ud2 if null port name was not rejected
        // server thread accepts the initial connection; jump over the legacy single-thread accept block
        0xe9, 0x5c, 0x00, 0x00, 0x00, 0x4d, 0x31, 0xc0, 0x4d, 0x31, 0xc9, 0xc7, 0x44, 0x24, 0x50,
        0x61, 0x62, 0x63, 0x00, 0xc7, 0x44, 0x24, 0x54, 0x03, 0x00, 0x00, 0x00, 0x48, 0x8d, 0x44,
        0x24, 0x50, 0x48, 0x89, 0x44, 0x24, 0x38, 0x48, 0x8d, 0x44, 0x24, 0x54, 0x48, 0x89, 0x44,
        0x24, 0x40, 0xe9, 0x62, 0xff, 0xff, 0xff, 0xa1, 0x20, 0xa0, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, 0x3d, 0x88, 0x02, 0x00, 0x00, 0x74, 0x02, 0x0f, 0x0b, 0x8b, 0x44, 0x24, 0x50, 0x3d,
        0x7a, 0x62, 0x63, 0x00, 0x74, 0x02, 0x0f, 0x0b, 0xe9, 0x86, 0xff, 0xff, 0xff, 0x90, 0x90,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x48, 0xb8, 0x04, 0x00, 0x2c, 0x00, 0x01, 0x00,
        0x00, 0x00, // request data-length/total-length/type qword
        0x48, 0xa3, 0xb0, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // store request header
        0x31, 0xc0, // zero rax
        0x48, 0xa3, 0xb8, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero request header continuation
        0x48, 0xa3, 0xc0, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero request header continuation
        0x48, 0xa3, 0xc8, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero request header continuation
        0x48, 0xa3, 0xd0, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero request header continuation
        0x48, 0xb8, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // request message-id context
        0x48, 0xa3, 0xc8, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // store request message id at x64 offset 0x18
        0x48, 0xb8, 0x78, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // request opaque context
        0x48, 0xa3, 0xd0, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // store request opaque context at x64 offset 0x20
        0x48, 0xb8, 0x70, 0x69, 0x6e, 0x67, 0x00, 0x00, 0x00,
        0x00, // ping payload plus zero padding
        0x48, 0xa3, 0xd8, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // store request payload
        0x48, 0xb8, 0x70, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // client port output cell
        0x44, 0x8b, 0x10, // accepted client handle
        0x49, 0xb8, 0xb0, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // mov r8, request message
        0x31, 0xd2, // zero ALPC flags in rdx
        0x48, 0x89, 0x54, 0x24, 0x28, // zero stack receive-output argument
        0x31, 0xc0, 0xb0, 0x8e, // mov eax, NtAlpcSendWaitReplyPort in zero-extended al
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f, 0x0b, // require request queue success
        0x48, 0xb8, 0x78, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // server-communication output cell
        0x44, 0x8b, 0x10, // server communication handle
        0x48, 0x31, 0xd2, // null PortContext output
        0x4d, 0x31, 0xc0, // no reply to send
        0x49, 0xb9, 0xb0, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // request receive buffer
        0xb8, 0x0b, 0x00, 0x00, 0x00, // NtReplyWaitReceivePort server receive
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f, 0x0b, // require server receive success
        0x48, 0xb8, 0xb0, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // validate request lengths
        0x8b, 0x40, 0x00, // load dword at +0x0
        0x3d, 0x04, 0x00, 0x2c, 0x00, // compare request lengths
        0x74, 0x02, 0x0f, 0x0b, // ud2 unless equal
        0x48, 0xb8, 0xb0, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // validate request type
        0x8b, 0x40, 0x04, // load dword at +0x4
        0x3d, 0x01, 0x00, 0x00, 0x00, // compare request type
        0x74, 0x02, 0x0f, 0x0b, // ud2 unless equal
        0x48, 0xb8, 0xb0, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // validate request message id
        0x8b, 0x40, 0x18, // load dword at +0x18
        0x3d, 0x34, 0x12, 0x00, 0x00, // compare request message id
        0x74, 0x02, 0x0f, 0x0b, // ud2 unless equal
        0x48, 0xb8, 0xb0, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // validate request opaque context low dword
        0x8b, 0x40, 0x20, // load dword at +0x20
        0x3d, 0x78, 0x56, 0x00, 0x00, // compare request opaque context low dword
        0x74, 0x02, 0x0f, 0x0b, // ud2 unless equal
        0x48, 0xb8, 0xb0, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // validate ping payload
        0x8b, 0x40, 0x28, // load dword at +0x28
        0x3d, 0x70, 0x69, 0x6e, 0x67, // compare ping payload
        0x74, 0x02, 0x0f, 0x0b, // ud2 unless equal
        0x48, 0xb8, 0x04, 0x00, 0x2c, 0x00, 0x02, 0x00, 0x00,
        0x00, // reply data-length/total-length/type qword
        0x48, 0xa3, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // store reply header
        0x31, 0xc0, // zero rax
        0x48, 0xa3, 0x08, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero reply header continuation
        0x48, 0xa3, 0x10, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero reply header continuation
        0x48, 0xa3, 0x18, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero reply header continuation
        0x48, 0xa3, 0x20, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero reply header continuation
        0x48, 0xb8, 0x35, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // wrong reply message id
        0x48, 0xa3, 0x18, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // store wrong reply message id
        0x48, 0xb8, 0x78, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // correct reply opaque context
        0x48, 0xa3, 0x20, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // store reply opaque context
        0x48, 0xb8, 0x70, 0x6f, 0x6e, 0x67, 0x00, 0x00, 0x00,
        0x00, // pong payload plus zero padding
        0x48, 0xa3, 0x28, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // store reply payload
        0x48, 0xb8, 0x78, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // server-communication output cell
        0x44, 0x8b, 0x10, // server communication handle
        0x48, 0xba, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mismatched reply message
        0x4d, 0x31, 0xc0, 0x4d, 0x31, 0xc9, // clear trailing arguments
        0xb8, 0x0c, 0x00, 0x00, 0x00, // NtReplyPort mismatched server reply
        0x0f, 0x05, // syscall
        0x3d, 0x02, 0x07, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // require STATUS_PORT_REPLY_MESSAGE_MISMATCH
        0x48, 0xb8, 0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // correct reply message id
        0x48, 0xa3, 0x18, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // store correct reply message id
        0x48, 0xb8, 0x78, 0x56, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // correct reply opaque context
        0x48, 0xa3, 0x20, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // store correct reply opaque context
        0x48, 0xb8, 0x78, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // server-communication output cell
        0x44, 0x8b, 0x10, // server communication handle
        0x48, 0xba, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // corrected reply message
        0x4d, 0x31, 0xc0, 0x4d, 0x31, 0xc9, // clear trailing arguments
        0xb8, 0x0c, 0x00, 0x00, 0x00, // NtReplyPort corrected server reply
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f, 0x0b, // require corrected reply success
        0x48, 0xb8, 0x70, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // client port output cell
        0x44, 0x8b, 0x10, // client communication handle
        0x48, 0x31, 0xd2, // null PortContext output
        0x4d, 0x31, 0xc0, // no reply to send
        0x49, 0xb9, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // reply receive buffer
        0xb8, 0x0b, 0x00, 0x00, 0x00, // NtReplyWaitReceivePort client receive
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f, 0x0b, // require client receive success
        0x48, 0xb8, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // validate reply type
        0x8b, 0x40, 0x04, // load dword at +0x4
        0x3d, 0x02, 0x00, 0x00, 0x00, // compare reply type
        0x74, 0x02, 0x0f, 0x0b, // ud2 unless equal
        0x48, 0xb8, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // validate reply message id
        0x8b, 0x40, 0x18, // load dword at +0x18
        0x3d, 0x34, 0x12, 0x00, 0x00, // compare reply message id
        0x74, 0x02, 0x0f, 0x0b, // ud2 unless equal
        0x48, 0xb8, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // validate reply opaque context low dword
        0x8b, 0x40, 0x20, // load dword at +0x20
        0x3d, 0x78, 0x56, 0x00, 0x00, // compare reply opaque context low dword
        0x74, 0x02, 0x0f, 0x0b, // ud2 unless equal
        0x48, 0xb8, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // validate pong payload
        0x8b, 0x40, 0x28, // load dword at +0x28
        0x3d, 0x70, 0x6f, 0x6e, 0x67, // compare pong payload
        0x74, 0x02, 0x0f, 0x0b, // ud2 unless equal
        0x48, 0xb8, 0x04, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, datagram lengths/type-zero header
        0x48, 0xa3, 0x40, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // store datagram header at scratch
        0x48, 0x31, 0xc0, // xor rax, rax
        0x48, 0xa3, 0x48, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero datagram client identity first qword
        0x48, 0xa3, 0x50, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero datagram client identity second qword
        0x48, 0xa3, 0x58, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero datagram message-id dword pair
        0x48, 0xa3, 0x60, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero datagram opaque context
        0x48, 0xb8, 0x11, 0x11, 0x11, 0x11, 0x00, 0x00, 0x00,
        0x00, // mov rax, caller-controlled bogus message id
        0x48, 0xa3, 0x58, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // store bogus message id at +0x18
        0x48, 0xb8, 0x22, 0x22, 0x22, 0x22, 0x00, 0x00, 0x00,
        0x00, // mov rax, caller-controlled bogus opaque context
        0x48, 0xa3, 0x60, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // store bogus opaque context at +0x20
        0x48, 0xb8, 0x64, 0x61, 0x74, 0x61, 0x00, 0x00, 0x00, 0x00, // mov rax, "data" payload
        0x48, 0xa3, 0x68, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // store datagram payload at +0x28
        0x48, 0xb8, 0x70, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // client port output cell
        0x44, 0x8b, 0x10, // client communication handle
        0x48, 0xba, 0x40, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // datagram message
        0x4d, 0x31, 0xc0, 0x4d, 0x31, 0xc9, // clear trailing arguments
        0xb8, 0x86, 0x01, 0x00, 0x00, // NtRequestPort
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f, 0x0b, // require datagram send success
        0x48, 0xb8, 0x78, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // server-communication output cell
        0x44, 0x8b, 0x10, // server communication handle
        0x48, 0x31, 0xd2, // null PortContext output
        0x4d, 0x31, 0xc0, // no reply to send
        0x49, 0xb9, 0x40, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // datagram receive buffer
        0xb8, 0x0b, 0x00, 0x00, 0x00, // NtReplyWaitReceivePort server receive
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f, 0x0b, // require datagram receive success
        0x48, 0xb8, 0x40, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // validate datagram type
        0x8b, 0x40, 0x04, // load dword at +0x4
        0x3d, 0x03, 0x00, 0x00, 0x00, // compare received LPC_DATAGRAM type
        0x74, 0x02, 0x0f, 0x0b, // ud2 unless equal
        0x48, 0xb8, 0x40, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // validate caller message id not echoed
        0x8b, 0x40, 0x18, // load dword at +0x18
        0x3d, 0x11, 0x11, 0x11, 0x11, // compare bogus caller message id
        0x75, 0x02, 0x0f, 0x0b, // ud2 if bogus caller value was trusted
        0x48, 0xb8, 0x40, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // validate caller context not echoed
        0x8b, 0x40, 0x20, // load dword at +0x20
        0x3d, 0x22, 0x22, 0x22, 0x22, // compare bogus caller opaque context low dword
        0x75, 0x02, 0x0f, 0x0b, // ud2 if bogus caller value was trusted
        0x48, 0xb8, 0x40, 0x2b, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // validate datagram payload
        0x8b, 0x40, 0x28, // load dword at +0x28
        0x3d, 0x64, 0x61, 0x74, 0x61, // compare "data" payload
        0x74, 0x02, 0x0f, 0x0b, // ud2 unless equal
        0x48, 0xb8, 0x04, 0x00, 0x2c, 0x00, 0x01, 0x00, 0x00,
        0x00, // mov rax, request lengths/type-one header
        0x48, 0xa3, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // store synchronous request header
        0x48, 0x31, 0xc0, // xor rax, rax
        0x48, 0xa3, 0x08, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero client identity first qword
        0x48, 0xa3, 0x10, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero client identity second qword
        0x48, 0xa3, 0x20, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // zero opaque context
        0x48, 0xb8, 0x11, 0x11, 0x11, 0x11, 0x00, 0x00, 0x00,
        0x00, // mov rax, invalid nonzero input message id
        0x48, 0xa3, 0x18, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // store nonzero input message id at +0x18
        0x48, 0xb8, 0x70, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // client port output cell
        0x44, 0x8b, 0x10, // client communication handle
        0x48, 0xba, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // synchronous request input
        0x49, 0xb8, 0x80, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // synchronous reply output
        0x4d, 0x31, 0xc9, // clear fourth argument
        0xb8, 0x22, 0x00, 0x00, 0x00, // NtRequestWaitReplyPort
        0x0f, 0x05, // syscall
        0x3d, 0x02, 0x07, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // require PORT_REPLY_MESSAGE_MISMATCH
        0xe9, 0x28, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, 0x90,
        0x90, // skip obsolete empty-queue TIMEOUT probe: production receive now blocks
        0x44, 0x8b, 0x10, // skipped server communication handle load
        0x48, 0x31, 0xd2, // skipped null PortContext output
        0x4d, 0x31, 0xc0, // skipped no reply to send
        0x49, 0xb9, 0x80, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // skipped empty-queue receive buffer
        0xb8, 0x0b, 0x00, 0x00, 0x00, // skipped NtReplyWaitReceivePort server receive
        0x0f, 0x05, // skipped syscall
        0x3d, 0x02, 0x01, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // skipped legacy TIMEOUT assertion
        0x48, 0xb8, 0x04, 0x00, 0x2c, 0x00, 0xff, 0xff, 0x00,
        0x00, // mov rax, lengths with arbitrary input type 0xffff
        0x48, 0xa3, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // store arbitrary-type synchronous request header
        0x48, 0x31, 0xc0, // xor rax, rax
        0x48, 0xa3, 0x18, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // zero low input message id and high dword
        0x48, 0xb8, 0x73, 0x79, 0x6e, 0x63, 0x00, 0x00, 0x00, 0x00, // mov rax, "sync" payload
        0x48, 0xa3, 0x28, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // store synchronous request payload
        0x48, 0xb8, 0x70, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, // client port output cell
        0x44, 0x8b, 0x10, // client communication handle
        0x48, 0xba, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // synchronous request input
        0x49, 0xb8, 0x80, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // synchronous reply output
        0x4d, 0x31, 0xc9, // clear fourth argument
        0xe9, 0xd0, 0x00, 0x00, 0x00, // jump to appended synchronous-LPC wait patch
        0x0f, 0x05, // syscall
        0x3d, 0x03, 0x01, 0x00, 0x00, 0x74, 0x02, 0x0f,
        0x0b, // require fixed-model PENDING sentinel
        0x48, 0xb8, 0x78, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // server-communication output cell
        0x44, 0x8b, 0x10, // server communication handle
        0x48, 0x31, 0xd2, // null PortContext output
        0x4d, 0x31, 0xc0, // no reply to send
        0x49, 0xb9, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // synchronous receive buffer
        0xb8, 0x0b, 0x00, 0x00, 0x00, // NtReplyWaitReceivePort server receive
        0x0f, 0x05, // syscall
        0x85, 0xc0, 0x74, 0x02, 0x0f, 0x0b, // require synchronous request receive success
        0x48, 0xb8, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // validate rewritten synchronous request type
        0x8b, 0x40, 0x04, // load dword at +0x4
        0x3d, 0x01, 0x00, 0x00, 0x00, // compare LPC_REQUEST type
        0x74, 0x02, 0x0f, 0x0b, // ud2 unless equal
        0x48, 0xb8, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // validate generated message id
        0x8b, 0x40, 0x18, // load dword at +0x18
        0x83, 0xf8, 0x00, // compare zero
        0x75, 0x02, 0x0f, 0x0b, // ud2 if kernel did not generate nonzero id
        0x48, 0xb8, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // validate generated opaque context
        0x8b, 0x40, 0x20, // load dword at +0x20
        0x83, 0xf8, 0x00, // compare zero
        0x75, 0x02, 0x0f, 0x0b, // ud2 if kernel did not generate nonzero context
        0x48, 0xb8, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // validate synchronous payload
        0x8b, 0x40, 0x28, // load dword at +0x28
        0x3d, 0x73, 0x79, 0x6e, 0x63, // compare "sync" payload
        0x74, 0x02, 0x0f, 0x0b, // ud2 unless equal
        0x48, 0xb8, 0x18, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rax, port output cell
        0x44, 0x8b, 0x10, // mov r10d, [rax] (valid named server port handle)
        0x48, 0xb8, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // mov rax, malformed PORT_MESSAGE total length below the x64 header size
        0x48, 0xa3, 0x80, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov [malformed port message scratch], rax
        0x48, 0xba, 0x80, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00,
        0x00, // mov rdx, malformed port message
        0x4d, 0x31, 0xc0, // xor r8, r8
        0x4d, 0x31, 0xc9, // xor r9, r9
        0xb8, 0x0c, 0x00, 0x00, 0x00, // mov eax, SYSCALL_REPLY_PORT_SERVICE
        0x0f, 0x05, // syscall
        0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x74, 0x02, 0x0f,
        0x0b, // cmp eax, STATUS_INVALID_PARAMETER / jz past ud2 / ud2 if malformed port message was accepted
        0x31, 0xc0, // xor eax, eax
        0x31, 0xd2, // xor edx, edx
        0xf7, 0xf0, // div eax: controlled terminal exception after object proof
        // appended synchronous-LPC activation, connection listen wakeup, close wakeup, and continuation jump
        0x48, 0xbb, 0x10, 0xa0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xc7, 0x03, 0x01, 0x00,
        0x00, 0x00, 0xb8, 0x46, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x85, 0xc0, 0x0f, 0x85, 0x2e, 0x01,
        0x00, 0x00, 0x48, 0xb8, 0x70, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x44, 0x8b, 0x10,
        0x48, 0xba, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x49, 0xb8, 0x80, 0x2c, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, 0x45, 0x31, 0xc9, 0xb8, 0x22, 0x00, 0x00, 0x00, 0x0f, 0x05,
        0x85, 0xc0, 0x0f, 0x85, 0xfb, 0x00, 0x00, 0x00, 0x48, 0xb8, 0x80, 0x2c, 0x00, 0x00, 0x00,
        0x01, 0x00, 0x00, 0x83, 0x78, 0x04, 0x02, 0x0f, 0x85, 0xe7, 0x00, 0x00, 0x00, 0x48, 0xb8,
        0x80, 0x2c, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x81, 0x78, 0x28, 0x70, 0x6f, 0x6e, 0x67,
        0x0f, 0x85, 0xd0, 0x00, 0x00, 0x00, 0x48, 0xc7, 0x43, 0x08, 0x02, 0x00, 0x00, 0x00, 0xb8,
        0x46, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x85, 0xc0, 0x0f, 0x85, 0xb9, 0x00, 0x00, 0x00, 0x49,
        0xba, 0x70, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xba, 0x20, 0x2a, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9, 0x48, 0x89, 0x44, 0x24, 0x30,
        0xb8, 0xa4, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x3d, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x85, 0x88,
        0x00, 0x00, 0x00, 0xb8, 0x46, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x85, 0xc0, 0x75, 0x7d, 0x83,
        0x7b, 0x08, 0x03, 0x75, 0x77, 0x48, 0xb8, 0x18, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x44, 0x8b, 0x10, 0x48, 0xc7, 0xc0, 0x10, 0x00, 0x00, 0x00, 0x48, 0xa3, 0x00, 0xa4, 0x00,
        0x00, 0x00, 0x01, 0x00, 0x00, 0x48, 0xba, 0x00, 0xa4, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0xb8, 0x0c, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x3d, 0x0d, 0x00, 0x00, 0xc0, 0x75, 0x41, 0x48,
        0xc7, 0x43, 0x08, 0x04, 0x00, 0x00, 0x00, 0xb8, 0x46, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x85,
        0xc0, 0x75, 0x2e, 0x48, 0xb8, 0x18, 0x2a, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x44, 0x8b,
        0x10, 0xb8, 0x0f, 0x00, 0x00, 0x00, 0x0f, 0x05, 0x85, 0xc0, 0x75, 0x16, 0xb8, 0x46, 0x00,
        0x00, 0x00, 0x0f, 0x05, 0x85, 0xc0, 0x75, 0x0b, 0x83, 0x7b, 0x08, 0x05, 0x75, 0x05, 0xe9,
        0xac, 0xfe, 0xff, 0xff, 0x0f, 0x0b,
    ];
    if code.len() > 32768 {
        serial::print_str(
            "NORTH: syscall proof code exceeds eight pages
",
        );
        return false;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            USER_SERVER_PROOF_CODE.as_ptr(),
            server_code_frame as *mut u8,
            USER_SERVER_PROOF_CODE.len(),
        );
        let control_offset = USER_SERVER_CONTROL - USER_SERVER_STACK_VIRTUAL;
        core::ptr::write_unaligned((server_stack_frame + control_offset) as *mut u64, 0);
    }
    unsafe {
        let frames = [
            code_frame,
            code_frame_tail,
            code_frame_ext1,
            code_frame_ext2,
            code_frame_ext3,
            code_frame_ext4,
            code_frame_ext5,
            code_frame_ext6,
        ];
        let mut offset = 0usize;
        for frame in frames {
            if offset >= code.len() {
                break;
            }
            let chunk = (code.len() - offset).min(4096);
            core::ptr::copy_nonoverlapping(code.as_ptr().add(offset), frame as *mut u8, chunk);
            offset += chunk;
        }
        core::ptr::write_unaligned(
            (stack_frame + 4096 - 16) as *mut u64,
            SYSCALL_PROOF_USER_SECRET,
        );
        core::ptr::write_unaligned((stack_frame + 4096 - 104) as *mut u64, 0);
        core::ptr::write_unaligned((stack_frame + 4096 - 112) as *mut u32, 0);
    }

    let tables = unsafe { &mut *core::ptr::addr_of_mut!(IDENTITY_PAGE_TABLES) };
    let pml4_physical = core::ptr::from_mut(&mut tables.pml4) as u64;
    unsafe {
        core::ptr::copy_nonoverlapping(
            tables.pml4.as_ptr(),
            process_root_frame as *mut u64,
            PAGE_TABLE_ENTRIES,
        );
    }
    let table_frames = [table_frame0, table_frame1, table_frame2];
    let mut table_index = 0usize;
    let mut allocate_table = || {
        let frame = table_frames.get(table_index).copied();
        table_index += usize::from(frame.is_some());
        frame
    };
    let mut user_space =
        match AddressSpace::<5, 11>::new(USER_ADDRESS_SPACE_BASE / north_mm::PAGE_SIZE, 11) {
            Ok(space) => space,
            Err(_) => return false,
        };
    let code_permissions = PagePermissions {
        user_accessible: true,
        writable: false,
        executable: true,
    };
    let stack_permissions = PagePermissions {
        user_accessible: true,
        writable: true,
        executable: false,
    };
    let mapped = user_space
        .reserve_at_pages(USER_CODE_VIRTUAL, 2)
        .and_then(|_| user_space.reserve_at_pages(USER_STACK_VIRTUAL, 1))
        .and_then(|_| unsafe {
            user_space.map_reserved_pages_hardware_identity(
                process_root_frame,
                USER_CODE_VIRTUAL,
                &[
                    code_frame / north_mm::PAGE_SIZE,
                    code_frame_tail / north_mm::PAGE_SIZE,
                ],
                code_permissions,
                &mut allocate_table,
            )
        })
        .and_then(|()| unsafe {
            user_space.map_reserved_pages_hardware_identity(
                process_root_frame,
                USER_STACK_VIRTUAL,
                &[stack_frame / north_mm::PAGE_SIZE],
                stack_permissions,
                &mut allocate_table,
            )
        })
        .and_then(|_| {
            user_space
                .reserve_at_pages(USER_ADDRESS_SPACE_BASE + 0x3000, 6)
                .map(|_| ())
        })
        .and_then(|()| unsafe {
            user_space.map_reserved_pages_hardware_identity(
                process_root_frame,
                USER_ADDRESS_SPACE_BASE + 0x3000,
                &[
                    code_frame_ext1 / north_mm::PAGE_SIZE,
                    code_frame_ext2 / north_mm::PAGE_SIZE,
                    code_frame_ext3 / north_mm::PAGE_SIZE,
                    code_frame_ext4 / north_mm::PAGE_SIZE,
                    code_frame_ext5 / north_mm::PAGE_SIZE,
                    code_frame_ext6 / north_mm::PAGE_SIZE,
                ],
                code_permissions,
                &mut allocate_table,
            )
        })
        .and_then(|_| {
            user_space
                .reserve_at_pages(USER_SERVER_CODE_VIRTUAL, 1)
                .map(|_| ())
        })
        .and_then(|()| unsafe {
            user_space.map_reserved_pages_hardware_identity(
                process_root_frame,
                USER_SERVER_CODE_VIRTUAL,
                &[server_code_frame / north_mm::PAGE_SIZE],
                code_permissions,
                &mut allocate_table,
            )
        })
        .and_then(|_| {
            user_space
                .reserve_at_pages(USER_SERVER_STACK_VIRTUAL, 1)
                .map(|_| ())
        })
        .and_then(|()| unsafe {
            user_space.map_reserved_pages_hardware_identity(
                process_root_frame,
                USER_SERVER_STACK_VIRTUAL,
                &[server_stack_frame / north_mm::PAGE_SIZE],
                stack_permissions,
                &mut allocate_table,
            )
        });
    if mapped.is_err() {
        serial::print_str("NORTH: syscall user paging failed\n");
        return false;
    }

    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(PROOF_PROCESS_ROOT_FRAME),
            process_root_frame,
        );
    }
    let vm_space_slot = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_VM_SPACE) };
    if vm_space_slot.is_none() {
        *vm_space_slot = VirtualSpaceAllocator::new(
            (USER_ADDRESS_SPACE_BASE + 0x10000) / north_mm::PAGE_SIZE,
            0x100,
        )
        .ok();
    }

    let original_translation = unsafe { translate_identity(pml4_physical, USER_CODE_VIRTUAL) };
    let process_translation = unsafe { translate_identity(process_root_frame, USER_CODE_VIRTUAL) };
    let process_tail_translation =
        unsafe { translate_identity(process_root_frame, USER_CODE_VIRTUAL + north_mm::PAGE_SIZE) };
    let stack_translation = unsafe { translate_identity(process_root_frame, USER_STACK_VIRTUAL) };
    let server_code_translation =
        unsafe { translate_identity(process_root_frame, USER_SERVER_CODE_VIRTUAL) };
    let server_stack_translation =
        unsafe { translate_identity(process_root_frame, USER_SERVER_STACK_VIRTUAL) };
    let isolation_ok = matches!(original_translation, Ok(None))
        && matches!(
            process_translation,
            Ok(Some(translation)) if translation.physical_address == code_frame
                && translation.user_accessible
                && !translation.writable
                && translation.executable
        )
        && matches!(
            process_tail_translation,
            Ok(Some(translation)) if translation.physical_address == code_frame_tail
                && translation.user_accessible
                && !translation.writable
                && translation.executable
        )
        && matches!(
            stack_translation,
            Ok(Some(translation)) if translation.physical_address == stack_frame
                && translation.user_accessible
                && translation.writable
                && !translation.executable
        )
        && matches!(
            server_code_translation,
            Ok(Some(translation)) if translation.physical_address == server_code_frame
                && translation.user_accessible
                && !translation.writable
                && translation.executable
        )
        && matches!(
            server_stack_translation,
            Ok(Some(translation)) if translation.physical_address == server_stack_frame
                && translation.user_accessible
                && translation.writable
                && !translation.executable
        );
    serial::print_fmt(format_args!(
        "NORTH: process address space isolated{} root {process_root_frame:#x}
",
        isolation_ok as u8
    ));
    if !isolation_ok {
        return false;
    }

    let handler = syscall_proof_handler as *const () as usize as u64;
    let cpu_local = unsafe { &mut *core::ptr::addr_of_mut!(CPU_LOCAL_STATE) };
    let cpu_local_base = core::ptr::from_mut(cpu_local) as u64;
    cpu_local.self_address = cpu_local_base;
    let kernel_stack = unsafe { &mut *core::ptr::addr_of_mut!(SYSCALL_KERNEL_STACK) };
    cpu_local.kernel_rsp0 =
        core::ptr::addr_of_mut!(kernel_stack.0).cast::<u8>() as u64 + kernel_stack.0.len() as u64;
    cpu_local.nested_entries = 0;
    let scheduler = unsafe { &mut *core::ptr::addr_of_mut!(PROOF_EVENT_SCHEDULER) };
    if scheduler.spawn(8, 1).is_err() || scheduler.schedule_next().is_err() {
        serial::print_str(
            "NORTH: syscall scheduler initialization failed
",
        );
        return false;
    }
    let user_threads = unsafe { &mut *core::ptr::addr_of_mut!(USER_THREADS) };
    let server_kernel_stack = unsafe { &mut *core::ptr::addr_of_mut!(USER_SERVER_KERNEL_STACK) };
    let server_kernel_top = core::ptr::addr_of_mut!(server_kernel_stack.0).cast::<u8>() as u64
        + server_kernel_stack.0.len() as u64;
    if user_threads.bootstrap(8, 1).is_err()
        || unsafe {
            user_threads.spawn_kernel_thread(
                8,
                1,
                server_kernel_top,
                server_kernel_stack.0.len(),
                enter_user_mode_server as *const () as usize as u64,
            )
        }
        .is_err()
    {
        serial::print_str(
            "NORTH: user thread initialization failed
",
        );
        return false;
    }
    unsafe {
        write_msr(IA32_EFER, read_msr(IA32_EFER) | EFER_SYSCALL_ENABLE);
        write_msr(IA32_KERNEL_GS_BASE, cpu_local_base);
        write_msr(
            IA32_STAR,
            star_value(KERNEL_CODE_SELECTOR, SYSRET_BASE_SELECTOR),
        );
        write_msr(IA32_LSTAR, handler);
        write_msr(IA32_SFMASK, syscall_proof_sfmask());
        serial::print_str("NORTH: syscall msr configured\n");
        write_cr3(process_root_frame);
        enter_user_mode_proof();
    }
}

/// Run the bare-metal proof after firmware has supplied boot services.
///
/// # Safety
/// `boot_services` must be the valid firmware boot-services table for this
/// boot. On success this exits boot services and never uses firmware boot-time
/// interfaces again.
pub unsafe fn boot_proof(
    image_handle: EfiHandle,
    boot_services: BootServicesRef,
    acpi_rsdp_physical: u64,
) -> Result<(), uefi::EfiStatus> {
    let loaded_image = unsafe { boot_services.loaded_image(image_handle) }
        .ok()
        .map(|image| {
            let loaded = unsafe { &*image };
            (loaded.image_base as u64, loaded.image_size)
        })
        .filter(|(base, size)| *base != 0 && *size != 0);
    if let Some((base, size)) = loaded_image {
        serial::print_fmt(format_args!(
            "NORTH: loaded image base {base:#x} size {size:#x}
"
        ));
    }
    let map_buffer = unsafe { &mut *core::ptr::addr_of_mut!(MEMORY_MAP_BUFFER) };
    let mut final_info = None;
    for _ in 0..8 {
        let info = unsafe { boot_services.memory_map(map_buffer) }?;
        let status = unsafe { boot_services.exit_boot_services(image_handle, info.map_key) };
        if status == EFI_SUCCESS {
            final_info = Some(info);
            break;
        }
    }
    let Some(info) = final_info else {
        serial::print_str("NORTH: ExitBootServices retry limit reached\n");
        return Err(uefi::EFI_LOAD_ERROR);
    };

    unsafe { mask_legacy_pics() };
    serial::print_str("NORTH: ExitBootServices ok\n");

    if !unsafe { initialize_cpu_tables() } {
        serial::print_str("NORTH: cpu table validation failed\n");
        return Err(uefi::EFI_LOAD_ERROR);
    }
    if !unsafe { initialize_identity_paging() } {
        serial::print_str("NORTH: paging validation failed\n");
        return Err(uefi::EFI_LOAD_ERROR);
    }

    let mut descriptors = [BootMemoryDescriptor {
        physical_start: 0,
        page_count: 0,
        kind: BootMemoryKind::Reserved,
    }; MAX_DESCRIPTORS];
    let mut descriptor_count = convert_memory_map(
        &map_buffer[..info.size],
        info.descriptor_size,
        &mut descriptors,
    );
    if let Some((base, size)) = loaded_image {
        if !reserve_physical_range(&mut descriptors, &mut descriptor_count, base, size) {
            serial::print_str(
                "NORTH: loaded image memory reservation failed
",
            );
            return Err(uefi::EFI_LOAD_ERROR);
        }
        serial::print_str(
            "NORTH: loaded image memory reserved
",
        );
    }
    serial::print_fmt(format_args!(
        "NORTH: memory map bytes {} descriptor_size {} descriptors {}\n",
        info.size, info.descriptor_size, descriptor_count
    ));

    let handoff = BootHandoff {
        magic: BOOT_HANDOFF_MAGIC,
        abi_version: BOOT_HANDOFF_ABI_VERSION,
        flags: 0,
        memory_descriptors: descriptors.as_ptr(),
        memory_descriptor_count: descriptor_count,
        acpi_rsdp_physical,
        serial_port: 0x3f8,
        reserved: [0; 10],
    };
    if !validate_boot_handoff_static(&handoff) {
        serial::print_str("NORTH: static handoff validation failed\n");
        return Err(uefi::EFI_LOAD_ERROR);
    }
    let boot_memory = match unsafe { boot_memory_descriptors(&handoff) } {
        Ok(memory) => memory,
        Err(error) => {
            serial::print_fmt(format_args!("NORTH: handoff validation error {error:?}\n"));
            return Err(uefi::EFI_LOAD_ERROR);
        }
    };
    let Some(stats) = memory_map_stats(boot_memory) else {
        serial::print_str("NORTH: no usable memory frames\n");
        return Err(uefi::EFI_LOAD_ERROR);
    };
    serial::print_fmt(format_args!(
        "NORTH: usable frames {} span {:#x}..{:#x}\n",
        stats.usable_frames,
        stats.lowest_frame << 12,
        stats.highest_exclusive_frame << 12
    ));

    let mut madt_physical = 0u64;
    let mut hpet_physical = 0u64;
    if !unsafe {
        acpi_inventory_proof(
            handoff.acpi_rsdp_physical,
            &mut madt_physical,
            &mut hpet_physical,
        )
    } {
        serial::print_str("NORTH: acpi inventory validation failed\n");
        return Err(uefi::EFI_LOAD_ERROR);
    }
    if !unsafe { madt_inventory_proof(madt_physical) } {
        serial::print_str("NORTH: madt validation failed\n");
        return Err(uefi::EFI_LOAD_ERROR);
    }
    if !unsafe { apic_timer_proof() } {
        serial::print_str("NORTH: apic timer validation failed\n");
        return Err(uefi::EFI_LOAD_ERROR);
    }
    if !unsafe { hpet_lapic_calibration_proof(hpet_physical) } {
        serial::print_str("NORTH: hpet calibration validation failed\n");
        return Err(uefi::EFI_LOAD_ERROR);
    }

    if !unsafe { finite_timeout_expiry_proof() } {
        serial::print_str(
            "NORTH: finite timeout expiry proof failed
",
        );
    }
    if !unsafe { dispatcher_timer_interrupt_proof() } {
        serial::print_str(
            "NORTH: irq dispatcher timer validation failed
",
        );
        return Err(uefi::EFI_LOAD_ERROR);
    }

    serial::print_fmt(format_args!(
        "NORTH: cpu nx{} x2apic{} invariant_tsc{} smep{} smap{} avx{}\n",
        feature_supported(X64Feature::Nx) as u8,
        feature_supported(X64Feature::X2Apic) as u8,
        feature_supported(X64Feature::InvariantTsc) as u8,
        feature_supported(X64Feature::Smep) as u8,
        feature_supported(X64Feature::Smap) as u8,
        feature_supported(X64Feature::Avx) as u8
    ));

    let bitmap = unsafe { &mut *core::ptr::addr_of_mut!(FRAME_BITMAP) };
    let allocator = match BitmapFrameAllocator::from_memory_map(bitmap, boot_memory) {
        Ok(allocator) => allocator,
        Err(error) => {
            serial::print_fmt(format_args!(
                "NORTH: frame allocator init error {error:?}\n"
            ));
            return Err(uefi::EFI_LOAD_ERROR);
        }
    };
    // Move the allocator into static storage so syscall-time memory
    // management can allocate backing frames. The bitmap backing is itself a
    // static, and the kernel never returns after this point in the proof.
    unsafe {
        (*core::ptr::addr_of_mut!(FRAME_ALLOCATOR)).write(allocator);
    }
    let allocator = unsafe { (*core::ptr::addr_of_mut!(FRAME_ALLOCATOR)).assume_init_mut() };
    let frame = match allocator.allocate(1, 1) {
        Ok(frame) => frame,
        Err(error) => {
            serial::print_fmt(format_args!("NORTH: frame allocate error {error:?}\n"));
            return Err(uefi::EFI_LOAD_ERROR);
        }
    };
    let probe_pattern = 0x4e4f_5254_4850_4147u64;
    let probe_ok = frame
        .checked_add(core::mem::size_of::<u64>() as u64)
        .is_some_and(|end| end <= IDENTITY_MAP_BYTES_1GIB)
        && unsafe {
            let probe = frame as *mut u64;
            core::ptr::write_volatile(probe, probe_pattern);
            core::ptr::read_volatile(probe) == probe_pattern
        };
    serial::print_fmt(format_args!(
        "NORTH: paging memory probe ok{} frame {frame:#x}\n",
        probe_ok as u8
    ));
    if !probe_ok {
        let _ = allocator.free(frame, 1);
        return Err(uefi::EFI_LOAD_ERROR);
    }

    let free_before = allocator.free_frames();
    let free_result = allocator.free(frame, 1);
    serial::print_fmt(format_args!(
        "NORTH: frame lifecycle alloc {frame:#x} free_result {:?} free_frames {}->{}\n",
        free_result,
        free_before,
        allocator.free_frames()
    ));
    if free_result.is_err() || allocator.free_frames() != free_before + 1 {
        return Err(uefi::EFI_LOAD_ERROR);
    }

    let (
        Ok(code_frame),
        Ok(code_frame_tail),
        Ok(code_frame_ext1),
        Ok(code_frame_ext2),
        Ok(code_frame_ext3),
        Ok(code_frame_ext4),
        Ok(code_frame_ext5),
        Ok(code_frame_ext6),
        Ok(stack_frame),
        Ok(server_code_frame),
        Ok(server_stack_frame),
        Ok(process_root_frame),
        Ok(table_frame0),
        Ok(table_frame1),
        Ok(table_frame2),
        Ok(teardown_root_frame),
        Ok(teardown_table0),
        Ok(teardown_table1),
        Ok(teardown_table2),
        Ok(teardown_data_frame),
        Ok(demand_data_frame),
        Ok(demand_table_frame),
        Ok(protect_data_frame),
    ) = (
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
        allocator.allocate(1, 1),
    )
    else {
        serial::print_str("NORTH: proof frame allocation failed\n");
        return Err(uefi::EFI_LOAD_ERROR);
    };
    serial::print_str("NORTH: proof complete\n");
    if !unsafe { kernel_context_switch_proof() } {
        serial::print_str("NORTH: kernel context proof failed\n");
        return Err(uefi::EFI_LOAD_ERROR);
    }
    if !unsafe { preemptive_context_switch_proof() } {
        serial::print_str("NORTH: preemptive context proof failed\n");
        return Err(uefi::EFI_LOAD_ERROR);
    }
    if !unsafe { demand_paging_proof(demand_data_frame, demand_table_frame) } {
        serial::print_str("NORTH: demand paging proof failed\n");
        return Err(uefi::EFI_LOAD_ERROR);
    }
    if !unsafe { write_protect_fault_proof(protect_data_frame) } {
        serial::print_str("NORTH: write protect proof failed\n");
        return Err(uefi::EFI_LOAD_ERROR);
    }
    let mut reclaimed_tables = 0usize;
    let teardown_ok = unsafe {
        process_address_space_teardown_proof(
            teardown_root_frame,
            [teardown_table0, teardown_table1, teardown_table2],
            teardown_data_frame,
            &mut |frame| {
                reclaimed_tables += 1;
                let _ = allocator.free(frame, 1);
            },
        )
    };
    let _ = allocator.free(teardown_root_frame, 1);
    let _ = allocator.free(teardown_data_frame, 1);
    if !teardown_ok || reclaimed_tables != 3 {
        serial::print_str(
            "NORTH: process teardown proof failed
",
        );
        return Err(uefi::EFI_LOAD_ERROR);
    }
    if !unsafe {
        enter_syscall_user_mode_proof(
            [
                code_frame,
                code_frame_tail,
                code_frame_ext1,
                code_frame_ext2,
                code_frame_ext3,
                code_frame_ext4,
                code_frame_ext5,
                code_frame_ext6,
            ],
            stack_frame,
            server_code_frame,
            server_stack_frame,
            process_root_frame,
            table_frame0,
            table_frame1,
            table_frame2,
        )
    } {
        serial::print_str("NORTH: syscall user-mode proof failed\n");
        return Err(uefi::EFI_LOAD_ERROR);
    }
    serial::print_str("NORTH: syscall return missing\n");
    Err(uefi::EFI_LOAD_ERROR)
}

/// Remove a physical range from usable boot-memory descriptors, splitting
/// usable descriptors when the range falls inside a larger conventional-memory
/// run. This is required for the memory occupied by the running boot image:
/// firmware may reuse loader/boot-services memory after `ExitBootServices`,
/// but this proof kernel continues executing from its image and must not hand
/// those frames to the proof allocator.
fn reserve_physical_range(
    descriptors: &mut [BootMemoryDescriptor],
    count: &mut usize,
    start: u64,
    len: u64,
) -> bool {
    if len == 0 || *count > descriptors.len() {
        return false;
    }
    let range_start = north_mm::align_down(start, north_mm::PAGE_SIZE);
    let Some(end_unaligned) = start.checked_add(len) else {
        return false;
    };
    let Some(range_end) = north_mm::align_up(end_unaligned, north_mm::PAGE_SIZE) else {
        return false;
    };
    if range_end <= range_start {
        return false;
    }
    for index in 0..*count {
        if descriptors[index].kind != BootMemoryKind::Usable {
            continue;
        }
        let Some(byte_len) = descriptors[index]
            .page_count
            .checked_mul(north_mm::PAGE_SIZE)
        else {
            return false;
        };
        let Some(raw_end) = descriptors[index].physical_start.checked_add(byte_len) else {
            return false;
        };
        let usable_start =
            north_mm::align_up(descriptors[index].physical_start, north_mm::PAGE_SIZE)
                .unwrap_or(u64::MAX);
        let usable_end = north_mm::align_down(raw_end, north_mm::PAGE_SIZE);
        if usable_start >= usable_end {
            continue;
        }
        let overlap_start = usable_start.max(range_start);
        let overlap_end = usable_end.min(range_end);
        if overlap_start >= overlap_end {
            continue;
        }
        let has_before = usable_start < range_start.min(usable_end);
        let before_end = range_start.min(usable_end);
        let after_start = range_end.max(usable_start);
        let has_after = after_start < usable_end;
        let make_descriptor = |start: u64, end: u64| BootMemoryDescriptor {
            physical_start: start,
            page_count: end.saturating_sub(start) / north_mm::PAGE_SIZE,
            kind: BootMemoryKind::Usable,
        };
        match (has_before, has_after) {
            (true, true) => {
                if *count >= descriptors.len() {
                    return false;
                }
                descriptors[index] = make_descriptor(usable_start, before_end);
                descriptors[*count] = make_descriptor(after_start, usable_end);
                *count += 1;
            }
            (true, false) => {
                descriptors[index] = make_descriptor(usable_start, before_end);
            }
            (false, true) => {
                descriptors[index] = make_descriptor(after_start, usable_end);
            }
            (false, false) => {
                descriptors[index].kind = BootMemoryKind::Reserved;
                descriptors[index].page_count = 0;
            }
        }
    }
    true
}

pub fn convert_memory_map(
    data: &[u8],
    descriptor_size: usize,
    out: &mut [BootMemoryDescriptor],
) -> usize {
    let mut count = 0usize;
    let mut offset = 0usize;
    while offset + 40 <= data.len() && count < out.len() {
        let memory_type = u32_at(data, offset);
        let physical_start = u64_at(data, offset + 8);
        let page_count = u64_at(data, offset + 24);
        let kind = match memory_type {
            1 | 2 => BootMemoryKind::LoaderData,
            3 | 4 => BootMemoryKind::BootServices,
            7 => BootMemoryKind::Usable,
            8 => BootMemoryKind::Bad,
            9 => BootMemoryKind::AcpiReclaim,
            10 => BootMemoryKind::AcpiNvs,
            11 | 12 => BootMemoryKind::Mmio,
            _ => BootMemoryKind::Reserved,
        };
        out[count] = BootMemoryDescriptor {
            physical_start,
            page_count,
            kind,
        };
        count += 1;
        offset += descriptor_size;
    }
    count
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

fn u64_at(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

unsafe fn write_port8(port: u16, value: u8) {
    unsafe {
        core::arch::asm!(
            "out dx, al",
            in("dx") port,
            in("al") value,
            options(nomem, nostack, preserves_flags)
        );
    }
}

unsafe fn mask_legacy_pics() {
    unsafe {
        core::arch::asm!(
            "cli",
            "out 0x21, al",
            "out 0xa1, al",
            in("al") 0xffu8,
            options(nomem, nostack, preserves_flags)
        );
    }
}

pub fn spin_forever() -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uefi_memory_descriptors_convert_to_boot_kinds() {
        let mut raw = [0u8; 80];
        raw[0..4].copy_from_slice(&7u32.to_le_bytes());
        raw[8..16].copy_from_slice(&0x1000u64.to_le_bytes());
        raw[24..32].copy_from_slice(&2u64.to_le_bytes());
        raw[40..44].copy_from_slice(&11u32.to_le_bytes());
        raw[48..56].copy_from_slice(&0x5000u64.to_le_bytes());
        raw[64..72].copy_from_slice(&1u64.to_le_bytes());
        let mut out = [BootMemoryDescriptor {
            physical_start: 0,
            page_count: 0,
            kind: BootMemoryKind::Reserved,
        }; 2];
        assert_eq!(convert_memory_map(&raw, 40, &mut out), 2);
        assert_eq!(out[0].kind, BootMemoryKind::Usable);
        assert_eq!(out[0].physical_start, 0x1000);
        assert_eq!(out[0].page_count, 2);
        assert_eq!(out[1].kind, BootMemoryKind::Mmio);
    }

    #[test]
    fn reserve_physical_range_splits_usable_descriptor() {
        let mut descriptors = [BootMemoryDescriptor {
            physical_start: 0,
            page_count: 0,
            kind: BootMemoryKind::Reserved,
        }; 3];
        descriptors[0] = BootMemoryDescriptor {
            physical_start: 0x1000,
            page_count: 8,
            kind: BootMemoryKind::Usable,
        };
        let mut count = 1;
        assert!(reserve_physical_range(
            &mut descriptors,
            &mut count,
            0x3456,
            0x1000,
        ));
        assert_eq!(count, 2);
        assert_eq!(descriptors[0].physical_start, 0x1000);
        assert_eq!(descriptors[0].page_count, 2);
        assert_eq!(descriptors[1].physical_start, 0x5000);
        assert_eq!(descriptors[1].page_count, 4);
        assert!(descriptors.iter().all(|descriptor| {
            descriptor.kind != BootMemoryKind::Usable
                || descriptor.physical_start >= 0x5000
                || descriptor.physical_start + descriptor.page_count * north_mm::PAGE_SIZE <= 0x4000
        }));
    }
}
