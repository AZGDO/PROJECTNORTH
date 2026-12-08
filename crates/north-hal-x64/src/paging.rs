// SPDX-License-Identifier: MIT OR Apache-2.0
//! x86-64 paging primitives.
//!
//! These are architectural paging helpers, not yet the NT memory manager's
//! virtual-address-space or protection model.

pub const PAGE_TABLE_ENTRIES: usize = 512;
pub const PAGE_SIZE_4K: u64 = 1 << 12;
pub const PAGE_SIZE_2M: u64 = 2 * 1024 * 1024;
pub const IDENTITY_MAP_BYTES_1GIB: u64 = 1024 * 1024 * 1024;

pub const PAGE_PRESENT: u64 = 1 << 0;
pub const PAGE_WRITABLE: u64 = 1 << 1;
pub const PAGE_USER: u64 = 1 << 2;
pub const PAGE_WRITE_THROUGH: u64 = 1 << 3;
pub const PAGE_CACHE_DISABLE: u64 = 1 << 4;
pub const PAGE_ACCESSED: u64 = 1 << 5;
pub const PAGE_DIRTY: u64 = 1 << 6;
pub const PAGE_LARGE: u64 = 1 << 7;
pub const PAGE_GLOBAL: u64 = 1 << 8;
pub const PAGE_NO_EXECUTE: u64 = 1 << 63;

pub const PAGE_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;
pub const CR3_ADDRESS_MASK: u64 = 0x000f_ffff_ffff_f000;

pub type PageTable = [u64; PAGE_TABLE_ENTRIES];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PageTableLevel {
    Pml4,
    Pdpt,
    Pd,
    Pt,
}

/// Return the canonical form of the low 48 bits of an x86-64 virtual address.
#[must_use]
pub const fn canonical_address(address: u64) -> u64 {
    if address & (1 << 47) == 0 {
        address & 0x0000_ffff_ffff_ffff
    } else {
        address | 0xffff_0000_0000_0000
    }
}

#[must_use]
pub const fn is_canonical_address(address: u64) -> bool {
    canonical_address(address) == address
}

#[must_use]
pub const fn page_table_index(address: u64, level: PageTableLevel) -> usize {
    let shift = match level {
        PageTableLevel::Pml4 => 39,
        PageTableLevel::Pdpt => 30,
        PageTableLevel::Pd => 21,
        PageTableLevel::Pt => 12,
    };
    ((address >> shift) as usize) & (PAGE_TABLE_ENTRIES - 1)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PagingError {
    MisalignedTableAddress,
    MisalignedRange,
    RangeOverflow,
    RangeTooLarge,
    NonCanonicalAddress,
    MappingConflict,
    TableAllocationFailed,
}

const fn valid_table_address(address: u64) -> bool {
    address & !PAGE_ADDRESS_MASK == 0
}

/// Construct a top-level identity mapping using 2 MiB large pages.
///
/// The caller supplies the physical addresses at which `pdpt` and `pd` will be
/// visible when the constructed PML4 is loaded. In the current boot proof those
/// are identity addresses because firmware executes with identity mapping.
///
/// This initial proof table maps a contiguous range covered by one page
/// directory (at most 1 GiB); it is deliberately small and explicit rather
/// than a general memory-manager implementation.
pub fn initialize_identity_2m(
    pml4: &mut PageTable,
    pdpt: &mut PageTable,
    pd: &mut PageTable,
    pdpt_physical: u64,
    pd_physical: u64,
    physical_start: u64,
    byte_count: u64,
) -> Result<(), PagingError> {
    if !valid_table_address(pdpt_physical) || !valid_table_address(pd_physical) {
        return Err(PagingError::MisalignedTableAddress);
    }
    if physical_start % PAGE_SIZE_2M != 0 || byte_count % PAGE_SIZE_2M != 0 {
        return Err(PagingError::MisalignedRange);
    }
    let end = physical_start
        .checked_add(byte_count)
        .ok_or(PagingError::RangeOverflow)?;
    let first_page = physical_start / PAGE_SIZE_2M;
    let page_count = byte_count / PAGE_SIZE_2M;
    if byte_count == 0 || end > PAGE_SIZE_2M * PAGE_TABLE_ENTRIES as u64 || page_count > 512 {
        return Err(PagingError::RangeTooLarge);
    }
    if !valid_table_address(physical_start) && physical_start != 0 {
        return Err(PagingError::RangeOverflow);
    }

    pml4.fill(0);
    pdpt.fill(0);
    pd.fill(0);
    pml4[0] = pdpt_physical | PAGE_PRESENT | PAGE_WRITABLE;
    pdpt[0] = pd_physical | PAGE_PRESENT | PAGE_WRITABLE;
    for index in 0..page_count as usize {
        let physical = physical_start + index as u64 * PAGE_SIZE_2M;
        if physical & !PAGE_ADDRESS_MASK != 0 {
            return Err(PagingError::RangeOverflow);
        }
        pd[usize::try_from(first_page).map_err(|_| PagingError::RangeTooLarge)? + index] =
            physical | PAGE_PRESENT | PAGE_WRITABLE | PAGE_LARGE;
    }
    Ok(())
}

/// Construct one present/writable 2 MiB large-page entry.
pub fn large_page_entry_2m(physical_start: u64) -> Result<u64, PagingError> {
    if physical_start % PAGE_SIZE_2M != 0 {
        return Err(PagingError::MisalignedRange);
    }
    if !valid_table_address(physical_start) {
        return Err(PagingError::RangeOverflow);
    }
    Ok(physical_start | PAGE_PRESENT | PAGE_WRITABLE | PAGE_LARGE)
}

/// Construct one present/writable 4 KiB page or page-table reference.
pub fn small_page_entry(physical_start: u64, user_accessible: bool) -> Result<u64, PagingError> {
    if physical_start % PAGE_SIZE_4K != 0 {
        return Err(PagingError::MisalignedRange);
    }
    if !valid_table_address(physical_start) {
        return Err(PagingError::RangeOverflow);
    }
    let mut entry = physical_start | PAGE_PRESENT | PAGE_WRITABLE;
    if user_accessible {
        entry |= PAGE_USER;
    }
    Ok(entry)
}

/// Map one 4 KiB page through a four-level hierarchy whose table frames are
/// directly accessible at their physical addresses.
///
/// Missing intermediate tables are allocated as zeroed frames. When `user` is
/// true, the user bit is propagated through parent entries; this does not make
/// sibling leaf mappings user-accessible because x64 permissions are the
/// intersection of all levels.
///
/// # Safety
/// `root_physical`, every returned table frame, and `physical_address` must be
/// valid directly accessible memory for the current execution environment. In
/// production this means an appropriate physical-memory map, not identity-only
/// assumptions. Existing mappings must not be concurrently accessed.
pub unsafe fn map_small_page_identity<F>(
    root_physical: u64,
    virtual_address: u64,
    physical_address: u64,
    user: bool,
    allocate_table: &mut F,
) -> Result<(), PagingError>
where
    F: FnMut() -> Option<u64>,
{
    unsafe {
        map_small_page_identity_with_permissions(
            root_physical,
            virtual_address,
            physical_address,
            user,
            true,
            true,
            allocate_table,
        )
    }
}

/// Map one 4 KiB page with explicit leaf permissions. Parent table entries
/// remain writable because x64 write permission is the intersection of all
/// levels; the leaf controls the effective writability of this mapping.
///
/// # Safety
/// The requirements are the same as `map_small_page_identity`; no live alias
/// may depend on permissions broader than the leaf permissions being installed.
pub unsafe fn map_small_page_identity_with_permissions<F>(
    root_physical: u64,
    virtual_address: u64,
    physical_address: u64,
    user: bool,
    writable: bool,
    executable: bool,
    allocate_table: &mut F,
) -> Result<(), PagingError>
where
    F: FnMut() -> Option<u64>,
{
    if !is_canonical_address(virtual_address) {
        return Err(PagingError::NonCanonicalAddress);
    }
    if virtual_address % PAGE_SIZE_4K != 0 || physical_address % PAGE_SIZE_4K != 0 {
        return Err(PagingError::MisalignedRange);
    }
    if !valid_table_address(root_physical) || !valid_table_address(physical_address) {
        return Err(PagingError::MisalignedTableAddress);
    }

    let mut table_physical = root_physical;
    for level in [
        PageTableLevel::Pml4,
        PageTableLevel::Pdpt,
        PageTableLevel::Pd,
    ] {
        let index = page_table_index(virtual_address, level);
        let entry_pointer = unsafe { (table_physical as *mut u64).add(index) };
        let entry = unsafe { entry_pointer.read_volatile() };
        let next_table = if entry & PAGE_PRESENT == 0 {
            let Some(frame) = allocate_table() else {
                return Err(PagingError::TableAllocationFailed);
            };
            if !valid_table_address(frame) {
                return Err(PagingError::MisalignedTableAddress);
            }
            unsafe { core::ptr::write_bytes(frame as *mut u8, 0, PAGE_SIZE_4K as usize) };
            let reference = small_page_entry(frame, user)?;
            unsafe { entry_pointer.write_volatile(reference) };
            frame
        } else {
            if entry & PAGE_LARGE != 0 {
                return Err(PagingError::MappingConflict);
            }
            if user && entry & PAGE_USER == 0 {
                unsafe { entry_pointer.write_volatile(entry | PAGE_USER) };
            }
            entry & PAGE_ADDRESS_MASK
        };
        table_physical = next_table;
    }

    let leaf_index = page_table_index(virtual_address, PageTableLevel::Pt);
    let leaf_pointer = unsafe { (table_physical as *mut u64).add(leaf_index) };
    if unsafe { leaf_pointer.read_volatile() } & PAGE_PRESENT != 0 {
        return Err(PagingError::MappingConflict);
    }
    let mut leaf = small_page_entry(physical_address, user)?;
    if !writable {
        leaf &= !PAGE_WRITABLE;
    }
    if !executable {
        leaf |= PAGE_NO_EXECUTE;
    }
    unsafe { leaf_pointer.write_volatile(leaf) };
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Translation {
    pub physical_address: u64,
    pub page_size: u64,
    pub user_accessible: bool,
    pub writable: bool,
    pub executable: bool,
}

/// Translate a virtual address through a four-level hierarchy whose table
/// frames are directly accessible at their physical addresses.
///
/// Returns `Ok(None)` when any required entry is not present. Permission bits
/// are the architectural intersection across all paging levels.
///
/// # Safety
/// `root_physical` and every reachable table frame must be valid directly
/// accessible memory. The hierarchy must not be concurrently mutated.
pub unsafe fn translate_identity(
    root_physical: u64,
    virtual_address: u64,
) -> Result<Option<Translation>, PagingError> {
    if !is_canonical_address(virtual_address) {
        return Err(PagingError::NonCanonicalAddress);
    }
    if !valid_table_address(root_physical) {
        return Err(PagingError::MisalignedTableAddress);
    }

    let mut user_accessible = true;
    let mut writable = true;
    let mut executable = true;
    let mut table_physical = root_physical;
    for level in [
        PageTableLevel::Pml4,
        PageTableLevel::Pdpt,
        PageTableLevel::Pd,
    ] {
        let entry = unsafe {
            (table_physical as *const u64)
                .add(page_table_index(virtual_address, level))
                .read_volatile()
        };
        if entry & PAGE_PRESENT == 0 {
            return Ok(None);
        }
        user_accessible &= entry & PAGE_USER != 0;
        writable &= entry & PAGE_WRITABLE != 0;
        executable &= entry & PAGE_NO_EXECUTE == 0;
        if entry & PAGE_LARGE != 0 {
            let (page_size, offset_mask) = match level {
                PageTableLevel::Pdpt => (1u64 << 30, (1u64 << 30) - 1),
                PageTableLevel::Pd => (PAGE_SIZE_2M, PAGE_SIZE_2M - 1),
                _ => return Err(PagingError::MappingConflict),
            };
            let physical_base = entry & PAGE_ADDRESS_MASK & !offset_mask;
            return Ok(Some(Translation {
                physical_address: physical_base + (virtual_address & offset_mask),
                page_size,
                user_accessible,
                writable,
                executable,
            }));
        }
        table_physical = entry & PAGE_ADDRESS_MASK;
    }

    let leaf = unsafe {
        (table_physical as *const u64)
            .add(page_table_index(virtual_address, PageTableLevel::Pt))
            .read_volatile()
    };
    if leaf & PAGE_PRESENT == 0 {
        return Ok(None);
    }
    user_accessible &= leaf & PAGE_USER != 0;
    writable &= leaf & PAGE_WRITABLE != 0;
    executable &= leaf & PAGE_NO_EXECUTE == 0;
    Ok(Some(Translation {
        physical_address: (leaf & PAGE_ADDRESS_MASK) + (virtual_address & (PAGE_SIZE_4K - 1)),
        page_size: PAGE_SIZE_4K,
        user_accessible,
        writable,
        executable,
    }))
}

/// Remove one present 4 KiB leaf mapping and return its mapped physical page.
///
/// Empty intermediate tables are intentionally retained; reclaiming them
/// requires production reference/lifetime policy. The caller is responsible
/// for invalidating stale TLB translations before relying on the unmapping.
///
/// # Safety
/// The hierarchy requirements are the same as `translate_identity`; no live
/// alias may rely on the removed translation.
pub unsafe fn unmap_small_page_identity(
    root_physical: u64,
    virtual_address: u64,
) -> Result<Option<u64>, PagingError> {
    if !is_canonical_address(virtual_address) {
        return Err(PagingError::NonCanonicalAddress);
    }
    if virtual_address % PAGE_SIZE_4K != 0 {
        return Err(PagingError::MisalignedRange);
    }
    if !valid_table_address(root_physical) {
        return Err(PagingError::MisalignedTableAddress);
    }
    let mut table_physical = root_physical;
    for level in [
        PageTableLevel::Pml4,
        PageTableLevel::Pdpt,
        PageTableLevel::Pd,
    ] {
        let entry = unsafe {
            (table_physical as *const u64)
                .add(page_table_index(virtual_address, level))
                .read_volatile()
        };
        if entry & PAGE_PRESENT == 0 {
            return Ok(None);
        }
        if entry & PAGE_LARGE != 0 {
            return Err(PagingError::MappingConflict);
        }
        table_physical = entry & PAGE_ADDRESS_MASK;
    }
    let leaf_pointer = unsafe {
        (table_physical as *mut u64).add(page_table_index(virtual_address, PageTableLevel::Pt))
    };
    let leaf = unsafe { leaf_pointer.read_volatile() };
    if leaf & PAGE_PRESENT == 0 {
        return Ok(None);
    }
    unsafe { leaf_pointer.write_volatile(0) };
    Ok(Some(leaf & PAGE_ADDRESS_MASK))
}

/// Remove one present 4 KiB leaf mapping and reclaim newly empty intermediate
/// tables bottom-up. For each emptied PT/PD/PDPT, the parent entry is cleared
/// before `release_table` receives that table frame. The root PML4 is never
/// released. Reclamation stops at the first non-empty ancestor, which permits
/// callers to prune a process-private branch even when upper-level tables are
/// shared with other mappings.
///
/// Empty intermediate tables are only safe to reclaim when the caller knows
/// the affected hierarchy branch is private and no other processor can cache
/// or depend on those table entries. The caller is responsible for TLB
/// invalidation/shootdowns before reusing released frames.
///
/// # Safety
/// The hierarchy requirements are the same as `unmap_small_page_identity`.
/// Released frames must be exclusively owned by this hierarchy and must not
/// include the root or any shared table. No live alias may rely on the removed
/// translation or pruned tables.
pub unsafe fn unmap_small_page_identity_reclaim<F>(
    root_physical: u64,
    virtual_address: u64,
    release_table: &mut F,
) -> Result<Option<u64>, PagingError>
where
    F: FnMut(u64),
{
    if !is_canonical_address(virtual_address) {
        return Err(PagingError::NonCanonicalAddress);
    }
    if virtual_address % PAGE_SIZE_4K != 0 {
        return Err(PagingError::MisalignedRange);
    }
    if !valid_table_address(root_physical) {
        return Err(PagingError::MisalignedTableAddress);
    }

    let levels = [
        PageTableLevel::Pml4,
        PageTableLevel::Pdpt,
        PageTableLevel::Pd,
    ];
    let mut path = [(0u64, 0usize); 3];
    let mut table_physical = root_physical;
    for (depth, level) in levels.into_iter().enumerate() {
        let index = page_table_index(virtual_address, level);
        let entry = unsafe { (table_physical as *const u64).add(index).read_volatile() };
        if entry & PAGE_PRESENT == 0 {
            return Ok(None);
        }
        if entry & PAGE_LARGE != 0 {
            return Err(PagingError::MappingConflict);
        }
        path[depth] = (table_physical, index);
        table_physical = entry & PAGE_ADDRESS_MASK;
    }

    let leaf_index = page_table_index(virtual_address, PageTableLevel::Pt);
    let leaf_pointer = unsafe { (table_physical as *mut u64).add(leaf_index) };
    let leaf = unsafe { leaf_pointer.read_volatile() };
    if leaf & PAGE_PRESENT == 0 {
        return Ok(None);
    }
    unsafe { leaf_pointer.write_volatile(0) };

    let mut child_table = table_physical;
    for depth in (0..3).rev() {
        let empty = unsafe {
            (0..PAGE_TABLE_ENTRIES).all(|index| {
                (child_table as *const u64).add(index).read_volatile() & PAGE_PRESENT == 0
            })
        };
        if !empty {
            break;
        }
        let (parent_table, parent_index) = path[depth];
        unsafe {
            (parent_table as *mut u64)
                .add(parent_index)
                .write_volatile(0)
        };
        release_table(child_table);
        child_table = parent_table;
    }
    Ok(Some(leaf & PAGE_ADDRESS_MASK))
}

/// Change user/write/execute permission bits on one present 4 KiB leaf while
/// preserving its physical frame and other architectural bits. Parent user
/// bits are broadened when needed but never narrowed because siblings may
/// share those tables. The caller must invalidate stale TLB translations.
///
/// # Safety
/// The hierarchy requirements are the same as `translate_identity`; mappings
/// must not be concurrently accessed while permissions change.
pub unsafe fn protect_small_page_identity(
    root_physical: u64,
    virtual_address: u64,
    user: bool,
    writable: bool,
    executable: bool,
) -> Result<Option<Translation>, PagingError> {
    let old = unsafe { translate_identity(root_physical, virtual_address) }?;
    let Some(old_translation) = old else {
        return Ok(None);
    };
    if old_translation.page_size != PAGE_SIZE_4K {
        return Err(PagingError::MappingConflict);
    }
    let mut table_physical = root_physical;
    for level in [
        PageTableLevel::Pml4,
        PageTableLevel::Pdpt,
        PageTableLevel::Pd,
    ] {
        let entry_pointer =
            unsafe { (table_physical as *mut u64).add(page_table_index(virtual_address, level)) };
        let entry = unsafe { entry_pointer.read_volatile() };
        if entry & PAGE_PRESENT == 0 || entry & PAGE_LARGE != 0 {
            return Err(PagingError::MappingConflict);
        }
        if user && entry & PAGE_USER == 0 {
            unsafe { entry_pointer.write_volatile(entry | PAGE_USER) };
        }
        table_physical = entry & PAGE_ADDRESS_MASK;
    }
    let leaf_pointer = unsafe {
        (table_physical as *mut u64).add(page_table_index(virtual_address, PageTableLevel::Pt))
    };
    let mut leaf = unsafe { leaf_pointer.read_volatile() };
    leaf &= !(PAGE_USER | PAGE_WRITABLE | PAGE_NO_EXECUTE);
    if user {
        leaf |= PAGE_USER;
    }
    if writable {
        leaf |= PAGE_WRITABLE;
    }
    if !executable {
        leaf |= PAGE_NO_EXECUTE;
    }
    unsafe { leaf_pointer.write_volatile(leaf) };
    Ok(Some(old_translation))
}

/// Invalidate one TLB translation.
///
/// # Safety
/// Requires ring zero and a canonical address. The caller must coordinate
/// with page-table mutation and other processors.
#[cfg(target_arch = "x86_64")]
pub unsafe fn invalidate_page(virtual_address: u64) {
    unsafe { core::arch::asm!("invlpg [{}]", in(reg) virtual_address, options(nostack)) };
}

/// Read CR3.
///
/// # Safety
/// CR3 is a privileged control register; the caller must execute in ring zero.
#[cfg(target_arch = "x86_64")]
pub unsafe fn read_cr3() -> u64 {
    let value: u64;
    unsafe { core::arch::asm!("mov {}, cr3", out(reg) value, options(nomem, nostack)) };
    value
}

/// Load a new page-table root into CR3.
///
/// # Safety
/// The caller must execute in ring zero. `physical_address` must name a valid,
/// correctly populated PML4 whose translations preserve every address needed
/// by currently executing code, data, stack, and interrupt/exception paths.
#[cfg(target_arch = "x86_64")]
pub unsafe fn write_cr3(physical_address: u64) {
    unsafe { core::arch::asm!("mov cr3, {}", in(reg) physical_address, options(nostack)) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_table_is_one_architectural_page() {
        assert_eq!(core::mem::size_of::<PageTable>(), 4096);
        assert_eq!(PAGE_TABLE_ENTRIES, 512);
    }

    #[test]
    fn identity_tables_encode_expected_architectural_entries() {
        let mut pml4 = [0; PAGE_TABLE_ENTRIES];
        let mut pdpt = [0; PAGE_TABLE_ENTRIES];
        let mut pd = [0; PAGE_TABLE_ENTRIES];
        initialize_identity_2m(
            &mut pml4,
            &mut pdpt,
            &mut pd,
            0x2000,
            0x3000,
            0,
            PAGE_SIZE_2M * 2,
        )
        .unwrap();

        assert_eq!(pml4[0], 0x2000 | PAGE_PRESENT | PAGE_WRITABLE);
        assert_eq!(pdpt[0], 0x3000 | PAGE_PRESENT | PAGE_WRITABLE);
        assert_eq!(pd[0], PAGE_PRESENT | PAGE_WRITABLE | PAGE_LARGE);
        assert_eq!(
            pd[1],
            PAGE_SIZE_2M | PAGE_PRESENT | PAGE_WRITABLE | PAGE_LARGE
        );
        assert_eq!(pd[2], 0);
        assert_eq!(pml4[1], 0);
    }

    #[repr(align(4096))]
    struct Frame([u8; 4096]);

    unsafe fn table_entry(frame: &Frame, index: usize) -> u64 {
        unsafe { (frame as *const Frame as *const u64).add(index).read() }
    }

    fn frame_address(frame: &mut Frame) -> u64 {
        frame as *mut Frame as u64
    }

    fn write_table_entry(frame: &mut Frame, index: usize, value: u64) {
        unsafe {
            core::ptr::from_mut(frame)
                .cast::<u64>()
                .add(index)
                .write(value)
        };
    }

    fn assert_translation(root: u64, address: u64, expected: Translation) {
        assert_eq!(
            unsafe { translate_identity(root, address) },
            Ok(Some(expected)),
            "address {address:#x}"
        );
    }

    /// Deterministic linear congruential generator (Numerical Recipes
    /// constants) for property sequences; the same seed always replays the
    /// same operations.
    struct Lcg(u64);

    impl Lcg {
        fn next_u64(&mut self) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0
        }

        fn below(&mut self, bound: u64) -> u64 {
            (self.next_u64() >> 32) % bound
        }
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct ModelMapping {
        target: usize,
        user: bool,
        writable: bool,
        executable: bool,
    }

    const PROPERTY_PAGES: usize = 10;
    const PROPERTY_TARGETS: usize = 6;
    const PROPERTY_TABLES: usize = 16;
    const PROPERTY_STEPS: usize = 512;

    /// Candidate virtual pages spread across one PT, two PD entries, and two
    /// PDPT entries so the property test exercises shared intermediate tables.
    fn property_page_address(index: usize) -> u64 {
        match index {
            0..=5 => 0x4000_0000 + index as u64 * PAGE_SIZE_4K,
            6..=7 => 0x4020_0000 + (index as u64 - 6) * PAGE_SIZE_4K,
            _ => 0x8000_0000 + (index as u64 - 8) * PAGE_SIZE_4K,
        }
    }

    #[test]
    fn dynamic_mapper_allocates_intermediate_tables_and_detects_conflicts() {
        let mut root = Frame([0; 4096]);
        let allocated = [Frame([0; 4096]), Frame([0; 4096]), Frame([0; 4096])];
        let target = Frame([0; 4096]);
        let mut next_table = 0usize;
        let mut allocate = || {
            let frame = allocated.get(next_table)?;
            next_table += 1;
            Some(frame as *const Frame as u64)
        };
        let root_address = &mut root as *mut Frame as u64;
        let target_address = &target as *const Frame as u64;
        unsafe {
            map_small_page_identity(
                root_address,
                0xc000_0000,
                target_address,
                true,
                &mut allocate,
            )
            .unwrap()
        };
        assert_eq!(root.0.len(), 4096);
        assert_eq!(next_table, 3);
        let pml4_entry = unsafe { table_entry(&root, 0) };
        assert_ne!(pml4_entry & PAGE_PRESENT, 0);
        assert_ne!(pml4_entry & PAGE_USER, 0);
        let pdpt = (pml4_entry & PAGE_ADDRESS_MASK) as *const u64;
        let pdpt_entry = unsafe { pdpt.add(3).read() };
        let pd = (pdpt_entry & PAGE_ADDRESS_MASK) as *const u64;
        let pd_entry = unsafe { pd.add(0).read() };
        let pt = (pd_entry & PAGE_ADDRESS_MASK) as *const u64;
        assert_eq!(
            unsafe { pt.add(0).read() },
            target_address | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER
        );
        let mut allocate_none = || None;
        assert_eq!(
            unsafe {
                map_small_page_identity(
                    root_address,
                    0xc000_0000,
                    target_address,
                    true,
                    &mut allocate_none,
                )
            },
            Err(PagingError::MappingConflict)
        );
        assert_eq!(
            unsafe {
                map_small_page_identity(
                    root_address,
                    0x0000_8000_0000_0000,
                    target_address,
                    false,
                    &mut allocate_none,
                )
            },
            Err(PagingError::NonCanonicalAddress)
        );

        let translation = unsafe { translate_identity(root_address, 0xc000_0123) }.unwrap();
        assert_eq!(
            translation,
            Some(Translation {
                physical_address: target_address + 0x123,
                page_size: PAGE_SIZE_4K,
                user_accessible: true,
                writable: true,
                executable: true,
            })
        );
        assert_eq!(
            unsafe { translate_identity(root_address, 0x4000_0000) },
            Ok(None)
        );

        let old =
            unsafe { protect_small_page_identity(root_address, 0xc000_0000, false, false, false) }
                .unwrap()
                .unwrap();
        assert_eq!(old.physical_address, target_address);
        let restricted = unsafe { translate_identity(root_address, 0xc000_0000) }
            .unwrap()
            .unwrap();
        assert!(!restricted.user_accessible);
        assert!(!restricted.writable);
        assert!(!restricted.executable);
        unsafe { protect_small_page_identity(root_address, 0xc000_0000, true, true, true) }
            .unwrap();
        let restored = unsafe { translate_identity(root_address, 0xc000_0000) }
            .unwrap()
            .unwrap();
        assert!(restored.user_accessible);
        assert!(restored.writable);
        assert!(restored.executable);
        assert_eq!(
            unsafe { unmap_small_page_identity(root_address, 0xc000_0000) },
            Ok(Some(target_address))
        );
        assert_eq!(
            unsafe { translate_identity(root_address, 0xc000_0000) },
            Ok(None)
        );
        assert_eq!(
            unsafe { unmap_small_page_identity(root_address, 0xc000_0000) },
            Ok(None)
        );
    }

    #[test]
    fn unmap_reclaim_prunes_empty_private_intermediate_tables() {
        let mut root = Frame([0; 4096]);
        let allocated = [Frame([0; 4096]), Frame([0; 4096]), Frame([0; 4096])];
        let target = Frame([0; 4096]);
        let mut next_table = 0usize;
        let mut allocate = || {
            let frame = allocated.get(next_table)?;
            next_table += 1;
            Some(frame as *const Frame as u64)
        };
        let root_address = &mut root as *mut Frame as u64;
        let target_address = &target as *const Frame as u64;
        unsafe {
            map_small_page_identity(
                root_address,
                0x0000_0100_0000_0000,
                target_address,
                true,
                &mut allocate,
            )
            .unwrap()
        };
        let mut released = [0u64; 3];
        let mut release_count = 0usize;
        let removed = unsafe {
            unmap_small_page_identity_reclaim(root_address, 0x0000_0100_0000_0000, &mut |frame| {
                if release_count < released.len() {
                    released[release_count] = frame;
                }
                release_count += 1;
            })
        };
        assert_eq!(removed, Ok(Some(target_address)));
        assert_eq!(release_count, 3);
        assert_eq!(released[0], &allocated[2] as *const Frame as u64);
        assert_eq!(released[1], &allocated[1] as *const Frame as u64);
        assert_eq!(released[2], &allocated[0] as *const Frame as u64);
        assert!(unsafe { table_entry(&root, 1) } == 0);
        assert_eq!(
            unsafe { translate_identity(root_address, 0x0000_0100_0000_0000) },
            Ok(None)
        );
    }

    #[test]
    fn translation_walks_large_pages_and_intersects_permissions() {
        let mut root = Frame([0; 4096]);
        let mut pdpt = Frame([0; 4096]);
        let mut pd = Frame([0; 4096]);
        unsafe {
            *(core::ptr::from_mut(&mut root).cast::<u64>()) =
                core::ptr::from_mut(&mut pdpt) as u64 | PAGE_PRESENT | PAGE_WRITABLE;
            *(core::ptr::from_mut(&mut pdpt).cast::<u64>()) =
                core::ptr::from_mut(&mut pd) as u64 | PAGE_PRESENT | PAGE_WRITABLE;
            *(core::ptr::from_mut(&mut pd).cast::<u64>()) =
                0x20_0000 | PAGE_PRESENT | PAGE_WRITABLE | PAGE_LARGE | PAGE_NO_EXECUTE;
        }
        assert_eq!(
            unsafe { translate_identity(core::ptr::from_mut(&mut root) as u64, 0x1234) },
            Ok(Some(Translation {
                physical_address: 0x20_1234,
                page_size: PAGE_SIZE_2M,
                user_accessible: false,
                writable: true,
                executable: false,
            }))
        );
    }

    #[test]
    fn canonical_addresses_and_table_indexes_match_x64_layout() {
        assert_eq!(
            canonical_address(0x0000_8000_0000_0000),
            0xffff_8000_0000_0000
        );
        assert!(is_canonical_address(0xffff_8000_0000_0000));
        assert!(!is_canonical_address(0x0000_8000_0000_0000));
        let address = 0x0000_0000_c000_1000;
        assert_eq!(page_table_index(address, PageTableLevel::Pml4), 0);
        assert_eq!(page_table_index(address, PageTableLevel::Pdpt), 3);
        assert_eq!(page_table_index(address, PageTableLevel::Pd), 0);
        assert_eq!(page_table_index(address, PageTableLevel::Pt), 1);
    }

    #[test]
    fn small_page_entries_encode_user_permission() {
        assert_eq!(
            small_page_entry(0x5000, true),
            Ok(0x5000 | PAGE_PRESENT | PAGE_WRITABLE | PAGE_USER)
        );
        assert_eq!(
            small_page_entry(0x5100, false),
            Err(PagingError::MisalignedRange)
        );
    }

    #[test]
    fn individual_large_page_entry_is_validated() {
        assert_eq!(
            large_page_entry_2m(0xfee0_0000),
            Ok(0xfee0_0000 | PAGE_PRESENT | PAGE_WRITABLE | PAGE_LARGE)
        );
        assert_eq!(
            large_page_entry_2m(0xfee0_1000),
            Err(PagingError::MisalignedRange)
        );
    }

    #[test]
    fn identity_builder_rejects_misaligned_or_oversized_inputs() {
        let mut pml4 = [0; PAGE_TABLE_ENTRIES];
        let mut pdpt = [0; PAGE_TABLE_ENTRIES];
        let mut pd = [0; PAGE_TABLE_ENTRIES];
        assert_eq!(
            initialize_identity_2m(
                &mut pml4,
                &mut pdpt,
                &mut pd,
                0x2100,
                0x3000,
                0,
                PAGE_SIZE_2M
            ),
            Err(PagingError::MisalignedTableAddress)
        );
        assert_eq!(
            initialize_identity_2m(
                &mut pml4,
                &mut pdpt,
                &mut pd,
                0x2000,
                0x3000,
                1,
                PAGE_SIZE_2M
            ),
            Err(PagingError::MisalignedRange)
        );
        assert_eq!(
            initialize_identity_2m(
                &mut pml4,
                &mut pdpt,
                &mut pd,
                0x2000,
                0x3000,
                0,
                IDENTITY_MAP_BYTES_1GIB + PAGE_SIZE_2M,
            ),
            Err(PagingError::RangeTooLarge)
        );
    }

    fn translation_for(
        physical_address: u64,
        page_size: u64,
        user_accessible: bool,
        writable: bool,
        executable: bool,
    ) -> Translation {
        Translation {
            physical_address,
            page_size,
            user_accessible,
            writable,
            executable,
        }
    }

    /// Walk the hierarchy exactly as `translate_identity` does and return the
    /// raw 4 KiB leaf entry (zero when any level or the leaf is absent).
    unsafe fn leaf_entry(root: &Frame, virtual_address: u64) -> u64 {
        let mut table = root as *const Frame as *const u64;
        for level in [
            PageTableLevel::Pml4,
            PageTableLevel::Pdpt,
            PageTableLevel::Pd,
        ] {
            let entry = unsafe { table.add(page_table_index(virtual_address, level)).read() };
            if entry & PAGE_PRESENT == 0 {
                return 0;
            }
            table = (entry & PAGE_ADDRESS_MASK) as *const u64;
        }
        unsafe {
            table
                .add(page_table_index(virtual_address, PageTableLevel::Pt))
                .read()
        }
    }

    #[test]
    fn lcg_map_unmap_translate_never_aliases_or_leaves_stale_translations() {
        let mut root = Frame([0; 4096]);
        let mut tables: [Frame; PROPERTY_TABLES] = core::array::from_fn(|_| Frame([0; 4096]));
        let mut targets: [Frame; PROPERTY_TARGETS] = core::array::from_fn(|_| Frame([0; 4096]));
        let root_address = frame_address(&mut root);
        let target_addresses: [u64; PROPERTY_TARGETS] =
            core::array::from_fn(|index| frame_address(&mut targets[index]));

        let mut model: [Option<ModelMapping>; PROPERTY_PAGES] = [None; PROPERTY_PAGES];
        let mut next_table = 0usize;
        let mut lcg = Lcg(0x5EED_2026);
        let mut mapped = 0usize;
        let mut unmapped = 0usize;
        let mut conflicts = 0usize;

        for step in 0..PROPERTY_STEPS {
            let page = lcg.below(PROPERTY_PAGES as u64) as usize;
            let address = property_page_address(page);
            let expect_present = model[page].is_some();
            if lcg.below(2) == 0 {
                // Keep live targets injective so any aliasing between distinct
                // virtual pages would contradict the model below. When every
                // target is live, skip this map attempt.
                let start = lcg.below(PROPERTY_TARGETS as u64) as usize;
                let mut target = None;
                for delta in 0..PROPERTY_TARGETS {
                    let candidate = (start + delta) % PROPERTY_TARGETS;
                    if !model
                        .iter()
                        .flatten()
                        .any(|entry| entry.target == candidate)
                    {
                        target = Some(candidate);
                        break;
                    }
                }
                let Some(target) = target else {
                    continue;
                };
                let user = lcg.below(2) == 1;
                let writable = lcg.below(2) == 1;
                let executable = lcg.below(2) == 1;
                let mut allocate = || {
                    let frame = tables.get_mut(next_table)?;
                    next_table += 1;
                    Some(frame_address(frame))
                };
                let result = unsafe {
                    map_small_page_identity_with_permissions(
                        root_address,
                        address,
                        target_addresses[target],
                        user,
                        writable,
                        executable,
                        &mut allocate,
                    )
                };
                if expect_present {
                    assert_eq!(result, Err(PagingError::MappingConflict), "step {step}");
                    conflicts += 1;
                } else {
                    assert_eq!(result, Ok(()), "step {step}");
                    model[page] = Some(ModelMapping {
                        target,
                        user,
                        writable,
                        executable,
                    });
                    mapped += 1;
                }
            } else {
                let result = unsafe { unmap_small_page_identity(root_address, address) };
                if let Some(entry) = model[page] {
                    assert_eq!(
                        result,
                        Ok(Some(target_addresses[entry.target])),
                        "step {step}"
                    );
                    model[page] = None;
                    unmapped += 1;
                } else {
                    assert_eq!(result, Ok(None), "step {step}");
                }
            }

            // Every virtual page resolves to exactly its own model frame, and
            // an unmapped page never keeps a stale translation.
            for (index, entry) in model.iter().enumerate() {
                let probe = property_page_address(index) + 0x123;
                match entry {
                    Some(entry) => assert_translation(
                        root_address,
                        probe,
                        translation_for(
                            target_addresses[entry.target] + 0x123,
                            PAGE_SIZE_4K,
                            entry.user,
                            entry.writable,
                            entry.executable,
                        ),
                    ),
                    None => assert_eq!(
                        unsafe { translate_identity(root_address, probe) },
                        Ok(None),
                        "step {step}: stale translation for page {index}"
                    ),
                }
            }
        }

        assert!(mapped > 32, "too few successful maps: {mapped}");
        assert!(unmapped > 32, "too few successful unmaps: {unmapped}");
        assert!(conflicts > 32, "too few rejected remaps: {conflicts}");
    }

    #[test]
    fn translation_preserves_4k_2m_and_1gib_behavior_for_aligned_ranges() {
        let mut root = Frame([0; 4096]);
        let mut pdpt = Frame([0; 4096]);
        let mut pd = Frame([0; 4096]);
        let mut pt = Frame([0; 4096]);
        let mut target = Frame([0; 4096]);
        let root_address = frame_address(&mut root);
        let pdpt_address = frame_address(&mut pdpt);
        let pd_address = frame_address(&mut pd);
        let target_address = frame_address(&mut target);

        write_table_entry(&mut root, 0, pdpt_address | PAGE_PRESENT | PAGE_WRITABLE);
        write_table_entry(&mut pdpt, 0, pd_address | PAGE_PRESENT | PAGE_WRITABLE);
        // 2 MiB large page covering 0x0060_0000..0x0080_0000.
        let large_2m = 0x20_0000;
        write_table_entry(
            &mut pd,
            3,
            large_2m | PAGE_PRESENT | PAGE_WRITABLE | PAGE_LARGE,
        );
        // 1 GiB large page covering 0x8000_0000..0xc000_0000, no-execute.
        let large_1g = 0x4000_0000;
        write_table_entry(
            &mut pdpt,
            2,
            large_1g | PAGE_PRESENT | PAGE_WRITABLE | PAGE_LARGE | PAGE_NO_EXECUTE,
        );

        // Every 4 KiB boundary of the 2 MiB window translates with the 2 MiB
        // page size and a physical address inside the same large page.
        for offset in (0..PAGE_SIZE_2M).step_by(PAGE_SIZE_4K as usize) {
            assert_translation(
                root_address,
                0x0060_0000 + offset,
                translation_for(large_2m + offset, PAGE_SIZE_2M, false, true, true),
            );
        }
        // The 1 GiB window intersects the no-execute permission at every
        // aligned offset, including its first and last 4 KiB pages.
        for offset in [
            0,
            PAGE_SIZE_4K,
            0x1234_5000,
            IDENTITY_MAP_BYTES_1GIB - PAGE_SIZE_4K,
        ] {
            assert_translation(
                root_address,
                0x8000_0000 + offset,
                translation_for(
                    large_1g + offset,
                    IDENTITY_MAP_BYTES_1GIB,
                    false,
                    true,
                    false,
                ),
            );
        }

        // A 4 KiB mapping beside both large pages keeps its own page size.
        let mut allocate = || Some(frame_address(&mut pt));
        unsafe {
            map_small_page_identity(
                root_address,
                0x00a0_0000,
                target_address,
                false,
                &mut allocate,
            )
            .unwrap()
        };
        for offset in [0, 1, PAGE_SIZE_4K - 1] {
            assert_translation(
                root_address,
                0x00a0_0000 + offset,
                translation_for(target_address + offset, PAGE_SIZE_4K, false, true, true),
            );
        }

        // Just outside each large page nothing is mapped.
        for unmapped in [0x005f_f000, 0x0080_0000, 0xc000_0000] {
            assert_eq!(
                unsafe { translate_identity(root_address, unmapped) },
                Ok(None),
                "address {unmapped:#x}"
            );
        }

        assert_eq!(
            unsafe { unmap_small_page_identity(root_address, 0x00a0_0000) },
            Ok(Some(target_address))
        );
        assert_eq!(
            unsafe { translate_identity(root_address, 0x00a0_0000) },
            Ok(None)
        );
        // Removing the 4 KiB page leaves both large pages intact.
        assert_translation(
            root_address,
            0x0060_0000,
            translation_for(large_2m, PAGE_SIZE_2M, false, true, true),
        );
        assert_translation(
            root_address,
            0x8000_0000,
            translation_for(large_1g, IDENTITY_MAP_BYTES_1GIB, false, true, false),
        );
    }

    #[test]
    fn map_unmap_translate_reject_misaligned_or_unmapped_inputs_exactly() {
        let mut root = Frame([0; 4096]);
        let mut pdpt = Frame([0; 4096]);
        let mut pd = Frame([0; 4096]);
        let mut pt = Frame([0; 4096]);
        let mut target = Frame([0; 4096]);
        let root_address = frame_address(&mut root);
        let pdpt_address = frame_address(&mut pdpt);
        let pd_address = frame_address(&mut pd);
        let pt_address = frame_address(&mut pt);
        let target_address = frame_address(&mut target);

        write_table_entry(&mut root, 0, pdpt_address | PAGE_PRESENT | PAGE_WRITABLE);
        write_table_entry(&mut pdpt, 0, pd_address | PAGE_PRESENT | PAGE_WRITABLE);
        write_table_entry(&mut pd, 0, pt_address | PAGE_PRESENT | PAGE_WRITABLE);
        write_table_entry(&mut pt, 1, target_address | PAGE_PRESENT | PAGE_WRITABLE);
        write_table_entry(
            &mut pd,
            3,
            0x20_0000 | PAGE_PRESENT | PAGE_WRITABLE | PAGE_LARGE,
        );

        assert_translation(
            root_address,
            0x1000,
            translation_for(target_address, PAGE_SIZE_4K, false, true, true),
        );

        // Absent leaf and absent hierarchy both report "nothing mapped".
        assert_eq!(
            unsafe { translate_identity(root_address, 0x2000) },
            Ok(None)
        );
        assert_eq!(
            unsafe { unmap_small_page_identity(root_address, 0x2000) },
            Ok(None)
        );
        assert_eq!(
            unsafe { protect_small_page_identity(root_address, 0x2000, true, true, true) },
            Ok(None)
        );

        // A 4 KiB operation may not split or remove a large page.
        assert_eq!(
            unsafe { unmap_small_page_identity(root_address, 0x0060_0000) },
            Err(PagingError::MappingConflict)
        );
        assert_eq!(
            unsafe {
                map_small_page_identity(
                    root_address,
                    0x0060_0000,
                    target_address,
                    false,
                    &mut || None,
                )
            },
            Err(PagingError::MappingConflict)
        );
        assert_eq!(
            unsafe { protect_small_page_identity(root_address, 0x0060_0000, true, true, true) },
            Err(PagingError::MappingConflict)
        );
        assert_translation(
            root_address,
            0x0060_0000,
            translation_for(0x20_0000, PAGE_SIZE_2M, false, true, true),
        );

        // Table allocation failure and invalid allocator frames surface as
        // distinct errors before any table is written.
        assert_eq!(
            unsafe {
                map_small_page_identity(
                    root_address,
                    0x0040_0000,
                    target_address,
                    false,
                    &mut || None,
                )
            },
            Err(PagingError::TableAllocationFailed)
        );
        assert_eq!(
            unsafe {
                map_small_page_identity(
                    root_address,
                    0x0040_0000,
                    target_address,
                    false,
                    &mut || Some(target_address + 1),
                )
            },
            Err(PagingError::MisalignedTableAddress)
        );

        // Non-canonical addresses are rejected before alignment checks.
        assert_eq!(
            unsafe {
                map_small_page_identity(
                    root_address,
                    0x0000_8000_0000_0000,
                    target_address,
                    false,
                    &mut || None,
                )
            },
            Err(PagingError::NonCanonicalAddress)
        );
        assert_eq!(
            unsafe { translate_identity(root_address, 0x0000_8000_0000_0000) },
            Err(PagingError::NonCanonicalAddress)
        );
        assert_eq!(
            unsafe { unmap_small_page_identity(root_address, 0x0000_8000_0000_0000) },
            Err(PagingError::NonCanonicalAddress)
        );

        // Misaligned virtual or physical addresses are range errors.
        assert_eq!(
            unsafe {
                map_small_page_identity(root_address, 0x1001, target_address, false, &mut || None)
            },
            Err(PagingError::MisalignedRange)
        );
        assert_eq!(
            unsafe {
                map_small_page_identity(
                    root_address,
                    0x1000,
                    target_address + 1,
                    false,
                    &mut || None,
                )
            },
            Err(PagingError::MisalignedRange)
        );
        assert_eq!(
            unsafe { unmap_small_page_identity(root_address, 0x1001) },
            Err(PagingError::MisalignedRange)
        );

        // A root or frame outside the architectural address mask is a table
        // address error, including physical addresses above bit 51.
        assert_eq!(
            unsafe { translate_identity(root_address + 1, 0x1000) },
            Err(PagingError::MisalignedTableAddress)
        );
        assert_eq!(
            unsafe { unmap_small_page_identity(root_address + 1, 0x1000) },
            Err(PagingError::MisalignedTableAddress)
        );
        assert_eq!(
            unsafe {
                map_small_page_identity(
                    root_address + 1,
                    0x1000,
                    target_address,
                    false,
                    &mut || None,
                )
            },
            Err(PagingError::MisalignedTableAddress)
        );
        assert_eq!(
            unsafe {
                map_small_page_identity(
                    root_address,
                    0x1000,
                    0x0010_0000_0000_0000,
                    false,
                    &mut || None,
                )
            },
            Err(PagingError::MisalignedTableAddress)
        );
    }

    #[test]
    fn leaf_permission_bits_round_trip_exactly() {
        let mut root = Frame([0; 4096]);
        let mut tables: [Frame; 3] = core::array::from_fn(|_| Frame([0; 4096]));
        let mut target = Frame([0; 4096]);
        let root_address = frame_address(&mut root);
        let target_address = frame_address(&mut target);
        let address = 0x0000_0700_0000_1000;
        let combinations = [
            (false, true, true),
            (true, true, true),
            (true, false, true),
            (false, false, false),
            (true, true, false),
            (false, false, true),
            (true, false, false),
            (false, true, false),
        ];
        let mut next_table = 0usize;

        for (index, &(user, writable, executable)) in combinations.iter().enumerate() {
            let mut allocate = || {
                let frame = tables.get_mut(next_table)?;
                next_table += 1;
                Some(frame_address(frame))
            };
            unsafe {
                map_small_page_identity_with_permissions(
                    root_address,
                    address,
                    target_address,
                    user,
                    writable,
                    executable,
                    &mut allocate,
                )
            }
            .unwrap();

            let expected =
                translation_for(target_address, PAGE_SIZE_4K, user, writable, executable);
            assert_eq!(
                unsafe { translate_identity(root_address, address) },
                Ok(Some(expected)),
                "combination {index}"
            );
            let leaf = unsafe { leaf_entry(&root, address) };
            assert_eq!(
                leaf & PAGE_ADDRESS_MASK,
                target_address,
                "combination {index}"
            );
            assert_eq!(leaf & PAGE_PRESENT, PAGE_PRESENT, "combination {index}");
            assert_eq!(leaf & PAGE_WRITABLE != 0, writable, "combination {index}");
            assert_eq!(leaf & PAGE_USER != 0, user, "combination {index}");
            assert_eq!(
                leaf & PAGE_NO_EXECUTE != 0,
                !executable,
                "combination {index}"
            );

            // protect replaces exactly the user/write/execute bits and keeps
            // the frame, then restores the original combination.
            let (next_user, next_writable, next_executable) =
                combinations[(index + 1) % combinations.len()];
            let old = unsafe {
                protect_small_page_identity(
                    root_address,
                    address,
                    next_user,
                    next_writable,
                    next_executable,
                )
            }
            .unwrap();
            assert_eq!(old, Some(expected), "combination {index}");
            assert_eq!(
                unsafe { translate_identity(root_address, address) },
                Ok(Some(translation_for(
                    target_address,
                    PAGE_SIZE_4K,
                    next_user,
                    next_writable,
                    next_executable,
                ))),
                "combination {index} protect"
            );
            let leaf = unsafe { leaf_entry(&root, address) };
            assert_eq!(
                leaf & PAGE_ADDRESS_MASK,
                target_address,
                "combination {index}"
            );
            assert_eq!(
                leaf & PAGE_WRITABLE != 0,
                next_writable,
                "combination {index}"
            );
            assert_eq!(leaf & PAGE_USER != 0, next_user, "combination {index}");
            assert_eq!(
                leaf & PAGE_NO_EXECUTE != 0,
                !next_executable,
                "combination {index}"
            );
            unsafe {
                protect_small_page_identity(root_address, address, user, writable, executable)
            }
            .unwrap();

            assert_eq!(
                unsafe { unmap_small_page_identity(root_address, address) },
                Ok(Some(target_address)),
                "combination {index}"
            );
            assert_eq!(
                unsafe { translate_identity(root_address, address) },
                Ok(None),
                "combination {index}"
            );
        }

        assert_eq!(
            next_table, 3,
            "all three intermediate tables were allocated"
        );
    }
}
