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
}
