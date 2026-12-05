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
