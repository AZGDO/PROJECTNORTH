// SPDX-License-Identifier: MIT OR Apache-2.0
//! Hardware commitment composition for process-image loading.
//!
//! This module connects the host-testable PE loader pipeline to the memory
//! manager's x64 hardware page-table commitment primitive. It remains a narrow
//! foundation rather than production process creation or loader activation.

use north_ps::image_imports::ModuleTable;
use north_ps::image_loader::{load_image_into_process, ImageLoadError, ImageLoadSummary};
use north_ps::image_reloc::PhysicalMemoryAccess;
use north_ps::process_image::ImageBasePolicy;
use north_ps::Process;

/// Hardware root and intermediate-table allocation input for image
/// commitment.
pub struct HardwareImageCommit<'a, F>
where
    F: FnMut() -> Option<u64>,
{
    pub root_physical: u64,
    pub allocate_table: &'a mut F,
}

/// Load a PE32+ image through the implemented sparse loader pipeline and then
/// install hardware leaves for every loaded metadata page with its recorded
/// per-page permissions.
///
/// If hardware commitment fails, leaves installed by the commitment attempt
/// are rolled back but the sparse loader reservation and copied backing frames
/// remain owned by the caller/process, matching the loader's existing failure
/// ownership contract. The caller may retry commitment or explicitly tear the
/// reservation down.
///
/// # Safety
/// The caller must guarantee that the hardware page-table root, every backing
/// frame supplied to the loader, and every table frame returned by
/// `allocate_table` are valid exclusively owned memory directly accessible at
/// their physical/identity addresses. The target hardware leaves must be
/// absent, and the hierarchy must not be mutated concurrently.
pub unsafe fn load_image_into_process_hardware_identity<
    const VIRTUAL_RANGES: usize,
    const MAPPED_PAGES: usize,
    const HANDLES: usize,
    const MODULES: usize,
    F,
>(
    process: &mut Process<VIRTUAL_RANGES, MAPPED_PAGES, HANDLES>,
    source: &[u8],
    frames: &[u64],
    modules: &ModuleTable<'_, MODULES>,
    physical: &mut impl PhysicalMemoryAccess,
    base_policy: ImageBasePolicy,
    hardware: HardwareImageCommit<'_, F>,
) -> Result<ImageLoadSummary, ImageLoadError>
where
    F: FnMut() -> Option<u64>,
{
    let summary = load_image_into_process(process, source, frames, modules, physical, base_policy)?;
    unsafe {
        process
            .address_space()
            .map_existing_pages_hardware_identity(
                hardware.root_physical,
                summary.image.base_address,
                summary.image.page_count,
                hardware.allocate_table,
            )
    }
    .map_err(|error| ImageLoadError::Mapping(error.into()))?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use north_abi::pe::{DOS_MAGIC, IMAGE_FILE_MACHINE_AMD64, PE32PLUS_MAGIC, PE_SIGNATURE};
    use north_hal_x64::paging::translate_identity;
    use north_mm::PAGE_SIZE;
    use north_ps::image_imports::ModuleTable;
    use north_ps::image_reloc::PhysicalMemoryAccess;
    use std::vec;
    use std::vec::Vec;

    const PREFERRED_BASE: u64 = 0x1_4000_0000;

    #[repr(align(4096))]
    struct Frame([u8; 4096]);

    struct DirectMemory;

    impl PhysicalMemoryAccess for DirectMemory {
        fn read(&mut self, address: u64, output: &mut [u8]) {
            unsafe {
                core::ptr::copy_nonoverlapping(
                    address as *const u8,
                    output.as_mut_ptr(),
                    output.len(),
                );
            }
        }

        fn write(&mut self, address: u64, bytes: &[u8]) {
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
            }
        }
    }

    fn fixture() -> Vec<u8> {
        let mut data = vec![0; 0x400];
        data[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(&PE_SIGNATURE.to_le_bytes());
        data[0x84..0x86].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        data[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        data[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        data[0x98..0x9a].copy_from_slice(&PE32PLUS_MAGIC.to_le_bytes());
        data[0xa8..0xac].copy_from_slice(&0x1000u32.to_le_bytes());
        data[0xb0..0xb8].copy_from_slice(&PREFERRED_BASE.to_le_bytes());
        data[0xb8..0xbc].copy_from_slice(&0x1000u32.to_le_bytes());
        data[0xbc..0xc0].copy_from_slice(&0x200u32.to_le_bytes());
        data[0xd0..0xd4].copy_from_slice(&0x2000u32.to_le_bytes());
        data[0xd4..0xd8].copy_from_slice(&0x200u32.to_le_bytes());
        let section = 0x188;
        data[section..section + 5].copy_from_slice(b".text");
        data[section + 8..section + 12].copy_from_slice(&0x180u32.to_le_bytes());
        data[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[section + 16..section + 20].copy_from_slice(&0x100u32.to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        data[section + 36..section + 40].copy_from_slice(&0xe000_0000u32.to_le_bytes());
        data[0x200..0x208].copy_from_slice(b"CODECODE");
        data
    }

    #[test]
    fn loader_pipeline_commits_sparse_image_pages_to_hardware_permissions() {
        let data = fixture();
        let backing = [Frame([0; 4096]), Frame([0; 4096])];
        assert_eq!(backing[0].0.len(), 4096);
        let backing_frames = [
            &backing[0] as *const Frame as u64 / PAGE_SIZE,
            &backing[1] as *const Frame as u64 / PAGE_SIZE,
        ];
        let mut table = north_ps::ProcessTable::<1, 2, 2, 2>::new();
        let process_index = table
            .create_process(None, PREFERRED_BASE / PAGE_SIZE, 2)
            .unwrap();
        let process = table.process_mut(process_index).unwrap();
        let modules = ModuleTable::<1>::new();
        let mut physical = DirectMemory;
        let root = Frame([0; 4096]);
        let tables = [Frame([0; 4096]), Frame([0; 4096]), Frame([0; 4096])];
        assert_eq!(root.0.len(), 4096);
        let root_address = &root as *const Frame as u64;
        let mut next_table = 0usize;
        let mut allocate_table = || {
            let frame = tables.get(next_table)?;
            next_table += 1;
            Some(frame as *const Frame as u64)
        };
        let summary = unsafe {
            load_image_into_process_hardware_identity(
                process,
                &data,
                &backing_frames,
                &modules,
                &mut physical,
                ImageBasePolicy::RequirePreferred,
                HardwareImageCommit {
                    root_physical: root_address,
                    allocate_table: &mut allocate_table,
                },
            )
        }
        .unwrap();
        assert_eq!(summary.image.base_address, PREFERRED_BASE);
        assert_eq!(summary.image.entry_point, PREFERRED_BASE + 0x1000);
        let header = unsafe { translate_identity(root_address, summary.image.base_address) }
            .unwrap()
            .unwrap();
        let text = unsafe { translate_identity(root_address, summary.image.entry_point) }
            .unwrap()
            .unwrap();
        assert!(header.user_accessible);
        assert!(!header.writable);
        assert!(!header.executable);
        assert!(text.user_accessible);
        assert!(text.writable);
        assert!(text.executable);
        let copied = unsafe {
            core::ptr::read_unaligned((&backing[1] as *const Frame as u64) as *const [u8; 8])
        };
        assert_eq!(&copied, b"CODECODE");
    }
}
