// SPDX-License-Identifier: MIT OR Apache-2.0
//! PE32+ base-relocation application foundation.
//!
//! This applies documented x64 DIR64 relocations through sparse process
//! address-space mappings. It remains internal loader infrastructure rather
//! than exact Windows loader behavior.

use north_abi::pe::{
    BaseRelocationIter, PeError, PeImage64, IMAGE_REL_BASED_ABSOLUTE, IMAGE_REL_BASED_DIR64,
};
use north_mm::address_space::{AddressSpace, AddressSpaceError};

use crate::image_layout::ImageLayout;

/// Minimal physical-memory access abstraction required by relocation fixups.
pub trait PhysicalMemoryAccess {
    fn read(&mut self, address: u64, output: &mut [u8]);
    fn write(&mut self, address: u64, bytes: &[u8]);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelocationError {
    Pe(PeError),
    AddressSpace(AddressSpaceError),
    MissingRelocations,
    UnsupportedRelocationType(u8),
    TargetOutsideImage,
    RvaOverflow,
}

impl From<PeError> for RelocationError {
    fn from(error: PeError) -> Self {
        Self::Pe(error)
    }
}

impl From<AddressSpaceError> for RelocationError {
    fn from(error: AddressSpaceError) -> Self {
        Self::AddressSpace(error)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RelocationSummary {
    pub applied: usize,
    pub skipped: usize,
}

fn dir64_target(page_rva: u32, offset: u16, size_of_image: u32) -> Result<u32, RelocationError> {
    let target = page_rva
        .checked_add(u32::from(offset))
        .ok_or(RelocationError::RvaOverflow)?;
    let end = target.checked_add(8).ok_or(RelocationError::RvaOverflow)?;
    if end > size_of_image {
        return Err(RelocationError::TargetOutsideImage);
    }
    Ok(target)
}

fn validate_blocks(
    relocations: &mut BaseRelocationIter<'_>,
    size_of_image: u32,
) -> Result<(), RelocationError> {
    while let Some(block) = relocations.next_block()? {
        for entry in block.entries() {
            match entry.relocation_type {
                IMAGE_REL_BASED_ABSOLUTE => {}
                IMAGE_REL_BASED_DIR64 => {
                    dir64_target(block.page_rva, entry.offset, size_of_image)?;
                }
                other => return Err(RelocationError::UnsupportedRelocationType(other)),
            }
        }
    }
    Ok(())
}

/// Apply x64 DIR64 base relocations after validating every target. ABSOLUTE
/// entries are padding and skipped. The physical-memory callbacks operate on
/// physical byte addresses; validation happens before the first mutation so a
/// malformed relocation table cannot partially relocate an image.
pub fn apply_base_relocations<const RANGES: usize, const PAGES: usize>(
    image: &PeImage64<'_>,
    layout: &ImageLayout,
    space: &AddressSpace<RANGES, PAGES>,
    loaded_base: u64,
    physical: &mut impl PhysicalMemoryAccess,
) -> Result<RelocationSummary, RelocationError> {
    let delta = loaded_base.wrapping_sub(layout.image_base);
    if delta == 0 {
        return Ok(RelocationSummary::default());
    }
    let Some(mut validation) = image.base_relocations()? else {
        return Err(RelocationError::MissingRelocations);
    };
    validate_blocks(&mut validation, layout.size_of_image)?;

    let Some(mut relocations) = image.base_relocations()? else {
        return Err(RelocationError::MissingRelocations);
    };
    let mut summary = RelocationSummary::default();
    while let Some(block) = relocations.next_block()? {
        for entry in block.entries() {
            match entry.relocation_type {
                IMAGE_REL_BASED_ABSOLUTE => summary.skipped += 1,
                IMAGE_REL_BASED_DIR64 => {
                    let target_rva =
                        dir64_target(block.page_rva, entry.offset, layout.size_of_image)?;
                    let target = loaded_base
                        .checked_add(u64::from(target_rva))
                        .ok_or(RelocationError::RvaOverflow)?;
                    let mut bytes = [0u8; 8];
                    space.read_virtual(target, &mut bytes, &mut |address, output| {
                        physical.read(address, output);
                    })?;
                    let relocated = u64::from_le_bytes(bytes).wrapping_add(delta);
                    space.write_virtual_initialization(
                        target,
                        &relocated.to_le_bytes(),
                        &mut |address, input| {
                            physical.write(address, input);
                        },
                    )?;
                    summary.applied += 1;
                }
                other => return Err(RelocationError::UnsupportedRelocationType(other)),
            }
        }
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::image_layout::plan_image_layout;
    use crate::process_image::map_image_into_address_space;
    use north_abi::pe::{DOS_MAGIC, IMAGE_FILE_MACHINE_AMD64, PE32PLUS_MAGIC, PE_SIGNATURE};
    use north_mm::address_space::AddressSpace;
    use north_mm::PAGE_SIZE;
    use std::vec;
    use std::vec::Vec;

    const PREFERRED_BASE: u64 = 0x1_4000_0000;

    struct HostMemory<'a> {
        bytes: &'a mut [u8],
    }

    impl PhysicalMemoryAccess for HostMemory<'_> {
        fn read(&mut self, address: u64, output: &mut [u8]) {
            output.copy_from_slice(&self.bytes[address as usize..address as usize + output.len()]);
        }

        fn write(&mut self, address: u64, bytes: &[u8]) {
            self.bytes[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
        }
    }

    fn fixture() -> Vec<u8> {
        let mut data = std::vec![0; 0x400];
        data[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(&PE_SIGNATURE.to_le_bytes());
        data[0x84..0x86].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        data[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        data[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        data[0x98..0x9a].copy_from_slice(&PE32PLUS_MAGIC.to_le_bytes());
        data[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        data[0xa8..0xac].copy_from_slice(&0x1000u32.to_le_bytes());
        data[0xb0..0xb8].copy_from_slice(&PREFERRED_BASE.to_le_bytes());
        data[0xb8..0xbc].copy_from_slice(&0x1000u32.to_le_bytes());
        data[0xbc..0xc0].copy_from_slice(&0x200u32.to_le_bytes());
        data[0xd0..0xd4].copy_from_slice(&0x2000u32.to_le_bytes());
        data[0xd4..0xd8].copy_from_slice(&0x200u32.to_le_bytes());
        data[0x130..0x134].copy_from_slice(&0x10d0u32.to_le_bytes());
        data[0x134..0x138].copy_from_slice(&12u32.to_le_bytes());
        let section = 0x188;
        data[section..section + 5].copy_from_slice(b".text");
        data[section + 8..section + 12].copy_from_slice(&0x180u32.to_le_bytes());
        data[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[section + 16..section + 20].copy_from_slice(&0x100u32.to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        data[0x240..0x248].copy_from_slice(&(PREFERRED_BASE + 0x1234).to_le_bytes());
        data[0x2d0..0x2d4].copy_from_slice(&0x1000u32.to_le_bytes());
        data[0x2d4..0x2d8].copy_from_slice(&12u32.to_le_bytes());
        data[0x2d8..0x2da].copy_from_slice(&0xa040u16.to_le_bytes());
        data[0x2da..0x2dc].copy_from_slice(&0u16.to_le_bytes());
        data
    }

    #[test]
    fn dir64_relocations_are_validated_then_applied_through_sparse_pages() {
        let data = fixture();
        let pe = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&pe).unwrap();
        let mut space = AddressSpace::<8, 4>::new(0x1000, 0x100).unwrap();
        let mut physical_bytes = vec![0; 0x20 * PAGE_SIZE as usize];
        let mut physical = HostMemory {
            bytes: &mut physical_bytes,
        };
        let loaded = map_image_into_address_space(
            &pe,
            &data,
            &layout,
            &mut space,
            &[8, 9],
            &mut |address, bytes| {
                physical.write(address, bytes);
            },
        )
        .unwrap();
        assert_ne!(loaded.base_address, PREFERRED_BASE);
        let summary =
            apply_base_relocations(&pe, &layout, &space, loaded.base_address, &mut physical)
                .unwrap();
        assert_eq!(
            summary,
            RelocationSummary {
                applied: 1,
                skipped: 1
            }
        );
        let patched = u64::from_le_bytes(
            physical.bytes[9 * PAGE_SIZE as usize + 0x40..9 * PAGE_SIZE as usize + 0x48]
                .try_into()
                .unwrap(),
        );
        assert_eq!(patched, loaded.base_address + 0x1234);
    }

    #[test]
    fn unsupported_relocation_types_are_rejected_before_mutation() {
        let mut data = fixture();
        data[0x2d8..0x2da].copy_from_slice(&0x9040u16.to_le_bytes());
        let pe = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&pe).unwrap();
        let mut space = AddressSpace::<8, 4>::new(0x1000, 0x100).unwrap();
        let mut physical_bytes = vec![0; 0x20 * PAGE_SIZE as usize];
        let mut physical = HostMemory {
            bytes: &mut physical_bytes,
        };
        let loaded = map_image_into_address_space(
            &pe,
            &data,
            &layout,
            &mut space,
            &[8, 9],
            &mut |address, bytes| {
                physical.write(address, bytes);
            },
        )
        .unwrap();
        let before = physical.bytes.to_vec();
        let result =
            apply_base_relocations(&pe, &layout, &space, loaded.base_address, &mut physical);
        assert_eq!(result, Err(RelocationError::UnsupportedRelocationType(9)));
        assert_eq!(physical.bytes, before.as_slice());
    }
}
