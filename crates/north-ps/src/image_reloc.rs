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
    use north_mm::address_space::{AddressSpace, PagePermissions};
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

    // Relocation table and relocated pointer offsets inside the fixture.
    const RELOC_DIRECTORY_SIZE_OFFSET: usize = 0x134;
    const RELOC_BLOCK_PAGE_RVA_OFFSET: usize = 0x2d0;
    const RELOC_BLOCK_SIZE_OFFSET: usize = 0x2d4;
    const RELOC_TARGET_VALUE_OFFSET: usize = 0x240;

    // The preferred base is outside the address space, so the allocator hands
    // out its first free page.
    const MAPPED_BASE: u64 = 0x0100_0000;
    // MAPPED_BASE - PREFERRED_BASE modulo 2^64.
    const WRAPPING_DELTA: u64 = 0xFFFF_FFFE_C100_0000;

    struct MappedFixture<'a> {
        image: PeImage64<'a>,
        layout: ImageLayout,
        space: AddressSpace<8, 4>,
        physical_bytes: Vec<u8>,
        base_address: u64,
    }

    /// Map the fixture into sparse pages exactly like the existing loader tests.
    fn map_fixture(data: &[u8]) -> MappedFixture<'_> {
        let image = PeImage64::parse(data).unwrap();
        let layout = plan_image_layout(&image).unwrap();
        let mut space = AddressSpace::<8, 4>::new(0x1000, 0x100).unwrap();
        let mut physical_bytes = vec![0; 0x20 * PAGE_SIZE as usize];
        let base_address = {
            let mut physical = HostMemory {
                bytes: &mut physical_bytes,
            };
            map_image_into_address_space(
                &image,
                data,
                &layout,
                &mut space,
                &[8, 9],
                &mut |address, bytes| {
                    physical.write(address, bytes);
                },
            )
            .unwrap()
            .base_address
        };
        assert_eq!(base_address, MAPPED_BASE);
        MappedFixture {
            image,
            layout,
            space,
            physical_bytes,
            base_address,
        }
    }

    /// Read a qword from the mapped image at `rva`. The fixture maps image page
    /// `n` to physical frame `8 + n`.
    fn mapped_qword(bytes: &[u8], rva: usize) -> u64 {
        let start = 8 * PAGE_SIZE as usize + rva;
        u64::from_le_bytes(bytes[start..start + 8].try_into().unwrap())
    }

    #[test]
    fn dir64_target_accepts_the_last_eight_bytes_and_reports_exact_overflow_errors() {
        assert_eq!(dir64_target(0x1000, 0x40, 0x2000), Ok(0x1040));
        // A target whose end equals size_of_image is still inside.
        assert_eq!(dir64_target(0x1ff8, 0, 0x2000), Ok(0x1ff8));
        assert_eq!(
            dir64_target(0x1ff8, 1, 0x2000),
            Err(RelocationError::TargetOutsideImage)
        );
        assert_eq!(
            dir64_target(0x2000, 0, 0x2000),
            Err(RelocationError::TargetOutsideImage)
        );
        // page_rva + offset overflows u32.
        assert_eq!(
            dir64_target(u32::MAX, 1, u32::MAX),
            Err(RelocationError::RvaOverflow)
        );
        // target + 8 overflows u32 after a successful page_rva + offset.
        assert_eq!(
            dir64_target(u32::MAX - 7, 0, u32::MAX),
            Err(RelocationError::RvaOverflow)
        );
    }

    #[test]
    fn block_size_smaller_than_header_is_rejected_with_invalid_section_bounds() {
        let mut data = fixture();
        data[RELOC_BLOCK_SIZE_OFFSET..RELOC_BLOCK_SIZE_OFFSET + 4]
            .copy_from_slice(&6u32.to_le_bytes());
        let mut mapped = map_fixture(&data);
        let before = mapped.physical_bytes.clone();
        let mut physical = HostMemory {
            bytes: &mut mapped.physical_bytes,
        };
        let result = apply_base_relocations(
            &mapped.image,
            &mapped.layout,
            &mapped.space,
            mapped.base_address,
            &mut physical,
        );
        assert_eq!(
            result,
            Err(RelocationError::Pe(PeError::InvalidSectionBounds))
        );
        assert_eq!(physical.bytes, before.as_slice());
    }

    #[test]
    fn zero_entry_block_is_handled_as_an_empty_summary() {
        let mut data = fixture();
        // Make the eight-byte block the entire directory so the iterator ends
        // exactly at the block boundary instead of reading a truncated header.
        data[RELOC_DIRECTORY_SIZE_OFFSET..RELOC_DIRECTORY_SIZE_OFFSET + 4]
            .copy_from_slice(&8u32.to_le_bytes());
        data[RELOC_BLOCK_SIZE_OFFSET..RELOC_BLOCK_SIZE_OFFSET + 4]
            .copy_from_slice(&8u32.to_le_bytes());
        let mut mapped = map_fixture(&data);
        let before = mapped.physical_bytes.clone();
        let mut physical = HostMemory {
            bytes: &mut mapped.physical_bytes,
        };
        let result = apply_base_relocations(
            &mapped.image,
            &mapped.layout,
            &mapped.space,
            mapped.base_address,
            &mut physical,
        );
        assert_eq!(
            result,
            Ok(RelocationSummary {
                applied: 0,
                skipped: 0
            })
        );
        assert_eq!(physical.bytes, before.as_slice());
    }

    #[test]
    fn relocation_beyond_size_of_image_is_rejected_before_mutation() {
        let mut data = fixture();
        data[RELOC_BLOCK_PAGE_RVA_OFFSET..RELOC_BLOCK_PAGE_RVA_OFFSET + 4]
            .copy_from_slice(&0x2000u32.to_le_bytes());
        let mut mapped = map_fixture(&data);
        let before = mapped.physical_bytes.clone();
        let mut physical = HostMemory {
            bytes: &mut mapped.physical_bytes,
        };
        let result = apply_base_relocations(
            &mapped.image,
            &mapped.layout,
            &mapped.space,
            mapped.base_address,
            &mut physical,
        );
        assert_eq!(result, Err(RelocationError::TargetOutsideImage));
        assert_eq!(physical.bytes, before.as_slice());
    }

    #[test]
    fn target_inside_image_but_outside_sections_is_applied() {
        // `dir64_target` validates only `size_of_image`; it does not check
        // section membership, and the loader maps every image page. A target in
        // the gap after .text is therefore relocated, not rejected.
        let mut data = fixture();
        data[RELOC_BLOCK_PAGE_RVA_OFFSET..RELOC_BLOCK_PAGE_RVA_OFFSET + 4]
            .copy_from_slice(&0x1800u32.to_le_bytes());
        let mut mapped = map_fixture(&data);
        let mut physical = HostMemory {
            bytes: &mut mapped.physical_bytes,
        };
        let result = apply_base_relocations(
            &mapped.image,
            &mapped.layout,
            &mapped.space,
            mapped.base_address,
            &mut physical,
        );
        assert_eq!(
            result,
            Ok(RelocationSummary {
                applied: 1,
                skipped: 1
            })
        );
        // The target starts as zero, so only the delta is added.
        assert_eq!(mapped_qword(physical.bytes, 0x1840), WRAPPING_DELTA);
    }

    #[test]
    fn target_in_unmapped_page_is_rejected_with_unmapped() {
        let data = fixture();
        let image = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&image).unwrap();
        let mut space = AddressSpace::<8, 4>::new(0x1000, 0x100).unwrap();
        let base = space.reserve_pages(2, 1).unwrap();
        // Back only the first image page; the DIR64 target at RVA 0x1040 lives
        // in the second page.
        space
            .map_reserved_pages(
                base,
                &[8],
                PagePermissions {
                    user_accessible: true,
                    writable: true,
                    executable: false,
                },
            )
            .unwrap();
        let mut physical_bytes = vec![0; 0x20 * PAGE_SIZE as usize];
        let mut physical = HostMemory {
            bytes: &mut physical_bytes,
        };
        let result = apply_base_relocations(&image, &layout, &space, base, &mut physical);
        assert_eq!(
            result,
            Err(RelocationError::AddressSpace(AddressSpaceError::Unmapped))
        );
    }

    #[test]
    fn delta_and_value_addition_wrap_modulo_two_to_the_64() {
        let mut data = fixture();
        data[RELOC_TARGET_VALUE_OFFSET..RELOC_TARGET_VALUE_OFFSET + 8]
            .copy_from_slice(&u64::MAX.to_le_bytes());
        let mut mapped = map_fixture(&data);
        let mut physical = HostMemory {
            bytes: &mut mapped.physical_bytes,
        };
        let result = apply_base_relocations(
            &mapped.image,
            &mapped.layout,
            &mapped.space,
            mapped.base_address,
            &mut physical,
        );
        assert_eq!(
            result,
            Ok(RelocationSummary {
                applied: 1,
                skipped: 1
            })
        );
        let patched = mapped_qword(physical.bytes, 0x1040);
        let delta = mapped.base_address.wrapping_sub(mapped.layout.image_base);
        // The mapped base is below the preferred base, so the delta is a huge
        // wrapped u64, and adding it to u64::MAX wraps past zero.
        assert_eq!(delta, WRAPPING_DELTA);
        assert_eq!(patched, u64::MAX.wrapping_add(delta));
        assert_eq!(patched, 0xFFFF_FFFE_C0FF_FFFF);
    }

    #[test]
    fn applying_twice_is_not_idempotent_and_shifts_by_delta_again() {
        let data = fixture();
        let mut mapped = map_fixture(&data);
        let mut physical = HostMemory {
            bytes: &mut mapped.physical_bytes,
        };
        let first = apply_base_relocations(
            &mapped.image,
            &mapped.layout,
            &mapped.space,
            mapped.base_address,
            &mut physical,
        );
        assert_eq!(
            first,
            Ok(RelocationSummary {
                applied: 1,
                skipped: 1
            })
        );
        let once = mapped_qword(physical.bytes, 0x1040);
        assert_eq!(once, MAPPED_BASE + 0x1234);
        let second = apply_base_relocations(
            &mapped.image,
            &mapped.layout,
            &mapped.space,
            mapped.base_address,
            &mut physical,
        );
        assert_eq!(
            second,
            Ok(RelocationSummary {
                applied: 1,
                skipped: 1
            })
        );
        let twice = mapped_qword(physical.bytes, 0x1040);
        // The second apply re-reads the already-relocated value and adds the
        // delta again; it does not detect prior relocation.
        assert_ne!(twice, once);
        assert_eq!(twice, once.wrapping_add(WRAPPING_DELTA));
        assert_eq!(twice, 0xFFFF_FFFE_C200_1234);
    }

    #[test]
    fn loaded_base_plus_target_rva_overflow_is_rejected_with_rva_overflow() {
        let data = fixture();
        let mut mapped = map_fixture(&data);
        let before = mapped.physical_bytes.clone();
        let mut physical = HostMemory {
            bytes: &mut mapped.physical_bytes,
        };
        let result = apply_base_relocations(
            &mapped.image,
            &mapped.layout,
            &mapped.space,
            u64::MAX,
            &mut physical,
        );
        assert_eq!(result, Err(RelocationError::RvaOverflow));
        assert_eq!(physical.bytes, before.as_slice());
    }
}
