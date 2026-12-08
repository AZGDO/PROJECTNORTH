// SPDX-License-Identifier: MIT OR Apache-2.0
//! Process image mapping integration foundation.
//!
//! This connects PE layout planning, virtual reservation, sparse backing-frame
//! metadata, and byte copying in a deterministic host-testable model. It is not
//! yet the production loader: hardware page-table mutation, copy-on-write,
//! relocations, import resolution, TLS, SEH metadata, exact loader ordering,
//! and process object integration remain separate milestones.

use north_abi::pe::PeImage64;
use north_mm::address_space::{AddressSpace, AddressSpaceError, PagePermissions};
use north_mm::{bytes_to_frames, PAGE_SIZE};

use crate::image_layout::{ImageLayout, ImageLayoutError};

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessImageError {
    Layout(ImageLayoutError),
    PreferredBaseUnavailable,
    AddressSpace(AddressSpaceError),
    InvalidImageSize,
    InsufficientFrames,
    SourceTruncated,
    RvaOverflow,
}

impl From<ImageLayoutError> for ProcessImageError {
    fn from(error: ImageLayoutError) -> Self {
        Self::Layout(error)
    }
}

impl From<AddressSpaceError> for ProcessImageError {
    fn from(error: AddressSpaceError) -> Self {
        Self::AddressSpace(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImageBasePolicy {
    /// Use the PE preferred base when it is page aligned and available;
    /// otherwise select any suitable range in the process address space.
    PreferredOrAny,
    /// Fail unless the exact page-aligned preferred base can be reserved.
    RequirePreferred,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LoadedImage {
    pub base_address: u64,
    pub used_preferred_base: bool,
    pub entry_point: u64,
    pub page_count: u64,
}

fn copy_len(virtual_size: u32, raw_size: u32) -> u32 {
    if virtual_size == 0 {
        raw_size
    } else {
        raw_size.min(virtual_size)
    }
}

fn validate_copy_inputs(
    image: &PeImage64<'_>,
    source: &[u8],
    layout: &ImageLayout,
) -> Result<(), ProcessImageError> {
    if layout.size_of_image == 0 {
        return Err(ProcessImageError::InvalidImageSize);
    }
    let header_len = (image.optional.size_of_headers).min(layout.size_of_image) as usize;
    if source.len() < header_len {
        return Err(ProcessImageError::SourceTruncated);
    }
    for section in layout.sections() {
        let len = copy_len(section.virtual_size, section.raw_size);
        let raw_end = section
            .raw_pointer
            .checked_add(len)
            .ok_or(ProcessImageError::RvaOverflow)?;
        if source.len() < raw_end as usize {
            return Err(ProcessImageError::SourceTruncated);
        }
    }
    Ok(())
}

fn permissions_for_rva(layout: &ImageLayout, rva: u32) -> PagePermissions {
    for section in layout.sections() {
        if rva >= section.virtual_address && section.end_rva().is_some_and(|end| rva < end) {
            return PagePermissions {
                user_accessible: true,
                writable: section.characteristics & IMAGE_SCN_MEM_WRITE != 0,
                executable: section.characteristics & IMAGE_SCN_MEM_EXECUTE != 0,
            };
        }
    }
    PagePermissions {
        user_accessible: true,
        writable: false,
        executable: false,
    }
}

/// Reserve, backing-map, zero, and copy a planned PE image into sparse
/// address-space metadata. `frames` must supply at least one physical frame
/// per allocated virtual page. The physical writer receives physical byte
/// addresses and bytes, allowing tests or future HAL integration to decide how
/// physical memory is accessed.
pub fn map_image_into_address_space<const RANGES: usize, const PAGES: usize, F>(
    image: &PeImage64<'_>,
    source: &[u8],
    layout: &ImageLayout,
    space: &mut AddressSpace<RANGES, PAGES>,
    frames: &[u64],
    write_physical: &mut F,
) -> Result<LoadedImage, ProcessImageError>
where
    F: FnMut(u64, &[u8]),
{
    map_image_into_address_space_with_policy(
        image,
        source,
        layout,
        space,
        frames,
        write_physical,
        ImageBasePolicy::PreferredOrAny,
    )
}

/// Map with explicit preferred-base policy.
pub fn map_image_into_address_space_with_policy<const RANGES: usize, const PAGES: usize, F>(
    image: &PeImage64<'_>,
    source: &[u8],
    layout: &ImageLayout,
    space: &mut AddressSpace<RANGES, PAGES>,
    frames: &[u64],
    write_physical: &mut F,
    base_policy: ImageBasePolicy,
) -> Result<LoadedImage, ProcessImageError>
where
    F: FnMut(u64, &[u8]),
{
    validate_copy_inputs(image, source, layout)?;
    let page_count = bytes_to_frames(u64::from(layout.size_of_image))
        .ok_or(ProcessImageError::InvalidImageSize)?;
    if (frames.len() as u64) < page_count {
        return Err(ProcessImageError::InsufficientFrames);
    }

    let preferred_base = (layout.image_base % PAGE_SIZE == 0).then_some(layout.image_base);
    let (base_address, used_preferred_base) = match (base_policy, preferred_base) {
        (ImageBasePolicy::RequirePreferred, Some(preferred)) => (
            space
                .reserve_at_pages(preferred, page_count)
                .map_err(|_| ProcessImageError::PreferredBaseUnavailable)?,
            true,
        ),
        (ImageBasePolicy::RequirePreferred, None) => {
            return Err(ProcessImageError::PreferredBaseUnavailable);
        }
        (ImageBasePolicy::PreferredOrAny, Some(preferred)) => {
            match space.reserve_at_pages(preferred, page_count) {
                Ok(base) => (base, true),
                Err(_) => (space.reserve_pages(page_count, 1)?, false),
            }
        }
        (ImageBasePolicy::PreferredOrAny, None) => (space.reserve_pages(page_count, 1)?, false),
    };
    let frame_pages =
        &frames[..usize::try_from(page_count).map_err(|_| ProcessImageError::InvalidImageSize)?];
    space
        .map_reserved_pages_with(base_address, frame_pages, |page_index| {
            let rva = (page_index as u64)
                .checked_mul(PAGE_SIZE)
                .and_then(|value| u32::try_from(value).ok())
                .unwrap_or(u32::MAX);
            permissions_for_rva(layout, rva)
        })
        .inspect_err(|_| {
            let _ = space.unmap_and_free(base_address, page_count);
        })?;

    let zeroes = [0u8; PAGE_SIZE as usize];
    for page in 0..page_count {
        space
            .write_virtual_initialization(base_address + page * PAGE_SIZE, &zeroes, write_physical)
            .map_err(ProcessImageError::AddressSpace)?;
    }

    let header_len = (image.optional.size_of_headers).min(layout.size_of_image) as usize;
    space
        .write_virtual_initialization(base_address, &source[..header_len], write_physical)
        .map_err(ProcessImageError::AddressSpace)?;
    for section in layout.sections() {
        let len = copy_len(section.virtual_size, section.raw_size) as usize;
        if len == 0 {
            continue;
        }
        let raw_start = section.raw_pointer as usize;
        let destination = base_address
            .checked_add(u64::from(section.virtual_address))
            .ok_or(ProcessImageError::RvaOverflow)?;
        space
            .write_virtual_initialization(
                destination,
                &source[raw_start..raw_start + len],
                write_physical,
            )
            .map_err(ProcessImageError::AddressSpace)?;
    }

    Ok(LoadedImage {
        base_address,
        used_preferred_base,
        entry_point: base_address + u64::from(layout.entry_point_rva),
        page_count,
    })
}

/// Map a planned PE image into the address space owned by a process object.
/// The process retains ownership of the reservation and sparse backing metadata.
pub fn map_image_into_process<
    const VIRTUAL_RANGES: usize,
    const MAPPED_PAGES: usize,
    const HANDLES: usize,
    F,
>(
    process: &mut crate::Process<VIRTUAL_RANGES, MAPPED_PAGES, HANDLES>,
    image: &PeImage64<'_>,
    source: &[u8],
    layout: &ImageLayout,
    frames: &[u64],
    write_physical: &mut F,
) -> Result<LoadedImage, ProcessImageError>
where
    F: FnMut(u64, &[u8]),
{
    map_image_into_process_with_policy(
        process,
        image,
        source,
        layout,
        frames,
        write_physical,
        ImageBasePolicy::PreferredOrAny,
    )
}

/// Map into a process with explicit preferred-base policy.
pub fn map_image_into_process_with_policy<
    const VIRTUAL_RANGES: usize,
    const MAPPED_PAGES: usize,
    const HANDLES: usize,
    F,
>(
    process: &mut crate::Process<VIRTUAL_RANGES, MAPPED_PAGES, HANDLES>,
    image: &PeImage64<'_>,
    source: &[u8],
    layout: &ImageLayout,
    frames: &[u64],
    write_physical: &mut F,
    base_policy: ImageBasePolicy,
) -> Result<LoadedImage, ProcessImageError>
where
    F: FnMut(u64, &[u8]),
{
    map_image_into_address_space_with_policy(
        image,
        source,
        layout,
        process.address_space_mut(),
        frames,
        write_physical,
        base_policy,
    )
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::image_layout::{plan_image_layout, ImageLayoutError};
    use north_abi::pe::{DOS_MAGIC, IMAGE_FILE_MACHINE_AMD64, PE32PLUS_MAGIC, PE_SIGNATURE};
    use north_mm::address_space::AddressSpace;
    use std::vec;
    use std::vec::Vec;

    fn fixture() -> Vec<u8> {
        let mut data = std::vec![0; 0x400];
        data[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(&PE_SIGNATURE.to_le_bytes());
        data[0x84..0x86].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        data[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        data[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        data[0x98..0x9a].copy_from_slice(&PE32PLUS_MAGIC.to_le_bytes());
        data[0xa8..0xac].copy_from_slice(&0x1000u32.to_le_bytes());
        data[0xb0..0xb8].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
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
    fn image_mapping_integrates_virtual_frames_permissions_and_copying() {
        let data = fixture();
        let pe = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&pe).unwrap();
        let mut space = AddressSpace::<8, 4>::new(0x1000, 0x100).unwrap();
        let mut physical = vec![0xaa; 0x20 * PAGE_SIZE as usize];
        let loaded = map_image_into_address_space(
            &pe,
            &data,
            &layout,
            &mut space,
            &[8, 9],
            &mut |address, bytes| {
                physical[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
            },
        )
        .unwrap();
        assert_eq!(loaded.page_count, 2);
        assert_eq!(loaded.entry_point, loaded.base_address + 0x1000);
        let header_mapping = space
            .mapping_for_page(loaded.base_address / PAGE_SIZE)
            .unwrap();
        assert!(!header_mapping.permissions.writable);
        assert!(!header_mapping.permissions.executable);
        let text_mapping = space
            .mapping_for_page((loaded.base_address + 0x1000) / PAGE_SIZE)
            .unwrap();
        assert!(text_mapping.permissions.writable);
        assert!(text_mapping.permissions.executable);
        assert_eq!(
            &physical[8 * PAGE_SIZE as usize..8 * PAGE_SIZE as usize + 2],
            &DOS_MAGIC.to_le_bytes()
        );
        assert_eq!(
            &physical[9 * PAGE_SIZE as usize..9 * PAGE_SIZE as usize + 8],
            b"CODECODE"
        );
        assert_eq!(
            &physical[9 * PAGE_SIZE as usize + 0x100..9 * PAGE_SIZE as usize + 0x180],
            &[0; 0x80]
        );
    }

    #[test]
    fn insufficient_frames_and_truncated_sections_are_rejected() {
        let data = fixture();
        let pe = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&pe).unwrap();
        let mut space = AddressSpace::<8, 4>::new(0x1000, 0x100).unwrap();
        let mut writer = |_address: u64, _bytes: &[u8]| {};
        assert_eq!(
            map_image_into_address_space(&pe, &data, &layout, &mut space, &[8], &mut writer),
            Err(ProcessImageError::InsufficientFrames)
        );
        let truncated = &data[..0x280];
        assert_eq!(
            map_image_into_address_space(&pe, truncated, &layout, &mut space, &[8, 9], &mut writer),
            Err(ProcessImageError::SourceTruncated)
        );
    }

    #[test]
    fn non_page_aligned_size_of_image_rounds_up_to_whole_pages() {
        let mut data = fixture();
        // Section spans 0x1000..0x1200, so 0x1200 is the smallest legal image size.
        data[0xd0..0xd4].copy_from_slice(&0x1200u32.to_le_bytes());
        let pe = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&pe).unwrap();
        assert_eq!(layout.size_of_image, 0x1200);
        let mut space = AddressSpace::<8, 4>::new(0x1000, 0x100).unwrap();
        let mut physical = vec![0xaa; 0x20 * PAGE_SIZE as usize];
        let loaded = map_image_into_address_space(
            &pe,
            &data,
            &layout,
            &mut space,
            &[8, 9],
            &mut |address, bytes| {
                physical[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
            },
        )
        .unwrap();
        assert_eq!(loaded.page_count, 2);
        assert!(space.is_allocated(loaded.base_address / PAGE_SIZE, 2));
        assert_eq!(space.mapped_page_count(), 2);
        assert_eq!(space.free_pages(), 0xfe);
    }

    #[test]
    fn overlapping_section_destination_ranges_are_rejected_by_layout_precondition() {
        let mut data = fixture();
        data[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        // Second section header starts at 0x1b0; overlap the first section's span.
        let second = 0x188 + 40;
        data[second..second + 5].copy_from_slice(b".data");
        data[second + 8..second + 12].copy_from_slice(&0x100u32.to_le_bytes());
        // Same page-aligned start as the first section: overlap, not misalignment.
        data[second + 12..second + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[second + 16..second + 20].copy_from_slice(&0x100u32.to_le_bytes());
        data[second + 36..second + 40].copy_from_slice(&0xc000_0040u32.to_le_bytes());
        let pe = PeImage64::parse(&data).unwrap();
        assert_eq!(
            plan_image_layout(&pe).err(),
            Some(ImageLayoutError::SectionOverlap)
        );
    }

    #[test]
    fn zero_size_sections_are_skipped_without_copy_errors() {
        let mut data = fixture();
        // virtual_size = raw_size = 0: the planner admits it and the mapper must
        // neither copy nor reject it. The entry point moves to RVA 0 because the
        // empty section no longer contains RVA 0x1000.
        data[0x188 + 8..0x188 + 12].copy_from_slice(&0u32.to_le_bytes());
        data[0x188 + 16..0x188 + 20].copy_from_slice(&0u32.to_le_bytes());
        data[0xa8..0xac].copy_from_slice(&0u32.to_le_bytes());
        let pe = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&pe).unwrap();
        let section = layout.sections().next().unwrap();
        assert_eq!(section.end_rva(), Some(0x1000));
        let mut space = AddressSpace::<8, 4>::new(0x1000, 0x100).unwrap();
        let mut physical = vec![0u8; 0x20 * PAGE_SIZE as usize];
        let loaded = map_image_into_address_space(
            &pe,
            &data,
            &layout,
            &mut space,
            &[8, 9],
            &mut |address, bytes| {
                physical[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
            },
        )
        .unwrap();
        assert_eq!(loaded.page_count, 2);
        assert_eq!(
            &physical[8 * PAGE_SIZE as usize..8 * PAGE_SIZE as usize + 2],
            &DOS_MAGIC.to_le_bytes()
        );
        assert_eq!(physical[9 * PAGE_SIZE as usize], 0);
    }

    #[test]
    fn unavailable_preferred_base_falls_back_to_any_range() {
        let data = fixture();
        let pe = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&pe).unwrap();
        // The address space does not contain the PE preferred base (0x1_4000_0000).
        let mut space = AddressSpace::<8, 4>::new(0x1000, 0x100).unwrap();
        let mut writer = |_address: u64, _bytes: &[u8]| {};
        let loaded = map_image_into_address_space_with_policy(
            &pe,
            &data,
            &layout,
            &mut space,
            &[8, 9],
            &mut writer,
            ImageBasePolicy::PreferredOrAny,
        )
        .unwrap();
        assert!(!loaded.used_preferred_base);
        // The address space starts at page 0x1000, i.e. byte address 0x100_0000.
        assert_eq!(loaded.base_address, 0x100_0000);
        assert_eq!(loaded.entry_point, 0x100_1000);
        assert_eq!(loaded.page_count, 2);
    }

    #[test]
    fn require_preferred_rejects_unavailable_base_before_mutation() {
        let data = fixture();
        let pe = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&pe).unwrap();
        let mut space = AddressSpace::<8, 4>::new(0x1000, 0x100).unwrap();
        let mut writer = |_address: u64, _bytes: &[u8]| {};
        assert_eq!(
            map_image_into_address_space_with_policy(
                &pe,
                &data,
                &layout,
                &mut space,
                &[8, 9],
                &mut writer,
                ImageBasePolicy::RequirePreferred,
            ),
            Err(ProcessImageError::PreferredBaseUnavailable)
        );
        assert_eq!(space.mapped_page_count(), 0);
        assert_eq!(space.free_pages(), 0x100);
    }

    #[test]
    fn preferred_base_is_used_when_available() {
        let data = fixture();
        let pe = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&pe).unwrap();
        let mut space = AddressSpace::<8, 4>::new(layout.image_base / PAGE_SIZE, 0x100).unwrap();
        let mut writer = |_address: u64, _bytes: &[u8]| {};
        let loaded = map_image_into_address_space_with_policy(
            &pe,
            &data,
            &layout,
            &mut space,
            &[8, 9],
            &mut writer,
            ImageBasePolicy::PreferredOrAny,
        )
        .unwrap();
        assert!(loaded.used_preferred_base);
        assert_eq!(loaded.base_address, layout.image_base);
        assert_eq!(loaded.entry_point, layout.image_base + 0x1000);
    }

    #[test]
    fn failed_backing_map_rolls_back_every_mapped_page() {
        let data = fixture();
        let pe = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&pe).unwrap();
        // One address-space mapping slot for a two-page image.
        let mut space = AddressSpace::<8, 1>::new(0x1000, 0x100).unwrap();
        let mut writer = |_address: u64, _bytes: &[u8]| {};
        assert_eq!(
            map_image_into_address_space(&pe, &data, &layout, &mut space, &[8, 9], &mut writer),
            Err(ProcessImageError::AddressSpace(
                AddressSpaceError::MappingTableFull
            ))
        );
        assert_eq!(space.mapped_page_count(), 0);
        assert_eq!(space.free_pages(), 0x100);
        assert!(!space.is_allocated(0x1000 / PAGE_SIZE, 2));
    }

    #[test]
    fn process_owned_mapping_retains_reservation_and_page_metadata() {
        let data = fixture();
        let pe = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&pe).unwrap();
        let mut table = crate::ProcessTable::<1, 8, 4, 2>::new();
        let process_index = table.create_process(None, 0x1000, 0x100).unwrap();
        let process = table.process_mut(process_index).unwrap();
        let mut physical = vec![0; 0x20 * PAGE_SIZE as usize];
        let loaded = map_image_into_process(
            process,
            &pe,
            &data,
            &layout,
            &[8, 9],
            &mut |address, bytes| {
                physical[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
            },
        )
        .unwrap();
        assert_eq!(process.address_space().mapped_page_count(), 2);
        assert!(process
            .address_space()
            .is_allocated(loaded.base_address / PAGE_SIZE, 2));
        assert!(process
            .address_space()
            .mapping_for_page(loaded.base_address / PAGE_SIZE)
            .is_some());
    }
}
