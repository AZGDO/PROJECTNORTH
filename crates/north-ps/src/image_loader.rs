// SPDX-License-Identifier: MIT OR Apache-2.0
//! Consolidated process-image loading pipeline foundation.
//!
//! The pipeline composes structural parsing, layout planning, process-owned
//! sparse mapping, base relocation, and bounded import resolution. It remains
//! an internal host-testable loader foundation rather than the production NT
//! loader.

use north_abi::pe::{PeError, PeImage64};

use crate::image_imports::{resolve_image_imports, ImportError, ImportSummary, ModuleTable};
use crate::image_layout::{plan_image_layout, ImageLayoutError};
use crate::image_reloc::{
    apply_base_relocations, PhysicalMemoryAccess, RelocationError, RelocationSummary,
};
use crate::process_image::{
    map_image_into_process_with_policy, ImageBasePolicy, LoadedImage, ProcessImageError,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImageLoadError {
    Pe(PeError),
    Layout(ImageLayoutError),
    Mapping(ProcessImageError),
    Relocation(RelocationError),
    Import(ImportError),
}

impl From<PeError> for ImageLoadError {
    fn from(error: PeError) -> Self {
        Self::Pe(error)
    }
}

impl From<ImageLayoutError> for ImageLoadError {
    fn from(error: ImageLayoutError) -> Self {
        Self::Layout(error)
    }
}

impl From<ProcessImageError> for ImageLoadError {
    fn from(error: ProcessImageError) -> Self {
        Self::Mapping(error)
    }
}

impl From<RelocationError> for ImageLoadError {
    fn from(error: RelocationError) -> Self {
        Self::Relocation(error)
    }
}

impl From<ImportError> for ImageLoadError {
    fn from(error: ImportError) -> Self {
        Self::Import(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImageLoadSummary {
    pub image: LoadedImage,
    pub relocations: RelocationSummary,
    pub imports: ImportSummary,
}

/// Load one PE32+ image through the currently implemented deterministic
/// pipeline. Frame ownership is caller-managed; if a later stage fails, the
/// caller must treat the supplied frames as discarded because secure frame
/// release and backing-store cleanup are separate memory-manager milestones.
pub fn load_image_into_process<
    const VIRTUAL_RANGES: usize,
    const MAPPED_PAGES: usize,
    const HANDLES: usize,
    const MODULES: usize,
>(
    process: &mut crate::Process<VIRTUAL_RANGES, MAPPED_PAGES, HANDLES>,
    source: &[u8],
    frames: &[u64],
    modules: &ModuleTable<'_, MODULES>,
    physical: &mut impl PhysicalMemoryAccess,
    base_policy: ImageBasePolicy,
) -> Result<ImageLoadSummary, ImageLoadError> {
    let image = PeImage64::parse(source)?;
    let layout = plan_image_layout(&image)?;
    let loaded = map_image_into_process_with_policy(
        process,
        &image,
        source,
        &layout,
        frames,
        &mut |address, bytes| physical.write(address, bytes),
        base_policy,
    )?;
    let relocations = apply_base_relocations(
        &image,
        &layout,
        process.address_space(),
        loaded.base_address,
        physical,
    )?;
    let imports = resolve_image_imports(
        &image,
        &layout,
        process.address_space(),
        loaded.base_address,
        modules,
        physical,
    )?;
    Ok(ImageLoadSummary {
        image: loaded,
        relocations,
        imports,
    })
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use north_abi::pe::{DOS_MAGIC, IMAGE_FILE_MACHINE_AMD64, PE32PLUS_MAGIC, PE_SIGNATURE};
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
        data[0x200..0x208].copy_from_slice(b"CODECODE");
        data
    }

    #[test]
    fn pipeline_maps_at_available_preferred_base_and_composes_stage_summaries() {
        let data = fixture();
        let mut table = crate::ProcessTable::<1, 8, 4, 2>::new();
        let process_index = table
            .create_process(None, PREFERRED_BASE / PAGE_SIZE, 4)
            .unwrap();
        let process = table.process_mut(process_index).unwrap();
        let mut physical_bytes = vec![0; 0x20 * PAGE_SIZE as usize];
        let mut physical = HostMemory {
            bytes: &mut physical_bytes,
        };
        let modules = ModuleTable::<1>::new();
        let summary = load_image_into_process(
            process,
            &data,
            &[8, 9],
            &modules,
            &mut physical,
            ImageBasePolicy::RequirePreferred,
        )
        .unwrap();
        assert_eq!(summary.image.base_address, PREFERRED_BASE);
        assert!(summary.image.used_preferred_base);
        assert_eq!(summary.image.entry_point, PREFERRED_BASE + 0x1000);
        assert_eq!(summary.relocations, RelocationSummary::default());
        assert_eq!(summary.imports, ImportSummary::default());
        assert_eq!(process.address_space().mapped_page_count(), 2);
        assert_eq!(
            &physical.bytes[9 * PAGE_SIZE as usize..9 * PAGE_SIZE as usize + 8],
            b"CODECODE"
        );
    }

    #[test]
    fn require_preferred_fails_when_process_range_does_not_contain_it() {
        let data = fixture();
        let mut table = crate::ProcessTable::<1, 8, 4, 2>::new();
        let process_index = table.create_process(None, 0x1000, 4).unwrap();
        let process = table.process_mut(process_index).unwrap();
        let mut physical_bytes = vec![0; 0x20 * PAGE_SIZE as usize];
        let mut physical = HostMemory {
            bytes: &mut physical_bytes,
        };
        let modules = ModuleTable::<1>::new();
        assert_eq!(
            load_image_into_process(
                process,
                &data,
                &[8, 9],
                &modules,
                &mut physical,
                ImageBasePolicy::RequirePreferred,
            ),
            Err(ImageLoadError::Mapping(
                ProcessImageError::PreferredBaseUnavailable
            ))
        );
        assert_eq!(process.address_space().mapped_page_count(), 0);
    }

    // Malformed images must be rejected by the pipeline stage that owns each
    // failure, and a rejected load must leave no mapped pages or reservations.

    const SPACE_PAGES: usize = 4;

    fn load_with(
        data: &[u8],
        frames: &[u64],
        policy: ImageBasePolicy,
    ) -> (Result<ImageLoadSummary, ImageLoadError>, usize, u64) {
        let mut table = crate::ProcessTable::<1, 8, 4, 2>::new();
        let process_index = table
            .create_process(None, PREFERRED_BASE / PAGE_SIZE, SPACE_PAGES as u64)
            .unwrap();
        let process = table.process_mut(process_index).unwrap();
        let mut physical_bytes = vec![0; 0x20 * PAGE_SIZE as usize];
        let mut physical = HostMemory {
            bytes: &mut physical_bytes,
        };
        let modules = ModuleTable::<1>::new();
        let result =
            load_image_into_process(process, data, frames, &modules, &mut physical, policy);
        let space = process.address_space();
        (result, space.mapped_page_count(), space.free_pages())
    }

    fn assert_clean_rejection(data: &[u8], expected: ImageLoadError) {
        let (result, mapped, free) = load_with(data, &[8, 9], ImageBasePolicy::RequirePreferred);
        assert_eq!(result, Err(expected));
        assert_eq!(mapped, 0, "rejected load must not leave mapped pages");
        assert_eq!(
            free, SPACE_PAGES as u64,
            "rejected load must not leave reserved pages"
        );
    }

    #[test]
    fn truncated_dos_header_is_rejected_before_any_mapping() {
        assert_clean_rejection(&[], ImageLoadError::Pe(PeError::InvalidDosMagic));
        let short = [DOS_MAGIC.to_le_bytes()[0], DOS_MAGIC.to_le_bytes()[1], 0];
        assert_clean_rejection(&short, ImageLoadError::Pe(PeError::InvalidDosMagic));
    }

    #[test]
    fn bad_dos_and_pe_signatures_are_rejected_explicitly() {
        let mut bad_dos = fixture();
        bad_dos[0..2].copy_from_slice(&0x1234u16.to_le_bytes());
        assert_clean_rejection(&bad_dos, ImageLoadError::Pe(PeError::InvalidDosMagic));

        let mut bad_pe = fixture();
        bad_pe[0x80..0x84].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        assert_clean_rejection(&bad_pe, ImageLoadError::Pe(PeError::InvalidPeSignature));
    }

    #[test]
    fn non_amd64_machine_is_rejected() {
        let mut data = fixture();
        data[0x84..0x86].copy_from_slice(&0x14cu16.to_le_bytes());
        assert_clean_rejection(&data, ImageLoadError::Pe(PeError::UnsupportedMachine));
    }

    #[test]
    fn unsupported_optional_header_shapes_are_rejected() {
        let mut wrong_magic = fixture();
        wrong_magic[0x98..0x9a].copy_from_slice(&0x010bu16.to_le_bytes());
        assert_clean_rejection(
            &wrong_magic,
            ImageLoadError::Pe(PeError::UnsupportedOptionalHeader),
        );

        let mut undersized = fixture();
        undersized[0x94..0x96].copy_from_slice(&100u16.to_le_bytes());
        assert_clean_rejection(
            &undersized,
            ImageLoadError::Pe(PeError::UnsupportedOptionalHeader),
        );
    }

    #[test]
    fn e_lfanew_past_end_of_file_is_truncated() {
        let mut data = fixture();
        data[0x3c..0x40].copy_from_slice(&0xffffu32.to_le_bytes());
        assert_clean_rejection(&data, ImageLoadError::Pe(PeError::Truncated));
    }

    #[test]
    fn section_table_past_end_of_file_is_rejected() {
        let mut data = fixture();
        data[0x86..0x88].copy_from_slice(&0xffffu16.to_le_bytes());
        assert_clean_rejection(&data, ImageLoadError::Pe(PeError::InvalidSectionTable));
    }

    #[test]
    fn section_raw_data_beyond_file_is_rejected() {
        let mut data = fixture();
        let section = 0x188;
        data[section + 20..section + 24].copy_from_slice(&0x3f0u32.to_le_bytes());
        assert_clean_rejection(&data, ImageLoadError::Pe(PeError::InvalidSectionBounds));
    }

    #[test]
    fn zero_sections_fail_layout_planning() {
        let mut data = fixture();
        data[0x86..0x88].copy_from_slice(&0u16.to_le_bytes());
        assert_clean_rejection(
            &data,
            ImageLoadError::Layout(ImageLayoutError::TooManySections),
        );
    }

    #[test]
    fn misaligned_section_alignment_fails_layout_planning() {
        let mut data = fixture();
        data[0xb8..0xbc].copy_from_slice(&0x1800u32.to_le_bytes());
        assert_clean_rejection(
            &data,
            ImageLoadError::Layout(ImageLayoutError::InvalidAlignment),
        );
    }

    #[test]
    fn section_beyond_size_of_image_is_rejected() {
        let mut data = fixture();
        let section = 0x188;
        data[section + 12..section + 16].copy_from_slice(&0x2000u32.to_le_bytes());
        assert_clean_rejection(
            &data,
            ImageLoadError::Layout(ImageLayoutError::InvalidImageSize),
        );
    }

    #[test]
    fn overlapping_sections_are_rejected_by_layout() {
        let mut data = fixture();
        data[0x86..0x88].copy_from_slice(&2u16.to_le_bytes());
        let first = 0x188;
        let second = first + 40;
        data[second..second + 5].copy_from_slice(b".data");
        data[second + 8..second + 12].copy_from_slice(&0x100u32.to_le_bytes());
        // Same aligned start as .text: aligned, in-image, but overlapping.
        data[second + 12..second + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[second + 16..second + 20].copy_from_slice(&0x100u32.to_le_bytes());
        data[second + 20..second + 24].copy_from_slice(&0x200u32.to_le_bytes());
        assert_clean_rejection(
            &data,
            ImageLoadError::Layout(ImageLayoutError::SectionOverlap),
        );
    }

    #[test]
    fn entry_point_outside_mapped_sections_is_rejected() {
        let mut data = fixture();
        data[0xa8..0xac].copy_from_slice(&0x1800u32.to_le_bytes());
        assert_clean_rejection(
            &data,
            ImageLoadError::Layout(ImageLayoutError::EntryOutsideImage),
        );
    }

    #[test]
    fn insufficient_frames_is_rejected_without_mapping() {
        let data = fixture();
        let (result, mapped, free) = load_with(&data, &[8], ImageBasePolicy::RequirePreferred);
        assert_eq!(
            result,
            Err(ImageLoadError::Mapping(
                ProcessImageError::InsufficientFrames
            ))
        );
        assert_eq!(mapped, 0);
        assert_eq!(free, SPACE_PAGES as u64);
    }

    #[test]
    fn source_shorter_than_headers_is_rejected_without_mapping() {
        // The file still parses (sections are in bounds), but declares more
        // headers than it actually contains.
        let mut data = fixture();
        data[0xd4..0xd8].copy_from_slice(&0x500u32.to_le_bytes());
        let (result, mapped, free) = load_with(&data, &[8, 9], ImageBasePolicy::RequirePreferred);
        assert_eq!(
            result,
            Err(ImageLoadError::Mapping(ProcessImageError::SourceTruncated))
        );
        assert_eq!(mapped, 0);
        assert_eq!(free, SPACE_PAGES as u64);
    }
}
