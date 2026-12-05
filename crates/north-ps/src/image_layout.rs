// SPDX-License-Identifier: MIT OR Apache-2.0
//! PE32+ virtual image-layout planning foundation.
//!
//! The planner derives deterministic virtual section spans from a parsed PE
//! image. It does not copy, relocate, protect, or execute image bytes yet.

use north_abi::pe::{PeError, PeImage64};

pub const MAX_IMAGE_SECTIONS: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImageLayoutError {
    Pe(PeError),
    InvalidAlignment,
    InvalidImageSize,
    SectionOverflow,
    SectionOverlap,
    EntryOutsideImage,
    TooManySections,
}

impl From<PeError> for ImageLayoutError {
    fn from(error: PeError) -> Self {
        Self::Pe(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SectionMapping {
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_size: u32,
    pub raw_pointer: u32,
    pub characteristics: u32,
}

impl SectionMapping {
    #[must_use]
    pub fn mapped_size(&self) -> u32 {
        self.virtual_size.max(self.raw_size)
    }

    #[must_use]
    pub fn end_rva(&self) -> Option<u32> {
        self.virtual_address.checked_add(self.mapped_size())
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ImageLayout {
    pub image_base: u64,
    pub entry_point_rva: u32,
    pub size_of_image: u32,
    pub sections: [Option<SectionMapping>; MAX_IMAGE_SECTIONS],
    pub section_count: usize,
}

impl ImageLayout {
    #[must_use]
    pub fn entry_point_va(&self) -> u64 {
        self.image_base + u64::from(self.entry_point_rva)
    }

    pub fn sections(&self) -> impl Iterator<Item = SectionMapping> + '_ {
        self.sections.iter().flatten().copied()
    }
}

fn aligned(value: u32, alignment: u32) -> bool {
    alignment != 0 && alignment.is_power_of_two() && value & (alignment - 1) == 0
}

/// Plan the virtual layout for a parsed PE32+ image without copying it.
///
/// The validation here is intentionally structural and conservative: aligned,
/// non-overlapping, in-image section spans and an executable entry point that
/// falls inside a mapped section. Production loader validation remains broader.
pub fn plan_image_layout(image: &PeImage64<'_>) -> Result<ImageLayout, ImageLayoutError> {
    let optional = image.optional;
    if !aligned(0x1000, optional.section_alignment)
        || !aligned(0x200, optional.file_alignment)
        || optional.size_of_image == 0
    {
        return Err(ImageLayoutError::InvalidAlignment);
    }
    let section_count = usize::from(image.coff.section_count);
    if section_count == 0 || section_count > MAX_IMAGE_SECTIONS {
        return Err(ImageLayoutError::TooManySections);
    }
    let mut layout = ImageLayout {
        image_base: optional.image_base,
        entry_point_rva: optional.entry_point_rva,
        size_of_image: optional.size_of_image,
        sections: [None; MAX_IMAGE_SECTIONS],
        section_count,
    };
    let mut previous_end = 0u32;
    let mut entry_mapped = optional.entry_point_rva == 0;
    for (index, slot) in layout.sections.iter_mut().enumerate().take(section_count) {
        let section = image.section(index)?;
        if !aligned(section.virtual_address, optional.section_alignment) {
            return Err(ImageLayoutError::InvalidAlignment);
        }
        let mapping = SectionMapping {
            virtual_address: section.virtual_address,
            virtual_size: section.virtual_size,
            raw_size: section.raw_size,
            raw_pointer: section.raw_pointer,
            characteristics: section.characteristics,
        };
        let end = mapping.end_rva().ok_or(ImageLayoutError::SectionOverflow)?;
        if end > optional.size_of_image {
            return Err(ImageLayoutError::InvalidImageSize);
        }
        if mapping.virtual_address < previous_end {
            return Err(ImageLayoutError::SectionOverlap);
        }
        previous_end = end;
        if optional.entry_point_rva >= mapping.virtual_address && optional.entry_point_rva < end {
            entry_mapped = true;
        }
        *slot = Some(mapping);
    }
    if !entry_mapped {
        return Err(ImageLayoutError::EntryOutsideImage);
    }
    Ok(layout)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use north_abi::pe::{DOS_MAGIC, IMAGE_FILE_MACHINE_AMD64, PE32PLUS_MAGIC, PE_SIGNATURE};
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
        let section = 0x188;
        data[section..section + 5].copy_from_slice(b".text");
        data[section + 8..section + 12].copy_from_slice(&0x100u32.to_le_bytes());
        data[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        data
    }

    #[test]
    fn valid_image_produces_entry_and_section_layout() {
        let data = fixture();
        let image = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&image).unwrap();
        assert_eq!(layout.entry_point_va(), 0x1_4000_1000);
        assert_eq!(layout.section_count, 1);
        let section = layout.sections().next().unwrap();
        assert_eq!(section.virtual_address, 0x1000);
        assert_eq!(section.end_rva(), Some(0x1200));
    }

    #[test]
    fn entry_outside_mapped_section_is_rejected() {
        let mut data = fixture();
        data[0xa8..0xac].copy_from_slice(&0x1800u32.to_le_bytes());
        let image = PeImage64::parse(&data).unwrap();
        assert!(matches!(
            plan_image_layout(&image),
            Err(ImageLayoutError::EntryOutsideImage)
        ));
    }
}
