// SPDX-License-Identifier: MIT OR Apache-2.0
//! PE32+ image section-copy foundation.
//!
//! This copies an already planned image layout into caller-supplied contiguous
//! memory. It does not yet perform address-space reservation, paging,
//! relocations, imports, or exact loader semantics.

use north_abi::pe::PeImage64;

use crate::image_layout::{ImageLayout, ImageLayoutError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImageMemoryError {
    Layout(ImageLayoutError),
    DestinationTooSmall,
    SourceTruncated,
    RvaOverflow,
}

impl From<ImageLayoutError> for ImageMemoryError {
    fn from(error: ImageLayoutError) -> Self {
        Self::Layout(error)
    }
}

/// Copy headers and section bytes into zero-filled contiguous image memory.
///
/// The destination is indexed by RVA rather than by host pointer arithmetic,
/// making the behavior independently testable before production page-table
/// integration exists. Existing destination bytes are overwritten exactly in
/// each mapped virtual span.
pub fn map_image_bytes(
    image: &PeImage64<'_>,
    source: &[u8],
    layout: &ImageLayout,
    destination: &mut [u8],
) -> Result<(), ImageMemoryError> {
    if destination.len() < layout.size_of_image as usize {
        return Err(ImageMemoryError::DestinationTooSmall);
    }
    let header_len = (image.optional.size_of_headers as usize).min(layout.size_of_image as usize);
    if source.len() < header_len {
        return Err(ImageMemoryError::SourceTruncated);
    }
    destination[..header_len].copy_from_slice(&source[..header_len]);
    for section in layout.sections() {
        let virtual_size = section.virtual_size.max(section.raw_size) as usize;
        let start =
            usize::try_from(section.virtual_address).map_err(|_| ImageMemoryError::RvaOverflow)?;
        let end = start
            .checked_add(virtual_size)
            .ok_or(ImageMemoryError::RvaOverflow)?;
        if end > destination.len() {
            return Err(ImageMemoryError::DestinationTooSmall);
        }
        destination[start..end].fill(0);
        let copy_len = if section.virtual_size == 0 {
            section.raw_size as usize
        } else {
            (section.raw_size as usize).min(section.virtual_size as usize)
        };
        let raw_start =
            usize::try_from(section.raw_pointer).map_err(|_| ImageMemoryError::RvaOverflow)?;
        let raw_end = raw_start
            .checked_add(copy_len)
            .ok_or(ImageMemoryError::RvaOverflow)?;
        let bytes = source
            .get(raw_start..raw_end)
            .ok_or(ImageMemoryError::SourceTruncated)?;
        destination[start..start + copy_len].copy_from_slice(bytes);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::image_layout::plan_image_layout;
    use north_abi::pe::{DOS_MAGIC, IMAGE_FILE_MACHINE_AMD64, PE32PLUS_MAGIC, PE_SIGNATURE};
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
        data[0x200..0x208].copy_from_slice(b"CODECODE");
        data
    }

    #[test]
    fn image_copy_places_headers_code_and_zero_fill_by_rva() {
        let data = fixture();
        let image = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&image).unwrap();
        let mut memory = vec![0xaa; 0x2000];
        map_image_bytes(&image, &data, &layout, &mut memory).unwrap();
        assert_eq!(&memory[..2], &DOS_MAGIC.to_le_bytes());
        assert_eq!(&memory[0x1000..0x1008], b"CODECODE");
        assert_eq!(&memory[0x1100..0x1180], &[0; 0x80]);
    }

    #[test]
    fn destination_must_cover_size_of_image() {
        let data = fixture();
        let image = PeImage64::parse(&data).unwrap();
        let layout = plan_image_layout(&image).unwrap();
        let mut memory = vec![0; 0x1000];
        assert_eq!(
            map_image_bytes(&image, &data, &layout, &mut memory),
            Err(ImageMemoryError::DestinationTooSmall)
        );
    }
}
