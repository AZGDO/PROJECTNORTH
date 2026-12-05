// SPDX-License-Identifier: MIT OR Apache-2.0
//! PE32+ binary structural parser for kernel-image loading foundations.
//!
//! This parser validates documented file layout only. It does not yet validate
//! Authenticode, imports, relocations, exception data, load configuration, or
//! driver-specific loading semantics.

pub const DOS_MAGIC: u16 = 0x5a4d;
pub const PE_SIGNATURE: u32 = 0x0000_4550;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const PE32PLUS_MAGIC: u16 = 0x020b;
pub const SECTION_HEADER_BYTES: usize = 40;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeError {
    Truncated,
    InvalidDosMagic,
    InvalidPeSignature,
    UnsupportedMachine,
    UnsupportedOptionalHeader,
    InvalidSectionTable,
    InvalidSectionBounds,
    RvaNotMapped,
}

fn u16_le(data: &[u8], offset: usize) -> Result<u16, PeError> {
    let bytes = data.get(offset..offset + 2).ok_or(PeError::Truncated)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_le(data: &[u8], offset: usize) -> Result<u32, PeError> {
    let bytes = data.get(offset..offset + 4).ok_or(PeError::Truncated)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn u64_le(data: &[u8], offset: usize) -> Result<u64, PeError> {
    let bytes = data.get(offset..offset + 8).ok_or(PeError::Truncated)?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoffHeader {
    pub section_count: u16,
    pub timestamp: u32,
    pub optional_header_size: u16,
    pub characteristics: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OptionalHeader64 {
    pub entry_point_rva: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub data_directory_count: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SectionHeader {
    pub name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub raw_size: u32,
    pub raw_pointer: u32,
    pub characteristics: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct PeImage64<'a> {
    data: &'a [u8],
    pub coff: CoffHeader,
    pub optional: OptionalHeader64,
    section_table_offset: usize,
}

impl<'a> PeImage64<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, PeError> {
        if data.len() < 0x40 || u16_le(data, 0)? != DOS_MAGIC {
            return Err(PeError::InvalidDosMagic);
        }
        let pe_offset = usize::try_from(u32_le(data, 0x3c)?).map_err(|_| PeError::Truncated)?;
        if u32_le(data, pe_offset)? != PE_SIGNATURE {
            return Err(PeError::InvalidPeSignature);
        }
        let coff_offset = pe_offset + 4;
        let machine = u16_le(data, coff_offset)?;
        if machine != IMAGE_FILE_MACHINE_AMD64 {
            return Err(PeError::UnsupportedMachine);
        }
        let coff = CoffHeader {
            section_count: u16_le(data, coff_offset + 2)?,
            timestamp: u32_le(data, coff_offset + 4)?,
            optional_header_size: u16_le(data, coff_offset + 16)?,
            characteristics: u16_le(data, coff_offset + 18)?,
        };
        let optional_offset = coff_offset + 20;
        if u16_le(data, optional_offset)? != PE32PLUS_MAGIC {
            return Err(PeError::UnsupportedOptionalHeader);
        }
        if usize::from(coff.optional_header_size) < 112 {
            return Err(PeError::UnsupportedOptionalHeader);
        }
        let optional = OptionalHeader64 {
            entry_point_rva: u32_le(data, optional_offset + 16)?,
            image_base: u64_le(data, optional_offset + 24)?,
            section_alignment: u32_le(data, optional_offset + 32)?,
            file_alignment: u32_le(data, optional_offset + 36)?,
            size_of_image: u32_le(data, optional_offset + 56)?,
            subsystem: u16_le(data, optional_offset + 68)?,
            dll_characteristics: u16_le(data, optional_offset + 70)?,
            data_directory_count: u32_le(data, optional_offset + 108)?,
        };
        let optional_end = optional_offset
            .checked_add(usize::from(coff.optional_header_size))
            .ok_or(PeError::InvalidSectionTable)?;
        data.get(optional_end..).ok_or(PeError::Truncated)?;
        let image = Self {
            data,
            coff,
            optional,
            section_table_offset: optional_end,
        };
        let count = usize::from(coff.section_count);
        image
            .data
            .get(
                optional_end
                    ..optional_end
                        .checked_add(count * SECTION_HEADER_BYTES)
                        .ok_or(PeError::InvalidSectionTable)?,
            )
            .ok_or(PeError::InvalidSectionTable)?;
        for index in 0..count {
            let section = image.section(index)?;
            let raw_end = u64::from(section.raw_pointer) + u64::from(section.raw_size);
            if raw_end > data.len() as u64 {
                return Err(PeError::InvalidSectionBounds);
            }
        }
        Ok(image)
    }

    pub fn section(&self, index: usize) -> Result<SectionHeader, PeError> {
        if index >= usize::from(self.coff.section_count) {
            return Err(PeError::InvalidSectionTable);
        }
        let offset = self.section_table_offset + index * SECTION_HEADER_BYTES;
        let mut name = [0; 8];
        name.copy_from_slice(&self.data[offset..offset + 8]);
        Ok(SectionHeader {
            name,
            virtual_size: u32_le(self.data, offset + 8)?,
            virtual_address: u32_le(self.data, offset + 12)?,
            raw_size: u32_le(self.data, offset + 16)?,
            raw_pointer: u32_le(self.data, offset + 20)?,
            characteristics: u32_le(self.data, offset + 36)?,
        })
    }

    pub fn rva_to_offset(&self, rva: u32) -> Result<usize, PeError> {
        for index in 0..usize::from(self.coff.section_count) {
            let section = self.section(index)?;
            let span = section.virtual_size.max(section.raw_size);
            if span == 0
                || rva < section.virtual_address
                || rva >= section.virtual_address.saturating_add(span)
            {
                continue;
            }
            let delta = rva - section.virtual_address;
            if delta >= section.raw_size {
                return Err(PeError::RvaNotMapped);
            }
            return usize::try_from(section.raw_pointer + delta).map_err(|_| PeError::RvaNotMapped);
        }
        Err(PeError::RvaNotMapped)
    }

    #[must_use]
    pub fn bytes_at_offset(&self, offset: usize, len: usize) -> Option<&'a [u8]> {
        self.data.get(offset..offset.checked_add(len)?)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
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
        data[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        let section = 0x188;
        data[section..section + 5].copy_from_slice(b".text");
        data[section + 8..section + 12].copy_from_slice(&0x100u32.to_le_bytes());
        data[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
        data
    }

    #[test]
    fn pe64_fixture_parses_headers_and_translates_rva() {
        let data = fixture();
        let image = PeImage64::parse(&data).unwrap();
        assert_eq!(image.coff.section_count, 1);
        assert_eq!(image.optional.entry_point_rva, 0x1000);
        assert_eq!(image.optional.image_base, 0x1_4000_0000);
        assert_eq!(image.optional.data_directory_count, 16);
        let section = image.section(0).unwrap();
        assert_eq!(&section.name[..5], b".text");
        assert_eq!(image.rva_to_offset(0x1001), Ok(0x201));
        assert_eq!(image.rva_to_offset(0x1200), Err(PeError::RvaNotMapped));
    }

    #[test]
    fn malformed_images_are_rejected_explicitly() {
        assert!(matches!(
            PeImage64::parse(&[]),
            Err(PeError::InvalidDosMagic)
        ));
        let mut data = fixture();
        data[0x84..0x86].copy_from_slice(&0x14cu16.to_le_bytes());
        assert!(matches!(
            PeImage64::parse(&data),
            Err(PeError::UnsupportedMachine)
        ));
    }
}
