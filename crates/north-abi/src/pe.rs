// SPDX-License-Identifier: MIT OR Apache-2.0
//! PE32+ binary structural parser for kernel-image loading foundations.
//!
//! This parser validates documented file layout only. It does not yet validate
//! Authenticode, imports, exception data, load configuration, or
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
    pub size_of_headers: u32,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImportDescriptor {
    pub original_first_thunk: u32,
    pub timestamp: u32,
    pub forwarder_chain: u32,
    pub name_rva: u32,
    pub first_thunk: u32,
}

pub const IMPORT_ORDINAL_FLAG64: u64 = 1 << 63;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImportThunk {
    Name { hint: u16, name_rva: u32 },
    Ordinal(u16),
}

impl ImportDescriptor {
    /// Import lookup table RVA, falling back to the import address table when
    /// OriginalFirstThunk is zero as documented for PE imports.
    #[must_use]
    pub const fn lookup_thunk_rva(self) -> u32 {
        if self.original_first_thunk != 0 {
            self.original_first_thunk
        } else {
            self.first_thunk
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExportDirectory {
    pub ordinal_base: u32,
    pub function_count: u32,
    pub name_count: u32,
    pub functions_rva: u32,
    pub names_rva: u32,
    pub ordinals_rva: u32,
    pub name_rva: u32,
}

pub const IMAGE_REL_BASED_ABSOLUTE: u8 = 0;
pub const IMAGE_REL_BASED_HIGHLOW: u8 = 3;
pub const IMAGE_REL_BASED_DIR64: u8 = 10;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BaseRelocationEntry {
    pub offset: u16,
    pub relocation_type: u8,
}

/// One validated base-relocation block. Entry bytes remain borrowed from the
/// image so large relocation tables do not require allocation.
#[derive(Clone, Copy, Debug)]
pub struct BaseRelocationBlock<'a> {
    pub page_rva: u32,
    entry_bytes: &'a [u8],
}

impl<'a> BaseRelocationBlock<'a> {
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.entry_bytes.len() / 2
    }

    pub fn entries(&self) -> impl Iterator<Item = BaseRelocationEntry> + '_ {
        self.entry_bytes
            .chunks_exact(2)
            .map(|entry| BaseRelocationEntry {
                offset: u16::from_le_bytes([entry[0], entry[1]]) & 0x0fff,
                relocation_type: entry[1] >> 4,
            })
    }
}

/// Allocation-free iterator over contiguous PE base-relocation blocks.
#[derive(Clone, Copy, Debug)]
pub struct BaseRelocationIter<'a> {
    bytes: &'a [u8],
    cursor: usize,
}

impl<'a> BaseRelocationIter<'a> {
    pub fn next_block(&mut self) -> Result<Option<BaseRelocationBlock<'a>>, PeError> {
        if self.cursor == self.bytes.len() {
            return Ok(None);
        }
        let header = self
            .bytes
            .get(self.cursor..self.cursor + 8)
            .ok_or(PeError::Truncated)?;
        let page_rva = u32_le(header, 0)?;
        let block_size = usize::try_from(u32_le(header, 4)?).map_err(|_| PeError::Truncated)?;
        if block_size < 8 || block_size % 2 != 0 {
            return Err(PeError::InvalidSectionBounds);
        }
        let end = self
            .cursor
            .checked_add(block_size)
            .ok_or(PeError::InvalidSectionBounds)?;
        let block = self.bytes.get(self.cursor..end).ok_or(PeError::Truncated)?;
        self.cursor = end;
        Ok(Some(BaseRelocationBlock {
            page_rva,
            entry_bytes: &block[8..],
        }))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PeImage64<'a> {
    data: &'a [u8],
    pub coff: CoffHeader,
    pub optional: OptionalHeader64,
    optional_offset: usize,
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
            size_of_headers: u32_le(data, optional_offset + 60)?,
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
            optional_offset,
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

    pub fn data_directory(&self, index: u32) -> Result<Option<DataDirectory>, PeError> {
        if index >= self.optional.data_directory_count {
            return Ok(None);
        }
        let directory_offset = self.optional_offset
            + 112
            + usize::try_from(index).map_err(|_| PeError::Truncated)? * 8;
        if directory_offset + 8 > self.section_table_offset {
            return Err(PeError::UnsupportedOptionalHeader);
        }
        Ok(Some(DataDirectory {
            virtual_address: u32_le(self.data, directory_offset)?,
            size: u32_le(self.data, directory_offset + 4)?,
        }))
    }

    fn rva_span_to_offset(&self, rva: u32, len: u32) -> Result<usize, PeError> {
        if len == 0 {
            return Err(PeError::InvalidSectionBounds);
        }
        let start = self.rva_to_offset(rva)?;
        let last_rva = rva
            .checked_add(len - 1)
            .ok_or(PeError::InvalidSectionBounds)?;
        let last = self.rva_to_offset(last_rva)?;
        if last < start || last - start + 1 != len as usize {
            return Err(PeError::InvalidSectionBounds);
        }
        Ok(start)
    }

    /// Iterate the documented base-relocation directory (directory index 5).
    /// Blocks must fit inside one contiguous file-backed section span.
    pub fn base_relocations(&self) -> Result<Option<BaseRelocationIter<'a>>, PeError> {
        let Some(directory) = self.data_directory(5)? else {
            return Ok(None);
        };
        if directory.virtual_address == 0 || directory.size == 0 {
            return Ok(None);
        }
        let offset = self.rva_span_to_offset(directory.virtual_address, directory.size)?;
        let end = offset
            .checked_add(directory.size as usize)
            .ok_or(PeError::InvalidSectionBounds)?;
        let bytes = self.data.get(offset..end).ok_or(PeError::Truncated)?;
        Ok(Some(BaseRelocationIter { bytes, cursor: 0 }))
    }

    pub fn import_descriptor(&self, index: usize) -> Result<Option<ImportDescriptor>, PeError> {
        let Some(directory) = self.data_directory(1)? else {
            return Ok(None);
        };
        if directory.virtual_address == 0 {
            return Ok(None);
        }
        let descriptor_rva = directory
            .virtual_address
            .checked_add(
                u32::try_from(index)
                    .map_err(|_| PeError::InvalidSectionBounds)?
                    .checked_mul(20)
                    .ok_or(PeError::InvalidSectionBounds)?,
            )
            .ok_or(PeError::InvalidSectionBounds)?;
        if descriptor_rva >= directory.virtual_address.saturating_add(directory.size) {
            return Err(PeError::InvalidSectionBounds);
        }
        let offset = self.rva_to_offset(descriptor_rva)?;
        let bytes = self.bytes_at_offset(offset, 20).ok_or(PeError::Truncated)?;
        let descriptor = ImportDescriptor {
            original_first_thunk: u32_le(bytes, 0)?,
            timestamp: u32_le(bytes, 4)?,
            forwarder_chain: u32_le(bytes, 8)?,
            name_rva: u32_le(bytes, 12)?,
            first_thunk: u32_le(bytes, 16)?,
        };
        if descriptor.original_first_thunk == 0
            && descriptor.name_rva == 0
            && descriptor.first_thunk == 0
        {
            return Ok(None);
        }
        Ok(Some(descriptor))
    }

    /// Decode one x64 import lookup/address thunk entry by zero-based index.
    /// A zero entry is the terminator. Name entries point at the documented
    /// hint followed by a NUL-terminated ASCII name.
    pub fn import_thunk(
        &self,
        thunk_table_rva: u32,
        index: u32,
    ) -> Result<Option<ImportThunk>, PeError> {
        let entry_rva = thunk_table_rva
            .checked_add(index.checked_mul(8).ok_or(PeError::InvalidSectionBounds)?)
            .ok_or(PeError::InvalidSectionBounds)?;
        let offset = self.rva_to_offset(entry_rva)?;
        let bytes = self.bytes_at_offset(offset, 8).ok_or(PeError::Truncated)?;
        let value = u64_le(bytes, 0)?;
        if value == 0 {
            return Ok(None);
        }
        if value & IMPORT_ORDINAL_FLAG64 != 0 {
            return Ok(Some(ImportThunk::Ordinal(value as u16)));
        }
        let hint_name_rva = u32::try_from(value).map_err(|_| PeError::InvalidSectionBounds)?;
        let hint_offset = self.rva_to_offset(hint_name_rva)?;
        let hint_bytes = self
            .bytes_at_offset(hint_offset, 2)
            .ok_or(PeError::Truncated)?;
        Ok(Some(ImportThunk::Name {
            hint: u16_le(hint_bytes, 0)?,
            name_rva: hint_name_rva
                .checked_add(2)
                .ok_or(PeError::InvalidSectionBounds)?,
        }))
    }

    pub fn c_string_at_rva(&self, rva: u32, max_len: usize) -> Result<&'a [u8], PeError> {
        let offset = self.rva_to_offset(rva)?;
        let bytes = self.data.get(offset..).ok_or(PeError::Truncated)?;
        let end = bytes
            .iter()
            .take(max_len)
            .position(|byte| *byte == 0)
            .ok_or(PeError::Truncated)?;
        Ok(&bytes[..end])
    }

    pub fn export_directory(&self) -> Result<Option<ExportDirectory>, PeError> {
        let Some(directory) = self.data_directory(0)? else {
            return Ok(None);
        };
        if directory.virtual_address == 0 {
            return Ok(None);
        }
        let offset = self.rva_to_offset(directory.virtual_address)?;
        let bytes = self.bytes_at_offset(offset, 40).ok_or(PeError::Truncated)?;
        Ok(Some(ExportDirectory {
            ordinal_base: u32_le(bytes, 16)?,
            function_count: u32_le(bytes, 20)?,
            name_count: u32_le(bytes, 24)?,
            functions_rva: u32_le(bytes, 28)?,
            names_rva: u32_le(bytes, 32)?,
            ordinals_rva: u32_le(bytes, 36)?,
            name_rva: u32_le(bytes, 12)?,
        }))
    }

    /// Resolve an export by ASCII name.
    ///
    /// Per the PE/COFF specification, `AddressOfNames` is sorted
    /// lexicographically, so binary search runs in O(log N) comparisons
    /// instead of scanning every export entry.
    pub fn find_export(&self, wanted: &[u8]) -> Result<Option<u32>, PeError> {
        let Some(exports) = self.export_directory()? else {
            return Ok(None);
        };
        let mut low = 0u32;
        let mut high = exports.name_count;
        while low < high {
            let mid = low + (high - low) / 2;
            let names_offset = self.rva_to_offset(exports.names_rva + mid * 4)?;
            let name_rva = u32_le(self.data, names_offset)?;
            let mut cursor = self.rva_to_offset(name_rva)?;
            let mut ordering = core::cmp::Ordering::Equal;
            for &expected in wanted {
                let Some(&actual) = self.data.get(cursor) else {
                    return Err(PeError::Truncated);
                };
                if actual == 0 {
                    // Export name ended before `wanted`: export < wanted.
                    ordering = core::cmp::Ordering::Less;
                    break;
                }
                ordering = actual.cmp(&expected);
                if ordering != core::cmp::Ordering::Equal {
                    break;
                }
                cursor += 1;
            }
            if ordering == core::cmp::Ordering::Equal {
                let Some(&term) = self.data.get(cursor) else {
                    return Err(PeError::Truncated);
                };
                if term == 0 {
                    let ordinals_offset = self.rva_to_offset(exports.ordinals_rva + mid * 2)?;
                    let ordinal = u32::from(u16_le(self.data, ordinals_offset)?);
                    if ordinal >= exports.function_count {
                        return Err(PeError::InvalidSectionBounds);
                    }
                    let functions_offset =
                        self.rva_to_offset(exports.functions_rva + ordinal * 4)?;
                    return u32_le(self.data, functions_offset).map(Some);
                }
                // Export name has trailing bytes beyond `wanted`: export > wanted.
                ordering = core::cmp::Ordering::Greater;
            }
            match ordering {
                core::cmp::Ordering::Less => low = mid + 1,
                core::cmp::Ordering::Greater => high = mid,
                core::cmp::Ordering::Equal => unreachable!(),
            }
        }
        Ok(None)
    }

    /// Resolve an export by its absolute ordinal value. The result is the raw
    /// function RVA; forwarder-string interpretation is a higher loader layer.
    pub fn export_by_ordinal(&self, ordinal: u32) -> Result<Option<u32>, PeError> {
        let Some(exports) = self.export_directory()? else {
            return Ok(None);
        };
        if ordinal < exports.ordinal_base {
            return Ok(None);
        }
        let index = ordinal - exports.ordinal_base;
        if index >= exports.function_count {
            return Ok(None);
        }
        let functions_offset = self.rva_to_offset(exports.functions_rva + index * 4)?;
        u32_le(self.data, functions_offset).map(Some)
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
        data[0xd4..0xd8].copy_from_slice(&0x200u32.to_le_bytes());
        data[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        data[0x108..0x10c].copy_from_slice(&0x1010u32.to_le_bytes());
        data[0x10c..0x110].copy_from_slice(&40u32.to_le_bytes());
        data[0x110..0x114].copy_from_slice(&0x10e0u32.to_le_bytes());
        data[0x114..0x118].copy_from_slice(&40u32.to_le_bytes());
        data[0x130..0x134].copy_from_slice(&0x10d0u32.to_le_bytes());
        data[0x134..0x138].copy_from_slice(&12u32.to_le_bytes());
        let import = 0x2e0;
        data[import..import + 4].copy_from_slice(&0x1110u32.to_le_bytes());
        data[import + 12..import + 16].copy_from_slice(&0x1140u32.to_le_bytes());
        data[import + 16..import + 20].copy_from_slice(&0x1110u32.to_le_bytes());
        data[0x310..0x318].copy_from_slice(&0x1130u64.to_le_bytes());
        data[0x318..0x320].copy_from_slice(&(IMPORT_ORDINAL_FLAG64 | 5).to_le_bytes());
        data[0x330..0x332].copy_from_slice(&0u16.to_le_bytes());
        data[0x332..0x33e].copy_from_slice(b"DriverEntry\0");
        data[0x340..0x348].copy_from_slice(b"hal.dll\0");
        data[0x2d0..0x2d4].copy_from_slice(&0x1000u32.to_le_bytes());
        data[0x2d4..0x2d8].copy_from_slice(&12u32.to_le_bytes());
        data[0x2d8..0x2da].copy_from_slice(&0xa040u16.to_le_bytes());
        data[0x2da..0x2dc].copy_from_slice(&0u16.to_le_bytes());
        let export = 0x210;
        data[export + 12..export + 16].copy_from_slice(&0x1050u32.to_le_bytes());
        data[export + 16..export + 20].copy_from_slice(&1u32.to_le_bytes());
        data[export + 20..export + 24].copy_from_slice(&1u32.to_le_bytes());
        data[export + 24..export + 28].copy_from_slice(&1u32.to_le_bytes());
        data[export + 28..export + 32].copy_from_slice(&0x1040u32.to_le_bytes());
        data[export + 32..export + 36].copy_from_slice(&0x1044u32.to_le_bytes());
        data[export + 36..export + 40].copy_from_slice(&0x1048u32.to_le_bytes());
        data[0x240..0x244].copy_from_slice(&0x1100u32.to_le_bytes());
        data[0x244..0x248].copy_from_slice(&0x105au32.to_le_bytes());
        data[0x248..0x24a].copy_from_slice(&0u16.to_le_bytes());
        data[0x250..0x25a].copy_from_slice(b"image.dll\0");
        data[0x25a..0x266].copy_from_slice(b"DriverEntry\0");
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
    fn export_directory_names_resolve_to_function_rvas() {
        let data = fixture();
        let image = PeImage64::parse(&data).unwrap();
        let exports = image.export_directory().unwrap().unwrap();
        assert_eq!(exports.name_count, 1);
        assert_eq!(image.find_export(b"DriverEntry"), Ok(Some(0x1100)));
        assert_eq!(image.find_export(b"Missing"), Ok(None));
    }

    #[test]
    fn import_descriptors_and_names_are_structurally_resolved() {
        let data = fixture();
        let image = PeImage64::parse(&data).unwrap();
        let import = image.import_descriptor(0).unwrap().unwrap();
        assert_eq!(import.original_first_thunk, 0x1110);
        assert_eq!(
            image.c_string_at_rva(import.name_rva, 64),
            Ok(b"hal.dll".as_slice())
        );
        assert_eq!(image.import_descriptor(1), Ok(None));
    }

    #[test]
    fn import_thunks_decode_names_ordinals_and_terminator() {
        let data = fixture();
        let image = PeImage64::parse(&data).unwrap();
        let import = image.import_descriptor(0).unwrap().unwrap();
        let lookup = import.lookup_thunk_rva();
        assert_eq!(lookup, 0x1110);
        assert_eq!(
            image.import_thunk(lookup, 0),
            Ok(Some(ImportThunk::Name {
                hint: 0,
                name_rva: 0x1132
            }))
        );
        assert_eq!(
            image.c_string_at_rva(0x1132, 64),
            Ok(b"DriverEntry".as_slice())
        );
        assert_eq!(
            image.import_thunk(lookup, 1),
            Ok(Some(ImportThunk::Ordinal(5)))
        );
        assert_eq!(image.import_thunk(lookup, 2), Ok(None));
    }

    #[test]
    fn export_ordinals_resolve_absolute_ordinal_numbers() {
        let data = fixture();
        let image = PeImage64::parse(&data).unwrap();
        assert_eq!(image.export_by_ordinal(1), Ok(Some(0x1100)));
        assert_eq!(image.export_by_ordinal(0), Ok(None));
        assert_eq!(image.export_by_ordinal(2), Ok(None));
    }

    #[test]
    fn base_relocation_blocks_and_entries_decode_without_allocation() {
        let data = fixture();
        let image = PeImage64::parse(&data).unwrap();
        let mut relocations = image.base_relocations().unwrap().unwrap();
        let block = relocations.next_block().unwrap().unwrap();
        assert_eq!(block.page_rva, 0x1000);
        assert_eq!(block.entry_count(), 2);
        let entries: Vec<_> = block.entries().collect();
        assert_eq!(
            entries[0],
            BaseRelocationEntry {
                offset: 0x40,
                relocation_type: IMAGE_REL_BASED_DIR64
            }
        );
        assert_eq!(
            entries[1],
            BaseRelocationEntry {
                offset: 0,
                relocation_type: IMAGE_REL_BASED_ABSOLUTE
            }
        );
        assert!(matches!(relocations.next_block(), Ok(None)));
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

    #[test]
    fn binary_search_find_export_handles_sorted_multi_export_tables_and_prefix_misses() {
        // Build a synthetic PE with 12 sorted exports including shared prefixes.
        let names: &[&[u8]] = &[
            b"Alpha",
            b"AlphaEx",
            b"Beta",
            b"DriverEntry",
            b"ExAllocatePool",
            b"ExAllocatePool2",
            b"ExFreePool",
            b"IoCreateDevice",
            b"KeSetEvent",
            b"NtClose",
            b"ObReferenceObject",
            b"ZwClose",
        ];
        let mut data = std::vec![0u8; 0x800];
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
        data[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        // Export directory at RVA 0x1000 (file offset 0x200).
        data[0x108..0x10c].copy_from_slice(&0x1000u32.to_le_bytes());
        data[0x10c..0x110].copy_from_slice(&40u32.to_le_bytes());
        let section = 0x188;
        data[section..section + 5].copy_from_slice(b".text");
        data[section + 8..section + 12].copy_from_slice(&0x600u32.to_le_bytes());
        data[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[section + 16..section + 20].copy_from_slice(&0x600u32.to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());

        let count = names.len() as u32;
        let funcs_off = 0x240usize;
        let names_off = 0x280usize;
        let ords_off = 0x2c0usize;
        let mut str_off = 0x300usize;
        data[0x210..0x214].copy_from_slice(&1u32.to_le_bytes());
        data[0x214..0x218].copy_from_slice(&count.to_le_bytes());
        data[0x218..0x21c].copy_from_slice(&count.to_le_bytes());
        data[0x21c..0x220].copy_from_slice(&0x1040u32.to_le_bytes());
        data[0x220..0x224].copy_from_slice(&0x1080u32.to_le_bytes());
        data[0x224..0x228].copy_from_slice(&0x10c0u32.to_le_bytes());

        for (i, name) in names.iter().enumerate() {
            let func_rva = 0x1500u32 + (i as u32) * 4;
            let name_rva = 0x1000u32 + (str_off - 0x200) as u32;
            data[funcs_off + i * 4..funcs_off + i * 4 + 4].copy_from_slice(&func_rva.to_le_bytes());
            data[names_off + i * 4..names_off + i * 4 + 4].copy_from_slice(&name_rva.to_le_bytes());
            data[ords_off + i * 2..ords_off + i * 2 + 2].copy_from_slice(&(i as u16).to_le_bytes());
            data[str_off..str_off + name.len()].copy_from_slice(name);
            data[str_off + name.len()] = 0;
            str_off += name.len() + 1;
        }

        let image = PeImage64::parse(&data).unwrap();
        for (i, name) in names.iter().enumerate() {
            assert_eq!(image.find_export(name), Ok(Some(0x1500 + (i as u32) * 4)));
        }
        for miss in [
            b"".as_slice(),
            b"AAA",
            b"Alph",
            b"AlphaE",
            b"AlphaEx2",
            b"ExAllocatePool3",
            b"ZzMissing",
        ] {
            assert_eq!(image.find_export(miss), Ok(None));
        }
    }
}
