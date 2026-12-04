// SPDX-License-Identifier: MIT OR Apache-2.0
//! ACPI root/system-description table parsing primitives.
//!
//! The parsers are allocation-free and malformed-input safe so they can be
//! tested on the host before being used on physical firmware tables.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcpiError {
    ShortInput,
    BadSignature,
    BadChecksum,
    BadLength,
    UnsupportedRevision,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RsdpInfo {
    pub revision: u8,
    pub rsdt_physical: u32,
    pub length: u32,
    pub xsdt_physical: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SdtHeader {
    pub signature: [u8; 4],
    pub length: u32,
    pub revision: u8,
}

pub const RSDP_SIGNATURE: &[u8; 8] = b"RSD PTR ";
pub const XSDT_SIGNATURE: &[u8; 4] = b"XSDT";
pub const RSDT_SIGNATURE: &[u8; 4] = b"RSDT";
pub const MADT_SIGNATURE: &[u8; 4] = b"APIC";
pub const FADT_SIGNATURE: &[u8; 4] = b"FACP";
pub const HPET_SIGNATURE: &[u8; 4] = b"HPET";
pub const SDT_HEADER_BYTES: usize = 36;
pub const RSDP_BYTES_V1: usize = 20;
pub const RSDP_BYTES_V2: usize = 36;

#[must_use]
pub fn checksum_is_valid(data: &[u8]) -> bool {
    data.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)) == 0
}

fn u32_at(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(data[offset..offset + 4].try_into().unwrap())
}

fn u64_at(data: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(data[offset..offset + 8].try_into().unwrap())
}

/// Parse and checksum-validate an ACPI Root System Description Pointer.
pub fn parse_rsdp(data: &[u8]) -> Result<RsdpInfo, AcpiError> {
    if data.len() < RSDP_BYTES_V1 {
        return Err(AcpiError::ShortInput);
    }
    if &data[..8] != RSDP_SIGNATURE {
        return Err(AcpiError::BadSignature);
    }
    if !checksum_is_valid(&data[..RSDP_BYTES_V1]) {
        return Err(AcpiError::BadChecksum);
    }

    let revision = data[15];
    let rsdt_physical = u32_at(data, 16);
    if revision == 0 {
        return Ok(RsdpInfo {
            revision,
            rsdt_physical,
            length: RSDP_BYTES_V1 as u32,
            xsdt_physical: 0,
        });
    }
    if revision < 2 {
        return Err(AcpiError::UnsupportedRevision);
    }
    if data.len() < RSDP_BYTES_V2 {
        return Err(AcpiError::ShortInput);
    }
    let length = u32_at(data, 20);
    if length < RSDP_BYTES_V2 as u32 || data.len() < length as usize {
        return Err(AcpiError::BadLength);
    }
    if !checksum_is_valid(&data[..length as usize]) {
        return Err(AcpiError::BadChecksum);
    }
    Ok(RsdpInfo {
        revision,
        rsdt_physical,
        length,
        xsdt_physical: u64_at(data, 24),
    })
}

/// Parse and checksum-validate a standard ACPI system-description table.
/// `data` must begin at the table start and include at least `length` bytes.
pub fn parse_sdt_header(
    data: &[u8],
    expected_signature: Option<&[u8; 4]>,
) -> Result<SdtHeader, AcpiError> {
    if data.len() < SDT_HEADER_BYTES {
        return Err(AcpiError::ShortInput);
    }
    let signature = data[..4].try_into().unwrap();
    if expected_signature.is_some_and(|expected| &signature != expected) {
        return Err(AcpiError::BadSignature);
    }
    let length = u32_at(data, 4);
    if length < SDT_HEADER_BYTES as u32 || data.len() < length as usize {
        return Err(AcpiError::BadLength);
    }
    if !checksum_is_valid(&data[..length as usize]) {
        return Err(AcpiError::BadChecksum);
    }
    Ok(SdtHeader {
        signature,
        length,
        revision: data[8],
    })
}

#[must_use]
pub fn xsdt_entry_count(table_length: u32) -> usize {
    table_length.saturating_sub(SDT_HEADER_BYTES as u32) as usize / 8
}

pub fn xsdt_entry(data: &[u8], table_length: u32, index: usize) -> Option<u64> {
    if index >= xsdt_entry_count(table_length) {
        return None;
    }
    let offset = SDT_HEADER_BYTES + index * 8;
    if data.len() < table_length as usize || offset + 8 > table_length as usize {
        return None;
    }
    Some(u64_at(data, offset))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fix_checksum(data: &mut [u8], checksum_offset: usize) {
        data[checksum_offset] = 0;
        let sum = data.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
        data[checksum_offset] = 0u8.wrapping_sub(sum);
    }

    fn rsdp_v2() -> [u8; RSDP_BYTES_V2] {
        let mut data = [0u8; RSDP_BYTES_V2];
        data[..8].copy_from_slice(RSDP_SIGNATURE);
        data[15] = 2;
        data[16..20].copy_from_slice(&0x7e00u32.to_le_bytes());
        data[20..24].copy_from_slice(&(RSDP_BYTES_V2 as u32).to_le_bytes());
        data[24..32].copy_from_slice(&0x7e40u64.to_le_bytes());
        fix_checksum(&mut data[..20], 8);
        fix_checksum(&mut data, 32);
        data
    }

    fn xsdt(entries: &[u64]) -> [u8; 256] {
        let mut data = [0u8; 256];
        data[..4].copy_from_slice(XSDT_SIGNATURE);
        let length = SDT_HEADER_BYTES as u32 + entries.len() as u32 * 8;
        data[4..8].copy_from_slice(&length.to_le_bytes());
        data[8] = 1;
        for (index, entry) in entries.iter().enumerate() {
            let offset = SDT_HEADER_BYTES + index * 8;
            data[offset..offset + 8].copy_from_slice(&entry.to_le_bytes());
        }
        fix_checksum(&mut data[..length as usize], 9);
        data
    }

    #[test]
    fn rsdp_v2_parses_and_validates_checksums() {
        let parsed = parse_rsdp(&rsdp_v2()).unwrap();
        assert_eq!(parsed.revision, 2);
        assert_eq!(parsed.rsdt_physical, 0x7e00);
        assert_eq!(parsed.length, 36);
        assert_eq!(parsed.xsdt_physical, 0x7e40);

        let mut corrupted = rsdp_v2();
        corrupted[24] ^= 1;
        assert_eq!(parse_rsdp(&corrupted), Err(AcpiError::BadChecksum));
    }

    #[test]
    fn rsdp_rejects_short_bad_signature_and_unsupported_revision() {
        assert_eq!(parse_rsdp(&[0; 19]), Err(AcpiError::ShortInput));
        let mut bad = rsdp_v2();
        bad[0] = b'X';
        assert_eq!(parse_rsdp(&bad), Err(AcpiError::BadSignature));
        let mut revision1 = rsdp_v2();
        revision1[15] = 1;
        fix_checksum(&mut revision1[..20], 8);
        assert_eq!(parse_rsdp(&revision1), Err(AcpiError::UnsupportedRevision));
    }

    #[test]
    fn sdt_header_and_xsdt_entries_are_validated() {
        let entries = [0x1000u64, 0x2000, 0x3000];
        let table = xsdt(&entries);
        let length = SDT_HEADER_BYTES as u32 + entries.len() as u32 * 8;
        let header = parse_sdt_header(&table[..length as usize], Some(XSDT_SIGNATURE)).unwrap();
        assert_eq!(header.signature, *XSDT_SIGNATURE);
        assert_eq!(header.length, length);
        assert_eq!(xsdt_entry_count(length), 3);
        assert_eq!(xsdt_entry(&table, length, 0), Some(0x1000));
        assert_eq!(xsdt_entry(&table, length, 2), Some(0x3000));
        assert_eq!(xsdt_entry(&table, length, 3), None);

        let mut corrupted = table;
        corrupted[36] ^= 1;
        assert_eq!(
            parse_sdt_header(&corrupted[..length as usize], Some(XSDT_SIGNATURE)),
            Err(AcpiError::BadChecksum)
        );
    }
}
