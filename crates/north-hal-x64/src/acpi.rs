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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct MadtInfo {
    pub local_apic_address: u32,
    pub processor_entries: usize,
    pub enabled_processors: usize,
    pub online_capable_processors: usize,
    pub x2apic_entries: usize,
    pub enabled_x2apic: usize,
    pub ioapic_entries: usize,
    pub interrupt_source_overrides: usize,
    pub first_ioapic_address: u32,
    pub first_ioapic_gsi_base: u32,
}

/// Parse a checksum-validated Multiple APIC Description Table.
///
/// Unknown entry types are skipped according to their architectural length
/// byte so newer ACPI entry types do not make an otherwise valid table
/// unusable. Malformed lengths are hard errors because skipping them could
/// desynchronize all following entries.
pub fn parse_madt(data: &[u8]) -> Result<MadtInfo, AcpiError> {
    let header = parse_sdt_header(data, Some(MADT_SIGNATURE))?;
    let table_length = header.length as usize;
    if table_length < SDT_HEADER_BYTES + 8 {
        return Err(AcpiError::BadLength);
    }

    let mut info = MadtInfo {
        local_apic_address: u32_at(data, SDT_HEADER_BYTES),
        ..MadtInfo::default()
    };
    let mut offset = SDT_HEADER_BYTES + 8;
    while offset < table_length {
        if offset + 2 > table_length {
            return Err(AcpiError::BadLength);
        }
        let entry_type = data[offset];
        let entry_length = usize::from(data[offset + 1]);
        if entry_length < 2 || offset + entry_length > table_length {
            return Err(AcpiError::BadLength);
        }
        match entry_type {
            0 => {
                if entry_length != 8 {
                    return Err(AcpiError::BadLength);
                }
                let flags = u32_at(data, offset + 4);
                info.processor_entries += 1;
                info.enabled_processors += usize::from(flags & 1 != 0);
                info.online_capable_processors += usize::from(flags & 2 != 0);
            }
            1 => {
                if entry_length != 12 {
                    return Err(AcpiError::BadLength);
                }
                if info.ioapic_entries == 0 {
                    info.first_ioapic_address = u32_at(data, offset + 4);
                    info.first_ioapic_gsi_base = u32_at(data, offset + 8);
                }
                info.ioapic_entries += 1;
            }
            2 => {
                if entry_length != 10 {
                    return Err(AcpiError::BadLength);
                }
                info.interrupt_source_overrides += 1;
            }
            9 => {
                if entry_length != 16 {
                    return Err(AcpiError::BadLength);
                }
                let flags = u32_at(data, offset + 8);
                info.x2apic_entries += 1;
                info.enabled_x2apic += usize::from(flags & 1 != 0);
            }
            _ => {}
        }
        offset += entry_length;
    }
    Ok(info)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HpetInfo {
    pub event_timer_block_id: u32,
    pub address_space_id: u8,
    pub register_bit_width: u8,
    pub register_bit_offset: u8,
    pub access_size: u8,
    pub base_address: u64,
    pub hpet_number: u8,
    pub minimum_tick: u16,
    pub page_protection: u8,
}

pub const HPET_MINIMUM_BYTES: usize = 56;
pub const ACPI_ADDRESS_SPACE_SYSTEM_MEMORY: u8 = 0;

/// Parse a checksum-validated HPET ACPI table.
pub fn parse_hpet(data: &[u8]) -> Result<HpetInfo, AcpiError> {
    let header = parse_sdt_header(data, Some(HPET_SIGNATURE))?;
    if (header.length as usize) < HPET_MINIMUM_BYTES {
        return Err(AcpiError::BadLength);
    }
    Ok(HpetInfo {
        event_timer_block_id: u32_at(data, 36),
        address_space_id: data[40],
        register_bit_width: data[41],
        register_bit_offset: data[42],
        access_size: data[43],
        base_address: u64_at(data, 44),
        hpet_number: data[52],
        minimum_tick: u16::from_le_bytes(data[53..55].try_into().unwrap()),
        page_protection: data[55],
    })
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

    fn madt() -> ([u8; 128], usize) {
        let mut data = [0u8; 128];
        let length = SDT_HEADER_BYTES + 8 + 8 + 12 + 10 + 4;
        data[..4].copy_from_slice(MADT_SIGNATURE);
        data[4..8].copy_from_slice(&(length as u32).to_le_bytes());
        data[8] = 3;
        data[36..40].copy_from_slice(&0xfee0_0000u32.to_le_bytes());

        let mut offset = SDT_HEADER_BYTES + 8;
        data[offset] = 0;
        data[offset + 1] = 8;
        data[offset + 2] = 0;
        data[offset + 3] = 1;
        data[offset + 4..offset + 8].copy_from_slice(&1u32.to_le_bytes());
        offset += 8;

        data[offset] = 1;
        data[offset + 1] = 12;
        data[offset + 2] = 1;
        data[offset + 4..offset + 8].copy_from_slice(&0xfec0_0000u32.to_le_bytes());
        data[offset + 8..offset + 12].copy_from_slice(&0u32.to_le_bytes());
        offset += 12;

        data[offset] = 2;
        data[offset + 1] = 10;
        data[offset + 2] = 0;
        data[offset + 3] = 0;
        data[offset + 4..offset + 8].copy_from_slice(&2u32.to_le_bytes());
        offset += 10;

        data[offset] = 0x7f;
        data[offset + 1] = 4;
        fix_checksum(&mut data[..length], 9);
        (data, length)
    }

    #[test]
    fn madt_parses_processors_ioapic_overrides_and_skips_unknown_entries() {
        let (table, length) = madt();
        let parsed = parse_madt(&table[..length]).unwrap();
        assert_eq!(parsed.local_apic_address, 0xfee0_0000);
        assert_eq!(parsed.processor_entries, 1);
        assert_eq!(parsed.enabled_processors, 1);
        assert_eq!(parsed.online_capable_processors, 0);
        assert_eq!(parsed.ioapic_entries, 1);
        assert_eq!(parsed.first_ioapic_address, 0xfec0_0000);
        assert_eq!(parsed.first_ioapic_gsi_base, 0);
        assert_eq!(parsed.interrupt_source_overrides, 1);
    }

    #[test]
    fn hpet_parses_generic_address_and_timing_fields() {
        let mut data = [0u8; 64];
        data[..4].copy_from_slice(HPET_SIGNATURE);
        data[4..8].copy_from_slice(&56u32.to_le_bytes());
        data[8] = 1;
        data[36..40].copy_from_slice(&0x102a_abbau32.to_le_bytes());
        data[40] = ACPI_ADDRESS_SPACE_SYSTEM_MEMORY;
        data[41] = 64;
        data[43] = 0;
        data[44..52].copy_from_slice(&0xfed0_0000u64.to_le_bytes());
        data[52] = 0;
        data[53..55].copy_from_slice(&0x0fa0u16.to_le_bytes());
        fix_checksum(&mut data[..56], 9);

        let parsed = parse_hpet(&data[..56]).unwrap();
        assert_eq!(parsed.base_address, 0xfed0_0000);
        assert_eq!(parsed.address_space_id, ACPI_ADDRESS_SPACE_SYSTEM_MEMORY);
        assert_eq!(parsed.register_bit_width, 64);
        assert_eq!(parsed.minimum_tick, 0x0fa0);

        data[40] = 1;
        fix_checksum(&mut data[..56], 9);
        let parsed = parse_hpet(&data[..56]).unwrap();
        assert_eq!(parsed.address_space_id, 1);
    }

    #[test]
    fn madt_rejects_desynchronizing_entry_lengths() {
        let (mut table, length) = madt();
        table[SDT_HEADER_BYTES + 9] = 7;
        fix_checksum(&mut table[..length], 9);
        assert_eq!(parse_madt(&table[..length]), Err(AcpiError::BadLength));

        let (mut truncated, length) = madt();
        truncated[SDT_HEADER_BYTES + 9] = 2;
        fix_checksum(&mut truncated[..length], 9);
        assert_eq!(parse_madt(&truncated[..length]), Err(AcpiError::BadLength));
    }
}
