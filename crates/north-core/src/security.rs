//! NT security identifier and access-control-list binary primitives.
//!
//! These parsers implement architecture-independent binary layout facts. The
//! access evaluator is internal foundation code and is not yet the complete NT
//! security-reference-monitor contract.

pub const SID_REVISION: u8 = 1;
pub const SID_MAX_SUBAUTHORITIES: usize = 15;
pub const ACL_REVISION: u8 = 2;
pub const ACL_HEADER_BYTES: usize = 8;
pub const ACE_HEADER_BYTES: usize = 8;

pub const ACCESS_ALLOWED_ACE_TYPE: u8 = 0x00;
pub const ACCESS_DENIED_ACE_TYPE: u8 = 0x01;
pub const SYSTEM_AUDIT_ACE_TYPE: u8 = 0x02;

pub const INHERIT_ONLY_ACE: u8 = 0x08;
pub const INHERITED_ACE: u8 = 0x10;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityError {
    Truncated,
    InvalidRevision,
    InvalidLength,
    InvalidSubAuthorityCount,
    MalformedAcl,
    MalformedSecurityDescriptor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Sid {
    pub revision: u8,
    pub identifier_authority: [u8; 6],
    pub subauthority_count: u8,
    pub subauthorities: [u32; SID_MAX_SUBAUTHORITIES],
}

impl Sid {
    #[must_use]
    pub const fn new(
        identifier_authority: [u8; 6],
        subauthorities: [u32; SID_MAX_SUBAUTHORITIES],
        subauthority_count: u8,
    ) -> Self {
        Self {
            revision: SID_REVISION,
            identifier_authority,
            subauthority_count,
            subauthorities,
        }
    }

    #[must_use]
    pub const fn serialized_len(&self) -> usize {
        8 + self.subauthority_count as usize * 4
    }

    pub fn encode_into(&self, output: &mut [u8]) -> Result<usize, SecurityError> {
        if self.subauthority_count as usize > SID_MAX_SUBAUTHORITIES {
            return Err(SecurityError::InvalidSubAuthorityCount);
        }
        let len = self.serialized_len();
        if output.len() < len {
            return Err(SecurityError::Truncated);
        }
        output[0] = self.revision;
        output[1] = self.subauthority_count;
        output[2..8].copy_from_slice(&self.identifier_authority);
        for index in 0..usize::from(self.subauthority_count) {
            output[8 + index * 4..12 + index * 4]
                .copy_from_slice(&self.subauthorities[index].to_le_bytes());
        }
        Ok(len)
    }
}

pub fn parse_sid(data: &[u8]) -> Result<(Sid, usize), SecurityError> {
    if data.len() < 8 {
        return Err(SecurityError::Truncated);
    }
    if data[0] != SID_REVISION {
        return Err(SecurityError::InvalidRevision);
    }
    let count = data[1];
    if usize::from(count) > SID_MAX_SUBAUTHORITIES {
        return Err(SecurityError::InvalidSubAuthorityCount);
    }
    let len = 8 + usize::from(count) * 4;
    if data.len() < len {
        return Err(SecurityError::Truncated);
    }
    let mut authority = [0; 6];
    authority.copy_from_slice(&data[2..8]);
    let mut subauthorities = [0; SID_MAX_SUBAUTHORITIES];
    for index in 0..usize::from(count) {
        subauthorities[index] = u32::from_le_bytes(
            data[8 + index * 4..12 + index * 4]
                .try_into()
                .expect("u32 bytes"),
        );
    }
    Ok((
        Sid {
            revision: data[0],
            identifier_authority: authority,
            subauthority_count: count,
            subauthorities,
        },
        len,
    ))
}

pub const SECURITY_DESCRIPTOR_REVISION: u8 = 1;
pub const SECURITY_DESCRIPTOR_HEADER_BYTES: usize = 20;
pub const SE_OWNER_DEFAULTED: u16 = 0x0001;
pub const SE_GROUP_DEFAULTED: u16 = 0x0002;
pub const SE_DACL_PRESENT: u16 = 0x0004;
pub const SE_DACL_DEFAULTED: u16 = 0x0008;
pub const SE_SACL_PRESENT: u16 = 0x0010;
pub const SE_SACL_DEFAULTED: u16 = 0x0020;
pub const SE_DACL_AUTO_INHERITED: u16 = 0x0400;
pub const SE_SACL_AUTO_INHERITED: u16 = 0x0800;
pub const SE_DACL_PROTECTED: u16 = 0x1000;
pub const SE_SACL_PROTECTED: u16 = 0x2000;
pub const SE_SELF_RELATIVE: u16 = 0x8000;

pub const OWNER_SECURITY_INFORMATION: u32 = 0x0000_0001;
pub const GROUP_SECURITY_INFORMATION: u32 = 0x0000_0002;
pub const DACL_SECURITY_INFORMATION: u32 = 0x0000_0004;
pub const SACL_SECURITY_INFORMATION: u32 = 0x0000_0008;
pub const QUERY_SECURITY_INFORMATION_MASK: u32 = OWNER_SECURITY_INFORMATION
    | GROUP_SECURITY_INFORMATION
    | DACL_SECURITY_INFORMATION
    | SACL_SECURITY_INFORMATION;

fn u16_le(data: &[u8], offset: usize) -> Result<u16, SecurityError> {
    let bytes = data
        .get(offset..offset + 2)
        .ok_or(SecurityError::Truncated)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_le(data: &[u8], offset: usize) -> Result<u32, SecurityError> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or(SecurityError::Truncated)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Parsed self-relative security-descriptor header and component offsets.
///
/// This is a read-only view over caller-owned bytes. It validates structural
/// bounds and any present ACLs but deliberately does not enforce complete NT
/// control-bit combinations or object-specific access semantics.
#[derive(Clone, Copy, Debug)]
pub struct SecurityDescriptorView<'a> {
    data: &'a [u8],
    control: u16,
    owner_offset: u32,
    group_offset: u32,
    sacl_offset: u32,
    dacl_offset: u32,
}

#[derive(Clone, Copy, Debug)]
pub enum DaclPresence<'a> {
    NotPresent,
    Null,
    Present(AclView<'a>),
}

impl<'a> SecurityDescriptorView<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, SecurityError> {
        if data.len() < SECURITY_DESCRIPTOR_HEADER_BYTES {
            return Err(SecurityError::Truncated);
        }
        if data[0] != SECURITY_DESCRIPTOR_REVISION {
            return Err(SecurityError::InvalidRevision);
        }
        let control = u16_le(data, 2)?;
        if control & SE_SELF_RELATIVE == 0 {
            return Err(SecurityError::MalformedSecurityDescriptor);
        }
        let descriptor = Self {
            data,
            control,
            owner_offset: u32_le(data, 4)?,
            group_offset: u32_le(data, 8)?,
            sacl_offset: u32_le(data, 12)?,
            dacl_offset: u32_le(data, 16)?,
        };
        descriptor.component_bytes(descriptor.owner_offset)?;
        descriptor.component_bytes(descriptor.group_offset)?;
        if control & SE_DACL_PRESENT != 0 && descriptor.dacl_offset != 0 {
            AclView::parse(descriptor.component_bytes(descriptor.dacl_offset)?)?;
        }
        if control & SE_SACL_PRESENT != 0 && descriptor.sacl_offset != 0 {
            AclView::parse(descriptor.component_bytes(descriptor.sacl_offset)?)?;
        }
        Ok(descriptor)
    }

    fn component_bytes(&self, offset: u32) -> Result<&'a [u8], SecurityError> {
        if offset == 0 {
            return Ok(&self.data[..0]);
        }
        let start = usize::try_from(offset).map_err(|_| SecurityError::InvalidLength)?;
        self.data
            .get(start..)
            .ok_or(SecurityError::MalformedSecurityDescriptor)
    }

    #[must_use]
    pub const fn control(&self) -> u16 {
        self.control
    }

    pub fn owner(&self) -> Result<Option<(Sid, usize)>, SecurityError> {
        if self.owner_offset == 0 {
            return Ok(None);
        }
        parse_sid(self.component_bytes(self.owner_offset)?).map(Some)
    }

    pub fn group(&self) -> Result<Option<(Sid, usize)>, SecurityError> {
        if self.group_offset == 0 {
            return Ok(None);
        }
        parse_sid(self.component_bytes(self.group_offset)?).map(Some)
    }

    /// Distinguish an absent DACL, a NULL DACL, and a present ACL. Access
    /// policy remains the caller's responsibility.
    pub fn dacl_presence(&self) -> Result<DaclPresence<'a>, SecurityError> {
        if self.control & SE_DACL_PRESENT == 0 {
            return Ok(DaclPresence::NotPresent);
        }
        if self.dacl_offset == 0 {
            return Ok(DaclPresence::Null);
        }
        AclView::parse(self.component_bytes(self.dacl_offset)?).map(DaclPresence::Present)
    }

    pub fn dacl(&self) -> Result<Option<AclView<'a>>, SecurityError> {
        if self.control & SE_DACL_PRESENT == 0 || self.dacl_offset == 0 {
            return Ok(None);
        }
        AclView::parse(self.component_bytes(self.dacl_offset)?).map(Some)
    }

    pub fn sacl(&self) -> Result<Option<AclView<'a>>, SecurityError> {
        if self.control & SE_SACL_PRESENT == 0 || self.sacl_offset == 0 {
            return Ok(None);
        }
        AclView::parse(self.component_bytes(self.sacl_offset)?).map(Some)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityDescriptorQueryError {
    InvalidInformation,
    MalformedSecurityDescriptor,
    OutputTooSmall { required: usize },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecurityDescriptorSetError {
    InvalidInformation,
    MalformedSecurityDescriptor,
    MissingSecurityComponent,
    OutputTooSmall { required: usize },
}

fn acl_component<'a>(
    control: u16,
    present_bit: u16,
    acl: Option<AclView<'a>>,
) -> (bool, Option<AclView<'a>>) {
    if control & present_bit == 0 {
        (false, None)
    } else {
        (true, acl)
    }
}

/// Merge a security-descriptor update into an existing self-relative
/// descriptor for the narrow OWNER/GROUP/DACL/SACL information classes.
/// Selected owner/group components must be present in the update. Selecting a
/// DACL/SACL whose update has no present ACL produces a NULL ACL, matching the
/// externally visible Windows distinction between absent and NULL ACLs.
/// Unselected components and their relevant defaulted/inheritance/protection
/// control bits are preserved. Components are relaid out canonically in
/// owner/group/SACL/DACL order.
pub fn write_set_security_descriptor<'a>(
    existing: &'a [u8],
    update: &'a [u8],
    security_information: u32,
    output: &mut [u8],
) -> Result<usize, SecurityDescriptorSetError> {
    if security_information & !QUERY_SECURITY_INFORMATION_MASK != 0 {
        return Err(SecurityDescriptorSetError::InvalidInformation);
    }
    let existing = SecurityDescriptorView::parse(existing)
        .map_err(|_| SecurityDescriptorSetError::MalformedSecurityDescriptor)?;
    let update = SecurityDescriptorView::parse(update)
        .map_err(|_| SecurityDescriptorSetError::MalformedSecurityDescriptor)?;
    let existing_owner = existing
        .owner()
        .map_err(|_| SecurityDescriptorSetError::MalformedSecurityDescriptor)?;
    let existing_group = existing
        .group()
        .map_err(|_| SecurityDescriptorSetError::MalformedSecurityDescriptor)?;
    let update_owner = update
        .owner()
        .map_err(|_| SecurityDescriptorSetError::MalformedSecurityDescriptor)?;
    let update_group = update
        .group()
        .map_err(|_| SecurityDescriptorSetError::MalformedSecurityDescriptor)?;
    let existing_dacl = existing
        .dacl()
        .map_err(|_| SecurityDescriptorSetError::MalformedSecurityDescriptor)?;
    let existing_sacl = existing
        .sacl()
        .map_err(|_| SecurityDescriptorSetError::MalformedSecurityDescriptor)?;
    let update_dacl = update
        .dacl()
        .map_err(|_| SecurityDescriptorSetError::MalformedSecurityDescriptor)?;
    let update_sacl = update
        .sacl()
        .map_err(|_| SecurityDescriptorSetError::MalformedSecurityDescriptor)?;

    let owner_selected = security_information & OWNER_SECURITY_INFORMATION != 0;
    let group_selected = security_information & GROUP_SECURITY_INFORMATION != 0;
    let dacl_selected = security_information & DACL_SECURITY_INFORMATION != 0;
    let sacl_selected = security_information & SACL_SECURITY_INFORMATION != 0;
    if owner_selected && update_owner.is_none() {
        return Err(SecurityDescriptorSetError::MissingSecurityComponent);
    }
    if group_selected && update_group.is_none() {
        return Err(SecurityDescriptorSetError::MissingSecurityComponent);
    }
    let owner = if owner_selected {
        update_owner
    } else {
        existing_owner
    };
    let group = if group_selected {
        update_group
    } else {
        existing_group
    };
    let (existing_dacl_present, existing_dacl) =
        acl_component(existing.control(), SE_DACL_PRESENT, existing_dacl);
    let (update_dacl_present, update_dacl) =
        acl_component(update.control(), SE_DACL_PRESENT, update_dacl);
    let (existing_sacl_present, existing_sacl) =
        acl_component(existing.control(), SE_SACL_PRESENT, existing_sacl);
    let (update_sacl_present, update_sacl) =
        acl_component(update.control(), SE_SACL_PRESENT, update_sacl);
    let (dacl_present, dacl) = if dacl_selected {
        (true, update_dacl.filter(|_| update_dacl_present))
    } else {
        (existing_dacl_present, existing_dacl)
    };
    let (sacl_present, sacl) = if sacl_selected {
        (true, update_sacl.filter(|_| update_sacl_present))
    } else {
        (existing_sacl_present, existing_sacl)
    };

    let owner_len = owner.map(|(_, len)| len).unwrap_or(0);
    let group_len = group.map(|(_, len)| len).unwrap_or(0);
    let sacl_len = sacl.map(AclView::len).unwrap_or(0);
    let dacl_len = dacl.map(AclView::len).unwrap_or(0);
    let required = SECURITY_DESCRIPTOR_HEADER_BYTES + owner_len + group_len + sacl_len + dacl_len;
    if output.len() < required {
        return Err(SecurityDescriptorSetError::OutputTooSmall { required });
    }

    output[..required].fill(0);
    output[0] = SECURITY_DESCRIPTOR_REVISION;
    let owner_control = if owner_selected {
        update.control()
    } else {
        existing.control()
    };
    let group_control = if group_selected {
        update.control()
    } else {
        existing.control()
    };
    let dacl_control = if dacl_selected {
        update.control()
    } else {
        existing.control()
    };
    let sacl_control = if sacl_selected {
        update.control()
    } else {
        existing.control()
    };
    let mut control = SE_SELF_RELATIVE;
    control |= owner_control & SE_OWNER_DEFAULTED;
    control |= group_control & SE_GROUP_DEFAULTED;
    control |= dacl_control & (SE_DACL_DEFAULTED | SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED);
    control |= sacl_control & (SE_SACL_DEFAULTED | SE_SACL_AUTO_INHERITED | SE_SACL_PROTECTED);
    if dacl_present {
        control |= SE_DACL_PRESENT;
    }
    if sacl_present {
        control |= SE_SACL_PRESENT;
    }
    output[2..4].copy_from_slice(&control.to_le_bytes());

    let mut cursor = SECURITY_DESCRIPTOR_HEADER_BYTES;
    if let Some((sid, len)) = owner {
        output[4..8].copy_from_slice(&(cursor as u32).to_le_bytes());
        sid.encode_into(&mut output[cursor..cursor + len])
            .map_err(|_| SecurityDescriptorSetError::MalformedSecurityDescriptor)?;
        cursor += len;
    }
    if let Some((sid, len)) = group {
        output[8..12].copy_from_slice(&(cursor as u32).to_le_bytes());
        sid.encode_into(&mut output[cursor..cursor + len])
            .map_err(|_| SecurityDescriptorSetError::MalformedSecurityDescriptor)?;
        cursor += len;
    }
    if let Some(acl) = sacl {
        output[12..16].copy_from_slice(&(cursor as u32).to_le_bytes());
        output[cursor..cursor + acl.len()].copy_from_slice(acl.bytes());
        cursor += acl.len();
    }
    if let Some(acl) = dacl {
        output[16..20].copy_from_slice(&(cursor as u32).to_le_bytes());
        output[cursor..cursor + acl.len()].copy_from_slice(acl.bytes());
    }
    Ok(required)
}

/// Construct the self-relative security-descriptor subset selected by the
/// public OWNER/GROUP/DACL/SACL security-information bits. Components are
/// relaid out in owner, group, SACL, DACL order with fresh little-endian
/// offsets. Label, attribute, scope, and process-trust information bits are
/// outside this narrow structural foundation and are rejected explicitly.
pub fn write_query_security_descriptor(
    source: &[u8],
    security_information: u32,
    output: &mut [u8],
) -> Result<usize, SecurityDescriptorQueryError> {
    if security_information & !QUERY_SECURITY_INFORMATION_MASK != 0 {
        return Err(SecurityDescriptorQueryError::InvalidInformation);
    }
    let descriptor = SecurityDescriptorView::parse(source)
        .map_err(|_| SecurityDescriptorQueryError::MalformedSecurityDescriptor)?;
    let owner = descriptor
        .owner()
        .map_err(|_| SecurityDescriptorQueryError::MalformedSecurityDescriptor)?;
    let group = descriptor
        .group()
        .map_err(|_| SecurityDescriptorQueryError::MalformedSecurityDescriptor)?;
    let dacl = descriptor
        .dacl()
        .map_err(|_| SecurityDescriptorQueryError::MalformedSecurityDescriptor)?;
    let sacl = descriptor
        .sacl()
        .map_err(|_| SecurityDescriptorQueryError::MalformedSecurityDescriptor)?;

    let owner_len = if security_information & OWNER_SECURITY_INFORMATION != 0 {
        owner.map(|(_, len)| len).unwrap_or(0)
    } else {
        0
    };
    let group_len = if security_information & GROUP_SECURITY_INFORMATION != 0 {
        group.map(|(_, len)| len).unwrap_or(0)
    } else {
        0
    };
    let sacl_len = if security_information & SACL_SECURITY_INFORMATION != 0 {
        sacl.map(AclView::len).unwrap_or(0)
    } else {
        0
    };
    let dacl_len = if security_information & DACL_SECURITY_INFORMATION != 0 {
        dacl.map(AclView::len).unwrap_or(0)
    } else {
        0
    };
    let required = SECURITY_DESCRIPTOR_HEADER_BYTES + owner_len + group_len + sacl_len + dacl_len;
    if output.len() < required {
        return Err(SecurityDescriptorQueryError::OutputTooSmall { required });
    }

    output[..required].fill(0);
    output[0] = SECURITY_DESCRIPTOR_REVISION;
    let mut control = descriptor.control() & SE_SELF_RELATIVE;
    if security_information & OWNER_SECURITY_INFORMATION != 0 {
        control |= descriptor.control() & SE_OWNER_DEFAULTED;
    }
    if security_information & GROUP_SECURITY_INFORMATION != 0 {
        control |= descriptor.control() & SE_GROUP_DEFAULTED;
    }
    if security_information & DACL_SECURITY_INFORMATION != 0 {
        control |= descriptor.control()
            & (SE_DACL_PRESENT | SE_DACL_DEFAULTED | SE_DACL_AUTO_INHERITED | SE_DACL_PROTECTED);
    }
    if security_information & SACL_SECURITY_INFORMATION != 0 {
        control |= descriptor.control()
            & (SE_SACL_PRESENT | SE_SACL_DEFAULTED | SE_SACL_AUTO_INHERITED | SE_SACL_PROTECTED);
    }
    output[2..4].copy_from_slice(&control.to_le_bytes());

    let mut cursor = SECURITY_DESCRIPTOR_HEADER_BYTES;
    let mut write_component = |bytes: &[u8], header_offset: usize| {
        if bytes.is_empty() {
            return;
        }
        output[header_offset..header_offset + 4].copy_from_slice(&(cursor as u32).to_le_bytes());
        output[cursor..cursor + bytes.len()].copy_from_slice(bytes);
        cursor += bytes.len();
    };

    if owner_len != 0 {
        let (sid, len) = owner.expect("owner length implies an owner SID");
        let mut sid_bytes = [0u8; 8 + SID_MAX_SUBAUTHORITIES * 4];
        let encoded = sid
            .encode_into(&mut sid_bytes)
            .map_err(|_| SecurityDescriptorQueryError::MalformedSecurityDescriptor)?;
        debug_assert_eq!(encoded, len);
        write_component(&sid_bytes[..encoded], 4);
    }
    if group_len != 0 {
        let (sid, len) = group.expect("group length implies a group SID");
        let mut sid_bytes = [0u8; 8 + SID_MAX_SUBAUTHORITIES * 4];
        let encoded = sid
            .encode_into(&mut sid_bytes)
            .map_err(|_| SecurityDescriptorQueryError::MalformedSecurityDescriptor)?;
        debug_assert_eq!(encoded, len);
        write_component(&sid_bytes[..encoded], 8);
    }
    if sacl_len != 0 {
        write_component(sacl.expect("SACL length implies an ACL").bytes(), 12);
    }
    if dacl_len != 0 {
        write_component(dacl.expect("DACL length implies an ACL").bytes(), 16);
    }
    debug_assert_eq!(cursor, required);
    Ok(required)
}

pub fn sid_matches_bytes(sid: &Sid, data: &[u8]) -> Result<bool, SecurityError> {
    let (candidate, len) = parse_sid(data)?;
    Ok(len == sid.serialized_len() && candidate == *sid)
}

#[derive(Clone, Copy, Debug)]
pub struct AclView<'a> {
    data: &'a [u8],
    ace_count: u16,
}

impl<'a> AclView<'a> {
    pub fn parse(data: &'a [u8]) -> Result<Self, SecurityError> {
        if data.len() < ACL_HEADER_BYTES {
            return Err(SecurityError::Truncated);
        }
        if data[0] != ACL_REVISION {
            return Err(SecurityError::InvalidRevision);
        }
        let acl_size = usize::from(u16::from_le_bytes([data[2], data[3]]));
        if acl_size < ACL_HEADER_BYTES || acl_size > data.len() {
            return Err(SecurityError::MalformedAcl);
        }
        let ace_count = u16::from_le_bytes([data[4], data[5]]);
        let acl = Self {
            data: &data[..acl_size],
            ace_count,
        };
        let mut iterator = acl.aces();
        for _ in 0..ace_count {
            match iterator.next() {
                Some(Ok(_)) => {}
                _ => return Err(SecurityError::MalformedAcl),
            }
        }
        Ok(acl)
    }

    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.data
    }

    #[must_use]
    pub const fn len(self) -> usize {
        self.data.len()
    }

    #[must_use]
    pub const fn is_empty(self) -> bool {
        self.data.is_empty()
    }

    #[must_use]
    pub fn aces(&self) -> AceIterator<'a> {
        AceIterator {
            data: self.data,
            offset: ACL_HEADER_BYTES,
            remaining: self.ace_count,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AceView<'a> {
    pub ace_type: u8,
    pub flags: u8,
    pub access_mask: u32,
    pub sid: &'a [u8],
}

pub struct AceIterator<'a> {
    data: &'a [u8],
    offset: usize,
    remaining: u16,
}

impl<'a> Iterator for AceIterator<'a> {
    type Item = Result<AceView<'a>, SecurityError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        self.remaining -= 1;
        if self.data.len().saturating_sub(self.offset) < ACE_HEADER_BYTES {
            return Some(Err(SecurityError::Truncated));
        }
        let start = self.offset;
        let ace_type = self.data[start];
        let flags = self.data[start + 1];
        let size = usize::from(u16::from_le_bytes([
            self.data[start + 2],
            self.data[start + 3],
        ]));
        if size < ACE_HEADER_BYTES || self.data.len().saturating_sub(start) < size {
            return Some(Err(SecurityError::InvalidLength));
        }
        let access_mask = u32::from_le_bytes([
            self.data[start + 4],
            self.data[start + 5],
            self.data[start + 6],
            self.data[start + 7],
        ]);
        self.offset = start + size;
        Some(Ok(AceView {
            ace_type,
            flags,
            access_mask,
            sid: &self.data[start + 8..start + size],
        }))
    }
}

/// Evaluate the ordered allow/deny DACL access-mask algorithm.
///
/// Matching ACEs are examined in DACL order. A deny ACE rejects pending
/// requested bits; an allow ACE satisfies bits and evaluation stops once all
/// requested bits are granted. Non-access ACE types and malformed ACE SIDs do
/// not grant access. This covers the documented core DACL algorithm but still
/// omits owner rights, token groups/attributes, privileges, mandatory policy,
/// object ACEs, generics, and MAXIMUM_ALLOWED.
pub fn check_access_mask(
    acl: &AclView<'_>,
    subject_sids: &[Sid],
    required_access: u32,
) -> Result<bool, SecurityError> {
    if required_access == 0 {
        return Ok(true);
    }
    let mut remaining = required_access;
    for ace in acl.aces() {
        let ace = ace?;
        // An inherit-only ACE controls access to child objects, not to the
        // object it is attached to.
        if ace.flags & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        let matches = subject_sids
            .iter()
            .any(|sid| sid_matches_bytes(sid, ace.sid).unwrap_or(false));
        if !matches {
            continue;
        }
        match ace.ace_type {
            ACCESS_DENIED_ACE_TYPE if ace.access_mask & remaining != 0 => return Ok(false),
            ACCESS_ALLOWED_ACE_TYPE => {
                remaining &= !ace.access_mask;
                if remaining == 0 {
                    return Ok(true);
                }
            }
            _ => {}
        }
    }
    Ok(false)
}

/// NT-style token type distinction used by the internal access-token model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenType {
    Primary,
    Impersonation,
}

/// Documented impersonation-level ordering categories, retained as structured
/// metadata even though impersonation security policy is not yet implemented.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum ImpersonationLevel {
    Anonymous,
    Identification,
    Impersonation,
    Delegation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TokenError {
    NoSubjectCapacity,
    SubjectCapacity,
    DuplicateGroup,
    InvalidPrivilege,
}

/// Fixed-capacity access-token foundation. Subject SIDs are stored packed with
/// the user first so existing access evaluators can consume one contiguous
/// slice without allocation.
/// Errors from narrow access-check evaluation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccessCheckError {
    /// The security descriptor bytes are malformed.
    MalformedDescriptor,
    /// The requested access is not granted.
    AccessDenied,
}

/// Well-known Everyone security identifier (S-1-1-0).
#[must_use]
pub const fn everyone_sid() -> Sid {
    Sid {
        revision: 1,
        identifier_authority: [0, 0, 0, 0, 0, 1],
        subauthority_count: 1,
        subauthorities: [0; SID_MAX_SUBAUTHORITIES],
    }
}

fn ace_sid_matches(sid_bytes: &[u8], subjects: &[Sid]) -> bool {
    let Ok((candidate, _)) = parse_sid(sid_bytes) else {
        return false;
    };
    if candidate == everyone_sid() {
        return true;
    }
    subjects.contains(&candidate)
}

/// Narrow DACL access-check evaluation against a self-relative security
/// descriptor. Matching ACEs are examined in DACL order: a deny ACE rejects
/// pending requested bits, an allow ACE satisfies bits, and evaluation stops
/// once every requested bit is granted. Subject SIDs plus the well-known
/// Everyone identifier participate. Inherit-only ACEs do not control access
/// to the object itself.
pub fn evaluate_dacl_access(
    descriptor: &[u8],
    subjects: &[Sid],
    desired_access: u32,
) -> Result<u32, AccessCheckError> {
    if descriptor.len() < SECURITY_DESCRIPTOR_HEADER_BYTES {
        return Err(AccessCheckError::MalformedDescriptor);
    }
    if descriptor[0] != SECURITY_DESCRIPTOR_REVISION {
        return Err(AccessCheckError::MalformedDescriptor);
    }
    let control = u16::from_le_bytes([descriptor[2], descriptor[3]]);
    if control & SE_SELF_RELATIVE == 0 {
        return Err(AccessCheckError::MalformedDescriptor);
    }
    if control & SE_DACL_PRESENT == 0 {
        return Err(AccessCheckError::AccessDenied);
    }
    let dacl_offset = u32::from_le_bytes([
        descriptor[16],
        descriptor[17],
        descriptor[18],
        descriptor[19],
    ]) as usize;
    if dacl_offset == 0 {
        // Null DACL: grant the requested access to everyone.
        return Ok(desired_access);
    }
    if dacl_offset >= descriptor.len() {
        return Err(AccessCheckError::MalformedDescriptor);
    }
    let acl = AclView::parse(&descriptor[dacl_offset..])
        .map_err(|_| AccessCheckError::MalformedDescriptor)?;
    let mut remaining = desired_access;
    if remaining == 0 {
        return Ok(0);
    }
    for ace in acl.aces() {
        let Ok(ace) = ace else {
            return Err(AccessCheckError::MalformedDescriptor);
        };
        // An inherit-only ACE controls access to child objects, not to the
        // object it is attached to.
        if ace.flags & INHERIT_ONLY_ACE != 0 {
            continue;
        }
        if !ace_sid_matches(ace.sid, subjects) {
            continue;
        }
        match ace.ace_type {
            ACCESS_DENIED_ACE_TYPE if ace.access_mask & remaining != 0 => {
                return Err(AccessCheckError::AccessDenied);
            }
            ACCESS_ALLOWED_ACE_TYPE => {
                remaining &= !ace.access_mask;
                if remaining == 0 {
                    return Ok(desired_access);
                }
            }
            _ => {}
        }
    }
    Err(AccessCheckError::AccessDenied)
}

#[derive(Clone, Copy, Debug)]
pub struct AccessToken<const SUBJECTS: usize> {
    subjects: [Sid; SUBJECTS],
    subject_count: usize,
    authentication_id: u64,
    token_type: TokenType,
    impersonation_level: Option<ImpersonationLevel>,
    privileges_assigned: u64,
    privileges_enabled: u64,
}

const EMPTY_SID: Sid = Sid {
    revision: 0,
    identifier_authority: [0; 6],
    subauthority_count: 0,
    subauthorities: [0; SID_MAX_SUBAUTHORITIES],
};

impl<const SUBJECTS: usize> AccessToken<SUBJECTS> {
    pub fn new(
        authentication_id: u64,
        user: Sid,
        token_type: TokenType,
    ) -> Result<Self, TokenError> {
        if SUBJECTS == 0 {
            return Err(TokenError::NoSubjectCapacity);
        }
        let mut subjects = [EMPTY_SID; SUBJECTS];
        subjects[0] = user;
        Ok(Self {
            subjects,
            subject_count: 1,
            authentication_id,
            token_type,
            impersonation_level: None,
            privileges_assigned: 0,
            privileges_enabled: 0,
        })
    }

    pub fn add_group(&mut self, group: Sid) -> Result<(), TokenError> {
        if self.subject_sids().contains(&group) {
            return Err(TokenError::DuplicateGroup);
        }
        if self.subject_count == SUBJECTS {
            return Err(TokenError::SubjectCapacity);
        }
        self.subjects[self.subject_count] = group;
        self.subject_count += 1;
        Ok(())
    }

    #[must_use]
    pub fn subject_sids(&self) -> &[Sid] {
        &self.subjects[..self.subject_count]
    }

    #[must_use]
    pub const fn user(&self) -> Sid {
        self.subjects[0]
    }

    #[must_use]
    pub const fn authentication_id(&self) -> u64 {
        self.authentication_id
    }

    #[must_use]
    pub const fn token_type(&self) -> TokenType {
        self.token_type
    }

    pub fn set_impersonation_level(&mut self, level: ImpersonationLevel) {
        self.impersonation_level = Some(level);
    }

    #[must_use]
    pub const fn impersonation_level(&self) -> Option<ImpersonationLevel> {
        self.impersonation_level
    }

    #[must_use]
    pub fn privilege_assigned_count(&self) -> u32 {
        self.privileges_assigned.count_ones()
    }

    pub fn assign_privilege(
        &mut self,
        privilege_bit: u32,
        enabled: bool,
    ) -> Result<(), TokenError> {
        if privilege_bit >= 64 {
            return Err(TokenError::InvalidPrivilege);
        }
        let bit = 1u64 << privilege_bit;
        self.privileges_assigned |= bit;
        if enabled {
            self.privileges_enabled |= bit;
        } else {
            self.privileges_enabled &= !bit;
        }
        Ok(())
    }

    pub fn enable_privilege(
        &mut self,
        privilege_bit: u32,
        enabled: bool,
    ) -> Result<(), TokenError> {
        if privilege_bit >= 64 {
            return Err(TokenError::InvalidPrivilege);
        }
        let bit = 1u64 << privilege_bit;
        if enabled {
            self.privileges_enabled |= bit;
        } else {
            self.privileges_enabled &= !bit;
        }
        Ok(())
    }

    #[must_use]
    pub const fn privilege_assigned(&self, privilege_bit: u32) -> bool {
        privilege_bit < 64 && self.privileges_assigned & (1u64 << privilege_bit) != 0
    }

    #[must_use]
    pub const fn privilege_enabled(&self, privilege_bit: u32) -> bool {
        privilege_bit < 64 && self.privileges_enabled & (1u64 << privilege_bit) != 0
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    fn subject() -> Sid {
        let mut subauthorities = [0; SID_MAX_SUBAUTHORITIES];
        subauthorities[0] = 5;
        subauthorities[1] = 101;
        Sid::new([0, 0, 0, 0, 0, 5], subauthorities, 2)
    }

    fn acl_with_aces(aces: &[(u8, u32, Sid)]) -> std::vec::Vec<u8> {
        let mut body = std::vec::Vec::new();
        for (ace_type, mask, sid) in aces {
            let sid_len = sid.serialized_len();
            let ace_size = (8 + sid_len) as u16;
            body.push(*ace_type);
            body.push(0);
            body.extend_from_slice(&ace_size.to_le_bytes());
            body.extend_from_slice(&mask.to_le_bytes());
            let start = body.len();
            body.resize(start + sid_len, 0);
            sid.encode_into(&mut body[start..start + sid_len]).unwrap();
        }
        let acl_size = (8 + body.len()) as u16;
        let mut acl = std::vec::Vec::new();
        acl.push(ACL_REVISION);
        acl.push(0);
        acl.extend_from_slice(&acl_size.to_le_bytes());
        acl.extend_from_slice(&(aces.len() as u16).to_le_bytes());
        acl.extend_from_slice(&[0, 0]);
        acl.extend_from_slice(&body);
        acl
    }

    #[test]
    fn sid_binary_roundtrip_preserves_endianness_and_layout() {
        let sid = subject();
        let mut bytes = [0; 64];
        let len = sid.encode_into(&mut bytes).unwrap();
        assert_eq!(len, 16);
        assert_eq!(&bytes[..8], &[1, 2, 0, 0, 0, 0, 0, 5]);
        assert_eq!(&bytes[8..16], &[5, 0, 0, 0, 101, 0, 0, 0]);
        assert_eq!(parse_sid(&bytes[..len]), Ok((sid, len)));
        assert_eq!(parse_sid(&bytes[..7]), Err(SecurityError::Truncated));
        assert!(sid_matches_bytes(&sid, &bytes[..len]).unwrap());
    }

    #[test]
    fn acl_parser_iterates_exact_aces_and_rejects_truncation() {
        let sid = subject();
        let bytes = acl_with_aces(&[(ACCESS_ALLOWED_ACE_TYPE, 0x3, sid)]);
        let acl = AclView::parse(&bytes).unwrap();
        let aces = acl.aces().collect::<Result<std::vec::Vec<_>, _>>().unwrap();
        assert_eq!(aces.len(), 1);
        assert_eq!(aces[0].access_mask, 0x3);
        assert!(sid_matches_bytes(&sid, aces[0].sid).unwrap());
        assert!(matches!(
            AclView::parse(&bytes[..bytes.len() - 1]),
            Err(SecurityError::MalformedAcl)
        ));
    }

    #[test]
    fn ordered_deny_and_partial_allow_are_deterministic() {
        let sid = subject();
        let bytes = acl_with_aces(&[
            (ACCESS_ALLOWED_ACE_TYPE, 0x1, sid),
            (ACCESS_DENIED_ACE_TYPE, 0x2, sid),
            (ACCESS_ALLOWED_ACE_TYPE, 0x2, sid),
        ]);
        let acl = AclView::parse(&bytes).unwrap();
        assert_eq!(check_access_mask(&acl, &[sid], 0x1), Ok(true));
        assert_eq!(check_access_mask(&acl, &[sid], 0x2), Ok(false));
        assert_eq!(check_access_mask(&acl, &[sid], 0x3), Ok(false));
        assert_eq!(check_access_mask(&acl, &[], 0x1), Ok(false));
        assert_eq!(check_access_mask(&acl, &[], 0), Ok(true));
    }

    #[test]
    fn ordered_allow_completion_stops_before_later_deny_aces() {
        let sid = subject();
        let bytes = acl_with_aces(&[
            (ACCESS_ALLOWED_ACE_TYPE, 0x2, sid),
            (ACCESS_DENIED_ACE_TYPE, 0x2, sid),
        ]);
        let acl = AclView::parse(&bytes).unwrap();
        assert_eq!(check_access_mask(&acl, &[sid], 0x2), Ok(true));
    }

    #[test]
    fn self_relative_security_descriptor_parses_owner_and_dacl() {
        let sid = subject();
        let acl = acl_with_aces(&[(ACCESS_ALLOWED_ACE_TYPE, 0x3, sid)]);
        let mut sid_bytes = [0; 64];
        let sid_len = sid.encode_into(&mut sid_bytes).unwrap();
        let owner_offset = 20u32;
        let group_offset = owner_offset + sid_len as u32;
        let dacl_offset = group_offset + sid_len as u32;
        let mut bytes = std::vec::Vec::new();
        bytes.push(SECURITY_DESCRIPTOR_REVISION);
        bytes.push(0);
        bytes.extend_from_slice(&(SE_SELF_RELATIVE | SE_DACL_PRESENT).to_le_bytes());
        bytes.extend_from_slice(&owner_offset.to_le_bytes());
        bytes.extend_from_slice(&group_offset.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&dacl_offset.to_le_bytes());
        bytes.extend_from_slice(&sid_bytes[..sid_len]);
        bytes.extend_from_slice(&sid_bytes[..sid_len]);
        bytes.extend_from_slice(&acl);

        let descriptor = SecurityDescriptorView::parse(&bytes).unwrap();
        assert_eq!(descriptor.control() & SE_SELF_RELATIVE, SE_SELF_RELATIVE);
        assert_eq!(descriptor.owner().unwrap().unwrap().0, sid);
        assert_eq!(descriptor.group().unwrap().unwrap().0, sid);
        let dacl = descriptor.dacl().unwrap().unwrap();
        assert_eq!(check_access_mask(&dacl, &[sid], 0x3), Ok(true));
    }

    #[test]
    fn security_descriptor_rejects_non_self_relative_and_malformed_bounds() {
        let mut bytes = [0u8; SECURITY_DESCRIPTOR_HEADER_BYTES];
        bytes[0] = SECURITY_DESCRIPTOR_REVISION;
        bytes[2..4].copy_from_slice(&SE_DACL_PRESENT.to_le_bytes());
        assert!(matches!(
            SecurityDescriptorView::parse(&bytes),
            Err(SecurityError::MalformedSecurityDescriptor)
        ));
        bytes[2..4].copy_from_slice(&(SE_SELF_RELATIVE | SE_DACL_PRESENT).to_le_bytes());
        bytes[16..20].copy_from_slice(&100u32.to_le_bytes());
        assert!(matches!(
            SecurityDescriptorView::parse(&bytes),
            Err(SecurityError::MalformedSecurityDescriptor)
        ));
    }

    #[test]
    fn null_dacl_is_structurally_distinct_and_has_no_acl_bytes() {
        let mut bytes = std::vec::Vec::new();
        bytes.push(SECURITY_DESCRIPTOR_REVISION);
        bytes.push(0);
        bytes.extend_from_slice(&(SE_SELF_RELATIVE | SE_DACL_PRESENT).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        let descriptor = SecurityDescriptorView::parse(&bytes).unwrap();
        assert!(matches!(
            descriptor.dacl_presence().unwrap(),
            DaclPresence::Null
        ));
        assert!(descriptor.dacl().unwrap().is_none());
    }

    fn descriptor_fixture() -> std::vec::Vec<u8> {
        let sid = subject();
        let acl = acl_with_aces(&[(ACCESS_ALLOWED_ACE_TYPE, 0x3, sid)]);
        let mut sid_bytes = [0; 64];
        let sid_len = sid.encode_into(&mut sid_bytes).unwrap();
        let owner_offset = 20u32;
        let group_offset = owner_offset + sid_len as u32;
        let dacl_offset = group_offset + sid_len as u32;
        let mut bytes = std::vec::Vec::new();
        bytes.push(SECURITY_DESCRIPTOR_REVISION);
        bytes.push(0);
        bytes.extend_from_slice(&(SE_SELF_RELATIVE | SE_DACL_PRESENT).to_le_bytes());
        bytes.extend_from_slice(&owner_offset.to_le_bytes());
        bytes.extend_from_slice(&group_offset.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&dacl_offset.to_le_bytes());
        bytes.extend_from_slice(&sid_bytes[..sid_len]);
        bytes.extend_from_slice(&sid_bytes[..sid_len]);
        bytes.extend_from_slice(&acl);
        bytes
    }

    #[test]
    fn query_security_descriptor_relays_selected_components() {
        let source = descriptor_fixture();
        let mut output = [0u8; 128];
        let len = write_query_security_descriptor(
            &source,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut output,
        )
        .unwrap();
        let queried = SecurityDescriptorView::parse(&output[..len]).unwrap();
        assert_eq!(queried.owner().unwrap().unwrap().0, subject());
        assert!(queried.group().unwrap().is_none());
        assert!(queried.dacl().unwrap().is_some());
        assert_eq!(len, 20 + 16 + 32);
    }

    #[test]
    fn query_security_descriptor_reports_required_length_and_rejects_bad_information() {
        let source = descriptor_fixture();
        let mut output = [0u8; 20];
        assert_eq!(
            write_query_security_descriptor(
                &source,
                OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut output,
            ),
            Err(SecurityDescriptorQueryError::OutputTooSmall { required: 84 })
        );
        let mut empty = [0u8; 32];
        assert_eq!(
            write_query_security_descriptor(&source, 0, &mut empty),
            Ok(20)
        );
        let empty_descriptor = SecurityDescriptorView::parse(&empty[..20]).unwrap();
        assert!(empty_descriptor.owner().unwrap().is_none());
        assert!(empty_descriptor.group().unwrap().is_none());
        assert!(empty_descriptor.dacl().unwrap().is_none());
        assert_eq!(
            write_query_security_descriptor(&source, 0x10, &mut output),
            Err(SecurityDescriptorQueryError::InvalidInformation)
        );
    }

    fn empty_security_descriptor() -> std::vec::Vec<u8> {
        let mut bytes = std::vec::Vec::new();
        bytes.push(SECURITY_DESCRIPTOR_REVISION);
        bytes.push(0);
        bytes.extend_from_slice(&SE_SELF_RELATIVE.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes
    }

    #[test]
    fn set_security_descriptor_nulls_selected_dacl_and_preserves_owner_group() {
        let source = descriptor_fixture();
        let update = empty_security_descriptor();
        let mut output = [0u8; 128];
        let len =
            write_set_security_descriptor(&source, &update, DACL_SECURITY_INFORMATION, &mut output)
                .unwrap();
        assert_eq!(len, 52);
        let merged = SecurityDescriptorView::parse(&output[..len]).unwrap();
        assert_eq!(merged.owner().unwrap().unwrap().0, subject());
        assert_eq!(merged.group().unwrap().unwrap().0, subject());
        assert!(matches!(
            merged.dacl_presence().unwrap(),
            DaclPresence::Null
        ));
    }

    #[test]
    fn set_security_descriptor_requires_selected_owner_and_validates_information() {
        let source = descriptor_fixture();
        let update = empty_security_descriptor();
        let mut output = [0u8; 128];
        assert_eq!(
            write_set_security_descriptor(
                &source,
                &update,
                OWNER_SECURITY_INFORMATION,
                &mut output,
            ),
            Err(SecurityDescriptorSetError::MissingSecurityComponent)
        );
        assert_eq!(
            write_set_security_descriptor(&source, &update, 0x10, &mut output),
            Err(SecurityDescriptorSetError::InvalidInformation)
        );
        let len = write_set_security_descriptor(&source, &update, 0, &mut output).unwrap();
        assert_eq!(&output[..len], source.as_slice());
    }

    fn token_subject(index: u32) -> Sid {
        let mut subauthorities = [0; SID_MAX_SUBAUTHORITIES];
        subauthorities[0] = 21;
        subauthorities[1] = index;
        Sid::new([0, 0, 0, 0, 0, 5], subauthorities, 2)
    }

    fn build_test_sd(aces: &[(u8, u32)], output: &mut [u8; 128]) -> usize {
        let everyone: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        output[0] = 1;
        output[1] = 0;
        output[2..4].copy_from_slice(&0x8004u16.to_le_bytes());
        output[4..20].fill(0);
        output[16..20].copy_from_slice(&20u32.to_le_bytes());
        let cursor = 20usize;
        output[cursor] = 2;
        output[cursor + 1] = 0;
        output[cursor + 4..cursor + 6].copy_from_slice(&(aces.len() as u16).to_le_bytes());
        let mut ace_cursor = cursor + 8;
        for (ace_type, mask) in aces {
            let size = 8 + everyone.len();
            output[ace_cursor] = *ace_type;
            output[ace_cursor + 1] = 0;
            output[ace_cursor + 2..ace_cursor + 4].copy_from_slice(&(size as u16).to_le_bytes());
            output[ace_cursor + 4..ace_cursor + 8].copy_from_slice(&mask.to_le_bytes());
            output[ace_cursor + 8..ace_cursor + 8 + everyone.len()].copy_from_slice(&everyone);
            ace_cursor += size;
        }
        let acl_size = (ace_cursor - cursor) as u16;
        output[cursor + 2..cursor + 4].copy_from_slice(&acl_size.to_le_bytes());
        ace_cursor
    }

    #[test]
    fn evaluate_dacl_access_deny_and_allow_semantics() {
        let mut sd = [0u8; 128];
        let len = build_test_sd(&[(0, 1)], &mut sd);
        assert_eq!(evaluate_dacl_access(&sd[..len], &[], 1), Ok(1));
        assert_eq!(
            evaluate_dacl_access(&sd[..len], &[], 2),
            Err(AccessCheckError::AccessDenied)
        );
        let len = build_test_sd(&[(1, 1), (0, 3)], &mut sd);
        assert_eq!(
            evaluate_dacl_access(&sd[..len], &[], 1),
            Err(AccessCheckError::AccessDenied)
        );
        assert_eq!(evaluate_dacl_access(&sd[..len], &[], 2), Ok(2));
        // deny listed after allow still wins
        let len = build_test_sd(&[(0, 1), (1, 2)], &mut sd);
        assert_eq!(
            evaluate_dacl_access(&sd[..len], &[], 2),
            Err(AccessCheckError::AccessDenied)
        );
        // empty dacl denies
        let len = build_test_sd(&[], &mut sd);
        assert_eq!(
            evaluate_dacl_access(&sd[..len], &[], 1),
            Err(AccessCheckError::AccessDenied)
        );
        // truncated descriptor malformed
        assert_eq!(
            evaluate_dacl_access(&sd[..8], &[], 1),
            Err(AccessCheckError::MalformedDescriptor)
        );
    }

    #[test]
    fn access_token_packs_user_and_groups_without_duplicates() {
        let user = token_subject(100);
        let group = token_subject(200);
        let mut token = AccessToken::<3>::new(0x1234, user, TokenType::Primary).unwrap();
        assert_eq!(token.user(), user);
        assert_eq!(token.subject_sids(), &[user]);
        token.add_group(group).unwrap();
        assert_eq!(token.subject_sids(), &[user, group]);
        assert_eq!(token.add_group(group), Err(TokenError::DuplicateGroup));
        assert_eq!(token.authentication_id(), 0x1234);
        assert_eq!(token.token_type(), TokenType::Primary);
    }

    #[test]
    fn access_token_enforces_capacity_and_tracks_privilege_state() {
        let user = token_subject(100);
        let mut token = AccessToken::<1>::new(1, user, TokenType::Impersonation).unwrap();
        assert_eq!(
            token.add_group(token_subject(200)),
            Err(TokenError::SubjectCapacity)
        );
        token.set_impersonation_level(ImpersonationLevel::Identification);
        assert_eq!(
            token.impersonation_level(),
            Some(ImpersonationLevel::Identification)
        );
        token.assign_privilege(5, false).unwrap();
        assert!(token.privilege_assigned(5));
        assert!(!token.privilege_enabled(5));
        token.enable_privilege(5, true).unwrap();
        assert!(token.privilege_enabled(5));
        token.enable_privilege(5, false).unwrap();
        assert!(!token.privilege_enabled(5));
    }

    // Access-matrix fixtures. The trustee SIDs are the token subjects
    // S-1-5-21-1000 (owner/user), S-1-5-21-2000 (member group),
    // S-1-5-21-3000 (other user), and S-1-5-21-4000 (outsider).

    const ACCESS_READ: u32 = 0x0000_0001; // FILE_READ_DATA
    const ACCESS_WRITE: u32 = 0x0000_0002; // FILE_WRITE_DATA
    const ACCESS_EXECUTE: u32 = 0x0000_0004; // FILE_EXECUTE
    const ACCESS_FULL: u32 =
        crate::access::STANDARD_RIGHTS_REQUIRED | crate::access::SYNCHRONIZE | 0x1ff; // FILE_ALL_ACCESS
                                                                                      // FILE_GENERIC_READ as the I/O manager maps it before the access check:
                                                                                      // READ_CONTROL | SYNCHRONIZE | FILE_READ_DATA | FILE_READ_EA | FILE_READ_ATTRIBUTES.
    const ACCESS_GENERIC_READ_MAPPED: u32 =
        crate::access::READ_CONTROL | crate::access::SYNCHRONIZE | 0x89;
    // Raw generic bit: this narrow evaluator has no generic-mapping step.
    const ACCESS_GENERIC_READ_RAW: u32 = crate::access::GENERIC_READ;

    fn acl_with_flagged_aces(aces: &[(u8, u8, u32, Sid)]) -> std::vec::Vec<u8> {
        let mut body = std::vec::Vec::new();
        for (ace_type, flags, mask, sid) in aces {
            let sid_len = sid.serialized_len();
            let ace_size = (ACE_HEADER_BYTES + sid_len) as u16;
            body.push(*ace_type);
            body.push(*flags);
            body.extend_from_slice(&ace_size.to_le_bytes());
            body.extend_from_slice(&mask.to_le_bytes());
            let start = body.len();
            body.resize(start + sid_len, 0);
            sid.encode_into(&mut body[start..start + sid_len]).unwrap();
        }
        let acl_size = (ACL_HEADER_BYTES + body.len()) as u16;
        let mut acl = std::vec::Vec::new();
        acl.push(ACL_REVISION);
        acl.push(0);
        acl.extend_from_slice(&acl_size.to_le_bytes());
        acl.extend_from_slice(&(aces.len() as u16).to_le_bytes());
        acl.extend_from_slice(&[0, 0]);
        acl.extend_from_slice(&body);
        acl
    }

    fn descriptor_with_control_and_dacl(control: u16, dacl: Option<&[u8]>) -> std::vec::Vec<u8> {
        let owner = token_subject(1000);
        let group = token_subject(2000);
        let mut scratch = [0u8; 8 + SID_MAX_SUBAUTHORITIES * 4];
        let owner_len = owner.encode_into(&mut scratch).unwrap();
        let owner_offset = SECURITY_DESCRIPTOR_HEADER_BYTES as u32;
        let group_offset = owner_offset + owner_len as u32;
        let group_len = group.encode_into(&mut scratch).unwrap();
        let dacl_offset = group_offset + group_len as u32;
        let mut bytes = std::vec::Vec::new();
        bytes.push(SECURITY_DESCRIPTOR_REVISION);
        bytes.push(0);
        bytes.extend_from_slice(&control.to_le_bytes());
        bytes.extend_from_slice(&owner_offset.to_le_bytes());
        bytes.extend_from_slice(&group_offset.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&dacl.map(|_| dacl_offset).unwrap_or(0).to_le_bytes());
        let len = owner.encode_into(&mut scratch).unwrap();
        bytes.extend_from_slice(&scratch[..len]);
        let len = group.encode_into(&mut scratch).unwrap();
        bytes.extend_from_slice(&scratch[..len]);
        if let Some(dacl) = dacl {
            bytes.extend_from_slice(dacl);
        }
        bytes
    }

    /// Hand-written expected matrix for one DACL.
    ///
    /// Rows are the subject sets a token can present, in this order: owner,
    /// member group, other, owner+member group, owner+other, owner+member
    /// group+other, outsider, empty token. Columns are the requested access
    /// values: read, write, execute, full, the raw generic-read bit, and the
    /// pre-mapped FILE_GENERIC_READ mask. Each cell is the exact result: Ok
    /// with the granted mask, or AccessDenied.
    type Matrix = [[Result<u32, AccessCheckError>; 6]; 8];

    const MATRIX_ROWS: [u8; 8] = [0x1, 0x2, 0x4, 0x3, 0x5, 0x7, 0x8, 0x0];

    const MATRIX_REQUESTS: [u32; 6] = [
        ACCESS_READ,
        ACCESS_WRITE,
        ACCESS_EXECUTE,
        ACCESS_FULL,
        ACCESS_GENERIC_READ_RAW,
        ACCESS_GENERIC_READ_MAPPED,
    ];

    fn subject_sids(subjects: u8) -> std::vec::Vec<Sid> {
        [1000u32, 2000, 3000, 4000]
            .iter()
            .enumerate()
            .filter(|(index, _)| subjects & (1 << index) != 0)
            .map(|(_, id)| token_subject(*id))
            .collect()
    }

    fn descriptor_with_dacl(dacl: Option<&[u8]>) -> std::vec::Vec<u8> {
        descriptor_with_control_and_dacl(SE_SELF_RELATIVE | SE_DACL_PRESENT, dacl)
    }

    fn assert_access_matrix(dacl: Option<&[u8]>, expected: &Matrix) {
        let bytes = descriptor_with_dacl(dacl);
        for (row, subjects) in MATRIX_ROWS.iter().enumerate() {
            let sids = subject_sids(*subjects);
            for (column, request) in MATRIX_REQUESTS.iter().enumerate() {
                assert_eq!(
                    evaluate_dacl_access(&bytes, &sids, *request),
                    expected[row][column],
                    "row={row} subjects={subjects:#x} request={request:#x}"
                );
            }
        }
    }

    const DENIED: Result<u32, AccessCheckError> = Err(AccessCheckError::AccessDenied);

    fn allow_then_deny_matrix() -> Matrix {
        [
            // Owner: READ allowed first, WRITE denied later.
            [Ok(ACCESS_READ), DENIED, DENIED, DENIED, DENIED, DENIED],
            // Member group: WRITE allowed, READ denied.
            [DENIED, Ok(ACCESS_WRITE), DENIED, DENIED, DENIED, DENIED],
            // Other user matches no ACE.
            [DENIED; 6],
            // Owner + member group.
            [Ok(ACCESS_READ), DENIED, DENIED, DENIED, DENIED, DENIED],
            // Owner + other.
            [Ok(ACCESS_READ), DENIED, DENIED, DENIED, DENIED, DENIED],
            // Owner + member group + other.
            [Ok(ACCESS_READ), DENIED, DENIED, DENIED, DENIED, DENIED],
            // Outsider.
            [DENIED; 6],
            // Empty token.
            [DENIED; 6],
        ]
    }

    fn deny_then_allow_matrix() -> Matrix {
        [
            // Owner: READ denied first, WRITE allowed later.
            [DENIED, Ok(ACCESS_WRITE), DENIED, DENIED, DENIED, DENIED],
            // Member group: WRITE denied, READ allowed.
            [Ok(ACCESS_READ), DENIED, DENIED, DENIED, DENIED, DENIED],
            // Other user matches no ACE.
            [DENIED; 6],
            // Owner + member group: READ denied by the first ACE; the WRITE
            // allow completes before the later group deny.
            [DENIED, Ok(ACCESS_WRITE), DENIED, DENIED, DENIED, DENIED],
            // Owner + other.
            [DENIED, Ok(ACCESS_WRITE), DENIED, DENIED, DENIED, DENIED],
            // Owner + member group + other.
            [DENIED, Ok(ACCESS_WRITE), DENIED, DENIED, DENIED, DENIED],
            // Outsider.
            [DENIED; 6],
            // Empty token.
            [DENIED; 6],
        ]
    }

    #[test]
    fn access_matrix_hand_written_tables_match_acl_order() {
        let owner = token_subject(1000);
        let group = token_subject(2000);
        let allow_then_deny = acl_with_flagged_aces(&[
            (ACCESS_ALLOWED_ACE_TYPE, 0, ACCESS_READ, owner),
            (ACCESS_DENIED_ACE_TYPE, 0, ACCESS_WRITE, owner),
            (ACCESS_ALLOWED_ACE_TYPE, 0, ACCESS_WRITE, group),
            (ACCESS_DENIED_ACE_TYPE, 0, ACCESS_READ, group),
        ]);
        assert_access_matrix(Some(&allow_then_deny), &allow_then_deny_matrix());
        let deny_then_allow = acl_with_flagged_aces(&[
            (ACCESS_DENIED_ACE_TYPE, 0, ACCESS_READ, owner),
            (ACCESS_ALLOWED_ACE_TYPE, 0, ACCESS_WRITE, owner),
            (ACCESS_DENIED_ACE_TYPE, 0, ACCESS_WRITE, group),
            (ACCESS_ALLOWED_ACE_TYPE, 0, ACCESS_READ, group),
        ]);
        assert_access_matrix(Some(&deny_then_allow), &deny_then_allow_matrix());
    }

    #[test]
    fn access_matrix_deny_precedence_applies_to_pending_bits_in_order() {
        let owner = token_subject(1000);
        // READ allowed first: the request is satisfied before the later deny.
        let allow_first = acl_with_flagged_aces(&[
            (ACCESS_ALLOWED_ACE_TYPE, 0, ACCESS_READ, owner),
            (ACCESS_DENIED_ACE_TYPE, 0, ACCESS_READ, owner),
        ]);
        // READ denied first: the later allow cannot undo the deny.
        let deny_first = acl_with_flagged_aces(&[
            (ACCESS_DENIED_ACE_TYPE, 0, ACCESS_READ, owner),
            (ACCESS_ALLOWED_ACE_TYPE, 0, ACCESS_READ, owner),
        ]);
        let allow_first_sd = descriptor_with_dacl(Some(&allow_first));
        let deny_first_sd = descriptor_with_dacl(Some(&deny_first));
        assert_eq!(
            evaluate_dacl_access(&allow_first_sd, &[owner], ACCESS_READ),
            Ok(ACCESS_READ)
        );
        assert_eq!(
            evaluate_dacl_access(&deny_first_sd, &[owner], ACCESS_READ),
            DENIED
        );
        // A deny for one pending bit never revokes an already-granted bit.
        let mixed = acl_with_flagged_aces(&[
            (ACCESS_ALLOWED_ACE_TYPE, 0, ACCESS_WRITE, owner),
            (ACCESS_DENIED_ACE_TYPE, 0, ACCESS_READ, owner),
        ]);
        let mixed_sd = descriptor_with_dacl(Some(&mixed));
        assert_eq!(
            evaluate_dacl_access(&mixed_sd, &[owner], ACCESS_WRITE),
            Ok(ACCESS_WRITE)
        );
        assert_eq!(
            evaluate_dacl_access(&mixed_sd, &[owner], ACCESS_READ | ACCESS_WRITE),
            DENIED
        );
    }

    #[test]
    fn access_matrix_allow_completion_stops_before_later_deny() {
        let owner = token_subject(1000);
        let dacl = acl_with_flagged_aces(&[
            (ACCESS_ALLOWED_ACE_TYPE, 0, ACCESS_FULL, owner),
            (ACCESS_DENIED_ACE_TYPE, 0, ACCESS_READ, owner),
        ]);
        let mut expected = [[DENIED; 6]; 8];
        // The owner ACE matches every subject set containing owner: rows 0
        // (owner), 3 (owner+group), 4 (owner+other), 5 (owner+group+other).
        let owner_row = [
            Ok(ACCESS_READ),
            Ok(ACCESS_WRITE),
            Ok(ACCESS_EXECUTE),
            Ok(ACCESS_FULL),
            DENIED,
            Ok(ACCESS_GENERIC_READ_MAPPED),
        ];
        for row in [0, 3, 4, 5] {
            expected[row] = owner_row;
        }
        assert_access_matrix(Some(&dacl), &expected);
    }

    #[test]
    fn access_matrix_null_dacl_grants_every_request() {
        let bytes = descriptor_with_dacl(None);
        let mut expected = [[DENIED; 6]; 8];
        for row in &mut expected {
            for (column, request) in MATRIX_REQUESTS.iter().enumerate() {
                row[column] = Ok(*request);
            }
        }
        assert_access_matrix(None, &expected);
        // NULL and absent DACLs are structurally distinct.
        let view = SecurityDescriptorView::parse(&bytes).unwrap();
        assert!(matches!(view.dacl_presence().unwrap(), DaclPresence::Null));
    }

    #[test]
    fn access_matrix_empty_dacl_denies_every_request() {
        let dacl = acl_with_flagged_aces(&[]);
        assert_access_matrix(Some(&dacl), &[[DENIED; 6]; 8]);
    }

    #[test]
    fn access_matrix_absent_dacl_is_access_denied() {
        // evaluate_dacl_access only grants through a present DACL; the
        // object layer decides the absent-DACL policy separately.
        let bytes = descriptor_with_control_and_dacl(SE_SELF_RELATIVE, None);
        let view = SecurityDescriptorView::parse(&bytes).unwrap();
        assert!(matches!(
            view.dacl_presence().unwrap(),
            DaclPresence::NotPresent
        ));
        for subjects in MATRIX_ROWS {
            let sids = subject_sids(subjects);
            for request in MATRIX_REQUESTS {
                assert_eq!(evaluate_dacl_access(&bytes, &sids, request), DENIED);
            }
        }
    }

    #[test]
    fn access_matrix_inherit_only_aces_do_not_control_the_object() {
        let owner = token_subject(1000);
        let group = token_subject(2000);
        let other = token_subject(3000);
        let dacl = acl_with_flagged_aces(&[
            (
                ACCESS_ALLOWED_ACE_TYPE,
                INHERIT_ONLY_ACE,
                ACCESS_READ,
                owner,
            ),
            (
                ACCESS_DENIED_ACE_TYPE,
                INHERIT_ONLY_ACE,
                ACCESS_WRITE,
                owner,
            ),
            (ACCESS_ALLOWED_ACE_TYPE, 0, ACCESS_WRITE, group),
            (
                ACCESS_ALLOWED_ACE_TYPE,
                INHERITED_ACE,
                ACCESS_EXECUTE,
                other,
            ),
            (ACCESS_DENIED_ACE_TYPE, 0, ACCESS_READ, owner),
        ]);
        let expected: Matrix = [
            // Owner: the inherit-only allow/deny are skipped; READ is denied.
            [DENIED; 6],
            // Member group.
            [DENIED, Ok(ACCESS_WRITE), DENIED, DENIED, DENIED, DENIED],
            // Other user: an inherited ACE is still effective.
            [DENIED, DENIED, Ok(ACCESS_EXECUTE), DENIED, DENIED, DENIED],
            // Owner + member group.
            [DENIED, Ok(ACCESS_WRITE), DENIED, DENIED, DENIED, DENIED],
            // Owner + other.
            [DENIED, DENIED, Ok(ACCESS_EXECUTE), DENIED, DENIED, DENIED],
            // Owner + member group + other.
            [
                DENIED,
                Ok(ACCESS_WRITE),
                Ok(ACCESS_EXECUTE),
                DENIED,
                DENIED,
                DENIED,
            ],
            // Outsider.
            [DENIED; 6],
            // Empty token.
            [DENIED; 6],
        ];
        assert_access_matrix(Some(&dacl), &expected);
    }

    #[test]
    fn check_access_mask_skips_inherit_only_aces_but_not_inherited_aces() {
        let sid = subject();
        let inherit_only = acl_with_flagged_aces(&[
            (ACCESS_ALLOWED_ACE_TYPE, INHERIT_ONLY_ACE, 0x1, sid),
            (ACCESS_DENIED_ACE_TYPE, INHERIT_ONLY_ACE, 0x2, sid),
        ]);
        let acl = AclView::parse(&inherit_only).unwrap();
        assert_eq!(check_access_mask(&acl, &[sid], 0x1), Ok(false));
        assert_eq!(check_access_mask(&acl, &[sid], 0x2), Ok(false));

        let inherited = acl_with_flagged_aces(&[
            (ACCESS_ALLOWED_ACE_TYPE, INHERITED_ACE, 0x1, sid),
            (ACCESS_DENIED_ACE_TYPE, INHERITED_ACE, 0x2, sid),
        ]);
        let acl = AclView::parse(&inherited).unwrap();
        assert_eq!(check_access_mask(&acl, &[sid], 0x1), Ok(true));
        assert_eq!(check_access_mask(&acl, &[sid], 0x2), Ok(false));
    }
}
