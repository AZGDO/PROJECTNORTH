//! Fixed-capacity object lifetime and handle-table foundation.
//!
//! This is internal object-manager infrastructure. It does not yet implement
//! NT namespaces, object types, complete security-reference-monitor policy, callbacks, name lookup, or exact
//! handle validation semantics.

use crate::security::{
    check_access_mask, DaclPresence, SecurityDescriptorView, SecurityError, Sid,
};

pub const OBJECT_SECURITY_DESCRIPTOR_CAPACITY: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectTypeTag {
    Directory,
    Process,
    Thread,
    Event,
    Mutant,
    Semaphore,
    Timer,
    Section,
    File,
    SymbolicLink,
    Key,
    Token,
    IoCompletion,
    KeyedEvent,
    Mailslot,
    NamedPipe,
    Job,
    DebugObject,
    ReserveObject,
    WaitCompletionPacket,
    Port,
    WorkerFactory,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectError {
    TableFull,
    InvalidObject,
    TypeMismatch,
    ReferenceOverflow,
    InvalidHandle,
    HandleTableFull,
    AccessDenied,
    SecurityDescriptorTooLarge,
    Security(SecurityError),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SecurityDescriptorStorage {
    bytes: [u8; OBJECT_SECURITY_DESCRIPTOR_CAPACITY],
    len: u16,
}

impl SecurityDescriptorStorage {
    fn new(descriptor: &[u8]) -> Result<Self, ObjectError> {
        if descriptor.len() > OBJECT_SECURITY_DESCRIPTOR_CAPACITY {
            return Err(ObjectError::SecurityDescriptorTooLarge);
        }
        SecurityDescriptorView::parse(descriptor).map_err(ObjectError::Security)?;
        let mut storage = Self {
            bytes: [0; OBJECT_SECURITY_DESCRIPTOR_CAPACITY],
            len: descriptor.len() as u16,
        };
        storage.bytes[..descriptor.len()].copy_from_slice(descriptor);
        Ok(storage)
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ObjectRecord {
    type_tag: ObjectTypeTag,
    references: u32,
    metadata: u64,
    permanent: bool,
    security: Option<SecurityDescriptorStorage>,
}

#[derive(Clone, Copy, Debug)]
pub struct ObjectTable<const N: usize> {
    objects: [Option<ObjectRecord>; N],
}

impl<const N: usize> ObjectTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self { objects: [None; N] }
    }

    pub fn create(&mut self, type_tag: ObjectTypeTag) -> Result<usize, ObjectError> {
        self.create_with_security(type_tag, None)
    }

    pub fn create_with_security(
        &mut self,
        type_tag: ObjectTypeTag,
        security_descriptor: Option<&[u8]>,
    ) -> Result<usize, ObjectError> {
        let security = security_descriptor
            .map(SecurityDescriptorStorage::new)
            .transpose()?;
        let Some(index) = self.objects.iter().position(Option::is_none) else {
            return Err(ObjectError::TableFull);
        };
        self.objects[index] = Some(ObjectRecord {
            type_tag,
            references: 1,
            metadata: 0,
            permanent: false,
            security,
        });
        Ok(index)
    }

    pub fn assign_security(
        &mut self,
        object: usize,
        type_tag: ObjectTypeTag,
        security_descriptor: Option<&[u8]>,
    ) -> Result<(), ObjectError> {
        let security = security_descriptor
            .map(SecurityDescriptorStorage::new)
            .transpose()?;
        self.record_mut(object, type_tag)?.security = security;
        Ok(())
    }

    pub fn security_descriptor(
        &self,
        object: usize,
        type_tag: ObjectTypeTag,
    ) -> Result<Option<&[u8]>, ObjectError> {
        let record = self
            .objects
            .get(object)
            .and_then(Option::as_ref)
            .ok_or(ObjectError::InvalidObject)?;
        if record.type_tag != type_tag {
            return Err(ObjectError::TypeMismatch);
        }
        Ok(record
            .security
            .as_ref()
            .map(SecurityDescriptorStorage::bytes))
    }

    /// Simplified foundational access check. Missing object security, an
    /// absent DACL, or a NULL DACL grants in this layer; a present DACL uses
    /// the deterministic deny-precedence evaluator. This is deliberately not
    /// complete Security Reference Monitor semantics.
    pub fn check_access(
        &self,
        object: usize,
        type_tag: ObjectTypeTag,
        subject_sids: &[Sid],
        required_access: u32,
    ) -> Result<bool, ObjectError> {
        let Some(descriptor_bytes) = self.security_descriptor(object, type_tag)? else {
            return Ok(true);
        };
        let descriptor =
            SecurityDescriptorView::parse(descriptor_bytes).map_err(ObjectError::Security)?;
        match descriptor.dacl_presence().map_err(ObjectError::Security)? {
            DaclPresence::NotPresent | DaclPresence::Null => Ok(true),
            DaclPresence::Present(acl) => check_access_mask(&acl, subject_sids, required_access)
                .map_err(ObjectError::Security),
        }
    }

    pub fn set_permanent(
        &mut self,
        object: usize,
        type_tag: ObjectTypeTag,
        permanent: bool,
    ) -> Result<(), ObjectError> {
        self.record_mut(object, type_tag)?.permanent = permanent;
        Ok(())
    }

    pub fn is_permanent(
        &self,
        object: usize,
        type_tag: ObjectTypeTag,
    ) -> Result<bool, ObjectError> {
        let record = self
            .objects
            .get(object)
            .and_then(Option::as_ref)
            .ok_or(ObjectError::InvalidObject)?;
        if record.type_tag != type_tag {
            return Err(ObjectError::TypeMismatch);
        }
        Ok(record.permanent)
    }

    pub fn reference(&mut self, index: usize, expected: ObjectTypeTag) -> Result<(), ObjectError> {
        let record = self.record_mut(index, expected)?;
        record.references = record
            .references
            .checked_add(1)
            .ok_or(ObjectError::ReferenceOverflow)?;
        Ok(())
    }

    pub fn metadata(&self, object: usize, type_tag: ObjectTypeTag) -> Result<u64, ObjectError> {
        let record = self.record(object, type_tag)?;
        if record.type_tag != type_tag {
            return Err(ObjectError::TypeMismatch);
        }
        Ok(record.metadata)
    }

    pub fn set_metadata(
        &mut self,
        object: usize,
        type_tag: ObjectTypeTag,
        metadata: u64,
    ) -> Result<(), ObjectError> {
        let record = self.record_mut(object, type_tag)?;
        if record.type_tag != type_tag {
            return Err(ObjectError::TypeMismatch);
        }
        record.metadata = metadata;
        Ok(())
    }

    pub fn dereference(
        &mut self,
        index: usize,
        expected: ObjectTypeTag,
    ) -> Result<bool, ObjectError> {
        let record = self.record_mut(index, expected)?;
        if record.references == 0 {
            return Err(ObjectError::InvalidObject);
        }
        record.references -= 1;
        if record.references == 0 {
            self.objects[index] = None;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn references(&self, index: usize, expected: ObjectTypeTag) -> Result<u32, ObjectError> {
        Ok(self.record(index, expected)?.references)
    }

    #[must_use]
    pub fn live_object_count(&self) -> usize {
        self.objects.iter().flatten().count()
    }

    fn record(&self, index: usize, expected: ObjectTypeTag) -> Result<ObjectRecord, ObjectError> {
        let record = self
            .objects
            .get(index)
            .copied()
            .flatten()
            .ok_or(ObjectError::InvalidObject)?;
        if record.type_tag != expected {
            return Err(ObjectError::TypeMismatch);
        }
        Ok(record)
    }

    fn record_mut(
        &mut self,
        index: usize,
        expected: ObjectTypeTag,
    ) -> Result<&mut ObjectRecord, ObjectError> {
        let record = self
            .objects
            .get_mut(index)
            .and_then(Option::as_mut)
            .ok_or(ObjectError::InvalidObject)?;
        if record.type_tag != expected {
            return Err(ObjectError::TypeMismatch);
        }
        Ok(record)
    }
}

impl<const N: usize> Default for ObjectTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

pub type HandleValue = u32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HandleEntry {
    object: usize,
    type_tag: ObjectTypeTag,
    access: u32,
    attributes: u32,
    generation: u16,
}

#[derive(Clone, Copy, Debug)]
pub struct HandleTable<const H: usize> {
    entries: [Option<HandleEntry>; H],
    generations: [u16; H],
}

impl<const H: usize> HandleTable<H> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; H],
            generations: [1; H],
        }
    }

    pub fn open<const N: usize>(
        &mut self,
        objects: &mut ObjectTable<N>,
        object: usize,
        type_tag: ObjectTypeTag,
        access: u32,
    ) -> Result<HandleValue, ObjectError> {
        objects.reference(object, type_tag)?;
        let Some(index) = self.entries.iter().position(Option::is_none) else {
            let _ = objects.dereference(object, type_tag);
            return Err(ObjectError::HandleTableFull);
        };
        let generation = self.generations[index];
        self.entries[index] = Some(HandleEntry {
            object,
            type_tag,
            access,
            attributes: 0,
            generation,
        });
        Ok(Self::encode(index, generation))
    }

    /// Open after evaluating the object's fixed security descriptor against
    /// subject SIDs. The check happens before object references or handle
    /// slots are consumed, so denial has no object-table side effects.
    pub fn open_checked<const N: usize>(
        &mut self,
        objects: &mut ObjectTable<N>,
        object: usize,
        type_tag: ObjectTypeTag,
        access: u32,
        subject_sids: &[Sid],
    ) -> Result<HandleValue, ObjectError> {
        // Probe-corrected NT-OB-0020: opening an object with a zero desired
        // access mask is denied, unlike zero-access creation which succeeds.
        if access == 0 {
            return Err(ObjectError::AccessDenied);
        }
        if !objects.check_access(object, type_tag, subject_sids, access)? {
            return Err(ObjectError::AccessDenied);
        }
        self.open(objects, object, type_tag, access)
    }

    #[must_use]
    pub fn live_handle_count(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    pub fn live_handle_values(&self, output: &mut [u32]) -> usize {
        let mut count = 0usize;
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.is_some() && count < output.len() {
                output[count] = Self::encode(index, self.generations[index]);
                count += 1;
            }
        }
        count
    }

    #[must_use]
    pub fn handle_count_for_object(&self, object: usize, type_tag: ObjectTypeTag) -> usize {
        self.entries
            .iter()
            .flatten()
            .filter(|entry| entry.object == object && entry.type_tag == type_tag)
            .count()
    }

    pub fn attributes(&self, handle: HandleValue) -> Result<u32, ObjectError> {
        let (index, generation) = Self::decode(handle);
        let entry = self
            .entries
            .get(index)
            .and_then(Option::as_ref)
            .ok_or(ObjectError::InvalidHandle)?;
        if entry.generation != generation {
            return Err(ObjectError::InvalidHandle);
        }
        Ok(entry.attributes)
    }

    pub fn set_attributes(
        &mut self,
        handle: HandleValue,
        attributes: u32,
    ) -> Result<(), ObjectError> {
        let (index, generation) = Self::decode(handle);
        let entry = self
            .entries
            .get_mut(index)
            .and_then(Option::as_mut)
            .ok_or(ObjectError::InvalidHandle)?;
        if entry.generation != generation {
            return Err(ObjectError::InvalidHandle);
        }
        entry.attributes = attributes;
        Ok(())
    }

    pub fn close<const N: usize>(
        &mut self,
        objects: &mut ObjectTable<N>,
        handle: HandleValue,
    ) -> Result<bool, ObjectError> {
        let (index, entry) = self.take_entry(handle)?;
        let destroyed = objects.dereference(entry.object, entry.type_tag)?;
        self.entries[index] = None;
        self.generations[index] = self.generations[index].wrapping_add(1).max(1);
        Ok(destroyed)
    }

    pub fn resolve(
        &self,
        handle: HandleValue,
        expected: ObjectTypeTag,
        required_access: u32,
    ) -> Result<usize, ObjectError> {
        let entry = self.entry(handle)?;
        if entry.type_tag != expected {
            return Err(ObjectError::TypeMismatch);
        }
        if entry.access & required_access != required_access {
            return Err(ObjectError::AccessDenied);
        }
        Ok(entry.object)
    }

    /// Inspect a generation-valid handle without imposing an access mask. This
    /// is intended for operations such as duplication that perform their own
    /// access-policy validation.
    pub fn inspect(&self, handle: HandleValue) -> Result<(usize, ObjectTypeTag, u32), ObjectError> {
        let entry = self.entry(handle)?;
        Ok((entry.object, entry.type_tag, entry.access))
    }

    fn entry(&self, handle: HandleValue) -> Result<HandleEntry, ObjectError> {
        let (index, generation) = Self::decode(handle);
        let entry = self
            .entries
            .get(index)
            .copied()
            .flatten()
            .ok_or(ObjectError::InvalidHandle)?;
        if entry.generation != generation {
            return Err(ObjectError::InvalidHandle);
        }
        Ok(entry)
    }

    fn take_entry(&mut self, handle: HandleValue) -> Result<(usize, HandleEntry), ObjectError> {
        let (index, generation) = Self::decode(handle);
        let entry = self
            .entries
            .get(index)
            .copied()
            .flatten()
            .ok_or(ObjectError::InvalidHandle)?;
        if entry.generation != generation {
            return Err(ObjectError::InvalidHandle);
        }
        Ok((index, entry))
    }

    fn encode(index: usize, generation: u16) -> HandleValue {
        ((generation as u32) << 16) | index as u32
    }

    fn decode(handle: HandleValue) -> (usize, u16) {
        ((handle & 0xffff) as usize, (handle >> 16) as u16)
    }
}

impl<const H: usize> Default for HandleTable<H> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;

    #[test]
    fn object_lifetime_reaches_zero_and_reuses_slot() {
        let mut objects = ObjectTable::<2>::new();
        let object = objects.create(ObjectTypeTag::Event).unwrap();
        objects.reference(object, ObjectTypeTag::Event).unwrap();
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(2));
        assert_eq!(objects.dereference(object, ObjectTypeTag::Event), Ok(false));
        assert_eq!(objects.dereference(object, ObjectTypeTag::Event), Ok(true));
        assert_eq!(
            objects.references(object, ObjectTypeTag::Event),
            Err(ObjectError::InvalidObject)
        );
    }

    #[test]
    fn open_resolve_close_and_stale_handle_rejection_work() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let object = objects.create(ObjectTypeTag::Event).unwrap();
        let handle = handles
            .open(&mut objects, object, ObjectTypeTag::Event, 0x3)
            .unwrap();
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(2));
        assert_eq!(
            handles.resolve(handle, ObjectTypeTag::Event, 0x2),
            Ok(object)
        );
        assert_eq!(
            handles.resolve(handle, ObjectTypeTag::Event, 0x4),
            Err(ObjectError::AccessDenied)
        );
        assert_eq!(
            handles.resolve(handle, ObjectTypeTag::Thread, 0x1),
            Err(ObjectError::TypeMismatch)
        );
        handles.close(&mut objects, handle).unwrap();
        assert_eq!(
            handles.resolve(handle, ObjectTypeTag::Event, 0x1),
            Err(ObjectError::InvalidHandle)
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(1));
    }

    #[test]
    fn generation_reuse_does_not_validate_stale_handle() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<1>::new();
        let object = objects.create(ObjectTypeTag::Event).unwrap();
        let old = handles
            .open(&mut objects, object, ObjectTypeTag::Event, 1)
            .unwrap();
        handles.close(&mut objects, old).unwrap();
        let new = handles
            .open(&mut objects, object, ObjectTypeTag::Event, 1)
            .unwrap();
        assert_ne!(old, new);
        assert_eq!(
            handles.resolve(old, ObjectTypeTag::Event, 1),
            Err(ObjectError::InvalidHandle)
        );
        assert_eq!(handles.resolve(new, ObjectTypeTag::Event, 1), Ok(object));
    }

    #[test]
    fn capacity_and_type_errors_are_explicit() {
        let mut objects = ObjectTable::<1>::new();
        let event = objects.create(ObjectTypeTag::Event).unwrap();
        assert_eq!(
            objects.create(ObjectTypeTag::Thread),
            Err(ObjectError::TableFull)
        );
        assert_eq!(
            objects.reference(event, ObjectTypeTag::Thread),
            Err(ObjectError::TypeMismatch)
        );
        assert_eq!(
            objects.reference(99, ObjectTypeTag::Event),
            Err(ObjectError::InvalidObject)
        );
    }

    fn security_subject() -> crate::security::Sid {
        let mut subauthorities = [0; crate::security::SID_MAX_SUBAUTHORITIES];
        subauthorities[0] = 5;
        subauthorities[1] = 101;
        crate::security::Sid::new([0, 0, 0, 0, 0, 5], subauthorities, 2)
    }

    fn security_descriptor_with_allow(mask: u32) -> std::vec::Vec<u8> {
        use crate::security::{
            ACCESS_ALLOWED_ACE_TYPE, ACL_REVISION, SECURITY_DESCRIPTOR_REVISION, SE_DACL_PRESENT,
            SE_SELF_RELATIVE,
        };
        let sid = security_subject();
        let mut sid_bytes = [0; 64];
        let sid_len = sid.encode_into(&mut sid_bytes).unwrap();
        let ace_size = (8 + sid_len) as u16;
        let acl_size = 8 + ace_size;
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
        bytes.push(ACL_REVISION);
        bytes.push(0);
        bytes.extend_from_slice(&acl_size.to_le_bytes());
        bytes.extend_from_slice(&1u16.to_le_bytes());
        bytes.extend_from_slice(&[0, 0]);
        bytes.push(ACCESS_ALLOWED_ACE_TYPE);
        bytes.push(0);
        bytes.extend_from_slice(&ace_size.to_le_bytes());
        bytes.extend_from_slice(&mask.to_le_bytes());
        bytes.extend_from_slice(&sid_bytes[..sid_len]);
        bytes
    }

    #[test]
    fn checked_open_enforces_descriptor_without_consuming_references_on_deny() {
        let sid = security_subject();
        let descriptor = security_descriptor_with_allow(0x1);
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let object = objects
            .create_with_security(ObjectTypeTag::Event, Some(&descriptor))
            .unwrap();
        assert_eq!(
            handles.open_checked(&mut objects, object, ObjectTypeTag::Event, 0x2, &[sid]),
            Err(ObjectError::AccessDenied)
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(1));
        let handle = handles
            .open_checked(&mut objects, object, ObjectTypeTag::Event, 0x1, &[sid])
            .unwrap();
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(2));
        handles.close(&mut objects, handle).unwrap();
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(1));
    }

    #[test]
    fn missing_and_null_dacls_grant_in_the_simplified_foundation() {
        use crate::security::{SECURITY_DESCRIPTOR_REVISION, SE_DACL_PRESENT, SE_SELF_RELATIVE};
        let sid = security_subject();
        let mut null_dacl = std::vec::Vec::new();
        null_dacl.push(SECURITY_DESCRIPTOR_REVISION);
        null_dacl.push(0);
        null_dacl.extend_from_slice(&(SE_SELF_RELATIVE | SE_DACL_PRESENT).to_le_bytes());
        null_dacl.extend_from_slice(&0u32.to_le_bytes());
        null_dacl.extend_from_slice(&0u32.to_le_bytes());
        null_dacl.extend_from_slice(&0u32.to_le_bytes());
        null_dacl.extend_from_slice(&0u32.to_le_bytes());
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let unprotected = objects.create(ObjectTypeTag::Event).unwrap();
        let null_protected = objects
            .create_with_security(ObjectTypeTag::Event, Some(&null_dacl))
            .unwrap();
        assert!(handles
            .open_checked(&mut objects, unprotected, ObjectTypeTag::Event, 0x1, &[sid])
            .is_ok());
        assert!(handles
            .open_checked(
                &mut objects,
                null_protected,
                ObjectTypeTag::Event,
                0x1,
                &[sid]
            )
            .is_ok());
    }

    #[test]
    fn malformed_and_oversized_security_descriptors_are_rejected_before_creation() {
        let mut objects = ObjectTable::<1>::new();
        assert!(matches!(
            objects.create_with_security(ObjectTypeTag::Event, Some(&[1, 0, 0])),
            Err(ObjectError::Security(_))
        ));
        let oversized = [0u8; OBJECT_SECURITY_DESCRIPTOR_CAPACITY + 1];
        assert_eq!(
            objects.create_with_security(ObjectTypeTag::Event, Some(&oversized)),
            Err(ObjectError::SecurityDescriptorTooLarge)
        );
    }
}
