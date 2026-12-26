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
    live_count: usize,
    /// Guaranteed lower bound on the lowest unoccupied slot index.
    free_hint: usize,
}

impl<const N: usize> ObjectTable<N> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            objects: [None; N],
            live_count: 0,
            free_hint: 0,
        }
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
        let Some(rel) = self.objects[self.free_hint..]
            .iter()
            .position(Option::is_none)
        else {
            return Err(ObjectError::TableFull);
        };
        let index = self.free_hint + rel;
        self.objects[index] = Some(ObjectRecord {
            type_tag,
            references: 1,
            metadata: 0,
            permanent: false,
            security,
        });
        self.live_count += 1;
        self.free_hint = index + 1;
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
        Ok(self.record(object, type_tag)?.metadata)
    }

    pub fn set_metadata(
        &mut self,
        object: usize,
        type_tag: ObjectTypeTag,
        metadata: u64,
    ) -> Result<(), ObjectError> {
        self.record_mut(object, type_tag)?.metadata = metadata;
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
            self.live_count -= 1;
            if index < self.free_hint {
                self.free_hint = index;
            }
            return Ok(true);
        }
        Ok(false)
    }

    pub fn references(&self, index: usize, expected: ObjectTypeTag) -> Result<u32, ObjectError> {
        Ok(self.record(index, expected)?.references)
    }

    #[must_use]
    #[inline]
    pub const fn live_object_count(&self) -> usize {
        self.live_count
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
    live_count: usize,
    /// Guaranteed lower bound on the lowest unoccupied handle slot index.
    free_hint: usize,
}

impl<const H: usize> HandleTable<H> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [None; H],
            generations: [1; H],
            live_count: 0,
            free_hint: 0,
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
        let Some(rel) = self.entries[self.free_hint..]
            .iter()
            .position(Option::is_none)
        else {
            let _ = objects.dereference(object, type_tag);
            return Err(ObjectError::HandleTableFull);
        };
        let index = self.free_hint + rel;
        let generation = self.generations[index];
        self.entries[index] = Some(HandleEntry {
            object,
            type_tag,
            access,
            attributes: 0,
            generation,
        });
        self.live_count += 1;
        self.free_hint = index + 1;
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
    #[inline]
    pub const fn live_handle_count(&self) -> usize {
        self.live_count
    }

    pub fn live_handle_values(&self, output: &mut [u32]) -> usize {
        let limit = output.len().min(self.live_count);
        if limit == 0 {
            return 0;
        }
        let mut count = 0usize;
        for (index, entry) in self.entries.iter().enumerate() {
            if entry.is_some() {
                output[count] = Self::encode(index, self.generations[index]);
                count += 1;
                if count == limit {
                    break;
                }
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
        Ok(self.entry(handle)?.attributes)
    }

    pub fn set_attributes(
        &mut self,
        handle: HandleValue,
        attributes: u32,
    ) -> Result<(), ObjectError> {
        self.entry_mut(handle)?.attributes = attributes;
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
        self.live_count -= 1;
        if index < self.free_hint {
            self.free_hint = index;
        }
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

    #[inline]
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

    #[inline]
    fn entry_mut(&mut self, handle: HandleValue) -> Result<&mut HandleEntry, ObjectError> {
        let (index, generation) = Self::decode(handle);
        let entry = self
            .entries
            .get_mut(index)
            .and_then(Option::as_mut)
            .ok_or(ObjectError::InvalidHandle)?;
        if entry.generation != generation {
            return Err(ObjectError::InvalidHandle);
        }
        Ok(entry)
    }

    #[inline]
    fn take_entry(&mut self, handle: HandleValue) -> Result<(usize, HandleEntry), ObjectError> {
        let (index, _) = Self::decode(handle);
        Ok((index, self.entry(handle)?))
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

    /// Deterministic linear congruential generator (Numerical Recipes
    /// constants) so the churn sequence is reproducible across runs.
    struct Lcg(u64);

    impl Lcg {
        fn new(seed: u64) -> Self {
            Self(seed)
        }

        fn next_u32(&mut self) -> u32 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) as u32
        }

        fn below(&mut self, bound: u32) -> u32 {
            self.next_u32() % bound
        }
    }

    #[derive(Clone, Copy)]
    struct LiveHandle {
        handle: HandleValue,
        object: usize,
        type_tag: ObjectTypeTag,
        access: u32,
    }

    #[test]
    fn lcg_handle_churn_never_resolves_a_stale_handle() {
        const HANDLES: usize = 8;
        // Bounded so no 16-bit generation can wrap: a stale handle must stay
        // invalid for the whole run.
        const ITERATIONS: usize = 4_000;
        let mut objects = ObjectTable::<4>::new();
        let mut handles = HandleTable::<HANDLES>::new();
        let types = [
            ObjectTypeTag::Event,
            ObjectTypeTag::Semaphore,
            ObjectTypeTag::Mutant,
        ];
        let mut bases = [0; 3];
        for (index, type_tag) in types.iter().enumerate() {
            bases[index] = objects.create(*type_tag).unwrap();
        }
        let access_masks = [0x1u32, 0x2, 0x3, 0x4, 0xf];
        let mut live: [Option<LiveHandle>; HANDLES] = [None; HANDLES];
        // Handle value 0 is never produced (generations start at 1), so it
        // can mark unused stale slots.
        let mut stale: [HandleValue; 16] = [0; 16];
        let mut stale_count = 0usize;
        let mut rng = Lcg::new(0x5EED_0001);
        let mut opens = 0usize;
        let mut closes = 0usize;
        for _ in 0..ITERATIONS {
            let live_count = live.iter().flatten().count();
            if live_count == 0 || rng.below(100) < 60 {
                let slot = rng.below(types.len() as u32) as usize;
                let access = access_masks[rng.below(access_masks.len() as u32) as usize];
                match handles.open(&mut objects, bases[slot], types[slot], access) {
                    Ok(handle) => {
                        opens += 1;
                        assert!(live.iter().flatten().all(|entry| entry.handle != handle));
                        let free = live.iter().position(Option::is_none).unwrap();
                        live[free] = Some(LiveHandle {
                            handle,
                            object: bases[slot],
                            type_tag: types[slot],
                            access,
                        });
                        assert_eq!(
                            handles.inspect(handle),
                            Ok((bases[slot], types[slot], access))
                        );
                        assert_eq!(
                            handles.resolve(handle, types[slot], access),
                            Ok(bases[slot])
                        );
                    }
                    Err(error) => {
                        assert_eq!(error, ObjectError::HandleTableFull);
                        assert_eq!(live_count, HANDLES);
                    }
                }
            } else {
                let pick = rng.below(live_count as u32) as usize;
                let position = live
                    .iter()
                    .enumerate()
                    .filter(|(_, entry)| entry.is_some())
                    .nth(pick)
                    .map(|(index, _)| index)
                    .unwrap();
                let closed = live[position].take().unwrap();
                assert_eq!(handles.close(&mut objects, closed.handle), Ok(false));
                closes += 1;
                stale[stale_count % stale.len()] = closed.handle;
                stale_count += 1;
                assert_eq!(
                    handles.resolve(closed.handle, closed.type_tag, closed.access),
                    Err(ObjectError::InvalidHandle)
                );
                assert_eq!(
                    handles.resolve(closed.handle, closed.type_tag, 0),
                    Err(ObjectError::InvalidHandle)
                );
                assert_eq!(
                    handles.inspect(closed.handle),
                    Err(ObjectError::InvalidHandle)
                );
                assert_eq!(
                    handles.attributes(closed.handle),
                    Err(ObjectError::InvalidHandle)
                );
                assert_eq!(
                    handles.set_attributes(closed.handle, 0),
                    Err(ObjectError::InvalidHandle)
                );
                // Immediate reuse must not resurrect the stale value: the
                // generation differs even when the slot is reused.
                if rng.below(100) < 40 {
                    // `open` allocates the lowest free slot, which is the
                    // closed slot only when it is the lowest one.
                    let lowest_free = handles.entries.iter().position(Option::is_none).unwrap();
                    let reused_closed_slot = lowest_free == (closed.handle & 0xffff) as usize;
                    let replacement = handles
                        .open(&mut objects, closed.object, closed.type_tag, closed.access)
                        .unwrap();
                    if reused_closed_slot {
                        assert_eq!(replacement & 0xffff, closed.handle & 0xffff);
                        assert_eq!(replacement >> 16, (closed.handle >> 16) + 1);
                    }
                    assert_ne!(replacement, closed.handle);
                    assert!(live
                        .iter()
                        .flatten()
                        .all(|entry| entry.handle != replacement));
                    assert_eq!(
                        handles.resolve(closed.handle, closed.type_tag, closed.access),
                        Err(ObjectError::InvalidHandle)
                    );
                    assert_eq!(
                        handles.inspect(replacement),
                        Ok((closed.object, closed.type_tag, closed.access))
                    );
                    let free = live.iter().position(Option::is_none).unwrap();
                    live[free] = Some(LiveHandle {
                        handle: replacement,
                        object: closed.object,
                        type_tag: closed.type_tag,
                        access: closed.access,
                    });
                }
            }
            // Every handle ever closed stays invalid after later reuses.
            for stale_handle in stale.iter().take(stale_count.min(stale.len())) {
                assert_eq!(
                    handles.inspect(*stale_handle),
                    Err(ObjectError::InvalidHandle)
                );
            }
            // Reference counts equal one creator reference per object plus
            // exactly the live handles, so no open or close leaked a
            // reference.
            for (index, base) in bases.iter().enumerate() {
                let live_for_object = live
                    .iter()
                    .flatten()
                    .filter(|entry| entry.object == *base && entry.type_tag == types[index])
                    .count();
                assert_eq!(
                    objects.references(*base, types[index]),
                    Ok(1 + u32::try_from(live_for_object).unwrap())
                );
                assert_eq!(
                    handles.handle_count_for_object(*base, types[index]),
                    live_for_object
                );
            }
            for entry in live.iter().flatten() {
                assert_eq!(
                    handles.resolve(entry.handle, entry.type_tag, entry.access),
                    Ok(entry.object)
                );
            }
        }
        assert!(opens > 500, "expected substantial opens, got {opens}");
        assert!(closes > 500, "expected substantial closes, got {closes}");
        for entry in live.iter_mut() {
            if let Some(entry) = entry.take() {
                assert_eq!(handles.close(&mut objects, entry.handle), Ok(false));
            }
        }
        for (index, base) in bases.iter().enumerate() {
            assert_eq!(objects.dereference(*base, types[index]), Ok(true));
        }
        assert_eq!(objects.live_object_count(), 0);
    }

    #[test]
    fn handle_attributes_and_access_masks_survive_open_inspect_close() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let object = objects.create(ObjectTypeTag::Event).unwrap();
        let read = handles
            .open(&mut objects, object, ObjectTypeTag::Event, 0x1)
            .unwrap();
        let all = handles
            .open(&mut objects, object, ObjectTypeTag::Event, 0xf)
            .unwrap();
        assert_ne!(read, all);
        assert_eq!(
            handles.inspect(read),
            Ok((object, ObjectTypeTag::Event, 0x1))
        );
        assert_eq!(
            handles.inspect(all),
            Ok((object, ObjectTypeTag::Event, 0xf))
        );
        assert_eq!(handles.attributes(read), Ok(0));
        assert_eq!(handles.attributes(all), Ok(0));
        assert_eq!(handles.set_attributes(read, 0x2), Ok(()));
        assert_eq!(handles.attributes(read), Ok(0x2));
        assert_eq!(handles.attributes(all), Ok(0));
        // Attributes are per handle and never alias the access mask.
        assert_eq!(
            handles.inspect(read),
            Ok((object, ObjectTypeTag::Event, 0x1))
        );
        assert_eq!(handles.resolve(read, ObjectTypeTag::Event, 0x1), Ok(object));
        assert_eq!(handles.resolve(read, ObjectTypeTag::Event, 0), Ok(object));
        assert_eq!(
            handles.resolve(read, ObjectTypeTag::Event, 0x2),
            Err(ObjectError::AccessDenied)
        );
        assert_eq!(handles.resolve(all, ObjectTypeTag::Event, 0xf), Ok(object));
        assert_eq!(
            handles.resolve(all, ObjectTypeTag::Event, 0x10),
            Err(ObjectError::AccessDenied)
        );
        // Type validation precedes the access check.
        assert_eq!(
            handles.resolve(read, ObjectTypeTag::Thread, 0x1),
            Err(ObjectError::TypeMismatch)
        );
        // Closing one handle leaves the other's access and attributes intact.
        assert_eq!(handles.close(&mut objects, read), Ok(false));
        assert_eq!(
            handles.resolve(read, ObjectTypeTag::Event, 0x1),
            Err(ObjectError::InvalidHandle)
        );
        assert_eq!(handles.inspect(read), Err(ObjectError::InvalidHandle));
        assert_eq!(handles.attributes(read), Err(ObjectError::InvalidHandle));
        assert_eq!(
            handles.set_attributes(read, 0x4),
            Err(ObjectError::InvalidHandle)
        );
        assert_eq!(handles.attributes(all), Ok(0));
        assert_eq!(
            handles.inspect(all),
            Ok((object, ObjectTypeTag::Event, 0xf))
        );
        assert_eq!(handles.close(&mut objects, all), Ok(false));
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(1));
    }

    #[test]
    fn capacity_exhaustion_and_failed_opens_leave_no_orphan_references() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let first = objects.create(ObjectTypeTag::Event).unwrap();
        let second = objects.create(ObjectTypeTag::Semaphore).unwrap();
        assert_eq!(
            objects.create(ObjectTypeTag::Mutant),
            Err(ObjectError::TableFull)
        );
        assert_eq!(objects.live_object_count(), 2);

        let first_handle = handles
            .open(&mut objects, first, ObjectTypeTag::Event, 0x1)
            .unwrap();
        let second_handle = handles
            .open(&mut objects, second, ObjectTypeTag::Semaphore, 0x2)
            .unwrap();
        assert_eq!(objects.references(first, ObjectTypeTag::Event), Ok(2));
        assert_eq!(objects.references(second, ObjectTypeTag::Semaphore), Ok(2));

        // A full handle table rolls back the object reference it just took.
        assert_eq!(
            handles.open(&mut objects, first, ObjectTypeTag::Event, 0x4),
            Err(ObjectError::HandleTableFull)
        );
        assert_eq!(objects.references(first, ObjectTypeTag::Event), Ok(2));
        assert_eq!(objects.references(second, ObjectTypeTag::Semaphore), Ok(2));
        assert_eq!(objects.live_object_count(), 2);
        assert_eq!(
            handles.handle_count_for_object(first, ObjectTypeTag::Event),
            1
        );

        // The failed open consumed no handle slot: closing one handle makes
        // exactly one new open possible.
        assert_eq!(handles.close(&mut objects, second_handle), Ok(false));
        assert_eq!(objects.references(second, ObjectTypeTag::Semaphore), Ok(1));
        let replacement = handles
            .open(&mut objects, second, ObjectTypeTag::Semaphore, 0x8)
            .unwrap();
        assert_eq!(objects.references(second, ObjectTypeTag::Semaphore), Ok(2));
        assert_eq!(
            handles.open(&mut objects, second, ObjectTypeTag::Semaphore, 0x8),
            Err(ObjectError::HandleTableFull)
        );
        assert_eq!(objects.references(second, ObjectTypeTag::Semaphore), Ok(2));

        // Invalid target or type fails before any reference is taken.
        assert_eq!(
            handles.open(&mut objects, 99, ObjectTypeTag::Event, 0x1),
            Err(ObjectError::InvalidObject)
        );
        assert_eq!(
            handles.open(&mut objects, first, ObjectTypeTag::Thread, 0x1),
            Err(ObjectError::TypeMismatch)
        );
        assert_eq!(objects.references(first, ObjectTypeTag::Event), Ok(2));
        assert_eq!(objects.live_object_count(), 2);

        // Out-of-range and zero-generation handles are rejected exactly.
        assert_eq!(
            handles.resolve(0x0000_0002, ObjectTypeTag::Event, 0x1),
            Err(ObjectError::InvalidHandle)
        );
        assert_eq!(
            handles.attributes(0x0000_0002),
            Err(ObjectError::InvalidHandle)
        );
        assert_eq!(
            handles.close(&mut objects, 0x0000_0002),
            Err(ObjectError::InvalidHandle)
        );
        assert_eq!(
            handles.resolve(0x0000_0000, ObjectTypeTag::Event, 0),
            Err(ObjectError::InvalidHandle)
        );

        // Drain: only the creator references remain, then the objects die.
        assert_eq!(handles.close(&mut objects, first_handle), Ok(false));
        assert_eq!(handles.close(&mut objects, replacement), Ok(false));
        assert_eq!(objects.live_object_count(), 2);
        assert_eq!(objects.dereference(first, ObjectTypeTag::Event), Ok(true));
        assert_eq!(
            objects.dereference(second, ObjectTypeTag::Semaphore),
            Ok(true)
        );
        assert_eq!(objects.live_object_count(), 0);
    }

    #[test]
    fn duplicate_handle_closes_preserve_object_until_last_close() {
        let mut objects = ObjectTable::<2>::new();
        let mut handles = HandleTable::<2>::new();
        let object = objects.create(ObjectTypeTag::Event).unwrap();
        let first = handles
            .open(&mut objects, object, ObjectTypeTag::Event, 0x1)
            .unwrap();
        let second = handles
            .open(&mut objects, object, ObjectTypeTag::Event, 0x2)
            .unwrap();
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(3));
        assert_eq!(
            handles.handle_count_for_object(object, ObjectTypeTag::Event),
            2
        );

        assert_eq!(handles.close(&mut objects, first), Ok(false));
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(2));
        assert_eq!(
            handles.resolve(first, ObjectTypeTag::Event, 0x1),
            Err(ObjectError::InvalidHandle)
        );
        assert_eq!(
            handles.resolve(second, ObjectTypeTag::Event, 0x2),
            Ok(object)
        );
        // Closing the same handle twice releases no second reference, and the
        // syscall wrapper reports exactly STATUS_INVALID_HANDLE.
        assert_eq!(
            handles.close(&mut objects, first),
            Err(ObjectError::InvalidHandle)
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(2));
        assert_eq!(
            crate::system_calls::nt_close(&mut objects, &mut handles, first),
            crate::NtStatus::INVALID_HANDLE
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(2));

        // A stale close must not release the handle that reused its slot, and
        // the reused handle's generation is exactly one greater.
        let replacement = handles
            .open(&mut objects, object, ObjectTypeTag::Event, 0x4)
            .unwrap();
        assert_eq!(replacement & 0xffff, first & 0xffff);
        assert_eq!(replacement >> 16, (first >> 16) + 1);
        assert_eq!(
            handles.close(&mut objects, first),
            Err(ObjectError::InvalidHandle)
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(3));
        assert_eq!(
            handles.resolve(replacement, ObjectTypeTag::Event, 0x4),
            Ok(object)
        );

        // Releasing the creator reference leaves the last handle owning the
        // object; only closing that handle destroys it.
        assert_eq!(objects.dereference(object, ObjectTypeTag::Event), Ok(false));
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(2));
        assert_eq!(handles.close(&mut objects, second), Ok(false));
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(1));
        assert_eq!(
            handles.resolve(replacement, ObjectTypeTag::Event, 0x4),
            Ok(object)
        );
        assert_eq!(
            crate::system_calls::nt_close(&mut objects, &mut handles, replacement),
            crate::NtStatus::SUCCESS
        );
        assert_eq!(objects.live_object_count(), 0);
        assert_eq!(
            objects.references(object, ObjectTypeTag::Event),
            Err(ObjectError::InvalidObject)
        );
        assert_eq!(
            handles.resolve(replacement, ObjectTypeTag::Event, 0x4),
            Err(ObjectError::InvalidHandle)
        );
        assert_eq!(
            crate::system_calls::nt_close(&mut objects, &mut handles, replacement),
            crate::NtStatus::INVALID_HANDLE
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
