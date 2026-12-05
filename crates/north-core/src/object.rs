//! Fixed-capacity object lifetime and handle-table foundation.
//!
//! This is internal object-manager infrastructure. It does not yet implement
//! NT namespaces, object types, security, callbacks, name lookup, or exact
//! handle validation semantics.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectTypeTag {
    Directory,
    Process,
    Thread,
    Event,
    Mutant,
    Semaphore,
    Section,
    File,
    SymbolicLink,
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
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ObjectRecord {
    type_tag: ObjectTypeTag,
    references: u32,
    metadata: u64,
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
        let Some(index) = self.objects.iter().position(Option::is_none) else {
            return Err(ObjectError::TableFull);
        };
        self.objects[index] = Some(ObjectRecord {
            type_tag,
            references: 1,
            metadata: 0,
        });
        Ok(index)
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
            generation,
        });
        Ok(Self::encode(index, generation))
    }

    pub fn close<const N: usize>(
        &mut self,
        objects: &mut ObjectTable<N>,
        handle: HandleValue,
    ) -> Result<(), ObjectError> {
        let (index, entry) = self.take_entry(handle)?;
        let _ = objects.dereference(entry.object, entry.type_tag)?;
        self.entries[index] = None;
        self.generations[index] = self.generations[index].wrapping_add(1).max(1);
        Ok(())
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
}
