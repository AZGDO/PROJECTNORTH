//! Fixed-capacity object namespace foundation.
//! Internal infrastructure only; exact NT path parsing, ACLs, object type
//! callbacks, symbolic links, and case-preserving behavior are not implemented.

use crate::object::{ObjectTable, ObjectTypeTag};

pub const MAX_COMPONENT_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NamespaceError {
    InvalidName,
    NameTooLong,
    DuplicateName,
    DirectoryFull,
    InvalidObject,
    NotFound,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NamespaceEntry {
    object: usize,
    type_tag: ObjectTypeTag,
    len: u8,
    name: [u8; MAX_COMPONENT_BYTES],
}

#[derive(Clone, Copy, Debug)]
pub struct ObjectDirectory<const ENTRIES: usize> {
    entries: [Option<NamespaceEntry>; ENTRIES],
    case_insensitive: bool,
}

impl<const ENTRIES: usize> ObjectDirectory<ENTRIES> {
    #[must_use]
    pub const fn new(case_insensitive: bool) -> Self {
        Self {
            entries: [None; ENTRIES],
            case_insensitive,
        }
    }

    pub fn insert<const OBJECTS: usize>(
        &mut self,
        objects: &mut ObjectTable<OBJECTS>,
        name: &str,
        object: usize,
        type_tag: ObjectTypeTag,
    ) -> Result<(), NamespaceError> {
        let (storage, len) = normalize_name(name, self.case_insensitive)?;
        let name = &storage[..len];
        objects
            .reference(object, type_tag)
            .map_err(|_| NamespaceError::InvalidObject)?;
        if self.find_entry(name).is_some() {
            let _ = objects.dereference(object, type_tag);
            return Err(NamespaceError::DuplicateName);
        }
        let Some(slot) = self.entries.iter_mut().find(|slot| slot.is_none()) else {
            let _ = objects.dereference(object, type_tag);
            return Err(NamespaceError::DirectoryFull);
        };
        let mut stored = [0; MAX_COMPONENT_BYTES];
        stored[..len].copy_from_slice(name);
        *slot = Some(NamespaceEntry {
            object,
            type_tag,
            len: len as u8,
            name: stored,
        });
        Ok(())
    }

    pub fn lookup(&self, name: &str) -> Result<(usize, ObjectTypeTag), NamespaceError> {
        let (storage, len) = normalize_name(name, self.case_insensitive)?;
        let name = &storage[..len];
        let entry = self.find_entry(name).ok_or(NamespaceError::NotFound)?;
        Ok((entry.object, entry.type_tag))
    }

    pub fn remove<const OBJECTS: usize>(
        &mut self,
        objects: &mut ObjectTable<OBJECTS>,
        name: &str,
    ) -> Result<(), NamespaceError> {
        let (storage, len) = normalize_name(name, self.case_insensitive)?;
        let name = &storage[..len];
        let Some(index) = self
            .entries
            .iter()
            .position(|slot| slot.is_some_and(|entry| entry_name(&entry) == name))
        else {
            return Err(NamespaceError::NotFound);
        };
        let entry = self.entries[index]
            .take()
            .expect("namespace entry occupied");
        objects
            .dereference(entry.object, entry.type_tag)
            .map_err(|_| NamespaceError::InvalidObject)?;
        Ok(())
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn find_entry(&self, name: &[u8]) -> Option<NamespaceEntry> {
        self.entries
            .iter()
            .flatten()
            .copied()
            .find(|entry| entry_name(entry) == name)
    }
}

impl<const ENTRIES: usize> Default for ObjectDirectory<ENTRIES> {
    fn default() -> Self {
        Self::new(true)
    }
}

fn normalize_name(
    name: &str,
    case_insensitive: bool,
) -> Result<([u8; MAX_COMPONENT_BYTES], usize), NamespaceError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.contains(&0) || bytes.contains(&92) {
        return Err(NamespaceError::InvalidName);
    }
    if bytes.len() > MAX_COMPONENT_BYTES {
        return Err(NamespaceError::NameTooLong);
    }
    let mut normalized = [0; MAX_COMPONENT_BYTES];
    normalized[..bytes.len()].copy_from_slice(bytes);
    if case_insensitive {
        for byte in &mut normalized[..bytes.len()] {
            byte.make_ascii_lowercase();
        }
    }
    Ok((normalized, bytes.len()))
}

fn entry_name(entry: &NamespaceEntry) -> &[u8] {
    &entry.name[..usize::from(entry.len)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_lookup_remove_manage_references() {
        let mut objects = ObjectTable::<2>::new();
        let object = objects.create(ObjectTypeTag::Event).unwrap();
        let mut directory = ObjectDirectory::<2>::new(true);
        directory
            .insert(&mut objects, "EventOne", object, ObjectTypeTag::Event)
            .unwrap();
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(2));
        assert_eq!(
            directory.lookup("EventOne"),
            Ok((object, ObjectTypeTag::Event))
        );
        directory.remove(&mut objects, "EventOne").unwrap();
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(1));
        assert_eq!(directory.lookup("EventOne"), Err(NamespaceError::NotFound));
    }

    #[test]
    fn duplicates_capacity_and_names_are_explicit() {
        let mut objects = ObjectTable::<3>::new();
        let object = objects.create(ObjectTypeTag::Event).unwrap();
        let mut directory = ObjectDirectory::<1>::new(true);
        directory
            .insert(&mut objects, "A", object, ObjectTypeTag::Event)
            .unwrap();
        assert_eq!(
            directory.insert(&mut objects, "A", object, ObjectTypeTag::Event),
            Err(NamespaceError::DuplicateName)
        );
        assert_eq!(
            directory.insert(&mut objects, "B", object, ObjectTypeTag::Event),
            Err(NamespaceError::DirectoryFull)
        );
        assert_eq!(
            directory.insert(&mut objects, "", object, ObjectTypeTag::Event),
            Err(NamespaceError::InvalidName)
        );
        let invalid_path = core::str::from_utf8(&[b'A', 92, b'B']).unwrap();
        assert_eq!(
            directory.insert(&mut objects, invalid_path, object, ObjectTypeTag::Event),
            Err(NamespaceError::InvalidName)
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(2));
    }
}
