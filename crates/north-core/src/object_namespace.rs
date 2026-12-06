//! Fixed-capacity object namespace foundation.
//! Internal infrastructure only; exact NT path parsing, ACLs, object type
//! callbacks, symbolic links, rooted paths, and full Unicode case mapping are not implemented.

use crate::object::{ObjectTable, ObjectTypeTag};

pub const MAX_COMPONENT_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NamespaceError {
    InvalidName,
    NameTooLong,
    DuplicateName,
    TypeMismatch,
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
        self.insert_with_mode(objects, name, object, type_tag, self.case_insensitive)
    }

    pub fn insert_with_mode<const OBJECTS: usize>(
        &mut self,
        objects: &mut ObjectTable<OBJECTS>,
        name: &str,
        object: usize,
        type_tag: ObjectTypeTag,
        case_insensitive: bool,
    ) -> Result<(), NamespaceError> {
        let (storage, len) = normalize_name(name)?;
        let name = &storage[..len];
        objects
            .reference(object, type_tag)
            .map_err(|_| NamespaceError::InvalidObject)?;
        // Probe-corrected NT-OB-0017: a name colliding with a different
        // object type is STATUS_OBJECT_TYPE_MISMATCH; same-type collisions
        // are OBJECT_NAME_COLLISION.
        if let Some(existing) = self.find_entry(name, case_insensitive) {
            let _ = objects.dereference(object, type_tag);
            if existing.type_tag != type_tag {
                return Err(NamespaceError::TypeMismatch);
            }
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
        self.lookup_with_mode(name, self.case_insensitive)
    }

    pub fn lookup_with_mode(
        &self,
        name: &str,
        case_insensitive: bool,
    ) -> Result<(usize, ObjectTypeTag), NamespaceError> {
        let (storage, len) = normalize_name(name)?;
        let name = &storage[..len];
        let entry = self
            .find_entry(name, case_insensitive)
            .ok_or(NamespaceError::NotFound)?;
        Ok((entry.object, entry.type_tag))
    }

    pub fn remove<const OBJECTS: usize>(
        &mut self,
        objects: &mut ObjectTable<OBJECTS>,
        name: &str,
    ) -> Result<(), NamespaceError> {
        self.remove_with_mode(objects, name, self.case_insensitive)
    }

    pub fn remove_with_mode<const OBJECTS: usize>(
        &mut self,
        objects: &mut ObjectTable<OBJECTS>,
        name: &str,
        case_insensitive: bool,
    ) -> Result<(), NamespaceError> {
        let (storage, len) = normalize_name(name)?;
        let name = &storage[..len];
        let Some(index) = self.entries.iter().position(|slot| {
            slot.is_some_and(|entry| names_equal(entry_name(&entry), name, case_insensitive))
        }) else {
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

    /// Reverse lookup: return the stored single-component name bytes for an
    /// object, or None when the object is not present in this namespace.
    #[must_use]
    pub fn name_for_object(
        &self,
        object: usize,
        type_tag: ObjectTypeTag,
    ) -> Option<([u8; MAX_COMPONENT_BYTES], u8)> {
        self.entries
            .iter()
            .flatten()
            .find(|entry| entry.object == object && entry.type_tag == type_tag)
            .map(|entry| (entry.name, entry.len))
    }

    /// Number of live entries in insertion scan order for enumeration.
    #[must_use]
    pub fn entry_count_snapshot(&self) -> usize {
        self.entries.iter().flatten().count()
    }

    /// Name bytes and type-name string for the `index`-th live entry in scan
    /// order. Names are returned as their stored UTF-8 bytes to avoid alloc.
    #[must_use]
    pub fn entry_name_type(
        &self,
        index: usize,
    ) -> Option<([u8; MAX_COMPONENT_BYTES], u8, &'static str)> {
        let entry = self.entries.iter().flatten().nth(index)?;
        let type_name = match entry.type_tag {
            ObjectTypeTag::Event => "Event",
            ObjectTypeTag::Semaphore => "Semaphore",
            ObjectTypeTag::Mutant => "Mutant",
            ObjectTypeTag::Timer => "Timer",
            ObjectTypeTag::Directory => "Directory",
            ObjectTypeTag::SymbolicLink => "SymbolicLink",
            ObjectTypeTag::Section => "Section",
            ObjectTypeTag::Process => "Process",
            ObjectTypeTag::Thread => "Thread",
            _ => "Unknown",
        };
        Some((entry.name, entry.len, type_name))
    }

    fn find_entry(&self, name: &[u8], case_insensitive: bool) -> Option<NamespaceEntry> {
        self.entries
            .iter()
            .flatten()
            .copied()
            .find(|entry| names_equal(entry_name(entry), name, case_insensitive))
    }
}

impl<const ENTRIES: usize> Default for ObjectDirectory<ENTRIES> {
    fn default() -> Self {
        Self::new(true)
    }
}

/// Decode a UTF-16LE object-name component into fixed UTF-8 storage used by
/// this namespace. NT object names are not required to be ASCII; multi-byte
/// UTF-8 output is charged against the same fixed component capacity. Path
/// separators and embedded NULs are rejected here because this namespace only
/// implements single components, not full rooted path resolution.
pub fn decode_utf16_component(
    bytes: &[u8],
) -> Result<([u8; MAX_COMPONENT_BYTES], usize), NamespaceError> {
    if bytes.is_empty() || bytes.len() % 2 != 0 || bytes.len() > 128 {
        return Err(NamespaceError::InvalidName);
    }
    let units = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]));
    let mut storage = [0u8; MAX_COMPONENT_BYTES];
    let mut len = 0usize;
    for decoded in core::char::decode_utf16(units) {
        let Ok(character) = decoded else {
            return Err(NamespaceError::InvalidName);
        };
        if character == '\0' || character == '\\' {
            return Err(NamespaceError::InvalidName);
        }
        let mut encoded = [0u8; 4];
        let encoded = character.encode_utf8(&mut encoded).as_bytes();
        if len + encoded.len() > MAX_COMPONENT_BYTES {
            return Err(NamespaceError::NameTooLong);
        }
        storage[len..len + encoded.len()].copy_from_slice(encoded);
        len += encoded.len();
    }
    if len == 0 {
        return Err(NamespaceError::InvalidName);
    }
    Ok((storage, len))
}

fn normalize_name(name: &str) -> Result<([u8; MAX_COMPONENT_BYTES], usize), NamespaceError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.contains(&0) || bytes.contains(&92) {
        return Err(NamespaceError::InvalidName);
    }
    if bytes.len() > MAX_COMPONENT_BYTES {
        return Err(NamespaceError::NameTooLong);
    }
    let mut normalized = [0; MAX_COMPONENT_BYTES];
    normalized[..bytes.len()].copy_from_slice(bytes);
    Ok((normalized, bytes.len()))
}

fn names_equal(left: &[u8], right: &[u8], case_insensitive: bool) -> bool {
    if case_insensitive {
        left.eq_ignore_ascii_case(right)
    } else {
        left == right
    }
}

fn entry_name(entry: &NamespaceEntry) -> &[u8] {
    &entry.name[..usize::from(entry.len)]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_component_decodes_ascii_nonascii_and_rejects_invalid_input() {
        let ascii = [0x4e, 0x00, 0x6f, 0x00, 0x72, 0x00, 0x74, 0x00, 0x68, 0x00];
        let (storage, len) = decode_utf16_component(&ascii).unwrap();
        assert_eq!(&storage[..len], b"North");
        let nonascii = [0x3d, 0xd8, 0x00, 0xde];
        let (storage, len) = decode_utf16_component(&nonascii).unwrap();
        assert_eq!(&storage[..len], "😀".as_bytes());
        assert_eq!(
            decode_utf16_component(&[0x41]),
            Err(NamespaceError::InvalidName)
        );
        assert_eq!(
            decode_utf16_component(&[0x00, 0xd8]),
            Err(NamespaceError::InvalidName)
        );
        assert_eq!(
            decode_utf16_component(&[0x5c, 0x00]),
            Err(NamespaceError::InvalidName)
        );
    }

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
