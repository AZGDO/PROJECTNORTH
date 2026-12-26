//! Fixed-capacity object namespace foundation.
//! Internal infrastructure only; exact NT path parsing, ACLs, object type
//! callbacks, symbolic links, rooted paths, and full Unicode case mapping are not implemented.

use crate::hash_index::HashIndex;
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
    /// Case-folded FNV-1a hashes per slot for fast rejection on lookup/remove.
    hashes: [u32; ENTRIES],
    index: HashIndex<ENTRIES>,
    len: usize,
    /// Guaranteed lower bound on the lowest unoccupied slot index.
    free_hint: usize,
    case_insensitive: bool,
}

impl<const ENTRIES: usize> ObjectDirectory<ENTRIES> {
    #[must_use]
    pub const fn new(case_insensitive: bool) -> Self {
        Self {
            entries: [None; ENTRIES],
            hashes: [0; ENTRIES],
            index: HashIndex::new(),
            len: 0,
            free_hint: 0,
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
        let bytes = name.as_bytes();
        let hash = validate_and_hash_name(bytes)?;
        objects
            .reference(object, type_tag)
            .map_err(|_| NamespaceError::InvalidObject)?;
        // Probe-corrected NT-OB-0017: a name colliding with a different
        // object type is STATUS_OBJECT_TYPE_MISMATCH; same-type collisions
        // are OBJECT_NAME_COLLISION.
        if let Some(existing_idx) = self.find_entry_index(bytes, hash, case_insensitive) {
            let existing = self.entries[existing_idx].expect("indexed namespace entry");
            let _ = objects.dereference(object, type_tag);
            if existing.type_tag != type_tag {
                return Err(NamespaceError::TypeMismatch);
            }
            return Err(NamespaceError::DuplicateName);
        }
        let Some(rel) = self.entries[self.free_hint..]
            .iter()
            .position(Option::is_none)
        else {
            let _ = objects.dereference(object, type_tag);
            return Err(NamespaceError::DirectoryFull);
        };
        let slot_index = self.free_hint + rel;
        let mut stored = [0; MAX_COMPONENT_BYTES];
        stored[..bytes.len()].copy_from_slice(bytes);
        self.entries[slot_index] = Some(NamespaceEntry {
            object,
            type_tag,
            len: bytes.len() as u8,
            name: stored,
        });
        self.hashes[slot_index] = hash;
        self.index.insert(slot_index, hash);
        self.len += 1;
        self.free_hint = slot_index + 1;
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
        let bytes = name.as_bytes();
        let hash = validate_and_hash_name(bytes)?;
        let idx = self
            .find_entry_index(bytes, hash, case_insensitive)
            .ok_or(NamespaceError::NotFound)?;
        let entry = self.entries[idx].expect("indexed namespace entry");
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
        let bytes = name.as_bytes();
        let hash = validate_and_hash_name(bytes)?;
        let Some(index) = self.find_entry_index(bytes, hash, case_insensitive) else {
            return Err(NamespaceError::NotFound);
        };
        let entry = self.entries[index]
            .take()
            .expect("namespace entry occupied");
        self.index.remove(index, self.hashes[index]);
        self.hashes[index] = 0;
        self.len -= 1;
        if index < self.free_hint {
            self.free_hint = index;
        }
        objects
            .dereference(entry.object, entry.type_tag)
            .map_err(|_| NamespaceError::InvalidObject)?;
        Ok(())
    }

    #[must_use]
    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[must_use]
    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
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
    #[inline]
    pub const fn entry_count_snapshot(&self) -> usize {
        self.len
    }

    /// Name bytes and type-name string for the `index`-th live entry in scan
    /// order. Names are returned as their stored UTF-8 bytes to avoid alloc.
    #[must_use]
    pub fn entry_name_type(
        &self,
        index: usize,
    ) -> Option<([u8; MAX_COMPONENT_BYTES], u8, &'static str)> {
        if index >= self.len {
            return None;
        }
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

    #[inline]
    fn find_entry_index(&self, name: &[u8], hash: u32, case_insensitive: bool) -> Option<usize> {
        if HashIndex::<ENTRIES>::ENABLED {
            return self.index.find(hash, |slot| {
                self.hashes[slot] == hash
                    && self.entries[slot]
                        .as_ref()
                        .is_some_and(|entry| names_equal(entry_name(entry), name, case_insensitive))
            });
        }
        self.entries.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|entry| names_equal(entry_name(entry), name, case_insensitive))
        })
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

/// Validates a single component name in one pass and computes its
/// ASCII-lowercased FNV-1a hash so both case-sensitive and case-insensitive
/// lookups share the same bucket without copying the name bytes.
///
/// Preserves exact error precedence: empty, NUL, and `\` return `InvalidName`
/// even when `bytes.len() > MAX_COMPONENT_BYTES`.
#[inline]
fn validate_and_hash_name(bytes: &[u8]) -> Result<u32, NamespaceError> {
    if bytes.is_empty() {
        return Err(NamespaceError::InvalidName);
    }
    if bytes.len() > MAX_COMPONENT_BYTES {
        if bytes.iter().any(|&b| b == 0 || b == b'\\') {
            return Err(NamespaceError::InvalidName);
        }
        return Err(NamespaceError::NameTooLong);
    }
    let mut hash: u32 = 0x811c_9dc5;
    for &b in bytes {
        if b == 0 || b == b'\\' {
            return Err(NamespaceError::InvalidName);
        }
        let folded = if b.is_ascii_uppercase() { b | 0x20 } else { b };
        hash = hash.rotate_left(5) ^ u32::from(folded);
    }
    Ok(hash.wrapping_mul(0x9E37_79B9))
}

#[inline]
fn names_equal(left: &[u8], right: &[u8], case_insensitive: bool) -> bool {
    if left == right {
        return true;
    }
    case_insensitive && left.eq_ignore_ascii_case(right)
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

    #[test]
    fn empty_nul_and_path_separator_names_are_rejected() {
        let mut objects = ObjectTable::<2>::new();
        let object = objects.create(ObjectTypeTag::Event).unwrap();
        let mut directory = ObjectDirectory::<4>::new(true);
        // Empty names, embedded NULs, and any path separator are InvalidName:
        // this namespace stores single components, not rooted paths.
        for name in [
            "", "\0", "A\0B", "\\", "\\Device", "A\\B", "A\\", "A\\\\B", "\\??\\C:",
        ] {
            assert_eq!(
                directory.insert(&mut objects, name, object, ObjectTypeTag::Event),
                Err(NamespaceError::InvalidName),
                "name {name:?} must be rejected"
            );
            assert_eq!(directory.lookup(name), Err(NamespaceError::InvalidName));
            assert_eq!(
                directory.remove(&mut objects, name),
                Err(NamespaceError::InvalidName)
            );
        }
        // Root-relative resolution is not implemented, so even a well-formed
        // absolute path is InvalidName, never NotFound or a successful parse.
        assert!(directory.is_empty());
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(1));
    }

    #[test]
    fn component_length_boundary_is_exact() {
        let mut objects = ObjectTable::<2>::new();
        let object = objects.create(ObjectTypeTag::Event).unwrap();
        let mut directory = ObjectDirectory::<2>::new(true);
        let max = "a".repeat(MAX_COMPONENT_BYTES);
        directory
            .insert(&mut objects, &max, object, ObjectTypeTag::Event)
            .unwrap();
        assert_eq!(directory.lookup(&max), Ok((object, ObjectTypeTag::Event)));
        let over = "a".repeat(MAX_COMPONENT_BYTES + 1);
        assert_eq!(directory.lookup(&over), Err(NamespaceError::NameTooLong));
        assert_eq!(
            directory.insert(&mut objects, &over, object, ObjectTypeTag::Event),
            Err(NamespaceError::NameTooLong)
        );
        // The overlong insert must not leak a reference.
        assert_eq!(objects.references(object, ObjectTypeTag::Event), Ok(2));
    }

    #[test]
    fn non_ascii_names_round_trip_and_case_folding_is_ascii_only() {
        let mut objects = ObjectTable::<4>::new();
        let object = objects.create(ObjectTypeTag::Event).unwrap();
        let mut directory = ObjectDirectory::<4>::new(true);
        for name in ["Ключ", "日本語", "Ä"] {
            directory
                .insert(&mut objects, name, object, ObjectTypeTag::Event)
                .unwrap();
            assert_eq!(directory.lookup(name), Ok((object, ObjectTypeTag::Event)));
        }
        // eq_ignore_ascii_case folds only ASCII: the German sharp-S and
        // umlaut pairs are NOT equal in case-insensitive mode. This is the
        // documented limitation ("full Unicode case mapping is not implemented").
        assert_eq!(directory.lookup("ä"), Err(NamespaceError::NotFound));
        assert_eq!(directory.lookup("Ä"), Ok((object, ObjectTypeTag::Event)));
        // ASCII folding still applies in the same directory.
        directory
            .insert(&mut objects, "EventOne", object, ObjectTypeTag::Event)
            .unwrap();
        assert_eq!(
            directory.lookup("EVENTONE"),
            Ok((object, ObjectTypeTag::Event))
        );
    }

    #[test]
    fn case_sensitivity_is_per_directory_and_per_operation() {
        let mut objects = ObjectTable::<3>::new();
        let object = objects.create(ObjectTypeTag::Event).unwrap();
        let mut insensitive = ObjectDirectory::<2>::new(true);
        insensitive
            .insert(&mut objects, "Event", object, ObjectTypeTag::Event)
            .unwrap();
        assert!(insensitive.lookup("EVENT").is_ok());
        // An explicit per-operation override beats the directory default.
        assert_eq!(
            insensitive.lookup_with_mode("EVENT", false),
            Err(NamespaceError::NotFound)
        );

        let mut sensitive = ObjectDirectory::<2>::new(false);
        sensitive
            .insert(&mut objects, "Event", object, ObjectTypeTag::Event)
            .unwrap();
        assert_eq!(sensitive.lookup("event"), Err(NamespaceError::NotFound));
        assert_eq!(
            sensitive.lookup_with_mode("event", true),
            Ok((object, ObjectTypeTag::Event))
        );
        // Inserting "event" in case-sensitive mode is legal: distinct names.
        sensitive
            .insert(&mut objects, "event", object, ObjectTypeTag::Event)
            .unwrap();
        assert_eq!(sensitive.len(), 2);
    }

    #[test]
    fn missing_entries_and_type_collisions_are_distinguished() {
        let mut objects = ObjectTable::<4>::new();
        let event = objects.create(ObjectTypeTag::Event).unwrap();
        let mutant = objects.create(ObjectTypeTag::Mutant).unwrap();
        let mut directory = ObjectDirectory::<2>::new(true);
        directory
            .insert(&mut objects, "Shared", event, ObjectTypeTag::Event)
            .unwrap();
        // Missing single component: NotFound, not InvalidName.
        assert_eq!(directory.lookup("Shared2"), Err(NamespaceError::NotFound));
        // Missing intermediate path is still InvalidName because paths are unsupported.
        assert_eq!(
            directory.lookup("Shared\\Child"),
            Err(NamespaceError::InvalidName)
        );
        // Same name, different type: TypeMismatch; same type: DuplicateName.
        assert_eq!(
            directory.insert(&mut objects, "Shared", mutant, ObjectTypeTag::Mutant),
            Err(NamespaceError::TypeMismatch)
        );
        assert_eq!(
            directory.insert(&mut objects, "shared", event, ObjectTypeTag::Event),
            Err(NamespaceError::DuplicateName)
        );
        // Failed inserts must not leak references to the rejected object.
        assert_eq!(objects.references(mutant, ObjectTypeTag::Mutant), Ok(1));
        assert_eq!(objects.references(event, ObjectTypeTag::Event), Ok(2));
    }

    #[test]
    fn symbolic_links_are_stored_not_traversed() {
        // Symbolic-link traversal and cycle rejection are not implemented:
        // lookup returns the link object itself and never follows it.
        let mut objects = ObjectTable::<2>::new();
        let link = objects.create(ObjectTypeTag::SymbolicLink).unwrap();
        let mut directory = ObjectDirectory::<2>::new(true);
        directory
            .insert(&mut objects, "Link", link, ObjectTypeTag::SymbolicLink)
            .unwrap();
        assert_eq!(
            directory.lookup("Link"),
            Ok((link, ObjectTypeTag::SymbolicLink))
        );
        // A second lookup of the same name is still a duplicate, even for a
        // link: no traversal means no cycle can form in this model.
        assert_eq!(
            directory.insert(&mut objects, "Link", link, ObjectTypeTag::SymbolicLink),
            Err(NamespaceError::DuplicateName)
        );
    }

    #[test]
    fn remove_requires_present_entry_and_enumeration_tracks_removal() {
        let mut objects = ObjectTable::<2>::new();
        let object = objects.create(ObjectTypeTag::Semaphore).unwrap();
        let mut directory = ObjectDirectory::<2>::new(true);
        assert_eq!(
            directory.remove(&mut objects, "Gone"),
            Err(NamespaceError::NotFound)
        );
        directory
            .insert(&mut objects, "Keep", object, ObjectTypeTag::Semaphore)
            .unwrap();
        directory
            .insert(&mut objects, "Drop", object, ObjectTypeTag::Semaphore)
            .unwrap();
        assert_eq!(directory.entry_count_snapshot(), 2);
        assert_eq!(
            directory
                .entry_name_type(0)
                .map(|(_, len, kind)| (len, kind)),
            Some((4, "Semaphore"))
        );
        directory.remove(&mut objects, "DROP").unwrap();
        assert_eq!(directory.entry_count_snapshot(), 1);
        assert!(directory.entry_name_type(1).is_none());
        assert_eq!(
            directory.name_for_object(object, ObjectTypeTag::Semaphore),
            Some((
                {
                    let mut bytes = [0u8; MAX_COMPONENT_BYTES];
                    bytes[..4].copy_from_slice(b"Keep");
                    bytes
                },
                4
            ))
        );
        // Second remove of the same name is NotFound, not a double dereference.
        assert_eq!(
            directory.remove(&mut objects, "Drop"),
            Err(NamespaceError::NotFound)
        );
        assert_eq!(objects.references(object, ObjectTypeTag::Semaphore), Ok(2));
    }

    #[test]
    fn hash_index_preserves_overlong_error_precedence_and_churn() {
        let mut objects = ObjectTable::<64>::new();
        let mut directory = ObjectDirectory::<64>::new(true);
        let obj = objects.create(ObjectTypeTag::Event).unwrap();
        // Overlong name containing NUL or backslash must still be InvalidName.
        let mut bad = "a".repeat(MAX_COMPONENT_BYTES + 2);
        bad.push('\\');
        assert_eq!(directory.lookup(&bad), Err(NamespaceError::InvalidName));
        let mut bad_nul = "b".repeat(MAX_COMPONENT_BYTES + 2);
        bad_nul.push('\0');
        assert_eq!(directory.lookup(&bad_nul), Err(NamespaceError::InvalidName));
        // Insert/remove churn across mixed case and bucket collisions.
        let fmt_name = |buf: &mut [u8; 6], prefix: &[u8; 3], i: usize| {
            buf[..3].copy_from_slice(prefix);
            buf[3] = b'0' + ((i / 100) % 10) as u8;
            buf[4] = b'0' + ((i / 10) % 10) as u8;
            buf[5] = b'0' + (i % 10) as u8;
        };
        let mut buf = [0u8; 6];
        for i in 0..64 {
            fmt_name(&mut buf, b"Obj", i);
            let name = core::str::from_utf8(&buf).unwrap();
            directory
                .insert(&mut objects, name, obj, ObjectTypeTag::Event)
                .unwrap();
        }
        assert_eq!(directory.len(), 64);
        for i in (0..64).step_by(2) {
            fmt_name(&mut buf, b"OBJ", i);
            let upper = core::str::from_utf8(&buf).unwrap();
            directory.remove(&mut objects, upper).unwrap();
        }
        assert_eq!(directory.len(), 32);
        for i in 0..64 {
            fmt_name(&mut buf, b"oBj", i);
            let mixed = core::str::from_utf8(&buf).unwrap();
            if i % 2 == 0 {
                assert_eq!(directory.lookup(mixed), Err(NamespaceError::NotFound));
            } else {
                assert_eq!(directory.lookup(mixed), Ok((obj, ObjectTypeTag::Event)));
            }
        }
    }
}
