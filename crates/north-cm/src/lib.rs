// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed-capacity configuration-key and registry-value foundation.
//!
//! This is internal PROJECTNORTH configuration-manager infrastructure. It is
//! not yet hive-file compatible, transactional, security-checked, or exact NT
//! registry behavior.
#![no_std]
#![forbid(unsafe_code)]

pub const MAX_NAME_BYTES: usize = 64;
pub const MAX_VALUE_BYTES: usize = 256;
pub const REG_NONE: u32 = 0;
pub const REG_SZ: u32 = 1;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RegistryError {
    InvalidName,
    NotFound,
    TableFull,
    KeyInUse,
    InvalidKey,
    ValueTooLarge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FixedName {
    bytes: [u8; MAX_NAME_BYTES],
    len: u8,
}

/// Compact separate-chaining index over `0..N` slots (`0` = empty, `slot + 1` = occupied).
#[derive(Clone, Copy, Debug)]
struct SlotHashIndex<const N: usize> {
    heads: [u16; N],
    next: [u16; N],
}

impl<const N: usize> SlotHashIndex<N> {
    const ENABLED: bool = N > 0 && N < u16::MAX as usize;

    const fn new() -> Self {
        Self {
            heads: [0; N],
            next: [0; N],
        }
    }

    #[inline]
    const fn bucket(hash: u32) -> usize {
        if N == 0 {
            0
        } else if N.is_power_of_two() {
            (hash as usize) & (N - 1)
        } else {
            ((hash as u64 * N as u64) >> 32) as usize
        }
    }

    #[inline]
    fn insert(&mut self, slot: usize, hash: u32) {
        if !Self::ENABLED {
            return;
        }
        let b = Self::bucket(hash);
        self.next[slot] = self.heads[b];
        self.heads[b] = (slot + 1) as u16;
    }

    #[inline]
    fn remove(&mut self, slot: usize, hash: u32) {
        if !Self::ENABLED {
            return;
        }
        let target = (slot + 1) as u16;
        let b = Self::bucket(hash);
        let mut cursor = self.heads[b];
        if cursor == target {
            self.heads[b] = self.next[slot];
            self.next[slot] = 0;
            return;
        }
        while cursor != 0 {
            let cur_slot = usize::from(cursor - 1);
            let next_id = self.next[cur_slot];
            if next_id == target {
                self.next[cur_slot] = self.next[slot];
                self.next[slot] = 0;
                return;
            }
            cursor = next_id;
        }
    }

    #[inline]
    fn find(&self, hash: u32, mut matches: impl FnMut(usize) -> bool) -> Option<usize> {
        if !Self::ENABLED {
            return None;
        }
        let mut cursor = self.heads[Self::bucket(hash)];
        while cursor != 0 {
            let slot = usize::from(cursor - 1);
            if matches(slot) {
                return Some(slot);
            }
            cursor = self.next[slot];
        }
        None
    }
}

/// ASCII case-folded hash combined with owning key index so both case-sensitive
/// and case-insensitive lookups share one bucket chain.
#[inline]
fn hash_scoped_name(owner: usize, name: &[u8]) -> u32 {
    let mut hash: u32 = (owner as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15) as u32 ^ 0x811c_9dc5;
    for &b in name {
        let folded = if b.is_ascii_uppercase() { b | 0x20 } else { b };
        hash = hash.rotate_left(5) ^ u32::from(folded);
    }
    hash.wrapping_mul(0x9E37_79B9)
}

impl FixedName {
    pub fn parse_ascii(name: &str, case_insensitive: bool) -> Result<Self, RegistryError> {
        let src = name.as_bytes();
        if src.is_empty() || src.len() > MAX_NAME_BYTES || src.contains(&0) {
            return Err(RegistryError::InvalidName);
        }
        let _ = case_insensitive;
        let mut bytes = [0; MAX_NAME_BYTES];
        bytes[..src.len()].copy_from_slice(src);
        Ok(Self {
            bytes,
            len: src.len() as u8,
        })
    }

    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len as usize]
    }
}

#[derive(Clone, Copy, Debug)]
struct KeyNode {
    parent: Option<usize>,
    name: FixedName,
    child_count: usize,
    value_count: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RegistryValue {
    pub name: FixedName,
    pub value_type: u32,
    pub data: [u8; MAX_VALUE_BYTES],
    pub data_len: u16,
    pub key: usize,
}

impl RegistryValue {
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data[..self.data_len as usize]
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RegistryHive<const KEYS: usize, const VALUES: usize> {
    keys: [Option<KeyNode>; KEYS],
    key_hashes: [u32; KEYS],
    key_index: SlotHashIndex<KEYS>,
    key_free_hint: usize,
    values: [Option<RegistryValue>; VALUES],
    value_hashes: [u32; VALUES],
    value_index: SlotHashIndex<VALUES>,
    value_free_hint: usize,
    case_insensitive: bool,
}

impl<const KEYS: usize, const VALUES: usize> RegistryHive<KEYS, VALUES> {
    #[must_use]
    pub const fn new(case_insensitive: bool) -> Self {
        let mut hive = Self {
            keys: [None; KEYS],
            key_hashes: [0; KEYS],
            key_index: SlotHashIndex::new(),
            key_free_hint: if KEYS != 0 { 1 } else { 0 },
            values: [None; VALUES],
            value_hashes: [0; VALUES],
            value_index: SlotHashIndex::new(),
            value_free_hint: 0,
            case_insensitive,
        };
        if KEYS != 0 {
            hive.keys[0] = Some(KeyNode {
                parent: None,
                name: FixedName {
                    bytes: [0; MAX_NAME_BYTES],
                    len: 0,
                },
                child_count: 0,
                value_count: 0,
            });
        }
        hive
    }

    fn normalize(&self, name: &str) -> Result<FixedName, RegistryError> {
        FixedName::parse_ascii(name, self.case_insensitive)
    }

    fn key(&self, index: usize) -> Result<&KeyNode, RegistryError> {
        self.keys
            .get(index)
            .and_then(Option::as_ref)
            .ok_or(RegistryError::InvalidKey)
    }

    fn key_mut(&mut self, index: usize) -> Result<&mut KeyNode, RegistryError> {
        self.keys
            .get_mut(index)
            .and_then(Option::as_mut)
            .ok_or(RegistryError::InvalidKey)
    }

    #[inline]
    fn names_equal(case_insensitive: bool, left: &[u8], right: &[u8]) -> bool {
        if left == right {
            return true;
        }
        case_insensitive && left.eq_ignore_ascii_case(right)
    }

    #[inline]
    fn child_index(&self, parent: usize, name: &[u8], hash: u32) -> Option<usize> {
        if SlotHashIndex::<KEYS>::ENABLED {
            return self.key_index.find(hash, |slot| {
                self.key_hashes[slot] == hash
                    && self.keys[slot].is_some_and(|node| {
                        node.parent == Some(parent)
                            && Self::names_equal(self.case_insensitive, node.name.as_bytes(), name)
                    })
            });
        }
        self.keys.iter().enumerate().find_map(|(index, key)| {
            key.and_then(|node| {
                (node.parent == Some(parent)
                    && Self::names_equal(self.case_insensitive, node.name.as_bytes(), name))
                .then_some(index)
            })
        })
    }

    #[inline]
    fn value_slot(&self, key_index: usize, name: &[u8], hash: u32) -> Option<usize> {
        if SlotHashIndex::<VALUES>::ENABLED {
            return self.value_index.find(hash, |slot| {
                self.value_hashes[slot] == hash
                    && self.values[slot].as_ref().is_some_and(|value| {
                        value.key == key_index
                            && Self::names_equal(self.case_insensitive, value.name.as_bytes(), name)
                    })
            });
        }
        self.values.iter().position(|slot| {
            slot.as_ref().is_some_and(|value| {
                value.key == key_index
                    && Self::names_equal(self.case_insensitive, value.name.as_bytes(), name)
            })
        })
    }

    pub fn create_key(&mut self, parent: usize, name: &str) -> Result<usize, RegistryError> {
        self.key(parent)?;
        let normalized = self.normalize(name)?;
        if normalized.len == 0 {
            return Err(RegistryError::InvalidName);
        }
        let name_bytes = normalized.as_bytes();
        let hash = hash_scoped_name(parent, name_bytes);
        if let Some(existing) = self.child_index(parent, name_bytes, hash) {
            return Ok(existing);
        }
        let Some(rel) = self.keys[self.key_free_hint..]
            .iter()
            .position(Option::is_none)
        else {
            return Err(RegistryError::TableFull);
        };
        let index = self.key_free_hint + rel;
        self.keys[index] = Some(KeyNode {
            parent: Some(parent),
            name: normalized,
            child_count: 0,
            value_count: 0,
        });
        self.key_hashes[index] = hash;
        self.key_index.insert(index, hash);
        self.key_free_hint = index + 1;
        self.key_mut(parent)?.child_count += 1;
        Ok(index)
    }

    pub fn open_key(&self, path: &str) -> Result<usize, RegistryError> {
        if path.is_empty() || !path.starts_with('\\') {
            return Err(RegistryError::InvalidName);
        }
        let mut current = 0usize;
        for component in path[1..].split('\\').filter(|part| !part.is_empty()) {
            let bytes = component.as_bytes();
            if bytes.len() > MAX_NAME_BYTES || bytes.contains(&0) {
                return Err(RegistryError::InvalidName);
            }
            let hash = hash_scoped_name(current, bytes);
            current = self
                .child_index(current, bytes, hash)
                .ok_or(RegistryError::NotFound)?;
        }
        Ok(current)
    }

    pub fn set_value(
        &mut self,
        key_index: usize,
        name: &str,
        value_type: u32,
        data: &[u8],
    ) -> Result<(), RegistryError> {
        self.key(key_index)?;
        if data.len() > MAX_VALUE_BYTES {
            return Err(RegistryError::ValueTooLarge);
        }
        let normalized = self.normalize(name)?;
        let name_bytes = normalized.as_bytes();
        let hash = hash_scoped_name(key_index, name_bytes);
        if let Some(slot) = self.value_slot(key_index, name_bytes, hash) {
            let value = self.values[slot].as_mut().expect("indexed registry value");
            value.value_type = value_type;
            value.data = [0; MAX_VALUE_BYTES];
            value.data[..data.len()].copy_from_slice(data);
            value.data_len = data.len() as u16;
            return Ok(());
        }
        let Some(rel) = self.values[self.value_free_hint..]
            .iter()
            .position(Option::is_none)
        else {
            return Err(RegistryError::TableFull);
        };
        let index = self.value_free_hint + rel;
        let mut stored = RegistryValue {
            name: normalized,
            value_type,
            data: [0; MAX_VALUE_BYTES],
            data_len: data.len() as u16,
            key: key_index,
        };
        stored.data[..data.len()].copy_from_slice(data);
        self.values[index] = Some(stored);
        self.value_hashes[index] = hash;
        self.value_index.insert(index, hash);
        self.value_free_hint = index + 1;
        self.key_mut(key_index)?.value_count += 1;
        Ok(())
    }

    pub fn query_value(
        &self,
        key_index: usize,
        name: &str,
    ) -> Result<RegistryValue, RegistryError> {
        self.key(key_index)?;
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_NAME_BYTES || bytes.contains(&0) {
            return Err(RegistryError::InvalidName);
        }
        let hash = hash_scoped_name(key_index, bytes);
        let slot = self
            .value_slot(key_index, bytes, hash)
            .ok_or(RegistryError::NotFound)?;
        Ok(self.values[slot].expect("indexed registry value"))
    }

    pub fn enumerate_children(&self, key_index: usize) -> impl Iterator<Item = usize> + '_ {
        self.keys
            .iter()
            .enumerate()
            .filter_map(move |(index, key)| {
                key.and_then(|node| (node.parent == Some(key_index)).then_some(index))
            })
    }

    pub fn delete_key(&mut self, key_index: usize) -> Result<(), RegistryError> {
        if key_index == 0 {
            return Err(RegistryError::KeyInUse);
        }
        let key = *self.key(key_index)?;
        if key.child_count != 0 {
            return Err(RegistryError::KeyInUse);
        }
        if key.value_count != 0 {
            for slot in 0..VALUES {
                if self.values[slot].is_some_and(|entry| entry.key == key_index) {
                    self.values[slot] = None;
                    self.value_index.remove(slot, self.value_hashes[slot]);
                    self.value_hashes[slot] = 0;
                    if slot < self.value_free_hint {
                        self.value_free_hint = slot;
                    }
                }
            }
        }
        self.keys[key_index] = None;
        self.key_index.remove(key_index, self.key_hashes[key_index]);
        self.key_hashes[key_index] = 0;
        if key_index < self.key_free_hint {
            self.key_free_hint = key_index;
        }
        if let Some(parent) = key.parent {
            self.key_mut(parent)?.child_count -= 1;
        }
        Ok(())
    }

    /// Enumerates value indices belonging to a key in storage order.
    pub fn enumerate_values(&self, key_index: usize) -> impl Iterator<Item = RegistryValue> + '_ {
        self.values
            .iter()
            .flatten()
            .copied()
            .filter(move |value| value.key == key_index)
    }

    /// Deletes a value from a key.
    ///
    /// # Errors
    /// Returns [`RegistryError::NotFound`] when the value does not exist.
    pub fn delete_value(&mut self, key_index: usize, name: &str) -> Result<(), RegistryError> {
        self.key(key_index)?;
        let bytes = name.as_bytes();
        if bytes.is_empty() || bytes.len() > MAX_NAME_BYTES || bytes.contains(&0) {
            return Err(RegistryError::InvalidName);
        }
        let hash = hash_scoped_name(key_index, bytes);
        let Some(position) = self.value_slot(key_index, bytes, hash) else {
            return Err(RegistryError::NotFound);
        };
        self.values[position] = None;
        self.value_index
            .remove(position, self.value_hashes[position]);
        self.value_hashes[position] = 0;
        if position < self.value_free_hint {
            self.value_free_hint = position;
        }
        if let Ok(key) = self.key_mut(key_index) {
            key.value_count = key.value_count.saturating_sub(1);
        }
        Ok(())
    }

    /// Returns the stored ASCII-compatible name bytes of a key.
    ///
    /// # Errors
    /// Returns [`RegistryError::InvalidKey`] when the index does not reference a live key.
    pub fn key_name_bytes(&self, key_index: usize) -> Result<&[u8], RegistryError> {
        Ok(self.key(key_index)?.name.as_bytes())
    }

    #[must_use]
    pub fn root_key() -> usize {
        0
    }
}

impl<const KEYS: usize, const VALUES: usize> Default for RegistryHive<KEYS, VALUES> {
    fn default() -> Self {
        Self::new(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_creation_is_case_insensitive_and_idempotent() {
        let mut hive = RegistryHive::<8, 8>::new(true);
        let machine = hive.create_key(0, "Machine").unwrap();
        assert_eq!(hive.create_key(0, "MACHINE").unwrap(), machine);
        assert_eq!(hive.open_key("\\machine").unwrap(), machine);
        assert_eq!(hive.open_key("\\missing"), Err(RegistryError::NotFound));
    }

    #[test]
    fn nested_paths_and_child_enumeration_are_deterministic() {
        let mut hive = RegistryHive::<8, 8>::default();
        let machine = hive.create_key(0, "Machine").unwrap();
        let system = hive.create_key(machine, "System").unwrap();
        let control = hive.create_key(system, "ControlSet001").unwrap();
        assert_eq!(
            hive.open_key("\\Machine\\System\\ControlSet001").unwrap(),
            control
        );
        let mut children = hive.enumerate_children(machine);
        assert_eq!(children.next(), Some(system));
        assert_eq!(children.next(), None);
    }

    #[test]
    fn values_round_trip_update_and_validate_lengths() {
        let mut hive = RegistryHive::<8, 8>::default();
        let machine = hive.create_key(0, "Machine").unwrap();
        hive.set_value(machine, "Start", REG_DWORD, &1u32.to_le_bytes())
            .unwrap();
        hive.set_value(machine, "Start", REG_DWORD, &2u32.to_le_bytes())
            .unwrap();
        let value = hive.query_value(machine, "start").unwrap();
        assert_eq!(value.data(), &2u32.to_le_bytes());
        assert_eq!(value.value_type, REG_DWORD);
        assert_eq!(
            hive.set_value(machine, "Large", REG_BINARY, &[0; MAX_VALUE_BYTES + 1]),
            Err(RegistryError::ValueTooLarge)
        );
    }

    #[test]
    fn deletion_requires_leaf_key_and_preserves_parent_count() {
        let mut hive = RegistryHive::<8, 8>::default();
        let machine = hive.create_key(0, "Machine").unwrap();
        hive.set_value(machine, "Start", REG_DWORD, &[1]).unwrap();
        let child = hive.create_key(machine, "Child").unwrap();
        assert_eq!(hive.delete_key(machine), Err(RegistryError::KeyInUse));
        hive.delete_key(child).unwrap();
        hive.delete_key(machine).unwrap();
        assert!(hive.query_value(machine, "Start").is_err());
        assert_eq!(hive.delete_key(0), Err(RegistryError::KeyInUse));
    }

    #[test]
    fn deep_path_creation_and_enumeration_order_at_each_level() {
        const DEPTH: usize = 20;
        const NAMES: [&str; DEPTH] = [
            "L00", "L01", "L02", "L03", "L04", "L05", "L06", "L07", "L08", "L09", "L10", "L11",
            "L12", "L13", "L14", "L15", "L16", "L17", "L18", "L19",
        ];
        const PATH: &str = "\\L00\\L01\\L02\\L03\\L04\\L05\\L06\\L07\\L08\\L09\\L10\\L11\\L12\\L13\\L14\\L15\\L16\\L17\\L18\\L19";

        let mut hive = RegistryHive::<64, 8>::new(false);
        let mut chain = [0usize; DEPTH];
        let mut current = RegistryHive::<64, 8>::root_key();
        for (level, name) in NAMES.iter().enumerate() {
            current = hive.create_key(current, name).unwrap();
            chain[level] = current;
        }
        assert_eq!(hive.open_key(PATH).unwrap(), chain[DEPTH - 1]);

        // Each level enumerates its chain child first, then siblings in creation order.
        let mut parent = RegistryHive::<64, 8>::root_key();
        for &chain_child in &chain {
            let sibling_a = hive.create_key(parent, "SiblingA").unwrap();
            let sibling_b = hive.create_key(parent, "SiblingB").unwrap();
            let mut children = hive.enumerate_children(parent);
            assert_eq!(children.next(), Some(chain_child));
            assert_eq!(children.next(), Some(sibling_a));
            assert_eq!(children.next(), Some(sibling_b));
            assert_eq!(children.next(), None);
            parent = chain_child;
        }

        // Re-creating an existing component is idempotent and consumes no capacity.
        assert_eq!(
            hive.create_key(chain[DEPTH - 2], "L19").unwrap(),
            chain[DEPTH - 1]
        );
    }

    #[test]
    fn case_folding_applies_only_to_case_insensitive_hives() {
        let mut insensitive = RegistryHive::<8, 8>::new(true);
        let machine = insensitive.create_key(0, "Machine").unwrap();
        assert_eq!(insensitive.create_key(0, "MACHINE").unwrap(), machine);
        assert_eq!(insensitive.open_key("\\mAcHiNe").unwrap(), machine);
        {
            let mut children = insensitive.enumerate_children(0);
            assert_eq!(children.next(), Some(machine));
            assert_eq!(children.next(), None);
        }
        insensitive
            .set_value(machine, "Start", REG_DWORD, &[1])
            .unwrap();
        insensitive
            .set_value(machine, "START", REG_SZ, b"two")
            .unwrap();
        let value = insensitive.query_value(machine, "sTaRt").unwrap();
        assert_eq!(value.value_type, REG_SZ);
        assert_eq!(value.data(), b"two");
        {
            let mut values = insensitive.enumerate_values(machine);
            let value = values.next().unwrap();
            assert_eq!(value.data(), b"two");
            assert_eq!(values.next(), None);
        }

        let mut sensitive = RegistryHive::<8, 8>::new(false);
        let machine = sensitive.create_key(0, "Machine").unwrap();
        let upper = sensitive.create_key(0, "MACHINE").unwrap();
        assert_ne!(machine, upper);
        assert_eq!(
            sensitive.open_key("\\machine"),
            Err(RegistryError::NotFound)
        );
        assert_eq!(sensitive.open_key("\\MACHINE").unwrap(), upper);
        {
            let mut children = sensitive.enumerate_children(0);
            assert_eq!(children.next(), Some(machine));
            assert_eq!(children.next(), Some(upper));
            assert_eq!(children.next(), None);
        }
        sensitive
            .set_value(machine, "Start", REG_DWORD, &[1])
            .unwrap();
        sensitive
            .set_value(machine, "START", REG_DWORD, &[2])
            .unwrap();
        {
            let mut values = sensitive.enumerate_values(machine);
            assert_eq!(values.next().unwrap().data(), &[1]);
            assert_eq!(values.next().unwrap().data(), &[2]);
            assert_eq!(values.next(), None);
        }
        assert_eq!(
            sensitive.query_value(machine, "start"),
            Err(RegistryError::NotFound)
        );
    }

    #[test]
    fn value_replacement_keeps_a_single_value() {
        let mut hive = RegistryHive::<4, 4>::new(true);
        let key = hive.create_key(0, "Key").unwrap();
        hive.set_value(key, "Start", REG_DWORD, &[1, 0, 0, 0])
            .unwrap();
        hive.set_value(key, "START", REG_SZ, b"first").unwrap();
        hive.set_value(key, "start", REG_BINARY, &[9, 9, 9])
            .unwrap();
        let value = hive.query_value(key, "StArT").unwrap();
        assert_eq!(value.value_type, REG_BINARY);
        assert_eq!(value.data(), &[9, 9, 9]);
        assert_eq!(hive.enumerate_values(key).count(), 1);

        hive.set_value(key, "Other", REG_DWORD, &[7]).unwrap();
        assert_eq!(hive.enumerate_values(key).count(), 2);
        hive.delete_value(key, "START").unwrap();
        assert_eq!(hive.enumerate_values(key).count(), 1);
        assert_eq!(
            hive.delete_value(key, "START"),
            Err(RegistryError::NotFound)
        );
    }

    #[test]
    fn delete_rejects_non_leaf_keys_without_mutation() {
        let mut hive = RegistryHive::<8, 8>::new(false);
        let parent = hive.create_key(0, "Parent").unwrap();
        let child = hive.create_key(parent, "Child").unwrap();
        hive.set_value(parent, "Keep", REG_DWORD, &[1]).unwrap();
        assert_eq!(hive.delete_key(parent), Err(RegistryError::KeyInUse));
        assert_eq!(hive.key_name_bytes(parent).unwrap(), &b"Parent"[..]);
        {
            let mut children = hive.enumerate_children(parent);
            assert_eq!(children.next(), Some(child));
            assert_eq!(children.next(), None);
        }
        assert_eq!(hive.query_value(parent, "Keep").unwrap().data(), &[1]);
        assert_eq!(hive.delete_key(0), Err(RegistryError::KeyInUse));

        hive.delete_key(child).unwrap();
        hive.delete_key(parent).unwrap();
        assert_eq!(hive.key_name_bytes(parent), Err(RegistryError::InvalidKey));
        assert_eq!(hive.delete_key(parent), Err(RegistryError::InvalidKey));
        assert_eq!(hive.enumerate_values(parent).count(), 0);
    }

    #[test]
    fn deleting_a_leaf_releases_its_slot_and_updates_parent_counts() {
        let mut hive = RegistryHive::<8, 8>::new(false);
        let parent = hive.create_key(0, "Parent").unwrap();
        let first = hive.create_key(parent, "First").unwrap();
        let second = hive.create_key(parent, "Second").unwrap();
        hive.set_value(first, "Value", REG_DWORD, &[1]).unwrap();
        hive.delete_key(first).unwrap();
        // The parent still has one child, so it is still not deletable.
        assert_eq!(hive.delete_key(parent), Err(RegistryError::KeyInUse));

        let reused = hive.create_key(parent, "Third").unwrap();
        assert_eq!(reused, first);
        assert_eq!(hive.enumerate_values(reused).count(), 0);
        {
            let mut children = hive.enumerate_children(parent);
            assert_eq!(children.next(), Some(reused));
            assert_eq!(children.next(), Some(second));
            assert_eq!(children.next(), None);
        }

        hive.delete_key(reused).unwrap();
        hive.delete_key(second).unwrap();
        hive.delete_key(parent).unwrap();
        assert_eq!(hive.enumerate_children(0).next(), None);
    }

    #[test]
    fn key_capacity_exhaustion_is_explicit_and_leaves_no_partial_tree() {
        let mut hive = RegistryHive::<3, 2>::new(false);
        let a = hive.create_key(0, "A").unwrap();
        let b = hive.create_key(0, "B").unwrap();
        assert_eq!(hive.create_key(0, "C"), Err(RegistryError::TableFull));
        // An existing child still resolves when the table is full.
        assert_eq!(hive.create_key(0, "A").unwrap(), a);
        assert_eq!(hive.create_key(a, "Child"), Err(RegistryError::TableFull));
        assert_eq!(hive.open_key("\\C"), Err(RegistryError::NotFound));
        let mut children = hive.enumerate_children(0);
        assert_eq!(children.next(), Some(a));
        assert_eq!(children.next(), Some(b));
        assert_eq!(children.next(), None);
        assert_eq!(hive.enumerate_children(a).next(), None);

        const LONG_NAME: &str = concat!(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "a"
        );
        let mut root_only = RegistryHive::<1, 1>::new(false);
        assert_eq!(root_only.create_key(0, "A"), Err(RegistryError::TableFull));
        assert_eq!(root_only.create_key(9, "A"), Err(RegistryError::InvalidKey));
        assert_eq!(root_only.create_key(0, ""), Err(RegistryError::InvalidName));
        assert_eq!(
            root_only.create_key(0, "has\0nul"),
            Err(RegistryError::InvalidName)
        );
        assert_eq!(
            root_only.create_key(0, LONG_NAME),
            Err(RegistryError::InvalidName)
        );
        assert_eq!(root_only.enumerate_children(0).next(), None);
    }

    #[test]
    fn value_capacity_exhaustion_is_explicit_and_leaves_no_partial_tree() {
        let mut hive = RegistryHive::<2, 1>::new(false);
        let key = hive.create_key(0, "Key").unwrap();
        hive.set_value(key, "First", REG_DWORD, &[1]).unwrap();
        assert_eq!(
            hive.set_value(key, "Second", REG_DWORD, &[2]),
            Err(RegistryError::TableFull)
        );
        assert_eq!(
            hive.query_value(key, "Second"),
            Err(RegistryError::NotFound)
        );
        // Replacement of an existing value still succeeds when the table is full.
        hive.set_value(key, "First", REG_SZ, b"replaced").unwrap();
        {
            let mut values = hive.enumerate_values(key);
            let value = values.next().unwrap();
            assert_eq!(value.value_type, REG_SZ);
            assert_eq!(value.data(), b"replaced");
            assert_eq!(values.next(), None);
        }

        // The key check and the length check run before capacity is considered.
        assert_eq!(
            hive.set_value(9, "Second", REG_DWORD, &[2]),
            Err(RegistryError::InvalidKey)
        );
        assert_eq!(
            hive.set_value(9, "Second", REG_BINARY, &[0; MAX_VALUE_BYTES + 1]),
            Err(RegistryError::InvalidKey)
        );
        assert_eq!(
            hive.set_value(key, "TooLarge", REG_BINARY, &[0; MAX_VALUE_BYTES + 1]),
            Err(RegistryError::ValueTooLarge)
        );
        assert_eq!(hive.query_value(9, "First"), Err(RegistryError::InvalidKey));

        hive.delete_value(key, "First").unwrap();
        hive.set_value(key, "Second", REG_DWORD, &[2]).unwrap();
        assert_eq!(hive.enumerate_values(key).count(), 1);
    }

    #[test]
    fn lcg_create_delete_set_sequence_keeps_key_and_value_counts_consistent() {
        const KEYS: usize = 24;
        const VALUES: usize = 20;
        const KEY_NAMES: [&str; 4] = ["Alpha", "Beta", "Gamma", "Delta"];
        const VALUE_NAMES: [&str; 3] = ["V0", "V1", "V2"];

        #[derive(Clone, Copy)]
        struct ModelKey {
            parent: Option<usize>,
            name: &'static str,
        }

        #[derive(Clone, Copy)]
        struct ModelValue {
            key: usize,
            name: &'static str,
            data: u8,
        }

        fn count_keys<const K: usize, const V: usize>(
            hive: &RegistryHive<K, V>,
            index: usize,
        ) -> usize {
            1 + hive
                .enumerate_children(index)
                .map(|child| count_keys(hive, child))
                .sum::<usize>()
        }

        let mut hive = RegistryHive::<KEYS, VALUES>::new(false);
        let mut model_keys: [Option<ModelKey>; KEYS] = [None; KEYS];
        model_keys[0] = Some(ModelKey {
            parent: None,
            name: "",
        });
        let mut model_values: [Option<ModelValue>; VALUES] = [None; VALUES];

        let mut state: u32 = 0x5EED_1234;
        let mut next = || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            state
        };

        for _step in 0..200 {
            let mut live = [0usize; KEYS];
            let mut live_count = 0;
            for (index, entry) in model_keys.iter().enumerate() {
                if entry.is_some() {
                    live[live_count] = index;
                    live_count += 1;
                }
            }

            match next() % 4 {
                0 => {
                    let parent = live[(next() as usize) % live_count];
                    let name = KEY_NAMES[(next() as usize) % KEY_NAMES.len()];
                    let existing = model_keys.iter().position(|entry| {
                        entry.is_some_and(|key| key.parent == Some(parent) && key.name == name)
                    });
                    let expected = if let Some(index) = existing {
                        Ok(index)
                    } else if let Some(index) = model_keys.iter().position(Option::is_none) {
                        model_keys[index] = Some(ModelKey {
                            parent: Some(parent),
                            name,
                        });
                        Ok(index)
                    } else {
                        Err(RegistryError::TableFull)
                    };
                    assert_eq!(hive.create_key(parent, name), expected);
                }
                1 => {
                    let target = live[(next() as usize) % live_count];
                    let has_children = model_keys
                        .iter()
                        .flatten()
                        .any(|key| key.parent == Some(target));
                    let expected = if target == 0 || has_children {
                        Err(RegistryError::KeyInUse)
                    } else {
                        Ok(())
                    };
                    assert_eq!(hive.delete_key(target), expected);
                    if expected.is_ok() {
                        model_keys[target] = None;
                        for value in &mut model_values {
                            if value.is_some_and(|entry| entry.key == target) {
                                *value = None;
                            }
                        }
                    }
                }
                2 => {
                    let key = live[(next() as usize) % live_count];
                    let name = VALUE_NAMES[(next() as usize) % VALUE_NAMES.len()];
                    let data = next() as u8;
                    let existing = model_values.iter().position(|entry| {
                        entry.is_some_and(|value| value.key == key && value.name == name)
                    });
                    let expected = if let Some(index) = existing {
                        model_values[index] = Some(ModelValue { key, name, data });
                        Ok(())
                    } else if let Some(index) = model_values.iter().position(Option::is_none) {
                        model_values[index] = Some(ModelValue { key, name, data });
                        Ok(())
                    } else {
                        Err(RegistryError::TableFull)
                    };
                    assert_eq!(hive.set_value(key, name, REG_BINARY, &[data]), expected);
                }
                _ => {
                    let key = live[(next() as usize) % live_count];
                    let name = VALUE_NAMES[(next() as usize) % VALUE_NAMES.len()];
                    let existing = model_values.iter().position(|entry| {
                        entry.is_some_and(|value| value.key == key && value.name == name)
                    });
                    let expected = if let Some(index) = existing {
                        model_values[index] = None;
                        Ok(())
                    } else {
                        Err(RegistryError::NotFound)
                    };
                    assert_eq!(hive.delete_value(key, name), expected);
                }
            }

            for (index, entry) in model_keys.iter().enumerate() {
                if let Some(key) = entry {
                    assert_eq!(hive.key_name_bytes(index).unwrap(), key.name.as_bytes());
                    let mut children = hive.enumerate_children(index);
                    for (child_index, child) in model_keys.iter().enumerate() {
                        if child.is_some_and(|node| node.parent == Some(index)) {
                            assert_eq!(children.next(), Some(child_index));
                        }
                    }
                    assert_eq!(children.next(), None);
                } else {
                    assert_eq!(hive.key_name_bytes(index), Err(RegistryError::InvalidKey));
                }
            }

            for index in 0..KEYS {
                let mut values = hive.enumerate_values(index);
                for entry in model_values
                    .iter()
                    .flatten()
                    .filter(|value| value.key == index)
                {
                    let stored = values.next().unwrap();
                    assert_eq!(stored.name.as_bytes(), entry.name.as_bytes());
                    assert_eq!(stored.value_type, REG_BINARY);
                    assert_eq!(stored.data(), &[entry.data]);
                }
                assert_eq!(values.next(), None);
            }

            assert_eq!(count_keys(&hive, 0), model_keys.iter().flatten().count());
            assert_eq!(
                (0..KEYS)
                    .map(|index| hive.enumerate_values(index).count())
                    .sum::<usize>(),
                model_values.iter().flatten().count()
            );
        }
    }
}
