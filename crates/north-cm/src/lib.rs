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

impl FixedName {
    pub fn parse_ascii(name: &str, case_insensitive: bool) -> Result<Self, RegistryError> {
        if name.is_empty() || name.len() > MAX_NAME_BYTES || name.bytes().any(|byte| byte == 0) {
            return Err(RegistryError::InvalidName);
        }
        let _ = case_insensitive;
        let mut bytes = [0; MAX_NAME_BYTES];
        for (index, byte) in name.bytes().enumerate() {
            bytes[index] = byte;
        }
        Ok(Self {
            bytes,
            len: name.len() as u8,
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
    values: [Option<RegistryValue>; VALUES],
    case_insensitive: bool,
}

impl<const KEYS: usize, const VALUES: usize> RegistryHive<KEYS, VALUES> {
    #[must_use]
    pub const fn new(case_insensitive: bool) -> Self {
        let mut hive = Self {
            keys: [None; KEYS],
            values: [None; VALUES],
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

    fn names_equal(case_insensitive: bool, left: FixedName, right: FixedName) -> bool {
        let (left, right) = (left.as_bytes(), right.as_bytes());
        if left.len() != right.len() {
            return false;
        }
        if case_insensitive {
            left.eq_ignore_ascii_case(right)
        } else {
            left == right
        }
    }

    fn child_index(&self, parent: usize, name: FixedName) -> Option<usize> {
        self.keys.iter().enumerate().find_map(|(index, key)| {
            key.and_then(|node| {
                (node.parent == Some(parent)
                    && Self::names_equal(self.case_insensitive, node.name, name))
                .then_some(index)
            })
        })
    }

    pub fn create_key(&mut self, parent: usize, name: &str) -> Result<usize, RegistryError> {
        self.key(parent)?;
        let normalized = self.normalize(name)?;
        if normalized.len == 0 {
            return Err(RegistryError::InvalidName);
        }
        if let Some(existing) = self.child_index(parent, normalized) {
            return Ok(existing);
        }
        let Some(index) = self.keys.iter().position(Option::is_none) else {
            return Err(RegistryError::TableFull);
        };
        self.keys[index] = Some(KeyNode {
            parent: Some(parent),
            name: normalized,
            child_count: 0,
            value_count: 0,
        });
        self.key_mut(parent)?.child_count += 1;
        Ok(index)
    }

    pub fn open_key(&self, path: &str) -> Result<usize, RegistryError> {
        if path.is_empty() || !path.starts_with('\\') {
            return Err(RegistryError::InvalidName);
        }
        let mut current = 0usize;
        for component in path[1..].split('\\').filter(|part| !part.is_empty()) {
            let normalized = self.normalize(component)?;
            current = self
                .child_index(current, normalized)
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
        let case_insensitive = self.case_insensitive;
        let existing = self.values.iter_mut().flatten().find(|value| {
            value.key == key_index && Self::names_equal(case_insensitive, value.name, normalized)
        });
        if let Some(value) = existing {
            value.value_type = value_type;
            value.data = [0; MAX_VALUE_BYTES];
            value.data[..data.len()].copy_from_slice(data);
            value.data_len = data.len() as u16;
            return Ok(());
        }
        let Some(index) = self.values.iter().position(Option::is_none) else {
            return Err(RegistryError::TableFull);
        };
        let mut stored = RegistryValue {
            name: normalized,
            value_type,
            data: [0; MAX_VALUE_BYTES],
            data_len: data.len() as u16,
            key: key_index,
        };
        stored.data[..data.len()].copy_from_slice(data);
        self.values[index] = Some(stored);
        self.key_mut(key_index)?.value_count += 1;
        Ok(())
    }

    pub fn query_value(
        &self,
        key_index: usize,
        name: &str,
    ) -> Result<RegistryValue, RegistryError> {
        self.key(key_index)?;
        let normalized = self.normalize(name)?;
        let case_insensitive = self.case_insensitive;
        self.values
            .iter()
            .flatten()
            .copied()
            .find(|value| {
                value.key == key_index
                    && Self::names_equal(case_insensitive, value.name, normalized)
            })
            .ok_or(RegistryError::NotFound)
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
        for value in self.values.iter_mut() {
            if value.is_some_and(|entry| entry.key == key_index) {
                *value = None;
            }
        }
        self.keys[key_index] = None;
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
        let normalized = self.normalize(name)?;
        let case_insensitive = self.case_insensitive;
        let Some(position) = self.values.iter().position(|value| {
            value.is_some_and(|entry| {
                entry.key == key_index
                    && Self::names_equal(case_insensitive, entry.name, normalized)
            })
        }) else {
            return Err(RegistryError::NotFound);
        };
        self.values[position] = None;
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
}
