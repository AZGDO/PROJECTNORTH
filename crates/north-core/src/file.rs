//! Fixed-capacity in-memory file store backing the narrow file-object syscall foundation.
//!
//! This is not a real filesystem: it provides path-keyed byte content with NT-compatible
//! create dispositions, positions, and end-of-file semantics for compatibility proofs.

/// Maximum bytes of a stored file path.
pub const MAX_FILE_NAME_BYTES: usize = 96;
/// Maximum content bytes per file.
pub const MAX_FILE_CONTENT_BYTES: usize = 512;

/// Errors reported by the fixed-capacity file store.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FileStoreError {
    InvalidName,
    NotFound,
    Collision,
    TableFull,
    ContentTooLarge,
    InvalidFile,
    /// Deletion conflicted with an open lacking FILE_SHARE_DELETE.
    SharingViolation,
}

/// NtCreateFile creation dispositions.
pub const FILE_SUPERSEDE: u32 = 0;
pub const FILE_OPEN: u32 = 1;
pub const FILE_CREATE: u32 = 2;
pub const FILE_OPEN_IF: u32 = 3;
pub const FILE_OVERWRITE: u32 = 4;
pub const FILE_OVERWRITE_IF: u32 = 5;

/// IoStatusBlock information values for create operations.
pub const FILE_SUPERSEDED_INFO: u32 = 0;
pub const FILE_OPENED_INFO: u32 = 1;
pub const FILE_CREATED_INFO: u32 = 2;
pub const FILE_OVERWRITTEN_INFO: u32 = 3;
pub const FILE_EXISTS_INFO: u32 = 4;
pub const FILE_DOES_NOT_EXIST_INFO: u32 = 5;

/// One byte-range lock recorded against a file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ByteRangeLock {
    /// First locked byte offset.
    pub offset: u64,
    /// Locked byte count.
    pub length: u64,
    /// Exclusive locks conflict with every other overlapping owner; shared
    /// locks conflict only with exclusive requests.
    pub exclusive: bool,
    /// Owning handle value; overlapping locks from the same owner never conflict.
    pub owner: u32,
}

#[derive(Clone, Copy, Debug)]
struct FileEntry {
    name_len: u8,
    name: [u8; MAX_FILE_NAME_BYTES],
    content_len: u16,
    content: [u8; MAX_FILE_CONTENT_BYTES],
    position: u64,
    created_100ns: u64,
    changed_100ns: u64,
    is_directory: bool,
    scan_index: u8,
    locks: [Option<ByteRangeLock>; 2],
    open_count: u8,
    share_delete_count: u8,
    opens: [(u8, u8); 4],
}

impl FileEntry {
    const fn empty() -> Self {
        Self {
            name_len: 0,
            name: [0; MAX_FILE_NAME_BYTES],
            content_len: 0,
            content: [0; MAX_FILE_CONTENT_BYTES],
            position: 0,
            created_100ns: 0,
            changed_100ns: 0,
            is_directory: false,
            scan_index: 0,
            locks: [None; 2],
            open_count: 0,
            share_delete_count: 0,
            opens: [(0, 0); 4],
        }
    }
}

/// DOS-style wildcard matching: `*` matches any sequence and `?` any single
/// character, case-insensitively in the narrow foundation. DOS_STAR/DOS_QM
/// quirks are not modeled.
pub fn wildcard_matches(pattern: &[u8], name: &[u8]) -> bool {
    fn inner(pattern: &[u8], name: &[u8]) -> bool {
        if pattern.is_empty() {
            return name.is_empty();
        }
        match pattern[0] {
            b'*' => {
                for skip in 0..=name.len() {
                    if inner(&pattern[1..], &name[skip..]) {
                        return true;
                    }
                }
                false
            }
            b'?' => !name.is_empty() && inner(&pattern[1..], &name[1..]),
            literal => {
                !name.is_empty()
                    && name[0].eq_ignore_ascii_case(&literal)
                    && inner(&pattern[1..], &name[1..])
            }
        }
    }
    inner(pattern, name)
}

/// Fixed-capacity path-keyed in-memory file store.
pub struct FileStore<const FILES: usize> {
    entries: [Option<FileEntry>; FILES],
    case_insensitive: bool,
}

impl<const FILES: usize> FileStore<FILES> {
    pub const fn new(case_insensitive: bool) -> Self {
        Self {
            entries: [None; FILES],
            case_insensitive,
        }
    }

    fn names_equal(&self, left: &[u8], right: &[u8]) -> bool {
        if left.len() != right.len() {
            return false;
        }
        if self.case_insensitive {
            left.eq_ignore_ascii_case(right)
        } else {
            left == right
        }
    }

    /// Resolves a path to its entry index.
    pub fn find_index(&self, path: &str) -> Option<usize> {
        self.find(path)
    }

    fn find(&self, path: &str) -> Option<usize> {
        self.entries.iter().position(|entry| {
            entry.is_some_and(|file| {
                self.names_equal(&file.name[..file.name_len as usize], path.as_bytes())
            })
        })
    }

    /// Creates or opens a file according to the creation disposition.
    ///
    /// # Errors
    /// Returns [`FileStoreError::NotFound`] when opening a missing file without create
    /// disposition, [`FileStoreError::Collision`] when creating an existing file,
    /// [`FileStoreError::TableFull`] when capacity is exhausted, and
    /// [`FileStoreError::InvalidName`] for empty or overlong paths.
    pub fn create_file(
        &mut self,
        path: &str,
        disposition: u32,
        now_100ns: u64,
    ) -> Result<(usize, u32), FileStoreError> {
        if path.is_empty() || path.len() > MAX_FILE_NAME_BYTES {
            return Err(FileStoreError::InvalidName);
        }
        let existing = self.find(path);
        match (disposition, existing) {
            (FILE_OPEN, Some(index)) | (FILE_OPEN_IF, Some(index)) => Ok((index, FILE_OPENED_INFO)),
            (FILE_OPEN, None) => Err(FileStoreError::NotFound),
            (FILE_CREATE, Some(_)) => Err(FileStoreError::Collision),
            (FILE_CREATE, None) | (FILE_OPEN_IF, None) => {
                let index = self.allocate(path, now_100ns)?;
                Ok((index, FILE_CREATED_INFO))
            }
            (FILE_OVERWRITE, Some(index)) | (FILE_OVERWRITE_IF, Some(index)) => {
                if let Some(file) = self.entries[index].as_mut() {
                    file.content_len = 0;
                    file.position = 0;
                    file.changed_100ns = now_100ns;
                }
                Ok((index, FILE_OVERWRITTEN_INFO))
            }
            (FILE_OVERWRITE, None) => Err(FileStoreError::NotFound),
            (FILE_OVERWRITE_IF, None) => {
                let index = self.allocate(path, now_100ns)?;
                Ok((index, FILE_CREATED_INFO))
            }
            (FILE_SUPERSEDE, _) => {
                let index = match existing {
                    Some(index) => {
                        if let Some(file) = self.entries[index].as_mut() {
                            file.content_len = 0;
                            file.position = 0;
                            file.changed_100ns = now_100ns;
                        }
                        index
                    }
                    None => self.allocate(path, now_100ns)?,
                };
                Ok((index, FILE_SUPERSEDED_INFO))
            }
            _ => Err(FileStoreError::InvalidName),
        }
    }

    /// Sets the content length, zero-filling extensions and discarding truncated tails.
    pub fn set_content_length(
        &mut self,
        index: usize,
        length: u64,
        now_100ns: u64,
    ) -> Result<(), FileStoreError> {
        if length as usize > MAX_FILE_CONTENT_BYTES {
            return Err(FileStoreError::ContentTooLarge);
        }
        let Some(file) = self.entries.get_mut(index).and_then(Option::as_mut) else {
            return Err(FileStoreError::InvalidFile);
        };
        let new_len = length as u16;
        if new_len < file.content_len {
            for byte in file.content[new_len as usize..file.content_len as usize].iter_mut() {
                *byte = 0;
            }
        }
        file.content_len = new_len;
        file.changed_100ns = now_100ns;
        Ok(())
    }

    /// Applies nonzero creation/change times in 100-nanosecond units.
    pub fn set_times(
        &mut self,
        index: usize,
        created_100ns: Option<u64>,
        changed_100ns: Option<u64>,
    ) -> Result<(), FileStoreError> {
        let Some(file) = self.entries.get_mut(index).and_then(Option::as_mut) else {
            return Err(FileStoreError::InvalidFile);
        };
        if let Some(value) = created_100ns {
            file.created_100ns = value;
        }
        if let Some(value) = changed_100ns {
            file.changed_100ns = value;
        }
        Ok(())
    }

    /// Returns `(created, changed)` times in 100-nanosecond units.
    pub fn times(&self, index: usize) -> Option<(u64, u64)> {
        self.entries
            .get(index)
            .and_then(Option::as_ref)
            .map(|file| (file.created_100ns, file.changed_100ns))
    }

    /// Creates or opens a directory entry according to the creation disposition.
    ///
    /// # Errors
    /// Mirrors [`FileStore::create_file`].
    pub fn create_directory(
        &mut self,
        path: &str,
        disposition: u32,
        now_100ns: u64,
    ) -> Result<(usize, u32), FileStoreError> {
        let (index, information) = self.create_file(path, disposition, now_100ns)?;
        if let Some(file) = self.entries.get_mut(index).and_then(Option::as_mut) {
            file.is_directory = true;
        }
        Ok((index, information))
    }

    /// Reports whether an entry is a directory.
    #[must_use]
    pub fn is_directory(&self, index: usize) -> bool {
        self.entries
            .get(index)
            .and_then(Option::as_ref)
            .is_some_and(|file| file.is_directory)
    }

    /// Resets the directory scan position for an entry.
    pub fn reset_scan(&mut self, index: usize) {
        if let Some(file) = self.entries.get_mut(index).and_then(Option::as_mut) {
            file.scan_index = 0;
        }
    }

    /// Copies the directory entry name at scan position `scan` into `output`,
    /// advancing the stored scan position. Scan positions zero and one synthesize
    /// the `.` and `..` entries; later positions yield direct children in store order.
    ///
    /// Returns `None` when the scan is exhausted.
    pub fn scan_directory(
        &mut self,
        dir_index: usize,
        output: &mut [u8],
        filter: Option<&[u8]>,
    ) -> Option<usize> {
        loop {
            let dir = self.entries.get(dir_index).and_then(Option::as_ref)?;
            if !dir.is_directory {
                return None;
            }
            let scan = dir.scan_index as usize;
            let prefix_len = dir.name_len as usize;
            let mut result = None;
            let mut next_scan = scan + 1;
            if scan == 0 {
                result = Some(&b"."[..]);
            } else if scan == 1 {
                result = Some(&b".."[..]);
            } else {
                let mut ordinal = scan - 2;
                let mut found: Option<usize> = None;
                for (index, entry) in self.entries.iter().enumerate() {
                    let Some(file) = entry.as_ref() else { continue };
                    if index == dir_index {
                        continue;
                    }
                    let name = &file.name[..file.name_len as usize];
                    let dir_name = &dir.name[..prefix_len];
                    let child = if prefix_len == 1 && dir_name[0] == b'\\' {
                        &name[1..]
                    } else if name.len() > prefix_len + 1
                        && self.names_equal(&name[..prefix_len], dir_name)
                        && name[prefix_len] == b'\\'
                    {
                        &name[prefix_len + 1..]
                    } else {
                        continue;
                    };
                    if child.is_empty() || child.contains(&b'\\') {
                        continue;
                    }
                    if ordinal == 0 {
                        found = Some(index);
                        break;
                    }
                    ordinal -= 1;
                }
                if let Some(index) = found {
                    let file = self.entries[index].as_ref()?;
                    let name = &file.name[..file.name_len as usize];
                    let start = if prefix_len == 1 && dir.name[0] == b'\\' {
                        1
                    } else {
                        prefix_len + 1
                    };
                    result = Some(&name[start..]);
                } else {
                    next_scan = scan;
                }
            }
            let bytes = result?;
            let length = bytes.len();
            if length > output.len() || length > MAX_FILE_NAME_BYTES {
                return None;
            }
            let mut copy = [0u8; MAX_FILE_NAME_BYTES];
            copy[..length].copy_from_slice(bytes);
            if let Some(file) = self.entries.get_mut(dir_index).and_then(Option::as_mut) {
                file.scan_index = next_scan.min(255) as u8;
            }
            let visible = match filter {
                Some(pattern) => wildcard_matches(pattern, &copy[..length]),
                None => true,
            };
            if visible {
                output[..length].copy_from_slice(&copy[..length]);
                return Some(length);
            }
            if next_scan == scan {
                return None;
            }
        }
    }

    fn allocate(&mut self, path: &str, now_100ns: u64) -> Result<usize, FileStoreError> {
        let Some(index) = self.entries.iter().position(Option::is_none) else {
            return Err(FileStoreError::TableFull);
        };
        let mut entry = FileEntry::empty();
        entry.name[..path.len()].copy_from_slice(path.as_bytes());
        entry.name_len = path.len() as u8;
        entry.created_100ns = now_100ns;
        entry.changed_100ns = now_100ns;
        self.entries[index] = Some(entry);
        Ok(index)
    }

    /// Writes bytes at an explicit offset or the current position, extending content as needed.
    ///
    /// # Errors
    /// Returns [`FileStoreError::InvalidFile`] for an invalid index and
    /// [`FileStoreError::ContentTooLarge`] when the write exceeds per-file capacity.
    pub fn write_file(
        &mut self,
        index: usize,
        explicit_offset: Option<u64>,
        bytes: &[u8],
        now_100ns: u64,
    ) -> Result<usize, FileStoreError> {
        let Some(file) = self.entries.get_mut(index).and_then(Option::as_mut) else {
            return Err(FileStoreError::InvalidFile);
        };
        let offset = explicit_offset.unwrap_or(file.position);
        let end = offset as usize + bytes.len();
        if end > MAX_FILE_CONTENT_BYTES {
            return Err(FileStoreError::ContentTooLarge);
        }
        file.content[offset as usize..end].copy_from_slice(bytes);
        file.content_len = file.content_len.max(end as u16);
        file.position = end as u64;
        file.changed_100ns = now_100ns;
        Ok(bytes.len())
    }

    /// Reads bytes at an explicit offset or the current position.
    ///
    /// Returns the number of bytes read; a read fully at or beyond the end returns `Ok(0)`
    /// and the caller maps that to the end-of-file status.
    ///
    /// # Errors
    /// Returns [`FileStoreError::InvalidFile`] for an invalid index.
    pub fn read_file(
        &mut self,
        index: usize,
        explicit_offset: Option<u64>,
        output: &mut [u8],
    ) -> Result<usize, FileStoreError> {
        let Some(file) = self.entries.get_mut(index).and_then(Option::as_mut) else {
            return Err(FileStoreError::InvalidFile);
        };
        let offset = explicit_offset.unwrap_or(file.position);
        let available = (file.content_len as usize).saturating_sub(offset as usize);
        let length = output.len().min(available);
        output[..length].copy_from_slice(&file.content[offset as usize..offset as usize + length]);
        file.position = offset + length as u64;
        Ok(length)
    }

    /// Deletes a file by path.
    ///
    /// # Errors
    /// Returns [`FileStoreError::NotFound`] when the path does not exist.
    pub fn delete_file(&mut self, path: &str) -> Result<(), FileStoreError> {
        let Some(index) = self.find(path) else {
            return Err(FileStoreError::NotFound);
        };
        let entry = self.entries[index].expect("indexed entry");
        if entry.open_count > entry.share_delete_count {
            return Err(FileStoreError::SharingViolation);
        }
        self.entries[index] = None;
        Ok(())
    }

    /// Record an open of the entry at `index`; `share_delete` marks opens
    /// granting FILE_SHARE_DELETE. Counts saturate rather than overflowing.
    pub fn note_open(&mut self, index: usize, share_delete: bool) {
        self.record_open_full(index, 0, u8::from(share_delete) * 4);
    }

    /// Record one open with explicit access/share bitmasks (R=1, W=2, D=4)
    /// for share-conflict checks. Counts saturate rather than overflowing.
    pub fn record_open_full(&mut self, index: usize, access: u8, share: u8) {
        if let Some(entry) = self.entries.get_mut(index).and_then(Option::as_mut) {
            let count = entry.open_count as usize;
            entry.open_count = entry.open_count.saturating_add(1);
            if share & 4 != 0 {
                entry.share_delete_count = entry.share_delete_count.saturating_add(1);
            }
            if count < entry.opens.len() {
                entry.opens[count] = (access, share);
            }
        }
    }

    /// Bidirectional share-conflict check mirroring the probed NT matrix: a
    /// new open fails when any existing open's access is not granted by the
    /// new share mode, or the new access is not granted by any existing
    /// open's share mode.
    #[must_use]
    pub fn sharing_permits(&self, index: usize, access: u8, share: u8) -> bool {
        let Some(entry) = self.entries.get(index).and_then(Option::as_ref) else {
            return true;
        };
        for slot in entry.opens.iter().take(entry.open_count as usize) {
            let (prior_access, prior_share) = *slot;
            if prior_access & !share != 0 {
                return false;
            }
            if access & !prior_share != 0 {
                return false;
            }
        }
        true
    }

    /// Remove the most recent open record on close.
    pub fn record_close_full(&mut self, index: usize, share_delete: bool) {
        if let Some(entry) = self.entries.get_mut(index).and_then(Option::as_mut) {
            entry.open_count = entry.open_count.saturating_sub(1);
            if share_delete {
                entry.share_delete_count = entry.share_delete_count.saturating_sub(1);
            }
            let count = entry.open_count as usize;
            if count < entry.opens.len() {
                entry.opens[count] = (0, 0);
            }
        }
    }

    /// Record a close of one open of the entry at `index`.
    pub fn note_close(&mut self, index: usize, share_delete: bool) {
        self.record_close_full(index, share_delete);
    }

    /// Returns the current file-object position.
    #[must_use]
    pub fn position(&self, index: usize) -> Option<u64> {
        self.entries
            .get(index)
            .and_then(Option::as_ref)
            .map(|file| file.position)
    }

    /// Sets the current file-object position.
    ///
    /// # Errors
    /// Returns [`FileStoreError::InvalidFile`] for an invalid index.
    pub fn set_position(&mut self, index: usize, position: u64) -> Result<(), FileStoreError> {
        let Some(file) = self.entries.get_mut(index).and_then(Option::as_mut) else {
            return Err(FileStoreError::InvalidFile);
        };
        file.position = position;
        Ok(())
    }

    /// NtLockFile conflict semantics: overlapping ranges from a different
    /// owner conflict when either side is exclusive; shared/shared overlaps
    /// and same-owner overlaps are granted.
    pub fn lock_range(
        &mut self,
        index: usize,
        lock: ByteRangeLock,
    ) -> Result<bool, FileStoreError> {
        let entry = self
            .entries
            .get_mut(index)
            .ok_or(FileStoreError::InvalidFile)?;
        let Some(entry) = entry.as_mut() else {
            return Err(FileStoreError::InvalidFile);
        };
        let end = lock.offset.saturating_add(lock.length);
        for existing in entry.locks.iter().flatten() {
            if existing.owner == lock.owner {
                continue;
            }
            let existing_end = existing.offset.saturating_add(existing.length);
            let overlaps = lock.offset < existing_end && existing.offset < end;
            if overlaps && (existing.exclusive || lock.exclusive) {
                return Ok(false);
            }
        }
        let duplicate = entry.locks.iter().flatten().any(|existing| {
            existing.owner == lock.owner
                && existing.offset == lock.offset
                && existing.length == lock.length
                && existing.exclusive == lock.exclusive
        });
        if duplicate {
            return Ok(true);
        }
        let Some(slot) = entry.locks.iter_mut().find(|slot| slot.is_none()) else {
            return Err(FileStoreError::TableFull);
        };
        *slot = Some(lock);
        Ok(true)
    }

    /// NtUnlockFile semantics: overlapping locks owned by the caller are
    /// released; unlocking a range with no matching lock still succeeds.
    pub fn unlock_range(
        &mut self,
        index: usize,
        offset: u64,
        length: u64,
        owner: u32,
    ) -> Result<(), FileStoreError> {
        let entry = self
            .entries
            .get_mut(index)
            .ok_or(FileStoreError::InvalidFile)?;
        let Some(entry) = entry.as_mut() else {
            return Err(FileStoreError::InvalidFile);
        };
        let end = offset.saturating_add(length);
        for slot in entry.locks.iter_mut() {
            let release = slot.is_some_and(|existing| {
                let existing_end = existing.offset.saturating_add(existing.length);
                existing.owner == owner && offset < existing_end && existing.offset < end
            });
            if release {
                *slot = None;
            }
        }
        Ok(())
    }

    /// Returns the current content length of a file.
    #[must_use]
    pub fn content_length(&self, index: usize) -> Option<usize> {
        self.entries
            .get(index)
            .and_then(Option::as_ref)
            .map(|file| file.content_len as usize)
    }
}

impl<const FILES: usize> Default for FileStore<FILES> {
    fn default() -> Self {
        Self::new(true)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::object::{HandleTable, ObjectError, ObjectTable, ObjectTypeTag};
    use crate::system_calls::{
        file_open_counts, nt_close, nt_create_file, nt_delete_file, nt_duplicate_handle,
        nt_open_file, nt_query_information_file, DUPLICATE_SAME_ACCESS,
    };
    use crate::NtStatus;
    use std::vec::Vec;

    #[test]
    fn create_dispositions_match_nt() {
        let mut store = FileStore::<4>::default();
        assert_eq!(
            store.create_file("\\a", FILE_OPEN, 0),
            Err(FileStoreError::NotFound)
        );
        let (index, info) = store.create_file("\\a", FILE_CREATE, 0).expect("create");
        assert_eq!(info, FILE_CREATED_INFO);
        assert_eq!(
            store.create_file("\\a", FILE_CREATE, 0),
            Err(FileStoreError::Collision)
        );
        assert_eq!(
            store.create_file("\\a", FILE_OPEN, 0).map(|(_, i)| i),
            Ok(FILE_OPENED_INFO)
        );
        let _ = index;
    }

    #[test]
    fn write_read_round_trip_with_positions() {
        let mut store = FileStore::<4>::default();
        let (index, _) = store.create_file("\\f", FILE_CREATE, 0).expect("create");
        assert_eq!(store.write_file(index, None, b"abcd", 100), Ok(4));
        assert_eq!(store.write_file(index, Some(2), b"xy", 100), Ok(2));
        let mut out = [0u8; 8];
        assert_eq!(store.read_file(index, Some(0), &mut out[..4]), Ok(4));
        assert_eq!(&out[..4], b"abxy");
        assert_eq!(store.read_file(index, Some(4), &mut out[..4]), Ok(0));
        assert_eq!(store.read_file(index, Some(2), &mut out[..4]), Ok(2));
    }

    #[test]
    fn times_update_applies_nonzero_values() {
        let mut store = FileStore::<2>::new(false);
        let (index, _) = store.create_file("\t", FILE_CREATE, 5).expect("create");
        assert_eq!(store.times(index), Some((5, 5)));
        store.set_times(index, Some(9), None).expect("set");
        assert_eq!(store.times(index), Some((9, 5)));
    }

    #[test]
    fn content_length_extend_and_truncate() {
        let mut store = FileStore::<2>::new(false);
        let (index, _) = store.create_file("\\zz", FILE_CREATE, 0).expect("create");
        store.write_file(index, None, b"abcd", 0).expect("write");
        store.set_content_length(index, 8, 1).expect("extend");
        assert_eq!(store.content_length(index), Some(8));
        store.set_content_length(index, 2, 1).expect("truncate");
        assert_eq!(store.content_length(index), Some(2));
        assert!(store.set_content_length(index, u64::MAX, 1).is_err());
    }

    const FULL_ACCESS: u32 = 0x1f01ff;
    const SHARE_ALL: u32 = 7;
    const FILE_STANDARD_INFORMATION_CLASS: u32 = 5;

    /// NT file-object lifetime in one handle close: the handle's object
    /// reference is dropped, and the store's open record is released only
    /// when that was the object's last reference. Duplicated handles share
    /// one file object and one open record, so closing a duplicate must not
    /// release the open.
    ///
    /// This applies the NT last-handle rule; the boot close path instead
    /// calls `FileStore::note_close` once per handle, which is why these
    /// tests keep the store bookkeeping here.
    fn close_file<const N: usize, const H: usize, const FILES: usize>(
        objects: &mut ObjectTable<N>,
        handles: &mut HandleTable<H>,
        store: &mut FileStore<FILES>,
        handle: u32,
    ) -> NtStatus {
        let (metadata, last) = match handles.inspect(handle) {
            Ok((object, ObjectTypeTag::File, _)) => {
                let references = objects.references(object, ObjectTypeTag::File);
                (
                    objects.metadata(object, ObjectTypeTag::File).unwrap_or(0),
                    matches!(references, Ok(1)),
                )
            }
            _ => (0, false),
        };
        let status = nt_close(objects, handles, handle);
        if status == NtStatus::SUCCESS && last {
            let (index, share_delete) = file_open_counts(metadata);
            store.note_close(index, share_delete);
        }
        status
    }

    fn live_file_count<const FILES: usize>(store: &FileStore<FILES>) -> usize {
        (0..FILES)
            .filter(|index| store.content_length(*index).is_some())
            .count()
    }

    fn open_count<const FILES: usize>(store: &FileStore<FILES>, path: &str) -> u8 {
        let index = store.find_index(path).expect("path present");
        store.entries[index].as_ref().expect("entry").open_count
    }

    /// Creates a file and releases the creator's reference the way NT create
    /// does, leaving the handle as the only owner. Returns (handle, object).
    fn create_balanced<const N: usize, const H: usize, const FILES: usize>(
        objects: &mut ObjectTable<N>,
        handles: &mut HandleTable<H>,
        store: &mut FileStore<FILES>,
        path: &str,
        now: u64,
    ) -> (u32, usize) {
        let (handle, information) = nt_create_file(
            objects,
            handles,
            store,
            path,
            FULL_ACCESS,
            SHARE_ALL,
            FILE_CREATE,
            0,
            now,
        )
        .expect("create");
        assert_eq!(information, FILE_CREATED_INFO);
        let (object, _, _) = handles.inspect(handle).expect("handle");
        assert_eq!(objects.references(object, ObjectTypeTag::File), Ok(2));
        assert_eq!(objects.dereference(object, ObjectTypeTag::File), Ok(false));
        (handle, object)
    }

    #[test]
    fn create_open_close_sequence_keeps_object_until_last_handle() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = FileStore::<4>::default();
        let (created, info) = nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\seq",
            FULL_ACCESS,
            SHARE_ALL,
            FILE_CREATE,
            0,
            1,
        )
        .expect("create");
        assert_eq!(info, FILE_CREATED_INFO);
        let created_object = handles.inspect(created).expect("handle").0;
        assert_eq!(
            objects.dereference(created_object, ObjectTypeTag::File),
            Ok(false)
        );
        let (opened, info) = nt_open_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\seq",
            FULL_ACCESS,
            SHARE_ALL,
            2,
        )
        .expect("open");
        assert_eq!(info, FILE_OPENED_INFO);
        let opened_object = handles.inspect(opened).expect("handle").0;
        assert_eq!(
            objects.dereference(opened_object, ObjectTypeTag::File),
            Ok(false)
        );
        assert_ne!(created, opened);
        assert_ne!(created_object, opened_object);
        // Each open creates its own file object; both share one store entry.
        assert_eq!(objects.live_object_count(), 2);
        assert_eq!(open_count(&store, "\\seq"), 2);
        assert_eq!(
            close_file(&mut objects, &mut handles, &mut store, created),
            NtStatus::SUCCESS
        );
        // The second open and the shared store entry survive.
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(store.find_index("\\seq"), Some(0));
        assert_eq!(open_count(&store, "\\seq"), 1);
        let mut out = [0u8; 24];
        assert_eq!(
            nt_query_information_file(
                &objects,
                &handles,
                &store,
                opened,
                FILE_STANDARD_INFORMATION_CLASS,
                &mut out
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            close_file(&mut objects, &mut handles, &mut store, opened),
            NtStatus::SUCCESS
        );
        assert_eq!(objects.live_object_count(), 0);
        assert_eq!(open_count(&store, "\\seq"), 0);
        assert_eq!(nt_delete_file(&mut store, "\\seq"), NtStatus::SUCCESS);
        assert_eq!(
            nt_delete_file(&mut store, "\\seq"),
            NtStatus::OBJECT_NAME_NOT_FOUND
        );
    }

    #[test]
    fn duplicate_handle_delays_final_close() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = FileStore::<4>::default();
        let (source, object) = create_balanced(&mut objects, &mut handles, &mut store, "\\dup", 0);
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(objects.references(object, ObjectTypeTag::File), Ok(1));
        let duplicate = nt_duplicate_handle(
            &mut objects,
            &mut handles,
            source,
            0,
            0,
            DUPLICATE_SAME_ACCESS,
        )
        .expect("duplicate");
        assert_ne!(source, duplicate);
        assert_eq!(
            handles.handle_count_for_object(object, ObjectTypeTag::File),
            2
        );
        assert_eq!(objects.references(object, ObjectTypeTag::File), Ok(2));
        assert_eq!(
            nt_close(&mut objects, &mut handles, source),
            NtStatus::SUCCESS
        );
        // The duplicate holds the last object reference.
        assert_eq!(objects.live_object_count(), 1);
        assert_eq!(objects.references(object, ObjectTypeTag::File), Ok(1));
        let mut out = [0u8; 24];
        assert_eq!(
            nt_query_information_file(
                &objects,
                &handles,
                &store,
                duplicate,
                FILE_STANDARD_INFORMATION_CLASS,
                &mut out
            ),
            NtStatus::SUCCESS
        );
        assert_eq!(
            close_file(&mut objects, &mut handles, &mut store, duplicate),
            NtStatus::SUCCESS
        );
        assert_eq!(objects.live_object_count(), 0);
        assert_eq!(
            nt_close(&mut objects, &mut handles, duplicate),
            NtStatus::INVALID_HANDLE
        );
    }

    #[test]
    fn query_information_on_closing_file_fails_with_invalid_handle() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = FileStore::<4>::default();
        let (handle, _) = nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\q",
            FULL_ACCESS,
            SHARE_ALL,
            FILE_CREATE,
            0,
            0,
        )
        .expect("create");
        let mut out = [0u8; 24];
        assert_eq!(
            nt_query_information_file(
                &objects,
                &handles,
                &store,
                handle,
                FILE_STANDARD_INFORMATION_CLASS,
                &mut out
            ),
            NtStatus::SUCCESS
        );
        // Before the close the handle still resolves to a valid file object.
        let object = handles.inspect(handle).expect("handle").0;
        assert_eq!(objects.references(object, ObjectTypeTag::File), Ok(2));
        assert_eq!(
            nt_close(&mut objects, &mut handles, handle),
            NtStatus::SUCCESS
        );
        // Generation bump: the stale handle value is rejected exactly.
        assert_eq!(
            nt_query_information_file(
                &objects,
                &handles,
                &store,
                handle,
                FILE_STANDARD_INFORMATION_CLASS,
                &mut out
            ),
            NtStatus::INVALID_HANDLE
        );
    }

    #[test]
    fn name_reuse_after_final_close_creates_fresh_entry() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = FileStore::<4>::default();
        let (first, _) = create_balanced(&mut objects, &mut handles, &mut store, "\\n", 1);
        let index = store.find_index("\\n").expect("present");
        store.write_file(index, None, b"old", 1).expect("write");
        assert_eq!(
            nt_create_file(
                &mut objects,
                &mut handles,
                &mut store,
                "\\n",
                FULL_ACCESS,
                SHARE_ALL,
                FILE_CREATE,
                0,
                1,
            ),
            Err(NtStatus::OBJECT_NAME_COLLISION)
        );
        assert_eq!(
            close_file(&mut objects, &mut handles, &mut store, first),
            NtStatus::SUCCESS
        );
        assert_eq!(objects.live_object_count(), 0);
        assert_eq!(nt_delete_file(&mut store, "\\n"), NtStatus::SUCCESS);
        let (second, info) = nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\n",
            FULL_ACCESS,
            SHARE_ALL,
            FILE_CREATE,
            0,
            2,
        )
        .expect("recreate");
        assert_eq!(info, FILE_CREATED_INFO);
        assert_eq!(store.find_index("\\n"), Some(index));
        assert_eq!(store.content_length(index), Some(0));
        assert_eq!(open_count(&store, "\\n"), 1);
        assert_eq!(
            nt_close(&mut objects, &mut handles, second),
            NtStatus::SUCCESS
        );
    }

    #[test]
    fn invalid_handle_values_are_rejected() {
        let mut objects = ObjectTable::<8>::new();
        let mut handles = HandleTable::<8>::new();
        let mut store = FileStore::<4>::default();
        assert_eq!(
            nt_close(&mut objects, &mut handles, 0),
            NtStatus::INVALID_HANDLE
        );
        assert_eq!(
            nt_close(&mut objects, &mut handles, 0xffff_ffff),
            NtStatus::INVALID_HANDLE
        );
        let mut out = [0u8; 24];
        for bad in [0u32, 0xffff_ffff, 0x0001_0000, 0x0001_0001] {
            assert_eq!(
                nt_query_information_file(
                    &objects,
                    &handles,
                    &store,
                    bad,
                    FILE_STANDARD_INFORMATION_CLASS,
                    &mut out
                ),
                NtStatus::INVALID_HANDLE
            );
        }
        let (handle, _) = nt_create_file(
            &mut objects,
            &mut handles,
            &mut store,
            "\\h",
            FULL_ACCESS,
            SHARE_ALL,
            FILE_CREATE,
            0,
            0,
        )
        .expect("create");
        assert_eq!(
            nt_close(&mut objects, &mut handles, handle),
            NtStatus::SUCCESS
        );
        // The stale generation-encoded value is not a valid handle.
        assert_eq!(
            nt_query_information_file(
                &objects,
                &handles,
                &store,
                handle,
                FILE_STANDARD_INFORMATION_CLASS,
                &mut out
            ),
            NtStatus::INVALID_HANDLE
        );
        assert_eq!(handles.inspect(handle), Err(ObjectError::InvalidHandle));
    }

    #[test]
    fn deterministic_churn_keeps_live_files_equal_to_open_handles() {
        const OPERATIONS: usize = 500;
        const PATHS: usize = 4;
        const MAX_OPEN: usize = 6;
        const HANDLE_CAPACITY: usize = 12;
        const FILE_CAPACITY: usize = 8;
        const OBJECT_CAPACITY: usize = 24;
        let paths = ["\\p0", "\\p1", "\\p2", "\\p3"];
        let mut objects = ObjectTable::<OBJECT_CAPACITY>::new();
        let mut handles = HandleTable::<HANDLE_CAPACITY>::new();
        let mut store = FileStore::<FILE_CAPACITY>::default();
        // Open handles with the path each one was opened through.
        let mut open: Vec<(u32, usize)> = Vec::new();
        // Live file objects per path; each object owns one store open.
        let mut path_open = [0usize; PATHS];
        // Unlisted deterministic LCG (Numerical Recipes constants).
        let mut state: u32 = 0x1234_5678;
        let mut next = move || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            state
        };
        let mut creates = 0usize;
        let mut opens = 0usize;
        let mut closes = 0usize;
        let mut duplicates = 0usize;
        for step in 0..OPERATIONS {
            let roll = next() % 10;
            let path = (next() as usize) % PATHS;
            if roll < 5 {
                let disposition = if roll < 3 { FILE_OPEN_IF } else { FILE_OPEN };
                match nt_create_file(
                    &mut objects,
                    &mut handles,
                    &mut store,
                    paths[path],
                    FULL_ACCESS,
                    SHARE_ALL,
                    disposition,
                    0,
                    step as u64,
                ) {
                    Ok((handle, information)) => {
                        if information == FILE_OPENED_INFO {
                            opens += 1;
                        } else {
                            assert_eq!(information, FILE_CREATED_INFO);
                            creates += 1;
                        }
                        // Release the creator's reference (NT create behavior).
                        let object = handles.inspect(handle).expect("handle").0;
                        assert_eq!(objects.dereference(object, ObjectTypeTag::File), Ok(false));
                        path_open[path] += 1;
                        open.push((handle, path));
                    }
                    Err(status) => {
                        assert_eq!(status, NtStatus::OBJECT_NAME_NOT_FOUND, "step {step}");
                    }
                }
            } else if roll < 8 {
                if !open.is_empty() {
                    let slot = (next() as usize) % open.len();
                    let (handle, path) = open.swap_remove(slot);
                    let object = handles.inspect(handle).expect("valid").0;
                    let last = objects.references(object, ObjectTypeTag::File) == Ok(1);
                    if last {
                        path_open[path] -= 1;
                    }
                    assert_eq!(
                        close_file(&mut objects, &mut handles, &mut store, handle),
                        NtStatus::SUCCESS
                    );
                    closes += 1;
                }
            } else if !open.is_empty() {
                let (handle, path) = open[(next() as usize) % open.len()];
                match nt_duplicate_handle(
                    &mut objects,
                    &mut handles,
                    handle,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                ) {
                    Ok(duplicate) => {
                        open.push((duplicate, path));
                        duplicates += 1;
                    }
                    Err(status) => assert_eq!(status, NtStatus::INSUFFICIENT_RESOURCES),
                }
            }
            // Invariant at every step: for each path the store's open count
            // equals its live file objects (several objects may share one
            // entry, so entries and objects are counted per path, not
            // globally), an entry exists exactly while the path was opened
            // at least once (the store has no delete-on-close), and the
            // object table holds exactly the live file objects.
            for (index, count) in path_open.iter().enumerate() {
                match store.find_index(paths[index]) {
                    Some(store_index) => {
                        let entry = store.entries[store_index].as_ref().expect("entry");
                        assert_eq!(
                            entry.open_count as usize, *count,
                            "path {} step {step}",
                            paths[index]
                        );
                    }
                    None => assert_eq!(*count, 0, "path {} step {step}", paths[index]),
                }
            }
            assert_eq!(
                objects.live_object_count(),
                path_open.iter().sum::<usize>(),
                "step {step}"
            );
            // Keep the churn self-limiting so capacity exhaustion never
            // masks the invariants above.
            while open.len() > MAX_OPEN {
                let (handle, path) = open.swap_remove(0);
                let object = handles.inspect(handle).expect("valid").0;
                if objects.references(object, ObjectTypeTag::File) == Ok(1) {
                    path_open[path] -= 1;
                }
                assert_eq!(
                    close_file(&mut objects, &mut handles, &mut store, handle),
                    NtStatus::SUCCESS
                );
                closes += 1;
            }
        }
        // Drain every remaining handle; all objects go away and every store
        // entry is left with no open.
        while let Some((handle, _)) = open.pop() {
            assert_eq!(
                close_file(&mut objects, &mut handles, &mut store, handle),
                NtStatus::SUCCESS
            );
        }
        assert_eq!(objects.live_object_count(), 0);
        for path in paths {
            if let Some(index) = store.find_index(path) {
                assert_eq!(store.entries[index].as_ref().expect("entry").open_count, 0);
                assert_eq!(nt_delete_file(&mut store, path), NtStatus::SUCCESS);
            }
        }
        assert_eq!(live_file_count(&store), 0);
        assert!(creates > 0 && opens > 0 && closes > 0 && duplicates > 0);
    }
}
