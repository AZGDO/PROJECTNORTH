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
    use super::*;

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
}
