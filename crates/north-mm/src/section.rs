// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed-capacity frame-backed section model.
//!
//! This is internal memory-manager infrastructure. It does not yet implement
//! paging-file backing, file-backed sections, copy-on-write, shared page
//! refcounting, or production section object semantics.

use crate::{address_space::PagePermissions, bytes_to_frames};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SectionError {
    InvalidSize,
    FrameCountMismatch,
    FrameCapacity,
    InvalidFrame,
}

/// A deterministic fixed-capacity collection of physical frames backing a
/// section. Frame ownership/refcounting is deliberately outside this proof
/// model and must be supplied by a later memory-manager integration layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FrameSection<const FRAMES: usize> {
    frames: [u64; FRAMES],
    frame_count: usize,
    size_bytes: u64,
    maximum_permissions: PagePermissions,
}

impl<const FRAMES: usize> FrameSection<FRAMES> {
    pub fn new(
        size_bytes: u64,
        frames: &[u64],
        maximum_permissions: PagePermissions,
    ) -> Result<Self, SectionError> {
        if size_bytes == 0 {
            return Err(SectionError::InvalidSize);
        }
        let page_count = bytes_to_frames(size_bytes).ok_or(SectionError::InvalidSize)?;
        if page_count != frames.len() as u64 {
            return Err(SectionError::FrameCountMismatch);
        }
        if frames.len() > FRAMES {
            return Err(SectionError::FrameCapacity);
        }
        if frames.contains(&0) {
            return Err(SectionError::InvalidFrame);
        }
        let mut stored = [0; FRAMES];
        stored[..frames.len()].copy_from_slice(frames);
        Ok(Self {
            frames: stored,
            frame_count: frames.len(),
            size_bytes,
            maximum_permissions,
        })
    }

    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }

    #[must_use]
    pub const fn page_count(&self) -> usize {
        self.frame_count
    }

    #[must_use]
    pub fn frames(&self) -> &[u64] {
        &self.frames[..self.frame_count]
    }

    #[must_use]
    pub const fn maximum_permissions(&self) -> PagePermissions {
        self.maximum_permissions
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn permissions() -> PagePermissions {
        PagePermissions {
            user_accessible: true,
            writable: true,
            executable: false,
        }
    }

    #[test]
    fn frame_section_validates_size_count_capacity_and_zero_frames() {
        assert_eq!(
            FrameSection::<2>::new(0, &[], permissions()),
            Err(SectionError::InvalidSize)
        );
        assert_eq!(
            FrameSection::<2>::new(4096, &[1, 2], permissions()),
            Err(SectionError::FrameCountMismatch)
        );
        assert_eq!(
            FrameSection::<1>::new(8192, &[1, 2], permissions()),
            Err(SectionError::FrameCapacity)
        );
        assert_eq!(
            FrameSection::<1>::new(4096, &[0], permissions()),
            Err(SectionError::InvalidFrame)
        );
    }

    #[test]
    fn frame_section_stores_partial_final_page_count_and_permissions() {
        let section = FrameSection::<2>::new(4097, &[3, 4], permissions()).unwrap();
        assert_eq!(section.size_bytes(), 4097);
        assert_eq!(section.page_count(), 2);
        assert_eq!(section.frames(), &[3, 4]);
        assert_eq!(section.maximum_permissions(), permissions());
    }
}
