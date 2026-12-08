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

    #[test]
    fn frame_section_owns_frames_independently_of_source_buffer() {
        let mut source = [7u64, 9];
        let section = FrameSection::<2>::new(2 * 4096, &source, permissions()).unwrap();
        source[0] = 11;
        assert_eq!(source[0], 11);
        assert_eq!(section.frames(), &[7, 9]);
        let copy = section;
        assert_eq!(copy, section);
        assert_eq!(copy.frames(), &[7, 9]);
    }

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

    #[test]
    fn lcg_frame_section_construction_matches_validation_rules() {
        const FRAMES: usize = 4;
        const STEPS: usize = 200;
        let mut rng = Lcg::new(0x5EED_0002);
        let mut valid = 0usize;
        let mut invalid = 0usize;
        for _ in 0..STEPS {
            let size = match rng.below(5) {
                0 => 0,
                1 => u64::MAX,
                2 => u64::from(rng.below(10)) * 4096,
                3 => u64::from(rng.below(5)) * 4096 + u64::from(rng.below(4096)),
                _ => u64::from(rng.next_u32()),
            };
            let frame_count = rng.below(6) as usize;
            let mut frames = [0u64; 6];
            for (index, frame) in frames.iter_mut().take(frame_count).enumerate() {
                *frame = if rng.below(8) == 0 {
                    0
                } else {
                    index as u64 + 1
                };
            }
            let input = &frames[..frame_count];
            let expected: Result<(), SectionError> = if size == 0 {
                Err(SectionError::InvalidSize)
            } else if let Some(page_count) = crate::bytes_to_frames(size) {
                if page_count != input.len() as u64 {
                    Err(SectionError::FrameCountMismatch)
                } else if input.len() > FRAMES {
                    Err(SectionError::FrameCapacity)
                } else if input.contains(&0) {
                    Err(SectionError::InvalidFrame)
                } else {
                    Ok(())
                }
            } else {
                Err(SectionError::InvalidSize)
            };
            match FrameSection::<FRAMES>::new(size, input, permissions()) {
                Ok(section) => {
                    assert_eq!(expected, Ok(()));
                    valid += 1;
                    assert_eq!(section.size_bytes(), size);
                    assert_eq!(section.page_count(), input.len());
                    assert_eq!(section.frames(), input);
                    assert_eq!(section.maximum_permissions(), permissions());
                }
                Err(error) => {
                    assert_eq!(expected, Err(error));
                    invalid += 1;
                }
            }
        }
        assert!(valid > 0);
        assert!(invalid > 0);
    }
}
