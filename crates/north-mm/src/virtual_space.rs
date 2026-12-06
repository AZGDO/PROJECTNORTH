//! Fixed-capacity virtual page-range allocator.
//!
//! This is internal memory-manager infrastructure: it tracks page numbers, not
//! backing store, commit state, protection, or NT VAD semantics.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VirtualRange {
    pub base_page: u64,
    pub page_count: u64,
}

impl VirtualRange {
    #[must_use]
    pub fn end_page(self) -> Option<u64> {
        self.base_page.checked_add(self.page_count)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VirtualSpaceError {
    InvalidRange,
    RangeOverflow,
    InvalidAlignment,
    OutOfSpace,
    TableFull,
    AllocationNotFound,
}

#[derive(Clone, Copy, Debug)]
pub struct VirtualSpaceAllocator<const N: usize> {
    base_page: u64,
    total_page_count: u64,
    free_ranges: [Option<VirtualRange>; N],
    allocated_ranges: [Option<VirtualRange>; N],
}

impl<const N: usize> VirtualSpaceAllocator<N> {
    pub fn new(base_page: u64, page_count: u64) -> Result<Self, VirtualSpaceError> {
        if page_count == 0 || base_page.checked_add(page_count).is_none() {
            return Err(VirtualSpaceError::InvalidRange);
        }
        let mut free_ranges = [None; N];
        free_ranges[0] = Some(VirtualRange {
            base_page,
            page_count,
        });
        Ok(Self {
            base_page,
            total_page_count: page_count,
            free_ranges,
            allocated_ranges: [None; N],
        })
    }

    fn insert(
        table: &mut [Option<VirtualRange>; N],
        range: VirtualRange,
    ) -> Result<(), VirtualSpaceError> {
        let Some(slot) = table.iter_mut().find(|slot| slot.is_none()) else {
            return Err(VirtualSpaceError::TableFull);
        };
        *slot = Some(range);
        Ok(())
    }

    pub fn allocate(
        &mut self,
        page_count: u64,
        align_pages: u64,
    ) -> Result<u64, VirtualSpaceError> {
        if page_count == 0 {
            return Err(VirtualSpaceError::InvalidRange);
        }
        if align_pages == 0 || !align_pages.is_power_of_two() {
            return Err(VirtualSpaceError::InvalidAlignment);
        }

        let mut selected = None;
        'outer: for (index, candidate) in self.free_ranges.iter().enumerate() {
            let Some(range) = candidate else { continue };
            let aligned = range.base_page.wrapping_add(align_pages - 1) & !(align_pages - 1);
            if aligned < range.base_page {
                continue;
            }
            let padding = aligned - range.base_page;
            if padding <= range.page_count && page_count <= range.page_count - padding {
                selected = Some((index, range, aligned, padding));
                break 'outer;
            }
        }
        let Some((index, range, aligned, padding)) = selected else {
            return Err(VirtualSpaceError::OutOfSpace);
        };
        let before = (padding != 0).then_some(VirtualRange {
            base_page: range.base_page,
            page_count: padding,
        });
        let after_count = range.page_count - padding - page_count;
        let after = (after_count != 0).then_some(VirtualRange {
            base_page: aligned + page_count,
            page_count: after_count,
        });
        let needs_extra_free_slot = before.is_some() && after.is_some();
        let empty_free_slot = self.free_ranges.iter().position(Option::is_none);
        if needs_extra_free_slot && empty_free_slot.is_none() {
            return Err(VirtualSpaceError::TableFull);
        }

        Self::insert(
            &mut self.allocated_ranges,
            VirtualRange {
                base_page: aligned,
                page_count,
            },
        )?;
        self.free_ranges[index] = before.or(after);
        if before.is_some() {
            if let (Some(after), Some(empty_index)) = (after, empty_free_slot) {
                self.free_ranges[empty_index] = Some(after);
            }
        }
        Ok(aligned)
    }

    /// Allocate an exactly requested range. This is required for images whose
    /// preferred base is available and for any caller placing fixed ABI ranges.
    pub fn allocate_at(
        &mut self,
        base_page: u64,
        page_count: u64,
    ) -> Result<(), VirtualSpaceError> {
        if page_count == 0 {
            return Err(VirtualSpaceError::InvalidRange);
        }
        let end_page = base_page
            .checked_add(page_count)
            .ok_or(VirtualSpaceError::RangeOverflow)?;
        let Some((index, range)) =
            self.free_ranges
                .iter()
                .enumerate()
                .find_map(|(index, candidate)| {
                    candidate.and_then(|range| {
                        range
                            .end_page()
                            .filter(|range_end| {
                                base_page >= range.base_page && end_page <= *range_end
                            })
                            .map(|_| (index, range))
                    })
                })
        else {
            return Err(VirtualSpaceError::OutOfSpace);
        };
        let before_count = base_page - range.base_page;
        let range_end = range.end_page().ok_or(VirtualSpaceError::RangeOverflow)?;
        let after_count = range_end - end_page;
        if self.allocated_ranges.iter().all(Option::is_some) {
            return Err(VirtualSpaceError::TableFull);
        }
        let extra_free_slot = if before_count != 0 && after_count != 0 {
            self.free_ranges
                .iter()
                .enumerate()
                .position(|(slot_index, slot)| slot_index != index && slot.is_none())
                .ok_or(VirtualSpaceError::TableFull)?
        } else {
            usize::MAX
        };
        self.free_ranges[index] = if before_count != 0 {
            Some(VirtualRange {
                base_page: range.base_page,
                page_count: before_count,
            })
        } else if after_count != 0 {
            Some(VirtualRange {
                base_page: end_page,
                page_count: after_count,
            })
        } else {
            None
        };
        if before_count != 0 && after_count != 0 {
            self.free_ranges[extra_free_slot] = Some(VirtualRange {
                base_page: end_page,
                page_count: after_count,
            });
        }
        Self::insert(
            &mut self.allocated_ranges,
            VirtualRange {
                base_page,
                page_count,
            },
        )?;
        Ok(())
    }

    pub fn free(&mut self, base_page: u64, page_count: u64) -> Result<(), VirtualSpaceError> {
        let range = VirtualRange {
            base_page,
            page_count,
        };
        let Some(index) = self
            .allocated_ranges
            .iter()
            .position(|candidate| *candidate == Some(range))
        else {
            return Err(VirtualSpaceError::AllocationNotFound);
        };
        if !self.free_ranges.iter().any(Option::is_none) {
            return Err(VirtualSpaceError::TableFull);
        }
        self.allocated_ranges[index] = None;
        Self::insert(&mut self.free_ranges, range)?;
        self.coalesce_free_ranges();
        Ok(())
    }

    fn coalesce_free_ranges(&mut self) {
        let mut merged = true;
        while merged {
            merged = false;
            'outer: for left_index in 0..N {
                let Some(left) = self.free_ranges[left_index] else {
                    continue;
                };
                for right_index in 0..N {
                    if left_index == right_index {
                        continue;
                    }
                    let Some(right) = self.free_ranges[right_index] else {
                        continue;
                    };
                    if left.end_page() == Some(right.base_page) {
                        self.free_ranges[left_index] = Some(VirtualRange {
                            base_page: left.base_page,
                            page_count: left.page_count + right.page_count,
                        });
                        self.free_ranges[right_index] = None;
                        merged = true;
                        break 'outer;
                    }
                }
            }
        }
    }

    #[must_use]
    pub fn base_page(&self) -> u64 {
        self.base_page
    }

    pub fn total_page_count(&self) -> u64 {
        self.total_page_count
    }

    pub fn free_pages(&self) -> u64 {
        self.free_ranges
            .iter()
            .flatten()
            .map(|range| range.page_count)
            .sum()
    }

    #[must_use]
    pub fn is_allocated(&self, base_page: u64, page_count: u64) -> bool {
        self.allocated_ranges.iter().flatten().any(|range| {
            match (base_page.checked_add(page_count), range.end_page()) {
                (Some(query_end), Some(range_end)) => {
                    base_page >= range.base_page && query_end <= range_end
                }
                _ => false,
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocate_alignment_free_and_coalesce() {
        let mut allocator = VirtualSpaceAllocator::<8>::new(0x1000, 0x100).unwrap();
        let first = allocator.allocate(4, 1).unwrap();
        assert_eq!(first, 0x1000);
        let aligned = allocator.allocate(2, 8).unwrap();
        assert_eq!(aligned % 8, 0);
        assert!(allocator.is_allocated(first, 4));
        allocator.free(first, 4).unwrap();
        allocator.free(aligned, 2).unwrap();
        assert_eq!(allocator.free_pages(), 0x100);
    }

    #[test]
    fn invalid_alignment_missing_and_exhaustion_are_errors() {
        let mut allocator = VirtualSpaceAllocator::<8>::new(0x1000, 4).unwrap();
        assert_eq!(
            allocator.allocate(1, 3),
            Err(VirtualSpaceError::InvalidAlignment)
        );
        allocator.allocate(4, 1).unwrap();
        assert_eq!(allocator.allocate(1, 1), Err(VirtualSpaceError::OutOfSpace));
        assert_eq!(
            allocator.free(0x1000, 2),
            Err(VirtualSpaceError::AllocationNotFound)
        );
    }

    #[test]
    fn allocate_at_splits_exact_free_ranges_without_overlap() {
        let mut allocator = VirtualSpaceAllocator::<8>::new(0x1000, 0x10).unwrap();
        allocator.allocate_at(0x1004, 2).unwrap();
        assert!(allocator.is_allocated(0x1004, 2));
        assert_eq!(
            allocator.allocate_at(0x1004, 1),
            Err(VirtualSpaceError::OutOfSpace)
        );
        allocator.allocate_at(0x1000, 2).unwrap();
        allocator.allocate_at(0x1008, 8).unwrap();
        assert_eq!(allocator.free_pages(), 4);
        allocator.free(0x1004, 2).unwrap();
        assert!(allocator.is_allocated(0x1000, 2));
        assert!(allocator.is_allocated(0x1008, 8));
    }
}
