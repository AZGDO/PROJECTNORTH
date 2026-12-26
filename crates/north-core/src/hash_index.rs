// SPDX-License-Identifier: MIT OR Apache-2.0
//! Fixed-capacity, `#![no_std]`, zero-allocation intrusive hash index.
//!
//! Stores 1-based slot indices (`0` means empty/end-of-chain) so `const fn new()`
//! initializes to all zeros with no heap and no `unsafe`. The bucket table has
//! the same length `N` as the backing slot array, keeping the load factor `<= 1.0`.

/// Fixed-capacity separate-chaining index over `0..N` slots.
///
/// Works for any `N < u16::MAX as usize`. When `N == 0` or `N >= u16::MAX as usize`,
/// callers fall back to a linear scan via [`Self::ENABLED`].
#[derive(Clone, Copy, Debug)]
pub(crate) struct HashIndex<const N: usize> {
    heads: [u16; N],
    next: [u16; N],
}

impl<const N: usize> HashIndex<N> {
    /// Compile-time flag indicating whether the `u16` index can address `0..N`.
    pub(crate) const ENABLED: bool = N > 0 && N < u16::MAX as usize;

    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            heads: [0; N],
            next: [0; N],
        }
    }

    #[inline]
    pub(crate) const fn bucket(hash: u32) -> usize {
        if N == 0 {
            0
        } else if N.is_power_of_two() {
            (hash as usize) & (N - 1)
        } else {
            // fastrange: maps 32-bit hash into 0..N without integer division.
            ((hash as u64 * N as u64) >> 32) as usize
        }
    }

    #[inline]
    pub(crate) fn insert(&mut self, slot: usize, hash: u32) {
        if !Self::ENABLED {
            return;
        }
        let b = Self::bucket(hash);
        debug_assert_eq!(self.next[slot], 0);
        self.next[slot] = self.heads[b];
        self.heads[b] = (slot + 1) as u16;
    }

    #[inline]
    pub(crate) fn remove(&mut self, slot: usize, hash: u32) {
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
    pub(crate) fn find(&self, hash: u32, mut matches: impl FnMut(usize) -> bool) -> Option<usize> {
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

/// Mixes a `usize` key into a well-distributed 32-bit hash.
#[inline]
pub(crate) const fn hash_usize(value: usize) -> u32 {
    let mut x = value as u64;
    x = x.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    (x ^ (x >> 32)) as u32
}
