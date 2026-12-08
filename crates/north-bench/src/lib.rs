// SPDX-License-Identifier: MIT OR Apache-2.0
//! Benchmark measurement primitives for PROJECTNORTH.
//!
//! This crate only measures. It never claims a speedup; `docs/performance.md`
//! defines the evidence a performance claim needs before it may be made.
//!
//! # Contents
//!
//! - [`manifest`]: the benchmark manifest matching the TOML schema documented
//!   in `docs/performance.md`, serialized by hand;
//! - [`runner`]: a deterministic warmup/measurement loop over a
//!   `FnMut() -> u64` closure with fixed-capacity sample storage;
//! - [`stats`]: integer fixed-point summary statistics (`min`, `median`,
//!   `p90`, `p99`, `max`, `mean`, `variance`).
//!
//! # `no_std`
//!
//! The crate is `#![no_std]`. The optional `std` feature adds host-side
//! conveniences: TOML manifest parsing, a `Vec<u64>` sample sink, and
//! floating-point views of the fixed-point statistics.
//!
//! # Dependencies
//!
//! None. The documented manifest is a flat TOML subset that is cheaper to
//! serialize and parse by hand than to justify a TOML dependency under
//! AGENTS.md section 5, and every statistic is computed with integer
//! arithmetic that needs neither an allocator nor floating point.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]

pub mod manifest;
pub mod runner;
pub mod stats;

#[cfg(any(feature = "std", test))]
pub mod std_support;
