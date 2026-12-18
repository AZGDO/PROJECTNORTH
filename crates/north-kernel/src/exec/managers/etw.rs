// SPDX-License-Identifier: MIT OR Apache-2.0
//! Event Tracing for Windows (`Etw`) modular syscall handlers for `NorthExecutive`.
//!
//! Disjoint manager file: Hydrogen agents working on `Etw` syscalls edit ONLY this file
//! and then run `python scripts/north_port.py sync-ssdt`.
