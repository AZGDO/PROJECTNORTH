// SPDX-License-Identifier: MIT OR Apache-2.0
//! 15 disjoint NT syscall manager modules for parallel agent development.
//!
//! Each manager owns its own file exclusively (`ob.rs`, `ke.rs`, `ps.rs`, `mm.rs`,
//! `io.rs`, `cm.rs`, `se.rs`, `ex.rs`, `alpc.rs`, `dbg.rs`, `job.rs`, `etw.rs`,
//! `ktm.rs`, `power.rs`, `misc.rs`). After adding a `pub fn nt_<name>` handler in
//! any manager file, run `python scripts/north_port.py sync-ssdt` to bind it into
//! the O(1) 489-entry Win11 24H2 / Server 2025 SSDT jump table automatically.

pub mod alpc;
pub mod cm;
pub mod dbg;
pub mod etw;
pub mod ex;
pub mod io;
pub mod job;
pub mod ke;
pub mod ktm;
pub mod misc;
pub mod mm;
pub mod ob;
pub mod power;
pub mod ps;
pub mod se;
