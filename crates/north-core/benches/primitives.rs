// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host-side microbenchmark for north-core hot primitives.
//!
//! This is the "host-side timing framework" step from docs/performance.md.
//! It is a plain `std` binary (run with `cargo bench -p north-core`) so the
//! `no_std` library itself stays free of benchmarking dependencies.
//!
//! Methodology:
//! - every primitive runs a fixed-size batch of operations inside one
//!   `Instant` region; the sample value is the per-operation average of that
//!   batch, in nanoseconds;
//! - samples are aggregated over `SAMPLES` batches = 12,800 measured
//!   operations per primitive after warm-up;
//! - `min/median/p90/p99/max` are computed over the per-operation sample
//!   averages (a batch average smooths single-operation timer overhead, so
//!   tail percentiles are approximate for very cheap operations);
//! - setups are outside the timed region, inputs are fixed, no randomness,
//!   single thread.
//!
//! Covered metric families (docs/performance.md): MF-1 syscall/dispatch,
//! MF-2 object manager, MF-4 scheduler/synchronization.
//!
//! NO CLAIM: there is no Windows baseline in this run. The numbers are host
//! microbenchmark data only; they do not establish parity, 100x, or any
//! system-level claim.

use std::hint::black_box;
use std::time::Instant;

use north_core::dispatcher::{Event, EventKind};
use north_core::object::{HandleTable, ObjectTable, ObjectTypeTag};
use north_core::object_namespace::ObjectDirectory;
use north_core::system_service::{
    SystemServiceHandler, SystemServiceTable, SystemServiceTableKind,
};
use north_core::NtStatus;

/// Number of timed batches per primitive.
const SAMPLES: usize = 100;
/// Operations per timed batch. `SAMPLES * BATCH` must stay >= 10,000.
const BATCH: usize = 128;
/// Untimed batches run before sampling.
const WARMUP_BATCHES: usize = 3;

/// Object/handle table capacity used by the object benchmarks.
const OBJECT_CAPACITY: usize = 256;
/// Namespace directory capacity and occupied entries.
const NAMESPACE_CAPACITY: usize = 64;
const NAMESPACE_ENTRIES: usize = 32;
/// Name looked up by the namespace benchmark (present in the directory).
const LOOKUP_NAME: &str = "Object17";
/// Wait-queue capacity and pre-queued waiters for the dispatcher benchmark.
/// Capacity leaves room for every enqueue in one batch on top of the
/// pre-queued waiters, so each timed operation is a plain successful enqueue.
const WAITERS: usize = 256;
const PREQUEUED_WAITERS: usize = 32;

/// Service table used by the dispatch benchmark: 256 slots, one live handler.
const SERVICE_SLOTS: usize = 256;
const SERVICE_INDEX: u32 = 5;

fn dispatch_handler(arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> NtStatus {
    if arg0 == 1 && arg1 == 2 && arg2 == 3 && arg3 == 4 {
        NtStatus::SUCCESS
    } else {
        NtStatus::INVALID_PARAMETER
    }
}

static HANDLERS: [Option<SystemServiceHandler>; SERVICE_SLOTS] = {
    let mut handlers = [None; SERVICE_SLOTS];
    handlers[SERVICE_INDEX as usize] = Some(dispatch_handler as SystemServiceHandler);
    handlers
};

struct Row {
    name: &'static str,
    iters: usize,
    min: f64,
    median: f64,
    p90: f64,
    p99: f64,
    max: f64,
}

/// Runs `setup` once per batch, times `batch` calls to `op`, and aggregates
/// per-operation nanoseconds across `SAMPLES` batches.
fn measure<S>(
    name: &'static str,
    mut setup: impl FnMut() -> S,
    mut op: impl FnMut(&mut S, usize),
) -> Row {
    for _ in 0..WARMUP_BATCHES {
        let mut state = setup();
        for index in 0..BATCH {
            op(&mut state, index);
        }
    }

    let mut per_op_ns = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let mut state = setup();
        let start = Instant::now();
        for index in 0..BATCH {
            op(&mut state, index);
        }
        let elapsed = start.elapsed();
        per_op_ns.push(elapsed.as_nanos() as f64 / BATCH as f64);
        drop(state);
    }

    per_op_ns.sort_by(|left, right| left.partial_cmp(right).unwrap_or(std::cmp::Ordering::Equal));
    let min = per_op_ns[0];
    let max = per_op_ns[per_op_ns.len() - 1];
    Row {
        name,
        iters: SAMPLES * BATCH,
        min,
        median: median(&per_op_ns),
        p90: percentile(&per_op_ns, 0.90),
        p99: percentile(&per_op_ns, 0.99),
        max,
    }
}

fn median(sorted: &[f64]) -> f64 {
    let len = sorted.len();
    if len % 2 == 1 {
        sorted[len / 2]
    } else {
        (sorted[len / 2 - 1] + sorted[len / 2]) / 2.0
    }
}

/// Nearest-rank percentile over an ascending slice.
fn percentile(sorted: &[f64], fraction: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = (fraction * sorted.len() as f64).ceil() as usize;
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn bench_object_create_close() -> Row {
    measure(
        "object create+close",
        || {
            (
                ObjectTable::<OBJECT_CAPACITY>::new(),
                HandleTable::<OBJECT_CAPACITY>::new(),
            )
        },
        |(objects, handles), _| {
            let object = objects.create(ObjectTypeTag::Event).unwrap();
            let handle = handles
                .open(objects, object, ObjectTypeTag::Event, 0x1)
                .unwrap();
            let destroyed = handles.close(objects, handle).unwrap();
            black_box((object, handle, destroyed));
        },
    )
}

fn bench_handle_resolve() -> Row {
    measure(
        "handle resolve",
        || {
            let mut objects = ObjectTable::<OBJECT_CAPACITY>::new();
            let mut handles = HandleTable::<OBJECT_CAPACITY>::new();
            let object = objects.create(ObjectTypeTag::Event).unwrap();
            let handle = handles
                .open(&mut objects, object, ObjectTypeTag::Event, 0x1)
                .unwrap();
            (objects, handles, handle)
        },
        |(objects, handles, handle), _| {
            let resolved = handles
                .resolve(*handle, ObjectTypeTag::Event, 0x1)
                .unwrap();
            black_box((resolved, objects.live_object_count()));
        },
    )
}

fn bench_dispatcher_wait_enqueue() -> Row {
    measure(
        "dispatcher wait enqueue",
        || {
            let mut event = Event::<WAITERS>::new(EventKind::Notification, false);
            for thread in 0..PREQUEUED_WAITERS {
                event.queue_waiter(thread).unwrap();
            }
            event
        },
        |event, index| {
            let outcome = event.wait(1000 + index).unwrap();
            black_box(outcome);
        },
    )
}

fn bench_namespace_lookup() -> Row {
    measure(
        "namespace lookup",
        || {
            let mut objects = ObjectTable::<NAMESPACE_CAPACITY>::new();
            let mut directory = ObjectDirectory::<NAMESPACE_CAPACITY>::new(true);
            for index in 0..NAMESPACE_ENTRIES {
                let object = objects.create(ObjectTypeTag::Event).unwrap();
                let name = format!("Object{index:02}");
                directory
                    .insert(&mut objects, &name, object, ObjectTypeTag::Event)
                    .unwrap();
            }
            (objects, directory)
        },
        |(objects, directory), _| {
            let found = directory.lookup(LOOKUP_NAME).unwrap();
            black_box((found, objects.live_object_count()));
        },
    )
}

fn bench_syscall_dispatch() -> Row {
    measure(
        "syscall dispatch",
        || SystemServiceTable {
            kind: SystemServiceTableKind::Nt,
            handlers: &HANDLERS,
        },
        |table, _| {
            let status = table.dispatch(SERVICE_INDEX, 1, 2, 3, 4).unwrap();
            black_box(status);
        },
    )
}

fn main() {
    println!(
        "north-core host microbenchmark (std only, no criterion) - {} {}",
        std::env::consts::OS,
        std::env::consts::ARCH,
    );
    println!(
        "samples={SAMPLES} batch={BATCH} iterations/primitive={} warmup_batches={WARMUP_BATCHES}",
        SAMPLES * BATCH,
    );
    println!();

    let rows = [
        bench_object_create_close(),
        bench_handle_resolve(),
        bench_dispatcher_wait_enqueue(),
        bench_namespace_lookup(),
        bench_syscall_dispatch(),
    ];

    println!(
        "{:<26} {:>7} {:>9} {:>9} {:>9} {:>9} {:>9}",
        "primitive", "iters", "min", "median", "p90", "p99", "max"
    );
    println!("{}", "-".repeat(86));
    for row in &rows {
        println!(
            "{:<26} {:>7} {:>9.1} {:>9.1} {:>9.1} {:>9.1} {:>9.1}",
            row.name, row.iters, row.min, row.median, row.p90, row.p99, row.max
        );
    }
    println!("{}", "-".repeat(86));
    println!("all values are nanoseconds per operation (batch averages)");
    println!();
    println!("no-claim: no Windows baseline was measured; these are host-only");
    println!("microbenchmark numbers and do not establish 100x, parity, or any");
    println!("system-level claim.");
}
