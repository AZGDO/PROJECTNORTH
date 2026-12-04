# Performance methodology and the 100x target

PROJECTNORTH treats performance as an experimental result. The desired outcome is a kernel whose hot paths are dramatically faster than Microsoft Windows on identical work, but no broad claim is allowed without evidence.

## Why "100x faster Windows kernel" is not meaningful by itself

Kernel work is bounded by externally visible semantics and hardware:

- `syscall`/`sysret`, page faults, interrupts, mode transitions, TLB behavior, and cache misses have architectural costs;
- drivers expect IRQL, completion ordering, memory ownership, synchronization, and security validation;
- real workloads spend time in applications, devices, storage, GPUs, firmware, networks, and user mode;
- optimizing away semantically required work is incorrect, not faster;
- a single primitive can be 100x faster while whole-system performance changes little.

Therefore PROJECTNORTH uses metric-specific claims: "operation X is N times faster under workload Y on configuration Z".

## Benchmark principles

1. **Same machine and topology.** Same host, CPU count, memory size, NUMA exposure, storage device/model or RAM-backed device, QEMU version and acceleration.
2. **Same logical workload.** Same syscalls/driver operations, input sizes, validation requirements, concurrency, and correctness expectations.
3. **Whole primitive.** Measure the complete operation from requester-visible start to requester-visible completion.
4. **Correctness first.** A benchmark run is invalid if semantic tests fail.
5. **Noise controlled.** At least 30 iterations unless a reviewed statistical design says otherwise; report median, p90/p99 where meaningful, min/max, and variance.
6. **Raw artifacts retained.** Logs, scripts, environment, compiler flags, commit hashes, binary hashes, CPU/VM configuration.
7. **No benchmark detection.** Optimization must be general-purpose.
8. **No security weakening.** Mitigations enabled/disabled states must match or be explicitly part of the comparison.

## Benchmark environment record

Every run writes a manifest:

```toml
benchmark_id = "north-perf-obj-open-close"
commit = ""
windows_build = ""
north_build = ""
host_cpu = ""
host_kernel_or_os = ""
qemu_version = ""
vcpu_count = 0
memory_mib = 0
numa = ""
storage_backend = ""
mitigations = ""
iterations = 0
warmup_iterations = 0
clock_source = ""
raw_output_hash = ""
```

## Metric families

### MF-1 syscall/dispatch microbenchmarks

Examples:

- no-op-like query syscall round trip where target semantics are minimal;
- object query with fixed small information class;
- event set/wait pulse behavior;
- handle duplicate/open/close cycles.

Caution: some operations cannot be 100x faster because architectural transition cost dominates. They are still useful regression baselines.

### MF-2 object manager

- namespace lookup depth/shape scaling;
- create/open/close/delete object throughput;
- concurrent handle table operations;
- object type lookup and security check pipelines;
- reference/dereference-heavy workloads.

Primary candidates for large speedups because data structure and locking design can dominate.

### MF-3 memory manager

- allocate/commit/decommit/reserve cycles;
- map/unmap section operations;
- page fault latency for anonymous/file-backed memory;
- copy-on-write fault chains;
- working-set operations under pressure;
- pool allocation/free and lookaside behavior.

Must include correctness of contents/protection/lifetime, not just allocation return speed.

### MF-4 scheduler/synchronization

- context-switch round trip between two threads;
- wake latency for events/semaphores/mutexes;
- contended spinlock/dispatcher behavior;
- DPC/ APC delivery latency;
- multi-core scalability and priority inversion behavior.

Report latency distributions, not only throughput.

### MF-5 I/O manager and storage-independent drivers

- IRP allocate/complete/free cycles using a null/test device;
- buffered/direct IO validation and copy overhead;
- completion port wake throughput;
- cancelation races;
- device object reference and stack traversal overhead.

Use loopback/test drivers to isolate kernel logic before storage hardware comparisons.

### MF-6 registry/configuration manager

- hive parse/index build;
- key lookup depth scaling;
- notification registration/trigger;
- concurrent reads/writes;
- security/namespace resolution overhead.

Chily already demonstrates that data-driven hive parsing can be microsecond-scale for small hives; that is evidence for parsing only, not a kernel-wide result.

### MF-7 boot pipeline

- loader-independent kernel initialization;
- boot driver dependency resolution;
- kernel handoff to first executive milestone;
- boot to first user-mode process milestone.

Firmware/device initialization is not controlled by the kernel and must be excluded or separately accounted.

## The 100x evidence standard

A metric can be labeled `100x` only when:

1. semantic validation passes in the same run configuration;
2. the measured work is the complete primitive;
3. Windows baseline and North are measured on the same configuration;
4. the lower confidence bound of the speedup ratio is at least 100;
5. results reproduce across at least 30 iterations and at least two independent runs;
6. variance and outliers are explained;
7. the claim names exact commits and target builds.

Formula:

```text
speedup = windows_time_or_cost / north_time_or_cost
```

For latency use the same quantile on both sides and report the distribution. For throughput use inverse time under identical concurrency and error behavior.

## Interpretation labels

| Label | Allowed meaning |
|---|---|
| `micro-100x` | one microbenchmark primitive >=100x |
| `family-100x` | majority/predefined composite of a metric family >=100x, exact definition published |
| `boot-slice-100x` | a boot-stage subset >=100x, excluding firmware/devices as defined |
| `system-level-Nx` | end-to-end workload result, never inferred from microbenchmarks |

The bare phrase "100x faster kernel" is disallowed.

## Optimization backlog hypotheses

These are hypotheses, not promises:

| Area | Hypothesis | Correctness constraint |
|---|---|---|
| object lookup | immutable/epoch-protected namespace reads reduce contention | object deletion/type/lifetime races must remain exact |
| handle tables | per-process sharding/epoch reuse improves concurrency | handle reuse timing and access revocation must match |
| pool allocator | size-class/per-CPU caching reduces interlocked contention | tags, quotas, verifier, corruption detection semantics preserved |
| syscall dispatch | generated tables and branch layout reduce overhead | full validation/probe behavior preserved |
| scheduler | per-CPU run queues and careful wake batching reduce latency | priority/affinity/group/boost semantics preserved |
| memory manager | cached VAD/page-table metadata and batch operations reduce costs | fault visibility/protection/COW semantics preserved |
| registry | binary-indexed hive representation accelerates lookup | write consistency, transactions, callbacks, security unchanged |
| IRP lifecycle | object pooling/batching reduces allocation cost | cancellation/completion ordering and ownership exact |

## Benchmark anti-patterns

- measuring parser-only performance and implying boot speed;
- omitting security/access checks present in Windows;
- testing only uncontended single-core behavior when the claim implies scalability;
- comparing against Windows with different mitigations or driver stacks without disclosure;
- caching answers when Windows must observe state changes;
- ignoring memory allocation inside measured operations;
- warm-cache-only results presented as general performance;
- using unrealistic zero-size buffers unless explicitly labeled.

## Initial implementation plan

1. Build a host-side timing framework before kernel microbenchmarks exist.
2. Add QEMU serial timestamp protocol inherited conceptually from chily.
3. Add a Windows baseline probe driver/application suite.
4. Implement `north-bench` manifest and comparison reporter.
5. Start with pool/object/scheduler microbenchmarks only after corresponding semantics are correct.
6. Publish negative results too; they prevent motivated reasoning.
