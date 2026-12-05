# Testing strategy

PROJECTNORTH testing is layered. Low-level tests must exist before QEMU boot success means anything, and QEMU boot success must exist before end-to-end Windows binary compatibility means anything.

## Test layers

### 1. Host unit tests

Pure logic runs on the host with `std` test harnesses even when production code is `no_std`.

Examples:

- NTSTATUS encoding/decoding;
- Unicode string and object attribute handling;
- bitmap/list/table algorithms;
- registry hive parsing;
- ABI serialization;
- scheduler state-machine transitions.

### 2. Compile-time ABI tests

ABI-facing structures use static assertions for size, alignment, and offsets. Generation scripts compare Rust layout metadata to validated target inventory.

### 3. Property and model tests

Use property tests for allocators, tables, lifetime systems, and parse logic. Concurrency primitives should use model/interleaving tests where practical.

Important properties:

- object references never drop below active ownership;
- handle indexes are not reused before contract permits;
- memory protection changes are visible in correct order;
- wait object signaling obeys type-specific semantics;
- alloc/free never corrupts unrelated memory under valid inputs;
- malformed inputs cannot panic or corrupt kernel state.

### 4. Fuzz tests

Fuzz host-testable parsers and marshalling:

- registry hives;
- PE images and driver metadata;
- object namespace paths/unicode strings;
- serialized syscall arguments in test harnesses;
- ACPI/UEFI tables;
- hive/cache/log structures.

Kernel fuzzing later uses snapshot-reset QEMU plus coverage/invariant oracles.

### 5. QEMU smoke tests

Milestones:

1. serial banner and controlled halt;
2. exception catch and bugcheck output;
3. timer interrupt at expected rate;
4. syscall/sysret round trip in ring-0 test mode;
5. one user-mode ring-3 test image;
6. SMP startup;
7. memory allocation/fault tests;
8. scheduler stress;
9. test driver load;
10. boot milestone toward `smss.exe`.

Use QEMU gdbstub for precise execution breakpoints and memory inspection. Chily's experience found gdbstub far more effective than broad instruction tracing for boot faults.

### 6. Differential black-box tests

The same probes run on target Windows and North where possible.

Probe classes:

- syscall success/error validation order;
- object lifecycle and security;
- memory operations and fault behavior;
- process/thread creation and notification ordering;
- driver IRP/PnP/Power behavior;
- registry operations;
- ALPC/ETW/transactions as implemented.

Normalized traces may mask only approved nondeterministic fields. Mask lists are versioned and reviewed.

### 7. Driver compatibility suite

Test drivers should include first-party controlled drivers and, later, unmodified third-party/Microsoft drivers where licensing permits local testing.

Initial first-party drivers:

- null device with buffered/direct/neither IO;
- notification/callback driver for process/thread/image events;
- PnP test device with removal/rebalance states;
- power-state test device;
- object callback/filter test driver;
- memory mapping/MDL/probing test driver;
- stress driver for cancelation/completion races.

### 8. Stress and soak tests

- SMP scheduler saturation;
- concurrent handle/object churn;
- memory pressure and paging;
- IO cancellation storms;
- registry mutation storms;
- repeated driver load/unload;
- device surprise removal;
- long-duration allocation leak detection;
- random interruption/reset recovery.

### 9. Security regression tests

- invalid user pointers cannot read/write kernel memory;
- access checks enforce token/mandatory policy;
- object reuse cannot bypass revoked access;
- NX/write-xor-execute protections hold;
- privileged operations require correct privileges;
- mutation of user memory after validation cannot create time-of-check/time-of-use confusion where Windows probes/copies correctly;
- mitigation reporting is truthful.

## CI progression

Early CI:

1. formatting/linting;
2. host tests;
3. spec schema validation;
4. documentation link checks where practical;
5. basic build of kernel crates;
6. QEMU/OVMF serial boot proof through `scripts/run_boot_proof.py`, currently including ring-zero CPU-table activation, an INT3 round trip, controlled identity-paging CR3 activation, checksum-validated ACPI/MADT inventory, local-APIC/routed ISA timer interrupts and HPET calibration, a ring3 syscall/sysret round trip, and controlled divide-exception capture.

Later CI:

1. custom-target kernel build;
2. interrupt/exception/syscall smoke tests beyond the initial serial proof;
3. deterministic scheduler/exception tests;
4. boot-driver integration;
5. selected differential artifacts from licensed/test-controlled environments.

Microsoft binaries must not be uploaded to public CI unless licensing explicitly permits it. Private/local runners may be needed for differential tests.

## Exit criteria for milestones

### Kernel nucleus milestone

- boots in QEMU;
- handles interrupts/exceptions/syscall;
- scheduler and synchronization pass stress;
- no memory corruption under invariant checker;
- serial bugcheck evidence complete.

### Executive milestone

- object/handle/process/memory basics pass host and VM tests;
- black-box syscall comparison exists for implemented calls;
- lifecycle/security tests pass under concurrency.

### Driver milestone

- controlled test drivers load/unload cleanly;
- IRP behavior matches baseline traces;
- PnP/power state machines pass forced transition tests;
- strict verifier detects seeded violations.

### Windows boot milestone

- exact target user-mode binary milestone reached;
- every dependency syscall/object/manager has differential evidence;
- deviations are documented and owned.

## Test evidence format

Each test artifact links:

- implementation commit;
- target Windows build/hash or North build;
- test binary/source hash;
- environment manifest;
- pass/fail result;
- normalized trace hash;
- known deviations.

A result without environment and version data is diagnostic information, not compatibility evidence.
