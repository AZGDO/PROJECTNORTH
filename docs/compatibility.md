# Compatibility definition and evidence model

"1:1 Windows kernel parity" is not a useful claim unless decomposed. PROJECTNORTH defines parity as a matrix of target-versioned externally visible behaviors, each backed by implementation and tests.

## Scope levels

| Level | Name | Meaning |
|---|---|---|
| L0 | Bootable kernel nucleus | CPU, memory, interrupts, scheduler, synchronization, bugcheck, serial debug |
| L1 | NT executive core | Ob/Ex/Ps/Mm/Se basics, syscall dispatch, object handles, processes, memory |
| L2 | Driver-capable kernel | Io/PnP/Power, driver object model, IRPs, boot-critical driver surfaces |
| L3 | Windows system-process boot | enough functionality for unmodified target `smss.exe` and dependent processes |
| L4 | Component parity | an entire manager passes the definition in `AGENTS.md` |
| L5 | Target kernel parity | every in-scope component for a named build/config passes simultaneously |

The repository's live level is determined by the machine-readable matrix in `analysis/compatibility-matrix.toml`; see `docs/kernel-status.md` for the current coordination snapshot. As of the 2026-12-06 snapshot it is in a partial L0 / early L1 transition rather than below L0, but no component satisfies the parity definition.

## Functional surface inventory

### Syscalls

The initial inventory is the x64 NT table, not win32k. Current external counts from j00ru's table are 489 NT entries for Server 2025 / Windows 11 25H2. Syscalls must be classified by owning manager and test state.

Each syscall record contains:

```toml
id = "NT-SYSCALL-NtCreateFile"
name = "NtCreateFile"
owner = "io"
target_versions = ["win11-24h2", "server-2025"]
status = "missing"
parameter_count = 11
evidence = []
spec = ""
implementation = ""
tests = []
quirks = []
notes = ""
```

### Kernel exports

Exports are inventoried per binary (`ntoskrnl.exe`, `hal.dll`, others where needed), with ordinal/name/forwarder/version status. Documentation status is one of:

- `documented-wdk`
- `documented-other-microsoft`
- `undocumented-researched`
- `unknown`

An export can be required even if undocumented because binary drivers may import it.

### Object types and manager contracts

Object types are tracked separately because system calls and exports are only part of behavior. Records include creation, namespace, security, lifetime, waitability, callbacks, and observable ordering.

### Driver contracts

Driver-visible behavior includes structures, callbacks, IRQL, memory ownership, completion order, cancellation, unloading, verifier behavior, PnP/Power state machines, and failure injection.

## Matrix states

| State | Meaning |
|---|---|
| `missing` | no implementation |
| `specified` | behavior spec written, not implemented |
| `partial` | implementation exists but known gaps remain |
| `implemented` | implementation believed complete, tests incomplete |
| `black-box-pass` | controlled Windows comparison passes for defined cases |
| `driver-pass` | selected driver compatibility suite passes |
| `parity-claimed` | all component criteria in `AGENTS.md` are met |
| `versioned-out` | intentionally not in the selected target scope |
| `not-applicable` | internal/nonexistent in target or superseded |

No state may advance without linked evidence.

## Behavioral specification format

Specifications must be behavior-first. Recommended template:

```markdown
# NT-<AREA>-<NNNN>: <name>

## Status
target versions / evidence class / confidence / implementation state

## Inputs and ABI
types, widths, alignment, access mode, valid ranges, ownership

## Preconditions
IRQL, object state, privileges, synchronization, previous mode

## Validation order
numbered ordered checks, including exact NTSTATUS result

## State transitions
object lifetime, wait/signaling, reference ownership, side effects

## Concurrency and ordering
races, callbacks, memory visibility, cancellation, close/reuse

## Security checks
access masks, privileges, impersonation, auditing, integrity/capability behavior

## Error paths
every externally distinguishable failure mode

## Quirks and version deltas
evidence-linked quirks, exact builds

## Tests
unit, differential, stress, driver, negative cases
```

## Differential testing strategy

### Controlled Windows baseline

For each probe:

1. run on exact Windows target in QEMU or controlled hardware;
2. capture inputs, outputs, NTSTATUS, object state, side effects, and ordering;
3. repeat with systematic mutations;
4. store normalized traces with nondeterministic fields explicitly masked.

### PROJECTNORTH comparison

Run the same probe binary/driver under North when possible. If direct execution is not yet possible, implement host-level semantic simulations only as preliminary evidence; they cannot establish binary compatibility.

### Mutation classes

- null, invalid, aligned, unaligned, kernel-space, page-boundary, guard-page pointers;
- zero, maximum, overflow-adjacent lengths;
- closed, reused, duplicated, wrong-type, insufficient-access handles;
- malformed unicode strings, embedded NULs, case normalization, namespace traversal;
- conflicting object attributes/access masks/share modes;
- concurrent close/open/delete/write/signal/cancel operations;
- low-memory/quota pressure and allocation failure;
- interrupt/cancellation/APC interleavings.

## Compatibility risk grading

| Grade | Meaning | Examples |
|---|---|---|
| A | contractual/documented and heavily used | NtCreateFile, IRP completion, object handles, access checks |
| B | undocumented but driver-visible | internal exports imported by boot drivers |
| C | observable mostly in edge cases | exact validation ordering, rare object lifecycle races |
| D | implementation detail | private structure layout invisible to supported consumers |

Implementation priority is not strictly A→D because boot dependencies dominate early phases.

## Bug compatibility

A behavior is a compatibility quirk when it is externally visible, not officially contractual, and required by real software. Quirks are accepted only if:

1. evidence links the exact target version;
2. a differential test demonstrates it;
3. security impact is analyzed;
4. implementation is isolated behind a versioned behavior switch or clearly documented path;
5. the quirk is not confused with an invariant.

## Initial component matrix

This table is the original scope seed, retained to explain the decomposition. It is not the live status view; the machine-readable matrix and `docs/kernel-status.md` carry current states.

| Component | Scope | State | Notes |
|---|---|---|---|
| Boot handoff | UEFI/memory/config/kernel entry | missing | can reuse chily boot parsing experience |
| x64 CPU nucleus | GDT/IDT/TSS/syscall/interrupts | missing | first implementation milestone |
| HAL | APIC/MSI/ACPI/timers/DMA/SMP | missing | split internal HAL vs exported HAL ABI |
| Ke/Ki | IRQL/dispatcher/scheduler/DPC/APC | missing | concurrency-critical |
| Ex | executive/pool/work/RTL | missing | broad driver-facing surface |
| Ob | objects/namespace/handles/lifetime | missing | core dependency |
| Mm | physical/virtual memory/sections | missing | core dependency |
| Ps | processes/threads/jobs/notifications | missing | depends on Ob/Mm/Ke |
| Se | tokens/ACL/privileges/audit | missing | security-critical |
| Io | drivers/devices/IRPs/files/completion | missing | huge driver compatibility surface |
| PnP | device tree/enumeration/resources | missing | requires ACPI and driver model |
| Power | system/device power states | missing | boot can initially use fixed power profile |
| Cm | registry/hives/callbacks | missing | chily has read-only regf foundation |
| Cc | cache manager | missing | needed by real file IO |
| ALPC | ports/messages/completion | missing | required for system-process communication |
| ETW/WMI | tracing/providers | missing | needed for diagnostics and drivers |
| KTM/CLFS | transactions/logs | missing | later but not optional for parity |
| Dbgk/Kd | debugging/exception infrastructure | missing | partial early debugging support required |
| WHEA | hardware error architecture | missing | later |
| Driver Verifier | validation/fault injection | missing | implement strict internal analog early |

## What counts as proof

Proof strength is ordered as follows, strongest first:

1. unmodified Windows binary/driver compatibility plus differential behavior tests;
2. differential syscall/driver black-box traces for success, failure, and races;
3. official Microsoft documentation plus implementation review and tests;
4. independent research corroborated by black-box tests;
5. decompiler-derived facts corroborated by black-box tests;
6. inference (never enough for parity).

A compatibility claim is only as strong as its weakest required dependency.
