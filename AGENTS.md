# AGENTS.md

These rules are mandatory for every human contributor and AI agent working in PROJECTNORTH. They exist because compatibility, provenance, and measurement discipline are more important than speed of writing code.

## 1. North star

PROJECTNORTH is a clean-room Rust reimplementation of the Windows NT kernel. Every change must move at least one of these forward:

1. externally visible compatibility with the target Windows kernel;
2. a reproducible proof of compatibility;
3. measured performance on a defined benchmark;
4. security or reliability without a semantic regression.

Never optimize by deleting required semantics, skipping synchronization, weakening security checks, or narrowing behavior to the tests currently present.

## 2. Evidence classes

Every specification and implementation decision must carry exactly one primary evidence class:

| Class | Meaning | Examples | Implementation use |
|---|---|---|---|
| `official` | Public Microsoft documentation, WDK/SDK documentation, public headers, public debugging documentation | Microsoft Learn kernel-mode driver docs, documented NTSTATUS/IRQL contracts | Strongest source; still test version differences |
| `target-binary-fact` | Directly observable fact about the target binary layout or exports | export table, PE sections, syscall number inventory | May establish ABI facts; do not copy expressive content wholesale |
| `black-box` | Behavior observed by running unmodified Windows in a controlled test | syscall return paths, object lifetime tests, driver callback order | Primary source for undocumented behavior |
| `decompiler-derived` | Facts inferred while inspecting machine code or decompiler output | fast-decomp pseudocode, disassembly, public-symbol-assisted analysis | Must be rewritten into behavioral specifications before implementation |
| `independent-reference` | Public independent research or source such as ReactOS, Wine, Gecko/NTObjectManager writeups | ReactOS architecture, j00ru tables, Geoff Chappell catalog | Use as evidence pointers; never copy incompatible-license code |
| `inference` | Contributor inference or hypothesis | design theories, suspected invariants | Not sufficient for implementation unless marked experimental |

Store evidence references in `analysis/evidence/` or link them from spec files. Every behavioral spec uses stable IDs, for example `NT-OB-0001`, `NT-MM-0140`, `NT-IO-0220`.

## 3. Clean-room separation

Use the strictest practical interpretation of clean-room implementation:

1. **Analyst** may inspect Microsoft binaries, disassembly, decompiler output, symbols, traces, and black-box results.
2. **Analyst writes a specification** that describes behavior: inputs, outputs, state transitions, ordering, object ownership, error returns, edge cases, concurrency rules, and observability.
3. **Implementer** writes Rust from the specification, official documentation, and black-box test expectations.
4. **Verifier** compares implementation behavior to Windows and records deviations.

An agent that inspected decompiled implementation details must not write the corresponding Rust implementation in the same pass unless the output is limited to interface facts publicly exposed in headers or already documented behavior. When uncertain, stop and mark the item `needs-clean-room-review`.

### Absolutely prohibited

- leaked Microsoft source code or material derived from it;
- copying fast-decomp/Ghidra/IDA pseudocode into implementation files;
- copying ReactOS/Wine/ntoskrnl implementation code into this permissively licensed repository;
- committing Microsoft binaries, hives, symbols, drivers, or other copyrighted artifacts;
- circumventing driver signature enforcement, exploit mitigations, licensing checks, or security policy in the production kernel;
- fake benchmark results or benchmark-only special cases.

This is a project policy, not legal advice. Ambiguous licensing questions must be escalated before merging.

## 4. fast-decomp workflow

fast-decomp is an analysis accelerator. Use it as follows:

1. pin the exact fast-decomp commit and record it;
2. hash every input binary (`SHA-256`) and record build/version/source;
3. use `fast-decomp export` or `serve` for inventory and navigation;
4. annotate only in the local `.fdproj` evidence workspace;
5. convert observations into behavior-first specs with explicit uncertainty;
6. never paste pseudocode into specs except tiny fragments when legally reviewed and technically unavoidable; prefer prose, tables, state machines, and tests.

Treat all `likely` facts as unproven. Treat even `proven` decompiler facts as machine-code facts, not semantic truth: verify externally visible behavior with black-box tests.

## 5. Rust implementation rules

- Kernel code is `#![no_std]` and must not depend on a C runtime.
- Prefer safe Rust. Concentrate unavoidable `unsafe` in small audited modules with explicit invariants.
- No external dependency without justification in the commit/PR: maintenance, license, supply-chain risk, `no_std` support, and binary-size cost.
- ABI-facing structures must use exact layout (`#[repr(C)]` or documented manual layout), explicit integer types, static assertions, and endianness-correct serialization.
- Do not expose Rust-specific panics across ABI boundaries. Kernel panic policy must map to bugcheck semantics deliberately.
- Every synchronization primitive documents IRQL/type-level constraints, ownership, preemption interactions, and memory ordering.
- Performance-sensitive code must include a benchmark or a reason no benchmark is meaningful yet.
- Assembly must be isolated, minimal, commented for ABI semantics, and covered by tests where practical.

## 6. Compatibility rules

- Match contractual behavior exactly, including error statuses, validation order, object lifetime, handle access checks, alignment faults, IRQL constraints, and concurrency-visible ordering.
- Preserve load-bearing quirks only when they are required for compatibility and do not introduce a security vulnerability. Document each quirk as `QUIRK-<area>-<id>` with affected versions and test evidence.
- If behavior differs by Windows build, implement a target-version matrix rather than a global approximation.
- Do not implement undocumented internal structure layout unless a driver-visible or debugger-visible contract requires it.
- Merge only with an updated compatibility matrix entry: `implemented`, `partial`, `missing`, `blocked`, or `not-applicable`.

## 7. Testing rules

Minimum validation depends on the change:

| Change type | Required validation |
|---|---|
| spec-only | provenance review; links/hashes resolve; uncertainty explicit |
| pure Rust logic | unit tests and property tests where applicable |
| ABI layout | compile-time layout assertions plus fixture decode tests |
| scheduler/synchronization | deterministic unit tests, stress tests, Miri/loom-like model where feasible |
| syscall behavior | differential tests against Windows for success and error paths |
| object/security behavior | access matrix tests, lifetime tests, race tests |
| memory manager | model tests, page-fault trace comparisons, fuzzed malformed inputs |
| driver-facing behavior | test driver suite in QEMU; Microsoft baseline comparison |
| boot path | QEMU serial/log validation plus crash-free boot milestone |
| performance | before/after benchmark artifact with machine, compiler, input hash, variance, and methodology |

## 8. Performance rules

- Establish the Windows baseline first on the same machine, same VM topology, same input, and same measurement method.
- Publish median, p90/p99 where relevant, variance, iterations, and raw artifacts.
- A 100x result must be at least 100x after noise is accounted for and must preserve the complete semantic contract.
- Microbenchmarks may prove kernel primitive improvements but must not be marketed as whole-system speedups.
- No benchmark may skip validation that Windows performs, unless the skipped work is provably unobservable under the ABI contract.
- Optimizations must be general-purpose, not pattern matches for benchmark inputs.

## 9. Repository workflow

- Keep pull requests focused: spec, implementation, tests, and benchmark updates may be separate when reviewability improves.
- Update docs in the same change that alters behavior or evidence.
- Never commit local corpus binaries. `analysis/corpus/` is for local artifacts only and is gitignored.
- Machine-readable matrices are authoritative for implementation state; prose documents explain them.
- Use conventional, descriptive commits. Do not amend published history unless the user explicitly asks.
- All externally visible claims must link to reproducible evidence.

## 10. Definition of done for "1:1 parity"

A component may claim 1:1 functional parity only when all are true:

1. every documented export/syscall/contract in scope is implemented or explicitly versioned out;
2. every undocumented behavior required by the compatibility matrix has a behavioral spec and test;
3. success and error paths match the target build across the differential corpus;
4. object lifetime, security, IRQL, and concurrency behavior pass stress and interleaving tests;
5. representative Microsoft and third-party drivers/applications in the component's scope pass;
6. no unresolved `unknown` compatibility item remains in that component;
7. the claim names exact Windows build(s), architecture, configuration, and test commit.

Until then use precise words: `implemented`, `partially compatible`, `passes test X`, or `not yet measured`.

## 11. Definition of done for "100x faster"

A benchmark may claim 100x only when all are true:

1. the metric is one of the approved metrics in `docs/performance.md` or a reviewed addition;
2. the same binary workload and hardware/VM configuration ran on Windows and PROJECTNORTH;
3. the comparison is end-to-end for that primitive, not a fragment of the work;
4. correctness checks pass before and after measurement;
5. at least 30 iterations or a statistically justified alternative show the lower confidence bound is >= 100x;
6. raw logs, scripts, compiler flags, commit hashes, target build hashes, and environmental configuration are committed or linked;
7. the claim is phrased as that metric only, never as a generalized kernel speedup.

If evidence does not establish those conditions, say exactly what was measured and nothing stronger.
