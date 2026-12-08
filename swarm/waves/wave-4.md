# Wave 4 - 2026-12-08

20 agents launched in parallel after the provider round-robin setup; 12
completed and were integrated, 3 failed on the provider concurrency cap, and
the remainder were stopped by an interrupt. Completed work is summarized in
`docs/progress.md`; this ledger records dispatch outcomes.

## Completed and integrated

- Registry tree stress tests (north-cm)
- Verify NT-MM-0001 frame allocator (evidence file, all 6 requirements hold)
- LPC connection lifecycle tests (north-core)
- SSDT entry spec (NT-KE-0110)
- Suspend/resume semantics tests (north-ps)
- Context ABI layout tests (north-hal-x64)
- Section view lifetime tests (north-mm/north-ps)
- Port request/reply correlation tests (north-core)
- Dispatcher state-machine tests (north-core)
- Syscall classification matrix (north-abi)
- Image relocation edge tests (north-ps)
- Process image mapping tests (north-ps)

## Completed, integrated later

- File lifetime tests (north-core): committed separately after the wave.

## Failed: provider concurrency limit (429)

- IO output-buffer error tests
- Token access semantics tests

## Stopped by interrupt

Address-space model tests and the remaining running items; they stay in the
queue for a later wave.
