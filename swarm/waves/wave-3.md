# Wave 3 - 2026-12-08

Rolling retry + expansion batch launched after wave 2 integration.

## Launched

Retries of wave-2 items that failed on disk exhaustion:
- malformed PE tests, file object lifetime tests, paging property tests,
  access-check matrix tests, ALPC envelope spec, section view lifetime tests,
  syscall classification.

New items:
- executive sync wait-list stress (north-core)
- namespace parsing tests (north-core)
- north-core microbenchmark
- north-mm microbenchmark
- SSDT entry spec (NT-KE-0110)
- virtual memory state-machine tests (north-mm)
- suspend/resume semantics tests (north-ps)
- registry tree stress tests (north-cm)
- LPC connection lifecycle tests (north-core)

## Failed: provider concurrency limit (429)

- Namespace parsing tests
- Retry section view lifetime tests
- Address-space model tests
- SSDT entry spec
- Registry tree stress tests
- Virtual memory state-machine tests
- Suspend/resume semantics tests

All fail before any work starts, with
`429 Concurrent requests limit exceeded for model 'subq-savant-1.4'`.
No code or spec was produced for them. Retry only when running agents
complete and free concurrency slots.

Cause: `429 Concurrent requests limit exceeded for model 'subq-savant-1.4'`
when the batch exceeded the provider's concurrent request cap.

Action: hold for the next wave. Do not relaunch while the cap is saturated;
retry when running agents complete. No code was produced for these items.
