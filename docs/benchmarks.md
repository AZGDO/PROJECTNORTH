# Benchmarks

Inventory of measurement code in the repository. Methodology and claim rules
live in [performance.md](performance.md); this file lists what exists and how to
run it. Every entry is a host microbenchmark with **no Windows baseline**, so
none supports a speedup claim.

## north-core primitives

`crates/north-core/benches/primitives.rs` (`cargo bench -p north-core`)

| Primitive | What is timed |
|---|---|
| object create+close | `ObjectTable::create` plus final `dereference` |
| handle resolve | `HandleTable::resolve` on a live handle |
| dispatcher wait enqueue | queueing a waiter on an unsignaled notification event |
| namespace lookup | `ObjectDirectory::lookup` in a populated directory |
| syscall dispatch | `SystemServiceTable` number lookup to handler call |

The harness is std-only (`harness = false`), warms up three batches, then
measures 100 batches of 128 operations. Output is ns/op with min, median, p90,
p99 and max, and ends with an explicit no-claim line. Numbers are host-specific
and not comparable across machines.

## north-mm primitives

`crates/north-mm/benches/` (`cargo bench -p north-mm`)

Measured once the corresponding bench item lands: pool allocate/free,
address-space reserve/commit/release, page-table map/unmap/translate, and frame
alloc/free. Same harness shape and no-claim labeling as north-core.

## QEMU-domain timing

Boot-proof timestamps come from serial markers in `scripts/run_boot_proof.py`.
QEMU timing is emulation-domain: it validates ordering and progress, never
speed.

## Adding a benchmark

1. Keep the primitive whole (setup outside the timed region, teardown outside).
2. Print a distribution, not just a mean.
3. End output with a no-claim line unless a Windows baseline was measured on the
   same configuration.
4. Link the benchmark from the relevant spec so `swarm.py` can dispatch
   verification.
