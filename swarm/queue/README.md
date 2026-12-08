# Queue readme

One TOML file per work item, named `WI-NNNN.toml`. See `../schema.md`.

The first wave is seeded with items that need no user decision and no QEMU:
host-testable subsystems, spec writing, probe conversion, and benchmark
harnessing. QEMU-dependent items are marked `qemu:` in acceptance and stay
blocked on hosts without `qemu-system-x86_64`.

Items are created by the orchestrator as the inventory grows; the queue may
hold hundreds of items. Priority runs lowest-first within an area, but
dependency order always wins.
