# NT-MM-0001 independent verification

- Spec: `analysis/specs/NT-MM-0001.toml` (state `specified`, evidence class `inference`, confidence `medium`)
- Implementation under test: `crates/north-mm/src/lib.rs` (`memory_map_stats`, `BitmapFrameAllocator`)
- Verified commit: `1b5bf212ad1c4c346767d10f0ee2537bcf250c34` (branch `t3/b332c039`, worktree clean at verification time)
- Date: 2026-12-08
- Host: Windows 11 (10.0.26300) x64, rustc stable, `cargo test -p north-mm`
- Verdict summary: 6 of 6 stated requirements hold. No deviations from the stated requirements.
  Two observations about behavior outside the stated requirements are recorded under "Observations".

## Commands run

| Command | Result |
|---|---|
| `cargo test -p north-mm` | `test result: ok. 40 passed; 0 failed; 0 ignored`; doc-tests 0; exit code 0 |
| `python scripts/validate_repo.py` | `repository policy, spec, and compatibility-matrix validation passed`; exit code 0 |

Note: in PowerShell, cargo's stderr progress lines are surfaced as `NativeCommandError`
by the wrapper, so the first invocation *appeared* to fail while every test passed. Re-running
with stderr dropped and checking `$LASTEXITCODE` gave `CARGO_EXIT=0`. This is a shell quirk,
not a test failure.

Additional evidence beyond the crate's own tests: a throwaway probe crate outside the
repository (`E:\Temp\nt-mm-probe`) linked `north-mm` by path and exercised edge cases the
unit tests do not cover. It does not modify implementation code.

## Requirement-by-requirement verdict

### R1. Only inward-aligned usable frames become allocatable - HOLDS

- `usable_range` (`crates/north-mm/src/lib.rs:63`) keeps only descriptors with
  `BootMemoryKind::Usable`, computes `end = physical_start + page_count * PAGE_SIZE`,
  then `start = align_up(physical_start, PAGE_SIZE)` and `end = align_down(end, PAGE_SIZE)`,
  returning `None` unless `end > start`. Both bounds are thus aligned inward.
- `memory_map_stats` (`:100`) and `from_memory_map` (`:134`) only consume `usable_range`
  output; the usable bitplane is set exclusively by `mark_usable_range` (`:272`) from those
  ranges. Everything outside stays zero (unusable).
- Probe `[inward]`: descriptor `0x1800, 3 pages` yields `lowest=2`, `highest_exclusive=4`,
  `frames=2`, i.e. `0x2000..0x4000` only.
- Tests: `stats_ignore_nonusable_and_unusable_fragments` (`:321`), which includes a
  `0x0800` one-page usable descriptor whose frame is not counted; `alignment_helpers_reject_overflow` (`:312`).

### R2. Reserved, MMIO, firmware, loader, kernel-image, bad-memory, and holes remain allocated/reserved - HOLDS

- `usable_range` rejects every kind except `Usable`. `BootMemoryKind`
  (`crates/north-hal-x64/src/lib.rs:112`) enumerates `Usable, Reserved, AcpiReclaim,
  AcpiNvs, Mmio, KernelImage, BootServices, LoaderData, Bad`; all non-`Usable` variants
  are excluded uniformly.
- The allocator spans `lowest_frame..highest_exclusive_frame`; holes between usable ranges
  have their usable bit clear, so `range_is_free` (`:257`) never selects them.
- Probe `[kinds]`: with usable frames at `0x1000` and `0x6000` separated by Mmio, LoaderData,
  KernelImage, Bad descriptors, `free_frames = 2`, the two usable frames allocate, the third
  allocation returns `Err(OutOfMemory)`, and `free(0x2000)` returns `Err(NotAllocated)`.
- Tests: `stats_ignore_nonusable_and_unusable_fragments` (`:321`) asserts a Reserved
  descriptor is not counted; `allocator_respects_holes_and_free_lifecycle` (`:335`)
  asserts a hole is never allocated (`free(0x5000, 1)` is an error) while usable frames
  are; `is_free(0x5000)` is false.

### R3. Overlapping usable ranges are counted once - HOLDS

- `unique_bytes_before` (`:74`) recursively subtracts the union of all prior usable ranges
  from the current range, and `memory_map_stats` adds each descriptor's unique bytes only.
  `mark_usable_range` (`:272`) additionally counts only bits transitioning 0 to 1, so
  `free_frames` is the size of the usable union even if descriptors overlapped.
- Tests: `overlapping_usable_ranges_are_counted_once` (`:362`) asserts `usable_frames = 6`
  for two 4-page ranges overlapping by 2 pages, and `free_frames = 6`.
- Probe `[triple-overlap]`: three ranges with union of 15 frames (0..10, 5..15, 0..15)
  yields `usable_frames = 15` and allocator `free_frames = 15`.

### R4. Allocation returns contiguous frame ranges with power-of-two physical frame alignment - HOLDS

- `allocate` (`:184`) rejects `frames == 0`, `frames > frame_count` (`InvalidRange`) and
  non-power-of-two `align_frames` (`InvalidAlignment`), scans for the first index where
  `global_frame % align_frames == 0` and `range_is_free` holds for `frames` consecutive
  frames, marks exactly that run, and returns `global_frame * PAGE_SIZE`.
- "Power-of-two physical frame alignment" is implemented as alignment of the *frame number*
  (`base_frame + index`), not of the byte address - these are equivalent because `PAGE_SIZE`
  is a power of two.
- Tests: `allocator_respects_holes_and_free_lifecycle` (`:335`) allocates 2 frames at
  `0x1000`, 2 at `0x3000`, and 3 frames with 4-frame alignment at `0x8000` (frame 8);
  `invalid_allocator_inputs_are_rejected` (`:374`) rejects `allocate(1, 3)`.
- Probe `[align]`: with `base_frame = 1`, `allocate(1, 2)` returns `0x2000` (frame 2), then
  `0x4000` (frame 4) - frame numbers are even.

### R5. Free accepts only exactly allocated in-range page-aligned frames - HOLDS

- `free` (`:211`) rejects `frames == 0`, `frames > frame_count`, or unaligned addresses
  (`InvalidRange`); rejects frames below `base_frame` or ranges past the end (`InvalidRange`);
  and rejects any range whose allocation bits are not all set (`NotAllocated`).
  `clear_range` (`:285`) clears only bits that were set and `free_frames` grows by exactly
  the number cleared.
- Tests: `allocator_respects_holes_and_free_lifecycle` (`:335`) verifies freeing an
  unallocated hole (`0x5000`) and usable-but-unallocated frame (`0x7000`) fail, a second
  free of the same range fails, and `free_frames` returns to 3. `invalid_allocator_inputs_are_rejected`
  (`:374`) verifies `free(0x1001, 1)` is `InvalidRange`.
- Probe `[partial-free]`: freeing half of a 4-frame allocation succeeds, freeing the other
  half succeeds, and freeing the whole range again returns `Err(NotAllocated)`.

### R6. Allocation failure does not mutate allocator state - HOLDS

- Every failure path in `allocate` returns before `mark_range`/`free_frames -= frames`;
  the only mutation is on the success path.
- Probe `[fail-state]`: `allocate(3, 1)` (`InvalidRange`) and `allocate(1, 3)`
  (`InvalidAlignment`) leave `free_frames` unchanged and `is_free(0x1000)` true.
- Probe `[align-fail]`: `allocate(1, 4)` with no aligned free candidate returns
  `Err(OutOfMemory)` and leaves `free_frames` unchanged.
- Tests: `invalid_allocator_inputs_are_rejected` (`:374`) covers the error returns;
  `allocator_respects_holes_and_free_lifecycle` (`:335`) shows the failed
  `allocate(2, 1)` is followed by a successful allocation of the same frames after free.

## Observations (outside the stated requirements, not deviations from them)

These are behaviors reviewed for completeness; the spec does not state them, so they are
not judged against it. Recorded so the spec owner can decide whether to add requirements.

1. **Nested Reserved descriptor inside a Usable descriptor is allocatable.** Because only
   `Usable` descriptors contribute bits and non-usable ones are ignored (rather than
   subtracted), a memory map with `Usable 0x1000..0x9000` and `Reserved 0x3000..0x5000`
   reports `usable_frames = 8` and allocates frames in `0x3000..0x5000`
   (`is_free(0x3000)` is true). In practice the boot path does not emit such maps:
   `reserve_physical_range` (`crates/north-boot/src/lib.rs:21472`) splits usable descriptors
   around reserved ranges, so descriptors are disjoint across kinds. A defensive
   subtraction would be an implementation enhancement, not a fix for a stated requirement.
2. **`free` accepts a superset spanning several separately allocated runs.** With 4 usable
   frames allocated as two 2-frame runs, `free(0x1000, 4)` succeeds and frees all 4 frames
   (probe `[superset-free]`). This is consistent with "exactly allocated in-range
   page-aligned frames" read per-frame; it does not track allocation extents.

## Uncertainty

- The spec's evidence class is `inference` and its own `uncertainty` section notes this is
  internal PROJECTNORTH behavior, not a claim about Microsoft memory-manager internals;
  large-memory scalability and benchmarking are not yet established. This verification
  covers only the six stated requirements on the host-testable crate, not boot-path
  integration in QEMU.
- The spec's `tests` field names `cargo test --workspace: north-mm unit tests`; I ran the
  scoped `cargo test -p north-mm` (40 tests), which covers the same north-mm tests.
- `target/debug` build artifacts were produced on `C:\` (2% free); the repository worktree
  itself is clean, and `target/` is not tracked.
