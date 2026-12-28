# NT-KE-CM-EX-FAST-0001 — Clean-Room Pure-Blood Batch-22 Specification (AutoBoost AB Entries, CM Paged Cell Lookup, Exclusive SpinLock at DPC, Shadow PTE Read)

- **Primary evidence class:** `decompiler-derived` / `target-binary-fact` (Win11 26H2 `10.0.26100.9457`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`)
- **Clean-room status:** Behavior-only specification derived from full `.pdata` chunk inspection (zero decompiler pseudocode copied).
- **Purpose:** Replace five high-frequency `f_*` targets (`0x219a30`: 1,239 IR refs, `0x34abd0`: 959 refs, `0x85d250`: 344 refs, `ExAcquireSpinLockExclusiveAtDpcLevel`: 277 refs, `0x2995c0`: 246 refs = `3,065` call sites).

## Behavioral Contracts (`10.0.26100.9457`)

### Shared Helper: `ab_clear_boost_and_sti`
- Reads `kprcb = gs:[0x20]`, then `pending = *(u64*)(kprcb + 0x8EB8)`.
- If `pending != 0`: atomically clears bit `21` (`0x20_0000u32`) of `*(u32*)pending` via a `cmpxchg32` loop; if the previous value had bit `21` set, invokes `nt_base + 0x0027_9DD0()`.
- Re-enables maskable interrupts (`sti`).

### `NT-KE-0029`: AutoBoost Entry Acquire (`0x219a30`)
- Inputs: `lock: u64`, `entry_hint: u64`. Returns: `u64` (AB entry pointer or `0`).
- Reads `thread = gs:[0x188]`; initializes `local_flag: u32 = 0`.
- Masked lock key is `lock & 0x7FFF_FFFF_FFFF_FFFCu64`.
- **Hint path (`entry_hint != 0`):**
  - If `*(u8*)(entry_hint + 9) == 0`, jump directly to epilogue.
  - Otherwise disable interrupts (`cli`), invoke `nt_base + 0x0027_8ED0(entry_hint, thread, lock, 0, &local_flag)` (which re-enables interrupts on return), write `*(u64*)entry_hint = masked_lock`, and jump to epilogue.
- **Allocation path (`entry_hint == 0`):**
  - Disable interrupts (`cli`); read `tbl = *(u64*)(thread + 0x470)`.
  - Check `avail = *(u16*)(tbl + 8)`. If `0`, check `*(u16*)(tbl + 10)`; if nonzero, atomically exchange `*(u16*)(tbl + 10)` with `0` and use the exchanged mask (signed-extended to 32 bits).
  - If a nonzero mask is obtained: select lowest set bit `slot_idx`, compute `new_avail = (mask & 0xFF) & ~(1 << slot_idx)`, store `u16` at `tbl + 8`, run `ab_clear_boost_and_sti`, set `entry = tbl + 0x10 + slot_idx * 0x58`, store `*(u64*)entry = masked_lock`, and return `entry` (skipping trace check).
  - If no slot is available: if bit `16` (`0x1_0000`) of `*(u32*)(thread + 0x78)` is clear, atomically OR `0x1_0000`; run `ab_clear_boost_and_sti`; if `(*(u32*)(nt_base + 0x00FC_6B54) & 0x1000) != 0`, invoke `nt_base + 0x0021_A304(thread, lock)`; proceed to epilogue with `entry = 0`.
- **Epilogue:** if `local_flag != 0`, invoke `nt_base + 0x0021_A3B0(thread, lock, 0)`; return `entry`.

### `NT-KE-0030`: AutoBoost Entry Release (`0x34abd0`)
- Inputs: `lock: u64`. Returns: none (`void`).
- Reads `thread = gs:[0x188]`, disables interrupts (`cli`), reads `tbl = *(u64*)(thread + 0x470)`, computes `target = lock & 0x7FFF_FFFF_FFFF_FFFCu64`.
- Iterates `i = 0 .. *(u8*)(tbl + 0x0C)`:
  - `entry = tbl + i * 0x58`, `val = *(u64*)(entry + 0x10)`.
  - On first match where `(val & 0x7FFF_FFFF_FFFF_FFFC) == target`, `*(u8*)(entry + 0x1A) != 0`, and `(val & 1) == 0`:
    - Stores `*(u8*)(entry + 0x1A) = 0`.
    - Calls `nt_base + 0x0027_8ED0(entry + 0x10, thread, lock, 1, 0)` and returns.
- If no matching entry is found:
  - If bit `16` (`0x1_0000`) of `*(u32*)(thread + 0x78)` is clear: calls `KeBugCheckEx(0x162, thread, lock, 0, 0)`.
  - Otherwise runs `ab_clear_boost_and_sti` and returns.

### `NT-CM-0103`: Paged Hive Cell Lookup & Record (`0x85d250`)
- Inputs: `hive: u64`, `cell: u32`, `cell_ref_out: u64`. Returns: `u64` (cell payload pointer or `0`).
- If `cell == 0xFFFF_FFFFu32`, calls `KeBugCheckEx(0x51, 0x32, 1, hive, 0xFFFF_FFFFu64)`.
- If `*(u8*)(nt_base + 0x00FD_9A67) == 1`, returns `0`.
- Splits `cell`: `storage_type = cell >> 31`, `dir_idx = (cell >> 21) & 0x3FF`, `tbl_idx = (cell >> 12) & 0x1FF`, `off = cell & 0xFFF`.
- Loads `dir = *(u64*)(hive + storage_type * 0x278 + 0x120)`, `tbl = *(u64*)(dir + dir_idx * 8)`, `entry = tbl + tbl_idx * 24`.
- Calls `blk_base = nt_base + 0x0085_D310(tbl_idx * 3, entry, cell_ref_out + 4)` (which calls `0xBC7770` and adds `*(u64*)entry`).
- Stores `*(u32*)cell_ref_out = cell` and returns `blk_base + off + 4`.

### `NT-EX-0040`: `ExAcquireSpinLockExclusiveAtDpcLevel` (`0x301a90`)
- Inputs: `lock: *mut u32`. Returns: none (`void`).
- If `(*(u8*)(nt_base + 0x00FC_6B46) & 0x21) != 0` and `*(u32*)(nt_base + 0x00F0_D498) == 0`: calls `nt_base + 0x0023_FB40(lock, 0xFF)` and returns.
- Atomically sets bit `31` (`0x8000_0000u32`) of `*lock`. If already set, calls `spin_count = nt_base + 0x0023_FA70(lock, 0xFF)`.
- While `(*lock & ~0x4000_0000u32) != 0x8000_0000u32`:
  - If bit `30` (`0x4000_0000u32`) is clear, atomically ORs `0x4000_0000u32` into `*lock`.
  - Increments `spin_count`.
  - If `(spin_count & *(u32*)(nt_base + 0x00FC_52AC)) == 0`, `(*(u32*)(nt_base + 0x00FC_6AF8) & 0x40) != 0`, and `nt_base + 0x0022_B560() != 0`: calls `nt_base + 0x0022_B530(spin_count)` and re-reads `*lock` immediately (without `pause`).
  - Otherwise executes `pause` and re-reads `*lock`.

### `NT-MM-0050`: Shadow PTE Accessed/Dirty Merge (`0x2995c0`)
- Inputs: `pte_ptr: u64`. Returns: `u64` (effective PTE value).
- Pure leaf (zero calls). Reads `pte = *(u64*)pte_ptr`.
- If `pte_ptr` is within `[0xFFFF_F6FB_7DBE_D000, 0xFFFF_F6FB_7DBE_D7F8]`, `(pte & 1) != 0`, and `((pte & 0x42) == 0 || (pte & 0x20) == 0)`:
  - If `(*(u64*)(nt_base + 0x00FC_6AC8) & 0x60_0000) != 0`:
    - Reads `thread = gs:[0x188]`, `proc = *(u64*)(thread + 0xB8)`.
    - If `*(u8*)(proc + 0x160) != 1`:
      - Reads `shadow = *(u64*)(proc + 0x508)`.
      - If `shadow != 0`: reads `sval = *(u64*)(shadow + ((pte_ptr >> 3) & 0x1FF) * 8)`.
      - Sets bit `0x20` on `pte` if set in `sval`; sets bits `0x42` on `pte` if either bit `0x42` is set in `sval`.
- Returns `pte`.

## Open Verification
- Add `hal_flex_cli`, `hal_flex_sti`, `hal_flex_pause`, `hal_flex_call_va4_out_u32` to `_NATIVE_INLINE_DEFS` and expose them alongside existing `hal_flex_cmpxchg_u32` and `hal_flex_xchg_u16` in `exports.blood`.
- Verify unit tests with `blood test north_ntos_fast`, compile `pn_fast411`, link, and validate on Win11 26H2 KVM after `v55_opt15`.
