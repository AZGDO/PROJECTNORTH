# NT-EX-ETW-FAST-0001 — Clean-Room Pure-Blood Batch-23 Specification (PushLock Wake, Exclusive SpinLock Acquire/Release, ETW Provider/Keyword Checks)

- **Primary evidence class:** `decompiler-derived` / `target-binary-fact` (Win11 26H2 `10.0.26100.9457`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`)
- **Clean-room status:** Behavior-only specification derived from full `.pdata` chunk inspection (zero decompiler pseudocode copied).
- **Purpose:** Replace `ExfTryToWakePushLock` (`0x27c9d0`: 589 IR refs), plus `0x3012a0` (443 refs), `0x300ed0` (428 refs), `0x434600` (366 refs), `0x329a50` (343 refs).

## Behavioral Contracts (`10.0.26100.9457`)

### `NT-EX-0041`: `ExfTryToWakePushLock` (`0x27c9d0`)
- Inputs: `push_lock: *mut u64`. Returns: none (`void`).
- Reads `old = *push_lock`. If `(old & 7) != 2` (must be waiting, unlocked, not waking), returns immediately.
- Attempts `cmpxchg64(push_lock, old, old + 4)` (set waking bit `4`). On failure, returns immediately.
- Loop (`cur = old + 4`):
  - If `(cur & 1) != 0` (re-locked): attempts `cmpxchg64(push_lock, cur, cur - 4)`; returns on success, else retries with returned value.
  - Let `head = cur & ~0xF`, `prev_wait = *(u64*)(head + 0x20)`.
  - If `prev_wait == 0`: walks forward through `*(u64*)(w + 0x18)` linking back-pointers `*(u64*)(next + 0x28) = w` until `*(u64*)(w + 0x20) != 0`; if `w != head`, caches `*(u64*)(head + 0x20) = prev_wait`.
  - Reads `flags = *(u32*)(prev_wait + 0x34)` and `last_ptr = prev_wait + 0x28`.
  - If `(flags & 1) != 0` (exclusive waiter) and `*(u64*)last_ptr != 0`:
    - Unlinks tail waiter (`*(u64*)(head + 0x20) = *(u64*)last_ptr`, `*(u64*)last_ptr = 0`), atomically clears bit `2` (`~4`) of `*push_lock`, and proceeds with `wake_all = false`.
  - Else: attempts `cmpxchg64(push_lock, cur, 0)`; retries loop on failure, else proceeds with `wake_all = true`.
- Wake phase:
  - Starts with `old_irql = 2u8`. If `*(u64*)last_ptr != 0`, raises IRQL to `2` (saving prior `cr8` and calling `nt_base + 0x004F_50EC(old_irql, 2)` if `*(u32*)(nt_base + 0x00FC_6D60) != 0`).
  - If `!wake_all` and `ab_slot = *(u64*)(prev_wait + 0x38)` is nonzero: touches `*(u64*)ab_slot`, computes `idx = *(u8*)(ab_slot + 8) & 0x3F`, loads `thread = *(u64*)(ab_slot - idx * 0x58 - 0x10)`, and calls `nt_base + 0x0022_2C30(thread, ab_slot, 0)`.
  - Walks `prev_wait` chain via `*(u64*)(prev_wait + 0x28)`: for each node, atomically clears bit `1` of `*(u32*)(node + 0x34)`; if bit was not set, calls `nt_base + 0x0025_B3E0(node, 0, 0)`.
  - If `old_irql != 2`, calls `nt_base + 0x004F_5088(cr8, old_irql)` when `*(u32*)(nt_base + 0x00FC_6D60) != 0`, then restores `cr8 = old_irql`.

### `NT-EX-0042`: Exclusive SpinLock Acquire (`0x3012a0`)
- Inputs: `lock: *mut u32`. Returns: `u8` (previous IRQL).
- Raises `cr8` to `2` (calling `nt_base + 0x004F_50EC(old_irql, 2)` if `*(u32*)(nt_base + 0x00FC_6D60) != 0`).
- Runs the exact same exclusive spin-lock acquisition loop as `NT-EX-0040`, passing `old_irql` (instead of `0xFF`) to debug/wait helpers `0x23FB40` / `0x23FA70`.
- Returns `old_irql`.

### `NT-EX-0043`: Exclusive SpinLock Release (`0x300ed0`)
- Inputs: `lock: *mut u32`, `old_irql: u8`. Returns: none (`void`).
- If `(*(u8*)(nt_base + 0x00FC_6B46) & 1) != 0` and `*(u32*)(nt_base + 0x00F0_D498) == 0`: calls `nt_base + 0x0033_3E14(lock, retaddr())`.
- Else stores `*(u32*)lock = 0`.
- If `old_irql != 0x11`: if `*(u32*)(nt_base + 0x00FC_6D60) != 0`, calls `nt_base + 0x004F_5088(cr8, old_irql)`; writes `cr8 = old_irql & 0xF`.

### `NT-ETW-0010`: Keyword Match Leaf (`0x434600`)
- Inputs: `reg: u64`, `keyword: u64`. Returns: `u8` (`1` or `0`).
- Pure leaf. If `keyword == 0`, returns `1`. Else returns `1` iff `(keyword & *(u64*)(reg + 0x10)) != 0` and `(keyword & *(u64*)(reg + 0x18)) == *(u64*)(reg + 0x18)`.

### `NT-ETW-0011`: Provider/Event Enable Check Leaf (`0x329a50`)
- Inputs: `provider: u64`, `event_desc: u64`. Returns: `u8` (`1` or `0`).
- Pure leaf. If `provider == 0`, returns `0`.
- Reads `level = *(u8*)(event_desc + 4)` and `keyword = *(u64*)(event_desc + 8)`.
- Checks registration `*(u64*)(provider + 0x20)`; if not matched and `*(u16*)(provider + 0x66) != 0`, checks `*(u64*)(provider + 0x28)`.
- Registration match: `*(u32*)(reg + 0x60) != 0`, `(level <= *(u8*)(reg + 0x64) || *(u8*)(reg + 0x64) == 0)`, and either `((*(u32*)(reg + 0x68) & 0x40) != 0 && keyword == 0)` or `((keyword & *(u64*)(reg + 0x70)) != 0 && (keyword & *(u64*)(reg + 0x78)) == *(u64*)(reg + 0x78))`.
