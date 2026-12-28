# NT-EX-OB-MM-FAST-0003 — Clean-room behavioral spec (Batch 27: 5/6 0x7f(8) MM stack frames)

Primary evidence class: `decompiler-derived` (behavioral extraction from Win11 26H2 `10.0.26100.9457` `ntoskrnl.exe`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`, zero DVRT imm64 constants).

## Functions

### `sub_1402408f0` (`0x2408f0`) — Dual-mode push-lock or IRQL-raising bit-31 spinlock acquire
- Inputs: `(lock: u64, is_spin: u32, state_out: u64) -> void`.
- Stores `lock` into `*(u64*)(state_out + 8)`.
- If `is_spin == 0`:
  - Decrements `*(u16*)(gs:[0x188] + 0x1E6)` (`SpecialApcDisable` / critical region).
  - Acquires AutoBoost entry via `sub_140219a30(lock, 0)`.
  - Atomically sets bit 0 of `*(u64*)lock`. If already set, calls `sub_140219490(lock, entry, lock)`.
  - If `entry != 0`, stores `1u8` to `*(u8*)(entry + 0x0A)`.
- If `is_spin != 0`:
  - Saves `old_irql = read_cr8()`, writes `cr8 = 2` (tracing via `0x4F50EC(old_irql, 2)` if `*(u32*)(base + 0xFC6D60) != 0`).
  - If `(*(u8*)(base + 0xFC6B46) & 0x21) != 0 && *(u32*)(base + 0xF0D498) == 0`, calls `0x23FB40(lock, old_irql)`.
  - Otherwise acquires bit 31 of `*(u32*)lock` (calling `0x23FA70(lock, old_irql)` if contended), then spins until `(val & 0xBFFF_FFFF) == 0x8000_0000`, setting wait bit `0x4000_0000` and backing off via `0xFC52AC` / `0xFC6AF8 & 0x40` / `0x22B560` / `0x22B530` / `pause`.
  - Stores `old_irql as u64` to `*(u64*)(state_out + 0x10)`.
- Stack frame impact: `-128 B` on `5/6` `v57_opt17` `0x7f(8)` stacks.

### `sub_140293910` (`0x293910`) — Raise to DISPATCH_LEVEL and acquire sharded shared lock
- Inputs: `(ctx: u64) -> u8`.
- Reads `mode = *(u32*)(ctx + 0xB8) & 0xF`.
- If `mode >= 6`, raises `cr8` to `2` (tracing if `0xFC6D60 != 0`) and returns `old_irql`.
- Computes `slot = (gs:[0x1A4] >> 1) & 3`.
- Selects base lock table `tbl = *(u64*)(base + 0xE38880)` if `mode == 1`, else `ctx + 0xC0`; sets `lock = tbl + (slot << 6)`.
- Raises `cr8` to `2` (tracing if `0xFC6D60 != 0`).
- If `(*(u8*)(base + 0xFC6B46) & 0x21) != 0 && *(u32*)(base + 0xF0D498) == 0`, calls `0x293A40(lock, old_irql)`.
- Otherwise increments non-negative shared counter `*(u32*)lock` via CAS; if bit 31 is set, calls `0x2D8850(lock, old_irql)`.
- If `syspte = *(u64*)(gs:[0x20] + 0x8838)` is non-null, writes `*(u32*)(syspte + 0x144) = slot`.
- Returns `old_irql`.
- Stack frame impact: `-64 B` on `5/6` `v57_opt17` `0x7f(8)` stacks.

### `sub_14027aaa0` (`0x27aaa0`) — Object dereference with tag and double-free checks
- Inputs: `(obj: u64, tag: u32) -> void`.
- If `*(u32*)(base + 0xFC5010) != 0`, calls `0x21A1E4(obj - 0x30, 0, 1, tag)`.
- Atomically subtracts `1` from `*(i64*)(obj - 0x30)`. If updated count `> 0`, returns.
- Reads `handle_cnt = *(u64*)(obj - 0x28)`. If non-zero, decodes object type pointer via `(u8)((obj - 0x30) >> 8) ^ *(u8*)(obj - 0x18) ^ *(u8*)(base + 0xFC6E8C)` into table `base + 0xFC7840` and calls `KeBugCheckEx(0x18, type_ptr, obj, 3, handle_cnt)`.
- If updated count `< 0`, calls `KeBugCheckEx(0x18, 0, obj, 4, new_cnt)`.
- Calls deferred/final delete helper `0x3AAAB8(obj - 0x30)`.
- Stack frame impact: `-96 B` on `v57_opt17` DUMP 1.

### `sub_1404370b4` (`0x4370b4`) — `EX_FAST_REF` cached object acquire with refill (`'MmSc'`)
- Inputs: `(obj: u64) -> u64`.
- Decrements low 4-bit reference cache count in `*(u64*)(obj + 0x40)` via CAS if non-zero.
- Separates `ptr = old & !0xF` and `cnt = old & 0xF`.
- If `cnt > 1`, traces via `0x219F80(ptr - 0x30, 1, 0x63536D4D)` and returns `ptr`.
- If `cnt == 1`, adds `0xF` to `*(i64*)(ptr - 0x30)` (bugcheck `0x18` subcode `0x10` if old `<= 0`), tries to replenish the low 4-bit cache count at `obj + 0x40` (undoing `-0xF` on conflict), traces via `0x219F80`, and returns `ptr`.
- If `cnt == 0` (or `ptr == 0`), acquires lock at `obj + 0x48` via `0x3068F0`, reads `ptr = *(u64*)(obj + 0x40) & !0xF`, calls `ObfReferenceObjectWithTag(ptr, 0x63536D4D)` if non-null, releases via `0x3CA5C0(obj + 0x48, old_lock)`, and returns `ptr`.
- Stack frame impact: `-112 B` on `v57_opt17` DUMP 1.

## Verification
- Pure helpers tested via `blood test` (`ob_type_cookie_index_b27`, `fast_ref_can_refill_b27`, `shared_lock_next_b27`).
- No DVRT-patched imm64 values used.
