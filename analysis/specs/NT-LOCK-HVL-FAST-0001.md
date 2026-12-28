# NT-LOCK-HVL-FAST-0001 — Clean-room behavioral spec (Hot lock, HVL spin-wait, triage-block helpers)

Target binary: `/tmp/flex-corpus/ntoskrnl.exe` — Windows 11 26H2 `10.0.26100.9457` (`ImageBase: 0x140000000`, `SHA-256: d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`).  
Primary evidence class: `decompiler-derived` (read-only machine-code inspection; clean-room behavioral prose, tables, and state machines only — no copied pseudocode or assembly dumps).  
DVRT source: `LoadConfig + 0xE0` -> section `36` (`.reloc`), offset `0x66dc`, version `1`, size `0xfe60`, audited via `scripts/flex_pe_link.py` (`parse_pe_dvrt_bytes`, `parse_pe_dvrt_imm_rvas`) plus full walk of DVRT `sym` `3`, `4`, `5`, `7`, and `>= 0x10000`.

## Summary Matrix

| RVA | Direct `E8` Callers | Section | Chunks / Total B | `argc` (`_NB_FAST_ARGC_GT4`?) | Return | Native Frame | Base `.reloc` | DVRT (`bytes` / `imm`) | `[entry_rsp]`? | `preserve_rax`? | LTCG Volatile Pres. |
|---|---:|---|---:|---|---|---|---|---|---|---|---|
| `0x219490` | `960` | `.text` | 1 / `742 B` | `3` (no) | `void` | `0xa8 B` (`7×push` + `sub rsp, 0x70`) | `0` | `1× sym=7` (`5 B` / `0`) | **No** | **No** | None observed (standard MS-x64 ABI) |
| `0x22b560` | `693` | `.text` | 1 / `104 B` | `0` (no) | `uint8_t` (`al`) | `0 B` (pure leaf) | `0` | `0` (`0 B` / `0`) | **No** | **No** | None observed (`668/693` immediately `test al, al`) |
| `0x285f3c` | `738` | `.text` | 1 / `129 B` | `2` (no) | `uint8_t` (`al`) | `0x48 B` (`push rdi` + `sub rsp, 0x40`) | `0` | `0` (`0 B` / `0`) | **No** | **No** | None observed (standard MS-x64 ABI) |

*(Note: direct `E8` counts include all executable sections of `10.0.26100.9457`; manifest counts were `916`, `660`, and `729` respectively. `0x219490` trailing `9 B` accounts for `742 B` vs. `733 B`.)*

---

## 1. `sub_140219490` (`0x219490`) — Contended Push-Lock Exclusive Acquire

### 1.1 `.pdata` & DVRT Audit
- Single chunk `0x219490..0x219776` (`742 B`), section `.text`, `unwind=0x05de98`, `flags=0`, `prolog=23`.
- **Base `.reloc`**: none (`0`).
- **DVRT**: `5` bytes (`0` `movabs` slots) — `0x2194bb`: `sym=7` (`orig=0x6c3a40`, zero-fill of `0x40`-byte stack wait block at `0x2194ba`).
- **Fixed `KUSER_SHARED_DATA` `movabs` constants** (NOT DVRT-patched):
  - `0xfffff7800000036a` (`u16`, active/online processor count > 1 check)
  - `0xfffff78000000297` (`u8`, `MONITORX`/`MWAITX` timed-wait capability flag)
  - `0xfffff780000002d6` (`u16`, spin-count divisor when `MWAITX` flag is `0`)

### 1.2 Signature & ABI
- `void sub_140219490(uint64_t *PushLock, void *AbEntry, void *AbObject)`
- `rcx`: `PushLock` (`EX_PUSH_LOCK*`; bit `0` = locked, bit `1` = waiters present, bit `2` = waking/optimizing, bit `3` = multiple-shared, bits `63..4` = wait-block pointer when bit `1` is set or shared count when bit `1` is clear).
- `rdx`: optional `AbEntry` (`KLOCK_ENTRY*` for AutoBoost; may be `NULL`).
- `r8`: `AbObject` (object pointer forwarded to `0x219a30` after wait wake).
- Return: `void`. `argc`: `3`. `preserve_rax`: **no**. Captures `[entry_rsp]`: **no**.
- **Stack frame**: `0xa8` bytes (`168 B`). Houses a **`0x40`-byte wait block at `[rbp - 0x40]`** which **must be 16-byte aligned** (pointer stored into bits `63..4` of `*PushLock`), plus a `u32` backoff state slot at `[rbp + 0x40]` (initialized to `0`).
- **LTCG note**: Sampled callers immediately inspect `AbEntry` in a callee-saved register (`test rbx/rdi/rbp/rsi/r12/r13/r15, ...; set [reg+0xa] = 1`). No caller relies on preserved volatile GPRs.

### 1.3 Globals, Callees, and Sync / Special CPU Ops
- **Globals**: `0xe68548` (`.data` BSS, `u32`, spin-wait limit / cycle budget).
- **Callees**:

| RVA | Export | Signature / Role |
|---|---|---|
| `0x6c3a40` | (internal, DVRT `sym=7`) | `memset(&wait_block, 0, 0x40)` |
| `0x279010` | (internal) | `(AbEntry)` — invoked if `AbEntry != NULL` and bit `63` of `*(u64*)AbEntry` is set during contention |
| `0x41dfc0` | (internal) | `(PushLock, cur_state)` — unblock/wake push lock if lock bit `0` cleared before wait-chain optimization |
| `0x217eb0` | `KeWaitForSingleObject` | `(&wait_block, 0x1c [WrPushLock], 0 [KernelMode], 0 [Alertable=FALSE], NULL)` (**5 args**) |
| `0x219a30` | (internal) | `(AbObject, AbEntry, 0) -> new_AbEntry` — re-acquires AutoBoost entry after wake |
| `0x217d60` | (internal) | `(AbEntry)` — marks `AbEntry` bit `1` / checks bit `63` / sets `+0x09 = 1` on failed CAS acquire |
| `0x211e20` | (internal) | `(&backoff_u32)` — adaptive spin/backoff delay (reads `0xfc6ac0`, `rdtsc`) |

- **Special CPU / sync ops**: `prefetchw`, `lock cmpxchg` (64-bit, ×3 sites), `lock btr` (32-bit, bit `1`), `rdtsc` (×2), **`monitorx`**, **`mwaitx`** (`ecx = 2`, `ebx = deadline - now`), `pause`, unsigned 32-bit `div`. Zero `gs:`, zero `cr8`, zero `cli`/`sti`, zero `int`.

### 1.4 Wait-Block Layout (64 bytes, **16-byte aligned**)
| Offset | Width | Field | Value before link |
|---:|---:|---|---|
| `+0x00` | `u16` | `Header.Type` | `0x0001` (set before spin/wait) |
| `+0x02` | `u8` | `Header.Size` | `0x06` |
| `+0x04` | `u32` | `Header.SignalState` | `0` |
| `+0x08` | `u64` | `WaitListHead.Flink` | `&wait_block + 0x08` |
| `+0x10` | `u64` | `WaitListHead.Blink` | `&wait_block + 0x08` |
| `+0x18` | `u64` | `Next` (toward tail) | `old & ~0xf` if `old & 2`, else `0` |
| `+0x20` | `u64` | `Last` (cached tail) | `0` if `old & 2`, else `&wait_block` |
| `+0x28` | `u64` | `Previous` (back toward head) | `0` |
| `+0x30` | `i32` | `ShareCount` | `-1` if `old & 2`; else `(old >> 4)` if non-zero, or `-2` if `0` |
| `+0x34` | `u32` | `Flags` | `3` (bit `1` = `0x02` spinning) |
| `+0x38` | `u64` | `AbEntry` | `AbEntry` |

### 1.5 State Machine & Behavior
1. Zero `0x40`-byte `wait_block` and `u32 backoff = 0`.
2. **Main retry loop**: `prefetchw [PushLock]`; read `old = *(u64*)PushLock`.
3. **Uncontended exclusive fast-acquire** (`(old & 0x01) == 0`):
   - Attempt `lock cmpxchg [PushLock], old + 1` (sets bit `0`).
   - On success: **return**.
   - On failure: if `AbEntry != NULL`, call `0x217d60(AbEntry)`; call `0x211e20(&backoff)`; re-read `old` and continue at step 3 (skipping step 4).
4. **Contended path** (`(old & 0x01) != 0`):
   - If `AbEntry != NULL`: set `*(u8*)AbEntry |= 0x02`; if `(i64)*(u64*)AbEntry < 0` (bit `63` set), call `0x279010(AbEntry)`; set `*(u8*)(AbEntry + 0x09) = 1`; clear `*(u8*)AbEntry &= ~0x02`.
   - Populate `wait_block`: `AbEntry`, `Flags = 3`, `Previous = 0`.
   - If `(old & 0x02) != 0` (existing waiters): set `Last = 0`, `ShareCount = -1`, `Next = old & ~0xf`, `optimize = ((old & 0x04) == 0)`, `desired = (old & 0x08) | &wait_block | 0x07`.
   - Else (`(old & 0x02) == 0`, first waiter): `sc = (u32)(old >> 4)`; set `Last = &wait_block`, `ShareCount = (sc == 0) ? -2 : sc`, `optimize = 0`, `desired = &wait_block | ((sc <= 1) ? 0x03 : 0x0b)` (signed `cmovle` on `eax`).
   - Attempt `lock cmpxchg [PushLock], desired`.
   - On failure: call `0x211e20(&backoff)`; re-read `old`, `prefetchw [PushLock]`; go to step 6.
5. **Wait-chain optimization & spin/wait** (after wait block linked):
   - If `optimize != 0`: loop on `cur = desired`:
     - If `(cur & 0x01) == 0`: call `0x41dfc0(PushLock, cur)` and break to spin.
     - Walk `p = cur & ~0xf` toward the tail through `p->Next` (`+0x18`), linking back-pointer `next->Previous (+0x28) = p`, until finding non-null `last = next->Last (+0x20)`; if `next != head`, cache `head->Last = last`.
     - Attempt `lock cmpxchg [PushLock], cur - 4` (clears waking bit `0x04`); retry on mismatch.
   - Initialize `wait_block` `KEVENT`/`KGATE` header (`Type=1`, `Size=6`, `SignalState=0`, self-linked list) and read `budget = *(u32*)0xe68548`.
   - If `*(u16*)0xfffff7800000036a > 1`:
     - If `*(u8*)0xfffff78000000297 != 0`: `start = rdtsc()`, `deadline = start + budget`; loop `monitorx(&wait_block.Flags, 0, 0)` -> check `(wait_block.Flags & 0x02) == 0` -> `now = rdtsc()` -> exit if `now < start || now >= deadline` -> `mwaitx(0, 2, (u32)(deadline - now))`.
     - Else: `limit = budget / (u32)*(u16*)0xfffff780000002d6`; spin up to `limit` iterations with `pause` while `(wait_block.Flags & 0x02) != 0`.
   - Execute `lock btr dword [wait_block.Flags], 1`; if carry set (bit `1` was still `1`, not yet signaled), call `KeWaitForSingleObject(&wait_block, 0x1c, 0, 0, NULL)`.
6. **Re-acquire AutoBoost & retry**:
   - If `AbEntry != NULL`: `AbEntry = 0x219a30(AbObject, AbEntry, 0)`.
   - Loop back to step 3 (using fresh `old`).

### 1.6 Quirks & Pure-Blood Porting Notes
- `QUIRK-EX-PUSHLOCK-0001`: Unsigned 32-bit `div` by `*(u16*)0xfffff780000002d6` has no zero guard (relies on kernel init ensuring `>= 1` when `ActiveProcessorCount > 1` and `0x297 == 0`).
- `QUIRK-EX-PUSHLOCK-0002`: `wait_block` must be **16-byte aligned** because low `4` bits encode lock flags.
- `QUIRK-EX-PUSHLOCK-0003`: Requires `monitorx`/`mwaitx` HAL ops (or guarded fallback to `pause` loop if `0xfffff78000000297 == 0` on non-AMD CPUs/VMs), plus `call_va5` for `KeWaitForSingleObject`.

---

## 2. `sub_14022b560` (`0x22b560`) — Hypervisor Long-Spin Wait Eligibility Check

### 2.1 `.pdata` & DVRT Audit
- Single chunk `0x22b560..0x22b5c8` (`104 B`), section `.text`, `unwind=0x0dadb0`, `flags=0`, `prolog=0` (pure leaf).
- **Base `.reloc`**: none (`0`). **DVRT**: none (`0 B`, `0 imm`).

### 2.2 Signature & ABI
- `uint8_t sub_14022b560(void)` (`BOOLEAN` in `al`: `0` or `1`).
- `argc`: `0`. `preserve_rax`: **no**. Captures `[entry_rsp]`: **no**. Native stack frame: `0 B`.
- **LTCG note**: Clobbers only `rax`, `rcx`, `rdx`, `r8`, `r9`, `r10` (`r11` untouched); however `668/693` direct `E8` callers immediately execute `test al, al`, and all `15` sampled non-immediate callers zero a volatile GPR and then execute `test al, al`. No verified caller depends on preserved volatile GPRs.

### 2.3 Globals, Callees, and Special CPU Ops
- **Globals**: `0xfc6ac0` (`ALMOSTRO`, `u32`, active processor count), `0xfc8c80` (`ALMOSTRO`, `KPRCB*[]`, `KiProcessorBlock`).
- **Callees**: none.
- **Special ops**: `mov rax, cr8`, `mov rax, gs:[0x20]` (`KPRCB`). Zero `lock`/`cli`/`sti`/`int`/`movabs`.

### 2.4 Behavioral Specification
1. Read `irql = cr8`. If `(u8)irql < 2` (`< DISPATCH_LEVEL`), return `1` (`TRUE`).
2. Read `kprcb = gs:[0x20]`. If `*(u64*)(kprcb + 0x8eb8) == 0`, return `1` (`TRUE`).
3. Let `count = *(u32*)0xfc6ac0`. Iterate `i = 0 .. count - 1` (unsigned):
   - Load `p = KiProcessorBlock[i]` (`*(u64*)(0xfc8c80 + 8*i)`).
   - If `(*(u8*)(p + 0x23) & 0x01) == 0`, continue to next processor.
   - Load `ext = *(u64*)(p + 0x8eb8)`.
   - If `ext == 0`, return `1` (`TRUE`).
   - Read `b41 = *(u8*)(ext + 0x41)` and `b40 = *(u8*)(ext + 0x40)`.
   - If `b41 == 0` OR `b40 == 0`, return `1` (`TRUE`).
4. If loop finishes without returning `1`, return `0` (`FALSE`).

### 2.5 Quirks & Notes
- Pure read-only leaf, trivially portable to pure Blood.
- `QUIRK-HVL-SPIN-0001`: No null check on `KiProcessorBlock[i]`, and no lock/barrier around reading per-PRCB flags (`+0x23`, `+0x8eb8`, `ext+0x40/+0x41`) — intentionally racy advisory check before issuing `HvlNotifyLongSpinWait`.

---

## 3. `sub_140285f3c` (`0x285f3c`) — Register Bugcheck / Triage Dump Data Block

### 3.1 `.pdata` & DVRT Audit
- Single chunk `0x285f3c..0x285fbd` (`129 B`), section `.text`, `unwind=0x06624c`, `flags=0`, `prolog=16`.
- **Base `.reloc`**: none (`0`). **DVRT**: none (`0 B`, `0 imm`).

### 3.2 Signature & ABI
- `uint8_t sub_140285f3c(void *Address, uint32_t Size)` (`BOOLEAN` in `al` — result of `0x28400c`).
- `rcx`: `Address` (virtual memory base address to register).
- `edx`: `Size` (32-bit byte length).
- Return: `uint8_t` (`al`) returned by `0x28400c`. `argc`: `2`. `preserve_rax`: **no**. Captures `[entry_rsp]`: **no**.
- **Stack frame**: `push rdi` (`0x08`) + `sub rsp, 0x40` (`0x40`) = `0x48 B` (`72 B`).
- **LTCG note**: Standard MS-x64 ABI; sampled callers immediately reload `rcx`/`rdx`/`rax`/`rdi` from memory or callee-saved regs.

### 3.3 Globals, Callees, and Special CPU Ops
- **Globals** (all `.data` BSS):
  - `0xf8cfe0` (array, `0x100` entries): global triage/secondary-dump block table.
  - `0xf8dfe0` (`u32`): current entry count in `0xf8cfe0`.
  - `0xe65fa0` (`u64`): optional triage dump context pointer (when non-null, forwards registration to `KeAddTriageDumpDataBlock`).
- **Callees**:
  - `0x28400c` (`.text`, internal): `(uint32_t mode = 1, desc *a, desc *b, void *Address, uint32_t Size) -> uint8_t` (**5 args**).
  - `0x5b1f00` (`KeAddTriageDumpDataBlock`, **exported**): `(void *ctx, void *Address, uint32_t Size)`.
- **Special CPU / sync ops**: none (zero `gs:`, `cr8`, `cli`/`sti`, `lock`, `int`, `movabs`).

### 3.4 Behavioral Specification
1. Build 16-byte local descriptor `desc` on stack:
   - `u32 [desc + 0x00] = *(u32*)0xf8dfe0`
   - `u32 [desc + 0x04] = 0x100` (table capacity)
   - `u64 [desc + 0x08] = &0xf8cfe0`
2. Call `ok = 0x28400c(1, &desc, &desc, Address, Size)`.
3. Store updated `u32 [desc + 0x00]` back to `*(u32*)0xf8dfe0` (plain write, no lock inside this wrapper).
4. Load `ctx = *(u64*)0xe65fa0`. If `ctx != 0`, call `KeAddTriageDumpDataBlock(ctx, Address, Size)`.
5. Return `ok` (`al`).

### 3.5 Quirks & Notes
- `QUIRK-KE-TRIAGE-0001`: `0x285f3c` reads/writes `0xf8dfe0` with plain loads/stores (synchronization, if any, is inside `0x28400c` or caller context).
- Note `KeAddTriageDumpDataBlock` is called unconditionally whenever `*(u64*)0xe65fa0 != 0`, even if `0x28400c` returned `0`.
- Pure-Blood port needs `call_va5` for `0x28400c`; zero privileged instructions required.

---

## 4. Provenance & Verification Status
- Compatibility matrix status: **spec-only (`not yet measured`)** — no Blood/Rust implementation edits made in this pass.
- Build-specific offsets (`KPRCB+0x23/+0x8eb8`, `ext+0x40/+0x41`, `AbEntry+0x00/+0x09`, `KUSER_SHARED_DATA+0x297/+0x2d6/+0x36a`) apply to Win11 26H2 `10.0.26100.9457`; re-verify on other builds.
