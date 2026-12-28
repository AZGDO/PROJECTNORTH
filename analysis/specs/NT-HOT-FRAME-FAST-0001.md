# NT-HOT-FRAME-FAST-0001 — Clean-room behavioral spec (Kernel-stack frame-bloat hotspots)

Target binary: `/tmp/flex-corpus/ntoskrnl.exe` — Windows 11 26H2 `10.0.26100.9457` (`ImageBase: 0x140000000`, `SHA-256: d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`).  
Primary evidence class: `decompiler-derived` (machine-code inspection; clean-room behavioral prose, tables, and state transitions only — no copied pseudocode or assembly dumps).  
DVRT source: `LoadConfig + 0xE0` -> section `36` (`.reloc`), offset `0x66dc`, version `1`, size `0xfe60`, audited via `scripts/flex_pe_link.py` (`parse_pe_dvrt_bytes`, `parse_pe_dvrt_imm_rvas`) plus full walk of DVRT `sym` `3`, `4`, `5`, `7`, and `>= 0x10000`.

## Summary Matrix

| RVA | Export | Section | Chunks / Total B | `argc` (`_NB_FAST_ARGC_GT4`?) | Return | Native Frame | Base `.reloc` | DVRT Entries (`bytes` / `imm`) | Captures `[entry_rsp]`? | Action |
|---|---|---|---:|---|---|---|---|---|---|---|
| `0x268b90` | (internal) | `.text` | 2 / `1,860 B` | `3` (no) | `void` | `0x268 B` (`5×push` + `sub rsp, 0x240`) | `0` | `2× sym=7` (`10 B` / `0 imm`) | **No** | Spec complete below |
| `0x8fc054` | (internal) | `PAGE` | 2 / `1,191 B` | `4` (no) | `NTSTATUS` | `0xf8 B` (`7×push` + `sub rsp, 0xc0`) | `0` | `1× sym=7` (`5 B` / `0 imm`) | **No** | Spec complete below |
| `0xc191c8` | (internal) | `INIT` | 1 / `3,284 B` | `1` (no) | `NTSTATUS` | `0x248 B` (`5×push` + `sub rsp, 0x220`) | `0` | `2× sym=3` + `3× sym=7` (`27 B` / `0 imm`) | **No** | Spec complete below; **defer/exclude** from `.btext` (discardable one-shot init + SymCrypt IAT + `rdmsr`/`wrmsr`) |
| `0x2d1f00` | (internal) | `.text` | 2 / `16,164 B` | `4` (no) | `PVOID` | `0x268 B` (`7×push` + `sub rsp, 0x230`) | `0` | `7× sym=7` (`35 B` / `0 imm`) | **No** | Metadata/contract summary below; **split or defer** |

*(Note: all 4 functions have `argc <= 4`, none require `preserve_rax`, and none read `[entry_rsp]` / caller return address. Notice `0x268b90` uses three non-DVRT `movabs` constants pointing into fixed ABI `KUSER_SHARED_DATA` `0xfffff78000000000`.)*

---

## 1. `sub_140268b90` (`0x268b90`) — Clock-Tick System/Interrupt Time Updater

### 1.1 Chained `.pdata` chunks & DVRT
| Chunk RVA range | Size (B) | Section | Unwind RVA | Depth | Flags / Prolog |
|---|---:|---|---|---:|---|
| `0x268b90..0x2691bf` | `1,583` | `.text` | `0x063e18` | `0` | root (`flags=3` EH/U, prolog `56`) |
| `0x6d575a..0x6d586f` | `277` | `.text` | `0x063e44` | `1` | `CHAININFO` |

- **Base `.reloc`**: none (`0`).
- **DVRT**: `10` bytes (`0` `movabs` slots):
  - `0x268be5`: `sym=7` (`orig=0x6c3a40`, zero-fill call at `0x268be4`)
  - `0x268fe1`: `sym=7` (`orig=0x6c3a40`, zero-fill call at `0x268fe0`)
- **Fixed `KUSER_SHARED_DATA` `movabs` constants** (NOT DVRT-patched): `0xfffff78000000320` (`TickCount`, ×2) and `0xfffff78000000008` (`InterruptTime`, ×1).

### 1.2 Signature & ABI
- `void sub_140268b90(uint8_t flag_a, uint8_t flag_b, uint32_t param_c)`
- `cl`: `flag_a` (saved to local stack, forwarded as `arg1` to `0x2691d0`).
- `dl`: `flag_b` (saved to local stack, forwarded as `arg2` to `0x2691d0`).
- `r8d`: `param_c` (saved to local stack, forwarded as `arg3` to `0x2691d0` and logged in TraceLogging payload).
- Return: `void`. `preserve_rax`: **not required**.
- **Stack frame**: `5` pushes (`0x28`) + `sub rsp, 0x240` (`0x240`) = `0x268` bytes (`616 B`). Uses `__security_cookie` (`0xe0a740`) checked via `0x6a9380` before return. Large `0x108`-byte zeroed local buffer is a `KAFFINITY_EX` (`0x200001` header + `0x100`-byte bitmap); TraceLogging descriptor array occupies `0xa0` bytes (`10 × 16 B`).

### 1.3 Globals, Callees, and CPU / Sync Operations
**Key RIP-relative globals**:

| Global RVA | Section | Width | Role |
|---|---|---|---|
| `0x04859d` | `.rdata` | 16 B+ | TraceLogging event descriptor (`0b 05 00 ... 43`) |
| `0xe07080` | `.data` | struct | TraceLogging provider handle/level (`u32 level > 5` gates cold chunk `0x6d575a`) |
| `0xe0a740` | `.data` | `u64` | `__security_cookie` |
| `0xe0ab70` / `0xe0ab72` | `.data` | `u32`/`u16` | Affinity mask descriptor / size (`0x20`) |
| `0xe66884` | `.data` | `i32` | Accumulated fractional tick/time remainder |
| `0xe66898` / `0xe668a0` | `.data` | `u64` | Last observed timestamp thresholds for two timer windows |
| `0xf0aa28` | `.data` | `u32` | Suppress-helper flag gating call `0x26a72c` |
| `0xf22768` | `.data` | `u64` | Next threshold for `0xfc6afc` periodic flag (`sil`) |
| `0xf22770` / `0xf22acc` | `.data` | `u64`/`u32` | Secondary periodic deadline / countdown |
| `0xf22780` | `.data` | `KDPC` | DPC object queued via `KeInsertQueueDpc` when `0xf22acc` hits `0` |
| `0xf227c0` / `0xf227c2` | `.data` | `KDPC`/`u16` | DPC object (`+2` holds `proc_num + 0x800` if `0xf227f8 == 0`) |
| `0xf227f8` | `.data` | `u64` | Non-zero suppresses updating `0xf227c2` |
| `0xf22800` / `0xf22808` | `.data` | `u64`/`u64` | Clock spinlock (bit `0`) / pending target time |
| `0xf22a78` | `.data` | `u32` | State/mode enum (`1`, `2`, `3`) |
| `0xfc5008` | `ALMOSTRO` | `u64` | Pointer to `KUSER_SHARED_DATA` (`0xfffff78000000000`) |
| `0xfc52a8` / `0xfc52ac` | `ALMOSTRO` | `u32`/`u32` | Reset reload count (`0x3c`) / spin-wait notify mask (`0xffffffff`) |
| `0xfc6ac0` | `ALMOSTRO` | `u32` | Active processor/group count (`> 1` triggers affinity broadcast) |
| `0xfc6ac5` | `ALMOSTRO` | `u8` | Dynamic-tick / alternate-mode byte flag |
| `0xfc6ae0` | `ALMOSTRO` | `u32` | Nominal tick quantum (100 ns units) |
| `0xfc6ae5` | `ALMOSTRO` | `u8` | Enables direct `InterruptTime` vs `0x213cc0` read |
| `0xfc6af8` | `ALMOSTRO` | `u32` | Bit `6` (`0x40`) gates hypervisor long-spin notify |
| `0xfc6afc` | `ALMOSTRO` | `u8` | Enables `0xf22768` periodic check (`sil = 1`) |
| `0xfc6b39` | `ALMOSTRO` | `u8` | Gates seqlock retry / timeout check against `0xfc70a0` |
| `0xfc6b7c` / `0xfc6bf8` / `0xfc6c2c` | `ALMOSTRO` | `u32` | Clock skew tolerance / window durations |
| `0xfc6c06` | `ALMOSTRO` | `u8` | Shift count for reciprocal tick division |
| `0xfc6d60` | `ALMOSTRO` | `u32` | Gates IRQL-tracking helpers `0x4f50ec` / `0x4f5088` |
| `0xfc6df8` | `ALMOSTRO` | `u32` | Period added to `0xf22768` |
| `0xfc70a0` | `ALMOSTRO` | `u64` | Threshold compared against `out_delta` from `0x26a990` |
| `0xfc7358` | `ALMOSTRO` | `u64` | Reciprocal multiplier for multi-tick catch-up |

**Callees**: `0x6c3a40` (zero-fill, DVRT `sym=7`), `0x2213e0` (save `IF` + `cli` + clear/query `*(KPRCB+0x8eb8)`), `0x26a900` (wait until `*rcx & 1 == 0`), `0x36de20` (`KeQueryPerformanceCounter`), `0x26a990` (QPC -> interrupt time + `&out_delta`), `0x26aa38` (trylock bit `0` via `lock cmpxchg`), `0x26aa14` (spinlock bit `0` via `lock cmpxchg`), `0x26a918` (QPC -> system time), `0x22b560`/`0x22b530` (hypervisor long-spin notify), `0x3c0c80` (transition `0xf22a78` to `1`), `0x211450` (`KeInsertQueueDpc`), `0x279dd0` (PRCB deferred check), `0x4f50ec`/`0x4f5088` (IRQL raise/lower tracking), `0x26a548` (read `0xfc3fa0` bit 0 if bit 1 set), `0x213cc0` (compute current target time via `KUSER_SHARED_DATA+0x340`), `0x429bc0` (TraceLogging write, **6 args**), `0x26a580`, `0x26a72c`, `0x26aa6c` (**5 args**), `0x267eac` (affinity combine), `0x2691d0` (tail time update `(flag_a, flag_b, param_c)`), `0x6a9380` (`__security_check_cookie`).

**CPU / Sync ops**: `gs:[0x20]` (`KPRCB`: `+0x24` processor index, `+0x8eb8`, `+0x95a8/b0/b4`), `cr8` read/write (`0x0f` HIGH_LEVEL + restore), `sti` (unconditional after `0x279dd0` when saved `IF != 0`), `lock bts`/`lock and` on `0xf22800`, `lock cmpxchg` on `*(KPRCB+0x8eb8)` bit `21`.

### 1.4 Behavioral Specification
1. Save args; zero `0x108`-byte local `KAFFINITY_EX`; record `kprcb = gs:[0x20]`; read initial `tick_count = *(u64*)0xfffff78000000320`.
2. Disable interrupts via `prev_if = 0x2213e0()`. Point `seq_ptr = KUSER_SHARED_DATA + 0x340` (`QpcSystemTimeIncrement` / seqlock).
3. **Seqlock acquisition loop**: wait `seq = 0x26a900(seq_ptr)` (even), read `qpc = KeQueryPerformanceCounter(0)`, compute `0x26a990(qpc, &delta)`.
   - If `0xfc6b39 == 0`: break once `*seq_ptr == seq` (no write lock taken).
   - If `0xfc6b39 != 0`: retry if `*seq_ptr != seq`; if `delta <= *(u64*)0xfc70a0`, skip update and read current `InterruptTime` (`0xfffff78000000008`) and `TickCount` (`0xfffff78000000320`) directly -> step 5. Else attempt `0x26aa38(seq_ptr)` (trylock); retry on failure, set `locked = 1`.
4. **Master time update** (when step 3 acquired write lock or `delta > threshold`):
   - If `0xfc6b39 == 0` and `delta <= *(u64*)0xfc70a0`: skip straight to step 5.
   - If `!locked`, acquire `0x26aa14(seq_ptr)`.
   - Re-read `qpc = KeQueryPerformanceCounter(0)`, compute `sys_time = 0x26a918(qpc)` and `int_time = 0x26a990(qpc, &delta)`.
   - Publish into `KUSER_SHARED_DATA`: `TimeUpdate` / `SystemTime` (`+0x14` qword, `+0x1c` high2 copy), `InterruptTime` (`+0x08` qword, `+0x10` high2 copy), and `+0x348`/`+0x350` (`qpc`).
   - Update remainder `rem = (i64)(uint64_t)*(u32*)0xe66884 - delta`. If `rem > 0`, store `(u32)rem` back and increment `*seq_ptr` (releases seqlock). Else add `quantum = *(u32*)0xfc6ae0` and advance `TickCount` by `1` (or if still `<= 0`, compute catch-up ticks via 128-bit unsigned multiply with `0xfc7358` shifted by `0xfc6c06`, adding `ticks + 1` to `TickCount` and updating `KUSER_SHARED_DATA+0x320/+0x328`), then increment `*seq_ptr`.
5. **Clock spinlock & state transitions** (`0xf22800`):
   - Acquire `0xf22800` bit `0` via `lock bts` + `pause` loop (HVL long-spin notify via `0x22b560`/`0x22b530` when `spin & 0xfc52ac == 0 && 0xfc6af8 & 0x40`).
   - If `0xf22a78 == 2` and `0xf22808 != 0` and `int_time >= 0xf22808`: call `0x3c0c80(1)`, if `0xf227f8 == 0` write `(u16)(kprcb->+0x24 + 0x800)` to `0xf227c2`, call `KeInsertQueueDpc(&0xf227c0, 0, 0)`.
   - If `0xf22a78 == 1` or `0xf22a78 == 3`: set local `state_flag = 1`.
   - Release `0xf22800` via `lock and 0`.
6. **Restore interrupts**: if `prev_if != 0`, CAS-clear bit `21` (`0x200000`) of `*(u32*)(*(kprcb+0x8eb8))` (if non-null; call `0x279dd0(kprcb)` if bit 21 was set), then execute `sti`.
7. **Window updates & optional `HIGH_LEVEL` update**:
   - Update `0xe668a0` and `0xe66898` to `int_time` when `(u32)(int_time - prev + 0xfc6b7c - 1) >= threshold` (`0xfc6c2c` / `0xfc6bf8`).
   - If `0xfc6ac5 != 0`: raise `cr8` to `0x0f` (notify `0x4f50ec` if `0xfc6d60 != 0`), call `0x26a548()`, compute target time (via `0x213cc0` if `0xfc6ae5 == 0`, else `int_time`) and delta against `0xe66898 + 0xfc6bf8`, optionally emit TraceLogging event via `0x429bc0` (cold chunk `0x6d575a`) if `*(u32*)0xe07080 > 5`, record fields into `kprcb+0x95a8/b0/b4`, and restore `cr8` (notify `0x4f5088` if `0xfc6d60 != 0`).
8. **Periodic DPCs, broadcast, and tail**:
   - If `tick_count > 0xf22770`: decrement `0xf22acc`, store `0xf22770 = tick_count`; if `0xf22acc == 0`, reload from `0xfc52a8` and call `KeInsertQueueDpc(&0xf22780, 0, 0)`.
   - If `0xfc6ac5 == 0`, call `0x26a580(int_time)`.
   - If `!state_flag && *(u32*)0xf0aa28 == 0`, call `0x26a72c()`.
   - If `0xfc6afc != 0 && tick_count > 0xf22768`: advance `0xf22768 += *(u32*)0xfc6df8`, set `sil = 1`.
   - If `*(u32*)0xfc6ac0 > 1 && 0xfc6ac5 == 0`: zero `KAFFINITY_EX` (`0x200001`), call `0x26aa6c(prev_if, nproc, int_time >> 18, sil, &aff)` and `0x267eac(&0xe0ab70, &aff, &0xe0ab70, 0x20)`.
   - Call `0x2691d0(flag_a, flag_b, param_c)`, validate `__security_cookie`, return.

### 1.5 Quirks & Uncertainties
- `QUIRK-KE-CLOCK-0001`: `0x268b90` updates `KUSER_SHARED_DATA` with non-atomic stores protected by `seq_ptr` (`+0x340`) odd/even bit; callers/readers must observe the seqlock protocol.
- `0x268b90` relies on **6-arg** `0x429bc0` and **5-arg** `0x26aa6c` calls (`call_va6` / `call_va5`), plus `pushfq`/`cli`/`sti` and `cr8` `HIGH_LEVEL` raising.
- Exact names of `0x26a580`, `0x26a72c`, `0x26aa6c`, and `0xf22780`/`0xf227c0` DPC routines are `decompiler-derived` hypotheses only (consistent with dynamic-tick/timer-coalescing/clock-skew handling).

---

## 2. `sub_1408fc054` (`0x8fc054`) — PnP `FilteredConfigVector` Query / Cache / Persist

### 2.1 Chained `.pdata` chunks & DVRT
| Chunk RVA range | Size (B) | Section | Unwind RVA | Depth | Flags / Prolog |
|---|---:|---|---|---:|---|
| `0x8fc054..0x8fc401` | `941` | `PAGE` | `0x085be4` | `0` | root (`flags=0`, prolog `27`) |
| `0xb17856..0xb17950` | `250` | `PAGE` | `0x085c00` | `1` | `CHAININFO` |

- **Base `.reloc`**: none (`0`).
- **DVRT**: `5` bytes (`0` `movabs` slots): `0x8fc0a6` `sym=7` (`orig=0x6c3a40`, zero-fill call at `0x8fc0a5`).

### 2.2 Signature & ABI
- `NTSTATUS sub_1408fc054(PDEVICE_OBJECT DevObj, uint32_t Mode, void **OutBuf, uint32_t *OutLen)`
- `rcx`: `DevObj` (`DevObj + 0x138` -> `DevObjExt`; `DevObjExt + 0x28` -> `DevNode`).
- `edx`: `Mode` (`0` = query/read-only path; non-zero = full resolve/filter/persist path).
- `r8`: `OutBuf` (initialized to `NULL` immediately).
- `r9`: `OutLen` (initialized to `0` immediately).
- Return: 32-bit `NTSTATUS` in `eax`. `preserve_rax`: **not required**.
- **Stack frame**: `7` pushes (`0x38`) + `sub rsp, 0xc0` (`0xc0`) = `0xf8` bytes (`248 B`). Zero `__security_cookie`, zero `gs:`/`cr8`/`cli`/`sti`/`lock`.

### 2.3 Globals & Callees
- **Globals**: `0xaf6be0` (`PAGE`, UTF-16 `"FilteredConfigVector\0"`, length `0x28`, max `0x2a`); `0xe66398` (`.data` BSS, `HANDLE` registry root for device instances).
- **Callees**: `0x6c3a40` (zero-fill `0x48` B, DVRT `sym=7`), `0xa77dd4` (PnP property/resource query, **5 args** `(DevObj, p2, type, &buf, &out_flags)`), `0x8fad28` (IRP query, **5 args** `(DevObj, &irp_buf, 0xc00000bb, 0, OutBuf)`), `0x8fc408` (compute buffer size from list `(buf) -> u32`), `0x8fc494` (secondary query `(DevObj, &buf)`), `0x73cd54` (normalize/convert resource requirements list `(DevObj, buf, 0) -> new_buf`), `0xad605c` (filter/merge requirements `(req_list, boot_cfg, &merged, &flag) -> NTSTATUS`), `0x73d120` (merge/combine two lists `(merged, req_list, &out) -> NTSTATUS`), `0xa96408` (final transform/filter `(DevObj, list, &out) -> NTSTATUS`), `0x8ee250` (open device registry key, **8 args**), `0x6aaa10` (`ZwSetValueKey`, **6 args**, value type `0xa` = `REG_RESOURCE_REQUIREMENTS_LIST`), `0x6a9ff0` (`ZwClose`), `0x6c3640` (`memmove`), `0xb800f0` (`ExAllocatePool2(0x100, size, 'Pp  ')` — `POOL_FLAG_PAGED`), `0xb80870` (`ExFreePoolWithTag(ptr, 0)`).

### 2.4 Behavioral Specification (Validation & Decision Order)
1. Set `*OutBuf = NULL`, `*OutLen = 0`; zero `0x48`-byte local descriptor; read `devnode = *(*(DevObj + 0x138) + 0x28)`.
2. **If `Mode == 0`**:
   - If `(*(u32*)(devnode + 0x18c) & 1) != 0`: call `st = 0xa77dd4(DevObj, 0, 7, OutBuf, OutLen)`; return `0` if `st == STATUS_OBJECT_NAME_NOT_FOUND` (`0xc0000034`), else `st`.
   - Else: build `0x48`-byte descriptor with header word `0x0a1b`, call `st = 0x8fad28(DevObj, &desc, 0xc00000bb, 0, OutBuf)`. If `st == 0xc00000bb`, set `*OutBuf = NULL` and fall through; if `st < 0`, return `st`. Set `*OutLen = 0x8fc408(*OutBuf)` and return `0`.
3. **If `Mode != 0`**:
   - **Step 3a (cached `FilteredConfigVector`, type `2`)**: call `st = 0xa77dd4(DevObj, 0, 2, OutBuf, &tmp)`. If `st != 0xc0000034`: if `*OutBuf != NULL`, replace with `0x73cd54(DevObj, *OutBuf, 0)`, free old `*OutBuf`; if `NULL`, clear `*OutBuf = NULL`, `*OutLen = 0`, return `STATUS_INSUFFICIENT_RESOURCES` (`0xc000009a`); else set `*OutLen = *(u32*)(*OutBuf)`. Proceed to step 3d.
   - **Step 3b (basic requirements, type `1`)**: if type `2` returned `0xc0000034`, call `st = 0xa77dd4(DevObj, 1, 1, &req, &tmp)`. If `st != 0xc0000034`, go to step 3c.
     - Else if `(*(u32*)(devnode + 0x18c) & 1) != 0`: call `st = 0xa77dd4(DevObj, 1, 2, &req, &tmp)`; if `st == 0xc0000034`, treat as `0`; if `st < 0`, return `st`; else go to step 3c.
     - Else if `*(void**)(devnode + 0x1b8) != NULL`: allocate paged pool `ExAllocatePool2(0x100, *(u32*)cached, 'Pp  ')` (return `STATUS_NO_MEMORY` = `0xc0000017` on failure), `memmove` contents into `req`, go to step 3c.
     - Else: call `st = 0x8fc494(DevObj, &req)` (header `0x0b1b`). If `st != 0xc00000bb`: if `st < 0`, return `st`; else go to step 3c. Else `req = NULL`, go to step 3c.
   - **Step 3c (boot config type `4` + filter/merge)**: call `st = 0xa77dd4(DevObj, 0, 4, &boot_cfg, &tmp)`.
     - If `st >= 0`: if `boot_cfg == NULL` OR `*(u32*)boot_cfg == 0` OR `*(u32*)(boot_cfg + 4) != 5`: call `st2 = 0xad605c(req, boot_cfg, &merged, &has_merged)`; free `boot_cfg` if non-null; if `st2 < 0`, free `req` if non-null and return `st2`. Then if `(*(u32*)(devnode + 0x18c) & 1) == 0` AND (`has_merged == 0` OR `*(u32*)(req + 0x1c) > 1`): call `st3 = 0x73d120(merged, req, &combined)`, free `req` and `merged`; if `st3 < 0`, return `st3`; set `req = combined`. Else free `req` if non-null and set `req = merged`.
     - If `st < 0` or `boot_cfg != NULL && *(u32*)boot_cfg != 0 && *(u32*)(boot_cfg + 4) == 5`: free `boot_cfg` if non-null.
   - **Step 3d (final transform & output copy)**: call `st = 0xa96408(DevObj, req, &final_raw)`.
     - If `st < 0`: set `*OutBuf = req`; set `*OutLen = req ? *(u32*)req : 0`; return `0`.
     - If `final_raw == NULL`: set `*OutLen = 0`, `*OutBuf = NULL`; go to step 3e.
     - Else: `*OutLen = *(u32*)final_raw`; allocate `*OutBuf = ExAllocatePool2(0x100, *OutLen, 'Pp  ')`. On failure, free `final_raw` and return `0xc000009a`. Copy `*OutLen` bytes with `memmove` and free `final_raw`.
   - **Step 3e (persist `"FilteredConfigVector"` to registry)**: open key via `0x8ee250(*(HANDLE*)0xe66398, *(void**)(devnode + 0x30), 0x13, 0, 0x20019, 1, &key_handle, 0)`. If `>= 0`, call `ZwSetValueKey(key_handle, &u"FilteredConfigVector", 0, 0xa, *OutBuf, *OutLen)` and `ZwClose(key_handle)`. Return `0`.

### 2.5 Quirks & Uncertainties
- `QUIRK-PNP-FCV-0001`: In step 3d, failure of `0xa96408` (`st < 0`) is swallowed and returns `STATUS_SUCCESS` (`0`) with `req` handed directly to `*OutBuf`.
- `QUIRK-PNP-FCV-0002`: In step 3e, failure of `0x8ee250` or `ZwSetValueKey` is ignored and returns `0`; when `final_raw == NULL` in step 3d, `0x8ee250`/`ZwSetValueKey` still runs with `(NULL, 0)`.
- `PAGE` section (`IRQL < DISPATCH_LEVEL`). Needs `call_va5`, `call_va6`, and `call_va8` HAL call helpers if lowered directly.

---

## 3. `sub_140c191c8` (`0xc191c8`) — Phase-0 Kernel & HAL Initialization (`INIT`)

### 3.1 Chained `.pdata` chunks & DVRT
Single chunk `0xc191c8..0xc19e9c`, **3,284 bytes**, section `INIT` (`u=0x0c43a8`, `flags=3` EH/U, prolog `55`).
- **Base `.reloc`**: none (`0`).
- **DVRT**: `27` bytes (`0` `movabs` slots):
  - `0xc197ac`: `sym=3` (indirect import transfer calling `IAT 0x150720` = **`SymCryptEntropyAccumulatorInit1`**)
  - `0xc19d50`: `sym=3` (indirect import transfer calling `IAT 0x150730` = **`SymCryptModuleInit`**)
  - `0xc1942e`: `sym=7` (`orig=0x6b77f0`)
  - `0xc1972a`: `sym=7` (`orig=0x6c3a40`)
  - `0xc19cfd`: `sym=7` (`orig=0x6c3a40`)

### 3.2 Signature & ABI
- `NTSTATUS sub_140c191c8(PLOADER_PARAMETER_BLOCK LoaderBlock)` (`rcx`; returns `0` on success, never returns on fatal init errors — calls `KeBugCheck` ×7 / `KeBugCheckEx` ×12).
- `argc`: `1` (no `_NB_FAST_ARGC_GT4`). `preserve_rax`: **not required**.
- **Stack frame**: `5` pushes (`0x28`) + `sub rsp, 0x220` (`0x220`) = `0x248` bytes (`584 B`), protected by `__security_cookie` (`0xe0a740` / `0x6a9380`).
- **Special CPU / sync ops**: `rdtsc` (×2), `rdmsr`/`wrmsr` on MSR `0x6a2` (`IA32_S_CET`, clearing/setting bit `1` = `0x02`), `gs:[0x20]` (`KPRCB+0x8eb8`), `lock btr dword [*(0xfc8c80)+0x18], 0x15`.

### 3.3 Behavioral Summary & Error Order
1. Initialize early globals (`0xfd08f4 = -1`, `0xfcfe08 = &0xfd0740`, `0xfcfd48/0xfcfd88 = 0xfde9` [UTF-8 codepage], `0xfcfe38 = 1`, `0xfcfe3c = 0x103`, `0xfcfe78 = (u16)NtBuildNumber`).
2. **Validate `LoaderBlock`** (bugcheck `0x100` `LOADER_BLOCK_MISMATCH` on failure):
   - `MajorVersion == 10` (`+0x00`), `MinorVersion == 0` (`+0x04`), `Size == 0x170` (`+0x08`).
   - `Extension = *(LoaderBlock + 0xf0)`: `Extension->Size == 0x1130` (`+0x00`), `Extension->+0xba8 == 0x0a000010`.
3. Copy `Extension+0xb54` to `KUSER_SHARED_DATA+0x2c4`; init NLS tables (`0x7c6918`, `0x78ab04`); scan memory descriptor list for `MemoryType == 4` if `(0x2b49e4(0) & 6) == 6`.
4. Uppercase `LoaderBlock->LoadOptions` (`+0xd8`, `_strupr`), parse `BURNMEMORY=` (`atol`, `<< 8`, calls `0xc18e80`) and `FORCEGROUPAWARE` (`0xfc6b32 = 1`).
5. Validate memory descriptor list monotonicity (`base >= prev_end`); else `KeBugCheckEx(0x31, ...)` (`PHASE0_INITIALIZATION_FAILED`).
6. Initialize `0x1008190` / `0xefee28`, call `0xc52944`, `0x6b77f0` (DVRT `sym=7`), record `rdtsc` around `HalInitSystem(phase, LoaderBlock)` (bugcheck `0x5c` if `FALSE`), call `0xc6e410`, `0xc43f14`, `0xc56668`, clear bit `21` of `*(u32*)(*(0xfc8c80)+0x18)` if `0xf0e670 == 0`, call `0xc6ee40(0)` (bugcheck `(0x31, 0xc0000001, 0xb, 0, 0)` if `FALSE`).
7. Compute `KUSER_SHARED_DATA+0x004` (`TickCountMultiplier` fixed-point `2^24 * 10000 / quantum` from `0xfc6ae0`), locate message table resource (`RT_MESSAGETABLE = 11`, id `1`) via `LdrFindResource_U` / `LdrAccessResource`, stash pointer in `0xfc6e38`.
8. Configure `NtGlobalFlag` (`0xfc3900`), `0xfc3a00`, `0xfc378c`, `KUSER_SHARED_DATA+0x258/28b/36a/3c0/3c4`, optional time setup (`0x4cc080`), call `0xc4ea54()` (bugcheck `0x31` if `FALSE`), `0x6a3238`/`0x65b228`/`0x7d4590`, `0xc34e14`, `0xc49564`, `0xc1a2e8`, `0xb64d0c`, `0xbec990` (timed with `KeQueryPerformanceCounter`), **DVRT `sym=3` call `SymCryptEntropyAccumulatorInit1(*(0xfc8c80)+0x91c0, optional_seed)`**, `0x7b3090`, `0xbeceb8` (bugcheck `(0x31, st, 0x13, 0, 0)` if `< 0`), `HalInitializeBios(0, LoaderBlock)`, `0xc283b0`.
9. Copy resource table `0xfc6e38` into non-paged pool (`tag 'KiBc'`, bugcheck `0x7d` if `NULL`). Require `*(u32*)(LoaderBlock+0x0c) >= 2` (else `KeBugCheckEx(0x196, ...)`).
10. Call `0x208a60`, optional `DbgBreakPointWithStatus(1)` if `0xf59324 != 0`, update `0xfc6b1d`/`0xefeeb0`/`0xefeea0`/`0xefeeb8`, call `0x285f3c`, conditionally clear bit `1` of `0x1201842` if `KdDebuggerNotPresent` (`0xf46c40 != 0 && 0xf46c41 == 0`) and update MSR `0x6a2` bit `1`, call `0xc42b38`, `0x5e1530`, optional `0x208a60`, `0x5837b0`, `0xc504d4`, `0xc4e684`.
11. Set `KUSER_SHARED_DATA+0x2b4 = 0x7ffeffff`, `+0x2b8 = 0x80000000`. Format boot banner/version strings (`%Z %u%c`, `v.%u`, `%u.%u`) into `0xfc3810` via `RtlFindMessage(0x40000087)` / `RtlInitString` / `0x53b6dc` / `0x53b628` / `0x53b9a8` / `0x448eb0` / `RtlAnsiStringToUnicodeString` / `RtlCreateUnicodeStringFromAsciiz` (bugcheck `0x31` on errors).
12. Optional diagnostic pools: if `NtGlobalFlag & 0x2000`, allocate `0x800000` bytes (`'Stac'`, `0x78b548`); if `NtGlobalFlag & 0x800000`, allocate `0x11620` bytes (`'Edbg'`, zero-filled, `0xf052cc = 0x32`).
13. Init `0xfd9fb8` list, query `HalQueryMaximumProcessorCount()`, call `0xc6f45c(0)` (bugcheck `0x5e`), **DVRT `sym=3` call `SymCryptModuleInit(0x67, 0x0c)`**, `0xc4802c()` (bugcheck `0x5f`), `0xbecd58(0, LoaderBlock)` / `0xc241e4()` (bugcheck `0x60`), `0xc308f4()` (bugcheck `0x8f`).
14. Write `KUSER_SHARED_DATA` OS identity (`+0x26c = 10`, `+0x270 = 0`, `+0x260 = 0x65f4` [build `26100`], `+0x26a = *(u16*)0xfc5078`, `+0x2c/+0x2e = 0x8664` [AMD64], `+0x3a4 = 0`), verify `__security_cookie`, return `0`.

**Recommendation**: **Exclude from `.btext` rewriting.** It lives in discardable `INIT`, executes once before steady state, calls 63 helpers including 2 DVRT `sym=3` `SymCrypt` IAT imports and `rdmsr`/`wrmsr 0x6a2`, and contributes zero steady-state stack-bloat or runtime overhead.

---

## 4. `sub_1402d1f00` (`0x2d1f00`) — Core Pool Allocator / Segment-Heap Backend (Summary & Deferral Plan)

### 4.1 Chained `.pdata` chunks & DVRT
| Chunk RVA range | Size (B) | Section | Unwind RVA | Depth | Flags / Prolog |
|---|---:|---|---|---:|---|
| `0x2d1f00..0x2d59ab` | `15,019` | `.text` | `0x071928` | `0` | root (`flags=0`, prolog `36`) |
| `0x6d95dc..0x6d9a55` | `1,145` | `.text` | `0x071948` | `1` | `CHAININFO` |

- **Total**: **2 chunks, `16,164 B`** (#1 largest function in kernel).
- **Base `.reloc`**: none (`0`).
- **DVRT**: `35` bytes (`0` `movabs` slots) — **7× `sym=7` (`orig=0x6c3a40` zero-fill)**: `0x2d5230`, `0x2d528d`, `0x2d56f3`, `0x2d5761`, `0x2d57c1`, `0x2d58de`, `0x2d5981`.
- **Non-DVRT `movabs`**: `0xffff800000000000` / `0x800000000000` canonical split, `0x100000629`, and `0xfffff78000000320` (`KUSER_SHARED_DATA` `TickCount`).

### 4.2 Exact Signature, Frame, & Special Ops
- `PVOID sub_1402d1f00(uint64_t PoolFlags, size_t NumberOfBytes, uint32_t Tag, uint32_t PreferredNode)`
  - `rcx`: `PoolFlags` (masks `0x408`/`0x140`/`0x02`/`0x08`/`0x10`/`0x40`/`0x80`/`0x100`/`0xfff`, bit `32`).
  - `rdx`: `NumberOfBytes` (`0` rounded up to `1`; LFH/VS threshold `<= 0xfe0` vs `> 0xfe0` and `< 0x10000`).
  - `r8d`: `Tag` (32-bit pool tag).
  - `r9d`: `PreferredNode` (`0x80000000` = `MM_ANY_NODE_OK`, else explicit node index; selects per-node heap descriptor from table `0xe6bf00`, stride `0x20c0`, bounded by `0xe6bed0`).
- **Argument count**: **`4`** (verified zero accesses to `[rbp + >=0x188]` or `[rsp + >=0x290]`; **not** `_NB_FAST_ARGC_GT4`).
- **Return**: `PVOID` in `rax` (`r13`, single `ret` at `0x2d59aa`). `preserve_rax`: **not required**. Captures `[entry_rsp]`: **No**.
- **Native stack frame**: `7` pushes (`0x38`) + `sub rsp, 0x230` (`0x230`) = **`0x268` bytes (`616 B`)** (no `__security_cookie`).
- **Special CPU / sync ops**: `13× cr8`, `15× gs:[0x20 / 0x188 / 0x1a4]`, `55× lock`, `13× xmm` moves; **zero** `cli`/`sti`, **zero** `int 0x29`.

### 4.3 External Callees (62 total) & Key Globals (40 total)
- **Exported callees (7)**: `KeAcquireInStackQueuedSpinLock` (`0x28c4c0`), `KeReleaseInStackQueuedSpinLock` (`0x25f570`), `ExRaiseStatus`/`RtlRaiseStatus` (`0x2b92d0`), `KeBugCheckEx` (`0x4fd130`, ×31), `ExpInterlockedPopEntrySList` (`0x6b7290`), `ExpInterlockedPushEntrySList` (`0x6b72d0`), `InterlockedPushListSList` (`0x6b7340`).
- **Notable internal callees (55)**: `0x6c3a40` (×7, DVRT `sym=7`), `0x2d1c8c` (×4, heap failure reporter), `0x34c570`/`0x35258c`/`0x353c00`/`0x353f14`/`0x354c84`/`0x3550e8`/`0x35532c`/`0x355e6c` (Segment Heap VS/LFH), `0x3b5d90`/`0x3b6500`/`0x3b6720`/`0x3b6ca0`/`0x3b6d70`/`0x3b6ef0`/`0x3b6f9c` (pool big-page/tracking), `0x4f5088`/`0x4f50ec`/`0x4f5d74` (IRQL tracking), `0xb82080` (`POOLCODE`, ×5), `0xbb6fd0`/`0xbb76ec` (`PAGEVRFY`).
- **Key globals**: `0xe28340`/`0xe28348`/`0xe28368` (Segment Heap XOR keys), `0xe685c8`/`0xe685d0` (pool address lookup base), `0xe6bed0`/`0xe6bf00` (NUMA node pool table, stride `0x20c0`), `0xefab60..0xefab88` & `0xefeba0..0xefebb8` (pool accounting/tracker globals), `0xf0d498`, `0xfc6c10` (pool policy flags, bit `10`), `0xfc6c68` (special-pool/verifier gate).

### 4.4 Recommendation for `0x2d1f00`
At `16,164 B` with `62` callees, `55` `lock` operations, `31` `KeBugCheckEx` sites, and Segment Heap LFH/VS/big-page/verifier paths inlined into one function, **defer monolithic clean-room replacement**: keep native `.text` (or split into LFH-fastpath, VS-fastpath, and large-page/tracker sub-specs after the `0x268b90`/`0x8fc054` frame-bloat fixes are measured). Note: `ExAllocatePool2` (`0xb800f0`) validates `POOL_FLAGS` bits `0x1c0` and routes via `0x2d1e40` into this backend family.

---

## 5. New HAL / Compiler Ops Required for Lowering

| Op / Capability | Needed by | Notes |
|---|---|---|
| `pushfq` + `cli` / `sti` | `0x268b90` | Unconditional `sti` when saved `IF != 0` after `0x279dd0` |
| `cr8` read/write (`HIGH_LEVEL = 0x0f`) | `0x268b90`, `0x2d1f00` | Paired with `0x4f50ec`/`0x4f5088` when `0xfc6d60 != 0` |
| `gs:[0x20]` / `gs:[0x188]` / `gs:[0x1a4]` | `0x268b90`, `0x2d1f00` | `KPRCB`, `KTHREAD`, processor number |
| `lock bts` / `lock and` / `lock cmpxchg` + `pause` | `0x268b90`, `0x2d1f00` | Bit-0 spinlock + bit-21 `*(KPRCB+0x8eb8)` clear |
| `call_va5` / `call_va6` / `call_va8` | `0x268b90` (`0x26aa6c` 5, `0x429bc0` 6), `0x8fc054` (`0xa77dd4` 5, `0x8fad28` 5, `0x6aaa10` 6, `0x8ee250` 8) | Required if replacing these functions directly |
| `buf_ptr` (stack `0x108 B` / `0xa0 B` / `0x48 B`) | `0x268b90`, `0x8fc054` | Needed to shrink `alloca` below native frame size |
| `rdtsc` + `rdmsr`/`wrmsr 0x6a2` | `0xc191c8` only | Not needed if `0xc191c8` remains native in `INIT` |
| `__security_cookie` / `0x6a9380` | `0x268b90`, `0xc191c8` | Standard stack-cookie check on native boundary |

## 6. Provenance & Verification Status
- Compatibility matrix status: **spec-only (`not yet measured`)** — no Blood/Rust implementation edits made in this analyst pass.
- Clean-room note: internal helper names marked as roles are `decompiler-derived` descriptions of observed behavior on `10.0.26100.9457`; verify against differential/QEMU boot runs before claiming parity.
