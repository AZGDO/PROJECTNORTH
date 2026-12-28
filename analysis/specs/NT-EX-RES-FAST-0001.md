# NT-EX-RES-FAST-0001 — Clean-room behavioral spec (Batch 29: `ExAcquireResourceSharedLite`)

Primary evidence class:
- `ExAcquireResourceSharedLite` (`0x21b3c0`, 7 contiguous chained `.pdata` chunks `0x21b3c0..0x21b837`, `1,143 B`): `official` (WDK `ExAcquireResourceSharedLite` contract) + `decompiler-derived` (Win11 26H2 `10.0.26100.9457` `ntoskrnl.exe`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`, zero base `.reloc` overlaps, zero DVRT overlaps, zero RIP-relative globals).

## Signature & ABI
- `BOOLEAN ExAcquireResourceSharedLite(PERESOURCE Resource, BOOLEAN Wait)`
- `rcx`: `Resource` (non-null assumed; dereferenced at `+0x1a` with no null check).
- `dl`: `Wait` (byte boolean; tested non-zero).
- Return: `BOOLEAN` in `al` (`0` or `1`, zero-extended on fast-resource paths; legacy path returns `0x21b840`'s `BOOLEAN`).
- `preserve_rax`: `0` (not required).

## Internal / Exported Callees (RVAs relative to `nt_base`)
| RVA | Role |
|---|---|
| `0x21b840` | Legacy `ERESOURCE` shared-acquire `(Resource, Wait) -> BOOLEAN` |
| `0x4fd130` | `KeBugCheckEx(code, p1, p2, p3, p4)` |
| `0xb800f0` | `ExAllocatePool2(0x40, 0x28, 0x454f5246)` (`'FROE'` LE, non-paged) |
| `0xb80870` | `ExFreePoolWithTag(owner, 0)` |
| `0x219a30` | AutoBoost lock-entry lookup/acquire `(Resource, 0) -> ab_entry` |
| `0x21aa60` | Fast-resource slow/contended shared acquire `(Resource, owner, ab, thread, Wait ? 0x0a : 0x02) -> BOOLEAN` |
| `0x21cc50` | `ExIsFastResourceHeldExclusive(Resource) -> BOOLEAN` |
| `0x21ce30` | Links AutoBoost entry into owner entry `(owner, ab, 1)` |
| `0x4180a0` | Thread lock-list head insert `(thread, Resource, 0, owner)` into `thread+0x6b8` |
| `0x279dd0` | Deferred PRCB work check `(kprcb)` when bit 21 (`0x200000`) was cleared in `*[kprcb+0x8eb8]` |

## Behavioral Contract
1. Read `flag = *(u16*)(Resource + 0x1a)` and `max_irql = (Wait == 0) ? 2 : 1`.
   - If `(flag & 0x41) == 0x01`: `KeBugCheckEx(0x1c6, 0x0f, Resource, 0, 0)`.
   - If `(flag & 0x01) == 0`: return `0x21b840(Resource, Wait)`.
2. Pre-allocation validation (`(flag & 0x41) == 0x41`):
   - `irql = cr8`, `thread = gs:[0x188]`.
   - `irql > max_irql` -> `KeBugCheckEx(0x1c6, 0x00, irql, max_irql, 0)`.
   - `irql >= 2 && (gs:[0x3a3c] & 0x10001) != 0` -> `KeBugCheckEx(0x1c6, 0x05, 0, 0, 0)`.
   - `(*(u8*)(thread + 0xc0) & 0x02) != 0` -> `KeBugCheckEx(0x1c6, 0x06, 0, 0, 0)` (note: omits `flag & 0x08` exemption on pre-alloc check, matching target build quirk).
   - `irql < 1 && (*(u32*)(thread + 0x74) & 0x400) == 0 && *(u32*)(thread + 0x1e4) == 0` -> `KeBugCheckEx(0x1c6, 0x07, 0, 0, 0)`.
3. Owner-entry allocation: loop `owner = ExAllocatePool2(0x40, 0x28, 0x454f5246)` until non-null; zero all `0x28` bytes; set `owner+0x25 |= 0x01`; set `owner+0x10 = thread`.
4. Post-allocation validation (`flag = *(u16*)(Resource + 0x1a)`, `irql = cr8`, `thread = gs:[0x188]`):
   - `(flag & 0x01) == 0` -> `KeBugCheckEx(0x1c6, 0x03, Resource, 0, 0)`.
   - `irql > max_irql` -> `KeBugCheckEx(0x1c6, 0x00, irql, max_irql, 0)`.
   - `irql >= 2 && (gs:[0x3a3c] & 0x10001) != 0` -> `KeBugCheckEx(0x1c6, 0x05, 0, 0, 0)`.
   - `(flag & 0x08) == 0 && (*(u8*)(thread + 0xc0) & 0x02) != 0` -> `KeBugCheckEx(0x1c6, 0x06, 0, 0, 0)`.
   - `irql < 1 && (*(u32*)(thread + 0x74) & 0x400) == 0 && *(u32*)(thread + 0x1e4) == 0` -> `KeBugCheckEx(0x1c6, 0x07, 0, 0, 0)`.
   - `(*(u64*)(owner + 0x10) & ~1) != thread` -> `KeBugCheckEx(0x1c6, 0x09, owner, 0, 0)`.
   - `(*(u8*)(owner + 0x25) & 0x02) == 0 && *(u64*)(owner + 0x18) != 0 && *(u64*)(owner + 0x18) != Resource` -> `KeBugCheckEx(0x1c6, 0x02, owner, 0, 0)`.
5. AutoBoost acquisition: `ab = 0x219a30(Resource, 0)` (when `*(u8*)(owner + 0x24) == 0`, always true for freshly zeroed `owner`).
6. Shared acquire loop:
   - Read `cur = *(u64*)Resource`.
   - If `(cur & 0x03) != 0`: call slow path `acquired = 0x21aa60(Resource, owner, ab, thread, Wait ? 0x0a : 0x02)`.
   - Else compute `next = (cur & 3) | ((cur + 4) & ~3)` and attempt `lock cmpxchg` on `*(u64*)Resource`. Retry on mismatch.
   - On CAS success:
     1. If `owner != Resource + 0x40`, store `*(u64*)(owner + 0x18) = Resource`.
     2. Store `*(u32*)(owner + 0x20) = 1`.
     3. Store `*(u64*)(owner + 0x10) = thread`.
     4. Call `0x21ce30(owner, ab, 1)`.
     5. Execute `cli` (unconditional, matching target build contract).
     6. Call `0x4180a0(thread, Resource, 0, owner)`.
     7. Read `kprcb = gs:[0x20]`, `pending_ptr = *(u64*)(kprcb + 0x8eb8)`; if non-null, CAS-clear bit 21 (`0x200000`) in `*(u32*)pending_ptr`, and if bit 21 was set in the winning `old`, call `0x279dd0(kprcb)`.
     8. Execute `sti` (unconditional).
     9. Set `acquired = 1`.
7. Cleanup & return: if `acquired == 0 || ExIsFastResourceHeldExclusive(Resource) != 0`, call `ExFreePoolWithTag(owner, 0)`. Return `acquired`.

## Target Build Notes & Uncertainties
- Build-specific offsets (`ERESOURCE+0x1a`/`+0x40`, `KTHREAD+0x74`/`+0xc0`/`+0x1e4`/`+0x6b8`, `KPRCB+0x3a3c`/`+0x8eb8`) apply to Win11 26H2 `10.0.26100.9457`.
- Observed quirk (`QUIRK-EX-RES-0001`): pre-alloc check omits `flag & 0x08` exemption, and fast-path `cli`/`sti` unconditionally enables `IF` on exit.
- Evidence class of internal helper semantics: `decompiler-derived`; requires differential/KVM boot verification against Windows.
