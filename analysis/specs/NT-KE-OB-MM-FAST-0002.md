# NT-KE-OB-MM-FAST-0002 — Clean-room behavioral spec (Batch 26: 0x7f(8) stack frames)

Primary evidence class: `decompiler-derived` (behavioral extraction from Win11 26H2 `10.0.26100.9457` `ntoskrnl.exe`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`, zero DVRT imm64 constants).

## Functions

### `sub_1404ef020` (`0x4ef020`) — Feature flag query with fallback
- Reads 32-bit state word `w` from global slot `image_base + 0x00FC_3EC8` (zero-extended to `u64`).
- If bit 1 (`0x2`) of `w` is set, returns `w & 1`.
- Otherwise calls `image_base + 0x005C_5AE8(w as u64, 0)` and returns its 32-bit result.
- Stack frame impact vs lifted IR: `-32 B` on `v56_opt16b` DUMP 5.

### `sub_140a712cc` (`0xa712cc`) — Conditional sub-object dispatch under rundown/lock
- Inputs: `(arg1: u64, obj: u64) -> u32`.
- Reads `sub = *(u64*)(obj + 0x7B8)`. If `sub == 0`, returns `0` (`STATUS_SUCCESS`).
- Reads current `KTHREAD` from `gs:[0x188]`.
- Calls `image_base + 0x0040_E620(obj, thread)`.
- Reads `tag = *(u32*)(obj + 0x7D0)`.
- Calls `image_base + 0x0027_A550(obj, thread)`.
- Calls `image_base + 0x0021_FE20(sub + 0x38)` returning `u8` (boolean).
- If zero, returns `0xC000_0056` (`STATUS_DELETE_PENDING`).
- Otherwise calls `image_base + 0x0077_D64C(arg1, sub, tag)` and `image_base + 0x003C_B2F0(sub + 0x38)`, then returns `0`.
- Stack frame impact vs lifted IR: `-80 B` on `v56_opt16b` DUMP 4 & 5.

### `sub_1409fa0e0` (`0x9fa0e0`) — Try-lock object header and bias reference count
- Inputs: `(ptr: u64) -> u8`.
- Computes `lock = ptr - 0x10`.
- Acquires AutoBoost tracking entry via `sub_140219a30(lock, 0)` (note: target third parameter `r8=1` is ignored by `sub_140219a30`).
- Atomically tests-and-sets bit 0 of `*(u64*)lock`.
- If bit 0 was already set:
  - If `entry != 0`, cancels entry via `image_base + 0x0027_8E10(lock, entry)`.
  - Returns `0`.
- Otherwise:
  - If `entry != 0`, writes `1u8` to `*(u8*)(entry + 0x0A)`.
  - Sets bit 0 of `*(u8*)(ptr - 0x20)`.
  - Atomically adds `0x10000` to `*(i64*)(ptr - 0x18)`; computes updated count `new_cnt = old + 0x10000`.
  - If `new_cnt <= 0` (signed 64-bit), invokes `KeBugCheckEx(0x18, 0, ptr, 0x27, new_cnt)`.
  - Returns `1`.
- Stack frame impact vs lifted IR: `-96 B` on `v56_opt16b` DUMP 6.

### `sub_140222740` (`0x222740`) — Record weighted accounting sample under spinlock and queue DPC if over threshold
- Inputs: `(group: u64, node: u64) -> void`.
- Copies `*(u8*)(node + 0x204)` to `*(u8*)(node + 0x724)`, `*(u32*)(node + 0x54)` to `*(u32*)(node + 0x6FC)`, and `*(u8*)(node + 0x205)` to `*(u8*)(node + 0x725)`.
- Computes `max_val = max(*(u32*)(node + 0x50), *(u32*)(node + 0x54))` and sets `*(u8*)(node + 0x726) = (max_val >= *(u32*)(image_base + 0x00FC_5374))`.
- Zeroes `*(u64*)(node + 0x708)` and `*(u64*)(node + 0x710)`, reads `idx = *(u16*)(group + 0x2C6)`, stores `*(u16*)(node + 0x710) = idx`.
- Reads table `tbl = *(u64*)(node + 0x240)`; if `idx < *(u16*)tbl`, stores `*(u64*)(tbl + 8*idx + 8)` to `*(u64*)(node + 0x708)`.
- Reads `cap = *(u32*)(image_base + 0x00F2_2998)`; if `*(u32*)(node + 0x6FC) > cap`, clamps `*(u32*)(node + 0x6FC) = cap`.
- Acquires spinlock bit 0 at `*(u64*)(group + 0x300)` using `lock bts`, backing off on contention using `*(u32*)(image_base + 0x00FC_52AC)`, `*(u32*)(image_base + 0x00FC_6AF8) & 0x40`, `0x0022_B560`, `0x0022_B530`, and `pause`.
- Under the lock:
  - Copies `*(u64*)(group + 0x308)` to `*(u64*)(node + 0x700)`.
  - Increments `*(u32*)(group + 0x310)`.
  - Adds `eff = *(u32*)(node + 0x6FC) as u64` to `*(u64*)(group + 0x318)`.
  - ORs `*(u64*)(node + 0x708)` into `*(u64*)(group + 0x6E0)`.
  - Computes bucket index `slot = b725 + ((b726 + 2 * b724) * 8)` and adds `eff` to `*(u64*)(group + 0x360 + slot * 8)`.
  - If `cap != 0 && *(u64*)(group + 0x318) > cap`:
    - Looks up `kidx = ((*(u16*)(group + 0x2C6) as u64) << 6) + (*(u8*)(group + 0x2C1) as u64)`.
    - Reads `proc_idx = *(u32*)(*(u64*)(image_base + 0x00F2_2AD8) + kidx * 4)`.
    - Reads `sub = *(u64*)(*(u64*)(image_base + 0x00FC_8C80 + proc_idx * 8) + 0xC0)`.
    - If `(*(u64*)(sub + 0x60) & !*(u64*)(sub + 0x50)) != 0` and `*(u8*)(group + 0x314) == 0`, sets `*(u8*)(group + 0x314) = 1` and calls `KeInsertQueueDpc(group + 0x320, 0, 0)` (`image_base + 0x0021_1450`).
- Atomically clears `*(u64*)(group + 0x300)` to `0`.
- Stack frame impact vs lifted IR: `-96 B` on `v56_opt16b` DUMP 1 & 2.

## Verification
- Pure helpers tested via `blood test` (`acct_bucket_index`, `ref_bias_ok`).
- No DVRT-patched imm64 values used.
- All RVAs verified against Win11 26H2 `10.0.26100.9457` `fear_native_manifest.tsv`.
