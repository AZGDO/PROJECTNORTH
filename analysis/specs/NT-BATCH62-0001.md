# NT-BATCH62-0001 — Clean-Room Behavioral Specifications (IPv4/IPv6 Converters + Ex Siblings, LZNT1 Chunk Helpers, AVL GenericTable, `RtlIsNameLegalDOS8Dot3`, `RtlExpandHashTable`, `RtlConvertSidToUnicodeString`)

| Field | Value |
|---|---|
| Spec ID | `NT-BATCH62-0001` (items `NT-BATCH62-0001`..`NT-BATCH62-0016`, plus skipped async helper `0xa31f70` and adjacent catalog) |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (direct PE/export/PDATA/reloc/DVRT audit + machine-code behavior analysis; `official` noted for WDK-documented prototypes and NTSTATUS meanings; prose, tables, state transitions, and verified test vectors only — zero pseudocode or disassembly) |
| Clean-room status | Spec complete; ready for clean-room reimplementation (`batch62`) |

> [!NOTE]
> **Relocation, DVRT & unwind audit:** All 13 requested targets (and all 4 adjacent `ExA`/`ExW` siblings) have **0 base `.reloc` overlaps** and **0 DVRT hits** (`LoadConfig` size `0x148`, `dvrt_off = 0x1051c500`, `dvrt_sec = 0`). Handler `0x5038d4` used by `RtlIpv4StringToAddress{W,A}`, `RtlIpv6AddressToStringEx{A,W}`, `RtlIsNameLegalDOS8Dot3`, and `RtlConvertSidToUnicodeString` is pure `__GSHandlerCheck` (stack-cookie check only — no `__try/__except` or `__finally`). Zero targets acquire locks. Target `0xa31f70` (`LZNT1DecompressFragment`) is **deferred/skipped** because it constructs a stack `KEVENT`, performs `lock xadd` refcounting, calls `ExQueueWorkItem` via `0x398858` on kernel-mode buffers, and waits with `KeWaitForSingleObject`; its pure synchronous chunk-decompressor callee `0x6b7d70` is noted as a clean alternative.

---

## 1. Summary Matrix (Specced vs. Skipped/Deferred)

### 1.1 Specced (12 Requested + 4 `ExA`/`ExW` Siblings — Pure, No SEH, No Locks)

| Spec ID | RVA | Name | Section / Chunks | Native Size (`.pdata`) | Caller Pay / Nat | `argc` | Flags | SEH / `/GS` | External / Internal Callees | Verdict |
|---|---|---|---|---:|---|---:|---|---|---|---|
| `NT-BATCH62-0001` | `0x480dc0` | `RtlIpv4StringToAddressW` | `.text` / 2 ch *(cold `0x6f3da6..0x6f3de5`)* | **716 B** | 722 B / 715 B | **4** | none | None / `/GS` (`0x5038d4`) | `0x5023d0` (wctype), `0x6a9380` (GS) | **Clean — Rewrite** |
| `NT-BATCH62-0002` | `0x4995c0` | `RtlIpv4StringToAddressA` | `.text` / 2 ch *(cold `0x6f64d8..0x6f650b`)* | **669 B** | 707 B / 668 B | **4** | none | None / `/GS` (`0x5038d4`) | `0x500130` (isascii), `0x500150` (`isdigit`), `0x500240` (`isxdigit`), `0x500180` (`islower`), `0x6a9380` (GS) | **Clean — Rewrite** |
| `NT-BATCH62-0003` | `0x480c50` | `RtlIpv4StringToAddressExW` *(sibling)* | `.text` / 2 ch *(cold `0x6f3d2e..0x6f3da5`)* | **468 B** | — | **4** | none | None / No | `0x480dc0`, `0x5023d0` | **Clean — Rewrite** |
| `NT-BATCH62-0004` | `0x5eaa50` | `RtlIpv4StringToAddressExA` *(sibling)* | `.text` / 1 ch | **457 B** | — | **4** | none | None / No | `0x4995c0`, `0x500130`, `0x500150`, `0x500240`, `0x500180` | **Clean — Rewrite** |
| `NT-BATCH62-0005` | `0x466d60` | `RtlIpv6AddressToStringA` | `.text` / 1 ch | **691 B** | 505 B / 690 B | **2** | none | None / No | `0x505910` (`sprintf_s`) | **Clean — Rewrite** |
| `NT-BATCH62-0006` | `0x481740` | `RtlIpv6AddressToStringW` | `.text` / 1 ch | **708 B** | 500 B / 707 B | **2** | none | None / No | `0x5045f0` (`swprintf_s`) | **Clean — Rewrite** |
| `NT-BATCH62-0007` | `0x466c30` | `RtlIpv6AddressToStringExA` *(sibling)* | `.text` / 1 ch | **285 B** | — | **5** | **`GT4`** | None / `/GS` (`0x5038d4`) | `0x466d60`, `0x505910`, `0x6c3640` (`memmove`), `0x6a9380` | **Clean — Rewrite** |
| `NT-BATCH62-0008` | `0x4815f0` | `RtlIpv6AddressToStringExW` *(sibling)* | `.text` / 1 ch | **325 B** | — | **5** | **`GT4`** | None / `/GS` (`0x5038d4`) | `0x481740`, `0x5045f0`, `0x6c3640`, `0x6a9380` | **Clean — Rewrite** |
| `NT-BATCH62-0009` | `0x794110` | *(internal)* `LZNT1DescribeChunk` | `PAGE` / 1 ch | **205 B** | 162 B / 204 B | **4** | none | None / No | *(leaf — zero calls)* | **Clean — Rewrite** |
| `NT-BATCH62-0010` | `0x7941f0` | *(internal)* `LZNT1ReserveChunk` | `PAGE` / 1 ch | **346 B** | 317 B / 345 B | **4** | none | None / No | `0x794110`, `0x6c3640` (`memmove`) | **Clean — Rewrite** |
| `NT-BATCH62-0011` | `0x3f17e0` | `RtlInsertElementGenericTableAvl` | `.text` / 1 ch | **570 B** | 632 B / — | **4** | none | None / No | `0x3f2160` (rebalance), `0x6c3640`, `0x6b77f0` (CFG), fast-path callbacks | **Clean — Rewrite** |
| `NT-BATCH62-0012` | `0x3f1a20` | `RtlDeleteElementGenericTableAvl` | `.text` / 1 ch | **788 B** | 672 B / — | **2** | none | None / No | `0x3f2160` (rebalance), `0x6b77f0` (CFG), fast-path callbacks | **Clean — Rewrite** |
| `NT-BATCH62-0013` | `0x3f1d40` | `RtlDeleteElementGenericTableAvlEx` | `.text` / 1 ch | **646 B** | 520 B / — | **2** | none | None / No | `0x3f2160` (rebalance), `0x6b77f0` (CFG), fast-path callbacks | **Clean — Rewrite** |
| `NT-BATCH62-0014` | `0x899680` | `RtlIsNameLegalDOS8Dot3` | `PAGE` / 1 ch | **466 B** | 555 B / — | **3** | none | None / `/GS` (`0x5038d4`) | `0x89a2b0`, `0x2c0d70`, `0x89ac20`, `0x6a9380` | **Clean — Rewrite** |
| `NT-BATCH62-0015` | `0x4251a0` | `RtlExpandHashTable` | `.text` / 2 ch *(cold `0x6ecca4..0x6eccad`)* | **462 B** | 531 B / — | **1** | none | None / No | `0x4253d0`, `0x48d7d0`, `0xb800f0` (`ExAllocatePool2`), `0xb80870` (`ExFreePoolWithTag`), `0x6c3a40` (`memset`) | **Clean — Rewrite** |
| `NT-BATCH62-0016` | `0x964680` | `RtlConvertSidToUnicodeString` | `PAGE` / 8 ch | **633 B** | 683 B / — | **3** | none | None / `/GS` (`0x5038d4`) | `0x966260` (`RtlValidSid`), `0x505f80` (`wcscpy_s`), `0x505ee0` (`wcscat_s`), `0x964900` (`RtlIntegerToUnicode`), `0x9664f4`, `0x40c3b0` (`RtlCopyUnicodeString`), `0x9cee20` (`RtlCreateUnicodeString`), `0x6a9380` | **Clean — Rewrite** |

*(1 B discrepancy between caller-reported native sizes and `.pdata` `end - begin` reflects inclusive end-byte accounting.)*

### 1.2 Skipped / Deferred (1 Requested)

| RVA | Name | Section / Chunks | `.pdata` Size | `argc` | SEH / `/GS` | Reason Skipped |
|---|---|---|---:|---:|---|---|
| `0xa31f70` | *(internal)* `LZNT1DecompressFragment` | `PAGE` / 1 ch (`0xa31f70..0xa3220e`) | **670 B** *(865 B pay / 669 B nat)* | **8** (`GT4`) | None (`flags=0`) | **Async worker + `KEVENT` + `lock xadd`:** Initializes a stack notification `KEVENT` (`KeInitializeEvent` `0x413860`), sets a refcount `[rbp-0x18] = 1`, dispatches compressed chunks through `0x398858` (which for kernel buffers `> 0x7fffffff0000` allocates from lookaside `0xe282c0`, increments the refcount with `lock inc`, calls `KeQueryPriorityThread` `0x398950`, and calls `ExQueueWorkItem` `0x2bbda0` targeting worker `0x4496c0`), then unconditionally runs `lock xadd [rbp-0x18], -1`, `KeSetEvent` (`0x25b3e0`), and `KeWaitForSingleObject` (`0x217eb0`). A pure synchronous rewrite using `0x6b7d70` (2,918 B, leaf LZNT1 chunk decompressor using tables `0x1f000`/`0x1f044`) is semantically equivalent if `batch59` G2 needs a sync fallback. |

---

## 2. Adjacent Export Catalog (Not Specced in This Batch)

| RVA | Size | Chunks | Section | Export |
|---|---:|---:|---|---|
| `0x47b950` | 77 B | 1 | `.text` | `RtlIpv4AddressToStringA` |
| `0x47c4d0` | 253 B | 1 | `.text` | `RtlIpv4AddressToStringExA` |
| `0x467fe0` | 79 B | 1 | `.text` | `RtlIpv4AddressToStringW` |
| `0x467f00` | 205 B | 1 | `.text` | `RtlIpv4AddressToStringExW` |
| `0x4a9a00` | 1,298 B | 2 | `.text` | `RtlIpv6StringToAddressA` |
| `0x5eac20` | 665 B | 1 | `.text` | `RtlIpv6StringToAddressExA` |
| `0x47bde0` | 1,170 B | 2 | `.text` | `RtlIpv6StringToAddressW` |
| `0x47bbb0` | 689 B | 2 | `.text` | `RtlIpv6StringToAddressExW` |
| `0x466530` | 89 B | 1 | `.text` | `RtlInitializeGenericTableAvl` |
| `0x40c430` | 241 B | 4 | `.text` | `RtlLookupElementGenericTableAvl` |
| `0x3ed710` | 91 B | 1 | `.text` | `RtlEnumerateGenericTableAvl` |
| `0x498600` | 281 B | 2 | `.text` | `RtlGetElementGenericTableAvl` |
| `0x3ed7d0` | 144 B | 1 | `.text` | `RtlLookupFirstMatchingElementGenericTableAvl` |
| `0x48d690` / `0x5e70c0` | 26 B / 15 B | 1 | `.text` | `RtlCreateHashTable` / `RtlCreateHashTableEx` |
| `0x425060` | 310 B | 1 | `.text` | `RtlContractHashTable` |
| `0x48d820` | 127 B | 1 | `.text` | `RtlDeleteHashTable` |

---

## 3. IPv4 String-to-Address Family (`NT-BATCH62-0001`..`0004`)

### 3.1 Shared Character Classification Helpers
- **`0x5023d0(ch: u16, mask: u16) -> u32`** (used by `W` and `ExW`): returns `0` if `ch >= 0x100`; otherwise reads `u16` from the wctype table pointed to by global `0xe00008` (resolves to `0x1f402`) and returns `table[ch] & mask`. Verified masks:
  - `0x02` (`_LOWER`): `'a'..='z'`
  - `0x04` (`_DIGIT`): `'0'..='9'`
  - `0x80` (`_HEX`): `'0'..='9'`, `'A'..='F'`, `'a'..='f'`
- **`A` / `ExA` helpers:** `0x500130(ch: i32) -> u32` returns `1` iff `(ch as u32) < 0x80` (`__isascii`); `0x500150` is `isdigit`; `0x500240` is `isxdigit`; `0x500180` is `islower`.
- **Parity:** For all callers (`ch < 0x80`), `W` and `A` accept the exact same ASCII character classes.

### 3.2 `NT-BATCH62-0001` (`0x480dc0` `RtlIpv4StringToAddressW`) & `NT-BATCH62-0002` (`0x4995c0` `RtlIpv4StringToAddressA`)
- **Prototypes (`official`, 4 args):**
  - `RtlIpv4StringToAddressW(s: *const u16, strict: u8, terminator: *mut *const u16, addr: *mut u32) -> i32`
  - `RtlIpv4StringToAddressA(s: *const u8, strict: u8, terminator: *mut *const u8, addr: *mut u32) -> i32`
- **No NULL checks:** Dereferences `s`, `terminator`, and (on success) `addr` directly.
- **No aliasing hazard:** Reads `s`, writes `*terminator` and `*addr` only at exit.
- **Exact behavioral contract:**
  1. Parse up to 4 dot-separated `u32` components (`parts[0..4]`):
     - Default `base = 10`, `val = 0`, `seen_digit = false`.
     - If `*p == '0'`: advance `p += 1`.
       - If `*p` is ASCII decimal digit (`'0'..='9'`): set `base = 8`.
       - Else if `*p` is `'x'` or `'X'` (`(ch - 0x58) & !0x20 == 0`): set `base = 16`, advance `p += 1`.
       - Else: set `seen_digit = true` (bare zero component).
     - If `strict != 0 && base != 10`: write `*terminator = p` and return `STATUS_INVALID_PARAMETER` (`0xC000000D`). *(Note: for `"0x..."` in strict mode, `p` points **after** `"0x"`; for `"01..."`, `p` points **after** `'0'`.)*
     - Digit accumulation loop:
       - If `*p != 0`, ASCII digit, and `(*p - '0') < base`: compute `next = val.wrapping_mul(base).wrapping_add(ch - '0')`.
       - Else if `base == 16`, ASCII hex digit: `sub = if is_lower(ch) { 0x61 } else { 0x41 }`; compute `next = (val.wrapping_shl(4)).wrapping_sub(sub).wrapping_add(10 + ch)`.
       - Else break loop.
       - **Overflow quirk (`QUIRK-IP-0001`):** Rejects with `0xC000000D` (`*terminator = p`) **only if `next < val` (wrapping `u32`)** — does *not* check true `u32` multiplication overflow! Thus `"0x111111111"` succeeds with wrapped value `0x11111111`, while `"4294967296"` (`429496729 * 10 + 6 = 0 < 429496729`) fails with `term = 9`.
       - Update `val = next`, `seen_digit = true`, `p += 1`.
     - If `*p == '.'`: if already 3 dots (`parts.len() >= 3`), fail (`*terminator = p`, `0xC000000D`); store `val`, advance `p += 1`; if `!seen_digit`, fail (`*terminator = p`, `0xC000000D`); continue to next component.
     - Else: if `!seen_digit`, fail (`*terminator = p`, `0xC000000D`); store `val`; break.
  2. Component count assembly (all values assembled in host order, then byte-swapped with `bswap` to network byte order before writing `*addr`):
     - If `strict != 0 && count != 4`: fail (`*terminator = p`, `0xC000000D`).
     - `count == 1`: `host = parts[0]` (any `u32`).
     - `count == 2`: require `parts[0] <= 0xFF && parts[1] <= 0xFFFFFF`; `host = (parts[0] << 24) | parts[1]`.
     - `count == 3`: require `parts[0] <= 0xFF && parts[1] <= 0xFF && parts[2] <= 0xFFFF`; `host = (parts[0] << 24) | (parts[1] << 16) | parts[2]`.
     - `count == 4`: require all 4 `<= 0xFF`; `host = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]`.
  3. On success: write `*terminator = p` (points to the first unconsumed character — need NOT be `'\0'`!), write `*addr = host.swap_bytes()`, return `0`.
  4. On failure: `*addr` is **untouched**; `*terminator = p`; return `0xC000000D`.

### 3.3 `NT-BATCH62-0003` (`0x480c50` `RtlIpv4StringToAddressExW`) & `NT-BATCH62-0004` (`0x5eaa50` `RtlIpv4StringToAddressExA`)
- **Prototypes (`official`, 4 args):**
  - `RtlIpv4StringToAddressExW(s: *const u16, strict: u8, addr: *mut u32, port: *mut u16) -> i32`
  - `RtlIpv4StringToAddressExA(s: *const u8, strict: u8, addr: *mut u32, port: *mut u16) -> i32`
- **Validation:** If `s == NULL || addr == NULL || port == NULL`, return `0xC000000D`.
- Calls `RtlIpv4StringToAddress{W,A}(s, strict, &term, addr)`. If return status `< 0`, return `0xC000000D` (note: `*addr` untouched).
- Inspects `*term`:
  - If `*term != ':'`: if `*term != '\0'`, return `0xC000000D`; else write `*port = 0` and return `0`.
  - If `*term == ':'`: advance `p = term + 1`.
    - Default `base = 10`, `val = 0`.
    - If `*p == '0'`: advance `p += 1`; if `*p` is `'x'`/`'X'`, set `base = 16` and advance `p += 1`; else set `base = 8`.
    - **QUIRK-IP-0002 (bare `":0"` rejected):** Records `first = *p` *after* the prefix logic above. Loops until `*p == '\0'`. On reaching `'\0'`, if `first == '\0'`, returns `0xC000000D`! Thus `"1.2.3.4:0"` and `"1.2.3.4:0x"` both **fail**, while `"1.2.3.4:00"` succeeds with port `0`.
    - Every character before `'\0'` must be a valid digit in `base` (ASCII decimal `< base`, or ASCII hex if `base == 16`), with checked `u32` result `<= 0xFFFF`; otherwise returns `0xC000000D`. *(Note: `strict` is **not** applied to port base — octal/hex ports are always accepted.)*
    - On success: writes `*port = (val as u16).rotate_right(8)` (network byte order) and returns `0`.
    - On failure after parsing IPv4: `*addr` already holds the parsed IPv4 address!

### 3.4 Verified Test Vectors (IPv4)
| Input | `strict` | `StrToAddr` `(status, addr_u32_le, term_idx)` | `StrToAddrEx` `(status, addr_u32_le, port_u16_le)` |
|---|---:|---|---|
| `"192.168.1.1"` | `0` | `(0x00000000, 0x0101a8c0, 11)` | `(0x00000000, 0x0101a8c0, 0x0000)` |
| `"010.0x10.258"` | `0` | `(0x00000000, 0x02011008, 12)` | `(0x00000000, 0x02011008, 0x0000)` |
| `"010.0x10.258"` | `1` | `(0xC000000D, unchanged, 1)` | `(0xC000000D, unchanged, unchanged)` |
| `"0.0.0.0"` | `1` | `(0x00000000, 0x00000000, 7)` | `(0x00000000, 0x00000000, 0x0000)` |
| `"127.1"` | `0` | `(0x00000000, 0x0100007f, 5)` | `(0x00000000, 0x0100007f, 0x0000)` |
| `"127.1"` | `1` | `(0xC000000D, unchanged, 5)` | `(0xC000000D, unchanged, unchanged)` |
| `"0x7f000001"` | `0` | `(0x00000000, 0x0100007f, 10)` | `(0x00000000, 0x0100007f, 0x0000)` |
| `"0x111111111"` | `0` | `(0x00000000, 0x11111111, 11)` *(QUIRK-IP-0001)* | `(0x00000000, 0x11111111, 0x0000)` |
| `"4294967296"` | `0` | `(0xC000000D, unchanged, 9)` | `(0xC000000D, unchanged, unchanged)` |
| `"08.1.1.1"` | `0` | `(0xC000000D, unchanged, 1)` | `(0xC000000D, unchanged, unchanged)` |
| `"1.2.3.4:8080"` | `0` | `(0x00000000, 0x04030201, 7)` | `(0x00000000, 0x04030201, 0x901f)` |
| `"1.2.3.4:0x1f90"` | `0` | `(0x00000000, 0x04030201, 7)` | `(0x00000000, 0x04030201, 0x901f)` |
| `"1.2.3.4:0100"` | `0` | `(0x00000000, 0x04030201, 7)` | `(0x00000000, 0x04030201, 0x4000)` |
| `"1.2.3.4:0"` | `0` | `(0x00000000, 0x04030201, 7)` | `(0xC000000D, 0x04030201, unchanged)` *(QUIRK-IP-0002)* |
| `"1.2.3.4:65536"` | `0` | `(0x00000000, 0x04030201, 7)` | `(0xC000000D, 0x04030201, unchanged)` |
| `"1.2.3.4 "` | `0` | `(0x00000000, 0x04030201, 7)` | `(0xC000000D, 0x04030201, unchanged)` |
| `"1.2.3.4:"` | `0` | `(0x00000000, 0x04030201, 7)` | `(0xC000000D, 0x04030201, unchanged)` |

---

## 4. IPv6 Address-to-String Family (`NT-BATCH62-0005`..`0008`)

### 4.1 `NT-BATCH62-0005` (`0x466d60` `RtlIpv6AddressToStringA`) & `NT-BATCH62-0006` (`0x481740` `RtlIpv6AddressToStringW`)
- **Prototypes (`official`, 2 args):**
  - `RtlIpv6AddressToStringA(addr: *const [u8; 16], buf: *mut u8) -> *mut u8`
  - `RtlIpv6AddressToStringW(addr: *const [u8; 16], buf: *mut u16) -> *mut u16`
- **Buffer contract:** Caller supplies at least `46` characters (`0x2E` bytes for A, `0x5C` bytes for W). Returns pointer to the terminating NUL character written into `buf`. Uses `sprintf_s` (`0x505910`) / `swprintf_s` (`0x5045f0`) bounded against `buf + 46` chars.
- **No NULL checks:** Reads `addr` directly as 8 little-endian `u16` words `w[0..8]` (each represents a big-endian hextet once byte-swapped).
- **Exact behavioral contract (identical for A and W):**
  1. **Fast IPv4-compatible / IPv4-mapped / IPv4-translated prefix check:**
     - If `w[0] == 0 && w[1] == 0 && w[2] == 0 && w[3] == 0 && w[6] != 0`:
       - If `w[4] == 0 && w[5] == 0`: format `"::%u.%u.%u.%u"` from bytes `addr[12..16]`.
       - Else if `w[4] == 0 && w[5] == 0xFFFF`: format `"::ffff:%u.%u.%u.%u"` from bytes `addr[12..16]`.
       - Else if `w[4] == 0xFFFF && w[5] == 0`: format `"::ffff:0:%u.%u.%u.%u"` from bytes `addr[12..16]`.
       - *(Otherwise fall through to step 2.)*
     - **QUIRK-IP-0003:** Because `w[6] != 0` is required, `::0.0.1.2` (`0000:...:0000:0102`) formats as `"::102"`, NOT `"::0.0.1.2"`. Similarly `::ffff:0.0.1.2` formats as `"::ffff:102"`.
  2. **ISATAP suffix check:**
     - Set `nwords = 8`.
     - If `(w[4] & 0xFFFD) == 0 && w[5] == 0xFE5E` (i.e., big-endian hextets `w[4] ∈ {0x0000, 0x0200}` and `w[5] == 0x5EFE`, regardless of `w[0..4]` or `w[6]`): set `nwords = 6`.
  3. **Longest run of zero hextets in `w[0..nwords]`:**
     - Track `[best_s, best_e)` initialized to `(0, 0)`. Update only on **strictly greater** length (`cur_len > best_len`), so ties keep the **first** (leftmost) run.
     - If `best_e - best_s <= 1` (single zero hextet or none): clear `best_s = best_e = 0` (do not compress a single `0`).
  4. **Emit hextets `i = 0..nwords`:**
     - If `best_s <= i < best_e`: emit `"::"` and jump `i = best_e`.
     - Else: if `i != 0 && i != best_e`, emit `":"`. Emit lowercase hex `"{:x}"` (no leading zeros) of `w[i].rotate_right(8)`.
  5. **ISATAP tail:** If `nwords < 8`, append `":%u.%u.%u.%u"` from `addr[12..16]`.
  6. Return pointer to the NUL terminator.
- **String constants in `.rdata`:** `"::"` (`0x6c99f0` A / `0x6c9b00` W), `":"` (`0x6c99e0` A / `0x6c9af0` W), `"%x"` (`0x6c99d0` A / `0x6c9ae0` W), `"::%hs%u.%u.%u.%u"` (`0x6c9990` A / `0x6c9ab0` W), `"ffff:"` (`0x6c99b0` ASCII for both A and W), `""` (`0x6c4600`), `"::ffff:0:%u.%u.%u.%u"` (`0x6c9970` A / `0x6c9b10` W), `":%u.%u.%u.%u"` (`0x6c99c0` A / `0x6c9a40` W).

### 4.2 `NT-BATCH62-0007` (`0x466c30` `RtlIpv6AddressToStringExA`) & `NT-BATCH62-0008` (`0x4815f0` `RtlIpv6AddressToStringExW`)
- **Prototypes (`official`, `argc = 5`, `GT4`):**
  - `RtlIpv6AddressToStringExA(addr: *const [u8; 16], scope_id: u32, port_be: u16, buf: *mut u8, buf_len: *mut u32) -> i32`
  - `RtlIpv6AddressToStringExW(addr: *const [u8; 16], scope_id: u32, port_be: u16, buf: *mut u16, buf_len: *mut u32) -> i32`
  - Register/stack args: `rcx = addr`, `edx = scope_id`, `r8w = port_be`, `r9 = buf`, `[rsp + 0x28] = buf_len`.
- **Validation order:**
  1. If `addr == NULL || buf_len == NULL`: return `0xC000000D`.
  2. If `buf == NULL && *buf_len != 0`: return `0xC000000D`.
  3. **Query-length quirk:** If `buf == NULL && *buf_len == 0`, execution **continues** into the local 65-char stack buffer (`0x41` bytes A / `0x82` bytes W), computes `required = len + 1` (includes NUL), writes `*buf_len = required`, sees `0 < required`, and returns `0xC000000D`.
- **Formatting order:**
  1. If `port_be != 0`: emit `'['` at index 0.
  2. Call `RtlIpv6AddressToString{A,W}(addr, &tmp[if port_be != 0 { 1 } else { 0 }])`.
  3. If `scope_id != 0`: append `"%%%u"` (`0x6c9940` A / `0x6c9a30` W) with `scope_id`.
  4. If `port_be != 0`: append `"]:%u"` (`0x6c9930` A / `0x6c9a20` W) with `port_be.rotate_right(8)`.
  5. Compute `required = chars_written + 1` (including NUL). Save `old_cap = *buf_len`; write `*buf_len = required`.
  6. If `old_cap < required`: return `0xC000000D` (`buf` untouched).
  7. Copy `required` chars (`required` bytes for A, `required * 2` bytes for W) via `RtlCopyMemory` (`0x6c3640`) into `buf` and return `0`.

### 4.3 Verified Test Vectors (IPv6)
| Input (hex bytes) | `AddressToString` Output |
|---|---|
| `00000000000000000000000000000000` | `"::"` |
| `00000000000000000000000000000001` | `"::1"` |
| `00000000000000000000000001020304` | `"::1.2.3.4"` |
| `00000000000000000000000000000102` | `"::102"` *(QUIRK-IP-0003)* |
| `00000000000000000000ffffc0000201` | `"::ffff:192.0.2.1"` |
| `0000000000000000ffff00000a000001` | `"::ffff:0:10.0.0.1"` |
| `fe8000000000000000005efe0a000001` | `"fe80::5efe:10.0.0.1"` |
| `fe8000000000000002005efec0a80102` | `"fe80::200:5efe:192.168.1.2"` |
| `20010db8000000010002000300040005` | `"2001:db8:0:1:2:3:4:5"` |
| `20010000000000010000000000020003` | `"2001::1:0:0:2:3"` *(tie keeps first)* |
| `20010000000000010000000000000002` | `"2001:0:0:1::2"` |
- `Ex(fe80::1, scope=4, port_be=0xbb01)` → `"[fe80::1%4]:443"`, `*buf_len = 16`.
- `Ex(::1, scope=0, port_be=0x5000)` → `"[::1]:80"`, `*buf_len = 9`.

---

## 5. LZNT1 Compression Chunk Helpers (`NT-BATCH62-0009`..`0010`, plus deferred `0xa31f70`)

*(Called by `batch59` G2 format-2 dispatch tables: `RtlDescribeChunk` → `0x794110`, `RtlReserveChunk` → `0x7941f0`, `RtlDecompressFragment` → `0xa31f70`.)*

### 5.1 `NT-BATCH62-0009` (`0x794110` — internal `LZNT1DescribeChunk`)
- **Prototype (4 args, leaf — zero calls):**
  `LZNT1DescribeChunk(comp_buf_ptr: *mut *const u8, end_of_comp_buf: *const u8, chunk_buf: *mut *const u8, chunk_sz: *mut u32) -> i32`
- **Exact behavioral contract:**
  1. Let `cur = *comp_buf_ptr`. Write `*chunk_buf = cur`, `*chunk_sz = 0`.
  2. If `cur > end_of_comp_buf.wrapping_sub(4)` or `*(u16*)cur == 0`: return `STATUS_NO_MORE_ENTRIES` (`0x8000001A`). *(Note: pointer subtraction is unchecked wrapping arithmetic — caller must ensure `end_of_comp_buf >= 4`.)*
  3. Read `hdr: u16 = *(u16*)cur` (little-endian). Compute `sz = (hdr & 0x0FFF) + 3`. Write `*chunk_sz = sz`. Advance `next = cur + sz` and write `*comp_buf_ptr = next`.
  4. If `next > end_of_comp_buf` or `(hdr & 0x7000) != 0x3000`: rewind `*comp_buf_ptr = cur` and return `STATUS_BAD_COMPRESSION_BUFFER` (`0xC0000242`).
  5. **Uncompressed chunk (`hdr & 0x8000 == 0`):**
     - If `sz == 0x1002` (4098 bytes = 2-byte header + 4096-byte payload): advance `*chunk_buf += 2`, subtract `*chunk_sz -= 2` (yielding `4096`), return `0`.
     - Else: rewind `*comp_buf_ptr = cur`, return `0xC0000242`.
  6. **Compressed chunk (`hdr & 0x8000 != 0`):**
     - All-zero-chunk sentinel check: if `sz == 6 && cur[2] == 0x02 && cur[3] == 0x00`: set `*chunk_sz = 0` (leaving `*chunk_buf = cur` and `*comp_buf_ptr = next`).
     - Return `0`.

### 5.2 `NT-BATCH62-0010` (`0x7941f0` — internal `LZNT1ReserveChunk`)
- **Prototype (4 args):**
  `LZNT1ReserveChunk(comp_buf_ptr: *mut *mut u8, end_of_comp_buf: *const u8, chunk_buf: *mut *mut u8, chunk_sz: u32) -> i32`
- **External calls:** `0x794110` (`LZNT1DescribeChunk`), `0x6c3640` (`RtlMoveMemory`/`memmove` — overlap safe!).
- **Exact behavioral contract:**
  1. Let `orig = *comp_buf_ptr`, `cur = orig`, `shift_src = orig`.
  2. Call `LZNT1DescribeChunk(&cur, end_of_comp_buf, &tmp_buf, &tmp_sz)` in a loop while return status `>= 0`.
     - **QUIRK-LZNT1-0001:** After the *first* successful describe call, `shift_src` is updated from `orig` to `cur` (the end of chunk 0). On subsequent successful calls `shift_src != orig`, so `shift_src` stays pinned at the end of chunk 0!
  3. If the loop terminates with any status other than `STATUS_NO_MORE_ENTRIES` (`0x8000001A`), return that status immediately without modifying `*comp_buf_ptr` or `*chunk_buf`.
  4. Write `*chunk_buf = orig`. Compute `tail_len = (cur - shift_src) as u32 + 2` (includes the 2-byte zero terminator).
  5. If `orig > end_of_comp_buf.wrapping_sub(chunk_sz)`: return `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`) without modifying `*comp_buf_ptr`.
  6. Three cases on `chunk_sz`:
     - **`chunk_sz == 0x1000` (uncompressed 4 KiB):** `delta = 0x1002`. If `orig + delta + tail_len <= end_of_comp_buf`: `memmove(orig + delta, shift_src, tail_len)`, write `*(u16*)orig = 0x3FFF`, `*chunk_buf += 2`, `status = 0`; else `status = 0xC0000023`.
     - **`chunk_sz == 0` (all-zero chunk):** `delta = 6`. If `orig + delta + tail_len <= end_of_comp_buf`: `memmove(orig + delta, shift_src, tail_len)`, write `u16[3] = [0xB003, 0x0002, 0x0FFC]` at `orig`, `status = 0`; else `status = 0xC0000023`.
     - **Any other `chunk_sz`:** `delta = chunk_sz`. If `orig + delta + tail_len <= end_of_comp_buf`: `memmove(orig + delta, shift_src, tail_len)`, `status = 0`; else `status = 0xC0000023`.
  7. **QUIRK-LZNT1-0002:** In all 3 cases of step 6, `*comp_buf_ptr += delta` executes **unconditionally**, even when returning `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`). Return `status`.

### 5.3 Verified Test Vectors (`LZNT1DescribeChunk`)
| Input bytes | `pos` | Return `(status, next_pos, chunk_buf_off, chunk_sz)` |
|---|---:|---|
| `00 00 00 00` | `0` | `(0x8000001A, 0, 0, 0)` |
| `ff 3f 00` *(len 3 < 4)* | `0` | `(0x8000001A, 0, 0, 0)` |
| `ff 3f` + `0xAA`×4096 | `0` | `(0x00000000, 4098, 2, 4096)` |
| `05 30` + `0xAA`×6 | `0` | `(0xC0000242, 0, 0, 8)` |
| `05 40` + `0xAA`×6 | `0` | `(0xC0000242, 0, 0, 8)` |
| `03 b0 02 00 fc 0f` | `0` | `(0x00000000, 6, 0, 0)` |
| `04 b0 01 02 03 04 05` | `0` | `(0x00000000, 7, 0, 7)` |
| `10 b0 01 02 03 04` | `0` | `(0xC0000242, 0, 0, 19)` |

### 5.4 Note on Deferred `0xa31f70` (`LZNT1DecompressFragment`)
- Signature: `(uncomp_buf, uncomp_sz, comp_buf, comp_sz, frag_off, max_chunk_sz, final_sz, work_space) -> NTSTATUS` (`argc = 8`, `GT4`).
- Reason deferred: stack `KEVENT` + `lock xadd` + `ExQueueWorkItem` (`0x398858` → worker `0x4496c0`, lookaside `0xe282c0`) + `KeWaitForSingleObject`.
- Pure synchronous callee `0x6b7d70(uncomp_cur, uncomp_end, comp_data, comp_end, out_chunk_sz) -> NTSTATUS` (2,918 B, leaf) implements single-chunk LZNT1 decompression using format-width mask/shift tables at `0x1f000` (`[0xffff, 0xffff, 0xffff, 0xffff, 0xffff, 0x800, 0x400, 0x200, 0x100, 0x80, 0x40, 0x20, 0x10, 0, 0, 0, 0]`) and `0x1f044` (`[0x0, 0x1, 0x3, 0x7, 0xf, 0x1f, 0x3f, 0x7f, 0xff, 0x1ff, 0x3ff, 0x7ff, 0xfff, 0x1fff, 0x3fff, 0x7fff, 0xffff]`).

---

## 6. AVL Generic Table (`NT-BATCH62-0011`..`0013`)

### 6.1 Binary Layouts (`#[repr(C)]`, verified from `RtlInitializeGenericTableAvl` `0x466530` + targets)

**`RTL_BALANCED_LINKS` (32 bytes = `0x20`, prepended to every node's user payload):**
| Offset | Type | Field | Notes |
|---:|---|---|---|
| `0x00` | `*mut RTL_BALANCED_LINKS` | `Parent` | Root's `Parent` points to `&table->BalancedRoot` (`table + 0x00`). |
| `0x08` | `*mut RTL_BALANCED_LINKS` | `LeftChild` | NULL if absent. |
| `0x10` | `*mut RTL_BALANCED_LINKS` | `RightChild` | NULL if absent. |
| `0x18` | `i8` | `Balance` | `-1` (left-heavy), `0` (balanced), `+1` (right-heavy). |
| `0x19` | `[u8; 7]` | `Reserved` | Zero-initialized on insert. |
| `0x20` | `[u8; N]` | `UserData` | Returned element pointer is always `node + 0x20`. |

**`RTL_AVL_TABLE` (104 bytes = `0x68`):**
| Offset | Type | Field | Notes |
|---:|---|---|---|
| `0x00` | `RTL_BALANCED_LINKS` | `BalancedRoot` | Sentinel root: `Parent = self`, `RightChild = real_root`, `Balance = 0`. |
| `0x20` | `*mut u8` | `OrderedPointer` | Enumeration cursor; cleared to `NULL` on insert/delete. |
| `0x28` | `u32` | `WhichOrderedElement` | Enumeration index; cleared to `0` on insert/delete. |
| `0x2C` | `u32` | `NumberGenericTableElements` | Total live nodes. |
| `0x30` | `u32` | `DepthOfTree` | Height of tree (`0` when empty, `1` for single root). |
| `0x38` | `*mut RTL_BALANCED_LINKS` | `RestartKey` | Restart-enumeration cursor; updated on delete if equal to deleted node. |
| `0x40` | `u32` | `DeleteCount` | Monotonic counter incremented on every delete. |
| `0x48` | `fn(table, a, b) -> i32` | `CompareRoutine` | Returns `0` (`GenericLessThan`), `1` (`GenericGreaterThan`), `2` (`GenericEqual`). |
| `0x50` | `fn(table, byte_size: u32) -> *mut u8` | `AllocateRoutine` | Allocates `user_size + 0x20` bytes. |
| `0x58` | `fn(table, buf: *mut u8)` | `FreeRoutine` | Frees node header pointer (`node`, not `node + 0x20`). |
| `0x60` | `*mut u8` | `TableContext` | Opaque caller context. |

- **CFG & devirtualized fast paths:** Indirect calls go through `__guard_dispatch_icall_fptr` (`0x6b77f0`). Exact known ntoskrnl callback RVAs are direct-compared for speed (`Compare`: `0x9a1960`, `0x9babf0`, `0xa22050`; `Allocate`: `0xa38120`, `0xa7eda0`, `0xb80010`; `Free`: `0xa407e0`, `0xb80870`, `0xa7c650`). A clean-room implementation may invoke the function pointers directly (preserving exact argument order and CFG-safe dispatch via `Hal.call_va*`).
- **Shared rebalance helper `0x3f2160(node: *mut RTL_BALANCED_LINKS) -> u32`** (calls rotate helper `0x3f2218`):
  - Called when `node->Balance` (`b = ±1`) moves to `±2`.
  - Reads `child = if b == +1 { node->RightChild } else { node->LeftChild }`.
  - **Case 1 (`child->Balance == b`):** Single rotation `promote(child)`. Sets `child->Balance = node->Balance = 0`. Returns `0` (subtree height decreased by 1).
  - **Case 2 (`child->Balance == -b`):** Double rotation: `grand = if b == +1 { child->LeftChild } else { child->RightChild }`; `promote(grand); promote(grand)`. Sets `node->Balance = 0; child->Balance = 0;`; if `grand->Balance == b`, sets `node->Balance = -b`; else if `grand->Balance == -b`, sets `child->Balance = b`; sets `grand->Balance = 0`. Returns `0` (subtree height decreased by 1).
  - **Case 3 (`child->Balance == 0`, delete only):** Single rotation `promote(child)`. Sets `child->Balance = -b` (`node->Balance` stays `b`). Returns `1` (subtree height unchanged).
  - `promote(x)` (`0x3f2218`): standard single AVL rotation promoting `x` above its parent `p`, updating `p`'s parent's child link and all moved `Parent` pointers.

### 6.2 `NT-BATCH62-0011` (`0x3f17e0` `RtlInsertElementGenericTableAvl`)
- **Prototype (`official`, 4 args):** `(table, buffer, buffer_size: u32, new_element: *mut u8) -> *mut u8`
- **Behavior:**
  1. If `table->NumberGenericTableElements == 0`, search result is `TableEmptyTree` (`0`).
  2. Otherwise walk from `table->BalancedRoot.RightChild`, calling `CompareRoutine(table, buffer, &node->UserData)`:
     - `0` (LessThan): descend `LeftChild` (if NULL, `InsertAsLeft = 2`).
     - `1` (GreaterThan): descend `RightChild` (if NULL, `InsertAsRight = 3`).
     - `2` (or any other value, Equal): existing match found (`TableFoundNode = 1`); skip allocation and copy, jump to step 5.
  3. **Insert path:** Check `alloc_sz = buffer_size.wrapping_add(0x20)`; if `alloc_sz < buffer_size` (u32 overflow), return `NULL` (writing `*new_element = 0` if non-NULL). Call `AllocateRoutine(table, alloc_sz)`; if `NULL`, return `NULL` (writing `*new_element = 0` if non-NULL).
  4. Zero first 32 bytes (`RTL_BALANCED_LINKS`), increment `NumberGenericTableElements`, link as root (`BalancedRoot.RightChild = node; node->Parent = &BalancedRoot; DepthOfTree = 1`) or as left/right child of `parent` (`BalancedRoot.Balance = -1` scratch flag). For non-root insert, walk up ancestors from `parent`:
     - Let `side = if child == parent->LeftChild { -1 } else { +1 }`.
     - If `parent->Balance == 0`: set `parent->Balance = side` and continue upward (`Parent` of sentinel has `Balance`? Note: `BalancedRoot.Balance` was set to `-1` at `0x3f1943` as a loop-termination sentinel!).
     - Else if `parent->Balance == side`: call `RebalanceNode(parent)` (`0x3f2160`) and stop (height unchanged).
     - Else (`parent->Balance == -side`): set `parent->Balance = 0`. If `BalancedRoot.Balance == 0`, wait — on reaching `BalancedRoot`, `side` checks `child == BalancedRoot.LeftChild` (which is NULL), so `side == +1`, matching `BalancedRoot.Balance == -1`! At `0x3f1896`: if `BalancedRoot.Balance == 0`, increment `DepthOfTree`! (Matches WDK `RtlInsertElementGenericTableAvl` tree-depth tracking.)
     - Copy `buffer_size` bytes from `buffer` to `node + 0x20` via `RtlCopyMemory` (`0x6c3640`).
  5. If `new_element != NULL`: write `*new_element = if inserted { 1 } else { 0 }`.
  6. Clear `OrderedPointer = NULL`, `WhichOrderedElement = 0`. Return `node + 0x20`.

### 6.3 `NT-BATCH62-0012` (`0x3f1a20` `RtlDeleteElementGenericTableAvl`) & `NT-BATCH62-0013` (`0x3f1d40` `RtlDeleteElementGenericTableAvlEx`)
- **Prototypes (`official`, 2 args):**
  - `RtlDeleteElementGenericTableAvl(table, buffer) -> u8` (`1` if found and deleted, `0` otherwise)
  - `RtlDeleteElementGenericTableAvlEx(table, node_or_data: *mut RTL_BALANCED_LINKS) -> void` *(takes internal `RTL_BALANCED_LINKS` pointer directly — skips search!)*
- **Search (`DeleteElement` only):** If `NumberGenericTableElements == 0`, return `0`. Walk from `BalancedRoot.RightChild` using `CompareRoutine(table, buffer, &node->UserData)` (`0` = left, `1` = right, else = match). If not found, return `0`.
- **Shared deletion steps (identical in `0x3f1a20` and `0x3f1d40`):**
  1. **Update `RestartKey` (`table + 0x38`):** If `target == RestartKey`, set `RestartKey` to the **in-order predecessor** of `target` (rightmost node of `target->LeftChild`, or else lowest ancestor reached from its right child; `NULL` if none exists — i.e., `target` was the minimum element).
  2. Increment `table->DeleteCount` (`+0x40`).
  3. **Select splice node `del`:**
     - If `target->LeftChild == NULL || target->RightChild == NULL`: `del = target`.
     - Else if `target->Balance < 0` (left-heavy): `del` = rightmost node in `target->LeftChild` (in-order predecessor).
     - Else (balanced or right-heavy): `del` = leftmost node in `target->RightChild` (in-order successor).
  4. **Unlink `del`:** Attach `del`'s single child (if any) to `del->Parent` (remembering `side = -1` if `del` was left child, `+1` if right child). Update child's `Parent`.
  5. **Rebalance upward from `cur = del->Parent`** (using `BalancedRoot.Balance = 0` as sentinel):
     - If `cur->Balance == side`: set `cur->Balance = 0`, update `side` for `cur`'s parent, loop upward.
     - Else if `cur->Balance == 0`: set `cur->Balance = -side`, stop.
     - Else (`cur->Balance == -side`): call `RebalanceNode(cur)` (`0x3f2160`). If it returns `1` (Case 3, height unchanged), stop; else (`0`, height decreased) move `cur = cur->Parent` (Wait: `0x3f1cee` / `0x3f1f8a` reloads `cur = cur->Parent` after rotation so it advances to the new subtree root's parent!) and continue upward.
     - After loop: if `BalancedRoot.Balance != 0`, decrement `table->DepthOfTree`.
  6. **Swap `target` header with `del` header if `del != target`:** Copy 32-byte `RTL_BALANCED_LINKS` from `target` into `del` (preserving user payload addresses — **no element payload bytes are ever moved!**), re-point `target`'s parent and children to `del`.
  7. Decrement `table->NumberGenericTableElements`, clear `OrderedPointer = NULL` and `WhichOrderedElement = 0`, call `FreeRoutine(table, target)`.
  8. `DeleteElement` returns `1`; `DeleteElementEx` returns void.

---

## 7. `NT-BATCH62-0014` — `0x899680` (`RtlIsNameLegalDOS8Dot3`)

- **Prototype (`official`, 3 args):**
  `RtlIsNameLegalDOS8Dot3(name: *const UNICODE_STRING, oem_name: *mut OEM_STRING, name_contains_spaces: *mut u8) -> u8`
- **External / internal calls:**
  - `0x89a2b0(1)` — checks if active OEM code page is UTF-8 (`0xFDE9` = 65001) via `0x2c0d70()` offsets `+0x408`/`+0x448` or process NLS block (`[EPROCESS+0x2e0] + 0x34e`).
  - `0x2c0d70()` — returns current NLS state pointer (`is_dbcs = word [nls + 0x454] != 0`, `lead_byte_tbl = qword [nls + 0x4a0]`).
  - `0x89ac20` (`RtlUpcaseUnicodeStringToCountedOemString(oem_name, name, FALSE)`) — converts & uppercases `name` to OEM bytes without allocating.
  - Note: instruction at `0x8996cd` (`lock or dword [rsp], 0`) is a memory fence only, not a lock.
- **Exact behavioral contract:**
  1. If `name->Length > 24` (`0x18` bytes = 12 UTF-16 code units): return `0` (`FALSE`).
  2. If `oem_name == NULL`, use a local 12-byte stack `OEM_STRING` buffer (`MaximumLength = 12, Length = 0`).
  3. Call `RtlUpcaseUnicodeStringToCountedOemString(oem_name, name, FALSE)`. If status `< 0`, return `0`.
  4. **Special directory names:** If `oem_len == 1 && buf[0] == '.'`, OR `oem_len == 2 && buf[0] == '.' && buf[1] == '.'`: if `name_contains_spaces != NULL`, write `0`; return `1` (`TRUE`).
  5. **ASCII illegal-character bitmap (`0xb49b80`, 16 bytes = 4 × `u32` LE):**
     - `[0xffffffff, 0xfc009c04, 0x38000000, 0x10000000]`
     - Rejects `0x00..=0x1F`, `'"'`, `'*'`, `'+'`, `','`, `'/'`, `':'`, `';'`, `'<'`, `'='`, `'>'`, `'?'`, `'['`, `'\\'`, `']'`, `'|'`.
     - Bytes `>= 0x80` are always allowed by this bitmap.
  6. **Byte scan (`i = 0; i < oem_len`):** Initialize `seen_dot = false`, `has_spaces = false`, `last_ch = 0`.
     - `ch = buf[i]`; `last_ch = ch`.
     - If `!is_utf8 && is_dbcs && lead_byte_tbl[ch] != 0`:
       - If `seen_dot`: fail if `i == oem_len - 1`.
       - Else: fail if `i >= 7` (cannot fit 2-byte char within 8-byte base).
       - Advance `i += 2` and continue (note: `last_ch` retains lead byte).
     - If `ch < 0x80` and bit `ch` is set in bitmap `0xb49b80`: return `0`.
     - If `ch == ' '` (`0x20`): set `has_spaces = true`.
     - Else if `ch == '.'` (`0x2E`):
       - Fail (`0`) if `seen_dot` (multiple dots), `i == 0` (leading dot), `buf[i - 1] == ' '` (space right before dot), or `oem_len - i - 1 > 3` (extension > 3 bytes).
       - Set `seen_dot = true`.
     - Position check: if `i >= 8 && !seen_dot`, return `0`. *(Checked **after** `ch == '.'` sets `seen_dot = true`, so `"12345678.TXT"` passes while `"123456789"` fails!)*
     - Advance `i += 1`.
  7. **Trailing check:** If `last_ch == ' '` or `last_ch == '.'`, return `0`.
  8. If `name_contains_spaces != NULL`: write `*name_contains_spaces = has_spaces as u8`. Return `1`.
- **QUIRK-DOS-0001 (empty name):** `name->Length == 0` (`oem_len == 0`) skips the loop with `last_ch = 0`, writes `*name_contains_spaces = 0`, and returns **`TRUE` (`1`)**.
- **Verified Test Vectors (SBCS):**
  - `""` → `(True, False)` *(QUIRK-DOS-0001)*; `"."` → `(True, False)`; `".."` → `(True, False)`; `"..."` → `False`
  - `"FOO.TXT"` → `(True, False)`; `"12345678.TXT"` → `(True, False)`; `"123456789.T"` → `False`; `"A.1234"` → `False`
  - `"A B.C"` → `(True, True)`; `"A .C"` → `False`; `"FOO "` → `False`; `"FOO."` → `False`
  - `"FOO+BAR"` → `False`; `"FOO*BAR"` → `False`; `"A~1.TXT"` → `(True, False)`; `"A_B.C"` → `(True, False)`

---

## 8. `NT-BATCH62-0015` — `0x4251a0` (`RtlExpandHashTable`)

- **Prototype (`official`, 1 arg):** `RtlExpandHashTable(ht: *mut RTL_DYNAMIC_HASH_TABLE) -> u8`
- **External / internal calls:** `0x4253d0` (bucket-pointer lookup), `0x48d7d0` (allocate second-level bucket block: `ExAllocatePool2(0x40, 16 << (block_idx + 7), 'HTab')`), `0xb800f0` (`ExAllocatePool2`), `0xb80870` (`ExFreePoolWithTag`), `0x6c3a40` (`memset`).
- **`RTL_DYNAMIC_HASH_TABLE` (40 bytes = `0x28`, verified from `RtlCreateHashTable` `0x48d6b0` + `0x4251a0`):**
  | Offset | Type | Field | Notes |
  |---:|---|---|---|
  | `0x00` | `u32` | `Flags` | Bit 0 = table allocated by `RtlCreateHashTable`. |
  | `0x04` | `u32` | `Shift` | Right-shift applied to entry `Signature` before mixing. |
  | `0x08` | `u32` | `TableSize` | Current bucket count (`0x80..=0x7FFF80`). |
  | `0x0C` | `u32` | `Pivot` | Next bucket index to split. |
  | `0x10` | `u32` | `DivisorMask` | `(power_of_two - 1)`; initial `TableSize - 1`. |
  | `0x14` | `u32` | `NumEntries` | Total entries. |
  | `0x18` | `u32` | `NonEmptyBuckets` | Updated during split. |
  | `0x1C` | `u32` | `NumEnumerators` | Must be `0` to expand. |
  | `0x20` | `*mut *mut LIST_ENTRY` | `Directory` | Flat array when `TableSize <= 0x80`; 16-entry pointer directory of `16 << (k + 7)`-byte blocks when `TableSize > 0x80`. |
- **Linear-congruential hash mixing (verified):**
  - `k = (entry.Signature as u32) >> ht.Shift`
  - `lo = (k.wrapping_mul(0x41C64E6D).wrapping_add(0x3039)) >> 16`
  - `hi = k.wrapping_mul(0x10DCD).wrapping_add(1) & 0xFFFF0000`
  - `hash = lo | hi`
  - Sample vectors (`Shift = 0`): `0 → 0x00000000`, `1 → 0x000141C6`, `0x12345678 → 0x92C50B71`, `0xDEADBEEF → 0xE2C31C01`.
- **Two-level bucket addressing (`idx` with `TableSize > 0x80`):**
  - `x = idx + 0x80`; `msb = 31 - x.leading_zeros()`; `block = msb - 7`; `slot = x ^ (1 << msb)`.
  - Vectors: `(0x80, 0) → (0, 0)`, `(0x80, 127) → (0, 127)`, `(0x81, 128) → (1, 0)`, `(0x100, 129) → (1, 1)`, `(0x100, 255) → (1, 127)`, `(0x200, 256) → (1, 128)`.
- **Exact behavioral contract:**
  1. If `ht.TableSize == 0x7FFF80` or `ht.NumEnumerators > 0`: return `0` (`FALSE`).
  2. Compute `(block, slot)` for new bucket index `ht.TableSize`.
  3. **First expansion (`ht.TableSize == 0x80`):** Allocate 128-byte (16-pointer) directory via `ExAllocatePool2(0x40, 0x80, 0x62615448 /* 'HTab' */)`. If NULL, return `0`. Zero `[1..16)`, set `dir[0] = old_directory`, store `ht.Directory = dir`.
  4. If `dir[block] == NULL`: allocate via `0x48d7d0(block)`. If NULL: if `ht.TableSize == 0x80`, restore `ht.Directory = dir[0]` and call `ExFreePoolWithTag(dir, 0)`; return `0`. Store `dir[block] = new_block`.
  5. Look up `old_bucket = 0x4253d0(ht, ht.Pivot)`. Increment `ht.TableSize += 1` and `ht.Pivot += 1`. Initialize `new_bucket = &dir[block][slot]` as empty circular `LIST_ENTRY`.
  6. If `old_bucket` is non-empty: iterate `old_bucket`; for each entry whose `hash & ((ht.DivisorMask << 1) | 1) == ht.TableSize - 1`:
     - Verify doubly-linked list integrity (`flink.blink == cur && blink.flink == cur && new_bucket.blink.flink == new_bucket`); on mismatch execute `__fastfail(FAST_FAIL_CORRUPT_LIST_ENTRY = 3)`.
     - Unlink from `old_bucket` and append to tail of `new_bucket`.
     - After loop: if `new_bucket` is non-empty, `ht.NonEmptyBuckets += 1`; if `old_bucket` is now empty, `ht.NonEmptyBuckets -= 1`.
  7. If `ht.Pivot == ht.DivisorMask + 1`: reset `ht.Pivot = 0`, set `ht.DivisorMask = (ht.DivisorMask << 1) | 1`.
  8. Return `1` (`TRUE`).

---

## 9. `NT-BATCH62-0016` — `0x964680` (`RtlConvertSidToUnicodeString`)

- **Prototype (`official`, 3 args):**
  `RtlConvertSidToUnicodeString(dest: *mut UNICODE_STRING, sid: *const SID, allocate: u8) -> i32`
- **External / internal calls:**
  - `0x966260` (`RtlValidSid(sid) -> u8`)
  - `0x505f80` (`wcscpy_s(dst, 256, L"S-1-")`)
  - `0x505ee0` (`wcscat_s(dst, 256, L"0x")`)
  - `0x964900` (`RtlIntegerToUnicode(val: u32, base: u32, max_chars: i32, out: *mut u16) -> i32`) — base `10`, digit table `0xb49df0` (`L"0123456789ABCDEF"`).
  - `0x9664f4(val64: *const u64, _unused: u32, max_chars: i32, out: *mut u16) -> i32` — **uppercase** hex formatting using `0xb49df0` (`L"0123456789ABCDEF"`), no leading zeros!
  - `0x40c3b0` (`RtlCopyUnicodeString(dest, src)`)
  - `0x9cee20` (`RtlCreateUnicodeString(dest, src_z) -> u8`)
- **Exact behavioral contract:**
  1. Call `RtlValidSid(sid)`. If return `!= 1` OR `sid->Revision != 1`: return `STATUS_INVALID_SID` (`0xC0000078`).
  2. In a local `buf: [u16; 256]`, copy `L"S-1-"` (4 WCHARs + NUL).
  3. **Identifier authority (`sid[2..8]`, 6 bytes big-endian):**
     - If `sid[2] == 0 && sid[3] == 0`: pack big-endian `u32` from `sid[4..8]` and format base-10 into `buf[4..]` (remaining `252` WCHARs) via `RtlIntegerToUnicode`.
     - Else: append `L"0x"`, pack big-endian 48-bit value into `u64` (`high = be16(sid[2..4])`, `low = be32(sid[4..8])`), and format **uppercase hex** into `buf[6..]` (remaining `250` WCHARs) via `0x9664f4`.
     - If formatter returns `< 0`, return that status (`0x80000005`).
  4. **Sub-authorities (`i = 0..sid->SubAuthorityCount`):**
     - Advance cursor to NUL (clamped at `&buf[254]`). Write `L'-'`, advance cursor by 1 WCHAR.
     - Format `sid->SubAuthority[i]` (`u32` LE at `sid + 8 + 4*i`) in base 10 via `RtlIntegerToUnicode` with remaining capacity `256 - (cursor - buf)`. If `< 0`, return that status.
  5. **Output copy / allocation:**
     - If `allocate != 0`: call `RtlCreateUnicodeString(dest, buf)`. Return `0` on `TRUE`, else `STATUS_NO_MEMORY` (`0xC0000017`).
     - Else: compute `byte_len = (wcslen_clamped_255(buf) as u32) * 2`.
       - **Strict `<` quirk (`QUIRK-SID-0001`):** Rejects with `STATUS_BUFFER_OVERFLOW` (`0x80000005`) if `byte_len >= dest->MaximumLength` — requires room for the trailing NUL (`MaximumLength >= byte_len + 2`).
       - Otherwise calls `RtlCopyUnicodeString(dest, &UNICODE_STRING { Length: byte_len, MaximumLength: byte_len + 2, Buffer: buf })` and returns `0`.
- **Verified Test Vectors:**
  - `rev=1, auth=0x0, subs=[]` → `0x00000000`, `"S-1-0"` (min `MaximumLength = 12`)
  - `rev=1, auth=0x1, subs=[0]` → `0x00000000`, `"S-1-1-0"` (min `MaximumLength = 16`)
  - `rev=1, auth=0x5, subs=[18]` → `0x00000000`, `"S-1-5-18"` (min `MaximumLength = 18`)
  - `rev=1, auth=0x5, subs=[21, 1000, 2000, 3000, 500]` → `0x00000000`, `"S-1-5-21-1000-2000-3000-500"`
  - `rev=1, auth=0x00010000000A, subs=[1]` → `0x00000000`, `"S-1-0x10000000A-1"` *(uppercase hex!)*
  - `rev=1, auth=0xFFFFFFFFFFFF, subs=[0xFFFFFFFF]` → `0x00000000`, `"S-1-0xFFFFFFFFFFFF-4294967295"`
  - `rev=2, auth=0x5, subs=[18]` → `0xC0000078` (`STATUS_INVALID_SID`)

---

## 10. Quirk Registry

| ID | Affected Function(s) | Summary |
|---|---|---|
| `QUIRK-IP-0001` | `RtlIpv4StringToAddress{W,A}` | Overflow check compares wrapping `u32` `new_val < old_val` rather than true arithmetic overflow (`"0x111111111"` succeeds as `0x11111111`). |
| `QUIRK-IP-0002` | `RtlIpv4StringToAddressEx{W,A}` | Bare `":0"` and `":0x"` fail with `0xC000000D` because `first` is sampled after consuming `'0'`/`"0x"`; `":00"` succeeds with port `0`. |
| `QUIRK-IP-0003` | `RtlIpv6AddressToString{A,W}` | IPv4-compatible/mapped/translated dotted formatting requires `w[6] != 0` (bytes `12..13`), so `::0.0.1.2` formats as `"::102"`. |
| `QUIRK-LZNT1-0001` | `LZNT1ReserveChunk` (`0x7941f0`) | Shifts all bytes starting after chunk 0 (updating `shift_src` only after the first successful `DescribeChunk`), not from `*comp_buf_ptr`. |
| `QUIRK-LZNT1-0002` | `LZNT1ReserveChunk` (`0x7941f0`) | Advances `*comp_buf_ptr += delta` even when returning `STATUS_BUFFER_TOO_SMALL` (`0xC0000023`) inside the 3 size branches. |
| `QUIRK-DOS-0001` | `RtlIsNameLegalDOS8Dot3` | Empty `UNICODE_STRING` (`Length == 0`) returns `TRUE` with `*name_contains_spaces = 0`. |
| `QUIRK-SID-0001` | `RtlConvertSidToUnicodeString` | Uses uppercase hex (`L"0123456789ABCDEF"`) for 48-bit authorities and requires `MaximumLength >= byte_len + 2` (room for NUL) when `allocate == 0`. |
