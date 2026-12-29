# NT-SYMCRYPT-CLUSTER-0001 — Clean-Room Behavioral Catalog (SymCrypt Crypto & Bignum Cluster)

| Field | Value |
|---|---|
| Spec ID | `NT-SYMCRYPT-CLUSTER-0001` |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Primary evidence class | `decompiler-derived` (PE/unwind/DVRT/reloc audit + behavioral classification; `official` for FIPS 180-4 SHA-1/SHA-256/SHA-512, RFC 1321 MD5, and public SymCrypt algorithm/ABI contracts) |
| Clean-room posture | Behavior-first prose, tables, signatures, and standard algorithm-named constants only — zero pseudocode, zero disassembly |

> [!NOTE]
> **Image-wide safety checks across all 20 inspected functions (15 primary + 5 secondary):**
> - Every function is **single-chunk** in `.text`, has **0 base `.reloc` overlaps**, and has **0 DVRT overlaps** (`sym=3`, `sym=4`, `sym=5`, `sym=7` function overrides checked directly in LoadConfig `+0xe0/+0xe4`, section `.reloc` RVA `0x143f6dc`).
> - **None** of the 20 functions use `__C_specific_handler` (`__except`/`__finally` scopes). All EH entries pointing to `0x5038d4` are standard **`__GSHandlerCheck`** (stack-cookie verification calling `__security_check_cookie` at `0x6a9380` on `0xe0a740`, returning `ExceptionContinueSearch = 1`).
> - **None** inspect their return address (`_NB_FAST_RETADDR`: no) or access `gs:`.

---

## 1. Executive Summary & `batch56.blood` Replacement Groups

The 15 primary functions total **`39,231 B`** of native `.pdata` code (`+11,826 B` for the 5 secondary functions). They partition cleanly into **5 replacement groups**:

| Group | Algorithm / Family | Native RVAs (`.pdata` size) | Total Native `.pdata` | Clean-Room Helper | `batch56.blood` Verdict |
|---|---|---|---:|---|---|
| **G1** | **SHA-256 single-buffer** *(FIPS 180-4)* | `0x51cb60` (`4,642 B`) — scalar sibling of `0x51c79c` (`955 B`, SHA-NI, `batch54`) & `0x51f420` (`8,861 B`, 4-blk SSSE3+BMI2, `batch55`) | **`4,642 B`** *(new)* | Reuse `batch54.blood` `sha256_compress_blocks_b54` | **Immediate #1 (trivial)** — 0 callees, 0 GS, 0 globals |
| **G2** | **SHA-256 multi-buffer** *(FIPS 180-4)* | `0x51e018` (`2,388 B`) — 4-way SSSE3 sibling of `0x521d04` (`2,496 B`, 8-way AVX2, `batch54`) | **`2,388 B`** *(new)* | Reuse `batch54.blood` scalar SHA-256 block helper (`K = 4` lanes) | **Immediate #2 (trivial)** — 0 callees, 0 GS, 0 globals |
| **G3** | **Fdef raw bignum mul / square** *(512-bit digit = 8 × `u64` limbs, BMI2+ADX)* | `0x530790` (`5,775 B`, fixed 16×16), `0x531e30` (`3,729 B`, sec., fixed 16²), `0x52e300` (`2,729 B`, var square), `0x52dcc0` (`1,583 B`, var mul); bonus non-ADX siblings `0x536100` (`539 B`) & `0x536330` (`952 B`) | **`13,816 B`** *(`15,307 B` w/ siblings)* | **1 shared** scalar `fdef_raw_mul_u64(src1, n1_q, src2, n2_q, dst)` (~20 lines) | **Immediate #3 (huge win)** — 0 callees, 0 GS, 0 globals across all 6! |
| **G4** | **Other standard hashes** *(SHA-512, SHA-1, MD5)* | `0x5270f4` (`5,319 B`, SHA-512 scalar, `/GS` only), `0x528770` (`4,553 B`, SHA-1 scalar), `0x529a90` (`2,246 B`, MD5 scalar) | **`12,118 B`** | 3 tiny standalone scalar compress helpers (same 4-arg ABI!) | **Immediate #4 (easy)** — `0x528770`/`0x529a90` 0 callees; `0x5270f4` calls only `SymCryptWipe` + cookie check |
| **G5** | **SymCrypt RSA / Short-Weierstrass EC high-level cluster** | Primary: `0x52b900` (`1,561 B`), `0x52b3f0` (`1,280 B`), `0x5233a4` (`1,755 B`), `0x524704` (`1,214 B`), `0x52583c` (`1,464 B`), `0x525ed0` (`1,470 B`), `0x52c4b8` (`1,252 B`); Sec.: `0x523c74` (`1,425 B`), `0x52a824` (`1,384 B`), `0x526494` (`938 B`) | `10,006 B` pri. *(`13,753 B` total)* | N/A (16–64 SymCrypt `Fdef`/`Int`/`Ec`/`Rsa`/alloc call sites each) | **Defer** — not zero-dependency leaf clones; `argc = 5..12`, multiple RW flags / `/GS` |
| *(non-SC)* | **Non-SymCrypt page-range table walker** | `0x51ab04` (`4,350 B`, sec.) | `4,350 B` | N/A | **Out of scope** — not crypto (20-byte-per-page table walker) |

> [!TIP]
> **Total immediate `batch56.blood` target pool (Groups G1–G4):** **8 primary + 1 secondary = 9 functions totaling `32,964 B` native `.pdata`** (`34,455 B` if also hooking non-ADX siblings `0x536100` & `0x536330`), zero SEH exception scopes, zero RW globals, and all replaceable by **5 tiny pure-scalar helpers** (two of which already exist in `batch54.blood`).

---

## 2. Ranked Master Table (All 20 Inspected Functions)

| Rank | RVA | `.pdata` Span | Size (B) | Frame (B) *(P/Alloc/XMM)* | Family / Variant | ISA (Native) | `argc` / Return | SEH / `/GS` | Callees | RW Globals | Group | `batch56` |
|---:|---|---|---:|---:|---|---|---|---|---:|---|---|---|
| **1** | `0x51cb60` | `[0x51cb60..0x51dd82)` | `4,642` | `328` *(7/`0x110`/-)* | SHA-256 append-blocks (unrolled scalar) | Scalar + 2 `xmm` loads | `4` / `u64` (`0`) | None / No | `0` | None | G1 | **Replace** (reuse `batch54`) |
| **2** | `0x51e018` | `[0x51e018..0x51e96c)` | `2,388` | `120` *(1/`0x70`/`xmm6..13`)* | SHA-256 4-way multi-buffer | SSSE3 (`pshufb`) | `4` / `void` | None / No | `0` | None | G2 | **Replace** (reuse `batch54`) |
| **3** | `0x530790` | `[0x530790..0x531e1f)` | `5,775` | `56` *(7/`0x0`/-)* | `FdefRawMul` fixed 2-digit (`16×16` `u64`) | BMI2+ADX (`mulx`/`adcx`/`adox`, 256 `mulx`) | `4` (`r8` ign.) / `void` | None / No | `0` | None | G3 | **Replace** (`fdef_raw_mul_u64`) |
| **4** | `0x531e30` *(sec.)* | `[0x531e30..0x532cc1)` | `3,729` | `56` *(7/`0x0`/-)* | `FdefRawSquare` fixed 2-digit (`16²` `u64`) | BMI2+ADX (`mulx`/`adcx`/`adox`, 136 `mulx`) | `3` (`rdx` ign.) / `void` | None / No | `0` | None | G3 | **Replace** (`fdef_raw_mul_u64`) |
| **5** | `0x52e300` | `[0x52e300..0x52eda9)` | `2,729` | `64` *(8/`0x0`/-)* | `FdefRawSquare` arbitrary `n` digits | BMI2+ADX (`mulx`/`adcx`/`adox`, 100 `mulx`) | `3` / `void` | None / No | `0` | None | G3 | **Replace** (`fdef_raw_mul_u64`) |
| **6** | `0x52dcc0` | `[0x52dcc0..0x52e2ef)` | `1,583` | `64` *(8/`0x0`/-)* | `FdefRawMul` arbitrary `n1×n2` digits | BMI2+ADX (`mulx`/`adcx`/`adox`, 64 `mulx`) | `5` (`GT4`) / `void` | None / No | `0` | None | G3 | **Replace** (`fdef_raw_mul_u64`) |
| **7** | `0x5270f4` | `[0x5270f4..0x5285bb)` | `5,319` | `568` *(7/`0x200`/-)* | SHA-512 append-blocks (unrolled scalar) | Scalar | `4` / `u64` (`0`) | None / **`/GS` (`0x1f0`)** | `2` (`0x51f3e4` Wipe, `0x6a9380` cookie) | `0xe0a740` (cookie) | G4 | **Replace** (scalar SHA-512) |
| **8** | `0x528770` | `[0x528770..0x529939)` | `4,553` | `264` *(7/`0xd0`/-)* | SHA-1 append-blocks (unrolled scalar) | Scalar | `4` / `u64` (`0`) | None / No | `0` | None | G4 | **Replace** (scalar SHA-1) |
| **9** | `0x529a90` | `[0x529a90..0x52a356)` | `2,246` | `232` *(7/`0xb0`/-)* | MD5 append-blocks (unrolled scalar) | Scalar | `4` / `u64` (`0`) | None / No | `0` | None | G4 | **Replace** (scalar MD5) |
| 10 | `0x52b900` | `[0x52b900..0x52bf19)` | `1,561` | `776` *(7/`0x2d0`/-)* | Short-Weierstrass EC vtable slot `+0x20` | Scalar | `7` (`GT4`) / status | None / `/GS` (`0x2c0`) | `23` uniq / `35` sites | `0xe0a740` | G5 | Defer |
| 11 | `0x52b3f0` | `[0x52b3f0..0x52b8f0)` | `1,280` | `760` *(8/`0x2b8`/-)* | Short-Weierstrass EC vtable slot `+0x28` | Scalar | `8` (`GT4`) / status | None / `/GS` (`0x2a0`) | `16` uniq / `24` sites | `0xe0a740` | G5 | Defer |
| 12 | `0x5233a4` | `[0x5233a4..0x523a7f)` | `1,755` | `184` *(7/`0x80`/-)* | SymCrypt public-key core (self-test bit `0x8`) | Scalar | `12` (`GT4`) / status | None / No | `17` uniq / `35` sites | `0xe0f3d4` | G5 | Defer |
| 13 | `0x52583c` | `[0x52583c..0x525df4)` | `1,464` | `216` *(7/`0xa0`/-)* | SymCrypt RSA PKCS#1/PSS sign/pad core | Scalar | `8` (`GT4`) / status | None / No | `38` sites | None | G5 | Defer |
| 14 | `0x525ed0` | `[0x525ed0..0x52648e)` | `1,470` | `296` *(8/`0xe8`/-)* | SymCrypt RSA PKCS#1/PSS verify core | Scalar + 4 `xmm` | `7` (`GT4`) / status | None / `/GS` (`0xd8`) | `26` uniq / `43` sites | `0xe0a740` | G5 | Defer |
| 15 | `0x52c4b8` | `[0x52c4b8..0x52c99c)` | `1,252` | `136` *(7/`0x50`/-)* | SymCrypt EC/modular exponentiation helper | Scalar + 2 `xmm` | `8` (`GT4`) / status | None / `/GS` (`0x40`) | `25` sites | `0xe0a740` | G5 | Defer |
| 16 | `0x524704` | `[0x524704..0x524bc2)` | `1,214` | `168` *(8/`0x68`/-)* | SymCrypt RSA key-value setter (`RsakeySetValue`) | Scalar | `8` (`GT4`) / status | None / No | `29` uniq / `31` sites | `0xe0f3d4` | G5 | Defer |
| 17 | `0x523c74` *(sec.)* | `[0x523c74..0x524205)` | `1,425` | `120` *(5/`0x50`/-)* | SymCrypt `Fdef`/hash setup helper | Scalar | `5` (`GT4`) / ptr | None / No | `32` sites | None | G5 | Defer |
| 18 | `0x52a824` *(sec.)* | `[0x52a824..0x52ad8c)` | `1,384` | `184` *(7/`0x80`/-)* | SymCrypt `Fdef` multi-digit arithmetic loop | Scalar | `9` (`GT4`) / status | None / No | `64` sites | None | G5 | Defer |
| 19 | `0x526494` *(sec.)* | `[0x526494..0x52683e)` | `938` | `232` *(8/`0xa8`/-)* | SymCrypt RSA padding verify helper | Scalar + 2 `xmm` | `9` (`GT4`) / status | None / `/GS` (`0x98`) | `24` sites | `0xe0a740` | G5 | Defer |
| 20 | `0x51ab04` *(sec.)* | `[0x51ab04..0x51bc02)` | `4,350` | `232` *(8/`0xa8`/-)* | **Non-SymCrypt** page-range table walker | Scalar | `2` / status | None / No | `14` sites | None | Out | Skip |

---

## 3. Behavioral Specifications for Immediate `batch56.blood` Targets (Groups G1–G4)

### 3.1 Group G1 — Single-Buffer SHA-256 (`0x51cb60`)

- **Algorithm & constants:** Standard FIPS 180-4 SHA-256 compression function. Inline 32-bit round constants match `K[0..63]` (starting `0x428a2f98`, `0x71374491`, `0xb5c0fbcf`, `0xe9b5dba5`, `0x3956c25b`, `0x59f111f1`, ...); `.rdata` refs `0x1fa48` (inside `K[0..63]` table at `0x1fa00..0x1fb00`) and `0x1fb08` (byte-swap mask).
- **Caller:** 1 direct (`0x51c77a`) inside SHA-256 dispatcher `0x51c6f0` (exact sibling to `0x51c79c` SHA-NI at `0x51c72d` and `0x51f420` 4-block SSSE3+BMI2 at `0x51c75d`).
- **Signature (no `GT4`):** `(state: *mut [u32; 8], data: *const u8, len: u64, out_rem: *mut u64) -> u64`
- **Contract:**
  1. Read 8 host-endian `u32` chaining words `H[0..7]` from `state`.
  2. While `len >= 64`, process one big-endian 64-byte message block using standard FIPS 180-4 SHA-256, advance `data += 64`, decrement `len -= 64`.
  3. Store updated `H[0..7]` back to `state` (unchanged if initial `len < 64`).
  4. **Always** write `len & 0x3f` to `*out_rem` (including when initial `len < 64`).
  5. Wipe local stack schedule scratch and return `0`.
- **Sibling clones already done:** `0x51c79c` (`batch54.blood`), `0x51f420` (`batch55.blood`). **Delegate directly to `batch54.blood`.**

### 3.2 Group G2 — 4-Way Multi-Buffer SHA-256 (`0x51e018`)

- **Algorithm & constants:** Standard FIPS 180-4 SHA-256 computed across 4 independent streams in parallel using SSSE3 (`pshufb`). `.rdata` refs: `0x1fa08` (inside SHA-256 `K[0..63]` at `0x1fa00`), `0x1fb00` (SSSE3 endian-swap mask), `0x1fb08` (shuffle mask).
- **Caller:** 1 direct (`0x51dff2`) inside multi-buffer SHA-256 dispatcher (`0x51dfd7..0x51dff2`): dispatches `0x521d04` when lane count equals `8` and **`0x51e018`** when lane count is `4` (caller pads unused lanes by duplicating lane 0's `state_ptr` and `data_ptr`).
- **Signature (no `GT4`):** `(state_ptrs: *const [*mut [u32; 8]; 4], data_ptrs: *mut [*const u8; 4], len: u64, scratch: *mut u8) -> void`
- **Contract & aliasing edge case:**
  1. For `len < 64`: do not compress or advance `data_ptrs`; leave all 4 states unchanged and return.
  2. For `len >= 64`: let `blocks = len >> 6`. **Duplicate-lane aliasing rule (identical to `NT-V111-0004` / `0x521d04`):** callers pad active counts `2..3` by duplicating lane 0's `state_ptr` and `data_ptr` into trailing lanes. A scalar implementation **must skip lane `i` if `state_ptrs[i]` matches an earlier lane `j < i`** so duplicate lanes are not double-compressed or double-advanced!
  3. Native code advances each `data_ptrs[i]` by `16` bytes four times per 64-byte block (total `blocks * 64` bytes per slot). For distinct lanes, compress `blocks` consecutive 64-byte blocks into `*state_ptrs[i]`. For duplicate lanes (`state_ptrs[i] == state_ptrs[j]` for some `j < i`), skip compression so state is not double-compressed; setting each `data_ptrs[i] = orig_data_ptrs[i] + blocks * 64` matches the native slot-advancement contract cleanly (and caller `0x51df89` discards the stack `data_ptrs` array after return).
  4. `scratch` is caller-provided SIMD transpose workspace (`>= 0x480 B`); scalar implementation does not need it. No `out_rem` parameter; returns `void`.

### 3.3 Group G3 — SymCrypt `Fdef` Big-Integer Multiply & Square (`0x52dcc0`, `0x52e300`, `0x530790`, `0x531e30`)

All four are **zero-callee, zero-SEH, zero-`/GS`, zero-global** BMI2+ADX (`mulx`/`adcx`/`adox`) kernels where **1 digit = `64 B` = `8` little-endian `u64` limbs (`512` bits)**:

| RVA | Size (B) | Role | Signature | Limb Dimensions | `mulx` Count | Callers |
|---|---:|---|---|---|---|---|
| `0x52dcc0` | `1,583` | `FdefRawMul` (generic) | `(src1: *const u64, n_digits1: u32, src2: *const u64, n_digits2: u32, dst: *mut u64) -> void` (**`GT4`**) | `(n1×8)` × `(n2×8)` → `((n1+n2)×8)` limbs | `64` (`8×8` loop) | `0x52da32` (dispatcher `0x52d9ec` vs `0x536100`), `0x5349bb` |
| `0x530790` | `5,775` | `FdefRawMul` (fixed 2-digit) | `(src1: *const u64, src2: *const u64, n_digits_ignored: u32, dst: *mut u64) -> void` | `16` × `16` → `32` limbs (`256 B`) | `256` (`16×16` flat) | `0x534a15` (paired w/ `0x532cd0` Montgomery reduce) |
| `0x52e300` | `2,729` | `FdefRawSquare` (generic) | `(src: *const u64, n_digits: u32, dst: *mut u64) -> void` | `(n×8)²` → `(2n×8)` limbs | `100` (`36` sq + `64` cross) | `0x52db69` (dispatcher `0x52db40` vs `0x536330`), `0x534ea4` |
| `0x531e30` *(sec.)* | `3,729` | `FdefRawSquare` (fixed 2-digit) | `(src: *const u64, n_digits_ignored: u32, dst: *mut u64) -> void` | `16²` → `32` limbs (`256 B`) | `136` (`16×17/2` flat) | `0x534ef4` (paired w/ `0x532cd0` Montgomery reduce) |

**Exact ABI & aliasing contract:**
1. **Little-endian unsigned integer multiplication** over base-`2^64` limb arrays. Each digit is 8 consecutive `u64` limbs (`64 B`).
2. **Precondition:** `n_digits >= 1` (`0x52dcc0` and `0x52e300` use post-decrement loops). `dst` **must not alias** `src1` or `src2` (all four native implementations zero `dst` before reading inputs). For squaring (`0x52e300`, `0x531e30`), `src1 == src2` is valid when passing both to a shared multiply helper.
3. **Note on `0x52dcc0` initial zeroing:** native code clears `n_digits2 * 8` qwords up front and writes carry limbs into the remaining `n_digits1 * 8` qwords; a clean-room helper zeroing all `(n1 + n2) * 8` qwords produces the exact same `(n1 + n2) * 8`-limb product.
4. **All 4 functions return `void`** (do not preserve or specify `rax`).
5. **Bonus ISA-dispatch siblings (optional in `batch56.blood`):**
   - `0x536100` (`539 B`) — non-ADX fallback in `0x52d9ec`, exact same signature as `0x52dcc0`.
   - `0x536330` (`952 B`) — non-ADX fallback in `0x52db40`, exact same signature as `0x52e300`.
6. **Note on adjacent Montgomery-reduce siblings (not in requested 20):** `0x52edb0` (`3,307 B`, generic) and `0x532cd0` (`3,442 B`, fixed 2-digit) are invoked immediately after `0x52dcc0`/`0x52e300` and `0x530790`/`0x531e30` in `0x534990`/`0x5349f0`/`0x534e80`/`0x534ed0`.

### 3.4 Group G4 — SHA-512, SHA-1, and MD5 Scalar Append-Blocks (`0x5270f4`, `0x528770`, `0x529a90`)

All three share the **exact same 4-arg SymCrypt append-blocks contract** as G1 (`0x51cb60`), returning `0` in `rax` and **always writing `len & (BLOCK - 1)` to `*out_rem`** (even when initial `len < BLOCK`):

| RVA | Algorithm & Standard | Block / State Layout | Constant Proof | Callers / Descriptor Table | Frame / GS / Callees |
|---|---|---|---|---|---|
| `0x5270f4` | **SHA-512** (FIPS 180-4) | `128 B` / `*mut [u64; 8]` (big-endian blocks) | Inline 64-bit `K[0..79]` (`0x428a2f98d728ae22`, `0x7137449123ef65cd`, ...); `.rdata` `0x201c0` table (`0x20250`, `0x20450`) | `0x527086`, `0x5270a8`, `0x528669`, `0x5286bf` | `568 B` / `/GS` (`0x5038d4`, cookie off `0x1f0`) / `0x51f3e4` (`SymCryptWipe` wrapper -> `0x51ed20`) + `0x6a9380` (`__security_check_cookie`) |
| `0x528770` | **SHA-1** (FIPS 180-4) | `64 B` / `*mut [u32; 5]` (big-endian blocks) | Inline 32-bit `K` (`0x5a827999` ×20, `0x6ed9eba1` ×20, `0x8f1bbcdc` ×20, `0xca62c1d6` ×19) | `0x5299c9`, `0x529a02`; `.rdata+0x6c28` (`SYMCRYPT_HASH`: result `0x14`, state `0x80`, offset `0x60`, block `0x40`) | `264 B` / None / `0` callees |
| `0x529a90` | **MD5** (RFC 1321) | `64 B` / `*mut [u32; 4]` (little-endian blocks) | Inline 32-bit `T[0..63]` (`0xd76aa478`, `0xe8c7b756`, `0x242070db`, `0xc1bdceee`, `0xf57c0faf`, `0x4787c62a`, ...) | `.rdata+0x6c68` (`SYMCRYPT_HASH`: result `0x10`, block `0x40`, state `0x70`) | `232 B` / None / `0` callees |

**Edge cases:**
- If initial `len < BLOCK`: state is untouched, `*out_rem = len`, return `0`.
- `0x5270f4`'s `/GS` cookie (`0x5038d4`) is purely protective against stack corruption in the unrolled native frame; there are zero `__except`/`__finally` scopes.

---

## 4. Deferred SymCrypt Public-Key Cluster (Group G5) & Non-SymCrypt (`0x51ab04`)

These functions are **not** suitable for quick zero-dependency replacement in `batch56.blood`:

- **`0x52b900` (`1,561 B`) & `0x52b3f0` (`1,280 B`):** Shared Short-Weierstrass EC point-table routines referenced at identical vtable slots (`+0x20` and `+0x28`) in all three EC curve tables (`.rdata` `0x6d40`, `0x6dc0`, `0x6ec0`). `argc = 7` / `8` (`GT4`), `/GS`, `16–23` unique `SymCryptFdef*` / `SymCryptEc*` callees.
- **`0x524704` (`1,214 B`):** SymCrypt RSA key-value setter (`SymCryptRsakeySetValue` role; sets self-test bits `0x4`/`0x20` in RW global `0xe0f3d4`; called by RSA self-test `0x52ae2a` and kernel CI path `0x83eec1`). `argc = 8`, 29 unique callees.
- **`0x52583c` (`1,464 B`) & `0x525ed0` (`1,470 B`):** SymCrypt RSA PKCS#1/PSS sign/pad and verify routines (self-tested against **`SHA-256("abc")`** at `.rdata+0x20950` and test signature at `.rdata+0x20910`; `0x525ed0` is called by kernel CI `0x83eefb`, mapping failure to `STATUS_INVALID_IMAGE_HASH = 0xc0000428`). `argc = 7–8`, 26–38 callees.
- **`0x5233a4` (`1,755 B`):** SymCrypt public-key routine gated by self-test bit `0x8` in `0xe0f3d4`, `argc = 12` (`GT4`), 17 unique callees, heap-allocates aligned scratch via `0x6a9270`.
- **`0x52c4b8` (`1,252 B`):** SymCrypt EC/modular exponentiation helper called with boolean mode flag (`0`/`1`) by `0x52c1e7` and `0x52c491`; `argc = 8`, `/GS`, 25 call sites.
- **Secondary G5:** `0x523c74` (`1,425 B`, allocator-backed setup referencing hash descriptor tables `0x6be0..0x6c00`), `0x52a824` (`1,384 B`, 64 `Fdef` call sites), `0x526494` (`938 B`, `/GS`, RSA padding verify helper called by `0x526d7b`).
- **Out of scope (`0x51ab04`, `4,350 B`, secondary):** Non-SymCrypt page-aligned table walker (20-byte-per-page stride, called from `0x5150ea` alongside `0x51bc08`).

---

## 5. Verification Plan (`batch56.blood`)

1. **G1 (`0x51cb60`):** Reuse `batch54.blood` SHA-256 tests (`len = 0, 1, 63, 64, 65, 128, 191`); verify chaining state, `*out_rem = len & 63`, and return value `0`.
2. **G2 (`0x51e018`):** Test 4 distinct streams matching single-stream SHA-256, duplicate-lane padding (2 active + lanes `2..3` aliasing lane 0), `len < 64` no-op, and `data_ptrs` advancement by `(len >> 6) * 64`.
3. **G3 (`0x52dcc0`, `0x52e300`, `0x530790`, `0x531e30`, optionally `0x536100` & `0x536330`):** Cross-check `fdef_raw_mul_u64` against Python arbitrary-precision integers for `n = 1, 2, 4` digits (`8, 16, 32` `u64` limbs), asymmetric `n1 != n2`, all-`0xffff_ffff_ffff_ffff` carry-chain stress, and squaring (`src1 == src2`).
4. **G4 (`0x5270f4`, `0x528770`, `0x529a90`):** Verify FIPS 180-4 / RFC 1321 standard test vectors (`""`, `"abc"`, multi-block messages), `len < BLOCK` no-op preserving state and setting `*out_rem = len`, and return value `0`.
5. **Binary size:** Measure `.text` delta in `payload.dll` after hooking Groups G1–G4 (expected substantial drop from replacing `32,964 B` native / much larger bloated Blood-transpiled code with 5 tiny scalar helpers).
