# NT-SYMCRYPT-CLUSTER-0002 — Clean-Room Behavioral Specification (Remaining SymCrypt Bignum, Prime-Field & Marvin32 Leaf Kernels)

| Field | Value |
|---|---|
| Spec ID range | `NT-SYMCRYPT-0020` – `NT-SYMCRYPT-0038` *(grouped as `G6`–`G10`)* |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Scan range | `.text` RVAs `0x518000..0x545000` (excluding `batch54.blood`, `batch55.blood`, `batch56.blood`) |
| Primary evidence classes | `target-binary-fact` (PE `.pdata`, unwind, `.reloc`, DVRT, opcode scan, `payload.map` sizes); `decompiler-derived` (behavioral prose, ABI/aliasing/edge-case contracts); `official` (NIST FIPS 186-5 P-256/P-384 primes, Montgomery arithmetic, Microsoft Marvin32 specification, public SymCrypt ABI concepts) |
| Clean-room posture | Behavior-first prose, ABI tables, mathematical contracts, and Python-verified test vectors only — zero pseudocode, zero disassembly |
| Predecessor | [`NT-SYMCRYPT-CLUSTER-0001.md`](NT-SYMCRYPT-CLUSTER-0001.md) (`batch56.blood`: Groups `G1`–`G4`) |

> [!NOTE]
> **Image-wide safety verification across all 19 specified leaf kernels (`NT-SYMCRYPT-0020`–`0038`):**
> - Every function is **single-chunk** in `.text`, has **`0` base `.reloc` overlaps**, **`0` exact DVRT overlaps** (`sym=3, 4, 5, 7`), **`0` SEH handlers** (`handler=None`, `chained=False`), **`0` `/GS` stack cookies**, **`0` stack frame allocation** (`frame=0`), **`0` direct calls**, **`0` indirect calls**, **`0` RIP-relative references** (no globals, no constant tables, no RW flags), **`0` `gs:` accesses**, and **`argc <= 4`** (**zero** `_NB_FAST_ARGC_GT4` wrappers needed!).
> - **Scan check for AES / GHASH / ChaCha / Poly1305 / SHA-384 in `ntoskrnl.exe`:** A byte scan across all executable sections found **`0` hits** for `aesenc`, `aesdec`, `sha1rnds4`, and `vpclmul`. `sha256rnds2` hits start at `0x51c85f` (already in `batch54.blood`). `pclmulqdq` hits (`20+`) begin at `0x469a73`, outside the `0x518000..0x545000` SymCrypt cluster. SHA-384 is already served by the SHA-512 block kernel `0x5270f4` (`batch56.blood`) with standard FIPS 180-4 SHA-384 IVs.

---

## 1. Executive Summary & Replacement Groups (`G6`–`G10`)

Excluding the 12 functions already replaced in `batch54.blood` (`0x51c79c`, `0x521d04`), `batch55.blood` (`0x51f420`), and `batch56.blood` (`0x51cb60`, `0x51e018`, `0x52dcc0`, `0x536100`, `0x530790`, `0x52e300`, `0x536330`, `0x531e30`, `0x5270f4`, `0x528770`, `0x529a90`), the `0x518000..0x545000` scan yields:

- **3 remaining `>= 1,000 B` pure leaf crypto/bignum kernels** totaling **`8,142 B`** native `.pdata`: `0x532cd0` (`3,442 B`), `0x52edb0` (`3,307 B`), and `0x5301d0` (`1,393 B`).
- **16 companion `< 1,000 B` pure leaf SymCrypt/hash kernels** totaling **`4,562 B`** native `.pdata` (including the non-ADX fallback `0x5366f0`, P-256/P-384 prime-field primitives, `FdefModDivPow2`, raw Fdef add/sub/masked-copy, and `Marvin32`).
- **Grand total:** **19 zero-dependency leaf kernels totaling `12,704 B` native `.pdata`**.
- **22 remaining `>= 1,000 B` entries overall** = the **3** pure leaves above + **19** deferred multi-callee SymCrypt or non-crypto functions (Section 4).

| Group | Spec IDs | Family | RVAs (`.pdata` size) | Native Total | Clean-Room Helper | `payload.map` Status |
|---|---|---|---|---:|---|---|
| **G6** | `0020`–`0022` | `FdefMontgomeryReduce` (var ADX, fixed 2-digit ADX, var non-ADX) | `0x52edb0` (`3,307 B`), `0x532cd0` (`3,442 B`), `0x5366f0` (`691 B`) | **`7,440 B`** | 1 shared scalar CIOS `fdef_mont_reduce(pmMod, pSrc, pDst, nDigits)` | All 3 **ABSENT** from `payload.map` |
| **G7** | `0023`–`0026` | 384-bit / P-384 modular mul, square, add (ADX + non-ADX) | `0x5301d0` (`1,393 B`), `0x530750` (`45 B`), `0x5300e0` (`222 B`), `0x536a30` (`179 B`) | **`1,839 B`** | 1 shared scalar `mod_mul_n(pmMod, a, b, dst, 6)` + `mod_add_n(..., 6)` | `0x5300e0` (`295 B`), `0x536a30` (`192 B`); mul/sq **ABSENT** |
| **G8** | `0027`–`0032` | 256-bit modular mul, square, reduce, add (ADX + non-ADX) | `0x52fd60` (`830 B`), `0x5300b0` (`41 B`), `0x536af0` (`839 B`), `0x536e40` (`73 B`), `0x52fcc0` (`144 B`), `0x5369b0` (`113 B`) | **`2,040 B`** | 1 shared scalar `mod_mul_n(pmMod, a, b, dst, 4)` + `mod_red_4` + `mod_add_n(..., 4)` | `0x52fcc0` (`199 B`), `0x5369b0` (`98 B`), `0x536e40` (`18 B` + `10 B` thunk); others **ABSENT** |
| **G9** | `0033`–`0037` | `FdefModDivPow2` (ADX + non-ADX) & raw Fdef add/sub/masked-copy | `0x52fab0` (`509 B`), `0x533e60` (`220 B`), `0x535fe0` (`79 B`), `0x536040` (`79 B`), `0x5360a0` (`86 B`) | **`973 B`** | 4 tiny scalar loops | 4 present (`563`, `183`, `98`, `163 B`); `0x5360a0` **ABSENT** |
| **G10** | `0038` | `Marvin32` one-shot/finalize | `0x51edd8` (`412 B`) | **`412 B`** | 1 tiny scalar Marvin32 mix helper | `0x51edd8` (`337 B`) |

> [!TIP]
> **Notice about `payload.map` (`/tmp/pn_v112_opt71/payload.map`):**
> - **10 of the 19 functions** appear in `payload.map` (`2,030 B` native → `2,156 B` compiled: `0x52fab0`, `0x533e60`, `0x52fcc0`, `0x5369b0`, `0x5300e0`, `0x536a30`, `0x535fe0`, `0x536040`, `0x536e40`, `0x51edd8`).
> - **9 of the 19 functions** (including all three `>= 1,000 B` kernels `0x52edb0`, `0x532cd0`, `0x5301d0`) are **absent** from `payload.map` (`10,674 B` native), because they were not emitted into the current `payload.dll` closure (e.g., only reached through CPUID-gated ADX branches or dead-stripped/not yet linked). They are specified in full here for parity and future closure expansion.
> - **Note on `0x536e40`:** Already backed in `payload.map` by `blood$fear_out_fear_out.f_sub_140536e40$...` (`18 B`) plus `flex_sp0m_b_536e40` (`10 B`).

---

## 2. Shared Target Struct Layout (`SYMCRYPT_MODULUS`)

*(Evidence: `decompiler-derived` from memory offsets accessed across `G6`–`G9`; `official` for SymCrypt modulus concept.)*

Only the following fields of `pmMod: *const SYMCRYPT_MODULUS` are read by `G6`–`G9`:

| Offset | Type | Meaning | Used By |
|---:|---|---|---|
| `+0x04` | `u32` | `nDigits`: number of 512-bit (`64 B` = 8 × `u64` limb) Fdef digits (`>= 1`) | `0x52edb0`, `0x5366f0`, `0x52fab0`, `0x533e60` |
| `+0x18` | `u64` | `inv64`: negative multiplicative inverse of lowest modulus limb, `(-M[0]^(-1)) mod 2^64` (satisfies `(M[0] * inv64 + 1) mod 2^64 == 0`) | `G6`, `G7` mul/sq, `G8` mul/sq/red, `G9` div-pow2 (`0x52fab0`) |
| `+0x80` | `[u64; ...]` | Modulus `M` in little-endian base-`2^64` limb order (`nDigits * 8` limbs for generic Fdef; 4 limbs for 256-bit; 6 limbs for 384-bit) | `G6`, `G7`, `G8`, `G9` |
| `+0x100` | `[u64; ...]` | Precomputed negation `2^W - M` in little-endian base-`2^64` limb order (`W = 256` for 4-limb; `W = 384` for 6-limb) | `0x52fcc0`, `0x52fd60`, `0x5300b0`, `0x5300e0`, `0x5301d0`, `0x530750` |

> [!IMPORTANT]
> Clean-room implementations should derive `2^W - M` directly from `M` at `pmMod + 0x80` (or perform a standard borrow-checked subtraction `T - M` / `a + b - M`) rather than relying on the `+0x100` cache, unless verifying bit-for-bit behavior against synthetic structs where `+0x100` is uninitialized (all valid SymCrypt `SYMCRYPT_MODULUS` objects populate `+0x100`).

---

## 3. Master Candidate Table (All 19 Zero-Dependency Leaf Kernels)

All 19 functions use the standard Microsoft x64 ABI (`rcx, rdx, r8, r9`), have **`argc <= 4`**, `0` callees, `0` RW globals, `0` RO refs, `0` `.reloc`, `0` DVRT, and `0` SEH/GS.

| Spec ID | RVA | `.pdata` Span | Nat (B) | Map (B) | Role | ISA (Native) | `argc` / Return | Callers / Table |
|---|---|---|---:|---:|---|---|---|---|
| `NT-SYMCRYPT-0020` | `0x52edb0` | `[0x52edb0..0x52fa9b)` | `3,307` | ABSENT | `FdefMontgomeryReduce` (var `nDigits`) | BMI2+ADX+SSE2 (`128` `mulx`) | `3` / `void` | `0x5349c9`, `0x534eb2`, `0x5351d3` |
| `NT-SYMCRYPT-0021` | `0x532cd0` | `[0x532cd0..0x533a42)` | `3,442` | ABSENT | `FdefMontgomeryReduce` (fixed 2-digit) | BMI2+ADX+SSE2 (`128` `mulx`) | `3` / `void` | `0x534a25`, `0x534f02` |
| `NT-SYMCRYPT-0022` | `0x5366f0` | `[0x5366f0..0x5369a3)` | `691` | ABSENT | `FdefMontgomeryReduce` (var, non-ADX) | Scalar+SSE2 | `3` / `void` | `0x5351da` (fallback in `0x5351a0`) |
| `NT-SYMCRYPT-0023` | `0x5301d0` | `[0x5301d0..0x530741)` | `1,393` | ABSENT | `ModMul384` (P-384 special form) | BMI2+ADX (`54` `mulx`) | `4` / `void` | `0x534c3e`; `.rdata+0x59f8` (`0x69f8`) |
| `NT-SYMCRYPT-0024` | `0x530750` | `[0x530750..0x53077d)` | `45` | ABSENT | `ModSquare384` (P-384 special form) | Jump to `0x5301e0` | `3` / `void` | `.rdata+0x5a00` (`0x6a00`) |
| `NT-SYMCRYPT-0025` | `0x5300e0` | `[0x5300e0..0x5301be)` | `222` | `295` | `ModAdd384` | ADX | `4` / `void` | `.rdata+0x59e0` (`0x69e0`) |
| `NT-SYMCRYPT-0026` | `0x536a30` | `[0x536a30..0x536ae3)` | `179` | `192` | `ModAdd384` (non-ADX) | Scalar | `4` / `void` | `.rdata+0x59e8` (`0x69e8`) |
| `NT-SYMCRYPT-0027` | `0x52fd60` | `[0x52fd60..0x53009e)` | `830` | ABSENT | `ModMul256` | BMI2+ADX (`32` `mulx`) | `4` / `void` | `0x534c1e`; `.rdata+0x5978` (`0x6978`) |
| `NT-SYMCRYPT-0028` | `0x5300b0` | `[0x5300b0..0x5300d9)` | `41` | ABSENT | `ModSquare256` | Jump to `0x52fd6e` | `3` / `void` | `.rdata+0x5980` (`0x6980`) |
| `NT-SYMCRYPT-0029` | `0x536af0` | `[0x536af0..0x536e37)` | `839` | ABSENT | `ModMul256` (non-ADX) | Scalar (`mul`) | `4` / `void` | Shared tail target of `0x536e40` |
| `NT-SYMCRYPT-0030` | `0x536e40` | `[0x536e40..0x536e89)` | `73` | `18+10` | `ModReduce256` (512→256, non-ADX) | Jump to `0x536c53` | `3` / `void` | `0x53480c`, `0x534828`, `0x534b8e` |
| `NT-SYMCRYPT-0031` | `0x52fcc0` | `[0x52fcc0..0x52fd50)` | `144` | `199` | `ModAdd256` | ADX | `4` / `void` | `.rdata+0x5960` (`0x6960`) |
| `NT-SYMCRYPT-0032` | `0x5369b0` | `[0x5369b0..0x536a21)` | `113` | `98` | `ModAdd256` (non-ADX) | Scalar | `4` / `void` | `.rdata+0x5968` (`0x6968`) |
| `NT-SYMCRYPT-0033` | `0x52fab0` | `[0x52fab0..0x52fcad)` | `509` | `563` | `FdefModDivPow2` | BMI2+ADX (`8` `mulx`) | `4` / `void` | `0x533e36` (dispatcher `0x533df8`) |
| `NT-SYMCRYPT-0034` | `0x533e60` | `[0x533e60..0x533f3c)` | `220` | `183` | `FdefModDivPow2` (non-ADX) | Scalar (`u32` loop) | `4` / `void` | `0x533e3d` (fallback in `0x533df8`) |
| `NT-SYMCRYPT-0035` | `0x535fe0` | `[0x535fe0..0x53602f)` | `79` | `98` | `FdefRawAdd` | Scalar | `4` / `u64` (`0`/`1`) | `0x52cf2f`, `0x52cf70`, `0x52d6b8` |
| `NT-SYMCRYPT-0036` | `0x536040` | `[0x536040..0x53608f)` | `79` | `163` | `FdefRawSub` | Scalar | `4` / `u64` (`0`/`1`) | `0x52d4ea`, `0x52d517`, `0x52d59c`, `0x52db90` |
| `NT-SYMCRYPT-0037` | `0x5360a0` | `[0x5360a0..0x5360f6)` | `86` | ABSENT | `FdefMaskedCopy` | SSE2 (`pand`/`por`) | `4` / `void` | `0x535521`, `0x5357d3`, `0x535888` |
| `NT-SYMCRYPT-0038` | `0x51edd8` | `[0x51edd8..0x51ef74)` | `412` | `337` | `Marvin32` append+finalize | Scalar | `4` / `void` | `0x9ab611`, `0xac2f41`, `0xac9d54` |

---

## 4. Detailed Behavioral Specifications

### 4.1 Group G6 — `FdefMontgomeryReduce` (`NT-SYMCRYPT-0020` – `NT-SYMCRYPT-0022`)

**Functions:** `0x52edb0` (generic `nDigits`, ADX+BMI2), `0x532cd0` (fixed `nDigits = 2`, ADX+BMI2), `0x5366f0` (generic `nDigits`, non-ADX scalar fallback dispatched by `0x5351a0` when CPU feature bits `0x181` in `0xe0a730`/CPUID are set).

- **Signature (no `GT4`):** `(pmMod: *const SYMCRYPT_MODULUS, pSrc: *mut u64, pDst: *mut u64) -> void`
- **Parameters & dimensions:**
  - `nDigits = *(u32*)(pmMod + 0x04)` for `0x52edb0` and `0x5366f0` (`nDigits >= 1`); **hardcoded `nDigits = 2`** for `0x532cd0` (field at `pmMod + 0x04` is ignored).
  - Let `L = nDigits * 8` (`u64` limbs; `64 * nDigits` bytes per modulus-sized buffer). Let `R = 2^(64 * L) = 2^(512 * nDigits)`.
  - `M` = `L` little-endian `u64` limbs at `pmMod + 0x80`. Precondition: `M` is odd (`M[0] & 1 == 1`) and `0 < M < R`.
  - `inv64 = *(u64*)(pmMod + 0x18) = (-M[0]^(-1)) mod 2^64`.
  - `pSrc` points to `2 * L` little-endian `u64` limbs (`128 * nDigits` bytes) representing an unsigned integer `S` with precondition **`0 <= S < M * R`**.
  - `pDst` points to `L` little-endian `u64` limbs (`64 * nDigits` bytes).
- **Behavioral contract:**
  1. **Phase 1 (Montgomery reduction loop, `i = 0 .. L-1`):** Maintain a 1-bit top carry `c ∈ {0, 1}` (initially `0`). For each limb position `i`:
     - Compute `m_i = (pSrc[i] * inv64) mod 2^64`.
     - Add `m_i * M` into `pSrc[i .. i + L - 1]` (storing `m_i` in `pSrc[i]` is optional; native code overwrites `pSrc[0 .. L-1]` with quotient limbs as scratch).
     - Propagate the carry out of limb `i + L - 1` plus the previous top carry `c` into `pSrc[i + L]`, producing the new top carry `c ∈ {0, 1}` for position `i + L + 1` (at `i = L - 1`, `c` is the bit at weight `2^(64 * L)` above `T = pSrc[L .. 2*L - 1]`).
     - Wait: mathematically, `S + q * M = (c * R + T) * R` where `q = sum(m_i * 2^(64*i)) < R`, so `c * R + T = (S + q * M) / R ∈ [0, 2 * M)`.
  2. **Phase 2 (Constant-time conditional subtraction):**
     - Compute `(diff, borrow) = T - M` over `L` limbs (`borrow ∈ {0, 1}`).
     - If `c == 1` OR `borrow == 0` (i.e., `c * R + T >= M`), write `diff` to `pDst[0 .. L-1]`; otherwise write `T` to `pDst[0 .. L-1]`.
     - Equivalently in native branchless mask form: `select_unsub = (c as i32) - (borrow as i32)` (`-1` selects `T`; `0` selects `diff`).
  3. **Postcondition:** `pDst = S * R^(-1) mod M`, strictly normalized into `[0, M)`.
- **Aliasing & side effects:**
  - `pSrc` is **mutated in place as scratch** (`pSrc[0 .. 2*L - 1]` is clobbered). Callers (`0x534990`, `0x5349f0`, `0x534e80`, `0x534ed0`) discard the scratch buffer immediately after return.
  - **`pDst` must NOT alias any part of `pSrc`** (Phase 2 writes `pDst[k] = pSrc[L+k] - M[k]` before reading `pSrc[L+k]` for the masked select, so even `pDst == &pSrc[L]` would corrupt the result in native code).
  - `pDst` must NOT alias `pmMod`.
- **Alignment:** Native code uses aligned `movdqa` (`16`-byte alignment) on `pSrc` and `pDst` during the masked select. Scalar clean-room `u64` reads/writes work at any alignment.
- **Return value:** `void` (do not specify `rax`).
- **Uncertainty:** Behavior when `S >= M * R` (violating SymCrypt's precondition) is unspecified; a single conditional subtraction may leave `pDst >= M`. Also `nDigits == 0` is invalid (native post-decrement loop would wrap to `2^32`).

### 4.2 Group G7 — 384-bit / P-384 Special Montgomery Field Primitives (`NT-SYMCRYPT-0023` – `NT-SYMCRYPT-0026`)

Referenced via the 384-bit prime-field vtable at `.rdata+0x59e0` (`0x69e0`). All operands are **6 little-endian `u64` limbs (`48 B`)** representing values in `[0, M)` with Montgomery radix `R = 2^384`.

- **`NT-SYMCRYPT-0023` — `0x5301d0` (`ModMul384`, P-384 special form):**
  - Signature: `(pmMod: *const SYMCRYPT_MODULUS, pSrc1: *const [u64; 6], pSrc2: *const [u64; 6], pDst: *mut [u64; 6]) -> void`.
  - Computes `pDst = (pSrc1 * pSrc2 * 2^(-384)) mod M` normalized to `[0, M)`.
  - **Special-form note (important!):** The native ADX kernel exploits NIST P-384's structure (`M[3..5] == 0xffff_ffff_ffff_ffff`, `(2^384 - M)[1] == M[0]`, `(2^384 - M)[2] == 1`, `(2^384 - M)[3..5] == 0`) to save `18` `mulx` instructions (`36` product + `18` reduce = `54` `mulx` total). **A general 6-limb CIOS Montgomery multiply reading `M[0..5]` from `pmMod + 0x80` and `inv64` from `pmMod + 0x18` matches `0x5301d0` identically for P-384 AND for any valid 384-bit odd modulus.**
  - **Aliasing:** All input limbs are consumed before `pDst` is written; `pDst == pSrc1`, `pDst == pSrc2`, and `pSrc1 == pSrc2` are all safe.
  - **Uncertainty:** If called with a non-P-384 modulus whose upper 192 bits are not all 1s, the native implementation would produce incorrect output, whereas a general 6-limb CIOS implementation would produce the mathematically standard Montgomery product. Because `0x69e0` is specifically the P-384 prime table, this is unobservable for valid callers.

- **`NT-SYMCRYPT-0024` — `0x530750` (`ModSquare384`, P-384 special form):**
  - Signature: `(pmMod: *const SYMCRYPT_MODULUS, pSrc: *const [u64; 6], pDst: *mut [u64; 6]) -> void`.
  - Native body redirects `r9 = r8, r8 = rdx` and tail-jumps into `0x5301e0`. Computes `pDst = (pSrc^2 * 2^(-384)) mod M` normalized to `[0, M)`. `pDst == pSrc` is safe.

- **`NT-SYMCRYPT-0025` — `0x5300e0` (`ModAdd384`, ADX) & `NT-SYMCRYPT-0026` — `0x536a30` (`ModAdd384`, non-ADX):**
  - Signature: `(pmMod: *const SYMCRYPT_MODULUS, pSrc1: *const [u64; 6], pSrc2: *const [u64; 6], pDst: *mut [u64; 6]) -> void`.
  - Computes `pDst = (pSrc1 + pSrc2) mod M` for inputs `0 <= pSrc1, pSrc2 < M` (single conditional subtract of `M`, equivalently adding `2^384 - M` from `pmMod + 0x100` in ADX path and selecting when either sum carries or adjusted sum carries).
  - **Aliasing:** All inputs are loaded into registers before storing `pDst`; all aliasing among `pSrc1`, `pSrc2`, `pDst` is safe.

### 4.3 Group G8 — 256-bit Special Montgomery Field Primitives (`NT-SYMCRYPT-0027` – `NT-SYMCRYPT-0032`)

Referenced via the 256-bit prime-field vtable at `.rdata+0x5960` (`0x6960`). Output and standard operands are **4 little-endian `u64` limbs (`32 B`)** in `[0, M)` with Montgomery radix `R = 2^256`. Unlike `0x5301d0`, these work for **any** odd 256-bit modulus `M` (including NIST P-256).

- **`NT-SYMCRYPT-0027` — `0x52fd60` (`ModMul256`, ADX) & `NT-SYMCRYPT-0029` — `0x536af0` (`ModMul256`, non-ADX):**
  - Signature: `(pmMod: *const SYMCRYPT_MODULUS, pSrc1: *const [u64; 4], pSrc2: *const [u64; 4], pDst: *mut [u64; 4]) -> void`.
  - Computes `pDst = (pSrc1 * pSrc2 * 2^(-256)) mod M` normalized to `[0, M)` using `M` at `pmMod + 0x80` and `inv64` at `pmMod + 0x18`. (In `0x52fd60`, the final conditional subtract adds `2^256 - M` from `pmMod + 0x100`.)
  - **Aliasing:** `pDst == pSrc1`, `pDst == pSrc2`, and `pSrc1 == pSrc2` are all safe.

- **`NT-SYMCRYPT-0028` — `0x5300b0` (`ModSquare256`, ADX):**
  - Signature: `(pmMod: *const SYMCRYPT_MODULUS, pSrc: *const [u64; 4], pDst: *mut [u64; 4]) -> void`.
  - Redirects `r9 = r8, r8 = rdx` and tail-jumps into `0x52fd6e`. Computes `pDst = (pSrc^2 * 2^(-256)) mod M` in `[0, M)`. `pDst == pSrc` is safe.

- **`NT-SYMCRYPT-0030` — `0x536e40` (`ModReduce256`, 512→256, non-ADX):**
  - Signature: `(pmMod: *const SYMCRYPT_MODULUS, pSrc: *const [u64; 8], pDst: *mut [u64; 4]) -> void`.
  - Loads all 8 limbs of `pSrc` (`64 B`, representing `0 <= S < M * 2^256`) into registers and jumps into the 4-limb Montgomery-reduce tail of `0x536af0` (`0x536c53`). Does **NOT** mutate `pSrc`!
  - Computes `pDst = (S * 2^(-256)) mod M` normalized to `[0, M)`.
  - **Aliasing:** Safe when `pDst` overlaps `pSrc` (all 8 input limbs loaded before storing 4 output limbs).

- **`NT-SYMCRYPT-0031` — `0x52fcc0` (`ModAdd256`, ADX) & `NT-SYMCRYPT-0032` — `0x5369b0` (`ModAdd256`, non-ADX):**
  - Signature: `(pmMod: *const SYMCRYPT_MODULUS, pSrc1: *const [u64; 4], pSrc2: *const [u64; 4], pDst: *mut [u64; 4]) -> void`.
  - Computes `pDst = (pSrc1 + pSrc2) mod M` for `0 <= pSrc1, pSrc2 < M`. All aliasing among `pSrc1`, `pSrc2`, `pDst` is safe.

### 4.4 Group G9 — `FdefModDivPow2` & Raw Fdef Helpers (`NT-SYMCRYPT-0033` – `NT-SYMCRYPT-0037`)

- **`NT-SYMCRYPT-0033` — `0x52fab0` (`FdefModDivPow2`, ADX) & `NT-SYMCRYPT-0034` — `0x533e60` (`FdefModDivPow2`, non-ADX):**
  - Dispatcher `0x533df8` chooses `0x52fab0` (ADX+BMI2) or `0x533e60` (scalar fallback).
  - Signature: `(pmMod: *const SYMCRYPT_MODULUS, pSrc: *const u64, kBits: u32, pDst: *mut u64) -> void`.
  - Dimensions: `nDigits = *(u32*)(pmMod + 0x04) >= 1`, `L = nDigits * 8` limbs for both `pSrc` and `pDst`.
  - Preconditions: `M` is odd, `0 <= pSrc < M`, `1 <= kBits <= 64` (note: `0x533e60` iterates `kBits` times halving modulo `M` so it even works for `kBits > 64`, while `0x52fab0` computes one masked multiple of `M` for `1 <= kBits <= 64` and handles `kBits == 64` explicitly via `cmove` zeroing the shifted-in high bits).
  - Behavioral contract: Computes `q = (pSrc[0] * inv64) & ((1u128 << kBits) - 1)`, then `pDst = (pSrc + q * M) >> kBits` (exact integer division; low `kBits` bits of `pSrc + q * M` are guaranteed `0`). Because `pSrc <= M - 1` and `q <= 2^kBits - 1`, `pSrc + q * M <= 2^kBits * M - 1`, so **`pDst` is guaranteed strictly in `[0, M)` with no conditional subtraction needed**, satisfying `pDst * 2^kBits ≡ pSrc (mod M)`.
  - **Aliasing:** `pDst == pSrc` is safe (both native routines consume `pSrc` sequentially low-to-high into `pDst`, then shift `pDst` in place). Partial non-equal overlap is invalid.
  - **Uncertainty:** `kBits == 0` is outside contract (in `0x52fab0`, `sub eax, 0` produces mask `u64::MAX` instead of `0`; in `0x533e60`, `add ebp, -1` wraps to `2^32 - 1` iterations). Clean-room callers should never pass `kBits == 0`.

- **`NT-SYMCRYPT-0035` — `0x535fe0` (`FdefRawAdd`):**
  - Signature: `(pSrc1: *const u64, pSrc2: *const u64, pDst: *mut u64, nDigits: u32) -> u64`.
  - Computes little-endian unsigned sum `pDst[0 .. nDigits*8 - 1] = (pSrc1 + pSrc2) mod 2^(512 * nDigits)` and returns carry-out (`0` or `1`). `nDigits >= 1`. Equal-pointer aliasing (`pDst == pSrc1`, `pDst == pSrc2`, `pSrc1 == pSrc2`) is safe.

- **`NT-SYMCRYPT-0036` — `0x536040` (`FdefRawSub`):**
  - Signature: `(pSrc1: *const u64, pSrc2: *const u64, pDst: *mut u64, nDigits: u32) -> u64`.
  - Computes little-endian unsigned difference `pDst[0 .. nDigits*8 - 1] = (pSrc1 - pSrc2) mod 2^(512 * nDigits)` and returns borrow-out (`0` or `1`, i.e., `1` iff `pSrc1 < pSrc2`). `nDigits >= 1`. Equal-pointer aliasing is safe.

- **`NT-SYMCRYPT-0037` — `0x5360a0` (`FdefMaskedCopy`):**
  - Signature: `(pSrc: *const u64, pDst: *mut u64, nDigits: u32, mask: u32) -> void`.
  - For each 32-bit lane across `nDigits * 16` `u32` words (`64 * nDigits` bytes), computes `pDst[j] = (pSrc[j] & mask) | (pDst[j] & !mask)`. For standard SymCrypt masks (`0` or `0xffff_ffff`), this copies `pSrc` to `pDst` iff `mask != 0`. `nDigits >= 1`. `pDst == pSrc` is a safe no-op. Native uses aligned `movdqa` (`16`-byte alignment).

### 4.5 Group G10 — `Marvin32` One-Shot / Finalize (`NT-SYMCRYPT-0038` — `0x51edd8`)

*(Evidence: `decompiler-derived` + `official` Microsoft Marvin32 specification; `0` callees, `0` globals.)*

- **Signature (no `GT4`):** `(pSeed: *const [u32; 2], pData: *const u8, cbData: u64, pResult: *mut [u32; 2]) -> void`.
- **Behavioral contract (little-endian 32-bit word arithmetic, wrapping):**
  - Define `mix(p0, p1)`:
    1. `p1 ^= p0; p0 = rotl32(p0, 20)`
    2. `p0 += p1; p1 = rotl32(p1, 9)`
    3. `p1 ^= p0; p0 = rotl32(p0, 27)`
    4. `p0 += p1; p1 = rotl32(p1, 19)`
  - Load `p0 = pSeed[0]`, `p1 = pSeed[1]`.
  - While `cbData >= 8`: load two LE `u32` words `w0, w1`; do `p0 += w0; mix(p0, p1); p0 += w1; mix(p0, p1)`; advance `pData += 8`, `cbData -= 8`.
  - If remaining `cbData >= 4`: load one LE `u32` word `w0`; do `p0 += w0; mix(p0, p1)`; advance `pData += 4`, `cbData -= 4`.
  - Form final LE `u32` word `fin` from the remaining `0..3` bytes followed immediately by terminator byte `0x80` (zero-padded to 32 bits):
    - `0` bytes: `0x0000_0080`
    - `1` byte: `b0 | 0x0000_8000`
    - `2` bytes: `b0 | (b1 << 8) | 0x0080_0000`
    - `3` bytes: `b0 | (b1 << 8) | (b2 << 16) | 0x8000_0000`
  - Finalize: `p0 += fin; mix(p0, p1); mix(p0, p1)`.
  - Store `pResult[0] = p0`, `pResult[1] = p1`.
- **Edge cases:** `cbData == 0` does not dereference `pData`. `pResult` may alias `pSeed` (seed loaded before loop, result stored at end).

---

## 5. Remaining `>= 1,000 B` Functions Skipped / Deferred (19 Functions)

All other `>= 1,000 B` `.pdata` entries in `0x518000..0x545000` are **not** zero-dependency leaf kernels:

| RVA | Size (B) | Map (B) | Handler | Calls (uniq/total) | RW Globals | Reason Skipped |
|---|---:|---:|---|---|---:|---|
| `0x51ab04` | `4,350` | `4,133` | None | `4/14` | `0` | Non-SymCrypt page-range table walker |
| `0x537c58` | `1,995` | `1,679` | `/GS` (`0x5038d4`) | `10/69` | `1` (cookie) | High-level SymCrypt multi-call routine |
| `0x5233a4` | `1,755` | `1,953` | None | `17/35` | `1` (`0xe0f3d4`) | Deferred G5 (RSA/PK core, `argc=12`, alloc) |
| `0x52b900` | `1,561` | `2,284` | `/GS` (`0x5038d4`) | `23/35` | `1` (cookie) | Deferred G5 (EC vtable `+0x20`, `argc=7`) |
| `0x525ed0` | `1,470` | `1,884` | `/GS` (`0x5038d4`) | `26/43` | `1` (cookie) | Deferred G5 (RSA verify, `argc=7`) |
| `0x52583c` | `1,464` | `1,864` | None | `26/38` | `0` | Deferred G5 (RSA sign/pad, `argc=8`) |
| `0x51bc08` | `1,434` | `1,304` | None | `3/5` | `0` | Non-SymCrypt sibling of `0x51ab04` |
| `0x523c74` | `1,425` | `1,640` | None | `20/32` | `0` | Deferred G5 (`Fdef`/hash setup, `argc=5`) |
| `0x52a824` | `1,384` | `1,489` | None | `20/64` | `0` | Deferred G5 (`Fdef` loop, `argc=9`) |
| `0x522818` | `1,307` | `756` | `/GS` (`0x5038d4`) | `29/50` | `1` (cookie) | High-level SymCrypt multi-call routine |
| `0x53fea8` | `1,285` | `1,105` | None | `4/4` | `1` (`0xfc0fc0`) | Non-leaf kernel routine w/ RW global |
| `0x52b3f0` | `1,280` | `1,751` | `/GS` (`0x5038d4`) | `16/24` | `1` (cookie) | Deferred G5 (EC vtable `+0x28`, `argc=8`) |
| `0x52c4b8` | `1,252` | `1,843` | `/GS` (`0x5038d4`) | `8/25` | `1` (cookie) | Deferred G5 (EC/mod exp, `argc=8`) |
| `0x524704` | `1,214` | `1,795` | None | `29/31` | `1` (`0xe0f3d4`) | Deferred G5 (RSA key setter, `argc=8`) |
| `0x53f1a0` | `1,174` | `1,388` | None | `10/15` | `6+` | Non-crypto kernel routine w/ RW globals |
| `0x53cf80` | `1,144` | `1,264` | None | `13/29` | `6+` | Non-crypto kernel routine w/ RW globals |
| `0x5425b4` | `1,117` | `1,737` | None | `15/22` | `3` | Non-crypto kernel routine w/ RW globals |
| `0x537850` | `1,023` | `796` | `/GS` (`0x5038d4`) | `6/28` | `1` (cookie) | High-level SymCrypt multi-call routine |
| `0x53a620` | `1,023` | `989` | None | `9/23` | `0` | High-level SymCrypt multi-call routine |

*(Note: Smaller zero-callee non-crypto functions also seen during the full range scan include `0x53ac08` [`600 B`, map `602 B`], `0x53e2a0` [`468 B`, map `466 B`], and `0x544898` [`919 B`, map `968 B`, calls `memset` + another helper].)*

---

## 6. Clean-Room Test Vectors (Python-Verified)

All vectors below were computed independently from the mathematical definitions in Section 4:

1. **`FdefMontgomeryReduce` (`G6`):**
   - `nDigits = 1` (`R = 2^512`), `M = 2^512 - 569`, `inv64 = 0x58a1f7e6ce0f4c09`:
     - `S = (M - 3) * (M - 5)` → `res_limb[0] = 0x317d868612e573e1`, `res_limb[7] = 0x4aaf773a09e5e7b4` (check `(res * 2^512) mod M == 15`).
   - `nDigits = 2` (`R = 2^1024`), `M = 2^1024 - 105`, `inv64 = 0x8fd8fd8fd8fd8fd9`:
     - `S = (M - 7) * (M - 11)` → `res_limb[0] = 0x4444444444444429`, `res_limb[15] = 0x4444444444444444` (check `(res * 2^1024) mod M == 77`).
   - Edge cases to include in differential tests: `S = 0 → 0`, `S = R mod M → 1`, `S = M - 1` (plus carry-forcing `S = (M - 1)^2` where `M = 2^(512*n) - 1`).

2. **NIST P-384 (`G7`) & P-256 (`G8`):**
   - `P-256`: `M = [0xffffffffffffffff, 0x00000000ffffffff, 0x0, 0xffffffff00000001]`, `inv64 = 0x0000000000000001`, `2^256 - M = [0x1, 0xffffffff00000000, 0xffffffffffffffff, 0xfffffffe]`.
     - `ModMul256(2, 3) = 0xfffffff9_00000012_ffffffee_0000000c_00000006_fffffff4_00000012_00000005`.
   - `P-384`: `M = [0x00000000ffffffff, 0xffffffff00000000, 0xfffffffffffffffe, 0xffffffffffffffff, 0xffffffffffffffff, 0xffffffffffffffff]`, `inv64 = 0x0000000100000001`, `2^384 - M = [0xffffffff00000001, 0x00000000ffffffff, 0x1, 0x0, 0x0, 0x0]`.
     - `ModMul384(2, 3) = 0x00000078_00000078_00000048_00000011_ffffffed_ffffffe1_ffffffe7_fffffff3_ffffff87_ffffff15_ffffff46_00000024`.
   - `ModAdd`: test `(0, 0) → 0`, `(M - 1, 1) → 0`, `(M - 1, M - 1) → M - 2`, and full aliasing (`pDst == pSrc1 == pSrc2`).

3. **`FdefModDivPow2` (`G9`):**
   - `nDigits = 1`, `M = 2^512 - 569`, `pSrc = 1`, `kBits = 64`:
     - `dst_limb[0] = 0xffffffffffffff3b`, `dst_limb[7] = 0x58a1f7e6ce0f4c08` (verify `(dst << 64) % M == 1`).
   - Test `kBits ∈ {1, 7, 32, 63, 64}`, `pSrc ∈ {0, 1, M - 1}`, and `pDst == pSrc`.

4. **`FdefRawAdd` / `FdefRawSub` / `FdefMaskedCopy` (`G9`):**
   - Add: all-`u64::MAX` + `1` → all-`0`, return `1`; `0 + 0 → 0`, return `0`.
   - Sub: `0 - 1` → all-`u64::MAX`, return `1`; `5 - 5 → 0`, return `0`.
   - MaskedCopy: `mask = 0` preserves `pDst`; `mask = 0xffff_ffff` copies `pSrc`; mixed bitmask `0x00ff_00ff` mixes lane-wise.

5. **`Marvin32` (`G10` — `0x51edd8`):**
   - Seed `(p0, p1) = (0x55555555, 0xaaaaaaaa)`:
     - `""` → `(0x7b2d7e97, 0x0e477af4)`
     - `"a"` → `(0xd3a28e69, 0xe33ec55d)`
     - `"abcd"` → `(0xe09f85e9, 0xa1e0c974)`
     - `"abcdefgh"` → `(0x0735c87a, 0xc92045bd)`
   - Differential tests should also cover tail lengths `2, 3, 5, 6, 7` and `pResult == pSeed`.
