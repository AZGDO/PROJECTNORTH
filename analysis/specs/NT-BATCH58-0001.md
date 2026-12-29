# NT-BATCH58-0001 — Clean-Room Behavioral Specification (Kernel CRT `printf` / `scanf` Engine Cluster)

| Field | Value |
|---|---|
| Spec ID range | `NT-BATCH58-0001` – `NT-BATCH58-0006` *(grouped as `CRT-OUT` and `CRT-IN`)* |
| Target binary | Win11 26H2 `ntoskrnl.exe` build `10.0.26100.9457` (`ImageBase: 0x140000000`) |
| Input SHA-256 | `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2` |
| Scan scope | 16 largest remaining `0x500000..0x550000` functions (`36,559 B` `.pdata`, `40,616 B` `payload.map`) |
| Primary evidence classes | `target-binary-fact` (PE `.pdata`, unwind info, `.reloc`, DVRT, `payload.map` symbol sizes, `.rdata` lookup tables, caller/callee maps); `decompiler-derived` (behavioral prose, ABI/struct/edge-case contracts); `official` (Microsoft CRT `_output_l`/`_woutput_l`/`_output_s_l`/`_woutput_s_l`/`_input_s_l`/`_winput_s_l` and NT `ANSI_STRING`/`UNICODE_STRING` `%Z` formatting contracts) |
| Clean-room posture | Behavior-first prose, ABI tables, state transition matrices, edge cases, and Python-verified test vectors only — zero pseudocode, zero disassembly |

> [!NOTE]
> **Image-wide safety verification across all 6 specified CRT kernels (`NT-BATCH58-0001`–`0006`):**
> - Every function is **single-chunk** in `.text`, has **`0` base `.reloc` overlaps**, **`0` exact DVRT overlaps**, **`0` indirect calls**, **`0` `gs:` accesses**, **`0` tail calls**, and **`argc <= 4`** (**zero** `_NB_FAST_ARGC_GT4` wrappers required).
> - **Why the 4 `_output*` functions have `/GS` (`0x5038d4` / `0x6a9380`) natively:** They allocate a 512-byte (narrow) or 1024-byte (wide) stack digit buffer. A clean-room rewrite using a bounded fixed integer buffer (`[u8; 64]` or `[u16; 64]` — max 64 octal/decimal/hex digits for a `u64`, with width/precision padding streamed directly to the output sink) eliminates the `/GS` cookie, `__GSHandlerCheck` (`0x5038d4`), `memset` (`0x6c3a40`), and the 91-byte FSM lookup tables completely.
> - **About the `ExCleanupRundownProtectionCacheAware` call sites:** In `ntoskrnl.exe` `10.0.26100.9457`, RVA `0x4a10c0` is an ICF-merged bare `ret 0` no-op stub (shared with `_invalid_parameter_noinfo`). No rundown lock is actually touched; clean-room replacements simply return `-1` / stop as specified below.
> - **Size note:** `.pdata` sizes below are exact exclusive `EndAddress - BeginAddress` (1 byte larger than inclusive `End - Begin - 1` reported by some triage tables).

---

## 1. Executive Summary & Replacement Groups

Out of the 16 analyzed functions (`36,559 B` native `.pdata`, `40,616 B` `payload.map`):

- **6 functions are pure, high-shrink, clean-room rewritable MSVC kernel CRT formatting/scanning engines** totaling **`13,643 B` native `.pdata` / `16,051 B` `payload.map`** (all integer/char/string/NT-string — **zero floating-point support**).
- **10 functions are skipped / deferred** totaling **`22,916 B` native `.pdata` / `24,565 B` `payload.map`**: PatchGuard/KPP interrupt & page-validation routines (`0x50a090`, `0x51ab04`, `0x51bc08`) and deferred multi-callee SymCrypt RSA/EC high-level routines (`0x537c58`, `0x5233a4`, `0x52b900`, `0x525ed0`, `0x52583c`, `0x523c74`, `0x52a824`).

| Group | Spec IDs | Family | RVAs (`nat` / `map`) | Native Total | Map Total | Clean-Room Helper | Est. Compiled Size | Est. Map Shrink |
|---|---|---|---|---:|---:|---|---:|---:|
| **CRT-OUT** | `0001`–`0004` | `_output_l`, `_woutput_l`, `_output_s_l`, `_woutput_s_l` | `0x502e38` (`2,159`/`2,630`), `0x50240c` (`2,310`/`2,625`), `0x506324` (`2,125`/`2,747`), `0x506e7c` (`2,373`/`2,864`) | **`8,967 B`** | **`10,866 B`** | 1 shared generic `crt_output(stream, fmt, ap, wide, secure)` + 4 tiny wrappers | `~1,800–2,400 B` | **`~4.5x–6.0x`** (`~8.5–9.0 KB` saved) |
| **CRT-IN** | `0005`–`0006` | `_input_s_l`, `_winput_s_l` | `0x507b60` (`2,207`/`2,543`), `0x508948` (`2,469`/`2,642`) | **`4,676 B`** | **`5,185 B`** | 1 shared generic `crt_input_s(stream, fmt, ap, wide)` + 2 tiny wrappers | `~1,500–2,100 B` | **`~2.5x–3.5x`** (`~3.1–3.7 KB` saved) |
| **Total** | **`0001`–`0006`** | **6 kernel CRT engines** | — | **`13,643 B`** | **`16,051 B`** | **2 shared helpers + 6 wrappers** | **`~3,300–4,500 B`** | **`~3.6x–4.9x`** (**`~11.6–12.8 KB` saved**) |

> [!TIP]
> **Low-codepage dependency note:** For ASCII (`0x00..0x7F`), narrow↔wide conversion is a direct zero-extension / truncation fast-path. For non-ASCII characters (`>= 0x80`), native `_output_l`/`_output_s_l` delegate to `RtlUnicodeToMultiByteN` (`0x899f70`, exported) and native `_woutput_l`/`_woutput_s_l` delegate to `mbtowc` (`0x5003b0`, exported). Clean-room implementations should keep those exact two exported calls on the `>= 0x80` slow path so active OEM/ANSI code page semantics are preserved with zero regression.

---

## 2. Master Candidate Table (6 Rewritable CRT Kernels)

| Spec ID | RVA | `.pdata` Span | Nat (B) | Map (B) | `payload.map` Symbol | Role | `argc` / Signature | Native SEH/GS | External Kernel Deps | Callers |
|---|---|---|---:|---:|---|---|---|---|---|---|
| `NT-BATCH58-0001` | `0x502e38` | `[0x502e38..0x5036a7)` | `2,159` | `2,630` | `flex_nx_0_502e38` | `_output_l` (narrow, non-`_s`) | `4`: `(stream, fmt, _locale, va)` → `i32` | `/GS` (`0x5038d4`) | `RtlUnicodeToMultiByteN` (non-ASCII `%C`/`%S`/`%lc`/`%ls`) | `0x4feba7`, `0x4ff6b4`, `0x500d53`, `0x501439` |
| `NT-BATCH58-0002` | `0x50240c` | `[0x50240c..0x502d12)` | `2,310` | `2,625` | `flex_nx_0_50240c` | `_woutput_l` (wide, non-`_s`) | `4`: `(stream, fmt, _locale, va)` → `i32` | `/GS` (`0x5038d4`) | `mbtowc` (non-ASCII `%hc`/`%hs`/`%S`) | `0x4fea97`, `0x4ff786`, `0x4ff9f3`, `0x4ffacd` |
| `NT-BATCH58-0003` | `0x506324` | `[0x506324..0x506b71)` | `2,125` | `2,747` | `flex_nx_0_506324` | `_output_s_l` (narrow, `_s`) | `3`: `(stream, fmt, va)` → `i32` | `/GS` (`0x5038d4`) | `RtlUnicodeToMultiByteN` (non-ASCII `%C`/`%S`/`%lc`/`%ls`) | `0x506cc1` |
| `NT-BATCH58-0004` | `0x506e7c` | `[0x506e7c..0x5077c1)` | `2,373` | `2,864` | `flex_nx_0_506e7c` | `_woutput_s_l` (wide, `_s`) | `3`: `(stream, fmt, va)` → `i32` | `/GS` (`0x5038d4`) | `mbtowc` (non-ASCII `%hc`/`%hs`/`%S`) | `0x506dc3` |
| `NT-BATCH58-0005` | `0x507b60` | `[0x507b60..0x5083ff)` | `2,207` | `2,543` | `flex_nx_0_507b60` | `_input_s_l` (narrow, `_s`) | `3`: `(stream, fmt, va)` → `i32` | None | `_pctype` (`0xe00000` → `0x1f200`) | `0x508457` (`_snscanf_s` helper) |
| `NT-BATCH58-0006` | `0x508948` | `[0x508948..0x5092ed)` | `2,469` | `2,642` | `flex_nx_0_508948` | `_winput_s_l` (wide, `_s`) | `3`: `(stream, fmt, va)` → `i32` | None | `_pwctype` (`0xe00008` → `0x1f402`) | `0x5088c5` (`_snwscanf_s` helper) |

> [!IMPORTANT]
> **Critical `argc` difference between non-`_s` and `_s` output variants:**
> - `0x502e38` (`_output_l`) and `0x50240c` (`_woutput_l`) take **4 arguments**: `rcx = stream`, `rdx = format`, `r8 = locale` (**always ignored**), `r9 = va_list`.
> - `0x506324` (`_output_s_l`) and `0x506e7c` (`_woutput_s_l`) take **3 arguments**: `rcx = stream`, `rdx = format`, `r8 = va_list`.
> - `0x507b60` (`_input_s_l`) and `0x508948` (`_winput_s_l`) take **3 arguments**: `rcx = stream`, `rdx = format`, `r8 = va_list`.

---

## 3. Shared Kernel `FILE` Stream Layout & NT String Layout

*(Evidence: `target-binary-fact` and `decompiler-derived` from caller setups at `0x4feb87`, `0x506ca8`, `0x506daa`, `0x508439`, `0x5088a4` and stream helpers `0x502d18`, `0x5036b0`, `0x5077c8`, `0x507b30`, `0x5092f4`, `0x509384`, `0x5093d0`.)*

### 3.1 Minimal Kernel `FILE` (`_iobuf`) Prefix

| Offset | Type | Field | Output (`_output*` / `_woutput*`) Semantics | Input (`_input_s*` / `_winput_s*`) Semantics |
|---:|---|---|---|---|
| `+0x00` | `*mut u8` | `_ptr` | Current write cursor; incremented by `1` (narrow) or `2` (wide) per emitted unit | Current read cursor; incremented/decremented by `1` (narrow) or `2` (wide) |
| `+0x08` | `i32` | `_cnt` | Remaining capacity **in bytes**. Narrow decrements by `1` per `char`; wide decrements by `2` per `wchar_t`. Underflow sets `_flag |= 0x20` and fails (`-1`). | Remaining unread bytes. Decrements by `1` (narrow) or `2` (wide); `< 0` yields `EOF` (`-1`) / `WEOF` (`0xFFFF`). |
| `+0x10` | `*mut u8` | `_base` | Buffer start pointer. **Counting-only mode:** if `(_flag & 0x40) != 0 && _base == NULL`, output does not write to memory or decrement `_cnt`; it only counts emitted units. | Buffer start pointer. `_ungetc_nolock` / `_ungetwc_nolock` checks `_base != NULL && _ptr > _base`. |
| `+0x18` | `u32` | `_flag` | Bit `0x40` (`_IOSTRG`), bit `0x02` (`_IOWRT`), bit `0x20` (`_IOERR` — set on overflow) | Bit `0x01` (`_IOREAD`), bit `0x40` (`_IOSTRG`), bit `0x08` (`_IOMYBUF`), bit `0x80` (`_IORW`); caller passes `0x49` (`'I'`) |

*(Callers typically construct `FILE` on the stack with `_flag = 0x42` for output and `_flag = 0x49` for input. Wide callers set `_cnt = min(wchars, 0x3FFFFFFF) * 2`, capped at `0x7FFFFFFF` bytes.)*

### 3.2 NT Counted String (`ANSI_STRING` / `UNICODE_STRING`) for `%Z`

| Offset | Type | Field | Contract |
|---:|---|---|---|
| `+0x00` | `u16` | `Length` | Byte length of string data (not NUL-terminated) |
| `+0x02` | `u16` | `MaximumLength` | Must satisfy `MaximumLength >= Length`; otherwise `%Z` aborts and returns `-1` |
| `+0x08` | `*const u8` | `Buffer` | If `pStr == NULL` or `Buffer == NULL`, emits `"(null)"` (narrow) / `L"(null)"` (wide) |

- **Wide `%Z`** (`%wZ`, `%lZ`, or bare `%Z` in `_woutput*` without `h`): requires `(Length & 1) == 0` **and** `((Buffer as usize) & 1) == 0` (2-byte aligned pointer). Note: `MaximumLength & 1` is **not** checked natively. If either check fails, returns `-1`. Unit count is `Length / 2` `u16` code units.
- **Narrow `%Z`** (`%hZ`, or bare `%Z` in `_output*` without `l`/`w`): unit count is `Length` bytes.

---

## 4. Detailed Behavioral Specifications

### 4.1 Group CRT-OUT — Kernel `printf` Engines (`NT-BATCH58-0001` – `NT-BATCH58-0004`)

- **Functions:**
  - `NT-BATCH58-0001`: `0x502e38` — `_output_l(stream, format, _locale, va_list) -> i32` (narrow, non-`_s`)
  - `NT-BATCH58-0002`: `0x50240c` — `_woutput_l(stream, format, _locale, va_list) -> i32` (wide, non-`_s`)
  - `NT-BATCH58-0003`: `0x506324` — `_output_s_l(stream, format, va_list) -> i32` (narrow, `_s`)
  - `NT-BATCH58-0004`: `0x506e7c` — `_woutput_s_l(stream, format, va_list) -> i32` (wide, `_s`)
- **Null-argument validation:** If `stream == NULL` or `format == NULL`, immediately return `-1` without modifying memory.
- **Return unit:** Number of `char` bytes (narrow) or `wchar_t` code units (wide) emitted/counted, or `-1` on write overflow, invalid `%Z`, invalid format sequence (`_s` only), or wide/narrow conversion failure.
- **Overflow / counting behavior:**
  - Counting mode: when `(stream._flag & 0x40) != 0 && stream._base == NULL`, advance `charsout` without dereferencing `_ptr` or modifying `_cnt`.
  - Write mode: emit each unit while `_cnt >= unit_size` (`1` narrow, `2` wide). If `_cnt < unit_size`, set `stream._flag |= 0x20` (`_IOERR`), set `charsout = -1`, and stop immediately.
  - Note: on `_woutput_s_l` (`0x5077c8`), writing `0xFFFF` (`WEOF`) checks `_flag & 0x20` and still succeeds (increments `charsout`) if no write error occurred.
- **Format-parsing FSM:**
  - Character classes for code points `0x20..0x7A` (anything outside maps to `OTHER = 0`):
    - `0` (`OTHER`): everything else (notably **`n`**, `e`, `E`, `f`, `F`→size, `g`, `G`, `a`, `A`)
    - `1` (`PERCENT`): `'%'`
    - `2` (`DOT`): `'.'`
    - `3` (`STAR`): `'*'`
    - `4` (`ZERO`): `'0'`
    - `5` (`DIGIT`): `'1'..'9'`
    - `6` (`FLAG`): `' '`, `'#'`, `'+'`, `'-'`
    - `7` (`SIZE`): `'F'`, `'I'`, `'L'`, `'N'`, `'h'`, `'j'`, `'l'`, `'t'`, `'w'`, `'z'`
    - `8` (`TYPE`): `'C'`, `'S'`, `'X'`, `'Z'`, `'c'`, `'d'`, `'i'`, `'o'`, `'p'`, `'s'`, `'u'`, `'x'`
  - **Non-`_s` (`0x1f0a0`, 8 states, index = `class * 8 + state`):** Invalid sequences fall back to `NORMAL` and emit the offending character literally. At end of format string, any state returns `charsout`.
  - **`_s` (`0x1f930`, 9 states, index = `class * 9 + state`):** Invalid transitions enter state `8` (`INVALID`) and immediately return `-1`. At end of format string, state must be `NORMAL (0)` or `TYPE (7)`; otherwise returns `-1`.

  **Non-`_s` transition table (`0x1f0a0`):**

  | Class \ State | NORMAL (0) | PERCENT (1) | FLAG (2) | WIDTH (3) | DOT (4) | PRECIS (5) | SIZE (6) | TYPE (7) |
  |---|---|---|---|---|---|---|---|---|
  | `OTHER` | NORMAL | NORMAL | NORMAL | NORMAL | NORMAL | NORMAL | NORMAL | NORMAL |
  | `PERCENT` | PERCENT | NORMAL | NORMAL | NORMAL | NORMAL | NORMAL | NORMAL | PERCENT |
  | `DOT` | NORMAL | DOT | DOT | DOT | NORMAL | NORMAL | NORMAL | NORMAL |
  | `STAR` | NORMAL | WIDTH | WIDTH | NORMAL | PRECIS | NORMAL | NORMAL | NORMAL |
  | `ZERO` | NORMAL | FLAG | FLAG | WIDTH | PRECIS | PRECIS | NORMAL | NORMAL |
  | `DIGIT` | NORMAL | WIDTH | WIDTH | WIDTH | PRECIS | PRECIS | NORMAL | NORMAL |
  | `FLAG` | NORMAL | FLAG | FLAG | NORMAL | NORMAL | NORMAL | NORMAL | NORMAL |
  | `SIZE` | NORMAL | SIZE | SIZE | SIZE | SIZE | SIZE | SIZE | NORMAL |
  | `TYPE` | NORMAL | TYPE | TYPE | TYPE | TYPE | TYPE | TYPE | NORMAL |

  **`_s` transition table (`0x1f930`):**

  | Class \ State | NORMAL (0) | PERCENT (1) | FLAG (2) | WIDTH (3) | DOT (4) | PRECIS (5) | SIZE (6) | TYPE (7) | INVALID (8) |
  |---|---|---|---|---|---|---|---|---|---|
  | `OTHER` | NORMAL | INVALID | INVALID | INVALID | INVALID | INVALID | INVALID | NORMAL | NORMAL |
  | `PERCENT` | PERCENT | NORMAL | INVALID | INVALID | INVALID | INVALID | INVALID | PERCENT | NORMAL |
  | `DOT` | NORMAL | DOT | DOT | DOT | INVALID | INVALID | INVALID | NORMAL | NORMAL |
  | `STAR` | NORMAL | WIDTH | WIDTH | INVALID | PRECIS | INVALID | INVALID | NORMAL | NORMAL |
  | `ZERO` | NORMAL | FLAG | FLAG | WIDTH | PRECIS | PRECIS | INVALID | NORMAL | NORMAL |
  | `DIGIT` | NORMAL | WIDTH | WIDTH | WIDTH | PRECIS | PRECIS | INVALID | NORMAL | NORMAL |
  | `FLAG` | NORMAL | FLAG | FLAG | INVALID | INVALID | INVALID | INVALID | NORMAL | NORMAL |
  | `SIZE` | NORMAL | SIZE | SIZE | SIZE | SIZE | SIZE | SIZE | NORMAL | NORMAL |
  | `TYPE` | NORMAL | TYPE | TYPE | TYPE | TYPE | TYPE | TYPE | NORMAL | NORMAL |

- **Flags & dynamic width/precision:**
  - `' '` → `FL_SIGNSP`, `'+'` → `FL_SIGN`, `'-'` → `FL_LEFT`, `'#'` → `FL_ALTERNATE`, `'0'` → `FL_LEADZERO`.
  - Dynamic `'*'` width: reads `i32` from `va_list` (8-byte slot). If `< 0`, sets `FL_LEFT` and uses `-w`.
  - Dynamic `'.*'` precision: reads `i32` from `va_list` (8-byte slot). If `< 0`, resets precision to unspecified (`-1`).
  - Bare `'.'` with no digits sets precision to `0`.
- **Length modifiers:**
  - `I`: sets `FL_I64` (64-bit). If immediately followed by `"64"`, consumes `"64"`; if followed by `"32"`, consumes `"32"` and clears `FL_I64` (32-bit).
  - `j`, `t`, `z`: sets `FL_I64` (64-bit).
  - `ll`: consumes both `l`s and sets `FL_LONGLONG` (64-bit).
  - `l`: sets `FL_LONG` (32-bit integer on Windows LLP64; wide char/string for `%c`/`%s`/`%Z`).
  - `h`: sets `FL_SHORT` (16-bit integer; narrow char/string for `%c`/`%s`/`%Z`). Note: `hh` is not distinguished from `h` — both set `FL_SHORT`.
  - `w`: sets `FL_WIDECHAR` (wide char/string).
  - `F`, `L`, `N`: ignored.
- **Conversion specifiers (no floating point):**
  - `%%`: emits literal `'%'` (in `PERCENT` state, transitions to `NORMAL`).
  - `d`, `i`: signed decimal (base 10). Negative value sets prefix `'-'`; otherwise `'+'` if `FL_SIGN`, else `' '` if `FL_SIGNSP`.
  - `u`: unsigned decimal (base 10).
  - `o`: unsigned octal (base 8). With `#`: ensures output starts with `'0'` (emits `"0"` even when precision is `0` and value is `0`).
  - `x` / `X`: unsigned lowercase / uppercase hex (base 16). With `#` and nonzero value: prefixes `"0x"` / `"0X"`.
  - `p`: forces `FL_I64` (64-bit), base 16, uppercase hex, **precision = `16`** (unconditionally overrides any specified precision). With `#` and nonzero value: prefixes `"0X"`.
  - `c` / `C`: single character. Reads 8-byte slot from `va_list`. Wide iff `FL_WIDECHAR | FL_LONG`, or `C` without `FL_SHORT` (in `_output*`); inverse rules apply in `_woutput*` where default is wide and `h` selects narrow.
  - `s` / `S`: NUL-terminated string, truncated to at most `precision` code units if `precision >= 0`. `NULL` prints `"(null)"` / `L"(null)"`. Cross-width conversion:
    - Narrow output printing wide `%S`/`%ls`/`%ws`/`%wZ`/`%lZ`: ASCII fast-path `wc <= 0x7F → wc as u8`, else `RtlUnicodeToMultiByteN`.
    - Wide output printing narrow `%S`/`%hs`/`%hZ`: ASCII fast-path `b <= 0x7F → b as u16`, else `mbtowc`.
  - `Z`: NT `ANSI_STRING` / `UNICODE_STRING` (Section 3.2).
  - `n`: **Unreachable/disabled** in all 4 variants! In non-`_s` (`0x1f0a0`), `'n'` is class `OTHER`, so `"%n"` emits literal `'n'`. (The dead branch calling `0x503f64` checking `[0xe0f240] == ([0xe0a740] | 1)` cannot be reached.) In `_s` (`0x1f930`), `'n'` triggers `INVALID (8)` and returns `-1`.
- **Integer formatting & padding rules:**
  - Default precision for integers is `1` when unspecified (`prec < 0`).
  - When explicit precision is specified (`prec >= 0`), **`FL_LEADZERO` is cleared** (spaces pad width).
  - When `prec == 0` and integer value is `0`, emits zero digits (unless `%#o` forces `'0'`).
  - Alignment order for `pad = max(0, width - prefix_len - text_len)`:
    - Right-aligned with `FL_LEADZERO` (numeric only): `prefix`, `'0' * pad`, `text`.
    - Right-aligned without `FL_LEADZERO`: `' ' * pad`, `prefix`, `text`.
    - Left-aligned (`FL_LEFT`): `prefix`, `text`, `' ' * pad`.
- **Aliasing:** `stream` is mutated in place; output buffer must not overlap `format`, `va_list`, or any string argument pointed to by `va_list`.

---

### 4.2 Group CRT-IN — Kernel `scanf_s` Engines (`NT-BATCH58-0005` – `NT-BATCH58-0006`)

- **Functions:**
  - `NT-BATCH58-0005`: `0x507b60` — `_input_s_l(stream, format, va_list) -> i32` (narrow, `_s`)
  - `NT-BATCH58-0006`: `0x508948` — `_winput_s_l(stream, format, va_list) -> i32` (wide, `_s`)
- **Null-argument validation:** If `stream == NULL` or `format == NULL`, return `-1` (`EOF`).
- **Whitespace classification (C locale):**
  - Narrow (`_pctype` at `0xe00000` → `0x1f200`, bit `0x08`): `0x09 ('\t')`, `0x0A ('\n')`, `0x0B ('\v')`, `0x0C ('\f')`, `0x0D ('\r')`, `0x20 (' ')`.
  - Wide (`_pwctype` at `0xe00008` → `0x1f402`, bit `0x08`, checked only for `ch < 0x100`): the same 6 ASCII bytes **plus `0x00A0` (NBSP)**.
- **Return value:**
  - Number of **assigned** conversions (excluding `%*` suppressed items and `%n`).
  - Returns `-1` (`EOF`) **only** when zero conversions were assigned, zero literals matched, and end-of-stream was encountered before any mismatch. Otherwise returns `assigned_count`.
- **Format directives:**
  - Any whitespace run in `format`: consumes zero or more whitespace units from `stream` (pushing back the first non-whitespace unit).
  - Non-`'%'` literal character: reads one unit; must match exactly (otherwise pushes back if not `EOF` and stops).
  - `%%`: skips leading whitespace, then matches a single `'%'`.
  - Conversion syntax: `% [*] [width] [size] spec`:
    - `*`: suppresses assignment (no `va_list` argument popped, not counted in return value).
    - `width`: positive decimal maximum field width (in `char` or `wchar_t` units).
    - `size` modifiers:
      - `h`: 16-bit target (`u16`/`i16`)
      - `l`: 32-bit integer (Windows LLP64) or `wchar_t` char/string
      - `ll`, `I`, `I64`, `j`, `t`: 64-bit integer (`u64`/`i64`)
      - `I32`: 32-bit integer
      - `z`: 64-bit integer when followed by one of `'X'`, `'d'`, `'i'`, `'o'`, `'u'`, `'x'`
      - `w`: wide char/string (`wchar_t`)
      - `F`, `N`: ignored; `L`: legacy width bump (no float support in kernel)
- **Secure (`_s`) extra buffer-size argument:**
  - For **`%c`, `%C`, `%s`, `%S`, and `%[...]`** when NOT suppressed (`*` absent), pops **two** 8-byte slots from `va_list`:
    1. `dst_ptr: *mut u8` / `*mut u16`
    2. `dst_size: u32` (read as 32-bit unsigned element count from `*(u32*)(va_ptr + 8)`).
  - If `dst_size < 1` (or buffer fills before the required terminator / width), writes a single `0` NUL terminator to `dst_ptr` (for `%s`/`%[` when `dst_ptr != NULL` and space permits; note native `0x508376` writes `0` unconditionally to `dst_ptr` on size failure) and stops scanning, returning `assigned_count` so far.
- **Conversion specifiers (no floating point):**
  - `c` / `C`: does **not** skip leading whitespace; does **not** NUL-terminate; reads exactly `width` units (default `1`). Fails if `dst_size < width` or stream hits `EOF` before `width` units.
  - `s` / `S`: skips leading whitespace; reads up to `width` non-whitespace units (stopping before whitespace or `EOF`, pushing back the terminating whitespace); **always** NUL-terminates (`dst_size` must hold `len + 1`).
  - `[...]` (internally mapped to sentinel `0x7B = '{'`): does **not** skip leading whitespace. Optional leading `'^'` negates the set. Leading `']'` (immediately after `'['` or `"[^"`) is treated as a literal member of the set. Ranges `a-b` add all code points in `[min(a,b), max(a,b)]`. Narrow scanset uses a 32-byte (`256`-bit) bitmap; wide uses an 8192-byte (`65536`-bit) bitmap. **Always** NUL-terminates. Matches at least 1 unit or fails.
  - `d`: skips leading whitespace; optional `+`/`-`; base 10.
  - `u`: skips leading whitespace; optional `+`/`-`; base 10 (two's complement negation on `-`).
  - `o`: skips leading whitespace; optional `+`/`-`; base 8.
  - `x` / `X`: skips leading whitespace; optional `+`/`-`; optional `"0x"`/`"0X"` prefix (if `'0'` is followed by non-`x`/`X`, still succeeds as hex `0` after pushing back the next unit); base 16 (case-insensitive).
  - `i`: skips leading whitespace; optional `+`/`-`; `"0x"`/`"0X"` → base 16, leading `'0'` → base 8 (lone `'0'` succeeds with value `0`), otherwise base 10.
  - `p`: forces 64-bit (`u64`) target, base 16 (same prefix handling as `x`).
  - `n`: writes total units consumed from `stream` so far (adjusted for any `_ungetc_nolock`/`_ungetwc_nolock` rollbacks) into the destination integer pointer (`h` → `u16`, default/`l` → `u32`, `ll`/`I64`/`z` → `u64`). Does **not** read from `stream` and does **not** increment the returned assignment count.
- **Integer overflow semantics:** Pure two's-complement wrapping accumulation (`val = val.wrapping_mul(base).wrapping_add(digit)`), followed by `val = val.wrapping_neg()` if `'-'` was parsed. No clamping to `INT_MAX`/`LONG_MAX`.
- **Aliasing:** `stream` is mutated in place; destination buffers/scalars must not overlap `format` or the unread portion of `stream`'s input buffer.

---

## 5. Python-Verified Test Vectors

All 30 vectors below were executed and verified against the clean-room Python reference oracle derived directly from the decoded `0x1f0a0`/`0x1f930` FSM tables and verified opcode rules.

### 5.1 Output Vectors (`NT-BATCH58-0001` – `NT-BATCH58-0004`)

| Case | Mode | Format | Args | Ret | Output |
|---|---|---|---|---:|---|
| Basic mix | narrow, non-`_s` | `"%d %u %x %X"` | `[-42, 42, 0xdeadbeef, 0xCAFE]` | `20` | `"-42 42 deadbeef CAFE"` |
| Flags + width + prec | narrow, non-`_s` | `"%+08d\|%-6.3s\|%#06x\|%#o\|%#o"` | `[7, "abcdef", 0x2a, 0, 0o17]` | `28` | `"+0000007\|abc   \|0x002a\|0\|017"` |
| Dynamic `*` neg width | narrow, non-`_s` | `"%*.*d"` | `[-6, 4, 12]` | `6` | `"0012  "` |
| 64-bit `I64`/`ll`/`z` | narrow, non-`_s` | `"%I64d\|%llx\|%zu"` | `[i64::MIN, 0x0123456789abcdef, u64::MAX]` | `57` | `"-9223372036854775808\|123456789abcdef\|18446744073709551615"` |
| `I32` truncation | narrow, non-`_s` | `"%I32u"` | `[0x1_0000_0005]` | `1` | `"5"` |
| Pointer `%p` | narrow, non-`_s` | `"%p"` | `[0xfffff80012345678]` | `16` | `"FFFFF80012345678"` |
| NULL `%s` | narrow, non-`_s` | `"%s"` | `[NULL]` | `6` | `"(null)"` |
| NT `%wZ` valid | narrow, non-`_s` | `"%wZ"` | `UNICODE_STRING(10, 12, "HelloWorld")` | `5` | `"Hello"` |
| NT `%hZ` valid | narrow, non-`_s` | `"%hZ"` | `ANSI_STRING(5, 8, "HelloXYZ")` | `5` | `"Hello"` |
| NT `%wZ` odd `Length` | narrow, non-`_s` | `"%wZ"` | `UNICODE_STRING(5, 8, "Hello")` | `-1` | `""` |
| NT `%wZ` `Max < Len` | narrow, non-`_s` | `"%wZ"` | `UNICODE_STRING(10, 8, "HelloWorld")` | `-1` | `""` |
| NT `%wZ` NULL | narrow, non-`_s` | `"%wZ"` | `[NULL]` | `6` | `"(null)"` |
| `%%` and `%n` (non-`_s`) | narrow, non-`_s` | `"100%% %n"` | `[]` | `6` | `"100% n"` |
| `%%` and `%n` (`_s`) | narrow, `_s` | `"100%% %n"` | `[]` | `-1` | `"100% "` (error) |
| Invalid `%q` (non-`_s`) | narrow, non-`_s` | `"A%qB"` | `[]` | `3` | `"AqB"` |
| Invalid `%q` (`_s`) | narrow, `_s` | `"A%qB"` | `[]` | `-1` | `"A"` (error) |
| Trailing `%` (non-`_s`) | narrow, non-`_s` | `"ok%"` | `[]` | `2` | `"ok"` |
| Trailing `%` (`_s`) | narrow, `_s` | `"ok%"` | `[]` | `-1` | `"ok"` (error) |
| Truncation (`_cnt=4`) | narrow, non-`_s` | `"abcdef"` | `[]` | `-1` | `"abcd"` (`_flag \|= 0x20`) |
| Count-only (`_base=0`) | narrow, non-`_s` | `"hello %d"` | `[123]` | `9` | *(no write; count = 9)* |

### 5.2 Input Vectors (`NT-BATCH58-0005` – `NT-BATCH58-0006`)

| Case | Mode | Input | Format | `_s` Sizes | Ret | Assigned Values |
|---|---|---|---|---|---:|---|
| Dec + hex + oct + ptr | narrow | `"  -42 0xCAFE 077 0xfffff80012345678"` | `"%d %i %i %p"` | — | `4` | `[0xffffffd6, 51966, 63, 0xfffff80012345678]` |
| Suppression + width | narrow | `"123456 abcdef"` | `"%*3d%3d %s"` | `[16]` | `2` | `[456, "abcdef"]` |
| String + char + `%n` | narrow | `"hi!X"` | `"%2s%c%n"` | `[8, 1]` | `2` | `["hi", '!', (n=3)]` |
| Scanset range | narrow | `"abcz99"` | `"%[a-z]%d"` | `[8]` | `2` | `["abcz", 99]` |
| Scanset negated | narrow | `"hello,123"` | `"%[^,],%d"` | `[8]` | `2` | `["hello", 123]` |
| Scanset leading `]` | narrow | `"a]b!"` | `"%[]a-z]"` | `[8]` | `1` | `["a]b"]` |
| Early EOF | narrow | `"   "` | `"%d"` | — | `-1` | `[]` |
| Mismatch after 1 | narrow | `"7 xyz"` | `"%d %d"` | — | `1` | `[7]` |
| Wide NBSP whitespace | wide | `"\u00a0\u00a042"` | `"%d"` | — | `1` | `[42]` |
| `I64` min signed | narrow | `"-9223372036854775808"` | `"%I64d"` | — | `1` | `[0x8000000000000000]` |

---

## 6. Skipped / Deferred Functions (10 of 16 Analyzed)

| RVA | `.pdata` Span | Nat (B) | Map (B) | SEH / GS | Callees (uniq/sites) | Category & Exact Skip Reason |
|---|---|---:|---:|---|---|---|
| `0x50a090` | `[0x50a090..0x50b84e)` | `6,078` | `6,335` | None | `7` / `19` + 2 sym | **OS / PatchGuard (KPP) interrupt worker.** Called from interrupt handler `0x6b512f` (`cli`/`sti`/`cr8`/`HalPerformEndOfInterrupt`); uses `gs:` (5 refs), `rdtsc`, `lfence`, `ExAllocatePool2`, `RtlCopyMemory`, KPP constant `0x7010008004002001`, global context `0xfc6a88`, pool tag table `0xe0f2d0`, and `INITKDBG` helpers `0xbe6384`/`0xbe87b0`/`0xbe8a60`/`0xbe8a70`. |
| `0x51ab04` | `[0x51ab04..0x51bc02)` | `4,350` | `4,133` | None | `4` / `14` | **OS / PatchGuard (KPP) page-table validator.** Called from `0x5150ea` (obfuscated KPP dispatcher); uses KPP constant `0x7010008004002001`, 20-byte-per-page opaque context table, and `INITKDBG` helpers `0xbe6384`/`0xbe8a60` (indirect call via `[0x140150758]`). |
| `0x51bc08` | `[0x51bc08..0x51c1a2)` | `1,434` | `1,304` | None | `3` / `5` | **OS / PatchGuard (KPP) rolling checksum sibling of `0x51ab04`.** Called from `0x5150fa`; rolling `xor`/`rol` checksum over opaque KPP context + `0xbe6384`/`0xbe8a60`. |
| `0x537c58` | `[0x537c58..0x538423)` | `1,995` | `1,679` | `/GS` (`0x5038d4`) | `10` / `69` | **Deferred SymCrypt high-level multi-call routine** (`69` call sites across 10 helpers; previously deferred in `NT-SYMCRYPT-CLUSTER-0002.md`). |
| `0x5233a4` | `[0x5233a4..0x523a7f)` | `1,755` | `1,953` | None | `17` / `35` | **Deferred SymCrypt G5** (RSA/PK core, self-test bit `0x8` in `0xe0f3d4`, `argc = 12`, heap-allocates aligned scratch via `0x6a9270`). |
| `0x52b900` | `[0x52b900..0x52bf19)` | `1,561` | `2,284` | `/GS` (`0x5038d4`) | `23` / `35` | **Deferred SymCrypt G5** (Short-Weierstrass EC vtable slot `+0x20`, `argc = 7`, 23 unique callees). |
| `0x525ed0` | `[0x525ed0..0x52648e)` | `1,470` | `1,884` | `/GS` (`0x5038d4`) | `26` / `43` | **Deferred SymCrypt G5** (RSA PKCS#1/PSS verify core called by CI `0x83eefb`, `argc = 7`, 26 unique callees). |
| `0x52583c` | `[0x52583c..0x525df4)` | `1,464` | `1,864` | None | `26` / `38` | **Deferred SymCrypt G5** (RSA PKCS#1/PSS sign/pad core, `argc = 8`, 26 unique callees). |
| `0x523c74` | `[0x523c74..0x524205)` | `1,425` | `1,640` | None | `20` / `32` | **Deferred SymCrypt G5** (`Fdef`/hash setup helper, `argc = 5`, allocator-backed, 20 unique callees). |
| `0x52a824` | `[0x52a824..0x52ad8c)` | `1,384` | `1,489` | None | `19` / `61` + 3 ind | **Deferred SymCrypt G5** (`Fdef` multi-digit loop, `argc = 9`, 61 direct + 3 indirect call sites). |
| **Total (10)** | — | **`22,916`** | **`24,565`** | — | — | — |

---

## 7. Verification & Acceptance Criteria

When implementing `NT-BATCH58-0001`–`0006` (e.g., in `blood/north_ntos_fast/batch58.blood` or equivalent `#![no_std]` Rust module):

1. All 20 output test vectors (Section 5.1) and all 10 input test vectors (Section 5.2) match identically on both `x86_64` native and unit-test harnesses.
2. Differential testing against unmodified Win11 `10.0.26100.9457` covers:
   - `%Z` / `%wZ` / `%hZ` with valid strings, `NULL`, `Buffer == NULL`, `MaximumLength < Length`, odd `Length`, and odd-aligned `Buffer`.
   - `_output_s_l` / `_woutput_s_l` rejecting `%n`, unknown specifiers, and truncated trailing `%` with `-1`.
   - `_output_l` / `_woutput_l` emitting literal characters for `%n`, unknown specifiers, and trailing `%`.
   - `_input_s_l` / `_winput_s_l` enforcing the extra `u32` buffer-size `va_list` argument for `%c`, `%s`, `%[...]`, NBSP (`0x00A0`) whitespace on wide input only, and exact `%n` rollback after `_ungetc_nolock`/`_ungetwc_nolock`.
   - Non-ASCII `%C`/`%S`/`%lc`/`%ls`/`%hc`/`%hs` delegating to `RtlUnicodeToMultiByteN` / `mbtowc`.
3. `0` `/GS` stack cookie overhead, `0` `__GSHandlerCheck` (`0x5038d4`) dependencies, and `argc = 4` vs `argc = 3` ABI preserved exactly.
4. No `.pdata`/`.reloc`/DVRT conflicts; `payload.map` shrinkage measured before/after on the same build configuration.
