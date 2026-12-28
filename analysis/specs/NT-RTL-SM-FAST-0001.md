# NT-RTL-SM-FAST-0001 — Clean-room behavioral spec (Batch 31: `v62` `smp=2` `0x7f(8)` stack-frame reduction)

Primary evidence classes:
- `RtlFindUnicodeSubstring` (`0x957b00`, single chunk `0x957b00..0x957c7d`, `381 B`, `PAGE`): `official` + `decompiler-derived` (Win11 26H2 `10.0.26100.9457` `ntoskrnl.exe`, SHA-256 `d90c69cfa925d42037ef1cdba3ff5b3f13cc14e16060938073b97e396fdde2f2`, zero `.reloc`, zero DVRT, zero RIP-relative globals). Exact `bc[4]` double-fault site on `v62_opt22` `smp=2` `b02` & `b04`.
- `sub_14027eddc` (`0x27eddc`, 2 chunks, `593 B`, zero DVRT), `sub_140665c74` (`0x665c74`, 1 chunk, `165 B`, DVRT `sym=7` on `call 0x6c3a40`), `sub_1408b4418` (`0x8b4418`, 1 chunk, `466 B`, captures caller `[entry_rsp]`): `decompiler-derived` (specs recorded; pending follow-up batch).

## `RtlFindUnicodeSubstring` (`0x957b00`)
- Signature: `(String: PCUNICODE_STRING, Substring: PCUNICODE_STRING, CaseInSensitive: u8) -> u64` (`PWCHAR` or `0`).
- `preserve_rax`: `0`.
- Callees:
  - `0x2c0d70` (`() -> silo_globals`): internal server silo globals lookup. Target binary relies on LTCG preservation of `rdx`/`r8` across `0x2c0d70`; pure-Blood implementation reads `rdx`/`r8` cleanly under standard MS-x64 ABI.
  - `0x6c3910` (`memcmp(a, b, len) -> i32`).
- Behavior:
  1. `silo_globals = 0x2c0d70()`, `upcase_table = *(u64*)(silo_globals + 0x4b0)`.
  2. `sub_len = *(u16*)(Substring + 0)`, `str_len = *(u16*)(String + 0)`.
  3. If `str_len < sub_len` (unsigned), return `0`.
  4. `cur = *(u64*)(String + 8)`, `sub_buf = *(u64*)(Substring + 8)`, `last = cur + (str_len - sub_len)`.
  5. If `CaseInSensitive == 0`: step `cur` by `2` while `cur <= last`; if `(memcmp(cur, sub_buf, sub_len) as u32) == 0`, return `cur`; else return `0`.
  6. If `CaseInSensitive != 0`: step `cur` by `2` while `cur <= last`; compare UTF-16 code units `c1` (`cur + i`) and `c2` (`sub_buf + i`) for `i` in `0, 2, ... < sub_len`:
     - If `c1 == c2`, continue.
     - Fold `c1` and `c2`: `'a'..'z'` (`0x61..=0x7a`) -> `- 0x20`; else if `c > 0x7a && upcase_table != 0 && c >= 0xc0`, add 3-level trie `u16` delta `tbl[tbl[tbl[c >> 8] + ((c >> 4) & 0xf)] + (c & 0xf)]` (wrapping `u16`).
     - If folded values differ, advance `cur += 2`; if all match (including `sub_len == 0`), return `cur`.
  7. Return `0` if exhausted.

## Pending Follow-ups
- `sub_14027eddc` (`0x27eddc`) and `sub_140665c74` (`0x665c74`): need `flex_native_buf_ptr` wired into `north_ntos_fast`'s `Hal` effect.
- `sub_1408b4418` (`0x8b4418`): records `[entry_rsp]` into `entry + 0x48` (needs `direct_enter` or return-address note).
