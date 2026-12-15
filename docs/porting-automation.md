# Automated porting and retranslation toolchain (`north_port`)

PROJECTNORTH replaces manual one-by-one transcription of NT ABI structures,
black-box probe scripts, validation match ladders, and SSDT scaffolding with
a clean-room porting automation suite:

- `scripts/north_port.py` (`scripts/north_port/`) — unified zero-dependency CLI
- `crates/north-core/src/contract.rs` — reusable `#![no_std]` data-driven
  information-class contract engine (`InfoClassTable`, `InfoClassContract`,
  `LengthRule`, `ValidationOrder`, `write_sparse_fields`)
- `scripts/dev.ps1` — fast Windows edit/test/check loop with automatic `sccache`
  and `cargo-nextest` wiring

Every pipeline strictly obeys `AGENTS.md` Section 3 & 4:

- **No decompiler pseudocode is ever translated into Rust.**
- **C function bodies are rejected unconditionally by `c2rust`.**
- **Raw `fast-decomp` outputs stay under gitignored `target/north-analysis/`.**
- Generated specs carry explicit provenance and uncertainty and pass
  `scripts/validate_repo.py`.

## 1. Public C ABI header -> `#![no_std]` Rust (`c2rust`)

Converts public WDK/SDK/phnt-style C headers (structs, nested structs/unions,
`#pragma pack`, enums, `#define` constants/NTSTATUS, typedefs, and SAL-annotated
`Nt*`/`Zw*` prototypes) into compiling `#![no_std]` Rust with compile-time x64
`size_of` / `align_of` assertions, `offset_of!` unit tests, and automatic Win11
24H2 / Server 2025 SSDT number cross-references:

```powershell
python scripts/north_port.py c2rust path\to\nt_abi.h --out crates\north-abi\src\generated_abi.rs
```

If the input contains a C function body (`{ ... }` after a function signature),
`c2rust` aborts with exit code 2 (`CLEAN-ROOM BLOCKED`).

## 2. Live Windows black-box sweep -> Rust contract table + tests + spec (`auto-port`)

Replaces writing 150-line per-class `probe_nt_*.py` scripts and hand-coded
`match` ladders. Supported families: `process`, `thread`, `system`, `object`,
`token`.

One-command pipeline (probes live `ntdll.dll`, discovers exact/min lengths via
`ReturnLength` hints, probes alignment and `NtDuplicateObject` access matrices,
writes JSON evidence, compiles `#![no_std]` Rust `InfoClassTable` + unit tests,
and emits a schema-valid `analysis/specs/NT-*.toml`):

```powershell
python scripts/north_port.py auto-port `
  --family process `
  --classes 0..40 `
  --evidence-out analysis/evidence/NT-PS-0200-blackbox-process-sweep.json `
  --rust-out crates/north-core/src/generated_process_contracts.rs `
  --spec-out analysis/specs/NT-PS-0200.toml
```

You can also run the two stages separately (`probe` and `contract2rust`) when
authoring contracts on Linux or refining probed IR by hand:

```powershell
python scripts/north_port.py probe --family thread --classes 0..30 --out target/thread_ir.json
python scripts/north_port.py contract2rust target/thread_ir.json --out crates/north-core/src/thread_contracts.rs
```

## 3. 489-syscall SSDT gap dashboard and stub router (`ssdt-gap`, `scaffold-ssdt`)

Inspect exact coverage across all 489 Win11 24H2 / Server 2025 x64 syscalls
grouped by NT manager (`Ob`, `Mm`, `Ps`, `Io`, `Cm`, `Se`, `Ex`, `Ke`, `Alpc`,
`Ktm`, `Etw`, `Dbg`, `Power`, `Job`, `Misc`):

```powershell
python scripts/north_port.py ssdt-gap
python scripts/north_port.py ssdt-gap --manager Mm
```

Generate a sorted, binary-searchable `#![no_std]` SSDT stub dispatch table for
a single manager or all 489 syscalls:

```powershell
python scripts/north_port.py scaffold-ssdt --manager Io --out crates/north-io/src/ssdt_stubs.rs
```

## 4. Clean-room `fast-decomp` structural inventory bridge (`fast-decomp-facts`)

Wraps the local `fast-decomp` binary to extract ONLY non-expressive metadata
(SHA-256 provenance, tool version, function/export inventory, cross-build diff)
into gitignored `target/north-analysis/` and optionally emit a `state = "draft"`
behavioral spec stub for analyst review:

```powershell
python scripts/north_port.py fast-decomp-facts `
  --binary analysis/corpus/windows-11-24h2-x64/ntoskrnl.exe `
  --name NtQuery `
  --draft-spec analysis/specs/NT-KE-0200.toml

python scripts/north_port.py fast-decomp-facts --diff old_inv.json new_inv.json
```

## 5. Fast local dev loop (`scripts/dev.ps1`)

```powershell
.\scripts\dev.ps1 test north-core   # single-crate nextest with sccache
.\scripts\dev.ps1 port-tests        # run north_port unit + live-probe tests
.\scripts\dev.ps1 gap Ps            # show missing Ps syscalls
.\scripts\dev.ps1 check             # full CI-equivalent local gate
.\scripts\dev.ps1 stats             # sccache hit rate
```
