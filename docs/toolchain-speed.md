# Toolchain speed policy

Kernel parity is evidence-limited, but iteration time is not: every second spent
waiting on a compiler or a test runner is a second no agent spends on evidence.
This document lists the fast tools the repository uses, what each buys, and what
it must never cost.

## Required defaults

| Tool | Purpose | Invariant |
|---|---|---|
| `sccache` (opt-in: `RUSTC_WRAPPER=sccache` in the environment) | Share compiled artifacts across crates, worktrees, and swarm agents | Never hides a warning; `cargo clean` is still possible; builds work without it |
| `cargo-nextest` | Parallel test execution with per-test isolation | Runs the same tests `cargo test` runs |
| `lld` (via `-C link-arg=-fuse-ld=lld` where configured) | Fast linking for host test binaries | Kernel image layout is validated by QEMU boot proof, not by host links |
| `fast-decomp` | Analysis accelerator for corpus binaries | Evidence pipeline rules in `AGENTS.md` section 4 still apply |
| `mold`/`lld` for Linux CI | Fast linking on Linux runners | Same output validation |

## Local setup

```powershell
# Windows (this machine): sccache on E: cache dir so C: stays free
$env:RUSTC_WRAPPER = "sccache"
$env:SCCACHE_DIR = "E:\Sys\SYSTEMKONSIK\.sccache"
sccache --start-server
cargo nextest run --workspace
```

`sccache` is intentionally not hard-coded in `.cargo/config.toml`: a machine
without it must still build. CI sets it explicitly.

## CI wiring (`.github/workflows/ci.yml`)

The `validate` job on `ubuntu-latest` applies the fast toolchain; `boot-proof`
is unchanged because it cross-builds the UEFI kernel image.

1. **sccache** is installed by `taiki-e/install-action` and set as
   `RUSTC_WRAPPER=sccache` with `SCCACHE_DIR=${{ github.workspace }}/.sccache`.
   `actions/cache` persists that directory, with primary key
   `sccache-${{ runner.os }}-${{ hashFiles('Cargo.lock') }}` and a
   `sccache-${{ runner.os }}-` restore prefix, so a dependency change starts a
   new cache while unchanged builds reuse the previous one. The cache backend
   is therefore `actions/cache` (disk), not sccache's native `SCCACHE_GHA_*`
   backend. `CARGO_INCREMENTAL=0` is set because sccache refuses incremental
   compilations.
2. **nextest**: `cargo nextest run --workspace` replaces `cargo test
   --workspace`. nextest has no doctest runner; if a crate ever adds doctests,
   add an explicit `cargo test --doc` step. The install action ships prebuilt
   binaries for Linux, macOS, and Windows, so no `cargo test` fallback step is
   kept.
3. **lld**: the job installs `lld` from apt and sets
   `RUSTFLAGS=-C link-arg=-fuse-ld=lld` for host test binaries. It is not set in
   `boot-proof`: the UEFI target already links with `rust-lld`, and the GNU
   `-fuse-ld=lld` argument has no meaning there.
4. **Gates**: `cargo fmt --all -- --check`, `cargo clippy --workspace
   --all-targets -- -D warnings`, and `python scripts/validate_repo.py` (plus
   the Python compile and syscall-inventory checks) still run and fail the job.
   `sccache --show-stats` runs with `if: always()` so cache effectiveness is
   visible in the log without affecting the result.


## Rust codegen backends

`rustc_codegen_cranelift` (Cranelift) can compile debug builds much faster than
LLVM. It is **development-only**:

1. it is never used for release kernel artifacts, benchmarks, or any claim;
2. it is only used for host unit tests in edit-compile loops;
3. any test result produced under Cranelift is re-run under the default backend
   before it is cited as evidence.

## Parallel validation

`scripts/validate_repo.py` and the crate test suites are safe to run
concurrently across worktrees because each agent uses its own `target/` directory
(or a shared sccache with separate target dirs) and its own QEMU serial log path.

## What speed must never change

- No benchmark result may be produced from a Cranelift, incremental, or
  otherwise non-release build.
- No evidence may cite a test that only passed in a cached artifact whose
  source changed afterwards; sccache keys on source hashes, so this is
  automatic, but agents must still rerun affected suites after edits.
- Fast tools shorten the loop; they do not lower the validation bar in
  `AGENTS.md` section 7.
