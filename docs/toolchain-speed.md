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
