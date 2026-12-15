<#
.SYNOPSIS
Fast local development loop helper for PROJECTNORTH on Windows.

.DESCRIPTION
Automatically configures sccache (on E:\Sys\SYSTEMKONSIK\.sccache when available)
and wraps cargo-nextest, clippy, repo validation, and north_port automation.

.EXAMPLE
.\scripts\dev.ps1 test north-core
.\scripts\dev.ps1 check
.\scripts\dev.ps1 gap Io
.\scripts\dev.ps1 stats
#>
param(
    [Parameter(Position = 0)]
    [ValidateSet("test", "check", "fmt", "clippy", "gap", "port-tests", "stats")]
    [string]$Action = "test",

    [Parameter(Position = 1)]
    [string]$Target = ""
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

try {
    if (Get-Command sccache -ErrorAction SilentlyContinue) {
        $env:RUSTC_WRAPPER = "sccache"
        if (-not $env:SCCACHE_DIR) {
            $defaultCache = Join-Path (Split-Path -Parent $repoRoot) ".sccache"
            $env:SCCACHE_DIR = $defaultCache
        }
        $env:CARGO_INCREMENTAL = "0"
    }

    switch ($Action) {
        "test" {
            $hasNextest = [bool](Get-Command cargo-nextest -ErrorAction SilentlyContinue)
            if ($Target) {
                if ($hasNextest) {
                    cargo nextest run -p $Target
                } else {
                    cargo test -p $Target
                }
            } else {
                if ($hasNextest) {
                    cargo nextest run --workspace
                } else {
                    cargo test --workspace
                }
            }
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        "fmt" {
            cargo fmt --all
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        "clippy" {
            if ($Target) {
                cargo clippy -p $Target --all-targets -- -D warnings
            } else {
                cargo clippy --workspace --all-targets -- -D warnings
            }
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        "gap" {
            if ($Target) {
                python scripts/north_port.py ssdt-gap --manager $Target
            } else {
                python scripts/north_port.py ssdt-gap
            }
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        "port-tests" {
            python -m unittest discover -s scripts -p "test_north_port.py" -v
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
        "stats" {
            if (Get-Command sccache -ErrorAction SilentlyContinue) {
                sccache --show-stats
            } else {
                Write-Host "sccache not installed"
            }
        }
        "check" {
            Write-Host "==> Python syntax & north_port tests"
            python -m py_compile scripts/north_port.py scripts/test_north_port.py scripts/validate_repo.py scripts/swarm.py
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
            python -m unittest discover -s scripts -p "test_north_port.py" -v
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

            Write-Host "==> Repository policy, spec, and matrix validation"
            python scripts/validate_repo.py
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

            Write-Host "==> cargo fmt --check"
            cargo fmt --all -- --check
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

            Write-Host "==> cargo clippy"
            cargo clippy --workspace --all-targets -- -D warnings
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

            Write-Host "==> cargo nextest"
            if (Get-Command cargo-nextest -ErrorAction SilentlyContinue) {
                cargo nextest run --workspace
            } else {
                cargo test --workspace
            }
            if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        }
    }
} finally {
    Pop-Location
}
