// SPDX-License-Identifier: MIT OR Apache-2.0
//! Host-mode differential syscall oracle driver for `NorthExecutive`.
//!
//! Runs the `#![no_std]` `north_kernel::exec::NorthExecutive` in a fast host process
//! over a simple line protocol on stdin/stdout so `scripts/north_port.py oracle` can
//! compare hundreds of syscalls side-by-side against live Windows `ntdll.dll` in milliseconds.

use north_kernel::exec::{NorthExecutive, SliceUserMemory, SyscallArgs, UserMemory};
use std::io::{self, BufRead, Write};

const USER_BASE: u64 = 0x0010_0000;
const USER_MEM_BYTES: usize = 64 * 1024;

fn parse_u64(token: &str) -> Result<u64, String> {
    let trimmed = token.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|e| format!("bad hex '{trimmed}': {e}"))
    } else if let Some(neg) = trimmed.strip_prefix('-') {
        let v: i64 = neg
            .parse::<i64>()
            .map_err(|e| format!("bad int '{trimmed}': {e}"))?;
        Ok((-v) as u64)
    } else {
        trimmed
            .parse::<u64>()
            .map_err(|e| format!("bad u64 '{trimmed}': {e}"))
    }
}

fn decode_hex(hex: &str) -> Result<Vec<u8>, String> {
    let clean = hex.trim();
    if clean.len() % 2 != 0 {
        return Err("odd hex byte length".to_string());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let pair = std::str::from_utf8(&bytes[i..i + 2]).map_err(|e| e.to_string())?;
        let val = u8::from_str_radix(pair, 16).map_err(|e| e.to_string())?;
        out.push(val);
        i += 2;
    }
    Ok(out)
}

fn encode_hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02X}");
    }
    s
}

fn main() {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    let mut exec = Box::new(NorthExecutive::new());
    let mut mem_buf = vec![0u8; USER_MEM_BYTES];

    for line_res in stdin.lock().lines() {
        let Ok(line) = line_res else {
            break;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        match parts[0] {
            "QUIT" => break,
            "RESET" => {
                *exec = NorthExecutive::new();
                mem_buf.fill(0);
                let _ = writeln!(out, "OK 0x{USER_BASE:08X} {USER_MEM_BYTES}");
            }
            "STATS" => {
                let (wired, total) = NorthExecutive::coverage_stats();
                let _ = writeln!(out, "STATS {wired} {total}");
            }
            "LOOKUP" if parts.len() >= 2 => {
                if let Some(meta) = NorthExecutive::lookup_by_name(parts[1]) {
                    let _ = writeln!(
                        out,
                        "FOUND 0x{:04X} {} {}",
                        meta.number, meta.manager, meta.implemented
                    );
                } else {
                    let _ = writeln!(out, "NOT_FOUND");
                }
            }
            "WRITE" if parts.len() >= 3 => {
                let addr = match parse_u64(parts[1]) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = writeln!(out, "ERR {e}");
                        let _ = out.flush();
                        continue;
                    }
                };
                let bytes = match decode_hex(parts[2]) {
                    Ok(b) => b,
                    Err(e) => {
                        let _ = writeln!(out, "ERR {e}");
                        let _ = out.flush();
                        continue;
                    }
                };
                let mut mem = SliceUserMemory::new(USER_BASE, &mut mem_buf);
                match mem.write_bytes(addr, &bytes) {
                    Ok(()) => {
                        let _ = writeln!(out, "OK");
                    }
                    Err(st) => {
                        let _ = writeln!(out, "STATUS 0x{:08X}", st.0);
                    }
                }
            }
            "READ" if parts.len() >= 3 => {
                let addr = match parse_u64(parts[1]) {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = writeln!(out, "ERR {e}");
                        let _ = out.flush();
                        continue;
                    }
                };
                let len = match parse_u64(parts[2]) {
                    Ok(v) => v as usize,
                    Err(e) => {
                        let _ = writeln!(out, "ERR {e}");
                        let _ = out.flush();
                        continue;
                    }
                };
                let mem = SliceUserMemory::new(USER_BASE, &mut mem_buf);
                let mut dst = vec![0u8; len.min(USER_MEM_BYTES)];
                match mem.read_bytes(addr, &mut dst) {
                    Ok(()) => {
                        let _ = writeln!(out, "BYTES {}", encode_hex(&dst));
                    }
                    Err(st) => {
                        let _ = writeln!(out, "STATUS 0x{:08X}", st.0);
                    }
                }
            }
            "CALL" if parts.len() >= 2 => {
                let svc_num = if let Some(meta) = NorthExecutive::lookup_by_name(parts[1]) {
                    u32::from(meta.number)
                } else {
                    match parse_u64(parts[1]) {
                        Ok(v) => v as u32,
                        Err(e) => {
                            let _ = writeln!(out, "ERR {e}");
                            let _ = out.flush();
                            continue;
                        }
                    }
                };
                let mut raw_args = [0u64; 12];
                let mut parse_err = None;
                for (i, tok) in parts[2..].iter().take(12).enumerate() {
                    match parse_u64(tok) {
                        Ok(v) => raw_args[i] = v,
                        Err(e) => {
                            parse_err = Some(e);
                            break;
                        }
                    }
                }
                if let Some(e) = parse_err {
                    let _ = writeln!(out, "ERR {e}");
                } else {
                    let args = SyscallArgs::from_slice(&raw_args);
                    let mut mem = SliceUserMemory::new(USER_BASE, &mut mem_buf);
                    let status = exec.dispatch_syscall(&mut mem, svc_num, &args);
                    let _ = writeln!(out, "STATUS 0x{:08X}", status.0);
                }
            }
            _ => {
                let _ = writeln!(out, "ERR unknown command: {trimmed}");
            }
        }
        let _ = out.flush();
    }
}
