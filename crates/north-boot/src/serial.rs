// SPDX-License-Identifier: MIT OR Apache-2.0
//! COM1 serial output valid before and after `ExitBootServices`.
//! Port-I/O implementation adapted from the MIT/Apache-2.0 Project Chily boot code.

use core::arch::asm;
use core::fmt;

const COM1: u16 = 0x3f8;

#[inline]
unsafe fn outb(port: u16, value: u8) {
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack, preserves_flags));
    }
}

#[inline]
unsafe fn inb(port: u16) -> u8 {
    let value: u8;
    unsafe {
        asm!("in al, dx", out("al") value, in("dx") port, options(nomem, nostack, preserves_flags));
    }
    value
}

pub fn init() {
    unsafe {
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x80);
        outb(COM1, 0x01);
        outb(COM1 + 1, 0x00);
        outb(COM1 + 3, 0x03);
        outb(COM1 + 2, 0xc7);
        outb(COM1 + 4, 0x03);
    }
}

fn write_byte(byte: u8) {
    unsafe {
        for _ in 0..100_000 {
            if inb(COM1 + 5) & 0x20 != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        outb(COM1, byte);
    }
}

pub fn print_str(s: &str) {
    for byte in s.bytes() {
        if byte == b'\n' {
            write_byte(b'\r');
        }
        write_byte(byte);
    }
}

pub fn print_fmt(args: fmt::Arguments<'_>) {
    use fmt::Write;
    struct Writer;
    impl Write for Writer {
        fn write_str(&mut self, s: &str) -> fmt::Result {
            print_str(s);
            Ok(())
        }
    }
    let _ = Writer.write_fmt(args);
}
