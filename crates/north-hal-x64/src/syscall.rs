//! x86-64 SYSCALL/SYSRET machine-state primitives.

pub const IA32_EFER: u32 = 0xc000_0080;
pub const IA32_STAR: u32 = 0xc000_0081;
pub const IA32_LSTAR: u32 = 0xc000_0082;
pub const IA32_SFMASK: u32 = 0xc000_0084;

pub const EFER_SYSCALL_ENABLE: u64 = 1;
pub const RFLAGS_INTERRUPT_ENABLE: u64 = 1 << 9;

/// Build STAR with the architectural SYSCALL selector in bits 47:32 and
/// SYSRET base selector in bits 63:48.
#[must_use]
pub const fn star_value(syscall_kernel_code: u16, sysret_base: u16) -> u64 {
    ((sysret_base as u64) << 48) | ((syscall_kernel_code as u64) << 32)
}

/// The controlled proof masks interrupts across SYSCALL entry. Production
/// scheduler/IRQL policy is deliberately outside this architectural primitive.
#[must_use]
pub const fn syscall_proof_sfmask() -> u64 {
    RFLAGS_INTERRUPT_ENABLE
}

/// Write one x86-64 model-specific register.
///
/// # Safety
/// WRMSR is privileged and the caller must ensure the MSR/value pair is valid
/// for the current processor and boot phase.
#[cfg(target_arch = "x86_64")]
pub unsafe fn write_msr(msr: u32, value: u64) {
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nomem, nostack)
        );
    }
}

/// Read one x86-64 model-specific register.
///
/// # Safety
/// RDMSR is privileged and the caller must ensure the MSR exists and is valid
/// to read in the current processor mode.
#[cfg(target_arch = "x86_64")]
pub unsafe fn read_msr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    unsafe {
        core::arch::asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") low,
            out("edx") high,
            options(nomem, nostack)
        );
    }
    (u64::from(high) << 32) | u64::from(low)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn star_and_sfmask_match_architectural_fields() {
        assert_eq!(star_value(0x08, 0x28), 0x0028_0008_0000_0000);
        assert_eq!(syscall_proof_sfmask(), 0x200);
        assert_eq!(IA32_STAR, 0xc000_0081);
        assert_eq!(IA32_LSTAR, 0xc000_0082);
        assert_eq!(IA32_SFMASK, 0xc000_0084);
    }
}
