//! xAPIC/I/O APIC control-layout primitives for the controlled proof kernel.

/// Default physical base of the memory-mapped local APIC.
pub const LAPIC_BASE: u64 = 0xfee0_0000;
pub const LAPIC_ID: usize = 0x20;
pub const LAPIC_EOI: usize = 0xb0;
pub const LAPIC_SPURIOUS_VECTOR: usize = 0xf0;
pub const LAPIC_LVT_TIMER: usize = 0x320;
pub const LAPIC_TIMER_INITIAL_COUNT: usize = 0x380;
pub const LAPIC_TIMER_CURRENT_COUNT: usize = 0x390;
pub const LAPIC_TIMER_DIVIDE: usize = 0x3e0;

pub const LAPIC_SPURIOUS_ENABLE: u32 = 1 << 8;
pub const LAPIC_LVT_MASKED: u32 = 1 << 16;
pub const LAPIC_LVT_TIMER_PERIODIC: u32 = 1 << 17;
pub const LAPIC_TIMER_DIVIDE_BY_16: u32 = 0x3;

pub const IOAPIC_BASE: u64 = 0xfec0_0000;
pub const IOAPIC_REGISTER_SELECT: usize = 0x00;
pub const IOAPIC_REGISTER_WINDOW: usize = 0x10;
pub const IOAPIC_REDIRECTION_TABLE_BASE: u32 = 0x10;

pub const IOAPIC_TRIGGER_LEVEL: u32 = 1 << 15;
pub const IOAPIC_POLARITY_LOW: u32 = 1 << 13;
pub const IOAPIC_MASKED: u32 = 1 << 16;

pub const PIT_CHANNEL0_PORT: u16 = 0x40;
pub const PIT_COMMAND_PORT: u16 = 0x43;
pub const PIT_CHANNEL0_RATE_GENERATOR: u8 = 0x34;
pub const PIT_INPUT_FREQUENCY_HZ: u32 = 1_193_182;

#[must_use]
pub const fn lapic_register(base: u64, offset: usize) -> u64 {
    base + offset as u64
}

#[must_use]
pub const fn spurious_vector_value(vector: u8) -> u32 {
    LAPIC_SPURIOUS_ENABLE | vector as u32
}

#[must_use]
pub const fn lvt_timer_periodic_vector(vector: u8) -> u32 {
    LAPIC_LVT_TIMER_PERIODIC | vector as u32
}

#[must_use]
pub const fn ioapic_redirection_low(vector: u8, level_triggered: bool, active_low: bool) -> u32 {
    let mut value = vector as u32;
    if level_triggered {
        value |= IOAPIC_TRIGGER_LEVEL;
    }
    if active_low {
        value |= IOAPIC_POLARITY_LOW;
    }
    value
}

#[must_use]
pub const fn ioapic_redirection_high(destination_apic_id: u8) -> u32 {
    (destination_apic_id as u32) << 24
}

#[must_use]
pub const fn ioapic_redirection_register(gsi: u32) -> u32 {
    IOAPIC_REDIRECTION_TABLE_BASE + gsi * 2
}

/// Return the ISA PIT divisor for `target_hz`, clamped to the architectural
/// 16-bit divisor range. A target of zero returns the slowest possible rate.
#[must_use]
pub const fn pit_divisor(target_hz: u32) -> u16 {
    if target_hz == 0 {
        return 0;
    }
    let divisor = (PIT_INPUT_FREQUENCY_HZ + target_hz / 2) / target_hz;
    if divisor == 0 {
        1
    } else if divisor > u16::MAX as u32 {
        0
    } else {
        divisor as u16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn register_and_control_values_match_architectural_layout() {
        assert_eq!(lapic_register(LAPIC_BASE, LAPIC_EOI), 0xfee0_00b0);
        assert_eq!(spurious_vector_value(0xff), 0x1ff);
        assert_eq!(lvt_timer_periodic_vector(0x40), 0x0002_0040);
        assert_eq!(ioapic_redirection_high(1), 0x0100_0000);
        assert_eq!(ioapic_redirection_register(2), 0x14);
    }

    #[test]
    fn redirection_flags_and_pit_divisor_are_exact() {
        assert_eq!(ioapic_redirection_low(0x41, false, false), 0x41);
        assert_eq!(ioapic_redirection_low(0x41, true, true), 0xa041);
        assert_eq!(pit_divisor(1000), 1193);
        assert_eq!(pit_divisor(0), 0);
        assert_eq!(pit_divisor(1), 0);
    }
}
