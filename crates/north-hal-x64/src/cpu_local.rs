//! CPU-local kernel-entry state primitives.
//!
//! This is not yet the NT processor control block; it is the exact x64 state
//! needed to reason about kernel stack and GS transitions without embedding
//! assumptions in assembly.

pub const IA32_GS_BASE: u32 = 0xc000_0101;
pub const IA32_KERNEL_GS_BASE: u32 = 0xc000_0102;

/// Architecture-independent shape of one kernel stack allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelStack {
    pub base: u64,
    pub bytes: usize,
}

impl KernelStack {
    #[must_use]
    pub const fn top(self) -> u64 {
        self.base + self.bytes as u64
    }

    #[must_use]
    pub const fn contains_rsp(self, rsp: u64) -> bool {
        rsp >= self.base && rsp < self.top()
    }
}

/// CPU-local state that must be reachable through kernel GS after entry.
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CpuLocalState {
    pub self_address: u64,
    pub kernel_rsp0: u64,
    pub user_rsp_scratch: u64,
    pub cpu_index: u32,
    pub nested_entries: u32,
}

const _: () = assert!(core::mem::size_of::<CpuLocalState>() == 64);
const _: () = assert!(core::mem::align_of::<CpuLocalState>() == 64);

#[must_use]
pub fn gs_base_value(state: &CpuLocalState) -> u64 {
    core::ptr::from_ref(state) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_stack_bounds_and_cpu_local_layout_are_exact() {
        let stack = KernelStack {
            base: 0x1000,
            bytes: 0x4000,
        };
        assert_eq!(stack.top(), 0x5000);
        assert!(stack.contains_rsp(0x4fff));
        assert!(!stack.contains_rsp(0x5000));
        assert_eq!(core::mem::size_of::<CpuLocalState>(), 64);
    }
}
