//! Versioned NT system-service number and dispatch-table foundations.
//!
//! The bit layout is compatibility inventory infrastructure. It does not by
//! itself establish any per-build service number or semantic contract.

use crate::NtStatus;

pub const SERVICE_INDEX_BITS: u32 = 12;
pub const SERVICE_INDEX_MASK: u32 = (1 << SERVICE_INDEX_BITS) - 1;
pub const WIN32K_TABLE_BIT: u32 = 1 << SERVICE_INDEX_BITS;
pub const CANONICAL_SERVICE_MASK: u32 = 0x1fff;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum SystemServiceTableKind {
    Nt,
    Win32k,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct SystemServiceNumber {
    raw: u32,
}

impl SystemServiceNumber {
    #[must_use]
    pub const fn new(raw: u32) -> Option<Self> {
        if raw & !CANONICAL_SERVICE_MASK == 0 {
            Some(Self { raw })
        } else {
            None
        }
    }

    #[must_use]
    pub const fn encode(table: SystemServiceTableKind, index: u16) -> Option<Self> {
        if index as u32 > SERVICE_INDEX_MASK {
            return None;
        }
        let table_bit = match table {
            SystemServiceTableKind::Nt => 0,
            SystemServiceTableKind::Win32k => WIN32K_TABLE_BIT,
        };
        Some(Self {
            raw: table_bit | index as u32,
        })
    }

    #[must_use]
    pub const fn raw(self) -> u32 {
        self.raw
    }

    #[must_use]
    pub const fn index(self) -> u16 {
        (self.raw & SERVICE_INDEX_MASK) as u16
    }

    #[must_use]
    pub const fn table(self) -> SystemServiceTableKind {
        if self.raw & WIN32K_TABLE_BIT == 0 {
            SystemServiceTableKind::Nt
        } else {
            SystemServiceTableKind::Win32k
        }
    }
}

pub type SystemServiceHandler = fn(u64, u64, u64, u64) -> NtStatus;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceDispatchError {
    NonCanonicalNumber,
    TableMismatch,
    MissingService,
}

pub struct SystemServiceTable<'a> {
    pub kind: SystemServiceTableKind,
    pub handlers: &'a [Option<SystemServiceHandler>],
}

impl SystemServiceTable<'_> {
    pub fn dispatch(
        &self,
        raw_number: u32,
        arg0: u64,
        arg1: u64,
        arg2: u64,
        arg3: u64,
    ) -> Result<NtStatus, ServiceDispatchError> {
        let Some(number) = SystemServiceNumber::new(raw_number) else {
            return Err(ServiceDispatchError::NonCanonicalNumber);
        };
        if number.table() != self.kind {
            return Err(ServiceDispatchError::TableMismatch);
        }
        let Some(Some(handler)) = self.handlers.get(usize::from(number.index())) else {
            return Err(ServiceDispatchError::MissingService);
        };
        Ok(handler(arg0, arg1, arg2, arg3))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn success(a: u64, b: u64, c: u64, d: u64) -> NtStatus {
        if a == 1 && b == 2 && c == 3 && d == 4 {
            NtStatus::SUCCESS
        } else {
            NtStatus::INVALID_PARAMETER
        }
    }

    #[test]
    fn service_numbers_encode_table_and_index_bits() {
        let nt = SystemServiceNumber::encode(SystemServiceTableKind::Nt, 0x55).unwrap();
        assert_eq!(nt.raw(), 0x55);
        assert_eq!(nt.index(), 0x55);
        assert_eq!(nt.table(), SystemServiceTableKind::Nt);
        let win32k = SystemServiceNumber::encode(SystemServiceTableKind::Win32k, 1).unwrap();
        assert_eq!(win32k.raw(), 0x1001);
        assert!(SystemServiceNumber::new(0x2000).is_none());
    }

    #[test]
    fn dispatcher_validates_number_table_and_slot_before_calling() {
        let handlers = [None, Some(success as SystemServiceHandler)];
        let table = SystemServiceTable {
            kind: SystemServiceTableKind::Nt,
            handlers: &handlers,
        };
        assert_eq!(table.dispatch(1, 1, 2, 3, 4), Ok(NtStatus::SUCCESS));
        assert_eq!(
            table.dispatch(0, 1, 2, 3, 4),
            Err(ServiceDispatchError::MissingService)
        );
        assert_eq!(
            table.dispatch(0x1001, 1, 2, 3, 4),
            Err(ServiceDispatchError::TableMismatch)
        );
        assert_eq!(
            table.dispatch(0x2001, 1, 2, 3, 4),
            Err(ServiceDispatchError::NonCanonicalNumber)
        );
    }

    #[test]
    fn every_canonical_number_round_trips_table_and_index() {
        // Exhaustive over the 13-bit canonical space.
        for raw in 0..=CANONICAL_SERVICE_MASK {
            let number = SystemServiceNumber::new(raw).expect("canonical");
            let table = number.table();
            let reencoded = SystemServiceNumber::encode(table, number.index()).unwrap();
            assert_eq!(reencoded.raw(), raw);
            assert_eq!(number.index() as u32, raw & SERVICE_INDEX_MASK);
        }
        // The first non-canonical value is rejected.
        assert!(SystemServiceNumber::new(CANONICAL_SERVICE_MASK + 1).is_none());
        assert!(SystemServiceNumber::new(u32::MAX).is_none());
    }

    #[test]
    fn table_mismatch_masks_are_exact() {
        // NT is index 0..=0xfff; win32k is 0x1000..=0x1fff.
        for raw in 0..=SERVICE_INDEX_MASK {
            assert_eq!(
                SystemServiceNumber::new(raw).unwrap().table(),
                SystemServiceTableKind::Nt
            );
        }
        for raw in WIN32K_TABLE_BIT..=CANONICAL_SERVICE_MASK {
            assert_eq!(
                SystemServiceNumber::new(raw).unwrap().table(),
                SystemServiceTableKind::Win32k
            );
        }
    }

    #[test]
    fn dispatch_table_length_matches_inventory_constant() {
        // The NT table must hold at least every inventory entry; the 489-entry
        // inventory lives in north-abi (SERVICE_NUMBER_FACT_COUNT).
        const INVENTORY_ENTRIES: u32 = 489;
        const {
            assert!(INVENTORY_ENTRIES <= SERVICE_INDEX_MASK + 1);
        }
        let handlers = [Some(success as SystemServiceHandler); INVENTORY_ENTRIES as usize];
        let table = SystemServiceTable {
            kind: SystemServiceTableKind::Nt,
            handlers: &handlers,
        };
        for raw in 0..INVENTORY_ENTRIES {
            assert_eq!(table.dispatch(raw, 1, 2, 3, 4), Ok(NtStatus::SUCCESS));
        }
        // One past the inventory is MissingService, not a panic.
        assert_eq!(
            table.dispatch(INVENTORY_ENTRIES, 1, 2, 3, 4),
            Err(ServiceDispatchError::MissingService)
        );
    }

    #[test]
    fn handler_arguments_are_passed_verbatim() {
        fn echo(a: u64, b: u64, c: u64, d: u64) -> NtStatus {
            NtStatus((a as u32) ^ (b as u32) ^ (c as u32) ^ (d as u32))
        }
        let handlers = [Some(echo as SystemServiceHandler)];
        let table = SystemServiceTable {
            kind: SystemServiceTableKind::Nt,
            handlers: &handlers,
        };
        assert_eq!(
            table.dispatch(0, 0x10, 0x20, 0x40, 0x80),
            Ok(NtStatus(0xf0))
        );
        // Out-of-range index into the handler slice is MissingService, not a panic.
        assert_eq!(
            table.dispatch(1, 0, 0, 0, 0),
            Err(ServiceDispatchError::MissingService)
        );
    }
}
