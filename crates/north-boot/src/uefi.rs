// SPDX-License-Identifier: MIT OR Apache-2.0
//! Minimal UEFI tables required for the boot-proof kernel handoff.
//! Interface layout facts are public UEFI ABI facts; the implementation shape is
//! adapted from the MIT/Apache-2.0 Project Chily boot code.

use core::ffi::c_void;

pub type EfiHandle = *mut c_void;
pub type EfiStatus = usize;

pub const EFI_SUCCESS: EfiStatus = 0;
pub const EFI_LOAD_ERROR: EfiStatus = 1;

#[repr(C)]
pub struct TableHeader {
    pub signature: u64,
    pub revision: u32,
    pub header_size: u32,
    pub crc32: u32,
    pub reserved: u32,
}

#[repr(C)]
pub struct ConfigurationTableEntry {
    pub vendor_guid: [u8; 16],
    pub vendor_table: *mut c_void,
}

pub const EFI_ACPI_TABLE_GUID: [u8; 16] = [
    0x30, 0x2d, 0x9d, 0xeb, 0x88, 0x2d, 0xd3, 0x11, 0x9a, 0x16, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d,
];
pub const EFI_ACPI_20_TABLE_GUID: [u8; 16] = [
    0x71, 0xe8, 0x68, 0x88, 0xf1, 0xe4, 0xd3, 0x11, 0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81,
];

const _: () = assert!(core::mem::size_of::<ConfigurationTableEntry>() == 24);

/// Choose the ACPI root table pointer from UEFI configuration entries,
/// preferring the ACPI 2.0+ GUID over the ACPI 1.0 GUID.
#[must_use]
pub fn choose_acpi_rsdp(entries: &[ConfigurationTableEntry]) -> u64 {
    let mut acpi1 = 0u64;
    for entry in entries {
        let table = entry.vendor_table as u64;
        if entry.vendor_guid == EFI_ACPI_20_TABLE_GUID {
            return table;
        }
        if entry.vendor_guid == EFI_ACPI_TABLE_GUID {
            acpi1 = table;
        }
    }
    acpi1
}

/// Find the firmware ACPI RSDP in the UEFI configuration table.
///
/// # Safety
/// The system-table pointer and configuration-table memory must be valid UEFI
/// boot memory. This must be called before `ExitBootServices` because the
/// configuration table itself is not part of the PROJECTNORTH post-exit handoff.
pub unsafe fn find_acpi_rsdp(system_table: &SystemTable) -> u64 {
    if system_table.configuration_table.is_null() || system_table.number_of_table_entries == 0 {
        return 0;
    }
    let entries = unsafe {
        core::slice::from_raw_parts(
            system_table.configuration_table,
            system_table.number_of_table_entries,
        )
    };
    choose_acpi_rsdp(entries)
}

#[repr(C)]
pub struct SystemTable {
    pub hdr: TableHeader,
    pub firmware_vendor: *mut u16,
    pub firmware_revision: u32,
    pub console_in_handle: EfiHandle,
    pub con_in: *mut c_void,
    pub console_out_handle: EfiHandle,
    pub con_out: *mut c_void,
    pub standard_error_handle: EfiHandle,
    pub std_err: *mut c_void,
    pub runtime_services: *mut c_void,
    pub boot_services: *mut BootServices,
    pub number_of_table_entries: usize,
    pub configuration_table: *const ConfigurationTableEntry,
}

#[repr(C)]
pub struct BootServices {
    pub hdr: TableHeader,
    pub raise_tpl: usize,
    pub restore_tpl: usize,
    pub allocate_pages: usize,
    pub free_pages: usize,
    pub get_memory_map: unsafe extern "efiapi" fn(
        memory_map_size: *mut usize,
        memory_map: *mut c_void,
        map_key: *mut usize,
        descriptor_size: *mut usize,
        descriptor_version: *mut u32,
    ) -> EfiStatus,
    pub allocate_pool: usize,
    pub free_pool: usize,
    pub create_event: usize,
    pub set_timer: usize,
    pub wait_for_event: usize,
    pub signal_event: usize,
    pub close_event: usize,
    pub check_event: usize,
    pub install_protocol_interface: usize,
    pub reinstall_protocol_interface: usize,
    pub uninstall_protocol_interface: usize,
    pub handle_protocol: unsafe extern "efiapi" fn(
        handle: EfiHandle,
        protocol: *const [u8; 16],
        interface: *mut *mut c_void,
    ) -> EfiStatus,
    pub reserved: usize,
    pub register_protocol_notify: usize,
    pub locate_handle: usize,
    pub locate_device_path: usize,
    pub install_configuration_table: usize,
    pub load_image: usize,
    pub start_image: usize,
    pub exit: usize,
    pub unload_image: usize,
    pub exit_boot_services:
        unsafe extern "efiapi" fn(image_handle: EfiHandle, map_key: usize) -> EfiStatus,
    pub get_next_monotonic_count: usize,
    pub stall: usize,
    pub set_watchdog_timer: unsafe extern "efiapi" fn(
        timeout: usize,
        watchdog_code: u64,
        data_size: usize,
        watchdog_data: *mut u16,
    ) -> EfiStatus,
}

pub const EFI_LOADED_IMAGE_PROTOCOL_GUID: [u8; 16] = [
    0xa1, 0x31, 0x1b, 0x5b, 0x62, 0x95, 0xd2, 0x11, 0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b,
];

#[repr(C)]
pub struct LoadedImageProtocol {
    pub revision: u32,
    pub parent_handle: EfiHandle,
    pub system_table: *mut SystemTable,
    pub device_handle: EfiHandle,
    pub file_path: *mut c_void,
    pub reserved: *mut c_void,
    pub load_options_size: u32,
    pub load_options: *mut c_void,
    pub image_base: *mut c_void,
    pub image_size: u64,
    pub image_code_type: u32,
    pub image_data_type: u32,
    pub unload: usize,
}

const _: () = assert!(core::mem::size_of::<LoadedImageProtocol>() == 96);
const _: () = assert!(core::mem::offset_of!(LoadedImageProtocol, image_base) == 64);
const _: () = assert!(core::mem::offset_of!(LoadedImageProtocol, image_size) == 72);

#[derive(Clone, Copy)]
pub struct BootServicesRef(pub *mut BootServices);

impl BootServicesRef {
    /// Disable or reprogram the firmware watchdog.
    ///
    /// # Safety
    /// The boot-services pointer must be valid and boot services must not yet
    /// have been exited.
    pub unsafe fn set_watchdog(&self, seconds: usize) {
        unsafe {
            let _ = ((*self.0).set_watchdog_timer)(seconds, 0, 0, core::ptr::null_mut());
        }
    }

    /// Copy the current firmware memory map into caller storage.
    ///
    /// # Safety
    /// The boot-services pointer must be valid and boot services must not yet
    /// have been exited. The returned key is valid only until the next boot
    /// services memory operation.
    pub unsafe fn memory_map(&self, buf: &mut [u8]) -> Result<MemoryMapInfo, EfiStatus> {
        let mut size = buf.len();
        let mut key = 0usize;
        let mut descriptor_size = 0usize;
        let mut descriptor_version = 0u32;
        let status = unsafe {
            ((*self.0).get_memory_map)(
                &mut size,
                buf.as_mut_ptr() as *mut c_void,
                &mut key,
                &mut descriptor_size,
                &mut descriptor_version,
            )
        };
        if status != EFI_SUCCESS {
            return Err(status);
        }
        if descriptor_size < 40 || size > buf.len() {
            return Err(EFI_LOAD_ERROR);
        }
        Ok(MemoryMapInfo {
            size,
            map_key: key,
            descriptor_size,
            descriptor_version,
        })
    }

    /// Query the loaded-image protocol for this image while boot services are
    /// still active. The result is used only to preserve the running image in
    /// the post-exit physical-memory map.
    ///
    /// # Safety
    /// The boot-services pointer and image handle must be valid firmware
    /// objects, and this must be called before `ExitBootServices`.
    pub unsafe fn loaded_image(
        &self,
        image_handle: EfiHandle,
    ) -> Result<*mut LoadedImageProtocol, EfiStatus> {
        let mut interface = core::ptr::null_mut();
        let status = unsafe {
            ((*self.0).handle_protocol)(
                image_handle,
                &EFI_LOADED_IMAGE_PROTOCOL_GUID,
                &mut interface,
            )
        };
        if status != EFI_SUCCESS || interface.is_null() {
            return Err(if status == EFI_SUCCESS {
                EFI_LOAD_ERROR
            } else {
                status
            });
        }
        Ok(interface.cast::<LoadedImageProtocol>())
    }

    /// Exit firmware boot services using the current memory-map key.
    ///
    /// # Safety
    /// The caller must pass the image handle and the exact current map key,
    /// and must not use boot services after this call succeeds.
    pub unsafe fn exit_boot_services(&self, image_handle: EfiHandle, map_key: usize) -> EfiStatus {
        unsafe { ((*self.0).exit_boot_services)(image_handle, map_key) }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct MemoryMapInfo {
    pub size: usize,
    pub map_key: usize,
    pub descriptor_size: usize,
    pub descriptor_version: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acpi_selection_prefers_version_two_and_falls_back_to_version_one() {
        let entries = [
            ConfigurationTableEntry {
                vendor_guid: EFI_ACPI_TABLE_GUID,
                vendor_table: 0x1000 as *mut c_void,
            },
            ConfigurationTableEntry {
                vendor_guid: [0; 16],
                vendor_table: 0x2000 as *mut c_void,
            },
            ConfigurationTableEntry {
                vendor_guid: EFI_ACPI_20_TABLE_GUID,
                vendor_table: 0x3000 as *mut c_void,
            },
        ];
        assert_eq!(choose_acpi_rsdp(&entries), 0x3000);
        assert_eq!(choose_acpi_rsdp(&entries[..2]), 0x1000);
        assert_eq!(choose_acpi_rsdp(&entries[1..2]), 0);
    }
}
