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
    pub configuration_table: *mut c_void,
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
    pub handle_protocol: usize,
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
