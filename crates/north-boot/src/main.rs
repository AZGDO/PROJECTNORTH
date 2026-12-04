// SPDX-License-Identifier: MIT OR Apache-2.0
//! UEFI entry point for the PROJECTNORTH bare-metal boot proof.

#![no_std]
#![no_main]
#![forbid(unsafe_op_in_unsafe_fn)]

use core::panic::PanicInfo;
use north_boot::uefi::{find_acpi_rsdp, BootServicesRef, EfiHandle, EfiStatus, SystemTable};
use north_boot::{boot_proof, serial, spin_forever};

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    serial::print_str("\nNORTH PANIC: ");
    serial::print_fmt(format_args!("{info}\n"));
    spin_forever()
}

#[no_mangle]
pub unsafe extern "efiapi" fn efi_main(
    image_handle: EfiHandle,
    system_table: *mut SystemTable,
) -> EfiStatus {
    serial::init();
    serial::print_str("\nNORTH boot proof 0.1\n");

    let system_table = unsafe { &mut *system_table };
    let acpi_rsdp_physical = unsafe { find_acpi_rsdp(system_table) };
    let boot_services = BootServicesRef(system_table.boot_services);
    unsafe { boot_services.set_watchdog(0) };

    match unsafe { boot_proof(image_handle, boot_services, acpi_rsdp_physical) } {
        Ok(()) => spin_forever(),
        Err(status) => {
            serial::print_fmt(format_args!(
                "NORTH: boot proof failed status {status:#x}\n"
            ));
            spin_forever()
        }
    }
}
