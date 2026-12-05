// SPDX-License-Identifier: MIT OR Apache-2.0
//! PE32+ import resolution foundation.
//!
//! This resolves documented x64 import thunks against a fixed-capacity module
//! table and writes import-address-table entries through sparse process image
//! mappings. It is internal loader infrastructure, not complete Windows loader
//! semantics.

use north_abi::pe::{ImportThunk, PeError, PeImage64};
use north_mm::address_space::{AddressSpace, AddressSpaceError};

use crate::image_layout::ImageLayout;
use crate::image_reloc::PhysicalMemoryAccess;

pub const MAX_MODULE_NAME: usize = 64;
pub const MAX_IMPORT_DESCRIPTORS: u32 = 128;
pub const MAX_IMPORT_THUNKS_PER_DESCRIPTOR: u32 = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ImportError {
    Pe(PeError),
    AddressSpace(AddressSpaceError),
    InvalidModuleName,
    ModuleTableFull,
    MissingModule,
    MissingExport,
    ForwardedExportUnsupported,
    MalformedImportTable,
    ImportLimitExceeded,
    RvaOverflow,
}

impl From<PeError> for ImportError {
    fn from(error: PeError) -> Self {
        Self::Pe(error)
    }
}

impl From<AddressSpaceError> for ImportError {
    fn from(error: AddressSpaceError) -> Self {
        Self::AddressSpace(error)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct LoadedModule<'a> {
    name: [u8; MAX_MODULE_NAME],
    name_len: usize,
    pub image: PeImage64<'a>,
    pub base_address: u64,
}

impl<'a> LoadedModule<'a> {
    pub fn new(name: &[u8], image: PeImage64<'a>, base_address: u64) -> Result<Self, ImportError> {
        if name.is_empty() || name.len() > MAX_MODULE_NAME || name.contains(&0) {
            return Err(ImportError::InvalidModuleName);
        }
        let mut stored = [0; MAX_MODULE_NAME];
        stored[..name.len()].copy_from_slice(name);
        Ok(Self {
            name: stored,
            name_len: name.len(),
            image,
            base_address,
        })
    }

    #[must_use]
    pub fn name(&self) -> &[u8] {
        &self.name[..self.name_len]
    }

    #[must_use]
    pub fn name_eq_ascii_case_insensitive(&self, other: &[u8]) -> bool {
        self.name().len() == other.len()
            && self
                .name()
                .iter()
                .zip(other)
                .all(|(left, right)| left.eq_ignore_ascii_case(right))
    }
}

#[derive(Clone, Copy, Debug)]
pub struct ModuleTable<'a, const MODULES: usize> {
    modules: [Option<LoadedModule<'a>>; MODULES],
}

impl<'a, const MODULES: usize> ModuleTable<'a, MODULES> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            modules: [None; MODULES],
        }
    }

    pub fn add(&mut self, module: LoadedModule<'a>) -> Result<(), ImportError> {
        let Some(slot) = self.modules.iter_mut().find(|slot| slot.is_none()) else {
            return Err(ImportError::ModuleTableFull);
        };
        *slot = Some(module);
        Ok(())
    }

    #[must_use]
    pub fn find(&self, name: &[u8]) -> Option<&LoadedModule<'a>> {
        self.modules
            .iter()
            .flatten()
            .find(|module| module.name_eq_ascii_case_insensitive(name))
    }
}

impl<const MODULES: usize> Default for ModuleTable<'_, MODULES> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ImportSummary {
    pub descriptors: usize,
    pub resolved_thunks: usize,
}

fn checked_address(base: u64, rva: u32) -> Result<u64, ImportError> {
    base.checked_add(u64::from(rva))
        .ok_or(ImportError::RvaOverflow)
}

fn validate_not_forwarded(module: &LoadedModule<'_>, export_rva: u32) -> Result<(), ImportError> {
    if let Some(directory) = module.image.data_directory(0)? {
        let start = directory.virtual_address;
        let end = start.saturating_add(directory.size);
        if export_rva >= start && export_rva < end {
            return Err(ImportError::ForwardedExportUnsupported);
        }
    }
    Ok(())
}

fn scan_imports<const RANGES: usize, const PAGES: usize, const MODULES: usize>(
    image: &PeImage64<'_>,
    layout: &ImageLayout,
    space: Option<&AddressSpace<RANGES, PAGES>>,
    loaded_base: u64,
    modules: &ModuleTable<'_, MODULES>,
    physical: Option<&mut dyn PhysicalMemoryAccess>,
) -> Result<ImportSummary, ImportError> {
    let mut summary = ImportSummary::default();
    let mut physical = physical;
    for descriptor_index in 0..MAX_IMPORT_DESCRIPTORS {
        let Some(descriptor) = image.import_descriptor(descriptor_index as usize)? else {
            return Ok(summary);
        };
        summary.descriptors += 1;
        let module_name = image.c_string_at_rva(descriptor.name_rva, MAX_MODULE_NAME)?;
        let module = modules
            .find(module_name)
            .ok_or(ImportError::MissingModule)?;
        let lookup_rva = descriptor.lookup_thunk_rva();
        if lookup_rva == 0 || descriptor.first_thunk == 0 {
            return Err(ImportError::MalformedImportTable);
        }
        let mut terminated = false;
        for thunk_index in 0..MAX_IMPORT_THUNKS_PER_DESCRIPTOR {
            let Some(thunk) = image.import_thunk(lookup_rva, thunk_index)? else {
                terminated = true;
                break;
            };
            let export_rva = match thunk {
                ImportThunk::Name { name_rva, .. } => {
                    let name = image.c_string_at_rva(name_rva, MAX_MODULE_NAME)?;
                    module
                        .image
                        .find_export(name)?
                        .ok_or(ImportError::MissingExport)?
                }
                ImportThunk::Ordinal(ordinal) => module
                    .image
                    .export_by_ordinal(u32::from(ordinal))?
                    .ok_or(ImportError::MissingExport)?,
            };
            validate_not_forwarded(module, export_rva)?;
            let resolved = checked_address(module.base_address, export_rva)?;
            let iat_rva = descriptor
                .first_thunk
                .checked_add(thunk_index.checked_mul(8).ok_or(ImportError::RvaOverflow)?)
                .ok_or(ImportError::RvaOverflow)?;
            if iat_rva.checked_add(8).ok_or(ImportError::RvaOverflow)? > layout.size_of_image {
                return Err(ImportError::MalformedImportTable);
            }
            if let (Some(space), Some(physical_memory)) = (space, physical.as_deref_mut()) {
                let target = checked_address(loaded_base, iat_rva)?;
                space.write_virtual_initialization(
                    target,
                    &resolved.to_le_bytes(),
                    &mut |address, bytes| {
                        physical_memory.write(address, bytes);
                    },
                )?;
            }
            summary.resolved_thunks += 1;
        }
        if !terminated {
            return Err(ImportError::ImportLimitExceeded);
        }
    }
    Err(ImportError::ImportLimitExceeded)
}

/// Resolve every import twice: first as a validation-only pass, then as the
/// mutation pass. Missing modules/exports, forwarders, malformed tables, and
/// capacity limits therefore cannot leave a partially written IAT.
pub fn resolve_image_imports<const RANGES: usize, const PAGES: usize, const MODULES: usize>(
    image: &PeImage64<'_>,
    layout: &ImageLayout,
    space: &AddressSpace<RANGES, PAGES>,
    loaded_base: u64,
    modules: &ModuleTable<'_, MODULES>,
    physical: &mut impl PhysicalMemoryAccess,
) -> Result<ImportSummary, ImportError> {
    let validation =
        scan_imports::<RANGES, PAGES, MODULES>(image, layout, None, loaded_base, modules, None)?;
    let mutation = scan_imports(
        image,
        layout,
        Some(space),
        loaded_base,
        modules,
        Some(physical),
    )?;
    if mutation == validation {
        Ok(mutation)
    } else {
        Err(ImportError::MalformedImportTable)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::image_layout::plan_image_layout;
    use crate::process_image::map_image_into_address_space;
    use north_abi::pe::{DOS_MAGIC, IMAGE_FILE_MACHINE_AMD64, PE32PLUS_MAGIC, PE_SIGNATURE};
    use north_mm::address_space::AddressSpace;
    use north_mm::PAGE_SIZE;
    use std::vec;
    use std::vec::Vec;

    struct HostMemory<'a> {
        bytes: &'a mut [u8],
    }

    impl PhysicalMemoryAccess for HostMemory<'_> {
        fn read(&mut self, address: u64, output: &mut [u8]) {
            output.copy_from_slice(&self.bytes[address as usize..address as usize + output.len()]);
        }

        fn write(&mut self, address: u64, bytes: &[u8]) {
            self.bytes[address as usize..address as usize + bytes.len()].copy_from_slice(bytes);
        }
    }

    fn headers(data: &mut [u8], size_of_image: u32) {
        data[0..2].copy_from_slice(&DOS_MAGIC.to_le_bytes());
        data[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        data[0x80..0x84].copy_from_slice(&PE_SIGNATURE.to_le_bytes());
        data[0x84..0x86].copy_from_slice(&IMAGE_FILE_MACHINE_AMD64.to_le_bytes());
        data[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        data[0x94..0x96].copy_from_slice(&0xf0u16.to_le_bytes());
        data[0x98..0x9a].copy_from_slice(&PE32PLUS_MAGIC.to_le_bytes());
        data[0x98 + 108..0x98 + 112].copy_from_slice(&16u32.to_le_bytes());
        data[0xa8..0xac].copy_from_slice(&0x1000u32.to_le_bytes());
        data[0xb0..0xb8].copy_from_slice(&0x1_4000_0000u64.to_le_bytes());
        data[0xb8..0xbc].copy_from_slice(&0x1000u32.to_le_bytes());
        data[0xbc..0xc0].copy_from_slice(&0x200u32.to_le_bytes());
        data[0xd0..0xd4].copy_from_slice(&size_of_image.to_le_bytes());
        data[0xd4..0xd8].copy_from_slice(&0x200u32.to_le_bytes());
        let section = 0x188;
        data[section..section + 5].copy_from_slice(b".text");
        data[section + 8..section + 12].copy_from_slice(&0x800u32.to_le_bytes());
        data[section + 12..section + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        data[section + 16..section + 20].copy_from_slice(&0x200u32.to_le_bytes());
        data[section + 20..section + 24].copy_from_slice(&0x200u32.to_le_bytes());
    }

    fn provider_fixture() -> Vec<u8> {
        let mut data = vec![0; 0x400];
        headers(&mut data, 0x2000);
        data[0x108..0x10c].copy_from_slice(&0x1010u32.to_le_bytes());
        data[0x10c..0x110].copy_from_slice(&40u32.to_le_bytes());
        let export = 0x210;
        data[export + 12..export + 16].copy_from_slice(&0x1050u32.to_le_bytes());
        data[export + 16..export + 20].copy_from_slice(&1u32.to_le_bytes());
        data[export + 20..export + 24].copy_from_slice(&1u32.to_le_bytes());
        data[export + 24..export + 28].copy_from_slice(&1u32.to_le_bytes());
        data[export + 28..export + 32].copy_from_slice(&0x1040u32.to_le_bytes());
        data[export + 32..export + 36].copy_from_slice(&0x1044u32.to_le_bytes());
        data[export + 36..export + 40].copy_from_slice(&0x1048u32.to_le_bytes());
        data[0x240..0x244].copy_from_slice(&0x1100u32.to_le_bytes());
        data[0x244..0x248].copy_from_slice(&0x105au32.to_le_bytes());
        data[0x248..0x24a].copy_from_slice(&0u16.to_le_bytes());
        data[0x250..0x256].copy_from_slice(b"p.dll ");
        data[0x25a..0x266].copy_from_slice(b"DriverEntry\0");
        data
    }

    fn dependent_fixture() -> Vec<u8> {
        let mut data = vec![0; 0x400];
        headers(&mut data, 0x2000);
        data[0x110..0x114].copy_from_slice(&0x1010u32.to_le_bytes());
        data[0x114..0x118].copy_from_slice(&40u32.to_le_bytes());
        let import = 0x210;
        data[import..import + 4].copy_from_slice(&0x1040u32.to_le_bytes());
        data[import + 12..import + 16].copy_from_slice(&0x10a0u32.to_le_bytes());
        data[import + 16..import + 20].copy_from_slice(&0x1060u32.to_le_bytes());
        data[0x240..0x248].copy_from_slice(&0x1080u64.to_le_bytes());
        data[0x248..0x250].copy_from_slice(&(1u64 << 63 | 1).to_le_bytes());
        data[0x280..0x282].copy_from_slice(&0u16.to_le_bytes());
        data[0x282..0x28e].copy_from_slice(b"DriverEntry ");
        data[0x2a0..0x2ad].copy_from_slice(b"provider.dll ");
        data
    }

    fn map_dependent<'a>(
        dependent: &'a PeImage64<'a>,
        source: &[u8],
        layout: &'a crate::image_layout::ImageLayout,
        space: &mut AddressSpace<8, 4>,
        physical: &mut HostMemory<'_>,
    ) -> crate::process_image::LoadedImage {
        map_image_into_address_space(
            dependent,
            source,
            layout,
            space,
            &[8, 9],
            &mut |address, bytes| physical.write(address, bytes),
        )
        .unwrap()
    }

    #[test]
    fn name_and_ordinal_imports_resolve_into_sparse_iat_memory() {
        let dependent_bytes = dependent_fixture();
        let provider_bytes = provider_fixture();
        let dependent = PeImage64::parse(&dependent_bytes).unwrap();
        let provider = PeImage64::parse(&provider_bytes).unwrap();
        let layout = plan_image_layout(&dependent).unwrap();
        let mut space = AddressSpace::<8, 4>::new(0x1000, 0x100).unwrap();
        let mut physical_bytes = vec![0; 0x20 * PAGE_SIZE as usize];
        let mut physical = HostMemory {
            bytes: &mut physical_bytes,
        };
        let loaded = map_dependent(
            &dependent,
            &dependent_bytes,
            &layout,
            &mut space,
            &mut physical,
        );
        let mut modules = ModuleTable::<2>::new();
        modules
            .add(LoadedModule::new(b"PROVIDER.dll", provider, 0x50_0000).unwrap())
            .unwrap();
        let summary = resolve_image_imports(
            &dependent,
            &layout,
            &space,
            loaded.base_address,
            &modules,
            &mut physical,
        )
        .unwrap();
        assert_eq!(
            summary,
            ImportSummary {
                descriptors: 1,
                resolved_thunks: 2
            }
        );
        let expected = (0x50_0000u64 + 0x1100).to_le_bytes();
        assert_eq!(
            &physical.bytes[9 * PAGE_SIZE as usize + 0x60..9 * PAGE_SIZE as usize + 0x68],
            &expected
        );
        assert_eq!(
            &physical.bytes[9 * PAGE_SIZE as usize + 0x68..9 * PAGE_SIZE as usize + 0x70],
            &expected
        );
    }

    #[test]
    fn missing_modules_fail_validation_before_iat_mutation() {
        let dependent_bytes = dependent_fixture();
        let dependent = PeImage64::parse(&dependent_bytes).unwrap();
        let layout = plan_image_layout(&dependent).unwrap();
        let mut space = AddressSpace::<8, 4>::new(0x1000, 0x100).unwrap();
        let mut physical_bytes = vec![0; 0x20 * PAGE_SIZE as usize];
        let mut physical = HostMemory {
            bytes: &mut physical_bytes,
        };
        let loaded = map_dependent(
            &dependent,
            &dependent_bytes,
            &layout,
            &mut space,
            &mut physical,
        );
        let modules = ModuleTable::<2>::new();
        let before = physical.bytes.to_vec();
        assert_eq!(
            resolve_image_imports(
                &dependent,
                &layout,
                &space,
                loaded.base_address,
                &modules,
                &mut physical,
            ),
            Err(ImportError::MissingModule)
        );
        assert_eq!(physical.bytes, before.as_slice());
    }
}
