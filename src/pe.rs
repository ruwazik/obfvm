use anyhow::{bail, Context, Result};

pub const IMAGE_DOS_SIGNATURE: u16 = 0x5A4D; // MZ
pub const IMAGE_NT_SIGNATURE: u32 = 0x0000_4550; // PE\0\0
pub const IMAGE_NT_OPTIONAL_HDR64_MAGIC: u16 = 0x020B;
pub const IMAGE_NT_OPTIONAL_HDR32_MAGIC: u16 = 0x010B;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;
pub const IMAGE_FILE_DLL: u16 = 0x2000;

pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

pub const DIR_EXPORT: usize = 0;
pub const DIR_IMPORT: usize = 1;
pub const DIR_EXCEPTION: usize = 3;
pub const DIR_BASERELOC: usize = 5;
pub const DIR_DEBUG: usize = 6;
pub const DIR_TLS: usize = 9;
pub const DIR_LOAD_CONFIG: usize = 10;
pub const DIR_IAT: usize = 12;
pub const DIR_DELAY_IMPORT: usize = 13;

#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub index: usize,
    pub name: String,
    pub raw_name: [u8; 8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
    pub entropy: f64,
}

#[derive(Debug, Clone)]
pub struct FunctionInfo {
    pub name: String,
    pub begin_rva: u32,
    pub end_rva: u32,
    pub size: u32,
    pub is_export: bool,
    pub selected: bool,
}

#[derive(Debug, Clone)]
pub struct DataDirectory {
    pub virtual_address: u32,
    pub size: u32,
}

#[derive(Debug, Clone)]
pub struct PeFile {
    pub data: Vec<u8>,
    pub e_lfanew: usize,
    pub machine: u16,
    pub number_of_sections: u16,
    pub characteristics: u16,
    pub is_64bit: bool,
    pub is_dll: bool,
    pub address_of_entry_point: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub size_of_code: u32,
    pub dll_characteristics: u16,
    pub data_directories: Vec<DataDirectory>,
    pub sections: Vec<SectionInfo>,
    pub functions: Vec<FunctionInfo>,
}

impl PeFile {
    pub fn parse(data: Vec<u8>) -> Result<Self> {
        if data.len() < 0x40 {
            bail!("File too small to be a valid PE binary");
        }
        let dos_magic = read_u16(&data, 0)?;
        if dos_magic != IMAGE_DOS_SIGNATURE {
            bail!("Invalid DOS signature (expected MZ)");
        }
        let e_lfanew = read_u32(&data, 0x3C)? as usize;
        if e_lfanew + 24 > data.len() {
            bail!("Invalid e_lfanew offset");
        }
        let nt_sig = read_u32(&data, e_lfanew)?;
        if nt_sig != IMAGE_NT_SIGNATURE {
            bail!("Invalid PE signature");
        }

        let coff_off = e_lfanew + 4;
        let machine = read_u16(&data, coff_off)?;
        let number_of_sections = read_u16(&data, coff_off + 2)?;
        let pointer_to_symbol_table = read_u32(&data, coff_off + 8)?;
        let number_of_symbols = read_u32(&data, coff_off + 12)?;
        let size_of_optional_header = read_u16(&data, coff_off + 16)? as usize;
        let characteristics = read_u16(&data, coff_off + 18)?;

        let opt_off = coff_off + 20;
        if opt_off + size_of_optional_header > data.len() {
            bail!("Optional header extends past end of file");
        }
        let opt_magic = read_u16(&data, opt_off)?;
        let is_64bit = match opt_magic {
            IMAGE_NT_OPTIONAL_HDR64_MAGIC => true,
            IMAGE_NT_OPTIONAL_HDR32_MAGIC => false,
            _ => bail!("Unsupported PE optional header magic: 0x{opt_magic:04X}"),
        };

        let size_of_code = read_u32(&data, opt_off + 4)?;
        let address_of_entry_point = read_u32(&data, opt_off + 16)?;
        let image_base = if is_64bit {
            read_u64(&data, opt_off + 24)?
        } else {
            read_u32(&data, opt_off + 28)? as u64
        };
        let section_alignment = read_u32(&data, opt_off + 32)?;
        let file_alignment = read_u32(&data, opt_off + 36)?;
        let size_of_image = read_u32(&data, opt_off + 56)?;
        let size_of_headers = read_u32(&data, opt_off + 60)?;
        let dll_characteristics = read_u16(&data, opt_off + 70)?;

        let (num_rva_off, dir_off) = if is_64bit {
            (opt_off + 108, opt_off + 112)
        } else {
            (opt_off + 92, opt_off + 96)
        };
        let num_rva = read_u32(&data, num_rva_off)? as usize;
        let mut data_directories = Vec::with_capacity(num_rva);
        for i in 0..num_rva.min(16) {
            let off = dir_off + i * 8;
            if off + 8 <= opt_off + size_of_optional_header {
                data_directories.push(DataDirectory {
                    virtual_address: read_u32(&data, off)?,
                    size: read_u32(&data, off + 4)?,
                });
            }
        }

        // Optional COFF string table for long section names (/N)
        let str_table_off = if pointer_to_symbol_table != 0 {
            let sym_bytes = (number_of_symbols as usize).saturating_mul(18);
            let off = (pointer_to_symbol_table as usize).saturating_add(sym_bytes);
            if off + 4 <= data.len() {
                Some(off)
            } else {
                None
            }
        } else {
            None
        };

        let sec_table_off = opt_off + size_of_optional_header;
        let mut sections = Vec::with_capacity(number_of_sections as usize);
        for i in 0..number_of_sections as usize {
            let off = sec_table_off + i * 40;
            if off + 40 > data.len() {
                bail!("Section header {i} extends past end of file");
            }
            let mut raw_name = [0u8; 8];
            raw_name.copy_from_slice(&data[off..off + 8]);
            let name = decode_section_name(&raw_name, &data, str_table_off);

            let raw_ptr = read_u32(&data, off + 20)? as usize;
            let raw_sz = read_u32(&data, off + 16)? as usize;
            let ent = if raw_ptr > 0 && raw_sz > 0 && raw_ptr + raw_sz <= data.len() {
                shannon_entropy(&data[raw_ptr..raw_ptr + raw_sz])
            } else {
                0.0
            };

            sections.push(SectionInfo {
                index: i,
                name,
                raw_name,
                virtual_size: read_u32(&data, off + 8)?,
                virtual_address: read_u32(&data, off + 12)?,
                size_of_raw_data: raw_sz as u32,
                pointer_to_raw_data: raw_ptr as u32,
                characteristics: read_u32(&data, off + 36)?,
                entropy: ent,
            });
        }

        let is_dll = (characteristics & IMAGE_FILE_DLL) != 0;
        let mut pe = Self {
            data,
            e_lfanew,
            machine,
            number_of_sections,
            characteristics,
            is_64bit,
            is_dll,
            address_of_entry_point,
            image_base,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            size_of_code,
            dll_characteristics,
            data_directories,
            sections,
            functions: Vec::new(),
        };

        pe.functions = pe.discover_functions();
        Ok(pe)
    }

    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if rva < self.size_of_headers {
            return Some(rva as usize);
        }
        for s in &self.sections {
            let span = s.virtual_size.max(s.size_of_raw_data);
            if rva >= s.virtual_address && rva < s.virtual_address.saturating_add(span) {
                let delta = rva - s.virtual_address;
                if delta < s.size_of_raw_data {
                    return Some((s.pointer_to_raw_data + delta) as usize);
                }
            }
        }
        None
    }

    pub fn find_section(&self, name: &str) -> Option<&SectionInfo> {
        self.sections.iter().find(|s| s.name == name)
    }

    fn discover_functions(&self) -> Vec<FunctionInfo> {
        let mut exports_by_rva = std::collections::HashMap::<u32, String>::new();
        if let Some(exp_dir) = self.data_directories.get(DIR_EXPORT) {
            if exp_dir.virtual_address != 0 && exp_dir.size != 0 {
                if let Some(off) = self.rva_to_offset(exp_dir.virtual_address) {
                    if off + 40 <= self.data.len() {
                        let num_funcs = read_u32(&self.data, off + 20).unwrap_or(0);
                        let num_names = read_u32(&self.data, off + 24).unwrap_or(0);
                        let addr_funcs_rva = read_u32(&self.data, off + 28).unwrap_or(0);
                        let addr_names_rva = read_u32(&self.data, off + 32).unwrap_or(0);
                        let addr_ords_rva = read_u32(&self.data, off + 36).unwrap_or(0);

                        if let (Some(f_off), Some(n_off), Some(o_off)) = (
                            self.rva_to_offset(addr_funcs_rva),
                            self.rva_to_offset(addr_names_rva),
                            self.rva_to_offset(addr_ords_rva),
                        ) {
                            for i in 0..num_names as usize {
                                let name_rva = read_u32(&self.data, n_off + i * 4).unwrap_or(0);
                                let ord = read_u16(&self.data, o_off + i * 2).unwrap_or(0) as u32;
                                if ord < num_funcs {
                                    let func_rva =
                                        read_u32(&self.data, f_off + (ord as usize) * 4).unwrap_or(0);
                                    if let Some(s_off) = self.rva_to_offset(name_rva) {
                                        let name = read_cstr(&self.data, s_off);
                                        if !name.is_empty() {
                                            exports_by_rva.insert(func_rva, name);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut funcs = Vec::new();
        let mut seen_rvas = std::collections::HashSet::new();

        // Parse .pdata RUNTIME_FUNCTION entries on x64
        if self.is_64bit {
            if let Some(exc_dir) = self.data_directories.get(DIR_EXCEPTION) {
                if exc_dir.virtual_address != 0 && exc_dir.size >= 12 {
                    if let Some(off) = self.rva_to_offset(exc_dir.virtual_address) {
                        let count = (exc_dir.size as usize) / 12;
                        for i in 0..count {
                            let entry_off = off + i * 12;
                            if entry_off + 12 > self.data.len() {
                                break;
                            }
                            let begin_rva = read_u32(&self.data, entry_off).unwrap_or(0);
                            let end_rva = read_u32(&self.data, entry_off + 4).unwrap_or(0);
                            if begin_rva != 0 && end_rva > begin_rva && seen_rvas.insert(begin_rva) {
                                let exp_name = exports_by_rva.get(&begin_rva).cloned();
                                let is_export = exp_name.is_some();
                                let name = exp_name.unwrap_or_else(|| {
                                    if begin_rva == self.address_of_entry_point {
                                        format!("EntryPoint_0x{begin_rva:X}")
                                    } else {
                                        format!("sub_{begin_rva:X}")
                                    }
                                });
                                funcs.push(FunctionInfo {
                                    name,
                                    begin_rva,
                                    end_rva,
                                    size: end_rva - begin_rva,
                                    is_export,
                                    selected: begin_rva == self.address_of_entry_point || is_export,
                                });
                            }
                        }
                    }
                }
            }
        }

        // Ensure EntryPoint is always listed if in a code section
        if self.address_of_entry_point != 0 && seen_rvas.insert(self.address_of_entry_point) {
            funcs.insert(
                0,
                FunctionInfo {
                    name: format!("EntryPoint_0x{:X}", self.address_of_entry_point),
                    begin_rva: self.address_of_entry_point,
                    end_rva: self.address_of_entry_point + 64,
                    size: 64,
                    is_export: false,
                    selected: true,
                },
            );
        }

        // Add any exports not in .pdata
        for (rva, name) in exports_by_rva {
            if seen_rvas.insert(rva) {
                funcs.push(FunctionInfo {
                    name,
                    begin_rva: rva,
                    end_rva: rva + 64,
                    size: 64,
                    is_export: true,
                    selected: true,
                });
            }
        }

        // For 32-bit PE32 (no .pdata), scan .text / .code for standard x86 prologues (push ebp; mov ebp, esp)
        if !self.is_64bit {
            if let Some(code_sec) = self
                .sections
                .iter()
                .find(|s| s.name == ".text" || (s.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0)
            {
                let start = code_sec.pointer_to_raw_data as usize;
                let len = code_sec.size_of_raw_data.min(code_sec.virtual_size) as usize;
                if start + len <= self.data.len() && len >= 3 {
                    let slice = &self.data[start..start + len];
                    for i in 0..slice.len().saturating_sub(3) {
                        // 55 8B EC (push ebp; mov ebp, esp) or 55 89 E5
                        if slice[i] == 0x55
                            && ((slice[i + 1] == 0x8B && slice[i + 2] == 0xEC)
                                || (slice[i + 1] == 0x89 && slice[i + 2] == 0xE5))
                        {
                            let rva = code_sec.virtual_address + i as u32;
                            if seen_rvas.insert(rva) {
                                funcs.push(FunctionInfo {
                                    name: format!("sub_{rva:X}"),
                                    begin_rva: rva,
                                    end_rva: rva + 32,
                                    size: 32,
                                    is_export: false,
                                    selected: false,
                                });
                            }
                            if funcs.len() >= 256 {
                                break;
                            }
                        }
                    }
                }
            }
        }

        funcs.sort_by_key(|f| f.begin_rva);
        funcs
    }

    pub fn rename_section(&mut self, index: usize, new_name: &str) -> Result<()> {
        if index >= self.sections.len() {
            bail!("Section index {index} out of bounds");
        }
        let sec_table_off = self.section_table_offset()?;
        let off = sec_table_off + index * 40;
        let mut raw = [0u8; 8];
        let bytes = new_name.as_bytes();
        let copy_len = bytes.len().min(8);
        raw[..copy_len].copy_from_slice(&bytes[..copy_len]);
        self.data[off..off + 8].copy_from_slice(&raw);
        self.sections[index].raw_name = raw;
        self.sections[index].name = new_name.to_string();
        Ok(())
    }

    pub fn set_section_characteristics(&mut self, index: usize, chars: u32) -> Result<()> {
        if index >= self.sections.len() {
            bail!("Section index {index} out of bounds");
        }
        let sec_table_off = self.section_table_offset()?;
        let off = sec_table_off + index * 40 + 36;
        self.data[off..off + 4].copy_from_slice(&chars.to_le_bytes());
        self.sections[index].characteristics = chars;
        Ok(())
    }

    pub fn set_entry_point(&mut self, new_ep_rva: u32) -> Result<()> {
        let opt_off = self.e_lfanew + 4 + 20;
        self.data[opt_off + 16..opt_off + 20].copy_from_slice(&new_ep_rva.to_le_bytes());
        self.address_of_entry_point = new_ep_rva;
        Ok(())
    }

    /// Appends a new section (supports long names via COFF string table if > 8 bytes).
    /// Automatically expands PE header space if needed by shifting raw sections.
    /// Returns the new section's VirtualAddress (RVA) and raw file offset.
    pub fn append_section(
        &mut self,
        name: &str,
        payload: &[u8],
        characteristics: u32,
    ) -> Result<(u32, usize)> {
        let sec_table_off = self.section_table_offset()?;
        let new_sec_off = sec_table_off + (self.sections.len()) * 40;
        let min_raw_ptr = self
            .sections
            .iter()
            .filter(|s| s.pointer_to_raw_data > 0)
            .map(|s| s.pointer_to_raw_data as usize)
            .min()
            .unwrap_or(self.size_of_headers as usize);

        if new_sec_off + 40 > min_raw_ptr {
            // Shift all raw section data forward by FileAlignment to make room for the new section header
            let shift = self.file_alignment.max(0x200) as usize;
            let insert_at = min_raw_ptr;
            let mut new_data = Vec::with_capacity(self.data.len() + shift);
            new_data.extend_from_slice(&self.data[..insert_at]);
            new_data.resize(insert_at + shift, 0);
            new_data.extend_from_slice(&self.data[insert_at..]);
            self.data = new_data;

            for i in 0..self.sections.len() {
                if self.sections[i].pointer_to_raw_data as usize >= insert_at {
                    self.sections[i].pointer_to_raw_data += shift as u32;
                    let hdr_off = sec_table_off + i * 40 + 20;
                    self.data[hdr_off..hdr_off + 4]
                        .copy_from_slice(&self.sections[i].pointer_to_raw_data.to_le_bytes());
                }
            }
            let coff_off = self.e_lfanew + 4;
            let ptr_sym = read_u32(&self.data, coff_off + 8).unwrap_or(0);
            if ptr_sym as usize >= insert_at {
                let new_ptr = ptr_sym + shift as u32;
                self.data[coff_off + 8..coff_off + 12].copy_from_slice(&new_ptr.to_le_bytes());
            }
        }

        if new_sec_off + 40 > self.size_of_headers as usize {
            let new_hdr_sz = align_up((new_sec_off + 40) as u32, self.file_alignment);
            let opt_off = self.e_lfanew + 4 + 20;
            self.data[opt_off + 60..opt_off + 64].copy_from_slice(&new_hdr_sz.to_le_bytes());
            self.size_of_headers = new_hdr_sz;
        }

        let last_sec = self
            .sections
            .last()
            .context("PE binary has no existing sections")?;
        let next_rva = align_up(
            last_sec.virtual_address + last_sec.virtual_size.max(last_sec.size_of_raw_data),
            self.section_alignment,
        );

        let aligned_raw_size = align_up(payload.len().max(1) as u32, self.file_alignment);
        let pe_sections_end = self
            .sections
            .iter()
            .map(|s| s.pointer_to_raw_data + s.size_of_raw_data)
            .max()
            .unwrap_or(self.size_of_headers);
        let raw_ptr = align_up(pe_sections_end, self.file_alignment) as usize;
        let has_overlay = raw_ptr < self.data.len();
        let overlay = if has_overlay {
            self.data.split_off(raw_ptr)
        } else {
            Vec::new()
        };

        if self.data.len() < raw_ptr {
            self.data.resize(raw_ptr, 0);
        }
        self.data.extend_from_slice(payload);
        let target_len = raw_ptr + aligned_raw_size as usize;
        if self.data.len() < target_len {
            self.data.resize(target_len, 0);
        }

        // Encode name: inline if <= 8 bytes, else COFF string table right after `.key-` (before overlay)
        let mut raw_name = [0u8; 8];
        if name.len() <= 8 {
            raw_name[..name.len()].copy_from_slice(name.as_bytes());
        } else {
            let str_table_off = self.ensure_coff_string_table();
            let offset_in_table = self.data.len() - str_table_off;
            self.data.extend_from_slice(name.as_bytes());
            self.data.push(0);
            let total_size = (self.data.len() - str_table_off) as u32;
            self.data[str_table_off..str_table_off + 4].copy_from_slice(&total_size.to_le_bytes());

            let slash_name = format!("/{offset_in_table}");
            let b = slash_name.as_bytes();
            let n = b.len().min(8);
            raw_name[..n].copy_from_slice(&b[..n]);
        }

        if !overlay.is_empty() {
            self.data.extend_from_slice(&overlay);
        }

        let virtual_size = payload.len().max(1) as u32;
        let mut hdr = [0u8; 40];
        hdr[0..8].copy_from_slice(&raw_name);
        hdr[8..12].copy_from_slice(&virtual_size.to_le_bytes());
        hdr[12..16].copy_from_slice(&next_rva.to_le_bytes());
        hdr[16..20].copy_from_slice(&aligned_raw_size.to_le_bytes());
        hdr[20..24].copy_from_slice(&(raw_ptr as u32).to_le_bytes());
        hdr[36..40].copy_from_slice(&characteristics.to_le_bytes());
        self.data[new_sec_off..new_sec_off + 40].copy_from_slice(&hdr);

        // Update NumberOfSections
        let new_count = self.number_of_sections + 1;
        let coff_off = self.e_lfanew + 4;
        self.data[coff_off + 2..coff_off + 4].copy_from_slice(&new_count.to_le_bytes());
        self.number_of_sections = new_count;

        // Update SizeOfImage
        let new_size_of_image = align_up(next_rva + virtual_size, self.section_alignment);
        let opt_off = coff_off + 20;
        self.data[opt_off + 56..opt_off + 60].copy_from_slice(&new_size_of_image.to_le_bytes());
        self.size_of_image = new_size_of_image;

        self.sections.push(SectionInfo {
            index: self.sections.len(),
            name: name.to_string(),
            raw_name,
            virtual_size,
            virtual_address: next_rva,
            size_of_raw_data: aligned_raw_size,
            pointer_to_raw_data: raw_ptr as u32,
            characteristics,
            entropy: shannon_entropy(payload),
        });

        Ok((next_rva, raw_ptr))
    }

    /// Zeroes out the DOS stub message and Rich header between 0x40 and e_lfanew.
    pub fn strip_dos_rich_stub(&mut self) {
        if self.e_lfanew > 0x40 && self.e_lfanew <= self.data.len() {
            for b in &mut self.data[0x40..self.e_lfanew] {
                *b = 0;
            }
        }
    }

    /// Anti-dump / metadata obfuscation: zeroes TimeDateStamp and Debug Directory.
    pub fn scramble_metadata(&mut self) {
        let coff_off = self.e_lfanew + 4;
        if coff_off + 16 <= self.data.len() {
            // TimeDateStamp = 0
            self.data[coff_off + 4..coff_off + 8].copy_from_slice(&[0; 4]);
        }
        // Clear Debug DataDirectory entry (index 6)
        let opt_off = coff_off + 20;
        let dir_off = if self.is_64bit {
            opt_off + 112
        } else {
            opt_off + 96
        };
        let dbg_off = dir_off + DIR_DEBUG * 8;
        if dbg_off + 8 <= self.data.len() && self.data_directories.len() > DIR_DEBUG {
            self.data[dbg_off..dbg_off + 8].copy_from_slice(&[0; 8]);
        }
    }

    /// Anti-decompiler: clears the Exception Directory (.pdata) pointer so IDA/Ghidra
    /// cannot auto-discover function boundaries from RUNTIME_FUNCTION tables.
    pub fn strip_exception_directory(&mut self) {
        let coff_off = self.e_lfanew + 4;
        let opt_off = coff_off + 20;
        let dir_off = if self.is_64bit {
            opt_off + 112
        } else {
            opt_off + 96
        };
        let exc_off = dir_off + DIR_EXCEPTION * 8;
        if exc_off + 8 <= self.data.len() && self.data_directories.len() > DIR_EXCEPTION {
            self.data[exc_off..exc_off + 8].copy_from_slice(&[0; 8]);
        }
    }

    /// Collects safe printable ASCII string runs (len >= 8) in `.rdata` that do not
    /// overlap any PE DataDirectory or `.reloc` entry and are not DLL/CRT import names.
    pub fn collect_safe_rdata_strings(&self, sec: &SectionInfo, relocs: &[u32], max_count: usize) -> Vec<(u32, u16)> {
        let sec_start = sec.virtual_address;
        let sec_len = sec.virtual_size.min(sec.size_of_raw_data) as usize;
        let raw_start = sec.pointer_to_raw_data as usize;
        if sec_len < 8 || raw_start + sec_len > self.data.len() {
            return Vec::new();
        }

        let slot_sz = if self.is_64bit { 8u32 } else { 4u32 };
        let mut blocked: Vec<(u32, u32)> = Vec::new();
        for &dir_idx in &[
            DIR_EXPORT,
            DIR_IMPORT,
            DIR_TLS,
            DIR_LOAD_CONFIG,
            DIR_IAT,
            DIR_DELAY_IMPORT,
        ] {
            if let Some(d) = self.data_directories.get(dir_idx) {
                if d.virtual_address != 0 && d.size != 0 {
                    blocked.push((d.virtual_address, d.virtual_address.saturating_add(d.size)));
                }
            }
        }
        for &r in relocs {
            blocked.push((r, r + slot_sz));
        }

        // Block all Import Lookup Tables (ILT) and IMAGE_IMPORT_BY_NAME strings
        if let Some(imp) = self.data_directories.get(DIR_IMPORT) {
            if imp.virtual_address != 0 {
                if let Some(mut off) = self.rva_to_offset(imp.virtual_address) {
                    while off + 20 <= self.data.len() {
                        let oft = read_u32(&self.data, off).unwrap_or(0);
                        let name_rva = read_u32(&self.data, off + 12).unwrap_or(0);
                        let ft = read_u32(&self.data, off + 16).unwrap_or(0);
                        if oft == 0 && name_rva == 0 && ft == 0 {
                            break;
                        }
                        if name_rva != 0 {
                            if let Some(no) = self.rva_to_offset(name_rva) {
                                let nlen = read_cstr(&self.data, no).len() as u32 + 1;
                                blocked.push((name_rva, name_rva + nlen));
                            }
                        }
                        let ilt_rva = if oft != 0 { oft } else { ft };
                        if let Some(mut ioff) = self.rva_to_offset(ilt_rva) {
                            let step = if self.is_64bit { 8 } else { 4 };
                            while ioff + step <= self.data.len() {
                                let val = if self.is_64bit {
                                    read_u64(&self.data, ioff).unwrap_or(0)
                                } else {
                                    read_u32(&self.data, ioff).unwrap_or(0) as u64
                                };
                                blocked.push((ilt_rva + (ioff - self.rva_to_offset(ilt_rva).unwrap_or(ioff)) as u32, ilt_rva + (ioff - self.rva_to_offset(ilt_rva).unwrap_or(ioff)) as u32 + step as u32));
                                if val == 0 {
                                    break;
                                }
                                let ord_flag = if self.is_64bit { 1u64 << 63 } else { 1u64 << 31 };
                                if (val & ord_flag) == 0 {
                                    let ibn_rva = (val & 0x7FFF_FFFF) as u32;
                                    if let Some(bo) = self.rva_to_offset(ibn_rva) {
                                        let blen = 2 + read_cstr(&self.data, bo + 2).len() as u32 + 1;
                                        blocked.push((ibn_rva, ibn_rva + blen));
                                    }
                                }
                                ioff += step;
                            }
                        }
                        off += 20;
                    }
                }
            }
        }

        let is_blocked = |rva: u32, len: u32| -> bool {
            let end = rva + len;
            blocked.iter().any(|&(bs, be)| rva < be && end > bs)
        };

        let slice = &self.data[raw_start..raw_start + sec_len];
        let mut out = Vec::new();
        let mut i = 0usize;
        while i < slice.len() && out.len() < max_count {
            if slice[i].is_ascii_graphic() || slice[i] == b' ' {
                let start = i;
                while i < slice.len() && (slice[i].is_ascii_graphic() || slice[i] == b' ') {
                    i += 1;
                }
                let run_len = i - start;
                if run_len >= 8 && run_len <= u16::MAX as usize {
                    let s = std::str::from_utf8(&slice[start..i]).unwrap_or("");
                    let lower = s.to_ascii_lowercase();
                    let is_sys = lower.contains(".dll")
                        || lower.contains("api-ms-")
                        || lower.contains("vcruntime")
                        || lower.contains("kernel32")
                        || lower.contains("ntdll")
                        || lower.contains("ucrtbase")
                        || lower.contains("msvcrt");
                    let rva = sec_start + start as u32;
                    if !is_sys && !is_blocked(rva, run_len as u32) {
                        out.push((rva, run_len as u16));
                    }
                }
            } else {
                i += 1;
            }
        }
        out
    }

    /// Finds the largest contiguous interval in a data section (e.g. `.rdata`)
    /// that does not overlap any critical PE DataDirectory (Import, IAT, Export, TLS, LoadConfig, DelayImport)
    /// and does not overlap any `.reloc` fixup slots.
    pub fn find_safe_data_range(&self, sec: &SectionInfo, relocs: &[u32]) -> (u32, u32) {
        let sec_start = sec.virtual_address;
        let sec_end = sec_start + sec.virtual_size.min(sec.size_of_raw_data);
        if sec_end <= sec_start {
            return (sec_start, 0);
        }

        let slot_sz = if self.is_64bit { 8u32 } else { 4u32 };
        let mut blocked: Vec<(u32, u32)> = Vec::new();

        for &dir_idx in &[
            DIR_EXPORT,
            DIR_IMPORT,
            DIR_TLS,
            DIR_LOAD_CONFIG,
            DIR_IAT,
            DIR_DELAY_IMPORT,
        ] {
            if let Some(d) = self.data_directories.get(dir_idx) {
                if d.virtual_address != 0 && d.size != 0 {
                    let s = d.virtual_address;
                    let e = s.saturating_add(d.size);
                    if e > sec_start && s < sec_end {
                        blocked.push((s.max(sec_start), e.min(sec_end)));
                    }
                }
            }
        }

        // Also block Import Lookup / Name Table / HintName strings referenced by Import Descriptors
        if let Some(imp) = self.data_directories.get(DIR_IMPORT) {
            if imp.virtual_address != 0 {
                if let Some(mut off) = self.rva_to_offset(imp.virtual_address) {
                    while off + 20 <= self.data.len() {
                        let oft = read_u32(&self.data, off).unwrap_or(0);
                        let name_rva = read_u32(&self.data, off + 12).unwrap_or(0);
                        let ft = read_u32(&self.data, off + 16).unwrap_or(0);
                        if oft == 0 && name_rva == 0 && ft == 0 {
                            break;
                        }
                        if name_rva >= sec_start && name_rva < sec_end {
                            blocked.push((name_rva, (name_rva + 64).min(sec_end)));
                        }
                        if oft >= sec_start && oft < sec_end {
                            blocked.push((oft, (oft + 256).min(sec_end)));
                        }
                        off += 20;
                    }
                }
            }
        }

        for &r in relocs {
            if r >= sec_start && r < sec_end {
                blocked.push((r, (r + slot_sz).min(sec_end)));
            }
        }

        blocked.sort_unstable();
        let mut best = (sec_start, 0u32);
        let mut cur = sec_start;
        for (bs, be) in blocked {
            if bs > cur {
                let len = bs - cur;
                if len > best.1 {
                    best = (cur, len);
                }
            }
            if be > cur {
                cur = be;
            }
        }
        if sec_end > cur {
            let len = sec_end - cur;
            if len > best.1 {
                best = (cur, len);
            }
        }
        best
    }

    pub fn set_data_directory(&mut self, index: usize, rva: u32, size: u32) -> Result<()> {
        if index >= self.data_directories.len() {
            bail!("Data directory index {index} out of bounds");
        }
        let opt_off = self.e_lfanew + 4 + 20;
        let dir_off = if self.is_64bit {
            opt_off + 112
        } else {
            opt_off + 96
        };
        let off = dir_off + index * 8;
        self.data[off..off + 4].copy_from_slice(&rva.to_le_bytes());
        self.data[off + 4..off + 8].copy_from_slice(&size.to_le_bytes());
        self.data_directories[index].virtual_address = rva;
        self.data_directories[index].size = size;
        Ok(())
    }

    /// Reads raw bytes of existing DIR_BASERELOC so new reloc blocks can be appended.
    pub fn read_raw_relocs(&self) -> Vec<u8> {
        if let Some(d) = self.data_directories.get(DIR_BASERELOC) {
            if d.virtual_address != 0 && d.size != 0 {
                if let Some(off) = self.rva_to_offset(d.virtual_address) {
                    let end = (off + d.size as usize).min(self.data.len());
                    return self.data[off..end].to_vec();
                }
            }
        }
        Vec::new()
    }

    /// Encodes a list of 64-bit RVAs into PE IMAGE_BASE_RELOCATION blocks (IMAGE_REL_BASED_DIR64 = 10).
    pub fn encode_reloc_blocks_64(rvas: &[u32]) -> Vec<u8> {
        let mut by_page: std::collections::BTreeMap<u32, Vec<u16>> = std::collections::BTreeMap::new();
        for &rva in rvas {
            let page = rva & !0xFFF;
            let off = (rva & 0xFFF) as u16;
            by_page.entry(page).or_default().push((10u16 << 12) | off);
        }
        let mut out = Vec::new();
        for (page, mut entries) in by_page {
            if entries.len() % 2 != 0 {
                entries.push(0); // IMAGE_REL_BASED_ABSOLUTE padding for 4-byte alignment
            }
            let block_size = (8 + entries.len() * 2) as u32;
            out.extend_from_slice(&page.to_le_bytes());
            out.extend_from_slice(&block_size.to_le_bytes());
            for e in entries {
                out.extend_from_slice(&e.to_le_bytes());
            }
        }
        out
    }

    /// Replaces inter-function alignment padding (`>= 8` consecutive `0xCC` or `0x90` bytes)
    /// in the code section with fake x64 prologues & opaque traps to confuse IDA/Ghidra auto-analysis.
    pub fn mutate_code_padding(&mut self, sec_raw_start: usize, sec_raw_len: usize, seed: u64) -> usize {
        let end = (sec_raw_start + sec_raw_len).min(self.data.len());
        let mut s = seed ^ 0x9E37_79B9_7F4A_7C15;
        let fake_prologues: [&[u8]; 3] = [
            &[0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x31, 0xC0, 0xC9, 0xC3],
            &[0x48, 0x83, 0xEC, 0x28, 0x48, 0x8B, 0xC1, 0x48, 0x35, 0xAA, 0x55, 0x00, 0x00, 0xC3],
            &[0x53, 0x48, 0x83, 0xEC, 0x20, 0x48, 0x31, 0xDB, 0x5B, 0xC3],
        ];
        let mut count = 0usize;
        let mut i = sec_raw_start;
        while i + 8 <= end {
            let b = self.data[i];
            if b == 0xCC || b == 0x90 {
                let start = i;
                while i < end && self.data[i] == b {
                    i += 1;
                }
                let run = i - start;
                if run >= 14 {
                    s ^= s << 13;
                    s ^= s >> 7;
                    s ^= s << 17;
                    let pat = fake_prologues[(s as usize) % fake_prologues.len()];
                    let copy_len = pat.len().min(run);
                    self.data[start..start + copy_len].copy_from_slice(&pat[..copy_len]);
                    count += 1;
                }
            } else {
                i += 1;
            }
        }
        count
    }

    /// Zeroes IMAGE_IMPORT_BY_NAME Hint values and descriptor TimeDateStamp/ForwarderChain
    /// to hinder automated IAT reconstruction tools (Scylla/ImportREC) without affecting Windows loader.
    pub fn scramble_iat_hints(&mut self) {
        let Some(imp) = self.data_directories.get(DIR_IMPORT).cloned() else {
            return;
        };
        if imp.virtual_address == 0 {
            return;
        }
        let Some(mut off) = self.rva_to_offset(imp.virtual_address) else {
            return;
        };
        while off + 20 <= self.data.len() {
            let oft = read_u32(&self.data, off).unwrap_or(0);
            let name_rva = read_u32(&self.data, off + 12).unwrap_or(0);
            let ft = read_u32(&self.data, off + 16).unwrap_or(0);
            if oft == 0 && name_rva == 0 && ft == 0 {
                break;
            }
            // Zero TimeDateStamp (+4) and ForwarderChain (+8)
            self.data[off + 4..off + 12].copy_from_slice(&[0u8; 8]);
            let ilt_rva = if oft != 0 { oft } else { ft };
            if let Some(mut ioff) = self.rva_to_offset(ilt_rva) {
                let step = if self.is_64bit { 8 } else { 4 };
                let ord_flag = if self.is_64bit { 1u64 << 63 } else { 1u64 << 31 };
                while ioff + step <= self.data.len() {
                    let val = if self.is_64bit {
                        read_u64(&self.data, ioff).unwrap_or(0)
                    } else {
                        read_u32(&self.data, ioff).unwrap_or(0) as u64
                    };
                    if val == 0 {
                        break;
                    }
                    if (val & ord_flag) == 0 {
                        let ibn_rva = (val & 0x7FFF_FFFF) as u32;
                        if let Some(bo) = self.rva_to_offset(ibn_rva) {
                            if bo + 2 <= self.data.len() {
                                self.data[bo..bo + 2].copy_from_slice(&[0, 0]);
                            }
                        }
                    }
                    ioff += step;
                }
            }
            off += 20;
        }
    }

    /// Lists imported DLL names and their imported function names (for PE Inspector).
    pub fn list_imports(&self) -> Vec<(String, Vec<String>)> {
        let mut out = Vec::new();
        let Some(imp) = self.data_directories.get(DIR_IMPORT) else {
            return out;
        };
        if imp.virtual_address == 0 {
            return out;
        }
        let Some(mut off) = self.rva_to_offset(imp.virtual_address) else {
            return out;
        };
        while off + 20 <= self.data.len() {
            let oft = read_u32(&self.data, off).unwrap_or(0);
            let name_rva = read_u32(&self.data, off + 12).unwrap_or(0);
            let ft = read_u32(&self.data, off + 16).unwrap_or(0);
            if oft == 0 && name_rva == 0 && ft == 0 {
                break;
            }
            let dll_name = self
                .rva_to_offset(name_rva)
                .map(|o| read_cstr(&self.data, o))
                .unwrap_or_else(|| "unknown.dll".to_string());
            let mut funcs = Vec::new();
            let ilt_rva = if oft != 0 { oft } else { ft };
            if let Some(mut ioff) = self.rva_to_offset(ilt_rva) {
                let step = if self.is_64bit { 8 } else { 4 };
                let ord_flag = if self.is_64bit { 1u64 << 63 } else { 1u64 << 31 };
                while ioff + step <= self.data.len() && funcs.len() < 256 {
                    let val = if self.is_64bit {
                        read_u64(&self.data, ioff).unwrap_or(0)
                    } else {
                        read_u32(&self.data, ioff).unwrap_or(0) as u64
                    };
                    if val == 0 {
                        break;
                    }
                    if (val & ord_flag) != 0 {
                        funcs.push(format!("Ordinal #{}", val & 0xFFFF));
                    } else {
                        let ibn_rva = (val & 0x7FFF_FFFF) as u32;
                        if let Some(bo) = self.rva_to_offset(ibn_rva) {
                            let fname = read_cstr(&self.data, bo + 2);
                            if !fname.is_empty() {
                                funcs.push(fname);
                            }
                        }
                    }
                    ioff += step;
                }
            }
            out.push((dll_name, funcs));
            off += 20;
        }
        out
    }

    pub fn update_checksum(&mut self) {
        let opt_off = self.e_lfanew + 4 + 20;
        let csum_off = opt_off + 64;
        if csum_off + 4 > self.data.len() {
            return;
        }
        self.data[csum_off..csum_off + 4].copy_from_slice(&[0, 0, 0, 0]);
        let mut sum: u64 = 0;
        let mut i = 0;
        while i + 1 < self.data.len() {
            let word = u16::from_le_bytes([self.data[i], self.data[i + 1]]) as u64;
            sum += word;
            sum = (sum & 0xFFFF) + (sum >> 16);
            i += 2;
        }
        if i < self.data.len() {
            sum += self.data[i] as u64;
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        sum = (sum & 0xFFFF) + (sum >> 16);
        let checksum = (sum as u32).wrapping_add(self.data.len() as u32);
        self.data[csum_off..csum_off + 4].copy_from_slice(&checksum.to_le_bytes());
    }

    fn section_table_offset(&self) -> Result<usize> {
        let coff_off = self.e_lfanew + 4;
        let size_of_opt = read_u16(&self.data, coff_off + 16)? as usize;
        Ok(coff_off + 20 + size_of_opt)
    }

    fn ensure_coff_string_table(&mut self) -> usize {
        let coff_off = self.e_lfanew + 4;
        let ptr_sym = read_u32(&self.data, coff_off + 8).unwrap_or(0);
        let num_sym = read_u32(&self.data, coff_off + 12).unwrap_or(0);
        if ptr_sym != 0 {
            let off = ptr_sym as usize + (num_sym as usize) * 18;
            if off + 4 <= self.data.len() {
                return off;
            }
        }
        let off = self.data.len();
        self.data[coff_off + 8..coff_off + 12].copy_from_slice(&(off as u32).to_le_bytes());
        self.data[coff_off + 12..coff_off + 16].copy_from_slice(&0u32.to_le_bytes());
        self.data.extend_from_slice(&4u32.to_le_bytes());
        off
    }
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut ent = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            ent -= p * p.log2();
        }
    }
    ent
}

pub fn align_up(val: u32, align: u32) -> u32 {
    if align == 0 {
        return val;
    }
    (val + align - 1) & !(align - 1)
}

fn decode_section_name(raw: &[u8; 8], data: &[u8], str_table_off: Option<usize>) -> String {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(8);
    let s = String::from_utf8_lossy(&raw[..end]).to_string();
    if let (Some(rest), Some(tbl)) = (s.strip_prefix('/'), str_table_off) {
        if let Ok(rel) = rest.parse::<usize>() {
            let off = tbl + rel;
            if off < data.len() {
                let resolved = read_cstr(data, off);
                if !resolved.is_empty() {
                    return resolved;
                }
            }
        }
    }
    s
}

fn read_u16(data: &[u8], off: usize) -> Result<u16> {
    let b: [u8; 2] = data
        .get(off..off + 2)
        .context("Unexpected EOF reading u16")?
        .try_into()?;
    Ok(u16::from_le_bytes(b))
}

fn read_u32(data: &[u8], off: usize) -> Result<u32> {
    let b: [u8; 4] = data
        .get(off..off + 4)
        .context("Unexpected EOF reading u32")?
        .try_into()?;
    Ok(u32::from_le_bytes(b))
}

fn read_u64(data: &[u8], off: usize) -> Result<u64> {
    let b: [u8; 8] = data
        .get(off..off + 8)
        .context("Unexpected EOF reading u64")?
        .try_into()?;
    Ok(u64::from_le_bytes(b))
}

fn read_cstr(data: &[u8], off: usize) -> String {
    let slice = &data[off..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).to_string()
}
