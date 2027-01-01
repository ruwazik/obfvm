use anyhow::{Context, Result};

use crate::keygen::{encrypt_stream_32_v2, encrypt_stream_v2, fnv1a_64, KeyConfig};
use crate::pe::{
    PeFile, DIR_BASERELOC, DIR_DELAY_IMPORT, DIR_EXCEPTION, DIR_IAT, DIR_IMPORT,
    DIR_LOAD_CONFIG, DIR_TLS, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_INITIALIZED_DATA,
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SCN_MEM_READ, IMAGE_SCN_MEM_WRITE,
};
use crate::vm::{
    build_x64_cascaded_stub, build_x64_tls_callback, build_x64_vm_dispatcher,
    build_x86_loader_stub, lift_to_obfvm, StubConfig,
};

#[derive(Debug, Clone)]
pub struct ProtectOptions {
    pub code_section_name: String,
    pub key_id: u32,
    pub anti_debug: bool,
    pub anti_hwbp: bool,
    pub anti_emulation: bool,
    pub anti_vm: bool,
    pub anti_vm_timing: bool,
    pub anti_sandbox: bool,
    pub anti_attach: bool,
    pub mutate_padding: bool,
    pub obfuscate_iat: bool,
    pub tamper_bound_key: bool,
    pub wipe_stage1: bool,
    pub wipe_pe_header: bool,
    pub veh_paging: bool,
    pub hex_randomizer: bool,
    pub tls_callback: bool,
    pub inline_vm: bool,
    pub dynamic_codegen: bool,
    pub encrypt_code: bool,
    pub encrypt_rdata: bool,
    pub virtualize_functions: bool,
    pub mutate_stub: bool,
    pub strip_dos_rich: bool,
    pub anti_dump: bool,
    pub strip_pdata: bool,
    pub require_key_prompt: bool,
    pub anti_pipe_oracle: bool,
    pub prompt_key: String,
    pub fake_size_kb: u64,
}

impl Default for ProtectOptions {
    fn default() -> Self {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        let random_key = format!(
            "OBFVM-{:04X}-{:04X}-{:04X}",
            rng.gen::<u16>(),
            rng.gen::<u16>(),
            rng.gen::<u16>()
        );
        Self {
            code_section_name: ".obfvm".to_string(),
            key_id: 3812389,
            anti_debug: true,
            anti_hwbp: true,
            anti_emulation: true,
            anti_vm: true,
            anti_vm_timing: false,
            anti_sandbox: true,
            anti_attach: true,
            mutate_padding: true,
            obfuscate_iat: true,
            tamper_bound_key: true,
            wipe_stage1: true,
            wipe_pe_header: false,
            veh_paging: false,
            hex_randomizer: false,
            tls_callback: true,
            inline_vm: true,
            dynamic_codegen: true,
            encrypt_code: true,
            encrypt_rdata: true,
            virtualize_functions: true,
            mutate_stub: true,
            strip_dos_rich: true,
            anti_dump: true,
            strip_pdata: false,
            require_key_prompt: false,
            anti_pipe_oracle: true,
            prompt_key: random_key,
            fake_size_kb: 0,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ProtectReport {
    pub original_size: usize,
    pub protected_size: usize,
    pub size_delta_bytes: isize,
    pub size_delta_percent: f64,
    pub arch_label: String,
    pub code_section_name: String,
    pub key_section_name: String,
    pub encrypted_rva: u32,
    pub encrypted_len: u32,
    pub stub_rva: u32,
    pub oep_rva: u32,
    pub virtualized_funcs: usize,
    pub inline_vm_funcs: usize,
    pub original_func_bytes: usize,
    pub vm_bytecode_bytes: usize,
    pub total_instructions: usize,
    pub lifted_instructions: usize,
    pub rolling_key: u64,
}

pub fn protect_pe(mut pe: PeFile, opts: &ProtectOptions) -> Result<(Vec<u8>, ProtectReport)> {
    let original_size = pe.data.len();
    let oep_rva = pe.address_of_entry_point;
    let bitness = if pe.is_64bit { 64 } else { 32 };

    // Optional header & metadata hardening
    if opts.strip_dos_rich {
        pe.strip_dos_rich_stub();
    }
    if opts.anti_dump {
        pe.scramble_metadata();
    }
    if opts.strip_pdata {
        pe.strip_exception_directory();
    }
    if opts.obfuscate_iat {
        pe.scramble_iat_hints();
    }

    // Locate the primary code section (prefer backed section containing OEP, then .text)
    let code_sec_idx = pe
        .sections
        .iter()
        .position(|s| {
            s.size_of_raw_data > 0
                && oep_rva >= s.virtual_address
                && oep_rva < s.virtual_address + s.virtual_size.max(s.size_of_raw_data)
        })
        .or_else(|| pe.sections.iter().position(|s| s.name == ".text" && s.size_of_raw_data > 0))
        .or_else(|| {
            pe.sections
                .iter()
                .position(|s| s.size_of_raw_data > 0 && (s.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0)
        })
        .or_else(|| pe.sections.iter().position(|s| s.name == ".text"))
        .context("No executable code section found in PE")?;

    // Rename .text -> .obfvm (or user-specified name)
    pe.rename_section(code_sec_idx, &opts.code_section_name)?;
    let code_sec = pe.sections[code_sec_idx].clone();

    // Ensure .obfvm is writable so Stage-1 stub can decrypt it in-place
    pe.set_section_characteristics(
        code_sec_idx,
        code_sec.characteristics | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
    )?;

    let mut key_cfg = KeyConfig::new_random(opts.key_id);
    key_cfg.anti_debug = opts.anti_debug;
    key_cfg.dynamic_codegen = opts.dynamic_codegen;
    key_cfg.anti_dump = opts.anti_dump;

    // Lift selected functions into compact ObfVM bytecode
    let mut vm_blob = Vec::new();
    let mut virtualized_funcs = 0usize;
    let mut original_func_bytes = 0usize;
    let mut vm_bytecode_bytes = 0usize;
    let mut total_instructions = 0usize;
    let mut lifted_instructions = 0usize;
    let mut inline_candidates: Vec<(u32, usize, Vec<u8>)> = Vec::new();

    if opts.virtualize_functions {
        for f in pe.functions.iter().filter(|f| f.selected) {
            if let Some(off) = pe.rva_to_offset(f.begin_rva) {
                let len = (f.size as usize).min(pe.data.len().saturating_sub(off));
                if len > 0 {
                    let slice = &pe.data[off..off + len];
                    if let Ok(lifted) =
                        lift_to_obfvm(slice, pe.image_base + f.begin_rva as u64, bitness, &key_cfg.opcode_map)
                    {
                        virtualized_funcs += 1;
                        original_func_bytes += lifted.original_size;
                        vm_bytecode_bytes += lifted.bytecode.len();
                        total_instructions += lifted.instruction_count;
                        lifted_instructions += lifted.lifted_count;

                        if pe.is_64bit
                            && opts.inline_vm
                            && len >= 12
                            && lifted.escaped_count == 0
                            && is_inline_vm_safe(&lifted.bytecode, &key_cfg.opcode_map)
                        {
                            inline_candidates.push((f.begin_rva, off, lifted.bytecode.clone()));
                        }

                        vm_blob.extend_from_slice(&f.begin_rva.to_le_bytes());
                        vm_blob.extend_from_slice(&(lifted.bytecode.len() as u32).to_le_bytes());
                        vm_blob.extend_from_slice(&lifted.bytecode);
                    }
                }
            }
        }
    }

    // Determine safe encryption range in .obfvm (avoiding .reloc fixups and loader-read DataDirectories)
    let sec_start = code_sec.virtual_address;
    let sec_raw_limit = code_sec.virtual_size.min(code_sec.size_of_raw_data);
    let sec_end = sec_start + sec_raw_limit;
    let reloc_rvas = collect_relocs_in_range(&pe, sec_start, sec_end);
    let slot_size = if pe.is_64bit { 8u32 } else { 4u32 };

    let mut excluded: Vec<(u32, u32)> = reloc_rvas
        .iter()
        .map(|&r| (r, (r + slot_size).min(sec_end)))
        .collect();
    for dir_idx in [
        DIR_IMPORT,
        2usize, // IMAGE_DIRECTORY_ENTRY_RESOURCE
        DIR_EXCEPTION,
        DIR_TLS,
        DIR_LOAD_CONFIG,
        DIR_IAT,
        DIR_DELAY_IMPORT,
        14usize, // IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR
    ] {
        if let Some(dd) = pe.data_directories.get(dir_idx) {
            if dd.virtual_address != 0 && dd.size != 0 {
                let d_start = dd.virtual_address;
                let d_end = dd.virtual_address.saturating_add(dd.size);
                if d_end > sec_start && d_start < sec_end {
                    excluded.push((d_start.max(sec_start), d_end.min(sec_end)));
                }
            }
        }
    }
    excluded.sort_unstable();

    let (enc_rva, safe_enc_len) = if opts.encrypt_code && opts.dynamic_codegen && sec_raw_limit > 0 {
        if excluded.is_empty() {
            (sec_start, sec_raw_limit)
        } else {
            // Find the largest contiguous excluded-free interval containing OEP (or first such interval)
            let mut best = (sec_start, 0u32);
            let mut cur_start = sec_start;
            for (ex_start, ex_end) in excluded {
                if ex_start > cur_start {
                    let len = ex_start - cur_start;
                    let contains_oep = oep_rva >= cur_start && oep_rva < ex_start;
                    let best_contains = oep_rva >= best.0 && oep_rva < best.0 + best.1;
                    if (contains_oep && !best_contains) || (contains_oep == best_contains && len > best.1) {
                        best = (cur_start, len);
                    }
                }
                if ex_end > cur_start {
                    cur_start = ex_end.min(sec_end);
                }
            }
            if sec_end > cur_start {
                let len = sec_end - cur_start;
                let contains_oep = oep_rva >= cur_start && oep_rva < sec_end;
                let best_contains = oep_rva >= best.0 && oep_rva < best.0 + best.1;
                if (contains_oep && !best_contains) || (contains_oep == best_contains && len > best.1) {
                    best = (cur_start, len);
                }
            }
            best
        }
    } else {
        (sec_start, 0)
    };

    // (Code encryption happens after Inline VM trampolines are patched below)

    // Encrypt safe `.rdata` ASCII strings on x64 using 64-bit stream cipher
    let rdata_strings = if pe.is_64bit && opts.encrypt_rdata && opts.dynamic_codegen {
        if let Some(rdata_idx) = pe.sections.iter().position(|s| s.name == ".rdata") {
            let rsec = pe.sections[rdata_idx].clone();
            let r_relocs = collect_relocs_in_range(
                &pe,
                rsec.virtual_address,
                rsec.virtual_address + rsec.virtual_size,
            );
            let strs = pe.collect_safe_rdata_strings(&rsec, &r_relocs, 512);
            if !strs.is_empty() {
                pe.set_section_characteristics(
                    rdata_idx,
                    rsec.characteristics | IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_READ,
                )?;
                for (idx, &(rva, len)) in strs.iter().enumerate() {
                    if let Some(off) = pe.rva_to_offset(rva) {
                        let end = off + len as usize;
                        if end <= pe.data.len() {
                            let str_key =
                                key_cfg.rolling_key ^ ((idx as u64) << 32) ^ (len as u64);
                            encrypt_stream_v2(
                                &mut pe.data[off..end],
                                str_key,
                                key_cfg.rolling_mul,
                            );
                        }
                    }
                }
            }
            strs
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    // Encrypt VM bytecode blob with the same rolling keystream
    if !vm_blob.is_empty() {
        encrypt_stream_v2(&mut vm_blob, key_cfg.rolling_key, key_cfg.rolling_mul);
    }

    // Pre-calculate where `.key-XXXXXXX` will be placed (VirtualAddress)
    let last_sec = pe.sections.last().context("Missing sections")?.clone();
    let key_sec_rva = crate::pe::align_up(
        last_sec.virtual_address + last_sec.virtual_size.max(last_sec.size_of_raw_data),
        pe.section_alignment,
    );

    let use_dynamic = opts.dynamic_codegen || opts.require_key_prompt;
    let use_key_prompt = opts.require_key_prompt;
    let prompt_key_mask = if use_key_prompt {
        if pe.is_64bit {
            fnv1a_64(opts.prompt_key.trim().as_bytes())
        } else {
            let mut h: u32 = 0x811C_9DC5;
            for &b in opts.prompt_key.trim().as_bytes() {
                h ^= b as u32;
                h = h.wrapping_mul(0x0100_0193);
            }
            h as u64
        }
    } else {
        0
    };

    let mut post_stub_data = Vec::new();
    let mut inline_vm_funcs = 0usize;

    // Build placeholder stub first to know exact `stub_len`
    let dummy_stub = if pe.is_64bit && use_dynamic && oep_rva != 0 {
        build_x64_cascaded_stub(&StubConfig {
            stub_rva: key_sec_rva + 124,
            key_hdr_rva: key_sec_rva,
            target_rva: enc_rva,
            target_len: safe_enc_len,
            rdata_strings: rdata_strings.clone(),
            rdata_xor_key: 0,
            oep_rva,
            anti_debug: opts.anti_debug,
            anti_hwbp: opts.anti_hwbp,
            anti_emulation: opts.anti_emulation,
            anti_vm: opts.anti_vm,
            anti_vm_timing: opts.anti_vm_timing,
            anti_sandbox: opts.anti_sandbox,
            anti_attach: opts.anti_attach,
            tamper_bound_key: opts.tamper_bound_key,
            mutate_stub: opts.mutate_stub,
            wipe_stage1: opts.wipe_stage1,
            wipe_pe_header: opts.wipe_pe_header,
            veh_paging: opts.veh_paging,
            hex_randomizer: opts.hex_randomizer,
            enc_file_off: 0,
            key_hdr_file_off: 0,
            key_prompt: use_key_prompt,
            anti_pipe_oracle: opts.anti_pipe_oracle,
            prompt_key_mask,
            seed: key_cfg.rolling_key,
        })
    } else {
        Vec::new()
    };

    let post_stub_base_rva = key_sec_rva + 124 + dummy_stub.len() as u32;

    // 1. Inline ObfVM Dispatcher + Bytecode + Function Trampoline Patching (BEFORE `.obfvm` encryption!)
    if pe.is_64bit && !inline_candidates.is_empty() {
        let inv_map_rva = post_stub_base_rva + post_stub_data.len() as u32;
        let mut inv_map = [0xFFu8; 256];
        for (logical, &phys) in key_cfg.opcode_map.iter().enumerate() {
            inv_map[phys as usize] = logical as u8;
        }
        post_stub_data.extend_from_slice(&inv_map);

        let dispatcher_rva = post_stub_base_rva + post_stub_data.len() as u32;
        let dispatcher = build_x64_vm_dispatcher(dispatcher_rva, inv_map_rva);
        post_stub_data.extend_from_slice(&dispatcher);

        for (func_rva, func_off, bc) in &inline_candidates {
            let bc_rva = post_stub_base_rva + post_stub_data.len() as u32;
            post_stub_data.extend_from_slice(bc);

            // Patch original function prologue with 12-byte trampoline:
            //   lea r10, [rip + disp_to_bc]  (7 bytes)
            //   jmp dispatcher_rva           (5 bytes)
            let mut tramp = [0u8; 12];
            tramp[0..3].copy_from_slice(&[0x4C, 0x8D, 0x15]);
            let d_bc = (bc_rva as i64 - (*func_rva as i64 + 7)) as i32;
            tramp[3..7].copy_from_slice(&d_bc.to_le_bytes());
            tramp[7] = 0xE9;
            let d_vm = (dispatcher_rva as i64 - (*func_rva as i64 + 12)) as i32;
            tramp[8..12].copy_from_slice(&d_vm.to_le_bytes());

            if *func_off + 12 <= pe.data.len() {
                pe.data[*func_off..*func_off + 12].copy_from_slice(&tramp);
                inline_vm_funcs += 1;
            }
        }
    }

    // Mutate inter-function alignment padding (`0xCC`/`0x90`) before encrypting `.obfvm`
    if pe.is_64bit && opts.mutate_padding && safe_enc_len > 0 {
        let delta = (enc_rva - sec_start) as usize;
        let raw_start = code_sec.pointer_to_raw_data as usize + delta;
        pe.mutate_code_padding(raw_start, safe_enc_len as usize, key_cfg.rolling_key);
    }

    // 2. Encrypt `.obfvm` (full stream or 4-KB page-by-page for VEH paging)
    if safe_enc_len > 0 {
        let delta = (enc_rva - sec_start) as usize;
        let raw_start = code_sec.pointer_to_raw_data as usize + delta;
        let raw_end = raw_start + safe_enc_len as usize;
        if raw_end <= pe.data.len() {
            if pe.is_64bit {
                if opts.veh_paging {
                    for (page_idx, chunk) in pe.data[raw_start..raw_end].chunks_mut(0x1000).enumerate() {
                        let page_key = key_cfg.rolling_key ^ ((page_idx as u64) << 32);
                        encrypt_stream_v2(chunk, page_key, key_cfg.rolling_mul);
                    }
                } else {
                    encrypt_stream_v2(
                        &mut pe.data[raw_start..raw_end],
                        key_cfg.rolling_key,
                        key_cfg.rolling_mul,
                    );
                }
            } else {
                encrypt_stream_32_v2(
                    &mut pe.data[raw_start..raw_end],
                    key_cfg.rolling_key as u32,
                    key_cfg.rolling_mul as u32,
                );
            }
        }
    }

    // 3. Optional TLS Callback (runs BEFORE AddressOfEntryPoint)
    if pe.is_64bit && !pe.is_dll && opts.tls_callback && use_dynamic {
        while post_stub_data.len() % 8 != 0 {
            post_stub_data.push(0);
        }
        let tls_cb_rva = post_stub_base_rva + post_stub_data.len() as u32;
        let tls_cb = build_x64_tls_callback(opts.anti_debug, opts.anti_vm, opts.anti_attach);
        post_stub_data.extend_from_slice(&tls_cb);

        while post_stub_data.len() % 8 != 0 {
            post_stub_data.push(0);
        }
        let tls_index_rva = post_stub_base_rva + post_stub_data.len() as u32;
        post_stub_data.extend_from_slice(&0u64.to_le_bytes());

        let callbacks_rva = post_stub_base_rva + post_stub_data.len() as u32;
        let mut reloc_rvas_to_add = vec![callbacks_rva];
        post_stub_data.extend_from_slice(&(pe.image_base + tls_cb_rva as u64).to_le_bytes());

        let mut raw_start_va = 0u64;
        let mut raw_end_va = 0u64;
        let mut idx_va = pe.image_base + tls_index_rva as u64;
        let mut zero_fill = 0u32;
        let mut tls_chars = 0u32;
        if let Some(existing_tls) = pe.data_directories.get(DIR_TLS).cloned() {
            if existing_tls.virtual_address != 0 {
                if let Some(toff) = pe.rva_to_offset(existing_tls.virtual_address) {
                    if toff + 40 <= pe.data.len() {
                        raw_start_va = u64::from_le_bytes(pe.data[toff..toff + 8].try_into().unwrap());
                        raw_end_va = u64::from_le_bytes(pe.data[toff + 8..toff + 16].try_into().unwrap());
                        let old_idx_va = u64::from_le_bytes(pe.data[toff + 16..toff + 24].try_into().unwrap());
                        if old_idx_va != 0 {
                            idx_va = old_idx_va;
                        }
                        let old_cb_va = u64::from_le_bytes(pe.data[toff + 24..toff + 32].try_into().unwrap());
                        zero_fill = u32::from_le_bytes(pe.data[toff + 32..toff + 36].try_into().unwrap());
                        tls_chars = u32::from_le_bytes(pe.data[toff + 36..toff + 40].try_into().unwrap());
                        if old_cb_va >= pe.image_base {
                            let old_cb_rva = (old_cb_va - pe.image_base) as u32;
                            if let Some(mut coff) = pe.rva_to_offset(old_cb_rva) {
                                while coff + 8 <= pe.data.len() {
                                    let fn_va = u64::from_le_bytes(pe.data[coff..coff + 8].try_into().unwrap());
                                    if fn_va == 0 {
                                        break;
                                    }
                                    let slot_rva = post_stub_base_rva + post_stub_data.len() as u32;
                                    reloc_rvas_to_add.push(slot_rva);
                                    post_stub_data.extend_from_slice(&fn_va.to_le_bytes());
                                    coff += 8;
                                }
                            }
                        }
                    }
                }
            }
        }
        post_stub_data.extend_from_slice(&0u64.to_le_bytes());

        let tls_dir_rva = post_stub_base_rva + post_stub_data.len() as u32;
        post_stub_data.extend_from_slice(&raw_start_va.to_le_bytes());
        post_stub_data.extend_from_slice(&raw_end_va.to_le_bytes());
        post_stub_data.extend_from_slice(&idx_va.to_le_bytes());
        post_stub_data.extend_from_slice(&(pe.image_base + callbacks_rva as u64).to_le_bytes());
        post_stub_data.extend_from_slice(&zero_fill.to_le_bytes());
        post_stub_data.extend_from_slice(&tls_chars.to_le_bytes());

        reloc_rvas_to_add.push(tls_dir_rva + 0x10);
        reloc_rvas_to_add.push(tls_dir_rva + 0x18);
        if raw_start_va != 0 {
            reloc_rvas_to_add.push(tls_dir_rva);
            reloc_rvas_to_add.push(tls_dir_rva + 0x08);
        }

        let mut all_relocs = pe.read_raw_relocs();
        let new_blocks = PeFile::encode_reloc_blocks_64(&reloc_rvas_to_add);
        let new_reloc_rva = post_stub_base_rva + post_stub_data.len() as u32;
        all_relocs.extend_from_slice(&new_blocks);
        let new_reloc_len = all_relocs.len() as u32;
        post_stub_data.extend_from_slice(&all_relocs);

        let _ = pe.set_data_directory(DIR_TLS, tls_dir_rva, 40);
        let _ = pe.set_data_directory(DIR_BASERELOC, new_reloc_rva, new_reloc_len);
    }

    let encrypted_slice = if safe_enc_len > 0 {
        let delta = (enc_rva - sec_start) as usize;
        let raw_start = code_sec.pointer_to_raw_data as usize + delta;
        &pe.data[raw_start..raw_start + safe_enc_len as usize]
    } else {
        &[]
    };
    let mut key_payload =
        key_cfg.serialize_section_v2(encrypted_slice, pe.is_64bit && opts.tamper_bound_key, prompt_key_mask);
    if pe.is_64bit && opts.hex_randomizer && !opts.veh_paging {
        KeyConfig::zero_morph_mask(&mut key_payload);
    }
    let stub_rva = key_sec_rva + key_payload.len() as u32;
    let enc_file_off = code_sec.pointer_to_raw_data + (enc_rva - sec_start);
    let pe_sections_end = pe
        .sections
        .iter()
        .map(|s| s.pointer_to_raw_data + s.size_of_raw_data)
        .max()
        .unwrap_or(pe.size_of_headers);
    let key_hdr_file_off = crate::pe::align_up(pe_sections_end, pe.file_alignment);

    if use_dynamic && oep_rva != 0 {
        let stub = if pe.is_64bit {
            build_x64_cascaded_stub(&StubConfig {
                stub_rva,
                key_hdr_rva: key_sec_rva,
                target_rva: enc_rva,
                target_len: safe_enc_len,
                rdata_strings,
                rdata_xor_key: 0,
                oep_rva,
                anti_debug: opts.anti_debug,
                anti_hwbp: opts.anti_hwbp,
                anti_emulation: opts.anti_emulation,
                anti_vm: opts.anti_vm,
                anti_vm_timing: opts.anti_vm_timing,
                anti_sandbox: opts.anti_sandbox,
                anti_attach: opts.anti_attach,
                tamper_bound_key: opts.tamper_bound_key,
                mutate_stub: opts.mutate_stub,
                wipe_stage1: opts.wipe_stage1,
                wipe_pe_header: opts.wipe_pe_header,
                veh_paging: opts.veh_paging,
                hex_randomizer: opts.hex_randomizer,
                enc_file_off,
                key_hdr_file_off,
                key_prompt: use_key_prompt,
                anti_pipe_oracle: opts.anti_pipe_oracle,
                prompt_key_mask,
                seed: key_cfg.rolling_key,
            })
        } else {
            build_x86_loader_stub(
                stub_rva,
                key_sec_rva,
                enc_rva,
                safe_enc_len,
                oep_rva,
                opts.anti_debug,
                opts.anti_vm,
                opts.mutate_stub,
                use_key_prompt,
            )
        };
        key_payload.extend_from_slice(&stub);
        pe.set_entry_point(stub_rva)?;
    }

    key_payload.extend_from_slice(&post_stub_data);

    if !vm_blob.is_empty() {
        key_payload.extend_from_slice(b"OBFV");
        key_payload.extend_from_slice(&(virtualized_funcs as u32).to_le_bytes());
        key_payload.extend_from_slice(&vm_blob);
    }

    let key_sec_name = key_cfg.section_name();
    pe.append_section(
        &key_sec_name,
        &key_payload,
        IMAGE_SCN_CNT_CODE
            | IMAGE_SCN_CNT_INITIALIZED_DATA
            | IMAGE_SCN_MEM_EXECUTE
            | IMAGE_SCN_MEM_READ
            | IMAGE_SCN_MEM_WRITE,
    )?;

    if opts.fake_size_kb > 0 {
        let pad_bytes = opts.fake_size_kb.saturating_mul(1024) as usize;
        let mut s = key_cfg.rolling_key ^ 0x517C_C1B7_2722_0A95;
        let start_len = pe.data.len();
        pe.data.resize(start_len + pad_bytes, 0);
        for chunk in pe.data[start_len..].chunks_mut(8) {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            let bytes = s.to_le_bytes();
            chunk.copy_from_slice(&bytes[..chunk.len()]);
        }
    }

    pe.update_checksum();

    let protected_size = pe.data.len();
    let size_delta_bytes = protected_size as isize - original_size as isize;
    let size_delta_percent = if original_size > 0 {
        (size_delta_bytes as f64 / original_size as f64) * 100.0
    } else {
        0.0
    };

    let report = ProtectReport {
        original_size,
        protected_size,
        size_delta_bytes,
        size_delta_percent,
        arch_label: if pe.is_64bit { "PE32+ (x64)".into() } else { "PE32 (x86)".into() },
        code_section_name: opts.code_section_name.clone(),
        key_section_name: key_sec_name,
        encrypted_rva: enc_rva,
        encrypted_len: safe_enc_len,
        stub_rva,
        oep_rva,
        virtualized_funcs,
        inline_vm_funcs,
        original_func_bytes,
        vm_bytecode_bytes,
        total_instructions,
        lifted_instructions,
        rolling_key: key_cfg.rolling_key,
    };

    Ok((pe.data, report))
}

fn collect_relocs_in_range(pe: &PeFile, start_rva: u32, end_rva: u32) -> Vec<u32> {
    let mut out = Vec::new();
    let Some(reloc_dir) = pe.data_directories.get(DIR_BASERELOC) else {
        return out;
    };
    if reloc_dir.virtual_address == 0 || reloc_dir.size < 8 {
        return out;
    }
    let Some(mut off) = pe.rva_to_offset(reloc_dir.virtual_address) else {
        return out;
    };
    let end_off = (off + reloc_dir.size as usize).min(pe.data.len());
    while off + 8 <= end_off {
        let page_rva = u32::from_le_bytes(pe.data[off..off + 4].try_into().unwrap());
        let block_size = u32::from_le_bytes(pe.data[off + 4..off + 8].try_into().unwrap()) as usize;
        if block_size < 8 || off + block_size > end_off {
            break;
        }
        let count = (block_size - 8) / 2;
        for i in 0..count {
            let entry = u16::from_le_bytes(pe.data[off + 8 + i * 2..off + 10 + i * 2].try_into().unwrap());
            let typ = entry >> 12;
            let rva = page_rva + (entry & 0x0FFF) as u32;
            if typ != 0 && rva >= start_rva && rva < end_rva {
                out.push(rva);
            }
        }
        off += block_size;
    }
    out.sort_unstable();
    out
}

fn is_inline_vm_safe(bytecode: &[u8], opcode_map: &[u8; 32]) -> bool {
    let mut inv = [0xFFu8; 256];
    for (logical, &phys) in opcode_map.iter().enumerate() {
        inv[phys as usize] = logical as u8;
    }
    let mut ip = 0usize;
    let mut has_ret = false;
    while ip < bytecode.len() {
        let op = inv[bytecode[ip] as usize];
        ip += 1;
        match op {
            0 => {} // Nop
            1 | 3 | 5 | 7 | 9 | 11 => {
                // RR ops
                if ip >= bytecode.len() {
                    return false;
                }
                ip += 1;
            }
            2 | 4 | 6 | 8 | 10 | 12 => {
                // RI ops
                if ip >= bytecode.len() {
                    return false;
                }
                let sz = bytecode[ip] & 0x03;
                ip += 1;
                let imm_len = match sz {
                    0 => 1,
                    1 => 4,
                    _ => 8,
                };
                if ip + imm_len > bytecode.len() {
                    return false;
                }
                ip += imm_len;
            }
            21 => {
                has_ret = true;
            }
            24 => break,
            _ => return false,
        }
    }
    has_ret
}
