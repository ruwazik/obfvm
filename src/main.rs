#![windows_subsystem = "windows"]

use std::path::PathBuf;

use eframe::egui;
use obfvm::keygen::{generate_license, verify_license, KeyConfig};
use obfvm::pe::PeFile;
use obfvm::protector::{protect_pe, ProtectOptions, ProtectReport};
use rand::Rng;

#[derive(PartialEq, Eq)]
enum Tab {
    Overview,
    Sections,
    Functions,
    Imports,
    KeySystem,
}

struct ObfVmApp {
    tab: Tab,
    input_path: Option<PathBuf>,
    pe: Option<PeFile>,
    opts: ProtectOptions,
    func_filter: String,
    imports_cache: Vec<(String, Vec<String>)>,
    report: Option<ProtectReport>,
    status_msg: String,
    status_is_err: bool,
    fake_mb: u64,
    fake_kb: u64,
    // Key System tab state
    demo_key_cfg: KeyConfig,
    lic_features: u16,
    lic_expiry_days: u16,
    generated_license: String,
    verify_input: String,
    verify_result: String,
}

impl Default for ObfVmApp {
    fn default() -> Self {
        let opts = ProtectOptions::default();
        let demo_key_cfg = KeyConfig::new_random(opts.key_id);
        Self {
            tab: Tab::Overview,
            input_path: None,
            pe: None,
            opts,
            func_filter: String::new(),
            imports_cache: Vec::new(),
            report: None,
            status_msg: "Drop a .exe or .dll here, or click 'Open Binary'.".to_string(),
            status_is_err: false,
            fake_mb: 0,
            fake_kb: 0,
            demo_key_cfg,
            lic_features: 0x000F,
            lic_expiry_days: 365,
            generated_license: String::new(),
            verify_input: String::new(),
            verify_result: String::new(),
        }
    }
}

impl ObfVmApp {
    fn load_binary(&mut self, path: PathBuf) {
        match std::fs::read(&path) {
            Ok(bytes) => match PeFile::parse(bytes) {
                Ok(pe) => {
                    self.status_msg = format!(
                        "Loaded {} ({} sections, {} functions)",
                        path.file_name().unwrap_or_default().to_string_lossy(),
                        pe.sections.len(),
                        pe.functions.len()
                    );
                    self.status_is_err = false;
                    self.imports_cache = pe.list_imports();
                    self.input_path = Some(path);
                    self.pe = Some(pe);
                    self.report = None;
                }
                Err(e) => {
                    self.status_msg = format!("PE parse error: {e}");
                    self.status_is_err = true;
                }
            },
            Err(e) => {
                self.status_msg = format!("Failed to read file: {e}");
                self.status_is_err = true;
            }
        }
    }

    fn run_protect(&mut self) {
        let Some(pe) = self.pe.clone() else {
            self.status_msg = "No binary loaded.".to_string();
            self.status_is_err = true;
            return;
        };
        let Some(in_path) = self.input_path.as_ref() else {
            return;
        };

        let stem = in_path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let ext = in_path
            .extension()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let default_name = if ext.is_empty() {
            format!("{stem}_protected")
        } else {
            format!("{stem}_protected.{ext}")
        };
        let default_dir = in_path.parent().map(|p| p.to_path_buf());

        let mut dialog = rfd::FileDialog::new().set_file_name(&default_name);
        if let Some(dir) = default_dir {
            dialog = dialog.set_directory(dir);
        }
        let Some(out_path) = dialog.save_file() else {
            return;
        };

        self.opts.fake_size_kb = self.fake_mb.saturating_mul(1024).saturating_add(self.fake_kb);
        match protect_pe(pe, &self.opts) {
            Ok((protected_bytes, report)) => {
                if let Err(e) = std::fs::write(&out_path, &protected_bytes) {
                    self.status_msg = format!("Failed to write output: {e}");
                    self.status_is_err = true;
                    return;
                }
                self.status_msg = format!(
                    "Protected successfully -> {} ({:+.2}% size)",
                    out_path.file_name().unwrap_or_default().to_string_lossy(),
                    report.size_delta_percent
                );
                self.status_is_err = false;
                self.report = Some(report);
            }
            Err(e) => {
                self.status_msg = format!("Protection failed: {e}");
                self.status_is_err = true;
            }
        }
    }
}

impl eframe::App for ObfVmApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // Handle drag-and-drop files
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if let Some(path) = dropped.into_iter().next() {
            self.load_binary(path);
        }

        // Top Bar
        egui::TopBottomPanel::top("top_bar")
            .frame(egui::Frame::new().fill(egui::Color32::from_rgb(14, 16, 22)).inner_margin(12.0))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        egui::RichText::new("ObfVM")
                            .size(22.0)
                            .strong()
                            .color(egui::Color32::from_rgb(231, 126, 62)),
                    );
                    ui.label(
                        egui::RichText::new("Compact PE Protector & Virtualizer  •  by ruwa:>")
                            .size(13.0)
                            .color(egui::Color32::from_rgb(161, 168, 182)),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let can_protect = self.pe.is_some();
                        let protect_btn = egui::Button::new(
                            egui::RichText::new("Protect Binary")
                                .strong()
                                .color(egui::Color32::from_rgb(11, 13, 18)),
                        )
                        .fill(if can_protect {
                            egui::Color32::from_rgb(231, 126, 62)
                        } else {
                            egui::Color32::from_rgb(52, 56, 68)
                        });
                        if ui.add_enabled(can_protect, protect_btn).clicked() {
                            self.run_protect();
                        }

                        if ui.button("Open .exe / .dll").clicked() {
                            if let Some(path) = rfd::FileDialog::new()
                                .add_filter("PE Binaries", &["exe", "dll"])
                                .pick_file()
                            {
                                self.load_binary(path);
                            }
                        }
                    });
                });

                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    for (tab, label) in [
                        (Tab::Overview, "Overview & Config"),
                        (Tab::Sections, "Sections & Entropy"),
                        (Tab::Functions, "Functions"),
                        (Tab::Imports, "Imports"),
                        (Tab::KeySystem, "Key & License System"),
                    ] {
                        let selected = self.tab == tab;
                        let text = if selected {
                            egui::RichText::new(label)
                                .strong()
                                .color(egui::Color32::from_rgb(11, 13, 18))
                        } else {
                            egui::RichText::new(label)
                                .color(egui::Color32::from_rgb(180, 186, 198))
                        };
                        if ui.selectable_label(selected, text).clicked() {
                            self.tab = tab;
                        }
                    }
                });
            });

        // Bottom Status Bar
        egui::TopBottomPanel::bottom("status_bar")
            .frame(egui::Frame::new().fill(egui::Color32::from_rgb(11, 11, 16)).inner_margin(8.0))
            .show(ctx, |ui| {
                let color = if self.status_is_err {
                    egui::Color32::from_rgb(248, 113, 113)
                } else {
                    egui::Color32::from_rgb(161, 161, 170)
                };
                ui.label(egui::RichText::new(&self.status_msg).color(color).size(12.5));
            });

        // Main Body
        egui::CentralPanel::default()
            .frame(egui::Frame::new().fill(egui::Color32::from_rgb(10, 10, 15)).inner_margin(16.0))
            .show(ctx, |ui| match self.tab {
                Tab::Overview => self.ui_overview(ui),
                Tab::Sections => self.ui_sections(ui),
                Tab::Functions => self.ui_functions(ui),
                Tab::Imports => self.ui_imports(ui),
                Tab::KeySystem => self.ui_key_system(ui),
            });
    }
}

impl ObfVmApp {
    fn ui_overview(&mut self, ui: &mut egui::Ui) {
        egui::ScrollArea::vertical().show(ui, |ui| {
            // Quick Presets Bar
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Presets:").strong().color(egui::Color32::from_rgb(148, 163, 184)));
                if ui.button("Recommended").clicked() {
                    let cur_key = self.opts.prompt_key.clone();
                    self.opts = ProtectOptions::default();
                    self.opts.prompt_key = cur_key;
                }
                if ui.button("Max Stealth").clicked() {
                    self.opts.anti_debug = true;
                    self.opts.anti_hwbp = true;
                    self.opts.anti_attach = true;
                    self.opts.anti_emulation = true;
                    self.opts.anti_vm = true;
                    self.opts.anti_vm_timing = true;
                    self.opts.tls_callback = true;
                    self.opts.tamper_bound_key = true;
                    self.opts.wipe_stage1 = true;
                    self.opts.wipe_pe_header = true;
                    self.opts.mutate_stub = true;
                    self.opts.mutate_padding = true;
                    self.opts.obfuscate_iat = true;
                    self.opts.encrypt_rdata = true;
                    self.opts.strip_dos_rich = true;
                    self.opts.anti_dump = true;
                }
                if ui.button("Minimal Overhead").clicked() {
                    self.opts.virtualize_functions = false;
                    self.opts.inline_vm = false;
                    self.opts.tls_callback = false;
                    self.opts.encrypt_rdata = false;
                    self.opts.veh_paging = false;
                    self.opts.wipe_pe_header = false;
                    self.opts.hex_randomizer = false;
                    self.opts.require_key_prompt = false;
                }
                if ui.button("Copy CLI Command").clicked() {
                    let in_name = self
                        .input_path
                        .as_ref()
                        .and_then(|p| p.file_name())
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| "app.exe".to_string());
                    let mut cmd = format!(
                        "obfvm-cli.exe --input \"{in_name}\" --output \"{in_name}_protected.exe\" --code-section {} --key-id {}",
                        self.opts.code_section_name, self.opts.key_id
                    );
                    if self.opts.require_key_prompt {
                        cmd.push_str(&format!(" --key-prompt --prompt-key \"{}\"", self.opts.prompt_key));
                    }
                    if self.opts.veh_paging {
                        cmd.push_str(" --veh");
                    }
                    if self.opts.wipe_pe_header {
                        cmd.push_str(" --wipe-pe");
                    }
                    if self.opts.hex_randomizer {
                        cmd.push_str(" --hex-randomizer");
                    }
                    if self.opts.anti_vm_timing {
                        cmd.push_str(" --strict-vm");
                    }
                    if self.fake_mb > 0 {
                        cmd.push_str(&format!(" --fake-mb {}", self.fake_mb));
                    }
                    if self.fake_kb > 0 {
                        cmd.push_str(&format!(" --fake-kb {}", self.fake_kb));
                    }
                    ui.ctx().copy_text(cmd);
                    self.status_msg = "Copied CLI command to clipboard.".to_string();
                    self.status_is_err = false;
                }
            });
            ui.add_space(8.0);

            ui.columns(2, |cols| {
                // LEFT COLUMN: Binary Info + Sections/Pumper + Key Prompt
                cols[0].group(|ui| {
                    ui.heading("Target Binary");
                    ui.add_space(4.0);
                    if let Some(pe) = &self.pe {
                        let path_str = self
                            .input_path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_default();
                        ui.label(format!("Path: {path_str}"));
                        ui.label(format!(
                            "Type: {} ({})",
                            if pe.is_dll { "DLL" } else { "EXE" },
                            if pe.is_64bit { "PE32+ x64" } else { "PE32 x86" }
                        ));
                        ui.label(format!(
                            "Size: {} B ({:.1} KB)  |  OEP: 0x{:08X}",
                            pe.data.len(),
                            pe.data.len() as f64 / 1024.0,
                            pe.address_of_entry_point
                        ));
                        ui.label(format!(
                            "ImageBase: 0x{:X}  |  Sections: {}  |  Funcs: {}",
                            pe.image_base,
                            pe.sections.len(),
                            pe.functions.len()
                        ));
                    } else {
                        ui.label(
                            egui::RichText::new("Drag & drop an .exe or .dll file anywhere\nor click 'Open .exe / .dll' above.")
                                .color(egui::Color32::from_rgb(120, 135, 155)),
                        );
                    }
                });

                cols[0].add_space(8.0);
                cols[0].group(|ui| {
                    ui.heading("Sections & Size Pumper");
                    ui.add_space(4.0);
                    ui.horizontal(|ui| {
                        ui.label("Code Section:");
                        ui.add(egui::TextEdit::singleline(&mut self.opts.code_section_name).desired_width(100.0));
                    });
                    ui.horizontal(|ui| {
                        ui.label("Key ID (.key-...):");
                        let mut id_str = self.opts.key_id.to_string();
                        if ui.add(egui::TextEdit::singleline(&mut id_str).desired_width(90.0)).changed() {
                            if let Ok(v) = id_str.parse::<u32>() {
                                self.opts.key_id = v;
                            }
                        }
                        if ui.button("Randomize").clicked() {
                            self.opts.key_id = rand::thread_rng().gen_range(1_000_000..9_999_999);
                        }
                    });
                    ui.horizontal(|ui| {
                        ui.label("Fake Size:");
                        ui.add(egui::DragValue::new(&mut self.fake_mb).range(0..=2048).suffix(" MB"));
                        ui.add(egui::DragValue::new(&mut self.fake_kb).range(0..=1048576).suffix(" KB"));
                    });
                });

                cols[0].add_space(8.0);
                cols[0].group(|ui| {
                    ui.heading("CMD Key Prompt Gate");
                    ui.add_space(4.0);
                    if ui.checkbox(&mut self.opts.require_key_prompt, "Require Key in Stage-1 (Locks Stage-2 + .obfvm)").changed() {
                        if self.opts.require_key_prompt {
                            self.opts.dynamic_codegen = true;
                        }
                    }
                    if self.opts.require_key_prompt {
                        ui.checkbox(&mut self.opts.anti_pipe_oracle, "Anti-Pipe Oracle (Block stdin pipe brute-force)");
                        ui.horizontal(|ui| {
                            ui.label("Unlock Key:");
                            ui.add(egui::TextEdit::singleline(&mut self.opts.prompt_key).desired_width(160.0));
                            if ui.button("New").clicked() {
                                let mut rng = rand::thread_rng();
                                self.opts.prompt_key = format!(
                                    "OBFVM-{:04X}-{:04X}-{:04X}",
                                    rng.gen::<u16>(),
                                    rng.gen::<u16>(),
                                    rng.gen::<u16>()
                                );
                            }
                        });
                    }
                });

                // RIGHT COLUMN: Virtualization/Crypto + Anti-Debug/VM/Dump
                cols[1].group(|ui| {
                    ui.heading("Virtualization & Encryption");
                    ui.add_space(4.0);
                    ui.checkbox(&mut self.opts.virtualize_functions, "Compact ObfVM Virtualization (iced-x86 lifter)");
                    ui.checkbox(&mut self.opts.inline_vm, "Inline ObfVM Dispatcher (Execute VM bytecode live)");
                    ui.checkbox(&mut self.opts.dynamic_codegen, "2-Stage Cascaded Loader (Stage-1 -> Stage-2)");
                    ui.checkbox(&mut self.opts.encrypt_code, "64-bit Ciphertext-Chained .obfvm Encryption");
                    ui.checkbox(&mut self.opts.encrypt_rdata, "64-bit Stream Cipher for .rdata Strings");
                    ui.checkbox(&mut self.opts.mutate_padding, "Mutate Inter-Function Padding (Fake prologues)");
                    ui.checkbox(&mut self.opts.obfuscate_iat, "Scramble IAT Hints (Anti-Scylla)");
                });

                cols[1].add_space(8.0);
                cols[1].group(|ui| {
                    ui.heading("Anti-Debug, Anti-VM & Anti-Dump");
                    ui.add_space(4.0);
                    ui.checkbox(&mut self.opts.anti_debug, "Silent Anti-Debug (PEB + NtGlobalFlag + KdDebugger)");
                    ui.checkbox(&mut self.opts.anti_hwbp, "Hardware Breakpoint Check (DR0-DR3 NtGetContextThread)");
                    ui.checkbox(&mut self.opts.anti_attach, "Anti-Attach (NtSetInformationThread HideFromDebugger)");
                    ui.checkbox(&mut self.opts.anti_emulation, "RDTSC Anti-Emulation (Timing key poison)");
                    ui.checkbox(&mut self.opts.anti_vm, "Anti-VM (CPUID VMware/VBox/KVM/QEMU/Xen)");
                    ui.checkbox(&mut self.opts.anti_vm_timing, "Strict Anti-VM (RDTSC across CPUID VM-Exit)");
                    ui.checkbox(&mut self.opts.anti_sandbox, "Anti-Sandbox (PEB NumberOfProcessors >= 2)");
                    ui.checkbox(&mut self.opts.tls_callback, "TLS Callback (Runs BEFORE EntryPoint)");
                    ui.checkbox(&mut self.opts.veh_paging, "VEH On-Demand 4KB Page Decryption");
                    ui.checkbox(&mut self.opts.hex_randomizer, "Hex Randomizer (Self-morph .exe on every launch)");
                    ui.checkbox(&mut self.opts.tamper_bound_key, "Tamper-Bound Key (FNV-1a OBFK self-check)");
                    ui.checkbox(&mut self.opts.wipe_stage1, "Anti-Dump RAM Wipe (Zero Stage-1 & OBFK)");
                    ui.checkbox(&mut self.opts.wipe_pe_header, "Erase PE Header (MZ/PE) in RAM");
                    ui.checkbox(&mut self.opts.mutate_stub, "Polymorphic Anti-Disassembly (Fake CALL/JMP)");
                    ui.checkbox(&mut self.opts.strip_dos_rich, "Strip DOS Stub & Rich Header");
                    ui.checkbox(&mut self.opts.anti_dump, "Metadata Scrambling (Debug/Timestamp)");
                    ui.checkbox(&mut self.opts.strip_pdata, "Strip .pdata Exception Dir");
                });
            });

            ui.add_space(10.0);
            if let Some(rep) = &self.report {
                ui.group(|ui| {
                    ui.heading("Last Protection Report");
                    ui.add_space(4.0);
                    ui.label(format!(
                        "Arch: {}  |  Sections: .text -> {}  |  Added: {}",
                        rep.arch_label, rep.code_section_name, rep.key_section_name
                    ));
                    ui.label(format!(
                        "Binary Size: {} B -> {} B  ({:+} B / {:+.2}% overhead)",
                        rep.original_size, rep.protected_size, rep.size_delta_bytes, rep.size_delta_percent
                    ));
                    ui.label(format!(
                        "Encrypted Region: RVA 0x{:08X} ({} bytes) | Stub RVA: 0x{:08X} -> OEP: 0x{:08X}",
                        rep.encrypted_rva, rep.encrypted_len, rep.stub_rva, rep.oep_rva
                    ));
                    ui.label(format!(
                        "ObfVM Bytecode: {} funcs ({} inline-VM) | {} x64 B -> {} VM B ({}/{} instrs lifted)",
                        rep.virtualized_funcs,
                        rep.inline_vm_funcs,
                        rep.original_func_bytes,
                        rep.vm_bytecode_bytes,
                        rep.lifted_instructions,
                        rep.total_instructions
                    ));
                    ui.label(format!(
                        "Rolling Key: 0x{:016X}  |  CMD Key Prompt: {}",
                        rep.rolling_key,
                        if self.opts.require_key_prompt { "ON" } else { "OFF" }
                    ));
                });
            }
        });
    }

    fn ui_sections(&self, ui: &mut egui::Ui) {
        ui.heading("PE Sections");
        ui.label(format!(
            "Target layout after protection: '.text' -> '{}' + new '{}'",
            self.opts.code_section_name,
            format!(".key-{}", self.opts.key_id)
        ));
        ui.add_space(8.0);

        let Some(pe) = &self.pe else {
            ui.label("Load a binary to inspect its sections.");
            return;
        };

        egui::Grid::new("sections_grid")
            .striped(true)
            .spacing([16.0, 6.0])
            .show(ui, |ui| {
                ui.strong("Name");
                ui.strong("After Protect");
                ui.strong("VirtualAddr");
                ui.strong("VirtualSize");
                ui.strong("RawSize");
                ui.strong("Entropy");
                ui.strong("Flags");
                ui.end_row();

                for s in &pe.sections {
                    ui.monospace(&s.name);
                    if s.name == ".text" {
                        ui.colored_label(
                            egui::Color32::from_rgb(62, 166, 231),
                            &self.opts.code_section_name,
                        );
                    } else {
                        ui.label("unchanged");
                    }
                    ui.monospace(format!("0x{:08X}", s.virtual_address));
                    ui.monospace(format!("0x{:08X}", s.virtual_size));
                    ui.monospace(format!("0x{:08X}", s.size_of_raw_data));
                    let ent_color = if s.entropy >= 7.2 {
                        egui::Color32::from_rgb(231, 126, 62)
                    } else {
                        egui::Color32::from_rgb(161, 168, 182)
                    };
                    ui.colored_label(ent_color, format!("{:.2}", s.entropy));
                    ui.monospace(format!("0x{:08X}", s.characteristics));
                    ui.end_row();
                }

                // Preview appended .key-XXXXXXX section
                ui.colored_label(egui::Color32::from_rgb(62, 166, 231), "(new)");
                ui.colored_label(
                    egui::Color32::from_rgb(62, 166, 231),
                    format!(".key-{}", self.opts.key_id),
                );
                ui.label("auto-aligned");
                ui.label("~1.2 KB + VM");
                ui.label("1.5 KB+");
                ui.label("~7.60");
                ui.monospace("CODE | EXEC | RW");
                ui.end_row();
            });
    }

    fn ui_functions(&mut self, ui: &mut egui::Ui) {
        ui.heading("Discovered Functions (.pdata & Exports)");
        let Some(pe) = &mut self.pe else {
            ui.label("Load a binary to inspect functions.");
            return;
        };

        ui.horizontal(|ui| {
            ui.label("Filter:");
            ui.text_edit_singleline(&mut self.func_filter);
            if ui.button("Select All").clicked() {
                for f in &mut pe.functions {
                    f.selected = true;
                }
            }
            if ui.button("Select Exports Only").clicked() {
                for f in &mut pe.functions {
                    f.selected = f.is_export;
                }
            }
            if ui.button("Clear").clicked() {
                for f in &mut pe.functions {
                    f.selected = false;
                }
            }
        });
        ui.add_space(6.0);

        let filter_lower = self.func_filter.to_ascii_lowercase();
        egui::ScrollArea::vertical().show(ui, |ui| {
            egui::Grid::new("funcs_grid").striped(true).spacing([14.0, 4.0]).show(ui, |ui| {
                ui.strong("Protect");
                ui.strong("Name");
                ui.strong("Begin RVA");
                ui.strong("Size");
                ui.strong("Export");
                ui.end_row();

                for f in pe.functions.iter_mut().take(500) {
                    if !filter_lower.is_empty() && !f.name.to_lowercase().contains(&filter_lower) {
                        continue;
                    }
                    ui.checkbox(&mut f.selected, "");
                    ui.monospace(&f.name);
                    ui.monospace(format!("0x{:08X}", f.begin_rva));
                    ui.monospace(format!("{} B", f.size));
                    ui.label(if f.is_export { "Yes" } else { "-" });
                    ui.end_row();
                }
            });
        });
    }

    fn ui_imports(&self, ui: &mut egui::Ui) {
        ui.heading("Imported DLLs & APIs");
        if self.pe.is_none() {
            ui.label("Load a binary to inspect its import table.");
            return;
        }
        if self.imports_cache.is_empty() {
            ui.label("No imports found.");
            return;
        }
        egui::ScrollArea::vertical().show(ui, |ui| {
            for (dll, funcs) in &self.imports_cache {
                egui::CollapsingHeader::new(format!("{dll} ({} imports)", funcs.len()))
                    .default_open(false)
                    .show(ui, |ui| {
                        for f in funcs {
                            ui.monospace(f);
                        }
                    });
            }
        });
    }

    fn ui_key_system(&mut self, ui: &mut egui::Ui) {
        ui.heading("ObfVM Dynamic Key & License System");
        ui.add_space(6.0);

        ui.group(|ui| {
            ui.label(format!(
                "Active Key Section: .key-{}  |  Rolling Key: 0x{:016X}",
                self.demo_key_cfg.key_id, self.demo_key_cfg.rolling_key
            ));
            if ui.button("Regenerate Master Seed").clicked() {
                self.demo_key_cfg = KeyConfig::new_random(self.opts.key_id);
            }
        });

        ui.add_space(10.0);
        ui.columns(2, |cols| {
            cols[0].group(|ui| {
                ui.heading("Generate License Key");
                ui.horizontal(|ui| {
                    ui.label("Features (u16):");
                    ui.add(egui::DragValue::new(&mut self.lic_features));
                });
                ui.horizontal(|ui| {
                    ui.label("Expiry (days, 0=never):");
                    ui.add(egui::DragValue::new(&mut self.lic_expiry_days));
                });
                if ui.button("Generate Key").clicked() {
                    self.generated_license = generate_license(
                        &self.demo_key_cfg.master_seed,
                        self.demo_key_cfg.key_id,
                        self.lic_features,
                        self.lic_expiry_days,
                    );
                    self.verify_input = self.generated_license.clone();
                }
                if !self.generated_license.is_empty() {
                    ui.add_space(4.0);
                    ui.monospace(&self.generated_license);
                }
            });

            cols[1].group(|ui| {
                ui.heading("Verify License Key");
                ui.add(egui::TextEdit::singleline(&mut self.verify_input).desired_width(260.0));
                if ui.button("Verify").clicked() {
                    match verify_license(
                        &self.verify_input,
                        &self.demo_key_cfg.master_seed,
                        self.demo_key_cfg.key_id,
                    ) {
                        Ok(info) => {
                            self.verify_result = format!(
                                "VALID: key_id={}, features=0x{:04X}, expiry={}d, sig=0x{:08X}",
                                info.key_id, info.features, info.expiry_days, info.signature
                            );
                        }
                        Err(e) => {
                            self.verify_result = format!("INVALID: {e}");
                        }
                    }
                }
                if !self.verify_result.is_empty() {
                    ui.add_space(4.0);
                    ui.label(&self.verify_result);
                }
            });
        });
    }
}

fn main() -> eframe::Result<()> {
    let icon = eframe::icon_data::from_png_bytes(include_bytes!("../assets/obfvm_256.png"))
        .unwrap_or_default();
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([960.0, 640.0])
            .with_title("ObfVM — Compact PE Protector & Virtualizer (by ruwa:>)")
            .with_icon(std::sync::Arc::new(icon)),
        ..Default::default()
    };

    eframe::run_native(
        "ObfVM",
        options,
        Box::new(|cc| {
            let mut visuals = egui::Visuals::dark();
            visuals.window_fill = egui::Color32::from_rgb(11, 13, 18);
            visuals.panel_fill = egui::Color32::from_rgb(14, 16, 22);
            visuals.selection.bg_fill = egui::Color32::from_rgb(62, 166, 231);
            visuals.selection.stroke = egui::Stroke::new(1.0, egui::Color32::from_rgb(11, 13, 18));
            cc.egui_ctx.set_visuals(visuals);
            Ok(Box::new(ObfVmApp::default()))
        }),
    )
}
