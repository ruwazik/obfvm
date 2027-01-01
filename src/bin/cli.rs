use std::path::PathBuf;

use anyhow::Result;
use clap::Parser;
use obfvm::pe::PeFile;
use obfvm::protector::{protect_pe, ProtectOptions};

#[derive(Parser, Debug)]
#[command(name = "obfvm-cli", about = "ObfVM PE (.exe/.dll) Protector CLI")]
struct Args {
    /// Input .exe or .dll path
    #[arg(short, long)]
    input: PathBuf,

    /// Output protected binary path
    #[arg(short, long)]
    output: PathBuf,

    /// Replacement name for .text section (default: .obfvm)
    #[arg(long, default_value = ".obfvm")]
    code_section: String,

    /// Key section ID (default: 3812389 -> .key-3812389)
    #[arg(long, default_value_t = 3812389)]
    key_id: u32,

    /// Disable anti-debug check
    #[arg(long)]
    no_anti_debug: bool,

    /// Require CMD ASCII key prompt before decrypting
    #[arg(long)]
    key_prompt: bool,

    /// Unlock key for CMD prompt (random strong key if omitted)
    #[arg(long)]
    prompt_key: Option<String>,

    /// Allow stdin pipe input for key prompt (disables anti-pipe-oracle)
    #[arg(long)]
    allow_pipe: bool,

    /// Disable .rdata string/constant encryption
    #[arg(long)]
    no_rdata_encrypt: bool,

    /// Enable VEH On-Demand 4KB Page Decryption (Anti-Memory-Dump)
    #[arg(long)]
    veh: bool,

    /// Erase PE Header (MZ/PE) in RAM after boot
    #[arg(long)]
    wipe_pe: bool,

    /// Disable TLS Callback
    #[arg(long)]
    no_tls: bool,

    /// Disable Inline ObfVM runtime dispatcher
    #[arg(long)]
    no_inline_vm: bool,

    /// Fake size padding in kilobytes (default: 0)
    #[arg(long, default_value_t = 0)]
    fake_kb: u64,

    /// Fake size padding in megabytes (default: 0)
    #[arg(long, default_value_t = 0)]
    fake_mb: u64,

    /// Self-morph .obfvm hex bytes and file hash on every launch (x64)
    #[arg(long)]
    hex_randomizer: bool,

    /// Strict Anti-VM RDTSC timing check across CPUID
    #[arg(long)]
    strict_vm: bool,

    /// Disable 1-core sandbox check
    #[arg(long)]
    no_anti_sandbox: bool,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let bytes = std::fs::read(&args.input)?;
    let pe = PeFile::parse(bytes)?;

    let mut opts = ProtectOptions::default();
    opts.code_section_name = args.code_section;
    opts.key_id = args.key_id;
    opts.anti_debug = !args.no_anti_debug;
    opts.anti_emulation = !args.no_anti_debug;
    opts.anti_attach = !args.no_anti_debug;
    opts.encrypt_rdata = !args.no_rdata_encrypt;
    opts.veh_paging = args.veh;
    opts.hex_randomizer = args.hex_randomizer;
    opts.anti_vm_timing = args.strict_vm;
    opts.anti_sandbox = !args.no_anti_sandbox;
    opts.wipe_pe_header = args.wipe_pe;
    opts.tls_callback = !args.no_tls;
    opts.inline_vm = !args.no_inline_vm;
    opts.fake_size_kb = args.fake_mb.saturating_mul(1024).saturating_add(args.fake_kb);
    opts.require_key_prompt = args.key_prompt;
    opts.anti_pipe_oracle = !args.allow_pipe;
    if let Some(k) = args.prompt_key {
        opts.prompt_key = k;
    }

    let (protected, report) = protect_pe(pe, &opts)?;
    std::fs::write(&args.output, &protected)?;

    println!("=== ObfVM Protection Report ===");
    println!("Input:            {}", args.input.display());
    println!("Output:           {}", args.output.display());
    println!("Code Section:     {}", report.code_section_name);
    println!("Key Section:      {}", report.key_section_name);
    println!(
        "Size:             {} -> {} bytes ({:+} B / {:+.2}%)",
        report.original_size,
        report.protected_size,
        report.size_delta_bytes,
        report.size_delta_percent
    );
    println!(
        "Encrypted Range:  RVA 0x{:08X} ({} bytes)",
        report.encrypted_rva, report.encrypted_len
    );
    println!(
        "Stub / OEP:       0x{:08X} -> 0x{:08X}",
        report.stub_rva, report.oep_rva
    );
    if opts.require_key_prompt {
        println!("Unlock Key:       {}", opts.prompt_key);
    }
    println!(
        "ObfVM Bytecode:   {} funcs ({} inline-VM), {} x64 B -> {} VM B ({}/{} instrs lifted)",
        report.virtualized_funcs,
        report.inline_vm_funcs,
        report.original_func_bytes,
        report.vm_bytecode_bytes,
        report.lifted_instructions,
        report.total_instructions
    );

    Ok(())
}
