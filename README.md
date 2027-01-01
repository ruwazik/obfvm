<div align="center">
  <img src="assets/obfvm_256.png" alt="ObfVM Logo" width="110" />
  <h1>ObfVM</h1>
  <p><strong>Compact PE32 / PE32+ Protector &amp; Virtualizer written in Rust</strong></p>
  <p>
    <img src="https://img.shields.io/badge/language-Rust-E77E3E?style=flat-square" alt="Rust" />
    <img src="https://img.shields.io/badge/platform-Windows%20x86%20%2F%20x64-18181f?style=flat-square" alt="Platform" />
    <img src="https://img.shields.io/badge/overhead-~0.22%25-FB923C?style=flat-square" alt="Overhead" />
    <img src="https://img.shields.io/badge/author-by%20ruwa%3A%3E-27272f?style=flat-square" alt="by ruwa:>" />
  </p>
</div>

---

**ObfVM** is a lightweight PE protector (`.exe` / `.dll`, both **x86** and **x64**) built in pure Rust (`eframe`/`egui` GUI + `obfvm-cli`).  
It replaces `.text` with an encrypted `.obfvm` section, appends a dynamic key section (e.g. `.key-3812389`), and protects binaries against static analysis, debuggers, VMs, and memory dumpers **without 5×–20× file bloat**.

---

## Key Features

- **Custom PE Sections (`.obfvm` + `.key-3812389`)**
  - Renames `.text` → `.obfvm` and appends `.key-XXXXXXX` using COFF String Table support for long section names while preserving **ASLR** (`.reloc` aware).
- **Compact ObfVM Virtualization (`iced-x86`)**
  - Register-based hybrid bytecode (`VR0..VR15`) with per-build shuffled 32-opcode map (`opcode_map`) and an **Inline ObfVM x64 Dispatcher**.
- **2-Stage Cascaded Dynamic Loader & Full 64-Bit Cipher**
  - **Stage-1** (polymorphic, anti-disassembly) decrypts **Stage-2** in memory.
  - **Stage-2** decrypts `.obfvm` using a full 64-bit ciphertext-chained stream cipher (`state ^= state >> 32`, keys from `state >> 48`), defeating 32-bit prefix state-recovery attacks.
- **Silent Key Poisoning (No `int3` / `ExitProcess` to NOP)**
  - **Anti-Debug**: `PEB.BeingDebugged`, `PEB.NtGlobalFlag`, `KUSER_SHARED_DATA.KdDebuggerEnabled`, and **Hardware Breakpoints (`DR0–DR3` via `ntdll!NtGetContextThread`)**.
  - **Anti-Attach**: `ntdll!NtSetInformationThread(-2, ThreadHideFromDebugger, 0, 0)`.
  - **Anti-VM & Anti-Sandbox**: `CPUID` hypervisor vendor check (`VMware`, `VBox`, `KVM`, `QEMU`, `Xen`), optional `RDTSC` timing across `CPUID`, and `PEB.NumberOfProcessors >= 2`.
- **Pre-EntryPoint & Memory Hardening**
  - **TLS Callback**: executes anti-debug/VM checks before `AddressOfEntryPoint`.
  - **VEH On-Demand 4KB Paging**: marks `.obfvm` as `PAGE_NOACCESS` and lazily decrypts pages on code execution or data reads.
  - **64-bit `.rdata` String Encryption**: encrypts user strings while preserving IAT/ILT, pointers, and relocations.
  - **Anti-Dump RAM Wipe**: zeroes Stage-1, `OBFK` key header, and optionally `MZ/PE` headers in RAM.
- **Extra Tools**
  - **Cryptographic CMD Key Prompt** (Stage-1 ASCII banner + `enter the key:`, `GetConsoleMode` anti-pipe-oracle).
  - **Hex Randomizer**: self-morphs `.obfvm` on disk with a fresh `RDTSC` key on every launch (new SHA-256).
  - **Fake Size Pumper** (MB / KB), **Padding Mutation** (`0xCC`/`0x90` → fake prologues), **IAT Hint Scrambling**, and **License Key Generator** (`OBFVM-XXXX-XXXX-XXXX`).

---

## Project Structure

| File | Description |
|---|---|
| `src/pe.rs` | PE32/PE32+ parser, section builder, COFF String Table, entropy, IAT/TLS/reloc tools |
| `src/keygen.rs` | SHA-256 key derivation, full 64-bit chained cipher, FNV-1a, license generator/verifier |
| `src/vm.rs` | ObfVM ISA, `iced-x86` lifter, 2-stage x64/x86 stubs, Inline VM, VEH, TLS, Hex Randomizer |
| `src/protector.rs` | End-to-end `protect_pe` pipeline |
| `src/main.rs` | Native GUI (`eframe`/`egui`) with presets, entropy inspector, Imports tab, CLI exporter |
| `src/bin/cli.rs` | Headless `obfvm-cli` tool |
| `docs/index.html` | GitHub Pages showcase site |

---

## Build & Usage

```powershell
# Run unit tests
cargo test --test obfvm_tests

# Build release GUI & CLI
cargo build --release --bin obfvm --bin obfvm-cli

# Standard protection
.\target\release\obfvm-cli.exe --input app.exe --output app_protected.exe --key-id 3812389

# Maximum stealth (VEH 4KB Paging + PE Header Wipe + Hex Randomizer + CMD Key Prompt)
.\target\release\obfvm-cli.exe --input app.exe --output app_protected.exe --veh --wipe-pe --hex-randomizer --key-prompt
```

---

## Size Overhead Benchmark

| Binary | Original | Protected | Delta |
|---|---|---|---|
| `obfvm.exe` (x64 GUI) | 5,139,456 B | 5,150,737 B | **+11,281 B (+0.22%)** |
| `dummy_raw.exe` (x64 CLI, max flags) | 138,240 B | 143,377 B | **+5,137 B (+3.72%)** |
| `geek.exe` (x86 32-bit) | 11,966,888 B | 11,968,017 B | **+1,129 B (+0.01%)** |

---

<div align="center">
  <sub>MIT License • <strong>by ruwa:&gt;</strong></sub>
</div>
