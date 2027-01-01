use anyhow::{bail, Result};
use iced_x86::{Code, Decoder, DecoderOptions, Mnemonic, OpKind, Register};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum VmOp {
    Nop = 0,
    MovRR = 1,
    MovRI = 2,
    AddRR = 3,
    AddRI = 4,
    SubRR = 5,
    SubRI = 6,
    XorRR = 7,
    XorRI = 8,
    AndRR = 9,
    AndRI = 10,
    OrRR = 11,
    OrRI = 12,
    CmpRR = 13,
    CmpRI = 14,
    TestRR = 15,
    PushR = 16,
    PopR = 17,
    Jmp = 18,
    Jcc = 19,
    CallRel = 20,
    Ret = 21,
    LeaRip = 22,
    NativeEscape = 23,
    Halt = 24,
}

#[derive(Debug, Clone)]
pub struct LiftedFunction {
    pub original_size: usize,
    pub bytecode: Vec<u8>,
    pub instruction_count: usize,
    pub lifted_count: usize,
    pub escaped_count: usize,
}

fn reg_to_vr(reg: Register) -> Option<u8> {
    match reg {
        Register::RAX | Register::EAX | Register::AX | Register::AL => Some(0),
        Register::RCX | Register::ECX | Register::CX | Register::CL => Some(1),
        Register::RDX | Register::EDX | Register::DX | Register::DL => Some(2),
        Register::RBX | Register::EBX | Register::BX | Register::BL => Some(3),
        Register::RSP | Register::ESP | Register::SP | Register::SPL => Some(4),
        Register::RBP | Register::EBP | Register::BP | Register::BPL => Some(5),
        Register::RSI | Register::ESI | Register::SI | Register::SIL => Some(6),
        Register::RDI | Register::EDI | Register::DI | Register::DIL => Some(7),
        Register::R8 | Register::R8D | Register::R8W | Register::R8L => Some(8),
        Register::R9 | Register::R9D | Register::R9W | Register::R9L => Some(9),
        Register::R10 | Register::R10D | Register::R10W | Register::R10L => Some(10),
        Register::R11 | Register::R11D | Register::R11W | Register::R11L => Some(11),
        Register::R12 | Register::R12D | Register::R12W | Register::R12L => Some(12),
        Register::R13 | Register::R13D | Register::R13W | Register::R13L => Some(13),
        Register::R14 | Register::R14D | Register::R14W | Register::R14L => Some(14),
        Register::R15 | Register::R15D | Register::R15W | Register::R15L => Some(15),
        _ => None,
    }
}

fn emit_imm(out: &mut Vec<u8>, val: i64) -> u8 {
    if let Ok(v8) = i8::try_from(val) {
        out.push(v8 as u8);
        1
    } else if let Ok(v32) = i32::try_from(val) {
        out.extend_from_slice(&v32.to_le_bytes());
        4
    } else {
        out.extend_from_slice(&val.to_le_bytes());
        8
    }
}

/// Lifts x86 (32-bit) or x86_64 (64-bit) machine code into compact, per-build opcode-permuted ObfVM bytecode.
pub fn lift_to_obfvm(
    bytes: &[u8],
    base_ip: u64,
    bitness: u32,
    opcode_map: &[u8; 32],
) -> Result<LiftedFunction> {
    let mut decoder = Decoder::with_ip(bitness, bytes, base_ip, DecoderOptions::NONE);
    let mut bytecode = Vec::with_capacity(bytes.len());
    let mut instruction_count = 0usize;
    let mut lifted_count = 0usize;
    let mut escaped_count = 0usize;

    let map_op = |op: VmOp| opcode_map[op as usize];

    for instr in &mut decoder {
        if instr.is_invalid() {
            break;
        }
        instruction_count += 1;
        let len = instr.len();
        let offset = (instr.ip() - base_ip) as usize;

        let mut handled = true;
        match instr.mnemonic() {
            Mnemonic::Nop => {
                bytecode.push(map_op(VmOp::Nop));
            }
            Mnemonic::Ret => {
                bytecode.push(map_op(VmOp::Ret));
            }
            Mnemonic::Push if instr.op0_kind() == OpKind::Register => {
                if let Some(r) = reg_to_vr(instr.op0_register()) {
                    bytecode.push(map_op(VmOp::PushR));
                    bytecode.push(r);
                } else {
                    handled = false;
                }
            }
            Mnemonic::Pop if instr.op0_kind() == OpKind::Register => {
                if let Some(r) = reg_to_vr(instr.op0_register()) {
                    bytecode.push(map_op(VmOp::PopR));
                    bytecode.push(r);
                } else {
                    handled = false;
                }
            }
            Mnemonic::Mov | Mnemonic::Add | Mnemonic::Sub | Mnemonic::Xor | Mnemonic::And | Mnemonic::Or | Mnemonic::Cmp => {
                let (op_rr, op_ri) = match instr.mnemonic() {
                    Mnemonic::Mov => (VmOp::MovRR, VmOp::MovRI),
                    Mnemonic::Add => (VmOp::AddRR, VmOp::AddRI),
                    Mnemonic::Sub => (VmOp::SubRR, VmOp::SubRI),
                    Mnemonic::Xor => (VmOp::XorRR, VmOp::XorRI),
                    Mnemonic::And => (VmOp::AndRR, VmOp::AndRI),
                    Mnemonic::Or => (VmOp::OrRR, VmOp::OrRI),
                    Mnemonic::Cmp => (VmOp::CmpRR, VmOp::CmpRI),
                    _ => unreachable!(),
                };
                if instr.op0_kind() == OpKind::Register && instr.op1_kind() == OpKind::Register {
                    if let (Some(d), Some(s)) = (reg_to_vr(instr.op0_register()), reg_to_vr(instr.op1_register())) {
                        bytecode.push(map_op(op_rr));
                        bytecode.push((d << 4) | (s & 0x0F));
                    } else {
                        handled = false;
                    }
                } else if instr.op0_kind() == OpKind::Register && instr.op1_kind().is_immediate() {
                    if let Some(d) = reg_to_vr(instr.op0_register()) {
                        let imm = instr.immediate(1) as i64;
                        let mut tmp = Vec::with_capacity(8);
                        let sz = emit_imm(&mut tmp, imm);
                        let sz_code = match sz { 1 => 0, 4 => 1, _ => 2 };
                        bytecode.push(map_op(op_ri));
                        bytecode.push((d << 4) | sz_code);
                        bytecode.extend_from_slice(&tmp);
                    } else {
                        handled = false;
                    }
                } else {
                    handled = false;
                }
            }
            Mnemonic::Test
                if instr.op0_kind() == OpKind::Register && instr.op1_kind() == OpKind::Register =>
            {
                if let (Some(d), Some(s)) = (reg_to_vr(instr.op0_register()), reg_to_vr(instr.op1_register())) {
                    bytecode.push(map_op(VmOp::TestRR));
                    bytecode.push((d << 4) | (s & 0x0F));
                } else {
                    handled = false;
                }
            }
            Mnemonic::Lea
                if instr.op0_kind() == OpKind::Register
                    && instr.op1_kind() == OpKind::Memory
                    && instr.memory_base() == Register::RIP =>
            {
                if let Some(d) = reg_to_vr(instr.op0_register()) {
                    let target = instr.memory_displacement64() as i64 - base_ip as i64;
                    bytecode.push(map_op(VmOp::LeaRip));
                    bytecode.push(d);
                    bytecode.extend_from_slice(&(target as i32).to_le_bytes());
                } else {
                    handled = false;
                }
            }
            Mnemonic::Jmp if instr.op0_kind().is_branch() => {
                let rel = instr.near_branch64() as i64 - instr.ip() as i64;
                bytecode.push(map_op(VmOp::Jmp));
                bytecode.extend_from_slice(&(rel as i32).to_le_bytes());
            }
            Mnemonic::Call if instr.op0_kind().is_branch() => {
                let rel = instr.near_branch64() as i64 - instr.ip() as i64;
                bytecode.push(map_op(VmOp::CallRel));
                bytecode.extend_from_slice(&(rel as i32).to_le_bytes());
            }
            _ if instr.is_jcc_short_or_near() => {
                let cc = match instr.code() {
                    Code::Je_rel8_64 | Code::Je_rel32_64 => 0u8,
                    Code::Jne_rel8_64 | Code::Jne_rel32_64 => 1,
                    Code::Jl_rel8_64 | Code::Jl_rel32_64 => 2,
                    Code::Jle_rel8_64 | Code::Jle_rel32_64 => 3,
                    Code::Jg_rel8_64 | Code::Jg_rel32_64 => 4,
                    Code::Jge_rel8_64 | Code::Jge_rel32_64 => 5,
                    _ => 6,
                };
                let rel = instr.near_branch64() as i64 - instr.ip() as i64;
                bytecode.push(map_op(VmOp::Jcc));
                bytecode.push(cc);
                bytecode.extend_from_slice(&(rel as i32).to_le_bytes());
            }
            _ => {
                handled = false;
            }
        }

        if handled {
            lifted_count += 1;
        } else {
            escaped_count += 1;
            let raw = &bytes[offset..offset + len];
            bytecode.push(map_op(VmOp::NativeEscape));
            bytecode.push(raw.len() as u8);
            bytecode.extend_from_slice(raw);
        }
    }

    bytecode.push(map_op(VmOp::Halt));
    Ok(LiftedFunction {
        original_size: bytes.len(),
        bytecode,
        instruction_count,
        lifted_count,
        escaped_count,
    })
}

/// Reference ObfVM interpreter for verifying lifted arithmetic/register bytecode.
pub struct VmContext {
    pub regs: [u64; 16],
    pub zf: bool,
    pub sf: bool,
    pub stack: Vec<u64>,
}

impl Default for VmContext {
    fn default() -> Self {
        Self {
            regs: [0; 16],
            zf: false,
            sf: false,
            stack: Vec::new(),
        }
    }
}

impl VmContext {
    pub fn execute(&mut self, bytecode: &[u8], opcode_map: &[u8; 32]) -> Result<()> {
        let mut inv = [0xFFu8; 256];
        for (logical, &phys) in opcode_map.iter().enumerate() {
            inv[phys as usize] = logical as u8;
        }

        let mut ip = 0usize;
        while ip < bytecode.len() {
            let phys = bytecode[ip];
            ip += 1;
            let op = inv[phys as usize];
            match op {
                0 => {} // Nop
                1 => {
                    let b = bytecode[ip];
                    ip += 1;
                    self.regs[(b >> 4) as usize] = self.regs[(b & 0x0F) as usize];
                }
                2 => {
                    let b = bytecode[ip];
                    ip += 1;
                    let d = (b >> 4) as usize;
                    let imm = read_vm_imm(bytecode, &mut ip, b & 0x03);
                    self.regs[d] = imm as u64;
                }
                3 => {
                    let b = bytecode[ip];
                    ip += 1;
                    let d = (b >> 4) as usize;
                    let s = (b & 0x0F) as usize;
                    let res = self.regs[d].wrapping_add(self.regs[s]);
                    self.regs[d] = res;
                    self.zf = res == 0;
                    self.sf = (res as i64) < 0;
                }
                4 => {
                    let b = bytecode[ip];
                    ip += 1;
                    let d = (b >> 4) as usize;
                    let imm = read_vm_imm(bytecode, &mut ip, b & 0x03) as u64;
                    let res = self.regs[d].wrapping_add(imm);
                    self.regs[d] = res;
                    self.zf = res == 0;
                    self.sf = (res as i64) < 0;
                }
                5 => {
                    let b = bytecode[ip];
                    ip += 1;
                    let d = (b >> 4) as usize;
                    let s = (b & 0x0F) as usize;
                    let res = self.regs[d].wrapping_sub(self.regs[s]);
                    self.regs[d] = res;
                    self.zf = res == 0;
                    self.sf = (res as i64) < 0;
                }
                6 => {
                    let b = bytecode[ip];
                    ip += 1;
                    let d = (b >> 4) as usize;
                    let imm = read_vm_imm(bytecode, &mut ip, b & 0x03) as u64;
                    let res = self.regs[d].wrapping_sub(imm);
                    self.regs[d] = res;
                    self.zf = res == 0;
                    self.sf = (res as i64) < 0;
                }
                7 => {
                    let b = bytecode[ip];
                    ip += 1;
                    let d = (b >> 4) as usize;
                    let s = (b & 0x0F) as usize;
                    let res = self.regs[d] ^ self.regs[s];
                    self.regs[d] = res;
                    self.zf = res == 0;
                    self.sf = (res as i64) < 0;
                }
                8 => {
                    let b = bytecode[ip];
                    ip += 1;
                    let d = (b >> 4) as usize;
                    let imm = read_vm_imm(bytecode, &mut ip, b & 0x03) as u64;
                    let res = self.regs[d] ^ imm;
                    self.regs[d] = res;
                    self.zf = res == 0;
                    self.sf = (res as i64) < 0;
                }
                9 => {
                    let b = bytecode[ip];
                    ip += 1;
                    let d = (b >> 4) as usize;
                    let s = (b & 0x0F) as usize;
                    let res = self.regs[d] & self.regs[s];
                    self.regs[d] = res;
                    self.zf = res == 0;
                    self.sf = (res as i64) < 0;
                }
                10 => {
                    let b = bytecode[ip];
                    ip += 1;
                    let d = (b >> 4) as usize;
                    let imm = read_vm_imm(bytecode, &mut ip, b & 0x03) as u64;
                    let res = self.regs[d] & imm;
                    self.regs[d] = res;
                    self.zf = res == 0;
                    self.sf = (res as i64) < 0;
                }
                11 => {
                    let b = bytecode[ip];
                    ip += 1;
                    let d = (b >> 4) as usize;
                    let s = (b & 0x0F) as usize;
                    let res = self.regs[d] | self.regs[s];
                    self.regs[d] = res;
                    self.zf = res == 0;
                    self.sf = (res as i64) < 0;
                }
                12 => {
                    let b = bytecode[ip];
                    ip += 1;
                    let d = (b >> 4) as usize;
                    let imm = read_vm_imm(bytecode, &mut ip, b & 0x03) as u64;
                    let res = self.regs[d] | imm;
                    self.regs[d] = res;
                    self.zf = res == 0;
                    self.sf = (res as i64) < 0;
                }
                16 => {
                    let r = bytecode[ip] as usize;
                    ip += 1;
                    self.stack.push(self.regs[r]);
                }
                17 => {
                    let r = bytecode[ip] as usize;
                    ip += 1;
                    self.regs[r] = self.stack.pop().unwrap_or(0);
                }
                21 | 24 => break, // Ret / Halt
                23 => {
                    let len = bytecode[ip] as usize;
                    ip += 1 + len;
                }
                _ => bail!("Unsupported VM opcode {op} at ip={ip}"),
            }
        }
        Ok(())
    }
}

fn read_vm_imm(code: &[u8], ip: &mut usize, sz_code: u8) -> i64 {
    match sz_code {
        0 => {
            let v = code[*ip] as i8 as i64;
            *ip += 1;
            v
        }
        1 => {
            let v = i32::from_le_bytes(code[*ip..*ip + 4].try_into().unwrap()) as i64;
            *ip += 4;
            v
        }
        _ => {
            let v = i64::from_le_bytes(code[*ip..*ip + 8].try_into().unwrap());
            *ip += 8;
            v
        }
    }
}

trait OpKindExt {
    fn is_immediate(self) -> bool;
    fn is_branch(self) -> bool;
}

impl OpKindExt for OpKind {
    fn is_immediate(self) -> bool {
        matches!(
            self,
            OpKind::Immediate8
                | OpKind::Immediate8_2nd
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate64
                | OpKind::Immediate8to16
                | OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate32to64
        )
    }

    fn is_branch(self) -> bool {
        matches!(
            self,
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
        )
    }
}

/// Backward-compatible alias for 64-bit lifting.
pub fn lift_x64_to_obfvm(
    bytes: &[u8],
    base_ip: u64,
    opcode_map: &[u8; 32],
) -> Result<LiftedFunction> {
    lift_to_obfvm(bytes, base_ip, 64, opcode_map)
}

#[derive(Debug, Clone)]
pub struct StubConfig {
    pub stub_rva: u32,
    pub key_hdr_rva: u32,
    pub target_rva: u32,
    pub target_len: u32,
    pub rdata_strings: Vec<(u32, u16)>,
    pub rdata_xor_key: u8,
    pub oep_rva: u32,
    pub anti_debug: bool,
    pub anti_hwbp: bool,
    pub anti_emulation: bool,
    pub anti_vm: bool,
    pub anti_vm_timing: bool,
    pub anti_sandbox: bool,
    pub anti_attach: bool,
    pub tamper_bound_key: bool,
    pub mutate_stub: bool,
    pub wipe_stage1: bool,
    pub wipe_pe_header: bool,
    pub veh_paging: bool,
    pub hex_randomizer: bool,
    pub enc_file_off: u32,
    pub key_hdr_file_off: u32,
    pub key_prompt: bool,
    pub anti_pipe_oracle: bool,
    pub prompt_key_mask: u64,
    pub seed: u64,
}

/// Backward-compatible wrapper for 64-bit stub generation.
pub fn build_x64_loader_stub(
    stub_rva: u32,
    key_hdr_rva: u32,
    target_rva: u32,
    target_len: u32,
    oep_rva: u32,
    anti_debug: bool,
    mutate_stub: bool,
) -> Vec<u8> {
    build_x64_cascaded_stub(&StubConfig {
        stub_rva,
        key_hdr_rva,
        target_rva,
        target_len,
        rdata_strings: Vec::new(),
        rdata_xor_key: 0,
        oep_rva,
        anti_debug,
        anti_hwbp: true,
        anti_emulation: true,
        anti_vm: true,
        anti_vm_timing: false,
        anti_sandbox: true,
        anti_attach: true,
        tamper_bound_key: true,
        mutate_stub,
        wipe_stage1: true,
        wipe_pe_header: false,
        veh_paging: false,
        hex_randomizer: false,
        enc_file_off: 0,
        key_hdr_file_off: 0,
        key_prompt: false,
        anti_pipe_oracle: false,
        prompt_key_mask: 0,
        seed: 0x1337_CAFE_BEEF_4242,
    })
}

/// Builds a 2-stage, position-independent x86_64 dynamic loader:
/// - Stage 1 (plaintext, polymorphed with anti-disassembly) decrypts Stage 2 in-place.
/// - Stage 2 (encrypted on disk) wipes Stage 1 in memory, runs silent anti-debug
///   (PEB.BeingDebugged + NtGlobalFlag) & RDTSC anti-emulation (key poisoning),
///   computes FNV-1a self-checksum of OBFK header, decrypts `.obfvm` with multi-round
///   cipher `(b ^ k1).ror(3) - k2`, restores registers, and tail-jumps to OEP.
pub fn build_x64_cascaded_stub(cfg: &StubConfig) -> Vec<u8> {
    // --- Build Stage 2 first so we know its exact size ---
    // Stage 1 will be built after we know Stage 2's length, wait: Stage 2 needs `stage2_rva`
    // for RIP-relative LEAs! So we build Stage 1 with a fixed-size layout, know `stage1_len`,
    // then build Stage 2 at `stage2_rva = cfg.stub_rva + stage1_len`, encrypt Stage 2, and
    // concatenate Stage 1 + encrypted Stage 2!

    let mut s1 = Vec::with_capacity(512);
    // Save RCX, RDX, R8, R9, RBX, RSI, R12, R13, R14, R15
    s1.extend_from_slice(&[
        0x51, 0x52, 0x41, 0x50, 0x41, 0x51, 0x53, 0x56, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41,
        0x57,
    ]);

    if cfg.mutate_stub {
        emit_x64_polymorphic_junk(&mut s1, cfg.seed);
    }

    if cfg.key_prompt {
        // Key Prompt runs in Stage-1 BEFORE Stage-2 is decrypted,
        // so Stage-2 cannot be statically decrypted without the key!
        emit_x64_key_prompt(&mut s1, cfg.anti_pipe_oracle);
    }

    let s2_key = cfg.seed ^ 0xA5A5_5A5A_1234_5678;
    let s2_masked_key = if cfg.key_prompt {
        s2_key ^ cfg.prompt_key_mask
    } else {
        s2_key
    };
    let s2_mul = (cfg.seed.wrapping_mul(0x5851_F42D_4C95_7F2D)) | 1;

    // Stage 1 decryptor for Stage 2:
    let lea_s2_disp_pos = s1.len() + 3;
    s1.extend_from_slice(&[0x4C, 0x8D, 0x15, 0, 0, 0, 0]);
    let mov_s2_len_pos = s1.len() + 1;
    s1.extend_from_slice(&[0xB9, 0, 0, 0, 0]);
    s1.extend_from_slice(&[0x48, 0xB8]);
    s1.extend_from_slice(&s2_masked_key.to_le_bytes());
    if cfg.key_prompt {
        // xor rax, r12 (unmask Stage-2 key using entered key hash!)
        s1.extend_from_slice(&[0x4C, 0x31, 0xE0]);
    }
    s1.extend_from_slice(&[0x49, 0xB9]);
    s1.extend_from_slice(&s2_mul.to_le_bytes());
    s1.extend_from_slice(&[0x49, 0xBB]);
    s1.extend_from_slice(&0x9E37_79B9_7F4A_7C15u64.to_le_bytes());

    let s1_loop = s1.len();
    s1.extend_from_slice(&[0x49, 0x0F, 0xAF, 0xC1]); // imul rax, r9
    s1.extend_from_slice(&[0x4C, 0x01, 0xD8]); // add rax, r11
    s1.extend_from_slice(&[0x48, 0x89, 0xC2, 0x48, 0xC1, 0xEA, 0x20, 0x48, 0x31, 0xD0]); // mov rdx, rax; shr rdx, 32; xor rax, rdx
    s1.extend_from_slice(&[0x48, 0x89, 0xC2, 0x48, 0xC1, 0xEA, 0x30]); // mov rdx, rax; shr rdx, 48
    s1.extend_from_slice(&[0x41, 0x0F, 0xB6, 0x1A]); // movzx ebx, byte ptr [r10]
    s1.extend_from_slice(&[0x48, 0x31, 0xD8]); // xor rax, rbx (ciphertext chaining)
    s1.extend_from_slice(&[0x30, 0xF3]); // xor bl, dh
    s1.extend_from_slice(&[0xC0, 0xCB, 0x03]); // ror bl, 3
    s1.extend_from_slice(&[0x28, 0xD3]); // sub bl, dl
    s1.extend_from_slice(&[0x41, 0x88, 0x1A]); // mov [r10], bl
    s1.extend_from_slice(&[0x49, 0xFF, 0xC2]); // inc r10
    s1.extend_from_slice(&[0xFF, 0xC9]); // dec ecx
    s1.push(0x75); // jnz s1_loop
    let rel = (s1_loop as isize - (s1.len() as isize + 1)) as i8;
    s1.push(rel as u8);

    let stage1_len = s1.len() as u32;
    let stage2_rva = cfg.stub_rva + stage1_len;

    // Patch Stage-1 LEA disp32 to point right after Stage 1 (stage2_rva)
    let lea_next_rva = cfg.stub_rva + (lea_s2_disp_pos as u32 + 4);
    let lea_disp = (stage2_rva as i64 - lea_next_rva as i64) as i32;
    s1[lea_s2_disp_pos..lea_s2_disp_pos + 4].copy_from_slice(&lea_disp.to_le_bytes());

    // --- Build Stage 2 at `stage2_rva` ---
    let mut s2 = Vec::with_capacity(220);

    if cfg.mutate_stub {
        // Randomize Stage-2 entry bytes so there is no fixed known-plaintext prefix!
        emit_x64_polymorphic_junk(&mut s2, cfg.seed ^ 0x55AA_55AA_1122_3344);
    }

    if cfg.wipe_stage1 && stage1_len > 0 {
        // Wipe Stage 1 in memory to thwart memory dumpers:
        // lea rdi_tmp(r10), [rip + disp_to_stub_rva]
        // mov ecx, stage1_len; xor al, al
        // wipe_loop: mov [r10], al; inc r10; dec ecx; jnz wipe_loop
        s2.extend_from_slice(&[0x4C, 0x8D, 0x15]);
        let next_ip = stage2_rva as i64 + s2.len() as i64 + 4;
        s2.extend_from_slice(&((cfg.stub_rva as i64 - next_ip) as i32).to_le_bytes());
        s2.push(0xB9);
        s2.extend_from_slice(&stage1_len.to_le_bytes());
        s2.extend_from_slice(&[0x30, 0xC0]); // xor al, al
        let wl = s2.len();
        s2.extend_from_slice(&[0x41, 0x88, 0x02]); // mov [r10], al
        s2.extend_from_slice(&[0x49, 0xFF, 0xC2]); // inc r10
        s2.extend_from_slice(&[0xFF, 0xC9]); // dec ecx
        s2.push(0x75);
        let r = (wl as isize - (s2.len() as isize + 1)) as i8;
        s2.push(r as u8);
    }

    // xor rsi, rsi (poison accumulator = 0)
    s2.extend_from_slice(&[0x48, 0x31, 0xF6]);

    if cfg.anti_debug {
        // mov r10, gs:[0x60] (PEB)
        s2.extend_from_slice(&[0x65, 0x4C, 0x8B, 0x14, 0x25, 0x60, 0x00, 0x00, 0x00]);
        // movzx eax, byte ptr [r10+2] (BeingDebugged)
        s2.extend_from_slice(&[0x41, 0x0F, 0xB6, 0x42, 0x02]);
        // or rsi, rax
        s2.extend_from_slice(&[0x48, 0x09, 0xC6]);
        // mov eax, dword ptr [r10+0xBC] (NtGlobalFlag)
        s2.extend_from_slice(&[0x41, 0x8B, 0x82, 0xBC, 0x00, 0x00, 0x00]);
        // and eax, 0x70; or rsi, rax
        s2.extend_from_slice(&[0x83, 0xE0, 0x70, 0x48, 0x09, 0xC6]);
        // KUSER_SHARED_DATA.KdDebuggerEnabled (0x7FFE02D4) bit 0
        s2.extend_from_slice(&[0xB8, 0xD4, 0x02, 0xFE, 0x7F]); // mov eax, 0x7FFE02D4
        s2.extend_from_slice(&[0x0F, 0xB6, 0x00, 0x83, 0xE0, 0x01, 0x48, 0x09, 0xC6]);
    }

    if cfg.anti_hwbp {
        emit_x64_hwbp_check(&mut s2);
    }

    if cfg.anti_attach {
        emit_x64_anti_attach(&mut s2);
    }

    if cfg.anti_emulation {
        // rdtsc; mov r10d, eax
        s2.extend_from_slice(&[0x0F, 0x31, 0x41, 0x89, 0xC2]);
        // mov ecx, 16; pause; dec ecx; jnz -5
        s2.extend_from_slice(&[0xB9, 0x10, 0x00, 0x00, 0x00, 0xF3, 0x90, 0xFF, 0xC9, 0x75, 0xFA]);
        // rdtsc; sub eax, r10d; cmp eax, 0x00200000; jb +4; or rsi, 1
        s2.extend_from_slice(&[0x0F, 0x31, 0x44, 0x29, 0xD0, 0x3D, 0x00, 0x00, 0x20, 0x00, 0x72, 0x04, 0x48, 0x83, 0xCE, 0x01]);
    }

    if cfg.anti_vm_timing {
        // Measure RDTSC delta across CPUID(1) to detect VM-Exit even when hypervisor vendor is spoofed
        s2.extend_from_slice(&[0x53]); // push rbx
        s2.extend_from_slice(&[0x0F, 0x31, 0x41, 0x89, 0xC2]); // rdtsc; mov r10d, eax
        s2.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0xA2]); // mov eax, 1; cpuid
        s2.extend_from_slice(&[0x0F, 0x31, 0x44, 0x29, 0xD0]); // rdtsc; sub eax, r10d
        s2.extend_from_slice(&[0x3D, 0x00, 0x40, 0x00, 0x00, 0x72, 0x04, 0x48, 0x83, 0xCE, 0x01]); // cmp eax, 0x4000; jb +4; or rsi, 1
        s2.extend_from_slice(&[0x5B]); // pop rbx
    }

    if cfg.anti_sandbox {
        // Check PEB->NumberOfProcessors (gs:[0x60]+0xB8) >= 2; 1-core sandbox silently poisons key
        s2.extend_from_slice(&[0x65, 0x4C, 0x8B, 0x14, 0x25, 0x60, 0x00, 0x00, 0x00]); // mov r10, gs:[0x60]
        s2.extend_from_slice(&[0x41, 0x83, 0xBA, 0xB8, 0x00, 0x00, 0x00, 0x02, 0x73, 0x04, 0x48, 0x83, 0xCE, 0x01]); // cmp dword [r10+0xB8], 2; jae +4; or rsi, 1
    }

    if cfg.anti_vm {
        // Check CPUID.1:ECX[31] (hypervisor present), then CPUID.0x40000000:EBX vendor
        s2.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0xA2]); // mov eax, 1; cpuid
        s2.extend_from_slice(&[0x0F, 0xBA, 0xE1, 0x1F, 0x73, 0x2B]); // bt ecx, 31; jnc +43 (no_vm)
        s2.extend_from_slice(&[0xB8, 0x00, 0x00, 0x00, 0x40, 0x0F, 0xA2]); // mov eax, 0x40000000; cpuid
        // Compare EBX against VMware ("VMwa"), VBox ("VBox"), KVM ("KVMK"), QEMU ("TCGT"), Xen ("XenV")
        s2.extend_from_slice(&[0x81, 0xFB, 0x56, 0x4D, 0x77, 0x61, 0x74, 0x1E]); // cmp ebx, "VMwa"; je +30
        s2.extend_from_slice(&[0x81, 0xFB, 0x56, 0x42, 0x6F, 0x78, 0x74, 0x16]); // cmp ebx, "VBox"; je +22
        s2.extend_from_slice(&[0x81, 0xFB, 0x4B, 0x56, 0x4D, 0x4B, 0x74, 0x0E]); // cmp ebx, "KVMK"; je +14
        s2.extend_from_slice(&[0x81, 0xFB, 0x54, 0x43, 0x47, 0x54, 0x74, 0x06]); // cmp ebx, "TCGT"; je +6
        s2.extend_from_slice(&[0x81, 0xFB, 0x58, 0x65, 0x6E, 0x56, 0x75, 0x04]); // cmp ebx, "XenV"; jne +4
        s2.extend_from_slice(&[0x48, 0x83, 0xCE, 0x01]); // or rsi, 1
    }

    // lea r8, [rip + disp32(key_hdr_rva)]
    s2.extend_from_slice(&[0x4C, 0x8D, 0x05]);
    let next_ip = stage2_rva as i64 + s2.len() as i64 + 4;
    s2.extend_from_slice(&((cfg.key_hdr_rva as i64 - next_ip) as i32).to_le_bytes());

    if cfg.tamper_bound_key {
        // FNV-1a 32-bit over OBFK[0..12] and OBFK[20..92] into EBX
        s2.extend_from_slice(&[0xBB, 0xC5, 0x9D, 0x1C, 0x81]); // mov ebx, 0x811C9DC5
        s2.extend_from_slice(&[0x41, 0xBB, 0x93, 0x01, 0x00, 0x01]); // mov r11d, 0x01000193
        s2.extend_from_slice(&[0x31, 0xC9]); // xor ecx, ecx
        let l1 = s2.len();
        s2.extend_from_slice(&[0x41, 0x8A, 0x04, 0x08]); // mov al, [r8 + rcx]
        s2.extend_from_slice(&[0x30, 0xC3]); // xor bl, al
        s2.extend_from_slice(&[0x41, 0x0F, 0xAF, 0xDB]); // imul ebx, r11d
        s2.extend_from_slice(&[0xFF, 0xC1]); // inc ecx
        s2.extend_from_slice(&[0x80, 0xF9, 0x0C]); // cmp cl, 12
        s2.push(0x72); // jb l1
        s2.push((l1 as isize - (s2.len() as isize + 1)) as i8 as u8);

        s2.extend_from_slice(&[0xB1, 0x14]); // mov cl, 20
        let l2 = s2.len();
        s2.extend_from_slice(&[0x41, 0x8A, 0x04, 0x08]); // mov al, [r8 + rcx]
        s2.extend_from_slice(&[0x30, 0xC3]); // xor bl, al
        s2.extend_from_slice(&[0x41, 0x0F, 0xAF, 0xDB]); // imul ebx, r11d
        s2.extend_from_slice(&[0xFF, 0xC1]); // inc ecx
        s2.extend_from_slice(&[0x80, 0xF9, 0x5C]); // cmp cl, 92
        s2.push(0x72); // jb l2
        s2.push((l2 as isize - (s2.len() as isize + 1)) as i8 as u8);
    }

    // Optional VEH On-Demand Page Decryption vs full `.obfvm` decryption
    if cfg.veh_paging && cfg.target_len > 0 {
        emit_x64_veh_setup(&mut s2, stage2_rva, cfg.target_rva, cfg.target_len, cfg.tamper_bound_key, cfg.key_prompt);
    } else {
        // If hex_randomizer is enabled, un-morph `.obfvm` using `morph_mask` at [r8+92] before decrypting
        if cfg.hex_randomizer && cfg.target_len > 0 {
            s2.extend_from_slice(&[0x49, 0x8B, 0x40, 0x5C]); // mov rax, [r8+92] (morph_mask)
            s2.extend_from_slice(&[0x48, 0x85, 0xC0, 0x74, 0x1A]); // test rax, rax; jz +26
            s2.extend_from_slice(&[0x4C, 0x8D, 0x15]); // lea r10, [rip + disp32(target_rva)]
            let next_ip = stage2_rva as i64 + s2.len() as i64 + 4;
            s2.extend_from_slice(&((cfg.target_rva as i64 - next_ip) as i32).to_le_bytes());
            s2.push(0xB9);
            s2.extend_from_slice(&cfg.target_len.to_le_bytes());
            let mloop = s2.len();
            s2.extend_from_slice(&[0x41, 0x30, 0x02, 0x48, 0xC1, 0xC8, 0x08, 0x49, 0xFF, 0xC2, 0xFF, 0xC9, 0x75]); // xor [r10], al; ror rax, 8; inc r10; dec ecx; jnz
            s2.push((mloop as isize - (s2.len() as isize + 1)) as i8 as u8);
        }

        // mov rax, [r8 + 12] (rolling_key)
        s2.extend_from_slice(&[0x49, 0x8B, 0x40, 0x0C]);
        if cfg.tamper_bound_key {
            // xor rax, rbx (unmask header hash)
            s2.extend_from_slice(&[0x48, 0x31, 0xD8]);
        }
        // xor rax, rsi (silent key poisoning if debugger/emulator/VM detected)
        s2.extend_from_slice(&[0x48, 0x31, 0xF0]);
        if cfg.key_prompt {
            // xor rax, r12 (cryptographic key-prompt binding: unmasks rolling_key ONLY if key is valid)
            s2.extend_from_slice(&[0x4C, 0x31, 0xE0]);
        }
        // Save unmasked rolling_key into R14 for `.rdata` string decryption (before RAX/RBX are clobbered)
        s2.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, rax
        // mov r9, [r8 + 20] (rolling_mul)
        s2.extend_from_slice(&[0x4D, 0x8B, 0x48, 0x14]);

        // lea r10, [rip + disp32(target_rva)]
        s2.extend_from_slice(&[0x4C, 0x8D, 0x15]);
        let next_ip = stage2_rva as i64 + s2.len() as i64 + 4;
        s2.extend_from_slice(&((cfg.target_rva as i64 - next_ip) as i32).to_le_bytes());

        // mov ecx, target_len
        s2.push(0xB9);
        s2.extend_from_slice(&cfg.target_len.to_le_bytes());

        // test ecx, ecx; jz done
        s2.extend_from_slice(&[0x85, 0xC9, 0x74]);
        let jz_patch = s2.len();
        s2.push(0x00);

        // mov r11, 0x9E3779B97F4A7C15
        s2.extend_from_slice(&[0x49, 0xBB]);
        s2.extend_from_slice(&0x9E37_79B9_7F4A_7C15u64.to_le_bytes());

        let loop_start = s2.len();
        s2.extend_from_slice(&[0x49, 0x0F, 0xAF, 0xC1]); // imul rax, r9
        s2.extend_from_slice(&[0x4C, 0x01, 0xD8]); // add rax, r11
        s2.extend_from_slice(&[0x48, 0x89, 0xC2, 0x48, 0xC1, 0xEA, 0x20, 0x48, 0x31, 0xD0]); // state ^= state >> 32
        s2.extend_from_slice(&[0x48, 0x89, 0xC2, 0x48, 0xC1, 0xEA, 0x30]); // mov rdx, rax; shr rdx, 48 (dl=k2, dh=k1)
        s2.extend_from_slice(&[0x41, 0x0F, 0xB6, 0x1A]); // movzx ebx, byte ptr [r10]
        s2.extend_from_slice(&[0x48, 0x31, 0xD8]); // xor rax, rbx (ciphertext chaining)
        s2.extend_from_slice(&[0x30, 0xF3]); // xor bl, dh
        s2.extend_from_slice(&[0xC0, 0xCB, 0x03]); // ror bl, 3
        s2.extend_from_slice(&[0x28, 0xD3]); // sub bl, dl
        s2.extend_from_slice(&[0x41, 0x88, 0x1A]); // mov [r10], bl
        s2.extend_from_slice(&[0x49, 0xFF, 0xC2]); // inc r10
        s2.extend_from_slice(&[0xFF, 0xC9]); // dec ecx
        s2.push(0x75);
        s2.push((loop_start as isize - (s2.len() as isize + 1)) as i8 as u8);

        let done_idx = s2.len();
        s2[jz_patch] = (done_idx - (jz_patch + 1)) as u8;
    }

    // Decrypt encrypted `.rdata` ASCII strings using 64-bit stream cipher + ASLR-safe relative table
    if !cfg.rdata_strings.is_empty() {
        // Ensure R9 = rolling_mul and R11 = 0x9E3779B97F4A7C15 (R14 already holds unmasked rolling_key)
        s2.extend_from_slice(&[0x4D, 0x8B, 0x48, 0x14]); // mov r9, [r8+20]
        s2.extend_from_slice(&[0x49, 0xBB]);
        s2.extend_from_slice(&0x9E37_79B9_7F4A_7C15u64.to_le_bytes());

        // lea r15, [rip + 0] (anchor)
        s2.extend_from_slice(&[0x4C, 0x8D, 0x3D, 0x00, 0x00, 0x00, 0x00]);
        let anchor_rva = stage2_rva + s2.len() as u32;
        // lea r12, [rip + disp32(table)] (R12 is free now)
        s2.extend_from_slice(&[0x4C, 0x8D, 0x25]);
        let table_disp_pos = s2.len();
        s2.extend_from_slice(&[0, 0, 0, 0]);
        // xor r13d, r13d (idx = 0)
        s2.extend_from_slice(&[0x45, 0x31, 0xED]);

        let sloop = s2.len();
        s2.extend_from_slice(&[0x41, 0x81, 0xFD]); // cmp r13d, count
        s2.extend_from_slice(&(cfg.rdata_strings.len() as u32).to_le_bytes());
        s2.extend_from_slice(&[0x73, 0x00]); // jae sloop_done
        let jae_sloop_done = s2.len() - 1;

        // r10 = anchor(r15) + delta([r12])
        s2.extend_from_slice(&[0x4D, 0x63, 0x14, 0x24]); // movsxd r10, dword [r12]
        s2.extend_from_slice(&[0x4D, 0x01, 0xFA]); // add r10, r15
        // ecx = len ([r12 + 4])
        s2.extend_from_slice(&[0x41, 0x0F, 0xB7, 0x4C, 0x24, 0x04]); // movzx ecx, word [r12+4]
        // rax = r14 ^ (r13 << 32) ^ rcx
        s2.extend_from_slice(&[0x4C, 0x89, 0xE8, 0x48, 0xC1, 0xE0, 0x20, 0x4C, 0x31, 0xF0, 0x48, 0x31, 0xC8]);
        // test ecx, ecx; jz next_str
        s2.extend_from_slice(&[0x85, 0xC9, 0x74, 0x00]);
        let jz_next_str = s2.len() - 1;

        let inner = s2.len();
        s2.extend_from_slice(&[0x49, 0x0F, 0xAF, 0xC1, 0x4C, 0x01, 0xD8]); // imul rax, r9; add rax, r11
        s2.extend_from_slice(&[0x48, 0x89, 0xC2, 0x48, 0xC1, 0xEA, 0x20, 0x48, 0x31, 0xD0]); // state ^= state >> 32
        s2.extend_from_slice(&[0x48, 0x89, 0xC2, 0x48, 0xC1, 0xEA, 0x30]); // mov rdx, rax; shr rdx, 48
        s2.extend_from_slice(&[0x41, 0x0F, 0xB6, 0x1A]); // movzx ebx, byte ptr [r10]
        s2.extend_from_slice(&[0x48, 0x31, 0xD8]); // xor rax, rbx (chaining)
        s2.extend_from_slice(&[0x30, 0xF3, 0xC0, 0xCB, 0x03, 0x28, 0xD3, 0x41, 0x88, 0x1A]); // xor bl,dh; ror bl,3; sub bl,dl; mov [r10],bl
        s2.extend_from_slice(&[0x49, 0xFF, 0xC2, 0xFF, 0xC9, 0x75]); // inc r10; dec ecx; jnz inner
        s2.push((inner as isize - (s2.len() as isize + 1)) as i8 as u8);

        let next_str = s2.len();
        s2[jz_next_str] = (next_str - (jz_next_str + 1)) as u8;
        s2.extend_from_slice(&[0x49, 0x83, 0xC4, 0x06, 0x41, 0xFF, 0xC5, 0xEB]); // add r12, 6; inc r13d; jmp sloop
        s2.push((sloop as isize - (s2.len() as isize + 1)) as i8 as u8);

        let sloop_done = s2.len();
        s2[jae_sloop_done] = (sloop_done - (jae_sloop_done + 1)) as u8;

        // Jump over string table
        s2.push(0xE9);
        let jmp_over_pos = s2.len();
        s2.extend_from_slice(&[0, 0, 0, 0]);

        let table_pos = s2.len();
        let t_disp = (table_pos as i32) - (table_disp_pos as i32 + 4);
        s2[table_disp_pos..table_disp_pos + 4].copy_from_slice(&t_disp.to_le_bytes());

        for &(rva, len) in &cfg.rdata_strings {
            let delta = (rva as i64 - anchor_rva as i64) as i32;
            s2.extend_from_slice(&delta.to_le_bytes());
            s2.extend_from_slice(&len.to_le_bytes());
        }

        let after_table = s2.len();
        let j_disp = (after_table as i32) - (jmp_over_pos as i32 + 4);
        s2[jmp_over_pos..jmp_over_pos + 4].copy_from_slice(&j_disp.to_le_bytes());
    }

    if cfg.hex_randomizer && !cfg.veh_paging && cfg.target_len > 0 {
        emit_x64_hex_randomizer(&mut s2, cfg.enc_file_off, cfg.target_len, cfg.key_hdr_file_off);
    }

    if cfg.wipe_pe_header {
        emit_x64_pe_header_wipe(&mut s2);
    }

    if cfg.wipe_stage1 {
        // Wipe 124-byte OBFK key header in RAM to thwart memory dumpers
        s2.extend_from_slice(&[0xB9, 124, 0x00, 0x00, 0x00, 0x30, 0xC0]); // mov ecx, 124; xor al, al
        let wkh = s2.len();
        s2.extend_from_slice(&[0x41, 0x88, 0x00, 0x49, 0xFF, 0xC0, 0xFF, 0xC9, 0x75]); // mov [r8], al; inc r8; dec ecx; jnz
        s2.push((wkh as isize - (s2.len() as isize + 1)) as i8 as u8);
    }

    // Restore R15, R14, R13, R12, RSI, RBX, R9, R8, RDX, RCX
    s2.extend_from_slice(&[
        0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5E, 0x5B, 0x41, 0x59, 0x41, 0x58, 0x5A,
        0x59,
    ]);

    // jmp oep_rva
    s2.push(0xE9);
    let next_ip = stage2_rva as i64 + s2.len() as i64 + 4;
    s2.extend_from_slice(&((cfg.oep_rva as i64 - next_ip) as i32).to_le_bytes());

    // Patch Stage-1 `mov ecx, stage2_len` and encrypt Stage 2
    let s2_len = s2.len() as u32;
    s1[mov_s2_len_pos..mov_s2_len_pos + 4].copy_from_slice(&s2_len.to_le_bytes());
    crate::keygen::encrypt_stream_v2(&mut s2, s2_key, s2_mul);

    s1.extend_from_slice(&s2);
    s1
}

/// Runtime Hex Randomizer: on every launch, re-keys `.obfvm` on disk with a fresh RDTSC
/// 64-bit `new_delta`, updates `OBFK[92..100]` (`morph_mask`), and swaps the running `.exe`
/// via `MoveFileExW` -> `.old` + `CreateFileW` + `WriteFile` (cleans up `.old` on next run).
fn emit_x64_hex_randomizer(
    s2: &mut Vec<u8>,
    enc_file_off: u32,
    enc_len: u32,
    key_hdr_file_off: u32,
) {
    // Save R8, RBX, RSI, R12, R13, R14, R15, RBP
    s2.extend_from_slice(&[0x41, 0x50, 0x53, 0x56, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57, 0x55]);
    s2.extend_from_slice(&[0x48, 0x89, 0xE5, 0x48, 0x83, 0xE4, 0xF0]); // mov rbp, rsp; and rsp, -16
    s2.extend_from_slice(&[0x48, 0x81, 0xEC, 0x00, 0x05, 0x00, 0x00]); // sub rsp, 0x500

    // kernel32 base -> R13
    s2.extend_from_slice(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]);
    s2.extend_from_slice(&[0x48, 0x8B, 0x40, 0x18, 0x48, 0x8B, 0x40, 0x20, 0x48, 0x8B, 0x00, 0x48, 0x8B, 0x00]);
    s2.extend_from_slice(&[0x4C, 0x8B, 0x68, 0x20]); // mov r13, [rax+0x20]

    // Jump over inline resolve_proc helper
    s2.push(0xE9);
    let jmp_main = s2.len();
    s2.extend_from_slice(&[0, 0, 0, 0]);

    let resolve_pos = s2.len();
    s2.extend_from_slice(&[0x41, 0x8B, 0x45, 0x3C]);
    s2.extend_from_slice(&[0x41, 0x8B, 0x94, 0x05, 0x88, 0x00, 0x00, 0x00, 0x4C, 0x01, 0xEA]);
    s2.extend_from_slice(&[0x44, 0x8B, 0x42, 0x18, 0x44, 0x8B, 0x4A, 0x20, 0x4D, 0x01, 0xE9, 0x45, 0x31, 0xD2]);
    let nloop = s2.len();
    s2.extend_from_slice(&[0x45, 0x39, 0xC2, 0x73, 0x00]);
    let jae_nf = s2.len() - 1;
    s2.extend_from_slice(&[0x43, 0x8B, 0x1C, 0x91, 0x4C, 0x01, 0xEB, 0xB8, 0xC5, 0x9D, 0x1C, 0x81]);
    let hloop = s2.len();
    s2.extend_from_slice(&[0x44, 0x0F, 0xB6, 0x1B, 0x45, 0x84, 0xDB, 0x74, 0x00]);
    let jz_hd = s2.len() - 1;
    s2.extend_from_slice(&[0x44, 0x31, 0xD8, 0x69, 0xC0, 0x93, 0x01, 0x00, 0x01, 0x48, 0xFF, 0xC3, 0xEB]);
    s2.push((hloop as isize - (s2.len() as isize + 1)) as i8 as u8);
    let hd = s2.len();
    s2[jz_hd] = (hd - (jz_hd + 1)) as u8;
    s2.extend_from_slice(&[0x39, 0xC8, 0x74, 0x00]);
    let je_f = s2.len() - 1;
    s2.extend_from_slice(&[0x41, 0xFF, 0xC2, 0xEB]);
    s2.push((nloop as isize - (s2.len() as isize + 1)) as i8 as u8);
    let fnd = s2.len();
    s2[je_f] = (fnd - (je_f + 1)) as u8;
    s2.extend_from_slice(&[0x44, 0x8B, 0x42, 0x24, 0x4D, 0x01, 0xE8, 0x47, 0x0F, 0xB7, 0x14, 0x50]);
    s2.extend_from_slice(&[0x44, 0x8B, 0x42, 0x1C, 0x4D, 0x01, 0xE8, 0x43, 0x8B, 0x04, 0x90, 0x4C, 0x01, 0xE8, 0xC3]);
    let nf = s2.len();
    s2[jae_nf] = (nf - (jae_nf + 1)) as u8;
    s2.extend_from_slice(&[0x31, 0xC0, 0xC3]);

    let main_pos = s2.len();
    let j_disp = (main_pos as i32) - (jmp_main as i32 + 4);
    s2[jmp_main..jmp_main + 4].copy_from_slice(&j_disp.to_le_bytes());

    let emit_call = |buf: &mut Vec<u8>, name: &[u8]| {
        buf.push(0xB9);
        buf.extend_from_slice(&fnv1a_32_ascii(name).to_le_bytes());
        buf.push(0xE8);
        let d = (resolve_pos as i32) - (buf.len() as i32 + 4);
        buf.extend_from_slice(&d.to_le_bytes());
    };

    // GetModuleFileNameW(0, [rsp+0x80], 260)
    emit_call(s2, b"GetModuleFileNameW");
    s2.extend_from_slice(&[0x31, 0xC9, 0x48, 0x8D, 0x94, 0x24, 0x80, 0x00, 0x00, 0x00]); // xor ecx, ecx; lea rdx, [rsp+0x80]
    s2.extend_from_slice(&[0x41, 0xB8, 0x04, 0x01, 0x00, 0x00, 0xFF, 0xD0]); // mov r8d, 260; call rax
    s2.extend_from_slice(&[0x85, 0xC0, 0x74, 0x00]);
    let jz_fail_1 = s2.len() - 1;

    // Copy path ([rsp+0x80]) to old_path ([rsp+0x2A0]) and append ".old\0"
    s2.extend_from_slice(&[0x48, 0x8D, 0xB4, 0x24, 0x80, 0x00, 0x00, 0x00]); // lea rsi, [rsp+0x80]
    s2.extend_from_slice(&[0x48, 0x8D, 0xBC, 0x24, 0xA0, 0x02, 0x00, 0x00]); // lea rdi, [rsp+0x2A0]
    s2.extend_from_slice(&[0x89, 0xC1, 0xF3, 0x66, 0xA5]); // mov ecx, eax; rep movsw
    // Append ".old\0" (0x002E, 0x006F, 0x006C, 0x0064, 0x0000)
    s2.extend_from_slice(&[0x48, 0xB8, 0x2E, 0x00, 0x6F, 0x00, 0x6C, 0x00, 0x64, 0x00, 0x48, 0x89, 0x07, 0x66, 0xC7, 0x47, 0x08, 0x00, 0x00]);

    // DeleteFileW(old_path)
    emit_call(s2, b"DeleteFileW");
    s2.extend_from_slice(&[0x48, 0x8D, 0x8C, 0x24, 0xA0, 0x02, 0x00, 0x00, 0xFF, 0xD0]);

    // CreateFileW(path, GENERIC_READ=0x80000000, SHARE=7, 0, OPEN_EXISTING=3, 0, 0) -> R14 = hFile
    emit_call(s2, b"CreateFileW");
    s2.extend_from_slice(&[0x48, 0x8D, 0x8C, 0x24, 0x80, 0x00, 0x00, 0x00]); // rcx = path
    s2.extend_from_slice(&[0xBA, 0x00, 0x00, 0x00, 0x80]); // rdx = GENERIC_READ
    s2.extend_from_slice(&[0x41, 0xB8, 0x07, 0x00, 0x00, 0x00, 0x45, 0x31, 0xC9]); // r8 = 7, r9 = 0
    s2.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x03, 0x00, 0x00, 0x00]); // OPEN_EXISTING
    s2.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x28, 0x00, 0x00, 0x00, 0x00]);
    s2.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xD0]);
    s2.extend_from_slice(&[0x48, 0x83, 0xF8, 0xFF, 0x74, 0x00]); // cmp rax, -1; je fail
    let je_fail_2 = s2.len() - 1;
    s2.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, rax (hFile)

    // GetFileSize(r14, 0) -> R15 = file_size
    emit_call(s2, b"GetFileSize");
    s2.extend_from_slice(&[0x4C, 0x89, 0xF1, 0x31, 0xD2, 0xFF, 0xD0, 0x49, 0x89, 0xC7]); // mov r15, rax

    // VirtualAlloc(0, r15, 0x3000, 4) -> R12 = file_buf
    emit_call(s2, b"VirtualAlloc");
    s2.extend_from_slice(&[0x31, 0xC9, 0x4C, 0x89, 0xFA, 0x41, 0xB8, 0x00, 0x30, 0x00, 0x00, 0x41, 0xB9, 0x04, 0x00, 0x00, 0x00, 0xFF, 0xD0]);
    s2.extend_from_slice(&[0x48, 0x85, 0xC0, 0x74, 0x00]);
    let jz_fail_3 = s2.len() - 1;
    s2.extend_from_slice(&[0x49, 0x89, 0xC4]); // mov r12, rax (file_buf)

    // ReadFile(r14, r12, r15d, [rsp+0x60], 0)
    emit_call(s2, b"ReadFile");
    s2.extend_from_slice(&[0x4C, 0x89, 0xF1, 0x4C, 0x89, 0xE2, 0x45, 0x89, 0xF8, 0x4C, 0x8D, 0x4C, 0x24, 0x60]);
    s2.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xD0]);

    // CloseHandle(r14)
    emit_call(s2, b"CloseHandle");
    s2.extend_from_slice(&[0x4C, 0x89, 0xF1, 0xFF, 0xD0]);

    // Generate fresh 64-bit random `new_delta` from RDTSC -> RAX, save in RSI
    s2.extend_from_slice(&[0x0F, 0x31, 0x48, 0xC1, 0xE2, 0x20, 0x48, 0x09, 0xD0]); // rdtsc; shl rdx, 32; or rax, rdx
    s2.extend_from_slice(&[0x48, 0xBA]);
    s2.extend_from_slice(&0x9E37_79B9_7F4A_7C15u64.to_le_bytes());
    s2.extend_from_slice(&[0x48, 0x0F, 0xAF, 0xC2, 0x48, 0x89, 0xC6]); // imul rax, rdx; mov rsi, rax

    // Update OBFK[92..100] (`morph_mask ^= new_delta`) inside file_buf (r12)
    s2.push(0xB9);
    s2.extend_from_slice(&(key_hdr_file_off + 92).to_le_bytes());
    s2.extend_from_slice(&[0x49, 0x31, 0x34, 0x0C]); // xor [r12 + rcx], rsi

    // XOR `.obfvm` bytes in file_buf ([r12 + enc_file_off .. +enc_len]) with `new_delta` (rotating 8 bits/byte)
    s2.push(0xBA);
    s2.extend_from_slice(&enc_file_off.to_le_bytes());
    s2.extend_from_slice(&[0x4D, 0x8D, 0x14, 0x14]); // lea r10, [r12 + rdx]
    s2.push(0xB9);
    s2.extend_from_slice(&enc_len.to_le_bytes());
    let xloop = s2.len();
    s2.extend_from_slice(&[0x41, 0x30, 0x32]); // xor [r10], sil
    s2.extend_from_slice(&[0x48, 0xC1, 0xCE, 0x08, 0x49, 0xFF, 0xC2, 0xFF, 0xC9, 0x75]); // ror rsi, 8; inc r10; dec ecx; jnz
    s2.push((xloop as isize - (s2.len() as isize + 1)) as i8 as u8);

    // MoveFileExW(path, old_path, MOVEFILE_REPLACE_EXISTING=1)
    emit_call(s2, b"MoveFileExW");
    s2.extend_from_slice(&[0x48, 0x8D, 0x8C, 0x24, 0x80, 0x00, 0x00, 0x00]);
    s2.extend_from_slice(&[0x48, 0x8D, 0x94, 0x24, 0xA0, 0x02, 0x00, 0x00]);
    s2.extend_from_slice(&[0x41, 0xB8, 0x01, 0x00, 0x00, 0x00, 0xFF, 0xD0]);
    s2.extend_from_slice(&[0x85, 0xC0, 0x74, 0x00]);
    let jz_fail_4 = s2.len() - 1;

    // CreateFileW(path, GENERIC_WRITE=0x40000000, 0, 0, CREATE_ALWAYS=2, 0x80, 0)
    emit_call(s2, b"CreateFileW");
    s2.extend_from_slice(&[0x48, 0x8D, 0x8C, 0x24, 0x80, 0x00, 0x00, 0x00]);
    s2.extend_from_slice(&[0xBA, 0x00, 0x00, 0x00, 0x40]); // GENERIC_WRITE
    s2.extend_from_slice(&[0x45, 0x31, 0xC0, 0x45, 0x31, 0xC9]); // r8=0, r9=0
    s2.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x02, 0x00, 0x00, 0x00]); // CREATE_ALWAYS
    s2.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x28, 0x80, 0x00, 0x00, 0x00]); // FILE_ATTRIBUTE_NORMAL
    s2.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x30, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xD0]);
    s2.extend_from_slice(&[0x48, 0x83, 0xF8, 0xFF, 0x74, 0x00]);
    let je_fail_5 = s2.len() - 1;
    s2.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, rax (hNew)

    // WriteFile(r14, r12, r15d, [rsp+0x60], 0)
    emit_call(s2, b"WriteFile");
    s2.extend_from_slice(&[0x4C, 0x89, 0xF1, 0x4C, 0x89, 0xE2, 0x45, 0x89, 0xF8, 0x4C, 0x8D, 0x4C, 0x24, 0x60]);
    s2.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00, 0xFF, 0xD0]);

    // CloseHandle(r14)
    emit_call(s2, b"CloseHandle");
    s2.extend_from_slice(&[0x4C, 0x89, 0xF1, 0xFF, 0xD0]);

    // Free file_buf
    let cleanup = s2.len();
    emit_call(s2, b"VirtualFree");
    s2.extend_from_slice(&[0x4C, 0x89, 0xE1, 0x31, 0xD2, 0x41, 0xB8, 0x00, 0x80, 0x00, 0x00, 0xFF, 0xD0]);

    let done = s2.len();
    s2[jz_fail_1] = (done - (jz_fail_1 + 1)) as u8;
    s2[je_fail_2] = (done - (je_fail_2 + 1)) as u8;
    s2[jz_fail_3] = (done - (jz_fail_3 + 1)) as u8;
    s2[jz_fail_4] = (cleanup - (jz_fail_4 + 1)) as u8;
    s2[je_fail_5] = (cleanup - (je_fail_5 + 1)) as u8;

    // Restore stack & registers
    s2.extend_from_slice(&[0x48, 0x89, 0xEC, 0x5D, 0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5E, 0x5B, 0x41, 0x58]);
}

/// Emits x64 code in Stage-2 to wipe the PE header (`ImageBase..ImageBase+0x400`) in memory
/// via `VirtualProtect` so memory dumpers (Scylla/PE-sieve) cannot reconstruct the PE.
fn emit_x64_pe_header_wipe(s2: &mut Vec<u8>) {
    s2.extend_from_slice(&[0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xE4, 0xF0, 0x48, 0x83, 0xEC, 0x40]);
    // ImageBase = PEB->ImageBaseAddress (gs:[0x60]+0x10)
    s2.extend_from_slice(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]); // mov rax, gs:[0x60]
    s2.extend_from_slice(&[0x4C, 0x8B, 0x70, 0x10]); // mov r14, [rax+0x10] (ImageBase)
    // kernel32 base into R13
    s2.extend_from_slice(&[0x48, 0x8B, 0x40, 0x18, 0x48, 0x8B, 0x40, 0x20, 0x48, 0x8B, 0x00, 0x48, 0x8B, 0x00]);
    s2.extend_from_slice(&[0x4C, 0x8B, 0x68, 0x20]); // mov r13, [rax+0x20]
    // Resolve VirtualProtect
    let vp_hash = fnv1a_32_ascii(b"VirtualProtect");
    emit_x64_inline_resolve(s2, vp_hash);
    s2.extend_from_slice(&[0x48, 0x85, 0xC0, 0x74, 0x26]); // test rax, rax; jz +38
    // VirtualProtect(ImageBase, 0x400, PAGE_READWRITE=4, &old)
    s2.extend_from_slice(&[0x4C, 0x89, 0xF1]); // mov rcx, r14
    s2.extend_from_slice(&[0xBA, 0x00, 0x04, 0x00, 0x00]); // mov edx, 0x400
    s2.extend_from_slice(&[0x41, 0xB8, 0x04, 0x00, 0x00, 0x00]); // mov r8d, 4
    s2.extend_from_slice(&[0x4C, 0x8D, 0x4C, 0x24, 0x30]); // lea r9, [rsp+0x30]
    s2.extend_from_slice(&[0xFF, 0xD0]); // call rax
    // Zero 0x400 bytes at ImageBase
    s2.extend_from_slice(&[0x4C, 0x89, 0xF7, 0xB9, 0x00, 0x04, 0x00, 0x00, 0x30, 0xC0]); // mov rdi, r14; mov ecx, 0x400; xor al, al
    s2.extend_from_slice(&[0xF3, 0xAA]); // rep stosb
    s2.extend_from_slice(&[0x48, 0x89, 0xEC, 0x5D]);
}

/// Emits a self-contained inline resolver for `r13 = dll_base`, `hash -> rax` (clobbers rax, rbx, rcx, rdx, r8, r9, r10, r11).
fn emit_x64_inline_resolve(buf: &mut Vec<u8>, target_hash: u32) {
    buf.extend_from_slice(&[0x41, 0x8B, 0x45, 0x3C]); // mov eax, [r13+0x3c]
    buf.extend_from_slice(&[0x41, 0x8B, 0x94, 0x05, 0x88, 0x00, 0x00, 0x00]);
    buf.extend_from_slice(&[0x4C, 0x01, 0xEA]);
    buf.extend_from_slice(&[0x44, 0x8B, 0x42, 0x18, 0x44, 0x8B, 0x4A, 0x20, 0x4D, 0x01, 0xE9]);
    buf.extend_from_slice(&[0x45, 0x31, 0xD2]);
    let nloop = buf.len();
    buf.extend_from_slice(&[0x45, 0x39, 0xC2, 0x73, 0x00]);
    let jae_nf = buf.len() - 1;
    buf.extend_from_slice(&[0x43, 0x8B, 0x1C, 0x91, 0x4C, 0x01, 0xEB]);
    buf.extend_from_slice(&[0xB8, 0xC5, 0x9D, 0x1C, 0x81]);
    let hloop = buf.len();
    buf.extend_from_slice(&[0x44, 0x0F, 0xB6, 0x1B, 0x45, 0x84, 0xDB, 0x74, 0x00]);
    let jz_hd = buf.len() - 1;
    buf.extend_from_slice(&[0x44, 0x31, 0xD8, 0x69, 0xC0, 0x93, 0x01, 0x00, 0x01, 0x48, 0xFF, 0xC3, 0xEB]);
    buf.push((hloop as isize - (buf.len() as isize + 1)) as i8 as u8);
    let hd = buf.len();
    buf[jz_hd] = (hd - (jz_hd + 1)) as u8;
    buf.push(0x3D);
    buf.extend_from_slice(&target_hash.to_le_bytes());
    buf.extend_from_slice(&[0x74, 0x05, 0x41, 0xFF, 0xC2, 0xEB]);
    buf.push((nloop as isize - (buf.len() as isize + 1)) as i8 as u8);
    buf.extend_from_slice(&[0x44, 0x8B, 0x42, 0x24, 0x4D, 0x01, 0xE8, 0x47, 0x0F, 0xB7, 0x14, 0x50]);
    buf.extend_from_slice(&[0x44, 0x8B, 0x42, 0x1C, 0x4D, 0x01, 0xE8, 0x43, 0x8B, 0x04, 0x90, 0x4C, 0x01, 0xE8, 0xEB, 0x02]);
    let nf = buf.len();
    buf[jae_nf] = (nf - (jae_nf + 1)) as u8;
    buf.extend_from_slice(&[0x31, 0xC0]);
}

/// Emits Stage-2 VEH On-Demand Page Decryption setup + embedded VEH handler.
/// Marks `.obfvm` as `PAGE_NOACCESS` and registers a `VectoredExceptionHandler`
/// that decrypts each 4-KB page lazily on first execution.
fn emit_x64_veh_setup(
    s2: &mut Vec<u8>,
    stage2_rva: u32,
    target_rva: u32,
    target_len: u32,
    tamper_bound_key: bool,
    key_prompt: bool,
) {
    // Compute unmasked rolling_key into R14, rolling_mul in R15
    s2.extend_from_slice(&[0x4D, 0x8B, 0x70, 0x0C]); // mov r14, [r8+12]
    if tamper_bound_key {
        s2.extend_from_slice(&[0x49, 0x31, 0xDE]); // xor r14, rbx
    }
    s2.extend_from_slice(&[0x49, 0x31, 0xF6]); // xor r14, rsi
    if key_prompt {
        s2.extend_from_slice(&[0x4D, 0x31, 0xE6]); // xor r14, r12
    }
    s2.extend_from_slice(&[0x4D, 0x8B, 0x78, 0x14]); // mov r15, [r8+20]

    // Jump over VEH data struct & VEH handler
    s2.push(0xE9);
    let jmp_setup_pos = s2.len();
    s2.extend_from_slice(&[0, 0, 0, 0]);

    // VEH State Struct (32 bytes):
    //   [0..8]   rolling_key
    //   [8..16]  rolling_mul
    //   [16..24] target_va (populated at runtime)
    //   [24..28] target_len
    //   [28..32] spinlock (0 = unlocked)
    let state_pos = s2.len();
    s2.extend_from_slice(&[0u8; 24]);
    s2.extend_from_slice(&target_len.to_le_bytes());
    s2.extend_from_slice(&0u32.to_le_bytes());

    // VEH Handler: LONG CALLBACK VehHandler(PEXCEPTION_POINTERS ExceptionInfo in RCX)
    let handler_pos = s2.len();
    let handler_rva = stage2_rva + handler_pos as u32;
    s2.extend_from_slice(&[0x48, 0x8B, 0x01]); // mov rax, [rcx] (ExceptionRecord)
    s2.extend_from_slice(&[0x81, 0x38, 0x05, 0x00, 0x00, 0xC0, 0x74, 0x03]); // cmp dword [rax], 0xC0000005; je +3
    s2.extend_from_slice(&[0x31, 0xC0, 0xC3]); // xor eax, eax (EXCEPTION_CONTINUE_SEARCH=0); ret

    // Check ExceptionInformation[1] ([rax+0x28]) if NumberParameters ([rax+0x18]) >= 2, else ExceptionAddress ([rax+0x10])
    s2.extend_from_slice(&[0x4C, 0x8B, 0x50, 0x10]); // mov r10, [rax+0x10] (ExceptionAddress)
    s2.extend_from_slice(&[0x83, 0x78, 0x18, 0x02, 0x72, 0x04]); // cmp dword [rax+0x18], 2; jb +4
    s2.extend_from_slice(&[0x4C, 0x8B, 0x50, 0x28]); // mov r10, [rax+0x28] (data fault addr)
    s2.extend_from_slice(&[0x48, 0x8D, 0x05]); // lea rax, [rip + disp(state_pos)]
    let st_disp = (state_pos as i32) - (s2.len() as i32 + 4);
    s2.extend_from_slice(&st_disp.to_le_bytes());
    s2.extend_from_slice(&[0x4C, 0x8B, 0x58, 0x10]); // mov r11, [rax+16] (target_va)
    s2.extend_from_slice(&[0x4D, 0x39, 0xDA, 0x73, 0x0F]); // cmp r10, r11; jae +15 (in_range_low)
    // Fallback to ExceptionAddress ([rcx]->ExceptionRecord + 0x10) if data addr wasn't in .obfvm
    s2.extend_from_slice(&[0x48, 0x8B, 0x11, 0x4C, 0x8B, 0x52, 0x10]); // mov rdx, [rcx]; mov r10, [rdx+0x10]
    s2.extend_from_slice(&[0x4D, 0x39, 0xDA, 0x73, 0x03]); // cmp r10, r11; jae +3
    s2.extend_from_slice(&[0x31, 0xC0, 0xC3]);
    s2.extend_from_slice(&[0x8B, 0x50, 0x18, 0x4C, 0x01, 0xDA]); // mov edx, [rax+24]; add rdx, r11
    s2.extend_from_slice(&[0x49, 0x39, 0xD2, 0x72, 0x03]); // cmp r10, rdx; jb +3
    s2.extend_from_slice(&[0x31, 0xC0, 0xC3]);

    // Save non-volatile registers & align stack
    s2.extend_from_slice(&[0x53, 0x56, 0x57, 0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57]);
    s2.extend_from_slice(&[0x48, 0x89, 0xE5, 0x48, 0x83, 0xE4, 0xF0, 0x48, 0x83, 0xEC, 0x40]);

    // R14 = state ptr, R15 = page_va = r10 & !0xFFF, R12 = page_index = (page_va - target_va) >> 12
    s2.extend_from_slice(&[0x49, 0x89, 0xC6]); // mov r14, rax
    s2.extend_from_slice(&[0x4D, 0x89, 0xD7, 0x49, 0x81, 0xE7, 0x00, 0xF0, 0xFF, 0xFF]); // mov r15, r10; and r15, -4096
    s2.extend_from_slice(&[0x4D, 0x89, 0xFC, 0x4D, 0x29, 0xDC, 0x49, 0xC1, 0xEC, 0x0C]); // mov r12, r15; sub r12, r11; shr r12, 12

    // Acquire spinlock [r14+28]
    let spin = s2.len();
    s2.extend_from_slice(&[0xF0, 0x41, 0x0F, 0xBA, 0x6E, 0x1C, 0x00, 0x73, 0x04, 0xF3, 0x90, 0xEB]); // lock bts dword [r14+28], 0; jnc +4; pause; jmp spin
    s2.push((spin as isize - (s2.len() as isize + 1)) as i8 as u8);

    // Resolve VirtualProtect via PEB->kernel32
    s2.extend_from_slice(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]);
    s2.extend_from_slice(&[0x48, 0x8B, 0x40, 0x18, 0x48, 0x8B, 0x40, 0x20, 0x48, 0x8B, 0x00, 0x48, 0x8B, 0x00]);
    s2.extend_from_slice(&[0x4C, 0x8B, 0x68, 0x20]); // r13 = k32
    emit_x64_inline_resolve(s2, fnv1a_32_ascii(b"VirtualProtect"));

    // VirtualProtect(r15 = page_va, 0x1000, PAGE_EXECUTE_READWRITE=0x40, [rsp+0x30])
    s2.extend_from_slice(&[0x4C, 0x89, 0xF9]); // mov rcx, r15
    s2.extend_from_slice(&[0xBA, 0x00, 0x10, 0x00, 0x00]); // mov edx, 0x1000
    s2.extend_from_slice(&[0x41, 0xB8, 0x40, 0x00, 0x00, 0x00]); // mov r8d, 0x40
    s2.extend_from_slice(&[0x4C, 0x8D, 0x4C, 0x24, 0x30]); // lea r9, [rsp+0x30]
    s2.extend_from_slice(&[0xFF, 0xD0]); // call rax

    // If oldProtect ([rsp+0x30]) == PAGE_EXECUTE_READWRITE (0x40), page already decrypted by another thread!
    s2.extend_from_slice(&[0x83, 0x7C, 0x24, 0x30, 0x40, 0x74, 0x00]);
    let jz_already = s2.len() - 1;

    // Decrypt min(0x1000, target_va + target_len - page_va) bytes at r15
    s2.extend_from_slice(&[0x41, 0x8B, 0x4E, 0x18, 0x49, 0x03, 0x4E, 0x10, 0x4C, 0x29, 0xF9]); // rcx = target_va + len - page_va
    s2.extend_from_slice(&[0x48, 0x81, 0xF9, 0x00, 0x10, 0x00, 0x00, 0x76, 0x05, 0xB9, 0x00, 0x10, 0x00, 0x00]); // min(rcx, 0x1000)

    // state = [r14] ^ (page_index << 32), mul = [r14+8]
    s2.extend_from_slice(&[0x49, 0xC1, 0xE4, 0x20, 0x49, 0x8B, 0x06, 0x4C, 0x31, 0xE0]); // rax = state
    s2.extend_from_slice(&[0x4D, 0x8B, 0x4E, 0x08]); // mov r9, [r14+8]
    s2.extend_from_slice(&[0x49, 0xBB]);
    s2.extend_from_slice(&0x9E37_79B9_7F4A_7C15u64.to_le_bytes());
    s2.extend_from_slice(&[0x4D, 0x89, 0xFA]); // mov r10, r15

    let ploop = s2.len();
    s2.extend_from_slice(&[0x49, 0x0F, 0xAF, 0xC1, 0x4C, 0x01, 0xD8]);
    s2.extend_from_slice(&[0x48, 0x89, 0xC2, 0x48, 0xC1, 0xEA, 0x20, 0x48, 0x31, 0xD0]);
    s2.extend_from_slice(&[0x48, 0x89, 0xC2, 0x48, 0xC1, 0xEA, 0x30]);
    s2.extend_from_slice(&[0x41, 0x0F, 0xB6, 0x1A, 0x48, 0x31, 0xD8, 0x30, 0xF3, 0xC0, 0xCB, 0x03, 0x28, 0xD3, 0x41, 0x88, 0x1A]);
    s2.extend_from_slice(&[0x49, 0xFF, 0xC2, 0xFF, 0xC9, 0x75]);
    s2.push((ploop as isize - (s2.len() as isize + 1)) as i8 as u8);

    let already = s2.len();
    s2[jz_already] = (already - (jz_already + 1)) as u8;

    // Unlock spinlock [r14+28] = 0
    s2.extend_from_slice(&[0x41, 0xC7, 0x46, 0x1C, 0x00, 0x00, 0x00, 0x00]);
    s2.extend_from_slice(&[0x48, 0x89, 0xEC]);
    s2.extend_from_slice(&[0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5D, 0x5F, 0x5E, 0x5B]);
    s2.extend_from_slice(&[0xB8, 0xFF, 0xFF, 0xFF, 0xFF, 0xC3]); // mov eax, -1 (EXCEPTION_CONTINUE_EXECUTION); ret

    // Setup code (runs once in Stage-2)
    let setup_pos = s2.len();
    let j_disp = (setup_pos as i32) - (jmp_setup_pos as i32 + 4);
    s2[jmp_setup_pos..jmp_setup_pos + 4].copy_from_slice(&j_disp.to_le_bytes());

    // Populate state struct
    s2.extend_from_slice(&[0x48, 0x8D, 0x05]); // lea rax, [rip + disp(state_pos)]
    let st_disp2 = (state_pos as i32) - (s2.len() as i32 + 4);
    s2.extend_from_slice(&st_disp2.to_le_bytes());
    s2.extend_from_slice(&[0x4C, 0x89, 0x30, 0x4C, 0x89, 0x78, 0x08]); // [rax]=r14, [rax+8]=r15
    s2.extend_from_slice(&[0x4C, 0x8D, 0x15]); // lea r10, [rip + disp(target_rva)]
    let t_disp = (target_rva as i64 - (stage2_rva as i64 + s2.len() as i64 + 4)) as i32;
    s2.extend_from_slice(&t_disp.to_le_bytes());
    s2.extend_from_slice(&[0x4C, 0x89, 0x50, 0x10]); // [rax+16] = target_va

    // Save R8, RBX, RSI, R12 while calling ntdll!RtlAddVectoredExceptionHandler & kernel32!VirtualProtect
    s2.extend_from_slice(&[0x41, 0x50, 0x53, 0x56, 0x41, 0x54, 0x55, 0x48, 0x89, 0xE5, 0x48, 0x83, 0xE4, 0xF0, 0x48, 0x83, 0xEC, 0x40]);
    s2.extend_from_slice(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]);
    s2.extend_from_slice(&[0x48, 0x8B, 0x40, 0x18, 0x48, 0x8B, 0x40, 0x20, 0x48, 0x8B, 0x00]); // 2nd entry = ntdll.dll
    s2.extend_from_slice(&[0x4C, 0x8B, 0x68, 0x20]); // r13 = ntdll

    // ntdll!RtlAddVectoredExceptionHandler(1, veh_handler)
    emit_x64_inline_resolve(s2, fnv1a_32_ascii(b"RtlAddVectoredExceptionHandler"));
    s2.extend_from_slice(&[0xB9, 0x01, 0x00, 0x00, 0x00]); // mov ecx, 1
    s2.extend_from_slice(&[0x48, 0x8D, 0x15]); // lea rdx, [rip + disp(handler_rva)]
    let h_disp = (handler_rva as i64 - (stage2_rva as i64 + s2.len() as i64 + 4)) as i32;
    s2.extend_from_slice(&h_disp.to_le_bytes());
    s2.extend_from_slice(&[0xFF, 0xD0]);

    // Now resolve kernel32.dll (3rd entry) for VirtualProtect
    s2.extend_from_slice(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]);
    s2.extend_from_slice(&[0x48, 0x8B, 0x40, 0x18, 0x48, 0x8B, 0x40, 0x20, 0x48, 0x8B, 0x00, 0x48, 0x8B, 0x00]);
    s2.extend_from_slice(&[0x4C, 0x8B, 0x68, 0x20]); // r13 = k32

    // VirtualProtect(target_va, target_len, PAGE_NOACCESS=1, [rsp+0x30])
    emit_x64_inline_resolve(s2, fnv1a_32_ascii(b"VirtualProtect"));
    s2.extend_from_slice(&[0x48, 0x8D, 0x0D]); // lea rcx, [rip + disp(target_rva)]
    let t_disp2 = (target_rva as i64 - (stage2_rva as i64 + s2.len() as i64 + 4)) as i32;
    s2.extend_from_slice(&t_disp2.to_le_bytes());
    s2.push(0xBA);
    s2.extend_from_slice(&target_len.to_le_bytes());
    s2.extend_from_slice(&[0x41, 0xB8, 0x01, 0x00, 0x00, 0x00]); // PAGE_NOACCESS
    s2.extend_from_slice(&[0x4C, 0x8D, 0x4C, 0x24, 0x30]);
    s2.extend_from_slice(&[0xFF, 0xD0]);

    s2.extend_from_slice(&[0x48, 0x89, 0xEC, 0x5D, 0x41, 0x5C, 0x5E, 0x5B, 0x41, 0x58]);
}

/// Builds a standalone x64 TLS Callback (`void NTAPI TlsCb(PVOID, DWORD Reason, PVOID)`)
/// that runs BEFORE `AddressOfEntryPoint` on `DLL_PROCESS_ATTACH` (`Reason == 1`).
pub fn build_x64_tls_callback(anti_debug: bool, anti_vm: bool, anti_attach: bool) -> Vec<u8> {
    let mut c = Vec::with_capacity(200);
    // cmp edx, 1 (DLL_PROCESS_ATTACH); je +1; ret
    c.extend_from_slice(&[0x83, 0xFA, 0x01, 0x74, 0x01, 0xC3]);

    if anti_debug {
        // PEB.BeingDebugged & NtGlobalFlag
        c.extend_from_slice(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]);
        c.extend_from_slice(&[0x80, 0x78, 0x02, 0x00, 0x74, 0x02, 0x0F, 0x0B]); // cmp byte [rax+2], 0; je +2; ud2
        c.extend_from_slice(&[0xF6, 0x80, 0xBC, 0x00, 0x00, 0x00, 0x70, 0x74, 0x02, 0x0F, 0x0B]);
        c.extend_from_slice(&[0xB8, 0xD4, 0x02, 0xFE, 0x7F, 0xF6, 0x00, 0x01, 0x74, 0x02, 0x0F, 0x0B]);
    }

    if anti_vm {
        c.extend_from_slice(&[0x53, 0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0xA2, 0x0F, 0xBA, 0xE1, 0x1F, 0x73, 0x28]);
        c.extend_from_slice(&[0xB8, 0x00, 0x00, 0x00, 0x40, 0x0F, 0xA2]);
        c.extend_from_slice(&[0x81, 0xFB, 0x56, 0x4D, 0x77, 0x61, 0x74, 0x1C]);
        c.extend_from_slice(&[0x81, 0xFB, 0x56, 0x42, 0x6F, 0x78, 0x74, 0x14]);
        c.extend_from_slice(&[0x81, 0xFB, 0x4B, 0x56, 0x4D, 0x4B, 0x74, 0x0C]);
        c.extend_from_slice(&[0x81, 0xFB, 0x54, 0x43, 0x47, 0x54, 0x74, 0x04]);
        c.extend_from_slice(&[0x81, 0xFB, 0x58, 0x65, 0x6E, 0x56, 0x75, 0x02, 0x0F, 0x0B]);
        c.push(0x5B);
    }

    if anti_attach {
        emit_x64_anti_attach(&mut c);
    }

    c.push(0xC3); // ret
    c
}

/// Builds a compact (~220-byte) Inline x64 ObfVM Bytecode Dispatcher.
/// Input: `R10 = pointer to opcode-permuted ObfVM bytecode`.
/// Supports: `Nop(0), MovRR(1), MovRI(2), AddRR(3), AddRI(4), SubRR(5), SubRI(6),
/// XorRR(7), XorRI(8), AndRR(9), AndRI(10), OrRR(11), OrRI(12), Ret(21), Halt(24)`.
pub fn build_x64_vm_dispatcher(dispatcher_rva: u32, inv_map_rva: u32) -> Vec<u8> {
    let mut c = Vec::with_capacity(280);
    // Save callee-saved + allocate 128 bytes for VR[0..16]
    c.extend_from_slice(&[0x53, 0x55, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57]);
    c.extend_from_slice(&[0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00]); // sub rsp, 128

    // Initialize VR[0..3] (RAX, RCX, RDX, RBX) and VR[8..9] (R8, R9)
    c.extend_from_slice(&[0x48, 0x89, 0x04, 0x24]); // [rsp+0] = rax
    c.extend_from_slice(&[0x48, 0x89, 0x4C, 0x24, 0x08]); // [rsp+8] = rcx
    c.extend_from_slice(&[0x48, 0x89, 0x54, 0x24, 0x10]); // [rsp+16] = rdx
    c.extend_from_slice(&[0x48, 0x89, 0x5C, 0x24, 0x18]); // [rsp+24] = rbx
    c.extend_from_slice(&[0x4C, 0x89, 0x44, 0x24, 0x40]); // [rsp+64] = r8
    c.extend_from_slice(&[0x4C, 0x89, 0x4C, 0x24, 0x48]); // [rsp+72] = r9

    // R11 = inv_map_ptr
    c.extend_from_slice(&[0x4C, 0x8D, 0x1D]);
    let disp = (inv_map_rva as i64 - (dispatcher_rva as i64 + c.len() as i64 + 4)) as i32;
    c.extend_from_slice(&disp.to_le_bytes());

    let vloop = c.len();
    // movzx eax, byte [r10]; inc r10; movzx eax, byte [r11 + rax]
    c.extend_from_slice(&[0x41, 0x0F, 0xB6, 0x02, 0x49, 0xFF, 0xC2, 0x41, 0x0F, 0xB6, 0x04, 0x03]);
    // if al == 0 (Nop): jmp vloop
    c.extend_from_slice(&[0x84, 0xC0, 0x74]);
    c.push((vloop as isize - (c.len() as isize + 1)) as i8 as u8);
    // if al == 21 (Ret) or al == 24 (Halt): jmp vdone
    c.extend_from_slice(&[0x3C, 21, 0x74, 0x00]);
    let jz_ret = c.len() - 1;
    c.extend_from_slice(&[0x3C, 24, 0x74, 0x00]);
    let jz_halt = c.len() - 1;

    // Read packed operand byte into BL: movzx ebx, byte [r10]; inc r10
    c.extend_from_slice(&[0x41, 0x0F, 0xB6, 0x1A, 0x49, 0xFF, 0xC2]);
    // d = bl >> 4 (in R8D)
    c.extend_from_slice(&[0x41, 0x89, 0xD8, 0x41, 0xC1, 0xE8, 0x04]);

    // Check if RR (odd opcode) vs RI (even opcode): test al, 1; jz is_ri
    c.extend_from_slice(&[0xA8, 0x01, 0x74, 0x00]);
    let jz_ri = c.len() - 1;

    // RR: s = bl & 0xF -> RDX = VR[s]
    c.extend_from_slice(&[0x83, 0xE3, 0x0F, 0x48, 0x8B, 0x14, 0xDC, 0xEB, 0x00]);
    let jmp_exec_from_rr = c.len() - 1;

    // RI: sz = bl & 3
    let is_ri = c.len();
    c[jz_ri] = (is_ri - (jz_ri + 1)) as u8;
    c.extend_from_slice(&[0x83, 0xE3, 0x03, 0x85, 0xDB, 0x75, 0x0A]); // and ebx, 3; test ebx, ebx; jnz +10
    // sz == 0 (i8): movsx rdx, byte [r10]; inc r10; jmp exec
    c.extend_from_slice(&[0x49, 0x0F, 0xBE, 0x12, 0x49, 0xFF, 0xC2, 0xEB, 0x00]);
    let jmp_exec_i8 = c.len() - 1;
    // sz == 1 (i32) vs 2 (i64)
    c.extend_from_slice(&[0x83, 0xFB, 0x01, 0x75, 0x0C]); // cmp ebx, 1; jnz +12
    c.extend_from_slice(&[0x49, 0x63, 0x12, 0x49, 0x83, 0xC2, 0x04, 0xEB, 0x00]); // movsxd rdx, [r10]; add r10, 4; jmp exec
    let jmp_exec_i32 = c.len() - 1;
    c.extend_from_slice(&[0x49, 0x8B, 0x12, 0x49, 0x83, 0xC2, 0x08]); // mov rdx, [r10]; add r10, 8

    let exec_op = c.len();
    c[jmp_exec_from_rr] = (exec_op - (jmp_exec_from_rr + 1)) as u8;
    c[jmp_exec_i8] = (exec_op - (jmp_exec_i8 + 1)) as u8;
    c[jmp_exec_i32] = (exec_op - (jmp_exec_i32 + 1)) as u8;

    // Dispatch arithmetic/logic op (AL = 1..12, RDX = rhs, R8 = dst_idx):
    // op_group = (al - 1) >> 1: 0=Mov, 1=Add, 2=Sub, 3=Xor, 4=And, 5=Or
    c.extend_from_slice(&[0xFE, 0xC8, 0xD0, 0xE8]); // dec al; shr al, 1
    // cmp al, 0 (Mov)
    c.extend_from_slice(&[0x3C, 0x00, 0x75, 0x06, 0x4A, 0x89, 0x14, 0xC4, 0xEB]);
    c.push((vloop as isize - (c.len() as isize + 1)) as i8 as u8);
    // cmp al, 1 (Add)
    c.extend_from_slice(&[0x3C, 0x01, 0x75, 0x06, 0x4A, 0x01, 0x14, 0xC4, 0xEB]);
    c.push((vloop as isize - (c.len() as isize + 1)) as i8 as u8);
    // cmp al, 2 (Sub)
    c.extend_from_slice(&[0x3C, 0x02, 0x75, 0x06, 0x4A, 0x29, 0x14, 0xC4, 0xEB]);
    c.push((vloop as isize - (c.len() as isize + 1)) as i8 as u8);
    // cmp al, 3 (Xor)
    c.extend_from_slice(&[0x3C, 0x03, 0x75, 0x06, 0x4A, 0x31, 0x14, 0xC4, 0xEB]);
    c.push((vloop as isize - (c.len() as isize + 1)) as i8 as u8);
    // cmp al, 4 (And)
    c.extend_from_slice(&[0x3C, 0x04, 0x75, 0x06, 0x4A, 0x21, 0x14, 0xC4, 0xEB]);
    c.push((vloop as isize - (c.len() as isize + 1)) as i8 as u8);
    // Or (5)
    c.extend_from_slice(&[0x4A, 0x09, 0x14, 0xC4, 0xEB]);
    c.push((vloop as isize - (c.len() as isize + 1)) as i8 as u8);

    let vdone = c.len();
    c[jz_ret] = (vdone - (jz_ret + 1)) as u8;
    c[jz_halt] = (vdone - (jz_halt + 1)) as u8;

    // RAX = VR[0]
    c.extend_from_slice(&[0x48, 0x8B, 0x04, 0x24]);
    c.extend_from_slice(&[0x48, 0x81, 0xC4, 0x80, 0x00, 0x00, 0x00]);
    c.extend_from_slice(&[0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C, 0x5F, 0x5E, 0x5D, 0x5B, 0xC3]);
    c
}

fn fnv1a_32_ascii(s: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for &b in s {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Emits position-independent x64 code that:
/// 1. Resolves kernel32.dll via PEB->Ldr->InMemoryOrderModuleList.
/// 2. Calls AllocConsole, GetStdHandle(-11/-10), WriteFile (ASCII "OBFVM" + "enter the key: "), ReadFile.
/// 3. Computes 64-bit FNV-1a of the entered key (stripped of CR/LF) into R12.
fn emit_x64_key_prompt(s2: &mut Vec<u8>, anti_pipe_oracle: bool) {
    const BANNER: &[u8] = b"\r\n   ____  ____  ________    ____  ___\r\n  / __ \\/ __ )/ ____/ |  / /  |/  /\r\n / / / / __  / /_   | | / / /|_/ / \r\n/ /_/ / /_/ / __/   | |/ / /  / /  \r\n\\____/_____/_/      |___/_/  /_/   \r\n\r\nenter the key: ";

    // Preserve RSI (poison), R13..R15; align stack
    s2.extend_from_slice(&[0x56, 0x55, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57]); // push rsi, rbp, r13, r14, r15
    s2.extend_from_slice(&[0x48, 0x89, 0xE5]); // mov rbp, rsp
    s2.extend_from_slice(&[0x48, 0x83, 0xE4, 0xF0]); // and rsp, -16
    s2.extend_from_slice(&[0x48, 0x83, 0xEC, 0x70]); // sub rsp, 0x70

    // Find kernel32.dll base via PEB
    s2.extend_from_slice(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]); // mov rax, gs:[0x60]
    s2.extend_from_slice(&[0x48, 0x8B, 0x40, 0x18]); // mov rax, [rax+0x18] (Ldr)
    s2.extend_from_slice(&[0x48, 0x8B, 0x40, 0x20]); // mov rax, [rax+0x20] (exe)
    s2.extend_from_slice(&[0x48, 0x8B, 0x00]);       // mov rax, [rax] (ntdll)
    s2.extend_from_slice(&[0x48, 0x8B, 0x00]);       // mov rax, [rax] (kernel32)
    s2.extend_from_slice(&[0x4C, 0x8B, 0x68, 0x20]); // mov r13, [rax+0x20] (DllBase)

    // Jump over inline data (banner) and helper (resolve_proc)
    s2.extend_from_slice(&[0xE9]);
    let jmp_main_disp_pos = s2.len();
    s2.extend_from_slice(&[0, 0, 0, 0]);

    let banner_pos = s2.len();
    s2.extend_from_slice(BANNER);

    // resolve_proc(r13 = base, ecx = fnv1a_32_hash) -> rax
    let resolve_pos = s2.len();
    s2.extend_from_slice(&[0x41, 0x8B, 0x45, 0x3C]); // mov eax, [r13+0x3c]
    s2.extend_from_slice(&[0x41, 0x8B, 0x94, 0x05, 0x88, 0x00, 0x00, 0x00]); // mov edx, [r13+rax+0x88]
    s2.extend_from_slice(&[0x4C, 0x01, 0xEA]); // add rdx, r13
    s2.extend_from_slice(&[0x44, 0x8B, 0x42, 0x18]); // mov r8d, [rdx+0x18] (NumberOfNames)
    s2.extend_from_slice(&[0x44, 0x8B, 0x4A, 0x20]); // mov r9d, [rdx+0x20]
    s2.extend_from_slice(&[0x4D, 0x01, 0xE9]); // add r9, r13
    s2.extend_from_slice(&[0x45, 0x31, 0xD2]); // xor r10d, r10d
    let nloop = s2.len();
    s2.extend_from_slice(&[0x45, 0x39, 0xC2, 0x73, 0x00]); // cmp r10d, r8d; jae not_found
    let jae_not_found_patch = s2.len() - 1;
    s2.extend_from_slice(&[0x43, 0x8B, 0x1C, 0x91]); // mov ebx, [r9+r10*4]
    s2.extend_from_slice(&[0x4C, 0x01, 0xEB]); // add rbx, r13
    s2.extend_from_slice(&[0xB8, 0xC5, 0x9D, 0x1C, 0x81]); // mov eax, 0x811C9DC5
    let hloop = s2.len();
    s2.extend_from_slice(&[0x44, 0x0F, 0xB6, 0x1B]); // movzx r11d, byte ptr [rbx]
    s2.extend_from_slice(&[0x45, 0x84, 0xDB, 0x74, 0x00]); // test r11b, r11b; jz hdone
    let jz_hdone_patch = s2.len() - 1;
    s2.extend_from_slice(&[0x44, 0x31, 0xD8]); // xor eax, r11d
    s2.extend_from_slice(&[0x69, 0xC0, 0x93, 0x01, 0x00, 0x01]); // imul eax, eax, 0x01000193
    s2.extend_from_slice(&[0x48, 0xFF, 0xC3]); // inc rbx
    s2.push(0xEB);
    s2.push((hloop as isize - (s2.len() as isize + 1)) as i8 as u8);
    let hdone_pos = s2.len();
    s2[jz_hdone_patch] = (hdone_pos - (jz_hdone_patch + 1)) as u8;
    s2.extend_from_slice(&[0x39, 0xC8, 0x74, 0x00]); // cmp eax, ecx; je found
    let je_found_patch = s2.len() - 1;
    s2.extend_from_slice(&[0x41, 0xFF, 0xC2]); // inc r10d
    s2.push(0xEB);
    s2.push((nloop as isize - (s2.len() as isize + 1)) as i8 as u8);
    // found:
    let found_pos = s2.len();
    s2[je_found_patch] = (found_pos - (je_found_patch + 1)) as u8;
    s2.extend_from_slice(&[0x44, 0x8B, 0x42, 0x24]); // mov r8d, [rdx+0x24]
    s2.extend_from_slice(&[0x4D, 0x01, 0xE8]); // add r8, r13
    s2.extend_from_slice(&[0x47, 0x0F, 0xB7, 0x14, 0x50]); // movzx r10d, word ptr [r8+r10*2]
    s2.extend_from_slice(&[0x44, 0x8B, 0x42, 0x1C]); // mov r8d, [rdx+0x1c]
    s2.extend_from_slice(&[0x4D, 0x01, 0xE8]); // add r8, r13
    s2.extend_from_slice(&[0x43, 0x8B, 0x04, 0x90]); // mov eax, [r8+r10*4]
    s2.extend_from_slice(&[0x4C, 0x01, 0xE8]); // add rax, r13
    s2.push(0xC3); // ret
    // not_found:
    let not_found_pos = s2.len();
    s2[jae_not_found_patch] = (not_found_pos - (jae_not_found_patch + 1)) as u8;
    s2.extend_from_slice(&[0x31, 0xC0, 0xC3]); // xor eax, eax; ret

    // Main prompt execution
    let main_pos = s2.len();
    let jmp_disp = (main_pos as i32) - (jmp_main_disp_pos as i32 + 4);
    s2[jmp_main_disp_pos..jmp_main_disp_pos + 4].copy_from_slice(&jmp_disp.to_le_bytes());

    let emit_call_resolve = |buf: &mut Vec<u8>, name: &[u8]| {
        buf.push(0xB9); // mov ecx, hash
        buf.extend_from_slice(&fnv1a_32_ascii(name).to_le_bytes());
        buf.push(0xE8);
        let disp = (resolve_pos as i32) - (buf.len() as i32 + 4);
        buf.extend_from_slice(&disp.to_le_bytes());
    };

    // AllocConsole() -> save BOOL result at [rsp+0x64]
    s2.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x64, 0x00, 0x00, 0x00, 0x00]);
    emit_call_resolve(s2, b"AllocConsole");
    s2.extend_from_slice(&[0x48, 0x85, 0xC0, 0x74, 0x06, 0xFF, 0xD0, 0x89, 0x44, 0x24, 0x64]); // test rax, rax; jz +6; call rax; mov [rsp+0x64], eax

    // GetStdHandle(-11) -> R14
    emit_call_resolve(s2, b"GetStdHandle");
    s2.extend_from_slice(&[0xB9, 0xF5, 0xFF, 0xFF, 0xFF]); // mov ecx, -11
    s2.extend_from_slice(&[0xFF, 0xD0, 0x49, 0x89, 0xC6]); // call rax; mov r14, rax

    // GetStdHandle(-10) -> R15
    emit_call_resolve(s2, b"GetStdHandle");
    s2.extend_from_slice(&[0xB9, 0xF6, 0xFF, 0xFF, 0xFF]); // mov ecx, -10
    s2.extend_from_slice(&[0xFF, 0xD0, 0x49, 0x89, 0xC7]); // call rax; mov r15, rax

    // WriteFile(r14, banner, BANNER.len(), [rsp+0x60], 0)
    emit_call_resolve(s2, b"WriteFile");
    s2.extend_from_slice(&[0x4C, 0x89, 0xF1]); // mov rcx, r14
    s2.extend_from_slice(&[0x48, 0x8D, 0x15]); // lea rdx, [rip + banner]
    let b_disp = (banner_pos as i32) - (s2.len() as i32 + 4);
    s2.extend_from_slice(&b_disp.to_le_bytes());
    s2.push(0x41);
    s2.push(0xB8); // mov r8d, BANNER.len()
    s2.extend_from_slice(&(BANNER.len() as u32).to_le_bytes());
    s2.extend_from_slice(&[0x4C, 0x8D, 0x4C, 0x24, 0x60]); // lea r9, [rsp+0x60]
    s2.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]); // mov qword [rsp+0x20], 0
    s2.extend_from_slice(&[0xFF, 0xD0]); // call rax

    // ReadFile(r15, [rsp+0x28], 48, [rsp+0x60], 0)
    emit_call_resolve(s2, b"ReadFile");
    s2.extend_from_slice(&[0x4C, 0x89, 0xF9]); // mov rcx, r15
    s2.extend_from_slice(&[0x48, 0x8D, 0x54, 0x24, 0x28]); // lea rdx, [rsp+0x28]
    s2.extend_from_slice(&[0x41, 0xB8, 0x30, 0x00, 0x00, 0x00]); // mov r8d, 48
    s2.extend_from_slice(&[0x4C, 0x8D, 0x4C, 0x24, 0x60]); // lea r9, [rsp+0x60]
    s2.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]); // mov qword [rsp+0x20], 0
    s2.extend_from_slice(&[0xFF, 0xD0]); // call rax

    // Compute FNV-1a 64-bit of [rsp+0x28] (until CR/LF/NUL or max 48) into R12
    s2.extend_from_slice(&[0x49, 0xBC]); // mov r12, 0xCBF29CE484222325
    s2.extend_from_slice(&0xCBF2_9CE4_8422_2325u64.to_le_bytes());
    s2.extend_from_slice(&[0x49, 0xBB]); // mov r11, 0x00000100000001B3
    s2.extend_from_slice(&0x0000_0100_0000_01B3u64.to_le_bytes());
    s2.extend_from_slice(&[0x48, 0x8D, 0x74, 0x24, 0x28]); // lea rsi, [rsp+0x28]
    s2.extend_from_slice(&[0x8B, 0x4C, 0x24, 0x60]); // mov ecx, [rsp+0x60]
    let kloop = s2.len();
    s2.extend_from_slice(&[0x85, 0xC9, 0x74, 0x00]); // test ecx, ecx; jz kdone
    let jz_k1 = s2.len() - 1;
    s2.extend_from_slice(&[0x0F, 0xB6, 0x06]); // movzx eax, byte ptr [rsi]
    s2.extend_from_slice(&[0x3C, 0x0D, 0x74, 0x00]); // cmp al, 0x0D; je kdone
    let jz_k2 = s2.len() - 1;
    s2.extend_from_slice(&[0x3C, 0x0A, 0x74, 0x00]); // cmp al, 0x0A; je kdone
    let jz_k3 = s2.len() - 1;
    s2.extend_from_slice(&[0x49, 0x31, 0xC4]); // xor r12, rax
    s2.extend_from_slice(&[0x4D, 0x0F, 0xAF, 0xE3]); // imul r12, r11
    s2.extend_from_slice(&[0x48, 0xFF, 0xC6, 0xFF, 0xC9]); // inc rsi; dec ecx
    s2.push(0xEB);
    s2.push((kloop as isize - (s2.len() as isize + 1)) as i8 as u8);
    let kdone = s2.len();
    s2[jz_k1] = (kdone - (jz_k1 + 1)) as u8;
    s2[jz_k2] = (kdone - (jz_k2 + 1)) as u8;
    s2[jz_k3] = (kdone - (jz_k3 + 1)) as u8;

    if anti_pipe_oracle {
        // GetConsoleMode(r15 = hIn, [rsp+0x60]) MUST run BEFORE FreeConsole()!
        emit_call_resolve(s2, b"GetConsoleMode");
        s2.extend_from_slice(&[0x4C, 0x89, 0xF9, 0x48, 0x8D, 0x54, 0x24, 0x60]); // mov rcx, r15; lea rdx, [rsp+0x60]
        s2.extend_from_slice(&[0xFF, 0xD0, 0x85, 0xC0, 0x75, 0x0D]); // call rax; test eax, eax; jnz +13
        s2.extend_from_slice(&[0x49, 0xB8, 0x01, 0x00, 0x37, 0x13, 0xFE, 0xCA, 0xAD, 0xDE]); // mov r8, 0xDEADCAFE13370001
        s2.extend_from_slice(&[0x4D, 0x31, 0xC4]); // xor r12, r8
    }

    // If AllocConsole() created a new console (GUI app), close it with FreeConsole()
    s2.extend_from_slice(&[0x83, 0x7C, 0x24, 0x64, 0x00, 0x74, 0x11]); // cmp dword [rsp+0x64], 0; je +17
    emit_call_resolve(s2, b"FreeConsole");
    s2.extend_from_slice(&[0x48, 0x85, 0xC0, 0x74, 0x02, 0xFF, 0xD0]); // test rax, rax; jz +2; call rax

    // Restore stack and preserved registers
    s2.extend_from_slice(&[0x48, 0x89, 0xEC]); // mov rsp, rbp
    s2.extend_from_slice(&[0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x5D, 0x5E]); // pop r15, r14, r13, rbp, rsi
}

/// Calls ntdll!NtSetInformationThread(-2, ThreadHideFromDebugger=0x11, NULL, 0)
/// via PEB->Ldr->InMemoryOrderModuleList (2nd entry = ntdll.dll).
fn emit_x64_anti_attach(s2: &mut Vec<u8>) {
    s2.extend_from_slice(&[0x56, 0x55, 0x41, 0x55]); // push rsi, rbp, r13
    s2.extend_from_slice(&[0x48, 0x89, 0xE5, 0x48, 0x83, 0xE4, 0xF0, 0x48, 0x83, 0xEC, 0x30]);

    // 2nd entry in InMemoryOrderModuleList is ntdll.dll
    s2.extend_from_slice(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]); // mov rax, gs:[0x60]
    s2.extend_from_slice(&[0x48, 0x8B, 0x40, 0x18, 0x48, 0x8B, 0x40, 0x20, 0x48, 0x8B, 0x00]);
    s2.extend_from_slice(&[0x4C, 0x8B, 0x68, 0x20]); // mov r13, [rax+0x20] (ntdll base)

    // Walk ntdll exports for NtSetInformationThread
    let target_hash = fnv1a_32_ascii(b"NtSetInformationThread");
    s2.extend_from_slice(&[0x41, 0x8B, 0x45, 0x3C]); // mov eax, [r13+0x3c]
    s2.extend_from_slice(&[0x41, 0x8B, 0x94, 0x05, 0x88, 0x00, 0x00, 0x00]);
    s2.extend_from_slice(&[0x4C, 0x01, 0xEA]); // add rdx, r13
    s2.extend_from_slice(&[0x44, 0x8B, 0x42, 0x18, 0x44, 0x8B, 0x4A, 0x20, 0x4D, 0x01, 0xE9]);
    s2.extend_from_slice(&[0x45, 0x31, 0xD2]); // xor r10d, r10d
    let nloop = s2.len();
    s2.extend_from_slice(&[0x45, 0x39, 0xC2, 0x73, 0x00]);
    let jae_done = s2.len() - 1;
    s2.extend_from_slice(&[0x43, 0x8B, 0x1C, 0x91, 0x4C, 0x01, 0xEB]);
    s2.extend_from_slice(&[0xB8, 0xC5, 0x9D, 0x1C, 0x81]);
    let hloop = s2.len();
    s2.extend_from_slice(&[0x44, 0x0F, 0xB6, 0x1B, 0x45, 0x84, 0xDB, 0x74, 0x00]);
    let jz_hd = s2.len() - 1;
    s2.extend_from_slice(&[0x44, 0x31, 0xD8, 0x69, 0xC0, 0x93, 0x01, 0x00, 0x01, 0x48, 0xFF, 0xC3, 0xEB]);
    s2.push((hloop as isize - (s2.len() as isize + 1)) as i8 as u8);
    let hd = s2.len();
    s2[jz_hd] = (hd - (jz_hd + 1)) as u8;
    s2.push(0x3D);
    s2.extend_from_slice(&target_hash.to_le_bytes());
    s2.extend_from_slice(&[0x74, 0x05, 0x41, 0xFF, 0xC2, 0xEB]);
    s2.push((nloop as isize - (s2.len() as isize + 1)) as i8 as u8);

    // Found: resolve and call NtSetInformationThread(-2, 0x11, 0, 0)
    s2.extend_from_slice(&[0x44, 0x8B, 0x42, 0x24, 0x4D, 0x01, 0xE8, 0x47, 0x0F, 0xB7, 0x14, 0x50]);
    s2.extend_from_slice(&[0x44, 0x8B, 0x42, 0x1C, 0x4D, 0x01, 0xE8, 0x43, 0x8B, 0x04, 0x90, 0x4C, 0x01, 0xE8]);
    s2.extend_from_slice(&[0x48, 0xC7, 0xC1, 0xFE, 0xFF, 0xFF, 0xFF]); // mov rcx, -2
    s2.extend_from_slice(&[0xBA, 0x11, 0x00, 0x00, 0x00]); // mov edx, 0x11 (ThreadHideFromDebugger)
    s2.extend_from_slice(&[0x45, 0x31, 0xC0, 0x45, 0x31, 0xC9]); // xor r8d, r8d; xor r9d, r9d
    s2.extend_from_slice(&[0xFF, 0xD0]); // call rax

    let done = s2.len();
    s2[jae_done] = (done - (jae_done + 1)) as u8;

    s2.extend_from_slice(&[0x48, 0x89, 0xEC, 0x41, 0x5D, 0x5D, 0x5E]);
}

/// Checks hardware debug registers DR0..DR3 and DR7 via `ntdll!NtGetContextThread(-2, &CONTEXT)`
/// (`CONTEXT_DEBUG_REGISTERS = 0x100010`). Silently poisons `RSI |= 1` if any HWBP is active.
fn emit_x64_hwbp_check(s2: &mut Vec<u8>) {
    s2.extend_from_slice(&[0x55, 0x41, 0x55]); // push rbp; push r13
    s2.extend_from_slice(&[0x48, 0x89, 0xE5, 0x48, 0x83, 0xE4, 0xF0]); // mov rbp, rsp; and rsp, -16
    s2.extend_from_slice(&[0x48, 0x81, 0xEC, 0x00, 0x05, 0x00, 0x00]); // sub rsp, 0x500 (16-byte aligned CONTEXT)

    // ntdll base -> R13
    s2.extend_from_slice(&[0x65, 0x48, 0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00]);
    s2.extend_from_slice(&[0x48, 0x8B, 0x40, 0x18, 0x48, 0x8B, 0x40, 0x20, 0x48, 0x8B, 0x00]);
    s2.extend_from_slice(&[0x4C, 0x8B, 0x68, 0x20]); // mov r13, [rax+0x20]

    emit_x64_inline_resolve(s2, fnv1a_32_ascii(b"NtGetContextThread"));
    s2.extend_from_slice(&[0x48, 0x85, 0xC0, 0x74, 0x3C]); // test rax, rax; jz +60
    // CONTEXT starts at [rsp+0x30]; ContextFlags at +0x30 = [rsp+0x60] = 0x100010
    s2.extend_from_slice(&[0xC7, 0x44, 0x24, 0x60, 0x10, 0x00, 0x10, 0x00]);
    s2.extend_from_slice(&[0x48, 0xC7, 0xC1, 0xFE, 0xFF, 0xFF, 0xFF]); // mov rcx, -2 (GetCurrentThread)
    s2.extend_from_slice(&[0x48, 0x8D, 0x54, 0x24, 0x30]); // lea rdx, [rsp+0x30]
    s2.extend_from_slice(&[0xFF, 0xD0]); // call rax
    // Check DR0..DR3 ([rsp+0x78, +0x80, +0x88, +0x90]) and DR7 ([rsp+0xA0] & 0xFF)
    s2.extend_from_slice(&[0x48, 0x8B, 0x44, 0x24, 0x78]);
    s2.extend_from_slice(&[0x48, 0x0B, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00]);
    s2.extend_from_slice(&[0x48, 0x0B, 0x84, 0x24, 0x88, 0x00, 0x00, 0x00]);
    s2.extend_from_slice(&[0x48, 0x0B, 0x84, 0x24, 0x90, 0x00, 0x00, 0x00]);
    s2.extend_from_slice(&[0x48, 0x85, 0xC0, 0x74, 0x04, 0x48, 0x83, 0xCE, 0x01]); // test rax, rax; jz +4; or rsi, 1

    s2.extend_from_slice(&[0x48, 0x89, 0xEC, 0x41, 0x5D, 0x5D]);
}

fn emit_x64_polymorphic_junk(c: &mut Vec<u8>, seed: u64) {
    match seed % 3 {
        0 => {
            // Fake CALL mid-instruction anti-disassembly + opaque predicate
            c.extend_from_slice(&[0x48, 0x31, 0xC0, 0x48, 0x85, 0xC0, 0x74, 0x03, 0xE8, 0xDE, 0xAD]);
        }
        1 => {
            // Opaque non-zero test + fake JMP
            c.extend_from_slice(&[0x48, 0x31, 0xDB, 0x48, 0xFF, 0xC3, 0x75, 0x02, 0xEB, 0x07]);
        }
        _ => {
            // Register-neutral math + fake 0x0F 0x84 prefix
            c.extend_from_slice(&[0x48, 0x83, 0xC0, 0x00, 0x48, 0x39, 0xC0, 0x74, 0x02, 0x0F, 0x84]);
        }
    }
}

/// Builds a position-independent 32-bit x86 Stage-1 dynamic loader & multi-round decryptor
/// with silent anti-debug (PEB.BeingDebugged + NtGlobalFlag), RDTSC anti-emulation,
/// and polymorphic anti-disassembly.
pub fn build_x86_loader_stub(
    stub_rva: u32,
    key_hdr_rva: u32,
    target_rva: u32,
    target_len: u32,
    oep_rva: u32,
    anti_debug: bool,
    anti_vm: bool,
    mutate_stub: bool,
    key_prompt: bool,
) -> Vec<u8> {
    let mut c = Vec::with_capacity(180);

    // pushad; pushfd
    c.extend_from_slice(&[0x60, 0x9C]);

    if mutate_stub {
        // xor eax, eax; test eax, eax; jz +3; .byte 0xE8, 0xDE, 0xAD
        c.extend_from_slice(&[0x31, 0xC0, 0x85, 0xC0, 0x74, 0x03, 0xE8, 0xDE, 0xAD]);
    }

    // xor esi, esi (silent poison accumulator)
    c.extend_from_slice(&[0x31, 0xF6]);

    if anti_debug {
        // mov eax, fs:[0x30] (PEB)
        c.extend_from_slice(&[0x64, 0xA1, 0x30, 0x00, 0x00, 0x00]);
        // mov ecx, [eax+0x68] (NtGlobalFlag); and ecx, 0x70; or esi, ecx
        c.extend_from_slice(&[0x8B, 0x48, 0x68, 0x83, 0xE1, 0x70, 0x09, 0xCE]);
        // movzx eax, byte ptr [eax+2] (BeingDebugged); or esi, eax
        c.extend_from_slice(&[0x0F, 0xB6, 0x40, 0x02, 0x09, 0xC6]);
        // KUSER_SHARED_DATA.KdDebuggerEnabled (0x7FFE02D4) bit 0
        c.extend_from_slice(&[0xA0, 0xD4, 0x02, 0xFE, 0x7F, 0x24, 0x01, 0x0F, 0xB6, 0xC0, 0x09, 0xC6]);
    }

    // RDTSC anti-emulation (silent poison)
    c.extend_from_slice(&[0x0F, 0x31, 0x89, 0xC7]); // rdtsc; mov edi, eax
    c.extend_from_slice(&[0xB9, 0x10, 0x00, 0x00, 0x00, 0xF3, 0x90, 0x49, 0x75, 0xFB]);
    c.extend_from_slice(&[0x0F, 0x31, 0x29, 0xF8, 0x3D, 0x00, 0x00, 0x20, 0x00, 0x72, 0x03, 0x83, 0xCE, 0x01]);

    if anti_vm {
        // CPUID.1:ECX[31] -> CPUID.0x40000000:EBX vendor check (silent poison)
        c.extend_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0x0F, 0xA2]);
        c.extend_from_slice(&[0x0F, 0xBA, 0xE1, 0x1F, 0x73, 0x2A]);
        c.extend_from_slice(&[0xB8, 0x00, 0x00, 0x00, 0x40, 0x0F, 0xA2]);
        c.extend_from_slice(&[0x81, 0xFB, 0x56, 0x4D, 0x77, 0x61, 0x74, 0x1D]);
        c.extend_from_slice(&[0x81, 0xFB, 0x56, 0x42, 0x6F, 0x78, 0x74, 0x15]);
        c.extend_from_slice(&[0x81, 0xFB, 0x4B, 0x56, 0x4D, 0x4B, 0x74, 0x0D]);
        c.extend_from_slice(&[0x81, 0xFB, 0x54, 0x43, 0x47, 0x54, 0x74, 0x05]);
        c.extend_from_slice(&[0x81, 0xFB, 0x58, 0x65, 0x6E, 0x56, 0x75, 0x03]);
        c.extend_from_slice(&[0x83, 0xCE, 0x01]); // or esi, 1
    }

    if key_prompt {
        emit_x86_key_prompt(&mut c);
    }

    // call $+5; pop ebx (delta base)
    c.extend_from_slice(&[0xE8, 0x00, 0x00, 0x00, 0x00]);
    let next_rva = stub_rva as i32 + c.len() as i32;
    c.push(0x5B); // pop ebx

    // lea edx, [ebx + (key_hdr_rva - next_rva)]
    c.extend_from_slice(&[0x8D, 0x93]);
    c.extend_from_slice(&(key_hdr_rva as i32 - next_rva).to_le_bytes());

    // mov eax, [edx + 12] (rolling_key low 32); xor eax, esi (silent poison)
    c.extend_from_slice(&[0x8B, 0x42, 0x0C, 0x31, 0xF0]);
    // mov ebp, [edx + 20] (rolling_mul low 32); or ebp, 1
    c.extend_from_slice(&[0x8B, 0x6A, 0x14, 0x83, 0xCD, 0x01]);

    // lea edi, [ebx + (target_rva - next_rva)]
    c.extend_from_slice(&[0x8D, 0xBB]);
    c.extend_from_slice(&(target_rva as i32 - next_rva).to_le_bytes());

    // mov ecx, target_len
    c.push(0xB9);
    c.extend_from_slice(&target_len.to_le_bytes());

    // test ecx, ecx; jz done
    c.extend_from_slice(&[0x85, 0xC9, 0x74]);
    let jz_patch_idx = c.len();
    c.push(0x00);

    let loop_start = c.len();
    // imul eax, ebp
    c.extend_from_slice(&[0x0F, 0xAF, 0xC5]);
    // add eax, 0x9E3779B9
    c.extend_from_slice(&[0x05, 0xB9, 0x79, 0x37, 0x9E]);
    // mov edx, eax; shr edx, 16 (dl=k2, dh=k1)
    c.extend_from_slice(&[0x89, 0xC2, 0xC1, 0xEA, 0x10]);
    // movzx ebx, byte ptr [edi]; xor eax, ebx (ciphertext chaining)
    c.extend_from_slice(&[0x0F, 0xB6, 0x1F, 0x31, 0xD8]);
    // xor bl, dh; ror bl, 3; sub bl, dl; mov [edi], bl
    c.extend_from_slice(&[0x30, 0xF3, 0xC0, 0xCB, 0x03, 0x28, 0xD3, 0x88, 0x1F]);
    // inc edi; dec ecx; jnz loop_start
    c.push(0x47);
    c.push(0x49);
    c.push(0x75);
    let rel_loop = (loop_start as isize - (c.len() as isize + 1)) as i8;
    c.push(rel_loop as u8);

    let done_idx = c.len();
    c[jz_patch_idx] = (done_idx - (jz_patch_idx + 1)) as u8;

    // popfd; popad
    c.extend_from_slice(&[0x9D, 0x61]);

    // jmp oep_rva
    c.push(0xE9);
    let next_ip = stub_rva as i32 + c.len() as i32 + 4;
    c.extend_from_slice(&(oep_rva as i32 - next_ip).to_le_bytes());

    c
}

/// Emits position-independent 32-bit x86 code that resolves kernel32.dll via PEB,
/// calls AllocConsole, GetStdHandle, WriteFile (ASCII "OBFVM" + "enter the key: "), ReadFile,
/// computes FNV-1a 32-bit of the entered key, and XORs it into ESI.
fn emit_x86_key_prompt(c: &mut Vec<u8>) {
    const BANNER: &[u8] = b"\r\n   ____  ____  ________    ____  ___\r\n  / __ \\/ __ )/ ____/ |  / /  |/  /\r\n / / / / __  / /_   | | / / /|_/ / \r\n/ /_/ / /_/ / __/   | |/ / /  / /  \r\n\\____/_____/_/      |___/_/  /_/   \r\n\r\nenter the key: ";

    // push esi; push ebp; mov ebp, esp; sub esp, 0x50
    c.extend_from_slice(&[0x56, 0x55, 0x89, 0xE5, 0x83, 0xEC, 0x50]);

    // Find kernel32.dll base via 32-bit PEB
    c.extend_from_slice(&[0x64, 0xA1, 0x30, 0x00, 0x00, 0x00]); // mov eax, fs:[0x30]
    c.extend_from_slice(&[0x8B, 0x40, 0x0C]); // mov eax, [eax+0x0C] (Ldr)
    c.extend_from_slice(&[0x8B, 0x40, 0x14]); // mov eax, [eax+0x14] (exe)
    c.extend_from_slice(&[0x8B, 0x00]);       // mov eax, [eax] (ntdll)
    c.extend_from_slice(&[0x8B, 0x00]);       // mov eax, [eax] (kernel32)
    c.extend_from_slice(&[0x8B, 0x78, 0x10]); // mov edi, [eax+0x10] (DllBase)

    // Jump over inline banner + resolve_proc32
    c.push(0xE9);
    let jmp_main_disp_pos = c.len();
    c.extend_from_slice(&[0, 0, 0, 0]);

    let banner_pos = c.len();
    c.extend_from_slice(BANNER);

    // resolve_proc32(edi = base, ecx = fnv1a_32_hash) -> eax
    let resolve_pos = c.len();
    c.extend_from_slice(&[0x8B, 0x47, 0x3C]); // mov eax, [edi+0x3C]
    c.extend_from_slice(&[0x8B, 0x54, 0x07, 0x78]); // mov edx, [edi+eax+0x78] (PE32 ExportDir)
    c.extend_from_slice(&[0x01, 0xFA]); // add edx, edi
    c.extend_from_slice(&[0x56, 0x53]); // push esi; push ebx
    c.extend_from_slice(&[0x8B, 0x5A, 0x18]); // mov ebx, [edx+0x18] (NumberOfNames)
    c.extend_from_slice(&[0x8B, 0x72, 0x20]); // mov esi, [edx+0x20]
    c.extend_from_slice(&[0x01, 0xFE]); // add esi, edi
    c.push(0x51); // push ecx (target hash)
    c.extend_from_slice(&[0x31, 0xC9]); // xor ecx, ecx
    let nloop = c.len();
    c.extend_from_slice(&[0x39, 0xD9, 0x73, 0x00]); // cmp ecx, ebx; jae not_found
    let jae_nf = c.len() - 1;
    c.extend_from_slice(&[0x8B, 0x04, 0x8E, 0x01, 0xF8]); // mov eax, [esi+ecx*4]; add eax, edi
    c.extend_from_slice(&[0x51, 0x56]); // push ecx; push esi
    c.extend_from_slice(&[0x89, 0xC6, 0xB8, 0xC5, 0x9D, 0x1C, 0x81]); // mov esi, eax; mov eax, 0x811C9DC5
    let hloop = c.len();
    c.extend_from_slice(&[0x0F, 0xB6, 0x0E, 0x84, 0xC9, 0x74, 0x00]); // movzx ecx, [esi]; test cl, cl; jz hdone
    let jz_hd = c.len() - 1;
    c.extend_from_slice(&[0x31, 0xC8, 0x69, 0xC0, 0x93, 0x01, 0x00, 0x01, 0x46, 0xEB]);
    c.push((hloop as isize - (c.len() as isize + 1)) as i8 as u8);
    let hdone = c.len();
    c[jz_hd] = (hdone - (jz_hd + 1)) as u8;
    c.extend_from_slice(&[0x5E, 0x59]); // pop esi; pop ecx
    c.extend_from_slice(&[0x3B, 0x04, 0x24, 0x74, 0x00]); // cmp eax, [esp]; je found
    let je_f = c.len() - 1;
    c.extend_from_slice(&[0x41, 0xEB]); // inc ecx; jmp nloop
    c.push((nloop as isize - (c.len() as isize + 1)) as i8 as u8);
    let found = c.len();
    c[je_f] = (found - (je_f + 1)) as u8;
    c.push(0x58); // pop eax
    c.extend_from_slice(&[0x8B, 0x5A, 0x24, 0x01, 0xFB]); // mov ebx, [edx+0x24]; add ebx, edi
    c.extend_from_slice(&[0x0F, 0xB7, 0x0C, 0x4B]); // movzx ecx, word ptr [ebx+ecx*2]
    c.extend_from_slice(&[0x8B, 0x5A, 0x1C, 0x01, 0xFB]); // mov ebx, [edx+0x1C]; add ebx, edi
    c.extend_from_slice(&[0x8B, 0x04, 0x8B, 0x01, 0xF8]); // mov eax, [ebx+ecx*4]; add eax, edi
    c.extend_from_slice(&[0x5B, 0x5E, 0xC3]); // pop ebx; pop esi; ret
    let nf = c.len();
    c[jae_nf] = (nf - (jae_nf + 1)) as u8;
    c.extend_from_slice(&[0x58, 0x31, 0xC0, 0x5B, 0x5E, 0xC3]);

    // Main prompt
    let main_pos = c.len();
    let jmp_disp = (main_pos as i32) - (jmp_main_disp_pos as i32 + 4);
    c[jmp_main_disp_pos..jmp_main_disp_pos + 4].copy_from_slice(&jmp_disp.to_le_bytes());

    // call $+5; pop ebx (delta base for banner)
    c.extend_from_slice(&[0xE8, 0x00, 0x00, 0x00, 0x00]);
    let delta_pos = c.len();
    c.push(0x5B); // pop ebx

    let emit_call_resolve = |buf: &mut Vec<u8>, name: &[u8]| {
        buf.push(0xB9); // mov ecx, hash
        buf.extend_from_slice(&fnv1a_32_ascii(name).to_le_bytes());
        buf.push(0xE8);
        let disp = (resolve_pos as i32) - (buf.len() as i32 + 4);
        buf.extend_from_slice(&disp.to_le_bytes());
    };

    // AllocConsole() -> save BOOL result at [ebp-0x48]
    c.extend_from_slice(&[0xC7, 0x45, 0xB8, 0x00, 0x00, 0x00, 0x00]); // mov dword [ebp-0x48], 0
    emit_call_resolve(c, b"AllocConsole");
    c.extend_from_slice(&[0x85, 0xC0, 0x74, 0x05, 0xFF, 0xD0, 0x89, 0x45, 0xB8]); // test eax, eax; jz +5; call eax; mov [ebp-0x48], eax

    // GetStdHandle(-11) -> esi
    emit_call_resolve(c, b"GetStdHandle");
    c.extend_from_slice(&[0x6A, 0xF5, 0xFF, 0xD0, 0x89, 0xC6]); // push -11; call eax; mov esi, eax

    // GetStdHandle(-10) -> push on stack
    emit_call_resolve(c, b"GetStdHandle");
    c.extend_from_slice(&[0x6A, 0xF6, 0xFF, 0xD0, 0x50]); // push -10; call eax; push eax

    // WriteFile(esi, banner, BANNER.len(), [ebp-0x44], 0)
    emit_call_resolve(c, b"WriteFile");
    c.extend_from_slice(&[0x6A, 0x00]); // push 0
    c.extend_from_slice(&[0x8D, 0x55, 0xBC, 0x52]); // lea edx, [ebp-0x44]; push edx
    c.push(0x68);
    c.extend_from_slice(&(BANNER.len() as u32).to_le_bytes());
    c.extend_from_slice(&[0x8D, 0x93]); // lea edx, [ebx + (banner_pos - delta_pos)]
    c.extend_from_slice(&(banner_pos as i32 - delta_pos as i32).to_le_bytes());
    c.extend_from_slice(&[0x52, 0x56, 0xFF, 0xD0]); // push edx; push esi; call eax

    // pop esi (hIn)
    c.push(0x5E);

    // ReadFile(esi, [ebp-0x40], 48, [ebp-0x44], 0)
    emit_call_resolve(c, b"ReadFile");
    c.extend_from_slice(&[0x6A, 0x00]); // push 0
    c.extend_from_slice(&[0x8D, 0x55, 0xBC, 0x52]); // lea edx, [ebp-0x44]; push edx
    c.extend_from_slice(&[0x6A, 0x30]); // push 48
    c.extend_from_slice(&[0x8D, 0x55, 0xC0, 0x52]); // lea edx, [ebp-0x40]; push edx
    c.extend_from_slice(&[0x56, 0xFF, 0xD0]); // push esi; call eax

    // Compute FNV-1a 32-bit of [ebp-0x40] into ecx
    c.extend_from_slice(&[0xB9, 0xC5, 0x9D, 0x1C, 0x81]); // mov ecx, 0x811C9DC5
    c.extend_from_slice(&[0x8D, 0x75, 0xC0]); // lea esi, [ebp-0x40]
    c.extend_from_slice(&[0x8B, 0x55, 0xBC]); // mov edx, [ebp-0x44]
    let kloop = c.len();
    c.extend_from_slice(&[0x85, 0xD2, 0x74, 0x00]); // test edx, edx; jz kdone
    let jz1 = c.len() - 1;
    c.extend_from_slice(&[0x0F, 0xB6, 0x06]); // movzx eax, byte ptr [esi]
    c.extend_from_slice(&[0x3C, 0x0D, 0x74, 0x00]); // cmp al, 0x0D; je kdone
    let jz2 = c.len() - 1;
    c.extend_from_slice(&[0x3C, 0x0A, 0x74, 0x00]); // cmp al, 0x0A; je kdone
    let jz3 = c.len() - 1;
    c.extend_from_slice(&[0x31, 0xC1, 0x69, 0xC9, 0x93, 0x01, 0x00, 0x01, 0x46, 0x4A, 0xEB]);
    c.push((kloop as isize - (c.len() as isize + 1)) as i8 as u8);
    let kdone = c.len();
    c[jz1] = (kdone - (jz1 + 1)) as u8;
    c[jz2] = (kdone - (jz2 + 1)) as u8;
    c[jz3] = (kdone - (jz3 + 1)) as u8;

    // If AllocConsole() created a new console (GUI app), close it with FreeConsole()
    c.push(0x51); // push ecx (FNV-1a key hash)
    c.extend_from_slice(&[0x83, 0x7D, 0xB8, 0x00, 0x74, 0x10]); // cmp dword [ebp-0x48], 0; je +16
    emit_call_resolve(c, b"FreeConsole");
    c.extend_from_slice(&[0x85, 0xC0, 0x74, 0x02, 0xFF, 0xD0]); // test eax, eax; jz +2; call eax
    c.push(0x59); // pop ecx

    // mov esp, ebp; pop ebp; pop esi; xor esi, ecx
    c.extend_from_slice(&[0x89, 0xEC, 0x5D, 0x5E, 0x31, 0xCE]);
}
