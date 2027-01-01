use anyhow::{bail, Result};
use rand::seq::SliceRandom;
use rand::{RngCore, SeedableRng};
use sha2::{Digest, Sha256};

pub const OBFK_MAGIC: [u8; 4] = *b"OBFK";
pub const OBFK_VERSION: u16 = 2;

pub const FLAG_ANTI_DEBUG: u16 = 1 << 0;
pub const FLAG_DYNAMIC_CODEGEN: u16 = 1 << 1;
pub const FLAG_REQUIRE_LICENSE: u16 = 1 << 2;
pub const FLAG_ANTI_DUMP: u16 = 1 << 3;
pub const FLAG_INTEGRITY_BIND: u16 = 1 << 4;
pub const FLAG_ANTI_EMULATION: u16 = 1 << 5;
pub const FLAG_CASCADE_STUB: u16 = 1 << 6;
pub const FLAG_ANTI_VM: u16 = 1 << 7;
pub const FLAG_KEY_PROMPT: u16 = 1 << 8;
pub const FLAG_ANTI_ATTACH: u16 = 1 << 9;

#[derive(Debug, Clone)]
pub struct KeyConfig {
    pub key_id: u32,
    pub master_seed: [u8; 32],
    pub rolling_key: u64,
    pub rolling_mul: u64,
    pub opcode_map: [u8; 32],
    pub anti_debug: bool,
    pub dynamic_codegen: bool,
    pub require_license: bool,
    pub anti_dump: bool,
    pub integrity_bind: bool,
}

impl KeyConfig {
    pub fn new_random(key_id: u32) -> Self {
        let mut rng = rand::thread_rng();
        let mut master_seed = [0u8; 32];
        rng.fill_bytes(&mut master_seed);
        Self::from_seed(key_id, master_seed)
    }

    pub fn from_seed(key_id: u32, master_seed: [u8; 32]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"OBFVM_KEY_DERIVE");
        hasher.update(key_id.to_le_bytes());
        hasher.update(master_seed);
        let digest = hasher.finalize();

        let rolling_key = u64::from_le_bytes(digest[0..8].try_into().unwrap());
        let rolling_mul = u64::from_le_bytes(digest[8..16].try_into().unwrap()) | 1;

        let mut opcode_map = [0u8; 32];
        for (i, slot) in opcode_map.iter_mut().enumerate() {
            *slot = i as u8;
        }
        let mut seeded = rand::rngs::StdRng::from_seed(digest.into());
        opcode_map.shuffle(&mut seeded);

        Self {
            key_id,
            master_seed,
            rolling_key,
            rolling_mul,
            opcode_map,
            anti_debug: true,
            dynamic_codegen: true,
            require_license: false,
            anti_dump: true,
            integrity_bind: true,
        }
    }

    pub fn section_name(&self) -> String {
        format!(".key-{}", self.key_id)
    }

    pub fn flags(&self) -> u16 {
        let mut f = 0u16;
        if self.anti_debug {
            f |= FLAG_ANTI_DEBUG;
        }
        if self.dynamic_codegen {
            f |= FLAG_DYNAMIC_CODEGEN;
        }
        if self.require_license {
            f |= FLAG_REQUIRE_LICENSE;
        }
        if self.anti_dump {
            f |= FLAG_ANTI_DUMP;
        }
        if self.integrity_bind {
            f |= FLAG_INTEGRITY_BIND;
        }
        f
    }

    /// Serializes the `.key-XXXXXXX` section payload (124 bytes).
    /// When `tamper_bound` is true, `rolling_key` stored in the header is XORed
    /// with `fnv1a_32` of `[0..12]` + `[20..92]` so any patch to the header silently corrupts decryption.
    pub fn serialize_section_v2(
        &self,
        protected_payload: &[u8],
        tamper_bound: bool,
        prompt_key_mask: u64,
    ) -> Vec<u8> {
        let mut hasher = Sha256::new();
        hasher.update(protected_payload);
        let integrity: [u8; 32] = hasher.finalize().into();

        let mut buf = Vec::with_capacity(124);
        buf.extend_from_slice(&OBFK_MAGIC);
        buf.extend_from_slice(&OBFK_VERSION.to_le_bytes());
        buf.extend_from_slice(&self.flags().to_le_bytes());
        buf.extend_from_slice(&self.key_id.to_le_bytes());
        buf.extend_from_slice(&self.rolling_key.to_le_bytes());
        buf.extend_from_slice(&self.rolling_mul.to_le_bytes());
        buf.extend_from_slice(&self.master_seed);
        buf.extend_from_slice(&self.opcode_map);
        buf.extend_from_slice(&integrity);

        let mut final_key = self.rolling_key ^ prompt_key_mask;
        if tamper_bound {
            let h = compute_obfk_header_hash(&buf);
            final_key ^= h as u64;
        }
        buf[12..20].copy_from_slice(&final_key.to_le_bytes());
        buf
    }

    /// Sets `OBFK[92..100]` (`morph_mask`) to 0 for runtime Hex Randomizer.
    pub fn zero_morph_mask(buf: &mut [u8]) {
        if buf.len() >= 100 {
            buf[92..100].copy_from_slice(&0u64.to_le_bytes());
        }
    }
}

/// FNV-1a 64-bit hash (used for cryptographic key-prompt binding).
pub fn fnv1a_64(data: &[u8]) -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    for &b in data {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

/// FNV-1a 32-bit hash over OBFK header bytes `[0..12]` and `[20..92]` (skipping `rolling_key` at `[12..20]`).
pub fn compute_obfk_header_hash(hdr: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    for &b in &hdr[0..12] {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    for &b in &hdr[20..92] {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// Full 64-bit ciphertext-chained stream cipher (all 64 bits mix downward via `state ^= state >> 32`):
///   `state = state * mul + C; state ^= state >> 32; k2 = state >> 48; k1 = state >> 56;`
///   `c = (b + k2).rol(3) ^ k1; state ^= c`
pub fn encrypt_stream_v2(data: &mut [u8], rolling_key: u64, rolling_mul: u64) {
    let mut state = rolling_key;
    for b in data.iter_mut() {
        state = state
            .wrapping_mul(rolling_mul)
            .wrapping_add(0x9E37_79B9_7F4A_7C15);
        state ^= state >> 32;
        let k2 = (state >> 48) as u8;
        let k1 = (state >> 56) as u8;
        let c = b.wrapping_add(k2).rotate_left(3) ^ k1;
        *b = c;
        state ^= c as u64;
    }
}

/// Inverse of `encrypt_stream_v2`:
///   `c = *b; *b = (c ^ k1).ror(3) - k2; state ^= c`
pub fn decrypt_stream_v2(data: &mut [u8], rolling_key: u64, rolling_mul: u64) {
    let mut state = rolling_key;
    for b in data.iter_mut() {
        state = state
            .wrapping_mul(rolling_mul)
            .wrapping_add(0x9E37_79B9_7F4A_7C15);
        state ^= state >> 32;
        let k2 = (state >> 48) as u8;
        let k1 = (state >> 56) as u8;
        let c = *b;
        *b = (c ^ k1).rotate_right(3).wrapping_sub(k2);
        state ^= c as u64;
    }
}

/// Multi-round 32-bit ciphertext-chained stream cipher for PE32 x86.
pub fn encrypt_stream_32_v2(data: &mut [u8], rolling_key: u32, rolling_mul: u32) {
    let mut state = rolling_key;
    for b in data.iter_mut() {
        state = state.wrapping_mul(rolling_mul | 1).wrapping_add(0x9E37_79B9);
        let k2 = (state >> 16) as u8;
        let k1 = (state >> 24) as u8;
        let c = b.wrapping_add(k2).rotate_left(3) ^ k1;
        *b = c;
        state ^= c as u32;
    }
}

/// Inverse of `encrypt_stream_32_v2`.
pub fn decrypt_stream_32_v2(data: &mut [u8], rolling_key: u32, rolling_mul: u32) {
    let mut state = rolling_key;
    for b in data.iter_mut() {
        state = state.wrapping_mul(rolling_mul | 1).wrapping_add(0x9E37_79B9);
        let k2 = (state >> 16) as u8;
        let k1 = (state >> 24) as u8;
        let c = *b;
        *b = (c ^ k1).rotate_right(3).wrapping_sub(k2);
        state ^= c as u32;
    }
}

/// 64-bit reversible stream cipher (matches `vm::build_x64_loader_stub`).
pub fn transform_stream(data: &mut [u8], rolling_key: u64, rolling_mul: u64) {
    let mut state = rolling_key;
    for b in data.iter_mut() {
        state = state
            .wrapping_mul(rolling_mul)
            .wrapping_add(0x9E37_79B9_7F4A_7C15);
        *b ^= (state >> 24) as u8;
    }
}

/// 32-bit reversible stream cipher for PE32 x86 binaries (matches `vm::build_x86_loader_stub`).
pub fn transform_stream_32(data: &mut [u8], rolling_key: u32, rolling_mul: u32) {
    let mut state = rolling_key;
    for b in data.iter_mut() {
        state = state.wrapping_mul(rolling_mul | 1).wrapping_add(0x9E37_79B9);
        *b ^= (state >> 16) as u8;
    }
}

#[derive(Debug, Clone)]
pub struct LicenseInfo {
    pub key_id: u32,
    pub features: u16,
    pub expiry_days: u16,
    pub signature: u32,
}

/// Generates a license key formatted as `OBFVM-XXXXXXXX-XXXXXXXX-XXXXXXXX` (no HWID lock).
pub fn generate_license(
    master_seed: &[u8; 32],
    key_id: u32,
    features: u16,
    expiry_days: u16,
) -> String {
    let mut payload = [0u8; 8];
    payload[0..4].copy_from_slice(&key_id.to_le_bytes());
    payload[4..6].copy_from_slice(&features.to_le_bytes());
    payload[6..8].copy_from_slice(&expiry_days.to_le_bytes());

    let sig = compute_license_sig(master_seed, &payload);
    let p0 = u32::from_le_bytes(payload[0..4].try_into().unwrap());
    let p1 = u32::from_le_bytes(payload[4..8].try_into().unwrap());

    format!("OBFVM-{p0:08X}-{p1:08X}-{sig:08X}")
}

pub fn verify_license(
    license: &str,
    master_seed: &[u8; 32],
    expected_key_id: u32,
) -> Result<LicenseInfo> {
    let clean = license.trim().to_ascii_uppercase();
    let parts: Vec<&str> = clean.split('-').collect();
    if parts.len() != 4 || parts[0] != "OBFVM" {
        bail!("Invalid license format (expected OBFVM-XXXXXXXX-XXXXXXXX-XXXXXXXX)");
    }
    let p0 = u32::from_str_radix(parts[1], 16)?;
    let p1 = u32::from_str_radix(parts[2], 16)?;
    let sig = u32::from_str_radix(parts[3], 16)?;

    let mut payload = [0u8; 8];
    payload[0..4].copy_from_slice(&p0.to_le_bytes());
    payload[4..8].copy_from_slice(&p1.to_le_bytes());

    let expected_sig = compute_license_sig(master_seed, &payload);
    if sig != expected_sig {
        bail!("License signature mismatch");
    }

    let key_id = p0;
    if key_id != expected_key_id {
        bail!("License key_id mismatch (got {key_id}, expected {expected_key_id})");
    }

    let features = u16::from_le_bytes(payload[4..6].try_into().unwrap());
    let expiry_days = u16::from_le_bytes(payload[6..8].try_into().unwrap());

    Ok(LicenseInfo {
        key_id,
        features,
        expiry_days,
        signature: sig,
    })
}

fn compute_license_sig(master_seed: &[u8; 32], payload: &[u8; 8]) -> u32 {
    let mut hasher = Sha256::new();
    hasher.update(b"OBFVM_LICENSE_V2");
    hasher.update(master_seed);
    hasher.update(payload);
    let digest = hasher.finalize();
    u32::from_le_bytes(digest[0..4].try_into().unwrap())
}
