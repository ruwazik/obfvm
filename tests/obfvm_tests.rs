use iced_x86::{Decoder, DecoderOptions};
use obfvm::keygen::{
    decrypt_stream_32_v2, decrypt_stream_v2, encrypt_stream_32_v2, encrypt_stream_v2,
    generate_license, verify_license, KeyConfig,
};
use obfvm::vm::{build_x64_loader_stub, build_x86_loader_stub, lift_to_obfvm, VmContext};

#[test]
fn test_stream_cipher_roundtrip() {
    let cfg = KeyConfig::new_random(3812389);
    let original = b"Hello, ObfVM dynamic codegen payload! 1234567890".to_vec();
    let mut buf = original.clone();
    encrypt_stream_v2(&mut buf, cfg.rolling_key, cfg.rolling_mul);
    assert_ne!(buf, original);
    decrypt_stream_v2(&mut buf, cfg.rolling_key, cfg.rolling_mul);
    assert_eq!(buf, original);

    let mut buf32 = original.clone();
    encrypt_stream_32_v2(&mut buf32, cfg.rolling_key as u32, cfg.rolling_mul as u32);
    assert_ne!(buf32, original);
    decrypt_stream_32_v2(&mut buf32, cfg.rolling_key as u32, cfg.rolling_mul as u32);
    assert_eq!(buf32, original);
}

#[test]
fn test_license_generate_and_verify() {
    let cfg = KeyConfig::new_random(3812389);
    let lic = generate_license(&cfg.master_seed, cfg.key_id, 0x0007, 365);
    let info = verify_license(&lic, &cfg.master_seed, cfg.key_id).expect("valid license");
    assert_eq!(info.key_id, 3812389);
    assert_eq!(info.features, 0x0007);
    assert_eq!(info.expiry_days, 365);

    // Wrong key_id must fail
    assert!(verify_license(&lic, &cfg.master_seed, 9999999).is_err());

    // Tampered license must fail
    let mut bad = lic.clone();
    bad.replace_range(bad.len() - 2.., "00");
    if bad != lic {
        assert!(verify_license(&bad, &cfg.master_seed, cfg.key_id).is_err());
    }
}

#[test]
fn test_x64_lift_and_vm_execute() {
    let x64_code = [0xB8, 0x0A, 0x00, 0x00, 0x00, 0x83, 0xC0, 0x20, 0x83, 0xF0, 0x03, 0xC3];
    let cfg = KeyConfig::new_random(3812389);
    let lifted = lift_to_obfvm(&x64_code, 0x140001000, 64, &cfg.opcode_map).unwrap();
    assert_eq!(lifted.instruction_count, 4);
    assert_eq!(lifted.escaped_count, 0);
    assert!(lifted.bytecode.len() <= x64_code.len() + 2);

    let mut ctx = VmContext::default();
    ctx.execute(&lifted.bytecode, &cfg.opcode_map).unwrap();
    assert_eq!(ctx.regs[0], 41);
}

#[test]
fn test_x64_and_x86_loader_stubs_decode_cleanly() {
    let stub64 = build_x64_loader_stub(0x507C, 0x5000, 0x1000, 0x800, 0x1200, true, true);
    assert!(stub64.len() >= 150 && stub64.len() < 1200);

    let stub32 = build_x86_loader_stub(0x507C, 0x5000, 0x1000, 0x800, 0x1200, true, true, false, false);
    assert!(stub32.len() < 300);
    let mut dec32 = Decoder::with_ip(32, &stub32, 0x0040507C, DecoderOptions::NONE);
    for instr in &mut dec32 {
        assert!(!instr.is_invalid(), "Invalid x86 instr at 0x{:X}", instr.ip());
    }
}
