use std::io::{self, Write};

#[inline(never)]
fn vm_transform_pin(x: u64) -> u64 {
    let a = x ^ 0x1337;
    let b = a.wrapping_add(0x4242);
    b ^ 0x0505
}

fn main() {
    println!("==========================================");
    println!("   DummyApp v2.0 (Protected by ObfVM)     ");
    println!("==========================================");
    println!("Secret payload unlocked: OBFVM{{N0_UNP4CK_F0R_U_9921}}");

    print!("Enter internal app PIN (hint: 7744): ");
    let _ = io::stdout().flush();

    let mut pin = String::new();
    if io::stdin().read_line(&mut pin).is_ok() {
        if let Ok(num) = pin.trim().parse::<u64>() {
            if vm_transform_pin(num) == vm_transform_pin(7744) {
                println!("Access GRANTED! Welcome inside DummyApp.");
            } else {
                println!("Access DENIED! Wrong PIN.");
            }
        } else {
            println!("Access DENIED! Invalid PIN.");
        }
    }

    println!("Press Enter to exit...");
    let mut tmp = String::new();
    let _ = io::stdin().read_line(&mut tmp);
}
