fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winres::WindowsResource::new();
        res.set_icon("assets/obfvm.ico");
        res.set("CompanyName", "by ruwa:>");
        res.set("FileDescription", "ObfVM — Compact PE Protector & Virtualizer");
        res.set("ProductName", "ObfVM Protector");
        res.set("LegalCopyright", "by ruwa:>");
        res.set("FileVersion", "1.0.0.0");
        res.set("ProductVersion", "1.0.0");
        res.compile().expect("Failed to compile Windows resources");
    }
}
