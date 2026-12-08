fn main() {
    // Declare `feature = "fast-apple-datapath"` for cfg-checking so the compile-time
    // App Store / iOS guard in `src/lib.rs` emits zero `unexpected_cfgs` warnings while
    // keeping `fast-apple-datapath` completely absent from Cargo.toml `[features]`.
    println!("cargo::rustc-check-cfg=cfg(feature, values(\"fast-apple-datapath\"))");
}
