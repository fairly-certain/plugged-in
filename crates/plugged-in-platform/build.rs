fn main() {
    println!("cargo:rustc-check-cfg=cfg(pipewire_cursor)");
    println!("cargo:rerun-if-changed=src/linux/cursor.c");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    // Consumers without the development SDK still support embedded capture.
    let Ok(sdk) = pkg_config::Config::new()
        .atleast_version("0.3.40")
        .probe("libpipewire-0.3")
    else {
        println!("cargo:warning=PipeWire SDK unavailable, using embedded Linux cursors");
        return;
    };
    cc::Build::new()
        .includes(sdk.include_paths)
        .file("src/linux/cursor.c")
        .compile("plugged_in_cursor");
    println!("cargo:rustc-cfg=pipewire_cursor");
}
