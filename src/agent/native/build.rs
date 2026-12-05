extern crate napi_build;

fn main() {
    napi_build::setup();
    // Linux: the addon links libonnxruntime.so.1 dynamically. Ship the
    // .so next to the .node and resolve it from there ($ORIGIN), so the
    // packaged app needs no LD_LIBRARY_PATH. Windows resolves the DLL
    // from the addon's own directory by default, so no rpath is needed
    // there. Guarded to Linux targets only: the -Wl flag is meaningless
    // (and rejected) by the MSVC linker.
    if std::env::var("TARGET").unwrap_or_default().contains("linux") {
        println!("cargo:rustc-link-arg=-Wl,-rpath,$ORIGIN");
    }
    // Bake the toolchain version into the addon for version().
    let out = std::process::Command::new("rustc")
        .arg("--version")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    println!("cargo:rustc-env=TVAGENT_RUSTC={}", out);
}
