use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=exports.map");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "linux" || target_os == "android" {
        let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
        let exports_map = manifest_dir.join("exports.map");

        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,relro");
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,now");
        println!("cargo:rustc-cdylib-link-arg=-Wl,-z,noexecstack");
        println!(
            "cargo:rustc-cdylib-link-arg=-Wl,--version-script={}",
            exports_map.display()
        );
    }
}
