//! Puts the agettalk icon (`icon.png`) into the Windows executables. The compiled resource is
//! made by `installers/windows/make-icon.ps1`.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // The VM helper's and the guest program's SHA-256 (src/desktop_vm.rs, set by
    // installers/windows/build.ps1).
    println!("cargo:rerun-if-env-changed=AGETTALK_VM_HELPER_SHA256");
    println!("cargo:rerun-if-env-changed=AGETTALK_VM_GUEST_SHA256");
    let res = "../../assets/windows/agettalk.res";
    println!("cargo:rerun-if-changed={res}");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        let dir = std::env::var("CARGO_MANIFEST_DIR").expect("set by cargo");
        println!("cargo:rustc-link-arg-bins={dir}/{res}");
    }
}
