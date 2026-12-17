//! The agettalk VM helper: a Windows service only (see `bridge_vm::helper`).

#[cfg(windows)]
fn main() {
    std::process::exit(bridge_vm::helper::main());
}

#[cfg(not(windows))]
fn main() {
    eprintln!("agettalk-vm-helper runs only on Windows.");
    std::process::exit(2);
}
