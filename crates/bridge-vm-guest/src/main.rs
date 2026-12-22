//! `agettalk-vm-guest.exe`: the guest program of the agent desktop VM (no console window).
#![windows_subsystem = "windows"]

#[cfg(windows)]
fn main() {
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    std::process::exit(bridge_vm_guest::run(&args));
}

#[cfg(not(windows))]
fn main() {
    eprintln!("agettalk-vm-guest runs inside the Windows agent VM only");
    std::process::exit(1);
}
