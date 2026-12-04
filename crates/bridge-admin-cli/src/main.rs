//! `agettalk-admin`. See the library for everything. Its exit codes are the CLI's own
//! (`codes::TABLE`), not the daemon's.

fn main() {
    // An argument that isn't Unicode becomes text that no command or folder accepts.
    let argv: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string().unwrap_or_else(|_| "\u{FFFD}".to_owned()))
        .collect();
    let code = bridge_admin_cli::main_with(&argv);
    // The normal end of the process, after every output was written. It doesn't open the store,
    // so no save can be cut short (design A30.6). The one other end: Ctrl-C, SIGTERM or SIGHUP
    // during `unlock-keys` (Linux), which puts the terminal back first (`unlock_keys.rs`).
    std::process::exit(code)
}
