//! `agettalk-bridge init-key` and `agettalk-bridge change-passphrase` (Linux, design
//! unix-bridge.md 2.1). Both read passphrases from the terminal without echo and never start the
//! Bridge. The key file and its rules are in `bridge_storage::protect::keyfile`.
//!
//! Exit codes: 0 done, 1 refused or failed (the text says why; nothing was written unless it says
//! so), 2 wrong command line.

use std::path::Path;

use bridge_storage::protect::keyfile::{self, KeyFile, Passphrase};

use crate::exit::{FAILED, OK};

/// Which rule a passphrase that is asked for must meet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Rule {
    /// A passphrase to set: [`Passphrase::new`].
    New,
    /// A passphrase to compare or unlock with: [`Passphrase::existing`].
    Existing,
}

/// Asks for one passphrase with the prompt. `Err` is a message: no terminal, input ended, or the
/// rule was not met.
pub(crate) type Ask<'a> = &'a mut dyn FnMut(&str, Rule) -> Result<Passphrase, String>;
/// Prints a line (normal output or errors).
pub(crate) type Say<'a> = &'a dyn Fn(&str);

/// `init-key`: make the key file at `path` with a new key, locked with a passphrase typed twice.
pub(crate) fn init_key(path: &Path, ask: Ask<'_>, say: Say<'_>, error: Say<'_>) -> u8 {
    // Before any question: an existing file (or a loose folder) needs no passphrase to refuse.
    if let Err(e) = keyfile::check_absent(path) {
        error(&e.to_string());
        return FAILED;
    }
    say(&format!(
        "Creating the Bridge's key file at {}.\nThe passphrase is needed every time the Bridge \
         starts. It cannot be recovered: without it the Bridge's keys, its data and every paired \
         phone are lost. At least {} characters.",
        path.display(),
        Passphrase::MIN_CHARS
    ));
    let Some(pass) = ask_new_twice(ask, error) else {
        return FAILED;
    };
    match keyfile::create(path, &pass) {
        Ok(()) => {
            say(&format!("Key file created: {}", path.display()));
            OK
        }
        Err(e) => {
            error(&e.to_string());
            FAILED
        }
    }
}

/// `change-passphrase`: lock the same key with a new passphrase. The Bridge's data stays as it is.
pub(crate) fn change_passphrase(path: &Path, ask: Ask<'_>, say: Say<'_>, error: Say<'_>) -> u8 {
    // Before any question: a missing or unsafe file, or a leftover `.new` that would stop the
    // change at the end, needs no passphrase to refuse.
    let file = match KeyFile::open(path).and_then(|f| f.check_no_leftover().map(|()| f)) {
        Ok(f) => f,
        Err(e) => {
            error(&e.to_string());
            return FAILED;
        }
    };
    let old = match ask("Current passphrase: ", Rule::Existing) {
        Ok(p) => p,
        Err(e) => {
            error(&format!("{e}. Nothing was changed"));
            return FAILED;
        }
    };
    // Checked now, so a typo is reported before the new passphrase is typed twice.
    if let Err(e) = file.unlock(&old) {
        error(&format!("{e}. Nothing was changed"));
        return FAILED;
    }
    let Some(new) = ask_new_twice(ask, error) else {
        return FAILED;
    };
    if new.as_bytes() == old.as_bytes() {
        error("the new passphrase is the current one. Nothing was changed");
        return FAILED;
    }
    match file.change_passphrase(&old, &new) {
        Ok(()) => {
            say(
                "Passphrase changed. A copy of the old key file (a backup) still opens with the \
                 old passphrase.",
            );
            OK
        }
        Err(e) => {
            error(&e.to_string());
            FAILED
        }
    }
}

/// A new passphrase, typed twice the same.
fn ask_new_twice(ask: Ask<'_>, error: Say<'_>) -> Option<Passphrase> {
    let first = match ask("New passphrase: ", Rule::New) {
        Ok(p) => p,
        Err(e) => {
            error(&format!("{e}. Nothing was written"));
            return None;
        }
    };
    let again = match ask("Repeat the new passphrase: ", Rule::Existing) {
        Ok(p) => p,
        Err(e) => {
            error(&format!("{e}. Nothing was written"));
            return None;
        }
    };
    if first.as_bytes() != again.as_bytes() {
        error("the two passphrases differ. Nothing was written");
        return None;
    }
    Some(first)
}

/// The program's [`Ask`]: the controlling terminal, without echo.
pub(crate) fn ask_terminal(prompt: &str, rule: Rule) -> Result<Passphrase, String> {
    use bridge_os::tty::{TtyError, read_secret};
    let secret = read_secret(prompt, Passphrase::MAX_BYTES).map_err(|e| match e {
        TtyError::NoTerminal => {
            "no terminal: the passphrase is read from the terminal, without echo".to_owned()
        }
        TtyError::TooLong => format!(
            "the passphrase must be at most {} bytes",
            Passphrase::MAX_BYTES
        ),
        other => other.to_string(),
    })?;
    match rule {
        Rule::New => Passphrase::new(secret.as_bytes()),
        Rule::Existing => Passphrase::existing(secret.as_bytes()),
    }
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::fs;
    use std::os::unix::fs::DirBuilderExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    struct Temp(PathBuf);

    impl Temp {
        fn new() -> Temp {
            static N: AtomicU32 = AtomicU32::new(0);
            // No default: the key file rules refuse a folder that others may write to.
            let p = PathBuf::from(
                std::env::var_os("AGETTALK_TEST_ROOT")
                    .expect("AGETTALK_TEST_ROOT is not set; there is no default"),
            )
            .join(format!(
                "keycmd-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&p).unwrap();
            Temp(p)
        }
        fn key(&self) -> PathBuf {
            self.0.join("state/agettalk/bridge-key")
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Answers the questions in order, applying the rule as the terminal reader does, and records
    /// the prompts. Panics if asked more often than scripted.
    struct Script {
        answers: Vec<&'static str>,
        prompts: RefCell<Vec<String>>,
    }

    impl Script {
        fn new(answers: &[&'static str]) -> Script {
            Script {
                answers: answers.iter().rev().copied().collect(),
                prompts: RefCell::new(Vec::new()),
            }
        }
        fn ask(&mut self) -> impl FnMut(&str, Rule) -> Result<Passphrase, String> + '_ {
            |prompt, rule| {
                self.prompts.borrow_mut().push(prompt.to_owned());
                let a = self.answers.pop().expect("asked more often than scripted");
                match rule {
                    Rule::New => Passphrase::new(a.as_bytes()),
                    Rule::Existing => Passphrase::existing(a.as_bytes()),
                }
                .map_err(|e| e.to_string())
            }
        }
    }

    struct Out {
        lines: RefCell<Vec<String>>,
        errors: RefCell<Vec<String>>,
    }

    impl Out {
        fn new() -> Out {
            Out {
                lines: RefCell::new(Vec::new()),
                errors: RefCell::new(Vec::new()),
            }
        }
        fn run(
            &self,
            f: fn(&Path, Ask<'_>, Say<'_>, Say<'_>) -> u8,
            path: &Path,
            script: &mut Script,
        ) -> u8 {
            let mut ask = script.ask();
            f(
                path,
                &mut ask,
                &|l| self.lines.borrow_mut().push(l.to_owned()),
                &|l| self.errors.borrow_mut().push(l.to_owned()),
            )
        }
        fn error(&self) -> String {
            self.errors.borrow().join("\n")
        }
    }

    const PASS: &str = "correct horse battery";
    const NEW: &str = "a different passphrase";

    fn unlocks(key: &Path, pass: &str) -> bool {
        KeyFile::open(key)
            .unwrap()
            .unlock(&Passphrase::existing(pass.as_bytes()).unwrap())
            .is_ok()
    }

    #[test]
    fn init_key_asks_twice_and_writes_a_file_that_unlocks() {
        let t = Temp::new();
        let out = Out::new();
        let mut s = Script::new(&[PASS, PASS]);
        assert_eq!(out.run(init_key, &t.key(), &mut s), OK, "{}", out.error());
        assert_eq!(s.prompts.borrow().len(), 2);
        assert!(unlocks(&t.key(), PASS));
        assert!(out.lines.borrow().last().unwrap().contains("created"));
    }

    #[test]
    fn init_key_writes_nothing_on_a_mismatch_or_a_short_passphrase() {
        for answers in [
            &[PASS, "correct horse batterY"][..],
            &["only eleven"][..],
            &["", PASS][..],
        ] {
            let t = Temp::new();
            let out = Out::new();
            let mut s = Script::new(answers);
            assert_eq!(out.run(init_key, &t.key(), &mut s), FAILED, "{answers:?}");
            assert!(
                out.error().contains("Nothing was written"),
                "{}",
                out.error()
            );
            // Not even the folders.
            assert!(!t.0.join("state").exists(), "{answers:?}");
        }
    }

    #[test]
    fn init_key_refuses_an_existing_file_before_asking() {
        let t = Temp::new();
        let out = Out::new();
        assert_eq!(
            out.run(init_key, &t.key(), &mut Script::new(&[PASS, PASS])),
            OK
        );
        let before = fs::read(t.key()).unwrap();
        let mut none = Script::new(&[]);
        assert_eq!(out.run(init_key, &t.key(), &mut none), FAILED);
        assert!(none.prompts.borrow().is_empty());
        assert!(out.error().contains("already exists"), "{}", out.error());
        assert_eq!(fs::read(t.key()).unwrap(), before);
    }

    #[test]
    fn change_passphrase_needs_the_current_one() {
        let t = Temp::new();
        let out = Out::new();
        assert_eq!(
            out.run(init_key, &t.key(), &mut Script::new(&[PASS, PASS])),
            OK
        );
        let before = fs::read(t.key()).unwrap();
        // A wrong current passphrase ends it before the new one is asked for.
        let mut s = Script::new(&[NEW]);
        assert_eq!(out.run(change_passphrase, &t.key(), &mut s), FAILED);
        assert_eq!(s.prompts.borrow().len(), 1);
        assert!(out.error().contains("wrong passphrase"), "{}", out.error());
        assert_eq!(fs::read(t.key()).unwrap(), before);
        // The same passphrase again changes nothing.
        let mut s = Script::new(&[PASS, PASS, PASS]);
        assert_eq!(out.run(change_passphrase, &t.key(), &mut s), FAILED);
        assert_eq!(fs::read(t.key()).unwrap(), before);
        // A mismatch changes nothing.
        let mut s = Script::new(&[PASS, NEW, PASS]);
        assert_eq!(out.run(change_passphrase, &t.key(), &mut s), FAILED);
        assert_eq!(fs::read(t.key()).unwrap(), before);
    }

    #[test]
    fn change_passphrase_rewraps_the_key() {
        let t = Temp::new();
        let out = Out::new();
        assert_eq!(
            out.run(init_key, &t.key(), &mut Script::new(&[PASS, PASS])),
            OK
        );
        let mut s = Script::new(&[PASS, NEW, NEW]);
        assert_eq!(
            out.run(change_passphrase, &t.key(), &mut s),
            OK,
            "{}",
            out.error()
        );
        assert!(!unlocks(&t.key(), PASS));
        assert!(unlocks(&t.key(), NEW));
    }

    /// A leftover `<key>.new` is reported before any passphrase is asked for, and kept.
    #[test]
    fn change_passphrase_refuses_a_leftover_before_asking() {
        let t = Temp::new();
        let out = Out::new();
        assert_eq!(
            out.run(init_key, &t.key(), &mut Script::new(&[PASS, PASS])),
            OK
        );
        let leftover = t.key().with_file_name("bridge-key.new");
        fs::write(&leftover, b"left").unwrap();
        let mut none = Script::new(&[]);
        assert_eq!(out.run(change_passphrase, &t.key(), &mut none), FAILED);
        assert!(none.prompts.borrow().is_empty());
        assert!(out.error().contains("bridge-key.new"), "{}", out.error());
        assert_eq!(fs::read(&leftover).unwrap(), b"left");
        assert!(unlocks(&t.key(), PASS));
    }

    #[test]
    fn change_passphrase_without_a_key_file_points_to_init_key() {
        let t = Temp::new();
        let out = Out::new();
        let mut none = Script::new(&[]);
        assert_eq!(out.run(change_passphrase, &t.key(), &mut none), FAILED);
        assert!(out.error().contains("init-key"), "{}", out.error());
        assert!(!t.0.join("state").exists());
    }
}
