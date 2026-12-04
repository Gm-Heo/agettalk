//! macOS Keychain: the Bridge's key-encryption key (KEK), design 2.1 "macOS: Keychain".
//!
//! One generic password per user in the default (login) keychain, service [`SERVICE`], account
//! [`ACCOUNT`], holding 32 random bytes. It is a file-based ("legacy") keychain item: it is not
//! synchronised with iCloud, and access is controlled by the item's access list (the "allow"
//! prompt for an unsigned build).
//!
//! The rule ([`load_or_create`]): a new key is made **only** when the keychain reports that the
//! item does not exist. Every other failure (the user denied access, the keychain is locked, no
//! prompt can be shown, as over SSH, or any other status) is [`KeychainError::Locked`], and the
//! caller refuses to start. A new key is never written over an existing item: the add is
//! `SecKeychainAddGenericPassword`, which fails on a duplicate, and the new key is read back
//! before it is used. A new key cannot open an existing store, so losing the item makes the start
//! fail rather than create a second identity (design 2.1).
//!
//! Only a first run (an empty data directory) may make the key at all: every other start uses
//! [`load`] (`find_bridge_kek`), which reports a missing item as [`KeychainError::Missing`] and
//! adds nothing (design 2.1, "S2 리뷰 후 추가").
//!
//! The rule is tested with a fake keychain on Linux. The calls to the real Keychain are
//! compile-checked only (`--target aarch64-apple-darwin`) until they are run on a Mac (design S2
//! "[Mac 필요]").
//!
//! Limits: the copies made by the Security framework (the item's data while it is returned) are
//! freed by the framework without being wiped. Only this crate's copy is wiped.
//!
//! On Linux only the types and the rule are compiled, so that the rule and the callers' error
//! handling are tested there; nothing calls a keychain.

// On Linux the rule has no caller outside the tests.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use zeroize::Zeroizing;

/// Keychain service name of the KEK item.
pub const SERVICE: &str = "io.initl.agettalk.bridge";
/// Keychain account name of the KEK item. A new key format gets a new account name.
pub const ACCOUNT: &str = "kek-v1";
/// Length of the KEK in bytes (AES-256).
pub const KEK_LEN: usize = 32;

/// `errSecItemNotFound`: the only status that allows making a new key.
pub const ERR_ITEM_NOT_FOUND: i32 = -25300;

/// Why the KEK could not be had. Never followed by a new key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeychainError {
    /// The keychain refused or failed (`OSStatus`): access denied, locked, no user interaction
    /// possible (SSH), a duplicate item on add, or anything else that is not "not found".
    #[error("the Keychain did not give the key (status {0})")]
    Locked(i32),
    /// The item exists but does not hold a key of [`KEK_LEN`] bytes, or a new key did not read
    /// back as written. It is left as it is.
    #[error("the Keychain item does not hold a valid key")]
    BadItem,
    /// A new key was needed, but the system random generator failed.
    #[error("the system random generator failed")]
    Random,
    /// The item does not exist, and the caller did not allow a new one ([`load`]): only a first
    /// run, in an empty data directory, may make the key (design 2.1, S5).
    #[error("the Keychain holds no key for the Bridge")]
    Missing,
}

/// What [`load_or_create`] needs from a keychain. The system Keychain on macOS, a fake in tests.
pub(crate) trait Store {
    /// The item's data, or the `OSStatus` of the failure.
    fn find(&self) -> Result<Zeroizing<Vec<u8>>, i32>;
    /// Add the item; must fail if it exists. `Err` carries the `OSStatus`.
    fn add(&self, secret: &[u8]) -> Result<(), i32>;
}

/// The KEK from `store`, or a new one from `make` if (and only if) the item does not exist.
pub(crate) fn load_or_create(
    store: &impl Store,
    make: impl FnOnce() -> Option<Zeroizing<[u8; KEK_LEN]>>,
) -> Result<Zeroizing<[u8; KEK_LEN]>, KeychainError> {
    match store.find() {
        Ok(data) => to_kek(&data),
        Err(ERR_ITEM_NOT_FOUND) => {
            let kek = make().ok_or(KeychainError::Random)?;
            store.add(&kek[..]).map_err(KeychainError::Locked)?;
            // Read back: the key is used only if the next start will find the same one.
            let back = store.find().map_err(KeychainError::Locked)?;
            if back.as_slice() != &kek[..] {
                return Err(KeychainError::BadItem);
            }
            Ok(kek)
        }
        Err(code) => Err(KeychainError::Locked(code)),
    }
}

/// The KEK from `store`, never a new one: [`KeychainError::Missing`] if the item does not exist.
/// For every start that is not a first run (design 2.1, S5): a new key could not open an existing
/// store, and must not be left behind by a start that is then refused.
pub(crate) fn load(store: &impl Store) -> Result<Zeroizing<[u8; KEK_LEN]>, KeychainError> {
    match store.find() {
        Ok(data) => to_kek(&data),
        Err(ERR_ITEM_NOT_FOUND) => Err(KeychainError::Missing),
        Err(code) => Err(KeychainError::Locked(code)),
    }
}

fn to_kek(data: &[u8]) -> Result<Zeroizing<[u8; KEK_LEN]>, KeychainError> {
    let mut kek = Zeroizing::new([0u8; KEK_LEN]);
    if data.len() != KEK_LEN {
        return Err(KeychainError::BadItem);
    }
    kek.copy_from_slice(data);
    Ok(kek)
}

/// The Bridge's KEK from the user's default keychain, made with `make` only if the item does not
/// exist (see the module text). May show the Keychain's "allow" prompt.
#[cfg(target_os = "macos")]
pub fn bridge_kek(
    make: impl FnOnce() -> Option<Zeroizing<[u8; KEK_LEN]>>,
) -> Result<Zeroizing<[u8; KEK_LEN]>, KeychainError> {
    let keychain = system::Keychain::default_keychain().map_err(KeychainError::Locked)?;
    load_or_create(&keychain, make)
}

/// The Bridge's KEK from the user's default keychain, never a new one ([`load`]). May show the
/// Keychain's "allow" prompt.
#[cfg(target_os = "macos")]
pub fn find_bridge_kek() -> Result<Zeroizing<[u8; KEK_LEN]>, KeychainError> {
    let keychain = system::Keychain::default_keychain().map_err(KeychainError::Locked)?;
    load(&keychain)
}

#[cfg(target_os = "macos")]
mod system {
    use security_framework::os::macos::keychain::SecKeychain;
    use zeroize::Zeroizing;

    use super::{ACCOUNT, SERVICE, Store};

    /// The user's default keychain (normally the login keychain). Searching and adding both use
    /// this one keychain, so the item that is added is the item that is found next time.
    pub(super) struct Keychain(SecKeychain);

    impl Keychain {
        pub(super) fn default_keychain() -> Result<Keychain, i32> {
            SecKeychain::default().map(Keychain).map_err(|e| e.code())
        }
    }

    impl Store for Keychain {
        fn find(&self) -> Result<Zeroizing<Vec<u8>>, i32> {
            let (password, _item) = self
                .0
                .find_generic_password(SERVICE, ACCOUNT)
                .map_err(|e| e.code())?;
            // The framework's buffer is freed (not wiped) when `password` drops.
            Ok(Zeroizing::new(password.to_vec()))
        }

        fn add(&self, secret: &[u8]) -> Result<(), i32> {
            // `SecKeychainAddGenericPassword`: fails with `errSecDuplicateItem` if it exists.
            self.0
                .add_generic_password(SERVICE, ACCOUNT, secret)
                .map_err(|e| e.code())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    const DENIED: i32 = -128; // userCanceledErr
    const NO_UI: i32 = -25308; // errSecInteractionNotAllowed
    const LOCKED: i32 = -25293; // errSecAuthFailed
    const DUPLICATE: i32 = -25299; // errSecDuplicateItem

    /// A keychain with at most one item. `find_fails`/`add_fails` force a status.
    #[derive(Default)]
    struct Fake {
        item: RefCell<Option<Vec<u8>>>,
        find_fails: Option<i32>,
        add_fails: Option<i32>,
        /// What a later `find` returns instead of the item (an add that went elsewhere).
        read_back: Option<Vec<u8>>,
        adds: RefCell<u32>,
    }

    impl Store for Fake {
        fn find(&self) -> Result<Zeroizing<Vec<u8>>, i32> {
            if let Some(code) = self.find_fails {
                return Err(code);
            }
            if *self.adds.borrow() > 0
                && let Some(v) = &self.read_back
            {
                return Ok(Zeroizing::new(v.clone()));
            }
            match &*self.item.borrow() {
                Some(v) => Ok(Zeroizing::new(v.clone())),
                None => Err(ERR_ITEM_NOT_FOUND),
            }
        }
        fn add(&self, secret: &[u8]) -> Result<(), i32> {
            *self.adds.borrow_mut() += 1;
            if let Some(code) = self.add_fails {
                return Err(code);
            }
            let mut item = self.item.borrow_mut();
            if item.is_some() {
                return Err(DUPLICATE);
            }
            *item = Some(secret.to_vec());
            Ok(())
        }
    }

    fn key(b: u8) -> Option<Zeroizing<[u8; KEK_LEN]>> {
        Some(Zeroizing::new([b; KEK_LEN]))
    }

    fn never() -> Option<Zeroizing<[u8; KEK_LEN]>> {
        panic!("a new key must not be made here")
    }

    #[test]
    fn existing_item_is_used_and_never_replaced() {
        let fake = Fake {
            item: RefCell::new(Some(vec![7; KEK_LEN])),
            ..Fake::default()
        };
        assert_eq!(*load_or_create(&fake, never).unwrap(), [7; KEK_LEN]);
        assert_eq!(*fake.adds.borrow(), 0);
    }

    #[test]
    fn only_item_not_found_creates() {
        let fake = Fake::default();
        assert_eq!(*load_or_create(&fake, || key(9)).unwrap(), [9; KEK_LEN]);
        assert_eq!(*fake.adds.borrow(), 1);
        // The next start finds the same key and makes none.
        assert_eq!(*load_or_create(&fake, never).unwrap(), [9; KEK_LEN]);
        assert_eq!(*fake.adds.borrow(), 1);
    }

    #[test]
    fn every_other_find_failure_is_locked_and_makes_no_key() {
        for code in [
            DENIED,
            NO_UI,
            LOCKED,
            DUPLICATE,
            -1,
            1,
            -25300 + 1,
            i32::MIN,
        ] {
            let fake = Fake {
                find_fails: Some(code),
                ..Fake::default()
            };
            assert_eq!(
                load_or_create(&fake, never),
                Err(KeychainError::Locked(code)),
                "{code}"
            );
            assert_eq!(*fake.adds.borrow(), 0, "{code}");
        }
    }

    #[test]
    fn a_failed_add_is_locked() {
        for code in [DUPLICATE, NO_UI, DENIED] {
            let fake = Fake {
                add_fails: Some(code),
                ..Fake::default()
            };
            assert_eq!(
                load_or_create(&fake, || key(1)),
                Err(KeychainError::Locked(code))
            );
        }
    }

    #[test]
    fn a_key_that_does_not_read_back_is_refused() {
        let fake = Fake {
            read_back: Some(vec![2; KEK_LEN]),
            ..Fake::default()
        };
        assert_eq!(
            load_or_create(&fake, || key(1)),
            Err(KeychainError::BadItem)
        );
    }

    #[test]
    fn wrong_size_items_are_refused_not_replaced() {
        for len in [0, 1, KEK_LEN - 1, KEK_LEN + 1, 64] {
            let fake = Fake {
                item: RefCell::new(Some(vec![3; len])),
                ..Fake::default()
            };
            assert_eq!(
                load_or_create(&fake, never),
                Err(KeychainError::BadItem),
                "{len}"
            );
            assert_eq!(*fake.adds.borrow(), 0);
        }
    }

    /// Without the permission to make a key, a missing item is an error of its own, and nothing
    /// is added; every other result is the same as with [`load_or_create`].
    #[test]
    fn loading_alone_never_adds_a_key() {
        let empty = Fake::default();
        assert_eq!(load(&empty), Err(KeychainError::Missing));
        assert_eq!(*empty.adds.borrow(), 0);
        assert!(empty.item.borrow().is_none());

        let present = Fake {
            item: RefCell::new(Some(vec![5; KEK_LEN])),
            ..Fake::default()
        };
        assert_eq!(*load(&present).unwrap(), [5; KEK_LEN]);
        for code in [DENIED, NO_UI, LOCKED] {
            let fake = Fake {
                find_fails: Some(code),
                ..Fake::default()
            };
            assert_eq!(load(&fake), Err(KeychainError::Locked(code)));
            assert_eq!(*fake.adds.borrow(), 0);
        }
        let bad = Fake {
            item: RefCell::new(Some(vec![5; 3])),
            ..Fake::default()
        };
        assert_eq!(load(&bad), Err(KeychainError::BadItem));
    }

    #[test]
    fn no_random_no_key() {
        let fake = Fake::default();
        assert_eq!(load_or_create(&fake, || None), Err(KeychainError::Random));
        assert_eq!(*fake.adds.borrow(), 0);
    }
}
