//! Wire protocol v1: strict message types, encoders and decoders. Design: section 3, and
//! appendix A, which takes priority.
//!
//! # Strictness
//! * No message is parsed through `serde_json::Value` (it keeps only the last of duplicate keys).
//! * Every struct and enum here implements `Deserialize` by hand (see the macros below) so that:
//!   - only a JSON object is accepted. serde's derive would also accept an array (`[a, b]`) for a
//!     struct, and a bare string for a unit variant; neither is accepted here;
//!   - a missing key and a duplicate of a known key (after unescaping) are errors. So is an
//!     unknown key, except in the lenient frozen bodies below. `null` is accepted only for
//!     fields typed `Option` or [`UnixTime`], and such a field must still be present;
//!   - an enum is an object with exactly one key. A second key (also the same key twice) is an
//!     error.
//! * IDs are canonical lowercase UUIDs, integers are at most 2^53-1, strings have fixed
//!   alphabets and lengths, names follow `bridge_protocol::text`.
//! * Rules about structure across fields are checked (for example "SAS only in `pending`").
//!   Rules that only relate data, such as "expires after registration", are **not**: odd but
//!   real data must never hide the lock state or the rest of a list. It isn't changed to fit
//!   either.
//! * A stored value that can't be sent is explicit on the wire: `null`, an unrecognized
//!   [`Label`], or an omitted count. The helpers that take plain values
//!   ([`OkResult::snapshot`], [`DevicesPage::build`], [`AuditPage::build`]) never fail.
//!
//! # Documents
//! A frame body must be one JSON object that starts with `{` and ends with `}`: no BOM, no leading
//! or trailing whitespace, no trailing data, valid UTF-8, nesting depth at most 10 (checked with
//! `bridge_protocol::check_json_depth` before parsing). Requests are at most 4 KiB, replies 256 KiB.
//!
//! # Outgoing values
//! `encode_*` serialises, checks size and depth, and then decodes its own output with the same
//! decoder. A value that the other side would reject is never encoded. A server should use
//! [`encode_response_or_fallback`], which sends something smaller instead of nothing.
//!
//! # Did the work run?
//! **A reply means nothing without the request that it answers.** There is no way to judge one on
//! its own: no code, reason or result has a method for it. `judge_reply` takes both and uses
//! them up. It stays inside this crate:
//! * The ID and the instance must match. Otherwise the result is "unconfirmed", whatever the
//!   reply says, and none of its data comes out. An `operationGet` that another instance answers
//!   is [`OperationStatus::Lost`], never "didn't run". `instanceChanged` from the *same*
//!   instance contradicts itself, so it is only "unconfirmed".
//! * A success must be the one for this command, with its arguments.
//! * A refusal is decided for each command and each code (`error_rule`), with no wildcard.
//!   Codes that the command can't return are "unconfirmed", like unknown codes, `internal` and
//!   `replyUnavailable`. The server uses the same table, and sends nothing that isn't allowed.
//!   **That can't prove that a refused command had no effect.** Only the daemon's tests can.
//!
//! ## Reads and changes
//! One transmission never says what happened to the owner's action: an earlier one may have run
//! although its reply was lost, and may even be why this one was refused. So:
//! * A **read** gives a [`ReadResult`], which has no "not run".
//! * A command that can change anything needs an [`Action`], which follows every transmission.
//!   The result covers all of them. Once the result of one isn't known, the whole action stays
//!   [`ActionState::Unconfirmed`]. An answer or a refusal still comes out then, but never as
//!   "not run".
//!
//! Every command is one or the other, with no wildcard, because of what it really does and not
//! because of its name. So `auditList` is a change: it can repair the store before it reads.
//!
//! `notStarted` is a result of its own, so it can't be an outcome of an accepted operation, and
//! an unknown reason is never sent.
//!
//! # The lock, and whether saving works
//! Every state reply has the lock and the unsaved changes. The server builds both from one
//! [`LockInput`]. If what a client receives doesn't fit together, the lock flag stays as it is,
//! but its save state is [`LockPersistence::Unclear`], and nothing can be forced. Missing
//! details are "unknown", never "none" or "saved".
//!
//! **Nothing in this protocol says that saving works.** [`SavingStopped`] can only be certain
//! about "no". After a permanent error, nothing may suggest trying again.
//!
//! ## Names used in more than one place
//! Different Rust types, and different places in the JSON, keep these apart:
//! * `busy`, `instanceChanged` and `internal` are also in the frozen [`RefusedCode`]. That is
//!   only in the reply to a first frame, which is never decoded as a [`Response`]. There, `busy`
//!   and `instanceChanged` promise that the frame did nothing. An [`ErrorCode`] doesn't.
//!   `internal` means "not known" everywhere, also as an [`Outcome`].
//! * No code in [`PairingStartFailure`] or [`ApprovalStop`] is in any other code type.
//! * `savingStopped` is a flag, an [`ExitBlocker`] and a [`NotStartedReason`]. The first two can
//!   change at different times, so both are sent. No command may get the third in this version:
//!   an accepted start has the outcome `nothingCanBeSaved` instead.
//! * `shutdownFailed` is a flag and an [`ExitBlocker`]. The flag stays once the shutdown is
//!   over, the blocker doesn't, so both are sent.
//! * `storeStuck` (a lifecycle) and `lateChange` (an exit blocker) are **retired**. This version
//!   never sends them, and receives them like any unknown value: "unclear" and "another
//!   reason". Never use either name again, and never use exit code 4 (see [`ShutdownMeaning`]).
//! * `pending`, `saved`, `notSaved` and `unknown` mean the same for every save.
//! * `closed` is a [`Lifecycle`], a [`PairingPhase`] or a [`NotSavedReason`], each in its own
//!   field. `refused` is a first reply or a [`NotSavedReason`], and is never an error code.
//!
//! # Forced shutdown (appendices A14 to A16)
//! `shutdownForce` is only a strict command after Hello. **It can lose locks and revocations.**
//! A client can only send it in these steps. Each one uses up the value before it. None of these
//! values can be copied:
//! 1. A state reply gives a [`ForceWarning`], which holds everything that the owner must see.
//! 2. [`ForceWarning::show`] passes **all** of it to a [`ForceWarningScreen`]. The screen's
//!    methods have no defaults, so it can't leave out a part by accident.
//! 3. [`ShownWarning::confirm`], when the owner has confirmed what is on the screen.
//! 4. `transport::Session::force_shutdown` sends the [`ForceConfirmation`] at most once, and
//!    only together with the [`StateLog`] that all sessions share.
//!
//! The revision doesn't cover everything that the warning shows: [`ShutdownConcerns`] isn't in
//! it. So the confirmation carries those values as they were shown, the daemon compares them as
//! well before it commits, and the commit repeats them. A state in which only they differ
//! replaces a warning, like any other change.
//!
//! No error contains a revision, so nothing in a refusal can be used to try again. Every state
//! from any session that shares the log can make a warning invalid: see [`StateLog`]. Nothing
//! checks a warning against one reply alone. There is no minimum display time. **This prevents
//! mistakes. It isn't a security boundary**: it can't prove that a person saw anything, and
//! same-user code can write to the pipe itself.
//!
//! The daemon decides. It compares its real state with a borrowed [`ForceExpectation`]
//! ([`ForceGate`], which can fail), and commits with the same mutex still held ([`ForcePermit`],
//! which can't, and drops the old phase only after releasing the mutex). After a panic, it
//! commits nothing again. See `transport::PreparedForce`, which can send nothing but the commit
//! after it.
//!
//! # Abandoned shutdown (appendix A30-가)
//! `shutdownAbandon` ends a shutdown that can't finish by itself (the shutdown task failed, the
//! store's close is waited for, or the daemon's state can't be trusted) **with nothing unsaved**:
//! the daemon exits with code 5. It goes through the same steps, with its own types
//! ([`AbandonWarning`], [`AbandonWarningScreen`], [`ShownAbandon`], [`AbandonConfirmation`],
//! `transport::Session::abandon_shutdown`, [`AbandonGate`]). It never gives up on an unsaved lock
//! or revocation, also when the daemon's state is poisoned: see [`AbandonGate`] for that
//! decision.
//!
//! # Errors and secrets
//! [`ProtoError`] has fixed codes and never contains received text. SAS values and QR payloads
//! are wrapped ([`Sas`], [`QrPayloadSecret`]) and hidden from `Debug`; types that contain them
//! print no field contents either. Buffers ([`Frame`]) are wiped on drop. Not wiped, because
//! they are not under this crate's control: serde_json's unescape scratch buffer, `String`
//! reallocations made by callers, and copies in the transport.
//!
//! # Compatibility
//! The frozen first frames ([`FirstFrame`], [`FirstReply`]) must keep parsing the same way in every
//! future protocol version. They can never carry approval, unlock or any other command.
//!
//! The **bodies** of `hello`, `lockNow` and every first reply are *lenient*: they ignore unknown
//! keys, so a newer version can add some and still exchange an emergency lock.
//! * The outer object still has exactly one known key, and known keys stay strict.
//! * Ignored values still count towards the size and depth limits and must be valid JSON. They
//!   are skipped without being interpreted or stored, so they can't cause anything.
//! * An unknown key may appear more than once. Its value is never used, so there's nothing to be
//!   ambiguous about. Detecting duplicates would mean storing unknown keys, and would let
//!   something this version doesn't understand block a lock.
//!
//! `stopGracefully` and everything after Hello are strict. Nothing has been released yet, so
//! everything in this file is version 1. **Any later change to a message after Hello needs a new
//! protocol version**, also if it only adds a field, command, result, code or reason. If the
//! versions differ, only LockNow and StopGracefully are allowed.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::ops::Bound;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bridge_protocol::check_json_depth;
use bridge_protocol::limits::MAX_NAME_BYTES;
use bridge_protocol::pairing::QrPayload;
use bridge_protocol::text::is_valid_name;
use serde::de::{
    self, DeserializeOwned, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor,
};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::frame::{Frame, MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES};

/// The protocol version spoken by this crate.
pub const PROTOCOL_VERSION: u32 = 1;
/// Value of `magic` in the frozen first frames.
pub const MAGIC: &str = "agettalk-admin";
/// Deepest allowed JSON nesting (the envelope is depth 1).
pub const MAX_JSON_DEPTH: usize = 10;
/// Largest integer on the wire: 2^53-1 (exactly representable in a JSON double).
pub const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;
/// Page size limit of `devicesList`.
pub const DEVICES_PAGE_MAX: usize = 50;
/// Page size limit of `auditList`.
pub const AUDIT_PAGE_MAX: usize = 100;
/// Most permissions on one device row.
pub const MAX_PERMISSIONS: usize = 16;
/// Capacity of the buffer for a message or QR code with a SAS or token, and its size limit.
/// Every such message fits easily, so the buffer never grows (growing would leave an unwiped
/// copy behind).
const SECRET_BUFFER: usize = 16 * 1024;
/// Most unsaved locks and revocations that are listed one by one. The others are only counted.
pub const UNSAVED_ITEMS_MAX: usize = 50;
/// Most kinds in a list of running operations, and most exit blockers.
pub const MAX_KINDS: usize = 16;
/// Most protocol versions in `helloMismatch.supported`.
pub const MAX_SUPPORTED_VERSIONS: usize = 8;

// ------------------------------------------------------------------------------------------
// Errors
// ------------------------------------------------------------------------------------------

/// Why a document or value was refused. Fixed codes only: no received text, no serde message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProtoError {
    #[error("empty document")]
    Empty,
    #[error("document too large")]
    TooLarge,
    #[error("byte order mark")]
    Bom,
    #[error("not valid utf-8")]
    NotUtf8,
    #[error("json nesting too deep")]
    TooDeep,
    /// Not well-formed JSON, or not an object at the top.
    #[error("malformed json")]
    Syntax,
    #[error("trailing data")]
    TrailingData,
    /// Wrong shape: unknown, duplicate or missing key, wrong type, bad enum object, a value
    /// outside its range, or a rule across several fields.
    #[error("schema violation")]
    Schema,
    /// A value built in code is not valid. The text is a type name from this crate.
    #[error("invalid value: {0}")]
    Invalid(&'static str),
    /// The value can not be put on the wire (for example an `Unrecognized` placeholder).
    #[error("value can not be sent")]
    Unsendable,
}

// ------------------------------------------------------------------------------------------
// Macros: strict structs, enums, string enums
// ------------------------------------------------------------------------------------------

/// Resolves a map key to one of a fixed set of static names, or to `None`.
struct KeySeed(&'static [&'static str]);

impl<'de> DeserializeSeed<'de> for KeySeed {
    type Value = Option<&'static str>;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
        struct V(&'static [&'static str]);
        impl Visitor<'_> for V {
            type Value = Option<&'static str>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a key")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Self::Value, E> {
                Ok(self.0.iter().copied().find(|k| *k == s))
            }
        }
        d.deserialize_str(V(self.0))
    }
}

/// Struct that deserializes only from a JSON object, with every key required and unique, and an
/// optional check across fields. Serializes as an object in declaration order. An unknown key
/// is an error.
macro_rules! strict_struct {
    ($($body:tt)*) => { wire_struct! { unknown_keys_ignored = false; $($body)* } };
}

/// Like `strict_struct`, but skips the values of unknown keys. **Only for the frozen bodies
/// named in the module docs.**
macro_rules! lenient_struct {
    ($($body:tt)*) => { wire_struct! { unknown_keys_ignored = true; $($body)* } };
}

macro_rules! wire_struct {
    (
        unknown_keys_ignored = $lenient:literal;
        $(#[$sm:meta])* $svis:vis struct $name:ident {
            $( $(#[$fm:meta])* $fvis:vis $field:ident : $ty:ty = $key:literal ),* $(,)?
        }
        $( check = $check:path; )?
    ) => {
        $(#[$sm])*
        $svis struct $name { $( $(#[$fm])* $fvis $field: $ty ),* }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("a json object")
                    }
                    #[allow(unused_mut)]
                    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<$name, A::Error> {
                        const KEYS: &[&str] = &[$($key),*];
                        $( let mut $field: Option<$ty> = None; )*
                        while let Some(k) = map.next_key_seed(KeySeed(KEYS))? {
                            match k {
                                $(
                                    Some($key) => {
                                        if $field.is_some() {
                                            return Err(<A::Error as de::Error>::custom("duplicate key"));
                                        }
                                        $field = Some(map.next_value::<$ty>()?);
                                    }
                                )*
                                _ if $lenient => {
                                    map.next_value::<IgnoredAny>()?;
                                }
                                _ => return Err(<A::Error as de::Error>::custom("unknown key")),
                            }
                        }
                        let value = $name {
                            $( $field: $field.ok_or_else(|| <A::Error as de::Error>::custom("missing key"))? ),*
                        };
                        $( $check(&value).map_err(<A::Error as de::Error>::custom)?; )?
                        Ok(value)
                    }
                }
                deserializer.deserialize_map(V)
            }
        }

        impl Serialize for $name {
            #[allow(unused_mut)]
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let keys: &[&str] = &[$($key),*];
                let mut m = serializer.serialize_map(Some(keys.len()))?;
                $( m.serialize_entry($key, &self.$field)?; )*
                m.end()
            }
        }
    };
}

/// Externally tagged enum whose variants each hold one strict struct. The wire form is an object
/// with exactly one key. There are no unit variants.
macro_rules! strict_enum {
    (
        $(#[$sm:meta])* $svis:vis enum $name:ident {
            $( $(#[$vm:meta])* $var:ident($ty:ty) = $key:literal ),+ $(,)?
        }
    ) => {
        $(#[$sm])*
        $svis enum $name { $( $(#[$vm])* $var($ty) ),+ }

        impl $name {
            /// The name of the variant on the wire.
            pub fn wire_name(&self) -> &'static str {
                match self { $( Self::$var(_) => $key ),+ }
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("an object with exactly one key")
                    }
                    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<$name, A::Error> {
                        const KEYS: &[&str] = &[$($key),+];
                        let key = map
                            .next_key_seed(KeySeed(KEYS))?
                            .ok_or_else(|| <A::Error as de::Error>::custom("empty object"))?;
                        let value = match key {
                            $( Some($key) => $name::$var(map.next_value::<$ty>()?), )+
                            _ => return Err(<A::Error as de::Error>::custom("unknown variant")),
                        };
                        // A second key, or the same key again, is never accepted.
                        if map.next_key::<IgnoredAny>()?.is_some() {
                            return Err(<A::Error as de::Error>::custom("extra key"));
                        }
                        Ok(value)
                    }
                }
                deserializer.deserialize_map(V)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut m = serializer.serialize_map(Some(1))?;
                match self { $( Self::$var(v) => m.serialize_entry($key, v)? ),+ }
                m.end()
            }
        }
    };
}

/// 1 to 32 ASCII letters, digits and hyphens.
fn is_unknown_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// A set of fixed strings. Deserializes only from a JSON string (not from `{"x":null}`).
/// With `unrecognized Name if check;` any other string that passes `check` becomes `Name`, which
/// can be received but never sent. With `other_strings_are Name;` every other string is received
/// as the known value `Name`, which must be the one that promises the least.
macro_rules! wire_enum {
    (
        $(#[$sm:meta])* $svis:vis enum $name:ident {
            $( $(#[$vm:meta])* $var:ident = $key:literal ),+ $(,)?
        }
        $( unrecognized $fb:ident if $fb_check:expr; )?
        $( other_strings_are $least:ident; )?
    ) => {
        $(#[$sm])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        $svis enum $name {
            $( $(#[$vm])* $var, )+
            $(
                /// A value from a newer peer that this version does not know. Never sent.
                $fb,
            )?
        }

        impl $name {
            /// Every known value, in declaration order.
            pub const ALL: &'static [Self] = &[$( Self::$var ),+];

            /// The string on the wire (`"unrecognized"` for the placeholder).
            pub fn as_str(&self) -> &'static str {
                match self {
                    $( Self::$var => $key, )+
                    $( Self::$fb => "unrecognized", )?
                }
            }

            #[allow(clippy::match_single_binding)]
            fn is_sendable(&self) -> bool {
                match self {
                    $( Self::$fb => false, )?
                    _ => true,
                }
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl Visitor<'_> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("a known string")
                    }
                    fn visit_str<E: de::Error>(self, s: &str) -> Result<$name, E> {
                        match s {
                            $( $key => Ok($name::$var), )+
                            #[allow(unused_variables, unreachable_code)]
                            other => {
                                $( if ($fb_check)(other) { return Ok($name::$fb); } )?
                                $( return Ok($name::$least); )?
                                Err(E::custom("unknown value"))
                            }
                        }
                    }
                }
                deserializer.deserialize_str(V)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                if !self.is_sendable() {
                    return Err(<S::Error as serde::ser::Error>::custom("value can not be sent"));
                }
                serializer.serialize_str(self.as_str())
            }
        }
    };
}

/// A string newtype checked by `fn(&str) -> bool` on construction and when parsed.
macro_rules! validated_string {
    ($(#[$m:meta])* $name:ident, $check:path) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq)]
        pub struct $name(String);

        impl $name {
            pub fn new(value: impl Into<String>) -> Result<Self, ProtoError> {
                let value = value.into();
                if $check(&value) {
                    Ok(Self(value))
                } else {
                    Err(ProtoError::Invalid(stringify!($name)))
                }
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl Visitor<'_> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("a valid string")
                    }
                    fn visit_str<E: de::Error>(self, s: &str) -> Result<$name, E> {
                        if $check(s) {
                            Ok($name(s.to_owned()))
                        } else {
                            Err(E::custom("invalid value"))
                        }
                    }
                }
                deserializer.deserialize_str(V)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }
    };
}

/// Canonical lowercase hyphenated UUID newtype.
macro_rules! uuid_id {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(uuid::Uuid);

        impl $name {
            /// Parse the canonical form only: 36 characters, lowercase hex, hyphens at 8/13/18/23.
            pub fn parse(s: &str) -> Result<Self, ProtoError> {
                parse_canonical_uuid(s)
                    .map(Self)
                    .ok_or(ProtoError::Invalid(stringify!($name)))
            }

            pub fn from_uuid(id: uuid::Uuid) -> Self {
                Self(id)
            }

            pub fn as_uuid(&self) -> uuid::Uuid {
                self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0.hyphenated())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                struct V;
                impl Visitor<'_> for V {
                    type Value = $name;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str("a canonical lowercase uuid")
                    }
                    fn visit_str<E: de::Error>(self, s: &str) -> Result<$name, E> {
                        parse_canonical_uuid(s)
                            .map($name)
                            .ok_or_else(|| E::custom("invalid id"))
                    }
                }
                deserializer.deserialize_str(V)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let mut buf = uuid::Uuid::encode_buffer();
                serializer.serialize_str(self.0.hyphenated().encode_lower(&mut buf))
            }
        }
    };
}

/// `Debug` that shows only the type name. For types that hold or contain a SAS or QR data.
macro_rules! opaque_debug {
    ($($t:ty),+) => {
        $(
            impl fmt::Debug for $t {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.debug_struct(stringify!($t)).finish_non_exhaustive()
                }
            }
        )+
    };
}

// ------------------------------------------------------------------------------------------
// Scalars
// ------------------------------------------------------------------------------------------

fn parse_canonical_uuid(s: &str) -> Option<uuid::Uuid> {
    let b = s.as_bytes();
    if b.len() != 36 {
        return None;
    }
    for (i, &c) in b.iter().enumerate() {
        let ok = if matches!(i, 8 | 13 | 18 | 23) {
            c == b'-'
        } else {
            matches!(c, b'0'..=b'9' | b'a'..=b'f')
        };
        if !ok {
            return None;
        }
    }
    uuid::Uuid::parse_str(s).ok()
}

uuid_id!(
    /// Client-chosen ID of a request. Also the ID of the operation it starts.
    RequestId
);
uuid_id!(
    /// Random ID of one daemon run. Every request after Hello carries it.
    InstanceId
);
uuid_id!(
    /// The bridge's own ID.
    BridgeId
);
uuid_id!(
    /// ID of a detached operation (equal to the request ID that started it).
    OperationId
);
uuid_id!(
    /// ID of one pairing session.
    SessionId
);
uuid_id!(
    /// ID of one phone's pairing attempt inside a session.
    PairingId
);
uuid_id!(
    /// ID of a registered device. Device pages are sorted by this.
    DeviceId
);

/// Reads an unsigned integer within `lo..=hi`.
fn de_uint<'de, D: Deserializer<'de>>(d: D, lo: u64, hi: u64) -> Result<u64, D::Error> {
    struct V(u64, u64);
    impl Visitor<'_> for V {
        type Value = u64;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an unsigned integer in range")
        }
        fn visit_u64<E: de::Error>(self, v: u64) -> Result<u64, E> {
            if (self.0..=self.1).contains(&v) {
                Ok(v)
            } else {
                Err(E::custom("integer out of range"))
            }
        }
    }
    d.deserialize_u64(V(lo, hi))
}

/// An integer in `0..=2^53-1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SafeU64(u64);

impl SafeU64 {
    pub const MAX: u64 = MAX_SAFE_INTEGER;

    pub fn new(v: u64) -> Result<Self, ProtoError> {
        if v <= Self::MAX {
            Ok(Self(v))
        } else {
            Err(ProtoError::Invalid("SafeU64"))
        }
    }

    /// For counters that can't get near the limit, such as `seq`. If one ever did, it would
    /// stay at the limit.
    pub fn saturating(v: u64) -> Self {
        Self(v.min(Self::MAX))
    }

    pub fn get(self) -> u64 {
        self.0
    }
}

impl<'de> Deserialize<'de> for SafeU64 {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        de_uint(d, 0, MAX_SAFE_INTEGER).map(SafeU64)
    }
}

impl Serialize for SafeU64 {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u64(self.0)
    }
}

/// Identifies one emergency lock, and so what an unlock may lift. It starts at a random value in
/// each daemon run, so it isn't for display: show the [`LockNumber`] instead. On the wire, it's
/// a JSON **number**. An unlock takes nothing else:
/// ```
/// use bridge_admin::proto::{EmergencyUnlock, LockEpoch, LockNumber};
/// fn unlock(epoch: LockEpoch, _: LockNumber) -> EmergencyUnlock {
///     EmergencyUnlock { expected_lock_epoch: epoch }
/// }
/// ```
/// ```compile_fail,E0308
/// use bridge_admin::proto::{EmergencyUnlock, LockEpoch, LockNumber};
/// fn unlock(_: LockEpoch, number: LockNumber) -> EmergencyUnlock {
///     EmergencyUnlock { expected_lock_epoch: number }
/// }
/// ```
/// ```compile_fail,E0277
/// use bridge_admin::proto::{EmergencyUnlock, LockEpoch, LockNumber};
/// fn unlock(_: LockEpoch, number: LockNumber) -> EmergencyUnlock {
///     EmergencyUnlock { expected_lock_epoch: number.into() }
/// }
/// ```
/// ```compile_fail,E0308
/// use bridge_admin::proto::{EmergencyUnlock, LockEpoch, LockNumber};
/// fn unlock(_: LockEpoch, _: LockNumber) -> EmergencyUnlock {
///     EmergencyUnlock { expected_lock_epoch: 4u64 }
/// }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LockEpoch(SafeU64);

impl LockEpoch {
    /// Only for the daemon, with its own `LockEpoch::to_wire`. A client uses the one that the
    /// owner was shown. It never fails: a larger value becomes the largest one that can be
    /// sent, and the daemon never lifts a lock with that one.
    pub fn from_daemon(epoch: u64) -> Self {
        LockEpoch(SafeU64::saturating(epoch))
    }

    /// Only for the daemon, for its own `LockEpoch::from_wire`.
    pub fn to_daemon(self) -> u64 {
        self.0.get()
    }
}

impl<'de> Deserialize<'de> for LockEpoch {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        SafeU64::deserialize(d).map(LockEpoch)
    }
}

impl Serialize for LockEpoch {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

/// The short number to show for a lock. Every daemon run counts from 0, so it doesn't identify a
/// lock, and nothing but the screen uses it. On the wire, it's a JSON **string** of digits (or
/// `null`), so it doesn't decode as a [`LockEpoch`], or the other way round. Any other string
/// is received as "unknown", so it can't hide the lock state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockNumber(Option<SafeU64>);

impl LockNumber {
    /// Never fails. A number that can't be sent becomes unknown, not another number.
    pub fn from_daemon(number: u64) -> Self {
        LockNumber(SafeU64::new(number).ok())
    }

    /// `None`: not known. Show the lock without a number, and never as "not locked".
    pub fn for_display(self) -> Option<u64> {
        self.0.map(SafeU64::get)
    }
}

impl<'de> Deserialize<'de> for LockNumber {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = LockNumber;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string of digits or null")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<LockNumber, E> {
                let number = s.parse().ok().filter(|n: &u64| n.to_string() == s);
                Ok(LockNumber(number.and_then(|n| SafeU64::new(n).ok())))
            }
            fn visit_unit<E: de::Error>(self) -> Result<LockNumber, E> {
                Ok(LockNumber(None))
            }
        }
        d.deserialize_any(V)
    }
}

impl Serialize for LockNumber {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Some(number) => s.collect_str(&number.get()),
            None => s.serialize_none(),
        }
    }
}

/// Which unsaved state the owner was shown. It is a type of its own, so no other number can be
/// used for a forced shutdown. A client can't make one, only receive it with the state that it
/// belongs to:
/// ```
/// use bridge_admin::proto::{SafeU64, UnsavedRevision};
/// fn read(revision: UnsavedRevision, n: SafeU64) -> (u64, u64) { (revision.get(), n.get()) }
/// ```
/// ```compile_fail,E0423
/// use bridge_admin::proto::{SafeU64, UnsavedRevision};
/// fn make(n: SafeU64) -> UnsavedRevision { UnsavedRevision(n) }
/// ```
/// ```compile_fail,E0308
/// use bridge_admin::proto::{SafeU64, UnsavedRevision};
/// fn make(n: SafeU64) -> UnsavedRevision { n }
/// ```
/// ```compile_fail,E0277
/// use bridge_admin::proto::{SafeU64, UnsavedRevision};
/// fn make(n: SafeU64) -> UnsavedRevision { n.into() }
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UnsavedRevision(SafeU64);

impl UnsavedRevision {
    /// For the daemon, to compare it. Never put it in an error.
    pub fn get(self) -> u64 {
        self.0.get()
    }

    /// At its largest value, it can't tell one state from the next. The daemon refuses a forced
    /// shutdown then, and a client doesn't offer one.
    pub fn is_exhausted(self) -> bool {
        self.get() >= SafeU64::MAX
    }
}

impl<'de> Deserialize<'de> for UnsavedRevision {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        SafeU64::deserialize(d).map(UnsavedRevision)
    }
}

impl Serialize for UnsavedRevision {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

/// A time in unix seconds, or `null` if the daemon has a time that can't be sent (before 1970,
/// or after 2^53-1). **`null` never means "didn't happen" or "no limit"**: whether a device is
/// revoked is in [`Revocation`], never in a time. Only for display: the PC's clock can be
/// changed, so order things by `seq`, never by time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnixTime(Option<SafeU64>);

impl UnixTime {
    /// Never fails and never changes the time: one that can't be sent becomes `null`.
    pub fn from_seconds(seconds: i64) -> Self {
        let seconds = u64::try_from(seconds).ok();
        UnixTime(seconds.and_then(|s| SafeU64::new(s).ok()))
    }

    /// `None`: there is a time, but it can't be shown.
    pub fn seconds(self) -> Option<u64> {
        self.0.map(SafeU64::get)
    }
}

impl<'de> Deserialize<'de> for UnixTime {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Option::deserialize(d).map(UnixTime)
    }
}

impl Serialize for UnixTime {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

/// Converts the size of a collection. Every item takes memory, so it can't reach `u32::MAX`.
fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// A protocol version number, at least 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProtocolVersion(u32);

impl ProtocolVersion {
    pub const V1: ProtocolVersion = ProtocolVersion(PROTOCOL_VERSION);

    pub fn new(v: u32) -> Result<Self, ProtoError> {
        if v >= 1 {
            Ok(Self(v))
        } else {
            Err(ProtoError::Invalid("ProtocolVersion"))
        }
    }

    pub fn get(self) -> u32 {
        self.0
    }
}

impl<'de> Deserialize<'de> for ProtocolVersion {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // Any version from 1 is accepted here; whether it is supported is the daemon's decision.
        de_uint(d, 1, u64::from(u32::MAX)).map(|v| ProtocolVersion(v as u32))
    }
}

impl Serialize for ProtocolVersion {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u32(self.0)
    }
}

/// A page size in `1..=MAX`. `MAX` is checked when compiling. It must fit the `u8` inside:
/// ```
/// assert!(bridge_admin::proto::PageLimit::<255>::new(255).is_ok());
/// ```
/// ```compile_fail,E0080
/// let _ = bridge_admin::proto::PageLimit::<256>::new(1);
/// ```
/// ```compile_fail,E0080
/// let _ = bridge_admin::proto::PageLimit::<0>::new(1);
/// ```
/// ```compile_fail,E0080
/// let _ = serde_json::from_str::<bridge_admin::proto::PageLimit<256>>("1");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageLimit<const MAX: usize>(u8);

impl<const MAX: usize> PageLimit<MAX> {
    /// Every way to make a value uses this.
    const MAX_FITS: () = assert!(MAX >= 1 && MAX <= u8::MAX as usize);

    pub fn new(v: usize) -> Result<Self, ProtoError> {
        const { Self::MAX_FITS };
        match u8::try_from(v) {
            Ok(n) if (1..=MAX).contains(&v) => Ok(Self(n)),
            _ => Err(ProtoError::Invalid("PageLimit")),
        }
    }

    pub fn get(self) -> usize {
        usize::from(self.0)
    }
}

impl<'de, const MAX: usize> Deserialize<'de> for PageLimit<MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        const { Self::MAX_FITS };
        de_uint(d, 1, MAX as u64).map(|v| PageLimit(v as u8))
    }
}

impl<const MAX: usize> Serialize for PageLimit<MAX> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u8(self.0)
    }
}

/// A list with at most `MAX` elements. The limit is enforced while reading, before the list grows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bounded<T, const MAX: usize>(Vec<T>);

impl<T, const MAX: usize> Bounded<T, MAX> {
    pub fn new(items: Vec<T>) -> Result<Self, ProtoError> {
        if items.len() <= MAX {
            Ok(Self(items))
        } else {
            Err(ProtoError::Invalid("Bounded"))
        }
    }

    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    pub fn into_vec(self) -> Vec<T> {
        self.0
    }
}

impl<'de, T: Deserialize<'de>, const MAX: usize> Deserialize<'de> for Bounded<T, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<T, const MAX: usize>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>, const MAX: usize> Visitor<'de> for V<T, MAX> {
            type Value = Bounded<T, MAX>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a short array")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<T>()? {
                    if items.len() == MAX {
                        return Err(<A::Error as de::Error>::custom("too many elements"));
                    }
                    items.push(item);
                }
                Ok(Bounded(items))
            }
        }
        d.deserialize_seq(V(std::marker::PhantomData))
    }
}

impl<T: Serialize, const MAX: usize> Serialize for Bounded<T, MAX> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(&self.0)
    }
}

/// The constant `"agettalk-admin"` that starts every frozen first frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Magic;

impl<'de> Deserialize<'de> for Magic {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Magic;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("the magic string")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Magic, E> {
                if s == MAGIC {
                    Ok(Magic)
                } else {
                    Err(E::custom("bad magic"))
                }
            }
        }
        d.deserialize_str(V)
    }
}

impl Serialize for Magic {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(MAGIC)
    }
}

fn is_display_name(s: &str) -> bool {
    s.len() <= MAX_NAME_BYTES && is_valid_name(s)
}

fn is_version(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
}

fn is_client_kind(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

fn b64url_index(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// `sha256:` + canonical unpadded base64url of 32 bytes (43 characters; the last one carries 4 bits).
fn is_fingerprint(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("sha256:") else {
        return false;
    };
    let b = rest.as_bytes();
    b.len() == 43
        && b.iter().all(|c| b64url_index(*c).is_some())
        && b64url_index(b[42]).is_some_and(|i| i % 4 == 0)
}

/// Lowercase hex of 1 to 20 bytes (a certificate serial).
fn is_serial_hex(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.len() & 1 == 0
        && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b64url_index(b).is_some())
}

fn is_endpoint(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && s.bytes().all(|b| b.is_ascii_graphic())
}

fn is_timestamp_text(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic())
}

validated_string!(
    /// A human-visible name (device or server) under `bridge_protocol::text::is_valid_name`
    /// and at most 256 bytes. Still untrusted text from a phone: show it as plain text.
    DisplayName,
    is_display_name
);
validated_string!(
    /// A version text such as `0.1.0`: 1 to 32 characters of `[0-9A-Za-z.+-]`.
    Version,
    is_version
);
validated_string!(
    /// Kind of client (`gui`, `cli`, ...): `[a-z][a-z0-9-]{0,31}`. Open, so that a later client
    /// can still use the frozen first frames.
    ClientKind,
    is_client_kind
);
validated_string!(
    /// `sha256:` followed by 43 canonical base64url characters.
    Fingerprint,
    is_fingerprint
);
validated_string!(
    /// Lowercase hex certificate serial, 2 to 40 characters, even length.
    SerialHex,
    is_serial_hex
);

/// A socket address in its canonical text form (`SocketAddr::to_string` gives back the input).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceAddr(SocketAddr);

impl ServiceAddr {
    pub fn new(addr: SocketAddr) -> Self {
        Self(addr)
    }

    pub fn get(&self) -> SocketAddr {
        self.0
    }
}

impl<'de> Deserialize<'de> for ServiceAddr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = ServiceAddr;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a socket address")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<ServiceAddr, E> {
                match s.parse::<SocketAddr>() {
                    Ok(a) if a.to_string() == s => Ok(ServiceAddr(a)),
                    _ => Err(E::custom("invalid address")),
                }
            }
        }
        d.deserialize_str(V)
    }
}

impl Serialize for ServiceAddr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(&self.0)
    }
}

/// The six-digit pairing code. Wiped on drop, hidden from `Debug`, compared in constant time.
/// It is only ever sent while a pairing is `pending`.
#[derive(Clone)]
pub struct Sas(Zeroizing<String>);

impl Sas {
    pub fn new(digits: &str) -> Result<Self, ProtoError> {
        if is_sas(digits) {
            Ok(Self(Zeroizing::new(digits.to_owned())))
        } else {
            Err(ProtoError::Invalid("Sas"))
        }
    }

    /// The digits. Do not log them.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

fn is_sas(s: &str) -> bool {
    s.len() == 6 && s.bytes().all(|b| b.is_ascii_digit())
}

impl PartialEq for Sas {
    fn eq(&self, other: &Self) -> bool {
        let (a, b) = (self.0.as_bytes(), other.0.as_bytes());
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

impl Eq for Sas {}

impl fmt::Debug for Sas {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sas(<redacted>)")
    }
}

impl<'de> Deserialize<'de> for Sas {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Sas;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("six digits")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Sas, E> {
                Sas::new(s).map_err(|_| E::custom("invalid code"))
            }
        }
        d.deserialize_str(V)
    }
}

impl Serialize for Sas {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

/// A string that is wiped on drop and hidden from `Debug`. Used inside [`QrPayloadSecret`].
struct SecretString(Zeroizing<String>);

impl SecretString {
    fn new(s: String) -> Self {
        Self(Zeroizing::new(s))
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = SecretString;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<SecretString, E> {
                Ok(SecretString::new(s.to_owned()))
            }
        }
        d.deserialize_str(V)
    }
}

impl Serialize for SecretString {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

// ------------------------------------------------------------------------------------------
// QR payload
// ------------------------------------------------------------------------------------------

strict_struct! {
    /// The QR payload including the one-time pairing token. Strings are wiped on drop; `Debug`
    /// shows nothing; there is no `Clone`. It only ever appears in the `pairingQr` result.
    pub struct QrPayloadSecret {
        v: u32 = "v",
        bridge_id: BridgeId = "bridgeId",
        server_name: SecretString = "serverName",
        endpoint: SecretString = "endpoint",
        pairing_endpoint: SecretString = "pairingEndpoint",
        server_key_fingerprint: SecretString = "serverKeyFingerprint",
        pairing_token: SecretString = "pairingToken",
        expires_at: SecretString = "expiresAt",
    }
    check = QrPayloadSecret::check;
}

opaque_debug!(QrPayloadSecret);

impl QrPayloadSecret {
    fn check(&self) -> Result<(), &'static str> {
        if self.v != 1
            || !is_display_name(&self.server_name.0)
            || !is_endpoint(&self.endpoint.0)
            || !is_endpoint(&self.pairing_endpoint.0)
            || !is_fingerprint(&self.server_key_fingerprint.0)
            || !is_token(&self.pairing_token.0)
            || !is_timestamp_text(&self.expires_at.0)
        {
            return Err("invalid qr payload");
        }
        Ok(())
    }

    /// Move a [`QrPayload`] in and check it. The strings are moved, not copied. If this fails
    /// they are wiped.
    pub fn new(qr: QrPayload) -> Result<Self, ProtoError> {
        // Move every string into a wiping wrapper before anything can fail.
        let server_name = SecretString::new(qr.server_name);
        let endpoint = SecretString::new(qr.endpoint);
        let pairing_endpoint = SecretString::new(qr.pairing_endpoint);
        let server_key_fingerprint = SecretString::new(qr.server_key_fingerprint);
        let pairing_token = SecretString::new(qr.pairing_token);
        let expires_at = SecretString::new(qr.expires_at);
        let value = Self {
            v: qr.v,
            bridge_id: BridgeId::parse(&qr.bridge_id)?,
            server_name,
            endpoint,
            pairing_endpoint,
            server_key_fingerprint,
            pairing_token,
            expires_at,
        };
        value
            .check()
            .map_err(|_| ProtoError::Invalid("QrPayloadSecret"))?;
        Ok(value)
    }

    pub fn bridge_id(&self) -> BridgeId {
        self.bridge_id
    }
    pub fn server_name(&self) -> &str {
        &self.server_name.0
    }
    pub fn endpoint(&self) -> &str {
        &self.endpoint.0
    }
    pub fn pairing_endpoint(&self) -> &str {
        &self.pairing_endpoint.0
    }
    pub fn server_key_fingerprint(&self) -> &str {
        &self.server_key_fingerprint.0
    }
    /// The one-time token. Do not log it.
    pub fn pairing_token(&self) -> &str {
        &self.pairing_token.0
    }
    pub fn expires_at(&self) -> &str {
        &self.expires_at.0
    }

    /// The JSON that the QR code carries (the camelCase form of `QrPayload`), in a buffer that is
    /// wiped on drop.
    pub fn to_qr_json(&self) -> Result<Zeroizing<Vec<u8>>, ProtoError> {
        to_json(self, SECRET_BUFFER, true)
    }
}

impl PartialEq for QrPayloadSecret {
    fn eq(&self, other: &Self) -> bool {
        self.v == other.v
            && self.bridge_id == other.bridge_id
            && *self.server_name.0 == *other.server_name.0
            && *self.endpoint.0 == *other.endpoint.0
            && *self.pairing_endpoint.0 == *other.pairing_endpoint.0
            && *self.server_key_fingerprint.0 == *other.server_key_fingerprint.0
            && *self.pairing_token.0 == *other.pairing_token.0
            && *self.expires_at.0 == *other.expires_at.0
    }
}

impl Eq for QrPayloadSecret {}

// ------------------------------------------------------------------------------------------
// Small enumerations
// ------------------------------------------------------------------------------------------

wire_enum! {
    /// Phone platform. A device row uses [`Label`] instead, because its record may contain
    /// something else.
    pub enum Platform { Android = "android", Ios = "ios" }
}

wire_enum! {
    /// The permissions that this version knows. Always used inside a [`Label`]: an
    /// unrecognized permission is never one of these.
    pub enum Permission {
        RoomRead = "room.read",
        RoomWrite = "room.write",
        RoomApprove = "room.approve",
        RoomCreate = "room.create",
        /// Answer the agent browser's saved-login requests (step 5).
        BrowserCredential = "browser.credential",
    }
}

wire_enum! {
    /// Where one save (the lock, one revocation) stands. This is a *state* shown in snapshots;
    /// the final answer of an operation is [`LockSaveResult`] or [`SaveResult`]. Any other
    /// string is received as `Unknown`, so that it can't hide the lock state.
    pub enum SaveState {
        Pending = "pending",
        Saved = "saved",
        NotSaved = "notSaved",
        Unknown = "unknown",
        SavedRollbackProtectionBehind = "savedRollbackProtectionBehind",
    }
    other_strings_are Unknown;
}

impl SaveState {
    /// Its state as an unsaved item. `None`: it's on disk, so a restart by itself won't undo it.
    /// **That isn't "fully saved"**: with `SavedRollbackProtectionBehind`, a restored backup
    /// might not be noticed. Nothing that is built from `None` may say more than "not unsaved"
    /// (see [`ShutdownMeaning`]).
    pub fn as_unsaved(self) -> Option<UnsavedState> {
        match self {
            SaveState::Pending => Some(UnsavedState::Pending),
            SaveState::NotSaved => Some(UnsavedState::NotSaved),
            SaveState::Unknown => Some(UnsavedState::Unknown),
            SaveState::Saved | SaveState::SavedRollbackProtectionBehind => None,
        }
    }
}

wire_enum! {
    /// Persistence of a lock at the moment it was applied in memory (after Hello). It can only
    /// be one of the two states that are still not on disk; "saved" is a different type
    /// ([`LockSaveResult`]). The frozen reply uses [`FrozenPersistence`].
    pub enum AppliedPersistence {
        /// Locked in memory; the save is running or waiting.
        Pending = "pending",
        /// Locked in memory; no save will be made (for example shutdown closed admission).
        NotSaved = "notSaved",
    }
}

wire_enum! {
    /// [`AppliedPersistence`] in the frozen `lockApplied`. **Every value means "locked now".**
    /// Any other string, whatever it is, is received as `Unrecognized`: "locked now, can't
    /// tell whether it's saved". It is never sent.
    pub enum FrozenPersistence {
        Pending = "pending",
        NotSaved = "notSaved",
    }
    unrecognized Unrecognized if |_: &str| true;
}

impl From<AppliedPersistence> for FrozenPersistence {
    fn from(p: AppliedPersistence) -> Self {
        match p {
            AppliedPersistence::Pending => FrozenPersistence::Pending,
            AppliedPersistence::NotSaved => FrozenPersistence::NotSaved,
        }
    }
}

wire_enum! {
    /// How an unlock that took effect was saved. An unlock only takes effect once it's on
    /// disk, so there is no "pending", "not saved" or "unknown".
    pub enum UnlockSave {
        Saved = "saved",
        SavedRollbackProtectionBehind = "savedRollbackProtectionBehind",
    }
}

wire_enum! {
    /// How the revocation in a [`NotWithdrawn`] ended. Only final results: the operation isn't
    /// done before its save ends. (A revocation that was saved cleanly is
    /// `endedAndWithdrawn`.)
    pub enum NotWithdrawnSave {
        NotSaved = "notSaved",
        Unknown = "unknown",
        SavedRollbackProtectionBehind = "savedRollbackProtectionBehind",
    }
}

wire_enum! {
    /// Why a save did not happen.
    pub enum NotSavedReason {
        /// The storage call failed (`NotSaved` in the daemon).
        WriteFailed = "writeFailed",
        /// Storage refused the write.
        Refused = "refused",
        /// Storage was already closed.
        Closed = "closed",
    }
}

wire_enum! {
    /// Where the daemon is between running and its exit. It is always sent as a [`Label`], so a
    /// name that this version doesn't know can't hide the lock state.
    ///
    /// **None of these means that everything is saved.** Use
    /// [`Snapshot::shutdown_meaning`], which also looks at the lock, what is unsaved and the
    /// other flags.
    ///
    /// One for each `ShutdownPhase` of the daemon (appendix A28). The four closed ones are the
    /// daemon's ends after its store has closed, in its order: the first that applies wins, so
    /// `closedUnsaved` comes before `closedSavingFailed`, which comes before
    /// `closedProtectionBehind`, which comes before `closed`. The exit codes below are the
    /// daemon's, and only [`ShutdownMeaning::daemon_exit_code`] may give one.
    ///
    /// `storeStuck` is retired (appendix 4 of the storage design): the daemon never gives up on
    /// a store that doesn't close. An old daemon's `storeStuck` is an unknown name here.
    pub enum Lifecycle {
        Running = "running",
        /// The network is off. Operations are still running, or saves are being tried again.
        Draining = "draining",
        /// The network is off and nothing is running, but there are unsaved locks or revocations.
        BlockedUnsaved = "blockedUnsaved",
        /// The store is being closed, however long that takes. Locks and revocations are still
        /// accepted, so there can be unsaved ones. With `storeClosed`, the store has closed
        /// already, and only the results of late saves and audit entries are awaited.
        Closing = "closing",
        /// The store is closed, and at that moment nothing was unsaved or uncertain, everything
        /// was protected against a rollback, saving never stopped and no audit entry of a
        /// rejection was missing. The only clean end: exit code 0. Never believe it without the
        /// rest of the state (see [`ShutdownMeaning`]).
        Closed = "closed",
        /// Closed, and every lock and revocation is saved, but the rollback protection (anchor
        /// or record) wasn't updated. **The next start may be refused.** Keep the data directory
        /// as it is. Exit code 6.
        ClosedProtectionBehind = "closedProtectionBehind",
        /// Closed, and no lock or revocation is unsaved or uncertain, but saving stopped after a
        /// permanent error, or audit entries of rejections are missing or may be missing. Some
        /// records of this run may not have been saved. Exit code 7.
        ClosedSavingFailed = "closedSavingFailed",
        /// Closed, but a lock or revocation came too late to be saved, or the result of a write
        /// isn't known (`uncertain`, also with nothing listed), or the shutdown task failed. A
        /// restart may undo it. Exit code 5.
        ClosedUnsaved = "closedUnsaved",
        /// The owner's forced shutdown is committed. It saved nothing, and unsaved changes may
        /// be lost. The process may still be running. Exit code 3.
        Forced = "forced",
        /// The owner ended a shutdown that couldn't finish by itself (`shutdownAbandon`,
        /// appendix A30-가): nothing was listed as unsaved, but the shutdown task had failed,
        /// the store's close was stuck, or the daemon's state couldn't be trusted. **Whether
        /// everything was saved isn't known.** The process may still be running. Exit code 5.
        Abandoned = "abandoned",
    }
}

wire_enum! {
    /// The state of a lock or revocation that a restart might undo. "Saved" isn't one of them.
    /// Any other string is received as `Unknown`: never as saved, and never as not saved.
    pub enum UnsavedState {
        /// Still being saved. Nobody knows yet how that will end.
        Pending = "pending",
        NotSaved = "notSaved",
        /// It may or may not be on disk.
        Unknown = "unknown",
    }
    other_strings_are Unknown;
}

wire_enum! {
    /// What an unsaved item is. Always used inside a [`Label`].
    pub enum UnsavedKind {
        Lock = "lock",
        /// By the owner, or the withdrawal of an approved device.
        Revocation = "revocation",
    }
}

wire_enum! {
    /// What a running operation does, but not for which device or request. Always used inside a
    /// [`Label`].
    pub enum OperationKind {
        Approval = "approval",
        UpdateRecord = "updateRecord",
        Unlock = "unlock",
        LockSave = "lockSave",
        /// Also the withdrawal of an approved device.
        RevocationSave = "revocationSave",
        /// The one automatic retry during a shutdown. Each save that it starts is counted too.
        ShutdownRetry = "shutdownRetry",
        /// The audit entry of a rejection that has already happened.
        RejectionRecord = "rejectionRecord",
        /// A change of the SSH/DB configuration (S5-1) that is being saved.
        ConfigSave = "configSave",
    }
}

wire_enum! {
    /// Why the daemon can't exit by itself now (appendix A16). Always used inside a [`Label`].
    /// The last four apply only in `closing`, or while late results are awaited once the store
    /// has closed. They can change without a new revision. **An empty list doesn't prove that
    /// the daemon can exit or that anything is saved.** Neither does an unknown reason, which
    /// must be shown as "another reason", never left out.
    ///
    /// `lateChange` is retired: the daemon no longer has it. An old daemon's `lateChange` is an
    /// unknown reason here.
    pub enum ExitBlocker {
        /// Operations haven't ended. How they will end isn't known, so nothing gives up on them.
        OperationsRunning = "operationsRunning",
        /// A restart may undo a lock or revocation.
        Unsaved = "unsaved",
        /// Only during a shutdown and together with `unsaved`: after a permanent error, this
        /// run starts no more writes, so trying again doesn't help. It is computed for each
        /// view, and goes away once nothing is unsaved or the shutdown is over. **That doesn't
        /// mean that saving works again.** [`SavingStopped`] is separate, and stays.
        SavingStopped = "savingStopped",
        /// The task that runs the shutdown stopped with an internal error. Nothing moves the
        /// shutdown on any more, so it never ends by itself, and it isn't known whether the
        /// store was asked to close. Takes the place of `storeClosing`. The flag
        /// [`UnsavedView::shutdown_failed`] is separate, and stays.
        ShutdownFailed = "shutdownFailed",
        /// The storage worker hasn't ended. Always there in `closing` unless `shutdownFailed`
        /// is, however long it takes. The daemon waits for it without a limit.
        StoreClosing = "storeClosing",
        AuditEntriesRunning = "auditEntriesRunning",
        /// Writes have reached the store, or are about to. Their results aren't known.
        WritesRunning = "writesRunning",
        /// After a failed, interrupted or unprotected write, even a read may have to write.
        StoreUnsettled = "storeUnsettled",
    }
}

wire_enum! {
    /// Daemon mode. Only `normal` is defined; a mode from a newer daemon is accepted as
    /// `Unrecognized` so that a client can hide normal controls but keep Lock.
    pub enum Mode { Normal = "normal" }
    unrecognized Unrecognized if is_unknown_token;
}

wire_enum! {
    /// Phase of a pairing session.
    pub enum PairingPhase {
        Open = "open",
        AwaitingReveal = "awaitingReveal",
        Pending = "pending",
        Approving = "approving",
        ApprovedNotCollected = "approvedNotCollected",
        ResultReturned = "resultReturned",
        Rejected = "rejected",
        Closed = "closed",
    }
}

wire_enum! {
    /// The audit events that this version knows. Always used inside a [`Label`].
    pub enum AuditEvent {
        PairApproved = "pairApproved",
        PairRejected = "pairRejected",
        DeviceRevoked = "deviceRevoked",
        EmergencyLocked = "emergencyLocked",
        EmergencyUnlocked = "emergencyUnlocked",
    }
}

wire_enum! {
    /// What to do after `notRegistered`.
    pub enum RetryHint {
        /// Offer another approval only if a **new** snapshot still has this pairing as
        /// `pending`, [`OperationDone::store_error`] is `notPermanent`, and [`SavingStopped`]
        /// is `NotReported`. Never approve again by itself.
        CheckSnapshot = "checkSnapshot",
        /// Never offer another approval. After a permanent error, the daemon has rejected the
        /// pairing, even though nothing was written.
        Never = "never",
    }
}

wire_enum! {
    /// What is known about a storage error of a finished operation. **This is separate from
    /// what is on disk**, which only the [`Outcome`] says. Even a saved change can have a
    /// permanent error (with the rollback protection behind). Only this code is sent, never the
    /// text of an error: that can contain paths. Any other string is received as `Unknown`.
    pub enum StoreErrorKind {
        /// The operation ended without a storage error. It isn't proof that saving works.
        None = "none",
        /// An error that isn't known to be permanent. Trying again may or may not help.
        NotPermanent = "notPermanent",
        /// This daemon run can't write any more. **Never suggest trying again**, whatever the
        /// outcome is.
        Permanent = "permanent",
        /// It isn't known whether there was an error, or which kind, for example after an
        /// interrupted save. **Don't suggest trying again.**
        Unknown = "unknown",
    }
    other_strings_are Unknown;
}

wire_enum! {
    /// Reason of a refused first frame. A later daemon may add codes, so an unknown code is
    /// accepted as `Unrecognized` (never sent). Except for `Internal` and `Unrecognized`, these
    /// promise that the frame did nothing. **A daemon that has started to act on a frame must
    /// not use the others.**
    pub enum RefusedCode {
        /// The frame couldn't be read. Nothing ran.
        InvalidFrame = "invalidFrame",
        /// No room for the connection. Nothing ran.
        Busy = "busy",
        /// Only for `stopGracefully`: it was for another daemon run. Nothing ran.
        InstanceChanged = "instanceChanged",
        /// It isn't known what happened.
        Internal = "internal",
    }
    unrecognized Unrecognized if is_unknown_token;
}

wire_enum! {
    /// Why a request was **not started** (`{"notStarted":{"reason":...}}`).
    ///
    /// The daemon may only send it if **this request** has started nothing at all. It is an
    /// immediate refusal, so no [`Outcome`] has such a value. A daemon that has accepted or
    /// started the work must not send it, and must not turn another error into it. What it lets
    /// a client say also depends on the command that was sent: see `not_started_rule`.
    ///
    /// A reason from a newer daemon is accepted as `Unrecognized` and never sent.
    pub enum NotStartedReason {
        /// Only for `emergencyUnlock`: another unlock is still running (`UnlockError::InProgress`).
        /// This request doesn't join it, and the other one reports its own result.
        InProgress = "inProgress",
        /// Only for `pairingStart`, `pairingApprove` and `emergencyUnlock`: the limit on running
        /// operations is reached (`ApproveRefusal::Busy`, or a full operation table).
        TooManyOperations = "tooManyOperations",
        /// Only for `pairingStart`: too many starts are in progress or waiting
        /// (`StartRefusal::TooManyStarts`), so this one never began. **Never for
        /// `StartFailure::PortBusy`**: by then, the previous session has been closed, and a
        /// device that it never delivered may have been withdrawn.
        TooManyStarts = "tooManyStarts",
        /// Only for `pairingStart`: nothing can be saved any more in this daemon run
        /// (`StartRefusal::SavingStopped`). The daemon checks it **before** it accepts the start
        /// (appendix A30 (f)), so nothing was opened or closed. Trying again can't help in this
        /// run. A start that was accepted and only then found this ends as
        /// [`PairingStartFailure::NothingCanBeSaved`] instead.
        SavingStopped = "savingStopped",
    }
    unrecognized Unrecognized if is_unknown_token;
}

wire_enum! {
    /// Error codes of a command result (`{"error":{"code":...}}`). An unknown code is accepted
    /// as `Unrecognized` (never sent).
    ///
    /// An error is never a success, but it doesn't always mean that nothing happened. **A code
    /// alone doesn't say.** That depends on the command that was sent, and the decision for each
    /// pair is in `error_rule`. The notes below say what the daemon promises. "Started nothing"
    /// is only about this one request, never about an earlier one.
    ///
    /// No error has any other field. In particular, none contains the current unsaved revision.
    pub enum ErrorCode {
        /// The daemon couldn't read the request and closes the connection. This is the only
        /// code without a request ID (see [`Response::invalid_request`]), so nobody knows which
        /// request it is about.
        InvalidRequest = "invalidRequest",
        /// The shown pairing data no longer matches. Started nothing; start the check again.
        PairingChanged = "pairingChanged",
        /// A pairing session is already active. Only if that was checked before the start was
        /// accepted: started nothing. A start that finds out later ends as
        /// [`PairingStartFailure::OtherSessionActive`].
        PairingActive = "pairingActive",
        /// The session ID isn't the current session. Nothing was done to that one.
        StaleSession = "staleSession",
        /// `pairingQr` for a session that isn't `open`. No QR payload was made.
        SessionNotOpen = "sessionNotOpen",
        /// The bridge is locked. **Not** "started nothing".
        EmergencyLocked = "emergencyLocked",
        /// A pairing error without a more specific code. **Not** "started nothing".
        PairingFailed = "pairingFailed",
        /// No such device, so there was nothing to revoke. This immediate error is the only way
        /// to say so.
        DeviceNotFound = "deviceNotFound",
        /// `expectedLockEpoch` of an unlock isn't the current epoch. **Only ever an immediate
        /// refusal**, checked before the unlock was accepted: started nothing. An unlock that
        /// was accepted and then lost to a newer lock ends as [`Outcome::UnlockSuperseded`]
        /// instead. Neither says what the current lock state is: read a new `snapshot`.
        LockEpochMismatch = "lockEpochMismatch",
        /// Unlock refused while a lock save is pending. Started nothing.
        LockSavePending = "lockSavePending",
        /// There was no lock to lift when this unlock arrived, so it started nothing. The check
        /// and the refusal are one step with accepting an unlock. **It doesn't mean that an
        /// earlier unlock didn't run: that one may well be why there was no lock.** It says
        /// nothing about the state now either: read a new `snapshot`.
        NotLocked = "notLocked",
        /// Same request ID with another command or other arguments. An operation with this ID
        /// exists, and may have run.
        IdConflict = "idConflict",
        /// The request was for another daemon run. The reply names this run, not the one in the
        /// request, so the two don't match. A client never takes it for "didn't run". If they
        /// do match, the reply contradicts itself and says nothing at all.
        InstanceChanged = "instanceChanged",
        /// No promise about what happened. This version never sends it after Hello: a request
        /// that wasn't started because of running operations gets a [`NotStartedReason`].
        Busy = "busy",
        /// An audit read couldn't get storage in time. It may still be running.
        StorageBusy = "storageBusy",
        /// Refused on arrival. Never for `deviceRevoke`, `emergencyLock`, `shutdown`,
        /// `shutdownForce` or `shutdownAbandon`, which have no rate limit, or for a repeat of an
        /// accepted request.
        RateLimited = "rateLimited",
        /// Refused before it was accepted, because the daemon is shutting down. Never for
        /// `snapshot`, `operationGet`, `devicesList`, `pairingCancel`, `pairingReject` (both take
        /// effect at once, whatever happens to the audit entry), `deviceRevoke`,
        /// `emergencyLock`, `shutdown`, `shutdownForce` or `shutdownAbandon`.
        ShuttingDown = "shuttingDown",
        /// `shutdownForce` while the daemon is running normally: this request forced nothing.
        /// Forcing needs a graceful shutdown that has already begun.
        NotShuttingDown = "notShuttingDown",
        /// `shutdownForce` for a state that isn't the current one (also if the revision can't go
        /// up any more): this request forced nothing. Show the owner the new state and ask
        /// again. **Never retry by itself.** The current revision is deliberately not in here.
        UnsavedChanged = "unsavedChanged",
        /// `shutdownForce` with no unsaved lock or revocation: this request forced nothing, even
        /// if the shutdown is stuck. See [`ExitBlocker`] for what it is waiting for.
        NothingUnsaved = "nothingUnsaved",
        /// `shutdownForce` after the shutdown had ended in some way. That may be because of an
        /// earlier `shutdownForce`, so it is always "unconfirmed". It doesn't say that the
        /// process has exited, or that anything was saved.
        ShutdownFinished = "shutdownFinished",
        /// `shutdownAbandon` while nothing shows that the shutdown can't finish by itself: the
        /// shutdown task hasn't failed, the store isn't being closed, and the daemon's state can
        /// be trusted. This request ended nothing. Wait for the shutdown, and look at what it is
        /// waiting for ([`ExitBlocker`]).
        NotStuck = "notStuck",
        /// A configuration change (S5-1) that the daemon refused before it wrote anything. Each
        /// of the next thirteen **started nothing**, for the commands in `error_rule`.
        ///
        /// The profile breaks a rule (`bridge-rooms`), or its TLS anchor isn't one certificate.
        InvalidProfile = "invalidProfile",
        /// A link-local or cloud metadata target. Never registered.
        ForbiddenTarget = "forbiddenTarget",
        /// The named profile, SSH key, host key, approval key or device isn't there (or a
        /// profile isn't enabled any more). For `execProfileCwdLabelsSet` also: the profile is
        /// no longer the one that was read (`expectedDigest`); read the list again.
        ItemNotFound = "itemNotFound",
        /// The file on this PC can't be read: missing, a link, not a file or too large.
        FileUnreadable = "fileUnreadable",
        /// Not an encrypted key. Encrypt it with a trusted local tool first.
        KeyNotEncrypted = "keyNotEncrypted",
        /// Not an encrypted OpenSSH key with `aes256-ctr`/`aes256-gcm` and `bcrypt-pbkdf`, or an
        /// RSA, DSA or other unsupported algorithm.
        KeyUnsupported = "keyUnsupported",
        /// The SSH key is used by an enabled profile. Disable those profiles first.
        KeyInUse = "keyInUse",
        /// The same SSH key (same fingerprint) is already imported.
        AlreadyExists = "alreadyExists",
        /// The daemon already keeps as many of these as it allows.
        TooMany = "tooMany",
        /// There is no pending host key for that endpoint.
        NotPending = "notPending",
        /// The pending host key has another fingerprint. Nothing was trusted.
        FingerprintMismatch = "fingerprintMismatch",
        /// The six-digit code doesn't match the approval key's. Nothing was approved.
        CodeMismatch = "codeMismatch",
        /// The emergency lock is on, and this change would loosen the configuration: a new
        /// profile, a profile update that does more than narrow it, a trusted host key, an
        /// approved approval key or an imported SSH key. Nothing was written. Disabling,
        /// removing, forgetting, revoking and a narrowing update are still allowed.
        ConfigLocked = "configLocked",
        /// The change couldn't be saved, and isn't in effect. Started nothing that stays.
        ConfigNotSaved = "configNotSaved",
        /// It isn't known whether the change was saved. A tightening change (disable, remove,
        /// forget, revoke) is in effect now anyway; anything else isn't, but may come back
        /// after a restart.
        ConfigSaveUnknown = "configSaveUnknown",
        /// `networkSet` with values that this build doesn't accept. Nothing was saved.
        InvalidSetting = "invalidSetting",
        /// `historyClear` (H4): the room's process runs; stop it first. Nothing was deleted.
        RoomRunning = "roomRunning",
        /// `backupInspect` or `backupRestore`: wrong passphrase, or the file was changed or
        /// damaged (the two can't be told apart). Nothing was changed.
        WrongPassphrase = "wrongPassphrase",
        /// The daemon couldn't build its real reply. This says nothing about the request, which
        /// may have taken effect.
        ReplyUnavailable = "replyUnavailable",
        /// It isn't known what happened. Never show this as "not registered".
        Internal = "internal",
    }
    unrecognized Unrecognized if is_unknown_token;
}

wire_enum! {
    /// Why an accepted `pairingStart` opened no session ([`Outcome::PairingStartFailed`]). With
    /// every known code, this start left **no new session open**. That is all: it isn't "nothing
    /// ran". Any of them can come after the previous session was closed and a device that it
    /// never delivered was withdrawn. Read the snapshot and the devices again.
    ///
    /// An unknown code is accepted as `Unrecognized` (never sent), and says nothing at all.
    pub enum PairingStartFailure {
        /// A lock was set before or during the start, even if it has been lifted again.
        LockedDuringStart = "lockedDuringStart",
        /// Another session is active.
        OtherSessionActive = "otherSessionActive",
        /// The previous listener didn't free its port in time (`StartFailure::PortBusy`). The
        /// previous session has been closed.
        PreviousPortBusy = "previousPortBusy",
        ShutdownDuringStart = "shutdownDuringStart",
        /// The listener or the session couldn't be created.
        SetupFailed = "setupFailed",
        /// Nothing can be saved any more in this daemon run (`StartFailure::SavingStopped`, after
        /// the start was accepted). An older session may still be open. **Never suggest trying
        /// again.**
        NothingCanBeSaved = "nothingCanBeSaved",
    }
    unrecognized Unrecognized if is_unknown_token;
}

wire_enum! {
    /// Why an accepted approval ended **before its registration write was started**
    /// ([`Outcome::ApprovalStopped`]). With every known code, that approval wrote no
    /// registration and issued no certificate.
    ///
    /// **Once the write has started, the daemon must not send this.** The result is then what
    /// became of the registration: [`Outcome::NotRegistered`] (the failed write left no trace),
    /// [`Outcome::EndedAndWithdrawn`] or [`Outcome::NotWithdrawn`]. If the daemon can't tell
    /// which side of the write an error came from, it must send [`Outcome::Internal`].
    ///
    /// An unknown code is accepted as `Unrecognized` (never sent), and says nothing at all.
    pub enum ApprovalStop {
        LockedBeforeWrite = "lockedBeforeWrite",
        /// The pairing ended, expired, or could no longer be approved.
        PairingEndedBeforeWrite = "pairingEndedBeforeWrite",
    }
    unrecognized Unrecognized if is_unknown_token;
}

/// A fixed set of names that stored data may have values outside of. See [`Label`].
pub trait LabelName: Copy + Eq + fmt::Debug {
    /// Exact match only.
    fn from_name(name: &str) -> Option<Self>;
    fn name(self) -> &'static str;
}

/// What [`Label::from_stored`] sends for text that breaks the rules for labels.
const UNRECOGNIZED: &str = "unrecognized";

/// 1 to 32 characters of `[A-Za-z0-9._-]`, so it needs no escaping.
fn is_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A known name, or an *unrecognized* value that really is in the daemon's data (or that a
/// newer daemon knows). On the wire it's a string: 1 to 32 characters of `[A-Za-z0-9._-]`.
///
/// An unrecognized value can be sent, but its text can't be read here: show it as "unknown"
/// (알 수 없음). It's never treated as a known name, as normal or as a success. Its text can
/// never be a known name: only [`from_stored`](Self::from_stored) and the decoder make
/// labels, and both check the known names first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Label<K>(LabelRepr<K>);

#[derive(Debug, Clone, PartialEq, Eq)]
enum LabelRepr<K> {
    Known(K),
    Unrecognized(String),
}

impl<K: LabelName> Label<K> {
    /// Never fails. Text that can't be sent as a label is replaced by `unrecognized`, which is
    /// no known name either. Nothing is trimmed, changed to another case or cut short to make
    /// it match.
    pub fn from_stored(text: &str) -> Self {
        Self::parse(text).unwrap_or_else(|| Label(LabelRepr::Unrecognized(UNRECOGNIZED.to_owned())))
    }

    fn parse(text: &str) -> Option<Self> {
        if let Some(known) = K::from_name(text) {
            return Some(Label(LabelRepr::Known(known)));
        }
        is_label(text).then(|| Label(LabelRepr::Unrecognized(text.to_owned())))
    }

    /// `None`: unrecognized.
    pub fn known(&self) -> Option<K> {
        match self.0 {
            LabelRepr::Known(known) => Some(known),
            LabelRepr::Unrecognized(_) => None,
        }
    }

    /// The text on the wire: a known name, or the unrecognized one as received (for display
    /// only, never to decide anything).
    pub fn wire(&self) -> &str {
        match &self.0 {
            LabelRepr::Known(known) => known.name(),
            LabelRepr::Unrecognized(text) => text,
        }
    }
}

impl<K: LabelName> From<K> for Label<K> {
    fn from(known: K) -> Self {
        Label(LabelRepr::Known(known))
    }
}

impl<'de, K: LabelName> Deserialize<'de> for Label<K> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V<K>(std::marker::PhantomData<K>);
        impl<K: LabelName> Visitor<'_> for V<K> {
            type Value = Label<K>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a short label")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<Label<K>, E> {
                Label::parse(s).ok_or_else(|| E::custom("invalid label"))
            }
        }
        d.deserialize_str(V(std::marker::PhantomData))
    }
}

impl<K: LabelName> Serialize for Label<K> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.wire())
    }
}

/// Lets stored values outside these names be sent as a [`Label`].
macro_rules! label_names {
    ($($name:ident),+) => {
        $(
            impl LabelName for $name {
                fn from_name(name: &str) -> Option<Self> {
                    Self::ALL.iter().copied().find(|k| k.as_str() == name)
                }
                fn name(self) -> &'static str {
                    self.as_str()
                }
            }
        )+
    };
}

label_names!(
    Platform,
    Permission,
    AuditEvent,
    Lifecycle,
    UnsavedKind,
    OperationKind,
    ExitBlocker
);

// ------------------------------------------------------------------------------------------
// Frozen first frames
// ------------------------------------------------------------------------------------------

lenient_struct! {
    /// `{"hello":{"magic":"agettalk-admin","protocol":1,"client":"gui","clientVersion":"0.1.0"}}`
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Hello {
        pub magic: Magic = "magic",
        pub protocol: ProtocolVersion = "protocol",
        pub client: ClientKind = "client",
        pub client_version: Version = "clientVersion",
    }
}

lenient_struct! {
    /// `{"lockNow":{"magic":"agettalk-admin","requestId":"<uuid>"}}`: works without a Hello.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LockNow {
        pub magic: Magic = "magic",
        pub request_id: RequestId = "requestId",
    }
}

strict_struct! {
    /// `{"stopGracefully":{"magic":"agettalk-admin","requestId":"<uuid>","instanceId":"<uuid>"}}`
    ///
    /// Strict, unlike the other first frames: a stop that asks for something this version
    /// doesn't know (such as a forced one) must not run as a normal stop.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct StopGracefully {
        pub magic: Magic = "magic",
        pub request_id: RequestId = "requestId",
        pub instance_id: InstanceId = "instanceId",
    }
}

strict_enum! {
    /// The only things a client may send as the first frame of a connection. Frozen: this enum
    /// can never gain approval, unlock or any other command.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum FirstFrame {
        Hello(Hello) = "hello",
        LockNow(LockNow) = "lockNow",
        StopGracefully(StopGracefully) = "stopGracefully",
    }
}

lenient_struct! {
    /// `{"helloOk":{...}}`
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct HelloOk {
        pub protocol: ProtocolVersion = "protocol",
        pub daemon_version: Version = "daemonVersion",
        pub instance_id: InstanceId = "instanceId",
        pub bridge_id: BridgeId = "bridgeId",
        pub seq: SafeU64 = "seq",
    }
}

/// Protocol versions the daemon speaks: 1 to 8 numbers in strictly increasing order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportedVersions(Bounded<ProtocolVersion, MAX_SUPPORTED_VERSIONS>);

impl SupportedVersions {
    pub fn new(versions: Vec<ProtocolVersion>) -> Result<Self, ProtoError> {
        let list = Bounded::new(versions)?;
        if list.as_slice().is_empty() || !list.as_slice().windows(2).all(|w| w[0] < w[1]) {
            return Err(ProtoError::Invalid("SupportedVersions"));
        }
        Ok(Self(list))
    }

    pub fn as_slice(&self) -> &[ProtocolVersion] {
        self.0.as_slice()
    }
}

impl<'de> Deserialize<'de> for SupportedVersions {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let list = Bounded::<ProtocolVersion, MAX_SUPPORTED_VERSIONS>::deserialize(d)?;
        SupportedVersions::new(list.into_vec())
            .map_err(|_| <D::Error as de::Error>::custom("invalid version list"))
    }
}

impl Serialize for SupportedVersions {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

lenient_struct! {
    /// `{"helloMismatch":{...}}`
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct HelloMismatch {
        pub supported: SupportedVersions = "supported",
        pub daemon_version: Version = "daemonVersion",
        pub instance_id: InstanceId = "instanceId",
    }
}

lenient_struct! {
    /// `{"lockApplied":{...}}` as the reply to the frozen `lockNow`. Means locked **in memory** at
    /// that moment, not saved, whatever `persistence` says.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LockAppliedFrame {
        pub request_id: RequestId = "requestId",
        pub instance_id: InstanceId = "instanceId",
        pub seq: SafeU64 = "seq",
        /// This frozen frame has no [`LockNumber`]. Read it from a new state.
        pub lock_epoch: LockEpoch = "lockEpoch",
        pub connections_cut: u32 = "connectionsCut",
        pub persistence: FrozenPersistence = "persistence",
    }
}

lenient_struct! {
    /// `{"stopAccepted":{...}}`
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct StopAccepted {
        pub request_id: RequestId = "requestId",
        pub instance_id: InstanceId = "instanceId",
        pub seq: SafeU64 = "seq",
    }
}

lenient_struct! {
    /// `{"refused":{"code":"invalidFrame"}}`
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Refused {
        pub code: RefusedCode = "code",
    }
}

strict_enum! {
    /// What the daemon may answer to a first frame. Frozen like [`FirstFrame`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum FirstReply {
        HelloOk(HelloOk) = "helloOk",
        HelloMismatch(HelloMismatch) = "helloMismatch",
        LockApplied(LockAppliedFrame) = "lockApplied",
        StopAccepted(StopAccepted) = "stopAccepted",
        Refused(Refused) = "refused",
    }
}

// ------------------------------------------------------------------------------------------
// Commands (after Hello)
// ------------------------------------------------------------------------------------------

strict_struct! {
    /// `{}`
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Empty {}
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DevicesList {
        /// Continue after this device ID, or `null` for the first page.
        pub after: Option<DeviceId> = "after",
        pub limit: PageLimit<DEVICES_PAGE_MAX> = "limit",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AuditList {
        pub limit: PageLimit<AUDIT_PAGE_MAX> = "limit",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct OperationRef {
        pub operation_id: OperationId = "operationId",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SessionRef {
        pub session_id: SessionId = "sessionId",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DeviceRef {
        pub device_id: DeviceId = "deviceId",
    }
}

strict_struct! {
    /// Exactly what the owner was shown. The server compares every field with its state.
    #[derive(Clone, PartialEq, Eq)]
    pub struct Shown {
        pub session_id: SessionId = "sessionId",
        pub pairing_id: PairingId = "pairingId",
        pub sas: Sas = "sas",
        pub device_spki_fingerprint: Fingerprint = "deviceSpkiFingerprint",
        pub device_name: DisplayName = "deviceName",
        pub platform: Platform = "platform",
    }
}

strict_struct! {
    #[derive(Clone, PartialEq, Eq)]
    pub struct PairingApprove {
        pub shown: Shown = "shown",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PairingReject {
        pub session_id: SessionId = "sessionId",
        pub pairing_id: PairingId = "pairingId",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct EmergencyUnlock {
        /// The lock epoch the owner saw. The daemon refuses if it changed.
        pub expected_lock_epoch: LockEpoch = "expectedLockEpoch",
    }
}

strict_struct! {
    /// Gives up on unsaved locks and revocations. Only the owner may decide that, after a
    /// complete warning. The client makes it from a [`ForceConfirmation`] and in no other way:
    /// `transport::Session::request` refuses this command. For the server:
    /// ```
    /// use bridge_admin::proto::{ShutdownForce, UnsavedRevision};
    /// fn read(force: ShutdownForce) -> UnsavedRevision { force.unsaved_revision() }
    /// ```
    /// ```compile_fail,E0451
    /// use bridge_admin::proto::{ShutdownForce, UnsavedRevision};
    /// fn make(unsaved_revision: UnsavedRevision) -> ShutdownForce {
    ///     ShutdownForce { unsaved_revision }
    /// }
    /// ```
    ///
    /// Besides the revision, it has the [`ShutdownConcerns`] that the owner was shown, because
    /// the revision doesn't cover them. The daemon commits only if all of them are still the
    /// same (see [`ForceExpectation::check`]).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ShutdownForce {
        unsaved_revision: UnsavedRevision = "unsavedRevision",
        uncertain: bool = "uncertain",
        protection_behind: bool = "protectionBehind",
        missed_rejections: MissedRejections = "missedRejections",
        shutdown_failed: bool = "shutdownFailed",
    }
}

impl ShutdownForce {
    pub fn unsaved_revision(&self) -> UnsavedRevision {
        self.unsaved_revision
    }

    /// As the owner was shown them.
    pub fn concerns(&self) -> ShutdownConcerns {
        ShutdownConcerns {
            uncertain: self.uncertain,
            protection_behind: self.protection_behind,
            missed_rejections: self.missed_rejections,
            shutdown_failed: self.shutdown_failed,
        }
    }

    fn confirms(&self) -> Confirmed {
        Confirmed {
            revision: self.unsaved_revision,
            concerns: self.concerns(),
        }
    }
}

/// A set of known exit blockers, as the owner was shown them. On the wire, a list of their
/// names, each at most once, in the order of [`ExitBlocker::ALL`]. A repeated or unknown name
/// doesn't decode. A client only makes one from a state whose blockers it knows **all** of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ExitBlockerSet(u16);

impl ExitBlockerSet {
    fn bit(blocker: ExitBlocker) -> u16 {
        // `ALL` has every value, and fewer than 16 of them.
        let place = ExitBlocker::ALL.iter().position(|b| *b == blocker);
        place.map_or(0, |place| 1 << place)
    }

    pub fn insert(&mut self, blocker: ExitBlocker) {
        self.0 |= Self::bit(blocker);
    }

    pub fn contains(self, blocker: ExitBlocker) -> bool {
        self.0 & Self::bit(blocker) != 0
    }

    /// In the order of [`ExitBlocker::ALL`].
    pub fn iter(self) -> impl Iterator<Item = ExitBlocker> {
        ExitBlocker::ALL
            .iter()
            .copied()
            .filter(move |b| self.contains(*b))
    }

    /// Whether it shows that the shutdown can't finish by itself (A33): the shutdown task failed
    /// (at once), or the daemon has waited for its store to close for at least
    /// [`STORE_CLOSE_STUCK_AFTER`] (`store_close_stuck`, which only counts with the
    /// `storeClosing` blocker). A state that can't be trusted is stuck too, but has no blockers
    /// to show. The daemon's gate and the client's warning both decide with this.
    pub fn shows_stuck(self, store_close_stuck: bool) -> bool {
        self.contains(ExitBlocker::ShutdownFailed)
            || (store_close_stuck && self.contains(ExitBlocker::StoreClosing))
    }
}

/// How long the store's close must have lasted before an abandon counts it as stuck (A33). A
/// close that takes a few seconds is normal; ending the process then would interrupt it for
/// nothing. `ShutdownFailed` and a poisoned state are stuck at once. The daemon measures it
/// with a monotonic clock from the moment its shutdown began to close the store, and sends what
/// is left of it as [`UnsavedObserved::stuck_after`].
pub const STORE_CLOSE_STUCK_AFTER: Duration = Duration::from_secs(30);

/// What is left of [`STORE_CLOSE_STUCK_AFTER`] after the store's close has lasted `closing_for`.
/// Zero once it counts as stuck. Allocates nothing.
pub fn store_close_stuck_after(closing_for: Duration) -> Duration {
    STORE_CLOSE_STUCK_AFTER.saturating_sub(closing_for)
}

impl FromIterator<ExitBlocker> for ExitBlockerSet {
    fn from_iter<I: IntoIterator<Item = ExitBlocker>>(iter: I) -> Self {
        let mut set = Self::default();
        iter.into_iter().for_each(|b| set.insert(b));
        set
    }
}

impl Serialize for ExitBlockerSet {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.iter())
    }
}

impl<'de> Deserialize<'de> for ExitBlockerSet {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = ExitBlockerSet;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of known exit blockers, each once, in their order")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<ExitBlockerSet, A::Error> {
                let mut set = ExitBlockerSet::default();
                let mut last = None;
                while let Some(blocker) = seq.next_element::<ExitBlocker>()? {
                    let place = ExitBlocker::ALL.iter().position(|b| *b == blocker);
                    // Each at most once and in order, so the list is bounded by `ALL`.
                    if place <= last {
                        return Err(de::Error::custom("repeated or out of order"));
                    }
                    last = place;
                    set.insert(blocker);
                }
                Ok(set)
            }
        }
        d.deserialize_seq(V)
    }
}

strict_struct! {
    /// The stuck shutdown that the owner was shown before `shutdownAbandon`, from **one** state
    /// reply: its lifecycle, every exit blocker, the revision (whose state had **nothing
    /// unsaved**) and the four [`ShutdownConcerns`]. The daemon ends the process only if all of
    /// them are still exactly the same, nothing is unsaved, and the shutdown still can't finish.
    /// A client can't make one: see [`AbandonWarning`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AbandonShown {
        lifecycle: Lifecycle = "lifecycle",
        exit_blockers: ExitBlockerSet = "exitBlockers",
        unsaved_revision: UnsavedRevision = "unsavedRevision",
        uncertain: bool = "uncertain",
        protection_behind: bool = "protectionBehind",
        missed_rejections: MissedRejections = "missedRejections",
        shutdown_failed: bool = "shutdownFailed",
    }
}

impl AbandonShown {
    pub fn lifecycle(&self) -> Lifecycle {
        self.lifecycle
    }
    pub fn exit_blockers(&self) -> ExitBlockerSet {
        self.exit_blockers
    }
    pub fn unsaved_revision(&self) -> UnsavedRevision {
        self.unsaved_revision
    }
    pub fn concerns(&self) -> ShutdownConcerns {
        ShutdownConcerns {
            uncertain: self.uncertain,
            protection_behind: self.protection_behind,
            missed_rejections: self.missed_rejections,
            shutdown_failed: self.shutdown_failed,
        }
    }

    /// Test support: any values, also ones that a client would never be shown.
    #[cfg(feature = "test-support")]
    pub fn for_test(
        lifecycle: Lifecycle,
        exit_blockers: ExitBlockerSet,
        unsaved_revision: UnsavedRevision,
        concerns: ShutdownConcerns,
    ) -> Self {
        AbandonShown {
            lifecycle,
            exit_blockers,
            unsaved_revision,
            uncertain: concerns.uncertain,
            protection_behind: concerns.protection_behind,
            missed_rejections: concerns.missed_rejections,
            shutdown_failed: concerns.shutdown_failed,
        }
    }
}

strict_struct! {
    /// Ends a shutdown that can't finish by itself, with **nothing unsaved** (owner's decision
    /// A30-가): the daemon then exits with code 5, "result unknown". It never gives up on an
    /// unsaved lock or revocation: that is `shutdownForce` (code 3). The client makes it from an
    /// [`AbandonConfirmation`] and in no other way. `shown` is what the owner was shown, or
    /// `null` if the daemon answered a state request with `internal` and the owner was told
    /// that its state can't be read (see [`AbandonWarning`]). The daemon decides in one step
    /// with the commit: see [`AbandonExpectation::check`].
    /// ```compile_fail,E0451
    /// use bridge_admin::proto::ShutdownAbandon;
    /// fn make() -> ShutdownAbandon { ShutdownAbandon { shown: None } }
    /// ```
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ShutdownAbandon {
        shown: Option<AbandonShown> = "shown",
    }
}

impl ShutdownAbandon {
    /// `None`: the owner was shown that the daemon's state can't be read.
    pub fn shown(&self) -> Option<AbandonShown> {
        self.shown
    }
}

// ------------------------------------------------------------------------------------------
// SSH/DB room configuration (S5-1, design `ssh-db-rooms-and-mobile.md` §7 and the owner's
// decision that targets are registered on the PC only)
// ------------------------------------------------------------------------------------------
//
// Only the PC's admin channel has these: a phone can never register a target, a key or a trust.
// The checks here are only about the text: the daemon checks every value again with
// `bridge-rooms` (forbidden targets, normalised log paths, the rules of each kind) and
// `bridge-remote` (only encrypted OpenSSH keys), and refuses with a code below. Every change is
// answered once it is on disk ([`ConfigSaved`]), or refused.

/// Registered profiles in one `profiles` reply.
pub const PROFILES_PAGE_MAX: usize = 20;
/// The daemon keeps at most this many of each (it refuses more with `tooMany`).
pub const SSH_KEYS_MAX: usize = 64;
pub const TRUSTED_HOST_KEYS_MAX: usize = 256;
pub const PENDING_HOST_KEYS_MAX: usize = 64;
pub const APPROVAL_KEYS_MAX: usize = 256;
/// Rooms of all devices (as the daemon's `MAX_ROOMS`).
pub const ROOMS_MAX: usize = 256;
/// Registered log files of one profile (as `bridge_rooms::profile::MAX_REGISTERED_LOGS`).
pub const PROFILE_LOGS_MAX: usize = 64;

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `prof-` and 32 lowercase hex digits (`bridge_rooms` makes them).
fn is_profile_id(s: &str) -> bool {
    s.strip_prefix("prof-")
        .is_some_and(|h| h.len() == 32 && is_lower_hex(h))
}

/// `key-` and 32 lowercase hex digits (the daemon makes them).
fn is_ssh_key_id(s: &str) -> bool {
    s.strip_prefix("key-")
        .is_some_and(|h| h.len() == 32 && is_lower_hex(h))
}

/// A remote account: 1 to 64 of `[A-Za-z0-9._-]`, not starting with `-`.
fn is_remote_user(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A host name or IP literal as typed: 1 to 253 of `[A-Za-z0-9.:-]`. The daemon checks the rest.
fn is_remote_host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-'))
}

/// A DB name: 1 to 64 of `[A-Za-z0-9_.$#-]`. The daemon applies the rule of the profile's
/// dialect (`bridge-rooms`): letters, digits and `_` for MySQL, MariaDB and PostgreSQL; an
/// Oracle service name may also hold `.`, `$`, `#` and `-` (`pdb1.example.com`).
fn is_db_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'$' | b'#' | b'-'))
}

/// An absolute remote log path: starts with `/`, at most 1024 bytes, no control characters.
fn is_log_path(s: &str) -> bool {
    s.starts_with('/') && s.len() >= 2 && s.len() <= 1024 && !s.chars().any(char::is_control)
}

/// A path on the PC: 3 to 1024 bytes, no control characters. The daemon wants it absolute.
fn is_pc_path(s: &str) -> bool {
    s.len() >= 3 && s.len() <= 1024 && !s.chars().any(char::is_control)
}

/// OpenSSH form: `SHA256:` and 43 characters of standard base64 without padding.
fn is_ssh_fingerprint(s: &str) -> bool {
    s.strip_prefix("SHA256:").is_some_and(|b| {
        b.len() == 43
            && b.bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// An algorithm or cipher name: 1 to 64 printable ASCII characters.
fn is_algorithm_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_graphic())
}

/// `sha256:` and 64 lowercase hex digits.
fn is_sha256_hex(s: &str) -> bool {
    s.strip_prefix("sha256:")
        .is_some_and(|h| h.len() == 64 && is_lower_hex(h))
}

validated_string!(
    /// ID of a connection profile.
    ProfileId,
    is_profile_id
);
validated_string!(
    /// ID of an imported SSH key.
    SshKeyId,
    is_ssh_key_id
);
validated_string!(
    /// A remote account name.
    RemoteUser,
    is_remote_user
);
validated_string!(
    /// A remote host name or IP literal.
    RemoteHost,
    is_remote_host
);
validated_string!(
    /// A DB name.
    DbName,
    is_db_name
);
validated_string!(
    /// An absolute log path on an SSH server.
    LogPath,
    is_log_path
);
validated_string!(
    /// A file path on this PC. The daemon opens it without following links.
    PcPath,
    is_pc_path
);
validated_string!(
    /// An SSH public key fingerprint, `SHA256:...`.
    SshFingerprint,
    is_ssh_fingerprint
);
validated_string!(
    /// An SSH key algorithm or cipher name.
    AlgorithmName,
    is_algorithm_name
);
validated_string!(
    /// `sha256:` and 64 lowercase hex digits.
    Sha256Hex,
    is_sha256_hex
);
validated_string!(
    /// ID of an SSH/DB room that a phone made (S5-2).
    RoomId,
    is_room_id
);

/// `room-` and 32 lowercase hex digits (the daemon makes them).
fn is_room_id(s: &str) -> bool {
    s.strip_prefix("room-")
        .is_some_and(|h| h.len() == 32 && is_lower_hex(h))
}

wire_enum! {
    pub enum ProfileKind { Ssh = "ssh", Db = "db" }
}

wire_enum! {
    pub enum EnvLabel { Prod = "prod", Dev = "dev" }
}

wire_enum! {
    pub enum AuthMethod {
        Password = "password",
        KeyboardInteractive = "keyboard-interactive",
        Key = "key",
    }
}

wire_enum! {
    /// PostgreSQL SCRAM channel binding of a profile. `required` is the default.
    pub enum DbChannelBinding { Required = "required", IfOffered = "ifOffered" }
}

wire_enum! {
    pub enum DbDialect {
        Mysql = "mysql",
        Mariadb = "mariadb",
        Postgres = "postgres",
        Oracle = "oracle",
    }
}

wire_enum! {
    pub enum ApprovalKeyStatus { Pending = "pending", Approved = "approved" }
}

wire_enum! {
    /// How a configuration change is on disk. Both mean "saved".
    pub enum ConfigSave {
        Saved = "saved",
        /// Saved, but the rollback protection is one generation behind.
        SavedRollbackProtectionBehind = "savedRollbackProtectionBehind",
    }
}

strict_struct! {
    /// The SSH hop of a DB profile.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TunnelSpec {
        pub user: RemoteUser = "user",
        pub host: RemoteHost = "host",
        pub port: u16 = "port",
        pub auth_method: AuthMethod = "authMethod",
        pub key_id: Option<SshKeyId> = "keyId",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PathRef {
        pub path: PcPath = "path",
    }
}

strict_enum! {
    /// The DB TLS trust anchor of a profile: none, the one registered now (update only), or one
    /// DER or PEM certificate file on this PC.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum TlsAnchor {
        None(Empty) = "none",
        Keep(Empty) = "keep",
        Path(PathRef) = "path",
    }
}

strict_struct! {
    /// Everything the owner registers for a profile. No secret.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ProfileSpec {
        pub kind: ProfileKind = "kind",
        pub env_label: EnvLabel = "envLabel",
        pub user: RemoteUser = "user",
        pub host: RemoteHost = "host",
        pub port: u16 = "port",
        pub database: Option<DbName> = "database",
        pub dialect: Option<DbDialect> = "dialect",
        pub auth_method: AuthMethod = "authMethod",
        pub key_id: Option<SshKeyId> = "keyId",
        pub read_only: bool = "readOnly",
        pub tunnel: Option<TunnelSpec> = "tunnel",
        pub logs: Bounded<LogPath, PROFILE_LOGS_MAX> = "logs",
        pub tls_anchor: TlsAnchor = "tlsAnchor",
        pub tls_server_name: Option<RemoteHost> = "tlsServerName",
        /// PostgreSQL only: `null` is `required`. Relaxing it is a PC decision (proxies that end
        /// TLS); any other kind or dialect accepts only `null` or `required`.
        pub channel_binding: Option<DbChannelBinding> = "channelBinding",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ProfileRef {
        pub profile_id: ProfileId = "profileId",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ProfileUpdate {
        pub profile_id: ProfileId = "profileId",
        pub spec: ProfileSpec = "spec",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ProfilesList {
        /// Continue after this profile ID, or `null` for the first page.
        pub after: Option<ProfileId> = "after",
        pub limit: PageLimit<PROFILES_PAGE_MAX> = "limit",
    }
}

strict_struct! {
    /// Import an encrypted OpenSSH private key from a file on this PC. The daemon copies it into
    /// its store; the file itself is not used again.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SshKeyImport {
        pub name: DisplayName = "name",
        pub path: PcPath = "path",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SshKeyRef {
        pub key_id: SshKeyId = "keyId",
    }
}

strict_struct! {
    /// A room that a phone made. Removing it on the PC ends its session.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RoomRef {
        pub room_id: RoomId = "roomId",
    }
}

strict_struct! {
    /// An SSH endpoint as registered in a profile.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct EndpointRef {
        pub host: RemoteHost = "host",
        pub port: u16 = "port",
    }
}

strict_struct! {
    /// Trust the pending host key of `host:port`, only if its fingerprint is exactly this one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct HostKeyApprove {
        pub host: RemoteHost = "host",
        pub port: u16 = "port",
        pub fingerprint: SshFingerprint = "fingerprint",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ApprovalKeyRef {
        pub device_id: DeviceId = "deviceId",
        pub key_fingerprint: Fingerprint = "keyFingerprint",
    }
}

strict_struct! {
    /// Approve a pending approval key. `code` is the six-digit code that the phone shows, typed
    /// by the owner; the daemon compares it with the one it computes.
    #[derive(Clone, PartialEq, Eq)]
    pub struct ApprovalKeyApprove {
        pub device_id: DeviceId = "deviceId",
        pub key_fingerprint: Fingerprint = "keyFingerprint",
        pub code: Sas = "code",
    }
}

opaque_debug!(ApprovalKeyApprove);

// ------------------------------------------------------------------------------------------
// Execution profiles of AI CLI rooms (S5a, design `ai-cli-rooms.md` §0 AI-D1, §3)
// ------------------------------------------------------------------------------------------
//
// PC only, like the SSH/DB profiles: a phone never names a path, an argument or an environment
// value. The owner sends what was typed (the path, the arguments, the folder candidates, the
// environment and the policy); **the daemon measures** the file itself (canonical path, size,
// file ID and SHA-256, `bridge_os::exe_identity`) and canonicalises the folders. Nothing here can
// carry a hash for the daemon to take over.
//
// A change that needs the owner's typed word (a shell, a reapproval, an update that loosens) is
// first answered with [`ExecProfileReview`]: **nothing is changed then**. It lists what the change
// does (the loosenings, the measured file) and the word to type. The same command sent again with
// [`ExecConfirm`] (the word and the review's `review` digest) is applied only if the daemon gets
// the very same review again; otherwise it answers with the new review. A change that only
// narrows needs no word. The text checks here are about form only; the daemon checks every value
// again with `bridge_rooms::exec_profile`.

/// Execution profiles in one `execProfiles` reply. The daemon also ends a page early so that it
/// fits the reply limit (long canonical paths).
pub const EXEC_PROFILES_PAGE_MAX: usize = 8;
/// Arguments of one argv (as `bridge_rooms::exec_profile::MAX_ARGS`).
pub const EXEC_ARGS_MAX: usize = 64;
/// Working folder choices (as `MAX_CWD_CHOICES`).
pub const EXEC_CWD_MAX: usize = 16;
/// Interpreter entry files (as `MAX_ENTRY_FILES`).
pub const EXEC_ENTRY_FILES_MAX: usize = 8;
/// `envSet` entries, and `envPass` names (as `MAX_ENV_SET`, `MAX_ENV_PASS`).
pub const EXEC_ENV_MAX: usize = 64;
/// Longest working-folder label, in UTF-8 bytes (as `MAX_CWD_LABEL_BYTES`).
pub const EXEC_CWD_LABEL_MAX_BYTES: usize = 64;
/// Distinct loosening kinds (`bridge_rooms::exec_profile::ExecLoosening` has 19).
pub const EXEC_LOOSENINGS_MAX: usize = 32;
/// Distinct reapproval reasons.
pub const EXEC_REASONS_MAX: usize = 8;
/// What every execution profile's access is, to show as it is (AI-D10, `ai-cli-rooms.md` §8).
/// Never "Restricted", "Workspace", "제한 모드", "격리됨" or "샌드박스".
pub const EXEC_ACCESS_LABEL: &str = "작업 폴더 지정: 격리 아님, 이 PC 사용자 계정 권한";
/// Shown with [`EXEC_ACCESS_LABEL`] (S9, THREAT_MODEL T15b): a prompt the Bridge detects and
/// the phone answers is a convenience for when the CLI asks; it is no control over the CLI.
pub const EXEC_APPROVAL_LIMIT_LABEL: &str =
    "승인 감지는 편의 기능: Bridge는 CLI가 승인 없이 하는 일을 막을 수 없음";
/// The risk shown with a `shell` profile (§3.4).
pub const EXEC_SHELL_LABEL: &str = "셸: 보낸 글이 명령으로 실행됨";
/// The word for registering a shell, or turning a profile into one (§3.4).
pub const EXEC_SHELL_WORD: &str = "셸 실행";
/// The word for a reapproval, and for an update that loosens (§3.3).
pub const EXEC_REAPPROVE_WORD: &str = "재승인";

/// `exec-` and 32 lowercase hex digits (`bridge_rooms` makes them).
fn is_exec_profile_id(s: &str) -> bool {
    s.strip_prefix("exec-")
        .is_some_and(|h| h.len() == 32 && is_lower_hex(h))
}

/// An absolute path on this PC: 1 to 4096 bytes, no control characters. The daemon applies the
/// path rules (absolute, `.exe` only on Windows, no device names, ...).
fn is_exec_path(s: &str) -> bool {
    !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control)
}

/// One argv element: at most 4096 bytes, no NUL. It may be empty.
fn is_exec_arg(s: &str) -> bool {
    s.len() <= 4096 && !s.contains('\0')
}

/// `[A-Za-z_][A-Za-z0-9_]*`, at most 256 bytes.
fn is_env_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 256
        && (b[0].is_ascii_alphabetic() || b[0] == b'_')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// A non-secret environment value: at most 4096 bytes, no NUL.
fn is_env_value(s: &str) -> bool {
    s.len() <= 4096 && !s.contains('\0')
}

/// A working folder's label, or `""` for none: the name rules, at most 64 bytes, and none of
/// `/`, `\` and `:` (a label must not look like a path; `bridge_rooms::exec_profile::
/// check_cwd_label` is the same rule).
fn is_exec_cwd_label(s: &str) -> bool {
    s.is_empty()
        || (s.len() <= EXEC_CWD_LABEL_MAX_BYTES
            && is_valid_name(s)
            && !s.contains(['/', '\\', ':']))
}

/// The first 12 lowercase hex digits of a SHA-256.
fn is_hash_prefix(s: &str) -> bool {
    s.len() == 12 && is_lower_hex(s)
}

/// What the owner typed as the confirmation word: 1 to 64 bytes, no control characters. The
/// daemon compares it with the word that the review asked for.
fn is_confirm_text(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && !s.chars().any(char::is_control)
}

validated_string!(
    /// ID of an execution profile.
    ExecProfileId,
    is_exec_profile_id
);
validated_string!(
    /// An absolute path on this PC (executable, entry file or folder).
    ExecPath,
    is_exec_path
);
validated_string!(
    /// One argv element of an execution profile.
    ExecArg,
    is_exec_arg
);
validated_string!(
    /// An environment variable name.
    EnvName,
    is_env_name
);
validated_string!(
    /// A non-secret environment value (`envSet`).
    EnvValue,
    is_env_value
);
validated_string!(
    /// The owner's label of one working folder, `""` for none. **Shown on the phone.**
    ExecCwdLabel,
    is_exec_cwd_label
);
validated_string!(
    /// The first 12 hex digits of a SHA-256, for display.
    HashPrefix,
    is_hash_prefix
);
validated_string!(
    /// The confirmation word as typed.
    ConfirmText,
    is_confirm_text
);

wire_enum! {
    /// `shell` is high risk: what the user sends runs as a command (§3.4).
    pub enum ExecClass { Cli = "cli", Shell = "shell" }
}

wire_enum! {
    /// AI-D10. Shown as [`EXEC_ACCESS_LABEL`].
    pub enum ExecAccess { Workdir = "workdir" }
}

impl ExecAccess {
    /// The one text to show for it.
    pub fn label(self) -> &'static str {
        match self {
            ExecAccess::Workdir => EXEC_ACCESS_LABEL,
        }
    }
}

wire_enum! {
    pub enum ExecDetectors { Off = "off", Basic = "basic" }
}

wire_enum! {
    pub enum ExecReadiness { UserConfirm = "userConfirm", FirstOutput = "firstOutput" }
}

wire_enum! {
    pub enum ExecState {
        Approved = "approved",
        /// No new start until the PC approves it again (`execProfileReapprove`).
        NeedsReapproval = "needsReapproval",
        /// Final.
        Disabled = "disabled",
    }
}

wire_enum! {
    /// Why a profile needs the PC again (`bridge_rooms::exec_profile::ReapprovalReason`).
    pub enum ReapprovalCode {
        FileHash = "fileHash",
        CanonicalPath = "canonicalPath",
        SetidBit = "setidBit",
        EntryFileHash = "entryFileHash",
        FileId = "fileId",
        /// The stored profile did not match its digest when the Bridge started.
        StoredRecord = "storedRecord",
    }
}

wire_enum! {
    /// One way a change does not only narrow a profile
    /// (`bridge_rooms::exec_profile::ExecLoosening`, the one rule).
    pub enum ExecLooseningCode {
        NameChanged = "nameChanged",
        ClassChanged = "classChanged",
        PathChanged = "pathChanged",
        FileChanged = "fileChanged",
        EntryFilesChanged = "entryFilesChanged",
        ArgsChanged = "argsChanged",
        ResumeArgsChanged = "resumeArgsChanged",
        CwdAdded = "cwdAdded",
        CwdReordered = "cwdReordered",
        CwdIndexShifted = "cwdIndexShifted",
        EnvSetChanged = "envSetChanged",
        EnvPassAdded = "envPassAdded",
        AccessChanged = "accessChanged",
        ConverterChanged = "converterChanged",
        SignAllowOff = "signAllowOff",
        DetectorsOn = "detectorsOn",
        InteractionTtlChanged = "interactionTtlChanged",
        ReadinessChanged = "readinessChanged",
        PtyDefaultChanged = "ptyDefaultChanged",
    }
}

wire_enum! {
    /// Which command an [`ExecProfileReview`] answers.
    pub enum ExecReviewAction { Create = "create", Update = "update", Reapprove = "reapprove" }
}

strict_struct! {
    /// One non-secret `envSet` entry.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecEnvVar {
        pub name: EnvName = "name",
        pub value: EnvValue = "value",
    }
}

strict_struct! {
    /// AI-D4 and AI-D9.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecApproval {
        pub sign_allow: bool = "signAllow",
        pub detectors: ExecDetectors = "detectors",
        /// 30 to 3600 (the daemon checks).
        pub interaction_ttl_sec: u32 = "interactionTtlSec",
    }
}

strict_struct! {
    /// Rows 10 to 60, columns 40 to 200 (the daemon checks).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ExecPty {
        pub rows: u16 = "rows",
        pub cols: u16 = "cols",
    }
}

strict_struct! {
    /// What the owner registers for an AI CLI, as typed. No hash, size or file ID: the daemon
    /// measures them. The paths are canonicalised by the daemon too (an argument that is exactly
    /// one of `entryFiles` as typed becomes its canonical path).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecProfileSpec {
        pub name: DisplayName = "name",
        /// The executable. Windows: an absolute path ending in `.exe`.
        pub path: ExecPath = "path",
        /// Register it as a shell even if its name doesn't say so. A shell by name always is one.
        pub shell: bool = "shell",
        /// Interpreter profiles only (AI-D3).
        pub entry_files: Bounded<ExecPath, EXEC_ENTRY_FILES_MAX> = "entryFiles",
        pub args: Bounded<ExecArg, EXEC_ARGS_MAX> = "args",
        pub resume_args: Option<Bounded<ExecArg, EXEC_ARGS_MAX>> = "resumeArgs",
        /// 0 to 16 existing folders (`[]` is the usual value: the group chat runs in the AI root
        /// folder or a project below it). Only a 1:1 room picks one, by its index.
        pub cwd_choices: Bounded<ExecPath, EXEC_CWD_MAX> = "cwdChoices",
        pub env_set: Bounded<ExecEnvVar, EXEC_ENV_MAX> = "envSet",
        /// Names only: their values are read from the Bridge's environment at start.
        pub env_pass: Bounded<EnvName, EXEC_ENV_MAX> = "envPass",
        pub approval: ExecApproval = "approval",
        pub readiness: ExecReadiness = "readiness",
        pub pty_default: ExecPty = "ptyDefault",
    }
}

strict_struct! {
    /// The owner's confirmation of an [`ExecProfileReview`]: the word as typed, and the review's
    /// digest, so that only what was shown is applied.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecConfirm {
        pub word: ConfirmText = "word",
        pub review: Sha256Hex = "review",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecProfileCreate {
        pub spec: ExecProfileSpec = "spec",
        /// `null` the first time. Needed for a shell.
        pub confirm: Option<ExecConfirm> = "confirm",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecProfileUpdate {
        pub profile_id: ExecProfileId = "profileId",
        pub spec: ExecProfileSpec = "spec",
        /// `null` the first time. Needed unless the change only narrows.
        pub confirm: Option<ExecConfirm> = "confirm",
    }
}

strict_struct! {
    /// Measure the profile's files again and approve them. Always needs the word.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecProfileReapprove {
        pub profile_id: ExecProfileId = "profileId",
        pub confirm: Option<ExecConfirm> = "confirm",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecProfileRef {
        pub profile_id: ExecProfileId = "profileId",
    }
}

strict_struct! {
    /// The working folders' labels of a profile that is not disabled, by index (`""`: none; at
    /// most one per folder, the daemon checks against the profile). Display only: no file is
    /// measured, no word is needed, the digest and the state stay, and the phone sees them in
    /// `exec.profile.list.result`. No two folders have the same label (`""` aside).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecCwdLabelsSet {
        pub profile_id: ExecProfileId = "profileId",
        pub cwd_labels: Bounded<ExecCwdLabel, EXEC_CWD_MAX> = "cwdLabels",
        /// The profile's `digest` as the list showed it ([`ExecProfileView::digest`]). The
        /// labels go by folder position, and the digest covers the folders and their order: if
        /// the profile changed since it was read, the daemon refuses with `itemNotFound` and
        /// writes nothing (read the list again).
        pub expected_digest: Sha256Hex = "expectedDigest",
    }
    check = ExecCwdLabelsSet::check;
}

impl ExecCwdLabelsSet {
    fn check(&self) -> Result<(), &'static str> {
        let labels = self.cwd_labels.as_slice();
        for (i, l) in labels.iter().enumerate() {
            if !l.as_str().is_empty() && labels[..i].iter().any(|o| o.as_str() == l.as_str()) {
                return Err("the same folder label twice");
            }
        }
        Ok(())
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecProfilesList {
        /// Continue after this profile ID, or `null` for the first page.
        pub after: Option<ExecProfileId> = "after",
        pub limit: PageLimit<EXEC_PROFILES_PAGE_MAX> = "limit",
    }
}

// ------------------------------------------------------------------------------------------
// AI talk group, PC side (docs/design/ai-talk-group.md §1.2-§1.5, PROTOCOL §12.5)
// ------------------------------------------------------------------------------------------

/// The preset agent icons: neutral IDs that the PC program and the apps both know (the apps
/// draw them). `aiAgentIconSet{source:{preset:{id}}}` takes only these.
pub const PRESET_ICON_IDS: [&str; 24] = [
    "preset:claude",
    "preset:codex",
    "preset:gemini",
    "preset:generic",
    "preset:1",
    "preset:2",
    "preset:3",
    "preset:4",
    "preset:5",
    "preset:6",
    "preset:7",
    "preset:8",
    "preset:9",
    "preset:10",
    "preset:11",
    "preset:12",
    "preset:13",
    "preset:14",
    "preset:15",
    "preset:16",
    "preset:17",
    "preset:18",
    "preset:19",
    "preset:20",
];

/// The word the owner types to set (or change) the AI root folder. Every running lane ends.
pub const AI_ROOT_WORD: &str = "루트 변경";
/// Most warnings in an [`AiRootReview`].
pub const AI_ROOT_WARNINGS_MAX: usize = 4;
/// Most elements of a `modelArgs` template (`bridge_rooms::exec_profile::MAX_MODEL_ARGS`).
pub const AI_MODEL_ARGS_MAX: usize = 4;
/// Most suggested model names in an [`AiModelCatalog`].
pub const AI_SUGGESTED_MODELS_MAX: usize = 16;
/// Most agents in an [`AiParticipantsPage`] (`bridge_storage::exec_profiles::MAX_EXEC_PROFILES`
/// is lower).
pub const AI_PARTICIPANTS_MAX: usize = 64;
/// Most project names in an [`AiProjectsPage`] (`bridge_os::chat_root::MAX_PROJECTS`).
pub const AI_PROJECTS_MAX: usize = 64;

/// Handles no agent may take: `all` addresses every agent, the rest are labels the Bridge shows
/// as a sender or actor (`bridge_rooms::talk::RESERVED_HANDLES`,
/// `bridge_storage::ai_group::RESERVED_HANDLES`).
const RESERVED_AGENT_HANDLES: [&str; 5] = ["all", "owner", "schedule", "system", "bridge"];

/// `[a-z][a-z0-9_-]{0,31}`, not one of [`RESERVED_AGENT_HANDLES`]
/// (`bridge_rooms::talk::AgentHandle`).
fn is_agent_handle(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
        && !RESERVED_AGENT_HANDLES.contains(&s)
}

/// `preset:<id>` (`[a-z0-9][a-z0-9_-]{0,31}`) or `custom:<64 lowercase hex>`
/// (`bridge_storage::ai_group::icon_ref_ok`).
fn is_agent_icon_ref(s: &str) -> bool {
    if let Some(id) = s.strip_prefix("preset:") {
        let b = id.as_bytes();
        return !b.is_empty()
            && b.len() <= 32
            && (b[0].is_ascii_lowercase() || b[0].is_ascii_digit())
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-');
    }
    s.strip_prefix("custom:")
        .is_some_and(|h| h.len() == 64 && is_lower_hex(h))
}

/// One of [`PRESET_ICON_IDS`].
fn is_preset_icon_id(s: &str) -> bool {
    PRESET_ICON_IDS.contains(&s)
}

/// The shared model-name rule (`bridge_rooms::exec_profile::validate_model`): 1 to 64 bytes,
/// the first an ASCII letter or digit, the rest `[A-Za-z0-9._:/@-]`, no `..`.
fn is_model_name(s: &str) -> bool {
    let b = s.as_bytes();
    (1..=64).contains(&b.len())
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b':' | b'/' | b'@' | b'-')
        })
        && !s.contains("..")
}

/// One `modelArgs` element: 1 to 64 bytes, no control character. The whole template is checked
/// by [`is_model_template`].
fn is_model_arg(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && !s.chars().any(char::is_control)
}

/// The placeholder of a `modelArgs` template.
const MODEL_PLACEHOLDER: &str = "{model}";

/// The shared template rule (`bridge_rooms::exec_profile::check_model_args`) on elements that
/// already passed [`is_model_arg`]: `{model}` exactly once; the first element a literal that
/// starts with `-`; no element `--`; `{model}` is either the tail of an element that starts with
/// `-` and has `=` before it (`--model={model}`), or a whole element right after a literal that
/// starts with `-` and has no `=` (`--model`, `{model}`).
pub fn is_model_template(t: &[ModelArg]) -> bool {
    let t: Vec<&str> = t.iter().map(ModelArg::as_str).collect();
    if t.is_empty() || t.len() > AI_MODEL_ARGS_MAX {
        return false;
    }
    let count: usize = t.iter().map(|a| a.matches(MODEL_PLACEHOLDER).count()).sum();
    if count != 1 || !t[0].starts_with('-') || t[0].contains(MODEL_PLACEHOLDER) {
        return false;
    }
    if t.contains(&"--") {
        return false;
    }
    let Some(at) = t.iter().position(|a| a.contains(MODEL_PLACEHOLDER)) else {
        return false;
    };
    if t[at] == MODEL_PLACEHOLDER {
        t[at - 1].starts_with('-') && !t[at - 1].contains('=')
    } else {
        t[at]
            .strip_suffix(MODEL_PLACEHOLDER)
            .is_some_and(|head| head.starts_with('-') && head.contains('='))
    }
}

/// A project folder name as the daemon lists it (`bridge_rooms::talk::ProjectName`): 1 to 64
/// characters and at most 128 bytes, the first a Unicode letter or digit, the rest letters,
/// digits or `._-`, no trailing dot, no Windows device name (`con`, `nul.txt`, `COM¹`), no
/// Hangul filler. (The daemon also applies the display-name rule; nothing it lists breaks it.)
fn is_ai_project_name(s: &str) -> bool {
    const DEVICES: [&str; 28] = [
        "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
        "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9", "com¹",
        "com²", "com³", "lpt¹", "lpt²", "lpt³",
    ];
    let mut chars = s.chars();
    let stem = s.split('.').next().unwrap_or(s).to_lowercase();
    s.len() <= 128
        && s.chars().count() <= 64
        && chars.next().is_some_and(char::is_alphanumeric)
        && chars.all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-'))
        && !s.ends_with('.')
        && !s
            .chars()
            .any(|c| matches!(c, '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}'))
        && !DEVICES.contains(&stem.as_str())
}

validated_string!(
    /// An agent's handle in the AI group (`@handle`).
    AgentHandle,
    is_agent_handle
);
validated_string!(
    /// An agent icon: `preset:<id>` or `custom:<sha256 hex>` (a stored PNG). Never a path.
    AgentIconRef,
    is_agent_icon_ref
);
validated_string!(
    /// One of [`PRESET_ICON_IDS`].
    PresetIconId,
    is_preset_icon_id
);
validated_string!(
    /// A model name as the owner typed it. **Unverified**: the CLI decides what it means.
    ModelName,
    is_model_name
);
validated_string!(
    /// One element of a `modelArgs` template, such as `--model` or `{model}`.
    ModelArg,
    is_model_arg
);
validated_string!(
    /// A project folder directly under the AI root: its name only, never a path.
    AiProjectName,
    is_ai_project_name
);

wire_enum! {
    /// The agent's CLI family (`bridge_rooms::talk::AdapterKind`). Routing and display only.
    pub enum AiAdapterKind {
        Generic = "generic",
        Claude = "claude",
        Codex = "codex",
        Gemini = "gemini",
    }
}

wire_enum! {
    /// Where an agent may run (`bridge_rooms::exec_profile::CwdPolicy`). Inside the digest.
    pub enum AiCwdPolicy { Choices = "choices", Root = "root" }
}

wire_enum! {
    /// Why a folder can't be the AI root: `bridge_os::chat_root::RootError::code`, verbatim.
    pub enum AiRootRefusal {
        RootNotAbsolute = "root_not_absolute",
        RootNotDirectory = "root_not_directory",
        RootForbidden = "root_forbidden",
        RootUnsafeOwner = "root_unsafe_owner",
        RootUnsafeMode = "root_unsafe_mode",
        RootChanged = "root_changed",
        RootUnavailable = "root_unavailable",
    }
}

wire_enum! {
    /// With `root_forbidden`: `bridge_os::chat_root::ForbiddenReason::as_str`, verbatim.
    pub enum AiRootForbidden {
        Device = "device",
        Network = "network",
        FilesystemRoot = "filesystem_root",
        Home = "home",
        ContainsHome = "contains_home",
        DataDir = "data_dir",
        InstallDir = "install_dir",
        SystemDir = "system_dir",
        Link = "link",
        /// An AI CLI's own configuration folder (`.claude`, `.codex`, `.gemini` below the home
        /// folder) or a folder inside one.
        AiCliConfig = "ai_cli_config",
    }
}

wire_enum! {
    /// What the owner must see before the root is saved (`bridge_os::chat_root::RootWarning`).
    pub enum AiRootWarning {
        OwnerNotCurrentUser = "owner_not_current_user",
        CanonicalDiffers = "canonical_differs",
        /// In a home subfolder that holds keys, credentials or tool settings (`.ssh`, `.aws`,
        /// `.gnupg`, `.config`, `.kube`, `.docker`, `.npmrc`, `AppData\Roaming`,
        /// `AppData\Local`, `Library`): allowed, shown.
        SensitiveFolder = "sensitive_folder",
    }
}

strict_struct! {
    /// `aiSettingsGet`: the AI root folder (`null`: none set) and its revision (0: none set).
    /// The PC only; the phone never sees the path.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AiSettingsView {
        pub root_path: Option<ExecPath> = "rootPath",
        pub revision: SafeU64 = "revision",
    }
}

strict_struct! {
    /// Set the AI root folder. The first send (`confirm: null`) is checked and answered with an
    /// [`AiRootReview`] (or an [`AiRootRefused`]): **nothing is saved**. The owner sends it again
    /// with the review's word ([`AI_ROOT_WORD`]) and digest. `expectedRevision`: the revision
    /// `aiSettingsGet` showed (0: none set); another one is `itemNotFound`, nothing written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AiSettingsSet {
        pub root_path: ExecPath = "rootPath",
        pub expected_revision: SafeU64 = "expectedRevision",
        pub confirm: Option<ExecConfirm> = "confirm",
    }
}

strict_struct! {
    /// The answer to a first `aiSettingsSet`: **nothing was saved**. `rootPath` is the canonical
    /// folder that would be saved; `runningLanes` lanes run now and all end when it is saved.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AiRootReview {
        pub root_path: ExecPath = "rootPath",
        pub warnings: Bounded<AiRootWarning, AI_ROOT_WARNINGS_MAX> = "warnings",
        pub running_lanes: u32 = "runningLanes",
        /// Always `true`: a new root ends every running lane (design §1.4 step 5).
        pub lanes_end: bool = "lanesEnd",
        pub word: ConfirmText = "word",
        pub review: Sha256Hex = "review",
    }
}

strict_struct! {
    /// The folder can't be the AI root: **nothing was saved**. An `ok` answer, because the
    /// reason is more than an error code ([`ErrorBody`] has no other field).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AiRootRefused {
        pub reason: AiRootRefusal = "reason",
        /// Only with `root_forbidden`.
        pub forbidden: Option<AiRootForbidden> = "forbidden",
    }
}

strict_struct! {
    /// The AI root is saved. `rootChanged`: it is another folder (or the same one with another
    /// identity) and `lanesEnded` lanes were ended.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AiSettingsSaved {
        pub revision: SafeU64 = "revision",
        pub root_changed: bool = "rootChanged",
        pub lanes_ended: u32 = "lanesEnded",
    }
}

strict_struct! {
    /// Set an agent's handle, adapter kind and icon (outside the digest: no new approval, the
    /// AI sessions go on). Refused during the emergency lock. `expectedDigest`: as the list
    /// showed it (`itemNotFound` if the profile changed). A handle another profile has is
    /// `alreadyExists`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecProfileAgentSet {
        pub profile_id: ExecProfileId = "profileId",
        pub handle: Option<AgentHandle> = "handle",
        pub adapter_kind: AiAdapterKind = "adapterKind",
        pub icon: Option<AgentIconRef> = "icon",
        pub expected_digest: Sha256Hex = "expectedDigest",
    }
}

/// An agent's MCP permission (`bridge_rooms::exec_profile::McpAccess`; inside the digest).
/// `{on:false, rw:false}`: off (no MCP token, no delegation; the default). `on`: its lane
/// sessions may get an MCP token and it may delegate and be delegated to; its tasks may write
/// (there is no read-only mode since 2026-12-10). `rw` has no effect: the PC sends and the
/// daemon lists `rw = on`; **needs `on`** (`{on:false, rw:true}` is a decoding error).
///
/// `browser` (2026-12-15, design `agent-browser.md`): its lane tokens may also get the browser
/// tools; **needs `on`**. The one optional key of this object: left out it means `false`, and it
/// is written only when `true`, so every message without it keeps its exact form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AiMcpAccess {
    pub on: bool,
    pub rw: bool,
    pub browser: bool,
    /// `desktop` (2026-12-17, design `agent-desktop-vm.md`): the desktop VM tools; **needs
    /// `on`**. Optional like `browser`: written only when `true`.
    pub desktop: bool,
}

impl<'de> Deserialize<'de> for AiMcpAccess {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = AiMcpAccess;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a json object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<AiMcpAccess, A::Error> {
                const KEYS: &[&str] = &["on", "rw", "browser", "desktop"];
                let (mut on, mut rw, mut browser, mut desktop) = (None, None, None, None);
                while let Some(k) = map.next_key_seed(KeySeed(KEYS))? {
                    let slot = match k {
                        Some("on") => &mut on,
                        Some("rw") => &mut rw,
                        Some("browser") => &mut browser,
                        Some("desktop") => &mut desktop,
                        _ => return Err(<A::Error as de::Error>::custom("unknown key")),
                    };
                    if slot.is_some() {
                        return Err(<A::Error as de::Error>::custom("duplicate key"));
                    }
                    *slot = Some(map.next_value::<bool>()?);
                }
                let missing = || <A::Error as de::Error>::custom("missing key");
                let value = AiMcpAccess {
                    on: on.ok_or_else(missing)?,
                    rw: rw.ok_or_else(missing)?,
                    browser: browser.unwrap_or(false),
                    desktop: desktop.unwrap_or(false),
                };
                value.check().map_err(<A::Error as de::Error>::custom)?;
                Ok(value)
            }
        }
        deserializer.deserialize_map(V)
    }
}

impl Serialize for AiMcpAccess {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let n = 2 + usize::from(self.browser) + usize::from(self.desktop);
        let mut m = serializer.serialize_map(Some(n))?;
        m.serialize_entry("on", &self.on)?;
        m.serialize_entry("rw", &self.rw)?;
        if self.browser {
            m.serialize_entry("browser", &true)?;
        }
        if self.desktop {
            m.serialize_entry("desktop", &true)?;
        }
        m.end()
    }
}

impl AiMcpAccess {
    pub const OFF: AiMcpAccess = AiMcpAccess {
        on: false,
        rw: false,
        browser: false,
        desktop: false,
    };
    pub const RW: AiMcpAccess = AiMcpAccess {
        on: true,
        rw: true,
        browser: false,
        desktop: false,
    };
    /// On, with the browser tools.
    pub const RW_BROWSER: AiMcpAccess = AiMcpAccess {
        on: true,
        rw: true,
        browser: true,
        desktop: false,
    };

    /// `rw` and `browser` need `on`.
    fn check(&self) -> Result<(), &'static str> {
        if self.rw && !self.on {
            Err("mcp: rw needs on")
        } else if self.browser && !self.on {
            Err("mcp: browser needs on")
        } else if self.desktop && !self.on {
            Err("mcp: desktop needs on")
        } else {
            Ok(())
        }
    }
}

strict_struct! {
    /// Set where an agent runs, which model it asks for and its MCP permission. **Inside the
    /// digest**: anything but narrowing (back to `choices` or the same policy, the same model and
    /// template, MCP kept or switched off) is answered with an [`ExecModelReview`]
    /// first (word [`EXEC_REAPPROVE_WORD`]): switching MCP on is reviewed like a model change. Once saved the profile has a new digest, its pending approvals are void and
    /// its AI sessions end (their MCP tokens are revoked). `modelArgs: null` with a model: the
    /// adapter kind's default template (`aiModelCatalogGet`); a `generic` agent has none, so it
    /// must send one (`invalidProfile` otherwise). `mcp` is always sent: a form that only
    /// changes the model sends the `mcp` the list showed, so it is not switched off by accident.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecProfileModelSet {
        pub profile_id: ExecProfileId = "profileId",
        pub cwd_policy: AiCwdPolicy = "cwdPolicy",
        pub model: Option<ModelName> = "model",
        pub model_args: Option<Bounded<ModelArg, AI_MODEL_ARGS_MAX>> = "modelArgs",
        pub mcp: AiMcpAccess = "mcp",
        pub expected_digest: Sha256Hex = "expectedDigest",
        pub confirm: Option<ExecConfirm> = "confirm",
    }
    check = ExecProfileModelSet::check;
}

impl ExecProfileModelSet {
    /// A sent template follows the shared template rule ([`is_model_template`]).
    fn check(&self) -> Result<(), &'static str> {
        match &self.model_args {
            Some(t) if !is_model_template(t.as_slice()) => {
                Err("modelArgs: {model} must be the value of an option")
            }
            _ => Ok(()),
        }
    }
}

strict_struct! {
    /// The answer to an `execProfileModelSet` that needs the word: **nothing was changed**.
    /// The old and the new values, as they would be bound by the digest.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecModelReview {
        pub profile_id: ExecProfileId = "profileId",
        pub name: DisplayName = "name",
        pub old_cwd_policy: AiCwdPolicy = "oldCwdPolicy",
        pub old_model: Option<ModelName> = "oldModel",
        pub old_model_args: Option<Bounded<ModelArg, AI_MODEL_ARGS_MAX>> = "oldModelArgs",
        pub cwd_policy: AiCwdPolicy = "cwdPolicy",
        pub model: Option<ModelName> = "model",
        pub model_args: Option<Bounded<ModelArg, AI_MODEL_ARGS_MAX>> = "modelArgs",
        pub old_mcp: AiMcpAccess = "oldMcp",
        pub mcp: AiMcpAccess = "mcp",
        /// `true`: the profile's AI sessions end and its approvals are void. `false` only for a
        /// review that changes no value and only turns switches on (`featuresOn`, 2026-12-17).
        pub sessions_end: bool = "sessionsEnd",
        /// The owner switches that the confirmed change also turns on (owner decision
        /// 2026-12-17: switching the agent browser on is one action): when `mcp.browser` goes
        /// on, or is kept on while a switch it needs is off, those of `mcp_server`, `mcp_browser`,
        /// `browser_credentials` and
        /// `browser_live_view` that are off now (never `browser_remote_control`). Bound by
        /// `review` together with the switches' revision: a switch changed before the
        /// confirmation is a new review. The switches are global (every agent's). Empty otherwise.
        pub features_on: Bounded<McpFeature, EXEC_FEATURES_ON_MAX> = "featuresOn",
        pub word: ConfirmText = "word",
        pub review: Sha256Hex = "review",
    }
}

/// Most entries of [`ExecModelReview::features_on`].
pub const EXEC_FEATURES_ON_MAX: usize = 8;

strict_struct! {
    /// [`ConfigDone::ExecProfileModelSavedSwitchesOff`]: the saved profile and the switches
    /// that are still off.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecModelSwitchesOff {
        pub profile_id: ExecProfileId = "profileId",
        pub features_off: Bounded<McpFeature, EXEC_FEATURES_ON_MAX> = "featuresOff",
    }
}

strict_struct! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AiModelCatalogGet {
        pub adapter_kind: AiAdapterKind = "adapterKind",
    }
}

strict_struct! {
    /// What the PC knows about choosing a model for one adapter kind. **`verified` is `false`**:
    /// no value here was checked against the real CLI; the owner types the model name.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AiModelCatalog {
        pub adapter_kind: AiAdapterKind = "adapterKind",
        /// Empty on purpose (no name is shipped as if verified).
        pub suggested_models: Bounded<ModelName, AI_SUGGESTED_MODELS_MAX> = "suggestedModels",
        /// The template filled in when `modelArgs` is `null`; `null` for `generic`.
        pub default_model_args: Option<Bounded<ModelArg, AI_MODEL_ARGS_MAX>> = "defaultModelArgs",
        /// Whether the PC may ask the CLI for its model list (off: never run automatically).
        pub catalog_refresh: bool = "catalogRefresh",
        pub verified: bool = "verified",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AgentIconPreset {
        pub id: PresetIconId = "id",
    }
}

strict_struct! {
    /// A PNG file on this PC. The daemon reads it once (at most 32 KiB, square, 32 to 256
    /// pixels, not a link or device) and keeps the bytes; **the path is never stored, logged or
    /// sent back**.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AgentIconFile {
        pub absolute_path: ExecPath = "absolutePath",
    }
}

strict_enum! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum AgentIconSource {
        Preset(AgentIconPreset) = "preset",
        File(AgentIconFile) = "file",
    }
}

strict_struct! {
    /// Set an agent's icon (outside the digest). A bad file is `fileUnreadable` (can't be read,
    /// a link, a device, over 32 KiB) or `invalidProfile` (not a square PNG of 32 to 256
    /// pixels); too many stored icons is `tooMany`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AiAgentIconSet {
        pub profile_id: ExecProfileId = "profileId",
        pub source: AgentIconSource = "source",
        pub expected_digest: Sha256Hex = "expectedDigest",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AiAgentIconClear {
        pub profile_id: ExecProfileId = "profileId",
        pub expected_digest: Sha256Hex = "expectedDigest",
    }
}

strict_struct! {
    /// The icon in effect: `preset:<id>` or `custom:<sha256>`, never a path.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AiAgentIconSaved {
        pub profile_id: ExecProfileId = "profileId",
        pub icon: AgentIconRef = "icon",
    }
}

wire_enum! {
    /// Whether an agent can take part now. The daemon does not track it yet: always `unknown`.
    pub enum AiParticipantState { Unknown = "unknown" }
}

strict_struct! {
    /// One execution profile that is not disabled, as an AI group agent.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AiParticipantView {
        pub profile_id: ExecProfileId = "profileId",
        pub name: DisplayName = "name",
        pub handle: Option<AgentHandle> = "handle",
        pub adapter_kind: AiAdapterKind = "adapterKind",
        pub icon: Option<AgentIconRef> = "icon",
        pub cwd_policy: AiCwdPolicy = "cwdPolicy",
        pub model: Option<ModelName> = "model",
        pub model_args: Option<Bounded<ModelArg, AI_MODEL_ARGS_MAX>> = "modelArgs",
        /// The stored MCP permission (inside the digest). In effect only while the profile is
        /// approved.
        pub mcp: AiMcpAccess = "mcp",
        /// The extended digest (`expectedDigest` of the changes above).
        pub digest: Sha256Hex = "digest",
        /// Invited to the AI group.
        pub participant: bool = "participant",
        pub state: AiParticipantState = "state",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AiParticipantsPage {
        pub items: Bounded<AiParticipantView, AI_PARTICIPANTS_MAX> = "items",
        /// Profiles that could not be shown.
        pub omitted: u32 = "omitted",
    }
}

strict_struct! {
    /// The project folders directly under the AI root, by name only. `rootSet: false`: no root
    /// is set (and `names` is empty). A root that can't be opened now is `refused`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AiProjectsPage {
        pub root_set: bool = "rootSet",
        pub refused: Option<AiRootRefusal> = "refused",
        pub names: Bounded<AiProjectName, AI_PROJECTS_MAX> = "names",
        pub truncated: bool = "truncated",
    }
}

// ------------------------------------------------------------------------------------------
// CLI MCP registration, PC side (P3g2; design ai-talk-orchestration.md §9, §13, SEC-REG-01..08,
// PROTOCOL §13.5)
// ------------------------------------------------------------------------------------------
//
// Every command here is PC-only (the admin channel); a phone never reaches it. Detection reads
// only the approved profile's hash-checked files and **never runs a binary**. Writing a CLI's
// own config file needs every gate at once (feature `cli_reg_auto_apply` in effect, which is
// off in this build; the adapter and version marked verified by the owner; no lane of that
// CLI running; the file unchanged since the preview; a backup; the typed word). Otherwise the
// answer is the manual guide with the exact reason. No answer here ever holds a token value,
// except `mcpStaticTokenIssued`, once, whose value is redacted from `Debug`.

/// Typed to turn an orchestration feature on (`mcpFeatureSet`, `on: true`).
pub const MCP_FEATURE_WORD: &str = "기능 켜기";
/// Typed to mark a CLI version verified after the owner's real checklist (`cliVerifiedSet`).
pub const CLI_VERIFIED_WORD: &str = "실제 확인 완료";
/// Typed to let the Bridge edit a CLI's config file (`mcpApply`).
pub const MCP_APPLY_WORD: &str = "설정 파일 수정";
/// Typed to restore a config file that changed since the Bridge wrote it (`mcpRestore`).
pub const MCP_RESTORE_WORD: &str = "설정 복원";
/// Typed to issue an agent's static read-only token (`mcpStaticTokenIssue`).
pub const MCP_STATIC_TOKEN_WORD: &str = "읽기 토큰 발급";
/// The MCP port used while none is saved (`mcpStatus.portSaved: false`).
pub const MCP_DEFAULT_PORT: u16 = 47123;
/// Features in an [`McpStatusView`] (`bridge_rooms::features::Feature::ALL` has 16, plus `phone_attach`).
pub const MCP_FEATURES_MAX: usize = 24;
/// Owner-verified versions (as the store's limit).
pub const MCP_VERIFIED_MAX: usize = 32;
/// Agents in an [`McpStatusView`].
pub const MCP_AGENTS_MAX: usize = 64;
/// Steps of a manual guide.
pub const MCP_GUIDE_STEPS_MAX: usize = 4;
/// Longest preview diff, guide snippet or review detail (`bridge_rooms::mcp_reg::MAX_PREVIEW_BYTES`).
pub const MCP_TEXT_MAX: usize = 4096;

/// 1 to 64 of `[0-9A-Za-z.+-]`: a version as text. The daemon parses it as semver.
fn is_mcp_version(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'-'))
}

/// One line for display: 1 to 256 bytes, no control character.
fn is_mcp_line(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
}

/// Text of several lines: at most [`MCP_TEXT_MAX`] bytes, no control character but `\n`.
fn is_mcp_text(s: &str) -> bool {
    s.len() <= MCP_TEXT_MAX && !s.chars().any(|c| c.is_control() && c != '\n')
}

/// `<adapter>-<unix ms>-<12 hex>`: the name of a backup, without any secret or path.
fn is_mcp_backup_id(s: &str) -> bool {
    let mut parts = s.split('-');
    let (Some(a), Some(ms), Some(r), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    matches!(a, "claude" | "codex" | "gemini")
        && (1..=20).contains(&ms.len())
        && ms.bytes().all(|b| b.is_ascii_digit())
        && r.len() == 12
        && is_lower_hex(r)
}

validated_string!(
    /// A CLI version as text (`1.0.50`, `0.46.0-rc.1`).
    McpVersionText,
    is_mcp_version
);
validated_string!(
    /// One display line (a guide title, a target file shown as `~/.claude.json`).
    McpLine,
    is_mcp_line
);
validated_string!(
    /// Display text of several lines (a preview diff, a guide snippet). Never a token value.
    McpText,
    is_mcp_text
);
validated_string!(
    /// The name of one backup in `<data dir>/mcp-backups/`.
    McpBackupId,
    is_mcp_backup_id
);

wire_enum! {
    /// An orchestration feature (`bridge_rooms::features::Feature::as_str`, verbatim).
    pub enum McpFeature {
        McpServer = "mcp_server",
        McpRead = "mcp_read",
        McpPost = "mcp_post",
        /// Delegation (one switch; the stored name from before the read-only mode was removed).
        Delegation = "delegation_read",
        McpScheduleDraft = "mcp_schedule_draft",
        Scheduler = "scheduler",
        SchedulerMonitor = "scheduler_monitor",
        McpApprovalRequest = "mcp_approval_request",
        StandingApprovals = "standing_approvals",
        CliRegAutoApply = "cli_reg_auto_apply",
        /// The agent browser (design `agent-browser.md`): not built yet (build gate off).
        McpBrowser = "mcp_browser",
        BrowserCredentials = "browser_credentials",
        BrowserLiveView = "browser_live_view",
        BrowserRemoteControl = "browser_remote_control",
        /// The agent desktop VM (design `agent-desktop-vm.md`).
        McpDesktop = "mcp_desktop",
        DesktopLiveView = "desktop_live_view",
        /// The owner switch "휴대폰 첨부" (phone attachments, design `attachments.md` §12): not a
        /// build feature; on unless the owner turned it off, no confirm word either way.
        PhoneAttach = "phone_attach",
    }
}

wire_enum! {
    /// A CLI with a registration adapter (`bridge_rooms::mcp_reg::AdapterId`).
    pub enum McpAdapter { Claude = "claude", Codex = "codex", Gemini = "gemini" }
}

wire_enum! {
    /// How an agent's CLI reaches the Bridge's MCP endpoint, as its config file shows it now.
    /// `auto`: the entry the Bridge wrote (its fingerprint); `manual`: an `agettalk` entry the
    /// Bridge did not write (pasted from the guide, or changed since); `static_ro`: the agent
    /// has a live static read-only token; `static_expired`: a token's hash is stored but the
    /// token no longer works (the Bridge restarted or the emergency lock ended every token:
    /// tokens live in memory only), so it must be issued again; `unknown`: the file can't be read or parsed.
    pub enum McpConnection {
        None = "none",
        Manual = "manual",
        Auto = "auto",
        StaticRo = "static_ro",
        StaticExpired = "static_expired",
        Unknown = "unknown",
    }
}

wire_enum! {
    /// Where a detected version came from (static text only, `bridge_rooms::mcp_reg::DetectSource`).
    pub enum McpDetectSource {
        PackageJson = "packageJson",
        VersionInfo = "versionInfo",
        FolderName = "folderName",
    }
}

wire_enum! {
    /// Why the Bridge does not (or did not) write a CLI's config file itself. Every value leaves
    /// the manual guide as the way.
    pub enum McpReason {
        /// The build constant of the feature is off (a source change, after its gate tests).
        FeatureNotBuilt = "featureNotBuilt",
        /// The owner's toggle (or one the feature needs) is off.
        FeatureOff = "featureOff",
        /// The profile is not approved now (needs reapproval or disabled).
        ProfileNotApproved = "profileNotApproved",
        /// An approved file of the profile no longer has its approved hash: nothing was read.
        ProfileChanged = "profileChanged",
        /// No version could be read from the approved files (or the sources disagree).
        VersionUnknown = "versionUnknown",
        /// The adapter and version are not in the owner's verified list (SEC-REG-01).
        NotVerified = "notVerified",
        /// A lane of this CLI runs: it may rewrite the file itself.
        LaneRunning = "laneRunning",
        /// The file is not the one the preview was made from (SEC-REG-02).
        ChangedSinceReview = "changedSinceReview",
        /// The backup could not be written: nothing else was done.
        BackupFailed = "backupFailed",
        /// A link, a reparse point, not a file, or over 4 MiB (SEC-REG-07).
        FileRefused = "fileRefused",
        /// The file does not parse.
        FileCorrupt = "fileCorrupt",
        /// A form the Bridge does not edit (comments, duplicate keys, another layout).
        Unsupported = "unsupported",
        /// An `agettalk` entry the Bridge does not manage is there.
        Collision = "collision",
        /// The CLI can't refer to an environment variable: static read-only token, by hand.
        ManualOnly = "manualOnly",
        /// `mcpRemove`: the `agettalk` entry is not the one the Bridge wrote (SEC-REG-05).
        NotOwned = "notOwned",
        /// `mcpRemove`/`mcpRestore`: the Bridge has written nothing for this CLI.
        NothingRecorded = "nothingRecorded",
        /// The file read back is not what was written, or the semantic check failed.
        VerifyFailed = "verifyFailed",
        /// Lanes of this CLI get the server on their own command line (2026-12-11): nothing is
        /// written to its config file; an old `agettalk` entry there should be removed.
        LaneConfig = "laneConfig",
    }
}

wire_enum! {
    /// What an [`McpReviewView`] asks the owner to confirm.
    pub enum McpReviewAction {
        FeatureOn = "featureOn",
        CliVerified = "cliVerified",
        Restore = "restore",
        StaticToken = "staticToken",
    }
}

wire_enum! {
    /// What applying changes in the config file (`bridge_rooms::mcp_reg::scan::Change`).
    pub enum McpChange { Added = "added", Replaced = "replaced", Unchanged = "unchanged" }
}

/// A static read-only MCP token, shown **once** in `mcpStaticTokenIssued`. Wiped on drop,
/// redacted in `Debug`, never stored by the daemon (only its SHA-256), never logged or audited.
/// 16 to 128 of `[A-Za-z0-9_-]`.
#[derive(Clone)]
pub struct McpStaticToken(Zeroizing<String>);

fn is_mcp_static_token(s: &str) -> bool {
    (16..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl McpStaticToken {
    pub fn new(text: &str) -> Result<Self, ProtoError> {
        if is_mcp_static_token(text) {
            Ok(Self(Zeroizing::new(text.to_owned())))
        } else {
            Err(ProtoError::Invalid("McpStaticToken"))
        }
    }

    /// The value. Show it once to the owner; never log it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl PartialEq for McpStaticToken {
    fn eq(&self, other: &Self) -> bool {
        let (a, b) = (self.0.as_bytes(), other.0.as_bytes());
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

impl Eq for McpStaticToken {}

impl fmt::Debug for McpStaticToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("McpStaticToken(<redacted>)")
    }
}

impl<'de> Deserialize<'de> for McpStaticToken {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = McpStaticToken;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a token")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<McpStaticToken, E> {
                McpStaticToken::new(s).map_err(|_| E::custom("invalid token"))
            }
        }
        d.deserialize_str(V)
    }
}

impl Serialize for McpStaticToken {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

strict_struct! {
    /// One feature: its build constant, the owner's toggle, and whether it is in effect (both,
    /// and every feature it needs).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct McpFeatureView {
        pub feature: McpFeature = "feature",
        pub built: bool = "built",
        pub owner_on: bool = "ownerOn",
        pub effective: bool = "effective",
    }
}

strict_struct! {
    /// A version the owner marked verified after the real checklist (PC only).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpVerifiedView {
        pub adapter: McpAdapter = "adapter",
        pub version: McpVersionText = "version",
    }
}

strict_struct! {
    /// One agent whose adapter kind has a registration adapter.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpAgentView {
        pub profile_id: ExecProfileId = "profileId",
        pub name: DisplayName = "name",
        pub adapter: McpAdapter = "adapter",
        pub connection: McpConnection = "connection",
        /// The version recorded when the Bridge last wrote this CLI's file (`null`: never).
        /// Detection itself runs only on `mcpDetect`.
        pub detected_version: Option<McpVersionText> = "detectedVersion",
        /// `detectedVersion` is in the owner's verified list.
        pub verified: bool = "verified",
        /// A static read-only token works now (`connection` `static_ro`). An expired one
        /// (`static_expired`) is `false`: it may be issued again.
        pub static_token: bool = "staticToken",
        /// A lane of this CLI (any agent of the same adapter) runs now.
        pub lane_running: bool = "laneRunning",
        /// Lanes of this CLI get the `agettalk` server at their launch (2026-12-11): no entry in
        /// its config file is needed, and an old one (`connection` `auto`/`manual`) makes every
        /// other session of the CLI fail with HTTP 401, so it should be removed.
        pub lane_config: bool = "laneConfig",
        /// The config file, relative to the home folder (`~/.claude.json`).
        pub target_file: McpLine = "targetFile",
    }
}

strict_struct! {
    /// The answer to `mcpStatus`. Three revisions, one per stored record.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpStatusView {
        pub features: Bounded<McpFeatureView, MCP_FEATURES_MAX> = "features",
        pub features_revision: SafeU64 = "featuresRevision",
        pub port: u16 = "port",
        /// `false`: no port saved, [`MCP_DEFAULT_PORT`] is shown.
        pub port_saved: bool = "portSaved",
        pub settings_revision: SafeU64 = "settingsRevision",
        pub verified: Bounded<McpVerifiedView, MCP_VERIFIED_MAX> = "verified",
        pub verified_revision: SafeU64 = "verifiedRevision",
        pub agents: Bounded<McpAgentView, MCP_AGENTS_MAX> = "agents",
        /// Agents that could not be shown (a value breaks a rule here) or did not fit.
        pub omitted: u32 = "omitted",
    }
}

strict_struct! {
    /// Turn an orchestration feature on or off (the owner's toggle). Turning one on: the first
    /// send (`confirm: null`) is answered with an [`McpReviewView`] ([`MCP_FEATURE_WORD`]),
    /// nothing saved; a feature whose build constant is off is `mcpRefused{featureNotBuilt}`;
    /// refused during the emergency lock (`configLocked`). Turning one off needs no word.
    /// `expectedRevision`: `featuresRevision` as `mcpStatus` showed it (else `itemNotFound`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpFeatureSet {
        pub feature: McpFeature = "feature",
        pub on: bool = "on",
        pub expected_revision: SafeU64 = "expectedRevision",
        pub confirm: Option<ExecConfirm> = "confirm",
    }
}

strict_struct! {
    /// The loopback port of the MCP endpoint (1024 or above, else `invalidSetting`). No other
    /// port is ever tried. `expectedRevision`: `settingsRevision`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct McpPortSet {
        pub port: u16 = "port",
        pub expected_revision: SafeU64 = "expectedRevision",
    }
}

strict_struct! {
    /// Mark an exact version verified after the owner's real checklist (PC only). Reviewed
    /// first ([`CLI_VERIFIED_WORD`]); refused during the emergency lock; a version that does not
    /// parse is `invalidSetting`; one already listed is `alreadyExists`; more than
    /// [`MCP_VERIFIED_MAX`] is `tooMany`. `expectedRevision`: `verifiedRevision`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CliVerifiedSet {
        pub adapter: McpAdapter = "adapter",
        pub version: McpVersionText = "version",
        pub expected_revision: SafeU64 = "expectedRevision",
        pub confirm: Option<ExecConfirm> = "confirm",
    }
}

strict_struct! {
    /// Take a version off the verified list (no word: it only narrows). Not listed:
    /// `itemNotFound`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CliVerifiedRemove {
        pub adapter: McpAdapter = "adapter",
        pub version: McpVersionText = "version",
        pub expected_revision: SafeU64 = "expectedRevision",
    }
}

strict_struct! {
    /// Write the Bridge's entry into the agent's CLI config. `expectedBeforeHash` and `confirm`
    /// come from the [`McpPreviewView`] the owner saw. Without a matching confirmation the
    /// answer is that preview again (nothing written); without every gate it is `mcpManual`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpApply {
        pub profile_id: ExecProfileId = "profileId",
        pub expected_before_hash: Sha256Hex = "expectedBeforeHash",
        pub confirm: Option<ExecConfirm> = "confirm",
    }
}

strict_struct! {
    /// Put back the file as it was before the Bridge last wrote it. When the file is still
    /// exactly what the Bridge wrote, no word is needed; otherwise the first answer is an
    /// [`McpReviewView`] ([`MCP_RESTORE_WORD`]) that says what differs.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpRestore {
        pub profile_id: ExecProfileId = "profileId",
        pub confirm: Option<ExecConfirm> = "confirm",
    }
}

strict_struct! {
    /// Issue the agent's static read-only token, for a CLI that can't refer to an environment
    /// variable (reviewed first, [`MCP_STATIC_TOKEN_WORD`]). One per agent (`alreadyExists`:
    /// revoke first). The value is shown once and never kept; read tools only.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpStaticTokenIssue {
        pub profile_id: ExecProfileId = "profileId",
        pub confirm: Option<ExecConfirm> = "confirm",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpGuideStep {
        pub title: McpLine = "title",
        pub snippet: McpText = "snippet",
    }
}

strict_struct! {
    /// Copy-paste steps. `label` says that they are unverified for the CLI version and that the
    /// Bridge does not run them. Never a token value (a placeholder at most).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpGuide {
        pub adapter: McpAdapter = "adapter",
        pub label: McpLine = "label",
        pub steps: Bounded<McpGuideStep, MCP_GUIDE_STEPS_MAX> = "steps",
    }
}

strict_struct! {
    /// The answer to `mcpDetect`: static, read-only detection (nothing was run).
    /// `capabilitiesVerified` is always `false` (the table is from documentation).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpDetectedView {
        pub profile_id: ExecProfileId = "profileId",
        pub adapter: McpAdapter = "adapter",
        pub version: Option<McpVersionText> = "version",
        pub sources: Bounded<McpDetectSource, 3> = "sources",
        /// A row of the built-in compatibility table covers the version.
        pub compat_known: bool = "compatKnown",
        pub capabilities_verified: bool = "capabilitiesVerified",
        /// The owner marked this adapter and version verified.
        pub verified: bool = "verified",
        /// The Bridge could write the file itself now (ignoring the file's own state).
        pub auto_apply: bool = "autoApply",
        pub reason: Option<McpReason> = "reason",
    }
}

strict_struct! {
    /// What applying would change. Nothing was written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpPlan {
        pub before_hash: Sha256Hex = "beforeHash",
        pub after_hash: Sha256Hex = "afterHash",
        pub change: McpChange = "change",
        /// Only the new entry; never another part of the file (it may hold someone's secret).
        pub diff_text: McpText = "diffText",
        pub word: ConfirmText = "word",
        pub review: Sha256Hex = "review",
    }
}

strict_struct! {
    /// The answer to `mcpPreview` (and to an `mcpApply` without a matching confirmation).
    /// `plan: null` when no change can be planned (see `reason`); the guide is always there.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpPreviewView {
        pub profile_id: ExecProfileId = "profileId",
        pub adapter: McpAdapter = "adapter",
        pub target_file: McpLine = "targetFile",
        pub connection: McpConnection = "connection",
        pub plan: Option<McpPlan> = "plan",
        pub guide: McpGuide = "guide",
        /// Every gate but the typed word holds now.
        pub auto_apply: bool = "autoApply",
        pub reason: Option<McpReason> = "reason",
    }
}

strict_struct! {
    /// `mcpApply`, `mcpRemove`, `mcpRestore` not done by the Bridge: the reason and the manual
    /// guide. `written: false`: the file was not touched. `written: true` only with
    /// `verifyFailed`: the Bridge wrote, but what it read back is not what it wrote (check the
    /// file; `mcpRestore` puts back the backup).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpManualView {
        pub profile_id: ExecProfileId = "profileId",
        pub adapter: McpAdapter = "adapter",
        pub reason: McpReason = "reason",
        pub written: bool = "written",
        pub guide: McpGuide = "guide",
    }
}

strict_struct! {
    /// A refusal that is more than an error code, with nothing changed (like [`AiRootRefused`]).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct McpRefusedView {
        pub reason: McpReason = "reason",
    }
}

strict_struct! {
    /// **Nothing was changed**: the owner must type `word`; send the command again with
    /// `confirm: {word, review}`. `detail`: plain lines of what is confirmed.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpReviewView {
        pub action: McpReviewAction = "action",
        pub profile_id: Option<ExecProfileId> = "profileId",
        pub detail: McpText = "detail",
        pub word: ConfirmText = "word",
        pub review: Sha256Hex = "review",
    }
}

strict_struct! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct McpFeatureSaved {
        pub feature: McpFeature = "feature",
        pub on: bool = "on",
        pub revision: SafeU64 = "revision",
    }
}

strict_struct! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct McpPortSaved {
        pub port: u16 = "port",
        pub revision: SafeU64 = "revision",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CliVerifiedSaved {
        pub adapter: McpAdapter = "adapter",
        pub version: McpVersionText = "version",
        pub revision: SafeU64 = "revision",
    }
}

strict_struct! {
    /// A config file the Bridge wrote (or found already as wanted: `changed: false`, nothing
    /// written and no backup).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpWritten {
        pub profile_id: ExecProfileId = "profileId",
        pub adapter: McpAdapter = "adapter",
        pub changed: bool = "changed",
        pub after_hash: Sha256Hex = "afterHash",
        /// The backup taken before this write.
        pub backup: Option<McpBackupId> = "backup",
    }
}

strict_struct! {
    /// The token value, **once**. Enter it in the CLI by hand; it is not kept by the Bridge.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct McpStaticTokenIssued {
        pub profile_id: ExecProfileId = "profileId",
        pub token: McpStaticToken = "token",
    }
}

strict_enum! {
    /// Commands after Hello. There is deliberately no command for external access, starting
    /// processes, updates or quarantine (`cliSessionsEndAll` only ends the AI CLIs). The SSH/DB configuration commands (S5-1) register what a phone may
    /// later pick by ID: profiles, SSH keys, host keys and approval keys. A path in them is only
    /// ever read by the daemon, never written. `shutdownForce` is the only one that can force
    /// anything, and it has no other form: see the module docs.
    #[derive(Clone, PartialEq, Eq)]
    pub enum Command {
        Snapshot(Empty) = "snapshot",
        DevicesList(DevicesList) = "devicesList",
        AuditList(AuditList) = "auditList",
        OperationGet(OperationRef) = "operationGet",
        PairingStart(Empty) = "pairingStart",
        PairingQr(SessionRef) = "pairingQr",
        PairingCancel(SessionRef) = "pairingCancel",
        PairingApprove(PairingApprove) = "pairingApprove",
        PairingReject(PairingReject) = "pairingReject",
        DeviceRevoke(DeviceRef) = "deviceRevoke",
        EmergencyLock(Empty) = "emergencyLock",
        EmergencyUnlock(EmergencyUnlock) = "emergencyUnlock",
        /// Starts a graceful shutdown, or tries failed saves again. Never forces anything.
        Shutdown(Empty) = "shutdown",
        ShutdownForce(ShutdownForce) = "shutdownForce",
        /// Ends a stuck shutdown with nothing unsaved (code 5). It has no other form either.
        ShutdownAbandon(ShutdownAbandon) = "shutdownAbandon",
        ProfilesList(ProfilesList) = "profilesList",
        ProfileCreate(ProfileSpec) = "profileCreate",
        ProfileUpdate(ProfileUpdate) = "profileUpdate",
        ProfileDisable(ProfileRef) = "profileDisable",
        SshKeysList(Empty) = "sshKeysList",
        SshKeyImport(SshKeyImport) = "sshKeyImport",
        SshKeyRemove(SshKeyRef) = "sshKeyRemove",
        HostKeysList(Empty) = "hostKeysList",
        HostKeyApprove(HostKeyApprove) = "hostKeyApprove",
        HostKeyForget(EndpointRef) = "hostKeyForget",
        ApprovalKeysList(Empty) = "approvalKeysList",
        ApprovalKeyApprove(ApprovalKeyApprove) = "approvalKeyApprove",
        ApprovalKeyRevoke(ApprovalKeyRef) = "approvalKeyRevoke",
        /// The rooms that phones made (S5-2), with who made them.
        RoomsList(Empty) = "roomsList",
        /// Delete a room on the PC: its session ends, and the record goes with a `roomDeleted`
        /// audit entry in the same commit.
        RoomRemove(RoomRef) = "roomRemove",
        /// The saved network settings, this PC's private addresses, and what runs now.
        NetworkGet(Empty) = "networkGet",
        /// Save the network settings, with an audit entry in the same commit. They take effect
        /// at the next start. Turning same-network access on is refused during the emergency
        /// lock (`configLocked`).
        NetworkSet(NetworkSpec) = "networkSet",
        /// Give or take one permission of a paired device, with an audit entry in the same
        /// commit. Takes effect for the device's next request, also on live connections.
        /// Giving one is refused during the emergency lock (`configLocked`).
        DevicePermissionSet(DevicePermissionSet) = "devicePermissionSet",
        /// The execution profiles of AI rooms (S5a), from memory.
        ExecProfilesList(ExecProfilesList) = "execProfilesList",
        /// Register an AI CLI. The daemon measures the file. A shell needs the word: the first
        /// answer is then an [`ExecProfileReview`] and nothing is registered.
        ExecProfileCreate(ExecProfileCreate) = "execProfileCreate",
        /// Change a profile that is not disabled. One that loosens needs the word (as above);
        /// one that only narrows is applied at once. The state stays as it is.
        ExecProfileUpdate(ExecProfileUpdate) = "execProfileUpdate",
        /// Measure the files again and approve the profile (`approved`). Always reviewed first.
        ExecProfileReapprove(ExecProfileReapprove) = "execProfileReapprove",
        /// Final. Allowed during the emergency lock.
        ExecProfileDisable(ExecProfileRef) = "execProfileDisable",
        /// Replace the folder labels. No review and no approval (display only); refused during
        /// the emergency lock; written with an `execProfileUpdated` audit entry.
        ExecProfileCwdLabelsSet(ExecCwdLabelsSet) = "execProfileCwdLabelsSet",
        /// Replace an imported key's file under the same ID (L4). Refused during the lock.
        SshKeyReplace(SshKeyReplace) = "sshKeyReplace",
        /// What runs and what was refused, from memory (J2, J3, B5): refused connections, and
        /// every AI room with its phase and waiting approvals.
        PcActivity(Empty) = "pcActivity",
        /// End every AI CLI process now (J4), with a `cliSessionsEnded` audit entry written
        /// first. Not the emergency lock: nothing else changes, and every room can be started
        /// again. Allowed during the lock.
        CliSessionsEndAll(Empty) = "cliSessionsEndAll",
        /// The retention periods (H4), from memory.
        RetentionGet(Empty) = "retentionGet",
        /// Save the retention periods, with an audit entry in the same commit (H4).
        RetentionSet(RetentionSpec) = "retentionSet",
        /// Delete the conversation history of one AI room on the PC (H4), like a phone's
        /// `history.clear`; refused while its process runs (`roomRunning`). A
        /// `historyCleared` audit entry follows.
        HistoryClear(RoomRef) = "historyClear",
        /// The server key and certificate, and an announced next key (SEC-KEY-*), from memory.
        ServerKeysGet(Empty) = "serverKeysGet",
        /// A new server certificate for the same key (SEC-KEY-02): the pin stays, no phone
        /// notices. A `serverCertRenewed` audit entry is written first.
        ServerCertRenew(Empty) = "serverCertRenew",
        /// Make a next server key and announce it to phones (SEC-KEY-04). Nothing changes for
        /// the connections; `alreadyExists` while one is announced.
        ServerKeyPrepare(Empty) = "serverKeyPrepare",
        /// Drop the announced next key (`notPending` if none).
        ServerKeyCancel(Empty) = "serverKeyCancel",
        /// Switch to the announced key `fingerprint` (SEC-KEY-05). The GUI and the CLI ask for
        /// [`SERVER_KEY_ACTIVATE_WORD`]. Every connection and the pairing end; phones that did
        /// not confirm the announcement must be paired again.
        ServerKeyActivate(ServerKeyRef) = "serverKeyActivate",
        /// The CA-lost procedure (SEC-KEY-07): a new Device CA and server key, every device
        /// revoked, every connection and the pairing ended. The GUI and the CLI ask for
        /// [`DEVICE_CA_RESET_WORD`]. Allowed during the emergency lock (it only takes access).
        DeviceCaReset(Empty) = "deviceCaReset",
        /// Replace the sensitive column patterns of a DB profile (L8). Adding is allowed during
        /// the emergency lock, dropping one is not.
        ProfileSensitiveSet(ProfileSensitiveSet) = "profileSensitiveSet",
        /// Write an encrypted backup of the profiles and SSH key files (L5) to a new file, with
        /// an audit entry first. Refused during the emergency lock.
        BackupCreate(BackupFileRef) = "backupCreate",
        /// Decrypt and check a backup file, and show what it holds and its SHA-256. Changes
        /// nothing.
        BackupInspect(BackupFileRef) = "backupInspect",
        /// Add what a backup holds (never replaces). The GUI and the CLI ask for
        /// [`BACKUP_RESTORE_WORD`]. Refused during the emergency lock.
        BackupRestore(BackupRestore) = "backupRestore",
        /// The AI root folder and its revision (ai-talk-group.md §1.4), from the store.
        AiSettingsGet(Empty) = "aiSettingsGet",
        /// Set the AI root folder: reviewed first ([`AiRootReview`], word [`AI_ROOT_WORD`]),
        /// then saved with an `aiSettingsChanged` audit entry (never the path), and every
        /// running lane ends. Refused during the emergency lock.
        AiSettingsSet(AiSettingsSet) = "aiSettingsSet",
        /// An agent's handle, adapter kind and icon (outside the digest).
        ExecProfileAgentSet(ExecProfileAgentSet) = "execProfileAgentSet",
        /// An agent's `cwdPolicy`, `model` and `modelArgs` (inside the digest; reviewed).
        ExecProfileModelSet(ExecProfileModelSet) = "execProfileModelSet",
        /// What the PC knows about models for one adapter kind (unverified). Reads nothing.
        AiModelCatalogGet(AiModelCatalogGet) = "aiModelCatalogGet",
        /// Set an agent's icon from a preset or a PNG file (read once, never kept as a path).
        AiAgentIconSet(AiAgentIconSet) = "aiAgentIconSet",
        /// Remove an agent's icon (the apps then draw their default).
        AiAgentIconClear(AiAgentIconClear) = "aiAgentIconClear",
        /// Every profile that is not disabled, as an AI group agent.
        AiParticipantsList(Empty) = "aiParticipantsList",
        /// The project folders under the AI root, names only.
        AiProjectsList(Empty) = "aiProjectsList",
        /// The orchestration features, the MCP port, the verified CLI versions and every
        /// agent's connection (P3g2). Reads the store and the CLIs' config files; runs nothing.
        McpStatus(Empty) = "mcpStatus",
        /// The owner's toggle of one feature (reviewed when turned on; audited).
        McpFeatureSet(McpFeatureSet) = "mcpFeatureSet",
        /// The MCP endpoint's loopback port (audited).
        McpPortSet(McpPortSet) = "mcpPortSet",
        /// Mark a CLI version verified after the owner's real checklist (reviewed; audited).
        CliVerifiedSet(CliVerifiedSet) = "cliVerifiedSet",
        CliVerifiedRemove(CliVerifiedRemove) = "cliVerifiedRemove",
        /// Static detection of the agent's CLI version from its approved, hash-checked files.
        /// **Never runs a binary.**
        McpDetect(ExecProfileRef) = "mcpDetect",
        /// What applying would change, and the manual guide. Writes nothing.
        McpPreview(ExecProfileRef) = "mcpPreview",
        /// Write the Bridge's entry into the CLI's config (every gate, the typed word).
        McpApply(McpApply) = "mcpApply",
        /// Remove the entry the Bridge wrote, and only that one.
        McpRemove(ExecProfileRef) = "mcpRemove",
        /// Put back the file from before the Bridge's last write.
        McpRestore(McpRestore) = "mcpRestore",
        /// Issue the agent's static read-only token (shown once).
        McpStaticTokenIssue(McpStaticTokenIssue) = "mcpStaticTokenIssue",
        McpStaticTokenRevoke(ExecProfileRef) = "mcpStaticTokenRevoke",
        /// The AI talk group's schedules (P4e, PROTOCOL §13.6 "admin side"): no instruction,
        /// no path, no digest. Reads the store; changes nothing.
        ScheduleList(Empty) = "scheduleList",
        /// `active` → `paused` (narrows; allowed during the emergency lock; audited).
        SchedulePause(ScheduleRef) = "schedulePause",
        /// `paused` → `active` under the approved digest only (widens: refused during the
        /// emergency lock and while `scheduler` is off; a changed profile, folder or tzdb is
        /// `needsReapproval`, approved on the phone only; audited).
        ScheduleResume(ScheduleRef) = "scheduleResume",
        /// End and remove a schedule (narrows; the GUI and the CLI ask for
        /// [`SCHEDULE_DELETE_WORD`]; audited).
        ScheduleDelete(ScheduleRef) = "scheduleDelete",
        /// The agent browser's saved logins (step 5): never a value, only whether one is set.
        BrowserSiteList(Empty) = "browserSiteList",
        /// Save a login (widens: refused during the emergency lock; audited without values).
        BrowserSiteAdd(BrowserSiteAdd) = "browserSiteAdd",
        /// Change a login (refused during the emergency lock; approvals that its new origins or
        /// agents no longer cover are removed with it).
        BrowserSiteEdit(BrowserSiteEdit) = "browserSiteEdit",
        /// Remove a login and its approvals (narrows; allowed during the emergency lock).
        BrowserSiteRemove(BrowserSiteRef) = "browserSiteRemove",
        /// Revoke a remembered phone approval (narrows).
        BrowserApprovalRevoke(BrowserApprovalRef) = "browserApprovalRevoke",
        /// The agent desktop VM's idle time, from memory.
        DesktopVmGet(Empty) = "desktopVmGet",
        /// Save the desktop VM's idle time, with a `configChanged` audit entry in the same
        /// commit. The running Bridge uses it from then on. Allowed during the emergency lock
        /// (it changes no access).
        DesktopVmSet(DesktopVmSpec) = "desktopVmSet",
    }
}

strict_struct! {
    /// `{"id":"<uuid>","instanceId":"<uuid>","cmd":{...}}`
    #[derive(Clone, PartialEq, Eq)]
    pub struct Request {
        pub id: RequestId = "id",
        pub instance_id: InstanceId = "instanceId",
        pub cmd: Command = "cmd",
    }
}

opaque_debug!(Shown, PairingApprove);

impl fmt::Debug for Command {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Command({})", self.wire_name())
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("id", &self.id)
            .field("instance_id", &self.instance_id)
            .field("cmd", &self.cmd)
            .finish()
    }
}

// ------------------------------------------------------------------------------------------
// Results (after Hello)
// ------------------------------------------------------------------------------------------

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ErrorBody {
        pub code: ErrorCode = "code",
    }
}

strict_struct! {
    /// `{"notStarted":{"reason":"inProgress"}}`: the requested work definitely did not run (see
    /// [`NotStartedReason`]). A separate result next to `ok` and `error`, so that no error code
    /// has an extra field and no accepted operation can end this way.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NotStarted {
        pub reason: NotStartedReason = "reason",
    }
}

strict_struct! {
    /// A change was accepted and runs as a detached operation. Equals the request ID.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Accepted {
        pub operation_id: OperationId = "operationId",
    }
}

strict_struct! {
    /// A lock that is in effect **now** (in memory). Nothing here says it was saved.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LockApplied {
        pub lock_epoch: LockEpoch = "lockEpoch",
        pub lock_number: LockNumber = "lockNumber",
        pub connections_cut: u32 = "connectionsCut",
        pub persistence: AppliedPersistence = "persistence",
    }
}

strict_struct! {
    /// The device is cut off **now**; saving its revocation is the operation `operation_id`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RevokeApplied {
        pub device_id: DeviceId = "deviceId",
        pub operation_id: OperationId = "operationId",
    }
}

strict_struct! {
    /// How many locks and revocations a restart might undo. `count` is all of them. It is split
    /// by kind (`locks` and `revocations`) and, separately, by state (the other three).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct UnsavedCounts {
        locks: SafeU64 = "locks",
        revocations: SafeU64 = "revocations",
        count: SafeU64 = "count",
        pending: SafeU64 = "pending",
        not_saved: SafeU64 = "notSaved",
        unknown: SafeU64 = "unknown",
    }
}

impl UnsavedCounts {
    /// Never more than 1.
    pub fn locks(&self) -> u64 {
        self.locks.get()
    }
    pub fn revocations(&self) -> u64 {
        self.revocations.get()
    }
    pub fn total(&self) -> u64 {
        self.count.get()
    }
    pub fn pending(&self) -> u64 {
        self.pending.get()
    }
    pub fn not_saved(&self) -> u64 {
        self.not_saved.get()
    }
    /// They may or may not be on disk. Never show them as saved or as not saved.
    pub fn unknown(&self) -> u64 {
        self.unknown.get()
    }

    /// The sums can't overflow: each number is at most 2^53-1.
    fn is_consistent(&self) -> bool {
        self.locks() <= 1
            && self.locks() + self.revocations() == self.total()
            && self.pending() + self.not_saved() + self.unknown() == self.total()
    }
}

/// A device ID, or `None` for `null` or a string that isn't one. The text isn't kept.
fn de_shown_device<'de, D: Deserializer<'de>>(d: D) -> Result<Option<DeviceId>, D::Error> {
    struct V;
    impl Visitor<'_> for V {
        type Value = Option<DeviceId>;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a device id or null")
        }
        fn visit_str<E: de::Error>(self, s: &str) -> Result<Self::Value, E> {
            Ok(DeviceId::parse(s).ok())
        }
        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
    }
    d.deserialize_any(V)
}

/// See [`UnsavedItem::device_id`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ShownDevice(Option<DeviceId>);

impl<'de> Deserialize<'de> for ShownDevice {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        de_shown_device(d).map(ShownDevice)
    }
}

impl Serialize for ShownDevice {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

strict_struct! {
    /// One unsaved lock or revocation. Odd **values** decode (an unknown kind or state, or an ID
    /// that isn't one), so one bad item can't hide the lock state. Then
    /// [`UnsavedView::details`] doesn't give out the details.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnsavedItem {
        kind: Label<UnsavedKind> = "kind",
        device_id: ShownDevice = "deviceId",
        state: UnsavedState = "state",
    }
}

impl UnsavedItem {
    /// `None`: unrecognized.
    pub fn kind(&self) -> Option<UnsavedKind> {
        self.kind.known()
    }
    /// Only for a revocation.
    pub fn device_id(&self) -> Option<DeviceId> {
        self.device_id.0
    }
    pub fn state(&self) -> UnsavedState {
        self.state
    }
}

strict_struct! {
    /// All running operations of one kind.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RunningOperations {
        kind: Label<OperationKind> = "kind",
        count: Option<SafeU64> = "count",
    }
}

impl RunningOperations {
    /// `None`: unrecognized. Show it as "unknown operation", never leave it out.
    pub fn kind(&self) -> Option<OperationKind> {
        self.kind.known()
    }
    /// `None`: some are running, but the number isn't known. Never 0.
    pub fn count(&self) -> Option<u64> {
        self.count.map(SafeU64::get)
    }
}

/// Sorted by name, so that the same operations always look the same.
type RunningList = Bounded<RunningOperations, MAX_KINDS>;

// `running_list` and `UnsavedInput` rely on this.
const _: () = assert!(OperationKind::ALL.len() <= MAX_KINDS && ExitBlocker::ALL.len() <= MAX_KINDS);

/// Never fails. Adds up repeated kinds. A sum that can't be sent becomes `null`, not a wrong
/// number.
fn running_list(running: &[(OperationKind, usize)]) -> RunningList {
    let mut by_kind: BTreeMap<&'static str, (OperationKind, u128)> = BTreeMap::new();
    for &(kind, n) in running.iter().filter(|(_, n)| *n > 0) {
        let sum = &mut by_kind.entry(kind.as_str()).or_insert((kind, 0)).1;
        *sum = sum.saturating_add(n as u128);
    }
    let sendable = |n: u128| u64::try_from(n).ok().and_then(|n| SafeU64::new(n).ok());
    Bounded(
        by_kind
            .into_values()
            .map(|(kind, n)| RunningOperations {
                kind: kind.into(),
                count: sendable(n),
            })
            .collect(),
    )
}

/// Every kind once and in order, with no 0. A kind that isn't known is fine here.
fn running_is_consistent(running: &RunningList) -> bool {
    let running = running.as_slice();
    running
        .windows(2)
        .all(|w| w[0].kind.wire() < w[1].kind.wire())
        && running.iter().all(|r| r.count() != Some(0))
}

strict_struct! {
    /// Everything that [`UnsavedView::revision`] covers, read in the same critical section.
    /// **If any of this changes, so does the revision.** No time is in here.
    ///
    /// `items` holds at most [`UNSAVED_ITEMS_MAX`]. `items_omitted` is how many others there
    /// are, including revocations whose stored device ID can't be sent. `counts` counts them all.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnsavedDetails {
        counts: UnsavedCounts = "counts",
        items: Bounded<UnsavedItem, UNSAVED_ITEMS_MAX> = "items",
        items_omitted: SafeU64 = "itemsOmitted",
        running_operations: RunningList = "runningOperations",
    }
}

impl UnsavedDetails {
    pub fn counts(&self) -> &UnsavedCounts {
        &self.counts
    }
    /// The lock first, then revocations by device ID.
    pub fn items(&self) -> &[UnsavedItem] {
        self.items.as_slice()
    }
    /// Show this next to the list if it isn't 0.
    pub fn items_omitted(&self) -> u64 {
        self.items_omitted.get()
    }
    /// Their results aren't known. Empty: none is running.
    pub fn running_operations(&self) -> &[RunningOperations] {
        self.running_operations.as_slice()
    }

    /// Whether the counts, the list and the operations can all be true at once.
    fn is_consistent(&self) -> bool {
        let items = self.items();
        let mut devices = BTreeSet::new();
        let valid = items
            .iter()
            .all(|item| match (item.kind(), item.device_id()) {
                (Some(UnsavedKind::Lock), None) => true,
                (Some(UnsavedKind::Revocation), Some(id)) => devices.insert(id),
                _ => false,
            });
        let complete = self.items_omitted() == 0;
        // What is listed can't be more than the count. If nothing is left out, it is the count.
        let fits = |listed: usize, counted: u64| {
            let listed = listed as u64;
            listed == counted || (!complete && listed < counted)
        };
        let of_kind = |kind| items.iter().filter(|i| i.kind() == Some(kind)).count();
        let in_state = |state| items.iter().filter(|i| i.state() == state).count();
        let c = &self.counts;
        valid
            && c.is_consistent()
            && items.len() as u64 + self.items_omitted() == c.total()
            && fits(of_kind(UnsavedKind::Lock), c.locks())
            && fits(of_kind(UnsavedKind::Revocation), c.revocations())
            && fits(in_state(UnsavedState::Pending), c.pending())
            && fits(in_state(UnsavedState::NotSaved), c.not_saved())
            && fits(in_state(UnsavedState::Unknown), c.unknown())
            && running_is_consistent(&self.running_operations)
    }
}

strict_struct! {
    /// What was true when the state was read, but is **not** covered by the revision. It can
    /// change at any time without a new revision. Show it apart from what the owner confirms,
    /// as information about the moment when it was read. (The [`ShutdownConcerns`] aren't
    /// covered either, but the owner confirms them, so they aren't in here.)
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnsavedObserved {
        oldest_operation_ms: Option<SafeU64> = "oldestOperationMs",
        oldest_read_ms: Option<SafeU64> = "oldestReadMs",
        exit_blockers: Bounded<Label<ExitBlocker>, MAX_KINDS> = "exitBlockers",
        stuck_after_ms: Option<SafeU64> = "stuckAfterMs",
    }
}

impl UnsavedObserved {
    /// How long the oldest running operation had been running. `None` is **not** 0: none was
    /// running ([`UnsavedDetails::running_operations`] is empty), or it isn't known.
    pub fn oldest_operation(&self) -> Option<Duration> {
        self.oldest_operation_ms
            .map(|ms| Duration::from_millis(ms.get()))
    }
    /// How long the oldest read of the store had been running. Reads aren't operations. `None`
    /// is **not** 0: none was running, or it isn't known.
    pub fn oldest_read(&self) -> Option<Duration> {
        self.oldest_read_ms
            .map(|ms| Duration::from_millis(ms.get()))
    }
    /// Why the daemon can't exit by itself. `None` is a reason that this version doesn't know:
    /// show it as "another reason". Nothing here is also no proof that it can exit, or that
    /// saving works.
    pub fn exit_blockers(&self) -> impl Iterator<Item = Option<ExitBlocker>> + '_ {
        self.exit_blockers.as_slice().iter().map(Label::known)
    }
    /// Only with the `storeClosing` blocker (A33): how much longer, from when the state was
    /// read, the store's close must last before an abandon counts it as stuck. Zero: it does
    /// already. `None`: no `storeClosing` blocker, or not known; then the close never counts as
    /// stuck. Show it as "확인 후 종료 is possible in about N s", counted down from the read.
    pub fn stuck_after(&self) -> Option<Duration> {
        self.stuck_after_ms
            .map(|ms| Duration::from_millis(ms.get()))
    }

    /// What is left of [`Self::stuck_after`] at `now`, for a state read at `read_at`. `None` as
    /// there; zero once it has passed.
    pub fn stuck_after_at(&self, read_at: Instant, now: Instant) -> Option<Duration> {
        let waited = now.saturating_duration_since(read_at);
        self.stuck_after().map(|left| left.saturating_sub(waited))
    }

    /// Whether the store's close counted as stuck when the state was read.
    fn store_close_stuck(&self) -> bool {
        self.stuck_after() == Some(Duration::ZERO)
    }
}

strict_struct! {
    /// What a restart might undo, at one moment, and the rest of the daemon's state that decides
    /// how a shutdown ends. `savingStopped`, `details` and `observed` can be `null`. **That is
    /// "unknown", not "none" or "no".** This version always sends them. The other flags are
    /// plain values that are always sent (see [`ShutdownConcerns`]).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnsavedView {
        revision: UnsavedRevision = "revision",
        count: SafeU64 = "count",
        saving_stopped: StoppedFlag = "savingStopped",
        uncertain: bool = "uncertain",
        protection_behind: bool = "protectionBehind",
        missed_rejections: MissedRejections = "missedRejections",
        store_closed: bool = "storeClosed",
        shutdown_failed: bool = "shutdownFailed",
        details: Option<UnsavedDetails> = "details",
        observed: Option<UnsavedObserved> = "observed",
    }
}

/// Why there are no details to show. Show "unknown", **also if the reported count is 0. Never
/// show "none", 0, "not saved" or "saved" instead.**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoDetails {
    /// The server didn't send them.
    Unknown,
    /// They contradict each other or the count, or have a kind that this version doesn't know.
    Inconsistent,
}

/// What the lifecycle, the lock, the unsaved changes and the other flags mean **together**. See
/// [`Snapshot::shutdown_meaning`] (the other state replies have it too). It follows the daemon's
/// own decision about its end (`ending` in its program), in the same order: forced (3), then
/// unsaved or uncertain (5), then failed saving (7), then the protection (6), and only then the
/// clean end (0). Whatever this version can't decide is [`Unclear`](Self::Unclear), never a
/// cleaner end. None of these says that the process will exit, except the ones with an exit
/// code, and none says that it has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownMeaning {
    Running,
    /// A shutdown is in progress, and waits for whatever [`ExitBlocker`] says.
    InProgress,
    /// The task that runs the shutdown stopped with an internal error, before the end. The
    /// daemon will **not exit by itself**, and nothing in it will move the shutdown on. Locks
    /// and revocations still take effect. No exit code.
    ShutdownFailed,
    /// Closed, and nothing is unsaved or uncertain, everything is protected, saving never
    /// stopped as far as the daemon knows, no audit entry of a rejection is missing, and the
    /// shutdown task didn't fail. Exit code 0. Still not proof that the next start works.
    ClosedClean,
    /// Closed, and every lock and revocation is saved, but the rollback protection wasn't
    /// updated. **The next start may be refused**: keep the data directory, and never put an
    /// older copy in its place. Exit code 6.
    ClosedProtectionBehind,
    /// Closed, and no lock or revocation is unsaved or uncertain, but some records of this run
    /// may not have been saved. Exit code 7. The two kinds need different texts (appendix 6 of
    /// the storage design). The protection may be behind as well.
    ClosedSavingFailed(SavingFailure),
    /// Closed, but something listed is unsaved and a restart may undo it, or a result is
    /// **uncertain** (then the list may be empty), or the shutdown task failed. Exit code 5.
    ClosedUnsaved,
    /// A forced shutdown is committed. Exit code 3. Unsaved changes may be lost.
    Forced,
    /// The owner ended a shutdown that couldn't finish (`shutdownAbandon`), with nothing listed
    /// as unsaved. Exit code 5. **Whether everything was saved isn't known**: a write or the
    /// store's close may have been interrupted, and if the daemon's state couldn't be trusted,
    /// nobody knows what was unsaved. Disconnect the network first (docs/RECOVERY.md).
    Abandoned,
    /// An unknown lifecycle (also the retired `storeStuck`), missing details, values that
    /// contradict each other, or a flag that this version can't read where it would decide the
    /// end. Don't say how or whether the daemon will exit, or that anything is saved.
    Unclear,
}

/// Why a closed store ended with code 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SavingFailure {
    /// Saving stopped after a permanent error, or it isn't known that it didn't. **Some records
    /// of this run may not have been saved**: disconnect the network first, then check the
    /// devices and the lock after the next start, which may be refused. See docs/RECOVERY.md.
    RecordsMayBeMissing,
    /// Only audit entries of rejected pairings are missing or may be missing, and saving never
    /// stopped as far as the daemon knows. Every lock, revocation and approved device is saved,
    /// and the rejections took effect. Say exactly that: no warning that the next start may be
    /// refused, and no instruction to check the devices, unless something else calls for it.
    AuditEntriesOnly,
}

impl ShutdownMeaning {
    /// The **daemon's** expected exit code: 0, 3, 5, 6 or 7, exactly as the daemon decides it
    /// for the same state. The CLI has its own codes, and never returns 0 for a forced shutdown.
    /// This doesn't say that the process has exited. Before the end, and for `Unclear`, there
    /// is none. **4 is retired and never given**, and is never used for anything else.
    pub fn daemon_exit_code(self) -> Option<u8> {
        match self {
            ShutdownMeaning::ClosedClean => Some(0),
            ShutdownMeaning::Forced => Some(3),
            ShutdownMeaning::ClosedUnsaved | ShutdownMeaning::Abandoned => Some(5),
            ShutdownMeaning::ClosedProtectionBehind => Some(6),
            ShutdownMeaning::ClosedSavingFailed(_) => Some(7),
            ShutdownMeaning::Running
            | ShutdownMeaning::InProgress
            | ShutdownMeaning::ShutdownFailed
            | ShutdownMeaning::Unclear => None,
        }
    }
}

strict_struct! {
    /// Rejected pairings whose audit entries are missing (`missing`) or may be missing
    /// (`maybeMissing`), counted since the daemon started. **The daemon loses them when it
    /// ends.** A number that can't be sent is sent as the largest one, 2^53-1, so read it as
    /// "at least".
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct MissedRejections {
        missing: SafeU64 = "missing",
        maybe_missing: SafeU64 = "maybeMissing",
    }
}

impl MissedRejections {
    /// Never fails: each number stops at 2^53-1.
    pub fn new(missing: u64, maybe_missing: u64) -> Self {
        MissedRejections {
            missing: SafeU64::saturating(missing),
            maybe_missing: SafeU64::saturating(maybe_missing),
        }
    }
    /// Definitely not in the audit log.
    pub fn missing(&self) -> u64 {
        self.missing.get()
    }
    /// Possibly in the audit log, possibly not.
    pub fn maybe_missing(&self) -> u64 {
        self.maybe_missing.get()
    }
    /// Whether any entry is missing or may be missing.
    pub fn any(&self) -> bool {
        self.missing() > 0 || self.maybe_missing() > 0
    }
}

impl Default for MissedRejections {
    fn default() -> Self {
        Self::new(0, 0)
    }
}

/// What the daemon's revision **doesn't** cover, but what decides how a shutdown ends: its
/// `uncertain`, `protection_behind`, `missed_rejections` and `shutdown_failed`. A warning before
/// a forced shutdown shows them, so they are compared on their own: the confirmation carries
/// them as they were shown, [`ForceExpectation::check`] compares them with [`ForceNow`], and a
/// state in which only they differ replaces a warning. **None of them allows a forced shutdown
/// by itself, and none prevents one.**
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ShutdownConcerns {
    /// The result of a write is unknown, and no later one has succeeded, or the storage worker
    /// died. Then the end is never better than exit code 5. `false` says nothing about what is
    /// unsaved.
    pub uncertain: bool,
    /// A change was saved, but the rollback protection wasn't updated, and no later write has
    /// succeeded. Also for changes that aren't locks or revocations, such as audit entries.
    pub protection_behind: bool,
    /// See [`MissedRejections`].
    pub missed_rejections: MissedRejections,
    /// The shutdown task stopped with an internal error. It never becomes false again.
    pub shutdown_failed: bool,
}

/// Whether saving is known to have stopped for this daemon run. **Nothing here means that saving
/// works.**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SavingStopped {
    /// The daemon knows of a permanent storage error. This run starts no more writes, and the
    /// flag never becomes false again in it. New locks and revocations still take effect, but
    /// only in memory. **Never suggest trying again, and never suggest a restart as a fix**: a
    /// restart fixes nothing (docs/RECOVERY.md). The cause may remain, the next start may be
    /// refused, and a restart can undo unsaved changes. Disconnect the network first.
    Stopped,
    /// The daemon doesn't know of a permanent storage error so far. The next call may find one.
    /// The disk may be full, or the worker stuck or dead without the daemon knowing it yet. So
    /// this isn't "saving works".
    NotReported,
    /// The flag is `null` or a value that this version doesn't know (a string from a newer
    /// daemon), or `false` contradicts the exit blockers. (A missing key isn't one of these: the
    /// whole reply fails to decode then.) **Don't suggest trying again.**
    Unknown,
}

/// The flag on the wire: `true`, `false` or `null`. A string from a newer daemon is `None` too,
/// so it can't hide the lock state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StoppedFlag(Option<bool>);

impl<'de> Deserialize<'de> for StoppedFlag {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = StoppedFlag;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("true, false or null")
            }
            fn visit_bool<E: de::Error>(self, v: bool) -> Result<StoppedFlag, E> {
                Ok(StoppedFlag(Some(v)))
            }
            fn visit_str<E: de::Error>(self, _: &str) -> Result<StoppedFlag, E> {
                Ok(StoppedFlag(None))
            }
            fn visit_unit<E: de::Error>(self) -> Result<StoppedFlag, E> {
                Ok(StoppedFlag(None))
            }
        }
        d.deserialize_any(V)
    }
}

impl Serialize for StoppedFlag {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

impl UnsavedView {
    /// Which state this is. It can't be used to force a shutdown: only a [`ForceWarning`] can.
    pub fn revision(&self) -> UnsavedRevision {
        self.revision
    }

    /// How many unsaved locks and revocations the server reported. **It only says that there
    /// are none if [`details`](Self::details) says so too.** Otherwise, 0 is "unknown". A higher
    /// number is worth showing, as "reported".
    pub fn reported_count(&self) -> u64 {
        self.count.get()
    }

    /// The only way to the details. They only come out if they fit together and the count.
    pub fn details(&self) -> Result<&UnsavedDetails, NoDetails> {
        let details = self.details.as_ref().ok_or(NoDetails::Unknown)?;
        if details.counts.count == self.count && details.is_consistent() {
            Ok(details)
        } else {
            Err(NoDetails::Inconsistent)
        }
    }

    /// `None`: not known.
    pub fn observed(&self) -> Option<&UnsavedObserved> {
        self.observed.as_ref()
    }

    /// Covered by the revision. (At its largest value, it can't change any more. Nothing can be
    /// forced then.) The matching exit blocker is separate, and isn't covered.
    pub fn saving_stopped(&self) -> SavingStopped {
        let blocked = self.observed.as_ref().is_some_and(|o| {
            o.exit_blockers()
                .any(|b| b == Some(ExitBlocker::SavingStopped))
        });
        match self.saving_stopped.0 {
            Some(true) => SavingStopped::Stopped,
            Some(false) if !blocked => SavingStopped::NotReported,
            Some(false) | None => SavingStopped::Unknown,
        }
    }

    /// What isn't covered by the revision, but decides how a shutdown ends. A warning before a
    /// forced shutdown shows all of it.
    pub fn concerns(&self) -> ShutdownConcerns {
        ShutdownConcerns {
            uncertain: self.uncertain,
            protection_behind: self.protection_behind,
            missed_rejections: self.missed_rejections,
            shutdown_failed: self.shutdown_failed,
        }
    }

    /// The result of a write is unknown, or the storage worker died. See [`ShutdownConcerns`].
    pub fn uncertain(&self) -> bool {
        self.uncertain
    }

    /// See [`ShutdownConcerns`]. A lock whose save state is `savedRollbackProtectionBehind`
    /// means the same, also if this is `false`.
    pub fn protection_behind(&self) -> bool {
        self.protection_behind
    }

    pub fn missed_rejections(&self) -> MissedRejections {
        self.missed_rejections
    }

    /// The storage worker's thread has ended. Nothing can be written any more. In `closing`,
    /// only late results are still awaited, and nothing can be forced.
    pub fn store_closed(&self) -> bool {
        self.store_closed
    }

    /// The shutdown task stopped with an internal error. Not covered by the revision. See
    /// [`ShutdownMeaning::ShutdownFailed`].
    pub fn shutdown_failed(&self) -> bool {
        self.shutdown_failed
    }
}

/// The emergency lock. **Everything about it comes from here**: the lock flag, the save state,
/// and whether it is one of the unsaved items. So they can't disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockInput {
    /// The daemon's `LockEpoch`. Also while unlocked.
    pub epoch: u64,
    /// The daemon's `LockNumber`, only for display.
    pub number: u64,
    /// How far saving the lock has got, or `None` if the bridge **isn't locked** (like
    /// `LockView::save` in the daemon).
    pub save: Option<SaveState>,
}

impl LockInput {
    /// Its state as an unsaved item, if it is one.
    fn unsaved(self) -> Option<UnsavedState> {
        self.save.and_then(SaveState::as_unsaved)
    }

    fn emergency(self) -> Emergency {
        Emergency {
            locked: self.save.is_some(),
            lock_epoch: LockEpoch::from_daemon(self.epoch),
            lock_number: LockNumber::from_daemon(self.number),
            persistence: self.save,
        }
    }
}

/// Plain values of the unsaved state. **Read all of them in one critical section**, together
/// with the lifecycle, and assign `seq` in it too (see [`SnapshotInput`]). There is no form with
/// only the totals.
#[derive(Debug, Clone)]
pub struct UnsavedInput<'a> {
    /// Must change whenever `revocations` (also just a state), `running`, `saving_stopped`, or
    /// the lock or its state as an unsaved item does.
    pub revision: u64,
    /// The only source of everything about the lock.
    pub lock: LockInput,
    /// Device ID and state of every revocation that a restart might undo, in any order.
    pub revocations: Vec<(&'a str, UnsavedState)>,
    /// Running operations by kind, in any order.
    pub running: Vec<(OperationKind, usize)>,
    /// The daemon's own flag (`ShutdownView::saving_stopped`), at any time. **Never derive it
    /// from `exit_blockers`**, which only has the matching blocker during a shutdown, and only
    /// with something unsaved.
    pub saving_stopped: bool,
    /// The daemon's `uncertain`, `protection_behind`, `missed_rejections` and `shutdown_failed`,
    /// as they are, read in the same critical section. Not covered by the revision.
    pub concerns: ShutdownConcerns,
    /// The daemon's `store_closed`. Not covered by the revision.
    pub store_closed: bool,
    /// How long the oldest of `running` has been running. Not covered by the revision.
    pub oldest_operation: Option<Duration>,
    /// How long the oldest read of the store has been running. Not covered either.
    pub oldest_read: Option<Duration>,
    /// Not covered by the revision either.
    pub exit_blockers: Vec<ExitBlocker>,
    /// How long the daemon has been closing its store (since its shutdown began to close it),
    /// by a monotonic clock; `None` if it isn't closing it. Sent as
    /// [`UnsavedObserved::stuck_after`], only with the `storeClosing` blocker. Not covered by
    /// the revision.
    pub store_closing_for: Option<Duration>,
}

/// Counts **everything** that is unsaved. Each item takes memory, so this can't get near 2^53.
fn count_unsaved(
    lock: Option<UnsavedState>,
    revocations: impl Iterator<Item = UnsavedState>,
) -> UnsavedCounts {
    let locks = u64::from(lock.is_some());
    let (mut all, mut pending, mut not_saved, mut unknown) = (0, 0, 0, 0);
    for state in lock.into_iter().chain(revocations) {
        all += 1;
        match state {
            UnsavedState::Pending => pending += 1,
            UnsavedState::NotSaved => not_saved += 1,
            UnsavedState::Unknown => unknown += 1,
        }
    }
    UnsavedCounts {
        locks: SafeU64::saturating(locks),
        revocations: SafeU64::saturating(all - locks),
        count: SafeU64::saturating(all),
        pending: SafeU64::saturating(pending),
        not_saved: SafeU64::saturating(not_saved),
        unknown: SafeU64::saturating(unknown),
    }
}

impl UnsavedInput<'_> {
    /// Never fails and doesn't depend on any order. A device ID that can't be sent, and all but
    /// one entry of a repeated ID (a bug), are counted but not listed. Of a repeated ID, the one
    /// whose state promises the least is listed.
    fn view(&self) -> UnsavedView {
        let caution = |state| match state {
            UnsavedState::Pending => 0,
            UnsavedState::NotSaved => 1,
            UnsavedState::Unknown => 2,
        };
        let mut by_device: BTreeMap<DeviceId, UnsavedState> = BTreeMap::new();
        for &(id, state) in &self.revocations {
            if let Ok(id) = DeviceId::parse(id) {
                let listed = by_device.entry(id).or_insert(state);
                if caution(state) > caution(*listed) {
                    *listed = state;
                }
            }
        }
        let lock = self.lock.unsaved().map(|state| UnsavedItem {
            kind: UnsavedKind::Lock.into(),
            device_id: ShownDevice(None),
            state,
        });
        let revocations = by_device.into_iter().map(|(id, state)| UnsavedItem {
            kind: UnsavedKind::Revocation.into(),
            device_id: ShownDevice(Some(id)),
            state,
        });
        let items: Vec<_> = lock
            .into_iter()
            .chain(revocations)
            .take(UNSAVED_ITEMS_MAX)
            .collect();
        let states = self.revocations.iter().map(|(_, state)| *state);
        let counts = count_unsaved(self.lock.unsaved(), states);
        let sendable = |age: Option<Duration>| {
            age.and_then(|age| u64::try_from(age.as_millis()).ok())
                .and_then(|ms| SafeU64::new(ms).ok())
        };
        let blockers: BTreeSet<&str> = self.exit_blockers.iter().map(|b| b.as_str()).collect();
        // A33: what is left of the 30 s, only where it decides anything.
        let closing = self.exit_blockers.contains(&ExitBlocker::StoreClosing);
        let stuck_after = self
            .store_closing_for
            .filter(|_| closing)
            .map(store_close_stuck_after);
        let concerns = &self.concerns;
        UnsavedView {
            revision: UnsavedRevision(SafeU64::saturating(self.revision)),
            count: counts.count,
            saving_stopped: StoppedFlag(Some(self.saving_stopped)),
            uncertain: concerns.uncertain,
            protection_behind: concerns.protection_behind,
            missed_rejections: concerns.missed_rejections,
            store_closed: self.store_closed,
            shutdown_failed: concerns.shutdown_failed,
            details: Some(UnsavedDetails {
                counts,
                items_omitted: SafeU64(counts.total() - items.len() as u64),
                items: Bounded(items),
                running_operations: running_list(&self.running),
            }),
            observed: Some(UnsavedObserved {
                oldest_operation_ms: sendable(self.oldest_operation),
                oldest_read_ms: sendable(self.oldest_read),
                exit_blockers: Bounded(blockers.into_iter().map(Label::from_stored).collect()),
                // Rounded up, so that a close that isn't stuck yet never shows 0.
                stuck_after_ms: stuck_after.and_then(|left| {
                    let ms = left.as_micros().div_ceil(1000);
                    SafeU64::new(u64::try_from(ms).ok()?).ok()
                }),
            }),
        }
    }

    /// What to send for this lifecycle. A closed lifecycle is never sent cleaner than the rest of
    /// this state allows, in the daemon's order (see [`Lifecycle`]): with anything unsaved or
    /// uncertain, or a failed shutdown task, it is `closedUnsaved`, and so on. Every other
    /// lifecycle is sent as it is.
    fn lifecycle(&self, lifecycle: Lifecycle) -> Label<Lifecycle> {
        use Lifecycle as L;
        // From the clean end to the one that promises the least.
        const CLOSED: [Lifecycle; 4] = [
            L::Closed,
            L::ClosedProtectionBehind,
            L::ClosedSavingFailed,
            L::ClosedUnsaved,
        ];
        let Some(given) = CLOSED.iter().position(|l| *l == lifecycle) else {
            return lifecycle.into();
        };
        // The store is closed only once `store_closed` says so. Without it, the shutdown is
        // still closing, whatever the caller asked for.
        if !self.store_closed {
            return L::Closing.into();
        }
        let c = &self.concerns;
        let unsaved = self.lock.unsaved().is_some() || !self.revocations.is_empty();
        let lock_behind = self.lock.save == Some(SaveState::SavedRollbackProtectionBehind);
        let needed = if unsaved || c.uncertain || c.shutdown_failed {
            3
        } else if self.saving_stopped || c.missed_rejections.any() {
            2
        } else if c.protection_behind || lock_behind {
            1
        } else {
            0
        };
        CLOSED[given.max(needed)].into()
    }
}

wire_enum! {
    /// What the daemon knows about its admin channel (appendices A21, A30.4 and A32). Any other
    /// string is received as `Uncertain`.
    pub enum AdminChannelProblem {
        /// No known problem. **Never show this as "healthy"**: show "알려진 이상 없음".
        None = "none",
        /// Seen in two checks in a row, or the daemon couldn't check. It may go away, or last.
        Uncertain = "uncertain",
        /// Lost for good: pipe instances, or the accept loop after an `AcceptError`. Only a
        /// graceful restart brings it back. Show it at once.
        Proven = "proven",
    }
    other_strings_are Uncertain;
}

strict_struct! {
    /// `"adminChannel"` in every state reply ([`Snapshot`], [`MinimalSnapshot`],
    /// [`ShutdownView`]). The daemon fills it from its own health check and only reports: it
    /// never locks, unlocks, restarts or stops anything because of it (A21). A GUI that can't
    /// connect at all has no such report: that is "not confirmed", not any of these.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct AdminChannel {
        pub problem: AdminChannelProblem = "problem",
        /// Recommend a **graceful** restart: disconnect the network first, check what is saved,
        /// then restart. Never Task Manager. Set by the 5-minute rule, and at once after an
        /// `AcceptError` (A32).
        pub restart_advised: bool = "restartAdvised",
        /// Pipe instances lost for good. More than 0 is a proven problem whatever `problem`
        /// says: see [`AdminChannel::shown_problem`].
        pub lost_instances: SafeU64 = "lostInstances",
    }
}

impl AdminChannel {
    /// What a reply says when the daemon has no report: the problem is uncertain.
    pub const NOT_CONFIRMED: AdminChannel = AdminChannel {
        problem: AdminChannelProblem::Uncertain,
        restart_advised: false,
        lost_instances: SafeU64(0),
    };

    /// The problem to show: lost instances are always proven, whatever the label says.
    pub fn shown_problem(&self) -> AdminChannelProblem {
        if self.lost_instances.get() > 0 {
            AdminChannelProblem::Proven
        } else {
            self.problem
        }
    }
}

strict_struct! {
    /// The state of a shutdown. Build it with [`OkResult::shutdown_with_channel`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ShutdownView {
        /// Never show it on its own: see [`shutdown_meaning`](Self::shutdown_meaning).
        pub lifecycle: Label<Lifecycle> = "lifecycle",
        emergency: Emergency = "emergency",
        pub unsaved: UnsavedView = "unsaved",
        pub admin_channel: AdminChannel = "adminChannel",
    }
}

strict_struct! {
    /// The forced shutdown is **committed**: the daemon has decided to exit with code 3 and takes
    /// no new connections. It doesn't say that the process has exited, that anything was saved,
    /// or that there is an audit entry.
    ///
    /// `abandoned` and `running_operations` are from the moment of the commit. They don't say
    /// that anything was saved or certainly lost: running writes may still finish. The other
    /// four are the [`ShutdownConcerns`] that the owner confirmed, and that the daemon still had
    /// at the commit.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ShutdownForced {
        unsaved_revision: UnsavedRevision = "unsavedRevision",
        uncertain: bool = "uncertain",
        protection_behind: bool = "protectionBehind",
        missed_rejections: MissedRejections = "missedRejections",
        shutdown_failed: bool = "shutdownFailed",
        abandoned: UnsavedCounts = "abandoned",
        running_operations: RunningList = "runningOperations",
    }
}

impl ShutdownForced {
    pub fn unsaved_revision(&self) -> UnsavedRevision {
        self.unsaved_revision
    }
    /// As shown and confirmed. Not covered by the revision.
    pub fn concerns(&self) -> ShutdownConcerns {
        ShutdownConcerns {
            uncertain: self.uncertain,
            protection_behind: self.protection_behind,
            missed_rejections: self.missed_rejections,
            shutdown_failed: self.shutdown_failed,
        }
    }
    pub fn abandoned(&self) -> &UnsavedCounts {
        &self.abandoned
    }
    pub fn running_operations(&self) -> &[RunningOperations] {
        self.running_operations.as_slice()
    }

    /// What it commits, for comparing with a request.
    fn confirms(&self) -> Confirmed {
        Confirmed {
            revision: self.unsaved_revision,
            concerns: self.concerns(),
        }
    }

    /// `None` if this state can't be forced, because some of it isn't known exactly.
    fn from_view(view: &UnsavedView) -> Option<Self> {
        let details = view.details().ok()?;
        let running = details.running_operations();
        let known = running.iter().all(|r| r.count().is_some());
        (known && view.count.get() > 0 && !view.revision.is_exhausted()).then(|| ShutdownForced {
            unsaved_revision: view.revision,
            uncertain: view.uncertain,
            protection_behind: view.protection_behind,
            missed_rejections: view.missed_rejections,
            shutdown_failed: view.shutdown_failed,
            abandoned: details.counts,
            running_operations: details.running_operations.clone(),
        })
    }
}

/// What a `shutdownForce` confirms, and so what its commit must be of: the revision, and what
/// the revision doesn't cover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Confirmed {
    revision: UnsavedRevision,
    concerns: ShutdownConcerns,
}

strict_struct! {
    /// The abandoned shutdown is **committed**: the daemon has decided to exit with code 5
    /// ("result unknown") and takes no new connections. It repeats exactly what the request
    /// confirmed. It doesn't say that the process has exited, or that anything was saved.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ShutdownAbandoned {
        shown: Option<AbandonShown> = "shown",
    }
}

impl ShutdownAbandoned {
    /// As confirmed. `None`: the owner was shown that the daemon's state can't be read.
    pub fn shown(&self) -> Option<AbandonShown> {
        self.shown
    }
}

strict_struct! {
    /// The lock on the wire. Read it with [`Snapshot::lock`] or one of the other state replies,
    /// which compare it with the unsaved changes. Alone, its `persistence` isn't reliable.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Emergency {
        /// The lock in effect now. Only this says whether the bridge is locked.
        locked: bool = "locked",
        lock_epoch: LockEpoch = "lockEpoch",
        lock_number: LockNumber = "lockNumber",
        /// How far saving the lock has got; `null` if there's no lock to save.
        persistence: Option<SaveState> = "persistence",
    }
}

/// The emergency lock in a state reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LockView {
    /// **Only this says whether the bridge is locked.** No other value ever changes it.
    pub locked: bool,
    /// The lock that an unlock must name. Never show it as a number.
    pub epoch: LockEpoch,
    /// What to show. It can't be used to unlock.
    pub number: LockNumber,
    pub persistence: LockPersistence,
}

/// Whether a restart might undo the lock. It comes out only if all values of the reply fit
/// together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockPersistence {
    /// There is no lock to save.
    NotLocked,
    Known(SaveState),
    /// Show "save state unknown" with this reason, and never offer a forced shutdown. If
    /// `locked` is true, the bridge **is locked** all the same.
    Unclear(UnclearLock),
}

/// Why the lock's save state is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnclearLock {
    /// Locked, but the reply has no save state.
    NoPersistence,
    /// The reply says "saved", but has no unsaved details to compare that with. That nothing is
    /// listed as unsaved doesn't mean that it's saved.
    NoDetails,
    /// The unsaved details contradict each other.
    InconsistentDetails,
    /// The lock flag, the save state and the unsaved changes don't fit together.
    Contradiction,
}

/// What every state reply says about the lock and the unsaved changes.
#[derive(Clone, Copy)]
struct StateRef<'a> {
    lifecycle: &'a Label<Lifecycle>,
    emergency: &'a Emergency,
    unsaved: &'a UnsavedView,
}

/// The same, kept.
#[derive(Debug, Clone)]
struct StateParts {
    lifecycle: Label<Lifecycle>,
    emergency: Emergency,
    unsaved: UnsavedView,
}

impl StateParts {
    fn as_ref(&self) -> StateRef<'_> {
        StateRef {
            lifecycle: &self.lifecycle,
            emergency: &self.emergency,
            unsaved: &self.unsaved,
        }
    }
}

impl StateRef<'_> {
    fn to_parts(self) -> StateParts {
        StateParts {
            lifecycle: self.lifecycle.clone(),
            emergency: self.emergency.clone(),
            unsaved: self.unsaved.clone(),
        }
    }

    fn lock(self) -> LockView {
        LockView {
            locked: self.emergency.locked,
            epoch: self.emergency.lock_epoch,
            number: self.emergency.lock_number,
            persistence: self.lock_persistence(),
        }
    }

    fn lock_persistence(self) -> LockPersistence {
        use LockPersistence::{Known, NotLocked, Unclear};
        let said = match (self.emergency.locked, self.emergency.persistence) {
            (true, None) => return Unclear(UnclearLock::NoPersistence),
            (false, Some(_)) => return Unclear(UnclearLock::Contradiction),
            (true, Some(save)) => Known(save),
            (false, None) => NotLocked,
        };
        // What the unsaved changes must say about the lock.
        let item = match said {
            Known(save) => save.as_unsaved(),
            NotLocked | Unclear(_) => None,
        };
        match self.unsaved.details() {
            Err(NoDetails::Inconsistent) => Unclear(UnclearLock::InconsistentDetails),
            Err(NoDetails::Unknown) if item.is_some() && self.unsaved.count.get() == 0 => {
                Unclear(UnclearLock::Contradiction)
            }
            Err(NoDetails::Unknown) => match said {
                Known(SaveState::Saved | SaveState::SavedRollbackProtectionBehind) => {
                    Unclear(UnclearLock::NoDetails)
                }
                said => said,
            },
            Ok(details) => {
                // The server always lists the lock, so it's never among the omitted ones.
                let is_lock = |i: &&UnsavedItem| i.kind() == Some(UnsavedKind::Lock);
                let listed = details.items().iter().find(is_lock);
                let counted = details.counts.locks() == u64::from(item.is_some());
                if listed.map(UnsavedItem::state) == item && counted {
                    said
                } else {
                    Unclear(UnclearLock::Contradiction)
                }
            }
        }
    }

    /// The daemon's `ending`, in its order, for what this version can read. Wherever a value
    /// that decides between two ends can't be read, the result is `Unclear`.
    fn shutdown_meaning(self) -> ShutdownMeaning {
        use ShutdownMeaning as M;
        let Some(lifecycle) = self.lifecycle.known() else {
            return M::Unclear;
        };
        let view = self.unsaved;
        // Without details, or if anything contradicts them, nobody knows what is unsaved.
        let lock = self.lock_persistence();
        let unclear_lock = matches!(lock, LockPersistence::Unclear(_));
        let unclear = view.details().is_err() || unclear_lock;
        let unsaved = view.count.get() > 0;
        // A closed lifecycle needs a closed store and nothing that still blocks the exit. Any
        // blocker counts, also one that this version doesn't know (`None`).
        let closed_for_real = view.store_closed
            && view
                .observed()
                .is_some_and(|o| o.exit_blockers().next().is_none());
        // On disk, but a restored backup might not be noticed (appendix 4 of the storage
        // design). The daemon also counts a lock like this as behind.
        let lock_behind = lock == LockPersistence::Known(SaveState::SavedRollbackProtectionBehind);
        let behind = view.protection_behind || lock_behind;
        // Nothing may hide anything unsaved or uncertain.
        let lost = unsaved || view.uncertain || view.shutdown_failed;
        let missed = view.missed_rejections.any();
        // Only `NotReported` is believed to be "no" (appendix A27).
        let saving = view.saving_stopped();
        let failure = match saving {
            SavingStopped::NotReported if missed => SavingFailure::AuditEntriesOnly,
            _ => SavingFailure::RecordsMayBeMissing,
        };
        match lifecycle {
            // The shutdown task only runs once a shutdown has begun.
            Lifecycle::Running if view.shutdown_failed || view.store_closed => M::Unclear,
            Lifecycle::Running => M::Running,
            Lifecycle::Draining | Lifecycle::BlockedUnsaved | Lifecycle::Closing
                if view.shutdown_failed =>
            {
                M::ShutdownFailed
            }
            Lifecycle::Draining | Lifecycle::Closing => M::InProgress,
            Lifecycle::BlockedUnsaved if unsaved => M::InProgress,
            Lifecycle::BlockedUnsaved => M::Unclear,
            // Forcing needs something unsaved, but a save that was running may have ended since.
            Lifecycle::Forced => M::Forced,
            // It never claims that anything was saved, whatever else the state says.
            Lifecycle::Abandoned => M::Abandoned,
            _ if unclear => M::Unclear,
            // From here on, the four closed ones. None of them holds unless the store is closed
            // and nothing blocks the exit.
            _ if !closed_for_real => M::Unclear,
            _ if lost => M::ClosedUnsaved,
            Lifecycle::ClosedUnsaved => M::ClosedUnsaved,
            Lifecycle::ClosedSavingFailed => M::ClosedSavingFailed(failure),
            _ if saving == SavingStopped::Stopped || missed => M::ClosedSavingFailed(failure),
            // It decides between 7 and the rest, and can't be read.
            _ if saving == SavingStopped::Unknown => M::Unclear,
            Lifecycle::ClosedProtectionBehind => M::ClosedProtectionBehind,
            Lifecycle::Closed if behind => M::ClosedProtectionBehind,
            Lifecycle::Closed => M::ClosedClean,
        }
    }

    /// Whether a warning could still be confirmed in this state. Once the store has closed,
    /// nothing can be forced, even while the lifecycle is still `closing`.
    fn can_be_confirmed(self) -> bool {
        let unclear = matches!(self.lock_persistence(), LockPersistence::Unclear(_));
        can_be_forced(self.lifecycle, self.unsaved) && !unclear
    }

    /// Everything that the revision covers is the same, and so is everything that a warning
    /// shows although the revision doesn't cover it ([`ShutdownConcerns`]), and whether the
    /// store has closed. Times, exit blockers and whether a saved lock is also protected don't
    /// count.
    fn same_covered(self, other: StateRef<'_>) -> bool {
        let lock = |e: &Emergency| (e.locked, e.lock_epoch, e.lock_number);
        let (a, b) = (self.unsaved, other.unsaved);
        lock(self.emergency) == lock(other.emergency)
            && (a.revision, a.count, a.saving_stopped) == (b.revision, b.count, b.saving_stopped)
            && (a.concerns(), a.store_closed) == (b.concerns(), b.store_closed)
            && a.details == b.details
    }

    /// Every warning that fits one of them also fits the other.
    fn same_for_warnings(self, other: StateRef<'_>) -> bool {
        self.can_be_confirmed() == other.can_be_confirmed() && self.same_covered(other)
    }
}

/// The same two methods for every reply with a state.
macro_rules! state_replies {
    ($($name:ident),+) => {
        $(
            impl $name {
                fn state(&self) -> StateRef<'_> {
                    StateRef {
                        lifecycle: &self.lifecycle,
                        emergency: &self.emergency,
                        unsaved: &self.unsaved,
                    }
                }

                /// The lock. This compares it with the unsaved changes. If they contradict each
                /// other, its save state is unknown, but the lock flag never changes.
                pub fn lock(&self) -> LockView {
                    self.state().lock()
                }

                /// What the lifecycle means. Never show a lifecycle on its own.
                pub fn shutdown_meaning(&self) -> ShutdownMeaning {
                    self.state().shutdown_meaning()
                }
            }
        )+
    };
}

state_replies!(Snapshot, MinimalSnapshot, ShutdownView);

strict_struct! {
    /// Request data of a pairing, shown to the owner. `sas` is present only in `pending`.
    /// The name and platform are exactly what will be approved, so unlike in [`Device`] they
    /// must be valid: nothing that can't be shown can be approved.
    #[derive(Clone, PartialEq, Eq)]
    pub struct PairingRequestView {
        pub pairing_id: PairingId = "pairingId",
        pub device_name: DisplayName = "deviceName",
        pub platform: Platform = "platform",
        pub device_spki_fingerprint: Fingerprint = "deviceSpkiFingerprint",
        pub sas: Option<Sas> = "sas",
    }
}

strict_struct! {
    /// `request` is present in `awaitingReveal` and `pending` and `null` in every other phase;
    /// `request.sas` is present in `pending` and `null` in every other phase.
    #[derive(Clone, PartialEq, Eq)]
    pub struct PairingView {
        pub session_id: SessionId = "sessionId",
        pub phase: PairingPhase = "phase",
        pub remaining_ms: SafeU64 = "remainingMs",
        pub request: Option<PairingRequestView> = "request",
    }
    check = PairingView::check;
}

impl PairingView {
    fn check(&self) -> Result<(), &'static str> {
        let wants_request = matches!(
            self.phase,
            PairingPhase::AwaitingReveal | PairingPhase::Pending
        );
        if wants_request != self.request.is_some() {
            return Err("request does not match phase");
        }
        let has_sas = self.request.as_ref().is_some_and(|r| r.sas.is_some());
        if has_sas != (self.phase == PairingPhase::Pending) {
            return Err("sas does not match phase");
        }
        Ok(())
    }

    /// `None` if it can't be shown exactly as it is. Only data that belongs to the phase is
    /// used.
    fn from_input(input: &PairingInput<'_>) -> Option<Self> {
        let request = match (input.phase, &input.request) {
            (PairingPhase::AwaitingReveal | PairingPhase::Pending, Some(r)) => {
                Some(PairingRequestView {
                    pairing_id: PairingId::parse(r.pairing_id).ok()?,
                    device_name: DisplayName::new(r.device_name).ok()?,
                    platform: Platform::from_name(r.platform)?,
                    device_spki_fingerprint: Fingerprint::new(r.device_spki_fingerprint).ok()?,
                    sas: match (input.phase, r.sas) {
                        (PairingPhase::Pending, Some(sas)) => Some(Sas::new(sas).ok()?),
                        _ => None,
                    },
                })
            }
            _ => None,
        };
        let view = PairingView {
            session_id: input.session_id,
            phase: input.phase,
            remaining_ms: SafeU64::saturating(input.remaining_ms),
            request,
        };
        view.check().is_ok().then_some(view)
    }
}

strict_struct! {
    /// The state the owner's screen is built from. It contains nothing from the device rows or
    /// the audit log. The `null` values only mean "can't be shown"; they don't change any
    /// other field. The two counts are read separately and can be out of step.
    #[derive(Clone, PartialEq, Eq)]
    pub struct Snapshot {
        /// Never show it on its own: see [`shutdown_meaning`](Self::shutdown_meaning).
        pub lifecycle: Label<Lifecycle> = "lifecycle",
        pub mode: Mode = "mode",
        pub server_name: Option<DisplayName> = "serverName",
        /// `null` while the network hasn't started.
        pub service_addr: Option<ServiceAddr> = "serviceAddr",
        pub server_key_fingerprint: Option<Fingerprint> = "serverKeyFingerprint",
        /// The server certificate (SEC-KEY-02). `null` while the network hasn't started.
        pub server_cert: Option<ServerCertStatus> = "serverCert",
        pub first_run: bool = "firstRun",
        emergency: Emergency = "emergency",
        pub pairing: Option<PairingView> = "pairing",
        /// Devices in the registry, including those a [`DevicesPage`] has to leave out.
        pub device_count: u32 = "deviceCount",
        /// **Different devices** with a connection, not connections. It can be more than
        /// `device_count` for a moment.
        pub connected_device_count: u32 = "connectedDeviceCount",
        pub devices_revision: SafeU64 = "devicesRevision",
        pub unsaved: UnsavedView = "unsaved",
        pub admin_channel: AdminChannel = "adminChannel",
    }
}

strict_struct! {
    /// Sent instead of [`Snapshot`] when that can't be built. Every field always can, with the
    /// same unsaved details: no value of these types fails to encode. The rest
    /// is **unknown**: this doesn't mean "no pairing" or "no devices". Hide pairing approval
    /// and show a warning, but keep the lock state and the Lock button.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct MinimalSnapshot {
        /// Never show it on its own: see [`shutdown_meaning`](Self::shutdown_meaning).
        pub lifecycle: Label<Lifecycle> = "lifecycle",
        emergency: Emergency = "emergency",
        pub unsaved: UnsavedView = "unsaved",
        pub admin_channel: AdminChannel = "adminChannel",
    }
}

/// Plain values for [`OkResult::snapshot`]. Everything about the lock is in `unsaved`.
///
/// # `seq` and the state (design section 3, appendices A17 and A25)
/// **Assign the reply's `seq` in the same critical section in which these values are read**,
/// under the same mutex as every change to the lock, the revocations and their saves. Not
/// before taking the mutex, and not after releasing it. Otherwise an older state can get a
/// higher `seq` than a newer one, and a client takes it for the newer one: an old "unlocked"
/// could replace a newer lock, or an old warning could look current. The same holds for
/// [`OkResult::shutdown`] and for [`ForceState`] (which carries its `seq` for that reason).
/// Pass exactly that `seq` to `transport::ServerSession::reply`.
///
/// Types can't check this. S4 must test it: several sessions read the state at the same time
/// as locks, unlocks and saves change it, on several threads. For every pair of replies, the
/// one with the higher `seq` must show a state that is at least as new (its unsaved revision
/// and lock epoch are never older), and no two replies have the same `seq`.
pub struct SnapshotInput<'a> {
    pub lifecycle: Lifecycle,
    pub mode: Mode,
    pub server_name: &'a str,
    pub service_addr: Option<SocketAddr>,
    pub server_key_fingerprint: &'a str,
    pub server_cert: Option<ServerCertStatus>,
    pub first_run: bool,
    pub pairing: Option<PairingInput<'a>>,
    pub device_count: usize,
    pub connected_device_count: usize,
    pub devices_revision: u64,
    pub unsaved: UnsavedInput<'a>,
}

pub struct PairingInput<'a> {
    pub session_id: SessionId,
    pub phase: PairingPhase,
    pub remaining_ms: u64,
    pub request: Option<PairingRequestInput<'a>>,
}

pub struct PairingRequestInput<'a> {
    pub pairing_id: &'a str,
    pub device_name: &'a str,
    pub platform: &'a str,
    pub device_spki_fingerprint: &'a str,
    /// Only used in `pending`.
    pub sas: Option<&'a str>,
}

impl Snapshot {
    pub fn minimal(&self) -> MinimalSnapshot {
        MinimalSnapshot {
            lifecycle: self.lifecycle.clone(),
            emergency: self.emergency.clone(),
            unsaved: self.unsaved.clone(),
            admin_channel: self.admin_channel,
        }
    }
}

impl OkResult {
    /// Never fails. A server name or fingerprint that can't be shown becomes `null`. If the
    /// pairing can't be shown exactly, or the mode can't be sent, this returns the
    /// [`MinimalSnapshot`]: "no pairing" would be wrong, and so would an approval screen that
    /// shows something else.
    ///
    /// Its `adminChannel` is [`AdminChannel::NOT_CONFIRMED`]. A daemon sends
    /// [`OkResult::snapshot_with_channel`] with its own report instead.
    pub fn snapshot(input: &SnapshotInput<'_>) -> Self {
        Self::snapshot_with_channel(input, AdminChannel::NOT_CONFIRMED)
    }

    /// [`OkResult::snapshot`] with the daemon's report on its admin channel.
    pub fn snapshot_with_channel(input: &SnapshotInput<'_>, admin_channel: AdminChannel) -> Self {
        let unsaved = input.unsaved.view();
        let emergency = input.unsaved.lock.emergency();
        let lifecycle = input.unsaved.lifecycle(input.lifecycle);
        let pairing = input.pairing.as_ref().map(PairingView::from_input);
        let (Some(pairing), true) = (
            pairing.map_or(Some(None), |view| view.map(Some)),
            input.mode.is_sendable(),
        ) else {
            return OkResult::SnapshotMinimal(MinimalSnapshot {
                lifecycle,
                emergency,
                unsaved,
                admin_channel,
            });
        };
        OkResult::Snapshot(Snapshot {
            lifecycle,
            mode: input.mode,
            server_name: DisplayName::new(input.server_name).ok(),
            service_addr: input.service_addr.map(ServiceAddr::new),
            server_key_fingerprint: Fingerprint::new(input.server_key_fingerprint).ok(),
            server_cert: input.server_cert,
            first_run: input.first_run,
            emergency,
            pairing,
            device_count: count(input.device_count),
            connected_device_count: count(input.connected_device_count),
            devices_revision: SafeU64::saturating(input.devices_revision),
            unsaved,
            admin_channel,
        })
    }

    /// The reply to `shutdown`. Never fails. Its `adminChannel` is
    /// [`AdminChannel::NOT_CONFIRMED`]; a daemon uses [`OkResult::shutdown_with_channel`].
    pub fn shutdown(lifecycle: Lifecycle, input: &UnsavedInput<'_>) -> Self {
        Self::shutdown_with_channel(lifecycle, input, AdminChannel::NOT_CONFIRMED)
    }

    /// [`OkResult::shutdown`] with the daemon's report on its admin channel.
    pub fn shutdown_with_channel(
        lifecycle: Lifecycle,
        input: &UnsavedInput<'_>,
        admin_channel: AdminChannel,
    ) -> Self {
        OkResult::Shutdown(ShutdownView {
            lifecycle: input.lifecycle(lifecycle),
            emergency: input.lock.emergency(),
            unsaved: input.view(),
            admin_channel,
        })
    }

    /// The state in this reply, if it is one that says what is unsaved.
    fn state(&self) -> Option<StateRef<'_>> {
        match self {
            OkResult::Snapshot(s) => Some(s.state()),
            OkResult::SnapshotMinimal(s) => Some(s.state()),
            OkResult::Shutdown(s) => Some(s.state()),
            OkResult::Accepted(_)
            | OkResult::Devices(_)
            | OkResult::Audit(_)
            | OkResult::OperationRunning(_)
            | OkResult::OperationUnknown(_)
            | OkResult::OperationDone(_)
            | OkResult::PairingQr(_)
            | OkResult::PairingCancelled(_)
            | OkResult::PairingRejected(_)
            | OkResult::LockApplied(_)
            | OkResult::RevokeApplied(_)
            | OkResult::ShutdownForced(_)
            | OkResult::ShutdownAbandoned(_)
            | OkResult::Profiles(_)
            | OkResult::SshKeys(_)
            | OkResult::HostKeys(_)
            | OkResult::ApprovalKeys(_)
            | OkResult::Rooms(_)
            | OkResult::Network(_)
            | OkResult::ConfigSaved(_)
            | OkResult::ExecProfiles(_)
            | OkResult::ExecProfileReview(_)
            | OkResult::PcActivity(_)
            | OkResult::Retention(_)
            | OkResult::ServerKeys(_)
            | OkResult::AiSettings(_)
            | OkResult::AiRootReview(_)
            | OkResult::AiRootRefused(_)
            | OkResult::ExecModelReview(_)
            | OkResult::AiModelCatalog(_)
            | OkResult::AiParticipants(_)
            | OkResult::AiProjects(_)
            | OkResult::McpStatus(_)
            | OkResult::McpDetected(_)
            | OkResult::McpPreview(_)
            | OkResult::McpManual(_)
            | OkResult::McpRefused(_)
            | OkResult::McpReview(_)
            | OkResult::ScheduleList(_)
            | OkResult::ScheduleRefused(_)
            | OkResult::BrowserSiteList(_)
            | OkResult::DesktopVm(_) => None,
        }
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Revoked {
        /// Only for display. `null` if it can't be sent; the device is still revoked.
        pub at: UnixTime = "at",
        /// A revocation that was loaded from disk counts as `saved`.
        pub save: SaveState = "save",
    }
}

strict_enum! {
    /// Whether a device is revoked. This is the only field that says so.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Revocation {
        /// Not revoked. The certificate may have expired, though.
        NotRevoked(Empty) = "notRevoked",
        /// Cut off now. `save` says whether a restart could undo it.
        Revoked(Revoked) = "revoked",
    }
}

strict_struct! {
    /// Other records with the same ID that aren't shown. There should be none, because the
    /// daemon refuses to start with duplicates. This is only an extra safeguard. If there are
    /// any, warn the owner, and don't say that a revocation covers all of them. They are already
    /// part of [`DevicesPage::omitted`], so don't add them to it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct HiddenRecords {
        /// Exact.
        pub count: SafeU64 = "count",
        /// At least one isn't revoked, **even if the shown record is**.
        pub any_active: bool = "anyActive",
        /// At least one is revoked, but that is pending, not saved or unknown.
        pub any_unsaved: bool = "anyUnsaved",
    }
}

strict_struct! {
    /// When a device was last seen connected.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct LastSeenAt {
        /// Like every time here: only for display, `null` if it can't be sent.
        pub at: UnixTime = "at",
    }
}

strict_enum! {
    /// When a device was last seen connected (J1): the daemon notes every device with a live
    /// connection at most every 30 s, and saves the times at most every 5 minutes, so the time
    /// can be up to that much older after a restart. `notRecorded` is not "never connected": the
    /// time is only kept since this was added.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum LastSeen {
        NotRecorded(Empty) = "notRecorded",
        At(LastSeenAt) = "at",
    }
}

strict_struct! {
    /// Times aren't compared with each other: after a clock change, a device can have expired
    /// or been revoked before it was registered. Nothing is changed to fit.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Device {
        pub device_id: DeviceId = "deviceId",
        /// `null` if the stored name breaks the current rules. Show "표시할 수 없는 이름" and
        /// the ID. The device can still be revoked.
        pub name: Option<DisplayName> = "name",
        pub platform: Label<Platform> = "platform",
        /// `null` if the stored serial isn't valid.
        pub serial: Option<SerialHex> = "serial",
        /// The SPKI fingerprint of the device's key (design admin-gui.md section 3.3). `null`
        /// if the daemon has no record of it, or the stored value isn't valid. Show "알 수 없음"
        /// then; never leave it out. The device can still be revoked by its ID.
        pub device_spki_fingerprint: Option<Fingerprint> = "deviceSpkiFingerprint",
        pub registered_at: UnixTime = "registeredAt",
        /// `null` doesn't mean that it never expires.
        pub expires_at: UnixTime = "expiresAt",
        pub revocation: Revocation = "revocation",
        /// Strictly increasing (sorted by wire text, no duplicates).
        pub permissions: Bounded<Label<Permission>, MAX_PERMISSIONS> = "permissions",
        /// Stored permissions that aren't in the list: they break the rules for labels, or
        /// there are more than 16. Known permissions are never left out. Show them as unknown.
        pub permissions_omitted: u32 = "permissionsOmitted",
        /// Live connections with this ID. With hidden records, it is the largest number that
        /// any record with this ID has, so it is only 0 if all of them are.
        pub connection_count: u32 = "connectionCount",
        /// There may be more connections: nobody knows whether several records count the same
        /// ones, or the number is too large to send. Show "at least".
        pub connection_count_is_minimum: bool = "connectionCountIsMinimum",
        pub hidden: HiddenRecords = "hidden",
        /// Of the shown record.
        pub last_seen: LastSeen = "lastSeen",
    }
    check = Device::check;
}

/// Plain values of one device record, for [`DevicesPage::build`]. Times are unix seconds.
pub struct DeviceInput<'a> {
    pub device_id: &'a str,
    pub name: &'a str,
    pub platform: &'a str,
    pub serial: &'a str,
    /// `None` if the registry doesn't keep it. A value that isn't a valid fingerprint is sent as
    /// `null` too.
    pub device_spki_fingerprint: Option<&'a str>,
    pub registered_at: i64,
    pub expires_at: i64,
    /// `Some` if it's revoked, whatever the time.
    pub revoked: Option<RevokedInput>,
    /// In any order.
    pub permissions: Vec<&'a str>,
    pub connection_count: usize,
    /// When it was last seen connected, unix seconds; `None`: not recorded.
    pub last_seen: Option<i64>,
}

#[derive(Debug, Clone, Copy)]
pub struct RevokedInput {
    pub at: i64,
    pub save: SaveState,
}

impl Device {
    fn check(&self) -> Result<(), &'static str> {
        if !self
            .permissions
            .as_slice()
            .windows(2)
            .all(|w| w[0].wire() < w[1].wire())
        {
            return Err("permissions not sorted and unique");
        }
        Ok(())
    }

    /// Doesn't depend on any time or save state.
    pub fn is_revoked(&self) -> bool {
        matches!(self.revocation, Revocation::Revoked(_))
    }

    /// Only the ID can stop a device from being sent, and the caller has already checked it.
    fn from_input(device_id: DeviceId, group: &DeviceGroup<'_>) -> Self {
        let DeviceGroup {
            shown: input,
            hidden,
            connections,
        } = group;
        let stored: BTreeSet<&str> = input.permissions.iter().copied().collect();
        let mut permissions: Vec<Label<Permission>> =
            stored.iter().copied().filter_map(Label::parse).collect();
        // Known permissions first, so that the limit can't cut one off.
        permissions.sort_by_key(|p| p.known().is_none());
        permissions.truncate(MAX_PERMISSIONS);
        permissions.sort_by(|a, b| a.wire().cmp(b.wire()));
        Device {
            device_id,
            name: DisplayName::new(input.name).ok(),
            platform: Label::from_stored(input.platform),
            serial: SerialHex::new(input.serial).ok(),
            device_spki_fingerprint: input
                .device_spki_fingerprint
                .and_then(|f| Fingerprint::new(f).ok()),
            registered_at: UnixTime::from_seconds(input.registered_at),
            expires_at: UnixTime::from_seconds(input.expires_at),
            revocation: match input.revoked {
                None => Revocation::NotRevoked(Empty {}),
                Some(revoked) => Revocation::Revoked(Revoked {
                    at: UnixTime::from_seconds(revoked.at),
                    save: revoked.save,
                }),
            },
            permissions_omitted: count(stored.len() - permissions.len()),
            permissions: Bounded(permissions),
            connection_count: count(*connections),
            connection_count_is_minimum: u32::try_from(*connections).is_err()
                || (hidden.count.get() > 0 && *connections > 0),
            hidden: *hidden,
            last_seen: match input.last_seen {
                None => LastSeen::NotRecorded(Empty {}),
                Some(at) => LastSeen::At(LastSeenAt {
                    at: UnixTime::from_seconds(at),
                }),
            },
        }
    }
}

// `Device::from_input` relies on this.
const _: () = assert!(Permission::ALL.len() <= MAX_PERMISSIONS);

/// All records with one ID.
struct DeviceGroup<'a> {
    shown: DeviceInput<'a>,
    hidden: HiddenRecords,
    /// The most that any of them has, shown or hidden.
    connections: usize,
}

impl<'a> DeviceGroup<'a> {
    /// `records` isn't empty.
    fn new(records: Vec<DeviceInput<'a>>) -> Self {
        // Every record, so that it doesn't matter which one is shown. The shown one is taken
        // out again below.
        let is_active = |r: &DeviceInput<'_>| r.revoked.is_none();
        let is_unsaved = |r: &DeviceInput<'_>| match r.revoked.map(|v| v.save) {
            Some(SaveState::Pending | SaveState::NotSaved | SaveState::Unknown) => true,
            Some(SaveState::Saved | SaveState::SavedRollbackProtectionBehind) | None => false,
        };
        let count_of =
            |is: &dyn Fn(&DeviceInput<'_>) -> bool| records.iter().filter(|r| is(r)).count();
        let (active, unsaved) = (count_of(&is_active), count_of(&is_unsaved));
        let hidden = records.len() - 1;
        let connections = records.iter().map(|r| r.connection_count).max();
        let shown = choose_duplicate(records);
        DeviceGroup {
            hidden: HiddenRecords {
                // Each record takes memory, so this can't get near 2^53.
                count: SafeU64::saturating(hidden as u64),
                any_active: active > usize::from(is_active(&shown)),
                any_unsaved: unsaved > usize::from(is_unsaved(&shown)),
            },
            connections: connections.unwrap_or(0),
            shown,
        }
    }
}

/// How little a revocation's save state promises: higher is more cautious. (`unknown` says that
/// nothing is known, so it is the most cautious. `notSaved` is a definite failure; `pending`
/// is not there yet; the two saved states are the least cautious.)
fn save_caution(save: SaveState) -> u8 {
    match save {
        SaveState::Saved => 0,
        SaveState::SavedRollbackProtectionBehind => 1,
        SaveState::Pending => 2,
        SaveState::NotSaved => 3,
        SaveState::Unknown => 4,
    }
}

/// The rest of a record in one fixed order, so that two records are only equal if they hold the
/// same data.
type RecordRest<'a> = (
    i64,
    i64,
    &'a str,
    &'a str,
    &'a str,
    Option<&'a str>,
    Vec<&'a str>,
    usize,
    Option<i64>,
);

fn record_rest<'a>(r: &DeviceInput<'a>) -> RecordRest<'a> {
    (
        r.registered_at,
        r.expires_at,
        r.name,
        r.platform,
        r.serial,
        r.device_spki_fingerprint,
        sorted_permissions(r),
        r.connection_count,
        r.last_seen,
    )
}

fn sorted_permissions<'a>(r: &DeviceInput<'a>) -> Vec<&'a str> {
    let mut permissions = r.permissions.clone();
    permissions.sort_unstable();
    permissions.dedup();
    permissions
}

/// Picks the one record to show out of several with the same device ID. Whatever the input
/// order, the same record comes out (equal records are interchangeable). `records` is not
/// empty. See [`DevicesPage::build`] for the rules.
fn choose_duplicate(records: Vec<DeviceInput<'_>>) -> DeviceInput<'_> {
    let revoked = |r: &DeviceInput<'_>| r.revoked.map(|v| (v.save, v.at));
    let chosen = if records.iter().any(|r| r.revoked.is_some()) {
        records
            .into_iter()
            .filter(|r| r.revoked.is_some())
            .min_by_key(|r| {
                let (save, at) = revoked(r).expect("filtered");
                (std::cmp::Reverse(save_caution(save)), at, record_rest(r))
            })
    } else {
        records.into_iter().min_by_key(|r| {
            (
                std::cmp::Reverse(sorted_permissions(r).len()),
                record_rest(r),
            )
        })
    };
    chosen.expect("a group has at least one record")
}

strict_struct! {
    /// A page of devices sorted by ID. Restart paging if `devices_revision` changes.
    ///
    /// # Paging
    /// Pages and cursors only use devices that can be sent. Only a device whose ID isn't a
    /// [`DeviceId`] is left out, and it has no place in the ID order: it takes up no space in a
    /// page and no cursor ever points to it. So a page is only empty at the end, and the
    /// cursor is always the last item. Each page moves past at least one device, every
    /// sendable device appears exactly once, and paging ends. On the client,
    /// [`check_follows`](Self::check_follows) proves that a page moves forward.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DevicesPage {
        pub devices_revision: SafeU64 = "devicesRevision",
        pub items: Bounded<Device, DEVICES_PAGE_MAX> = "items",
        /// **Records** in the whole list that aren't shown: those whose ID can't be sent (they
        /// can't be revoked by ID), and every hidden duplicate. Each one is counted once. Every
        /// page has the same number, so don't add them up, and don't add [`Device::hidden`] to
        /// it. Warn if it isn't 0.
        pub omitted: u32 = "omitted",
        /// Pass as `after` to get the next page; `null` on the last page. If present it is the
        /// ID of the last item.
        pub next_after: Option<DeviceId> = "nextAfter",
    }
    check = DevicesPage::check;
}

impl DevicesPage {
    fn check(&self) -> Result<(), &'static str> {
        let items = self.items.as_slice();
        if !items.windows(2).all(|w| w[0].device_id < w[1].device_id) {
            return Err("devices not sorted by id");
        }
        if let Some(next) = self.next_after
            && items.last().map(|d| d.device_id) != Some(next)
        {
            return Err("nextAfter is not the last item");
        }
        Ok(())
    }

    /// Builds one page. Never fails. Pass **all** records, in any order. The result doesn't
    /// depend on that order.
    ///
    /// If several records have the same ID (a bug), exactly one whole record is shown and
    /// every other one counts as omitted. [`Device::hidden`] describes those. Only the
    /// connection count looks at all of them. Nothing else is combined from different records:
    /// * If any is revoked, a revoked one is shown, so a revoked device is never shown as
    ///   active. If several are revoked, the shown one is the one with the most cautious
    ///   save state, so the page never claims a save that the records don't all agree on.
    ///   From least to most cautious: `saved`, `savedRollbackProtectionBehind`, `pending`,
    ///   `notSaved`, `unknown`. (`unknown` promises the least, so it wins.) Ties are
    ///   settled by the rest of the record, in a fixed order.
    /// * If none is revoked, the one with the most distinct permissions is shown (the owner
    ///   sees the widest access), and ties are settled by the rest of the record.
    pub fn build<'a>(
        devices_revision: u64,
        records: impl IntoIterator<Item = DeviceInput<'a>>,
        after: Option<DeviceId>,
        limit: PageLimit<DEVICES_PAGE_MAX>,
    ) -> Self {
        let mut omitted = 0;
        let mut groups: BTreeMap<DeviceId, Vec<DeviceInput<'a>>> = BTreeMap::new();
        for record in records {
            match DeviceId::parse(record.device_id) {
                Ok(id) => groups.entry(id).or_default().push(record),
                Err(_) => omitted += 1,
            }
        }
        let mut sendable = BTreeMap::new();
        for (id, group) in groups {
            omitted += group.len() - 1;
            sendable.insert(id, DeviceGroup::new(group));
        }
        let start = after.map_or(Bound::Unbounded, Bound::Excluded);
        let mut rest = sendable.range((start, Bound::Unbounded));
        let items: Vec<Device> = rest
            .by_ref()
            .take(limit.get())
            .map(|(id, group)| Device::from_input(*id, group))
            .collect();
        let more = rest.next().is_some();
        DevicesPage {
            devices_revision: SafeU64::saturating(devices_revision),
            omitted: count(omitted),
            next_after: items.last().map(|d| d.device_id).filter(|_| more),
            items: Bounded(items),
        }
    }

    /// For clients: checks that this page answers a `devicesList` with this `after`. If not,
    /// stop paging and show an error, because it could go on forever.
    pub fn check_follows(&self, after: Option<DeviceId>) -> Result<(), ProtoError> {
        // The items are sorted, and the cursor is the last one.
        match (self.items.as_slice().first(), after) {
            (Some(first), Some(after)) if first.device_id <= after => {
                Err(ProtoError::Invalid("DevicesPage"))
            }
            _ => Ok(()),
        }
    }
}

strict_enum! {
    /// Which device an audit entry is about. "None" and "can't be shown" are different things.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum AuditDevice {
        /// The event isn't about a device.
        None(Empty) = "none",
        Device(DeviceRef) = "device",
        /// It's about a device whose stored ID can't be sent. Show "unknown device".
        Unrecognized(Empty) = "unrecognized",
    }
}

impl AuditDevice {
    /// Never fails.
    pub fn from_stored(id: Option<&str>) -> Self {
        match id.map(DeviceId::parse) {
            None => AuditDevice::None(Empty {}),
            Some(Ok(device_id)) => AuditDevice::Device(DeviceRef { device_id }),
            Some(Err(_)) => AuditDevice::Unrecognized(Empty {}),
        }
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AuditEntry {
        /// The only thing that gives the order. Times can go backwards.
        pub seq: SafeU64 = "seq",
        pub at: UnixTime = "at",
        pub event: Label<AuditEvent> = "event",
        pub device: AuditDevice = "device",
    }
}

strict_struct! {
    /// Newest entries first (strictly decreasing `seq`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AuditPage {
        pub entries: Bounded<AuditEntry, AUDIT_PAGE_MAX> = "entries",
        /// Entries that were read but can't be sent. Warn if it isn't 0.
        pub omitted: u32 = "omitted",
    }
    check = AuditPage::check;
}

/// Plain values of one audit entry, for [`AuditPage::build`].
pub struct AuditInput<'a> {
    pub seq: u64,
    /// Unix seconds.
    pub at: i64,
    /// Map the daemon's events with a `match` on every variant, not by name.
    pub event: Label<AuditEvent>,
    pub device_id: Option<&'a str>,
}

impl AuditPage {
    fn check(&self) -> Result<(), &'static str> {
        if !self
            .entries
            .as_slice()
            .windows(2)
            .all(|w| w[0].seq > w[1].seq)
        {
            return Err("audit not newest first");
        }
        Ok(())
    }

    /// Never fails. Pass the newest `limit` entries, in any order; the result doesn't depend on
    /// the order. An entry is only left out, and counted, if its `seq` is above 2^53-1 or is
    /// shared with another entry. Of entries with the same `seq` nobody can say which is
    /// right, so **none** of them is sent and every one of them is counted. Such an entry
    /// never takes the place of one that can be sent. (A twin that the caller already cut off
    /// with its own limit can't be seen here.)
    pub fn build<'a>(
        entries: impl IntoIterator<Item = AuditInput<'a>>,
        limit: PageLimit<AUDIT_PAGE_MAX>,
    ) -> Self {
        let mut omitted = 0;
        // The entry, and how many have this `seq`.
        let mut by_seq: BTreeMap<SafeU64, (AuditInput<'a>, usize)> = BTreeMap::new();
        for entry in entries {
            match SafeU64::new(entry.seq) {
                Ok(seq) => {
                    by_seq
                        .entry(seq)
                        .and_modify(|(_, copies)| *copies += 1)
                        .or_insert((entry, 1));
                }
                Err(_) => omitted += 1,
            }
        }
        let mut sendable = BTreeMap::new();
        for (seq, (entry, copies)) in by_seq {
            if copies == 1 {
                sendable.insert(seq, entry);
            } else {
                omitted += copies;
            }
        }
        let newest = sendable.into_iter().rev().take(limit.get());
        AuditPage {
            entries: Bounded(
                newest
                    .map(|(seq, entry)| AuditEntry {
                        seq,
                        at: UnixTime::from_seconds(entry.at),
                        event: entry.event,
                        device: AuditDevice::from_stored(entry.device_id),
                    })
                    .collect(),
            ),
            omitted: count(omitted),
        }
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NotSaved {
        pub reason: NotSavedReason = "reason",
    }
}

strict_enum! {
    /// Final answer of saving a revocation.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum SaveResult {
        /// Written and rollback protection updated.
        Saved(Empty) = "saved",
        /// Blocked now, but not saved; a restart may undo it.
        NotSaved(NotSaved) = "notSaved",
        /// Blocked now; it can not be told whether it was saved.
        Unknown(Empty) = "unknown",
        /// Saved, but rollback protection is behind.
        SavedRollbackProtectionBehind(Empty) = "savedRollbackProtectionBehind",
    }
}

strict_enum! {
    /// Final answer of saving a lock. Same as [`SaveResult`] plus `superseded`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum LockSaveResult {
        Saved(Empty) = "saved",
        /// This lock took effect, but a later, valid unlock has already lifted it. **Don't show
        /// it as locked, and don't show this as saved.** It doesn't say what the current state
        /// is either (a newer lock may exist): read a new `snapshot`.
        Superseded(Empty) = "superseded",
        NotSaved(NotSaved) = "notSaved",
        Unknown(Empty) = "unknown",
        SavedRollbackProtectionBehind(Empty) = "savedRollbackProtectionBehind",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LockSave {
        pub lock_epoch: LockEpoch = "lockEpoch",
        pub lock_number: LockNumber = "lockNumber",
        pub result: LockSaveResult = "result",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RevokeSave {
        pub device_id: DeviceId = "deviceId",
        pub save: SaveResult = "save",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NotRegistered {
        pub retry: RetryHint = "retry",
    }
}

strict_struct! {
    /// The registration couldn't be handed over and is cut off now. `persistence` says how
    /// saving its revocation ended. Whether revoking it again can help is in
    /// [`OperationDone::store_error`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NotWithdrawn {
        pub device_id: DeviceId = "deviceId",
        pub persistence: NotWithdrawnSave = "persistence",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unlocked {
        pub save: UnlockSave = "save",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PairingStartFailed {
        pub code: PairingStartFailure = "code",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ApprovalStopped {
        pub code: ApprovalStop = "code",
    }
}

strict_enum! {
    /// How a finished operation ended. **Each variant belongs to one command**, which `fits`
    /// checks. There is no failure that several commands share. An unlock, a lock or a
    /// revocation that was accepted has no failure codes at all: its results are below. Only
    /// `internal` can be the outcome of any of them.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Outcome {
        /// A lock (and the epoch it made) finished saving, or did not.
        LockSave(LockSave) = "lockSave",
        /// The device was revoked now and the save finished (see `save`).
        Revoked(RevokeSave) = "revoked",
        /// The device was already revoked. If that revocation is still being saved, the
        /// operation stays `operationRunning` until the save ends. A device that was already
        /// revoked when it was loaded from disk is `saved`.
        AlreadyRevoked(RevokeSave) = "alreadyRevoked",
        /// Unlocked, and the unlock is on disk (see `save`).
        Unlocked(Unlocked) = "unlocked",
        /// Unlock failed; the lock is still on disk.
        StillLocked(Empty) = "stillLocked",
        /// Unlock failed and the disk state is uncertain; locked now, a restart may clear it.
        StillLockedRestartUncertain(Empty) = "stillLockedRestartUncertain",
        /// This unlock was **accepted**, and then lifted nothing because a newer lock took its
        /// place. (An epoch that was already wrong when the request arrived is never accepted: it
        /// is the immediate error [`ErrorCode::LockEpochMismatch`].) It doesn't say what the
        /// current lock state is, nor "still locked" or "unlocked": read a new `snapshot`.
        UnlockSuperseded(Empty) = "unlockSuperseded",
        /// A pairing session was opened. The result carries no token.
        PairingStarted(SessionRef) = "pairingStarted",
        /// Approved and registered; the phone still has to collect its certificate. Not "connected".
        RegisteredAwaitingCollection(DeviceRef) = "registeredAwaitingCollection",
        /// The registration write failed and left no trace on disk, so nothing is registered.
        /// The approval did run: this isn't "nothing happened".
        NotRegistered(NotRegistered) = "notRegistered",
        /// The pairing ended; any registration was revoked and that revocation was stored.
        EndedAndWithdrawn(Empty) = "endedAndWithdrawn",
        /// Cut off now, but its revocation may be unsaved. Nobody holds the certificate. Only
        /// suggest revoking it again if [`StoreErrorKind`] allows that.
        NotWithdrawn(NotWithdrawn) = "notWithdrawn",
        /// The approval ended before its registration write was started. See [`ApprovalStop`].
        ApprovalStopped(ApprovalStopped) = "approvalStopped",
        /// No new session is open. See [`PairingStartFailure`].
        PairingStartFailed(PairingStartFailed) = "pairingStartFailed",
        /// The operation ended, but it isn't known what it did or whether anything was saved.
        /// Never `notRegistered`, or any other failure. Check the state.
        Internal(Empty) = "internal",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct OperationDone {
        pub operation_id: OperationId = "operationId",
        /// What happened, and what is on disk.
        pub outcome: Outcome = "outcome",
        /// Whether trying again could help. A separate fact.
        pub store_error: StoreErrorKind = "storeError",
    }
    check = OperationDone::check;
}

impl OperationDone {
    /// For the server, before it sends one.
    pub(crate) fn is_valid(&self) -> bool {
        self.check().is_ok()
    }

    /// A permanent error must never come with a hint to try again.
    fn check(&self) -> Result<(), &'static str> {
        let hint = matches!(
            &self.outcome,
            Outcome::NotRegistered(n) if n.retry == RetryHint::CheckSnapshot
        );
        if hint && self.store_error == StoreErrorKind::Permanent {
            return Err("retry hint after a permanent error");
        }
        Ok(())
    }
}

strict_struct! {
    /// The QR payload, with its token.
    #[derive(Debug, PartialEq, Eq)]
    pub struct PairingQr {
        pub session_id: SessionId = "sessionId",
        pub payload: QrPayloadSecret = "payload",
    }
}

// ------------------------------------------------------------------------------------------
// SSH/DB room configuration: replies (S5-1)
// ------------------------------------------------------------------------------------------

strict_struct! {
    /// One registered profile, as it is now. `digest` is what approval challenges bind.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ProfileView {
        pub profile_id: ProfileId = "profileId",
        pub kind: ProfileKind = "kind",
        pub env_label: EnvLabel = "envLabel",
        pub user: RemoteUser = "user",
        pub host: RemoteHost = "host",
        pub port: u16 = "port",
        pub database: Option<DbName> = "database",
        pub dialect: Option<DbDialect> = "dialect",
        pub auth_method: AuthMethod = "authMethod",
        pub key_id: Option<SshKeyId> = "keyId",
        pub read_only: bool = "readOnly",
        pub tunnel: Option<TunnelSpec> = "tunnel",
        pub logs: Bounded<LogPath, PROFILE_LOGS_MAX> = "logs",
        /// SHA-256 of the registered DER trust anchor, if there is one.
        pub tls_anchor_sha256: Option<Sha256Hex> = "tlsAnchorSha256",
        pub tls_server_name: Option<RemoteHost> = "tlsServerName",
        /// PostgreSQL profiles: their channel binding; `null` for every other profile.
        pub channel_binding: Option<DbChannelBinding> = "channelBinding",
        /// A disabled profile can't be used, and can't be enabled again.
        pub enabled: bool = "enabled",
        pub digest: Sha256Hex = "digest",
    }
}

strict_struct! {
    /// Sorted by profile ID.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ProfilesPage {
        pub items: Bounded<ProfileView, PROFILES_PAGE_MAX> = "items",
        /// Profiles of this page that can't be shown (a value breaks the rules here).
        pub omitted: u32 = "omitted",
        /// `null` on the last page.
        pub next_after: Option<ProfileId> = "nextAfter",
    }
}

strict_struct! {
    /// An imported SSH key: metadata only. The key itself never leaves the daemon.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SshKeyView {
        pub key_id: SshKeyId = "keyId",
        pub name: DisplayName = "name",
        pub algorithm: AlgorithmName = "algorithm",
        pub fingerprint: SshFingerprint = "fingerprint",
        pub cipher: AlgorithmName = "cipher",
        pub imported_at: UnixTime = "importedAt",
        /// An enabled profile uses it (directly or for its tunnel).
        pub in_use: bool = "inUse",
        /// What replacing it touches (L4): the enabled profiles that name it (the first
        /// [`KEY_PROFILES_MAX`] by ID)...
        pub profiles: Bounded<ProfileId, KEY_PROFILES_MAX> = "profiles",
        /// ...and how many more there are...
        pub profiles_omitted: u32 = "profilesOmitted",
        /// ...and the remote sessions (open or opening) of profiles that name it, which end.
        pub active_sessions: u32 = "activeSessions",
    }
}

/// Profile IDs listed with one SSH key.
pub const KEY_PROFILES_MAX: usize = 16;

strict_struct! {
    /// Replace the encrypted file of an imported key under the same ID (L4: a new key, or the
    /// same key with a new passphrase). The same checks as an import. Every session of a profile
    /// that names the key ends, and approvals of the old key are never taken for the new one.
    /// Refused during the emergency lock (a new key loosens).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SshKeyReplace {
        pub key_id: SshKeyId = "keyId",
        pub path: PcPath = "path",
    }
}

// ------------------------------------------------------------------------------------------
// The PC's activity view, ending the CLIs, retention (J2, J3, J4, B5, H4)
// ------------------------------------------------------------------------------------------

/// Refused connections in one `pcActivity` reply (the daemon keeps as many).
pub const CONNECTION_FAILURES_MAX: usize = 64;
/// AI rooms in one `pcActivity` reply.
pub const AI_ACTIVITY_MAX: usize = 256;
/// What the owner types to end every AI CLI process (`cliSessionsEndAll`). The GUI and the CLI
/// check it; the daemon does not need it.
pub const CLI_END_ALL_WORD: &str = "모두 종료";
/// What the owner types to clear an AI room's history on the PC (`historyClear`), checked by
/// the GUI and the CLI.
pub const HISTORY_CLEAR_WORD: &str = "기록 삭제";
/// The shortest and longest retention period, in days (as `bridge_storage::retention`).
pub const RETENTION_DAYS_MIN: u32 = 1;
pub const RETENTION_DAYS_MAX: u32 = 3650;

wire_enum! {
    /// Why a connection to the service port was refused before it was a device's (J2).
    pub enum ConnectionFailureReason {
        /// The TLS handshake failed: no client certificate, one the Device CA did not issue.
        Tls = "tls",
        TlsTimeout = "tlsTimeout",
        Revoked = "revoked",
        Expired = "expired",
        /// The certificate names no registered device (or not its registered serial).
        UnknownDevice = "unknownDevice",
    }
}

strict_struct! {
    /// The newest refusal of a reason and source, and how many came in a row (merged within a
    /// minute). Never a certificate, a name or anything the peer sent.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ConnectionFailureView {
        pub at: UnixTime = "at",
        pub reason: ConnectionFailureReason = "reason",
        /// The source address (any IP address, in its canonical form).
        pub source: LanAddress = "source",
        pub count: SafeU64 = "count",
    }
}

strict_struct! {
    /// Refusals per reason since the Bridge started.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ConnectionFailureTotals {
        pub tls: SafeU64 = "tls",
        pub tls_timeout: SafeU64 = "tlsTimeout",
        pub revoked: SafeU64 = "revoked",
        pub expired: SafeU64 = "expired",
        pub unknown_device: SafeU64 = "unknownDevice",
    }
}

wire_enum! {
    /// The phase of an AI room (design `ai-cli-rooms.md` §4.1).
    pub enum AiRoomPhase {
        Validating = "validating",
        Starting = "starting",
        AwaitingReady = "awaitingReady",
        Active = "active",
        Ended = "ended",
        Interrupted = "interrupted",
        Failed = "failed",
    }
}

impl AiRoomPhase {
    /// A process exists or is being started.
    pub fn is_running(self) -> bool {
        matches!(
            self,
            AiRoomPhase::Validating
                | AiRoomPhase::Starting
                | AiRoomPhase::AwaitingReady
                | AiRoomPhase::Active
        )
    }
}

strict_struct! {
    /// One AI room as the PC sees it (J3, B5): no process ID, no message, no output, no prompt.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AiRoomActivity {
        pub room_id: RoomId = "roomId",
        pub name: DisplayName = "name",
        pub profile_id: ExecProfileId = "profileId",
        /// `null`: the profile is gone, or its name can't be shown.
        pub profile_name: Option<DisplayName> = "profileName",
        pub creator_device_id: DeviceId = "creatorDeviceId",
        pub phase: AiRoomPhase = "phase",
        /// When the room entered `phase` (display only). `null` if not known.
        pub since: UnixTime = "since",
        /// Approval requests of the CLI that wait for an answer.
        pub pending_approvals: u32 = "pendingApprovals",
        /// The device that holds the room's control now, if any.
        pub lease_holder: Option<DeviceId> = "leaseHolder",
    }
}

strict_struct! {
    /// The answer to `pcActivity` (J2, J3, B5). From memory; nothing is written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct PcActivity {
        /// Newest first.
        pub failures: Bounded<ConnectionFailureView, CONNECTION_FAILURES_MAX> = "failures",
        pub failure_totals: ConnectionFailureTotals = "failureTotals",
        /// `false`: this Bridge runs no AI rooms (`aiRooms` is empty).
        pub ai_enabled: bool = "aiEnabled",
        /// Sorted by room ID.
        pub ai_rooms: Bounded<AiRoomActivity, AI_ACTIVITY_MAX> = "aiRooms",
        /// Rooms that can't be shown (a value breaks the rules here), or that did not fit.
        pub ai_omitted: u32 = "aiOmitted",
    }
}

strict_struct! {
    /// `cliSessionsEnded`: every AI CLI process that ran was ended (J4).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CliSessionsEnded {
        pub count: u32 = "count",
    }
}

strict_struct! {
    /// How long the PC keeps things (H4). `null`: the built-in limit (the history's size budget,
    /// the audit log's row limit); nothing is deleted by age then.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct RetentionSpec {
        /// AI room conversation history, in days.
        pub history_days: Option<u32> = "historyDays",
        /// Audit entries, in days.
        pub audit_days: Option<u32> = "auditDays",
    }
    check = RetentionSpec::check;
}

impl RetentionSpec {
    fn check(&self) -> Result<(), &'static str> {
        let ok = |d: Option<u32>| {
            d.is_none_or(|d| (RETENTION_DAYS_MIN..=RETENTION_DAYS_MAX).contains(&d))
        };
        if !ok(self.history_days) || !ok(self.audit_days) {
            return Err("retention period out of range");
        }
        Ok(())
    }
}

/// The idle times the owner may choose for the desktop VM, in minutes (or `null`: never).
pub const DESKTOP_IDLE_OFF_CHOICES: [u32; 4] = [15, 30, 60, 120];
/// The idle time until the owner sets one.
pub const DESKTOP_IDLE_OFF_DEFAULT: u32 = 60;

strict_struct! {
    /// The agent desktop VM's setting (design `agent-desktop-vm.md` §7).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct DesktopVmSpec {
        /// Minutes without use before the Bridge shuts the VM down: one of
        /// [`DESKTOP_IDLE_OFF_CHOICES`]. `null`: never.
        pub idle_off_minutes: Option<u32> = "idleOffMinutes",
    }
    check = DesktopVmSpec::check;
}

impl DesktopVmSpec {
    fn check(&self) -> Result<(), &'static str> {
        if self
            .idle_off_minutes
            .is_some_and(|m| !DESKTOP_IDLE_OFF_CHOICES.contains(&m))
        {
            return Err("desktop VM idle time not offered");
        }
        Ok(())
    }
}

// ------------------------------------------------------------------------------------------
// Sensitive columns and the encrypted backup (L8, L5)
// ------------------------------------------------------------------------------------------

/// What the owner types to restore a backup (`backupRestore`), after seeing what the file
/// holds and its SHA-256. Checked by the GUI and the CLI.
pub const BACKUP_RESTORE_WORD: &str = "백업 복원";
/// Most sensitive column patterns of one profile (as `bridge_rooms::sensitive::MAX_PATTERNS`).
pub const SENSITIVE_PATTERNS_MAX: usize = 64;
/// Profiles and keys in one backup summary (as `bridge_storage::backup::MAX_PROFILES` and
/// `MAX_SSH_KEYS`).
pub const BACKUP_PROFILES_MAX: usize = 256;
pub const BACKUP_KEYS_MAX: usize = 64;
/// Shortest and longest passphrase of a backup (as `bridge_storage::backup`).
pub const BACKUP_PASSPHRASE_MIN_CHARS: usize = 12;
pub const BACKUP_PASSPHRASE_MAX_BYTES: usize = 1024;

/// One sensitive column pattern: 1 to 64 bytes of lowercase ASCII letters, digits, `_`, `$`,
/// `#` and `*`, not only `*` and no `**` (as `bridge_rooms::sensitive::check_pattern`). The
/// daemon makes the list canonical (sorted, no repeats) and checks it again.
fn is_sensitive_pattern(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b.iter().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'$' | b'#' | b'*')
        })
        && b.iter().any(|c| *c != b'*')
        && !s.contains("**")
}

validated_string!(
    /// A sensitive column name pattern (see [`ProfileSensitiveSet`]).
    SensitivePattern,
    is_sensitive_pattern
);
validated_string!(
    /// When a backup was made (RFC 3339 text), for display.
    BackupStamp,
    is_timestamp_text
);

/// The passphrase of a backup. Wiped on drop, hidden from `Debug`, never echoed back, never
/// stored by the daemon. At least [`BACKUP_PASSPHRASE_MIN_CHARS`] characters, at most
/// [`BACKUP_PASSPHRASE_MAX_BYTES`] bytes, no control character.
#[derive(Clone)]
pub struct BackupPassphrase(Zeroizing<String>);

impl BackupPassphrase {
    pub fn new(text: &str) -> Result<Self, ProtoError> {
        if is_backup_passphrase(text) {
            Ok(Self(Zeroizing::new(text.to_owned())))
        } else {
            Err(ProtoError::Invalid("BackupPassphrase"))
        }
    }

    /// The text. Do not log it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

fn is_backup_passphrase(s: &str) -> bool {
    s.chars().count() >= BACKUP_PASSPHRASE_MIN_CHARS
        && s.len() <= BACKUP_PASSPHRASE_MAX_BYTES
        && !s.chars().any(char::is_control)
}

impl PartialEq for BackupPassphrase {
    fn eq(&self, other: &Self) -> bool {
        let (a, b) = (self.0.as_bytes(), other.0.as_bytes());
        a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
    }
}

impl Eq for BackupPassphrase {}

impl fmt::Debug for BackupPassphrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackupPassphrase(<redacted>)")
    }
}

impl<'de> Deserialize<'de> for BackupPassphrase {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = BackupPassphrase;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a passphrase")
            }
            fn visit_str<E: de::Error>(self, s: &str) -> Result<BackupPassphrase, E> {
                BackupPassphrase::new(s).map_err(|_| E::custom("invalid passphrase"))
            }
        }
        d.deserialize_str(V)
    }
}

impl Serialize for BackupPassphrase {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

strict_struct! {
    /// Replace the sensitive column patterns of an enabled DB profile (L8): the Bridge masks
    /// the values of matching columns before a result leaves it. An empty list removes them.
    /// Adding patterns is allowed during the emergency lock (`configLocked` only if one that
    /// was there is dropped). Changes the profile's digest: pending approvals are void and its
    /// sessions end.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ProfileSensitiveSet {
        pub profile_id: ProfileId = "profileId",
        pub patterns: Bounded<SensitivePattern, SENSITIVE_PATTERNS_MAX> = "patterns",
    }
}

strict_struct! {
    /// `backupCreate` and `backupInspect`: a file on this PC and its passphrase. A new backup's
    /// file must not exist yet (`alreadyExists`) and gets owner-only permissions. The
    /// passphrase is never sent back, logged or kept.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BackupFileRef {
        pub path: PcPath = "path",
        pub passphrase: BackupPassphrase = "passphrase",
    }
}

strict_struct! {
    /// Restore from a backup file. `sha256Confirm` is the SHA-256 of the file as `backupInspect`
    /// showed it: the daemon restores only if the file still has it (`fingerprintMismatch`).
    /// The GUI and the CLI ask for [`BACKUP_RESTORE_WORD`] first. Refused during the emergency
    /// lock (it adds profiles and keys).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BackupRestore {
        pub path: PcPath = "path",
        pub passphrase: BackupPassphrase = "passphrase",
        pub sha256_confirm: Sha256Hex = "sha256Confirm",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BackupProfileView {
        pub profile_id: ProfileId = "profileId",
        pub kind: ProfileKind = "kind",
        pub env_label: EnvLabel = "envLabel",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BackupKeyView {
        pub key_id: SshKeyId = "keyId",
        pub name: DisplayName = "name",
        pub fingerprint: SshFingerprint = "fingerprint",
    }
}

strict_struct! {
    /// What a backup file holds, without any secret (the keys stay encrypted), and the file's
    /// SHA-256. The answer to `backupInspect` and `backupCreate`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BackupSummaryView {
        pub created_at: BackupStamp = "createdAt",
        pub profiles: Bounded<BackupProfileView, BACKUP_PROFILES_MAX> = "profiles",
        pub ssh_keys: Bounded<BackupKeyView, BACKUP_KEYS_MAX> = "sshKeys",
        pub sha256: Sha256Hex = "sha256",
    }
}

strict_struct! {
    /// What a restore did: profiles and keys added, and how many were already here unchanged.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct BackupRestoredView {
        pub profiles: u32 = "profiles",
        pub ssh_keys: u32 = "sshKeys",
        pub skipped: u32 = "skipped",
    }
}

// ------------------------------------------------------------------------------------------
// The server key and the Device CA (SEC-KEY-*, PROTOCOL.md §1.4)
// ------------------------------------------------------------------------------------------

/// What the owner types to switch to the announced server key (`serverKeyActivate`). Phones
/// that did not confirm the announcement must be paired again. Checked by the GUI and the CLI.
pub const SERVER_KEY_ACTIVATE_WORD: &str = "서버 키 교체";
/// What the owner types for the CA-lost procedure (`deviceCaReset`): every phone is revoked
/// and must be paired again. Checked by the GUI and the CLI.
pub const DEVICE_CA_RESET_WORD: &str = "모든 기기 다시 페어링";
/// The admin status warns this close to the server certificate's notAfter (as
/// `bridge_security::identity::SERVER_CERT_WARN_DAYS`).
pub const SERVER_CERT_WARN_DAYS: u32 = 60;

strict_struct! {
    /// The server certificate in the status (`snapshot`). The daemon decides `renewDue`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ServerCertStatus {
        pub not_after: UnixTime = "notAfter",
        /// Whole days left, 0 once it has expired.
        pub days_left: u32 = "daysLeft",
        /// Fewer than [`SERVER_CERT_WARN_DAYS`] days left: renew it (`serverCertRenew`).
        pub renew_due: bool = "renewDue",
        /// A next server key is announced and waits for `serverKeyActivate`.
        pub key_change_pending: bool = "keyChangePending",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ServerKeyRef {
        pub fingerprint: Fingerprint = "fingerprint",
    }
}

strict_struct! {
    /// The announced next server key (SEC-KEY-04).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NextServerKeyView {
        pub fingerprint: Fingerprint = "fingerprint",
        pub prepared_at: UnixTime = "preparedAt",
        /// Phones keep the next pin until then.
        pub until: UnixTime = "until",
        /// `serverKeyActivate` is refused after this (`notPending`): announce a new one.
        pub activate_by: UnixTime = "activateBy",
        /// Active devices that confirmed the announcement. Only they keep working after the
        /// switch; the others must be paired again.
        pub acked_devices: u32 = "ackedDevices",
        pub active_devices: u32 = "activeDevices",
    }
}

strict_struct! {
    /// The answer to `serverKeysGet`, from memory.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ServerKeysView {
        pub fingerprint: Fingerprint = "fingerprint",
        pub cert: ServerCertStatus = "cert",
        pub next: Option<NextServerKeyView> = "next",
    }
}

strict_struct! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ServerCertRenewed {
        pub not_after: UnixTime = "notAfter",
    }
}

strict_struct! {
    /// `deviceCaReplaced`: a new Device CA and server key are in use; every device was revoked
    /// and every connection ended.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DeviceCaReplaced {
        pub revoked: u32 = "revoked",
        /// The new pin (a new QR is needed for every phone).
        pub fingerprint: Fingerprint = "fingerprint",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SshKeysPage {
        pub items: Bounded<SshKeyView, SSH_KEYS_MAX> = "items",
        pub omitted: u32 = "omitted",
    }
}

strict_struct! {
    /// A host key of `host:port`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct HostKeyView {
        pub host: RemoteHost = "host",
        pub port: u16 = "port",
        pub algorithm: AlgorithmName = "algorithm",
        pub fingerprint: SshFingerprint = "fingerprint",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct HostKeysPage {
        pub trusted: Bounded<HostKeyView, TRUSTED_HOST_KEYS_MAX> = "trusted",
        /// Seen by a connection and waiting for the owner. Nothing connects with them.
        pub pending: Bounded<HostKeyView, PENDING_HOST_KEYS_MAX> = "pending",
        pub omitted: u32 = "omitted",
    }
}

strict_struct! {
    /// An approval key of a device. The six-digit code is never in here: the owner types the one
    /// that the phone shows.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ApprovalKeyView {
        pub device_id: DeviceId = "deviceId",
        pub key_fingerprint: Fingerprint = "keyFingerprint",
        pub status: ApprovalKeyStatus = "status",
        pub enrolled_at: UnixTime = "enrolledAt",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ApprovalKeysPage {
        pub items: Bounded<ApprovalKeyView, APPROVAL_KEYS_MAX> = "items",
        pub omitted: u32 = "omitted",
    }
}

strict_struct! {
    /// A room as the PC lists it. `name` is what the phone typed (the name rule of §9).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RoomView {
        pub room_id: RoomId = "roomId",
        pub name: DisplayName = "name",
        pub kind: ProfileKind = "kind",
        pub profile_id: ProfileId = "profileId",
        pub creator_device_id: DeviceId = "creatorDeviceId",
        /// A remote session is open or opening.
        pub session: bool = "session",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct RoomsPage {
        pub items: Bounded<RoomView, ROOMS_MAX> = "items",
        pub omitted: u32 = "omitted",
    }
}

// ------------------------------------------------------------------------------------------
// Execution profiles: replies (S5a)
// ------------------------------------------------------------------------------------------

strict_struct! {
    /// An interpreter entry file: canonical path and the start of its SHA-256.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecEntryFileView {
        pub path: ExecPath = "path",
        pub sha256_prefix: HashPrefix = "sha256Prefix",
    }
}

strict_struct! {
    /// One execution profile as it is now. `envSet` values are not secret and are shown;
    /// `envPass` has names only. Show [`ExecAccess::label`] for `access`, and [`EXEC_SHELL_LABEL`]
    /// with a `shell` profile.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecProfileView {
        pub profile_id: ExecProfileId = "profileId",
        pub name: DisplayName = "name",
        pub class: ExecClass = "class",
        pub requested_path: ExecPath = "requestedPath",
        /// The file that is run.
        pub canonical_path: ExecPath = "canonicalPath",
        pub file_sha256_prefix: HashPrefix = "fileSha256Prefix",
        pub file_size: SafeU64 = "fileSize",
        pub state: ExecState = "state",
        /// Not empty exactly when `state` is `needsReapproval`.
        pub reapproval_reasons: Bounded<ReapprovalCode, EXEC_REASONS_MAX> = "reapprovalReasons",
        /// AI-D3 "부분 확인": an interpreter with entry files. What they load is not checked.
        pub partial_check: bool = "partialCheck",
        pub entry_files: Bounded<ExecEntryFileView, EXEC_ENTRY_FILES_MAX> = "entryFiles",
        pub args: Bounded<ExecArg, EXEC_ARGS_MAX> = "args",
        pub resume_args: Option<Bounded<ExecArg, EXEC_ARGS_MAX>> = "resumeArgs",
        /// Canonical, in the order a phone names them by index. May be empty (a group-chat
        /// profile has no folders).
        pub cwd_choices: Bounded<ExecPath, EXEC_CWD_MAX> = "cwdChoices",
        /// The labels of `cwdChoices` by index (`""`: none), never more than folders. What the
        /// phone shows instead of "폴더 N".
        pub cwd_labels: Bounded<ExecCwdLabel, EXEC_CWD_MAX> = "cwdLabels",
        pub env_set: Bounded<ExecEnvVar, EXEC_ENV_MAX> = "envSet",
        pub env_pass: Bounded<EnvName, EXEC_ENV_MAX> = "envPass",
        pub access: ExecAccess = "access",
        pub approval: ExecApproval = "approval",
        pub readiness: ExecReadiness = "readiness",
        pub pty_default: ExecPty = "ptyDefault",
        /// What approval challenges bind.
        pub digest: Sha256Hex = "digest",
    }
    check = ExecProfileView::check;
}

impl ExecProfileView {
    fn check(&self) -> Result<(), &'static str> {
        let needs = self.state == ExecState::NeedsReapproval;
        if needs == self.reapproval_reasons.as_slice().is_empty() {
            return Err("reasons only with needsReapproval");
        }
        if self.cwd_labels.as_slice().len() > self.cwd_choices.as_slice().len() {
            return Err("more folder labels than folders");
        }
        Ok(())
    }
}

strict_struct! {
    /// Sorted by profile ID.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecProfilesPage {
        pub items: Bounded<ExecProfileView, EXEC_PROFILES_PAGE_MAX> = "items",
        /// Profiles of this page that can't be shown, or that did not load at the start.
        pub omitted: u32 = "omitted",
        /// `null` on the last page.
        pub next_after: Option<ExecProfileId> = "nextAfter",
    }
}

strict_struct! {
    /// **Nothing was changed.** What the change would do, as the daemon measured it now, and the
    /// word that the owner must type. Send the same command again with
    /// `confirm: {"word": <typed>, "review": <this review>}`; the daemon applies it only if it
    /// gets this same review again.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ExecProfileReview {
        pub action: ExecReviewAction = "action",
        /// `null` exactly for `create`.
        pub profile_id: Option<ExecProfileId> = "profileId",
        pub name: DisplayName = "name",
        pub class: ExecClass = "class",
        pub partial_check: bool = "partialCheck",
        pub requested_path: ExecPath = "requestedPath",
        pub canonical_path: ExecPath = "canonicalPath",
        /// Measured now, in full.
        pub file_sha256: Sha256Hex = "fileSha256",
        pub file_size: SafeU64 = "fileSize",
        /// The approved values before the change; `null` exactly for `create`.
        pub old_canonical_path: Option<ExecPath> = "oldCanonicalPath",
        pub old_file_sha256: Option<Sha256Hex> = "oldFileSha256",
        /// Canonical, as they would be stored.
        pub cwd_choices: Bounded<ExecPath, EXEC_CWD_MAX> = "cwdChoices",
        pub entry_files: Bounded<ExecEntryFileView, EXEC_ENTRY_FILES_MAX> = "entryFiles",
        /// The values below are what would be stored (the review digest binds all of them): the
        /// owner confirms what is shown. `envSet` values are shown, `envPass` has names only.
        pub args: Bounded<ExecArg, EXEC_ARGS_MAX> = "args",
        pub resume_args: Option<Bounded<ExecArg, EXEC_ARGS_MAX>> = "resumeArgs",
        pub env_set: Bounded<ExecEnvVar, EXEC_ENV_MAX> = "envSet",
        pub env_pass: Bounded<EnvName, EXEC_ENV_MAX> = "envPass",
        pub approval: ExecApproval = "approval",
        pub readiness: ExecReadiness = "readiness",
        pub pty_default: ExecPty = "ptyDefault",
        /// Some of the values above did not fit this answer and are left out (empty). The owner
        /// can't see everything then and should not confirm.
        pub truncated: bool = "truncated",
        /// Every item to show (empty for a new profile).
        pub loosenings: Bounded<ExecLooseningCode, EXEC_LOOSENINGS_MAX> = "loosenings",
        /// Why the profile needs the PC now (empty unless it does).
        pub reapproval_reasons: Bounded<ReapprovalCode, EXEC_REASONS_MAX> = "reapprovalReasons",
        /// [`EXEC_SHELL_WORD`] or [`EXEC_REAPPROVE_WORD`].
        pub word: ConfirmText = "word",
        pub review: Sha256Hex = "review",
    }
    check = ExecProfileReview::check;
}

impl ExecProfileReview {
    fn check(&self) -> Result<(), &'static str> {
        let create = self.action == ExecReviewAction::Create;
        if create != self.profile_id.is_none()
            || create != self.old_canonical_path.is_none()
            || create != self.old_file_sha256.is_none()
        {
            return Err("old values exactly when not create");
        }
        if ![EXEC_SHELL_WORD, EXEC_REAPPROVE_WORD].contains(&self.word.as_str()) {
            return Err("unknown word");
        }
        Ok(())
    }
}

// ------------------------------------------------------------------------------------------
// Network settings and device permissions (owner decision 2026-12-03)
// ------------------------------------------------------------------------------------------

/// Most addresses of this PC offered for same-network access.
pub const LAN_CANDIDATES_MAX: usize = 16;

fn is_lan_address(s: &str) -> bool {
    s.len() <= 45
        && s.parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.to_string() == s)
}

validated_string!(
    /// An IP address of this PC in its canonical text form (no brackets, port or zone). The
    /// daemon decides which ones may be used; this only checks the form.
    LanAddress,
    is_lan_address
);

strict_struct! {
    /// The network settings that the PC owner saves (`networkSet`) and that `networkGet` shows.
    /// They take effect when the Bridge starts the next time.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NetworkSpec {
        /// `null`: the built-in name. Goes into the pairing QR code.
        pub server_name: Option<DisplayName> = "serverName",
        /// Phones on the same home network may connect. Off by default.
        pub lan_access: bool = "lanAccess",
        /// The address of this PC that is bound and goes into the QR code. Required when
        /// `lanAccess` is on; kept when it is off.
        pub lan_address: Option<LanAddress> = "lanAddress",
        pub service_port: u16 = "servicePort",
        pub pairing_port: u16 = "pairingPort",
        /// Internet access (owner decision 2026-12-08). Off by default. On: the Bridge listens on
        /// every address of this PC and accepts public source addresses; pairing still needs
        /// the owner's approval on the PC and every connection still needs mTLS. Port
        /// forwarding on the router is the owner's own action.
        pub external_access: bool = "externalAccess",
        /// The host name or public address that phones use from the internet; it goes into the
        /// QR code while `externalAccess` is on. Required then; kept when it is off.
        pub external_host: Option<RemoteHost> = "externalHost",
    }
}

strict_enum! {
    /// What the running Bridge does now (it reads the settings only when it starts).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum NetworkRunning {
        /// The settings are not used (addresses given on the command line).
        NotUsed(Empty) = "notUsed",
        /// This PC only.
        LoopbackOnly(Empty) = "loopbackOnly",
        /// Phones on the same network can connect to this address.
        Lan(LanAddress) = "lan",
        /// Same-network access is on, but this address isn't the PC's any more (for example
        /// the router gave it another one): this PC only, until another is picked.
        AddressMissing(LanAddress) = "addressMissing",
        /// Internet access is on: the Bridge listens on every address of this PC, and phones
        /// reach it with this host (in the QR code).
        External(RemoteHost) = "external",
        /// The saved settings break a rule of this build: this PC only, with the defaults.
        Refused(Empty) = "refused",
        /// The service port could not be opened with the saved settings (held by another
        /// program, kept by Windows, or the address not ready): this PC only (127.0.0.1), with
        /// the default ports, so that other settings can be saved and the Bridge restarted.
        BindFailed(Empty) = "bindFailed",
    }
}

strict_struct! {
    /// The answer to `networkGet`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NetworkView {
        pub saved: NetworkSpec = "saved",
        /// This PC's private addresses now (read when asked), to pick from.
        pub candidates: Bounded<LanAddress, LAN_CANDIDATES_MAX> = "candidates",
        pub running: NetworkRunning = "running",
        /// The ports that are in use now.
        pub service_port: u16 = "servicePort",
        pub pairing_port: u16 = "pairingPort",
        /// The saved settings differ from what runs: they take effect after a restart.
        pub restart_needed: bool = "restartNeeded",
    }
}

wire_enum! {
    /// A permission that the PC owner may give a paired device. Off by default.
    pub enum GrantablePermission {
        RoomCreate = "room.create",
        /// Answer the agent browser's saved-login requests (step 5).
        BrowserCredential = "browser.credential",
    }
}

strict_struct! {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DevicePermissionSet {
        pub device_id: DeviceId = "deviceId",
        pub permission: GrantablePermission = "permission",
        pub granted: bool = "granted",
    }
}

strict_enum! {
    /// What a configuration change did. Each belongs to one command.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum ConfigDone {
        ProfileCreated(ProfileRef) = "profileCreated",
        ProfileUpdated(ProfileRef) = "profileUpdated",
        ProfileDisabled(ProfileRef) = "profileDisabled",
        SshKeyImported(SshKeyView) = "sshKeyImported",
        SshKeyRemoved(SshKeyRef) = "sshKeyRemoved",
        HostKeyApproved(HostKeyView) = "hostKeyApproved",
        HostKeyForgotten(EndpointRef) = "hostKeyForgotten",
        ApprovalKeyApproved(ApprovalKeyRef) = "approvalKeyApproved",
        ApprovalKeyRevoked(ApprovalKeyRef) = "approvalKeyRevoked",
        RoomRemoved(RoomRef) = "roomRemoved",
        /// The network settings as saved. They take effect at the next start.
        NetworkSaved(NetworkSpec) = "networkSaved",
        /// The permission as it is now.
        DevicePermissionSet(DevicePermissionSet) = "devicePermissionSet",
        ExecProfileCreated(ExecProfileRef) = "execProfileCreated",
        ExecProfileUpdated(ExecProfileRef) = "execProfileUpdated",
        /// Approved again, with the files as measured for the review.
        ExecProfileReapproved(ExecProfileRef) = "execProfileReapproved",
        ExecProfileDisabled(ExecProfileRef) = "execProfileDisabled",
        /// The folder labels as sent are in effect (digest and state as before).
        ExecProfileCwdLabelsSaved(ExecProfileRef) = "execProfileCwdLabelsSaved",
        /// The key's new file is in effect, with its new metadata.
        SshKeyReplaced(SshKeyView) = "sshKeyReplaced",
        /// The processes that ran are ended (their audit entry is on disk).
        CliSessionsEnded(CliSessionsEnded) = "cliSessionsEnded",
        /// The retention periods as saved. They apply from the next hourly pass.
        RetentionSaved(RetentionSpec) = "retentionSaved",
        /// The room's history is deleted.
        HistoryCleared(RoomRef) = "historyCleared",
        /// The renewed certificate is in use (its audit entry is on disk).
        ServerCertRenewed(ServerCertRenewed) = "serverCertRenewed",
        /// The next key is on disk and announced to phones from their next connection.
        ServerKeyPrepared(NextServerKeyView) = "serverKeyPrepared",
        ServerKeyCancelled(ServerKeyRef) = "serverKeyCancelled",
        /// The new key is in use and on disk (the new pin).
        ServerKeyActivated(ServerKeyRef) = "serverKeyActivated",
        DeviceCaReplaced(DeviceCaReplaced) = "deviceCaReplaced",
        /// The sensitive column patterns are in effect.
        ProfileSensitiveSaved(ProfileRef) = "profileSensitiveSaved",
        /// The new backup file is written (its audit entry is on disk).
        BackupCreated(BackupSummaryView) = "backupCreated",
        /// What the backup file holds. Nothing was changed.
        BackupInspected(BackupSummaryView) = "backupInspected",
        /// The restore is in effect and on disk.
        BackupRestored(BackupRestoredView) = "backupRestored",
        /// The AI root is saved (its audit entry is on disk, without the path).
        AiSettingsSaved(AiSettingsSaved) = "aiSettingsSaved",
        /// The agent's handle, adapter kind and icon are in effect (digest as before).
        ExecProfileAgentSaved(ExecProfileRef) = "execProfileAgentSaved",
        /// The agent's `cwdPolicy`, `model` and `modelArgs` are in effect (a new digest).
        ExecProfileModelSaved(ExecProfileRef) = "execProfileModelSaved",
        AiAgentIconSaved(AiAgentIconSaved) = "aiAgentIconSaved",
        AiAgentIconCleared(ExecProfileRef) = "aiAgentIconCleared",
        /// The agent's content is saved (as `execProfileModelSaved`), but the owner switches its
        /// review listed were **not** turned on (store error, a conflict twice, or the emergency
        /// lock came on). The owner turns them on in the MCP screen or saves again (2026-12-17).
        ExecProfileModelSavedSwitchesOff(ExecModelSwitchesOff) = "execProfileModelSavedSwitchesOff",
        /// The owner's feature toggle is saved (its audit entry in the same commit).
        McpFeatureSaved(McpFeatureSaved) = "mcpFeatureSaved",
        McpPortSaved(McpPortSaved) = "mcpPortSaved",
        CliVerifiedSaved(CliVerifiedSaved) = "cliVerifiedSaved",
        CliVerifiedRemoved(CliVerifiedSaved) = "cliVerifiedRemoved",
        /// The entry is in the CLI's config file, read back and verified.
        McpApplied(McpWritten) = "mcpApplied",
        /// The Bridge's entry is gone from the file (or was not there: `changed: false`).
        McpRemoved(McpWritten) = "mcpRemoved",
        McpRestored(McpWritten) = "mcpRestored",
        /// The token, shown once. Not kept by the Bridge.
        McpStaticTokenIssued(McpStaticTokenIssued) = "mcpStaticTokenIssued",
        McpStaticTokenRevoked(ExecProfileRef) = "mcpStaticTokenRevoked",
        /// The schedule is `paused` in the store (its audit entry is on disk).
        SchedulePaused(ScheduleChanged) = "schedulePaused",
        /// The schedule is `active` again under its approved digest.
        ScheduleResumed(ScheduleChanged) = "scheduleResumed",
        /// The schedule is ended and removed (`state` = `ended`).
        ScheduleDeleted(ScheduleChanged) = "scheduleDeleted",
        BrowserSiteAdded(BrowserSiteChanged) = "browserSiteAdded",
        BrowserSiteEdited(BrowserSiteChanged) = "browserSiteEdited",
        BrowserSiteRemoved(BrowserSiteRef) = "browserSiteRemoved",
        BrowserApprovalRevoked(BrowserApprovalRef) = "browserApprovalRevoked",
        /// The desktop VM setting as saved and in effect (idle time counted from the last use).
        DesktopVmSaved(DesktopVmSpec) = "desktopVmSaved",
    }
}

strict_struct! {
    /// A configuration change in effect and on disk.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ConfigSaved {
        pub change: ConfigDone = "change",
        pub save: ConfigSave = "save",
    }
}

strict_enum! {
    /// The `ok` side of a result. There is no generic "success": a lock or revoke is either
    /// [`LockApplied`] / [`RevokeApplied`] (now) or an [`Outcome`] (saved, not saved, unknown...).
    #[derive(PartialEq, Eq)]
    #[allow(clippy::large_enum_variant)] // one value per reply, like `CommandResult`
    pub enum OkResult {
        Accepted(Accepted) = "accepted",
        Snapshot(Snapshot) = "snapshot",
        /// The answer to `snapshot` when the full one can't be built.
        SnapshotMinimal(MinimalSnapshot) = "snapshotMinimal",
        Devices(DevicesPage) = "devices",
        Audit(AuditPage) = "audit",
        OperationRunning(OperationRef) = "operationRunning",
        /// The daemon doesn't know this operation ID. **That isn't "didn't run"**: the entry may
        /// have been evicted.
        OperationUnknown(OperationRef) = "operationUnknown",
        /// A server can only send it with `transport::ServerSession::reply_done`.
        OperationDone(OperationDone) = "operationDone",
        /// Only in the answer to `pairingQr`.
        PairingQr(PairingQr) = "pairingQr",
        PairingCancelled(SessionRef) = "pairingCancelled",
        /// The rejection is already in effect. Its audit entry is written separately. If that
        /// fails, it doesn't delay this reply or a shutdown.
        PairingRejected(Empty) = "pairingRejected",
        LockApplied(LockApplied) = "lockApplied",
        RevokeApplied(RevokeApplied) = "revokeApplied",
        Shutdown(ShutdownView) = "shutdown",
        /// Only in the answer to `shutdownForce`, and only after the commit. A server can only
        /// send it with `transport::PreparedForce` or `transport::ServerSession::replay_forced`.
        ShutdownForced(ShutdownForced) = "shutdownForced",
        /// Only in the answer to `shutdownAbandon`, and only after the commit. A server can only
        /// send it with `transport::PreparedAbandon` or
        /// `transport::ServerSession::replay_abandoned`.
        ShutdownAbandoned(ShutdownAbandoned) = "shutdownAbandoned",
        Profiles(ProfilesPage) = "profiles",
        SshKeys(SshKeysPage) = "sshKeys",
        HostKeys(HostKeysPage) = "hostKeys",
        ApprovalKeys(ApprovalKeysPage) = "approvalKeys",
        Rooms(RoomsPage) = "rooms",
        /// Only in the answer to `networkGet`.
        Network(NetworkView) = "network",
        /// A configuration change, in effect and on disk.
        ConfigSaved(ConfigSaved) = "configSaved",
        /// Only in the answer to `execProfilesList`.
        ExecProfiles(ExecProfilesPage) = "execProfiles",
        /// Only in the answer to `execProfileCreate`, `execProfileUpdate` or
        /// `execProfileReapprove`: **nothing was changed**, the owner must confirm.
        ExecProfileReview(ExecProfileReview) = "execProfileReview",
        /// Only in the answer to `pcActivity`.
        PcActivity(PcActivity) = "pcActivity",
        /// Only in the answer to `retentionGet`.
        Retention(RetentionSpec) = "retention",
        /// Only in the answer to `serverKeysGet`.
        ServerKeys(ServerKeysView) = "serverKeys",
        /// Only in the answer to `aiSettingsGet`.
        AiSettings(AiSettingsView) = "aiSettings",
        /// Only in the answer to a first `aiSettingsSet`: **nothing was saved**.
        AiRootReview(AiRootReview) = "aiRootReview",
        /// Only in the answer to `aiSettingsSet`: the folder can't be the root, nothing saved.
        AiRootRefused(AiRootRefused) = "aiRootRefused",
        /// Only in the answer to `execProfileModelSet`: **nothing was changed**.
        ExecModelReview(ExecModelReview) = "execModelReview",
        /// Only in the answer to `aiModelCatalogGet`.
        AiModelCatalog(AiModelCatalog) = "aiModelCatalog",
        /// Only in the answer to `aiParticipantsList`.
        AiParticipants(AiParticipantsPage) = "aiParticipants",
        /// Only in the answer to `aiProjectsList`.
        AiProjects(AiProjectsPage) = "aiProjects",
        /// Only in the answer to `mcpStatus`.
        McpStatus(McpStatusView) = "mcpStatus",
        /// Only in the answer to `mcpDetect`.
        McpDetected(McpDetectedView) = "mcpDetected",
        /// The answer to `mcpPreview`, and to an `mcpApply` without a matching confirmation:
        /// **nothing was written**.
        McpPreview(McpPreviewView) = "mcpPreview",
        /// `mcpApply`, `mcpRemove`, `mcpRestore`: the Bridge did not do it; the reason and the
        /// manual guide.
        McpManual(McpManualView) = "mcpManual",
        /// A refusal with its own reason: nothing changed.
        McpRefused(McpRefusedView) = "mcpRefused",
        /// **Nothing was changed**: the owner must confirm.
        McpReview(McpReviewView) = "mcpReview",
        /// Only in the answer to `scheduleList`.
        ScheduleList(ScheduleListView) = "scheduleList",
        /// `schedulePause`, `scheduleResume`, `scheduleDelete`: nothing changed, and why.
        ScheduleRefused(ScheduleRefusedView) = "scheduleRefused",
        /// Only in the answer to `browserSiteList`.
        BrowserSiteList(BrowserSiteListView) = "browserSiteList",
        /// Only in the answer to `desktopVmGet`.
        DesktopVm(DesktopVmSpec) = "desktopVm",
    }
}

strict_enum! {
    /// `{"ok":{...}}`, `{"error":{"code":...}}` or `{"notStarted":{"reason":...}}`. The last two
    /// are immediate refusals. **Without the request, they say nothing about what happened**,
    /// and even with it, nothing about the whole [`Action`].
    #[derive(PartialEq, Eq)]
    #[allow(clippy::large_enum_variant)] // `Box` would leak into every caller; one value per reply
    pub enum CommandResult {
        Ok(OkResult) = "ok",
        Error(ErrorBody) = "error",
        NotStarted(NotStarted) = "notStarted",
    }
}

strict_struct! {
    /// `{"id":"<uuid>","instanceId":"<uuid>","seq":42,"result":{...}}`
    ///
    /// It can't be judged on its own: see the module docs.
    #[derive(PartialEq, Eq)]
    pub struct Response {
        /// `null` exactly when the result is the error `invalidRequest`: the ID of a request
        /// that can't be read isn't known, and must not be guessed.
        pub id: Option<RequestId> = "id",
        pub instance_id: InstanceId = "instanceId",
        pub seq: SafeU64 = "seq",
        pub result: CommandResult = "result",
    }
    check = Response::check;
}

impl Response {
    /// The reply to a request that can't be read. Send it, then close the connection with
    /// `finish`. (For a first frame that can't be read, send `refused` with `invalidFrame`.)
    pub fn invalid_request(instance_id: InstanceId, seq: SafeU64) -> Self {
        Response {
            id: None,
            instance_id,
            seq,
            result: CommandResult::Error(ErrorBody {
                code: ErrorCode::InvalidRequest,
            }),
        }
    }

    fn check(&self) -> Result<(), &'static str> {
        let invalid_request = matches!(
            &self.result,
            CommandResult::Error(e) if e.code == ErrorCode::InvalidRequest
        );
        if self.id.is_none() != invalid_request {
            return Err("id does not match invalidRequest");
        }
        // "id is also the operation ID": an accepted operation is the request itself.
        let started = match &self.result {
            CommandResult::Ok(OkResult::Accepted(a)) => Some(a.operation_id),
            CommandResult::Ok(OkResult::RevokeApplied(r)) => Some(r.operation_id),
            _ => None,
        };
        if let Some(op) = started
            && Some(op.as_uuid()) != self.id.map(|id| id.as_uuid())
        {
            return Err("operation id differs from request id");
        }
        Ok(())
    }
}

opaque_debug!(PairingRequestView, PairingView, Snapshot);

impl fmt::Debug for OkResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OkResult({})", self.wire_name())
    }
}

impl fmt::Debug for CommandResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommandResult::Ok(ok) => write!(f, "Ok({ok:?})"),
            CommandResult::Error(e) => write!(f, "Error({:?})", e.code),
            CommandResult::NotStarted(n) => write!(f, "NotStarted({:?})", n.reason),
        }
    }
}

impl fmt::Debug for Response {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Response")
            .field("id", &self.id)
            .field("instance_id", &self.instance_id)
            .field("seq", &self.seq)
            .field("result", &self.result)
            .finish()
    }
}

// ------------------------------------------------------------------------------------------
// Judging a reply, together with its request
// ------------------------------------------------------------------------------------------

/// What a request asks for, without its secrets: what a reply must fit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    Snapshot,
    DevicesList,
    AuditList,
    OperationGet(OperationId),
    PairingStart,
    PairingQr(SessionId),
    PairingCancel(SessionId),
    PairingApprove(SessionId, PairingId),
    PairingReject(SessionId, PairingId),
    DeviceRevoke(DeviceId),
    EmergencyLock,
    EmergencyUnlock(LockEpoch),
    Shutdown,
    ShutdownForce(Confirmed),
    ShutdownAbandon(Option<AbandonShown>),
    /// A read of the SSH/DB configuration (S5-1).
    ConfigRead(ConfigRead),
    /// A change of the SSH/DB configuration (S5-1).
    ConfigChange(ConfigCmd),
}

/// What a configuration read asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigRead {
    Profiles,
    SshKeys,
    HostKeys,
    ApprovalKeys,
    Rooms,
    Network,
    ExecProfiles,
    PcActivity,
    Retention,
    ServerKeys,
    AiSettings,
    AiModelCatalog(AiAdapterKind),
    AiParticipants,
    AiProjects,
    McpStatus,
    /// The profile's ID as [`ArgsTag::id_tag`].
    McpDetect(u64),
    McpPreview(u64),
    ScheduleList,
    BrowserSites,
    DesktopVm,
}

/// Tells two transmissions' arguments apart **inside this process**, without keeping them:
/// a hash of their JSON, never of a secret (an approval's code is left out). Never sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ArgsTag(u64, u64);

impl ArgsTag {
    fn of<T: Serialize>(args: &T) -> Self {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut h = DefaultHasher::new();
        // A value of these types always serializes; an empty one would only make two actions
        // the same, never a reply fit another command.
        serde_json::to_vec(args).unwrap_or_default().hash(&mut h);
        ArgsTag(h.finish(), 0)
    }

    /// The arguments of a command that names a profile. The ID is also kept apart, so that the
    /// review of another profile is told from the answer to this command.
    fn of_profile<T: Serialize>(args: &T, profile_id: &ExecProfileId) -> Self {
        ArgsTag(Self::of(args).0, Self::id_tag(profile_id.as_str()))
    }

    /// The arguments of a schedule command; the schedule's ID is kept apart (a refusal or a
    /// change about another schedule is told from the answer to this command).
    fn of_schedule(r: &ScheduleRef) -> Self {
        ArgsTag(Self::of(r).0, Self::id_tag(r.schedule_id.as_str()))
    }

    fn id_tag(id: &str) -> u64 {
        use std::hash::{DefaultHasher, Hash, Hasher};
        let mut h = DefaultHasher::new();
        id.hash(&mut h);
        h.finish()
    }
}

/// A configuration change, with its arguments as an [`ArgsTag`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigCmd {
    ProfileCreate(ArgsTag),
    ProfileUpdate(ArgsTag),
    ProfileDisable(ArgsTag),
    SshKeyImport(ArgsTag),
    SshKeyRemove(ArgsTag),
    HostKeyApprove(ArgsTag),
    HostKeyForget(ArgsTag),
    ApprovalKeyApprove(ArgsTag),
    ApprovalKeyRevoke(ArgsTag),
    RoomRemove(ArgsTag),
    NetworkSet(ArgsTag),
    DevicePermissionSet(ArgsTag),
    ExecProfileCreate(ArgsTag),
    ExecProfileUpdate(ArgsTag),
    ExecProfileReapprove(ArgsTag),
    ExecProfileDisable(ArgsTag),
    ExecProfileCwdLabelsSet(ArgsTag),
    SshKeyReplace(ArgsTag),
    CliSessionsEndAll(ArgsTag),
    RetentionSet(ArgsTag),
    HistoryClear(ArgsTag),
    ServerCertRenew(ArgsTag),
    ServerKeyPrepare(ArgsTag),
    ServerKeyCancel(ArgsTag),
    ServerKeyActivate(ArgsTag),
    DeviceCaReset(ArgsTag),
    ProfileSensitiveSet(ArgsTag),
    BackupCreate(ArgsTag),
    BackupInspect(ArgsTag),
    BackupRestore(ArgsTag),
    AiSettingsSet(ArgsTag),
    ExecProfileAgentSet(ArgsTag),
    ExecProfileModelSet(ArgsTag),
    AiAgentIconSet(ArgsTag),
    AiAgentIconClear(ArgsTag),
    McpFeatureSet(ArgsTag),
    McpPortSet(ArgsTag),
    CliVerifiedSet(ArgsTag),
    CliVerifiedRemove(ArgsTag),
    McpApply(ArgsTag),
    McpRemove(ArgsTag),
    McpRestore(ArgsTag),
    McpStaticTokenIssue(ArgsTag),
    McpStaticTokenRevoke(ArgsTag),
    /// The schedule's ID is the tag's second part ([`ArgsTag::id_tag`]).
    SchedulePause(ArgsTag),
    ScheduleResume(ArgsTag),
    ScheduleDelete(ArgsTag),
    /// Tagged by the label only (never by a value: [`ArgsTag::id_tag`]).
    BrowserSiteAdd(ArgsTag),
    /// The site's ID is the tag's second part.
    BrowserSiteEdit(ArgsTag),
    BrowserSiteRemove(ArgsTag),
    BrowserApprovalRevoke(ArgsTag),
    DesktopVmSet(ArgsTag),
}

impl ConfigCmd {
    /// Whether `review` answers this command: nothing changed, the owner must confirm. No
    /// wildcard.
    ///
    /// An update or a reapproval is only answered by the review of the profile it names (a
    /// create has no ID yet, and its review has none).
    fn is_reviewed_by(self, review: &ExecProfileReview) -> bool {
        let names = |tag: ArgsTag| {
            review
                .profile_id
                .as_ref()
                .is_some_and(|id| ArgsTag::id_tag(id.as_str()) == tag.1)
        };
        match (review.action, self) {
            (ExecReviewAction::Create, Self::ExecProfileCreate(_)) => review.profile_id.is_none(),
            (ExecReviewAction::Update, Self::ExecProfileUpdate(tag)) => names(tag),
            (ExecReviewAction::Reapprove, Self::ExecProfileReapprove(tag)) => names(tag),
            (
                ExecReviewAction::Create | ExecReviewAction::Update | ExecReviewAction::Reapprove,
                _,
            ) => false,
        }
    }

    /// Whether `done` is what this command does. No wildcard.
    fn is_done_by(self, done: &ConfigDone) -> bool {
        match done {
            ConfigDone::ExecProfileCreated(_) => matches!(self, Self::ExecProfileCreate(_)),
            ConfigDone::ExecProfileUpdated(_) => matches!(self, Self::ExecProfileUpdate(_)),
            ConfigDone::ExecProfileReapproved(_) => matches!(self, Self::ExecProfileReapprove(_)),
            ConfigDone::ExecProfileDisabled(_) => matches!(self, Self::ExecProfileDisable(_)),
            ConfigDone::ExecProfileCwdLabelsSaved(_) => {
                matches!(self, Self::ExecProfileCwdLabelsSet(_))
            }
            ConfigDone::ProfileCreated(_) => matches!(self, Self::ProfileCreate(_)),
            ConfigDone::ProfileUpdated(_) => matches!(self, Self::ProfileUpdate(_)),
            ConfigDone::ProfileDisabled(_) => matches!(self, Self::ProfileDisable(_)),
            ConfigDone::SshKeyImported(_) => matches!(self, Self::SshKeyImport(_)),
            ConfigDone::SshKeyRemoved(_) => matches!(self, Self::SshKeyRemove(_)),
            ConfigDone::HostKeyApproved(_) => matches!(self, Self::HostKeyApprove(_)),
            ConfigDone::HostKeyForgotten(_) => matches!(self, Self::HostKeyForget(_)),
            ConfigDone::ApprovalKeyApproved(_) => matches!(self, Self::ApprovalKeyApprove(_)),
            ConfigDone::ApprovalKeyRevoked(_) => matches!(self, Self::ApprovalKeyRevoke(_)),
            ConfigDone::RoomRemoved(_) => matches!(self, Self::RoomRemove(_)),
            ConfigDone::NetworkSaved(_) => matches!(self, Self::NetworkSet(_)),
            ConfigDone::DevicePermissionSet(_) => matches!(self, Self::DevicePermissionSet(_)),
            ConfigDone::SshKeyReplaced(_) => matches!(self, Self::SshKeyReplace(_)),
            ConfigDone::CliSessionsEnded(_) => matches!(self, Self::CliSessionsEndAll(_)),
            ConfigDone::RetentionSaved(_) => matches!(self, Self::RetentionSet(_)),
            ConfigDone::HistoryCleared(_) => matches!(self, Self::HistoryClear(_)),
            ConfigDone::ServerCertRenewed(_) => matches!(self, Self::ServerCertRenew(_)),
            ConfigDone::ServerKeyPrepared(_) => matches!(self, Self::ServerKeyPrepare(_)),
            ConfigDone::ServerKeyCancelled(_) => matches!(self, Self::ServerKeyCancel(_)),
            ConfigDone::ServerKeyActivated(_) => matches!(self, Self::ServerKeyActivate(_)),
            ConfigDone::DeviceCaReplaced(_) => matches!(self, Self::DeviceCaReset(_)),
            ConfigDone::ProfileSensitiveSaved(_) => matches!(self, Self::ProfileSensitiveSet(_)),
            ConfigDone::BackupCreated(_) => matches!(self, Self::BackupCreate(_)),
            ConfigDone::BackupInspected(_) => matches!(self, Self::BackupInspect(_)),
            ConfigDone::BackupRestored(_) => matches!(self, Self::BackupRestore(_)),
            ConfigDone::AiSettingsSaved(_) => matches!(self, Self::AiSettingsSet(_)),
            ConfigDone::ExecProfileAgentSaved(_) => matches!(self, Self::ExecProfileAgentSet(_)),
            ConfigDone::ExecProfileModelSaved(_) => matches!(self, Self::ExecProfileModelSet(_)),
            ConfigDone::AiAgentIconSaved(_) => matches!(self, Self::AiAgentIconSet(_)),
            ConfigDone::AiAgentIconCleared(_) => matches!(self, Self::AiAgentIconClear(_)),
            ConfigDone::ExecProfileModelSavedSwitchesOff(_) => {
                matches!(self, Self::ExecProfileModelSet(_))
            }
            ConfigDone::McpFeatureSaved(_) => matches!(self, Self::McpFeatureSet(_)),
            ConfigDone::McpPortSaved(_) => matches!(self, Self::McpPortSet(_)),
            ConfigDone::CliVerifiedSaved(_) => matches!(self, Self::CliVerifiedSet(_)),
            ConfigDone::CliVerifiedRemoved(_) => matches!(self, Self::CliVerifiedRemove(_)),
            // The per-profile ones: only the answer about the profile this command names.
            ConfigDone::McpApplied(w) => {
                matches!(self, Self::McpApply(t) if t.1 == ArgsTag::id_tag(w.profile_id.as_str()))
            }
            ConfigDone::McpRemoved(w) => {
                matches!(self, Self::McpRemove(t) if t.1 == ArgsTag::id_tag(w.profile_id.as_str()))
            }
            ConfigDone::McpRestored(w) => {
                matches!(self, Self::McpRestore(t) if t.1 == ArgsTag::id_tag(w.profile_id.as_str()))
            }
            ConfigDone::McpStaticTokenIssued(i) => matches!(
                self,
                Self::McpStaticTokenIssue(t) if t.1 == ArgsTag::id_tag(i.profile_id.as_str())
            ),
            ConfigDone::McpStaticTokenRevoked(r) => matches!(
                self,
                Self::McpStaticTokenRevoke(t) if t.1 == ArgsTag::id_tag(r.profile_id.as_str())
            ),
            // Only the answer about the schedule this command names.
            ConfigDone::SchedulePaused(c) => matches!(
                self,
                Self::SchedulePause(t) if t.1 == ArgsTag::id_tag(c.schedule_id.as_str())
            ),
            ConfigDone::ScheduleResumed(c) => matches!(
                self,
                Self::ScheduleResume(t) if t.1 == ArgsTag::id_tag(c.schedule_id.as_str())
            ),
            ConfigDone::ScheduleDeleted(c) => matches!(
                self,
                Self::ScheduleDelete(t) if t.1 == ArgsTag::id_tag(c.schedule_id.as_str())
            ),
            // A new site has no ID before the answer.
            ConfigDone::BrowserSiteAdded(_) => matches!(self, Self::BrowserSiteAdd(_)),
            ConfigDone::BrowserSiteEdited(c) => matches!(
                self,
                Self::BrowserSiteEdit(t) if t.1 == ArgsTag::id_tag(c.site_id.as_str())
            ),
            ConfigDone::BrowserSiteRemoved(r) => matches!(
                self,
                Self::BrowserSiteRemove(t) if t.1 == ArgsTag::id_tag(r.site_id.as_str())
            ),
            ConfigDone::BrowserApprovalRevoked(r) => matches!(
                self,
                Self::BrowserApprovalRevoke(t) if t.1 == ArgsTag::id_tag(r.approval_id.as_str())
            ),
            // Only the setting this command sent.
            ConfigDone::DesktopVmSaved(s) => {
                matches!(self, Self::DesktopVmSet(t) if t == ArgsTag::of(s))
            }
        }
    }

    /// The schedule a schedule command names, as [`ArgsTag::id_tag`]; `None` for any other.
    fn schedule_named(self) -> Option<u64> {
        match self {
            Self::SchedulePause(t) | Self::ScheduleResume(t) | Self::ScheduleDelete(t) => Some(t.1),
            _ => None,
        }
    }

    /// The profile an MCP registration command names, as [`ArgsTag::id_tag`]; `None` for any
    /// other command.
    fn mcp_profile(self) -> Option<u64> {
        match self {
            Self::McpApply(t)
            | Self::McpRemove(t)
            | Self::McpRestore(t)
            | Self::McpStaticTokenIssue(t)
            | Self::McpStaticTokenRevoke(t) => Some(t.1),
            _ => None,
        }
    }

    /// Whether `manual` answers this command: an `mcpApply`, `mcpRemove` or `mcpRestore` of
    /// the profile it names.
    fn is_mcp_manual_for(self, manual: &McpManualView) -> bool {
        let id = ArgsTag::id_tag(manual.profile_id.as_str());
        matches!(self, Self::McpApply(t) | Self::McpRemove(t) | Self::McpRestore(t) if t.1 == id)
    }

    /// Whether `review` answers this command. No wildcard over the actions.
    fn is_mcp_reviewed_by(self, review: &McpReviewView) -> bool {
        let id = review
            .profile_id
            .as_ref()
            .map(|p| ArgsTag::id_tag(p.as_str()));
        match review.action {
            McpReviewAction::FeatureOn => id.is_none() && matches!(self, Self::McpFeatureSet(_)),
            McpReviewAction::CliVerified => id.is_none() && matches!(self, Self::CliVerifiedSet(_)),
            McpReviewAction::Restore => {
                matches!(self, Self::McpRestore(_)) && id.is_some() && id == self.mcp_profile()
            }
            McpReviewAction::StaticToken => {
                matches!(self, Self::McpStaticTokenIssue(_))
                    && id.is_some()
                    && id == self.mcp_profile()
            }
        }
    }

    /// Whether `review` answers this command: only the `execProfileModelSet` of that profile.
    fn is_model_reviewed_by(self, review: &ExecModelReview) -> bool {
        match self {
            Self::ExecProfileModelSet(tag) => ArgsTag::id_tag(review.profile_id.as_str()) == tag.1,
            _ => false,
        }
    }
}

/// See [`Asked::effect`].
pub(crate) fn effect(cmd: &Command) -> Effect {
    Asked::of(cmd).effect()
}

/// Whether running a command can change anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Effect {
    /// Running it again is harmless, and changes nothing that another command depends on.
    Read,
    /// It can only be sent with an [`Action`].
    Change,
}

impl Asked {
    fn of(cmd: &Command) -> Self {
        match cmd {
            Command::Snapshot(_) => Asked::Snapshot,
            Command::DevicesList(_) => Asked::DevicesList,
            Command::AuditList(_) => Asked::AuditList,
            Command::OperationGet(o) => Asked::OperationGet(o.operation_id),
            Command::PairingStart(_) => Asked::PairingStart,
            Command::PairingQr(s) => Asked::PairingQr(s.session_id),
            Command::PairingCancel(s) => Asked::PairingCancel(s.session_id),
            Command::PairingApprove(a) => {
                Asked::PairingApprove(a.shown.session_id, a.shown.pairing_id)
            }
            Command::PairingReject(r) => Asked::PairingReject(r.session_id, r.pairing_id),
            Command::DeviceRevoke(d) => Asked::DeviceRevoke(d.device_id),
            Command::EmergencyLock(_) => Asked::EmergencyLock,
            Command::EmergencyUnlock(u) => Asked::EmergencyUnlock(u.expected_lock_epoch),
            Command::Shutdown(_) => Asked::Shutdown,
            Command::ShutdownForce(f) => Asked::ShutdownForce(f.confirms()),
            Command::ShutdownAbandon(a) => Asked::ShutdownAbandon(a.shown),
            Command::ProfilesList(_) => Asked::ConfigRead(ConfigRead::Profiles),
            Command::SshKeysList(_) => Asked::ConfigRead(ConfigRead::SshKeys),
            Command::HostKeysList(_) => Asked::ConfigRead(ConfigRead::HostKeys),
            Command::ApprovalKeysList(_) => Asked::ConfigRead(ConfigRead::ApprovalKeys),
            Command::RoomsList(_) => Asked::ConfigRead(ConfigRead::Rooms),
            Command::RoomRemove(r) => Asked::ConfigChange(ConfigCmd::RoomRemove(ArgsTag::of(r))),
            Command::NetworkGet(_) => Asked::ConfigRead(ConfigRead::Network),
            Command::NetworkSet(s) => Asked::ConfigChange(ConfigCmd::NetworkSet(ArgsTag::of(s))),
            Command::DevicePermissionSet(p) => {
                Asked::ConfigChange(ConfigCmd::DevicePermissionSet(ArgsTag::of(p)))
            }
            Command::ProfileCreate(s) => {
                Asked::ConfigChange(ConfigCmd::ProfileCreate(ArgsTag::of(s)))
            }
            Command::ProfileUpdate(u) => {
                Asked::ConfigChange(ConfigCmd::ProfileUpdate(ArgsTag::of(u)))
            }
            Command::ProfileDisable(p) => {
                Asked::ConfigChange(ConfigCmd::ProfileDisable(ArgsTag::of(p)))
            }
            Command::SshKeyImport(k) => {
                Asked::ConfigChange(ConfigCmd::SshKeyImport(ArgsTag::of(k)))
            }
            Command::SshKeyRemove(k) => {
                Asked::ConfigChange(ConfigCmd::SshKeyRemove(ArgsTag::of(k)))
            }
            Command::HostKeyApprove(h) => {
                Asked::ConfigChange(ConfigCmd::HostKeyApprove(ArgsTag::of(h)))
            }
            Command::HostKeyForget(h) => {
                Asked::ConfigChange(ConfigCmd::HostKeyForget(ArgsTag::of(h)))
            }
            // The code is left out of the tag.
            Command::ApprovalKeyApprove(a) => Asked::ConfigChange(ConfigCmd::ApprovalKeyApprove(
                ArgsTag::of(&ApprovalKeyRef {
                    device_id: a.device_id,
                    key_fingerprint: a.key_fingerprint.clone(),
                }),
            )),
            Command::ApprovalKeyRevoke(a) => {
                Asked::ConfigChange(ConfigCmd::ApprovalKeyRevoke(ArgsTag::of(a)))
            }
            Command::ExecProfilesList(_) => Asked::ConfigRead(ConfigRead::ExecProfiles),
            // The typed word is in the tag: another word is another action.
            Command::ExecProfileCreate(c) => {
                Asked::ConfigChange(ConfigCmd::ExecProfileCreate(ArgsTag::of(c)))
            }
            Command::ExecProfileUpdate(u) => Asked::ConfigChange(ConfigCmd::ExecProfileUpdate(
                ArgsTag::of_profile(u, &u.profile_id),
            )),
            Command::ExecProfileReapprove(r) => Asked::ConfigChange(
                ConfigCmd::ExecProfileReapprove(ArgsTag::of_profile(r, &r.profile_id)),
            ),
            Command::ExecProfileDisable(d) => {
                Asked::ConfigChange(ConfigCmd::ExecProfileDisable(ArgsTag::of(d)))
            }
            Command::ExecProfileCwdLabelsSet(l) => {
                Asked::ConfigChange(ConfigCmd::ExecProfileCwdLabelsSet(ArgsTag::of(l)))
            }
            Command::SshKeyReplace(k) => {
                Asked::ConfigChange(ConfigCmd::SshKeyReplace(ArgsTag::of(k)))
            }
            Command::PcActivity(_) => Asked::ConfigRead(ConfigRead::PcActivity),
            Command::CliSessionsEndAll(e) => {
                Asked::ConfigChange(ConfigCmd::CliSessionsEndAll(ArgsTag::of(e)))
            }
            Command::RetentionGet(_) => Asked::ConfigRead(ConfigRead::Retention),
            Command::RetentionSet(r) => {
                Asked::ConfigChange(ConfigCmd::RetentionSet(ArgsTag::of(r)))
            }
            Command::HistoryClear(r) => {
                Asked::ConfigChange(ConfigCmd::HistoryClear(ArgsTag::of(r)))
            }
            Command::ServerKeysGet(_) => Asked::ConfigRead(ConfigRead::ServerKeys),
            Command::ServerCertRenew(e) => {
                Asked::ConfigChange(ConfigCmd::ServerCertRenew(ArgsTag::of(e)))
            }
            Command::ServerKeyPrepare(e) => {
                Asked::ConfigChange(ConfigCmd::ServerKeyPrepare(ArgsTag::of(e)))
            }
            Command::ServerKeyCancel(e) => {
                Asked::ConfigChange(ConfigCmd::ServerKeyCancel(ArgsTag::of(e)))
            }
            Command::ServerKeyActivate(k) => {
                Asked::ConfigChange(ConfigCmd::ServerKeyActivate(ArgsTag::of(k)))
            }
            Command::DeviceCaReset(e) => {
                Asked::ConfigChange(ConfigCmd::DeviceCaReset(ArgsTag::of(e)))
            }
            Command::ProfileSensitiveSet(p) => {
                Asked::ConfigChange(ConfigCmd::ProfileSensitiveSet(ArgsTag::of(p)))
            }
            // The passphrase is left out of the tags: it is a secret, and another one is the
            // same action.
            Command::BackupCreate(b) => {
                Asked::ConfigChange(ConfigCmd::BackupCreate(ArgsTag::of(&b.path)))
            }
            Command::BackupInspect(b) => {
                Asked::ConfigChange(ConfigCmd::BackupInspect(ArgsTag::of(&b.path)))
            }
            Command::BackupRestore(b) => Asked::ConfigChange(ConfigCmd::BackupRestore(
                ArgsTag::of(&(&b.path, &b.sha256_confirm)),
            )),
            Command::AiSettingsGet(_) => Asked::ConfigRead(ConfigRead::AiSettings),
            // The typed word is in the tag: another word is another action.
            Command::AiSettingsSet(s) => {
                Asked::ConfigChange(ConfigCmd::AiSettingsSet(ArgsTag::of(s)))
            }
            Command::ExecProfileAgentSet(a) => Asked::ConfigChange(ConfigCmd::ExecProfileAgentSet(
                ArgsTag::of_profile(a, &a.profile_id),
            )),
            Command::ExecProfileModelSet(m) => Asked::ConfigChange(ConfigCmd::ExecProfileModelSet(
                ArgsTag::of_profile(m, &m.profile_id),
            )),
            Command::AiModelCatalogGet(c) => {
                Asked::ConfigRead(ConfigRead::AiModelCatalog(c.adapter_kind))
            }
            // The path of a file source is in the tag (never kept, only hashed in memory).
            Command::AiAgentIconSet(i) => Asked::ConfigChange(ConfigCmd::AiAgentIconSet(
                ArgsTag::of_profile(i, &i.profile_id),
            )),
            Command::AiAgentIconClear(i) => Asked::ConfigChange(ConfigCmd::AiAgentIconClear(
                ArgsTag::of_profile(i, &i.profile_id),
            )),
            Command::AiParticipantsList(_) => Asked::ConfigRead(ConfigRead::AiParticipants),
            Command::AiProjectsList(_) => Asked::ConfigRead(ConfigRead::AiProjects),
            Command::McpStatus(_) => Asked::ConfigRead(ConfigRead::McpStatus),
            Command::McpDetect(r) => Asked::ConfigRead(ConfigRead::McpDetect(ArgsTag::id_tag(
                r.profile_id.as_str(),
            ))),
            Command::McpPreview(r) => Asked::ConfigRead(ConfigRead::McpPreview(ArgsTag::id_tag(
                r.profile_id.as_str(),
            ))),
            // The typed word is in the tags: another word is another action.
            Command::McpFeatureSet(s) => {
                Asked::ConfigChange(ConfigCmd::McpFeatureSet(ArgsTag::of(s)))
            }
            Command::McpPortSet(s) => Asked::ConfigChange(ConfigCmd::McpPortSet(ArgsTag::of(s))),
            Command::CliVerifiedSet(s) => {
                Asked::ConfigChange(ConfigCmd::CliVerifiedSet(ArgsTag::of(s)))
            }
            Command::CliVerifiedRemove(s) => {
                Asked::ConfigChange(ConfigCmd::CliVerifiedRemove(ArgsTag::of(s)))
            }
            Command::McpApply(a) => {
                Asked::ConfigChange(ConfigCmd::McpApply(ArgsTag::of_profile(a, &a.profile_id)))
            }
            Command::McpRemove(r) => {
                Asked::ConfigChange(ConfigCmd::McpRemove(ArgsTag::of_profile(r, &r.profile_id)))
            }
            Command::McpRestore(r) => {
                Asked::ConfigChange(ConfigCmd::McpRestore(ArgsTag::of_profile(r, &r.profile_id)))
            }
            Command::McpStaticTokenIssue(i) => Asked::ConfigChange(ConfigCmd::McpStaticTokenIssue(
                ArgsTag::of_profile(i, &i.profile_id),
            )),
            Command::McpStaticTokenRevoke(r) => Asked::ConfigChange(
                ConfigCmd::McpStaticTokenRevoke(ArgsTag::of_profile(r, &r.profile_id)),
            ),
            Command::ScheduleList(_) => Asked::ConfigRead(ConfigRead::ScheduleList),
            Command::SchedulePause(r) => {
                Asked::ConfigChange(ConfigCmd::SchedulePause(ArgsTag::of_schedule(r)))
            }
            Command::ScheduleResume(r) => {
                Asked::ConfigChange(ConfigCmd::ScheduleResume(ArgsTag::of_schedule(r)))
            }
            Command::ScheduleDelete(r) => {
                Asked::ConfigChange(ConfigCmd::ScheduleDelete(ArgsTag::of_schedule(r)))
            }
            Command::BrowserSiteList(_) => Asked::ConfigRead(ConfigRead::BrowserSites),
            Command::BrowserSiteAdd(a) => Asked::ConfigChange(ConfigCmd::BrowserSiteAdd(
                ArgsTag(ArgsTag::id_tag(a.label.as_str()), 0),
            )),
            Command::BrowserSiteEdit(e) => {
                let id = ArgsTag::id_tag(e.site_id.as_str());
                let rev = ArgsTag::id_tag(&format!("{}:{}", e.label.as_str(), e.expected_revision));
                Asked::ConfigChange(ConfigCmd::BrowserSiteEdit(ArgsTag(rev, id)))
            }
            Command::BrowserSiteRemove(r) => Asked::ConfigChange(ConfigCmd::BrowserSiteRemove(
                ArgsTag(ArgsTag::of(r).0, ArgsTag::id_tag(r.site_id.as_str())),
            )),
            Command::BrowserApprovalRevoke(r) => Asked::ConfigChange(
                ConfigCmd::BrowserApprovalRevoke(ArgsTag(
                    ArgsTag::of(r).0,
                    ArgsTag::id_tag(r.approval_id.as_str()),
                )),
            ),
            Command::DesktopVmGet(_) => Asked::ConfigRead(ConfigRead::DesktopVm),
            Command::DesktopVmSet(s) => {
                Asked::ConfigChange(ConfigCmd::DesktopVmSet(ArgsTag::of(s)))
            }
        }
    }

    /// Decided from what each command really does, with no wildcard: a new command doesn't
    /// compile until someone has decided.
    fn effect(self) -> Effect {
        match self {
            // These only read memory. (Looking at a pairing also notices that its time is up.
            // The daemon does that by itself at least every 200 ms, whatever is requested.)
            Asked::Snapshot | Asked::DevicesList | Asked::OperationGet(_) => Effect::Read,
            // It shows the token of the open session again, as often as it's asked. It must not
            // create, extend, renew or use up anything. If the server ever does that, this must
            // become a change. Having shown the token can't be undone, but no result says that
            // it wasn't shown.
            Asked::PairingQr(_) => Effect::Read,
            // Not just a read. Before it reads, the store can reopen the database (which can
            // roll back a transaction), replace the rollback anchor, and write and flush the
            // rollback record. If its reply is lost, it may also still be running, and it can
            // hold up saves and the end of a shutdown.
            Asked::AuditList => Effect::Change,
            Asked::PairingStart
            | Asked::PairingCancel(_)
            | Asked::PairingApprove(..)
            | Asked::PairingReject(..)
            | Asked::DeviceRevoke(_)
            | Asked::EmergencyLock
            | Asked::EmergencyUnlock(_) => Effect::Change,
            // It starts the shutdown, which also closes pairing and can withdraw a device.
            Asked::Shutdown | Asked::ShutdownForce(_) | Asked::ShutdownAbandon(_) => Effect::Change,
            // The daemon answers these from memory only.
            Asked::ConfigRead(_) => Effect::Read,
            // They write the store, and change what can connect or approve.
            Asked::ConfigChange(_) => Effect::Change,
        }
    }

    /// Whether the owner would call them the same action. Every confirmation of a forced
    /// shutdown has its own revision, but it is still the same action.
    fn same_action(self, other: Self) -> bool {
        match (self, other) {
            (Asked::ShutdownForce(_), Asked::ShutdownForce(_)) => true,
            (Asked::ShutdownAbandon(_), Asked::ShutdownAbandon(_)) => true,
            _ => self == other,
        }
    }

    /// Whether it starts an operation that `operationGet` can ask about. Exactly those are kept
    /// in a [`StoredRequests`] table.
    fn starts_operation(self) -> bool {
        self.kept() != Kept::Nowhere
    }

    /// Where a [`StoredRequests`] table keeps an accepted request. Decided with no wildcard: a
    /// new command doesn't compile until someone has decided.
    fn kept(self) -> Kept {
        match self {
            // The only commands that may get `tooManyOperations` (see `not_started_rule`).
            Asked::PairingStart | Asked::PairingApprove(..) | Asked::EmergencyUnlock(_) => {
                Kept::Limited
            }
            // Never refused because of the table (appendices A15 and A27).
            Asked::DeviceRevoke(_) | Asked::EmergencyLock => Kept::NeverRefused,
            // No operation. A forced shutdown's commit is kept in a `ForceRecord`, an abandoned
            // one's in an `AbandonRecord`.
            Asked::Snapshot
            | Asked::DevicesList
            | Asked::AuditList
            | Asked::OperationGet(_)
            | Asked::PairingQr(_)
            | Asked::PairingCancel(_)
            | Asked::PairingReject(..)
            | Asked::Shutdown
            | Asked::ShutdownForce(_)
            | Asked::ShutdownAbandon(_)
            // A configuration change is answered once it is on disk: no operation.
            | Asked::ConfigRead(_)
            | Asked::ConfigChange(_) => Kept::Nowhere,
        }
    }
}

/// See [`Asked::kept`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kept {
    /// In the table of [`MAX_STORED_REQUESTS`]. If that is full of entries that can't be
    /// evicted, the request is `tooManyOperations`.
    Limited,
    /// In the separate list of [`MAX_LOCKS_AND_REVOCATIONS`], which always takes a new one.
    NeverRefused,
    /// Not kept.
    Nowhere,
}

/// What else must be true of the answer.
#[derive(Debug, PartialEq, Eq)]
enum Expected {
    Nothing,
    /// The outcome must belong to the command that started the operation.
    OutcomeOf(Asked),
    /// The commit must be of exactly what the owner confirmed.
    Commit(ShutdownForced),
    /// The same for an abandoned shutdown.
    Abandon(ShutdownAbandoned),
}

/// What is kept of a request that is sent. It has no SAS. It can't be copied, and judging a
/// reply uses it up, so one transmission is never judged twice.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SentRequest {
    id: RequestId,
    instance_id: InstanceId,
    asked: Asked,
    expected: Expected,
}

impl SentRequest {
    /// Without more information, the outcome of an operation and a commit are never accepted.
    pub(crate) fn of(request: &Request) -> Self {
        SentRequest {
            id: request.id,
            instance_id: request.instance_id,
            asked: Asked::of(&request.cmd),
            expected: Expected::Nothing,
        }
    }

    pub(crate) fn id(&self) -> RequestId {
        self.id
    }

    pub(crate) fn instance_id(&self) -> InstanceId {
        self.instance_id
    }

    /// For the server: whether `reply` may send this result. `server` is this daemon run.
    /// Values that can't be sent at all count as a bug too, so the fallback never hides one.
    pub(crate) fn may_answer(&self, server: InstanceId, result: &CommandResult) -> bool {
        let same_run = self.instance_id == server;
        match result {
            // These have calls of their own, which know more.
            CommandResult::Ok(
                OkResult::ShutdownForced(_)
                | OkResult::ShutdownAbandoned(_)
                | OkResult::OperationDone(_),
            ) => false,
            CommandResult::Ok(ok) => same_run && self.accepts(ok),
            // Nothing ran for another run's request, and nothing else may be said about it.
            CommandResult::Error(e) if e.code == ErrorCode::InstanceChanged => !same_run,
            CommandResult::Error(e) => {
                same_run
                    && e.code.is_sendable()
                    && error_rule(self.asked, e.code) != Rule::NotAllowed
            }
            CommandResult::NotStarted(n) => {
                same_run
                    && n.reason.is_sendable()
                    && not_started_rule(self.asked, n.reason) != Rule::NotAllowed
            }
        }
    }

    /// For the server: whether this request may get this outcome of this operation.
    pub(crate) fn may_answer_done(
        &self,
        server: InstanceId,
        operation: &OperationHandle,
        outcome: &Outcome,
    ) -> bool {
        let sendable = match outcome {
            Outcome::PairingStartFailed(f) => f.code.is_sendable(),
            Outcome::ApprovalStopped(s) => s.code.is_sendable(),
            Outcome::LockSave(_)
            | Outcome::Revoked(_)
            | Outcome::AlreadyRevoked(_)
            | Outcome::Unlocked(_)
            | Outcome::StillLocked(_)
            | Outcome::StillLockedRestartUncertain(_)
            | Outcome::UnlockSuperseded(_)
            | Outcome::PairingStarted(_)
            | Outcome::RegisteredAwaitingCollection(_)
            | Outcome::NotRegistered(_)
            | Outcome::EndedAndWithdrawn(_)
            | Outcome::NotWithdrawn(_)
            | Outcome::Internal(_) => true,
        };
        self.instance_id == server
            && operation.instance_id == server
            && self.asked == Asked::OperationGet(operation.operation_id)
            && fits(outcome, operation.asked)
            && sendable
    }

    /// Whether it is a `shutdownForce`.
    pub(crate) fn is_force(&self) -> bool {
        matches!(self.asked, Asked::ShutdownForce(_))
    }

    /// For the server, which keeps its own until it has sent a reply. `None` for any other
    /// command. A copy can't judge a success: it expects nothing.
    pub(crate) fn copy_for_force(&self) -> Option<Self> {
        self.is_force().then_some(SentRequest {
            expected: Expected::Nothing,
            ..*self
        })
    }

    /// Whether it is a `shutdownAbandon`.
    pub(crate) fn is_abandon(&self) -> bool {
        matches!(self.asked, Asked::ShutdownAbandon(_))
    }

    /// Like [`copy_for_force`](Self::copy_for_force), for a `shutdownAbandon`.
    pub(crate) fn copy_for_abandon(&self) -> Option<Self> {
        self.is_abandon().then_some(SentRequest {
            expected: Expected::Nothing,
            ..*self
        })
    }

    /// Whether this success is one for this command and its arguments. The server checks this
    /// too, before it sends one.
    pub(crate) fn accepts(&self, ok: &OkResult) -> bool {
        let is_this = |operation: OperationId| operation.as_uuid() == self.id.as_uuid();
        let asked = self.asked;
        match ok {
            OkResult::Accepted(a) => {
                is_this(a.operation_id)
                    && matches!(
                        asked,
                        Asked::PairingStart | Asked::PairingApprove(..) | Asked::EmergencyUnlock(_)
                    )
            }
            OkResult::Snapshot(_) | OkResult::SnapshotMinimal(_) => asked == Asked::Snapshot,
            OkResult::Devices(_) => asked == Asked::DevicesList,
            OkResult::Audit(_) => asked == Asked::AuditList,
            OkResult::OperationRunning(o) | OkResult::OperationUnknown(o) => {
                asked == Asked::OperationGet(o.operation_id)
            }
            OkResult::OperationDone(d) => asked == Asked::OperationGet(d.operation_id),
            OkResult::PairingQr(q) => asked == Asked::PairingQr(q.session_id),
            OkResult::PairingCancelled(s) => asked == Asked::PairingCancel(s.session_id),
            OkResult::PairingRejected(_) => matches!(asked, Asked::PairingReject(..)),
            OkResult::LockApplied(_) => asked == Asked::EmergencyLock,
            OkResult::RevokeApplied(r) => {
                is_this(r.operation_id) && asked == Asked::DeviceRevoke(r.device_id)
            }
            OkResult::Shutdown(_) => asked == Asked::Shutdown,
            OkResult::ShutdownForced(f) => asked == Asked::ShutdownForce(f.confirms()),
            OkResult::ShutdownAbandoned(a) => asked == Asked::ShutdownAbandon(a.shown),
            OkResult::Profiles(_) => asked == Asked::ConfigRead(ConfigRead::Profiles),
            OkResult::SshKeys(_) => asked == Asked::ConfigRead(ConfigRead::SshKeys),
            OkResult::HostKeys(_) => asked == Asked::ConfigRead(ConfigRead::HostKeys),
            OkResult::ApprovalKeys(_) => asked == Asked::ConfigRead(ConfigRead::ApprovalKeys),
            OkResult::Rooms(_) => asked == Asked::ConfigRead(ConfigRead::Rooms),
            OkResult::Network(_) => asked == Asked::ConfigRead(ConfigRead::Network),
            OkResult::ConfigSaved(s) => {
                matches!(asked, Asked::ConfigChange(c) if c.is_done_by(&s.change))
            }
            OkResult::ExecProfiles(_) => asked == Asked::ConfigRead(ConfigRead::ExecProfiles),
            OkResult::ExecProfileReview(r) => {
                matches!(asked, Asked::ConfigChange(c) if c.is_reviewed_by(r))
            }
            OkResult::PcActivity(_) => asked == Asked::ConfigRead(ConfigRead::PcActivity),
            OkResult::Retention(_) => asked == Asked::ConfigRead(ConfigRead::Retention),
            OkResult::ServerKeys(_) => asked == Asked::ConfigRead(ConfigRead::ServerKeys),
            OkResult::AiSettings(_) => asked == Asked::ConfigRead(ConfigRead::AiSettings),
            OkResult::AiRootReview(_) | OkResult::AiRootRefused(_) => {
                matches!(asked, Asked::ConfigChange(ConfigCmd::AiSettingsSet(_)))
            }
            OkResult::ExecModelReview(r) => {
                matches!(asked, Asked::ConfigChange(c) if c.is_model_reviewed_by(r))
            }
            OkResult::AiModelCatalog(c) => {
                asked == Asked::ConfigRead(ConfigRead::AiModelCatalog(c.adapter_kind))
            }
            OkResult::AiParticipants(_) => asked == Asked::ConfigRead(ConfigRead::AiParticipants),
            OkResult::AiProjects(_) => asked == Asked::ConfigRead(ConfigRead::AiProjects),
            OkResult::McpStatus(_) => asked == Asked::ConfigRead(ConfigRead::McpStatus),
            OkResult::McpDetected(d) => {
                let id = ArgsTag::id_tag(d.profile_id.as_str());
                asked == Asked::ConfigRead(ConfigRead::McpDetect(id))
            }
            // Also the answer to an `mcpApply` of the same profile without a matching
            // confirmation: nothing was written.
            OkResult::McpPreview(p) => {
                let id = ArgsTag::id_tag(p.profile_id.as_str());
                asked == Asked::ConfigRead(ConfigRead::McpPreview(id))
                    || matches!(asked, Asked::ConfigChange(ConfigCmd::McpApply(t)) if t.1 == id)
            }
            OkResult::McpManual(m) => {
                matches!(asked, Asked::ConfigChange(c) if c.is_mcp_manual_for(m))
            }
            OkResult::McpRefused(_) => matches!(
                asked,
                Asked::ConfigChange(
                    ConfigCmd::McpFeatureSet(_) | ConfigCmd::McpStaticTokenIssue(_)
                )
            ),
            OkResult::McpReview(r) => {
                matches!(asked, Asked::ConfigChange(c) if c.is_mcp_reviewed_by(r))
            }
            OkResult::ScheduleList(_) => asked == Asked::ConfigRead(ConfigRead::ScheduleList),
            OkResult::BrowserSiteList(_) => asked == Asked::ConfigRead(ConfigRead::BrowserSites),
            OkResult::DesktopVm(_) => asked == Asked::ConfigRead(ConfigRead::DesktopVm),
            // Only about the schedule this command names.
            OkResult::ScheduleRefused(r) => matches!(
                asked,
                Asked::ConfigChange(c)
                    if c.schedule_named() == Some(ArgsTag::id_tag(r.schedule_id.as_str()))
            ),
        }
    }

    /// [`accepts`](Self::accepts), and also what only the client knows.
    fn is_answered_by(&self, ok: &OkResult) -> bool {
        let expected = match (ok, &self.expected) {
            (OkResult::OperationDone(d), Expected::OutcomeOf(asked)) => fits(&d.outcome, *asked),
            (OkResult::ShutdownForced(f), Expected::Commit(confirmed)) => f == confirmed,
            (OkResult::ShutdownAbandoned(a), Expected::Abandon(confirmed)) => a == confirmed,
            (
                OkResult::OperationDone(_)
                | OkResult::ShutdownForced(_)
                | OkResult::ShutdownAbandoned(_),
                _,
            ) => false,
            _ => true,
        };
        expected && self.accepts(ok)
    }
}

/// Whether an operation started by `asked` can end this way.
fn fits(outcome: &Outcome, asked: Asked) -> bool {
    match outcome {
        Outcome::LockSave(_) => asked == Asked::EmergencyLock,
        Outcome::Revoked(r) | Outcome::AlreadyRevoked(r) => {
            asked == Asked::DeviceRevoke(r.device_id)
        }
        Outcome::Unlocked(_)
        | Outcome::StillLocked(_)
        | Outcome::StillLockedRestartUncertain(_)
        | Outcome::UnlockSuperseded(_) => matches!(asked, Asked::EmergencyUnlock(_)),
        Outcome::PairingStarted(_) | Outcome::PairingStartFailed(_) => asked == Asked::PairingStart,
        Outcome::RegisteredAwaitingCollection(_)
        | Outcome::NotRegistered(_)
        | Outcome::EndedAndWithdrawn(_)
        | Outcome::NotWithdrawn(_)
        | Outcome::ApprovalStopped(_) => matches!(asked, Asked::PairingApprove(..)),
        Outcome::Internal(_) => asked.starts_operation(),
    }
}

/// What the answer to a command can say about it. Every combination of a command and a refusal
/// has exactly one. **Both sides use this one table**: the server doesn't send what isn't
/// allowed, and the client takes it as "unconfirmed".
///
/// **It can't prove that a command had no effect.** It only says which replies make sense. The
/// daemon's own tests must show that nothing changed for each `NotRun`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// This request started nothing.
    NotRun,
    /// Allowed, but it doesn't say what happened.
    Unclear,
    /// This command never gets it. Sending it is a bug in the server.
    NotAllowed,
}

/// Every command is in exactly one of the lists: a new one doesn't compile until it has been
/// decided, for each code.
macro_rules! decide {
    ($asked:expr, $($rule:ident: $commands:pat),+ $(,)?) => {
        match $asked { $( $commands => Rule::$rule ),+ }
    };
}

/// The decision for each command and each error code. Neither `match` has a wildcard.
fn error_rule(asked: Asked, code: ErrorCode) -> Rule {
    use Asked::*;
    match code {
        // Any command can get these.
        // - `instanceChanged` is about another run. `verdict` and `may_answer` check that.
        // - The operation with an ID in conflict may have run.
        // - For the other two, nobody knows. A newer code says nothing (and is never sent).
        ErrorCode::InstanceChanged
        | ErrorCode::IdConflict
        | ErrorCode::ReplyUnavailable
        | ErrorCode::Internal
        | ErrorCode::Unrecognized => Rule::Unclear,
        // `invalidRequest` never has a request ID, and only `refuse_unreadable` sends it. No
        // command in a session gets `busy`. (A first frame does, as a `RefusedCode`.)
        ErrorCode::InvalidRequest | ErrorCode::Busy => Rule::NotAllowed,
        // The lock is also checked after a write has started. The configuration is the PC's:
        // the lock doesn't refuse it.
        ErrorCode::EmergencyLocked => decide!(asked,
            Unclear: PairingStart | PairingApprove(..),
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingQr(_)
                | PairingCancel(_) | PairingReject(..) | DeviceRevoke(_) | EmergencyLock
                | EmergencyUnlock(_) | Shutdown | ShutdownForce(_)
                | ShutdownAbandon(_) | ConfigRead(_) | ConfigChange(_)),
        ErrorCode::PairingFailed => decide!(asked,
            Unclear: PairingStart | PairingCancel(_) | PairingApprove(..) | PairingReject(..),
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingQr(_)
                | DeviceRevoke(_) | EmergencyLock | EmergencyUnlock(_) | Shutdown
                | ShutdownForce(_)
                | ShutdownAbandon(_) | ConfigRead(_) | ConfigChange(_)),
        // The audit read may still be running.
        ErrorCode::StorageBusy => decide!(asked,
            Unclear: AuditList,
            NotAllowed: Snapshot | DevicesList | OperationGet(_) | PairingStart | PairingQr(_)
                | PairingCancel(_) | PairingApprove(..) | PairingReject(..) | DeviceRevoke(_)
                | EmergencyLock | EmergencyUnlock(_) | Shutdown | ShutdownForce(_)
                | ShutdownAbandon(_) | ConfigRead(_) | ConfigChange(_)),
        // A repeated reject may follow a lost reply, so the first one may have run.
        ErrorCode::PairingChanged => decide!(asked,
            NotRun: PairingApprove(..),
            Unclear: PairingReject(..),
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingStart
                | PairingQr(_) | PairingCancel(_) | DeviceRevoke(_) | EmergencyLock
                | EmergencyUnlock(_) | Shutdown | ShutdownForce(_)
                | ShutdownAbandon(_) | ConfigRead(_) | ConfigChange(_)),
        ErrorCode::PairingActive => decide!(asked,
            NotRun: PairingStart,
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingQr(_)
                | PairingCancel(_) | PairingApprove(..) | PairingReject(..) | DeviceRevoke(_)
                | EmergencyLock | EmergencyUnlock(_) | Shutdown | ShutdownForce(_)
                | ShutdownAbandon(_) | ConfigRead(_) | ConfigChange(_)),
        // An approval with an old session is `pairingChanged`.
        // A repeated cancel or reject may follow a lost reply, so the first one may have run.
        ErrorCode::StaleSession => decide!(asked,
            NotRun: PairingQr(_),
            Unclear: PairingCancel(_) | PairingReject(..),
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingStart
                | PairingApprove(..) | DeviceRevoke(_) | EmergencyLock | EmergencyUnlock(_)
                | Shutdown | ShutdownForce(_)
                | ShutdownAbandon(_) | ConfigRead(_) | ConfigChange(_)),
        ErrorCode::SessionNotOpen => decide!(asked,
            NotRun: PairingQr(_),
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingStart
                | PairingCancel(_) | PairingApprove(..) | PairingReject(..) | DeviceRevoke(_)
                | EmergencyLock | EmergencyUnlock(_) | Shutdown | ShutdownForce(_)
                | ShutdownAbandon(_) | ConfigRead(_) | ConfigChange(_)),
        ErrorCode::DeviceNotFound => decide!(asked,
            NotRun: DeviceRevoke(_),
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingStart
                | PairingQr(_) | PairingCancel(_) | PairingApprove(..) | PairingReject(..)
                | EmergencyLock | EmergencyUnlock(_) | Shutdown | ShutdownForce(_)
                | ShutdownAbandon(_) | ConfigRead(_) | ConfigChange(_)),
        ErrorCode::LockEpochMismatch | ErrorCode::LockSavePending | ErrorCode::NotLocked => {
            decide!(asked,
                NotRun: EmergencyUnlock(_),
                NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_)
                    | PairingStart | PairingQr(_) | PairingCancel(_) | PairingApprove(..)
                    | PairingReject(..) | DeviceRevoke(_) | EmergencyLock | Shutdown
                    | ShutdownForce(_) | ShutdownAbandon(_) | ConfigRead(_) | ConfigChange(_))
        }
        // The last five have no rate limit. The daemon checks it before anything else.
        ErrorCode::RateLimited => decide!(asked,
            NotRun: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingStart
                | PairingQr(_) | PairingCancel(_) | PairingApprove(..) | PairingReject(..)
                | EmergencyUnlock(_) | ConfigRead(_) | ConfigChange(_),
            NotAllowed: DeviceRevoke(_) | EmergencyLock | Shutdown | ShutdownForce(_)
                | ShutdownAbandon(_)),
        // A cancel or a rejection takes effect at once. Only the audit entry of a rejection can
        // be refused, and that is too late. The others that aren't allowed work during a
        // shutdown: in particular, `snapshot` and `operationGet` always get an answer, and so do
        // the configuration reads. A configuration change is refused before it is admitted.
        ErrorCode::ShuttingDown => decide!(asked,
            NotRun: AuditList | PairingStart | PairingQr(_) | PairingApprove(..)
                | EmergencyUnlock(_) | ConfigChange(_),
            NotAllowed: Snapshot | DevicesList | OperationGet(_) | PairingCancel(_)
                | PairingReject(..) | DeviceRevoke(_) | EmergencyLock | Shutdown
                | ShutdownForce(_)
                | ShutdownAbandon(_) | ConfigRead(_)),
        // Both the force and the abandon gate refuse before they commit anything.
        ErrorCode::NotShuttingDown | ErrorCode::UnsavedChanged => decide!(asked,
            NotRun: ShutdownForce(_) | ShutdownAbandon(_),
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingStart
                | PairingQr(_) | PairingCancel(_) | PairingApprove(..) | PairingReject(..)
                | DeviceRevoke(_) | EmergencyLock | EmergencyUnlock(_) | Shutdown
                | ConfigRead(_) | ConfigChange(_)),
        // Abandoning never gives up on anything unsaved, so it never says "nothing unsaved".
        ErrorCode::NothingUnsaved => decide!(asked,
            NotRun: ShutdownForce(_),
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingStart
                | PairingQr(_) | PairingCancel(_) | PairingApprove(..) | PairingReject(..)
                | DeviceRevoke(_) | EmergencyLock | EmergencyUnlock(_) | Shutdown
                | ShutdownAbandon(_) | ConfigRead(_) | ConfigChange(_)),
        ErrorCode::NotStuck => decide!(asked,
            NotRun: ShutdownAbandon(_),
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingStart
                | PairingQr(_) | PairingCancel(_) | PairingApprove(..) | PairingReject(..)
                | DeviceRevoke(_) | EmergencyLock | EmergencyUnlock(_) | Shutdown
                | ShutdownForce(_) | ConfigRead(_) | ConfigChange(_)),
        // After a commit, this is also the reply to a lost request's repeat.
        ErrorCode::ShutdownFinished => decide!(asked,
            Unclear: ShutdownForce(_) | ShutdownAbandon(_),
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingStart
                | PairingQr(_) | PairingCancel(_) | PairingApprove(..) | PairingReject(..)
                | DeviceRevoke(_) | EmergencyLock | EmergencyUnlock(_) | Shutdown
                | ConfigRead(_) | ConfigChange(_)),
        // The configuration's own codes: only a configuration change gets them, and which one
        // is decided for each change in `config_error_rule`.
        ErrorCode::InvalidProfile
        | ErrorCode::ForbiddenTarget
        | ErrorCode::ItemNotFound
        | ErrorCode::FileUnreadable
        | ErrorCode::KeyNotEncrypted
        | ErrorCode::KeyUnsupported
        | ErrorCode::KeyInUse
        | ErrorCode::AlreadyExists
        | ErrorCode::TooMany
        | ErrorCode::NotPending
        | ErrorCode::FingerprintMismatch
        | ErrorCode::CodeMismatch
        | ErrorCode::ConfigLocked
        | ErrorCode::ConfigNotSaved
        | ErrorCode::ConfigSaveUnknown
        | ErrorCode::InvalidSetting
        | ErrorCode::RoomRunning
        | ErrorCode::WrongPassphrase => match asked {
            ConfigChange(change) => config_error_rule(change, code),
            Snapshot | DevicesList | AuditList | OperationGet(_) | PairingStart | PairingQr(_)
            | PairingCancel(_) | PairingApprove(..) | PairingReject(..) | DeviceRevoke(_)
            | EmergencyLock | EmergencyUnlock(_) | Shutdown | ShutdownForce(_)
            | ShutdownAbandon(_) | ConfigRead(_) => Rule::NotAllowed,
        },
    }
}

/// [`error_rule`] for a configuration change and a code of its own. The daemon checks every one
/// of these before it writes anything, or keeps nothing in effect (`configNotSaved`). Neither
/// `match` has a wildcard.
fn config_error_rule(change: ConfigCmd, code: ErrorCode) -> Rule {
    use ConfigCmd::*;
    match code {
        // An execution profile that breaks a rule, or a measured file that isn't allowed (an
        // elevation tool, a setuid or group-writable file on Unix).
        // Folder labels: one breaks the rule, or there are more than folders (`invalidProfile`).
        ErrorCode::InvalidProfile => decide!(change,
            NotAllowed: DesktopVmSet(_),
            NotAllowed: BrowserSiteAdd(_) | BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotAllowed: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
            NotAllowed: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedSet(_) | CliVerifiedRemove(_)
                | McpApply(_) | McpRemove(_) | McpRestore(_) | McpStaticTokenIssue(_)
                | McpStaticTokenRevoke(_),
            NotRun: ProfileCreate(_) | ProfileUpdate(_) | ExecProfileCreate(_)
                | ExecProfileUpdate(_) | ExecProfileReapprove(_) | ExecProfileCwdLabelsSet(_) | ProfileSensitiveSet(_) | BackupRestore(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_),
            NotAllowed: ProfileDisable(_) | SshKeyImport(_) | SshKeyRemove(_)
                | HostKeyApprove(_) | HostKeyForget(_) | ApprovalKeyApprove(_)
                | ApprovalKeyRevoke(_) | RoomRemove(_) | NetworkSet(_) | DevicePermissionSet(_)
                | ExecProfileDisable(_) | CliSessionsEndAll(_) | SshKeyReplace(_)
                | RetentionSet(_) | HistoryClear(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | ServerKeyCancel(_) | ServerKeyActivate(_) | DeviceCaReset(_) | BackupCreate(_) | BackupInspect(_) | AiSettingsSet(_) | AiAgentIconClear(_)),
        ErrorCode::ForbiddenTarget => decide!(change,
            NotAllowed: DesktopVmSet(_),
            NotAllowed: BrowserSiteAdd(_) | BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotAllowed: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
            NotAllowed: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedSet(_) | CliVerifiedRemove(_)
                | McpApply(_) | McpRemove(_) | McpRestore(_) | McpStaticTokenIssue(_)
                | McpStaticTokenRevoke(_),
            NotRun: ProfileCreate(_) | ProfileUpdate(_) | ExecProfileCreate(_)
                | ExecProfileUpdate(_) | ExecProfileReapprove(_) | BackupRestore(_),
            NotAllowed: ProfileDisable(_) | SshKeyImport(_) | SshKeyRemove(_)
                | HostKeyApprove(_) | HostKeyForget(_) | ApprovalKeyApprove(_)
                | ApprovalKeyRevoke(_) | RoomRemove(_) | NetworkSet(_) | DevicePermissionSet(_)
                | ExecProfileDisable(_) | ExecProfileCwdLabelsSet(_) | CliSessionsEndAll(_)
                | SshKeyReplace(_) | RetentionSet(_) | HistoryClear(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | ServerKeyCancel(_) | ServerKeyActivate(_) | DeviceCaReset(_) | ProfileSensitiveSet(_) | BackupCreate(_) | BackupInspect(_) | AiSettingsSet(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_) | AiAgentIconClear(_)),
        // Network settings that this build doesn't accept (an address that may not be bound,
        // a port below 1024 or both ports the same, a name that breaks the rule). Retention
        // periods out of range (H4).
        ErrorCode::InvalidSetting => decide!(change,
            NotRun: DesktopVmSet(_),
            NotRun: BrowserSiteAdd(_) | BrowserSiteEdit(_),
            NotAllowed: BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotAllowed: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
            // P3g2: a port below 1024, a version that is not semver.
            NotRun: McpPortSet(_) | CliVerifiedSet(_),
            NotAllowed: McpFeatureSet(_) | CliVerifiedRemove(_) | McpApply(_) | McpRemove(_)
                | McpRestore(_) | McpStaticTokenIssue(_) | McpStaticTokenRevoke(_),
            NotRun: NetworkSet(_) | RetentionSet(_) | BackupCreate(_) | AiSettingsSet(_),
            NotAllowed: ProfileCreate(_) | ProfileUpdate(_) | ProfileDisable(_)
                | SshKeyImport(_) | SshKeyRemove(_) | HostKeyApprove(_) | HostKeyForget(_)
                | ApprovalKeyApprove(_) | ApprovalKeyRevoke(_) | RoomRemove(_)
                | DevicePermissionSet(_) | ExecProfileCreate(_) | ExecProfileUpdate(_)
                | ExecProfileReapprove(_) | ExecProfileDisable(_)
                | ExecProfileCwdLabelsSet(_) | CliSessionsEndAll(_) | SshKeyReplace(_)
                | HistoryClear(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | ServerKeyCancel(_) | ServerKeyActivate(_) | DeviceCaReset(_) | ProfileSensitiveSet(_) | BackupInspect(_) | BackupRestore(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_) | AiAgentIconClear(_)),
        // A profile's key, the profile itself, a host key, an approval key or its device.
        // A repeat of a lost removal, forget or revoke gets this too: it says only that this
        // request started nothing. For a permission: no such device, or it is revoked. For an
        // execution profile: none with that ID, or it is disabled (also a repeated disable);
        // for folder labels also a profile whose digest is not `expectedDigest` any more. For a
        // key replacement: no such key; for a history clear: no such AI room.
        ErrorCode::ItemNotFound => decide!(change,
            NotAllowed: DesktopVmSet(_),
            NotRun: BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotAllowed: BrowserSiteAdd(_),
            // P4e: no such schedule (also a repeat of a lost delete).
            NotRun: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
            // P3g2: no such profile (or disabled), a stale revision, a version not listed.
            NotRun: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedSet(_) | CliVerifiedRemove(_)
                | McpApply(_) | McpRemove(_) | McpRestore(_) | McpStaticTokenIssue(_)
                | McpStaticTokenRevoke(_),
            NotRun: ProfileCreate(_) | ProfileUpdate(_) | ProfileDisable(_) | SshKeyRemove(_)
                | HostKeyForget(_) | ApprovalKeyApprove(_) | ApprovalKeyRevoke(_) | RoomRemove(_)
                | DevicePermissionSet(_) | ExecProfileUpdate(_) | ExecProfileReapprove(_)
                | ExecProfileDisable(_) | ExecProfileCwdLabelsSet(_) | SshKeyReplace(_)
                | HistoryClear(_) | ProfileSensitiveSet(_) | BackupRestore(_) | AiSettingsSet(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_) | AiAgentIconClear(_),
            NotAllowed: SshKeyImport(_) | HostKeyApprove(_) | NetworkSet(_)
                | ExecProfileCreate(_) | CliSessionsEndAll(_) | RetentionSet(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | ServerKeyCancel(_) | ServerKeyActivate(_) | DeviceCaReset(_) | BackupCreate(_) | BackupInspect(_)),
        // A TLS anchor file of a profile, or a key file. For an execution profile: the
        // executable, an entry file or a folder can't be opened and measured.
        ErrorCode::FileUnreadable => decide!(change,
            NotAllowed: DesktopVmSet(_),
            NotAllowed: BrowserSiteAdd(_) | BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotAllowed: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
            // P3g2: a config file that can't be used is an `mcpManual` answer, not this code.
            NotAllowed: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedSet(_) | CliVerifiedRemove(_)
                | McpApply(_) | McpRemove(_) | McpRestore(_) | McpStaticTokenIssue(_)
                | McpStaticTokenRevoke(_),
            NotRun: ProfileCreate(_) | ProfileUpdate(_) | SshKeyImport(_) | ExecProfileCreate(_)
                | ExecProfileUpdate(_) | ExecProfileReapprove(_) | SshKeyReplace(_) | BackupCreate(_) | BackupInspect(_) | BackupRestore(_) | AiAgentIconSet(_),
            NotAllowed: ProfileDisable(_) | SshKeyRemove(_) | HostKeyApprove(_)
                | HostKeyForget(_) | ApprovalKeyApprove(_) | ApprovalKeyRevoke(_) | RoomRemove(_)
                | NetworkSet(_) | DevicePermissionSet(_) | ExecProfileDisable(_)
                | ExecProfileCwdLabelsSet(_) | CliSessionsEndAll(_) | RetentionSet(_)
                | HistoryClear(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | ServerKeyCancel(_) | ServerKeyActivate(_) | DeviceCaReset(_) | ProfileSensitiveSet(_) | AiSettingsSet(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconClear(_)),
        ErrorCode::KeyNotEncrypted | ErrorCode::KeyUnsupported => {
            decide!(change,
            NotAllowed: DesktopVmSet(_),
            NotAllowed: BrowserSiteAdd(_) | BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotAllowed: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
                NotAllowed: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedSet(_)
                    | CliVerifiedRemove(_) | McpApply(_) | McpRemove(_) | McpRestore(_)
                    | McpStaticTokenIssue(_) | McpStaticTokenRevoke(_),
                NotRun: SshKeyImport(_) | SshKeyReplace(_) | BackupInspect(_) | BackupRestore(_),
                NotAllowed: ProfileCreate(_) | ProfileUpdate(_) | ProfileDisable(_)
                    | SshKeyRemove(_) | HostKeyApprove(_) | HostKeyForget(_)
                    | ApprovalKeyApprove(_) | ApprovalKeyRevoke(_) | RoomRemove(_) | NetworkSet(_)
                    | DevicePermissionSet(_) | ExecProfileCreate(_) | ExecProfileUpdate(_)
                    | ExecProfileReapprove(_) | ExecProfileDisable(_)
                    | ExecProfileCwdLabelsSet(_) | CliSessionsEndAll(_) | RetentionSet(_)
                    | HistoryClear(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | ServerKeyCancel(_) | ServerKeyActivate(_) | DeviceCaReset(_) | ProfileSensitiveSet(_) | BackupCreate(_)
                    | AiSettingsSet(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_) | AiAgentIconClear(_))
        }
        // For `serverKeyPrepare`: a next key is already announced (cancel or switch first).
        ErrorCode::AlreadyExists => {
            decide!(change,
            NotAllowed: DesktopVmSet(_),
            NotAllowed: BrowserSiteAdd(_) | BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotAllowed: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
                // P3g2: a version already verified; a static token already issued.
                NotRun: CliVerifiedSet(_) | McpStaticTokenIssue(_),
                NotAllowed: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedRemove(_) | McpApply(_)
                    | McpRemove(_) | McpRestore(_) | McpStaticTokenRevoke(_),
                NotRun: SshKeyImport(_) | SshKeyReplace(_) | ServerKeyPrepare(_) | BackupCreate(_) | BackupRestore(_) | ExecProfileAgentSet(_),
                NotAllowed: ProfileCreate(_) | ProfileUpdate(_) | ProfileDisable(_)
                    | SshKeyRemove(_) | HostKeyApprove(_) | HostKeyForget(_)
                    | ApprovalKeyApprove(_) | ApprovalKeyRevoke(_) | RoomRemove(_) | NetworkSet(_)
                    | DevicePermissionSet(_) | ExecProfileCreate(_) | ExecProfileUpdate(_)
                    | ExecProfileReapprove(_) | ExecProfileDisable(_)
                    | ExecProfileCwdLabelsSet(_) | CliSessionsEndAll(_) | RetentionSet(_)
                    | HistoryClear(_) | ServerCertRenew(_) | ServerKeyCancel(_)
                    | ServerKeyActivate(_) | DeviceCaReset(_) | ProfileSensitiveSet(_) | BackupInspect(_)
                    | AiSettingsSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_) | AiAgentIconClear(_))
        }
        ErrorCode::KeyInUse => decide!(change,
            NotAllowed: DesktopVmSet(_),
            NotAllowed: BrowserSiteAdd(_) | BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotAllowed: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
            NotAllowed: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedSet(_) | CliVerifiedRemove(_)
                | McpApply(_) | McpRemove(_) | McpRestore(_) | McpStaticTokenIssue(_)
                | McpStaticTokenRevoke(_),
            NotRun: SshKeyRemove(_),
            NotAllowed: ProfileCreate(_) | ProfileUpdate(_) | ProfileDisable(_)
                | SshKeyImport(_) | HostKeyApprove(_) | HostKeyForget(_)
                | ApprovalKeyApprove(_) | ApprovalKeyRevoke(_) | RoomRemove(_) | NetworkSet(_)
                | DevicePermissionSet(_) | ExecProfileCreate(_) | ExecProfileUpdate(_)
                | ExecProfileReapprove(_) | ExecProfileDisable(_)
                | ExecProfileCwdLabelsSet(_) | CliSessionsEndAll(_) | SshKeyReplace(_)
                | RetentionSet(_) | HistoryClear(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | ServerKeyCancel(_) | ServerKeyActivate(_) | DeviceCaReset(_) | ProfileSensitiveSet(_) | BackupCreate(_) | BackupInspect(_) | BackupRestore(_) | AiSettingsSet(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_) | AiAgentIconClear(_)),
        ErrorCode::TooMany => decide!(change,
            NotAllowed: DesktopVmSet(_),
            NotRun: BrowserSiteAdd(_),
            NotAllowed: BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotAllowed: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
            NotRun: CliVerifiedSet(_),
            NotAllowed: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedRemove(_) | McpApply(_)
                | McpRemove(_) | McpRestore(_) | McpStaticTokenIssue(_) | McpStaticTokenRevoke(_),
            NotRun: ProfileCreate(_) | SshKeyImport(_) | HostKeyApprove(_) | ExecProfileCreate(_) | BackupRestore(_) | AiAgentIconSet(_),
            NotAllowed: ProfileUpdate(_) | ProfileDisable(_) | SshKeyRemove(_)
                | HostKeyForget(_) | ApprovalKeyApprove(_) | ApprovalKeyRevoke(_) | RoomRemove(_)
                | NetworkSet(_) | DevicePermissionSet(_) | ExecProfileUpdate(_)
                | ExecProfileReapprove(_) | ExecProfileDisable(_)
                | ExecProfileCwdLabelsSet(_) | CliSessionsEndAll(_) | SshKeyReplace(_)
                | RetentionSet(_) | HistoryClear(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | ServerKeyCancel(_) | ServerKeyActivate(_) | DeviceCaReset(_) | ProfileSensitiveSet(_) | BackupCreate(_) | BackupInspect(_) | AiSettingsSet(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconClear(_)),
        // Also the repeat of a lost approval: that one may have run.
        // For the server key: no next key is announced, or it was announced too long ago
        // (`serverKeyActivate`), or none to cancel.
        ErrorCode::NotPending => decide!(change,
            NotAllowed: DesktopVmSet(_),
            NotAllowed: BrowserSiteAdd(_) | BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotAllowed: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
            NotAllowed: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedSet(_) | CliVerifiedRemove(_)
                | McpApply(_) | McpRemove(_) | McpRestore(_) | McpStaticTokenIssue(_)
                | McpStaticTokenRevoke(_),
            NotRun: HostKeyApprove(_) | ServerKeyCancel(_) | ServerKeyActivate(_),
            NotAllowed: ProfileCreate(_) | ProfileUpdate(_) | ProfileDisable(_)
                | SshKeyImport(_) | SshKeyRemove(_) | HostKeyForget(_)
                | ApprovalKeyApprove(_) | ApprovalKeyRevoke(_) | RoomRemove(_) | NetworkSet(_)
                | DevicePermissionSet(_) | ExecProfileCreate(_) | ExecProfileUpdate(_)
                | ExecProfileReapprove(_) | ExecProfileDisable(_)
                | ExecProfileCwdLabelsSet(_) | CliSessionsEndAll(_) | SshKeyReplace(_)
                | RetentionSet(_) | HistoryClear(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | DeviceCaReset(_) | ProfileSensitiveSet(_) | BackupCreate(_) | BackupInspect(_) | BackupRestore(_) | AiSettingsSet(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_) | AiAgentIconClear(_)),
        // For `serverKeyActivate`: another next key is announced than the one shown.
        ErrorCode::FingerprintMismatch => decide!(change,
            NotAllowed: DesktopVmSet(_),
            NotAllowed: BrowserSiteAdd(_) | BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotAllowed: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
            NotAllowed: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedSet(_) | CliVerifiedRemove(_)
                | McpApply(_) | McpRemove(_) | McpRestore(_) | McpStaticTokenIssue(_)
                | McpStaticTokenRevoke(_),
            NotRun: HostKeyApprove(_) | ServerKeyActivate(_) | BackupRestore(_),
            NotAllowed: ProfileCreate(_) | ProfileUpdate(_) | ProfileDisable(_)
                | SshKeyImport(_) | SshKeyRemove(_) | HostKeyForget(_)
                | ApprovalKeyApprove(_) | ApprovalKeyRevoke(_) | RoomRemove(_) | NetworkSet(_)
                | DevicePermissionSet(_) | ExecProfileCreate(_) | ExecProfileUpdate(_)
                | ExecProfileReapprove(_) | ExecProfileDisable(_)
                | ExecProfileCwdLabelsSet(_) | CliSessionsEndAll(_) | SshKeyReplace(_)
                | RetentionSet(_) | HistoryClear(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | ServerKeyCancel(_) | DeviceCaReset(_) | ProfileSensitiveSet(_) | BackupCreate(_) | BackupInspect(_) | AiSettingsSet(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_) | AiAgentIconClear(_)),
        ErrorCode::CodeMismatch => decide!(change,
            NotAllowed: DesktopVmSet(_),
            NotAllowed: BrowserSiteAdd(_) | BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotAllowed: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
            NotAllowed: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedSet(_) | CliVerifiedRemove(_)
                | McpApply(_) | McpRemove(_) | McpRestore(_) | McpStaticTokenIssue(_)
                | McpStaticTokenRevoke(_),
            NotRun: ApprovalKeyApprove(_),
            NotAllowed: ProfileCreate(_) | ProfileUpdate(_) | ProfileDisable(_)
                | SshKeyImport(_) | SshKeyRemove(_) | HostKeyApprove(_) | HostKeyForget(_)
                | ApprovalKeyRevoke(_) | RoomRemove(_) | NetworkSet(_) | DevicePermissionSet(_)
                | ExecProfileCreate(_) | ExecProfileUpdate(_) | ExecProfileReapprove(_)
                | ExecProfileDisable(_) | ExecProfileCwdLabelsSet(_) | CliSessionsEndAll(_)
                | SshKeyReplace(_) | RetentionSet(_) | HistoryClear(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | ServerKeyCancel(_) | ServerKeyActivate(_) | DeviceCaReset(_) | ProfileSensitiveSet(_) | BackupCreate(_) | BackupInspect(_) | BackupRestore(_) | AiSettingsSet(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_) | AiAgentIconClear(_)),
        // Checked before admission and again right before the write: nothing was written.
        // Never for a change that only tightens (a disable, an update that only narrows).
        // Folder labels are not a tightening: refused during the lock. A replaced SSH key is a
        // new key: refused too. Ending the CLIs, the retention periods and a history clear are
        // allowed during the lock.
        ErrorCode::ConfigLocked => decide!(change,
            // The desktop VM idle time changes no access: allowed during the lock.
            NotAllowed: DesktopVmSet(_),
            NotRun: BrowserSiteAdd(_) | BrowserSiteEdit(_),
            NotAllowed: BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            // P4e: resuming widens (refused during the lock); pausing and deleting narrow.
            NotRun: ScheduleResume(_),
            NotAllowed: SchedulePause(_) | ScheduleDelete(_),
            // P3g2: what widens (a feature, the port, a verified version, a write, a token) is
            // refused; what narrows or undoes (removing an entry, restoring, revoking) is not.
            NotRun: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedSet(_) | McpApply(_)
                | McpStaticTokenIssue(_),
            NotAllowed: CliVerifiedRemove(_) | McpRemove(_) | McpRestore(_)
                | McpStaticTokenRevoke(_),
            NotRun: ProfileCreate(_) | ProfileUpdate(_) | SshKeyImport(_) | HostKeyApprove(_)
                | ApprovalKeyApprove(_)
                // Only turning same-network access on, or giving a permission, gets it.
                | NetworkSet(_) | DevicePermissionSet(_)
                | ExecProfileCreate(_) | ExecProfileUpdate(_) | ExecProfileReapprove(_)
                | ExecProfileCwdLabelsSet(_) | SshKeyReplace(_) | ProfileSensitiveSet(_) | BackupCreate(_) | BackupRestore(_) | AiSettingsSet(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_) | AiAgentIconClear(_),
            NotAllowed: ProfileDisable(_) | SshKeyRemove(_) | HostKeyForget(_)
                | ApprovalKeyRevoke(_) | RoomRemove(_) | ExecProfileDisable(_)
                | CliSessionsEndAll(_) | RetentionSet(_) | HistoryClear(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | ServerKeyCancel(_) | ServerKeyActivate(_) | DeviceCaReset(_) | BackupInspect(_)),
        // The write said that nothing was written, and nothing was put in effect.
        ErrorCode::ConfigNotSaved => decide!(change,
            NotRun: DesktopVmSet(_),
            NotRun: BrowserSiteAdd(_) | BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotRun: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
            NotRun: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedSet(_) | CliVerifiedRemove(_)
                | McpApply(_) | McpRemove(_) | McpRestore(_) | McpStaticTokenIssue(_)
                | McpStaticTokenRevoke(_),
            NotRun: ProfileCreate(_) | ProfileUpdate(_) | ProfileDisable(_) | SshKeyImport(_)
                | SshKeyRemove(_) | HostKeyApprove(_) | HostKeyForget(_)
                | ApprovalKeyApprove(_) | ApprovalKeyRevoke(_) | RoomRemove(_) | NetworkSet(_)
                | DevicePermissionSet(_) | ExecProfileCreate(_) | ExecProfileUpdate(_)
                | ExecProfileReapprove(_) | ExecProfileDisable(_)
                | ExecProfileCwdLabelsSet(_) | CliSessionsEndAll(_) | SshKeyReplace(_)
                | RetentionSet(_) | HistoryClear(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | ServerKeyCancel(_) | ServerKeyActivate(_) | DeviceCaReset(_) | ProfileSensitiveSet(_) | BackupCreate(_) | BackupInspect(_) | BackupRestore(_) | AiSettingsSet(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_) | AiAgentIconClear(_)),
        ErrorCode::ConfigSaveUnknown => decide!(change,
            Unclear: DesktopVmSet(_),
            Unclear: BrowserSiteAdd(_) | BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            Unclear: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
            Unclear: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedSet(_) | CliVerifiedRemove(_)
                | McpApply(_) | McpRemove(_) | McpRestore(_) | McpStaticTokenIssue(_)
                | McpStaticTokenRevoke(_),
            Unclear: ProfileCreate(_) | ProfileUpdate(_) | ProfileDisable(_) | SshKeyImport(_)
                | SshKeyRemove(_) | HostKeyApprove(_) | HostKeyForget(_)
                | ApprovalKeyApprove(_) | ApprovalKeyRevoke(_) | RoomRemove(_) | NetworkSet(_)
                | DevicePermissionSet(_) | ExecProfileCreate(_) | ExecProfileUpdate(_)
                | ExecProfileReapprove(_) | ExecProfileDisable(_)
                | ExecProfileCwdLabelsSet(_) | CliSessionsEndAll(_) | SshKeyReplace(_)
                | RetentionSet(_) | HistoryClear(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | ServerKeyCancel(_) | ServerKeyActivate(_) | DeviceCaReset(_) | ProfileSensitiveSet(_) | BackupCreate(_) | BackupInspect(_) | BackupRestore(_) | AiSettingsSet(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_) | AiAgentIconClear(_)),
        // A PC history clear (H4) while the room's process runs: stop it first.
        ErrorCode::RoomRunning => decide!(change,
            NotAllowed: DesktopVmSet(_),
            NotAllowed: BrowserSiteAdd(_) | BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotAllowed: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
            NotAllowed: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedSet(_) | CliVerifiedRemove(_)
                | McpApply(_) | McpRemove(_) | McpRestore(_) | McpStaticTokenIssue(_)
                | McpStaticTokenRevoke(_),
            NotRun: HistoryClear(_),
            NotAllowed: ProfileCreate(_) | ProfileUpdate(_) | ProfileDisable(_) | SshKeyImport(_)
                | SshKeyRemove(_) | HostKeyApprove(_) | HostKeyForget(_)
                | ApprovalKeyApprove(_) | ApprovalKeyRevoke(_) | RoomRemove(_) | NetworkSet(_)
                | DevicePermissionSet(_) | ExecProfileCreate(_) | ExecProfileUpdate(_)
                | ExecProfileReapprove(_) | ExecProfileDisable(_)
                | ExecProfileCwdLabelsSet(_) | CliSessionsEndAll(_) | SshKeyReplace(_)
                | RetentionSet(_) | ServerCertRenew(_) | ServerKeyPrepare(_)
                | ServerKeyCancel(_) | ServerKeyActivate(_) | DeviceCaReset(_) | ProfileSensitiveSet(_) | BackupCreate(_) | BackupInspect(_) | BackupRestore(_) | AiSettingsSet(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_) | AiAgentIconClear(_)),
        // A backup file that doesn't open with this passphrase (or was changed).
        ErrorCode::WrongPassphrase => decide!(change,
            NotAllowed: DesktopVmSet(_),
            NotAllowed: BrowserSiteAdd(_) | BrowserSiteEdit(_) | BrowserSiteRemove(_) | BrowserApprovalRevoke(_),
            NotAllowed: SchedulePause(_) | ScheduleResume(_) | ScheduleDelete(_),
            NotAllowed: McpFeatureSet(_) | McpPortSet(_) | CliVerifiedSet(_) | CliVerifiedRemove(_)
                | McpApply(_) | McpRemove(_) | McpRestore(_) | McpStaticTokenIssue(_)
                | McpStaticTokenRevoke(_),
            NotRun: BackupInspect(_) | BackupRestore(_),
            NotAllowed: ProfileCreate(_) | ProfileUpdate(_) | ProfileDisable(_) | SshKeyImport(_) | SshKeyRemove(_) | HostKeyApprove(_) | HostKeyForget(_) | ApprovalKeyApprove(_) | ApprovalKeyRevoke(_) | RoomRemove(_) | NetworkSet(_) | DevicePermissionSet(_) | ExecProfileCreate(_) | ExecProfileUpdate(_) | ExecProfileReapprove(_) | ExecProfileDisable(_) | ExecProfileCwdLabelsSet(_) | SshKeyReplace(_) | CliSessionsEndAll(_) | RetentionSet(_) | HistoryClear(_) | ServerCertRenew(_) | ServerKeyPrepare(_) | ServerKeyCancel(_) | ServerKeyActivate(_) | DeviceCaReset(_) | ProfileSensitiveSet(_) | BackupCreate(_) | AiSettingsSet(_) | ExecProfileAgentSet(_) | ExecProfileModelSet(_) | AiAgentIconSet(_) | AiAgentIconClear(_)),
        // Decided in `error_rule`: these never reach here.
        ErrorCode::InvalidRequest
        | ErrorCode::PairingChanged
        | ErrorCode::PairingActive
        | ErrorCode::StaleSession
        | ErrorCode::SessionNotOpen
        | ErrorCode::EmergencyLocked
        | ErrorCode::PairingFailed
        | ErrorCode::DeviceNotFound
        | ErrorCode::LockEpochMismatch
        | ErrorCode::LockSavePending
        | ErrorCode::NotLocked
        | ErrorCode::IdConflict
        | ErrorCode::InstanceChanged
        | ErrorCode::Busy
        | ErrorCode::StorageBusy
        | ErrorCode::RateLimited
        | ErrorCode::ShuttingDown
        | ErrorCode::NotShuttingDown
        | ErrorCode::UnsavedChanged
        | ErrorCode::NothingUnsaved
        | ErrorCode::ShutdownFinished
        | ErrorCode::NotStuck
        | ErrorCode::ReplyUnavailable
        | ErrorCode::Internal
        | ErrorCode::Unrecognized => Rule::NotAllowed,
    }
}

/// Like [`error_rule`], for `notStarted`.
fn not_started_rule(asked: Asked, reason: NotStartedReason) -> Rule {
    use Asked::*;
    match reason {
        // From a newer daemon. It says nothing, and is never sent.
        NotStartedReason::Unrecognized => Rule::Unclear,
        NotStartedReason::InProgress => decide!(asked,
            NotRun: EmergencyUnlock(_),
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingStart
                | PairingQr(_) | PairingCancel(_) | PairingApprove(..) | PairingReject(..)
                | DeviceRevoke(_) | EmergencyLock | Shutdown | ShutdownForce(_)
                | ShutdownAbandon(_) | ConfigRead(_) | ConfigChange(_)),
        // A configuration change shares the limit of approvals (`Work::Config`), and is refused
        // before it is admitted.
        NotStartedReason::TooManyOperations => decide!(asked,
            NotRun: PairingStart | PairingApprove(..) | EmergencyUnlock(_) | ConfigChange(_),
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingQr(_)
                | PairingCancel(_) | PairingReject(..) | DeviceRevoke(_) | EmergencyLock
                | Shutdown | ShutdownForce(_)
                | ShutdownAbandon(_) | ConfigRead(_)),
        NotStartedReason::TooManyStarts => decide!(asked,
            NotRun: PairingStart,
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingQr(_)
                | PairingCancel(_) | PairingApprove(..) | PairingReject(..) | DeviceRevoke(_)
                | EmergencyLock | EmergencyUnlock(_) | Shutdown | ShutdownForce(_)
                | ShutdownAbandon(_) | ConfigRead(_) | ConfigChange(_)),
        // The daemon checks this before it accepts a start (`begin_pairing_start`, A30 (f)), and
        // its tests prove that the refusal changes nothing. If it only learns it after the
        // start was accepted, the outcome is `nothingCanBeSaved`. A configuration change finds
        // out in its write, and answers `configNotSaved`.
        NotStartedReason::SavingStopped => decide!(asked,
            NotRun: PairingStart,
            NotAllowed: Snapshot | DevicesList | AuditList | OperationGet(_) | PairingQr(_)
                | PairingCancel(_) | PairingApprove(..) | PairingReject(..) | DeviceRevoke(_)
                | EmergencyLock | EmergencyUnlock(_) | Shutdown | ShutdownForce(_)
                | ShutdownAbandon(_) | ConfigRead(_) | ConfigChange(_)),
    }
}

/// A refusal, for the wording and for diagnostics. **On its own, it doesn't say whether
/// anything happened.**
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Error(ErrorCode),
    NotStarted(NotStartedReason),
}

/// The refusal of **the last transmission of an action, when no transmission of it ran**. Only
/// `transport::ChangeResult::NotRun` and `transport::ForceResult::Refused` have one. It is about
/// the moment of that result: it says nothing about the current state, or about a later
/// transmission. It can't be made or copied.
/// ```
/// use bridge_admin::proto::{ErrorCode, NotRun, Refusal};
/// fn why(not_run: NotRun) -> Refusal { not_run.refusal() }
/// # let _ = ErrorCode::Busy;
/// ```
/// ```compile_fail,E0423
/// use bridge_admin::proto::{ErrorCode, NotRun, Refusal};
/// fn lie(code: ErrorCode) -> NotRun { NotRun(Refusal::Error(code)) }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct NotRun(Refusal);

impl NotRun {
    pub fn refusal(&self) -> Refusal {
        self.0
    }
}

/// Why a reply doesn't say what happened. Only for diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptProblem {
    /// It has no request ID, so it could be about any request.
    NoId,
    /// It is for another request: for example a late one, or a duplicate.
    OtherRequest,
    /// It comes from another daemon run.
    OtherInstance,
    /// `instanceChanged` from the very run that the request was for. Both can't be true.
    SameInstanceChanged,
    /// A success that doesn't fit the request or its arguments.
    WrongAnswer,
    /// A refusal that this command never gets (a bug in the server).
    NotAllowed(Refusal),
    /// A refusal that doesn't say what happened.
    Refusal(Refusal),
}

/// What **one transmission** says. It stays inside this crate, because a single transmission
/// must never be taken for the whole action. Only a request together with its reply gives one.
#[derive(Debug, PartialEq, Eq)]
#[must_use]
#[allow(clippy::large_enum_variant)] // one value per reply, like `CommandResult`
pub(crate) enum Attempt {
    /// The answer to this command.
    Answered(OkResult),
    /// **This transmission** started nothing.
    NotRun(NotRun),
    /// Only for `operationGet`: the operation belongs to another daemon run.
    OperationLost,
    /// It may have run.
    Unconfirmed(AttemptProblem),
}

/// What a reply says, without its data.
enum Verdict {
    Answered,
    NotRun(Refusal),
    OperationLost,
    Unconfirmed(AttemptProblem),
}

/// The one place where a reply is judged. First the ID, then the instance, then the rest.
fn verdict(sent: &SentRequest, reply: &Response) -> Verdict {
    match reply.id {
        None => return Verdict::Unconfirmed(AttemptProblem::NoId),
        Some(id) if id != sent.id => {
            return Verdict::Unconfirmed(AttemptProblem::OtherRequest);
        }
        Some(_) => {}
    }
    if reply.instance_id != sent.instance_id {
        return if matches!(sent.asked, Asked::OperationGet(_)) {
            Verdict::OperationLost
        } else {
            Verdict::Unconfirmed(AttemptProblem::OtherInstance)
        };
    }
    let (rule, refusal) = match &reply.result {
        CommandResult::Ok(ok) if sent.is_answered_by(ok) => return Verdict::Answered,
        CommandResult::Ok(_) => return Verdict::Unconfirmed(AttemptProblem::WrongAnswer),
        // From the same run, this contradicts itself. Nothing is known then, not even that an
        // operation is lost.
        CommandResult::Error(e) if e.code == ErrorCode::InstanceChanged => {
            return Verdict::Unconfirmed(AttemptProblem::SameInstanceChanged);
        }
        CommandResult::Error(e) => (error_rule(sent.asked, e.code), Refusal::Error(e.code)),
        CommandResult::NotStarted(n) => (
            not_started_rule(sent.asked, n.reason),
            Refusal::NotStarted(n.reason),
        ),
    };
    match rule {
        Rule::NotRun => Verdict::NotRun(refusal),
        Rule::Unclear => Verdict::Unconfirmed(AttemptProblem::Refusal(refusal)),
        Rule::NotAllowed => Verdict::Unconfirmed(AttemptProblem::NotAllowed(refusal)),
    }
}

/// Judges a reply together with its request, and uses both up. No data comes out of a reply
/// that doesn't fit.
pub(crate) fn judge_reply(sent: SentRequest, reply: Response) -> Attempt {
    match (verdict(&sent, &reply), reply.result) {
        (Verdict::Answered, CommandResult::Ok(ok)) => Attempt::Answered(ok),
        // Only `Ok` can be `Answered`.
        (Verdict::Answered, _) => Attempt::Unconfirmed(AttemptProblem::WrongAnswer),
        (Verdict::NotRun(refusal), _) => Attempt::NotRun(NotRun(refusal)),
        (Verdict::OperationLost, _) => Attempt::OperationLost,
        (Verdict::Unconfirmed(problem), _) => Attempt::Unconfirmed(problem),
    }
}

/// Whether [`judge_reply`] would give its data.
pub(crate) fn is_answer(sent: &SentRequest, reply: &Response) -> bool {
    matches!(verdict(sent, reply), Verdict::Answered)
}

/// The state in a reply, if the reply is the answer to its request.
fn answered_state<'a>(sent: &SentRequest, reply: &'a Response) -> Option<StateRef<'a>> {
    match &reply.result {
        CommandResult::Ok(ok) if is_answer(sent, reply) => ok.state(),
        _ => None,
    }
}

/// What can be said about a whole [`Action`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "only `NotRun` and `NotSent` mean that the action didn't run"]
pub enum ActionState {
    /// No byte of it has ever been sent.
    NotSent,
    /// **Every** transmission is known to have started nothing.
    NotRun,
    /// At least one has an answer, and none is unknown. See that answer for what it means. It
    /// is **never** "not run", whatever a later transmission says.
    Answered,
    /// The result of at least one isn't known, so it may have run. Later replies don't change
    /// that. Show it with the current state, until the owner decides what to do.
    Unconfirmed,
}

/// Every transmission of **one action by the owner**, such as "revoke this device". A command
/// that can change anything can only be sent with one: see `transport::Session::change` and
/// `transport::Session::force_shutdown`. Their results cover the whole action.
///
/// * [`new`](Self::new) (or [`force_shutdown`](Self::force_shutdown)) is **only for a new action
///   by the owner**: they have seen the current state and any unconfirmed result, and then
///   decide to start. Never use it to try again, also not after an error, in a new session or
///   with a new daemon run. Keep this action for all of that.
/// * If there may have been an earlier attempt that no `Action` knows about, for example before
///   the client was restarted, use [`after_unknown_attempt`](Self::after_unknown_attempt) or
///   [`mark_unconfirmed`](Self::mark_unconfirmed). It starts as unconfirmed, and stays so.
///
/// A transmission counts as unknown **from before its first byte** until its own reply has been
/// judged. So if its future is dropped, times out or panics, the action stays
/// [`ActionState::Unconfirmed`], whatever later attempts say: the first one may have run.
/// Nothing turns that back, not even an operation's outcome, which is shown next to it.
///
/// It only takes transmissions of the same action, and only one at a time. It can't be copied,
/// so there's no older version to go back to. But any code in the same process can simply make a
/// new one, and so forget what was sent. No type can prevent that. **This prevents mistakes. It
/// isn't a security boundary.**
/// ```
/// use bridge_admin::proto::Action;
/// fn keep(action: Action) -> Action { action }
/// ```
/// ```compile_fail,E0599
/// use bridge_admin::proto::Action;
/// fn keep(action: Action) -> Action { action.clone() }
/// ```
#[derive(Debug)]
pub struct Action {
    asked: Asked,
    /// Everything that was sent. The typed client never repeats an ID. If one is repeated, a
    /// reply could belong to either transmission.
    used: Vec<(RequestId, InstanceId)>,
    answered: bool,
    /// The result of at least one transmission isn't known.
    unknown: bool,
    /// The last forced shutdown that is known to be committed.
    committed: Option<ShutdownForced>,
    /// The same for an abandoned shutdown.
    abandoned: Option<ShutdownAbandoned>,
}

/// The transmission belongs to another action. Nothing was recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct OtherAction;

impl Action {
    /// **Only for a new action by the owner.** It keeps no secrets of the command. For a forced
    /// shutdown, use [`force_shutdown`](Self::force_shutdown). For a command that is only a
    /// read, it can't be used.
    pub fn new(cmd: &Command) -> Self {
        Self::of(Asked::of(cmd))
    }

    /// For an action that may have been sent before without an `Action` that still exists. It
    /// is unconfirmed from the start.
    pub fn after_unknown_attempt(cmd: &Command) -> Self {
        let mut action = Self::new(cmd);
        action.mark_unconfirmed();
        action
    }

    /// **Only for a new action by the owner.** It covers every confirmation, whatever its
    /// revision or instance. If there may have been an earlier attempt, call
    /// [`mark_unconfirmed`](Self::mark_unconfirmed) too.
    pub fn force_shutdown() -> Self {
        Self::of(Asked::ShutdownForce(Confirmed {
            revision: UnsavedRevision(SafeU64(0)),
            concerns: ShutdownConcerns::default(),
        }))
    }

    /// **Only for a new action by the owner**, like [`force_shutdown`](Self::force_shutdown):
    /// it covers every confirmation of an abandoned shutdown, whatever it showed.
    pub fn abandon_shutdown() -> Self {
        Self::of(Asked::ShutdownAbandon(None))
    }

    fn of(asked: Asked) -> Self {
        Action {
            asked,
            used: Vec::new(),
            answered: false,
            unknown: false,
            committed: None,
            abandoned: None,
        }
    }

    /// If there may have been an earlier transmission that this doesn't know about. It only
    /// makes the state more cautious.
    pub fn mark_unconfirmed(&mut self) {
        self.unknown = true;
    }

    pub fn state(&self) -> ActionState {
        if self.unknown {
            ActionState::Unconfirmed
        } else if self.answered {
            ActionState::Answered
        } else if self.used.is_empty() {
            ActionState::NotSent
        } else {
            ActionState::NotRun
        }
    }

    /// An operation for **every** transmission, oldest first, also if its reply was lost or it
    /// was refused. Several can be running at once. Ask about each one with
    /// `transport::Session::operation`. None if this kind of command starts no operation. Those
    /// that a lost `Action` sent aren't known.
    pub fn operations(&self) -> impl Iterator<Item = OperationHandle> + '_ {
        self.used
            .iter()
            .filter_map(|(id, instance_id)| OperationHandle::new(self.asked, *id, *instance_id))
    }

    /// The last forced shutdown that this action is known to have committed. Nothing hides it
    /// later.
    pub(crate) fn committed(&self) -> Option<&ShutdownForced> {
        self.committed.as_ref()
    }

    pub(crate) fn covers(&self, sent: &SentRequest) -> bool {
        self.asked.same_action(sent.asked)
    }

    pub(crate) fn is_for(&self, cmd: &Command) -> bool {
        self.asked.same_action(Asked::of(cmd))
    }

    pub(crate) fn is_force_shutdown(&self) -> bool {
        matches!(self.asked, Asked::ShutdownForce(_))
    }

    /// The last abandoned shutdown that this action is known to have committed.
    pub(crate) fn abandoned(&self) -> Option<&ShutdownAbandoned> {
        self.abandoned.as_ref()
    }

    pub(crate) fn is_abandon_shutdown(&self) -> bool {
        matches!(self.asked, Asked::ShutdownAbandon(_))
    }

    /// Call it before the first byte. The action is unconfirmed from here on, unless
    /// [`Transmission::finish`] gets a reply that says more.
    pub(crate) fn begin(&mut self, sent: &SentRequest) -> Result<Transmission<'_>, OtherAction> {
        if !self.covers(sent) {
            return Err(OtherAction);
        }
        let repeated = self.used.iter().any(|(id, _)| *id == sent.id);
        self.used.push((sent.id, sent.instance_id));
        let unknown_before = self.unknown || repeated;
        self.unknown = true;
        Ok(Transmission {
            action: self,
            unknown_before,
        })
    }
}

/// One transmission that is in progress. Dropping it leaves the action unconfirmed.
#[must_use = "dropping it leaves the action unconfirmed"]
pub(crate) struct Transmission<'a> {
    action: &'a mut Action,
    unknown_before: bool,
}

impl Transmission<'_> {
    /// Never clears what earlier transmissions left unknown.
    pub(crate) fn finish(self, sent: &SentRequest, reply: &Response) {
        match verdict(sent, reply) {
            Verdict::Answered => {
                self.action.answered = true;
                match &reply.result {
                    CommandResult::Ok(OkResult::ShutdownForced(forced)) => {
                        self.action.committed = Some(forced.clone());
                    }
                    CommandResult::Ok(OkResult::ShutdownAbandoned(abandoned)) => {
                        self.action.abandoned = Some(*abandoned);
                    }
                    _ => {}
                }
            }
            Verdict::NotRun(_) => {}
            Verdict::OperationLost | Verdict::Unconfirmed(_) => return,
        }
        self.action.unknown = self.unknown_before;
    }
}

/// An operation that a request may have started, in the daemon run that it was sent to. Other
/// runs don't know it, so asking one about it gives [`OperationStatus::Lost`]. The client gets
/// it before sending (see `transport::PreparedChange::operation`) or from its [`Action`]. The
/// server gets it from [`StoredRequest::operation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationHandle {
    instance_id: InstanceId,
    operation_id: OperationId,
    asked: Asked,
}

impl OperationHandle {
    /// `None` if the request doesn't start an operation.
    pub(crate) fn of(sent: &SentRequest) -> Option<Self> {
        Self::new(sent.asked, sent.id, sent.instance_id)
    }

    fn new(asked: Asked, id: RequestId, instance_id: InstanceId) -> Option<Self> {
        asked.starts_operation().then(|| OperationHandle {
            instance_id,
            operation_id: OperationId::from_uuid(id.as_uuid()),
            asked,
        })
    }

    pub fn instance_id(&self) -> InstanceId {
        self.instance_id
    }

    pub fn operation_id(&self) -> OperationId {
        self.operation_id
    }

    /// The request that asks about it, in the operation's own daemon run.
    pub(crate) fn request(&self, id: RequestId) -> (Request, SentRequest) {
        let request = Request {
            id,
            instance_id: self.instance_id,
            cmd: Command::OperationGet(OperationRef {
                operation_id: self.operation_id,
            }),
        };
        let mut sent = SentRequest::of(&request);
        sent.expected = Expected::OutcomeOf(self.asked);
        (request, sent)
    }
}

/// What is known about an operation. Nothing here ever means "didn't run".
#[derive(Debug, PartialEq, Eq)]
#[must_use = "only `Done` has a result"]
pub enum OperationStatus {
    Running,
    /// It has an outcome that the operation's own command can have, and what is known about a
    /// storage error. Look at both.
    Done(OperationDone),
    /// This daemon run doesn't know it. It may have been evicted: result not confirmed.
    Unknown,
    /// It belongs to another daemon run: result not confirmed (`operationLost`).
    Lost,
    /// This question got no usable answer. Asking again is harmless.
    NoAnswer(AttemptProblem),
}

impl From<Attempt> for OperationStatus {
    fn from(attempt: Attempt) -> Self {
        match attempt {
            Attempt::Answered(OkResult::OperationRunning(_)) => OperationStatus::Running,
            Attempt::Answered(OkResult::OperationDone(done)) => OperationStatus::Done(done),
            Attempt::Answered(OkResult::OperationUnknown(_)) => OperationStatus::Unknown,
            Attempt::OperationLost => OperationStatus::Lost,
            // Not another kind of answer: `accepts` has already checked that.
            Attempt::Answered(_) => OperationStatus::NoAnswer(AttemptProblem::WrongAnswer),
            // The question didn't run. That says nothing about the operation.
            Attempt::NotRun(n) => OperationStatus::NoAnswer(AttemptProblem::Refusal(n.0)),
            Attempt::Unconfirmed(problem) => OperationStatus::NoAnswer(problem),
        }
    }
}

/// The result of a **read**. It has no "not run": reading changes nothing, so asking again is
/// harmless, and a read that got no answer says nothing about any action.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "only `Answered` has data"]
#[allow(clippy::large_enum_variant)] // one value per reply, like `CommandResult`
pub enum ReadResult {
    /// The answer to this read. Say what it says and nothing more.
    Answered(OkResult),
    NoAnswer(AttemptProblem),
}

impl From<Attempt> for ReadResult {
    fn from(attempt: Attempt) -> Self {
        match attempt {
            Attempt::Answered(ok) => ReadResult::Answered(ok),
            Attempt::NotRun(n) => ReadResult::NoAnswer(AttemptProblem::Refusal(n.0)),
            Attempt::OperationLost => ReadResult::NoAnswer(AttemptProblem::OtherInstance),
            Attempt::Unconfirmed(problem) => ReadResult::NoAnswer(problem),
        }
    }
}

// ------------------------------------------------------------------------------------------
// Repeated request IDs (server)
// ------------------------------------------------------------------------------------------

/// The most `pairingStart`, `pairingApprove` and `emergencyUnlock` requests that a
/// [`StoredRequests`] table keeps (design section 3). They are the only commands that can be
/// refused with `tooManyOperations`, which a full table means for them. Locks and revocations
/// are never in this part: see [`MAX_LOCKS_AND_REVOCATIONS`].
pub const MAX_STORED_REQUESTS: usize = 256;

/// The most `emergencyLock` and `deviceRevoke` requests that a [`StoredRequests`] table keeps,
/// apart from the others. **They are never refused because of this** (appendices A15 and A27):
/// when it is full, a new one evicts the request whose operation ended first, or, if none has
/// ended, the oldest one. They have no secret, so nothing has to be wiped.
///
/// What an eviction means for them: `operationGet` gets `operationUnknown`, which the client
/// shows as "unconfirmed", never as "not locked" or "not revoked". A repeat of the evicted ID is
/// taken for a new request and runs again. For these two that only applies the lock or the
/// revocation once more (or finds it applied), so it can't undo anything.
pub const MAX_LOCKS_AND_REVOCATIONS: usize = 256;

/// How long a stored approval keeps its code after its operation has ended, so that an exact
/// repeat of it is still recognised as [`Repeat::Same`]. No entry is evicted before it either.
/// It must be at least [`transport::MAX_TOTAL`]: no call of the typed client lasts longer, and
/// the client never repeats a request ID by itself. (A test in `transport` checks that, because
/// this file is also compiled without it.) After it, a repeat is [`Repeat::CannotCompare`],
/// which never says "not run".
///
/// [`transport::MAX_TOTAL`]: crate::transport::MAX_TOTAL
pub const REPLAY_WINDOW: Duration = Duration::from_secs(60);

/// The longest that a stored approval keeps its code **while its operation hasn't ended**,
/// counted from when it was stored. Twice [`REPLAY_WINDOW`]: a client repeats a request only
/// within one call, so every honest repeat comes long before. The daemon has the code of its
/// own pairing anyway, so wiping this copy only means that a later repeat is
/// [`Repeat::CannotCompare`] (`idConflict`), never "not run". It is the limit for an operation
/// that never ends, or whose end is never reported (see [`StoredRequests::ended`]).
pub const MAX_CODE_AGE: Duration = Duration::from_secs(2 * REPLAY_WINDOW.as_secs());

/// A request that the server has accepted, kept with its operation to recognise repeats. It
/// takes over the request instead of copying it, so there's no second copy of a SAS. It can't be
/// copied or printed, and only a [`StoredRequests`] table makes one. **Never store a refused
/// request.** A `shutdownForce` is stored in a [`ForceRecord`] instead.
///
/// # How long to keep the code
/// Until [`wipe_code`](Self::wipe_code), it compares the **whole** command, so it has to keep
/// the SAS of an approval. The table wipes it once the operation has ended and
/// [`REPLAY_WINDOW`] is over, [`MAX_CODE_AGE`] after it was stored if the operation hasn't
/// ended by then, or when the entry is evicted or dropped. It can be wiped earlier. All of this
/// happens only when the table is called: see [`StoredRequests`].
///
/// What is left then, and all that the server needs for a late repeat, is: the request ID, the
/// instance ID, the kind of command, its IDs and other arguments that aren't secret (for an
/// approval: the session ID and the pairing ID), and the operation's outcome, which the server
/// keeps next to this. There is **no digest of the code**. It has only six digits, so anyone
/// who can read a digest can try them all.
///
/// Without the code, nobody can tell whether a late approval with the same IDs has the same
/// code. That is [`Repeat::CannotCompare`]. The reply is `idConflict`, which says that an
/// operation with this ID exists and may have run. It never says that it didn't. Nothing is
/// started, and `operationGet` still gives the stored outcome. Once the entry has been evicted,
/// that is `operationUnknown`, which doesn't mean "didn't run" either.
///
/// **A crash dump of the server may contain the code** while it is kept. Copies made by serde or
/// by the pipe may be in it even later. See `docs/security/THREAT_MODEL.md`.
/// ```
/// use bridge_admin::proto::StoredRequest;
/// fn keep(stored: StoredRequest) -> StoredRequest { stored }
/// ```
/// ```compile_fail,E0599
/// use bridge_admin::proto::StoredRequest;
/// fn keep(stored: StoredRequest) -> StoredRequest { stored.clone() }
/// ```
/// Only the table makes one, so the limit can't be passed by:
/// ```compile_fail,E0624
/// use bridge_admin::proto::{Request, StoredRequest};
/// fn keep(request: Request) -> StoredRequest { StoredRequest::new(request) }
/// ```
pub struct StoredRequest {
    sent: SentRequest,
    /// `None` once the code has been wiped.
    cmd: Option<Command>,
}

/// How a new request relates to a stored one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "only `Same` may get the stored operation"]
pub enum Repeat {
    /// For another daemon run: `instanceChanged`. The server must check this first, anyway.
    OtherInstance,
    OtherId,
    /// The same ID, command and arguments. Reply as to the first one, and start nothing.
    Same,
    /// The same ID with another command or other arguments: `idConflict`. Start nothing.
    Conflict,
    /// The same ID and the same approval, but the code has been wiped. Also `idConflict`. Start
    /// nothing. **The stored operation may have run.**
    CannotCompare,
}

/// What a server may read of a stored command, to run it. Unlike a [`Command`], an approval in
/// here can't be cloned, serialised or printed, so the code can't be copied by accident. Its
/// code is only a `&str`, for the daemon's own comparison. **Never keep a copy of it** that
/// isn't wiped, and never log it.
/// ```
/// use bridge_admin::proto::{Command, StoredCommand};
/// fn other(cmd: StoredCommand<'_>) -> Option<Command> {
///     match cmd { StoredCommand::Other(cmd) => Some(cmd.clone()), _ => None }
/// }
/// ```
/// ```compile_fail,E0599
/// use bridge_admin::proto::{Command, StoredCommand};
/// fn other(cmd: StoredCommand<'_>) -> Option<Command> {
///     match cmd { StoredCommand::Approval(approval) => Some(approval.clone()), _ => None }
/// }
/// ```
#[derive(Debug)]
pub enum StoredCommand<'a> {
    /// `pairingApprove`, with the code.
    Approval(StoredApproval<'a>),
    /// Every other command. None of them has a secret.
    Other(&'a Command),
}

/// A stored approval, exactly as the owner was shown it. See [`StoredCommand`].
pub struct StoredApproval<'a>(&'a Shown);

impl StoredApproval<'_> {
    pub fn session_id(&self) -> SessionId {
        self.0.session_id
    }
    pub fn pairing_id(&self) -> PairingId {
        self.0.pairing_id
    }
    pub fn device_spki_fingerprint(&self) -> &Fingerprint {
        &self.0.device_spki_fingerprint
    }
    pub fn device_name(&self) -> &DisplayName {
        &self.0.device_name
    }
    pub fn platform(&self) -> Platform {
        self.0.platform
    }
    /// The six digits. Only to compare them in the daemon, in constant time. Don't log them,
    /// and don't copy them into anything that isn't wiped.
    pub fn sas(&self) -> &str {
        self.0.sas.expose()
    }
}

impl fmt::Debug for StoredApproval<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredApproval")
    }
}

impl StoredRequest {
    /// Only for [`StoredRequests::insert`].
    pub(crate) fn new(request: Request) -> Self {
        StoredRequest {
            sent: SentRequest::of(&request),
            cmd: Some(request.cmd),
        }
    }

    pub fn id(&self) -> RequestId {
        self.sent.id
    }

    /// For running the command without another copy. `None` once its code has been wiped.
    /// Read it right after [`StoredRequests::insert`]: an approval's code is gone
    /// [`MAX_CODE_AGE`] after it was stored, also while its operation is running.
    pub fn command(&self) -> Option<StoredCommand<'_>> {
        Some(match self.cmd.as_ref()? {
            Command::PairingApprove(approve) => {
                StoredCommand::Approval(StoredApproval(&approve.shown))
            }
            other => StoredCommand::Other(other),
        })
    }

    /// What `transport::ServerSession::reply_done` needs. It has no secrets. `None` if this kind
    /// of command starts no operation.
    pub fn operation(&self) -> Option<OperationHandle> {
        OperationHandle::of(&self.sent)
    }

    pub fn has_code(&self) -> bool {
        matches!(self.cmd, Some(Command::PairingApprove(_)))
    }

    /// Wipes the SAS of an approval now, and drops the rest of its command. It changes nothing
    /// for other commands, and nothing if it's called again.
    pub fn wipe_code(&mut self) {
        if self.has_code() {
            self.cmd = None;
        }
    }

    /// SAS codes are compared in constant time.
    pub fn compare(&self, request: &Request) -> Repeat {
        if request.instance_id != self.sent.instance_id {
            return Repeat::OtherInstance;
        }
        if request.id != self.sent.id {
            return Repeat::OtherId;
        }
        match &self.cmd {
            Some(cmd) if *cmd == request.cmd => Repeat::Same,
            None if Asked::of(&request.cmd) == self.sent.asked => Repeat::CannotCompare,
            Some(_) | None => Repeat::Conflict,
        }
    }
}

impl fmt::Debug for StoredRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StoredRequest")
    }
}

/// Why a request wasn't stored. It was dropped, and an approval's code with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NotStored {
    /// Only for `pairingStart`, `pairingApprove` and `emergencyUnlock`: [`MAX_STORED_REQUESTS`]
    /// of them are stored, and none can be evicted, because each one's operation is running or
    /// ended less than [`REPLAY_WINDOW`] ago. Refuse the request with `tooManyOperations`
    /// before starting anything. **Locks and revocations never get this.**
    #[error("the table is full of operations that are running or may still be repeated")]
    Full,
    /// A request with this ID is stored. Look it up with [`StoredRequests::find`] first.
    #[error("a request with this ID is stored")]
    SameId,
    /// A `shutdownForce` or `shutdownAbandon`: its commit is kept in a [`ForceRecord`] or an
    /// [`AbandonRecord`].
    #[error("a forced or abandoned shutdown isn't stored here")]
    ForcedShutdown,
    /// **Not a refusal.** The command starts no operation, so nothing is kept for it: run it.
    /// A repeat of it runs again. None of these commands can undo what an earlier one did.
    #[error("this command starts no operation, so it isn't stored")]
    NoOperation,
}

/// The server's table of accepted requests that start an operation, to recognise repeats and to
/// answer `operationGet`. It has two parts, each with its memory taken at once, which never
/// grows:
/// - `pairingStart`, `pairingApprove` and `emergencyUnlock`: at most [`MAX_STORED_REQUESTS`].
///   When it is full, a new one evicts the entry whose operation ended first, **but only one
///   that ended at least [`REPLAY_WINDOW`] ago**. Evicting a newer one would let an exact
///   repeat run a second time. If there is none, the new one is [`NotStored::Full`]
///   (`tooManyOperations`).
/// - `emergencyLock` and `deviceRevoke`: at most [`MAX_LOCKS_AND_REVOCATIONS`], and **never
///   refused**. See there for what an eviction means for them.
///
/// Requests that start no operation aren't stored ([`NotStored::NoOperation`]), and a forced
/// shutdown has its [`ForceRecord`].
///
/// # Times
/// Every call takes `now`, and none of them waits. Ages are worked out from `now` on each call.
/// For an entry that was stored or ended after `now` (a stale `now`), the age is 0. So a stale
/// `now` can only make entries look younger: it never causes an eviction or ends the replay
/// window early. It can only keep a code for longer.
///
/// **Every call first wipes the code of each approval whose operation ended at least
/// [`REPLAY_WINDOW`] ago, or that was stored [`MAX_CODE_AGE`] ago and hasn't ended.** Nothing
/// is wiped while nobody calls the table, so a code can stay in memory for longer than that.
/// **The server (S4) must call [`wipe_expired`](Self::wipe_expired) from a timer of its own**,
/// for example every few seconds, whether or not any request comes. Dropping the table wipes
/// every code.
///
/// # Ending operations
/// The table only knows what it is told. **Call [`ended`](Self::ended) on every way that an
/// operation can end**: with its outcome, with an error, when its task is cancelled or
/// dropped, and when it panics (for example from a guard's `Drop`). If it is never called:
/// - the entry is never evicted. In the first part, enough of them make every later
///   `pairingStart`, `pairingApprove` and `emergencyUnlock` `tooManyOperations` until the
///   daemon restarts. In the second part they are evicted like the others, so locks and
///   revocations still work;
/// - an approval keeps its code until [`MAX_CODE_AGE`] has passed, instead of
///   [`REPLAY_WINDOW`] after its end.
///
/// It can't see that the daemon has really finished, and it can't keep the server from holding
/// a copy of a command somewhere else.
pub struct StoredRequests {
    /// The limited part.
    entries: Vec<StoredEntry>,
    /// Locks and revocations.
    never_refused: Vec<StoredEntry>,
}

struct StoredEntry {
    request: StoredRequest,
    /// When it was stored.
    stored: Instant,
    /// When its operation ended, if it has.
    ended: Option<Instant>,
}

impl StoredEntry {
    /// How long ago `then` was. A stale `now` gives 0.
    fn since(now: Instant, then: Instant) -> Duration {
        now.saturating_duration_since(then)
    }

    /// Whether an exact repeat may still come, so that it must be recognised.
    fn may_be_repeated(&self, now: Instant) -> bool {
        self.ended
            .is_none_or(|ended| Self::since(now, ended) < REPLAY_WINDOW)
    }

    /// Whether its code must be gone by `now`.
    fn code_expired(&self, now: Instant) -> bool {
        match self.ended {
            Some(ended) => Self::since(now, ended) >= REPLAY_WINDOW,
            None => Self::since(now, self.stored) >= MAX_CODE_AGE,
        }
    }
}

impl Default for StoredRequests {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for StoredRequests {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "StoredRequests({} + {})",
            self.entries.len(),
            self.never_refused.len()
        )
    }
}

impl StoredRequests {
    /// Takes the memory for all [`MAX_STORED_REQUESTS`] and [`MAX_LOCKS_AND_REVOCATIONS`]
    /// entries now.
    pub fn new() -> Self {
        StoredRequests {
            entries: Vec::with_capacity(MAX_STORED_REQUESTS),
            never_refused: Vec::with_capacity(MAX_LOCKS_AND_REVOCATIONS),
        }
    }

    /// How many are stored, in both parts.
    pub fn len(&self) -> usize {
        self.entries.len() + self.never_refused.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn all(&self) -> impl Iterator<Item = &StoredEntry> {
        self.entries.iter().chain(&self.never_refused)
    }

    /// The request with this ID, if it is stored. Compare a new request with it
    /// ([`StoredRequest::compare`]) before anything else.
    pub fn find(&mut self, id: RequestId, now: Instant) -> Option<&StoredRequest> {
        self.wipe_expired(now);
        let entry = self.all().find(|e| e.request.id() == id)?;
        Some(&entry.request)
    }

    /// Stores an accepted request. Call it before the command starts anything, and only once
    /// it has passed every check. If its part is full, an entry may be evicted (see
    /// [`StoredRequests`]): its ID is returned, so that the server can forget its outcome too.
    /// `emergencyLock` and `deviceRevoke` are never [`NotStored::Full`].
    pub fn insert(
        &mut self,
        request: Request,
        now: Instant,
    ) -> Result<Option<RequestId>, NotStored> {
        self.wipe_expired(now);
        if matches!(
            request.cmd,
            Command::ShutdownForce(_) | Command::ShutdownAbandon(_)
        ) {
            return Err(NotStored::ForcedShutdown);
        }
        if self.all().any(|e| e.request.id() == request.id) {
            return Err(NotStored::SameId);
        }
        let (part, max, evict) = match Asked::of(&request.cmd).kept() {
            Kept::Nowhere => return Err(NotStored::NoOperation),
            Kept::Limited => (&mut self.entries, MAX_STORED_REQUESTS, false),
            Kept::NeverRefused => (&mut self.never_refused, MAX_LOCKS_AND_REVOCATIONS, true),
        };
        let mut evicted = None;
        if part.len() >= max {
            let n = Self::to_evict(part, now, evict).ok_or(NotStored::Full)?;
            evicted = Some(part.swap_remove(n).request.id());
        }
        part.push(StoredEntry {
            request: StoredRequest::new(request),
            stored: now,
            ended: None,
        });
        Ok(evicted)
    }

    /// Whether [`insert`](Self::insert) would store `request` at `now`, **without storing it**
    /// (design appendix A30.4). The server checks this first, then lets the daemon accept the
    /// command, then inserts, all under the table's mutex: so a command that the daemon has
    /// accepted is never refused afterwards because the table is full. The answer only holds
    /// while nobody else changes the table. Like every call, it first wipes expired codes.
    pub fn can_insert(&mut self, request: &Request, now: Instant) -> Result<(), NotStored> {
        self.wipe_expired(now);
        if matches!(
            request.cmd,
            Command::ShutdownForce(_) | Command::ShutdownAbandon(_)
        ) {
            return Err(NotStored::ForcedShutdown);
        }
        if self.all().any(|e| e.request.id() == request.id) {
            return Err(NotStored::SameId);
        }
        let (part, max, evict) = match Asked::of(&request.cmd).kept() {
            Kept::Nowhere => return Err(NotStored::NoOperation),
            Kept::Limited => (&self.entries, MAX_STORED_REQUESTS, false),
            Kept::NeverRefused => (&self.never_refused, MAX_LOCKS_AND_REVOCATIONS, true),
        };
        if part.len() >= max && Self::to_evict(part, now, evict).is_none() {
            return Err(NotStored::Full);
        }
        Ok(())
    }

    /// The entry to evict from a full part. The one whose operation ended first, if that was at
    /// least [`REPLAY_WINDOW`] ago. Otherwise none, unless `always`: then the one that ended
    /// first, or if none has, the one stored first.
    fn to_evict(part: &[StoredEntry], now: Instant, always: bool) -> Option<usize> {
        let ended = part.iter().enumerate();
        let ended = ended.filter_map(|(n, e)| Some((e.ended?, n))).min();
        match ended {
            Some((_, n)) if !part[n].may_be_repeated(now) => Some(n),
            Some((_, n)) if always => Some(n),
            _ if always => {
                let stored = part.iter().enumerate();
                stored.min_by_key(|(_, e)| e.stored).map(|(n, _)| n)
            }
            _ => None,
        }
    }

    /// The operation of this request has ended, now: with its outcome, an error, a cancellation
    /// or a panic. From now on, its code is kept for [`REPLAY_WINDOW`] at most. `false` if it
    /// isn't stored. Calling it again changes nothing.
    pub fn ended(&mut self, id: RequestId, now: Instant) -> bool {
        self.wipe_expired(now);
        let mut all = self.entries.iter_mut().chain(&mut self.never_refused);
        let Some(entry) = all.find(|e| e.request.id() == id) else {
            return false;
        };
        entry.ended.get_or_insert(now);
        true
    }

    /// Wipes the code of every approval whose operation ended at least [`REPLAY_WINDOW`] before
    /// `now`, or that was stored at least [`MAX_CODE_AGE`] before it and hasn't ended. It keeps
    /// the rest of the entry. **Call it from a timer too** (see [`StoredRequests`]).
    pub fn wipe_expired(&mut self, now: Instant) {
        // Only the limited part holds approvals, but this doesn't rely on it.
        for entry in self.entries.iter_mut().chain(&mut self.never_refused) {
            if entry.code_expired(now) {
                entry.request.wipe_code();
            }
        }
    }
}

// ------------------------------------------------------------------------------------------
// Forced shutdown: the client's side
// ------------------------------------------------------------------------------------------

/// What a [`ForceWarningScreen`] must say, whatever the state is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForceRisk {
    /// Unsaved locks may be lifted by a restart.
    LocksMayBeLifted,
    /// Revoked devices may be able to connect again after a restart.
    RevokedDevicesMayReturn,
    /// The results of running writes aren't known. They may even finish just before the exit.
    RunningWritesUnknown,
    /// A forced shutdown saves nothing. There may be no audit entry either.
    NothingIsSaved,
}

impl ForceRisk {
    pub const ALL: [Self; 4] = [
        Self::LocksMayBeLifted,
        Self::RevokedDevicesMayReturn,
        Self::RunningWritesUnknown,
        Self::NothingIsSaved,
    ];
}

/// Shows a warning to the owner. **Every method must put its part on the screen**, or return an
/// error. [`ForceWarning::show`] calls all of them in this order. None has a default, so a
/// screen that leaves out a part doesn't compile. (It can still ignore what it gets: this is
/// against mistakes only.)
/// ```
/// use bridge_admin::proto::*;
/// struct Screen;
/// impl ForceWarningScreen for Screen {
///     type Error = std::convert::Infallible;
///     fn risk(&mut self, _: ForceRisk) -> Result<(), Self::Error> { Ok(()) }
///     fn counts(&mut self, _: &UnsavedCounts) -> Result<(), Self::Error> { Ok(()) }
///     fn items(&mut self, _: &[UnsavedItem], _omitted: u64) -> Result<(), Self::Error> { Ok(()) }
///     fn running(&mut self, _: &[RunningOperations]) -> Result<(), Self::Error> { Ok(()) }
///     fn saving(&mut self, _: SavingStopped) -> Result<(), Self::Error> { Ok(()) }
///     fn concerns(&mut self, _: &ShutdownConcerns) -> Result<(), Self::Error> { Ok(()) }
///     fn observed(&mut self, _: Option<&UnsavedObserved>, _: std::time::Instant)
///         -> Result<(), Self::Error> { Ok(()) }
/// }
/// ```
/// The same without the items:
/// ```compile_fail,E0046
/// use bridge_admin::proto::*;
/// struct Screen;
/// impl ForceWarningScreen for Screen {
///     type Error = std::convert::Infallible;
///     fn risk(&mut self, _: ForceRisk) -> Result<(), Self::Error> { Ok(()) }
///     fn counts(&mut self, _: &UnsavedCounts) -> Result<(), Self::Error> { Ok(()) }
///     fn running(&mut self, _: &[RunningOperations]) -> Result<(), Self::Error> { Ok(()) }
///     fn saving(&mut self, _: SavingStopped) -> Result<(), Self::Error> { Ok(()) }
///     fn concerns(&mut self, _: &ShutdownConcerns) -> Result<(), Self::Error> { Ok(()) }
///     fn observed(&mut self, _: Option<&UnsavedObserved>, _: std::time::Instant)
///         -> Result<(), Self::Error> { Ok(()) }
/// }
/// ```
/// Nor without what the revision doesn't cover:
/// ```compile_fail,E0046
/// use bridge_admin::proto::*;
/// struct Screen;
/// impl ForceWarningScreen for Screen {
///     type Error = std::convert::Infallible;
///     fn risk(&mut self, _: ForceRisk) -> Result<(), Self::Error> { Ok(()) }
///     fn counts(&mut self, _: &UnsavedCounts) -> Result<(), Self::Error> { Ok(()) }
///     fn items(&mut self, _: &[UnsavedItem], _omitted: u64) -> Result<(), Self::Error> { Ok(()) }
///     fn running(&mut self, _: &[RunningOperations]) -> Result<(), Self::Error> { Ok(()) }
///     fn saving(&mut self, _: SavingStopped) -> Result<(), Self::Error> { Ok(()) }
///     fn observed(&mut self, _: Option<&UnsavedObserved>, _: std::time::Instant)
///         -> Result<(), Self::Error> { Ok(()) }
/// }
/// ```
pub trait ForceWarningScreen {
    type Error;
    /// Called once for each of [`ForceRisk::ALL`].
    fn risk(&mut self, risk: ForceRisk) -> Result<(), Self::Error>;
    /// By kind and by state. Never show `unknown` as saved or as not saved.
    fn counts(&mut self, counts: &UnsavedCounts) -> Result<(), Self::Error>;
    /// `omitted` others aren't listed. Show that number if it isn't 0.
    fn items(&mut self, items: &[UnsavedItem], omitted: u64) -> Result<(), Self::Error>;
    /// Empty: none is running.
    fn running(&mut self, running: &[RunningOperations]) -> Result<(), Self::Error>;
    /// Only [`SavingStopped::Stopped`] is certain. Never show the others as "saving works".
    fn saving(&mut self, saving: SavingStopped) -> Result<(), Self::Error>;
    /// **Part of what the owner confirms**, although the revision doesn't cover it: if any of
    /// it changes before the commit, nothing is forced. Show each part: whether a result is
    /// uncertain, whether the rollback protection is behind, how many audit entries of rejected
    /// pairings are missing and may be missing, and whether the shutdown task failed. `false`
    /// and 0 are no proof that everything is saved.
    fn concerns(&mut self, concerns: &ShutdownConcerns) -> Result<(), Self::Error>;
    /// **Not part of what the owner confirms**, so show it apart from the rest. Always show when
    /// it was read (`read_at`), and that it may have changed since. `None` is "unknown", not
    /// "none" or 0.
    fn observed(
        &mut self,
        observed: Option<&UnsavedObserved>,
        read_at: Instant,
    ) -> Result<(), Self::Error>;
}

/// Why a state can't be used for a [`ForceWarning`]. Don't offer a forced shutdown then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoWarning {
    /// The reply isn't the answer to its request, or has no state in it.
    NoState,
    /// Only `draining`, `blockedUnsaved` and `closing` can be forced, and only while the store
    /// hasn't closed.
    WrongLifecycle,
    NothingUnsaved,
    /// The warning wouldn't be complete.
    NoDetails(NoDetails),
    /// The lock's save state is unknown, because the values don't fit together.
    UnclearLock(UnclearLock),
    /// The number of running operations isn't known, or the revision can't go up any more.
    Inexact,
}

/// Everything that the owner must see before they decide, from one state reply. It never
/// changes. It can only be shown, and that uses it up. Only `transport::Reply::force_warning`
/// makes one.
///
/// It can't be confirmed before it has been shown:
/// ```
/// use bridge_admin::proto::{ForceConfirmation, ForceWarning, ShownWarning};
/// fn confirm(warning: ShownWarning) -> ForceConfirmation { warning.confirm() }
/// # let _: Option<ForceWarning> = None;
/// ```
/// ```compile_fail,E0599
/// use bridge_admin::proto::{ForceConfirmation, ForceWarning, ShownWarning};
/// fn confirm(warning: ForceWarning) -> ForceConfirmation { warning.confirm() }
/// # let _: Option<ShownWarning> = None;
/// ```
#[derive(Debug)]
#[must_use = "it does nothing until it is shown"]
pub struct ForceWarning {
    instance_id: InstanceId,
    /// Of the reply, to tell newer states from older ones.
    seq: SafeU64,
    read_at: Instant,
    /// Consistent and complete: `new` has checked it.
    state: StateParts,
    details: UnsavedDetails,
    /// The only commit that the owner will have confirmed.
    commit: ShutdownForced,
}

/// Only a shutdown that has begun and whose store hasn't closed can be forced. No wildcard: a new
/// lifecycle doesn't compile until someone has decided.
fn can_be_forced(lifecycle: &Label<Lifecycle>, unsaved: &UnsavedView) -> bool {
    match lifecycle.known() {
        Some(Lifecycle::Draining | Lifecycle::BlockedUnsaved | Lifecycle::Closing) => {
            !unsaved.store_closed
        }
        Some(
            Lifecycle::Running
            | Lifecycle::Closed
            | Lifecycle::ClosedProtectionBehind
            | Lifecycle::ClosedSavingFailed
            | Lifecycle::ClosedUnsaved
            | Lifecycle::Forced
            | Lifecycle::Abandoned,
        )
        | None => false,
    }
}

impl ForceWarning {
    pub(crate) fn new(
        sent: &SentRequest,
        reply: &Response,
        read_at: Instant,
    ) -> Result<Self, NoWarning> {
        let state = answered_state(sent, reply).ok_or(NoWarning::NoState)?;
        if !can_be_forced(state.lifecycle, state.unsaved) {
            return Err(NoWarning::WrongLifecycle);
        }
        let view = state.unsaved;
        let details = view.details().map_err(NoWarning::NoDetails)?;
        if let LockPersistence::Unclear(why) = state.lock().persistence {
            return Err(NoWarning::UnclearLock(why));
        }
        if view.count.get() == 0 {
            return Err(NoWarning::NothingUnsaved);
        }
        let commit = ShutdownForced::from_view(view).ok_or(NoWarning::Inexact)?;
        Ok(ForceWarning {
            instance_id: reply.instance_id,
            seq: reply.seq,
            read_at,
            details: details.clone(),
            state: state.to_parts(),
            commit,
        })
    }

    /// Shows all of it. If any part can't be shown, the warning is used up. Read the state
    /// again then, and start from the beginning.
    pub fn show<S: ForceWarningScreen>(self, screen: &mut S) -> Result<ShownWarning, S::Error> {
        self.draw(screen)?;
        Ok(ShownWarning {
            warning: self,
            shown_at: Instant::now(),
        })
    }

    fn draw<S: ForceWarningScreen>(&self, screen: &mut S) -> Result<(), S::Error> {
        let view = &self.state.unsaved;
        for risk in ForceRisk::ALL {
            screen.risk(risk)?;
        }
        screen.counts(self.details.counts())?;
        screen.items(self.details.items(), self.details.items_omitted())?;
        screen.running(self.details.running_operations())?;
        screen.saving(view.saving_stopped())?;
        screen.concerns(&view.concerns())?;
        screen.observed(view.observed(), self.read_at)
    }

    /// Whether this state, from the same daemon run, replaces what the warning shows.
    fn is_replaced_by(&self, seq: SafeU64, state: StateRef<'_>) -> bool {
        seq > self.seq && !(state.can_be_confirmed() && state.same_covered(self.state.as_ref()))
    }
}

/// A newer state, or another daemon run, has replaced what the owner was shown. The old warning
/// is gone. Read the state again, show **all** of it, and ask again. Never do that by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the state that the owner was shown has changed")]
pub struct WarningChanged;

/// A warning that was shown in full. What it shows is fixed. Dropping it cancels.
///
/// **Check it against every state that any session receives.** Let all sessions share one
/// [`StateLog`]. Call [`check`](Self::check) each time one of them has received a state, and
/// again just before [`confirm`](Self::confirm). Sending needs the same log, and checks it once
/// more. There is no way to check it against one reply alone. There is no minimum display time
/// and no timer. None of this replaces the daemon's own check, which is one step with the
/// commit.
#[derive(Debug)]
#[must_use = "dropping it cancels"]
pub struct ShownWarning {
    warning: ForceWarning,
    shown_at: Instant,
}

impl ShownWarning {
    /// For a screen that is drawn again and again: the same content each time.
    pub fn show_again<S: ForceWarningScreen>(&self, screen: &mut S) -> Result<(), S::Error> {
        self.warning.draw(screen)
    }

    pub fn instance_id(&self) -> InstanceId {
        self.warning.instance_id
    }

    /// When the client received the state.
    pub fn read_at(&self) -> Instant {
        self.warning.read_at
    }

    /// When it was shown in full for the first time.
    pub fn shown_at(&self) -> Instant {
        self.shown_at
    }

    /// Only gives the warning back if no state in the log has replaced it. Otherwise, the old
    /// one is gone, and the owner must see the new state and decide again.
    pub fn check(self, log: &StateLog) -> Result<Self, WarningChanged> {
        if log.replaces(&self.warning) {
            Err(WarningChanged)
        } else {
            Ok(self)
        }
    }

    /// The owner has confirmed exactly this, as appendix A14 requires. **This checks none of
    /// it**: see there for what the GUI and the CLI must do first.
    pub fn confirm(self) -> ForceConfirmation {
        ForceConfirmation(self)
    }
}

/// The newest state that a client's sessions have received. Make one for the whole client:
/// `transport::Session::open` can't open a session without it, so every session records its
/// states there by itself, from its first reply on (appendices A25 and A27). `force_shutdown`
/// and [`ShownWarning::check`] can't be called without it either, and `force_shutdown` sends
/// nothing with another log than the session's. Clones are the same log.
///
/// Types can't prove that a client makes only one: a second log for some of its sessions
/// would hide their states from the others.
///
/// It holds no pairing data. If a panic ever interrupted it, it replaces every warning.
#[derive(Clone, Default)]
pub struct StateLog(Arc<Mutex<Logged>>);

#[derive(Default)]
struct Logged {
    newest: Option<LoggedState>,
    /// When a state last came from another run than the one before it.
    run_changed_at: Option<Instant>,
}

#[derive(Clone)]
struct LoggedState {
    instance_id: InstanceId,
    seq: SafeU64,
    read_at: Instant,
    /// Every known state from this `seq` on is like this one.
    same_since: u64,
    state: StateParts,
}

impl fmt::Debug for StateLog {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StateLog")
    }
}

impl StateLog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records the state in a reply, if the reply is the answer to its request and has one.
    pub(crate) fn record(&self, sent: &SentRequest, reply: &Response, read_at: Instant) {
        if let Some(state) = answered_state(sent, reply) {
            self.add(LoggedState {
                instance_id: reply.instance_id,
                seq: reply.seq,
                read_at,
                same_since: 0,
                state: state.to_parts(),
            });
        }
    }

    /// Whether both are the same log.
    pub(crate) fn is_same(&self, other: &StateLog) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    /// After a panic, it still records. `replaces` sees that there was one.
    fn lock(&self) -> MutexGuard<'_, Logged> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Replies from different sessions can arrive in any order. So an older one that differs
    /// counts too: there was a change after it.
    fn add(&self, mut new: LoggedState) {
        let mut log = self.lock();
        match &mut log.newest {
            Some(old) if old.instance_id == new.instance_id => {
                let same = new.state.as_ref().same_for_warnings(old.state.as_ref());
                if new.seq > old.seq {
                    new.same_since = if same {
                        old.same_since.max(new.same_since)
                    } else {
                        new.seq.get()
                    };
                    *old = new;
                } else {
                    let since = if same {
                        new.same_since
                    } else {
                        new.seq.get() + 1
                    };
                    old.same_since = old.same_since.max(since);
                }
            }
            Some(old) => {
                let changed_at = new.read_at;
                *old = new;
                log.run_changed_at = Some(changed_at);
            }
            None => log.newest = Some(new),
        }
    }

    fn replaces(&self, warning: &ForceWarning) -> bool {
        let Ok(log) = self.0.lock() else {
            return true;
        };
        let Some(newest) = &log.newest else {
            return false;
        };
        if newest.instance_id != warning.instance_id {
            return newest.read_at >= warning.read_at;
        }
        log.run_changed_at.is_some_and(|at| at > warning.read_at)
            || newest.same_since > warning.seq.get()
            || warning.is_replaced_by(newest.seq, newest.state.as_ref())
    }
}

/// The owner's confirmation of one [`ShownWarning`], for **one** transmission. Sending uses it
/// up, even if that fails or its future is dropped. It can't be copied, decoded, or made from a
/// revision:
/// ```
/// use bridge_admin::proto::{ForceConfirmation, ShownWarning, UnsavedRevision};
/// fn make(shown: ShownWarning, _: UnsavedRevision) -> ForceConfirmation { shown.confirm() }
/// fn keep(confirmation: ForceConfirmation) -> ForceConfirmation { confirmation }
/// ```
/// ```compile_fail,E0423
/// use bridge_admin::proto::{ForceConfirmation, ShownWarning, UnsavedRevision};
/// fn make(_: ShownWarning, revision: UnsavedRevision) -> ForceConfirmation {
///     ForceConfirmation(revision)
/// }
/// ```
/// ```compile_fail,E0599
/// use bridge_admin::proto::{ForceConfirmation, ShownWarning, UnsavedRevision};
/// fn keep(confirmation: ForceConfirmation) -> ForceConfirmation { confirmation.clone() }
/// ```
/// Nor can one warning be confirmed twice:
/// ```compile_fail,E0382
/// use bridge_admin::proto::{ForceConfirmation, ShownWarning, UnsavedRevision};
/// fn make(shown: ShownWarning) -> [ForceConfirmation; 2] { [shown.confirm(), shown.confirm()] }
/// ```
#[derive(Debug)]
#[must_use = "dropping it cancels"]
pub struct ForceConfirmation(ShownWarning);

impl ForceConfirmation {
    pub(crate) fn instance_id(&self) -> InstanceId {
        self.0.instance_id()
    }

    /// See [`ShownWarning::check`].
    pub(crate) fn is_replaced(&self, log: &StateLog) -> bool {
        log.replaces(&self.0.warning)
    }

    /// The only place that makes a `shutdownForce`. Its reply must have exactly the confirmed
    /// values.
    pub(crate) fn into_request(self, id: RequestId) -> (Request, SentRequest) {
        let warning = self.0.warning;
        let request = Request {
            id,
            instance_id: warning.instance_id,
            cmd: Command::ShutdownForce(ShutdownForce {
                unsaved_revision: warning.commit.unsaved_revision,
                uncertain: warning.commit.uncertain,
                protection_behind: warning.commit.protection_behind,
                missed_rejections: warning.commit.missed_rejections,
                shutdown_failed: warning.commit.shutdown_failed,
            }),
        };
        let mut sent = SentRequest::of(&request);
        sent.expected = Expected::Commit(warning.commit);
        (request, sent)
    }
}

// ------------------------------------------------------------------------------------------
// Abandoned shutdown: the client's side (owner's decision A30-가)
// ------------------------------------------------------------------------------------------
//
// It works like a forced shutdown: a warning from one reply, shown in full, checked against the
// shared `StateLog`, confirmed once, sent at most once with its own `Action`, and decided by the
// daemon in one step with the commit. It has a screen of its own instead of reusing
// `ForceWarningScreen`: that one shows unsaved counts and items and the risks of giving them
// up, which an abandoned shutdown never has (it is refused with anything unsaved). Its risks
// are different, and the reason why the shutdown is stuck must be shown, so a screen written
// for one can't be passed for the other by mistake.

/// What an [`AbandonWarningScreen`] must say, whatever the state is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbandonRisk {
    /// The Bridge ends with code 5: **whether everything was saved isn't known.** Nothing is
    /// listed as unsaved, but that is no proof.
    ResultUnknown,
    /// A write, or the close of the store, that is still running may be interrupted. The next
    /// start handles that, but it may need the owner's review (docs/RECOVERY.md).
    RunningWorkInterrupted,
    /// Disconnect the network before the Bridge is started again, then check the devices and
    /// the emergency lock.
    NetworkFirst,
}

impl AbandonRisk {
    pub const ALL: [Self; 3] = [
        Self::ResultUnknown,
        Self::RunningWorkInterrupted,
        Self::NetworkFirst,
    ];
}

/// Why the shutdown can't finish, as the owner is shown it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbandonWhy {
    /// From a state with nothing unsaved. Show the lifecycle, **every** exit blocker (the one
    /// that shows it is stuck among them), whether saving stopped, and the four concerns. All of
    /// them are part of what the owner confirms.
    Shown {
        lifecycle: Lifecycle,
        exit_blockers: ExitBlockerSet,
        saving: SavingStopped,
        concerns: ShutdownConcerns,
    },
    /// The daemon answered a state request with `internal`: it can't vouch for its own state
    /// (after an internal error, its state is poisoned). **Nobody knows what is unsaved.** Say
    /// so. The daemon ends only if its state really can't be trusted, a shutdown has begun, and
    /// nothing that it can still see is unsaved.
    StateUnreadable,
}

/// Shows an abandon warning. Like [`ForceWarningScreen`], every method must put its part on
/// the screen or return an error, and [`AbandonWarning::show`] calls all of them, in this order.
/// None has a default:
/// ```
/// use bridge_admin::proto::*;
/// struct Screen;
/// impl AbandonWarningScreen for Screen {
///     type Error = std::convert::Infallible;
///     fn risk(&mut self, _: AbandonRisk) -> Result<(), Self::Error> { Ok(()) }
///     fn why(&mut self, _: AbandonWhy) -> Result<(), Self::Error> { Ok(()) }
///     fn observed(&mut self, _: Option<&UnsavedObserved>, _: std::time::Instant)
///         -> Result<(), Self::Error> { Ok(()) }
/// }
/// ```
/// ```compile_fail,E0046
/// use bridge_admin::proto::*;
/// struct Screen;
/// impl AbandonWarningScreen for Screen {
///     type Error = std::convert::Infallible;
///     fn risk(&mut self, _: AbandonRisk) -> Result<(), Self::Error> { Ok(()) }
///     fn observed(&mut self, _: Option<&UnsavedObserved>, _: std::time::Instant)
///         -> Result<(), Self::Error> { Ok(()) }
/// }
/// ```
pub trait AbandonWarningScreen {
    type Error;
    /// Called once for each of [`AbandonRisk::ALL`].
    fn risk(&mut self, risk: AbandonRisk) -> Result<(), Self::Error>;
    /// **Part of what the owner confirms.**
    fn why(&mut self, why: AbandonWhy) -> Result<(), Self::Error>;
    /// **Not part of what the owner confirms**, as for [`ForceWarningScreen::observed`].
    /// Always `None` for [`AbandonWhy::StateUnreadable`].
    fn observed(
        &mut self,
        observed: Option<&UnsavedObserved>,
        read_at: Instant,
    ) -> Result<(), Self::Error>;
}

/// Why a reply can't be used for an [`AbandonWarning`]. Don't offer to abandon then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoAbandon {
    /// The reply isn't the answer to its request, and isn't `internal` for a `snapshot` either.
    NoState,
    /// Only `draining`, `blockedUnsaved` and `closing` can be abandoned, and only while the
    /// store hasn't closed.
    WrongLifecycle,
    /// A lock or revocation is unsaved: abandoning would hide it. Offer `shutdownForce`, whose
    /// warning lists it, instead.
    SomethingUnsaved,
    /// The warning wouldn't be complete.
    NoDetails(NoDetails),
    UnclearLock(UnclearLock),
    /// An exit blocker that this version doesn't know, or the revision can't go up any more.
    Inexact,
    /// Nothing shows that the shutdown can't finish by itself. Wait for it.
    NotStuck,
    /// The daemon is closing its store, but not for [`STORE_CLOSE_STUCK_AFTER`] yet (A33). It
    /// counts as stuck after this much more, from when the state was read: show that, and read
    /// the state again then.
    NotStuckYet(Duration),
}

/// What a state shows for an abandon, if it can be abandoned at all. The client's warning and
/// the [`StateLog`] use this one function, so both compare the same values.
fn abandon_shown(state: StateRef<'_>) -> Result<AbandonShown, NoAbandon> {
    let view = state.unsaved;
    let lifecycle = match state.lifecycle.known() {
        Some(l @ (Lifecycle::Draining | Lifecycle::BlockedUnsaved | Lifecycle::Closing))
            if !view.store_closed =>
        {
            l
        }
        Some(
            Lifecycle::Draining
            | Lifecycle::BlockedUnsaved
            | Lifecycle::Closing
            | Lifecycle::Running
            | Lifecycle::Closed
            | Lifecycle::ClosedProtectionBehind
            | Lifecycle::ClosedSavingFailed
            | Lifecycle::ClosedUnsaved
            | Lifecycle::Forced
            | Lifecycle::Abandoned,
        )
        | None => return Err(NoAbandon::WrongLifecycle),
    };
    view.details().map_err(NoAbandon::NoDetails)?;
    if let LockPersistence::Unclear(why) = state.lock().persistence {
        return Err(NoAbandon::UnclearLock(why));
    }
    if view.count.get() > 0 {
        return Err(NoAbandon::SomethingUnsaved);
    }
    let observed = view.observed().ok_or(NoAbandon::Inexact)?;
    let known: Option<ExitBlockerSet> = observed.exit_blockers().collect();
    let exit_blockers = known.ok_or(NoAbandon::Inexact)?;
    if view.revision.is_exhausted() {
        return Err(NoAbandon::Inexact);
    }
    // The same rule as the daemon's gate (A33), with the time that the daemon measured.
    if !(exit_blockers.shows_stuck(observed.store_close_stuck()) || view.shutdown_failed) {
        let left = observed.stuck_after().filter(|left| !left.is_zero());
        return Err(match left {
            Some(left) if exit_blockers.contains(ExitBlocker::StoreClosing) => {
                NoAbandon::NotStuckYet(left)
            }
            _ => NoAbandon::NotStuck,
        });
    }
    Ok(AbandonShown {
        lifecycle,
        exit_blockers,
        unsaved_revision: view.revision,
        uncertain: view.uncertain,
        protection_behind: view.protection_behind,
        missed_rejections: view.missed_rejections,
        shutdown_failed: view.shutdown_failed,
    })
}

/// Everything that the owner must see before they abandon a stuck shutdown, from one reply.
/// Like [`ForceWarning`], it can only be shown, and that uses it up. Only
/// `transport::Reply::abandon_warning` and `transport::ChangeAnswer::abandon_warning` make one.
///
/// It can't be confirmed before it has been shown:
/// ```compile_fail,E0599
/// use bridge_admin::proto::{AbandonConfirmation, AbandonWarning};
/// fn confirm(warning: AbandonWarning) -> AbandonConfirmation { warning.confirm() }
/// ```
#[derive(Debug)]
#[must_use = "it does nothing until it is shown"]
pub struct AbandonWarning {
    instance_id: InstanceId,
    seq: SafeU64,
    read_at: Instant,
    /// `None`: the state couldn't be read (`internal`).
    shown: Option<AbandonShown>,
    saving: SavingStopped,
    observed: Option<UnsavedObserved>,
}

impl AbandonWarning {
    /// From a state reply, or from `internal` for a `snapshot` of this run.
    pub(crate) fn new(
        sent: &SentRequest,
        reply: &Response,
        read_at: Instant,
    ) -> Result<Self, NoAbandon> {
        let warning = |shown, saving, observed| AbandonWarning {
            instance_id: reply.instance_id,
            seq: reply.seq,
            read_at,
            shown,
            saving,
            observed,
        };
        if let Some(state) = answered_state(sent, reply) {
            let shown = abandon_shown(state)?;
            let view = state.unsaved;
            return Ok(warning(
                Some(shown),
                view.saving_stopped(),
                view.observed().cloned(),
            ));
        }
        let internal = matches!(&reply.result,
            CommandResult::Error(e) if e.code == ErrorCode::Internal);
        let this_one = reply.id == Some(sent.id) && reply.instance_id == sent.instance_id;
        if internal && this_one && sent.asked == Asked::Snapshot {
            return Ok(warning(None, SavingStopped::Unknown, None));
        }
        Err(NoAbandon::NoState)
    }

    /// Shows all of it. If any part can't be shown, the warning is used up.
    pub fn show<S: AbandonWarningScreen>(self, screen: &mut S) -> Result<ShownAbandon, S::Error> {
        self.draw(screen)?;
        Ok(ShownAbandon {
            warning: self,
            shown_at: Instant::now(),
        })
    }

    fn draw<S: AbandonWarningScreen>(&self, screen: &mut S) -> Result<(), S::Error> {
        for risk in AbandonRisk::ALL {
            screen.risk(risk)?;
        }
        let why = match self.shown {
            Some(shown) => AbandonWhy::Shown {
                lifecycle: shown.lifecycle,
                exit_blockers: shown.exit_blockers,
                saving: self.saving,
                concerns: shown.concerns(),
            },
            None => AbandonWhy::StateUnreadable,
        };
        screen.why(why)?;
        screen.observed(self.observed.as_ref(), self.read_at)
    }
}

/// An abandon warning that was shown in full. Dropping it cancels. Check it against the shared
/// [`StateLog`] like a [`ShownWarning`].
#[derive(Debug)]
#[must_use = "dropping it cancels"]
pub struct ShownAbandon {
    warning: AbandonWarning,
    shown_at: Instant,
}

impl ShownAbandon {
    /// For a screen that is drawn again and again: the same content each time.
    pub fn show_again<S: AbandonWarningScreen>(&self, screen: &mut S) -> Result<(), S::Error> {
        self.warning.draw(screen)
    }

    pub fn instance_id(&self) -> InstanceId {
        self.warning.instance_id
    }

    pub fn read_at(&self) -> Instant {
        self.warning.read_at
    }

    pub fn shown_at(&self) -> Instant {
        self.shown_at
    }

    /// Only gives the warning back if no state in the log has replaced it.
    pub fn check(self, log: &StateLog) -> Result<Self, WarningChanged> {
        if log.replaces_abandon(&self.warning) {
            Err(WarningChanged)
        } else {
            Ok(self)
        }
    }

    /// The owner has confirmed exactly this. **This checks none of it.**
    pub fn confirm(self) -> AbandonConfirmation {
        AbandonConfirmation(self)
    }
}

/// The owner's confirmation of one [`ShownAbandon`], for **one** transmission, like
/// [`ForceConfirmation`]. It can't be copied, decoded or made from a state:
/// ```compile_fail,E0599
/// use bridge_admin::proto::AbandonConfirmation;
/// fn keep(confirmation: AbandonConfirmation) -> AbandonConfirmation { confirmation.clone() }
/// ```
#[derive(Debug)]
#[must_use = "dropping it cancels"]
pub struct AbandonConfirmation(ShownAbandon);

impl AbandonConfirmation {
    /// Test support: a confirmation of any values, as if they had been shown. It still goes
    /// through the daemon's gate, which decides.
    #[cfg(feature = "test-support")]
    pub fn for_test(instance_id: InstanceId, shown: Option<AbandonShown>) -> Self {
        let now = Instant::now();
        AbandonConfirmation(ShownAbandon {
            warning: AbandonWarning {
                instance_id,
                seq: SafeU64(0),
                read_at: now,
                shown,
                saving: SavingStopped::Unknown,
                observed: None,
            },
            shown_at: now,
        })
    }

    pub(crate) fn instance_id(&self) -> InstanceId {
        self.0.instance_id()
    }

    pub(crate) fn is_replaced(&self, log: &StateLog) -> bool {
        log.replaces_abandon(&self.0.warning)
    }

    /// The only place that makes a `shutdownAbandon`. Its reply must repeat exactly this.
    pub(crate) fn into_request(self, id: RequestId) -> (Request, SentRequest) {
        let shown = self.0.warning.shown;
        let request = Request {
            id,
            instance_id: self.0.warning.instance_id,
            cmd: Command::ShutdownAbandon(ShutdownAbandon { shown }),
        };
        let mut sent = SentRequest::of(&request);
        sent.expected = Expected::Abandon(ShutdownAbandoned { shown });
        (request, sent)
    }
}

impl StateLog {
    /// Like `replaces` for a forced shutdown. A newer state replaces the warning unless it shows
    /// exactly the same for an abandon. A warning from `internal` is replaced by any state of
    /// its run that came later: the state can be read again, so the owner must see it.
    ///
    /// Out of order, only what `same_for_warnings` compares is noticed (`same_since`), not a
    /// change of the exit blockers alone. The daemon compares those itself, in one step with
    /// the commit.
    fn replaces_abandon(&self, warning: &AbandonWarning) -> bool {
        let Ok(log) = self.0.lock() else {
            return true;
        };
        let Some(newest) = &log.newest else {
            return false;
        };
        if newest.instance_id != warning.instance_id {
            return newest.read_at >= warning.read_at;
        }
        if log.run_changed_at.is_some_and(|at| at > warning.read_at)
            || newest.same_since > warning.seq.get()
        {
            return true;
        }
        let later = newest.seq > warning.seq;
        match warning.shown {
            None => later,
            Some(shown) => later && abandon_shown(newest.state.as_ref()) != Ok(shown),
        }
    }
}

// ------------------------------------------------------------------------------------------
// Forced shutdown: the server's side
// ------------------------------------------------------------------------------------------

/// The daemon's **own** phase. It isn't the [`Lifecycle`] that it shows: that can still be
/// `closing` when the store has already closed, and nothing may be forced then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForcePhase {
    Running,
    /// Draining, blocked, or closing a store that hasn't closed yet.
    ShuttingDown,
    /// The shutdown has ended in any way, also by force.
    Over,
}

/// What a forced shutdown would give up on, for `transport::ServerSession::prepare_force`. The
/// daemon makes all of it, `seq` included, in **one** critical section: see
/// [`SnapshotInput`]. Preparing copies what the check needs later, so do that **without** the
/// daemon's mutex. Preparing also compares the [`ShutdownConcerns`] in `unsaved` with those
/// that the request confirms, because the revision doesn't cover them.
#[derive(Debug, Clone)]
pub struct ForceState<'a> {
    /// Assigned in the same critical section in which the rest was read. The reply carries it,
    /// so there is no other `seq` to pass.
    pub seq: SafeU64,
    pub phase: ForcePhase,
    pub unsaved: UnsavedInput<'a>,
}

/// The daemon's real state at the commit, borrowed from what its mutex protects. Nothing has to
/// be cloned or collected. See [`ForceExpectation::check`].
#[derive(Debug)]
pub struct ForceNow<R, O> {
    pub phase: ForcePhase,
    pub revision: u64,
    pub saving_stopped: bool,
    /// The daemon's real values now, read under the same mutex. The revision doesn't cover
    /// them, so they are compared on their own.
    pub concerns: ShutdownConcerns,
    pub lock: LockInput,
    /// `(device ID, state)` of **every** unsaved revocation, in any order. A repeated entry
    /// counts as often as it is repeated, on both sides.
    pub revocations: R,
    /// `(kind, count)` of every running operation, in any order. A kind may be repeated.
    pub running: O,
}

/// Everything that a prepared reply relies on. Only preparing a reply makes one, and the daemon
/// only ever borrows it.
#[derive(Debug)]
pub struct ForceExpectation {
    /// Decoded again from the encoded reply, so it is exactly what the client will read.
    reply: ShutdownForced,
    saving_stopped: bool,
    /// Its epoch and state, if it's unsaved.
    lock: Option<(u64, UnsavedState)>,
    /// All of them, not only those that a state reply lists, also repeated ones. Sorted by ID
    /// and state, so that each can be found without allocating.
    revocations: Vec<(String, UnsavedState)>,
    /// One mark for each of `revocations`: whether the daemon's state has it. Made when the
    /// reply is prepared, so the check under the mutex doesn't allocate.
    matched: Box<[Cell<bool>]>,
}

/// An order for the states, only for sorting and searching.
fn state_rank(state: UnsavedState) -> u8 {
    match state {
        UnsavedState::Pending => 0,
        UnsavedState::NotSaved => 1,
        UnsavedState::Unknown => 2,
    }
}

impl ForceExpectation {
    fn new(reply: ShutdownForced, unsaved: &UnsavedInput<'_>) -> Self {
        let mut revocations: Vec<_> = unsaved
            .revocations
            .iter()
            .map(|(id, state)| ((*id).to_owned(), *state))
            .collect();
        revocations
            .sort_by(|a, b| (a.0.as_str(), state_rank(a.1)).cmp(&(b.0.as_str(), state_rank(b.1))));
        ForceExpectation {
            reply,
            saving_stopped: unsaved.saving_stopped,
            lock: unsaved.lock.unsaved().map(|s| (unsaved.lock.epoch, s)),
            matched: revocations.iter().map(|_| Cell::new(false)).collect(),
            revocations,
        }
    }

    /// Test support: the expectation of `reply`, as a prepared reply would hold it.
    #[cfg(feature = "test-support")]
    pub fn for_test(reply: ShutdownForced, unsaved: &UnsavedInput<'_>) -> Self {
        Self::new(reply, unsaved)
    }

    /// Marks one expected revocation with this ID and state that isn't marked yet. `false` if
    /// there is none left. It doesn't allocate.
    fn mark(&self, id: &str, state: UnsavedState) -> bool {
        let key = (id, state_rank(state));
        let list = &self.revocations;
        let start = list.partition_point(|(i, s)| (i.as_str(), state_rank(*s)) < key);
        let same = list[start..]
            .iter()
            .take_while(|(i, s)| i == id && *s == state);
        let free = same.zip(&self.matched[start..]).find(|(_, m)| !m.get());
        free.map(|(_, m)| m.set(true)).is_some()
    }

    /// The reply that would be sent.
    pub fn reply(&self) -> &ShutdownForced {
        &self.reply
    }

    /// Compares **everything** with the daemon's real state. Call it with the mutex held that
    /// protects all of `now`, and keep holding it until the commit. It changes nothing in the
    /// daemon, and doesn't wait or allocate (if the two iterators don't). The revocations can
    /// come in any order: each one is looked up, in `O(n log n)` for `n` of them.
    ///
    /// It checks the phase, then whether anything is unsaved, then the revision (which must
    /// still be able to go up). Then it checks the items, their states, the counts in the
    /// reply, the running operations, `saving_stopped` and the [`ShutdownConcerns`] that the
    /// owner confirmed (they are in the reply). By itself, none of `saving_stopped` and the
    /// concerns allows or prevents a forced shutdown: only a change does. A running operation
    /// of a kind that [`OperationKind::ALL`] doesn't have is [`ForceRefusal::StateUnclear`],
    /// never a panic under the mutex.
    pub fn check<'a, R, O>(&self, now: ForceNow<R, O>) -> Result<(), ForceRefusal>
    where
        R: IntoIterator<Item = (&'a str, UnsavedState)>,
        O: IntoIterator<Item = (OperationKind, usize)>,
    {
        let mut revocations = now.revocations.into_iter().peekable();
        let lock = now.lock.unsaved();
        check_phase(now.phase, lock.is_some() || revocations.peek().is_some())?;
        let revision = self.reply.unsaved_revision;
        if now.revision != revision.get() || revision.is_exhausted() {
            return Err(ForceRefusal::UnsavedChanged);
        }

        // Each of the daemon's revocations takes one expected one with the same ID and state.
        // If all of them find one, and there are as many, both have the same ones.
        self.matched.iter().for_each(|m| m.set(false));
        let (mut same_items, mut seen) = (true, 0usize);
        let states = revocations.map(|(id, state)| {
            seen += 1;
            same_items &= self.mark(id, state);
            state
        });
        let counts = count_unsaved(lock, states);
        let same_items = same_items && seen == self.revocations.len();
        let same_lock = lock.map(|state| (now.lock.epoch, state)) == self.lock;

        let mut running = [0u64; OperationKind::ALL.len()];
        if !add_running(&mut running, OperationKind::ALL, now.running) {
            // A kind that `ALL` doesn't have: nobody knows what the owner would give up.
            return Err(ForceRefusal::StateUnclear);
        }
        let same_running = OperationKind::ALL.iter().zip(running).all(|(kind, n)| {
            let mut listed = self.reply.running_operations().iter();
            let listed = listed.find(|r| r.kind() == Some(*kind));
            listed.map_or(Some(0), RunningOperations::count) == Some(n)
        });

        let same_counts = counts == self.reply.abandoned;
        let same_saving = now.saving_stopped == self.saving_stopped;
        // What the owner confirmed. `MissedRejections` stops at the largest number on both sides.
        let same_concerns = now.concerns == self.reply.concerns();
        if same_items && same_lock && same_counts && same_running && same_saving && same_concerns {
            Ok(())
        } else {
            Err(ForceRefusal::UnsavedChanged)
        }
    }
}

/// Adds each count to the sum of its kind in `sums`, which has one place for each of `kinds`.
/// `false` if a kind isn't in `kinds`, or has no place: then the sums are incomplete. It never
/// panics or allocates, for any kind, also one that is added later.
fn add_running<O>(sums: &mut [u64], kinds: &[OperationKind], running: O) -> bool
where
    O: IntoIterator<Item = (OperationKind, usize)>,
{
    for (kind, n) in running {
        let place = kinds.iter().position(|k| *k == kind);
        let Some(sum) = place.and_then(|place| sums.get_mut(place)) else {
            return false;
        };
        *sum = sum.saturating_add(n as u64);
    }
    true
}

/// The daemon's half of a commit: **the check, which can fail**. Implement it for the type that
/// owns the daemon's state mutex.
///
/// `check` must take the mutex, call [`ForceExpectation::check`] with the **real** state, and
/// return a permit that **still holds that same mutex**. It must change nothing. It does no I/O,
/// and waits for nothing but the mutex.
///
/// # A poisoned mutex
/// If the mutex is poisoned, `check` must return [`ForceRefusal::StateUnclear`], and never use
/// the state inside as if it were normal. **So nothing is committed after a panic**, also not a
/// new forced shutdown, whatever the state looks like.
///
/// A panic may have come after a commit (see [`ForcePermit`]). Then the record is whole, because
/// it was moved in with one assignment. The only thing that may still be read through
/// [`PoisonError::into_inner`](std::sync::PoisonError::into_inner) is that record: clone the
/// [`ForceRecord`], release the mutex, and use it for
/// [`ForceRecord::compare`] and `transport::ServerSession::replay_forced`. Nothing else in the
/// state is used, and nothing in it is changed. Without a record, a `shutdownForce` gets
/// `internal` ([`ForceRefusal::StateUnclear`]), which the client reports as "unconfirmed".
pub trait ForceGate {
    type Permit<'g>: ForcePermit
    where
        Self: 'g;

    fn check<'g>(&'g self, expected: &ForceExpectation) -> Result<Self::Permit<'g>, ForceRefusal>;
}

/// The other half: **the commit, which can't fail**. It returns nothing, so it can't report an
/// error.
///
/// It must move `record` into the daemon's state **with one assignment that also ends the
/// shutdown**, and keep the old value: `let old = mem::replace(&mut state.phase,
/// Phase::Forced(record));`. Then nobody can see the commit without its record, and a panic
/// can't separate them. Up to that assignment, it must not allocate, log, wait or call anything
/// that could panic.
///
/// **Then release the mutex, and only then drop `old`.** The old phase may own anything (a
/// sender, a task handle, a buffer), and dropping it may wait, lock, log or panic. Under the
/// mutex, that could block every other caller, or poison the mutex after the commit for no
/// reason. A plain `state.phase = Phase::Forced(record)` drops the old phase under the mutex:
/// don't. Only notify others after that, too. Nothing after the assignment can undo the commit,
/// and nothing here can return an error.
///
/// ```
/// use std::sync::MutexGuard;
/// use bridge_admin::proto::{ForcePermit, ForceRecord};
/// enum Phase { Draining(Vec<u8>), Forced(ForceRecord) }
/// struct Permit<'g>(MutexGuard<'g, Phase>);
/// impl ForcePermit for Permit<'_> {
///     fn commit(self, record: ForceRecord) {
///         let Permit(mut phase) = self;
///         let old = std::mem::replace(&mut *phase, Phase::Forced(record));
///         drop(phase); // releases the mutex
///         drop(old);
///     }
/// }
/// # let _ = Phase::Draining(Vec::new());
/// ```
pub trait ForcePermit {
    fn commit(self, record: ForceRecord);
}

/// Why a forced shutdown wasn't committed. **This request committed nothing**, and the prepared
/// reply is gone. Send [`into_result`](Self::into_result) instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the forced shutdown was refused: {self:?}")]
pub enum ForceRefusal {
    InstanceChanged,
    NotShuttingDown,
    NothingUnsaved,
    /// Also if anything else that the prepared reply relies on has changed.
    UnsavedChanged,
    /// The shutdown has ended. **Before you send this, look for a [`ForceRecord`] again** and
    /// [`compare`](ForceRecord::compare) the request with it: another connection may have
    /// committed the same revision after this request was first checked.
    ShutdownFinished,
    /// The success reply can't be built, so nothing may be committed.
    CannotReply,
    /// The daemon can't trust its own state, for example because its mutex is poisoned. An
    /// earlier request may have committed. This is sent as `internal`, so the client says
    /// "unconfirmed".
    StateUnclear,
    /// Only for `shutdownAbandon`: nothing shows that the shutdown can't finish by itself.
    NotStuck,
}

impl ForceRefusal {
    /// The reply. No error has a revision.
    pub fn into_result(self) -> CommandResult {
        let code = match self {
            ForceRefusal::InstanceChanged => ErrorCode::InstanceChanged,
            ForceRefusal::NotShuttingDown => ErrorCode::NotShuttingDown,
            ForceRefusal::NothingUnsaved => ErrorCode::NothingUnsaved,
            ForceRefusal::UnsavedChanged => ErrorCode::UnsavedChanged,
            ForceRefusal::ShutdownFinished => ErrorCode::ShutdownFinished,
            ForceRefusal::CannotReply => ErrorCode::ReplyUnavailable,
            ForceRefusal::StateUnclear => ErrorCode::Internal,
            ForceRefusal::NotStuck => ErrorCode::NotStuck,
        };
        CommandResult::Error(ErrorBody { code })
    }
}

fn check_phase(phase: ForcePhase, anything_unsaved: bool) -> Result<(), ForceRefusal> {
    match phase {
        ForcePhase::Running => Err(ForceRefusal::NotShuttingDown),
        ForcePhase::Over => Err(ForceRefusal::ShutdownFinished),
        ForcePhase::ShuttingDown if !anything_unsaved => Err(ForceRefusal::NothingUnsaved),
        ForcePhase::ShuttingDown => Ok(()),
    }
}

/// What would be committed for this request in this state. It checks in the same order as
/// [`ForceExpectation::check`], which decides.
fn check_force(
    requested: Confirmed,
    state: &ForceState<'_>,
) -> Result<ShutdownForced, ForceRefusal> {
    let view = state.unsaved.view();
    check_phase(state.phase, view.count.get() > 0)?;
    let revision = requested.revision;
    if view.revision != revision || revision.is_exhausted() {
        return Err(ForceRefusal::UnsavedChanged);
    }
    // What the owner was shown, but the revision doesn't cover.
    if view.concerns() != requested.concerns {
        return Err(ForceRefusal::UnsavedChanged);
    }
    ShutdownForced::from_view(&view).ok_or(ForceRefusal::CannotReply)
}

/// A complete success reply in its buffer, which hasn't been committed. It can't be sent.
pub(crate) struct ForceReply {
    sent_to: SentRequest,
    expected: ForceExpectation,
    frame: Frame,
}

impl ForceReply {
    /// `request` is the one to answer, and `instance_id` is this daemon run's. `None` if the
    /// request isn't a forced shutdown (a bug in the server).
    pub(crate) fn prepare(
        request: SentRequest,
        instance_id: InstanceId,
        state: &ForceState<'_>,
    ) -> Option<Result<Self, ForceRefusal>> {
        let seq = state.seq;
        let Asked::ShutdownForce(requested) = request.asked else {
            return None;
        };
        if request.instance_id != instance_id {
            return Some(Err(ForceRefusal::InstanceChanged));
        }
        let forced = match check_force(requested, state) {
            Ok(forced) => forced,
            Err(refusal) => return Some(Err(refusal)),
        };
        let response = Response {
            id: Some(request.id),
            instance_id,
            seq,
            result: CommandResult::Ok(OkResult::ShutdownForced(forced)),
        };
        // `encode_response` has decoded it once already. This keeps the decoded values.
        let frame = encode_response(&response).ok();
        let read_back = frame.and_then(|f| Some((decode_response(f.as_bytes()).ok()?, f)));
        Some(match read_back {
            Some((read, frame)) if read == response => match read.result {
                CommandResult::Ok(OkResult::ShutdownForced(reply)) => Ok(ForceReply {
                    sent_to: request,
                    expected: ForceExpectation::new(reply, &state.unsaved),
                    frame,
                }),
                _ => Err(ForceRefusal::CannotReply),
            },
            _ => Err(ForceRefusal::CannotReply),
        })
    }

    /// Everything that can fail or allocates comes before the commit. After it, this only
    /// returns the finished frame.
    pub(crate) fn commit<G: ForceGate + ?Sized>(self, gate: &G) -> Result<Frame, ForceRefusal> {
        let record = ForceRecord(Arc::new(Committed {
            id: self.sent_to.id,
            instance_id: self.sent_to.instance_id,
            forced: self.expected.reply.clone(),
        }));
        let permit = gate.check(&self.expected)?;
        permit.commit(record);
        Ok(self.frame)
    }
}

/// What was committed. The daemon keeps it until it exits, to answer repeats. Only a commit
/// makes one. It isn't an operation, and is never evicted.
///
/// A clone shares the same memory and allocates nothing. **To answer a repeat, clone it with the
/// daemon's mutex held, release the mutex, and only then compare and reply.** So no mutex is
/// held while the reply is sent.
#[derive(Debug, Clone)]
#[must_use = "repeats of the committed request need it"]
pub struct ForceRecord(Arc<Committed>);

#[derive(Debug)]
struct Committed {
    id: RequestId,
    instance_id: InstanceId,
    forced: ShutdownForced,
}

/// How a request relates to a commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "only `Committed` may get the success reply again"]
pub enum ForceRepeat {
    /// For another daemon run: `instanceChanged`.
    OtherInstance,
    /// The committed request again, or a new ID with the same revision and the same
    /// [`ShutdownConcerns`]. Send the committed result again, with
    /// `transport::ServerSession::replay_forced`.
    Committed,
    /// The committed ID with another command, revision or concerns: `idConflict`.
    Conflict,
    /// A new ID with another revision or other concerns: `shutdownFinished`.
    Finished,
    /// Another command with another ID. The commit doesn't decide about it.
    Unrelated,
}

#[cfg(feature = "test-support")]
impl ForceRecord {
    /// Test support: a commit for `id` in the run `instance_id`, answered with `forced`.
    pub fn for_test(id: RequestId, instance_id: InstanceId, forced: ShutdownForced) -> Self {
        ForceRecord(Arc::new(Committed {
            id,
            instance_id,
            forced,
        }))
    }
}

impl ForceRecord {
    /// Check the operation table first: if the ID belongs to an operation there, the reply is
    /// `idConflict`.
    pub fn compare(&self, request: &Request) -> ForceRepeat {
        self.compare_sent(&SentRequest::of(request))
    }

    pub(crate) fn compare_sent(&self, request: &SentRequest) -> ForceRepeat {
        if request.instance_id != self.0.instance_id {
            return ForceRepeat::OtherInstance;
        }
        let same_id = request.id == self.0.id;
        match request.asked {
            Asked::ShutdownForce(confirmed) if confirmed == self.0.forced.confirms() => {
                ForceRepeat::Committed
            }
            _ if same_id => ForceRepeat::Conflict,
            Asked::ShutdownForce(_) => ForceRepeat::Finished,
            _ => ForceRepeat::Unrelated,
        }
    }

    pub(crate) fn result(&self) -> CommandResult {
        CommandResult::Ok(OkResult::ShutdownForced(self.0.forced.clone()))
    }
}

// ------------------------------------------------------------------------------------------
// Abandoned shutdown: the server's side
// ------------------------------------------------------------------------------------------

/// The daemon's real state at the commit of an abandon, read under its mutex. See
/// [`AbandonExpectation::check`].
#[derive(Debug, Clone, Copy)]
pub struct AbandonNow {
    pub phase: ForcePhase,
    /// The mutex is poisoned. Everything else here was read through it all the same, so it may
    /// be half of an update: see [`AbandonGate`] for why that is still safe.
    pub poisoned: bool,
    /// The lifecycle that a state reply would show for this state (`draining`,
    /// `blockedUnsaved` or `closing` while shutting down). Only compared, so any value is safe.
    pub lifecycle: Lifecycle,
    /// Every exit blocker that a state reply would show now.
    pub exit_blockers: ExitBlockerSet,
    pub revision: u64,
    pub concerns: ShutdownConcerns,
    /// Whether the lock or **any** revocation is in a state that a restart may undo (pending,
    /// not saved, unknown), whatever a state reply would list.
    pub anything_unsaved: bool,
    /// How long the store has been closing, by the daemon's monotonic clock, read at the check
    /// (A33); `None` if it isn't closing. The `storeClosing` blocker is stuck only once this is
    /// at least [`STORE_CLOSE_STUCK_AFTER`].
    pub store_closing_for: Option<Duration>,
}

/// What a prepared reply to `shutdownAbandon` relies on: exactly what it confirms.
#[derive(Debug)]
pub struct AbandonExpectation {
    /// Decoded again from the encoded reply, so it is exactly what the client will read.
    reply: ShutdownAbandoned,
}

impl AbandonExpectation {
    /// Test support: the expectation of `reply`, as a prepared reply would hold it.
    #[cfg(feature = "test-support")]
    pub fn for_test(shown: Option<AbandonShown>) -> Self {
        AbandonExpectation {
            reply: ShutdownAbandoned { shown },
        }
    }

    pub fn reply(&self) -> &ShutdownAbandoned {
        &self.reply
    }

    /// Decides, with the mutex held that protects `now`, and kept until the commit. Changes,
    /// waits for and allocates nothing. In this order:
    /// 1. The phase: running is [`ForceRefusal::NotShuttingDown`], over is
    ///    [`ForceRefusal::ShutdownFinished`]. **Also with a poisoned state**: an abandon ends
    ///    a shutdown that has begun, never a running daemon.
    /// 2. **Anything unsaved is [`ForceRefusal::UnsavedChanged`], always**, also with a
    ///    poisoned state and whatever was shown. An abandon never hides an unsaved lock or
    ///    revocation: giving those up is `shutdownForce`, with its own warning.
    /// 3. What was shown: the lifecycle, every exit blocker, the revision (which must still be
    ///    able to go up) and the four concerns must be exactly the same. A confirmation of an
    ///    unreadable state (`shown: null`) holds only while the state really is poisoned:
    ///    otherwise it can be read, and the owner must see it. **A confirmation of a shown
    ///    state never holds while the state is poisoned** (A33): it can't be compared with a
    ///    state that can't be trusted, so the owner must read the state again and confirm the
    ///    unreadable one instead. Any difference is [`ForceRefusal::UnsavedChanged`].
    /// 4. It must be stuck: the shutdown task failed, the state is poisoned, or the store's
    ///    close has been waited for at least [`STORE_CLOSE_STUCK_AFTER`] (A33). Otherwise
    ///    [`ForceRefusal::NotStuck`].
    pub fn check(&self, now: &AbandonNow) -> Result<(), ForceRefusal> {
        match now.phase {
            ForcePhase::Running => return Err(ForceRefusal::NotShuttingDown),
            ForcePhase::Over => return Err(ForceRefusal::ShutdownFinished),
            ForcePhase::ShuttingDown => {}
        }
        if now.anything_unsaved {
            return Err(ForceRefusal::UnsavedChanged);
        }
        let same = match self.reply.shown {
            None => now.poisoned,
            Some(shown) => {
                let revision = shown.unsaved_revision;
                !now.poisoned
                    && shown.lifecycle == now.lifecycle
                    && shown.exit_blockers == now.exit_blockers
                    && revision.get() == now.revision
                    && !revision.is_exhausted()
                    && shown.concerns() == now.concerns
            }
        };
        if !same {
            return Err(ForceRefusal::UnsavedChanged);
        }
        let store_close_stuck = now
            .store_closing_for
            .is_some_and(|closing_for| store_close_stuck_after(closing_for).is_zero());
        let stuck = now.poisoned
            || now.concerns.shutdown_failed
            || now.exit_blockers.shows_stuck(store_close_stuck);
        if !stuck {
            return Err(ForceRefusal::NotStuck);
        }
        Ok(())
    }
}

/// The daemon's half of an abandon: **the check, which can fail**. Like [`ForceGate`], `check`
/// takes the mutex, calls [`AbandonExpectation::check`] with the real state, and returns a
/// permit that still holds that mutex. It changes nothing, does no I/O, and waits for nothing
/// but the mutex.
///
/// # A poisoned mutex: the one difference from [`ForceGate`]
/// A poisoned state is one of the reasons to abandon (appendix A31), so `check` reads the state
/// **through** a poisoned mutex ([`PoisonError::into_inner`](std::sync::PoisonError::into_inner))
/// and says so in [`AbandonNow::poisoned`], instead of refusing. That is safe because of what an
/// abandon may do with it: every value that it reads can only refuse, except the phase (an
/// abandon needs a shutdown that has begun), and a half-done update can't make anything look
/// less unsaved than the owner was told: a poisoned state was shown as unreadable ("nobody
/// knows what is unsaved"), and anything that it does list as unsaved still refuses. The end is
/// code 5, which promises nothing. A forced shutdown still never commits after a panic.
pub trait AbandonGate {
    type Permit<'g>: AbandonPermit
    where
        Self: 'g;

    fn check<'g>(&'g self, expected: &AbandonExpectation)
    -> Result<Self::Permit<'g>, ForceRefusal>;
}

/// The other half: **the commit, which can't fail**. The same rules as [`ForcePermit`]: move
/// `record` into the state with one assignment that also ends the shutdown, release the mutex,
/// and only then drop the old phase.
pub trait AbandonPermit {
    fn commit(self, record: AbandonRecord);
}

/// A complete success reply in its buffer, which hasn't been committed. It can't be sent.
pub(crate) struct AbandonReply {
    sent_to: SentRequest,
    expected: AbandonExpectation,
    frame: Frame,
}

impl AbandonReply {
    /// `None` if the request isn't a `shutdownAbandon` (a bug in the server). Nothing about the
    /// state is checked here: the gate decides all of it, in one step with the commit.
    pub(crate) fn prepare(
        request: SentRequest,
        instance_id: InstanceId,
        seq: SafeU64,
    ) -> Option<Result<Self, ForceRefusal>> {
        let Asked::ShutdownAbandon(shown) = request.asked else {
            return None;
        };
        if request.instance_id != instance_id {
            return Some(Err(ForceRefusal::InstanceChanged));
        }
        let response = Response {
            id: Some(request.id),
            instance_id,
            seq,
            result: CommandResult::Ok(OkResult::ShutdownAbandoned(ShutdownAbandoned { shown })),
        };
        let frame = encode_response(&response).ok();
        let read_back = frame.and_then(|f| Some((decode_response(f.as_bytes()).ok()?, f)));
        Some(match read_back {
            Some((read, frame)) if read == response => match read.result {
                CommandResult::Ok(OkResult::ShutdownAbandoned(reply)) => Ok(AbandonReply {
                    sent_to: request,
                    expected: AbandonExpectation { reply },
                    frame,
                }),
                _ => Err(ForceRefusal::CannotReply),
            },
            _ => Err(ForceRefusal::CannotReply),
        })
    }

    /// Everything that can fail or allocates comes before the commit.
    pub(crate) fn commit<G: AbandonGate + ?Sized>(self, gate: &G) -> Result<Frame, ForceRefusal> {
        let record = AbandonRecord(Arc::new(AbandonCommitted {
            id: self.sent_to.id,
            instance_id: self.sent_to.instance_id,
            abandoned: self.expected.reply,
        }));
        let permit = gate.check(&self.expected)?;
        permit.commit(record);
        Ok(self.frame)
    }
}

/// What an abandon committed, kept by the daemon until it exits to answer repeats, like a
/// [`ForceRecord`] (and cloned, compared and replayed in the same way).
#[derive(Debug, Clone)]
#[must_use = "repeats of the committed request need it"]
pub struct AbandonRecord(Arc<AbandonCommitted>);

#[derive(Debug)]
struct AbandonCommitted {
    id: RequestId,
    instance_id: InstanceId,
    abandoned: ShutdownAbandoned,
}

impl AbandonRecord {
    /// Test support: a commit for `id` in the run `instance_id`.
    #[cfg(feature = "test-support")]
    pub fn for_test(id: RequestId, instance_id: InstanceId, shown: Option<AbandonShown>) -> Self {
        AbandonRecord(Arc::new(AbandonCommitted {
            id,
            instance_id,
            abandoned: ShutdownAbandoned { shown },
        }))
    }

    /// Test support: the ID of the committed request.
    #[cfg(feature = "test-support")]
    pub fn request_id_for_test(&self) -> RequestId {
        self.0.id
    }

    /// Like [`ForceRecord::compare`]: `Committed` for the committed request again, or a new ID
    /// that confirms the same; `Conflict` for its ID with anything else; `Finished` for another
    /// `shutdownAbandon`.
    pub fn compare(&self, request: &Request) -> ForceRepeat {
        self.compare_sent(&SentRequest::of(request))
    }

    pub(crate) fn compare_sent(&self, request: &SentRequest) -> ForceRepeat {
        if request.instance_id != self.0.instance_id {
            return ForceRepeat::OtherInstance;
        }
        let same_id = request.id == self.0.id;
        match request.asked {
            Asked::ShutdownAbandon(shown) if shown == self.0.abandoned.shown => {
                ForceRepeat::Committed
            }
            _ if same_id => ForceRepeat::Conflict,
            Asked::ShutdownAbandon(_) => ForceRepeat::Finished,
            _ => ForceRepeat::Unrelated,
        }
    }

    pub(crate) fn result(&self) -> CommandResult {
        CommandResult::Ok(OkResult::ShutdownAbandoned(self.0.abandoned))
    }
}

// ------------------------------------------------------------------------------------------
// Encode / decode
// ------------------------------------------------------------------------------------------

/// Check and parse one frame body. See the module docs for the rules.
fn decode<T: DeserializeOwned>(bytes: &[u8], max: usize) -> Result<T, ProtoError> {
    if bytes.is_empty() {
        return Err(ProtoError::Empty);
    }
    if bytes.len() > max {
        return Err(ProtoError::TooLarge);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(ProtoError::Bom);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ProtoError::NotUtf8)?;
    check_json_depth(bytes, MAX_JSON_DEPTH).map_err(|_| ProtoError::TooDeep)?;
    if bytes[0] != b'{' {
        return Err(ProtoError::Syntax);
    }
    let mut de = serde_json::Deserializer::from_str(text);
    let value = T::deserialize(&mut de).map_err(|e| {
        // Only the category is kept: the message can quote received text.
        match e.classify() {
            serde_json::error::Category::Data => ProtoError::Schema,
            _ => ProtoError::Syntax,
        }
    })?;
    de.end().map_err(|_| ProtoError::TrailingData)?;
    // `end` accepts trailing whitespace; a frame must end with the closing brace.
    if bytes[bytes.len() - 1] != b'}' {
        return Err(ProtoError::TrailingData);
    }
    Ok(value)
}

/// The output buffer. It refuses to go over `limit`, so if `limit` is at most its capacity, it
/// never grows.
struct Output {
    buf: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl io::Write for Output {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.limit - self.buf.len() {
            return Err(io::ErrorKind::FileTooLarge.into());
        }
        self.buf.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serialises to at most `max` bytes. With `secret`, the limit is also [`SECRET_BUFFER`], and the
/// buffer has that capacity from the start.
pub(crate) fn to_json<T: Serialize>(
    value: &T,
    max: usize,
    secret: bool,
) -> Result<Zeroizing<Vec<u8>>, ProtoError> {
    let (capacity, limit) = if secret {
        (SECRET_BUFFER, max.min(SECRET_BUFFER))
    } else {
        (1024, max)
    };
    let mut out = Output {
        buf: Zeroizing::new(Vec::with_capacity(capacity)),
        limit,
    };
    serde_json::to_writer(&mut out, value).map_err(|e| {
        if e.is_io() {
            ProtoError::TooLarge // The only error that `Output` gives.
        } else {
            ProtoError::Unsendable
        }
    })?;
    Ok(out.buf)
}

/// Serialise, check size and depth, then decode the result again.
fn encode<T: Serialize + DeserializeOwned>(
    value: &T,
    max: usize,
    secret: bool,
) -> Result<Frame, ProtoError> {
    let buf = to_json(value, max, secret)?;
    check_json_depth(&buf, MAX_JSON_DEPTH).map_err(|_| ProtoError::TooDeep)?;
    let _checked: T = decode(&buf, max)?;
    Ok(Frame::from_vec(buf))
}

/// Parse the first frame of a connection (client to daemon).
pub fn decode_first_frame(bytes: &[u8]) -> Result<FirstFrame, ProtoError> {
    decode(bytes, MAX_REQUEST_BYTES)
}

/// Parse a request after Hello (client to daemon).
pub fn decode_request(bytes: &[u8]) -> Result<Request, ProtoError> {
    decode(bytes, MAX_REQUEST_BYTES)
}

/// Parse the daemon's answer to a first frame (daemon to client).
pub fn decode_first_reply(bytes: &[u8]) -> Result<FirstReply, ProtoError> {
    decode(bytes, MAX_RESPONSE_BYTES)
}

/// Parse a result after Hello (daemon to client).
pub fn decode_response(bytes: &[u8]) -> Result<Response, ProtoError> {
    decode(bytes, MAX_RESPONSE_BYTES)
}

pub(crate) fn encode_first_frame(frame: &FirstFrame) -> Result<Frame, ProtoError> {
    encode(frame, MAX_REQUEST_BYTES, false)
}

pub(crate) fn encode_request(request: &Request) -> Result<Frame, ProtoError> {
    let secret = matches!(request.cmd, Command::PairingApprove(_));
    encode(request, MAX_REQUEST_BYTES, secret)
}

pub(crate) fn encode_first_reply(reply: &FirstReply) -> Result<Frame, ProtoError> {
    encode(reply, MAX_RESPONSE_BYTES, false)
}

pub(crate) fn encode_response(response: &Response) -> Result<Frame, ProtoError> {
    let secret = matches!(
        response.result,
        CommandResult::Ok(OkResult::Snapshot(_) | OkResult::PairingQr(_))
    );
    encode(response, MAX_RESPONSE_BYTES, secret)
}

/// For the server: like [`encode_response`], but if that fails it encodes a smaller reply with
/// the same `id`, `instanceId` and `seq`. That is a [`MinimalSnapshot`] for a snapshot, and the
/// error `replyUnavailable` for anything else.
///
/// This only fails if the response breaks the rule for `id`. Then close the connection, and
/// the client will report "result not confirmed".
pub(crate) fn encode_response_or_fallback(response: &Response) -> Result<Frame, ProtoError> {
    if let Ok(frame) = encode_response(response) {
        return Ok(frame);
    }
    let result = match &response.result {
        CommandResult::Ok(OkResult::Snapshot(snapshot)) => {
            CommandResult::Ok(OkResult::SnapshotMinimal(snapshot.minimal()))
        }
        _ => CommandResult::Error(ErrorBody {
            code: ErrorCode::ReplyUnavailable,
        }),
    };
    encode_response(&Response {
        result,
        ..*response
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXEC_SPEC: &str = r#"{"name":"AI","path":"D:\\t\\a.exe","shell":false,"entryFiles":[],"args":[],"resumeArgs":null,"cwdChoices":["D:\\w"],"envSet":[],"envPass":[],"approval":{"signAllow":true,"detectors":"off","interactionTtlSec":300},"readiness":"userConfirm","ptyDefault":{"rows":40,"cols":100}}"#;

    fn exec_request(cmd: &str) -> Result<Request, ProtoError> {
        let doc = format!(
            r#"{{"id":"11111111-1111-4111-8111-111111111111","instanceId":"22222222-2222-4222-8222-222222222222","cmd":{cmd}}}"#
        );
        decode_request(doc.as_bytes())
    }

    fn create(spec: &str) -> Result<Request, ProtoError> {
        exec_request(&format!(
            r#"{{"execProfileCreate":{{"spec":{spec},"confirm":null}}}}"#
        ))
    }

    /// S5a: the typed profile is strict. No hash, no unknown or repeated key, and the limits.
    #[test]
    fn an_exec_profile_request_is_strict_and_bounded() {
        assert!(create(EXEC_SPEC).is_ok());
        // A hash or a file ID from the client is an unknown field.
        let with = |extra: &str| EXEC_SPEC.replacen(r#""shell":false"#, extra, 1);
        let hash = with(r#""shell":false,"sha256":"sha256:00""#);
        assert!(create(&hash).is_err());
        assert!(create(&with(r#""shell":false,"fileId":"1""#)).is_err());
        // A key twice.
        assert!(create(&with(r#""shell":false,"shell":true"#)).is_err());
        // A missing key.
        assert!(create(&EXEC_SPEC.replacen(r#""shell":false,"#, "", 1)).is_err());
        // No working folder is fine (the group chat needs none); more than 16 and more than 64
        // arguments are not.
        let cwd = |n: usize| {
            let list = vec![r#""D:\\w""#; n].join(",");
            EXEC_SPEC.replacen(r#"["D:\\w"]"#, &format!("[{list}]"), 1)
        };
        assert!(create(&cwd(0)).is_ok());
        assert!(create(&cwd(16)).is_ok());
        assert!(create(&cwd(17)).is_err());
        let args = |n: usize| {
            let list = vec![r#""a""#; n].join(",");
            EXEC_SPEC.replacen(r#""args":[]"#, &format!(r#""args":[{list}]"#), 1)
        };
        assert!(create(&args(64)).is_ok());
        assert!(create(&args(65)).is_err());
        // A NUL in an argument, a bad environment name, an empty path.
        assert!(create(&EXEC_SPEC.replacen(r#""args":[]"#, r#""args":["a\u0000"]"#, 1)).is_err());
        let env = EXEC_SPEC.replacen(r#""envPass":[]"#, r#""envPass":["1X"]"#, 1);
        assert!(create(&env).is_err());
        assert!(create(&EXEC_SPEC.replacen(r#""D:\\t\\a.exe""#, r#""""#, 1)).is_err());
        // The request limit (4 KiB) holds for a long profile too.
        let long = "x".repeat(2100);
        let big = EXEC_SPEC.replacen(r#""args":[]"#, &format!(r#""args":["{long}","{long}"]"#), 1);
        assert!(create(&big).is_err());
        // The word as typed: not empty, no control characters, at most 64 bytes.
        let confirm = |word: &str| {
            exec_request(&format!(
                r#"{{"execProfileReapprove":{{"profileId":"exec-0123456789abcdef0123456789abcdef","confirm":{{"word":"{word}","review":"sha256:{}"}}}}}}"#,
                "ab".repeat(32)
            ))
        };
        assert!(confirm("재승인").is_ok());
        assert!(confirm("").is_err());
        assert!(confirm("a\\n").is_err());
        assert!(confirm(&"a".repeat(65)).is_err());
        // Only the daemon's own ID form.
        for bad in [
            "exec-0123",
            "exec-0123456789ABCDEF0123456789abcdef",
            "prof-0123456789abcdef0123456789abcdef",
        ] {
            let disable = format!(r#"{{"execProfileDisable":{{"profileId":"{bad}"}}}}"#);
            assert!(exec_request(&disable).is_err(), "{bad}");
        }
    }

    /// The reply types check what belongs together.
    #[test]
    fn exec_replies_only_hold_what_belongs_together() {
        assert_eq!(ExecAccess::Workdir.label(), EXEC_ACCESS_LABEL);
        let cmd = ConfigCmd::ExecProfileCreate(ArgsTag(0, 0));
        let review = |action, id: bool, word: &str| ExecProfileReview {
            action,
            profile_id: id
                .then(|| ExecProfileId::new("exec-0123456789abcdef0123456789abcdef").unwrap()),
            name: DisplayName::new("AI").unwrap(),
            class: ExecClass::Shell,
            partial_check: false,
            requested_path: ExecPath::new("D:\\a.exe").unwrap(),
            canonical_path: ExecPath::new("D:\\a.exe").unwrap(),
            file_sha256: Sha256Hex::new(format!("sha256:{}", "ab".repeat(32))).unwrap(),
            file_size: SafeU64::new(1).unwrap(),
            old_canonical_path: id.then(|| ExecPath::new("D:\\a.exe").unwrap()),
            old_file_sha256: id
                .then(|| Sha256Hex::new(format!("sha256:{}", "ab".repeat(32))).unwrap()),
            cwd_choices: Bounded::new(vec![ExecPath::new("D:\\w").unwrap()]).unwrap(),
            entry_files: Bounded::new(vec![]).unwrap(),
            args: Bounded::new(vec![]).unwrap(),
            resume_args: None,
            env_set: Bounded::new(vec![]).unwrap(),
            env_pass: Bounded::new(vec![]).unwrap(),
            approval: ExecApproval {
                sign_allow: true,
                detectors: ExecDetectors::Basic,
                interaction_ttl_sec: 300,
            },
            readiness: ExecReadiness::UserConfirm,
            pty_default: ExecPty { rows: 24, cols: 80 },
            truncated: false,
            loosenings: Bounded::new(vec![]).unwrap(),
            reapproval_reasons: Bounded::new(vec![]).unwrap(),
            word: ConfirmText::new(word).unwrap(),
            review: Sha256Hex::new(format!("sha256:{}", "cd".repeat(32))).unwrap(),
        };
        assert!(
            review(ExecReviewAction::Create, false, EXEC_SHELL_WORD)
                .check()
                .is_ok()
        );
        assert!(
            review(ExecReviewAction::Create, true, EXEC_SHELL_WORD)
                .check()
                .is_err()
        );
        assert!(
            review(ExecReviewAction::Update, false, EXEC_SHELL_WORD)
                .check()
                .is_err()
        );
        assert!(
            review(ExecReviewAction::Update, true, "ok")
                .check()
                .is_err()
        );
        // A review answers only its own command.
        assert!(cmd.is_reviewed_by(&review(ExecReviewAction::Create, false, EXEC_SHELL_WORD)));
        let update = review(ExecReviewAction::Update, true, EXEC_REAPPROVE_WORD);
        assert!(!cmd.is_reviewed_by(&update));
        // An update or a reapproval is answered by the review of its own profile only.
        let id = |s: &str| ExecProfileId::new(s.to_owned()).unwrap();
        let mine = id("exec-0123456789abcdef0123456789abcdef");
        let other = id("exec-fedcba9876543210fedcba9876543210");
        let edit = ConfigCmd::ExecProfileUpdate(ArgsTag(7, ArgsTag::id_tag(mine.as_str())));
        let again = ConfigCmd::ExecProfileReapprove(ArgsTag(7, ArgsTag::id_tag(mine.as_str())));
        assert!(edit.is_reviewed_by(&update));
        assert!(!again.is_reviewed_by(&update));
        let mut elsewhere = update.clone();
        elsewhere.profile_id = Some(other.clone());
        assert!(!edit.is_reviewed_by(&elsewhere));
        let mut reapprove = review(ExecReviewAction::Reapprove, true, EXEC_REAPPROVE_WORD);
        assert!(again.is_reviewed_by(&reapprove));
        reapprove.profile_id = Some(other.clone());
        assert!(!again.is_reviewed_by(&reapprove));
        // A create is only answered by a review without an ID.
        let mut create = review(ExecReviewAction::Create, false, EXEC_SHELL_WORD);
        create.profile_id = Some(mine.clone());
        assert!(!cmd.is_reviewed_by(&create));
        // The real commands carry the ID of the profile they name.
        assert_ne!(
            ArgsTag::of_profile(&0u8, &mine),
            ArgsTag::of_profile(&0u8, &other)
        );
    }

    /// Connection profiles (`prof-`) and execution profiles (`exec-`) share one ID space, and
    /// their prefixes never overlap: no ID is both, so a stored or typed ID names one kind only.
    #[test]
    fn exec_and_connection_profile_ids_never_overlap() {
        let hex = "0123456789abcdef0123456789abcdef";
        let (prof, exec) = (format!("prof-{hex}"), format!("exec-{hex}"));
        assert!(ProfileId::new(prof.clone()).is_ok());
        assert!(ExecProfileId::new(exec.clone()).is_ok());
        assert!(ProfileId::new(exec.clone()).is_err());
        assert!(ExecProfileId::new(prof).is_err());
        // Neither prefix starts with the other.
        assert!(!"prof-".starts_with("exec-") && !"exec-".starts_with("prof-"));
    }

    /// The wire carries Oracle service names; quotes, parentheses, `=` and spaces never pass
    /// (the per-dialect rule is the daemon's).
    #[test]
    fn db_names_carry_oracle_service_names() {
        for ok in ["shop", "pdb1.example.com", "SYS$USERS", "sales#1", "pdb-1"] {
            assert!(DbName::new(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "a(b",
            "a)b",
            "a=b",
            "a b",
            "a'b",
            "a\"b",
            "a;b",
            "x".repeat(65).as_str(),
        ] {
            assert!(DbName::new(bad).is_err(), "{bad}");
        }
    }

    /// The reply is compared too, not only the items that it was made from. Here the items are
    /// right and one number in the reply is wrong, which no public call can cause.
    #[test]
    fn a_prepared_reply_with_one_wrong_value_is_refused() {
        type Edit = fn(&mut ShutdownForced);
        const ID: &str = "ffffffff-ffff-4fff-8fff-ffffffffffff";
        let unsaved = UnsavedInput {
            revision: 6,
            lock: LockInput {
                epoch: 4,
                number: 1,
                save: Some(SaveState::Pending),
            },
            revocations: vec![(ID, UnsavedState::NotSaved)],
            running: vec![(OperationKind::LockSave, 1)],
            saving_stopped: false,
            concerns: ShutdownConcerns::default(),
            store_closed: false,
            oldest_operation: None,
            oldest_read: None,
            exit_blockers: Vec::new(),
            store_closing_for: None,
        };
        let check = |edit: Edit| {
            let mut reply = ShutdownForced::from_view(&unsaved.view()).unwrap();
            edit(&mut reply);
            ForceExpectation::new(reply, &unsaved).check(ForceNow {
                phase: ForcePhase::ShuttingDown,
                revision: 6,
                saving_stopped: false,
                concerns: ShutdownConcerns::default(),
                lock: unsaved.lock,
                revocations: unsaved.revocations.iter().copied(),
                running: unsaved.running.iter().copied(),
            })
        };
        assert_eq!(check(|_| {}), Ok(()));
        let edits: [Edit; 15] = [
            // What the revision doesn't cover, each on its own.
            |r| r.uncertain = true,
            |r| r.protection_behind = true,
            |r| r.missed_rejections = MissedRejections::new(1, 0),
            |r| r.missed_rejections = MissedRejections::new(0, 1),
            |r| r.shutdown_failed = true,
            |r| r.unsaved_revision = UnsavedRevision(SafeU64(7)),
            |r| r.abandoned.locks = SafeU64(0),
            |r| r.abandoned.revocations = SafeU64(2),
            |r| r.abandoned.count = SafeU64(3),
            |r| r.abandoned.pending = SafeU64(0),
            |r| r.abandoned.not_saved = SafeU64(0),
            |r| r.abandoned.unknown = SafeU64(1),
            |r| r.running_operations.0[0].kind = OperationKind::Approval.into(),
            |r| r.running_operations.0[0].count = Some(SafeU64(2)),
            |r| r.running_operations.0.clear(),
        ];
        for (n, edit) in edits.into_iter().enumerate() {
            assert_eq!(check(edit), Err(ForceRefusal::UnsavedChanged), "edit {n}");
        }
        // At its largest value, the revision can't tell one state from the next, even if both
        // sides have it. (Preparing a reply refuses it, too.)
        for (revision, expected) in [
            (SafeU64::MAX - 1, Ok(())),
            (SafeU64::MAX, Err(ForceRefusal::UnsavedChanged)),
        ] {
            let mut reply = ShutdownForced::from_view(&unsaved.view()).unwrap();
            reply.unsaved_revision = UnsavedRevision(SafeU64(revision));
            let checked = ForceExpectation::new(reply, &unsaved).check(ForceNow {
                phase: ForcePhase::ShuttingDown,
                revision,
                saving_stopped: false,
                concerns: ShutdownConcerns::default(),
                lock: unsaved.lock,
                revocations: unsaved.revocations.iter().copied(),
                running: unsaved.running.iter().copied(),
            });
            assert_eq!(checked, expected, "{revision}");
        }
    }

    /// `uncertain`, `protection_behind`, `missed_rejections` and `shutdown_failed` aren't in the
    /// daemon's revision. A warning shows them, so a change of each one alone, with the same
    /// revision and everything else the same, commits nothing: neither when the daemon prepares
    /// the reply for what the owner confirmed, nor at the final check under its mutex. None of
    /// them allows or prevents a forced shutdown by itself.
    #[test]
    fn each_concern_outside_the_revision_is_compared_at_the_commit() {
        const ID: &str = "ffffffff-ffff-4fff-8fff-ffffffffffff";
        type Change = fn(&mut ShutdownConcerns);
        let changes: [(&str, Change); 6] = [
            ("uncertain", |c| c.uncertain = true),
            ("protection behind", |c| c.protection_behind = true),
            ("missing", |c| {
                c.missed_rejections = MissedRejections::new(1, 0)
            }),
            ("maybe missing", |c| {
                c.missed_rejections = MissedRejections::new(0, 1)
            }),
            ("one more missing", |c| {
                c.missed_rejections = MissedRejections::new(3, 0)
            }),
            ("shutdown failed", |c| c.shutdown_failed = true),
        ];
        let base = ShutdownConcerns {
            missed_rejections: MissedRejections::new(2, 0),
            ..ShutdownConcerns::default()
        };
        let input = |concerns: ShutdownConcerns| UnsavedInput {
            revision: 6,
            lock: LockInput {
                epoch: 4,
                number: 1,
                save: Some(SaveState::Pending),
            },
            revocations: vec![(ID, UnsavedState::NotSaved)],
            running: vec![(OperationKind::LockSave, 1)],
            saving_stopped: false,
            concerns,
            store_closed: false,
            oldest_operation: None,
            oldest_read: None,
            exit_blockers: Vec::new(),
            store_closing_for: None,
        };
        let confirmed = |concerns| Confirmed {
            revision: UnsavedRevision(SafeU64(6)),
            concerns,
        };
        let state = |concerns| ForceState {
            seq: SafeU64(1),
            phase: ForcePhase::ShuttingDown,
            unsaved: input(concerns),
        };
        // The final check, with `shown` confirmed and prepared, and `now` in the daemon.
        let commit = |shown: ShutdownConcerns, now: ShutdownConcerns| {
            let unsaved = input(shown);
            let reply = check_force(confirmed(shown), &state(shown)).unwrap();
            assert_eq!(reply.concerns(), shown);
            ForceExpectation::new(reply, &unsaved).check(ForceNow {
                phase: ForcePhase::ShuttingDown,
                revision: 6,
                saving_stopped: false,
                concerns: now,
                lock: unsaved.lock,
                revocations: unsaved.revocations.iter().copied(),
                running: unsaved.running.iter().copied(),
            })
        };
        let changed = Err(ForceRefusal::UnsavedChanged);
        assert_eq!(commit(base, base), Ok(()));
        for (what, change) in changes {
            let mut other = base;
            change(&mut other);
            assert_ne!(other, base, "{what}");
            // It changed after the reply was prepared, or before.
            assert_eq!(commit(base, other), changed, "{what}: at the final check");
            assert_eq!(
                commit(other, base),
                changed,
                "{what}: at the final check, back"
            );
            // The owner was shown one thing, and the daemon has another when it prepares.
            let prepared = check_force(confirmed(base), &state(other));
            assert_eq!(prepared.err(), changed.err(), "{what}: when it is prepared");
            // Alone, it neither allows nor prevents a forced shutdown.
            assert_eq!(commit(other, other), Ok(()), "{what}");
            let mut nothing = state(other);
            (nothing.unsaved.lock.save, nothing.unsaved.revocations) = (None, Vec::new());
            let refused = check_force(confirmed(other), &nothing);
            assert_eq!(refused.err(), Some(ForceRefusal::NothingUnsaved), "{what}");
        }
        // Numbers that can't be sent stop at the largest one, on both sides.
        let huge = |m| ShutdownConcerns {
            missed_rejections: MissedRejections::new(m, u64::MAX),
            ..base
        };
        assert_eq!(commit(huge(u64::MAX), huge(MAX_SAFE_INTEGER)), Ok(()));
        assert_eq!(commit(huge(u64::MAX), huge(MAX_SAFE_INTEGER - 1)), changed);
        // A repeat of the commit is only the same with the same concerns.
        let record = ForceRecord(Arc::new(Committed {
            id: RequestId(uuid::Uuid::from_u128(1)),
            instance_id: InstanceId(uuid::Uuid::from_u128(2)),
            forced: check_force(confirmed(base), &state(base)).unwrap(),
        }));
        let repeat = |id: u128, concerns| SentRequest {
            id: RequestId(uuid::Uuid::from_u128(id)),
            instance_id: InstanceId(uuid::Uuid::from_u128(2)),
            asked: Asked::ShutdownForce(confirmed(concerns)),
            expected: Expected::Nothing,
        };
        assert_eq!(
            record.compare_sent(&repeat(1, base)),
            ForceRepeat::Committed
        );
        assert_eq!(
            record.compare_sent(&repeat(3, base)),
            ForceRepeat::Committed
        );
        for (what, change) in changes {
            let mut other = base;
            change(&mut other);
            let same_id = record.compare_sent(&repeat(1, other));
            assert_eq!(same_id, ForceRepeat::Conflict, "{what}");
            let new_id = record.compare_sent(&repeat(3, other));
            assert_eq!(new_id, ForceRepeat::Finished, "{what}");
        }
    }

    /// The daemon may list its unsaved revocations in any order, and the check is the same. A
    /// different set never passes, also with the same totals: two devices that swap their
    /// states, a repeated entry for one that is missing, one more, one fewer.
    #[test]
    fn the_revocations_are_compared_in_any_order() {
        const IDS: [&str; 4] = [
            "11111111-1111-4111-8111-111111111111",
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
            "44444444-4444-4444-8444-444444444444",
        ];
        use UnsavedState::{NotSaved, Pending, Unknown};
        type List = Vec<(&'static str, UnsavedState)>;
        let unsaved = |revocations: List| UnsavedInput {
            revision: 6,
            lock: LockInput {
                epoch: 4,
                number: 1,
                save: None,
            },
            revocations,
            running: Vec::new(),
            saving_stopped: false,
            concerns: ShutdownConcerns::default(),
            store_closed: false,
            oldest_operation: None,
            oldest_read: None,
            exit_blockers: Vec::new(),
            store_closing_for: None,
        };
        let check = |expected: &List, now: &List| {
            let input = unsaved(expected.clone());
            let reply = ShutdownForced::from_view(&input.view()).unwrap();
            let expectation = ForceExpectation::new(reply, &input);
            let now = || ForceNow {
                phase: ForcePhase::ShuttingDown,
                revision: 6,
                saving_stopped: false,
                concerns: ShutdownConcerns::default(),
                lock: input.lock,
                revocations: now.iter().copied(),
                running: std::iter::empty(),
            };
            // Twice, so leftover marks from the first check can't matter.
            let first = expectation.check(now());
            assert_eq!(first, expectation.check(now()));
            first
        };
        let states = [Pending, NotSaved, Unknown, Pending];
        let base: List = IDS.iter().copied().zip(states).collect();
        // Every order of four, both ways round.
        let mut orders = 0;
        for n in 0..4 * 4 * 4 * 4 {
            let order = [n % 4, n / 4 % 4, n / 16 % 4, n / 64];
            if !(0..4).all(|i| order.contains(&i)) {
                continue;
            }
            let shuffled: List = order.map(|i| base[i]).to_vec();
            assert_eq!(check(&base, &shuffled), Ok(()), "{shuffled:?}");
            assert_eq!(check(&shuffled, &base), Ok(()), "{shuffled:?}");
            orders += 1;
        }
        assert_eq!(orders, 24);

        let changed = ForceRefusal::UnsavedChanged;
        let with = |edit: fn(&mut List)| {
            let mut list = base.clone();
            edit(&mut list);
            list.reverse();
            list
        };
        for (what, now) in [
            // The same totals: one of each state moves to the other device.
            ("swap", with(|l| (l[0].1, l[1].1) = (l[1].1, l[0].1))),
            (
                "swap with the last",
                with(|l| (l[1].1, l[3].1) = (l[3].1, l[1].1)),
            ),
            ("repeated instead of another", with(|l| l[3].0 = l[0].0)),
            ("one more", with(|l| l.push((IDS[3], NotSaved)))),
            ("one fewer", with(|l| l.truncate(3))),
            (
                "another device",
                with(|l| l[2].0 = "55555555-5555-4555-8555-555555555555"),
            ),
        ] {
            assert_eq!(check(&base, &now), Err(changed), "{what}");
        }

        // A repeated entry (a bug in the daemon) counts as often as it is there, on both sides.
        let twice: List = vec![(IDS[0], Pending), (IDS[1], NotSaved), (IDS[0], Pending)];
        let reordered: List = vec![(IDS[0], Pending), (IDS[0], Pending), (IDS[1], NotSaved)];
        assert_eq!(check(&twice, &reordered), Ok(()));
        let once: List = vec![(IDS[0], Pending), (IDS[1], NotSaved), (IDS[2], Pending)];
        assert_eq!(check(&twice, &once), Err(changed));
        assert_eq!(check(&once, &twice), Err(changed));
        let mixed: List = vec![(IDS[0], Pending), (IDS[1], NotSaved), (IDS[0], NotSaved)];
        assert_eq!(check(&twice, &mixed), Err(changed));
    }

    /// The table takes its memory once, and neither part ever grows past its limit. The limited
    /// part refuses more; the part for locks and revocations evicts instead.
    #[test]
    fn the_request_table_never_grows() {
        let mut table = StoredRequests::new();
        let capacity = (table.entries.capacity(), table.never_refused.capacity());
        assert!(capacity.0 >= MAX_STORED_REQUESTS);
        assert!(capacity.1 >= MAX_LOCKS_AND_REVOCATIONS);
        let now = Instant::now();
        let request = |n: usize, cmd: Command| {
            let id = format!("{n:08x}-0000-4000-8000-000000000000");
            Request {
                id: RequestId::parse(&id).unwrap(),
                instance_id: InstanceId::parse(&id).unwrap(),
                cmd,
            }
        };
        for n in 0..MAX_STORED_REQUESTS + 10 {
            let stored = table.insert(request(n, Command::PairingStart(Empty {})), now);
            match n < MAX_STORED_REQUESTS {
                true => assert_eq!(stored, Ok(None), "{n}"),
                false => assert_eq!(stored, Err(NotStored::Full), "{n}"),
            }
        }
        let first = 1000;
        for n in first..first + MAX_LOCKS_AND_REVOCATIONS + 10 {
            let stored = table.insert(request(n, Command::EmergencyLock(Empty {})), now);
            assert!(stored.is_ok(), "{n}: a lock is never refused");
        }
        assert_eq!(table.entries.len(), MAX_STORED_REQUESTS);
        assert_eq!(table.never_refused.len(), MAX_LOCKS_AND_REVOCATIONS);
        assert_eq!(
            (table.entries.capacity(), table.never_refused.capacity()),
            capacity
        );
    }

    /// Exactly the commands that may get `tooManyOperations` can be refused because the table is
    /// full. Exactly the commands that start an operation are stored. Every command is checked.
    #[test]
    fn only_commands_that_may_get_too_many_operations_are_limited() {
        let id = InstanceId::parse("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa").unwrap();
        let (session, pairing) = (SessionId(id.0), PairingId(id.0));
        let all = [
            Asked::Snapshot,
            Asked::DevicesList,
            Asked::AuditList,
            Asked::OperationGet(OperationId(id.0)),
            Asked::PairingStart,
            Asked::PairingQr(session),
            Asked::PairingCancel(session),
            Asked::PairingApprove(session, pairing),
            Asked::PairingReject(session, pairing),
            Asked::DeviceRevoke(DeviceId(id.0)),
            Asked::EmergencyLock,
            Asked::EmergencyUnlock(LockEpoch::from_daemon(1)),
            Asked::Shutdown,
            Asked::ShutdownForce(Confirmed {
                revision: UnsavedRevision(SafeU64(1)),
                concerns: ShutdownConcerns::default(),
            }),
        ];
        for asked in all {
            let rule = not_started_rule(asked, NotStartedReason::TooManyOperations);
            assert_eq!(
                rule == Rule::NotRun,
                asked.kept() == Kept::Limited,
                "{asked:?}"
            );
            assert_ne!(rule, Rule::Unclear, "{asked:?}");
        }
        let never = [Asked::EmergencyLock, Asked::DeviceRevoke(DeviceId(id.0))];
        for asked in never {
            assert_eq!(asked.kept(), Kept::NeverRefused, "{asked:?}");
            assert!(asked.starts_operation());
        }
    }

    /// A kind of operation that the expectation doesn't know is refused, and never panics. (No
    /// such kind exists yet, so this passes a shorter list of kinds.)
    #[test]
    fn an_unknown_kind_of_operation_is_refused_without_a_panic() {
        let all = OperationKind::ALL;
        let (known, unknown) = all.split_at(all.len() - 1);
        let mut sums = vec![0u64; known.len()];
        let added = add_running(&mut sums, known, [(known[0], 2), (known[0], 3)]);
        assert_eq!((added, sums[0]), (true, 5));
        let added = add_running(&mut sums, known, [(unknown[0], 1)]);
        assert!(!added);
        // And with every kind, all of them are found.
        let mut sums = [0u64; OperationKind::ALL.len()];
        let each = OperationKind::ALL.iter().map(|kind| (*kind, 1));
        assert!(add_running(&mut sums, OperationKind::ALL, each));
        assert_eq!(sums, [1; OperationKind::ALL.len()]);
    }

    /// A secret that doesn't fit is an error. It never makes the buffer grow.
    #[test]
    fn a_secret_buffer_refuses_to_grow() {
        let fits = "x".repeat(SECRET_BUFFER - 2); // plus two quotes
        let json = to_json(&fits, MAX_RESPONSE_BYTES, true).unwrap();
        assert_eq!(
            (json.len(), json.capacity()),
            (SECRET_BUFFER, SECRET_BUFFER)
        );

        let too_long = format!("{fits}x");
        let secret = to_json(&too_long, MAX_RESPONSE_BYTES, true);
        assert_eq!(secret.err(), Some(ProtoError::TooLarge));
        // Only the secret flag makes the difference, and `max` still applies.
        assert!(to_json(&too_long, MAX_RESPONSE_BYTES, false).is_ok());
        for secret in [true, false] {
            let small = to_json(&"abc", 4, secret);
            assert_eq!(small.err(), Some(ProtoError::TooLarge));
        }
    }

    fn stuck_shown() -> AbandonShown {
        AbandonShown {
            lifecycle: Lifecycle::Closing,
            exit_blockers: [ExitBlocker::StoreClosing].into_iter().collect(),
            unsaved_revision: UnsavedRevision(SafeU64(6)),
            uncertain: false,
            protection_behind: false,
            missed_rejections: MissedRejections::default(),
            shutdown_failed: false,
        }
    }

    fn now_of(shown: AbandonShown) -> AbandonNow {
        AbandonNow {
            phase: ForcePhase::ShuttingDown,
            poisoned: false,
            lifecycle: shown.lifecycle,
            exit_blockers: shown.exit_blockers,
            revision: shown.unsaved_revision.get(),
            concerns: shown.concerns(),
            anything_unsaved: false,
            store_closing_for: Some(STORE_CLOSE_STUCK_AFTER),
        }
    }

    /// A30-가: the abandon gate decides in its order, and nothing that is unsaved, running or
    /// not stuck can be abandoned, also with a poisoned state or a confirmation of an
    /// unreadable one. Every value that was shown is compared.
    #[test]
    fn the_abandon_gate_refuses_anything_unsaved_running_changed_or_not_stuck() {
        use ForceRefusal::*;
        let shown = stuck_shown();
        let check = |shown: Option<AbandonShown>, now: AbandonNow| {
            let expected = AbandonExpectation {
                reply: ShutdownAbandoned { shown },
            };
            expected.check(&now)
        };
        assert_eq!(check(Some(shown), now_of(shown)), Ok(()));
        type Edit = fn(&mut AbandonNow);
        let cases: [(Edit, ForceRefusal); 10] = [
            (|n| n.phase = ForcePhase::Running, NotShuttingDown),
            (|n| n.phase = ForcePhase::Over, ShutdownFinished),
            (|n| n.anything_unsaved = true, UnsavedChanged),
            (|n| n.lifecycle = Lifecycle::Draining, UnsavedChanged),
            (
                |n| n.exit_blockers = ExitBlockerSet::default(),
                UnsavedChanged,
            ),
            (|n| n.revision += 1, UnsavedChanged),
            (|n| n.concerns.uncertain = true, UnsavedChanged),
            (|n| n.concerns.protection_behind = true, UnsavedChanged),
            (
                |n| n.concerns.missed_rejections = MissedRejections::new(0, 1),
                UnsavedChanged,
            ),
            (|n| n.concerns.shutdown_failed = true, UnsavedChanged),
        ];
        for (i, (edit, refusal)) in cases.into_iter().enumerate() {
            for poisoned in [false, true] {
                let mut now = now_of(shown);
                now.poisoned = poisoned;
                edit(&mut now);
                assert_eq!(check(Some(shown), now), Err(refusal), "{i} {poisoned}");
            }
        }
        // Exactly what was shown, but nothing shows it stuck.
        let mut running = shown;
        running.lifecycle = Lifecycle::Draining;
        running.exit_blockers = [ExitBlocker::OperationsRunning].into_iter().collect();
        assert_eq!(check(Some(running), now_of(running)), Err(NotStuck));
        // A failed shutdown task is stuck, also without its blocker; so is a poisoned state.
        let mut failed = running;
        failed.shutdown_failed = true;
        assert_eq!(check(Some(failed), now_of(failed)), Ok(()));
        let poisoned = AbandonNow {
            poisoned: true,
            ..now_of(running)
        };
        assert_eq!(check(None, poisoned), Ok(()));
        // A33: never for a confirmation of a shown state, even if every value is the same.
        assert_eq!(check(Some(running), poisoned), Err(UnsavedChanged));
        let failed_poisoned = AbandonNow {
            poisoned: true,
            ..now_of(failed)
        };
        assert_eq!(check(Some(failed), failed_poisoned), Err(UnsavedChanged));
        // A33: the store's close is stuck only once it has lasted 30 s; a failed task at once.
        let just_short = STORE_CLOSE_STUCK_AFTER - Duration::from_millis(1);
        for (closing_for, want) in [
            (None, Err(NotStuck)),
            (Some(Duration::ZERO), Err(NotStuck)),
            (Some(just_short), Err(NotStuck)),
            (Some(STORE_CLOSE_STUCK_AFTER), Ok(())),
            (Some(STORE_CLOSE_STUCK_AFTER * 10), Ok(())),
        ] {
            let now = AbandonNow {
                store_closing_for: closing_for,
                ..now_of(shown)
            };
            assert_eq!(check(Some(shown), now), want, "{closing_for:?}");
        }
        let mut task_failed = shown;
        task_failed.exit_blockers = [ExitBlocker::ShutdownFailed].into_iter().collect();
        task_failed.shutdown_failed = true;
        let now = AbandonNow {
            store_closing_for: Some(Duration::ZERO),
            ..now_of(task_failed)
        };
        assert_eq!(check(Some(task_failed), now), Ok(()));
        // The revision can't tell states apart at its end.
        let mut max = shown;
        max.unsaved_revision = UnsavedRevision(SafeU64(SafeU64::MAX));
        assert_eq!(check(Some(max), now_of(max)), Err(UnsavedChanged));

        // An unreadable state only while it is poisoned, and only during a shutdown, and still
        // never with anything that it lists as unsaved.
        let unreadable = AbandonNow {
            poisoned: true,
            ..now_of(running)
        };
        assert_eq!(check(None, unreadable), Ok(()));
        let readable = AbandonNow {
            poisoned: false,
            ..unreadable
        };
        assert_eq!(check(None, readable), Err(UnsavedChanged));
        let unsaved = AbandonNow {
            anything_unsaved: true,
            ..unreadable
        };
        assert_eq!(check(None, unsaved), Err(UnsavedChanged));
        let running_daemon = AbandonNow {
            phase: ForcePhase::Running,
            ..unreadable
        };
        assert_eq!(check(None, running_daemon), Err(NotShuttingDown));
    }

    /// The blockers that were shown decode only as a strict set, and round-trip.
    #[test]
    fn abandon_requests_decode_strictly() {
        let shown = stuck_shown();
        let request = Request {
            id: RequestId::parse("ffffffff-ffff-4fff-8fff-ffffffffffff").unwrap(),
            instance_id: InstanceId::parse("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee").unwrap(),
            cmd: Command::ShutdownAbandon(ShutdownAbandon { shown: Some(shown) }),
        };
        let frame = encode_request(&request).unwrap();
        let text = std::str::from_utf8(frame.as_bytes()).unwrap().to_owned();
        assert!(
            text.contains(r#""exitBlockers":["storeClosing"]"#),
            "{text}"
        );
        assert_eq!(decode_request(text.as_bytes()).unwrap(), request);
        for bad in [
            r#""exitBlockers":["storeClosing","storeClosing"]"#,
            r#""exitBlockers":["storeClosing","shutdownFailed"]"#,
            r#""exitBlockers":["somethingNew"]"#,
            r#""exitBlockers":null"#,
        ] {
            let doc = text.replace(r#""exitBlockers":["storeClosing"]"#, bad);
            assert!(decode_request(doc.as_bytes()).is_err(), "{doc}");
        }
        for bad in [r#""lifecycle":"stuck""#, r#""lifecycle":null"#] {
            let doc = text.replace(r#""lifecycle":"closing""#, bad);
            assert!(decode_request(doc.as_bytes()).is_err(), "{doc}");
        }
        let missing = text.replace(r#","shutdownFailed":false"#, "");
        assert!(decode_request(missing.as_bytes()).is_err(), "{missing}");
        let no_shown = text.replace(r#""shown":"#, r#""seen":"#);
        assert!(decode_request(no_shown.as_bytes()).is_err(), "{no_shown}");
    }

    /// A committed abandon answers its own repeat, and only that.
    #[test]
    fn an_abandon_record_replays_only_the_same_confirmation() {
        let id = RequestId::parse("ffffffff-ffff-4fff-8fff-ffffffffffff").unwrap();
        let other_id = RequestId::parse("dddddddd-dddd-4ddd-8ddd-dddddddddddd").unwrap();
        let instance = InstanceId::parse("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee").unwrap();
        let shown = stuck_shown();
        let record = AbandonRecord(Arc::new(AbandonCommitted {
            id,
            instance_id: instance,
            abandoned: ShutdownAbandoned { shown: Some(shown) },
        }));
        let request = |id, shown| Request {
            id,
            instance_id: instance,
            cmd: Command::ShutdownAbandon(ShutdownAbandon { shown }),
        };
        let mut changed = shown;
        changed.uncertain = true;
        assert_eq!(
            record.compare(&request(id, Some(shown))),
            ForceRepeat::Committed
        );
        assert_eq!(
            record.compare(&request(other_id, Some(shown))),
            ForceRepeat::Committed
        );
        assert_eq!(record.compare(&request(id, None)), ForceRepeat::Conflict);
        let finished = record.compare(&request(other_id, Some(changed)));
        assert_eq!(finished, ForceRepeat::Finished);
        let snapshot = Request {
            id: other_id,
            instance_id: instance,
            cmd: Command::Snapshot(Empty {}),
        };
        assert_eq!(record.compare(&snapshot), ForceRepeat::Unrelated);
    }

    /// The client offers an abandon only for a stuck shutdown with nothing unsaved, or for an
    /// `internal` answer to `snapshot`. Its request carries exactly what was shown, its commit
    /// is only accepted with the same values, and a newer state that differs replaces it.
    #[test]
    fn the_client_offers_an_abandon_only_for_a_stuck_state_with_nothing_unsaved() {
        const ID: &str = "ffffffff-ffff-4fff-8fff-ffffffffffff";
        const INST: &str = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee";
        let instance_id = InstanceId::parse(INST).unwrap();
        let input = |blockers: Vec<ExitBlocker>, lock: Option<SaveState>| UnsavedInput {
            revision: 6,
            lock: LockInput {
                epoch: 4,
                number: 1,
                save: lock,
            },
            revocations: vec![],
            running: vec![],
            saving_stopped: false,
            concerns: ShutdownConcerns::default(),
            store_closed: false,
            oldest_operation: None,
            oldest_read: None,
            exit_blockers: blockers,
            store_closing_for: Some(STORE_CLOSE_STUCK_AFTER),
        };
        let sent = |cmd| {
            SentRequest::of(&Request {
                id: RequestId::parse(ID).unwrap(),
                instance_id,
                cmd,
            })
        };
        let reply = |seq, result| Response {
            id: Some(RequestId::parse(ID).unwrap()),
            instance_id,
            seq: SafeU64(seq),
            result,
        };
        let state = |lifecycle, input: &UnsavedInput<'_>, seq| {
            let ok = OkResult::shutdown(lifecycle, input);
            (
                sent(Command::Shutdown(Empty {})),
                reply(seq, CommandResult::Ok(ok)),
            )
        };
        let warning = |(sent, reply): (SentRequest, Response)| {
            AbandonWarning::new(&sent, &reply, Instant::now())
        };
        let stuck = input(vec![ExitBlocker::StoreClosing], None);
        let w = warning(state(Lifecycle::Closing, &stuck, 10)).unwrap();
        assert_eq!(w.shown, Some(stuck_shown()));
        let unsaved = input(
            vec![ExitBlocker::Unsaved, ExitBlocker::StoreClosing],
            Some(SaveState::Pending),
        );
        let refused = warning(state(Lifecycle::Closing, &unsaved, 10));
        assert_eq!(refused.err(), Some(NoAbandon::SomethingUnsaved));
        let waiting = input(vec![ExitBlocker::OperationsRunning], None);
        let refused = warning(state(Lifecycle::Draining, &waiting, 10));
        assert_eq!(refused.err(), Some(NoAbandon::NotStuck));
        let refused = warning(state(Lifecycle::Running, &stuck, 10));
        assert_eq!(refused.err(), Some(NoAbandon::WrongLifecycle));
        // A33: a close that hasn't lasted 30 s isn't stuck yet, and says how long is left; one
        // whose time isn't known never is. The wire carries what is left.
        let mut young = input(vec![ExitBlocker::StoreClosing], None);
        young.store_closing_for = Some(Duration::from_secs(10));
        let refused = warning(state(Lifecycle::Closing, &young, 10));
        let left = Duration::from_secs(20);
        assert_eq!(refused.err(), Some(NoAbandon::NotStuckYet(left)));
        let OkResult::Shutdown(view) = OkResult::shutdown(Lifecycle::Closing, &young) else {
            panic!("not a shutdown view")
        };
        let observed = view.unsaved.observed().unwrap();
        assert_eq!(observed.stuck_after(), Some(left));
        let read_at = Instant::now();
        let later = read_at + Duration::from_secs(5);
        let left_later = observed.stuck_after_at(read_at, later);
        assert_eq!(left_later, Some(Duration::from_secs(15)));
        let json = to_json(&view, MAX_RESPONSE_BYTES, false).unwrap();
        let text = std::str::from_utf8(&json).unwrap();
        assert!(text.contains(r#""stuckAfterMs":20000"#), "{text}");
        let mut unknown = young.clone();
        unknown.store_closing_for = None;
        let refused = warning(state(Lifecycle::Closing, &unknown, 10));
        assert_eq!(refused.err(), Some(NoAbandon::NotStuck));
        // Without the blocker, nothing is sent, whatever the time.
        let OkResult::Shutdown(view) = OkResult::shutdown(Lifecycle::Draining, &waiting) else {
            panic!("not a shutdown view")
        };
        assert_eq!(view.unsaved.observed().unwrap().stuck_after(), None);

        // `internal` for a snapshot is an unreadable state; for anything else it is nothing.
        let internal = || {
            CommandResult::Error(ErrorBody {
                code: ErrorCode::Internal,
            })
        };
        let snapshot = sent(Command::Snapshot(Empty {}));
        let unreadable = AbandonWarning::new(&snapshot, &reply(11, internal()), Instant::now());
        assert_eq!(unreadable.unwrap().shown, None);
        let other = sent(Command::Shutdown(Empty {}));
        let none = AbandonWarning::new(&other, &reply(11, internal()), Instant::now());
        assert_eq!(none.err(), Some(NoAbandon::NoState));

        // The request, and only the same values as its commit.
        let log = StateLog::new();
        let shown = w.show(&mut NoScreen).unwrap().check(&log).unwrap();
        let (request, sent_abandon) = shown.confirm().into_request(RequestId::parse(ID).unwrap());
        let Command::ShutdownAbandon(cmd) = request.cmd else {
            panic!("not an abandon");
        };
        assert_eq!(cmd.shown, Some(stuck_shown()));
        let mut changed = stuck_shown();
        changed.unsaved_revision = UnsavedRevision(SafeU64(7));
        for (shown, answered) in [
            (Some(stuck_shown()), true),
            (Some(changed), false),
            (None, false),
        ] {
            let ok = OkResult::ShutdownAbandoned(ShutdownAbandoned { shown });
            let attempt = judge_reply(
                sent_abandon_copy(&sent_abandon),
                reply(12, CommandResult::Ok(ok)),
            );
            assert_eq!(
                matches!(attempt, Attempt::Answered(_)),
                answered,
                "{shown:?}"
            );
        }

        // A newer state with something unsaved replaces a shown warning; the same one doesn't.
        let shown_again = |log: &StateLog| {
            let w = warning(state(Lifecycle::Closing, &stuck, 10)).unwrap();
            w.show(&mut NoScreen).unwrap().check(log)
        };
        let (s, r) = state(Lifecycle::Closing, &stuck, 20);
        log.record(&s, &r, Instant::now());
        assert!(shown_again(&log).is_ok());
        let (s, r) = state(Lifecycle::Closing, &unsaved, 30);
        log.record(&s, &r, Instant::now());
        assert!(shown_again(&log).is_err());
    }

    /// A copy that still expects the commit, as the client's own does.
    fn sent_abandon_copy(sent: &SentRequest) -> SentRequest {
        SentRequest {
            id: sent.id,
            instance_id: sent.instance_id,
            asked: sent.asked,
            expected: match &sent.expected {
                Expected::Abandon(a) => Expected::Abandon(*a),
                _ => Expected::Nothing,
            },
        }
    }

    struct NoScreen;

    impl AbandonWarningScreen for NoScreen {
        type Error = std::convert::Infallible;
        fn risk(&mut self, _: AbandonRisk) -> Result<(), Self::Error> {
            Ok(())
        }
        fn why(&mut self, _: AbandonWhy) -> Result<(), Self::Error> {
            Ok(())
        }
        fn observed(&mut self, _: Option<&UnsavedObserved>, _: Instant) -> Result<(), Self::Error> {
            Ok(())
        }
    }
}

// ------------------------------------------------------------------------------------------
// PC schedule management (P4e), admin side (PROTOCOL §13.6, appendix "admin side").
//
// Variants of `Command`, `OkResult` and `ConfigDone`; the daemon answers them in
// `admin/schedule.rs` (code written, not compiled). Read `scheduleList{}` →
// `scheduleList{ScheduleListView}`; changes
// `schedulePause`/`scheduleResume`/`scheduleDelete{scheduleId}` → `configSaved{change:
// schedulePaused|scheduleResumed|scheduleDeleted{ScheduleChanged}}` or
// `scheduleRefused{ScheduleRefusedView}`. The PC never approves a schedule: the approval is
// signed on the phone (approve-v1 `schedule.approve`), and nothing here carries a signature.
// ------------------------------------------------------------------------------------------

/// Schedules in one [`ScheduleListView`] (more are counted in `omitted`).
pub const SCHEDULES_MAX: usize = 64;

/// The typed confirmation of `scheduleDelete` on the PC (the GUI's and the CLI's; the wire
/// command has no confirmation field: deleting only narrows).
pub const SCHEDULE_DELETE_WORD: &str = "예약 삭제";

/// `sch-` and 1 to 60 of `[0-9a-z-]` (`sch-<32hex>`, and `<id>-t<8hex>` after a tzdb change).
fn is_schedule_id(s: &str) -> bool {
    s.len() <= 64
        && s.strip_prefix("sch-").is_some_and(|rest| {
            !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'-')
        })
}

/// One display line from the daemon (rule text, time zone, next run, reason): 1 to 256 bytes,
/// no control character. Display only: the PC never parses it.
fn is_schedule_line(s: &str) -> bool {
    !s.is_empty() && s.len() <= 256 && !s.chars().any(char::is_control)
}

validated_string!(
    /// A schedule's ID.
    ScheduleId,
    is_schedule_id
);
validated_string!(
    /// A display line of a schedule.
    ScheduleLine,
    is_schedule_line
);

wire_enum! {
    /// A schedule's state (`schedule.state.state`, §13.6).
    pub enum ScheduleState {
        Draft = "draft",
        Active = "active",
        Paused = "paused",
        NeedsReapproval = "needs_reapproval",
        Ended = "ended",
    }
}

wire_enum! {
    /// The newest occurrence's state (`schedule.occurrence.state`, §13.6).
    pub enum ScheduleRunState {
        Fired = "fired",
        Skipped = "skipped",
        Missed = "missed",
        Retry = "retry",
        Failed = "failed",
        Done = "done",
        NeedsConfirmation = "needs_confirmation",
    }
}

wire_enum! {
    /// Why a schedule change was not made (nothing changed).
    pub enum ScheduleRefusal {
        /// `scheduler` is not in effect (resume only; pause and delete are always allowed).
        FeatureOff = "featureOff",
        /// The profile, folder or tzdb changed: resume needs a new approval on the phone.
        NeedsReapproval = "needsReapproval",
        /// Not possible in its state (resume of an active one, anything on an ended one), or
        /// another change came first.
        WrongState = "wrongState",
        /// The schedule store can't be read or written now.
        StoreUnavailable = "storeUnavailable",
    }
}

strict_struct! {
    /// The newest occurrence of a schedule.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ScheduleLastRun {
        pub state: ScheduleRunState = "state",
        /// When it was due.
        pub due_at: UnixTime = "dueAt",
        pub reason: Option<ScheduleLine> = "reason",
    }
}

strict_struct! {
    /// One schedule as the PC lists it. No instruction text, no path, no digest.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ScheduleAdminView {
        pub schedule_id: ScheduleId = "scheduleId",
        /// The agent's profile and name as the store has them now.
        pub profile_id: ExecProfileId = "profileId",
        pub agent_name: DisplayName = "agentName",
        pub handle: Option<AgentHandle> = "handle",
        pub project: AiProjectName = "project",
        /// `매일 03:00 (Asia/Seoul)`: the daemon's text.
        pub rule_text: ScheduleLine = "ruleText",
        pub tz: ScheduleLine = "tz",
        /// The next run as the daemon shows it (`nextRuns[0]`); `null` when none is due.
        pub next_run: Option<ScheduleLine> = "nextRun",
        pub state: ScheduleState = "state",
        /// `schedule.state.reason`, as sent.
        pub reason: Option<ScheduleLine> = "reason",
        pub fired_count: u32 = "firedCount",
        pub last_run: Option<ScheduleLastRun> = "lastRun",
    }
}

strict_struct! {
    /// `scheduleList{}`'s answer.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ScheduleListView {
        pub schedules: Bounded<ScheduleAdminView, SCHEDULES_MAX> = "schedules",
        /// The `scheduler` feature is in effect (off: nothing fires).
        pub scheduler_on: bool = "schedulerOn",
        pub omitted: u32 = "omitted",
    }
}

strict_struct! {
    /// `schedulePause`, `scheduleResume` and `scheduleDelete`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ScheduleRef {
        pub schedule_id: ScheduleId = "scheduleId",
    }
}

strict_struct! {
    /// A schedule change that was made (`configSaved` change `schedulePaused`,
    /// `scheduleResumed` or `scheduleDeleted`).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ScheduleChanged {
        pub schedule_id: ScheduleId = "scheduleId",
        pub state: ScheduleState = "state",
    }
}

strict_struct! {
    /// `scheduleRefused`: nothing changed.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct ScheduleRefusedView {
        pub schedule_id: ScheduleId = "scheduleId",
        pub reason: ScheduleRefusal = "reason",
    }
}

#[cfg(test)]
mod ai_mcp_access_tests {
    use super::AiMcpAccess;

    /// `browser` is the one optional key: left out means `false`, written only when `true`, and
    /// it needs `on` like `rw`.
    #[test]
    fn browser_key_is_optional_and_needs_on() {
        let parse = |s: &str| serde_json::from_str::<AiMcpAccess>(s);
        assert_eq!(parse(r#"{"on":true,"rw":true}"#).unwrap(), AiMcpAccess::RW);
        assert_eq!(
            parse(r#"{"on":true,"rw":true,"browser":true}"#).unwrap(),
            AiMcpAccess::RW_BROWSER
        );
        assert_eq!(
            parse(r#"{"on":true,"rw":true,"browser":false}"#).unwrap(),
            AiMcpAccess::RW
        );
        for bad in [
            r#"{"on":false,"rw":false,"browser":true}"#,
            r#"{"on":true}"#,
            r#"{"on":true,"rw":true,"x":1}"#,
            r#"{"on":true,"rw":true,"browser":true,"browser":true}"#,
            r#"{"on":true,"rw":true,"browser":1}"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert_eq!(
            serde_json::to_string(&AiMcpAccess::RW).unwrap(),
            r#"{"on":true,"rw":true}"#
        );
        assert_eq!(
            serde_json::to_string(&AiMcpAccess::RW_BROWSER).unwrap(),
            r#"{"on":true,"rw":true,"browser":true}"#
        );
        assert_eq!(
            serde_json::to_string(&AiMcpAccess::OFF).unwrap(),
            r#"{"on":false,"rw":false}"#
        );
    }
}

// ------------------------------------------------------------------------------------------
// The agent browser's saved logins (design `agent-browser.md` step 5), PC only.
//
// Variants of `Command`, `OkResult` and `ConfigDone`; the daemon answers them in
// `admin/browser_sites.rs`. Read `browserSiteList{}` → `browserSiteList{BrowserSiteListView}`
// (never a user name or a password: only whether one is set). Changes `browserSiteAdd`,
// `browserSiteEdit`, `browserSiteRemove`, `browserApprovalRevoke` → `configSaved{change:
// browserSiteAdded|browserSiteEdited|browserSiteRemoved|browserApprovalRevoked}`. The values go
// from the PC to the daemon only in `browserSiteAdd`/`browserSiteEdit` ([`SiteSecret`]: wiped
// when dropped, hidden from `Debug`); no phone message ever carries one. Adding and editing are
// refused during the emergency lock (`configLocked`); removing and revoking are not.
// ------------------------------------------------------------------------------------------

/// Sites in one [`BrowserSiteListView`] (the store's limit).
pub const BROWSER_SITES_MAX: usize = 64;
/// Remembered approvals in one [`BrowserSiteListView`].
pub const BROWSER_APPROVALS_MAX: usize = 256;
/// Origins of one site, and its `alsoAllowOrigins`.
pub const BROWSER_SITE_ORIGINS_MAX: usize = 8;
/// Agents allowed to use one site.
pub const BROWSER_SITE_AGENTS_MAX: usize = 32;
/// Longest user name or password.
pub const SITE_SECRET_MAX_BYTES: usize = 1024;
/// The shortest user name or password: a value of one or two characters would be masked
/// wherever those characters appear in what the agent reads (B4), so it is refused at entry.
pub const SITE_SECRET_MIN_CHARS: usize = 3;
/// The typed confirmation of saving a login on the PC (the GUI's and the CLI's; the wire
/// command has no confirmation field).
pub const BROWSER_SITE_SAVE_WORD: &str = "로그인 저장";
/// The typed confirmation of removing a saved login.
pub const BROWSER_SITE_REMOVE_WORD: &str = "로그인 삭제";

/// `site-` + 32 lowercase hex.
fn is_browser_site_id(s: &str) -> bool {
    s.strip_prefix("site-").is_some_and(|h| {
        h.len() == 32 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// `bap-` + 1 to 124 of `A-Z a-z 0-9 . _ : -`.
fn is_browser_approval_id(s: &str) -> bool {
    s.len() <= 128
        && s.strip_prefix("bap-").is_some_and(|r| {
            !r.is_empty()
                && r.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
        })
}

/// An origin entry as typed: 1 to 300 printable ASCII characters without a space (the daemon
/// parses and normalises it; a Unicode host is typed as punycode or left to the GUI's
/// conversion).
fn is_site_origin(s: &str) -> bool {
    !s.is_empty() && s.len() <= 300 && s.bytes().all(|b| b.is_ascii_graphic())
}

/// 1 to 128 bytes, no control character.
fn is_site_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control)
}

validated_string!(
    /// A saved login's ID.
    BrowserSiteId,
    is_browser_site_id
);
validated_string!(
    /// A remembered approval's ID.
    BrowserApprovalId,
    is_browser_approval_id
);
validated_string!(
    /// An origin entry: `https://host[:port]` or `https://*.domain[:port]`.
    SiteOrigin,
    is_site_origin
);
validated_string!(
    /// A saved login's name.
    SiteLabel,
    is_site_label
);

/// A user name or password from the PC: empty (none), or [`SITE_SECRET_MIN_CHARS`] characters
/// to [`SITE_SECRET_MAX_BYTES`] bytes without a control character; wiped when dropped, `Debug`
/// shows nothing.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SiteSecret(Zeroizing<String>);

impl SiteSecret {
    pub fn new(s: Zeroizing<String>) -> Result<Self, ProtoError> {
        let short = !s.is_empty() && s.chars().count() < SITE_SECRET_MIN_CHARS;
        if s.len() <= SITE_SECRET_MAX_BYTES && !short && !s.chars().any(char::is_control) {
            Ok(Self(s))
        } else {
            Err(ProtoError::Invalid("SiteSecret"))
        }
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for SiteSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl<'de> Deserialize<'de> for SiteSecret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = SecretString::deserialize(d)?;
        SiteSecret::new(s.0).map_err(|_| de::Error::custom("a user name or password breaks a rule"))
    }
}

impl Serialize for SiteSecret {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

strict_struct! {
    /// One saved login as the PC lists it: never the values, only whether each is set.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BrowserSiteView {
        pub site_id: BrowserSiteId = "siteId",
        pub label: SiteLabel = "label",
        pub origins: Bounded<SiteOrigin, BROWSER_SITE_ORIGINS_MAX> = "origins",
        pub allowed_agents: Bounded<ExecProfileId, BROWSER_SITE_AGENTS_MAX> = "allowedAgents",
        pub headed: bool = "headed",
        pub also_allow_origins: Bounded<SiteOrigin, BROWSER_SITE_ORIGINS_MAX> = "alsoAllowOrigins",
        pub revision: u64 = "revision",
        pub created_at: UnixTime = "createdAt",
        pub has_username: bool = "hasUsername",
        pub has_password: bool = "hasPassword",
    }
}

strict_struct! {
    /// One remembered phone approval of an earlier build. Not used any more (owner decision
    /// 2026-12-17: a fill needs no approval); listed and revocable for compatibility only.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BrowserApprovalView {
        pub approval_id: BrowserApprovalId = "approvalId",
        pub site_id: BrowserSiteId = "siteId",
        pub agent_id: ExecProfileId = "agentId",
        pub device_id: DeviceId = "deviceId",
        pub granted_at: UnixTime = "grantedAt",
        pub expires_at: UnixTime = "expiresAt",
    }
}

strict_struct! {
    /// `browserSiteList{}`'s answer.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BrowserSiteListView {
        pub sites: Bounded<BrowserSiteView, BROWSER_SITES_MAX> = "sites",
        pub approvals: Bounded<BrowserApprovalView, BROWSER_APPROVALS_MAX> = "approvals",
        /// The `browser_credentials` feature is in effect (off: nothing is ever filled).
        pub credentials_on: bool = "credentialsOn",
    }
}

strict_struct! {
    /// Save a new login. `tosChecked` must be `true` (the owner confirmed that the site's terms
    /// allow an automated login). `allowedAgents` is ignored by the daemon and the PC sends it
    /// empty (owner decision 2026-12-17: every agent with the browser may use every saved login);
    /// kept on the wire for compatibility.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BrowserSiteAdd {
        pub label: SiteLabel = "label",
        pub origins: Bounded<SiteOrigin, BROWSER_SITE_ORIGINS_MAX> = "origins",
        pub username: SiteSecret = "username",
        pub password: SiteSecret = "password",
        pub allowed_agents: Bounded<ExecProfileId, BROWSER_SITE_AGENTS_MAX> = "allowedAgents",
        pub headed: bool = "headed",
        pub also_allow_origins: Bounded<SiteOrigin, BROWSER_SITE_ORIGINS_MAX> = "alsoAllowOrigins",
        pub tos_checked: bool = "tosChecked",
    }
}

strict_struct! {
    /// Change a saved login whose revision is still `expectedRevision`. A `null` user name or
    /// password keeps the stored one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BrowserSiteEdit {
        pub site_id: BrowserSiteId = "siteId",
        pub expected_revision: u64 = "expectedRevision",
        pub label: SiteLabel = "label",
        pub origins: Bounded<SiteOrigin, BROWSER_SITE_ORIGINS_MAX> = "origins",
        pub username: Option<SiteSecret> = "username",
        pub password: Option<SiteSecret> = "password",
        pub allowed_agents: Bounded<ExecProfileId, BROWSER_SITE_AGENTS_MAX> = "allowedAgents",
        pub headed: bool = "headed",
        pub also_allow_origins: Bounded<SiteOrigin, BROWSER_SITE_ORIGINS_MAX> = "alsoAllowOrigins",
        pub tos_checked: bool = "tosChecked",
    }
}

strict_struct! {
    /// `browserSiteRemove` (its approvals go with it).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BrowserSiteRef {
        pub site_id: BrowserSiteId = "siteId",
    }
}

strict_struct! {
    /// `browserApprovalRevoke`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BrowserApprovalRef {
        pub approval_id: BrowserApprovalId = "approvalId",
    }
}

strict_struct! {
    /// A saved login was added or edited.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BrowserSiteChanged {
        pub site_id: BrowserSiteId = "siteId",
        pub revision: u64 = "revision",
    }
}

#[cfg(test)]
mod browser_site_tests {
    use super::*;

    #[test]
    fn values_are_hidden_and_checked() {
        let add: BrowserSiteAdd = serde_json::from_str(
            r#"{"label":"Bank","origins":["https://bank.example"],"username":"me-USER-X","password":"PW-SECRET-X","allowedAgents":["exec-0123456789abcdef0123456789abcdef"],"headed":false,"alsoAllowOrigins":[],"tosChecked":true}"#,
        )
        .unwrap();
        let d = format!("{add:?}");
        assert!(!d.contains("PW-SECRET-X") && !d.contains("me-USER-X"), "{d}");
        assert_eq!(add.password.expose(), "PW-SECRET-X");
        for bad in [
            r#"{"label":"Bank","origins":["https://bank.example"],"username":"abc","password":"bcd\n","allowedAgents":[],"headed":false,"alsoAllowOrigins":[],"tosChecked":true}"#,
            r#"{"label":"Bank","origins":["https://bank example"],"username":"abc","password":"bcd","allowedAgents":[],"headed":false,"alsoAllowOrigins":[],"tosChecked":true}"#,
            r#"{"label":"Bank","origins":["https://bank.example"],"username":"abc","password":"bcd","allowedAgents":[],"headed":false,"alsoAllowOrigins":[],"tosChecked":true,"httpAllowed":true}"#,
        ] {
            assert!(serde_json::from_str::<BrowserSiteAdd>(bad).is_err(), "{bad}");
        }
        assert!(BrowserSiteId::new("site-00112233445566778899aabbccddeeff").is_ok());
        assert!(BrowserSiteId::new("site-1").is_err());
        assert!(BrowserApprovalId::new("bap-1").is_ok());
        assert!(BrowserApprovalId::new("bcr-1").is_err());
    }
}
