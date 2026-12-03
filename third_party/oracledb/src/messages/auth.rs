//-----------------------------------------------------------------------------
// Copyright (c) 2026, Oracle and/or its affiliates.
//
// This software is dual-licensed to you under the Universal Permissive License
// (UPL) 1.0 as shown at https://oss.oracle.com/licenses/upl and Apache License
// 2.0 as shown at http://www.apache.org/licenses/LICENSE-2.0. You may choose
// either license.
//
// If you elect to accept the software under the Apache License, Version 2.0,
// the following applies:
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//    https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//-----------------------------------------------------------------------------

//-----------------------------------------------------------------------------
// auth.rs
//
// Defines the structure used for sending and receiving the auth message.
// This is the fourth (and fifth) messages sent to the database while
// establishing a connection and can be combined with the protocol and data
// types messages when fast authentication is available.
// -----------------------------------------------------------------------------

// AGETTALK patch (O3): the password is read from the client (taken out of the
// configuration before connecting, dropped right after authentication), every
// password-derived intermediate is held in a `Zeroizing` buffer, the combo key
// is not kept after authentication, and the 11G (SHA-1) verifier is refused
// before anything password-derived is computed or sent. Missing or malformed
// server values are errors instead of panics.

use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use rand::RngExt;
use sha2::Digest;
use std::collections::HashMap;
use zeroize::{Zeroize, Zeroizing};

use crate::client::Client;
use crate::constants;
use crate::error::Error;
use crate::messages::Message;
use crate::ora_version::OracleVersion;
use crate::response::Response;
use crate::write_buffer::WriteBuffer;

type Aes192CbcDec = cbc::Decryptor<aes::Aes192>;
type Aes192CbcEnc = cbc::Encryptor<aes::Aes192>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;

struct Pair {
    key: String,
    value: String,
    flags: u32,
}

impl Pair {
    fn new(key: &str, value: &str, flags: u32) -> Pair {
        Pair { key: String::from(key), value: String::from(value), flags }
    }
}

// AGETTALK patch (O3): the values carry the encrypted password, the
// encrypted session key half and the speedy key.
impl Drop for Pair {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// AGETTALK patch (O3): a key, IV or block size the server chose that the
/// cipher cannot take is an error, not a panic.
fn decrypt_cbc(
    key: &[u8],
    encrypted_text: &[u8],
    plain_text: &mut [u8],
) -> Result<(), Error> {
    let iv = [0u8; 16];
    let bad = |_| Error::unexpected_result();
    let out = plain_text
        .get_mut(..encrypted_text.len())
        .ok_or_else(Error::unexpected_result)?;
    if key.len() == 24 {
        Aes192CbcDec::new_from_slices(key, &iv)
            .map_err(|_| Error::unexpected_result())?
            .decrypt_padded_b2b::<NoPadding>(encrypted_text, out)
            .map_err(bad)?;
    } else {
        Aes256CbcDec::new_from_slices(key, &iv)
            .map_err(|_| Error::unexpected_result())?
            .decrypt_padded_b2b::<NoPadding>(encrypted_text, out)
            .map_err(bad)?;
    }
    Ok(())
}

fn encrypt_cbc(
    key: &[u8],
    plain_text: &[u8],
    encrypted_text: &mut [u8],
) -> Result<(), Error> {
    let iv = [0u8; 16];
    if key.len() == 24 {
        Aes192CbcEnc::new_from_slices(key, &iv)
            .map_err(|_| Error::unexpected_result())?
            .encrypt_padded_b2b::<NoPadding>(plain_text, encrypted_text)
            .map_err(|_| Error::unexpected_result())?;
    } else {
        Aes256CbcEnc::new_from_slices(key, &iv)
            .map_err(|_| Error::unexpected_result())?
            .encrypt_padded_b2b::<NoPadding>(plain_text, encrypted_text)
            .map_err(|_| Error::unexpected_result())?;
    }
    Ok(())
}

fn get_derived_key(
    key: &[u8],
    salt: &[u8],
    iterations: u32,
    derived_key: &mut [u8],
) {
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(key, salt, iterations, derived_key);
}

pub struct AuthMessage {
    pub session_data: HashMap<String, String>,
    pairs: Vec<Pair>,
    combo_key: Option<Zeroizing<Vec<u8>>>,
    resend_needed: bool,
    verifier_type: u32,
    /// AGETTALK patch (O3): an error found while preparing the message; the
    /// client returns it instead of sending anything.
    pending_error: Option<Error>,
}

/// AGETTALK patch (O3): a server value the verifier needs.
fn session_value<'a>(
    data: &'a HashMap<String, String>,
    key: &str,
) -> Result<&'a str, Error> {
    data.get(key).map(String::as_str).ok_or_else(Error::unexpected_result)
}

fn session_hex(
    data: &HashMap<String, String>,
    key: &str,
) -> Result<Vec<u8>, Error> {
    base16ct::upper::decode_vec(session_value(data, key)?)
        .map_err(|_| Error::unexpected_result())
}

/// AGETTALK patch (O1): the process id sent in `AUTH_PID` (upstream sent the
/// real one; the server only shows it in `V$SESSION.PROCESS`).
const AGETTALK_AUTH_PID: &str = "1";

/// AGETTALK patch (O3): most PBKDF2 iterations accepted for the password
/// key (`AUTH_PBKDF2_VGEN_COUNT`; Oracle's default is 4,096).
pub(crate) const MAX_VGEN_ITERATIONS: u32 = 100_000;
/// AGETTALK patch (O3): most PBKDF2 iterations accepted for the combo key
/// (`AUTH_PBKDF2_SDER_COUNT`; Oracle's default is 3).
pub(crate) const MAX_SDER_ITERATIONS: u32 = 10_000;

/// AGETTALK patch (O3): PBKDF2 iteration counts from the server are bounded
/// (upstream used any value, so a hostile server could stall the thread).
/// 0 is refused too.
fn session_iterations(
    data: &HashMap<String, String>,
    key: &str,
    max: u32,
) -> Result<u32, Error> {
    match session_value(data, key)?.parse::<u32>() {
        Ok(n) if (1..=max).contains(&n) => Ok(n),
        _ => Err(Error::unexpected_result()),
    }
}

impl AuthMessage {
    /// Adds a key/value pair to the list of key/value pairs being sent to the
    /// database during authentication.
    fn add_pair(&mut self, key: &str, value: &str, flags: u32) {
        self.pairs.push(Pair::new(key, value, flags));
    }

    /// Adds a key/value pair to the list of key/value pairs being sent to the
    /// database during authentication, but hex encodes the binary value first.
    fn add_pair_binary(&mut self, key: &str, value: &[u8], flags: u32) {
        let str_value = base16ct::upper::encode_string(value);
        self.add_pair(key, &str_value, flags);
    }

    /// Encrypts a password and adds a key/value pair containing the encrypted
    /// password.
    fn encrypt_password(
        &mut self,
        key: &str,
        password: &[u8],
        combo_key: &[u8],
    ) -> Result<(), Error> {
        let pad_amount = 16 - password.len() % 16;
        // AGETTALK patch (O3): the padded plaintext is wiped on drop.
        let mut padded_input =
            Zeroizing::new(vec![0u8; password.len() + pad_amount + 16]);
        rand::rng().fill(&mut padded_input[..16]);
        padded_input[16..16 + password.len()].copy_from_slice(password);
        let offset = password.len() + 16;
        let pad_byte: u8 = pad_amount.try_into().unwrap();
        for i in 0..pad_amount {
            padded_input[offset + i] = pad_byte;
        }
        let mut output_val = vec![0u8; padded_input.len()];
        encrypt_cbc(combo_key, &padded_input, &mut output_val)?;
        self.add_pair_binary(key, &output_val[..], 0);
        Ok(())
    }

    /// Encrypts the main password (and the new password, if applicable).
    fn encrypt_passwords(
        &mut self,
        client: &mut Client,
        combo_key: &[u8],
    ) -> Result<(), Error> {
        let password = client.auth_password()?;
        self.encrypt_password("AUTH_PASSWORD", &password, combo_key)?;
        if let Some(new_password) = client.auth_new_password() {
            self.encrypt_password(
                "AUTH_NEWPASSWORD",
                &new_password,
                combo_key,
            )?;
        }
        Ok(())
    }

    /// Generates the password verifier and the various keys required by the
    /// server for validation.
    ///
    /// AGETTALK patch (O3): 12C (PBKDF2/SHA-512) only; the 11G SHA-1 branch is
    /// removed (the verifier type was already refused when the phase one
    /// answer was read). Every intermediate is `Zeroizing`.
    fn generate_verifier(&mut self, client: &mut Client) -> Result<(), Error> {
        if self.verifier_type != constants::VERIFIER_TYPE_12C {
            return Err(Error::verifier_refused());
        }
        let password_bytes = client.auth_password()?;
        let verifier_data = session_hex(&self.session_data, "AUTH_VFR_DATA")?;
        let iterations = session_iterations(
            &self.session_data,
            "AUTH_PBKDF2_VGEN_COUNT",
            MAX_VGEN_ITERATIONS,
        )?;
        let server_session_key =
            session_hex(&self.session_data, "AUTH_SESSKEY")?;
        let session_key_len = server_session_key.len();
        // 12C session keys are 32 or 48 bytes; anything else (or not a whole
        // number of AES blocks) is refused before the password is used.
        if session_key_len != 32 && session_key_len != 48 {
            return Err(Error::unexpected_result());
        }

        // create password hash (PBKDF2/SHA-512)
        let mut password_key = Zeroizing::new([0u8; 64]);
        let mut salt = verifier_data.to_vec();
        salt.extend(b"AUTH_PBKDF2_SPEEDY_KEY");
        get_derived_key(
            &password_bytes,
            &salt,
            iterations,
            &mut password_key[..],
        );
        drop(password_bytes);
        let password_hash = {
            let mut hasher = sha2::Sha512::new();
            hasher.update(&password_key[..]);
            hasher.update(&verifier_data);
            let mut full = hasher.finalize();
            let hash = Zeroizing::new(full[..32].to_vec());
            full.as_mut_slice().zeroize();
            hash
        };

        // decrypt first half of session key
        let mut session_key_part_a =
            Zeroizing::new(vec![0u8; session_key_len]);
        decrypt_cbc(
            &password_hash,
            &server_session_key,
            &mut session_key_part_a,
        )?;

        // generate second half of session key
        let mut session_key_part_b =
            Zeroizing::new(vec![0u8; session_key_len]);
        rand::rng().fill(&mut session_key_part_b[..]);
        let mut session_key = vec![0; session_key_len];
        encrypt_cbc(&password_hash, &session_key_part_b, &mut session_key)?;
        self.add_pair_binary("AUTH_SESSKEY", &session_key, 1);

        // generate combo key
        let combo_key = if session_key_len == 48 {
            let mut buf = Zeroizing::new([0u8; 24]);
            for i in 16..40 {
                buf[i - 16] = session_key_part_a[i] ^ session_key_part_b[i];
            }
            let mut combo_key =
                Zeroizing::new(md5::Md5::digest(&buf[..16]).to_vec());
            combo_key.extend(md5::Md5::digest(&buf[16..]));
            combo_key.truncate(24);
            combo_key
        } else {
            let key_len = 32;
            let mut raw_temp_key =
                Zeroizing::new(session_key_part_b[..key_len].to_vec());
            raw_temp_key.extend_from_slice(&session_key_part_a[..key_len]);
            let temp_key_str =
                Zeroizing::new(base16ct::upper::encode_string(&raw_temp_key));
            let temp_key = temp_key_str.as_bytes();
            let mut combo_key = Zeroizing::new(vec![0u8; 32]);
            let iterations = session_iterations(
                &self.session_data,
                "AUTH_PBKDF2_SDER_COUNT",
                MAX_SDER_ITERATIONS,
            )?;
            let salt =
                session_hex(&self.session_data, "AUTH_PBKDF2_CSK_SALT")?;
            get_derived_key(temp_key, &salt, iterations, &mut combo_key);
            combo_key.truncate(key_len);
            combo_key
        };

        // generate speedy key
        let mut temp_speedy_key = Zeroizing::new([0u8; 80]);
        rand::rng().fill(&mut temp_speedy_key[..16]);
        temp_speedy_key[16..].copy_from_slice(&password_key[..]);
        let mut speedy_key = [0u8; 80];
        encrypt_cbc(&combo_key, &temp_speedy_key[..], &mut speedy_key)?;
        self.add_pair_binary("AUTH_PBKDF2_SPEEDY_KEY", &speedy_key, 0);

        // encrypt passwords; the combo key is kept only until the client has
        // finished authenticating (it is then dropped, never stored)
        self.encrypt_passwords(client, &combo_key)?;
        self.combo_key = Some(combo_key);
        Ok(())
    }

    /// Returns the alter session statement that is sent during the initial
    /// connection to the database.
    ///
    /// AGETTALK patch (O1): the session time zone is always UTC. Upstream read
    /// `ORA_SDTZ` from the environment, else the PC's local offset.
    fn get_alter_session_statement(&self) -> String {
        "ALTER SESSION SET TIME_ZONE='+00:00'\0".to_string()
    }

    /// Returns the authorization mode to use when performing authentication.
    fn get_auth_mode(&self, client: &Client) -> u32 {
        let mut auth_mode: u32 = 0;
        if self.get_is_phase_one() {
            auth_mode |= constants::TTC_AUTH_MODE_LOGON;
        } else {
            auth_mode |= constants::TTC_AUTH_MODE_WITH_PASSWORD;
            if client.auth_new_password().is_some() {
                auth_mode |= constants::TTC_AUTH_MODE_CHANGE_PASSWORD;
            } else {
                auth_mode |= constants::TTC_AUTH_MODE_LOGON;
            }
        }
        let user_auth_mode = client.config().auth_mode();
        if user_auth_mode & constants::AUTH_MODE_SYSASM != 0 {
            auth_mode |= constants::TTC_AUTH_MODE_SYSASM;
        }
        if user_auth_mode & constants::AUTH_MODE_SYSBKP != 0 {
            auth_mode |= constants::TTC_AUTH_MODE_SYSBKP;
        }
        if user_auth_mode & constants::AUTH_MODE_SYSDBA != 0 {
            auth_mode |= constants::TTC_AUTH_MODE_SYSDBA;
        }
        if user_auth_mode & constants::AUTH_MODE_SYSDGD != 0 {
            auth_mode |= constants::TTC_AUTH_MODE_SYSDGD;
        }
        if user_auth_mode & constants::AUTH_MODE_SYSKMT != 0 {
            auth_mode |= constants::TTC_AUTH_MODE_SYSKMT;
        }
        if user_auth_mode & constants::AUTH_MODE_SYSOPER != 0 {
            auth_mode |= constants::TTC_AUTH_MODE_SYSOPER;
        }
        if user_auth_mode & constants::AUTH_MODE_SYSRAC != 0 {
            auth_mode |= constants::TTC_AUTH_MODE_SYSRAC;
        }
        auth_mode
    }

    /// Returns whether phase one authorization is taking place or phase two
    /// authorization. Phase one is only used on logon.
    fn get_is_phase_one(&self) -> bool {
        self.combo_key.is_none() && self.session_data.is_empty()
    }

    /// Returns the TTC meessage type to use when sending the request to the
    /// database.
    fn get_ttc_message_type(&self) -> u8 {
        if self.get_is_phase_one() {
            constants::TTC_RPC_AUTH_PHASE_ONE
        } else {
            constants::TTC_RPC_AUTH_PHASE_TWO
        }
    }

    /// Writes a key/value pair to the network buffers.
    fn write_pair(&self, buf: &mut WriteBuffer, pair: &Pair) {
        let key_bytes = pair.key.as_bytes();
        let value_bytes = pair.value.as_bytes();
        buf.write_ub4(key_bytes.len().try_into().unwrap());
        buf.write_bytes_with_length(key_bytes);
        buf.write_ub4(value_bytes.len().try_into().unwrap());
        if !value_bytes.is_empty() {
            buf.write_bytes_with_length(value_bytes);
        }
        buf.write_ub4(pair.flags);
    }

    /// Returns the domain of the database.
    pub(crate) fn get_db_domain(&self) -> String {
        if let Some(value) = self.session_data.get("AUTH_SC_DB_DOMAIN") {
            value.to_string()
        } else {
            String::new()
        }
    }

    /// Returns the name of the database.
    pub(crate) fn get_db_name(&self) -> String {
        if let Some(value) = self.session_data.get("AUTH_SC_DBUNIQUE_NAME") {
            value.to_string()
        } else {
            String::new()
        }
    }

    /// Returns the instance name used to connect to the database.
    pub(crate) fn get_instance_name(&self) -> String {
        if let Some(value) = self.session_data.get("AUTH_INSTANCENAME") {
            value.to_string()
        } else {
            String::new()
        }
    }

    /// Returns the maximum number of bytes allowed to be used in identifiers.
    pub(crate) fn get_max_identifier_length(&self) -> usize {
        // AGETTALK patch (O3): server values that do not parse are defaults
        // here and below, not panics.
        self.session_number("AUTH_MAX_IDEN_LENGTH").unwrap_or(30)
    }

    /// Returns the maximum number of open cursors allowed by the database.
    pub(crate) fn get_max_open_cursors(&self) -> usize {
        self.session_number("AUTH_MAX_OPEN_CURSORS").unwrap_or(0)
    }

    /// AGETTALK patch (O3): a numeric session value, if present and valid.
    fn session_number(&self, key: &str) -> Option<usize> {
        self.session_data.get(key).and_then(|v| v.parse::<usize>().ok())
    }

    /// Returns the serial number associated with the connection to the
    /// database.
    pub(crate) fn get_serial_num(&self) -> usize {
        self.session_number("AUTH_SERIAL_NUM").unwrap_or(0)
    }

    /// Returns the server version.
    pub(crate) fn get_server_version(&self, client: &Client) -> OracleVersion {
        let full_version_num =
            self.session_number("AUTH_VERSION_NO").unwrap_or(0);
        if client.supports_ttc_field_version(
            constants::TTC_FIELD_VERSION_18_1_EXT_1,
        ) {
            OracleVersion(
                (full_version_num >> 24) & 0xff,
                (full_version_num >> 16) & 0xff,
                (full_version_num >> 12) & 0x0f,
                (full_version_num >> 4) & 0xff,
                full_version_num & 0x0f,
            )
        } else {
            OracleVersion(
                (full_version_num >> 24) & 0xff,
                (full_version_num >> 20) & 0x0f,
                (full_version_num >> 12) & 0x0f,
                (full_version_num >> 8) & 0x0f,
                full_version_num & 0x0f,
            )
        }
    }

    /// Returns the service name used to connect to the database.
    pub(crate) fn get_service_name(&self) -> String {
        if let Some(value) = self.session_data.get("AUTH_SC_SERVICE_NAME") {
            value.to_string()
        } else {
            String::new()
        }
    }

    /// Returns the session id associated with the connection to the database.
    pub(crate) fn get_session_id(&self) -> usize {
        self.session_number("AUTH_SESSION_ID").unwrap_or(0)
    }

    /// Creates a new auth message.
    pub(crate) fn new() -> AuthMessage {
        AuthMessage {
            session_data: HashMap::new(),
            pairs: Vec::<Pair>::new(),
            combo_key: None,
            resend_needed: false,
            verifier_type: 0,
            pending_error: None,
        }
    }

    /// Takes the combo key from the auth message. AGETTALK patch (O3): the
    /// client drops it (zeroized) instead of keeping it for password changes.
    pub(crate) fn take_combo_key(&mut self) -> Option<Zeroizing<Vec<u8>>> {
        self.combo_key.take()
    }
}

impl Message for AuthMessage {
    fn deserialize_return_parameters(
        &mut self,
        _client: &Client,
        resp: &mut Response,
    ) -> Result<(), Error> {
        let num_params = resp.read_ub2()?;
        for _ in 0..num_params {
            let key = resp.read_utf8_with_double_length()?.to_string();
            let value = resp.read_utf8_with_double_length()?.to_string();
            let flags = resp.read_ub4()?;
            if key == "AUTH_VFR_DATA" {
                // AGETTALK patch (O3): 12C (PBKDF2/SHA-512) only. 11G (SHA-1,
                // 0xb152 / 0x1b25) and anything else are refused here, while
                // reading the phase one answer, before anything derived from
                // the password is computed or sent.
                if flags != constants::VERIFIER_TYPE_12C {
                    return Err(Error::verifier_refused());
                }
                self.verifier_type = flags;
            }
            self.session_data.insert(key, value);
        }
        Ok(())
    }

    fn pre_process(&mut self, client: &mut Client) {
        self.pairs.clear();
        if self.get_is_phase_one() {
            self.add_pair("AUTH_TERMINAL", client.config().terminal(), 0);
            self.add_pair("AUTH_PROGRAM_NM", client.config().program(), 0);
            self.add_pair("AUTH_MACHINE", client.config().machine(), 0);
            // AGETTALK patch (O1): a fixed process id; upstream sent this
            // process's real id.
            self.add_pair("AUTH_PID", AGETTALK_AUTH_PID, 0);
            self.add_pair("AUTH_SID", client.config().osuser(), 0);
            self.resend_needed = true;
        } else if let Some(combo_key) = self.combo_key.clone() {
            if let Err(e) = self.encrypt_passwords(client, &combo_key) {
                self.pending_error = Some(e);
            }
        } else {
            if let Err(e) = self.generate_verifier(client) {
                // AGETTALK patch (O3): nothing is sent (see `Client`).
                self.pending_error = Some(e);
                return;
            }
            self.add_pair(
                "SESSION_CLIENT_CHARSET",
                &constants::CHARSET_ID_UTF8.to_string(),
                0,
            );
            self.add_pair(
                "SESSION_CLIENT_DRIVER_NAME",
                client.config().driver_name(),
                0,
            );
            let major =
                env!("CARGO_PKG_VERSION_MAJOR").parse::<usize>().unwrap();
            let minor =
                env!("CARGO_PKG_VERSION_MINOR").parse::<usize>().unwrap();
            let patch =
                env!("CARGO_PKG_VERSION_PATCH").parse::<usize>().unwrap();
            let full_version_num = major << 24 | minor << 20 | patch << 12;
            self.add_pair(
                "SESSION_CLIENT_VERSION",
                &full_version_num.to_string(),
                0,
            );
            self.add_pair(
                "AUTH_ALTER_SESSION",
                &self.get_alter_session_statement(),
                1,
            );
            if let Some(cclass) = client.config().cclass() {
                self.add_pair("AUTH_KPPL_CONN_CLASS", cclass, 0);
            }
            if let Some(proxy_user) = client.config().proxy_user() {
                self.add_pair("PROXY_CLIENT_NAME", proxy_user, 0);
            }
            self.resend_needed = false;
        }
    }

    fn resend_needed(&self) -> bool {
        self.resend_needed
    }

    fn take_pre_process_error(&mut self) -> Option<Error> {
        self.pending_error.take()
    }

    fn serialize(&self, client: &Client, buf: &mut WriteBuffer) {
        buf.write_function_header(client, self.get_ttc_message_type());
        let user_bytes = client.config().user().unwrap().as_bytes();
        buf.write_u8(1); // pointer (user)
        buf.write_ub4(user_bytes.len().try_into().unwrap());
        buf.write_ub4(self.get_auth_mode(client));
        buf.write_u8(1); // pointer (authivl)
        buf.write_ub4(self.pairs.len().try_into().unwrap());
        buf.write_u8(1); // pointer (authovl)
        buf.write_u8(1); // pointer (authovln)
        buf.write_bytes_with_length(user_bytes);
        for pair in self.pairs.iter() {
            self.write_pair(buf, pair);
        }
    }
}
