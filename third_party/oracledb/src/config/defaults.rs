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
// base.rs
//
// Defines the structure used for defining the configuration used for
// establishing a connection to the database.
//-----------------------------------------------------------------------------

use std::sync::LazyLock;

use crate::config::connect_string_parser::sanitize_network_name;
use crate::constants;

static DEFAULTS: LazyLock<Defaults> = LazyLock::new(|| {
    // calculate default driver name
    let driver_name =
        format!("{} : {}", constants::DRIVER_NAME, env!("CARGO_PKG_VERSION"));

    // AGETTALK patch (O1): no TNS_ADMIN / ORACLE_HOME lookup (no tnsnames.ora),
    // and no host name, OS user or program name of this PC sent to the server
    // (upstream: whoami and current_exe). Fixed values; the setters still work.
    let fixed = String::from("agettalk");

    Defaults {
        config_dir: None,
        driver_name,
        program: sanitize_network_name(&fixed),
        machine: sanitize_network_name(&fixed),
        osuser: sanitize_network_name(&fixed),
    }
});

struct Defaults {
    config_dir: Option<String>,
    driver_name: String,
    program: String,
    machine: String,
    osuser: String,
}

/// Returns the default configuration directory.
pub(crate) fn default_config_dir() -> &'static Option<String> {
    &DEFAULTS.config_dir
}

/// Returns the default driver name.
pub(crate) fn default_driver_name() -> &'static String {
    &DEFAULTS.driver_name
}

/// Returns the default machine.
pub(crate) fn default_machine() -> &'static String {
    &DEFAULTS.machine
}

/// Returns the default OS username.
pub(crate) fn default_osuser() -> &'static String {
    &DEFAULTS.osuser
}

/// Returns the default program.
pub(crate) fn default_program() -> &'static String {
    &DEFAULTS.program
}
