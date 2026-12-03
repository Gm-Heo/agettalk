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
// secret_value.rs
//
// Defines the SecretValue struct used for storing values that are sensitive
// and should not be visible in memory dumps.
//
// AGETTALK patch (O3): upstream kept an XOR-obfuscated copy and handed out
// plain `Vec<u8>` copies that were never wiped. The value is now held in a
// `Zeroizing` buffer (wiped on drop and on replacement), copies are
// `Zeroizing` too, and `Debug` never shows it.
//-----------------------------------------------------------------------------

use std::fmt;

use zeroize::Zeroizing;

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct SecretValue {
    value: Zeroizing<Vec<u8>>,
}

impl SecretValue {
    /// Returns a (wiped on drop) copy of the secret value.
    pub(crate) fn get_value(&self) -> Zeroizing<Vec<u8>> {
        self.value.clone()
    }

    /// Moves the secret out (no copy).
    pub(crate) fn into_value(self) -> Zeroizing<Vec<u8>> {
        self.value
    }

    /// Creates a new secret value from the specified value.
    pub(crate) fn new(value: &[u8]) -> Self {
        Self { value: Zeroizing::new(value.to_vec()) }
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "SecretValue(<redacted>)")
    }
}
