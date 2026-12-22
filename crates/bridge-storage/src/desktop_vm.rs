//! The owner's setting of the agent desktop VM (design `agent-desktop-vm.md` §7): how long the
//! VM may stay unused before the Bridge shuts it down. One optional state row of schema 5
//! (`desktop_vm`): a store that never had it encodes exactly as before (the default, one hour),
//! and a build without it refuses a store that has it (fail closed, like the retention row).
//!
//! Only the PC owner changes it (admin channel).

use serde::{Deserialize, Serialize};

/// The time before the owner first sets one (and what every store had before).
pub const IDLE_OFF_DEFAULT_MINUTES: u32 = 60;
/// The times the owner may choose, in minutes (or never: `None`).
pub const IDLE_OFF_CHOICES: [u32; 4] = [15, 30, 60, 120];

/// The owner's desktop VM setting. The default is what every store had before.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DesktopVmSettings {
    /// Minutes without use before the VM is shut down; `None`: it is never shut down for that.
    pub idle_off_minutes: Option<u32>,
}

impl Default for DesktopVmSettings {
    fn default() -> Self {
        DesktopVmSettings {
            idle_off_minutes: Some(IDLE_OFF_DEFAULT_MINUTES),
        }
    }
}

impl DesktopVmSettings {
    /// The time, if set, is one of [`IDLE_OFF_CHOICES`].
    pub fn well_formed(&self) -> bool {
        self.idle_off_minutes
            .is_none_or(|m| IDLE_OFF_CHOICES.contains(&m))
    }

    pub fn is_default(&self) -> bool {
        *self == DesktopVmSettings::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_is_an_hour_and_only_the_choices_are_well_formed() {
        assert_eq!(
            DesktopVmSettings::default().idle_off_minutes,
            Some(IDLE_OFF_DEFAULT_MINUTES)
        );
        assert!(DesktopVmSettings::default().is_default());
        let never = DesktopVmSettings {
            idle_off_minutes: None,
        };
        assert!(never.well_formed() && !never.is_default());
        assert_eq!(
            serde_json::to_string(&never).unwrap(),
            r#"{"idleOffMinutes":null}"#
        );
        for m in IDLE_OFF_CHOICES {
            let s = DesktopVmSettings {
                idle_off_minutes: Some(m),
            };
            assert!(s.well_formed(), "{m}");
            let back: DesktopVmSettings =
                serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
            assert_eq!(back, s);
        }
        for bad in [0, 1, 45, 121, 1440] {
            let s = DesktopVmSettings {
                idle_off_minutes: Some(bad),
            };
            assert!(!s.well_formed(), "{bad}");
        }
        assert!(
            serde_json::from_str::<DesktopVmSettings>(r#"{"idleOffMinutes":15,"x":1}"#).is_err()
        );
    }
}
