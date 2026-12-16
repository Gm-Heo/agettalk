//! The real [`FeatureGate`]: `bridge_rooms::features::effective` (build gate AND the owner's
//! runtime toggle AND every dependency), with the owner's toggles from the store's `ai_features`
//! row (design §13). Every build gate is on in this build (owner decision 2026-12-10), so the
//! owner's switches (default off) decide; [`any_build_gate_on`] lets a build with every gate off skip
//! even reading the store.
//!
//! The toggles are a snapshot: [`OwnerFeatureGate::set_toggles`] after the store changed them
//! (the PC's admin path) and once at startup.

use std::collections::BTreeMap;
use std::sync::{PoisonError, RwLock};

use bridge_rooms::features::{self, Feature, OwnerToggles};

use super::tools::FeatureGate;

/// Whether any build gate is on (`true` in this build). When `false`, nothing MCP or orchestration
/// related starts, reads the store or listens.
pub fn any_build_gate_on() -> bool {
    Feature::ALL.into_iter().any(features::build_enabled)
}

/// The feature named `name` (`Feature::as_str`); `None` for an unknown name.
pub fn feature_named(name: &str) -> Option<Feature> {
    Feature::ALL.into_iter().find(|f| f.as_str() == name)
}

/// Owner toggles from the store's `ai_features.ownerToggles` (unknown names are ignored here;
/// the store refuses them when they are set).
pub fn toggles_from(map: &BTreeMap<String, bool>) -> OwnerToggles {
    let mut t = OwnerToggles::new();
    for (name, on) in map {
        if let Some(f) = feature_named(name) {
            t.set(f, *on);
        }
    }
    t
}

/// See the module docs. Default: every toggle off.
#[derive(Debug, Default)]
pub struct OwnerFeatureGate {
    toggles: RwLock<OwnerToggles>,
}

impl OwnerFeatureGate {
    pub fn new(toggles: OwnerToggles) -> Self {
        Self {
            toggles: RwLock::new(toggles),
        }
    }

    pub fn set_toggles(&self, toggles: OwnerToggles) {
        *self.toggles.write().unwrap_or_else(PoisonError::into_inner) = toggles;
    }

    pub fn toggles(&self) -> OwnerToggles {
        *self.toggles.read().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn effective(&self, f: Feature) -> bool {
        features::effective(f, &self.toggles())
    }
}

impl FeatureGate for OwnerFeatureGate {
    /// An unknown name is off.
    fn enabled(&self, feature: &str) -> bool {
        feature_named(feature).is_some_and(|f| self.effective(f))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::feature;

    #[test]
    fn names_match_the_features_module() {
        for n in [
            feature::MCP_SERVER,
            feature::MCP_READ,
            feature::MCP_POST,
            feature::DELEGATION,
            feature::MCP_SCHEDULE_DRAFT,
            feature::MCP_APPROVAL_REQUEST,
        ] {
            assert!(feature_named(n).is_some(), "{n}");
        }
        assert!(feature_named("shell").is_none());
    }

    /// Every feature's name can be stored as an owner switch (a missing name made the PC's
    /// "turn on" refused silently once: the agent browser's four).
    #[test]
    fn every_feature_name_can_be_stored() {
        for f in bridge_rooms::features::Feature::ALL {
            assert!(
                bridge_storage::orchestration::FEATURE_NAMES.contains(&f.as_str()),
                "{}",
                f.as_str()
            );
        }
    }

    /// This build: every build gate is on (owner decision 2026-12-10), so the owner's switches
    /// decide: default off ⇒ nothing in effect; every switch on ⇒ everything.
    #[test]
    fn owner_switches_decide_in_this_build() {
        assert!(any_build_gate_on());
        let g = OwnerFeatureGate::default();
        for f in Feature::ALL {
            assert!(!g.toggles().is_on(f));
            assert!(!g.enabled(f.as_str()), "{}", f.as_str());
        }
        let all: BTreeMap<String, bool> = Feature::ALL
            .into_iter()
            .map(|f| (f.as_str().to_owned(), true))
            .collect();
        g.set_toggles(toggles_from(&all));
        for f in Feature::ALL {
            assert!(g.toggles().is_on(f));
            // A gate that is off in this build stays off whatever the owner toggles (the browser
            // gates stay off until their tests pass).
            assert_eq!(g.enabled(f.as_str()), bridge_rooms::features::build_enabled(f), "{}", f.as_str());
        }
        assert!(!g.enabled("unknown"));
    }
}
