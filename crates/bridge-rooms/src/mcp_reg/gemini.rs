//! Gemini CLI adapter (design: docs/design/ai-talk-orchestration.md §9).
//!
//! Target: `<home>/.gemini/settings.json`, top-level `mcpServers.agettalk`:
//! `{"httpUrl": "<url>", "headers": {"Authorization": "Bearer $VAR"}}`.
//! The file form, the `$VAR` expansion in settings and the command below come from public
//! documentation and are NOT verified against a real CLI (see [`super::COMPAT`]).

use std::path::Path;

use super::scan::Lit;
use super::{
    AdapterId, AuthMode, Capabilities, CliAdapter, ConfigFormat, DetectInputs, DetectedVersion,
    Fingerprint, Hash, ManualGuide, Preview, RegError, RemoveOutcome, STATIC_TOKEN_PLACEHOLDER,
    ServerEntry, TargetFile, UNVERIFIED_LABEL, detect_common, json_apply, json_fingerprint,
    json_preview, json_remove, json_snippet, json_verify, step,
};

/// npm package names whose `package.json` identifies Gemini CLI (from documentation).
pub const PACKAGE_NAMES: [&str; 1] = ["@google/gemini-cli"];
/// Accepted version-folder prefixes, longest first.
pub const FOLDER_PREFIXES: [&str; 2] = ["gemini-cli", "gemini"];

#[derive(Debug, Clone, Copy, Default)]
pub struct GeminiAdapter;

pub fn entry_lit(url: &str, authorization: &str) -> Lit {
    Lit::Obj(vec![
        ("httpUrl".to_owned(), Lit::Str(url.to_owned())),
        (
            "headers".to_owned(),
            Lit::Obj(vec![(
                "Authorization".to_owned(),
                Lit::Str(authorization.to_owned()),
            )]),
        ),
    ])
}

fn desired_lit(desired: &ServerEntry) -> Result<Lit, RegError> {
    let var = desired.env_var()?;
    Ok(entry_lit(&desired.url, &format!("Bearer ${var}")))
}

impl CliAdapter for GeminiAdapter {
    fn kind(&self) -> AdapterId {
        AdapterId::Gemini
    }

    fn detect_version(&self, inputs: &DetectInputs) -> DetectedVersion {
        detect_common(inputs, &PACKAGE_NAMES, &FOLDER_PREFIXES)
    }

    fn target_files(&self, home: &Path) -> Vec<TargetFile> {
        vec![TargetFile {
            path: home.join(".gemini").join("settings.json"),
            format: ConfigFormat::JsonMcpServers,
            note: "Gemini CLI user settings",
        }]
    }

    fn fingerprint(&self, desired: &ServerEntry) -> Result<Fingerprint, RegError> {
        Ok(json_fingerprint(
            self.kind(),
            &desired_lit(desired)?.to_value(),
        ))
    }

    fn preview(&self, current: Option<&[u8]>, desired: &ServerEntry) -> Result<Preview, RegError> {
        json_preview(self.kind(), current, desired, &desired_lit(desired)?)
    }

    fn apply_bytes(
        &self,
        current: Option<&[u8]>,
        expected_before_hash: &Hash,
        desired: &ServerEntry,
    ) -> Result<Vec<u8>, RegError> {
        json_apply(
            current,
            expected_before_hash,
            desired,
            &desired_lit(desired)?,
        )
    }

    fn verify(
        &self,
        before: Option<&[u8]>,
        written: &[u8],
        desired: &ServerEntry,
    ) -> Result<(), RegError> {
        json_verify(before.unwrap_or(b""), written, &desired_lit(desired)?)
    }

    fn remove_owned(
        &self,
        current: &[u8],
        fingerprint: &Fingerprint,
    ) -> Result<RemoveOutcome, RegError> {
        json_remove(self.kind(), current, fingerprint)
    }

    fn manual_guide(&self, desired: &ServerEntry, caps: &Capabilities) -> ManualGuide {
        let env_var = match &desired.auth {
            AuthMode::EnvRef { var_name } if caps.supports_env_ref() => Some(var_name.as_str()),
            _ => None,
        };
        let authorization = match env_var {
            Some(var) => format!("Bearer ${var}"),
            None => format!("Bearer {STATIC_TOKEN_PLACEHOLDER}"),
        };
        let mut steps = Vec::new();
        if env_var.is_none() {
            steps.push(step(
                "This CLI version can't refer to an environment variable. Use the read-only token shown once on the PC; Bridge never writes it.",
                STATIC_TOKEN_PLACEHOLDER.to_owned(),
            ));
        }
        steps.push(step(
            "Run in a terminal. The single quotes keep $VAR unexpanded, so no token value is written.",
            format!(
                "gemini mcp add --transport http agettalk {} --header 'Authorization: {authorization}'",
                desired.url
            ),
        ));
        steps.push(step(
            "Or add this under \"mcpServers\" in ~/.gemini/settings.json while Gemini CLI is closed.",
            json_snippet(&entry_lit(&desired.url, &authorization)),
        ));
        if let Some(var) = env_var {
            steps.push(step(
                "The CLI must start with this environment variable set (Bridge sets it for its own lanes).",
                var.to_owned(),
            ));
        }
        ManualGuide {
            adapter: self.kind(),
            label: UNVERIFIED_LABEL,
            steps,
        }
    }
}
