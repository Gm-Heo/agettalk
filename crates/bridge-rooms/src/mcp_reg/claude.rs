//! Claude Code adapter (design: docs/design/ai-talk-orchestration.md §9).
//!
//! Target: user-scope MCP servers in `<home>/.claude.json`, top-level `mcpServers.agettalk`:
//! `{"type": "http", "url": "<url>", "headers": {"Authorization": "Bearer ${VAR}"}}`.
//! The file form, the `${VAR}` header expansion and the command below come from public
//! documentation and are NOT verified against a real CLI (see [`super::COMPAT`]).
//!
//! Claude Code rewrites `~/.claude.json` while it runs; the caller applies only when the agent's
//! lane is not running (design §9.2), and the CAS hash catches any race.

use std::path::Path;

use super::scan::Lit;
use super::{
    AdapterId, Capabilities, CliAdapter, ConfigFormat, DetectInputs, DetectedVersion, Fingerprint,
    Hash, ManualGuide, Preview, RegError, RemoveOutcome, STATIC_TOKEN_PLACEHOLDER, ServerEntry,
    TargetFile, UNVERIFIED_LABEL, detect_common, json_apply, json_fingerprint, json_preview,
    json_remove, json_snippet, json_verify, step,
};

/// npm package names whose `package.json` identifies Claude Code (from documentation).
pub const PACKAGE_NAMES: [&str; 1] = ["@anthropic-ai/claude-code"];
/// Accepted version-folder prefixes (`claude-code-1.2.3`, `claude@1.2.3`); a bare `1.2.3`
/// folder is accepted too.
pub const FOLDER_PREFIXES: [&str; 2] = ["claude-code", "claude"];

#[derive(Debug, Clone, Copy, Default)]
pub struct ClaudeAdapter;

/// Our entry with the given header value.
pub fn entry_lit(url: &str, authorization: &str) -> Lit {
    Lit::Obj(vec![
        ("type".to_owned(), Lit::Str("http".to_owned())),
        ("url".to_owned(), Lit::Str(url.to_owned())),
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
    Ok(entry_lit(&desired.url, &format!("Bearer ${{{var}}}")))
}

impl CliAdapter for ClaudeAdapter {
    fn kind(&self) -> AdapterId {
        AdapterId::Claude
    }

    fn detect_version(&self, inputs: &DetectInputs) -> DetectedVersion {
        detect_common(inputs, &PACKAGE_NAMES, &FOLDER_PREFIXES)
    }

    fn target_files(&self, home: &Path) -> Vec<TargetFile> {
        vec![TargetFile {
            path: home.join(".claude.json"),
            format: ConfigFormat::JsonMcpServers,
            note: "Claude Code user settings (user-scope MCP servers)",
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
            super::AuthMode::EnvRef { var_name } if caps.supports_env_ref() => {
                Some(var_name.as_str())
            }
            _ => None,
        };
        let steps = match env_var {
            Some(var) => {
                let header = format!("Authorization: Bearer ${{{var}}}");
                vec![
                    step(
                        "Run in a terminal. The single quotes keep ${VAR} unexpanded, so no token value is written.",
                        format!(
                            "claude mcp add --transport http --scope user agettalk {} --header '{header}'",
                            desired.url
                        ),
                    ),
                    step(
                        "Or add this under \"mcpServers\" in ~/.claude.json while Claude Code is closed.",
                        json_snippet(&entry_lit(&desired.url, &format!("Bearer ${{{var}}}"))),
                    ),
                    step(
                        "The CLI must start with this environment variable set (Bridge sets it for its own lanes).",
                        var.to_owned(),
                    ),
                ]
            }
            None => vec![
                step(
                    "This CLI version can't refer to an environment variable. Use the read-only token shown once on the PC; Bridge never writes it.",
                    format!(
                        "claude mcp add --transport http --scope user agettalk {} --header 'Authorization: Bearer {STATIC_TOKEN_PLACEHOLDER}'",
                        desired.url
                    ),
                ),
                step(
                    "Or add this under \"mcpServers\" in ~/.claude.json while Claude Code is closed.",
                    json_snippet(&entry_lit(
                        &desired.url,
                        &format!("Bearer {STATIC_TOKEN_PLACEHOLDER}"),
                    )),
                ),
            ],
        };
        ManualGuide {
            adapter: self.kind(),
            label: UNVERIFIED_LABEL,
            steps,
        }
    }
}
