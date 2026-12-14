//! AI talk-room routing: agent handles, project (folder) names, and the leading `@agent` /
//! `#project` mention prefix of one message. Pure logic, no I/O, no dependencies beyond the
//! shared display-name rules.
//!
//! **Prefix rule.** Only the *leading* run of whitespace-separated words that are valid
//! `@handle` / `@all` / `#project` tokens counts; the first other word ends it. So a mention in
//! the middle of the text, inside a code fence or inline code, in a `>` quote, escaped (`\@x`) or
//! glued to a word (`a@b.com`) is never a token: none of those can start a word that is a valid
//! token. A token may carry one trailing `,` or `:` (`@claude: fix it`). The prefix tokens are
//! removed from the body; the rest of the text is kept byte for byte, only trimmed.
//!
//! **Fail closed.** A word of that leading run that is *not* a valid token but starts — after any
//! zero-width lead characters (U+FEFF, U+200B, U+200C, U+200D, U+2060) — with `@`, `＠` (U+FF20),
//! `#` or `＃` (U+FF03) is a mistyped mention, never the start of the text: the message is
//! refused (`unknown_agent` for `@`/`＠`, `unknown_project` for `#`/`＃`, with the word as the
//! token, its zero-width lead dropped, cut to [`MAX_ERROR_TOKEN_CHARS`] characters) instead of
//! going to every active agent. A valid token after a zero-width lead is refused the same way.
//!
//! The same rules run in the Dart client against `docs/security/ai-talk-routing-vectors.json`.

use std::fmt;

use bridge_protocol::text::is_valid_name;

/// Longest agent handle, in bytes (ASCII only).
pub const MAX_HANDLE_BYTES: usize = 32;
/// Longest project (direct subfolder) name, in UTF-8 bytes.
pub const MAX_PROJECT_NAME_BYTES: usize = 128;
/// Longest project name, in characters (Unicode scalar values).
pub const MAX_PROJECT_NAME_CHARS: usize = 64;
/// Most distinct routing tokens in one message prefix.
pub const MAX_ROUTE_TOKENS: usize = 8;
/// Most agents one message can be sent to.
pub const MAX_TARGETS: usize = 8;

/// The handle that addresses every active agent; never a real agent's handle.
const ALL_WORD: &str = "all";
/// Labels the Bridge itself shows as a sender or actor (`[from @owner …]`, `schedule`, ...):
/// never an agent's handle, so no agent can pose as one of them.
const RESERVED_HANDLES: [&str; 5] = [ALL_WORD, "owner", "schedule", "system", "bridge"];

/// Windows device names, refused as a project name with or without an extension. The
/// superscript-digit forms (`COM¹`) are devices too, and `¹²³` are Unicode digits that the name
/// rule would otherwise let through.
const DEVICE_NAMES: [&str; 28] = [
    "con", "prn", "aux", "nul", "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8",
    "com9", "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9", "com¹", "com²",
    "com³", "lpt¹", "lpt²", "lpt³",
];

// ---------------------------------------------------------------------------------------------
// Handles and adapters
// ---------------------------------------------------------------------------------------------

/// An agent's `@handle` (without the `@`): `[a-z][a-z0-9_-]{0,31}`, never `all`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AgentHandle(String);

impl AgentHandle {
    /// `None` unless `s` is exactly a valid, lowercase handle.
    pub fn new(s: &str) -> Option<Self> {
        let mut chars = s.chars();
        let first_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase());
        let rest_ok =
            chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
        if first_ok && rest_ok && s.len() <= MAX_HANDLE_BYTES && !RESERVED_HANDLES.contains(&s) {
            Some(Self(s.to_owned()))
        } else {
            None
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AgentHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A handle derived from a display name: lowercase ASCII letters and digits kept, every other
/// run of characters becomes one `-`, leading non-letters and edge `-` removed, cut to 32 bytes.
/// `None` when nothing valid is left (for example a name without ASCII letters, or `all`).
pub fn handle_from_name(name: &str) -> Option<AgentHandle> {
    let mut slug = String::new();
    for c in name.chars().flat_map(char::to_lowercase) {
        let keep = c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_';
        if keep {
            slug.push(c);
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
        // A handle starts with a letter: drop anything before the first one.
        if slug.len() == 1 && !slug.starts_with(|c: char| c.is_ascii_lowercase()) {
            slug.clear();
        }
    }
    slug.truncate(MAX_HANDLE_BYTES); // ASCII only, so any index is a char boundary
    AgentHandle::new(slug.trim_end_matches('-'))
}

/// Which CLI dialect an agent speaks. Default: [`AdapterKind::Generic`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum AdapterKind {
    #[default]
    Generic,
    Claude,
    Codex,
    Gemini,
}

impl AdapterKind {
    pub const ALL: [AdapterKind; 4] = [Self::Generic, Self::Claude, Self::Codex, Self::Gemini];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Gemini => "gemini",
        }
    }

    /// Exact inverse of [`AdapterKind::as_str`]; `None` for anything else.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|k| k.as_str() == s)
    }
}

// ---------------------------------------------------------------------------------------------
// Project names
// ---------------------------------------------------------------------------------------------

/// The name of one direct subfolder of the agent's workspace root. A name, never a path.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProjectName(String);

impl ProjectName {
    /// The rule (shared with the Dart client and `docs/design/ai-talk-group.md` §1.4):
    /// - 1 to [`MAX_PROJECT_NAME_CHARS`] characters and at most [`MAX_PROJECT_NAME_BYTES`]
    ///   UTF-8 bytes;
    /// - the first character is a Unicode letter or digit (`char::is_alphanumeric`: Alphabetic
    ///   or Numeric), so Korean names such as `왔다감` are fine;
    /// - every other character is a letter or digit or one of `.` `_` `-` (no space, no other
    ///   punctuation or symbol);
    /// - no trailing `.`;
    /// - the display-name rule holds too (`bridge_protocol::text::is_valid_name`: no invisible,
    ///   bidi or emoji character), and no Hangul filler (U+115F, U+1160, U+3164, U+FFA0);
    /// - not a Windows device name, with or without an extension (`con`, `NUL.txt`, `com1`,
    ///   `COM¹`), compared lower-cased on the part before the first `.`.
    pub fn new(s: &str) -> Option<Self> {
        if is_valid_project_name(s) {
            Some(Self(s.to_owned()))
        } else {
            None
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn is_valid_project_name(s: &str) -> bool {
    if s.is_empty()
        || s.len() > MAX_PROJECT_NAME_BYTES
        || s.chars().count() > MAX_PROJECT_NAME_CHARS
    {
        return false;
    }
    let mut chars = s.chars();
    if !chars.next().is_some_and(char::is_alphanumeric) {
        return false;
    }
    if !chars.all(|c| c.is_alphanumeric() || matches!(c, '.' | '_' | '-')) {
        return false;
    }
    if s.ends_with('.') || !is_valid_name(s) || s.chars().any(is_hangul_filler) {
        return false;
    }
    let stem = s.split('.').next().unwrap_or(s).to_lowercase();
    !DEVICE_NAMES.contains(&stem.as_str())
}

/// Hangul fillers: letters (`Lo`) that draw nothing, so a name of them would look blank.
fn is_hangul_filler(c: char) -> bool {
    matches!(c, '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}')
}

// ---------------------------------------------------------------------------------------------
// Parsing
// ---------------------------------------------------------------------------------------------

/// One routing token of the message prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteToken {
    /// `@handle`, stored lowercase without the `@`.
    Agent(String),
    /// `@all`.
    All,
    /// `#name`, stored as typed without the `#`.
    Project(String),
}

impl RouteToken {
    /// The token as the user would type it (`@claude`, `@all`, `#name`).
    pub fn display(&self) -> String {
        match self {
            Self::Agent(h) => format!("@{h}"),
            Self::All => format!("@{ALL_WORD}"),
            Self::Project(p) => format!("#{p}"),
        }
    }
}

/// A message split into its routing prefix and the text to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMessage {
    pub tokens: Vec<RouteToken>,
    pub body: String,
}

/// Why a message cannot be routed. Fails closed: nothing is sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    UnknownAgent { token: String, choices: Vec<String> },
    UnknownProject { token: String, choices: Vec<String> },
    MultipleProjects,
    NotActive { token: String },
    NoTargets,
    TooManyTargets,
    EmptyBody,
    TooManyTokens,
}

impl RouteError {
    /// Stable code, shared with the phone and the vectors.
    pub fn code(&self) -> &'static str {
        match self {
            Self::UnknownAgent { .. } => "unknown_agent",
            Self::UnknownProject { .. } => "unknown_project",
            Self::MultipleProjects => "multiple_projects",
            Self::NotActive { .. } => "not_active",
            Self::NoTargets => "no_targets",
            Self::TooManyTargets => "too_many_targets",
            Self::EmptyBody => "empty_body",
            Self::TooManyTokens => "too_many_tokens",
        }
    }
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownAgent { token, .. } => write!(f, "unknown agent {token}"),
            Self::UnknownProject { token, .. } => write!(f, "unknown project {token}"),
            Self::NotActive { token } => write!(f, "{token} is not active in this room"),
            other => f.write_str(other.code()),
        }
    }
}

impl std::error::Error for RouteError {}

/// One word as a routing token, or `None` when it is not one.
fn token_of(word: &str) -> Option<RouteToken> {
    let w = word.strip_suffix([',', ':']).unwrap_or(word);
    if let Some(h) = w.strip_prefix('@') {
        let h = h.to_ascii_lowercase();
        if h == ALL_WORD {
            return Some(RouteToken::All);
        }
        return AgentHandle::new(&h).map(|h| RouteToken::Agent(h.0));
    }
    let p = w.strip_prefix('#')?;
    ProjectName::new(p).map(|p| RouteToken::Project(p.0))
}

/// Longest token an error carries for a word that is not a valid token, in characters.
pub const MAX_ERROR_TOKEN_CHARS: usize = 64;

/// Zero-width characters that can sit unseen before a sigil (a pasted BOM, a zero-width space).
fn is_invisible_lead(c: char) -> bool {
    matches!(
        c,
        '\u{feff}' | '\u{200b}' | '\u{200c}' | '\u{200d}' | '\u{2060}'
    )
}

/// A prefix word that is not a valid token but looks like a mention (see the module docs): the
/// error that refuses the message. `None`: an ordinary word, which ends the prefix.
fn mistyped_mention(word: &str) -> Option<RouteError> {
    let visible = word.trim_start_matches(is_invisible_lead);
    let token: String = visible.chars().take(MAX_ERROR_TOKEN_CHARS).collect();
    match visible.chars().next()? {
        '@' | '\u{ff20}' => Some(RouteError::UnknownAgent {
            token,
            choices: Vec::new(),
        }),
        '#' | '\u{ff03}' => Some(RouteError::UnknownProject {
            token,
            choices: Vec::new(),
        }),
        _ => None,
    }
}

/// Splits the leading mention prefix off `text`. Errors: [`RouteError::TooManyTokens`] (more
/// than 8 distinct tokens), [`RouteError::EmptyBody`] (nothing left after the prefix), and
/// [`RouteError::UnknownAgent`] / [`RouteError::UnknownProject`] (without choices) for a prefix
/// word that looks like a mention but is not a valid token (fail closed, see the module docs).
pub fn parse_routing(text: &str) -> Result<ParsedMessage, RouteError> {
    parse_routing_with(text, false)
}

/// [`parse_routing`]; `allow_empty`: nothing after the prefix is fine (a message that carries
/// phone attachments only, design `attachments.md` §2.1).
pub fn parse_routing_with(text: &str, allow_empty: bool) -> Result<ParsedMessage, RouteError> {
    let mut tokens: Vec<RouteToken> = Vec::new();
    let mut pos = 0;
    loop {
        let rest = &text[pos..];
        let trimmed = rest.trim_start();
        let start = pos + (rest.len() - trimmed.len());
        let word_len = trimmed.find(char::is_whitespace).unwrap_or(trimmed.len());
        let word = &trimmed[..word_len];
        let Some(token) = token_of(word) else {
            if let Some(e) = mistyped_mention(word) {
                return Err(e);
            }
            break;
        };
        if !tokens.contains(&token) {
            if tokens.len() == MAX_ROUTE_TOKENS {
                return Err(RouteError::TooManyTokens);
            }
            tokens.push(token);
        }
        pos = start + word_len;
    }
    let body = text[pos..].trim();
    if body.is_empty() && !allow_empty {
        return Err(RouteError::EmptyBody);
    }
    Ok(ParsedMessage {
        tokens,
        body: body.to_owned(),
    })
}

// ---------------------------------------------------------------------------------------------
// Resolving
// ---------------------------------------------------------------------------------------------

/// A room participant as the router sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParticipantView {
    pub agent_id: String,
    pub handle: String,
    pub enabled: bool,
    pub manual_limited: bool,
    pub invited: bool,
}

impl ParticipantView {
    /// Receives messages that name nobody (or `@all`).
    fn is_active(&self) -> bool {
        self.invited && self.enabled && !self.manual_limited
    }

    /// Can be addressed by name.
    fn is_addressable(&self) -> bool {
        self.invited && self.enabled
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentTarget {
    pub agent_id: String,
}

/// Who gets the message, and in which project folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Routing {
    pub targets: Vec<AgentTarget>,
    pub project: Option<String>,
}

fn push_target(targets: &mut Vec<AgentTarget>, agent_id: &str) {
    if !targets.iter().any(|t| t.agent_id == agent_id) {
        targets.push(AgentTarget {
            agent_id: agent_id.to_owned(),
        });
    }
}

/// The known project `name` refers to: an exact match, else the only case-insensitive match.
fn find_project<'a>(name: &str, known: &'a [String]) -> Option<&'a String> {
    if let Some(p) = known.iter().find(|p| p.as_str() == name) {
        return Some(p);
    }
    let lower = name.to_lowercase();
    let mut hits = known.iter().filter(|p| p.to_lowercase() == lower);
    match (hits.next(), hits.next()) {
        (Some(p), None) => Some(p),
        _ => None,
    }
}

fn resolve_project(
    tokens: &[RouteToken],
    known_projects: &[String],
) -> Result<Option<String>, RouteError> {
    let mut found: Option<&String> = None;
    for t in tokens {
        let RouteToken::Project(name) = t else {
            continue;
        };
        let project =
            find_project(name, known_projects).ok_or_else(|| RouteError::UnknownProject {
                token: t.display(),
                choices: known_projects.to_vec(),
            })?;
        if found.is_some_and(|f| f != project) {
            return Err(RouteError::MultipleProjects);
        }
        found = Some(project);
    }
    Ok(found.cloned())
}

/// Turns parsed tokens into targets and a project.
///
/// No agent token, or `@all`: every active participant (invited, enabled, not manually
/// limited). `@name`: that participant even when manually limited; unknown names and
/// participants not invited or disabled are errors. Targets keep token order and are
/// deduplicated. More than one project is never merged.
pub fn resolve_routing(
    tokens: &[RouteToken],
    participants: &[ParticipantView],
    known_projects: &[String],
) -> Result<Routing, RouteError> {
    let project = resolve_project(tokens, known_projects)?;
    let mut targets: Vec<AgentTarget> = Vec::new();
    let mut named = false;
    for t in tokens {
        match t {
            RouteToken::Project(_) => {}
            RouteToken::All => {
                named = true;
                for p in participants.iter().filter(|p| p.is_active()) {
                    push_target(&mut targets, &p.agent_id);
                }
            }
            RouteToken::Agent(handle) => {
                named = true;
                let p = participants
                    .iter()
                    .find(|p| p.handle.eq_ignore_ascii_case(handle))
                    .ok_or_else(|| RouteError::UnknownAgent {
                        token: t.display(),
                        choices: participants.iter().map(|p| p.handle.clone()).collect(),
                    })?;
                if !p.is_addressable() {
                    return Err(RouteError::NotActive { token: t.display() });
                }
                push_target(&mut targets, &p.agent_id);
            }
        }
    }
    if !named {
        for p in participants.iter().filter(|p| p.is_active()) {
            push_target(&mut targets, &p.agent_id);
        }
    }
    if targets.is_empty() {
        return Err(RouteError::NoTargets);
    }
    if targets.len() > MAX_TARGETS {
        return Err(RouteError::TooManyTargets);
    }
    Ok(Routing { targets, project })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn part(id: &str, handle: &str) -> ParticipantView {
        ParticipantView {
            agent_id: id.into(),
            handle: handle.into(),
            enabled: true,
            manual_limited: false,
            invited: true,
        }
    }

    fn agent(h: &str) -> RouteToken {
        RouteToken::Agent(h.into())
    }

    fn proj(p: &str) -> RouteToken {
        RouteToken::Project(p.into())
    }

    fn tokens_of(text: &str) -> Vec<RouteToken> {
        parse_routing(text).unwrap().tokens
    }

    fn ids(r: &Routing) -> Vec<&str> {
        r.targets.iter().map(|t| t.agent_id.as_str()).collect()
    }

    // --- handles ---------------------------------------------------------------------------

    #[test]
    fn handle_rules() {
        for ok in ["a", "claude", "c0-d_e", &"a".repeat(32)] {
            assert!(AgentHandle::new(ok).is_some(), "{ok}");
        }
        let long = "a".repeat(33);
        for bad in [
            "",
            "all",
            "owner",
            "schedule",
            "system",
            "bridge",
            "Claude",
            "1a",
            "-a",
            "_a",
            "a b",
            "a.b",
            "가",
            "a@",
            long.as_str(),
        ] {
            assert!(AgentHandle::new(bad).is_none(), "{bad}");
        }
        assert_eq!(
            AgentHandle::new("all-in").map(|h| h.to_string()),
            Some("all-in".into())
        );
    }

    #[test]
    fn handle_from_name_slugs() {
        let h = |s: &str| handle_from_name(s).map(|h| h.as_str().to_owned());
        assert_eq!(h("Claude Code"), Some("claude-code".into()));
        assert_eq!(h("  My  Agent!! "), Some("my-agent".into()));
        assert_eq!(h("3po"), Some("po".into()));
        assert_eq!(h("__x"), Some("x".into()));
        assert_eq!(h("코덱스 Codex"), Some("codex".into()));
        assert_eq!(h("ALL"), None);
        assert_eq!(h(""), None);
        assert_eq!(h("   "), None);
        assert_eq!(h("코덱스"), None);
        assert_eq!(h("123"), None);
        assert_eq!(h("🙂🙂"), None);
        let long = h(&"ab-".repeat(40)).unwrap();
        assert!(long.len() <= 32 && !long.ends_with('-'));
    }

    #[test]
    fn adapter_kind_roundtrip() {
        assert_eq!(AdapterKind::default(), AdapterKind::Generic);
        for k in AdapterKind::ALL {
            assert_eq!(AdapterKind::parse(k.as_str()), Some(k));
        }
        for bad in ["", "Claude", "claude ", "gpt", "GENERIC"] {
            assert_eq!(AdapterKind::parse(bad), None, "{bad}");
        }
    }

    // --- project names ---------------------------------------------------------------------

    #[test]
    fn project_name_rules() {
        for ok in [
            "app",
            "왔다감",
            "내폴더",
            "my-app_2",
            "a.b",
            "v1.2",
            "conx",
            "프로젝트",
            "1st",
            "A_",
            "x-",
            "日本語",
            "café",
            "a..b",
            "con-x",
        ] {
            assert!(ProjectName::new(ok).is_some(), "{ok}");
        }
        let too_many_chars = "a".repeat(65);
        // 43 Hangul syllables = 129 bytes but only 43 characters: over the byte limit.
        let too_many_bytes = "가".repeat(43);
        for bad in [
            "",
            ".",
            "..",
            "a/b",
            "a\\b",
            "c:",
            "a:b",
            ".git",
            "a.",
            " a",
            "a ",
            "con",
            "NUL",
            "com1.txt",
            "Lpt9 .x",
            "COM¹",
            "lpt³.log",
            "a*b",
            "a?b",
            "a<b",
            "a|b",
            "a\"b",
            "a#b",
            "a@b",
            "a\nb",
            "a\u{202e}b",
            "🙂",
            "a🙂",
            "-app",
            "_app",
            "내 프로젝트",
            "a b",
            "a$b",
            "a+b",
            "a(1)",
            "a,b",
            "a'b",
            "a~b",
            "a\u{3000}b",
            "a\u{200b}b",
            "\u{3164}",
            too_many_chars.as_str(),
            too_many_bytes.as_str(),
        ] {
            assert!(ProjectName::new(bad).is_none(), "{bad:?}");
        }
        assert!(ProjectName::new(&"a".repeat(64)).is_some());
        // 42 Hangul syllables: 126 bytes, 42 characters.
        assert!(ProjectName::new(&"가".repeat(42)).is_some());
    }

    // --- parsing ---------------------------------------------------------------------------

    #[test]
    fn prefix_tokens_are_removed_from_body() {
        let p = parse_routing("@Claude @codex, #내폴더 안녕 @claude").unwrap();
        assert_eq!(
            p.tokens,
            vec![agent("claude"), agent("codex"), proj("내폴더")]
        );
        assert_eq!(p.body, "안녕 @claude");
    }

    #[test]
    fn plain_text_has_no_tokens() {
        let p = parse_routing("  hello @claude \n").unwrap();
        assert!(p.tokens.is_empty());
        assert_eq!(p.body, "hello @claude");
    }

    #[test]
    fn not_tokens() {
        for text in [
            "```\n@claude x\n```",
            "`@claude` hi",
            "> @claude hi",
            "\\@claude hi",
            "\\#proj hi",
            "a@b.com hi",
            "x@claude hi",
            "\u{feff}hello",
        ] {
            let p = parse_routing(text).unwrap_or_else(|e| panic!("{text:?}: {e}"));
            assert!(p.tokens.is_empty(), "{text:?}");
        }
    }

    /// A prefix word that looks like a mention but is not a valid token refuses the message
    /// instead of sending it to every active agent.
    #[test]
    fn mistyped_mentions_fail_closed() {
        let agent_err = |token: &str| RouteError::UnknownAgent {
            token: token.into(),
            choices: vec![],
        };
        let project_err = |token: &str| RouteError::UnknownProject {
            token: token.into(),
            choices: vec![],
        };
        for (text, want) in [
            ("@@claude hi", agent_err("@@claude")),
            ("@ hi", agent_err("@")),
            ("@", agent_err("@")),
            ("@1abc hi", agent_err("@1abc")),
            ("@claude@x hi", agent_err("@claude@x")),
            ("@Cla!ude hi", agent_err("@Cla!ude")),
            ("＠claude hi", agent_err("＠claude")),
            ("\u{feff}@claude hi", agent_err("@claude")),
            ("\u{200b}\u{2060}@all hi", agent_err("@all")),
            ("#", project_err("#")),
            ("# heading", project_err("#")),
            ("#a/b hi", project_err("#a/b")),
            ("#.. hi", project_err("#..")),
            ("＃app hi", project_err("＃app")),
            ("\u{200d}#app hi", project_err("#app")),
            // Later in the prefix too: `#app @typo` would otherwise go to everyone.
            ("#app @cla!ude hi", agent_err("@cla!ude")),
            ("@claude #a$b hi", project_err("#a$b")),
        ] {
            assert_eq!(parse_routing(text), Err(want), "{text:?}");
        }
        // The token shown is cut.
        let long = format!("@{} hi", "a".repeat(100));
        match parse_routing(&long) {
            Err(RouteError::UnknownAgent { token, .. }) => {
                assert_eq!(token.chars().count(), MAX_ERROR_TOKEN_CHARS);
                assert!(token.starts_with("@aaa"));
            }
            other => panic!("{other:?}"),
        }
        // After the prefix ended, anything goes.
        let p = parse_routing("@claude hi @@x #a/b ＠y").unwrap();
        assert_eq!(p.tokens, vec![agent("claude")]);
        assert_eq!(p.body, "hi @@x #a/b ＠y");
    }

    #[test]
    fn quote_after_token_stays_in_body() {
        let p = parse_routing("@codex\n> @claude hi").unwrap();
        assert_eq!(p.tokens, vec![agent("codex")]);
        assert_eq!(p.body, "> @claude hi");
    }

    #[test]
    fn all_is_case_insensitive_and_not_an_agent() {
        assert_eq!(tokens_of("@ALL hi"), vec![RouteToken::All]);
        assert_eq!(tokens_of("@all-in hi"), vec![agent("all-in")]);
    }

    #[test]
    fn duplicates_keep_first_order() {
        assert_eq!(
            tokens_of("@b @a @B #p @a #p hi"),
            vec![agent("b"), agent("a"), proj("p")]
        );
    }

    #[test]
    fn token_limit_counts_distinct() {
        let eight: String = (1..=8).map(|i| format!("@a{i} ")).collect();
        assert_eq!(tokens_of(&format!("{eight}hi")).len(), 8);
        assert_eq!(tokens_of(&format!("{eight}@a1 hi")).len(), 8);
        assert_eq!(
            parse_routing(&format!("{eight}@a9 hi")),
            Err(RouteError::TooManyTokens)
        );
    }

    #[test]
    fn empty_body_is_an_error() {
        for text in ["", "   ", "@claude", "@claude  \n ", "#p @all,"] {
            assert_eq!(parse_routing(text), Err(RouteError::EmptyBody), "{text:?}");
        }
    }

    #[test]
    fn arbitrary_input_does_not_panic() {
        let long = format!("@{}", "a".repeat(100_000));
        let long_hash = format!("#{} x", "가".repeat(50_000));
        for text in [
            "@",
            "#",
            "@@x",
            "@#",
            "#@",
            "@,",
            "@:",
            ",",
            ":",
            "@\u{0}",
            "🙂",
            "@🙂",
            "#🙂",
            "@claude🙂",
            "\u{feff}@claude hi",
            "@claude\u{a0}hi",
            "@claude\u{2028}hi",
            "\r\n@claude\r\nhi",
            long.as_str(),
            long_hash.as_str(),
        ] {
            let _ = parse_routing(text);
        }
        assert_eq!(parse_routing("@claude\u{2028}hi").unwrap().body, "hi");
        // Too long to be a handle: a mistyped mention, refused.
        assert!(matches!(
            parse_routing(&long),
            Err(RouteError::UnknownAgent { .. })
        ));
    }

    // --- resolving -------------------------------------------------------------------------

    fn room() -> Vec<ParticipantView> {
        let mut limited = part("a3", "gemini");
        limited.manual_limited = true;
        let mut old = part("a4", "old");
        old.invited = false;
        let mut off = part("a5", "off");
        off.enabled = false;
        vec![part("a1", "claude"), part("a2", "codex"), limited, old, off]
    }

    fn projects() -> Vec<String> {
        vec!["app".into(), "Docs".into(), "내폴더".into()]
    }

    fn route(text: &str) -> Result<Routing, RouteError> {
        let p = parse_routing(text)?;
        resolve_routing(&p.tokens, &room(), &projects())
    }

    #[test]
    fn no_agent_token_means_all_active() {
        let r = route("hello").unwrap();
        assert_eq!(ids(&r), ["a1", "a2"]);
        assert_eq!(r.project, None);
        assert_eq!(ids(&route("@all hi").unwrap()), ["a1", "a2"]);
        assert_eq!(ids(&route("#app hi").unwrap()), ["a1", "a2"]);
    }

    #[test]
    fn direct_mention_reaches_manual_limited() {
        assert_eq!(ids(&route("@gemini hi").unwrap()), ["a3"]);
        assert_eq!(ids(&route("@claude @gemini hi").unwrap()), ["a1", "a3"]);
        assert_eq!(ids(&route("@GEMINI hi").unwrap()), ["a3"]);
    }

    #[test]
    fn all_mixed_with_names_dedupes() {
        assert_eq!(ids(&route("@all @claude hi").unwrap()), ["a1", "a2"]);
        assert_eq!(ids(&route("@codex @all hi").unwrap()), ["a2", "a1"]);
        assert_eq!(ids(&route("@all @gemini hi").unwrap()), ["a1", "a2", "a3"]);
    }

    #[test]
    fn unknown_and_inactive_agents() {
        match route("@nobody hi") {
            Err(RouteError::UnknownAgent { token, choices }) => {
                assert_eq!(token, "@nobody");
                assert_eq!(choices.len(), 5);
                assert!(choices.contains(&"claude".to_owned()));
            }
            other => panic!("{other:?}"),
        }
        for t in ["@old hi", "@off hi", "@all @old hi"] {
            assert_eq!(route(t).unwrap_err().code(), "not_active", "{t}");
        }
    }

    #[test]
    fn projects_resolve_and_fail_closed() {
        assert_eq!(route("#app hi").unwrap().project.as_deref(), Some("app"));
        assert_eq!(route("#docs hi").unwrap().project.as_deref(), Some("Docs"));
        assert_eq!(
            route("#내폴더 @claude hi").unwrap().project.as_deref(),
            Some("내폴더")
        );
        assert_eq!(
            route("#app #APP hi").unwrap().project.as_deref(),
            Some("app")
        );
        match route("#nope hi") {
            Err(RouteError::UnknownProject { token, choices }) => {
                assert_eq!(token, "#nope");
                assert_eq!(choices, projects());
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(route("#app #docs hi"), Err(RouteError::MultipleProjects));
    }

    #[test]
    fn ambiguous_case_insensitive_project_is_unknown() {
        let known = vec!["Docs".to_owned(), "docs2".to_owned(), "DOCS".to_owned()];
        let t = [proj("dOcs")];
        assert_eq!(
            resolve_routing(&t, &room(), &known).unwrap_err().code(),
            "unknown_project"
        );
        assert!(resolve_routing(&[proj("DOCS")], &room(), &known).is_ok());
    }

    #[test]
    fn no_targets_and_too_many_targets() {
        assert_eq!(resolve_routing(&[], &[], &[]), Err(RouteError::NoTargets));
        let mut quiet = part("q", "quiet");
        quiet.manual_limited = true;
        assert_eq!(
            resolve_routing(&[], &[quiet], &[]),
            Err(RouteError::NoTargets)
        );
        let nine: Vec<_> = (1..=9)
            .map(|i| part(&format!("id{i}"), &format!("a{i}")))
            .collect();
        assert_eq!(
            resolve_routing(&[], &nine, &[]),
            Err(RouteError::TooManyTargets)
        );
        assert_eq!(
            resolve_routing(&[RouteToken::All], &nine, &[]),
            Err(RouteError::TooManyTargets)
        );
        assert_eq!(
            resolve_routing(&[], &nine[..8], &[]).unwrap().targets.len(),
            8
        );
    }

    #[test]
    fn error_codes_are_stable() {
        let e = |e: RouteError| e.code();
        assert_eq!(
            e(RouteError::UnknownAgent {
                token: String::new(),
                choices: vec![]
            }),
            "unknown_agent"
        );
        assert_eq!(
            e(RouteError::UnknownProject {
                token: String::new(),
                choices: vec![]
            }),
            "unknown_project"
        );
        assert_eq!(e(RouteError::MultipleProjects), "multiple_projects");
        assert_eq!(
            e(RouteError::NotActive {
                token: String::new()
            }),
            "not_active"
        );
        assert_eq!(e(RouteError::NoTargets), "no_targets");
        assert_eq!(e(RouteError::TooManyTargets), "too_many_targets");
        assert_eq!(e(RouteError::EmptyBody), "empty_body");
        assert_eq!(e(RouteError::TooManyTokens), "too_many_tokens");
    }

    // --- shared vectors --------------------------------------------------------------------

    const VECTORS: &str = include_str!("../../../docs/security/ai-talk-routing-vectors.json");

    fn str_list(v: &Value) -> Vec<String> {
        v.as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn participants_of(v: &Value) -> Vec<ParticipantView> {
        let flag = |p: &Value, k: &str| p[k].as_bool().unwrap_or(false);
        let text = |p: &Value, k: &str| p[k].as_str().unwrap_or_default().to_owned();
        v.as_array()
            .map(|a| {
                a.iter()
                    .map(|p| ParticipantView {
                        agent_id: text(p, "agentId"),
                        handle: text(p, "handle"),
                        enabled: flag(p, "enabled"),
                        manual_limited: flag(p, "manualLimited"),
                        invited: flag(p, "invited"),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn shared_vectors() {
        let cases: Value = serde_json::from_str(VECTORS).unwrap();
        let cases = cases.as_array().unwrap();
        assert!(cases.len() >= 30, "{} cases", cases.len());
        for case in cases {
            let name = case["name"].as_str().unwrap();
            let text = case["text"].as_str().unwrap();
            let participants = participants_of(&case["participants"]);
            let projects = str_list(&case["projects"]);
            let expect = &case["expect"];
            let outcome = parse_routing(text).and_then(|p| {
                let r = resolve_routing(&p.tokens, &participants, &projects)?;
                Ok((p, r))
            });
            if let Some(code) = expect["error"].as_str() {
                let err = outcome
                    .as_ref()
                    .err()
                    .unwrap_or_else(|| panic!("{name}: expected {code}"));
                assert_eq!(err.code(), code, "{name}");
                if let Some(tok) = expect["token"].as_str() {
                    let got = match err {
                        RouteError::UnknownAgent { token, .. }
                        | RouteError::UnknownProject { token, .. }
                        | RouteError::NotActive { token } => token.as_str(),
                        _ => "",
                    };
                    assert_eq!(got, tok, "{name}: token");
                }
                if expect["tokens"].is_array() {
                    // Parsing itself succeeds; only resolving fails.
                    let p = parse_routing(text).unwrap_or_else(|e| panic!("{name}: {e}"));
                    let got: Vec<String> = p.tokens.iter().map(RouteToken::display).collect();
                    assert_eq!(got, str_list(&expect["tokens"]), "{name}: tokens");
                    assert_eq!(
                        Some(p.body.as_str()),
                        expect["body"].as_str(),
                        "{name}: body"
                    );
                }
                continue;
            }
            let (p, r) = outcome.unwrap_or_else(|e| panic!("{name}: unexpected {}", e.code()));
            let got: Vec<String> = p.tokens.iter().map(RouteToken::display).collect();
            assert_eq!(got, str_list(&expect["tokens"]), "{name}: tokens");
            assert_eq!(
                Some(p.body.as_str()),
                expect["body"].as_str(),
                "{name}: body"
            );
            let targets: Vec<String> = r.targets.iter().map(|t| t.agent_id.clone()).collect();
            assert_eq!(targets, str_list(&expect["targets"]), "{name}: targets");
            assert_eq!(
                r.project.as_deref(),
                expect["project"].as_str(),
                "{name}: project"
            );
        }
    }
}
