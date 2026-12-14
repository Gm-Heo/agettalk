//! JSON-RPC 2.0 for the MCP endpoint: strict parsing and the five methods
//! (`initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`).
//!
//! Strict means: nesting at most [`MAX_DEPTH`], no duplicate key anywhere ([`Strict`]), a single
//! object (a batch array is refused), only the envelope fields `jsonrpc`, `id`, `method`,
//! `params`, and params structs that refuse unknown fields. Error messages are fixed strings:
//! nothing the peer sent is quoted back. No resources, prompts, sampling, logging or SSE.

use std::fmt;
use std::sync::Arc;

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value, json};

use super::McpState;
use super::auth::Binding;
use super::tools;

/// Nesting limit of a request body (PROTOCOL §13.4).
pub const MAX_DEPTH: usize = 32;
/// Longest accepted `method` and string `id`.
const MAX_METHOD_BYTES: usize = 128;
const MAX_ID_BYTES: usize = 128;

/// MCP protocol versions this server speaks, newest first. The `MCP-Protocol-Version` header
/// must be one of them when present; `initialize` answers the client's one if listed, else the
/// newest.
pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 3] = ["2025-11-25", "2025-06-18", "2025-03-26"];
pub const SERVER_NAME: &str = "agettalk-bridge";

pub const PARSE_ERROR: i64 = -32700;
pub const INVALID_REQUEST: i64 = -32600;
pub const METHOD_NOT_FOUND: i64 = -32601;
pub const INVALID_PARAMS: i64 = -32602;
/// Transport-level refusals (rate, timeout, auth) in the JSON-RPC shape.
pub const SERVER_ERROR: i64 = -32000;

/// A JSON-RPC error with a fixed message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RpcError {
    pub code: i64,
    pub message: &'static str,
}

impl RpcError {
    pub const fn new(code: i64, message: &'static str) -> Self {
        Self { code, message }
    }
    pub fn invalid_params() -> Self {
        Self::new(INVALID_PARAMS, "invalid params")
    }
    pub fn method_not_found() -> Self {
        Self::new(METHOD_NOT_FOUND, "method not found")
    }
    /// Unknown, switched off or not allowed for this token: one answer for all three.
    pub fn tool_not_available() -> Self {
        Self::new(INVALID_PARAMS, "tool not available")
    }
}

/// An error response with `id: null` (the request had no usable id).
pub fn error_body(code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": null, "error": {"code": code, "message": message}})
}

/// What to send back.
#[derive(Debug, PartialEq)]
pub(crate) enum Reply {
    /// `200` with this JSON-RPC response.
    Ok(Value),
    /// `202`, no body (a notification).
    Accepted,
    /// `400` with this JSON-RPC error (parse error, invalid request, batch).
    Bad(Value),
}

/// A JSON value that refuses duplicate object keys at any depth.
pub(crate) struct Strict(pub(crate) Value);

impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor).map(Strict)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("bad number"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(Strict(v)) = seq.next_element::<Strict>()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(de::Error::custom("duplicate key"));
            }
            let Strict(v) = map.next_value::<Strict>()?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

/// Strict parse of a whole body. The error is dropped on purpose: it could quote the body.
pub(crate) fn parse_strict(body: &[u8]) -> Option<Value> {
    bridge_protocol::check_json_depth(body, MAX_DEPTH).ok()?;
    serde_json::from_slice::<Strict>(body).ok().map(|s| s.0)
}

struct Envelope {
    /// `None`: a notification.
    id: Option<Value>,
    method: String,
    params: Option<Value>,
}

fn envelope(mut m: Map<String, Value>) -> Option<Envelope> {
    if m.keys()
        .any(|k| !matches!(k.as_str(), "jsonrpc" | "id" | "method" | "params"))
    {
        return None;
    }
    if m.get("jsonrpc")?.as_str()? != "2.0" {
        return None;
    }
    let method = match m.remove("method")? {
        Value::String(s) if !s.is_empty() && s.len() <= MAX_METHOD_BYTES => s,
        _ => return None,
    };
    let id = match m.remove("id") {
        None => None,
        Some(Value::String(s)) if s.len() <= MAX_ID_BYTES => Some(Value::String(s)),
        Some(Value::Number(n)) => Some(Value::Number(n)),
        // MCP: an id is a string or a number, never null.
        Some(_) => return None,
    };
    let params = match m.remove("params") {
        None => None,
        Some(v @ Value::Object(_)) => Some(v),
        Some(_) => return None,
    };
    Some(Envelope { id, method, params })
}

/// Handles one authenticated request body.
pub(crate) async fn handle(state: &McpState, caller: &Arc<Binding>, body: &[u8]) -> Reply {
    let Some(value) = parse_strict(body) else {
        return Reply::Bad(error_body(PARSE_ERROR, "parse error"));
    };
    let obj = match value {
        Value::Object(m) => m,
        Value::Array(_) => return Reply::Bad(error_body(INVALID_REQUEST, "batch not supported")),
        _ => return Reply::Bad(error_body(INVALID_REQUEST, "invalid request")),
    };
    let Some(env) = envelope(obj) else {
        return Reply::Bad(error_body(INVALID_REQUEST, "invalid request"));
    };
    let Some(id) = env.id else {
        // Notifications get no answer and never run anything: `notifications/initialized` is
        // the only one with a meaning, and it needs no action (the server keeps no session).
        // A request sent without an id (say `tools/call`) is not run either.
        return Reply::Accepted;
    };
    let body = match dispatch(state, caller, &env.method, env.params).await {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(e) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": e.code, "message": e.message},
        }),
    };
    Reply::Ok(body)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct InitializeParams {
    protocol_version: String,
    #[serde(default)]
    #[allow(dead_code)]
    capabilities: Option<Value>,
    #[serde(default)]
    #[allow(dead_code)]
    client_info: Option<Value>,
    #[serde(default, rename = "_meta")]
    #[allow(dead_code)]
    meta: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MetaOnly {
    #[serde(default, rename = "_meta")]
    #[allow(dead_code)]
    meta: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {
    #[serde(default)]
    #[allow(dead_code)]
    cursor: Option<String>,
    #[serde(default, rename = "_meta")]
    #[allow(dead_code)]
    meta: Option<Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallParams {
    name: String,
    #[serde(default)]
    arguments: Option<Value>,
    #[serde(default, rename = "_meta")]
    #[allow(dead_code)]
    meta: Option<Value>,
}

fn params<T: DeserializeOwned>(p: Option<Value>) -> Result<T, RpcError> {
    let v = p.unwrap_or_else(|| Value::Object(Map::new()));
    serde_json::from_value(v).map_err(|_| RpcError::invalid_params())
}

/// The protocol version `initialize` answers with.
pub fn negotiate(requested: &str) -> &'static str {
    SUPPORTED_PROTOCOL_VERSIONS
        .into_iter()
        .find(|v| *v == requested)
        .unwrap_or(SUPPORTED_PROTOCOL_VERSIONS[0])
}

async fn dispatch(
    state: &McpState,
    caller: &Arc<Binding>,
    method: &str,
    p: Option<Value>,
) -> Result<Value, RpcError> {
    match method {
        "initialize" => {
            let p: InitializeParams = params(p)?;
            let mut result = json!({
                "protocolVersion": negotiate(&p.protocol_version),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": env!("CARGO_PKG_VERSION")},
            });
            if let Some(text) = tools::instructions(state, caller) {
                result["instructions"] = json!(text);
            }
            Ok(result)
        }
        "ping" => {
            let _: MetaOnly = params(p)?;
            Ok(json!({}))
        }
        "tools/list" => {
            let _: ListParams = params(p)?;
            Ok(tools::list(state, caller))
        }
        "tools/call" => {
            let p: CallParams = params(p)?;
            tools::call(state, caller, &p.name, p.arguments).await
        }
        _ => Err(RpcError::method_not_found()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_parse() {
        assert!(parse_strict(br#"{"a":1,"b":[1,2,{"c":null}]}"#).is_some());
        assert!(parse_strict(br#"{"a":1,"a":2}"#).is_none());
        assert!(parse_strict(br#"{"x":{"a":1,"a":1}}"#).is_none());
        assert!(parse_strict(br#"[{"a":1},{"a":1}]"#).is_some());
        assert!(parse_strict(br#"{"a":1} trailing"#).is_none());
        assert!(parse_strict(b"\xff").is_none());
        let deep = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
        assert!(parse_strict(deep(MAX_DEPTH).as_bytes()).is_some());
        assert!(parse_strict(deep(MAX_DEPTH + 1).as_bytes()).is_none());
        // Brackets inside strings don't count.
        let s = format!(r#"{{"a":"{}"}}"#, "[".repeat(100));
        assert!(parse_strict(s.as_bytes()).is_some());
        assert_eq!(parse_strict(b"1.5"), Some(json!(1.5)));
        assert_eq!(parse_strict(b"-3"), Some(json!(-3)));
    }

    #[test]
    fn envelope_rules() {
        let e = |v: Value| envelope(v.as_object().unwrap().clone()).is_some();
        assert!(e(json!({"jsonrpc":"2.0","id":1,"method":"ping"})));
        assert!(e(
            json!({"jsonrpc":"2.0","id":"x","method":"ping","params":{}})
        ));
        assert!(e(
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        ));
        assert!(!e(json!({"jsonrpc":"1.0","id":1,"method":"ping"})));
        assert!(!e(json!({"id":1,"method":"ping"})));
        assert!(!e(json!({"jsonrpc":"2.0","id":null,"method":"ping"})));
        assert!(!e(json!({"jsonrpc":"2.0","id":{},"method":"ping"})));
        assert!(!e(
            json!({"jsonrpc":"2.0","id":1,"method":"ping","extra":1})
        ));
        assert!(!e(
            json!({"jsonrpc":"2.0","id":1,"method":"ping","params":[1]})
        ));
        assert!(!e(json!({"jsonrpc":"2.0","id":1,"result":{}})));
        assert!(!e(
            json!({"jsonrpc":"2.0","id":"x".repeat(MAX_ID_BYTES + 1),"method":"ping"})
        ));
    }

    #[test]
    fn negotiation() {
        assert_eq!(negotiate("2025-06-18"), "2025-06-18");
        assert_eq!(negotiate("2099-01-01"), SUPPORTED_PROTOCOL_VERSIONS[0]);
    }
}
