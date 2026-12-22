//! Model Context Protocol over Streamable HTTP as a dialect of the AI
//! gateway: JSON-RPC requests whose routing keys are the top-level `method`
//! and, for `tools/call`, `params.name`.

use serde_json::Value;

use super::federation::response_message;
use super::keys::{check_access, Access, KeyInfo};

/// A JSON-RPC error object, the shape an MCP client surfaces to its user.
/// `id` is the request's id as JSON text (`"abc"`, `7`) or `null`.
pub fn error_body(id: Option<&str>, code: i32, message: &str) -> String {
    let message = serde_json::Value::from(message);
    format!(r#"{{"jsonrpc":"2.0","id":{},"error":{{"code":{code},"message":{message}}}}}"#, id.unwrap_or("null"))
}

/// Separator between the gateway's endpoint tag and the server's own session
/// id in the `Mcp-Session-Id` a client sees.
const TAG_SEP: char = '.';

/// The session id a client holds: the tag of the endpoint that created the
/// session, then the server's own id. The server never sees the tag.
pub fn tag_session(tag: &str, server_id: &str) -> String {
    format!("{tag}{TAG_SEP}{server_id}")
}

/// Split a client-held session id into (endpoint tag, server id). A value
/// without a recognisable tag is returned whole as the server id.
pub fn split_session(value: &str) -> (Option<&str>, &str) {
    match value.split_once(TAG_SEP) {
        Some((tag, rest)) if tag.len() == crate::pool::TAG_LEN && tag.bytes().all(|b| b.is_ascii_hexdigit()) && !rest.is_empty() => (Some(tag), rest),
        _ => (None, value),
    }
}

/// JSON-RPC error codes the gateway answers with (the -32000 to -32099
/// range is reserved for implementation-defined server errors).
/// JSON-RPC "Invalid Request": a body the gateway cannot read the way the
/// server would.
pub const CODE_INVALID_REQUEST: i32 = -32600;
pub const CODE_UNAUTHENTICATED: i32 = -32001;
pub const CODE_NOT_ALLOWED: i32 = -32002;
pub const CODE_BUDGET_EXHAUSTED: i32 = -32003;
/// The server's credential (minted by the controller) is not available.
pub const CODE_UPSTREAM_UNAVAILABLE: i32 = -32005;
/// JSON-RPC "Internal error": the gateway could not do what the method needs.
pub const CODE_INTERNAL: i32 = -32603;

/// Keep in a `tools/list` result only the tools `info` may call, by the rule
/// that refuses a `tools/call`; the rest of the result (`nextCursor`) stays.
/// A tool without a string name is dropped. False when `result` holds no
/// `tools` list.
pub fn retain_callable(result: &mut Value, info: &KeyInfo) -> bool {
    let Some(tools) = result.get_mut("tools").and_then(Value::as_array_mut) else { return false };
    tools.retain(|t| t.get("name").and_then(Value::as_str).is_some_and(|name| check_access(info, Access::ToolCall(Some(name))).is_ok()));
    true
}

/// A server's `tools/list` reply (one JSON document or SSE) as one JSON
/// document listing only the tools `info` may call. An error reply passes
/// as it is. None when the reply cannot be read: it must not be passed on,
/// since that would show what the filter hides.
pub fn callable_tools_reply(content_type: &str, body: &[u8], info: &KeyInfo) -> Option<String> {
    let mut message = response_message(content_type, body)?;
    if message.get("error").is_none() && !retain_callable(message.get_mut("result")?, info) {
        return None;
    }
    serde_json::to_string(&message).ok()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn session_ids_carry_the_endpoint_tag_in_front_of_the_servers_id() {
        let tagged = tag_session("0a1b2c3d4e5f6071", "5c94-uuid.with.dots");
        assert_eq!(split_session(&tagged), (Some("0a1b2c3d4e5f6071"), "5c94-uuid.with.dots"));
        assert_eq!(split_session("plain-server-id"), (None, "plain-server-id"));
        assert_eq!(split_session("0a1b2c3d4e5f6071."), (None, "0a1b2c3d4e5f6071."), "an empty server id is not a tag");
        assert_eq!(split_session("zz1b2c3d4e5f6071.x"), (None, "zz1b2c3d4e5f6071.x"), "tags are hex");
    }

    /// A caller allowed `tools`, under an agent's `ceiling` when given.
    pub(crate) fn caller(tools: &[&str], ceiling: Option<&[&str]>) -> KeyInfo {
        let list = |l: &[&str]| -> std::sync::Arc<[String]> { l.iter().map(|t| t.to_string()).collect() };
        KeyInfo {
            id: 1,
            tenant: "".into(),
            name: "k".into(),
            allowed_models: list(&["*"]),
            allowed_tools: list(tools),
            expires_unix_secs: 0,
            token_limit: 0,
            call_limit: 0,
            labels: std::sync::Arc::from(Vec::new()),
            acting_for: None,
            tool_ceiling: ceiling.map(list),
            grants_seen: None,
            vouched: None,
        }
    }

    #[test]
    fn a_tools_list_lists_only_what_the_caller_may_call() {
        let listed = r#"{"jsonrpc":"2.0","id":7,"result":{"tools":[{"name":"github.search"},{"name":"github.read_file"},{"name":"shell"},{"title":"no name"}],"nextCursor":"p2"}}"#;
        let sse = format!("event: message\ndata: {{\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}}\n\nevent: message\ndata: {listed}\n\n");
        let names = |reply: &str| -> Vec<String> {
            let v: Value = serde_json::from_str(reply).unwrap();
            assert_eq!(v["result"]["nextCursor"], "p2", "the rest of the result stays");
            v["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap().to_string()).collect()
        };
        type Case<'a> = (&'a str, KeyInfo, &'a [&'a str]);
        let cases: [Case; 5] = [
            ("any tool", caller(&["*"], None), &["github.search", "github.read_file", "shell"]),
            ("a prefix", caller(&["github.*"], None), &["github.search", "github.read_file"]),
            ("an exact name", caller(&["shell"], None), &["shell"]),
            ("an agent's ceiling under a wider grant", caller(&["*"], Some(&["github.read*"])), &["github.read_file"]),
            ("no tools", caller(&[], None), &[]),
        ];
        for (what, info, want) in cases {
            for (shape, content_type, body) in [("JSON", "application/json", listed.to_string()), ("SSE", "text/event-stream", sse.clone())] {
                let reply = callable_tools_reply(content_type, body.as_bytes(), &info).unwrap_or_else(|| panic!("{what}, {shape}: unreadable"));
                assert_eq!(names(&reply), want.iter().map(|t| t.to_string()).collect::<Vec<_>>(), "{what}, {shape}");
            }
        }
        let error = r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"nope"}}"#;
        let passed = callable_tools_reply("application/json", error.as_bytes(), &caller(&[], None)).expect("an error is readable");
        assert_eq!(serde_json::from_str::<Value>(&passed).unwrap(), serde_json::from_str::<Value>(error).unwrap(), "an error passes as it is");
        for unreadable in ["<html>bad gateway</html>", r#"{"jsonrpc":"2.0","id":7,"result":{}}"#, r#"{"jsonrpc":"2.0","id":7,"result":{"tools":"all"}}"#] {
            assert_eq!(callable_tools_reply("application/json", unreadable.as_bytes(), &caller(&["github.*"], None)), None, "{unreadable}");
        }
    }

    #[test]
    fn error_bodies_echo_the_id_verbatim_and_escape_the_message() {
        assert_eq!(
            error_body(Some(r#""req-1""#), CODE_NOT_ALLOWED, r#"tool "x" not allowed"#),
            r#"{"jsonrpc":"2.0","id":"req-1","error":{"code":-32002,"message":"tool \"x\" not allowed"}}"#
        );
        assert_eq!(error_body(Some("7"), CODE_UNAUTHENTICATED, "no key"), r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"no key"}}"#);
        assert_eq!(error_body(None, CODE_BUDGET_EXHAUSTED, "spent"), r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32003,"message":"spent"}}"#);
    }
}
