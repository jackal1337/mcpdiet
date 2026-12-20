//! Tool firewall (allow/deny globs, argument patterns) and secret redaction.
//!
//! Redaction walks `serde_json::Value` trees, preserving JSON validity and
//! JSON-RPC protocol fields (`jsonrpc`, `id`, `method`).

use std::borrow::Cow;

use anyhow::{Context, Result};
use regex::{Captures, Regex};
use serde::Deserialize;
use serde_json::Value;

/// Upper bound on regex replacements per string to prevent CPU/memory amplification.
/// If exceeded, the remainder of the string is masked fail-closed.
const MAX_REPLACEMENTS_PER_STR: usize = 4096;
/// Upper bound on output growth from masking tags per string.
const MAX_REDACT_GROWTH_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallConfig {
    /// Non-empty => only matching tools are allowed (case-insensitive).
    pub allow_tools: Vec<String>,
    /// Matching tools are hidden from `tools/list` and blocked in `tools/call` (case-insensitive).
    pub deny_tools: Vec<String>,
    /// Regexes tested against every string value in `tools/call` arguments.
    pub deny_arg_patterns: Vec<String>,
}

pub struct Firewall {
    allow: Vec<String>,
    deny: Vec<String>,
    arg_patterns: Vec<Regex>,
}

impl Firewall {
    pub fn new(cfg: &FirewallConfig) -> Result<Self> {
        let arg_patterns = cfg
            .deny_arg_patterns
            .iter()
            .enumerate()
            .map(|(i, p)| {
                Regex::new(p).with_context(|| format!("invalid deny_arg_patterns entry #{}", i + 1))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            allow: cfg.allow_tools.iter().map(|p| p.to_lowercase()).collect(),
            deny: cfg.deny_tools.iter().map(|p| p.to_lowercase()).collect(),
            arg_patterns,
        })
    }

    pub fn tool_allowed(&self, name: &str) -> bool {
        let normalized = name.to_lowercase();
        if self.deny.iter().any(|p| glob_match(p, &normalized)) {
            return false;
        }
        self.allow.is_empty() || self.allow.iter().any(|p| glob_match(p, &normalized))
    }

    /// `Err(reason)` if the call must be blocked.
    /// Never exposes raw deny regex strings in the returned reason.
    pub fn check_call(&self, name: &str, args: Option<&Value>) -> Result<(), String> {
        if !self.tool_allowed(name) {
            return Err("tool is not allowed by firewall policy".into());
        }
        let Some(args) = args else { return Ok(()) };
        let mut hit_rule: Option<usize> = None;
        visit_strings(args, &mut |s| {
            if hit_rule.is_none() {
                hit_rule = self.arg_patterns.iter().position(|re| re.is_match(s));
            }
        });
        match hit_rule {
            Some(idx) => Err(format!("arguments match deny_arg_rule #{}", idx + 1)),
            None => Ok(()),
        }
    }
}

/// `*` matches any run of characters; everything else is literal.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == '*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == '*')
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RedactConfig {
    /// Enable the built-in secret patterns and sensitive-key redaction.
    pub builtin: bool,
    /// Extra regexes; a named group `secret` limits masking to that group.
    pub patterns: Vec<String>,
}

impl Default for RedactConfig {
    fn default() -> Self {
        Self {
            builtin: true,
            patterns: Vec::new(),
        }
    }
}

/// Specific patterns first, generic `key=value` last.
const BUILTIN_RULES: &[(&str, &str)] = &[
    (
        "private_key",
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----",
    ),
    ("aws_access_key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    (
        "github_token",
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b",
    ),
    ("slack_token", r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    ("google_api_key", r"\bAIza[0-9A-Za-z_-]{35}\b"),
    ("api_key", r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"),
    (
        "jwt",
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
    ),
    (
        "bearer_token",
        r"(?i)\bbearer\s+(?P<secret>[A-Za-z0-9._~+/-]{16,}=*)",
    ),
    (
        "secret_assignment",
        r#"(?i)(?:password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)["']?\s*[:=]\s*["']?(?P<secret>[^\s"',;\[][^\s"',;]{5,})"#,
    ),
];

/// Top-level JSON-RPC protocol keys that must never be modified by redaction.
fn is_protocol_field(key: &str) -> bool {
    matches!(key, "jsonrpc" | "id" | "method")
}

/// Case-insensitive sensitive JSON object keys whose values are always redacted.
fn is_sensitive_key(key: &str) -> bool {
    let norm: String = key
        .chars()
        .map(|c| {
            let lower = c.to_ascii_lowercase();
            if lower == '-' { '_' } else { lower }
        })
        .collect();
    matches!(
        norm.as_str(),
        "password"
            | "passwd"
            | "secret"
            | "token"
            | "api_key"
            | "apikey"
            | "authorization"
            | "cookie"
            | "private_key"
            | "client_secret"
            | "access_token"
            | "auth_token"
            | "refresh_token"
    )
}

pub struct Redactor {
    rules: Vec<(String, Regex)>,
    redact_keys: bool,
}

impl Redactor {
    pub fn new(cfg: &RedactConfig) -> Result<Self> {
        let builtin: &[(&str, &str)] = if cfg.builtin { BUILTIN_RULES } else { &[] };
        let builtin = builtin
            .iter()
            .map(|&(kind, re)| Ok((kind.to_owned(), Regex::new(re)?)));
        let custom = cfg.patterns.iter().enumerate().map(|(i, p)| {
            let re = Regex::new(p).with_context(|| format!("invalid redact pattern #{}", i + 1))?;
            Ok(("custom".to_owned(), re))
        });
        Ok(Self {
            rules: builtin.chain(custom).collect::<Result<_>>()?,
            redact_keys: cfg.builtin,
        })
    }

    /// Redacted copy and hit count, or `None` when nothing matched.
    /// Bounds replacements and growth per string; on overflow discards partial output
    /// and masks the entire string fail-closed.
    pub fn redact_str(&self, s: &str) -> Option<(String, usize)> {
        if s.is_empty() || self.rules.is_empty() {
            return None;
        }
        let max_len = s.len().saturating_add(MAX_REDACT_GROWTH_BYTES);
        let mut cur = Cow::Borrowed(s);
        let mut total_hits = 0usize;

        for (kind, re) in &self.rules {
            if !re.is_match(&cur) {
                continue;
            }
            let mut out = String::with_capacity(cur.len().min(max_len));
            let mut last = 0usize;
            for caps in re.captures_iter(&cur) {
                let Some(all) = caps.get(0) else {
                    continue;
                };
                if total_hits >= MAX_REPLACEMENTS_PER_STR {
                    // Fail closed: discard partial output so secrets from later rules cannot leak.
                    return Some((
                        "[REDACTED:limit_exceeded]".to_owned(),
                        total_hits.saturating_add(1),
                    ));
                }
                let replacement = mask(&caps, kind);
                let next_len = out
                    .len()
                    .saturating_add(all.start() - last)
                    .saturating_add(replacement.len());
                if next_len > max_len {
                    return Some((
                        "[REDACTED:limit_exceeded]".to_owned(),
                        total_hits.saturating_add(1),
                    ));
                }
                out.push_str(&cur[last..all.start()]);
                out.push_str(&replacement);
                last = all.end();
                total_hits += 1;
            }
            let tail = &cur[last..];
            if out.len().saturating_add(tail.len()) > max_len {
                return Some((
                    "[REDACTED:limit_exceeded]".to_owned(),
                    total_hits.saturating_add(1),
                ));
            }
            out.push_str(tail);
            cur = Cow::Owned(out);
        }
        (total_hits > 0).then(|| (cur.into_owned(), total_hits))
    }

    /// Redacts a JSON-RPC message in place while preserving top-level protocol fields
    /// (`jsonrpc`, `id`, `method`). Returns the number of hits.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn redact_jsonrpc_message(&self, v: &mut Value) -> usize {
        self.redact_jsonrpc_message_for_method(v, "")
    }

    /// Redacts a JSON-RPC message in place while preserving top-level protocol fields
    /// (`jsonrpc`, `id`, `method`). For `tools/list` responses, key-based redaction is skipped
    /// only inside `result.tools[*].inputSchema` and `result.tools[*].outputSchema` so JSON Schema
    /// property declarations like `properties.password.type` are preserved while regex redaction
    /// still scrubs secrets.
    pub fn redact_jsonrpc_message_for_method(&self, v: &mut Value, method: &str) -> usize {
        let Some(map) = v.as_object_mut() else {
            return self.redact_value_inner(v, true);
        };
        let is_tools_list = method == "tools/list";
        let mut hits = 0;
        for (key, val) in map.iter_mut() {
            if is_protocol_field(key) {
                continue;
            }
            if is_tools_list && key == "result" {
                hits += self.redact_tools_list_result(val);
            } else {
                hits += self.redact_entry(key, val, true);
            }
        }
        hits
    }

    fn redact_tools_list_result(&self, val: &mut Value) -> usize {
        let Some(map) = val.as_object_mut() else {
            return self.redact_value_inner(val, true);
        };
        let mut hits = 0;
        for (key, field) in map.iter_mut() {
            if key == "tools" {
                if let Some(tools) = field.as_array_mut() {
                    for tool in tools.iter_mut() {
                        hits += self.redact_tools_list_tool(tool);
                    }
                    continue;
                }
            }
            hits += self.redact_entry(key, field, true);
        }
        hits
    }

    fn redact_tools_list_tool(&self, tool: &mut Value) -> usize {
        let Some(map) = tool.as_object_mut() else {
            return self.redact_value_inner(tool, true);
        };
        let mut hits = 0;
        for (key, val) in map.iter_mut() {
            if key == "inputSchema" || key == "outputSchema" {
                hits += self.redact_value_inner(val, false);
            } else {
                hits += self.redact_entry(key, val, true);
            }
        }
        hits
    }

    /// Redacts every string value and sensitive-key entry in place; returns the number of hits.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn redact_value(&self, v: &mut Value) -> usize {
        self.redact_value_inner(v, true)
    }

    fn redact_value_inner(&self, v: &mut Value, use_keys: bool) -> usize {
        match v {
            Value::String(s) => {
                if let Some((redacted, n)) = self.redact_str(s) {
                    *s = redacted;
                    n
                } else {
                    0
                }
            }
            Value::Array(items) => items
                .iter_mut()
                .map(|i| self.redact_value_inner(i, use_keys))
                .sum(),
            Value::Object(map) => map
                .iter_mut()
                .map(|(k, val)| self.redact_entry(k, val, use_keys))
                .sum(),
            _ => 0,
        }
    }

    fn redact_entry(&self, key: &str, val: &mut Value, use_keys: bool) -> usize {
        if use_keys && self.redact_keys && is_sensitive_key(key) {
            return self.redact_sensitive_value(val);
        }
        self.redact_value_inner(val, use_keys)
    }

    fn redact_sensitive_value(&self, val: &mut Value) -> usize {
        match val {
            Value::Null => 0,
            Value::String(s) if s.is_empty() || is_redacted_placeholder(s) => 0,
            Value::String(_) | Value::Number(_) | Value::Bool(_) => {
                *val = Value::String("[REDACTED:sensitive_key]".to_owned());
                1
            }
            Value::Array(items) => items
                .iter_mut()
                .map(|i| self.redact_sensitive_value(i))
                .sum(),
            Value::Object(map) => map
                .iter_mut()
                .map(|(_, v)| self.redact_sensitive_value(v))
                .sum(),
        }
    }
}

fn is_redacted_placeholder(s: &str) -> bool {
    if matches!(
        s,
        "[REDACTED:sensitive_key]" | "[REDACTED:limit_exceeded]" | "[REDACTED:custom]"
    ) {
        return true;
    }
    let Some(kind) = s
        .strip_prefix("[REDACTED:")
        .and_then(|r| r.strip_suffix(']'))
    else {
        return false;
    };
    BUILTIN_RULES
        .iter()
        .any(|(rule_kind, _)| *rule_kind == kind)
}

fn mask(caps: &Captures, kind: &str) -> String {
    let tag = format!("[REDACTED:{kind}]");
    match (caps.get(0), caps.name("secret")) {
        (Some(all), Some(secret)) => {
            let s = all.as_str();
            let (from, to) = (secret.start() - all.start(), secret.end() - all.start());
            format!("{}{tag}{}", &s[..from], &s[to..])
        }
        _ => tag,
    }
}

// Recursion depth is bounded by serde_json's parser limit (128).
fn visit_strings(v: &Value, f: &mut impl FnMut(&str)) {
    match v {
        Value::String(s) => f(s),
        Value::Array(items) => items.iter().for_each(|i| visit_strings(i, f)),
        Value::Object(map) => map.values().for_each(|i| visit_strings(i, f)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    // Split literals so repository secret scanners don't flag test fixtures.
    const GH: &str = concat!("gh", "p_", "0123456789abcdefghijklmnopqrstuvwxyz");
    const AWS: &str = concat!("AKIA", "IOSFODNN7EXAMPLE");

    fn firewall(allow: &[&str], deny: &[&str], args: &[&str]) -> Firewall {
        let owned = |v: &[&str]| v.iter().map(|s| s.to_string()).collect();
        Firewall::new(&FirewallConfig {
            allow_tools: owned(allow),
            deny_tools: owned(deny),
            deny_arg_patterns: owned(args),
        })
        .expect("valid firewall config")
    }

    fn redactor() -> Redactor {
        Redactor::new(&RedactConfig::default()).expect("builtin patterns compile")
    }

    #[test]
    fn glob_matches() {
        assert!(glob_match("delete_*", "delete_repo"));
        assert!(glob_match("*_admin", "user_admin"));
        assert!(glob_match("*a*b*", "xxaxxbxx"));
        assert!(glob_match("*a", "*ba"));
        assert!(glob_match("exact", "exact"));
        assert!(!glob_match("exact", "exactly"));
        assert!(!glob_match("delete_*", "undelete_repo"));
    }

    #[test]
    fn deny_wins_over_allow_and_is_case_insensitive() {
        let fw = firewall(&["Read_*", "list_*"], &["read_SECRET*"], &[]);
        assert!(fw.tool_allowed("read_file"));
        assert!(fw.tool_allowed("READ_FILE"));
        assert!(!fw.tool_allowed("read_secrets"));
        assert!(!fw.tool_allowed("READ_SECRETS"));
        assert!(!fw.tool_allowed("write_file"));
        assert!(firewall(&[], &[], &[]).tool_allowed("anything"));
    }

    #[test]
    fn arg_patterns_check_nested_strings_and_hide_raw_regex() {
        let secret_regex = r"rm\s+-rf\s+/secret-internal-path";
        let fw = firewall(&[], &[], &[r"foo", secret_regex]);
        let bad = json!({"cmd": {"argv": ["sh", "-c", "rm  -rf /secret-internal-path"]}});
        let err = fw
            .check_call("shell", Some(&bad))
            .expect_err("must be blocked");
        assert_eq!(err, "arguments match deny_arg_rule #2");
        assert!(!err.contains("secret-internal-path"), "{err}");
        assert!(fw.check_call("shell", Some(&json!({"cmd": "ls"}))).is_ok());
        assert!(fw.check_call("shell", None).is_ok());
    }

    #[test]
    fn invalid_regex_is_an_error() {
        let cfg = FirewallConfig {
            deny_arg_patterns: vec!["(".into()],
            ..FirewallConfig::default()
        };
        assert!(Firewall::new(&cfg).is_err());
    }

    #[test]
    fn redacts_builtin_secrets() {
        let r = redactor();
        let (out, hits) = r
            .redact_str(&format!("key {AWS} and token {GH}"))
            .expect("hits");
        assert_eq!(hits, 2);
        assert!(!out.contains(AWS) && !out.contains(GH), "{out}");
        assert!(
            out.contains("[REDACTED:aws_access_key]") && out.contains("[REDACTED:github_token]")
        );
        assert!(r.redact_str("nothing secret here").is_none());
    }

    #[test]
    fn secret_group_keeps_context_and_no_double_masking() {
        let r = redactor();
        let (out, hits) = r.redact_str("password=hunter2secret ok").expect("hit");
        assert_eq!(out, "password=[REDACTED:secret_assignment] ok");
        assert_eq!(hits, 1);
        let (out, hits) = r.redact_str(&format!("access_token: {GH}")).expect("hit");
        assert_eq!(out, "access_token: [REDACTED:github_token]");
        assert_eq!(hits, 1);
    }

    #[test]
    fn value_redaction_keeps_json_valid() {
        let r = redactor();
        let text = format!("line \"quoted\"\n{{\"password\": \"hunter2secret\"}}\\ {GH}");
        let mut v = json!({"result": {"content": [{"type": "text", "text": text}], "n": 1}});
        assert_eq!(r.redact_value(&mut v), 2);
        let roundtrip: Value = serde_json::from_str(&v.to_string()).expect("still valid JSON");
        let out = roundtrip["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default();
        assert!(out.starts_with("line \"quoted\"\n"), "{out}");
        assert!(!out.contains("hunter2secret") && !out.contains(GH), "{out}");
    }

    #[test]
    fn key_based_redaction_covers_numbers_bools_and_case() {
        let r = redactor();
        let mut v = json!({
            "result": {
                "Password": 123456,
                "API-Key": "short",
                "authorization": true,
                "cookie": ["sid=1", 999],
                "client_secret": "xyz",
                "token_count": 42,
                "tokens": 100
            }
        });
        let hits = r.redact_jsonrpc_message(&mut v);
        assert_eq!(hits, 6);
        assert_eq!(v["result"]["Password"], "[REDACTED:sensitive_key]");
        assert_eq!(v["result"]["API-Key"], "[REDACTED:sensitive_key]");
        assert_eq!(v["result"]["authorization"], "[REDACTED:sensitive_key]");
        assert_eq!(v["result"]["cookie"][0], "[REDACTED:sensitive_key]");
        assert_eq!(v["result"]["cookie"][1], "[REDACTED:sensitive_key]");
        assert_eq!(v["result"]["client_secret"], "[REDACTED:sensitive_key]");
        // Non-secret token counters must remain untouched.
        assert_eq!(v["result"]["token_count"], 42);
        assert_eq!(v["result"]["tokens"], 100);
    }

    #[test]
    fn protocol_fields_are_never_redacted() {
        let r = redactor();
        let mut msg = json!({
            "jsonrpc": "2.0",
            "id": format!("req-{GH}"),
            "method": format!("tools/{AWS}"),
            "result": {
                "secret": "topsecret",
                "text": format!("leak {GH}")
            }
        });
        let hits = r.redact_jsonrpc_message(&mut msg);
        assert_eq!(hits, 2);
        assert_eq!(msg["jsonrpc"], "2.0");
        assert_eq!(msg["id"], format!("req-{GH}"));
        assert_eq!(msg["method"], format!("tools/{AWS}"));
        assert_eq!(msg["result"]["secret"], "[REDACTED:sensitive_key]");
        assert_eq!(msg["result"]["text"], "leak [REDACTED:github_token]");
    }

    #[test]
    fn custom_patterns_and_builtin_toggle() {
        let r = Redactor::new(&RedactConfig {
            builtin: false,
            patterns: vec![r"internal-(?P<secret>\d{4})".into()],
        })
        .expect("compiles");
        let (out, _) = r.redact_str(&format!("internal-1234 {GH}")).expect("hit");
        assert_eq!(out, format!("internal-[REDACTED:custom] {GH}"));
    }

    #[test]
    fn excessive_matches_fail_closed_discards_entire_string() {
        let r = Redactor::new(&RedactConfig {
            builtin: true,
            patterns: vec!["x".into()],
        })
        .expect("compiles");
        // Put a secret before the limit-triggering tail; entire string must be replaced fail-closed.
        let input = format!("prefix {GH} {}", "x".repeat(MAX_REPLACEMENTS_PER_STR + 500));
        let (out, hits) = r.redact_str(&input).expect("hits");
        assert_eq!(out, "[REDACTED:limit_exceeded]");
        assert!(!out.contains(GH));
        assert!(hits <= MAX_REPLACEMENTS_PER_STR + 2);
    }

    #[test]
    fn tail_exceeding_max_len_fails_closed() {
        let r = redactor();
        // Each `123456` (6B) -> `[REDACTED:secret_assignment]` (28B), +22B per hit.
        // 2979 * 22 = 65538 > MAX_REDACT_GROWTH_BYTES (65536), yet within the loop
        // the remaining 5000B tail is not counted yet, so the post-loop tail check fires.
        let input = format!("{}{}", "password=123456 ".repeat(2979), "z".repeat(5000));
        let (out, _) = r.redact_str(&input).expect("hits");
        assert_eq!(out, "[REDACTED:limit_exceeded]");
    }

    #[test]
    fn tools_list_preserves_schema_properties_while_redacting_descriptions() {
        let r = redactor();
        let mut msg = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "tools": [{
                    "name": "login",
                    "description": format!("Auth helper leaking {GH}"),
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "password": {"type": "string", "description": format!("User password {AWS}")}
                        }
                    },
                    "outputSchema": {
                        "type": "object",
                        "properties": {
                            "token": {"type": "string"}
                        }
                    }
                }]
            }
        });
        let hits = r.redact_jsonrpc_message_for_method(&mut msg, "tools/list");
        assert_eq!(hits, 2);
        let tool = &msg["result"]["tools"][0];
        assert_eq!(
            tool["inputSchema"]["properties"]["password"]["type"],
            "string"
        );
        assert_eq!(
            tool["outputSchema"]["properties"]["token"]["type"],
            "string"
        );
        assert!(
            tool["description"]
                .as_str()
                .is_some_and(|s| s.contains("[REDACTED:github_token]") && !s.contains(GH))
        );
        assert!(
            tool["inputSchema"]["properties"]["password"]["description"]
                .as_str()
                .is_some_and(|s| s.contains("[REDACTED:aws_access_key]") && !s.contains(AWS))
        );
    }

    #[test]
    fn sensitive_key_rejects_partial_redacted_prefix_bypass() {
        let r = redactor();
        let mut msg = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "password": format!("[REDACTED:custom] {GH}"),
                "token": ["[REDACTED:custom] hunter2secret", "[REDACTED:sensitive_key]"],
                "secret": {
                    "inner": "[REDACTED:aws_access_key] trailing-secret",
                    "exact": "[REDACTED:limit_exceeded]"
                }
            }
        });
        let hits = r.redact_jsonrpc_message_for_method(&mut msg, "tools/call");
        assert_eq!(hits, 3);
        assert_eq!(msg["result"]["password"], "[REDACTED:sensitive_key]");
        assert_eq!(msg["result"]["token"][0], "[REDACTED:sensitive_key]");
        assert_eq!(msg["result"]["token"][1], "[REDACTED:sensitive_key]");
        assert_eq!(msg["result"]["secret"]["inner"], "[REDACTED:sensitive_key]");
        assert_eq!(
            msg["result"]["secret"]["exact"],
            "[REDACTED:limit_exceeded]"
        );
    }

    #[test]
    fn tools_call_redacts_sensitive_keys_inside_input_schema_and_output_schema() {
        let r = redactor();
        let mut msg = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "inputSchema": {
                    "password": "secret"
                },
                "outputSchema": {
                    "token": "tok-123"
                },
                "data": {
                    "inputSchema": {
                        "api_key": "k-456"
                    }
                }
            }
        });
        let hits = r.redact_jsonrpc_message_for_method(&mut msg, "tools/call");
        assert_eq!(hits, 3);
        assert_eq!(
            msg["result"]["inputSchema"]["password"],
            "[REDACTED:sensitive_key]"
        );
        assert_eq!(
            msg["result"]["outputSchema"]["token"],
            "[REDACTED:sensitive_key]"
        );
        assert_eq!(
            msg["result"]["data"]["inputSchema"]["api_key"],
            "[REDACTED:sensitive_key]"
        );
    }

    #[test]
    fn tools_list_still_redacts_sensitive_keys_outside_schemas() {
        let r = redactor();
        let mut msg = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "token": "top-level-secret",
                "tools": [{
                    "name": "login",
                    "secret": "tool-level-secret",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "password": {"type": "string"}
                        }
                    }
                }]
            }
        });
        let hits = r.redact_jsonrpc_message_for_method(&mut msg, "tools/list");
        assert_eq!(hits, 2);
        assert_eq!(msg["result"]["token"], "[REDACTED:sensitive_key]");
        assert_eq!(
            msg["result"]["tools"][0]["secret"],
            "[REDACTED:sensitive_key]"
        );
        assert_eq!(
            msg["result"]["tools"][0]["inputSchema"]["properties"]["password"]["type"],
            "string"
        );
    }
}
