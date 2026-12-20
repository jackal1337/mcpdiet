//! Tool firewall (allow/deny globs, argument patterns) and secret redaction.
//!
//! Redaction walks `serde_json::Value` strings, so it can never produce invalid JSON.

use std::borrow::Cow;

use anyhow::{Context, Result};
use regex::{Captures, Regex};
use serde::Deserialize;
use serde_json::Value;

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FirewallConfig {
    /// Non-empty => only matching tools are allowed.
    pub allow_tools: Vec<String>,
    /// Matching tools are hidden from `tools/list` and blocked in `tools/call`.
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
            .map(|p| {
                Regex::new(p).with_context(|| format!("invalid deny_arg_patterns entry `{p}`"))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            allow: cfg.allow_tools.clone(),
            deny: cfg.deny_tools.clone(),
            arg_patterns,
        })
    }

    pub fn tool_allowed(&self, name: &str) -> bool {
        if self.deny.iter().any(|p| glob_match(p, name)) {
            return false;
        }
        self.allow.is_empty() || self.allow.iter().any(|p| glob_match(p, name))
    }

    /// `Err(reason)` if the call must be blocked.
    pub fn check_call(&self, name: &str, args: Option<&Value>) -> Result<(), String> {
        if !self.tool_allowed(name) {
            return Err("tool is not allowed by firewall policy".into());
        }
        let Some(args) = args else { return Ok(()) };
        let mut hit: Option<&Regex> = None;
        visit_strings(args, &mut |s| {
            if hit.is_none() {
                hit = self.arg_patterns.iter().find(|re| re.is_match(s));
            }
        });
        match hit {
            Some(re) => Err(format!("arguments match deny pattern `{}`", re.as_str())),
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
    /// Enable the built-in secret patterns.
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

pub struct Redactor {
    rules: Vec<(String, Regex)>,
}

impl Redactor {
    pub fn new(cfg: &RedactConfig) -> Result<Self> {
        let builtin: &[(&str, &str)] = if cfg.builtin { BUILTIN_RULES } else { &[] };
        let builtin = builtin
            .iter()
            .map(|&(kind, re)| Ok((kind.to_owned(), Regex::new(re)?)));
        let custom = cfg.patterns.iter().map(|p| {
            let re = Regex::new(p).with_context(|| format!("invalid redact pattern `{p}`"))?;
            Ok(("custom".to_owned(), re))
        });
        Ok(Self {
            rules: builtin.chain(custom).collect::<Result<_>>()?,
        })
    }

    /// Redacted copy and hit count, or `None` when nothing matched.
    pub fn redact_str(&self, s: &str) -> Option<(String, usize)> {
        let mut cur = Cow::Borrowed(s);
        let mut hits = 0;
        for (kind, re) in &self.rules {
            let next = match re.replace_all(&cur, |caps: &Captures| {
                hits += 1;
                mask(caps, kind)
            }) {
                Cow::Owned(o) => Some(o),
                Cow::Borrowed(_) => None,
            };
            if let Some(o) = next {
                cur = Cow::Owned(o);
            }
        }
        (hits > 0).then(|| (cur.into_owned(), hits))
    }

    /// Redacts every string value in place; returns the number of hits.
    pub fn redact_value(&self, v: &mut Value) -> usize {
        let mut hits = 0;
        visit_strings_mut(v, &mut |s| {
            if let Some((redacted, n)) = self.redact_str(s) {
                *s = redacted;
                hits += n;
            }
        });
        hits
    }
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

fn visit_strings_mut(v: &mut Value, f: &mut impl FnMut(&mut String)) {
    match v {
        Value::String(s) => f(s),
        Value::Array(items) => items.iter_mut().for_each(|i| visit_strings_mut(i, f)),
        Value::Object(map) => map.values_mut().for_each(|i| visit_strings_mut(i, f)),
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
    fn deny_wins_over_allow() {
        let fw = firewall(&["read_*", "list_*"], &["read_secret*"], &[]);
        assert!(fw.tool_allowed("read_file"));
        assert!(!fw.tool_allowed("read_secrets"));
        assert!(!fw.tool_allowed("write_file"));
        assert!(firewall(&[], &[], &[]).tool_allowed("anything"));
    }

    #[test]
    fn arg_patterns_check_nested_strings() {
        let fw = firewall(&[], &[], &[r"rm\s+-rf"]);
        let bad = json!({"cmd": {"argv": ["sh", "-c", "rm  -rf /"]}});
        assert!(fw.check_call("shell", Some(&bad)).is_err());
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
    fn custom_patterns_and_builtin_toggle() {
        let r = Redactor::new(&RedactConfig {
            builtin: false,
            patterns: vec![r"internal-(?P<secret>\d{4})".into()],
        })
        .expect("compiles");
        let (out, _) = r.redact_str(&format!("internal-1234 {GH}")).expect("hit");
        assert_eq!(out, format!("internal-[REDACTED:custom] {GH}"));
    }
}
