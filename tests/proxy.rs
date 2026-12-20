//! End-to-end tests: client → `mcpdiet` → `mock-mcp` over stdio.
#![cfg(feature = "mock")]

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const MCPDIET: &str = env!("CARGO_BIN_EXE_mcpdiet");
const MOCK: &str = env!("CARGO_BIN_EXE_mock-mcp");
const GITHUB_TOKEN: &str = concat!("gh", "p_", "0123456789abcdefghijklmnopqrstuvwxyz");
const AWS_KEY: &str = concat!("AKIA", "IOSFODNN7EXAMPLE");

struct Output {
    messages: Vec<Value>,
    stderr: String,
    code: Option<i32>,
}

impl Output {
    fn response(&self, id: i64) -> &Value {
        self.messages
            .iter()
            .find(|m| m["id"] == id)
            .unwrap_or_else(|| panic!("no response for id {id}; stderr:\n{}", self.stderr))
    }

    fn text(&self, id: i64) -> &str {
        self.response(id)["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_else(|| panic!("no text for id {id}: {}", self.response(id)))
    }
}

/// Unique scratch dir per test; removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("mcpdiet-it-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn spill_dir(&self) -> PathBuf {
        self.0.join("spills")
    }

    fn config(&self, extra: &str) -> PathBuf {
        let path = self.0.join("mcpdiet.toml");
        let toml = format!(
            "[compact]\nspill_threshold_tokens = 500\nspill_dir = {:?}\n\n{extra}",
            self.spill_dir().display().to_string()
        );
        fs::write(&path, toml).expect("write config");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str], server: &[&str], requests: &[Value]) -> Output {
    let raw: Vec<String> = requests.iter().map(Value::to_string).collect();
    let refs: Vec<&str> = raw.iter().map(String::as_str).collect();
    run_raw(args, server, &refs)
}

fn run_raw(args: &[&str], server: &[&str], lines: &[&str]) -> Output {
    let mut child = Command::new(MCPDIET)
        .args(args)
        .arg("--")
        .args(server)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcpdiet");
    {
        let mut stdin = child.stdin.take().expect("stdin");
        for line in lines {
            writeln!(stdin, "{line}").expect("write request");
        }
    } // EOF → proxy closes server stdin → everything shuts down
    let out = child.wait_with_output().expect("wait mcpdiet");
    let stdout = String::from_utf8(out.stdout).expect("utf8 stdout");
    let messages = stdout
        .lines()
        .map(|l| {
            serde_json::from_str(l)
                .unwrap_or_else(|e| panic!("stdout must be pure JSON-RPC ({e}): {l}"))
        })
        .collect();
    Output {
        messages,
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        code: out.status.code(),
    }
}

fn initialize() -> Vec<Value> {
    vec![
        json!({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "it", "version": "0"}}}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    ]
}

fn list(id: i64) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"})
}

fn call(id: i64, tool: &str, args: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": tool, "arguments": args}})
}

fn session(requests: impl IntoIterator<Item = Value>) -> Vec<Value> {
    initialize().into_iter().chain(requests).collect()
}

fn tool_names(out: &Output, id: i64) -> Vec<String> {
    out.response(id)["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t["name"].as_str().map(str::to_owned))
        .collect()
}

fn spill_path(text: &str) -> PathBuf {
    let (_, rest) = text
        .rsplit_once("saved losslessly to ")
        .unwrap_or_else(|| panic!("no spill marker in: {text}"));
    PathBuf::from(rest.trim_end_matches(']'))
}

fn spill_files(dir: &Path) -> Vec<PathBuf> {
    let Ok(sessions) = fs::read_dir(dir) else {
        return Vec::new();
    };
    sessions
        .flatten()
        .flat_map(|s| fs::read_dir(s.path()).into_iter().flatten().flatten())
        .map(|e| e.path())
        .collect()
}

#[test]
fn passthrough_and_schema_overhead() {
    let out = run(
        &[],
        &[MOCK],
        &session([list(1), call(2, "echo", json!({"text": "hello \"world\""}))]),
    );
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(out.response(0)["result"]["serverInfo"]["name"], "mock-mcp");
    assert_eq!(tool_names(&out, 1).len(), 5);
    assert_eq!(out.text(2), "hello \"world\"");
    assert!(out.stderr.contains("tools/list schema:"), "{}", out.stderr);
    assert!(out.stderr.contains("across 5 tools"), "{}", out.stderr);
}

#[test]
fn firewall_hides_and_blocks_tools() {
    let scratch = Scratch::new("firewall");
    let config = scratch
        .config("[firewall]\ndeny_tools = [\"delete_*\"]\ndeny_arg_patterns = ['rm\\s+-rf']\n");
    let out = run(
        &["--config", config.to_str().expect("utf8 path")],
        &[MOCK],
        &session([
            list(1),
            call(2, "delete_everything", json!({})),
            call(3, "echo", json!({"text": "please rm -rf /"})),
            call(4, "echo", json!({"text": "fine"})),
        ]),
    );
    assert!(!tool_names(&out, 1).contains(&"delete_everything".to_owned()));
    for id in [2, 3] {
        let err = &out.response(id)["error"];
        assert_eq!(err["code"], -32001, "{err}");
        assert!(
            err["message"]
                .as_str()
                .is_some_and(|m| m.contains("firewall")),
            "{err}"
        );
    }
    assert_eq!(out.text(4), "fine");
    assert!(out.stderr.contains("blocked calls: 2"), "{}", out.stderr);
}

#[test]
fn large_outputs_spilled_losslessly_and_redacted_first() {
    let scratch = Scratch::new("spill");
    let config = scratch.config("");
    let out = run(
        &["--config", config.to_str().expect("utf8 path")],
        &[MOCK],
        &session([
            call(1, "big_json", json!({})),
            call(2, "big_log", json!({})),
            call(3, "leak_secret", json!({})),
        ]),
    );
    assert_eq!(out.code, Some(0), "{}", out.stderr);

    // big JSON: minified + spilled, file holds the full document.
    let json_text = out.text(1);
    assert!(
        json_text.len() < 2000,
        "inline preview too big: {}",
        json_text.len()
    );
    let json_path = spill_path(json_text);
    let spilled = fs::read_to_string(&json_path).expect("json spill");
    assert!(!spilled.contains('\n'), "spilled JSON should be minified");
    let doc: Value = serde_json::from_str(&spilled).expect("spill is valid JSON");
    assert_eq!(doc.as_array().map(Vec::len), Some(500));

    // big log: spilled with head + tail preview, secrets redacted before writing.
    let log_text = out.text(2);
    assert!(
        log_text.starts_with("2026-12-20T00:00:00Z INFO request id=0"),
        "{log_text}"
    );
    assert!(
        log_text.contains("ERROR final line"),
        "tail missing: {log_text}"
    );
    let log = fs::read_to_string(spill_path(log_text)).expect("log spill");
    assert_eq!(log.lines().count(), 2002);
    assert!(log.contains("password=[REDACTED:secret_assignment]"));
    assert!(log.contains("[REDACTED:aws_access_key]"));

    // short output: redacted inline, not spilled.
    let leak = out.text(3);
    assert_eq!(leak, "deploy key: [REDACTED:github_token]");

    for path in spill_files(&scratch.spill_dir()) {
        let content = fs::read_to_string(&path).expect("read spill");
        for secret in ["hunter2secret", AWS_KEY, GITHUB_TOKEN] {
            assert!(
                !content.contains(secret),
                "{secret} leaked into {}",
                path.display()
            );
        }
    }
    for msg in &out.messages {
        let raw = msg.to_string();
        assert!(
            !raw.contains(AWS_KEY) && !raw.contains(GITHUB_TOKEN) && !raw.contains("hunter2secret")
        );
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| fs::metadata(p).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode(&json_path), 0o600);
        assert_eq!(mode(json_path.parent().expect("session dir")), 0o700);
    }
    assert!(
        out.stderr.contains("spills: 2, minified: 1, redactions: 3"),
        "{}",
        out.stderr
    );
}

#[test]
fn dry_run_forwards_everything_unchanged() {
    let scratch = Scratch::new("dry");
    let config = scratch.config("[firewall]\ndeny_tools = [\"delete_*\"]\n");
    let out = run(
        &["--config", config.to_str().expect("utf8 path"), "--dry-run"],
        &[MOCK],
        &session([
            list(1),
            call(2, "big_json", json!({})),
            call(3, "delete_everything", json!({})),
            call(4, "leak_secret", json!({})),
        ]),
    );
    assert_eq!(out.code, Some(0), "{}", out.stderr);
    assert_eq!(tool_names(&out, 1).len(), 5);
    let json_text = out.text(2);
    assert!(json_text.contains("\n  {") && !json_text.contains("[mcpdiet:"));
    assert_eq!(out.text(3), "deleted everything");
    assert!(out.text(4).contains(GITHUB_TOKEN));
    assert!(spill_files(&scratch.spill_dir()).is_empty());
    assert!(!scratch.spill_dir().exists());
    assert!(
        out.stderr
            .contains("dry-run: would block tools/call `delete_everything`"),
        "{}",
        out.stderr
    );
    assert!(
        out.stderr.contains("dry-run: would compact"),
        "{}",
        out.stderr
    );
    assert!(
        out.stderr.contains("dry-run: would redact"),
        "{}",
        out.stderr
    );
}

#[test]
fn oversized_lines_return_controlled_error_without_hanging() {
    let scratch = Scratch::new("oversized");
    let config = scratch.config("[proxy]\nmax_line_bytes = 4096\n");
    let out = run(
        &["--config", config.to_str().expect("utf8 path")],
        &[MOCK],
        &session([
            call(1, "big_json", json!({})),
            call(2, "echo", json!({"text": "still alive"})),
        ]),
    );
    let err = &out.response(1)["error"];
    assert_eq!(err["code"], -32002, "{err}");
    assert!(
        err["message"]
            .as_str()
            .is_some_and(|m| m.contains("max_line_bytes")),
        "{err}"
    );
    assert_eq!(out.text(2), "still alive");
    assert!(
        out.stderr.contains("exceeds max_line_bytes"),
        "{}",
        out.stderr
    );
}

#[cfg(unix)]
#[test]
fn non_json_server_stdout_is_never_forwarded() {
    let script = r#"echo "debug banner on stdout"
echo '{"not":"jsonrpc"}'
echo '{"jsonrpc":"2.0","id":1,"result":{"ok":true}}'"#;
    let out = run(&[], &["sh", "-c", script], &[list(1)]);
    assert_eq!(out.messages.len(), 1, "{:?}", out.messages);
    assert_eq!(out.response(1)["result"]["ok"], true);
    assert!(
        out.stderr.contains("dropped non-JSON server stdout"),
        "{}",
        out.stderr
    );
    assert!(
        out.stderr.contains("dropped invalid JSON-RPC 2.0 server"),
        "{}",
        out.stderr
    );
}

#[test]
fn invalid_client_json_fails_closed_and_hides_raw_deny_regex() {
    let scratch = Scratch::new("fail-closed");
    let secret_pattern = r"secret_internal_regex_marker";
    let config = scratch.config(&format!(
        "[firewall]\ndeny_tools = [\"delete_*\"]\ndeny_arg_patterns = ['{secret_pattern}']\n"
    ));
    let out = run_raw(
        &["--config", config.to_str().expect("utf8 path")],
        &[MOCK],
        &[
            "not valid json",
            &call(1, "DELETE_EVERYTHING", json!({})).to_string(),
            &call(2, "echo", json!({"text": "secret_internal_regex_marker"})).to_string(),
            &call(3, "echo", json!({"text": "ok"})).to_string(),
        ],
    );
    assert!(
        out.messages
            .iter()
            .any(|m| m["error"]["code"] == -32700 && m["id"].is_null()),
        "{:?}",
        out.messages
    );
    // Case-insensitive deny_tools
    assert_eq!(out.response(1)["error"]["code"], -32001);
    // Raw deny regex must not leak into response or stderr
    let err2 = &out.response(2)["error"];
    assert_eq!(err2["code"], -32001);
    assert!(
        err2["message"]
            .as_str()
            .is_some_and(|m| m.contains("deny_arg_rule #1") && !m.contains(secret_pattern)),
        "{err2}"
    );
    assert!(!out.stderr.contains(secret_pattern), "{}", out.stderr);
    assert_eq!(out.text(3), "ok");
}

#[cfg(unix)]
#[test]
fn duplicate_pending_id_is_rejected_e2e() {
    let script = r#"sleep 0.3
echo '{"jsonrpc":"2.0","id":10,"result":{"tools":[]}}'"#;
    let out = run(&[], &["sh", "-c", script], &[list(10), list(10)]);
    let dup = out
        .messages
        .iter()
        .find(|m| m["id"] == 10 && m["error"]["code"] == -32600);
    assert!(
        dup.is_some(),
        "expected duplicate id error: {:?}",
        out.messages
    );
}

#[cfg(unix)]
#[test]
fn stuck_server_exits_within_shutdown_grace() {
    let scratch = Scratch::new("shutdown");
    let config = scratch.config("[proxy]\nshutdown_grace_secs = 1\n");
    let start = Instant::now();
    let out = run(
        &["--config", config.to_str().expect("utf8 path")],
        &["sh", "-c", "exec sleep 30"],
        &[],
    );
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(6),
        "proxy hung for {elapsed:?}; stderr:\n{}",
        out.stderr
    );
    assert!(out.stderr.contains("grace period"), "{}", out.stderr);
}

#[cfg(unix)]
#[test]
fn child_exit_code_is_propagated() {
    let out = run(&[], &["sh", "-c", "exit 3"], &[]);
    assert_eq!(out.code, Some(3));
}

#[test]
fn spawn_failure_is_reported() {
    let out = run(&[], &["/nonexistent/mcp-server"], &[]);
    assert_eq!(out.code, Some(1));
    assert!(out.stderr.contains("failed to spawn"), "{}", out.stderr);
}

#[test]
fn dashboard_refuses_non_loopback_by_default() {
    let out = run(&["--dashboard", "0.0.0.0:0"], &[MOCK], &[]);
    assert_eq!(out.code, Some(1));
    assert!(out.messages.is_empty());
    assert!(out.stderr.contains("non-loopback"), "{}", out.stderr);
}
