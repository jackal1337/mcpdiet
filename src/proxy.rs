//! Newline-delimited JSON-RPC pumps between the MCP client (our stdio) and the
//! child MCP server. Order on the server → client path: redact → compact → forward.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tracing::{debug, error, info, warn};

use crate::compact::{CompactStats, Compactor};
use crate::firewall::{Firewall, Redactor};
use crate::metrics::{
    CallEvent, EventKind, MAX_PREVIEW_CHARS, Metrics, Telemetry, estimate_tokens, now_ms,
    truncate_preview,
};

const MAX_PENDING: usize = 4096;
const OUT_QUEUE: usize = 256;
/// JSON-RPC implementation-defined server error range.
const BLOCKED_CODE: i64 = -32001;
const INTERNAL_ERROR: i64 = -32603;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    /// Lines longer than this are dropped (OOM guard).
    pub max_line_bytes: usize,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            max_line_bytes: 32 * 1024 * 1024,
        }
    }
}

pub struct Proxy {
    pub firewall: Firewall,
    pub redactor: Redactor,
    pub compactor: Compactor,
    pub telemetry: Telemetry,
    pub max_line_bytes: usize,
}

struct Pending {
    method: String,
    tool_name: Option<String>,
    started_at: Instant,
}

/// Bounded `id -> request` map; evicts the oldest entry when full.
#[derive(Default)]
struct PendingMap(HashMap<String, Pending>);

impl PendingMap {
    fn insert(&mut self, id: String, pending: Pending) {
        if self.0.len() >= MAX_PENDING && !self.0.contains_key(&id) {
            let oldest = self
                .0
                .iter()
                .min_by_key(|(_, p)| p.started_at)
                .map(|(k, _)| k.clone());
            if let Some(key) = oldest {
                warn!("pending request map full, forgetting request id {key}");
                self.0.remove(&key);
            }
        }
        self.0.insert(id, pending);
    }

    fn remove(&mut self, id: &str) -> Option<Pending> {
        self.0.remove(id)
    }
}

struct Shared {
    firewall: Firewall,
    telemetry: Telemetry,
    pending: Mutex<PendingMap>,
}

impl Shared {
    fn dry_run(&self) -> bool {
        self.telemetry.dry_run()
    }

    fn metrics(&self) -> MutexGuard<'_, Metrics> {
        self.telemetry.metrics()
    }

    fn pending(&self) -> MutexGuard<'_, PendingMap> {
        self.pending.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Proxy {
    /// Runs until the server closes its stdout; returns the session metrics.
    pub async fn run<CI, CO, SI, SO>(
        self,
        client_in: CI,
        client_out: CO,
        server_in: SI,
        server_out: SO,
    ) -> Metrics
    where
        CI: AsyncRead + Unpin + Send + 'static,
        CO: AsyncWrite + Unpin + Send + 'static,
        SI: AsyncWrite + Unpin + Send + 'static,
        SO: AsyncRead + Unpin + Send + 'static,
    {
        let Proxy {
            firewall,
            redactor,
            mut compactor,
            telemetry,
            max_line_bytes,
        } = self;
        let shared = Arc::new(Shared {
            firewall,
            telemetry,
            pending: Mutex::default(),
        });
        let (tx, rx) = mpsc::channel(OUT_QUEUE);
        let writer = tokio::spawn(write_loop(client_out, rx));
        let upstream = tokio::spawn(upstream(
            Arc::clone(&shared),
            client_in,
            server_in,
            tx.clone(),
            max_line_bytes,
        ));
        if let Err(e) = downstream(
            &shared,
            &redactor,
            &mut compactor,
            server_out,
            tx,
            max_line_bytes,
        )
        .await
        {
            error!("server → client: {e:#}");
        }
        // Server stdout is closed: nothing can be answered anymore.
        upstream.abort();
        if let Ok(Err(e)) = upstream.await {
            warn!("client → server: {e:#}");
        }
        match writer.await {
            Ok(Err(e)) => warn!("writing to client: {e}"),
            Err(e) => warn!("stdout writer task: {e}"),
            Ok(Ok(())) => {}
        }
        shared.telemetry.take_metrics()
    }
}

/// Single stdout writer so messages from both pumps never interleave.
async fn write_loop<W: AsyncWrite + Unpin>(
    mut out: W,
    mut rx: mpsc::Receiver<Vec<u8>>,
) -> io::Result<()> {
    while let Some(mut msg) = rx.recv().await {
        msg.push(b'\n');
        out.write_all(&msg).await?;
        out.flush().await?;
    }
    Ok(())
}

async fn upstream<I, W>(
    shared: Arc<Shared>,
    client_in: I,
    mut server_in: W,
    out: mpsc::Sender<Vec<u8>>,
    max_line_bytes: usize,
) -> Result<()>
where
    I: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut reader = BufReader::new(client_in);
    let mut buf = Vec::new();
    loop {
        match read_frame(&mut reader, &mut buf, max_line_bytes).await? {
            Frame::Eof => break,
            Frame::Oversized(n) => {
                warn!("dropped {n}-byte client line: exceeds max_line_bytes ({max_line_bytes})");
                shared.metrics().oversized += 1;
                continue;
            }
            Frame::Line => {}
        }
        let line = trim_eol(&buf);
        if line.is_empty() {
            continue;
        }
        if let Some(reply) = process_client_line(&shared, line) {
            out.send(reply).await.context("client output closed")?;
            continue;
        }
        server_in
            .write_all(line)
            .await
            .context("writing to server")?;
        server_in
            .write_all(b"\n")
            .await
            .context("writing to server")?;
        server_in.flush().await.context("writing to server")?;
    }
    debug!("client closed stdin; closing server stdin");
    server_in.shutdown().await.ok();
    Ok(())
}

/// Returns a reply to send straight back to the client (blocked call), or `None` to forward.
fn process_client_line(shared: &Shared, line: &[u8]) -> Option<Vec<u8>> {
    let Ok(msg) = serde_json::from_slice::<Value>(line) else {
        debug!(
            "non-JSON client line ({} bytes), passing through",
            line.len()
        );
        return None;
    };
    shared.metrics().tokens_upstream += estimate_tokens(line);
    // Requests have both; notifications and responses to server requests pass through.
    let (Some(id), Some(method)) = (msg.get("id"), msg.get("method").and_then(Value::as_str))
    else {
        return None;
    };
    shared.metrics().requests += 1;
    let tool_name = if method == "tools/call" {
        msg.pointer("/params/name").and_then(Value::as_str)
    } else {
        None
    };
    if let Some(name) = tool_name {
        if let Err(reason) = shared
            .firewall
            .check_call(name, msg.pointer("/params/arguments"))
        {
            shared.metrics().blocked += 1;
            let tokens = estimate_tokens(line);
            if !shared.dry_run() {
                warn!("blocked tools/call `{name}`: {reason}");
                let reply = blocked_response(id, name, &reason);
                shared.telemetry.record_event(CallEvent {
                    id: 0,
                    ts_ms: now_ms(),
                    method: method.to_owned(),
                    tool: Some(name.to_owned()),
                    kind: EventKind::Blocked,
                    compacted: false,
                    blocked: true,
                    redacted: false,
                    schema: false,
                    tokens_before: tokens,
                    tokens_after: estimate_tokens(&reply),
                    latency_ms: Some(0),
                    spills: 0,
                    minified: 0,
                    redactions: 0,
                    note: Some(reason),
                    before_preview: None,
                    after_preview: None,
                });
                return Some(reply);
            }
            info!("dry-run: would block tools/call `{name}`: {reason}");
            shared.telemetry.record_event(CallEvent {
                id: 0,
                ts_ms: now_ms(),
                method: method.to_owned(),
                tool: Some(name.to_owned()),
                kind: EventKind::Blocked,
                compacted: false,
                blocked: true,
                redacted: false,
                schema: false,
                tokens_before: tokens,
                tokens_after: tokens,
                latency_ms: Some(0),
                spills: 0,
                minified: 0,
                redactions: 0,
                note: Some(format!("dry-run: {reason}")),
                before_preview: None,
                after_preview: None,
            });
        }
    }
    shared.pending().insert(
        id.to_string(),
        Pending {
            method: method.to_owned(),
            tool_name: tool_name.map(str::to_owned),
            started_at: Instant::now(),
        },
    );
    None
}

async fn downstream<R: AsyncRead + Unpin>(
    shared: &Shared,
    redactor: &Redactor,
    compactor: &mut Compactor,
    server_out: R,
    out: mpsc::Sender<Vec<u8>>,
    max_line_bytes: usize,
) -> Result<()> {
    let mut reader = BufReader::new(server_out);
    let mut buf = Vec::new();
    loop {
        match read_frame(&mut reader, &mut buf, max_line_bytes).await? {
            Frame::Eof => return Ok(()),
            Frame::Oversized(n) => {
                warn!("dropped {n}-byte server line: exceeds max_line_bytes ({max_line_bytes})");
                shared.metrics().oversized += 1;
                continue;
            }
            Frame::Line => {}
        }
        let line = trim_eol(&buf);
        if line.is_empty() {
            continue;
        }
        let msg =
            process_server_line(shared, redactor, compactor, line).unwrap_or_else(|| line.to_vec());
        if out.send(msg).await.is_err() {
            return Ok(()); // client stdout gone
        }
    }
}

/// Returns the rewritten message, or `None` to forward the original bytes unchanged.
fn process_server_line(
    shared: &Shared,
    redactor: &Redactor,
    compactor: &mut Compactor,
    line: &[u8],
) -> Option<Vec<u8>> {
    let Ok(mut msg) = serde_json::from_slice::<Value>(line) else {
        debug!(
            "non-JSON server line ({} bytes), passing through",
            line.len()
        );
        return None;
    };
    let before = estimate_tokens(line);
    let pending = match (msg.get("method"), msg.get("id")) {
        (None, Some(id)) => shared.pending().remove(&id.to_string()),
        _ => None,
    };
    let method = pending.as_ref().map_or("-", |p| p.method.as_str());

    let redactions = redactor.redact_value(&mut msg);
    let mut changed = redactions > 0;
    let mut schema = Vec::new();
    let mut hidden = Vec::new();
    let mut stats = CompactStats::default();
    let mut before_preview = None;
    let mut after_preview = None;
    let tool_opt = pending.as_ref().and_then(|p| p.tool_name.clone());
    match (method, tool_opt.as_deref()) {
        ("tools/list", _) => {
            (schema, hidden) = inspect_tools_list(&shared.firewall, &mut msg);
            changed |= !hidden.is_empty();
        }
        ("tools/call", tool) => {
            // Capture previews strictly AFTER redaction so secrets never reach the dashboard.
            before_preview = extract_text_preview(&msg);
            stats = compactor.compact_result(&mut msg, tool.unwrap_or("unknown"), shared.dry_run());
            changed |= stats.changed();
            after_preview = extract_text_preview(&msg);
        }
        _ => {}
    }

    let rewritten = changed.then(|| serialize(&msg));
    let after = rewritten.as_ref().map_or(before, estimate_tokens);
    let prefix = if shared.dry_run() {
        "dry-run: would "
    } else {
        ""
    };
    if redactions > 0 {
        warn!("{prefix}redact {redactions} secret(s) in `{method}` response");
    }
    if !hidden.is_empty() {
        info!(
            "{prefix}hide {} tool(s) from tools/list: {}",
            hidden.len(),
            hidden.join(", ")
        );
    }
    if stats.changed() {
        info!(
            "{prefix}compact `{method}` response: {before} → {after} tokens (spilled {}, minified {})",
            stats.spilled, stats.minified
        );
    }

    let latency_ms = pending
        .as_ref()
        .map(|p| u64::try_from(p.started_at.elapsed().as_millis()).unwrap_or(u64::MAX));
    let schema_count = schema.len();
    let schema_tokens: u64 = schema.iter().map(|(_, t)| *t).sum();
    let hidden_summary = if hidden.is_empty() {
        String::new()
    } else {
        format!("; hidden: {}", hidden.join(", "))
    };

    let mut m = shared.metrics();
    m.responses += u64::from(pending.is_some());
    m.tokens_before += before;
    m.tokens_after += after;
    m.redactions += redactions as u64;
    m.spills += stats.spilled;
    m.minified += stats.minified;
    m.schema.extend(schema);
    m.hidden_tools.extend(hidden);
    if let Some(Pending {
        tool_name: Some(tool),
        started_at,
        ..
    }) = &pending
    {
        m.record_tool(tool, before, after, started_at.elapsed());
    }
    drop(m);

    if method == "tools/list" {
        shared.telemetry.record_event(CallEvent {
            id: 0,
            ts_ms: now_ms(),
            method: method.to_owned(),
            tool: None,
            kind: EventKind::Schema,
            compacted: false,
            blocked: false,
            redacted: redactions > 0,
            schema: true,
            tokens_before: before,
            tokens_after: after,
            latency_ms,
            spills: 0,
            minified: 0,
            redactions: redactions as u64,
            note: Some(format!(
                "{schema_count} tools, {schema_tokens} schema tokens{hidden_summary}"
            )),
            before_preview: None,
            after_preview: None,
        });
    } else if method == "tools/call" || redactions > 0 {
        let kind = if stats.changed() {
            EventKind::Compacted
        } else if redactions > 0 {
            EventKind::Redacted
        } else {
            EventKind::Call
        };
        shared.telemetry.record_event(CallEvent {
            id: 0,
            ts_ms: now_ms(),
            method: method.to_owned(),
            tool: tool_opt,
            kind,
            compacted: stats.changed(),
            blocked: false,
            redacted: redactions > 0,
            schema: false,
            tokens_before: before,
            tokens_after: after,
            latency_ms,
            spills: stats.spilled,
            minified: stats.minified,
            redactions: redactions as u64,
            note: None,
            before_preview,
            after_preview,
        });
    }

    if shared.dry_run() {
        return None;
    }
    rewritten
}

fn extract_text_preview(msg: &Value) -> Option<String> {
    let items = msg.pointer("/result/content")?.as_array()?;
    let mut out = String::new();
    for item in items {
        if item.get("type").and_then(Value::as_str) != Some("text") {
            continue;
        }
        if let Some(text) = item.get("text").and_then(Value::as_str) {
            if !out.is_empty() {
                out.push_str("\n---\n");
            }
            out.push_str(text);
            if out.chars().count() >= MAX_PREVIEW_CHARS {
                break;
            }
        }
    }
    (!out.is_empty()).then(|| truncate_preview(&out, MAX_PREVIEW_CHARS))
}

/// Records per-tool schema tokens and removes tools denied by the firewall.
fn inspect_tools_list(firewall: &Firewall, msg: &mut Value) -> (Vec<(String, u64)>, Vec<String>) {
    let Some(tools) = msg
        .pointer_mut("/result/tools")
        .and_then(Value::as_array_mut)
    else {
        return Default::default();
    };
    let schema = tools
        .iter()
        .filter_map(|t| {
            let name = t.get("name")?.as_str()?;
            Some((name.to_owned(), estimate_tokens(t.to_string())))
        })
        .collect();
    let mut hidden = Vec::new();
    tools.retain(|t| match t.get("name").and_then(Value::as_str) {
        Some(name) if !firewall.tool_allowed(name) => {
            hidden.push(name.to_owned());
            false
        }
        _ => true,
    });
    (schema, hidden)
}

fn serialize(msg: &Value) -> Vec<u8> {
    // Never fall back to the original bytes: they may contain unredacted secrets.
    serde_json::to_vec(msg).unwrap_or_else(|e| {
        error!("failed to serialize rewritten message: {e}");
        error_response(
            msg.get("id"),
            INTERNAL_ERROR,
            "mcpdiet: failed to serialize response",
        )
    })
}

fn blocked_response(id: &Value, tool: &str, reason: &str) -> Vec<u8> {
    error_response(
        Some(id),
        BLOCKED_CODE,
        &format!("mcpdiet firewall blocked tool `{tool}`: {reason}"),
    )
}

fn error_response(id: Option<&Value>, code: i64, message: &str) -> Vec<u8> {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
        .to_string()
        .into_bytes()
}

enum Frame {
    /// A complete line is in the buffer.
    Line,
    /// A line exceeded the limit and was discarded (total bytes).
    Oversized(usize),
    Eof,
}

/// Reads one `\n`-terminated line into `buf`, never buffering more than `max` bytes.
async fn read_frame<R: AsyncBufRead + Unpin>(
    reader: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> io::Result<Frame> {
    buf.clear();
    if buf.capacity() > 1024 * 1024 {
        buf.shrink_to(64 * 1024);
    }
    let mut discarded: Option<usize> = None;
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(match discarded {
                Some(n) => Frame::Oversized(n),
                None if buf.is_empty() => Frame::Eof,
                None => Frame::Line,
            });
        }
        let (take, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        match &mut discarded {
            Some(n) => *n += take,
            None if buf.len() + take > max.saturating_add(1) => {
                discarded = Some(buf.len() + take);
                buf.clear();
            }
            None => buf.extend_from_slice(&chunk[..take]),
        }
        reader.consume(take);
        if done {
            return Ok(discarded.map_or(Frame::Line, Frame::Oversized));
        }
    }
}

fn trim_eol(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compact::CompactConfig;
    use crate::firewall::{FirewallConfig, RedactConfig};

    async fn frames(input: &[u8], max: usize) -> Vec<Result<Vec<u8>, usize>> {
        let mut reader = BufReader::with_capacity(8, input);
        let mut buf = Vec::new();
        let mut out = Vec::new();
        loop {
            match read_frame(&mut reader, &mut buf, max)
                .await
                .expect("in-memory read")
            {
                Frame::Eof => return out,
                Frame::Line => out.push(Ok(trim_eol(&buf).to_vec())),
                Frame::Oversized(n) => out.push(Err(n)),
            }
        }
    }

    #[tokio::test]
    async fn read_frame_splits_lines_and_enforces_limit() {
        let input = b"short\r\nthis line is way too long\nok\nlast-no-newline";
        let got = frames(input, 16).await;
        assert_eq!(
            got,
            vec![
                Ok(b"short".to_vec()),
                Err(26),
                Ok(b"ok".to_vec()),
                Ok(b"last-no-newline".to_vec()),
            ]
        );
    }

    fn shared(deny: &[&str], dry_run: bool) -> Shared {
        let cfg = FirewallConfig {
            deny_tools: deny.iter().map(|s| s.to_string()).collect(),
            ..FirewallConfig::default()
        };
        Shared {
            firewall: Firewall::new(&cfg).expect("firewall"),
            telemetry: Telemetry::new(dry_run),
            pending: Mutex::default(),
        }
    }

    #[test]
    fn blocked_call_gets_error_and_dry_run_forwards() {
        let call =
            br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"delete_all"}}"#;
        let s = shared(&["delete_*"], false);
        let reply = process_client_line(&s, call).expect("blocked");
        let reply: Value = serde_json::from_slice(&reply).expect("json");
        assert_eq!(reply["id"], 7);
        assert_eq!(reply["error"]["code"], BLOCKED_CODE);
        assert!(s.pending().remove("7").is_none());

        let s = shared(&["delete_*"], true);
        assert!(process_client_line(&s, call).is_none());
        assert_eq!(s.metrics().blocked, 1);
        assert!(s.pending().remove("7").is_some());
    }

    #[test]
    fn tools_list_measures_schema_and_hides_denied() {
        let s = shared(&["secret_*"], false);
        let redactor = Redactor::new(&RedactConfig::default()).expect("redactor");
        let mut compactor = Compactor::new(CompactConfig::default());
        process_client_line(&s, br#"{"jsonrpc":"2.0","id":"a","method":"tools/list"}"#);
        let resp = br#"{"jsonrpc":"2.0","id":"a","result":{"tools":[{"name":"echo","inputSchema":{"type":"object"}},{"name":"secret_dump"}]}}"#;
        let out = process_server_line(&s, &redactor, &mut compactor, resp).expect("rewritten");
        let out: Value = serde_json::from_slice(&out).expect("json");
        assert_eq!(out["result"]["tools"].as_array().map(Vec::len), Some(1));
        let m = s.metrics();
        assert_eq!(m.schema.len(), 2);
        assert!(m.hidden_tools.contains("secret_dump"));
    }

    #[test]
    fn unchanged_response_is_forwarded_verbatim() {
        let s = shared(&[], false);
        let redactor = Redactor::new(&RedactConfig::default()).expect("redactor");
        let mut compactor = Compactor::new(CompactConfig::default());
        let resp = br#"{"jsonrpc":"2.0", "id":1, "result":{}}"#;
        assert!(process_server_line(&s, &redactor, &mut compactor, resp).is_none());
    }

    #[test]
    fn pending_map_is_bounded() {
        let mut p = PendingMap::default();
        for i in 0..MAX_PENDING + 10 {
            p.insert(
                i.to_string(),
                Pending {
                    method: "m".into(),
                    tool_name: None,
                    started_at: Instant::now(),
                },
            );
        }
        assert_eq!(p.0.len(), MAX_PENDING);
    }
}
