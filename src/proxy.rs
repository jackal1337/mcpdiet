//! Newline-delimited JSON-RPC pumps between the MCP client (our stdio) and the
//! child MCP server. Order on the server → client path: validate → redact → compact → forward.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tracing::{debug, error, info, warn};

use crate::compact::{CompactStats, Compactor};
use crate::firewall::{Firewall, Redactor};
use crate::metrics::{
    CallEvent, EventKind, MAX_PREVIEW_CHARS, Metrics, Telemetry, estimate_tokens, now_ms,
    truncate_preview,
};

const MAX_PENDING: usize = 4096;
const MAX_EXPIRED: usize = 4096;
const MAX_ID_BYTES: usize = 1024;
const OUT_QUEUE_SLOTS: usize = 256;
const OVERSIZED_HEAD_BYTES: usize = 4096;
const DEFAULT_MAX_LINE_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_MAX_QUEUE_BYTES: usize = 64 * 1024 * 1024;
pub const MIN_QUEUE_BYTES: usize = 4096;
const DEFAULT_PENDING_TTL_SECS: u64 = 300;
const DEFAULT_SHUTDOWN_GRACE_SECS: u64 = 5;

/// Standard JSON-RPC 2.0 and implementation-defined server error codes.
const PARSE_ERROR: i64 = -32700;
const INVALID_REQUEST: i64 = -32600;
const INTERNAL_ERROR: i64 = -32603;
const BLOCKED_CODE: i64 = -32001;
const OVERSIZED_CODE: i64 = -32002;
const OVERLOADED_CODE: i64 = -32003;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProxyConfig {
    /// Lines longer than this are rejected (OOM guard).
    pub max_line_bytes: usize,
    /// Byte budget shared across all messages queued for the stdout writer.
    pub max_queue_bytes: usize,
    /// Seconds before an unanswered pending request id expires.
    pub pending_ttl_secs: u64,
    /// Grace period in seconds when shutting down after one side closes.
    pub shutdown_grace_secs: u64,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            max_line_bytes: DEFAULT_MAX_LINE_BYTES,
            max_queue_bytes: DEFAULT_MAX_QUEUE_BYTES,
            pending_ttl_secs: DEFAULT_PENDING_TTL_SECS,
            shutdown_grace_secs: DEFAULT_SHUTDOWN_GRACE_SECS,
        }
    }
}

impl ProxyConfig {
    pub fn validate(&self) -> Result<()> {
        if self.max_queue_bytes < MIN_QUEUE_BYTES {
            anyhow::bail!(
                "invalid proxy.max_queue_bytes ({}): must be at least {MIN_QUEUE_BYTES} bytes",
                self.max_queue_bytes
            );
        }
        Ok(())
    }
}

pub struct Proxy {
    pub firewall: Firewall,
    pub redactor: Redactor,
    pub compactor: Compactor,
    pub telemetry: Telemetry,
    pub config: ProxyConfig,
}

struct Pending {
    id: Value,
    method: String,
    tool_name: Option<String>,
    is_continuation: bool,
    started_at: Instant,
}

/// Compact metadata kept after TTL expiry so late responses still undergo
/// `tools/list` filtering and `tools/call` compaction.
struct ExpiredMeta {
    id: Value,
    method: String,
    tool_name: Option<String>,
    is_continuation: bool,
}

struct ResponseContext {
    id: Value,
    method: String,
    tool_name: Option<String>,
    is_continuation: bool,
    started_at: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PendingError {
    Duplicate,
    Full,
}

/// Bounded `id -> request` map with TTL expiration, duplicate-ID rejection,
/// and bounded expired metadata retention for late response handling.
struct PendingMap {
    entries: HashMap<String, Pending>,
    expired: HashMap<String, ExpiredMeta>,
    expired_order: VecDeque<String>,
    ttl: Duration,
}

impl PendingMap {
    fn new(ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            expired: HashMap::new(),
            expired_order: VecDeque::new(),
            ttl,
        }
    }

    fn record_expired(&mut self, key: String, pending: Pending) {
        if self.expired.contains_key(&key) {
            self.expired.remove(&key);
        }
        while self.expired.len() >= MAX_EXPIRED {
            let Some(oldest) = self.expired_order.pop_front() else {
                break;
            };
            self.expired.remove(&oldest);
        }
        self.expired.insert(
            key.clone(),
            ExpiredMeta {
                id: pending.id,
                method: pending.method,
                tool_name: pending.tool_name,
                is_continuation: pending.is_continuation,
            },
        );
        self.expired_order.push_back(key);
    }

    fn prune_expired(&mut self, now: Instant) -> usize {
        let stale_keys: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, p)| now.saturating_duration_since(p.started_at) >= self.ttl)
            .map(|(k, _)| k.clone())
            .collect();
        let count = stale_keys.len();
        for key in stale_keys {
            if let Some(pending) = self.entries.remove(&key) {
                self.record_expired(key, pending);
            }
        }
        count
    }

    fn insert(&mut self, key: String, pending: Pending) -> std::result::Result<(), PendingError> {
        let expired = self.prune_expired(pending.started_at);
        if expired > 0 {
            warn!("expired {expired} stale pending request(s)");
        }
        if self.entries.contains_key(&key) {
            return Err(PendingError::Duplicate);
        }
        if self.entries.len() >= MAX_PENDING {
            return Err(PendingError::Full);
        }
        self.expired.remove(&key);
        self.entries.insert(key, pending);
        Ok(())
    }

    #[cfg(test)]
    fn remove(&mut self, key: &str) -> Option<Pending> {
        let expired = self.prune_expired(Instant::now());
        if expired > 0 {
            warn!("expired {expired} stale pending request(s)");
        }
        self.entries.remove(key)
    }

    fn take_response_context(&mut self, key: &str) -> Option<ResponseContext> {
        let expired = self.prune_expired(Instant::now());
        if expired > 0 {
            warn!("expired {expired} stale pending request(s)");
        }
        if let Some(p) = self.entries.remove(key) {
            return Some(ResponseContext {
                id: p.id,
                method: p.method,
                tool_name: p.tool_name,
                is_continuation: p.is_continuation,
                started_at: Some(p.started_at),
            });
        }
        if let Some(m) = self.expired.remove(key) {
            warn!(
                "received late `{}` response for expired request id {key}; applying policy",
                m.method
            );
            return Some(ResponseContext {
                id: m.id,
                method: m.method,
                tool_name: m.tool_name,
                is_continuation: m.is_continuation,
                started_at: None,
            });
        }
        None
    }

    fn drain_all(&mut self) -> Vec<Pending> {
        self.entries.drain().map(|(_, p)| p).collect()
    }
}

struct Shared {
    firewall: Firewall,
    redactor: Redactor,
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

    fn record_event(&self, mut ev: CallEvent) {
        if let Some((redacted, _)) = self.redactor.redact_str(&ev.method) {
            ev.method = redacted;
        }
        if let Some(tool) = ev.tool.as_deref() {
            if let Some((redacted, _)) = self.redactor.redact_str(tool) {
                ev.tool = Some(redacted);
            }
        }
        if let Some(note) = ev.note.as_deref() {
            if let Some((redacted, _)) = self.redactor.redact_str(note) {
                ev.note = Some(redacted);
            }
        }
        self.telemetry.record_event(ev);
    }
}

struct QueuedMsg {
    data: Vec<u8>,
    _permit: OwnedSemaphorePermit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutQueueError {
    Oversized,
    Closed,
}

/// Byte-bounded stdout queue: caps in-flight bytes via a shared semaphore.
#[derive(Clone)]
struct OutQueue {
    tx: mpsc::Sender<QueuedMsg>,
    budget: Arc<Semaphore>,
    max_bytes: usize,
}

impl OutQueue {
    fn new(max_bytes: usize) -> (Self, mpsc::Receiver<QueuedMsg>) {
        let cap = max_bytes.clamp(1, u32::MAX as usize);
        let (tx, rx) = mpsc::channel(OUT_QUEUE_SLOTS);
        let queue = Self {
            tx,
            budget: Arc::new(Semaphore::new(cap)),
            max_bytes: cap,
        };
        (queue, rx)
    }

    async fn send(&self, data: Vec<u8>) -> std::result::Result<(), OutQueueError> {
        let needed = data.len().saturating_add(1);
        if needed > self.max_bytes {
            return Err(OutQueueError::Oversized);
        }
        let cost = u32::try_from(needed).map_err(|_| OutQueueError::Oversized)?;
        let permit = self
            .budget
            .clone()
            .acquire_many_owned(cost)
            .await
            .map_err(|_| OutQueueError::Closed)?;
        self.tx
            .send(QueuedMsg {
                data,
                _permit: permit,
            })
            .await
            .map_err(|_| OutQueueError::Closed)
    }
}

impl Proxy {
    /// Runs both proxy directions with coordinated graceful shutdown; returns session metrics.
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
            compactor,
            telemetry,
            config,
        } = self;
        let max_line_bytes = config.max_line_bytes.max(1);
        let pending_ttl = Duration::from_secs(config.pending_ttl_secs.max(1));
        let shutdown_grace = Duration::from_secs(config.shutdown_grace_secs.max(1));

        let shared = Arc::new(Shared {
            firewall,
            redactor,
            telemetry,
            pending: Mutex::new(PendingMap::new(pending_ttl)),
        });
        let (out, rx) = OutQueue::new(config.max_queue_bytes);
        let writer = tokio::spawn(write_loop(client_out, rx));

        let mut upstream_task = tokio::spawn(upstream(
            Arc::clone(&shared),
            client_in,
            server_in,
            out.clone(),
            max_line_bytes,
        ));
        let mut downstream_task = tokio::spawn(downstream(
            Arc::clone(&shared),
            compactor,
            server_out,
            out,
            max_line_bytes,
        ));

        let prune_every = (pending_ttl / 2).clamp(Duration::from_secs(1), Duration::from_secs(30));
        let mut prune_tick = tokio::time::interval(prune_every);
        prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            tokio::select! {
                _ = prune_tick.tick() => {
                    let expired = shared.pending().prune_expired(Instant::now());
                    if expired > 0 {
                        warn!("expired {expired} stale pending request(s)");
                    }
                }
                res = &mut downstream_task => {
                    log_task_result("server → client", res);
                    // Server stdout closed or terminated: stop reading client stdin.
                    upstream_task.abort();
                    let _ = tokio::time::timeout(Duration::from_millis(200), upstream_task).await;
                    break;
                }
                res = &mut upstream_task => {
                    log_task_result("client → server", res);
                    // Client closed stdin and server stdin was shut down; let server drain briefly.
                    match tokio::time::timeout(shutdown_grace, &mut downstream_task).await {
                        Ok(down_res) => log_task_result("server → client", down_res),
                        Err(_) => {
                            warn!(
                                "server did not close stdout within {}s grace period; shutting down",
                                shutdown_grace.as_secs()
                            );
                            downstream_task.abort();
                            let _ = tokio::time::timeout(Duration::from_millis(200), downstream_task).await;
                        }
                    }
                    break;
                }
            }
        }

        match tokio::time::timeout(shutdown_grace, writer).await {
            Ok(Ok(Err(e))) => warn!("writing to client: {e}"),
            Ok(Err(e)) => warn!("stdout writer task: {e}"),
            Ok(Ok(Ok(()))) => {}
            Err(_) => warn!(
                "stdout writer did not flush within {}s grace period",
                shutdown_grace.as_secs()
            ),
        }

        shared.telemetry.take_metrics()
    }
}

fn log_task_result(direction: &str, res: std::result::Result<Result<()>, tokio::task::JoinError>) {
    match res {
        Ok(Ok(())) => {}
        Ok(Err(e)) => error!("{direction}: {e:#}"),
        Err(e) if e.is_cancelled() => {}
        Err(e) => warn!("{direction} task failed: {e}"),
    }
}

/// Single stdout writer so messages from both pumps never interleave.
async fn write_loop<W: AsyncWrite + Unpin>(
    mut out: W,
    mut rx: mpsc::Receiver<QueuedMsg>,
) -> io::Result<()> {
    while let Some(mut msg) = rx.recv().await {
        msg.data.push(b'\n');
        out.write_all(&msg.data).await?;
        out.flush().await?;
    }
    Ok(())
}

enum ClientAction {
    Forward,
    Reply(Vec<u8>),
}

async fn upstream<I, W>(
    shared: Arc<Shared>,
    client_in: I,
    mut server_in: W,
    out: OutQueue,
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
            Frame::Oversized { bytes, head } => {
                warn!(
                    "rejected {bytes}-byte client line: exceeds max_line_bytes ({max_line_bytes})"
                );
                shared.metrics().oversized += 1;
                let id = extract_id_from_prefix(&head);
                let reply = error_response(
                    id.as_ref(),
                    OVERSIZED_CODE,
                    "mcpdiet: client request exceeded max_line_bytes",
                );
                match out.send(reply).await {
                    Ok(()) => {}
                    Err(OutQueueError::Oversized) => {
                        error!(
                            "client oversized-error reply exceeded max_queue_bytes; closing session"
                        );
                        let fallback = error_response(
                            None,
                            OVERSIZED_CODE,
                            "mcpdiet: response exceeded max_queue_bytes; closing session",
                        );
                        let _ = out.send(fallback).await;
                        server_in.shutdown().await.ok();
                        return Ok(());
                    }
                    Err(OutQueueError::Closed) => return Ok(()),
                }
                continue;
            }
            Frame::Line => {}
        }
        let line = trim_eol(&buf);
        if line.is_empty() {
            continue;
        }
        match process_client_line(&shared, line) {
            ClientAction::Forward => {}
            ClientAction::Reply(reply) => {
                match out.send(reply).await {
                    Ok(()) => {}
                    Err(OutQueueError::Oversized) => {
                        error!("client reply exceeded max_queue_bytes; closing session");
                        let fallback = error_response(
                            None,
                            OVERSIZED_CODE,
                            "mcpdiet: response exceeded max_queue_bytes; closing session",
                        );
                        let _ = out.send(fallback).await;
                        server_in.shutdown().await.ok();
                        return Ok(());
                    }
                    Err(OutQueueError::Closed) => return Ok(()),
                }
                continue;
            }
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

/// Validates JSON-RPC 2.0 envelope and applies firewall policy fail-closed.
fn process_client_line(shared: &Shared, line: &[u8]) -> ClientAction {
    let Ok(msg) = serde_json::from_slice::<Value>(line) else {
        warn!(
            "rejected non-JSON client line ({} bytes) fail-closed",
            line.len()
        );
        return ClientAction::Reply(error_response(
            None,
            PARSE_ERROR,
            "mcpdiet: invalid JSON request",
        ));
    };

    let Some(obj) = msg.as_object() else {
        warn!("rejected non-object JSON-RPC client message");
        return ClientAction::Reply(error_response(
            None,
            INVALID_REQUEST,
            "mcpdiet: JSON-RPC message must be an object",
        ));
    };

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        warn!("rejected client message without jsonrpc 2.0");
        let resp_id = obj.get("id").filter(|v| is_valid_response_id(v));
        return ClientAction::Reply(error_response(
            resp_id,
            INVALID_REQUEST,
            "mcpdiet: expected jsonrpc 2.0",
        ));
    }

    shared.metrics().tokens_upstream += estimate_tokens(line);

    let Some(method_val) = obj.get("method") else {
        // Client response to a server-initiated request.
        if is_valid_jsonrpc_response(obj) {
            return ClientAction::Forward;
        }
        warn!("rejected malformed client JSON-RPC response");
        return ClientAction::Reply(error_response(
            None,
            INVALID_REQUEST,
            "mcpdiet: invalid JSON-RPC message",
        ));
    };

    let Some(method) = method_val.as_str().filter(|m| !m.is_empty()) else {
        warn!("rejected client message with invalid method");
        let resp_id = obj.get("id").filter(|v| is_valid_response_id(v));
        return ClientAction::Reply(error_response(
            resp_id,
            INVALID_REQUEST,
            "mcpdiet: method must be a non-empty string",
        ));
    };

    if obj.contains_key("result") || obj.contains_key("error") {
        warn!("rejected client request containing result or error field");
        let resp_id = obj.get("id").filter(|v| is_valid_response_id(v));
        return ClientAction::Reply(error_response(
            resp_id,
            INVALID_REQUEST,
            "mcpdiet: request must not contain result or error",
        ));
    }

    if obj.get("params").is_some_and(|p| !is_valid_params(p)) {
        warn!("rejected client request with non-structured params");
        let resp_id = obj.get("id").filter(|v| is_valid_response_id(v));
        return ClientAction::Reply(error_response(
            resp_id,
            INVALID_REQUEST,
            "mcpdiet: params must be an object or array",
        ));
    }

    let Some(id) = obj.get("id") else {
        // Notification (no `id`). `tools/call` must never bypass firewall as a notification.
        if method == "tools/call" {
            warn!("rejected tools/call notification without request id");
            return ClientAction::Reply(error_response(
                None,
                INVALID_REQUEST,
                "mcpdiet: tools/call requires a valid request id",
            ));
        }
        return ClientAction::Forward;
    };

    if !is_valid_request_id(id) {
        warn!("rejected client request with invalid id type");
        return ClientAction::Reply(error_response(
            None,
            INVALID_REQUEST,
            "mcpdiet: request id must be a string or number",
        ));
    }

    let id_key = id.to_string();
    if id_key.len() > MAX_ID_BYTES {
        warn!(
            "rejected client request with oversized id ({} bytes)",
            id_key.len()
        );
        return ClientAction::Reply(error_response(
            None,
            INVALID_REQUEST,
            "mcpdiet: request id exceeds max length",
        ));
    }

    shared.metrics().requests += 1;

    let is_continuation = method == "tools/list"
        && msg
            .pointer("/params/cursor")
            .and_then(Value::as_str)
            .is_some_and(|c| !c.is_empty());

    let tool_name = if method == "tools/call" {
        let Some(name) = msg
            .pointer("/params/name")
            .and_then(Value::as_str)
            .filter(|n| !n.is_empty())
        else {
            warn!("rejected malformed tools/call without string params.name");
            return ClientAction::Reply(error_response(
                Some(id),
                INVALID_REQUEST,
                "mcpdiet: tools/call requires string params.name",
            ));
        };
        Some(name)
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
                shared.record_event(CallEvent {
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
                return ClientAction::Reply(reply);
            }
            info!("dry-run: would block tools/call `{name}`: {reason}");
            shared.record_event(CallEvent {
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

    let pending = Pending {
        id: id.clone(),
        method: method.to_owned(),
        tool_name: tool_name.map(str::to_owned),
        is_continuation,
        started_at: Instant::now(),
    };
    match shared.pending().insert(id_key, pending) {
        Ok(()) => ClientAction::Forward,
        Err(PendingError::Duplicate) => {
            warn!("rejected duplicate pending request id {id}");
            ClientAction::Reply(error_response(
                Some(id),
                INVALID_REQUEST,
                "mcpdiet: duplicate pending request id",
            ))
        }
        Err(PendingError::Full) => {
            warn!("rejected request id {id}: pending map full ({MAX_PENDING})");
            ClientAction::Reply(error_response(
                Some(id),
                OVERLOADED_CODE,
                "mcpdiet: too many pending requests",
            ))
        }
    }
}

enum ServerAction {
    ForwardOriginal { id: Option<Value> },
    ForwardRewritten { bytes: Vec<u8>, id: Option<Value> },
    Drop,
}

async fn downstream<R: AsyncRead + Unpin>(
    shared: Arc<Shared>,
    mut compactor: Compactor,
    server_out: R,
    out: OutQueue,
    max_line_bytes: usize,
) -> Result<()> {
    let mut reader = BufReader::new(server_out);
    let mut buf = Vec::new();
    loop {
        match read_frame(&mut reader, &mut buf, max_line_bytes).await? {
            Frame::Eof => return Ok(()),
            Frame::Oversized { bytes, head } => {
                warn!(
                    "server line ({bytes} bytes) exceeds max_line_bytes ({max_line_bytes}); not forwarding"
                );
                shared.metrics().oversized += 1;
                if let Some(id) = extract_id_from_prefix(&head) {
                    if shared
                        .pending()
                        .take_response_context(&id.to_string())
                        .is_some()
                    {
                        let err = error_response(
                            Some(&id),
                            OVERSIZED_CODE,
                            "mcpdiet: server response exceeded max_line_bytes",
                        );
                        if out.send(err).await.is_err() {
                            return Ok(());
                        }
                        continue;
                    }
                }
                // Could not attribute oversized line to a single pending request:
                // fail all pending requests cleanly and end session so client never hangs.
                let pending = shared.pending().drain_all();
                send_error_drain(
                    &out,
                    pending.into_iter().map(|p| p.id),
                    "mcpdiet: server response exceeded max_line_bytes; closing session",
                )
                .await;
                return Ok(());
            }
            Frame::Line => {}
        }
        let line = trim_eol(&buf);
        if line.is_empty() {
            continue;
        }
        let (msg, response_id) = match process_server_line(&shared, &mut compactor, line) {
            ServerAction::ForwardOriginal { id } => (line.to_vec(), id),
            ServerAction::ForwardRewritten { bytes, id } => (bytes, id),
            ServerAction::Drop => continue,
        };
        match out.send(msg).await {
            Ok(()) => {}
            Err(OutQueueError::Closed) => return Ok(()), // client stdout gone
            Err(OutQueueError::Oversized) => {
                error!(
                    "server message exceeded max_queue_bytes ({}); failing pending requests",
                    out.max_bytes
                );
                shared.metrics().oversized += 1;
                let remaining = shared.pending().drain_all();
                let ids = response_id
                    .into_iter()
                    .chain(remaining.into_iter().map(|p| p.id));
                send_error_drain(
                    &out,
                    ids,
                    "mcpdiet: server response exceeded max_queue_bytes; closing session",
                )
                .await;
                return Ok(());
            }
        }
    }
}

/// Validates JSON-RPC 2.0 from server, runs redaction (preserving protocol fields),
/// then compacts/spills. Never forwards non-JSON or invalid JSON-RPC to stdout.
fn process_server_line(shared: &Shared, compactor: &mut Compactor, line: &[u8]) -> ServerAction {
    let Ok(mut msg) = serde_json::from_slice::<Value>(line) else {
        warn!(
            "dropped non-JSON server stdout line ({} bytes); redirected diagnostic to stderr",
            line.len()
        );
        return ServerAction::Drop;
    };

    if !is_valid_server_jsonrpc(&msg) {
        warn!(
            "dropped invalid JSON-RPC 2.0 server stdout message ({} bytes)",
            line.len()
        );
        return ServerAction::Drop;
    }

    let before = estimate_tokens(line);
    let ctx = match (msg.get("method"), msg.get("id")) {
        (None, Some(id)) => shared.pending().take_response_context(&id.to_string()),
        _ => None,
    };
    let response_id = ctx
        .as_ref()
        .map(|c| c.id.clone())
        .or_else(|| msg.get("id").filter(|v| is_valid_request_id(v)).cloned());
    let looks_like_tools_list = msg
        .pointer("/result/tools")
        .and_then(Value::as_array)
        .is_some();
    let method = match ctx.as_ref() {
        Some(c) => c.method.as_str(),
        None if looks_like_tools_list => "tools/list",
        None => "-",
    };
    let is_continuation = ctx.as_ref().is_some_and(|c| c.is_continuation);

    let redactions = shared
        .redactor
        .redact_jsonrpc_message_for_method(&mut msg, method);
    let mut changed = redactions > 0;
    let mut schema = Vec::new();
    let mut hidden = Vec::new();
    let mut stats = CompactStats::default();
    let mut before_preview = None;
    let mut after_preview = None;
    let tool_opt = ctx.as_ref().and_then(|c| c.tool_name.clone());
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

    let elapsed = ctx.as_ref().and_then(|c| c.started_at.map(|t| t.elapsed()));
    let latency_ms = elapsed.map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let schema_count = schema.len();
    let schema_tokens: u64 = schema.iter().map(|(_, t)| *t).sum();
    let hidden_summary = if hidden.is_empty() {
        String::new()
    } else {
        format!("; hidden: {}", hidden.join(", "))
    };

    let mut m = shared.metrics();
    m.responses += u64::from(ctx.as_ref().is_some_and(|c| c.started_at.is_some()));
    m.tokens_before += before;
    m.tokens_after += after;
    m.redactions += redactions as u64;
    m.spills += stats.spilled;
    m.minified += stats.minified;
    if method == "tools/list" {
        m.record_schema_entries(schema, !is_continuation);
        m.record_hidden_tools(hidden);
    }
    if let (Some(tool), Some(dur)) = (tool_opt.as_deref(), elapsed) {
        m.record_tool(tool, before, after, dur);
    }
    drop(m);

    if method == "tools/list" {
        shared.record_event(CallEvent {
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
        shared.record_event(CallEvent {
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
        return ServerAction::ForwardOriginal { id: response_id };
    }
    match rewritten {
        Some(bytes) => ServerAction::ForwardRewritten {
            bytes,
            id: response_id,
        },
        None => ServerAction::ForwardOriginal { id: response_id },
    }
}

fn is_valid_request_id(id: &Value) -> bool {
    matches!(id, Value::String(_) | Value::Number(_))
}

fn is_valid_response_id(id: &Value) -> bool {
    matches!(id, Value::String(_) | Value::Number(_) | Value::Null)
}

fn is_valid_params(v: &Value) -> bool {
    matches!(v, Value::Object(_) | Value::Array(_))
}

fn is_valid_error_object(v: &Value) -> bool {
    let Some(err) = v.as_object() else {
        return false;
    };
    let code_ok = err
        .get("code")
        .and_then(Value::as_number)
        .is_some_and(|n| n.is_i64() || n.is_u64());
    let message_ok = err.get("message").is_some_and(Value::is_string);
    code_ok && message_ok
}

fn is_valid_jsonrpc_response(obj: &serde_json::Map<String, Value>) -> bool {
    let has_result = obj.contains_key("result");
    let has_error = obj.contains_key("error");
    if has_result && !has_error {
        obj.get("id").is_some_and(is_valid_request_id)
    } else if has_error && !has_result {
        obj.get("id").is_some_and(is_valid_response_id)
            && obj.get("error").is_some_and(is_valid_error_object)
    } else {
        false
    }
}

fn is_valid_server_jsonrpc(msg: &Value) -> bool {
    let Some(obj) = msg.as_object() else {
        return false;
    };
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return false;
    }
    if let Some(method) = obj.get("method") {
        let method_ok = method.as_str().is_some_and(|m| !m.is_empty());
        let id_ok = obj.get("id").is_none_or(is_valid_request_id);
        let no_body = !obj.contains_key("result") && !obj.contains_key("error");
        let params_ok = obj.get("params").is_none_or(is_valid_params);
        return method_ok && id_ok && no_body && params_ok;
    }
    is_valid_jsonrpc_response(obj)
}

/// Sends `-32002` error responses for every id in `ids`.
/// If one error response exceeds `max_queue_bytes`, logs it and continues draining the rest.
async fn send_error_drain(out: &OutQueue, ids: impl IntoIterator<Item = Value>, message: &str) {
    for id in ids {
        let err = error_response(Some(&id), OVERSIZED_CODE, message);
        match out.send(err).await {
            Ok(()) => {}
            Err(OutQueueError::Oversized) => {
                error!("error response for request id {id} exceeded max_queue_bytes; skipping");
            }
            Err(OutQueueError::Closed) => {
                error!("client stdout closed while draining pending error responses");
                break;
            }
        }
    }
}

/// Extracts a single unambiguous top-level `"id"` from the leading prefix of an oversized
/// JSON-RPC object. Tracks brace/bracket depth and skips quoted strings (including escapes) so
/// nested `"id"` keys or `"\"id\":"` substrings inside values are never misattributed.
/// Returns `None` if a second top-level `"id"` (or a truncated key that could spell `"id"`)
/// appears in the prefix.
fn extract_id_from_prefix(head: &[u8]) -> Option<Value> {
    let text = match std::str::from_utf8(head) {
        Ok(s) => s,
        Err(e) => std::str::from_utf8(&head[..e.valid_up_to()]).ok()?,
    };
    let bytes = text.as_bytes();
    let mut pos = skip_ascii_ws(bytes, 0);
    if bytes.get(pos).copied() != Some(b'{') {
        return None;
    }
    pos += 1;
    let mut depth: usize = 1;
    let mut expect_key = true;
    let mut found_id: Option<Value> = None;

    while pos < bytes.len() {
        pos = skip_ascii_ws(bytes, pos);
        if pos >= bytes.len() {
            return found_id;
        }
        let b = bytes[pos];
        if depth == 1 && expect_key {
            if b == b'}' {
                return found_id;
            }
            if b != b'"' {
                return None;
            }
            let Some(end) = scan_json_string(bytes, pos) else {
                // Truncated top-level key: fail closed if it could still spell `"id"` (incl. escapes).
                let frag = &text[pos..];
                return if "\"id\"".starts_with(frag) || frag.contains('\\') {
                    None
                } else {
                    found_id
                };
            };
            let key: String = serde_json::from_str(&text[pos..end]).ok()?;
            // Reject duplicate top-level `"id"` BEFORE checking for `:`.
            if key == "id" && found_id.is_some() {
                return None;
            }
            pos = skip_ascii_ws(bytes, end);
            if pos >= bytes.len() {
                return if key == "id" { None } else { found_id };
            }
            if bytes[pos] != b':' {
                return None;
            }
            pos = skip_ascii_ws(bytes, pos + 1);
            if pos >= bytes.len() {
                return if key == "id" { None } else { found_id };
            }
            if key == "id" {
                let mut de = serde_json::Deserializer::from_str(&text[pos..]).into_iter::<Value>();
                let val = de.next()?.ok()?;
                if !is_valid_request_id(&val) {
                    return None;
                }
                let next_pos = pos + de.byte_offset();
                // Numeric IDs at EOF could be truncated (e.g. `123` from `12345`):
                // require a real JSON delimiter after a number.
                if val.is_number()
                    && !matches!(
                        bytes.get(next_pos).copied(),
                        Some(b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n')
                    )
                {
                    return None;
                }
                found_id = Some(val);
                pos = next_pos;
                expect_key = false;
                continue;
            }
            expect_key = false;
            continue;
        }

        match b {
            b'"' => {
                let Some(end) = scan_json_string(bytes, pos) else {
                    return found_id;
                };
                pos = end;
            }
            b'{' | b'[' => {
                depth = depth.checked_add(1)?;
                pos += 1;
            }
            b'}' | b']' => {
                depth = depth.checked_sub(1)?;
                pos += 1;
                if depth == 0 {
                    return found_id;
                }
            }
            b',' if depth == 1 => {
                expect_key = true;
                pos += 1;
            }
            _ => {
                pos += 1;
            }
        }
    }
    found_id
}

fn skip_ascii_ws(bytes: &[u8], mut pos: usize) -> usize {
    while pos < bytes.len() && bytes[pos].is_ascii_whitespace() {
        pos += 1;
    }
    pos
}

/// Scans a JSON string starting at `start` (`bytes[start] == b'"'`).
/// Returns the byte offset immediately after the closing quote, or `None` if truncated.
fn scan_json_string(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start).copied() != Some(b'"') {
        return None;
    }
    let mut pos = start + 1;
    let mut escaped = false;
    while pos < bytes.len() {
        let b = bytes[pos];
        if escaped {
            escaped = false;
        } else if b == b'\\' {
            escaped = true;
        } else if b == b'"' {
            return Some(pos + 1);
        }
        pos += 1;
    }
    None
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
    /// A line exceeded the limit and was discarded (total bytes + small leading prefix).
    Oversized {
        bytes: usize,
        head: Vec<u8>,
    },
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
    let mut discarded: Option<(usize, Vec<u8>)> = None;
    loop {
        let chunk = reader.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(match discarded {
                Some((bytes, head)) => Frame::Oversized { bytes, head },
                None if buf.is_empty() => Frame::Eof,
                None => Frame::Line,
            });
        }
        let (take, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        match &mut discarded {
            Some((bytes, head)) => {
                *bytes += take;
                if head.len() < OVERSIZED_HEAD_BYTES {
                    let keep = (OVERSIZED_HEAD_BYTES - head.len()).min(take);
                    head.extend_from_slice(&chunk[..keep]);
                }
            }
            None if buf.len() + take > max.saturating_add(1) => {
                let mut head = Vec::with_capacity(OVERSIZED_HEAD_BYTES.min(buf.len() + take));
                let from_buf = buf.len().min(OVERSIZED_HEAD_BYTES);
                head.extend_from_slice(&buf[..from_buf]);
                if head.len() < OVERSIZED_HEAD_BYTES {
                    let from_chunk = (OVERSIZED_HEAD_BYTES - head.len()).min(take);
                    head.extend_from_slice(&chunk[..from_chunk]);
                }
                discarded = Some((buf.len() + take, head));
                buf.clear();
            }
            None => buf.extend_from_slice(&chunk[..take]),
        }
        reader.consume(take);
        if done {
            return Ok(match discarded {
                Some((bytes, head)) => Frame::Oversized { bytes, head },
                None => Frame::Line,
            });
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
                Frame::Oversized { bytes, .. } => out.push(Err(bytes)),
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
            redactor: Redactor::new(&RedactConfig::default()).expect("redactor"),
            telemetry: Telemetry::new(dry_run),
            pending: Mutex::new(PendingMap::new(Duration::from_secs(60))),
        }
    }

    #[test]
    fn blocked_call_gets_error_and_dry_run_forwards() {
        let call =
            br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"delete_all"}}"#;
        let s = shared(&["delete_*"], false);
        let ClientAction::Reply(reply) = process_client_line(&s, call) else {
            panic!("expected blocked reply");
        };
        let reply: Value = serde_json::from_slice(&reply).expect("json");
        assert_eq!(reply["id"], 7);
        assert_eq!(reply["error"]["code"], BLOCKED_CODE);
        assert!(s.pending().remove("7").is_none());

        let s = shared(&["delete_*"], true);
        assert!(matches!(
            process_client_line(&s, call),
            ClientAction::Forward
        ));
        assert_eq!(s.metrics().blocked, 1);
        assert!(s.pending().remove("7").is_some());
    }

    #[test]
    fn non_json_and_invalid_client_requests_fail_closed() {
        let s = shared(&[], false);
        let ClientAction::Reply(reply) = process_client_line(&s, b"not json at all") else {
            panic!("expected parse error reply");
        };
        let reply: Value = serde_json::from_slice(&reply).expect("json");
        assert_eq!(reply["error"]["code"], PARSE_ERROR);

        let ClientAction::Reply(reply) =
            process_client_line(&s, br#"{"id":1,"method":"tools/list"}"#)
        else {
            panic!("expected invalid request reply");
        };
        let reply: Value = serde_json::from_slice(&reply).expect("json");
        assert_eq!(reply["error"]["code"], INVALID_REQUEST);

        // Object/bool/null id on a request must be rejected.
        let ClientAction::Reply(reply) =
            process_client_line(&s, br#"{"jsonrpc":"2.0","id":{},"method":"tools/list"}"#)
        else {
            panic!("expected invalid id reply");
        };
        let reply: Value = serde_json::from_slice(&reply).expect("json");
        assert_eq!(reply["error"]["code"], INVALID_REQUEST);
    }

    #[test]
    fn duplicate_pending_id_is_rejected() {
        let s = shared(&[], false);
        let req = br#"{"jsonrpc":"2.0","id":42,"method":"tools/list"}"#;
        assert!(matches!(
            process_client_line(&s, req),
            ClientAction::Forward
        ));
        let ClientAction::Reply(reply) = process_client_line(&s, req) else {
            panic!("expected duplicate id error");
        };
        let reply: Value = serde_json::from_slice(&reply).expect("json");
        assert_eq!(reply["id"], 42);
        assert_eq!(reply["error"]["code"], INVALID_REQUEST);
        assert!(
            reply["error"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("duplicate")),
            "{reply}"
        );
    }

    #[test]
    fn non_json_server_stdout_is_dropped() {
        let s = shared(&[], false);
        let mut compactor = Compactor::new(CompactConfig::default(), false);
        assert!(matches!(
            process_server_line(&s, &mut compactor, b"console.log('oops')"),
            ServerAction::Drop
        ));
        assert!(matches!(
            process_server_line(&s, &mut compactor, br#"{"not":"jsonrpc"}"#),
            ServerAction::Drop
        ));
    }

    #[test]
    fn tools_list_measures_schema_and_hides_denied() {
        let s = shared(&["secret_*"], false);
        let mut compactor = Compactor::new(CompactConfig::default(), false);
        assert!(matches!(
            process_client_line(&s, br#"{"jsonrpc":"2.0","id":"a","method":"tools/list"}"#),
            ClientAction::Forward
        ));
        let resp = br#"{"jsonrpc":"2.0","id":"a","result":{"tools":[{"name":"echo","inputSchema":{"type":"object"}},{"name":"secret_dump"}]}}"#;
        let ServerAction::ForwardRewritten { bytes: out, .. } =
            process_server_line(&s, &mut compactor, resp)
        else {
            panic!("expected rewritten response");
        };
        let out: Value = serde_json::from_slice(&out).expect("json");
        assert_eq!(out["result"]["tools"].as_array().map(Vec::len), Some(1));
        let m = s.metrics();
        assert_eq!(m.schema.len(), 2);
        assert!(m.hidden_tools.contains("secret_dump"));
    }

    #[test]
    fn unchanged_response_is_forwarded_verbatim() {
        let s = shared(&[], false);
        let mut compactor = Compactor::new(CompactConfig::default(), false);
        let resp = br#"{"jsonrpc":"2.0", "id":1, "result":{}}"#;
        assert!(matches!(
            process_server_line(&s, &mut compactor, resp),
            ServerAction::ForwardOriginal { .. }
        ));
    }

    #[test]
    fn pending_map_is_bounded_and_expires_ttl() {
        let mut p = PendingMap::new(Duration::from_secs(10));
        let now = Instant::now();
        for i in 0..MAX_PENDING {
            assert_eq!(
                p.insert(
                    i.to_string(),
                    Pending {
                        id: json!(i),
                        method: "m".into(),
                        tool_name: None,
                        is_continuation: false,
                        started_at: now,
                    },
                ),
                Ok(())
            );
        }
        assert_eq!(
            p.insert(
                "overflow".into(),
                Pending {
                    id: json!("overflow"),
                    method: "m".into(),
                    tool_name: None,
                    is_continuation: false,
                    started_at: now,
                },
            ),
            Err(PendingError::Full)
        );
        // After TTL passes, expired entries are pruned and insertion succeeds.
        assert_eq!(
            p.insert(
                "fresh".into(),
                Pending {
                    id: json!("fresh"),
                    method: "m".into(),
                    tool_name: None,
                    is_continuation: false,
                    started_at: now + Duration::from_secs(11),
                },
            ),
            Ok(())
        );
        assert_eq!(p.entries.len(), 1);
    }

    #[test]
    fn extracts_id_from_oversized_prefix() {
        assert_eq!(
            extract_id_from_prefix(br#"{"jsonrpc":"2.0","id":17,"result":{"content":..."#),
            Some(json!(17))
        );
        assert_eq!(
            extract_id_from_prefix(br#"{"jsonrpc":"2.0", "id" : "req-1" , "result":"#),
            Some(json!("req-1"))
        );
        // Nested "id" must be ignored.
        assert_eq!(
            extract_id_from_prefix(br#"{"jsonrpc":"2.0","result":{"id":99,"blob":"..."#),
            None
        );
        // Escaped quotes containing `"id":99` inside a string value must be skipped.
        assert_eq!(
            extract_id_from_prefix(br#"{"jsonrpc":"2.0","note":"\"id\":99","id":5,"result":"#),
            Some(json!(5))
        );
        // Duplicate top-level "id" is ambiguous and must return None.
        assert_eq!(
            extract_id_from_prefix(br#"{"jsonrpc":"2.0","id":1,"id":2,"result":"..."#),
            None
        );
        // Duplicate/truncated top-level "id" edge cases must return None.
        assert_eq!(extract_id_from_prefix(br#"{"id":1,"id""#), None);
        assert_eq!(extract_id_from_prefix(br#"{"id":1,"i"#), None);
        assert_eq!(extract_id_from_prefix(br#"{"id":1,""#), None);
        assert_eq!(extract_id_from_prefix(br#"{"id":1,"id":2"#), None);
        // Nested "id" alongside a valid unique top-level "id" keeps the top-level id.
        assert_eq!(
            extract_id_from_prefix(br#"{"jsonrpc":"2.0","id":1,"result":{"id":2,"blob":"..."#),
            Some(json!(1))
        );
        // Prefix cut mid-UTF-8 multibyte character (`ž` = [0xC5, 0xBE]) still recovers top-level id.
        let mut split_utf8 = br#"{"jsonrpc":"2.0","id":1,"result":{"text":""#.to_vec();
        split_utf8.push(0xC5);
        assert_eq!(extract_id_from_prefix(&split_utf8), Some(json!(1)));
        // Normal truncated oversized response still yields the unique top-level id.
        assert_eq!(
            extract_id_from_prefix(br#"{"jsonrpc":"2.0","id":1,"result":{"text":"unterminated..."#),
            Some(json!(1))
        );
        assert_eq!(
            extract_id_from_prefix(br#"{"jsonrpc":"2.0","result":{"huge":"..."#),
            None
        );
        // Numeric ID at EOF without delimiter may be truncated (e.g. `123` from `12345`).
        assert_eq!(extract_id_from_prefix(br#"{"id":123"#), None);
        assert_eq!(extract_id_from_prefix(br#"{"id":123,"#), Some(json!(123)));
        assert_eq!(extract_id_from_prefix(br#"{"id":123}"#), Some(json!(123)));
    }

    #[test]
    fn late_tools_list_after_ttl_still_hides_denied_tools() {
        let s = shared(&["delete_*"], false);
        s.pending().ttl = Duration::from_millis(1);
        let old = Instant::now() - Duration::from_secs(5);
        assert_eq!(
            s.pending().insert(
                "77".into(),
                Pending {
                    id: json!(77),
                    method: "tools/list".into(),
                    tool_name: None,
                    is_continuation: false,
                    started_at: old,
                },
            ),
            Ok(())
        );
        // Trigger TTL expiration before response arrives.
        assert_eq!(s.pending().prune_expired(Instant::now()), 1);
        assert!(s.pending().entries.is_empty());

        let mut compactor = Compactor::new(CompactConfig::default(), false);
        let resp = br#"{"jsonrpc":"2.0","id":77,"result":{"tools":[{"name":"echo"},{"name":"delete_all"}]}}"#;
        let ServerAction::ForwardRewritten { bytes: out, .. } =
            process_server_line(&s, &mut compactor, resp)
        else {
            panic!("late tools/list must still filter denied tools");
        };
        let v: Value = serde_json::from_slice(&out).expect("json");
        assert_eq!(v["result"]["tools"].as_array().map(Vec::len), Some(1));
        assert_eq!(v["result"]["tools"][0]["name"], "echo");
        assert!(s.metrics().hidden_tools.contains("delete_all"));
    }

    #[tokio::test]
    async fn upstream_oversized_local_reply_shuts_down_cleanly() {
        use tokio::io::AsyncReadExt;
        let s = Arc::new(shared(&[], false));
        // Tiny queue forces Err(OutQueueError::Oversized) on local blocked reply.
        let (out, mut rx) = OutQueue::new(64);
        let (mut client_tx, client_rx) = tokio::io::duplex(1024);
        let (server_tx, mut server_rx) = tokio::io::duplex(1024);

        let blocked = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#;
        // Use a valid-length id that still makes the local error reply exceed 64 bytes.
        client_tx.write_all(blocked).await.expect("write");
        client_tx.write_all(b"\n").await.expect("nl");
        drop(client_tx);

        // Configure deny so process_client_line produces a local reply > 64 bytes.
        let s_deny = Arc::new(shared(&["echo"], false));
        let _ = s;
        upstream(s_deny, client_rx, server_tx, out, 4096)
            .await
            .expect("upstream exits cleanly");
        assert!(rx.try_recv().is_err(), "oversized local reply must not fit");
        let mut buf = [0u8; 64];
        let n = server_rx.read(&mut buf).await.expect("read server_rx");
        assert_eq!(
            n, 0,
            "server stdin must be shut down on oversized local reply"
        );
    }

    #[test]
    fn call_event_metadata_is_redacted_before_storage() {
        let s = shared(&[], false);
        let secret = concat!("gh", "p_", "0123456789abcdefghijklmnopqrstuvwxyz");
        s.record_event(CallEvent {
            id: 0,
            ts_ms: 1,
            method: "tools/call".into(),
            tool: Some(format!("tool-{secret}")),
            kind: EventKind::Call,
            compacted: false,
            blocked: false,
            redacted: false,
            schema: false,
            tokens_before: 1,
            tokens_after: 1,
            latency_ms: Some(1),
            spills: 0,
            minified: 0,
            redactions: 0,
            note: Some(format!("leak {secret}")),
            before_preview: None,
            after_preview: None,
        });
        let snap = s.telemetry.snapshot();
        let ev = &snap.events[0];
        assert!(ev.tool.as_deref().is_some_and(|t| !t.contains(secret)));
        assert!(ev.note.as_deref().is_some_and(|n| !n.contains(secret)));
    }

    #[test]
    fn proxy_config_rejects_tiny_queue_bytes() {
        let bad = ProxyConfig {
            max_queue_bytes: MIN_QUEUE_BYTES - 1,
            ..ProxyConfig::default()
        };
        assert!(bad.validate().is_err());
        let ok = ProxyConfig {
            max_queue_bytes: MIN_QUEUE_BYTES,
            ..ProxyConfig::default()
        };
        assert!(ok.validate().is_ok());
    }

    #[tokio::test]
    async fn error_drain_continues_when_one_id_exceeds_queue_bytes() {
        let s = Arc::new(shared(&[], false));
        let compactor = Compactor::new(CompactConfig::default(), false);
        let (out, mut rx) = OutQueue::new(256);

        let huge_id = json!("k".repeat(300));
        let now = Instant::now();
        s.pending()
            .insert(
                huge_id.to_string(),
                Pending {
                    id: huge_id.clone(),
                    method: "tools/call".into(),
                    tool_name: None,
                    is_continuation: false,
                    started_at: now,
                },
            )
            .expect("insert huge");
        s.pending()
            .insert(
                "2".into(),
                Pending {
                    id: json!(2),
                    method: "tools/call".into(),
                    tool_name: None,
                    is_continuation: false,
                    started_at: now,
                },
            )
            .expect("insert 2");

        let big_resp = json!({
            "jsonrpc": "2.0",
            "id": huge_id,
            "result": {"text": "x"}
        })
        .to_string()
            + "\n";
        let (mut server_tx, server_rx) = tokio::io::duplex(2048);
        server_tx
            .write_all(big_resp.as_bytes())
            .await
            .expect("write");
        drop(server_tx);

        downstream(Arc::clone(&s), compactor, server_rx, out, 4096)
            .await
            .expect("downstream ok");

        let mut errs = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            let v: Value = serde_json::from_slice(&msg.data).expect("json");
            errs.push((v["id"].clone(), v["error"]["code"].as_i64()));
        }
        assert_eq!(errs, vec![(json!(2), Some(OVERSIZED_CODE))]);
    }

    #[tokio::test]
    async fn out_queue_oversized_fails_current_and_remaining_pending_requests() {
        let s = Arc::new(shared(&[], false));
        let compactor = Compactor::new(CompactConfig::default(), false);
        let (out, mut rx) = OutQueue::new(256);

        let now = Instant::now();
        s.pending()
            .insert(
                "1".into(),
                Pending {
                    id: json!(1),
                    method: "tools/call".into(),
                    tool_name: None,
                    is_continuation: false,
                    started_at: now,
                },
            )
            .expect("insert 1");
        s.pending()
            .insert(
                "2".into(),
                Pending {
                    id: json!(2),
                    method: "tools/call".into(),
                    tool_name: None,
                    is_continuation: false,
                    started_at: now,
                },
            )
            .expect("insert 2");

        let big_resp = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {"text": "x".repeat(400)}
        })
        .to_string()
            + "\n";
        let (mut server_tx, server_rx) = tokio::io::duplex(2048);
        server_tx
            .write_all(big_resp.as_bytes())
            .await
            .expect("write");
        drop(server_tx);

        downstream(Arc::clone(&s), compactor, server_rx, out, 4096)
            .await
            .expect("downstream ok");

        let mut errs = Vec::new();
        while let Ok(msg) = rx.try_recv() {
            let v: Value = serde_json::from_slice(&msg.data).expect("json");
            errs.push((v["id"].clone(), v["error"]["code"].as_i64()));
        }
        errs.sort_by_key(|(id, _)| id.as_i64().unwrap_or(0));
        assert_eq!(
            errs,
            vec![
                (json!(1), Some(OVERSIZED_CODE)),
                (json!(2), Some(OVERSIZED_CODE)),
            ]
        );
    }

    #[tokio::test]
    async fn out_queue_rejects_oversized_message_without_clamping() {
        let (q, _rx) = OutQueue::new(16);
        assert_eq!(q.send(vec![b'a'; 16]).await, Err(OutQueueError::Oversized));
        assert_eq!(q.send(vec![b'a'; 32]).await, Err(OutQueueError::Oversized));
        assert_eq!(q.send(vec![b'a'; 15]).await, Ok(()));
    }

    #[test]
    fn pending_map_remove_prunes_expired_entries() {
        let mut p = PendingMap::new(Duration::from_millis(1));
        let old = Instant::now() - Duration::from_secs(5);
        assert_eq!(
            p.insert(
                "stale".into(),
                Pending {
                    id: json!("stale"),
                    method: "m".into(),
                    tool_name: None,
                    is_continuation: false,
                    started_at: old,
                },
            ),
            Ok(())
        );
        assert!(p.remove("other").is_none());
        assert!(p.entries.is_empty());
    }

    #[test]
    fn tools_call_does_not_reset_schema_other_bucket() {
        use crate::metrics::{MAX_TRACKED_NAMES, OTHER_NAME};

        let s = shared(&[], false);
        let mut compactor = Compactor::new(CompactConfig::default(), false);

        let tools: Vec<Value> = (0..(MAX_TRACKED_NAMES + 10))
            .map(|i| json!({"name": format!("t_{i:04}")}))
            .collect();
        process_client_line(&s, br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#);
        let list_resp = json!({"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}}).to_string();
        let _ = process_server_line(&s, &mut compactor, list_resp.as_bytes());
        let other_before = s.metrics().schema[OTHER_NAME];
        assert!(other_before > 0);

        process_client_line(
            &s,
            br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"t_0001"}}"#,
        );
        let call_resp =
            br#"{"jsonrpc":"2.0","id":2,"result":{"content":[{"type":"text","text":"ok"}]}}"#;
        let _ = process_server_line(&s, &mut compactor, call_resp);
        assert_eq!(s.metrics().schema.get(OTHER_NAME), Some(&other_before));
    }

    #[test]
    fn server_jsonrpc_validation_enforces_spec_shapes() {
        // Rejected cases.
        let invalid = [
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "result": {}}),
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping", "error": {"code": -1, "message": "x"}}),
            json!({"jsonrpc": "2.0", "method": "notify", "params": "bad"}),
            json!({"jsonrpc": "2.0", "method": "notify", "params": 42}),
            json!({"jsonrpc": "2.0", "method": "notify", "params": null}),
            json!({"jsonrpc": "2.0", "id": null, "result": {}}),
            json!({"jsonrpc": "2.0", "id": 1, "error": "oops"}),
            json!({"jsonrpc": "2.0", "id": 1, "error": {"message": "missing code"}}),
            json!({"jsonrpc": "2.0", "id": 1, "error": {"code": -32600}}),
            json!({"jsonrpc": "2.0", "id": 1, "error": {"code": 1.5, "message": "float"}}),
        ];
        for msg in &invalid {
            assert!(!is_valid_server_jsonrpc(msg), "expected invalid: {msg}");
        }

        // Accepted cases.
        let valid = [
            json!({"jsonrpc": "2.0", "id": 1, "result": {}}),
            json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse"}}),
            json!({"jsonrpc": "2.0", "method": "notify"}),
            json!({"jsonrpc": "2.0", "method": "notify", "params": {"a": 1}}),
            json!({"jsonrpc": "2.0", "method": "notify", "params": [1, 2]}),
            json!({"jsonrpc": "2.0", "id": "req-1", "method": "ping", "params": {}}),
        ];
        for msg in &valid {
            assert!(is_valid_server_jsonrpc(msg), "expected valid: {msg}");
        }
    }

    #[test]
    fn client_jsonrpc_validation_rejects_malformed_params_and_mixed_fields() {
        let s = shared(&[], false);
        let cases = [
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","result":{}}"#.as_slice(),
            br#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":"bad"}"#.as_slice(),
            br#"{"jsonrpc":"2.0","id":null,"result":{}}"#.as_slice(),
            br#"{"jsonrpc":"2.0","id":3,"error":{"code":1.5,"message":"bad"}}"#.as_slice(),
        ];
        for line in cases {
            match process_client_line(&s, line) {
                ClientAction::Reply(bytes) => {
                    let v: Value = serde_json::from_slice(&bytes).expect("valid error JSON");
                    assert_eq!(v["error"]["code"], INVALID_REQUEST);
                }
                ClientAction::Forward => {
                    panic!("expected rejection for {}", String::from_utf8_lossy(line));
                }
            }
        }
    }
}
