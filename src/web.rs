//! Embedded read-only live dashboard served via axum (JSON snapshot + SSE).
//!
//! Security model:
//! - Loopback-only by default (`allow_remote = false`), enforced at bind time and
//!   via `Host` header validation (`127.0.0.1`, `[::1]`, `localhost`) against DNS rebinding.
//! - `allow_remote = true` requires a non-empty `dashboard.token`.
//! - When `dashboard.token` is configured, `/api/stats` and `/api/events` require
//!   a constant-time verified token via `Authorization: Bearer <token>` or
//!   `X-Mcpdiet-Token: <token>`. Because native browser `EventSource` cannot send
//!   custom headers, `/api/events` also accepts `?token=<token>`.
//! - Every response includes `X-Content-Type-Options`, `Referrer-Policy`, and a strict CSP.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::http::header::{self, HeaderName, HeaderValue};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use tokio_stream::wrappers::errors::BroadcastStreamRecvError;

use crate::metrics::{StatsSnapshot, Telemetry};

const INDEX_HTML: &str = include_str!("../dist/index.html");
const STYLE_CSS: &str = include_str!("../dist/style.css");
const APP_JS: &str = include_str!("../dist/app.js");

const CSP_VALUE: &str = "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
const TOKEN_HEADER: HeaderName = HeaderName::from_static("x-mcpdiet-token");

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DashboardConfig {
    /// Allow binding to non-loopback addresses (default: false; requires `token`).
    pub allow_remote: bool,
    /// Shared secret required when `allow_remote = true` (and optional on loopback).
    pub token: Option<String>,
}

impl DashboardConfig {
    fn normalized_token(&self) -> Option<String> {
        self.token
            .as_deref()
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_owned)
    }

    pub fn has_token(&self) -> bool {
        self.normalized_token().is_some()
    }
}

#[derive(Clone)]
struct AppState {
    telemetry: Telemetry,
    allow_remote: bool,
    token: Option<Arc<str>>,
}

/// Validates loopback/remote-token policy and binds the TCP listener.
pub async fn bind(addr: SocketAddr, cfg: &DashboardConfig) -> Result<TcpListener> {
    if cfg.allow_remote && !cfg.has_token() {
        bail!(
            "refusing to start dashboard with `dashboard.allow_remote = true` \
             without a non-empty `dashboard.token`"
        );
    }
    if !addr.ip().is_loopback() && !cfg.allow_remote {
        bail!(
            "refusing to bind dashboard to non-loopback address {addr}; \
             set `dashboard.allow_remote = true` and `dashboard.token` in config to override"
        );
    }
    TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding dashboard on {addr}"))
}

pub fn router(telemetry: Telemetry, cfg: &DashboardConfig) -> Router {
    let state = AppState {
        telemetry,
        allow_remote: cfg.allow_remote,
        token: cfg.normalized_token().map(Arc::from),
    };
    let api = Router::new()
        .route("/api/stats", get(stats))
        .route("/api/events", get(events))
        .layer(middleware::from_fn_with_state(state.clone(), require_auth));

    Router::new()
        .route("/", get(index))
        .route("/style.css", get(style))
        .route("/app.js", get(script))
        .merge(api)
        .layer(middleware::from_fn_with_state(state.clone(), guard_host))
        .layer(middleware::from_fn(add_security_headers))
        .with_state(state)
}

pub async fn serve(
    listener: TcpListener,
    telemetry: Telemetry,
    cfg: DashboardConfig,
    shutdown: oneshot::Receiver<()>,
) -> Result<()> {
    axum::serve(listener, router(telemetry, &cfg))
        .with_graceful_shutdown(async {
            let _ = shutdown.await;
        })
        .await
        .context("dashboard server failed")
}

async fn add_security_headers(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP_VALUE),
    );
    resp
}

async fn guard_host(State(state): State<AppState>, req: Request, next: Next) -> Response {
    if !state.allow_remote {
        let host_ok = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .is_some_and(is_allowed_loopback_host);
        if !host_ok {
            return (StatusCode::FORBIDDEN, "forbidden host").into_response();
        }
    }
    next.run(req).await
}

async fn require_auth(State(state): State<AppState>, req: Request, next: Next) -> Response {
    let Some(expected) = state.token.as_deref() else {
        return next.run(req).await;
    };
    let allow_query = req.uri().path() == "/api/events";
    let provided = extract_token(&req, allow_query);
    if provided
        .as_deref()
        .is_some_and(|got| constant_time_eq(got.as_bytes(), expected.as_bytes()))
    {
        return next.run(req).await;
    }
    (
        StatusCode::UNAUTHORIZED,
        [(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static(r#"Bearer realm="mcpdiet""#),
        )],
        "unauthorized",
    )
        .into_response()
}

/// Accepts only `127.0.0.1`, `[::1]`, or `localhost` (with optional `:port`).
fn is_allowed_loopback_host(host: &str) -> bool {
    if host.is_empty() || !host.is_ascii() || host.bytes().any(|b| b.is_ascii_whitespace()) {
        return false;
    }
    if let Some(rest) = host.strip_prefix("[::1]") {
        return rest.is_empty() || rest.strip_prefix(':').is_some_and(is_valid_port);
    }
    let (name, port) = match host.split_once(':') {
        Some((n, p)) => (n, Some(p)),
        None => (host, None),
    };
    if let Some(p) = port {
        if !is_valid_port(p) {
            return false;
        }
    }
    name == "127.0.0.1" || name.eq_ignore_ascii_case("localhost")
}

fn is_valid_port(p: &str) -> bool {
    !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok()
}

fn extract_token(req: &Request, allow_query: bool) -> Option<String> {
    if let Some(auth) = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
    {
        let mut parts = auth.splitn(2, ' ');
        if let (Some(scheme), Some(tok)) = (parts.next(), parts.next()) {
            if scheme.eq_ignore_ascii_case("bearer") && !tok.is_empty() {
                return Some(tok.to_owned());
            }
        }
    }
    if let Some(tok) = req
        .headers()
        .get(&TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|t| !t.is_empty())
    {
        return Some(tok.to_owned());
    }
    if allow_query {
        if let Some(query) = req.uri().query() {
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "token" && !v.is_empty() {
                        return percent_decode(v);
                    }
                }
            }
        }
    }
    None
}

fn percent_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = hex_val(bytes[i + 1])?;
            let lo = hex_val(bytes[i + 2])?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff: usize = a.len() ^ b.len();
    for i in 0..max_len {
        let ab = a.get(i).copied().unwrap_or(0);
        let bb = b.get(i).copied().unwrap_or(0);
        diff |= usize::from(ab ^ bb);
    }
    diff == 0
}

async fn index() -> Response {
    asset("text/html; charset=utf-8", INDEX_HTML)
}

async fn style() -> Response {
    asset("text/css; charset=utf-8", STYLE_CSS)
}

async fn script() -> Response {
    asset("application/javascript; charset=utf-8", APP_JS)
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

async fn stats(State(state): State<AppState>) -> Json<StatsSnapshot> {
    Json(state.telemetry.snapshot())
}

async fn events(
    State(state): State<AppState>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let stream = BroadcastStream::new(state.telemetry.subscribe()).map(|item| match item {
        Ok(ev) => {
            let event = match Event::default().event("call").json_data(&ev) {
                Ok(e) => e,
                Err(_) => Event::default().event("resync").data("encode_error"),
            };
            Ok(event)
        }
        Err(BroadcastStreamRecvError::Lagged(skipped)) => {
            Ok(Event::default().event("resync").data(skipped.to_string()))
        }
    });
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::{CallEvent, EventKind};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn refuses_non_loopback_by_default() {
        let addr: SocketAddr = "0.0.0.0:0".parse().expect("addr");
        let err = bind(addr, &DashboardConfig::default())
            .await
            .expect_err("must refuse 0.0.0.0");
        assert!(err.to_string().contains("non-loopback"), "{err}");
    }

    #[tokio::test]
    async fn refuses_allow_remote_without_token() {
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("addr");
        let cfg = DashboardConfig {
            allow_remote: true,
            token: Some("   ".into()),
        };
        let err = bind(addr, &cfg)
            .await
            .expect_err("must refuse remote without token");
        assert!(err.to_string().contains("dashboard.token"), "{err}");
    }

    #[tokio::test]
    async fn rejects_foreign_host_header_on_loopback() {
        let telemetry = Telemetry::new(false);
        let cfg = DashboardConfig::default();
        let listener = bind("127.0.0.1:0".parse().expect("addr"), &cfg)
            .await
            .expect("bind");
        let bound = listener.local_addr().expect("local addr");
        let (tx, rx) = oneshot::channel();
        let server = tokio::spawn(serve(listener, telemetry, cfg, rx));

        let resp = http_get_with_headers(bound, "/api/stats", "evil.example:4199", &[]).await;
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden"), "{resp}");
        assert!(
            resp.to_ascii_lowercase()
                .contains("x-content-type-options: nosniff")
        );

        let resp2 = http_get_with_headers(bound, "/api/stats", "127.0.0.1.evil.com", &[]).await;
        assert!(resp2.starts_with("HTTP/1.1 403 Forbidden"), "{resp2}");

        let ok = http_get_with_headers(bound, "/api/stats", "[::1]:4199", &[]).await;
        assert!(ok.starts_with("HTTP/1.1 200 OK"), "{ok}");

        let _ = tx.send(());
        server.await.expect("join").expect("clean shutdown");
    }

    #[tokio::test]
    async fn enforces_token_auth_and_security_headers() {
        let telemetry = Telemetry::new(false);
        let cfg = DashboardConfig {
            allow_remote: true,
            token: Some("s3cr3t-token!".into()),
        };
        let listener = bind("127.0.0.1:0".parse().expect("addr"), &cfg)
            .await
            .expect("bind");
        let bound = listener.local_addr().expect("local addr");
        let (tx, rx) = oneshot::channel();
        let server = tokio::spawn(serve(listener, telemetry, cfg, rx));

        // Missing token -> 401
        let unauth = http_get_with_headers(bound, "/api/stats", "remote.example", &[]).await;
        assert!(unauth.starts_with("HTTP/1.1 401 Unauthorized"), "{unauth}");

        // Wrong token -> 401
        let wrong = http_get_with_headers(
            bound,
            "/api/stats",
            "remote.example",
            &[("Authorization", "Bearer wrong-token")],
        )
        .await;
        assert!(wrong.starts_with("HTTP/1.1 401 Unauthorized"), "{wrong}");

        // Bearer token -> 200 + security headers
        let bearer = http_get_with_headers(
            bound,
            "/api/stats",
            "remote.example",
            &[("Authorization", "Bearer s3cr3t-token!")],
        )
        .await;
        assert!(bearer.starts_with("HTTP/1.1 200 OK"), "{bearer}");
        let lower = bearer.to_ascii_lowercase();
        assert!(
            lower.contains("x-content-type-options: nosniff"),
            "{bearer}"
        );
        assert!(lower.contains("referrer-policy: no-referrer"), "{bearer}");
        assert!(
            lower.contains("content-security-policy: default-src 'self'"),
            "{bearer}"
        );
        assert!(lower.contains("frame-ancestors 'none'"), "{bearer}");

        // X-Mcpdiet-Token header -> 200
        let xhdr = http_get_with_headers(
            bound,
            "/api/stats",
            "remote.example",
            &[("X-Mcpdiet-Token", "s3cr3t-token!")],
        )
        .await;
        assert!(xhdr.starts_with("HTTP/1.1 200 OK"), "{xhdr}");

        // SSE /api/events rejects without token and accepts ?token=
        let sse_no_tok = http_get_with_headers(bound, "/api/events", "remote.example", &[]).await;
        assert!(
            sse_no_tok.starts_with("HTTP/1.1 401 Unauthorized"),
            "{sse_no_tok}"
        );

        let mut stream = TcpStream::connect(bound).await.expect("connect");
        stream
            .write_all(
                b"GET /api/events?token=s3cr3t-token%21 HTTP/1.1\r\nHost: remote.example\r\n\r\n",
            )
            .await
            .expect("write");
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).await.expect("headers");
        let headers = String::from_utf8_lossy(&buf[..n]);
        assert!(headers.starts_with("HTTP/1.1 200 OK"), "{headers}");
        assert!(headers.contains("text/event-stream"), "{headers}");
        drop(stream);

        let _ = tx.send(());
        server.await.expect("join").expect("clean shutdown");
    }

    #[tokio::test]
    async fn serves_stats_snapshot_and_static_assets() {
        let telemetry = Telemetry::new(true);
        telemetry.metrics().tokens_before = 1200;
        telemetry.metrics().tokens_after = 300;
        telemetry.metrics().record_schema("big_json", 95);
        telemetry.record_event(CallEvent {
            id: 0,
            ts_ms: 1_700_000_000_000,
            method: "tools/call".into(),
            tool: Some("big_json".into()),
            kind: EventKind::Compacted,
            compacted: true,
            blocked: false,
            redacted: false,
            schema: false,
            tokens_before: 1200,
            tokens_after: 300,
            latency_ms: Some(12),
            spills: 1,
            minified: 1,
            redactions: 0,
            note: None,
            before_preview: Some("before".into()),
            after_preview: Some("after".into()),
        });

        let addr: SocketAddr = "127.0.0.1:0".parse().expect("addr");
        let cfg = DashboardConfig::default();
        let listener = bind(addr, &cfg).await.expect("loopback bind");
        let bound = listener.local_addr().expect("local addr");
        let (tx, rx) = oneshot::channel();
        let server = tokio::spawn(serve(listener, telemetry, cfg, rx));

        let resp = http_get(bound, "/api/stats").await;
        assert!(resp.starts_with("HTTP/1.1 200 OK"), "{resp}");
        let body = resp.split_once("\r\n\r\n").expect("http body").1;
        let json: serde_json::Value = serde_json::from_str(body).expect("json");
        assert_eq!(json["dry_run"], true);
        assert_eq!(json["tokens_saved"], 900);
        assert_eq!(json["schema_tokens"], 95);
        assert_eq!(json["events"][0]["tool"], "big_json");

        let index_resp = http_get(bound, "/").await;
        assert!(index_resp.starts_with("HTTP/1.1 200 OK"), "{index_resp}");
        assert!(index_resp.contains("mcpdiet"), "{index_resp}");

        let _ = tx.send(());
        server.await.expect("join").expect("clean shutdown");
    }

    #[tokio::test]
    async fn sse_emits_live_events() {
        let telemetry = Telemetry::new(false);
        let addr: SocketAddr = "127.0.0.1:0".parse().expect("addr");
        let cfg = DashboardConfig::default();
        let listener = bind(addr, &cfg).await.expect("bind");
        let bound = listener.local_addr().expect("local addr");
        let (tx, rx) = oneshot::channel();
        let server = tokio::spawn(serve(listener, telemetry.clone(), cfg, rx));

        let mut stream = TcpStream::connect(bound).await.expect("connect");
        stream
            .write_all(b"GET /api/events HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .await
            .expect("write");
        let mut buf = [0u8; 1024];
        let n = stream.read(&mut buf).await.expect("headers");
        let headers = String::from_utf8_lossy(&buf[..n]);
        assert!(headers.starts_with("HTTP/1.1 200 OK"), "{headers}");
        assert!(headers.contains("text/event-stream"), "{headers}");

        telemetry.record_event(CallEvent {
            id: 0,
            ts_ms: 1_700_000_000_000,
            method: "tools/call".into(),
            tool: Some("echo".into()),
            kind: EventKind::Call,
            compacted: false,
            blocked: false,
            redacted: false,
            schema: false,
            tokens_before: 42,
            tokens_after: 42,
            latency_ms: Some(3),
            spills: 0,
            minified: 0,
            redactions: 0,
            note: None,
            before_preview: Some("hi".into()),
            after_preview: Some("hi".into()),
        });

        let mut body = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !body.contains("\"echo\"") && tokio::time::Instant::now() < deadline {
            let n = tokio::time::timeout(Duration::from_secs(1), stream.read(&mut buf))
                .await
                .expect("sse chunk timeout")
                .expect("read");
            if n == 0 {
                break;
            }
            body.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
        assert!(body.contains("event: call"), "{body}");
        assert!(body.contains("\"echo\""), "{body}");

        drop(stream);
        let _ = tx.send(());
        server.await.expect("join").expect("clean shutdown");
    }

    async fn http_get(addr: SocketAddr, path: &str) -> String {
        http_get_with_headers(addr, path, "localhost", &[]).await
    }

    async fn http_get_with_headers(
        addr: SocketAddr,
        path: &str,
        host: &str,
        extra_headers: &[(&str, &str)],
    ) -> String {
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let mut req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read");
        String::from_utf8(buf).expect("utf8")
    }
}
