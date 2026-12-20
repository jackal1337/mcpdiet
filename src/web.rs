//! Embedded read-only live dashboard served via axum (JSON snapshot + SSE).
//!
//! Refuses to bind to non-loopback addresses unless `dashboard.allow_remote = true`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use axum::extract::State;
use axum::http::header;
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

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DashboardConfig {
    /// Allow binding to non-loopback addresses (default: false).
    pub allow_remote: bool,
}

/// Validates loopback policy and binds the TCP listener.
pub async fn bind(addr: SocketAddr, cfg: &DashboardConfig) -> Result<TcpListener> {
    if !addr.ip().is_loopback() && !cfg.allow_remote {
        bail!(
            "refusing to bind dashboard to non-loopback address {addr}; \
             set `dashboard.allow_remote = true` in config to override"
        );
    }
    TcpListener::bind(addr)
        .await
        .with_context(|| format!("binding dashboard on {addr}"))
}

pub fn router(telemetry: Telemetry) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/style.css", get(style))
        .route("/app.js", get(script))
        .route("/api/stats", get(stats))
        .route("/api/events", get(events))
        .with_state(telemetry)
}

pub async fn serve(
    listener: TcpListener,
    telemetry: Telemetry,
    shutdown: oneshot::Receiver<()>,
) -> Result<()> {
    axum::serve(listener, router(telemetry))
        .with_graceful_shutdown(async {
            let _ = shutdown.await;
        })
        .await
        .context("dashboard server failed")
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

async fn stats(State(telemetry): State<Telemetry>) -> Json<StatsSnapshot> {
    Json(telemetry.snapshot())
}

async fn events(
    State(telemetry): State<Telemetry>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let stream = BroadcastStream::new(telemetry.subscribe()).map(|item| match item {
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
    async fn serves_stats_snapshot_and_static_assets() {
        let telemetry = Telemetry::new(true);
        telemetry.metrics().tokens_before = 1200;
        telemetry.metrics().tokens_after = 300;
        telemetry.metrics().schema.insert("big_json".into(), 95);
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
        let listener = bind(addr, &DashboardConfig::default())
            .await
            .expect("loopback bind");
        let bound = listener.local_addr().expect("local addr");
        let (tx, rx) = oneshot::channel();
        let server = tokio::spawn(serve(listener, telemetry, rx));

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
        let listener = bind(addr, &DashboardConfig::default()).await.expect("bind");
        let bound = listener.local_addr().expect("local addr");
        let (tx, rx) = oneshot::channel();
        let server = tokio::spawn(serve(listener, telemetry.clone(), rx));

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
        let mut stream = TcpStream::connect(addr).await.expect("connect");
        let req = format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
        stream.write_all(req.as_bytes()).await.expect("write");
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.expect("read");
        String::from_utf8(buf).expect("utf8")
    }
}
