//! mcpdiet — drop-in stdio MCP proxy.
//!
//! stdout carries JSON-RPC only; every log line goes to stderr.

mod compact;
mod firewall;
mod metrics;
mod proxy;
mod web;

use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{ExitCode, ExitStatus, Stdio};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use serde::Deserialize;
use tokio::process::Command;
use tracing::{Level, error, info, warn};

use crate::compact::{CompactConfig, Compactor};
use crate::firewall::{Firewall, FirewallConfig, RedactConfig, Redactor};
use crate::metrics::Telemetry;
use crate::proxy::{Proxy, ProxyConfig};
use crate::web::DashboardConfig;

/// Drop-in stdio MCP proxy: token metrics, lossless spill-to-disk compaction,
/// tool firewall and secret redaction.
#[derive(Debug, Parser)]
#[command(version, about)]
struct Cli {
    /// Path to a TOML config file.
    #[arg(long, value_name = "FILE")]
    config: Option<PathBuf>,
    /// Serve the live read-only dashboard on this address (loopback only by default).
    #[arg(long, value_name = "ADDR")]
    dashboard: Option<SocketAddr>,
    /// Measure and log only; forward all traffic unchanged.
    #[arg(long)]
    dry_run: bool,
    /// MCP server command and its arguments.
    #[arg(last = true, required = true, value_name = "CMD")]
    command: Vec<OsString>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Config {
    proxy: ProxyConfig,
    compact: CompactConfig,
    firewall: FirewallConfig,
    redact: RedactConfig,
    dashboard: DashboardConfig,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging();
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            error!("failed to start tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let code = runtime.block_on(run(cli)).unwrap_or_else(|e| {
        error!("{e:#}");
        1
    });
    // Tokio's stdin reader may still be parked on a blocking read.
    runtime.shutdown_background();
    ExitCode::from(code)
}

fn init_logging() {
    let level = std::env::var("MCPDIET_LOG")
        .ok()
        .and_then(|v| v.parse::<Level>().ok())
        .unwrap_or(Level::INFO);
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(level)
        .with_target(false)
        .init();
}

async fn run(cli: Cli) -> Result<u8> {
    let cfg = load_config(cli.config.as_deref())?;
    cfg.proxy.validate()?;
    let telemetry = Telemetry::new(cli.dry_run);
    let (dashboard_shutdown, dashboard_task) = if let Some(addr) = cli.dashboard {
        let listener = web::bind(addr, &cfg.dashboard).await?;
        let bound = listener.local_addr().unwrap_or(addr);
        if cfg.dashboard.has_token() {
            info!("dashboard listening at http://{bound} (token auth enabled)");
        } else {
            info!("dashboard listening at http://{bound}");
        }
        let (tx, rx) = tokio::sync::oneshot::channel();
        let dash_telemetry = telemetry.clone();
        let dash_cfg = cfg.dashboard.clone();
        let handle = tokio::spawn(async move {
            if let Err(e) = web::serve(listener, dash_telemetry, dash_cfg, rx).await {
                warn!("dashboard exited: {e:#}");
            }
        });
        (Some(tx), Some(handle))
    } else {
        (None, None)
    };
    let child_exit_grace = Duration::from_secs(cfg.proxy.shutdown_grace_secs.max(1));
    let proxy = Proxy {
        firewall: Firewall::new(&cfg.firewall)?,
        redactor: Redactor::new(&cfg.redact)?,
        compactor: Compactor::new(cfg.compact, cli.dry_run),
        telemetry,
        config: cfg.proxy,
    };
    if cli.dry_run {
        info!("dry-run: measuring only, traffic is forwarded unchanged");
    }

    let (program, args) = cli
        .command
        .split_first()
        .context("missing MCP server command after `--`")?;
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to spawn `{}`", program.to_string_lossy()))?;
    let server_in = child.stdin.take().context("child stdin unavailable")?;
    let server_out = child.stdout.take().context("child stdout unavailable")?;

    let metrics = proxy
        .run(
            tokio::io::stdin(),
            tokio::io::stdout(),
            server_in,
            server_out,
        )
        .await;
    if let Some(tx) = dashboard_shutdown {
        let _ = tx.send(());
    }
    if let Some(handle) = dashboard_task {
        let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
    }

    let status = match tokio::time::timeout(child_exit_grace, child.wait()).await {
        Ok(status) => status?,
        Err(_) => {
            warn!("MCP server did not exit after closing stdout; killing it");
            child.kill().await?;
            child.wait().await?
        }
    };
    if tracing::enabled!(Level::INFO) {
        eprint!("{}", metrics.summary(cli.dry_run));
    }
    Ok(exit_code(status))
}

fn load_config(path: Option<&Path>) -> Result<Config> {
    let Some(path) = path else {
        return Ok(Config::default());
    };
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading config {}", path.display()))?;
    toml::from_str(&text).with_context(|| format!("parsing config {}", path.display()))
}

fn exit_code(status: ExitStatus) -> u8 {
    if let Some(code) = status.code() {
        return u8::try_from(code & 0xff).unwrap_or(1);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return u8::try_from(128 + signal).unwrap_or(1);
        }
    }
    1
}
