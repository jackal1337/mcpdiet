# mcpdiet

[![CI](https://github.com/jackal1337/mcpdiet/actions/workflows/ci.yml/badge.svg)](https://github.com/jackal1337/mcpdiet/actions/workflows/ci.yml)

Single-binary Rust drop-in proxy for **stdio** MCP servers that measures token overhead, losslessly spills large tool outputs to disk, enforces a tool firewall with secret redaction, and serves an optional live SSE dashboard.

![mcpdiet dashboard](docs/dashboard.png)

![Before/After diff modal](docs/diff-modal.png)

## Features

- **Token & latency leaderboard** — tracks per-tool call counts, average/max latency, before/after token deltas, and `tools/list` schema overhead (capped at 500 unique names with an `<other>` bucket and 128-char UTF-8 truncation).
- **Lossless spill-to-disk compaction** — minifies valid JSON whitespace (preserving key order and number formatting) and spills oversized `tools/call` text items to disk, replacing them inline with a head/tail preview and file path.
- **Tool firewall & secret redaction** — case-insensitive `*` glob allow/deny lists (hides denied tools from `tools/list`, returns `-32001` on blocked `tools/call`), argument regex checks, and recursive JSON-tree redaction matching both secret patterns and sensitive key names (including numeric/boolean values).
- **Embedded live SSE dashboard** — read-only dark UI compiled into the binary (`include_str!`, zero build step) with KPI totals, live call stream filters (`All`, `Compacted`, `Blocked`, `Redacted`, `Schema`), and a Before/After diff modal rendered strictly with `textContent` (no `innerHTML`).

## Quick start

```bash
cargo build --release
# Binary is at ./target/release/mcpdiet
```

Wrap any stdio MCP server as a one-line drop-in in your client's `mcp_config.json` (Antigravity, Claude Code, Codex, etc.):

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "mcpdiet",
      "args": ["--dashboard", "127.0.0.1:4199", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."]
    }
  }
}
```

### CLI

```text
mcpdiet [--config mcpdiet.toml] [--dashboard 127.0.0.1:4199] [--dry-run] -- <cmd> [args...]
```

- `--config <FILE>` — optional TOML configuration (see [mcpdiet.example.toml](mcpdiet.example.toml)); sensible defaults apply without it.
- `--dashboard <ADDR>` — enable the embedded read-only dashboard; prints its URL to `stderr` only.
- `--dry-run` — measure and log what *would* be compacted, blocked, or redacted while forwarding traffic unchanged and never touching the spill directory on disk.
- `MCPDIET_LOG` — log level written to `stderr` (default: `info`).
- Exit code mirrors the child MCP server's exit code.

## Remote dashboard & auth

The dashboard binds to loopback addresses only by default (`allow_remote = false`). Binding to a non-loopback address fails at startup unless both `dashboard.allow_remote = true` and a non-empty `dashboard.token` are set:

```toml
[dashboard]
allow_remote = true
token = "replace-with-a-long-random-secret"
```

When `dashboard.token` is configured:
- `GET /api/stats` and `POST /api/sse-ticket` require `Authorization: Bearer <token>` or `X-Mcpdiet-Token: <token>` (constant-time verified). Raw tokens are never accepted in query strings.
- Because native browser `EventSource` cannot send custom headers, clients call `POST /api/sse-ticket` to mint a short-lived (30 s), single-use 32-byte hex ticket from `/dev/urandom` (max 256 active tickets) and connect to `GET /api/events?ticket=<ticket>`.
- **TLS required for remote access:** v0.1 serves **plain HTTP** only and logs a warning when `allow_remote = true`. Never send the reusable token over untrusted plain HTTP — terminate TLS in front of it (reverse proxy, SSH tunnel, or Tailscale), then open `https://<host>/?token=<token>`. The browser reads the token into memory and immediately strips it from the address bar via `history.replaceState`.
- On default loopback without `dashboard.token`, `/api/events` streams without a ticket.

## Security model & pipeline

```text
client stdin  ──► strict JSON-RPC 2.0 check ──► firewall (tools/call) ──► child stdin
                                                   └─ blocked (-32001) ─┐
child stdout  ──► validate ──► redact ──► spill (0700/0600) ──► compact ──► byte-bounded writer ──► client stdout
                                 └──────── redacted, truncated previews ──► dashboard (SSE)
```

- **Fixed order:** `validate → redact → spill (0700/0600, symlink & (dev, ino) checked, quota) → compact → send`. Neither the client nor spill files nor dashboard events ever receive unredacted secrets.
- **Sacred `stdout`:** only valid single-object JSON-RPC 2.0 messages are written to `stdout` (`jsonrpc: "2.0"`, valid `id`/`method`/`params`/`error` shapes, `result`/`error` mutual exclusion, and no `id: null` on success responses; batch arrays are not supported). Non-JSON or malformed server output is dropped and diagnosed on `stderr`.
- **Fail-closed checks:** invalid client JSON-RPC requests are rejected (`-32700` / `-32600`); duplicate pending request IDs are rejected with TTL expiration; top-level protocol fields (`jsonrpc`, `id`, `method`) are never redacted; excessive redaction hits or growth mask the entire string as `[REDACTED:limit_exceeded]`; raw deny regexes are never exposed (`deny_arg_rule #N`).
- **Safe spill storage (Unix):** defaults to private per-user directories (`$XDG_RUNTIME_DIR` → `$XDG_STATE_HOME` → `~/.local/state` → `$XDG_CACHE_HOME`), verifies `symlink_metadata` (`!is_symlink`, `uid == euid`, `0700`/`0600`), creates files with `O_CREAT | O_EXCL` (`create_new`), enforces `max_spill_bytes` / `max_spill_files` only over exact mcpdiet session/file names, and re-verifies `(dev, ino)` and parent directory before every eviction.
- **Memory & oversized bounds:** `max_line_bytes` (default 32 MiB) and a semaphore-backed `max_queue_bytes` (default 64 MiB, min 4096 bytes) bound buffering; oversized server messages emit `-32002` cleanly to affected pending requests without hanging.
- **Web hardening:** loopback mode enforces `Host` matching `127.0.0.1`, `[::1]`, or `localhost` with the exact bound listener port (DNS rebinding guard). All responses include `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, and `Cache-Control: no-store`.

## Token estimation & v0.1 limitations

- **Token counting:** estimated as `bytes / 4` (rounded up) in v0.1. An optional `tiktoken` feature is planned for exact tokenization.
- **Transport:** stdio-only in v0.1 (no HTTP/SSE MCP transport or multi-server routing).
- **Platform:** Unix-first security guarantees (`0700`/`0600` modes, `euid` and `(dev, ino)` checks, and `/dev/urandom` CSPRNG for SSE tickets; on non-Unix, remote SSE ticket generation returns `Unsupported` rather than using a weak fallback).
- **Spill eviction:** `remove_file` after `symlink_metadata` + `(dev, ino)` is a userspace check inside a `0700` `flock`-locked session directory (kernel `unlinkat` is planned for v0.2).

## Testing

```bash
cargo check
cargo clippy --all-targets --features mock -- -D warnings
cargo test --features mock
```

Runs 79 tests (67 unit + 12 end-to-end integration tests against the `mock-mcp` binary built under `--features mock`).

## License

[MIT](LICENSE)
