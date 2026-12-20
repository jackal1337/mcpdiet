# mcpdiet — v0.1 plan

Single-binary, drop-in proxy for **stdio** MCP servers. Sits between client and server, measures tokens (incl. `tools/list` schema overhead), losslessly spills large tool outputs to disk, enforces a simple tool firewall, redacts secrets, and optionally serves a live SSE dashboard.

**Out of scope for v0.1:** HTTP/SSE MCP transports, multi-server routing, plugins/traits for pluggable backends, lossy summarization.

## CLI

```
mcpdiet [--config mcpdiet.toml] [--dashboard 127.0.0.1:4199] [--dry-run] -- <cmd> [args...]
```

- `-- <cmd> [args...]` — the real MCP server; spawned as child (stdin/stdout piped, stderr inherited).
- `--config` — optional TOML; sane defaults without it.
- `--dashboard` — enables the dashboard; non-loopback address is refused unless `dashboard.allow_remote = true`.
- `--dry-run` — measure + report what *would* be compacted/blocked/redacted, forward everything unchanged.
- Exit code mirrors the child's exit code.

Client config usage: replace `"command": "npx", "args": [...]` with `"command": "mcpdiet", "args": ["--", "npx", ...]`.

## Config (`mcpdiet.toml`)

```toml
[proxy]
max_line_bytes = 33554432       # 32 MiB; longer JSON-RPC lines are dropped (OOM guard)

[compact]
spill_threshold_tokens = 2000   # text content above this is spilled
head_chars = 600                # kept inline from the start
tail_chars = 200                # kept inline from the end (errors live there)
minify_json = true              # strip insignificant JSON whitespace (byte-exact otherwise)
spill_dir = "~/.cache/mcpdiet/spills"   # per-session subdir, 0700

[firewall]
allow_tools = []                # non-empty => whitelist
deny_tools = ["delete_*", "*_admin"]    # simple prefix/suffix `*` glob
deny_arg_patterns = ['rm\s+-rf']        # regex on serialized arguments

[redact]
builtin = true                  # AWS, GitHub, Slack, OpenAI-style keys, PEM private keys, Bearer
patterns = []                   # extra regexes; named group `secret` masks only that part
```

`[dashboard]` (e.g. `allow_remote = false`) arrives in Phase 2.

## Modules

| File | Responsibility |
|---|---|
| `src/main.rs` | clap CLI, top-level `Config`, stderr-only `tracing` init, spawn child (`kill_on_drop`, stderr inherited), exit code. |
| `src/proxy.rs` | Newline-delimited JSON-RPC pumps with bounded line reader (`max_line_bytes`); bounded pending map `id → (method, tool_name, started_at)` for latency + per-tool attribution; `tools/list` schema overhead; single stdout writer task (mpsc). Unchanged / non-JSON lines are forwarded byte-for-byte. |
| `src/compact.rs` | For `tools/call` results: whitespace-only JSON minify, then spill text items over threshold to `<spill_dir>/<session>/<n>-<tool>.{json,txt}` (`0700`/`0600` on unix, `create_new`) and replace with head + tail preview + path. |
| `src/firewall.rs` | Allow/deny glob for tool names, arg regexes on every string value; hides denied tools from `tools/list`, JSON-RPC error `-32001` for blocked calls. Redaction walks `serde_json::Value` strings (never breaks JSON). |
| `src/metrics.rs` | `estimate_tokens` (bytes/4; `tiktoken` TODO), per-tool calls/tokens/latency, schema tokens, spills/blocks/redactions; summary to stderr on exit. |
| `src/web.rs` | (Phase 2) axum server: `GET /` `/app.js` `/style.css` (`include_str!` from `dist/`), `GET /api/snapshot` (JSON), `GET /events` (SSE). |
| `dist/` | `index.html`, `app.js`, `style.css` — vanilla JS, no build step. |
| `tests/support/mock_mcp.rs` | Tiny mock MCP server (`[[bin]] mock-mcp`, `required-features = ["mock"]`): `initialize`, `tools/list`, `tools/call` returning small/huge/secret-laden outputs. |
| `tests/proxy.rs` | Integration tests spawning `mcpdiet -- mock-mcp`. |

### Message flow

```
client stdin ──► firewall (tools/call) ──► child stdin
                    └─ blocked → JSON-RPC error ─┐
child stdout ──► redact ──► compact/spill ──► stdout writer ──► client stdout
                    └──────── metrics + events ──► dashboard (SSE)
```

Order is fixed: **redact → spill → forward/emit**. Redaction covers every server → client message; compaction only `tools/call` results. Dashboard events carry only redacted, size-capped previews.

## Phase 1 — working proxy (core value) ✅

1. `main.rs` + `proxy.rs`: transparent passthrough; child lifecycle (stdin EOF → close child stdin; child exit → flush, exit with its code; `kill_on_drop`).
2. `mock-mcp` + first integration test: `initialize` / `tools/list` / `tools/call` round-trip byte-identical in passthrough.
3. `metrics.rs`: token estimates per message, `tools/list` schema overhead per tool; summary to stderr on exit.
4. `firewall.rs`: deny/allow + `tools/list` filtering + blocked-call error; redaction with built-in patterns.
5. `compact.rs`: JSON minify + spill (`0700`/`0600`, redacted content), `--dry-run`.
6. Tests: passthrough, schema-token count, blocked tool, redaction (secret never in stdout nor spill file), spill file perms + full content recoverable, dry-run unchanged output, child exit code propagated.

**Done when:** works as drop-in in a real client (e.g. wrapping `@modelcontextprotocol/server-filesystem`), clippy clean, all tests green.

## Phase 2 — live dashboard

1. `web.rs`: axum on `--dashboard` addr (loopback-only by default), embedded `dist/`; `metrics.rs` gains a `tokio::sync::broadcast` event channel.
2. `/api/snapshot` + `/events` SSE fed from `metrics` broadcast (lagged receivers just resync via snapshot).
3. UI: totals (tokens in/out, saved, %), schema overhead per tool (sorted bar list), live event log, **Before/After diff** panel for each compacted/redacted result (side-by-side, token delta).
4. Test: SSE endpoint emits event after a mocked `tools/call`; bind refuses non-loopback without `allow_remote`.

**Done when:** `mcpdiet --dashboard 127.0.0.1:4199 -- …` shows live savings with no external assets and no stdout pollution.
