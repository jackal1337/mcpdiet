# AGENTS.md

- **stdout is sacred**: in MCP stdio mode `stdout` carries only JSON-RPC messages. Never `println!`/`dbg!`/log to it; all logs and diagnostics go to `stderr` only.
- **Spill & secrets**: spill dir is created `0700`, spill files `0600`; secret redaction always runs *before* anything is written to disk, forwarded, or sent to the dashboard.
- **Dashboard**: binds to `127.0.0.1` by default; never default to `0.0.0.0` or any non-loopback address.
- **Crates**: keep the dependency list minimal (prefer `std` + existing deps); idiomatic Rust, no `.unwrap()`/`.expect()` outside tests.
- **Ownership**: all repo files stay owned by `ubuntu:ubuntu` (`chown -R ubuntu:ubuntu .` after creating files as root).
- **Verify**: `cargo check`, `cargo clippy --all-targets -- -D warnings`, `cargo test --features mock` (integration tests drive the proxy against the small mock MCP server).
