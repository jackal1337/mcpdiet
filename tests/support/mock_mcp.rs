//! Minimal stdio MCP server for mcpdiet's integration tests (`--features mock`).

use std::io::{self, BufRead, Write};

use serde_json::{Value, json};

// Split literals so repository secret scanners don't flag test fixtures.
const GITHUB_TOKEN: &str = concat!("gh", "p_", "0123456789abcdefghijklmnopqrstuvwxyz");
const AWS_KEY: &str = concat!("AKIA", "IOSFODNN7EXAMPLE");

fn main() -> io::Result<()> {
    let mut out = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line?;
        let Ok(msg) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        let Some(id) = msg.get("id").cloned() else {
            continue; // notification
        };
        let reply = match msg
            .get("method")
            .and_then(Value::as_str)
            .unwrap_or_default()
        {
            "initialize" => ok(
                id,
                json!({
                    "protocolVersion": "2025-06-18",
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "mock-mcp", "version": "0.1.0"}
                }),
            ),
            "tools/list" => ok(id, json!({"tools": tools()})),
            "tools/call" => call(id, &msg),
            _ => {
                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": "method not found"}})
            }
        };
        writeln!(out, "{reply}")?;
        out.flush()?;
    }
    Ok(())
}

fn ok(id: Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn text_result(id: Value, text: String) -> Value {
    ok(id, json!({"content": [{"type": "text", "text": text}]}))
}

fn tools() -> Value {
    let tool = |name: &str, description: &str| {
        json!({
            "name": name,
            "description": description,
            "inputSchema": {"type": "object", "properties": {"text": {"type": "string"}}}
        })
    };
    json!([
        tool("echo", "Echoes `text` back."),
        tool("big_json", "Returns a large pretty-printed JSON document."),
        tool("big_log", "Returns a large log with a few secrets in it."),
        tool("leak_secret", "Returns a short text containing a token."),
        tool(
            "delete_everything",
            "Dangerous tool that should be firewalled."
        ),
    ])
}

fn call(id: Value, msg: &Value) -> Value {
    let name = msg
        .pointer("/params/name")
        .and_then(Value::as_str)
        .unwrap_or_default();
    match name {
        "echo" => {
            let text = msg
                .pointer("/params/arguments/text")
                .and_then(Value::as_str)
                .unwrap_or_default();
            text_result(id, text.to_owned())
        }
        "big_json" => text_result(id, big_json()),
        "big_log" => text_result(id, big_log()),
        "leak_secret" => text_result(id, format!("deploy key: {GITHUB_TOKEN}")),
        "delete_everything" => text_result(id, "deleted everything".to_owned()),
        _ => {
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602, "message": format!("unknown tool {name}")}})
        }
    }
}

fn big_json() -> String {
    let items: Vec<Value> = (0..500)
        .map(|i| json!({"id": i, "name": format!("item-{i}"), "tags": ["alpha", "beta"], "price": 9.5}))
        .collect();
    serde_json::to_string_pretty(&items).unwrap_or_default()
}

fn big_log() -> String {
    let mut log: String = (0..2000)
        .map(|i| {
            format!(
                "2026-12-20T00:00:{:02}Z INFO request id={i} path=/api/items status=200\n",
                i % 60
            )
        })
        .collect();
    log.push_str(&format!(
        "2026-12-20T00:01:00Z WARN db connect password=hunter2secret key={AWS_KEY}\n"
    ));
    log.push_str("2026-12-20T00:01:01Z ERROR final line\n");
    log
}
