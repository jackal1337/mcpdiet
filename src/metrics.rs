//! Token estimates, session counters, bounded event ring buffer, and SSE broadcast.
//!
//! All event previews stored here MUST already be secret-redacted and truncated.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::sync::broadcast;

pub const MAX_EVENTS: usize = 200;
pub const MAX_PREVIEW_CHARS: usize = 2000;
pub const MAX_NOTE_CHARS: usize = 512;
pub const MAX_TRACKED_NAMES: usize = 500;
pub const MAX_NAME_CHARS: usize = 128;
pub const OTHER_NAME: &str = "<other>";
const BROADCAST_CAPACITY: usize = 256;

/// Rough token estimate (~4 bytes per token for English text and JSON).
// TODO: optional `tiktoken` feature (tiktoken-rs, o200k_base) for exact counts.
pub fn estimate_tokens(text: impl AsRef<[u8]>) -> u64 {
    (text.as_ref().len() as u64).div_ceil(4)
}

/// Truncates a string to at most `max_chars` Unicode scalar values.
pub fn truncate_preview(text: &str, max_chars: usize) -> String {
    match text.char_indices().nth(max_chars) {
        Some((idx, _)) => format!("{}… [truncated]", &text[..idx]),
        None => text.to_owned(),
    }
}

/// Truncates a tool/schema name to at most `MAX_NAME_CHARS` Unicode scalar values.
pub fn truncate_name(name: &str) -> String {
    match name.char_indices().nth(MAX_NAME_CHARS) {
        Some((idx, _)) => name[..idx].to_owned(),
        None => name.to_owned(),
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Compacted,
    Blocked,
    Redacted,
    Schema,
    Call,
}

#[derive(Debug, Clone, Serialize)]
pub struct CallEvent {
    pub id: u64,
    pub ts_ms: u64,
    pub method: String,
    pub tool: Option<String>,
    pub kind: EventKind,
    pub compacted: bool,
    pub blocked: bool,
    pub redacted: bool,
    pub schema: bool,
    pub tokens_before: u64,
    pub tokens_after: u64,
    pub latency_ms: Option<u64>,
    pub spills: u64,
    pub minified: u64,
    pub redactions: u64,
    pub note: Option<String>,
    pub before_preview: Option<String>,
    pub after_preview: Option<String>,
}

#[derive(Debug, Default)]
pub struct ToolStats {
    pub calls: u64,
    pub tokens_before: u64,
    pub tokens_after: u64,
    pub latency_total: Duration,
    pub latency_max: Duration,
}

#[derive(Debug, Default)]
pub struct Metrics {
    pub requests: u64,
    pub responses: u64,
    /// Tokens sent client → server.
    pub tokens_upstream: u64,
    /// Tokens server → client as produced by the server / as forwarded by mcpdiet.
    pub tokens_before: u64,
    pub tokens_after: u64,
    /// Serialized size of each tool definition from `tools/list` (schema overhead).
    pub schema: BTreeMap<String, u64>,
    pub tools: BTreeMap<String, ToolStats>,
    pub hidden_tools: BTreeSet<String>,
    pub minified: u64,
    pub spills: u64,
    pub redactions: u64,
    pub blocked: u64,
    pub oversized: u64,
    next_event_id: u64,
    events: VecDeque<CallEvent>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolSnapshot {
    pub name: String,
    pub calls: u64,
    pub tokens_before: u64,
    pub tokens_after: u64,
    pub saved_pct: f64,
    pub avg_latency_ms: u64,
    pub max_latency_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SchemaToolSnapshot {
    pub name: String,
    pub tokens: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsSnapshot {
    pub dry_run: bool,
    pub requests: u64,
    pub responses: u64,
    pub tokens_upstream: u64,
    pub tokens_before: u64,
    pub tokens_after: u64,
    pub tokens_saved: u64,
    pub saved_pct: f64,
    pub schema_tokens: u64,
    pub schema_tools_count: usize,
    pub schema: Vec<SchemaToolSnapshot>,
    pub spills: u64,
    pub minified: u64,
    pub redactions: u64,
    pub blocked: u64,
    pub hidden_tools: Vec<String>,
    pub oversized: u64,
    pub tools: Vec<ToolSnapshot>,
    pub events: Vec<CallEvent>,
}

impl Metrics {
    pub fn record_tool(&mut self, tool: &str, before: u64, after: u64, latency: Duration) {
        let key = bounded_map_key(&self.tools, tool);
        let stats = self.tools.entry(key).or_default();
        stats.calls += 1;
        stats.tokens_before += before;
        stats.tokens_after += after;
        stats.latency_total += latency;
        stats.latency_max = stats.latency_max.max(latency);
    }

    pub fn record_schema(&mut self, tool: &str, tokens: u64) {
        let key = bounded_map_key(&self.schema, tool);
        if key == OTHER_NAME {
            let entry = self.schema.entry(key).or_default();
            *entry = entry.saturating_add(tokens);
        } else {
            self.schema.insert(key, tokens);
        }
    }

    pub fn record_schema_entries(
        &mut self,
        entries: impl IntoIterator<Item = (String, u64)>,
        reset_other: bool,
    ) {
        // Only reset `<other>` on a fresh (non-continuation) `tools/list` snapshot.
        if reset_other {
            self.schema.remove(OTHER_NAME);
        }
        for (name, tokens) in entries {
            self.record_schema(&name, tokens);
        }
    }

    pub fn record_hidden_tools(&mut self, names: impl IntoIterator<Item = String>) {
        for name in names {
            let key = truncate_name(&name);
            if self.hidden_tools.contains(&key) {
                continue;
            }
            let unique_count =
                self.hidden_tools.len() - usize::from(self.hidden_tools.contains(OTHER_NAME));
            if unique_count < MAX_TRACKED_NAMES {
                self.hidden_tools.insert(key);
            } else {
                self.hidden_tools.insert(OTHER_NAME.to_owned());
            }
        }
    }

    pub fn push_event(&mut self, mut event: CallEvent) -> CallEvent {
        self.next_event_id += 1;
        event.id = self.next_event_id;
        event.method = truncate_name(&event.method);
        event.tool = event.tool.map(|t| truncate_name(&t));
        event.note = event.note.map(|n| truncate_preview(&n, MAX_NOTE_CHARS));
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event.clone());
        event
    }

    pub fn snapshot(&self, dry_run: bool) -> StatsSnapshot {
        let tokens_saved = self.tokens_before.saturating_sub(self.tokens_after);
        let schema_tokens: u64 = self.schema.values().sum();
        let mut schema: Vec<SchemaToolSnapshot> = self
            .schema
            .iter()
            .map(|(name, &tokens)| SchemaToolSnapshot {
                name: name.clone(),
                tokens,
            })
            .collect();
        schema.sort_by_key(|s| Reverse(s.tokens));

        let mut tools: Vec<ToolSnapshot> = self
            .tools
            .iter()
            .map(|(name, t)| {
                let saved = t.tokens_before.saturating_sub(t.tokens_after);
                let avg = t.latency_total.as_millis() / u128::from(t.calls.max(1));
                ToolSnapshot {
                    name: name.clone(),
                    calls: t.calls,
                    tokens_before: t.tokens_before,
                    tokens_after: t.tokens_after,
                    saved_pct: percent(saved, t.tokens_before),
                    avg_latency_ms: u64::try_from(avg).unwrap_or(u64::MAX),
                    max_latency_ms: u64::try_from(t.latency_max.as_millis()).unwrap_or(u64::MAX),
                }
            })
            .collect();
        tools.sort_by_key(|t| Reverse(t.tokens_before));

        StatsSnapshot {
            dry_run,
            requests: self.requests,
            responses: self.responses,
            tokens_upstream: self.tokens_upstream,
            tokens_before: self.tokens_before,
            tokens_after: self.tokens_after,
            tokens_saved,
            saved_pct: percent(tokens_saved, self.tokens_before),
            schema_tokens,
            schema_tools_count: self.schema.len(),
            schema,
            spills: self.spills,
            minified: self.minified,
            redactions: self.redactions,
            blocked: self.blocked,
            hidden_tools: self.hidden_tools.iter().cloned().collect(),
            oversized: self.oversized,
            tools,
            events: self.events.iter().rev().cloned().collect(),
        }
    }

    pub fn summary(&self, dry_run: bool) -> String {
        let mut s = String::from("mcpdiet summary");
        if dry_run {
            s.push_str(" (dry-run: savings/blocks below are what WOULD have happened)");
        }
        let saved = self.tokens_before.saturating_sub(self.tokens_after);
        let _ = writeln!(
            s,
            "\n  messages: {} requests, {} responses; {} tokens client → server",
            self.requests, self.responses, self.tokens_upstream
        );
        let _ = writeln!(
            s,
            "  tokens server → client: {} before, {} after (saved {saved}, {:.1}%)",
            self.tokens_before,
            self.tokens_after,
            percent(saved, self.tokens_before)
        );
        let schema_total: u64 = self.schema.values().sum();
        let mut top: Vec<_> = self.schema.iter().collect();
        top.sort_by_key(|&(_, t)| Reverse(*t));
        let top: Vec<String> = top
            .iter()
            .take(5)
            .map(|(n, t)| format!("{n} {t}"))
            .collect();
        let _ = writeln!(
            s,
            "  tools/list schema: {schema_total} tokens across {} tools (top: {})",
            self.schema.len(),
            top.join(", ")
        );
        let _ = writeln!(
            s,
            "  spills: {}, minified: {}, redactions: {}, blocked calls: {}, hidden tools: {}, oversized lines dropped: {}",
            self.spills,
            self.minified,
            self.redactions,
            self.blocked,
            self.hidden_tools.len(),
            self.oversized
        );
        let mut tools: Vec<_> = self.tools.iter().collect();
        tools.sort_by_key(|(_, t)| Reverse(t.tokens_before));
        for (name, t) in tools {
            let avg = t.latency_total.as_millis() / u128::from(t.calls.max(1));
            let _ = writeln!(
                s,
                "    {name}: calls={} tokens={}→{} latency avg={avg}ms max={}ms",
                t.calls,
                t.tokens_before,
                t.tokens_after,
                t.latency_max.as_millis()
            );
        }
        s
    }
}

/// Shared metrics store + broadcast channel for the proxy and dashboard.
#[derive(Clone)]
pub struct Telemetry {
    metrics: Arc<Mutex<Metrics>>,
    events_tx: broadcast::Sender<CallEvent>,
    dry_run: bool,
}

impl Telemetry {
    pub fn new(dry_run: bool) -> Self {
        let (events_tx, _) = broadcast::channel(BROADCAST_CAPACITY);
        Self {
            metrics: Arc::new(Mutex::new(Metrics::default())),
            events_tx,
            dry_run,
        }
    }

    pub fn dry_run(&self) -> bool {
        self.dry_run
    }

    pub fn metrics(&self) -> MutexGuard<'_, Metrics> {
        self.metrics.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn record_event(&self, event: CallEvent) {
        let stored = self.metrics().push_event(event);
        let _ = self.events_tx.send(stored);
    }

    pub fn snapshot(&self) -> StatsSnapshot {
        self.metrics().snapshot(self.dry_run)
    }

    pub fn subscribe(&self) -> broadcast::Receiver<CallEvent> {
        self.events_tx.subscribe()
    }

    pub fn take_metrics(&self) -> Metrics {
        std::mem::take(&mut *self.metrics())
    }
}

fn bounded_map_key<V>(map: &BTreeMap<String, V>, raw_name: &str) -> String {
    let key = truncate_name(raw_name);
    if map.contains_key(&key) {
        return key;
    }
    let unique_count = map.len() - usize::from(map.contains_key(OTHER_NAME));
    if unique_count < MAX_TRACKED_NAMES {
        key
    } else {
        OTHER_NAME.to_owned()
    }
}

fn percent(part: u64, total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    part as f64 * 100.0 / total as f64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn estimate_rounds_up() {
        assert_eq!(estimate_tokens(""), 0);
        assert_eq!(estimate_tokens("abc"), 1);
        assert_eq!(estimate_tokens("abcde"), 2);
    }

    #[test]
    fn summary_reports_savings_and_tools() {
        let mut m = Metrics {
            tokens_before: 1000,
            tokens_after: 250,
            ..Metrics::default()
        };
        m.schema.insert("big".into(), 300);
        m.record_tool("big", 900, 150, Duration::from_millis(40));
        let s = m.summary(false);
        assert!(s.contains("saved 750, 75.0%"), "{s}");
        assert!(
            s.contains("tools/list schema: 300 tokens across 1 tools"),
            "{s}"
        );
        assert!(s.contains("big: calls=1 tokens=900→150"), "{s}");
    }

    #[test]
    fn ring_buffer_is_bounded_and_newest_first() {
        let t = Telemetry::new(true);
        for i in 0..(MAX_EVENTS + 15) {
            t.record_event(CallEvent {
                id: 0,
                ts_ms: i as u64,
                method: "tools/call".into(),
                tool: Some("echo".into()),
                kind: EventKind::Call,
                compacted: false,
                blocked: false,
                redacted: false,
                schema: false,
                tokens_before: 10,
                tokens_after: 10,
                latency_ms: Some(1),
                spills: 0,
                minified: 0,
                redactions: 0,
                note: None,
                before_preview: None,
                after_preview: None,
            });
        }
        let snap = t.snapshot();
        assert!(snap.dry_run);
        assert_eq!(snap.events.len(), MAX_EVENTS);
        assert_eq!(snap.events[0].id, (MAX_EVENTS + 15) as u64);
        assert_eq!(snap.events[MAX_EVENTS - 1].id, 16);
    }

    #[test]
    fn truncate_preview_respects_utf8() {
        assert_eq!(truncate_preview("žluťoučký", 4), "žluť… [truncated]");
        assert_eq!(truncate_preview("short", 10), "short");
    }

    #[test]
    fn tool_and_schema_maps_are_bounded_and_names_truncated() {
        let mut m = Metrics::default();
        let long_name = "ž".repeat(MAX_NAME_CHARS + 50);
        m.record_tool(&long_name, 100, 50, Duration::from_millis(5));
        m.record_schema(&long_name, 77);
        let expected_name = "ž".repeat(MAX_NAME_CHARS);
        assert!(m.tools.contains_key(&expected_name));
        assert_eq!(m.schema.get(&expected_name), Some(&77));
        assert!(m.tools.keys().all(|k| k.chars().count() <= MAX_NAME_CHARS));

        // Fill up to MAX_TRACKED_NAMES unique names, then overflow into `<other>`.
        let mut m2 = Metrics::default();
        for i in 0..(MAX_TRACKED_NAMES + 25) {
            let name = format!("tool_{i:04}");
            m2.record_tool(&name, 10, 5, Duration::from_millis(1));
            m2.record_schema(&name, 20);
        }
        assert_eq!(m2.tools.len(), MAX_TRACKED_NAMES + 1);
        assert_eq!(m2.tools[OTHER_NAME].calls, 25);
        assert_eq!(m2.tools[OTHER_NAME].tokens_before, 250);
        assert_eq!(m2.schema.len(), MAX_TRACKED_NAMES + 1);
        assert_eq!(m2.schema[OTHER_NAME], 500);
    }

    #[test]
    fn push_event_truncates_metadata_utf8_safely() {
        let mut m = Metrics::default();
        let ev = m.push_event(CallEvent {
            id: 0,
            ts_ms: 1,
            method: "ě".repeat(MAX_NAME_CHARS + 20),
            tool: Some("š".repeat(MAX_NAME_CHARS + 30)),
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
            note: Some("č".repeat(MAX_NOTE_CHARS + 40)),
            before_preview: None,
            after_preview: None,
        });
        assert_eq!(ev.method.chars().count(), MAX_NAME_CHARS);
        assert_eq!(
            ev.tool.as_deref().map(|s| s.chars().count()),
            Some(MAX_NAME_CHARS)
        );
        assert!(
            ev.note
                .as_deref()
                .is_some_and(|n| n.ends_with("… [truncated]"))
        );
        assert!(
            ev.note
                .as_deref()
                .is_some_and(|n| n.chars().count() < MAX_NOTE_CHARS + 20)
        );
    }

    #[test]
    fn paginated_tools_list_preserves_other_bucket() {
        let mut m = Metrics::default();
        let page1: Vec<(String, u64)> = (0..(MAX_TRACKED_NAMES + 2))
            .map(|i| (format!("t_{i:04}"), 10))
            .collect();
        m.record_schema_entries(page1, true);
        assert_eq!(m.schema.get(OTHER_NAME), Some(&20));

        // Continuation page accumulates into `<other>` instead of resetting it.
        m.record_schema_entries(vec![("extra_page2".to_owned(), 15)], false);
        assert_eq!(m.schema.get(OTHER_NAME), Some(&35));

        // Fresh non-continuation page resets `<other>`.
        m.record_schema_entries(vec![("t_0001".to_owned(), 12)], true);
        assert!(!m.schema.contains_key(OTHER_NAME));
    }
}
