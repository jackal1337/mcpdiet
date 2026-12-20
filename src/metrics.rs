//! Token estimates and session counters, summarized to stderr on exit.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::Duration;

/// Rough token estimate (~4 bytes per token for English text and JSON).
// TODO: optional `tiktoken` feature (tiktoken-rs, o200k_base) for exact counts.
pub fn estimate_tokens(text: impl AsRef<[u8]>) -> u64 {
    (text.as_ref().len() as u64).div_ceil(4)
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
}

impl Metrics {
    pub fn record_tool(&mut self, tool: &str, before: u64, after: u64, latency: Duration) {
        let stats = self.tools.entry(tool.to_owned()).or_default();
        stats.calls += 1;
        stats.tokens_before += before;
        stats.tokens_after += after;
        stats.latency_total += latency;
        stats.latency_max = stats.latency_max.max(latency);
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
}
