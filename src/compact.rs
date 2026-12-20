//! Lossless compaction of `tools/call` results: JSON minification + spill-to-disk.
//!
//! Callers must run secret redaction *before* `compact_result`, so spilled files
//! never contain secrets.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;
use tracing::warn;

use crate::metrics::estimate_tokens;

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CompactConfig {
    /// Text content above this many (estimated) tokens is spilled to disk.
    pub spill_threshold_tokens: u64,
    /// Characters kept inline from the start of spilled text.
    pub head_chars: usize,
    /// Characters kept inline from the end of spilled text (errors often live there).
    pub tail_chars: usize,
    /// Strip insignificant whitespace from JSON text content.
    pub minify_json: bool,
    /// Base dir for spill sessions (default `$XDG_CACHE_HOME/mcpdiet/spills`).
    pub spill_dir: Option<PathBuf>,
}

impl Default for CompactConfig {
    fn default() -> Self {
        Self {
            spill_threshold_tokens: 2000,
            head_chars: 600,
            tail_chars: 200,
            minify_json: true,
            spill_dir: None,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct CompactStats {
    pub minified: u64,
    pub spilled: u64,
}

impl CompactStats {
    pub fn changed(self) -> bool {
        self.minified + self.spilled > 0
    }
}

pub struct Compactor {
    cfg: CompactConfig,
    session_dir: PathBuf,
    dir_ready: bool,
    seq: u64,
}

impl Compactor {
    pub fn new(cfg: CompactConfig) -> Self {
        let base = cfg
            .spill_dir
            .as_deref()
            .map_or_else(default_spill_dir, expand_home);
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let session_dir = base.join(format!("{secs}-{}", std::process::id()));
        Self {
            cfg,
            session_dir,
            dir_ready: false,
            seq: 0,
        }
    }

    /// Compacts `result.content[*].text` of a `tools/call` response in place.
    /// With `dry_run` nothing is written to disk (the message is still rewritten
    /// so the caller can measure what would be saved).
    pub fn compact_result(&mut self, msg: &mut Value, tool: &str, dry_run: bool) -> CompactStats {
        let mut stats = CompactStats::default();
        let Some(items) = msg
            .pointer_mut("/result/content")
            .and_then(Value::as_array_mut)
        else {
            return stats;
        };
        for item in items {
            if item.get("type").and_then(Value::as_str) != Some("text") {
                continue;
            }
            let Some(Value::String(text)) = item.get_mut("text") else {
                continue;
            };
            let is_json = is_json(text);
            if is_json && self.cfg.minify_json {
                let minified = strip_json_whitespace(text);
                if minified.len() < text.len() {
                    *text = minified;
                    stats.minified += 1;
                }
            }
            let tokens = estimate_tokens(text.as_bytes());
            if tokens <= self.cfg.spill_threshold_tokens {
                continue;
            }
            let path = self.next_path(tool, if is_json { "json" } else { "txt" });
            let replacement = preview(
                text,
                self.cfg.head_chars,
                self.cfg.tail_chars,
                tokens,
                &path,
            );
            if replacement.len() >= text.len() {
                continue;
            }
            if !dry_run {
                if let Err(e) = self.write_spill(&path, text) {
                    warn!("spill to {} failed, forwarding inline: {e}", path.display());
                    continue;
                }
            }
            *text = replacement;
            stats.spilled += 1;
        }
        stats
    }

    fn next_path(&mut self, tool: &str, ext: &str) -> PathBuf {
        self.seq += 1;
        let tool: String = tool
            .chars()
            .take(64)
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        self.session_dir
            .join(format!("{:04}-{tool}.{ext}", self.seq))
    }

    fn write_spill(&mut self, path: &Path, text: &str) -> io::Result<()> {
        if !self.dir_ready {
            create_private_dir(&self.session_dir)?;
            self.dir_ready = true;
        }
        write_private_file(path, text.as_bytes())
    }
}

fn is_json(text: &str) -> bool {
    let t = text.trim_start();
    (t.starts_with('{') || t.starts_with('[')) && serde_json::from_str::<IgnoredAny>(text).is_ok()
}

/// Removes whitespace outside string literals; input must be valid JSON.
/// Unlike re-serializing, this keeps key order and number formatting byte-exact.
fn strip_json_whitespace(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let (mut in_str, mut escaped) = (false, false);
    for c in json.chars() {
        if in_str {
            out.push(c);
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
            out.push(c);
        } else if !c.is_ascii_whitespace() {
            out.push(c);
        }
    }
    out
}

fn preview(text: &str, head_chars: usize, tail_chars: usize, tokens: u64, path: &Path) -> String {
    let total = text.chars().count();
    let (head, tail) = if total > head_chars + tail_chars {
        (prefix(text, head_chars), suffix(text, tail_chars))
    } else {
        (text, "")
    };
    let omitted = total - head.chars().count() - tail.chars().count();
    let mut out = String::with_capacity(head.len() + tail.len() + 200);
    out.push_str(head);
    out.push_str(&format!("\n[… {omitted} chars omitted …]\n"));
    if !tail.is_empty() {
        out.push_str(tail);
        out.push('\n');
    }
    out.push_str(&format!(
        "[mcpdiet: output was {tokens} tokens ({} bytes); full content saved losslessly to {}]",
        text.len(),
        path.display()
    ));
    out
}

fn prefix(s: &str, chars: usize) -> &str {
    s.char_indices().nth(chars).map_or(s, |(i, _)| &s[..i])
}

fn suffix(s: &str, chars: usize) -> &str {
    if chars == 0 {
        return "";
    }
    s.char_indices()
        .rev()
        .nth(chars - 1)
        .map_or(s, |(i, _)| &s[i..])
}

fn default_spill_dir() -> PathBuf {
    let cache = std::env::var_os("XDG_CACHE_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".cache")));
    match cache {
        Some(dir) => dir.join("mcpdiet").join("spills"),
        None => std::env::temp_dir().join("mcpdiet-spills"),
    }
}

fn expand_home(path: &Path) -> PathBuf {
    match (path.strip_prefix("~"), std::env::var_os("HOME")) {
        (Ok(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => path.to_path_buf(),
    }
}

#[cfg(unix)]
fn create_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

/// Non-unix: relies on the per-user profile/cache dir ACLs.
#[cfg(not(unix))]
fn create_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

fn write_private_file(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    // `create_new` refuses to follow a pre-planted file or symlink.
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    file.write_all(data)?;
    file.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mcpdiet-unit-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn compactor(dir: &Path, threshold: u64) -> Compactor {
        Compactor::new(CompactConfig {
            spill_threshold_tokens: threshold,
            head_chars: 20,
            tail_chars: 10,
            spill_dir: Some(dir.to_path_buf()),
            ..CompactConfig::default()
        })
    }

    fn tool_result(text: &str) -> Value {
        json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": text}]}})
    }

    fn text_of(msg: &Value) -> &str {
        msg["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
    }

    fn spill_path(text: &str) -> PathBuf {
        let (_, rest) = text
            .rsplit_once("saved losslessly to ")
            .expect("spill marker");
        PathBuf::from(rest.trim_end_matches(']'))
    }

    #[test]
    fn strips_whitespace_outside_strings_only() {
        let src = "{ \"a\" : \"x  y\",\n \"q\": \"say \\\" hi \\\\\" , \"n\": [1, 2.50, 1e3] }";
        assert!(is_json(src));
        let out = strip_json_whitespace(src);
        assert_eq!(out, r#"{"a":"x  y","q":"say \" hi \\","n":[1,2.50,1e3]}"#);
        let a: Value = serde_json::from_str(src).expect("valid");
        let b: Value = serde_json::from_str(&out).expect("valid");
        assert_eq!(a, b);
    }

    #[test]
    fn non_json_is_not_minified() {
        assert!(!is_json("{ not json"));
        assert!(!is_json("plain text"));
        let dir = temp_dir("nonjson");
        let mut msg = tool_result("{ not json }");
        assert_eq!(
            compactor(&dir, 1000).compact_result(&mut msg, "t", false),
            CompactStats::default()
        );
        assert_eq!(text_of(&msg), "{ not json }");
    }

    #[test]
    fn small_output_untouched_and_no_dir_created() {
        let dir = temp_dir("small");
        let mut msg = tool_result("short");
        let stats = compactor(&dir, 1000).compact_result(&mut msg, "t", false);
        assert!(!stats.changed());
        assert_eq!(text_of(&msg), "short");
        assert!(!dir.exists());
    }

    #[test]
    fn spills_losslessly_with_private_permissions() {
        let dir = temp_dir("spill");
        let original: String = (0..200)
            .map(|i| format!("log line {i} žluťoučký\n"))
            .collect();
        let mut msg = tool_result(&original);
        let stats = compactor(&dir, 50).compact_result(&mut msg, "big/log", false);
        assert_eq!(
            stats,
            CompactStats {
                minified: 0,
                spilled: 1
            }
        );
        let text = text_of(&msg);
        assert!(text.starts_with("log line 0 "), "{text}");
        assert!(text.len() < original.len() / 4, "{text}");
        let path = spill_path(text);
        assert!(
            path.file_name()
                .is_some_and(|n| n.to_string_lossy().ends_with("-big_log.txt"))
        );
        assert_eq!(fs::read_to_string(&path).expect("spill file"), original);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| fs::metadata(p).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().expect("session dir")), 0o700);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn json_is_minified_then_spilled() {
        let dir = temp_dir("json");
        let items: Vec<Value> = (0..100)
            .map(|i| json!({"id": i, "name": format!("n{i}")}))
            .collect();
        let pretty = serde_json::to_string_pretty(&items).expect("serialize");
        let mut msg = tool_result(&pretty);
        let stats = compactor(&dir, 50).compact_result(&mut msg, "big_json", false);
        assert_eq!(
            stats,
            CompactStats {
                minified: 1,
                spilled: 1
            }
        );
        let path = spill_path(text_of(&msg));
        assert_eq!(path.extension().and_then(|e| e.to_str()), Some("json"));
        let spilled = fs::read_to_string(&path).expect("spill file");
        assert!(!spilled.contains('\n'));
        assert_eq!(
            serde_json::from_str::<Value>(&spilled).expect("valid"),
            Value::Array(items)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dry_run_measures_without_writing() {
        let dir = temp_dir("dry");
        let original = "x".repeat(2000);
        let mut msg = tool_result(&original);
        let stats = compactor(&dir, 50).compact_result(&mut msg, "t", true);
        assert_eq!(stats.spilled, 1);
        assert!(!spill_path(text_of(&msg)).exists());
        assert!(!dir.exists());
    }

    #[test]
    fn non_text_items_untouched() {
        let dir = temp_dir("image");
        let data = "A".repeat(5000);
        let mut msg = json!({"result": {"content": [{"type": "image", "data": data, "mimeType": "image/png"}]}});
        let before = msg.clone();
        assert!(
            !compactor(&dir, 10)
                .compact_result(&mut msg, "t", false)
                .changed()
        );
        assert_eq!(msg, before);
    }

    #[test]
    fn prefix_suffix_respect_char_boundaries() {
        assert_eq!(prefix("žluť", 2), "žl");
        assert_eq!(suffix("žluť", 2), "uť");
        assert_eq!(suffix("ab", 5), "ab");
        assert_eq!(suffix("ab", 0), "");
    }

    #[test]
    fn expands_home() {
        if let Some(home) = std::env::var_os("HOME") {
            assert_eq!(expand_home(Path::new("~/x")), PathBuf::from(home).join("x"));
        }
        assert_eq!(expand_home(Path::new("/abs")), PathBuf::from("/abs"));
    }
}
