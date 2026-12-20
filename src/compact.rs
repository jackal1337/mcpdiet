//! Lossless compaction of `tools/call` results: JSON minification + spill-to-disk.
//!
//! Callers must run secret redaction *before* `compact_result`, so spilled files
//! never contain secrets.

use std::collections::{HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde::de::IgnoredAny;
use serde_json::Value;
use tracing::warn;

use crate::metrics::estimate_tokens;

const DEFAULT_MAX_SPILL_BYTES: u64 = 128 * 1024 * 1024;
const DEFAULT_MAX_SPILL_FILES: usize = 1000;
const SESSION_LOCK_FILE: &str = ".session.lock";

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
    /// Base dir for spill sessions (default: XDG_RUNTIME_DIR / XDG_STATE_HOME / ~/.local/state).
    pub spill_dir: Option<PathBuf>,
    /// Maximum total bytes kept on disk in this session before evicting oldest spills.
    pub max_spill_bytes: u64,
    /// Maximum number of spill files kept on disk in this session.
    pub max_spill_files: usize,
}

impl Default for CompactConfig {
    fn default() -> Self {
        Self {
            spill_threshold_tokens: 2000,
            head_chars: 600,
            tail_chars: 200,
            minify_json: true,
            spill_dir: None,
            max_spill_bytes: DEFAULT_MAX_SPILL_BYTES,
            max_spill_files: DEFAULT_MAX_SPILL_FILES,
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

#[derive(Debug, Clone, Copy)]
struct FileIdentity {
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
}

#[derive(Debug, Clone)]
struct SpilledFile {
    path: PathBuf,
    size: u64,
    id: FileIdentity,
}

pub struct Compactor {
    cfg: CompactConfig,
    dry_run: bool,
    base_dir: PathBuf,
    session_dir: PathBuf,
    dir_ready: bool,
    #[cfg_attr(not(unix), allow(dead_code))]
    session_lock: Option<fs::File>,
    seq: u64,
    spilled_files: VecDeque<SpilledFile>,
    spilled_bytes: u64,
}

impl Compactor {
    pub fn new(cfg: CompactConfig, dry_run: bool) -> Self {
        let base_dir = cfg
            .spill_dir
            .as_deref()
            .map_or_else(default_spill_dir, expand_home);
        let dur = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        let session_dir = base_dir.join(format!(
            "{}-{}-{:09}",
            dur.as_secs(),
            std::process::id(),
            dur.subsec_nanos()
        ));
        let mut compactor = Self {
            cfg,
            dry_run,
            base_dir,
            session_dir,
            dir_ready: false,
            session_lock: None,
            seq: 0,
            spilled_files: VecDeque::new(),
            spilled_bytes: 0,
        };
        if !dry_run && verify_private_dir(&compactor.base_dir).is_ok() {
            compactor.scan_existing_spills();
        }
        compactor
    }

    /// Compacts `result.content[*].text` of a `tools/call` response in place.
    /// With `dry_run` nothing is written to disk (the message is still rewritten
    /// so the caller can measure what would be saved).
    pub fn compact_result(&mut self, msg: &mut Value, tool: &str, dry_run: bool) -> CompactStats {
        let dry_run = dry_run || self.dry_run;
        let mut stats = CompactStats::default();
        let Some(items) = msg
            .pointer_mut("/result/content")
            .and_then(Value::as_array_mut)
        else {
            return stats;
        };
        let mut current_response_spills: HashSet<PathBuf> = HashSet::new();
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
                if let Err(e) = self.write_spill(&path, text, &current_response_spills) {
                    warn!("spill to {} failed, forwarding inline: {e}", path.display());
                    continue;
                }
                current_response_spills.insert(path);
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

    fn write_spill(
        &mut self,
        path: &Path,
        text: &str,
        protected: &HashSet<PathBuf>,
    ) -> io::Result<()> {
        let len = u64::try_from(text.len()).unwrap_or(u64::MAX);
        if self.cfg.max_spill_files == 0 || len > self.cfg.max_spill_bytes {
            return Err(io::Error::other(format!(
                "spill payload ({len} bytes) exceeds spill quota ({} bytes, {} files)",
                self.cfg.max_spill_bytes, self.cfg.max_spill_files
            )));
        }

        if !self.dir_ready {
            ensure_private_dir(&self.base_dir)?;
            ensure_private_dir(&self.session_dir)?;
            self.session_lock = acquire_session_lock(&self.session_dir)?;
            self.dir_ready = true;
        } else {
            verify_private_dir(&self.base_dir)?;
            verify_private_dir(&self.session_dir)?;
        }

        self.evict_for(len, protected)?;
        let id = write_private_file(path, text.as_bytes())?;
        self.spilled_files.push_back(SpilledFile {
            path: path.to_path_buf(),
            size: len,
            id,
        });
        self.spilled_bytes = self.spilled_bytes.saturating_add(len);
        Ok(())
    }

    fn scan_existing_spills(&mut self) {
        let mut found: Vec<(SystemTime, SpilledFile)> = Vec::new();
        let Ok(entries) = fs::read_dir(&self.base_dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                continue;
            }
            let dir_name = entry.file_name();
            if !dir_name.to_str().is_some_and(is_spill_session_dir_name) {
                continue;
            }
            if path == self.session_dir {
                continue;
            }
            if verify_private_dir(&path).is_err() {
                continue;
            }
            if is_session_dir_live(&path) {
                continue;
            }
            let Ok(sub_entries) = fs::read_dir(&path) else {
                continue;
            };
            for sub in sub_entries.flatten() {
                let sub_path = sub.path();
                let Ok(sub_meta) = fs::symlink_metadata(&sub_path) else {
                    continue;
                };
                if sub_meta.file_type().is_symlink() || !sub_meta.file_type().is_file() {
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if sub_meta.uid() != current_euid() {
                        continue;
                    }
                }
                let file_name = sub.file_name();
                if !file_name.to_str().is_some_and(is_spill_file_name) {
                    continue;
                }
                let mtime = sub_meta.modified().unwrap_or(UNIX_EPOCH);
                found.push((
                    mtime,
                    SpilledFile {
                        path: sub_path,
                        size: sub_meta.len(),
                        id: file_identity(&sub_meta),
                    },
                ));
            }
        }
        found.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.path.cmp(&b.1.path)));
        for (_, entry) in found {
            self.spilled_bytes = self.spilled_bytes.saturating_add(entry.size);
            self.spilled_files.push_back(entry);
        }
        if let Err(e) = self.evict_for(0, &HashSet::new()) {
            warn!("startup spill quota cleanup incomplete: {e}");
        }
    }

    fn evict_for(&mut self, incoming_bytes: u64, protected: &HashSet<PathBuf>) -> io::Result<()> {
        let mut retained: Vec<SpilledFile> = Vec::new();
        let need_file_slot = incoming_bytes > 0;
        while {
            let total_files = self.spilled_files.len().saturating_add(retained.len());
            let over_bytes =
                self.spilled_bytes.saturating_add(incoming_bytes) > self.cfg.max_spill_bytes;
            let over_files = if need_file_slot {
                total_files >= self.cfg.max_spill_files
            } else {
                total_files > self.cfg.max_spill_files
            };
            over_bytes || over_files
        } {
            let Some(entry) = self.spilled_files.pop_front() else {
                break;
            };
            if protected.contains(&entry.path) {
                retained.push(entry);
                continue;
            }
            if !entry
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(is_spill_file_name)
            {
                warn!(
                    "refusing to evict non-spill filename {}",
                    entry.path.display()
                );
                self.spilled_bytes = self.spilled_bytes.saturating_sub(entry.size);
                continue;
            }
            if let Some(parent) = entry.path.parent() {
                if let Err(e) = verify_private_dir(parent) {
                    warn!(
                        "refusing to evict spill {} from insecure session dir {}: {e}",
                        entry.path.display(),
                        parent.display()
                    );
                    self.spilled_bytes = self.spilled_bytes.saturating_sub(entry.size);
                    continue;
                }
                if parent != self.session_dir.as_path() && is_session_dir_live(parent) {
                    warn!(
                        "refusing to evict spill {} from active session dir {}",
                        entry.path.display(),
                        parent.display()
                    );
                    self.spilled_bytes = self.spilled_bytes.saturating_sub(entry.size);
                    continue;
                }
            }
            let meta = match fs::symlink_metadata(&entry.path) {
                Ok(m) => m,
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    self.spilled_bytes = self.spilled_bytes.saturating_sub(entry.size);
                    continue;
                }
                Err(e) => {
                    warn!(
                        "failed to stat old spill {} before eviction: {e}",
                        entry.path.display()
                    );
                    retained.push(entry);
                    continue;
                }
            };
            if !matches_spill_identity(&meta, entry.id) {
                warn!(
                    "refusing to evict modified or replaced spill {}",
                    entry.path.display()
                );
                self.spilled_bytes = self.spilled_bytes.saturating_sub(entry.size);
                continue;
            }
            match fs::remove_file(&entry.path) {
                Ok(()) => {
                    self.spilled_bytes = self.spilled_bytes.saturating_sub(entry.size);
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    self.spilled_bytes = self.spilled_bytes.saturating_sub(entry.size);
                }
                Err(e) => {
                    warn!("failed to evict old spill {}: {e}", entry.path.display());
                    retained.push(entry);
                }
            }
        }
        for item in retained.into_iter().rev() {
            self.spilled_files.push_front(item);
        }
        if self.spilled_bytes.saturating_add(incoming_bytes) > self.cfg.max_spill_bytes
            || (need_file_slot && self.spilled_files.len() >= self.cfg.max_spill_files)
            || (!need_file_slot && self.spilled_files.len() > self.cfg.max_spill_files)
        {
            return Err(io::Error::other(format!(
                "unable to free enough spill quota (used {} bytes / {} files, limit {} bytes / {} files)",
                self.spilled_bytes,
                self.spilled_files.len(),
                self.cfg.max_spill_bytes,
                self.cfg.max_spill_files
            )));
        }
        Ok(())
    }
}

/// Matches `<secs>-<pid>-<9-digit-nanos>`.
fn is_spill_session_dir_name(name: &str) -> bool {
    let mut parts = name.split('-');
    let (Some(secs), Some(pid), Some(nanos), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    !secs.is_empty()
        && secs.bytes().all(|b| b.is_ascii_digit())
        && !pid.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && nanos.len() == 9
        && nanos.bytes().all(|b| b.is_ascii_digit())
}

/// Matches `<seq(>=4 digits)>-<tool(1..=64 of [A-Za-z0-9_-])>.{json,txt}`.
fn is_spill_file_name(name: &str) -> bool {
    let stem = name
        .strip_suffix(".json")
        .or_else(|| name.strip_suffix(".txt"));
    let Some(stem) = stem else {
        return false;
    };
    let Some((seq, tool)) = stem.split_once('-') else {
        return false;
    };
    seq.len() >= 4
        && seq.bytes().all(|b| b.is_ascii_digit())
        && !tool.is_empty()
        && tool.len() <= 64
        && tool
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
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
    let (head, tail) = if total > head_chars.saturating_add(tail_chars) {
        (prefix(text, head_chars), suffix(text, tail_chars))
    } else {
        (text, "")
    };
    let omitted = total
        .saturating_sub(head.chars().count())
        .saturating_sub(tail.chars().count());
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

fn env_abs_dir(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

#[cfg(unix)]
fn default_spill_dir() -> PathBuf {
    let base = env_abs_dir("XDG_RUNTIME_DIR")
        .or_else(|| env_abs_dir("XDG_STATE_HOME"))
        .or_else(|| env_abs_dir("HOME").map(|h| h.join(".local").join("state")))
        .or_else(|| env_abs_dir("XDG_CACHE_HOME"));
    match base {
        Some(dir) => dir.join("mcpdiet").join("spills"),
        None => std::env::temp_dir().join(format!("mcpdiet-spills-{}", current_euid())),
    }
}

#[cfg(not(unix))]
fn default_spill_dir() -> PathBuf {
    let base = env_abs_dir("LOCALAPPDATA")
        .or_else(|| env_abs_dir("XDG_STATE_HOME"))
        .or_else(|| env_abs_dir("HOME").map(|h| h.join(".local").join("state")));
    match base {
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
fn current_euid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: POSIX `geteuid()` has no preconditions and cannot fail.
    unsafe { geteuid() }
}

#[cfg(unix)]
fn try_flock_exclusive(file: &fs::File) -> bool {
    use std::os::unix::io::AsRawFd;
    // Standard `LOCK_EX | LOCK_NB` on Unix (Linux/macOS/BSD).
    const LOCK_EX_NB: i32 = 2 | 4;
    unsafe extern "C" {
        fn flock(fd: i32, operation: i32) -> i32;
    }
    // SAFETY: `file.as_raw_fd()` is a valid open file descriptor owned by `file`.
    unsafe { flock(file.as_raw_fd(), LOCK_EX_NB) == 0 }
}

#[cfg(unix)]
fn acquire_session_lock(session_dir: &Path) -> io::Result<Option<fs::File>> {
    use std::os::unix::fs::OpenOptionsExt;
    let lock_path = session_dir.join(SESSION_LOCK_FILE);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&lock_path)?;
    if !try_flock_exclusive(&file) {
        return Err(io::Error::new(
            ErrorKind::WouldBlock,
            format!("failed to lock session dir {}", session_dir.display()),
        ));
    }
    Ok(Some(file))
}

#[cfg(not(unix))]
fn acquire_session_lock(_session_dir: &Path) -> io::Result<Option<fs::File>> {
    Ok(None)
}

#[cfg(unix)]
fn is_session_dir_live(dir: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let lock_path = dir.join(SESSION_LOCK_FILE);
    let meta = match fs::symlink_metadata(&lock_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return false,
        Err(_) => return true,
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return true;
    }
    if meta.uid() != current_euid() {
        return true;
    }
    let Ok(file) = fs::File::open(&lock_path) else {
        return true;
    };
    let Ok(fd_meta) = file.metadata() else {
        return true;
    };
    if fd_meta.uid() != current_euid() || fd_meta.dev() != meta.dev() || fd_meta.ino() != meta.ino()
    {
        return true;
    }
    // If we cannot grab the exclusive lock, another live process holds it.
    !try_flock_exclusive(&file)
}

#[cfg(not(unix))]
fn is_session_dir_live(_dir: &Path) -> bool {
    false
}

/// Ensures `path` exists as a private (`0700`, non-symlink, owned by current euid) directory.
/// Never calls `set_permissions` on an existing path that could be a symlink.
#[cfg(unix)]
fn ensure_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    // Create missing ancestors downward with mode 0700 without following leaf symlinks.
    let mut missing = Vec::new();
    let mut cur = path;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!("refusing to use symlinked spill path {}", cur.display()),
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(io::Error::new(
                        ErrorKind::AlreadyExists,
                        format!("spill path {} is not a directory", cur.display()),
                    ));
                }
                break;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                missing.push(cur.to_path_buf());
                let Some(parent) = cur.parent() else {
                    return Err(e);
                };
                if parent.as_os_str().is_empty() {
                    break;
                }
                cur = parent;
            }
            Err(e) => return Err(e),
        }
    }

    for dir in missing.into_iter().rev() {
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
    }

    verify_private_dir(path)
}

/// Verifies `path` via `symlink_metadata` (does not follow symlinks):
/// must be a real directory owned by the current euid with no group/other permissions.
#[cfg(unix)]
fn verify_private_dir(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("spill directory {} must not be a symlink", path.display()),
        ));
    }
    if !meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("spill path {} is not a directory", path.display()),
        ));
    }
    let euid = current_euid();
    if meta.uid() != euid {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "spill directory {} is owned by uid {}, expected {euid}",
                path.display(),
                meta.uid()
            ),
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "spill directory {} has insecure mode {:04o}; expected no group/other access",
                path.display(),
                mode
            ),
        ));
    }
    Ok(())
}

/// Non-unix: relies on per-user profile/state dir ACLs.
#[cfg(not(unix))]
fn ensure_private_dir(path: &Path) -> io::Result<()> {
    fs::create_dir_all(path)
}

#[cfg(not(unix))]
fn verify_private_dir(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("invalid spill directory {}", path.display()),
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn file_identity(meta: &fs::Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt;
    FileIdentity {
        dev: meta.dev(),
        ino: meta.ino(),
    }
}

#[cfg(not(unix))]
fn file_identity(_meta: &fs::Metadata) -> FileIdentity {
    FileIdentity {}
}

fn matches_spill_identity(meta: &fs::Metadata, expected: FileIdentity) -> bool {
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.uid() != current_euid() || meta.dev() != expected.dev || meta.ino() != expected.ino
        {
            return false;
        }
    }
    #[cfg(not(unix))]
    let _ = expected;
    true
}

fn write_private_file(path: &Path, data: &[u8]) -> io::Result<FileIdentity> {
    let mut opts = OpenOptions::new();
    // `create_new` (`O_CREAT | O_EXCL` on Unix) refuses to follow a pre-planted file or symlink.
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    // Use `file.metadata()` (fstat on the open fd) to capture identity without TOCTOU.
    let res = file
        .write_all(data)
        .and_then(|()| file.flush())
        .and_then(|()| file.metadata())
        .map(|m| file_identity(&m));
    drop(file);
    if res.is_err() {
        // Remove partial spill file on write/flush/stat failure.
        let _ = fs::remove_file(path);
    }
    res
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
        Compactor::new(
            CompactConfig {
                spill_threshold_tokens: threshold,
                head_chars: 20,
                tail_chars: 10,
                spill_dir: Some(dir.to_path_buf()),
                ..CompactConfig::default()
            },
            false,
        )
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
            let mode =
                |p: &Path| fs::symlink_metadata(p).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().expect("session dir")), 0o700);
            assert_eq!(mode(&dir), 0o700);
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

    #[cfg(unix)]
    #[test]
    fn rejects_symlinked_or_group_readable_spill_dir() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

        let root = temp_dir("sec-symlink");
        fs::create_dir_all(&root).expect("root");
        let target = root.join("real");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&target)
            .expect("target");
        let link = root.join("link");
        symlink(&target, &link).expect("symlink");

        // Symlinked spill_dir must be refused (forwards inline without writing).
        let payload = "A".repeat(2000);
        let mut msg = tool_result(&payload);
        let stats = compactor(&link, 50).compact_result(&mut msg, "t", false);
        assert_eq!(stats.spilled, 0);
        assert_eq!(text_of(&msg), payload);
        assert!(fs::read_dir(&target).expect("read target").next().is_none());

        // Pre-existing 0755 spill_dir must be refused.
        let loose = root.join("loose");
        fs::create_dir(&loose).expect("loose");
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).expect("chmod");
        let mut msg2 = tool_result(&payload);
        let stats2 = compactor(&loose, 50).compact_result(&mut msg2, "t", false);
        assert_eq!(stats2.spilled, 0);
        assert_eq!(text_of(&msg2), payload);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn enforces_spill_quota_and_evicts_oldest() {
        let dir = temp_dir("quota");
        let mut c = Compactor::new(
            CompactConfig {
                spill_threshold_tokens: 50,
                head_chars: 20,
                tail_chars: 10,
                spill_dir: Some(dir.clone()),
                max_spill_bytes: 2500,
                max_spill_files: 2,
                ..CompactConfig::default()
            },
            false,
        );

        let payload = "B".repeat(1000);
        let mut m1 = tool_result(&payload);
        assert_eq!(c.compact_result(&mut m1, "a", false).spilled, 1);
        let p1 = spill_path(text_of(&m1));
        assert!(p1.exists());

        let mut m2 = tool_result(&payload);
        assert_eq!(c.compact_result(&mut m2, "b", false).spilled, 1);
        let p2 = spill_path(text_of(&m2));
        assert!(p1.exists() && p2.exists());

        // 3rd spill exceeds max_spill_files=2 and max_spill_bytes=2500 -> evicts p1.
        let mut m3 = tool_result(&payload);
        assert_eq!(c.compact_result(&mut m3, "c", false).spilled, 1);
        let p3 = spill_path(text_of(&m3));
        assert!(!p1.exists(), "oldest spill must be evicted");
        assert!(p2.exists() && p3.exists());
        assert_eq!(c.spilled_bytes, 2000);

        // Single payload larger than max_spill_bytes is not spilled (forwarded inline).
        let huge = "C".repeat(3000);
        let mut m4 = tool_result(&huge);
        assert_eq!(c.compact_result(&mut m4, "d", false).spilled, 0);
        assert_eq!(text_of(&m4), huge);

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn startup_scan_counts_existing_spills_ignores_symlinks_and_evicts() {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, symlink};

        let base = temp_dir("startup-quota");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&base)
            .expect("base dir");
        let sess = base.join("1700000000-1234-000000001");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&sess)
            .expect("session dir");
        let foreign_dir = base.join("other-dir");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&foreign_dir)
            .expect("foreign dir");

        let write_file = |path: &Path, len: usize| {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .expect("create");
            f.write_all(&vec![b'x'; len]).expect("write");
        };

        let f1 = sess.join("0001-a.txt");
        let f2 = sess.join("0002-b.txt");
        let f3 = sess.join("0003-c.txt");
        let foreign_in_sess = sess.join("foreign.txt");
        let foreign_in_base = base.join("notes.txt");
        let foreign_in_dir = foreign_dir.join("0001-a.txt");
        let outside = temp_dir("startup-outside");
        fs::write(&outside, b"secret-outside").expect("outside");
        let sym = sess.join("0004-link.txt");
        write_file(&f1, 100);
        write_file(&foreign_in_sess, 500);
        write_file(&foreign_in_base, 500);
        write_file(&foreign_in_dir, 500);
        std::thread::sleep(std::time::Duration::from_millis(15));
        write_file(&f2, 100);
        std::thread::sleep(std::time::Duration::from_millis(15));
        write_file(&f3, 100);
        symlink(&outside, &sym).expect("symlink");

        // Dry-run must NOT scan or evict anything on disk even when over quota.
        let dry = Compactor::new(
            CompactConfig {
                spill_dir: Some(base.clone()),
                max_spill_bytes: 50,
                max_spill_files: 0,
                ..CompactConfig::default()
            },
            true,
        );
        assert!(f1.exists() && f2.exists() && f3.exists());
        assert_eq!(dry.spilled_bytes, 0);
        assert!(dry.spilled_files.is_empty());

        let c = Compactor::new(
            CompactConfig {
                spill_dir: Some(base.clone()),
                max_spill_bytes: 250,
                max_spill_files: 2,
                ..CompactConfig::default()
            },
            false,
        );
        assert!(!f1.exists(), "oldest existing spill must be evicted");
        assert!(f2.exists() && f3.exists());
        assert!(
            foreign_in_sess.exists(),
            "foreign file in session dir must remain untouched"
        );
        assert!(
            foreign_in_base.exists(),
            "foreign file in base dir must remain untouched"
        );
        assert!(
            foreign_in_dir.exists(),
            "file in foreign subdir must remain untouched"
        );
        assert!(sym.exists(), "symlink must be ignored");
        assert!(outside.exists(), "symlink target must remain untouched");
        assert_eq!(c.spilled_bytes, 200);
        assert_eq!(c.spilled_files.len(), 2);

        let _ = fs::remove_file(&outside);
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn failed_eviction_does_not_subtract_bytes_from_quota() {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

        let base = temp_dir("failed-evict");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&base)
            .expect("base dir");
        let ro_dir = base.join("1700000000-1234-000000002");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&ro_dir)
            .expect("ro dir");
        let file = ro_dir.join("0001-keep.txt");
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&file)
            .expect("file");
        f.write_all(&vec![b'z'; 500]).expect("write");
        drop(f);

        let mut c = Compactor::new(
            CompactConfig {
                spill_dir: Some(base.clone()),
                max_spill_bytes: 600,
                max_spill_files: 1,
                ..CompactConfig::default()
            },
            false,
        );
        assert_eq!(c.spilled_bytes, 500);

        // Make directory read-only so `remove_file` fails with EACCES.
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).expect("chmod 0500");
        let res = c.evict_for(200, &HashSet::new());
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700)).expect("restore 0700");

        assert!(
            res.is_err(),
            "evict_for must fail when file cannot be removed"
        );
        assert_eq!(
            c.spilled_bytes, 500,
            "bytes must remain accounted on failure"
        );
        assert_eq!(c.spilled_files.len(), 1);
        assert!(file.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn eviction_refuses_swapped_inode_or_symlink() {
        use std::os::unix::fs::symlink;

        let dir = temp_dir("evict-identity");
        let mut c = Compactor::new(
            CompactConfig {
                spill_threshold_tokens: 50,
                head_chars: 20,
                tail_chars: 10,
                spill_dir: Some(dir.clone()),
                max_spill_bytes: 1500,
                max_spill_files: 1,
                ..CompactConfig::default()
            },
            false,
        );

        let payload = "A".repeat(1000);
        let mut m1 = tool_result(&payload);
        assert_eq!(c.compact_result(&mut m1, "a", false).spilled, 1);
        let p1 = spill_path(text_of(&m1));
        assert!(p1.exists());

        // Replace p1 atomically with a distinct file so the kernel assigns a different inode.
        let replacement = dir.join("replacement-src.txt");
        fs::write(&replacement, b"replacement-file").expect("write replacement");
        fs::rename(&replacement, &p1).expect("rename replacement onto p1");

        let mut m2 = tool_result(&payload);
        assert_eq!(c.compact_result(&mut m2, "b", false).spilled, 1);
        assert!(p1.exists(), "swapped file must not be deleted");
        assert_eq!(fs::read(&p1).expect("read p1"), b"replacement-file");

        // Now replace the current spill with a symlink and trigger another eviction.
        let p2 = spill_path(text_of(&m2));
        let target = dir.join("keep-target.txt");
        fs::write(&target, b"target-data").expect("target");
        fs::remove_file(&p2).expect("remove p2");
        symlink(&target, &p2).expect("symlink p2");

        let mut m3 = tool_result(&payload);
        assert_eq!(c.compact_result(&mut m3, "c", false).spilled, 1);
        assert!(
            fs::symlink_metadata(&p2)
                .expect("meta p2")
                .file_type()
                .is_symlink(),
            "symlink must not be deleted"
        );
        assert!(target.exists(), "symlink target must remain intact");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_large_items_in_one_response_protect_current_spills() {
        let dir = temp_dir("protect-current");
        let mut c = Compactor::new(
            CompactConfig {
                spill_threshold_tokens: 50,
                head_chars: 20,
                tail_chars: 10,
                spill_dir: Some(dir.clone()),
                max_spill_bytes: 5000,
                max_spill_files: 1,
                ..CompactConfig::default()
            },
            false,
        );

        let a = "A".repeat(1000);
        let b = "B".repeat(1000);
        let mut msg = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "content": [
                    {"type": "text", "text": a},
                    {"type": "text", "text": b}
                ]
            }
        });
        let stats = c.compact_result(&mut msg, "multi", false);
        assert_eq!(stats.spilled, 1);
        let first_text = msg["result"]["content"][0]["text"]
            .as_str()
            .expect("first text");
        let second_text = msg["result"]["content"][1]["text"]
            .as_str()
            .expect("second text");
        let first_path = spill_path(first_text);
        assert!(first_path.exists(), "first spill must remain on disk");
        assert_eq!(second_text, b, "second item must stay inline");

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn eviction_counts_retained_files_and_deletes_removable_entries() {
        use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

        let base = temp_dir("retained-len");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&base)
            .expect("base");
        let ro_dir = base.join("1700000000-1234-000000001");
        let rw_dir = base.join("1700000000-1234-000000002");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&ro_dir)
            .expect("ro");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&rw_dir)
            .expect("rw");

        let mk = |path: &Path| {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .expect("create");
            f.write_all(&[b'q'; 100]).expect("write");
        };
        let f_ro = ro_dir.join("0001-a.txt");
        let f_rw1 = rw_dir.join("0002-b.txt");
        let f_rw2 = rw_dir.join("0003-c.txt");
        mk(&f_ro);
        std::thread::sleep(std::time::Duration::from_millis(15));
        mk(&f_rw1);
        std::thread::sleep(std::time::Duration::from_millis(15));
        mk(&f_rw2);

        let mut c = Compactor::new(
            CompactConfig {
                spill_dir: Some(base.clone()),
                max_spill_bytes: 1000,
                max_spill_files: 10,
                ..CompactConfig::default()
            },
            false,
        );
        assert_eq!(c.spilled_files.len(), 3);
        c.cfg.max_spill_files = 2;

        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o500)).expect("chmod 0500");
        let res = c.evict_for(0, &HashSet::new());
        fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o700)).expect("restore 0700");

        assert!(
            res.is_ok(),
            "evicting removable entry should satisfy max_spill_files=2: {res:?}"
        );
        assert!(f_ro.exists(), "unremovable file remains");
        assert!(!f_rw1.exists(), "removable oldest entry must be evicted");
        assert!(f_rw2.exists(), "newest entry remains");
        assert_eq!(c.spilled_files.len(), 2);

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn live_session_lock_prevents_cross_process_eviction() {
        let base = temp_dir("live-session");
        let mut c1 = Compactor::new(
            CompactConfig {
                spill_threshold_tokens: 50,
                head_chars: 20,
                tail_chars: 10,
                spill_dir: Some(base.clone()),
                max_spill_bytes: 5000,
                max_spill_files: 1,
                ..CompactConfig::default()
            },
            false,
        );
        let mut m1 = tool_result(&"A".repeat(1000));
        assert_eq!(c1.compact_result(&mut m1, "one", false).spilled, 1);
        let p1 = spill_path(text_of(&m1));
        assert!(p1.exists());

        // Second active compactor on the same spill_dir must NOT touch c1's locked session.
        let mut c2 = Compactor::new(
            CompactConfig {
                spill_threshold_tokens: 50,
                head_chars: 20,
                tail_chars: 10,
                spill_dir: Some(base.clone()),
                max_spill_bytes: 5000,
                max_spill_files: 1,
                ..CompactConfig::default()
            },
            false,
        );
        assert!(p1.exists(), "c1's live spill must survive c2 startup scan");
        let mut m2 = tool_result(&"B".repeat(1000));
        assert_eq!(c2.compact_result(&mut m2, "two", false).spilled, 1);
        assert!(p1.exists(), "c1's live spill must survive c2 eviction");

        // Once c1 drops (lock released), a new c3 can scan and evict c1's stale spill.
        drop(c1);
        let _c3 = Compactor::new(
            CompactConfig {
                spill_threshold_tokens: 50,
                head_chars: 20,
                tail_chars: 10,
                spill_dir: Some(base.clone()),
                max_spill_bytes: 5000,
                max_spill_files: 0,
                ..CompactConfig::default()
            },
            false,
        );
        assert!(!p1.exists(), "stale spill from exited c1 should be evicted");

        drop(c2);
        let _ = fs::remove_dir_all(&base);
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
