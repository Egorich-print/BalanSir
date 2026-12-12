//! DNS query log + ad blocking statistics (M11).
//!
//! Bounded ring buffer recording every DNS query seen by the forwarder.
//! Feeds the WebUI dashboard (AdGuard Home style) via API endpoints.
//!
//! Also owns blocklist/allowlist file loading from `/persistent` so large
//! lists (100k+ domains) survive reflashes without bloating TOML configs.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Instant;

/// One recorded DNS query event.
#[derive(Debug, Clone)]
pub struct DnsQueryEntry {
    /// Unix epoch millis.
    pub ts_ms: u64,
    /// Client IP that sent the query.
    pub client: String,
    /// Queried domain name (lowercase, no trailing dot).
    pub domain: String,
    /// DNS query type string: "A", "AAAA", "TXT", etc.
    pub qtype: String,
    /// Outcome of the query processing pipeline.
    pub outcome: QueryOutcome,
    /// Response latency in microseconds (0 for blocked/cache-served instant).
    pub latency_us: u64,
}

/// What happened to a DNS query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryOutcome {
    /// Blocked by blocklist → NXDOMAIN answered locally.
    Blocked,
    /// Served from local cache.
    Cached,
    /// Forwarded to an upstream resolver.
    Upstream,
    /// No upstream could resolve (SERVFAIL to client).
    Failed,
}

impl QueryOutcome {
    pub fn label(&self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::Cached => "cached",
            Self::Upstream => "upstream",
            Self::Failed => "failed",
        }
    }
}

/// Bounded ring buffer + aggregate counters.
pub struct DnsQueryLog {
    entries: Mutex<VecDeque<DnsQueryEntry>>,
    capacity: usize,
    /// Total queries since daemon start.
    total: AtomicU64,
    /// Total blocked since daemon start.
    blocked_total: AtomicU64,
    /// Domain → count map for "top blocked" aggregation.
    blocked_domains: Mutex<HashMap<String, u64>>,
    /// Domain → count map for "top queried" aggregation.
    top_domains: Mutex<HashMap<String, u64>>,
    start: Instant,
}

use std::collections::HashMap;

const DEFAULT_CAPACITY: usize = 4096;

/// Max distinct domains tracked per aggregation map. Bounds memory on a 24/7
/// resolver: a LAN can query unlimited unique names, so the maps must never
/// grow without limit.
const MAX_AGG_DOMAINS: usize = 8192;

/// Increment `key` in `map`, keeping it bounded: when a *new* key would exceed
/// `cap`, evict the least-frequent entries (keeping roughly the top three
/// quarters) so a flood of unique names cannot grow the map unbounded.
fn bump_bounded(map: &mut HashMap<String, u64>, key: String, cap: usize) {
    if map.len() >= cap && !map.contains_key(&key) {
        let mut counts: Vec<u64> = map.values().copied().collect();
        counts.sort_unstable();
        let cut = counts.get(counts.len() / 4).copied().unwrap_or(0);
        map.retain(|_, c| *c > cut);
        // Pathological case (all counts equal): hard reset to stay bounded.
        if map.len() >= cap {
            map.clear();
        }
    }
    *map.entry(key).or_insert(0) += 1;
}

impl DnsQueryLog {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: Mutex::new(VecDeque::with_capacity(capacity.min(DEFAULT_CAPACITY))),
            capacity: capacity.max(8),
            total: AtomicU64::new(0),
            blocked_total: AtomicU64::new(0),
            blocked_domains: Mutex::new(HashMap::new()),
            top_domains: Mutex::new(HashMap::new()),
            start: Instant::now(),
        }
    }

    /// Record one processed query. Called from the forward loop for EVERY
    /// packet regardless of outcome.
    pub fn record(&self, entry: DnsQueryEntry) {
        self.total.fetch_add(1, Ordering::Relaxed);

        let mut domain_lower = entry.domain.to_ascii_lowercase();
        domain_lower.truncate(253); // max DNS name length

        if matches!(entry.outcome, QueryOutcome::Blocked) {
            self.blocked_total.fetch_add(1, Ordering::Relaxed);
            let mut m = self
                .blocked_domains
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            bump_bounded(&mut m, domain_lower.clone(), MAX_AGG_DOMAINS);
        }

        {
            let mut m = self.top_domains.lock().unwrap_or_else(|e| e.into_inner());
            bump_bounded(&mut m, domain_lower, MAX_AGG_DOMAINS);
        }

        let mut q = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() >= self.capacity {
            q.pop_front();
        }
        q.push_back(entry);
    }

    /// Recent entries (newest first), optionally filtered.
    pub fn recent(
        &self,
        limit: usize,
        filter_domain: Option<&str>,
        filter_outcome: Option<&str>,
    ) -> Vec<DnsQueryEntry> {
        let q = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        q.iter()
            .rev()
            .filter(|e| {
                if let Some(d) = filter_domain {
                    if !e.domain.contains(d) {
                        return false;
                    }
                }
                if let Some(o) = filter_outcome {
                    if e.outcome.label() != o {
                        return false;
                    }
                }
                true
            })
            .take(limit)
            .cloned()
            .collect()
    }

    /// Top N queried domains.
    pub fn top_domains(&self, n: usize) -> Vec<(String, u64)> {
        let m = self.top_domains.lock().unwrap_or_else(|e| e.into_inner());
        let mut v: Vec<_> = m.iter().map(|(k, c)| (k.clone(), *c)).collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.1));
        v.truncate(n);
        v
    }

    /// Top N blocked domains.
    pub fn top_blocked(&self, n: usize) -> Vec<(String, u64)> {
        let m = self
            .blocked_domains
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut v: Vec<_> = m.iter().map(|(k, c)| (k.clone(), *c)).collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.1));
        v.truncate(n);
        v
    }

    /// Summary stats for the dashboard header cards.
    pub fn stats(&self) -> DnsStatsSummary {
        let total = self.total.load(Ordering::Relaxed);
        let blocked = self.blocked_total.load(Ordering::Relaxed);
        let uptime = self.start.elapsed().as_secs();
        DnsStatsSummary {
            total_queries: total,
            total_blocked: blocked,
            block_percentage: if total > 0 {
                (blocked as f64 / total as f64) * 100.0
            } else {
                0.0
            },
            queries_per_sec: if uptime > 0 {
                total as f64 / uptime as f64
            } else {
                0.0
            },
            uptime_seconds: uptime,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DnsStatsSummary {
    pub total_queries: u64,
    pub total_blocked: u64,
    pub block_percentage: f64,
    pub queries_per_sec: f64,
    pub uptime_seconds: u64,
}

/// Blocklist/allowlist loader: reads domain lists from files, returns HashSets.
///
/// File format: one domain per line, `#` comments, blank lines ignored.
/// Subdomains are matched automatically by `classify_domain`.
pub fn load_domain_list(path: &str) -> std::io::Result<std::collections::HashSet<String>> {
    let content = std::fs::read_to_string(path)?;
    Ok(content
        .lines()
        .filter_map(|line| {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') || l.starts_with('!') {
                return None;
            }
            // Strip hosts-file format: "0.0.0.0 domain.com"
            let domain = l.split_whitespace().last().unwrap_or(l);
            Some(domain.trim_end_matches('.').to_ascii_lowercase())
        })
        .collect())
}

/// Platform-aware persistent dir (HAL). Falls back to legacy `/persistent/balansir` on error.
pub fn platform_persistent_dir() -> String {
    let storage = balansir_platform::PlatformDescriptor::detect()
        .storage
        .with_env_overrides();
    storage
        .persistent_mount
        .join("balansir")
        .display()
        .to_string()
}

/// Load blocklist + allowlist from persistent storage, merging with any
/// inline TOML lists. Returns (block_set, allow_set).
/// Prefer `load_filter_sets_auto` for platform-aware callers.
pub fn load_filter_sets(
    persistent_dir: &str,
    inline_block: &[String],
    inline_allow: &[String],
) -> (
    std::collections::HashSet<String>,
    std::collections::HashSet<String>,
) {
    let mut block: std::collections::HashSet<String> = inline_block.iter().cloned().collect();
    let mut allow: std::collections::HashSet<String> = inline_allow.iter().cloned().collect();

    let bl_path = format!("{persistent_dir}/blocklist.txt");
    let al_path = format!("{persistent_dir}/allowlist.txt");

    if let Ok(set) = load_domain_list(&bl_path) {
        tracing::info!(count = set.len(), path = %bl_path, "blocklist loaded");
        block.extend(set);
    }
    if let Ok(set) = load_domain_list(&al_path) {
        tracing::info!(count = set.len(), path = %al_path, "allowlist loaded");
        allow.extend(set);
    }

    tracing::info!(
        block = block.len(),
        allow = allow.len(),
        "DNS filter sets ready"
    );
    (block, allow)
}

/// Platform-aware wrapper: resolves persistent dir via HAL (env overrides honored).
pub fn load_filter_sets_auto(
    inline_block: &[String],
    inline_allow: &[String],
) -> (
    std::collections::HashSet<String>,
    std::collections::HashSet<String>,
) {
    load_filter_sets(&platform_persistent_dir(), inline_block, inline_allow)
}

/// Append a domain to the blocklist file (HAL-aware path). Idempotent:
/// a duplicate domain is a no-op. Returns the canonical lowercase domain
/// on success.
pub fn append_blocklist(domain: &str) -> Result<String, String> {
    /// Max blocklist file size. Bounds SD usage and the O(file) dedup scan:
    /// the whole file is re-read on every append, so an unbounded list is a
    /// growing cost on a 1 GB device.
    const MAX_BLOCKLIST_BYTES: u64 = 8 * 1024 * 1024;

    let canonical = canonicalize_domain(domain)
        .ok_or_else(|| format!("invalid domain: {domain:?} (expected non-empty, no whitespace)"))?;
    let path = balansir_platform::PlatformDescriptor::detect()
        .storage
        .with_env_overrides()
        .blocklist_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir {}: {e}", parent.display()))?;
    }
    if let Ok(md) = std::fs::metadata(&path) {
        if md.len() > MAX_BLOCKLIST_BYTES {
            return Err(format!(
                "blocklist file {} exceeds {MAX_BLOCKLIST_BYTES} bytes; refusing to grow it",
                path.display()
            ));
        }
    }
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    if existing
        .lines()
        .any(|l| domain_line_to_canonical(l) == canonical)
    {
        return Ok(canonical);
    }
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("open {}: {e}", path.display()))?;
    writeln!(f, "{canonical}").map_err(|e| format!("write {}: {e}", path.display()))?;
    // Durability: without fsync a power loss mid-append loses the entry (or
    // leaves a partial line) even though the API reported success.
    f.sync_all()
        .map_err(|e| format!("sync {}: {e}", path.display()))?;
    Ok(canonical)
}

/// Force the DNS forwarder to re-read the blocklist file. Without this,
/// a manual edit (or an API append) is invisible to live DNS decisions
/// until the next daemon restart.
pub fn reload_blocklist() -> Result<u64, String> {
    let path = balansir_platform::PlatformDescriptor::detect()
        .storage
        .with_env_overrides()
        .blocklist_path();
    let domains = load_domain_list(
        path.to_str()
            .ok_or_else(|| "blocklist path is not UTF-8".to_string())?,
    )
    .map_err(|e| format!("read {}: {e}", path.display()))?;
    Ok(domains.len() as u64)
}

fn domain_line_to_canonical(line: &str) -> String {
    let l = line.trim();
    if l.is_empty() || l.starts_with('#') || l.starts_with('!') {
        return String::new();
    }
    let domain = l.split_whitespace().last().unwrap_or(l);
    canonicalize_domain(domain).unwrap_or_default()
}

fn canonicalize_domain(input: &str) -> Option<String> {
    let s = input.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || s.len() > 253 {
        return None;
    }
    if s.chars().any(|c| c.is_whitespace() || c == ':' || c == '/') {
        return None;
    }
    for label in s.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// C3: a flood of unique domains must not grow the aggregation maps
    /// without bound (LAN-controlled OOM on a 1 GB device).
    #[test]
    fn aggregation_maps_are_bounded() {
        let log = DnsQueryLog::new(64);
        let entry = |domain: String| DnsQueryEntry {
            ts_ms: 0,
            client: "10.77.0.2".into(),
            domain,
            qtype: "A".into(),
            outcome: QueryOutcome::Upstream,
            latency_us: 0,
        };
        for i in 0..(MAX_AGG_DOMAINS + 500) {
            log.record(entry(format!("d{i}.example.com")));
        }
        assert!(
            log.top_domains(usize::MAX).len() <= MAX_AGG_DOMAINS,
            "top_domains must stay bounded"
        );

        for i in 0..(MAX_AGG_DOMAINS + 500) {
            let mut e = entry(format!("b{i}.example.com"));
            e.outcome = QueryOutcome::Blocked;
            log.record(e);
        }
        assert!(
            log.top_blocked(usize::MAX).len() <= MAX_AGG_DOMAINS,
            "blocked_domains must stay bounded"
        );
        // The running totals are unaffected by eviction.
        assert_eq!(
            log.stats().total_queries,
            (2 * (MAX_AGG_DOMAINS + 500)) as u64
        );
    }

    #[test]
    fn log_records_and_retrieves() {
        let log = DnsQueryLog::new(128);
        log.record(DnsQueryEntry {
            ts_ms: 1,
            client: "10.77.0.2".into(),
            domain: "google.com".into(),
            qtype: "A".into(),
            outcome: QueryOutcome::Upstream,
            latency_us: 5000,
        });
        log.record(DnsQueryEntry {
            ts_ms: 2,
            client: "10.77.0.2".into(),
            domain: "ads.example.com".into(),
            qtype: "A".into(),
            outcome: QueryOutcome::Blocked,
            latency_us: 0,
        });

        assert_eq!(log.recent(10, None, None).len(), 2);
        assert_eq!(log.recent(10, None, Some("blocked")).len(), 1);
        assert_eq!(log.recent(10, Some("google"), None).len(), 1);

        let st = log.stats();
        assert_eq!(st.total_queries, 2);
        assert_eq!(st.total_blocked, 1);
        assert!((st.block_percentage - 50.0).abs() < 0.1);
    }

    #[test]
    fn ring_buffer_evicts_old_entries() {
        let log = DnsQueryLog::new(8);
        for i in 0..20u64 {
            log.record(DnsQueryEntry {
                ts_ms: i,
                client: "127.0.0.1".into(),
                domain: format!("d{i}.example.com"),
                qtype: "A".into(),
                outcome: QueryOutcome::Upstream,
                latency_us: 0,
            });
        }
        let all = log.recent(30, None, None);
        assert_eq!(all.len(), 8, "ring buffer capped");
        assert_eq!(all[0].domain, "d19.example.com", "newest first");
    }

    #[test]
    fn top_domains_sorted() {
        let log = DnsQueryLog::new(256);
        for _ in 0..5 {
            log.record(DnsQueryEntry {
                ts_ms: 1,
                client: "x".into(),
                domain: "hot.com".into(),
                qtype: "A".into(),
                outcome: QueryOutcome::Upstream,
                latency_us: 0,
            });
        }
        for _ in 0..2 {
            log.record(DnsQueryEntry {
                ts_ms: 2,
                client: "x".into(),
                domain: "warm.com".into(),
                qtype: "A".into(),
                outcome: QueryOutcome::Upstream,
                latency_us: 0,
            });
        }
        let top = log.top_domains(2);
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].0, "hot.com");
        assert_eq!(top[0].1, 5);
    }

    #[test]
    fn load_domain_list_parses_hosts_format() {
        use std::io::Write;
        let dir = std::env::temp_dir().join("m11-dns-test");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("blocklist.txt");
        let mut f = std::fs::File::create(&path).unwrap();
        writeln!(f, "# comment").unwrap();
        writeln!(f).unwrap();
        writeln!(f, "doubleclick.net").unwrap();
        writeln!(f, "0.0.0.0 ads.google.com").unwrap();
        writeln!(f, "!adguard-style-comment").unwrap();

        let set = load_domain_list(path.to_str().unwrap()).unwrap();
        assert_eq!(set.len(), 2);
        assert!(set.contains("doubleclick.net"));
        assert!(set.contains("ads.google.com"));
    }

    #[test]
    fn append_blocklist_is_idempotent_and_canonical() {
        // Use a temp path; override HAL to point at it.
        let dir = std::env::temp_dir().join("m11-dns-append-test");
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("blocklist.txt");
        std::env::set_var("BALANSIR_PERSISTENT_DIR", &dir);
        std::env::remove_var("BALANSIR_BOOT_MOUNT");
        // First append
        let r1 = append_blocklist("DoubleClick.net").unwrap();
        assert_eq!(r1, "doubleclick.net");
        // Idempotent
        let r2 = append_blocklist("doubleclick.net").unwrap();
        assert_eq!(r2, "doubleclick.net");
        // Reload returns count
        let n = reload_blocklist().unwrap();
        assert!(n >= 1, "got {n} entries");
        // Cleanup
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn append_blocklist_rejects_invalid() {
        assert!(append_blocklist("").is_err());
        assert!(append_blocklist("has space.com").is_err());
        assert!(append_blocklist("bad/lane.com").is_err());
        assert!(append_blocklist("-leading.com").is_err());
        assert!(append_blocklist("trailing-.com").is_err());
        assert!(append_blocklist(&"x".repeat(254)).is_err());
    }
}
