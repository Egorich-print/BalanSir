//! Policy-routing (`ip rule`) backend (M3.7/M12, ADR-014).
//!
//! Pairs with the nft `meta mark set N` path: a `Mark`/`Route` policy rule
//! classifies matching flows with a firewall mark, and an `ip rule fwmark N
//! lookup <table>` sends those (and only those) packets through a specific
//! routing table — the mechanism behind per-domain / per-egress routing.
//!
//! The daemon never sends free-form commands: every `ip rule` argument here is
//! a validated integer (`fwmark`, routing table), so there is no injection
//! surface even though the executor shells out to `iproute2`.
//!
//! Security invariants:
//! - arguments are numeric only — never a caller-supplied string;
//! - `table 0` (`unspec`) and `table 255` (`local`) are rejected: routing
//!   policy must never hijack the kernel's local table;
//! - the record-only backend is the default, so a build without a privileged
//!   `ip` never pretends a kernel change happened.

use async_trait::async_trait;

/// `table 255` is the kernel's `local` table — policy routing must not touch it.
const RESERVED_LOCAL_TABLE: u32 = 255;

/// Validate a `(fwmark, table)` pair before touching the kernel.
///
/// Both must be non-zero (0 means "unmarked"/"unspec"). `table 255` is the
/// kernel `local` table and is reserved.
pub fn validate_rule(fwmark: u32, table: u32) -> Result<(), String> {
    if fwmark == 0 {
        return Err("ip rule: fwmark 0 means unmarked".into());
    }
    if table == 0 {
        return Err("ip rule: table 0 (unspec) is not routable".into());
    }
    if table == RESERVED_LOCAL_TABLE {
        return Err("ip rule: table 255 (local) is reserved by the kernel".into());
    }
    Ok(())
}

/// Render the `ip` argv for a rule operation. Pure and unit-tested: the
/// executor passes these straight to `Command::new(ip)` with no shell.
pub fn render_args(op: &str, fwmark: u32, table: u32) -> Vec<String> {
    vec![
        "rule".to_string(),
        op.to_string(),
        "fwmark".to_string(),
        fwmark.to_string(),
        "lookup".to_string(),
        table.to_string(),
    ]
}

/// Parse a `fwmark` token as printed by `ip rule show` (hex `0x64` or decimal).
fn parse_fwmark(token: &str) -> Option<u32> {
    match token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
    {
        Some(hex) => u32::from_str_radix(hex, 16).ok(),
        None => token.parse::<u32>().ok(),
    }
}

/// Extract `(fwmark, table)` from one `ip rule show` line (if it is a fwmark
/// rule). Ignores the priority prefix and any `from all` selector.
pub fn parse_rule_line(line: &str) -> Option<(u32, u32)> {
    let mut fwmark = None;
    let mut table = None;
    let mut prev = "";
    for word in line.split_whitespace() {
        match prev {
            "fwmark" => fwmark = parse_fwmark(word),
            "lookup" => table = word.parse::<u32>().ok(),
            _ => {}
        }
        prev = word;
    }
    Some((fwmark?, table?))
}

/// Install/remove/inspect `ip rule` entries that bind a fwmark to a table.
#[async_trait]
pub trait IpRuleBackend: Send + Sync {
    /// Install (idempotently) `fwmark <fwmark> lookup <table>`.
    async fn add_rule(&self, fwmark: u32, table: u32) -> Result<(), String>;
    /// Remove the matching rule (no-op success when absent).
    async fn del_rule(&self, fwmark: u32, table: u32) -> Result<(), String>;
    /// Whether the rule is currently installed.
    async fn has_rule(&self, fwmark: u32, table: u32) -> Result<bool, String>;
}

/// In-memory backend: records intent without touching the host. Default for
/// tests and non-privileged builds, so the executor reports requested state
/// honestly instead of claiming a kernel change.
#[derive(Default)]
pub struct RecordOnlyIpRuleBackend {
    rules: std::sync::Mutex<Vec<(u32, u32)>>,
}

impl RecordOnlyIpRuleBackend {
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl IpRuleBackend for RecordOnlyIpRuleBackend {
    async fn add_rule(&self, fwmark: u32, table: u32) -> Result<(), String> {
        validate_rule(fwmark, table)?;
        let mut rules = self.rules.lock().unwrap_or_else(|e| e.into_inner());
        if !rules.contains(&(fwmark, table)) {
            rules.push((fwmark, table));
        }
        Ok(())
    }
    async fn del_rule(&self, fwmark: u32, table: u32) -> Result<(), String> {
        let mut rules = self.rules.lock().unwrap_or_else(|e| e.into_inner());
        rules.retain(|r| *r != (fwmark, table));
        Ok(())
    }
    async fn has_rule(&self, fwmark: u32, table: u32) -> Result<bool, String> {
        Ok(self
            .rules
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .contains(&(fwmark, table)))
    }
}

/// Real backend: drives `ip rule` via the resolved `ip` binary.
pub struct IpRuleCliBackend;

impl IpRuleCliBackend {
    fn run(&self, args: &[String]) -> Result<String, String> {
        let bin = balansir_common::paths::resolve_bin("ip")
            .ok_or_else(|| "ip binary not found".to_string())?;
        let out = std::process::Command::new(bin)
            .args(args)
            .output()
            .map_err(|e| format!("failed to run ip: {e}"))?;
        if out.status.success() {
            Ok(String::from_utf8_lossy(&out.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    }
}

#[async_trait]
impl IpRuleBackend for IpRuleCliBackend {
    async fn add_rule(&self, fwmark: u32, table: u32) -> Result<(), String> {
        validate_rule(fwmark, table)?;
        // `ip rule add` is not idempotent (adding twice creates duplicates), so
        // check first — re-applying the same policy must converge.
        if self.has_rule(fwmark, table).await? {
            return Ok(());
        }
        self.run(&render_args("add", fwmark, table)).map(|_| ())
    }

    async fn del_rule(&self, fwmark: u32, table: u32) -> Result<(), String> {
        // Deleting an absent rule errors; a rollback must still converge.
        if !self.has_rule(fwmark, table).await? {
            return Ok(());
        }
        self.run(&render_args("del", fwmark, table)).map(|_| ())
    }

    async fn has_rule(&self, fwmark: u32, table: u32) -> Result<bool, String> {
        let out = self.run(&["rule".to_string(), "show".to_string()])?;
        Ok(out
            .lines()
            .filter_map(parse_rule_line)
            .any(|(f, t)| f == fwmark && t == table))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_and_reserved_tables() {
        assert!(validate_rule(0, 100).is_err(), "fwmark 0 is unmarked");
        assert!(validate_rule(100, 0).is_err(), "table 0 is unspec");
        assert!(validate_rule(100, 255).is_err(), "table 255 is local");
        assert!(validate_rule(100, 100).is_ok());
        assert!(validate_rule(100, 254).is_ok(), "main table is allowed");
    }

    #[test]
    fn renders_numeric_argv_only() {
        let add = render_args("add", 100, 200);
        assert_eq!(add, vec!["rule", "add", "fwmark", "100", "lookup", "200"]);
        let del = render_args("del", 1, 2);
        assert_eq!(del, vec!["rule", "del", "fwmark", "1", "lookup", "2"]);
    }

    #[test]
    fn parses_ip_rule_show_lines() {
        // Typical `ip rule show` output for a fwmark policy rule.
        assert_eq!(
            parse_rule_line("100:\tfrom all fwmark 0x64 lookup 100"),
            Some((100, 100))
        );
        // Decimal fwmark variant.
        assert_eq!(
            parse_rule_line("100:\tfrom all fwmark 100 lookup 200"),
            Some((100, 200))
        );
        // Non-fwmark default rules yield nothing.
        assert_eq!(parse_rule_line("32766:\tfrom all lookup main"), None);
        assert_eq!(parse_rule_line("0:\tfrom all lookup local"), None);
    }

    #[tokio::test]
    async fn record_only_roundtrip_is_idempotent() {
        let backend = RecordOnlyIpRuleBackend::new();
        assert!(!backend.has_rule(100, 100).await.unwrap());

        backend.add_rule(100, 100).await.unwrap();
        backend.add_rule(100, 100).await.unwrap(); // idempotent
        assert!(backend.has_rule(100, 100).await.unwrap());

        backend.del_rule(100, 100).await.unwrap();
        backend.del_rule(100, 100).await.unwrap(); // idempotent
        assert!(!backend.has_rule(100, 100).await.unwrap());
    }

    #[tokio::test]
    async fn record_only_rejects_invalid() {
        let backend = RecordOnlyIpRuleBackend::new();
        assert!(backend.add_rule(0, 100).await.is_err());
        assert!(backend.add_rule(100, 255).await.is_err());
    }
}
