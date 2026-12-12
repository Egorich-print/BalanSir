//! System information provider abstraction (HAL).
//!
//! The daemon reads `/proc` directly in many places. This trait lets tests and
//! alternative platforms (containers, mocks, constrained boards) supply their
//! own data without touching the real filesystem.
//!
//! The default impl (`LinuxSystemInfo`) reads the real `/proc` files; `MockSystemInfo`
//! returns canned data for unit tests.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CpuSample {
    pub idle: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SystemInfo {
    pub cpu: Option<CpuSample>,
    pub mem_used_mb: Option<u64>,
    pub mem_total_mb: Option<u64>,
    pub load: Option<(f64, f64, f64)>,
    pub uptime_secs: Option<u64>,
}

/// A single row from a mount table (`/proc/mounts` or equivalent).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountEntry {
    pub device: String,
    pub mount_point: String,
    pub fstype: String,
}

pub trait SystemInfoProvider: Send + Sync {
    fn cpu_sample(&self) -> Option<CpuSample>;
    fn mem_info(&self) -> Option<(u64, u64)>;
    fn load_averages(&self) -> Option<(f64, f64, f64)>;
    fn uptime_secs(&self) -> Option<u64>;
    fn read_proc_mounts(&self) -> Option<String>;
    fn mounts(&self) -> Option<Vec<MountEntry>>;
}

#[derive(Debug, Default)]
pub struct LinuxSystemInfo;

impl SystemInfoProvider for LinuxSystemInfo {
    fn cpu_sample(&self) -> Option<CpuSample> {
        let raw = std::fs::read_to_string("/proc/stat").ok()?;
        let line = raw.lines().next()?;
        let mut fields = line.split_whitespace();
        if fields.next() != Some("cpu") {
            return None;
        }
        let values: Vec<u64> = fields.filter_map(|f| f.parse().ok()).take(8).collect();
        if values.len() < 8 {
            return None;
        }
        let idle = values[3] + values[4];
        let total: u64 = values.iter().sum();
        Some(CpuSample { idle, total })
    }

    fn mem_info(&self) -> Option<(u64, u64)> {
        let raw = std::fs::read_to_string("/proc/meminfo").ok()?;
        let mut total = 0u64;
        let mut available = 0u64;
        for line in raw.lines() {
            let mut parts = line.split_whitespace();
            match parts.next() {
                Some("MemTotal:") => total = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0),
                Some("MemAvailable:") => {
                    available = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0)
                }
                _ => {}
            }
        }
        if total == 0 {
            return None;
        }
        let total_mb = total / 1024;
        let available_mb = available / 1024;
        Some((total_mb.saturating_sub(available_mb), total_mb))
    }

    fn load_averages(&self) -> Option<(f64, f64, f64)> {
        let raw = std::fs::read_to_string("/proc/loadavg").ok()?;
        let mut f = raw.split_whitespace();
        Some((
            f.next()?.parse().ok()?,
            f.next()?.parse().ok()?,
            f.next()?.parse().ok()?,
        ))
    }

    fn uptime_secs(&self) -> Option<u64> {
        let raw = std::fs::read_to_string("/proc/uptime").ok()?;
        Some(raw.split_whitespace().next()?.parse::<f64>().ok()? as u64)
    }

    fn read_proc_mounts(&self) -> Option<String> {
        std::fs::read_to_string("/proc/mounts").ok()
    }

    fn mounts(&self) -> Option<Vec<MountEntry>> {
        let raw = self.read_proc_mounts()?;
        Some(parse_mount_table(&raw))
    }
}

/// Parse a `/proc/mounts`-format mount table into `MountEntry` rows.
///
/// Exposed for tests and non-Linux callers that supply an alternate table.
pub fn parse_mount_table(raw: &str) -> Vec<MountEntry> {
    raw.lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            // device, mount point, fstype, (options, dump, pass)
            if parts.len() < 3 {
                return None;
            }
            Some(MountEntry {
                device: parts[0].to_string(),
                mount_point: parts[1].to_string(),
                fstype: parts[2].to_string(),
            })
        })
        .collect()
}

#[derive(Debug, Clone)]
pub struct MockSystemInfo {
    pub cpu: Option<CpuSample>,
    pub mem: Option<(u64, u64)>,
    pub load: Option<(f64, f64, f64)>,
    pub uptime: Option<u64>,
    pub mounts: Option<Vec<MountEntry>>,
}

impl Default for MockSystemInfo {
    fn default() -> Self {
        Self {
            cpu: Some(CpuSample {
                idle: 100,
                total: 200,
            }),
            mem: Some((512, 1024)),
            load: Some((0.5, 0.4, 0.3)),
            uptime: Some(3600),
            mounts: None,
        }
    }
}

impl SystemInfoProvider for MockSystemInfo {
    fn cpu_sample(&self) -> Option<CpuSample> {
        self.cpu.clone()
    }
    fn mem_info(&self) -> Option<(u64, u64)> {
        self.mem
    }
    fn load_averages(&self) -> Option<(f64, f64, f64)> {
        self.load
    }
    fn uptime_secs(&self) -> Option<u64> {
        self.uptime
    }
    fn read_proc_mounts(&self) -> Option<String> {
        Some(String::new())
    }
    fn mounts(&self) -> Option<Vec<MountEntry>> {
        self.mounts
            .clone()
            .or_else(|| self.read_proc_mounts().as_deref().map(parse_mount_table))
    }
}

pub fn cpu_percent(prev: &CpuSample, cur: &CpuSample) -> f64 {
    let total = cur.total.saturating_sub(prev.total);
    if total == 0 {
        return 0.0;
    }
    let idle = cur.idle.saturating_sub(prev.idle);
    let used = total.saturating_sub(idle);
    (used as f64 / total as f64) * 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_is_deterministic() {
        let m = MockSystemInfo::default();
        assert_eq!(m.cpu_sample().unwrap().total, 200);
        assert_eq!(m.mem_info(), Some((512, 1024)));
        assert_eq!(m.load_averages(), Some((0.5, 0.4, 0.3)));
    }

    #[test]
    fn cpu_percent_math() {
        let a = CpuSample {
            idle: 100,
            total: 200,
        };
        let b = CpuSample {
            idle: 150,
            total: 300,
        };
        let pct = cpu_percent(&a, &b);
        assert!((pct - 50.0).abs() < 0.01);
    }
}
