//! Lightweight `/proc` readers for the live dashboard metrics.
//!
//! Deliberately small and allocation-light for low-memory targets: one file
//! read per metric group per refresh, no external collectors, no retained
//! history. CPU utilization is computed from deltas between the previous
//! and current `/proc/stat` samples (the caller keeps the previous sample).

use balansir_common::subsystems::FilesystemInfo;
use balansir_platform::{LinuxSystemInfo, MountEntry, SystemInfoProvider};
use libc;
use std::time::Duration;
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuSample {
    pub idle: u64,
    pub total: u64,
}

impl From<balansir_platform::sysinfo::CpuSample> for CpuSample {
    fn from(v: balansir_platform::sysinfo::CpuSample) -> Self {
        Self {
            idle: v.idle,
            total: v.total,
        }
    }
}
impl From<CpuSample> for balansir_platform::sysinfo::CpuSample {
    fn from(v: CpuSample) -> Self {
        Self {
            idle: v.idle,
            total: v.total,
        }
    }
}

/// Read the aggregate CPU sample from `/proc/stat`.
pub fn read_cpu_sample() -> Option<CpuSample> {
    let raw = std::fs::read_to_string("/proc/stat").ok()?;
    let line = raw.lines().next()?;
    let mut fields = line.split_whitespace();
    if fields.next() != Some("cpu") {
        return None;
    }
    let values: Vec<u64> = fields
        .filter_map(|f| f.parse::<u64>().ok())
        .take(8)
        .collect();
    if values.len() < 8 {
        return None;
    }
    // idle = idle + iowait; total = sum of all 8 fields.
    let idle = values[3] + values[4];
    let total: u64 = values.iter().sum();
    Some(CpuSample { idle, total })
}

/// CPU utilization percent between two samples, handling counter wrap.
pub fn cpu_percent(prev: &CpuSample, cur: &CpuSample) -> f64 {
    let total = cur.total.saturating_sub(prev.total);
    if total == 0 {
        return 0.0;
    }
    let idle = cur.idle.saturating_sub(prev.idle);
    let used = total.saturating_sub(idle);
    (used as f64 / total as f64) * 100.0
}

/// Memory in use (used = total - available, from `/proc/meminfo`).
pub fn mem_used_mb() -> Option<(u64, u64)> {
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

/// Load averages from `/proc/loadavg` (first three fields).
pub fn load_averages() -> Option<(f64, f64, f64)> {
    let raw = std::fs::read_to_string("/proc/loadavg").ok()?;
    let mut fields = raw.split_whitespace();
    let l1 = fields.next()?.parse().ok()?;
    let l5 = fields.next()?.parse().ok()?;
    let l15 = fields.next()?.parse().ok()?;
    Some((l1, l5, l15))
}

/// System uptime in seconds from `/proc/uptime`.
pub fn uptime_secs() -> Option<u64> {
    let raw = std::fs::read_to_string("/proc/uptime").ok()?;
    let secs = raw.split_whitespace().next()?.parse::<f64>().ok()?;
    Some(secs as u64)
}

/// HAL-aware variant — accepts any `SystemInfoProvider` (Linux real or Mock for tests).
/// This is the platform-agnostic entry point; `system_stats()` below delegates to `LinuxSystemInfo`.
pub fn system_stats_with_provider(
    prev_cpu: Option<&CpuSample>,
    provider: &dyn SystemInfoProvider,
) -> Option<(balansir_common::subsystems::SystemStats, CpuSample)> {
    let cur_p = provider.cpu_sample()?;
    let cur = CpuSample {
        idle: cur_p.idle,
        total: cur_p.total,
    };
    let (mem_used, mem_total) = provider.mem_info()?;
    let (l1, l5, l15) = provider.load_averages()?;
    let up = provider.uptime_secs().unwrap_or(0);
    let cpu = match prev_cpu {
        Some(prev) => cpu_percent(prev, &cur),
        None => 0.0,
    };
    let filesystems = provider
        .mounts()
        .map(|entries| filesystems_from_entries(&entries))
        .unwrap_or_default();
    let stats = balansir_common::subsystems::SystemStats {
        cpu_percent: cpu.round(),
        mem_used_mb: mem_used,
        mem_total_mb: mem_total,
        load1: l1,
        load5: l5,
        load15: l15,
        uptime_secs: up,
        filesystems,
    };
    Some((stats, cur))
}

/// A full system stats sample; `None` when `/proc` is not available (non-Linux
/// or restricted sandbox). Delegates to `LinuxSystemInfo` via HAL.
pub fn system_stats(
    prev_cpu: Option<&CpuSample>,
) -> Option<(balansir_common::subsystems::SystemStats, CpuSample)> {
    system_stats_with_provider(prev_cpu, &LinuxSystemInfo)
}

/// Compute bits/sec between two counter samples separated by `elapsed`.
pub fn rate_bps(prev: u64, cur: u64, elapsed: Duration) -> u64 {
    let elapsed_ms = elapsed.as_millis();
    if elapsed_ms == 0 {
        return 0;
    }
    let delta = cur.saturating_sub(prev);
    // bytes per second * 8 → bits/sec
    ((delta as u128) * 8000 / elapsed_ms) as u64
}

/// Read filesystem usage from the live `/proc/mounts` table using `statfs`.
/// Legacy direct reader; the HAL-aware path is `system_stats_with_provider`.
pub fn read_filesystems() -> Option<Vec<FilesystemInfo>> {
    let provider = LinuxSystemInfo;
    provider
        .mounts()
        .map(|entries| filesystems_from_entries(&entries))
}

/// Build `FilesystemInfo` rows from parsed mount entries, probing each real
/// mount point with `statfs`. Virtual filesystems and pseudo mount points
/// are skipped; entries whose statfs fails (unreachable / fake path) are
/// dropped without aborting the rest.
pub fn filesystems_from_entries(entries: &[MountEntry]) -> Vec<FilesystemInfo> {
    let mut filesystems = Vec::new();

    for entry in entries {
        // Skip virtual filesystems
        let skip_fstypes = [
            "proc",
            "sysfs",
            "devtmpfs",
            "devpts",
            "tmpfs",
            "cgroup",
            "cgroup2",
            "autofs",
            "pstore",
            "efivarfs",
            "hugetlbfs",
            "mqueue",
            "debugfs",
            "tracefs",
            "configfs",
            "fusectl",
            "rpc_pipefs",
            "nfsd",
            "binfmt_misc",
            "nsfs",
            "overlay",
            "squashfs",
        ];
        if skip_fstypes.contains(&entry.fstype.as_str()) {
            continue;
        }

        let mount_point = entry.mount_point.as_str();
        // Skip mount points under /sys, /proc, /run, /dev (except root /dev)
        if mount_point.starts_with("/sys") || mount_point.starts_with("/proc") {
            continue;
        }
        if mount_point.starts_with("/run") && !mount_point.starts_with("/run/media") {
            continue;
        }
        if mount_point.starts_with("/dev") && mount_point != "/dev" {
            continue;
        }

        // Use statfs to get filesystem usage
        let mount_point_cstr = match std::ffi::CString::new(mount_point) {
            Ok(c) => c,
            Err(_) => continue,
        };
        let mut stat: libc::statfs = unsafe { std::mem::zeroed() };
        unsafe {
            if libc::statfs(mount_point_cstr.as_ptr(), &mut stat) != 0 {
                continue;
            }
        }

        // statfs returns blocks, not bytes. Convert to MB.
        // f_bsize is i64 on Linux, u64 on macOS; always cast to u64.
        let bsize = stat.f_bsize as u64;
        let total_mb = stat.f_blocks.saturating_mul(bsize) / 1_048_576;
        let free_mb = stat.f_bavail.saturating_mul(bsize) / 1_048_576;
        let used_mb = total_mb.saturating_sub(free_mb);
        let usage_percent = if total_mb > 0 {
            ((total_mb - free_mb) as f64 / total_mb as f64) * 100.0
        } else {
            0.0
        };

        filesystems.push(FilesystemInfo {
            mount_point: mount_point.to_string(),
            total_mb,
            used_mb,
            available_mb: free_mb,
            usage_percent,
            fstype: entry.fstype.clone(),
        });
    }

    filesystems
}

#[test]
fn cpu_percent_is_reasonable() {
    let prev = CpuSample {
        idle: 1000,
        total: 2000,
    };
    let cur = CpuSample {
        idle: 1100,
        total: 2200,
    };
    // used = 100, total delta = 200 → 50%
    let pct = cpu_percent(&prev, &cur);
    assert!((pct - 50.0).abs() < 0.01);

    // No progress → 0% (not NaN).
    assert_eq!(cpu_percent(&prev, &prev), 0.0);
}

#[test]
fn cpu_percent_handles_wrap() {
    let prev = CpuSample {
        idle: u64::MAX - 10,
        total: u64::MAX,
    };
    let cur = CpuSample { idle: 5, total: 20 };
    // saturating deltas keep the result finite.
    let pct = cpu_percent(&prev, &cur);
    assert!(pct.is_finite() && (0.0..=100.0).contains(&pct));
}

#[test]
fn rate_computation() {
    let elapsed = Duration::from_secs(2);
    // 125000 bytes in 2s → 500000 bits/s
    assert_eq!(rate_bps(0, 125_000, elapsed), 500_000);
    assert_eq!(rate_bps(100, 50, elapsed), 0); // counter reset → 0
    assert_eq!(rate_bps(1000, 1000, Duration::ZERO), 0);
}

#[test]
#[cfg(target_os = "linux")]
fn proc_readers_work_on_linux() {
    // These may fail in restricted sandboxes without /proc — probe gently.
    if let (Some(mem), Some(load), Some(up)) = (mem_used_mb(), load_averages(), uptime_secs()) {
        assert!(mem.0 <= mem.1);
        assert!(up > 0);
        assert!(load.0.is_finite());
    }
}

#[test]
fn system_stats_with_mock_is_deterministic() {
    let mock = balansir_platform::MockSystemInfo {
        cpu: Some(balansir_platform::sysinfo::CpuSample {
            idle: 100,
            total: 200,
        }),
        mem: Some((400, 1000)),
        load: Some((0.7, 0.5, 0.3)),
        uptime: Some(1234),
        mounts: None,
    };
    let (stats, cur) = system_stats_with_provider(None, &mock).expect("mock stats");
    assert_eq!(stats.mem_used_mb, 400);
    assert_eq!(stats.mem_total_mb, 1000);
    assert_eq!(stats.uptime_secs, 1234);
    assert_eq!(cur.total, 200);
    // Second sample shows CPU % calculation via provider deltas.
    let prev = CpuSample {
        idle: 50,
        total: 100,
    };
    let (stats2, _) = system_stats_with_provider(Some(&prev), &mock).expect("mock stats2");
    assert!(stats2.cpu_percent.is_finite());
}

#[test]
fn filesystems_from_entries_skips_virtual_and_unreachable() {
    use balansir_platform::MountEntry;
    let entries = vec![
        MountEntry {
            device: "/dev/root".into(),
            mount_point: "/".into(),
            fstype: "squashfs".into(),
        },
        MountEntry {
            device: "tmpfs".into(),
            mount_point: "/tmp".into(),
            fstype: "tmpfs".into(),
        },
        MountEntry {
            device: "none".into(),
            mount_point: "/sys".into(),
            fstype: "sysfs".into(),
        },
        MountEntry {
            device: "/dev/loop0".into(),
            mount_point: "/data".into(),
            fstype: "ext4".into(),
        },
    ];
    let fs = filesystems_from_entries(&entries);
    // squashfs / tmpfs / sysfs all skipped; /data is a fake mount point →
    // statfs fails on non-Linux (macOS dev) and is dropped, not fatal.
    assert!(fs.iter().all(|f| !f.fstype.is_empty()));
    assert!(fs.iter().all(|f| f.mount_point != "/tmp"));
    assert!(fs.iter().all(|f| f.fstype != "squashfs"));
    assert!(fs.iter().all(|f| f.fstype != "sysfs"));
}

#[test]
fn filesystems_from_entries_empty_is_empty() {
    let fs = filesystems_from_entries(&[]);
    assert!(fs.is_empty());
}

#[test]
fn mock_mounts_flow_through_system_stats() {
    use balansir_platform::MountEntry;
    let mock = balansir_platform::MockSystemInfo {
        cpu: Some(balansir_platform::sysinfo::CpuSample {
            idle: 100,
            total: 200,
        }),
        mem: Some((400, 1000)),
        load: Some((0.7, 0.5, 0.3)),
        uptime: Some(1234),
        mounts: Some(vec![MountEntry {
            device: "/dev/loop0".into(),
            mount_point: "/".into(),
            fstype: "squashfs".into(),
        }]),
    };
    let (stats, _) = system_stats_with_provider(None, &mock).expect("mock stats");
    // squashfs is a virtual fstype → filtered out, no filesystems reported.
    assert!(stats.filesystems.is_empty());
}
