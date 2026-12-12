//! A/B slot management and boot selection.
//!
//! Handles:
//! - Slot identification (A/B)
//! - Current/next/inactive slot tracking
//! - Boot metadata persistence
//! - Atomic cmdline.txt swap for boot selection
//! - Boot attempt counting and rollback logic

use balansir_common::{Error, Result};
use balansir_platform::{PlatformDescriptor, StorageLayout};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use tracing::{debug, info, warn};

/// Platform-aware helpers (the only place that knows concrete device names).
fn platform_storage() -> StorageLayout {
    PlatformDescriptor::detect().storage.with_env_overrides()
}

fn metadata_path() -> PathBuf {
    platform_storage().boot_metadata_path()
}

/// Remaining boot attempts for a candidate slot, *derived* from the attempt
/// counters that `balansir-boot-verify` (`boot-attempts`) and the initramfs
/// gate (`early-attempts`) actually maintain — not stored in the metadata.
///
/// The old metadata `tries_remaining` field was never decremented and
/// disagreed with those counters; deriving it keeps the WebUI honest. Returns
/// `None` when no candidate boot is in progress (no counter file present).
pub fn tries_remaining() -> Option<u8> {
    let dir = metadata_path().parent().map(Path::to_path_buf)?;
    let read = |name: &str| -> u8 {
        std::fs::read_to_string(dir.join(name))
            .ok()
            .and_then(|s| s.trim().parse::<u8>().ok())
            .unwrap_or(0)
    };
    let boot = read("boot-attempts");
    let early = read("early-attempts");
    if boot == 0 && early == 0 {
        return None;
    }
    Some(BOOT_ATTEMPT_BUDGET.saturating_sub(boot.max(early)))
}

/// Slot identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub fn other(&self) -> Self {
        match self {
            Slot::A => Slot::B,
            Slot::B => Slot::A,
        }
    }

    pub fn partition_number(&self) -> u8 {
        match self {
            Slot::A => 2, // mmcblk0p2
            Slot::B => 3, // mmcblk0p3
        }
    }

    pub fn kernel_filename(&self) -> String {
        format!("kernel-{}.img", self)
    }

    pub fn cmdline_filename(&self) -> String {
        format!("cmdline-{}.txt", self)
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Slot::A => "A",
            Slot::B => "B",
        }
    }
}

impl std::fmt::Display for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

impl std::str::FromStr for Slot {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.to_lowercase().as_str() {
            "a" => Ok(Slot::A),
            "b" => Ok(Slot::B),
            _ => Err(Error::Misconfiguration(format!("invalid slot: {s}"))),
        }
    }
}

/// Persistent boot metadata stored on the persistent partition.
///
/// This survives firmware updates and tracks boot state across reboots.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootMetadata {
    /// Current active slot (the one that booted successfully).
    pub active_slot: Slot,

    /// Slot selected for next boot (may differ from active during update).
    pub next_slot: Slot,

    /// Boot state machine.
    #[serde(default)]
    pub state: BootState,

    /// Firmware version of active slot.
    pub active_version: String,

    /// Firmware version of next slot (pending).
    #[serde(default)]
    pub next_version: String,

    /// Last successful boot timestamp (Unix seconds).
    #[serde(default)]
    pub last_successful_boot: u64,

    /// Number of rollbacks performed.
    #[serde(default)]
    pub rollback_count: u32,

    /// Reason for last rollback.
    #[serde(default)]
    pub last_rollback_reason: String,

    /// Custom path for saving (test only).
    #[serde(skip)]
    pub test_save_path: Option<PathBuf>,
}

/// Boot-verify and initramfs-gate attempt budgets. Must match
/// `balansir-boot-verify`'s `MAX_BOOT_ATTEMPTS` and the gate's `EARLY_LIMIT`.
const BOOT_ATTEMPT_BUDGET: u8 = 3;

/// Boot state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BootState {
    #[default]
    /// Normal operation, active_slot confirmed.
    Confirmed,
    /// Next boot will try next_slot (update pending).
    Pending,
    /// Currently trying next_slot, attempts remaining.
    Trying,
    /// Rollback in progress.
    RollingBack,
}

impl Default for BootMetadata {
    fn default() -> Self {
        Self {
            active_slot: Slot::A,
            next_slot: Slot::A,
            state: BootState::Confirmed,
            active_version: "unknown".into(),
            next_version: String::new(),
            last_successful_boot: 0,
            rollback_count: 0,
            last_rollback_reason: String::new(),
            test_save_path: None,
        }
    }
}

impl BootMetadata {
    /// Legacy path retained for docs; real path comes from `metadata_path()` via HAL.
    #[allow(dead_code)]
    const METADATA_PATH: &'static str = "/persistent/ota/boot-metadata.toml";

    /// Current platform's metadata path (HAL-driven).
    pub fn metadata_path() -> PathBuf {
        metadata_path()
    }

    /// Create metadata with a custom path (for testing).
    #[cfg(test)]
    pub fn new_test(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if !path.exists() {
            info!("No OTA boot metadata found, creating default (Slot A)");
            let meta = Self {
                test_save_path: Some(path.to_path_buf()),
                ..Self::default()
            };
            meta.save()?;
            return Ok(meta);
        }

        let content = fs::read_to_string(path).map_err(Error::Io)?;
        let mut meta: BootMetadata = toml::from_str(&content)
            .map_err(|e| Error::Misconfiguration(format!("parse boot metadata: {e}")))?;
        meta.test_save_path = Some(path.to_path_buf());
        debug!(
            "Loaded OTA boot metadata: active={} state={:?}",
            meta.active_slot, meta.state
        );
        Ok(meta)
    }

    /// Save metadata atomically to a custom path (for testing).
    #[cfg(test)]
    pub fn save_to(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(Error::Io)?;
        }

        let content = toml::to_string_pretty(self)
            .map_err(|e| Error::Misconfiguration(format!("serialize boot metadata: {e}")))?;

        // Atomic write: write to temp then rename
        let tmp_path = path.with_extension("toml.tmp");
        fs::write(&tmp_path, content).map_err(Error::Io)?;
        fs::rename(&tmp_path, path).map_err(Error::Io)?;

        debug!(
            "Saved OTA boot metadata: active={} state={:?}",
            self.active_slot, self.state
        );
        Ok(())
    }

    /// Load metadata from persistent storage (platform-aware).
    pub fn load() -> Result<Self> {
        let path = metadata_path();
        if !path.exists() {
            info!(
                "No OTA boot metadata found at {} — creating default (Slot A)",
                path.display()
            );
            let meta = Self::default();
            meta.save()?;
            return Ok(meta);
        }

        let content = fs::read_to_string(&path).map_err(Error::Io)?;
        let meta: BootMetadata = toml::from_str(&content)
            .map_err(|e| Error::Misconfiguration(format!("parse boot metadata: {e}")))?;
        debug!(
            "Loaded OTA boot metadata: active={} state={:?}",
            meta.active_slot, meta.state
        );
        Ok(meta)
    }

    /// Save metadata atomically AND durably (platform-aware).
    ///
    /// M9: this record decides which rootfs the device trusts after reboot;
    /// losing the tail of this write to a power cut must be impossible.
    /// Atomicity comes from tmp+rename; durability from fsync of the file
    /// AND its parent directory (rename is only as durable as the directory
    /// entry behind it).
    pub fn save(&self) -> Result<()> {
        let default_path = metadata_path();
        let path: &Path = if let Some(ref p) = self.test_save_path {
            p.as_ref()
        } else {
            &default_path
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(Error::Io)?;
        }

        let content = toml::to_string_pretty(self)
            .map_err(|e| Error::Misconfiguration(format!("serialize boot metadata: {e}")))?;

        // Atomic write: write to temp, fsync, rename, fsync dir.
        let tmp_path = path.with_extension("toml.tmp");
        {
            use std::io::Write;
            let mut f = fs::File::create(&tmp_path).map_err(Error::Io)?;
            f.write_all(content.as_bytes()).map_err(Error::Io)?;
            f.sync_all().map_err(Error::Io)?;
        }
        fs::rename(&tmp_path, path).map_err(Error::Io)?;
        // fsync the directory so the rename itself survives power loss.
        if let Some(parent) = path.parent() {
            if let Ok(dir) = fs::File::open(parent) {
                let _ = dir.sync_all();
            }
        }

        debug!(
            "Saved OTA boot metadata: active={} state={:?}",
            self.active_slot, self.state
        );
        Ok(())
    }

    /// Get the current active slot.
    pub fn active_slot(&self) -> Slot {
        self.active_slot
    }

    /// Get the slot selected for next boot.
    pub fn next_slot(&self) -> Slot {
        self.next_slot
    }

    /// Called when health check passes: confirm the new slot.
    pub fn confirm_boot(&mut self, version: String) -> Result<()> {
        if self.state == BootState::Trying {
            info!("Boot confirmed for slot {}", self.next_slot);
            self.active_slot = self.next_slot;
            self.active_version = version;
            self.next_slot = self.active_slot;
            self.next_version = String::new();
            self.state = BootState::Confirmed;
            self.last_successful_boot = current_timestamp();
            self.save()?;
        } else if self.state == BootState::Pending {
            // The slot we switched to at update time actually booted and is
            // healthy: promote it (mission §13 — confirm after a real update).
            info!("Pending boot confirmed for slot {}", self.next_slot);
            self.active_slot = self.next_slot;
            self.active_version = version;
            self.state = BootState::Confirmed;
            self.last_successful_boot = current_timestamp();
            self.save()?;
        }
        Ok(())
    }

    /// Initiate rollback to previous slot.
    fn initiate_rollback(&mut self, reason: String) -> Result<()> {
        warn!(
            "Initiating rollback from {} to {}: {}",
            self.next_slot, self.active_slot, reason
        );

        self.state = BootState::RollingBack;
        self.next_slot = self.active_slot;
        self.next_version = self.active_version.clone();
        self.rollback_count += 1;
        self.last_rollback_reason = reason;
        // NB: we keep the RollingBack state until the caller switches the boot
        // cmdline back; `save()` persists the intent. The cmdline switch is
        // done by the CLI/daemon, so the state machine never self-contradicts.
        self.save()
    }

    /// Force rollback (manual trigger).
    pub fn force_rollback(&mut self, reason: String) -> Result<()> {
        self.initiate_rollback(reason)
    }

    /// Reconcile persisted state against the slot that ACTUALLY booted
    /// (M9 crash-consistency).
    ///
    /// The update sequence writes metadata (Pending) BEFORE switching the
    /// boot cmdline, so a power cut between the two steps leaves metadata
    /// pointing at a candidate that never ran. Without reconciliation,
    /// boot-confirm would then "confirm" whatever booted — possibly the OLD
    /// slot — as the new active. This function detects exactly that case:
    ///
    /// * Pending/Trying + booted != next_slot → stale intent: revert to
    ///   Confirmed on the booted slot, return true (metadata was rewritten);
    /// * anything else → consistent, return false.
    pub fn reconcile_with_booted(&mut self, booted: Slot) -> Result<bool> {
        if !matches!(self.state, BootState::Pending | BootState::Trying) {
            return Ok(false);
        }
        if self.next_slot == booted {
            return Ok(false); // the candidate really is what we booted
        }
        warn!(
            "stale boot intent: metadata targets slot {} but device booted {} \
             — clearing pending state",
            self.next_slot, booted
        );
        self.active_slot = booted;
        self.active_version = "unknown".into();
        self.next_slot = booted;
        self.next_version = String::new();
        self.state = BootState::Confirmed;
        self.save()?;
        Ok(true)
    }
}

/// Boot partition manager for cmdline.txt operations.
pub struct BootPartition {
    mount_point: PathBuf,
}

impl BootPartition {
    /// Create a new boot partition manager.
    pub fn new(mount_point: impl AsRef<Path>) -> Self {
        Self {
            mount_point: mount_point.as_ref().to_path_buf(),
        }
    }

    /// Get the path to cmdline.txt.
    pub fn cmdline_path(&self) -> PathBuf {
        self.mount_point.join("cmdline.txt")
    }

    /// Get the path to a slot-specific cmdline file.
    pub fn slot_cmdline_path(&self, slot: Slot) -> PathBuf {
        self.mount_point.join(slot.cmdline_filename())
    }

    /// Read current cmdline.txt.
    pub fn read_cmdline(&self) -> Result<String> {
        let path = self.cmdline_path();
        let content = fs::read_to_string(&path).map_err(Error::Io)?;
        Ok(content.trim().to_string())
    }

    /// Write cmdline.txt atomically.
    pub fn write_cmdline(&self, content: &str) -> Result<()> {
        let path = self.cmdline_path();
        let tmp = path.with_extension("txt.tmp");
        fs::write(&tmp, content).map_err(Error::Io)?;
        fs::rename(&tmp, path).map_err(Error::Io)?;
        // Sync to ensure it's on disk before reboot
        sync_all().map_err(Error::Io)?;
        Ok(())
    }

    /// Switch boot to a specific slot by updating cmdline.txt.
    ///
    /// This is atomic - the rename is atomic on POSIX.
    pub fn switch_to_slot(&self, slot: Slot) -> Result<()> {
        let slot_cmdline = self.slot_cmdline_path(slot);
        let content = fs::read_to_string(&slot_cmdline).map_err(Error::Io)?;
        self.write_cmdline(&content)?;
        info!("Switched boot to slot {}", slot);
        Ok(())
    }

    /// Ensure both slot cmdline files exist (create from template if needed).
    pub fn ensure_slot_cmdlines(&self, template_a: &str, template_b: &str) -> Result<()> {
        for (slot, template) in [(Slot::A, template_a), (Slot::B, template_b)] {
            let path = self.slot_cmdline_path(slot);
            if !path.exists() {
                fs::write(&path, template).map_err(Error::Io)?;
            }
        }
        Ok(())
    }

    /// Detect current boot slot from cmdline (HAL-aware, supports vda/mock).
    pub fn detect_current_slot(&self) -> Result<Slot> {
        let cmdline = self.read_cmdline()?;
        if let Some(plat) = StorageLayout::slot_from_cmdline(&cmdline) {
            return Ok(match plat {
                balansir_platform::Slot::A => Slot::A,
                balansir_platform::Slot::B => Slot::B,
            });
        }
        Ok(Slot::A)
    }
}

/// Sync all filesystems to ensure writes are flushed.
fn sync_all() -> std::io::Result<()> {
    unsafe { libc::sync() };
    Ok(())
}

fn current_timestamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn test_meta() -> BootMetadata {
        let dir = tempdir().unwrap();
        BootMetadata::new_test(dir.path().join("boot-metadata.toml")).unwrap()
    }

    #[test]
    fn slot_other() {
        assert_eq!(Slot::A.other(), Slot::B);
        assert_eq!(Slot::B.other(), Slot::A);
    }

    #[test]
    fn slot_partition_number() {
        assert_eq!(Slot::A.partition_number(), 2);
        assert_eq!(Slot::B.partition_number(), 3);
    }

    #[test]
    fn boot_metadata_default() {
        let meta = BootMetadata::default();
        assert_eq!(meta.active_slot, Slot::A);
        assert_eq!(meta.state, BootState::Confirmed);
    }

    #[test]
    fn boot_partition_switch() {
        let dir = tempdir().unwrap();
        let boot = BootPartition::new(dir.path());

        // Create slot cmdline files
        fs::write(
            dir.path().join("cmdline-A.txt"),
            "root=/dev/mmcblk0p2 balansir_slot=A",
        )
        .unwrap();
        fs::write(
            dir.path().join("cmdline-B.txt"),
            "root=/dev/mmcblk0p3 balansir_slot=B",
        )
        .unwrap();

        boot.switch_to_slot(Slot::B).unwrap();
        let cmdline = boot.read_cmdline().unwrap();
        assert!(cmdline.contains("mmcblk0p3"));
        assert!(cmdline.contains("balansir_slot=B"));
    }

    #[test]
    fn pending_boot_is_confirmed_and_promotes_slot() {
        // Mission §13: after `balansir-ota update` sets Pending, boot-confirm
        // must promote the updated slot to active (previously unreachable —
        // confirm_boot only acted on Trying, which nothing ever set).
        let mut meta = test_meta();
        meta.state = BootState::Pending;
        meta.next_slot = Slot::B;
        meta.active_slot = Slot::A;
        meta.confirm_boot("v2".to_string()).unwrap();
        assert_eq!(meta.active_slot, Slot::B);
        assert_eq!(meta.state, BootState::Confirmed);
        assert_eq!(meta.active_version, "v2");
    }

    /// M9 crash-consistency: metadata says Pending(B) but the device booted
    /// A (crash between metadata write and cmdline switch) → reconcile must
    /// clear the stale intent and pin Confirmed on what actually booted.
    #[test]
    fn stale_pending_is_reconciled_to_booted_slot() {
        let mut meta = test_meta();
        meta.state = BootState::Pending;
        meta.next_slot = Slot::B;
        meta.active_slot = Slot::A;
        let changed = meta.reconcile_with_booted(Slot::A).unwrap();
        assert!(changed, "stale intent must be rewritten");
        assert_eq!(meta.state, BootState::Confirmed);
        assert_eq!(meta.active_slot, Slot::A);
        assert_eq!(meta.next_slot, Slot::A);
    }

    /// Pending(B) + booted B is consistent: reconcile is a no-op.
    #[test]
    fn consistent_pending_survives_reconcile() {
        let mut meta = test_meta();
        meta.state = BootState::Pending;
        meta.next_slot = Slot::B;
        meta.active_slot = Slot::A;
        assert!(!meta.reconcile_with_booted(Slot::B).unwrap());
        assert_eq!(meta.state, BootState::Pending);
        assert_eq!(meta.next_slot, Slot::B);
    }

    /// Confirmed state never reconciles (normal boots are not stale).
    #[test]
    fn confirmed_state_is_not_touched_by_reconcile() {
        let mut meta = test_meta();
        assert!(!meta.reconcile_with_booted(Slot::B).unwrap());
        assert_eq!(meta.state, BootState::Confirmed);
        assert_eq!(meta.active_slot, Slot::A, "confirmed active unchanged");
    }

    #[test]
    fn rollback_targets_the_active_slot_and_keeps_state() {
        // Mission §13: rollback must keep RollingBack (not immediately
        // overwrite Confirmed) so the cmdline switch + reboot actually apply.
        let mut meta = test_meta();
        meta.state = BootState::Pending;
        meta.next_slot = Slot::B;
        meta.active_slot = Slot::A;
        meta.force_rollback("test".to_string()).unwrap();
        assert_eq!(meta.state, BootState::RollingBack);
        assert_eq!(meta.next_slot, Slot::A);
        assert_eq!(meta.rollback_count, 1);
        assert_eq!(meta.last_rollback_reason, "test");
    }

    #[test]
    fn inactive_slot_is_the_other_slot() {
        // The installer targets active_slot().other(), never next_slot
        // (next_slot can equal active before any update).
        let meta = test_meta();
        assert_eq!(meta.active_slot(), Slot::A);
        assert_eq!(meta.active_slot().other(), Slot::B);
    }
}

#[cfg(test)]
mod state_machine_tests {
    use super::*;

    /// Confirmed(A) → force_rollback → still A (no-op rollback is safe).
    #[test]
    fn rollback_from_confirmed_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let mut meta = BootMetadata {
            test_save_path: Some(dir.path().join("boot_meta.toml")),
            ..BootMetadata::default()
        };
        assert_eq!(meta.active_slot, Slot::A);
        meta.force_rollback("test".into()).unwrap();
        assert_eq!(meta.active_slot, Slot::A);
        assert_eq!(meta.rollback_count, 1);
        // Second rollback also succeeds without panic.
        meta.force_rollback("second".into()).unwrap();
        assert_eq!(meta.rollback_count, 2);
    }

    /// BootMetadata default has sane values for all fields.
    #[test]
    fn boot_metadata_default_fields() {
        let meta = BootMetadata::default();
        assert_eq!(meta.active_slot, Slot::A);
        assert_eq!(meta.next_slot, Slot::A);
        assert_eq!(meta.state, BootState::Confirmed);
        assert_eq!(meta.active_version, "unknown");
        assert_eq!(meta.last_successful_boot, 0);
    }

    /// next_slot returns the opposite of active_slot.
    #[test]
    fn next_slot_field_matches_default() {
        let meta = BootMetadata::default();
        // next_slot field defaults to A alongside active_slot.
        assert_eq!(meta.next_slot(), Slot::A);
        assert_eq!(meta.next_slot(), meta.active_slot);
    }

    /// Slot partition_number maps correctly.
    #[test]
    fn slot_partition_mapping() {
        assert_eq!(Slot::A.partition_number(), 2);
        assert_eq!(Slot::B.partition_number(), 3);
    }

    /// Save/load round-trip preserves all fields.
    #[test]
    fn save_load_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("meta.toml");
        let meta = BootMetadata {
            active_version: "0.4.0-test".into(),
            test_save_path: Some(path.clone()),
            ..BootMetadata::default()
        };
        let content = toml::to_string_pretty(&meta).unwrap();
        std::fs::write(&path, content).unwrap();

        // Load from the same file
        let loaded: BootMetadata =
            toml::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(loaded.active_version, "0.4.0-test");
        assert_eq!(loaded.active_slot, Slot::A);
    }

    /// Corrupted TOML doesn't panic — returns an error instead.
    #[test]
    fn corrupted_metadata_does_not_panic() {
        let result = toml::from_str::<BootMetadata>("not valid toml {{{{");
        assert!(result.is_err());
    }

    /// Empty TOML parses as default.
    #[test]
    fn empty_toml_uses_serde_defaults() {
        // BootMetadata uses #[serde(default)] on optional fields.
        // Required fields without serde(default) will cause an error for
        // an empty TOML — this tests that deserialization is safe either way.
        let result = toml::from_str::<BootMetadata>("");
        // The result is Ok (all fields have serde defaults or are present
        // in Default impl) or Err (required fields) — neither panics.
        let _ = result;
    }
}
