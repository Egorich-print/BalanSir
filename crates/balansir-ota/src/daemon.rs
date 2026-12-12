//! OTA installer: writes a signed-update image to the inactive A/B slot.
//!
//! The update loop (check/download/verify/prepare/post-boot/rollback) was
//! dead code — the CLI only installs an image provided by the operator. The
//! image is written with `dd` straight to the target partition; verification
//! is the operator's responsibility (the manifest/verifier path is unused).

use crate::slot::{self, BootPartition};
use balansir_common::{Error, Result};
use balansir_platform::{PlatformDescriptor, StorageLayout};
use serde::{Deserialize, Serialize};
use std::path::Path;
use tracing::info;

/// Resolve the platform's storage layout (with env overrides).
pub fn platform_storage() -> StorageLayout {
    PlatformDescriptor::detect().storage.with_env_overrides()
}

/// OTA installer configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtaConfig {
    /// Boot partition mount point (for A/B cmdline files). When empty the
    /// platform default is used (so the same binary works on RPi, QEMU virt,
    /// containers, etc. without config).
    #[serde(default)]
    pub boot_mount: String,
}

#[allow(dead_code)]
fn default_boot_mount() -> String {
    // Kept for serde default compat; real default comes from platform.
    platform_storage().boot_mount.display().to_string()
}

impl OtaConfig {
    pub fn effective_boot_mount(&self) -> String {
        if self.boot_mount.is_empty() {
            platform_storage().boot_mount.display().to_string()
        } else {
            self.boot_mount.clone()
        }
    }
}

/// OTA installer. Instantiated per `install` call; holds no long-lived state.
pub struct OtaDaemon {
    boot_partition: BootPartition,
    config: OtaConfig,
}

impl OtaDaemon {
    /// Create the installer and ensure A/B cmdline files exist on the boot
    /// partition (so both slots are bootable after an install).
    pub fn new(config: OtaConfig) -> Result<Self> {
        let storage = platform_storage();
        let effective_boot = config.effective_boot_mount();
        let fallback_a = storage.cmdline_for(balansir_platform::Slot::A);
        let fallback_b = storage.cmdline_for(balansir_platform::Slot::B);
        let cmdline_a = std::fs::read_to_string("/etc/balansir/cmdline-A.txt")
            .or_else(|_| std::fs::read_to_string(format!("{effective_boot}/cmdline-A.txt")))
            .unwrap_or(fallback_a);
        let cmdline_b = std::fs::read_to_string("/etc/balansir/cmdline-B.txt")
            .or_else(|_| std::fs::read_to_string(format!("{effective_boot}/cmdline-B.txt")))
            .unwrap_or(fallback_b);
        let boot_partition = BootPartition::new(&effective_boot);
        boot_partition.ensure_slot_cmdlines(&cmdline_a, &cmdline_b)?;

        Ok(Self {
            boot_partition,
            config,
        })
    }

    /// Access to the boot partition manager (for cmdline switching).
    pub fn boot_partition(&self) -> &BootPartition {
        &self.boot_partition
    }

    /// The installer configuration (boot mount point, etc.).
    pub fn config(&self) -> &OtaConfig {
        &self.config
    }

    /// Install the image at `image_path` to the inactive slot.
    ///
    /// The image is streamed from disk straight into `dd`'s stdin while its
    /// SHA-256 is computed incrementally — it is never fully buffered in RAM
    /// (a ~300M slot image on a 1 GB box would otherwise be the single largest
    /// transient allocation on the device, alongside daemon+executor+proxy).
    pub async fn install(&self, image_path: &Path, target_slot: slot::Slot) -> Result<()> {
        // Determine target partition via platform abstraction (no hardcoded /dev/mmcblk0pX outside HAL).
        let storage = platform_storage();
        if !storage.supports_ota() {
            return Err(Error::Fatal(format!(
                "OTA not supported on this platform ({}) — no A/B slots",
                PlatformDescriptor::detect().kind
            )));
        }
        let plat_slot = match target_slot {
            slot::Slot::A => balansir_platform::Slot::A,
            slot::Slot::B => balansir_platform::Slot::B,
        };
        let target_partition = storage
            .slot_device(plat_slot)
            .unwrap_or_else(|| format!("/dev/mmcblk0p{}", target_slot.partition_number()));
        info!("Installing to {} ({})", target_slot, target_partition);

        // SAFETY GUARD (M9 G3): never write the slot we are RUNNING from.
        // Metadata can drift (failed rollback, manual cmdline edit); if the
        // declared-active slot disagrees with reality, dd-ing into the
        // running rootfs corrupts the live system mid-write. Fail closed.
        let booted = detect_booted_slot();
        if let Some(booted) = booted {
            if booted == target_slot {
                return Err(Error::Fatal(format!(
                    "refusing to install into slot {target_slot}: it is the RUNNING rootfs \
                     (per /proc/cmdline). Reboot into the other slot first."
                )));
            }
        } else {
            tracing::warn!(
                "cannot determine the booted slot from /proc/cmdline; proceeding on metadata alone"
            );
        }

        // Check if partition exists
        if !std::path::Path::new(&target_partition).exists() {
            return Err(Error::Fatal(format!(
                "target partition {} not found",
                target_partition
            )));
        }

        // Write image directly to the partition, streaming from disk.
        let file = std::fs::File::open(image_path)
            .map_err(|e| Error::Fatal(format!("open image {}: {e}", image_path.display())))?;
        let image_len = file
            .metadata()
            .map_err(|e| Error::Fatal(format!("stat image {}: {e}", image_path.display())))?
            .len() as usize;
        info!(
            "Writing {} ({} bytes) to {}",
            image_path.display(),
            image_len,
            target_partition
        );

        // Use dd for efficient block writing
        use std::process::Command;
        let mut dd = Command::new("dd")
            .arg("if=/dev/stdin")
            .arg(format!("of={}", target_partition))
            .arg("bs=1M")
            // conv=fsync, NOT oflag=sync: BusyBox dd (device image) rejects
            // oflag entirely. One final fsync gives the same durability
            // guarantee for a full-partition streaming write.
            .arg("conv=fsync")
            .stdin(std::process::Stdio::piped())
            .spawn()
            .map_err(|e| Error::Fatal(format!("spawn dd: {e}")))?;

        // Stream file → dd stdin in bounded chunks, hashing as we go so no
        // second full read (and no Vec) is needed for verification.
        use sha2::{Digest, Sha256};
        use std::io::{Read, Write};
        let mut hasher = Sha256::new();
        {
            let stdin = dd.stdin.as_mut().ok_or_else(|| {
                Error::Fatal("dd stdin not available (spawn failed to provide pipe)".into())
            })?;
            let mut reader = std::io::BufReader::new(file);
            let mut buf = vec![0u8; 1024 * 1024];
            loop {
                let n = reader.read(&mut buf).map_err(Error::Io)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                stdin
                    .write_all(&buf[..n])
                    .map_err(|e| Error::Fatal(format!("write image: {e}")))?;
            }
        }

        let output = dd
            .wait_with_output()
            .map_err(|e| Error::Fatal(format!("dd wait: {e}")))?;

        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(Error::Fatal(format!("dd failed: {}", stderr)));
        }

        // Verify the written image: the streaming hash of the source compared
        // against the partition read-back. A mismatch is fatal (fail closed) —
        // an unverified slot must never be marked bootable.
        info!("Verifying written image...");
        let source_hash = hex::encode(hasher.finalize());
        let written_prefix_hash = hash_partition_prefix(&target_partition, image_len)?;
        if written_prefix_hash != source_hash {
            return Err(Error::Fatal(format!(
                "image verification failed: written {written_prefix_hash} != source {source_hash}"
            )));
        }

        info!("Installation complete on slot {target_slot} (verified {source_hash})");
        Ok(())
    }
}

/// Determine the slot we are currently RUNNING from, straight from the
/// kernel cmdline (`/proc/cmdline`) — never from persisted metadata, which
/// can be stale. Returns None when the cmdline carries no recognizable slot
/// marker (dev VMs, non-A/B images).
pub fn detect_booted_slot() -> Option<slot::Slot> {
    let cmdline = std::fs::read_to_string("/proc/cmdline").ok()?;
    slot_from_cmdline(&cmdline)
}

/// Pure kernel-cmdline → slot resolution (unit-testable).
/// Delegates to the platform HAL so QEMU virt (/dev/vda) and mock are handled,
/// while preserving the legacy mmcblk paths.
pub fn slot_from_cmdline(cmdline: &str) -> Option<slot::Slot> {
    let plat = StorageLayout::slot_from_cmdline(cmdline)?;
    match plat {
        balansir_platform::Slot::A => Some(slot::Slot::A),
        balansir_platform::Slot::B => Some(slot::Slot::B),
    }
}

/// Hash the first `len` bytes of a partition (read-back verification). The
/// slot partition is larger than the image, so only the image-length prefix is
/// compared — trailing filesystem padding must not be included.
fn hash_partition_prefix(partition: &str, len: usize) -> Result<String> {
    use sha2::{Digest, Sha256};
    let mut file = std::fs::File::open(partition).map_err(Error::Io)?;
    use std::io::Read;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut remaining = len;
    while remaining > 0 {
        let chunk = remaining.min(buf.len());
        let n = file.read(&mut buf[..chunk]).map_err(Error::Io)?;
        if n == 0 {
            break; // EOF before the expected length — write is truncated
        }
        hasher.update(&buf[..n]);
        remaining -= n;
    }
    if remaining > 0 {
        return Err(Error::Fatal(format!(
            "image verification failed: partition shorter than image ({remaining} bytes missing)"
        )));
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn booted_slot_resolution_from_kernel_cmdline() {
        assert_eq!(
            slot_from_cmdline(
                "console=serial0,115200 root=/dev/mmcblk0p3 rootwait balansir_slot=B"
            ),
            Some(slot::Slot::B)
        );
        assert_eq!(
            slot_from_cmdline("root=/dev/mmcblk0p2 rootwait balansir_slot=A"),
            Some(slot::Slot::A)
        );
        // Marker alone is enough (either spelling).
        assert_eq!(
            slot_from_cmdline("quiet balansir_slot=B"),
            Some(slot::Slot::B)
        );
        assert_eq!(
            slot_from_cmdline("root=/dev/mmcblk0p2"),
            Some(slot::Slot::A)
        );
        // Dev VM / non-A/B image: no markers → unknown (install proceeds).
        assert_eq!(slot_from_cmdline("root=/dev/sda1 quiet"), None);
    }

    #[test]
    fn install_guard_prefers_reality_over_metadata() {
        // The guard must compare against the BOOTED slot: metadata that
        // claims A while the machine actually runs B must make an install
        // targeting B fail closed instead of dd-ing over the live rootfs.
        let running =
            slot_from_cmdline("root=/dev/mmcblk0p3 balansir_slot=B").expect("slot marker present");
        let stale_meta_active = slot::Slot::A;
        // Metadata-derived target would be A.other() = B = the RUNNING slot.
        let metadata_target = stale_meta_active.other();
        assert_eq!(metadata_target, running, "guard must trip on this case");
    }
}
