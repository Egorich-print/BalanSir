//! Storage layout — the only place that knows concrete device nodes.
//!
//! The rest of the codebase talks in logical `Slot::A/B` terms and asks
//! `StorageLayout` for the concrete paths. No `"/dev/mmcblk0p2"` literals
//! survive outside this module.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Logical A/B slot — re-exported so consumers need not depend on ota crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::B => "B",
        }
    }
}

impl std::fmt::Display for Slot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}

/// Alias kept for consumers that already use `BootSlot`.
pub type BootSlot = Slot;

/// How the persistent / OTA metadata area is reached.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum StorageLayoutKind {
    /// Classic RPi SD layout: p1 boot (vfat), p2/p3 rootfs A/B, p4 persistent.
    Mmblk {
        device: String,              // e.g. "/dev/mmcblk0"
        boot_part: u8,               // 1
        slot_a_part: u8,             // 2
        slot_b_part: u8,             // 3
        persistent_part: Option<u8>, // 4 or None
    },
    /// Virtio / SATA layout (QEMU virt, x86): /dev/vda or /dev/sda.
    Virtio {
        device: String, // e.g. "/dev/vda"
        boot_part: u8,
        slot_a_part: u8,
        slot_b_part: u8,
    },
    /// Single-rootfs (container/generic, RK3568 NVR): no A/B. Rootfs holds
    /// persistent data in `/var/lib/balansir` (no separate partition).
    SingleRoot { root_device: String },
    /// Rockchip RK3568 SPI NAND: kernel slots are MTD partitions on
    /// `/dev/mtd0` (offset 0xF80000, 12 MiB each), rootfs+data live on
    /// SD/eMMC (`/dev/mmcblk0`) or NFS. OTA writes kernel slots via `mtd`.
    SpiNand {
        /// MTD device for the kernel slots (e.g. "/dev/mtd0").
        mtd_device: String,
        /// Flash offset of slot A kernel (0xF80000 on NVR board).
        slot_a_offset: u32,
        /// Flash offset of slot B kernel (backup at +0x20000 intervals per boot_flashkernel).
        slot_b_offset: u32,
        /// Size of each kernel slot (0xC00000 = 12 MiB).
        slot_size: u32,
        /// Block device holding rootfs+data (SD/eMMC), if any.
        root_device: Option<String>,
    },
    /// Filesystem-backed mock (tests): each slot is a directory/image file under a temp root.
    Mock { root: PathBuf },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageLayout {
    pub kind: StorageLayoutKind,
    /// Mount point for the boot partition (where cmdline.txt lives).
    pub boot_mount: PathBuf,
    /// Mount / directory for persistent OTA metadata (boot-metadata.toml, tailscale state, blocklist…).
    pub persistent_mount: PathBuf,
}

impl StorageLayout {
    pub fn rpi3() -> Self {
        Self {
            kind: StorageLayoutKind::Mmblk {
                device: "/dev/mmcblk0".into(),
                boot_part: 1,
                slot_a_part: 2,
                slot_b_part: 3,
                persistent_part: Some(4),
            },
            boot_mount: PathBuf::from("/boot"),
            persistent_mount: PathBuf::from("/persistent"),
        }
    }

    pub fn rk68() -> Self {
        // RK3568 NVR (board-info.md): SPI NAND 128 MiB, kernel at 0xF80000 (12 MiB),
        // boot via `booti` (not `bootm`), rootfs on eMMC 8GB (mmcblk0p2).
        // Persistent data lives on the rootfs (`/var/lib/balansir`) — no separate
        // mmcblk partition. OTA for kernels is via MTD slots; slot B is a small
        // backup at the next erase-block boundary (U-Boot `boot_flashkernel`
        // tries 0x20000-interval backups, not full 12 MiB slot B).
        Self {
            kind: StorageLayoutKind::SpiNand {
                mtd_device: "/dev/mtd0".into(),
                slot_a_offset: 0x00F80000,
                slot_b_offset: 0x00FA0000, // +0x20000 from A: erase-block-aligned backup
                slot_size: 0x00C00000,
                root_device: Some("/dev/mmcblk0p2".into()),
            },
            boot_mount: PathBuf::from("/boot"), // not used for SPI NAND boot, kept for DTB staging
            persistent_mount: PathBuf::from("/var/lib/balansir"),
        }
    }

    /// RK3568 when rootfs is NFS (no local block device) — same MTD slots, no root_device.
    pub fn rk68_nfs() -> Self {
        Self {
            kind: StorageLayoutKind::SpiNand {
                mtd_device: "/dev/mtd0".into(),
                slot_a_offset: 0x00F80000,
                slot_b_offset: 0x00FA0000,
                slot_size: 0x00C00000,
                root_device: None,
            },
            boot_mount: PathBuf::from("/boot"),
            persistent_mount: PathBuf::from("/var/lib/balansir"),
        }
    }

    pub fn qemu_virt() -> Self {
        Self {
            kind: StorageLayoutKind::Virtio {
                device: "/dev/vda".into(),
                boot_part: 1,
                slot_a_part: 2,
                slot_b_part: 3,
            },
            boot_mount: PathBuf::from("/boot"),
            persistent_mount: PathBuf::from("/persistent"),
        }
    }

    pub fn generic() -> Self {
        Self {
            kind: StorageLayoutKind::SingleRoot {
                root_device: "/dev/sda1".into(),
            },
            boot_mount: PathBuf::from("/boot"),
            persistent_mount: PathBuf::from("/var/lib/balansir"),
        }
    }

    pub fn mock(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref().to_path_buf();
        Self {
            kind: StorageLayoutKind::Mock { root: root.clone() },
            boot_mount: root.join("boot"),
            persistent_mount: root.join("persistent"),
        }
    }

    /// Allow every path to be overridden via env (useful for containers/tests).
    pub fn with_env_overrides(mut self) -> Self {
        if let Ok(v) = std::env::var("BALANSIR_BOOT_MOUNT") {
            if !v.is_empty() {
                self.boot_mount = PathBuf::from(v);
            }
        }
        if let Ok(v) = std::env::var("BALANSIR_PERSISTENT_DIR") {
            if !v.is_empty() {
                self.persistent_mount = PathBuf::from(v);
            }
        }
        self
    }

    /// Concrete block device for a slot. `None` on single-root layouts.
    /// For SpiNand this is the MTD offset descriptor (`mtd0:0xF80000`), not a block device.
    pub fn slot_device(&self, slot: Slot) -> Option<String> {
        match &self.kind {
            StorageLayoutKind::Mmblk {
                device,
                slot_a_part,
                slot_b_part,
                ..
            } => {
                let part = match slot {
                    Slot::A => slot_a_part,
                    Slot::B => slot_b_part,
                };
                Some(format!("{device}p{part}"))
            }
            StorageLayoutKind::Virtio {
                device,
                slot_a_part,
                slot_b_part,
                ..
            } => {
                let part = match slot {
                    Slot::A => slot_a_part,
                    Slot::B => slot_b_part,
                };
                Some(format!("{device}{part}"))
            }
            StorageLayoutKind::SingleRoot { .. } => None,
            StorageLayoutKind::SpiNand {
                mtd_device,
                slot_a_offset,
                slot_b_offset,
                ..
            } => {
                let off = match slot {
                    Slot::A => slot_a_offset,
                    Slot::B => slot_b_offset,
                };
                Some(format!("{mtd_device}:0x{off:X}"))
            }
            StorageLayoutKind::Mock { root } => {
                Some(root.join(format!("slot-{slot}.img")).display().to_string())
            }
        }
    }

    pub fn boot_device(&self) -> Option<String> {
        match &self.kind {
            StorageLayoutKind::Mmblk {
                device, boot_part, ..
            } => Some(format!("{device}p{boot_part}")),
            StorageLayoutKind::Virtio {
                device, boot_part, ..
            } => Some(format!("{device}{boot_part}")),
            StorageLayoutKind::SingleRoot { .. } => None,
            StorageLayoutKind::SpiNand { mtd_device, .. } => Some(mtd_device.clone()),
            StorageLayoutKind::Mock { root } => Some(root.join("boot.img").display().to_string()),
        }
    }

    pub fn persistent_device(&self) -> Option<String> {
        match &self.kind {
            StorageLayoutKind::Mmblk {
                device,
                persistent_part: Some(p),
                ..
            } => Some(format!("{device}p{p}")),
            _ => None,
        }
    }

    pub fn supports_ota(&self) -> bool {
        match &self.kind {
            StorageLayoutKind::SingleRoot { .. } => false,
            StorageLayoutKind::SpiNand { .. } => true, // MTD kernel slots
            _ => true,
        }
    }

    /// Whether the persistent dir is on a separate partition (needs mount).
    pub fn needs_persistent_mount(&self) -> bool {
        self.persistent_device().is_some()
    }

    /// Resolve booted slot from `/proc/cmdline`. Pure and testable.
    pub fn slot_from_cmdline(cmdline: &str) -> Option<Slot> {
        if cmdline.contains("balansir_slot=B") {
            return Some(Slot::B);
        }
        if cmdline.contains("balansir_slot=A") {
            return Some(Slot::A);
        }
        // Fallback: infer from root= when slot marker absent (legacy images)
        if cmdline.contains("mmcblk0p3") || cmdline.contains("vda3") || cmdline.contains("sda3") {
            return Some(Slot::B);
        }
        if cmdline.contains("mmcblk0p2") || cmdline.contains("vda2") || cmdline.contains("sda2") {
            return Some(Slot::A);
        }
        None
    }

    pub fn boot_metadata_path(&self) -> PathBuf {
        self.persistent_mount.join("ota/boot-metadata.toml")
    }

    pub fn tailscale_state_path(&self) -> PathBuf {
        self.persistent_mount.join("tailscale/tailscaled.state")
    }

    pub fn blocklist_path(&self) -> PathBuf {
        self.persistent_mount.join("balansir/blocklist.txt")
    }

    /// Cmdline template for a slot (what ends up in cmdline-A/B.txt).
    pub fn cmdline_for(&self, slot: Slot) -> String {
        match &self.kind {
            StorageLayoutKind::Mmblk {
                device,
                slot_a_part,
                slot_b_part,
                ..
            } => {
                let part = match slot {
                    Slot::A => slot_a_part,
                    Slot::B => slot_b_part,
                };
                format!(
                    "root={device}p{part} rootwait console=tty1 console=serial0,115200 loglevel=8 consoleblank=0 systemd.log_level=debug net.ifnames=0 biosdevname=0 balansir_slot={slot}"
                )
            }
            StorageLayoutKind::Virtio {
                device,
                slot_a_part,
                slot_b_part,
                ..
            } => {
                let part = match slot {
                    Slot::A => slot_a_part,
                    Slot::B => slot_b_part,
                };
                format!(
                    "root={device}{part} rootwait console=tty1 loglevel=7 net.ifnames=0 balansir_slot={slot}"
                )
            }
            StorageLayoutKind::SingleRoot { root_device } => {
                format!("root={root_device} rootwait console=tty1 loglevel=7 net.ifnames=0")
            }
            StorageLayoutKind::SpiNand { root_device, .. } => {
                // RK3568 boots the kernel from SPI NAND; rootfs is eMMC
                // (root=) or NFS (root=/dev/nfs). No balansir_slot in the kernel
                // cmdline — slot is expressed by U-Boot env + flash offset.
                // Baud: 1.5 Mbaud (Rockchip default for NS16550 on RK3568,
                // not 115200) so `earlycon` matches the bootloader.
                match root_device {
                    Some(dev) => format!(
                        "root={dev} rootwait console=ttyS0,1500000 earlycon=uart8250,mmio32,0xfe660000 loglevel=7 net.ifnames=0"
                    ),
                    None => "root=/dev/nfs nfsroot=auto ip=dhcp console=ttyS0,1500000 earlycon=uart8250,mmio32,0xfe660000 loglevel=7 net.ifnames=0".to_string(),
                }
            }
            StorageLayoutKind::Mock { root } => {
                format!(
                    "root={}/slot-{slot}.img rootwait balansir_slot={slot}",
                    root.display()
                )
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_other() {
        assert_eq!(Slot::A.other(), Slot::B);
        assert_eq!(Slot::B.other(), Slot::A);
    }

    #[test]
    fn rpi3_devices() {
        let s = StorageLayout::rpi3();
        assert_eq!(s.slot_device(Slot::A).as_deref(), Some("/dev/mmcblk0p2"));
        assert_eq!(s.slot_device(Slot::B).as_deref(), Some("/dev/mmcblk0p3"));
        assert_eq!(s.boot_device().as_deref(), Some("/dev/mmcblk0p1"));
        assert_eq!(s.persistent_device().as_deref(), Some("/dev/mmcblk0p4"));
        assert!(s.supports_ota());
    }

    #[test]
    fn generic_has_no_ota() {
        let s = StorageLayout::generic();
        assert_eq!(s.slot_device(Slot::A), None);
        assert!(!s.supports_ota());
    }

    #[test]
    fn rk68_spi_nand_layout() {
        let s = StorageLayout::rk68();
        // Kernel slots are MTD offsets, not mmcblk partitions. Slot B is a
        // small erase-block-aligned backup (U-Boot boot_flashkernel +0x20000),
        // NOT a full 12 MiB mirror.
        assert_eq!(
            s.slot_device(Slot::A).as_deref(),
            Some("/dev/mtd0:0xF80000")
        );
        assert_eq!(
            s.slot_device(Slot::B).as_deref(),
            Some("/dev/mtd0:0xFA0000")
        );
        assert_eq!(s.boot_device().as_deref(), Some("/dev/mtd0"));
        // No separate persistent partition on RK68 — data lives on rootfs.
        assert_eq!(s.persistent_device(), None);
        assert!(!s.needs_persistent_mount());
        assert!(s.supports_ota(), "OTA supported via MTD kernel slots");
        assert_eq!(s.persistent_mount, PathBuf::from("/var/lib/balansir"));
        // Cmdline: earlycon at 1.5 Mbaud, no balansir_slot marker (slot is U-Boot env).
        let cmdline = s.cmdline_for(Slot::A);
        assert!(cmdline.contains("earlycon=uart8250,mmio32,0xfe660000"));
        assert!(cmdline.contains("console=ttyS0,1500000"), "baud: {cmdline}");
        assert!(!cmdline.contains("balansir_slot"));
    }

    #[test]
    fn rk68_nfs_has_root_dhcp() {
        let s = StorageLayout::rk68_nfs();
        let cmdline = s.cmdline_for(Slot::A);
        assert!(cmdline.contains("root=/dev/nfs"));
        assert!(
            cmdline.contains("ip=dhcp"),
            "NFS root needs DHCP: {cmdline}"
        );
    }

    #[test]
    fn slot_from_cmdline_markers_win() {
        assert_eq!(
            StorageLayout::slot_from_cmdline("root=/dev/mmcblk0p3 balansir_slot=B"),
            Some(Slot::B)
        );
        assert_eq!(
            StorageLayout::slot_from_cmdline("balansir_slot=A quiet"),
            Some(Slot::A)
        );
        assert_eq!(
            StorageLayout::slot_from_cmdline("root=/dev/vda3 rootwait"),
            Some(Slot::B)
        );
        assert_eq!(StorageLayout::slot_from_cmdline("root=/dev/sda1"), None);
    }

    #[test]
    fn env_overrides_boot_and_persistent() {
        std::env::set_var("BALANSIR_BOOT_MOUNT", "/mnt/boot-test");
        std::env::set_var("BALANSIR_PERSISTENT_DIR", "/mnt/persist-test");
        let s = StorageLayout::rpi3().with_env_overrides();
        assert_eq!(s.boot_mount, PathBuf::from("/mnt/boot-test"));
        assert_eq!(s.persistent_mount, PathBuf::from("/mnt/persist-test"));
        std::env::remove_var("BALANSIR_BOOT_MOUNT");
        std::env::remove_var("BALANSIR_PERSISTENT_DIR");
    }

    #[test]
    fn mock_paths_are_under_root() {
        let s = StorageLayout::mock("/tmp/balan-test");
        assert!(s.slot_device(Slot::A).unwrap().contains("slot-A.img"));
        assert!(s
            .boot_metadata_path()
            .to_string_lossy()
            .contains("boot-metadata.toml"));
    }
}
