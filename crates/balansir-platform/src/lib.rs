//! BalanSir Hardware Abstraction Layer (HAL).
//!
//! Decouples the control/executor/ota layers from concrete boards.
//! All board-specific constants (device nodes, partition numbers, boot
//! mount points, cmdline templates) live here behind traits so the
//! same binaries run on RPi3, RK68, QEMU virt, generic x86, Docker, …
//!
//! ## Design
//!
//! ```text
//! Platform (trait) ─┬─ StorageLayout  → /dev/mmcblk0p2 or /dev/sda2 or image file
//!                   ├─ BootConfig     → cmdline template, slot detection
//!                   └─ NetworkDefaults → suggested defaults (never hard requirements)
//! ```
//!
//! Detection order:
//! 1. `BALANSIR_PLATFORM` env (explicit override, useful for CI/QEMU)
//! 2. `/proc/device-tree/model` (real hardware fuzz-match)
//! 3. fallback → `Generic` (x86 / container / sandbox)

use std::path::Path;

use serde::{Deserialize, Serialize};

pub mod detect;
pub mod storage;
pub mod sysinfo;

pub use detect::{detect_platform_kind, PlatformKind};
pub use storage::{BootSlot, Slot, StorageLayout, StorageLayoutKind};
pub use sysinfo::{LinuxSystemInfo, MockSystemInfo, MountEntry, SystemInfoProvider};

/// Full platform descriptor — what the daemon/executor/OTA query at boot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PlatformDescriptor {
    pub kind: PlatformKind,
    pub name: String,
    pub storage: StorageLayout,
    pub capabilities: PlatformCapabilities,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlatformCapabilities {
    /// Whether the board exposes hardware A/B rootfs slots (OTA capable).
    pub ota_slots: bool,
    /// Whether the board has a separate persistent partition.
    pub has_persistent_partition: bool,
    /// Suggested LAN subnet when nothing is configured.
    pub default_lan_subnet: String,
    /// Maximum viable MTU probing concurrency on this board (low RAM → lower).
    pub max_concurrent_probes: u8,
}

impl PlatformDescriptor {
    pub fn generic() -> Self {
        Self {
            kind: PlatformKind::Generic,
            name: "Generic x86/container".into(),
            storage: StorageLayout::generic(),
            capabilities: PlatformCapabilities {
                ota_slots: false,
                has_persistent_partition: false,
                default_lan_subnet: "192.168.77.0/24".into(),
                max_concurrent_probes: 2,
            },
        }
    }

    pub fn rpi3() -> Self {
        Self {
            kind: PlatformKind::RaspberryPi3,
            name: "Raspberry Pi 3B/3B+".into(),
            storage: StorageLayout::rpi3(),
            capabilities: PlatformCapabilities {
                ota_slots: true,
                has_persistent_partition: true,
                default_lan_subnet: "192.168.3.0/24".into(),
                max_concurrent_probes: 4,
            },
        }
    }

    pub fn rk68() -> Self {
        Self {
            kind: PlatformKind::Rk68,
            name: "RK3568 NVR (Rockchip)".into(),
            storage: StorageLayout::rk68(),
            capabilities: PlatformCapabilities {
                // Kernel slots are MTD partitions on SPI NAND (U-Boot booti),
                // not mmcblk A/B rootfs slots.
                ota_slots: true,
                // No separate persistent partition: data lives in /var/lib/balansir.
                has_persistent_partition: false,
                default_lan_subnet: "192.168.3.0/24".into(),
                max_concurrent_probes: 6,
            },
        }
    }

    pub fn qemu_virt() -> Self {
        Self {
            kind: PlatformKind::QemuVirt,
            name: "QEMU virt (aarch64/x86_64)".into(),
            storage: StorageLayout::qemu_virt(),
            capabilities: PlatformCapabilities {
                ota_slots: false,
                has_persistent_partition: false,
                default_lan_subnet: "192.168.77.0/24".into(),
                max_concurrent_probes: 2,
            },
        }
    }

    /// Resolve the descriptor for the current host (cached).
    pub fn detect() -> Self {
        match detect_platform_kind() {
            PlatformKind::RaspberryPi3 => Self::rpi3(),
            PlatformKind::Rk68 => Self::rk68(),
            PlatformKind::QemuVirt => Self::qemu_virt(),
            PlatformKind::Generic => Self::generic(),
            PlatformKind::Mock => Self::mock("/tmp/balansir-mock"),
        }
    }

    pub fn mock(root: impl AsRef<Path>) -> Self {
        Self {
            kind: PlatformKind::Mock,
            name: "Mock (test)".into(),
            storage: StorageLayout::mock(root),
            capabilities: PlatformCapabilities {
                ota_slots: true,
                has_persistent_partition: true,
                default_lan_subnet: "10.77.0.0/24".into(),
                max_concurrent_probes: 2,
            },
        }
    }

    /// Is this a constrained low-RAM target (Pi Zero/Mock)?
    pub fn is_constrained(&self) -> bool {
        matches!(self.kind, PlatformKind::RaspberryPi3 | PlatformKind::Mock)
    }
}

impl std::fmt::Display for PlatformKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.as_str())
    }
}
