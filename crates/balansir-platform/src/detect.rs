//! Platform detection: env override → device-tree → fallback.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum PlatformKind {
    #[default]
    Generic,
    RaspberryPi3,
    Rk68,
    QemuVirt,
    Mock,
}

impl PlatformKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::RaspberryPi3 => "rpi3",
            Self::Rk68 => "rk68",
            Self::QemuVirt => "qemu-virt",
            Self::Mock => "mock",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "generic" | "x86" | "container" | "docker" => Some(Self::Generic),
            "rpi3" | "raspberrypi3" | "rpi3b" | "pi3" | "raspberrypi" => Some(Self::RaspberryPi3),
            "rk68" | "rk3568" | "rk3588" | "rockchip" => Some(Self::Rk68),
            "qemu" | "qemu-virt" | "virt" => Some(Self::QemuVirt),
            "mock" | "test" => Some(Self::Mock),
            _ => None,
        }
    }
}

/// Detect the platform kind for the current host.
pub fn detect_platform_kind() -> PlatformKind {
    // 1. Explicit env wins (CI, Docker, manual override).
    if let Ok(v) = std::env::var("BALANSIR_PLATFORM") {
        if let Some(k) = PlatformKind::parse(&v) {
            return k;
        }
    }
    // Balansir board meta file (written by genimage/post-build when available).
    if let Ok(v) = std::fs::read_to_string("/etc/balansir/board") {
        if let Some(k) = PlatformKind::parse(v.trim()) {
            return k;
        }
    }
    // 2. Device tree model (real hardware).
    if let Ok(model) = std::fs::read_to_string("/proc/device-tree/model") {
        let m = model.to_ascii_lowercase();
        if m.contains("raspberry pi 3") {
            return PlatformKind::RaspberryPi3;
        }
        if m.contains("rk3568") || m.contains("rk3588") || m.contains("rockchip") {
            return PlatformKind::Rk68;
        }
        if m.contains("qemu") {
            return PlatformKind::QemuVirt;
        }
    }
    // Also probe QEMU via DMI when device-tree absent (x86 virt).
    if let Ok(product) = std::fs::read_to_string("/sys/class/dmi/id/product_name") {
        if product.to_ascii_lowercase().contains("qemu") {
            return PlatformKind::QemuVirt;
        }
    }
    // 3. Fallback — treat as generic x86/container.
    PlatformKind::Generic
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Mutex, OnceLock};

    fn env_guard() -> &'static Mutex<()> {
        static G: OnceLock<Mutex<()>> = OnceLock::new();
        G.get_or_init(|| Mutex::new(()))
    }

    #[test]
    fn parse_platform_kinds() {
        assert_eq!(
            PlatformKind::parse("rpi3"),
            Some(PlatformKind::RaspberryPi3)
        );
        assert_eq!(PlatformKind::parse("RK68"), Some(PlatformKind::Rk68));
        assert_eq!(
            PlatformKind::parse("qemu-virt"),
            Some(PlatformKind::QemuVirt)
        );
        assert_eq!(PlatformKind::parse("generic"), Some(PlatformKind::Generic));
        assert_eq!(PlatformKind::parse("unknown-board"), None);
    }

    #[test]
    fn env_override_wins() {
        let _g = env_guard().lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var("BALANSIR_PLATFORM", "rpi3");
        assert_eq!(detect_platform_kind(), PlatformKind::RaspberryPi3);
        std::env::remove_var("BALANSIR_PLATFORM");
    }

    #[test]
    fn fallback_is_generic_in_sandbox() {
        let _g = env_guard().lock().unwrap_or_else(|e| e.into_inner());
        // In this sandboxed runner there is no device-tree; env cleared above.
        std::env::remove_var("BALANSIR_PLATFORM");
        let k = detect_platform_kind();
        // Either Generic or QemuVirt (host-dependent) — both are non-RPi/RK.
        assert!(
            matches!(k, PlatformKind::Generic | PlatformKind::QemuVirt),
            "unexpected kind {k:?}"
        );
    }
}
