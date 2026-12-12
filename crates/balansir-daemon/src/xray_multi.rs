//! Multi-outbound Xray config (true multi-VPN, M12).
//!
//! The VPN pool assigns every profile a distinct egress routing table
//! (`VpnPool::assign_egress_tables`), and per-domain routing (the
//! `Action::Route` action plus `ip rule`) selects an egress by table. For
//! Xray-transported profiles the same fan-out is expressed *inside one xray
//! process*: one VLESS outbound per profile (each with a stable tag) plus
//! `routing.rules` that send selected domains to a chosen outbound.
//!
//! Running N outbounds in one process — rather than N supervised processes —
//! means multi-VPN is a config-generation concern here, not a process-lifecycle
//! one. This module is that generator; it is pure and fully unit-tested.
//!
//! Security/isolation: this builds *one* JSON config; the caller writes it via
//! `crate::secrets` (mode 0600) exactly like the single-outbound path.

use crate::xray::{base_inbounds, vless_outbound, XrayConfig};

/// One proxy outbound in a multi-outbound config.
pub struct OutboundProfile {
    /// Stable xray outbound tag (derived from the profile id/label).
    pub tag: String,
    pub config: XrayConfig,
}

/// A domain → outbound routing rule.
pub struct DomainRoute {
    pub domains: Vec<String>,
    pub outbound_tag: String,
}

/// Reservoir tags the generator owns; a profile must not claim them.
const RESERVED_TAGS: &[&str] = &["direct", "blocked"];

/// Build a complete xray config with several concurrent proxy outbounds.
///
/// `default_tag` is the outbound for unmatched traffic: `"direct"` for a
/// split-tunnel setup, or one of the proxy tags when the VPN is the default.
///
/// Returns `Err` when a tag is empty/reserved/duplicated, when `default_tag`
/// names no outbound, or when a route references an unknown tag — a routing
/// rule pointing at a missing outbound would silently blackhole traffic.
pub fn generate_multi_outbound_config(
    outbounds: &[OutboundProfile],
    routes: &[DomainRoute],
    default_tag: &str,
    socks_port: u16,
    http_port: u16,
) -> Result<String, String> {
    let mut tags = std::collections::HashSet::new();
    for o in outbounds {
        if o.tag.trim().is_empty() {
            return Err("outbound tag must not be empty".into());
        }
        if RESERVED_TAGS.contains(&o.tag.as_str()) {
            return Err(format!("outbound tag {:?} is reserved", o.tag));
        }
        if !tags.insert(o.tag.as_str()) {
            return Err(format!("duplicate outbound tag {:?}", o.tag));
        }
    }
    if default_tag != "direct" && !tags.contains(default_tag) {
        return Err(format!(
            "default outbound tag {default_tag:?} is not defined"
        ));
    }
    for r in routes {
        if !tags.contains(r.outbound_tag.as_str()) {
            return Err(format!(
                "route references unknown outbound tag {:?}",
                r.outbound_tag
            ));
        }
    }

    // `direct` (freedom) is the first outbound; `blocked` (blackhole) is
    // available for explicit drops. Proxy outbounds follow.
    let mut outbound_values: Vec<serde_json::Value> =
        vec![serde_json::json!({ "protocol": "freedom", "tag": "direct" })];
    for o in outbounds {
        outbound_values.push(vless_outbound(&o.config, &o.tag));
    }
    outbound_values.push(serde_json::json!({ "protocol": "blackhole", "tag": "blocked" }));

    let mut rules: Vec<serde_json::Value> = vec![serde_json::json!({
        "type": "field",
        "inboundTag": ["transparent-in"],
        "outboundTag": default_tag,
    })];
    for r in routes {
        rules.push(serde_json::json!({
            "type": "field",
            "domain": r.domains,
            "outboundTag": r.outbound_tag,
        }));
    }
    // Explicit catch-all so the default is not left to outbound ordering.
    rules.push(serde_json::json!({
        "type": "field",
        "network": "tcp,udp",
        "outboundTag": default_tag,
    }));

    let config = serde_json::json!({
        "log": { "loglevel": "warning" },
        "inbounds": base_inbounds(socks_port, http_port),
        "outbounds": outbound_values,
        "dns": { "queryStrategy": "UseIP" },
        "routing": { "rules": rules, "domainStrategy": "IPIfNonMatch" }
    });
    serde_json::to_string_pretty(&config).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xray::{XraySecurity, XrayTransport};

    fn cfg(server: &str) -> XrayConfig {
        XrayConfig {
            server: server.to_string(),
            port: 443,
            uuid: secrecy::SecretString::from("11111111-2222-3333-4444-555555555555"),
            flow: None,
            transport: XrayTransport::Tcp,
            security: XraySecurity::None,
            name: Some(server.to_string()),
            socks_port: 10808,
            http_port: 10809,
            geo_domains: Vec::new(),
        }
    }

    fn profile(tag: &str, server: &str) -> OutboundProfile {
        OutboundProfile {
            tag: tag.to_string(),
            config: cfg(server),
        }
    }

    #[test]
    fn builds_all_outbounds_and_domain_routes() {
        let outbounds = vec![
            profile("vpn-a", "a.example.com"),
            profile("vpn-b", "b.example.com"),
        ];
        let routes = vec![DomainRoute {
            domains: vec!["api.example.com".into()],
            outbound_tag: "vpn-b".into(),
        }];
        let json: serde_json::Value = serde_json::from_str(
            &generate_multi_outbound_config(&outbounds, &routes, "direct", 10808, 10809).unwrap(),
        )
        .unwrap();

        let outs = json["outbounds"].as_array().unwrap();
        // direct + 2 proxies + blocked
        assert_eq!(outs.len(), 4);
        assert_eq!(outs[0]["tag"], "direct");
        let tags: Vec<&str> = outs.iter().map(|o| o["tag"].as_str().unwrap()).collect();
        assert!(tags.contains(&"vpn-a") && tags.contains(&"vpn-b") && tags.contains(&"blocked"));

        // The domain route points at the requested outbound tag.
        let rules = json["routing"]["rules"].as_array().unwrap();
        let route = rules
            .iter()
            .find(|r| r["domain"] == serde_json::json!(["api.example.com"]))
            .expect("domain route present");
        assert_eq!(route["outboundTag"], "vpn-b");

        // The catch-all sends unmatched traffic direct.
        assert_eq!(rules.last().unwrap()["outboundTag"], "direct");

        // Every proxy outbound carries its own vnext address (no shared state).
        let proxy_a = outs.iter().find(|o| o["tag"] == "vpn-a").unwrap();
        assert_eq!(proxy_a["settings"]["vnext"][0]["address"], "a.example.com");
    }

    #[test]
    fn explicitly_rejects_unknown_route_tag() {
        let outbounds = vec![profile("vpn-a", "a.example.com")];
        let routes = vec![DomainRoute {
            domains: vec!["x.example.com".into()],
            outbound_tag: "missing".into(),
        }];
        let err = generate_multi_outbound_config(&outbounds, &routes, "direct", 10808, 10809)
            .unwrap_err();
        assert!(err.contains("unknown outbound tag"), "{err}");
    }

    #[test]
    fn explicitly_rejects_duplicate_and_reserved_tags() {
        let dup = vec![
            profile("vpn", "a.example.com"),
            profile("vpn", "b.example.com"),
        ];
        assert!(generate_multi_outbound_config(&dup, &[], "direct", 1, 2).is_err());

        let reserved = vec![profile("direct", "a.example.com")];
        assert!(generate_multi_outbound_config(&reserved, &[], "direct", 1, 2).is_err());
    }

    #[test]
    fn rejects_undefined_default_tag() {
        let outbounds = vec![profile("vpn-a", "a.example.com")];
        let err = generate_multi_outbound_config(&outbounds, &[], "vpn-z", 1, 2).unwrap_err();
        assert!(err.contains("default outbound tag"), "{err}");
    }

    #[test]
    fn proxy_can_be_the_default_outbound() {
        let outbounds = vec![profile("vpn-a", "a.example.com")];
        let json: serde_json::Value = serde_json::from_str(
            &generate_multi_outbound_config(&outbounds, &[], "vpn-a", 10808, 10809).unwrap(),
        )
        .unwrap();
        let rules = json["routing"]["rules"].as_array().unwrap();
        assert!(rules
            .iter()
            .all(|r| r["outboundTag"] != "direct" || r["domain"].is_null()));
        assert_eq!(rules.last().unwrap()["outboundTag"], "vpn-a");
    }
}
