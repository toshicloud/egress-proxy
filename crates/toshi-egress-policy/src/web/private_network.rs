//! The private-network policy of a web fetch: the unicast classes it may permit, cloud metadata hostnames, and the
//! host rules that except a private host from a refusal.

use std::net::{IpAddr, Ipv4Addr};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::is_public_suffix_pattern;
use crate::address_table::{
    AddressClass, classify, domain_matches, ip_literal, listed, normalize_host,
};
use crate::host::{is_numeric_ipv4_shorthand, is_valid_rfc1123_host};

/// Whether `host` is a well-known cloud metadata hostname (GCP, Azure, AWS instance-data),
/// compared without case and without trailing dots.
pub fn is_metadata_host(host: &str) -> bool {
    let normalized = normalize_host(host);
    let normalized = normalized.trim_end_matches('.');
    matches!(
        normalized,
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) || domain_matches("*.metadata.google.internal", normalized)
        || domain_matches("*.metadata.goog", normalized)
        || domain_matches("*.metadata.azure.internal", normalized)
}

/// Validate one `allow_private_hosts` entry: an exact hostname, a `*.suffix` subdomain wildcard
/// (not bare `*`, not single-label, not a public suffix like `*.com` or `*.co.uk`, not numeric/IP),
/// or a literal IP address. Returns the canonicalized rule string on success.
pub fn canonical_private_host_rule(raw: &str) -> Result<String, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("is empty");
    }
    if trimmed != raw {
        return Err("contains leading or trailing whitespace");
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err("contains whitespace or control characters");
    }
    if !trimmed.is_ascii() {
        return Err("is not ASCII; use punycode (xn--)");
    }
    if trimmed == "*" {
        return Err("bare '*' is not permitted in allow_private_hosts");
    }
    if let Some(ip) = ip_literal(trimmed) {
        if trimmed.contains('*') {
            return Err("contains a wildcard");
        }
        return Ok(ip.to_string());
    }
    if let Some(suffix) = trimmed.strip_prefix("*.") {
        if suffix.is_empty() {
            return Err("is an empty wildcard");
        }
        if suffix.contains('*') {
            return Err("has a '*' that isn't a leading '*.', so it names no site");
        }
        let host = suffix.strip_suffix('.').unwrap_or(suffix);
        if !is_valid_rfc1123_host(host) {
            return Err("is not a valid domain wildcard");
        }
        if host.parse::<IpAddr>().is_ok() || is_numeric_ipv4_shorthand(host) {
            return Err("cannot use a wildcard over an IP address");
        }
        if is_public_suffix_pattern(host) {
            return Err(
                "is a wildcard over a public suffix, which would allow every site under it",
            );
        }
        if host
            .rsplit('.')
            .next()
            .is_some_and(|top| top.bytes().all(|b| b.is_ascii_digit()))
        {
            return Err("is not a valid domain wildcard");
        }
        return Ok(format!("*.{}", host.to_ascii_lowercase()));
    }
    if trimmed.contains('*') {
        return Err("has a '*' that isn't a leading '*.', so it names no site");
    }
    let host = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if !is_valid_rfc1123_host(host) {
        return Err("is not a valid hostname or IP literal");
    }
    Ok(host.to_ascii_lowercase())
}

/// Whether `ip` is in a non-global unicast class a web fetch may be permitted to reach: under
/// [`PrivateNetworkMode::Allow`], or where the URL's host matches `allow_private_hosts` under
/// [`PrivateNetworkMode::Deny`].
///
/// Always screens cloud metadata first via [`classify`] (including IPv4-mapped, SIIT, NAT64,
/// 6to4, and Teredo forms).
///
/// Explicitly permitted classes:
/// - IPv4 loopback (`127.0.0.0/8`, NOT `0.0.0.0/8`)
/// - IPv6 loopback (`::1/128`, NOT `::/128`)
/// - IPv4 RFC 1918 private-use (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
/// - IPv4 shared address space / CGNAT (RFC 6598; cloud metadata endpoints inside that block
///   are rejected as `AddressClass::Metadata` first)
/// - IPv6 unique-local (`fc00::/7`, RFC 4193; cloud IPv6 metadata `fd00:ec2::254`
///   and `fd00:ec2::23` are rejected as `AddressClass::Metadata` first)
/// - Dual-stack IPv4-mapped forms (`::ffff:0:0/96` only) of the permitted IPv4 ranges above
///
/// Hard-denied always: cloud metadata, link-local (`169.254.0.0/16`, `fe80::/10`),
/// unspecified (`0.0.0.0/8`, `::/128`), multicast (`224.0.0.0/4`, `ff00::/8`),
/// broadcast (`255.255.255.255/32`), documentation, benchmarking, reserved, SRv6, and relay prefixes.
pub fn is_permitted_private_unicast(ip: IpAddr) -> bool {
    if classify(ip) == AddressClass::Metadata {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => is_permitted_private_v4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() {
                return true;
            }
            if v6.segments()[0] & 0xfe00 == 0xfc00 {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_permitted_private_v4(v4);
            }
            false
        }
    }
}

fn is_permitted_private_v4(v4: Ipv4Addr) -> bool {
    let [a, b, ..] = v4.octets();
    v4.is_loopback()
        || a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
}

/// Whether a web fetch may reach the private unicast classes of [`is_permitted_private_unicast`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivateNetworkMode {
    /// Permit them (default).
    #[default]
    Allow,
    /// Refuse them unless the URL's host matches `allow_private_hosts`.
    Deny,
}

impl PrivateNetworkMode {
    /// The mode's config value: `allow` or `deny`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// Which addresses outside the public internet a web fetch may reach.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WebPrivateNetworkPolicy {
    /// Whether private unicast addresses are permitted.
    pub mode: PrivateNetworkMode,
    /// The hosts excepted from [`PrivateNetworkMode::Deny`], each a rule [`canonical_private_host_rule`] returned.
    pub allow_private_hosts: Vec<String>,
}

impl WebPrivateNetworkPolicy {
    /// The policy to use when config is unavailable or malformed: every non-public address is refused.
    pub fn fail_closed() -> Self {
        Self {
            mode: PrivateNetworkMode::Deny,
            allow_private_hosts: Vec::new(),
        }
    }

    /// Evaluate whether `canonical_host` (never a CNAME target or resolved IP for a named host)
    /// may connect to `address` under this policy.
    ///
    /// Returns `Err(AddressClass::Metadata)` for cloud metadata hosts/IPs, or `Err(class)` when
    /// the address is outside the public internet and not permitted by this policy.
    pub fn check_address(&self, canonical_host: &str, address: IpAddr) -> Result<(), AddressClass> {
        if is_metadata_host(canonical_host) {
            return Err(AddressClass::Metadata);
        }
        match classify(address) {
            AddressClass::Metadata => Err(AddressClass::Metadata),
            AddressClass::Public => Ok(()),
            class => {
                if !is_permitted_private_unicast(address) {
                    return Err(class);
                }
                match self.mode {
                    PrivateNetworkMode::Allow => Ok(()),
                    PrivateNetworkMode::Deny => {
                        if listed(&self.allow_private_hosts, canonical_host) {
                            Ok(())
                        } else {
                            Err(class)
                        }
                    }
                }
            }
        }
    }

    /// Intersect `self` with `other`, keeping the stricter posture: `deny` beats `allow`, and when both are
    /// `deny`, only the entries of `self` that `other` also names remain.
    pub fn tighten_with(&self, other: &Self) -> Self {
        match (self.mode, other.mode) {
            (PrivateNetworkMode::Allow, PrivateNetworkMode::Allow) => Self::default(),
            (PrivateNetworkMode::Deny, PrivateNetworkMode::Allow) => self.clone(),
            (PrivateNetworkMode::Allow, PrivateNetworkMode::Deny) => other.clone(),
            (PrivateNetworkMode::Deny, PrivateNetworkMode::Deny) => Self {
                mode: PrivateNetworkMode::Deny,
                allow_private_hosts: self
                    .allow_private_hosts
                    .iter()
                    .filter(|entry| listed(&other.allow_private_hosts, entry))
                    .cloned()
                    .collect(),
            },
        }
    }

    /// The policy as the config object [`Self::from_json_value`] parses.
    pub fn to_json(&self) -> Value {
        json!({
            "private_network": self.mode.as_str(),
            "allow_private_hosts": self.allow_private_hosts,
        })
    }

    /// Parse and strictly validate a `{"private_network": "allow" | "deny", "allow_private_hosts": [..]}` object.
    /// Rejects non-objects, unknown keys, invalid `private_network` values, and invalid
    /// `allow_private_hosts` entries so callers fail closed.
    pub fn from_json_value(value: &Value) -> Result<Self, String> {
        let Some(map) = value.as_object() else {
            return Err("web config must be an object".to_owned());
        };
        for key in map.keys() {
            if !matches!(key.as_str(), "private_network" | "allow_private_hosts") {
                return Err(format!("unknown web config key {key:?}"));
            }
        }
        let mode = match map.get("private_network") {
            None => PrivateNetworkMode::Allow,
            Some(Value::String(s)) if s == "allow" => PrivateNetworkMode::Allow,
            Some(Value::String(s)) if s == "deny" => PrivateNetworkMode::Deny,
            Some(_) => {
                return Err("private_network must be \"allow\" or \"deny\"".to_owned());
            }
        };
        let allow_private_hosts = match map.get("allow_private_hosts") {
            None => Vec::new(),
            Some(Value::Array(items)) => {
                let mut rules = Vec::with_capacity(items.len());
                for item in items {
                    let Some(raw) = item.as_str() else {
                        return Err("allow_private_hosts entries must be strings".to_owned());
                    };
                    let canonical = canonical_private_host_rule(raw)
                        .map_err(|why| format!("allow_private_hosts entry {raw:?} {why}"))?;
                    if !rules.contains(&canonical) {
                        rules.push(canonical);
                    }
                }
                rules
            }
            Some(_) => {
                return Err("allow_private_hosts must be an array of strings".to_owned());
            }
        };
        Ok(Self {
            mode,
            allow_private_hosts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn explicit_private_unicast_allowlist_excludes_metadata_link_local_multicast_unspecified_reserved()
     {
        use std::net::Ipv6Addr;
        let cgnat_start = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1));
        let cgnat_mid = IpAddr::V4(Ipv4Addr::new(100, 127, 22, 92));
        let cgnat_mapped = IpAddr::V6(Ipv4Addr::new(100, 127, 22, 92).to_ipv6_mapped());
        let ula_mesh = IpAddr::V6(Ipv6Addr::new(0xfd01, 0x115c, 0xa1e0, 0, 0, 0, 0, 1));
        let meta_cgnat = IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200));
        let meta_cgnat_mapped = IpAddr::V6(Ipv4Addr::new(100, 100, 100, 200).to_ipv6_mapped());
        let before_cgnat = IpAddr::V4(Ipv4Addr::new(100, 63, 255, 255));
        let after_cgnat = IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1));
        for ip in [cgnat_start, cgnat_mid, cgnat_mapped, ula_mesh] {
            assert!(is_permitted_private_unicast(ip), "should allow {ip}");
        }
        for ip in [meta_cgnat, meta_cgnat_mapped, before_cgnat, after_cgnat] {
            assert!(!is_permitted_private_unicast(ip), "must deny {ip}");
        }
        for allowed in [
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "10.0.0.1",
            "10.255.255.255",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "192.168.255.255",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(is_permitted_private_unicast(ip), "should allow {allowed}");
        }
        for denied in [
            // Cloud metadata (including IPv4-mapped, SIIT, NAT64, IPv6 IMDS)
            "169.254.169.254",
            "169.254.170.2",
            "fd00:ec2::254",
            "169.254.170.23",
            "fd00:ec2::23",
            "::ffff:169.254.169.254",
            "::ffff:169.254.170.2",
            "64:ff9b::169.254.169.254",
            "::ffff:0:a9fe:a9fe",
            // Link-local
            "169.254.1.1",
            "fe80::1",
            "::ffff:169.254.1.1",
            // Unspecified / "this network"
            "0.0.0.0",
            "0.0.0.1",
            "::",
            "::ffff:0.0.0.0",
            // Multicast & broadcast
            "224.0.0.1",
            "239.255.255.255",
            "ff02::1",
            "255.255.255.255",
            "::ffff:224.0.0.1",
            // Documentation, benchmarking, reserved, relay, SRv6
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "240.0.0.1",
            "2001:db8::1",
            "2001:2::1",
            "3fff::1",
            "5f00::1",
            "2002:0a00:0001::",
            "64:ff9b::10.0.0.1",
            "::ffff:0:0a00:0001",
            "172.15.255.255",
            "172.32.0.1",
        ] {
            let ip: IpAddr = denied.parse().unwrap();
            assert!(!is_permitted_private_unicast(ip), "must deny {denied}");
        }
    }

    #[test]
    fn canonical_private_host_rule_validates_and_rejects_public_suffixes_and_wildcards() {
        let cgnat_str = Ipv4Addr::new(100, 127, 22, 92).to_string();
        for (raw, expected) in [
            ("box.mesh.internal", "box.mesh.internal"),
            ("*.mesh.internal", "*.mesh.internal"),
            ("*.example.internal", "*.example.internal"),
            ("*.Example.Internal.", "*.example.internal"),
            ("*.corp.example.com", "*.corp.example.com"),
            ("*.dev.acme.io", "*.dev.acme.io"),
            ("*.sub.github.io", "*.sub.github.io"),
            ("foo.github.io", "foo.github.io"),
            ("*.www.ck", "*.www.ck"),
            ("*.city.kawasaki.jp", "*.city.kawasaki.jp"),
            ("*.example.com", "*.example.com"),
            ("*.corp.example.co.uk", "*.corp.example.co.uk"),
            ("localhost", "localhost"),
            ("nas.local", "nas.local"),
            ("10.0.0.5", "10.0.0.5"),
            (cgnat_str.as_str(), cgnat_str.as_str()),
            ("fd01:115c:a1e0:0000::1", "fd01:115c:a1e0::1"),
            ("[::1]", "::1"),
        ] {
            assert_eq!(
                canonical_private_host_rule(raw).as_deref(),
                Ok(expected),
                "{raw:?}"
            );
        }
        for bad in [
            "",
            "  ",
            " example.internal",
            "*",
            "*.",
            "*.com",
            "*.net",
            "*.org",
            "*.internal",
            "*.local",
            "*.localhost",
            "*.co.uk",
            "*.com.au",
            "*.or.jp",
            "*.github.io",
            "*.cloudfront.net",
            "*.s3.amazonaws.com",
            "*.netlify.app",
            "*.pages.dev",
            "*.herokuapp.com",
            "*.appspot.com",
            "*.foo.ck",
            "*.kawasaki.jp",
            "*.compute.amazonaws.com",
            "*.0.0.1",
            "*.127.0.0.1",
            "*.*.example.internal",
            "foo.*.example.internal",
            "http://example.internal",
            "example.internal/path",
            "example.internal:8080",
            "example..internal",
            "-example.internal",
            "é.internal",
        ] {
            assert!(
                canonical_private_host_rule(bad).is_err(),
                "must reject {bad:?}"
            );
        }
    }

    #[test]
    fn policy_check_address_enforces_modes_wildcards_and_metadata_precedence() {
        let allow = WebPrivateNetworkPolicy::default();
        assert!(
            allow
                .check_address(
                    "box.mesh.internal",
                    IpAddr::V4(Ipv4Addr::new(100, 127, 22, 92))
                )
                .is_ok()
        );
        assert!(
            allow
                .check_address("127.0.0.1", "127.0.0.1".parse().unwrap())
                .is_ok()
        );
        assert_eq!(
            allow.check_address("metadata.google.internal", "1.1.1.1".parse().unwrap()),
            Err(AddressClass::Metadata)
        );
        assert_eq!(
            allow.check_address("evil.example", "169.254.169.254".parse().unwrap()),
            Err(AddressClass::Metadata)
        );
        assert_eq!(
            allow.check_address("evil.example", "::ffff:169.254.169.254".parse().unwrap()),
            Err(AddressClass::Metadata)
        );

        let deny = WebPrivateNetworkPolicy::from_json_value(&json!({
            "private_network": "deny",
            "allow_private_hosts": ["*.example.internal", "10.0.0.5", "169.254.169.254", "metadata.google.internal"]
        }))
        .unwrap();
        // Public still passes.
        assert!(
            deny.check_address("example.com", "93.184.216.34".parse().unwrap())
                .is_ok()
        );
        // Subdomain passes, apex refused.
        assert!(
            deny.check_address("app.example.internal", "10.0.0.9".parse().unwrap())
                .is_ok()
        );
        assert!(
            deny.check_address("example.internal", "10.0.0.9".parse().unwrap())
                .is_err()
        );
        // Literal IP match only for literal host, never for named host resolving to that IP.
        assert!(
            deny.check_address("10.0.0.5", "10.0.0.5".parse().unwrap())
                .is_ok()
        );
        assert!(
            deny.check_address("alias.other.internal", "10.0.0.5".parse().unwrap())
                .is_err()
        );
        // Metadata refused even when explicitly listed.
        assert_eq!(
            deny.check_address("169.254.169.254", "169.254.169.254".parse().unwrap()),
            Err(AddressClass::Metadata)
        );
        assert_eq!(
            deny.check_address("metadata.google.internal", "1.1.1.1".parse().unwrap()),
            Err(AddressClass::Metadata)
        );
    }

    #[test]
    fn a_config_object_round_trips_and_a_malformed_one_is_an_error() {
        let config = json!({
            "private_network": "deny",
            "allow_private_hosts": ["*.Example.Internal.", "*.example.internal", "[::1]"],
        });
        let policy = WebPrivateNetworkPolicy::from_json_value(&config).unwrap();
        assert_eq!(policy.mode, PrivateNetworkMode::Deny);
        assert_eq!(policy.allow_private_hosts, ["*.example.internal", "::1"]);
        assert_eq!(
            WebPrivateNetworkPolicy::from_json_value(&policy.to_json()),
            Ok(policy)
        );
        assert_eq!(
            WebPrivateNetworkPolicy::from_json_value(&json!({})),
            Ok(WebPrivateNetworkPolicy::default())
        );
        for bad in [
            json!(null),
            json!([]),
            json!({"private_networks": "deny"}),
            json!({"private_network": "Deny"}),
            json!({"private_network": true}),
            json!({"allow_private_hosts": "a.internal"}),
            json!({"allow_private_hosts": [1]}),
            json!({"allow_private_hosts": ["*.co.uk"]}),
        ] {
            assert!(
                WebPrivateNetworkPolicy::from_json_value(&bad).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn tighten_with_keeps_stricter_mode_and_intersects_exceptions() {
        let allow = WebPrivateNetworkPolicy::default();
        let deny_ab = WebPrivateNetworkPolicy {
            mode: PrivateNetworkMode::Deny,
            allow_private_hosts: vec!["a.internal".into(), "b.internal".into()],
        };
        let deny_bc = WebPrivateNetworkPolicy {
            mode: PrivateNetworkMode::Deny,
            allow_private_hosts: vec!["b.internal".into(), "c.internal".into()],
        };
        assert_eq!(allow.tighten_with(&deny_ab), deny_ab);
        assert_eq!(deny_ab.tighten_with(&allow), deny_ab);
        assert_eq!(
            deny_ab.tighten_with(&deny_bc),
            WebPrivateNetworkPolicy {
                mode: PrivateNetworkMode::Deny,
                allow_private_hosts: vec!["b.internal".into()],
            }
        );
    }
}
