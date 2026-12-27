//! Syntax checks only. Callers must still check resolved addresses before connecting.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::address_table::{AddressClass, classify, embedded_v4};
pub use crate::address_table::{denied_by, domain_matches, ip_literal, listed, normalize_host};

/// Canonical ASCII domain for a public host rule, never a wildcard or an IP literal.
pub fn canonical_public_host(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let host = trimmed.strip_suffix('.').unwrap_or(trimmed);
    let (_, top) = host.rsplit_once('.')?;
    if !is_valid_rfc1123_host(host)
        || is_local_name(host)
        || host.parse::<IpAddr>().is_ok()
        || is_numeric_ipv4_shorthand(host)
        || top.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

/// An exact public domain or a single leading wildcard above a public domain.
pub fn canonical_public_domain_pattern(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(suffix) = trimmed.strip_prefix("*.") {
        canonical_public_host(suffix).map(|host| format!("*.{host}"))
    } else {
        canonical_public_host(trimmed)
    }
}

/// An absolute HTTPS URL without userinfo, fragments, backslashes, whitespace or controls.
/// Unlike domain rules, this accepts public IP literals, but never IPv4 embedded in IPv6.
pub fn is_strict_public_https_url(raw: &str) -> bool {
    let Some(rest) = raw.strip_prefix("https://") else {
        return false;
    };
    if raw.contains(['#', '\\']) || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    if authority.is_empty() || authority.starts_with(':') || authority.contains('@') {
        return false;
    }
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((addr, tail)) = bracketed.split_once(']') else {
            return false;
        };
        if !tail.is_empty() && !tail.strip_prefix(':').is_some_and(is_valid_port) {
            return false;
        }
        return addr.parse::<Ipv6Addr>().is_ok_and(|v6| {
            embedded_v4(v6).is_none() && classify(IpAddr::V6(v6)) == AddressClass::Public
        });
    }
    let host = if let Some((host, port)) = authority.rsplit_once(':') {
        if host.is_empty() || host.contains(':') || !is_valid_port(port) {
            return false;
        }
        host
    } else {
        authority
    };
    let normalized = host.strip_suffix('.').unwrap_or(host);
    if normalized.is_empty() || is_local_name(normalized) {
        return false;
    }
    if let Ok(v4) = normalized.parse::<Ipv4Addr>() {
        return classify(IpAddr::V4(v4)) == AddressClass::Public;
    }
    !is_numeric_ipv4_shorthand(normalized) && is_valid_rfc1123_host(normalized)
}

fn is_local_name(host: &str) -> bool {
    host.rsplit('.').next().is_some_and(|top| {
        top.eq_ignore_ascii_case("localhost") || top.eq_ignore_ascii_case("local")
    })
}

fn is_valid_port(port: &str) -> bool {
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && matches!(port.parse::<u16>(), Ok(1..=65_535))
}

pub(crate) fn is_valid_rfc1123_host(host: &str) -> bool {
    (1..=253).contains(&host.len())
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Reject alternate numeric spellings that URL parsers can interpret as IPv4 addresses.
pub(crate) fn is_numeric_ipv4_shorthand(host: &str) -> bool {
    host.split('.').all(|label| {
        if let Some(hex) = label
            .strip_prefix("0x")
            .or_else(|| label.strip_prefix("0X"))
        {
            !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit())
        } else {
            !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_rules_normalize_only_dns_names() {
        for (raw, expected) in [
            ("docs.rs", "docs.rs"),
            (" \tAPI-2.Example.COM. \n", "api-2.example.com"),
            ("123.example.net", "123.example.net"),
        ] {
            assert_eq!(
                canonical_public_host(raw).as_deref(),
                Some(expected),
                "{raw:?}"
            );
        }
        for raw in [
            "",
            "  ",
            ".",
            "a.com..",
            "a..com",
            ".com",
            "-a.com",
            "a-.com",
            "a b.com",
            "a\0b.com",
            "a_b.com",
            "é.com",
            "*.example.com",
            "[a.com]",
            "intranet",
            "localhost",
            "sub.LocalHost.",
            "local",
            "foo.local",
            "1.1.1.1",
            "127.0.0.1",
            "2606:4700:4700::1111",
            "[::1]",
            "0.0.1",
            "0x7f.0.0.1",
            "0X7F.0x1",
            "127.1",
            "2130706433",
            "foo.123",
        ] {
            assert_eq!(canonical_public_host(raw), None, "{raw:?}");
        }
    }

    #[test]
    fn host_length_limits_exclude_the_optional_root_dot() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(
            canonical_public_host(&format!("{longest}.")),
            Some(longest.clone())
        );
        assert_eq!(canonical_public_host(&format!("{longest}b")), None);
        assert_eq!(canonical_public_host(&format!("{label}b.com")), None);
    }

    #[test]
    fn domain_patterns_allow_only_a_leading_wildcard_above_a_valid_domain() {
        for (raw, expected) in [
            ("docs.rs", "docs.rs"),
            ("*.rust-lang.org", "*.rust-lang.org"),
            (" *.Example.COM. ", "*.example.com"),
        ] {
            assert_eq!(
                canonical_public_domain_pattern(raw).as_deref(),
                Some(expected),
                "{raw:?}"
            );
        }
        for raw in [
            "*.0.0.1",
            "*.127.0.0.1",
            "*.com",
            "*",
            "*.",
            "*.*.example.com",
            "*.localhost",
            "*.foo.localhost",
            "*.foo.local",
            "127.0.0.1",
            "[::1]",
            "169.254.169.254",
        ] {
            assert_eq!(canonical_public_domain_pattern(raw), None, "{raw:?}");
        }
    }

    #[test]
    fn https_accepts_names_and_public_address_literals() {
        for url in [
            "https://docs.rs",
            "https://API-2.Example.com.:443/path?q=a@b",
            "https://example.com:1?x=y",
            "https://example.com:65535/",
            "https://1.1.1.1",
            "https://8.8.8.8.:443/",
            "https://[2606:4700:4700::1111]",
            "https://[2606:4700:4700::1111]:443/path",
        ] {
            assert!(is_strict_public_https_url(url), "{url:?}");
        }
    }

    #[test]
    fn https_refuses_malformed_urls_and_ambiguous_authorities() {
        for url in [
            "http://example.com",
            "HTTPS://example.com",
            "https://",
            "https:///path",
            "https://:443",
            "https://foo@example.com",
            "https://example.com/#fragment",
            "https://example.com\\path",
            "https://example.com/a b",
            "https://example.com/\0",
            "https://example.com\n",
            "https://example.com..",
            "https://-example.com",
            "https://ex%61mple.com",
            "https://example。com",
            "https://example.com:",
            "https://example.com:0",
            "https://example.com:+443",
            "https://example.com:65536",
            "https://example.com:443:443",
            "https://2606:4700:4700::1111",
            "https://[2606:4700:4700::1111",
            "https://[2606:4700:4700::1111]extra",
            "https://[2606:4700:4700::1111]:0",
            "https://[1.1.1.1]",
        ] {
            assert!(!is_strict_public_https_url(url), "{url:?}");
        }
    }

    #[test]
    fn https_refuses_local_names_non_public_ips_and_alternate_ip_forms() {
        for host in [
            "localhost",
            "sub.LocalHost.",
            "LOCAL",
            "printer.local",
            "127.0.0.1",
            "10.0.0.1",
            "169.254.1.2",
            "169.254.169.254",
            "[::1]",
            "[fe80::1]",
            "[fd00:ec2::254]",
            "[::ffff:127.0.0.1]",
            "[::ffff:1.1.1.1]",
            "[64:ff9b::1.1.1.1]",
            "127.1",
            "2130706433",
            "0x7f.0.0.1",
            "0X7F.0x1",
        ] {
            assert!(
                !is_strict_public_https_url(&format!("https://{host}/")),
                "{host}"
            );
        }
        for ip in [
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 100, 100, 200),
        ] {
            assert!(
                !is_strict_public_https_url(&format!("https://{ip}/")),
                "{ip}"
            );
        }
    }
}
