# toshi-egress-policy

Zero-TLS, pure-Rust SSRF IP/CIDR classification, public host and domain rule
validation, web URL and private-network policy, and streaming secret redaction.

This crate carries no TLS, cryptography, or networking runtime dependencies
(`aho-corasick`, `base64`, `psl`, `serde`, and `serde_json` only). For the full
loopback HTTP/`CONNECT`/TLS-terminating proxy, see `toshi-egress-proxy`.

## Features

- **SSRF IP/CIDR classification (`address_table`, `classify`, `Class`)**:
  classifies IPv4 and IPv6 addresses against the bundled IANA special-purpose
  address registries and cloud metadata endpoints (AWS/GCP/Azure IMDS, IPv6
  IMDS, ECS task metadata, EKS Pod Identity, Alibaba metadata — including
  IPv4-mapped, SIIT, NAT64, 6to4, and Teredo forms).
- **Domain rules (`domains`)**: exact host matches, `*.suffix` subdomain
  wildcards (never matching the apex or IP literals), IP literal rules, and
  deny-beats-allow precedence.
- **Public host validation (`host`)**: `canonical_public_host`,
  `canonical_public_domain_pattern`, and `is_strict_public_https_url` syntax
  checks rejecting local names, non-public IPs, embedded IPv4-in-IPv6 literals,
  and alternate numeric IPv4 spellings.
- **Web URL & private-network policy (`web`)**: decides which `http`/`https` URL
  a client may open before any byte leaves. `ParsedUrl` reads the host by WHATWG
  rules (octal, hex and shorthand IPv4, `\` as `/`), folds dot segments, and
  resolves redirects with `join`. `check_url_egress` and
  `check_url_egress_with_policy` apply allow and deny lists, refuse cloud
  metadata hostnames before DNS, and return only the checked addresses to dial.
  `WebPrivateNetworkPolicy` permits or refuses loopback, RFC 1918, RFC 6598 and
  IPv6 unique-local destinations, and rejects exceptions such as `*.co.uk` or
  `*.github.io` with the bundled Mozilla Public Suffix List. Refusals are typed
  (`WebEgressRefusal`, `UrlParseError`).
- **Streaming secret redaction (`SecretRedactor`, `StreamingRedactor`,
  `ExactByteMatcher`)**: multi-pattern Aho-Corasick redaction across plain,
  inner Bearer/Basic, Base64/Base64URL, URL-encoded, and JSON-escaped variants
  with chunk-boundary holdback, plus `ExactByteMatcher` for arbitrary raw byte
  patterns with bounded NFA memory on large inputs.

## Usage

Add `toshi-egress-policy` to `Cargo.toml`:

```toml
[dependencies]
toshi-egress-policy = "0.2.0"
```

```rust
use std::net::IpAddr;
use toshi_egress_policy::{
    Class, ExactByteMatcher, SecretRedactor, canonical_public_domain_pattern,
    canonical_public_host, classify, is_strict_public_https_url,
};

assert_eq!(classify("93.184.216.34".parse::<IpAddr>().unwrap()), Class::Public);
assert_eq!(classify("169.254.169.254".parse::<IpAddr>().unwrap()), Class::Metadata);
assert_eq!(classify("127.0.0.1".parse::<IpAddr>().unwrap()), Class::Loopback);

assert_eq!(canonical_public_host("API.Example.COM.").as_deref(), Some("api.example.com"));
assert_eq!(canonical_public_domain_pattern("*.example.com").as_deref(), Some("*.example.com"));
assert!(is_strict_public_https_url("https://docs.rs/"));
assert!(!is_strict_public_https_url("https://169.254.169.254/latest/meta-data/"));

let redactor = SecretRedactor::from_secrets(["sk_live_example_token_123"]);
assert_eq!(redactor.redact_str("token=sk_live_example_token_123"), "token=[redacted]");

let matcher = ExactByteMatcher::new([b"secret".as_slice()]);
assert_eq!(matcher.find_iter(b"a secret b").collect::<Vec<_>>(), vec![(2, 8)]);
```

Check a web URL, and each redirect target, before fetching it. A `DnsResolver`
resolves a name once; dial only the addresses the check returns. Without a
resolver the check returns `Ok(None)` for a host name: no address was checked, so
pass each one you dial through `WebPrivateNetworkPolicy::check_address`.

```rust
use std::net::IpAddr;
use toshi_egress_policy::web::{
    DnsResolver, ParsedUrl, WebEgressRefusal, WebPrivateNetworkPolicy,
    check_url_egress_with_policy,
};

struct Fixed(IpAddr);

impl DnsResolver for Fixed {
    fn lookup(&self, _host: &str, _port: u16) -> Vec<IpAddr> {
        vec![self.0]
    }
}

let policy = WebPrivateNetworkPolicy::fail_closed();
let denied = ["*.evil.example".to_owned()];
let public: IpAddr = "93.184.216.34".parse().unwrap();

let url = ParsedUrl::parse("https://example.com/docs/a").unwrap();
let dial = check_url_egress_with_policy(&url, None, &denied, &policy, Some(&Fixed(public)));
assert_eq!(dial, Ok(Some(vec![public])));

let redirect = url.join("http://0x7f.1/").unwrap();
assert_eq!(redirect.to_string(), "http://127.0.0.1/");
assert!(matches!(
    check_url_egress_with_policy(&redirect, None, &denied, &policy, None),
    Err(WebEgressRefusal::NotPublic { .. })
));
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option (`Apache-2.0 OR MIT`).
