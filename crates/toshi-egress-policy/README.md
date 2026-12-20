# toshi-egress-policy

Zero-TLS, pure-Rust SSRF IP/CIDR classification, public host and domain rule
validation, and streaming secret redaction.

This crate carries no TLS, cryptography, or networking runtime dependencies
(`aho-corasick`, `base64`, and `serde_json` only). For the full loopback
HTTP/`CONNECT`/TLS-terminating proxy, see `toshi-egress-proxy`.

## Features

- **SSRF IP/CIDR classification (`address_table`, `classify`, `Class`)**:
  classifies IPv4 and IPv6 addresses against the bundled IANA special-purpose
  address registries and cloud metadata endpoints (AWS/GCP/Azure IMDS, IPv6
  IMDS, ECS task metadata, Alibaba metadata — including IPv4-mapped, SIIT,
  NAT64, 6to4, and Teredo forms).
- **Domain rules (`domains`)**: exact host matches, `*.suffix` subdomain
  wildcards (never matching the apex or IP literals), IP literal rules, and
  deny-beats-allow precedence.
- **Public host validation (`host`)**: `canonical_public_host`,
  `canonical_public_domain_pattern`, and `is_strict_public_https_url` syntax
  checks rejecting local names, non-public IPs, embedded IPv4-in-IPv6 literals,
  and alternate numeric IPv4 spellings.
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

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option (`Apache-2.0 OR MIT`).
