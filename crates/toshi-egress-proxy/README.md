# toshi-egress-proxy

Pure-Rust SSRF-hardened loopback HTTP and `CONNECT` egress proxy with domain
allow/deny lists, DNS rebinding protection, interactive unlisted-host approval
hooks, TLS-terminating header credential brokering, and streaming secret
redaction.

Zero-TLS policy primitives (`address_table`, `domains`, `host`,
`stream_redactor`) live in the sibling [`toshi-egress-policy`](../toshi-egress-policy)
crate and are re-exported here for compatibility.

## Features

- **SSRF IP/CIDR classification & DNS rebinding protection (`classify`,
  `decide`)**: classifies resolved IPv4 and IPv6 addresses against the bundled
  IANA special-purpose address registries and cloud metadata endpoints
  (AWS/GCP/Azure IMDS, IPv6 IMDS, ECS task metadata, EKS Pod Identity, Alibaba
  metadata — including IPv4-mapped, SIIT, NAT64, 6to4, and Teredo forms). The
  proxy resolves each host once and dials only an inspected address so DNS
  rebinding cannot bypass policy.
- **Domain allow/deny rules & package registry presets (`Policy`, `domains`,
  `default_registries`)**: supports exact host matches, `*.suffix` subdomain
  wildcards (never matching the apex or IP literals), IP literal rules, and
  deny-beats-allow precedence (with canonical IPv4-mapped matching on deny
  lists), plus optional `ssh_hosts` allowlisting for `CONNECT <host>:22`.
- **Interactive unlisted-host approval hooks (`UnlistedHostHook`,
  `CancellableUnlistedHostHook`)**: allows callers to prompt or decide
  dynamically when a request hits an unlisted host, with cooperative
  cancellation via `CancelToken`.
- **TLS-terminating header credential brokering (`credentials`, `tls`)**:
  injects sensitive headers only inside verified HTTPS tunnels to explicitly
  bound, policy-allowed hosts using an ephemeral per-proxy CA
  (`Proxy::ca_bundle`), while passing all other tunnels through unread and
  stripping proxy/hop-by-hop headers.
- **Streaming response secret redaction (`SecretRedactor`,
  `StreamingRedactor`, `ExactByteMatcher`)**: multi-pattern Aho-Corasick
  redactor expanding secrets across plain, inner Bearer/Basic,
  Base64/Base64URL, URL-encoded, and JSON-escaped variants with chunk-boundary
  holdback for streaming bodies, plus raw byte matching.

## Usage

Add `toshi-egress-proxy` to `Cargo.toml`:

```toml
[dependencies]
toshi-egress-proxy = "0.2.0"
```

Evaluate egress policy decisions, redact secrets, and start a loopback proxy:

```rust
use std::net::IpAddr;
use toshi_egress_proxy::{
    Class, Config, Decision, Mode, Policy, Proxy, Reason, Resolver, SecretRedactor, classify,
    decide, default_registries,
};

// 1. Classify IP addresses against IANA special-purpose & cloud metadata tables.
assert_eq!(classify("93.184.216.34".parse::<IpAddr>().unwrap()), Class::Public);
assert_eq!(classify("169.254.169.254".parse::<IpAddr>().unwrap()), Class::Metadata);
assert_eq!(classify("127.0.0.1".parse::<IpAddr>().unwrap()), Class::Loopback);

// 2. Build a policy and run a single-lookup egress decision.
struct StaticResolver(Vec<IpAddr>);
impl Resolver for StaticResolver {
    fn lookup(&self, _host: &str, _port: u16) -> Vec<IpAddr> {
        self.0.clone()
    }
}

let policy = Policy::new(
    Mode::Proxied,
    vec!["api.example.com".into()],
    vec!["blocked.example.com".into()],
)
.with_registries(default_registries());

let public = StaticResolver(vec!["93.184.216.34".parse().unwrap()]);
assert!(matches!(
    decide(&policy, "api.example.com", 443, &public),
    Decision::Connect { addresses, lookups: 1 } if addresses.len() == 1
));
assert_eq!(
    decide(&policy, "blocked.example.com", 443, &public),
    Decision::Refused(Reason::Denied)
);

let imds = StaticResolver(vec!["169.254.169.254".parse().unwrap()]);
assert_eq!(
    decide(&policy, "api.example.com", 443, &imds),
    Decision::Refused(Reason::Metadata)
);

// 3. Redact secrets across plain and encoded forms.
let redactor = SecretRedactor::from_secrets(["sk_live_example_token_123"]);
assert_eq!(
    redactor.redact_str("token=sk_live_example_token_123"),
    "token=[redacted]"
);

// 4. Start a loopback proxy bound to an ephemeral port.
let proxy = Proxy::start(Config::new(policy)).expect("proxy starts on 127.0.0.1:0");
assert!(proxy.address().ip().is_loopback());
drop(proxy);
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option (`Apache-2.0 OR MIT`).
