# toshi-egress-proxy

Pure-Rust SSRF-hardened egress policy and loopback HTTP/`CONNECT` proxy
workspace.

## Crates

| Crate | Purpose | TLS / crypto deps |
| --- | --- | --- |
| [`toshi-egress-policy`](crates/toshi-egress-policy) | SSRF IP/CIDR classification, domain allow/deny matching, public host/HTTPS URL validation, web URL parsing with private-network and public-suffix policy (`web`), and streaming secret redaction (`SecretRedactor`, `StreamingRedactor`, `ExactByteMatcher`) | None (`aho-corasick`, `base64`, `psl`, `serde`, `serde_json` only) |
| [`toshi-egress-proxy`](crates/toshi-egress-proxy) | Loopback HTTP/`CONNECT` proxy, single-lookup DNS rebinding protection, interactive unlisted-host approval hooks, and TLS-terminating header credential brokering (re-exports `toshi-egress-policy`) | `rustls`, `rcgen`, `rustls-native-certs`, `zeroize` |

## Usage

Depend only on `toshi-egress-policy` when you need IP classification, host
validation, web URL egress checks, or secret redaction without TLS or networking
dependencies:

```toml
[dependencies]
toshi-egress-policy = "0.2.0"
```

Depend on `toshi-egress-proxy` when you need the loopback proxy server:

```toml
[dependencies]
toshi-egress-proxy = "0.2.0"
```

## Checks

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
cargo package --workspace --list
```

## License

Dual-licensed under either of:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT License ([LICENSE-MIT](LICENSE-MIT))

at your option (`Apache-2.0 OR MIT`).
