# Test data

- `proxy/*.json`: egress proxy test fixtures. Each case gives a `policy` (`network_mode`, `allowed_domains`,
  `denied_domains`), the `host` and `port` a command asked for, the stub resolver's `answers` (one list per
  lookup; a lookup past the last list repeats it) and what the proxy must do in `expect`. A case with
  `"real": true` runs over real TCP: `PUBLIC` and `VICTIM` stand for a public address and a loopback one, and
  the test's dialer routes each to a local listener.
- One case is not here: the shared address space answer, built directly from octets in
  `tests/integration/fixtures.rs`.
- `egress-allowlist.json`: the bundled package registry allowlist.

Every attack has a harmless twin in the same file.
