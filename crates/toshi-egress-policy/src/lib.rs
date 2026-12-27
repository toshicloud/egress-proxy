//! `toshi-egress-policy`: pure, zero-TLS SSRF address classification, host/domain rules, and streaming
//! secret redaction.
//!
//! This crate intentionally avoids TLS, cryptography, and networking runtime dependencies so policy evaluation
//! and byte-level redaction stay lightweight and auditable.
//!
//! - **Address classification** ([`address_table`]): classifies IPv4 and IPv6 addresses against the bundled IANA
//!   special-purpose registries and cloud metadata endpoints (including IPv4-mapped, SIIT, NAT64, 6to4, and
//!   Teredo forms).
//! - **Domain rules** ([`domains`]): exact, `*.suffix` wildcard, and IP-literal allow/deny list matching.
//! - **Host validation** ([`host`]): canonical public DNS hostnames, domain patterns, and strict public HTTPS
//!   URL syntax checks.
//! - **Web egress** ([`web`]): an `http`/`https` URL parser that reads hosts by WHATWG rules, private-network and
//!   cloud metadata policy, and DNS-pinned address checks for a client that fetches URLs.
//! - **Secret redaction** ([`stream_redactor`]): multi-pattern Aho-Corasick redaction across plain and encoded
//!   forms, streaming boundary holdback, and [`ExactByteMatcher`] for arbitrary raw byte patterns.

#![forbid(unsafe_code)]

pub mod address_table;
pub mod domains;
pub mod host;
pub mod stream_redactor;
pub mod web;

pub use address_table::{
    AddressClass, AddressClass as Class, AddressTable, Family, GeneratedRow, ROWS, Row, TABLE,
    bundled, classify, embedded_v4,
};
pub use host::{
    canonical_public_domain_pattern, canonical_public_host, is_strict_public_https_url,
};
pub use stream_redactor::{ExactByteMatcher, SecretRedactor, StreamingRedactor};
pub use web::{
    ParsedUrl, UrlParseError, WebEgressRefusal, WebPrivateNetworkPolicy, check_url_egress,
    check_url_egress_with_policy,
};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}
