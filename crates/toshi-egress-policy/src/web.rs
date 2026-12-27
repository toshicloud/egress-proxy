//! Web-fetch egress policy: which `http` or `https` URL a client may open, decided before any byte leaves.
//!
//! - **URL** ([`ParsedUrl`]): parsed by WHATWG's rules where they decide the host (a `\` is a `/`, a host that ends
//!   in a number is an IPv4 address in any of its forms, such as `2130706433` or `0x7f.1`). Fetch the URL as
//!   [`ParsedUrl`] serializes it, so the host that was checked is the host that is fetched. Userinfo, a
//!   percent-encoded or non-ASCII host and control characters are refused rather than interpreted.
//! - **Host lists**: the rules of [`crate::domains`]. An allow list only narrows: a host it doesn't name is refused,
//!   and an empty one refuses every URL. A deny list refuses every host it names, whatever an allow list names; a
//!   bare `*` there refuses every host.
//! - **Cloud metadata**: metadata hostnames are refused before any lookup, and metadata addresses in every form
//!   [`classify`](crate::classify) reads, whatever a list or policy says.
//! - **Private networks** ([`WebPrivateNetworkPolicy`]): loopback, RFC 1918, RFC 6598 and IPv6 unique-local addresses
//!   are permitted or refused by policy. Link-local, unspecified, multicast, broadcast, documentation, benchmarking
//!   and reserved ranges are always refused.
//! - **One lookup** ([`DnsResolver`]): a host name is resolved once, the whole answer is refused if any address in
//!   it fails, and the caller dials only the checked addresses, so DNS rebinding can't steer the fetch.
//!
//! Redirects are the caller's to follow: resolve each `Location` with [`ParsedUrl::join`] and check the target as a
//! URL of its own.

use std::fmt;
use std::net::IpAddr;

use crate::address_table::{AddressClass, denied_by, ip_literal, listed};

mod private_network;
mod public_suffix;
mod url;

pub use private_network::{
    PrivateNetworkMode, WebPrivateNetworkPolicy, canonical_private_host_rule, is_metadata_host,
    is_permitted_private_unicast,
};
pub use public_suffix::{is_icann_public_suffix, is_public_suffix_pattern};
pub use url::{ParsedUrl, UrlParseError};

/// Why a URL is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WebEgressRefusal {
    /// The URL isn't one a web fetch takes.
    InvalidUrl(UrlParseError),
    /// The allow list doesn't name the host.
    NotAllowed { host: String },
    /// The deny list names the host.
    Denied { host: String },
    /// The host is a cloud metadata hostname (`address` is `None`), or is or resolves to a metadata address.
    Metadata {
        host: String,
        address: Option<IpAddr>,
    },
    /// The host is or resolves to an address outside the public internet that the policy doesn't permit.
    NotPublic {
        host: String,
        address: IpAddr,
        class: AddressClass,
    },
    /// The host name resolved to no address.
    NoAddress { host: String },
}

impl WebEgressRefusal {
    /// The refusal's short, stable name.
    pub fn name(&self) -> &'static str {
        match self {
            Self::InvalidUrl(error) => error.name(),
            Self::NotAllowed { .. } => "not-allowed",
            Self::Denied { .. } => "denied",
            Self::Metadata { .. } => "metadata",
            Self::NotPublic { .. } => "not-public",
            Self::NoAddress { .. } => "no-address",
        }
    }
}

impl fmt::Display for WebEgressRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(error) => error.fmt(f),
            Self::NotAllowed { host } => write!(f, "{host} is outside the allowed domains"),
            Self::Denied { host } => write!(f, "{host} is a denied domain"),
            Self::Metadata {
                host,
                address: None,
            } => write!(f, "{host} is a cloud metadata endpoint"),
            Self::Metadata {
                host,
                address: Some(address),
            } => {
                write_resolution(f, host, *address)?;
                write!(f, "{address} is a cloud metadata endpoint")
            }
            Self::NotPublic {
                host,
                address,
                class,
            } => {
                write_resolution(f, host, *address)?;
                write!(
                    f,
                    "{address} is a {} address, which the private-network policy doesn't permit",
                    class.name()
                )
            }
            Self::NoAddress { host } => write!(f, "{host} resolves to no address"),
        }
    }
}

impl std::error::Error for WebEgressRefusal {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidUrl(error) => Some(error),
            _ => None,
        }
    }
}

impl From<UrlParseError> for WebEgressRefusal {
    fn from(error: UrlParseError) -> Self {
        Self::InvalidUrl(error)
    }
}

/// `<host> resolves to <address>: `, unless the host is that address itself.
fn write_resolution(f: &mut fmt::Formatter<'_>, host: &str, address: IpAddr) -> fmt::Result {
    if ip_literal(host) == Some(address) {
        return Ok(());
    }
    write!(f, "{host} resolves to {address}: ")
}

/// Resolves a host name to its addresses, once, for the check and the dial alike.
pub trait DnsResolver {
    /// The addresses `host` resolves to for `port`; empty when it resolves to none.
    fn lookup(&self, host: &str, port: u16) -> Vec<IpAddr>;
}

/// [`check_url_egress_with_policy`] under [`WebPrivateNetworkPolicy::fail_closed`], for callers without a
/// private-network policy of their own: every address outside the public internet is refused.
pub fn check_url_egress(
    url: &ParsedUrl,
    allowed_domains: Option<&[String]>,
    denied_domains: &[String],
    resolver: Option<&dyn DnsResolver>,
) -> Result<Option<Vec<IpAddr>>, WebEgressRefusal> {
    check_url_egress_with_policy(
        url,
        allowed_domains,
        denied_domains,
        &WebPrivateNetworkPolicy::fail_closed(),
        resolver,
    )
}

/// Whether `url` may be fetched, and the only addresses the fetch may dial: the IP literal itself, or the checked
/// addresses `resolver` gave.
///
/// `Ok(None)` means the host is a name and there is no `resolver`, so **no address was checked**: whoever resolves
/// the name must pass every address it dials through [`WebPrivateNetworkPolicy::check_address`].
///
/// In order: `allowed_domains`, which only narrows (`None` allows every host, an empty list none);
/// `denied_domains`; cloud metadata hostnames; then the address rules. An IP literal is checked as written. A host
/// name is looked up once, and one refused address refuses the whole answer.
pub fn check_url_egress_with_policy(
    url: &ParsedUrl,
    allowed_domains: Option<&[String]>,
    denied_domains: &[String],
    private_network: &WebPrivateNetworkPolicy,
    resolver: Option<&dyn DnsResolver>,
) -> Result<Option<Vec<IpAddr>>, WebEgressRefusal> {
    let host = url.host();
    if allowed_domains.is_some_and(|list| !listed(list, host)) {
        return Err(WebEgressRefusal::NotAllowed {
            host: host.to_owned(),
        });
    }
    if denied_by(denied_domains, host) {
        return Err(WebEgressRefusal::Denied {
            host: host.to_owned(),
        });
    }
    if is_metadata_host(host) {
        return Err(WebEgressRefusal::Metadata {
            host: host.to_owned(),
            address: None,
        });
    }
    let addresses = match (ip_literal(host), resolver) {
        (Some(address), _) => vec![address],
        (None, Some(resolver)) => resolver.lookup(host, url.port()),
        (None, None) => return Ok(None),
    };
    if addresses.is_empty() {
        return Err(WebEgressRefusal::NoAddress {
            host: host.to_owned(),
        });
    }
    for &address in &addresses {
        private_network
            .check_address(host, address)
            .map_err(|class| match class {
                AddressClass::Metadata => WebEgressRefusal::Metadata {
                    host: host.to_owned(),
                    address: Some(address),
                },
                class => WebEgressRefusal::NotPublic {
                    host: host.to_owned(),
                    address,
                    class,
                },
            })?;
    }
    Ok(Some(addresses))
}

#[cfg(test)]
mod tests;
