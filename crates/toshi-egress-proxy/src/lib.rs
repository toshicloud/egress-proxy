//! `toshi-egress-proxy`: the loopback HTTP and CONNECT proxy that is a sandboxed command's only way out in
//! `proxied` network mode.
//!
//! Whoever starts a sandbox starts one [`Proxy`] for it with a [`Policy`] (built via [`Policy::new`]) and points
//! the command's proxy variables at [`Proxy::address`]. A long-lived shell can start one before any policy is
//! known, and [`Proxy::set_policy`] replaces the policy while it runs; until then it refuses whatever its starting
//! policy refuses.
//!
//! - **Domain rules** ([`domains`]): a host goes out only when `allowed` or the package registries name it and
//!   `denied` doesn't. A name is matched exactly or by a `*.suffix` wildcard, which covers the subdomains and not
//!   the apex; deny beats allow; IP literals are compared as addresses.
//! - **Address rules** ([`Class`]): every address a name resolves to must be globally reachable by the bundled
//!   IANA special-purpose registries, unless that literal IP is allowed. A cloud metadata address is refused
//!   whoever names it, in every IPv6 form that carries it.
//! - **One lookup** ([`decide()`]): the proxy resolves a name once and connects only to an address it checked,
//!   so a DNS answer that changes after the check (rebinding) can't steer it.
//! - **SSH**: `CONNECT <host>:22` goes only to a host an `ssh_agent` binding names ([`Policy::with_ssh_hosts`]).
//! - **Headers** ([`server`]): proxy credentials and hop-by-hop headers never reach the destination, and a refusal
//!   names the host, the port and the reason, never a header value or a query.
//! - **Credential bindings** ([`credentials`]): a header binding to a host outside the allowed domains is refused.
//!   An admitted one is added only to a request inside a tunnel to that exact host, which the proxy terminates with
//!   its own CA ([`tls`]) after verifying the host's certificate; every other tunnel is passed through unread, and a
//!   plain `http://` request never gets one. [`Proxy::ca_bundle`] is the bundle a command trusts that CA through.
//!
//! `none` refuses everything. `full` doesn't use the proxy; one started in `full` filters nothing but still
//! refuses a metadata address.
//!
//! Pure zero-TLS policy primitives ([`address_table`], [`domains`], [`host`], [`stream_redactor`]) live in
//! `toshi-egress-policy` and are re-exported here for compatibility.

#![forbid(unsafe_code)]

pub mod credentials;
pub mod decide;
pub mod policy;
pub mod server;
pub mod tls;

pub use toshi_egress_policy::{address_table, domains, host, stream_redactor};

pub use address_table::{AddressClass as Class, classify};
pub use decide::{Decision, Reason, Resolver, decide};
pub use policy::{Mode, Policy, default_registries, registries_from_allowlist};
pub use server::{
    CancelGuard, CancelToken, CancellableUnlistedHostHook, Config, Dialer, HostApproval, OnRefusal,
    Proxy, Refused, SystemDialer, SystemResolver, UnlistedHostHook, UnlistedHostRequest,
};
pub use stream_redactor::{ExactByteMatcher, SecretRedactor, StreamingRedactor};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
mod readme_doctests {}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use crate::address_table::AddressTable;

    use super::{Class, classify};

    fn class(text: &str) -> Class {
        classify(text.parse().expect("an address"))
    }

    #[test]
    fn a_table_that_cannot_be_read_is_an_error_and_not_an_empty_table() {
        assert!(AddressTable::parse("{}").is_err());
        assert!(AddressTable::parse(r#"{"rows": []}"#).is_err());
    }

    #[test]
    fn a_neighbour_of_the_metadata_address_keeps_its_own_class() {
        assert_eq!(class("169.254.169.253"), Class::LinkLocal);
        assert_eq!(class("169.254.170.3"), Class::LinkLocal);
        assert_eq!(class("fd00:ec2::253"), Class::Private);
        assert_eq!(
            classify(IpAddr::V4(Ipv4Addr::new(100, 100, 100, 201))),
            Class::Private
        );
    }

    #[test]
    fn the_shared_address_space_is_private_and_the_address_past_it_public() {
        assert_eq!(
            classify(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))),
            Class::Private
        );
        assert_eq!(
            classify(IpAddr::V4(Ipv4Addr::new(100, 127, 255, 255))),
            Class::Private
        );
        assert_eq!(
            classify(IpAddr::V4(Ipv4Addr::new(100, 128, 0, 1))),
            Class::Public
        );
    }

    #[test]
    fn nat64_encoded_alibaba_metadata_address_is_metadata() {
        assert_eq!(
            classify("64:ff9b::6464:64c8".parse().unwrap()),
            Class::Metadata
        );
    }
}
