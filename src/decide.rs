//! The decision on one request: refuse it, or the addresses to connect to.
//!
//! The order is fixed: the mode, the deny list, the allow lists, the SSH port, one lookup, then every address the
//! lookup gave. The proxy connects only to an address this decision checked, so it never resolves a name again.

use std::net::IpAddr;

use crate::domains;
use crate::policy::{Mode, Policy};
use crate::{Class, classify};

/// Resolves a host name to its addresses. The proxy calls it once per request.
pub trait Resolver: Send + Sync {
    /// The addresses `host` resolves to, in the resolver's order; empty when it resolves to none or fails.
    fn lookup(&self, host: &str, port: u16) -> Vec<IpAddr>;
}

/// Why the proxy refused a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Reason {
    /// The mode has no network.
    None,
    /// No allow list names the host, or the port is 22 and no SSH binding names it.
    NotAllowed,
    /// The deny list names the host.
    Denied,
    /// The name resolved to no address.
    NoAddress,
    /// An address is private.
    Private,
    /// An address is loopback.
    Loopback,
    /// An address is link-local.
    LinkLocal,
    /// An address is multicast.
    Multicast,
    /// An address is a cloud metadata address.
    Metadata,
    /// The request's target, a header or the body carries an active bound credential, in any encoding the
    /// redactor knows: it is never sent.
    CredentialLeak,
}

impl Reason {
    /// The reason's name.
    pub fn name(self) -> &'static str {
        match self {
            Reason::None => "none",
            Reason::NotAllowed => "not-allowed",
            Reason::Denied => "denied",
            Reason::NoAddress => "no-address",
            Reason::Private => "private",
            Reason::Loopback => "loopback",
            Reason::LinkLocal => "link-local",
            Reason::Multicast => "multicast",
            Reason::Metadata => "metadata",
            Reason::CredentialLeak => "credential-leak",
        }
    }

    /// The code a refusal is reported with, the code of the decision that refused it: `unlisted_host` for a host no
    /// allow list names, `rule` for one a deny rule names, `mode_default` when the mode has no network. A
    /// destination refused for its address has no decision code of its own, so it keeps the reason's name.
    pub fn code(self) -> &'static str {
        match self {
            Reason::None => "mode_default",
            Reason::NotAllowed => "unlisted_host",
            Reason::Denied => "rule",
            Reason::CredentialLeak => "credential_leak",
            reason => reason.name(),
        }
    }

    /// The HTTP status the proxy answers with: 403 for a policy refusal or a credential leak, 502 for a destination
    /// it won't reach.
    pub fn status(self) -> u16 {
        match self {
            Reason::None | Reason::NotAllowed | Reason::Denied | Reason::CredentialLeak => 403,
            _ => 502,
        }
    }

    fn of(class: Class) -> Option<Reason> {
        match class {
            Class::Public => None,
            Class::Loopback => Some(Reason::Loopback),
            Class::Private => Some(Reason::Private),
            Class::LinkLocal => Some(Reason::LinkLocal),
            Class::Multicast => Some(Reason::Multicast),
            Class::Metadata => Some(Reason::Metadata),
        }
    }
}

/// What the proxy does with a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// `full`: the proxy isn't consulted, and filters nothing.
    Unfiltered,
    /// Connect to one of these checked addresses, in order. `lookups` is how many times the name was resolved:
    /// 0 for an IP literal, otherwise 1.
    Connect {
        /// The checked addresses.
        addresses: Vec<IpAddr>,
        /// How many lookups the decision made.
        lookups: u32,
    },
    /// Refused.
    Refused(Reason),
}

/// Why `address` may not be reached under `policy`, if it may not. A metadata address is refused whoever names
/// it; any other local address passes only as an IP literal the allow list names.
pub fn address_refusal(policy: &Policy, address: IpAddr) -> Option<Reason> {
    match classify(address) {
        Class::Metadata => Some(Reason::Metadata),
        class => {
            Reason::of(class).filter(|_| !domains::listed(&policy.allowed, &address.to_string()))
        }
    }
}

/// The decision on a request for `host`:`port`.
pub fn decide(policy: &Policy, host: &str, port: u16, resolver: &dyn Resolver) -> Decision {
    match policy.mode {
        Mode::None => return Decision::Refused(Reason::None),
        Mode::Full => return Decision::Unfiltered,
        Mode::Proxied => {}
    }
    if policy.denies(host) {
        return Decision::Refused(Reason::Denied);
    }
    if !policy.lists(host) {
        return Decision::Refused(Reason::NotAllowed);
    }
    if port == 22 && !policy.opens_ssh(host) {
        return Decision::Refused(Reason::NotAllowed);
    }
    let (addresses, lookups) = match domains::literal(host) {
        Some(address) => (vec![address], 0),
        None => {
            let mut answers = Vec::new();
            for address in resolver.lookup(&domains::normalize(host), port) {
                if !answers.contains(&address) {
                    answers.push(address);
                }
            }
            (answers, 1)
        }
    };
    if addresses.is_empty() {
        return Decision::Refused(Reason::NoAddress);
    }
    if let Some(reason) = addresses
        .iter()
        .find_map(|address| address_refusal(policy, *address))
    {
        return Decision::Refused(reason);
    }
    Decision::Connect { addresses, lookups }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use super::*;

    struct Fixed(Vec<IpAddr>, AtomicU32);

    impl Resolver for Fixed {
        fn lookup(&self, _: &str, _: u16) -> Vec<IpAddr> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.clone()
        }
    }

    fn policy(allowed: &[&str]) -> Policy {
        Policy {
            mode: Mode::Proxied,
            allowed: allowed.iter().map(|s| (*s).to_owned()).collect(),
            denied: Vec::new(),
            registries: Vec::new(),
            ssh_hosts: Vec::new(),
        }
    }

    fn resolver(addresses: &[&str]) -> Fixed {
        Fixed(
            addresses
                .iter()
                .map(|a| a.parse().expect("an address"))
                .collect(),
            AtomicU32::new(0),
        )
    }

    #[test]
    fn a_refusal_before_the_lookup_never_resolves() {
        let dns = resolver(&["93.184.216.34"]);
        assert_eq!(
            decide(&policy(&["example.com"]), "other.test", 443, &dns),
            Decision::Refused(Reason::NotAllowed)
        );
        assert_eq!(dns.1.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn port_22_opens_only_to_an_ssh_host() {
        let dns = resolver(&["140.82.112.3"]);
        let open = policy(&["github.com"]);
        assert_eq!(
            decide(&open, "github.com", 22, &dns),
            Decision::Refused(Reason::NotAllowed)
        );
        let open = open.with_ssh_hosts(vec!["github.com".into()]);
        assert!(matches!(
            decide(&open, "github.com", 22, &dns),
            Decision::Connect { lookups: 1, .. }
        ));
    }

    #[test]
    fn an_ssh_host_outside_the_allow_list_is_still_refused() {
        let dns = resolver(&["140.82.112.3"]);
        let open = policy(&["example.com"]).with_ssh_hosts(vec!["github.com".into()]);
        assert_eq!(
            decide(&open, "github.com", 22, &dns),
            Decision::Refused(Reason::NotAllowed)
        );
    }

    #[test]
    fn a_repeated_answer_is_checked_and_connected_once() {
        let dns = resolver(&["93.184.216.34", "93.184.216.34"]);
        assert_eq!(
            decide(&policy(&["example.com"]), "example.com", 443, &dns),
            Decision::Connect {
                addresses: vec!["93.184.216.34".parse().expect("an address")],
                lookups: 1
            }
        );
    }

    #[test]
    fn a_status_tells_a_policy_refusal_from_an_unreachable_destination() {
        assert_eq!(Reason::Denied.status(), 403);
        assert_eq!(Reason::None.status(), 403);
        assert_eq!(Reason::Loopback.status(), 502);
        assert_eq!(Reason::NoAddress.status(), 502);
    }

    #[test]
    fn a_code_names_the_decision_that_refused_and_an_address_refusal_keeps_its_name() {
        assert_eq!(Reason::NotAllowed.code(), "unlisted_host");
        assert_eq!(Reason::Denied.code(), "rule");
        assert_eq!(Reason::None.code(), "mode_default");
        assert_eq!(Reason::Metadata.code(), "metadata");
        assert_eq!(Reason::Private.code(), "private");
    }

    #[test]
    fn a_credential_leak_is_a_policy_refusal_with_its_own_name_and_code() {
        assert_eq!(Reason::CredentialLeak.name(), "credential-leak");
        assert_eq!(Reason::CredentialLeak.code(), "credential_leak");
        assert_eq!(Reason::CredentialLeak.status(), 403);
    }
}
