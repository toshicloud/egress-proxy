use std::cell::RefCell;
use std::net::Ipv4Addr;

use super::*;
use crate::address_table::domain_matches;

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn ip(text: &str) -> IpAddr {
    text.parse().expect("an address")
}

/// Each refusal as the tests below compare it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    Scheme,
    Malformed,
    NotAllowed,
    Denied,
    Metadata,
    NotPublic,
    NoAddress,
}

fn reason(refusal: &WebEgressRefusal) -> Reason {
    let (reason, name) = match refusal {
        WebEgressRefusal::InvalidUrl(UrlParseError::UnsupportedScheme(_)) => {
            (Reason::Scheme, "scheme")
        }
        WebEgressRefusal::InvalidUrl(_) => (Reason::Malformed, "malformed"),
        WebEgressRefusal::NotAllowed { .. } => (Reason::NotAllowed, "not-allowed"),
        WebEgressRefusal::Denied { .. } => (Reason::Denied, "denied"),
        WebEgressRefusal::Metadata { .. } => (Reason::Metadata, "metadata"),
        WebEgressRefusal::NotPublic { .. } => (Reason::NotPublic, "not-public"),
        WebEgressRefusal::NoAddress { .. } => (Reason::NoAddress, "no-address"),
    };
    assert_eq!(refusal.name(), name);
    reason
}

fn parse_reason(error: UrlParseError) -> Reason {
    reason(&error.into())
}

/// `raw` parsed and checked against the allow list, where there is one, and the deny list.
fn check(
    raw: &str,
    allowed: Option<&[&str]>,
    denied: &[&str],
    resolver: Option<&dyn DnsResolver>,
) -> Result<Option<Vec<IpAddr>>, WebEgressRefusal> {
    let url = ParsedUrl::parse(raw)?;
    let allowed = allowed.map(strings);
    check_url_egress(&url, allowed.as_deref(), &strings(denied), resolver)
}

/// Why `raw` is refused with no resolver, or `None` where it passes.
fn refused(raw: &str, allowed: Option<&[&str]>, denied: &[&str]) -> Option<Reason> {
    check(raw, allowed, denied, None)
        .err()
        .map(|refusal| reason(&refusal))
}

/// A resolver that answers the same addresses for every name and records each lookup.
struct Fixed {
    addresses: Vec<IpAddr>,
    asked: RefCell<Vec<(String, u16)>>,
}

impl Fixed {
    fn new(addresses: &[&str]) -> Fixed {
        Fixed {
            addresses: addresses.iter().copied().map(ip).collect(),
            asked: RefCell::new(Vec::new()),
        }
    }

    fn asked(&self) -> Vec<(String, u16)> {
        self.asked.borrow().clone()
    }
}

impl DnsResolver for Fixed {
    fn lookup(&self, host: &str, port: u16) -> Vec<IpAddr> {
        self.asked.borrow_mut().push((host.to_owned(), port));
        self.addresses.clone()
    }
}

#[test]
fn a_private_loopback_link_local_or_multicast_literal_is_refused_and_a_metadata_one_is_metadata() {
    for raw in [
        "http://127.0.0.1/",
        "http://10.0.0.1/",
        "http://192.168.1.1/",
        "http://172.16.0.1/",
        "http://169.254.1.1/",
        "http://[::1]/",
        "http://224.0.0.1/",
        "http://[::ffff:127.0.0.1]/",
        "http://0.0.0.0/",
    ] {
        assert_eq!(refused(raw, None, &[]), Some(Reason::NotPublic), "{raw}");
    }
    for raw in [
        "http://169.254.169.254/latest/meta-data/",
        "http://[fd00:ec2::254]/",
        "http://[::ffff:169.254.169.254]/",
    ] {
        assert_eq!(refused(raw, None, &[]), Some(Reason::Metadata), "{raw}");
    }
    let refusal = check("http://169.254.169.254/", None, &[], None).unwrap_err();
    assert_eq!(
        refusal,
        WebEgressRefusal::Metadata {
            host: "169.254.169.254".into(),
            address: Some(ip("169.254.169.254")),
        }
    );
    assert_eq!(
        refusal.to_string(),
        "169.254.169.254 is a cloud metadata endpoint"
    );
}

#[test]
fn an_ipv4_address_in_any_whatwg_form_is_read_as_the_address_it_names_and_checked_as_one() {
    for raw in [
        "http://0x7f.1/",
        "http://0x7F.0.0.1/",
        "http://2130706433/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "http://127.0.0.1./",
        "http:\\\\127.0.0.1\\",
        "HTTP://0x7f.1:80/",
    ] {
        let url = ParsedUrl::parse(raw).unwrap_or_else(|refusal| panic!("{raw}: {refusal:?}"));
        assert_eq!(url.host(), "127.0.0.1", "{raw}");
        assert_eq!(
            url.to_string(),
            "http://127.0.0.1/",
            "{raw}: the URL fetched is the one checked"
        );
        assert_eq!(refused(raw, None, &[]), Some(Reason::NotPublic), "{raw}");
    }
    assert_eq!(
        ParsedUrl::parse("http://0xa9fea9fe/").map(|url| url.host().to_owned()),
        Ok("169.254.169.254".into())
    );
    assert_eq!(
        refused("http://0xa9fea9fe/", None, &[]),
        Some(Reason::Metadata)
    );
    // A host that ends in a number but is no IPv4 address is refused, not looked up as a name.
    for raw in [
        "http://1.2.3.4.5/",
        "http://256.1.1.1/",
        "http://0x7g.1/",
        "http://4294967296/",
        "http://a.1/",
    ] {
        assert_eq!(
            ParsedUrl::parse(raw).map_err(parse_reason),
            Err(Reason::Malformed),
            "{raw}"
        );
    }
}

#[test]
fn userinfo_an_encoded_host_and_a_scheme_other_than_http_are_refused_before_any_check() {
    for raw in [
        "http://user@example/",
        "http://example.com@127.0.0.1/",
        "http://%31%32%37.0.0.1/",
        "http://ex\u{e4}mple.com/",
        "http://exa mple.com/",
        "http://example.com:0/",
        "http:///",
    ] {
        assert_eq!(
            ParsedUrl::parse(raw).map_err(parse_reason),
            Err(Reason::Malformed),
            "{raw}"
        );
    }
    for raw in [
        "ftp://example.com/",
        "file:///etc/passwd",
        "gopher://127.0.0.1/",
    ] {
        assert_eq!(
            ParsedUrl::parse(raw).map_err(parse_reason),
            Err(Reason::Scheme),
            "{raw}"
        );
    }
}

#[test]
fn a_public_literal_passes_and_is_the_one_address_pinned() {
    assert_eq!(
        check("http://93.184.216.34/", None, &[], None),
        Ok(Some(vec![ip("93.184.216.34")]))
    );
    let resolver = Fixed::new(&["127.0.0.1"]);
    assert_eq!(
        check("https://8.8.8.8/", None, &[], Some(&resolver)),
        Ok(Some(vec![ip("8.8.8.8")]))
    );
    assert!(
        resolver.asked().is_empty(),
        "an IP literal is never looked up"
    );
}

#[test]
fn a_name_is_resolved_once_and_only_its_checked_addresses_are_pinned() {
    let resolver = Fixed::new(&["93.184.216.34", "8.8.8.8"]);
    assert_eq!(
        check("https://example.com/a", None, &[], Some(&resolver)),
        Ok(Some(vec![ip("93.184.216.34"), ip("8.8.8.8")]))
    );
    assert_eq!(resolver.asked(), [("example.com".to_owned(), 443)]);
    assert_eq!(
        check("https://example.com/", None, &[], None),
        Ok(None),
        "no resolver: no address was checked"
    );
}

#[test]
fn a_name_that_resolves_to_a_private_or_metadata_address_is_refused_after_one_lookup() {
    let private = Fixed::new(&["93.184.216.34", "127.0.0.1"]);
    let refusal = check("http://rebind.example/", None, &[], Some(&private)).unwrap_err();
    assert_eq!(
        refusal,
        WebEgressRefusal::NotPublic {
            host: "rebind.example".into(),
            address: ip("127.0.0.1"),
            class: AddressClass::Loopback,
        }
    );
    assert!(
        refusal.to_string().contains("resolves to 127.0.0.1"),
        "{refusal}"
    );
    assert_eq!(private.asked(), [("rebind.example".to_owned(), 80)]);
    let metadata = Fixed::new(&["169.254.169.254"]);
    assert_eq!(
        check("http://meta.example:8080/", None, &[], Some(&metadata))
            .map_err(|refusal| reason(&refusal)),
        Err(Reason::Metadata)
    );
    assert_eq!(metadata.asked(), [("meta.example".to_owned(), 8080)]);
    let none = Fixed::new(&[]);
    assert_eq!(
        check("http://void.example/", None, &[], Some(&none)).map_err(|refusal| reason(&refusal)),
        Err(Reason::NoAddress)
    );
    assert_eq!(none.asked().len(), 1);
    // A host the lists refuse is never looked up.
    let unused = Fixed::new(&["93.184.216.34"]);
    assert!(check("http://example.com/", None, &["example.com"], Some(&unused)).is_err());
    assert!(
        check(
            "http://example.com/",
            Some(&["other.org"]),
            &[],
            Some(&unused)
        )
        .is_err()
    );
    assert!(unused.asked().is_empty());
}

#[test]
fn a_wildcard_names_every_subdomain_and_not_its_suffix_or_a_lookalike() {
    assert!(domain_matches("*.example.com", "a.example.com"));
    assert!(domain_matches("*.example.com", "a.b.example.com"));
    assert!(domain_matches("*.example.com", "A.Example.COM."));
    assert!(!domain_matches("*.example.com", "example.com"));
    assert!(!domain_matches("*.example.com", "badexample.com"));
    assert!(!domain_matches("*.example.com", "a.example.com.evil.org"));
    assert!(domain_matches("example.com", "EXAMPLE.com."));
    assert!(!domain_matches("example.com", "a.example.com"));
    assert!(
        !domain_matches("*.0.0.1", "127.0.0.1"),
        "a wildcard never names an IP literal"
    );
    assert!(domain_matches("[::1]", "::1"));
    assert!(domain_matches("127.0.0.1", "127.0.0.1"));
    assert!(!domain_matches("*", "example.com"));
    assert!(
        !listed(&["*"], "example.com"),
        "a bare * on an allow list allows nothing"
    );
    assert!(
        denied_by(&["*"], "example.com"),
        "a bare * on a deny list denies everything"
    );
    assert!(denied_by(&[" * "], "127.0.0.1"));
    assert!(
        denied_by(&["93.184.216.34"], "[::ffff:93.184.216.34]"),
        "a deny reads a mapped address as IPv4"
    );
    assert!(denied_by(&["93.184.216.34"], "::ffff:5db8:d822"));
    assert!(denied_by(&["[::ffff:93.184.216.34]"], "93.184.216.34"));
    assert!(
        !denied_by(&["93.184.216.34"], "::93.184.216.34"),
        "an IPv4-compatible address isn't mapped"
    );
    assert!(
        !listed(&["93.184.216.34"], "::ffff:93.184.216.34"),
        "an allow list compares addresses as written"
    );
}

#[test]
fn a_public_host_passes_where_no_list_refuses_it() {
    for raw in [
        "https://example.com/",
        "https://other.org/",
        "https://93.184.216.34/",
        "https://a.example.com/",
    ] {
        assert_eq!(refused(raw, None, &[]), None, "{raw}");
        assert_eq!(refused(raw, None, &["unrelated.test"]), None, "{raw}");
    }
    let resolver = Fixed::new(&["93.184.216.34"]);
    assert_eq!(
        check(
            "https://other.org/",
            Some(&["other.org"]),
            &[],
            Some(&resolver)
        ),
        Ok(Some(vec![ip("93.184.216.34")])),
        "resolved and pinned"
    );
}

#[test]
fn the_deny_list_refuses_whatever_an_allow_list_names() {
    let denies: &[&str] = &["bad.example.com", "*.evil.org"];
    assert_eq!(refused("https://a.example.com/", None, denies), None);
    let exact = ["https://bad.example.com/", "https://BAD.example.com./"];
    let wildcard = ["https://x.evil.org/", "https://a.b.evil.org/"];
    for raw in exact.into_iter().chain(wildcard) {
        assert_eq!(refused(raw, None, denies), Some(Reason::Denied), "{raw}");
    }
    assert_eq!(
        refused("https://evil.org/", None, denies),
        None,
        "a wildcard spares its apex"
    );
    for allowed in ["bad.example.com", "*.example.com"] {
        assert_eq!(
            refused("https://bad.example.com/", Some(&[allowed]), denies),
            Some(Reason::Denied),
            "{allowed}: an allow list never lifts a deny"
        );
    }
    for raw in [
        "https://a.example.com/",
        "https://other.org/",
        "https://93.184.216.34/",
    ] {
        assert_eq!(
            refused(raw, None, &["*"]),
            Some(Reason::Denied),
            "bare * {raw}"
        );
    }
    assert_eq!(
        refused("https://a.example.com/", Some(&["a.example.com"]), &["*"]),
        Some(Reason::Denied),
        "bare * beats an allow list"
    );
    let literal: &[&str] = &["93.184.216.34"];
    assert_eq!(
        refused("https://93.184.216.34/", None, literal),
        Some(Reason::Denied),
        "IP"
    );
    for raw in [
        "http://[::ffff:93.184.216.34]/",
        "http://[::ffff:5db8:d822]/",
    ] {
        assert_eq!(
            refused(raw, None, literal),
            Some(Reason::Denied),
            "mapped {raw}"
        );
    }
    let mapped: &[&str] = &["::ffff:93.184.216.34"];
    for raw in ["http://93.184.216.34/", "http://[::ffff:5db8:d822]/"] {
        assert_eq!(
            refused(raw, None, mapped),
            Some(Reason::Denied),
            "IPv4 {raw}"
        );
    }
    assert_eq!(
        refused("http://93.184.216.35/", None, mapped),
        None,
        "another address"
    );
}

#[test]
fn an_allow_list_never_lifts_the_address_rules() {
    let allowed: Option<&[&str]> = Some(&[
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.1",
        "internal.example",
    ]);
    assert_eq!(
        refused("http://127.0.0.1/", allowed, &[]),
        Some(Reason::NotPublic)
    );
    assert_eq!(
        refused("http://10.0.0.1/", allowed, &[]),
        Some(Reason::NotPublic)
    );
    assert_eq!(
        refused("http://169.254.169.254/", allowed, &[]),
        Some(Reason::Metadata)
    );
    let resolver = Fixed::new(&["10.0.0.1"]);
    assert_eq!(
        check("http://internal.example/", allowed, &[], Some(&resolver))
            .map_err(|refusal| reason(&refusal)),
        Err(Reason::NotPublic),
        "a resolved private address"
    );
}

#[test]
fn an_allow_list_only_narrows() {
    assert_eq!(
        refused("https://a.example.com/", Some(&["*.example.com"]), &[]),
        None
    );
    assert_eq!(
        refused("https://b.other.org/", Some(&["*.example.com"]), &[]),
        Some(Reason::NotAllowed)
    );
    assert_eq!(
        refused("https://a.example.com/", Some(&[]), &[]),
        Some(Reason::NotAllowed),
        "empty: nothing"
    );
    assert_eq!(
        refused("https://a.example.com/", Some(&["*"]), &[]),
        Some(Reason::NotAllowed),
        "bare *: nothing"
    );
    for raw in [
        "http://[::ffff:93.184.216.34]/",
        "http://[::ffff:5db8:d822]/",
    ] {
        assert_eq!(
            refused(raw, Some(&["93.184.216.34"]), &[]),
            Some(Reason::NotAllowed),
            "{raw}: an IPv4 entry doesn't widen to its mapped spelling"
        );
    }
    assert_eq!(
        refused("http://93.184.216.34/", Some(&["93.184.216.34"]), &[]),
        None
    );
    let denies: &[&str] = &["b.example.com"];
    assert_eq!(
        refused("https://a.example.com/", Some(&["c.example.com"]), denies),
        Some(Reason::NotAllowed)
    );
    assert_eq!(
        refused("https://b.example.com/", Some(&["b.example.com"]), denies),
        Some(Reason::Denied)
    );
    assert_eq!(
        refused("https://c.example.com/", Some(&["c.example.com"]), denies),
        None
    );
    assert_eq!(
        refused("https://a.example.com/", Some(&["a.example.com"]), denies),
        None
    );
}

#[test]
fn a_redirect_target_is_resolved_against_the_url_and_checked_as_its_own() {
    let url = ParsedUrl::parse("https://a.example.com/dir/page?q=1").unwrap();
    let join = |location: &str| url.join(location).map(|target| target.to_string());
    assert_eq!(join("/x"), Ok("https://a.example.com/x".into()));
    assert_eq!(join("y"), Ok("https://a.example.com/dir/y".into()));
    assert_eq!(
        join("//b.example.com/z"),
        Ok("https://b.example.com/z".into())
    );
    assert_eq!(join("http://0x7f.1/"), Ok("http://127.0.0.1/".into()));
    assert_eq!(join("http://u@example/"), Err(UrlParseError::Userinfo));
    let denies = strings(&["bad.example.com"]);
    let target = |location: &str| {
        let target = url.join(location).unwrap();
        check_url_egress(&target, None, &denies, None)
            .err()
            .map(|refusal| reason(&refusal))
    };
    assert_eq!(
        target("http://169.254.169.254/latest/meta-data/"),
        Some(Reason::Metadata)
    );
    assert_eq!(target("http://0x7f.1/"), Some(Reason::NotPublic));
    assert_eq!(target("https://bad.example.com/"), Some(Reason::Denied));
    assert_eq!(
        target("https://unlisted.org/"),
        None,
        "a public target no list names passes"
    );
}

#[test]
fn cloud_metadata_hostnames_are_refused_pre_dns_even_when_listed() {
    let resolver = Fixed::new(&["93.184.216.34"]);
    for raw in [
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://METADATA.GOOGLE.INTERNAL./computeMetadata/v1/",
        "http://sub.metadata.google.internal/",
        "http://metadata.goog/",
        "http://metadata.azure.internal/metadata/instance",
        "http://metadata.azure.internal./",
        "http://instance-data/latest/meta-data/",
        "http://instance-data.ec2.internal/latest/meta-data/",
    ] {
        let refusal = check(raw, None, &[], Some(&resolver)).unwrap_err();
        assert_eq!(reason(&refusal), Reason::Metadata, "{raw}");
        let host = ParsedUrl::parse(raw).unwrap().host().to_owned();
        let listed_refusal = check(raw, Some(&[host.as_str()]), &[], Some(&resolver)).unwrap_err();
        assert_eq!(
            reason(&listed_refusal),
            Reason::Metadata,
            "{raw}: allowed_domains cannot lift metadata"
        );
    }
    assert!(
        resolver.asked().is_empty(),
        "metadata hostnames must never reach DNS: {:?}",
        resolver.asked()
    );

    let start = ParsedUrl::parse("https://example.com/").unwrap();
    let target = start
        .join("http://metadata.google.internal/computeMetadata/v1/")
        .unwrap();
    let redir_refusal = check_url_egress(&target, None, &[], Some(&resolver)).unwrap_err();
    assert_eq!(reason(&redir_refusal), Reason::Metadata);
    assert!(resolver.asked().is_empty());
}

#[test]
fn check_url_egress_with_policy_handles_allow_deny_mixed_dns_and_canonical_hosts() {
    let allow = WebPrivateNetworkPolicy::default();
    let deny = WebPrivateNetworkPolicy {
        mode: PrivateNetworkMode::Deny,
        allow_private_hosts: vec![
            "*.example.internal".into(),
            "10.0.0.5".into(),
            "169.254.169.254".into(),
        ],
    };

    // Allow mode permits shared/CGNAT, RFC 1918, loopback, and ULA literals and named hosts.
    let cgnat_ip = IpAddr::V4(Ipv4Addr::new(100, 127, 22, 92));
    let cgnat_ip_str = cgnat_ip.to_string();
    let ts_resolver = Fixed::new(&[cgnat_ip_str.as_str()]);
    let ts_url = ParsedUrl::parse("http://box.mesh.internal/").unwrap();
    assert_eq!(
        check_url_egress_with_policy(&ts_url, None, &[], &allow, Some(&ts_resolver)).unwrap(),
        Some(vec![cgnat_ip])
    );
    let cgnat_url = format!("http://{cgnat_ip}/");
    for ip_url in [
        cgnat_url.as_str(),
        "http://10.0.0.5/",
        "http://192.168.1.2/",
        "http://127.0.0.1/",
        "http://[::1]/",
        "http://[fd01:115c:a1e0::1]/",
    ] {
        let parsed = ParsedUrl::parse(ip_url).unwrap();
        assert!(
            check_url_egress_with_policy(&parsed, None, &[], &allow, None).is_ok(),
            "{ip_url}"
        );
    }

    // Mixed public + metadata rejected whole even in allow mode.
    let mixed_meta = Fixed::new(&["93.184.216.34", "169.254.169.254"]);
    let pub_url = ParsedUrl::parse("http://mixed.example/").unwrap();
    assert_eq!(
        reason(
            &check_url_egress_with_policy(&pub_url, None, &[], &allow, Some(&mixed_meta))
                .unwrap_err()
        ),
        Reason::Metadata
    );
    // IPv4-mapped metadata literal rejected in allow and deny modes.
    let mapped_meta = ParsedUrl::parse("http://[::ffff:169.254.169.254]/").unwrap();
    assert_eq!(
        reason(&check_url_egress_with_policy(&mapped_meta, None, &[], &allow, None).unwrap_err()),
        Reason::Metadata
    );
    assert_eq!(
        reason(&check_url_egress_with_policy(&mapped_meta, None, &[], &deny, None).unwrap_err()),
        Reason::Metadata
    );

    // Deny mode rejects mixed public + private DNS answer whole.
    let mixed_priv = Fixed::new(&["93.184.216.34", "10.0.0.5"]);
    assert_eq!(
        reason(
            &check_url_egress_with_policy(&pub_url, None, &[], &deny, Some(&mixed_priv))
                .unwrap_err()
        ),
        Reason::NotPublic
    );
    // Wildcard matches subdomain, never apex.
    let sub_url = ParsedUrl::parse("http://app.example.internal/").unwrap();
    let apex_url = ParsedUrl::parse("http://example.internal/").unwrap();
    let priv_resolver = Fixed::new(&["10.0.0.9"]);
    assert!(check_url_egress_with_policy(&sub_url, None, &[], &deny, Some(&priv_resolver)).is_ok());
    assert_eq!(
        reason(
            &check_url_egress_with_policy(&apex_url, None, &[], &deny, Some(&priv_resolver))
                .unwrap_err()
        ),
        Reason::NotPublic
    );
    // Named host resolving to listed IP literal does NOT match the literal rule.
    let alias_url = ParsedUrl::parse("http://alias.other.internal/").unwrap();
    let listed_ip_resolver = Fixed::new(&["10.0.0.5"]);
    assert_eq!(
        reason(
            &check_url_egress_with_policy(&alias_url, None, &[], &deny, Some(&listed_ip_resolver))
                .unwrap_err()
        ),
        Reason::NotPublic
    );
}

#[test]
fn eks_pod_identity_endpoints_are_metadata_in_every_mode_as_literals_and_as_answers() {
    let deny = WebPrivateNetworkPolicy {
        mode: PrivateNetworkMode::Deny,
        allow_private_hosts: vec![
            "box.mesh.internal".into(),
            "fd00:ec2::23".into(),
            "169.254.170.23".into(),
        ],
    };
    for policy in [WebPrivateNetworkPolicy::default(), deny] {
        for raw in [
            "https://[fd00:ec2::23]/v1/credentials",
            "http://[fd00:0ec2:0::0023]/v1/credentials",
            "http://169.254.170.23/v1/credentials",
            "http://[::ffff:169.254.170.23]/v1/credentials",
        ] {
            let url = ParsedUrl::parse(raw).unwrap();
            let refusal = check_url_egress_with_policy(&url, None, &[], &policy, None).unwrap_err();
            assert_eq!(reason(&refusal), Reason::Metadata, "{raw} {policy:?}");
        }
        let url = ParsedUrl::parse("https://box.mesh.internal/").unwrap();
        for address in ["fd00:ec2::23", "169.254.170.23"] {
            let resolver = Fixed::new(&["fd01:115c:a1e0::1", address]);
            assert_eq!(
                check_url_egress_with_policy(&url, None, &[], &policy, Some(&resolver)),
                Err(WebEgressRefusal::Metadata {
                    host: "box.mesh.internal".into(),
                    address: Some(ip(address)),
                }),
                "{policy:?}"
            );
        }
        let private = Fixed::new(&["fd00:ec2::24"]);
        assert_eq!(
            check_url_egress_with_policy(&url, None, &[], &policy, Some(&private)),
            Ok(Some(vec![ip("fd00:ec2::24")])),
            "a neighbour keeps its own class: {policy:?}"
        );
    }
}

#[test]
fn each_parse_error_names_its_cause_and_never_repeats_the_url() {
    for (raw, error) in [
        ("  ", UrlParseError::Empty),
        ("http://a.example/\u{7}b", UrlParseError::ControlCharacter),
        ("example.com/a", UrlParseError::MissingScheme),
        (
            "FTP://a.example/",
            UrlParseError::UnsupportedScheme("ftp".into()),
        ),
        ("http://user:hunter2@a.example/", UrlParseError::Userinfo),
        ("http://a.example:x/", UrlParseError::InvalidPort),
        ("http://a.example:65536/", UrlParseError::InvalidPort),
        ("http:///", UrlParseError::MissingHost),
        ("http://[::1/", UrlParseError::InvalidIpv6),
        ("http://[::g]/", UrlParseError::InvalidIpv6),
        ("http://ex\u{e4}mple.com/", UrlParseError::NonAsciiHost),
        ("http://%31.example/", UrlParseError::PercentEncodedHost),
        ("http://a!b.example/", UrlParseError::InvalidHostCharacter),
        ("http://1.2.3.4.5/", UrlParseError::InvalidIpv4),
        ("http://a..example/", UrlParseError::EmptyHostLabel),
    ] {
        let parsed = ParsedUrl::parse(raw).unwrap_err();
        assert_eq!(parsed, error, "{raw}");
        let refusal = WebEgressRefusal::from(parsed);
        assert_eq!(refusal, WebEgressRefusal::InvalidUrl(error), "{raw}");
        assert!(!refusal.to_string().contains("hunter2"), "{refusal}");
    }
}

#[test]
fn a_url_serializes_with_its_port_query_and_folded_path_and_without_its_fragment() {
    for (raw, serialized, without_query) in [
        (
            "https://A.example:8443/a/./b/../c?q=a b#frag",
            "https://a.example:8443/a/c?q=a%20b",
            "https://a.example:8443/a/c",
        ),
        (
            "https://a.example:443",
            "https://a.example/",
            "https://a.example/",
        ),
        (
            "http://a.example/../..",
            "http://a.example/",
            "http://a.example/",
        ),
        (
            "http://[0:0::1]:8080/x/..",
            "http://[::1]:8080/",
            "http://[::1]:8080/",
        ),
    ] {
        let url = ParsedUrl::parse(raw).unwrap();
        assert_eq!(url.to_string(), serialized, "{raw}");
        assert_eq!(url.normalized_without_query(), without_query, "{raw}");
    }
}
