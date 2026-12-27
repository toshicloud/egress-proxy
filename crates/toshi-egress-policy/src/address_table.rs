//! IP address classification against the bundled special-purpose address table and cloud metadata
//! endpoints, and the host-list rules every egress check shares.
//!
//! A host list entry is a name, matched exactly, a `*.suffix` wildcard, which covers every subdomain of the suffix
//! and not the suffix itself, or an IP literal, compared as an address (`fd00:0ec2::254` is `fd00:ec2::254`). Names
//! are compared without case and without one trailing dot. A wildcard never matches an IP literal, and a bare `*`
//! on a deny list denies every host while on an allow list it allows none.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use serde_json::Value;

mod addresses;

pub use crate::host::{
    canonical_public_domain_pattern, canonical_public_host, is_strict_public_https_url,
};
pub use addresses::{Family, ROWS, Row as GeneratedRow};

/// The bundled address table JSON.
pub const TABLE: &str = include_str!("../data/egress-addresses.json");

/// Cloud metadata endpoints refused regardless of source: AWS/GCP/Azure IMDS, AWS IPv6 IMDS,
/// AWS ECS task metadata, AWS EKS Pod Identity credentials (IPv4 and IPv6), and Alibaba Cloud metadata
/// (constructed from octets).
const METADATA: [IpAddr; 6] = [
    IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)),
    IpAddr::V4(Ipv4Addr::new(169, 254, 170, 2)),
    IpAddr::V4(Ipv4Addr::new(169, 254, 170, 23)),
    IpAddr::V6(Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023)),
    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200)),
];

/// Classification of an IP address for egress rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AddressClass {
    /// Globally reachable.
    Public,
    /// Loopback, unspecified, and `0.0.0.0/8`.
    Loopback,
    /// Non-globally-reachable blocks, strict-refused blocks, and IPv6 outside `2000::/3`.
    Private,
    /// `169.254.0.0/16` and `fe80::/10`.
    LinkLocal,
    /// `224.0.0.0/4` and `ff00::/8`.
    Multicast,
    /// A cloud metadata endpoint.
    Metadata,
}

impl AddressClass {
    /// Whether this class represents a local/non-public destination.
    pub fn is_local(self) -> bool {
        matches!(
            self,
            AddressClass::Loopback
                | AddressClass::Private
                | AddressClass::LinkLocal
                | AddressClass::Multicast
        )
    }

    /// Human-readable class name for refusal reasons.
    pub fn name(self) -> &'static str {
        match self {
            AddressClass::Public => "public",
            AddressClass::Loopback => "loopback",
            AddressClass::Private => "private",
            AddressClass::LinkLocal => "link-local",
            AddressClass::Multicast => "multicast",
            AddressClass::Metadata => "metadata",
        }
    }
}

impl addresses::Row {
    /// Whether `ip` falls within this row's prefix. An IPv4 row's network sits in the top 32 bits.
    pub fn covers(&self, ip: IpAddr) -> bool {
        let bits = match (self.family, ip) {
            (Family::V4, IpAddr::V4(v4)) => u128::from(u32::from(v4)) << 96,
            (Family::V6, IpAddr::V6(v6)) => u128::from(v6),
            _ => return false,
        };
        let shift = 128 - u32::from(self.prefix);
        bits.checked_shr(shift).unwrap_or(0) == self.network.checked_shr(shift).unwrap_or(0)
    }
}

/// The blocks that are neither public nor private, by canonical prefix: `(v4, network, prefix, class)`, the
/// network in its own family's width. A row that is neither strict nor reachable and is none of these is private.
const SPECIAL_BLOCKS: [(bool, u128, u8, AddressClass); 9] = [
    (true, 0, 32, AddressClass::Loopback),
    (true, 0, 8, AddressClass::Loopback),
    (true, 0x7f00_0000, 8, AddressClass::Loopback),
    (false, 0, 128, AddressClass::Loopback),
    (false, 1, 128, AddressClass::Loopback),
    (true, 0xa9fe_0000, 16, AddressClass::LinkLocal),
    (false, 0xfe80 << 112, 10, AddressClass::LinkLocal),
    (true, 0xe000_0000, 4, AddressClass::Multicast),
    (false, 0xff00 << 112, 8, AddressClass::Multicast),
];

/// `ip` with any IPv4 it carries directly unwrapped, or `None` when it is or tunnels a cloud metadata address.
fn screened(ip: IpAddr) -> Option<IpAddr> {
    let ip = match ip {
        IpAddr::V6(v6) => embedded_v4(v6).map_or(ip, IpAddr::V4),
        v4 => v4,
    };
    if METADATA.contains(&ip) {
        return None;
    }
    if let IpAddr::V6(v6) = ip
        && tunnelled_v4(v6)
            .into_iter()
            .any(|v4| METADATA.contains(&IpAddr::V4(v4)))
    {
        return None;
    }
    Some(ip)
}

/// The class of an address no row covers: IPv4 and global unicast IPv6 (`2000::/3`) are public.
fn unlisted(ip: IpAddr) -> AddressClass {
    match ip {
        IpAddr::V4(_) => AddressClass::Public,
        IpAddr::V6(v6) if v6.segments()[0] & 0xe000 == 0x2000 => AddressClass::Public,
        IpAddr::V6(_) => AddressClass::Private,
    }
}

/// One parsed row of the address table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub v4: bool,
    pub network: u128,
    pub prefix: u8,
    pub reachable: Option<bool>,
    pub strict: bool,
    pub name: String,
}

impl Row {
    /// Whether `ip` falls within this row's prefix.
    pub fn covers(&self, ip: IpAddr) -> bool {
        let (v4, bits, width) = match ip {
            IpAddr::V4(v4) => (true, u128::from(u32::from(v4)), 32),
            IpAddr::V6(v6) => (false, u128::from(v6), 128),
        };
        if v4 != self.v4 {
            return false;
        }
        let shift = width - u32::from(self.prefix);
        bits.checked_shr(shift).unwrap_or(0) == self.network.checked_shr(shift).unwrap_or(0)
    }
}

/// Parsed address table sorted most-specific prefix first.
#[derive(Clone, Debug)]
pub struct AddressTable {
    rows: Vec<Row>,
}

impl AddressTable {
    /// Parse an address table from JSON text.
    pub fn parse(text: &str) -> Result<Self, String> {
        let table: Value =
            serde_json::from_str(text).map_err(|error| format!("the address table: {error}"))?;
        let Some(entries) = table.get("rows").and_then(Value::as_array) else {
            return Err("the address table has no rows".into());
        };
        let mut rows = entries
            .iter()
            .map(parse_row)
            .collect::<Result<Vec<_>, _>>()?;
        if rows.is_empty() {
            return Err("the address table has no rows".into());
        }
        rows.sort_by_key(|row| std::cmp::Reverse(row.prefix));
        Ok(Self { rows })
    }

    /// The parsed rows, most-specific prefix first.
    pub fn rows(&self) -> &[Row] {
        &self.rows
    }

    /// Classify `ip` against this table and the cloud metadata list.
    pub fn classify(&self, ip: IpAddr) -> AddressClass {
        let Some(ip) = screened(ip) else {
            return AddressClass::Metadata;
        };
        let Some(row) = self.rows.iter().find(|row| row.covers(ip)) else {
            return unlisted(ip);
        };
        if row.strict {
            return AddressClass::Private;
        }
        if row.reachable == Some(true) {
            return AddressClass::Public;
        }
        SPECIAL_BLOCKS
            .iter()
            .find(|&&(v4, network, prefix, _)| {
                v4 == row.v4 && network == row.network && prefix == row.prefix
            })
            .map_or(AddressClass::Private, |&(.., class)| class)
    }
}

static BUNDLED: LazyLock<Result<AddressTable, String>> =
    LazyLock::new(|| AddressTable::parse(TABLE));

/// Access the bundled address table.
pub fn bundled() -> Result<&'static AddressTable, &'static str> {
    BUNDLED.as_ref().map_err(String::as_str)
}

/// Classify `ip` against the generated [`ROWS`] and the cloud metadata list: the first (most specific) row
/// that covers it gives its class; an address no row covers is public when IPv4 or in `2000::/3`.
pub fn classify(ip: IpAddr) -> AddressClass {
    let Some(ip) = screened(ip) else {
        return AddressClass::Metadata;
    };
    addresses::ROWS
        .iter()
        .find(|row| row.covers(ip))
        .map_or_else(|| unlisted(ip), |row| row.class)
}

fn parse_row(entry: &Value) -> Result<Row, String> {
    let prefix = entry
        .get("prefix")
        .and_then(Value::as_str)
        .ok_or("a row without a prefix")?;
    let (network, length) = prefix
        .split_once('/')
        .ok_or_else(|| format!("a row's prefix {prefix:?} has no length"))?;
    let network: IpAddr = network
        .parse()
        .map_err(|_| format!("a row's prefix {prefix:?} isn't an address"))?;
    let length: u8 = length
        .parse()
        .map_err(|_| format!("a row's prefix {prefix:?} has a bad length"))?;
    let (v4, bits, width) = match network {
        IpAddr::V4(v4) => (true, u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (false, u128::from(v6), 128),
    };
    if u32::from(length) > width {
        return Err(format!(
            "a row's prefix {prefix:?} is longer than its family"
        ));
    }
    let reachable = match entry.get("reachable") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(reachable)) => Some(*reachable),
        Some(_) => {
            return Err(format!(
                "the row {prefix:?} has a reachable that isn't true, false or null"
            ));
        }
    };
    let name = entry
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("the row {prefix:?} has no name"))?;
    Ok(Row {
        v4,
        network: bits,
        prefix: length,
        reachable,
        strict: entry.get("strict").is_some_and(|strict| !strict.is_null()),
        name: name.to_owned(),
    })
}

fn low_v4(bits: u128) -> Ipv4Addr {
    Ipv4Addr::from((bits & 0xffff_ffff) as u32)
}

/// Extract an IPv4 address carried directly in IPv4-mapped, IPv4-translated (SIIT), or NAT64
/// well-known prefix (`64:ff9b::/96`).
pub fn embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return Some(v4);
    }
    match v6.segments() {
        [0, 0, 0, 0, 0xffff, 0, ..] | [0x0064, 0xff9b, 0, 0, 0, 0, ..] => {
            Some(low_v4(u128::from(v6)))
        }
        _ => None,
    }
}

/// Extract IPv4 addresses carried inside tunnelled IPv6 forms (IPv4-compatible, 6to4, Teredo,
/// and local-use NAT64 `64:ff9b:1::/48`) for metadata screening.
fn tunnelled_v4(v6: Ipv6Addr) -> Vec<Ipv4Addr> {
    let bits = u128::from(v6);
    let field = |shift: u32, mask: u128| (bits >> shift) & mask;
    match v6.segments() {
        [0, 0, 0, 0, 0, 0, ..] => vec![low_v4(field(0, 0xffff_ffff))],
        [0x2002, ..] => vec![low_v4(field(80, 0xffff_ffff))],
        [0x2001, 0, ..] => vec![
            low_v4(field(64, 0xffff_ffff)),
            low_v4(!field(0, 0xffff_ffff)),
        ],
        [0x0064, 0xff9b, 0x0001, ..] => vec![
            low_v4(field(64, 0xffff) << 16 | field(40, 0xffff)),
            low_v4(field(64, 0xff) << 24 | field(32, 0xff_ffff)),
            low_v4(field(24, 0xffff_ffff)),
            low_v4(field(0, 0xffff_ffff)),
        ],
        _ => Vec::new(),
    }
}

/// `host` as the lists compare it: trimmed, an IPv6 literal without its brackets, without one trailing dot,
/// lowercase.
pub fn normalize_host(host: &str) -> String {
    let host = host.trim();
    let host = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    let host = host.strip_suffix('.').unwrap_or(host);
    host.to_ascii_lowercase()
}

/// `host` as an IP literal, when it is one.
pub fn ip_literal(host: &str) -> Option<IpAddr> {
    normalize_host(host).parse().ok()
}

/// Whether the list entry `entry` names `host`. An IP literal is compared exactly as an address. The bare wildcard
/// `*` names nothing here; [`denied_by`] reads it.
pub fn domain_matches(entry: &str, host: &str) -> bool {
    let host = normalize_host(host);
    if let Ok(address) = host.parse::<IpAddr>() {
        return ip_literal(entry) == Some(address);
    }
    let entry = normalize_host(entry);
    if host.is_empty() || entry.is_empty() {
        return false;
    }
    match entry.strip_prefix("*.") {
        Some(suffix) => {
            !suffix.is_empty() && host.len() > suffix.len() + 1 && host.ends_with(suffix) && {
                let cut = host.len() - suffix.len() - 1;
                host.as_bytes()[cut] == b'.'
            }
        }
        None => entry == host,
    }
}

/// Whether any entry of `list` names `host`.
pub fn listed<S: AsRef<str>>(list: &[S], host: &str) -> bool {
    list.iter()
        .any(|entry| domain_matches(entry.as_ref(), host))
}

/// Whether a deny list refuses `host`: an entry names it, or the list holds the bare wildcard `*`.
///
/// An IP literal is compared in its canonical form on both sides, so an IPv4 address and its IPv4-mapped IPv6
/// spelling (`93.184.216.34` and `::ffff:93.184.216.34`, or `::ffff:5db8:d822`) deny each other: the address
/// rules read a mapped address as its IPv4 one, and a deny must too. Only a deny list widens this way; [`listed`]
/// compares addresses as written.
pub fn denied_by<S: AsRef<str>>(list: &[S], host: &str) -> bool {
    let address = ip_literal(host).map(|ip| ip.to_canonical());
    list.iter().any(|entry| {
        let entry = entry.as_ref();
        entry.trim() == "*"
            || match address {
                Some(address) => ip_literal(entry).map(|ip| ip.to_canonical()) == Some(address),
                None => domain_matches(entry, host),
            }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_host_list_matches_names_exactly_and_wildcards_at_a_dot() {
        assert!(domain_matches("example.com", "Example.COM."));
        assert!(!domain_matches("example.com", "api.example.com"));
        assert!(domain_matches("*.example.com", "a.b.example.com"));
        assert!(!domain_matches("*.example.com", "example.com"));
        assert!(!domain_matches("*.example.com", "badexample.com"));
    }

    #[test]
    fn a_host_list_compares_ip_literals_as_addresses_and_no_wildcard_matches_one() {
        assert!(domain_matches("fd00:0ec2::254", "[fd00:ec2::254]"));
        assert!(!domain_matches("*.0.0.7", "10.0.0.7"));
        assert!(!domain_matches("10.0.0.7", "10.0.0.8"));
    }

    #[test]
    fn the_bare_wildcard_denies_everything_and_allows_nothing() {
        assert!(denied_by(&["*"], "example.com"));
        assert!(!listed(&["*"], "example.com"));
        assert!(!denied_by(&["other.test"], "example.com"));
    }

    #[test]
    fn a_deny_list_reads_an_ipv4_mapped_address_as_its_ipv4_one_and_an_allow_list_does_not() {
        assert!(denied_by(&["93.184.216.34"], "::ffff:93.184.216.34"));
        assert!(denied_by(&["93.184.216.34"], "[::ffff:5db8:d822]"));
        assert!(denied_by(&["::ffff:93.184.216.34"], "93.184.216.34"));
        assert!(!denied_by(&["93.184.216.35"], "::ffff:93.184.216.34"));
        assert!(!listed(&["93.184.216.34"], "::ffff:93.184.216.34"));
    }

    #[test]
    fn bundled_table_loads_most_specific_first() {
        let table = bundled().expect("bundled table loads");
        let rows = table.rows();
        assert!(rows.iter().any(|r| r.v4) && rows.iter().any(|r| !r.v4));
        assert!(rows.windows(2).all(|pair| pair[0].prefix >= pair[1].prefix));
    }

    #[test]
    fn metadata_endpoints_including_ecs_and_alibaba_are_classified_metadata() {
        assert_eq!(
            classify(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))),
            AddressClass::Metadata
        );
        assert_eq!(
            classify(IpAddr::V4(Ipv4Addr::new(169, 254, 170, 2))),
            AddressClass::Metadata
        );
        assert_eq!(
            classify(IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200))),
            AddressClass::Metadata
        );
        assert_eq!(
            classify(IpAddr::V6(Ipv6Addr::new(
                0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254
            ))),
            AddressClass::Metadata
        );
        // IPv4-mapped Alibaba metadata
        let mapped = Ipv4Addr::new(100, 100, 100, 200).to_ipv6_mapped();
        assert_eq!(classify(IpAddr::V6(mapped)), AddressClass::Metadata);
    }

    #[test]
    fn standard_address_classes() {
        assert_eq!(
            classify(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))),
            AddressClass::Loopback
        );
        assert_eq!(
            classify(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
            AddressClass::Private
        );
        assert_eq!(
            classify(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))),
            AddressClass::LinkLocal
        );
        assert_eq!(
            classify(IpAddr::V4(Ipv4Addr::new(224, 0, 0, 1))),
            AddressClass::Multicast
        );
        assert_eq!(
            classify(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            AddressClass::Public
        );
    }

    #[test]
    fn generated_rows_are_most_specific_first_with_three_strict_rows() {
        assert_eq!(ROWS.len(), 53);
        assert!(ROWS.windows(2).all(|pair| pair[0].prefix >= pair[1].prefix));
        let strict: Vec<(Family, u128, u8)> = ROWS
            .iter()
            .filter(|row| row.strict)
            .map(|row| (row.family, row.network, row.prefix))
            .collect();
        let teredo = u128::from("2001::".parse::<Ipv6Addr>().expect("an address"));
        let six_to_four = u128::from("2002::".parse::<Ipv6Addr>().expect("an address"));
        let dns_sd = u128::from("2001:1::3".parse::<Ipv6Addr>().expect("an address"));
        assert_eq!(strict.len(), 3, "{strict:?}");
        for block in [
            (Family::V6, dns_sd, 128),
            (Family::V6, teredo, 32),
            (Family::V6, six_to_four, 16),
        ] {
            assert!(strict.contains(&block), "{block:?}");
        }
        assert!(
            ROWS.iter()
                .filter(|row| row.strict)
                .all(|row| row.class == AddressClass::Private)
        );
    }

    #[test]
    fn generated_rows_and_the_bundled_table_classify_alike() {
        let table = bundled().expect("bundled table loads");
        let cases = [
            ("3fff::1", AddressClass::Private),
            ("5f00::1", AddressClass::Private),
            ("2001:1::3", AddressClass::Private),
            ("192.0.0.9", AddressClass::Public),
            ("192.0.0.10", AddressClass::Public),
            ("169.254.169.254", AddressClass::Metadata),
            ("169.254.170.2", AddressClass::Metadata),
            ("fd00:ec2::254", AddressClass::Metadata),
            ("169.254.170.23", AddressClass::Metadata),
            ("::ffff:169.254.170.23", AddressClass::Metadata),
            ("fd00:ec2::23", AddressClass::Metadata),
            ("169.254.170.24", AddressClass::LinkLocal),
            ("fd00:ec2::24", AddressClass::Private),
            ("::ffff:8.8.8.8", AddressClass::Public),
            ("::ffff:127.0.0.1", AddressClass::Loopback),
            ("64:ff9b::8.8.8.8", AddressClass::Public),
            ("64:ff9b:1::a9fe:a9fe", AddressClass::Metadata),
            ("2002:a9fe:a9fe::1", AddressClass::Metadata),
            ("2001:0:a9fe:a9fe::1", AddressClass::Metadata),
            ("0.0.0.0", AddressClass::Loopback),
            ("0.0.0.1", AddressClass::Loopback),
            ("127.0.0.1", AddressClass::Loopback),
            ("::", AddressClass::Loopback),
            ("::1", AddressClass::Loopback),
            ("169.254.1.1", AddressClass::LinkLocal),
            ("fe80::1", AddressClass::LinkLocal),
            ("224.0.0.1", AddressClass::Multicast),
            ("ff02::1", AddressClass::Multicast),
        ];
        for (address, class) in cases {
            let ip: IpAddr = address.parse().expect("an address");
            assert_eq!(classify(ip), class, "{address}");
            assert_eq!(table.classify(ip), class, "{address} by the bundled table");
        }
        let alibaba = IpAddr::V4(Ipv4Addr::new(100, 100, 100, 200));
        assert_eq!(classify(alibaba), AddressClass::Metadata);
        assert_eq!(table.classify(alibaba), AddressClass::Metadata);
    }

    #[test]
    fn every_generated_row_agrees_with_the_bundled_table_at_its_network() {
        let table = bundled().expect("bundled table loads");
        for row in &ROWS {
            let ip = match row.family {
                Family::V4 => IpAddr::V4(Ipv4Addr::from((row.network >> 96) as u32)),
                Family::V6 => IpAddr::V6(Ipv6Addr::from(row.network)),
            };
            assert!(row.covers(ip), "{}", row.name);
            assert_eq!(classify(ip), table.classify(ip), "{} at {ip}", row.name);
        }
    }
}
