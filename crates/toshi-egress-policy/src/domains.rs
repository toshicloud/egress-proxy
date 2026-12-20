//! The domain rules: whether a host is on a list.
//!
//! An entry is a name, matched exactly, a `*.suffix` wildcard, which covers every subdomain of the suffix and not
//! the suffix itself, or an IP literal, compared as an address (`fd00:0ec2::254` is `fd00:ec2::254`). Names are
//! compared without case and without one trailing dot. A wildcard never matches an IP literal.

pub use crate::address_table::{
    denied_by, domain_matches as matches, ip_literal as literal, listed,
    normalize_host as normalize,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_matches_exactly_without_case_or_one_trailing_dot() {
        assert!(matches("example.com", "Example.COM."));
        assert!(!matches("example.com", "example.com.."));
        assert!(!matches("example.com", "notexample.com"));
        assert!(!matches("example.com", "api.example.com"));
    }

    #[test]
    fn a_wildcard_covers_subdomains_at_a_dot_and_not_the_apex() {
        assert!(matches("*.example.com", "api.example.com"));
        assert!(matches("*.example.com", "a.b.example.com"));
        assert!(!matches("*.example.com", "example.com"));
        assert!(!matches("*.example.com", "badexample.com"));
        assert!(!matches("*.", "example.com"));
    }

    #[test]
    fn an_ip_literal_is_compared_as_an_address_and_no_wildcard_matches_one() {
        assert!(matches("fd00:0ec2::254", "[fd00:ec2::254]"));
        assert!(matches("10.0.0.7", "10.0.0.7"));
        assert!(!matches("*.0.0.7", "10.0.0.7"));
        assert!(!matches("10.0.0.7", "10.0.0.8"));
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
        assert!(denied_by(&["93.184.216.34"], "[::ffff:93.184.216.34]"));
        assert!(denied_by(&["::ffff:93.184.216.34"], "93.184.216.34"));
        assert!(!listed(&["93.184.216.34"], "::ffff:93.184.216.34"));
    }
}
