//! Public-suffix checks against the bundled Mozilla Public Suffix List.

use psl::{List, Psl, Type};

/// Whether `suffix` (the part after `*.`) is a public suffix per the Mozilla Public Suffix List (both the ICANN
/// and PRIVATE sections, including wildcards and exceptions), or a single-label suffix such as `com`, `internal`,
/// `local` or `localhost`.
pub fn is_public_suffix_pattern(suffix: &str) -> bool {
    is_listed_suffix(suffix, |_| true)
}

/// Whether `suffix` (the part after `*.`) is an ICANN public suffix per the Mozilla Public Suffix List, or a
/// single-label suffix such as `com` or `org`.
///
/// Unlike [`is_public_suffix_pattern`], a PRIVATE-section suffix such as `googleapis.com` isn't one, while every
/// ICANN suffix (`co.uk`, `com.au`, `or.jp` and the list's wildcards) is.
pub fn is_icann_public_suffix(suffix: &str) -> bool {
    is_listed_suffix(suffix, |section| section == Type::Icann)
}

/// Whether `suffix` is a single label, or the list holds it, or a wildcard rule directly under it, in a section
/// `section` accepts.
///
/// The list reads the base of a wildcard rule (`compute.amazonaws.com` of `*.compute.amazonaws.com`) as an
/// ordinary name, yet each name under it belongs to a different registrant. A made-up child, which no exact or
/// exception rule names, is a whole suffix only where such a rule covers it.
fn is_listed_suffix(suffix: &str, section: impl Fn(Type) -> bool) -> bool {
    let normalized = suffix.trim_end_matches('.').to_ascii_lowercase();
    if !normalized.contains('.') {
        return true;
    }
    let is_whole_suffix = |name: &str| {
        List.suffix(name.as_bytes()).is_some_and(|matched| {
            matched.typ().is_some_and(&section) && matched.as_bytes() == name.as_bytes()
        })
    };
    is_whole_suffix(&normalized) || is_whole_suffix(&format!("psl-probe.{normalized}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icann_suffixes_are_public_by_both_checks_and_private_section_ones_only_by_the_wider() {
        for suffix in [
            "com", "internal", "", "co.uk", "CO.UK.", "com.au", "or.jp", "foo.ck",
        ] {
            assert!(is_public_suffix_pattern(suffix), "{suffix:?}");
            assert!(is_icann_public_suffix(suffix), "{suffix:?}");
        }
        for suffix in ["github.io", "googleapis.com", "s3.amazonaws.com"] {
            assert!(is_public_suffix_pattern(suffix), "{suffix:?}");
            assert!(!is_icann_public_suffix(suffix), "{suffix:?}");
        }
        for suffix in ["example.com", "example.co.uk", "www.ck", "mesh.internal"] {
            assert!(!is_public_suffix_pattern(suffix), "{suffix:?}");
            assert!(!is_icann_public_suffix(suffix), "{suffix:?}");
        }
    }

    #[test]
    fn the_base_of_a_wildcard_rule_is_a_public_suffix_pattern_in_its_own_section() {
        for base in ["kawasaki.jp", "Kawasaki.JP.", "kobe.jp"] {
            assert!(is_public_suffix_pattern(base), "{base:?}");
            assert!(is_icann_public_suffix(base), "{base:?}");
        }
        assert!(is_public_suffix_pattern("compute.amazonaws.com"));
        assert!(!is_icann_public_suffix("compute.amazonaws.com"));
        // `!city.kawasaki.jp` excepts one registrable name from `*.kawasaki.jp`.
        for name in [
            "city.kawasaki.jp",
            "example.city.kawasaki.jp",
            "corp.example.co.uk",
        ] {
            assert!(!is_public_suffix_pattern(name), "{name:?}");
            assert!(!is_icann_public_suffix(name), "{name:?}");
        }
    }
}
