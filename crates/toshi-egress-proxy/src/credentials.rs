//! Header credential bindings, as the proxy admits them.
//!
//! A header binding names a secret, the hosts it goes to and the header that carries it. The proxy refuses a binding
//! it could only send somewhere the policy doesn't allow: a session that isn't `proxied`, a host outside the allowed
//! domains or on the deny list, a wildcard host, or a header the proxy itself owns. A [`Secret`] never prints.
//!
//! An admitted binding is sent only inside TLS the proxy terminates for that exact host, with its own CA
//! ([`crate::tls`]), and never over plain HTTP. The bindings are kept per session: the proxy can't tell
//! one session's connection from another's, so while it serves more than one session no binding applies. A session
//! that ends is forgotten with its bindings, and a value the proxy lets go of is zeroed.
//!
//! A binding whose value isn't there, because it wasn't fetched or its refresh failed, is [`Withheld`]: the proxy
//! refuses every request to its hosts with its note, from any session, so nothing goes out without the header it
//! should carry.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use zeroize::Zeroize;

use crate::domains;
use crate::policy::{Mode, Policy};

/// A secret value. Its `Debug` and `Display` print a placeholder, never the value, and it is zeroed when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Drop for Secret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl Secret {
    /// The secret.
    pub fn new(value: impl Into<String>) -> Secret {
        Secret(value.into())
    }

    /// The value, for the one place that sends it.
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(redacted)")
    }
}

impl fmt::Display for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

/// A `header` credential binding: the header to add, with the secret, for requests to these hosts, optionally only
/// for some methods and under some path prefixes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeaderBinding {
    /// The hosts, each matched exactly.
    pub hosts: Vec<String>,
    /// The header's name.
    pub header: String,
    /// The value.
    pub value: Secret,
    /// The HTTP methods the header goes on, matched exactly (methods are case-sensitive); empty: every method.
    pub methods: Vec<String>,
    /// The canonical path prefixes the header goes on, each matched at a segment boundary; empty: every path.
    pub path_prefixes: Vec<String>,
}

impl HeaderBinding {
    /// A binding of `header` with `value` to `hosts`, for every method and path.
    pub fn new(hosts: Vec<String>, header: impl Into<String>, value: Secret) -> HeaderBinding {
        HeaderBinding {
            hosts,
            header: header.into(),
            value,
            methods: Vec::new(),
            path_prefixes: Vec::new(),
        }
    }

    /// This binding, only for `methods`.
    pub fn with_methods<I, S>(mut self, methods: I) -> HeaderBinding
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.methods = methods.into_iter().map(Into::into).collect();
        self
    }

    /// This binding, only under `prefixes`.
    pub fn with_path_prefixes<I, S>(mut self, prefixes: I) -> HeaderBinding
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.path_prefixes = prefixes.into_iter().map(Into::into).collect();
        self
    }

    /// Whether the header goes on a `method` request for `canonical_path`: the method is one the binding names
    /// (exactly, since methods are case-sensitive) and the path, without its query, is under one of its prefixes at
    /// a segment boundary, so `/api/v1` covers `/api/v1` and `/api/v1/x` but not `/api/v10`. An empty list allows
    /// all. A path that isn't canonical ([`crate::server::canonicalize_request_path`]), such as `/api/v1/../x`,
    /// matches nothing, whoever calls this.
    pub fn matches_request(&self, method: &str, canonical_path: &str) -> bool {
        if !self.methods.is_empty() && !self.methods.iter().any(|allowed| allowed == method) {
            return false;
        }
        let Ok(path) = crate::server::canonicalize_request_path(canonical_path) else {
            return false;
        };
        if self.path_prefixes.is_empty() {
            return true;
        }
        self.path_prefixes.iter().any(|prefix| under(&path, prefix))
    }
}

/// Whether `path` is `prefix` or below it at a segment boundary.
fn under(path: &str, prefix: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    let prefix = prefix.strip_suffix('/').unwrap_or(prefix);
    match path.strip_prefix(prefix) {
        Some(rest) => rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

/// A `header` credential binding without its value: requests to these hosts are refused with the note.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withheld {
    /// The hosts, each matched exactly.
    pub hosts: Vec<String>,
    /// The header's name.
    pub header: String,
    /// Why the value isn't there, naming the binding's set; it holds no secret.
    pub note: String,
}

/// Why a binding was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindingRefusal {
    /// The session isn't `proxied`, so the proxy never sees its requests.
    NotProxied,
    /// The binding names no host.
    NoHost,
    /// A host is a wildcard, or the allow lists don't name it, or the deny list does.
    Host(String),
    /// The header isn't a header name, or is one the proxy owns, or another binding of the session already sets it
    /// for one of these hosts.
    Header(String),
    /// The value is empty or holds a control character, so it can't be sent as a header value.
    Value,
    /// A method the binding is scoped to isn't an HTTP method token, or is `TRACE` or `TRACK`, which a server answers
    /// by echoing the request, bound header included.
    Method(String),
    /// A path prefix the binding is scoped to isn't a canonical absolute path: it doesn't start with `/`, or holds a
    /// query, a fragment, a backslash, an empty or dot segment, a control character or whitespace, or a
    /// percent-encoded dot, slash, backslash or NUL.
    PathPrefix(String),
    /// The proxy serves more than one session, so it can't tell whose request a header would go on: no binding
    /// applies until only one is left.
    Shared,
}

/// The headers a binding may never set: the ones the proxy removes or writes itself.
const OWNED: [&str; 10] = [
    "host",
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
    "transfer-encoding",
];

/// Whether `policy` admits `binding`.
pub fn admit(policy: &Policy, binding: &HeaderBinding) -> Result<(), BindingRefusal> {
    admit_target(policy, &binding.hosts, &binding.header)?;
    let value = binding.value.expose();
    if value.trim().is_empty() || value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(BindingRefusal::Value);
    }
    if let Some(method) = binding.methods.iter().find(|method| {
        !method_token(method)
            || method.eq_ignore_ascii_case("TRACE")
            || method.eq_ignore_ascii_case("TRACK")
    }) {
        return Err(BindingRefusal::Method(method.clone()));
    }
    if let Some(prefix) = binding
        .path_prefixes
        .iter()
        .find(|prefix| !canonical_prefix(prefix))
    {
        return Err(BindingRefusal::PathPrefix(prefix.clone()));
    }
    Ok(())
}

/// An RFC 9110 method token.
fn method_token(method: &str) -> bool {
    !method.is_empty()
        && method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Whether `prefix` is a canonical absolute path a request's canonical path can be compared with byte for byte.
fn canonical_prefix(prefix: &str) -> bool {
    let bytes = prefix.as_bytes();
    if !prefix.starts_with('/')
        || prefix.contains("//")
        || prefix
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '?' | '#' | '\\'))
    {
        return false;
    }
    let mut at = 0;
    while let Some(offset) = bytes[at..].iter().position(|&b| b == b'%') {
        let escape = at + offset;
        let (Some(&high), Some(&low)) = (bytes.get(escape + 1), bytes.get(escape + 2)) else {
            return false;
        };
        let (Some(high), Some(low)) = (char::from(high).to_digit(16), char::from(low).to_digit(16))
        else {
            return false;
        };
        if matches!((high << 4) | low, 0x2e | 0x2f | 0x5c | 0x25 | 0) {
            return false;
        }
        at = escape + 3;
    }
    !prefix.split('/').any(crate::server::dot_segment)
}

/// Whether `policy` admits `withheld`: its hosts and header as a binding's, since it stands in for one.
pub fn admit_withheld(policy: &Policy, withheld: &Withheld) -> Result<(), BindingRefusal> {
    admit_target(policy, &withheld.hosts, &withheld.header)
}

/// Whether `policy` admits a binding of `header` to `hosts`, whatever its value.
fn admit_target(policy: &Policy, hosts: &[String], header: &str) -> Result<(), BindingRefusal> {
    if policy.mode != Mode::Proxied {
        return Err(BindingRefusal::NotProxied);
    }
    if hosts.is_empty() {
        return Err(BindingRefusal::NoHost);
    }
    if let Some(host) = hosts
        .iter()
        .find(|host| host.contains('*') || policy.denies(host) || !policy.lists(host))
    {
        return Err(BindingRefusal::Host(host.clone()));
    }
    let named = header;
    let header = header.trim();
    let token = !header.is_empty()
        && header
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if !token
        || OWNED.contains(&header.to_ascii_lowercase().as_str())
        || header.eq_ignore_ascii_case("content-length")
    {
        return Err(BindingRefusal::Header(named.to_owned()));
    }
    Ok(())
}

/// The sessions a proxy serves, each one's header bindings as its policy admits them, and those it holds without a
/// value.
#[derive(Debug, Default)]
pub(crate) struct Sessions {
    /// Each session that set its bindings and hasn't ended, whether it binds anything or not: while there is more
    /// than one, no binding applies.
    known: BTreeSet<String>,
    /// Each known session's bindings, for those that bind any.
    bindings: BTreeMap<String, Vec<HeaderBinding>>,
    /// Each known session's bindings without a value, for those that hold any.
    withheld: BTreeMap<String, Vec<Withheld>>,
}

impl Sessions {
    /// Replaces `session`'s bindings with those of `bindings` that `policy` admits, and names each one refused, and
    /// [`BindingRefusal::Shared`] when another session is known. A binding's hosts are kept normalized. An empty set
    /// drops the session's bindings and zeroes their values, but the session stays known until [`Sessions::end`].
    pub(crate) fn set(
        &mut self,
        policy: &Policy,
        session: &str,
        bindings: Vec<HeaderBinding>,
    ) -> Vec<BindingRefusal> {
        self.set_with(policy, session, bindings, Vec::new())
    }

    /// [`Sessions::set`], with `withheld` as the session's bindings that have no value: each `policy` admits is held,
    /// with its hosts normalized, and each other one is named as refused.
    pub(crate) fn set_with(
        &mut self,
        policy: &Policy,
        session: &str,
        bindings: Vec<HeaderBinding>,
        withheld: Vec<Withheld>,
    ) -> Vec<BindingRefusal> {
        let mut refused = Vec::new();
        let mut admitted: Vec<HeaderBinding> = Vec::new();
        for mut binding in bindings {
            if let Err(refusal) = admit(policy, &binding) {
                refused.push(refusal);
                continue;
            }
            binding.header = binding.header.trim().to_owned();
            binding.methods = binding
                .methods
                .iter()
                .map(|method| method.to_ascii_uppercase())
                .collect();
            binding.path_prefixes = binding
                .path_prefixes
                .iter()
                .map(|prefix| match prefix.trim_end_matches('/') {
                    "" => "/".to_owned(),
                    trimmed => trimmed.to_owned(),
                })
                .collect();
            binding.hosts = binding
                .hosts
                .iter()
                .map(|host| domains::normalize(host))
                .collect();
            let doubled = admitted.iter().any(|other| {
                other.header.eq_ignore_ascii_case(&binding.header)
                    && other.hosts.iter().any(|host| binding.hosts.contains(host))
            });
            if doubled {
                refused.push(BindingRefusal::Header(binding.header));
                continue;
            }
            admitted.push(binding);
        }
        let mut held = Vec::new();
        for mut entry in withheld {
            if let Err(refusal) = admit_withheld(policy, &entry) {
                refused.push(refusal);
                continue;
            }
            entry.header = entry.header.trim().to_owned();
            entry.hosts = entry
                .hosts
                .iter()
                .map(|host| domains::normalize(host))
                .collect();
            held.push(entry);
        }
        self.known.insert(session.to_owned());
        // Each binding replaced or dropped here zeroes its value as it goes.
        if admitted.is_empty() {
            self.bindings.remove(session);
        } else {
            self.bindings.insert(session.to_owned(), admitted);
        }
        if held.is_empty() {
            self.withheld.remove(session);
        } else {
            self.withheld.insert(session.to_owned(), held);
        }
        if self.known.len() > 1 {
            refused.push(BindingRefusal::Shared);
        }
        refused
    }

    /// Forgets `session` and its bindings, zeroing their values: once it was the only other one, the one left's
    /// bindings apply again.
    pub(crate) fn end(&mut self, session: &str) {
        self.known.remove(session);
        self.bindings.remove(session);
        self.withheld.remove(session);
    }

    /// Drops every binding `policy` no longer admits.
    pub(crate) fn restrict(&mut self, policy: &Policy) {
        for bindings in self.bindings.values_mut() {
            bindings.retain(|binding| admit(policy, binding).is_ok());
        }
        for withheld in self.withheld.values_mut() {
            withheld.retain(|entry| admit_withheld(policy, entry).is_ok());
        }
    }

    /// The bindings for requests to `host`, each of which names it exactly; none while more than one session is
    /// known.
    pub(crate) fn bound(&self, host: &str) -> Vec<HeaderBinding> {
        let mut known = self.known.iter();
        let (Some(only), None) = (known.next(), known.next()) else {
            return Vec::new();
        };
        let bindings = self.bindings.get(only).into_iter().flatten();
        bindings
            .filter(|binding| binding.hosts.iter().any(|bound| bound == host))
            .cloned()
            .collect()
    }

    /// The note of a binding without its value that names `host` exactly, in any session: a request to `host` is
    /// refused while one is held, however many sessions the proxy serves.
    pub(crate) fn withheld(&self, host: &str) -> Option<&str> {
        self.withheld
            .values()
            .flatten()
            .find(|entry| entry.hosts.iter().any(|held| held == host))
            .map(|entry| entry.note.as_str())
    }

    /// All active secret values across known sessions, for building a [`crate::SecretRedactor`].
    pub(crate) fn active_secrets(&self) -> Vec<String> {
        self.bindings
            .values()
            .flatten()
            .map(|binding| binding.value.expose().to_owned())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "api.example.com";

    fn policy() -> Policy {
        Policy {
            mode: Mode::Proxied,
            allowed: vec![HOST.to_string()],
            denied: Vec::new(),
            registries: Vec::new(),
            ssh_hosts: Vec::new(),
        }
    }

    fn bound(value: &str) -> Vec<HeaderBinding> {
        vec![HeaderBinding::new(
            vec![HOST.to_string()],
            "Authorization",
            Secret::new(value),
        )]
    }

    /// Attack: a session's value outlives neither its empty set nor its end. An empty set drops the session's
    /// bindings while it still runs, so a second session is still refused as shared, and once both end nothing of
    /// either is held.
    #[test]
    fn an_empty_set_drops_the_bindings_and_an_end_forgets_the_session() {
        let mut sessions = Sessions::default();
        assert!(sessions.set(&policy(), "s1", bound("first")).is_empty());
        assert_eq!(sessions.bound(HOST).len(), 1);
        assert!(sessions.set(&policy(), "s1", Vec::new()).is_empty());
        assert!(
            sessions.bindings.is_empty(),
            "the empty set let go of the value"
        );
        assert!(sessions.bound(HOST).is_empty());
        assert_eq!(
            sessions.set(&policy(), "s2", bound("second")),
            [BindingRefusal::Shared],
            "s1 still runs"
        );
        assert!(
            sessions.bound(HOST).is_empty(),
            "no binding applies while two run"
        );
        sessions.end("s1");
        let only = sessions.bound(HOST);
        assert_eq!(only.len(), 1);
        assert_eq!(only[0].value.expose(), "second");
        sessions.end("s2");
        assert!(
            sessions.known.is_empty()
                && sessions.bindings.is_empty()
                && sessions.withheld.is_empty()
        );
        assert!(sessions.bound(HOST).is_empty());
    }

    /// Attack: a scoped binding goes on no other method, and no path that only shares its prefix's bytes. Twin: the
    /// method and the paths at or below the prefix get it.
    #[test]
    fn a_scoped_binding_matches_only_its_methods_and_its_prefix_at_a_segment_boundary() {
        let mut sessions = Sessions::default();
        let binding = bound("ghp_scoped")
            .remove(0)
            .with_methods(["get"])
            .with_path_prefixes(["/api/v1/"]);
        assert!(sessions.set(&policy(), "s1", vec![binding]).is_empty());
        let stored = sessions.bound(HOST).remove(0);
        assert_eq!(stored.methods, ["GET"], "methods are kept uppercase");
        assert_eq!(
            stored.path_prefixes,
            ["/api/v1"],
            "a trailing slash is trimmed"
        );
        for path in ["/api/v1", "/api/v1/", "/api/v1/repos", "/api/v1/repos?x=1"] {
            assert!(stored.matches_request("GET", path), "{path}");
        }
        for path in [
            "/api/v10",
            "/api/v1-admin",
            "/graphql",
            "/admin",
            "/api",
            "/",
        ] {
            assert!(!stored.matches_request("GET", path), "{path}");
        }
        for method in ["DELETE", "POST", "get", "Get", "HEAD"] {
            assert!(!stored.matches_request(method, "/api/v1/repos"), "{method}");
        }
        let root = bound("ghp_root").remove(0).with_path_prefixes(["/"]);
        assert!(sessions.set(&policy(), "s1", vec![root]).is_empty());
        let stored = sessions.bound(HOST).remove(0);
        assert_eq!(stored.path_prefixes, ["/"]);
        assert!(stored.matches_request("DELETE", "/anything/at/all"));
        assert!(!stored.matches_request("GET", "anything"));
    }

    /// Attack: a scope that isn't an HTTP method, or a prefix that isn't a canonical path, is refused at admission
    /// rather than compared with requests it could never safely describe.
    #[test]
    fn admission_refuses_a_bad_method_or_path_prefix() {
        for method in ["", "GE T", "GET\r\n", "G(ET)", "GET/1"] {
            let binding = bound("ghp_x123456").remove(0).with_methods([method]);
            assert_eq!(
                admit(&policy(), &binding),
                Err(BindingRefusal::Method(method.into())),
                "{method:?}"
            );
        }
        for prefix in [
            "",
            "api/v1",
            "/api?x",
            "/api#x",
            "/api\\v1",
            "/api//v1",
            "/api/v1/..",
            "/api/./v1",
            "/api/v1/%2e%2e",
            "/api/v1/%2E",
            "/api/v1/..;",
            "/api/.;/v1",
            "/api/v1/%252e%252e",
            "/api%25",
            "/api%2fv1",
            "/api%5Cv1",
            "/api%00",
            "/api%zz",
            "/api%4",
            "/api v1",
            "/api\tv1",
        ] {
            let binding = bound("ghp_x123456").remove(0).with_path_prefixes([prefix]);
            assert_eq!(
                admit(&policy(), &binding),
                Err(BindingRefusal::PathPrefix(prefix.into())),
                "{prefix:?}"
            );
        }
        let fine = bound("ghp_x123456")
            .remove(0)
            .with_methods(["GET", "PATCH", "M-SEARCH"])
            .with_path_prefixes(["/", "/api/v1/", "/a%20b", "/..x"]);
        assert_eq!(admit(&policy(), &fine), Ok(()));
    }

    /// Attack: a binding scoped to `TRACE` or `TRACK`, in any case, would have its host echo the bound header back to
    /// the command; it is refused at admission. Twin: `GET` is admitted.
    #[test]
    fn admission_refuses_a_binding_scoped_to_an_echoing_method() {
        for method in ["TRACE", "TRACK", "trace", "track", "Trace"] {
            let binding = bound("ghp_x123456").remove(0).with_methods(["GET", method]);
            assert_eq!(
                admit(&policy(), &binding),
                Err(BindingRefusal::Method(method.into())),
                "{method}"
            );
        }
        let get = bound("ghp_x123456").remove(0).with_methods(["GET"]);
        assert_eq!(admit(&policy(), &get), Ok(()));
    }

    /// Attack: a direct caller handing `matches_request` a path with a dot segment, plain or percent-encoded, gets no
    /// match under the prefix it climbs out of, nor under an empty prefix list. Twin: a canonical path below the prefix
    /// with the bound method matches, and another method doesn't.
    #[test]
    fn a_binding_matches_only_its_method_and_a_canonical_path_under_its_prefix() {
        let scoped = bound("ghp_x123456")
            .remove(0)
            .with_methods(["GET"])
            .with_path_prefixes(["/repos/org"]);
        assert!(scoped.matches_request("GET", "/repos/org/issues"));
        assert!(!scoped.matches_request("POST", "/repos/org/issues"));
        let anywhere = bound("ghp_x123456").remove(0);
        for path in [
            "/repos/org/../other",
            "/repos/org/%2e%2e/other",
            "/repos/org/%2E%2E/other",
            "/repos/org/./issues",
            "/repos/org//issues",
            "/repos/org/..;/other",
        ] {
            assert!(!scoped.matches_request("GET", path), "{path}");
            assert!(!anywhere.matches_request("GET", path), "{path}");
        }
    }
}
