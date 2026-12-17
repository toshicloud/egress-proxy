//! An egress policy: its network mode, domain allow/deny lists, package registries, and SSH hosts.

use serde_json::Value;

use crate::domains;

/// Network egress mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    /// No network: the proxy refuses every request.
    None,
    /// The proxy is the only way out, and the domain and address rules apply.
    Proxied,
    /// The command's network isn't filtered: the proxy isn't consulted.
    Full,
}

impl Mode {
    /// The mode a `network_mode` value names. An empty value is the default, `proxied`; an unrecognized value is
    /// `none`, so a policy the proxy can't read lets nothing out.
    pub fn parse(value: &str) -> Mode {
        match value.trim() {
            "" | "proxied" => Mode::Proxied,
            "full" => Mode::Full,
            _ => Mode::None,
        }
    }
}

/// What the proxy admits for one session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    /// The network mode.
    pub mode: Mode,
    /// Allowed hosts, wildcards (`*.suffix`), and IP literals.
    pub allowed: Vec<String>,
    /// Denied hosts, wildcards, or IP literals. Deny beats allow.
    pub denied: Vec<String>,
    /// The package registries, allowed in every mode ([`registries_from_allowlist`]).
    pub registries: Vec<String>,
    /// The hosts an `ssh_agent` binding of the session names: the only hosts port 22 reaches.
    pub ssh_hosts: Vec<String>,
}

impl Policy {
    /// Build a policy from its mode and domain allow/deny lists, with no registries and no SSH hosts.
    pub fn new(mode: Mode, allowed: Vec<String>, denied: Vec<String>) -> Policy {
        Policy {
            mode,
            allowed,
            denied,
            registries: Vec::new(),
            ssh_hosts: Vec::new(),
        }
    }

    /// With these package registries allowed.
    pub fn with_registries(mut self, registries: Vec<String>) -> Policy {
        self.registries = registries;
        self
    }

    /// With port 22 open to these hosts, the ones the session's `ssh_agent` bindings name.
    pub fn with_ssh_hosts(mut self, hosts: Vec<String>) -> Policy {
        self.ssh_hosts = hosts;
        self
    }

    /// Whether the deny list refuses `host`.
    pub fn denies(&self, host: &str) -> bool {
        domains::denied_by(&self.denied, host)
    }

    /// Whether `allowed_domains` or the registries name `host`. It says nothing of the deny list.
    pub fn lists(&self, host: &str) -> bool {
        domains::listed(&self.allowed, host) || domains::listed(&self.registries, host)
    }

    /// Whether port 22 may reach `host`. An SSH host is matched exactly: a wildcard names none.
    pub fn opens_ssh(&self, host: &str) -> bool {
        self.ssh_hosts
            .iter()
            .any(|entry| !entry.trim().starts_with('*') && domains::matches(entry, host))
    }
}

/// The package registries the agent's egress allowlist names: the hosts a `proxied` session reaches whatever its
/// `allowed_domains` say, read from the copy of `egress-allowlist.json` this crate carries.
pub fn default_registries() -> Vec<String> {
    registries_from_allowlist(include_str!("../tests/data/egress-allowlist.json"))
        .expect("bundled egress-allowlist.json must be valid")
}

/// The registry hosts of an egress allowlist: the file's `registries` object, each value a list of host names.
pub fn registries_from_allowlist(text: &str) -> Result<Vec<String>, String> {
    let file: Value =
        serde_json::from_str(text).map_err(|error| format!("the egress allowlist: {error}"))?;
    let Some(registries) = file.get("registries").and_then(Value::as_object) else {
        return Err("the egress allowlist has no registries object".into());
    };
    let mut hosts = Vec::new();
    for (name, list) in registries {
        let Some(list) = list.as_array() else {
            return Err(format!(
                "the egress allowlist's registry {name:?} isn't a list"
            ));
        };
        for host in list {
            let Some(host) = host
                .as_str()
                .filter(|host| !host.trim().is_empty() && !host.contains('*'))
            else {
                return Err(format!(
                    "the egress allowlist's registry {name:?} holds an entry that isn't a host name"
                ));
            };
            hosts.push(host.to_owned());
        }
    }
    Ok(hosts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_mode_is_proxied_and_an_unknown_one_is_none() {
        assert_eq!(Mode::parse(""), Mode::Proxied);
        assert_eq!(Mode::parse("proxied"), Mode::Proxied);
        assert_eq!(Mode::parse("full"), Mode::Full);
        assert_eq!(Mode::parse("none"), Mode::None);
        assert_eq!(Mode::parse("FULL"), Mode::None);
        assert_eq!(Mode::parse("open"), Mode::None);
    }

    #[test]
    fn an_allowlist_without_registries_or_with_a_wildcard_is_refused() {
        assert!(registries_from_allowlist("{}").is_err());
        assert!(
            registries_from_allowlist(r#"{"registries": {"npm": "registry.npmjs.org"}}"#).is_err()
        );
        assert!(registries_from_allowlist(r#"{"registries": {"npm": ["*.npmjs.org"]}}"#).is_err());
        assert_eq!(
            registries_from_allowlist(r#"{"registries": {"npm": ["registry.npmjs.org"]}}"#),
            Ok(vec!["registry.npmjs.org".to_owned()])
        );
    }

    #[test]
    fn the_default_registries_are_the_bundled_allowlists_hosts() {
        let registries = default_registries();
        for host in ["crates.io", "registry.npmjs.org", "pypi.org"] {
            assert!(
                registries.iter().any(|entry| entry == host),
                "{host}: {registries:?}"
            );
        }
        assert!(!registries.iter().any(|entry| entry == "evil.example"));
    }

    #[test]
    fn an_ssh_host_is_matched_exactly() {
        let policy = Policy::new(Mode::Proxied, Vec::new(), Vec::new())
            .with_ssh_hosts(vec!["github.com".into(), "*.example.com".into()]);
        assert!(policy.opens_ssh("github.com"));
        assert!(!policy.opens_ssh("gist.github.com"));
        assert!(!policy.opens_ssh("git.example.com"));
    }
}
