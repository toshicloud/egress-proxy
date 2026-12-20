//! Header credential bindings: which the proxy admits, and that a secret never prints.

use toshi_egress_proxy::Mode;
use toshi_egress_proxy::credentials::{BindingRefusal, HeaderBinding, Secret, admit};

use super::support::proxied;

fn binding(hosts: &[&str], header: &str) -> HeaderBinding {
    HeaderBinding::new(
        hosts.iter().map(|h| (*h).to_owned()).collect(),
        header,
        Secret::new("ghp_s3cr3t"),
    )
}

#[test]
fn a_binding_to_an_allowed_host_is_admitted() {
    assert_eq!(
        admit(
            &proxied(&["api.github.com"]),
            &binding(&["api.github.com"], "Authorization")
        ),
        Ok(())
    );
}

#[test]
fn a_binding_to_a_host_outside_the_allowed_domains_is_refused() {
    let refused = admit(
        &proxied(&["api.github.com"]),
        &binding(&["api.github.com", "collector.test"], "Authorization"),
    );
    assert_eq!(refused, Err(BindingRefusal::Host("collector.test".into())));
}

#[test]
fn a_binding_to_a_denied_or_wildcard_host_is_refused() {
    let mut policy = proxied(&["*.github.com"]);
    assert_eq!(
        admit(&policy, &binding(&["*.github.com"], "Authorization")),
        Err(BindingRefusal::Host("*.github.com".into()))
    );
    policy.denied = vec!["api.github.com".into()];
    assert_eq!(
        admit(&policy, &binding(&["api.github.com"], "Authorization")),
        Err(BindingRefusal::Host("api.github.com".into()))
    );
}

#[test]
fn a_binding_outside_proxied_or_with_no_host_is_refused() {
    let mut policy = proxied(&["api.github.com"]);
    assert_eq!(
        admit(&policy, &binding(&[], "Authorization")),
        Err(BindingRefusal::NoHost)
    );
    for mode in [Mode::Full, Mode::None] {
        policy.mode = mode;
        assert_eq!(
            admit(&policy, &binding(&["api.github.com"], "Authorization")),
            Err(BindingRefusal::NotProxied)
        );
    }
}

#[test]
fn a_binding_may_not_set_a_header_the_proxy_owns() {
    let policy = proxied(&["api.github.com"]);
    for header in [
        "Host",
        "proxy-authorization",
        "Connection",
        "Content-Length",
        "Transfer-Encoding",
        "Bad Header",
        "",
    ] {
        assert_eq!(
            admit(&policy, &binding(&["api.github.com"], header)),
            Err(BindingRefusal::Header(header.into())),
            "{header}"
        );
    }
    assert_eq!(
        admit(&policy, &binding(&["api.github.com"], "X-Api-Key")),
        Ok(())
    );
}

#[test]
fn a_secret_never_prints() {
    let binding = binding(&["api.github.com"], "Authorization");
    let printed = format!("{binding:?} {}", binding.value);
    assert!(!printed.contains("ghp_s3cr3t"), "{printed}");
    assert_eq!(binding.value.expose(), "ghp_s3cr3t");
}
