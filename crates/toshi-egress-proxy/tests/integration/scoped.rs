//! Scoped header bindings and the outbound credential check: a bound header goes only on the methods and under the
//! path prefixes its binding names, a path that could pass for another is refused, and a request that carries an
//! active credential, in any encoding the redactor knows, is refused before a byte of it goes upstream.

use std::sync::atomic::Ordering;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use toshi_egress_proxy::credentials::{HeaderBinding, Secret};
use toshi_egress_proxy::{Reason, Refused};

use super::support::{Running, ip, origin, proxied, start, status};
use super::tls::{
    BOUND, PUBLIC, SECRET, TestCa, Upstream, bundle, connect, exchange, handshake, lines_named,
    proxy, upstream,
};

/// A value whose URL and Base64 encodings differ from it.
const LEAKY: &str = "sk/live+0123456789=";

/// Another allowed host, which no binding names.
const OTHER: &str = "other.example.com";

fn scoped(methods: &[&str], prefixes: &[&str]) -> HeaderBinding {
    HeaderBinding::new(vec![BOUND.to_owned()], "Authorization", Secret::new(SECRET))
        .with_methods(methods.iter().copied())
        .with_path_prefixes(prefixes.iter().copied())
}

/// A proxy that terminates tunnels to `BOUND` with `bindings`, and the host behind them.
fn terminating(bindings: Vec<HeaderBinding>) -> (Running, Upstream) {
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &[BOUND], false);
    let running = proxy(&[BOUND], host.address, vec![ca.root.clone()], bindings);
    (running, host)
}

/// `request` sent through a new tunnel to `BOUND` the proxy terminates, and the reply.
fn through(running: &Running, request: &str) -> String {
    let (head, tcp) = connect(running, BOUND);
    assert_eq!(status(&head), 200, "{head}");
    let mut tls = handshake(BOUND, tcp, &bundle(running)[..1]).expect("terminated by the proxy");
    exchange(&mut tls, request)
}

/// A request with a client copy of `authorization` that must never reach the host.
fn request(method: &str, target: &str) -> String {
    format!(
        "{method} {target} HTTP/1.1\r\nHost: {BOUND}\r\nauthorization: placeholder\r\nContent-Length: 0\r\n\r\n"
    )
}

fn leak(host: &str, port: u16) -> Refused {
    Refused {
        host: host.to_owned(),
        port,
        reason: Reason::CredentialLeak,
    }
}

/// Attack: a `GET`-only binding goes on no `DELETE` or `POST`, and the client's own copy of the header can't stand
/// in for it there. Twin: a `GET` gets the bound value.
#[test]
fn a_method_scoped_binding_goes_only_on_its_methods() {
    let (running, host) = terminating(vec![scoped(&["GET"], &[])]);
    for method in ["GET", "DELETE", "POST"] {
        let reply = through(&running, &request(method, "/v1/repos"));
        assert_eq!(status(&reply), 200, "{method}: {reply}");
    }
    let seen = host.seen();
    assert_eq!(seen.len(), 3, "{seen:?}");
    assert_eq!(
        lines_named(&seen[0], "authorization"),
        vec![format!("Authorization: {SECRET}")],
        "{}",
        seen[0]
    );
    for unmatched in &seen[1..] {
        assert!(
            lines_named(unmatched, "authorization").is_empty() && !unmatched.contains(SECRET),
            "{unmatched}"
        );
    }
    assert!(running.refusals().is_empty());
}

/// Attack: a binding under `/api/v1` goes on no path that only shares its bytes (`/api/v10`, `/api/v1-admin`) and on
/// none outside it. Twin: the prefix itself and the paths below it get the bound value.
#[test]
fn a_path_scoped_binding_goes_only_under_its_prefix_at_a_segment_boundary() {
    let (running, host) = terminating(vec![scoped(&[], &["/api/v1/"])]);
    let covered = ["/api/v1", "/api/v1/repos", "/api/v1?page=2"];
    let outside = ["/api/v10", "/api/v1-admin", "/graphql", "/admin"];
    for target in covered.iter().chain(&outside) {
        let reply = through(&running, &request("GET", target));
        assert_eq!(status(&reply), 200, "{target}: {reply}");
    }
    let seen = host.seen();
    assert_eq!(seen.len(), covered.len() + outside.len(), "{seen:?}");
    for (target, head) in covered.iter().chain(&outside).zip(&seen) {
        assert!(head.starts_with(&format!("GET {target} ")), "{head}");
        let carried = lines_named(head, "authorization");
        if covered.contains(target) {
            assert_eq!(carried, vec![format!("Authorization: {SECRET}")], "{head}");
        } else {
            assert!(carried.is_empty() && !head.contains(SECRET), "{head}");
        }
    }
}

/// Attack: a path a destination would resolve outside the bound prefix (a dot segment, plain, percent-encoded,
/// double-encoded through `%25` or with a `;` parameter, an encoded slash or backslash, an empty segment, a
/// backslash) is answered 400 and nothing goes upstream.
#[test]
fn a_smuggled_path_is_refused_and_never_sent() {
    let (running, host) = terminating(vec![scoped(&["GET"], &["/api/v1"])]);
    for target in [
        "/api/v1/../admin",
        "/api/v1/%2e%2e/admin",
        "/api/v1/%2E%2E/admin",
        "/api/v1%2f..%2fadmin",
        "/api/v1/..%5cadmin",
        "/api/v1//admin",
        "/api/v1/./repos",
        "/api/v1\\admin",
        "/api/v1/..;/admin",
        "/api/v1/.;/admin",
        "/api/v1/%252e%252e/admin",
    ] {
        let reply = through(&running, &request("GET", target));
        assert_eq!(status(&reply), 400, "{target}: {reply}");
    }
    assert!(host.seen().is_empty(), "{:?}", host.seen());
}

/// Each way a request can carry `LEAKY`: in its query, a header of its own or its body, raw, in Base64 or
/// URL-encoded.
fn leaking_requests(host: &str, target_host: &str) -> Vec<String> {
    let encodings = [
        LEAKY.to_owned(),
        STANDARD.encode(LEAKY),
        URL_SAFE_NO_PAD.encode(LEAKY),
        "sk%2Flive%2B0123456789%3D".to_owned(),
    ];
    let mut requests = Vec::new();
    for leaked in &encodings {
        requests.push(format!(
            "GET {target_host}/api/v1/repos?token={leaked} HTTP/1.1\r\nHost: {host}\r\n\r\n"
        ));
        requests.push(format!(
            "GET {target_host}/api/v1/repos HTTP/1.1\r\nHost: {host}\r\nX-Debug: {leaked}\r\n\r\n"
        ));
        let body = format!("{{\"note\":\"{leaked}\"}}");
        requests.push(format!(
            "POST {target_host}/api/v1/repos HTTP/1.1\r\nHost: {host}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ));
    }
    requests
}

/// Attack: a request through a terminated tunnel that carries an active credential, whichever binding it belongs
/// to and however it is encoded, is refused 403 as a leak, reported, and none of it reaches the host. Twin: a clean
/// request on the same bindings still gets their headers.
#[test]
fn a_terminated_request_carrying_a_bound_credential_is_refused_before_it_is_sent() {
    let (running, host) = terminating(vec![
        scoped(&["GET", "POST"], &["/api/v1"]),
        HeaderBinding::new(vec![BOUND.to_owned()], "X-Api-Key", Secret::new(LEAKY)),
    ]);
    let requests = leaking_requests(BOUND, "");
    for leaking in &requests {
        let reply = through(&running, leaking);
        assert_eq!(status(&reply), 403, "{leaking}: {reply}");
        assert!(
            reply.contains("egress refused: outbound request contains a bound credential"),
            "{reply}"
        );
    }
    assert!(host.seen().is_empty(), "{:?}", host.seen());
    assert_eq!(running.refusals(), vec![leak(BOUND, 443); requests.len()]);
    let reply = through(
        &running,
        &format!("GET /api/v1/repos?page=2 HTTP/1.1\r\nHost: {BOUND}\r\n\r\n"),
    );
    assert_eq!(status(&reply), 200, "{reply}");
    let seen = host.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        lines_named(&seen[0], "authorization"),
        vec![format!("Authorization: {SECRET}")]
    );
    assert_eq!(
        lines_named(&seen[0], "x-api-key"),
        vec![format!("X-Api-Key: {LEAKY}")]
    );
}

/// Attack: a credential past the first MiB of a body, which streams rather than being held whole, still stops the
/// request before any part of it goes upstream.
#[test]
fn a_credential_deep_in_a_large_body_is_never_sent() {
    let (running, host) = terminating(vec![scoped(&[], &[])]);
    let body = format!("{}{SECRET}tail", "a".repeat(1024 * 1024 + 4096 + 7));
    let reply = through(
        &running,
        &format!(
            "POST /upload HTTP/1.1\r\nHost: {BOUND}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(status(&reply), 403, "{reply}");
    assert_eq!(running.refusals(), vec![leak(BOUND, 443)]);
    for seen in host.seen() {
        let (_, sent_body) = seen.split_once("\r\n\r\n").unwrap_or(("", &seen));
        assert!(
            !sent_body.contains("sk-bound"),
            "a part of the secret went out in the body"
        );
    }
}

/// Attack: a plain `http://` request to another allowed host that carries a bound credential, in its query, a
/// header or its body, raw or encoded, is refused 403 as a leak and the host is never dialed. Twin: a clean
/// request to the same host is answered by its origin.
#[test]
fn a_plain_request_carrying_a_bound_credential_is_refused_and_never_dialed() {
    let (address, count, seen) = origin();
    let running = start(
        proxied(&[BOUND, OTHER]),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), address)],
    );
    let binding = HeaderBinding::new(vec![BOUND.to_owned()], "Authorization", Secret::new(LEAKY));
    assert!(
        running
            .proxy
            .set_bindings("session-1", vec![binding])
            .is_empty()
    );
    let requests = leaking_requests(OTHER, &format!("http://{OTHER}"));
    for leaking in &requests {
        let reply = running.exchange(leaking.as_bytes());
        assert_eq!(status(&reply), 403, "{leaking}: {reply}");
        assert!(
            reply.contains("egress refused: outbound request contains a bound credential"),
            "{reply}"
        );
    }
    assert!(
        running.dialer.dialed().is_empty(),
        "{:?}",
        running.dialer.dialed()
    );
    assert_eq!(count.load(Ordering::SeqCst), 0);
    assert_eq!(running.refusals(), vec![leak(OTHER, 80); requests.len()]);
    let reply = running.exchange(
        format!(
            "POST http://{OTHER}/api HTTP/1.1\r\nHost: {OTHER}\r\nContent-Length: 5\r\n\r\nhello"
        )
        .as_bytes(),
    );
    assert_eq!(status(&reply), 200, "{reply}");
    let seen = seen.lock().expect("the record").clone();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].ends_with("hello"), "{}", seen[0]);
}

/// Attack: a plain request whose path smuggles a dot segment is answered 400 and never dialed.
#[test]
fn a_plain_request_with_a_smuggled_path_is_refused_and_never_dialed() {
    let (address, count, _) = origin();
    let running = start(
        proxied(&[OTHER]),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), address)],
    );
    for target in [
        "/api/v1/../admin",
        "/api/v1/%2e%2e/admin",
        "/api//v1",
        "/api/v1/..;/admin",
        "/api/v1/.;/admin",
        "/api/v1/%252e%252e/admin",
    ] {
        let reply = running.exchange(
            format!("GET http://{OTHER}{target} HTTP/1.1\r\nHost: {OTHER}\r\n\r\n").as_bytes(),
        );
        assert_eq!(status(&reply), 400, "{target}: {reply}");
    }
    assert!(running.dialer.dialed().is_empty());
    assert_eq!(count.load(Ordering::SeqCst), 0);
}
