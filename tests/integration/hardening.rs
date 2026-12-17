//! Hardening of the tunnels the proxy terminates and splices: `TRACE` and `TRACK` never go out while a credential
//! is bound, a reply to an injected request comes back redacted with valid framing or not at all, a spliced tunnel
//! can't carry TLS for another host, and stopping the proxy or ending a session closes the tunnels it served,
//! spliced or terminated.

use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use toshi_egress_proxy::credentials::{HeaderBinding, Secret};

use super::support::{echo, ip, listener, origin, proxied, start, status};
use super::tls::{
    BOUND, PUBLIC, SECRET, TestCa, bundle, connect, exchange, handshake, proxy, upstream,
};

fn bound() -> HeaderBinding {
    HeaderBinding::new(
        vec![BOUND.to_string()],
        "Authorization",
        Secret::new(SECRET),
    )
}

/// A TLS host for `name`, under a CA of its own, that answers each request it reads with `reply`, or, with none,
/// holds the connection until the proxy closes it; the CA's root, and the request heads it read.
fn responder(
    name: &str,
    reply: Option<&'static [u8]>,
) -> (SocketAddr, CertificateDer<'static>, Arc<Mutex<Vec<String>>>) {
    let ca_key = KeyPair::generate().expect("a key");
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let root = params.self_signed(&ca_key).expect("a root").der().clone();
    let issuer = Issuer::new(params, ca_key);
    let key = KeyPair::generate().expect("a key");
    let leaf = CertificateParams::new(vec![name.to_string()])
        .expect("names")
        .signed_by(&key, &issuer)
        .expect("a leaf")
        .der()
        .clone();
    let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![leaf], private)
            .expect("a server config"),
    );
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let (address, _) = listener({
        let seen = Arc::clone(&seen);
        move |tcp| {
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let Ok(connection) = ServerConnection::new(Arc::clone(&config)) else {
                return;
            };
            let mut tls = StreamOwned::new(connection, tcp);
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match tls.read(&mut byte) {
                    Ok(1) => head.push(byte[0]),
                    _ => return,
                }
            }
            seen.lock()
                .expect("the record")
                .push(String::from_utf8_lossy(&head).into_owned());
            let Some(reply) = reply else {
                let _ = io::copy(&mut tls, &mut io::sink());
                return;
            };
            let _ = tls.write_all(reply);
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    (address, root, seen)
}

/// A terminated request to the bound host through a proxy routed to `address`, trusting `root` upstream: the reply.
fn terminated(address: SocketAddr, root: CertificateDer<'static>, request: &str) -> String {
    let running = proxy(&[BOUND], address, vec![root], vec![bound()]);
    let (head, tcp) = connect(&running, BOUND);
    assert_eq!(status(&head), 200, "{head}");
    let mut tls = handshake(BOUND, tcp, &bundle(&running)[..1]).expect("the proxy's leaf verifies");
    exchange(&mut tls, request)
}

/// Attack: a TRACE or TRACK inside a terminated tunnel would have its host echo the bound header back; it is answered
/// 405 and goes nowhere. Twin: a GET goes on.
#[test]
fn trace_and_track_in_a_terminated_tunnel_are_refused() {
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &[BOUND], false);
    for method in ["TRACE", "track"] {
        let reply = terminated(
            host.address,
            ca.root.clone(),
            &format!("{method} / HTTP/1.1\r\nHost: {BOUND}\r\n\r\n"),
        );
        assert_eq!(status(&reply), 405, "{method}: {reply}");
        assert!(
            reply.starts_with("HTTP/1.1 405 Method Not Allowed\r\n"),
            "{reply}"
        );
    }
    assert!(host.seen().is_empty(), "{:?}", host.seen());
    let reply = terminated(
        host.address,
        ca.root.clone(),
        &format!("GET / HTTP/1.1\r\nHost: {BOUND}\r\n\r\n"),
    );
    assert_eq!(status(&reply), 200, "{reply}");
    assert_eq!(host.seen().len(), 1);
}

/// Attack: while a credential is bound, a plain TRACE is answered 405 and never reaches its host. Twin: with
/// nothing bound it goes on.
#[test]
fn a_plain_trace_is_refused_while_a_credential_is_bound() {
    let (address, count, _) = origin();
    let request = b"TRACE http://plain.example.com/ HTTP/1.1\r\nHost: plain.example.com\r\n\r\n";
    let running = start(
        proxied(&[BOUND, "plain.example.com"]),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), address)],
    );
    assert!(
        running
            .proxy
            .set_bindings("session-1", vec![bound()])
            .is_empty()
    );
    let reply = running.exchange(request);
    assert_eq!(status(&reply), 405, "{reply}");
    assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 0);
    let running = start(
        proxied(&["plain.example.com"]),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), address)],
    );
    let reply = running.exchange(request);
    assert_eq!(status(&reply), 200, "{reply}");
}

/// Attack: a compressed reply to a request carrying the bound header could carry its echo past the redactor; it is
/// answered 502 and none of it comes back.
#[test]
fn a_compressed_reply_to_an_injected_request_is_answered_502() {
    let reply: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 19\r\n\r\nsk-bound-0123456789";
    let (address, root, seen) = responder(BOUND, Some(reply));
    let got = terminated(
        address,
        root,
        &format!("GET / HTTP/1.1\r\nHost: {BOUND}\r\n\r\n"),
    );
    assert!(got.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{got}");
    assert!(
        !got.contains(SECRET) && !got.to_ascii_lowercase().contains("content-encoding"),
        "{got}"
    );
    assert_eq!(
        seen.lock().expect("the record").len(),
        1,
        "the request went out; its reply didn't come back"
    );
}

/// An echoed credential in an identity reply comes back redacted, close-delimited, with no `Content-Length` that
/// no longer matches the body.
#[test]
fn an_echoed_credential_comes_back_redacted_with_valid_framing() {
    let reply: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 25\r\nConnection: keep-alive\r\n\r\necho: sk-bound-0123456789";
    let (address, root, _) = responder(BOUND, Some(reply));
    let got = terminated(
        address,
        root,
        &format!("GET / HTTP/1.1\r\nHost: {BOUND}\r\n\r\n"),
    );
    assert_eq!(
        got,
        "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\necho: [redacted]"
    );
}

/// Attack: a tunnel opened to an allowed host whose ClientHello names another (domain fronting) is closed before any
/// of it reaches the host. Twin: a ClientHello naming the tunnel's host goes on.
#[test]
fn a_spliced_tunnel_whose_sni_names_another_host_is_closed() {
    let allowed = "allowed.example";
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &[allowed, "evil.example"], false);
    let running = proxy(&[allowed], host.address, vec![ca.root.clone()], vec![]);
    let (head, tcp) = connect(&running, allowed);
    assert_eq!(status(&head), 200, "{head}");
    assert!(handshake("evil.example", tcp, std::slice::from_ref(&ca.root)).is_err());
    let (head, tcp) = connect(&running, allowed);
    assert_eq!(status(&head), 200, "{head}");
    let mut tls = handshake(allowed, tcp, std::slice::from_ref(&ca.root))
        .expect("the host's own certificate");
    let reply = exchange(
        &mut tls,
        &format!("GET / HTTP/1.1\r\nHost: {allowed}\r\n\r\n"),
    );
    assert!(reply.ends_with("upstream"), "{reply}");
    assert_eq!(
        host.seen().len(),
        1,
        "only the matching tunnel reached the host: {:?}",
        host.seen()
    );
}

/// A spliced tunnel that carries no TLS goes on as it came, whichever side speaks first.
#[test]
fn a_spliced_tunnel_without_tls_passes_through_whoever_speaks_first() {
    let running = start(
        proxied(&["git.example"]),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), echo())],
    );
    let (head, mut tcp) = connect(&running, "git.example");
    assert_eq!(status(&head), 200, "{head}");
    tcp.write_all(b"SSH-2.0-client\r\n").expect("sent");
    let mut back = [0u8; 16];
    tcp.read_exact(&mut back).expect("echoed");
    assert_eq!(&back, b"SSH-2.0-client\r\n");
    let (banner, _) = listener(|mut stream| {
        let _ = stream.write_all(b"SSH-2.0-server\r\n");
        let mut reader = stream.try_clone().expect("a clone");
        let _ = io::copy(&mut reader, &mut stream);
    });
    let running = start(
        proxied(&["git.example"]),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), banner)],
    );
    let (head, mut tcp) = connect(&running, "git.example");
    assert_eq!(status(&head), 200, "{head}");
    tcp.read_exact(&mut back)
        .expect("the server's banner, before the client sent a byte");
    assert_eq!(&back, b"SSH-2.0-server\r\n");
}

/// Whether `tcp` ends, closed or reset, within a second, rather than staying open until its read times out.
fn ends_promptly(stream: &mut impl Read) -> bool {
    let started = Instant::now();
    let mut byte = [0u8; 1];
    let ended = match stream.read(&mut byte) {
        Ok(n) => n == 0,
        Err(error) => !matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        ),
    };
    ended && started.elapsed() < Duration::from_secs(1)
}

/// Dropping the proxy closes an idle tunnel it spliced at once, rather than leaving it to run until a side closes it.
#[test]
fn dropping_the_proxy_closes_an_open_tunnel() {
    let running = start(
        proxied(&["git.example"]),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), echo())],
    );
    let (head, mut tcp) = connect(&running, "git.example");
    assert_eq!(status(&head), 200, "{head}");
    tcp.write_all(b"ping").expect("sent");
    let mut back = [0u8; 4];
    tcp.read_exact(&mut back).expect("echoed");
    drop(running);
    assert!(ends_promptly(&mut tcp));
}

/// Ending the session whose binding a terminated tunnel carries closes it, while its host still holds the request.
#[test]
fn ending_the_session_closes_its_terminated_tunnel() {
    let (address, root, seen) = responder(BOUND, None);
    let running = proxy(&[BOUND], address, vec![root], vec![bound()]);
    let (head, tcp) = connect(&running, BOUND);
    assert_eq!(status(&head), 200, "{head}");
    let mut tls = handshake(BOUND, tcp, &bundle(&running)[..1]).expect("the proxy's leaf verifies");
    tls.write_all(format!("GET / HTTP/1.1\r\nHost: {BOUND}\r\n\r\n").as_bytes())
        .expect("sent");
    tls.flush().expect("flushed");
    let deadline = Instant::now() + Duration::from_secs(5);
    while seen.lock().expect("the record").is_empty() && Instant::now() < deadline {
        std::thread::yield_now();
    }
    running.proxy.end_session("session-1");
    assert!(ends_promptly(&mut tls));
}

/// Attack: a spliced tunnel a session opened would outlive the session's end, carrying its traffic on. Ending the
/// session closes it. Twin: ending another session, which shared the proxy only after the tunnel opened, leaves it
/// running.
#[test]
fn ending_the_session_closes_its_spliced_tunnel() {
    let running = start(
        proxied(&["git.example"]),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), echo())],
    );
    assert!(running.proxy.set_bindings("session-1", vec![]).is_empty());
    let (head, mut tcp) = connect(&running, "git.example");
    assert_eq!(status(&head), 200, "{head}");
    let mut back = [0u8; 4];
    tcp.write_all(b"ping").expect("sent");
    tcp.read_exact(&mut back).expect("echoed");
    running.proxy.set_bindings("session-2", vec![]);
    running.proxy.end_session("session-2");
    tcp.write_all(b"pong").expect("sent");
    tcp.read_exact(&mut back).expect("still echoed");
    assert_eq!(&back, b"pong");
    running.proxy.end_session("session-1");
    assert!(ends_promptly(&mut tcp));
}
