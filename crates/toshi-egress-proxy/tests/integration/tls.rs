//! Header bindings over TLS: the proxy terminates a tunnel to a bound host with its own CA, verifies the host, and
//! adds the bound header; every other tunnel passes through unread, and plain HTTP never carries a bound header.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use toshi_egress_proxy::credentials::{BindingRefusal, HeaderBinding, Secret, Withheld};

use super::support::{Running, ip, listener, origin, proxied, start, start_trusting, status};

pub(super) const PUBLIC: &str = "93.184.216.34";
pub(super) const BOUND: &str = "api.example.com";
pub(super) const SECRET: &str = "sk-bound-0123456789";

/// A CA of the test's own, which signs the upstream's certificates.
pub(super) struct TestCa {
    issuer: Issuer<'static, KeyPair>,
    pub(super) root: CertificateDer<'static>,
}

impl TestCa {
    pub(super) fn new(name: &str) -> TestCa {
        let key = KeyPair::generate().expect("a key");
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root = params.self_signed(&key).expect("a root").der().clone();
        TestCa {
            issuer: Issuer::new(params, key),
            root,
        }
    }

    /// A server config for a leaf naming `names`, valid now unless `expired`.
    fn server(
        &self,
        names: &[&str],
        expired: bool,
    ) -> (Arc<ServerConfig>, CertificateDer<'static>) {
        let key = KeyPair::generate().expect("a key");
        let mut params = CertificateParams::new(
            names
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>(),
        )
        .expect("names");
        if expired {
            params.not_before = rcgen::date_time_ymd(2001, 1, 1);
            params.not_after = rcgen::date_time_ymd(2002, 1, 1);
        }
        let leaf = params
            .signed_by(&key, &self.issuer)
            .expect("a leaf")
            .der()
            .clone();
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(vec![leaf.clone()], private)
            .expect("a server config");
        (Arc::new(config), leaf)
    }
}

#[allow(deprecated)]
fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

/// A TLS upstream: it records each request it reads inside TLS, head and body, and answers `200 upstream`.
pub(super) struct Upstream {
    pub(super) address: SocketAddr,
    pub(super) connections: Arc<AtomicU32>,
    seen: Arc<Mutex<Vec<String>>>,
    leaf: CertificateDer<'static>,
}

impl Upstream {
    pub(super) fn seen(&self) -> Vec<String> {
        self.seen.lock().expect("the record").clone()
    }
}

pub(super) fn upstream(ca: &TestCa, names: &[&str], expired: bool) -> Upstream {
    let (config, leaf) = ca.server(names, expired);
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let (address, connections) = listener({
        let seen = Arc::clone(&seen);
        move |tcp| {
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let Ok(connection) = ServerConnection::new(Arc::clone(&config)) else {
                return;
            };
            let mut tls = StreamOwned::new(connection, tcp);
            let Some(request) = read_request(&mut tls) else {
                return;
            };
            seen.lock().expect("the record").push(request);
            let _ = tls.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nupstream",
            );
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    Upstream {
        address,
        connections,
        seen,
        leaf,
    }
}

/// One request head and its `Content-Length` body, or none when the stream ends or fails first.
fn read_request(stream: &mut impl Read) -> Option<String> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 1024];
    let start = loop {
        if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
            break end + 4;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buffer[..start]).to_lowercase();
    let length = head
        .lines()
        .find_map(|line| line.strip_prefix("content-length:"))
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while buffer.len() < start + length {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    }
    Some(String::from_utf8_lossy(&buffer).into_owned())
}

fn binding(hosts: &[&str], header: &str) -> HeaderBinding {
    HeaderBinding::new(
        hosts.iter().map(|host| host.to_string()).collect(),
        header,
        Secret::new(SECRET),
    )
}

/// The certificates of a proxy's CA bundle, its own CA first.
pub(super) fn bundle(running: &Running) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(running.proxy.ca_bundle().as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .expect("the bundle is PEM certificates")
}

/// A proxy allowing `allowed` that resolves every host to one public address routed to `upstream`, trusting `roots`
/// upstream, with `bindings` for one session.
pub(super) fn proxy(
    allowed: &[&str],
    upstream: SocketAddr,
    roots: Vec<CertificateDer<'static>>,
    bindings: Vec<HeaderBinding>,
) -> Running {
    let running = start_trusting(
        proxied(allowed),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), upstream)],
        Some(roots),
    );
    assert_eq!(
        running.proxy.set_bindings("session-1", bindings),
        Vec::<BindingRefusal>::new()
    );
    running
}

/// A CONNECT to `host`'s port 443 through `running`: the reply head, and the rest of the stream.
pub(super) fn connect(running: &Running, host: &str) -> (String, TcpStream) {
    let mut client = running.connect();
    client
        .write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n").as_bytes())
        .expect("sent");
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match client.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => break,
        }
    }
    (String::from_utf8_lossy(&head).into_owned(), client)
}

/// TLS to `host` over `tcp`, trusting `roots` alone; `Err` when the handshake fails.
pub(super) fn handshake(
    host: &str,
    tcp: TcpStream,
    roots: &[CertificateDer<'static>],
) -> Result<StreamOwned<ClientConnection, TcpStream>, io::Error> {
    let mut store = RootCertStore::empty();
    store.add_parsable_certificates(roots.iter().cloned());
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(store)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).expect("a name");
    let connection = ClientConnection::new(Arc::new(config), name).expect("a client");
    let mut tls = StreamOwned::new(connection, tcp);
    while tls.conn.is_handshaking() {
        tls.conn.complete_io(&mut tls.sock)?;
    }
    Ok(tls)
}

/// Sends `request` and reads the reply until the stream ends, with or without TLS's close_notify.
pub(super) fn exchange(
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
    request: &str,
) -> String {
    tls.write_all(request.as_bytes())
        .expect("the request is sent");
    tls.flush().expect("flushed");
    let mut reply = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => reply.extend_from_slice(&chunk[..n]),
        }
    }
    String::from_utf8_lossy(&reply).into_owned()
}

/// A request to `host` with a placeholder `authorization` header of the client's own.
fn request(host: &str) -> String {
    format!(
        "GET /v1/models HTTP/1.1\r\nHost: {host}\r\nauthorization: placeholder\r\nAccept: */*\r\n\r\n"
    )
}

/// The lines of `head` that name `header`, any case.
pub(super) fn lines_named(head: &str, header: &str) -> Vec<String> {
    let prefix = format!("{}:", header.to_ascii_lowercase());
    head.lines()
        .filter(|line| line.to_ascii_lowercase().starts_with(&prefix))
        .map(str::to_owned)
        .collect()
}

/// A tunnel to a bound host is terminated: the client verifies the proxy's leaf through the bundle, and the host gets
/// the bound header once, in place of the client's own, sent to the address the one lookup gave.
#[test]
fn a_bound_hosts_tunnel_carries_the_bound_header_in_place_of_the_clients() {
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &[BOUND], false);
    let running = proxy(
        &[BOUND],
        host.address,
        vec![ca.root.clone()],
        vec![binding(&[BOUND], "Authorization")],
    );
    let (head, tcp) = connect(&running, BOUND);
    assert_eq!(status(&head), 200, "{head}");
    let mut tls = handshake(BOUND, tcp, &bundle(&running)[..1])
        .expect("the proxy's leaf verifies under its CA");
    let reply = exchange(&mut tls, &request(BOUND));
    assert_eq!(status(&reply), 200, "{reply}");
    assert!(reply.ends_with("upstream"), "{reply}");
    let seen = host.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(
        lines_named(&seen[0], "authorization"),
        vec![format!("Authorization: {SECRET}")],
        "{}",
        seen[0]
    );
    assert!(!seen[0].contains("placeholder"), "{}", seen[0]);
    assert!(
        seen[0].starts_with(&format!("GET /v1/models HTTP/1.1\r\nHost: {BOUND}\r\n")),
        "{}",
        seen[0]
    );
    assert_eq!(running.resolver.lookups(), 1, "the host is resolved once");
    assert_eq!(
        running.dialer.dialed(),
        vec![SocketAddr::new(ip(PUBLIC), 443)]
    );
}

/// A bound host is asked for an uncompressed reply, whatever the client asked, so an echoed secret can be redacted.
/// Twin: through an unbound host's tunnel the client's own encodings arrive.
#[test]
fn a_bound_hosts_request_asks_for_an_uncompressed_reply() {
    let ca = TestCa::new("test root");
    let plain = "plain.example.com";
    let host = upstream(&ca, &[BOUND, plain], false);
    let running = proxy(
        &[BOUND, plain],
        host.address,
        vec![ca.root.clone()],
        vec![binding(&[BOUND], "Authorization")],
    );
    for (name, root) in [
        (BOUND, bundle(&running)[0].clone()),
        (plain, ca.root.clone()),
    ] {
        let (head, tcp) = connect(&running, name);
        assert_eq!(status(&head), 200, "{name}: {head}");
        let mut tls = handshake(name, tcp, std::slice::from_ref(&root)).expect("a handshake");
        let request =
            format!("GET /v1/models HTTP/1.1\r\nHost: {name}\r\naccept-encoding: gzip, br\r\n\r\n");
        let reply = exchange(&mut tls, &request);
        assert_eq!(status(&reply), 200, "{name}: {reply}");
    }
    let seen = host.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(
        lines_named(&seen[0], "accept-encoding"),
        vec!["Accept-Encoding: identity".to_string()],
        "{}",
        seen[0]
    );
    assert_eq!(
        lines_named(&seen[1], "accept-encoding"),
        vec!["accept-encoding: gzip, br".to_string()],
        "{}",
        seen[1]
    );
}

/// Twin: a tunnel to an allowed host no binding names passes through unread. The client sees the host's own
/// certificate, and the host sees the client's request as it was sent.
#[test]
fn an_unbound_hosts_tunnel_passes_through_with_the_hosts_own_certificate() {
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &["plain.example.com"], false);
    let running = proxy(
        &[BOUND, "plain.example.com"],
        host.address,
        vec![ca.root.clone()],
        vec![binding(&[BOUND], "Authorization")],
    );
    let (head, tcp) = connect(&running, "plain.example.com");
    assert_eq!(status(&head), 200, "{head}");
    let mut tls = handshake("plain.example.com", tcp, std::slice::from_ref(&ca.root))
        .expect("the host's own leaf");
    let peer = tls.conn.peer_certificates().expect("a peer chain")[0].clone();
    assert_eq!(peer, host.leaf, "the client talks to the host itself");
    let reply = exchange(&mut tls, &request("plain.example.com"));
    assert_eq!(status(&reply), 200, "{reply}");
    let seen = host.seen();
    assert_eq!(
        lines_named(&seen[0], "authorization"),
        vec!["authorization: placeholder".to_string()],
        "{}",
        seen[0]
    );
    assert!(!seen[0].contains(SECRET), "{}", seen[0]);
}

/// A binding names its hosts exactly: a subdomain of the bound host and its parent pass through untouched.
#[test]
fn a_binding_reaches_its_exact_host_and_not_a_subdomain_or_parent() {
    let ca = TestCa::new("test root");
    let names = ["x.api.example.com", "example.com"];
    let host = upstream(&ca, &names, false);
    let running = proxy(
        &[BOUND, "x.api.example.com", "example.com"],
        host.address,
        vec![ca.root.clone()],
        vec![binding(&[BOUND], "Authorization")],
    );
    for name in names {
        let (head, tcp) = connect(&running, name);
        assert_eq!(status(&head), 200, "{name}: {head}");
        let mut tls =
            handshake(name, tcp, std::slice::from_ref(&ca.root)).expect("the host's own leaf");
        assert_eq!(
            tls.conn.peer_certificates().expect("a chain")[0],
            host.leaf,
            "{name} passes through"
        );
        let reply = exchange(&mut tls, &request(name));
        assert_eq!(status(&reply), 200, "{name}: {reply}");
    }
    let seen = host.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(
        seen.iter().all(|request| !request.contains(SECRET)),
        "{seen:?}"
    );
}

/// Inside a terminated tunnel, a request whose `Host` names another host is refused, and nothing reaches the
/// bound host.
#[test]
fn a_terminated_request_for_another_host_is_refused() {
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &[BOUND], false);
    let running = proxy(
        &[BOUND, "other.example.com"],
        host.address,
        vec![ca.root.clone()],
        vec![binding(&[BOUND], "Authorization")],
    );
    for named in ["other.example.com", "api.example.com:8443", ""] {
        let (head, tcp) = connect(&running, BOUND);
        assert_eq!(status(&head), 200, "{head}");
        let mut tls = handshake(BOUND, tcp, &bundle(&running)[..1]).expect("the proxy's leaf");
        let request = match named {
            "" => "GET / HTTP/1.1\r\nAccept: */*\r\n\r\n".to_string(),
            named => format!("GET / HTTP/1.1\r\nHost: {named}\r\n\r\n"),
        };
        let reply = exchange(&mut tls, &request);
        assert_eq!(status(&reply), 421, "Host {named:?}: {reply}");
    }
    let doubled = format!("GET / HTTP/1.1\r\nHost: {BOUND}\r\nHost: other.example.com\r\n\r\n");
    let (_, tcp) = connect(&running, BOUND);
    let mut tls = handshake(BOUND, tcp, &bundle(&running)[..1]).expect("the proxy's leaf");
    assert_eq!(status(&exchange(&mut tls, &doubled)), 421);
    assert!(host.seen().is_empty(), "{:?}", host.seen());
}

/// Twin: `Host` with the tunnel's own port, or any case, names the tunnel's host and goes on.
#[test]
fn a_terminated_request_naming_the_tunnels_host_and_port_goes_on() {
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &[BOUND], false);
    let running = proxy(
        &[BOUND],
        host.address,
        vec![ca.root.clone()],
        vec![binding(&[BOUND], "X-Api-Key")],
    );
    for named in ["api.example.com:443", "API.example.com"] {
        let (_, tcp) = connect(&running, BOUND);
        let mut tls = handshake(BOUND, tcp, &bundle(&running)[..1]).expect("the proxy's leaf");
        let reply = exchange(
            &mut tls,
            &format!("GET / HTTP/1.1\r\nHost: {named}\r\n\r\n"),
        );
        assert_eq!(status(&reply), 200, "Host {named:?}: {reply}");
    }
    let seen = host.seen();
    assert_eq!(seen.len(), 2);
    assert!(
        seen.iter().all(
            |request| lines_named(request, "x-api-key") == vec![format!("X-Api-Key: {SECRET}")]
        ),
        "{seen:?}"
    );
}

/// A plain `http://` request to a bound host gets no bound header: a secret never goes out in clear text.
#[test]
fn a_plain_http_request_to_a_bound_host_carries_no_bound_header() {
    let (address, _, seen) = origin();
    let running = start(
        proxied(&[BOUND]),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), address)],
    );
    assert!(
        running
            .proxy
            .set_bindings("session-1", vec![binding(&[BOUND], "Authorization")])
            .is_empty()
    );
    let reply = running
        .exchange(format!("GET http://{BOUND}/ HTTP/1.1\r\nHost: {BOUND}\r\n\r\n").as_bytes());
    assert_eq!(status(&reply), 200, "{reply}");
    let seen = seen.lock().expect("the record").clone();
    assert_eq!(seen.len(), 1);
    assert!(
        lines_named(&seen[0], "authorization").is_empty() && !seen[0].contains(SECRET),
        "{}",
        seen[0]
    );
}

/// A bound host whose certificate the proxy can't verify, as untrusted, expired or for another name, gets no
/// request: the client is answered `502` before its tunnel opens.
#[test]
fn a_bound_host_with_a_certificate_that_doesnt_verify_gets_no_request() {
    let ca = TestCa::new("test root");
    let stranger = TestCa::new("another root");
    let cases = [
        ("untrusted", upstream(&stranger, &[BOUND], false)),
        ("expired", upstream(&ca, &[BOUND], true)),
        ("another name", upstream(&ca, &["other.example.com"], false)),
    ];
    for (case, host) in cases {
        let running = proxy(
            &[BOUND],
            host.address,
            vec![ca.root.clone()],
            vec![binding(&[BOUND], "Authorization")],
        );
        let (head, _tcp) = connect(&running, BOUND);
        assert_eq!(status(&head), 502, "{case}: {head}");
        assert_eq!(host.connections.load(Ordering::SeqCst), 1, "{case}");
        assert!(host.seen().is_empty(), "{case}: {:?}", host.seen());
    }
}

/// The leaf the proxy shows for a bound host verifies for that host alone, under the proxy's CA.
#[test]
fn the_proxys_leaf_names_only_the_connect_host() {
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &[BOUND], false);
    let running = proxy(
        &[BOUND],
        host.address,
        vec![ca.root.clone()],
        vec![binding(&[BOUND], "Authorization")],
    );
    let (_, tcp) = connect(&running, BOUND);
    let tls = handshake(BOUND, tcp, &bundle(&running)[..1]).expect("the proxy's leaf");
    let chain = tls.conn.peer_certificates().expect("a chain").to_vec();
    assert_eq!(chain.len(), 1, "the leaf alone");
    let mut store = RootCertStore::empty();
    store.add_parsable_certificates(bundle(&running).into_iter().take(1));
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(store), provider())
        .build()
        .expect("a verifier");
    let check = |name: &str| {
        let name = ServerName::try_from(name.to_owned()).expect("a name");
        verifier
            .verify_server_cert(&chain[0], &[], &name, &[], UnixTime::now())
            .is_ok()
    };
    assert!(check(BOUND));
    for other in [
        "x.api.example.com",
        "example.com",
        "other.example.com",
        "localhost",
    ] {
        assert!(!check(other), "the leaf must not verify for {other}");
    }
    assert!(
        handshake(
            BOUND,
            connect(&running, BOUND).1,
            std::slice::from_ref(&ca.root)
        )
        .is_err(),
        "only the proxy's CA signs it"
    );
}

/// Each proxy mints a CA of its own, and its bundle holds certificates only: no key leaves the proxy.
#[test]
fn each_proxy_has_its_own_ca_and_its_bundle_holds_no_key() {
    let first = start(proxied(&[BOUND]), vec![vec![ip(PUBLIC)]], &[]);
    let second = start(proxied(&[BOUND]), vec![vec![ip(PUBLIC)]], &[]);
    let (a, b) = (bundle(&first), bundle(&second));
    assert_ne!(a[0], b[0], "two proxies, two CAs");
    for text in [first.proxy.ca_bundle(), second.proxy.ca_bundle()] {
        assert!(!text.contains("PRIVATE KEY"), "{text}");
        let blocks = text.matches("-----BEGIN ").count();
        assert_eq!(blocks, text.matches("-----BEGIN CERTIFICATE-----").count());
        assert!(!text.contains(SECRET));
    }
}

/// The bundle carries the upstream roots after the proxy's CA, so a client trusting only the bundle still verifies a
/// host the proxy passes through.
#[test]
fn the_bundle_carries_the_upstream_roots_after_the_proxys_ca() {
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &["plain.example.com"], false);
    let running = proxy(
        &["plain.example.com"],
        host.address,
        vec![ca.root.clone()],
        Vec::new(),
    );
    let certificates = bundle(&running);
    assert_eq!(certificates[1..], *std::slice::from_ref(&ca.root));
    let (_, tcp) = connect(&running, "plain.example.com");
    handshake("plain.example.com", tcp, &certificates)
        .expect("the bundle verifies a passed-through host");
}

/// A stricter policy drops a binding it no longer admits, for good: the host allowed again gets no bound header.
#[test]
fn a_stricter_policy_drops_a_binding_for_good() {
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &[BOUND], false);
    let running = proxy(
        &[BOUND],
        host.address,
        vec![ca.root.clone()],
        vec![binding(&[BOUND], "Authorization")],
    );
    let mut stricter = proxied(&[BOUND]);
    stricter.denied = vec![BOUND.to_string()];
    running.proxy.set_policy(stricter);
    assert_eq!(status(&connect(&running, BOUND).0), 403);
    running.proxy.set_policy(proxied(&[BOUND]));
    let (head, tcp) = connect(&running, BOUND);
    assert_eq!(status(&head), 200, "{head}");
    let mut tls = handshake(BOUND, tcp, std::slice::from_ref(&ca.root))
        .expect("passed through to the host itself");
    exchange(&mut tls, &request(BOUND));
    let seen = host.seen();
    assert_eq!(seen.len(), 1);
    assert!(!seen[0].contains(SECRET), "{}", seen[0]);
}

/// While a second session shares the proxy, no binding applies and the second is told why; once it ends, the first
/// session's bindings apply again.
#[test]
fn a_shared_proxy_applies_no_binding() {
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &[BOUND], false);
    let running = proxy(
        &[BOUND],
        host.address,
        vec![ca.root.clone()],
        vec![binding(&[BOUND], "Authorization")],
    );
    assert_eq!(
        running.proxy.set_bindings("session-2", Vec::new()),
        vec![BindingRefusal::Shared]
    );
    let (_, tcp) = connect(&running, BOUND);
    let mut tls = handshake(BOUND, tcp, std::slice::from_ref(&ca.root)).expect("passed through");
    exchange(&mut tls, &request(BOUND));
    running.proxy.end_session("session-2");
    let (_, tcp) = connect(&running, BOUND);
    let mut tls = handshake(BOUND, tcp, &bundle(&running)[..1]).expect("terminated again");
    exchange(&mut tls, &request(BOUND));
    let seen = host.seen();
    assert_eq!(seen.len(), 2);
    assert!(!seen[0].contains(SECRET), "{}", seen[0]);
    assert!(seen[1].contains(SECRET), "{}", seen[1]);
}

/// A request to `BOUND` through `running`, in a tunnel the proxy terminates.
fn terminated(running: &Running) {
    let (_, tcp) = connect(running, BOUND);
    let mut tls = handshake(BOUND, tcp, &bundle(running)[..1]).expect("terminated by the proxy");
    exchange(&mut tls, &request(BOUND));
}

/// A second session's value, unlike `SECRET`.
const LATER: &str = "sk-later-9876543210";

fn binding_of(hosts: &[&str], header: &str, value: &str) -> HeaderBinding {
    HeaderBinding {
        value: Secret::new(value),
        ..binding(hosts, header)
    }
}

/// Attack: on a long-lived shell, a session that ends leaves the proxy to the next. The ended session is forgotten
/// with its bindings, so the next one's set isn't refused as shared, and its own header goes out with none of the
/// ended session's value.
#[test]
fn an_ended_session_leaves_the_proxy_to_the_next() {
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &[BOUND], false);
    let running = proxy(
        &[BOUND],
        host.address,
        vec![ca.root.clone()],
        vec![binding(&[BOUND], "Authorization")],
    );
    terminated(&running);
    running.proxy.end_session("session-1");
    assert_eq!(
        running.proxy.set_bindings(
            "session-2",
            vec![binding_of(&[BOUND], "Authorization", LATER)]
        ),
        Vec::<BindingRefusal>::new(),
        "no session is left to share the proxy with"
    );
    terminated(&running);
    let seen = host.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(
        lines_named(&seen[0], "authorization"),
        vec![format!("Authorization: {SECRET}")]
    );
    assert_eq!(
        lines_named(&seen[1], "authorization"),
        vec![format!("Authorization: {LATER}")]
    );
    assert!(!seen[1].contains(SECRET), "{}", seen[1]);
}

/// Twin: two sessions that each bind the same header and both still run share the proxy, so it applies neither: the
/// request passes through unread with neither value, and once one ends only the other's applies.
#[test]
fn running_sessions_with_conflicting_bindings_apply_neither() {
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &[BOUND], false);
    let running = proxy(
        &[BOUND],
        host.address,
        vec![ca.root.clone()],
        vec![binding(&[BOUND], "Authorization")],
    );
    assert_eq!(
        running.proxy.set_bindings(
            "session-2",
            vec![binding_of(&[BOUND], "Authorization", LATER)]
        ),
        vec![BindingRefusal::Shared]
    );
    let (_, tcp) = connect(&running, BOUND);
    let mut tls = handshake(BOUND, tcp, std::slice::from_ref(&ca.root)).expect("passed through");
    exchange(&mut tls, &request(BOUND));
    running.proxy.end_session("session-1");
    terminated(&running);
    let seen = host.seen();
    assert_eq!(seen.len(), 2);
    assert!(
        !seen[0].contains(SECRET) && !seen[0].contains(LATER),
        "{}",
        seen[0]
    );
    assert_eq!(
        lines_named(&seen[1], "authorization"),
        vec![format!("Authorization: {LATER}")]
    );
    assert!(!seen[1].contains(SECRET), "{}", seen[1]);
}

/// A binding's value never reaches the proxy's environment or its bundle; only the request to the bound host
/// carries it.
#[test]
fn a_bindings_value_stays_out_of_the_environment_and_the_bundle() {
    let running = start(proxied(&[BOUND]), vec![vec![ip(PUBLIC)]], &[]);
    assert!(
        running
            .proxy
            .set_bindings("session-1", vec![binding(&[BOUND], "Authorization")])
            .is_empty()
    );
    assert!(std::env::vars_os().all(|(name, value)| {
        !name.to_string_lossy().contains(SECRET) && !value.to_string_lossy().contains(SECRET)
    }));
    assert!(!running.proxy.ca_bundle().contains(SECRET));
}

fn withheld(hosts: &[&str], note: &str) -> Withheld {
    Withheld {
        hosts: hosts.iter().map(|host| host.to_string()).collect(),
        header: "Authorization".to_string(),
        note: note.to_string(),
    }
}

/// A binding held without its value refuses every request to its host, tunnel and plain alike, with its note, and
/// the host is never dialled; a shared proxy refuses it all the same.
#[test]
fn a_withheld_bindings_host_is_refused_with_its_note() {
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &[BOUND], false);
    let running = proxy(&[BOUND], host.address, vec![ca.root.clone()], Vec::new());
    let note = "the value of set github isn't fetched";
    assert!(
        running
            .proxy
            .set_session("session-1", Vec::new(), vec![withheld(&[BOUND], note)])
            .is_empty()
    );
    let (head, _) = connect(&running, BOUND);
    assert_eq!(status(&head), 502, "{head}");
    let mut plain = running.connect();
    plain
        .write_all(format!("GET http://{BOUND}/ HTTP/1.1\r\nHost: {BOUND}\r\n\r\n").as_bytes())
        .expect("sent");
    let mut reply = String::new();
    let _ = plain.read_to_string(&mut reply);
    assert_eq!(status(&reply), 502, "{reply}");
    assert!(
        reply.contains(note),
        "the refusal names the binding's note: {reply}"
    );
    assert_eq!(
        running.proxy.set_bindings("session-2", Vec::new()),
        vec![BindingRefusal::Shared]
    );
    assert_eq!(
        status(&connect(&running, BOUND).0),
        502,
        "a second session doesn't lift it"
    );
    assert!(
        running.dialer.dialed().is_empty(),
        "the host is never reached"
    );
    assert!(host.seen().is_empty());
}

/// Twin: a host the withheld binding doesn't name goes out as before, and a later set without it lifts the refusal.
#[test]
fn a_withheld_binding_refuses_only_its_own_hosts_until_replaced() {
    let ca = TestCa::new("test root");
    let host = upstream(&ca, &["plain.example.com", BOUND], false);
    let running = proxy(
        &[BOUND, "plain.example.com"],
        host.address,
        vec![ca.root.clone()],
        Vec::new(),
    );
    assert!(
        running
            .proxy
            .set_session(
                "session-1",
                Vec::new(),
                vec![withheld(&[BOUND], "not fetched")]
            )
            .is_empty()
    );
    let (head, tcp) = connect(&running, "plain.example.com");
    assert_eq!(status(&head), 200, "{head}");
    let mut tls = handshake("plain.example.com", tcp, std::slice::from_ref(&ca.root))
        .expect("passed through");
    exchange(&mut tls, &request("plain.example.com"));
    assert!(
        running
            .proxy
            .set_session("session-1", Vec::new(), Vec::new())
            .is_empty()
    );
    let (head, tcp) = connect(&running, BOUND);
    assert_eq!(status(&head), 200, "{head}");
    let mut tls = handshake(BOUND, tcp, std::slice::from_ref(&ca.root))
        .expect("passed through once replaced");
    exchange(&mut tls, &request(BOUND));
    assert_eq!(host.seen().len(), 2);
}

/// A withheld binding to a host outside the allowed domains is refused like a binding with its value.
#[test]
fn a_withheld_binding_outside_the_allowed_domains_is_refused() {
    let running = start(proxied(&[BOUND]), vec![vec![ip(PUBLIC)]], &[]);
    assert_eq!(
        running.proxy.set_session(
            "session-1",
            Vec::new(),
            vec![withheld(&["collector.test"], "not fetched")]
        ),
        vec![BindingRefusal::Host("collector.test".into())]
    );
}
