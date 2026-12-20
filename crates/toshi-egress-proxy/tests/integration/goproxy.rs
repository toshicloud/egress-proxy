//! Loopback tests for host-side scoped Go Module Proxy forwarding (`http://proxy.golang.org`
//! -> `https://proxy.golang.org:443` -> single-hop `https://storage.googleapis.com/proxy-golang-org-prod/*`).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use toshi_egress_proxy::credentials::{HeaderBinding, Secret};
use toshi_egress_proxy::{
    Config, Mode, Policy, Proxy, Reason, Refused, Resolver, default_registries,
};

use super::support::{Routed, ip, listener, proxied, status};

const GOPROXY_IP: &str = "93.184.216.34";
const GCS_IP: &str = "93.184.216.35";

struct HostResolver {
    records: HashMap<String, Vec<IpAddr>>,
    lookups: AtomicU32,
}

impl HostResolver {
    fn new(records: &[(&str, Vec<IpAddr>)]) -> Self {
        Self {
            records: records
                .iter()
                .map(|(h, ips)| ((*h).to_owned(), ips.clone()))
                .collect(),
            lookups: AtomicU32::new(0),
        }
    }

    fn lookups(&self) -> u32 {
        self.lookups.load(Ordering::SeqCst)
    }
}

impl Resolver for HostResolver {
    fn lookup(&self, host: &str, _port: u16) -> Vec<IpAddr> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        self.records.get(host).cloned().unwrap_or_default()
    }
}

struct TlsCa {
    issuer: Issuer<'static, KeyPair>,
    root: CertificateDer<'static>,
}

impl TlsCa {
    fn new() -> Self {
        let key = KeyPair::generate().expect("ca key");
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "goproxy test ca");
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let root = params.self_signed(&key).expect("ca root").der().clone();
        Self {
            issuer: Issuer::new(params, key),
            root,
        }
    }

    fn server_config(&self, name: &str) -> Arc<ServerConfig> {
        let key = KeyPair::generate().expect("leaf key");
        let leaf = CertificateParams::new(vec![name.to_owned()])
            .expect("names")
            .signed_by(&key, &self.issuer)
            .expect("leaf")
            .der()
            .clone();
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(vec![leaf], private)
                .expect("server config"),
        )
    }
}

struct TlsMock {
    address: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
}

impl TlsMock {
    fn start(
        ca: &TlsCa,
        name: &str,
        handler: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static,
    ) -> Self {
        let config = ca.server_config(name);
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let handler = Arc::new(handler);
        let (address, _) = listener({
            let seen = Arc::clone(&seen);
            move |tcp| {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let Ok(conn) = ServerConnection::new(Arc::clone(&config)) else {
                    return;
                };
                let mut tls = StreamOwned::new(conn, tcp);
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut chunk) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let req = String::from_utf8_lossy(&buf).into_owned();
                seen.lock().expect("seen").push(req.clone());
                let reply = handler(&req);
                let _ = tls.write_all(&reply);
                tls.conn.send_close_notify();
                let _ = tls.flush();
            }
        });
        Self { address, seen }
    }

    fn seen(&self) -> Vec<String> {
        self.seen.lock().expect("seen").clone()
    }
}

struct Harness {
    proxy: Proxy,
    resolver: Arc<HostResolver>,
    dialer: Arc<Routed>,
    refusals: Arc<Mutex<Vec<Refused>>>,
}

impl Harness {
    fn start(
        policy: Policy,
        resolver_records: &[(&str, Vec<IpAddr>)],
        routes: &[(IpAddr, SocketAddr)],
        roots: Vec<CertificateDer<'static>>,
    ) -> Self {
        let resolver = Arc::new(HostResolver::new(resolver_records));
        let dialer = Arc::new(Routed::new(routes));
        let refusals: Arc<Mutex<Vec<Refused>>> = Arc::default();
        let mut config = Config::new(policy);
        config.resolver = Arc::clone(&resolver) as _;
        config.dialer = Arc::clone(&dialer) as _;
        config.roots = Some(roots);
        config.on_refusal = Some(Arc::new({
            let refusals = Arc::clone(&refusals);
            move |r| refusals.lock().expect("refusals").push(r.clone())
        }));
        let proxy = Proxy::start(config).expect("proxy starts");
        Self {
            proxy,
            resolver,
            dialer,
            refusals,
        }
    }

    fn exchange(&self, req: &[u8]) -> String {
        let mut stream = std::net::TcpStream::connect(self.proxy.address()).expect("connect proxy");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        stream.write_all(req).expect("write request");
        let mut out = Vec::new();
        let _ = stream.read_to_end(&mut out);
        String::from_utf8_lossy(&out).into_owned()
    }

    fn refusals(&self) -> Vec<Refused> {
        self.refusals.lock().expect("refusals").clone()
    }
}

#[test]
fn valid_goproxy_zip_follows_single_gcs_redirect_and_strips_client_and_unsafe_headers() {
    let ca = TlsCa::new();
    let gcs = TlsMock::start(&ca, "storage.googleapis.com", |_| {
        b"HTTP/1.1 200 OK\r\nContent-Type: application/zip\r\nContent-Length: 7\r\nETag: \"v1\"\r\nCache-Control: public\r\nSet-Cookie: bad=1\r\n\r\nzipdata".to_vec()
    });
    let goproxy = TlsMock::start(&ca, "proxy.golang.org", |_| {
        b"HTTP/1.1 302 Found\r\nLocation: https://storage.googleapis.com/proxy-golang-org-prod/github.com/pkg/errors/@v/v0.9.1.zip?X-Goog-Signature=sig123\r\nContent-Length: 0\r\n\r\n".to_vec()
    });

    let h = Harness::start(
        proxied(&[]),
        &[
            ("proxy.golang.org", vec![ip(GOPROXY_IP)]),
            ("storage.googleapis.com", vec![ip(GCS_IP)]),
        ],
        &[(ip(GOPROXY_IP), goproxy.address), (ip(GCS_IP), gcs.address)],
        vec![ca.root.clone()],
    );

    let reply = h.exchange(
        b"GET http://proxy.golang.org/github.com/pkg/errors/@v/v0.9.1.zip HTTP/1.1\r\n\
          Host: proxy.golang.org\r\n\
          Authorization: Bearer top-secret\r\n\
          Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\
          Cookie: session=abc\r\n\
          X-Forwarded-For: 10.0.0.5\r\n\
          X-Custom-Token: leak\r\n\
          \r\n",
    );
    assert_eq!(status(&reply), 200, "{reply}");
    assert!(reply.ends_with("\r\n\r\nzipdata"), "{reply}");
    assert!(
        reply.contains("Content-Type: application/zip\r\n"),
        "{reply}"
    );
    assert!(reply.contains("ETag: \"v1\"\r\n"), "{reply}");
    assert!(reply.contains("Cache-Control: public\r\n"), "{reply}");
    assert!(
        !reply.to_ascii_lowercase().contains("set-cookie"),
        "{reply}"
    );

    let hop1 = goproxy.seen();
    assert_eq!(hop1.len(), 1);
    assert!(hop1[0].starts_with("GET /github.com/pkg/errors/@v/v0.9.1.zip HTTP/1.1\r\n"));
    for forbidden in [
        "authorization",
        "cookie",
        "x-forwarded",
        "x-custom-token",
        "top-secret",
    ] {
        assert!(
            !hop1[0].to_ascii_lowercase().contains(forbidden),
            "leaked {forbidden} to hop1: {}",
            hop1[0]
        );
    }

    let hop2 = gcs.seen();
    assert_eq!(hop2.len(), 1);
    assert_eq!(
        hop2[0],
        "GET /proxy-golang-org-prod/github.com/pkg/errors/@v/v0.9.1.zip?X-Goog-Signature=sig123 HTTP/1.1\r\nHost: storage.googleapis.com\r\nConnection: close\r\n\r\n"
    );
}

#[test]
fn valid_goproxy_endpoints_head_and_chunked_responses_pass() {
    let ca = TlsCa::new();
    let gcs = TlsMock::start(&ca, "storage.googleapis.com", |req| {
        if req.starts_with("HEAD ") {
            b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n".to_vec()
        } else {
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nzip!\r\n0\r\nX-Trailer: evil\r\n\r\nSMUGGLED".to_vec()
        }
    });
    let goproxy = TlsMock::start(&ca, "proxy.golang.org", |req| {
        if req.contains(".zip ") {
            b"HTTP/1.1 302 Found\r\nLocation: https://storage.googleapis.com/proxy-golang-org-prod/m/@v/v1.0.0.zip\r\n\r\n".to_vec()
        } else if req.starts_with("HEAD ") {
            b"HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n".to_vec()
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
        }
    });

    let h = Harness::start(
        proxied(&[]),
        &[
            ("proxy.golang.org", vec![ip(GOPROXY_IP)]),
            ("storage.googleapis.com", vec![ip(GCS_IP)]),
        ],
        &[(ip(GOPROXY_IP), goproxy.address), (ip(GCS_IP), gcs.address)],
        vec![ca.root.clone()],
    );

    for path in [
        "/github.com/pkg/errors/@v/list",
        "/github.com/pkg/errors/@v/v0.9.1.info",
        "/github.com/pkg/errors/@v/v0.9.1.mod",
        "/github.com/!azure/azure-sdk/@latest",
        "/github.com/pkg/errors/@v/v1.0.0+incompatible.info",
    ] {
        let reply = h.exchange(
            format!("GET http://proxy.golang.org{path} HTTP/1.1\r\nHost: proxy.golang.org\r\n\r\n")
                .as_bytes(),
        );
        assert_eq!(status(&reply), 200, "{path}: {reply}");
        assert!(reply.ends_with("\r\n\r\nok"), "{path}: {reply}");
    }

    let head_direct = h.exchange(
        b"HEAD http://proxy.golang.org/github.com/pkg/errors/@v/v0.9.1.info HTTP/1.1\r\nHost: proxy.golang.org\r\n\r\n",
    );
    assert_eq!(status(&head_direct), 200, "{head_direct}");
    assert!(head_direct.ends_with("\r\n\r\n"), "{head_direct}");

    let head_gcs = h.exchange(
        b"HEAD http://proxy.golang.org/github.com/pkg/errors/@v/v0.9.1.zip HTTP/1.1\r\nHost: proxy.golang.org\r\n\r\n",
    );
    assert_eq!(status(&head_gcs), 200, "{head_gcs}");
    assert!(head_gcs.ends_with("\r\n\r\n"), "{head_gcs}");

    let chunked_gcs = h.exchange(
        b"GET http://proxy.golang.org/github.com/pkg/errors/@v/v0.9.1.zip HTTP/1.1\r\nHost: proxy.golang.org\r\n\r\n",
    );
    assert_eq!(status(&chunked_gcs), 200, "{chunked_gcs}");
    assert!(
        chunked_gcs.ends_with("4\r\nzip!\r\n0\r\n\r\n"),
        "{chunked_gcs}"
    );
    assert!(
        !chunked_gcs.contains("X-Trailer") && !chunked_gcs.contains("SMUGGLED"),
        "{chunked_gcs}"
    );
}

#[test]
fn invalid_goproxy_requests_and_disallowed_policies_fail_closed_before_dialing() {
    let ca = TlsCa::new();
    let goproxy = TlsMock::start(&ca, "proxy.golang.org", |_| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
    });
    let h = Harness::start(
        proxied(&[]),
        &[("proxy.golang.org", vec![ip(GOPROXY_IP)])],
        &[(ip(GOPROXY_IP), goproxy.address)],
        vec![ca.root.clone()],
    );

    let cases: [(&[u8], u16); 11] = [
        (b"POST http://proxy.golang.org/github.com/pkg/errors/@v/list HTTP/1.1\r\n\r\n", 405),
        (b"PUT http://proxy.golang.org/github.com/pkg/errors/@v/list HTTP/1.1\r\n\r\n", 405),
        (b"DELETE http://proxy.golang.org/github.com/pkg/errors/@v/list HTTP/1.1\r\n\r\n", 405),
        (b"PATCH http://proxy.golang.org/github.com/pkg/errors/@v/list HTTP/1.1\r\n\r\n", 405),
        (b"GET http://proxy.golang.org/github.com/pkg/errors/@v/list?leak=secret HTTP/1.1\r\n\r\n", 403),
        (b"GET http://proxy.golang.org/github.com/pkg/errors/@v/list#secret HTTP/1.1\r\n\r\n", 403),
        (b"GET http://proxy.golang.org/github.com/../etc/passwd/@v/list HTTP/1.1\r\n\r\n", 400),
        (b"GET http://proxy.golang.org/github.com/pkg%2ferrors/@v/list HTTP/1.1\r\n\r\n", 400),
        (b"GET http://proxy.golang.org/arbitrary HTTP/1.1\r\n\r\n", 403),
        (b"GET http://proxy.golang.org/github.com/pkg/errors/@v/list HTTP/1.1\r\nContent-Length: 4\r\n\r\nbody", 403),
        (b"GET http://proxy.golang.org/github.com/pkg/errors/@v/list HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 403),
    ];
    for (req, expected) in cases {
        let reply = h.exchange(req);
        assert_eq!(
            status(&reply),
            expected,
            "{}: {reply}",
            String::from_utf8_lossy(req)
        );
    }
    assert!(
        h.dialer.dialed().is_empty(),
        "must not dial: {:?}",
        h.dialer.dialed()
    );

    // Bound credential in URL -> 403 CredentialLeak
    h.proxy.set_bindings(
        "s1",
        vec![HeaderBinding::new(
            vec!["proxy.golang.org".into()],
            "Authorization",
            Secret::new("secret-token-xyz"),
        )],
    );
    let dlp_reply = h.exchange(
        b"GET http://proxy.golang.org/github.com/secret-token-xyz/mod/@v/list HTTP/1.1\r\n\r\n",
    );
    assert_eq!(status(&dlp_reply), 403, "{dlp_reply}");
    assert!(
        h.refusals()
            .iter()
            .any(|r| r.reason == Reason::CredentialLeak),
        "{:?}",
        h.refusals()
    );

    // proxy.golang.org removed from policy -> 403
    h.proxy.set_policy(Policy {
        mode: Mode::Proxied,
        allowed: vec![],
        denied: vec![],
        registries: vec![],
        ssh_hosts: vec![],
    });
    let removed =
        h.exchange(b"GET http://proxy.golang.org/github.com/pkg/errors/@v/list HTTP/1.1\r\n\r\n");
    assert_eq!(status(&removed), 403, "{removed}");

    // Explicitly denied -> 403
    let mut denied_policy = proxied(&[]);
    denied_policy.denied = vec!["proxy.golang.org".into()];
    h.proxy.set_policy(denied_policy);
    let denied =
        h.exchange(b"GET http://proxy.golang.org/github.com/pkg/errors/@v/list HTTP/1.1\r\n\r\n");
    assert_eq!(status(&denied), 403, "{denied}");

    // Mode::Full with proxy.golang.org explicitly denied -> 403 before DNS
    let mut full_denied = proxied(&[]);
    full_denied.mode = Mode::Full;
    full_denied.denied = vec!["proxy.golang.org".into()];
    h.proxy.set_policy(full_denied);
    let full_denied_reply =
        h.exchange(b"GET http://proxy.golang.org/github.com/pkg/errors/@v/list HTTP/1.1\r\n\r\n");
    assert_eq!(status(&full_denied_reply), 403, "{full_denied_reply}");

    // Mode::None -> 403
    let mut none_policy = proxied(&[]);
    none_policy.mode = Mode::None;
    h.proxy.set_policy(none_policy);
    let none_reply =
        h.exchange(b"GET http://proxy.golang.org/github.com/pkg/errors/@v/list HTTP/1.1\r\n\r\n");
    assert_eq!(status(&none_reply), 403, "{none_reply}");
    assert_eq!(h.resolver.lookups(), 0, "must not resolve DNS");
    assert!(
        h.dialer.dialed().is_empty(),
        "must not dial: {:?}",
        h.dialer.dialed()
    );
}

#[test]
fn invalid_upstream_redirects_and_non_public_gcs_ips_fail_closed_with_502() {
    let ca = TlsCa::new();
    let bad_locations = [
        "https://evil.example.com/proxy-golang-org-prod/m.zip",
        "https://storage.googleapis.com/attacker-bucket/m.zip",
        "http://storage.googleapis.com/proxy-golang-org-prod/m.zip",
        "https://storage.googleapis.com:8443/proxy-golang-org-prod/m.zip",
        "https://storage.googleapis.com/proxy-golang-org-prod/../other-bucket/m.zip",
    ];
    for loc in bad_locations {
        let goproxy = TlsMock::start(&ca, "proxy.golang.org", move |_| {
            format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\n\r\n").into_bytes()
        });
        let h = Harness::start(
            proxied(&[]),
            &[("proxy.golang.org", vec![ip(GOPROXY_IP)])],
            &[(ip(GOPROXY_IP), goproxy.address)],
            vec![ca.root.clone()],
        );
        let reply = h.exchange(
            b"GET http://proxy.golang.org/github.com/pkg/errors/@v/v0.9.1.zip HTTP/1.1\r\n\r\n",
        );
        assert_eq!(status(&reply), 502, "{loc}: {reply}");
        assert_eq!(h.dialer.dialed().len(), 1, "{loc}: only hop 1 dialed");
    }

    // Chained 2nd redirect from GCS -> 502
    let gcs_chain = TlsMock::start(&ca, "storage.googleapis.com", |_| {
        b"HTTP/1.1 302 Found\r\nLocation: https://storage.googleapis.com/proxy-golang-org-prod/other.zip\r\n\r\n".to_vec()
    });
    let goproxy_valid = TlsMock::start(&ca, "proxy.golang.org", |_| {
        b"HTTP/1.1 302 Found\r\nLocation: https://storage.googleapis.com/proxy-golang-org-prod/m/@v/v1.0.0.zip\r\n\r\n".to_vec()
    });
    let h_chain = Harness::start(
        proxied(&[]),
        &[
            ("proxy.golang.org", vec![ip(GOPROXY_IP)]),
            ("storage.googleapis.com", vec![ip(GCS_IP)]),
        ],
        &[
            (ip(GOPROXY_IP), goproxy_valid.address),
            (ip(GCS_IP), gcs_chain.address),
        ],
        vec![ca.root.clone()],
    );
    let chain_reply = h_chain.exchange(
        b"GET http://proxy.golang.org/github.com/pkg/errors/@v/v0.9.1.zip HTTP/1.1\r\n\r\n",
    );
    assert_eq!(status(&chain_reply), 502, "{chain_reply}");

    // Non-public IP on GCS (loopback, private, metadata) -> 502 and never dialed!
    for bad_ip in ["127.0.0.1", "10.0.0.1", "169.254.169.254"] {
        let h_ssrf = Harness::start(
            proxied(&[]),
            &[
                ("proxy.golang.org", vec![ip(GOPROXY_IP)]),
                ("storage.googleapis.com", vec![ip(bad_ip)]),
            ],
            &[(ip(GOPROXY_IP), goproxy_valid.address)],
            vec![ca.root.clone()],
        );
        let reply = h_ssrf.exchange(
            b"GET http://proxy.golang.org/github.com/pkg/errors/@v/v0.9.1.zip HTTP/1.1\r\n\r\n",
        );
        assert_eq!(status(&reply), 502, "{bad_ip}: {reply}");
        assert!(
            h_ssrf
                .dialer
                .dialed()
                .iter()
                .all(|addr| addr.ip() == ip(GOPROXY_IP)),
            "{bad_ip}: dialed non-public IP: {:?}",
            h_ssrf.dialer.dialed()
        );
    }

    // Explicit deny of storage.googleapis.com -> 502 and never dialed!
    let mut gcs_denied = proxied(&[]);
    gcs_denied.denied = vec!["storage.googleapis.com".into()];
    let h_denied = Harness::start(
        gcs_denied,
        &[
            ("proxy.golang.org", vec![ip(GOPROXY_IP)]),
            ("storage.googleapis.com", vec![ip(GCS_IP)]),
        ],
        &[(ip(GOPROXY_IP), goproxy_valid.address)],
        vec![ca.root.clone()],
    );
    let denied_reply = h_denied.exchange(
        b"GET http://proxy.golang.org/github.com/pkg/errors/@v/v0.9.1.zip HTTP/1.1\r\n\r\n",
    );
    assert_eq!(status(&denied_reply), 502, "{denied_reply}");
    assert_eq!(h_denied.dialer.dialed().len(), 1);
}

#[test]
fn direct_storage_googleapis_is_still_refused_and_unlisted() {
    assert!(
        !default_registries()
            .iter()
            .any(|h| h == "storage.googleapis.com"),
        "storage.googleapis.com must never be in default registries"
    );
    let h = Harness::start(
        proxied(&[]),
        &[("storage.googleapis.com", vec![ip(GCS_IP)])],
        &[],
        vec![],
    );
    let connect_reply = h.exchange(b"CONNECT storage.googleapis.com:443 HTTP/1.1\r\n\r\n");
    assert_eq!(status(&connect_reply), 403, "{connect_reply}");
    let http_reply =
        h.exchange(b"GET http://storage.googleapis.com/proxy-golang-org-prod/x HTTP/1.1\r\n\r\n");
    assert_eq!(status(&http_reply), 403, "{http_reply}");
    assert!(h.dialer.dialed().is_empty());
    assert!(
        h.refusals().iter().all(|r| r.reason == Reason::NotAllowed),
        "{:?}",
        h.refusals()
    );
}
