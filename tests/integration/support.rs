//! Shared doubles: the scripted resolver, a routing dialer, local listeners and a client.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use serde::Deserialize;
use serde_json::Value;
use toshi_egress_proxy::{
    Config, Dialer, Mode, Policy, Proxy, Refused, Resolver, registries_from_allowlist,
};

pub const ALLOWLIST: &str = include_str!("../data/egress-allowlist.json");

#[derive(Default, Deserialize)]
struct FixturePolicy {
    #[serde(default)]
    network_mode: String,
    #[serde(default)]
    allowed_domains: Vec<String>,
    #[serde(default)]
    denied_domains: Vec<String>,
}

/// The cases of one fixture file.
pub fn cases(text: &str) -> Vec<Value> {
    let file: Value = serde_json::from_str(text).expect("a fixture file");
    file["cases"].as_array().expect("a case list").clone()
}

/// The proxy's policy for a case, with the bundled registries.
pub fn policy(case: &Value) -> Policy {
    let parsed: FixturePolicy =
        serde_json::from_value(case["policy"].clone()).expect("a fixture policy");
    Policy::new(
        Mode::parse(&parsed.network_mode),
        parsed.allowed_domains,
        parsed.denied_domains,
    )
    .with_registries(registries_from_allowlist(ALLOWLIST).expect("the allowlist"))
}

/// A policy allowing `allowed`, in `proxied`.
pub fn proxied(allowed: &[&str]) -> Policy {
    policy(&serde_json::json!({"policy": {"network_mode": "proxied", "allowed_domains": allowed}}))
}

pub fn ip(text: &str) -> IpAddr {
    text.parse()
        .unwrap_or_else(|_| panic!("{text} is an address"))
}

/// The stub resolver: one answer list per lookup, the last repeating.
pub struct Scripted {
    answers: Vec<Vec<IpAddr>>,
    lookups: AtomicU32,
}

impl Scripted {
    pub fn new(answers: Vec<Vec<IpAddr>>) -> Scripted {
        Scripted {
            answers,
            lookups: AtomicU32::new(0),
        }
    }

    pub fn lookups(&self) -> u32 {
        self.lookups.load(Ordering::SeqCst)
    }
}

impl Resolver for Scripted {
    fn lookup(&self, _: &str, _: u16) -> Vec<IpAddr> {
        let at = self.lookups.fetch_add(1, Ordering::SeqCst) as usize;
        match self.answers.len() {
            0 => Vec::new(),
            n => self.answers[at.min(n - 1)].clone(),
        }
    }
}

/// A dialer that routes an address to a local listener and records every address it was asked for.
#[derive(Default)]
pub struct Routed {
    routes: HashMap<IpAddr, SocketAddr>,
    dialed: Mutex<Vec<SocketAddr>>,
}

impl Routed {
    pub fn new(routes: &[(IpAddr, SocketAddr)]) -> Routed {
        Routed {
            routes: routes.iter().copied().collect(),
            dialed: Mutex::default(),
        }
    }

    pub fn dialed(&self) -> Vec<SocketAddr> {
        self.dialed.lock().expect("the dial record").clone()
    }
}

impl Dialer for Routed {
    fn dial(&self, address: SocketAddr) -> io::Result<TcpStream> {
        self.dialed.lock().expect("the dial record").push(address);
        match self.routes.get(&address.ip()) {
            Some(route) => TcpStream::connect(route),
            None => Err(io::Error::from(io::ErrorKind::ConnectionRefused)),
        }
    }
}

/// A running proxy with its doubles.
pub struct Running {
    pub proxy: Proxy,
    pub resolver: Arc<Scripted>,
    pub dialer: Arc<Routed>,
    pub refusals: Arc<Mutex<Vec<Refused>>>,
}

impl Running {
    pub fn refusals(&self) -> Vec<Refused> {
        self.refusals.lock().expect("the refusals").clone()
    }

    /// Sends `request` and reads the reply until the proxy closes.
    pub fn exchange(&self, request: &[u8]) -> String {
        let mut client = self.connect();
        client.write_all(request).expect("the request is sent");
        let mut reply = Vec::new();
        let _ = client.read_to_end(&mut reply);
        String::from_utf8_lossy(&reply).into_owned()
    }

    pub fn connect(&self) -> TcpStream {
        let client = TcpStream::connect(self.proxy.address()).expect("the proxy accepts");
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("a timeout");
        client
    }
}

pub fn start(
    policy: Policy,
    answers: Vec<Vec<IpAddr>>,
    routes: &[(IpAddr, SocketAddr)],
) -> Running {
    start_trusting(policy, answers, routes, None)
}

/// [`start`], with `roots` as the proxy's upstream trust store in place of the OS's.
pub fn start_trusting(
    policy: Policy,
    answers: Vec<Vec<IpAddr>>,
    routes: &[(IpAddr, SocketAddr)],
    roots: Option<Vec<CertificateDer<'static>>>,
) -> Running {
    let resolver = Arc::new(Scripted::new(answers));
    let dialer = Arc::new(Routed::new(routes));
    let refusals: Arc<Mutex<Vec<Refused>>> = Arc::default();
    let mut config = Config::new(policy);
    config.resolver = resolver.clone();
    config.dialer = dialer.clone();
    config.roots = roots;
    config.on_refusal = Some(Arc::new({
        let refusals = Arc::clone(&refusals);
        move |refused: &Refused| refusals.lock().expect("the refusals").push(refused.clone())
    }));
    let proxy = Proxy::start(config).expect("the proxy starts");
    Running {
        proxy,
        resolver,
        dialer,
        refusals,
    }
}

/// The status code of an HTTP reply.
pub fn status(reply: &str) -> u16 {
    reply
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

/// A local listener that counts its connections and hands each to `handle`.
pub fn listener(
    handle: impl Fn(TcpStream) + Send + Sync + 'static,
) -> (SocketAddr, Arc<AtomicU32>) {
    let listener =
        TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0)).expect("a port");
    let address = listener.local_addr().expect("its address");
    let count = Arc::new(AtomicU32::new(0));
    let handle = Arc::new(handle);
    thread::spawn({
        let count = Arc::clone(&count);
        move || {
            for stream in listener.incoming().flatten() {
                count.fetch_add(1, Ordering::SeqCst);
                let handle = Arc::clone(&handle);
                thread::spawn(move || handle(stream));
            }
        }
    });
    (address, count)
}

/// A server that echoes what it reads.
pub fn echo() -> SocketAddr {
    listener(|mut stream| {
        let mut reader = stream.try_clone().expect("a clone");
        let _ = io::copy(&mut reader, &mut stream);
    })
    .0
}

/// A server that reads one request head and its `Content-Length` body, records them, and answers `200 ok`.
pub fn origin() -> (SocketAddr, Arc<AtomicU32>, Arc<Mutex<Vec<String>>>) {
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let (address, count) = listener({
        let seen = Arc::clone(&seen);
        move |mut stream| {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 1024];
            let body_start = loop {
                if let Some(end) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                    break end + 4;
                }
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                }
            };
            let head = String::from_utf8_lossy(&buffer[..body_start]).to_lowercase();
            let length = head
                .lines()
                .find_map(|line| line.strip_prefix("content-length:"))
                .and_then(|value| value.trim().parse::<usize>().ok())
                .unwrap_or(0);
            while buffer.len() < body_start + length {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                }
            }
            seen.lock()
                .expect("the record")
                .push(String::from_utf8_lossy(&buffer).into_owned());
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    (address, count, seen)
}
