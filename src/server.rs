//! The loopback proxy: one listener per session or attachment, answering `CONNECT host:port` and absolute-form `http://` requests.
//!
//! Each connection carries one request. A `CONNECT` that passes gets `200 Connection Established` and a byte
//! tunnel to the checked address; an `http://` request that passes is sent on in origin form, with the target's
//! `Host`, without proxy credentials or hop-by-hop headers, and with `Connection: close`. Anything else is answered
//! with a status and closed: 403 for a policy refusal, 502 for a destination the proxy won't reach, 400 for a request
//! it can't read.
//!
//! A `CONNECT` to a host a header binding names exactly is the one tunnel the proxy reads. It verifies the host's
//! certificate first, and answers 502 without a tunnel when that fails. Then it accepts the client's TLS with a leaf
//! from its own CA ([`crate::tls`]) and reads one request: one whose `Host` doesn't name the tunnel's host and port
//! is answered 421 and goes nowhere; otherwise it goes on as an `http://` request does, with each bound header whose
//! methods and path prefixes cover the request in place of any copy the client sent of any bound header. Every other
//! tunnel is spliced unread, so the client sees the host's own certificate, once its first bytes show they aren't a
//! TLS ClientHello naming another host than the tunnel's (SNI inspection): one that does is closed before it goes upstream.
//! A plain `http://` request never gets a bound header.
//!
//! `TRACE` and `TRACK`, which a server answers by echoing the request, are answered 405 inside a terminated tunnel
//! and, while any credential is bound, on a plain request. A terminated tunnel's reply comes back with each bound
//! value redacted and close-delimited, since a redacted value changes its length; one compressed for a request that
//! carried a bound credential is answered 502, since the redactor can't read it.
//!
//! Stopping the proxy closes every connection it serves, tunnels included, and ending a session closes each
//! connection it served, spliced tunnels included, and each tunnel the proxy terminated whose host no binding names
//! any more.
//!
//! A request's path, terminated or plain, must be canonical ([`canonicalize_request_path`]): a dot segment, an empty
//! segment, a dot segment with a `;` parameter (`..;`, `.;`), a backslash or a percent-encoded dot, slash,
//! backslash, NUL or percent (`%25`) is answered 400, so no path a binding's prefix doesn't cover can pass for one it
//! does.
//!
//! Before a byte of a terminated or plain request goes upstream, its target, its headers and its body (up to
//! [`MAX_DLP_BODY`] held whole, the rest checked as it streams) are searched for every active bound credential in
//! each encoding the redactor knows; a request carrying one is refused 403 with [`Reason::CredentialLeak`].
//!
//! A request, tunnel or plain, to a host a withheld binding names ([`crate::credentials::Withheld`]) is answered 502
//! with the binding's note and goes nowhere.
//!
//! A request refused only because no list names its host may be put to [`Config::on_unlisted_host`] first;
//! a host it approves for the session stays approved across policy updates until the deny list names
//! it, [`Proxy::clear_session_approved_hosts`] runs or a session ends.

use std::collections::{BTreeSet, HashMap};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustls::pki_types::CertificateDer;

use crate::SecretRedactor;
use crate::credentials::{BindingRefusal, HeaderBinding, Sessions, Withheld};
use crate::decide::{Decision, Reason, Resolver, decide};
use crate::policy::{Mode, Policy};
use crate::tls::{self, Authority};

mod goproxy;
mod http;
mod sni;
#[cfg(test)]
mod tests;
mod unlisted;

pub use self::http::canonicalize_request_path;
pub(crate) use self::http::dot_segment;
use self::http::{
    Bad, Credentials, Request, TRACE, body_start, carries_secret, content_length, forwarded, parse,
    send_checked, terminate, unfiltered,
};
use self::unlisted::canonical_host;
pub use self::unlisted::{
    CancelGuard, CancelToken, CancellableUnlistedHostHook, HostApproval, UnlistedHostHook,
    UnlistedHostRequest,
};

/// The longest request head the proxy reads.
pub const MAX_HEAD: usize = 16 * 1024;

/// The longest request body the proxy holds back whole, to search it for a bound credential before any byte of the
/// request goes upstream; a longer body is searched as it streams, with a holdback as long as the longest pattern.
pub const MAX_DLP_BODY: usize = 1024 * 1024;

/// What a request carrying an active bound credential is answered with.
const LEAK: &str = "egress refused: outbound request contains a bound credential";

/// How long the proxy waits for a request head, and for a connection to its destination.
pub const TIMEOUT: Duration = Duration::from_secs(10);

/// The headers a proxy never forwards (RFC 9110 section 7.6.1), with the proxy's own credentials.
const HOP_BY_HOP: [&str; 9] = [
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
    "host",
];

/// framing headers a `Connection` list must never remove: the proxy still sends the body they frame.
const FRAMING: [&str; 2] = ["content-length", "transfer-encoding"];

/// Opens the connection to a checked address.
pub trait Dialer: Send + Sync {
    /// A connection to `address`.
    fn dial(&self, address: SocketAddr) -> io::Result<TcpStream>;
}

/// The system resolver.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn lookup(&self, host: &str, port: u16) -> Vec<IpAddr> {
        (host, port)
            .to_socket_addrs()
            .map(|found| found.map(|address| address.ip()).collect())
            .unwrap_or_default()
    }
}

/// Connects over TCP, waiting at most [`TIMEOUT`].
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemDialer;

impl Dialer for SystemDialer {
    fn dial(&self, address: SocketAddr) -> io::Result<TcpStream> {
        TcpStream::connect_timeout(&address, TIMEOUT)
    }
}

/// A refused request, as the proxy reports it: the host, the port and why. It holds no header, path or query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refused {
    /// The host the request named.
    pub host: String,
    /// The port it named.
    pub port: u16,
    /// Why the proxy refused it.
    pub reason: Reason,
}

/// What a proxy is started with.
#[derive(Clone)]
pub struct Config {
    /// The policy it starts with, until [`Proxy::set_policy`] replaces it.
    pub policy: Policy,
    /// Where to listen: a loopback address. Port 0 picks a free port.
    pub listen: SocketAddr,
    /// The resolver, called once per request.
    pub resolver: Arc<dyn Resolver>,
    /// The dialer, called only with checked addresses.
    pub dialer: Arc<dyn Dialer>,
    /// Told of each refusal, so the host can raise its ask for the host or note the refusal.
    pub on_refusal: Option<OnRefusal>,
    /// The roots a bound host's certificate is verified against, which the CA bundle carries after the proxy's CA;
    /// none: the OS trust store's.
    pub roots: Option<Vec<CertificateDer<'static>>>,
    /// Asked about a host no allow list names before the proxy refuses it, in `proxied` mode only; none: refused.
    pub on_unlisted_host: Option<UnlistedHostHook>,
    /// Like [`Self::on_unlisted_host`], but notified of cancellation. Takes precedence when both are set.
    pub on_unlisted_host_cancellable: Option<CancellableUnlistedHostHook>,
}

/// What the proxy calls with each refusal it answers.
pub type OnRefusal = Arc<dyn Fn(&Refused) + Send + Sync>;

impl Config {
    /// A proxy on a free loopback port, with the system resolver and dialer and the OS trust store.
    pub fn new(policy: Policy) -> Config {
        Config {
            policy,
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            resolver: Arc::new(SystemResolver),
            dialer: Arc::new(SystemDialer),
            on_refusal: None,
            roots: None,
            on_unlisted_host: None,
            on_unlisted_host_cancellable: None,
        }
    }
}

/// A running proxy. Dropping it stops the listener and closes every connection it serves, open tunnels included.
pub struct Proxy {
    address: SocketAddr,
    state: Arc<RwLock<State>>,
    authority: Arc<Authority>,
    stop: Arc<AtomicBool>,
    open: Arc<Open>,
    accept: Option<JoinHandle<()>>,
}

/// The sockets of the connections a proxy serves, so stopping it closes each at once rather than leaving a tunnel
/// to run until one side closes it.
#[derive(Default)]
struct Open(Mutex<Connections>);

#[derive(Default)]
struct Connections {
    /// Set once the proxy stops: a connection or socket tracked after that is closed at once.
    closed: bool,
    next: u64,
    each: HashMap<u64, Connection>,
}

/// One served connection's sockets, the session it serves once its request is decided, and the host whose bindings
/// it carries when the proxy terminated it.
struct Connection {
    sockets: Vec<TcpStream>,
    /// Set once its request is decided: the one session the proxy knew then, none when it knew another number.
    owner: Option<Option<String>>,
    bound: Option<String>,
    /// Set once ending a session closed it: a socket tracked with it after that is closed at once.
    closed: bool,
}

impl Open {
    fn lock(&self) -> MutexGuard<'_, Connections> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `client`'s connection, tracked until the [`Tracked`] drops; none once the proxy stopped.
    fn track(open: &Arc<Open>, client: &TcpStream) -> Option<Tracked> {
        let socket = client.try_clone().ok()?;
        let mut connections = open.lock();
        if connections.closed {
            return None;
        }
        let id = connections.next;
        connections.next += 1;
        connections.each.insert(
            id,
            Connection {
                sockets: vec![socket],
                owner: None,
                bound: None,
                closed: false,
            },
        );
        Some(Tracked {
            open: Arc::clone(open),
            id,
        })
    }

    /// Shuts down both ways each socket of every connection `pick` names, which ends its threads' reads and writes,
    /// and closes each socket tracked with it from now on.
    fn close(connections: &mut Connections, mut pick: impl FnMut(&Connection) -> bool) {
        for connection in connections
            .each
            .values_mut()
            .filter(|connection| pick(connection))
        {
            connection.closed = true;
            for socket in &connection.sockets {
                let _ = socket.shutdown(Shutdown::Both);
            }
        }
    }

    /// Closes every connection, and each one tracked from now on.
    fn stop(&self) {
        let mut connections = self.lock();
        connections.closed = true;
        Open::close(&mut connections, |_| true);
    }
}

/// A connection [`Open`] tracks; dropped when its thread ends, it is forgotten.
pub(super) struct Tracked {
    open: Arc<Open>,
    id: u64,
}

impl Tracked {
    /// Tracks `socket` with the connection, and whether it is still open: when the proxy stopped or ending a session
    /// closed the connection, `socket` is closed at once.
    pub(super) fn add(&self, socket: &TcpStream) -> io::Result<bool> {
        let socket = socket.try_clone()?;
        let mut connections = self.open.lock();
        let stopped = connections.closed;
        match connections.each.get_mut(&self.id) {
            Some(connection) if !stopped && !connection.closed => {
                connection.sockets.push(socket);
                Ok(true)
            }
            _ => {
                let _ = socket.shutdown(Shutdown::Both);
                Ok(false)
            }
        }
    }

    /// Records the session the connection serves, `owner`, and the host whose bindings it carries, if any. Called
    /// under the state's lock with the snapshot its request is decided by, so [`Proxy::end_session`] either ran
    /// before, and nothing of the ended session is bound, or sees the connection and closes it.
    fn own(&self, owner: Option<String>, bound: Option<&str>) {
        if let Some(connection) = self.open.lock().each.get_mut(&self.id) {
            connection.owner = Some(owner);
            connection.bound = bound.map(str::to_owned);
        }
    }

    /// Whether the proxy stopped, or ending a session closed the connection.
    pub(super) fn closed(&self) -> bool {
        let connections = self.open.lock();
        connections.closed
            || connections
                .each
                .get(&self.id)
                .is_none_or(|connection| connection.closed)
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.open.lock().each.remove(&self.id);
    }
}

/// What decides a request: the policy, and the bindings it admits.
struct State {
    policy: Policy,
    sessions: Sessions,
    /// Each session that set its bindings and hasn't ended, as [`Sessions`] knows them: whose connections ending
    /// one closes.
    known: BTreeSet<String>,
    /// The hosts [`Config::on_unlisted_host`] or [`Proxy::allow_session_host`] approved for the session, each canonical.
    approved_hosts: BTreeSet<String>,
    /// Canonical hosts the hook declined for the session; don't ask about them again.
    denied_hosts: BTreeSet<String>,
    /// Bumped each time the approved hosts are cleared, so an approval asked for before then adds nothing after.
    approved_epoch: u64,
}

impl State {
    fn clear_host_answers(&mut self) {
        self.approved_hosts.clear();
        self.denied_hosts.clear();
        self.approved_epoch = self.approved_epoch.wrapping_add(1);
    }

    /// The policy with each approved host the deny list doesn't name added to the allowed domains, in `proxied` mode.
    fn effective_policy(&self) -> Policy {
        let mut policy = self.policy.clone();
        if policy.mode == Mode::Proxied {
            for host in &self.approved_hosts {
                if !self.policy.denies(host) && !policy.allowed.contains(host) {
                    policy.allowed.push(host.clone());
                }
            }
        }
        policy
    }

    /// The one session known, none while the proxy knows no session or more than one.
    fn only(&self) -> Option<String> {
        let mut known = self.known.iter();
        match (known.next(), known.next()) {
            (Some(only), None) => Some(only.clone()),
            _ => None,
        }
    }
}

impl Proxy {
    /// Starts the proxy and mints its CA. It refuses to listen anywhere but on a loopback address.
    pub fn start(config: Config) -> io::Result<Proxy> {
        if !config.listen.ip().is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the egress proxy listens on a loopback address only",
            ));
        }
        let roots = config.roots.clone().unwrap_or_else(tls::native_roots);
        let authority = Arc::new(Authority::mint(&roots)?);
        let listener = TcpListener::bind(config.listen)?;
        let address = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let open = Arc::new(Open::default());
        let state = Arc::new(RwLock::new(State {
            policy: config.policy.clone(),
            sessions: Sessions::default(),
            known: BTreeSet::new(),
            approved_hosts: BTreeSet::new(),
            denied_hosts: BTreeSet::new(),
            approved_epoch: 0,
        }));
        let config = Arc::new(config);
        let accept = thread::Builder::new().name("egress-proxy".into()).spawn({
            let stop = Arc::clone(&stop);
            let state = Arc::clone(&state);
            let authority = Arc::clone(&authority);
            let open = Arc::clone(&open);
            move || {
                for stream in listener.incoming() {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(stream) = stream else { continue };
                    let Some(tracked) = Open::track(&open, &stream) else {
                        continue;
                    };
                    let config = Arc::clone(&config);
                    let state = Arc::clone(&state);
                    let authority = Arc::clone(&authority);
                    let stop = Arc::clone(&stop);
                    let _ = thread::Builder::new()
                        .name("egress-proxy-conn".into())
                        .spawn(move || {
                            let _ = serve(
                                &config,
                                &state,
                                &authority,
                                &stop,
                                &Arc::new(tracked),
                                stream,
                            );
                        });
                }
            }
        })?;
        Ok(Proxy {
            address,
            state,
            authority,
            stop,
            open,
            accept: Some(accept),
        })
    }

    /// Replaces the policy, and drops each header binding it no longer admits. Each request the proxy reads from
    /// now on is decided by `policy`; a tunnel already open runs on, since it was decided when it opened. The hosts
    /// approved for the session are kept, and `policy`'s deny list beats each.
    pub fn set_policy(&self, policy: Policy) {
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        state.sessions.restrict(&policy);
        state.policy = policy;
    }

    /// Replaces `session`'s header bindings with those the policy admits ([`crate::credentials::admit`]), and
    /// returns why each other one was refused. Each session the proxy serves calls this when it starts, with no
    /// bindings when it has none, and [`Proxy::end_session`] when it ends: while more than one session is known no
    /// binding applies, and the refusals include [`BindingRefusal::Shared`].
    pub fn set_bindings(&self, session: &str, bindings: Vec<HeaderBinding>) -> Vec<BindingRefusal> {
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let State {
            policy,
            sessions,
            known,
            ..
        } = &mut *state;
        known.insert(session.to_owned());
        sessions.set(policy, session, bindings)
    }

    /// Approves `host` for the session, as [`HostApproval::AllowSession`] does; a name that isn't a canonical DNS host
    /// name (a wildcard, an IP literal, `localhost`) is ignored.
    pub fn allow_session_host(&self, host: &str) {
        if let Some(host) = canonical_host(host) {
            let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
            state.denied_hosts.remove(&host);
            state.approved_hosts.insert(host);
        }
    }

    /// Forgets every host approved or declined for the session.
    pub fn clear_session_approved_hosts(&self) {
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        state.clear_host_answers();
    }

    /// [`Proxy::set_bindings`], with `withheld` as `session`'s bindings that have no value: each the policy admits
    /// refuses every request to its hosts with its note until a later call drops it, and each other one is named
    /// as refused.
    pub fn set_session(
        &self,
        session: &str,
        bindings: Vec<HeaderBinding>,
        withheld: Vec<Withheld>,
    ) -> Vec<BindingRefusal> {
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        let State {
            policy,
            sessions,
            known,
            ..
        } = &mut *state;
        known.insert(session.to_owned());
        sessions.set_with(policy, session, bindings, withheld)
    }

    /// Forgets `session` and its header bindings, and closes each connection it served, spliced tunnels included,
    /// with every one once no session is left, and each tunnel the proxy terminated whose host no binding names now,
    /// so nothing goes on for a session that ended or under its credential. A connection served while more than one
    /// session was known belongs to none of them, and runs on until the last ends. The hosts approved for the
    /// session are forgotten.
    pub fn end_session(&self, session: &str) {
        let mut state = self.state.write().unwrap_or_else(PoisonError::into_inner);
        state.clear_host_answers();
        let State {
            sessions, known, ..
        } = &mut *state;
        sessions.end(session);
        known.remove(session);
        let none_left = known.is_empty();
        let sessions = &*sessions;
        Open::close(&mut self.open.lock(), |connection| {
            let owned = connection
                .owner
                .as_ref()
                .is_some_and(|owner| none_left || owner.as_deref() == Some(session));
            owned
                || connection
                    .bound
                    .as_deref()
                    .is_some_and(|host| sessions.bound(host).is_empty())
        });
    }

    /// Builds a [`SecretRedactor`] populated with all active session header-binding secrets,
    /// suitable for redacting diagnostic output or logs.
    pub fn redactor(&self) -> SecretRedactor {
        let state = self.state.read().unwrap_or_else(PoisonError::into_inner);
        SecretRedactor::from_secrets(state.sessions.active_secrets())
    }

    /// The CA bundle a command trusts the proxy's leaves through, as PEM: the proxy's CA, then the roots it trusts
    /// upstream. The host writes it to the file a command's `SSL_CERT_FILE` and the other CA variables name.
    pub fn ca_bundle(&self) -> &str {
        self.authority.bundle()
    }

    /// The address the proxy listens on: what a command's `HTTP_PROXY` and `HTTPS_PROXY` name.
    pub fn address(&self) -> SocketAddr {
        self.address
    }

    /// Stops the listener and waits for it, and closes every connection the proxy serves.
    pub fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.open.stop();
        if let Some(accept) = self.accept.take() {
            let _ = TcpStream::connect_timeout(&self.address, TIMEOUT);
            let _ = accept.join();
        }
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.halt();
    }
}

/// Reads the request head: the bytes through the blank line, and whatever followed them.
fn read_head(client: &mut impl Read) -> Result<(Vec<u8>, Vec<u8>), Option<Bad>> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = buffer.split_off(end + 4);
            return Ok((buffer, rest));
        }
        if buffer.len() > MAX_HEAD {
            return Err(Some((431, "the request head is too large")));
        }
        match client.read(&mut chunk) {
            Ok(0) | Err(_) => return Err(None),
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
        }
    }
}

pub(super) fn respond(client: &mut impl Write, status: u16, text: &str) -> io::Result<()> {
    let phrase = match status {
        400 => "Bad Request",
        403 => "Forbidden",
        405 => "Method Not Allowed",
        411 => "Length Required",
        421 => "Misdirected Request",
        431 => "Request Header Fields Too Large",
        _ => "Bad Gateway",
    };
    let body = format!("{text}\n");
    let reply = format!(
        "HTTP/1.1 {status} {phrase}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    client.write_all(reply.as_bytes())?;
    client.flush()
}

fn refuse(
    config: &Config,
    client: &mut TcpStream,
    request: &Request,
    reason: Reason,
) -> io::Result<()> {
    report(config, request, reason);
    respond(
        client,
        reason.status(),
        &format!("egress refused: {}", reason.name()),
    )
}

/// Tells `config`'s listener of a refusal of `request`: its host, port and reason, nothing of what it carried.
fn report(config: &Config, request: &Request, reason: Reason) {
    if let Some(on_refusal) = &config.on_refusal {
        on_refusal(&Refused {
            host: request.host.clone(),
            port: request.port,
            reason,
        });
    }
}

/// Refuses `request`, which carries an active bound credential: reported, answered 403, and never sent.
fn leak(config: &Config, client: &mut impl Write, request: &Request) -> io::Result<()> {
    report(config, request, Reason::CredentialLeak);
    respond(client, Reason::CredentialLeak.status(), LEAK)
}

/// What a request is decided by, read under the state's lock: the policy with the session's approved hosts, the
/// approvals' epoch, the bindings for its host (only a tunnel gets a bound header, so a secret never goes out in
/// clear text), the note of a withheld one, and every active credential, of any session, to search what it sends for.
pub(super) struct Snapshot {
    pub(super) policy: Policy,
    epoch: u64,
    bound: Vec<HeaderBinding>,
    withheld: Option<String>,
    pub(super) secrets: Vec<String>,
}

impl Snapshot {
    fn take(state: &RwLock<State>, tracked: &Tracked, request: &Request) -> Snapshot {
        let state = state.read().unwrap_or_else(PoisonError::into_inner);
        let bound = if request.tunnel() {
            state.sessions.bound(&request.host)
        } else {
            Vec::new()
        };
        // Recorded under this lock, so an `end_session` that misses the snapshot closes the connection.
        tracked.own(
            state.only(),
            (!bound.is_empty()).then_some(request.host.as_str()),
        );
        Snapshot {
            policy: state.effective_policy(),
            epoch: state.approved_epoch,
            bound,
            withheld: state.sessions.withheld(&request.host).map(str::to_owned),
            secrets: state.sessions.active_secrets(),
        }
    }
}

/// The answer to `request` before it is decided, if `snapshot` refuses it: a plain TRACE while a credential is bound,
/// which a server answers with the request it got, or a host whose binding has no value, so no request goes out
/// without the header it should carry.
fn screen(
    client: &mut TcpStream,
    request: &Request,
    snapshot: &Snapshot,
) -> Option<io::Result<()>> {
    if !request.tunnel() && !snapshot.secrets.is_empty() && request.traces() {
        return Some(respond(client, 405, TRACE));
    }
    let note = snapshot.withheld.as_ref()?;
    Some(respond(
        client,
        502,
        &format!("egress refused: the credential bound to this host is unavailable: {note}"),
    ))
}

fn serve(
    config: &Config,
    state: &RwLock<State>,
    authority: &Authority,
    stop: &Arc<AtomicBool>,
    tracked: &Arc<Tracked>,
    mut client: TcpStream,
) -> io::Result<()> {
    client.set_read_timeout(Some(TIMEOUT))?;
    let (head, rest) = match read_head(&mut client) {
        Ok(head) => head,
        Err(Some((status, text))) => return respond(&mut client, status, text),
        Err(None) => return Ok(()),
    };
    let request = match parse(&head) {
        Ok(request) => request,
        Err((status, text)) => return respond(&mut client, status, text),
    };
    if !request.tunnel()
        && !goproxy::matches(&request)
        && request.header("transfer-encoding").next().is_some()
    {
        return respond(
            &mut client,
            411,
            "the proxy forwards a request body only with a Content-Length",
        );
    }
    let length = match content_length(&request) {
        Ok(length) => length,
        Err((status, text)) => return respond(&mut client, status, text),
    };
    // The policy and bindings as they stand once the request is read: a `set_policy` before this point decides it.
    let snapshot = Snapshot::take(state, tracked, &request);
    if let Some(answered) = screen(&mut client, &request, &snapshot) {
        return answered;
    }
    if goproxy::matches(&request) {
        return goproxy::serve(
            config,
            authority,
            tracked,
            &mut client,
            &head,
            &request,
            length,
            &rest,
            &snapshot,
        );
    }
    let decision = decide(
        &snapshot.policy,
        &request.host,
        request.port,
        config.resolver.as_ref(),
    );
    let asked = decision == Decision::Refused(Reason::NotAllowed);
    // Asked with no lock held; a host it approves is decided again, address checks included.
    let peer = unlisted::Peer {
        client: &client,
        rest: &rest,
        stop,
        tracked,
    };
    let decision = unlisted::reconsider(config, state, peer, &request, &snapshot, decision);
    // The bindings may have changed while the hook waited: an approved request goes by them as they stand now.
    let snapshot = if asked && matches!(decision, Decision::Connect { .. }) {
        let fresh = Snapshot::take(state, tracked, &request);
        if let Some(answered) = screen(&mut client, &request, &fresh) {
            return answered;
        }
        fresh
    } else {
        snapshot
    };
    let Snapshot { bound, secrets, .. } = snapshot;
    let dlp = SecretRedactor::from_secrets(secrets.iter());
    drop(secrets);
    let addresses = match decision {
        Decision::Refused(reason) => return refuse(config, &mut client, &request, reason),
        Decision::Connect { addresses, .. } => addresses,
        Decision::Unfiltered => match unfiltered(config, &request) {
            Ok(addresses) => addresses,
            Err(reason) => return refuse(config, &mut client, &request, reason),
        },
    };
    // A plain request is searched, target, headers and the start of its body, before the destination is dialed.
    let start = if request.tunnel() {
        Vec::new()
    } else {
        if carries_secret(&dlp, &request) {
            return leak(config, &mut client, &request);
        }
        let start = body_start(&rest, &mut client, length, &dlp)?;
        if dlp.contains_secret(&start) {
            return leak(config, &mut client, &request);
        }
        start
    };
    // A session that ended while the request was decided closed the connection: nothing is dialed for it.
    if tracked.closed() {
        return Ok(());
    }
    let Some(mut upstream) = addresses.iter().find_map(|address| {
        config
            .dialer
            .dial(SocketAddr::new(*address, request.port))
            .ok()
    }) else {
        return respond(
            &mut client,
            502,
            "egress failed: the destination didn't answer",
        );
    };
    // Once `upstream` is tracked, an `end_session` closes it too, so no bound credential goes out after it.
    if !tracked.add(&upstream)? {
        return Ok(());
    }
    if request.tunnel() && !bound.is_empty() {
        let credentials = Credentials {
            bound: &bound,
            dlp: &dlp,
        };
        return terminate(
            config,
            authority,
            client,
            upstream,
            rest,
            &request,
            &credentials,
        );
    }
    if request.tunnel() {
        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
        return splice(client, upstream, rest, &request.host);
    }
    let remaining = (length - start.len()) as u64;
    let head = forwarded(&request, &[], &[]);
    if !send_checked(&mut upstream, &head, start, &mut client, remaining, &dlp)? {
        let _ = upstream.shutdown(Shutdown::Both);
        return leak(config, &mut client, &request);
    }
    upstream.flush()?;
    client.set_read_timeout(None)?;
    let copied = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Both);
    copied.map(|_| ())
}

/// Copies bytes both ways until the destination closes, then closes the client. The destination's bytes flow at
/// once; the client's, `rest` first, go once their start shows they aren't TLS for another host than `host`
/// ([`sni::first_bytes`]); when they are, both sides are closed and none of them goes upstream.
fn splice(client: TcpStream, upstream: TcpStream, rest: Vec<u8>, host: &str) -> io::Result<()> {
    let (mut from_client, mut to_upstream) = (client.try_clone()?, upstream.try_clone()?);
    let host = host.to_owned();
    let up = thread::spawn(
        move || match sni::first_bytes(&mut from_client, rest, &host) {
            Ok(first) => {
                if to_upstream.write_all(&first).is_ok() {
                    let _ = io::copy(&mut from_client, &mut to_upstream);
                }
                let _ = to_upstream.shutdown(Shutdown::Write);
            }
            Err(_) => {
                let _ = from_client.shutdown(Shutdown::Both);
                let _ = to_upstream.shutdown(Shutdown::Both);
            }
        },
    );
    let (mut from_upstream, mut to_client) = (upstream, client);
    let _ = io::copy(&mut from_upstream, &mut to_client);
    let _ = to_client.shutdown(Shutdown::Both);
    let _ = from_upstream.shutdown(Shutdown::Both);
    let _ = up.join();
    Ok(())
}
