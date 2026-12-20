//! A host no allow list names, offered to the host's hook before the proxy refuses it.
//!
//! In `proxied` mode a request refused only because no list names its host ([`Reason::NotAllowed`]) is put to
//! [`Config::on_unlisted_host_cancellable`] or [`Config::on_unlisted_host`] with the host's canonical
//! name ([`canonical_host`]): never a host the deny list names, an IP literal, a wildcard, `localhost`
//! or a name that isn't a DNS host name. The hook runs with no
//! lock held, so it may wait on a person while the proxy serves other requests. When the proxy stopped or ending a
//! session closed the connection while it waited, its answer counts as [`HostApproval::Deny`].
//!
//! [`HostApproval::AllowOnce`] allows the host for this request; [`HostApproval::AllowSession`] adds it to the
//! session's approved hosts, which [`super::Proxy::set_policy`] keeps and the deny list always beats. Either way the
//! request is decided again, so an address check still refuses a name that resolves to a loopback, private or
//! metadata address, and that refusal is the one reported.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, TcpStream};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::decide::{Decision, Reason, decide};
use crate::policy::Mode;

use super::http::Request;
use super::{Config, Snapshot, State, TIMEOUT, Tracked};

/// What the hook is asked: the canonical host, the port and `"https"` for a `CONNECT` or `"http"` for a plain
/// request. It holds no header, path or query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnlistedHostRequest {
    /// The host, canonical: lowercase, without a trailing dot.
    pub host: String,
    /// The port the request named.
    pub port: u16,
    /// `"https"` for a `CONNECT`, `"http"` for a plain request.
    pub protocol: String,
}

/// The hook's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostApproval {
    /// Refuse the request, as the policy does.
    Deny,
    /// Refuse this request and skip further asks for this host until the session's answers are cleared.
    DenySession,
    /// Allow the host for this request only.
    AllowOnce,
    /// Allow the host for this request and every later one, until the session's approved hosts are cleared.
    AllowSession,
}

/// What the proxy asks about a host no allow list names.
pub type UnlistedHostHook = Arc<dyn Fn(&UnlistedHostRequest) -> HostApproval + Send + Sync>;

/// An ask that can stop waiting when the proxy or the client closes the connection.
pub type CancellableUnlistedHostHook =
    Arc<dyn Fn(&UnlistedHostRequest, &CancelToken) -> HostApproval + Send + Sync>;

/// One cancellation signal shared by the proxy and the hook.
#[derive(Clone, Default, Debug)]
pub struct CancelToken(Arc<Mutex<Cancellation>>);

#[derive(Default)]
struct Cancellation {
    cancelled: bool,
    next: usize,
    callbacks: BTreeMap<usize, Box<dyn FnOnce() + Send>>,
}

impl fmt::Debug for Cancellation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cancellation")
            .field("cancelled", &self.cancelled)
            .finish_non_exhaustive()
    }
}

/// Dropping the guard unregisters its callback if cancellation hasn't claimed it yet.
#[must_use]
pub struct CancelGuard {
    token: CancelToken,
    id: usize,
}

impl Drop for CancelGuard {
    fn drop(&mut self) {
        let mut state = self.token.0.lock().unwrap_or_else(PoisonError::into_inner);
        let callback = state.callbacks.remove(&self.id);
        drop(state);
        drop(callback);
    }
}

impl CancelToken {
    /// A signal that has not fired.
    pub fn new() -> Self {
        Self::default()
    }

    /// Fire once, invoking the registered callbacks without holding the token lock.
    pub fn cancel(&self) {
        let callbacks = {
            let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if state.cancelled {
                return;
            }
            state.cancelled = true;
            std::mem::take(&mut state.callbacks)
        };
        for callback in callbacks.into_values() {
            callback();
        }
    }

    /// Whether cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .cancelled
    }

    /// Register a callback, running it immediately if cancellation already happened.
    pub fn on_cancel(&self, f: impl FnOnce() + Send + 'static) -> CancelGuard {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let id = state.next;
        if state.cancelled {
            drop(state);
            f();
        } else {
            state.next += 1;
            state.callbacks.insert(id, Box::new(f));
        }
        CancelGuard {
            token: self.clone(),
            id,
        }
    }
}

/// The request's socket and the signals that its proxy or session has ended.
pub(super) struct Peer<'a> {
    pub client: &'a TcpStream,
    pub rest: &'a [u8],
    pub stop: &'a Arc<AtomicBool>,
    pub tracked: &'a Arc<Tracked>,
}

const TICK: Duration = Duration::from_millis(20);

#[derive(Default)]
struct Done {
    finished: Mutex<bool>,
    wake: Condvar,
}

/// Join even if the hook unwinds. The clone shares its read timeout with the serving thread's socket.
struct Watch<'a> {
    client: &'a TcpStream,
    done: Arc<Done>,
    handle: Option<JoinHandle<()>>,
}

impl Drop for Watch<'_> {
    fn drop(&mut self) {
        *self
            .done
            .finished
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = true;
        self.done.wake.notify_one();
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let _ = self.client.set_read_timeout(Some(TIMEOUT));
    }
}

impl Peer<'_> {
    fn gone(&self) -> bool {
        self.stop.load(Ordering::SeqCst) || self.tracked.closed()
    }

    fn watch(&self, tunnel: bool, cancel: CancelToken) -> Watch<'_> {
        let done = Arc::new(Done::default());
        let handle = self.client.try_clone().ok().and_then(|stream| {
            let clean_connect = tunnel && self.rest.is_empty();
            let stop = Arc::clone(self.stop);
            let tracked = Arc::clone(self.tracked);
            let done = Arc::clone(&done);
            thread::Builder::new()
                .name("egress-ask-watch".into())
                .spawn(move || monitor(stream, clean_connect, &stop, &tracked, &done, &cancel))
                .ok()
        });
        Watch {
            client: self.client,
            done,
            handle,
        }
    }
}

fn monitor(
    stream: TcpStream,
    clean_connect: bool,
    stop: &AtomicBool,
    tracked: &Tracked,
    done: &Done,
    cancel: &CancelToken,
) {
    let mut peek = stream.set_read_timeout(Some(TICK)).is_ok();
    loop {
        if stop.load(Ordering::Acquire) || tracked.closed() {
            break;
        }
        if *done.finished.lock().unwrap_or_else(PoisonError::into_inner) {
            return;
        }
        if peek {
            match stream.peek(&mut [0u8; 1]) {
                Ok(0) if clean_connect => break,
                // Plain HTTP may half-close. Neither EOF nor buffered bytes will
                // go away on another peek: wait for errors without busy looping.
                Ok(_) => peek = false,
                Err(e) if transient(&e) => continue,
                Err(_) => break,
            }
        }
        match stream.take_error() {
            Ok(Some(e)) | Err(e) if !transient(&e) => break,
            _ => {}
        }
        let finished = done.finished.lock().unwrap_or_else(PoisonError::into_inner);
        let (finished, _) = done
            .wake
            .wait_timeout_while(finished, TICK, |v| !*v)
            .unwrap_or_else(PoisonError::into_inner);
        if *finished {
            return;
        }
    }
    cancel.cancel();
}

fn transient(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
    )
}

/// `raw` as a canonical DNS host name, trimmed, lowercase and without one trailing dot; none for anything else: an
/// empty or overlong name, a wildcard, an IP literal, `localhost` or a name below it, a name of one label, or a label
/// that is empty, longer than 63 bytes, starts or ends with `-` or holds anything but `a-z`, `0-9` and `-`, or a last
/// label that doesn't start with a letter, which no top-level domain does and every IPv4 spelling (`0x7f.0.0.1`,
/// `1.2.3.010`) does.
pub(crate) fn canonical_host(raw: &str) -> Option<String> {
    let lowered = raw.trim().to_ascii_lowercase();
    let host = lowered.strip_suffix('.').unwrap_or(&lowered);
    if host.is_empty()
        || host.len() > 253
        || host.contains(['*', '[', ']', ':'])
        || IpAddr::from_str(host).is_ok()
        || host == "localhost"
        || host.ends_with(".localhost")
    {
        return None;
    }
    let labels: Vec<&str> = host.split('.').collect();
    let label = |label: &&str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if labels.len() < 2
        || !labels.iter().all(label)
        || labels
            .last()
            .is_some_and(|tld| !tld.starts_with(|c: char| c.is_ascii_alphabetic()))
    {
        return None;
    }
    Some(host.to_owned())
}

/// The decision on `request` once the hook was asked about its host, when `decision` refused it only because no
/// list names it; otherwise `decision`. `snapshot` is what `decision` was made by. An approval that comes once the
/// proxy stopped, the connection closed or the approved hosts were cleared counts as a denial.
pub(super) fn reconsider(
    config: &Config,
    state: &RwLock<State>,
    peer: Peer<'_>,
    request: &Request,
    snapshot: &Snapshot,
    decision: Decision,
) -> Decision {
    let policy = &snapshot.policy;
    if decision != Decision::Refused(Reason::NotAllowed)
        || (config.on_unlisted_host.is_none() && config.on_unlisted_host_cancellable.is_none())
        || policy.mode != Mode::Proxied
        || policy.denies(&request.host)
    {
        return decision;
    }
    let Some(canonical) = canonical_host(&request.host) else {
        return decision;
    };
    {
        let state = state.read().unwrap_or_else(PoisonError::into_inner);
        if peer.gone()
            || state.approved_epoch != snapshot.epoch
            || state.policy.mode != Mode::Proxied
            || state.policy.denies(&canonical)
            || state.denied_hosts.contains(&canonical)
        {
            return decision;
        }
    }
    let asked = UnlistedHostRequest {
        host: canonical.clone(),
        port: request.port,
        protocol: if request.tunnel() { "https" } else { "http" }.to_owned(),
    };
    // No lock is held while the hook runs: it may wait on a person.
    let approval = if let Some(hook) = &config.on_unlisted_host_cancellable {
        let cancel = CancelToken::new();
        let watch = peer.watch(request.tunnel(), cancel.clone());
        let answer = hook(&asked, &cancel);
        drop(watch);
        if cancel.is_cancelled() {
            return decision;
        }
        answer
    } else if let Some(hook) = &config.on_unlisted_host {
        hook(&asked)
    } else {
        return decision;
    };
    if peer.gone() {
        return decision;
    }
    let effective = match approval {
        HostApproval::Deny => return decision,
        HostApproval::DenySession | HostApproval::AllowSession => {
            let mut state = state.write().unwrap_or_else(PoisonError::into_inner);
            if peer.gone() || state.approved_epoch != snapshot.epoch {
                return decision;
            }
            if approval == HostApproval::DenySession {
                state.approved_hosts.remove(&canonical);
                state.denied_hosts.insert(canonical);
                return decision;
            }
            if !state.policy.denies(&canonical) {
                state.denied_hosts.remove(&canonical);
                state.approved_hosts.insert(canonical);
            }
            state.effective_policy()
        }
        HostApproval::AllowOnce => {
            let state = state.read().unwrap_or_else(PoisonError::into_inner);
            if peer.gone() || state.approved_epoch != snapshot.epoch {
                return decision;
            }
            let mut effective = state.effective_policy();
            drop(state);
            if effective.mode == Mode::Proxied && !effective.denies(&canonical) {
                effective.allowed.push(canonical);
            }
            effective
        }
    };
    decide(
        &effective,
        &request.host,
        request.port,
        config.resolver.as_ref(),
    )
}

#[cfg(test)]
mod tests {
    use super::canonical_host;

    #[test]
    fn a_host_name_is_trimmed_lowercased_and_loses_one_trailing_dot() {
        assert_eq!(
            canonical_host(" Api.Example.COM. ").as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            canonical_host("a-b.example.io").as_deref(),
            Some("a-b.example.io")
        );
        assert_eq!(
            canonical_host("x1.example.co2").as_deref(),
            Some("x1.example.co2")
        );
        assert_eq!(
            canonical_host("example.xn--p1ai").as_deref(),
            Some("example.xn--p1ai")
        );
    }

    /// Attack: a name the hook could be tricked into approving more than it shows (a wildcard, an address, a local
    /// name, a name with a path or a space) is never offered.
    #[test]
    fn anything_but_a_dns_host_name_is_refused() {
        let long_label = format!("{}.example.com", "a".repeat(64));
        let long_name = format!("{}.com", ["abcdefghi"; 26].join("."));
        for raw in [
            "",
            " ",
            "example",
            "*.example.com",
            "*",
            "127.0.0.1",
            "10.0.0.7",
            "::1",
            "[::1]",
            "fd00:ec2::254",
            "localhost",
            "api.localhost",
            "example.com..",
            ".example.com",
            "a..example.com",
            "-a.example.com",
            "a-.example.com",
            "a_b.example.com",
            "a b.example.com",
            "a\tb.example.com",
            "example.com/x",
            "example.com\\x",
            "example.com:443",
            "exa\u{0}mple.com",
            "b\u{fc}cher.example",
            "1.2.3.400",
            "example.123",
            "1.2.3.0x4",
            "1.2.3.010",
            "0x7f.0.0.1",
            "example.9com",
            long_label.as_str(),
            long_name.as_str(),
        ] {
            assert_eq!(canonical_host(raw), None, "{raw:?}");
        }
    }
}
