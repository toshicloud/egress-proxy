//! The hook on a host no allow list names: what it is asked, what each answer lets through, what it never
//! overrides, and that it runs with no lock held.

use std::io::{Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use toshi_egress_proxy::credentials::Withheld;
use toshi_egress_proxy::{
    Config, HostApproval, Mode, Policy, Proxy, Reason, Refused, UnlistedHostRequest,
};

use crate::support::{Routed, Scripted, ip, origin, proxied, status};

const HOST: &str = "unlisted.example";
const LISTED: &str = "listed.example";
const PUBLIC: &str = "93.184.216.34";
const WAIT: Duration = Duration::from_secs(5);

/// A proxy whose hook records each ask and answers with `answer`, with its refusals on a channel.
struct Hooked {
    proxy: Proxy,
    dialer: Arc<Routed>,
    asked: Arc<Mutex<Vec<UnlistedHostRequest>>>,
    refused: Receiver<Refused>,
}

impl Hooked {
    fn start(
        policy: Policy,
        answers: Vec<Vec<IpAddr>>,
        routes: &[(IpAddr, SocketAddr)],
        answer: impl Fn(&UnlistedHostRequest) -> HostApproval + Send + Sync + 'static,
    ) -> Hooked {
        let dialer = Arc::new(Routed::new(routes));
        let asked: Arc<Mutex<Vec<UnlistedHostRequest>>> = Arc::default();
        let (tell, refused) = mpsc::channel();
        let tell = Mutex::new(tell);
        let mut config = Config::new(policy);
        config.resolver = Arc::new(Scripted::new(answers));
        config.dialer = dialer.clone();
        config.on_refusal = Some(Arc::new(move |refusal: &Refused| {
            let _ = tell.lock().expect("the channel").send(refusal.clone());
        }));
        config.on_unlisted_host = Some(Arc::new({
            let asked = Arc::clone(&asked);
            move |request: &UnlistedHostRequest| {
                asked.lock().expect("the asks").push(request.clone());
                answer(request)
            }
        }));
        let proxy = Proxy::start(config).expect("the proxy starts");
        Hooked {
            proxy,
            dialer,
            asked,
            refused,
        }
    }

    /// A proxy for `policy` whose every lookup answers [`PUBLIC`], routed to a local origin.
    fn public(
        policy: Policy,
        answer: impl Fn(&UnlistedHostRequest) -> HostApproval + Send + Sync + 'static,
    ) -> Hooked {
        let (address, _, _) = origin();
        Hooked::start(
            policy,
            vec![vec![ip(PUBLIC)]],
            &[(ip(PUBLIC), address)],
            answer,
        )
    }

    fn asks(&self) -> usize {
        self.asked.lock().expect("the asks").len()
    }

    fn get(&self, host: &str) -> String {
        get(self.proxy.address(), host)
    }

    /// The refusals reported so far: each is reported before its reply is written.
    fn refusals(&self) -> Vec<(String, Reason)> {
        self.refused
            .try_iter()
            .map(|refusal| (refusal.host, refusal.reason))
            .collect()
    }
}

/// Sends a plain `GET` for `host` through the proxy at `proxy` and reads the reply until it closes.
fn get(proxy: SocketAddr, host: &str) -> String {
    let mut client = TcpStream::connect(proxy).expect("the proxy accepts");
    client.set_read_timeout(Some(WAIT)).expect("a timeout");
    let request = format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n\r\n");
    client
        .write_all(request.as_bytes())
        .expect("the request is sent");
    let mut reply = Vec::new();
    let _ = client.read_to_end(&mut reply);
    String::from_utf8_lossy(&reply).into_owned()
}

/// A hook that signals `entered` and then waits for its answer on `release`, denying when none comes.
fn blocking() -> (
    impl Fn(&UnlistedHostRequest) -> HostApproval + Send + Sync + 'static,
    Receiver<()>,
    Sender<HostApproval>,
) {
    let (entered_tx, entered) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let (entered_tx, release_rx) = (Mutex::new(entered_tx), Mutex::new(release_rx));
    let hook = move |_: &UnlistedHostRequest| {
        let _ = entered_tx.lock().expect("the signal").send(());
        release_rx
            .lock()
            .expect("the answers")
            .recv_timeout(WAIT)
            .unwrap_or(HostApproval::Deny)
    };
    (hook, entered, release)
}

fn not_allowed() -> Vec<(String, Reason)> {
    vec![(HOST.to_owned(), Reason::NotAllowed)]
}

/// Wait for the test's answer or cancellation, whichever comes first.
fn cancellable(mut config: Config) -> (Proxy, Receiver<Sender<HostApproval>>, Receiver<()>) {
    let (entered_tx, entered) = mpsc::channel();
    let (cancelled_tx, cancelled) = mpsc::channel();
    config.on_unlisted_host_cancellable = Some(Arc::new(move |_, cancel| {
        let (answer, answers) = mpsc::channel();
        let deny = answer.clone();
        let signal = cancelled_tx.clone();
        let _guard = cancel.on_cancel(move || {
            let _ = deny.send(HostApproval::Deny);
            let _ = signal.send(());
        });
        let _ = entered_tx.send(answer);
        answers.recv_timeout(WAIT).unwrap_or(HostApproval::Deny)
    }));
    (
        Proxy::start(config).expect("the proxy starts"),
        entered,
        cancelled,
    )
}

#[test]
fn closing_a_connect_cancels_the_waiting_hook() {
    let (proxy, entered, cancelled) = cancellable(Config::new(proxied(&[])));
    let mut client = TcpStream::connect(proxy.address()).expect("the proxy accepts");
    write!(
        client,
        "CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n"
    )
    .expect("the request is sent");
    let _answer = entered.recv_timeout(WAIT).expect("the hook is waiting");
    drop(client);
    cancelled
        .recv_timeout(Duration::from_millis(500))
        .expect("the hook is cancelled promptly");
}

#[test]
fn a_plain_http_half_close_still_gets_the_approved_response() {
    let (address, _, _) = origin();
    let mut config = Config::new(proxied(&[]));
    config.resolver = Arc::new(Scripted::new(vec![vec![ip(PUBLIC)]]));
    config.dialer = Arc::new(Routed::new(&[(ip(PUBLIC), address)]));
    let (proxy, entered, cancelled) = cancellable(config);
    let mut client = TcpStream::connect(proxy.address()).expect("the proxy accepts");
    client.set_read_timeout(Some(WAIT)).expect("a timeout");
    write!(
        client,
        "GET http://{HOST}/ HTTP/1.1\r\nHost: {HOST}\r\n\r\n"
    )
    .expect("the request is sent");
    let answer = entered.recv_timeout(WAIT).expect("the hook is waiting");
    client
        .shutdown(Shutdown::Write)
        .expect("the request is complete");
    assert_eq!(
        cancelled.recv_timeout(Duration::from_millis(80)),
        Err(mpsc::RecvTimeoutError::Timeout)
    );
    answer
        .send(HostApproval::AllowOnce)
        .expect("the hook still waits");
    let mut reply = String::new();
    client
        .read_to_string(&mut reply)
        .expect("the proxy replies");
    assert_eq!(status(&reply), 200, "{reply}");
}

#[test]
fn deny_session_skips_further_asks_until_cleared() {
    let running = Hooked::public(proxied(&[]), |_| HostApproval::DenySession);
    assert_eq!(status(&running.get(HOST)), 403);
    assert_eq!(status(&running.get("UNLISTED.example.")), 403);
    assert_eq!(running.asks(), 1);
    running.proxy.clear_session_approved_hosts();
    assert_eq!(status(&running.get(HOST)), 403);
    assert_eq!(running.asks(), 2);
    assert!(running.dialer.dialed().is_empty());
}

/// Attack: one approval for one request is not a standing allow. Twin: the approved request goes through, and the
/// hook is asked with the host, port and protocol only.
#[test]
fn allow_once_lets_one_request_through_and_refuses_the_next() {
    let answers = Mutex::new(vec![HostApproval::Deny, HostApproval::AllowOnce]);
    let running = Hooked::public(proxied(&[]), move |_| {
        answers
            .lock()
            .expect("the answers")
            .pop()
            .unwrap_or(HostApproval::Deny)
    });
    let first = running.get(HOST);
    assert_eq!(status(&first), 200, "{first}");
    assert!(running.refusals().is_empty());
    let second = running.get(HOST);
    assert_eq!(status(&second), 403, "{second}");
    assert_eq!(running.refusals(), not_allowed());
    assert_eq!(
        running.dialer.dialed(),
        vec![SocketAddr::new(ip(PUBLIC), 80)]
    );
    let asked = running.asked.lock().expect("the asks").clone();
    let expected = UnlistedHostRequest {
        host: HOST.to_owned(),
        port: 80,
        protocol: "http".to_owned(),
    };
    assert_eq!(asked, vec![expected.clone(), expected]);
}

/// A `CONNECT` is asked about as `https`, with its port, and a denial answers it as the policy does.
#[test]
fn a_tunnel_is_asked_about_as_https_and_a_denial_refuses_it() {
    let running = Hooked::public(proxied(&[]), |_| HostApproval::Deny);
    let mut client = TcpStream::connect(running.proxy.address()).expect("the proxy accepts");
    client.set_read_timeout(Some(WAIT)).expect("a timeout");
    let request = format!("CONNECT {HOST}:443 HTTP/1.1\r\nHost: {HOST}:443\r\n\r\n");
    client
        .write_all(request.as_bytes())
        .expect("the request is sent");
    let mut reply = Vec::new();
    let _ = client.read_to_end(&mut reply);
    let reply = String::from_utf8_lossy(&reply);
    assert_eq!(status(&reply), 403, "{reply}");
    let asked = running.asked.lock().expect("the asks").clone();
    assert_eq!(
        asked,
        vec![UnlistedHostRequest {
            host: HOST.to_owned(),
            port: 443,
            protocol: "https".to_owned(),
        }]
    );
    assert!(running.dialer.dialed().is_empty());
}

/// Attack: a session approval outlives a deny, a clear or the session's end. Twin: it survives a policy update that
/// doesn't deny the host, and comes back once the deny is lifted.
#[test]
fn allow_session_holds_across_policy_updates_until_denied_cleared_or_ended() {
    let answer = Arc::new(Mutex::new(HostApproval::AllowSession));
    let running = Hooked::public(proxied(&[]), {
        let answer = Arc::clone(&answer);
        move |_| *answer.lock().expect("the answer")
    });
    assert_eq!(status(&running.get(HOST)), 200);
    assert_eq!(status(&running.get(HOST)), 200);
    running.proxy.set_policy(proxied(&[LISTED]));
    assert_eq!(status(&running.get(HOST)), 200);
    assert_eq!(
        running.asks(),
        1,
        "an approved host isn't asked about again"
    );
    let mut denying = proxied(&[LISTED]);
    denying.denied = vec![HOST.to_owned()];
    running.proxy.set_policy(denying);
    assert_eq!(status(&running.get(HOST)), 403);
    assert_eq!(running.refusals(), vec![(HOST.to_owned(), Reason::Denied)]);
    running.proxy.set_policy(proxied(&[]));
    assert_eq!(status(&running.get(HOST)), 200);
    assert_eq!(running.asks(), 1);

    *answer.lock().expect("the answer") = HostApproval::Deny;
    running.proxy.clear_session_approved_hosts();
    assert_eq!(status(&running.get(HOST)), 403);
    assert_eq!(running.refusals(), not_allowed());
    assert_eq!(running.asks(), 2);

    running.proxy.allow_session_host("Unlisted.Example.");
    assert_eq!(status(&running.get(HOST)), 200);
    assert_eq!(running.asks(), 2);
    running.proxy.end_session("s1");
    assert_eq!(status(&running.get(HOST)), 403);
    assert_eq!(running.refusals(), not_allowed());
    assert_eq!(running.asks(), 3);
}

/// Attack: the hook is never offered a host the deny list names, a session with no network, an IP literal or a
/// local name, so no answer of it can open one; and `allow_session_host` ignores an IP literal or a wildcard.
#[test]
fn the_hook_is_never_asked_about_a_denied_host_a_closed_mode_or_an_address() {
    let mut denying = proxied(&[]);
    denying.denied = vec![HOST.to_owned()];
    let running = Hooked::public(denying, |_| HostApproval::AllowSession);
    assert_eq!(status(&running.get(HOST)), 403);
    assert_eq!(running.refusals(), vec![(HOST.to_owned(), Reason::Denied)]);

    let mut closed = proxied(&[]);
    closed.mode = Mode::None;
    running.proxy.set_policy(closed);
    assert_eq!(status(&running.get(HOST)), 403);
    assert_eq!(running.refusals(), vec![(HOST.to_owned(), Reason::None)]);

    running.proxy.set_policy(proxied(&[]));
    running.proxy.allow_session_host(PUBLIC);
    running.proxy.allow_session_host("*.example");
    for host in [PUBLIC, "198.51.100.7", "localhost"] {
        assert_eq!(status(&running.get(host)), 403, "{host}");
        assert_eq!(
            running.refusals(),
            vec![(host.to_owned(), Reason::NotAllowed)]
        );
    }
    assert_eq!(running.asks(), 0);
    assert!(running.dialer.dialed().is_empty());
}

/// Attack: an approved name that resolves to a loopback, private or metadata address is still refused for that
/// address, the refusal reported is the address's, and nothing is dialed, whichever approval the hook gave.
#[test]
fn an_approval_never_overrides_the_address_checks() {
    let cases = [
        ("127.0.0.1", Reason::Loopback),
        ("10.0.0.7", Reason::Private),
        ("169.254.169.254", Reason::Metadata),
    ];
    for approval in [HostApproval::AllowOnce, HostApproval::AllowSession] {
        let (address, count, _) = origin();
        let answers = cases.iter().map(|(at, _)| vec![ip(at)]).collect();
        let routes: Vec<(IpAddr, SocketAddr)> =
            cases.iter().map(|(at, _)| (ip(at), address)).collect();
        let running = Hooked::start(proxied(&[]), answers, &routes, move |_| approval);
        for (at, reason) in cases {
            let reply = running.get(HOST);
            assert_ne!(status(&reply), 200, "{approval:?} {at}: {reply}");
            assert_eq!(
                running.refusals(),
                vec![(HOST.to_owned(), reason)],
                "{approval:?} {at}"
            );
        }
        assert!(running.dialer.dialed().is_empty(), "{approval:?}");
        assert_eq!(count.load(std::sync::atomic::Ordering::SeqCst), 0);
    }
}

/// Attack: a hook waiting on a person stalls nothing else. While it waits, a listed host is served and the policy
/// is replaced; then its answer lets its own request through.
#[test]
fn a_waiting_hook_holds_no_lock() {
    let (hook, entered, release) = blocking();
    let running = Hooked::public(proxied(&[LISTED]), hook);
    let address = running.proxy.address();
    let waiting = thread::spawn(move || get(address, HOST));
    entered.recv_timeout(WAIT).expect("the hook is asked");
    running.proxy.set_policy(proxied(&[LISTED]));
    assert_eq!(status(&running.get(LISTED)), 200);
    release
        .send(HostApproval::AllowOnce)
        .expect("the hook waits");
    let reply = waiting.join().expect("the request ends");
    assert_eq!(status(&reply), 200, "{reply}");
}

/// Attack: an approval that comes after the proxy stopped opens nothing: it counts as a denial and nothing is
/// dialed.
#[test]
fn an_approval_after_the_proxy_stopped_is_a_denial() {
    let (hook, entered, release) = blocking();
    let running = Hooked::public(proxied(&[]), hook);
    let address = running.proxy.address();
    let waiting = thread::spawn(move || get(address, HOST));
    entered.recv_timeout(WAIT).expect("the hook is asked");
    let Hooked {
        proxy,
        dialer,
        refused,
        ..
    } = running;
    proxy.stop();
    release
        .send(HostApproval::AllowSession)
        .expect("the hook waits");
    let refusal = refused.recv_timeout(WAIT).expect("the refusal");
    assert_eq!(
        (refusal.host.as_str(), refusal.reason),
        (HOST, Reason::NotAllowed)
    );
    assert_ne!(status(&waiting.join().expect("the request ends")), 200);
    assert!(dialer.dialed().is_empty());
}

/// Attack: an approval that comes after its session ended opens nothing and approves nothing for later: the next
/// request is asked about again.
#[test]
fn an_approval_after_the_session_ended_is_a_denial() {
    let (hook, entered, release) = blocking();
    let running = Hooked::public(proxied(&[]), hook);
    assert!(running.proxy.set_bindings("s1", Vec::new()).is_empty());
    let address = running.proxy.address();
    let waiting = thread::spawn(move || get(address, HOST));
    entered.recv_timeout(WAIT).expect("the hook is asked");
    running.proxy.end_session("s1");
    release
        .send(HostApproval::AllowSession)
        .expect("the hook waits");
    let refusal = running.refused.recv_timeout(WAIT).expect("the refusal");
    assert_eq!(
        (refusal.host.as_str(), refusal.reason),
        (HOST, Reason::NotAllowed)
    );
    assert_ne!(status(&waiting.join().expect("the request ends")), 200);
    assert!(running.dialer.dialed().is_empty());

    release.send(HostApproval::Deny).expect("the hook waits");
    assert_eq!(status(&running.get(HOST)), 403);
    assert_eq!(running.refusals(), not_allowed());
    assert_eq!(running.asks(), 2);
}
/// Attack: an approval for the session asked for before the approved hosts were cleared restores nothing: the
/// request is refused and never dialed, and the next one is asked about again.
#[test]
fn an_approval_asked_for_before_a_clear_approves_nothing() {
    let (hook, entered, release) = blocking();
    let running = Hooked::public(proxied(&[]), hook);
    let address = running.proxy.address();
    let waiting = thread::spawn(move || get(address, HOST));
    entered.recv_timeout(WAIT).expect("the hook is asked");
    running.proxy.clear_session_approved_hosts();
    release
        .send(HostApproval::AllowSession)
        .expect("the hook waits");
    let reply = waiting.join().expect("the request ends");
    assert_eq!(status(&reply), 403, "{reply}");
    assert_eq!(running.refusals(), not_allowed());
    assert!(running.dialer.dialed().is_empty());

    release.send(HostApproval::Deny).expect("the hook waits");
    assert_eq!(status(&running.get(HOST)), 403);
    assert_eq!(running.refusals(), not_allowed());
    assert_eq!(running.asks(), 2);
}

/// Attack: a binding withheld while the hook waited still holds the approved request back: it is answered 502 with
/// the binding's note and never dialed.
#[test]
fn a_binding_withheld_while_the_hook_waits_holds_the_approved_request_back() {
    let (hook, entered, release) = blocking();
    let running = Hooked::public(proxied(&[]), hook);
    let address = running.proxy.address();
    let waiting = thread::spawn(move || get(address, HOST));
    entered.recv_timeout(WAIT).expect("the hook is asked");
    running.proxy.set_policy(proxied(&[HOST]));
    let withheld = Withheld {
        hosts: vec![HOST.to_owned()],
        header: "Authorization".to_owned(),
        note: "the token set failed to refresh".to_owned(),
    };
    assert!(
        running
            .proxy
            .set_session("s1", Vec::new(), vec![withheld])
            .is_empty()
    );
    release
        .send(HostApproval::AllowOnce)
        .expect("the hook waits");
    let reply = waiting.join().expect("the request ends");
    assert_eq!(status(&reply), 502, "{reply}");
    assert!(reply.contains("the token set failed to refresh"), "{reply}");
    assert!(running.dialer.dialed().is_empty());
}
