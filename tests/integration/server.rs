//! The loopback server: tunnels, forwarded requests, refusals and requests it can't read.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::sync::atomic::Ordering;

use toshi_egress_proxy::{Config, Mode, Proxy, Reason, Refused};

use super::support::{echo, ip, origin, proxied, start, status};

/// One request on a new connection to `proxy`, and what it answers before it closes or goes quiet.
fn ask(proxy: &Proxy, request: &str) -> String {
    let mut client = TcpStream::connect(proxy.address()).expect("the proxy accepts");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("a timeout");
    client
        .write_all(request.as_bytes())
        .expect("the request is sent");
    let mut reply = Vec::new();
    let _ = client.read_to_end(&mut reply);
    String::from_utf8_lossy(&reply).into_owned()
}

const PUBLIC: &str = "93.184.216.34";

fn read_exactly(client: &mut TcpStream, n: usize) -> String {
    let mut buffer = vec![0u8; n];
    client.read_exact(&mut buffer).expect("the bytes arrive");
    String::from_utf8_lossy(&buffer).into_owned()
}

#[test]
fn a_connect_tunnels_bytes_both_ways_with_the_bytes_sent_after_its_head() {
    let running = start(
        proxied(&["example.com"]),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), echo())],
    );
    let mut client = running.connect();
    client
        .write_all(b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\nhello")
        .expect("sent");
    let established = "HTTP/1.1 200 Connection Established\r\n\r\n";
    assert_eq!(read_exactly(&mut client, established.len()), established);
    assert_eq!(read_exactly(&mut client, 5), "hello");
    client.write_all(b" again").expect("sent");
    assert_eq!(read_exactly(&mut client, 6), " again");
    assert_eq!(
        running.dialer.dialed(),
        vec![SocketAddr::new(ip(PUBLIC), 443)]
    );
}

#[test]
fn an_http_request_goes_on_in_origin_form_with_its_body_and_without_proxy_credentials() {
    let (address, _, seen) = origin();
    let running = start(
        proxied(&["example.com"]),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), address)],
    );
    let reply = running.exchange(
        b"POST http://example.com/path?q=1 HTTP/1.1\r\nHost: evil.test\r\nProxy-Authorization: Basic c2VjcmV0\r\n\
          Proxy-Connection: keep-alive, x-hop\r\nX-Hop: 1\r\nX-Kept: 2\r\nContent-Length: 5\r\n\r\nabcdeGET http://other.test/ HTTP/1.1\r\n\r\n",
    );
    assert_eq!(status(&reply), 200, "{reply}");
    assert!(reply.ends_with("ok"));
    assert_eq!(
        seen.lock().expect("the record").clone(),
        vec![
            "POST /path?q=1 HTTP/1.1\r\nHost: example.com\r\nX-Kept: 2\r\nContent-Length: 5\r\nConnection: close\r\n\r\nabcde"
        ]
    );
    assert_eq!(
        running.dialer.dialed(),
        vec![SocketAddr::new(ip(PUBLIC), 80)],
        "one request, one destination"
    );
}

#[test]
fn a_connection_list_naming_content_length_keeps_the_framing_and_one_request() {
    let (address, _, seen) = origin();
    let running = start(
        proxied(&["example.com"]),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), address)],
    );
    let reply = running.exchange(
        b"POST http://example.com/p HTTP/1.1\r\nConnection: content-length\r\nContent-Length: 5\r\n\r\nabcdeGET http://other.test/ HTTP/1.1\r\n\r\n",
    );
    assert_eq!(status(&reply), 200, "{reply}");
    assert_eq!(
        seen.lock().expect("the record").clone(),
        vec![
            "POST /p HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nConnection: close\r\n\r\nabcde"
        ]
    );
    assert_eq!(
        running.dialer.dialed(),
        vec![SocketAddr::new(ip(PUBLIC), 80)]
    );
}

#[test]
fn each_refusal_answers_its_status_and_reason_and_never_dials() {
    struct Case {
        allowed: &'static [&'static str],
        denied: &'static [&'static str],
        mode: Mode,
        line: &'static str,
        answers: &'static [&'static str],
        code: u16,
        reason: Reason,
    }
    let case = |line, answers, code, reason| Case {
        allowed: &["example.com"],
        denied: &[],
        mode: Mode::Proxied,
        line,
        answers,
        code,
        reason,
    };
    let cases = [
        case(
            "GET http://other.test/ HTTP/1.1",
            &[PUBLIC],
            403,
            Reason::NotAllowed,
        ),
        Case {
            allowed: &["example.com", "bad.example.com"],
            denied: &["bad.example.com"],
            ..case(
                "CONNECT bad.example.com:443 HTTP/1.1",
                &[PUBLIC],
                403,
                Reason::Denied,
            )
        },
        Case {
            mode: Mode::None,
            ..case(
                "CONNECT example.com:443 HTTP/1.1",
                &[PUBLIC],
                403,
                Reason::None,
            )
        },
        case(
            "GET http://example.com/?token=s3cr3t HTTP/1.1",
            &["169.254.169.254"],
            502,
            Reason::Metadata,
        ),
        case(
            "CONNECT example.com:443 HTTP/1.1",
            &["10.0.0.7"],
            502,
            Reason::Private,
        ),
        case(
            "CONNECT example.com:443 HTTP/1.1",
            &[],
            502,
            Reason::NoAddress,
        ),
    ];
    for Case {
        allowed,
        denied,
        mode,
        line,
        answers,
        code,
        reason,
    } in cases
    {
        let mut policy = proxied(allowed);
        policy.denied = denied.iter().map(|d| (*d).to_owned()).collect();
        policy.mode = mode;
        let (address, count, _) = origin();
        let routes: Vec<(IpAddr, SocketAddr)> = answers.iter().map(|a| (ip(a), address)).collect();
        let running = start(
            policy,
            vec![answers.iter().map(|a| ip(a)).collect()],
            &routes,
        );
        let reply = running
            .exchange(format!("{line}\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n").as_bytes());
        assert_eq!(status(&reply), code, "{line}: {reply}");
        assert!(
            reply.ends_with(&format!("egress refused: {}\n", reason.name())),
            "{line}: {reply}"
        );
        let refusals = running.refusals();
        assert_eq!(refusals.len(), 1, "{line}");
        assert_eq!(refusals[0].reason, reason, "{line}");
        let printed = format!("{:?}", refusals[0]);
        assert!(
            !printed.contains("s3cr3t") && !printed.contains("c2VjcmV0"),
            "{line}: a refusal printed a secret: {printed}"
        );
        assert!(
            running.dialer.dialed().is_empty(),
            "{line}: a refused request dialed"
        );
        assert_eq!(count.load(Ordering::SeqCst), 0, "{line}");
    }
}

#[test]
fn twin_an_allowed_request_is_answered_by_its_origin() {
    let (address, count, _) = origin();
    let running = start(
        proxied(&["example.com"]),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), address)],
    );
    let reply = running.exchange(b"GET http://example.com/?token=s3cr3t HTTP/1.1\r\n\r\n");
    assert_eq!(status(&reply), 200, "{reply}");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    assert!(running.refusals().is_empty());
}

#[test]
fn a_request_the_proxy_cannot_read_is_answered_and_never_dials() {
    let large = format!(
        "CONNECT example.com:443 HTTP/1.1\r\nX-Large: {}\r\n\r\n",
        "a".repeat(20 * 1024)
    );
    let cases: [(&[u8], u16); 10] = [
        (b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n", 400),
        (b"GET http://example.com/a\nb HTTP/1.1\r\n\r\n", 400),
        (b"GET http://example.com/a\rb HTTP/1.1\r\n\r\n", 400),
        (b"GET http://user:pw@93.184.216.34/ HTTP/1.1\r\n\r\n", 400),
        (b"GET https://example.com/ HTTP/1.1\r\n\r\n", 400),
        (b"CONNECT example.com HTTP/1.1\r\n\r\n", 400),
        (b"CONNECT 2001:db8::1:443 HTTP/1.1\r\n\r\n", 400),
        (
            b"POST http://example.com/ HTTP/1.1\r\nContent-Length: +5\r\n\r\nhello",
            400,
        ),
        (
            b"POST http://example.com/ HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            411,
        ),
        (large.as_bytes(), 431),
    ];
    let running = start(
        proxied(&["example.com"]),
        vec![vec![ip(PUBLIC)]],
        &[(ip(PUBLIC), echo())],
    );
    for (request, code) in cases {
        let reply = running.exchange(request);
        assert_eq!(
            status(&reply),
            code,
            "{}: {reply}",
            String::from_utf8_lossy(&request[..request.len().min(60)])
        );
    }
    assert!(running.dialer.dialed().is_empty());
    assert_eq!(running.resolver.lookups(), 0);
}

#[test]
fn port_22_tunnels_only_to_a_host_an_ssh_binding_names() {
    let refused = start(
        proxied(&["github.com"]),
        vec![vec![ip("140.82.112.3")]],
        &[(ip("140.82.112.3"), echo())],
    );
    let reply = refused.exchange(b"CONNECT github.com:22 HTTP/1.1\r\n\r\n");
    assert_eq!(status(&reply), 403, "{reply}");
    assert_eq!(
        refused.refusals()[0],
        Refused {
            host: "github.com".into(),
            port: 22,
            reason: Reason::NotAllowed
        }
    );

    let policy = proxied(&["github.com"]).with_ssh_hosts(vec!["github.com".into()]);
    let opened = start(
        policy,
        vec![vec![ip("140.82.112.3")]],
        &[(ip("140.82.112.3"), echo())],
    );
    let mut client = opened.connect();
    client
        .write_all(b"CONNECT github.com:22 HTTP/1.1\r\n\r\nSSH-2.0-test\r\n")
        .expect("sent");
    let established = "HTTP/1.1 200 Connection Established\r\n\r\n";
    assert_eq!(read_exactly(&mut client, established.len()), established);
    assert_eq!(read_exactly(&mut client, 14), "SSH-2.0-test\r\n");
}

#[test]
fn the_proxy_tries_each_checked_address_in_order_and_no_other() {
    let (address, _, _) = origin();
    let running = start(
        proxied(&["example.com"]),
        vec![vec![ip(PUBLIC), ip("93.184.216.35")], vec![ip("127.0.0.1")]],
        &[(ip("93.184.216.35"), address), (ip("127.0.0.1"), address)],
    );
    let reply = running.exchange(b"GET http://example.com/ HTTP/1.1\r\n\r\n");
    assert_eq!(status(&reply), 200, "{reply}");
    assert_eq!(
        running.dialer.dialed(),
        vec![
            SocketAddr::new(ip(PUBLIC), 80),
            SocketAddr::new(ip("93.184.216.35"), 80)
        ]
    );
    assert_eq!(running.resolver.lookups(), 1);
}

#[test]
fn a_destination_that_does_not_answer_is_a_502() {
    let running = start(proxied(&["example.com"]), vec![vec![ip(PUBLIC)]], &[]);
    let reply = running.exchange(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n");
    assert_eq!(status(&reply), 502, "{reply}");
    assert!(
        running.refusals().is_empty(),
        "a failed connection is not a policy refusal"
    );
}

#[test]
fn full_filters_nothing_but_a_metadata_address() {
    let mut policy = proxied(&[]);
    policy.mode = Mode::Full;
    let running = start(
        policy.clone(),
        vec![vec![ip("10.0.0.7")]],
        &[(ip("10.0.0.7"), echo())],
    );
    let mut client = running.connect();
    client
        .write_all(b"CONNECT anywhere.test:443 HTTP/1.1\r\n\r\n")
        .expect("sent");
    let established = "HTTP/1.1 200 Connection Established\r\n\r\n";
    assert_eq!(read_exactly(&mut client, established.len()), established);

    let metadata = start(
        policy,
        vec![vec![ip("169.254.169.254")]],
        &[(ip("169.254.169.254"), echo())],
    );
    let reply = metadata.exchange(b"CONNECT anywhere.test:80 HTTP/1.1\r\n\r\n");
    assert_eq!(status(&reply), 502, "{reply}");
    assert_eq!(metadata.refusals()[0].reason, Reason::Metadata);
    assert!(metadata.dialer.dialed().is_empty());
}

#[test]
fn the_proxy_listens_on_loopback_only_and_stops_listening_when_stopped() {
    let mut config = Config::new(proxied(&["example.com"]));
    config.listen = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
    let error = Proxy::start(config).err().expect("refused");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

    let proxy = Proxy::start(Config::new(proxied(&["example.com"]))).expect("loopback starts");
    let address = proxy.address();
    assert!(address.ip().is_loopback());
    proxy.stop();
    assert!(
        TcpStream::connect(address).is_err(),
        "the listener is closed"
    );
}

/// `set_policy` decides each request a running proxy reads after it. A literal loopback listener that the starting
/// policy refuses is reached once a policy allows it, and refused again once a policy that doesn't replaces that
/// one. The proxy resolves and dials for real here, with the system resolver and dialer.
#[test]
fn set_policy_switches_a_running_proxy_between_refusing_and_reaching_a_listener() {
    let target = echo();
    let proxy = Proxy::start(Config::new(proxied(&[]))).expect("the proxy starts");
    let connect = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");

    let refused = ask(&proxy, &connect);
    assert_eq!(status(&refused), 403, "{refused}");
    assert!(
        refused.trim_end().ends_with("egress refused: not-allowed"),
        "{refused}"
    );

    proxy.set_policy(proxied(&["127.0.0.1"]));
    let mut client = TcpStream::connect(proxy.address()).expect("the proxy accepts");
    client
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("a timeout");
    client.write_all(connect.as_bytes()).expect("sent");
    let established = "HTTP/1.1 200 Connection Established\r\n\r\n";
    assert_eq!(read_exactly(&mut client, established.len()), established);
    client.write_all(b"ping").expect("sent");
    assert_eq!(
        read_exactly(&mut client, 4),
        "ping",
        "the tunnel reaches the listener"
    );

    proxy.set_policy(proxied(&[]));
    let again = ask(&proxy, &connect);
    assert_eq!(status(&again), 403, "{again}");
    client.write_all(b"pong").expect("sent");
    assert_eq!(
        read_exactly(&mut client, 4),
        "pong",
        "a tunnel opened before the change runs on"
    );
}
