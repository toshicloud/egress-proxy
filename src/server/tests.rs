use super::http::*;
use super::*;
use crate::credentials::Secret;

#[test]
fn a_connect_target_needs_a_port_and_a_clean_host() {
    assert_eq!(
        authority("example.com:443", None),
        Ok(("example.com".into(), 443))
    );
    assert_eq!(
        authority("[2001:db8::1]:443", None),
        Ok(("2001:db8::1".into(), 443))
    );
    for bad in [
        "example.com",
        "example.com:0",
        "example.com:x",
        "2001:db8::1:443",
        "[fe80::1%eth0]:443",
        "a b:1",
        "user@h:1",
        ":443",
    ] {
        assert_eq!(authority(bad, None), Err(BAD_REQUEST), "{bad}");
    }
}

#[test]
fn an_absolute_target_keeps_its_path_and_query_and_drops_its_fragment() {
    assert_eq!(
        absolute("http://Example.com"),
        Ok(("example.com".into(), 80, "/".into()))
    );
    assert_eq!(
        absolute("HTTP://example.com:8080/a?b=1#c"),
        Ok(("example.com".into(), 8080, "/a?b=1".into()))
    );
    assert_eq!(
        absolute("http://example.com?q"),
        Ok(("example.com".into(), 80, "/?q".into()))
    );
    for bad in [
        "https://example.com/",
        "/",
        "http://user:pw@93.184.216.34/",
        "ftp://example.com/",
    ] {
        assert_eq!(absolute(bad), Err(BAD_REQUEST), "{bad}");
    }
}

#[test]
fn a_forwarded_head_drops_proxy_credentials_and_the_headers_connection_names() {
    let request = parse(
        b"GET http://example.com:8080/x HTTP/1.1\r\nHost: evil.test\r\nProxy-Authorization: Basic c2VjcmV0\r\nConnection: x-hop\r\nX-Hop: 1\r\nAccept: */*\r\n\r\n",
    )
    .expect("a request");
    let head = String::from_utf8(forwarded(&request, &[], &[])).expect("text");
    assert_eq!(
        head,
        "GET /x HTTP/1.1\r\nHost: example.com:8080\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
}

#[test]
fn a_forwarded_head_keeps_content_length_named_by_connection() {
    let request = parse(
        b"POST http://example.com/x HTTP/1.1\r\nConnection: content-length\r\nContent-Length: 5\r\n\r\n",
    )
    .expect("a request");
    let head = String::from_utf8(forwarded(&request, &[], &[])).expect("text");
    assert_eq!(
        head,
        "POST /x HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nConnection: close\r\n\r\n"
    );
}

#[test]
fn a_forwarded_head_with_a_bound_header_asks_for_an_uncompressed_reply() {
    let request = parse(
        b"GET http://example.com/x HTTP/1.1\r\nAccept-Encoding: gzip, br\r\naccept-encoding: zstd\r\n\r\n",
    )
    .expect("a request");
    let bound = [HeaderBinding::new(
        vec!["example.com".into()],
        "Authorization",
        Secret::new("sk-bound"),
    )];
    assert_eq!(
        String::from_utf8(forwarded(&request, &bound, &bound)).expect("text"),
        "GET /x HTTP/1.1\r\nHost: example.com\r\nAuthorization: sk-bound\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    // Twin: with nothing bound the client's own encodings go on.
    assert_eq!(
        String::from_utf8(forwarded(&request, &[], &[])).expect("text"),
        "GET /x HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip, br\r\naccept-encoding: zstd\r\nConnection: close\r\n\r\n"
    );
}

#[test]
fn a_request_target_requires_visible_ascii() {
    let heads = [
        b"GET http://example.com/a\nb HTTP/1.1\r\n\r\n",
        b"GET http://example.com/a\rb HTTP/1.1\r\n\r\n",
    ];
    assert_eq!(heads.map(|head| parse(head).err()), [Some(BAD_REQUEST); 2]);
    let request = parse(b"GET http://example.com/a%20b HTTP/1.1\r\n\r\n").expect("a request");
    assert_eq!(request.path, "/a%20b");
}

/// Attack: a path that a destination would route outside the prefix it seems to be under (a dot segment, an
/// empty segment, a backslash, or a percent-encoded dot, slash, backslash or NUL) is refused before any binding
/// is compared with it. Twin: a canonical path keeps its query out of the canonical form.
#[test]
fn a_request_path_must_be_canonical() {
    for bad in [
        "/api/v1/../admin",
        "/api/v1/%2e%2e/admin",
        "/api/v1/%2E%2E/admin",
        "/api/v1%2f..%2fadmin",
        "/api/v1%2F..%2Fadmin",
        "/api/v1/..%5cadmin",
        "/api/v1/..%5Cadmin",
        "/api/v1/..;/admin",
        "/api/v1/.;/admin",
        "/api/v1/..;x=1/admin",
        "/api/v1/%252e%252e/admin",
        "/api/v1%252fadmin",
        "/api/v1/..%255cadmin",
        "/api/v1/%2500",
        "/api/v1//admin",
        "/api/v1/./repos",
        "/api/v1\\admin",
        "/api/v1/..",
        "/api/v1/.",
        "/api/v1/%00",
        "/api/v1/%zz",
        "/api/v1/%4",
        "/api/v1/a b",
        "/api/v1/a\tb",
        "api/v1",
        "",
    ] {
        assert_eq!(canonicalize_request_path(bad), Err(BAD_REQUEST), "{bad:?}");
    }
    assert_eq!(
        canonicalize_request_path("/api/v1/repos?q=../x//y#frag"),
        Ok("/api/v1/repos".into())
    );
    assert_eq!(canonicalize_request_path("/"), Ok("/".into()));
    assert_eq!(
        canonicalize_request_path("/a%20b/..c/c.."),
        Ok("/a%20b/..c/c..".into())
    );
    assert_eq!(
        canonicalize_request_path("/a;b/..x;/c;v=1"),
        Ok("/a;b/..x;/c;v=1".into())
    );
    assert_eq!(
        parse(b"GET http://example.com/api/v1/../admin HTTP/1.1\r\n\r\n").err(),
        Some(BAD_REQUEST)
    );
    let tunnel = parse(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n").expect("a tunnel");
    assert_eq!(
        parse_tunneled(
            b"GET /api/v1/%2e%2e/admin HTTP/1.1\r\nHost: example.com\r\n\r\n",
            &tunnel
        )
        .err(),
        Some(BAD_REQUEST)
    );
    assert!(
        parse_tunneled(
            b"GET /api/v1/repos?x=1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
            &tunnel
        )
        .is_ok()
    );
}

/// Attack: a client copy of a bound header that doesn't cover the request can't stand in for it, and the bound
/// value goes only on a request the binding covers.
#[test]
fn a_forwarded_head_carries_only_the_bindings_that_cover_it() {
    let request = parse(
        b"DELETE http://example.com/api/v1/repos HTTP/1.1\r\nAuthorization: spoofed\r\nAccept-Encoding: gzip\r\n\r\n",
    )
    .expect("a request");
    let bound = [HeaderBinding::new(
        vec!["example.com".into()],
        "Authorization",
        Secret::new("sk-bound"),
    )
    .with_methods(["GET"])];
    assert_eq!(
        String::from_utf8(forwarded(&request, &bound, &[])).expect("text"),
        "DELETE /api/v1/repos HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n"
    );
}

/// Attack: a body carrying a credential past the part held whole is cut off before the credential, even when it
/// is split across reads. Twin: a clean body goes on whole.
#[test]
fn a_streamed_body_stops_before_a_credential_split_across_reads() {
    struct Drip<'a>(&'a [u8]);
    impl Read for Drip<'_> {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let n = buf.len().min(self.0.len()).min(3);
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }
    let dlp = SecretRedactor::from_secrets(["sk-live-0123456789"]);
    let body = b"padding padding sk-live-0123456789 trailing";
    let mut sent = Vec::new();
    let clean = send_checked(
        &mut sent,
        b"H",
        b"pad".to_vec(),
        &mut Drip(body),
        body.len() as u64,
        &dlp,
    )
    .expect("no io error");
    assert!(!clean);
    assert!(
        !sent.windows(7).any(|w| w == b"sk-live"),
        "{}",
        String::from_utf8_lossy(&sent)
    );
    let body = b"padding padding nothing secret here trailing";
    let mut sent = Vec::new();
    assert!(
        send_checked(
            &mut sent,
            b"H",
            b"pad".to_vec(),
            &mut Drip(body),
            body.len() as u64,
            &dlp
        )
        .expect("no io error")
    );
    assert_eq!(sent, [b"Hpad".as_slice(), body].concat());
}

#[test]
fn a_folded_or_controlled_header_is_refused() {
    assert!(parse(b"CONNECT example.com:443 HTTP/1.1\r\n folded: x\r\n\r\n").is_err());
    assert!(parse(b"CONNECT example.com:443 HTTP/1.1\r\nX: a\x01b\r\n\r\n").is_err());
    assert!(parse(b"CONNECT example.com:443 HTTP/2\r\n\r\n").is_err());
    assert!(parse(b"CONNECT example.com:443 HTTP/1.1\r\nX: a\r\n\r\n").is_ok());
}

/// A ClientHello whose SNI names `name`, or with no SNI, in one TLS record, or split across two when `split`.
fn client_hello(name: Option<&str>, split: bool) -> Vec<u8> {
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&[7u8; 32]);
    body.extend_from_slice(&[0, 0, 2, 0x13, 0x01, 1, 0]);
    let mut extensions = vec![0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];
    if let Some(name) = name {
        let n = u16::try_from(name.len()).expect("a short name");
        extensions.extend_from_slice(&[0, 0]);
        extensions.extend_from_slice(&(n + 5).to_be_bytes());
        extensions.extend_from_slice(&(n + 3).to_be_bytes());
        extensions.push(0);
        extensions.extend_from_slice(&n.to_be_bytes());
        extensions.extend_from_slice(name.as_bytes());
    }
    body.extend_from_slice(
        &u16::try_from(extensions.len())
            .expect("short")
            .to_be_bytes(),
    );
    body.extend_from_slice(&extensions);
    let length = u16::try_from(body.len()).expect("short").to_be_bytes();
    let mut handshake = vec![0x01, 0, length[0], length[1]];
    handshake.extend_from_slice(&body);
    let records: Vec<&[u8]> = if split {
        vec![&handshake[..10], &handshake[10..]]
    } else {
        vec![&handshake]
    };
    records
        .iter()
        .flat_map(|record| {
            let length = u16::try_from(record.len()).expect("short").to_be_bytes();
            [&[0x16, 0x03, 0x01, length[0], length[1]], *record].concat()
        })
        .collect()
}

/// The SNI of a whole ClientHello is read, in one record or two, and every prefix of one is only partial. Twin: bytes
/// that aren't a TLS handshake are told apart at once.
#[test]
fn a_client_hellos_sni_is_read_and_its_prefixes_are_partial() {
    use super::sni::{Hello, inspect};
    for split in [false, true] {
        let hello = client_hello(Some("allowed.example"), split);
        assert_eq!(
            inspect(&hello),
            Hello::Complete(Some("allowed.example".into()))
        );
        for end in 0..hello.len() {
            assert_eq!(inspect(&hello[..end]), Hello::Partial, "{split} {end}");
        }
    }
    assert_eq!(inspect(&client_hello(None, false)), Hello::Complete(None));
    for other in [
        b"SSH-2.0-OpenSSH_9.6\r\n".as_slice(),
        b"GET / HTTP/1.1\r\n",
        &[0x16, 0x04],
    ] {
        assert_eq!(inspect(other), Hello::NotTls, "{other:?}");
    }
    let mut odd_minor = client_hello(Some("evil.example"), false);
    odd_minor[2] = 0x09;
    assert_eq!(
        inspect(&odd_minor),
        Hello::Complete(Some("evil.example".into()))
    );
    let mut server_hello = client_hello(Some("allowed.example"), false);
    server_hello[5] = 0x02;
    assert_eq!(inspect(&server_hello), Hello::Malformed);
}

/// Attack: a ClientHello with any byte changed, or lengths that point past its end, never panics the reader; one
/// whose SNI list overruns its extension is malformed rather than read as having no SNI.
#[test]
fn a_mangled_client_hello_never_panics_and_an_overrun_is_malformed() {
    use super::sni::{Hello, inspect};
    let hello = client_hello(Some("allowed.example"), false);
    for at in 0..hello.len() {
        for value in [0x00, 0x01, 0x7f, 0x80, 0xff] {
            let mut mangled = hello.clone();
            mangled[at] = value;
            let _ = inspect(&mangled);
        }
    }
    let mut overrun = hello.clone();
    let list = hello.len() - "allowed.example".len() - 5;
    overrun[list] = 0x7f;
    assert_eq!(inspect(&overrun), Hello::Malformed);
}

#[test]
fn trace_and_track_are_named_in_any_case() {
    for (method, traces) in [
        ("TRACE", true),
        ("track", true),
        ("Trace", true),
        ("GET", false),
        ("TRACES", false),
    ] {
        let request = parse(format!("{method} http://example.com/ HTTP/1.1\r\n\r\n").as_bytes())
            .expect("a request");
        assert_eq!(request.traces(), traces, "{method}");
    }
}

const ECHOED: &str = "sk-bound-0123456789";

/// A reply relayed with `ECHOED` redacted: what the client gets, and whether it ended whole.
fn relayed(reply: &[u8], method: &str, injected: bool) -> (String, bool) {
    let redactor = SecretRedactor::from_secrets([ECHOED]);
    let mut out = Vec::new();
    let whole = relay(&mut &reply[..], &mut out, method, &redactor, injected).is_ok();
    (String::from_utf8_lossy(&out).into_owned(), whole)
}

/// A redacted echo changes the body's length, so it goes back close-delimited, with no `Content-Length` left to
/// disagree with it; a chunked body is decoded; an interim reply goes back first.
#[test]
fn a_redacted_reply_goes_back_close_delimited() {
    let body = format!("token={ECHOED} end.");
    let reply = format!(
        "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Echo: {ECHOED}\r\nConnection: keep-alive\r\n\r\n{body}",
        body.len()
    );
    assert_eq!(
        relayed(reply.as_bytes(), "GET", true),
        ("HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nX-Echo: [redacted]\r\nConnection: close\r\n\r\ntoken=[redacted] end.".into(), true)
    );
    let chunk = format!(" {ECHOED}");
    let reply = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n{:x};x=1\r\n{chunk}\r\n0\r\nTrailer: t\r\n\r\n",
        chunk.len()
    );
    assert_eq!(
        relayed(reply.as_bytes(), "GET", true),
        (
            "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello [redacted]".into(),
            true
        )
    );
    // Twin: a reply to HEAD has no body, and keeps the length a GET would get.
    let (head, whole) = relayed(
        b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\n",
        "HEAD",
        true,
    );
    assert_eq!(
        (head.as_str(), whole),
        (
            "HTTP/1.1 200 OK\r\nContent-Length: 50\r\nConnection: close\r\n\r\n",
            true
        )
    );
    // A body cut short of its length or its last chunk doesn't end whole.
    assert!(
        !relayed(
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nabc",
            "GET",
            true
        )
        .1
    );
    assert!(
        !relayed(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhel",
            "GET",
            true
        )
        .1
    );
}

/// Attack: a compressed reply to a request that carried a bound credential could carry its echo past the redactor,
/// so it is answered 502 and none of it goes back. Twin: identity goes back, and so does a compressed reply to a
/// request that carried none.
#[test]
fn a_compressed_reply_to_an_injected_request_is_refused() {
    for encoding in [
        "Content-Encoding: gzip",
        "Content-Encoding: identity\r\ncontent-encoding: br",
        "Content-Encoding: Identity, gzip",
        "Transfer-Encoding: gzip, chunked",
    ] {
        let reply = format!("HTTP/1.1 200 OK\r\n{encoding}\r\nContent-Length: 4\r\n\r\nabcd");
        let (out, _) = relayed(reply.as_bytes(), "GET", true);
        assert!(
            out.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
            "{encoding}: {out}"
        );
        assert!(!out.contains("abcd"), "{encoding}: {out}");
    }
    let (out, whole) = relayed(
        b"HTTP/1.1 200 OK\r\nContent-Encoding: IDENTITY\r\nContent-Length: 4\r\n\r\nabcd",
        "GET",
        true,
    );
    assert!(whole && out.ends_with("\r\n\r\nabcd"), "{out}");
    let (out, whole) = relayed(
        b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nabcd",
        "GET",
        false,
    );
    assert!(
        whole && out.contains("Content-Encoding: gzip") && out.ends_with("abcd"),
        "{out}"
    );
}

/// Attack: a reply head with a bare LF could end a line for the client that the proxy read as part of another, and
/// slip a framing header past it; it is answered 502.
#[test]
fn a_reply_head_with_a_bare_line_feed_is_refused() {
    for reply in [
        b"HTTP/1.1 200 OK\r\nX: a\nContent-Length: 0\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\n folded: x\r\n\r\n",
        b"HTTP/2 200\r\n\r\n",
        b"",
    ] {
        let (out, _) = relayed(reply, "GET", true);
        assert!(out.starts_with("HTTP/1.1 502 "), "{reply:?}: {out}");
    }
}
