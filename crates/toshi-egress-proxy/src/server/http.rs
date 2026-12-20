//! What the proxy reads from a request and sends on: parsing a request head and its path, searching it for an active
//! bound credential, terminating a tunnel to a bound host, and the head that goes upstream.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, TcpStream};

use rustls::{ServerConnection, StreamOwned};

use super::{Config, FRAMING, HOP_BY_HOP, MAX_DLP_BODY, leak, read_head, respond};
use crate::credentials::HeaderBinding;
use crate::decide::Reason;
use crate::domains;
use crate::tls::{Authority, Prefixed};
use crate::{Class, SecretRedactor, classify};

/// A request the proxy could read.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Request {
    /// `CONNECT`, or the method of an `http://` request.
    pub(super) method: String,
    pub(super) host: String,
    pub(super) port: u16,
    /// The origin-form target of an `http://` request; empty for `CONNECT`.
    pub(super) path: String,
    version: String,
    pub(super) headers: Vec<(String, String)>,
    /// The `Host` the request goes on with.
    authority: String,
}

impl Request {
    pub(super) fn tunnel(&self) -> bool {
        self.method == "CONNECT"
    }

    /// Whether the method is `TRACE` or `TRACK`, which a server answers by echoing the request, headers and all.
    pub(super) fn traces(&self) -> bool {
        self.method.eq_ignore_ascii_case("TRACE") || self.method.eq_ignore_ascii_case("TRACK")
    }

    pub(super) fn header(&self, name: &str) -> impl Iterator<Item = &str> {
        self.headers
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Why a request couldn't be read, as a status and a short text.
pub(super) type Bad = (u16, &'static str);

pub(super) const BAD_REQUEST: Bad = (400, "the proxy can't read this request");

const MISDIRECTED: Bad = (421, "the request's Host doesn't name the tunnel's host");

/// What a `TRACE` or `TRACK` the proxy won't send is answered with.
pub(super) const TRACE: &str = "egress refused: TRACE and TRACK would echo a bound credential back";

/// A request line's method, target and version, and the headers after it.
type Lines = (String, String, String, Vec<(String, String)>);

pub(super) fn parse(head: &[u8]) -> Result<Request, Bad> {
    let (method, target, version, headers) = lines(head)?;
    let (host, port, path) = if method == "CONNECT" {
        let (host, port) = authority(&target, None)?;
        (host, port, String::new())
    } else {
        absolute(&target)?
    };
    let authority = host_header(&host, port);
    Ok(Request {
        method,
        host,
        port,
        path,
        version,
        headers,
        authority,
    })
}

/// A request read inside a tunnel the proxy terminated: origin-form, with one `Host`, which names the tunnel's host
/// and port and is sent on as the client wrote it.
pub(super) fn parse_tunneled(head: &[u8], tunnel: &Request) -> Result<Request, Bad> {
    let (method, target, version, headers) = lines(head)?;
    if method == "CONNECT" || !target.starts_with('/') {
        return Err(BAD_REQUEST);
    }
    canonicalize_request_path(&target)?;
    let mut named = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| value.as_str());
    let (Some(named), None) = (named.next(), named.next()) else {
        return Err(MISDIRECTED);
    };
    if authority(named, Some(tunnel.port)) != Ok((tunnel.host.clone(), tunnel.port)) {
        return Err(MISDIRECTED);
    }
    let authority = named.to_owned();
    let path = target.split('#').next().unwrap_or("").to_owned();
    Ok(Request {
        method,
        host: tunnel.host.clone(),
        port: tunnel.port,
        path,
        version,
        headers,
        authority,
    })
}

/// The `Host` of a request to `host` and `port`: the port left out when it is 80.
fn host_header(host: &str, port: u16) -> String {
    match (host.parse::<IpAddr>(), port) {
        (Ok(IpAddr::V6(v6)), 80) => format!("[{v6}]"),
        (Ok(IpAddr::V6(v6)), port) => format!("[{v6}]:{port}"),
        (_, 80) => host.to_owned(),
        (_, port) => format!("{host}:{port}"),
    }
}

fn lines(head: &[u8]) -> Result<Lines, Bad> {
    let head = std::str::from_utf8(head).map_err(|_| BAD_REQUEST)?;
    let mut lines = head.split("\r\n");
    let line = lines.next().ok_or(BAD_REQUEST)?;
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(BAD_REQUEST);
    };
    if !token(method) || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        return Err(BAD_REQUEST);
    }
    // A target is visible ASCII: a control byte (a bare CR or LF, a TAB) would reach the upstream request line
    // verbatim, where a server that accepts it could read the rest as another head line.
    if !target.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(BAD_REQUEST);
    }
    let mut headers = Vec::new();
    for line in lines.take_while(|line| !line.is_empty()) {
        let (name, value) = line.split_once(':').ok_or(BAD_REQUEST)?;
        if !token(name) || value.chars().any(|c| c.is_control() && c != '\t') {
            return Err(BAD_REQUEST);
        }
        headers.push((name.to_owned(), value.trim().to_owned()));
    }
    Ok((
        method.to_owned(),
        target.to_owned(),
        version.to_owned(),
        headers,
    ))
}

/// An RFC 9110 token: what a method and a header name are.
pub(super) fn token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// The host and port of `host:port`, `[v6]:port`, or, with a default port, `host` or `[v6]`. A name holds only
/// letters, digits, `-`, `_` and `.`; userinfo, a zone and an unbracketed IPv6 address are refused.
pub(super) fn authority(text: &str, default_port: Option<u16>) -> Result<(String, u16), Bad> {
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (inner, after) = rest.split_once(']').ok_or(BAD_REQUEST)?;
        inner
            .parse::<std::net::Ipv6Addr>()
            .map_err(|_| BAD_REQUEST)?;
        let port = match after {
            "" => None,
            after => Some(after.strip_prefix(':').ok_or(BAD_REQUEST)?),
        };
        (inner, port)
    } else {
        match text.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        }
    };
    let name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.');
    if host.is_empty() || !(text.starts_with('[') || host.chars().all(name)) {
        return Err(BAD_REQUEST);
    }
    let port = match port {
        Some(port) => port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or(BAD_REQUEST)?,
        None => default_port.ok_or(BAD_REQUEST)?,
    };
    Ok((domains::normalize(host), port))
}

/// The host, port and origin-form target of an absolute-form `http://` target. An `https://` target is refused: a
/// client reaches one through `CONNECT`.
pub(super) fn absolute(target: &str) -> Result<(String, u16, String), Bad> {
    let scheme = target
        .get(..7)
        .filter(|scheme| scheme.eq_ignore_ascii_case("http://"))
        .ok_or(BAD_REQUEST)?;
    let rest = &target[scheme.len()..];
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority_text, path) = rest.split_at(end);
    if authority_text.contains('@') {
        return Err(BAD_REQUEST);
    }
    let (host, port) = authority(authority_text, Some(80))?;
    let path = path.split('#').next().unwrap_or("");
    let path = match path {
        "" => "/".to_owned(),
        query if query.starts_with('?') => format!("/{query}"),
        path => path.to_owned(),
    };
    canonicalize_request_path(&path)?;
    Ok((host, port, path))
}

/// The canonical path of an origin-form `target`: the part before its query, without its fragment. It must start
/// with `/` and hold no control character, whitespace, backslash, empty segment (`//`), `.` or `..` segment
/// (also with a `;` parameter, as in `..;`, which some servers strip before resolving dot segments), malformed `%`
/// escape, or percent-encoded dot, slash, backslash, NUL or percent (`%25`, which a second decode turns into any
/// of the others), so the path a binding's prefix is compared with is the one the destination routes, however it
/// decodes or normalizes it.
pub fn canonicalize_request_path(target: &str) -> Result<String, Bad> {
    let target = target.split('#').next().unwrap_or_default();
    let path = target.split('?').next().unwrap_or_default();
    let bytes = path.as_bytes();
    if !path.starts_with('/')
        || path.contains("//")
        || path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
    {
        return Err(BAD_REQUEST);
    }
    let mut at = 0;
    while let Some(offset) = bytes[at..].iter().position(|&b| b == b'%') {
        let escape = at + offset;
        let digit = |at: usize| bytes.get(at).and_then(|&b| char::from(b).to_digit(16));
        let (Some(high), Some(low)) = (digit(escape + 1), digit(escape + 2)) else {
            return Err(BAD_REQUEST);
        };
        if matches!((high << 4) | low, 0x2e | 0x2f | 0x5c | 0x25 | 0) {
            return Err(BAD_REQUEST);
        }
        at = escape + 3;
    }
    if path.split('/').any(dot_segment) {
        return Err(BAD_REQUEST);
    }
    Ok(path.to_owned())
}

/// Whether `segment` is `.` or `..`, with or without a `;` parameter after it.
pub(crate) fn dot_segment(segment: &str) -> bool {
    matches!(segment.split(';').next(), Some("." | ".."))
}

/// Whether `request`'s target (path and query) or any header it was sent with carries an active bound credential.
pub(super) fn carries_secret(dlp: &SecretRedactor, request: &Request) -> bool {
    dlp.contains_secret(request.path.as_bytes())
        || request.headers.iter().any(|(name, value)| {
            dlp.contains_secret(name.as_bytes()) || dlp.contains_secret(value.as_bytes())
        })
}

/// The start of a `length`-byte body: the bytes already read after the head, then, while any credential is active,
/// enough more from `client` to hold the first [`MAX_DLP_BODY`] bytes whole, so they are searched before any byte of
/// the request goes upstream. A client that ends before then sends nothing.
pub(super) fn body_start(
    rest: &[u8],
    client: &mut impl Read,
    length: usize,
    dlp: &SecretRedactor,
) -> io::Result<Vec<u8>> {
    let mut body = rest[..rest.len().min(length)].to_vec();
    let want = if dlp.is_empty() {
        0
    } else {
        length.min(MAX_DLP_BODY)
    };
    if body.len() < want {
        let missing = (want - body.len()) as u64;
        client.take(missing).read_to_end(&mut body)?;
        if body.len() < want {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    }
    Ok(body)
}

/// Sends `head`, then `start` and the `remaining` body bytes from `client`, searching each window of the body for an
/// active bound credential: a window holds back the last `max_pattern_len - 1` bytes until the next chunk, so no
/// part of a credential split across reads goes out before it is found. `false`: one was found and the rest of the
/// request was not sent.
pub(super) fn send_checked(
    upstream: &mut impl Write,
    head: &[u8],
    start: Vec<u8>,
    client: &mut impl Read,
    remaining: u64,
    dlp: &SecretRedactor,
) -> io::Result<bool> {
    upstream.write_all(head)?;
    let keep = dlp.max_pattern_len().saturating_sub(1);
    let mut window = start;
    let mut left = remaining;
    let mut chunk = [0u8; 8192];
    loop {
        let safe = window.len().saturating_sub(keep);
        upstream.write_all(&window[..safe])?;
        window.drain(..safe);
        if left == 0 {
            break;
        }
        let want = chunk.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let n = match client.read(&mut chunk[..want]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        left -= n as u64;
        window.extend_from_slice(&chunk[..n]);
        if dlp.contains_secret(&window) {
            return Ok(false);
        }
    }
    upstream.write_all(&window)?;
    Ok(true)
}

/// What a terminated tunnel adds and searches for: the bindings for its host, and a matcher for every active
/// credential.
pub(super) struct Credentials<'a> {
    pub(super) bound: &'a [HeaderBinding],
    pub(super) dlp: &'a SecretRedactor,
}

/// A tunnel to a host `credentials`' bindings name. The host's certificate is verified before the client gets its
/// `200`, so on a failure no request is read or sent. Then the client's TLS is accepted with a leaf for the host, and
/// one request is read, checked and sent on with each bound header whose methods and path prefixes cover it; one
/// carrying an active credential is refused before a byte of it goes upstream. The reply comes back with each bound
/// value redacted.
pub(super) fn terminate(
    config: &Config,
    authority: &Authority,
    mut client: TcpStream,
    upstream: TcpStream,
    rest: Vec<u8>,
    tunnel: &Request,
    credentials: &Credentials<'_>,
) -> io::Result<()> {
    let Credentials { bound, dlp } = *credentials;
    let Ok(mut upstream) = authority.connect(&tunnel.host, upstream) else {
        return respond(
            &mut client,
            502,
            "egress failed: the destination's certificate isn't valid for its host",
        );
    };
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    let server =
        ServerConnection::new(authority.server(&tunnel.host)?).map_err(io::Error::other)?;
    let mut inner = StreamOwned::new(server, Prefixed::new(rest, client));
    while inner.conn.is_handshaking() {
        inner.conn.complete_io(&mut inner.sock)?;
    }
    if inner
        .conn
        .server_name()
        .is_some_and(|name| domains::normalize(name) != tunnel.host)
    {
        return Ok(());
    }
    let answered = match read_head(&mut inner) {
        Err(None) => return Ok(()),
        Err(Some((status, text))) => Err((status, text)),
        Ok((head, rest)) => parse_tunneled(&head, tunnel).and_then(|request| {
            if request.traces() {
                return Err((405, TRACE));
            }
            if request.header("transfer-encoding").next().is_some() {
                return Err((
                    411,
                    "the proxy forwards a request body only with a Content-Length",
                ));
            }
            Ok((content_length(&request)?, request, rest))
        }),
    };
    let (length, request, rest) = match answered {
        Ok(read) => read,
        Err((status, text)) => {
            respond(&mut inner, status, text)?;
            inner.conn.send_close_notify();
            return inner.flush();
        }
    };
    if carries_secret(dlp, &request) {
        leak(config, &mut inner, &request)?;
        inner.conn.send_close_notify();
        return inner.flush();
    }
    let start = body_start(&rest, &mut inner, length, dlp)?;
    if dlp.contains_secret(&start) {
        leak(config, &mut inner, &request)?;
        inner.conn.send_close_notify();
        return inner.flush();
    }
    // `parse_tunneled` admitted only a canonical path, so this is the one the bindings' prefixes are compared with.
    let canonical = match canonicalize_request_path(&request.path) {
        Ok(canonical) => canonical,
        Err((status, text)) => {
            respond(&mut inner, status, text)?;
            inner.conn.send_close_notify();
            return inner.flush();
        }
    };
    let matched: Vec<HeaderBinding> = bound
        .iter()
        .filter(|binding| binding.matches_request(&request.method, &canonical))
        .cloned()
        .collect();
    let remaining = (length - start.len()) as u64;
    let head = forwarded(&request, bound, &matched);
    if !send_checked(&mut upstream, &head, start, &mut inner, remaining, dlp)? {
        leak(config, &mut inner, &request)?;
        inner.conn.send_close_notify();
        return inner.flush();
    }
    upstream.flush()?;
    inner.sock.tcp().set_read_timeout(None)?;
    // The reply goes back through the encoded-variant redactor, so an echoed bound credential (plain,
    // Base64/Base64URL, URL-encoded or JSON-escaped) never leaks back; a reply cut short ends without TLS's
    // close_notify, so the client sees it was.
    let redactor = SecretRedactor::from_secrets(bound.iter().map(|b| b.value.expose()));
    if relay(
        &mut upstream,
        &mut inner,
        &request.method,
        &redactor,
        !matched.is_empty(),
    )
    .is_ok()
    {
        inner.conn.send_close_notify();
    }
    let _ = inner.flush();
    let _ = inner.sock.tcp().shutdown(Shutdown::Both);
    Ok(())
}

/// The longest reply head the proxy reads from a terminated tunnel's host.
pub(super) const MAX_REPLY_HEAD: usize = 64 * 1024;

/// What a reply the proxy can't send back safely is answered with.
const UNREADABLE: &str = "egress failed: the destination's reply can't be read";

/// What a compressed reply to a request carrying a bound credential is answered with.
const COMPRESSED: &str =
    "egress failed: the destination compressed a reply to a request carrying a bound credential";

/// How a reply's body is framed.
enum Body {
    /// None: the reply to `HEAD`, a 204 or a 304.
    Empty,
    /// `Content-Length` bytes.
    Length(u64),
    /// `Transfer-Encoding: chunked`.
    Chunked,
    /// Until the destination closes.
    Close,
}

/// Sends a terminated tunnel's reply from `upstream` back to `client` with each of `redactor`'s values redacted,
/// head and body. A redacted value changes the body's length, so the body goes back close-delimited: without
/// `Content-Length` or `Transfer-Encoding`, with `Connection: close`, read to its length or decoded from its chunks.
/// A reply to a request that carried a bound credential (`injected`) with a `Content-Encoding` other than
/// `identity` is answered 502, since the redactor can't read a compressed echo, as is any reply with a transfer
/// coding other than `chunked` or a head the proxy can't read. An interim 1xx reply goes back as it came, redacted.
/// `Err`: the body ended before its length or its last chunk.
pub(super) fn relay(
    upstream: &mut impl Read,
    client: &mut impl Write,
    method: &str,
    redactor: &SecretRedactor,
    injected: bool,
) -> io::Result<()> {
    let mut buffer = Vec::new();
    let (head, body) = loop {
        let Some(head) = reply_head(upstream, &mut buffer)? else {
            return respond(client, 502, UNREADABLE);
        };
        match reframe(&head, method, injected) {
            Ok(Some(reply)) => break reply,
            Ok(None) => client.write_all(&redactor.redact_bytes(&head))?,
            Err(text) => return respond(client, 502, text),
        }
    };
    client.write_all(&redactor.redact_bytes(&head))?;
    let mut streaming = redactor.streaming();
    let mut body_bytes = io::Cursor::new(buffer).chain(upstream);
    match body {
        Body::Empty => {}
        Body::Length(length) => {
            let mut exact = body_bytes.take(length);
            let copied = streaming.copy(&mut exact, client);
            if copied.is_err() || exact.limit() > 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
        }
        Body::Chunked => {
            streaming.copy(
                &mut Chunked {
                    inner: body_bytes,
                    buffer: Vec::new(),
                    left: 0,
                    started: false,
                    done: false,
                },
                client,
            )?;
        }
        // A host that closes without TLS's close_notify ends the reply all the same.
        Body::Close => {
            let _ = streaming.copy(&mut body_bytes, client);
        }
    }
    client.flush()
}

/// The next reply head from `upstream`, after `buffer`, which keeps what followed it; none when the destination
/// closes first or the head is too long.
pub(super) fn reply_head(
    upstream: &mut impl Read,
    buffer: &mut Vec<u8>,
) -> io::Result<Option<Vec<u8>>> {
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = buffer.split_off(end + 4);
            return Ok(Some(std::mem::replace(buffer, rest)));
        }
        if buffer.len() > MAX_REPLY_HEAD {
            return Ok(None);
        }
        match upstream.read(&mut chunk) {
            Ok(0) => return Ok(None),
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(error) => return Err(error),
        }
    }
}

/// The head a reply `head` goes back with and how its body is framed; none for an interim 1xx reply, which goes back
/// as it came; `Err` with the text of a 502 for one the proxy won't send back.
fn reframe(
    head: &[u8],
    method: &str,
    injected: bool,
) -> Result<Option<(Vec<u8>, Body)>, &'static str> {
    // Each line ends in CRLF and holds no other CR: a bare CR or LF could end a line for the client and not here.
    let text = head.strip_suffix(b"\n\r\n").ok_or(UNREADABLE)?;
    let mut lines = text.split(|&b| b == b'\n').map(|line| {
        line.strip_suffix(b"\r")
            .filter(|line| !line.contains(&b'\r'))
            .ok_or(UNREADABLE)
    });
    let status_line = lines.next().ok_or(UNREADABLE)??;
    let status = [b"HTTP/1.1 ".as_slice(), b"HTTP/1.0 "]
        .iter()
        .find_map(|version| status_line.strip_prefix(*version))
        .filter(|rest| {
            rest.len() >= 3
                && rest[..3].iter().all(u8::is_ascii_digit)
                && matches!(rest.get(3), None | Some(b' '))
        })
        .map(|rest| {
            rest[..3]
                .iter()
                .fold(0u16, |status, digit| status * 10 + u16::from(digit - b'0'))
        })
        .ok_or(UNREADABLE)?;
    if status == 101 {
        return Err(UNREADABLE);
    }
    if status < 200 {
        return Ok(None);
    }
    let mut out = status_line.to_vec();
    out.extend_from_slice(b"\r\n");
    let (mut lengths, mut chunked) = (Vec::new(), false);
    for line in lines {
        let line = line?;
        let colon = line.iter().position(|&b| b == b':').ok_or(UNREADABLE)?;
        let name = std::str::from_utf8(&line[..colon])
            .ok()
            .filter(|name| token(name))
            .ok_or(UNREADABLE)?;
        let value = String::from_utf8_lossy(&line[colon + 1..]);
        let codings = || {
            value
                .split(',')
                .map(str::trim)
                .filter(|coding| !coding.is_empty())
        };
        let lower = name.to_ascii_lowercase();
        match lower.as_str() {
            "content-encoding"
                if injected && codings().any(|coding| !coding.eq_ignore_ascii_case("identity")) =>
            {
                return Err(COMPRESSED);
            }
            "transfer-encoding"
                if codings().any(|coding| !coding.eq_ignore_ascii_case("chunked")) =>
            {
                return Err(if injected { COMPRESSED } else { UNREADABLE });
            }
            "transfer-encoding" => chunked = true,
            "content-length" => lengths.push(value.trim().to_owned()),
            "connection" | "keep-alive" | "proxy-connection" => continue,
            _ => {}
        }
        if !matches!(lower.as_str(), "content-length" | "transfer-encoding") {
            out.extend_from_slice(line);
            out.extend_from_slice(b"\r\n");
        }
    }
    let body = if method.eq_ignore_ascii_case("HEAD") || status == 204 || status == 304 {
        Body::Empty
    } else if chunked {
        Body::Chunked
    } else if let Some(first) = lengths.first() {
        if lengths.iter().any(|other| other != first)
            || first.is_empty()
            || !first.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(UNREADABLE);
        }
        Body::Length(first.parse().map_err(|_| UNREADABLE)?)
    } else {
        Body::Close
    };
    // A reply with no body keeps its framing headers, which describe what a GET would get.
    if matches!(body, Body::Empty) {
        for length in &lengths {
            out.extend_from_slice(format!("Content-Length: {length}\r\n").as_bytes());
        }
    }
    out.extend_from_slice(b"Connection: close\r\n\r\n");
    Ok(Some((out, body)))
}

/// A chunked body's bytes, decoded: its chunk sizes, extensions and trailers dropped. A chunk size or line the
/// decoder can't read, or an end before the last chunk, is an error.
pub(super) struct Chunked<R> {
    pub(super) inner: R,
    pub(super) buffer: Vec<u8>,
    /// The bytes left of the current chunk.
    pub(super) left: usize,
    /// Whether a chunk was read, so its CRLF comes before the next size.
    pub(super) started: bool,
    pub(super) done: bool,
}

impl<R: Read> Chunked<R> {
    fn fill(&mut self) -> io::Result<()> {
        let mut chunk = [0u8; 8192];
        let n = self.inner.read(&mut chunk)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        self.buffer.extend_from_slice(&chunk[..n]);
        Ok(())
    }

    fn line(&mut self) -> io::Result<Vec<u8>> {
        loop {
            if let Some(at) = self.buffer.windows(2).position(|window| window == b"\r\n") {
                let mut line: Vec<u8> = self.buffer.drain(..at + 2).collect();
                line.truncate(at);
                return Ok(line);
            }
            if self.buffer.len() > 4096 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            self.fill()?;
        }
    }
}

impl<R: Read> Read for Chunked<R> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let bad = || io::Error::from(io::ErrorKind::InvalidData);
        while self.left == 0 {
            if self.done || out.is_empty() {
                return Ok(0);
            }
            if self.started && !self.line()?.is_empty() {
                return Err(bad());
            }
            let line = self.line()?;
            let size = line.split(|&b| b == b';').next().unwrap_or_default();
            let size = std::str::from_utf8(size)
                .map_err(|_| bad())?
                .trim_matches([' ', '\t']);
            if size.is_empty() || size.len() > 15 || !size.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(bad());
            }
            self.left = usize::from_str_radix(size, 16).map_err(|_| bad())?;
            self.started = true;
            if self.left == 0 {
                while !self.line()?.is_empty() {}
                self.done = true;
            }
        }
        if self.buffer.is_empty() {
            self.fill()?;
        }
        let n = out.len().min(self.left).min(self.buffer.len());
        out[..n].copy_from_slice(&self.buffer[..n]);
        self.buffer.drain(..n);
        self.left -= n;
        Ok(n)
    }
}

/// The addresses of a `full` request: one lookup, and a metadata address refused all the same.
pub(super) fn unfiltered(config: &Config, request: &Request) -> Result<Vec<IpAddr>, Reason> {
    let addresses = match domains::literal(&request.host) {
        Some(address) => vec![address],
        None => config.resolver.lookup(&request.host, request.port),
    };
    if addresses.is_empty() {
        return Err(Reason::NoAddress);
    }
    if addresses
        .iter()
        .any(|address| classify(*address) == Class::Metadata)
    {
        return Err(Reason::Metadata);
    }
    Ok(addresses)
}

pub(super) fn content_length(request: &Request) -> Result<usize, Bad> {
    let mut lengths = request.header("content-length");
    let Some(first) = lengths.next() else {
        return Ok(0);
    };
    if lengths.any(|other| other != first) {
        return Err(BAD_REQUEST);
    }
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return Err(BAD_REQUEST);
    }
    first.parse().map_err(|_| BAD_REQUEST)
}

/// The head the proxy sends on for an `http://` request, or one read inside a tunnel it terminated: without any
/// header the client sent under one of `bound`'s names, so it can't stand in for a binding that doesn't cover the
/// request, and with each of `matched`'s headers. A request carrying a bound header asks for an uncompressed reply
/// (`Accept-Encoding: identity`), so the redactor reads any echo of its value.
pub(super) fn forwarded(
    request: &Request,
    bound: &[HeaderBinding],
    matched: &[HeaderBinding],
) -> Vec<u8> {
    let named: Vec<String> = request
        .header("connection")
        .chain(request.header("proxy-connection"))
        .flat_map(|value| value.split(','))
        .map(|name| name.trim().to_ascii_lowercase())
        .filter(|name| !name.is_empty())
        .collect();
    let mut head = format!(
        "{} {} {}\r\nHost: {}\r\n",
        request.method, request.path, request.version, request.authority
    );
    for (name, value) in &request.headers {
        let lower = name.to_ascii_lowercase();
        if HOP_BY_HOP.contains(&lower.as_str())
            || (named.contains(&lower) && !FRAMING.contains(&lower.as_str()))
            || bound
                .iter()
                .chain(matched)
                .any(|binding| binding.header.eq_ignore_ascii_case(name))
            || (!matched.is_empty() && lower == "accept-encoding")
        {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    for binding in matched {
        head.push_str(&format!(
            "{}: {}\r\n",
            binding.header,
            binding.value.expose()
        ));
    }
    if !matched.is_empty() {
        head.push_str("Accept-Encoding: identity\r\n");
    }
    head.push_str("Connection: close\r\n\r\n");
    head.into_bytes()
}
