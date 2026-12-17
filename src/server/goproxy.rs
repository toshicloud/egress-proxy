//! Host-side scoped Go Module Proxy forwarding (`http://proxy.golang.org` -> `https://proxy.golang.org:443`
//! -> single-hop `https://storage.googleapis.com/proxy-golang-org-prod/*`).
//!
//! Avoids adding `storage.googleapis.com` to the session egress allowlist and avoids MITM CA trust traps for Go
//! toolchains by upgrading plain-HTTP `GOPROXY` requests on the host, stripping client headers, and following at
//! most one validated HTTPS redirect to the production `proxy.golang.org` GCS bucket.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream};
use std::time::Duration;

use rustls::{ClientConnection, StreamOwned};

use super::http::{Chunked, Request, carries_secret, reply_head, token};
use super::{Config, Snapshot, TIMEOUT, Tracked, canonicalize_request_path, leak, refuse, respond};
use crate::decide::{Decision, Reason, Resolver, decide};
use crate::policy::Mode;
use crate::tls::Authority;
use crate::{Class, SecretRedactor, classify};

const GOPROXY_HOST: &str = "proxy.golang.org";
const GCS_HOST: &str = "storage.googleapis.com";
const GCS_BUCKET_PREFIX: &str = "/proxy-golang-org-prod/";
const UPSTREAM_PORT: u16 = 443;
const STREAM_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_INTERIM_HEADS: usize = 4;

const SAFE_RESPONSE_HEADERS: [&str; 11] = [
    "content-type",
    "content-length",
    "transfer-encoding",
    "etag",
    "cache-control",
    "last-modified",
    "content-disposition",
    "content-encoding",
    "date",
    "expires",
    "vary",
];

pub(super) fn matches(request: &Request) -> bool {
    !request.tunnel() && request.host.eq_ignore_ascii_case(GOPROXY_HOST) && request.port == 80
}

#[allow(clippy::too_many_arguments)]
pub(super) fn serve(
    config: &Config,
    authority: &Authority,
    tracked: &Tracked,
    client: &mut TcpStream,
    head: &[u8],
    request: &Request,
    length: usize,
    rest: &[u8],
    snapshot: &Snapshot,
) -> io::Result<()> {
    // 1. Policy pre-check before any DNS lookup (explicit deny applies in every mode).
    match snapshot.policy.mode {
        Mode::None => return refuse(config, client, request, Reason::None),
        Mode::Proxied => {
            if snapshot.policy.denies(GOPROXY_HOST) {
                return refuse(config, client, request, Reason::Denied);
            }
            if !snapshot.policy.lists(GOPROXY_HOST) {
                return refuse(config, client, request, Reason::NotAllowed);
            }
        }
        Mode::Full => {
            if snapshot.policy.denies(GOPROXY_HOST) {
                return refuse(config, client, request, Reason::Denied);
            }
        }
    }

    // 2. Outbound DLP before validating or dialing.
    let dlp = SecretRedactor::from_secrets(snapshot.secrets.iter());
    if carries_secret(&dlp, request) {
        return leak(config, client, request);
    }

    // 3. Strict fail-closed request validation.
    if !matches!(request.method.as_str(), "GET" | "HEAD") {
        return respond(
            client,
            405,
            "egress refused: go module proxy allows only GET and HEAD",
        );
    }
    if request.header("transfer-encoding").next().is_some() || length > 0 || !rest.is_empty() {
        return respond(
            client,
            403,
            "egress refused: go module proxy forbids request bodies",
        );
    }
    if raw_target(head).is_some_and(|target| target.contains('#'))
        || request.path.contains('?')
        || request.path.contains('#')
    {
        return respond(
            client,
            403,
            "egress refused: go module proxy forbids fragments and query strings",
        );
    }
    let canonical_path = match validate_goproxy_path(&request.path) {
        Ok(path) => path,
        Err((status, text)) => return respond(client, status, text),
    };

    // 4. Resolve and pin `proxy.golang.org:443`.
    let addresses = match decide(
        &snapshot.policy,
        GOPROXY_HOST,
        UPSTREAM_PORT,
        config.resolver.as_ref(),
    ) {
        Decision::Refused(reason) => return refuse(config, client, request, reason),
        Decision::Connect { addresses, .. } => addresses,
        Decision::Unfiltered => match resolve_unfiltered(config.resolver.as_ref(), GOPROXY_HOST) {
            Ok(addresses) => addresses,
            Err(reason) => return refuse(config, client, request, reason),
        },
    };
    if tracked.closed() {
        return Ok(());
    }

    // 5. Hop 1 HTTPS request to `https://proxy.golang.org:443` with stripped headers.
    let mut upstream = match connect_tls(config, authority, tracked, GOPROXY_HOST, &addresses) {
        Ok(Some(stream)) => stream,
        Ok(None) => return Ok(()),
        Err(text) => return respond(client, 502, text),
    };
    let hop1_req = format!(
        "{} {} HTTP/1.1\r\nHost: {GOPROXY_HOST}\r\nUser-Agent: toshi-egress-proxy\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        request.method, canonical_path
    );
    if upstream
        .write_all(hop1_req.as_bytes())
        .and_then(|()| upstream.flush())
        .is_err()
    {
        return respond(
            client,
            502,
            "egress failed: writing to go module proxy failed",
        );
    }
    let resp = match read_response_head(&mut upstream) {
        Ok(resp) => resp,
        Err(text) => return respond(client, 502, text),
    };

    // 6. Single-hop GCS redirect if Hop 1 returned 301/302/303/307/308.
    if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
        let mut locations = resp
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("location"))
            .map(|(_, value)| value.as_str());
        let (Some(location), None) = (locations.next(), locations.next()) else {
            return respond(
                client,
                502,
                "egress failed: go module proxy redirect must carry one Location",
            );
        };
        let Ok(gcs_target) = validate_gcs_redirect(location) else {
            return respond(
                client,
                502,
                "egress failed: redirect target is outside allowed storage scope",
            );
        };
        drop(upstream);

        if snapshot.policy.denies(GCS_HOST) {
            return respond(
                client,
                502,
                "egress failed: redirect target is denied by policy",
            );
        }
        let gcs_addrs = resolve_unique(config.resolver.as_ref(), GCS_HOST, UPSTREAM_PORT);
        if gcs_addrs.is_empty()
            || gcs_addrs
                .iter()
                .any(|addr| classify(*addr) != Class::Public)
        {
            return respond(
                client,
                502,
                "egress failed: redirect target resolved to a non-public address",
            );
        }
        if tracked.closed() {
            return Ok(());
        }

        let mut gcs = match connect_tls(config, authority, tracked, GCS_HOST, &gcs_addrs) {
            Ok(Some(stream)) => stream,
            Ok(None) => return Ok(()),
            Err(text) => return respond(client, 502, text),
        };
        let gcs_req = format!(
            "{} {} HTTP/1.1\r\nHost: {GCS_HOST}\r\nConnection: close\r\n\r\n",
            request.method, gcs_target
        );
        if gcs
            .write_all(gcs_req.as_bytes())
            .and_then(|()| gcs.flush())
            .is_err()
        {
            return respond(
                client,
                502,
                "egress failed: writing to storage backend failed",
            );
        }
        let gcs_resp = match read_response_head(&mut gcs) {
            Ok(resp) => resp,
            Err(text) => return respond(client, 502, text),
        };
        if (300..=399).contains(&gcs_resp.status) && gcs_resp.status != 304 {
            return respond(
                client,
                502,
                "egress failed: chained redirect from storage backend is forbidden",
            );
        }
        return stream_response(client, &mut gcs, &request.method, gcs_resp);
    }

    if (300..=399).contains(&resp.status) && resp.status != 304 {
        return respond(
            client,
            502,
            "egress failed: unsupported redirect status from go module proxy",
        );
    }

    stream_response(client, &mut upstream, &request.method, resp)
}

fn raw_target(head: &[u8]) -> Option<&str> {
    std::str::from_utf8(head)
        .ok()?
        .split("\r\n")
        .next()?
        .split(' ')
        .nth(1)
}

fn resolve_unique(resolver: &dyn Resolver, host: &str, port: u16) -> Vec<IpAddr> {
    let mut answers = Vec::new();
    for addr in resolver.lookup(host, port) {
        if !answers.contains(&addr) {
            answers.push(addr);
        }
    }
    answers
}

fn resolve_unfiltered(resolver: &dyn Resolver, host: &str) -> Result<Vec<IpAddr>, Reason> {
    let addresses = resolve_unique(resolver, host, UPSTREAM_PORT);
    if addresses.is_empty() {
        return Err(Reason::NoAddress);
    }
    if addresses
        .iter()
        .any(|addr| classify(*addr) == Class::Metadata)
    {
        return Err(Reason::Metadata);
    }
    Ok(addresses)
}

fn connect_tls(
    config: &Config,
    authority: &Authority,
    tracked: &Tracked,
    host: &str,
    addresses: &[IpAddr],
) -> Result<Option<StreamOwned<ClientConnection, TcpStream>>, &'static str> {
    let Some(tcp) = addresses.iter().find_map(|addr| {
        config
            .dialer
            .dial(SocketAddr::new(*addr, UPSTREAM_PORT))
            .ok()
    }) else {
        return Err("egress failed: the destination didn't answer");
    };
    if !tracked.add(&tcp).unwrap_or(false) {
        return Ok(None);
    }
    let tls = authority
        .connect(host, tcp)
        .map_err(|_| "egress failed: the destination's certificate isn't valid for its host")?;
    let _ = tls.sock.set_read_timeout(Some(TIMEOUT));
    let _ = tls.sock.set_write_timeout(Some(TIMEOUT));
    Ok(Some(tls))
}

struct ResponseHead {
    status_line: String,
    status: u16,
    headers: Vec<(String, String)>,
    buffered: Vec<u8>,
}

fn read_response_head(upstream: &mut impl Read) -> Result<ResponseHead, &'static str> {
    let mut buffer = Vec::new();
    for _ in 0..=MAX_INTERIM_HEADS {
        let Some(head) =
            reply_head(upstream, &mut buffer).map_err(|_| "egress failed: upstream read failed")?
        else {
            return Err("egress failed: the destination's reply can't be read");
        };
        let Some(parsed) = parse_response_head(&head)? else {
            continue;
        };
        return Ok(ResponseHead {
            status_line: parsed.0,
            status: parsed.1,
            headers: parsed.2,
            buffered: buffer,
        });
    }
    Err("egress failed: too many interim replies from destination")
}

#[allow(clippy::type_complexity)]
fn parse_response_head(
    head: &[u8],
) -> Result<Option<(String, u16, Vec<(String, String)>)>, &'static str> {
    const BAD_REPLY: &str = "egress failed: the destination's reply can't be read";
    let text = head.strip_suffix(b"\n\r\n").ok_or(BAD_REPLY)?;
    let text = std::str::from_utf8(text).map_err(|_| BAD_REPLY)?;
    let mut lines = text.split('\n').map(|line| {
        line.strip_suffix('\r')
            .filter(|line| !line.contains('\r'))
            .ok_or(BAD_REPLY)
    });
    let status_line = lines.next().ok_or(BAD_REPLY)??;
    let status = ["HTTP/1.1 ", "HTTP/1.0 "]
        .iter()
        .find_map(|version| status_line.strip_prefix(version))
        .filter(|rest| {
            rest.len() >= 3
                && rest[..3].bytes().all(|b| b.is_ascii_digit())
                && matches!(rest.as_bytes().get(3), None | Some(b' '))
        })
        .and_then(|rest| rest[..3].parse::<u16>().ok())
        .ok_or(BAD_REPLY)?;
    if status == 101 {
        return Err("egress failed: switching protocols is not allowed");
    }
    if status < 200 {
        return Ok(None);
    }
    let mut headers = Vec::new();
    for line in lines {
        let line = line?;
        let (name, value) = line.split_once(':').ok_or(BAD_REPLY)?;
        if !token(name) || value.chars().any(|c| c.is_control() && c != '\t') {
            return Err(BAD_REPLY);
        }
        headers.push((name.to_owned(), value.trim().to_owned()));
    }
    Ok(Some((status_line.to_owned(), status, headers)))
}

enum ResponseBody {
    Empty,
    Length(u64),
    Chunked,
    Close,
}

fn stream_response(
    client: &mut TcpStream,
    upstream: &mut StreamOwned<ClientConnection, TcpStream>,
    method: &str,
    resp: ResponseHead,
) -> io::Result<()> {
    let mut lengths = Vec::new();
    let mut chunked = false;
    for (name, value) in &resp.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "transfer-encoding" {
            let codings: Vec<&str> = value
                .split(',')
                .map(str::trim)
                .filter(|c| !c.is_empty())
                .collect();
            if codings.is_empty() || codings.iter().any(|c| !c.eq_ignore_ascii_case("chunked")) {
                return respond(client, 502, "egress failed: unsupported transfer-encoding");
            }
            chunked = true;
        } else if lower == "content-length" {
            lengths.push(value.as_str());
        }
    }
    if chunked && !lengths.is_empty() {
        return respond(client, 502, "egress failed: ambiguous response framing");
    }
    let parsed_len = if let Some(&first) = lengths.first() {
        if lengths.iter().any(|&other| other != first)
            || first.is_empty()
            || !first.bytes().all(|b| b.is_ascii_digit())
        {
            return respond(client, 502, "egress failed: invalid Content-Length");
        }
        let Ok(n) = first.parse::<u64>() else {
            return respond(client, 502, "egress failed: invalid Content-Length");
        };
        Some(n)
    } else {
        None
    };

    let body_kind = if method == "HEAD" || matches!(resp.status, 204 | 304) {
        ResponseBody::Empty
    } else if chunked {
        ResponseBody::Chunked
    } else if let Some(n) = parsed_len {
        ResponseBody::Length(n)
    } else {
        ResponseBody::Close
    };

    let mut out_head = format!("{}\r\n", resp.status_line);
    for (name, value) in &resp.headers {
        let lower = name.to_ascii_lowercase();
        if SAFE_RESPONSE_HEADERS.contains(&lower.as_str()) {
            out_head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    out_head.push_str("Connection: close\r\n\r\n");

    let _ = client.set_write_timeout(Some(TIMEOUT));
    client.write_all(out_head.as_bytes())?;

    let _ = upstream.sock.set_read_timeout(Some(STREAM_TIMEOUT));
    let mut reader = io::Cursor::new(resp.buffered).chain(upstream);
    match body_kind {
        ResponseBody::Empty => {}
        ResponseBody::Length(len) => {
            let mut limited = reader.take(len);
            let copied = io::copy(&mut limited, client)?;
            if copied < len {
                return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
            }
        }
        ResponseBody::Chunked => {
            let mut decoder = Chunked {
                inner: reader,
                buffer: Vec::new(),
                left: 0,
                started: false,
                done: false,
            };
            let mut buf = [0u8; 8192];
            loop {
                let n = decoder.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                write!(client, "{n:x}\r\n")?;
                client.write_all(&buf[..n])?;
                client.write_all(b"\r\n")?;
            }
            client.write_all(b"0\r\n\r\n")?;
        }
        ResponseBody::Close => {
            if let Err(err) = io::copy(&mut reader, client)
                && err.kind() != io::ErrorKind::UnexpectedEof
            {
                return Err(err);
            }
        }
    }
    client.flush()?;
    let _ = client.shutdown(Shutdown::Both);
    Ok(())
}

/// Validates a Go Module Proxy request path (`golang.org/ref/mod#goproxy-protocol`).
pub(crate) fn validate_goproxy_path(path: &str) -> Result<String, (u16, &'static str)> {
    let canonical = canonicalize_request_path(path)?;
    if canonical.contains('%') {
        return Err((
            403,
            "egress refused: go module proxy forbids percent-encoded paths",
        ));
    }
    let Some(trimmed) = canonical.strip_prefix('/') else {
        return Err((
            403,
            "egress refused: path is outside the go module proxy protocol",
        ));
    };
    let ok = if let Some(module) = trimmed.strip_suffix("/@latest") {
        valid_module_path(module)
    } else if let Some((module, rest)) = trimmed.split_once("/@v/") {
        valid_module_path(module)
            && (rest == "list"
                || [".info", ".mod", ".zip"]
                    .iter()
                    .find_map(|ext| rest.strip_suffix(ext))
                    .is_some_and(valid_version))
    } else {
        false
    };
    if ok {
        Ok(canonical)
    } else {
        Err((
            403,
            "egress refused: path is outside the go module proxy protocol",
        ))
    }
}

fn valid_module_path(module: &str) -> bool {
    !module.is_empty()
        && module.split('/').all(|seg| {
            !seg.is_empty()
                && seg != "."
                && seg != ".."
                && !seg.contains("..")
                && !seg.starts_with('.')
                && !seg.ends_with('.')
                && !seg.contains('@')
                && seg.bytes().all(|b| {
                    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'!')
                })
        })
}

fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && !version.contains('/')
        && version != "."
        && version != ".."
        && !version.contains("..")
        && !version.starts_with('.')
        && !version.ends_with('.')
        && version.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'+' | b'~' | b'!')
        })
}

/// Validates a single-hop GCS redirect `Location` from `proxy.golang.org`.
pub(crate) fn validate_gcs_redirect(location: &str) -> Result<String, ()> {
    if location.is_empty()
        || !location.bytes().all(|b| b.is_ascii_graphic())
        || location.contains('#')
        || location.contains('\\')
    {
        return Err(());
    }
    let rest = location
        .get(..8)
        .filter(|scheme| scheme.eq_ignore_ascii_case("https://"))
        .map(|_| &location[8..])
        .ok_or(())?;
    let (auth, path_and_query) = rest.split_once('/').ok_or(())?;
    if auth.contains('@')
        || !(auth.eq_ignore_ascii_case(GCS_HOST)
            || auth.eq_ignore_ascii_case("storage.googleapis.com:443"))
    {
        return Err(());
    }
    let full = format!("/{path_and_query}");
    let (raw_path, query) = match full.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (full.as_str(), None),
    };
    let canonical = canonicalize_request_path(raw_path).map_err(|_| ())?;
    let after_bucket = canonical.strip_prefix(GCS_BUCKET_PREFIX).ok_or(())?;
    if after_bucket.is_empty() {
        return Err(());
    }
    Ok(match query {
        Some(q) => format!("{canonical}?{q}"),
        None => canonical,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_goproxy_paths_are_accepted() {
        for path in [
            "/github.com/pkg/errors/@v/list",
            "/github.com/pkg/errors/@v/v0.9.1.info",
            "/github.com/pkg/errors/@v/v0.9.1.mod",
            "/github.com/pkg/errors/@v/v0.9.1.zip",
            "/github.com/pkg/errors/@latest",
            "/github.com/!azure/azure-sdk-for-go/@v/v1.0.0+incompatible.zip",
            "/golang.org/x/text/@v/v0.14.0.mod",
        ] {
            assert_eq!(validate_goproxy_path(path), Ok(path.to_owned()), "{path}");
        }
    }

    #[test]
    fn invalid_goproxy_paths_fail_closed() {
        for (path, expected_status) in [
            ("/github.com/../etc/passwd/@v/list", 400),
            ("/github.com/pkg%2ferrors/@v/list", 400),
            ("/github.com/pkg/%2e%2e/@v/list", 400),
            ("/github.com/pkg//errors/@v/list", 400),
            ("/github.com/pkg/errors/@v/v0.9.1%20.zip", 403),
            ("/arbitrary", 403),
            ("/@latest", 403),
            ("/@v/list", 403),
            ("/github.com/pkg/errors/@v/", 403),
            ("/github.com/pkg/errors/@v/.zip", 403),
            ("/github.com/pkg/errors/@v/v0.9.1.tar.gz", 403),
            ("/github.com/pkg/errors/@v/v0.9.1.zip/extra", 403),
            ("/github.com/pkg/.hidden/@latest", 403),
            ("/github.com/pkg/errors@bad/@latest", 403),
            ("/github.com/pkg/errors/@v/v1/2.zip", 403),
        ] {
            let err = validate_goproxy_path(path).expect_err(path);
            assert_eq!(err.0, expected_status, "{path}: {err:?}");
        }
    }

    #[test]
    fn gcs_redirect_validation_accepts_only_https_prod_bucket() {
        assert_eq!(
            validate_gcs_redirect(
                "https://storage.googleapis.com/proxy-golang-org-prod/github.com/pkg/errors/@v/v0.9.1.zip?X-Goog-Signature=abc"
            ),
            Ok(
                "/proxy-golang-org-prod/github.com/pkg/errors/@v/v0.9.1.zip?X-Goog-Signature=abc"
                    .into()
            )
        );
        assert_eq!(
            validate_gcs_redirect(
                "https://storage.googleapis.com:443/proxy-golang-org-prod/m/@v/v1.0.0.zip"
            ),
            Ok("/proxy-golang-org-prod/m/@v/v1.0.0.zip".into())
        );
        for bad in [
            "http://storage.googleapis.com/proxy-golang-org-prod/m.zip",
            "https://evil.example.com/proxy-golang-org-prod/m.zip",
            "https://storage.googleapis.com/attacker-bucket/m.zip",
            "https://storage.googleapis.com:8443/proxy-golang-org-prod/m.zip",
            concat!(
                "https://user",
                "@storage.googleapis.com/proxy-golang-org-prod/m.zip"
            ),
            "https://storage.googleapis.com/proxy-golang-org-prod/../other/m.zip",
            "https://storage.googleapis.com/proxy-golang-org-prod/%2e%2e/other/m.zip",
            "https://storage.googleapis.com/proxy-golang-org-prod/m.zip#frag",
            "https://storage.googleapis.com/proxy-golang-org-prod/",
            "/proxy-golang-org-prod/m.zip",
        ] {
            assert!(validate_gcs_redirect(bad).is_err(), "{bad}");
        }
    }
}
