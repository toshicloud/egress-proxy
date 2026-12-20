//! The server name a spliced tunnel's client asks for: the SNI of its TLS ClientHello, read before a byte of the
//! tunnel goes upstream, so a tunnel opened to one host can't carry TLS for another (domain fronting).
//!
//! Only the client's direction waits: the destination's bytes flow at once, so a protocol whose server speaks first
//! (SSH, SMTP) is never held up. Bytes that aren't a TLS handshake, and a ClientHello without an SNI, go on as they
//! came; a ClientHello naming another host, or one the proxy can't read whole, closes the tunnel before it is sent.

use std::io::{self, Read};
use std::net::TcpStream;
use std::time::Duration;

use crate::domains;

/// The most of a tunnel's first bytes the proxy holds while a ClientHello arrives.
pub(super) const MAX_HELLO: usize = 16 * 1024;

/// How long the proxy waits for the rest of a ClientHello once its first byte arrived.
pub(super) const HELLO_TIMEOUT: Duration = Duration::from_secs(2);

/// The longest TLS record payload a client may send (RFC 8446 section 5.1).
const MAX_RECORD: usize = 1 << 14;

/// What the first bytes of a tunnel are.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Hello {
    /// Not a TLS handshake: the tunnel carries another protocol.
    NotTls,
    /// The start of a TLS handshake whose ClientHello hasn't all arrived.
    Partial,
    /// A whole ClientHello, with the host name its SNI names, if it has one.
    Complete(Option<String>),
    /// A TLS handshake that isn't a ClientHello the proxy can read.
    Malformed,
}

/// What `bytes`, a tunnel's first bytes from its client, are. It never panics, whatever they hold.
pub(super) fn inspect(bytes: &[u8]) -> Hello {
    match bytes {
        [] => return Hello::Partial,
        [kind, ..] if *kind != 0x16 => return Hello::NotTls,
        [_, major, ..] if *major != 0x03 => return Hello::NotTls,
        _ => {}
    }
    // A ClientHello may span records: their payloads are joined until it is whole.
    let mut handshake = Vec::new();
    let mut at = 0;
    loop {
        if let Some(found) = client_hello(&handshake) {
            return found;
        }
        let Some(header) = bytes.get(at..at + 5) else {
            return Hello::Partial;
        };
        if header[0] != 0x16 || header[1] != 0x03 {
            return Hello::Malformed;
        }
        let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
        if length == 0 || length > MAX_RECORD {
            return Hello::Malformed;
        }
        let Some(payload) = bytes.get(at + 5..at + 5 + length) else {
            return Hello::Partial;
        };
        handshake.extend_from_slice(payload);
        at += 5 + length;
    }
}

/// The ClientHello `handshake` starts with; none while it hasn't all arrived.
fn client_hello(handshake: &[u8]) -> Option<Hello> {
    let (&kind, rest) = handshake.split_first()?;
    if kind != 0x01 {
        return Some(Hello::Malformed);
    }
    let length = rest
        .get(..3)
        .map(|l| usize::from(l[0]) << 16 | usize::from(l[1]) << 8 | usize::from(l[2]))?;
    if length > MAX_HELLO {
        return Some(Hello::Malformed);
    }
    let body = rest.get(3..3 + length)?;
    Some(server_name(body).map_or(Hello::Malformed, Hello::Complete))
}

/// A reader over a ClientHello's bytes: each read is bounds-checked, and none when the bytes run out.
struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|b| usize::from(b[0]))
    }

    fn u16(&mut self) -> Option<usize> {
        self.take(2)
            .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    }

    fn vec8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(n)
    }

    fn vec16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(n)
    }
}

/// The SNI host name of a ClientHello's `body` (RFC 6066 section 3), `Some(None)` when it has no SNI, and none
/// when the body can't be read: a length past its end, trailing bytes, a second SNI extension or host name, or an
/// SNI that names no host.
fn server_name(body: &[u8]) -> Option<Option<String>> {
    let mut hello = Reader(body);
    hello.take(2 + 32)?;
    hello.vec8()?;
    hello.vec16()?;
    hello.vec8()?;
    if hello.0.is_empty() {
        return Some(None);
    }
    let mut extensions = Reader(hello.vec16()?);
    if !hello.0.is_empty() {
        return None;
    }
    let mut name = None;
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.vec16()?;
        if kind != 0 {
            continue;
        }
        if name.is_some() {
            return None;
        }
        let mut list = Reader(data);
        let mut names = Reader(list.vec16()?);
        if !list.0.is_empty() {
            return None;
        }
        let mut host = None;
        while !names.0.is_empty() {
            let kind = names.u8()?;
            let value = names.vec16()?;
            if kind != 0 {
                continue;
            }
            let text = std::str::from_utf8(value)
                .ok()
                .filter(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_graphic()))?;
            if host.replace(text.to_owned()).is_some() {
                return None;
            }
        }
        name = Some(host?);
    }
    Some(name)
}

/// The first bytes of a tunnel to `host` from `client`, after `bytes`, the ones already read: read until they show
/// whether they are a TLS ClientHello, and returned whole, to go upstream first. `Err` and nothing goes on when
/// they are a ClientHello whose SNI names another host, or the start of one that isn't whole within [`MAX_HELLO`]
/// bytes and [`HELLO_TIMEOUT`]. Until the client's first byte it waits as long as the tunnel lasts, since the
/// server may be the one to speak first.
pub(super) fn first_bytes(
    client: &mut TcpStream,
    mut bytes: Vec<u8>,
    host: &str,
) -> io::Result<Vec<u8>> {
    let refused = |why: &str| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            why.to_owned(),
        ))
    };
    let mut chunk = [0u8; 4096];
    loop {
        match inspect(&bytes) {
            Hello::NotTls | Hello::Complete(None) => break,
            Hello::Complete(Some(name)) if domains::normalize(&name) == host => break,
            Hello::Complete(Some(_)) => {
                return refused("the ClientHello names another host than the tunnel's");
            }
            Hello::Malformed => return refused("the ClientHello can't be read"),
            Hello::Partial if bytes.len() >= MAX_HELLO => {
                return refused("the ClientHello is too long");
            }
            Hello::Partial => {}
        }
        client.set_read_timeout(if bytes.is_empty() {
            None
        } else {
            Some(HELLO_TIMEOUT)
        })?;
        let want = chunk.len().min(MAX_HELLO - bytes.len());
        match client.read(&mut chunk[..want]) {
            Ok(0) if bytes.is_empty() => break,
            Ok(0) => return refused("the client closed before its ClientHello was whole"),
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    client.set_read_timeout(None)?;
    Ok(bytes)
}
