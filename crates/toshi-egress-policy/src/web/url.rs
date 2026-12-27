//! The `http` and `https` URL parser: WHATWG's rules where they decide the host.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Why a URL doesn't parse. The text never repeats the URL, which may carry a credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UrlParseError {
    /// The URL is empty.
    Empty,
    /// The URL holds a control character.
    ControlCharacter,
    /// The URL has no scheme.
    MissingScheme,
    /// The scheme, given in lowercase, is neither `http` nor `https`.
    UnsupportedScheme(String),
    /// The URL carries a user name or password.
    Userinfo,
    /// The port isn't a number from 1 to 65535.
    InvalidPort,
    /// The URL names no host.
    MissingHost,
    /// The bracketed host isn't an IPv6 address.
    InvalidIpv6,
    /// The host isn't ASCII.
    NonAsciiHost,
    /// The host is percent-encoded.
    PercentEncodedHost,
    /// The host holds a character a host name doesn't.
    InvalidHostCharacter,
    /// The host ends in a number but isn't an IPv4 address.
    InvalidIpv4,
    /// The host has an empty label.
    EmptyHostLabel,
}

impl UrlParseError {
    /// The error's short, stable name: `scheme` for an unsupported scheme, `malformed` for the rest.
    pub fn name(&self) -> &'static str {
        match self {
            Self::UnsupportedScheme(_) => "scheme",
            _ => "malformed",
        }
    }
}

impl fmt::Display for UrlParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Empty => "the URL is empty",
            Self::ControlCharacter => "the URL holds a control character",
            Self::MissingScheme => "the URL has no scheme",
            Self::UnsupportedScheme(scheme) => {
                return write!(f, "the URL's scheme is {scheme}, not http or https");
            }
            Self::Userinfo => "the URL carries a user name or password",
            Self::InvalidPort => "the URL's port is not a number from 1 to 65535",
            Self::MissingHost => "the URL names no host",
            Self::InvalidIpv6 => "the URL's IPv6 address doesn't parse",
            Self::NonAsciiHost => "the URL's host isn't ASCII; write it in its xn-- form",
            Self::PercentEncodedHost => "the URL's host is percent-encoded",
            Self::InvalidHostCharacter => "the URL's host holds a character a host name doesn't",
            Self::InvalidIpv4 => "the URL's host ends in a number but isn't an IPv4 address",
            Self::EmptyHostLabel => "the URL's host has an empty label",
        })
    }
}

impl std::error::Error for UrlParseError {}

/// An `http` or `https` URL as a web fetch opens it: its host normalized and its path percent-encoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedUrl {
    scheme: &'static str,
    host: String,
    port: u16,
    explicit_port: bool,
    path: String,
    query: Option<String>,
}

impl ParsedUrl {
    /// `raw` parsed. A scheme other than `http` or `https`, userinfo, an empty, percent-encoded or non-ASCII host,
    /// a bad port and a control character are refused.
    pub fn parse(raw: &str) -> Result<ParsedUrl, UrlParseError> {
        let text = raw.trim_matches(|c: char| c == ' ' || c.is_ascii_control());
        if text.is_empty() {
            return Err(UrlParseError::Empty);
        }
        if text.chars().any(char::is_control) {
            return Err(UrlParseError::ControlCharacter);
        }
        let Some((scheme, rest)) = text.split_once(':') else {
            return Err(UrlParseError::MissingScheme);
        };
        if !is_scheme(scheme) {
            return Err(UrlParseError::MissingScheme);
        }
        let scheme = scheme.to_ascii_lowercase();
        let (scheme, default_port) = match scheme.as_str() {
            "http" => ("http", 80),
            "https" => ("https", 443),
            _ => return Err(UrlParseError::UnsupportedScheme(scheme)),
        };
        // WHATWG, for a special scheme: a `\` is a `/`, and any run of slashes starts the authority.
        let rest = rest.replace('\\', "/");
        let rest = rest.trim_start_matches('/');
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        if authority.contains('@') {
            return Err(UrlParseError::Userinfo);
        }
        let (host, port) = split_port(authority)?;
        let host = parse_host(host)?;
        let (port, explicit_port) = match port {
            None => (default_port, false),
            Some(port) => {
                let port: u16 = port
                    .parse()
                    .ok()
                    .filter(|port| *port != 0)
                    .ok_or(UrlParseError::InvalidPort)?;
                (port, port != default_port)
            }
        };
        let tail = tail.split_once('#').map_or(tail, |(before, _)| before);
        let (path, query) = match tail.split_once('?') {
            Some((path, query)) => (path, Some(encode(query))),
            None => (tail, None),
        };
        Ok(ParsedUrl {
            scheme,
            host,
            port,
            explicit_port,
            path: fold_dots(&encode(path)),
            query,
        })
    }

    /// `http` or `https`.
    pub fn scheme(&self) -> &str {
        self.scheme
    }

    /// The host: lowercase, an IPv6 literal without brackets, an IPv4 address in dotted form.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port, the scheme's default where the URL names none.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// `<scheme>://<host>[:<port>]`.
    fn origin(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.explicit_port {
            format!("{}://{host}:{}", self.scheme, self.port)
        } else {
            format!("{}://{host}", self.scheme)
        }
    }

    /// `<scheme>://<host>[:<port>]<path>`, with no query.
    pub fn normalized_without_query(&self) -> String {
        format!(
            "{}{}",
            self.origin(),
            if self.path.is_empty() {
                "/"
            } else {
                &self.path
            }
        )
    }

    /// The URL a redirect's `Location` names, resolved against this one: an absolute URL, a scheme-relative
    /// `//host/path`, a root-relative `/path`, a query, or a path relative to this URL's folder.
    pub fn join(&self, location: &str) -> Result<ParsedUrl, UrlParseError> {
        let text = location.trim_matches(|c: char| c == ' ' || c.is_ascii_control());
        if text.chars().any(char::is_control) {
            return Err(UrlParseError::ControlCharacter);
        }
        let text = text.replace('\\', "/");
        if let Some((scheme, _)) = text.split_once(':')
            && is_scheme(scheme)
            && !text.starts_with('/')
        {
            return ParsedUrl::parse(&text);
        }
        if text.starts_with("//") {
            return ParsedUrl::parse(&format!("{}:{text}", self.scheme));
        }
        if text.starts_with('/') {
            return ParsedUrl::parse(&format!("{}{text}", self.origin()));
        }
        if text.is_empty() || text.starts_with('#') {
            return Ok(self.clone());
        }
        if text.starts_with('?') {
            return ParsedUrl::parse(&format!("{}{}{text}", self.origin(), self.path));
        }
        let folder = &self.path[..self.path.rfind('/').map_or(0, |at| at + 1)];
        let folder = if folder.is_empty() { "/" } else { folder };
        ParsedUrl::parse(&format!("{}{folder}{text}", self.origin()))
    }
}

impl fmt::Display for ParsedUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.origin(), self.path)?;
        if let Some(query) = &self.query {
            write!(f, "?{query}")?;
        }
        Ok(())
    }
}

/// `<scheme>` of `<scheme>:`: a letter, then letters, digits, `+`, `-` and `.`.
fn is_scheme(text: &str) -> bool {
    let mut chars = text.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// An authority's host and port.
fn split_port(authority: &str) -> Result<(&str, Option<&str>), UrlParseError> {
    let (host, port) = if authority.starts_with('[') {
        let close = authority.find(']').ok_or(UrlParseError::InvalidIpv6)?;
        let (host, rest) = authority.split_at(close + 1);
        match rest {
            "" => (host, ""),
            _ => (
                host,
                rest.strip_prefix(':').ok_or(UrlParseError::InvalidPort)?,
            ),
        }
    } else {
        authority.split_once(':').unwrap_or((authority, ""))
    };
    if !port.bytes().all(|b| b.is_ascii_digit()) {
        return Err(UrlParseError::InvalidPort);
    }
    Ok((host, (!port.is_empty()).then_some(port)))
}

/// The host of an authority, normalized.
fn parse_host(host: &str) -> Result<String, UrlParseError> {
    if host.is_empty() {
        return Err(UrlParseError::MissingHost);
    }
    if let Some(inner) = host.strip_prefix('[') {
        let inner = inner.strip_suffix(']').ok_or(UrlParseError::InvalidIpv6)?;
        let address: Ipv6Addr = inner.parse().map_err(|_| UrlParseError::InvalidIpv6)?;
        return Ok(address.to_string());
    }
    if !host.is_ascii() {
        return Err(UrlParseError::NonAsciiHost);
    }
    if host.contains('%') {
        return Err(UrlParseError::PercentEncodedHost);
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
    {
        return Err(UrlParseError::InvalidHostCharacter);
    }
    let host = host.to_ascii_lowercase();
    if ends_in_number(&host) {
        return ipv4(&host)
            .map(|address| address.to_string())
            .ok_or(UrlParseError::InvalidIpv4);
    }
    let host = host.strip_suffix('.').unwrap_or(&host);
    if host.is_empty() || host.split('.').any(str::is_empty) {
        return Err(UrlParseError::EmptyHostLabel);
    }
    Ok(host.to_owned())
}

/// WHATWG's ends-in-a-number check: the last label, a trailing empty one aside, is decimal digits or `0x` hex.
fn ends_in_number(host: &str) -> bool {
    let mut labels: Vec<&str> = host.split('.').collect();
    if labels.len() > 1 && labels.last() == Some(&"") {
        labels.pop();
    }
    let last = labels.last().copied().unwrap_or_default();
    if !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    last.strip_prefix("0x")
        .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// WHATWG's IPv4 parser: one to four parts, each decimal, octal (a leading `0`) or hex (`0x`), the last filling
/// the bytes the others leave.
fn ipv4(host: &str) -> Option<Ipv4Addr> {
    let mut parts: Vec<&str> = host.split('.').collect();
    if parts.len() > 1 && parts.last() == Some(&"") {
        parts.pop();
    }
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let numbers = parts
        .iter()
        .map(|part| ipv4_number(part))
        .collect::<Option<Vec<u64>>>()?;
    let (last, rest) = numbers.split_last()?;
    if rest.iter().any(|n| *n > 255) || *last >= 256_u64.pow(5 - u32::try_from(numbers.len()).ok()?)
    {
        return None;
    }
    let mut address = *last;
    for (index, n) in rest.iter().enumerate() {
        address += n * 256_u64.pow(3 - u32::try_from(index).ok()?);
    }
    u32::try_from(address).ok().map(Ipv4Addr::from)
}

fn ipv4_number(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    let (digits, radix) = if let Some(hex) = part.strip_prefix("0x") {
        (hex, 16)
    } else if part.len() > 1 && part.starts_with('0') {
        (&part[1..], 8)
    } else {
        (part, 10)
    };
    if digits.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(digits, radix).ok()
}

/// `text` with each byte a URL doesn't carry as itself percent-encoded: a space, a non-ASCII byte, `"`, `<`, `>`
/// and a backtick.
fn encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte > 0x20 && byte < 0x7f && !matches!(byte, b'"' | b'<' | b'>' | b'\x60') {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// A URL path with `.` and `..` segments folded, as WHATWG folds them; an empty path is `/`.
fn fold_dots(path: &str) -> String {
    let mut kept: Vec<&str> = Vec::new();
    let segments: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    let last = segments.len().saturating_sub(1);
    let mut trailing = false;
    for (index, segment) in segments.iter().enumerate() {
        match *segment {
            "." => trailing = index == last,
            ".." => {
                kept.pop();
                trailing = index == last;
            }
            segment => {
                kept.push(segment);
                trailing = false;
            }
        }
    }
    let mut folded = format!("/{}", kept.join("/"));
    if trailing && !folded.ends_with('/') {
        folded.push('/');
    }
    folded
}
