//! The proxy's TLS for header bindings: its own CA, the leaf it shows a client for a bound host, and the verified
//! connection to that host.
//!
//! Each [`Proxy`](crate::Proxy) mints its own CA when it starts: an ECDSA P-256 key that never leaves memory, and a
//! certificate that may sign leaves only (path length 0). The CA bundle a command trusts is PEM text the proxy hands
//! its host, which writes it where the command reads it: the CA's certificate, then each root the proxy trusts
//! upstream, so a client that reads only this bundle (`SSL_CERT_FILE`, `CURL_CA_BUNDLE`) still verifies a host the
//! proxy passes through. The proxy writes no file, and no key ever leaves it.
//!
//! A leaf names exactly one host, the `CONNECT` host, and is minted on first use and kept for the proxy's life. The
//! upstream side is verified against the proxy's trust store, the OS's unless the config names one, under the
//! `CONNECT` host's name.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose, SerialNumber,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, StreamOwned};

/// How long the CA and each leaf are valid: from a day before they are minted to a year after.
const LIFETIME: Duration = Duration::from_secs(365 * 24 * 60 * 60);
const SKEW: Duration = Duration::from_secs(24 * 60 * 60);

/// A proxy's CA, its bundle and its upstream verifier.
pub(crate) struct Authority {
    issuer: Issuer<'static, KeyPair>,
    provider: Arc<CryptoProvider>,
    upstream: Arc<ClientConfig>,
    bundle: String,
    leaves: Mutex<HashMap<String, Arc<ServerConfig>>>,
}

impl Authority {
    /// Mints a CA, with a bundle that carries `roots` after it. `roots` are also what an upstream certificate is
    /// verified against.
    pub(crate) fn mint(roots: &[CertificateDer<'static>]) -> io::Result<Authority> {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let key = KeyPair::generate().map_err(other)?;
        let mut params = CertificateParams::default();
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::CommonName, "toshi egress proxy CA");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        validity(&mut params);
        params.serial_number = Some(serial(&provider)?);
        let certificate = params.self_signed(&key).map_err(other)?;
        let mut store = RootCertStore::empty();
        store.add_parsable_certificates(roots.iter().cloned());
        let mut upstream = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_safe_default_protocol_versions()
            .map_err(other)?
            .with_root_certificates(store)
            .with_no_client_auth();
        upstream.alpn_protocols = vec![b"http/1.1".to_vec()];
        let mut bundle = String::new();
        for root in std::iter::once(certificate.der()).chain(roots) {
            armor(&mut bundle, root);
        }
        Ok(Authority {
            issuer: Issuer::new(params, key),
            provider,
            upstream: Arc::new(upstream),
            bundle,
            leaves: Mutex::default(),
        })
    }

    /// The CA bundle, as PEM.
    pub(crate) fn bundle(&self) -> &str {
        &self.bundle
    }

    /// The server side a client's TLS for `host` is accepted with: a leaf naming `host` alone, offering HTTP/1.1.
    pub(crate) fn server(&self, host: &str) -> io::Result<Arc<ServerConfig>> {
        let mut leaves = self.leaves.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(server) = leaves.get(host) {
            return Ok(Arc::clone(server));
        }
        let key = KeyPair::generate().map_err(other)?;
        let mut params = CertificateParams::new(vec![host.to_owned()]).map_err(other)?;
        params.distinguished_name = DistinguishedName::new();
        params.distinguished_name.push(DnType::CommonName, host);
        params.is_ca = IsCa::ExplicitNoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        params.use_authority_key_identifier_extension = true;
        validity(&mut params);
        params.serial_number = Some(serial(&self.provider)?);
        let leaf = params.signed_by(&key, &self.issuer).map_err(other)?;
        let private = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let mut server = ServerConfig::builder_with_provider(Arc::clone(&self.provider))
            .with_safe_default_protocol_versions()
            .map_err(other)?
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone()], private)
            .map_err(other)?;
        server.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server = Arc::new(server);
        leaves.insert(host.to_owned(), Arc::clone(&server));
        Ok(server)
    }

    /// A TLS connection to `host` over `tcp`, its certificate verified for `host` before this returns.
    pub(crate) fn connect(
        &self,
        host: &str,
        mut tcp: TcpStream,
    ) -> io::Result<StreamOwned<ClientConnection, TcpStream>> {
        let name = ServerName::try_from(host.to_owned()).map_err(other)?;
        let mut connection =
            ClientConnection::new(Arc::clone(&self.upstream), name).map_err(other)?;
        tcp.set_read_timeout(Some(crate::server::TIMEOUT))?;
        while connection.is_handshaking() {
            connection.complete_io(&mut tcp)?;
        }
        tcp.set_read_timeout(None)?;
        Ok(StreamOwned::new(connection, tcp))
    }
}

/// The OS trust store's roots, as `rustls-native-certs` finds them; one it can't read is left out.
pub(crate) fn native_roots() -> Vec<CertificateDer<'static>> {
    rustls_native_certs::load_native_certs().certs
}

/// A client's stream, with the bytes the proxy read past the `CONNECT` head put back in front.
pub(crate) struct Prefixed {
    prefix: io::Cursor<Vec<u8>>,
    inner: TcpStream,
}

impl Prefixed {
    pub(crate) fn new(prefix: Vec<u8>, inner: TcpStream) -> Prefixed {
        Prefixed {
            prefix: io::Cursor::new(prefix),
            inner,
        }
    }

    pub(crate) fn tcp(&self) -> &TcpStream {
        &self.inner
    }
}

impl Read for Prefixed {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.prefix.read(buf)? {
            0 => self.inner.read(buf),
            n => Ok(n),
        }
    }
}

impl Write for Prefixed {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn validity(params: &mut CertificateParams) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let epoch = rcgen::date_time_ymd(1970, 1, 1);
    params.not_before = epoch + now.saturating_sub(SKEW);
    params.not_after = epoch + now + LIFETIME;
}

/// A random positive serial number.
fn serial(provider: &CryptoProvider) -> io::Result<SerialNumber> {
    let mut bytes = [0u8; 16];
    provider
        .secure_random
        .fill(&mut bytes)
        .map_err(|_| io::Error::other("no random bytes"))?;
    bytes[0] &= 0x7f;
    bytes[0] |= 0x01;
    Ok(SerialNumber::from_slice(&bytes))
}

/// Appends `der` to `text` as a PEM `CERTIFICATE` block.
fn armor(text: &mut String, der: &[u8]) {
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    text.push_str("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        text.push_str(std::str::from_utf8(line).unwrap_or_default());
        text.push('\n');
    }
    text.push_str("-----END CERTIFICATE-----\n");
}

fn other(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(error.to_string())
}
