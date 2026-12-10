// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * Copyright (C) 2026, Markus Theil <theil.markus@gmail.com>
 *
 * License: see LICENSE file in root directory
 */

//! The connection to the KMIP server: TLS with the certificate of the client,
//! one request at a time, set up anew after every failure.

use crate::kmip::{self, Version};
use crate::ttlv;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

/// The port IANA registered for KMIP
pub const DEFAULT_PORT: u16 = 5696;

/// The time a connect, a write and a read may each take. A DRNG waits for
/// the source, hence short.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(1000);

#[derive(Clone, Debug)]
pub struct Config {
    /// Host name or address, the name the certificate is checked against
    pub host: String,
    pub port: u16,
    /// CA certificates in PEM, else the trust store of the system
    pub ca_file: Option<PathBuf>,
    /// Certificate chain and key of the client in PEM, both or none
    pub cert_file: Option<PathBuf>,
    pub key_file: Option<PathBuf>,
    pub version: Version,
    pub timeout: Duration,
}

#[derive(Debug)]
pub enum Error {
    /// The configuration cannot be used: no reason to try again
    Setup(String),
    Io(io::Error),
    Tls(String),
    Kmip(kmip::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Setup(e) => write!(f, "{e}"),
            Error::Io(e) => write!(f, "KMIP server: {e}"),
            Error::Tls(e) => write!(f, "TLS: {e}"),
            Error::Kmip(e) => write!(f, "{e}"),
        }
    }
}

impl Error {
    /// The negative errno the ESDM is answered with
    pub fn errno(&self) -> i32 {
        match self {
            Error::Setup(_) => -libc::EINVAL,
            Error::Io(e) => match e.kind() {
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => -libc::ETIMEDOUT,
                io::ErrorKind::ConnectionRefused => -libc::ECONNREFUSED,
                _ => -libc::EIO,
            },
            Error::Tls(_) => -libc::EACCES,
            Error::Kmip(kmip::Error::Refused { .. }) => -libc::EOPNOTSUPP,
            Error::Kmip(_) => -libc::EPROTO,
        }
    }
}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

impl From<kmip::Error> for Error {
    fn from(e: kmip::Error) -> Self {
        Error::Kmip(e)
    }
}

/// One RNG Retrieve over an established stream: the @len bytes of the server
pub fn rng_retrieve<S: Read + Write>(
    stream: &mut S,
    version: Version,
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    stream.write_all(&kmip::rng_retrieve_request(version, len)?)?;
    stream.flush()?;

    let mut header = [0u8; ttlv::HEADER_LEN];
    stream.read_exact(&mut header)?;
    let body = ttlv::value_len(&header);
    if body > kmip::MAX_RESPONSE.saturating_sub(ttlv::HEADER_LEN) {
        return Err(kmip::Error::Unexpected("response too large").into());
    }

    // The response holds the random bytes: wiped when dropped, and sized
    // once, so that no growth leaves a copy behind
    let mut message = Zeroizing::new(Vec::with_capacity(ttlv::HEADER_LEN.saturating_add(body)));
    message.extend_from_slice(&header);
    message.resize(ttlv::HEADER_LEN.saturating_add(body), 0);
    stream.read_exact(message.get_mut(ttlv::HEADER_LEN..).unwrap_or_default())?;
    Ok(kmip::rng_retrieve_response(&message, len)?)
}

type Stream = StreamOwned<ClientConnection, TcpStream>;

pub struct Client {
    config: Config,
    tls: Arc<ClientConfig>,
    name: ServerName<'static>,
    stream: Option<Stream>,
    pub connects: u64,
}

fn certificates(what: &str, file: &Path) -> Result<Vec<CertificateDer<'static>>, Error> {
    let certs = CertificateDer::pem_file_iter(file)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|e| Error::Setup(format!("{what} {}: {e}", file.display())))?;
    if certs.is_empty() {
        return Err(Error::Setup(format!(
            "{what} {}: no certificate",
            file.display()
        )));
    }
    Ok(certs)
}

/// The CA certificates of @file, else the trust store of the system
fn roots(ca_file: Option<&PathBuf>) -> Result<RootCertStore, Error> {
    let mut roots = RootCertStore::empty();
    if let Some(file) = ca_file {
        for cert in certificates("CA certificates", file)? {
            roots
                .add(cert)
                .map_err(|e| Error::Setup(format!("CA certificates: {e}")))?;
        }
    } else {
        // A certificate of the store that does not parse is skipped
        let found = rustls_native_certs::load_native_certs();
        roots.add_parsable_certificates(found.certs);
        if roots.is_empty() {
            return Err(Error::Setup(
                "no CA certificates in the trust store of the system".into(),
            ));
        }
    }
    Ok(roots)
}

impl Client {
    /// Load the certificates and the key; the server is contacted on demand
    pub fn new(config: Config) -> Result<Client, Error> {
        let tls = |e: rustls::Error| Error::Setup(format!("TLS: {e}"));

        // The key with its certificate first: wrong options are reported
        // before a file is read
        let identity = match (&config.cert_file, &config.key_file) {
            (Some(cert), Some(key)) => Some((
                certificates("client certificate", cert)?,
                PrivateKeyDer::from_pem_file(key)
                    .map_err(|e| Error::Setup(format!("client key {}: {e}", key.display())))?,
            )),
            (None, None) => None,
            _ => {
                return Err(Error::Setup(
                    "a client certificate takes its key, and the reverse".into(),
                ));
            }
        };

        // The provider is named: nothing installs a default for the process.
        // TLS 1.2 and 1.3, nothing older exists in rustls.
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(tls)?
            .with_root_certificates(roots(config.ca_file.as_ref())?);
        let tls_config = match identity {
            Some((chain, key)) => builder.with_client_auth_cert(chain, key).map_err(tls)?,
            None => builder.with_no_client_auth(),
        };

        let name = ServerName::try_from(config.host.clone())
            .map_err(|e| Error::Setup(format!("server name {}: {e}", config.host)))?;

        Ok(Client {
            config,
            tls: Arc::new(tls_config),
            name,
            stream: None,
            connects: 0,
        })
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn connected(&self) -> bool {
        self.stream.is_some()
    }

    fn connect(&mut self) -> Result<(), Error> {
        let timeout = self.config.timeout;
        let mut last = io::Error::new(io::ErrorKind::NotFound, "no address of the KMIP server");

        // The resolver has no timeout of its own: name the server by address
        // where that matters
        for addr in (self.config.host.as_str(), self.config.port).to_socket_addrs()? {
            let tcp = match TcpStream::connect_timeout(&addr, timeout) {
                Ok(tcp) => tcp,
                Err(e) => {
                    last = e;
                    continue;
                }
            };
            tcp.set_read_timeout(Some(timeout))?;
            tcp.set_write_timeout(Some(timeout))?;
            tcp.set_nodelay(true)?;

            let mut tcp = tcp;
            let mut conn = ClientConnection::new(self.tls.clone(), self.name.clone())
                .map_err(|e| Error::Tls(e.to_string()))?;
            // The handshake here and not with the first request: it checks
            // the certificate of the server against the CA and the host, and
            // its failure is no failure of the transport
            while conn.is_handshaking() {
                conn.complete_io(&mut tcp).map_err(|e| {
                    match e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
                        Some(e) => Error::Tls(e.to_string()),
                        None => Error::Io(e),
                    }
                })?;
            }
            self.stream = Some(StreamOwned::new(conn, tcp));
            self.connects = self.connects.saturating_add(1);
            return Ok(());
        }

        Err(last.into())
    }

    /// @len bytes of the RNG of the server, 1 to `kmip::MAX_DATA`
    ///
    /// # Errors
    ///
    /// The server cannot be reached, is not the one of the certificates, or
    /// does not answer with @len bytes.
    pub fn rng_retrieve(&mut self, len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        let kept = self.stream.is_some();

        match self.request(len) {
            // The server or a firewall may have closed a connection kept
            // since the last request: once more on a new one
            Err(Error::Io(_)) if kept => self.request(len),
            ret => ret,
        }
    }

    fn request(&mut self, len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        if self.stream.is_none() {
            self.connect()?;
        }
        let version = self.config.version;
        let Some(stream) = self.stream.as_mut() else {
            return Err(io::Error::from(io::ErrorKind::NotConnected).into());
        };

        let ret = rng_retrieve(stream, version, len);
        if ret.is_err() {
            // Whatever is left of the response is no answer to the next request
            self.stream = None;
        }
        ret
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::kmip::tests::response;
    use std::io::Cursor;

    /// A stream answering with @rsp, keeping what was written
    struct Peer {
        rsp: Cursor<Vec<u8>>,
        written: Vec<u8>,
    }

    impl Read for Peer {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.rsp.read(buf)
        }
    }

    impl Write for Peer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn peer(rsp: Vec<u8>) -> Peer {
        Peer {
            rsp: Cursor::new(rsp),
            written: Vec::new(),
        }
    }

    #[test]
    fn retrieve() {
        let data: Vec<u8> = (0..64).collect();
        let mut p = peer(response(0, 0x25, Some(&data)));
        assert_eq!(*rng_retrieve(&mut p, Version::DEFAULT, 64).unwrap(), data);
        assert_eq!(
            p.written,
            *kmip::rng_retrieve_request(Version::DEFAULT, 64).unwrap()
        );
    }

    #[test]
    fn short_response() {
        let mut rsp = response(0, 0x25, Some(&[7u8; 64]));
        rsp.truncate(rsp.len() - 8);
        let err = rng_retrieve(&mut peer(rsp), Version::DEFAULT, 64).unwrap_err();
        assert_eq!(err.errno(), -libc::EIO);
    }

    #[test]
    fn oversized_response() {
        let rsp = vec![0x42, 0x00, 0x7b, 0x01, 0x7f, 0xff, 0xff, 0xf8];
        let err = rng_retrieve(&mut peer(rsp), Version::DEFAULT, 64).unwrap_err();
        assert_eq!(err.errno(), -libc::EPROTO);
    }

    #[test]
    fn refused() {
        let rsp = response(1, 0x25, None);
        let err = rng_retrieve(&mut peer(rsp), Version::DEFAULT, 64).unwrap_err();
        assert_eq!(err.errno(), -libc::EOPNOTSUPP);
    }

    #[test]
    fn certificate_without_key() {
        let config = Config {
            host: "localhost".into(),
            port: DEFAULT_PORT,
            ca_file: None,
            cert_file: Some("/nonexistent/cert.pem".into()),
            key_file: None,
            version: Version::DEFAULT,
            timeout: DEFAULT_TIMEOUT,
        };
        assert!(matches!(Client::new(config), Err(Error::Setup(_))));
    }
}
