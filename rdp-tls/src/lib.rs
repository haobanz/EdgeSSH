//! One RDP TLS connection per WebAssembly instance. The RDP client handles CredSSP.
use ring::digest::{digest, SHA256};
use rustls::{
    client::{
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        Resumption,
    },
    crypto::{verify_tls12_signature, verify_tls13_signature, WebPkiSupportedAlgorithms},
    pki_types::{CertificateDer, ServerName, UnixTime},
    CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error,
    SignatureScheme,
};
use std::{
    cell::RefCell,
    io::{Read, Write},
    sync::{Arc, OnceLock},
};
use x509_cert::{der::Decode, Certificate};

const CAP: usize = 65536;
type Fingerprint = [u8; 32];

/// The user authenticates the exact RDP certificate out of band. A self-signed
/// Windows certificate need not chain to a public CA or contain a DNS SAN.
#[derive(Debug)]
struct PinnedLeaf {
    expected: Option<Fingerprint>,
    observed: OnceLock<Fingerprint>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedLeaf {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let cert = Certificate::from_der(leaf.as_ref())
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let validity = cert.tbs_certificate().validity();
        if now.as_secs() < validity.not_before.to_unix_duration().as_secs() {
            return Err(Error::InvalidCertificate(CertificateError::NotValidYet));
        }
        if now.as_secs() > validity.not_after.to_unix_duration().as_secs() {
            return Err(Error::InvalidCertificate(CertificateError::Expired));
        }

        let mut hash = [0u8; 32];
        hash.copy_from_slice(digest(&SHA256, leaf.as_ref()).as_ref());
        self.observed
            .set(hash)
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        // A probe always terminates the connection here, before any RDP credentials.
        if self.expected != Some(hash) {
            return Err(Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ServerCertVerified::assertion())
    }

    // A matching public certificate alone is insufficient: verify the peer's
    // handshake signature using the same provider as the TLS connection.
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, signed, &self.algorithms)
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, signed, &self.algorithms)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

struct Session {
    conn: ClientConnection,
    verifier: Arc<PinnedLeaf>,
    failed: bool,
}

impl Session {
    fn ready(&self) -> bool {
        !self.failed
            && !self.conn.is_handshaking()
            && self.verifier.expected.is_some()
            && self.verifier.expected.as_ref() == self.verifier.observed.get()
            && self
                .conn
                .peer_certificates()
                .is_some_and(|list| !list.is_empty())
    }
}

struct State {
    input: Box<[u8]>,
    output: Vec<u8>,
    session: Option<Session>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State {
        input: vec![0; CAP].into_boxed_slice(), output: Vec::with_capacity(CAP),
        session: None,
    });
}

#[no_mangle]
pub extern "C" fn input() -> *mut u8 {
    STATE.with(|s| s.borrow_mut().input.as_mut_ptr())
}

#[no_mangle]
pub extern "C" fn output() -> *const u8 {
    STATE.with(|s| s.borrow().output.as_ptr())
}

#[no_mangle]
pub extern "C" fn begin(n: usize, reserved: u32) -> i32 {
    if !matches!(n, 0 | 32) || reserved != 0 {
        return -1;
    }
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        if state.session.is_some() {
            return -2;
        }
        #[allow(deprecated)] // The ring provider supports the wasm32-wasip1 target.
        let provider = rustls::crypto::ring::default_provider();
        let verifier = Arc::new(PinnedLeaf {
            expected: state.input[..n].try_into().ok(),
            observed: OnceLock::new(),
            algorithms: provider.signature_verification_algorithms,
        });
        let Ok(builder) = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
        else {
            return -3;
        };
        let mut config = builder
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        // The host is bound to the approved pin by the caller. Never send a mock hostname.
        config.enable_sni = false;
        config.resumption = Resumption::disabled();
        let name = ServerName::IpAddress(std::net::Ipv4Addr::UNSPECIFIED.into());
        let Ok(conn) = ClientConnection::new(Arc::new(config), name) else {
            return -4;
        };
        state.session = Some(Session {
            conn,
            verifier,
            failed: false,
        });
        0
    })
}

#[no_mangle]
pub extern "C" fn ready() -> bool {
    STATE.with(|s| s.borrow().session.as_ref().is_some_and(Session::ready))
}

#[no_mangle]
pub extern "C" fn io(op: u32, n: usize) -> i32 {
    if n > CAP {
        return -1;
    }
    STATE.with(|state| {
        let mut state = state.borrow_mut();
        let State {
            input,
            output,
            session,
        } = &mut *state;
        let Some(session) = session.as_mut() else {
            return -2;
        };
        output.clear();
        if op == 6 {
            if let Some(hash) = session.verifier.observed.get() {
                output.extend_from_slice(hash);
            }
            return output.len() as i32;
        }
        if session.failed || (matches!(op, 2..=5) && !session.ready()) {
            return -9;
        }
        let c = &mut session.conn;
        match op {
            0 => {
                let mut src = &input[..n];
                while !src.is_empty() {
                    if !matches!(c.read_tls(&mut src), Ok(k) if k > 0) {
                        session.failed = true;
                        return -5;
                    }
                    if let Err(e) = c.process_new_packets() {
                        session.failed = true;
                        return match e {
                            Error::InvalidCertificate(
                                CertificateError::ApplicationVerificationFailure,
                            ) => -10,
                            Error::InvalidCertificate(_) => -12,
                            _ => -6,
                        };
                    }
                }
            }
            1 => {
                while c.wants_write() {
                    if !matches!(c.write_tls(output), Ok(k) if k > 0) {
                        session.failed = true;
                        return -7;
                    }
                }
            }
            2 => {
                output.resize(16384, 0);
                let m = match c.reader().read(output) {
                    Ok(k) => k,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => 0,
                    _ => return -8,
                };
                output.truncate(m);
            }
            3 => {
                let result = c.writer().write_all(&input[..n]);
                input[..n].fill(0);
                if result.is_err() {
                    return -9;
                }
            }
            4 => {
                if let Some(cert) = c.peer_certificates().and_then(|list| list.first()) {
                    output.extend_from_slice(cert.as_ref());
                }
            }
            5 => c.send_close_notify(),
            _ => return -11,
        }
        output.len() as i32
    })
}
