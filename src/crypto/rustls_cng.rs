//! Windows-only mTLS identity: rustls TLS stack + CNG-backed client auth.
//!
//! Windows Schannel fails against the Cisco ZPC proxy with
//! `SEC_E_DECRYPT_FAILURE` (0x80090330) while processing TLS 1.3
//! post-handshake messages, even though the same TPM-backed certificate does a
//! full mTLS round trip against a local `openssl s_server`. To bypass that
//! platform bug we drive TLS with rustls instead.
//!
//! The official Cisco Secure Client certificate's private key is TPM-protected
//! and cannot be exported into a PEM file, so client authentication is done in
//! place: the TLS `CertificateVerify` payload is hashed here and signed by the
//! CNG key handle via `NCryptSignHash`. The certificate uses an **ECC** key
//! (OID 1.2.840.10045.2.1), so no RSA padding info is used.

use anyhow::{anyhow, bail, Context, Result};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{ClientConfig, RootCertStore, SignatureAlgorithm, SignatureScheme};
use schannel::cert_context::{CertContext, PrivateKey};
use schannel::cert_store::CertStore;
use schannel::RawPointer;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::fmt;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use windows_sys::Win32::Security::Cryptography::{
    NCryptFreeObject, NCryptSignHash, NCRYPT_KEY_HANDLE,
};

/// EC curve of the ZTNA certificate. Determines the hash and the TLS
/// `SignatureScheme` used for the CertificateVerify signature.
#[derive(Clone, Copy, Debug)]
enum EcCurve {
    P256,
    P384,
    P521,
}

impl EcCurve {
    fn scheme(self) -> SignatureScheme {
        match self {
            EcCurve::P256 => SignatureScheme::ECDSA_NISTP256_SHA256,
            EcCurve::P384 => SignatureScheme::ECDSA_NISTP384_SHA384,
            EcCurve::P521 => SignatureScheme::ECDSA_NISTP521_SHA512,
        }
    }

    fn hash(self, message: &[u8]) -> Vec<u8> {
        match self {
            EcCurve::P256 => Sha256::digest(message).to_vec(),
            EcCurve::P384 => Sha384::digest(message).to_vec(),
            EcCurve::P521 => Sha512::digest(message).to_vec(),
        }
    }

    /// Length of a P1363 (raw r||s) ECDSA signature for this curve.
    fn raw_sig_len(self) -> usize {
        match self {
            EcCurve::P256 => 64,
            EcCurve::P384 => 96,
            EcCurve::P521 => 132,
        }
    }
}

/// Detect the certificate's EC curve from its SubjectPublicKeyInfo.
fn detect_curve(cert: &CertContext) -> Result<EcCurve> {
    let x = openssl::x509::X509::from_der(cert.to_der())
        .context("Failed to parse ZTNA certificate DER")?;
    let pkey = x
        .public_key()
        .context("Failed to read ZTNA certificate public key")?;
    let ec = pkey
        .ec_key()
        .context("ZTNA certificate public key is not an EC key")?;
    let name = ec
        .group()
        .curve_name()
        .and_then(|n| n.short_name().ok())
        .unwrap_or("");
    match name {
        "prime256v1" | "secp256r1" => Ok(EcCurve::P256),
        "secp384r1" => Ok(EcCurve::P384),
        "secp521r1" => Ok(EcCurve::P521),
        other => bail!("Unsupported EC curve '{}' on ZTNA certificate", other),
    }
}

/// Encode a positive integer as an ASN.1 DER INTEGER body (minimal, with a
/// leading 0x00 when the high bit is set).
fn der_integer(b: &[u8]) -> Vec<u8> {
    let mut start = 0;
    while start < b.len() && b[start] == 0 {
        start += 1;
    }
    let mut v = if start < b.len() {
        b[start..].to_vec()
    } else {
        vec![0]
    };
    if v[0] & 0x80 != 0 {
        v.insert(0, 0);
    }
    v
}

/// True when the buffer already looks like a DER `SEQUENCE { r, s }`.
fn is_der_ecdsa(sig: &[u8]) -> bool {
    if sig.len() < 2 || sig[0] != 0x30 {
        return false;
    }
    let len_byte = sig[1] as usize;
    if len_byte < 0x80 {
        sig.len() == len_byte + 2
    } else if len_byte == 0x81 && sig.len() >= 3 {
        sig.len() == sig[2] as usize + 3
    } else {
        false
    }
}

/// Convert a P1363 raw `r||s` signature into the DER SEQUENCE form that TLS
/// requires for ECDSA CertificateVerify signatures.
fn raw_ecdsa_to_der(raw: &[u8], expected: usize) -> Result<Vec<u8>> {
    if raw.len() != expected {
        bail!(
            "Unexpected CNG ECDSA signature length {} (expected {} for P1363 r||s)",
            raw.len(),
            expected
        );
    }
    let half = raw.len() / 2;
    let r = der_integer(&raw[..half]);
    let s = der_integer(&raw[half..]);
    let body_len = 2 + r.len() + 2 + s.len();

    let mut out = Vec::with_capacity(body_len + 3);
    out.push(0x30);
    if body_len < 0x80 {
        out.push(body_len as u8);
    } else {
        out.push(0x81);
        out.push(body_len as u8);
    }
    out.push(0x02);
    out.push(r.len() as u8);
    out.extend_from_slice(&r);
    out.push(0x02);
    out.push(s.len() as u8);
    out.extend_from_slice(&s);
    Ok(out)
}

/// Hash `message` with the curve's digest and sign the hash in place with the
/// CNG key. For ECC keys `NCryptSignHash` takes no padding info and `flags=0`;
/// the returned signature is normalized to DER for TLS.
fn sign_with_cng(handle: NCRYPT_KEY_HANDLE, curve: EcCurve, message: &[u8]) -> Result<Vec<u8>> {
    let hash = curve.hash(message);

    let mut buf = vec![0u8; 1024];
    let mut written: u32 = 0;
    let status = unsafe {
        NCryptSignHash(
            handle,
            std::ptr::null(),
            hash.as_ptr(),
            hash.len() as u32,
            buf.as_mut_ptr(),
            buf.len() as u32,
            &mut written,
            0,
        )
    };
    if status != 0 {
        bail!(
            "NCryptSignHash (ECDSA) failed with status 0x{:08X}",
            status as u32
        );
    }
    buf.truncate(written as usize);

    tracing::debug!(
        "CNG ECDSA signature: curve={:?} hash_len={} sig_len={} first=0x{:02X}",
        curve,
        hash.len(),
        buf.len(),
        buf.first().copied().unwrap_or(0)
    );

    if is_der_ecdsa(&buf) {
        Ok(buf)
    } else {
        raw_ecdsa_to_der(&buf, curve.raw_sig_len())
    }
}

#[derive(Debug)]
struct CngSigner {
    handle: NCRYPT_KEY_HANDLE,
    curve: EcCurve,
}

impl Signer for CngSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        sign_with_cng(self.handle, self.curve, message).map_err(|e| {
            rustls::Error::General(format!("CNG client-auth signing failed: {e:#}"))
        })
    }

    fn scheme(&self) -> SignatureScheme {
        self.curve.scheme()
    }
}

/// A rustls `SigningKey` backed by a CNG key handle (usually a TPM /
/// Platform Crypto Provider key). The handle is owned and released here.
pub struct CngSigningKey {
    handle: NCRYPT_KEY_HANDLE,
    curve: EcCurve,
    fingerprint: String,
}

impl fmt::Debug for CngSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CngSigningKey")
            .field("fingerprint", &self.fingerprint)
            .field("curve", &self.curve)
            .finish()
    }
}

impl Drop for CngSigningKey {
    fn drop(&mut self) {
        if self.handle != 0 {
            unsafe {
                NCryptFreeObject(self.handle);
            }
        }
    }
}

// CNG key handles are process-wide handles usable from any thread; rustls
// requires `SigningKey: Send + Sync`.
unsafe impl Send for CngSigningKey {}
unsafe impl Sync for CngSigningKey {}

impl SigningKey for CngSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        let scheme = self.curve.scheme();
        if offered.contains(&scheme) {
            Some(Box::new(CngSigner {
                handle: self.handle,
                curve: self.curve,
            }))
        } else {
            None
        }
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

/// Acquire the CNG private-key handle of the certificate. Ownership is
/// transferred to the caller (see `CngSigningKey::drop`).
fn acquire_cng_handle(cert: &CertContext) -> Result<NCRYPT_KEY_HANDLE> {
    let key = cert
        .private_key()
        .acquire()
        .context("Failed to acquire the private key handle of the ZTNA certificate")?;
    match key {
        PrivateKey::NcryptKey(nk) => {
            let handle = unsafe { RawPointer::as_ptr(&nk) } as usize as NCRYPT_KEY_HANDLE;
            // Prevent NcryptKey's Drop from freeing the handle before the
            // rustls configuration is done with it.
            std::mem::forget(nk);
            Ok(handle)
        }
        PrivateKey::CryptProv(_) => bail!(
            "ZTNA certificate uses a legacy CryptoAPI (CAPI) provider, not CNG; \
             in-place signing requires a CNG key handle"
        ),
    }
}

/// Build the client certificate chain (leaf + intermediates) as DER.
fn client_cert_chain(cert: &CertContext) -> Vec<CertificateDer<'static>> {
    let mut chain = vec![CertificateDer::from(cert.to_der().to_vec())];

    let mut issuer_der = openssl::x509::X509::from_der(cert.to_der())
        .ok()
        .and_then(|x| x.issuer_name().to_der().ok());

    if let Ok(store) = CertStore::open_local_machine("CA") {
        for _ in 0..4 {
            let Some(issuer) = issuer_der.clone() else { break };
            let mut next: Option<(Vec<u8>, Vec<u8>)> = None;
            for ca in store.certs() {
                let Ok(x) = openssl::x509::X509::from_der(ca.to_der()) else {
                    continue;
                };
                let Ok(subject) = x.subject_name().to_der() else {
                    continue;
                };
                if subject != issuer {
                    continue;
                }
                let Ok(next_issuer) = x.issuer_name().to_der() else {
                    continue;
                };
                if next_issuer == subject {
                    // Self-signed root: stop here, roots are not sent on the wire.
                    break;
                }
                next = Some((ca.to_der().to_vec(), next_issuer));
                break;
            }
            match next {
                Some((der, next_issuer)) => {
                    chain.push(CertificateDer::from(der));
                    issuer_der = Some(next_issuer);
                }
                None => break,
            }
        }
    }
    chain
}

/// Trust anchors: Mozilla WebPKI roots plus the Windows system root stores, so
/// the Cisco proxy chain validates the same way it did under Schannel.
fn root_store() -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    for store in [
        CertStore::open_local_machine("ROOT"),
        CertStore::open_current_user("ROOT"),
    ] {
        if let Ok(store) = store {
            for c in store.certs() {
                let _ = roots.add(CertificateDer::from(c.to_der().to_vec()));
            }
        }
    }

    if roots.len() == 0 {
        bail!("No trusted root certificates available for rustls");
    }
    Ok(roots)
}

/// Build a rustls `ClientConfig` that presents the official certificate and
/// signs client auth with its CNG key.
pub fn client_config(alpn: &[u8]) -> Result<ClientConfig> {
    client_config_with_policy(alpn, &crate::crypto::server_policy::ServerCertPolicy::none())
}

/// Same as [`client_config`], plus `certMatchPolicy` / pin enforcement on the
/// proxy's server certificate. The policy is additive: full WebPKI validation
/// (chain + hostname) always runs first, so a matching DN or a pin can never
/// make an untrusted chain acceptable.
pub fn client_config_with_policy(
    alpn: &[u8],
    policy: &crate::crypto::server_policy::ServerCertPolicy,
) -> Result<ClientConfig> {
    let cert = crate::crypto::schannel_identity::find_ztna_cert(None)?;
    let fingerprint = crate::crypto::schannel_identity::cert_fingerprint_hex(&cert);
    let curve = detect_curve(&cert)?;
    tracing::info!("ZTNA client identity: EC curve {:?}, cert {}", curve, fingerprint);
    let handle = acquire_cng_handle(&cert)?;
    let chain = client_cert_chain(&cert);
    let roots = root_store()?;

    // `with_client_auth_cert` only accepts a decodable PrivateKeyDer, so build
    // a CertifiedKey around our CNG SigningKey and install it via a resolver.
    let key: Arc<dyn SigningKey> = Arc::new(CngSigningKey {
        handle,
        curve,
        fingerprint,
    });
    let certified = SingleCertAndKey::from(CertifiedKey::new(chain, key));

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("Failed to select rustls protocol versions")?
        .with_root_certificates(roots.clone())
        .with_client_cert_resolver(Arc::new(certified));
    if !policy.is_empty() {
        // `WebPkiServerVerifier` keeps hostname verification intact; wrapping it
        // rather than replacing it is the whole point.
        let inner = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .context("build WebPKI server verifier")?;
        cfg.dangerous()
            .set_certificate_verifier(Arc::new(
                crate::crypto::server_policy::PolicyVerifier::new(inner, policy.clone()),
            ));
        tracing::info!(
            "Server certificate policy active: {} DN rule(s), {} pin(s)",
            policy.dn_rules.len(),
            policy.spki_pins.len()
        );
    }
    cfg.alpn_protocols = vec![alpn.to_vec()];
    Ok(cfg)
}

/// Verify that the store identity is usable for in-place client-auth signing.
/// Returns `(fingerprint, detail)`; a real ECDSA signature is produced (and
/// discarded) so this also exercises the CNG key handle end to end.
pub fn verify_identity() -> Result<(String, String)> {
    let cert = crate::crypto::schannel_identity::find_ztna_cert(None)?;
    let fingerprint = crate::crypto::schannel_identity::cert_fingerprint_hex(&cert);
    let curve = detect_curve(&cert)?;
    let handle = acquire_cng_handle(&cert)?;
    let key = CngSigningKey {
        handle,
        curve,
        fingerprint: fingerprint.clone(),
    };
    let sig = sign_with_cng(key.handle, curve, b"open-cisco-zta identity probe")?;
    Ok((
        fingerprint,
        format!("{:?} / {} byte DER ECDSA signature", curve, sig.len()),
    ))
}

/// Establish an async mTLS connection over an already-connected TCP stream.
pub async fn connect(host: &str, tcp: TcpStream, alpn: &[u8]) -> Result<TlsStream<TcpStream>> {
    connect_with_policy(host, tcp, alpn, &crate::crypto::server_policy::ServerCertPolicy::none())
        .await
}

/// [`connect`] with an explicit server-certificate policy.
pub async fn connect_with_policy(
    host: &str,
    tcp: TcpStream,
    alpn: &[u8],
    policy: &crate::crypto::server_policy::ServerCertPolicy,
) -> Result<TlsStream<TcpStream>> {
    let cfg = client_config_with_policy(alpn, policy)?;
    let connector = tokio_rustls::TlsConnector::from(Arc::new(cfg));
    let domain = ServerName::try_from(host.to_string())
        .map_err(|_| anyhow!("Invalid TLS server name: {host}"))?;
    connector
        .connect(domain, tcp)
        .await
        .context("rustls mTLS handshake with Cisco proxy failed")
}
