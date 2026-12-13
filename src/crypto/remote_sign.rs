//! Remote mTLS identity: reuse a certificate whose private key lives on
//! another host (the Windows TPM/CNG identity) without exporting it.
//!
//! `cert_source = "remote"` makes the TLS stack sign every
//! `CertificateVerify` on the remote host: the message is framed over an
//! `ssh` child process running `signer-serve.ps1`, which calls
//! `ECDsaCng.SignHash` on the certificate's CNG key and returns the raw P1363
//! signature. The private key never leaves the TPM.
//!
//! The local side verifies every returned signature against the leaf public
//! key before handing it to rustls, so a broken pipe or a swapped helper makes
//! the handshake fail instead of producing an invalid certificate proof.

use anyhow::{bail, Context, Result};
use p256::pkcs8::DecodePublicKey as _;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::sign::{CertifiedKey, Signer, SigningKey, SingleCertAndKey};
use rustls::{ClientConfig, RootCertStore, SignatureAlgorithm, SignatureScheme};
use sha2::{Digest, Sha256};
use std::io::{BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;

use crate::config::schema::EnrollmentState;
use crate::crypto::server_policy::ServerCertPolicy;

const DEFAULT_SCRIPT: &str = r"C:\ProgramData\open-cisco-zta\signer-serve.ps1";
const SIGN_TIMEOUT: Duration = Duration::from_secs(5);
// TLS 1.2 signs the full handshake transcript (chain included), not the
// ~130-byte TLS 1.3 CertificateVerify input.
const MAX_MESSAGE: usize = 64 * 1024;
const MAX_SIGNATURE: usize = 256;

/// Everything needed to spawn the signing channel. Cloning shares the same
/// `RemoteSigner` (and therefore the same ssh child) through `Arc`.
#[derive(Clone, Debug)]
pub struct RemoteSignerCfg {
    ssh: SshCfg,
    cert_path: PathBuf,
    signer: Arc<Mutex<Option<Arc<RemoteSigner>>>>,
}

#[derive(Clone, Debug)]
struct SshCfg {
    target: String,
    port: u16,
    script: String,
    thumbprint: String,
}

impl RemoteSignerCfg {
    fn signer(&self) -> Arc<RemoteSigner> {
        let mut guard = self.signer.lock().unwrap_or_else(|e| e.into_inner());
        guard
            .get_or_insert_with(|| Arc::new(RemoteSigner::new(self.ssh.clone())))
            .clone()
    }
}

static CFG: OnceLock<Option<RemoteSignerCfg>> = OnceLock::new();

/// Parse `cert_source = "remote"` from an enrollment record. Returns `None`
/// for every other identity source, so existing paths are untouched.
pub fn config_from_enrollment(
    enrollment: &EnrollmentState,
    base_dir: &Path,
) -> Result<Option<RemoteSignerCfg>> {
    if enrollment.cert_source.as_deref() != Some("remote") {
        return Ok(None);
    }
    let raw = enrollment
        .remote_signer
        .as_deref()
        .context("cert_source=remote requires remote_signer (user@host:port)")?;
    let (target, port) = parse_target(raw)?;
    let thumbprint = enrollment
        .remote_signer_thumbprint
        .as_deref()
        .or(enrollment.cert_thumbprint.as_deref())
        .context("cert_source=remote requires remote_signer_thumbprint or cert_thumbprint")?;
    let thumbprint = normalized_thumbprint(thumbprint)?;
    let script = enrollment
        .remote_signer_script
        .clone()
        .unwrap_or_else(|| DEFAULT_SCRIPT.to_string());
    if script.contains('"') || script.contains('\n') || script.contains('\r') {
        bail!("remote_signer_script contains an unsupported character");
    }
    Ok(Some(RemoteSignerCfg {
        ssh: SshCfg {
            target,
            port,
            script,
            thumbprint,
        },
        cert_path: base_dir.join("client_cert.pem"),
        signer: Arc::new(Mutex::new(None)),
    }))
}

/// Process-wide initialization, called once `run`/`auth` has loaded the
/// enrollment. The cache keeps a single ssh child for mux, ConfigSync and the
/// 407 exchange.
pub fn init(enrollment: &EnrollmentState, base_dir: &Path) -> Result<()> {
    // `run` and `ConfigSync` both call this; only the first call may prewarm.
    if CFG.get().is_some() {
        return Ok(());
    }
    let cfg = config_from_enrollment(enrollment, base_dir)?;
    if let Some(cfg) = cfg.as_ref() {
        tracing::info!(
            "Using remote mTLS identity: cert {} via {}",
            cfg.cert_path.display(),
            cfg.ssh.target
        );
        // Warm one ssh child without delaying startup; a failed prewarm is
        // retried by the first handshake.
        let signer = cfg.signer();
        if let Err(e) = std::thread::Builder::new()
            .name("remote-signer-prewarm".into())
            .spawn(move || {
                if let Err(e) = signer.prewarm() {
                    tracing::warn!(
                        "remote signer prewarm failed (will retry on first handshake): {e:#}"
                    );
                }
            })
        {
            tracing::warn!("spawn remote signer prewarm thread: {e:#}");
        }
    }
    let _ = CFG.set(cfg);
    Ok(())
}

pub fn get() -> Option<&'static RemoteSignerCfg> {
    CFG.get().and_then(|cfg| cfg.as_ref())
}

// ---------------------------------------------------------------------------
// rustls identity
// ---------------------------------------------------------------------------

pub fn client_config_with_policy(
    alpn: &[u8],
    cfg: &RemoteSignerCfg,
    policy: &ServerCertPolicy,
) -> Result<ClientConfig> {
    let pem = std::fs::read_to_string(&cfg.cert_path)
        .with_context(|| format!("read remote client chain {}", cfg.cert_path.display()))?;
    let chain = pem_certificates(&pem)?;
    let leaf = chain.first().context("client certificate chain is empty")?;
    let x509 =
        openssl::x509::X509::from_der(leaf).context("parse the remote client leaf certificate")?;
    let spki = x509
        .public_key()
        .context("read the remote client public key")?
        .public_key_to_der()
        .context("encode the remote client public key")?;
    let verifying_key = p256::ecdsa::VerifyingKey::from_public_key_der(&spki)
        .context("remote client certificate is not a P-256 key")?;

    let key: Arc<dyn SigningKey> = Arc::new(RemoteSigningKey {
        signer: cfg.signer(),
        verifying_key,
    });
    let certified = SingleCertAndKey::from(CertifiedKey::new(chain, key));

    let roots = root_store()?;
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut client = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("select rustls protocol versions")?
        .with_root_certificates(roots.clone())
        .with_client_cert_resolver(Arc::new(certified));

    if !policy.is_empty() {
        let inner = rustls::client::WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .context("build WebPKI server verifier")?;
        client.dangerous().set_certificate_verifier(Arc::new(
            crate::crypto::server_policy::PolicyVerifier::new(inner, policy.clone()),
        ));
        tracing::info!(
            "Server certificate policy active: {} DN rule(s), {} pin(s)",
            policy.dn_rules.len(),
            policy.spki_pins.len()
        );
    }
    client.alpn_protocols = vec![alpn.to_vec()];
    Ok(client)
}

pub async fn connect(
    host: &str,
    tcp: TcpStream,
    alpn: &[u8],
    cfg: &RemoteSignerCfg,
) -> Result<TlsStream<TcpStream>> {
    connect_with_policy(host, tcp, alpn, cfg, &ServerCertPolicy::none()).await
}

pub async fn connect_with_policy(
    host: &str,
    tcp: TcpStream,
    alpn: &[u8],
    cfg: &RemoteSignerCfg,
    policy: &ServerCertPolicy,
) -> Result<TlsStream<TcpStream>> {
    let connector =
        tokio_rustls::TlsConnector::from(Arc::new(client_config_with_policy(alpn, cfg, policy)?));
    let server_name = ServerName::try_from(host.to_string())
        .with_context(|| format!("invalid TLS server name {host}"))?;
    connector
        .connect(server_name, tcp)
        .await
        .context("remote-identity mTLS handshake failed")
}

#[derive(Clone, Debug)]
struct RemoteSigningKey {
    signer: Arc<RemoteSigner>,
    verifying_key: p256::ecdsa::VerifyingKey,
}

impl SigningKey for RemoteSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        if !offered.contains(&SignatureScheme::ECDSA_NISTP256_SHA256) {
            return None;
        }
        Some(Box::new(self.clone()))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

impl Signer for RemoteSigningKey {
    fn sign(&self, message: &[u8]) -> std::result::Result<Vec<u8>, rustls::Error> {
        let raw = self
            .signer
            .sign(message)
            .map_err(|e| rustls::Error::General(format!("remote signer: {e:#}")))?;
        verify_and_encode(&self.verifying_key, message, &raw)
            .map_err(|e| rustls::Error::General(format!("remote signature rejected: {e:#}")))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

/// Verify the raw P1363 signature against the leaf key, then produce the DER
/// encoding rustls expects for ECDSA.
fn verify_and_encode(
    key: &p256::ecdsa::VerifyingKey,
    message: &[u8],
    raw: &[u8],
) -> Result<Vec<u8>> {
    use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
    let signature = p256::ecdsa::Signature::from_slice(raw)
        .context("remote helper returned a non-P1363 P-256 signature")?;
    let digest = Sha256::digest(message);
    key.verify_prehash(&digest, &signature)
        .context("signature does not verify with the leaf public key")?;
    Ok(signature.to_der().as_bytes().to_vec())
}

// ---------------------------------------------------------------------------
// signing channel
// ---------------------------------------------------------------------------

type Job = (Vec<u8>, Sender<std::result::Result<Vec<u8>, String>>);

#[derive(Debug)]
struct Worker {
    tx: Sender<Job>,
}

#[derive(Debug)]
struct RemoteSigner {
    ssh: SshCfg,
    worker: Mutex<Option<Worker>>,
}

impl RemoteSigner {
    fn new(ssh: SshCfg) -> Self {
        Self {
            ssh,
            worker: Mutex::new(None),
        }
    }

    fn prewarm(&self) -> Result<()> {
        let _ = self.sign(b"open-cisco-zta remote signer prewarm")?;
        Ok(())
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        let mut last_error = None;
        for attempt in 0..2 {
            let tx = self.ensure_worker()?;
            let (reply_tx, reply_rx) = mpsc::channel();
            if tx.send((message.to_vec(), reply_tx)).is_err() {
                last_error = Some(anyhow::anyhow!("remote signer worker exited"));
                self.reset();
                continue;
            }
            match reply_rx.recv_timeout(SIGN_TIMEOUT) {
                Ok(Ok(signature)) => return Ok(signature),
                Ok(Err(e)) => {
                    last_error = Some(anyhow::anyhow!(e));
                    self.reset();
                }
                Err(e) => {
                    last_error = Some(anyhow::anyhow!("remote signer timed out: {e}"));
                    self.reset();
                }
            }
            if attempt == 1 {
                break;
            }
        }
        Err(last_error.unwrap_or_else(|| anyhow::anyhow!("remote signer unavailable")))
    }

    fn ensure_worker(&self) -> Result<Sender<Job>> {
        let mut guard = self.worker.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let (tx, rx) = mpsc::channel();
            let ssh = self.ssh.clone();
            std::thread::Builder::new()
                .name("remote-signer".into())
                .spawn(move || worker_loop(ssh, rx))
                .context("spawn remote signer thread")?;
            *guard = Some(Worker { tx });
        }
        Ok(guard.as_ref().unwrap().tx.clone())
    }

    fn reset(&self) {
        // Dropping the sender ends the worker loop, which kills the child.
        *self.worker.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

fn worker_loop(ssh: SshCfg, rx: Receiver<Job>) {
    let mut child = match spawn_ssh(&ssh) {
        Ok(child) => child,
        Err(e) => {
            let msg = format!("spawn ssh: {e:#}");
            for (_, reply) in rx {
                let _ = reply.send(Err(msg.clone()));
            }
            return;
        }
    };
    let mut stdin = match child.stdin.take() {
        Some(s) => s,
        None => return,
    };
    let mut stdout = match child.stdout.take() {
        Some(s) => BufReader::new(s),
        None => return,
    };

    for (message, reply) in rx {
        let result = write_frame(&mut stdin, &message)
            .and_then(|_| read_frame(&mut stdout, MAX_SIGNATURE))
            .map_err(|e| format!("signing channel: {e}"));
        let failed = result.is_err();
        let _ = reply.send(result);
        if failed {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn spawn_ssh(ssh: &SshCfg) -> Result<Child> {
    let remote = format!(
        "powershell -NoProfile -ExecutionPolicy Bypass -File \"{}\" -Thumbprint {}",
        ssh.script, ssh.thumbprint
    );
    let child = Command::new("ssh")
        .args([
            "-p",
            &ssh.port.to_string(),
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ServerAliveInterval=10",
            "-o",
            "ServerAliveCountMax=2",
            &ssh.target,
            &remote,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("start ssh for the remote signer")?;
    Ok(child)
}

fn write_frame<W: Write>(out: &mut W, message: &[u8]) -> std::io::Result<()> {
    if message.is_empty() || message.len() > MAX_MESSAGE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("message length {}", message.len()),
        ));
    }
    out.write_all(&(message.len() as u32).to_le_bytes())?;
    out.write_all(message)?;
    out.flush()
}

fn read_frame<R: Read>(input: &mut R, max: usize) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    input.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len == 0 || len > max {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("frame length {len}"),
        ));
    }
    let mut buf = vec![0u8; len];
    input.read_exact(&mut buf)?;
    Ok(buf)
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

fn parse_target(raw: &str) -> Result<(String, u16)> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("empty remote_signer");
    }
    let (user, host_part) = match raw.rsplit_once('@') {
        Some((user, host)) => (Some(user), host),
        None => (None, raw),
    };
    let (host, port) = if let Some(rest) = host_part.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .context("unterminated '[' in remote_signer")?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().context("invalid port in remote_signer")?,
            None => 22,
        };
        (host.to_string(), port)
    } else if host_part.matches(':').count() == 1 {
        let (host, port) = host_part.rsplit_once(':').unwrap();
        (
            host.to_string(),
            port.parse::<u16>()
                .context("invalid port in remote_signer")?,
        )
    } else {
        // No port, or a bare IPv6 literal (more than one colon).
        (host_part.to_string(), 22)
    };
    if host.is_empty() {
        bail!("empty host in remote_signer");
    }
    let target = match user {
        Some(user) if !user.is_empty() => format!("{user}@{host}"),
        _ => host,
    };
    Ok((target, port))
}

/// Normalize to the SHA-1 hex form .NET compares against `X509Certificate2
/// .Thumbprint`. Spaces and colons are accepted for pasted values.
fn normalized_thumbprint(value: &str) -> Result<String> {
    let hex: String = value
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    if hex.len() != 40 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("remote signer thumbprint must be a 40-character SHA-1 hex string");
    }
    Ok(hex.to_ascii_uppercase())
}

/// Extract every `CERTIFICATE` PEM block. Used for the client chain and for
/// the system roots reported by `security find-certificate -a -p`.
fn pem_certificates(pem: &str) -> Result<Vec<CertificateDer<'static>>> {
    use base64::Engine;
    let mut out = Vec::new();
    let mut block: Option<String> = None;
    for line in pem.lines() {
        let line = line.trim();
        if line.contains("BEGIN CERTIFICATE") {
            block = Some(String::new());
        } else if line.contains("END CERTIFICATE") {
            if let Some(body) = block.take() {
                let der = base64::engine::general_purpose::STANDARD
                    .decode(body.as_bytes())
                    .context("invalid base64 in PEM certificate")?;
                out.push(CertificateDer::from(der));
            }
        } else if let Some(body) = block.as_mut() {
            body.push_str(line);
        }
    }
    Ok(out)
}

fn system_root_ders() -> Vec<Vec<u8>> {
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("security")
            .args(["find-certificate", "-a", "-p"])
            .output();
        if let Ok(output) = output {
            if let Ok(pem) = String::from_utf8(output.stdout) {
                if let Ok(certs) = pem_certificates(&pem) {
                    return certs.into_iter().map(|c| c.as_ref().to_vec()).collect();
                }
            }
        }
        Vec::new()
    }
    #[cfg(target_os = "linux")]
    {
        [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs/ca-bundle.crt",
            "/etc/ssl/cert.pem",
        ]
        .iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .flat_map(|pem| {
            pem_certificates(&pem)
                .unwrap_or_default()
                .into_iter()
                .map(|c| c.as_ref().to_vec())
                .collect::<Vec<_>>()
        })
        .collect()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        Vec::new()
    }
}

fn root_store() -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for der in system_root_ders() {
        let _ = roots.add(CertificateDer::from(der));
    }
    if roots.is_empty() {
        bail!("no trusted roots available for the remote-identity TLS stack");
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_user_host_port() {
        assert_eq!(
            parse_target("administrator@192.168.196.3:8022").unwrap(),
            ("administrator@192.168.196.3".to_string(), 8022)
        );
        assert_eq!(parse_target("host").unwrap(), ("host".to_string(), 22));
        assert_eq!(
            parse_target("user@[fd00::1]:2200").unwrap(),
            ("user@fd00::1".to_string(), 2200)
        );
        assert_eq!(
            parse_target("fd00::1").unwrap(),
            ("fd00::1".to_string(), 22)
        );
    }

    #[test]
    fn normalizes_and_rejects_bad_thumbprints() {
        assert_eq!(normalized_thumbprint(&"a".repeat(40)).unwrap(), "A".repeat(40));
        // Pasted SHA-1 values may carry grouping colons and whitespace.
        assert_eq!(
            normalized_thumbprint("a2:49 19:60").unwrap_err().to_string(),
            "remote signer thumbprint must be a 40-character SHA-1 hex string"
        );
        assert_eq!(
            normalized_thumbprint("a2:49:19:60:e9:32:63:81:62:59:c3:c4:6e:ad:f4:ea:54:ec:ce:20")
                .unwrap(),
            "A2491960E93263816259C3C46EADF4EA54ECCE20"
        );
        // .NET's Thumbprint is SHA-1 only; a 64-char SHA-256 value can never match.
        assert!(normalized_thumbprint(&"a".repeat(64)).is_err());
        assert!(normalized_thumbprint("xyz").is_err());
        assert!(normalized_thumbprint(&"g".repeat(40)).is_err());
    }

    #[test]
    fn verifies_and_der_encodes_a_p1363_signature() {
        use p256::ecdsa::signature::hazmat::PrehashSigner as _;
        let signing = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let verifying = *signing.verifying_key();
        let message = b"tls certificate verify transcript";
        let digest = Sha256::digest(message);
        let signature: p256::ecdsa::Signature = signing.sign_prehash(&digest).unwrap();
        let raw = signature.to_bytes();

        let der = verify_and_encode(&verifying, message, &raw).unwrap();
        assert!(der.starts_with(&[0x30]));
        assert_ne!(der, raw.to_vec());
        // The generic RustCrypto verifier accepts the DER form too.
        use p256::ecdsa::signature::Verifier as _;
        let parsed = p256::ecdsa::Signature::from_der(&der).unwrap();
        verifying.verify(message, &parsed).unwrap();
    }

    #[test]
    fn rejects_a_signature_over_the_wrong_message() {
        use p256::ecdsa::signature::hazmat::PrehashSigner as _;
        let signing = p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap();
        let verifying = *signing.verifying_key();
        let digest = Sha256::digest(b"other message");
        let signature: p256::ecdsa::Signature = signing.sign_prehash(&digest).unwrap();
        assert!(verify_and_encode(&verifying, b"expected message", &signature.to_bytes()).is_err());
    }

    #[test]
    fn frame_round_trip_and_bounds() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"hello").unwrap();
        let mut cursor = std::io::Cursor::new(buf);
        assert_eq!(read_frame(&mut cursor, 64).unwrap(), b"hello");

        let mut empty = Vec::new();
        assert!(write_frame(&mut empty, b"").is_err());

        // TLS 1.2 signs the whole handshake transcript; a multi-KB frame must
        // pass at the production cap.
        let large = vec![0x5au8; 4096];
        let mut frame = Vec::new();
        write_frame(&mut frame, &large).unwrap();
        let mut cursor = std::io::Cursor::new(frame);
        assert_eq!(read_frame(&mut cursor, MAX_MESSAGE).unwrap(), large);

        // A declared length above the cap must be rejected before allocating.
        let mut bad = Vec::new();
        bad.extend_from_slice(&u32::MAX.to_le_bytes());
        let mut cursor = std::io::Cursor::new(bad);
        assert!(read_frame(&mut cursor, 64).is_err());
    }

    #[test]
    fn parses_multiple_pem_blocks() {
        let one = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        let two = format!("{one}{one}");
        // Base64 "MIIB" decodes to three bytes; the parser must not merge blocks.
        let certs = pem_certificates(&two).unwrap();
        assert_eq!(certs.len(), 2);
        assert_eq!(certs[0].as_ref(), &[0x30, 0x82, 0x01]);
    }
}
