//! Installing a renewed mTLS identity back into `LocalMachine\MY`.
//!
//! `acme-renew` writes a software PEM pair (`client_cert_renewed.pem` +
//! `client_key_renewed.pem`). The data plane only ever picks identities up from
//! the certificate store (`crypto::schannel_identity`), so that pair is inert
//! until it is imported. Doing the import by hand is the one step that turns a
//! renewal window into a full outage when it is forgotten, which is why the
//! renewal supervisor drives this module.
//!
//! The import is deliberately conservative:
//!
//! 1. Every ZTNA leaf currently in the store is exported to
//!    `<config>/identity-backup/<stamp>/` with a JSON manifest, so a bad import
//!    can be recognised and unwound later. The TPM-backed private key cannot be
//!    exported, but the certificate itself is the part that gets shadowed.
//! 2. The new pair is sanity-checked (ZTNA CN, not expired, key matches cert)
//!    before anything touches the store.
//! 3. The PKCS#12 is imported with `certutil ... NoExport`, so the software key
//!    is usable but not exportable.
//! 4. The store is re-resolved through the exact path the data plane uses
//!    (`locate_ztna_cng_identity`). If it does not land on the new certificate,
//!    the import is rolled back rather than left shadowing the live identity.

// `Context` is only used inside the Windows implementation. Every function that
// calls `.context()` in this file is `#[cfg(windows)]`, and the non-Windows
// build has stub counterparts that just `bail!`, so an unconditional import
// warned as unused on Linux and macOS -- both supported targets.
#[cfg(windows)]
use anyhow::Context;
use anyhow::{bail, Result};
use std::path::{Path, PathBuf};

/// CN prefix identifying a Cisco ZTNA device certificate.
const ZTNA_CN_PREFIX: &str = "urn:cisco:sse:ztna:deviceid:";

/// One certificate backed up from the store.
#[derive(Debug, Clone, serde::Serialize)]
pub struct StoredLeaf {
    pub thumbprint: String,
    pub subject_cn: String,
    pub days_remaining: i64,
    pub file: String,
}

/// Manifest written next to a backup, so a rollback has something to read.
#[derive(Debug, Clone, serde::Serialize)]
pub struct BackupManifest {
    pub created_at: String,
    pub store: &'static str,
    /// Only public certificates are exportable; TPM-backed private keys are not.
    pub note: &'static str,
    pub leaves: Vec<StoredLeaf>,
}

#[cfg(windows)]
fn common_name(x: &openssl::x509::X509) -> Option<String> {
    x.subject_name()
        .entries()
        .find(|e| e.object().nid() == openssl::nid::Nid::COMMONNAME)
        .and_then(|e| e.data().to_string().ok())
}

#[cfg(windows)]
fn sha1_hex(der: &[u8]) -> String {
    openssl::sha::sha1(der)
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect()
}

#[cfg(windows)]
fn random_password() -> Result<String> {
    let mut buf = [0u8; 24];
    openssl::rand::rand_bytes(&mut buf).context("failed to draw a PKCS#12 password")?;
    Ok(buf.iter().map(|b| format!("{:02x}", b)).collect())
}

fn backup_stamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("{}", secs)
}

/// Removes a temporary file even when an earlier step bails out.
struct TempFile(PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Facts about a renewed pair, computed without touching the store.
#[derive(Debug, Clone)]
pub struct RenewedPair {
    pub device_id: String,
    pub days_remaining: i64,
    pub thumbprint: String,
}

/// Validates a renewed PEM pair: ZTNA CN, not expired, key matches cert.
#[cfg(windows)]
pub fn inspect_renewed_pair(cert_pem: &Path, key_pem: &Path) -> Result<RenewedPair> {
    let cert_bytes = std::fs::read(cert_pem)
        .with_context(|| format!("missing renewed certificate {:?}", cert_pem))?;
    let cert_der = crate::crypto::cert_pem_to_der(&cert_bytes)
        .with_context(|| format!("{:?} is not a PEM certificate", cert_pem))?;
    let leaf = openssl::x509::X509::from_der(&cert_der)
        .context("renewed certificate is not valid DER")?;

    let cn = leaf
        .subject_name()
        .entries()
        .find(|e| e.object().nid() == openssl::nid::Nid::COMMONNAME)
        .and_then(|e| e.data().to_string().ok())
        .context("renewed certificate has no subject CN")?;
    if !cn.starts_with(ZTNA_CN_PREFIX) {
        bail!(
            "refusing to install: subject CN {:?} is not a Cisco ZTNA device id",
            cn
        );
    }
    let device_id = cn[ZTNA_CN_PREFIX.len()..].to_string();

    let days = crate::crypto::days_until_expiry(&cert_der)?;
    if days <= 0 {
        bail!("refusing to install an already expired certificate ({days} day(s))");
    }

    let key_bytes = std::fs::read(key_pem)
        .with_context(|| format!("missing renewed private key {:?}", key_pem))?;
    let key = openssl::pkey::PKey::private_key_from_pem(&key_bytes)
        .context("renewed key is not a PEM private key")?;
    if !leaf.public_key()?.public_eq(&key) {
        bail!("renewed certificate and private key do not belong together");
    }

    Ok(RenewedPair {
        device_id,
        days_remaining: days,
        thumbprint: sha1_hex(&cert_der),
    })
}

#[cfg(not(windows))]
pub fn inspect_renewed_pair(cert_pem: &Path, key_pem: &Path) -> Result<RenewedPair> {
    let _ = (cert_pem, key_pem);
    bail!("certificate-store installation requires Windows")
}

/// Exports every ZTNA leaf in `LocalMachine\MY` to a timestamped directory.
#[cfg(windows)]
pub fn backup_store_identities(base_dir: &Path) -> Result<PathBuf> {
    use schannel::cert_store::CertStore;

    let store =
        CertStore::open_local_machine("MY").context("Failed to open LocalMachine\\MY store")?;
    let stamp = backup_stamp();
    let dir = base_dir.join("identity-backup").join(&stamp);
    std::fs::create_dir_all(&dir)
        .with_context(|| format!("failed to create backup directory {:?}", dir))?;

    let mut leaves = Vec::new();
    for cert in store.certs() {
        let der = cert.to_der();
        let x = match openssl::x509::X509::from_der(&der) {
            Ok(x) => x,
            Err(_) => continue,
        };
        let Some(cn) = common_name(&x) else { continue };
        if !cn.starts_with(ZTNA_CN_PREFIX) {
            continue;
        }
        let thumbprint = sha1_hex(&der);
        let file = format!("{}-{}.der", leaves.len(), &thumbprint[..16.min(thumbprint.len())]);
        std::fs::write(dir.join(&file), &der)
            .with_context(|| format!("failed to write backup leaf {:?}", file))?;
        leaves.push(StoredLeaf {
            thumbprint,
            subject_cn: cn,
            days_remaining: crate::crypto::days_until_expiry(&der).unwrap_or(i64::MIN),
            file,
        });
    }

    let manifest = BackupManifest {
        created_at: stamp,
        store: "LocalMachine\\MY",
        note: "public certificates only; TPM-backed private keys are not exportable",
        leaves,
    };
    std::fs::write(
        dir.join("manifest.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )
    .context("failed to write backup manifest")?;

    tracing::info!(
        "identity backup: {} ZTNA leaf/leaves saved to {:?}",
        manifest.leaves.len(),
        dir
    );
    Ok(dir)
}

#[cfg(not(windows))]
pub fn backup_store_identities(base_dir: &Path) -> Result<PathBuf> {
    let _ = base_dir;
    bail!("the Windows certificate store is only available on Windows")
}

/// Deletes a certificate from `LocalMachine\MY` by SHA-1 thumbprint.
#[cfg(windows)]
pub fn remove_from_store(thumbprint: &str) -> Result<()> {
    let out = std::process::Command::new("certutil")
        .args(["-delstore", "My", thumbprint])
        .output()
        .context("failed to run certutil -delstore")?;
    if !out.status.success() {
        bail!(
            "certutil -delstore {} failed (exit {:?}): {}",
            thumbprint,
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    tracing::warn!("identity: removed certificate {} from LocalMachine\\MY", thumbprint);
    Ok(())
}

#[cfg(not(windows))]
pub fn remove_from_store(thumbprint: &str) -> Result<()> {
    let _ = thumbprint;
    bail!("the Windows certificate store is only available on Windows")
}

/// Imports the renewed PEM pair into `LocalMachine\MY` and verifies that the
/// data plane's identity lookup now resolves to it. Returns the new thumbprint.
///
/// On any verification failure the certificate is deleted again, leaving the
/// previously active identity untouched.
#[cfg(windows)]
pub fn install_renewed_pair(cert_pem: &Path, key_pem: &Path, base_dir: &Path) -> Result<String> {
    let cert_bytes = std::fs::read(cert_pem)
        .with_context(|| format!("missing renewed certificate {:?}", cert_pem))?;
    let cert_der = crate::crypto::cert_pem_to_der(&cert_bytes)
        .with_context(|| format!("{:?} is not a PEM certificate", cert_pem))?;
    let leaf = openssl::x509::X509::from_der(&cert_der)
        .context("renewed certificate is not valid DER")?;

    let cn = common_name(&leaf).context("renewed certificate has no subject CN")?;
    if !cn.starts_with(ZTNA_CN_PREFIX) {
        bail!(
            "refusing to install: subject CN {:?} is not a Cisco ZTNA device id",
            cn
        );
    }
    let days = crate::crypto::days_until_expiry(&cert_der)?;
    if days <= 0 {
        bail!("refusing to install an already expired certificate ({days} day(s))");
    }

    let key_bytes = std::fs::read(key_pem)
        .with_context(|| format!("missing renewed private key {:?}", key_pem))?;
    let key = openssl::pkey::PKey::private_key_from_pem(&key_bytes)
        .context("renewed key is not a PEM private key")?;
    if !leaf.public_key()?.public_eq(&key) {
        bail!("renewed certificate and private key do not belong together");
    }

    let backup = backup_store_identities(base_dir)?;

    let password = random_password()?;
    let mut builder = openssl::pkcs12::Pkcs12::builder();
    builder.name(&cn);
    builder.pkey(&key);
    builder.cert(&leaf);
    let pfx_der = builder
        .build2(&password)
        .context("failed to build a PKCS#12 bundle from the renewed pair")?
        .to_der()
        .context("failed to encode the PKCS#12 bundle")?;

    let pfx_path = base_dir.join(format!("client_renewed-{}.pfx", backup_stamp()));
    std::fs::write(&pfx_path, &pfx_der)
        .with_context(|| format!("failed to stage {:?}", pfx_path))?;
    let _staged = TempFile(pfx_path.clone());

    let out = std::process::Command::new("certutil")
        .args(["-f", "-p", &password, "-importpfx", "My"])
        .arg(&pfx_path)
        .arg("NoExport")
        .output()
        .context("failed to run certutil -importpfx (is certutil.exe on PATH?)")?;
    if !out.status.success() {
        bail!(
            "certutil -importpfx failed (exit {:?}): {}{}",
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }

    let thumbprint = sha1_hex(&cert_der);
    match crate::crypto::schannel_identity::locate_ztna_cng_identity(None) {
        Ok(id) if id.leaf_der == cert_der => {
            tracing::info!(
                "identity: installed renewed certificate {} (CN {}, key provider {:?}); \
                 backup at {:?}",
                thumbprint,
                id.device_id,
                id.key_provider,
                backup
            );
            Ok(thumbprint)
        }
        Ok(id) => {
            let _ = remove_from_store(&thumbprint);
            bail!(
                "store still resolves to a different ZTNA certificate (device id {}); \
                 rolled the import back",
                id.device_id
            );
        }
        Err(e) => {
            let _ = remove_from_store(&thumbprint);
            Err(e).context(
                "imported certificate has no usable CNG key, so the data plane cannot use it; \
                 rolled the import back",
            )
        }
    }
}

#[cfg(not(windows))]
pub fn install_renewed_pair(cert_pem: &Path, key_pem: &Path, base_dir: &Path) -> Result<String> {
    let _ = (cert_pem, key_pem, base_dir);
    bail!("installing an identity into LocalMachine\\MY requires Windows")
}
