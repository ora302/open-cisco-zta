pub mod acme;
pub mod dpop;
pub mod remote_sign;
#[cfg(target_os = "windows")]
pub mod schannel_identity;
#[cfg(target_os = "windows")]
pub mod rustls_cng;
#[cfg(target_os = "macos")]
pub mod keychain;
pub mod server_policy;
#[cfg(target_os = "windows")]
pub mod tpm_sign;
#[cfg(target_os = "windows")]
pub mod cng_sign;

use anyhow::{Context, Result};
#[cfg(target_os = "linux")]
use anyhow::bail;
#[cfg(target_os = "linux")]
use foreign_types::ForeignType;
#[cfg(target_os = "linux")]
use openssl::pkey::{PKey, Private};
use openssl::ssl::{SslConnector, SslFiletype, SslMethod, SslVerifyMode};
#[cfg(target_os = "linux")]
use openssl::ssl::SslConnectorBuilder;
#[cfg(target_os = "linux")]
use sha2::{Digest, Sha256};
#[cfg(target_os = "linux")]
use std::ffi::{c_char, c_int, c_uchar, c_ulong, c_void, CString};
use std::fs;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::process::Command;
#[cfg(target_os = "linux")]
use std::sync::OnceLock;

#[cfg(target_os = "linux")]
static PKCS11_PROVIDERS_INIT: OnceLock<bool> = OnceLock::new();

#[cfg(target_os = "linux")]
extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}

#[cfg(target_os = "linux")]
const RTLD_NOW: c_int = 2;
#[cfg(target_os = "linux")]
const RTLD_LOCAL: c_int = 0;

#[cfg(target_os = "linux")]
#[link(name = "crypto")]
extern "C" {
    fn OSSL_STORE_open(
        uri: *const c_char,
        ui_method: *const c_void,
        ui_data: *mut c_void,
        post_process: *const c_void,
        post_process_data: *mut c_void,
    ) -> *mut c_void;
    fn OSSL_STORE_load(ctx: *mut c_void) -> *mut c_void;
    fn OSSL_STORE_INFO_get_type(info: *const c_void) -> c_int;
    fn OSSL_STORE_INFO_get1_PKEY(info: *const c_void) -> *mut c_void;
    fn OSSL_STORE_INFO_free(info: *mut c_void);
    fn OSSL_STORE_eof(ctx: *mut c_void) -> c_int;
    fn OSSL_STORE_close(ctx: *mut c_void) -> c_int;
}

#[cfg(target_os = "linux")]
const OSSL_STORE_INFO_PKEY: c_int = 4;

/// Type-erased async IO stream used to unify the OpenSSL, rustls and Schannel
/// TLS backends. `tokio_openssl::SslStream`, `tokio_rustls::client::TlsStream`
/// and `tokio_schannel::TlsStream` all implement
/// `AsyncRead + AsyncWrite + Send + Unpin`.
pub trait AsyncIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> AsyncIo for T {}

pub struct TlsConfig {
    pub cert_path: Option<std::path::PathBuf>,
    pub key_path: Option<std::path::PathBuf>,
    pub alpn_protocols: Vec<u8>,
    /// Additive server-certificate policy from `ztnaConfig`
    /// (`certMatchPolicy` + `trusted_cert_pins`). Empty means plain WebPKI.
    pub server_policy: crate::crypto::server_policy::ServerCertPolicy,
}

impl TlsConfig {
    pub fn for_h2(cert_path: Option<&Path>, key_path: Option<&Path>) -> Self {
        Self {
            cert_path: cert_path.map(|p| p.to_path_buf()),
            key_path: key_path.map(|p| p.to_path_buf()),
            alpn_protocols: b"\x02h2".to_vec(),
            server_policy: crate::crypto::server_policy::ServerCertPolicy::none(),
        }
    }

    pub fn for_http1(cert_path: Option<&Path>, key_path: Option<&Path>) -> Self {
        Self {
            cert_path: cert_path.map(|p| p.to_path_buf()),
            key_path: key_path.map(|p| p.to_path_buf()),
            alpn_protocols: b"\x08http/1.1".to_vec(),
            server_policy: crate::crypto::server_policy::ServerCertPolicy::none(),
        }
    }

    /// Attach the proxy's additive server-certificate policy. Used by every
    /// caller that terminates TLS through the OpenSSL backend.
    pub fn with_server_policy(
        mut self,
        policy: crate::crypto::server_policy::ServerCertPolicy,
    ) -> Self {
        self.server_policy = policy;
        self
    }
}

/// Unseals `/opt/.cisco/certificates/pkcs11/keystoreblob.bin` via TPM2 and derives
/// the 32-byte raw PKCS#11 user PIN exactly as `csc_zta_agent` (`Pkcs11KeyStore::getLoginPins`) does:
///   master_pin = SHA256(tpm_secret)
///   user_pin   = SHA256(master_pin || b"system")
#[cfg(target_os = "linux")]
fn derive_cisco_tpm_user_pin(store_dir: &Path) -> Result<[u8; 32]> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    let blob_path = Path::new("/opt/.cisco/certificates/pkcs11/keystoreblob.bin");
    let blob = fs::read(blob_path)
        .with_context(|| format!("Failed to read {:?}", blob_path))?;
    if blob.len() < 4 {
        bail!("keystoreblob.bin is too short ({} bytes)", blob.len());
    }

    let priv_len = u16::from_be_bytes([blob[0], blob[1]]) as usize;
    let split_idx = 2 + priv_len;
    if blob.len() <= split_idx {
        bail!(
            "Invalid TPM2B_PRIVATE length {} in keystoreblob.bin (total {})",
            priv_len,
            blob.len()
        );
    }

    let tpm2b_priv = &blob[..split_idx];
    let tpm2b_pub = &blob[split_idx..];

    let _ = fs::create_dir_all(store_dir);
    let work_dir = store_dir.join(format!(
        ".tpm_work_{}_{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&work_dir)
        .with_context(|| format!("Failed to create private TPM work dir {:?}", work_dir))?;

    struct WorkDirGuard(std::path::PathBuf);
    impl Drop for WorkDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _guard = WorkDirGuard(work_dir.clone());

    let priv_file = work_dir.join("ks.priv");
    let pub_file = work_dir.join("ks.pub");
    let ctx_file = work_dir.join("ks.ctx");
    let prim_file = work_dir.join("prim.ctx");

    {
        use std::io::Write;
        let mut f_priv = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&priv_file)?;
        f_priv.write_all(tpm2b_priv)?;

        let mut f_pub = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pub_file)?;
        f_pub.write_all(tpm2b_pub)?;
    }

    // First try loading under persistent handle 0x81000001
    let mut loaded = Command::new("/usr/bin/tpm2_load")
        .args([
            "-T",
            "device:/dev/tpmrm0",
            "-C",
            "0x81000001",
            "-u",
        ])
        .arg(&pub_file)
        .arg("-r")
        .arg(&priv_file)
        .arg("-c")
        .arg(&ctx_file)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !loaded {
        // Fallback: recreate the standard TPM2 Owner Primary Key (rsa2048:aes128cfb)
        let prim_ok = Command::new("/usr/bin/tpm2_createprimary")
            .args([
                "-T",
                "device:/dev/tpmrm0",
                "-C",
                "o",
                "-g",
                "sha256",
                "-G",
                "rsa2048:aes128cfb",
                "-a",
                "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|noda|restricted|decrypt",
                "-c",
            ])
            .arg(&prim_file)
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);

        if prim_ok {
            loaded = Command::new("/usr/bin/tpm2_load")
                .args(["-T", "device:/dev/tpmrm0", "-C"])
                .arg(&prim_file)
                .arg("-u")
                .arg(&pub_file)
                .arg("-r")
                .arg(&priv_file)
                .arg("-c")
                .arg(&ctx_file)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
        }
    }

    if !loaded {
        bail!("tpm2_load failed to load keystoreblob.bin");
    }

    let unseal_out = Command::new("/usr/bin/tpm2_unseal")
        .args(["-T", "device:/dev/tpmrm0", "-c"])
        .arg(&ctx_file)
        .output()
        .context("Failed to execute tpm2_unseal")?;

    if !unseal_out.status.success() {
        bail!(
            "tpm2_unseal failed: {}",
            String::from_utf8_lossy(&unseal_out.stderr)
        );
    }

    let tpm_secret = unseal_out.stdout;
    if tpm_secret.len() != 32 {
        bail!(
            "Unexpected unsealed TPM secret length: {} (expected 32)",
            tpm_secret.len()
        );
    }

    // Derive master_pin = SHA256(tpm_secret)
    let master_pin = Sha256::digest(&tpm_secret);

    // Derive user_pin = SHA256(master_pin || b"system")
    let mut hasher = Sha256::new();
    hasher.update(master_pin);
    hasher.update(b"system");
    let user_pin_digest = hasher.finalize();

    let mut user_pin = [0u8; 32];
    user_pin.copy_from_slice(&user_pin_digest);
    Ok(user_pin)
}

/// Ensures our isolated copy of `tpm2_pkcs11.sqlite3` in `store_dir` has an ASCII-safe PIN
/// (`"openzta"`) so OpenSSL's `pkcs11-provider` can log in via RFC 7512 `?pin-value=openzta`.
/// Never touches `/opt/.cisco/`.
#[cfg(target_os = "linux")]
fn ensure_local_pkcs11_pin(store_dir: &Path, tpm_lib: &Path) -> Result<()> {
    let marker = store_dir.join(".pin_initialized");
    if marker.exists() {
        return Ok(());
    }

    let user_pin = derive_cisco_tpm_user_pin(store_dir)
        .context("Failed to derive TPM2 PKCS#11 user PIN from keystoreblob.bin")?;

    let lib_cstr = CString::new(tpm_lib.to_string_lossy().as_bytes())?;
    unsafe {
        let handle = dlopen(lib_cstr.as_ptr(), RTLD_NOW | RTLD_LOCAL);
        if handle.is_null() {
            bail!("dlopen({:?}) failed", tpm_lib);
        }

        type CInitializeFn = unsafe extern "C" fn(*mut c_void) -> c_ulong;
        type CGetSlotListFn =
            unsafe extern "C" fn(c_uchar, *mut c_ulong, *mut c_ulong) -> c_ulong;
        type COpenSessionFn = unsafe extern "C" fn(
            c_ulong,
            c_ulong,
            *mut c_void,
            *const c_void,
            *mut c_ulong,
        ) -> c_ulong;
        type CSetPinFn = unsafe extern "C" fn(
            c_ulong,
            *const c_uchar,
            c_ulong,
            *const c_uchar,
            c_ulong,
        ) -> c_ulong;
        type CCloseSessionFn = unsafe extern "C" fn(c_ulong) -> c_ulong;
        type CFinalizeFn = unsafe extern "C" fn(*mut c_void) -> c_ulong;

        let sym_init = dlsym(handle, c"C_Initialize".as_ptr());
        let sym_slots = dlsym(handle, c"C_GetSlotList".as_ptr());
        let sym_open = dlsym(handle, c"C_OpenSession".as_ptr());
        let sym_set_pin = dlsym(handle, c"C_SetPIN".as_ptr());
        let sym_close = dlsym(handle, c"C_CloseSession".as_ptr());
        let sym_fin = dlsym(handle, c"C_Finalize".as_ptr());

        if sym_init.is_null()
            || sym_slots.is_null()
            || sym_open.is_null()
            || sym_set_pin.is_null()
            || sym_close.is_null()
            || sym_fin.is_null()
        {
            bail!("Missing required PKCS#11 symbols in {:?}", tpm_lib);
        }

        let c_init: CInitializeFn = std::mem::transmute(sym_init);
        let c_slots: CGetSlotListFn = std::mem::transmute(sym_slots);
        let c_open: COpenSessionFn = std::mem::transmute(sym_open);
        let c_set_pin: CSetPinFn = std::mem::transmute(sym_set_pin);
        let c_close: CCloseSessionFn = std::mem::transmute(sym_close);
        let c_fin: CFinalizeFn = std::mem::transmute(sym_fin);

        let rv = c_init(std::ptr::null_mut());
        // 0 = CKR_OK, 0x191 = CKR_CRYPTOKI_ALREADY_INITIALIZED
        if rv != 0 && rv != 0x191 {
            bail!("C_Initialize failed with CKR 0x{:x}", rv);
        }

        let mut slots = [0 as c_ulong; 8];
        let mut count: c_ulong = 8;
        let rv = c_slots(1, slots.as_mut_ptr(), &mut count);
        if rv != 0 || count == 0 {
            let _ = c_fin(std::ptr::null_mut());
            bail!("C_GetSlotList failed (rv=0x{:x}, count={})", rv, count);
        }

        let mut session: c_ulong = 0;
        // CKF_SERIAL_SESSION (0x04) | CKF_RW_SESSION (0x02) = 0x06
        let rv = c_open(
            slots[0],
            0x06,
            std::ptr::null_mut(),
            std::ptr::null(),
            &mut session,
        );
        if rv != 0 {
            let _ = c_fin(std::ptr::null_mut());
            bail!("C_OpenSession failed with CKR 0x{:x}", rv);
        }

        let new_pin = b"openzta";
        let rv = c_set_pin(
            session,
            user_pin.as_ptr(),
            user_pin.len() as c_ulong,
            new_pin.as_ptr(),
            new_pin.len() as c_ulong,
        );

        let _ = c_close(session);
        let _ = c_fin(std::ptr::null_mut());

        if rv != 0 {
            // Note: if the PIN on our local sqlite3 copy was already updated to "openzta",
            // C_SetPIN with the old raw pin returns CKR_PIN_INCORRECT (0xa0).
            tracing::debug!(
                "C_SetPIN returned 0x{:x} (local sqlite3 copy may already use 'openzta' PIN)",
                rv
            );
        } else {
            tracing::info!(
                "Successfully initialized local PKCS#11 token PIN in {:?}",
                store_dir
            );
        }
        let _ = fs::write(&marker, b"ok\n");
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn load_private_key_via_ossl_store(builder: &mut SslConnectorBuilder, uri: &str) -> Result<()> {
    let c_uri = CString::new(uri)?;
    unsafe {
        let store_ctx = OSSL_STORE_open(
            c_uri.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null_mut(),
        );
        if store_ctx.is_null() {
            let err = openssl::error::ErrorStack::get();
            bail!("OSSL_STORE_open failed for URI '{}': {}", uri, err);
        }

        let mut found_pkey: *mut c_void = std::ptr::null_mut();
        while OSSL_STORE_eof(store_ctx) == 0 {
            let info = OSSL_STORE_load(store_ctx);
            if info.is_null() {
                break;
            }
            let info_type = OSSL_STORE_INFO_get_type(info);
            if info_type == OSSL_STORE_INFO_PKEY {
                found_pkey = OSSL_STORE_INFO_get1_PKEY(info);
                OSSL_STORE_INFO_free(info);
                break;
            }
            OSSL_STORE_INFO_free(info);
        }
        let _ = OSSL_STORE_close(store_ctx);

        if found_pkey.is_null() {
            let err = openssl::error::ErrorStack::get();
            bail!("No EVP_PKEY found in OSSL_STORE for URI '{}': {}", uri, err);
        }

        let pkey: PKey<Private> = PKey::from_ptr(found_pkey as *mut _);
        builder
            .set_private_key(&pkey)
            .context("SSL_CTX_use_PrivateKey failed")?;
        builder
            .check_private_key()
            .context("SSL_CTX_check_private_key failed (key does not match client cert)")?;
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn load_windows_root_certs(builder: &mut openssl::ssl::SslConnectorBuilder) {
    use schannel::cert_store::CertStore;

    let stores = [
        CertStore::open_current_user("ROOT"),
        CertStore::open_local_machine("ROOT"),
    ];
    for store in stores.into_iter().flatten() {
        for cert in store.certs() {
            if let Ok(x509) = openssl::x509::X509::from_der(cert.to_der()) {
                let _ = builder.cert_store_mut().add_cert(x509);
            }
        }
    }
}

pub fn create_ssl_connector(config: &TlsConfig) -> Result<SslConnector> {
    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .context("Failed to create OpenSSL SslConnector builder")?;

    if !config.server_policy.is_empty() {
        install_server_cert_policy(&mut builder, &config.server_policy);
    }

    // Enable TLS 1.2 and TLS 1.3
    builder.set_min_proto_version(Some(openssl::ssl::SslVersion::TLS1_2))?;
    builder.set_max_proto_version(Some(openssl::ssl::SslVersion::TLS1_3))?;

    // Set ALPN
    if !config.alpn_protocols.is_empty() {
        builder
            .set_alpn_protos(&config.alpn_protocols)
            .context("Failed to set ALPN protocols")?;
    }

    // Load custom Cisco CA if available
    let cisco_ca_dir = Path::new("/opt/.cisco/certificates/ca");
    if cisco_ca_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(cisco_ca_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().and_then(|s| s.to_str()) == Some("pem") {
                    if let Ok(pem_bytes) = fs::read(&path) {
                        if let Ok(cert) = openssl::x509::X509::from_pem(&pem_bytes) {
                            let _ = builder.cert_store_mut().add_cert(cert);
                        }
                    }
                }
            }
        }
    }

    // The statically linked OpenSSL has no default trust roots on Windows: use the system store
    #[cfg(target_os = "windows")]
    load_windows_root_certs(&mut builder);

    // macOS: prefer the identity sealed in the Keychain. Any failure is
    // non-fatal and falls back to the PEM files written by enrollment.
    #[cfg(target_os = "macos")]
    #[allow(unused_assignments)]
    let mut key_loaded = match crate::crypto::keychain::load() {
        Ok(Some((cert_pem, key_pem))) => {
            let result = (|| -> Result<()> {
                let certs = openssl::x509::X509::stack_from_pem(cert_pem.as_bytes())
                    .context("Failed to parse Keychain certificate chain")?;
                if let Some(leaf) = certs.first() {
                    builder.set_certificate(leaf)?;
                    for ca in certs.iter().skip(1) {
                        builder.add_extra_chain_cert(ca.clone())?;
                    }
                }
                let pkey = openssl::pkey::PKey::private_key_from_pem(key_pem.as_bytes())
                    .context("Failed to parse Keychain private key")?;
                builder.set_private_key(&pkey)?;
                Ok(())
            })();
            match result {
                Ok(()) => {
                    tracing::info!("Loaded client identity from macOS Keychain");
                    true
                }
                Err(e) => {
                    tracing::warn!("Could not use Keychain identity ({:?}); falling back to PEM files", e);
                    false
                }
            }
        }
        Ok(None) => false,
        Err(e) => {
            tracing::warn!("Could not read Keychain identity ({:?}); falling back to PEM files", e);
            false
        }
    };
    #[cfg(not(target_os = "macos"))]
    #[allow(unused_mut, unused_assignments)]
    let mut key_loaded = false;

    // Load Client Certificate Chain (Leaf + Intermediate CA)
    if !key_loaded {
        if let Some(ref cert_path) = config.cert_path {
            if cert_path.exists() {
                builder
                    .set_certificate_chain_file(cert_path)
                    .with_context(|| {
                        format!("Failed to load client certificate chain from {:?}", cert_path)
                    })?;
                tracing::info!("Loaded client certificate chain from {:?}", cert_path);
            }
        }
    }

    // Load Client Key. On macOS a successfully loaded Keychain identity is a
    // complete cert+key pair; overwriting its key with a PEM file (which may
    // belong to a newer renewal) would pair the old Keychain leaf with a new
    // private key and break the handshake. Keep the previously computed
    // `key_loaded` flag instead of shadowing it.
    if !key_loaded {
        if let Some(ref key_path) = config.key_path {
            if key_path.exists() {
                builder
                    .set_private_key_file(key_path, SslFiletype::PEM)
                    .with_context(|| format!("Failed to load client private key from {:?}", key_path))?;
                tracing::info!("Loaded client private key from {:?}", key_path);
                #[cfg(target_os = "linux")]
                {
                    key_loaded = true;
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    if !key_loaded {
        let store_dir = config
            .key_path
            .as_deref()
            .and_then(|p| p.parent())
            .or_else(|| config.cert_path.as_deref().and_then(|p| p.parent()))
            .map(|p| p.to_path_buf())
            .unwrap_or_else(crate::config::ConfigManager::default_dir);

        let tpm_lib = store_dir.join("libtpm2_pkcs11.so");
        if tpm_lib.exists() {
            PKCS11_PROVIDERS_INIT.get_or_init(|| {
                std::env::set_var("PKCS11_PROVIDER_MODULE", &tpm_lib);
                std::env::set_var("TPM2_PKCS11_TCTI", "device:/dev/tpmrm0");
                if store_dir.join("tpm2_pkcs11.sqlite3").exists() {
                    std::env::set_var("TPM2_PKCS11_STORE", &store_dir);
                } else {
                    std::env::set_var("TPM2_PKCS11_STORE", "/opt/.cisco/certificates/pkcs11");
                }

                if let Err(e) = ensure_local_pkcs11_pin(&store_dir, &tpm_lib) {
                    tracing::warn!("Could not initialize local TPM2 PKCS#11 PIN: {:?}", e);
                }

                match openssl::provider::Provider::try_load(None, "default", true) {
                    Ok(p) => std::mem::forget(p),
                    Err(e) => tracing::warn!("Failed to load OpenSSL default provider: {:?}", e),
                }
                match openssl::provider::Provider::try_load(None, "pkcs11", true) {
                    Ok(p) => {
                        std::mem::forget(p);
                        tracing::info!("Loaded OpenSSL 3 pkcs11 provider (kept alive)");
                    }
                    Err(e) => tracing::warn!("Failed to load OpenSSL pkcs11 provider: {:?}", e),
                }
                true
            });

            let uris = [
                "pkcs11:token=com.cisco.secureclient.token;object=com.cisco.secureclient.privatekey;type=private?pin-value=openzta",
                "pkcs11:object=com.cisco.secureclient.privatekey;type=private?pin-value=openzta",
            ];

            for uri in uris {
                match load_private_key_via_ossl_store(&mut builder, uri) {
                    Ok(()) => {
                        tracing::info!(
                            "Loaded and verified TPM2 PKCS#11 client private key via OSSL_STORE"
                        );
                        key_loaded = true;
                        break;
                    }
                    Err(e) => {
                        tracing::warn!("OSSL_STORE key load attempt failed: {:?}", e);
                    }
                }
            }

            if !key_loaded {
                tracing::error!(
                    "Failed to load client private key from TPM2 PKCS#11 store! mTLS will fail."
                );
            }
        }
    }

    Ok(builder.build())
}

/// Install the additive `certMatchPolicy` / `trusted_cert_pins` check on an
/// OpenSSL connector builder. OpenSSL performs chain + hostname validation
/// first (`preverify_ok`); only a successful result reaches the leaf policy.
/// This is the OpenSSL twin of `server_policy::PolicyVerifier` on rustls.
///
/// Kept as a free function so the handshake tests can add their own test root
/// to the builder and exercise the exact callback `create_ssl_connector` uses.
fn install_server_cert_policy(
    builder: &mut openssl::ssl::SslConnectorBuilder,
    policy: &crate::crypto::server_policy::ServerCertPolicy,
) {
    let policy = policy.clone();
    tracing::info!(
        "Server certificate policy active on OpenSSL backend: {} DN rule(s), {} pin(s)",
        policy.dn_rules.len(),
        policy.spki_pins.len()
    );
    builder.set_verify_callback(
        SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT,
        move |preverify_ok, ctx| {
            if !preverify_ok {
                return false;
            }
            // The callback runs once per chain element; the policy applies to
            // the end-entity certificate (depth 0) only.
            if ctx.error_depth() != 0 {
                return true;
            }
            let Some(leaf) = ctx.current_cert() else {
                tracing::warn!(
                    "OpenSSL server-certificate policy: no leaf certificate to inspect"
                );
                return false;
            };
            let der = match leaf.to_der() {
                Ok(der) => der,
                Err(e) => {
                    tracing::warn!(
                        "OpenSSL server-certificate policy: cannot encode leaf certificate: {e}"
                    );
                    return false;
                }
            };
            match policy.check_leaf(&der) {
                Ok(()) => true,
                Err(e) => {
                    tracing::warn!("Rejecting TLS server certificate: {e:#}");
                    false
                }
            }
        },
    );
}

pub fn inspect_certificate(cert_path: &Path) -> Result<CertInfo> {
    let data = fs::read(cert_path)
        .with_context(|| format!("Failed to read certificate at {:?}", cert_path))?;
    let cert = openssl::x509::X509::from_pem(&data)
        .context("Failed to parse X509 PEM certificate")?;

    let subject = cert
        .subject_name()
        .entries()
        .map(|e| {
            let k = e.object().to_string();
            let v = String::from_utf8_lossy(e.data().as_slice()).to_string();
            format!("{k}={v}")
        })
        .collect::<Vec<_>>()
        .join(", ");

    let issuer = cert
        .issuer_name()
        .entries()
        .map(|e| {
            let k = e.object().to_string();
            let v = String::from_utf8_lossy(e.data().as_slice()).to_string();
            format!("{k}={v}")
        })
        .collect::<Vec<_>>()
        .join(", ");

    let not_before = cert.not_before().to_string();
    let not_after = cert.not_after().to_string();

    let mut san_entries = Vec::new();
    if let Some(san) = cert.subject_alt_names() {
        for name in san {
            if let Some(uri) = name.uri() {
                san_entries.push(uri.to_string());
            } else if let Some(dns) = name.dnsname() {
                san_entries.push(dns.to_string());
            }
        }
    }

    Ok(CertInfo {
        subject,
        issuer,
        not_before,
        not_after,
        san_entries,
    })
}

#[derive(Debug, Clone)]
pub struct CertInfo {
    pub subject: String,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    pub san_entries: Vec<String>,
}

/// Decode a PEM certificate into DER (takes the first CERTIFICATE block).
pub fn cert_pem_to_der(pem: &[u8]) -> Result<Vec<u8>> {
    let cert = openssl::x509::X509::from_pem(pem)
        .context("cert_pem_to_der: failed to parse PEM certificate")?;
    Ok(cert.to_der().context("cert_pem_to_der: DER encode failed")?)
}

/// Whole days until a DER-encoded leaf certificate expires.
///
/// Returns a negative number when the certificate has already expired.
/// Uses OpenSSL's `Asn1Time::diff` (signed seconds) so an expiry a few hours
/// away reads as 0 days, and a past expiry reads negative — no string parsing
/// and no chrono dependency. Ties to real wall-clock (UTC) via `days_from_now(0)`.
pub fn days_until_expiry(leaf_der: &[u8]) -> Result<i64> {
    use openssl::asn1::Asn1Time;

    let cert = openssl::x509::X509::from_der(leaf_der)
        .context("days_until_expiry: failed to parse leaf DER")?;
    let now = Asn1Time::days_from_now(0)?;
    let diff = cert
        .not_after()
        .diff(&now)
        .context("days_until_expiry: time diff failed")?;

    // OpenSSL's TimeDiff.days is `now - notAfter` in whole days (i32),
    // so negate it to get "days until expiry" (positive in the future).
    Ok(-(diff.days as i64))
}

/// RFC 3339 (UTC) form of the leaf's `notAfter`, used when recording the live
/// identity in `enrollment.json` after a renewal.
pub fn not_after_rfc3339(leaf_der: &[u8]) -> Result<String> {
    let cert = openssl::x509::X509::from_der(leaf_der)
        .context("not_after_rfc3339: failed to parse leaf DER")?;
    let not_after = cert.not_after();
    Ok(not_after
        .to_string())
}

/// SHA-1 thumbprint (upper-case hex) of a DER leaf, matching `certutil` output.
pub fn sha1_thumbprint_hex(leaf_der: &[u8]) -> String {
    openssl::sha::sha1(leaf_der)
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tls_config_alpn_protocols() {
        let h1 = TlsConfig::for_http1(None, None);
        assert_eq!(h1.alpn_protocols, b"\x08http/1.1");

        let h2 = TlsConfig::for_h2(None, None);
        assert_eq!(h2.alpn_protocols, b"\x02h2");
    }

    fn cert_expiring_in(days: u32) -> Vec<u8> {
        use openssl::asn1::Asn1Time;
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::x509::X509;

        let rsa = Rsa::generate(2048).unwrap();
        let key = PKey::from_rsa(rsa).unwrap();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        let serial = openssl::asn1::Asn1Integer::from_bn(
            &openssl::bn::BigNum::from_u32(1).unwrap(),
        ).unwrap();
        b.set_serial_number(&serial).unwrap();
        b.set_subject_name(&openssl::x509::X509NameBuilder::new().unwrap().build()).unwrap();
        b.set_issuer_name(&openssl::x509::X509NameBuilder::new().unwrap().build()).unwrap();
        b.set_pubkey(&key).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        b.set_not_after(&Asn1Time::days_from_now(days).unwrap()).unwrap();
        b.sign(&key, MessageDigest::sha256()).unwrap();
        b.build().to_der().unwrap()
    }

    #[test]
    fn test_days_until_expiry_future_and_past() {
        // Asn1Time day granularity: allow +/-1 day of slack around the boundary.
        let far = days_until_expiry(&cert_expiring_in(100)).unwrap();
        assert!((99..=100).contains(&far), "100-day cert reported {} days", far);

        let near = days_until_expiry(&cert_expiring_in(10)).unwrap();
        assert!((9..=10).contains(&near), "10-day cert reported {} days", near);

        let past_der = {
            use openssl::asn1::Asn1Time;
            use openssl::hash::MessageDigest;
            use openssl::pkey::PKey;
            use openssl::rsa::Rsa;
            use openssl::x509::X509;
            let rsa = Rsa::generate(2048).unwrap();
            let key = PKey::from_rsa(rsa).unwrap();
            let mut b = X509::builder().unwrap();
            b.set_version(2).unwrap();
            let serial2 = openssl::asn1::Asn1Integer::from_bn(
                &openssl::bn::BigNum::from_u32(2).unwrap(),
            ).unwrap();
            b.set_serial_number(&serial2).unwrap();
            b.set_subject_name(&openssl::x509::X509NameBuilder::new().unwrap().build()).unwrap();
            b.set_issuer_name(&openssl::x509::X509NameBuilder::new().unwrap().build()).unwrap();
            b.set_pubkey(&key).unwrap();
            let old = Asn1Time::from_str("20200101000000Z").unwrap();
            let older = Asn1Time::from_str("20190101000000Z").unwrap();
            b.set_not_before(&older).unwrap();
            b.set_not_after(&old).unwrap();
            b.sign(&key, MessageDigest::sha256()).unwrap();
            b.build().to_der().unwrap()
        };
        let past = days_until_expiry(&past_der).unwrap();
        assert!(past < 0, "expired cert reported {} days", past);
    }

    #[test]
    fn test_cert_pem_to_der() {
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::x509::X509;
        let der = cert_expiring_in(5);
        let x = X509::from_der(&der).unwrap();
        let pem = x.to_pem().unwrap();
        assert_eq!(cert_pem_to_der(&pem).unwrap(), der);
        let _ = PKey::from_rsa(Rsa::generate(512).unwrap()).unwrap();
    }

    /// Self-signed server identity for the callback tests, with CN and SAN
    /// `localhost`, plus its SPKI pin.
    fn test_identity(
        cn: &str,
    ) -> (
        openssl::x509::X509,
        openssl::pkey::PKey<openssl::pkey::Private>,
        String,
    ) {
        use rcgen::{CertificateParams, DnType, DnValue, KeyPair, SanType};

        let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, DnValue::Utf8String(cn.to_string()));
        params.subject_alt_names.push(SanType::DnsName(
            "localhost".to_string().try_into().unwrap(),
        ));
        let cert = params.self_signed(&key).unwrap();
        let pin = crate::crypto::server_policy::spki_sha256_b64(cert.der()).unwrap();
        let x509 = openssl::x509::X509::from_der(cert.der()).unwrap();
        let pkey =
            openssl::pkey::PKey::private_key_from_pem(key.serialize_pem().as_bytes()).unwrap();
        (x509, pkey, pin)
    }

    /// Run one real TLS handshake against a server presenting `identity`.
    /// The client trusts the leaf as its root, uses the production
    /// `install_server_cert_policy` callback when `policy` is non-empty and
    /// then probes the connection: the server reads one byte and echoes it
    /// back, so the probe succeeds only after a completed handshake.
    fn handshake_with_policy(
        server_name: &str,
        identity: &(
            openssl::x509::X509,
            openssl::pkey::PKey<openssl::pkey::Private>,
            String,
        ),
        policy: &crate::crypto::server_policy::ServerCertPolicy,
    ) -> std::result::Result<(), String> {
        use openssl::ssl::{SslAcceptor, SslConnector, SslMethod};
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let (cert, key, _pin) = identity.clone();
        let mut acceptor_builder = SslAcceptor::mozilla_intermediate(SslMethod::tls()).unwrap();
        acceptor_builder.set_private_key(&key).unwrap();
        acceptor_builder.set_certificate(&cert).unwrap();
        acceptor_builder.check_private_key().unwrap();
        let acceptor = acceptor_builder.build();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let Ok((stream, _)) = listener.accept() else {
                return;
            };
            let Ok(mut ssl) = acceptor.accept(stream) else {
                return;
            };
            let mut byte = [0u8; 1];
            if ssl.read_exact(&mut byte).is_ok() {
                let _ = ssl.write_all(&byte);
            }
        });

        let mut client_builder = SslConnector::builder(SslMethod::tls_client()).unwrap();
        if !policy.is_empty() {
            install_server_cert_policy(&mut client_builder, policy);
        }
        client_builder.cert_store_mut().add_cert(cert).unwrap();
        let connector = client_builder.build();
        let tcp = TcpStream::connect(addr).map_err(|e| format!("{e:?}"))?;
        let probe = (|| -> std::result::Result<(), String> {
            let ssl = connector
                .configure()
                .map_err(|e| format!("{e:?}"))?
                .into_ssl(server_name)
                .map_err(|e| format!("{e:?}"))?;
            let mut ssl = ssl.connect(tcp).map_err(|e| format!("{e:?}"))?;
            ssl.write_all(b"x").map_err(|e| format!("{e:?}"))?;
            let mut echoed = [0u8; 1];
            ssl.read_exact(&mut echoed).map_err(|e| format!("{e:?}"))?;
            Ok(())
        })();
        if probe.is_ok() {
            let _ = server.join();
        }
        probe
    }

    #[test]
    fn openssl_backend_enforces_dn_rules_and_spki_pins_after_pki() {
        use crate::crypto::server_policy::ServerCertPolicy;

        let identity = test_identity("ztna-proxy-test");

        let matching = ServerCertPolicy {
            dn_rules: vec![("CN".into(), "ztna-".into())],
            spki_pins: vec![identity.2.clone()],
        };
        assert!(
            handshake_with_policy("localhost", &identity, &matching).is_ok(),
            "matching policy must be admitted"
        );

        let wrong_dn = ServerCertPolicy {
            dn_rules: vec![("CN".into(), "other-tenant".into())],
            spki_pins: vec![identity.2.clone()],
        };
        assert!(
            handshake_with_policy("localhost", &identity, &wrong_dn).is_err(),
            "wrong DN rule must be rejected"
        );

        let wrong_pin = ServerCertPolicy {
            dn_rules: vec![("CN".into(), "ztna-".into())],
            spki_pins: vec!["not-the-configured-pin".into()],
        };
        assert!(
            handshake_with_policy("localhost", &identity, &wrong_pin).is_err(),
            "wrong SPKI pin must be rejected"
        );

        // Ordinary hostname validation still runs first: a matching DN rule
        // must not admit a certificate issued for a different name.
        assert!(
            handshake_with_policy("wrong.example", &identity, &matching).is_err(),
            "hostname mismatch must be rejected before the policy"
        );
    }
}
