use anyhow::{Context, Result};
use open_cisco_zta::config::ConfigManager;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// A `done_jwt.txt` that has been parsed and sanity-checked.
#[derive(Debug)]
pub(crate) struct DoneJwt {
    pub raw: String,
    pub claims: serde_json::Value,
    /// `ztna_device_id` from the claims. Never empty — a missing value is an
    /// error rather than a placeholder, because the device id is what the CA
    /// binds the certificate to.
    pub device_id: String,
    /// Seconds until `exp`. Negative means already expired.
    #[allow(dead_code)]
    pub seconds_left: i64,
}

/// Read, decode and validate `done_jwt.txt`.
///
/// Every ACME path used to read this file with a bare `read_to_string` and
/// then index into the claims with `unwrap_or("")`. When the file was stale,
/// truncated or empty, the result was a *silently degraded* request: the
/// client would happily post an order for `device_id = "unknown"`, or sign
/// with whatever key happened to be on disk, and the operator saw an opaque
/// protocol error from the server instead of "your token expired two hours
/// ago". The checks below are the ones whose absence actually bit.
///
/// `allow_expired` exists for diagnostics that only need the identity out of
/// the token; `cmd_acme` must not use it.
pub(crate) fn load_done_jwt(dir: &Path, allow_expired: bool) -> Result<DoneJwt> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;

    let path = dir.join("done_jwt.txt");
    let raw = fs::read_to_string(&path).with_context(|| {
        format!(
            "Missing {}: run `enroll`, or the staged `dha-init` -> `dha-register` -> `dha-done`",
            path.display()
        )
    })?;
    let raw = raw.trim().trim_matches('"').to_string();

    // 1. Shape. A body that is not a 3-segment JWS cannot be one, and saying
    //    so is far more useful than an empty claim set downstream.
    let segments: Vec<&str> = raw.split('.').collect();
    if segments.len() != 3 || segments.iter().any(|s| s.is_empty()) {
        anyhow::bail!(
            "{} is not a 3-segment JWT (got {} segment(s), {} bytes) - it is truncated or not a JWT at all",
            path.display(),
            segments.len(),
            raw.len()
        );
    }

    // 2. Decodability.
    let claims: serde_json::Value = serde_json::from_slice(
        &B64.decode(segments[1])
            .with_context(|| format!("{} has a non-base64url payload segment", path.display()))?,
    )
    .with_context(|| format!("{} payload is not valid JSON claims", path.display()))?;

    // 3. Identity. Without a device id there is nothing to order a
    //    certificate for, and "unknown" must never reach the CA.
    let device_id = claims["ztna_device_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(String::from)
        .with_context(|| {
            format!(
                "{} has no ztna_device_id claim - is this a DHA init JWT rather than a done JWT?",
                path.display()
            )
        })?;

    let exp = claims["exp"].as_i64().unwrap_or(0);
    if exp == 0 {
        anyhow::bail!(
            "{} has no exp claim; refusing to use a token of unknown age",
            path.display()
        );
    }
    let seconds_left = {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        exp - now
    };

    if seconds_left <= 0 {
        let msg = format!(
            "{} expired {} ago (exp {}): run `dha-done` again to mint a fresh one",
            path.display(),
            format_secs(-seconds_left),
            exp
        );
        if allow_expired {
            println!("  [warn] {msg}");
        } else {
            anyhow::bail!(msg);
        }
    }

    // Knowing which device and how much time is left turns the "wrong token"
    // class of bug into something visible in the command's own output.
    println!(
        "  done-jwt: device {} | {} | exp {}",
        device_id,
        if seconds_left > 0 {
            format!("expires in {}", format_secs(seconds_left))
        } else {
            format!("EXPIRED {} ago", format_secs(-seconds_left))
        },
        exp
    );

    Ok(DoneJwt { raw, claims, device_id, seconds_left })
}

fn format_secs(secs: i64) -> String {
    if secs < 120 {
        format!("{secs}s")
    } else if secs < 7200 {
        format!("{}m", secs / 60)
    } else {
        format!("{}h{}m", secs / 3600, (secs % 3600) / 60)
    }
}

pub(crate) async fn cmd_acme(mgr: &ConfigManager, reg_sig_key: &str) -> Result<()> {
    use open_cisco_zta::control::enroll::EnrollmentService;
    use open_cisco_zta::crypto::dpop::DpopSigner;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;

    let dir = mgr.base_dir();
    let done = load_done_jwt(dir, false)?;
    let auth_jwt = done.raw;
    let done_claims = done.claims;
    let device_id = done.device_id;
    let sso_jwt = fs::read_to_string(dir.join("sso_jwt.txt"))
        .context("Missing sso_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();

    // DPoP signer selection: match dha_pub_key_hash (RFC 7638 jkt) against
    // the CNG container key first, then the persisted PEM keys.
    let target = done_claims["dha_pub_key_hash"].as_str().unwrap_or("").to_string();
    let dpop = if !target.is_empty() {
        let mut matched: Option<DpopSigner> = None;
        #[cfg(windows)]
        if let Ok(cng) = DpopSigner::from_cng(reg_sig_key) {
            if cng.jkt() == target {
                println!("  DPoP signer: CNG KSP key {:?} (jkt match)", reg_sig_key);
                matched = Some(cng);
            }
        }
        if matched.is_none() {
            for name in ["dha_dpop_key.pem", "dpop_key.pem"] {
                if let Ok(pem) = fs::read_to_string(dir.join(name)) {
                    if let Ok(s) = DpopSigner::from_pem(&pem) {
                        if s.jkt() == target {
                            println!("  DPoP signer: {} (jkt match)", name);
                            matched = Some(s);
                            break;
                        }
                    }
                }
            }
        }
        match matched {
            Some(s) => s,
            None => anyhow::bail!(
                "no DPoP key matches dha_pub_key_hash {target} — was enrollInit run with the right --pubkey?"
            ),
        }
    } else if let Ok(pem) = fs::read_to_string(dir.join("dha_dpop_key.pem")) {
        println!("  DPoP signer: dha_dpop_key.pem (no hash claim)");
        DpopSigner::from_pem(&pem)?
    } else {
        anyhow::bail!("no dha_pub_key_hash in done-jwt and no dha_dpop_key.pem")
    };

    // SAN map: done-jwt identifiers are authoritative.
    let mut san_map = std::collections::HashMap::new();
    if let Some(idents) = done_claims["identifiers"].as_object() {
        for (k, v) in idents {
            if let Some(s) = v.as_str() {
                san_map.insert(k.clone(), s.to_string());
            }
        }
    }
    if san_map.is_empty() {
        anyhow::bail!("done-jwt has no identifiers — cannot build ZtnaUriList SANs");
    }
    // ---- Experiment X4: SAN dhaid override at the ACME issuance entry ----
    // The dha-done path already honours ZTA_SAN_DHAID when it builds the
    // done-jwt. When replaying ACME against an existing done-jwt, honour it
    // here too so the identifier can be swapped without re-running DHA.
    if let Ok(v) = std::env::var("ZTA_SAN_DHAID") {
        println!("  SAN override: urn:cisco:sse:dhaid = {}", v);
        san_map.insert("urn:cisco:sse:dhaid".to_string(), v);
    }
    // ---- Experiment X5: whole SAN map override ----
    // `enroll` has always accepted ZTA_SAN_MAP_FILE; the standalone `acme`
    // replay did not, which made identifier experiments impossible to run
    // against an existing done-jwt. Mirror the same contract here so a full
    // map (including dropping keys) can be tried without re-running DHA.
    if let Ok(path) = std::env::var("ZTA_SAN_MAP_FILE") {
        let js = fs::read_to_string(&path)
            .with_context(|| format!("failed to read ZTA_SAN_MAP_FILE {path}"))?;
        let v: serde_json::Value =
            serde_json::from_str(&js).with_context(|| format!("{path} is not valid JSON"))?;
        let obj = v
            .as_object()
            .with_context(|| format!("{path} must contain a JSON object"))?;
        san_map.clear();
        for (k, val) in obj {
            if let Some(sv) = val.as_str() {
                san_map.insert(k.clone(), sv.to_string());
            }
        }
        println!("  SAN map override from {} ({} entries)", path, san_map.len());
        if san_map.is_empty() {
            anyhow::bail!("ZTA_SAN_MAP_FILE {path} produced an empty SAN map");
        }
    }

    // ACME directory URL from the SSO JWT claims, or the production default.
    let sso_claims: serde_json::Value = {
        let b64 = sso_jwt.split('.').nth(1).unwrap_or("");
        serde_json::from_slice(&B64.decode(b64).unwrap_or_default()).unwrap_or_default()
    };
    let acme_dir_url = sso_claims["acme_dir_url"]
        .as_str()
        .unwrap_or("https://prod.acme.sse.cisco.com/acme/acme/directory")
        .to_string();

    println!("  Device: {} | ACME dir: {}", device_id, acme_dir_url);

    // Enrollment id for `x-zta-enrollment-id`: the ZTNA device id from the
    // DHA ledger, not the DR ledger's module_device_key GUID.
    let dr_jwt = fs::read_to_string(dir.join("dr_jwt.txt"))
        .context("Missing dr_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let module_device_id = module_device_id_from_dr_jwt(&dr_jwt).unwrap_or_default();
    if !module_device_id.is_empty() {
        println!("  DR module_device_id: {}", module_device_id);
    }

    // Override hook kept for A/B experiments: the historical DR-GUID value and
    // a literal value are both reachable without a rebuild.
    let xzta_enrollment_id = match std::env::var("ZTA_ACME_ENROLLMENT_ID").as_deref() {
        Ok("guid") => {
            println!("  x-zta-enrollment-id: DR GUID {} (experimental)", module_device_id);
            module_device_id.clone()
        }
        Ok("device") | Ok("") | Err(_) => device_id.clone(),
        Ok(other) => {
            println!("  x-zta-enrollment-id: literal {}", other);
            other.to_string()
        }
    };

    let svc = EnrollmentService::new();
    svc.issue_certificate(
        &acme_dir_url,
        &device_id,
        &xzta_enrollment_id,
        &san_map,
        &auth_jwt,
        &dpop,
        dir,
    )
    .await
    .context("ACME certificate issuance failed")?;
    Ok(())
}

/// RENEWAL: run the full ACME order flow for the OFFICIAL enrollment and
/// answer the ztna-c-renew (ztna-renew) challenge with a renewal JWT signed
/// by the official client certificate's CNG (TPM) key. The new certificate
/// chain is written next to the config dir for `run` mode consumption.
///
/// Auto-discovery (default): locate the newest time-valid ZTNA certificate in
/// LocalMachine\MY, read its CNG key container/provider via
/// CERT_KEY_PROV_INFO_PROP_ID, parse device id + SAN URIs from the leaf and
/// find the issuing intermediate in the local-machine stores. All steps can
/// be overridden via explicit arguments.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn cmd_acme_renew(
    mgr: &ConfigManager,
    device_id_filter: Option<&str>,
    enrollment_id_override: Option<&str>,
    key_container_override: Option<&str>,
    key_provider_override: Option<&str>,
    leaf_cert_override: Option<&Path>,
    intermediate_cert_override: Option<&Path>,
    output_dir_override: Option<&Path>,
    challenge_type: &str,
) -> Result<()> {
    use open_cisco_zta::control::enroll::EnrollmentService;
    use open_cisco_zta::crypto::dpop::DpopSigner;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
    use base64::Engine as _;

    let out_dir = output_dir_override
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| mgr.base_dir().to_path_buf());

    // Self-enrolled PEM identities do not have a CNG key container. Renew with
    // the local client_key.pem: the CA binds the renewal challenge to the
    // certificate key, and the challenge JWT is signed by a signer loaded from
    // that same certificate key. Keep the Windows store/TPM path below for
    // official identities.
    let pem_cert_path = mgr.base_dir().join("client_cert.pem");
    let pem_key_path = mgr.base_dir().join("client_key.pem");
    let use_pem_identity = leaf_cert_override.is_none()
        && key_container_override.is_none()
        && pem_cert_path.exists()
        && pem_key_path.exists()
        && mgr
            .load_enrollment()
            .map(|e| e.cert_source.as_deref() == Some("pem"))
            .unwrap_or(false);
    if use_pem_identity {
        let cert_pem = fs::read_to_string(&pem_cert_path)
            .with_context(|| format!("read {}", pem_cert_path.display()))?;
        let key_pem = fs::read_to_string(&pem_key_path)
            .with_context(|| format!("read {}", pem_key_path.display()))?;
        let leaf_der = open_cisco_zta::crypto::cert_pem_to_der(cert_pem.as_bytes())?;
        let device_id = open_cisco_zta::control::enroll::device_id_from_pem_cert(&cert_pem)?;
        let x5c = open_cisco_zta::control::enroll::renewal_x5c_from_pem(&cert_pem)?;
        if x5c.len() < 2 {
            anyhow::bail!(
                "{} contains only a leaf certificate; renewal requires the intermediate \
                 certificate too (append the CA chain to client_cert.pem)",
                pem_cert_path.display()
            );
        }
        let mut san_map = HashMap::new();
        let leaf = openssl::x509::X509::from_der(&leaf_der).context("parse client leaf")?;
        if let Some(sans) = leaf.subject_alt_names() {
            for name in sans {
                if let Some(uri) = name.uri() {
                    if let Some((k, v)) = uri.rsplit_once(':') {
                        if k.starts_with("urn:") && !v.is_empty() {
                            san_map.insert(k.to_string(), v.to_string());
                        }
                    }
                }
            }
        }
        if san_map.is_empty() {
            anyhow::bail!("client_cert.pem has no urn:* SAN URIs");
        }
        let enrollment_id = enrollment_id_override
            .map(str::to_string)
            .or_else(|| {
                fs::read_to_string(mgr.base_dir().join("done_jwt.txt"))
                    .ok()
                    .and_then(|t| acme_enrollment_id_from_done_jwt(&t))
            })
            .unwrap_or_else(|| device_id.clone());
        let mut acme_dir_url =
            "https://prod.acme.sse.cisco.com/acme/acme/directory".to_string();
        if let Ok(e) = mgr.load_enrollment() {
            if let Some(u) = e.acme_dir_url {
                acme_dir_url = u;
            }
        }
        // The renewal wrapper signs both the certificate-bound renewal JWT
        // and the DPoP proof with client_key.pem; no enrollment DPoP key is
        // involved in this path.
        let dpop = DpopSigner::from_pem(&key_pem)
            .context("parse client_key.pem for renewal proof")?;
        println!("  PEM identity renewal: device={} cert={}", device_id, pem_cert_path.display());
        let svc = EnrollmentService::new();
        return svc
            .issue_certificate_renewal_with_pem(
                &acme_dir_url,
                &device_id,
                &enrollment_id,
                &san_map,
                &dpop,
                &key_pem,
                &x5c,
                &out_dir,
                challenge_type,
            )
            .await
            .context("PEM ACME renewal failed");
    }

    // --- Leaf certificate + device id -----------------------------------
    let (leaf_der, device_id, container, provider) = match leaf_cert_override {
        Some(p) => {
            let pem = fs::read_to_string(p)
                .with_context(|| format!("missing cert PEM {:?}", p))?;
            let b64_body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = STANDARD
                .decode(b64_body.trim())
                .with_context(|| format!("bad base64 in {:?}", p))?;
            let x = openssl::x509::X509::from_der(&der)
                .context("failed to parse leaf PEM as X509")?;
            let device_id = x
                .subject_name()
                .entries()
                .find(|e| e.object().nid() == openssl::nid::Nid::COMMONNAME)
                .and_then(|e| e.data().to_string().ok())
                .and_then(|cn| cn.strip_prefix("urn:cisco:sse:ztna:deviceid:").map(str::to_string))
                .context("leaf PEM has no urn:cisco:sse:ztna:deviceid CN")?;
            let container = key_container_override
                .context("--key-container is required together with --leaf-cert")?
                .to_string();
            let provider = key_provider_override
                .map(str::to_string)
                .unwrap_or_else(|| "Microsoft Platform Crypto Provider".to_string());
            (der, device_id, container, provider)
        }
        None => {
            #[cfg(windows)]
            {
                let id = open_cisco_zta::crypto::schannel_identity::locate_ztna_cng_identity(
                    device_id_filter,
                )
                .context(
                    "No official ZTNA certificate with a CNG private key found in \
                     LocalMachine\\MY — pass --leaf-cert + --key-container manually",
                )?;
                println!("  [auto] leaf device id : {}", id.device_id);
                println!("  [auto] CNG container  : {}", id.key_container);
                println!("  [auto] CNG provider   : {}", id.key_provider);
                let provider = key_provider_override
                    .map(str::to_string)
                    .unwrap_or(id.key_provider);
                let container = key_container_override
                    .map(str::to_string)
                    .unwrap_or(id.key_container);
                (id.leaf_der, id.device_id, container, provider)
            }
            #[cfg(not(windows))]
            {
                let _ = (device_id_filter, key_container_override, key_provider_override);
                anyhow::bail!(
                    "acme-renew auto-discovery requires Windows; pass --leaf-cert \
                     + --key-container manually on this platform"
                )
            }
        }
    };

    // --- x5c chain (leaf first) ------------------------------------------
    let mut x5c = vec![B64.encode(&leaf_der)];
    let intermediate_der = match intermediate_cert_override {
        Some(p) => {
            let pem = fs::read_to_string(p)
                .with_context(|| format!("missing cert PEM {:?}", p))?;
            let b64_body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            STANDARD
                .decode(b64_body.trim())
                .with_context(|| format!("bad base64 in {:?}", p))?
        }
        None => {
            #[cfg(windows)]
            {
                open_cisco_zta::crypto::schannel_identity::find_issuer_der(&leaf_der)
                    .context("Intermediate certificate lookup failed")?
            }
            #[cfg(not(windows))]
            {
                anyhow::bail!("--intermediate-cert is required on non-Windows")
            }
        }
    };
    x5c.push(B64.encode(&intermediate_der));
    println!("  x5c chain: leaf ({} B DER) + intermediate ({} B DER)", leaf_der.len(), intermediate_der.len());

    // --- SAN map from the leaf's URI SANs ---------------------------------
    let leaf_x = openssl::x509::X509::from_der(&leaf_der).context("leaf DER parse")?;
    let mut san_map = HashMap::new();
    if let Some(sans) = leaf_x.subject_alt_names() {
        for name in sans {
            if let Some(uri) = name.uri() {
                if let Some((k, v)) = uri.rsplit_once(':') {
                    if k.starts_with("urn:") && !v.is_empty() {
                        san_map.insert(k.to_string(), v.to_string());
                    }
                }
            }
        }
    }
    if san_map.is_empty() {
        anyhow::bail!("leaf certificate has no urn:* SAN URIs — cannot build ZtnaUriList");
    }

    // The official client does not derive the renewal order's identifiers from
    // the leaf it is renewing. ZtnaCertRenewalService reads the `identifiers`
    // claim out of the JWT it was handed (`sub_535710`, key string
    // "identifiers" at 0xe58914) and only falls back to the certificate's own
    // SANs when that claim is missing. Those two sources can disagree — a leaf
    // is a snapshot of the device record at issuance, the JWT is the live one —
    // so make the JWT source selectable and show the diff.
    if let Ok(path) = std::env::var("ZTA_SAN_MAP_FILE") {
        let js = fs::read_to_string(&path)
            .with_context(|| format!("failed to read ZTA_SAN_MAP_FILE {path}"))?;
        let v: serde_json::Value = serde_json::from_str(&js)
            .with_context(|| format!("ZTA_SAN_MAP_FILE {path} is not valid JSON"))?;
        let obj = v
            .as_object()
            .with_context(|| format!("ZTA_SAN_MAP_FILE {path} must be a JSON object"))?;
        if obj.is_empty() {
            anyhow::bail!("ZTA_SAN_MAP_FILE {path} produced an empty SAN map");
        }
        for (k, val) in obj {
            if let Some(sv) = val.as_str() {
                let old = san_map.insert(k.clone(), sv.to_string());
                match old {
                    Some(prev) if prev != sv => {
                        println!("  SAN override {k}: certificate {prev} -> file {sv}");
                    }
                    Some(_) => {}
                    None => println!("  SAN override {k}: (absent) -> file {sv}"),
                }
            }
        }
    }
    println!("  SAN map ({} entries): {:?}", san_map.len(), {
        let mut keys: Vec<&String> = san_map.keys().collect();
        keys.sort();
        keys
    });
    // The CA decides `rejectedIdentifier` against ITS OWN record of the device,
    // not against whatever the certificate we happen to hold says. A leaf
    // issued before the device was re-registered carries a stale view, and the
    // renewal is then refused with "The server will not issue certificates for
    // the identifier" — which reads like a policy problem but is really a
    // mismatch between this SAN set and the server's authoritative
    // `identifiers` map (see docs/dha-staged-enrollment.md). Compare them up
    // front so the mismatch is named before the request is sent.
    warn_on_identifier_drift(mgr.base_dir(), &san_map);

    // --- DPoP signer over the TPM key -------------------------------------
    let dpop = DpopSigner::from_cng_prov(&container, &provider)
        .with_context(|| format!("CNG key {container:?} unavailable (provider {provider:?})"))?;
    println!("  DPoP signer: CNG container {container:?} (official cert key)");

    // --- Enrollment id + ACME directory ------------------------------------
    let enrollment_id = enrollment_id_override
        .map(|s| s.to_string())
        .or_else(|| {
            // The ZTNA device id lives in the DHA ledger. Fall back to the
            // leaf's own device id if done_jwt.txt is gone.
            fs::read_to_string(mgr.base_dir().join("done_jwt.txt"))
                .ok()
                .and_then(|t| acme_enrollment_id_from_done_jwt(&t))
        })
        .unwrap_or_else(|| device_id.clone());

    let mut acme_dir_url = "https://prod.acme.sse.cisco.com/acme/acme/directory".to_string();
    if let Ok(sso_jwt) = fs::read_to_string(mgr.base_dir().join("sso_jwt.txt")) {
        let b64 = sso_jwt.trim().trim_matches('"').split('.').nth(1).unwrap_or("");
        if let Ok(claims) = serde_json::from_slice::<serde_json::Value>(
            &B64.decode(b64).unwrap_or_default(),
        ) {
            if let Some(u) = claims["acme_dir_url"].as_str() {
                acme_dir_url = u.to_string();
            }
        }
    }
    println!("  Device: {} | enrollment: {} | ACME dir: {}", device_id, enrollment_id, acme_dir_url);

    let svc = EnrollmentService::new();
    svc.issue_certificate_renewal(
        &acme_dir_url,
        &device_id,
        &enrollment_id,
        &san_map,
        &dpop,
        &container,
        &x5c,
        &out_dir,
        challenge_type,
    )
    .await
    .context("ACME renewal failed")?;
    println!("  Renewed pair written to {:?}", out_dir);
    Ok(())
}

/// Install `client_cert_renewed.pem` + `client_key_renewed.pem` into
/// `LocalMachine\MY` so the running data plane picks the renewed identity up.
pub(crate) async fn cmd_acme_install(
    mgr: &ConfigManager,
    cert: Option<&Path>,
    key: Option<&Path>,
    dry_run: bool,
) -> Result<()> {
    let dir = mgr.base_dir();
    let cert_path = cert
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dir.join("client_cert_renewed.pem"));
    let key_path = key
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dir.join("client_key_renewed.pem"));

    let info = open_cisco_zta::control::cert_install::inspect_renewed_pair(&cert_path, &key_path)
        .context("renewed pair failed validation")?;

    println!("  certificate : {}", cert_path.display());
    println!("  private key : {}", key_path.display());
    println!("  device id   : {}", info.device_id);
    println!("  thumbprint  : {}", info.thumbprint);
    println!("  valid for   : {} day(s)", info.days_remaining);

    if dry_run {
        println!("\n[=] Dry run: the pair is valid and would be installed into LocalMachine\\MY.");
        return Ok(());
    }

    let backup = open_cisco_zta::control::cert_install::backup_store_identities(dir)
        .context("failed to back up the current certificate-store identities")?;
    println!("  backup      : {}", backup.display());

    let thumbprint = open_cisco_zta::control::cert_install::install_renewed_pair(
        &cert_path, &key_path, dir,
    )
    .context("failed to install the renewed identity")?;

    println!("\n[+] Installed {} into LocalMachine\\MY", thumbprint);
    println!("    Roll back with: certutil -delstore My {}", thumbprint);
    println!("    The new identity is used the next time the tunnel is re-established");
    println!("    (a running `run` picks it up automatically; otherwise restart it).");
    Ok(())
}

/// The ACME order id carried in `x-zta-enrollment-id`.
///
/// There are two devices in play and it matters which one you pick:
///
/// - `module_device_id` (the GUID part of `module_device_key`) is the **device
///   registration** id. It lives in `dr_jwt.txt`, scope
///   `sse.ztna.elb.dha.enroll.init:write`, and is what the DHA flow hands back
///   to the DR service.
/// - `ztna_device_id` is the **ZTNA device** id. It arrives in the DHA
///   `dhaEnrollDone` response (`done_jwt.txt`, scope
///   `sse.ztna.cert.enroll:write`), it is the value the certificate SAN
///   `ztna:deviceid` carries, and it is what `device_id` means everywhere else
///   in this crate.
///
/// These are never equal — see docs/official-client-acme-reverse.md
/// §5.1.0.3.1, which tabulates both ledgers field by field. The enrollment id
/// is therefore read from the DHA ledger, not the DR one. Reading the DR GUID
/// here was the original behaviour and is kept reachable via
/// `ZTA_ACME_ENROLLMENT_ID=guid` so the two can be compared without a rebuild.
pub(crate) fn acme_enrollment_id_from_done_jwt(jwt: &str) -> Option<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;
    let b64 = jwt.trim().trim_matches('"').split('.').nth(1)?;
    let v: serde_json::Value = serde_json::from_slice(&B64.decode(b64).ok()?).ok()?;
    v["ztna_device_id"].as_str().map(|s| s.to_string())
}

/// The device-registration GUID (`module_device_key` prefix) from the DR JWT.
///
/// This is NOT the ACME enrollment id; it exists so `enroll`/`acme-renew` can
/// still emit it for comparison and for `ZTA_ACME_ENROLLMENT_ID=guid`.
pub(crate) fn module_device_id_from_dr_jwt(jwt: &str) -> Option<String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;
    let b64 = jwt.trim().trim_matches('"').split('.').nth(1)?;
    let v: serde_json::Value = serde_json::from_slice(&B64.decode(b64).ok()?).ok()?;
    v["module_device_key"]
        .as_str()
        .and_then(|s| s.split("::").next())
        .map(|s| s.to_string())
}

/// Warn when the certificate's SAN identifiers disagree with the server's
/// authoritative `identifiers` map (carried by `done_jwt.txt`).
///
/// This reports a real inconsistency - a leaf issued before the device was
/// re-registered encodes an outdated view of the tenant - but it is NOT the
/// cause of `rejectedIdentifier`. Measured on 2026-12-10: running renewal with
/// the official client's own identity, whose identifiers match the server
/// record exactly, still answers `400 rejectedIdentifier`. So do not treat a
/// clean run here as "the renewal will now work", and do not treat a dirty one
/// as an explanation for the refusal. See docs/official-client-acme-reverse.md
/// §5.1 for the full exclusion table.
///
/// It reports only; it does not alter the request. Silently rewriting the
/// identifiers to the server's view would send a set that the presented
/// certificate does not attest to.
fn warn_on_identifier_drift(base_dir: &Path, san_map: &HashMap<String, String>) {
    let Ok(raw) = fs::read_to_string(base_dir.join("done_jwt.txt")) else {
        return;
    };
    let Some(authoritative) = authoritative_identifiers(&raw) else {
        return;
    };

    let drift = identifier_drift(&authoritative, san_map);
    if drift.is_empty() {
        return;
    }
    println!("  [warn] certificate SANs disagree with the server's device record:");
    for (key, local, server) in &drift {
        println!("    {key}");
        println!(
            "      certificate: {}",
            local.as_deref().unwrap_or("<absent>")
        );
        println!("      server     : {server}");
    }
    println!(
        "  [warn] This means the certificate predates a re-registration. It is not\n         \
         the cause of rejectedIdentifier - the CA refuses even when these match."
    );
}

/// Extracts the `identifiers` claim (the server's authoritative map) from a
/// done JWT.
fn authoritative_identifiers(jwt: &str) -> Option<HashMap<String, String>> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;
    let b64 = jwt.trim().trim_matches('"').split('.').nth(1)?;
    let claims: serde_json::Value = serde_json::from_slice(&B64.decode(b64).ok()?).ok()?;
    let map = claims.get("identifiers")?.as_object()?;
    Some(
        map.iter()
            .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
            .collect(),
    )
}

/// Returns `(key, local_value, server_value)` for every identifier where the
/// presented certificate and the server's record disagree. `local_value` is
/// `None` when the certificate does not carry that identifier at all.
fn identifier_drift(
    authoritative: &HashMap<String, String>,
    san_map: &HashMap<String, String>,
) -> Vec<(String, Option<String>, String)> {
    let mut drift: Vec<(String, Option<String>, String)> = authoritative
        .iter()
        .filter(|(key, server)| san_map.get(*key) != Some(*server))
        .map(|(key, server)| (key.clone(), san_map.get(key).cloned(), server.clone()))
        .collect();
    // Stable output regardless of HashMap iteration order.
    drift.sort();
    drift
}

#[cfg(target_os = "windows")]
pub(crate) async fn cmd_acme_create_key(
    container: &str,
    provider: &str,
    machine: bool,
    force: bool,
) -> Result<()> {
    use open_cisco_zta::crypto::cng_sign;

    cng_sign::create_p256_key_prov(container, provider, machine, force)
        .context("failed to create persisted ACME account key")?;

    println!("[+] Created persisted ECDSA P-256 ACME account key");
    println!("    container : {}", container);
    println!("    provider  : {}", provider);
    println!("    scope     : {}", if machine { "machine (LM)" } else { "user" });

    // Export the public coordinates so the operator can confirm the key is
    // readable and stable across runs (the JWS `jwk` header uses these).
    match cng_sign::export_pubkey_coords_prov(container, provider) {
        Ok((x, y)) => println!(
            "    public x  : {}...\n    public y  : {}...",
            hex_prefix(&x, 8),
            hex_prefix(&y, 8)
        ),
        Err(e) => eprintln!("WARN: could not export public coords: {e:#}"),
    }

    println!("\nUse it as the ACME account key with:");
    println!("    $env:ZTA_ACME_ACCOUNT_CNG=\"{}\"", container);
    println!("    $env:ZTA_ACME_ACCOUNT_CNG_PROVIDER=\"{}\"", provider);
    println!("    open-cisco-zta -c <config-dir> enroll --os-profile windows");
    println!("\nNote: this does not bypass Cisco's server-side issuance policy; a device");
    println!("that never completed official enrollment may still be rejected.");
    Ok(())
}

#[cfg(not(target_os = "windows"))]
pub(crate) async fn cmd_acme_create_key(
    _container: &str,
    _provider: &str,
    _machine: bool,
    _force: bool,
) -> Result<()> {
    anyhow::bail!("creating a persisted CNG key is only available on Windows")
}

#[cfg(target_os = "windows")]
fn hex_prefix(bytes: &[u8], n: usize) -> String {
    bytes
        .iter()
        .take(n)
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join("")
}

#[cfg(test)]
mod tests {
    use super::load_done_jwt;

    /// Write `body` to a fresh temp directory as its `done_jwt.txt`.
    fn fixture(body: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("zta-donejwt-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("done_jwt.txt"), body).unwrap();
        dir
    }

    fn jwt_with(claims: serde_json::Value) -> String {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        use base64::Engine as _;

        let payload = B64.encode(serde_json::to_vec(&claims).unwrap());
        format!("{}.{}.{}", B64.encode(b"{\"alg\":\"RS256\"}"), payload, B64.encode(b"sig"))
    }

    fn future_exp() -> i64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64 + 3600    }

    fn past_exp() -> i64 {
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64 - 7200
    }

    /// A well-formed done JWT must load and surface its device id.
    #[test]
    fn accepts_valid_done_jwt() {
        let dir = fixture(&jwt_with(serde_json::json!({
            "exp": future_exp(),
            "ztna_device_id": "1000000028e96861",
            "dha_pub_key_hash": "abc",
        })));
        let done = load_done_jwt(&dir, false).expect("valid token should load");
        assert_eq!(done.device_id, "1000000028e96861");
        assert!(done.seconds_left > 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// An expired token must be refused by the ACME path but tolerated by the
    /// diagnostics path, which only needs the identity out of it.
    #[test]
    fn rejects_expired_unless_allowed() {
        let dir = fixture(&jwt_with(serde_json::json!({
            "exp": past_exp(),
            "ztna_device_id": "1000000028e96861",
        })));
        let err = load_done_jwt(&dir, false).unwrap_err().to_string();
        assert!(err.contains("expired"), "unexpected error: {err}");

        let done = load_done_jwt(&dir, true).expect("allow_expired should tolerate it");
        assert_eq!(done.device_id, "1000000028e96861");
        assert!(done.seconds_left < 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Empty, truncated and non-JWT bodies used to decode to an empty claim
    /// set, which then became `device_id = "unknown"` and was sent to the CA.
    #[test]
    fn rejects_malformed_bodies() {
        for body in ["", "   ", "not-a-jwt", "only.two", "a.b.c.d.e"] {
            let dir = fixture(body);
            let err = load_done_jwt(&dir, false).unwrap_err().to_string();
            assert!(
                err.contains("3-segment"),
                "body {body:?} should be rejected as malformed, got: {err}"
            );
            std::fs::remove_dir_all(&dir).ok();
        }
    }

    /// A DHA init JWT has no `ztna_device_id`; using one where a done JWT is
    /// expected should say so rather than proceeding.
    #[test]
    fn rejects_init_jwt_without_device_id() {
        let dir = fixture(&jwt_with(serde_json::json!({
            "exp": future_exp(),
            "scope": "sse.ztna.duo.enroll.init:write",
        })));
        let err = load_done_jwt(&dir, false).unwrap_err().to_string();
        assert!(err.contains("ztna_device_id"), "unexpected error: {err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Without `exp` there is no way to tell a fresh token from a stale one, so
    /// refuse rather than guess.
    #[test]
    fn rejects_token_without_exp() {
        let dir = fixture(&jwt_with(serde_json::json!({
            "ztna_device_id": "1000000028e96861",
        })));
        let err = load_done_jwt(&dir, false).unwrap_err().to_string();
        assert!(err.contains("exp"), "unexpected error: {err}");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The identifiers the certificate carries are what a re-registered device
    /// would have left behind: the server has moved on, the leaf has not.
    /// Detect it before the request so the failure is named rather than
    /// discovered as a misleading 400.
    #[test]
    fn identifier_drift_reports_every_disagreement() {
        use std::collections::HashMap;

        let mut authoritative = HashMap::new();
        authoritative.insert("urn:cisco:sse:orgid".to_string(), "8431660".to_string());
        authoritative.insert(
            "urn:cisco:sse:ztna:deviceid".to_string(),
            "1000000028e96861".to_string(),
        );
        authoritative.insert(
            "urn:cisco:sse:ztna:originid".to_string(),
            "686385249".to_string(),
        );

        let mut san = HashMap::new();
        san.insert("urn:cisco:sse:orgid".to_string(), "8431660".to_string());
        san.insert(
            "urn:cisco:sse:ztna:deviceid".to_string(),
            "1000000028d817dd".to_string(),
        );
        san.insert(
            "urn:cisco:sse:ztna:originid".to_string(),
            "685250525".to_string(),
        );

        let drift = super::identifier_drift(&authoritative, &san);
        assert_eq!(drift.len(), 2, "only the mismatched keys may appear: {drift:?}");
        assert_eq!(drift[0].0, "urn:cisco:sse:ztna:deviceid");
        assert_eq!(drift[0].1.as_deref(), Some("1000000028d817dd"));
        assert_eq!(drift[0].2, "1000000028e96861");
        assert_eq!(drift[1].0, "urn:cisco:sse:ztna:originid");
    }

    /// A certificate that omits an identifier the server insists on is also a
    /// refusal, and `None` is what distinguishes it from a wrong value.
    #[test]
    fn identifier_drift_reports_an_absent_identifier() {
        use std::collections::HashMap;

        let mut authoritative = HashMap::new();
        authoritative.insert(
            "urn:cisco:sse:dhaid".to_string(),
            "bfc85f28ff5743ad9d32bbc46007ad40".to_string(),
        );

        let drift = super::identifier_drift(&authoritative, &HashMap::new());
        assert_eq!(drift.len(), 1);
        assert_eq!(drift[0].1, None, "absent must not read as a mismatched value");
    }

    /// Agreement must produce silence, otherwise the warning becomes noise and
    /// gets ignored on the run that matters.
    #[test]
    fn identifier_drift_is_silent_when_the_certificate_agrees() {
        use std::collections::HashMap;

        let mut map = HashMap::new();
        map.insert("urn:cisco:sse:orgid".to_string(), "8431660".to_string());
        map.insert(
            "urn:cisco:sse:ztna:deviceid".to_string(),
            "1000000028d817dd".to_string(),
        );
        assert!(super::identifier_drift(&map, &map).is_empty());
    }

    /// The authoritative map comes from the done JWT; a token that predates
    /// the `identifiers` claim must not be treated as "everything drifted".
    #[test]
    fn authoritative_identifiers_requires_the_claim() {
        let without = jwt_with(serde_json::json!({ "exp": future_exp() }));
        assert!(super::authoritative_identifiers(&without).is_none());

        let with = jwt_with(serde_json::json!({
            "exp": future_exp(),
            "identifiers": { "urn:cisco:sse:orgid": "8431660" },
        }));
        let map = super::authoritative_identifiers(&with).expect("claim present");
        assert_eq!(map.get("urn:cisco:sse:orgid").map(String::as_str), Some("8431660"));
    }
}
