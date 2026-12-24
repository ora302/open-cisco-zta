use anyhow::{Context, Result};
use open_cisco_zta::config::{ConfigManager, EnrollmentState};
use open_cisco_zta::crypto::dpop::DpopSigner;
use open_cisco_zta::plugins::OsProfile;
use std::fs;
use std::path::PathBuf;

/// Replay the Umbrella device registration using persisted credentials.
/// Schema (reverse-engineered from csc_zta_agent 0x53a050): exactly 4 keys —
/// client_generated_id, module_type_id:57, module_independent_device_id, timestamp.
pub(crate) async fn cmd_devreg(mgr: &ConfigManager, reuse_id: bool) -> Result<()> {
    use open_cisco_zta::control::enroll::EnrollmentService;
    use open_cisco_zta::crypto::dpop::DpopSigner;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;

    let dir = mgr.base_dir();
    let sso_jwt = fs::read_to_string(dir.join("sso_jwt.txt"))
        .context("Missing sso_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let dpop_pem = fs::read_to_string(dir.join("dpop_key.pem"))
        .context("Missing dpop_key.pem: run `enroll` first")?;
    let dpop = DpopSigner::from_pem(&dpop_pem).context("Invalid dpop_key.pem")?;

    // Check SSO token validity up front (umbrella rejects expired tokens with 401).
    let claims = EnrollmentService::parse_sso_jwt(&sso_jwt)?;
    let exp: i64 = {
        let b64 = sso_jwt.split('.').nth(1).unwrap_or("");
        let v: serde_json::Value =
            serde_json::from_slice(&B64.decode(b64).unwrap_or_default()).unwrap_or_default();
        v["exp"].as_i64().unwrap_or(0)
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if exp > 0 && now > exp {
        println!("  [!] SSO token EXPIRED (exp {exp} < now {now}) — server will likely 401 this replay.");
        println!("      The schema/HTTP path is still verified; for an accepted replay supply a fresh elb-sso-jwt.");
    }

    let dev_reg_url = claims
        .dev_reg_url
        .clone()
        .unwrap_or_else(|| "https://devices.api.umbrella.com/deployments/v2/ztna".to_string());
    println!("  Device Reg URL : {dev_reg_url}");

    // client_generated_id: reuse the identity already assigned by the server
    // (module_device_id from the previous DR JWT) or mint a fresh UUID.
    let client_gen_id = if reuse_id {
        let dr_jwt = fs::read_to_string(dir.join("dr_jwt.txt"))
            .context("Missing dr_jwt.txt for --reuse-id")?
            .trim()
            .trim_matches('"')
            .to_string();
        let b64 = dr_jwt.split('.').nth(1).unwrap_or("");
        let v: serde_json::Value =
            serde_json::from_slice(&B64.decode(b64).context("invalid dr_jwt payload")?)
                .context("invalid dr_jwt claims")?;
        let id = v["module_device_id"]
            .as_str()
            .unwrap_or("")
            .to_string();
        if id.is_empty() {
            anyhow::bail!("dr_jwt.txt has no module_device_id claim");
        }
        println!("  client_generated_id : {id} (reused from dr_jwt)");
        id
    } else {
        let id = fresh_client_generated_id();
        println!("  client_generated_id : {id} (fresh{})", fresh_id_origin());
        id
    };

    let svc = EnrollmentService::new();
    let (dr_jwt, device_id) = svc
        .register_device(&dev_reg_url, &sso_jwt, &dpop, &client_gen_id)
        .await
        .context("Umbrella device registration replay failed")?;

    println!("  Device Registration: OK");
    println!("  assigned device id : {device_id}");

    // Inspect the DR JWT claims (authz_done is the key signal).
    let b64 = dr_jwt.split('.').nth(1).unwrap_or("");
    let v: serde_json::Value =
        serde_json::from_slice(&B64.decode(b64).unwrap_or_default()).unwrap_or_default();
    println!(
        "  DR JWT: iss={} authz_done={} module_device_id={}",
        v["iss"].as_str().unwrap_or("?"),
        v["authz_done"],
        v["module_device_id"].as_str().unwrap_or("?")
    );

    // Save the fresh DR JWT for follow-up experiments (do not clobber dr_jwt.txt
    // unless it was empty before).
    let out = dir.join("dr_jwt_replay.txt");
    open_cisco_zta::config::write_private(&out, dr_jwt.as_bytes())?;
    println!("  Saved DR JWT to {}", out.display());
    Ok(())
}

pub(crate) async fn cmd_enroll(
    mgr: &ConfigManager,
    token_arg: Option<String>,
    token_file: Option<PathBuf>,
    os_profile: OsProfile,
    allow_root: bool,
    new_id: bool,
    force_reregister: bool,
) -> Result<()> {
    open_cisco_zta::control::check_enroll_privileges(allow_root)?;

    use open_cisco_zta::config::EnrollmentState;
    use open_cisco_zta::control::browser::AutoCookieCapture;
    use open_cisco_zta::control::enroll::EnrollmentService;
    use open_cisco_zta::crypto::dpop::DpopSigner;
    use std::io::{self, Write};
    use std::process::Command;
    use uuid::Uuid;

    // `dhaEnrollInit` is INSERT-only on the server: every call creates a new
    // device record, even when the same DHA public key is reused. Repeated
    // enrollment attempts therefore leave orphan records under one key hash
    // and make subsequent ACME issuance fail with rejectedIdentifier. Never
    // start that flow implicitly when this config directory already has an
    // enrollment; make the operator opt in explicitly after cleaning the
    // tenant-side records or when intentionally creating a new device.
    let dir_for_guard = mgr.base_dir();
    let existing_enrollment = dir_for_guard.join("enrollment.json").exists();
    let existing_markers = [
        "enrollment.json",
        "dr_jwt.txt",
        "done_jwt.txt",
        "dpop_key.pem",
        "dha_dpop_key.pem",
        "client_cert.pem",
    ]
    .iter()
    .filter(|name| dir_for_guard.join(name).exists())
    .copied()
    .collect::<Vec<_>>();
    if !existing_markers.is_empty() && !force_reregister {
        let where_ = dir_for_guard.display();
        let mut msg = format!(
            "Refusing to run a full enrollment: {} already contains identity state ({}).\n\
             Each dhaEnrollInit call creates a NEW server-side device record; repeating enroll \
             can pile up orphan records under one key and cause ACME rejectedIdentifier.\n\
             Use one of these instead:\n\
               - existing identity is working: run `open-cisco-zta -c <dir> run`\n\
               - identity is expired but still valid: use ACME renewal (acme-renew) or keep it as-is\n\
               - genuinely new device or tenant records were cleaned: add --force-reregister\n\
               - keep a separate config per identity: pass a different -c/--config-dir",
            where_,
            existing_markers.join(", "),
        );
        if existing_enrollment {
            if let Ok(state) = mgr.load_enrollment() {
                msg.push_str(&format!(
                    "\nCurrent enrollment: device={} cert_source={}",
                    state.ztna_device_id,
                    state.cert_source.as_deref().unwrap_or("pem")
                ));
            }
        }
        anyhow::bail!(msg);
    }
    if force_reregister && !existing_markers.is_empty() {
        println!(
            "[!] --force-reregister set: existing identity state in {} will be used for a new DHA \
             registration. This may create another server-side device record.",
            dir_for_guard.display()
        );
    }

    println!("================================================================================");
    println!("                     Open Cisco ZTNA Client Enrollment                         ");
    println!("================================================================================\n");

    let svc = EnrollmentService::new();

    // Reuse the persisted device key so a re-run addresses the SAME server-side
    // device record (the `jkt` in the SSO URL must match that record). A brand
    // new key per run creates a new device entry every time and eventually gets
    // rejected by the deployments API.
    let key_dir = mgr.base_dir();
    let _ = fs::create_dir_all(&key_dir);
    let force_new = std::env::var("ZTA_FORCE_NEW_KEY").is_ok();
    let dpop = match fs::read_to_string(key_dir.join("dpop_key.pem")) {
        Ok(pem) if !force_new => {
            let s = DpopSigner::from_pem(&pem).context("Failed to load dpop_key.pem")?;
            println!("  [i] Reusing device key jkt={}", s.jkt());
            s
        }
        _ => {
            let s = DpopSigner::new_random();
            open_cisco_zta::config::write_private(
                &key_dir.join("dpop_key.pem"),
                s.private_key_pem()?.as_bytes(),
            )?;
            println!("  [i] Generated new device key jkt={}", s.jkt());
            s
        }
    };

    println!("[1/4] Contacting Cisco Secure Access enrollment bootstrap endpoint...");
    let init = svc
        .bootstrap(&dpop)
        .await
        .context("Failed to initialize enrollment with Cisco Cloud")?;

    let sso_url = init
        .sso_begin_url
        .context("No SSO begin URL returned by Cisco")?;
    println!("\n[2/4] Browser Authentication Required");
    println!("--------------------------------------------------------------------------------");
    println!("Please authenticate with your corporate credentials at:");
    println!("\n  {}\n", sso_url);
    println!("--------------------------------------------------------------------------------");

    let raw_token = if let Some(tok) = token_arg {
        println!("Using SSO token provided via CLI flag.");
        tok
    } else if let Some(path) = token_file {
        println!(
            "[*] Waiting for SSO token file: {}",
            path.display()
        );
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
        loop {
            if let Ok(content) = std::fs::read_to_string(&path) {
                let trimmed = content.trim().trim_matches('"').to_string();
                if !trimmed.is_empty() {
                    println!("[+] Loaded SSO token from local file.");
                    break trimmed;
                }
            }
            if std::time::Instant::now() >= deadline {
                anyhow::bail!("Timed out waiting for SSO token file: {}", path.display());
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    } else if AutoCookieCapture::is_available() {
        println!("[*] Launching browser with automatic SSO token capture...");
        println!("[*] Complete your SSO login in the browser window that opens.\n");
        match AutoCookieCapture::capture(&sso_url).await {
            Ok(Some(tok)) => {
                println!("[+] Automatically captured 'elb-sso-jwt' from browser!");
                tok
            }
            _ => {
                println!("\nAutomatic capture could not detect cookie. Please paste token manually:");
                print!("Paste 'elb-sso-jwt' here: ");
                io::stdout().flush()?;
                let mut input = String::new();
                io::stdin().read_line(&mut input)?;
                input.trim().to_string()
            }
        }
    } else {
        #[cfg(target_os = "windows")]
        let _ = Command::new("cmd").args(["/C", "start", "", &sso_url]).spawn();
        #[cfg(not(target_os = "windows"))]
        let _ = Command::new("xdg-open").arg(&sso_url).spawn();

        println!("Instructions:");
        println!("  1. Complete SSO login in your browser.");
        println!("  2. Once the page displays \"You've successfully logged in...\", open DevTools (F12).");
        println!("  3. Go to Application / Storage -> Cookies (for enroll-ui.ztna.sse.cisco.com).");
        println!("  4. Copy the value of cookie: 'elb-sso-jwt'");
        print!("\nPaste the 'elb-sso-jwt' token here: ");
        io::stdout().flush()?;

        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        input.trim().to_string()
    };

    // Strip BOM / zero-width / whitespace artifacts (PowerShell UTF8 writes a
    // BOM, copy-paste adds stray chars). A leading U+FEFF makes the whole
    // Authorization header invalid and the deployments API answers a generic
    // `403 Access Forbidden`.
    let raw_token: String = raw_token
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
        .collect();

    if raw_token.is_empty() {
        anyhow::bail!("SSO token cannot be empty!");
    }

    println!("\n[3/4] Decoding SSO Token and Registering Device...");
    let claims = EnrollmentService::parse_sso_jwt(&raw_token)?;
    let raw_sub = claims.sub.clone().unwrap_or_else(|| "default_org".to_string());
    let org_id = if let Some(stripped) = raw_sub.strip_prefix("org/") {
        stripped.split('/').next().unwrap_or(&raw_sub).to_string()
    } else {
        raw_sub
    };
    let username = claims.username.clone().unwrap_or_else(|| "user".to_string());
    let dev_reg_url = claims.dev_reg_url.clone().unwrap_or_else(|| {
        "https://devices.api.umbrella.com/deployments/v2/ztna".to_string()
    });
    let config_sync_url = claims.config_sync_url.clone().unwrap_or_else(|| {
        format!(
            "https://proxy-{}.zpc.sse.cisco.com/.well-known/zta-config/cisco/v2",
            org_id
        )
    });

    println!("  Organization ID : {}", org_id);
    println!("  User Email      : {}", username);
    println!("  Device Reg URL  : {}", dev_reg_url);
    println!("  Config Sync URL : {}", config_sync_url);
    println!("  OS Profile      : {}", os_profile);

    // Persist the SSO token the instant we have it. It is a one-shot artefact:
    // it could only be obtained by driving a real SSO login (or by hand-copying
    // a cookie) and it expires within the hour. Anything below this line may
    // bail -- the coherence check below routinely does -- and throwing the
    // token away when that happens forces the operator to log in again just to
    // reach the same refusal. Nothing security-relevant is decided by when this
    // file is written: it is the same token that would land here on success.
    let dir = mgr.base_dir();
    open_cisco_zta::config::write_private(&dir.join("sso_jwt.txt"), raw_token.as_bytes())?;
    println!("  SSO token       : saved to sso_jwt.txt");

    // Refuse to proceed on a stale identity *before* a fresh done JWT is minted
    // (an incoherent one would be silently overwritten, hiding the problem).
    check_identity_coherence(mgr)?;

    // Reuse the id already recorded in dr_jwt.txt. Umbrella keys the device
    // record off client_generated_id, so minting a fresh UUID on every run
    // creates a *new* device and abandons the one the persisted DHA keypair is
    // bound to. A fresh UUID is only correct on a genuine first run, or when
    // `--new-id` says a second device is actually wanted.
    let client_gen_id = if new_id {
        let id = Uuid::new_v4().to_string();
        println!("  client_generated_id : {id} (fresh, --new-id)");
        id
    } else {
        match recorded_client_generated_id(mgr) {
            Some(id) => {
                println!("  client_generated_id : {id} (reused from dr_jwt.txt)");
                id
            }
            // First run on this host: there is no prior identity to reuse.
            None => {
                let id = fresh_client_generated_id();
                println!(
                    "  client_generated_id : {id} (fresh{}, no dr_jwt.txt)",
                    fresh_id_origin()
                );
                id
            }
        }
    };
    let (dr_jwt, dev_reg_device_id) = svc
        .register_device(&dev_reg_url, &raw_token, &dpop, &client_gen_id)
        .await
        .context("Failed to complete device registration with Cisco Umbrella API")?;
    println!("  Device Registration: OK");

    // The SSO token was already persisted further up (it must survive a bail);
    // only the DR JWT is new here.
    let dir = mgr.base_dir();
    open_cisco_zta::config::write_private(&dir.join("dr_jwt.txt"), dr_jwt.as_bytes())?;
    let module_device_id = super::acme::module_device_id_from_dr_jwt(&dr_jwt);
    let acme_auth_dr = dr_jwt.clone();
    open_cisco_zta::config::write_private(
        &dir.join("dpop_key.pem"),
        dpop.private_key_pem()?.as_bytes(),
    )?;
    println!("  Saved SSO/DR/DPoP credentials to {:?}", dir);

    let (auth_jwt, device_id, user_id, duo_device_id, dha_base_url, san_map, auth_dpop) =
        if let Some(ref dha_reg_url) = claims.dha_reg_url {
            println!("  DHA Registration URL : {}", dha_reg_url);
            // Re-enroll against the identity already on disk when there is one:
            // the server keys the device ids off the submitted public key, so
            // minting a fresh key here would register yet another device and
            // orphan the previous one. `dha-init` behaves the same way.
            let dha_key_path = mgr.base_dir().join("dha_dpop_key.pem");
            let persisted_pem = fs::read_to_string(&dha_key_path).ok();
            let (reuse_key, needs_persist) =
                select_dha_key(persisted_pem.as_deref(), false, false);
            if reuse_key.is_some() {
                println!("  Reusing existing DHA keypair from {}", dha_key_path.display());
            }
            let (dha_jwt, dha_claims, dha_dpop) = svc
                .register_dha_with_pubkey(dha_reg_url, &raw_token, &dr_jwt, &dpop, os_profile, None, reuse_key)
                .await
                .context("Failed to complete DHA posture registration with Cisco Cloud")?;

            let ztna_dev_id = dha_claims
                .ztna_device_id
                .clone()
                .unwrap_or_else(|| dev_reg_device_id.clone());
            let uid = dha_claims
                .user_id
                .clone()
                .or_else(|| claims.user_id.clone())
                .unwrap_or_else(|| username.clone());
            println!("  DHA Registration   : OK (ZTNA Device ID: {})", ztna_dev_id);

            // Persist the DHA init JWT for offline experiments (injection txid etc.)
            let init_jwt_path = mgr.base_dir().join("init_jwt.txt");
            open_cisco_zta::config::write_private(&init_jwt_path, dha_jwt.as_bytes())?;
            // Persist only when the key is new, so a re-run against an existing
            // identity cannot rewrite the key the device is bound to.
            if needs_persist {
                open_cisco_zta::config::write_private(
                    &dha_key_path,
                    dha_dpop.private_key_pem()?.as_bytes(),
                )?;
            }

            // Duo-side device registration — required before dhaEnrollDone,
            // otherwise the server returns 500 "404 response from DUO".
            // Our own registration/complete is best-effort: the official
            // client (triggered via DHA.SSE.Register injection) also
            // registers the device, so a failure here is not fatal.
            let dha_base = dha_claims.dha_base_url.clone().unwrap_or_default();
            let reg_sig_key = std::env::var("ZTA_REG_SIG_KEY").unwrap_or_default();
            // Signature key for registration_signature: the server stores the
            // dha_enroll_pubkey PEM we sent in enrollInit and verifies the
            // registration_signature against THAT key (= the persisted
            // dha_dpop_key.pem, mode "dha"). Default to "dha"; the legacy
            // enroll-key mode is "ksp".
            let reg_sig_mode = std::env::var("ZTA_REG_SIG_MODE").unwrap_or_else(|_| "dha".to_string());
            match svc
                .register_duo_device(&org_id, &dha_jwt, &dha_base, mgr.base_dir(), &reg_sig_mode, &reg_sig_key)
                .await
            {
                Ok(_) => println!("  Duo Device Registration: OK (direct)"),
                Err(e) => {
                    println!(
                        "  Duo Device Registration (direct): failed — {:#}. Continuing; the\n  official client registration (DHA.SSE.Register injection) may cover it.",
                        e
                    );
                }
            }

            // Exchange the init JWT (enroll.done:write scope) for the real
            // DHA_ENROLL_DONE_JWT (cert.enroll:write scope) via dhaEnrollDone.
            use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
            use base64::Engine as _;
            let done_host = dha_reg_url
                .trim()
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or("")
                .to_string();
            let done_url = format!("https://{}/dhaEnrollDone", done_host);
            let enrollment_id = {
                let b64 = dr_jwt.split('.').nth(1).unwrap_or("");
                let v: serde_json::Value =
                    serde_json::from_slice(&B64.decode(b64).unwrap_or_default())
                        .unwrap_or_default();
                v["module_device_key"]
                    .as_str()
                    .and_then(|s| s.split("::").next())
                    .unwrap_or("")
                    .to_string()
            };
            let done_jwt = match svc
                .complete_dha_done(
                    &done_url,
                    &raw_token,
                    &dr_jwt,
                    &dha_jwt,
                    &dpop,
                    &enrollment_id,
                )
                .await
            {
                Ok(j) => j,
                Err(e) => {
                    let b64 = dha_jwt.split('.').nth(1).unwrap_or("");
                    let v: serde_json::Value =
                        serde_json::from_slice(&B64.decode(b64).unwrap_or_default())
                            .unwrap_or_default();
                    let scope_ok = v["scope"]
                        .as_str()
                        .map(|s| s.contains("cert.enroll"))
                        .unwrap_or(false);
                    if v["authz_done"].as_bool().unwrap_or(false) || scope_ok {
                        println!(
                            "  DHA Enrollment Done : reusing done JWT issued by enroll ({:#})",
                            e
                        );
                        dha_jwt.clone()
                    } else {
                        return Err(e).context("Failed to complete DHA enrollment (dhaEnrollDone)");
                    }
                }
            };
            open_cisco_zta::config::write_private(
                &mgr.base_dir().join("done_jwt.txt"),
                done_jwt.as_bytes(),
            )?;
            println!("  DHA Enrollment Done : OK (done-jwt saved, exp 1h)");

            let done_claims: serde_json::Value = {
                let b64 = done_jwt.split('.').nth(1).unwrap_or("");
                serde_json::from_slice(&B64.decode(b64).unwrap_or_default()).unwrap_or_default()
            };

            // The done JWT identifiers map is the authoritative source for the
            // ACME ZtnaUriList SANs; fall back to locally derived values.
            let mut map = std::collections::HashMap::new();
            if let Some(idents) = done_claims["identifiers"].as_object() {
                for (k, v) in idents {
                    if let Some(s) = v.as_str() {
                        map.insert(k.clone(), s.to_string());
                    }
                }
            }
            map.entry("urn:cisco:sse:dhaid".to_string())
                .or_insert_with(|| {
                    dha_claims
                        .duo_device_id
                        .clone()
                        .or_else(|| claims.duo_device_id.clone())
                        .unwrap_or_else(|| "nil".to_string())
                });
            map.entry("urn:cisco:sse:orgid".to_string())
                .or_insert_with(|| org_id.clone());
            map.entry("urn:cisco:sse:userid".to_string())
                .or_insert_with(|| uid.clone());
            map.entry("urn:cisco:sse:username".to_string())
                .or_insert_with(|| username.clone());
            map.entry("urn:cisco:sse:ztna:deviceid".to_string())
                .or_insert_with(|| ztna_dev_id.clone());
            if let Some(orig) = dha_claims.origin_id.as_ref().or(claims.origin_id.as_ref()) {
                map.entry("urn:cisco:sse:ztna:originid".to_string())
                    .or_insert_with(|| orig.clone());
            }
            if let Ok(v) = std::env::var("ZTA_SAN_DHAID") {
                map.insert("urn:cisco:sse:dhaid".to_string(), v);
            }

            (
                done_jwt,
                ztna_dev_id,
                uid,
                dha_claims.duo_device_id,
                dha_claims.dha_base_url,
                map,
                dha_dpop,
            )
        } else {
            let uid = claims.user_id.clone().unwrap_or_else(|| username.clone());
            let mut map = std::collections::HashMap::new();
            map.insert("urn:cisco:sse:dhaid".to_string(), "nil".to_string());
            map.insert("urn:cisco:sse:orgid".to_string(), org_id.clone());
            map.insert("urn:cisco:sse:userid".to_string(), uid.clone());
            map.insert("urn:cisco:sse:username".to_string(), username.clone());
            map.insert(
                "urn:cisco:sse:ztna:deviceid".to_string(),
                dev_reg_device_id.clone(),
            );
            if let Some(ref orig) = claims.origin_id {
                map.insert("urn:cisco:sse:ztna:originid".to_string(), orig.clone());
            }
            for (k, v) in &claims.identifiers {
                map.entry(k.clone()).or_insert_with(|| v.clone());
            }
            (dr_jwt, dev_reg_device_id, uid, None, None, map, dpop.clone())
        };

    // The ACME order id: the ZTNA device id from the DHA `dhaEnrollDone`
    // ledger — the same value the certificate SAN `ztna:deviceid` carries.
    // It is NOT the DR JWT's `module_device_key` GUID; the two are separate
    // ids and differ on every machine. See
    // docs/official-client-acme-reverse.md §5.1.0.3.1.
    let acme_dir_url = claims
        .acme_dir_url
        .as_deref()
        .unwrap_or("https://prod.acme.sse.cisco.com/acme/acme/directory");

    // Built here, persisted only after ACME issues the certificate. A failed
    // issuance must not overwrite a working enrollment with one whose device id
    // has no matching key on disk -- that leaves the client unusable on the
    // next run, and the old enrollment is not recoverable.
    let enrollment = EnrollmentState {
        org_id: org_id.clone(),
        duo_device_id,
        ztna_device_id: device_id.clone(),
        dha_base_url,
        user_id: user_id.clone(),
        label: Some(format!("SSE enrollment by user {}", username)),
        enrollment_type: Some("CiscoSecureAccess".to_string()),
        local_uid: None,
        enrollment_time: None,
        config_sync_url: config_sync_url.clone(),
        config_etag: None,
        config_hash: None,
        config_sync_interval: Some("10".to_string()),
        last_config_sync_success_time: None,
        choice_id: Some("cisco-secure-access/default".to_string()),
        certificate_expiration_time: None,
        certificate_state: Some("Ok".to_string()),
        client_cert_file: Some(mgr.cert_path().to_string_lossy().to_string()),
        client_key_file: Some(mgr.key_path().to_string_lossy().to_string()),
        acme_dir_url: Some(acme_dir_url.to_string()),
        client_cert_alias: None,
        os_profile: Some(os_profile.to_string()),
        cert_source: Some("pem".to_string()),
        cert_thumbprint: None,
        remote_signer: None,
        remote_signer_script: None,
        remote_signer_thumbprint: None,
    };

    println!("\n[4/4] Setting up Client Credentials & Initial Sync...");

    // The ACME order id is the ZTNA device id — the same value that goes into
    // the certificate SAN `ztna:deviceid` and that `device_id` holds. It comes
    // from the DHA `dhaEnrollDone` response, so it can only be resolved here,
    // after the DHA step; the DR JWT carries `module_device_id`, a different
    // id from a different ledger (docs/official-client-acme-reverse.md
    // §5.1.0.3.1). `ZTA_ACME_ENROLLMENT_ID=guid` restores the old behaviour
    // for A/B comparison.
    let acme_enrollment_id = match std::env::var("ZTA_ACME_ENROLLMENT_ID").as_deref() {
        Ok("guid") => module_device_id.clone().unwrap_or_else(|| device_id.clone()),
        Ok("") | Ok("device") | Err(_) => device_id.clone(),
        Ok(other) => other.to_string(),
    };
    println!("  ACME enrollment id: {}", acme_enrollment_id);
    if let Some(ref mdid) = module_device_id {
        println!("  DR module_device_id: {} (not used for ACME)", mdid);
    }
    let mut san_map = san_map;
    if let Ok(path) = std::env::var("ZTA_SAN_MAP_FILE") {
        let js = std::fs::read_to_string(&path)?;
        let v: serde_json::Value = serde_json::from_str(&js)?;
        if let Some(obj) = v.as_object() {
            san_map.clear();
            for (k, val) in obj {
                if let Some(sv) = val.as_str() {
                    san_map.insert(k.clone(), sv.to_string());
                }
            }
            println!("  SAN map override from {} ({} entries)", path, san_map.len());
        }
    }
    let acme_auth_jwt = match std::env::var("ZTA_ACME_AUTH").as_deref() {
        Ok("dr") => acme_auth_dr.clone(),
        Ok("sso") => raw_token.clone(),
        _ => auth_jwt.clone(),
    };
    // Which key signs the challenge DPoP proof. The default is the DHA keypair
    // (its thumbprint is the `dha_pub_key_hash` the done JWT carries), but the
    // same done JWT also names the enrolment key (`enroll_pub_key_hash`), and
    // the CA may key its device record off either. ZTA_ACME_DPOP_KEY=enroll
    // signs with dpop_key.pem instead, so one run tells the two apart.
    let acme_dpop: std::borrow::Cow<'_, DpopSigner> =
        match std::env::var("ZTA_ACME_DPOP_KEY").as_deref() {
            Ok("enroll") => {
                let pem = std::fs::read_to_string(mgr.base_dir().join("dpop_key.pem"))?;
                println!("  challenge DPoP key: dpop_key.pem (enroll key, ZTA_ACME_DPOP_KEY)");
                std::borrow::Cow::Owned(DpopSigner::from_pem(&pem)?)
            }
            _ => std::borrow::Cow::Borrowed(&auth_dpop),
        };
    issue_then_save(
        mgr,
        &enrollment,
        svc.issue_certificate(
            acme_dir_url,
            &device_id,
            &acme_enrollment_id,
            &san_map,
            &acme_auth_jwt,
            &acme_dpop,
            mgr.base_dir(),
        ),
    )
    .await?;
    println!("  Saved enrollment info to {:?}", mgr.enrollment_path());

    println!("\n[*] Performing initial configuration sync with Cisco Cloud...");
    if let Err(e) = super::diag::cmd_sync(mgr).await {
        tracing::warn!("Initial configuration sync returned note: {:?}", e);
    }

    println!("\n================================================================================");
    println!("                      Enrollment Successfully Configured!                       ");
    println!("================================================================================");
    println!("Configuration directory: {:?}", mgr.base_dir());
    println!("You can now run:");
    #[cfg(target_os = "windows")]
    println!("  open-cisco-zta.exe -c {:?} run\n", mgr.base_dir());
    #[cfg(not(target_os = "windows"))]
    println!("  open-cisco-zta -c {:?} run\n", mgr.base_dir());

    Ok(())
}

/// Issue the certificate first, persist the enrollment afterwards.
///
/// The ordering is the whole point: `enrollment.json` is what every later run
/// reads to find the device id and key paths, so writing it before issuance
/// means a failed ACME run replaces a working enrollment with one that names a
/// device the CA never issued for. The operator is then left with a client that
/// cannot run and no record of what it used to be -- and the next `enroll` starts
/// from the broken state, not the good one.
///
/// Takes the issue future rather than calling it, so a test can pass a failing
/// one without a network round-trip.
async fn issue_then_save(
    mgr: &ConfigManager,
    enrollment: &EnrollmentState,
    issue: impl std::future::Future<Output = Result<()>>,
) -> Result<()> {
    issue.await.context(
        "Failed to issue genuine client mTLS certificate via Cisco ACME; \
         the previous enrollment.json was left untouched",
    )?;
    mgr.save_enrollment(enrollment).with_context(|| {
        // `base_dir`, not `enrollment_path()`: that helper falls back to the
        // official client's file when this one does not exist yet -- which is
        // exactly the state here -- and naming a path we did not write would
        // send the operator to the wrong place.
        format!(
            "Certificate was issued but {} could not be written; re-run enroll",
            mgr.base_dir().join("enrollment.json").display()
        )
    })
}

/// Decodes the payload segment of a JWT into JSON, or `None` when the file is
/// missing / not a well-formed JWT.
fn jwt_payload(tok: &str) -> Option<serde_json::Value> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use base64::Engine as _;
    let b64 = tok.trim().trim_matches('"').split('.').nth(1)?;
    serde_json::from_slice(&B64.decode(b64).ok()?).ok()
}

/// Reads the `client_generated_id` that Umbrella already assigned to this host.
///
/// The DR JWT carries it as `module_device_id`, which is the only local record
/// of what we submitted last time. `None` means "never registered on this host".
fn recorded_client_generated_id(mgr: &ConfigManager) -> Option<String> {
    let dr = fs::read_to_string(mgr.base_dir().join("dr_jwt.txt")).ok()?;
    let payload = jwt_payload(&dr)?;
    payload["module_device_id"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(String::from)
}

fn fresh_client_generated_id() -> String {
    #[cfg(target_os = "macos")]
    {
        if let Some(uuid) = open_cisco_zta::plugins::acidex::macos_platform_uuid() {
            // Official macOS parity: AnyConnectDeviceID::GetDeviceUniqueIDHash
            // hashes the UTF-8 IOPlatformUUID (hyphens kept) with SHA-1 and
            // prints uppercase hex (40 chars), not a UUID v4.
            return open_cisco_zta::plugins::acidex::macos_device_id_from_uuid(&uuid);
        }
    }
    uuid::Uuid::new_v4().to_string()
}

fn fresh_id_origin() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        if open_cisco_zta::plugins::acidex::macos_platform_uuid().is_some() {
            return ", SHA1(IOPlatformUUID)";
        }
    }
    ""
}

/// Which local keypair a claim is supposed to name.
#[derive(Clone, Copy)]
enum Local {
    Dha,
    Enroll,
}

/// Every device identity this host records, plus what the local DHA key says
/// about itself. Collected once so the pre-flight check and `identity-check`
/// cannot drift apart.
struct IdentitySnapshot {    state: Option<String>,
    dr: Option<String>,
    done: Option<String>,
    /// The done JWT's `dha_pub_key_hash` claim: the key the CA will hold us to.
    done_key_hash: Option<String>,
    /// The done JWT's `enroll_pub_key_hash` claim: the registration key.
    done_enroll_key_hash: Option<String>,
    /// The done JWT's full `identifiers` map — what the official client puts in
    /// the ACME order (ZtnaCertRenewalService reads it from the JWT, not from
    /// the leaf being renewed).
    done_identifiers: Option<serde_json::Map<String, serde_json::Value>>,
    /// RFC 7638 thumbprint of the key we would actually sign with.
    local_key_jkt: Option<String>,
    has_local_key: bool,
    /// RFC 7638 thumbprint of `dpop_key.pem`, the device-registration key.
    enroll_key_jkt: Option<String>,
    has_enroll_key: bool,
}

impl IdentitySnapshot {
    fn read(mgr: &ConfigManager) -> Self {
        let dir = mgr.base_dir();
        let claim = |file: &str, key: &str| -> Option<String> {
            let tok = fs::read_to_string(dir.join(file)).ok()?;
            jwt_payload(&tok)?
                .get(key)
                .and_then(|v| v.as_str())
                .map(String::from)
        };
        let key_pem = fs::read_to_string(dir.join("dha_dpop_key.pem")).ok();
        let enroll_pem = fs::read_to_string(dir.join("dpop_key.pem")).ok();
        Self {
            state: fs::read_to_string(dir.join("enrollment.json"))
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
                .and_then(|v| v["ztna_device_id"].as_str().map(String::from)),
            dr: claim("dr_jwt.txt", "module_device_id"),
            done: claim("done_jwt.txt", "ztna_device_id"),
            done_key_hash: claim("done_jwt.txt", "dha_pub_key_hash"),
            done_enroll_key_hash: claim("done_jwt.txt", "enroll_pub_key_hash"),
            done_identifiers: fs::read_to_string(dir.join("done_jwt.txt"))
                .ok()
                .and_then(|t| jwt_payload(&t))
                .and_then(|p| match p.get("identifiers") {
                    Some(serde_json::Value::Object(m)) => Some(m.clone()),
                    _ => None,
                }),
            local_key_jkt: key_pem
                .as_deref()
                .and_then(|p| DpopSigner::from_pem(p).ok())
                .map(|s| s.jkt()),
            has_local_key: key_pem.is_some(),
            enroll_key_jkt: enroll_pem
                .as_deref()
                .and_then(|p| DpopSigner::from_pem(p).ok())
                .map(|s| s.jkt()),
            has_enroll_key: enroll_pem.is_some(),
        }
    }

    /// Nothing on disk yet: a genuine first run, with nothing to be incoherent
    /// with.
    fn is_empty(&self) -> bool {
        self.state.is_none() && self.done.is_none() && self.dr.is_none()
    }

    /// The device ids disagree with each other.
    fn device_mismatch(&self) -> Option<(&str, &str)> {
        match (self.done.as_deref(), self.state.as_deref()) {
            (Some(done), Some(state)) if done != state => Some((done, state)),
            _ => None,
        }
    }

    /// The done JWT was issued for a key other than the one we would sign with.
    ///
    /// This is the mismatch that actually reaches the CA: ACME presents the done
    /// JWT as the DPoP bearer, so the challenge answer is a proof signed by the
    /// local key while the JWT asserts a *different* key's thumbprint. The
    /// refusal is correct — the JWT simply belongs to another device.
    fn key_mismatch(&self) -> Option<(&str, &str)> {
        match (self.done_key_hash.as_deref(), self.local_key_jkt.as_deref()) {
            (Some(claim), Some(local)) if claim != local => Some((claim, local)),
            _ => None,
        }
    }

    /// The done JWT's registration-key claim does not name `dpop_key.pem`.
    ///
    /// Checked separately from `key_mismatch` because the two keys are
    /// independent: on this host the registration key stayed the same across
    /// every ledger while the DHA key was replaced, so a check that only looks
    /// at the bearer key reports one problem where there are two.
    fn enroll_key_mismatch(&self) -> Option<(&str, &str)> {
        match (
            self.done_enroll_key_hash.as_deref(),
            self.enroll_key_jkt.as_deref(),
        ) {
            (Some(claim), Some(local)) if claim != local => Some((claim, local)),
            _ => None,
        }
    }

    fn report(&self) {
        let show = |v: &Option<String>| v.clone().unwrap_or_else(|| "<none>".to_string());
        println!("  Identity on disk:");
        println!("    enrollment.json     : {}", show(&self.state));
        println!("    dr_jwt.txt          : {}", show(&self.dr));
        println!("    done_jwt.txt        : {}", show(&self.done));
        println!(
            "    dha_pub_key_hash    : {} (claimed by done_jwt.txt)",
            show(&self.done_key_hash)
        );
        println!(
            "    dha_dpop_key.pem    : {}{}",
            if self.has_local_key { "present" } else { "<none>" },
            match &self.local_key_jkt {
                Some(jkt) => format!(" (jkt {jkt})"),
                None => String::new(),
            }
        );

        // The four key facts side by side. A mismatch here is what the CA acts
        // on; comparing them pairwise in prose is what let the previous round
        // miss that done_jwt was bound to a replaced key.
        println!("\n  Keys (RFC 7638 thumbprints):");
        println!(
            "    {:<24} {:<50} {}",
            "source", "thumbprint", "matches"
        );
        let rows: [(&str, Local, &Option<String>); 2] = [
            (
                "done_jwt dha_pub_key_hash",
                Local::Dha,
                &self.done_key_hash,
            ),
            (
                "done_jwt enroll_pub_key_hash",
                Local::Enroll,
                &self.done_enroll_key_hash,
            ),
        ];
        for (label, which, claimed) in rows {
            let local = match which {
                Local::Dha => &self.local_key_jkt,
                Local::Enroll => &self.enroll_key_jkt,
            };
            let verdict = match (claimed.as_deref(), local.as_deref()) {
                (Some(c), Some(l)) if c == l => "yes",
                (Some(_), Some(_)) => "NO",
                (Some(_), None) => "no local key",
                (None, _) => "not claimed",
            };
            println!(
                "    {:<24} {:<50} {}",
                label,
                claimed.clone().unwrap_or_else(|| "<none>".into()),
                verdict
            );
        }
        println!(
            "    {:<24} {:<50} {}",
            "dha_dpop_key.pem",
            self.local_key_jkt.clone().unwrap_or_else(|| "<none>".into()),
            if self.has_local_key { "" } else { "absent" }
        );
        println!(
            "    {:<24} {:<50} {}",
            "dpop_key.pem",
            self.enroll_key_jkt.clone().unwrap_or_else(|| "<none>".into()),
            if self.has_enroll_key { "" } else { "absent" }
        );

        if let Some(ref ids) = self.done_identifiers {
            println!("\n  done_jwt identifiers (what the official client sends):");
            let mut keys: Vec<&String> = ids.keys().collect();
            keys.sort();
            for k in keys {
                if let Some(v) = ids[k].as_str() {
                    println!("    {k:<34} {v}");
                }
            }
        }
    }
}

/// Prints the identity snapshot and refuses to continue when it is incoherent.
///
/// `done_jwt.txt` is the only file that tells ACME which device we claim to be,
/// and it is rewritten by `dhaEnrollDone` on every run. A stale one is worse
/// than a missing one: ACME will happily use it, the challenge answer is then
/// signed by a key the JWT does not name, and the CA answers
/// `rejectedIdentifier` — which reads like a server-side policy problem but is
/// really two files describing different devices.
fn check_identity_coherence(mgr: &ConfigManager) -> Result<()> {
    let snap = IdentitySnapshot::read(mgr);
    if snap.is_empty() {
        return Ok(());
    }
    snap.report();

    let dir = mgr.base_dir();
    if let Some((done, state)) = snap.device_mismatch() {
        anyhow::bail!(
            "done_jwt.txt names device {done} but enrollment.json names {state}.\n\
             The done JWT is stale, and ACME would answer it with rejectedIdentifier\n\
             because the CA will not bind that device id to this host's signing key.\n\
             Remove {} and re-run `enroll` so a fresh done JWT is issued for the\n\
             current identity.",
            dir.join("done_jwt.txt").display()
        );
    }
    if let Some((claim, local)) = snap.key_mismatch() {
        anyhow::bail!(
            "done_jwt.txt was issued for dha_pub_key_hash={claim}, but\n\
             {} hashes to {local}.\n\
             The done JWT belongs to a different device: ACME would sign the challenge\n\
             answer with a key the JWT does not name, and the CA would answer\n\
             rejectedIdentifier — correctly. Re-mint the done JWT (`dha-init` then\n\
             `dha-done`), or restore the key this JWT was issued against.",
            dir.join("dha_dpop_key.pem").display()
        );
    }
    Ok(())
}

/// `identity-check`: the same checks as the `enroll` pre-flight, without a
/// network round-trip, so an identity problem can be diagnosed on its own.
///
/// Returns an error only when the files disagree; a host with no enrollment at
/// all is reported as such and exits 0.
pub(crate) fn cmd_identity_check(mgr: &ConfigManager) -> Result<()> {
    let snap = IdentitySnapshot::read(mgr);
    println!("Config directory: {}", mgr.base_dir().display());
    if snap.is_empty() {
        println!("  No enrollment on this host.");
        return Ok(());
    }
    snap.report();

    let mut problems = 0;
    if let Some((done, state)) = snap.device_mismatch() {
        println!("\n  [X] device id: done_jwt.txt={done} != enrollment.json={state}");
        problems += 1;
    } else if snap.done.is_some() && snap.state.is_some() {
        println!("\n  [OK] device id: done_jwt.txt and enrollment.json agree");
    }
    if let Some((claim, local)) = snap.key_mismatch() {
        println!("\n  [X] bearer key: done_jwt.txt claims {claim}");
        println!("                     local key is {local}");
        println!("      The challenge answer is signed by the local key while the JWT");
        println!("      names another, so the CA refuses with rejectedIdentifier.");
        println!("      Fix: re-mint the done JWT (`dha-init` then `dha-done`).");
        problems += 1;
    } else if snap.done_key_hash.is_some() && snap.local_key_jkt.is_some() {
        println!("  [OK] bearer key: done_jwt.txt names the local key");
    }
    if let Some((claim, local)) = snap.enroll_key_mismatch() {
        println!("\n  [X] registration key: done_jwt.txt claims {claim}");
        println!("                        dpop_key.pem is {local}");
        problems += 1;
    } else if snap.done_enroll_key_hash.is_some() && snap.enroll_key_jkt.is_some() {
        println!("  [OK] registration key: done_jwt.txt names dpop_key.pem");
    }
    if snap.done_key_hash.is_some() && !snap.has_local_key {
        println!("\n  [!] done_jwt.txt names a key but dha_dpop_key.pem is missing");
        problems += 1;
    }
    if snap.done_enroll_key_hash.is_some() && !snap.has_enroll_key {
        println!("\n  [!] done_jwt.txt names a key but dpop_key.pem is missing");
        problems += 1;
    }

    if problems > 0 {
        anyhow::bail!("{problems} identity inconsistency(ies) found");
    }
    println!("\n  Identity is coherent.");
    Ok(())
}

/// Split out from [`cmd_dha_init`] so the decision is testable without a network
/// round-trip. The rule it encodes: the server derives the device ids from the
/// submitted public key, so the key must stay stable across re-runs. A new key
/// is minted only on the first run (no file yet) or when explicitly requested.
///
/// Returns `(key, needs_persist)`. `None` for the key means "mint one"; the
/// service mints it and hands it back, which is why persistence is decided
/// here rather than by re-checking the filesystem later.
fn select_dha_key(
    persisted: Option<&str>,
    new_key: bool,
    override_pubkey: bool,
) -> (Option<DpopSigner>, bool) {
    // A pubkey override binds the registration to someone else's key; our own
    // keypair is then only carried along, so don't touch the file.
    if override_pubkey {
        return (None, false);
    }
    if new_key {
        return (None, true);
    }
    match persisted {
        Some(pem) => match DpopSigner::from_pem(pem) {
            Ok(k) => (Some(k), false),
            // Unreadable key: mint a replacement rather than fail the run. The
            // caller persists it, which also repairs the file.
            Err(_) => (None, true),
        },
        None => (None, true),
    }
}

/// Re-run dhaEnrollInit with persisted credentials. If `pubkey` is given, its
/// PEM public key is sent as the `dha_enroll_pubkey` body field so the server
/// binds the registration payload to that key (used for CNG-container signing).
///
/// The DHA keypair is reused from `dha_dpop_key.pem` when present. Only the
/// first run on a host mints a key: the server derives the device ids from the
/// submitted public key, so minting a new one on every call registers a new
/// device and abandons the previous one. `new_key` restores the old behaviour
/// for the case where a fresh key is genuinely wanted.
pub(crate) async fn cmd_dha_init(
    mgr: &ConfigManager,
    pubkey: Option<&std::path::Path>,
    new_key: bool,
    os_profile: open_cisco_zta::plugins::OsProfile,
) -> Result<()> {
    use open_cisco_zta::control::enroll::EnrollmentService;

    let dir = mgr.base_dir();
    let sso_jwt = fs::read_to_string(dir.join("sso_jwt.txt"))
        .context("Missing sso_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let dr_jwt = fs::read_to_string(dir.join("dr_jwt.txt"))
        .context("Missing dr_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let dpop_pem = fs::read_to_string(dir.join("dpop_key.pem"))
        .context("Missing dpop_key.pem: run `enroll` first")?;
    let dpop = DpopSigner::from_pem(&dpop_pem)?;

    let override_pem = match pubkey {
        Some(p) => Some(fs::read_to_string(p).with_context(|| format!("Failed to read {}", p.display()))?),
        None => None,
    };

    // A missing file is the first-run case, so fall back to minting there.
    let dha_key_path = dir.join("dha_dpop_key.pem");
    let persisted_pem = fs::read_to_string(&dha_key_path).ok();
    let (mut reuse_key, needs_persist) =
        select_dha_key(persisted_pem.as_deref(), new_key, override_pem.is_some());
    if reuse_key.is_some() {
        println!("  Reusing existing DHA keypair from {}", dha_key_path.display());
    }
    // Persist before the request: a rejected init must not discard the key the
    // server bound the attempt to, or every retry registers another device.
    if needs_persist {
        let key = reuse_key.get_or_insert_with(DpopSigner::new_random);
        open_cisco_zta::config::write_private(&dha_key_path, key.private_key_pem()?.as_bytes())?;
        println!("  Wrote DHA keypair to {}", dha_key_path.display());
    }

    let dha_reg_url = "https://enroll.ztna.sse.cisco.com/dhaEnrollInit";
    let svc = EnrollmentService::new();
    // The signer the service hands back is the one it already used to mint the
    // init JWT; nothing downstream re-signs with it, so the binding is dropped
    // on purpose rather than kept alive to satisfy the tuple.
    let (dha_jwt, dha_claims, _dha_dpop, jwt_type) = svc
        .register_dha_init_token(
            dha_reg_url,
            &sso_jwt,
            &dr_jwt,
            &dpop,
            os_profile,
            override_pem.as_deref(),
            reuse_key,
        )
        .await
        .context("dhaEnrollInit failed")?;

    let init_jwt_path = dir.join("init_jwt.txt");
    open_cisco_zta::config::write_private(&init_jwt_path, dha_jwt.as_bytes())?;
    println!(
        "  dhaEnrollInit OK (ZTNA Device ID: {})",
        dha_claims.ztna_device_id.as_deref().unwrap_or("?")
    );
    println!(
        "  JWT type            : {}",
        if jwt_type.is_empty() { "<none>" } else { &jwt_type }
    );
    if jwt_type.eq_ignore_ascii_case("dha-enroll-init-jwt") {
        // The init JWT is legitimate and carries duo_enrollment_token (txid),
        // which is exactly what `dha-register` needs.
        println!("  [i] Server returned an INIT jwt, not a done jwt.");
        println!("      That is expected for the staged flow: it still carries the");
        println!("      duo_enrollment_token (txid). Continue with `dha-register`.");
    }
    // duo_enrollment_token is a top-level claim, not an entry in `identifiers`.
    {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        if let Some(payload) = dha_jwt.split('.').nth(1) {
            if let Ok(raw) = URL_SAFE_NO_PAD.decode(payload) {
                if let Ok(claims) = serde_json::from_slice::<serde_json::Value>(&raw) {
                    if let Some(txid) = claims["duo_enrollment_token"].as_str() {
                        println!("  duo_enrollment_token: {txid}");
                    }
                }
            }
        }
    }
    println!("  Init JWT saved to {:?}", init_jwt_path);
    Ok(())
}

/// Duo-side device registration (registration/complete) using the persisted
/// init JWT. This creates the Duo device identity that dhaEnrollDone requires.
pub(crate) async fn cmd_dha_register(mgr: &ConfigManager, reg_sig_mode: &str, reg_sig_key: &str) -> Result<()> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    use open_cisco_zta::control::enroll::EnrollmentService;

    let dir = mgr.base_dir();
    let init_jwt = fs::read_to_string(dir.join("init_jwt.txt"))
        .context("Missing init_jwt.txt: run `enroll` or `dha-init` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let org_id = {
        let enr = fs::read_to_string(dir.join("enrollment.json"))
            .context("Missing enrollment.json")?;
        let v: serde_json::Value = serde_json::from_str(&enr)?;
        v["org_id"].as_str().context("org_id missing").map(String::from)?
    };
    let dha_base_url = {
        let b64 = init_jwt.split('.').nth(1).context("Malformed init JWT")?;
        let claims: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(b64).context("Bad init JWT b64")?)?;
        claims["dha_base_url"]
            .as_str()
            .context("Missing dha_base_url claim")
            .map(String::from)?
    };

    let svc = EnrollmentService::new();
    let resp = svc
        .register_duo_device(&org_id, &init_jwt, &dha_base_url, dir, reg_sig_mode, reg_sig_key)
        .await
        .context("Duo device registration failed")?;
    println!("  registration/complete OK");
    if !resp.is_empty() {
        println!("  response body: {}", resp.chars().take(400).collect::<String>());
    }
    Ok(())
}

/// Send the DHA enrollment completion notification (POST dhaEnrollDone) with a
/// DPoP proof carrying the custom `dha_enroll_ath` claim (SHA-256 of the init JWT).
pub(crate) async fn cmd_dha_done(
    mgr: &ConfigManager,
    jwt_path: Option<&std::path::Path>,
    url_path: &str,
    body_kind: &str,
    url_override: Option<&str>,
    htu_override: Option<&str>,
    ath_kind: &str,
    include_elbdr: bool,
    enrollment_id_override: Option<&str>,
    auth_kind: &str,
    reg_sig_key: Option<&str>,
) -> Result<()> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use open_cisco_zta::crypto::dpop::DpopSigner;

    let dir = mgr.base_dir();
    let sso_jwt = fs::read_to_string(dir.join("sso_jwt.txt"))
        .context("Missing sso_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    let dr_jwt = fs::read_to_string(dir.join("dr_jwt.txt"))
        .context("Missing dr_jwt.txt: run `enroll` first")?
        .trim()
        .trim_matches('"')
        .to_string();
    // Notification variant: DPoP proof signed by the CNG DHA enrollment key
    // (its jkt is the done-jwt dha_pub_key_hash). Default stays the bootstrap
    // DPoP PEM (DHARegistration variant).
    let dpop = if let Ok(pem_path) = std::env::var("ZTA_DPOP_PEM") {
        let pem = fs::read_to_string(&pem_path)
            .with_context(|| format!("read {pem_path}"))?;
        println!("  DPoP signer: PEM {} (override)", pem_path);
        DpopSigner::from_pem(&pem)?
    } else if let Some(key) = reg_sig_key {
        println!("  DPoP signer: CNG KSP key {key:?} (notification variant)");
        DpopSigner::from_cng(key)?
    } else {
        let dpop_pem = fs::read_to_string(dir.join("dpop_key.pem"))
            .context("Missing dpop_key.pem: run `enroll` first")?;
        DpopSigner::from_pem(&dpop_pem)?
    };

    let default_jwt = dir.join("init_jwt.txt");
    let jwt_file = jwt_path.unwrap_or(default_jwt.as_path());
    let init_jwt = fs::read_to_string(jwt_file)
        .with_context(|| format!("Failed to read {}", jwt_file.display()))?
        .trim()
        .trim_matches('"')
        .to_string();

    // dha_base_url claim from the init JWT
    let claims_b64 = init_jwt
        .split('.')
        .nth(1)
        .context("Malformed init JWT")?;
    let claims_json = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .context("Malformed init JWT claims")?;
    let claims: serde_json::Value = serde_json::from_slice(&claims_json)?;
    let base = claims["dha_base_url"]
        .as_str()
        .context("Missing dha_base_url claim")?
        .to_string();
    let txid = claims["duo_enrollment_token"]
        .as_str()
        .unwrap_or("")
        .to_string();
    println!("  dha_base_url : {}", base);
    println!("  txid         : {}", txid);

    let url = match url_override {
        Some(u) => u.to_string(),
        None => {
            // Prefer the dha_reg_url origin from the SSO JWT (WAF-allowed host);
            // fall back to the dha_base_url claim host.
            let reg_origin = fs::read_to_string(dir.join("sso_jwt.txt"))
                .ok()
                .and_then(|t| {
                    let t = t.trim().trim_matches('"');
                    let p = t.split('.').nth(1)?;
                    let c: serde_json::Value =
                        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(p).ok()?).ok()?;
                    let u = c["dha_reg_url"].as_str()?;
                    let rest = u
                        .strip_prefix("https://")
                        .or_else(|| u.strip_prefix("http://"))
                        .unwrap_or(u);
                    let host = rest.split('/').next()?;
                    if host.is_empty() {
                        None
                    } else {
                        Some(format!("https://{}", host))
                    }
                });
            match reg_origin {
                Some(o) => format!("{}/{}", o.trim_end_matches('/'), url_path.trim_start_matches('/')),
                None => format!(
                    "https://{}/{}",
                    base.trim_end_matches('/'),
                    url_path.trim_start_matches('/')
                ),
            }
        }
    };

    let body: Vec<u8> = match body_kind {
        "jwt" => init_jwt.clone().into_bytes(),
        "txid" => txid.clone().into_bytes(),
        _ => Vec::new(),
    };

    // dha_enroll_ath candidate source. Official: this+0x458 is filled from the
    // DHA-enroll-done response (the done-jwt), NOT the init JWT. Standard DPoP
    // ath = SHA256(access token) where the access token is the done-jwt.
    let done_jwt_text = fs::read_to_string(dir.join("dha_done_response.txt"))
        .ok()
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| s.starts_with("eyJ") || s.contains("."));
    let done_hash_claims: serde_json::Value = done_jwt_text
        .as_ref()
        .and_then(|t| t.split('.').nth(1))
        .and_then(|p| URL_SAFE_NO_PAD.decode(p).ok())
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or(serde_json::Value::Null);
    let (ath_input, ath_raw) = match ath_kind {
        "raw" => (init_jwt.clone(), true),
        "done" => (done_jwt_text.clone().unwrap_or_else(|| init_jwt.clone()), false),
        "done-raw" => (done_jwt_text.clone().unwrap_or_else(|| init_jwt.clone()), true),
        "dha-hash" => (
            done_hash_claims["dha_pub_key_hash"].as_str().unwrap_or("").to_string(),
            true,
        ),
        "enroll-hash" => (
            done_hash_claims["enroll_pub_key_hash"].as_str().unwrap_or("").to_string(),
            true,
        ),
        // Official dha_enroll_ath = SHA256(this+0x458), where +0x458 is the
        // posture client's result from processing the DHA enrollment command.
        // The command's direct input is duo_enrollment_token (txid) - never
        // tested in the earlier JWT-only ath matrix.
        "txid" => (txid.clone(), false),
        "txid-raw" => (txid.clone(), true),
        // Experiment escape hatch: hash an arbitrary string (e.g. the posture
        // response body, "OK", the attestation report) as dha_enroll_ath.
        _ => {
            if let Ok(v) = std::env::var("ZTA_ATH_INPUT") {
                (v, false)
            } else if let Ok(p) = std::env::var("ZTA_ATH_FILE") {
                (fs::read_to_string(p).unwrap_or_default(), false)
            } else {
                (init_jwt.clone(), false)
            }
        }
    };
    let proof = dpop.generate_dha_done_proof(
        "POST",
        &url,
        &sso_jwt,
        &dr_jwt,
        &ath_input,
        ath_raw,
        include_elbdr,
        htu_override,
    )?;
    let bearer = match auth_kind {
        "init" => init_jwt.clone(),
        "dr" => dr_jwt.clone(),
        // Notification variant per official client (0x543589): Authorization
        // carries "DPOP " + the DPoP proof itself (jwk = DHA enrollment key,
        // htu + dha_enroll_ath claims), NOT a bearer JWT.
        "proof" => proof.clone(),
        // The freshly minted dha-enroll-done-jwt as DPOP bearer.
        "done" => fs::read_to_string(dir.join("dha_done_response.txt"))
            .context("Missing dha_done_response.txt (run dha-done first)")?
            .trim()
            .trim_matches('"')
            .to_string(),
        _ => sso_jwt.clone(),
    };
    let auth_header = format!("DPOP {}", bearer);

    // enrollment id candidate: UUID part of module_device_key claim (dr jwt)
    let enrollment_id = match enrollment_id_override {
        Some(s) => s.to_string(),
        None => {
            let dr_b64 = dr_jwt.split('.').nth(1).unwrap_or("");
            let v: serde_json::Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD.decode(dr_b64).unwrap_or_default(),
            )
            .unwrap_or_default();
            v["module_device_key"]
                .as_str()
                .and_then(|s| s.split("::").next())
                .unwrap_or("")
                .to_string()
        }
    };

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(20))
        .build()?;
    let mut req = client
        .post(&url)
        .header(reqwest::header::AUTHORIZATION, &auth_header)
        .header("Dpop", &proof)
        .header("x-zta-enrollment-id", &enrollment_id);
    if !body.is_empty() {
        req = req.header(reqwest::header::CONTENT_TYPE, "application/jwt");
    }
    let resp = req
        .body(body)
        .send()
        .await
        .context("dhaEnrollDone request failed")?;

    let status = resp.status();
    println!("  enrollment-id: {}", enrollment_id);
    println!("  status       : {}", status);
    for (k, v) in resp.headers().iter() {
        println!("  {} : {}", k, v.to_str().unwrap_or(""));
    }
    let text = resp.text().await?;
    println!("  body         : {}...", &text.chars().take(600).collect::<String>());
    let _ = open_cisco_zta::config::write_private(&dir.join("dha_done_response.txt"), text.as_bytes());
    if status.is_success() {
        // `done_jwt.txt` is what `acme` reads, so a staged run must refresh it.
        // Leaving it stale silently points ACME at the previous device's done
        // JWT (and at a `dha_pub_key_hash` no local key matches), which looks
        // like a key/identifier bug rather than a missing write.
        let trimmed = text.trim().trim_matches('"');
        if trimmed.split('.').count() == 3 {
            open_cisco_zta::config::write_private(&dir.join("done_jwt.txt"), trimmed.as_bytes())?;
            println!("  done JWT saved to {:?}", dir.join("done_jwt.txt"));
        } else {
            println!("  [warn] response is not a 3-segment JWT; done_jwt.txt left untouched");
        }
        println!("  dhaEnrollDone OK");
    } else {
        anyhow::bail!("dhaEnrollDone rejected with HTTP {}", status);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{issue_then_save, select_dha_key};
    use open_cisco_zta::config::{ConfigManager, EnrollmentState};
    use open_cisco_zta::crypto::dpop::DpopSigner;
    use std::fs;
    use std::path::PathBuf;

    #[test]
    fn macos_device_id_matches_official_sha1_uppercase_hex() {
        // AnyConnectDeviceID::GetDeviceUniqueIDHash: SHA-1 over the raw
        // IOPlatformUUID string (hyphens included), uppercase hex, 40 chars.
        assert_eq!(
            open_cisco_zta::plugins::acidex::macos_device_id_from_uuid(
                "7B2C9F4A-1D3E-5A6B-8C7D-9E0F1A2B3C4D"
            ),
            "178979CD88D60E90604B91EA29EC4E331200CB15"
        );
    }

    /// The behaviour this whole change exists for: a second `dha-init` must
    /// present the same public key, because the server derives the device ids
    /// from it. Reusing the persisted key is what keeps the device stable.
    #[test]
    fn persisted_key_is_reused_and_not_rewritten() {
        let original = DpopSigner::new_random();
        let pem = original.private_key_pem().unwrap();

        let (key, needs_persist) = select_dha_key(Some(&pem), false, false);

        let key = key.expect("an existing key must be reused, not re-minted");
        assert!(!needs_persist, "a reused key must not be written back");
        assert_eq!(
            key.jkt(),
            original.jkt(),
            "reuse must preserve the JWK thumbprint, i.e. the device identity"
        );
    }

    /// First run on a host: no file yet, so mint one and write it.
    #[test]
    fn first_run_mints_and_persists() {
        let (key, needs_persist) = select_dha_key(None, false, false);

        assert!(key.is_none(), "nothing to reuse on a first run");
        assert!(needs_persist, "the freshly minted key must be saved");
    }

    /// `--new-key` must both mint and overwrite. Guarding persistence on
    /// `!path.exists()` instead would silently skip the write here, because the
    /// old file is still present — that was the bug this flag exposed.
    #[test]
    fn new_key_mints_and_overwrites_even_when_a_file_exists() {
        let original = DpopSigner::new_random();
        let pem = original.private_key_pem().unwrap();

        let (key, needs_persist) = select_dha_key(Some(&pem), true, false);

        assert!(key.is_none(), "--new-key must not reuse the persisted key");
        assert!(
            needs_persist,
            "--new-key must persist even though dha_dpop_key.pem already exists"
        );
    }

    /// A `--pubkey` override binds the server to that PEM, so our keypair is
    /// incidental and the file must be left alone.
    #[test]
    fn pubkey_override_leaves_the_file_alone() {
        let original = DpopSigner::new_random();
        let pem = original.private_key_pem().unwrap();

        for (persisted, new_key) in [(Some(pem.as_str()), false), (None, true)] {
            let (key, needs_persist) = select_dha_key(persisted, new_key, true);
            assert!(key.is_none(), "override path does not reuse our key");
            assert!(!needs_persist, "override path must not touch dha_dpop_key.pem");
        }
    }

    /// A corrupt file should not abort the run; mint a replacement and repair it.
    #[test]
    fn unreadable_persisted_key_is_replaced() {
        let (key, needs_persist) = select_dha_key(Some("not a pem"), false, false);

        assert!(key.is_none(), "an unparseable key cannot be reused");
        assert!(needs_persist, "the bad file must be replaced");
    }

    /// The ordering this change exists for: a failed ACME issuance must not
    /// replace a working enrollment with one whose certificate never existed.
    ///
    /// Uses `base_dir().join("enrollment.json")` rather than `enrollment_path()`:
    /// that helper falls back to the *official client's* enrollment file when the
    /// primary one is missing, so a machine running Cisco Secure Client would make
    /// this test read someone else's state. `save_enrollment` already writes to
    /// `base_dir` directly, so the two agree.
    #[tokio::test]
    async fn enrollment_is_saved_only_after_certificate_issuance() -> anyhow::Result<()> {
        struct TestDir(PathBuf);
        impl Drop for TestDir {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let path = std::env::temp_dir().join(format!("zta-enrollment-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&path)?;
        let dir = TestDir(path);
        let mgr = ConfigManager::with_dir(&dir.0);
        let old: EnrollmentState = serde_json::from_value(serde_json::json!({
            "org_id": "test-org",
            "user_id": "test-user",
            "ztna_device_id": "old-device",
            "config_sync_url": "https://example.invalid"
        }))?;
        mgr.save_enrollment(&old)?;
        let path = dir.0.join("enrollment.json");
        let before = fs::read(&path)?;
        let next = EnrollmentState {
            ztna_device_id: "new-device".into(),
            ..old
        };

        // Failure path: the error propagates, and the file on disk is byte-for-byte
        // what it was. `before` is a full copy, not a parsed comparison, so a
        // rewrite that happens to round-trip through the same values still fails.
        let result = issue_then_save(&mgr, &next, async {
            anyhow::bail!("simulated certificate issuance failure");
        })
        .await;
        let error = result.expect_err("issuance failure must be returned");
        assert_eq!(
            error.root_cause().to_string(),
            "simulated certificate issuance failure"
        );
        assert_eq!(
            fs::read(&path)?,
            before,
            "failed issuance must preserve enrollment"
        );

        // Success path: nothing is written *during* issuance either -- that is
        // the same bug one step earlier.
        issue_then_save(&mgr, &next, async {
            assert_eq!(
                fs::read(&path)?,
                before,
                "enrollment must not change during issuance"
            );
            Ok(())
        })
        .await?;
        let saved: EnrollmentState = serde_json::from_slice(&fs::read(&path)?)?;
        assert_eq!(saved.ztna_device_id, "new-device");
        Ok(())
    }
}
