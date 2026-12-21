use crate::crypto::acme::AcmeClient;
use crate::crypto::dpop::DpopSigner;
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// Build the `ztna-renew` JWT with an already-loaded signing key. This is
/// deliberately shared by the Windows CNG path and the PEM/P256 path: the CA
/// accepts the proof only when the certificate key itself signs the challenge,
/// regardless of whether that key lives in TPM/CNG or a local PEM file.
pub fn build_renewal_jwt_with_signer(
    token: &str,
    x5c: &[String],
    signer: &DpopSigner,
) -> Result<String> {
    let header = serde_json::json!({
        "typ": "JWT",
        "alg": "ES256",
        "kid": "2019-01-01",
        "x5c": x5c
    });
    let payload = serde_json::json!({ "token": token });

    let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
    let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload)?);
    let input = format!("{h}.{p}");
    let sig = signer.sign_jwt_es256(&input)?;
    Ok(format!("{input}.{sig}"))
}

/// Build the renewal `x5c` chain from a PEM leaf certificate: leaf first, then
/// every remaining certificate in the PEM bundle (normally the intermediate).
/// The official client keeps the chain it received at issuance, and the CA
/// expects the leaf key to sign the challenge. This helper also works for a
/// self-enrolled PEM identity that has no CNG key container.
pub fn renewal_x5c_from_pem(cert_pem: &str) -> Result<Vec<String>> {
    let certs = openssl::x509::X509::stack_from_pem(cert_pem.as_bytes())
        .context("parse client certificate PEM bundle")?;
    if certs.is_empty() {
        bail!("client certificate PEM contains no CERTIFICATE block");
    }
    let mut out = Vec::with_capacity(certs.len());
    for cert in certs {
        out.push(URL_SAFE_NO_PAD.encode(cert.to_der()?));
    }
    Ok(out)
}

/// Recover the leaf key's device id from a PEM certificate.
pub fn device_id_from_pem_cert(cert_pem: &str) -> Result<String> {
    let leaf = openssl::x509::X509::from_pem(cert_pem.as_bytes())
        .context("parse client certificate leaf PEM")?;
    let cn = leaf
        .subject_name()
        .entries()
        .find(|e| e.object().nid() == openssl::nid::Nid::COMMONNAME)
        .and_then(|e| e.data().to_string().ok())
        .context("client certificate has no subject CN")?;
    cn.strip_prefix("urn:cisco:sse:ztna:deviceid:")
        .map(str::to_string)
        .filter(|s| !s.is_empty())
        .context("client certificate CN is not urn:cisco:sse:ztna:deviceid:<id>")
}

#[derive(Debug, Clone, Deserialize)]
pub struct EnrollInitResponse {
    #[serde(rename = "sso-begin-url")]
    pub sso_begin_url: Option<String>,
    #[serde(rename = "sso-end-url")]
    pub sso_end_url: Option<String>,
    #[serde(rename = "jwt-location")]
    pub jwt_location: Option<String>,
    #[serde(rename = "dha_base_url")]
    pub dha_base_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsoClaims {
    pub sub: Option<String>,
    pub username: Option<String>,
    pub user_id: Option<String>,
    pub origin_id: Option<String>,
    pub duo_device_id: Option<String>,
    pub ztna_device_id: Option<String>,
    pub dha_base_url: Option<String>,
    pub dev_reg_url: Option<String>,
    pub dha_reg_url: Option<String>,
    pub acme_dir_url: Option<String>,
    pub config_sync_url: Option<String>,
    #[serde(default)]
    pub identifiers: HashMap<String, String>,
}

/// Build a redacted DHA response dump for opt-in protocol debugging.
/// Header names come from the shared sensitive list; JWT/Bearer values inside
/// the body and non-sensitive headers are masked as well.
fn format_dha_dump(
    status: http::StatusCode,
    headers: &[(String, String)],
    body: &str,
) -> String {
    let mut dump = format!("status: {}\r\n", status);
    for (name, value) in headers {
        if crate::dataplane::mux::is_sensitive_header(name) {
            dump.push_str(&format!("{}: <redacted>\r\n", name));
        } else {
            dump.push_str(&format!(
                "{}: {}\r\n",
                name,
                crate::dataplane::mux::redact_secrets(value)
            ));
        }
    }
    dump.push_str("\r\n");
    dump.push_str(&crate::dataplane::mux::redact_secrets(body));
    dump
}

pub struct EnrollmentService {
    bootstrap_url: String,
}

impl Default for EnrollmentService {
    fn default() -> Self {
        Self::new()
    }
}

impl EnrollmentService {
    pub fn new() -> Self {
        Self {
            bootstrap_url: "https://enroll.ztna.sse.cisco.com/enrollInit".to_string(),
        }
    }

    pub async fn bootstrap(&self, dpop: &DpopSigner) -> Result<EnrollInitResponse> {
        let payload = serde_json::json!({
            "type": "CiscoSecureAccess",
            "choice_id": "cisco-secure-access/default"
        });
        let body_bytes = serde_json::to_vec(&payload)?;

        // enrollInit's verifier expects JOSE (raw P1363) ECDSA signatures,
        // while devices.api.umbrella.com expects DER; keep this one explicit.
        let proof = dpop.generate_proof_with_body_enc(
            "POST",
            &self.bootstrap_url,
            None,
            Some(&body_bytes),
            "raw",
        )?;

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()?;
        let resp = client
            .post(&self.bootstrap_url)
            .header(CONTENT_TYPE, "application/json")
            .header("Dpop", proof)
            .body(body_bytes)
            .send()
            .await?
            .error_for_status()?;

        let init: EnrollInitResponse = resp.json().await?;
        Ok(init)
    }

    pub fn parse_sso_jwt(jwt_str: &str) -> Result<SsoClaims> {
        let trimmed = jwt_str.trim().trim_matches('"');
        let parts: Vec<&str> = trimmed.split('.').collect();
        if parts.len() < 2 {
            bail!("Invalid JWT format: expected at least 2 dot-separated segments");
        }

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(parts[1])
            .or_else(|_| URL_SAFE_NO_PAD.decode(format!("{}=", parts[1])))
            .or_else(|_| URL_SAFE_NO_PAD.decode(format!("{}==", parts[1])))
            .context("Failed to base64url-decode JWT payload")?;

        let value: serde_json::Value = serde_json::from_slice(&payload_bytes)
            .context("JWT payload is not valid JSON")?;

        let normalize_url = |s: &str| -> String {
            if s.contains("://") {
                s.to_string()
            } else {
                format!("https://{}", s)
            }
        };

        let sub = value.get("sub").and_then(|v| v.as_str()).map(String::from);
        let username = value.get("username").and_then(|v| v.as_str()).map(String::from);
        let dev_reg_url = value
            .get("dev_reg_url")
            .and_then(|v| v.as_str())
            .map(normalize_url);
        let dha_reg_url = value
            .get("dha_reg_url")
            .and_then(|v| v.as_str())
            .map(normalize_url);
        let acme_dir_url = value
            .get("acme_dir_url")
            .and_then(|v| v.as_str())
            .map(normalize_url);
        let config_sync_url = value
            .get("config_sync_url")
            .and_then(|v| v.as_str())
            .map(normalize_url);

        let mut identifiers = HashMap::new();
        if let Some(map) = value.get("identifiers").and_then(|v| v.as_object()) {
            for (k, v) in map {
                let val_str = match v {
                    serde_json::Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                identifiers.insert(k.clone(), val_str);
            }
        }

        let user_id = identifiers
            .get("urn:cisco:sse:userid")
            .cloned()
            .or_else(|| value.get("oid_user").and_then(|v| v.as_str()).map(String::from))
            .or_else(|| value.get("user_id").and_then(|v| v.as_str()).map(String::from))
            .or_else(|| value.get("uid").and_then(|v| v.as_str()).map(String::from));

        let origin_id = identifiers
            .get("urn:cisco:sse:ztna:originid")
            .cloned()
            .or_else(|| identifiers.get("originId").cloned())
            .or_else(|| value.get("origin_id").and_then(|v| v.as_str()).map(String::from));

        let ztna_device_id = identifiers
            .get("urn:cisco:sse:ztna:deviceid")
            .cloned()
            .or_else(|| value.get("ztna_device_id").and_then(|v| v.as_str()).map(String::from));

        let duo_device_id = value
            .get("duo_device_id")
            .and_then(|v| v.as_str())
            .map(String::from);

        let dha_base_url = value
            .get("dha_base_url")
            .and_then(|v| v.as_str())
            .map(String::from);

        Ok(SsoClaims {
            sub,
            username,
            user_id,
            origin_id,
            duo_device_id,
            ztna_device_id,
            dha_base_url,
            dev_reg_url,
            dha_reg_url,
            acme_dir_url,
            config_sync_url,
            identifiers,
        })
    }

    pub async fn register_device(
        &self,
        dev_reg_url: &str,
        sso_jwt: &str,
        dpop: &DpopSigner,
        client_generated_id: &str,
    ) -> Result<(String, String)> {
        // Schema reverse-engineered from csc_zta_agent
        // SSEZtnaEnroller::actionSendDeviceRegRequest (0x53a050): exactly four
        // keys — client_generated_id (uuid cached in a global), module_type_id
        // (immediate 0x39 = 57), module_independent_device_id, timestamp
        // (epoch seconds, GetSystemTimeAsFileTime / 1e7). No other fields.
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let body_json = serde_json::json!({
            "client_generated_id": client_generated_id,
            "module_type_id": 57,
            "module_independent_device_id": client_generated_id,
            "timestamp": timestamp,
        });

        let body_bytes = serde_json::to_vec(&body_json)?;

        // Cisco Umbrella API requires DPoP proof with ath (SSO JWT hash) and body_hash (JSON body hash)
        let dpop_proof = dpop.generate_proof_with_body(
            "POST",
            dev_reg_url,
            Some(sso_jwt),
            Some(&body_bytes),
        )?;

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()?;

        // Cisco Secure Client sends composite Authorization header: DPOP <JWT>, Bearer <JWT>
        let auth_header = format!("DPOP {}, Bearer {}", sso_jwt, sso_jwt);

        let resp = client
            .post(dev_reg_url)
            .header(AUTHORIZATION, &auth_header)
            .header("Dpop", &dpop_proof)
            .header(CONTENT_TYPE, "application/json")
            .body(body_bytes)
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            bail!("Device registration rejected (HTTP {})", status.as_u16());
        }

        let text = resp.text().await?;
        // NOTE: a 201 Created with an EMPTY body is a legal success path in the
        // official agent (parseDeviceRegResponse 0x53be00 logs
        // "received 201 Created with empty body in device registration
        // response" and continues without a DR_JWT). Treat it as OK.
        if text.trim().is_empty() {
            tracing::info!(
                "Device registration: {} with empty body (legal success, no DR_JWT)",
                status
            );
            return Ok((sso_jwt.to_string(), client_generated_id.to_string()));
        }
        let body: serde_json::Value = serde_json::from_str(&text)
            .unwrap_or(serde_json::Value::Null);

        let dr_jwt = body
            .get("DR_JWT")
            .or_else(|| body.get("dr_jwt"))
            .and_then(|v| v.as_str())
            .unwrap_or("");

        // The server keys the device record off the *submitted*
        // client_generated_id, so an absent echo is not an error — but a
        // *different* echo means the server reassigned us, and silently keeping
        // the old value would hand ACME a device id that no server-side key
        // binding points at. That mismatch is exactly why the rejectedIdentifier
        // investigation ran for weeks: the two ids diverged with no output.
        let assigned_device_id = match body
            .get("ztna_device_id")
            .or_else(|| body.get("device_id"))
            .and_then(|v| v.as_str())
        {
            Some(id) if id == client_generated_id => id.to_string(),
            Some(id) => {
                tracing::warn!(
                    submitted = client_generated_id,
                    assigned = id,
                    "Device registration reassigned the device id; the local \
                     client_generated_id is now stale"
                );
                println!(
                    "  [!] server assigned device id {id} (submitted {client_generated_id})"
                );
                id.to_string()
            }
            None => {
                tracing::info!(
                    client_generated_id,
                    "Registration response carried no device id; keeping the submitted value"
                );
                client_generated_id.to_string()
            }
        };

        let effective_jwt = if dr_jwt.is_empty() {
            tracing::info!("DR_JWT not returned separately, continuing with SSO JWT");
            sso_jwt.to_string()
        } else {
            dr_jwt.to_string()
        };

        Ok((effective_jwt, assigned_device_id))
    }

    /// Performs Cisco DHA registration (`actionSendDhaRegistrationRequest`), exchanging
    /// `SSO_JWT` + `DR_JWT` + device posture (`acidex`) for `DHA_ENROLL_DONE_JWT`.
    /// `DHA_ENROLL_DONE_JWT` contains the authoritative ACME `identifiers` map and serves
    /// as the bearer/DPoP token for responding to the ACME `ztna-jwt` challenge.
    pub async fn register_dha(
        &self,
        dha_reg_url: &str,
        sso_jwt: &str,
        dr_jwt: &str,
        dpop: &DpopSigner,
        os_profile: crate::plugins::OsProfile,
    ) -> Result<(String, SsoClaims, DpopSigner)> {
        self.register_dha_with_pubkey(dha_reg_url, sso_jwt, dr_jwt, dpop, os_profile, None, None)
            .await
    }

    /// Same as `register_dha`, but allows overriding the `dha_enroll_pubkey`
    /// body field (the key the server binds to the registration payload for
    /// later signature verification of the SSE report).
    pub async fn register_dha_with_pubkey(
        &self,
        dha_reg_url: &str,
        sso_jwt: &str,
        dr_jwt: &str,
        dpop: &DpopSigner,
        os_profile: crate::plugins::OsProfile,
        dha_enroll_pubkey_override: Option<&str>,
        reuse_key: Option<DpopSigner>,
    ) -> Result<(String, SsoClaims, DpopSigner)> {
        // The key pair whose public key is registered here is bound to the
        // returned DHA_ENROLL_DONE_JWT. Callers must reuse it to sign the
        // subsequent ACME ztna-jwt challenge proof.
        //
        // The server derives the device ids from that public key, so minting a
        // fresh one on every call registers a *new* device and strands the
        // previous one. `reuse_key` lets a caller re-enroll against an existing
        // identity instead.
        let dha_dpop = match reuse_key {
            Some(k) => k,
            None => DpopSigner::new_random(),
        };
        let dha_enroll_pubkey = match dha_enroll_pubkey_override {
            Some(pem) => pem.to_string(),
            None => dha_dpop.public_key_pem()?,
        };
        let acidex = crate::plugins::acidex::AcidexPayload::with_profile(os_profile).acidex;

        let body_json = serde_json::json!({
            "acidex": acidex,
            "dha_enroll_pubkey": dha_enroll_pubkey,
        });
        let body_bytes = serde_json::to_vec(&body_json)?;

        let dpop_proof = dpop.generate_dha_proof(
            "POST",
            dha_reg_url,
            sso_jwt,
            dr_jwt,
            &body_bytes,
        )?;

        let auth_header = format!("DPOP {}, DPOP {}", sso_jwt, dr_jwt);

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()?;

        let request_id = uuid::Uuid::new_v4();
        let resp = client
            .post(dha_reg_url)
            .header(AUTHORIZATION, &auth_header)
            .header("Dpop", &dpop_proof)
            .header(CONTENT_TYPE, "application/json")
            .header("x-request-id", request_id.to_string())
            .body(body_bytes)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| format!("DHA registration request failed (x-request-id: {request_id})"))?;

        let status = resp.status();
        let content_type = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let jwt_type = resp
            .headers()
            .get("SSE-Enroll-JWT-Type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        // Raw response dump for protocol analysis, opt-in via ZTA_DUMP_DHA=1.
        // Disabled by default. Writes under <ConfigDir>/debug (the installer
        // restricts ConfigDir to SYSTEM + Administrators) and redacts JWT and
        // Bearer values before touching disk.
        let dump_enabled = std::env::var("ZTA_DUMP_DHA").ok().as_deref() == Some("1");
        let dump_headers: Vec<(String, String)> = if dump_enabled {
            resp.headers()
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string()))
                .collect()
        } else {
            Vec::new()
        };
        let text = resp.text().await.map_err(reqwest::Error::without_url).with_context(|| {
            format!("Could not read DHA registration response (HTTP {}, x-request-id: {request_id})", status.as_u16())
        })?;
        if dump_enabled {
            let debug_dir = crate::config::ConfigManager::default_dir().join("debug");
            if fs::create_dir_all(&debug_dir).is_ok() {
                let dump = format_dha_dump(status, &dump_headers, &text);
                let _ = crate::config::write_private(
                    &debug_dir.join("dha_reg_response_dump.txt"),
                    dump.as_bytes(),
                );
            }
        }

        let result = Self::process_dha_response(
            status,
            request_id,
            &jwt_type,
            &content_type,
            &text,
            dha_dpop,
        )?;
        tracing::info!("DHA registration succeeded");
        Ok(result)
    }

    /// `dhaEnrollInit` counterpart that returns the JWT *and* the server's
    /// `SSE-Enroll-JWT-Type` marker instead of rejecting an `init` reply.
    ///
    /// The full `enroll` flow wants a done JWT and must not silently continue
    /// on an init response, which is what [`register_dha_with_pubkey`] enforces.
    /// The staged `dha-init` command is the opposite: its whole job is to
    /// capture whatever `dhaEnrollInit` hands back — including the init JWT,
    /// which carries the `duo_enrollment_token` (txid) needed by
    /// `dha-register` — so the caller can decide what to do with it.
    ///
    /// `reuse_key` lets the caller supply an existing DHA keypair instead of
    /// minting a fresh one. This matters more than it looks: the server derives
    /// the `ztna_device_id` / `duo_device_id` from the submitted public key, so
    /// a fresh key on every call creates a *new device* every time and strands
    /// the previous one. A re-run against an existing enrollment must pass the
    /// persisted key here.
    pub async fn register_dha_init_token(
        &self,
        dha_reg_url: &str,
        sso_jwt: &str,
        dr_jwt: &str,
        dpop: &DpopSigner,
        os_profile: crate::plugins::OsProfile,
        dha_enroll_pubkey_override: Option<&str>,
        reuse_key: Option<DpopSigner>,
    ) -> Result<(String, SsoClaims, DpopSigner, String)> {
        let dha_dpop = match reuse_key {
            Some(k) => k,
            None => DpopSigner::new_random(),
        };
        let dha_enroll_pubkey = match dha_enroll_pubkey_override {
            Some(pem) => pem.to_string(),
            // An explicit --pubkey override wins, and then the reusable key is
            // only carried for the caller; the server binds to the PEM above.
            None => dha_dpop.public_key_pem()?,
        };
        let acidex = crate::plugins::acidex::AcidexPayload::with_profile(os_profile).acidex;

        let body_json = serde_json::json!({
            "acidex": acidex,
            "dha_enroll_pubkey": dha_enroll_pubkey,
        });
        let body_bytes = serde_json::to_vec(&body_json)?;

        let dpop_proof =
            dpop.generate_dha_proof("POST", dha_reg_url, sso_jwt, dr_jwt, &body_bytes)?;
        let auth_header = format!("DPOP {}, DPOP {}", sso_jwt, dr_jwt);

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()?;

        let request_id = uuid::Uuid::new_v4();
        let resp = client
            .post(dha_reg_url)
            .header(AUTHORIZATION, &auth_header)
            .header("Dpop", &dpop_proof)
            .header(CONTENT_TYPE, "application/json")
            .header("x-request-id", request_id.to_string())
            .body(body_bytes)
            .send()
            .await
            .map_err(reqwest::Error::without_url)
            .with_context(|| {
                format!("DHA registration request failed (x-request-id: {request_id})")
            })?;

        let status = resp.status();
        let jwt_type = resp
            .headers()
            .get("SSE-Enroll-JWT-Type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let text = resp.text().await.map_err(reqwest::Error::without_url).with_context(|| {
            format!(
                "Could not read DHA registration response (HTTP {}, x-request-id: {request_id})",
                status.as_u16()
            )
        })?;

        if !status.is_success() {
            let category = if text.contains("unsupported OS") {
                ": unsupported OS"
            } else {
                ""
            };
            // The body is short and carries the actual reason; printing only the
            // byte count makes a diagnosable refusal look opaque.
            tracing::error!(
                "DHA init failed (HTTP {}, {} bytes): {}",
                status.as_u16(),
                text.len(),
                text.chars().take(400).collect::<String>()
            );
            bail!(
                "DHA registration rejected (HTTP {}, x-request-id: {request_id}){category}\n\
                 response body: {}",
                status.as_u16(),
                text.chars().take(400).collect::<String>()
            );
        }

        let (dha_jwt, dha_claims) = Self::parse_dha_token(&text).map_err(|_| {
            anyhow::anyhow!(
                "Invalid DHA enrollment token response (HTTP {}, x-request-id: {request_id})",
                status.as_u16()
            )
        })?;
        Ok((dha_jwt, dha_claims, dha_dpop, jwt_type))
    }

    fn process_dha_response(
        status: reqwest::StatusCode,
        request_id: uuid::Uuid,
        jwt_type: &str,
        content_type: &str,
        text: &str,
        dha_dpop: DpopSigner,
    ) -> Result<(String, SsoClaims, DpopSigner)> {
        let http = status.as_u16();
        if !status.is_success() {
            // Report the known rejection category without echoing the reply.
            // The body is deliberately not logged: it can carry tenant
            // identifiers and is attacker-influenced.
            let category = if text.contains("unsupported OS") {
                ": unsupported OS — the DHA service rejected this OS profile for the tenant (server-side posture policy)"
            } else {
                ""
            };
            tracing::error!(
                "DHA registration failed (HTTP {http}, {}, {} bytes, jwt_type {})",
                if content_type.is_empty() { "<none>" } else { content_type },
                text.len(),
                if jwt_type.is_empty() { "<none>" } else { jwt_type }
            );
            bail!("DHA registration rejected (HTTP {http}, x-request-id: {request_id}){category}");
        }
        // An init JWT means the device still needs the Duo `registration/complete`
        // step. The caller runs it next and then exchanges the init JWT for the
        // done JWT via `dhaEnrollDone`, so this is the staged flow, not a failure.
        if jwt_type.trim().eq_ignore_ascii_case("dha-enroll-init-jwt") {
            tracing::info!("DHA returned an init JWT; continuing with staged Duo registration");
        }
        let (dha_jwt, dha_claims) = Self::parse_dha_token(text).map_err(|_| {
            anyhow::anyhow!("Invalid DHA enrollment token response (HTTP {http}, x-request-id: {request_id})")
        })?;
        Ok((dha_jwt, dha_claims, dha_dpop))
    }

    fn parse_dha_token(text: &str) -> Result<(String, SsoClaims)> {
        let trimmed = text.trim().trim_matches('"');
        let dha_jwt = if trimmed.starts_with("eyJ") {
            trimmed.to_string()
        } else if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(s) = json_val.as_str() {
                s.to_string()
            } else if let Some(obj) = json_val.as_object() {
                obj.values()
                    .find_map(|v| v.as_str().filter(|s| s.starts_with("eyJ")))
                    .map(String::from)
                    .unwrap_or_else(|| trimmed.to_string())
            } else {
                trimmed.to_string()
            }
        } else {
            trimmed.to_string()
        };

        let dha_claims = Self::parse_sso_jwt(&dha_jwt)
            .context("Failed to parse DHA_ENROLL_DONE_JWT claims")?;

        Ok((dha_jwt, dha_claims))
    }

    /// Exchanges the DHA init JWT for DHA_ENROLL_DONE_JWT via `dhaEnrollDone`.
    /// The init JWT (scope `enroll.done:write`) is the DPoP bearer; the proof
    /// carries `elb_ath`/`dr_ath`/`dha_enroll_ath` claims. The returned
    /// done JWT carries scope `cert.enroll:write` plus the authoritative
    /// ACME identifiers map.
    pub async fn complete_dha_done(
        &self,
        done_url: &str,
        sso_jwt: &str,
        dr_jwt: &str,
        init_jwt: &str,
        dpop: &DpopSigner,
        enrollment_id: &str,
    ) -> Result<String> {
        let proof = dpop.generate_dha_done_proof(
            "POST",
            done_url,
            sso_jwt,
            dr_jwt,
            init_jwt,
            false,
            true,
            None,
        )?;

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()?;

        let resp = client
            .post(done_url)
            .header(AUTHORIZATION, format!("DPOP {}", init_jwt))
            .header("Dpop", proof)
            .header("x-zta-enrollment-id", enrollment_id)
            .send()
            .await
            .context("dhaEnrollDone request failed")?;

        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            bail!("dhaEnrollDone rejected with HTTP {}: {}", status, text);
        }

        Ok(text.trim().trim_matches('"').to_string())
    }

    /// Performs the Duo-side device registration normally executed by Duo
    /// Desktop's `SseRegisterHandler` after `DHA.SSE.Register`:
    /// 1. generate a fresh device key pair (P-256),
    /// 2. wrap `{device_public_key, enroll_json_web_token}` in the Duo
    ///    secure-payload envelope,
    /// 3. sign with the TPM computer key (`device_signature`) and the new
    ///    device key (`registration_signature`) over SHA256(SHA256(payload)),
    /// 4. POST to `/v1/dha/{org}/registration/complete`.
    ///
    /// Without this step `dhaEnrollDone` fails with `500 "404 response from
    /// DUO"` because the txid has no device registered on the Duo side.
    ///
    /// Windows uses the TPM computer key from `C:\ProgramData\Duo\Keys`. On
    /// other platforms the same P-256 signature is produced by a persisted
    /// software key (see [`resolve_computer_key`]) so the staged flow can be
    /// completed where no TPM/CNG provider exists.
    pub async fn register_duo_device(
        &self,
        org_id: &str,
        init_jwt: &str,
        dha_base_url: &str,
        base_dir: &Path,
        reg_sig_mode: &str,
        reg_sig_key: &str,
    ) -> Result<String> {
        use base64::engine::general_purpose::STANDARD;
        use sha2::{Digest, Sha256};

        // 1. Key material — semantics verified instruction-by-instruction from
        //    Duo's IL:
        //    * `registration_signature` = RegistrationService.SignWithKspKeypair(
        //      enrollKeypair, payload) = ECDSA over SHA256(SHA256(payload)),
        //      ASN.1 DER. The enroll keypair is the one whose RFC7638 thumbprint
        //      equals the `enroll_pub_key_hash` claim (here `dpop_key.pem`).
        //    * `device_signature` = RegistrationService.SignAsSSEComputer(...),
        //      i.e. the TPM "SSE computer" key over the same digest.
        //    * `device_public_key` = that TPM key exported as a PEM *string*
        //      (SseRegistrationData.DevicePublicKey is declared as `string`).
        let mut candidates: Vec<(String, DpopSigner)> = Vec::new();
        for name in ["dpop_key.pem", "dha_dpop_key.pem"] {
            if let Ok(pem) = fs::read_to_string(base_dir.join(name)) {
                if let Ok(s) = DpopSigner::from_pem(&pem) {
                    candidates.push((name.to_string(), s));
                }
            }
        }
        if candidates.is_empty() {
            anyhow::bail!("no usable enroll keypair (dpop_key.pem / dha_dpop_key.pem)");
        }
        let dha_signer: Option<DpopSigner> = fs::read_to_string(base_dir.join("dha_dpop_key.pem"))
            .ok()
            .and_then(|pem| DpopSigner::from_pem(&pem).ok());

        // 2. Inner registration data (snake_case keys, compact JSON). The
        //    server requires txid, dha_enroll_jwt and reporting_identifiers.
        let claims: serde_json::Value = {
            let parts: Vec<&str> = init_jwt.split('.').collect();
            let b = parts.get(1).copied().context("Malformed init JWT")?;
            let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(b)
                .context("Bad init JWT claims b64")?;
            serde_json::from_slice(&raw).context("Bad init JWT claims JSON")?
        };
        let txid = claims["duo_enrollment_token"].as_str().unwrap_or("").to_string();
        let ztna_id = claims["ztna_device_id"].as_str().unwrap_or("").to_string();
        let user_id = claims["oid_user"].as_str().unwrap_or("").to_string();
        let duo_device_id = claims["duo_device_id"].as_str().unwrap_or("").to_string();

        // Pick the enroll keypair the server actually recorded. Using the DHA
        // DPoP key here is what made every signature variant fail with
        // "Payload does not match signature": `enroll_pub_key_hash` and
        // `dha_pub_key_hash` are two different keys.
        let enroll_hash = claims["enroll_pub_key_hash"].as_str().unwrap_or("");
        let (enroll_name, enroll) = candidates
            .iter()
            .find(|(_, s)| !enroll_hash.is_empty() && s.jkt() == enroll_hash)
            .or_else(|| candidates.first())
            .map(|(n, s)| (n.clone(), s))
            .context("no enroll keypair candidate")?;
        println!(
            "  enroll keypair      : {} (jkt {}{})",
            enroll_name,
            enroll.jkt(),
            if !enroll_hash.is_empty() && enroll.jkt() == enroll_hash {
                ", matches enroll_pub_key_hash"
            } else {
                ", DOES NOT match enroll_pub_key_hash"
            }
        );

        // The device signature key is the TPM SSE computer key; advertise its
        // public half in the payload so the server can verify the signature.
        let (priv_blob, pub_blob) = resolve_computer_key(base_dir)?;
        let device_pub_pem = match std::env::var("ZTA_PUBKEY_FMT").as_deref() {
            Ok("enroll-pem") => enroll.public_key_pem()?,
            Ok("enroll-der") => {
                use p256::pkcs8::EncodePublicKey as _;
                let spki = enroll
                    .signing_key()
                    .verifying_key()
                    .to_public_key_der()
                    .map_err(|e| anyhow::anyhow!("SPKI encode failed: {e}"))?;
                base64::engine::general_purpose::STANDARD.encode(spki.as_bytes())
            }
            Ok("der") => {
                use p256::pkcs8::EncodePublicKey as _;
                let spki = enroll
                    .signing_key()
                    .verifying_key()
                    .to_public_key_der()
                    .map_err(|e| anyhow::anyhow!("SPKI encode failed: {e}"))?;
                base64::engine::general_purpose::STANDARD.encode(spki.as_bytes())
            }
            _ => tpm_pubkey_pem(&pub_blob)?,
        };
        {
            use sha2::{Digest as _, Sha256};
            let d = Sha256::digest(device_pub_pem.as_bytes());
            println!(
                "  device public key   : {} ({} bytes, sha256 {})",
                if device_pub_pem.starts_with("-----BEGIN") { "PEM" } else { "base64-DER" },
                device_pub_pem.len(),
                &base64::engine::general_purpose::STANDARD.encode(&d[..8])
            );
        }

        // Official inner payload (IL-verified + server-validated):
        //   SseRegistrationData DataMembers: "device_public_key",
        //   "dha_enroll_jwt"; the server additionally requires "txid" and
        //   "reporting_identifiers" (its 40002 error names exactly these).
        //   DataContractJsonSerializer emits members in NAME ORDER, compact,
        //   nulls kept, org_id/user_id as numbers (mirrors the posture JSON
        //   that the server accepts 3/3). Extra unknown fields are dropped
        //   server-side before signature verification — that is what made all
        //   12 earlier signature variants fail (we sent "enroll_json_web_token"
        //   which does not exist; EnrollJsonWebToken's JSON name is
        //   "dha_enroll_jwt").
        let inner_json = if let Ok(raw) = std::env::var("ZTA_PAYLOAD_JSON") {
            raw
        } else if std::env::var("ZTA_EMPTY_PAYLOAD").is_ok() {
            "{}".to_string()
        } else {
            // Hand-rolled to guarantee byte-exact DataContractJsonSerializer
            // output: compact, name-ordered, \r\n PEM newlines escaped.
            let esc = |s: &str| -> String {
                s.replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\r', "\\r")
                    .replace('\n', "\\n")
            };
            format!(
                concat!(
                    "{{\"device_public_key\":\"{pem}\",",
                    "\"dha_enroll_jwt\":\"{jwt}\",",
                    "\"reporting_identifiers\":{{\"akey\":null,\"compkey\":null,",
                    "\"dakey\":null,\"duo_device_id\":\"{duo}\",\"org_id\":{org},",
                    "\"ukey\":null,\"user_id\":{usr},\"ztna_device_id\":\"{zid}\"}},",
                    "\"txid\":\"{tx}\"}}"
                ),
                pem = esc(&device_pub_pem),
                jwt = esc(init_jwt),
                duo = esc(&duo_device_id),
                org = org_id.parse::<u64>().unwrap_or(0),
                usr = user_id.parse::<u64>().unwrap_or(0),
                zid = esc(&ztna_id),
                tx = esc(&txid),
            )
        };
        let payload_b64 = STANDARD.encode(inner_json.as_bytes());

        // What exactly gets signed: the raw JSON bytes (default), the base64
        // text that is transmitted in `base64_payload_data`, or an arbitrary
        // byte file (ZTA_SIGN_BYTES) used to test server-side
        // canonicalisation without changing the transmitted payload.
        let signed_bytes: Vec<u8> = if let Ok(path) = std::env::var("ZTA_SIGN_BYTES") {
            fs::read(&path).with_context(|| format!("read {path}"))?
        } else if std::env::var("ZTA_SIGN_B64").is_ok() {
            payload_b64.as_bytes().to_vec()
        } else {
            inner_json.as_bytes().to_vec()
        };

        // 3. Signatures. Both cover the SAME digest SHA256(SHA256(payload)):
        //    - device_signature: TPM computer key. Duo `SignData`:
        //      TpmHash.FromData(SHA256) + re-hash + NCrypt Sign + ASN.1 DER.
        //    - registration_signature: Software-KSP enroll keypair. Duo
        //      `SignWithKspKeypair`: ComputeSha256Hash(payload) then
        //      `ECDsaCng.SignData(hash)` which hashes the hash again (SHA256),
        //      i.e. ECDSA over SHA256(SHA256(payload)), ASN.1 DER.
        let payload_bytes: &[u8] = &signed_bytes;
        let digest = Sha256::digest(Sha256::digest(payload_bytes));

        let device_sig = device_sign(&priv_blob, &pub_blob, payload_bytes)
            .context("device signature failed")?;
        let sig_raw = std::env::var("ZTA_SIG_RAW").is_ok();
        let enc = |sig: &p256::ecdsa::Signature| -> String {
            if sig_raw {
                STANDARD.encode(sig.to_bytes())
            } else {
                STANDARD.encode(sig.to_der())
            }
        };
        let device_sig_b64 = if reg_sig_mode == "dup" {
            // Diagnosis: sign device_signature with the enroll keypair instead
            // of the TPM key, to learn which signature the server rejects.
            // ZTA_DEVSIG=double|single|dha selects the key/digest.
            use p256::ecdsa::signature::hazmat::PrehashSigner as _;
            use p256::ecdsa::signature::Signer as _;
            let s: p256::ecdsa::Signature = match std::env::var("ZTA_DEVSIG").as_deref()
            {
                Ok("double") => enroll
                    .signing_key()
                    .sign_prehash(&digest)
                    .context("device signature (dup/double) failed")?,
                Ok("dha") => dha_signer
                    .as_ref()
                    .context("no dha_dpop_key.pem for DEVSIG=dha")?
                    .signing_key()
                    .sign_prehash(&digest)
                    .context("device signature (dup/dha) failed")?,
                _ => enroll.signing_key().sign(payload_bytes),
            };
            enc(&s)
        } else {
            STANDARD.encode(&device_sig)
        };

        // registration_signature modes:
        //   ksp         = ECDSA(SHA256(SHA256(payload))) via the CNG KSP key named
        //                 by `reg_sig_key` (matches Duo CryptoService exactly).
        //                 Only valid when enrollInit registered that key's pubkey.
        //   ksp-only    = same as ksp, but device_signature is null (diagnosis)
        //   dpop-double = ECDSA(SHA256(SHA256(payload))) with the dha_dpop key
        //                 (the key registered as `dha_enroll_pubkey`)
        //   single      = ECDSA(SHA256(payload)) with the dha device key (debug)
        //   none        = null (debug)
        let ksp_only = reg_sig_mode == "ksp-only";
        let reg_sig_b64 = match reg_sig_mode {
            "none" => serde_json::Value::Null.to_string(),
            "single" => {
                use p256::ecdsa::signature::Signer as _;
                let reg_sig: p256::ecdsa::Signature = enroll.signing_key().sign(payload_bytes);
                format!("\"{}\"", enc(&reg_sig))
            }
            #[cfg(target_os = "windows")]
            "cng" => {
                // Legacy experiment: sign with an arbitrary CNG container.
                if reg_sig_key.is_empty() {
                    bail!("--reg-sig cng needs --reg-sig-key (no default CNG container is assumed)");
                }
                let der = crate::crypto::cng_sign::sign_ecdsa_digest_der(reg_sig_key, &digest)
                    .context("KSP registration signature failed")?;
                format!("\"{}\"", STANDARD.encode(&der))
            }
            "dha" => {
                // Diagnosis: registration_signature by the DHA DPoP key
                // (whose thumbprint is the `dha_pub_key_hash` claim).
                use p256::ecdsa::signature::hazmat::PrehashSigner as _;
                let reg_sig: p256::ecdsa::Signature = dha_signer
                    .as_ref()
                    .context("no dha_dpop_key.pem for --reg-sig dha")?
                    .signing_key()
                    .sign_prehash(&digest)
                    .context("registration signature (dha) failed")?;
                format!("\"{}\"", enc(&reg_sig))
            }
            _ => {
                // SignWithKspKeypair: ECDSA over SHA256(SHA256(payload)), DER,
                // using the enroll keypair the server knows.
                use p256::ecdsa::signature::hazmat::PrehashSigner as _;
                let reg_sig: p256::ecdsa::Signature = enroll
                    .signing_key()
                    .sign_prehash(&digest)
                    .context("registration signature failed")?;
                format!("\"{}\"", enc(&reg_sig))
            }
        };
        let reg_sig_val: serde_json::Value = serde_json::from_str(&reg_sig_b64)?;

        if std::env::var("ZTA_DUMP").is_ok() {
            // The payload embeds a live DHA JWT, so keep the whole dump private.
            let _ = crate::config::write_private(
                &base_dir.join("dbg_payload.json"),
                inner_json.as_bytes(),
            );
            let _ = crate::config::write_private(&base_dir.join("dbg_signed.bin"), payload_bytes);
            let _ = crate::config::write_private(
                &base_dir.join("dbg_device_sig.b64"),
                device_sig_b64.as_bytes(),
            );
            let _ = crate::config::write_private(
                &base_dir.join("dbg_reg_sig.b64"),
                reg_sig_val.as_str().unwrap_or("").as_bytes(),
            );
            let _ = crate::config::write_private(
                &base_dir.join("dbg_device_pub.pem"),
                device_pub_pem.as_bytes(),
            );
            println!("  dumped payload/signatures into {}", base_dir.display());
        }

        // 4. POST the secure-payload envelope (same shape as posture reports).
        let url = format!(
            "https://{}/v1/dha/{}/registration/complete",
            dha_base_url.trim_end_matches('/'),
            org_id
        );
        let envelope = serde_json::json!({
            "secure_payload": {
                "base64_payload_data": payload_b64,
                "signatures": {
                    "device_signature": if ksp_only { serde_json::Value::Null } else { serde_json::json!(device_sig_b64) },
                    "registration_signature": reg_sig_val,
                }
            }
        });

        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .build()?;
        let resp = client
            .post(&url)
            .json(&envelope)
            .send()
            .await
            .context("registration/complete request failed")?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            bail!("registration/complete rejected with HTTP {}: {}", status, text);
        }

        Ok(text)
    }

    pub async fn issue_certificate(
        &self,
        acme_dir_url: &str,
        device_id: &str,
        enrollment_id: &str,
        san_map: &HashMap<String, String>,
        auth_jwt: &str,
        dpop: &DpopSigner,
        output_dir: &Path,
    ) -> Result<()> {
        let mut san_uris: Vec<String> = san_map.iter().map(|(k, v)| format!("{}:{}", k, v)).collect();
        san_uris.sort();

        // Experiment: first-issuance CSR key reuse. The official agent may
        // bind the certificate public key to the device's persisted key; the
        // default remains a fresh P-256 key so normal behaviour is unchanged.
        let (priv_key_pem, der_csr) = if let Ok(path) = std::env::var("ZTA_ACME_CSR_KEY") {
            let pem = std::fs::read_to_string(&path)?;
            let csr = AcmeClient::generate_csr_from_key_pem(&san_uris, device_id, &pem)?;
            println!("  CSR built from existing key: {}", path);
            (pem, csr)
        } else {
            tracing::info!("Generating client private key and CSR with SANs: {:?}", san_uris);
            AcmeClient::generate_key_and_csr(&san_uris, device_id)?
        };

        let mut acme = AcmeClient::new(acme_dir_url, enrollment_id);
        if let Ok(path) = std::env::var("ZTA_ACME_ACCOUNT_KEY") {
            let pem = std::fs::read_to_string(&path)?;
            acme.set_account_key_pem(&pem)?;
            println!("  ACME account key: {}", path);
        }
        // Experiment: sign ACME JWS with a persisted CNG/TPM key, mirroring
        // the official `GetAccountPubKey` / `SignDataWithAccountKey` path.
        // Previously only `acme-renew` exposed this switch; new-machine
        // enrollment needs the same parity check.
        #[cfg(target_os = "windows")]
        if let Ok(container) = std::env::var("ZTA_ACME_ACCOUNT_CNG") {
            let provider = std::env::var("ZTA_ACME_ACCOUNT_CNG_PROVIDER")
                .unwrap_or_else(|_| crate::crypto::cng_sign::MS_PLATFORM_CRYPTO_PROVIDER.to_string());
            acme.set_account_key_cng(&container, &provider)?;
            println!("  ACME account key (CNG): {} / {}", container, provider);
        }

        println!("  [ACME 1/5] Fetching directory from Cisco ACME CA...");
        let dir = acme
            .fetch_directory()
            .await
            .context("Failed to fetch ACME directory")?;

        println!("  [ACME 2/5] Registering ACME account with Cisco CA...");
        let account_url = acme
            .create_account(&dir.new_account, &dir.new_nonce)
            .await
            .context("Failed to create ACME account")?;
        tracing::info!("Registered ACME account: {}", account_url);

        println!("  [ACME 3/5] Submitting certificate order (ZtnaUriList)...");
        let (order_url, order) = acme
            .submit_order(&dir.new_order, &dir.new_nonce, san_map)
            .await
            .context("Failed to submit ACME order")?;

        println!("  [ACME 4/5] Answering ZTNA challenge with DPoP proof...");
        let mut answered: Vec<(String, String)> = Vec::new(); // (chall_url, type)
        for authz_url in &order.authorizations {
            let chall = acme
                .fetch_challenge(authz_url, &dir.new_nonce)
                .await
                .context("Failed to fetch ACME authorization challenge")?;

            let chall_type = chall.r#type.clone();
            acme.respond_challenge(
                &chall.url,
                &dir.new_nonce,
                auth_jwt,
                dpop,
                chall.token.as_deref(),
                chall.identifier_value.as_deref(),
            )
            .await
            .context("Failed to respond to ACME challenge")?;
            answered.push((chall.url.clone(), chall_type));
        }

        // Official alignment: RespondToChallengeHandler polls the challenge
        // status until "valid" before entering FinalizeOrderHandler (0x90c985).
        println!("  [ACME 4b/5] Polling challenge status until valid (official flow)...");
        for (chall_url, chall_type) in &answered {
            acme.poll_challenge_valid(chall_url, &dir.new_nonce, 20)
                .await
                .with_context(|| format!("Challenge {chall_type} did not become valid"))?;
        }

        println!("  [ACME 5/5] Finalizing order and downloading signed mTLS certificate chain...");
        let finalized = acme
            .finalize_order(&order.finalize, &dir.new_nonce, &der_csr)
            .await
            .context("Failed to finalize ACME order")?;

        let valid_order = if finalized.status == "valid" && finalized.certificate.is_some() {
            finalized
        } else {
            acme.poll_order_valid(&order_url, &dir.new_nonce, 15)
                .await
                .context("Failed waiting for ACME order validation")?
        };

        let cert_url = valid_order
            .certificate
            .context("ACME order has no certificate URL")?;

        let cert_chain_pem = acme
            .download_certificate(&cert_url, &dir.new_nonce)
            .await
            .context("Failed to download issued certificate chain")?;

        let cert_file = output_dir.join("client_cert.pem");
        let key_file = output_dir.join("client_key.pem");

        fs::create_dir_all(output_dir)
            .with_context(|| format!("Failed to create output directory {:?}", output_dir))?;

        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

            let mut f = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&key_file)
                .with_context(|| format!("Failed to open private key file {:?}", key_file))?;
            f.write_all(priv_key_pem.as_bytes())
                .with_context(|| format!("Failed to write private key to {:?}", key_file))?;
            let _ = fs::set_permissions(&key_file, fs::Permissions::from_mode(0o600));
        }

        #[cfg(not(unix))]
        {
            fs::write(&key_file, priv_key_pem.as_bytes())
                .with_context(|| format!("Failed to write private key to {:?}", key_file))?;
        }

        fs::write(&cert_file, cert_chain_pem.as_bytes())
            .with_context(|| format!("Failed to write certificate chain to {:?}", cert_file))?;

        #[cfg(target_os = "macos")]
        {
            if crate::crypto::keychain::enabled() {
                match crate::crypto::keychain::store(&cert_chain_pem, &priv_key_pem) {
                    Ok(()) => tracing::info!("Stored client identity in macOS Keychain"),
                    Err(e) => tracing::warn!("Could not store identity in macOS Keychain: {:?}", e),
                }
            }
        }

        println!("  [+] Successfully issued genuine Cisco client mTLS certificate!");
        tracing::info!("Saved genuine client certificate chain to {:?}", cert_file);
        tracing::info!("Saved client private key to {:?}", key_file);

        Ok(())
    }

    /// Build the official renewal JWT (AcmeEnroller::generateRenewalJwt):
    /// header {typ: JWT, alg: ES256, kid: "2019-01-01", x5c: [leaf, ...]},
    /// payload {"token": <challenge token>}, ES256 signature via the client
    /// certificate CNG key.
    #[cfg(target_os = "windows")]
    pub fn build_renewal_jwt(
        token: &str,
        x5c: &[String],
        key_container: &str,
    ) -> Result<String> {
        use crate::crypto::cng_sign::{self, MS_PLATFORM_CRYPTO_PROVIDER};
        use sha2::{Digest, Sha256};

        let header = serde_json::json!({
            "typ": "JWT",
            "alg": "ES256",
            "kid": "2019-01-01",
            "x5c": x5c
        });
        let payload = serde_json::json!({ "token": token });

        let h = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let p = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload)?);
        let input = format!("{h}.{p}");

        let digest = Sha256::digest(input.as_bytes());
        let sig = cng_sign::sign_ecdsa_digest_raw_prov(key_container, &digest, MS_PLATFORM_CRYPTO_PROVIDER)
            .context("CNG renewal JWT signing failed (TPM provider)")?;
        let s = URL_SAFE_NO_PAD.encode(sig);

        Ok(format!("{h}.{p}.{s}"))
    }

    /// Renewal-mode ACME issuance against an existing (official) enrollment:
    /// same order flow, but answers the `ztna-renew` challenge with the
    /// certificate-key-signed renewal JWT (see respond_challenge_renewal).
    ///
    /// `signer` is the certificate-bound P-256 key used to build the renewal
    /// JWT. For the Windows official-store path it is a CNG-backed signer; for
    /// a self-enrolled PEM identity it is the local `client_key.pem` signer.
    /// Keeping the parameter explicit avoids silently falling back to a DPoP
    /// enrollment key, which the CA rejects for renewal.
    pub async fn issue_certificate_renewal_with_signer(
        &self,
        acme_dir_url: &str,
        device_id: &str,
        enrollment_id: &str,
        san_map: &HashMap<String, String>,
        dpop: &DpopSigner,
        renewal_signer: &DpopSigner,
        x5c: &[String],
        output_dir: &Path,
        challenge_type: &str,
    ) -> Result<()> {
        let mut san_uris: Vec<String> = san_map.iter().map(|(k, v)| format!("{}:{}", k, v)).collect();
        san_uris.sort();

        // CSR key reuse is retained for A/B experiments. For PEM renewal the
        // caller can keep the current client key by setting ZTA_ACME_CSR_KEY;
        // otherwise a fresh P-256 key is generated.
        let (priv_key_pem, der_csr) = if let Ok(path) = std::env::var("ZTA_ACME_CSR_KEY") {
            let pem = std::fs::read_to_string(&path)?;
            let csr = AcmeClient::generate_csr_from_key_pem(&san_uris, device_id, &pem)?;
            println!("  CSR built from existing key: {}", path);
            (pem, csr)
        } else {
            tracing::info!("Generating client private key and CSR with SANs: {:?}", san_uris);
            AcmeClient::generate_key_and_csr(&san_uris, device_id)?
        };

        let mut acme = AcmeClient::new(acme_dir_url, enrollment_id);
        if let Ok(path) = std::env::var("ZTA_ACME_ACCOUNT_KEY") {
            let pem = std::fs::read_to_string(&path)?;
            acme.set_account_key_pem(&pem)?;
            println!("  ACME account key: {}", path);
        }
        #[cfg(target_os = "windows")]
        if let Ok(container) = std::env::var("ZTA_ACME_ACCOUNT_CNG") {
            let provider = std::env::var("ZTA_ACME_ACCOUNT_CNG_PROVIDER")
                .unwrap_or_else(|_| crate::crypto::cng_sign::MS_PLATFORM_CRYPTO_PROVIDER.to_string());
            acme.set_account_key_cng(&container, &provider)?;
            println!("  ACME account key (CNG): {} / {}", container, provider);
        }

        println!("  [ACME 1/5] Fetching directory from Cisco ACME CA...");
        let dir = acme
            .fetch_directory()
            .await
            .context("Failed to fetch ACME directory")?;

        println!("  [ACME 2/5] Registering ACME account with Cisco CA...");
        let account_url = acme
            .create_account(&dir.new_account, &dir.new_nonce)
            .await
            .context("Failed to create ACME account")?;
        tracing::info!("Registered ACME account: {}", account_url);

        println!("  [ACME 3/5] Submitting certificate order (ZtnaUriList)...");
        let (order_url, order) = acme
            .submit_order(&dir.new_order, &dir.new_nonce, san_map)
            .await
            .context("Failed to submit ACME order")?;

        if std::env::var("ZTA_ACME_LIST_CHALLENGES").is_ok() {
            for authz_url in &order.authorizations {
                match acme.list_challenge_types(authz_url, &dir.new_nonce).await {
                    Ok(types) => {
                        println!("  [challenges offered] {:?}", types.iter().map(|t| &t.0).collect::<Vec<_>>());
                    }
                    Err(e) => println!("  [challenges list failed] {}", e),
                }
            }
        }

        let prefer_c_renew = std::env::var("ZTA_ACME_PREFER_C_RENEW")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        println!("  [ACME 4/5] Answering renewal challenge with certificate-bound JWT...");
        let mut answered_renew: Vec<String> = Vec::new();
        for authz_url in &order.authorizations {
            let explicit = !challenge_type.eq_ignore_ascii_case("ztna-renew");
            let wanted = if explicit {
                challenge_type
            } else if prefer_c_renew {
                "ztna-c-renew"
            } else {
                "ztna-renew"
            };
            let chall = match acme
                .fetch_challenge_typed(authz_url, &dir.new_nonce, wanted)
                .await
            {
                Ok(c) => c,
                Err(e) if explicit => {
                    return Err(e).with_context(|| {
                        format!("--challenge-type={challenge_type} was not offered")
                    })
                }
                Err(e) if prefer_c_renew => {
                    println!("  ztna-c-renew not offered ({}), falling back to ztna-renew", e);
                    acme.fetch_challenge_typed(authz_url, &dir.new_nonce, "ztna-renew")
                        .await
                        .context("Failed to fetch ztna-renew challenge")?
                }
                Err(e) => return Err(e).context("Failed to fetch ztna-renew challenge"),
            };
            println!("  answering challenge type: {}", chall.r#type);
            let token = chall.token.clone().unwrap_or_default();
            let renewal_jwt = build_renewal_jwt_with_signer(&token, x5c, renewal_signer)
                .context("Failed to build renewal JWT with certificate key")?;
            println!("  renewal JWT: {}...", renewal_jwt.chars().take(60).collect::<String>());
            acme.respond_challenge_renewal(&chall.url, &dir.new_nonce, &renewal_jwt, dpop)
                .await
                .context("Failed to respond to ztna-renew challenge")?;
            answered_renew.push(chall.url.clone());
        }

        println!("  [ACME 4b/5] Polling challenge status until valid (official flow)...");
        for chall_url in &answered_renew {
            acme.poll_challenge_valid(chall_url, &dir.new_nonce, 20)
                .await
                .with_context(|| format!("Challenge {chall_url} did not become valid"))?;
        }

        println!("  [ACME 5/5] Finalizing order and downloading signed mTLS certificate chain...");
        let finalized = acme
            .finalize_order(&order.finalize, &dir.new_nonce, &der_csr)
            .await
            .context("Failed to finalize ACME order")?;
        let valid_order = if finalized.status == "valid" && finalized.certificate.is_some() {
            finalized
        } else {
            acme.poll_order_valid(&order_url, &dir.new_nonce, 15)
                .await
                .context("Failed waiting for ACME order validation")?
        };
        let cert_url = valid_order
            .certificate
            .context("ACME order has no certificate URL")?;
        let cert_chain_pem = acme
            .download_certificate(&cert_url, &dir.new_nonce)
            .await
            .context("Failed to download issued certificate chain")?;

        let cert_file = output_dir.join("client_cert_renewed.pem");
        let key_file = output_dir.join("client_key_renewed.pem");
        fs::create_dir_all(output_dir)
            .with_context(|| format!("Failed to create output directory {:?}", output_dir))?;
        crate::config::write_private(&key_file, priv_key_pem.as_bytes())?;
        fs::write(&cert_file, cert_chain_pem.as_bytes())
            .with_context(|| format!("Failed to write certificate chain to {:?}", cert_file))?;

        println!("  [+] Renewal challenge accepted — certificate chain downloaded!");
        Ok(())
    }

    /// PEM/software certificate renewal for a self-enrolled identity.
    pub async fn issue_certificate_renewal_with_pem(
        &self,
        acme_dir_url: &str,
        device_id: &str,
        enrollment_id: &str,
        san_map: &HashMap<String, String>,
        _dpop: &DpopSigner,
        key_pem: &str,
        x5c: &[String],
        output_dir: &Path,
        challenge_type: &str,
    ) -> Result<()> {
        let renewal_signer = DpopSigner::from_pem(key_pem)
            .context("parse client_key.pem for renewal challenge")?;
        self.issue_certificate_renewal_with_signer(
            acme_dir_url,
            device_id,
            enrollment_id,
            san_map,
            &renewal_signer,
            &renewal_signer,
            x5c,
            output_dir,
            challenge_type,
        )
        .await
    }

    /// Compatibility wrapper for callers that have a CNG key container.
    #[cfg(target_os = "windows")]
    pub async fn issue_certificate_renewal(
        &self,
        acme_dir_url: &str,
        device_id: &str,
        enrollment_id: &str,
        san_map: &HashMap<String, String>,
        dpop: &DpopSigner,
        key_container: &str,
        x5c: &[String],
        output_dir: &Path,
        challenge_type: &str,
    ) -> Result<()> {
        let renewal_signer =
            DpopSigner::from_cng(key_container).context("CNG renewal signer unavailable")?;
        self.issue_certificate_renewal_with_signer(
            acme_dir_url,
            device_id,
            enrollment_id,
            san_map,
            dpop,
            &renewal_signer,
            x5c,
            output_dir,
            challenge_type,
        )
        .await
    }
}

/// Resolves the TPM computer key blobs (the device key Duo enrolled for this
/// machine and verifies signatures against). Picks the oldest key set in
/// `C:\ProgramData\Duo\Keys` — the one created at original provisioning; keys
/// from later re-registrations are newer and not computer-attested.
#[cfg(target_os = "windows")]
fn resolve_computer_key(_base_dir: &Path) -> Result<(Vec<u8>, Vec<u8>)> {    const DUO_KEYS_DIR: &str = r"C:\ProgramData\Duo\Keys";
    let dir = Path::new(DUO_KEYS_DIR);

    let mut privs: Vec<(std::time::SystemTime, std::path::PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("cannot list {}", dir.display()))? {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str() {
            // `privatekey-zo-selftest-*` is the local TPM self-test key written
            // by `tpm-create-key`. It is not registered with Duo, so signing a
            // registration or posture payload with it always fails with
            // `400001 INVALID_BASE64_PAYLOAD`. It also cannot be relied on to
            // sort after the real keys, which is how it got picked here: the
            // selection below takes the oldest blob, and the self-test blob can
            // carry an older timestamp. Exclude it explicitly rather than
            // trusting the ordering.
            if name.starts_with("privatekey-") && !name.contains("selftest") {
                let mtime = entry
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                privs.push((mtime, entry.path()));
            }
        }
    }
    privs.sort();
    // Diagnostic: pin a specific key set, e.g.
    // ZTA_COMPUTER_KEY=1000000028e50e7a
    if let Ok(want) = std::env::var("ZTA_COMPUTER_KEY") {
        if let Some(found) = privs.iter().find(|(_, p)| {
            p.file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.contains(&want))
                .unwrap_or(false)
        }) {
            let priv_path = found.1.clone();
            let suffix = priv_path
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.strip_prefix("privatekey-"))
                .context("bad privatekey blob name")?
                .to_string();
            let pub_path = dir.join(format!("publickey-{}", suffix));
            println!("  computer key        : {}", suffix);
            return Ok((
                fs::read(&priv_path).with_context(|| format!("read {}", priv_path.display()))?,
                fs::read(&pub_path).with_context(|| format!("read {}", pub_path.display()))?,
            ));
        }
        anyhow::bail!("no privatekey-* blob matching {want}");
    }
    let (_, priv_path) = privs
        .first()
        .cloned()
        .context("no privatekey-* blob found in Duo keys dir")?;

    let suffix = priv_path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_prefix("privatekey-"))
        .context("bad privatekey blob name")?
        .to_string();
    let pub_path = dir.join(format!("publickey-{}", suffix));
    println!("  computer key        : {}", suffix);

    Ok((
        fs::read(&priv_path).with_context(|| format!("read {}", priv_path.display()))?,
        fs::read(&pub_path).with_context(|| format!("read {}", pub_path.display()))?,
    ))
}

/// Exports a TPM `TPMT_PUBLIC` ECC P-256 key as a PEM `PUBLIC KEY` string,
/// mirroring Duo's `ExportTpmEcdsaPublicKeyAsPem`
/// (`ExportTpmEcdsaPublicKeyAsCng` → `ExportCngPublicKeyAsAsn1Der` →
/// `ExportDerKeyAsPem`). The result is what `SseRegistrationData.DevicePublicKey`
/// carries (a `string`, per the field signature `06 0e`).
#[cfg(target_os = "windows")]
fn tpm_pubkey_pem(pub_blob: &[u8]) -> Result<String> {
    let u16_at = |i: usize| -> Result<u16> {
        if i + 2 > pub_blob.len() {
            anyhow::bail!("TPMT_PUBLIC truncated at offset {i}");
        }
        Ok(u16::from_be_bytes([pub_blob[i], pub_blob[i + 1]]))
    };
    let need = |i: usize, n: usize| -> Result<()> {
        if i + n > pub_blob.len() {
            anyhow::bail!("TPMT_PUBLIC truncated at offset {i} (+{n})");
        }
        Ok(())
    };

    let mut i = 0usize;
    let typ = u16_at(0)?;
    if typ != 0x0023 {
        anyhow::bail!("TPM key is not ECC (type {typ:#06x})");
    }
    i += 2; // type
    i += 2; // nameAlg
    i += 4; // objectAttributes
    let policy = u16_at(i)? as usize;
    i += 2 + policy;
    let sym = u16_at(i)?;
    i += 2;
    if sym != 0x0010 {
        i += 4; // keyBits + mode
    }
    let scheme = u16_at(i)?;
    i += 2;
    if scheme != 0x0010 {
        i += 2; // hashAlg
    }
    let _curve = u16_at(i)?;
    i += 2;
    let kdf = u16_at(i)?;
    i += 2;
    if kdf != 0x0010 {
        i += 2; // hashAlg
    }

    let xl = u16_at(i)? as usize;
    i += 2;
    need(i, xl)?;
    let x = &pub_blob[i..i + xl];
    i += xl;
    let yl = u16_at(i)? as usize;
    i += 2;
    need(i, yl)?;
    let y = &pub_blob[i..i + yl];

    if x.len() != 32 || y.len() != 32 {
        anyhow::bail!("unexpected P-256 coordinate sizes x={} y={}", x.len(), y.len());
    }

    // SubjectPublicKeyInfo { AlgorithmIdentifier{id-ecPublicKey, prime256v1},
    // BIT STRING { 0x00, 0x04 || X || Y } }
    let mut point = Vec::with_capacity(65);
    point.push(0x04);
    point.extend_from_slice(x);
    point.extend_from_slice(y);

    let mut bitstring = Vec::with_capacity(3 + point.len());
    bitstring.push(0x03);
    bitstring.push((point.len() + 1) as u8);
    bitstring.push(0x00);
    bitstring.extend_from_slice(&point);

    let mut body = Vec::new();
    body.extend_from_slice(&[
        0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
        0x48, 0xce, 0x3d, 0x03, 0x01, 0x07,
    ]);
    body.extend_from_slice(&bitstring);

    let mut der = Vec::with_capacity(body.len() + 2);
    der.push(0x30);
    der.push(body.len() as u8);
    der.extend_from_slice(&body);

    // PEM with CRLF line endings and 64-column base64, as Duo emits.
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::STANDARD.encode(&der);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\r\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk)?);
        pem.push_str("\r\n");
    }
    pem.push_str("-----END PUBLIC KEY-----");
    Ok(pem)
}

/// Software stand-in for the TPM SSE computer key where no TPM/CNG provider
/// exists. Generated once and persisted so re-runs keep the same device key,
/// mirroring how the Duo `privatekey-*` blobs stay fixed on Windows.
#[cfg(not(target_os = "windows"))]
fn resolve_computer_key(base_dir: &Path) -> Result<(Vec<u8>, Vec<u8>)> {
    let path = base_dir.join("duo_computer_key.pem");
    let pem = match fs::read_to_string(&path) {
        Ok(pem) => pem,
        Err(_) => {
            let pem = DpopSigner::new_random().private_key_pem()?;
            crate::config::write_private(&path, pem.as_bytes())?;
            println!("  computer key        : software P-256 at {}", path.display());
            pem
        }
    };
    let signer =
        DpopSigner::from_pem(&pem).with_context(|| format!("parse {}", path.display()))?;
    Ok((pem.into_bytes(), signer.public_key_pem()?.into_bytes()))
}

/// The non-Windows `resolve_computer_key` already stores the SPKI PEM here.
#[cfg(not(target_os = "windows"))]
fn tpm_pubkey_pem(pub_blob: &[u8]) -> Result<String> {
    String::from_utf8(pub_blob.to_vec()).context("software public key is not UTF-8")
}

/// `device_signature` is ECDSA over SHA256(SHA256(payload)): Duo's
/// `TpmHash.FromData` plus a scheme-NULL TPM `Sign`. A raw P-256 prehash with
/// the software key is byte-equivalent, so the server verifies it the same way.
#[cfg(target_os = "windows")]
fn device_sign(priv_blob: &[u8], pub_blob: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    crate::crypto::tpm_sign::tpm_sign(priv_blob, pub_blob, payload)
}

#[cfg(not(target_os = "windows"))]
fn device_sign(priv_pem: &[u8], _pub_blob: &[u8], payload: &[u8]) -> Result<Vec<u8>> {
    use p256::ecdsa::signature::hazmat::PrehashSigner as _;
    let pem = std::str::from_utf8(priv_pem).context("software key is not UTF-8")?;
    let signer = DpopSigner::from_pem(pem)?;
    let digest: [u8; 32] = {
        use sha2::{Digest as _, Sha256};
        Sha256::digest(Sha256::digest(payload)).into()
    };
    let sig: p256::ecdsa::Signature = signer
        .signing_key()
        .sign_prehash(&digest)
        .context("software ECDSA sign failed")?;
    Ok(sig.to_der().as_bytes().to_vec())
}

/// Non-Windows stubs for the official-client (TPM/CNG) flows. They keep the
/// command surface compiling everywhere and fail at the call site with an
/// actionable message instead of a missing-method error.
#[cfg(not(target_os = "windows"))]
impl EnrollmentService {
    pub fn build_renewal_jwt(
        _token: &str,
        _x5c: &[String],
        _key_container: &str,
    ) -> Result<String> {
        bail!("certificate renewal with the CNG key is only available on Windows")
    }

    pub async fn issue_certificate_renewal(
        &self,
        _acme_dir_url: &str,
        _device_id: &str,
        _enrollment_id: &str,
        _san_map: &HashMap<String, String>,
        _dpop: &DpopSigner,
        _key_container: &str,
        _x5c: &[String],
        _output_dir: &Path,
        _challenge_type: &str,
    ) -> Result<()> {
        bail!("certificate renewal with the CNG key is only available on Windows")
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renewal_jwt_uses_certificate_key_es256() {
        let signer = DpopSigner::new_random();
        let jwt = build_renewal_jwt_with_signer(
            "challenge-token",
            &["leaf-der-base64".to_string()],
            &signer,
        )
        .unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], "2019-01-01");
        assert_eq!(header["x5c"][0], "leaf-der-base64");
        assert!(!parts[2].is_empty());
    }

    /// The non-Windows Duo fallback must persist one software key and produce
    /// a signature the server can verify over SHA256(SHA256(payload)).
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn software_computer_key_persists_and_signs() {
        use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
        use p256::ecdsa::{Signature, VerifyingKey};
        use p256::pkcs8::DecodePublicKey as _;
        use sha2::{Digest as _, Sha256};

        let dir = std::env::temp_dir().join(format!("zta-ck-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&dir).unwrap();

        let (priv1, pub1) = resolve_computer_key(&dir).unwrap();
        let (priv2, pub2) = resolve_computer_key(&dir).unwrap();
        assert_eq!(priv1, priv2, "software key must be reused");
        assert_eq!(pub1, pub2);
        assert!(String::from_utf8_lossy(&pub1).starts_with("-----BEGIN PUBLIC KEY-----"));

        let payload = b"duo registration payload";
        let der = device_sign(&priv1, &pub1, payload).unwrap();
        let sig = Signature::from_der(&der).unwrap();
        let vk = VerifyingKey::from_public_key_pem(std::str::from_utf8(&pub1).unwrap()).unwrap();
        let digest: [u8; 32] = Sha256::digest(Sha256::digest(payload)).into();
        vk.verify_prehash(&digest, &sig)
            .expect("signature must verify over SHA256(SHA256(payload))");
        // Negative pair: a different digest must not verify.
        let other: [u8; 32] = Sha256::digest(Sha256::digest(b"other")).into();
        assert!(vk.verify_prehash(&other, &sig).is_err());

        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn dha_dump_redacts_credentials() {
        let jwt = ["ey", "J", "abc", ".", "def", ".", "ghi"].concat();
        let bearer = ["abc", ".", "def", ".", "ghi"].concat();
        let headers = vec![
            ("Dpop".to_string(), jwt.clone()),
            ("Authorization".to_string(), format!("Bearer {bearer}")),
            ("SSE-Enroll-JWT-Type".to_string(), "JWT".to_string()),
        ];
        let body = format!("{{\"dha_jwt\":\"{jwt}\",\"hint\":\"Bearer {bearer}\"}}");
        let dump = format_dha_dump(http::StatusCode::OK, &headers, &body);

        assert!(dump.contains("Dpop: <redacted>"), "{dump}");
        assert!(dump.contains("Authorization: <redacted>"), "{dump}");
        assert!(dump.contains("SSE-Enroll-JWT-Type: JWT"), "{dump}");
        assert!(!dump.contains(&jwt), "JWT leaked: {dump}");
        assert!(!dump.contains(&bearer), "Bearer leaked: {dump}");
        assert!(dump.contains("<redacted-jwt>"), "{dump}");
        assert!(dump.contains("Bearer <redacted>"), "{dump}");
    }

    #[test]
    fn dha_rejections_include_request_id_and_category_without_the_body() {
        let request_id = uuid::Uuid::new_v4();
        for (body, category) in [
            (
                r#"{"message":"unsupported OS from client","detail":"private-fixture"}"#,
                ": unsupported OS — the DHA service rejected this OS profile for the tenant (server-side posture policy)",
            ),
            ("private-fixture", ""),
        ] {
            let error = match EnrollmentService::process_dha_response(
                reqwest::StatusCode::BAD_REQUEST,
                request_id,
                "",
                "application/json",
                body,
                DpopSigner::new_random(),
            ) {
                Ok(_) => panic!("HTTP 400 must not advance to certificate issuance"),
                Err(e) => e,
            };
            assert_eq!(error.to_string(), format!(
                "DHA registration rejected (HTTP 400, x-request-id: {request_id}){category}"
            ));
            assert!(!format!("{error:?}").contains("private-fixture"));
        }
    }

    /// An init JWT is the staged flow's starting point: it must be returned
    /// (the caller runs Duo registration next), never treated as a done token.
    #[tokio::test]
    async fn dha_http_initialization_response_enters_the_staged_flow() -> Result<()> {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        const TOKEN: &str = "eyJ0eXAiOiJKV1QifQ.e30.synthetic-test-fixture";
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/dha", listener.local_addr()?);
        let fixture = async {
            let (stream, _) = listener.accept().await?;
            let mut stream = BufReader::new(stream);
            let mut request_id = None;
            let mut content_length = None;
            loop {
                let mut line = String::new();
                anyhow::ensure!(stream.read_line(&mut line).await? > 0, "truncated HTTP request");
                if line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    if name.eq_ignore_ascii_case("x-request-id") {
                        request_id = Some(uuid::Uuid::parse_str(value.trim())?);
                    } else if name.eq_ignore_ascii_case("content-length") {
                        content_length = Some(value.trim().parse::<usize>()?);
                    }
                }
            }
            let request_id = request_id.context("missing x-request-id")?;
            let mut body = vec![0; content_length.context("missing Content-Length")?];
            stream.read_exact(&mut body).await?;
            let response = format!(
                "HTTP/1.1 200 OK\r\nSSE-Enroll-JWT-Type: dha-enroll-init-jwt\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{TOKEN}",
                TOKEN.len()
            );
            stream.write_all(response.as_bytes()).await?;
            Ok::<_, anyhow::Error>(request_id)
        };

        let service = EnrollmentService::new();
        let dpop = DpopSigner::new_random();
        let registration = service.register_dha(
            &url,
            "synthetic-sso-token",
            "synthetic-dr-token",
            &dpop,
            crate::plugins::OsProfile::Auto,
        );
        // 5s was too tight to be a liveness check and too loose to be a
        // failure signal: this drives a real TCP loopback round-trip through
        // reqwest (connect, headers, body) while the rest of the suite is
        // running, and on a cold Windows runner it sporadically exceeded it
        // with `Error: deadline has elapsed` -- a flaky red, not a defect.
        // The point is "does not hang", so give the scheduler room and let a
        // genuine deadlock still fail, just later.
        let (sent_id, result) = tokio::time::timeout(std::time::Duration::from_secs(30), async {
            tokio::join!(fixture, registration)
        })
        .await
        .context("staged enrollment fixture timed out (deadlock?)")?;
        sent_id?;
        let (token, _claims, _signer) = result?;
        assert_eq!(token, TOKEN);
        Ok(())
    }

    #[test]
    fn init_dha_response_is_returned_for_staged_registration() {
        let token = concat!("eyJhbGciOiJub25lIn0", ".e30.", "synthetic-test-fixture");
        let request_id = uuid::Uuid::new_v4();
        let (returned, _claims, _signer) = EnrollmentService::process_dha_response(
            reqwest::StatusCode::OK,
            request_id,
            "dha-enroll-init-jwt",
            "text/plain",
            token,
            DpopSigner::new_random(),
        )
        .expect("init response must enter the staged flow");
        assert_eq!(returned, token);
    }

    #[test]
    fn malformed_dha_response_does_not_echo_token_content() {
        let request_id = uuid::Uuid::new_v4();
        let err = match EnrollmentService::process_dha_response(
            reqwest::StatusCode::OK,
            request_id,
            "dha-enroll-done-jwt",
            "text/plain",
            "private-fixture",
            DpopSigner::new_random(),
        ) {
            Ok(_) => panic!("malformed token must not advance to certificate issuance"),
            Err(e) => e,
        };
        let message = format!("{err:?}");
        assert!(message.contains(&format!("Invalid DHA enrollment token response (HTTP 200, x-request-id: {request_id})")));
        assert!(!message.contains("private-fixture"));
    }

    #[test]
    fn completed_and_unlabeled_dha_responses_still_parse() -> Result<()> {
        let token = concat!("eyJhbGciOiJub25lIn0", ".e30.", "synthetic-test-fixture");
        for jwt_type in ["dha-enroll-done-jwt", ""] {
            let (parsed, _, _) = EnrollmentService::process_dha_response(
                reqwest::StatusCode::OK,
                uuid::Uuid::new_v4(),
                jwt_type,
                "text/plain",
                token,
                DpopSigner::new_random(),
            )?;
            assert_eq!(parsed, token);
        }
        Ok(())
    }
}
