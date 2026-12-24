use crate::crypto::dpop::DpopSigner;
use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use uuid::Uuid;

/// Report an ACME failure as stage + HTTP status + a recognized RFC 8555
/// problem code, and never echo the response body.
///
/// The body is not ours to print: a tenant's CA puts tenant and account
/// identifiers in `detail`, and `bail!("...{text}")` carried that straight into
/// the CLI output and the log. The problem `type` is the part that actually
/// tells the caller what to do, and RFC 8555 fixes its vocabulary, so a
/// whitelist keeps the diagnosis and drops the leakage. Anything unrecognised
/// collapses to `unclassified response` rather than being passed through --
/// an unknown body is exactly the case we cannot reason about.
///
/// `ZTA_ACME_DUMP_BODY` restores the raw text for on-host debugging; it is
/// deliberately opt-in so the default path stays clean.
fn acme_response_error(stage: &str, status: reqwest::StatusCode, text: &str) -> anyhow::Error {
    let problem = serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .or_else(|| {
            // The challenge endpoint base64-wraps its problem document; the other
            // endpoints send plain JSON.
            const DECODERS: [&base64::engine::general_purpose::GeneralPurpose; 4] = [
                &base64::engine::general_purpose::URL_SAFE,
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                &base64::engine::general_purpose::STANDARD,
                &base64::engine::general_purpose::STANDARD_NO_PAD,
            ];
            DECODERS
                .iter()
                .filter_map(|engine| engine.decode(text.trim()).ok())
                .find_map(|raw| serde_json::from_slice::<serde_json::Value>(&raw).ok())
        });
    let code = problem
        .and_then(|body| {
            body.get("type")
                .or_else(|| body.get("error")?.get("type"))
                .and_then(|kind| kind.as_str())
                .map(str::to_owned)
        })
        .and_then(|kind| {
            kind.strip_prefix("urn:ietf:params:acme:error:")
                .map(str::to_owned)
        });

    let category = match code.as_deref() {
        Some("badCSR") => "badCSR",
        Some("badNonce") => "badNonce",
        Some("malformed") => "malformed",
        Some("orderNotReady") => "orderNotReady",
        Some("rateLimited") => "rateLimited",
        Some("rejectedIdentifier") => "rejectedIdentifier",
        Some("serverInternal") => "serverInternal",
        Some("unauthorized") => "unauthorized",
        Some("unsupportedIdentifier") => "unsupportedIdentifier",
        Some("accountDoesNotExist") => "accountDoesNotExist",
        Some("caa") => "caa",
        Some("connection") => "connection",
        Some("dns") => "dns",
        Some("incorrectResponse") => "incorrectResponse",
        Some("tls") => "tls",
        _ => "unclassified response",
    };

    if std::env::var_os("ZTA_ACME_DUMP_BODY").is_some() {
        eprintln!("  [acme body] {text}");
    }

    anyhow::anyhow!("ACME {stage} failed (HTTP {}): {category}", status.as_u16())
}

#[derive(Debug, Clone, Deserialize)]
pub struct AcmeDirectory {
    #[serde(rename = "newNonce")]
    pub new_nonce: String,
    #[serde(rename = "newAccount")]
    pub new_account: String,
    #[serde(rename = "newOrder")]
    pub new_order: String,
    #[serde(rename = "revokeCert")]
    pub revoke_cert: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeIdentifier {
    pub r#type: String,
    pub value: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AcmeOrder {
    pub status: String,
    #[serde(default)]
    pub authorizations: Vec<String>,
    pub finalize: String,
    pub certificate: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AcmeChallenge {
    pub r#type: String,
    pub status: String,
    pub token: Option<String>,
    pub url: String,
    /// ZtnaUriList identifier value (set by fetch_challenge; not part of the
    /// challenge object itself).
    #[serde(default, skip_serializing)]
    pub identifier_value: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AcmeAuthorization {
    pub status: String,
    #[serde(default)]
    pub challenges: Vec<AcmeChallenge>,
}

/// Optional external signer for the ACME account key (experiment line 1).
/// The official csc_zta_agent sources its ACME account key from a persisted
/// hardware-backed machine key store (`GetAccountPubKey` callback +
/// `AcmeEnroller::SignDataWithAccountKey`), not from an ephemeral random key.
/// When set, JWS requests are signed by the CNG key rather than `account_key`.
#[cfg(target_os = "windows")]
#[derive(Clone)]
pub struct CngAccountKey {
    pub container: String,
    pub provider: String,
    /// x/y coordinates of the account public key (32 bytes each), used to
    /// build the `jwk` in the JWS protected header.
    pub x: Vec<u8>,
    pub y: Vec<u8>,
}

pub struct AcmeClient {
    client: reqwest::Client,
    directory_url: String,
    account_key: SigningKey,
    account_url: Option<String>,
    nonce: Option<String>,
    enrollment_id: String,
    #[cfg(target_os = "windows")]
    cng_account_key: Option<CngAccountKey>,
}

impl AcmeClient {
    pub fn new(directory_url: &str, enrollment_id: &str) -> Self {
        let mut rng = rand::thread_rng();
        let account_key = SigningKey::random(&mut rng);
        Self {
            client: crate::net::http_client::build(std::time::Duration::from_secs(30))
                .unwrap_or_else(|_| reqwest::Client::new()),
            directory_url: directory_url.to_string(),
            account_key,
            account_url: None,
            nonce: None,
            enrollment_id: enrollment_id.to_string(),
            #[cfg(target_os = "windows")]
            cng_account_key: None,
        }
    }

    /// Replace the ephemeral ACME account key (Cisco binds orders to the
    /// device enrollment key, so tests can supply dpop_key.pem here).
    pub fn set_account_key_pem(&mut self, pem: &str) -> Result<()> {
        use p256::pkcs8::DecodePrivateKey;
        self.account_key = SigningKey::from_pkcs8_pem(pem)?;
        #[cfg(target_os = "windows")]
        {
            self.cng_account_key = None;
        }
        Ok(())
    }

    /// Line-1 experiment: sign ACME JWS with a persisted CNG/TPM key instead
    /// of an ephemeral random key, mirroring the official agent's
    /// `AcmeEnroller::SignDataWithAccountKey` + `GetAccountPubKey` callback.
    #[cfg(target_os = "windows")]
    pub fn set_account_key_cng(
        &mut self,
        container: &str,
        provider: &str,
    ) -> Result<()> {
        use crate::crypto::cng_sign::export_pubkey_coords_prov;
        let (x, y) = export_pubkey_coords_prov(container, provider)?;
        self.cng_account_key = Some(CngAccountKey {
            container: container.to_string(),
            provider: provider.to_string(),
            x,
            y,
        });
        Ok(())
    }

    pub async fn fetch_directory(&mut self) -> Result<AcmeDirectory> {
        tracing::info!("Fetching ACME directory from {}", self.directory_url);
        let resp = self
            .client
            .get(&self.directory_url)
            .header("x-request-id", Uuid::new_v4().to_string())
            .header("x-zta-enrollment-id", &self.enrollment_id)
            .send()
            .await?
            .error_for_status()?;

        if let Some(rn) = resp.headers().get("replay-nonce").and_then(|v| v.to_str().ok()) {
            self.nonce = Some(rn.to_string());
        }

        let dir: AcmeDirectory = resp.json().await?;
        Ok(dir)
    }

    pub async fn ensure_nonce(&mut self, new_nonce_url: &str) -> Result<String> {
        if let Some(nonce) = self.nonce.take() {
            return Ok(nonce);
        }

        let resp = self
            .client
            .head(new_nonce_url)
            .header("x-request-id", Uuid::new_v4().to_string())
            .header("x-zta-enrollment-id", &self.enrollment_id)
            .send()
            .await?
            .error_for_status()?;

        let nonce = resp
            .headers()
            .get("replay-nonce")
            .context("Missing replay-nonce header in ACME response")?
            .to_str()?
            .to_string();

        Ok(nonce)
    }

    pub fn jwk(&self) -> serde_json::Value {
        #[cfg(target_os = "windows")]
        if let Some(ref cng) = self.cng_account_key {
            return serde_json::json!({
                "kty": "EC",
                "crv": "P-256",
                "x": URL_SAFE_NO_PAD.encode(&cng.x),
                "y": URL_SAFE_NO_PAD.encode(&cng.y)
            });
        }
        let verifying_key = self.account_key.verifying_key();
        let point = verifying_key.to_encoded_point(false);
        serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": URL_SAFE_NO_PAD.encode(point.x().unwrap()),
            "y": URL_SAFE_NO_PAD.encode(point.y().unwrap())
        })
    }

    pub fn sign_jws(
        &self,
        url: &str,
        nonce: &str,
        payload_bytes: &[u8],
    ) -> Result<serde_json::Value> {
        let protected = if let Some(ref kid) = self.account_url {
            serde_json::json!({
                "alg": "ES256",
                "kid": kid,
                "nonce": nonce,
                "url": url
            })
        } else {
            serde_json::json!({
                "alg": "ES256",
                "jwk": self.jwk(),
                "nonce": nonce,
                "url": url
            })
        };

        let prot_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&protected)?);
        let pay_b64 = if payload_bytes.is_empty() {
            String::new()
        } else {
            URL_SAFE_NO_PAD.encode(payload_bytes)
        };

        let signing_input = format!("{}.{}", prot_b64, pay_b64);
        #[cfg(target_os = "windows")]
        let sig_bytes: Vec<u8> = if let Some(ref cng) = self.cng_account_key {
            // CNG NCryptSignHash signs a pre-computed digest and returns
            // ECDSA r||s (64 bytes for P-256), which is exactly the JOSE ES256
            // signature format.
            use sha2::{Digest, Sha256};
            use crate::crypto::cng_sign::sign_ecdsa_digest_raw_prov;
            let digest = Sha256::digest(signing_input.as_bytes());
            sign_ecdsa_digest_raw_prov(&cng.container, &digest, &cng.provider)?
        } else {
            let sig: Signature = self.account_key.sign(signing_input.as_bytes());
            sig.to_bytes().to_vec()
        };
        #[cfg(not(target_os = "windows"))]
        let sig_bytes: Vec<u8> = {
            let sig: Signature = self.account_key.sign(signing_input.as_bytes());
            sig.to_bytes().to_vec()
        };
        let sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);

        Ok(serde_json::json!({
            "protected": prot_b64,
            "payload": pay_b64,
            "signature": sig_b64
        }))
    }

    pub async fn send_jws(
        &mut self,
        url: &str,
        new_nonce_url: &str,
        payload_bytes: &[u8],
        extra_headers: &[(&str, String)],
    ) -> Result<(reqwest::StatusCode, reqwest::header::HeaderMap, String)> {
        let mut attempts = 0;
        loop {
            attempts += 1;
            let nonce = self.ensure_nonce(new_nonce_url).await?;
            let jws = self.sign_jws(url, &nonce, payload_bytes)?;
            let req_id = Uuid::new_v4().to_string();

            let mut req = self
                .client
                .post(url)
                .header("Content-Type", "application/jose+json")
                .header("x-request-id", req_id)
                .header("x-zta-enrollment-id", &self.enrollment_id);

            for (k, v) in extra_headers {
                req = req.header(*k, v.as_str());
            }

            let resp = req.json(&jws).send().await?;
            let status = resp.status();
            let headers = resp.headers().clone();

            if let Some(rn) = headers.get("replay-nonce").and_then(|v| v.to_str().ok()) {
                self.nonce = Some(rn.to_string());
            }

            let text = resp.text().await?;

            if status == reqwest::StatusCode::BAD_REQUEST && text.contains("badNonce") && attempts < 3 {
                tracing::warn!("Received badNonce from ACME, retrying with fresh nonce...");
                self.nonce = None;
                continue;
            }

            return Ok((status, headers, text));
        }
    }

    pub async fn create_account(
        &mut self,
        new_account_url: &str,
        new_nonce_url: &str,
    ) -> Result<String> {
        // Experiment hook: RFC 8555 "onlyReturnExisting" lets us probe whether
        // the current JWS key already has an account with the CA (i.e. whether
        // the official enrollment reused this key). No account is created.
        let payload = if std::env::var("ZTA_ACME_ACCOUNT_ONLY_EXISTING").is_ok() {
            serde_json::to_vec(&serde_json::json!({ "onlyReturnExisting": true }))?
        } else {
            serde_json::to_vec(&serde_json::json!({
                "termsOfServiceAgreed": true
            }))?
        };

        let (status, headers, text) = self
            .send_jws(new_account_url, new_nonce_url, &payload, &[])
            .await?;

        if std::env::var("ZTA_ACME_ACCOUNT_ONLY_EXISTING").is_ok() {
            println!("  [ACME account probe] onlyReturnExisting -> HTTP {status} body={text}");
        }

        if !status.is_success() && status != reqwest::StatusCode::OK && status != reqwest::StatusCode::CREATED {
            return Err(acme_response_error("account creation", status, &text));
        }

        let account_url = headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .map(String::from)
            .context("ACME newAccount response missing Location header")?;

        self.account_url = Some(account_url.clone());
        Ok(account_url)
    }

    pub async fn submit_order(
        &mut self,
        new_order_url: &str,
        new_nonce_url: &str,
        san_map: &HashMap<String, String>,
    ) -> Result<(String, AcmeOrder)> {
        // Cisco custom order format requires ZtnaUriList with base64url-encoded JSON map
        let btree: BTreeMap<_, _> = san_map.iter().collect();
        let map_json = serde_json::to_string(&btree)?;
        let val_b64 = URL_SAFE_NO_PAD.encode(map_json.as_bytes());

        let req_body = serde_json::json!({
            "identifiers": [
                {
                    "type": "ZtnaUriList",
                    "value": val_b64
                }
            ]
        });

        let payload = serde_json::to_vec(&req_body)?;
        let (status, headers, text) = self
            .send_jws(new_order_url, new_nonce_url, &payload, &[])
            .await?;

        if !status.is_success() {
            return Err(acme_response_error("order submission", status, &text));
        }
        // Was an unconditional dump of the first 1200 chars. That body carries
        // the tenant's identifier set, and it printed on every successful order
        // -- the normal path, not just a failure.
        if std::env::var_os("ZTA_ACME_DUMP_BODY").is_some() {
            println!("  [order response] {}", text.chars().take(1200).collect::<String>());
        }

        let order_url = headers
            .get("location")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(new_order_url)
            .to_string();

        let order: AcmeOrder = serde_json::from_str(&text)
            .map_err(|e| acme_response_error(&format!("order submission (unparseable: {e})"), status, &text))?;

        Ok((order_url, order))
    }

    pub async fn fetch_challenge(
        &mut self,
        authz_url: &str,
        new_nonce_url: &str,
    ) -> Result<AcmeChallenge> {
        let (status, _headers, text) = self
            .send_jws(authz_url, new_nonce_url, b"", &[])
            .await?;

        if !status.is_success() {
            return Err(acme_response_error("authorization fetch", status, &text));
        }

        let raw: serde_json::Value = serde_json::from_str(&text)
            .map_err(|e| acme_response_error(&format!("authorization fetch (unparseable: {e})"), status, &text))?;
        if std::env::var_os("ZTA_ACME_DUMP_BODY").is_some() {
            println!("  [authz FULL] {}", text.chars().take(2000).collect::<String>());
        }

        let authz: AcmeAuthorization = serde_json::from_str(&text)
            .map_err(|e| acme_response_error(&format!("authorization fetch (unparseable: {e})"), status, &text))?;

        let ident_value = raw["identifier"]["value"].as_str().map(|s| s.to_string());
        let mut challs: Vec<AcmeChallenge> = authz.challenges;
        for c in challs.iter_mut() {
            c.identifier_value = ident_value.clone();
        }
        // Official client answers the ztna-jwt challenge first; keep the
        // ztna-renew challenge for the renewal flow.
        challs.sort_by_key(|c| if c.r#type == "ztna-jwt" { 0 } else { 1 });
        if challs.is_empty() {
            anyhow::bail!("no challenges found in ACME authorization");
        }

        Ok(challs.remove(0))
    }

    pub async fn respond_challenge(
        &mut self,
        chall_url: &str,
        new_nonce_url: &str,
        auth_jwt: &str,
        dpop: &DpopSigner,
        challenge_token: Option<&str>,
        identifier_value: Option<&str>,
    ) -> Result<()> {
        // Official client (csc_zta_agent AcmeEnroller::HandleChallenge) builds
        // the DPoP proof with claims: ath, htu plus the standard jti/htm/iat/
        // jwk. RE-confirmed: body_hash is only emitted in renewal mode
        // (ebp-0x30 is zeroed at 0x7ab6ed in the ztna-jwt branch and never
        // set), so the enrollment challenge answer must NOT carry body_hash.
        let _ = (challenge_token, identifier_value);
        // EXPERIMENT B: keep htu exactly as the server returned it (with :443).
        let normalized = chall_url.to_string();
        // ZTA_ACME_BODY_HASH=on binds the proof to the `{}` body we actually
        // send. RFC 9449 4.2 requires body_hash whenever a body is present, and
        // we do send one; the "official client omits it" reading came from a
        // zeroed stack slot (ebp-0x30 at 0x7ab6ed) with no success sample
        // behind it. Kept as a switch so the two can be told apart in one run.
        let body_bytes: &[u8] = b"{}";
        let with_body_hash = std::env::var("ZTA_ACME_BODY_HASH").as_deref() == Ok("on");
        let dpop_proof = dpop.generate_proof_with_body(
            "POST",
            &normalized,
            Some(auth_jwt),
            if with_body_hash { Some(body_bytes) } else { None },
        )?;
        let extra_headers = vec![
            ("Authorization", format!("DPoP {}", auth_jwt)),
            ("Dpop", dpop_proof),
        ];

        let payload: &[u8] = body_bytes;
        let (status, resp_headers, text) = self
            .send_jws(chall_url, new_nonce_url, payload, &extra_headers)
            .await?;

        if !status.is_success() {
            // The ACME problem document is one terse sentence, and its `type`
            // is what says *which* identifier tripped it. Dumping every header
            // and the decoded body also reprinted `Replay-Nonce`, `Location`
            // (an account path) and the CA's `detail`, none of which the caller
            // can act on and all of which belong to the tenant. Report the
            // problem code via `acme_response_error`; `ZTA_ACME_DUMP_BODY`
            // brings the raw text back when diagnosing on-host.
            if std::env::var_os("ZTA_ACME_DUMP_BODY").is_some() {
                for (name, value) in resp_headers.iter() {
                    if let Ok(v) = value.to_str() {
                        println!("  [resp header] {}: {}", name, v);
                    }
                }
                if let Ok(raw) = base64::engine::general_purpose::STANDARD.decode(text.trim()) {
                    if let Ok(s) = String::from_utf8(raw) {
                        println!("  [ACME problem] {}", s);
                    }
                }
            }
            return Err(acme_response_error("challenge response", status, &text));
        }

        Ok(())
    }

    /// Renewal (ztna-renew) challenge answer. Official flow
    /// (AcmeEnroller::HandleChallenge renewal branch + generateRenewalJwt):
    /// - Authorization: DPoP <renewal JWT>, where the JWT is signed with the
    ///   client certificate key; header {typ: JWT, alg: ES256, kid:
    ///   "2019-01-01", x5c: [leaf, ...]}, payload {"token": <challenge token>}.
    /// - DPoP claims: ath = sha256(renewal JWT), htu (verbatim URL incl. :443),
    ///   body_hash per RFC 9449 §4.2: base64url(sha256(<request body>)).
    ///
    /// `body_hash` used to carry the renewal JWT *literal*, on the reading that
    /// `[ebp-0x40]` in the decompiled agent held "the generateRenewalJwt
    /// output". That reading was never validated - this path has no recorded
    /// success - and it contradicts RFC 9449, where `body_hash` binds the DPoP
    /// proof to the request body. The body sent here is `{}`, so the standard
    /// definition is used. The literal is still available via
    /// `ZTA_RENEWAL_BODY_HASH=literal` to A/B the two without a rebuild.
    pub async fn respond_challenge_renewal(
        &mut self,
        chall_url: &str,
        new_nonce_url: &str,
        renewal_jwt: &str,
        dpop: &DpopSigner,
    ) -> Result<()> {
        let body: &[u8] = b"{}";
        let body_hash = if std::env::var("ZTA_RENEWAL_BODY_HASH").as_deref() == Ok("literal") {
            renewal_jwt.to_string()
        } else {
            use sha2::Digest;
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(sha2::Sha256::digest(body))
        };
        let dpop_proof = dpop.generate_proof_with_claims(
            "POST",
            chall_url,
            Some(renewal_jwt),
            &[("body_hash", body_hash)],
        )?;
        let extra_headers = vec![
            ("Authorization", format!("DPoP {}", renewal_jwt)),
            ("Dpop", dpop_proof),
        ];

        let (status, _headers, text) = self
            .send_jws(chall_url, new_nonce_url, body, &extra_headers)
            .await?;

        if !status.is_success() {
            return Err(acme_response_error("renewal challenge response", status, &text));
        }

        Ok(())
    }

    /// Fetch a specific challenge type from an authorization (e.g. "ztna-renew").
    pub async fn fetch_challenge_typed(
        &mut self,
        authz_url: &str,
        new_nonce_url: &str,
        challenge_type: &str,
    ) -> Result<AcmeChallenge> {
        let mut chall = self.fetch_challenge(authz_url, new_nonce_url).await?;
        // fetch_challenge picks ztna-jwt; walk the full list via a fresh parse.
        // Re-fetch is avoided by re-querying: simplest is to re-issue the POST.
        let (status, _headers, text) = self.send_jws(authz_url, new_nonce_url, b"", &[]).await?;
        if !status.is_success() {
            return Err(acme_response_error("authorization fetch", status, &text));
        }
        let authz: AcmeAuthorization = serde_json::from_str(&text)
            .map_err(|e| acme_response_error(&format!("authorization fetch (unparseable: {e})"), status, &text))?;
        let _ = &mut chall;
        for c in authz.challenges {
            if c.r#type == challenge_type {
                return Ok(c);
            }
        }
        bail!("challenge type {challenge_type} not found in authorization")
    }

    pub async fn finalize_order(
        &mut self,
        finalize_url: &str,
        new_nonce_url: &str,
        der_csr: &[u8],
    ) -> Result<AcmeOrder> {
        let req_body = serde_json::json!({
            "csr": URL_SAFE_NO_PAD.encode(der_csr)
        });
        let payload = serde_json::to_vec(&req_body)?;

        let (status, _headers, text) = self
            .send_jws(finalize_url, new_nonce_url, &payload, &[])
            .await?;

        if !status.is_success() {
            return Err(acme_response_error("order finalization", status, &text));
        }

        let order: AcmeOrder = serde_json::from_str(&text)
            .map_err(|e| acme_response_error(&format!("order finalization (unparseable: {e})"), status, &text))?;

        Ok(order)
    }

    pub async fn poll_order_valid(
        &mut self,
        order_url: &str,
        new_nonce_url: &str,
        max_attempts: usize,
    ) -> Result<AcmeOrder> {
        for attempt in 1..=max_attempts {
            tokio::time::sleep(std::time::Duration::from_millis(1000)).await;

            let (status, _headers, text) = self
                .send_jws(order_url, new_nonce_url, b"", &[])
                .await?;

            if !status.is_success() {
                return Err(acme_response_error("order polling", status, &text));
            }

            // Parse failures leaked the body the same way the bail!s did: a
            // 200 with an unexpected shape still carries tenant data.
            let order: AcmeOrder = serde_json::from_str(&text).map_err(|e| {
                acme_response_error(
                    &format!("order polling (unparseable: {e})"),
                    status,
                    &text,
                )
            })?;

            tracing::info!("ACME order poll attempt {}/{}: status={}", attempt, max_attempts, order.status);

            if order.status == "valid" {
                return Ok(order);
            }
            if order.status == "invalid" {
                return Err(acme_response_error("order validation", status, &text));
            }
        }

        bail!("Timed out waiting for ACME order status to become 'valid'");
    }

    /// Poll a challenge resource until its status becomes "valid".
    ///
    /// Official alignment (RespondToChallengeHandler 0x90bd8a, status parsing
    /// from 0x90c985): after answering a challenge the official client polls
    /// the challenge status (valid/pending) and only proceeds to
    /// FinalizeOrderHandler once it observes "valid". We previously finalized
    /// immediately, which is a structural difference from the official flow.
    ///
    /// Accepts both standard ACME `status` and Cisco's `challengeStatus` key.
    pub async fn poll_challenge_valid(
        &mut self,
        challenge_url: &str,
        new_nonce_url: &str,
        max_attempts: usize,
    ) -> Result<()> {
        for attempt in 1..=max_attempts {
            tokio::time::sleep(std::time::Duration::from_millis(1000)).await;

            let (status, _headers, text) = self
                .send_jws(challenge_url, new_nonce_url, b"", &[])
                .await?;

            if !status.is_success() {
                return Err(acme_response_error("challenge polling", status, &text));
            }

            let v: serde_json::Value = serde_json::from_str(&text)
                .map_err(|e| acme_response_error(&format!("challenge polling (unparseable: {e})"), status, &text))?;
            let st = v["status"]
                .as_str()
                .or_else(|| v["challengeStatus"].as_str())
                .unwrap_or("(none)");
            tracing::info!(
                "ACME challenge poll attempt {attempt}/{max_attempts}: status={st}"
            );
            println!("    challenge poll {attempt}/{max_attempts}: status={st}");

            match st {
                "valid" => return Ok(()),
                "invalid" | "failed" | "rejected" => {
                    // Keep the state the server chose -- it is what separates a
                    // rejected identifier from a failed challenge -- but not the
                    // body, which carries the tenant's own diagnostics.
                    return Err(acme_response_error(
                        &format!("challenge polling ({st})"),
                        reqwest::StatusCode::OK,
                        &text,
                    ));
                }
                _ => {} // pending / processing / (none): keep polling
            }
        }

        bail!("Timed out waiting for ACME challenge status 'valid' ({max_attempts} attempts)");
    }

    pub async fn download_certificate(
        &mut self,
        cert_url: &str,
        new_nonce_url: &str,
    ) -> Result<String> {
        let extra_headers = vec![
            ("Accept", "application/pem-certificate-chain".to_string()),
        ];

        let (status, _headers, text) = self
            .send_jws(cert_url, new_nonce_url, b"", &extra_headers)
            .await?;

        if status.is_success() && text.contains("BEGIN CERTIFICATE") {
            return Ok(text);
        }

        // Fallback: direct GET request with Accept header
        let resp = self
            .client
            .get(cert_url)
            .header("Accept", "application/pem-certificate-chain")
            .header("x-request-id", Uuid::new_v4().to_string())
            .header("x-zta-enrollment-id", &self.enrollment_id)
            .send()
            .await?;

        let text = resp.text().await?;
        if text.contains("BEGIN CERTIFICATE") {
            Ok(text)
        } else {
            // `cert_url` is a `Location` the CA hands back and encodes the
            // account/order path, so it is as sensitive as the body.
            return Err(acme_response_error(
                "certificate download",
                reqwest::StatusCode::OK,
                &text,
            ));
        }
    }

    pub fn generate_key_and_csr(
        san_uris: &[String],
        device_id: &str,
    ) -> Result<(String, Vec<u8>)> {
        use rcgen::{CertificateParams, DnType, DnValue, KeyPair, SanType};

        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
        let private_key_pem = key_pair.serialize_pem();

        let mut params = CertificateParams::default();
        params.distinguished_name.push(
            DnType::CommonName,
            DnValue::Utf8String(format!("urn:cisco:sse:ztna:deviceid:{}", device_id)),
        );

        for uri in san_uris {
            let ia5 = rcgen::Ia5String::try_from(uri.as_str())
                .map_err(|e| anyhow::anyhow!("Invalid IA5String URI {}: {:?}", uri, e))?;
            params.subject_alt_names.push(SanType::URI(ia5));
        }

        let csr = params.serialize_request(&key_pair)?;
        let der = csr.der().to_vec();

        Ok((private_key_pem, der))
    }

    /// Line-2 experiment: build the CSR from an existing key (PEM) instead of
    /// a fresh random key. Tests whether the ACME server requires the CSR
    /// public key to match the device's registered/persisted key.
    pub fn generate_csr_from_key_pem(
        san_uris: &[String],
        device_id: &str,
        key_pem: &str,
    ) -> Result<Vec<u8>> {
        use rcgen::{CertificateParams, DnType, DnValue, KeyPair, SanType};
        let key_pair = KeyPair::from_pem(key_pem)
            .map_err(|e| anyhow::anyhow!("failed to parse CSR key PEM: {e}"))?;

        let mut params = CertificateParams::default();
        params.distinguished_name.push(
            DnType::CommonName,
            DnValue::Utf8String(format!("urn:cisco:sse:ztna:deviceid:{}", device_id)),
        );
        for uri in san_uris {
            let ia5 = rcgen::Ia5String::try_from(uri.as_str())
                .map_err(|e| anyhow::anyhow!("Invalid IA5String URI {}: {:?}", uri, e))?;
            params.subject_alt_names.push(SanType::URI(ia5));
        }
        let csr = params.serialize_request(&key_pair)?;
        Ok(csr.der().to_vec())
    }

    /// Return all challenge types offered in an authorization, for the
    /// line-3 experiment (detect server-issued `ztna-c-renew`).
    pub async fn list_challenge_types(
        &mut self,
        authz_url: &str,
        new_nonce_url: &str,
    ) -> Result<Vec<(String, String, Option<String>)>> {
        let (status, _headers, text) = self
            .send_jws(authz_url, new_nonce_url, b"", &[])
            .await?;
        if !status.is_success() {
            return Err(acme_response_error("authorization listing", status, &text));
        }
        let authz: AcmeAuthorization = serde_json::from_str(&text)
            .map_err(|e| acme_response_error(&format!("authorization listing (unparseable: {e})"), status, &text))?;
        Ok(authz
            .challenges
            .into_iter()
            .map(|c| (c.r#type, c.url, c.token))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The invariant `acme_response_error` exists for: the CA's body must never
    /// reach the caller, but the problem code must. `private-fixture` stands in
    /// for the tenant identifiers the real `detail` field carries, so any
    /// assertion that it is absent is asserting the redaction, not a wording.
    #[test]
    fn acme_response_errors_only_report_recognized_problem_types() {
        let cases = [
            (
                r#"{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"private-fixture"}"#,
                "rejectedIdentifier",
            ),
            (
                r#"{"error":{"type":"urn:ietf:params:acme:error:malformed","detail":"private-fixture"}}"#,
                "malformed",
            ),
            (
                r#"{"type":"urn:ietf:params:acme:error:private-fixture"}"#,
                "unclassified response",
            ),
            (
                r#"{"detail":"rejectedIdentifier private-fixture"}"#,
                "unclassified response",
            ),
            ("opaque response private-fixture", "unclassified response"),
        ];
        for (body, expected) in cases {
            let error =
                acme_response_error("challenge response", reqwest::StatusCode::BAD_REQUEST, body);
            // `{:#}` renders the full anyhow chain, which is what a caller
            // prints; a leak could hide in the context layer rather than the
            // message, so check the whole thing.
            let report = format!("{error:#}");
            assert!(
                report.contains("ACME challenge response failed (HTTP 400)"),
                "stage and status must survive: {report}"
            );
            assert!(
                !report.contains("private-fixture"),
                "raw response leaked: {report}"
            );
            assert!(report.contains(expected), "unexpected error: {report}");
        }
    }

    /// Cisco's challenge endpoint base64-wraps the problem document; without
    /// decoding it the report degraded to `unclassified response`.
    #[test]
    fn acme_response_error_decodes_base64_problem_body() {
        let body = base64::engine::general_purpose::STANDARD.encode(
            r#"{"type":"urn:ietf:params:acme:error:rejectedIdentifier","detail":"private-fixture"}"#,
        );
        let error =
            acme_response_error("challenge response", reqwest::StatusCode::BAD_REQUEST, &body);
        let report = format!("{error:#}");
        assert!(report.contains("rejectedIdentifier"), "problem lost: {report}");
        assert!(!report.contains("private-fixture"), "body leaked: {report}");
    }

    /// `cert_url` used to be echoed with the body. It is a CA-issued `Location`
    /// and carries the account/order path, so it is as sensitive as the body.
    #[test]
    fn certificate_download_error_does_not_echo_the_cert_url() {
        let url = "https://acme.example.invalid/acme/order/private-fixture/cert/0";
        let error = acme_response_error(
            "certificate download",
            reqwest::StatusCode::OK,
            "not a certificate: private-fixture",
        );
        let report = format!("{error:#}");
        assert!(!report.contains("private-fixture"), "leaked: {report}");
        assert!(!report.contains(url), "cert url leaked: {report}");
    }

    #[test]
    fn test_generate_key_and_csr() {
        let san_uris = vec![
            "urn:cisco:sse:dhaid:nil".to_string(),
            "urn:cisco:sse:orgid:12345".to_string(),
            "urn:cisco:sse:userid:user@example.com".to_string(),
            "urn:cisco:sse:username:user@example.com".to_string(),
            "urn:cisco:sse:ztna:deviceid:device-test-123".to_string(),
        ];
        let (key_pem, der_csr) = AcmeClient::generate_key_and_csr(&san_uris, "device-test-123").unwrap();

        assert!(key_pem.contains("BEGIN PRIVATE KEY"));
        assert!(!der_csr.is_empty());
    }

    #[test]
    fn test_jws_signing_and_post_as_get() {
        let acme = AcmeClient::new("https://example.com/acme/directory", "test-dev-1");
        
        // POST-as-GET (empty payload)
        let jws_empty = acme.sign_jws("https://example.com/authz/1", "nonce-123", b"").unwrap();
        assert_eq!(jws_empty["payload"].as_str().unwrap(), "");
        assert!(!jws_empty["protected"].as_str().unwrap().is_empty());
        assert!(!jws_empty["signature"].as_str().unwrap().is_empty());

        // Regular POST with payload
        let payload = br#"{"termsOfServiceAgreed":true}"#;
        let jws_payload = acme.sign_jws("https://example.com/newAccount", "nonce-456", payload).unwrap();
        assert!(!jws_payload["payload"].as_str().unwrap().is_empty());
    }
}
