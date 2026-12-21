#[cfg(windows)]
use anyhow::Context;
use anyhow::Result;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey, LineEnding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwkEcKey {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub y: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpopHeader {
    pub typ: String,
    pub alg: String,
    pub jwk: JwkEcKey,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DpopClaims {
    pub jti: String,
    pub htm: String,
    pub htu: String,
    pub iat: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ath: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elb_ath: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dr_ath: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dha_enroll_ath: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    /// Extra flat claims (e.g. Cisco ACME challenge `token`). Sorted map so
    /// the serialized JSON is deterministic.
    #[serde(flatten, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub extra: std::collections::BTreeMap<String, String>,
}

/// Optional external (CNG KSP) signer: the private key lives inside the
/// Windows CNG key storage provider and cannot be exported, so proofs are
/// signed via NCrypt with the public key coordinates carried in the JWK.
#[derive(Clone)]
struct CngExternalSigner {
    key_name: String,
    provider: String,
}

/// Where the DPoP proof is actually signed.
///
/// A `Local` key is material we hold as a `SigningKey` (random, PEM, or
/// remote-identity); a `Cng` signer never has the private key in process —
/// the JWK carries only the public coordinates and each signature is delegated
/// to `NCryptSignHash`. Keeping the two apart means there is no in-process
/// key that "looks usable but is never signed with": previously the CNG
/// path stored a throwaway `[1u8; 32]` key that any method reading
/// `signing_key()` would silently sign with.
#[derive(Clone)]
enum DpopBackend {
    Local(SigningKey),
    #[cfg(windows)]
    Cng(CngExternalSigner),
}

#[derive(Clone)]
pub struct DpopSigner {
    backend: DpopBackend,
    jwk: JwkEcKey,
}

impl DpopSigner {
    /// Sign an arbitrary JWT-like signing input with this P-256 signer and
    /// return the JOSE ES256 (raw r||s) signature as base64url. Used for the
    /// certificate-bound `ztna-renew` JWT, which is not a DPoP proof but is
    /// signed by the same client identity key.
    pub fn sign_jwt_es256(&self, signing_input: &str) -> Result<String> {
        let raw_sig: Vec<u8> = match &self.backend {
            DpopBackend::Local(signing_key) => {
                let signature: Signature = signing_key.sign(signing_input.as_bytes());
                signature.to_bytes().to_vec()
            }
            #[cfg(windows)]
            DpopBackend::Cng(ext) => {
                let digest = Sha256::digest(signing_input.as_bytes());
                crate::crypto::cng_sign::sign_ecdsa_digest_raw_prov(
                    &ext.key_name,
                    &digest,
                    &ext.provider,
                )
                .context("CNG JWT signature failed")?
            }
        };
        Ok(URL_SAFE_NO_PAD.encode(raw_sig))
    }

    pub fn new_random() -> Self {
        let mut rng = rand::thread_rng();
        let signing_key = SigningKey::random(&mut rng);
        Self::from_signing_key(signing_key)
    }

    pub fn from_signing_key(signing_key: SigningKey) -> Self {
        let verifying_key = signing_key.verifying_key();
        let encoded_point = verifying_key.to_encoded_point(false);        let x_bytes = encoded_point.x().expect("x coordinate missing");
        let y_bytes = encoded_point.y().expect("y coordinate missing");

        let jwk = JwkEcKey {
            kty: "EC".to_string(),
            crv: "P-256".to_string(),
            x: URL_SAFE_NO_PAD.encode(x_bytes),
            y: URL_SAFE_NO_PAD.encode(y_bytes),
        };

        Self {
            backend: DpopBackend::Local(signing_key),
            jwk,
        }
    }

    /// Build a signer backed by the ECDSA P-256 CNG KSP key `key_name`.
    /// The JWK (and RFC 7638 thumbprint) reflects the CNG container's public
    /// key; every signature is computed via `NCryptSignHash`.
    #[cfg(windows)]
    pub fn from_cng(key_name: &str) -> Result<Self> {
        let (x, y) = crate::crypto::cng_sign::export_pubkey_coords(key_name)?;
        Self::from_cng_parts(
            key_name,
            crate::crypto::cng_sign::MS_KEY_STORAGE_PROVIDER,
            &x,
            &y,
        )
    }

    /// CNG-backed signer with an explicit KSP provider (e.g. the TPM-backed
    /// "Microsoft Platform Crypto Provider" used by official client certs).
    #[cfg(windows)]
    pub fn from_cng_prov(key_name: &str, provider: &str) -> Result<Self> {
        let (x, y) = crate::crypto::cng_sign::export_pubkey_coords_prov(key_name, provider)?;
        Self::from_cng_parts(key_name, provider, &x, &y)
    }

    /// Non-Windows stub: official-client renewal signs through CNG, which only
    /// exists on Windows. Fail at the call site instead of at link time.
    #[cfg(not(windows))]
    pub fn from_cng(_key_name: &str) -> Result<Self> {
        anyhow::bail!("CNG-backed DPoP signing is only available on Windows")
    }

    #[cfg(not(windows))]
    pub fn from_cng_prov(_key_name: &str, _provider: &str) -> Result<Self> {
        anyhow::bail!("CNG-backed DPoP signing is only available on Windows")
    }

    #[cfg(windows)]
    fn from_cng_parts(key_name: &str, provider: &str, x: &[u8], y: &[u8]) -> Result<Self> {
        let jwk = JwkEcKey {
            kty: "EC".to_string(),
            crv: "P-256".to_string(),
            x: URL_SAFE_NO_PAD.encode(&x),
            y: URL_SAFE_NO_PAD.encode(&y),
        };
        Ok(Self {
            backend: DpopBackend::Cng(CngExternalSigner {
                key_name: key_name.to_string(),
                provider: provider.to_string(),
            }),
            jwk,
        })
    }

    pub fn jwk(&self) -> &JwkEcKey {
        &self.jwk
    }

    /// SPKI PEM of the key's public point — derived from the JWK coordinates,
    /// not from a stored `SigningKey`, so it works for a CNG-backed signer too
    /// (whose private half never enters the process).
    pub fn public_key_pem(&self) -> Result<String> {
        match self.backend {
            DpopBackend::Local(ref signing_key) => {
                let pem = signing_key
                    .verifying_key()
                    .to_public_key_pem(LineEnding::LF)?;
                Ok(pem)
            }
            #[cfg(windows)]
            DpopBackend::Cng(_) => Err(anyhow::anyhow!(
                "public_key_pem is not available for a CNG-backed DPoP signer \
                 (the key material is held by the Windows KSP)"
            )),
        }
    }

    /// Export the private key as SEC1 PKCS#8 PEM (for persistence across runs).
    pub fn private_key_pem(&self) -> Result<String> {
        match self.backend {
            DpopBackend::Local(ref signing_key) => {
                let pem = signing_key.to_pkcs8_pem(LineEnding::LF)?;
                Ok(pem.to_string())
            }
            #[cfg(windows)]
            DpopBackend::Cng(_) => Err(anyhow::anyhow!(
                "private_key_pem is not available for a CNG-backed DPoP signer \
                 (the key material is held by the Windows KSP and cannot be exported)"
            )),
        }
    }

    /// Rebuild a signer from a PKCS#8 PEM private key produced by `private_key_pem`.
    pub fn from_pem(pem: &str) -> Result<Self> {
        let signing_key = SigningKey::from_pkcs8_pem(pem.trim())
            .map_err(|e| anyhow::anyhow!("Invalid DPoP private key PEM: {}", e))?;
        Ok(Self::from_signing_key(signing_key))
    }

    /// Access to the underlying P-256 signing key, for callers that sign
    /// non-DPoP payloads with it (e.g. the Duo registration payload).
    ///
    /// Panics for a CNG-backed signer: there is no in-process key to hand
    /// out, and previously a placeholder one was returned instead — any
    /// caller that reached for it would have produced signatures no verifier
    /// could accept. Callers that may hold a CNG signer should use
    /// [`DpopSigner::is_cng_backed`]/[`DpopSigner::try_signing_key`]; the
    /// rest of the signing surface (`generate_proof*`) delegates to NCrypt
    /// and must be used instead.
    pub fn signing_key(&self) -> &SigningKey {
        match self.backend {
            DpopBackend::Local(ref signing_key) => signing_key,
            #[cfg(windows)]
            DpopBackend::Cng(_) => panic!(
                "signing_key() called on a CNG-backed DPoP signer: the private key \
                 lives in the Windows KSP; use generate_proof*/try_signing_key() instead"
            ),
        }
    }

    /// True when the private key is held by the Windows CNG KSP and cannot be
    /// used as an in-process `SigningKey`.
    pub fn is_cng_backed(&self) -> bool {
        match self.backend {
            DpopBackend::Local(_) => false,
            #[cfg(windows)]
            DpopBackend::Cng(_) => true,
        }
    }

    /// Fallible counterpart to [`DpopSigner::signing_key`]: `None` for a
    /// CNG-backed signer instead of panicking.
    pub fn try_signing_key(&self) -> Option<&SigningKey> {
        match self.backend {
            DpopBackend::Local(ref signing_key) => Some(signing_key),
            #[cfg(windows)]
            DpopBackend::Cng(_) => None,
        }
    }

    /// RFC 7638 JWK Thumbprint (SHA-256 base64url encoded)
    pub fn jkt(&self) -> String {
        // Canonical JSON for EC P-256: sorted keys: crv, kty, x, y
        let canonical = format!(
            r#"{{"crv":"{}","kty":"{}","x":"{}","y":"{}"}}"#,
            self.jwk.crv, self.jwk.kty, self.jwk.x, self.jwk.y
        );
        let mut hasher = Sha256::new();
        hasher.update(canonical.as_bytes());
        URL_SAFE_NO_PAD.encode(hasher.finalize())
    }

    pub fn generate_proof(
        &self,
        method: &str,
        url: &str,
        access_token: Option<&str>,
    ) -> Result<String> {
        self.generate_proof_with_claims(method, url, access_token, &[])
    }

    /// DPoP proof with additional flat claims (e.g. the Cisco `ztna-jwt`
    /// ACME challenge token — the official client adds it via
    /// `DpopProof::Builder::HashAndAddPayloadClaim`).
    pub fn generate_proof_with_claims(
        &self,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        extra_claims: &[(&str, String)],
    ) -> Result<String> {
        self.generate_proof_with_body_claims(method, url, access_token, None, extra_claims)
    }

    pub fn generate_proof_with_body(
        &self,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<String> {
        self.generate_proof_with_body_claims(method, url, access_token, body, &[])
    }

    fn generate_proof_with_body_claims(
        &self,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        body: Option<&[u8]>,
        extra_claims: &[(&str, String)],
    ) -> Result<String> {
        let header = DpopHeader {
            typ: "dpop+jwt".to_string(),
            alg: "ES256".to_string(),
            jwk: self.jwk.clone(),
        };

        // Strip query string and fragment as per RFC 9449
        let clean_url = url.split(&['?', '#'][..]).next().unwrap_or(url);

        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let ath = access_token.map(|tok| {
            let mut hasher = Sha256::new();
            hasher.update(tok.as_bytes());
            URL_SAFE_NO_PAD.encode(hasher.finalize())
        });

        let body_hash = body.map(|b| {
            let mut hasher = Sha256::new();
            hasher.update(b);
            URL_SAFE_NO_PAD.encode(hasher.finalize())
        });

        let claims = DpopClaims {
            jti: Uuid::new_v4().to_string(),
            htm: method.to_uppercase(),
            htu: clean_url.to_string(),
            iat: now,
            ath,
            elb_ath: None,
            dr_ath: None,
            dha_enroll_ath: None,
            body_hash,
            extra: extra_claims
                .iter()
                .map(|(k, v)| (k.to_string(), v.clone()))
                .collect(),
        };

        self.sign_claims(&header, &claims)
    }

    /// Same as `generate_proof_with_body`, with an explicit signature encoding
    /// ("raw" for JOSE ES256, "der" for Cisco's SHA256withECDSA verifier).
    pub fn generate_proof_with_body_enc(
        &self,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        body: Option<&[u8]>,
        enc: &str,
    ) -> Result<String> {
        let header = DpopHeader {
            typ: "dpop+jwt".to_string(),
            alg: "ES256".to_string(),
            jwk: self.jwk.clone(),
        };
        let clean_url = url.split(&['?', '#'][..]).next().unwrap_or(url);
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let ath = access_token.map(|tok| {
            let mut hasher = Sha256::new();
            hasher.update(tok.as_bytes());
            URL_SAFE_NO_PAD.encode(hasher.finalize())
        });
        let body_hash = body.map(|b| {
            let mut hasher = Sha256::new();
            hasher.update(b);
            URL_SAFE_NO_PAD.encode(hasher.finalize())
        });
        let claims = DpopClaims {
            jti: Uuid::new_v4().to_string(),
            htm: method.to_uppercase(),
            htu: clean_url.to_string(),
            iat: now,
            ath,
            elb_ath: None,
            dr_ath: None,
            dha_enroll_ath: None,
            body_hash,
            extra: Default::default(),
        };
        self.sign_claims_with(&header, &claims, Some(enc))
    }

    /// Generates a DPoP proof for Cisco DHA registration (`actionSendDhaRegistrationRequest`),
    /// which requires both `elb_ath` (SHA-256 of SSO JWT) and `dr_ath` (SHA-256 of DR JWT)
    /// in addition to `body_hash`.
    pub fn generate_dha_proof(
        &self,
        method: &str,
        url: &str,
        sso_jwt: &str,
        dr_jwt: &str,
        body: &[u8],
    ) -> Result<String> {
        let header = DpopHeader {
            typ: "dpop+jwt".to_string(),
            alg: "ES256".to_string(),
            jwk: self.jwk.clone(),
        };

        let clean_url = url.split(&['?', '#'][..]).next().unwrap_or(url);
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

        let elb_ath = {
            let mut hasher = Sha256::new();
            hasher.update(sso_jwt.as_bytes());
            URL_SAFE_NO_PAD.encode(hasher.finalize())
        };

        let dr_ath = {
            let mut hasher = Sha256::new();
            hasher.update(dr_jwt.as_bytes());
            URL_SAFE_NO_PAD.encode(hasher.finalize())
        };

        let body_hash = {
            let mut hasher = Sha256::new();
            hasher.update(body);
            URL_SAFE_NO_PAD.encode(hasher.finalize())
        };

        let claims = DpopClaims {
            jti: Uuid::new_v4().to_string(),
            htm: method.to_uppercase(),
            htu: clean_url.to_string(),
            iat: now,
            ath: None,
            elb_ath: Some(elb_ath),
            dr_ath: Some(dr_ath),
            dha_enroll_ath: None,
            body_hash: Some(body_hash),
            extra: Default::default(),
        };

        self.sign_claims(&header, &claims)
    }

    /// Generates a DPoP proof for the DHA enrollment completion notification
    /// (`actionSendDhaEnrollCompleteNotification`): the proof carries `htu` and a
    /// custom `dha_enroll_ath` claim (SHA-256 of the DHA enroll init JWT), with no
    /// body hash (empty-body POST).
    pub fn generate_dha_done_proof(
        &self,
        method: &str,
        url: &str,
        sso_jwt: &str,
        dr_jwt: &str,
        dha_enroll_jwt: &str,
        ath_is_raw: bool,
        include_elbdr: bool,
        htu_override: Option<&str>,
    ) -> Result<String> {
        let header = DpopHeader {
            typ: "dpop+jwt".to_string(),
            alg: "ES256".to_string(),
            jwk: self.jwk.clone(),
        };

        let clean_url = url.split(&['?', '#'][..]).next().unwrap_or(url);
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

        let hash = |input: &str| {
            let mut hasher = Sha256::new();
            hasher.update(input.as_bytes());
            URL_SAFE_NO_PAD.encode(hasher.finalize())
        };

        let dha_ath = if ath_is_raw {
            dha_enroll_jwt.to_string()
        } else {
            hash(dha_enroll_jwt)
        };

        let claims = DpopClaims {
            jti: Uuid::new_v4().to_string(),
            htm: method.to_uppercase(),
            htu: clean_url.to_string(),
            iat: now,
            ath: None,
            elb_ath: if include_elbdr { Some(hash(sso_jwt)) } else { None },
            dr_ath: if include_elbdr { Some(hash(dr_jwt)) } else { None },
            dha_enroll_ath: Some(dha_ath),
            body_hash: None,
            extra: Default::default(),
        };
        // Official actionSendDhaEnrollCompleteNotification (0x542d00) signs
        // htu from a *separate* enroller field (this+0x358 = dha_base_url
        // prefixed with https://) appended "/dhaEnrollDone", while the POST
        // target URL comes from this+0x48 (SSO dha_reg_url host). These two
        // hosts differ in the official flow; htu_override reproduces that.
        let claims = DpopClaims {
            htu: htu_override.map(|s| s.to_string()).unwrap_or(claims.htu),
            ..claims
        };

        self.sign_claims(&header, &claims)
    }

    fn sign_claims(&self, header: &DpopHeader, claims: &DpopClaims) -> Result<String> {
        self.sign_claims_with(header, claims, None)
    }

    fn sign_claims_with(
        &self,
        header: &DpopHeader,
        claims: &DpopClaims,
        enc: Option<&str>,
    ) -> Result<String> {
        let header_json = serde_json::to_string(header)?;
        let claims_json = serde_json::to_string(claims)?;

        let header_b64 = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
        let claims_b64 = URL_SAFE_NO_PAD.encode(claims_json.as_bytes());

        let signing_input = format!("{}.{}", header_b64, claims_b64);

        let raw_sig: Vec<u8> = match &self.backend {
            DpopBackend::Local(signing_key) => {
                let signature: Signature = signing_key.sign(signing_input.as_bytes());
                signature.to_bytes().to_vec()
            }
            #[cfg(windows)]
            DpopBackend::Cng(ext) => {
                use sha2::Digest as _;
                let digest = Sha256::digest(signing_input.as_bytes());
                crate::crypto::cng_sign::sign_ecdsa_digest_raw_prov(
                    &ext.key_name,
                    &digest,
                    &ext.provider,
                )
                .context("CNG DPoP signature failed")?
            }
        };

        let mode = enc
            .map(|s| s.to_string())
            .unwrap_or_else(|| std::env::var("ZTA_DPOP_SIG").unwrap_or_default());
        let sig_bytes: Vec<u8> = if mode.eq_ignore_ascii_case("der") {
            der_encode(&raw_sig)
        } else {
            raw_sig
        };
        let sig_b64 = URL_SAFE_NO_PAD.encode(&sig_bytes);

        Ok(format!("{}.{}", signing_input, sig_b64))
    }
}

/// DER-encode a raw (P1363) ECDSA signature for verifiers that expect
/// `SHA256withECDSA` output instead of JOSE `ES256`.
fn der_encode(raw: &[u8]) -> Vec<u8> {
    fn int_bytes(v: &[u8]) -> Vec<u8> {
        let mut i = 0;
        while i + 1 < v.len() && v[i] == 0 {
            i += 1;
        }
        let mut b = v[i..].to_vec();
        if b[0] & 0x80 != 0 {
            b.insert(0, 0);
        }
        let mut out = vec![0x02, b.len() as u8];
        out.extend_from_slice(&b);
        out
    }
    let (r, s) = raw.split_at(raw.len() / 2);
    let mut body = int_bytes(r);
    body.extend(int_bytes(s));
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dpop_proof_generation() {
        let signer = DpopSigner::new_random();
        let proof = signer
            .generate_proof(
                "POST",
                "https://devices.api.umbrella.com/deployments/v2/ztna?foo=bar",
                Some("mock_access_token_123"),
            )
            .expect("Should generate DPoP proof");

        let parts: Vec<&str> = proof.split('.').collect();
        assert_eq!(parts.len(), 3, "DPoP proof must be a 3-part JWS compact token");

        let header_bytes = URL_SAFE_NO_PAD.decode(parts[0]).unwrap();
        let header: DpopHeader = serde_json::from_slice(&header_bytes).unwrap();
        assert_eq!(header.typ, "dpop+jwt");
        assert_eq!(header.alg, "ES256");
        assert_eq!(header.jwk.kty, "EC");
        assert_eq!(header.jwk.crv, "P-256");

        let claims_bytes = URL_SAFE_NO_PAD.decode(parts[1]).unwrap();
        let claims: DpopClaims = serde_json::from_slice(&claims_bytes).unwrap();
        assert_eq!(claims.htm, "POST");
        assert_eq!(
            claims.htu,
            "https://devices.api.umbrella.com/deployments/v2/ztna"
        );
        assert!(claims.ath.is_some());
    }

    /// A local signer must behave as a normal in-process key: the JWK
    /// coordinates and the exported public PEM describe the same point, and
    /// `try_signing_key` is Some. This is the contract the CNG path used to
    /// fake with a `[1u8; 32]` placeholder.
    #[test]
    fn local_signer_exposes_its_own_key() {
        let signer = DpopSigner::new_random();
        assert!(!signer.is_cng_backed());
        assert!(signer.try_signing_key().is_some());

        // The JWK's x/y are the verifying key's coordinates.
        let vk = signer.signing_key().verifying_key();
        let point = vk.to_encoded_point(false);
        assert_eq!(signer.jwk().x, URL_SAFE_NO_PAD.encode(point.x().unwrap()));
        assert_eq!(signer.jwk().y, URL_SAFE_NO_PAD.encode(point.y().unwrap()));

        // public_key_pem derives from the same key and round-trips through
        // from_pem back to the same JWK.
        let pem = signer.private_key_pem().expect("local key exports");
        let again = DpopSigner::from_pem(&pem).expect("PEM round-trips");
        assert_eq!(again.jwk().x, signer.jwk().x);
        assert_eq!(again.jwk().y, signer.jwk().y);
        assert_eq!(again.jkt(), signer.jkt());
        let pub_pem = signer.public_key_pem().expect("public PEM");
        assert!(pub_pem.contains("BEGIN PUBLIC KEY"));
    }
}
