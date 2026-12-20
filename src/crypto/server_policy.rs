//! Server-certificate policy for the ZTNA proxy chain.
//!
//! Two independent controls the official client exposes in `ztnaConfig`:
//!
//! * **`certMatchPolicy`** (`CertMatchPolicy::DistinguishedNameMatcher::
//!   AddAttribute`): the proxy certificate's subject must contain the given
//!   DN attribute/value pairs. This is what stops a *valid* certificate for
//!   some other Cisco tenant — same public CA — from being accepted when the
//!   DNS or the network is redirected.
//! * **`trusted_cert_pins`**: a pin over the chain's SPKI. It is the backstop
//!   for the case `certMatchPolicy` cannot cover (a compromised or misissued
//!   cert that happens to share the same CN pattern).
//!
//! Order matters: normal PKI validation (hostname + chain to a root) still runs
//! first, because a pin or a DN match must never *replace* it. These checks are
//! additive.

use anyhow::{bail, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use sha2::Digest;
use std::sync::Arc;

/// What to check on top of the default WebPKI validation.
#[derive(Debug, Clone, Default)]
pub struct ServerCertPolicy {
    /// `(attribute, value)` pairs; all must match, `value` case-insensitive
    /// substring (see `config::schema::CertMatchRule`).
    pub dn_rules: Vec<(String, String)>,
    /// Base64 SHA-256 SPKI pins. Empty means "no pinning".
    pub spki_pins: Vec<String>,
}

impl ServerCertPolicy {
    pub fn is_empty(&self) -> bool {
        self.dn_rules.is_empty() && self.spki_pins.is_empty()
    }

    /// Convenience for pre-`ProxyServer` fallback: no rules, no pins.
    pub fn none() -> Self {
        Self::default()
    }

    /// Extract the policy a proxy applies to server certificates from the
    /// pushed `ztnaConfig`. Every TLS backend must build its policy through
    /// this single function so `certMatchPolicy` / `trusted_cert_pins` cannot
    /// mean different things on different identity paths.
    pub fn from_ztna_config(cfg: &crate::config::schema::ZtnaConfig) -> Self {
        let dn_rules = cfg
            .cert_match_policy
            .as_ref()
            .map(|p| {
                p.rules
                    .iter()
                    .map(|r| (r.attribute.clone(), r.value.clone()))
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        Self {
            dn_rules,
            spki_pins: cfg.trusted_cert_pins.clone(),
        }
    }

    /// Apply the policy to one leaf certificate. Callers must already have
    /// completed ordinary chain + hostname validation; this only adds checks.
    pub(crate) fn check_leaf(&self, leaf_der: &[u8]) -> Result<()> {
        if !self.dn_rules.is_empty() {
            let subject = subject_dn_string(leaf_der)?;
            for (attr, want) in &self.dn_rules {
                let actual = dn_values(&subject, attr);
                let want_lc = want.to_lowercase();
                let ok = actual
                    .iter()
                    .any(|v| v.to_lowercase().contains(&want_lc));
                if !ok {
                    bail!(
                        "server certificate subject {:?} has no {} matching {:?} \
                         (certMatchPolicy)",
                        subject,
                        attr,
                        want
                    );
                }
            }
        }
        if !self.spki_pins.is_empty() {
            let pin = spki_sha256_b64(leaf_der)?;
            if !self.spki_pins.iter().any(|p| p.trim() == pin) {
                bail!(
                    "server certificate SPKI pin {} is not in trusted_cert_pins \
                     ({} configured)",
                    pin,
                    self.spki_pins.len()
                );
            }
        }
        Ok(())
    }
}

/// Extracts the subject DN of a DER leaf certificate as an RFC 4514 string.
fn subject_dn_string(der: &[u8]) -> Result<String> {
    let cert = openssl::x509::X509::from_der(der).context("parse server certificate as DER")?;
    // RFC 4514 form (escapes embedded commas: `O=Cisco Systems\, Inc.`), so a
    // value containing a comma cannot be mistaken for a separate attribute.
    let parts: Vec<String> = cert
        .subject_name()
        .entries()
        .map(|e| {
            let key = e.object().nid().short_name().unwrap_or("?").to_string();
            let val = String::from_utf8_lossy(e.data().as_slice()).to_string();
            format!("{}={}", key, escape_dn_value(&val))
        })
        .collect();
    Ok(parts.join(","))
}

/// RFC 4514 value escaping for the characters that change the structure.
fn escape_dn_value(v: &str) -> String {
    v.replace('\\', "\\\\").replace(',', "\\,").replace('+', "\\+")
}

/// Values of `attr` in a `CN=a,O=b` string.
fn dn_values(subject: &str, attr: &str) -> Vec<String> {
    split_unescaped(subject, ',')
        .into_iter()
        .filter_map(|part| {
            let (k, v) = split_once_unescaped(&part, '=')?;
            if k.trim().eq_ignore_ascii_case(attr) {
                Some(unescape_dn_value(v.trim()).trim_matches('"').to_string())
            } else {
                None
            }
        })
        .collect()
}

/// Splits on `sep` only where it is not backslash-escaped.
fn split_unescaped(s: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for c in s.chars() {
        if escaped {
            cur.push(c);
            escaped = false;
        } else if c == '\\' {
            cur.push(c);
            escaped = true;
        } else if c == sep {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out
}

/// Splits at the first unescaped `sep`.
fn split_once_unescaped(s: &str, sep: char) -> Option<(String, String)> {
    let mut prefix = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            prefix.push(c);
            prefix.extend(chars.next());
        } else if c == sep {
            return Some((prefix, chars.as_str().to_string()));
        } else {
            prefix.push(c);
        }
    }
    None
}

fn unescape_dn_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let mut it = v.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            if let Some(n) = it.next() {
                out.push(n);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Base64 SHA-256 of the subjectPublicKeyInfo, the conventional pin form.
pub fn spki_sha256_b64(der: &[u8]) -> Result<String> {
    use base64::Engine as _;
    let cert = openssl::x509::X509::from_der(der).context("parse server certificate as DER")?;
    let spki = cert.public_key().context("server certificate has no public key")?;
    let bytes = spki
        .public_key_to_der()
        .context("encode server public key")?;
    let digest = sha2::Sha256::digest(&bytes);
    Ok(base64::engine::general_purpose::STANDARD.encode(digest))
}

/// Wraps the WebPKI verifier: PKI first, then our policy.
#[derive(Debug)]
pub struct PolicyVerifier {
    inner: Arc<dyn ServerCertVerifier>,
    policy: ServerCertPolicy,
}

impl PolicyVerifier {
    pub fn new(inner: Arc<dyn ServerCertVerifier>, policy: ServerCertPolicy) -> Self {
        Self { inner, policy }
    }
}

impl ServerCertVerifier for PolicyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let verified = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        // `verified` is dropped on error, so a policy failure cannot be
        // "recorded but not asserted".
        self.policy
            .check_leaf(end_entity.as_ref())
            .map_err(|e| rustls::Error::General(format!("{e:#}")))?;
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Self-signed cert with a CN, used to exercise the DN matcher.
    fn self_signed(cn: &str) -> Vec<u8> {
        use openssl::asn1::Asn1Time;
        use openssl::bn::{BigNum, MsbOption};
        use openssl::hash::MessageDigest;
        use openssl::pkey::PKey;
        use openssl::rsa::Rsa;
        use openssl::x509::extension::SubjectAlternativeName;
        use openssl::x509::{X509NameBuilder, X509};

        let rsa = Rsa::generate(2048).unwrap();
        let pkey = PKey::from_rsa(rsa).unwrap();
        let mut name = X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", cn).unwrap();
        name.append_entry_by_text("O", "Cisco Systems, Inc.").unwrap();
        let name = name.build();
        let mut b = X509::builder().unwrap();
        b.set_version(2).unwrap();
        let mut serial = BigNum::new().unwrap();
        serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
        let serial = serial.to_asn1_integer().unwrap();
        b.set_serial_number(&serial).unwrap();
        b.set_subject_name(&name).unwrap();
        b.set_issuer_name(&name).unwrap();
        b.set_pubkey(&pkey).unwrap();
        b.set_not_before(&Asn1Time::days_from_now(0).unwrap()).unwrap();
        b.set_not_after(&Asn1Time::days_from_now(30).unwrap()).unwrap();
        let ctx = b.x509v3_context(None, None);
        let san = SubjectAlternativeName::new()
            .dns("proxy.example")
            .build(&ctx)
            .unwrap();
        b.append_extension(san).unwrap();
        b.sign(&pkey, MessageDigest::sha256()).unwrap();
        b.build().to_der().unwrap()
    }

    #[test]
    fn dn_attribute_matching() {
        let der = self_signed("ztna-proxy-cisco");
        let subject = subject_dn_string(&der).unwrap();
        assert_eq!(dn_values(&subject, "CN"), vec!["ztna-proxy-cisco"]);
        assert_eq!(dn_values(&subject, "cn"), vec!["ztna-proxy-cisco"]);
        assert_eq!(
            dn_values(&subject, "O"),
            vec!["Cisco Systems, Inc."]
        );
    }

    #[test]
    fn policy_accepts_matching_dn_and_rejects_other() {
        let der = self_signed("ztna-proxy-cisco");
        let good = ServerCertPolicy {
            dn_rules: vec![("CN".into(), "ztna-".into())],
            spki_pins: vec![],
        };
        assert!(good.check_leaf(&der).is_ok());

        let bad = ServerCertPolicy {
            dn_rules: vec![("CN".into(), "other-tenant".into())],
            spki_pins: vec![],
        };
        let err = bad.check_leaf(&der).unwrap_err().to_string();
        assert!(err.contains("certMatchPolicy"), "{err}");
    }

    #[test]
    fn pins_are_stable_and_policy_sensitive() {
        let a = self_signed("ztna-a");
        let b = self_signed("ztna-b");
        let pin_a = spki_sha256_b64(&a).unwrap();
        assert_eq!(pin_a.len(), 44); // base64 of 32 bytes
        assert_ne!(pin_a, spki_sha256_b64(&b).unwrap());

        let policy = ServerCertPolicy {
            dn_rules: vec![],
            spki_pins: vec![pin_a.clone()],
        };
        assert!(policy.check_leaf(&a).is_ok());
        let err = policy.check_leaf(&b).unwrap_err().to_string();
        assert!(err.contains("trusted_cert_pins"), "{err}");
    }

    #[test]
    fn empty_policy_is_a_noop() {
        assert!(ServerCertPolicy::none().check_leaf(&self_signed("x")).is_ok());
        assert!(ServerCertPolicy::none().is_empty());
    }

    #[test]
    fn policy_is_built_from_the_pushed_ztna_config() {
        let cfg: crate::config::schema::ZtnaConfig = serde_json::from_value(serde_json::json!({
            "cert_match_policy": {
                "rules": [
                    {"attribute": "CN", "value": "ztna-"},
                    {"attribute": "O", "value": "Cisco Systems"}
                ]
            },
            "trusted_cert_pins": ["pin-one", "pin-two"]
        }))
        .unwrap();
        let policy = ServerCertPolicy::from_ztna_config(&cfg);
        assert_eq!(
            policy.dn_rules,
            vec![
                ("CN".to_string(), "ztna-".to_string()),
                ("O".to_string(), "Cisco Systems".to_string())
            ]
        );
        assert_eq!(
            policy.spki_pins,
            vec!["pin-one".to_string(), "pin-two".to_string()]
        );
        assert!(!policy.is_empty());

        let empty = ServerCertPolicy::from_ztna_config(
            &serde_json::from_value(serde_json::json!({})).unwrap(),
        );
        assert!(empty.is_empty());
    }
}
