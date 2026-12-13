use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrollmentState {
    pub org_id: String,
    #[serde(default)]
    pub duo_device_id: Option<String>,
    pub ztna_device_id: String,
    #[serde(default)]
    pub dha_base_url: Option<String>,
    pub user_id: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default, rename = "type")]
    pub enrollment_type: Option<String>,
    #[serde(default)]
    pub local_uid: Option<String>,
    #[serde(default)]
    pub enrollment_time: Option<String>,
    pub config_sync_url: String,
    #[serde(default)]
    pub config_etag: Option<String>,
    #[serde(default)]
    pub config_hash: Option<String>,
    #[serde(default)]
    pub config_sync_interval: Option<String>,
    #[serde(default)]
    pub last_config_sync_success_time: Option<String>,
    #[serde(default)]
    pub choice_id: Option<String>,
    #[serde(default)]
    pub certificate_expiration_time: Option<String>,
    #[serde(default)]
    pub certificate_state: Option<String>,
    #[serde(default)]
    pub client_cert_file: Option<String>,
    #[serde(default)]
    pub client_key_file: Option<String>,
    #[serde(default)]
    pub acme_dir_url: Option<String>,
    #[serde(default)]
    pub client_cert_alias: Option<String>,
    #[serde(default)]
    pub os_profile: Option<String>,
    /// Origin of the client mTLS identity. `None` (or `"pem"`) means the
    /// locally enrolled PEM files; `"windows-store"` means the certificate is
    /// read from the Windows certificate store (TPM-backed, non-exportable),
    /// imported from an official Cisco Secure Client enrollment.
    #[serde(default)]
    pub cert_source: Option<String>,
    /// SHA-1 thumbprint of the identity the data plane is using; refreshed by
    /// `UpdateEnrollmentAfterCertRenewal`-equivalent bookkeeping.
    #[serde(default)]
    pub cert_thumbprint: Option<String>,
    /// `cert_source = "remote"`: delegate TLS `CertificateVerify` signatures
    /// to a helper on another host over SSH, so a TPM-bound key can be reused
    /// without exporting it. Format: `user@host:port`.
    #[serde(default)]
    pub remote_signer: Option<String>,
    /// Remote signer script path (default
    /// `C:\ProgramData\open-cisco-zta\signer-serve.ps1`).
    #[serde(default)]
    pub remote_signer_script: Option<String>,
    /// SHA-1 thumbprint the remote helper must select; falls back to
    /// `cert_thumbprint`.
    #[serde(default)]
    pub remote_signer_thumbprint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZtnaConfigWrapper {
    #[serde(rename = "ztnaConfig")]
    pub ztna_config: ZtnaConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZtnaConfig {
    #[serde(default)]
    pub global_metadata: Option<GlobalMetadata>,
    #[serde(default)]
    pub global_settings: Option<GlobalSettings>,
    #[serde(default)]
    pub network_fingerprints: Option<Vec<NetworkFingerprint>>,
    #[serde(default)]
    pub proxy_configs: Option<Vec<ProxyConfig>>,
    #[serde(default)]
    pub proxy_servers: Option<Vec<ProxyServer>>,
    #[serde(default)]
    pub resource_configs: Vec<ResourceConfig>,
    #[serde(default)]
    pub update_enrollment: Option<UpdateEnrollment>,
    #[serde(default)]
    pub version: Option<u32>,
    /// Optional server-supplied client-certificate selection policy. When set,
    /// only certificates whose subject DN matches every rule are eligible.
    #[serde(default)]
    pub cert_match_policy: Option<CertMatchPolicy>,
    /// SHA-256 SPKI pins (base64) for the ZTNA proxy server certificate chain.
    #[serde(default)]
    pub trusted_cert_pins: Vec<String>,
}

/// A DN attribute matcher, e.g. `{ "attribute": "CN", "value": "ztna-" }`.
/// `value` is a case-insensitive substring match, matching the official
/// `CertMatchPolicy::DistinguishedNameMatcher::AddAttribute` semantics closely
/// enough for a config file (the official agent also supports exact matching).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertMatchPolicy {
    #[serde(default)]
    pub rules: Vec<CertMatchRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertMatchRule {
    pub attribute: String,
    pub value: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalMetadata {
    #[serde(default)]
    pub org_name: Option<String>,
    #[serde(default)]
    pub profile_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GlobalSettings {
    #[serde(default)]
    pub exclude_local_lan: Option<bool>,
    /// DoH endpoint for non-corporate DNS (RFC 8484 `application/dns-message`).
    #[serde(default)]
    pub doh_url: Option<String>,
    /// Upper bound for a user-initiated pause, in seconds.
    #[serde(default)]
    pub max_pause_duration_s: Option<u64>,
    /// Captive-portal probe URL; defaults to the official `connecttest.txt`.
    #[serde(default)]
    pub captive_probe_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkFingerprint {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub match_dns_domains: Vec<String>,
    #[serde(default)]
    pub match_dns_servers: Vec<String>,
    #[serde(default)]
    pub retry_interval: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub id: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub match_resource_configs: Vec<String>,
    #[serde(default)]
    pub proxy_server: Option<String>,
    /// `false` means a compliance tenant forbids user-initiated pause.
    #[serde(default)]
    pub pausable: Option<bool>,
    /// Per-config cap for `pause`; server/global cap still applies.
    #[serde(default)]
    pub max_pause_duration_s: Option<u64>,
    /// Tie-breaker when two configs match the same resource.
    #[serde(default)]
    pub priority: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyServer {
    pub id: String,
    pub label: Option<String>,
    pub url: String,
    /// Optional RFC 8484 DoH endpoint exposed by this headend.
    #[serde(default)]
    pub doh_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourceConfig {
    pub id: String,
    #[serde(default)]
    pub label: Option<String>,
    #[serde(default)]
    pub cidr: Option<CidrFilter>,
    #[serde(default)]
    pub fqdn: Option<FqdnFilter>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CidrFilter {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FqdnFilter {
    #[serde(default)]
    pub include: Vec<String>,
    #[serde(default)]
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateEnrollment {
    #[serde(default)]
    pub config_sync_url: Option<String>,
}
