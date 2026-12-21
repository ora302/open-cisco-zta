//! Command-line surface (`open-cisco-zta --help`).
//!
//! Kept separate from the dispatch in `main.rs` so that adding a flag does not
//! touch command implementations and vice versa.

use clap::{Parser, Subcommand};
use open_cisco_zta::plugins::OsProfile;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "open-cisco-zta")]
#[command(author, version = concat!(env!("CARGO_PKG_VERSION"), " (git: ", env!("ZTA_GIT_HASH"), ")"))]
#[command(about = "High-performance alternative client for Cisco Secure Access ZTNA")]
pub(crate) struct Cli {
    #[arg(short, long, help = "Custom configuration directory path")]
    pub(crate) config_dir: Option<PathBuf>,

    #[command(subcommand)]
    pub(crate) command: Commands,
}

/// The subcommand surface.
///
/// A handful of variants carry `hide = true`: they are the low-level
/// protocol-analysis / staging commands (`dev-reg`, `dha-init`, `dha-done`,
/// `dha-register`, `acme`, `acme-renew`, `acme-install`, `acme-create-key`,
/// `posture-post`, `token-grant`) that exist for reverse-engineering and
/// diagnostics, not for normal operation. Hiding them keeps `--help` to the
/// user-facing surface (enroll / run / status / sync / auth / reauth / pause
/// / reenroll / diag-export …) while leaving the commands fully callable by
/// name and documented in `docs/cli-reference.md` under
/// "Experimental / debug subcommands".
#[derive(Subcommand)]
pub(crate) enum Commands {
    #[command(about = "Replay the Umbrella device registration (devices.api.umbrella.com) using persisted sso_jwt.txt + dpop_key.pem; verifies the 4-key schema {client_generated_id, module_type_id:57, module_independent_device_id, timestamp}", hide = true)]
    DevReg {
        /// Reuse the client_generated_id already recorded in dr_jwt.txt (module_device_id) instead of minting a new UUID
        #[arg(long, default_value_t = false)]
        reuse_id: bool,
    },
    #[command(hide = true)]
    DhaDone {
        /// Path to the DHA enroll init JWT whose registration completed
        #[arg(long, default_value = None)]
        jwt: Option<PathBuf>,

        /// URL path under the dha_base_url host
        #[arg(long, default_value = "dhaEnrollDone")]
        path: String,

        /// Request body kind: empty | jwt | txid
        #[arg(long, default_value = "empty")]
        body: String,

        /// Full URL override (bypasses dha_base_url)
        #[arg(long, default_value = None)]
        url: Option<String>,

        /// htu claim override (official signs htu from dha_base_url host,
        /// independent of the POST target URL). Default: same as POST url.
        #[arg(long, default_value = None)]
        htu: Option<String>,

        /// Authorization bearer token kind: init (default) | sso | dr
        #[arg(long, default_value = "init")]
        auth: String,

        /// dha_enroll_ath claim value kind: hash | raw | done | done-raw |
        /// dha-hash | enroll-hash | txid | txid-raw
        #[arg(long, default_value = "hash")]
        ath: String,

        /// Include elb_ath and dr_ath claims in the proof
        #[arg(long, default_value = "false")]
        elbdr: bool,

        /// Override x-zta-enrollment-id header value
        #[arg(long, default_value = None)]
        enrollment_id: Option<String>,

        /// Sign the DPoP proof with this CNG KSP key (notification variant:
        /// proof signed by the DHA enrollment key = dha_pub_key_hash owner)
        #[arg(long, default_value = None)]
        reg_sig_key: Option<String>,
    },

    #[command(about = "Display current enrollment, routing rules, and certificate status")]
    Status,

    #[command(about = "Check certificate days-to-expiry and whether the ACME renewal window is open (dry-run)")]
    RenewalStatus,

    #[command(about = "Print the device identity recorded in every credential file and flag any disagreement between the done JWT, enrollment.json and the local DHA key — no network calls")]
    IdentityCheck,

    #[command(about = "Re-run dhaEnrollInit using persisted SSO/DR/DPoP credentials; reuses dha_dpop_key.pem unless --new-key; optionally override dha_enroll_pubkey with a PEM file", hide = true)]
    DhaInit {
        #[arg(long, help = "PEM file whose public key is sent as dha_enroll_pubkey")]
        pubkey: Option<PathBuf>,
        #[arg(long, help = "Mint a new DHA keypair instead of reusing dha_dpop_key.pem (registers a new device server-side)")]
        new_key: bool,
        #[arg(long, default_value = "windows", help = "OS profile reported to dhaEnrollInit (auto, linux, windows, macos)")]
        os_profile: OsProfile,
    },

    #[command(about = "Duo-side device registration (registration/complete) using the persisted init JWT; TPM computer key signs the payload", hide = true)]
    DhaRegister {
        /// Registration signature mode: ksp (default) | single | none
        #[arg(long, default_value = "ksp")]
        reg_sig: String,
        /// CNG KSP key name, read only when --reg-sig cng is selected; the
        /// default ksp/single/none modes sign with the enrolled device key
        #[arg(long, default_value = "")]
        reg_sig_key: String,
    },

    #[command(about = "Trigger a ConfigSync request to Cisco ZTNA proxy")]
    Sync,

    #[command(about = "Run the ACME certificate issuance using the persisted done-jwt (DPoP key auto-matched from dha_pub_key_hash)", hide = true)]
    Acme {
        /// CNG KSP key name used if dha_pub_key_hash is bound to a CNG container
        /// (empty = skip the CNG probe and use the persisted DPoP key)
        #[arg(long, default_value = "")]
        reg_sig_key: String,
    },

    #[command(about = "RENEWAL: run the ACME ztna-c-renew flow with the official client certificate key (auto-discovers the cert + CNG container in LocalMachine\\MY). Warns before sending if the certificate's SANs disagree with the server's device record, because the CA then refuses with rejectedIdentifier and no client-side change can fix it", hide = true)]
    AcmeRenew {
        /// Device id filter for certificate lookup (default: newest time-valid ZTNA cert)
        #[arg(long, default_value = None)]
        device_id: Option<String>,

        /// x-zta-enrollment-id override (default: device id, accepted by the DPoP layer)
        #[arg(long, default_value = None)]
        enrollment_id: Option<String>,

        /// CNG key container override (default: read from the certificate's key prov info)
        #[arg(long, default_value = None)]
        key_container: Option<String>,

        /// CNG provider override (default: read from the certificate's key prov info)
        #[arg(long, default_value = None)]
        key_provider: Option<String>,

        /// Leaf certificate PEM override (default: from the certificate store)
        #[arg(long, default_value = None)]
        leaf_cert: Option<PathBuf>,

        /// Intermediate certificate PEM override (default: searched in local-machine stores)
        #[arg(long, default_value = None)]
        intermediate_cert: Option<PathBuf>,

        /// Output directory for the renewed cert/key pair (default: config dir)
        #[arg(long, default_value = None)]
        output_dir: Option<PathBuf>,

        /// Diagnosis only: answer a challenge type other than `ztna-renew`
        /// with the renewal JWT. The server offers both `ztna-jwt` and
        /// `ztna-renew` on the same authorization; answering the former with
        /// a renewal JWT distinguishes "the JWT is rejected" from "the
        /// ztna-renew branch rejects it". Never affects normal renewal, which
        /// always answers `ztna-renew`.
        #[arg(long, default_value = "ztna-renew")]
        challenge_type: String,
    },

    #[command(about = "Install a renewed certificate pair into LocalMachine\\MY (backs up the current ZTNA leaves first; rolls back if the store does not resolve to the new certificate)", hide = true)]
    AcmeInstall {
        /// Renewed leaf certificate PEM (default: <config>/client_cert_renewed.pem)
        #[arg(long, default_value = None)]
        cert: Option<PathBuf>,

        /// Renewed private key PEM (default: <config>/client_key_renewed.pem)
        #[arg(long, default_value = None)]
        key: Option<PathBuf>,

        /// Validate the pair and show what would be installed, without touching the store
        #[arg(long)]
        dry_run: bool,
    },

    #[command(about = "Send a single DHA posture attestation POST directly (replaces the DHA.SSE.Trigger pipe round-trip; no Duo Desktop needed at runtime)", hide = true)]
    PosturePost {
        /// ztnaDeviceId whose Duo computer key signs the payload (default: auto-discover)
        #[arg(long)]
        device_id: Option<String>,
    },

    #[command(about = "Probe the ZTNA token endpoint with an arbitrary OAuth2 grant over the device mTLS identity (read-only experiment: can a token be minted without a browser?)", hide = true)]
    TokenGrant {
        /// OAuth2 grant_type to attempt (e.g. client_credentials)
        #[arg(long, default_value = "client_credentials")]
        grant: String,

        /// authorization_code value, required when --grant authorization_code
        #[arg(long, default_value = None)]
        code: Option<String>,

        /// Token endpoint host override (default: parsed from the stored 407 challenge)
        #[arg(long, default_value = None)]
        host: Option<String>,

        /// Token endpoint path override (default: parsed from the stored 407 challenge)
        #[arg(long, default_value = None)]
        path: Option<String>,
    },

    #[command(about = "Run the ZTNA daemon (TUN interface and/or local SOCKS5h proxy)")]
    Run {
        #[arg(
            long,
            help = "Run in non-root user proxy mode (only SOCKS5h, no TUN or system routes)"
        )]
        proxy_only: bool,

        #[arg(
            long,
            default_value = "127.0.0.1:1080",
            help = "Listen address for local SOCKS5h server"
        )]
        socks_addr: SocketAddr,

        #[arg(
            long,
            default_value = "127.0.0.1:1053",
            help = "Listen address for embedded Fake-IP DNS server"
        )]
        dns_addr: SocketAddr,

        #[arg(
            long,
            default_value = "1.1.1.1:53",
            help = "Upstream DNS resolver for non-corporate domains"
        )]
        upstream_dns: SocketAddr,

        #[arg(
            long,
            default_value = "ztna0",
            help = "Virtual TUN interface name"
        )]
        tun_name: String,

        #[arg(
            long,
            default_value = "100.64.0.1",
            help = "IPv4 address assigned to TUN interface"
        )]
        tun_ip: Ipv4Addr,

        #[arg(
            long = "tun-ipv6",
            default_value = "fd00:64::1",
            help = "IPv6 address assigned to the TUN interface (host of the synthetic fd00:64::/96 range)"
        )]
        tun_ipv6: std::net::Ipv6Addr,

        #[arg(
            long = "no-ipv6",
            default_value_t = false,
            help = "Keep the AAAA NODATA behaviour: do not assign a synthetic IPv6 range or route"
        )]
        no_ipv6: bool,

        #[arg(
            long = "os-profile",
            alias = "spoof-os",
            value_enum,
            help = "Override OS profile / posture spoofing (auto, linux, windows, macos). Defaults to enrollment profile"
        )]
        os_profile: Option<OsProfile>,

        #[arg(
            short,
            long,
            help = "Force start even if official Cisco Secure Client is detected or running"
        )]
        force: bool,
    },

    #[command(about = "Bootstrap new client enrollment")]
    Enroll {
        #[arg(long, help = "Pass the SSO JWT token directly (optional)")]
        token: Option<String>,

        #[arg(
            long,
            help = "Wait for an SSO JWT token in this local file (optional)"
        )]
        token_file: Option<PathBuf>,

        #[arg(
            long = "os-profile",
            alias = "spoof-os",
            value_enum,
            default_value = "auto",
            help = "OS profile / posture spoofing (auto, linux, windows, macos)"
        )]
        os_profile: OsProfile,

        #[arg(
            long,
            help = "Allow running enrollment with root/sudo privileges (not recommended)"
        )]
        allow_root: bool,

        #[arg(
            long = "new-id",
            help = "Mint a fresh client_generated_id instead of reusing the one in dr_jwt.txt. \
                    Only correct for a genuinely new device: reusing the recorded id keeps the \
                    server-side device record (and the DHA key binding) stable across re-runs."
        )]
        new_id: bool,

        #[arg(
            long,
            help = "Explicitly allow a new DHA registration even though this config directory \
                    already contains an enrollment. Each DHA enrollInit creates a new server-side \
                    device record; only use this for a genuinely new identity or after an \
                    administrator cleaned the tenant's device records."
        )]
        force_reregister: bool,
    },

    #[command(about = "Import enrollment & config from an installed official Cisco Secure Client, reusing its Windows certificate-store (TPM) mTLS identity")]
    ImportOfficial {
        #[arg(long, help = "Path to an official enrollment JSON (auto-detected when omitted)")]
        enrollment: Option<PathBuf>,

        #[arg(long, help = "Path to an official cached ztnaConfig JSON (auto-detected when omitted)")]
        config: Option<PathBuf>,
    },

    #[command(about = "Store the AUTHCODE_SSO_JWT token used for Cisco ZTNA proxy SSO re-authentication")]
    Auth {
        #[arg(long, help = "Read the token from this file instead of prompting")]
        token_file: Option<PathBuf>,
    },

    #[command(about = "Create a TPM-resident ECDSA P-256 key under the Duo storage primary and write the private/public blobs (Duo computer-key format)")]
    TpmCreateKey {
        #[arg(long, default_value = r"C:\ProgramData\Duo\Keys", help = "Directory to write privatekey-* / publickey-*")]
        out_dir: PathBuf,

        #[arg(long, help = "File-name suffix (default: current unix timestamp)")]
        suffix: Option<String>,

        #[arg(long, help = "Overwrite existing files")]
        force: bool,

        #[arg(long, help = "Sign a test message with the new key and report the result")]
        sign_test: bool,
    },

    #[command(about = "Create a persisted CNG/TPM ECDSA P-256 key to use as a stable ACME account key (official-agent parity; pair with ZTA_ACME_ACCOUNT_CNG)", hide = true)]
    AcmeCreateKey {
        #[arg(long, default_value = "ocz-acme-account", help = "CNG key container name")]
        container: String,

        #[arg(long, default_value = "Microsoft Platform Crypto Provider", help = "CNG KSP provider name")]
        provider: String,

        #[arg(long, help = "Create the key in machine scope (visible to the SYSTEM service)")]
        machine: bool,

        #[arg(long, help = "Overwrite an existing container with the same name")]
        force: bool,
    },

    #[command(about = "Re-authenticate the ZTNA proxy via browser SSO: opens a dedicated browser, captures AUTHCODE_SSO_JWT, exchanges it over mTLS, and stores the session token")]
    Reauth {        #[arg(long, default_value_t = 600, help = "Seconds to wait for the browser SSO to finish")]
        timeout: u64,

        #[arg(long, help = "Skip the browser and paste the cookie manually")]
        no_browser: bool,

        #[arg(long, help = "Read the SSO cookie from this file instead of the browser")]
        token_file: Option<PathBuf>,
    },

    #[command(about = "Pause one proxy config (time-boxed by max_pause_duration_s; auto-expires so a forgotten pause cannot brick the host)")]
    Pause {
        /// Proxy config id (required when the policy has more than one)
        #[arg(long)]
        config: Option<String>,

        /// Pause duration in seconds (default and cap come from the policy)
        #[arg(long)]
        duration: Option<u64>,

        /// Reason surfaced in logs / status
        #[arg(long)]
        reason: Option<String>,
    },

    #[command(about = "Resume a paused proxy config")]
    Unpause {
        /// Proxy config id (required when the policy has more than one)
        #[arg(long)]
        config: Option<String>,
    },

    #[command(about = "List paused proxy configs (read from pause_state.json)")]
    PauseStatus,

    #[command(about = "Re-enroll this device: clears local identity material, then runs the normal enrollment flow")]
    Reenroll {
        #[arg(long, help = "Pass the SSO JWT token directly (optional)")]
        token: Option<String>,

        #[arg(
            long = "os-profile",
            alias = "spoof-os",
            value_enum,
            default_value = "auto",
            help = "OS profile / posture spoofing (auto, linux, windows, macos)"
        )]
        os_profile: OsProfile,

        #[arg(long, help = "Allow running enrollment with root/sudo privileges")]
        allow_root: bool,

        #[arg(long, help = "Show what would be removed without changing anything")]
        dry_run: bool,
    },

    #[command(
        about = "Bundle diagnostics (status, flow log tail, block alerts, pause state) into one JSON file for a support ticket"
    )]
    DiagExport {
        #[arg(long, help = "Output path (default: <config-dir>/diag-export-<unix>.json)")]
        output: Option<PathBuf>,

        #[arg(
            long,
            default_value_t = 2 * 1024 * 1024,
            help = "How many bytes of the flow log tail to include"
        )]
        flowlog_bytes: u64,

        #[arg(
            long,
            default_value_t = 200,
            help = "Lines of each recent .log file to include (0 disables)"
        )]
        log_tail_lines: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// The low-level protocol/experimental subcommands are hidden from
    /// `--help`, but must still be accepted by the parser (operators and
    /// tests call them by name).
    #[test]
    fn hidden_subcommands_are_still_parseable() {
        for args in [
            vec!["open-cisco-zta", "dev-reg"],
            vec!["open-cisco-zta", "dha-init"],
            vec!["open-cisco-zta", "dha-done"],
            vec!["open-cisco-zta", "dha-register"],
            vec!["open-cisco-zta", "acme"],
            vec!["open-cisco-zta", "acme-renew"],
            vec!["open-cisco-zta", "acme-install"],
            vec!["open-cisco-zta", "acme-create-key"],
            vec!["open-cisco-zta", "posture-post"],
            vec!["open-cisco-zta", "token-grant"],
        ] {
            Cli::try_parse_from(args.clone()).unwrap_or_else(|e| panic!("{args:?} rejected: {e}"));
        }
    }

    /// User-facing subcommands stay visible in `--help`, the low-level ones
    /// do not: `--help` is the supported surface, and the hidden commands
    /// remain reachable by name for protocol analysis.
    #[test]
    fn user_facing_subcommands_are_visible_and_hidden_ones_are_not() {
        let mut cmd = Cli::command();
        let help = cmd.render_help().to_string();
        for name in [
            "status",
            "run",
            "enroll",
            "sync",
            "auth",
            "reauth",
            "pause",
            "reenroll",
            "diag-export",
        ] {
            assert!(help.contains(name), "`{name}` missing from --help:\n{help}");
        }
        for hidden in [
            "dev-reg",
            "dha-init",
            "dha-done",
            "dha-register",
            "acme-renew",
            "acme-install",
            "acme-create-key",
            "posture-post",
            "token-grant",
        ] {
            assert!(
                !help
                    .lines()
                    .any(|l| l.split_whitespace().next() == Some(hidden)),
                "hidden `{hidden}` leaked into --help:\n{help}"
            );
        }
    }
}
