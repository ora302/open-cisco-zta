use anyhow::{Context, Result};
use open_cisco_zta::config::ConfigManager;
use open_cisco_zta::control::{ConfigSync, SyncResult};
use open_cisco_zta::crypto::inspect_certificate;
use open_cisco_zta::dataplane::router::RouteMatcher;
use std::fs;
use std::path::PathBuf;

pub(crate) async fn cmd_renewal_status(mgr: &ConfigManager) -> Result<()> {
    use open_cisco_zta::control::renewal;
    println!("=== Certificate renewal status (dry-run) ===");
    match renewal::check_renewal_status(mgr.base_dir()) {
        Ok(s) => {
            println!("  {}", s.summary());
            if s.in_window {
                println!(
                    "  [!] INSIDE renewal window. Generate a candidate with:\n\
                     \x20     open-cisco-zta -c {:?} acme-renew\n\
                     \x20     (writes client_cert_renewed.pem + client_key_renewed.pem;\n\
                     \x20      installing back into LocalMachine\\MY is manual — see docs/uninstall-identity-sop.md)",
                    mgr.base_dir()
                );
            } else {
                println!("  OK — no renewal needed yet.");
            }
            println!(
                "  Auto-renew: set {}=1 to have the daemon generate a candidate automatically.",
                renewal::AUTO_RENEW_ENV
            );
            Ok(())
        }
        Err(e) => {
            println!("  [!] Unable to determine expiry: {:#}", e);
            Err(e)
        }
    }
}

pub(crate) async fn cmd_status(mgr: &ConfigManager) -> Result<()> {
    println!("=== Open Cisco ZTNA Client Status ===");
    println!("Config Directory: {:?}", mgr.base_dir());
    println!("Client Version  : v{}", env!("CARGO_PKG_VERSION"));
    if let Some(latest) = open_cisco_zta::control::get_cached_update(mgr.base_dir()) {
        println!("Latest Version  : v{} (UPDATE AVAILABLE)", latest);
    } else {
        println!("Latest Version  : Up to date (or check pending)");
    }

    match mgr.load_enrollment() {
        Ok(enrollment) => {
            println!("\n[Enrollment Information]");
            println!("  Organization ID : {}", enrollment.org_id);
            println!("  User ID         : {}", enrollment.user_id);
            println!("  ZTNA Device ID  : {}", enrollment.ztna_device_id);
            println!("  Config Sync URL : {}", enrollment.config_sync_url);
            println!(
                "  Config ETag     : {}",
                enrollment.config_etag.as_deref().unwrap_or("(none)")
            );
            println!(
                "  Sync Interval   : {} min",
                enrollment.config_sync_interval.as_deref().unwrap_or("10")
            );
            println!(
                "  Client Alias    : {}",
                enrollment.client_cert_alias.as_deref().unwrap_or("(none)")
            );
            println!(
                "  OS Profile      : {}",
                enrollment.os_profile.as_deref().unwrap_or("auto")
            );
            let source = match enrollment.cert_source.as_deref() {
                Some("windows-store") => "Windows cert store (TPM / official client)",
                Some(other) => other,
                None => "local PEM (enrolled)",
            };
            println!("  Identity Source : {}", source);
        }
        Err(e) => {
            println!("\n[!] Enrollment info not found: {:?}", e);
        }
    }

    match mgr.load_ztna_config() {
        Ok(ztna_config) => {
            let matcher = RouteMatcher::from_resource_configs(&ztna_config.resource_configs);
            println!("\n[Routing Policies]");
            println!("  CIDR Include Subnets : {}", matcher.cidr_includes_count());
            println!("  FQDN Include Rules   : {}", matcher.fqdn_includes_count());
            println!("  FQDN Exclude Rules   : {}", matcher.fqdn_excludes.len());

            println!("\nSample Corporate CIDRs:");
            for net in matcher.cidr_includes.iter().take(5) {
                println!("    - {}", net);
            }
            if matcher.cidr_includes.len() > 5 {
                println!("    ... and {} more subnets", matcher.cidr_includes.len() - 5);
            }

            println!("\nSample Corporate FQDNs:");
            for fqdn in matcher.fqdn_includes.iter().take(5) {
                match fqdn {
                    open_cisco_zta::dataplane::router::DomainPattern::Exact(e) => {
                        println!("    - {}", e);
                    }
                    open_cisco_zta::dataplane::router::DomainPattern::Wildcard(w) => {
                        println!("    - *.{}", w);
                    }
                }
            }
            if matcher.fqdn_includes.len() > 5 {
                println!("    ... and {} more rules", matcher.fqdn_includes.len() - 5);
            }
        }
        Err(e) => {
            println!("\n[!] ZTNA Config not found: {:?}", e);
        }
    }

    let cert_path = mgr.cert_path();
    let store_identity = mgr
        .load_enrollment()
        .ok()
        .map(|e| e.cert_source.as_deref() == Some("windows-store"))
        .unwrap_or(false);
    println!("\n[Client Certificate]");
    if store_identity {
        // The identity lives in the Windows certificate store (TPM-protected,
        // non-exportable). No PEM file is expected in this mode — report the
        // actual store state instead of a misleading "file not found" warning.
        #[cfg(target_os = "windows")]
        {
            match open_cisco_zta::crypto::rustls_cng::verify_identity() {
                Ok((fp, detail)) => {
                    println!("  Source      : Windows certificate store (LocalMachine\\MY)");
                    println!("  Fingerprint : {}", fp);
                    println!("  Private Key : TPM/CNG, non-exportable - in-place signing OK");
                    println!("  CNG Signing : {}", detail);
                    println!("  TLS backend : rustls (Schannel bypassed)");
                    println!("  PEM files   : not used (identity supplied in place by CNG)");
                }
                Err(e) => println!("  [!] Windows-store identity unavailable: {:?}", e),
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            println!("  [!] 'windows-store' identity requires Windows; no PEM certificate present");
        }
    } else if cert_path.exists() {
        println!("  Certificate Path: {:?}", cert_path);
        match inspect_certificate(&cert_path) {
            Ok(info) => {
                println!("  Subject   : {}", info.subject);
                println!("  Issuer    : {}", info.issuer);
                println!("  Valid From: {}", info.not_before);
                println!("  Valid To  : {}", info.not_after);
                println!("  SAN URIs  :");
                for san in &info.san_entries {
                    println!("    - {}", san);
                }
            }
            Err(e) => {
                println!("  [!] Failed to parse certificate: {:?}", e);
            }
        }
    } else {
        println!("  [!] Client certificate not found at {:?}", cert_path);
        println!("         (Run `open-cisco-zta enroll` to generate client credentials)");
    }

    let key_path = mgr.key_path();
    println!("\n[Client Private Key]");
    if store_identity {
        println!("  Managed by Windows CNG/TPM; no software PEM key is used in this mode.");
    } else if key_path.exists() {
        println!("  Key Path: {:?}", key_path);
    } else {
        println!("  [NOTE] Software PEM key not found at {:?}", key_path);
        println!("         (Run `open-cisco-zta enroll` to generate client credentials)");
    }

    print_flow_counts(mgr.base_dir());

    println!("\n======================================");
    Ok(())
}

/// Flow counters and block alerts.
///
/// The counters are process-lifetime (in-memory), so `status` is run from a
/// *separate* process and will normally report zeros. The on-disk flow log is
/// therefore summarised too — that is the number a support engineer actually
/// wants when asking "was this flow tunnelled?".
fn print_flow_counts(base_dir: &std::path::Path) {
    use open_cisco_zta::dataplane::{block_alert, flowlog};

    println!("\n[Flow Statistics]");
    let counters = flowlog::counters_snapshot();
    let live = counters.tunnelled_tcp
        + counters.tunnelled_udp
        + counters.direct_tcp
        + counters.blocked_tcp
        + counters.blocked_udp
        + counters.failed;
    if live > 0 {
        println!("  Tunnelled TCP    : {}", counters.tunnelled_tcp);
        println!("  Tunnelled UDP    : {}", counters.tunnelled_udp);
        println!("  Direct TCP       : {}", counters.direct_tcp);
        println!("  Blocked TCP      : {}", counters.blocked_tcp);
        println!("  Blocked UDP      : {}", counters.blocked_udp);
        println!("  Failed           : {}", counters.failed);
    } else {
        println!("  In-process counters: (none — `status` runs in its own process)");
    }
    println!("  Dropped entries  : {}", flowlog::dropped_entries());

    let dir = std::env::var(flowlog::DIR_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|_| base_dir.join("flowlog"));
    let active = dir.join(flowlog::FILE_NAME);
    if active.exists() {
        match fs::metadata(&active) {
            Ok(m) => println!("  Flow log         : {:?} ({} bytes)", active, m.len()),
            Err(_) => println!("  Flow log         : {:?}", active),
        }
        println!(
            "  Recent verdicts  : {}",
            summarise_flow_log(&active).unwrap_or_else(|| "(unreadable)".to_string())
        );
    } else {
        println!("  Flow log         : (not created yet — starts with `run`)");
    }

    let alerts = block_alert::snapshot();
    println!("\n[Block Alerts]");
    if alerts.is_empty() {
        println!("  (none)");
    } else {
        for a in alerts.iter().take(10) {
            println!("  - {}", a.summary());
        }
        if alerts.len() > 10 {
            println!("  ... and {} more", alerts.len() - 10);
        }
    }

    let posture = open_cisco_zta::dataplane::posture_health::snapshot();
    println!("\n[Posture Freshness]");
    if posture.total_successes == 0 && posture.last_error.is_none() {
        println!("  (no self-reporting in this process)");
    } else {
        println!(
            "  State            : {}",
            if open_cisco_zta::dataplane::posture_health::is_stale() {
                "STALE"
            } else {
                "fresh"
            }
        );
        println!("  Accepted reports : {}", posture.total_successes);
        println!("  Consec. failures : {}", posture.consecutive_failures);
        if let Some(ref e) = posture.last_error {
            println!("  Last error       : {}", e);
            println!("  User actionable  : {}", !posture.suppressed);
        }
    }
}

/// Tails the active flow log (bounded) and counts verdicts.
fn summarise_flow_log(path: &std::path::Path) -> Option<String> {
    use std::io::{BufRead, BufReader, Seek, SeekFrom};
    let file = fs::File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let mut reader = BufReader::new(file);
    // Only the tail matters; the head of a 32 MiB file is stale.
    let window: u64 = 512 * 1024;
    if len > window {
        reader.seek(SeekFrom::Start(len - window)).ok()?;
    }
    let mut counts: std::collections::BTreeMap<String, usize> = Default::default();
    for line in reader.lines().map_while(Result::ok) {
        // A partial first line after seeking is simply skipped by the parse.
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&line) else {
            continue;
        };
        if let Some(verdict) = v.get("verdict").and_then(|x| x.as_str()) {
            *counts.entry(verdict.to_string()).or_default() += 1;
        }
    }
    if counts.is_empty() {
        return Some("(empty)".to_string());
    }
    Some(
        counts
            .iter()
            .map(|(k, v)| format!("{} {}", k, v))
            .collect::<Vec<_>>()
            .join(", "),
    )
}

/// Send one DHA posture attestation from persisted state.
///
/// The report is built from locally collected host facts and attributed to the
/// identity in `done_jwt.txt` when present, else `enrollment.json`. Both
/// sources are validated rather than indexed with `unwrap_or("")`: the device
/// id is interpolated into the TPM key filename (`privatekey-zo-{id}-{org}`),
/// so an empty or placeholder value turns a missing-identity bug into a
/// confusing "key not found" much further down. The org id reaches a URL path,
/// so the same applies there.
pub(crate) async fn cmd_posture_post(mgr: &ConfigManager, device_id: Option<&str>) -> Result<()> {
    let dir = mgr.base_dir();

    // The report is only verifiable when `reporting_identifiers.ztna_device_id`
    // matches the device whose key signs it. `done_jwt.txt` can name a device
    // this host has no key for (a stale or superseded DHA enrolment), so the
    // enrollment record — the identity the client actually runs as — is the
    // authority here, and the token only contributes the Duo-side ids.
    let (auto_device, org_id, duo_device_id, user_id) = {
        let path = dir.join("enrollment.json");
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("{} is unreadable", path.display()))?;
        let v: serde_json::Value = serde_json::from_str(&raw)
            .with_context(|| format!("{} is not valid JSON", path.display()))?;
        let dev = claim_str(&v, &["ztna_device_id"])
            .with_context(|| format!("{} has no ztna_device_id", path.display()))?;
        let org = claim_str(&v, &["org_id"])
            .or_else(|| claim_str(&v, &["identifiers", "urn:cisco:sse:orgid"]))
            .with_context(|| format!("{} has no org_id", path.display()))?;
        let duo = claim_str(&v, &["duo_device_id"]).unwrap_or_default();
        let user = claim_str(&v, &["user_id"]).unwrap_or_default();
        // The DHA token carries the authoritative Duo-side pairing when it is
        // for the same device; it is only advisory otherwise.
        match crate::commands::acme::load_done_jwt(dir, true) {
            Ok(done) if done.device_id == dev => {
                let token_duo =
                    claim_str(&done.claims, &["duo_device_id"]).unwrap_or_default();
                let token_user =
                    claim_str(&done.claims, &["oid_user"]).unwrap_or_default();
                (
                    dev,
                    org,
                    if token_duo.is_empty() { duo } else { token_duo },
                    if token_user.is_empty() { user } else { token_user },
                )
            }
            Ok(done) => {
                println!(
                    "  [note] done_jwt.txt names device {} but the enrollment is {dev}; \
                     using the enrolled identity",
                    done.device_id
                );
                (dev, org, duo, user)
            }
            Err(e) => {
                println!("  [note] no usable done_jwt.txt ({e}); using enrollment.json only");
                (dev, org, duo, user)
            }
        }
    };

    // An explicit `--device-id` wins, but must be a real id: overriding with an
    // empty string used to silently produce the auto value instead.
    let device_id = match device_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(explicit) => {
            if explicit != auto_device {
                println!(
                    "  [note] overriding persisted device {auto_device} with {explicit}"
                );
            }
            explicit.to_string()
        }
        None => auto_device,
    };
    if org_id.trim().is_empty() {
        anyhow::bail!("could not determine org id");
    }
    println!("Posture attestation: device {device_id} org {org_id}");

    let attestation = open_cisco_zta::dataplane::posture_report::Attestation {
        identity: open_cisco_zta::dataplane::posture_payload::ReportingIdentity {
            org_id: org_id.trim().parse().unwrap_or(0),
            user_id: user_id.trim().parse().unwrap_or(0),
            duo_device_id: duo_device_id.clone(),
            ztna_device_id: device_id.clone(),
        },
        ztna_device_key_id: device_id.clone(),
    };
    let via = open_cisco_zta::dataplane::posture_report::run_once(dir, &attestation).await?;
    println!("  Accepted (200) via {via}");
    Ok(())
}

/// Read a dotted claim path, returning `None` when any step is missing or the
/// leaf is not a non-empty string.
fn claim_str(v: &serde_json::Value, path: &[&str]) -> Option<String> {
    let mut cur = v;
    for key in path {
        cur = cur.get(*key)?;
    }
    cur.as_str().map(str::trim).filter(|s| !s.is_empty()).map(String::from)
}

pub(crate) async fn cmd_sync(mgr: &ConfigManager) -> Result<()> {
    let syncer = ConfigSync::new(ConfigManager::with_dir(mgr.base_dir()));
    match syncer.sync_once().await {
        Ok(SyncResult::NotModified { etag, interval }) => {
            println!("ConfigSync: 304 Not Modified. ETag: {}, interval: {:?} min", etag, interval);
            Ok(())
        }
        Ok(SyncResult::Updated { etag, interval, new_config }) => {
            println!(
                "ConfigSync: 200 OK! Updated config with {} resource configs. ETag: {}, interval: {:?} min",
                new_config.resource_configs.len(),
                etag,
                interval
            );
            Ok(())
        }
        Err(e) => {
            eprintln!("ConfigSync error: {:?}", e);
            Err(e)
        }
    }
}

pub(crate) async fn cmd_import_official(
    mgr: &ConfigManager,
    enrollment: Option<PathBuf>,
    config: Option<PathBuf>,
) -> Result<()> {
    println!("=== Import Official Cisco Secure Client Enrollment ===");
    println!("Config Directory: {:?}\n", mgr.base_dir());

    let outcome = open_cisco_zta::control::import_official::import(mgr, enrollment, config)?;

    println!("  Enrollment Source : {:?}", outcome.enrollment_source);
    if let Some(ref cp) = outcome.config_source {
        println!("  Config Source     : {:?} ({} resources)", cp, outcome.resource_count);
    } else {
        println!("  Config Source     : (none found; will fetch via ConfigSync)");
    }
    println!("  Organization ID   : {}", outcome.org_id);
    println!("  User ID           : {}", outcome.user_id);
    println!("  ZTNA Device ID    : {}", outcome.ztna_device_id);
    if let Some(ref fp) = outcome.cert_fingerprint {
        println!("  Cert Fingerprint  : {}", fp);
    }
    println!("  Identity Source   : Windows certificate store (TPM, Schannel)");
    if let Some(ref sd) = outcome.service_dir_synced {
        println!("  Service Copy      : {:?} (mirrored)", sd);
    }

    println!("\n[OK] Imported. mTLS will use the official client's TPM-backed certificate.");
    println!("     No ACME enrollment is required. You can now run:");
    #[cfg(target_os = "windows")]
    println!("       open-cisco-zta.exe status | sync | run\n");
    #[cfg(not(target_os = "windows"))]
    println!("       open-cisco-zta status | sync | run\n");
    if outcome.service_dir_synced.is_some() {
        // Worth saying out loud: the daemon reads its own directory, so an
        // operator who imports without the mirror would silently see the old
        // identity in `status`.
        println!("     The service reads its own config directory; both copies now match.");
    }
    Ok(())
}

/// Probe the ZTNA token endpoint with an arbitrary OAuth2 grant over the device
/// mTLS identity.
///
/// Purpose: decide whether silent token renewal can bypass the `407` round-trip.
/// The production exchange uses `authorization_code`, which needs a browser to
/// produce the code. `client_credentials` would not. This command just prints
/// what the endpoint answers — it never stores or uses the returned token.
pub(crate) async fn cmd_token_grant(
    mgr: &ConfigManager,
    grant: &str,
    code: Option<&str>,
    host: Option<&str>,
    path: Option<&str>,
) -> Result<()> {
    use open_cisco_zta::dataplane::proxy_auth;

    let (default_host, default_path, callback) = proxy_auth::stored_token_endpoint();
    let host = host.unwrap_or(&default_host);
    let path = path.unwrap_or(&default_path);
    let enrollment = mgr
        .load_enrollment()
        .map(|e| e.ztna_device_id)
        .unwrap_or_default();
    let enrollment = if enrollment.is_empty() {
        "00000000-0000-0000-0000-000000000000".to_string()
    } else {
        enrollment
    };

    println!("=== Token grant probe (read-only) ===");
    println!("  Endpoint   : https://{}{}", host, path);
    println!("  Grant      : {}", grant);
    println!("  Enrollment : {}", enrollment);
    println!("  Transport  : mTLS via the Windows CNG (TPM) device identity");
    println!();

    if grant == "authorization_code" && code.is_none() {
        anyhow::bail!("--grant authorization_code needs --code <value>");
    }

    let (status, body) = proxy_auth::probe_grant(
        host,
        path,
        &enrollment,
        grant,
        code,
        code.map(|_| callback.as_str()),
    )
    .await?;

    println!("  HTTP status: {}", status);
    if status == 200 && body.contains("access_token") {
        // Never echo a live token: report field names only.
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(body.trim()) {
            if let Some(obj) = json.as_object() {
                let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
                keys.sort_unstable();
                println!("  Body fields: {}", keys.join(","));
            }
        }
        println!();
        println!("[+] The endpoint minted a token for this grant.");
        println!("    => browser-free renewal is possible; 407 need not be the trigger.");
    } else {
        // Error documents are short and the exact `error` code is the whole point
        // (unsupported_grant_type / invalid_grant / invalid_client / ...).
        println!("  Body       : {}", body.trim());
        println!();
        println!("[!] No access_token returned for this grant.");
        println!("    => this grant is not a usable browser-free renewal path.");
    }
    Ok(())
}

/// Bundles diagnostics into a single JSON file for a support ticket.
///
/// Deliberately a plain JSON document rather than a tar.gz: no new dependency
/// (the build has no C toolchain), it diffs readably in a ticket, and `jq` can
/// slice it. Everything included is either already local or derived from it.
/// Secret material (private keys, tokens, the enrollment cookie) is excluded —
/// the bundle is meant to be attachable to a ticket as-is.
pub(crate) async fn cmd_diag_export(
    mgr: &ConfigManager,
    output: Option<PathBuf>,
    flowlog_bytes: u64,
    log_tail_lines: usize,
) -> Result<()> {
    use open_cisco_zta::dataplane::{block_alert, flowlog, posture_health};

    let base = mgr.base_dir();
    let out_path = output.unwrap_or_else(|| {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        base.join(format!("diag-export-{}.json", ts))
    });
    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent).ok();
    }

    let mut bundle = serde_json::Map::new();
    bundle.insert(
        "environment".into(),
        serde_json::json!({
            "client_version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "config_dir": base.display().to_string(),
            "flowlog_enabled": std::env::var(flowlog::ENABLE_ENV).ok(),
            "exported_unix": std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0),
        }),
    );
    bundle.insert("status".into(), render_status_json(mgr));
    bundle.insert(
        "block_alerts".into(),
        serde_json::to_value(block_alert::snapshot()).unwrap_or_default(),
    );
    bundle.insert(
        "posture".into(),
        serde_json::json!({
            "health": posture_health::snapshot(),
            "stale": posture_health::is_stale(),
        }),
    );
    bundle.insert(
        "flow_counters".into(),
        serde_json::json!({
            "in_process": flowlog::counters_snapshot(),
            "dropped_entries": flowlog::dropped_entries(),
        }),
    );
    bundle.insert("pause_state".into(), render_pause_state(base));

    // Flow-log tail, parsed where possible so the consumer gets objects.
    let dir = std::env::var(flowlog::DIR_ENV)
        .map(PathBuf::from)
        .unwrap_or_else(|_| base.join("flowlog"));
    let active = dir.join(flowlog::FILE_NAME);
    let flow_entries: Vec<serde_json::Value> = tail_bytes(&active, flowlog_bytes)
        .map(|tail| {
            String::from_utf8_lossy(&tail)
                .lines()
                .filter_map(|l| serde_json::from_str(l).ok())
                .take(5000)
                .collect()
        })
        .unwrap_or_default();
    bundle.insert("flow_log".into(), serde_json::json!(flow_entries));

    if log_tail_lines > 0 {
        let logs: serde_json::Map<String, serde_json::Value> =
            recent_log_tails(base, log_tail_lines)
                .into_iter()
                .map(|(name, data)| {
                    (
                        name,
                        serde_json::Value::String(String::from_utf8_lossy(&data).to_string()),
                    )
                })
                .collect();
        bundle.insert("logs".into(), serde_json::Value::Object(logs));
    }

    let json = serde_json::to_vec_pretty(&serde_json::Value::Object(bundle))?;
    fs::write(&out_path, &json).with_context(|| format!("write {:?}", out_path))?;

    println!("=== Diagnostic export ===");
    println!("  Bundle  : {:?}", out_path);
    println!("  Size    : {} bytes", json.len());
    println!("  Sections: environment, status, block_alerts, posture, flow_counters,");
    println!("            pause_state, flow_log, logs");
    println!();
    println!("No private keys, tokens or enrollment cookies are included.");
    Ok(())
}

/// Last `n` bytes of a file, starting at a line boundary when possible.
fn tail_bytes(path: &std::path::Path, n: u64) -> Option<Vec<u8>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut f = fs::File::open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let start = len.saturating_sub(n);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).ok()?;
    if start > 0 {
        // Drop the partial first line.
        if let Some(pos) = buf.iter().position(|b| *b == b'\n') {
            buf.drain(..=pos);
        }
    }
    Some(buf)
}

/// Tails the two most recently modified `.log` files in the config directory.
fn recent_log_tails(base: &std::path::Path, lines: usize) -> Vec<(String, Vec<u8>)> {
    use std::io::{BufRead, BufReader};
    let mut logs: Vec<(std::time::SystemTime, PathBuf)> = fs::read_dir(base)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().map(|x| x == "log").unwrap_or(false))
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            Some((m.modified().ok()?, e.path()))
        })
        .collect();
    logs.sort_by(|a, b| b.0.cmp(&a.0));

    logs.into_iter()
        .take(2)
        .filter_map(|(_, path)| {
            let f = fs::File::open(&path).ok()?;
            let all: Vec<String> = BufReader::new(f).lines().map_while(Result::ok).collect();
            let start = all.len().saturating_sub(lines);
            let name = path.file_name()?.to_string_lossy().to_string();
            Some((name, all[start..].join("\n").into_bytes()))
        })
        .collect()
}

/// Pause state as data, without the internal file layout.
fn render_pause_state(base: &std::path::Path) -> serde_json::Value {
    let path = base.join("pause_state.json");
    fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(serde_json::json!({ "entries": {} }))
}

/// Structured version of the `status` report.
fn render_status_json(mgr: &ConfigManager) -> serde_json::Value {
    let enrollment = match mgr.load_enrollment() {
        Ok(e) => serde_json::json!({
            "ok": true,
            "org_id": e.org_id,
            "user_id": e.user_id,
            "ztna_device_id": e.ztna_device_id,
            "config_sync_url": e.config_sync_url,
            "identity_source": e.cert_source.clone().unwrap_or_else(|| "local-pem".into()),
            "cert_thumbprint": e.cert_thumbprint,
            "os_profile": e.os_profile,
        }),
        Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:?}") }),
    };
    let policy = match mgr.load_ztna_config() {
        Ok(cfg) => {
            let matcher = RouteMatcher::from_resource_configs(&cfg.resource_configs);
            serde_json::json!({
                "ok": true,
                "resources": cfg.resource_configs.len(),
                "cidr_includes": matcher.cidr_includes_count(),
                "fqdn_includes": matcher.fqdn_includes_count(),
                "proxy_configs": cfg.proxy_configs.as_ref().map(|v| v.len()).unwrap_or(0),
                "proxy_servers": cfg.proxy_servers.as_ref().map(|v| v.len()).unwrap_or(0),
                "doh_url": cfg.global_settings.as_ref().and_then(|g| g.doh_url.clone()),
                "cert_match_rules": cfg.cert_match_policy.as_ref().map(|p| p.rules.len()).unwrap_or(0),
                "cert_pins": cfg.trusted_cert_pins.len(),
            })
        }
        Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:?}") }),
    };
    serde_json::json!({ "enrollment": enrollment, "policy": policy })
}

#[cfg(test)]
mod tests {
    use super::claim_str;

    /// The identity values from these claim maps are interpolated into TPM key
    /// filenames and URL paths, so a missing value has to be `None` — never an
    /// empty string that silently builds a nonsense path.
    #[test]
    fn claim_str_reads_nested_paths() {
        let v = serde_json::json!({
            "ztna_device_id": "1000000028e96861",
            "identifiers": { "urn:cisco:sse:orgid": "8431660" },
        });
        assert_eq!(claim_str(&v, &["ztna_device_id"]).as_deref(), Some("1000000028e96861"));
        assert_eq!(
            claim_str(&v, &["identifiers", "urn:cisco:sse:orgid"]).as_deref(),
            Some("8431660")
        );
    }

    #[test]
    fn claim_str_rejects_empty_and_missing() {
        let v = serde_json::json!({
            "empty": "",
            "blank": "   ",
            "num": 7,
            "nested": {},
        });
        assert_eq!(claim_str(&v, &["empty"]), None);
        assert_eq!(claim_str(&v, &["blank"]), None, "whitespace is not an id");
        assert_eq!(claim_str(&v, &["num"]), None, "non-strings are not ids");
        assert_eq!(claim_str(&v, &["missing"]), None);
        assert_eq!(claim_str(&v, &["nested", "gone"]), None);
        assert_eq!(claim_str(&v, &[]), None);
    }

    #[test]
    fn claim_str_trims_surrounding_space() {
        let v = serde_json::json!({ "id": "  1000000028e96861\n" });
        assert_eq!(claim_str(&v, &["id"]).as_deref(), Some("1000000028e96861"));
    }
}
