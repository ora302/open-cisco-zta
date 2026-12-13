//! Multi-headend steering, per-proxy-config pause state and the mux set.
//!
//! The official agent keeps one `ProxyConfig` per headend / policy group and
//! picks one with `GetMatchingProxyConfig(ForDnsQuery)`: a resource is matched
//! by FQDN (most specific rule wins) or CIDR, then routed to the `ProxyServer`
//! referenced by that config. We used to derive a single headend from
//! `config_sync_url`, which silently mis-routes every tenant that has more than
//! one `proxy_configs` entry.
//!
//! `MuxSet` keeps one independent `Http2MuxTransport` (and therefore one mTLS
//! H2 connection pool) per distinct endpoint, so a flow to headend B does not
//! reuse a connection established for headend A — the posture-cookie and the
//! 407 realm are per headend.

use crate::config::schema::{ProxyConfig, ProxyServer, ResourceConfig, ZtnaConfig};
use crate::dataplane::flowlog::{self, Entry, Verdict};
use crate::dataplane::masque::H2UdpStream;
use crate::dataplane::mux::Http2MuxTransport;
use crate::dataplane::router::DomainPattern;
use crate::dataplane::stream::H2TunnelStream;
use anyhow::{bail, Result};
use ipnet::IpNet;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::RwLock;

const PAUSE_STATE_FILE: &str = "pause_state.json";
pub const DEFAULT_MAX_PAUSE_SECS: u64 = 8 * 3600;

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HeadendEndpoint {
    pub id: String,
    pub host: String,
    pub port: u16,
    pub label: Option<String>,
    /// Optional per-headend RFC 8484 endpoint.
    pub doh_url: Option<String>,
}

impl HeadendEndpoint {
    pub fn authority(&self) -> String {
        if self.port == 443 {
            self.host.clone()
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }
}

#[derive(Debug, Clone)]
struct SteeringRule {
    proxy_config_id: String,
    endpoint_id: String,
    fqdn: Vec<DomainPattern>,
    cidrs: Vec<IpNet>,
    priority: u32,
}

#[derive(Debug, Clone)]
pub struct HeadendChoice {
    pub endpoint: HeadendEndpoint,
    pub proxy_config_id: Option<String>,
    pub reason: String,
    pub paused_reason: Option<String>,
    /// `fqdn`, `cidr`, or `default` — mirrors the official flow log's
    /// `match_rule_type` column.
    pub match_rule_type: &'static str,
}

/// Builds the endpoint table and the resource → endpoint mapping once, from a
/// `ztnaConfig`. Everything after that is a pure lookup, so it can be shared
/// by the DNS path, the SOCKS5 path and the TUN path.
pub struct HeadendSelector {
    fallback: HeadendEndpoint,
    endpoints: HashMap<String, HeadendEndpoint>,
    rules: Vec<SteeringRule>,
    config_meta: HashMap<String, (bool, u64)>, // id -> (pausable, max_pause_secs)
}

fn parse_server_url(id: &str, label: Option<String>, raw: &str) -> Option<HeadendEndpoint> {
    // Cisco's policy sends some server URLs without a scheme
    // (`proxy-<org>.zpc.sse.cisco.com`). Without defaulting to https the whole
    // steering rule — and its pause state — is silently dropped.
    let parsed = url::Url::parse(raw)
        .or_else(|_| url::Url::parse(&format!("https://{raw}")))
        .ok()?;
    let host = parsed.host_str()?.to_string();
    if host.is_empty() {
        return None;
    }
    let port = parsed.port_or_known_default().unwrap_or(443);
    Some(HeadendEndpoint {
        id: id.to_string(),
        host,
        port,
        label,
        doh_url: None,
    })
}

fn patterns(resources: &[ResourceConfig], ids: &[String]) -> (Vec<DomainPattern>, Vec<IpNet>) {
    let mut fqdn = Vec::new();
    let mut cidrs = Vec::new();
    for rc in resources.iter().filter(|r| ids.iter().any(|i| i == &r.id)) {
        if let Some(ref f) = rc.fqdn {
            for inc in &f.include {
                fqdn.push(DomainPattern::parse(inc));
            }
        }
        if let Some(ref c) = rc.cidr {
            for inc in &c.include {
                if let Ok(net) = inc.trim().parse::<IpNet>() {
                    cidrs.push(net);
                }
            }
        }
    }
    (fqdn, cidrs)
}

/// Specificity: exact FQDN beats wildcard, and a longer wildcard suffix beats
/// a shorter one. CIDR specificity is its prefix length.
fn fqdn_specificity(p: &DomainPattern, host: &str) -> Option<u32> {
    if !p.matches(host) {
        return None;
    }
    Some(match p {
        DomainPattern::Exact(_) => 1000 + host.len() as u32,
        DomainPattern::Wildcard(suffix) => 100 + suffix.len() as u32,
    })
}

impl HeadendSelector {
    pub fn from_config(
        cfg: &ZtnaConfig,
        fallback_host: String,
        fallback_port: u16,
    ) -> Self {
        let fallback = HeadendEndpoint {
            id: "__default__".to_string(),
            host: fallback_host,
            port: fallback_port,
            label: Some("config_sync_url fallback".to_string()),
            doh_url: cfg
                .proxy_servers
                .as_deref()
                .and_then(|s| s.first())
                .and_then(|s| s.doh_url.clone()),
        };

        let mut endpoints = HashMap::new();
        endpoints.insert(fallback.id.clone(), fallback.clone());
        let servers: HashMap<String, &ProxyServer> = cfg
            .proxy_servers
            .as_ref()
            .map(|v| v.iter().map(|s| (s.id.clone(), s)).collect())
            .unwrap_or_default();

        let mut config_meta = HashMap::new();
        let mut rules = Vec::new();

        // A tenant-wide cap bounds every per-config cap; zero is not a cap.
        let global_max = cfg
            .global_settings
            .as_ref()
            .and_then(|g| g.max_pause_duration_s)
            .filter(|v| *v > 0);

        let proxy_configs: &[ProxyConfig] = cfg.proxy_configs.as_deref().unwrap_or(&[]);
        for pc in proxy_configs {
            let config_max = pc.max_pause_duration_s.unwrap_or(DEFAULT_MAX_PAUSE_SECS).max(1);
            let effective_max = global_max.map_or(config_max, |g| config_max.min(g));
            config_meta.insert(pc.id.clone(), (pc.pausable.unwrap_or(true), effective_max));

            let server_id = pc.proxy_server.as_deref().unwrap_or("");
            let Some(server) = servers.get(server_id) else {
                tracing::debug!(
                    "ProxyConfig {} references unknown proxy_server '{}'; skipping",
                    pc.id,
                    server_id
                );
                continue;
            };
            let Some(mut endpoint) = parse_server_url(&server.id, server.label.clone(), &server.url)
            else {
                tracing::warn!(
                    "ProxyServer {} has an unusable url '{}'; skipping",
                    server.id,
                    server.url
                );
                continue;
            };
            endpoint.doh_url = server.doh_url.clone();
            endpoints.entry(endpoint.id.clone()).or_insert(endpoint.clone());

            let (fqdn, cidrs) = patterns(&cfg.resource_configs, &pc.match_resource_configs);
            if fqdn.is_empty() && cidrs.is_empty() {
                tracing::debug!("ProxyConfig {} has no matching resources; skipping", pc.id);
                continue;
            }
            rules.push(SteeringRule {
                proxy_config_id: pc.id.clone(),
                endpoint_id: endpoint.id.clone(),
                fqdn,
                cidrs,
                priority: pc.priority.unwrap_or(0),
            });
        }

        tracing::info!(
            "Steering: {} endpoint(s), {} rule(s), fallback {}:{}",
            endpoints.len(),
            rules.len(),
            fallback.host,
            fallback.port
        );

        Self {
            fallback,
            endpoints,
            rules,
            config_meta,
        }
    }

    pub fn endpoints(&self) -> Vec<HeadendEndpoint> {
        let mut v: Vec<_> = self.endpoints.values().cloned().collect();
        v.sort_by(|a, b| a.id.cmp(&b.id));
        v
    }

    pub fn fallback(&self) -> &HeadendEndpoint {
        &self.fallback
    }

    pub fn config_meta(&self, id: &str) -> (bool, u64) {
        self.config_meta
            .get(id)
            .copied()
            .unwrap_or((true, DEFAULT_MAX_PAUSE_SECS))
    }

    pub fn config_ids(&self) -> Vec<String> {
        self.config_meta.keys().cloned().collect()
    }

    /// `host` may be an FQDN, an IP literal, or an `host:port` authority.
    pub fn select(&self, host: &str) -> HeadendChoice {
        // Manual split instead of `rsplit_once(':')`: a bare IPv6 literal such
        // as `2001:db8::5` would otherwise be truncated to `2001:db8:`.
        let trimmed = host.trim().trim_end_matches('.');
        // Bracketed IPv6 authority: `[2001:db8::5]` or `[2001:db8::5]:443`.
        let unbracketed = match trimmed
            .strip_prefix('[')
            .and_then(|rest| rest.split_once(']').map(|(inner, _)| inner))
        {
            Some(inner) => format!("[{}]", inner),
            None => trimmed.to_string(),
        };
        let trimmed = unbracketed.as_str();
        let clean = match trimmed.rsplit_once(':') {
            // Strip `:port` only for `host:port` / `a.b.c.d:port`. A bare IPv6
            // literal (`2001:db8::5`) keeps its colons.
            Some((h, p))
                if !p.is_empty()
                    && p.chars().all(|c| c.is_ascii_digit())
                    && !h.contains(':')
                    && !trimmed.starts_with('[') =>
            {
                h
            }
            _ => trimmed,
        }
        .trim_matches(|c| c == '[' || c == ']')
        .to_lowercase();

        tracing::debug!("steering: resolving '{}' (normalized '{}')", host, clean);

        let mut best: Option<(&SteeringRule, u32)> = None;
        let mut best_rule_type = "default";
        if let Ok(ip) = clean.parse::<IpAddr>() {
            for rule in &self.rules {
                for net in &rule.cidrs {
                    if net.contains(&ip) {
                        let score = 2000 + net.prefix_len() as u32 + rule.priority;
                        if best.map(|(_, s)| score > s).unwrap_or(true) {
                            best = Some((rule, score));
                            best_rule_type = "cidr";
                        }
                    }
                }
            }
        } else {
            for rule in &self.rules {
                for pat in &rule.fqdn {
                    if let Some(score) = fqdn_specificity(pat, &clean) {
                        let score = score + rule.priority;
                        if best.map(|(_, s)| score > s).unwrap_or(true) {
                            best = Some((rule, score));
                            best_rule_type = "fqdn";
                        }
                    }
                }
            }
        }

        match best {
            Some((rule, _)) => {
                let endpoint = self
                    .endpoints
                    .get(&rule.endpoint_id)
                    .cloned()
                    .unwrap_or_else(|| self.fallback.clone());
                HeadendChoice {
                    endpoint,
                    proxy_config_id: Some(rule.proxy_config_id.clone()),
                    reason: format!("proxy_config '{}'", rule.proxy_config_id),
                    paused_reason: None,
                    match_rule_type: best_rule_type,
                }
            }
            None => HeadendChoice {
                endpoint: self.fallback.clone(),
                proxy_config_id: None,
                reason: "no proxy_config matched; using default headend".to_string(),
                paused_reason: None,
                match_rule_type: "default",
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Per-proxy-config pause state (persisted so a restart does not silently unpause)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PauseEntry {
    pub config_id: String,
    pub reason: String,
    pub source: String,
    pub started_unix: u64,
    pub expires_at_unix: u64,
}

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
struct PauseState {
    #[serde(default)]
    entries: HashMap<String, PauseEntry>,
}

#[derive(Debug, Clone)]
pub struct PauseBook {
    path: PathBuf,
    state: Arc<RwLock<PauseState>>,
}

impl PauseBook {
    pub fn load(base_dir: &Path) -> Self {
        let path = base_dir.join(PAUSE_STATE_FILE);
        let state = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice::<PauseState>(&b).ok())
            .unwrap_or_default();
        Self {
            path,
            state: Arc::new(RwLock::new(state)),
        }
    }

    async fn persist(&self, state: &PauseState) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        let body = serde_json::to_string_pretty(state)?;
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Drops expired entries and returns the reason for an active pause.
    pub async fn paused_reason(&self, config_id: &str) -> Option<String> {
        let mut state = self.state.write().await;
        let now = now_unix();
        let expired: Vec<String> = state
            .entries
            .iter()
            .filter(|(_, e)| e.expires_at_unix <= now)
            .map(|(k, _)| k.clone())
            .collect();
        let changed = !expired.is_empty();
        for id in expired {
            state.entries.remove(&id);
        }
        if changed {
            let _ = self.persist(&state).await;
        }
        state.entries.get(config_id).map(|e| {
            format!(
                "{} (by {}, expires in {}s)",
                e.reason,
                e.source,
                e.expires_at_unix.saturating_sub(now)
            )
        })
    }

    pub async fn pause(
        &self,
        config_id: &str,
        reason: &str,
        source: &str,
        duration_secs: u64,
    ) -> Result<PauseEntry> {
        let now = now_unix();
        let entry = PauseEntry {
            config_id: config_id.to_string(),
            reason: reason.to_string(),
            source: source.to_string(),
            started_unix: now,
            expires_at_unix: now.saturating_add(duration_secs.max(1)),
        };
        let mut state = self.state.write().await;
        if let Some(existing) = state.entries.get(config_id) {
            // A higher-priority mechanism (source != "user") wins, matching
            // "' is already paused" / "paused by higher priority mechanism".
            if existing.source != "user" && source == "user" {
                bail!(
                    "proxy config '{}' is already paused by higher priority mechanism: {}",
                    config_id,
                    existing.reason
                );
            }
        }
        state.entries.insert(config_id.to_string(), entry.clone());
        self.persist(&state).await?;
        Ok(entry)
    }

    pub async fn unpause(&self, config_id: &str) -> Result<bool> {
        let mut state = self.state.write().await;
        let removed = state.entries.remove(config_id).is_some();
        if removed {
            self.persist(&state).await?;
        }
        Ok(removed)
    }

    /// Lift a pause only when `source` owns it. A user unpause must not clear a
    /// pause set by the captive portal, MDM or policy — those lift it
    /// themselves when the condition goes away.
    pub async fn unpause_as(&self, config_id: &str, source: &str) -> Result<bool> {
        let mut state = self.state.write().await;
        if let Some(existing) = state.entries.get(config_id) {
            if existing.source != source {
                bail!(
                    "proxy config '{}' is paused by {} ('{}'); only that source can resume it",
                    config_id,
                    existing.source,
                    existing.reason
                );
            }
        }
        let removed = state.entries.remove(config_id).is_some();
        if removed {
            self.persist(&state).await?;
        }
        Ok(removed)
    }

    pub async fn list(&self) -> Vec<PauseEntry> {
        let state = self.state.read().await;
        let mut v: Vec<_> = state.entries.values().cloned().collect();
        v.sort_by(|a, b| a.config_id.cmp(&b.config_id));
        v
    }
}

// ---------------------------------------------------------------------------
// MuxSet: one mux per endpoint, selected per flow
// ---------------------------------------------------------------------------

pub struct MuxSet {
    selector: Arc<HeadendSelector>,
    pause: Arc<PauseBook>,
    muxes: HashMap<String, Arc<Http2MuxTransport>>,
    default: Arc<Http2MuxTransport>,
}

impl MuxSet {
    /// `make_mux` is invoked once per distinct headend, so each endpoint keeps
    /// its own HTTP/2 connection pool, posture cookie and 407 realm.
    pub fn new(
        selector: HeadendSelector,
        pause: PauseBook,
        base_dir: PathBuf,
        make_mux: impl Fn(&HeadendEndpoint) -> Http2MuxTransport,
    ) -> Self {
        Self::build(selector, pause, base_dir, None, make_mux)
    }

    /// Same as [`new`], plus a `certMatchPolicy` / pin policy applied to every
    /// headend's TLS handshake.
    pub fn new_with_policy(
        selector: HeadendSelector,
        pause: PauseBook,
        base_dir: PathBuf,
        policy: crate::crypto::server_policy::ServerCertPolicy,
        make_mux: impl Fn(&HeadendEndpoint) -> Http2MuxTransport,
    ) -> Self {
        Self::build(selector, pause, base_dir, Some(policy), make_mux)
    }

    fn build(
        selector: HeadendSelector,
        pause: PauseBook,
        base_dir: PathBuf,
        policy: Option<crate::crypto::server_policy::ServerCertPolicy>,
        make_mux: impl Fn(&HeadendEndpoint) -> Http2MuxTransport,
    ) -> Self {
        let _ = base_dir;
        let selector = Arc::new(selector);
        let build_one = |endpoint: &HeadendEndpoint| {
            let mux = make_mux(endpoint);
            match policy.clone() {
                Some(p) => mux.with_server_policy(p),
                None => mux,
            }
        };
        let mut muxes = HashMap::new();
        for endpoint in selector.endpoints() {
            muxes.insert(endpoint.id.clone(), Arc::new(build_one(&endpoint)));
        }
        let default = muxes
            .get(&selector.fallback().id)
            .cloned()
            .unwrap_or_else(|| Arc::new(build_one(selector.fallback())));
        Self {
            selector,
            pause: Arc::new(pause),
            muxes,
            default,
        }
    }

    pub fn selector(&self) -> &Arc<HeadendSelector> {
        &self.selector
    }

    pub fn pause_book(&self) -> &Arc<PauseBook> {
        &self.pause
    }

    pub fn default_mux(&self) -> Arc<Http2MuxTransport> {
        Arc::clone(&self.default)
    }

    pub async fn select(&self, host: &str) -> HeadendChoice {
        let mut choice = self.selector.select(host);
        if let Some(ref id) = choice.proxy_config_id {
            choice.paused_reason = self.pause.paused_reason(id).await;
        }
        choice
    }

    pub fn mux_for(&self, endpoint_id: &str) -> Arc<Http2MuxTransport> {
        self.muxes
            .get(endpoint_id)
            .cloned()
            .unwrap_or_else(|| Arc::clone(&self.default))
    }

    async fn resolve(
        &self,
        authority: &str,
    ) -> Result<(Arc<Http2MuxTransport>, HeadendChoice)> {
        let host = authority
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(authority);
        let choice = self.select(host).await;
        if let Some(ref reason) = choice.paused_reason {
            bail!(
                "{} is paused: {}",
                choice
                    .proxy_config_id
                    .as_deref()
                    .unwrap_or("proxy config"),
                reason
            );
        }
        Ok((self.mux_for(&choice.endpoint.id), choice))
    }

    pub async fn open_tcp_tunnel(
        &self,
        authority: &str,
        src_addr: Option<SocketAddr>,
    ) -> Result<H2TunnelStream> {
        match self.resolve(authority).await {
            Ok((mux, choice)) => {
                tracing::debug!(
                    "CONNECT {} -> headend {} ({})",
                    authority,
                    choice.endpoint.authority(),
                    choice.reason
                );
                let result = mux.open_tcp_tunnel(authority, src_addr).await;
                self.log_open_result(
                    "tcp",
                    "h2-connect",
                    authority,
                    src_addr,
                    &choice,
                    result.as_ref().err().map(|e| format!("{:#}", e)),
                );
                result
            }
            Err(e) => {
                self.log_refused("tcp", "h2-connect", authority, src_addr, &e);
                Err(e)
            }
        }
    }

    pub async fn relay_tcp_stream<A>(
        &self,
        local: &mut A,
        initial_tunnel: H2TunnelStream,
        authority: &str,
        src_addr: Option<SocketAddr>,
    ) -> std::io::Result<(u64, u64)>
    where
        A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    {
        let choice = self.select(flow_host(authority)).await;
        let mux = self.mux_for(&choice.endpoint.id);
        let started = Instant::now();
        let result = mux
            .relay_tcp_stream(local, initial_tunnel, authority, src_addr)
            .await;
        let (up, down) = result.as_ref().copied().unwrap_or((0, 0));
        let (dest_fqdn, dest_ip) = split_authority(authority);
        let mut entry = self
            .entry("tcp", "h2-connect", &choice, src_addr)
            .bytes(up, down)
            .dest(dest_ip, dest_port(authority))
            .process(flowlog::lookup_process_opt(src_addr));
        entry.dest_fqdn = dest_fqdn;
        entry.duration_ms = started.elapsed().as_millis() as u64;
        if let Err(ref e) = result {
            entry = entry.verdict(Verdict::Failed).error(e);
            flowlog::bump("tcp", Verdict::Failed);
        } else {
            entry = entry.verdict(Verdict::Tunnelled);
            flowlog::bump("tcp", Verdict::Tunnelled);
        }
        flowlog::record(entry);
        result
    }

    pub async fn open_udp_tunnel(
        &self,
        authority: &str,
        src_addr: Option<SocketAddr>,
    ) -> Result<H2UdpStream> {
        match self.resolve(authority).await {
            Ok((mux, choice)) => {
                tracing::debug!(
                    "CONNECT-UDP {} -> headend {} ({})",
                    authority,
                    choice.endpoint.authority(),
                    choice.reason
                );
                let result = mux.open_udp_tunnel(authority, src_addr).await;
                self.log_open_result(
                    "udp",
                    "connect-udp",
                    authority,
                    src_addr,
                    &choice,
                    result.as_ref().err().map(|e| format!("{:#}", e)),
                );
                result
            }
            Err(e) => {
                self.log_refused("udp", "connect-udp", authority, src_addr, &e);
                Err(e)
            }
        }
    }

    pub async fn reset_connections(&self, reason: &str) {
        for mux in self.muxes.values() {
            mux.reset_connections(reason).await;
        }
    }

    // -- flow log helpers ---------------------------------------------------

    fn entry(
        &self,
        protocol: &'static str,
        tunnel_type: &'static str,
        choice: &HeadendChoice,
        src_addr: Option<SocketAddr>,
    ) -> Entry {
        let mut e = Entry::new(protocol, tunnel_type).match_rule(choice.match_rule_type);
        if let Some(src) = src_addr {
            e = e.src(src);
        }
        e
    }

    fn log_open_result(
        &self,
        protocol: &'static str,
        tunnel_type: &'static str,
        authority: &str,
        src_addr: Option<SocketAddr>,
        choice: &HeadendChoice,
        err: Option<String>,
    ) {
        let (dest_fqdn, dest_ip) = split_authority(authority);
        let mut entry = self
            .entry(protocol, tunnel_type, choice, src_addr)
            .dest(dest_ip, dest_port(authority))
            .process(flowlog::lookup_process_opt(src_addr));
        entry.dest_fqdn = dest_fqdn;
        match err {
            Some(e) => {
                entry = entry.verdict(Verdict::Failed).error(e);
                flowlog::bump(protocol, Verdict::Failed);
            }
            None => {
                entry = entry.verdict(Verdict::Tunnelled);
                flowlog::bump(protocol, Verdict::Tunnelled);
            }
        }
        flowlog::record(entry);
    }

    fn log_refused(
        &self,
        protocol: &'static str,
        tunnel_type: &'static str,
        authority: &str,
        src_addr: Option<SocketAddr>,
        err: &anyhow::Error,
    ) {
        let choice = HeadendChoice {
            endpoint: self.selector.fallback().clone(),
            proxy_config_id: None,
            reason: String::new(),
            paused_reason: None,
            match_rule_type: "default",
        };
        let (dest_fqdn, dest_ip) = split_authority(authority);
        let mut entry = self
            .entry(protocol, tunnel_type, &choice, src_addr)
            .verdict(Verdict::Blocked)
            .dest(dest_ip, dest_port(authority))
            .error(err)
            .process(flowlog::lookup_process_opt(src_addr));
        entry.dest_fqdn = dest_fqdn;
        flowlog::record(entry);
        flowlog::bump(protocol, Verdict::Blocked);
    }
}

/// Host portion of an `authority`, tolerating bare and bracketed IPv6.
fn flow_host(authority: &str) -> &str {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        return rest.split_once(']').map(|(h, _)| h).unwrap_or(rest);
    }
    match trimmed.rsplit_once(':') {
        Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => h,
        _ => trimmed,
    }
}

fn dest_port(authority: &str) -> u16 {
    let trimmed = authority.trim();
    let tail = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split_once(']').map(|(_, p)| p.trim_start_matches(':')).unwrap_or("")
    } else if trimmed.matches(':').count() > 1 && trimmed.parse::<IpAddr>().is_ok() {
        ""
    } else {
        trimmed.rsplit_once(':').map(|(_, p)| p).unwrap_or("")
    };
    tail.parse().unwrap_or(0)
}

/// Splits `authority` into `(fqdn, ip)`.
fn split_authority(authority: &str) -> (Option<String>, Option<IpAddr>) {
    let host = flow_host(authority);
    match host.parse::<IpAddr>() {
        Ok(ip) => (None, Some(ip)),
        Err(_) if host.is_empty() => (None, None),
        Err(_) => (Some(host.to_string()), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::schema::{
        CidrFilter, FqdnFilter, GlobalSettings, ProxyConfig, ProxyServer, ResourceConfig,
        ZtnaConfig,
    };

    fn cfg() -> ZtnaConfig {
        ZtnaConfig {
            global_metadata: None,
            global_settings: Some(GlobalSettings {
                exclude_local_lan: None,
                doh_url: None,
                max_pause_duration_s: None,
                captive_probe_url: None,
            }),
            network_fingerprints: None,
            cert_match_policy: None,
            trusted_cert_pins: vec![],
            proxy_configs: Some(vec![
                ProxyConfig {
                    id: "pc-a".into(),
                    label: Some("APAC".into()),
                    match_resource_configs: vec!["res-a".into()],
                    proxy_server: Some("ps-a".into()),
                    pausable: Some(true),
                    max_pause_duration_s: Some(3600),
                    priority: Some(0),
                },
                ProxyConfig {
                    id: "pc-b".into(),
                    label: Some("EMEA".into()),
                    match_resource_configs: vec!["res-b".into()],
                    proxy_server: Some("ps-b".into()),
                    pausable: Some(false),
                    max_pause_duration_s: None,
                    priority: Some(10),
                },
            ]),
            proxy_servers: Some(vec![
                ProxyServer {
                    id: "ps-a".into(),
                    label: None,
                    url: "https://proxy-a.zpc.sse.cisco.com:443".into(),
                    doh_url: Some("https://proxy-a.zpc.sse.cisco.com/dns-query".into()),
                },
                ProxyServer {
                    id: "ps-b".into(),
                    label: None,
                    url: "https://proxy-b.zpc.sse.cisco.com".into(),
                    doh_url: None,
                },
            ]),
            resource_configs: vec![
                ResourceConfig {
                    id: "res-a".into(),
                    label: None,
                    cidr: Some(CidrFilter {
                        include: vec!["10.10.0.0/16".into()],
                        exclude: vec![],
                    }),
                    fqdn: Some(FqdnFilter {
                        include: vec!["*.apac.corp".into()],
                        exclude: vec![],
                    }),
                },
                ResourceConfig {
                    id: "res-b".into(),
                    label: None,
                    cidr: Some(CidrFilter {
                        include: vec!["2001:db8::/32".into()],
                        exclude: vec![],
                    }),
                    fqdn: Some(FqdnFilter {
                        include: vec!["git.emea.corp".into()],
                        exclude: vec![],
                    }),
                },
            ],
            update_enrollment: None,
            version: Some(1),
        }
    }

    #[test]
    fn scheme_less_server_url_still_steers() {
        let mut c = cfg();
        c.proxy_servers.as_mut().unwrap()[0].url = "proxy-a.zpc.sse.cisco.com".into();
        let s = HeadendSelector::from_config(&c, "fallback.sse.cisco.com".into(), 443);
        let a = s.select("app.apac.corp:443");
        assert_eq!(a.endpoint.host, "proxy-a.zpc.sse.cisco.com");
        assert_eq!(a.proxy_config_id.as_deref(), Some("pc-a"));
    }

    #[test]
    fn test_multi_headend_selection() {
        let s = HeadendSelector::from_config(&cfg(), "fallback.sse.cisco.com".into(), 443);
        let a = s.select("app.apac.corp:443");
        assert_eq!(a.endpoint.host, "proxy-a.zpc.sse.cisco.com");
        assert_eq!(a.proxy_config_id.as_deref(), Some("pc-a"));

        let b = s.select("git.emea.corp");
        assert_eq!(b.endpoint.host, "proxy-b.zpc.sse.cisco.com");
        assert_eq!(b.proxy_config_id.as_deref(), Some("pc-b"));

        let ip = s.select("10.10.3.4:443");
        assert_eq!(
            ip.endpoint.host,
            "proxy-a.zpc.sse.cisco.com",
            "normalized input failed to classify as IPv4"
        );

        let ip6 = s.select("2001:db8::5");
        assert_eq!(ip6.endpoint.host, "proxy-b.zpc.sse.cisco.com");
        assert_eq!(ip6.proxy_config_id.as_deref(), Some("pc-b"));

        // Bracketed authority form must resolve identically.
        assert_eq!(
            s.select("[2001:db8::5]:443").endpoint.host,
            "proxy-b.zpc.sse.cisco.com"
        );

        let d = s.select("www.google.com");
        assert_eq!(d.endpoint.host, "fallback.sse.cisco.com");
        assert!(d.proxy_config_id.is_none());

        assert_eq!(s.config_meta("pc-b"), (false, DEFAULT_MAX_PAUSE_SECS));
        assert_eq!(s.endpoints().len(), 3);
    }

    #[tokio::test]
    async fn test_pause_expiry_and_priority() {
        let dir = std::env::temp_dir().join(format!("ocz-pause-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let book = PauseBook::load(&dir);
        assert!(book.paused_reason("pc-a").await.is_none());

        book.pause("pc-a", "maintenance", "user", 3600).await.unwrap();
        assert!(book.paused_reason("pc-a").await.unwrap().contains("maintenance"));
        assert!(book.pause("pc-a", "higher", "mdm", 60).await.is_ok());
        assert!(book.pause("pc-a", "user retry", "user", 60).await.is_err());

        // A user unpause cannot clear the MDM pause; the MDM source can.
        assert!(book.unpause_as("pc-a", "user").await.is_err());
        assert!(book.unpause_as("pc-a", "mdm").await.unwrap());
        assert!(book.paused_reason("pc-a").await.is_none());

        // Simulate expiry by rewriting the persisted file.
        book.pause("pc-a", "portal", "captive-portal", 60).await.unwrap();
        let mut raw: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dir.join(PAUSE_STATE_FILE)).unwrap()).unwrap();
        raw["entries"]["pc-a"]["expires_at_unix"] = serde_json::json!(1);
        std::fs::write(dir.join(PAUSE_STATE_FILE), serde_json::to_vec(&raw).unwrap()).unwrap();
        assert!(PauseBook::load(&dir).paused_reason("pc-a").await.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn global_pause_cap_bounds_every_config() {
        let mut c = cfg();
        c.global_settings.as_mut().unwrap().max_pause_duration_s = Some(600);
        let s = HeadendSelector::from_config(&c, "fallback.sse.cisco.com".into(), 443);
        // pc-a asks for 3600s, pc-b leaves the 8h default; the tenant cap wins.
        assert_eq!(s.config_meta("pc-a"), (true, 600));
        assert_eq!(s.config_meta("pc-b"), (false, 600));
    }
}
