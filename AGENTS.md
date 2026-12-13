# AGENTS.md — Developer & AI Agent Guidelines

This document outlines the critical protocol invariants, networking behaviors, cross-platform rules, and maintenance requirements for `open-cisco-zta`. Read this before modifying protocol, cryptographic, or networking code.

---

## 1. Cisco ZTNA Protocol & Cryptographic Invariants

Several components interact with Cisco Secure Access cloud endpoints (`*.ztna.sse.cisco.com`, `*.zpc.sse.cisco.com`, `devices.api.umbrella.com`, `prod.acme.sse.cisco.com`) that enforce non-standard extensions on top of standard RFCs. **Do not simplify or alter these behaviors without verifying against live Cisco endpoints:**

- **DPoP Proofs & Composite `Authorization` Headers (`src/crypto/dpop.rs`, `src/control/enroll.rs`):**
  - **Device Registration (`register_device`):** Requires a composite header `Authorization: DPOP <sso_jwt>, Bearer <sso_jwt>`. The `Dpop` header must contain a proof signed with ES256 (`typ: "dpop+jwt"`) that includes both `ath` (SHA-256 of `sso_jwt`) and `body_hash` (SHA-256 of the JSON request body).
  - **DHA Registration (`register_dha`):** Requires a composite header `Authorization: DPOP <sso_jwt>, DPOP <dr_jwt>`. The `Dpop` proof (`generate_dha_proof`) must include `elb_ath` (SHA-256 of `sso_jwt`), `dr_ath` (SHA-256 of `dr_jwt`), and `body_hash`.
  - Per RFC 9449, `htu` in DPoP claims must have query strings and fragments stripped.
- **Custom ACME v2 Certificate Issuance (`src/crypto/acme.rs`):**
  - **Order Identifier:** Cisco's ACME server requires a custom identifier type `"ZtnaUriList"`, where `value` is the base64url-encoded (no padding) JSON serialization of a deterministically sorted (`BTreeMap`) SAN URI map.
  - **Custom Challenge (`ztna-jwt`):** Authorization challenges use `type == "ztna-jwt"` and are answered with a `POST` payload of `{}` accompanied by `Authorization: DPoP <auth_jwt>` and `Dpop: <proof>` headers.
  - **Mandatory Headers:** All ACME requests must include `x-request-id` (UUID v4) and `x-zta-enrollment-id` (device/enrollment ID).
  - **CSR Subject & SANs:** The CSR `CommonName` must be `urn:cisco:sse:ztna:deviceid:<device_id>`, and all `san_map` entries (`urn:cisco:sse:...`) must be encoded as X.509 `SanType::URI` entries.
- **HTTP/2 Multiplexing & Flow Control (`src/dataplane/mux.rs`):**
  - **Receive Window Management:** In `H2TunnelStream::poll_read`, `self.recv_stream.flow_control().release_capacity(len)` **must** be called immediately as frames are read. Removing or delaying capacity release will stall large downloads when the HTTP/2 window exhausts.
  - **Keepalive, Suspend/Resume Recovery & Window Sizes:** Maintain the 30-second HTTP/2 `PING` keepalive task (with `10s` `PONG` timeout), pre-flight viability checks (`CachedH2Client::check_viability` verifying route source-IP consistency and `SystemTime` `PONG` age across OS sleep), bounded `CONNECT`/handshake timeouts, Linux `TCP_USER_TIMEOUT`, and elevated initial stream/connection window sizes (`1 MiB` / `4 MiB`).
  - **Flow Posture Headers:** Every HTTP/2 `CONNECT` and `CONNECT-UDP` request must attach `x-acidex-*` headers via `FlowMetadataProvider::append_headers`.
  - **UDP Tunneling (`CONNECT-UDP` / RFC 9298 MASQUE):** Non-DNS corporate UDP flows in TUN mode use Extended `CONNECT` (`:protocol = "CONNECT-UDP"`, `:scheme = "https"`, `:authority = <proxy_host>`, `:path = "/.well-known/masque/udp/<host>/<port>/"`) with RFC 9297 `DATAGRAM` capsules (`Capsule Type = 0x00`, QUIC varint length `1 + payload.len()`, `Context ID = 0x00`).
  - **Block alerts:** A `403` is not just a status code — the official proxy attaches `alert_category` / `alert_code` / `short_message` / `long_message` / `url_label` / `show_to_user` / destinations, either as plain JSON in one header or as base64 JSON per header. `block_alert.rs` parses both, de-duplicates by `(category, code)`, and `mux.rs` attaches the summary to the bail message so the flow log and `status` keep the reason. When decoding base64, try the four engines (`STANDARD`, `STANDARD_NO_PAD`, `URL_SAFE`, `URL_SAFE_NO_PAD`) — stripping `=` corrupts the final quantum.
- **Headend Steering, Pause & Flow Log (`src/dataplane/steering.rs`, `flowlog.rs`, `captive_portal.rs`):**
  - **One mux per headend.** `MuxSet` holds an `Http2MuxTransport` per `proxy_server`; the posture cookie and the `407` realm are per headend, so sharing a mux would replay headend A's cookie to headend B. `cookie_key` in `mux.rs` keeps the cookie buckets separate as well.
  - **Most-specific rule wins:** exact FQDN (`1000+len`) > wildcard (`100+suffix_len`) > CIDR (`2000+prefix_len`), plus the config's `priority`.
  - **`host:port` splitting must tolerate bare IPv6 literals.** `split_once(':')` / `split(':').next()` silently truncate `fd00:64::1`; wrap the bracketed form first, strip a `:port` only when the port is all digits *and* the host has no colon, then trim brackets and lowercase. This bug class already existed in three places (steering, router, mux).
  - **Pause semantics** mirror the official strings (`max_pause_duration_s`, `pause_expires_at`, `collectProxyConfigPauseReasons`, `" already paused by higher priority mechanism:"`): time-boxed and auto-expiring, `pausable=false` refuses user pauses, and a non-`user` source (`mdm`, `policy`, `captive-portal`) cannot be overridden. `MuxSet::resolve` **fails the flow with a reason** rather than silently tunnelling.
  - **Flow log** is JSONL with the same field names as the official 55-column SQLite schema (`process_name`, `process_pid`, `dest_fqdn`, `synthetic_ip_address`, `verdict`, `match_rule_type`, `tunnel_type`, `traceparent`, `upload_bytes`, `download_bytes`). Writes go through a bounded channel (`CHANNEL_DEPTH = 4096`); overflow bumps `dropped_entries` and must never block a data-plane task. Process attribution is `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` + `QueryFullProcessImageNameW` on Windows, `/proc/net/tcp{,6}` inode → `/proc/*/fd` on Linux.
  - **Captive portal:** probe `http://www.msftconnecttest.com/connecttest.txt` (and the `ipv6.` twin) expecting `Microsoft Connect Test`. Use `redirect(Policy::none())` so a portal redirect is *visible* instead of followed. While a portal is up, pause every config with source `captive-portal` and re-probe every 30 s so the pause lifts on its own.
- **ConfigSync over HTTP/1.1 mTLS (`src/control/sync.rs`):**
  - Unlike the data plane (which negotiates ALPN `h2`), `ConfigSync` communicates over mTLS using **HTTP/1.1** (`TlsConfig::for_http1`).
  - It sends a `POST` request with the serialized `AcidexPayload` JSON body and headers `x-zta-accept-config-schema-version: 2, 1`, `x-zta-enrollment-id`, `x-request-id`, and `If-None-Match` (when an ETag is cached).

---

## 2. Networking Stack, Fake-IP DNS & OS Split-DNS

- **Strict Isolation of Corporate DNS Queries (`src/net/fakeip.rs`):**
  - When `RouteMatcher::matches_domain` identifies a domain as corporate:
    - `RecordType::A` queries return a synthetic IPv4 from `198.18.0.0/15` (`0xc6120001..=0xc613fffe`) with a short TTL (`5s`).
    - `RecordType::AAAA` queries return a synthetic IPv6 from `fd00:64::/96` whose low 32 bits mirror the IPv4 fake-IP number, so both families draw from one allocation map. This **must** stay in place: answering NODATA only discouraged IPv6, it did not prevent it — an app with a cached AAAA, a browser using DoH, or an IPv6 literal bypassed ZTA entirely, which is a policy hole rather than a performance issue. Use `--no-ipv6` to restore NODATA (it also logs a warning when the policy contains IPv6 CIDRs).
    - **All other query types (`HTTPS` type 65, `TXT`, etc.) must immediately return an empty `NOERROR` (NODATA) response.**
    - **Never** forward corporate domain queries to the upstream public DNS resolver; doing so leaks internal hostnames and causes IPv6 connection timeout delays.
  - **EDNS0 Mirroring:** Always mirror the request's EDNS0 extensions (`set_dnssec_ok(false)`) in DNS responses so `systemd-resolved` does not downgrade or reject packets.
- **Linux & Windows TUN & Split-DNS Routing (`src/commands/run.rs`, `src/net/tun_device.rs`, `src/net/sys_route.rs`):**
  - In full-system mode (Linux kernel TUN or Windows Wintun), the TUN device (`ztna0` by default) must be brought up before binding the TUN-address DNS listener.
  - **Direct UDP Demux & IPv4 Fragment Reassembly (`src/net/tun_device.rs`):** Do **not** enable `netstack-smoltcp`'s built-in UDP socket (`enable_udp(false)`), because `netstack_smoltcp::udp::ReadHalf::poll_next` returns `Poll::Ready(None)` (terminating the UDP stream and breaking `tun_reader` via `BrokenPipe`) whenever it encounters a fragmented IPv4 UDP packet (`payload.len() < udp.len()`). Instead, `tun_device.rs` intercepts `IpProtocol::Udp` packets directly, reassembles fragmented IPv4 UDP packets via `Ipv4UdpReassembler`, and keeps `tun_reader`/`tun_writer` resilient against malformed or oversized packets. On egress, UDP datagrams larger than the MTU are fragmented before writing (IPv4 in-header, IPv6 with a fragment header), and a per-packet TUN write error is logged and skipped — only a vanished device (`BrokenPipe`/`NotFound`/`NotConnected`/`UnexpectedEof`) stops the egress task.
  - Because Windows Wintun assigns the interface IPv4 address asynchronously, binding the DNS listener on `<tun_ip>:53` in `src/commands/run.rs` retries up to 20 times (500 ms intervals) before configuring routes and Split-DNS.
  - **Upstream Resolver: DoH and Cache (`src/net/doh.rs`):**
    - When `global_settings.doh_url` is set, **non-corporate** `A`/`AAAA` names are resolved over RFC 8484 (`POST`, `Content-Type: application/dns-message`) and the result is re-emitted as a normal DNS response with the client's original ID. Corporate names never reach DoH — they are answered locally with fake IPs. Other query types (TXT, MX, HTTPS/65, …) skip DoH and use the plain UDP resolver, which can carry their records.
    - The cache keys on `(lowercased name, qtype)`, honours the answer TTL capped at 300 s, and caches negative answers for 15 s (`DnsCache::ClearExpired` semantics). SERVFAIL/REFUSED are *not* cached; falling back to the plain UDP resolver on a DoH miss is intentional so a DoH outage degrades rather than breaks resolution.
    - A DN attribute value can contain a comma (`O=Cisco Systems, Inc.`). Parse subject DNs with the escaping-aware helpers in `src/crypto/server_policy.rs`, never with `split(',')`.
  - **Server-certificate policy (`src/crypto/server_policy.rs`):** `certMatchPolicy` DN rules and `trusted_cert_pins` (base64 SHA-256 SPKI) are enforced by **wrapping** the rustls `WebPkiServerVerifier`, never replacing it — full chain + hostname validation runs first, so a matching DN or a pin can only reject, never admit. `PolicyVerifier::new(inner, policy)` is installed through `cfg.dangerous().set_certificate_verifier(...)` only when the policy is non-empty.
  - DNS listeners run on `127.0.0.1:53` (used as the target for `resolvectl dns <tun> 127.0.0.1` on Linux to avoid `rp_filter` / `firewalld` drops), on `<tun_ip>:53` (used as the target for Windows NRPT rules since NRPT requires a routable address), and inside the userspace `netstack-smoltcp` UDP/TCP port 53 handlers.
  - **Linux (`SystemRouteManager`):** Routes `198.18.0.0/15` plus all policy CIDR subnets through the TUN device via `ip route`, adds the TUN interface to the `firewalld` `trusted` zone (if active), prunes redundant subdomains before passing `~<domain>` routing domains to `resolvectl domain`, and cleans up routes/interfaces on shutdown (`SIGINT` / `SIGTERM`).
  - **Windows (`SystemRouteManager`):** Routes `198.18.0.0/15` plus policy IPv4 CIDRs via `netsh interface ipv4 add route ... store=active`, and `fd00:64::/96` plus policy IPv6 CIDRs via `netsh interface ipv6 add route` (interface address `fd00:64::1`, assigned by `configure_ipv6` with a delete-then-add so re-running is idempotent), configures NRPT Split-DNS via `Add-DnsClientNrptRule` (tagged with `Comment = "open-cisco-zta"`) with both suffix (`'.domain'`) and exact (`'domain'`) namespaces pointing to `<tun_ip>`, flushes the DNS client cache (`Clear-DnsClientCache`), and removes NRPT rules and routes on startup (stale recovery) and shutdown.

---

## 3. Cross-Platform Support, Privilege Model & Posture Spoofing

- **Linux vs. Windows Conditional Compilation (`Cargo.toml`, `src/net/`, `src/control/system_check.rs`, `src/crypto/mod.rs`):**
  - `tun` (`[target.'cfg(any(target_os = "linux", target_os = "windows"))'.dependencies]`) is shared across Linux and Windows; `libc` and `foreign-types` are Linux-only (`[target.'cfg(target_os = "linux")'.dependencies]`); `schannel` is Windows-only (`[target.'cfg(target_os = "windows")'.dependencies]`, used by `load_windows_root_certs` to populate OpenSSL's trust store from the Windows `ROOT` certificate stores).
  - Code in `src/net/tun_device.rs` and `src/net/sys_route.rs` is gated behind `#[cfg(any(target_os = "linux", target_os = "windows"))]` with OS-specific branches (`#[cfg(target_os = "linux")]` for `ip`/`resolvectl`/`firewall-cmd`, `#[cfg(target_os = "windows")]` for `netsh`/PowerShell NRPT) and non-Linux/Windows fallbacks (`#[cfg(not(any(target_os = "linux", target_os = "windows")))]`).
  - Linux-specific privilege/system checks (`libc::geteuid()`, `/proc`, TPM2 PKCS#11) must remain gated behind `#[cfg(target_os = "linux")]`, while Windows TUN privilege checks verify elevated Administrator (`S-1-16-12288`) or SYSTEM (`S-1-16-16384`) mandatory level SIDs via `whoami /groups`.
  - **Windows-only CNG/TPM/Duo code must be conditionally compiled:** modules such as `crypto::{cng_sign,tpm_sign,rustls_cng,schannel_identity}`, the Duo/TPM paths in `control/enroll.rs`, and the native posture signing in `dataplane/posture_report.rs` are behind `#[cfg(target_os = "windows")]`. Cross-platform callers need a `#[cfg(not(target_os = "windows"))]` stub returning an actionable error, not an unconditional import. `.github/workflows/test.yml` runs all targets on Windows and Ubuntu; `.github/workflows/macos.yml` does the same on a pinned Intel macOS runner (`macos-15-intel`, because the arm64 pool cancels jobs). An ungated reference breaks CI.
- **Privilege Separation & Configuration Path Resolution (`src/config/mod.rs`, `src/control/system_check.rs`):**
  - **`enroll` runs unprivileged:** `check_enroll_privileges` blocks running `enroll` under `root`/`sudo` (unless `--allow-root` is passed) because desktop browsers fail to launch or capture SSO cookies under root, and config files would become root-owned.
  - **`run` under `sudo` resolves the real user's config:** When `sudo open-cisco-zta run` is executed on Linux, `ConfigManager::default_dir()` inspects `SUDO_USER` so that `/home/<SUDO_USER>/.config/open-cisco-zta` is used instead of `/root/.config/open-cisco-zta`. Preserve this behavior when modifying path resolution.
- **End-to-End OS Posture Spoofing (`src/plugins/acidex.rs`):**
  - `OsProfile` (`auto`, `linux`, `windows`) controls the `AcidexPayload` metadata.
  - Whenever posture fields or profiles are updated, ensure consistency across all three stages where posture is sent:
    1. Enrollment (`register_dha` in `src/control/enroll.rs`)
    2. Policy synchronization (`ConfigSync::sync_once` in `src/control/sync.rs`)
    3. Data plane stream establishment (`DefaultAcidexProvider` in `src/dataplane/mux.rs`)

---

## 4. Documentation Maintenance (`README.md` & `docs/`)

- **Primary Project Documentation (`docs/`):** Detailed architectural breakdowns, technical principles, exhaustive CLI flags/options references, configuration schemas, and protocol lifecycles are maintained inside the `docs/` directory. Whenever you implement changes, additions, or modifications, you **must evaluate and update the relevant primary documentation in `docs/`** (`docs/architecture.md`, `docs/cli-reference.md`, `docs/configuration.md`, `docs/features.md`, `docs/enrollment.md`) to keep it accurate and in sync with the codebase.
- **Selective `README.md` Updates:** `README.md` is intentionally lean and focused on quick onboarding and high-level project boundaries. **Only update `README.md` if your changes directly affect the core, high-level aspects already presented in `README.md`** (such as the high-level subcommands summary table, Quick Start commands, prerequisites/build tools, or the Non-Goals table). Detailed options/flags, configuration schemas, and deep architectural mechanisms belong exclusively in `docs/` and must not bloat `README.md`.
