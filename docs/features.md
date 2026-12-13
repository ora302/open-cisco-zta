# Key Features & Capabilities

This document provides an exhaustive breakdown of the features and capabilities supported by **open-cisco-zta**.

---

## 🚀 Overview of Capabilities

### 1. Cross-Platform Userspace Data Plane

`open-cisco-zta` provides two distinct modes for data plane ingress:

#### Linux & Windows Full-System Mode (Virtual TUN Interface)
- **Virtual TUN Interface:** Allocates a virtual network interface (`ztna0`, configurable via `--tun-name`) with IP `100.64.0.1/32` (configurable via `--tun-ip`).
- **Userspace TCP/IP Stack (`netstack-smoltcp`):** Processes incoming raw IP packets entirely in userspace without requiring custom kernel modules, eBPF programs, or kernel drivers.
- **Transparent Routing:** All corporate applications (curl, browsers, SSH, database GUIs, Docker containers, Kubernetes tooling) route through the tunnel automatically without application-specific proxy configurations.
- **Graceful Lifecycle:** Automatically restores all kernel routes, DNS configurations, and interface states on termination (`SIGINT`, `SIGTERM`).
- **Windows specifics:** Uses the Wintun driver (`wintun.dll` must sit next to the executable) and requires an elevated shell. Routes are added with `netsh`, and Split-DNS is implemented with NRPT rules (`Add-DnsClientNrptRule`, tagged with comment `open-cisco-zta`) pointing at the TUN IP; the rules are removed on shutdown.

#### Windows, Linux & macOS Unprivileged Mode (Local SOCKS5h Proxy)
- **Zero-Privilege Execution:** Runs entirely under regular user permissions without requiring root, `sudo`, or Windows Administrator elevation (`--proxy-only`).
- **macOS Support:** `--proxy-only` is the only supported mode on macOS; `run` falls back to it automatically when TUN mode is unavailable.
- **Local Proxy Endpoint:** Starts a high-performance SOCKS5h proxy server on `127.0.0.1:1080` (configurable via `--socks-addr`).
- **Remote DNS Resolution:** Supports standard SOCKS5h (RFC 1928), delegating domain resolution to the internal Fake-IP engine.
- **Wide Client Support:** Easily consumed by web browsers (Firefox, Chrome, Edge), developer tools (`git`, `curl`), SSH clients (`ProxyCommand nc -X 5`), and system-wide proxifiers (Proxifier, Tun2Socks).

#### Windows Packaging Helpers (`packaging/windows/`)
- **Per-user install:** `install.ps1` / `uninstall.ps1` copy `open-cisco-zta.exe` (plus `wintun.dll` if present next to it) into `%LOCALAPPDATA%\Programs\open-cisco-zta` and add or remove that directory in the user `PATH`; no Administrator rights needed.
- **Background run:** `ocz-start` / `ocz-stop` (`.ps1`, and double-clickable `.cmd` wrappers) start `open-cisco-zta run` hidden in the background (log: `%LOCALAPPDATA%\open-cisco-zta\run.log`) and stop it again, removing any leftover `ztna0` routes and `open-cisco-zta` NRPT rules. Both request elevation via UAC.

---

### 2. High-Performance HTTP/2 Multiplexing & RFC 9298 MASQUE

Unlike legacy VPNs that create separate point-to-point tunnels, Cisco Secure Access ZTNA tunnels application flows through cloud-native HTTP/2 proxies:

- **mTLS Connection Pooling:** Maintains a multiplexed connection pool to the assigned Cisco cloud proxy (`proxy-<org_id>.zpc.sse.cisco.com:443`).
- **TCP Stream Tunneling:** Tunnels TCP flows using standard HTTP/2 `CONNECT` streams.
- **UDP Datagram Tunneling (MASQUE):** Tunnels UDP flows (e.g., Kerberos KDC on port 88, internal NTP/SNMP) using Extended `CONNECT` (`CONNECT-UDP`) per RFC 8441 and RFC 9298 MASQUE, packaging datagrams in RFC 9297 `DATAGRAM` capsules.
- **Active Connection & Per-Stream Keepalive:** Runs a background 30-second HTTP/2 `PING` keepalive task for the outer connection and sends 0-byte HTTP/2 `DATA` frames every 28 seconds on idle `H2TunnelStream`s so Cisco ZPC Envoy proxies reset their per-stream `stream_idle_timeout` even when OS TCP keep-alives are terminated locally by the TUN netstack.
- **Degraded ZTA Connector Resilience & Automatic Stream Failover:** Automatically retries `CONNECT` / `CONNECT-UDP` up to 3 times on connection resets, stalled `CONNECT` streams (`2.5s` fast stream timeout), or transient upstream gateway errors (`502 Bad Gateway`, `503 Service Unavailable`, `504 Gateway Timeout`). For client-first TCP protocols (such as TLS ClientHello, HTTP requests, or database pre-login), buffers the initial client handshake payload (`<= 16 KiB`) and transparently replays it onto a fresh HTTP/2 stream if a degraded on-premises ZTA Connector blackholes the initial stream or closes it with 0 response bytes.
- **Optimized Window Sizes:** Configured with elevated initial stream and connection windows (`1 MiB` stream / `4 MiB` connection) and instantaneous capacity release (`flow_control().release_capacity()`) on frame consumption to eliminate flow stalls on high-throughput transfers.
- **Flow Posture Injection:** Enforces Cisco cloud security requirements by injecting `x-acidex-*` posture headers into each established stream.

---

### 3. End-to-End OS Posture Spoofing (`--os-profile`)

Enterprise posture rules often restrict access to specific operating systems (for example, requiring an approved corporate Linux build or Windows 11 installation). `open-cisco-zta` provides built-in OS posture spoofing:

- **Supported Profiles:**
  - `auto`: Uses the native host OS information.
  - `linux`: Emulates an authorized Ubuntu 22.04 LTS x86_64 workstation with modern kernel metadata.
  - `windows`: Emulates an enterprise Windows 11 Enterprise installation (`10.0.22631`).
  - `macos`: Reports the native macOS identity, version, model and hardware serial.
- **Server-side OS verdict:** A tenant's DHA service can reject a profile with `400 unsupported OS`; changing posture fields does not alter that verdict. On platforms without a TPM, `enroll` completes the staged Duo step with a persisted software P-256 key (`duo_computer_key.pem`).
- **Protocol Consistency:** Posture attributes are consistently applied across all stages:
  1. **Device Enrollment:** Hardware and OS identity exchanged during DHA registration (`register_dha`).
  2. **ConfigSync:** Attached to mTLS policy synchronization requests.
  3. **Data Plane:** Formatted into `x-acidex-*` headers on every HTTP/2 tunnel stream.
- **CLI Flags:** Controlled via `--os-profile <profile>` (with alias `--spoof-os <profile>`).

---

### 4. Embedded Fake-IP DNS Engine (`198.18.0.0/15`)

Traditional DNS queries for internal enterprise domains often fail or leak when sent to public DNS servers. The embedded Fake-IP DNS engine resolves this cleanly:

- **Synthetic IPv4 Space:** Allocates addresses dynamically from the benchmarking subnet `198.18.0.0/15` (`198.18.0.1` – `198.19.255.254`).
- **Instant Response Time:** Responds to corporate `A` record queries locally within milliseconds, avoiding cloud DNS roundtrip delays.
- **Synthetic IPv6 Space:** Corporate `AAAA` queries are answered from `fd00:64::/96`, whose low 32 bits mirror the IPv4 fake-IP number. Without this, an application with a cached `AAAA`, a browser resolving over DoH, or an IPv6 literal reached the resource **outside** the tunnel — a policy hole, not just a slow path. `--no-ipv6` restores NODATA where a real IPv6 stack cannot be provided.
- **Strict DNS Isolation & Privacy:**
  - Queries matching corporate domains (`RouteMatcher`) are resolved internally.
  - Queries for other record types (`HTTPS` Type 65, `TXT`, etc.) on corporate domains immediately receive an empty `NOERROR` (NODATA) response. This eliminates latency caused by timeout fallbacks and prevents corporate hostname leakage.
  - Non-corporate domains are forwarded to the upstream resolver (`1.1.1.1:53` by default).
- **EDNS0 Mirroring:** Request EDNS0 extensions are preserved in responses (`set_dnssec_ok(false)`) to ensure full compatibility with modern resolvers like `systemd-resolved`.

---

### 5. Automated System Route & Split-DNS Management (Linux & Windows)

> On macOS this subsystem is a no-op: the client runs in `--proxy-only` mode, so no kernel routes or Split-DNS rules are modified.

- **System Routing:** Automatically binds routes for `198.18.0.0/15`, `fd00:64::/96` and all policy-defined IPv4/IPv6 corporate CIDRs through the TUN interface (`ip route` / `ip -6 route` on Linux, `netsh interface ipv4|ipv6 add route` on Windows).
- **Linux `systemd-resolved` Split-DNS:**
  - Registers the TUN interface with `systemd-resolved` via `resolvectl dns`.
  - Configures routing domains (`~<domain>`) so only relevant internal corporate queries are dispatched to the client's internal DNS resolver.
  - Automatically deduplicates and prunes redundant subdomains to keep routing tables clean.
- **Linux Firewall Integration:** Detects active `firewalld` daemons and automatically enrolls the TUN interface in the `trusted` zone.
- **Windows NRPT Split-DNS:**
  - Configures Windows Name Resolution Policy Table (NRPT) rules via `Add-DnsClientNrptRule` (tagged with comment `open-cisco-zta`) for both suffix (`'.domain'`) and exact (`'domain'`) namespaces pointing to the TUN IP, and flushes the Windows DNS cache (`Clear-DnsClientCache`).
  - Automatically cleans up NRPT rules and routes on shutdown (and removes any leftover rules on startup).

---

### 6. Dynamic Policy Synchronization (`ConfigSync`)

- **Cloud Policy Updates:** Regularly fetches authorized corporate CIDR subnets, wildcard FQDN routing rules, and proxy servers from `/.well-known/zta-config/cisco/v2`.
- **HTTP/1.1 mTLS Transport:** Connects using mutual TLS authentication with HTTP/1.1.
- **Bandwidth Efficiency:** Employs HTTP ETag headers (`If-None-Match`), processing rule updates only when changes have occurred (`304 Not Modified`).
- **On-Demand Sync:** Users can manually trigger a policy sync at any time via the `sync` subcommand.

---

### 7. Standalone Enrollment & Custom ACME Certificate Lifecycle

- **Browser SSO Integration:** Launches the desktop browser (Edge, Chrome, Brave) to complete corporate SSO and MFA.
- **Automated DevTools Cookie Capture:** Captures the authenticated `elb-sso-jwt` cookie via Chrome DevTools Protocol over WebSockets, with graceful fallback to manual token entry if browser automation is unavailable.
- **Umbrella Device Registration:** Registers the endpoint with Cisco Umbrella APIs using RFC 9449 DPoP proofs.
- **DHA Posture Registration:** Performs hardware posture exchange with Cisco DHA endpoints.
- **Custom ACME v2 Issuance:** Interacts with Cisco's custom ACME CA (`prod.acme.sse.cisco.com`), answering `ztna-jwt` challenges and ordering certificates using `ZtnaUriList` identifiers to obtain an official intermediate CA-signed client certificate.

---

### 8. Built-in Safety & Conflict Checks

- **Sudo Enrollment Guard:** Disallows accidentally running `open-cisco-zta enroll` under `sudo` to protect against browser session permission corruption and root-owned config directories (`--allow-root` override available for headless environments).
- **TUN Privilege Verification:** Ensures proper privileges are present before attempting virtual TUN creation (root / `CAP_NET_ADMIN` on Linux, or elevated Administrator / SYSTEM mandatory level SID `S-1-16-12288` / `S-1-16-16384` on Windows), suggesting `sudo` / elevated PowerShell or `--proxy-only`.
- **Cisco Agent Conflict Detection:** Checks if official Cisco Secure Client daemons (`csc_zta_agent`, `acsockd`, `vpnagentd`) are actively running and warns the user to avoid network conflicts (`-f` / `--force` override available).

---

### 9. Multi-Headend Steering & Pause Control

- **Per-config headends:** Each `proxy_configs` entry is mapped to the `proxy_servers` endpoint it names; a flow goes to the most specific matching rule (exact FQDN > longer wildcard > CIDR prefix length, plus the config's `priority`). Every headend keeps its own HTTP/2 pool, posture cookie and `407` realm.
- **Official pause semantics:** `pause` / `unpause` / `pause-status` operate per `proxy_config`. Pauses are time-boxed and expire on their own, `pausable = false` refuses user pauses, and a pause from a higher-priority source (`mdm`, `policy`, `captive-portal`) cannot be overridden. State persists in `pause_state.json`.
- **Captive-portal handling:** The client probes the Windows `connecttest.txt` endpoints; while a portal is active, ZTNA interception is suspended (source `captive-portal`) so the login page loads, and lifts automatically once the probe answers correctly.
- **Re-enrollment:** `reenroll` clears local identity material and re-runs enrollment, never touching the Windows certificate-store identity.

### 10. Observability: Flow Log, Block Alerts, Diagnostics

- **Flow log (`flows.jsonl`):** One JSON object per flow with `verdict`, `dest_fqdn`/`dest_ip`, `synthetic_ip_address`, `match_rule_type`, `process_name`/`process_pid`, byte counts, `duration_ms` and a `traceparent`, written through a bounded channel so a slow disk never stalls the data plane.
- **Block alerts:** A proxy `403` carries `alert_category` / `alert_code` / messages; these are parsed (plain or base64 JSON), de-duplicated and listed by `status`.
- **Counters:** `status` reports flow counters and dropped flow-log entries.
- **`diag-export`:** Bundles all of the above plus a policy summary and log tails into one JSON file for support tickets — with no keys, tokens or cookies.

### 11. DoH Resolution and Server-Certificate Policy

- **DoH for public names (`net/doh.rs`):** With `global_settings.doh_url` set, non-corporate `A`/`AAAA` names resolve over RFC 8484 (`POST application/dns-message`) behind a TTL-aware cache (300 s cap, 15 s negative) and fall back to the plain UDP resolver on a miss; other record types use the UDP resolver directly. Corporate names never leave the device either way.
- **`certMatchPolicy` and pinning:** DN rules and base64 SHA-256 SPKI pins wrap the WebPKI verifier rather than replacing it, so they can only reject. This is what stops a valid certificate for a *different* Cisco tenant from being accepted when DNS or the network is redirected.
- **Posture freshness:** `status` reports whether posture self-reporting is stale (two consecutive failures), whether the last error is user-actionable (only HTTP 403/409/410/422 are), and the bounded retry back-off.

### 12. Non-Blocking Update Notifications

- Automatically checks GitHub Releases for new updates in the background.
- Employs a 24-hour disk cache (`.update_cache.json`) to prevent repeated lookups.
- Inspects GitHub redirect endpoints to bypass API rate limits.
- Never blocks or delays execution of CLI commands.
- Can be disabled at any time with `ZTA_NO_UPDATE_CHECK=1` or `CI=1`.

### 13. Remote TPM Identity Reuse (`cert_source = "remote"`)

- **What it is:** the client presents a certificate whose private key stays in another host's TPM/CNG store. TLS `CertificateVerify` signatures are delegated over SSH; the local side verifies every signature against the leaf public key before rustls accepts it.
- **Why:** some tenants issue ZTNA certificates only to Windows devices, and a standalone macOS client is rejected at both `dhaEnrollInit` (`400 unsupported OS`) and ACME (`rejectedIdentifier`). Exporting the key is impossible (`NTE_BAD_KEY_STATE`), so remote signing is the only client-side reuse path.
- **Scope:** requires explicit administrator approval to use one device identity from a second host. The key never leaves the TPM; nothing is forged. Data plane, ConfigSync and 407 exchange share one signing channel.
- **Posture:** owned by the key's host; the remote client skips local posture reports to avoid contradicting the device record. Full setup and failure modes: [macos-remote-identity.md](macos-remote-identity.md).
