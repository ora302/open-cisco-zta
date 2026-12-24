# System Architecture & Technical Principles

This document provides a comprehensive deep-dive into the internal architecture, component design, and protocol invariants of **open-cisco-zta**.

---

## 🏛️ High-Level System Overview

`open-cisco-zta` is structured into six modular subsystems:

1. **Control Plane (`src/control/`)**: Handles authentication, browser SSO cookie interception, device and DHA posture registration, dynamic policy synchronization, and safety pre-flight validations.
2. **Cryptographic Subsystem (`src/crypto/`)**: Implements RFC 9449 DPoP JWT proofs, RFC 8555 custom ACME v2 certificate issuance, and OpenSSL mTLS engine.
3. **Networking & DNS Engine (`src/net/`)**: Manages the virtual TUN interface (Linux kernel TUN / Windows Wintun), userspace TCP/IP stack (`netstack-smoltcp`), synthetic Fake-IP pool (`198.18.0.0/15`), micro-DNS server, and OS Split-DNS integration (`systemd-resolved` on Linux, NRPT on Windows).
4. **Data Plane & Multiplexing (`src/dataplane/`)**: Establishes mTLS HTTP/2 transport to Cisco cloud proxies, multiplexing application TCP connections (`CONNECT`) and UDP datagrams (`CONNECT-UDP` MASQUE), as well as serving a local SOCKS5h proxy.
5. **Posture & Plugin System (`src/plugins/`)**: Synthesizes and injects device posture (`AcidexPayload`), allowing OS profile spoofing across all stages.
6. **Configuration & State Management (`src/config/`)**: Manages cross-platform persistent storage, real-user resolution under `sudo`, and serialized state schemas.

```mermaid
flowchart TD
    subgraph UserSpace["Client Operating System (Linux / Windows)"]
        Apps["Applications (Browser, SSH, Curl, Git, DB Tools)"]
        
        subgraph Ingress["Traffic Ingress"]
            SOCKS["SOCKS5h Proxy Server (:1080)"]
            TUN["Virtual TUN Interface (ztna0 - Linux TUN / Windows Wintun + netstack-smoltcp)"]
            DNS["Embedded Fake-IP DNS Engine (:53 / :1053)"]
        end

        subgraph Core["open-cisco-zta Core Engine"]
            Router["RouteMatcher (CIDR & FQDN Wildcards)"]
            FakePool["Fake-IP Pool (198.18.0.0/15)"]
            Mux["Http2MuxTransport (Connection Pool & Keepalive)"]
            Posture["Acidex Posture Engine (OS Profile Spoofing)"]
        end

        subgraph Control["Management & Control Plane"]
            Enroll["Enrollment Service (Bootstrap, DevReg, DHA)"]
            Browser["Browser SSO Capture (DevTools Protocol)"]
            ACME["Custom ACME v2 Client (ZtnaUriList & ztna-jwt)"]
            Sync["ConfigSync Daemon (HTTP/1.1 mTLS & ETag)"]
            SysCheck["Pre-Flight & Safety Checks"]
        end
    end

    subgraph CiscoCloud["Cisco Secure Access Cloud Infrastructure"]
        Umbrella["Cisco Umbrella API (enroll.ztna.sse.cisco.com)"]
        CiscoACME["Cisco ACME CA (prod.acme.sse.cisco.com)"]
        Proxy["ZTNA Cloud Proxy (proxy-org.zpc.sse.cisco.com:443)"]
    end

    Apps -->|TCP or UDP| TUN
    Apps -->|SOCKS5h| SOCKS
    Apps -->|DNS Query| DNS

    DNS -->|Corporate Domain to Fake-IP| FakePool
    DNS -.->|Public Domain| UpstreamDNS["Upstream Public DNS (1.1.1.1)"]

    TUN --> Router
    SOCKS --> Router
    Router -->|Corporate Flow| Mux

    Enroll -->|RFC 9449 DPoP| Umbrella
    Browser -->|Extract elb-sso-jwt| Enroll
    Enroll --> ACME
    ACME -->|mTLS Cert Issuance| CiscoACME
    Sync -->|mTLS HTTP/1.1 Sync| Proxy

    Mux -->|mTLS HTTP/2 CONNECT and MASQUE UDP| Proxy
```

---

## 1. Control Plane (`src/control/`)

The control plane orchestrates authentication, posture reporting, certificate acquisition, and policy synchronization.

### 1.1 Enrollment Lifecycle (`enroll.rs`)

Enrollment initializes trust between the endpoint and the Cisco Secure Access tenant:

1. **Bootstrap Initialization (`bootstrap`):**
   - Connects to `https://enroll.ztna.sse.cisco.com/enrollInit`.
   - Sends a JSON payload specifying `choice_id: "cisco-secure-access/default"`.
   - Generates an ephemeral RFC 9449 DPoP key pair (EC P-256) and attaches a DPoP proof signed over the POST request.
   - Receives the SSO start URL (`sso-begin-url`), completion URL (`sso-end-url`), and DHA base URL.

2. **SSO Token Extraction (`parse_sso_jwt`):**
   - Captures the `elb-sso-jwt` cookie either automatically via DevTools Protocol or via manual user entry.
   - Decodes the JWT claims (such as `sub`, `user_id`, `origin_id`, `duo_device_id`, and `identifiers` map containing URN identities).

3. **Device Registration (`register_device`):**
   - Posts to the Cisco Umbrella device registration URL (`dev_reg_url`).
   - Generates a composite authorization header: `Authorization: DPOP <sso_jwt>, Bearer <sso_jwt>`.
   - Generates an RFC 9449 DPoP proof with ES256 that embeds both `ath` (SHA-256 hash of `sso_jwt`) and `body_hash` (SHA-256 hash of request body).
   - Obtains the Device Registration JWT (`dr_jwt`) and persistent `ztna_device_id`.

4. **DHA Posture Registration (`register_dha`):**
   - Posts to the DHA registration endpoint (`dha_reg_url`).
   - Sends the client posture (`AcidexDetail`) and ephemeral public key (`dha_enroll_pubkey`).
   - Attaches a composite header: `Authorization: DPOP <sso_jwt>, DPOP <dr_jwt>`.
   - Crafts a dual-proof DPoP header containing `elb_ath` (SHA-256 of `sso_jwt`), `dr_ath` (SHA-256 of `dr_jwt`), and `body_hash`.
   - Expects a completed enrollment token containing the authoritative ACME identity URIs. An explicit `dha-enroll-init-jwt` response stops the flow before certificate issuance.

5. **ACME Certificate Issuance:**
   - Issues a local P-256 key and generates a CSR containing the SAN URI attributes.
   - Completes the ACME challenge against Cisco's CA to retrieve the signed mTLS client certificate.

### 1.2 Automated Browser SSO Capture (`browser.rs`)

To eliminate copy-pasting cookies during enrollment:
- Discovers installed Chromium-based browsers across platforms:
  - **Windows:** Microsoft Edge, Google Chrome, Brave Browser from standard `ProgramFiles`, `ProgramFiles(x86)`, and `LOCALAPPDATA` paths.
  - **Linux:** Google Chrome, Chromium, Brave, Microsoft Edge via `PATH` and desktop launcher lookups.
- Spawns the browser with an isolated temporary user data directory (`--user-data-dir`) and a remote debugging port (`--remote-debugging-port=0`).
- Connects via WebSocket to the Chrome DevTools Protocol (CDP).
- Subscribes to `Network.responseReceived` and `Network.requestWillBeSent` events.
- Intercepts the `elb-sso-jwt` cookie as soon as the SSO identity provider redirects to `sso-end-url`.
- Automatically terminates the temporary browser instance once the token is acquired.

### 1.3 Dynamic Policy Synchronization (`sync.rs`)

The `ConfigSync` service keeps corporate routing rules up-to-date:
- Unlike the HTTP/2 data plane, `ConfigSync` communicates over **HTTP/1.1 mTLS** (`TlsConfig::for_http1`).
- Endpoint: `https://proxy-<org_id>.zpc.sse.cisco.com/.well-known/zta-config/cisco/v2`.
- Mandatory headers:
  - `x-zta-accept-config-schema-version: 2, 1`
  - `x-zta-enrollment-id: <ztna_device_id>`
  - `x-request-id: <UUIDv4>`
  - `If-None-Match: "<ETag>"` (when cached)
- Request Body: Serialized `AcidexPayload` JSON containing hardware and OS posture.
- Response handling:
  - `304 Not Modified`: Cached policy is still fresh; no parsing needed.
  - `200 OK`: Parses new `ZtnaConfigWrapper`, caches the new configuration and ETag to disk (`ztna_config.json`), atomically swaps rules inside the shared `RouteMatcher` (`update_from_resource_configs`), reapplies kernel CIDR routes and Split-DNS domains in full-system mode, and adjusts the periodic sync interval if `Sync-Interval-Minute` changed.

### 1.4 System Checks & Pre-Flight Validations (`system_check.rs`)

- **Root Enrollment Prevention (`check_enroll_privileges`):** Prevents running `enroll` as root/sudo on Linux to avoid launching GUI browsers in root context or saving config files with root ownership. Can be explicitly bypassed with `--allow-root`.
- **TUN Privilege Check (`check_run_privileges`):** Validates that full TUN mode runs with root/sudo or `CAP_NET_ADMIN` on Linux, or from an elevated shell on Windows, offering helpful instructions to run `sudo open-cisco-zta run` or switch to unprivileged `--proxy-only`. On macOS the check is a no-op because only proxy mode is available.
- **Cisco Daemon Conflict Discovery (`check_conflicting_cisco_agents`):** Inspects the process table for active official Cisco Secure Client daemons (`csc_zta_agent`, `acsockd`, `vpnagentd`) to avoid interface and port collisions. Can be bypassed with `-f` / `--force`.

### 1.5 Non-Blocking Update Checker (`update_check.rs`)

- Asynchronously inspects the latest release on GitHub in the background without introducing latency to CLI startup.
- Uses GitHub redirect inspection (`/releases/latest`) to bypass strict GitHub API rate limits.
- Persists release status in a 24-hour cache file (`.update_cache.json`).
- Compares SemVer versions and prints an unobtrusive notification banner to `stderr` upon process completion.
- Can be suppressed via `ZTA_NO_UPDATE_CHECK=1` or `CI=1`.

---

## 2. Cryptographic Subsystem (`src/crypto/`)

### 2.1 RFC 9449 DPoP Implementation (`dpop.rs`)

Cisco Secure Access enforces strict RFC 9449 Demonstrating Proof-of-Possession at the Application Layer with non-standard extensions:
- **Key Algorithm:** ECDSA using curve P-256 and SHA-256 (`ES256`).
- **Header Type:** `typ: "dpop+jwt"` with the embedded public JWK in `jwk`.
- **URI Sanitization:** The `htu` (HTTP URI) claim must have all query strings and fragment identifiers stripped per RFC 9449.
- **Custom Access Token Hashes:**
  - Standard DPoP uses `ath: base64url(sha256(token))`.
  - Cisco Device Registration requires both `ath` and `body_hash: base64url(sha256(body))`.
  - Cisco DHA Registration requires `elb_ath: base64url(sha256(sso_jwt))`, `dr_ath: base64url(sha256(dr_jwt))`, and `body_hash`.

### 2.2 Custom ACME v2 Protocol Client (`acme.rs`)

Cisco uses an RFC 8555 ACME server with proprietary zero-trust extensions:
- **Order Identifier (`ZtnaUriList`):**
  - Identifier type: `"ZtnaUriList"`.
  - Value: Deterministically sorted (`BTreeMap`) SAN URI mapping (`urn:cisco:sse:orgid:...`, `urn:cisco:sse:userid:...`, `urn:cisco:sse:ztna:deviceid:...`) serialized to JSON and encoded as Base64URL without padding.
- **Custom Challenge (`ztna-jwt`):**
  - Authorizations provide challenges with `type == "ztna-jwt"`.
  - Responded with an empty JSON object `{}`.
  - Must include `Authorization: DPoP <dha_enroll_done_jwt>` and `Dpop: <proof>` headers.
- **CSR Structure:**
  - Common Name: `urn:cisco:sse:ztna:deviceid:<device_id>`.
  - Subject Alternative Names: Every entry from `san_map` encoded as X.509 `SanType::URI`.
- **Mandatory Transport Headers:**
  - Every ACME request must carry `x-request-id: <UUIDv4>` and `x-zta-enrollment-id: <device_id>`.

### 2.3 OpenSSL mTLS Connector (`mod.rs`)

- Manages TLS connector creation using `tokio-openssl`.
- Negotiates ALPN based on caller requirements:
  - Data Plane: ALPN `h2`.
  - ConfigSync: ALPN `http/1.1`.
- On Windows (where statically linked `vendored-openssl` has no default trust store), loads trusted root certificates from the Windows system certificate stores (`ROOT` for `CurrentUser` and `LocalMachine` via `schannel`).
- Automatically loads client certificate chains and P-256 private keys from the configuration directory.
- Inspects client certificates to verify expiration dates, issuer CAs, and Subject Alternative Names (`SAN URIs`).
- **Server-certificate policy (`server_policy.rs`).** `ServerCertPolicy::from_ztna_config` is the single extractor for `certMatchPolicy` DN rules and `trusted_cert_pins` (base64 SHA-256 SPKI). The checks are additive to normal PKI validation on every data-plane and ConfigSync backend: rustls wraps the `WebPkiServerVerifier` with `PolicyVerifier` (CNG and remote-sign paths), and the OpenSSL/PEM connector installs the same leaf check via `set_verify_callback`, which runs only when OpenSSL's own chain + hostname verification already returned `preverify_ok`. A matching DN or pin can therefore only reject, never admit. The policy snapshot is taken when a mux transport is built (data-plane startup) or when `sync_once` starts (ConfigSync); a config push that changes the policy is picked up by the next ConfigSync run and takes full effect on the data plane after a mux rebuild/process restart. Subject DNs are parsed with escaping-aware helpers — `O=Cisco Systems, Inc.` contains a comma and must not be split on it.

### 2.4 Remote mTLS Identity (`remote_sign.rs`)

When the private key cannot leave another host (Windows TPM/CNG, `cert_source = "remote"`), rustls still terminates TLS locally but delegates `CertificateVerify` to that host:

- The client holds only the public chain (`client_cert.pem`); `SigningKey::sign` sends the transcript message over a framed `ssh` child to `signer-serve.ps1`, which returns a 64-byte P1363 P-256 signature.
- Every returned signature is verified locally against the leaf public key and converted to DER before rustls sees it. A dead pipe or a mismatched key makes the handshake fail instead of producing an invalid proof.
- The same channel backs the data plane (`h2`), ConfigSync (`http/1.1`) and the 407 token exchange. `run` initializes it once so all three share one ssh child.
- Posture is *not* reported locally in this mode: the device record belongs to the key's host, which keeps it fresh. See [macos-remote-identity.md](macos-remote-identity.md).

---

## 3. Networking Subsystem (`src/net/`)

### 3.1 Embedded Fake-IP DNS Engine (`fakeip.rs`)

The Fake-IP engine allows transparent interception of corporate domain traffic without waiting for remote cloud DNS resolution:
- **Address Space:** `198.18.0.0/15` for IPv4 (benchmarking network reserved by RFC 2544 / RFC 5735, range `0xc6120001` through `0xc613fffe`) and `fd00:64::/96` for IPv6. The IPv6 synthetic address embeds the IPv4 fake-IP number in its low 32 bits (`198.18.0.1` ↔ `fd00:64::c612:1`), so one allocation map serves both families and the TUN only needs a single `/96` route.
- **Domain Matching:** Evaluates queries using `RouteMatcher`.
- **Resolution Strategy:**
  - **Corporate `A` record queries:** Instantly assigned a synthetic IPv4 from the Fake-IP pool with a short TTL (`5s`).
  - **Corporate `AAAA` record queries:** A synthetic IPv6 inside `fd00:64::/96`, mirroring the IPv4 allocation. Answering NODATA here was only a mitigation: an application with a cached AAAA, a browser resolving over DoH, or an IPv6 literal would reach the resource **outside** the tunnel, which is a policy hole rather than a performance question. `--no-ipv6` restores the old NODATA behaviour.
  - **Corporate Non-A/AAAA queries (`HTTPS` Type 65, `TXT`, `MX`):** Returned immediately with an empty `NOERROR` (NODATA) response. This is critical: forwarding corporate queries upstream causes timeouts and leaks corporate hostnames, while returning `NXDOMAIN` can break applications attempting subsequent `A` queries.
  - **Public domains:** Recursively forwarded to the upstream resolver. When `global_settings.doh_url` is set, non-corporate `A`/`AAAA` resolution goes over RFC 8484 DoH (`POST application/dns-message`) with a TTL-aware cache (300 s cap, 15 s negative cache) first, falling back to the plain UDP resolver on a miss — so DoH keeps split-horizon answers consistent on networks that hijack port 53, without making resolution depend on it. Other record types (TXT, MX, HTTPS/65, …) skip DoH and use the UDP resolver, which can carry those records.
- **Block alerts:** A `403` from the proxy carries a structured alert (`alert_category`, `alert_code`, `short_message`, ...). These are parsed from the response headers (plain or base64 JSON), de-duplicated by `(category, code)`, and surfaced by `status`; a bare `403` with no parseable alert degrades to the status code alone.
- **EDNS0 Mirroring:** Request EDNS0 extensions are mirrored in DNS responses (`set_dnssec_ok(false)`) to ensure strict compatibility with `systemd-resolved`.
- **Dual Transport:** Embedded DNS listens simultaneously on UDP and TCP.

### 3.2 Virtual TUN & Userspace Network Stack (`tun_device.rs`)

When running with full system privileges on Linux (root / `CAP_NET_ADMIN`) or Windows (Administrator / SYSTEM with `wintun.dll` next to the executable):
- Creates a virtual TUN device (`ztna0`, IP `100.64.0.1/255.255.255.0`, MTU 1400), backed by the kernel TUN driver on Linux or Wintun on Windows.
- Backed by `netstack-smoltcp` for TCP and ICMP (`enable_tcp(true)`, `enable_icmp(true)`, `enable_udp(false)`), paired with a dedicated UDP ingress/egress pipeline and bounded IPv4 fragment reassembler (`Ipv4UdpReassembler`, 64 entries max, 5s expiration) so fragmented UDP packets exceeding the TUN MTU neither get dropped nor terminate the UDP stream (`netstack-smoltcp`'s built-in `udp::ReadHalf` returns `Poll::Ready(None)` on any fragmented IPv4 UDP packet).
- Binds embedded Fake-IP DNS listeners on `127.0.0.1:53`, `<tun_ip>:53` (retrying up to 20 times at 500 ms intervals to accommodate asynchronous IP assignment by Windows Wintun), and `127.0.0.1:1053`.
- Incoming packets on `ztna0` are processed in userspace:
  - DNS packets on port 53 are handled directly by the internal DNS engine.
  - TCP SYN packets establish userspace TCP streams. If the destination IP is in the Fake-IP pool, the original corporate FQDN is looked up and dialed over the HTTP/2 tunnel. If it matches a corporate CIDR, the IP:port is dialed directly.
  - UDP datagrams (including multi-fragment IPv4 UDP datagrams exceeding the TUN MTU) are reassembled in userspace, dispatched to UDP tunnel streams using RFC 9298 MASQUE (`CONNECT-UDP`), and fragmented back to the TUN MTU on egress if needed.

### 3.3 System Routing & Split-DNS Manager (`sys_route.rs`)

#### Linux (`ip route`, `firewalld`, `systemd-resolved`)
- **Kernel Routing (`ip route`):**
  - Routes the Fake-IP subnet `198.18.0.0/15` through `ztna0`.
  - Routes all policy-defined corporate CIDRs (e.g., `10.0.0.0/8`, `172.16.0.0/12`) through `ztna0`.
- **Firewall Integration:** Adds `ztna0` to the `firewalld` `trusted` zone if `firewalld` is active.
- **Split-DNS via `systemd-resolved`:**
  - Configures `resolvectl dns ztna0 127.0.0.1` for reliable resolution over loopback.
  - Prunes redundant subdomains (e.g., keeping `~example.com` while pruning `~sub.example.com`).
  - Configures routing domains `resolvectl domain ztna0 ~domain1 ~domain2`.
- **Signal Handling & Teardown:** Listens for `SIGINT` / `SIGTERM` to cleanly remove routes, reset `resolvectl` domains, and tear down the TUN interface before exiting.

#### Windows (`netsh`, PowerShell NRPT)
- **System Routing (`netsh`):**
  - Adds active routes (`store=active`) for `198.18.0.0/15` and all policy-defined corporate IPv4 CIDRs via `netsh interface ipv4 add route prefix=<cidr> interface=ztna0 nexthop=0.0.0.0 store=active`.
  - Assigns `fd00:64::1` to the interface (delete-then-add so re-running is idempotent) and routes `fd00:64::/96` plus policy IPv6 CIDRs via `netsh interface ipv6 add route ... nexthop=::`.
- **Split-DNS via NRPT (`Add-DnsClientNrptRule`):**
  - Removes any stale NRPT rules tagged with `Comment -eq 'open-cisco-zta'` left by previous unclean exits.
  - Registers both suffix (`'.domain'`) and exact (`'domain'`) namespace rules pointing to `<tun_ip>` (`100.64.0.1`, as Windows NRPT requires a routable interface IP) and flushes the Windows DNS cache (`Clear-DnsClientCache`).
- **Signal Handling & Teardown:** On shutdown (`Ctrl+C`), removes all `open-cisco-zta` NRPT rules, flushes the DNS client cache, and removes routes bound to the TUN interface (`Remove-NetRoute`).

---

## 4. Data Plane & Multiplexing (`src/dataplane/`)

### 4.1 HTTP/2 Multiplexed Transport & Stream Modules (`mux.rs`, `stream.rs`, `masque.rs`, `relay.rs`)

All corporate traffic is multiplexed across an mTLS HTTP/2 connection to the assigned Cisco Secure Access proxy (`proxy-<org_id>.zpc.sse.cisco.com:443`):

- **Connection Management, Suspend/Resume Recovery & Per-Stream Keepalive:**
  - Maintains an active HTTP/2 connection (`CachedH2Client`) with `TCP_NODELAY`, Linux kernel `TCP_USER_TIMEOUT` (`15s`) and `SO_KEEPALIVE`, and proactive 30-second connection-level `PING` frames (`Stream ID = 0`, bounded by a `10s` `PONG` timeout) to prevent cloud NAT timeouts and detect dead links.
  - **Zero-Latency Sleep & Network Change Detection:** Before reusing a cached HTTP/2 connection, `Http2MuxTransport` performs a non-blocking pre-flight viability check (`CachedH2Client::check_viability`):
    1. **Route Source-IP Verification:** Queries the OS routing table via an unbound UDP socket (`connect` + `local_addr`, zero wire packets) to verify that the local source IP used to reach the proxy matches the cached TCP socket's local IP (instantly catching Wi-Fi DHCP lease changes or interface roaming).
    2. **Wall-Clock `PONG` Age Check:** Compares `SystemTime::now()` against the timestamp of the last received HTTP/2 `PONG` (`H2_MAX_PONG_AGE = 75s`), immediately catching system suspend/resume (`s2idle`/`S3`) where `CLOCK_MONOTONIC` (`tokio::time::Instant`) was frozen while the remote proxy or NAT dropped the connection.
  - **Bounded Handshake & Stream Timeouts with Driver Abort:** Outer TCP/mTLS/HTTP/2 handshakes are bounded at `15s`. `CONNECT` / `CONNECT-UDP` response headers use a per-attempt timeout: `12s` on the first attempt, `30s` on intermediate retries and `90s` on the final attempt. IO errors, stream resets and transient upstream ZTA Connector gateway failures (`502 Bad Gateway`, `503 Service Unavailable`, `504 Gateway Timeout`) share a 3-attempt error budget (`H2_MAX_CONNECT_ATTEMPTS = 3`) and are retried on a fresh HTTP/2 stream; `RST_STREAM` does not invalidate the shared connection. When a connection is invalidated (by pre-flight check, `PING` timeout, or transport error/timeout), dropping `CachedH2Client` immediately aborts the background `h2` driver task, closing the underlying OS TCP socket and waking any other in-flight streams so they can retry on the new connection generation.
  - **407 Is a Retry Hint, Not a Verdict (`open_h2_stream` / `persist_through_407`):** A `407 Proxy Authentication Required` first gets five free fast retries (120/240/480/960/960 ms) with the *same* credential, then a slow phase that retries the same request every `5s` for `180s` (`ZTA_407_SLOW_SECS`, `0` disables). These retries are independent of the 3-attempt IO/gateway budget. Only after the slow window closes does the client invalidate/record the challenge, feed `auto_reauth`, and optionally hold the request up to `ZTA_REPLAY_HOLD_SECS` (default `300s`) for a refreshed token. A `403` carries structured `block_alert` data and is cached for `60s` by `verdict_cache`; `200 OK` clears that cached verdict. Both slow-phase and normal CONNECT sends pass `end_of_stream=false` — a CONNECT with `END_STREAM` on its HEADERS is rejected by the proxy as `400 Bad Request`.
  - **Degraded ZTA Connector Stream Replay (`relay_bidirectional_with_retry`):** When an on-premises ZTA Connector in a load-balanced Connector Group accepts an HTTP/2 `CONNECT` stream (`200 OK`) but subsequently closes the stream with 0 bytes (`EOF`) or blackholes the initial client handshake payload (e.g., TLS ClientHello, HTTP request, or database pre-login) without returning a single server response byte within `2.5s` (`FIRST_RESPONSE_TIMEOUT`), `Http2MuxTransport::relay_tcp_stream` transparently opens a fresh HTTP/2 stream (up to 3 retries) and replays the buffered initial client bytes (`<= 16 KiB`) so applications never see premature connection resets or pre-login failures.
  - Because `netstack-smoltcp` terminates OS-level TCP keep-alive probes locally on the TUN interface, individual `H2TunnelStream` instances (`Stream ID > 0`) emit a 0-byte HTTP/2 `DATA` frame every 28 seconds when idle (`STREAM_KEEPALIVE_INTERVAL`). This resets the Cisco ZPC Envoy proxy's per-stream `stream_idle_timeout` without injecting payload bytes into the application TCP stream (critical for long-lived idle TCP sessions such as database connections or SSH).
  - Tunnel relaying (`relay_bidirectional`) bounds half-close drain to 5 seconds (`HALF_CLOSE_TIMEOUT`) so that local sockets left in `CLOSE-WAIT` do not hang `netstack-smoltcp` shutdown or leak HTTP/2 streams.
- **Window Management & Flow Control:**
  - Initial connection window size: `4 MiB`.
  - Initial stream window size: `1 MiB`.
  - In `H2TunnelStream::poll_read`, `recv_stream.flow_control().release_capacity(len)` is called **immediately** as frames are consumed. This invariant ensures large downloads do not stall due to HTTP/2 window starvation.
- **TCP Tunneling (`CONNECT`):**
  - Uses standard HTTP/2 `CONNECT` method:
    - `:method = CONNECT`
    - `:authority = <destination_host>:<destination_port>`
- **UDP Tunneling (`CONNECT-UDP` / RFC 9298 MASQUE):**
  - Uses Extended `CONNECT` for UDP:
    - `:method = CONNECT`
    - `:protocol = CONNECT-UDP`
    - `:scheme = https`
    - `:authority = <proxy_host>`
    - `:path = /.well-known/masque/udp/<destination_host>/<destination_port>/`
  - Encapsulates datagrams in RFC 9297 `DATAGRAM` capsules:
    - Capsule Type = `0x00`
    - QUIC varint length = `1 + payload.len()`
    - Context ID = `0x00`
- **Flow Posture Injection:** Injects required `x-acidex-*` headers into every HTTP/2 stream request.

### 4.1b Headend Steering, Pause State & Flow Log (`steering.rs`, `flowlog.rs`)

**Steering (`steering.rs`).** A single headend derived from `config_sync_url`
mis-routes every tenant with more than one `proxy_configs` entry. `HeadendSelector`
instead builds, once per `ztnaConfig`:

- a table of `HeadendEndpoint`s (one per `proxy_server`),
- a `SteeringRule` per `proxy_config` carrying its FQDN patterns and CIDRs,
- per-config `(pausable, max_pause_duration_s)` metadata.

A flow is resolved by **most specific match**: exact FQDN (`1000 + len`) beats a
wildcard (`100 + suffix len`), and a CIDR rule scores `2000 + prefix_len`; the
config's optional `priority` is added as a tie-breaker. `HeadendChoice` also
records `match_rule_type` (`fqdn` / `cidr` / `default`) for the flow log.

`MuxSet` keeps **one `Http2MuxTransport` per endpoint**. This matters beyond
connection pooling: the posture cookie and the `407` realm are per headend, so
sharing a mux would replay headend A's cookie to headend B (`cookie_key` in
`mux.rs` keeps the cookie buckets separate too).

**Pause (`PauseBook`, `pause_state.json`).** Mirrors the official semantics:
pauses are time-boxed and auto-expiring (expired entries are dropped lazily and
persisted), a config with `pausable=false` refuses user pauses, and
`"' already paused by higher priority mechanism:'"` — a source other than `user`
(`mdm`, `policy`, `captive-portal`) cannot be overridden by a user pause. A
paused config makes `MuxSet::resolve` fail the flow with a reason instead of
silently tunnelling.

**Flow log (`flowlog.rs`).** One JSON object per flow (verdict, `dest_fqdn`,
`dest_ip`, `synthetic_ip_address`, `match_rule_type`, `process_name`/`process_pid`,
byte counts, `duration_ms`, `traceparent`). Writes go through a bounded channel;
overflow increments `dropped_entries` rather than blocking a data-plane task.
Process attribution is `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`) +
`QueryFullProcessImageNameW` on Windows and `/proc/net/tcp{,6}` inode →
`/proc/*/fd` on Linux. **Captive portals** (`captive_portal.rs`) are detected with
the Windows `connecttest.txt` probes; while one is active, every config is paused
with source `captive-portal` so the login page is reachable, and the pause lifts
automatically once the probe answers correctly again. **Block alerts**
(`block_alert.rs`) recover the structured reason a proxy `403` carries
(`alert_category`, `alert_code`, `short_message`, `long_message`, `url_label`,
`show_to_user`, destinations). The value is either plain JSON in one header or a
base64 JSON blob per header — `decode_payload` tries the four base64 engines
rather than stripping `=`, which would corrupt the final quantum. Alerts are
de-duplicated by `(category, code)` with a `count` and `MAX_ALERTS = 32`
least-recently-seen eviction, and `status` lists them.

### 4.1c Proxy Session, Auth Caches & Native Posture (`proxy_auth.rs`, `token_cache.rs`, `proxy_cookies.rs`, `verdict_cache.rs`, `keepalive.rs`, `posture_*.rs`)

The Windows/macOS reliability work added a state layer around the data plane. It is process-global (`OnceLock`) and persisted as flat files under the config directory, because `reauth` runs as a separate CLI process while the daemon keeps its own memory:

- **Credentials.** `proxy_auth` stores the SSO-issued proxy token (`proxy_auth_token`), parses the `407` challenge (`scope`, `resource`, `tokenurl`, `authorizeurl`) and exchanges a one-shot authorization code over mTLS. `token_cache` keeps per-`(scope, resource)` entries in `proxy_auth_cache.json`; the scope is `sse-zta-sso-reauth`, the resource is the CONNECT authority, entries expire 60 s early, and `reload_from_disk` lets a long-running daemon observe a token written by `reauth`. A token only counts as refreshed when its `iat` is newer, not merely different.
- **Cookies and verdicts.** `proxy_cookies` captures `Set-Cookie` per headend (`proxy_cookies.json`, 45 min default TTL, 24 h cap) and echoes it on later CONNECTs so the `posture-cookie` session stays attached. `verdict_cache` remembers authored refusals such as `403` by authority for `60s` (`ZTA_BLOCK_VERDICT_TTL_SECS`, `0` disables) and any `200 OK` clears the entry. Transport failures, `407` and gateway `5xx` are never cached as verdicts.
- **Zero-touch re-auth.** `control/auto_reauth.rs` is a supervisor state machine: one browser attempt per 407 burst (`BASE_INTERVAL`), failure backoff 5/10/20/30 min with no give-up so a missed Duo approval is retried, and `ZTA_AUTO_REAUTH=0` disables it. The child `reauth` gets a 15 min cookie-capture timeout (`CHILD_TIMEOUT_SECS=900`) and exits directly on timeout instead of falling back to stdin, since a service-launched child has no interactive input. Proactive refresh prefers the session clock (`time-of-authn` + 24 h, computed by `time_until_session_end`) and falls back to the token's `exp` (`time_until_expiry`), minus `ZTA_REAUTH_MARGIN_MINS` (default 60 min), so the browser window opens an hour before the 24 h cliff for a human-paced Duo approval. A Windows LocalSystem service runs in session 0 with no desktop, so the child `reauth` is launched into the logged-on user's session with `WTSQueryUserToken` + `CreateProcessAsUserW`; macOS LaunchAgent and Linux proxy-only spawn it directly.
- **Session keepalive.** `keepalive.rs` opens a lightweight CONNECT through the `MuxSet` every `600s` (`ZTA_KEEPALIVE_SECS`) using rotating candidate authorities (up to `MAX_PROBES_PER_TICK = 4` per tick), because the proxy treats a device as offline after roughly 15 minutes without a refreshed posture-cookie. This is separate from the HTTP/2 PING keepalive and the per-stream 28 s DATA keepalive.
- **Native posture.** `posture_inventory.rs` collects real host facts (OS build, machine GUID, firewall/encryption state, TPM, security agents, screen lock, `.NET` runtimes); `posture_payload.rs` builds Duo `HealthCheckData`; `posture_report.rs` signs it with the registered device key and POSTs every `320s` (`ZTA_POSTURE_INTERVAL_SECS`, minimum `310`), retrying transient `400 INVALID_BASE64_PAYLOAD` replication lag. `posture_health.rs` marks posture stale after 2 failures / 660 s and provides retry backoff. This path is distinct from the `plugins/acidex.rs` `x-acidex-*` profile metadata attached to every flow.

### 4.2 Local SOCKS5h Proxy Server (`socks5.rs`)

For unprivileged environments (Windows and non-root Linux):
- Runs a high-performance local SOCKS5h proxy server on `127.0.0.1:1080`.
- Supports RFC 1928 (SOCKS5) and RFC 1929 (no authentication required).
- Handles domain names (`ATYP 0x03`), IPv4 addresses (`ATYP 0x01`), and synthetic Fake-IPs.
- Evaluates destinations against `RouteMatcher`:
  - Matching corporate destinations are forwarded into the `Http2MuxTransport`.
  - Non-corporate destinations can be dialed directly or rejected depending on configuration.

### 4.3 Routing & Policy Matching Engine (`router.rs`)

The `RouteMatcher` performs deterministic routing checks:
- **CIDR Rules:** Linearly scans `Vec<IpNet>` include/exclude lists (no prefix tree); exclusion wins over inclusion.
- **Domain Rules:** Matches FQDNs with support for wildcard suffixes (e.g., `*.corp.domain.com`); exclusion wins over inclusion.
- **Live updates:** `update_from_resource_configs` builds a fresh matcher and publishes it through an `Arc<RwLock<Option<Arc<RouteMatcher>>>>` overlay, so DNS, SOCKS5 and TUN readers observe policy changes atomically without rebuilding their state.

---

## 5. Posture Spoofing Engine (`src/plugins/acidex.rs`)

Cisco cloud proxies inspect endpoint health and OS identity via proprietary `acidex` metadata.

### 5.1 Structure of `AcidexPayload`

The payload contains three core sections:
- `client`: Client application name, version, platform (`linux-x86_64` or `windows-x86_64`), and persistent `global_udid`.
- `os`: OS name (`Ubuntu 22.04.4 LTS` or `Windows 11 Pro`), version, kernel build, and architecture.
- `system`: Hardware manufacturer, device model, serial number, and network interface identifiers.

### 5.2 OS Profiles (`OsProfile`)

Four profiles are supported:
- `auto`: Automatically detects the host operating system and queries local hardware info.
- `linux`: Generates a compliant Linux profile (`Ubuntu 22.04 LTS`, `linux-x86_64`, Linux 6.5 kernel).
- `windows`: Generates a compliant Windows profile (`Windows 11 Enterprise`, `10.0.22631`).
- `macos` (also `mac-os`, `mac`, `darwin`): Reports the native macOS identity and hardware facts.

### 5.3 Multi-Stage Invariant Consistency

To maintain posture credibility with Cisco's identity checks, the selected OS profile is consistently applied across all three communication stages:
1. **Enrollment:** Sent during DHA registration (`register_dha`).
2. **Policy Synchronization:** Sent as the POST body during `ConfigSync::sync_once`.
3. **Data Plane:** Converted into `x-acidex-*` HTTP headers on every individual HTTP/2 tunnel stream.

---

## 6. Configuration & State Management (`src/config/`)

### 6.1 Path Resolution & Privilege Separation

- **Unprivileged user path:**
  - Linux: `~/.config/open-cisco-zta/`
  - Windows: `%APPDATA%\open-cisco-zta\`
- **`sudo` execution on Linux:**
  - When `sudo open-cisco-zta run` is invoked, `ConfigManager::default_dir()` inspects `std::env::var("SUDO_USER")`.
  - It resolves the real user's home directory via `libc::getpwnam_r` and reads from `/home/<SUDO_USER>/.config/open-cisco-zta`.
  - This ensures users can enroll without `sudo` and run the tunnel with `sudo` without needing to duplicate keys or re-enroll as root.
- **Environment override:** `ZTA_CONFIG_DIR` overrides the default path (evaluated after the `--config-dir` CLI option).
- **Systemd background service:** When running as a system daemon ([`systemd/open-cisco-zta.service`](../systemd/open-cisco-zta.service)), the process runs as root directly where `SUDO_USER` is absent. A drop-in unit specifying `Environment=ZTA_CONFIG_DIR=/home/<user>/.config/open-cisco-zta` instructs the daemon to load the user's enrollment. The service includes `CAP_DAC_OVERRIDE` in `CapabilityBoundingSet` so root can read the user's restricted private keys (`0600`) and write policy updates (`enrollment.json`, `ztna_config.json`) during background syncs.
- **macOS LaunchAgent:** macOS has no systemd and no TUN path; `run` falls back to the userspace SOCKS5h proxy, so the background daemon is a per-user LaunchAgent ([`launchd/com.open-cisco-zta.agent.plist`](../launchd/com.open-cisco-zta.agent.plist)) loaded into the login session (`RunAtLoad` + `KeepAlive`). Running inside the login session (not a system `LaunchDaemon`) is what lets it read the macOS Keychain identity.

---

## 7. Codebase Directory Map

```text
open-cisco-zta/
├── docs/                     # Technical documentation suite
│   ├── README.md             # Documentation index
│   ├── architecture.md       # Architectural deep-dive & technical principles (this file)
│   ├── features.md           # Detailed feature guide
│   ├── cli-reference.md      # CLI subcommands, flags, and environment variables
│   ├── configuration.md      # Configuration directory, file formats & JSON schemas
│   └── enrollment.md         # Enrollment lifecycle & authentication protocol
├── packaging/                # Package templates (.deb, .rpm, Arch PKGBUILD, Windows PowerShell helpers)
├── scripts/                  # Build and release automation scripts
├── patches/windows/          # Incremental patch series + replay.sh on top of upstream v0.2.4
├── launchd/                  # macOS LaunchAgent plist template (user-session proxy daemon)
├── systemd/                  # Background systemd service unit template
├── src/
│   ├── main.rs               # Binary entry point: parse args, init shared state, dispatch
│   ├── cli.rs                # clap definition of the command surface (`--help` lives here)
│   ├── commands/             # One module per workflow; every dispatch target lives here
│   │   ├── acme.rs           # acme / acme-renew / acme-install / acme-create-key
│   │   ├── auth.rs           # auth / reauth + the background SSO token watcher
│   │   ├── diag.rs           # status / renewal-status / sync / posture-post / import-official / diag-export
│   │   ├── policy.rs         # pause / unpause / pause-status / reenroll
│   │   ├── enrollment.rs     # enroll / dev-reg / dha-init / dha-register / dha-done
│   │   ├── run.rs            # run: TUN + SOCKS5 + Fake-IP DNS bootstrap
│   │   └── tpm.rs            # tpm-create-key
│   ├── lib.rs                # Library exports
│   ├── config/               # Configuration management and data models
│   │   ├── mod.rs            # ConfigManager (cross-platform path resolution)
│   │   └── schema.rs         # EnrollmentState, ZtnaConfig, ResourceConfig
│   ├── control/              # Control plane operations
│   │   ├── auto_reauth.rs    # Zero-touch re-auth supervisor; Windows session-0 -> user-session hand-off
│   │   ├── browser.rs        # Browser detection/launch and SSO token capture
│   │   ├── cdp.rs            # Built-in DevTools Protocol WebSocket client
│   │   ├── enroll.rs         # Bootstrap, device registration, and DHA posture
│   │   ├── cert_install.rs   # Backup + import a renewed pair into LocalMachine\MY
│   │   ├── import_official.rs # Import official enrollment/config, mark cert_source=windows-store
│   │   ├── renewal.rs        # Expiry watch, ACME renewal, install, backoff state
│   │   ├── sync.rs           # ConfigSync client with ETag validation
│   │   ├── system_check.rs   # Pre-flight privilege and daemon conflict checks
│   │   └── update_check.rs   # Background release check & caching
│   ├── crypto/               # Cryptography and ACME client
│   │   ├── acme.rs           # RFC 8555 client with ZtnaUriList & ztna-jwt
│   │   ├── cng_sign.rs       # Windows CNG ECDSA signing / key export (cfg windows)
│   │   ├── dpop.rs           # RFC 9449 DPoP proof generator (ES256, Local or CNG backend)
│   │   ├── keychain.rs       # macOS Keychain identity storage (cfg macos)
│   │   ├── remote_sign.rs    # SSH-delegated CNG CertificateVerify for cert_source=remote
│   │   ├── rustls_cng.rs     # Windows cert-store mTLS: rustls + in-place CNG signer
│   │   ├── schannel_identity.rs # Locate ZTNA cert / CNG key in Windows store
│   │   ├── server_policy.rs  # certMatchPolicy DN rules + SPKI pinning, shared by OpenSSL and rustls
│   │   ├── tpm_sign.rs       # Duo TPM key blobs and signing (cfg windows)
│   │   └── mod.rs            # OpenSSL mTLS engine, TlsConfig, certificate inspection
│   ├── dataplane/            # Data plane tunneling and routing
│   │   ├── block_alert.rs    # 403 policy-alert parsing (alert_category / alert_code)
│   │   ├── captive_portal.rs # connecttest.txt probes; pauses interception behind a portal
│   │   ├── flowlog.rs        # JSONL flow log + process attribution + verdict counters
│   │   ├── keepalive.rs      # Periodic lightweight CONNECT to refresh posture-cookie session
│   │   ├── masque.rs         # RFC 9297/9298 MASQUE DATAGRAM capsules & QUIC varint codec (H2UdpStream)
│   │   ├── mux.rs            # Http2MuxTransport (h2 connection pool, CONNECT, CONNECT-UDP failover)
│   │   ├── posture_inventory.rs # Local host/security inventory for native posture reports
│   │   ├── posture_payload.rs   # Duo HealthCheckData payload construction
│   │   ├── posture_report.rs    # Signed periodic posture attestation POST (320s default)
│   │   ├── posture_health.rs # Posture freshness, stale detection and retry back-off
│   │   ├── proxy_auth.rs     # 407 challenge parsing, OAuth code exchange, Proxy-Authorization
│   │   ├── proxy_cookies.rs  # Per-headend posture-cookie store and replay
│   │   ├── relay.rs          # Bidirectional stream relay with CLOSE-WAIT bound & initial handshake replay
│   │   ├── router.rs         # CIDR and wildcard domain RouteMatcher (with live atomic policy updates)
│   │   ├── socks5.rs         # Local SOCKS5h proxy server
│   │   ├── steering.rs       # Multi-headend selection + per-proxy_config pause state (MuxSet)
│   │   ├── stream.rs         # H2TunnelStream (flow-control release & 28s 0-byte DATA keepalives)
│   │   ├── token_cache.rs    # Per-(scope, resource) proxy token cache + disk reload
│   │   └── verdict_cache.rs  # Short-lived 403 verdict cache (60s default, cleared by 200)
│   ├── net/                  # Network stack and routing
│   │   ├── doh.rs            # RFC 8484 DoH resolver + TTL/negative DNS cache
│   │   ├── fakeip.rs         # Fake-IP pools (198.18.0.0/15, fd00:64::/96) & micro-DNS server
│   │   ├── http_client.rs    # HTTP client builder helper (system proxy aware)
│   │   ├── netwatch.rs       # Interface-change, suspend/resume and clock-jump notifications
│   │   ├── sys_route.rs      # System route & Split-DNS manager (Linux systemd-resolved/ip, Windows NRPT/netsh)
│   │   └── tun_device.rs     # Virtual TUN interface (Linux TUN / Windows Wintun) & netstack-smoltcp bridge
│   └── plugins/              # Posture and metadata plugins
│       └── acidex.rs         # Acidex payload synthesizer & OS Profile spoofing
├── Cargo.toml                # Project dependencies and packaging metadata
└── README.md                 # User-facing project overview and quick start
```
