# Configuration Directory & State Persistence

This document explains the configuration directory layout, file formats, and state schemas used by **open-cisco-zta**.

---

## 📁 Directory Paths & Resolution

`open-cisco-zta` stores client state, cryptographic keys, certificates, and cached policy tables in a standard OS configuration directory:

| Operating System / Context | Default Directory Path |
| :--- | :--- |
| **Linux (Normal user)** | `~/.config/open-cisco-zta/` (`$HOME/.config/open-cisco-zta/`) |
| **Linux (via `sudo`)** | `/home/<SUDO_USER>/.config/open-cisco-zta/` |
| **Linux (Root / System Service)** | `/root/.config/open-cisco-zta/` *(unless overridden)* |
| **Windows** | `%APPDATA%\open-cisco-zta\` (e.g., `C:\Users\<User>\AppData\Roaming\open-cisco-zta\`) |
| **macOS (Normal user)** | `~/.config/open-cisco-zta/` (`$HOME/.config/open-cisco-zta/`) |

---

### Path Resolution Precedence

When resolving the configuration directory path, [`ConfigManager::default_dir()`](../src/config/mod.rs) evaluates candidate paths in the following priority order:

1. **CLI Flag (`-c` / `--config-dir <PATH>`)**: Highest priority; explicitly overrides all environment variables and platform defaults for that invocation.
2. **Environment Variable (`ZTA_CONFIG_DIR`)**: Checked if no CLI flag is provided. Useful for persistent terminal sessions, automated scripts, and systemd service units.
3. **Windows Environment Variables**: Checks `%APPDATA%\open-cisco-zta`, followed by `%USERPROFILE%\.config\open-cisco-zta`.
4. **Linux `sudo` Invocation (`SUDO_USER`)**: When running under `sudo` on Linux, the daemon inspects the `SUDO_USER` variable and resolves that user's home directory via `libc::getpwnam_r` (`/home/<SUDO_USER>/.config/open-cisco-zta`). This ensures an unprivileged `open-cisco-zta enroll` works seamlessly with `sudo open-cisco-zta run`.
5. **Standard User Fallback (`HOME`)**: Resolves `$HOME/.config/open-cisco-zta` (defaulting to `/root/.config/open-cisco-zta` when run directly as root without `SUDO_USER`). This is also the path used on macOS.

---

### How to Change the Configuration Directory

You can customize or relocate the configuration directory using one of three approaches:

#### 1. Command-Line Option (`-c` / `--config-dir`)

Pass `-c` or `--config-dir` before the subcommand (`enroll`, `run`, `status`, `sync`). This option takes the highest precedence:

```bash
# Enroll using a custom path:
open-cisco-zta --config-dir /var/lib/open-cisco-zta enroll

# Run the tunnel daemon pointing to that directory:
sudo open-cisco-zta -c /var/lib/open-cisco-zta run

# Inspect status or trigger a manual policy sync:
open-cisco-zta -c /var/lib/open-cisco-zta status
open-cisco-zta -c /var/lib/open-cisco-zta sync
```

#### 2. Environment Variable (`ZTA_CONFIG_DIR`)

Set the `ZTA_CONFIG_DIR` environment variable to apply a custom path globally to all commands without supplying `-c` on each call:

```bash
# Export in current shell session:
export ZTA_CONFIG_DIR=/custom/path/open-cisco-zta
open-cisco-zta run

# Or pass inline for a single command:
ZTA_CONFIG_DIR=/custom/path/open-cisco-zta open-cisco-zta status
```

#### 3. Systemd Service Unit Drop-in (Linux Background Daemon)

When running `open-cisco-zta` as a persistent background daemon via systemd ([`systemd/open-cisco-zta.service`](../systemd/open-cisco-zta.service)), the service runs directly as `root` outside an interactive desktop user session. Consequently:
- `SUDO_USER` is **not** set.
- Without an override, the service searches for enrollment files in `/root/.config/open-cisco-zta/`.
- Client enrollment must be executed as an unprivileged user (`open-cisco-zta enroll`) to launch desktop browsers and capture SSO cookies, meaning your credentials reside in `/home/<your-user>/.config/open-cisco-zta`.

To point the systemd service to your user configuration directory, create a systemd drop-in file:

```bash
# Edit drop-in override for open-cisco-zta service:
sudo systemctl edit open-cisco-zta
```

In the editor that opens, insert the following configuration:

```ini
[Service]
Environment=ZTA_CONFIG_DIR=/home/<your-user>/.config/open-cisco-zta
```

Replace `<your-user>` with your Linux username. Then reload systemd and start the service:

```bash
# Reload systemd manager configuration:
sudo systemctl daemon-reload

# Enable and start service on boot:
sudo systemctl enable --now open-cisco-zta

# Inspect status and runtime logs:
systemctl status open-cisco-zta
journalctl -u open-cisco-zta -f
```

> [!NOTE]
> **Filesystem Permissions & `CAP_DAC_OVERRIDE`:**
> User home directories are typically restricted to `0700` or `0710` permissions, and `client_key.pem` is created with `0600` permissions. The provided [`open-cisco-zta.service`](../systemd/open-cisco-zta.service) includes `CAP_DAC_OVERRIDE` in `CapabilityBoundingSet`. This allows the root-level daemon to traverse user home directories, read the mTLS private keys, and update policy files (`enrollment.json`, `ztna_config.json`) during background syncs without requiring permission compromises.

#### 4. LaunchAgent (macOS Background Daemon)

On macOS there is no systemd and no TUN path: `open-cisco-zta run` always falls
back to the userspace SOCKS5h proxy (`127.0.0.1:1080`). That means the daemon
needs no root and belongs in a per-user **LaunchAgent** under
`~/Library/LaunchAgents/`, not in `LaunchDaemons/`.

The template is [`launchd/com.open-cisco-zta.agent.plist`](../launchd/com.open-cisco-zta.agent.plist).
Replace the three placeholders (`@BIN@`, `@CONFIG_DIR@`, `@LOG_DIR@`) with your
paths, then load it:

```bash
mkdir -p ~/Library/Logs/open-cisco-zta

# Placeholders: binary path, config dir, log dir.
sed \
  -e "s|@BIN@|$HOME/.local/bin/open-cisco-zta|g" \
  -e "s|@CONFIG_DIR@|$HOME/.config/open-cisco-zta|g" \
  -e "s|@LOG_DIR@|$HOME/Library/Logs/open-cisco-zta|g" \
  launchd/com.open-cisco-zta.agent.plist \
  > ~/Library/LaunchAgents/com.open-cisco-zta.agent.plist

# Load the agent for this login session (first time):
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/com.open-cisco-zta.agent.plist

# Check it is running:
launchctl print gui/$(id -u)/com.open-cisco-zta.agent
```

`RunAtLoad` starts it at login and `KeepAlive` restarts it after a crash, which
is the launchd equivalent of the systemd unit's `Restart=on-failure`
(`ThrottleInterval` 5s mirrors `RestartSec=5s`).

Unload / remove:

```bash
launchctl bootout gui/$(id -u) ~/Library/LaunchAgents/com.open-cisco-zta.agent.plist
rm ~/Library/LaunchAgents/com.open-cisco-zta.agent.plist
```

> [!NOTE]
> **Keychain and login session:** The macOS identity is stored in the user
> Keychain (`crypto::keychain`). A login-session LaunchAgent can read it the
> same way `run` from a terminal does. If you instead install a `LaunchDaemon`
> (system-wide, root), the daemon runs outside the login session and the
> Keychain item will not be unlocked — use the LaunchAgent.

---

## 📄 File Inventory

A fully enrolled client directory contains the following files:

```text
open-cisco-zta/
├── enrollment.json        # Identity, device IDs, URLs, and synchronization state
├── ztna_config.json       # Cached routing rules (CIDR subnets and FQDNs)
├── client_cert.pem        # Signed mTLS client certificate chain
├── client_key.pem         # Client EC P-256 private key (PEM format)
├── machine_id             # Persistent hardware UDID for posture stability
├── dpop_key.pem           # Enrollment DPoP key (reused across re-enrollment)
├── dha_dpop_key.pem       # DHA enroll key; the server derives device IDs from it
├── duo_computer_key.pem   # Non-Windows software stand-in for the Duo TPM key
├── .update_cache.json     # Cached latest release version and check timestamp
├── renewal_state.json     # Renewal attempts, backoff and last installed thumbprint
├── proxy_cookies.json     # Proxy-issued cookies (e.g. posture-cookie) to replay
├── pause_state.json       # Per-proxy_config pause windows (auto-expiring)
├── flowlog/flows.jsonl    # JSONL flow log with process attribution (32 MiB x 3)
└── identity-backup/       # Public ZTNA leaves exported before each re-import
```

`renewal_state.json` only exists once the renewal supervisor has tried something in the current window; deleting it just makes the next attempt immediate. `identity-backup/<unix-time>/` contains DER copies plus a `manifest.json`; TPM-backed private keys are not exportable and are intentionally absent.

---

## 📝 File Details & Schemas

### 1. `enrollment.json`

Stores tenant identifiers, endpoint metadata, URLs, and certificate metadata:

```json
{
  "org_id": "1234567",
  "duo_device_id": "dha-device-uuid-1234",
  "ztna_device_id": "1000000000000001",
  "dha_base_url": "https://dha.ztna.sse.cisco.com",
  "user_id": "user@example.com",
  "label": null,
  "type": "CiscoSecureAccess",
  "local_uid": "user",
  "enrollment_time": "2026-10-28T20:47:05Z",
  "config_sync_url": "https://proxy-1234567.zpc.sse.cisco.com/.well-known/zta-config/cisco/v2",
  "config_etag": "\"W/abcdef123456\"",
  "config_hash": "a1b2c3d4...",
  "config_sync_interval": "600",
  "last_config_sync_success_time": "2026-10-28T20:47:10Z",
  "choice_id": "cisco-secure-access/default",
  "certificate_expiration_time": "2026-12-02T20:47:07Z",
  "certificate_state": "Valid",
  "client_cert_file": "client_cert.pem",
  "client_key_file": "client_key.pem",
  "acme_dir_url": "https://prod.acme.sse.cisco.com/directory",
  "client_cert_alias": "cisco-zta-client-cert",
  "os_profile": "linux",
  "cert_source": "pem",
  "cert_thumbprint": null,
  "remote_signer": null,
  "remote_signer_script": null,
  "remote_signer_thumbprint": null
}
```

Key fields:
- `org_id`: Cisco Secure Access tenant / organization identifier.
- `ztna_device_id`: Canonical device ID issued by Cisco Umbrella.
- `config_sync_url`: Cloud URL used for dynamic policy sync via HTTP/1.1 mTLS.
- `config_etag`: ETag string received during the last successful policy sync.
- `os_profile`: OS posture profile selected during enrollment (`auto`, `linux`, `windows`, `macos`).
- `cert_source`: `pem` (default, `client_cert.pem` + `client_key.pem`; includes self-enrolled ACME identities), `windows-store` (Windows CNG/TPM key used in place), or `remote` (delegate TLS signatures to another host over SSH; see [macos-remote-identity.md](macos-remote-identity.md)).
- `cert_thumbprint`: SHA-1 thumbprint of the identity the data plane uses; also the default key selector for `cert_source = "remote"`.
- `remote_signer`: `user@host:port` running `signer-serve.ps1`; required when `cert_source = "remote"`.
- `remote_signer_script`: helper path on the remote host (default `C:\ProgramData\open-cisco-zta\signer-serve.ps1`).
- `remote_signer_thumbprint`: SHA-1 thumbprint the helper must select; falls back to `cert_thumbprint`.

---

### 2. `ztna_config.json`

Contains the cached policy payload received from `config_sync_url`. Contains routing definitions:

```json
{
  "ztnaConfig": {
    "version": 2,
    "resource_configs": [
      {
        "id": "res-101",
        "name": "Internal Web App",
        "description": "Example Internal Services",
        "addresses": [
          { "type": "fqdn", "value": "*.app.example.internal" },
          { "type": "cidr", "value": "10.0.0.0/16" }
        ],
        "ports": [
          { "protocol": "tcp", "port_ranges": ["22", "80", "443"] }
        ]
      }
    ],
    "proxy_servers": [
      {
        "host": "proxy-1234567.zpc.sse.cisco.com",
        "port": 443
      }
    ]
  }
}
```

- Parsed by `RouteMatcher` to determine which destinations belong to private applications and must be tunneled.

#### Multi-headend steering

When the policy contains more than one `proxy_configs` entry, each is mapped to
the `proxy_servers` endpoint it names, and a flow is steered by the
**most specific** matching rule (exact FQDN > longer wildcard > CIDR prefix
length, plus the config's optional `priority`). Each headend keeps its own
HTTP/2 connection pool, posture cookie and `407` realm, so one headend's
connection is never reused for another.

```json
{
  "ztnaConfig": {
    "global_settings": {
      "doh_url": "https://dns.example/dns-query",
      "max_pause_duration_s": 3600,
      "captive_probe_url": "http://www.msftconnecttest.com/connecttest.txt"
    },
    "proxy_configs": [
      { "id": "cfg-a", "pausable": true, "priority": 10, "match_resource_configs": ["res-101"] },
      { "id": "cfg-b", "pausable": false, "match_resource_configs": ["res-202"] }
    ],
    "proxy_servers": [
      { "id": "srv-a", "host": "proxy-1234567.zpc.sse.cisco.com", "port": 443 },
      { "id": "srv-b", "host": "proxy-eu-1234567.zpc.sse.cisco.com", "port": 443 }
    ],
    "resource_configs": [ /* ... */ ]
  }
}
```

| Field | Meaning |
| :--- | :--- |
| `global_settings.doh_url` | RFC 8484 endpoint used for **non-corporate** `A`/`AAAA` queries. Corporate names are still answered locally with fake IPs and never forwarded; other record types go to the plain UDP resolver. |
| `global_settings.max_pause_duration_s` | Upper bound for a user-initiated `pause`; bounds every `proxy_configs[].max_pause_duration_s`. |
| `global_settings.captive_probe_url` | Comma-separated captive-portal probes. Defaults to the official `connecttest.txt` pair. |
| `proxy_configs[].pausable` | `false` makes `open-cisco-zta pause` refuse (the official `pausable` flag). |
| `proxy_configs[].priority` | Tie-breaker added to the rule specificity score. |
| `proxy_servers[].host` | The headend this config is steered to. `doh_url` may also be set per server. |

#### Server-certificate policy

Two independent, additive checks on the proxy's TLS certificate. Normal WebPKI
validation (chain to a trusted root plus hostname) always runs **first**; these
can only reject, never replace it.

```json
{
  "ztnaConfig": {
    "cert_match_policy": {
      "rules": [
        { "attribute": "CN", "value": "ztna-" },
        { "attribute": "O",  "value": "Cisco Systems" }
      ]
    },
    "trusted_cert_pins": ["VGVzdFBpblZhbHVlQmFzZTY0U0hBMjU2U1BLSQ=="]
  }
}
```

- `cert_match_policy.rules[]` — every rule must match a subject DN attribute; `value` is a case-insensitive substring. This is what stops a valid certificate for a *different* Cisco tenant from being accepted when DNS or the network is redirected.
- `trusted_cert_pins[]` — base64 SHA-256 of the certificate's SPKI. The backstop for a misissued certificate that happens to share the same CN pattern.

#### `pause_state.json`

```json
{
  "entries": {
    "cfg-a": {
      "config_id": "cfg-a",
      "reason": "testing without ZTNA",
      "source": "user",
      "started_unix": 1765000000,
      "expires_at_unix": 1765003600
    }
  }
}
```

Entries expire on their own (`paused_reason` drops them lazily and persists the
removal). Sources are `user`, `mdm`, `policy` and `captive-portal`; a `user`
pause can never override a non-`user` one.

#### `flowlog/flows.jsonl`

One JSON object per flow, written through a bounded channel (overflow increments
the `dropped_entries` counter shown by `status` instead of stalling the data
plane). Field names follow the official flow-log schema where it exists:

```json
{"ts_unix":1765000000,"protocol":"tcp","tunnel_type":"h2-connect","verdict":"tunnelled",
 "dest_fqdn":"app.corp.example","dest_ip":null,"dest_port":443,
 "synthetic_ip_address":"198.18.0.1","src_port":51024,"match_rule_type":"fqdn",
 "process_name":"msedge.exe","process_pid":4242,"upload_bytes":1820,"download_bytes":91422,
 "duration_ms":731,"error":null,"traceparent":"00-<32hex>-<16hex>-01"}
```

`verdict` is one of `tunnelled`, `direct`, `blocked`, `failed`. Process
attribution uses `GetExtendedTcpTable` + `QueryFullProcessImageNameW` on
Windows and `/proc/net/tcp*` + `/proc/*/fd` on Linux; a missing entry yields
`null` rather than a wrong pid.

---

### 3. `client_cert.pem` & `client_key.pem`

- **`client_key.pem`:** Standard PKCS#8 or SEC1 PEM-encoded EC P-256 private key. Protected with standard user file permissions (`0600` on Unix).
- **`client_cert.pem`:** X.509 certificate chain returned by the Cisco ACME CA during enrollment.
  - The leaf certificate includes mandatory SAN URIs (`urn:cisco:sse:orgid:...`, `urn:cisco:sse:userid:...`, `urn:cisco:sse:ztna:deviceid:...`).
  - Used for mutual TLS authentication on both the HTTP/2 data plane and HTTP/1.1 policy sync.

---

### 4. `machine_id`

A plain-text string containing a persistent UUID v4 generated on first run. Used as a stable hardware identifier in `AcidexPayload` to ensure posture consistency across client restarts.

---

### 5. `.update_cache.json`

Used by the non-blocking background update checker to avoid redundant network requests:

```json
{
  "latest_version": "0.2.0",
  "checked_at": 1793444400
}
```

- When the cache is less than 24 hours old, no background network request is performed.
