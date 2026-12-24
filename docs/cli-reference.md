# CLI Commands & Options Reference

This document provides the complete command-line interface (CLI) reference for **open-cisco-zta**, covering all subcommands, arguments, flags, default values, and environment variables.

---

## 📋 Command Overview

```text
open-cisco-zta [OPTIONS] <COMMAND>
```

### Global Options

| Flag / Option | Description |
| :--- | :--- |
| `-c, --config-dir <PATH>` | Custom configuration directory path (defaults to standard OS user directory). |
| `-V, --version` | Display version and git commit hash (e.g. `0.1.0 (git: abc1234)`). |
| `-h, --help` | Display command-line help and usage instructions. |

---

## 🔧 Subcommands

### 1. `enroll`

Bootstrap new client enrollment with the Cisco Secure Access tenant, authenticate via browser SSO, register device posture, and issue an mTLS client certificate via ACME.

```bash
open-cisco-zta enroll [OPTIONS]
```

#### Options & Flags

| Flag / Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--token <JWT>` | String | *None* | Pass corporate SSO JWT token directly to bypass automated browser login. |
| `--os-profile <PROFILE>`<br>*(alias: `--spoof-os`)* | String | `auto` | OS posture profile (`auto`, `linux`, `windows`, `macos`). |
| `--allow-root` | Flag | `false` | Allow running enrollment as root/sudo (normally blocked to protect browser cookies and user permissions). |
| `--force-reregister` | Flag | `false` | Explicitly allow DHA enrollment when the config directory already contains enrollment state. Each DHA `enrollInit` creates a new server-side device record; use only for a genuinely new identity or after cleaning orphan records. |
| `-c, --config-dir <PATH>` | Path | `~/.config/open-cisco-zta` | Custom directory to save configuration and certificates. |

#### Examples

```bash
# Standard interactive enrollment (recommended, runs as normal user):
open-cisco-zta enroll

# Enroll while spoofing client OS posture as Linux:
open-cisco-zta enroll --os-profile linux

# Non-interactive enrollment passing a pre-acquired SSO JWT:
open-cisco-zta enroll --token "eyJhbGciOiJSUzI1NiIs..."

# Headless server enrollment running under root:
sudo open-cisco-zta enroll --allow-root
```

---

### 2. `run`

Run the ZTNA client daemon. Depending on privileges and flags, this starts a full-system Linux or Windows TUN interface with Split-DNS, or a local userspace SOCKS5h proxy server. On macOS only the userspace SOCKS5h proxy server is available; `run` automatically falls back to proxy mode even if `--proxy-only` is omitted.

```bash
open-cisco-zta run [OPTIONS]
```

#### Options & Flags

| Flag / Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--proxy-only` | Flag | `false` | Run in userspace SOCKS5h proxy mode only (no TUN interface, no root/Administrator needed). On Windows, omit it to use Wintun TUN mode. |
| `-f, --force` | Flag | `false` | Force start even if conflicting official Cisco daemons (`csc_zta_agent`, `acsockd`) are detected. |
| `--os-profile <PROFILE>`<br>*(alias: `--spoof-os`)* | String | Profile from `enrollment.json` | Override client OS posture profile (`auto`, `linux`, `windows`, `macos`). |
| `--socks-addr <IP:PORT>` | SocketAddr | `127.0.0.1:1080` | Local SOCKS5h proxy listen address. |
| `--dns-addr <IP:PORT>` | SocketAddr | `127.0.0.1:1053` | Embedded Fake-IP DNS server listen address. |
| `--upstream-dns <IP:PORT>` | SocketAddr | `1.1.1.1:53` | Upstream DNS resolver for non-corporate public domains. |
| `--tun-name <NAME>` | String | `ztna0` | Virtual TUN interface name (Linux and Windows). |
| `--tun-ip <IPV4>` | IPv4 | `100.64.0.1` | Local IPv4 address assigned to the TUN interface (Linux and Windows). |
| `--tun-ipv6 <IPV6>` | IPv6 | `fd00:64::1` | TUN interface's synthetic IPv6 address. Corporate `AAAA` answers are drawn from `fd00:64::/96`, mirroring the IPv4 fake-IP number. |
| `--no-ipv6` | Flag | `false` | Disable IPv6 takeover: `AAAA` for corporate names returns NODATA and no IPv6 route/address is installed. A warning is logged when the policy contains IPv6 CIDRs. |
| `-c, --config-dir <PATH>` | Path | `~/.config/open-cisco-zta` | Custom configuration directory path. |

#### Examples

```bash
# Linux full-system transparent TUN mode (requires root / sudo):
sudo open-cisco-zta run

# Linux unprivileged mode (no root needed, local SOCKS5h proxy on 127.0.0.1:1080):
open-cisco-zta run --proxy-only

# Windows full-system TUN mode (elevated PowerShell, wintun.dll next to the exe):
open-cisco-zta.exe run

# Windows unprivileged SOCKS5h proxy mode:
open-cisco-zta.exe run --proxy-only

# macOS (SOCKS5h proxy only; no root needed):
open-cisco-zta run --proxy-only

# Custom SOCKS5 and DNS listen ports:
open-cisco-zta run --proxy-only --socks-addr 127.0.0.1:8080 --dns-addr 127.0.0.1:5353

# Bypass Cisco daemon conflict check:
sudo open-cisco-zta run --force
```

---

### 3. `status`

Inspect the current client enrollment state, downloaded routing policies, and certificate expiration.

```bash
open-cisco-zta status [OPTIONS]
```

#### Options & Flags

| Flag / Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-c, --config-dir <PATH>` | Path | `~/.config/open-cisco-zta` | Custom configuration directory path. |

#### Example Output

```text
=== Open Cisco ZTNA Client Status ===
Config Directory: "/home/user/.config/open-cisco-zta"

[Enrollment Information]
  Organization ID : 1234567
  User ID         : user@example.com
  ZTNA Device ID  : 1000000000000001
  Config Sync URL : https://proxy-1234567.zpc.sse.cisco.com/.well-known/zta-config/cisco/v2
  Sync Interval   : 10 min
  OS Profile      : linux

[Routing Policies]
  CIDR Include Subnets : 12
  FQDN Include Rules   : 24
  FQDN Exclude Rules   : 1

[Client Certificate]
  Certificate Path: "/home/user/.config/open-cisco-zta/client_cert.pem"
  Issuer    : organizationName=Cisco, commonName=PROD Internal ZTNA Sub CA 1 pca
  Valid From: Oct 28 20:47:07 2026 GMT
  Valid To  : Dec  2 20:47:07 2026 GMT
  SAN URIs  :
    - urn:cisco:sse:orgid:1234567
    - urn:cisco:sse:userid:user@example.com
    - urn:cisco:sse:ztna:deviceid:1000000000000001
```

---

### 3b. `renewal-status`

Check the active client certificate's remaining validity and whether the ACME renewal window is open. Dry-run only — never contacts the ACME CA or modifies identity material.

```bash
open-cisco-zta renewal-status [OPTIONS]
```

#### Options & Flags

| Flag / Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-c, --config-dir <PATH>` | Path | `~/.config/open-cisco-zta` | Custom configuration directory path. |

#### Example Output

```text
=== Certificate renewal status (dry-run) ===
  cert expires in 33 day(s) [OK]; window=30d; source=windows-store; device=1000000028d817dd
  OK — no renewal needed yet.
  Auto-renew: set ZTA_AUTO_RENEW=1 to have the daemon generate a candidate automatically.
```

#### Environment

| Variable | Meaning | Default |
| :--- | :--- | :--- |
| `ZTA_RENEW_WINDOW_DAYS` | Days before expiry the window opens | `30` |
| `ZTA_AUTO_RENEW` | `1` = daemon renews automatically inside the window (PEM identities renew via `client_key.pem`; Windows-store identities use the CNG/TPM key) | off |
| `ZTA_AUTO_INSTALL_RENEWED` | `1`/`0` = install the renewed pair into `LocalMachine\MY` | follows `ZTA_AUTO_RENEW` |

The daemon checks expiry every hour (and once at startup). Inside the window, with `ZTA_AUTO_RENEW=1`, it:

1. spawns `acme-renew` to write `client_cert_renewed.pem` + `client_key_renewed.pem`;
2. backs up every ZTNA leaf in `LocalMachine\MY` to `<config>/identity-backup/<unix-time>/`;
3. imports the pair with `certutil -importpfx My ... NoExport`;
4. re-resolves the store through the data plane's own lookup and deletes the new certificate again if it does not win.

Failures back off exponentially (30 min → 12 h) and are recorded in `<config>/renewal_state.json`, so a restart does not immediately retry a failing renewal. The previous identity stays active throughout: the import is additive, and the newest certificate wins the lookup by `notBefore`.

Installing is the step that makes renewal useful — an uninstalled pair is invisible to the data plane — but it does change which key signs mTLS. Set `ZTA_AUTO_INSTALL_RENEWED=0` to keep generating candidates only, then install one deliberately with `acme-install`.

---

### 3c. `acme-install`

Install a renewed pair into `LocalMachine\MY` and verify it wins the identity lookup. This is the manual/semi-automatic counterpart of the supervisor above.

```bash
open-cisco-zta acme-install [OPTIONS]
```

#### Options & Flags

| Flag / Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-c, --config-dir <PATH>` | Path | `~/.config/open-cisco-zta` | Custom configuration directory path. |
| `--cert <PATH>` | Path | `<config>/client_cert_renewed.pem` | Renewed leaf certificate. |
| `--key <PATH>` | Path | `<config>/client_key_renewed.pem` | Renewed private key. |
| `--dry-run` | Flag | off | Validate the pair (ZTNA CN, expiry, key match) and stop. |

#### Behaviour

1. Validates the pair without touching the store: the subject CN must carry `urn:cisco:sse:ztna:deviceid:`, the certificate must not be expired, and the private key must match the certificate.
2. Backs up every ZTNA leaf in `LocalMachine\MY` (public certificates only — TPM keys are not exportable).
3. Imports the pair as a non-exportable PKCS#12 into `LocalMachine\MY`.
4. Re-resolves the store the way the data plane does; if the new certificate does not come out on top, it is removed again and the command fails.

The printed rollback command is `certutil -delstore My <thumbprint>`. A running daemon picks the new identity up when the mux connection is re-established: a successful install signals the data plane to drop the cached connection.

#### Example

```text
  certificate : C:\ProgramData\open-cisco-zta\config\client_cert_renewed.pem
  private key : C:\ProgramData\open-cisco-zta\config\client_key_renewed.pem
  device id   : 1000000028d817dd
  thumbprint  : 3F9A...C41D
  valid for   : 365 day(s)
  backup      : C:\ProgramData\open-cisco-zta\config\identity-backup\1765000000

[+] Installed 3F9A...C41D into LocalMachine\MY
```

---

### 4. `sync`

Trigger an immediate policy synchronization request to the Cisco ZTNA cloud proxy to download updated routing rules and proxy configurations.

```bash
open-cisco-zta sync [OPTIONS]
```

#### Options & Flags

| Flag / Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `-c, --config-dir <PATH>` | Path | `~/.config/open-cisco-zta` | Custom configuration directory path. |

#### Examples

```bash
# Trigger an immediate manual sync:
open-cisco-zta sync
```

---

### 5. `tpm-create-key`

Windows only. Create a TPM-resident ECDSA P-256 key under Duo's deterministic storage primary and write the pair in Duo computer-key format (`privatekey-*` / `publickey-*`). Used to bootstrap DHA device registration on machines that never installed the official client. See [tpm-computer-key.md](tpm-computer-key.md) — DHA accepts the key, but ACME still refuses certificate issuance for a device without an official enrollment.

```bash
open-cisco-zta tpm-create-key [OPTIONS]
```

#### Options & Flags

| Flag / Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--out-dir <PATH>` | Path | `C:\ProgramData\Duo\Keys` | Directory to write `privatekey-<suffix>` / `publickey-<suffix>`. |
| `--suffix <NAME>` | String | current Unix timestamp | File-name suffix. |
| `--force` | Flag | `false` | Overwrite existing files. |
| `--sign-test` | Flag | `false` | Load the new key back into the TPM and sign a test message. |

#### Examples

```powershell
# Create a key pair and verify it can sign:
open-cisco-zta tpm-create-key --sign-test
```

---

### 6. `reauth`

Re-authenticate the ZTNA proxy after a `407 Proxy Authentication Required`. Opens the URL recorded from the last 407 in a dedicated Chromium browser profile, waits for the `AUTHCODE_SSO_JWT` cookie to carry an `authorization_code` claim, exchanges it over the device mTLS identity, and writes the session token where the running service picks it up within seconds.

Runs on Windows, macOS, and Linux wherever a Chromium-family browser is installed (`control::browser::detect_browser` looks for the macOS app bundles, Windows standard paths, and PATH); on a machine without one, or when `--no-browser` is passed, it falls back to the manual paste path (`auth`).

The profile directory is reused across runs so the IdP session usually survives and later logins skip the password form (`%LOCALAPPDATA%\open-cisco-zta\browser` on Windows, `$TMPDIR/open-cisco-zta-browser` elsewhere).

```bash
open-cisco-zta reauth [OPTIONS]
```

#### Options & Flags

| Flag / Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--timeout <SECONDS>` | Integer | `600` | How long to wait for the browser SSO to finish. |
| `--no-browser` | Flag | `false` | Skip the browser and paste the cookie manually (same as `auth`). |
| `--token-file <PATH>` | Path | *None* | Read the cookie from a file instead of the browser. |

#### Examples

```powershell
# Preferred: complete SSO in the window that opens
open-cisco-zta -c "C:\ProgramData\open-cisco-zta\config" reauth

# Fallback: print the URL and paste the cookie
open-cisco-zta -c "C:\ProgramData\open-cisco-zta\config" reauth --no-browser
```

---

### 7. `token-grant`

Diagnostic experiment (Windows only). Sends a token request to the ZTNA token endpoint over the device mTLS identity with a **grant type you choose**, and prints the HTTP status plus the endpoint's answer. It never stores or uses the returned token.

Why it exists: the normal exchange is `authorization_code`, which needs a browser leg to produce the code. If the endpoint also honoured `client_credentials` for the device certificate, renewal would no longer depend on a `407` at all. This command answers that question in one run instead of by speculation.

```bash
open-cisco-zta token-grant [OPTIONS]
```

#### Options & Flags

| Flag / Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--grant <TYPE>` | String | `client_credentials` | OAuth2 `grant_type` to attempt. |
| `--code <VALUE>` | String | *None* | Required when `--grant authorization_code`. |
| `--host <HOST>` | String | from the stored 407 challenge | Token endpoint host override. |
| `--path <PATH>` | String | from the stored 407 challenge | Token endpoint path override. |

#### Reading the result

| Answer | Meaning |
| :--- | :--- |
| `200` with `access_token` | Browser-free renewal is possible; a `407` need not be the trigger. |
| `400 unsupported_grant_type` | That grant is closed; keep `407`/`authorization_code`. |
| `400 invalid_grant` / `invalid_client` | The grant exists but rejects a device-only request. |
| TLS handshake failure | The identity/certificate path is broken (check `status`). |

#### Example

```powershell
open-cisco-zta -c "C:\ProgramData\open-cisco-zta\config" token-grant --grant client_credentials
```

---

### `pause` / `unpause` / `pause-status`

Per-`proxy_config` pause, matching the official agent's semantics: a pause is
time-boxed and expires on its own, a config with `pausable = false` refuses
user pauses, and a pause from a higher-priority source (`mdm`, `policy`,
`captive-portal`) cannot be overridden or cleared by the CLI.

```bash
open-cisco-zta pause [--config <ID>] [--duration <SECS>] [--reason <TEXT>]
open-cisco-zta unpause [--config <ID>]
open-cisco-zta pause-status
```

| Flag / Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--config <ID>` | String | the only config, if there is exactly one | Proxy config to act on. Refuses to guess when the policy has several. |
| `--duration <SECS>` | u64 | policy `max_pause_duration_s` | Pause length, clamped to the per-config cap and the `global_settings.max_pause_duration_s` ceiling. |
| `--reason <TEXT>` | String | `manual pause` | Reason shown in `pause-status` and logs. |

The CLI always records a `user` pause, and `unpause` only clears `user` pauses;
a pause owned by the captive portal, MDM or policy lifts itself when its
condition clears.

Pause state lives in `pause_state.json` in the config directory, so it survives
a restart rather than silently unpausing.

```bash
# Pause all corporate traffic for an hour
open-cisco-zta pause --duration 3600 --reason "testing without ZTNA"

# Pause one specific headend
open-cisco-zta pause --config 7f3c... --duration 600

open-cisco-zta unpause --config 7f3c...
open-cisco-zta pause-status
```

---

### `reenroll`

Clears the local identity material and runs the normal enrollment flow again.

```bash
open-cisco-zta reenroll [OPTIONS]
```

| Flag / Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--token <JWT>` | String | — | Pass the SSO JWT directly instead of launching a browser. |
| `--os-profile <PROFILE>` | String | `auto` | OS posture profile used during enrollment. |
| `--allow-root` | Flag | `false` | Permit enrollment under root/sudo (normally blocked). |
| `--dry-run` | Flag | `false` | Print what would be removed without changing anything. |

What it removes: `client_cert.pem`, `client_key.pem`, `*_renewed.pem`,
`acme_account.json`, plus any pause state. The **Windows certificate-store
identity is never touched** — it belongs to the official client.

```bash
open-cisco-zta reenroll --dry-run
open-cisco-zta reenroll
```

---

### `diag-export`

Bundles everything a support engineer asks for into a single JSON file:
`environment`, `status` (structured), `block_alerts`, `flow_counters`,
`pause_state`, the tail of the flow log, and the tails of the two most recent
`.log` files.

```bash
open-cisco-zta diag-export [OPTIONS]
```

| Flag / Option | Type | Default | Description |
| :--- | :--- | :--- | :--- |
| `--output <PATH>` | Path | `<config-dir>/diag-export-<unix>.json` | Where to write the bundle. |
| `--flowlog-bytes <N>` | u64 | `2097152` | How many bytes of the flow-log tail to include. |
| `--log-tail-lines <N>` | usize | `200` | Lines of each recent `.log` file (`0` disables). |

The bundle contains **no private keys, tokens or enrollment cookies**, so it
can be attached to a ticket as-is. It is deliberately plain JSON rather than a
tar.gz: no new dependency, and it diffs readably.

```bash
open-cisco-zta diag-export --output /tmp/ztna-diag.json
jq '.flow_log | group_by(.verdict) | map({v: .[0].verdict, n: length})' /tmp/ztna-diag.json
```

---

### Experimental / debug subcommands

These subcommands drive the enrollment protocol one step at a time or probe a
server endpoint. They are **hidden from `--help`** (kept out of the supported
surface) but remain callable by name for reverse-engineering and diagnostics;
they are not required for normal operation. Every one of them is
`#[command(hide = true)]` in `src/cli.rs`.

| Subcommand | Purpose |
| :--- | :--- |
| `dev-reg [--reuse-id]` | Replay the Umbrella device registration (DevReg) using `sso_jwt.txt` + `dpop_key.pem`; not idempotent — each call without `--reuse-id` mints a new device id. |
| `dha-init` | Re-run `dhaEnrollInit` with persisted credentials; stage 1 of the manual enrollment flow. |
| `dha-register [--reg-sig <mode>]` | Stage 2: Duo-side device registration (`registration/complete`) with the TPM computer key. |
| `dha-done [--jwt <path>] …` | Stage 3: send the `dhaEnrollDone` completion notification and obtain the done JWT. |
| `acme [--reg-sig-key <KEY>]` | Run the ACME certificate issuance from the persisted done JWT. |
| `acme-renew …` | Run the `ztna-c-renew` renewal flow with the official client certificate key. |
| `acme-install [--dry-run]` | Install a renewed pair into `LocalMachine\MY` with backup and rollback (Windows). |
| `posture-post [--device-id <ID>]` | Send a single DHA posture attestation POST. |
| `token-grant [--grant <TYPE>]` | Probe the ZTNA token endpoint with an arbitrary OAuth2 grant (read-only experiment). |
| `acme-create-key` | Create the persisted CNG/TPM ACME account key (Windows). |

The staged flow they implement is described in [dha-staged-enrollment.md](dha-staged-enrollment.md).
`enroll` runs the same protocol end to end; use these when something fails
mid-way and you want to isolate the step.

---

## 🌐 Environment Variables

> **Naming (r1+)**: every runtime knob is `ZTA_*`. The earlier
> `OPEN_CISCO_ZTA_*` and `OCZ_*` spellings were **removed** — a machine that
> still exports one of them silently falls back to the default, with no error.
> Migration is mechanical: drop the old prefix, keep the suffix, prepend
> `ZTA_` (`OPEN_CISCO_ZTA_CONFIG_DIR` → `ZTA_CONFIG_DIR`, `OCZ_AUTO_RENEW` →
> `ZTA_AUTO_RENEW`, `OCZ_ACME_CSR_KEY` → `ZTA_ACME_CSR_KEY`). Service
> environments written by `install.ps1` already use `ZTA_POSTURE_*` and need no
> change.

| Variable | Description |
| :--- | :--- |
| `ZTA_CONFIG_DIR` | Overrides the base configuration directory path. Evaluated after `--config-dir` (CLI flag takes precedence) but before default OS paths. Commonly used in systemd service drop-ins. |
| `ZTA_NO_UPDATE_CHECK` | Set to `1` or `true` to disable background release update checks. |
| `ZTA_AUTO_REAUTH` | Default on. On a proxy `407`, the daemon launches `reauth` in the logged-on user's session so the SSO cookie is captured without a manual command (Windows hands off to the interactive session via `WTSQueryUserToken`; macOS and Linux spawn the child directly, which assumes `run` is in a session that has a desktop). Set to `0`/`false`/`off` for the old manual-only behaviour (the log still prints the three steps). |
| `ZTA_REAUTH_MARGIN_MINS` | Lead time in minutes before the **session** deadline at which a refresh fires (default `60`, an hour before the 24 h cliff so a human-paced Duo approval can complete before expiry; failures back off 5/10/20/30 min and keep retrying instead of giving up). After each verified auth the next refresh is scheduled from the token's `data.time-of-authn` claim plus 24 hours, minus this margin — no fixed interval. The `exp` claim is not the clock: Cisco issues `exp` about a year out while the proxy session dies at 24h from `time-of-authn` (measured: last success 21:09, first 407 21:15, `time-of-authn` the previous day 21:14). Scheduling off `exp` parked the refresh a year away and let a live-looking token expire unnoticed. `exp` is used only as a fallback when the token carries no `time-of-authn`; with neither claim the refresh stays strictly reactive (407-driven). |
| `ZTA_AUTO_REAUTH_PROBE` | `host:port` authority used to verify a refresh before it counts as success (default: the same FQDN-include target the session keepalive uses). The IdP exchange returning `200` only proves a token was issued, not that the proxy accepts it — six consecutive exchanges once returned tokens the proxy had already rejected while each was recorded as a success. On probe failure the attempt is counted as failed and enters the normal backoff. Set to an empty value to disable verification. |
| `ZTA_REPLAY_HOLD_SECS` | How long a request that hit a proxy `407` is held while the auto-reauth supervisor fetches a fresh token, after which the same request is replayed transparently (default `90`, covering the observed full browser re-auth). `0` disables holding — the request fails immediately as in older builds. Only effective when `ZTA_AUTO_REAUTH` is on. |
| `ZTA_FLOWLOG` | Set to `1`/`true` to enable the JSONL flow log. Default off: it is a debugging aid, not something to leave on for every user. `status` reports counters and the log path either way. |
| `ZTA_FLOWLOG_DIR` | Override the flow-log directory (default `<config-dir>/flowlog`). Rotates at 32 MiB, three generations. |
| `CI` | When set to `1` or `true`, automatically disables release update checks. |
| `SUDO_USER` | On Linux, inspected when running under `sudo` to determine the user's home configuration directory. |
| `RUST_LOG` | Controls tracing log verbosity (e.g., `info`, `debug`, `trace`, `open_cisco_zta=debug`). |
| `ZTA_ACME_CSR_KEY` | PEM path. Build the first-issuance CSR from this existing key instead of a fresh P-256 key. Diagnostic parity check only. |
| `ZTA_ACME_ACCOUNT_KEY` | PEM path. Sign ACME JWS with this account key instead of an ephemeral key. |
| `ZTA_ACME_ACCOUNT_CNG` | Windows only. CNG container name for the ACME account key (official `GetAccountPubKey` parity). Overrides `ZTA_ACME_ACCOUNT_KEY`. |
| `ZTA_ACME_ACCOUNT_CNG_PROVIDER` | CNG provider paired with `ZTA_ACME_ACCOUNT_CNG`; defaults to `Microsoft Platform Crypto Provider`. |
| `ZTA_ACME_ACCOUNT_ONLY_EXISTING` | Probe `newAccount` with `onlyReturnExisting` instead of creating a new account. |
| `ZTA_SAN_DHAID` | Override the `urn:cisco:sse:dhaid` identifier used in the ACME order. |
| `ZTA_SAN_MAP_FILE` | JSON file that completely replaces the ACME SAN map before order submission. |
| `ZTA_OS_NAME` / `ZTA_OS_VERSION` / `ZTA_OS_ARCH` / `ZTA_OS_PLATFORM` / `ZTA_CLIENT_PLATFORM` | macOS profile only. Diagnostic overrides for the `acidex` OS fields during enrollment debugging; defaults are the detected macOS values. |
| `ZTA_REG_SIG_MODE` | `dha` (default) or `ksp` for Duo `registration/complete` signature parity. |
| `ZTA_POSTURE_SIGN_MODE` | Posture report signing mode: `tpm` (in-process TBS), `subprocess` (duosign.exe), `auto` (default, TPM then external), or `software` (plaintext P-256 PEM signing for hosts without a TPM, e.g. cloud VMs). |
| `ZTA_POSTURE_PRIVKEY_PEM` | Required for `ZTA_POSTURE_SIGN_MODE=software`. Path to a PKCS#8 PEM P-256 private key; must be the private half of the server-registered device public key. Convert a SEC1 key with `openssl pkcs8 -topk8 -nocrypt` first. |
| `ZTA_POSTURE_PRIVKEY` / `ZTA_POSTURE_PUBKEY` | TPM key-blob paths (default: auto-discovered under `C:\ProgramData\open-cisco-zta\posture-keys`, then `C:\ProgramData\Duo\Keys`). Not used in `software` mode. |
