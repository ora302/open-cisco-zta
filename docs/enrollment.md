# Client Enrollment & Authentication Deep-Dive

This document details the complete end-to-end enrollment lifecycle, browser SSO authentication, RFC 9449 DPoP proofs, and custom ACME v2 certificate issuance in **open-cisco-zta**.

---

## 🔄 Enrollment Flow Overview

Client enrollment binds a local machine to a Cisco Secure Access tenant. It executes in six distinct phases:

```mermaid
sequenceDiagram
    autonumber
    actor User as User / Browser
    participant Client as open-cisco-zta
    participant Bootstrap as Cisco Bootstrap<br/>(enroll.ztna.sse.cisco.com)
    participant SSO as Identity Provider<br/>(Okta / Azure AD / Ping)
    participant Umbrella as Cisco Umbrella API<br/>(devices.api.umbrella.com)
    participant DHA as Cisco DHA Endpoint<br/>(dha.ztna.sse.cisco.com)
    participant ACME as Cisco ACME CA<br/>(prod.acme.sse.cisco.com)
    participant Proxy as Cisco Cloud Proxy<br/>(proxy-*.zpc.sse.cisco.com)

    Note over Client,Bootstrap: Phase 1: Bootstrap Initialization
    Client->>Bootstrap: POST /enrollInit (choice_id + DPoP proof)
    Bootstrap-->>Client: 200 OK (sso-begin-url, sso-end-url, dha_base_url)

    Note over Client,SSO: Phase 2: Browser SSO & Cookie Interception
    Client->>User: Launch browser with Chrome DevTools Protocol (CDP)
    User->>SSO: Authenticate (Password, MFA, WebAuthn)
    SSO-->>User: Redirect to sso-end-url with elb-sso-jwt cookie
    Client->>User: Intercept elb-sso-jwt cookie via WebSocket CDP

    Note over Client,Umbrella: Phase 3: Device Registration
    Client->>Umbrella: POST dev_reg_url (DPoP ath+body_hash, Auth: DPOP <sso>, Bearer <sso>)
    Umbrella-->>Client: 200 OK (DR_JWT, ztna_device_id)

    Note over Client,DHA: Phase 4: DHA Posture Registration
    Client->>DHA: POST dha_reg_url (acidex posture + Auth: DPOP <sso>, DPOP <dr_jwt>)
    DHA-->>Client: 200 OK (DHA_ENROLL_DONE_JWT with ACME URIs)

    Note over Client,ACME: Phase 5: ACME Certificate Issuance
    Client->>ACME: POST /newOrder (ZtnaUriList identifier)
    ACME-->>Client: 201 Created (authz URL + finalize URL)
    Client->>ACME: POST authz (Answer ztna-jwt challenge with DPoP proof)
    ACME-->>Client: 200 OK (Challenge valid)
    Client->>ACME: POST finalize (CSR with SAN URIs)
    ACME-->>Client: 200 OK (Download signed mTLS certificate chain)

    Note over Client,Proxy: Phase 6: Initial ConfigSync & Storage
    Client->>Proxy: POST /.well-known/zta-config/cisco/v2 (mTLS HTTP/1.1)
    Proxy-->>Client: 200 OK (Routing rules & ETag)
    Client->>Client: Save enrollment.json, ztna_config.json, certs to disk
```

---

## 🛠️ Step-by-Step Breakdown

### Phase 1: Bootstrap Initialization

1. The client instantiates an ephemeral ECDSA P-256 private key for RFC 9449 DPoP proofs.
2. It sends an HTTP `POST` request to `https://enroll.ztna.sse.cisco.com/enrollInit`:
   ```json
   {
     "type": "CiscoSecureAccess",
     "choice_id": "cisco-secure-access/default"
   }
   ```
3. The request includes a `Dpop` header signed over the POST URI.
4. The server returns:
   - `sso-begin-url`: Corporate IdP authentication entry URL.
   - `sso-end-url`: Redirect landing URL indicating successful login.
   - `dha_base_url`: Base URL for subsequent posture registration.

---

### Phase 2: Browser SSO Authentication & Cookie Capture

To eliminate manual token extraction:
1. `open-cisco-zta` detects installed Chromium browsers (Edge, Chrome, Brave, Chromium), including the macOS application bundles (`/Applications/Google Chrome.app`, `/Applications/Microsoft Edge.app`, …).
2. It spawns the browser with an ephemeral profile directory and flags:
   - `--remote-debugging-port=<free port>`
   - `--user-data-dir=<temp_dir>`
   - `--no-first-run --no-default-browser-check`
3. A local background task opens the DevTools Protocol (CDP) WebSocket. The WebSocket client is built into the binary (a minimal RFC 6455 implementation over loopback TCP), so no Python runtime or third-party package is required — which is what makes automated enrollment work on a stock macOS install.
4. It calls `Network.getCookies` on the active page until the `elb-sso-jwt` cookie appears.
5. When the user completes authentication in their browser, the cookie is captured automatically and the temporary browser process is terminated.
6. The JWT payload is parsed to extract user identity (`urn:cisco:sse:userid`), tenant organization ID (`urn:cisco:sse:orgid`), and API endpoints.

> [!NOTE]
> **Manual Fallback:** If browser automation fails (for example Safari is the only browser installed, or the DevTools endpoint is blocked), the client re-opens the SSO URL in your default browser and prompts you to paste the `elb-sso-jwt` token manually. You can also pass it directly using `open-cisco-zta enroll --token <jwt>`. `open-cisco-zta` uses `open` on macOS, `start` on Windows, and `xdg-open` elsewhere.

---

### Phase 3: Device Registration

The client registers its hardware identity with Cisco Umbrella:
1. A persistent client hardware identifier is generated (stored in `machine_id`).
2. The client sends a `POST` request to `dev_reg_url`:
   ```json
   {
     "client_generated_id": "<machine_id>",
     "module_type_id": 57,
     "module_independent_device_id": "<machine_id>"
   }
   ```
3. **Composite Authorization Header:**
   ```http
   Authorization: DPOP <sso_jwt>, Bearer <sso_jwt>
   ```
4. **DPoP Proof:**
   The `Dpop` header contains an ES256 proof embedding both:
   - `ath`: Base64URL-encoded SHA-256 of the `sso_jwt`.
   - `body_hash`: Base64URL-encoded SHA-256 of the JSON request body.
5. The endpoint returns the Device Registration JWT (`dr_jwt`) and assigns the official `ztna_device_id`.

---

### Phase 4: DHA Posture Registration

1. The client constructs the device posture payload (`AcidexPayload`), honoring the `--os-profile` flag (`auto`, `linux`, `windows`, `macos`).
2. An EC P-256 key (`dha_enroll_pubkey`) is generated once and persisted as `dha_dpop_key.pem`; re-enrollment reuses it because the server derives the device IDs from this public key.
3. The client sends a `POST` request to `dha_reg_url`:
   ```json
   {
     "acidex": { ... },
     "dha_enroll_pubkey": "-----BEGIN PUBLIC KEY-----\n..."
   }
   ```
4. **Composite Authorization Header:**
   ```http
   Authorization: DPOP <sso_jwt>, DPOP <dr_jwt>
   ```
5. **Dual-Token DPoP Proof:**
   The `Dpop` proof embeds `elb_ath` (hash of `sso_jwt`), `dr_ath` (hash of `dr_jwt`), and `body_hash`.
6. A completed enrollment returns `DHA_ENROLL_DONE_JWT`, which contains the authoritative ACME identity URIs and serves as the bearer token for the ACME challenge.
7. If the response is `dha-enroll-init-jwt`, the device still needs Duo's `registration/complete`. `enroll` accepts the init JWT and runs the staged flow automatically: Duo registration (TPM computer key on Windows, a persisted software P-256 key elsewhere), `dhaEnrollDone`, then ACME.
   - The tenant's DHA service may reject an OS profile outright with `HTTP 400 unsupported OS` before any of this. On macOS the native profile must send the exact official vocabulary recovered from `ZtnaClientInfoRetriever` / `OsInfoRetriever` (`client.platform=mac-arm` or `mac-intel`, `client.version=5.1.20.7023`, `os.name=Mac OS X`, `os.platform=darwin`, `os.arch=arm64`); the earlier `macOS` / `aarch64` / `mac-aarch64` spelling was rejected. Use `--os-profile macos` (the default on a Mac). `--os-profile windows` remains a diagnostic spoof only and is not the supported native macOS path.

---

### Phase 5: ACME Certificate Issuance (RFC 8555 + Cisco Extensions)

1. The client generates an EC P-256 private key and Certificate Signing Request (CSR):
   - CommonName: `urn:cisco:sse:ztna:deviceid:<device_id>`
   - Subject Alternative Names (SANs): Encoded as `SanType::URI` for org ID, user ID, and device ID.
2. **Order Submission:**
   - Connects to Cisco ACME directory (`prod.acme.sse.cisco.com`).
   - Submits a new certificate order with a custom identifier type:
     - `type: "ZtnaUriList"`
     - `value`: Base64URL-encoded deterministically sorted JSON map of SAN URIs.
3. **Challenge Validation (`ztna-jwt`):**
   - Cisco's ACME server issues a custom challenge with `type == "ztna-jwt"`.
   - The client answers the challenge with `POST {}` accompanied by:
     - `Authorization: DPoP <dha_enroll_done_jwt>`
     - `Dpop: <proof>`
4. **Order Finalization:**
   - The client posts the DER-encoded CSR to the order finalize URL.
   - It polls until order status transitions to `valid`.
   - It downloads the intermediate CA-signed mTLS client certificate chain and saves it to `client_cert.pem`.

---

### Phase 6: Initial Synchronization & Persistence

1. Connects to `config_sync_url` over mTLS using HTTP/1.1.
2. Posts posture data to retrieve the initial routing policy (`ztna_config.json`) and caching ETag.
3. Persists all credentials, identifiers, and keys to `enrollment.json` only after the certificate was issued and written; a failed issuance leaves any existing enrollment untouched.

---

## 🔒 Privilege & Safety Guidelines

### Why `enroll` Should Run Without `sudo`
- **Desktop Browser Session Isolation:** Running `sudo open-cisco-zta enroll` attempts to spawn Chrome/Edge inside the root user's desktop environment, which fails on modern Linux systems due to sandbox and X11/Wayland display permissions.
- **File Ownership:** Enrolling under root creates files owned by `root:root` in `/root/.config/open-cisco-zta`, preventing regular user tools or scripts from accessing them.
- **Safety Check:** `check_enroll_privileges()` detects root execution and safely aborts with an explanation.

### Headless Server Enrollment
If you are enrolling on a remote headless Linux server without a GUI:
```bash
sudo open-cisco-zta enroll --allow-root
```
You can then pass an SSO JWT token acquired on your workstation:
```bash
sudo open-cisco-zta enroll --allow-root --token "<JWT>"
```
