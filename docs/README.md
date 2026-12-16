# open-cisco-zta Documentation

Welcome to the internal technical documentation for **open-cisco-zta**, an open-source, high-performance client for **Cisco Secure Access ZTNA (Zero Trust Network Access)** written in **Rust**.

This documentation provides an in-depth reference for architects, developers, security engineers, and advanced users who want to understand the system design, protocol invariants, and operational details of the project.

---

## 📚 Documentation Index

| Document | Description |
| :--- | :--- |
| **[Architecture & Technical Principles](architecture.md)** | Comprehensive breakdown of system architecture, control plane, data plane multiplexing, cryptography, networking, and posture engine. |
| **[Key Features & Capabilities](features.md)** | Detailed overview of all features, including transparent TUN mode, userspace SOCKS5h proxy, and OS posture spoofing. |
| **[CLI Reference](cli-reference.md)** | Full command-line reference for all subcommands (`enroll`, `run`, `status`, `sync`, `pause`, `reenroll`, `diag-export`), flags, arguments, and environment variables. |
| **[Configuration & State Persistence](configuration.md)** | Layout of configuration directories across Linux and Windows, file formats, and JSON schemas. |
| **[Enrollment & Authentication Deep-Dive](enrollment.md)** | Step-by-step lifecycle of client enrollment: RFC 9449 DPoP, browser SSO cookie capture, Cisco Umbrella device registration, and custom ACME certificate issuance. |
| **[DHA Staged Enrollment Notes](dha-staged-enrollment.md)** | Running the DHA stages one at a time (`dha-init` → `dha-register` → `dha-done` → `acme`): the two-stage JWT scope layering, the three distinct signing keys, single-use txid sessions, and which `rejectedIdentifier` hypotheses are already closed. |
| **[Self-created TPM Computer Key](tpm-computer-key.md)** | Phase-3 result: the client can create Duo's SSE computer key in the local TPM; DHA accepts it, ACME still rejects certificate issuance for brand-new devices. |
| **[Official Client ACME Reverse-Engineering](official-client-acme-reverse.md)** | Static analysis of Cisco Secure Client 5.1.20's `csc_zta_agent.exe`: the three challenge types (`ztna-jwt`, `ztna-renew`, `ztna-c-renew`), how `AcmeEnroller::HandleChallenge` dispatches them, and why the renewal path (which signs with the existing certificate key) is worth aligning with. |
| **[Packaging: PowerShell Traps](packaging-powershell-traps.md)** | Why `$ErrorActionPreference = 'Stop'` plus `2>&1` made the installer abort at `nssm stop` with an error that blamed nssm, and the three rules that fix it (relax per call, judge by exit code, keep the output for diagnostics). Also records the `sc.exe` blacklist workaround used to finish the service registration on this host. |
| **[Posture 400: identity generation, not signatures](posture-400-identity-generation.md)** | A measured trace of `400 INVALID_BASE64_PAYLOAD` after a service-form install: what was ruled out (clock, replay window, self-test key, device id), and what remains — `done_jwt.txt` belongs to an earlier enrollment generation while the cert, key pair and payload all belong to the current one. Includes the observable consequence: `compliance_issue` on the gated resource while everything else returns 200. |
| **[macOS: how the client reports its device identity](macos-device-id-report.md)** | Static analysis of the official macOS package (dmg → HFS+ → xar → cpio → Mach-O). The registration id is `AnyConnectDeviceID::GetDeviceUniqueIDHash` — SHA-1 over `IOPlatformUUID` from IOKit — sent as `client_generated_id`, so a new implementation always produces a new device id. The posture body is a separate boost::json document carrying `hardware_serial`, `udid`, `global_udid` and `te_machine_id` in plaintext. Also records why `DHA unsupported OS` cannot be fixed client-side: the macOS agent has no local posture checkers at all. |
| **[macOS: reusing a TPM identity remotely](macos-remote-identity.md)** | `cert_source = "remote"`: the Mac keeps the certificate chain but delegates TLS `CertificateVerify` signatures to the Windows TPM/CNG key over SSH. Covers the frame protocol, the verified prerequisites (key ACL, thumbprint selection), why posture stays on the key host, and the failure modes. This is the only client-side path when macOS is rejected at DHA/ACME. |
| **[Data-Plane Troubleshooting (407 / 403)](proxy-troubleshooting.md)** | Why "site won't open" has to be split into four layers before anyone touches code: reachability, system proxy, control-plane token, and policy. Includes the trap that an expired SSO token surfaces to `curl` as a **timeout** rather than a `407`, why `auto_reauth` reports "no interactive user session" on a host that clearly has one, and the two real defects found along the way. |
| **[mTLS: the missing intermediate CA (`UnknownCA`)](tls-intermediate-ca-missing.md)** | Every mTLS connection fails with `received fatal alert: UnknownCA` while the certificate itself is valid and unexpired — `client_cert_chain()` sends the leaf alone because its issuer is gone from `LocalMachine\CA`. Records how the alert direction tells this apart from "we reject their certificate", how the leaf's own AIA extension yields the intermediate (verify AKI == SKI before importing), the `sync` → `reauth` order that proves the fix without a restart, and why `403 compliance_issue` is a separate problem that appears only after the chain is repaired. |
| **[Proxy session keepalive](proxy-session-keepalive.md)** | The background loop that renews the proxy posture-cookie session so an idle client is not judged offline after ~15 min: `ZTA_KEEPALIVE_AUTHORITY` / `_SECS` / `_DISABLE`, how `keepalive_authority()` picks the target without any health check, and the measured failure mode where the first exact FQDN is refused for the device (101/101 `403` while sibling targets returned `200`). Also records why that is a lost safety net rather than a proven outage, and that `normalize_authority()` accepts only `host[:port]` — it strips any explicit port to `:443` and does not parse URLs. |

---

## 🧭 Project Highlights & Invariants

- **Clean-Room Implementation:** Implemented from scratch without proprietary Cisco binaries, drivers, or kernel daemons.
- **Strict Protocol Compliance:** Enforces Cisco-specific protocol extensions (RFC 9449 DPoP composite headers, custom ACME `ZtnaUriList` and `ztna-jwt` challenges, RFC 9298 MASQUE `CONNECT-UDP` encapsulation).
- **Userspace Networking:** Provides transparent system-wide tunneling via Linux/Windows TUN and a userspace TCP/IP stack (`netstack-smoltcp`), as well as an unprivileged SOCKS5h proxy on both Linux and Windows.
- **Privacy & Isolation:** Corporate DNS traffic is handled via synthetic Fake-IPs (`198.18.0.0/15` for IPv4, `fd00:64::/96` for IPv6) with zero leakage of corporate domain queries to upstream resolvers. Non-corporate traffic is untouched, or resolved over DoH when configured.
