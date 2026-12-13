# DHA Staged Enrollment Notes

Operational notes for running the DHA (Device Health Attestation) enrollment
one stage at a time, instead of the single-shot `enroll`. This is the path to
use when something fails mid-flow and you need to see which stage breaks.

Everything below was established by running the flow against production on
Windows, with **no Duo Desktop installed**.

---

## Why the staged path exists

`enroll` runs bootstrap → SSO → device registration → DHA → ACME in one go and
bails on the first problem. That is correct for end users but useless for
diagnosis: a failure at ACME looks the same whether the token was wrong, the
key was wrong, or the identifier was refused.

The staged commands expose each hop:

| Command | What it does | What it leaves on disk |
|---|---|---|
| `dha-init` | `POST dhaEnrollInit` | `init_jwt.txt` (init JWT); `dha_dpop_key.pem` only on the first run, or with `--new-key` |
| `dha-register` | `POST /registration/complete` (Duo side) | — (server-side device record) |
| `dha-done` | `POST dhaEnrollDone` | `done_jwt.txt`, `dha_done_response.txt` |
| `acme` | ACME order → challenge → finalize | `client_cert.pem`, `client_key.pem` |

Each step reads the previous step's file, so a failure is always attributable
to exactly one hop.

---

## The two-stage JWT design — not a permission failure

The first surprise: `dhaEnrollInit` answers with

```
sse-enroll-jwt-type: dha-enroll-init-jwt
```

and the token carries only

```
scope: sse.ztna.duo.enroll.init:write sse.ztna.elb.dha.enroll.done:write
```

It is easy to read that as "my SSO token lacks the scope to finish enrollment".
It does not. This is deliberate layering:

```mermaid
flowchart LR
    A["SSO JWT<br/>elb-sso-jwt"] -->|"scope:<br/>sse.ztna.elb.dha.enroll.init:write"| B["dhaEnrollInit"]
    B -->|"returns"| C["INIT JWT<br/>scope:<br/>duo.enroll.init:write<br/>elb.dha.enroll.done:write"]
    C -->|"authorizes"| D["registration/complete<br/>(Duo device record)"]
    C -->|"authorizes"| E["dhaEnrollDone"]
    E -->|"returns"| F["DONE JWT<br/>scope:<br/>sse.ztna.cert.enroll:write"]
    F -->|"DPoP bearer"| G["ACME"]
```

The SSO token only has to be allowed to *start*. The init JWT is what carries
the authority to finish, and the done JWT is what carries the authority to get
a certificate. Each credential is narrower than the last and scoped to one job.

`register_dha_with_pubkey` deliberately refuses an init reply so the one-shot
`enroll` cannot silently continue without a done JWT. `dha-init` uses
`register_dha_init_token` instead, which returns the token *and* the JWT type
so the operator sees what arrived.

The init JWT also carries `duo_enrollment_token` — the txid. Note it is a
**top-level claim**, not an entry under `identifiers`.

---

## Three keys, three jobs

This is the part that costs the most time. There are three distinct signing
keys in play and picking the wrong one produces errors that read like
corruption rather than like "wrong key".

| Purpose | Key | Matches claim |
|---|---|---|
| `registration_signature` | `dha_dpop_key.pem` | `dha_pub_key_hash` |
| enroll identity | `dpop_key.pem` | `enroll_pub_key_hash` |
| `device_signature` | TPM computer key (`zo-selftest-…`) | — |

`dha-register --reg-sig` defaults to `ksp`, which signs with the **enroll**
key. That is wrong for `registration/complete` and the server says so in a way
that does not mention keys:

```
400 INVALID_BASE64_PAYLOAD: Payload does not match signature
```

Use `--reg-sig dha`. Confirmed working:

```
dha-init                    → dha-enroll-init-jwt, txid <32 hex>
dha-register --reg-sig dha  → registration/complete OK · {"stat": "OK"}
dha-done                    → dha-enroll-done-jwt, scope sse.ztna.cert.enroll:write
```

`jkt_probe` exists to make this diagnosable without guessing. It computes the
RFC 7638 thumbprint of each persisted key and compares it to the claims in the
init JWT:

```
cargo test --features probes --test jkt_probe -- --nocapture
```

```
init jwt enroll_pub_key_hash: z8Wee_FgTG3pa0qSSoK75xH5Xd5iciv5dOP6qObP960
init jwt dha_pub_key_hash   : pc76-hs0Rxa2A8C5_LejC8BzEXXHoch4pbASRHyWq4o
dpop_key.pem       jkt z8Wee… MATCHES (enroll)
dha_dpop_key.pem   jkt pc76-… MATCHES (dha)
```

If a key does not match, stop here — nothing downstream will work.

---

## txid sessions are single use

A failed `registration/complete` consumes the session. Retrying
`dha-register` on the same init JWT returns

```
404 REGISTRATION_PAYLOAD_NOT_FOUND
```

Every attempt needs a fresh `dha-init` first. The same applies after
`dha-done`: the done JWT has a one-hour life, so a long debugging session will
outlive it.

Re-running `dha-init` is cheap and safe because it **reuses** the persisted
`dha_dpop_key.pem` rather than minting a new key. This matters: the server
derives `ztna_device_id` / `duo_device_id` from the submitted
`dha_enroll_pubkey`, so a fresh key per call registers a *new device* every time
and strands the previous one in the tenant. Earlier builds did exactly that —
`register_dha_init_token` called `DpopSigner::new_random()` unconditionally —
and repeated debugging left several orphaned device records behind. Pass
`--new-key` if a fresh identity is genuinely wanted; nothing else should need
it.

---

## Two real defects this path exposed

Both were latent because `enroll` never surfaces them.

### `dha-init` rejected the init JWT

The strict response handler used to treat `dha-enroll-init-jwt` as a failure.
That is wrong for both commands: an init JWT is the staged flow's starting
point. `dha-init` returns it directly, and `enroll` now accepts it too and runs
Duo registration, `dhaEnrollDone`, and ACME in sequence. A genuine failure still
surfaces as a broken token or a rejected `registration/complete`.

### Non-Windows machines have no TPM computer key

`registration/complete` needs a `device_signature` from Duo's SSE computer key.
On Windows that key lives in `C:\ProgramData\Duo\Keys`. Elsewhere there is no
TPM/CNG provider, so `enroll` mints a software P-256 key, persists it as
`duo_computer_key.pem`, and signs the same digest chain —
`SHA256(SHA256(payload))` — with it. The server accepts the registration
(`Duo Device Registration: OK (direct)`), and `dhaEnrollDone` issues a done JWT.

What this does **not** change: ACME first issuance still answers
`rejectedIdentifier` for a device record that has never been officially
enrolled. The software key removes the DHA/Duo blocker, not the CA admission
boundary described below.

### `dha-done` never updated `done_jwt.txt`

It wrote the body to `dha_done_response.txt`, but `acme` reads `done_jwt.txt`.
After a staged run, `acme` therefore used the **previous** device's done JWT.
The symptoms were misleading in two different ways:

* no local key matched the stale `dha_pub_key_hash` →
  `was enrollInit run with the right --pubkey?`
* a stale key still matched → ACME was submitted with the *old* device's
  identifiers, and the server refused them

Neither message says "you are using yesterday's token". `dha-done` now writes
`done_jwt.txt` on success, guarded on the body really being a three-segment
JWT so an error page can never overwrite a good token.

### The reader was just as quiet

Fixing the writer was only half of it. `acme` read the file with a bare
`read_to_string` and then indexed the claims with `unwrap_or("")`, so a bad
file produced a *degraded request* rather than an error: an empty or truncated
body decoded to an empty claim set, `device_id` became the literal string
`"unknown"`, and that string went out as a certificate order. A token with no
`exp` was treated as good indefinitely.

All ACME entry points now go through one validator that checks shape, claims
and identity, and refuses an expired token unless the caller explicitly asks
for tolerance (the posture path only needs the identity). Every run also
states which token it picked up:

```
  done-jwt: device 1000000028e96861 | expires in 27m | exp 1796901210
```

That one line would have ended the earlier investigation in seconds.

---

## `rejectedIdentifier` at the challenge step

> ⚠️ **2026-12-14 修订：本节原有的「server-side issuance policy，不是客户端 bug」判断已撤回。**
>
> 官方客户端在同一租户、同一台 Windows 上**持续签发成功**，三条独立证据：
> `ZtaGuardian\guardian.log` 里 `expires` 从 `2026-12-27` 推到 `2026-12-30`（一次续期），
> 现存证书 `A2491960…` 由 `PROD Internal ZTNA Sub CA 1 pca` 于 12-07 签发、到期 2027-01-11，
> 以及 12-14 重装官方 agent 后 mTLS 配置同步 200。
>
> **该 CA 对本租户是开放的。** 我们拿不到证书的真因是身份错配：
> `done_jwt.txt` 里的设备（服务端在 `dhaEnrollInit` 时分配的新 ID）与本地签名密钥所属设备不是同一台，
> 因为 `dhaEnrollInit` 的请求体只有 `{"acidex", "dha_enroll_pubkey"}`，没有任何字段能声明「我是既有设备」。
>
> 完整取证见 `official-client-acme-reverse.md` §5.1.0。
>
> **不要再把 `rejectedIdentifier` 当作「服务端策略、此路不通」的依据。** 下面的排除表仍有效
> （它确实排除了若干构造因素），但它推导出的结论是错的。

The order is accepted; the challenge answer is refused:

```
[ACME 4/5] Answering ZTNA challenge with DPoP proof...
[ACME problem] {"type":"urn:ietf:params:acme:error:rejectedIdentifier",
                "detail":"The server will not issue certificates for the identifier"}
```

What has been ruled out:

| Hypothesis | Test | Result |
|---|---|---|
| A claim is missing from the JWT | Decoded init, DR and done JWTs | All six URNs present and mutually consistent |
| SAN map does not match the JWT | Decoded the order's `ZtnaUriList` | Byte-identical to the done-JWT identifiers |
| `originid` is wrong | Dropped it from the SAN map | Still rejected — and it is mandatory |
| `dhaid` value is checked at order time | Set `dhaid` = the device id | Still `rejectedIdentifier`, not `malformed` |
| Too few fields | Submitted only `dhaid` + `deviceid` | `malformed`, not `rejectedIdentifier` |
| Stale device state | Re-registered, got a fresh `module_device_id` and `originId`, ran the whole chain | Still rejected |
| `x-zta-enrollment-id` is wrong | Used the DR-JWT `module_device_key` GUID | Still rejected |
| **JWT device vs signing key** | **Never checked until 12-14** | **← the actual gap; see the revision note above** |

The order/submit behaviour is informative: an incomplete field set is
rejected as `malformed`, a complete set is accepted at order time and refused
at challenge time, and a *wrong* `dhaid` value is indistinguishable from a
correct one. So the order endpoint checks the shape of the identifier, not its
value — the binding check happens when the done JWT is presented as the DPoP
bearer, and the CA declines to bind it.

> ~~**A genuine new device does not get a certificate from this CA.** That is the
> boundary, and no client-side flag moves it.~~
>
> **撤回（2026-12-14）。** 官方在本租户持续签发成功（见本节开头）。
> 这句话把「我们的身份错配」误读成「CA 的签发边界」，是本议题影响最大的错误结论。
> 正确表述：**CA 拒绝绑定一份「JWT 声明的设备 ≠ 签名密钥所属设备」的证明** —— 这是正确行为。

### Do not re-run `dev-reg` to test this

`dev-reg` is **not idempotent**. Each call mints a new `module_device_id`
(observed incrementing: `…e96ec3`, `…e96ec9`, `…e96ecc`, `…e96ece`) and a new
`originId`, creating a server-side device record with no certificate. Run it a
few times and the host is left holding several half-registered identities.

Meanwhile `ConfigSync` keeps working on the *original* certificate
(`A2491960…`), so nothing visibly breaks and the damage is easy to miss. The
machine ends up with:

* `enrollment.json` — the original device (`1000000028d817dd`), driven by the
  Windows certificate store, still syncing successfully
* several fresh `module_device_id` records — no certificate, no use

Before experimenting, back up `dr_jwt.txt`, `init_jwt.txt`, `done_jwt.txt`,
`dha_done_response.txt` and `dha_dpop_key.pem`; restore them afterwards. A
healthy restore is confirmed by `status` reporting the original
`ZTNA Device ID` and `sync` returning `304 Not Modified`.

### The fix: stop minting a new identity on every run

The official client never reaches this problem because it refuses to re-run DHA
at all. `SSEZtnaEnroller::actionSendDhaEnrollCommand` (`0x541e40`) opens with a
persisted flag:

```c
if (*(uint8_t*)(ecx + 0x488) != 0) {
    ...log("DHA enrollment already done previously, bypassing it")...
```

Its state machine even names the branch `DhaAlreadyDone_ex`. We had no such
short-circuit, so every `enroll` re-ran the whole chain and every step along it
reassigned the device identity while the keypair stayed put — producing exactly
the「JWT device ≠ key device」combination the CA is right to reject.

Three changes, matching the official behaviour:

| Change | Where | Effect |
|---|---|---|
| `client_generated_id` is read back from the DR JWT's `module_device_id` and reused; `--new-id` is the explicit opt-out | `commands/enrollment.rs` (`cmd_enroll`) | The record the DHA keypair is bound to stays the same across re-runs |
| An absent or differing device id in the registration response is logged instead of silently swallowed | `control/enroll.rs` (`register_device`) | A server-side reassignment can no longer pass unnoticed |
| `check_identity_coherence()` runs before the chain and aborts when `done_jwt.txt` and `enrollment.json` name different devices | `commands/enrollment.rs` | The stale-done-JWT state fails with a named cause instead of surfacing as `rejectedIdentifier` three steps later |

The default is deliberately「reuse when `dr_jwt.txt` exists」rather than
「reuse only with a flag」: re-running `enroll` is far more common than
registering a genuinely new device, and an abandoned device record costs more
than typing `--new-id` once. What must not remain is a default that quietly
creates a new identity — that *is* the bug this section documents.

The `dhaEnrollInit` body still carries only `acidex` and `dha_enroll_pubkey`;
no field lets a caller assert「I am the existing device」. That is a protocol
constraint and cannot be fixed client-side. Keeping `client_generated_id` and
`dha_dpop_key.pem` stable is what makes the server land on the same device
record anyway.

---

## Verification status of the local checks

Both live-machine probes are gated behind the `probes` feature so they never
run in the default suite:

```
cargo test --features vendored-openssl,probes --test jkt_probe -- --nocapture
cargo test --features vendored-openssl,probes --test tpm_probe -- --nocapture
```

`jkt_probe` asserts both persisted keys match their claims. `tpm_probe` asserts
that a TPM signature verifies against the public blob, that two signatures over
the same payload differ and both verify, and that a tampered payload is
rejected.

Note `tpm_sign` submits `SHA256(SHA256(payload))` with a NULL scheme, so
verification must use `verify_prehash()`. Plain `verify()` hashes the message
again and fails. `openssl dgst -sha256 -verify` over `SHA256(payload)` returns
`Verified OK`, which is what pinned this down.

---

## Troubleshooting quick reference

| Symptom | Likely cause |
|---|---|
| `DHA enrollment is not complete … initialization response` | Used `enroll`'s strict path where the staged path was needed |
| `404 REGISTRATION_PAYLOAD_NOT_FOUND` | Replayed a consumed txid — run `dha-init` again |
| `400 INVALID_BASE64_PAYLOAD: Payload does not match signature` | Signed with the enroll key — use `--reg-sig dha` |
| `no DPoP key matches dha_pub_key_hash` | `done_jwt.txt` is stale, or the key was regenerated — check with `jkt_probe` |
| `done_jwt.txt expired … ago: run 'dha-done' again` | The done JWT lives one hour; re-mint it |
| `is not a 3-segment JWT (got N segment(s))` | Truncated token — often a captured log line rather than the captured body |
| `has no ztna_device_id claim` | An init JWT was placed in `done_jwt.txt` |
| `rejectedIdentifier` at challenge | See the section above; the done JWT's device and the signing key belong to different devices — delete `done_jwt.txt` and re-run `enroll` |
| `done_jwt.txt names device X but enrollment.json names Y` | The pre-flight check fired: the done JWT is stale. Delete it and re-run `enroll` |
| `MATCHING_DUO_DEVICE_NOT_FOUND` | The report went out without a `duo_device_id`, or with one that does not belong to the report's `ztna_device_id` |
| `computer key for device … not found` | The device id has no `privatekey-zo-{id}-{org}` — usually the wrong device id rather than a missing key |
| `has no ztna_device_id` / `has no org_id` | The identity source is incomplete; these are now rejected instead of sent empty |
