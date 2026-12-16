# Proxy session keepalive

This document describes `src/dataplane/keepalive.rs`, the background loop that
renews the proxy-side session so an idle client does not silently go offline.
It is separate from `docs/posture-keepalive.md`, which covers the Duo SSE
posture self-report (`posture_report.rs`) -- a different channel with a
different failure mode.

## Why it exists

The Cisco ZTNA proxy decides "device online" from a posture-cookie session with
a TTL of roughly 15 minutes. Every successful CONNECT response carries a fresh
posture cookie (a JWE with ~24 h rolling validity), which `proxy_cookies`
captures and echoes on later requests.

Without traffic the cookie is never refreshed, so an idle client is judged
offline after ~15 minutes and further CONNECTs are rejected with `403
compliance_issue` until something re-establishes the session. The keepalive
loop opens a lightweight CONNECT on a fixed interval to prevent that.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `ZTA_KEEPALIVE_AUTHORITY` | (unset) | CONNECT target. When unset, derived from the steering config -- see below. |
| `ZTA_KEEPALIVE_SECS` | `600` | Interval in seconds. Values below 30 are ignored and the default is used. |
| `ZTA_KEEPALIVE_DISABLE` | (unset) | Set to `1` to skip spawning the loop entirely. |

The default interval is deliberately well under the ~15 min server-side TTL.

## How the target is chosen

When `ZTA_KEEPALIVE_AUTHORITY` is unset, `RouteMatcher::keepalive_authority()`
(`src/dataplane/router.rs`) picks the target:

1. the **first** exact FQDN in `fqdn_includes`, if any exist;
2. otherwise the bare base domain of the first wildcard include;
3. otherwise nothing, and the loop is not started.

There is no health check at selection time. Whatever exact FQDN happens to
come first is used for the lifetime of the process.

### Known failure mode

If that first exact FQDN is one the proxy refuses for this device, every
keepalive probe fails, the cookie is never renewed, and the protection this
module exists to provide is silently absent. Observed in the field:

- `acsfwa-dev.intra.excelcom.co.id:443` returned `403 compliance_issue` on
  101 of 101 CONNECTs over 17 hours, while other targets on the same session
  returned `200` normally and posture self-report was accepted 191/191.

Note what this does and does not imply. A failing keepalive probe is not by
itself an outage: in the same log, 76 of 104 probe failures were followed
within 10 minutes by ordinary user traffic returning `200`, and only one was
followed by a genuine traffic gap. Treat a 100%-failing probe target as a lost
safety net, not as the explanation for reported disconnects -- confirm the
symptom separately before attributing it here.

The current workaround is to pin a known-good target explicitly rather than
fixing the selection logic. The proper fix is to rotate candidates on failure;
see `TEMP-keepalive-authority-20261216.md` in the deployment config dir for the
site-specific instance, or track it as a code change against
`keepalive_authority()`.

## Authority normalization

`normalize_authority()` accepts only a bare `host` or `host:port`. It is not a
URL parser. Two consequences matter when setting `ZTA_KEEPALIVE_AUTHORITY`:

```
10.51.115.34:443                     -> "10.51.115.34:443"          ok
10.51.115.34                         -> "10.51.115.34:443"          ok
http://10.51.115.34:443/portal-web/  -> "http://10.51.115.34:443/portal-web/:443"   broken
```

1. **Any explicit port is stripped and replaced with `:443`.** The function
   always emits `host:443`, so a target that only listens on a non-443 port
   cannot be selected through this variable.
2. **A URL is not understood.** The scheme and path become part of the host
   string, producing an authority that cannot be sent.

Pass the host and port only.

## Verifying

Startup logs the resolved target:

```
Session keepalive started: CONNECT <authority> every <n>s to refresh the posture-cookie session
```

If that line is absent, the loop did not start -- check for
`Session keepalive not started:` (no usable target) or
`Session keepalive disabled via` instead.

A healthy probe looks like:

```
Sending HTTP/2 CONNECT to authority <authority>
CONNECT response status for <authority>: 200 OK
```

A failing one produces `keepalive: CONNECT <authority> failed: ...` once per
interval. Repeated identical failures at the full interval mean the target is
wrong, not that the session is flapping -- the loop retries the same authority
forever and does not rotate.

On success the loop calls `verdict_cache::clear()`, because a renewed session
invalidates every cached block verdict; those were decided against the
previous posture state.

A network change wakes the loop early via `keepalive::trigger()` instead of
waiting out the interval, since the proxy-side session the cookie is bound to
is gone.
