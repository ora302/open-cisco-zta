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
| `ZTA_KEEPALIVE_AUTHORITY` | (unset) | Hard single-target override. When set it replaces the whole list; leave unset to use rotation. |
| `ZTA_KEEPALIVE_FALLBACK_AUTHORITY` | (unset) | Known-reachable authority candidate(s), comma-separated. Prepended to the auto list so an idle client probes a healthy target first. Unlike the override, a failing fallback rotates onward. |
| `ZTA_KEEPALIVE_SECS` | `600` | Interval in seconds. Values below 30 are ignored and the default is used. |
| `ZTA_KEEPALIVE_DISABLE` | (unset) | Set to `1` to skip spawning the loop entirely. |

The default interval is deliberately well under the ~15 min server-side TTL.

## How targets are chosen

When `ZTA_KEEPALIVE_AUTHORITY` is unset, `RouteMatcher::keepalive_authorities()`
(`src/dataplane/router.rs`) builds an ordered candidate list:

1. all exact FQDNs in `fqdn_includes`, in config order;
2. then the bare base domains of wildcard includes;
3. duplicates removed, order preserved. `keepalive_authority()` still returns
   only the first entry for callers that need a single value.

If the list is empty the loop is not started. Selection is health-blind: no
candidate is preferred at startup, but the loop rotates on failure (below) so
one dead target no longer decides the process lifetime.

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

### Failure rotation (the fix)

Each tick tries up to `MAX_PROBES_PER_TICK` (4) candidates in order, stopping at
the first `200`. A failed CONNECT advances immediately to the next candidate;
once one succeeds the cursor pins to it so subsequent ticks reuse the healthy
target instead of walking the list again. A pinned target that later starts
failing is unpinned and rotation resumes. This replaces the old behaviour,
where the first exact FQDN was retried every interval forever and a `403` on
it silently disabled session renewal for the whole process.

The site that motivated this fix had `acsfwa-dev.intra.excelcom.co.id:443`
return `403 compliance_issue` on 101/101 probes while its sibling
`acsfwa.intra.excelcom.co.id` returned `200`. With rotation, the first probe
still fails once, then the loop pins to the sibling in the same tick. Because
this is a rotation and not a permanent pin, a healthy target can change over
time without a config edit; `ZTA_KEEPALIVE_AUTHORITY` is no longer required at
that site and should be left unset.

### Known-reachable fallback (idle-period safety net)

Some sites have no FQDN include that the proxy will accept for CONNECT: in the
field above, every exact FQDN returned `403 compliance_issue`, so rotation
alone keeps failing during idle periods even though user-driven CONNECTs to
internal `host:port` targets return `200`. To give the idle loop a reliable
first probe, set:

```
ZTA_KEEPALIVE_FALLBACK_AUTHORITY=10.51.115.34:443
```

`assemble_candidates()` (`src/dataplane/keepalive.rs`) prepends these entries
to the auto-discovered list, in order and de-duplicated. Consequences:

- The first probe of every tick aims at a known-good authority, so the cookie
  is refreshed even when the client is otherwise idle.
- The fallback is **not** a permanent pin: if it starts failing, the rotator
  advances to the next candidate exactly as for an FQDN, so a single stale IP
  cannot disable renewal again.
- `ZTA_KEEPALIVE_AUTHORITY` still wins outright when set; the two variables are
  not combined.
- Multiple comma-separated fallbacks are supported, e.g.
  `10.51.115.34:443,10.51.115.22:25000`.

## Authority normalization

`normalize_authority()` accepts `host`, `host:port`, a full URL, or an IPv6
literal and returns a valid `host:port` CONNECT authority:

```
10.51.115.34:443                     -> "10.51.115.34:443"    ok (port preserved)
10.51.115.34                         -> "10.51.115.34:443"    ok
http://10.51.115.34:443/portal-web/  -> "10.51.115.34:443"    ok (URL parsed)
http://xl.co.id/portal               -> "xl.co.id:80"         ok (scheme default)
[2001:db8::5]:8443                   -> "[2001:db8::5]:8443"  ok (IPv6 bracketed)
https:///path                        -> rejected (no host)
```

1. **Explicit ports are respected.** The old implementation discarded any
   explicit port and forced `:443`, so a non-443 target could not be used.
2. **URLs are parsed.** Scheme, path, query and fragment are stripped; the URL
   port is used (`443` for https, `80` for http). Previously a URL was appended
   with `:443` verbatim, producing an authority that could not be sent.
3. Bare IPv6 literals are bracketed; empty/no-host inputs are rejected rather
   than emitted as a malformed authority.

## Verifying

Startup logs the resolved target:

```
Session keepalive started: CONNECT <authority> every <n>s to refresh the posture-cookie session
```

The startup line now includes the candidate count:

```
Session keepalive started: CONNECT <authority> (<n> candidate(s)) every <n>s to refresh the posture-cookie session
```

If that line is absent, the loop did not start -- check for
`Session keepalive not started:` (no usable target) or
`Session keepalive disabled via` instead.

A healthy probe looks like:

```
Sending HTTP/2 CONNECT to authority <authority>
CONNECT response status for <authority>: 200 OK
```

A failing one produces `keepalive: CONNECT <authority> failed: ...; rotating to
<next>`. Seeing the same authority fail at every interval *without* a rotating
`next` means there is only one usable candidate (or the env override is set),
not that rotation is broken. With several candidates a transient failure is
followed by a `session refreshed via <authority>` debug line within the same
tick.

On success the loop calls `verdict_cache::clear()`, because a renewed session
invalidates every cached block verdict; those were decided against the
previous posture state.

A network change wakes the loop early via `keepalive::trigger()` instead of
waiting out the interval, since the proxy-side session the cookie is bound to
is gone.
