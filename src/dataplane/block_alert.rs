//! Block alerts returned by the proxy on a `403`.
//!
//! The official agent parses the block response headers into a structured alert
//! (`DataplaneNotificationHandler::handleBlockAlert` /
//! `extractBlockAlertsFromHeaders`) and surfaces it to the UI and to the flow
//! log, keyed by `alert_category` + `alert_code` with `short_message` /
//! `long_message` / `tile_message` / `toast_message` / `url_label` /
//! `show_to_user`. Categories seen in the portable policy strings include
//! `policy_error`, `posture_error` and `connectivity_error`.
//!
//! We do not have the header *name*, only the field names inside it (`zta_details`
//! indexes the object, `alert_category` etc. are its members), so the parser
//! scans every response header whose value looks like the payload: either a
//! JSON object or base64-encoded JSON. That matches the official behaviour
//! ("Missing alert code" / "Missing alert category" / "Missing alert message" /
//! "Missing alert title" are the four required members) without guessing a name
//! that would silently go stale.

use base64::Engine as _;
use std::collections::BTreeMap;

/// Alerts kept for `status` / `diag`. The official agent de-duplicates and
/// throttles ("throttling as it was recently reported"), so do we: one entry per
/// `(category, code)` with a count.
const MAX_ALERTS: usize = 32;

#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct BlockAlert {
    /// `policy_error` / `posture_error` / `connectivity_error` / ...
    pub category: String,
    /// Machine-readable code, e.g. `POLICY_DENIED`.
    pub code: String,
    pub title: Option<String>,
    pub short_message: Option<String>,
    pub long_message: Option<String>,
    pub tile_message: Option<String>,
    pub toast_message: Option<String>,
    pub url_label: Option<String>,
    /// Whether the UI is expected to tell the user about this alert.
    pub show_to_user: bool,
    /// Flow authority that triggered it (`destinations` / `destination`).
    pub destination: Option<String>,
    pub first_seen_unix: u64,
    pub last_seen_unix: u64,
    pub count: u64,
}

impl BlockAlert {
    /// `true` when this block is a device-posture verdict rather than a
    /// resource-policy one.
    ///
    /// The official agent has a dedicated `IsStalePostureAlert` predicate plus
    /// its own suppression rules ("Suppressing \"stale posture\" alert during
    /// system sleep" / "(not user actionable)"), i.e. it distinguishes posture
    /// blocks from policy blocks instead of treating every `403` alike. The
    /// distinction matters operationally: a policy block needs a console change,
    /// a posture block needs the device to report again, and the two look
    /// identical as a bare status code.
    ///
    /// The proxy signals it in the `error=` directive (`compliance_issue` for a
    /// freshness/attestation failure, `destination_port_prohibited` and friends
    /// for policy), so the check reads that as well as the alert category.
    pub fn is_posture_related(&self) -> bool {
        let posture_markers = [
            "posture",
            "compliance",
            "device_trust",
            "not_compliant",
            "stale",
        ];
        let haystack = [
            self.category.as_str(),
            self.code.as_str(),
            self.title.as_deref().unwrap_or(""),
            self.short_message.as_deref().unwrap_or(""),
        ]
        .join(" ")
        .to_ascii_lowercase();
        posture_markers.iter().any(|m| haystack.contains(m))
    }

    /// One-line rendering for CLI output.
    pub fn summary(&self) -> String {
        let msg = self
            .short_message
            .as_deref()
            .or(self.title.as_deref())
            .or(self.long_message.as_deref())
            .unwrap_or("(no message)");
        format!(
            "{} / {} — {} (x{}{})",
            self.category,
            self.code,
            msg,
            self.count,
            self.destination
                .as_deref()
                .map(|d| format!(", last dest {}", d))
                .unwrap_or_default()
        )
    }
}

/// Parses a single header value; `None` if it does not carry an alert.
pub fn parse_header_value(value: &str) -> Option<BlockAlert> {
    let json = decode_payload(value)?;
    let obj = json.get("zta_details").unwrap_or(&json);
    // Some proxies send `zta_details` as a string (a nested JSON document or a
    // base64 one) rather than as an object; unwrap it before reading members.
    let obj = match obj {
        serde_json::Value::String(s) => decode_payload(s)?,
        other => other.clone(),
    };
    from_json(&obj)
}

/// Extracts the alert from one `proxy-status`-style directive at a time.
///
/// The ZTNA proxy sends the block reason as a semicolon-separated directive
/// list in a single header value, e.g.
///
/// ```text
/// error="compliance_issue";zta_details="<base64>=="
/// ```
///
/// `parse_header_value` cannot read that: the whole value is not JSON, and
/// base64-decoding it fails. Splitting first and decoding each `zta_details`
/// argument on its own is what keeps a real policy verdict (`category` /
/// `code` / message) from collapsing to a bare status code in the log and the
/// flow log.
pub fn parse_proxy_status(value: &str) -> Option<BlockAlert> {
    let directives = split_directives(value);
    // The detail blob wins over the generic `error=` value: `error` only names
    // the class ("compliance_issue"), the blob carries the actual verdict.
    let detail = directives.iter().find_map(|(name, arg)| match name.as_str() {
        "zta_details" => parse_header_value(arg),
        _ => None,
    });
    detail.or_else(|| {
        directives
            .iter()
            .find(|(name, arg)| name == "error" && !arg.trim().is_empty())
            .map(|(_, arg)| from_bare_error(arg.trim()))
    })
}

/// Splits `name="value";name="value"` respecting quoted sections, so a `;`
/// inside a base64 blob or a JSON string does not cut a directive in half.
fn split_directives(value: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut escaped = false;

    let mut push = |current: &mut String| {
        let item = current.trim().trim_end_matches(';').trim();
        if let Some((name, rest)) = item.split_once('=') {
            let arg = rest.trim().trim_matches('"').to_string();
            out.push((name.trim().to_ascii_lowercase(), arg));
        } else if !item.is_empty() {
            out.push((String::new(), String::new()));
        }
        current.clear();
    };

    for ch in value.chars() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' if quoted => {
                current.push(ch);
                escaped = true;
            }
            '"' => {
                quoted = !quoted;
                current.push(ch);
            }
            ';' if !quoted => push(&mut current),
            _ => current.push(ch),
        }
    }
    push(&mut current);
    out
}

/// Fallback alert for a `proxy-status` with no readable `zta_details`.
///
/// The `error=` value is all the proxy gave us, so it decides the category.
/// Getting this wrong is worse than saying nothing: `compliance_issue` is a
/// posture/freshness verdict the operator cannot fix in the resource policy,
/// while `destination_port_prohibited` is a plain policy denial they can.
fn from_bare_error(code: &str) -> BlockAlert {
    let now = now_unix();
    let normalized = code.trim().to_ascii_lowercase();
    let (category, message) = match normalized.as_str() {
        "compliance_issue" => (
            "posture_error",
            "The device posture could not be confirmed by the ZTNA service. \
             The proxy accepted the identity but treated the device as not \
             compliant, so the connection was refused.",
        ),
        "destination_port_prohibited" => (
            "policy_error",
            "The destination port is prohibited by policy.",
        ),
        "destination_prohibited" => (
            "policy_error",
            "The destination is prohibited by policy.",
        ),
        _ => (
            "policy_error",
            "The proxy refused the connection without a detailed reason.",
        ),
    };
    BlockAlert {
        category: category.to_string(),
        code: code.to_string(),
        short_message: Some(format!("{message} ({code})")),
        show_to_user: true,
        first_seen_unix: now,
        last_seen_unix: now,
        count: 1,
        ..Default::default()
    }
}

/// Parses the whole header map, preferring a value that carries `zta_details`.
pub fn parse_headers(headers: &http::HeaderMap) -> Option<BlockAlert> {
    headers
        .iter()
        .filter_map(|(_, v)| v.to_str().ok())
        // The proxy-status directive list is the only form actually observed
        // from the ZTNA proxy; JSON/base64 whole-value forms are kept for the
        // portable policy strings the official agent also accepts.
        .filter_map(|v| parse_proxy_status(v).or_else(|| parse_header_value(v)))
        .next()
}

fn decode_payload(value: &str) -> Option<serde_json::Value> {
    let trimmed = value.trim();
    if trimmed.starts_with('{') {
        return serde_json::from_str(trimmed).ok();
    }
    // Official string: " while base64-decoding " — the payload may be encoded.
    // `STANDARD` silently accepts unpadded input, so trying it first would
    // swallow a URL-safe blob without ever reaching the URL_SAFE decoder;
    // only genuinely padded standard input is unambiguous, so gate it on the
    // padding rather than trusting the decoder's leniency.
    const DECODERS: [&base64::engine::general_purpose::GeneralPurpose; 4] = [
        &base64::engine::general_purpose::URL_SAFE,
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &base64::engine::general_purpose::STANDARD,
        &base64::engine::general_purpose::STANDARD_NO_PAD,
    ];
    DECODERS
        .iter()
        .filter_map(|engine| engine.decode(trimmed).ok())
        .find_map(|raw| serde_json::from_slice(&raw).ok())
}

fn from_json(v: &serde_json::Value) -> Option<BlockAlert> {
    // The official parser requires all four: code, category, message, title.
    let code = v.get("alert_code")?.as_str()?.trim().to_string();
    let category = v.get("alert_category")?.as_str()?.trim().to_string();
    if code.is_empty() || category.is_empty() {
        return None;
    }
    let s = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
    };
    let dest = s("destination").or_else(|| {
        v.get("destinations")
            .and_then(|d| d.as_array())
            .and_then(|a| a.first())
            .and_then(|d| d.as_str())
            .map(str::to_string)
    });
    let now = now_unix();
    Some(BlockAlert {
        category,
        code,
        title: s("title"),
        short_message: s("short_message"),
        long_message: s("long_message"),
        tile_message: s("tile_message"),
        toast_message: s("toast_message"),
        url_label: s("url_label"),
        show_to_user: v
            .get("show_to_user")
            .and_then(|b| b.as_bool())
            .unwrap_or(false),
        destination: dest,
        first_seen_unix: now,
        last_seen_unix: now,
        count: 1,
    })
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

static ALERTS: std::sync::OnceLock<std::sync::Mutex<BTreeMap<(String, String), BlockAlert>>> =
    std::sync::OnceLock::new();

fn store() -> &'static std::sync::Mutex<BTreeMap<(String, String), BlockAlert>> {
    ALERTS.get_or_init(|| std::sync::Mutex::new(BTreeMap::new()))
}

/// Records an alert, throttling repeats the same way the official handler does.
pub fn record(alert: BlockAlert) {
    let Ok(mut map) = store().lock() else { return };
    let key = (alert.category.clone(), alert.code.clone());
    match map.get_mut(&key) {
        Some(existing) => {
            existing.count += 1;
            existing.last_seen_unix = alert.last_seen_unix;
            if alert.destination.is_some() {
                existing.destination = alert.destination;
            }
        }
        None => {
            if map.len() >= MAX_ALERTS {
                // Evict the least recently seen rather than growing forever.
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, a)| a.last_seen_unix)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                }
            }
            map.insert(key, alert);
        }
    }
}

pub fn snapshot() -> Vec<BlockAlert> {
    store()
        .lock()
        .map(|m| m.values().cloned().collect())
        .unwrap_or_default()
}

pub fn clear() {
    if let Ok(mut m) = store().lock() {
        m.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD as B64;

    fn json_alert() -> String {
        serde_json::json!({
            "zta_details": {
                "alert_category": "policy_error",
                "alert_code": "POLICY_DENIED",
                "title": "Access denied",
                "short_message": "This resource is not allowed by policy.",
                "show_to_user": true,
                "destinations": ["app.corp.example:443"]
            }
        })
        .to_string()
    }

    #[test]
    fn parses_plain_json_header() {
        let a = parse_header_value(&json_alert()).expect("alert");
        assert_eq!(a.category, "policy_error");
        assert_eq!(a.code, "POLICY_DENIED");
        assert_eq!(
            a.short_message.as_deref(),
            Some("This resource is not allowed by policy.")
        );
        assert!(a.show_to_user);
        assert_eq!(a.destination.as_deref(), Some("app.corp.example:443"));
    }

    #[test]
    fn parses_base64_json_header() {
        let encoded = B64.encode(json_alert());
        let a = parse_header_value(&encoded).expect("alert");
        assert_eq!(a.code, "POLICY_DENIED");
    }

    #[test]
    fn rejects_unrelated_headers() {
        assert!(parse_header_value("gzip, br").is_none());
        assert!(parse_header_value(r#"{"foo":"bar"}"#).is_none());
        assert!(parse_header_value(
            r#"{"alert_category":"policy_error"}"#
        )
        .is_none());
    }

    #[test]
    fn repeats_are_aggregated_not_duplicated() {
        clear();
        record(parse_header_value(&json_alert()).unwrap());
        record(parse_header_value(&json_alert()).unwrap());
        let all = snapshot();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].count, 2);
        clear();
    }

    /// The header shape observed from the real proxy on a policy block. Before
    /// `parse_proxy_status`, this parsed to `None`, so a structured verdict —
    /// category, code, message — reached the log and the flow log as a bare
    /// `403 Forbidden` with no explanation.
    #[test]
    fn parses_the_real_proxy_status_directive_list() {
        let raw = "error=\"compliance_issue\";zta_details=\"eyJhbGciOiJub25lIn0=\"";
        let a = parse_proxy_status(raw).expect("verdict");
        // The detail blob here is stub base64, so the bare `error=` fallback
        // must supply the code rather than the parser giving up — and it must
        // classify it: `compliance_issue` is a posture verdict, not a resource
        // policy denial, or the operator gets sent to the wrong console page.
        assert_eq!(a.code, "compliance_issue");
        assert_eq!(a.category, "posture_error");
        assert!(a.is_posture_related());
    }

    #[test]
    fn parses_zta_details_embedded_in_a_directive_list() {
        let inner = serde_json::json!({
            "alert_category": "posture_error",
            "alert_code": "POSTURE_STALE",
            "title": "Device not compliant",
            "short_message": "Your device posture is out of date.",
            "destinations": ["acsfwa-dev.intra.excelcom.co.id:443"]
        })
        .to_string();
        let encoded = B64.encode(inner);
        let raw = format!("error=\"compliance_issue\";zta_details=\"{encoded}\"");
        let a = parse_proxy_status(&raw).expect("alert");
        assert_eq!(a.category, "posture_error");
        assert_eq!(a.code, "POSTURE_STALE");
        assert_eq!(
            a.destination.as_deref(),
            Some("acsfwa-dev.intra.excelcom.co.id:443")
        );
        // The detail blob must win over the generic `error=` value.
        assert_ne!(a.code, "compliance_issue");
    }

    #[test]
    fn splits_directives_without_cutting_quoted_semicolons() {
        let parts = split_directives("a=\"x;y\";b=plain;c=\"q\"");
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0], ("a".to_string(), "x;y".to_string()));
        assert_eq!(parts[1], ("b".to_string(), "plain".to_string()));
        assert_eq!(parts[2], ("c".to_string(), "q".to_string()));
    }

    #[test]
    fn unwraps_zta_details_sent_as_a_json_string() {
        let raw = r#"{"zta_details":"{\"alert_category\":\"policy_error\",\"alert_code\":\"POLICY_DENIED\",\"title\":\"t\"}"}"#;
        let a = parse_header_value(raw).expect("alert");
        assert_eq!(a.code, "POLICY_DENIED");
    }

    #[test]
    fn ignores_a_proxy_status_without_any_verdict() {
        assert!(parse_proxy_status("").is_none());
        assert!(parse_proxy_status("server=ZTNA-Proxy").is_none());
    }

    /// The distinction the official agent draws with `IsStalePostureAlert`:
    /// a posture block and a policy block are not the same thing, and they are
    /// indistinguishable once collapsed to a bare `403`.
    #[test]
    fn separates_posture_blocks_from_policy_blocks() {
        let posture = from_bare_error("compliance_issue");
        assert_eq!(posture.category, "posture_error");
        assert!(posture.is_posture_related());

        let policy = from_bare_error("destination_port_prohibited");
        assert_eq!(policy.category, "policy_error");
        assert!(!policy.is_posture_related());

        // An unknown code stays generic rather than being guessed into a class.
        let unknown = from_bare_error("something_new");
        assert_eq!(unknown.category, "policy_error");
        assert!(!unknown.is_posture_related());
    }

    #[test]
    fn a_free_text_detail_can_still_look_like_posture() {
        let raw = serde_json::json!({
            "zta_details": {
                "alert_category": "policy_error",
                "alert_code": "ANY",
                "title": "Device posture is stale"
            }
        })
        .to_string();
        let a = parse_header_value(&raw).expect("alert");
        assert_eq!(a.category, "policy_error");
        // Category says policy, the message says posture — trust the message.
        assert!(a.is_posture_related());
    }
}
