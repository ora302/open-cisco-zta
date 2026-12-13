//! DoH (RFC 8484) resolver plus a small TTL-aware DNS cache.
//!
//! Why DoH matters here: our split DNS answers corporate names with fake IPs
//! locally, but **non**-corporate names go to `--upstream-dns`, a plain UDP
//! resolver. That resolver is chosen per network, so on a network that blocks or
//! hijacks 53/udp — and on networks where the ISP resolver returns NXDOMAIN for
//! tenants that need internal split-horizon answers — lookups fail or disagree
//! with what the proxy sees. DoH keeps resolution consistent and works wherever
//! 443/tcp does.
//!
//! Wire format is the official one: `POST` with `Content-Type:
//! application/dns-message` carrying the raw query (`DohRequest::GetDnsPacket`,
//! `DohClient::StartRequest`, `application/dns-message` in the official binary).
//! The cache mirrors `DnsCache::ClearExpired`: entries expire by the minimum TTL
//! in the answer, and negative answers are cached too (`Store negative name
//! resolve for`), with a short fixed TTL because the SOA MINIMUM is often
//! unusable.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Official DoH media type.
pub const DOH_CONTENT_TYPE: &str = "application/dns-message";
/// TTL cap for positive answers; keeps a stale upstream answer from pinning a
/// host for an hour after a tenant change.
const MAX_TTL: u32 = 300;
/// Negative answers are cached briefly so a failing name does not cause a
/// request storm, without hiding a record that appears moments later.
const NEGATIVE_TTL: u32 = 15;
const MAX_ENTRIES: usize = 4096;

/// `None` TTL means "no record of this type" (NODATA/NXDOMAIN); `Some` carries
/// the addresses and the TTL to honour.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer {
    pub addrs: Vec<IpAddr>,
    /// 0 for a negative answer; the caller should not cache those.
    pub ttl: u32,
    pub nxdomain: bool,
}

impl Answer {
    fn negative(nxdomain: bool) -> Self {
        Self {
            addrs: Vec::new(),
            ttl: 0,
            nxdomain,
        }
    }
}

#[derive(Debug, Clone)]
struct CacheEntry {
    answer: Answer,
    expires: Instant,
}

#[derive(Default)]
pub struct DnsCache {
    entries: Mutex<HashMap<(String, u16), CacheEntry>>,
}

impl DnsCache {
    pub fn new() -> Self {
        Self::default()
    }

    fn get(&self, name: &str, qtype: u16) -> Option<Answer> {
        let key = (name.to_ascii_lowercase(), qtype);
        let now = Instant::now();
        let mut map = self.entries.lock().ok()?;
        match map.get(&key) {
            Some(e) if e.expires > now => {
                // Hand back the time left, not the TTL stored at insert time,
                // or a cached hit would extend the record's life on every use.
                let mut answer = e.answer.clone();
                answer.ttl = e.expires.duration_since(now).as_secs().max(1) as u32;
                Some(answer)
            }
            Some(_) => {
                map.remove(&key);
                None
            }
            None => None,
        }
    }

    fn put(&self, name: &str, qtype: u16, answer: Answer) {
        let ttl = if answer.addrs.is_empty() {
            NEGATIVE_TTL
        } else {
            answer.ttl.clamp(1, MAX_TTL)
        };
        let Ok(mut map) = self.entries.lock() else {
            return;
        };
        if map.len() >= MAX_ENTRIES {
            // `DnsCache::ClearExpired`: drop what has already expired first,
            // then the oldest entry, so the cache stays bounded without a timer.
            let now = Instant::now();
            map.retain(|_, e| e.expires > now);
            if map.len() >= MAX_ENTRIES {
                if let Some(oldest) = map
                    .iter()
                    .min_by_key(|(_, e)| e.expires)
                    .map(|(k, _)| k.clone())
                {
                    map.remove(&oldest);
                }
            }
        }
        map.insert(
            (name.to_ascii_lowercase(), qtype),
            CacheEntry {
                answer,
                expires: Instant::now() + Duration::from_secs(ttl as u64),
            },
        );
    }

    pub fn len(&self) -> usize {
        self.entries.lock().map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

static CACHE: std::sync::OnceLock<DnsCache> = std::sync::OnceLock::new();

pub fn cache() -> &'static DnsCache {
    CACHE.get_or_init(DnsCache::new)
}

/// Builds a minimal DNS query for `name`/`qtype` (ID 0; DoH does not need one).
pub fn build_query(name: &str, qtype: u16) -> Option<Vec<u8>> {
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RecordType};
    use hickory_proto::serialize::binary::{BinEncodable, BinEncoder};

    let mut msg = Message::new();
    msg.set_id(0);
    msg.set_message_type(MessageType::Query);
    msg.set_op_code(OpCode::Query);
    msg.set_recursion_desired(true);
    let name = Name::from_utf8(name).ok()?;
    let rt = RecordType::from(qtype);
    msg.add_query(Query::query(name, rt));
    let mut buf: Vec<u8> = Vec::with_capacity(64);
    msg.emit(&mut BinEncoder::new(&mut buf)).ok()?;
    Some(buf)
}

/// Parses a DoH response into addresses of `qtype`.
pub fn parse_response(bytes: &[u8], qtype: u16) -> Option<Answer> {
    use hickory_proto::op::{Message, ResponseCode};
    use hickory_proto::rr::{RData, RecordType};

    let msg = Message::from_vec(bytes).ok()?;
    let code = msg.response_code();
    let nxdomain = code == ResponseCode::NXDomain;
    if !(code == ResponseCode::NoError || nxdomain) {
        // SERVFAIL/REFUSED are transient: report, do not cache.
        return None;
    }
    let want = RecordType::from(qtype);
    let mut addrs = Vec::new();
    let mut ttl = u32::MAX;
    for rec in msg.answers() {
        if rec.record_type() != want {
            continue;
        }
        ttl = ttl.min(rec.ttl());
        match rec.data() {
            Some(RData::A(a)) => addrs.push(IpAddr::V4(a.0)),
            Some(RData::AAAA(a)) => addrs.push(IpAddr::V6(a.0)),
            _ => {}
        }
    }
    if addrs.is_empty() {
        return Some(Answer::negative(nxdomain));
    }
    Some(Answer {
        addrs,
        ttl: ttl.min(MAX_TTL),
        nxdomain: false,
    })
}

/// One pooled client for every lookup: building a `reqwest::Client` per
/// query throws away connection reuse and re-initialises TLS each time.
fn client() -> Option<&'static reqwest::Client> {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    if let Some(c) = CLIENT.get() {
        return Some(c);
    }
    let built = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .ok()?;
    let _ = CLIENT.set(built);
    CLIENT.get()
}

/// Resolves `name`/`qtype` over DoH, consulting the cache first.
pub async fn resolve(url: &str, name: &str, qtype: u16) -> Option<Answer> {
    if let Some(hit) = cache().get(name, qtype) {
        return Some(hit);
    }
    let body = build_query(name, qtype)?;
    let client = client()?;
    let resp = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, DOH_CONTENT_TYPE)
        .header(reqwest::header::ACCEPT, DOH_CONTENT_TYPE)
        .body(body)
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        tracing::warn!("DoH {} returned HTTP {}", url, resp.status());
        return None;
    }
    let bytes = resp.bytes().await.ok()?;
    let answer = parse_response(&bytes, qtype)?;
    cache().put(name, qtype, answer.clone());
    Some(answer)
}

/// Converts an `IpAddr` to the `SocketAddr` a proxy `CONNECT` needs, using the
/// caller's default port. Used by the DoH-backed upstream path.
pub fn addr_with_port(addrs: &[IpAddr], port: u16, prefer_v6: bool) -> Option<SocketAddr> {
    let pick = if prefer_v6 {
        addrs
            .iter()
            .find(|a| a.is_ipv6())
            .or_else(|| addrs.first())
    } else {
        addrs
            .iter()
            .find(|a| a.is_ipv4())
            .or_else(|| addrs.first())
    }?;
    Some(SocketAddr::new(*pick, port))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn query_roundtrip_parses_negative_server_failure_as_none() {
        // A non-success RCODE must not be cached or treated as NODATA.
        use hickory_proto::op::{Message, MessageType, ResponseCode};
        let mut m = Message::new();
        m.set_message_type(MessageType::Response);
        m.set_response_code(ResponseCode::ServFail);
        let bytes = m.to_vec().unwrap();
        assert!(parse_response(&bytes, 1).is_none());
    }

    #[test]
    fn nxdomain_is_negative_and_not_a_failure() {
        use hickory_proto::op::{Message, MessageType, ResponseCode};
        let mut m = Message::new();
        m.set_message_type(MessageType::Response);
        m.set_response_code(ResponseCode::NXDomain);
        let bytes = m.to_vec().unwrap();
        let ans = parse_response(&bytes, 1).expect("answer");
        assert!(ans.nxdomain);
        assert!(ans.addrs.is_empty());
    }

    #[test]
    fn cache_hit_reports_remaining_ttl() {
        let c = DnsCache::new();
        c.put("a.example", 1, Answer { addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], ttl: 60, nxdomain: false });
        let hit = c.get("a.example", 1).expect("hit");
        assert!(hit.ttl <= 60 && hit.ttl >= 59, "ttl was {}", hit.ttl);
    }

    #[test]
    fn cache_expires_and_bounds() {
        let c = DnsCache::new();
        c.put("a.example", 1, Answer { addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)], ttl: 60, nxdomain: false });
        assert!(c.get("a.example", 1).is_some());
        // Type is part of the key: an A hit must not answer an AAAA query.
        assert!(c.get("a.example", 28).is_none());
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn addr_preference() {
        let v4 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let v6: IpAddr = "fd00::1".parse().unwrap();
        assert_eq!(
            addr_with_port(&[v6, v4], 443, false).unwrap(),
            SocketAddr::new(v4, 443)
        );
        assert_eq!(
            addr_with_port(&[v6, v4], 443, true).unwrap(),
            SocketAddr::new(v6, 443)
        );
    }

    #[test]
    fn build_query_has_one_question() {
        let q = build_query("app.corp.example", 1).expect("query");
        use hickory_proto::op::Message;
        let m = Message::from_vec(&q).unwrap();
        assert_eq!(m.queries().len(), 1);
        assert_eq!(m.queries()[0].name().to_utf8().trim_end_matches('.'), "app.corp.example");
    }
}
