use crate::dataplane::router::RouteMatcher;
use anyhow::{Context, Result};
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder, BinEncodable, BinEncoder};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::RwLock;

const FAKE_IP_START: u32 = 0xc6120001; // 198.18.0.1
const FAKE_IP_END: u32 = 0xc613fffe;   // 198.19.255.254
/// ULA prefix for IPv6 synthetic addresses: `fd00:64::/96`. The low 32 bits
/// carry the exact IPv4 fake-IP number, so v4 and v6 allocations stay 1:1 and
/// a single `domain_to_ip` map serves both families. Keeping it a /96 avoids
/// colliding with any global unicast resource and lets us install one route.
pub const FAKE_V6_PREFIX: (u16, u16) = (0xfd00, 0x0064);
pub const FAKE_V6_NET: &str = "fd00:64::/96";
pub const TUN_V6_ADDR: &str = "fd00:64::1";
const TCP_DNS_READ_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Maps a fake IPv4 address into the synthetic IPv6 prefix.
pub fn fake_v6_from_v4(ip: Ipv4Addr) -> Ipv6Addr {
    let n: u32 = ip.into();
    Ipv6Addr::new(
        FAKE_V6_PREFIX.0,
        FAKE_V6_PREFIX.1,
        0,
        0,
        0,
        0,
        (n >> 16) as u16,
        n as u16,
    )
}

/// Reverse of [`fake_v6_from_v4`]; `None` for any address outside our prefix.
pub fn fake_v4_from_v6(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    if s[0] == FAKE_V6_PREFIX.0
        && s[1] == FAKE_V6_PREFIX.1
        && s[2..6].iter().all(|&x| x == 0)
    {
        Some(Ipv4Addr::from(((s[6] as u32) << 16) | s[7] as u32))
    } else {
        None
    }
}

pub fn is_fake_ip6(ip: Ipv6Addr) -> bool {
    fake_v4_from_v6(ip).is_some()
}

#[derive(Debug)]
pub struct FakeIpState {
    domain_to_ip: HashMap<String, Ipv4Addr>,
    ip_to_domain: HashMap<Ipv4Addr, String>,
    current_ip: u32,
}

#[derive(Debug, Clone)]
pub struct FakeIpPool {
    state: Arc<RwLock<FakeIpState>>,
}

impl Default for FakeIpPool {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeIpPool {
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(FakeIpState {
                domain_to_ip: HashMap::new(),
                ip_to_domain: HashMap::new(),
                current_ip: FAKE_IP_START,
            })),
        }
    }

    pub async fn allocate_or_get(&self, domain: &str) -> Ipv4Addr {
        let clean = domain.trim().trim_end_matches('.').to_lowercase();
        {
            let s = self.state.read().await;
            if let Some(&ip) = s.domain_to_ip.get(&clean) {
                return ip;
            }
        }

        let mut s = self.state.write().await;

        if let Some(&ip) = s.domain_to_ip.get(&clean) {
            return ip;
        }

        let ip_num = s.current_ip;
        if s.current_ip >= FAKE_IP_END {
            s.current_ip = FAKE_IP_START;
        } else {
            s.current_ip += 1;
        }

        let ip = Ipv4Addr::from(ip_num);
        if let Some(old_domain) = s.ip_to_domain.insert(ip, clean.clone()) {
            s.domain_to_ip.remove(&old_domain);
        }
        s.domain_to_ip.insert(clean, ip);
        ip
    }

    pub async fn lookup_domain(&self, ip: Ipv4Addr) -> Option<String> {
        let s = self.state.read().await;
        s.ip_to_domain.get(&ip).cloned()
    }

    /// Family-agnostic reverse lookup used by the TUN path. A synthetic IPv6
    /// address is folded back to its IPv4 twin so a single map stays canonical.
    pub async fn lookup_domain_any(&self, ip: IpAddr) -> Option<String> {
        match ip {
            IpAddr::V4(v4) => self.lookup_domain(v4).await,
            IpAddr::V6(v6) => {
                let v4 = fake_v4_from_v6(v6)?;
                self.lookup_domain(v4).await
            }
        }
    }

    /// Allocates (or returns) the synthetic IPv6 address for a corporate name.
    pub async fn allocate_or_get_v6(&self, domain: &str) -> Ipv6Addr {
        fake_v6_from_v4(self.allocate_or_get(domain).await)
    }

    pub fn is_fake_ip(ip: Ipv4Addr) -> bool {
        let num: u32 = ip.into();
        (FAKE_IP_START..=FAKE_IP_END).contains(&num)
    }
}

pub struct DnsServer {
    listen_addr: SocketAddr,
    upstream_addr: SocketAddr,
    router: Arc<RouteMatcher>,
    fake_pool: FakeIpPool,
    /// RFC 8484 endpoint for **non**-corporate names. Corporate names are
    /// answered locally and never leave the device either way.
    doh_url: Option<Arc<str>>,
}

impl DnsServer {
    pub fn new(
        listen_addr: SocketAddr,
        upstream_addr: SocketAddr,
        router: Arc<RouteMatcher>,
        fake_pool: FakeIpPool,
    ) -> Self {
        Self {
            listen_addr,
            upstream_addr,
            router,
            fake_pool,
            doh_url: None,
        }
    }

    /// Route non-corporate names over DoH when configured. An empty or blank
    /// URL disables it, so a config that carries `""` behaves like unset.
    pub fn with_doh(mut self, doh_url: Option<String>) -> Self {
        self.doh_url = doh_url
            .map(|u| u.trim().to_string())
            .filter(|u| !u.is_empty())
            .map(Arc::from);
        if let Some(ref url) = self.doh_url {
            tracing::info!("Upstream DNS over HTTPS: {}", url);
        }
        self
    }

    /// The DoH endpoint in effect, if any.
    pub fn doh_url(&self) -> Option<&str> {
        self.doh_url.as_deref()
    }

    pub async fn run(&self) -> Result<()> {
        let udp_socket = Arc::new(
            UdpSocket::bind(self.listen_addr)
                .await
                .with_context(|| format!("Failed to bind DNS UDP server on {}", self.listen_addr))?,
        );

        let tcp_listener = match TcpListener::bind(self.listen_addr).await {
            Ok(l) => Some(l),
            Err(e) => {
                tracing::warn!("Failed to bind DNS TCP server on {}: {:?}. UDP only active.", self.listen_addr, e);
                None
            }
        };

        tracing::info!(
            "DNS server listening on {} (UDP/TCP, upstream: {})",
            self.listen_addr,
            self.upstream_addr
        );

        // Task: Handle UDP queries
        let udp_sock_clone = Arc::clone(&udp_socket);
        let router_clone = Arc::clone(&self.router);
        let fake_pool_clone = self.fake_pool.clone();
        let upstream = self.upstream_addr;
        let doh_url = self.doh_url.clone();
        let doh_url_clone = doh_url.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let (len, client_addr) = match udp_sock_clone.recv_from(&mut buf).await {
                    Ok(res) => res,
                    Err(e) => {
                        tracing::warn!("DNS UDP recv error: {:?}", e);
                        continue;
                    }
                };

                let req_bytes = buf[..len].to_vec();
                let sock = Arc::clone(&udp_sock_clone);
                let router = Arc::clone(&router_clone);
                let fake_pool = fake_pool_clone.clone();
                let doh_url = doh_url_clone.clone();

                tokio::spawn(async move {
                    match Self::handle_query_with_doh(
                        &req_bytes,
                        router,
                        fake_pool,
                        upstream,
                        doh_url.as_deref(),
                    )
                    .await
                    {
                        Ok(resp_bytes) => {
                            let _ = sock.send_to(&resp_bytes, client_addr).await;
                        }
                        Err(e) => {
                            tracing::debug!("DNS UDP query error from {}: {:?}", client_addr, e);
                        }
                    }
                });
            }
        });

        // Task: Handle TCP queries
        if let Some(listener) = tcp_listener {
            let router = Arc::clone(&self.router);
            let fake_pool = self.fake_pool.clone();
            let doh_url = doh_url.clone();
            tokio::spawn(async move {
                loop {
                    let (stream, _client_addr) = match listener.accept().await {
                        Ok(c) => c,
                        Err(e) => {
                            tracing::debug!("DNS TCP accept error: {:?}", e);
                            continue;
                        }
                    };

                    let router = Arc::clone(&router);
                    let fake_pool = fake_pool.clone();
                    let doh_url = doh_url.clone();

                    tokio::spawn(async move {
                        Self::handle_tcp_dns_stream_with_doh(
                            stream, router, fake_pool, upstream, doh_url,
                        )
                        .await;
                    });
                }
            });
        }

        Ok(())
    }

    /// Reads one length-prefixed DNS-over-TCP query from `stream`, resolves it, and writes
    /// back the length-prefixed response before shutting down the stream.
    pub async fn handle_tcp_dns_stream<S>(
        stream: S,
        router: Arc<RouteMatcher>,
        fake_pool: FakeIpPool,
        upstream: SocketAddr,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        Self::handle_tcp_dns_stream_with_doh(stream, router, fake_pool, upstream, None).await;
    }

    /// [`handle_tcp_dns_stream`] with an optional RFC 8484 endpoint for
    /// non-corporate names.
    pub async fn handle_tcp_dns_stream_with_doh<S>(
        mut stream: S,
        router: Arc<RouteMatcher>,
        fake_pool: FakeIpPool,
        upstream: SocketAddr,
        doh_url: Option<Arc<str>>,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut len_buf = [0u8; 2];
        if tokio::time::timeout(TCP_DNS_READ_TIMEOUT, stream.read_exact(&mut len_buf))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return;
        }
        let req_len = u16::from_be_bytes(len_buf) as usize;
        let mut req_buf = vec![0u8; req_len];
        if tokio::time::timeout(TCP_DNS_READ_TIMEOUT, stream.read_exact(&mut req_buf))
            .await
            .ok()
            .and_then(|r| r.ok())
            .is_none()
        {
            return;
        }

        if let Ok(resp_bytes) =
            Self::handle_query_with_doh(&req_buf, router, fake_pool, upstream, doh_url.as_deref())
                .await
        {
            let resp_len = (resp_bytes.len() as u16).to_be_bytes();
            let _ = stream.write_all(&resp_len).await;
            let _ = stream.write_all(&resp_bytes).await;
        }
        let _ = stream.shutdown().await;
    }

    pub async fn handle_query(
        req_bytes: &[u8],
        router: Arc<RouteMatcher>,
        fake_pool: FakeIpPool,
        upstream: SocketAddr,
    ) -> Result<Vec<u8>> {
        Self::handle_query_with_doh(req_bytes, router, fake_pool, upstream, None).await
    }

    /// [`handle_query`] with an optional RFC 8484 endpoint.
    ///
    /// Corporate names are still answered locally with fake IPs and never
    /// forwarded, so enabling DoH cannot leak an internal hostname. For public
    /// names the DoH answer is synthesised into a normal DNS response carrying
    /// the client's original ID; a miss or a failure falls back to the plain
    /// UDP resolver, so a DoH outage degrades rather than breaks resolution.
    pub async fn handle_query_with_doh(
        req_bytes: &[u8],
        router: Arc<RouteMatcher>,
        fake_pool: FakeIpPool,
        upstream: SocketAddr,
        doh_url: Option<&str>,
    ) -> Result<Vec<u8>> {
        let mut decoder = BinDecoder::new(req_bytes);
        let request = Message::read(&mut decoder)
            .context("Failed to decode DNS request")?;

        let mut response = Message::new();
        response.set_id(request.id());
        response.set_message_type(MessageType::Response);
        response.set_op_code(request.op_code());
        response.set_recursion_desired(request.recursion_desired());
        response.set_recursion_available(true);
        response.set_authoritative(true);

        // Mirror EDNS0 if present in request (essential for systemd-resolved)
        if let Some(edns) = request.extensions().as_ref() {
            let mut resp_edns = edns.clone();
            resp_edns.set_dnssec_ok(false);
            response.set_edns(resp_edns);
        }

        // A request must carry exactly one question; multiple questions make
        // the answer ambiguous, and zero leaves nothing to resolve.
        if request.queries().len() != 1 {
            response.set_response_code(ResponseCode::FormErr);
            let mut out_bytes = Vec::with_capacity(512);
            let mut encoder = BinEncoder::new(&mut out_bytes);
            response.emit(&mut encoder)?;
            return Ok(out_bytes);
        }

        if let Some(query) = request.queries().first() {
            let name_str = query.name().to_utf8();
            let clean_domain = name_str.trim_end_matches('.');
            let is_corp = router.matches_domain(clean_domain);

            response.add_query(query.clone());

            if is_corp {
                match query.query_type() {
                    RecordType::A => {
                        let fake_ip = fake_pool.allocate_or_get(clean_domain).await;
                        let mut record = Record::from_rdata(
                            query.name().clone(),
                            5, // 5 seconds TTL as per spec
                            RData::A(A(fake_ip)),
                        );
                        record.set_record_type(RecordType::A);
                        response.add_answer(record);
                        response.set_response_code(ResponseCode::NoError);

                        let mut out_bytes = Vec::with_capacity(512);
                        let mut encoder = BinEncoder::new(&mut out_bytes);
                        response.emit(&mut encoder)?;
                        tracing::debug!("DNS resolved {} -> {} (Fake-IP)", clean_domain, fake_ip);
                        return Ok(out_bytes);
                    }
                    RecordType::AAAA => {
                        // Synthesize an IPv6 address inside fd00:64::/96 so
                        // Happy-Eyeballs capable applications still land in the
                        // TUN instead of bypassing ZTA over native IPv6.
                        let fake_v6 = fake_pool.allocate_or_get_v6(clean_domain).await;
                        let mut record = Record::from_rdata(
                            query.name().clone(),
                            5,
                            RData::AAAA(AAAA(fake_v6)),
                        );
                        record.set_record_type(RecordType::AAAA);
                        response.add_answer(record);
                        response.set_response_code(ResponseCode::NoError);

                        let mut out_bytes = Vec::with_capacity(512);
                        let mut encoder = BinEncoder::new(&mut out_bytes);
                        response.emit(&mut encoder)?;
                        tracing::debug!("DNS resolved {} -> {} (Fake-IPv6)", clean_domain, fake_v6);
                        return Ok(out_bytes);
                    }
                    _ => {
                        // Return empty NOERROR (NODATA) for corporate domains for all other query types
                        // (AAAA, HTTPS type 65, TXT, etc.). NEVER forward corporate domains upstream!
                        response.set_response_code(ResponseCode::NoError);
                        let mut out_bytes = Vec::with_capacity(512);
                        let mut encoder = BinEncoder::new(&mut out_bytes);
                        response.emit(&mut encoder)?;
                        tracing::debug!(
                            "DNS resolved {} -> NODATA ({:?})",
                            clean_domain,
                            query.query_type()
                        );
                        return Ok(out_bytes);
                    }
                }
            }
        }

        // Non-corporate name: try DoH first when configured.
        if let Some(url) = doh_url {
            if let Some(query) = request.queries().first() {
                let name = query.name().to_utf8();
                let clean = name.trim_end_matches('.');
                let qtype = query.query_type();
                // `doh::resolve` returns addresses, so only address questions
                // can be answered from it; other types go to the UDP resolver.
                let code: u16 = match qtype {
                    RecordType::A => 1,
                    RecordType::AAAA => 28,
                    _ => 0,
                };
                if code != 0 {
                    if let Some(answer) = crate::net::doh::resolve(url, clean, code).await {
                        // Rebuild the response around the client's own ID so the
                        // answer is a normal DNS reply, not a proxied blob.
                        let mut resp = Message::new();
                        resp.set_id(request.id());
                        resp.set_message_type(MessageType::Response);
                        resp.set_op_code(request.op_code());
                        resp.set_recursion_desired(request.recursion_desired());
                        resp.set_recursion_available(true);
                        resp.set_response_code(if answer.nxdomain {
                            ResponseCode::NXDomain
                        } else {
                            ResponseCode::NoError
                        });
                        resp.add_query(query.clone());
                        for addr in &answer.addrs {
                            let ttl = answer.ttl.max(1) as u32;
                            let rdata = match addr {
                                IpAddr::V4(v4) => RData::A(A(*v4)),
                                IpAddr::V6(v6) => RData::AAAA(AAAA(*v6)),
                            };
                            if (matches!(rdata, RData::A(_)) && code != 1)
                                || (matches!(rdata, RData::AAAA(_)) && code != 28)
                            {
                                continue;
                            }
                            let mut record = Record::from_rdata(query.name().clone(), ttl, rdata);
                            record.set_record_type(qtype);
                            resp.add_answer(record);
                        }
                        let mut out_bytes = Vec::with_capacity(512);
                        let mut encoder = BinEncoder::new(&mut out_bytes);
                        resp.emit(&mut encoder)?;
                        tracing::debug!(
                            "DNS resolved {} over DoH -> {} address(es)",
                            clean,
                            answer.addrs.len()
                        );
                        return Ok(out_bytes);
                    }
                    // Fall through to the plain resolver: DoH is an
                    // optimisation, not a hard dependency.
                    tracing::debug!("DoH miss for {} ({}), falling back to UDP", clean, url);
                }
            }
        }

        // Forward non-corporate query to upstream resolver. Connect the
        // socket so the kernel only delivers datagrams from the upstream
        // address, and match the DNS ID so a late reply to another query is
        // never handed to this client.
        let bind_addr = if upstream.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let up_sock = match UdpSocket::bind(bind_addr).await {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("Failed to bind UDP socket for upstream DNS: {:?}", e);
                response.set_response_code(ResponseCode::ServFail);
                let mut out_bytes = Vec::with_capacity(512);
                let mut encoder = BinEncoder::new(&mut out_bytes);
                response.emit(&mut encoder)?;
                return Ok(out_bytes);
            }
        };

        if let Err(e) = up_sock.connect(upstream).await {
            tracing::warn!("Failed to connect UDP socket to upstream DNS {}: {:?}", upstream, e);
            response.set_response_code(ResponseCode::ServFail);
            let mut out_bytes = Vec::with_capacity(512);
            let mut encoder = BinEncoder::new(&mut out_bytes);
            response.emit(&mut encoder)?;
            return Ok(out_bytes);
        }

        if let Err(e) = up_sock.send(req_bytes).await {
            tracing::warn!("Failed to send to upstream DNS {}: {:?}", upstream, e);
            response.set_response_code(ResponseCode::ServFail);
            let mut out_bytes = Vec::with_capacity(512);
            let mut encoder = BinEncoder::new(&mut out_bytes);
            response.emit(&mut encoder)?;
            return Ok(out_bytes);
        }

        let mut up_buf = [0u8; 4096];
        match tokio::time::timeout(
            std::time::Duration::from_secs(2),
            up_sock.recv(&mut up_buf),
        )
        .await
        {
            Ok(Ok(n)) if n >= 2 && u16::from_be_bytes([up_buf[0], up_buf[1]]) == request.id() => {
                Ok(up_buf[..n].to_vec())
            }
            _ => {
                response.set_response_code(ResponseCode::ServFail);
                let mut out_bytes = Vec::with_capacity(512);
                let mut encoder = BinEncoder::new(&mut out_bytes);
                response.emit(&mut encoder)?;
                Ok(out_bytes)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_fake_ip_allocation() {
        let pool = FakeIpPool::new();

        let ip1 = pool.allocate_or_get("git.example.corp").await;
        assert_eq!(ip1, Ipv4Addr::new(198, 18, 0, 1));
        assert!(FakeIpPool::is_fake_ip(ip1));

        let ip2 = pool.allocate_or_get("example.corp").await;
        assert_eq!(ip2, Ipv4Addr::new(198, 18, 0, 2));

        // Re-allocation should return identical IP
        let ip1_again = pool.allocate_or_get("git.example.corp").await;
        assert_eq!(ip1, ip1_again);

        // Reverse lookup
        let domain = pool.lookup_domain(ip1).await;
        assert_eq!(domain.as_deref(), Some("git.example.corp"));

        let domain2 = pool.lookup_domain(ip2).await;
        assert_eq!(domain2.as_deref(), Some("example.corp"));

        let unknown = pool.lookup_domain(Ipv4Addr::new(198, 18, 99, 99)).await;
        assert_eq!(unknown, None);
    }

    #[test]
    fn test_fake_v6_mapping() {
        let v4 = Ipv4Addr::new(198, 18, 0, 1);
        let v6 = fake_v6_from_v4(v4);
        assert_eq!(v6.to_string(), "fd00:64::c612:1");
        assert_eq!(fake_v4_from_v6(v6), Some(v4));
        assert!(is_fake_ip6(v6));
        assert!(!is_fake_ip6("2001:db8::1".parse().unwrap()));
        assert_eq!(
            fake_v4_from_v6("fd00:65::c612:1".parse().unwrap()),
            None
        );
    }

    #[tokio::test]
    async fn test_fake_ip_wrap_around_evicts_old_domain() {        let pool = FakeIpPool::new();
        let ip_first = pool.allocate_or_get("old.example.corp").await;
        assert_eq!(ip_first, Ipv4Addr::from(FAKE_IP_START));

        // Force wrap-around back to FAKE_IP_START
        {
            let mut s = pool.state.write().await;
            s.current_ip = FAKE_IP_START;
        }

        let ip_reused = pool.allocate_or_get("new.example.corp").await;
        assert_eq!(ip_reused, ip_first);
        assert_eq!(
            pool.lookup_domain(ip_reused).await.as_deref(),
            Some("new.example.corp")
        );

        // Allocating old.example.corp again must allocate a fresh IP, not the overwritten one
        let ip_old_reallocated = pool.allocate_or_get("old.example.corp").await;
        assert_ne!(ip_old_reallocated, ip_reused);
    }

    #[tokio::test]
    async fn test_dns_server_corporate_queries() {
        use hickory_proto::op::{Message, Query};
        use hickory_proto::rr::{Name, RecordType};
        use std::str::FromStr;

        let pool = FakeIpPool::new();
        let mut router = RouteMatcher::new();
        router.fqdn_includes.push(crate::dataplane::router::DomainPattern::parse("*.example.corp"));
        let router = Arc::new(router);
        let dummy_upstream = "127.0.0.1:53".parse().unwrap();

        // 1. Test A record query for app.internal.example.corp
        let mut msg_a = Message::new();
        msg_a.set_id(1234);
        msg_a.add_query(Query::query(
            Name::from_str("app.internal.example.corp.").unwrap(),
            RecordType::A,
        ));
        let mut req_bytes_a = Vec::new();
        let mut encoder = BinEncoder::new(&mut req_bytes_a);
        msg_a.emit(&mut encoder).unwrap();

        let resp_bytes_a = DnsServer::handle_query(&req_bytes_a, Arc::clone(&router), pool.clone(), dummy_upstream)
            .await
            .expect("handle_query failed");
        let resp_a = Message::from_vec(&resp_bytes_a).expect("parse response");
        assert_eq!(resp_a.response_code(), ResponseCode::NoError);
        assert_eq!(resp_a.answers().len(), 1);
        if let Some(RData::A(ip)) = resp_a.answers()[0].data() {
            assert!(FakeIpPool::is_fake_ip(ip.0));
        } else {
            panic!("Expected A record in answer");
        }

        // 2. AAAA records for corporate domains return a synthetic IPv6 from
        //    fd00:64::/96, so Happy-Eyeballs apps cannot silently bypass ZTA
        //    over native IPv6. Only valid once `run.rs` has installed the TUN
        //    address and the fd00:64::/96 route; see `docs/architecture.md`.
        let mut msg_aaaa = Message::new();
        msg_aaaa.set_id(5678);
        msg_aaaa.add_query(Query::query(
            Name::from_str("app.internal.example.corp.").unwrap(),
            RecordType::AAAA,
        ));
        let mut req_bytes_aaaa = Vec::new();
        let mut encoder = BinEncoder::new(&mut req_bytes_aaaa);
        msg_aaaa.emit(&mut encoder).unwrap();

        let resp_bytes_aaaa = DnsServer::handle_query(&req_bytes_aaaa, Arc::clone(&router), pool.clone(), dummy_upstream)
            .await
            .expect("handle_query failed");
        let resp_aaaa = Message::from_vec(&resp_bytes_aaaa).expect("parse response");
        assert_eq!(resp_aaaa.response_code(), ResponseCode::NoError);
        assert_eq!(resp_aaaa.answers().len(), 1);
        match resp_aaaa.answers()[0].data() {
            Some(RData::AAAA(v6)) => {
                assert!(is_fake_ip6(v6.0));
                assert_eq!(
                    pool.lookup_domain_any(IpAddr::V6(v6.0)).await.as_deref(),
                    Some("app.internal.example.corp")
                );
            }
            other => panic!("Expected AAAA record in answer, got {:?}", other),
        }

        // 3. Test HTTPS (type 65) record query (NODATA, must NOT forward upstream)
        let mut msg_https = Message::new();
        msg_https.set_id(9999);
        msg_https.add_query(Query::query(
            Name::from_str("app.internal.example.corp.").unwrap(),
            RecordType::HTTPS,
        ));
        let mut req_bytes_https = Vec::new();
        let mut encoder = BinEncoder::new(&mut req_bytes_https);
        msg_https.emit(&mut encoder).unwrap();

        let resp_bytes_https = DnsServer::handle_query(&req_bytes_https, Arc::clone(&router), pool.clone(), dummy_upstream)
            .await
            .expect("handle_query failed");
        let resp_https = Message::from_vec(&resp_bytes_https).expect("parse response");
        assert_eq!(resp_https.response_code(), ResponseCode::NoError);
        assert_eq!(resp_https.answers().len(), 0);
    }
}
