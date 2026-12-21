use crate::dataplane::router::RouteMatcher;
use crate::dataplane::steering::MuxSet;
use crate::net::fakeip::{is_fake_ip6, FakeIpPool};
use anyhow::{bail, Context, Result};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Time allowed for a local SOCKS5/HTTP handshake before a client is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
/// Time allowed for a direct (non-corporate) outbound TCP connection.
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Upper bound for one local HTTP proxy request header.
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// What the local proxy should do with a parsed destination.
#[derive(Debug, PartialEq, Eq)]
enum Destination {
    /// A corporate destination: authority passed to the HTTP/2 CONNECT mux.
    Corporate(String),
    /// A non-corporate destination: dial directly from the host.
    Direct(String),
}

pub struct Socks5Server {
    listen_addr: SocketAddr,
    router: Arc<RouteMatcher>,
    mux: Arc<MuxSet>,
    /// Shared with the embedded DNS server. Needed to map a client that sends
    /// a synthetic IPv4/IPv6 literal back to its corporate FQDN.
    fake_pool: Option<FakeIpPool>,
}

impl Socks5Server {
    pub fn new(
        listen_addr: SocketAddr,
        router: Arc<RouteMatcher>,
        mux: Arc<MuxSet>,
    ) -> Self {
        Self {
            listen_addr,
            router,
            mux,
            fake_pool: None,
        }
    }

    /// Attach the process Fake-IP pool so SOCKS5 IPv4/IPv6 literals that came
    /// from the local Fake-IP DNS server can still be tunnelled by FQDN.
    pub fn with_fake_pool(mut self, fake_pool: FakeIpPool) -> Self {
        self.fake_pool = Some(fake_pool);
        self
    }

    pub async fn run(&self) -> Result<()> {
        let listener = TcpListener::bind(self.listen_addr)
            .await
            .with_context(|| format!("Failed to bind local proxy listener on {}", self.listen_addr))?;

        tracing::info!("SOCKS5h/HTTP-CONNECT proxy listening on {}", self.listen_addr);

        loop {
            let (stream, peer_addr) = match listener.accept().await {
                Ok(conn) => conn,
                Err(e) => {
                    tracing::warn!("Failed to accept proxy connection: {:?}", e);
                    continue;
                }
            };

            let router = Arc::clone(&self.router);
            let mux = Arc::clone(&self.mux);
            let fake_pool = self.fake_pool.clone();

            tokio::spawn(async move {
                if let Err(e) = Self::handle_client(stream, peer_addr, router, mux, fake_pool).await {
                    tracing::debug!("Connection from {} closed with error: {:?}", peer_addr, e);
                }
            });
        }
    }

    async fn handle_client(
        mut stream: TcpStream,
        peer_addr: SocketAddr,
        router: Arc<RouteMatcher>,
        mux: Arc<MuxSet>,
        fake_pool: Option<FakeIpPool>,
    ) -> Result<()> {
        let _ = stream.set_nodelay(true);

        // The local listener is dual-protocol: SOCKS5 starts with 0x05, an
        // HTTP proxy request starts with a method token such as "CONNECT".
        let mut first_byte = [0u8; 1];
        tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read_exact(&mut first_byte))
            .await
            .context("timed out reading proxy greeting")??;

        if first_byte[0] == 0x05 {
            let request = tokio::time::timeout(
                HANDSHAKE_TIMEOUT,
                Self::negotiate_socks5(&mut stream),
            )
            .await
            .context("timed out during SOCKS5 handshake")??;

            let destination = match Self::resolve_destination(
                &router,
                fake_pool.as_ref(),
                &request.host,
                request.ip,
                request.port,
            )
            .await
            {
                Ok(d) => d,
                Err(e) => {
                    tracing::warn!("SOCKS5 destination rejected for {}: {e:#}", peer_addr);
                    let _ = Self::write_socks5_reply(&mut stream, 0x02).await;
                    return Ok(());
                }
            };

            let authority = match &destination {
                Destination::Corporate(a) | Destination::Direct(a) => a.clone(),
            };
            tracing::info!(
                "SOCKS5 request for {} ({:?}) from {}",
                authority,
                destination,
                peer_addr
            );

            match Self::open_and_relay(&mut stream, &destination, &mux, peer_addr, true).await {
                Ok(()) => {}
                Err(e) => {
                    tracing::warn!("SOCKS5 relay for {} failed: {e:#}", authority);
                }
            }
        } else {
            Self::handle_http_proxy(stream, first_byte[0], peer_addr, router, mux, fake_pool).await?;
        }

        Ok(())
    }

    /// Complete the SOCKS5 version/method and CONNECT request negotiation.
    async fn negotiate_socks5(stream: &mut TcpStream) -> Result<SocksRequest> {
        // Version byte was already consumed by the caller.
        let mut nmethods_buf = [0u8; 1];
        stream.read_exact(&mut nmethods_buf).await?;
        let nmethods = nmethods_buf[0] as usize;
        if nmethods == 0 {
            bail!("SOCKS5 client offered no authentication methods");
        }
        let mut methods = vec![0u8; nmethods];
        stream.read_exact(&mut methods).await?;

        // NO AUTH (0x00) is the only method. Local listener binds loopback by default.
        if !methods.contains(&0x00) {
            stream.write_all(&[0x05, 0xFF]).await?;
            bail!("Client does not support NO_AUTH");
        }
        stream.write_all(&[0x05, 0x00]).await?;

        let mut req_header = [0u8; 4];
        stream.read_exact(&mut req_header).await?;
        let version = req_header[0];
        let cmd = req_header[1];
        let atyp = req_header[3];

        if version != 0x05 {
            bail!("Unsupported SOCKS version: {}", version);
        }
        if cmd != 0x01 {
            let _ = Self::write_socks5_reply(stream, 0x07).await;
            bail!("Unsupported SOCKS5 command: {}", cmd);
        }

        let (host, ip, port) = match atyp {
            0x01 => {
                let mut ip_buf = [0u8; 4];
                stream.read_exact(&mut ip_buf).await?;
                let ip = IpAddr::V4(Ipv4Addr::from(ip_buf));
                let mut port_buf = [0u8; 2];
                stream.read_exact(&mut port_buf).await?;
                (ip.to_string(), Some(ip), u16::from_be_bytes(port_buf))
            }
            0x03 => {
                let mut len_buf = [0u8; 1];
                stream.read_exact(&mut len_buf).await?;
                let len = len_buf[0] as usize;
                if len == 0 {
                    bail!("Empty SOCKS5 domain name");
                }
                let mut domain_buf = vec![0u8; len];
                stream.read_exact(&mut domain_buf).await?;
                let domain = String::from_utf8(domain_buf)
                    .map_err(|_| anyhow::anyhow!("Invalid domain utf8"))?;
                let mut port_buf = [0u8; 2];
                stream.read_exact(&mut port_buf).await?;
                let port = u16::from_be_bytes(port_buf);
                if port == 0 {
                    bail!("SOCKS5 destination port is zero");
                }
                (domain, None, port)
            }
            0x04 => {
                let mut ip_buf = [0u8; 16];
                stream.read_exact(&mut ip_buf).await?;
                let ip = IpAddr::V6(Ipv6Addr::from(ip_buf));
                let mut port_buf = [0u8; 2];
                stream.read_exact(&mut port_buf).await?;
                (ip.to_string(), Some(ip), u16::from_be_bytes(port_buf))
            }
            other => {
                let _ = Self::write_socks5_reply(stream, 0x08).await;
                bail!("Unsupported ATYP: {}", other);
            }
        };

        Ok(SocksRequest { host, ip, port })
    }

    async fn write_socks5_reply(stream: &mut TcpStream, code: u8) -> std::io::Result<()> {
        // BND.ADDR/BND.PORT are optional for CONNECT; all-zero IPv4 is the
        // conventional value accepted by curl, browsers and most SOCKS clients.
        stream
            .write_all(&[0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
    }

    /// Resolve a SOCKS5 target to either a corporate tunnel authority (FQDN or
    /// CIDR IP) or a direct destination. Synthetic Fake-IPs must be mapped
    /// back to their FQDN before any routing decision, otherwise apps that
    /// resolved enterprise names through our local DNS would bypass ZTNA.
    async fn resolve_destination(
        router: &RouteMatcher,
        fake_pool: Option<&FakeIpPool>,
        host: &str,
        ip: Option<IpAddr>,
        port: u16,
    ) -> Result<Destination> {
        let parsed_host_ip = ip.or_else(|| host.trim_matches(['[', ']']).parse::<IpAddr>().ok());

        // Synthetic addresses from the local Fake-IP DNS server.
        if let Some(IpAddr::V4(v4)) = parsed_host_ip {
            if FakeIpPool::is_fake_ip(v4) {
                let Some(pool) = fake_pool else {
                    bail!("destination {v4} is a Fake-IP but no Fake-IP pool is attached");
                };
                let Some(domain) = pool.lookup_domain(v4).await else {
                    bail!("unallocated Fake-IP {v4}");
                };
                return Ok(Destination::Corporate(format_authority(&domain, port)?));
            }
        }
        if let Some(IpAddr::V6(v6)) = parsed_host_ip {
            if is_fake_ip6(v6) {
                let Some(pool) = fake_pool else {
                    bail!("destination {v6} is a Fake-IPv6 but no Fake-IP pool is attached");
                };
                let Some(domain) = pool.lookup_domain_any(IpAddr::V6(v6)).await else {
                    bail!("unallocated Fake-IPv6 {v6}");
                };
                return Ok(Destination::Corporate(format_authority(&domain, port)?));
            }
        }

        if router.should_route(host, parsed_host_ip) {
            Ok(Destination::Corporate(format_authority(host, port)?))
        } else {
            Ok(Destination::Direct(format_authority(host, port)?))
        }
    }

    /// Open the appropriate outbound transport and relay bytes both ways.
    /// `socks5_success` controls whether a SOCKS5 reply is written before
    /// relaying; HTTP CONNECT replies are written by the HTTP handler.
    async fn open_and_relay(
        stream: &mut TcpStream,
        destination: &Destination,
        mux: &MuxSet,
        peer_addr: SocketAddr,
        socks5_success: bool,
    ) -> Result<()> {
        match destination {
            Destination::Corporate(authority) => {
                match mux.open_tcp_tunnel(authority, Some(peer_addr)).await {
                    Ok(tunnel) => {
                        if socks5_success {
                            Self::write_socks5_reply(stream, 0x00).await?;
                        }
                        let _ = mux
                            .relay_tcp_stream(stream, tunnel, authority, Some(peer_addr))
                            .await;
                        Ok(())
                    }
                    Err(e) => {
                        tracing::warn!("Failed to open ZTNA tunnel for {authority}: {e:#}");
                        if socks5_success {
                            let _ = Self::write_socks5_reply(stream, 0x02).await;
                        }
                        Err(e)
                    }
                }
            }
            Destination::Direct(authority) => {
                let direct = tokio::time::timeout(
                    DIRECT_CONNECT_TIMEOUT,
                    TcpStream::connect(authority),
                )
                .await
                .context("timed out opening direct TCP connection")?
                .with_context(|| format!("Failed direct connect to {authority}"))?;
                let _ = direct.set_nodelay(true);
                if socks5_success {
                    Self::write_socks5_reply(stream, 0x00).await?;
                }
                let mut direct = direct;
                let _ = tokio::io::copy_bidirectional(stream, &mut direct).await;
                Ok(())
            }
        }
    }

    /// Minimal HTTP CONNECT proxy support on the same listener. This lets
    /// browsers, curl, git and Java tools that only know an HTTP proxy use the
    /// same local socket endpoint as SOCKS5 clients.
    async fn handle_http_proxy(
        mut stream: TcpStream,
        first_byte: u8,
        peer_addr: SocketAddr,
        router: Arc<RouteMatcher>,
        mux: Arc<MuxSet>,
        fake_pool: Option<FakeIpPool>,
    ) -> Result<()> {
        let mut buf = Vec::with_capacity(1024);
        buf.push(first_byte);
        let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        loop {
            if let Some(pos) = find_header_end(&buf) {
                let header = String::from_utf8_lossy(&buf[..pos]).to_string();
                let (method, target) = parse_http_request_line(&header);
                if !method.eq_ignore_ascii_case("CONNECT") {
                    let body = "Only HTTP CONNECT is supported on this local proxy port\n";
                    let response = format!(
                        "HTTP/1.1 405 Method Not Allowed\r\nAllow: CONNECT\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    bail!("HTTP method {method} is not CONNECT");
                }
                let Some((host, ip, port)) = parse_connect_target(&target) else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    bail!("invalid HTTP CONNECT target: {target}");
                };

                let destination = match Self::resolve_destination(
                    &router,
                    fake_pool.as_ref(),
                    &host,
                    ip,
                    port,
                )
                .await
                {
                    Ok(d) => d,
                    Err(e) => {
                        tracing::warn!("HTTP CONNECT destination rejected for {peer_addr}: {e:#}");
                        let _ = stream
                            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return Ok(());
                    }
                };

                let authority = match &destination {
                    Destination::Corporate(a) | Destination::Direct(a) => a.clone(),
                };
                tracing::info!("HTTP CONNECT request for {} ({:?}) from {}", authority, destination, peer_addr);

                // Establish outbound before acknowledging 200, so a failed
                // policy/auth handshake reaches the client as an HTTP error.
                enum HttpOutbound {
                    Corporate(crate::dataplane::stream::H2TunnelStream),
                    Direct(TcpStream),
                }
                let outbound_result: Result<HttpOutbound> = match &destination {
                    Destination::Corporate(a) => {
                        match mux.open_tcp_tunnel(a, Some(peer_addr)).await {
                            Ok(tunnel) => Ok(HttpOutbound::Corporate(tunnel)),
                            Err(e) => Err(e),
                        }
                    }
                    Destination::Direct(a) => {
                        match tokio::time::timeout(DIRECT_CONNECT_TIMEOUT, TcpStream::connect(a)).await {
                            Ok(Ok(direct)) => {
                                let _ = direct.set_nodelay(true);
                                Ok(HttpOutbound::Direct(direct))
                            }
                            Ok(Err(e)) => Err(anyhow::Error::new(e)),
                            Err(_) => Err(anyhow::anyhow!("timed out connecting to {a}")),
                        }
                    }
                };

                match outbound_result {
                    Ok(outbound) => {
                        stream
                            .write_all(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: open-cisco-zta\r\n\r\n")
                            .await?;
                        match outbound {
                            HttpOutbound::Corporate(tunnel) => {
                                // Use MuxSet's relay path so a degraded
                                // connector still gets the initial-handshake
                                // replay/retry behavior, exactly like SOCKS5.
                                let _ = mux
                                    .relay_tcp_stream(&mut stream, tunnel, &authority, Some(peer_addr))
                                    .await;
                            }
                            HttpOutbound::Direct(mut direct) => {
                                let _ = tokio::io::copy_bidirectional(&mut stream, &mut direct).await;
                            }
                        }
                        return Ok(());
                    }
                    Err(e) => {
                        tracing::warn!("HTTP CONNECT for {authority} failed: {e:#}");
                        let _ = stream
                            .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                        return Ok(());
                    }
                }
            } else if buf.len() >= MAX_HTTP_HEADER_BYTES {
                let _ = stream
                    .write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                bail!("HTTP proxy request header too large");
            } else {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    bail!("timed out reading HTTP proxy request");
                }
                let mut byte = [0u8; 1];
                tokio::time::timeout(remaining, stream.read_exact(&mut byte))
                    .await
                    .context("timed out reading HTTP proxy request")??;
                buf.push(byte[0]);
            }
        }
    }
}

fn format_authority(host: &str, port: u16) -> Result<String> {
    let host = host.trim();
    if host.is_empty() {
        bail!("empty destination host");
    }
    // Bare IPv6 literals must be bracketed in an HTTP authority; domains and
    // IPv4 literals are left as-is.
    if let Ok(v6) = host.trim_matches(['[', ']']).parse::<Ipv6Addr>() {
        Ok(format!("[{}]:{}", v6, port))
    } else {
        Ok(format!("{}:{}", host.trim_matches(['[', ']']), port))
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_http_request_line(header: &str) -> (String, String) {
    let first = header.lines().next().unwrap_or("").trim();
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    (method, target)
}

/// Parse `host:port`, `[v6]:port`, or a bracket-less IPv6 with an optional
/// trailing port. A missing port defaults to 443, as HTTP CONNECT requires an
/// authority and most callers use TLS ports.
fn parse_connect_target(target: &str) -> Option<(String, Option<IpAddr>, u16)> {
    let target = target.trim();
    if target.is_empty() {
        return None;
    }
    if let Some(rest) = target.strip_prefix('[') {
        let (inside, after) = rest.split_once(']')?;
        let port = if let Some(after) = after.strip_prefix(':') {
            after.parse::<u16>().ok()?
        } else if after.is_empty() {
            443
        } else {
            return None;
        };
        if port == 0 {
            return None;
        }
        if let Ok(ip) = inside.parse::<Ipv6Addr>() {
            return Some((inside.to_string(), Some(IpAddr::V6(ip)), port));
        }
        return None;
    }
    if let Ok(ip) = target.parse::<Ipv6Addr>() {
        return Some((ip.to_string(), Some(IpAddr::V6(ip)), 443));
    }
    if let Some((host, port)) = target.rsplit_once(':') {
        if host.is_empty() || host.contains(':') {
            return None;
        }
        if let Ok(port) = port.parse::<u16>() {
            if port == 0 {
                return None;
            }
            return Some((
                host.to_string(),
                host.parse::<IpAddr>().ok(),
                port,
            ));
        }
    }
    // Domain without explicit port.
    Some((target.to_string(), None, 443))
}

#[derive(Debug)]
struct SocksRequest {
    host: String,
    ip: Option<IpAddr>,
    port: u16,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::schema::{FqdnFilter, ResourceConfig};

    fn corporate_router() -> RouteMatcher {
        RouteMatcher::from_resource_configs(&[ResourceConfig {
            id: "r".into(),
            label: None,
            cidr: None,
            fqdn: Some(FqdnFilter {
                include: vec!["*.corp.example".into()],
                exclude: vec![],
            }),
        }])
    }

    #[test]
    fn parses_connect_authorities() {
        assert_eq!(
            parse_connect_target("app.corp.example:8443"),
            Some(("app.corp.example".into(), None, 8443))
        );
        assert_eq!(
            parse_connect_target("[2001:db8::5]:443"),
            Some((
                "2001:db8::5".into(),
                Some("2001:db8::5".parse().unwrap()),
                443
            ))
        );
        assert_eq!(
            parse_connect_target("2001:db8::5"),
            Some((
                "2001:db8::5".into(),
                Some("2001:db8::5".parse().unwrap()),
                443
            ))
        );
        assert_eq!(parse_connect_target("app.corp.example"), Some(("app.corp.example".into(), None, 443)));
        assert_eq!(parse_connect_target(""), None);
        assert_eq!(parse_connect_target("host:0"), None);
        assert_eq!(parse_connect_target("host:not-a-port"), Some(("host:not-a-port".into(), None, 443)));
    }

    #[tokio::test]
    async fn corporate_domains_use_tunnel_and_public_domains_direct() {
        let router = corporate_router();
        let pool = FakeIpPool::new();
        assert_eq!(
            Socks5Server::resolve_destination(&router, Some(&pool), "app.corp.example", None, 443)
                .await
                .unwrap(),
            Destination::Corporate("app.corp.example:443".into())
        );
        assert_eq!(
            Socks5Server::resolve_destination(&router, Some(&pool), "example.org", None, 80)
                .await
                .unwrap(),
            Destination::Direct("example.org:80".into())
        );
    }

    #[tokio::test]
    async fn fake_ip_literals_map_back_to_corporate_fqdn() {
        let router = corporate_router();
        let pool = FakeIpPool::new();
        let v4 = pool.allocate_or_get("app.corp.example").await;
        let v6 = pool.allocate_or_get_v6("app.corp.example").await;
        assert_eq!(
            Socks5Server::resolve_destination(&router, Some(&pool), &v4.to_string(), Some(IpAddr::V4(v4)), 443)
                .await
                .unwrap(),
            Destination::Corporate("app.corp.example:443".into())
        );
        assert_eq!(
            Socks5Server::resolve_destination(&router, Some(&pool), &v6.to_string(), Some(IpAddr::V6(v6)), 8443)
                .await
                .unwrap(),
            Destination::Corporate("app.corp.example:8443".into())
        );
    }

    #[tokio::test]
    async fn unallocated_fake_ip_is_rejected() {
        let router = corporate_router();
        let pool = FakeIpPool::new();
        let fake = "198.18.0.99".parse::<Ipv4Addr>().unwrap();
        assert!(FakeIpPool::is_fake_ip(fake));
        assert!(Socks5Server::resolve_destination(&router, Some(&pool), &fake.to_string(), Some(IpAddr::V4(fake)), 443)
            .await
            .is_err());
    }
}
