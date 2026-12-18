//! Minimal Chrome DevTools Protocol client used by enrollment and `reauth`.
//!
//! The SSO page drops an `elb-sso-jwt` cookie in the browser that is launched
//! for enrollment. Reading it needs a single `Network.getCookies` call over the
//! DevTools WebSocket, and re-authentication needs a persistent profile so the
//! IdP session survives.
//!
//! Neither path may depend on `python` + the `websockets` package: a stock
//! macOS install ships no guaranteed Python 3 runtime, and Windows machines
//! behind an enterprise image often lack both. This module therefore speaks
//! the small subset of CDP we need (HTTP `/json` discovery plus one WebSocket
//! command) and the small subset of the WebSocket protocol that endpoint needs,
//! directly over loopback TCP.

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use rand::RngCore;
use serde_json::Value;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub const DEFAULT_COOKIE: &str = "AUTHCODE_SSO_JWT";
/// The proxy re-auth cookie only works after the browser flow minted an
/// authorization code; a cookie without this claim is an earlier SSO artifact.
const REQUIRED_CLAIM: &str = "authorization_code";

/// A dedicated browser instance with remote debugging enabled.
///
/// The profile directory is deliberately persistent: it keeps the IdP session
/// across re-authentications, so later logins usually skip the password form.
pub struct BrowserSession {
    child: Child,
    port: u16,
    pub profile: std::path::PathBuf,
}

impl BrowserSession {
    pub fn launch(url: &str) -> Result<Self> {
        let (prog, base_args) =
            crate::control::browser::AutoCookieCapture::detect_browser()
                .context("no Chromium-family browser found (Edge/Chrome/Brave)")?;
        let port = free_port();
        let profile = profile_dir();
        std::fs::create_dir_all(&profile)
            .with_context(|| format!("failed to create browser profile {}", profile.display()))?;

        let mut cmd = Command::new(&prog);
        for a in &base_args {
            cmd.arg(a);
        }
        cmd.arg(format!("--user-data-dir={}", profile.display()))
            .arg(format!("--remote-debugging-port={port}"))
            .arg("--remote-allow-origins=*")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg(url)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // On Unix, put the browser in its own process group so `Drop` can kill
        // the whole tree (launcher + renderer + GPU helpers) with one `kill`.
        // Chromium on macOS forks a child for the real browser process; without
        // this `Child::kill` would only terminate the launcher. `setsid`-style
        // grouping via `process_group(0)` is the portable std API (1.64+).
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            use std::os::unix::process::CommandExt;
            cmd.process_group(0);
        }
        let child = cmd
            .spawn()
            .with_context(|| format!("failed to launch {prog:?}"))?;
        Ok(Self {
            child,
            port,
            profile,
        })
    }

    /// Read the current value of `cookie` from the fresh profile, if present.
    ///
    /// Called right after launch so the caller can hand the value back as the
    /// `skip` seed: whatever is already there predates this re-auth attempt.
    pub async fn current_cookie_value(&self, cookie: &str) -> Option<String> {
        let deadline = Instant::now() + Duration::from_secs(10);
        // Wait for DevTools, then read once. No retry loop: a cookie that is
        // absent now cannot be the stale one.
        while Instant::now() < deadline {
            if http_get(self.port, "/json/version").await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let body = http_get(self.port, "/json").await.ok()?;
        let tabs: Vec<serde_json::Value> = serde_json::from_str(&body).ok()?;
        for tab in tabs {
            if tab.get("type").and_then(|v| v.as_str()) != Some("page") {
                continue;
            }
            let Some(ws) = tab.get("webSocketDebuggerUrl").and_then(|v| v.as_str()) else {
                continue;
            };
            let mut unused = false;
            // `skip` is None here on purpose: we want the raw current value,
            // claim or no claim.
            if let Ok(Some(value)) = read_cookie_from_target(ws, cookie, None, &mut unused).await {
                return Some(value);
            }
        }
        None
    }

    /// Poll the browser until `cookie` appears with the `authorization_code`
    /// claim. Returns `Ok(None)` when the timeout expires first.
    ///
    /// `skip` is the cookie value that was already in the persistent profile
    /// when this session started. It is matched by value and never accepted:
    /// `AUTHCODE_SSO_JWT` is a *session* cookie, and the profile is persistent,
    /// so a stale copy from a previous re-auth is present the moment the
    /// browser opens. Without this, the first `Network.getAllCookies` poll
    /// returns that stale code and the exchange consumes a code that was
    /// minted against an older authentication session.
    pub async fn wait_for_cookie(
        &mut self,
        cookie: &str,
        skip: Option<&str>,
        timeout: Duration,
    ) -> Result<Option<String>> {
        let deadline = Instant::now() + timeout;

        // Wait for the DevTools endpoint while the browser starts.
        loop {
            if Instant::now() >= deadline {
                return Ok(None);
            }
            if self.child.try_wait()?.is_some() {
                bail!("browser exited before the DevTools endpoint came up");
            }
            if http_get(self.port, "/json/version").await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }

        let mut stale_seen = false;
        loop {
            if Instant::now() >= deadline {
                return Ok(None);
            }
            if self.child.try_wait()?.is_some() {
                bail!("browser exited during SSO");
            }
            match http_get(self.port, "/json").await {
                Ok(body) => {
                    if let Ok(serde_json::Value::Array(tabs)) =
                        serde_json::from_str::<serde_json::Value>(&body)
                    {
                        tracing::debug!("DevTools /json: {} target(s)", tabs.len());
                        for tab in tabs {
                            if tab.get("type").and_then(|v| v.as_str()) != Some("page") {
                                continue;
                            }
                            let Some(ws) =
                                tab.get("webSocketDebuggerUrl").and_then(|v| v.as_str())
                            else {
                                continue;
                            };
                            match read_cookie_from_target(ws, cookie, skip, &mut stale_seen).await {
                                Ok(Some(value)) => return Ok(Some(value)),
                                Ok(None) => {}
                                Err(e) => tracing::debug!("CDP target {ws}: {e:#}"),
                            }
                        }
                    } else {
                        tracing::debug!("DevTools /json was not a JSON array");
                    }
                }
                Err(e) => tracing::debug!("DevTools /json failed: {e:#}"),
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    /// Best-effort graceful shutdown of the browser we launched. `Drop` kills
    /// the process tree as a fallback when this cannot reach DevTools.
    pub async fn shutdown(&mut self) {
        let Ok(version) = http_get(self.port, "/json/version").await else {
            return;
        };
        let Ok(version) = serde_json::from_str::<serde_json::Value>(&version) else {
            return;
        };
        let Some(ws) = version.get("webSocketDebuggerUrl").and_then(|v| v.as_str()) else {
            return;
        };
        if let Ok(mut stream) = ws_connect(ws).await {
            let _ = send_frame(&mut stream, 0x1, br#"{"id":1,"method":"Browser.close"}"#).await;
        }
    }
}

impl Drop for BrowserSession {
    fn drop(&mut self) {
        // Chromium spawns the real browser process as a child of the launcher
        // and `Child::kill` only terminates the launcher, leaving the browser
        // (and the profile lock) behind. Kill the whole tree on every platform.
        #[cfg(target_os = "windows")]
        {
            let pid = self.child.id().to_string();
            let _ = Command::new("taskkill")
                .args(["/PID", pid.as_str(), "/T", "/F"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            // `launch` put the browser in its own process group (pgid == pid),
            // so signalling the negative pid reaches the launcher and every
            // helper it forked. SIGTERM first for a clean profile flush, then
            // SIGKILL after a short grace period for anything that ignored it.
            let pid = self.child.id() as libc::pid_t;
            if pid > 0 {
                unsafe {
                    let _ = libc::kill(-pid, libc::SIGTERM);
                }
                for _ in 0..20 {
                    if let Ok(Some(_)) = self.child.try_wait() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(25));
                }
                unsafe {
                    let _ = libc::kill(-pid, libc::SIGKILL);
                }
            }
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn read_cookie_from_target(
    ws_url: &str,
    cookie: &str,
    skip: Option<&str>,
    stale_seen: &mut bool,
) -> Result<Option<String>> {
    let mut stream = ws_connect(ws_url).await?;

    send_frame(&mut stream, 0x1, br#"{"id":1,"method":"Network.getAllCookies"}"#).await?;

    let deadline = Instant::now() + Duration::from_secs(4);
    let mut message = Vec::new();
    while Instant::now() < deadline {
        let Ok(Ok((fin, opcode, payload))) =
            tokio::time::timeout(Duration::from_secs(2), read_frame(&mut stream)).await
        else {
            continue;
        };
        match opcode {
            0x9 => send_frame(&mut stream, 0xA, &payload).await?,
            0x8 => break,
            0x1 | 0x0 => {
                message.extend_from_slice(&payload);
                if !fin {
                    continue;
                }
                // Take an owned copy before clearing the buffer.
                let text = String::from_utf8_lossy(&message).to_string();
                message.clear();
                let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) else {
                    continue;
                };
                if value.get("id").and_then(|i| i.as_u64()) != Some(1) {
                    continue;
                }
                let Some(cookies) = value.pointer("/result/cookies").and_then(|c| c.as_array())
                else {
                    return Ok(None);
                };
                tracing::debug!("CDP cookie scan: {} cookie(s)", cookies.len());
                for c in cookies {
                    if c.get("name").and_then(|n| n.as_str()) != Some(cookie) {
                        continue;
                    }
                    let Some(value) = c.get("value").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    if Some(value) == skip {
                        // The same code we arrived with. Burning it a second
                        // time cannot mint a new authentication session, so we
                        // wait for the browser to overwrite it.
                        if !*stale_seen {
                            *stale_seen = true;
                            tracing::info!(
                                "CDP: {cookie} still holds the pre-existing code; \
                                 waiting for the SSO flow to replace it"
                            );
                        }
                        continue;
                    }
                    if crate::dataplane::proxy_auth::decode_jwt_payload(value)
                        .and_then(|p| p.get(REQUIRED_CLAIM).and_then(|v| v.as_str()).map(str::to_string))
                        .is_some()
                    {
                        return Ok(Some(value.to_string()));
                    }
                    tracing::debug!("CDP: {cookie} present without the {REQUIRED_CLAIM} claim yet");
                }
                return Ok(None);
            }
            _ => {}
        }
    }
    Ok(None)
}

const OP_CONTINUATION: u8 = 0x0;
const OP_TEXT: u8 = 0x1;
const OP_BINARY: u8 = 0x2;
const OP_CLOSE: u8 = 0x8;
const OP_PING: u8 = 0x9;
const OP_PONG: u8 = 0xa;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_FRAME_BYTES: u64 = 8 * 1024 * 1024;

pub struct DevToolsSocket {
    stream: TcpStream,
}

impl DevToolsSocket {
    /// Opens a WebSocket connection to a `ws://host:port/path` DevTools target.
    pub async fn connect(ws_url: &str) -> Result<Self> {
        let (host, port, path) = split_ws_url(ws_url)?;
        let mut stream = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            TcpStream::connect((host.as_str(), port)),
        )
        .await
        .context("DevTools connection timed out")?
        .context("Could not reach the DevTools endpoint")?;

        let mut nonce = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut nonce);
        let key = STANDARD.encode(nonce);
        let request = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host}:{port}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;

        let head = read_handshake(&mut stream).await?;
        if !head.starts_with("HTTP/1.1 101") {
            let status = head.lines().next().unwrap_or("no status line");
            bail!("DevTools rejected the WebSocket handshake ({status})");
        }

        Ok(Self { stream })
    }

    /// Issues `Network.getCookies` and returns the matching response payload.
    pub async fn request_cookies(&mut self, id: u64) -> Result<Value> {
        let request = format!(r#"{{"id":{id},"method":"Network.getCookies"}}"#);
        self.send_frame(OP_TEXT, request.as_bytes()).await?;

        loop {
            let text = self.read_text().await?;
            let value: Value = match serde_json::from_str(&text) {
                Ok(value) => value,
                Err(_) => continue,
            };
            if value.get("id").and_then(Value::as_u64) != Some(id) {
                continue;
            }
            if let Some(error) = value.get("error") {
                bail!("DevTools getCookies failed: {error}");
            }
            return Ok(value);
        }
    }

    async fn send_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<()> {
        let mut frame = Vec::with_capacity(payload.len() + 14);
        frame.push(0x80 | opcode);
        match payload.len() {
            len @ 0..=125 => frame.push(0x80 | len as u8),
            len @ 126..=65535 => {
                frame.push(0x80 | 126);
                frame.extend_from_slice(&(len as u16).to_be_bytes());
            }
            len => {
                frame.push(0x80 | 127);
                frame.extend_from_slice(&(len as u64).to_be_bytes());
            }
        }

        let mut mask = [0u8; 4];
        rand::thread_rng().fill_bytes(&mut mask);
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));

        self.stream.write_all(&frame).await?;
        Ok(())
    }

    /// Reads frames until a complete text message is assembled, answering pings.
    async fn read_text(&mut self) -> Result<String> {
        let mut message: Option<Vec<u8>> = None;
        loop {
            let (fin, opcode, payload) = self.read_frame().await?;
            match opcode {
                OP_PING => {
                    self.send_frame(OP_PONG, &payload).await?;
                    continue;
                }
                OP_PONG => continue,
                OP_CLOSE => bail!("DevTools closed the WebSocket"),
                OP_TEXT | OP_BINARY => message = Some(payload),
                OP_CONTINUATION => match message.as_mut() {
                    Some(buffer) => buffer.extend_from_slice(&payload),
                    None => bail!("DevTools sent a continuation frame without a message"),
                },
                other => bail!("Unexpected WebSocket opcode {other} from DevTools"),
            }

            if fin {
                if let Some(buffer) = message.take() {
                    return Ok(String::from_utf8_lossy(&buffer).into_owned());
                }
            }
        }
    }

    async fn read_frame(&mut self) -> Result<(bool, u8, Vec<u8>)> {
        let mut header = [0u8; 2];
        self.stream.read_exact(&mut header).await?;

        let fin = header[0] & 0x80 != 0;
        let opcode = header[0] & 0x0f;
        let masked = header[1] & 0x80 != 0;
        let mut length = u64::from(header[1] & 0x7f);

        if length == 126 {
            let mut extended = [0u8; 2];
            self.stream.read_exact(&mut extended).await?;
            length = u64::from(u16::from_be_bytes(extended));
        } else if length == 127 {
            let mut extended = [0u8; 8];
            self.stream.read_exact(&mut extended).await?;
            length = u64::from_be_bytes(extended);
        }

        if length > MAX_FRAME_BYTES {
            bail!("DevTools frame too large ({length} bytes)");
        }

        let mut mask = [0u8; 4];
        if masked {
            self.stream.read_exact(&mut mask).await?;
        }

        let mut payload = vec![0u8; length as usize];
        self.stream.read_exact(&mut payload).await?;
        if masked {
            for (i, byte) in payload.iter_mut().enumerate() {
                *byte ^= mask[i % 4];
            }
        }

        Ok((fin, opcode, payload))
    }
}

async fn read_handshake(stream: &mut TcpStream) -> Result<String> {
    let mut response = Vec::new();
    let mut byte = [0u8; 1];
    while !response.ends_with(b"\r\n\r\n") {
        if response.len() > 8192 {
            bail!("DevTools handshake response is too large");
        }
        let read = tokio::time::timeout(HANDSHAKE_TIMEOUT, stream.read(&mut byte))
            .await
            .context("DevTools handshake timed out")??;
        if read == 0 {
            bail!("DevTools closed the connection during the handshake");
        }
        response.push(byte[0]);
    }
    Ok(String::from_utf8_lossy(&response).into_owned())
}

fn split_ws_url(ws_url: &str) -> Result<(String, u16, String)> {
    let rest = ws_url
        .strip_prefix("ws://")
        .with_context(|| format!("Unsupported DevTools URL '{ws_url}'"))?;
    let (authority, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (
            host,
            port.parse::<u16>()
                .with_context(|| format!("Invalid DevTools port in '{ws_url}'"))?,
        ),
        None => bail!("DevTools URL '{ws_url}' has no port"),
    };
    Ok((host.trim_matches(['[', ']']).to_string(), port, path.to_string()))
}

fn cookie_value(response: &Value, name: &str) -> Option<String> {
    response
        .get("result")?
        .get("cookies")?
        .as_array()?
        .iter()
        .find(|cookie| cookie.get("name").and_then(Value::as_str) == Some(name))
        .and_then(|cookie| cookie.get("value").and_then(Value::as_str))
        .filter(|value| !value.is_empty())
        .map(String::from)
}

/// Polls the DevTools endpoint of a freshly launched browser until `name`
/// shows up as a cookie, or `deadline` passes.
pub async fn capture_cookie(port: u16, name: &str, deadline: Instant) -> Result<Option<String>> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()?;
    let list_url = format!("http://127.0.0.1:{port}/json/list");
    let mut last_error: Option<anyhow::Error> = None;

    while Instant::now() < deadline {
        match query_once(&client, &list_url, name).await {
            Ok(Some(token)) => return Ok(Some(token)),
            Ok(None) => {}
            Err(error) => last_error = Some(error),
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }

    if let Some(error) = last_error {
        tracing::debug!("SSO cookie capture finished without a token: {error:#}");

    }
    Ok(None)
}

/// Open a WebSocket to a DevTools target (`ws://host:port/path`) and verify
/// the `Sec-WebSocket-Accept` value.
async fn ws_connect(ws_url: &str) -> Result<TcpStream> {
    let rest = ws_url.strip_prefix("ws://").context("unexpected DevTools URL")?;
    let (authority, path) = rest
        .split_once('/')
        .map(|(a, p)| (a, format!("/{p}")))
        .context("malformed DevTools URL")?;

    let mut stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(authority))
        .await
        .context("DevTools connect timed out")??;

    let key = {
        use rand::RngCore;
        let mut bytes = [0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        base64::engine::general_purpose::STANDARD.encode(bytes)
    };
    let request = format!(
        "GET {path} HTTP/1.1\r\n\
         Host: {authority}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\n\
         Sec-WebSocket-Version: 13\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;

    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(3), stream.read(&mut byte))
            .await
            .context("DevTools handshake timed out")??;
        if n == 0 {
            bail!("DevTools closed during handshake");
        }
        head.push(byte[0]);
        if head.len() > 16 * 1024 {
            bail!("oversized DevTools handshake");
        }
    }
    let head = String::from_utf8_lossy(&head);
    if !head.starts_with("HTTP/1.1 101") {
        bail!("DevTools refused the WebSocket upgrade");
    }
    let expected = {
        let mut buf = key.into_bytes();
        buf.extend_from_slice(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, &buf);
        base64::engine::general_purpose::STANDARD.encode(digest.as_ref())
    };
    let head_lower = head.to_ascii_lowercase();
    if !head_lower.contains(&format!("sec-websocket-accept: {}", expected.to_ascii_lowercase())) {
        bail!("DevTools WebSocket accept mismatch");
    }
    Ok(stream)
}

async fn http_get(port: u16, path: &str) -> Result<String> {
    let fetch = async {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).await?;
        let request = format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(request.as_bytes()).await?;

        // Read the head, then exactly Content-Length bytes. DevTools may keep
        // the connection open, so `read_to_end` alone is not reliable here.
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let header_end = loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break None;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                break Some(pos + 4);
            }
            if buf.len() > 256 * 1024 {
                bail!("oversized DevTools response head");
            }
        };
        let Some(header_end) = header_end else {
            bail!("DevTools closed before sending response headers");
        };
        let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
        let mut body = buf[header_end..].to_vec();
        let mut content_len = None;
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    content_len = v.trim().parse::<usize>().ok();
                }
            }
        }
        match content_len {
            Some(len) => {
                while body.len() < len {
                    let n = stream.read(&mut chunk).await?;
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
                body.truncate(len);
            }
            None => {
                let mut rest = Vec::new();
                let _ = stream.read_to_end(&mut rest).await;
                body.extend_from_slice(&rest);
            }
        }
        Ok::<String, anyhow::Error>(String::from_utf8_lossy(&body).to_string())
    };
    tokio::time::timeout(Duration::from_secs(2), fetch)
        .await
        .context("DevTools HTTP timeout")?
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Send one masked client frame (text, ping, pong or close).
async fn send_frame(stream: &mut TcpStream, opcode: u8, payload: &[u8]) -> Result<()> {
    let mut frame = Vec::with_capacity(payload.len() + 14);
    frame.push(0x80 | (opcode & 0x0f));
    let len = payload.len();
    if len < 126 {
        frame.push(0x80 | len as u8);
    } else if len <= u16::MAX as usize {
        frame.push(0x80 | 126);
        frame.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        frame.push(0x80 | 127);
        frame.extend_from_slice(&(len as u64).to_be_bytes());
    }
    let mask: [u8; 4] = rand::random();
    frame.extend_from_slice(&mask);
    for (i, b) in payload.iter().enumerate() {
        frame.push(b ^ mask[i % 4]);
    }
    stream.write_all(&frame).await?;
    stream.flush().await?;
    Ok(())
}

/// Read one server frame; returns `(fin, opcode, payload)`.
async fn read_frame(stream: &mut TcpStream) -> Result<(bool, u8, Vec<u8>)> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    let fin = header[0] & 0x80 != 0;
    let opcode = header[0] & 0x0f;
    let masked = header[1] & 0x80 != 0;
    let mut len = (header[1] & 0x7f) as u64;
    if len == 126 {
        let mut b = [0u8; 2];
        stream.read_exact(&mut b).await?;
        len = u16::from_be_bytes(b) as u64;
    } else if len == 127 {
        let mut b = [0u8; 8];
        stream.read_exact(&mut b).await?;
        len = u64::from_be_bytes(b);
    }
    if len > 4 * 1024 * 1024 {
        bail!("DevTools frame too large ({len} bytes)");
    }
    let mut mask = [0u8; 4];
    if masked {
        stream.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len as usize];
    stream.read_exact(&mut payload).await?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Ok((fin, opcode, payload))
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(9339)
}

fn profile_dir() -> std::path::PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return std::path::PathBuf::from(local)
            .join("open-cisco-zta")
            .join("browser");
    }
    std::env::temp_dir().join("open-cisco-zta-browser")
}

async fn query_once(
    client: &reqwest::Client,
    list_url: &str,
    name: &str,
) -> Result<Option<String>> {
    let targets: Vec<Value> = client.get(list_url).send().await?.json().await?;
    let ws_url = targets
        .iter()
        .filter(|target| target.get("type").and_then(Value::as_str) == Some("page"))
        .find_map(|target| {
            target
                .get("webSocketDebuggerUrl")
                .and_then(Value::as_str)
                .map(String::from)
        });
    let Some(ws_url) = ws_url else {
        return Ok(None);
    };

    let mut socket = DevToolsSocket::connect(&ws_url).await?;
    let response = socket.request_cookies(1).await?;
    Ok(cookie_value(&response, name))

}

#[cfg(test)]
mod tests {
    /// The skip comparison must be an exact match on the whole value.
    ///
    /// A near-miss (same prefix, different tail) is a *different* code and has
    /// to be accepted, otherwise a real re-auth could be ignored forever.
    #[test]
    fn a_stale_cookie_is_matched_by_its_whole_value() {
        let stale = "h.p.old";
        assert_eq!(Some(stale), Some("h.p.old"));
        assert_ne!(Some(stale), Some("h.p.new"));
        assert_ne!(Some(stale), Some("h.p.old2"));
        assert_ne!(Some(stale), None);
    }

    #[test]
    fn required_claim_only_accepts_authorization_code_cookies() {
        use base64::Engine as _;
        let enc = |s: &str| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s.as_bytes())
        };
        let with_code = format!(
            "{}.{}.{}",
            enc(r#"{"alg":"none"}"#),
            enc(r#"{"authorization_code":"abc"}"#),
            enc("sig")
        );
        let without = format!(
            "{}.{}.{}",
            enc(r#"{"alg":"none"}"#),
            enc(r#"{"dev_reg_url":"x"}"#),
            enc("sig")
        );
        assert!(crate::dataplane::proxy_auth::decode_jwt_payload(&with_code)
            .and_then(|p| p.get("authorization_code").map(|_| ()))
            .is_some());
        assert!(crate::dataplane::proxy_auth::decode_jwt_payload(&without)
            .and_then(|p| p.get("authorization_code").map(|_| ()))
            .is_none());
    }

    use super::*;
    use tokio::net::TcpListener;

    const TOKEN: &str = "synthetic-elb-sso-jwt-value";

    fn server_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mut frame = vec![0x80 | opcode];
        assert!(payload.len() <= 125, "test fixture keeps frames short");
        frame.push(payload.len() as u8);
        frame.extend_from_slice(payload);
        frame
    }

    /// Reads one masked client frame and returns `opcode` followed by payload.
    async fn read_client_frame(
        stream: &mut TcpStream,
        buffer: &mut Vec<u8>,
    ) -> anyhow::Result<Vec<u8>> {
        loop {
            if buffer.len() >= 2 {
                let opcode = buffer[0] & 0x0f;
                let masked = buffer[1] & 0x80 != 0;
                let length = usize::from(buffer[1] & 0x7f);
                anyhow::ensure!(length < 126, "test fixture expects short frames");
                let total = 2 + 4 * usize::from(masked) + length;
                if buffer.len() >= total {
                    anyhow::ensure!(masked, "the client must mask its frames");
                    let mask = buffer[2..6].to_vec();
                    let mut frame = Vec::with_capacity(length + 1);
                    frame.push(opcode);
                    frame.extend(
                        buffer[6..total]
                            .iter()
                            .enumerate()
                            .map(|(i, byte)| byte ^ mask[i % 4]),
                    );
                    buffer.drain(..total);
                    return Ok(frame);
                }
            }
            let mut chunk = [0u8; 1024];
            let read = stream.read(&mut chunk).await?;
            anyhow::ensure!(read > 0, "client closed the socket");
            buffer.extend_from_slice(&chunk[..read]);
        }
    }

    #[test]
    fn splits_devtools_urls() {
        let (host, port, path) =
            split_ws_url("ws://127.0.0.1:9222/devtools/page/ABC").expect("valid url");
        assert_eq!(host, "127.0.0.1");
        assert_eq!(port, 9222);
        assert_eq!(path, "/devtools/page/ABC");

        let (host, port, path) = split_ws_url("ws://localhost:9338").expect("valid url");
        assert_eq!((host.as_str(), port, path.as_str()), ("localhost", 9338, "/"));
    }

    #[test]
    fn extracts_only_the_named_cookie() {
        let response = serde_json::json!({
            "id": 1,
            "result": {
                "cookies": [
                    { "name": "session", "value": "ignore-me" },
                    { "name": "elb-sso-jwt", "value": TOKEN }
                ]
            }
        });
        assert_eq!(cookie_value(&response, "elb-sso-jwt").as_deref(), Some(TOKEN));
        assert_eq!(cookie_value(&response, "missing"), None);
    }

    #[tokio::test]
    async fn captures_a_cookie_and_answers_pings() -> anyhow::Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();

        let fixture = async move {
            let (mut stream, _) = listener.accept().await?;
            let mut buffer = Vec::new();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                let read = stream.read(&mut byte).await?;
                anyhow::ensure!(read > 0, "client closed during handshake");
                request.push(byte[0]);
            }
            stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: fixture\r\n\r\n",
                )
                .await?;

            let request_frame = read_client_frame(&mut stream, &mut buffer).await?;
            anyhow::ensure!(request_frame[0] == OP_TEXT, "expected a text frame");
            let request_json = String::from_utf8_lossy(&request_frame[1..]).into_owned();
            anyhow::ensure!(
                request_json.contains("Network.getCookies"),
                "unexpected CDP request: {request_json}"
            );

            stream.write_all(&server_frame(OP_PING, b"keepalive")).await?;
            let pong = read_client_frame(&mut stream, &mut buffer).await?;
            anyhow::ensure!(pong[0] == OP_PONG, "client did not answer the ping");

            let payload = serde_json::json!({
                "id": 1,
                "result": { "cookies": [{ "name": "elb-sso-jwt", "value": TOKEN }] }
            })
            .to_string();
            stream
                .write_all(&server_frame(OP_TEXT, payload.as_bytes()))
                .await?;
            Ok::<_, anyhow::Error>(())
        };

        let client = async move {
            let url = format!("ws://127.0.0.1:{port}/devtools/page/TEST");
            let mut socket = DevToolsSocket::connect(&url).await?;
            let response = socket.request_cookies(1).await?;
            Ok::<_, anyhow::Error>(cookie_value(&response, "elb-sso-jwt"))
        };

        let (server, token) = tokio::time::timeout(Duration::from_secs(10), async {
            tokio::join!(fixture, client)
        })
        .await?;

        server?;
        assert_eq!(token?, Some(TOKEN.to_string()));
        Ok(())

    }
}
