//! HTTP transport for the JSON-RPC clients and the Ethereum observer.
//!
//! The Python tools POST JSON with urllib: redirects are *denied* by a
//! custom handler, and every other transport problem surfaces as the
//! caller's "transport failure" error.  This module mirrors that
//! contract behind a trait so tests can inject canned responses:
//!
//! * [`Transport::post`] returns the HTTP status and raw body, or a
//!   failure string.  It never follows redirects (a 3xx status is
//!   returned to the caller, which raises its redirect-denied error,
//!   exactly where Python's handler raises it).
//! * [`HttpTransport`] is the real socket implementation: plain HTTP
//!   over `TcpStream`, HTTPS over rustls with the Mozilla root bundle
//!   (Python/urllib uses the OS store instead -- a deliberate,
//!   documented difference; no live endpoint is contacted by the
//!   parity tests).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

pub enum TransportOutcome {
    Received { status: u16, body: Vec<u8> },
    Failed(String),
}

pub trait Transport {
    /// POST `body` to `url`.  `timeout_secs` bounds connect and each
    /// read/write (urllib's timeout applies per socket operation too).
    fn post(&self, url: &str, body: &[u8], timeout_secs: u64) -> TransportOutcome;
}

struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    /// host as written (for the Host header / SNI), brackets for IPv6.
    host_header: String,
    path: String,
}

fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let (https, rest) = if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else {
        return Err(format!("unsupported URL scheme in {url:?}"));
    };
    let (authority, path) = match rest.find(|c| c == '/' || c == '?' || c == '#') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let path = if path.starts_with('?') {
        format!("/{path}")
    } else if path.is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    };
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port, host_header) = if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 literal: [::1] or [::1]:port
        let end = stripped.find(']').ok_or("malformed IPv6 host")?;
        let host = &stripped[..end];
        let tail = &stripped[end + 1..];
        let port = if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| "invalid port")?
        } else if tail.is_empty() {
            if https { 443 } else { 80 }
        } else {
            return Err("malformed authority".into());
        };
        (host.to_string(), port, format!("[{host}]"))
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) => {
                (h.to_string(), p.parse::<u16>().map_err(|_| "invalid port")?,
                 authority.to_string())
            }
            _ => (authority.to_string(), if https { 443 } else { 80 },
                  authority.to_string()),
        }
    };
    if host.is_empty() {
        return Err("missing host".into());
    }
    Ok(ParsedUrl { https, host, port, host_header, path })
}

fn read_response<S: Read>(stream: &mut S) -> Result<(u16, Vec<u8>), String> {
    // Read headers first (bounded), then the body per framing.
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 8192];
    let header_end;
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 1_000_000 {
            return Err("response headers oversized".into());
        }
        let n = stream.read(&mut chunk).map_err(|e| format!("read failure: {e}"))?;
        if n == 0 {
            return Err("connection closed before response headers".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let header_text = String::from_utf8_lossy(&buf[..header_end]).into_owned();
    let mut lines = header_text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("malformed status line {status_line:?}"))?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim();
            if name == "content-length" {
                content_length = value.parse().ok();
            } else if name == "transfer-encoding"
                && value.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }
    let mut body: Vec<u8> = buf.split_off(header_end);
    // Read until the framing is satisfied (or EOF for close-delimited
    // bodies, which the Connection: close request header produces).
    loop {
        if let Some(want) = content_length {
            if body.len() >= want {
                body.truncate(want);
                break;
            }
        } else if chunked && decode_chunked(&body).is_ok() {
            break;
        }
        let n = stream.read(&mut chunk).map_err(|e| format!("read failure: {e}"))?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
        if body.len() > 256_000_000 {
            return Err("response body unreasonably large".into());
        }
    }
    if chunked {
        body = decode_chunked(&body).map_err(|_| "malformed chunked body".to_string())?;
    }
    Ok((status, body))
}

fn decode_chunked(data: &[u8]) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = find_subslice(&data[pos..], b"\r\n").ok_or(())? + pos;
        let size_str = String::from_utf8_lossy(&data[pos..line_end]).into_owned();
        let size = usize::from_str_radix(size_str.trim().split(';').next().unwrap_or(""), 16)
            .map_err(|_| ())?;
        pos = line_end + 2;
        if size == 0 {
            return Ok(out);
        }
        if pos + size + 2 > data.len() {
            return Err(());
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2; // payload + trailing CRLF
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, String> {
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("name resolution failure: {e}"))?
        .collect();
    let mut last_err = "no address resolved".to_string();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = format!("connect failure: {e}"),
        }
    }
    Err(last_err)
}

/// The production transport (plain HTTP + rustls HTTPS).
pub struct HttpTransport;

impl HttpTransport {
    pub fn new() -> Self {
        // rustls needs exactly one process-level crypto provider.
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
        HttpTransport
    }
}

impl Default for HttpTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl Transport for HttpTransport {
    fn post(&self, url: &str, body: &[u8], timeout_secs: u64) -> TransportOutcome {
        let parsed = match parse_url(url) {
            Ok(p) => p,
            Err(e) => return TransportOutcome::Failed(e),
        };
        let timeout = Duration::from_secs(timeout_secs.max(1));
        let request = format!(
            "POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n\
             Content-Length: {len}\r\nConnection: close\r\n\r\n",
            path = parsed.path,
            host = parsed.host_header,
            len = body.len()
        );
        let mut request = request.into_bytes();
        request.extend_from_slice(body);

        let tcp = match connect(&parsed.host, parsed.port, timeout) {
            Ok(s) => s,
            Err(e) => return TransportOutcome::Failed(e),
        };
        let _ = tcp.set_read_timeout(Some(timeout));
        let _ = tcp.set_write_timeout(Some(timeout));
        if !parsed.https {
            let mut stream = tcp;
            if let Err(e) = stream.write_all(&request) {
                return TransportOutcome::Failed(format!("write failure: {e}"));
            }
            return match read_response(&mut stream) {
                Ok((status, body)) => TransportOutcome::Received { status, body },
                Err(e) => TransportOutcome::Failed(e),
            };
        }
        // HTTPS via rustls.
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let config = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let server_name = match rustls::pki_types::ServerName::try_from(parsed.host.clone()) {
            Ok(name) => name,
            Err(_) => return TransportOutcome::Failed("invalid TLS server name".into()),
        };
        let conn = match rustls::ClientConnection::new(config, server_name) {
            Ok(c) => c,
            Err(e) => return TransportOutcome::Failed(format!("TLS setup failure: {e}")),
        };
        let mut stream = rustls::StreamOwned::new(conn, tcp);
        if let Err(e) = stream.write_all(&request) {
            return TransportOutcome::Failed(format!("write failure: {e}"));
        }
        match read_response(&mut stream) {
            Ok((status, body)) => TransportOutcome::Received { status, body },
            Err(e) => TransportOutcome::Failed(e),
        }
    }
}

/// A scripted transport for tests and offline verification: returns
/// the queued outcomes in order and records every request.
pub struct StubTransport {
    pub outcomes: std::sync::Mutex<Vec<TransportOutcome>>,
    pub requests: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
}

impl StubTransport {
    pub fn new(outcomes: Vec<TransportOutcome>) -> Self {
        StubTransport {
            outcomes: std::sync::Mutex::new(outcomes),
            requests: std::sync::Mutex::new(Vec::new()),
        }
    }
}

impl Transport for StubTransport {
    fn post(&self, url: &str, body: &[u8], _timeout_secs: u64) -> TransportOutcome {
        self.requests
            .lock()
            .unwrap()
            .push((url.to_string(), body.to_vec()));
        let mut queue = self.outcomes.lock().unwrap();
        if queue.is_empty() {
            TransportOutcome::Failed("stub transport exhausted".into())
        } else {
            queue.remove(0)
        }
    }
}
