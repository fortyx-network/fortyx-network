//! Minimal HTTPS POST transport for JSON-RPC.
//!
//! Direct TCP + optional HTTP CONNECT proxy (taken from the
//! HTTPS_PROXY / https_proxy environment variables, which the sandbox
//! egress requires) + rustls with the system CA bundle. Plain HTTP is
//! supported for loopback endpoints. No proxy credentials or response
//! bodies are ever logged by this module.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

pub struct Endpoint {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

pub fn parse_endpoint(url: &str) -> Result<Endpoint, String> {
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("unsupported URL scheme: {url}"));
    };
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>().map_err(|_| "bad port".to_string())?,
        ),
        None => (authority.to_string(), if https { 443 } else { 80 }),
    };
    Ok(Endpoint {
        https,
        host,
        port,
        path,
    })
}

struct Proxy {
    host: String,
    port: u16,
    auth_basic: Option<String>,
}

fn env_proxy() -> Option<Proxy> {
    let url = std::env::var("HTTPS_PROXY")
        .or_else(|_| std::env::var("https_proxy"))
        .ok()?;
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let (userinfo, authority) = match rest.rsplit_once('@') {
        Some((u, a)) => (Some(u), a),
        None => (None, rest),
    };
    let authority = authority.trim_end_matches('/');
    let (host, port) = match authority.split_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().ok()?),
        None => (authority.to_string(), 3128),
    };
    let auth_basic = userinfo.map(|u| base64_encode(u.as_bytes()));
    Some(Proxy {
        host,
        port,
        auth_basic,
    })
}

fn base64_encode(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            T[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

fn root_store() -> Result<RootCertStore, String> {
    let mut store = RootCertStore::empty();
    let path = "/etc/ssl/certs/ca-certificates.crt";
    let pem = std::fs::read(path).map_err(|e| format!("read CA bundle: {e}"))?;
    let mut added = 0usize;
    for cert in rustls_pemfile::certs(&mut &pem[..]) {
        let cert = cert.map_err(|e| format!("parse CA bundle: {e}"))?;
        if store.add(cert).is_ok() {
            added += 1;
        }
    }
    if added == 0 {
        return Err("no CA certificates loaded".into());
    }
    Ok(store)
}

fn connect_tcp(ep: &Endpoint) -> Result<TcpStream, String> {
    let timeout = Duration::from_secs(30);
    if ep.https {
        if let Some(proxy) = env_proxy() {
            let mut stream = TcpStream::connect((proxy.host.as_str(), proxy.port))
                .map_err(|e| format!("connect proxy: {e}"))?;
            stream
                .set_read_timeout(Some(Duration::from_secs(60)))
                .ok();
            stream
                .set_write_timeout(Some(timeout))
                .ok();
            let target = format!("{}:{}", ep.host, ep.port);
            let mut req = format!(
                "CONNECT {target} HTTP/1.1\r\nHost: {target}\r\nProxy-Connection: keep-alive\r\n"
            );
            if let Some(auth) = &proxy.auth_basic {
                req.push_str(&format!("Proxy-Authorization: Basic {auth}\r\n"));
            }
            req.push_str("\r\n");
            stream
                .write_all(req.as_bytes())
                .map_err(|e| format!("proxy CONNECT write: {e}"))?;
            // Read the proxy response headers.
            let mut buf: Vec<u8> = Vec::new();
            let mut byte = [0u8; 1];
            while !buf.ends_with(b"\r\n\r\n") {
                let n = stream
                    .read(&mut byte)
                    .map_err(|e| format!("proxy CONNECT read: {e}"))?;
                if n == 0 {
                    return Err("proxy closed connection during CONNECT".into());
                }
                buf.push(byte[0]);
                if buf.len() > 16384 {
                    return Err("proxy CONNECT response too large".into());
                }
            }
            let status = String::from_utf8_lossy(&buf);
            if !status.starts_with("HTTP/1.1 200") && !status.starts_with("HTTP/1.0 200") {
                let first = status.lines().next().unwrap_or("");
                return Err(format!("proxy CONNECT failed: {first}"));
            }
            return Ok(stream);
        }
    }
    let stream = TcpStream::connect((ep.host.as_str(), ep.port))
        .map_err(|e| format!("connect {}:{}: {e}", ep.host, ep.port))?;
    stream.set_read_timeout(Some(Duration::from_secs(60))).ok();
    stream.set_write_timeout(Some(timeout)).ok();
    Ok(stream)
}

/// POST `body` to the endpoint and return the response body.
pub fn http_post(url: &str, body: &str) -> Result<String, String> {
    let ep = parse_endpoint(url)?;
    let raw = connect_tcp(&ep)?;
    let request = format!(
        "POST {} HTTP/1.1\r\nHost: {}:{}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        ep.path,
        ep.host,
        ep.port,
        body.len(),
        body
    );
    let mut response_bytes: Vec<u8> = Vec::new();
    if ep.https {
        rustls::crypto::ring::default_provider()
            .install_default()
            .ok();
        let config = ClientConfig::builder()
            .with_root_certificates(root_store()?)
            .with_no_client_auth();
        let server_name = ServerName::try_from(ep.host.clone())
            .map_err(|_| "invalid server name".to_string())?;
        let conn = ClientConnection::new(Arc::new(config), server_name)
            .map_err(|e| format!("tls init: {e}"))?;
        let mut tls = StreamOwned::new(conn, raw);
        tls.write_all(request.as_bytes())
            .map_err(|e| format!("tls write: {e}"))?;
        read_tolerant(&mut tls, &mut response_bytes);
    } else {
        let mut stream = raw;
        stream
            .write_all(request.as_bytes())
            .map_err(|e| format!("write: {e}"))?;
        read_tolerant(&mut stream, &mut response_bytes);
    }
    if response_bytes.is_empty() {
        return Err("empty HTTP response".into());
    }
    parse_http_response(&response_bytes)
}

/// Read until EOF or a transport error, keeping whatever arrived.
/// Many servers close TLS without close_notify; rustls reports that
/// as an error only after all plaintext was delivered, so a read
/// error with a complete HTTP body in hand is not a failure — the
/// caller's response parser decides completeness.
fn read_tolerant<R: Read>(reader: &mut R, out: &mut Vec<u8>) {
    let mut buf = [0u8; 8192];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                out.extend_from_slice(&buf[..n]);
                if http_body_complete(out) {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

/// True once the buffer holds full headers plus a complete body
/// (per Content-Length, or the terminal chunk for chunked bodies).
fn http_body_complete(buf: &[u8]) -> bool {
    let Some(split) = find_subslice(buf, b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&buf[..split]).to_ascii_lowercase();
    let body = &buf[split + 4..];
    if head.contains("transfer-encoding: chunked") {
        return find_subslice(body, b"\r\n0\r\n").is_some()
            || body.starts_with(b"0\r\n");
    }
    for line in head.lines() {
        if let Some(v) = line.strip_prefix("content-length:") {
            if let Ok(len) = v.trim().parse::<usize>() {
                return body.len() >= len;
            }
        }
    }
    false
}

fn parse_http_response(raw: &[u8]) -> Result<String, String> {
    let split = find_subslice(raw, b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status_line = head.lines().next().unwrap_or("");
    let body = &raw[split + 4..];
    let chunked = head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked");
    let decoded = if chunked {
        decode_chunked(body)?
    } else {
        body.to_vec()
    };
    if !(status_line.contains(" 200 ") || status_line.ends_with(" 200")) {
        let snippet: String = String::from_utf8_lossy(&decoded)
            .chars()
            .take(200)
            .collect();
        return Err(format!("HTTP error {status_line}: {snippet}"));
    }
    String::from_utf8(decoded).map_err(|e| format!("response not utf8: {e}"))
}

fn decode_chunked(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let eol = find_subslice(&data[pos..], b"\r\n")
            .ok_or_else(|| "chunked: missing CRLF".to_string())?
            + pos;
        let size_str = String::from_utf8_lossy(&data[pos..eol]).to_string();
        let size = usize::from_str_radix(size_str.trim().split(';').next().unwrap(), 16)
            .map_err(|_| "chunked: bad size".to_string())?;
        if size == 0 {
            break;
        }
        let start = eol + 2;
        if start + size > data.len() {
            return Err("chunked: short chunk".into());
        }
        out.extend_from_slice(&data[start..start + size]);
        pos = start + size + 2;
    }
    Ok(out)
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}
