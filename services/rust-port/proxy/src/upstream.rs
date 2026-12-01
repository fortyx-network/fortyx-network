//! Upstream HTTP client mirroring CPython's `http.client.HTTPConnection`
//! as used by the Python proxy: request header order (Accept-Encoding:
//! identity first, then the caller's headers in order), 100-continue
//! skipping, chunked / Content-Length / close-delimited body decoding,
//! and a hard cap on bytes returned by `read(cap)`.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use crate::httpd::{latin1_string, parse_header_lines, Headers};

pub struct UpstreamResponse {
    pub status: u16,
    pub content_type: String,
    pub csp: Option<String>,
    pub body: Vec<u8>,
}

/// Perform one request and read up to `read_cap` bytes of the (decoded)
/// response body. Any transport or protocol failure is `Err(())`, which
/// callers map to the proxy's 502 responses, exactly like the Python
/// `except (OSError, http.client.HTTPException)` branches.
#[allow(clippy::too_many_arguments)]
pub fn fetch(
    host: &str,
    port: u16,
    method: &str,
    target: &[u8],
    headers: &[(String, String)],
    body: Option<&[u8]>,
    timeout: Duration,
    read_cap: usize,
) -> Result<UpstreamResponse, ()> {
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(|_| ())?
        .next()
        .ok_or(())?;
    let stream = TcpStream::connect_timeout(&addr, timeout).map_err(|_| ())?;
    stream.set_read_timeout(Some(timeout)).map_err(|_| ())?;
    stream.set_write_timeout(Some(timeout)).map_err(|_| ())?;
    let mut writer = stream.try_clone().map_err(|_| ())?;
    let mut req = Vec::new();
    req.extend_from_slice(method.as_bytes());
    req.push(b' ');
    req.extend_from_slice(target);
    req.extend_from_slice(b" HTTP/1.1\r\nAccept-Encoding: identity\r\n");
    for (k, v) in headers {
        req.extend_from_slice(k.as_bytes());
        req.extend_from_slice(b": ");
        req.extend_from_slice(v.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"\r\n");
    if let Some(b) = body {
        req.extend_from_slice(b);
    }
    writer.write_all(&req).map_err(|_| ())?;
    writer.flush().map_err(|_| ())?;

    let mut reader = BufReader::with_capacity(65536, stream);
    // Status line(s): skip 100 Continue responses like http.client.
    let (status, resp_headers) = loop {
        let line = read_line_capped(&mut reader)?;
        let text = latin1_string(&line);
        let text = text.trim_end_matches(['\r', '\n']);
        if !text.starts_with("HTTP/") {
            return Err(());
        }
        let mut parts = text.splitn(3, ' ');
        let _version = parts.next().ok_or(())?;
        let code_s = parts.next().ok_or(())?;
        let status: u16 = code_s.parse().map_err(|_| ())?;
        let hdrs = read_headers(&mut reader)?;
        if status == 100 {
            continue;
        }
        break (status, hdrs);
    };
    let content_type = resp_headers
        .get_str("Content-Type")
        .unwrap_or_else(|| "application/octet-stream".to_string());
    let csp = resp_headers.get_str("Content-Security-Policy");
    let body = read_body(&mut reader, &resp_headers, status, read_cap)?;
    Ok(UpstreamResponse {
        status,
        content_type,
        csp,
        body,
    })
}

fn read_line_capped(reader: &mut BufReader<TcpStream>) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    loop {
        if out.len() >= 65537 {
            return Err(());
        }
        let avail = reader.fill_buf().map_err(|_| ())?;
        if avail.is_empty() {
            if out.is_empty() {
                return Err(());
            }
            break;
        }
        let room = 65537 - out.len();
        let scan = &avail[..avail.len().min(room)];
        match scan.iter().position(|&b| b == b'\n') {
            Some(i) => {
                out.extend_from_slice(&scan[..=i]);
                reader.consume(i + 1);
                break;
            }
            None => {
                let n = scan.len();
                out.extend_from_slice(scan);
                reader.consume(n);
            }
        }
    }
    if out.len() > 65536 {
        return Err(());
    }
    Ok(out)
}

fn read_headers(reader: &mut BufReader<TcpStream>) -> Result<Headers, ()> {
    let mut lines: Vec<Vec<u8>> = Vec::new();
    loop {
        let l = read_line_capped(reader)?;
        let is_blank = l == b"\r\n" || l == b"\n" || l.is_empty();
        lines.push(l);
        if lines.len() > 100 {
            return Err(());
        }
        if is_blank {
            break;
        }
    }
    Ok(parse_header_lines(&lines))
}

fn read_body(
    reader: &mut BufReader<TcpStream>,
    headers: &Headers,
    status: u16,
    cap: usize,
) -> Result<Vec<u8>, ()> {
    if status == 204 || status == 304 || (100..200).contains(&status) {
        return Ok(Vec::new());
    }
    let te = headers
        .get_str("Transfer-Encoding")
        .unwrap_or_default()
        .to_lowercase();
    if te == "chunked" {
        return read_chunked(reader, cap);
    }
    if let Some(cl_raw) = headers.get_str("Content-Length") {
        if let Ok(cl) = cl_raw.trim().parse::<i64>() {
            if cl < 0 {
                return Err(());
            }
            let want = (cl as usize).min(cap);
            return read_n(reader, want);
        }
        // Unparseable Content-Length: http.client treats it as no length.
    }
    read_to_eof(reader, cap)
}

fn read_n(reader: &mut BufReader<TcpStream>, n: usize) -> Result<Vec<u8>, ()> {
    let mut buf = vec![0u8; n];
    let mut filled = 0;
    while filled < n {
        match reader.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(k) => filled += k,
            Err(_) => return Err(()),
        }
    }
    buf.truncate(filled);
    Ok(buf)
}

fn read_to_eof(reader: &mut BufReader<TcpStream>, cap: usize) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 16384];
    while out.len() < cap {
        let want = (cap - out.len()).min(chunk.len());
        match reader.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(k) => out.extend_from_slice(&chunk[..k]),
            Err(_) => return Err(()),
        }
    }
    Ok(out)
}

fn read_chunked(reader: &mut BufReader<TcpStream>, cap: usize) -> Result<Vec<u8>, ()> {
    let mut out = Vec::new();
    loop {
        let line = read_line_capped(reader)?;
        let text = latin1_string(&line);
        let text = text.trim_end_matches(['\r', '\n']);
        let size_str = text.split(';').next().unwrap_or("");
        let size = usize::from_str_radix(size_str.trim(), 16).map_err(|_| ())?;
        if size == 0 {
            // Trailer part: lines until a blank line.
            loop {
                let l = read_line_capped(reader)?;
                if l == b"\r\n" || l == b"\n" || l.is_empty() {
                    break;
                }
            }
            return Ok(out);
        }
        let mut remaining = size;
        while remaining > 0 {
            if out.len() >= cap {
                return Ok(out);
            }
            let want = remaining.min(cap - out.len()).min(16384);
            let mut buf = vec![0u8; want];
            let mut got = 0;
            while got < want {
                match reader.read(&mut buf[got..]) {
                    Ok(0) => return Err(()), // IncompleteRead in http.client
                    Ok(k) => got += k,
                    Err(_) => return Err(()),
                }
            }
            out.extend_from_slice(&buf);
            remaining -= want;
            if remaining > 0 && out.len() >= cap {
                return Ok(out);
            }
        }
        // Chunk-terminating CRLF.
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(|_| ())?;
        if out.len() >= cap {
            return Ok(out);
        }
    }
}
