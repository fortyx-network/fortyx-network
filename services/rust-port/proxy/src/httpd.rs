//! HTTP/1.1 server machinery mirroring CPython 3.12.3's
//! `http.server.BaseHTTPRequestHandler` as configured by the Python proxy
//! (protocol_version HTTP/1.1, server_version "fortyx-public").
//!
//! The subtle behaviours reproduced here, all verified against the live
//! Python process and the stdlib source:
//! - parse-stage errors (bad request line, bad/unsupported version,
//!   overlong request line, non-GET HTTP/0.9) close the connection with
//!   ZERO bytes sent, because the Python handler's `log_message` override
//!   raises AttributeError (self.path not yet set) inside `send_error`;
//! - header-stage errors (line too long / too many headers) DO produce the
//!   HTML 431 page, since self.path exists by then;
//! - unknown methods produce the HTML 501 page; like every send_error it
//!   ends the connection (send_header('Connection', 'close') side effect)
//!   connection closed (send_error sets the header, not the flag);
//! - two-word GET requests are HTTP/0.9: body only, no status line/headers;
//! - a leading "//" in the path collapses to "/" (gh-87389).

use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::TcpStream;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::pyutil;

/// Ordered header list; lookup returns the first match, case-insensitively,
/// exactly like `http.client.HTTPMessage.get`.
#[derive(Debug, Default)]
pub struct Headers {
    items: Vec<(Vec<u8>, Vec<u8>)>,
}

impl Headers {
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.items
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes()))
            .map(|(_, v)| v.as_slice())
    }
    pub fn get_str(&self, name: &str) -> Option<String> {
        self.get(name).map(|v| latin1_string(v))
    }
    pub fn has(&self, name: &str) -> bool {
        self.get(name).is_some()
    }
    fn push(&mut self, name: Vec<u8>, value: Vec<u8>) {
        self.items.push((name, value));
    }
}

/// Decode bytes the way CPython decodes the request line / header block:
/// ISO-8859-1, one char per byte.
pub fn latin1_string(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

pub fn latin1_bytes(s: &str) -> Vec<u8> {
    s.chars().map(|c| (c as u32) as u8).collect()
}

#[derive(Debug)]
pub struct Request {
    pub command: String,
    pub path: String,
    pub headers: Headers,
    pub http09: bool,
    pub close_after: bool,
}

/// Returned by handlers: `Err(())` means "the Python handler would have
/// raised" — drop the connection without another byte.
pub type Flow = Result<(), ()>;

pub struct Conn {
    reader: BufReader<TcpStream>,
    writer: BufWriter<TcpStream>,
    pub peer: String,
    pub site: &'static str,
    /// Set by send_error: CPython's send_header('Connection', 'close')
    /// flips close_connection, so every send_error ends the connection.
    force_close: bool,
}

enum ParseOutcome {
    Request(Request),
    SilentClose,
    /// A 431 response was written; keep looping iff `!close_after`.
    Responded { close_after: bool },
}

const ERROR_TEMPLATE: &str = "<!DOCTYPE HTML>\n<html lang=\"en\">\n    <head>\n        <meta charset=\"utf-8\">\n        <title>Error response</title>\n    </head>\n    <body>\n        <h1>Error response</h1>\n        <p>Error code: %CODE%</p>\n        <p>Message: %MESSAGE%.</p>\n        <p>Error code explanation: %CODE% - %EXPLAIN%.</p>\n    </body>\n</html>\n";

impl Conn {
    pub fn new(stream: TcpStream, peer: String, site: &'static str) -> Conn {
        let reader = BufReader::with_capacity(65536, stream.try_clone().unwrap());
        let writer = BufWriter::with_capacity(65536, stream);
        Conn {
            reader,
            writer,
            peer,
            site,
            force_close: false,
        }
    }

    // ---- logging (mirrors the proxy's log_message override) ----
    fn log_line(&self, command: &str, path: &str, tail: &str) {
        let p: String = path.split('?').next().unwrap_or("").chars().take(120).collect();
        eprintln!("[{}] {} {} {}", self.site, command, p, tail);
    }
    fn log_request(&self, req: &Request, code: u16) {
        self.log_line(&req.command, &req.path, &code.to_string());
    }
    fn log_error_msg(&self, req: &Request, message: &str) {
        self.log_line(&req.command, &req.path, message);
    }

    // ---- response primitives ----
    fn status_line(&mut self, code: u16, message: &str) -> Flow {
        self.writer
            .write_all(format!("HTTP/1.1 {} {}\r\n", code, message).as_bytes())
            .map_err(|_| ())?;
        let date = pyutil::http_date(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
        );
        // NB: the Server value really does end with a space
        // (server_version "fortyx-public" + " " + sys_version "").
        self.writer
            .write_all(format!("Server: fortyx-public \r\nDate: {}\r\n", date).as_bytes())
            .map_err(|_| ())?;
        Ok(())
    }

    /// Mirror of the proxy's `_send`. Returns Err(()) when the status code
    /// is unknown to `http.client.responses` (Python raises KeyError after
    /// logging; nothing reaches the wire).
    pub fn send(
        &mut self,
        req: &Request,
        code: u16,
        body: &[u8],
        ctype: &str,
        extra: &[(String, String)],
        head: bool,
    ) -> Flow {
        self.log_request(req, code);
        let phrase = pyutil::reason_phrase(code).ok_or(())?;
        if !req.http09 {
            self.status_line(code, phrase)?;
            let mut hdr = format!(
                "Content-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n",
                ctype,
                body.len()
            );
            for (k, v) in extra {
                hdr.push_str(&format!("{}: {}\r\n", k, v));
            }
            hdr.push_str("\r\n");
            self.writer.write_all(hdr.as_bytes()).map_err(|_| ())?;
        }
        if !head {
            self.writer.write_all(body).map_err(|_| ())?;
        }
        self.writer.flush().map_err(|_| ())?;
        Ok(())
    }

    /// Stream a file from disk as the response body: the headers are
    /// written first, then the file is copied to the socket in
    /// 64 KiB chunks, so an arbitrarily large download (the ~863 MB
    /// release zip) is never held in memory — unlike `send`, which
    /// takes a complete in-memory body, and unlike the upstream
    /// fetch path, which caps responses at MAX_RESP. Header
    /// conventions mirror `send`.
    pub fn send_file(
        &mut self,
        req: &Request,
        code: u16,
        path: &std::path::Path,
        ctype: &str,
        extra: &[(String, String)],
        head: bool,
    ) -> Flow {
        let len = std::fs::metadata(path).map_err(|_| ())?.len();
        self.log_request(req, code);
        let phrase = pyutil::reason_phrase(code).ok_or(())?;
        if !req.http09 {
            self.status_line(code, phrase)?;
            let mut hdr = format!(
                "Content-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n",
                ctype, len
            );
            for (k, v) in extra {
                hdr.push_str(&format!("{}: {}\r\n", k, v));
            }
            hdr.push_str("\r\n");
            self.writer.write_all(hdr.as_bytes()).map_err(|_| ())?;
        }
        if !head {
            let mut file = std::fs::File::open(path).map_err(|_| ())?;
            let mut buf = [0u8; 65_536];
            loop {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => self.writer.write_all(&buf[..n]).map_err(|_| ())?,
                    Err(_) => return Err(()),
                }
            }
        }
        self.writer.flush().map_err(|_| ())?;
        Ok(())
    }

    /// Mirror of `send_error` for the cases where self.path exists
    /// (header-stage 431s and unknown-method 501s).
    pub fn send_error(&mut self, req: &Request, code: u16, message: &str, explain: &str) -> Flow {
        self.force_close = true;
        self.log_error_msg(req, message);
        self.log_request(req, code);
        let body_text = ERROR_TEMPLATE
            .replace("%CODE%", &code.to_string())
            .replace("%MESSAGE%", &pyutil::html_escape(message))
            .replace("%EXPLAIN%", &pyutil::html_escape(explain));
        let body = body_text.as_bytes();
        if !req.http09 {
            self.status_line(code, message)?;
            let hdr = format!(
                "Connection: close\r\nContent-Type: text/html;charset=utf-8\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            self.writer.write_all(hdr.as_bytes()).map_err(|_| ())?;
        }
        if req.command != "HEAD" {
            self.writer.write_all(body).map_err(|_| ())?;
        }
        self.writer.flush().map_err(|_| ())?;
        Ok(())
    }

    /// Read up to `n` body bytes (short at EOF), like `rfile.read(n)`.
    pub fn read_body(&mut self, n: usize) -> Result<Vec<u8>, ()> {
        let mut buf = vec![0u8; n];
        let mut filled = 0;
        while filled < n {
            match self.reader.read(&mut buf[filled..]) {
                Ok(0) => break,
                Ok(k) => filled += k,
                Err(_) => return Err(()),
            }
        }
        buf.truncate(filled);
        Ok(buf)
    }

    fn flush(&mut self) {
        let _ = self.writer.flush();
    }

    // ---- request parsing ----
    /// Read one line with `readline(65537)` semantics: at most 65537 bytes,
    /// stopping after '\n' or at EOF.
    fn read_line_capped(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            if out.len() >= 65537 {
                break;
            }
            let avail = match self.reader.fill_buf() {
                Ok(b) => b,
                Err(_) => break,
            };
            if avail.is_empty() {
                break;
            }
            let room = 65537 - out.len();
            let scan = &avail[..avail.len().min(room)];
            match scan.iter().position(|&b| b == b'\n') {
                Some(i) => {
                    out.extend_from_slice(&scan[..=i]);
                    self.reader.consume(i + 1);
                    break;
                }
                None => {
                    let n = scan.len();
                    out.extend_from_slice(scan);
                    self.reader.consume(n);
                }
            }
        }
        out
    }

    fn parse_request(&mut self) -> ParseOutcome {
        let raw_line = self.read_line_capped();
        if raw_line.len() > 65536 {
            // 414 path: send_error dies in log_message (no self.path).
            return ParseOutcome::SilentClose;
        }
        if raw_line.is_empty() {
            return ParseOutcome::SilentClose;
        }
        let mut line = latin1_string(&raw_line);
        while line.ends_with('\r') || line.ends_with('\n') {
            line.pop();
        }
        let words: Vec<&str> = line
            .split(|c: char| is_py_space(c))
            .filter(|w| !w.is_empty())
            .collect();
        if words.is_empty() {
            return ParseOutcome::SilentClose;
        }
        let mut close_after = true;
        let mut request_version = "HTTP/1.0".to_string();
        let mut http09 = false;
        if words.len() >= 3 {
            let version = words[words.len() - 1];
            match parse_version(version) {
                Some((maj, min)) => {
                    if (maj, min) >= (1, 1) {
                        close_after = false;
                    }
                    if (maj, min) >= (2, 0) {
                        return ParseOutcome::SilentClose;
                    }
                    request_version = version.to_string();
                }
                None => return ParseOutcome::SilentClose,
            }
        }
        if !(2..=3).contains(&words.len()) {
            return ParseOutcome::SilentClose;
        }
        let command = words[0].to_string();
        let mut path = words[1].to_string();
        if words.len() == 2 {
            close_after = true;
            if command != "GET" {
                return ParseOutcome::SilentClose;
            }
            http09 = true;
            request_version = "HTTP/0.9".to_string();
        }
        // gh-87389: collapse a leading "//" into "/".
        if path.starts_with("//") {
            let stripped = path.trim_start_matches('/');
            path = format!("/{}", stripped);
        }
        // Header block (_read_headers semantics).
        let mut lines: Vec<Vec<u8>> = Vec::new();
        let mut header_error: Option<(&str, &str)> = None;
        loop {
            let l = self.read_line_capped();
            if l.len() > 65536 {
                header_error = Some((
                    "Line too long",
                    "got more than 65536 bytes when reading header line",
                ));
                // Python raises before appending; the rest of the header
                // block is never read. We stop here too.
                break;
            }
            let is_blank = l == b"\r\n" || l == b"\n" || l.is_empty();
            lines.push(l);
            if lines.len() > 100 {
                header_error = Some(("Too many headers", "got more than 100 headers"));
                break;
            }
            if is_blank {
                break;
            }
        }
        let headers = parse_header_lines(&lines);
        let mut req = Request {
            command,
            path,
            headers,
            http09,
            close_after,
        };
        if let Some((msg, explain)) = header_error {
            let _ = self.send_error(&req, 431, msg, explain);
            // send_error always closes (see force_close).
            return ParseOutcome::Responded { close_after: true };
        }
        // Connection directive (exact match after lowercasing).
        let conntype = req
            .headers
            .get_str("Connection")
            .unwrap_or_default()
            .to_lowercase();
        if conntype == "close" {
            req.close_after = true;
        } else if conntype == "keep-alive" {
            req.close_after = false;
        }
        // Expect directive: answered at parse time.
        let expect = req.headers.get_str("Expect").unwrap_or_default().to_lowercase();
        if expect == "100-continue" && request_version.as_str() >= "HTTP/1.1" {
            if self
                .writer
                .write_all(b"HTTP/1.1 100 Continue\r\n\r\n")
                .is_err()
                || self.writer.flush().is_err()
            {
                return ParseOutcome::SilentClose;
            }
        }
        ParseOutcome::Request(req)
    }

    /// The connection loop (`BaseHTTPRequestHandler.handle`).
    pub fn serve<H: Handler>(mut self, handler: &H) {
        loop {
            match self.parse_request() {
                ParseOutcome::SilentClose => return,
                ParseOutcome::Responded { close_after } => {
                    if close_after {
                        return;
                    }
                }
                ParseOutcome::Request(req) => {
                    let close_after = req.close_after;
                    let flow = handler.dispatch(&mut self, &req);
                    self.flush();
                    if flow.is_err() || close_after || self.force_close {
                        return;
                    }
                }
            }
        }
    }
}

fn is_py_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{000B}' | '\u{000C}' | '\r' | ' ' | '\u{001C}' | '\u{001D}' | '\u{001E}'
            | '\u{001F}' | '\u{0085}' | '\u{00A0}'
    )
}

/// CPython's version validation from parse_request; `None` covers every
/// failure (all of which end in the silent-close path).
fn parse_version(version: &str) -> Option<(u32, u32)> {
    let rest = version.strip_prefix("HTTP/")?;
    let parts: Vec<&str> = rest.split('.').collect();
    if parts.len() != 2 {
        return None;
    }
    let mut nums = [0u32; 2];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 10 {
            return None;
        }
        // Python: component.isdigit() then int(); for Latin-1 input the
        // outcomes coincide with an ASCII-digit check.
        if !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        nums[i] = p.parse().ok()?;
    }
    Some((nums[0], nums[1]))
}

/// Email-parser approximation over the raw header lines (the terminating
/// blank line is included in `lines` and ignored).
pub fn parse_header_lines(lines: &[Vec<u8>]) -> Headers {
    let mut headers = Headers::default();
    for raw in lines {
        let mut line = raw.as_slice();
        if line.ends_with(b"\n") {
            line = &line[..line.len() - 1];
        }
        if line.ends_with(b"\r") {
            line = &line[..line.len() - 1];
        }
        if line.is_empty() {
            break;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            // Continuation: appended to the previous value with the
            // newline re-inserted, as the email parser stores it.
            if let Some(last) = headers.items.last_mut() {
                last.1.push(b'\n');
                last.1.extend_from_slice(line);
            }
            continue;
        }
        match line.iter().position(|&b| b == b':') {
            Some(idx) => {
                let name = line[..idx].to_vec();
                let mut value = &line[idx + 1..];
                while value.first() == Some(&b' ') || value.first() == Some(&b'\t') {
                    value = &value[1..];
                }
                headers.push(name, value.to_vec());
            }
            None => break, // email parser: body starts here; rest ignored
        }
    }
    headers
}

/// Implemented by the proxy's routing layer.
pub trait Handler {
    fn dispatch(&self, conn: &mut Conn, req: &Request) -> Flow;
}

/// Dispatch exactly like BaseHTTPRequestHandler: known proxy methods go to
/// the routing handler; anything else is the HTML 501.
pub struct Dispatcher<H: Routing> {
    pub inner: H,
}

pub trait Routing {
    fn get(&self, conn: &mut Conn, req: &Request, head: bool) -> Flow;
    fn post(&self, conn: &mut Conn, req: &Request) -> Flow;
    fn no(&self, conn: &mut Conn, req: &Request) -> Flow;
}

impl<H: Routing> Handler for Dispatcher<H> {
    fn dispatch(&self, conn: &mut Conn, req: &Request) -> Flow {
        match req.command.as_str() {
            "GET" => self.inner.get(conn, req, false),
            "HEAD" => self.inner.get(conn, req, true),
            "POST" => self.inner.post(conn, req),
            "PUT" | "DELETE" | "PATCH" | "OPTIONS" | "TRACE" | "CONNECT" => {
                self.inner.no(conn, req)
            }
            other => {
                let msg = format!("Unsupported method ({})", pyutil::py_repr(other));
                conn.send_error(req, 501, &msg, "Server does not support this operation")
            }
        }
    }
}
