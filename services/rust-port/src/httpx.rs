//! Minimal threaded HTTP/1.0 server mirroring the observable behaviour of
//! Python's `http.server.ThreadingHTTPServer` + `BaseHTTPRequestHandler`
//! as used by `fortress/dashboard.py` and `fortress/explorer_service.py`:
//! one request per connection, connection closed after the response, and
//! the same handler-set response headers.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

pub struct Request {
    pub method: String,
    /// Raw path + query exactly as sent (used by the net guard, as in Python).
    pub raw_target: String,
    /// Percent-decoded path component (Python `unquote(urlsplit(path).path)`).
    pub path: String,
    /// Raw query string (undecoded).
    pub query_string: String,
    /// Headers in arrival order; lookup is case-insensitive, first wins
    /// (mirrors `http.client` / email.message `.get`).
    pub headers: Vec<(String, String)>,
    pub client_ip: String,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
    /// When set, the response body is streamed from this file in
    /// chunks instead of being read from `body` (large downloads:
    /// the whole file is never held in memory). `body` is unused
    /// in that case.
    pub file: Option<std::path::PathBuf>,
}

impl Response {
    pub fn new(status: u16, content_type: &str, body: Vec<u8>) -> Response {
        Response { status, content_type: content_type.to_string(), body, file: None }
    }

    /// Response whose body is streamed from `path` (see `file`).
    pub fn file(status: u16, content_type: &str, path: std::path::PathBuf) -> Response {
        Response { status, content_type: content_type.to_string(), body: Vec::new(), file: Some(path) }
    }
}

pub type Handler = Arc<dyn Fn(&Request) -> Response + Send + Sync>;

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Request Entity Too Large",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

fn http_date() -> String {
    // IMF-fixdate, e.g. "Sat, 28 Nov 2026 14:00:00 GMT" (like email.utils).
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let days = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let days_total = secs.div_euclid(86400);
    let tod = secs.rem_euclid(86400);
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = days_total + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let weekday = days[((days_total % 7 + 7) % 7) as usize];
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        weekday, d, months[(m - 1) as usize], year, tod / 3600, (tod / 60) % 60, tod % 60
    )
}

/// Percent-decode like Python `urllib.parse.unquote` (UTF-8, lossy).
pub fn unquote(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |c: u8| -> Option<u8> {
                match c {
                    b'0'..=b'9' => Some(c - b'0'),
                    b'a'..=b'f' => Some(c - b'a' + 10),
                    b'A'..=b'F' => Some(c - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// `urlsplit(path).path` then unquote (dashboard/explorer behaviour).
pub fn split_target(target: &str) -> (String, String) {
    let (path_part, query) = match target.find('?') {
        Some(idx) => (&target[..idx], target[idx + 1..].to_string()),
        None => (target, String::new()),
    };
    (unquote(path_part), query)
}

/// Port of `urllib.parse.parse_qs(qs, keep_blank_values=True, max_num_fields=N)`.
/// Returns Err("Max number of fields exceeded") like Python's ValueError.
pub fn parse_qs(qs: &str, max_num_fields: usize) -> Result<HashMap<String, Vec<String>>, String> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    if qs.is_empty() {
        return Ok(out);
    }
    let fields: Vec<&str> = qs.split('&').collect();
    if fields.len() > max_num_fields {
        return Err("Max number of fields exceeded".to_string());
    }
    for field in fields {
        let (name, value) = match field.find('=') {
            Some(idx) => (&field[..idx], &field[idx + 1..]),
            None => (field, ""),
        };
        let name = unquote(&name.replace('+', " "));
        let value = unquote(&value.replace('+', " "));
        out.entry(name).or_default().push(value);
    }
    Ok(out)
}

fn handle_connection(mut stream: TcpStream, handler: Handler, csp: &str) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
    let client_ip = stream.peer_addr().map(|a| a.ip().to_string()).unwrap_or_default();
    let mut reader = BufReader::new(match stream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    });
    let mut request_line = String::new();
    if reader.read_line(&mut request_line).is_err() {
        return;
    }
    let parts: Vec<&str> = request_line.trim_end().split(' ').collect();
    if parts.len() < 2 {
        return;
    }
    let method = parts[0].to_string();
    let raw_target = parts[1].to_string();
    let mut headers: Vec<(String, String)> = Vec::new();
    loop {
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => return,
            Ok(_) => {}
            Err(_) => return,
        }
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some(idx) = line.find(':') {
            headers.push((line[..idx].trim().to_string(), line[idx + 1..].trim().to_string()));
        }
    }
    let mut body: Vec<u8> = Vec::new();
    if method == "POST" || method == "PUT" || method == "PATCH" {
        // Read whatever body the handler will inspect (Content-Length based),
        // like BaseHTTPRequestHandler's rfile; the handler itself enforces
        // the Python-side length rules.
        if let Some(cl) = headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("Content-Length")) {
            if let Ok(n) = cl.1.trim().parse::<usize>() {
                if n > 0 && n <= 64_000_000 {
                    body = vec![0u8; n];
                    if reader.read_exact(&mut body).is_err() {
                        return;
                    }
                } else if n > 64_000_000 {
                    // Oversized: keep a capped prefix; handlers reject on the
                    // declared length before parsing anyway.
                    body = vec![0u8; 64_000_000];
                    let _ = reader.read_exact(&mut body);
                }
            }
        }
    }
    let (path, query_string) = split_target(&raw_target);
    let req = Request { method, raw_target, path, query_string, headers, client_ip, body };
    let resp = handler(&req);
    let content_length = match &resp.file {
        Some(path) => std::fs::metadata(path).map(|m| m.len()).unwrap_or(0),
        None => resp.body.len() as u64,
    };
    let mut out: Vec<u8> = Vec::with_capacity(1024);
    out.extend_from_slice(
        format!(
            "HTTP/1.0 {} {}\r\nServer: BaseHTTP/0.6 Rust\r\nDate: {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nCache-Control: no-store\r\nContent-Security-Policy: {}\r\n\r\n",
            resp.status,
            reason(resp.status),
            http_date(),
            resp.content_type,
            content_length,
            csp
        )
        .as_bytes(),
    );
    let _ = stream.write_all(&out);
    match &resp.file {
        // Streamed download: copy the file in 64 KiB chunks so an
        // arbitrarily large body never sits in memory.
        Some(path) => {
            if let Ok(mut f) = std::fs::File::open(path) {
                let mut buf = [0u8; 65_536];
                loop {
                    match f.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if stream.write_all(&buf[..n]).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        None => {
            let _ = stream.write_all(&resp.body);
        }
    }
    let _ = stream.flush();
}

/// Serve forever on (host, port), one thread per connection.
pub fn serve(host: &str, port: u16, csp: &str, handler: Handler) -> std::io::Result<()> {
    let listener = TcpListener::bind((host, port))?;
    for conn in listener.incoming() {
        match conn {
            Ok(stream) => {
                let h = handler.clone();
                let csp_owned = csp.to_string();
                std::thread::spawn(move || handle_connection(stream, h, &csp_owned));
            }
            Err(_) => continue,
        }
    }
    Ok(())
}
