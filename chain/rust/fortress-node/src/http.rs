//! Minimal HTTP/1.1 transport, plain or mTLS, mirroring the observable
//! behaviour of `fortress.network`'s Python stack:
//!
//! - server: thread-per-connection with keep-alive, a 24-slot handler
//!   semaphore (Python's BoundedLoopbackHTTPServer), canonical-JSON
//!   responses with the same headers and status mapping (the routing
//!   layer in node.rs owns the mapping);
//! - client: per-(host, port) pooled connections with keep-alive and
//!   the Python `_pooled_request` retry rule (a failed *reused*
//!   connection is dropped and the request retried exactly once; a
//!   failure on a fresh connection is reported immediately), 5 s
//!   timeouts, strict response decoding with a size cap.

use crate::guard::RequestGuard;
use crate::sjson::{self, Limits};
use fortress_core::json::Json;
use fortress_core::Reject;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, ServerConfig, ServerConnection, StreamOwned};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

pub const MAX_REQUEST: usize = 4_194_304; // STAGE4 PORT: 4 MiB, as in the frozen Stage 3 binary (statement packing is gas-bound, not transport-bound).
pub const MAX_CHAIN_SYNC: usize = 8_000_000;

// ---------------------------------------------------------------------------
// Streams
// ---------------------------------------------------------------------------

pub enum Stream {
    Plain(TcpStream),
    TlsServer(Box<StreamOwned<ServerConnection, TcpStream>>),
    TlsClient(Box<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.read(buf),
            Stream::TlsServer(s) => s.read(buf),
            Stream::TlsClient(s) => s.read(buf),
        }
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Stream::Plain(s) => s.write(buf),
            Stream::TlsServer(s) => s.write(buf),
            Stream::TlsClient(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Stream::Plain(s) => s.flush(),
            Stream::TlsServer(s) => s.flush(),
            Stream::TlsClient(s) => s.flush(),
        }
    }
}

impl Stream {
    fn set_timeouts(&mut self, read: Duration, write: Duration) {
        let tcp = match self {
            Stream::Plain(s) => s,
            Stream::TlsServer(s) => &s.sock,
            Stream::TlsClient(s) => &s.sock,
        };
        let _ = tcp.set_read_timeout(Some(read));
        let _ = tcp.set_write_timeout(Some(write));
        let _ = tcp.set_nodelay(true);
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

pub struct Request {
    pub method: String,
    pub path: String,
    pub body: Vec<u8>,
    pub client_ip: String,
}

pub struct Response {
    pub code: u16,
    pub body: Vec<u8>,
}

impl Response {
    pub fn json(code: u16, value: &Json) -> Response {
        Response { code, body: value.canonical() }
    }
    pub fn error(code: u16, message: &str) -> Response {
        let mut map = std::collections::BTreeMap::new();
        map.insert("error".into(), Json::Str(message.to_string()));
        Response::json(code, &Json::Object(map))
    }
}

pub struct Semaphore {
    state: Mutex<usize>,
    condvar: Condvar,
}

impl Semaphore {
    pub fn new(permits: usize) -> Semaphore {
        Semaphore { state: Mutex::new(permits), condvar: Condvar::new() }
    }
    pub fn try_acquire(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        if *state == 0 {
            false
        } else {
            *state -= 1;
            true
        }
    }
    pub fn release(&self) {
        let mut state = self.state.lock().unwrap();
        *state += 1;
        self.condvar.notify_one();
    }
}

pub type Handler = Arc<dyn Fn(&Request) -> Response + Send + Sync>;

pub struct Server {
    pub listener: std::net::TcpListener,
    pub handler: Handler,
    pub guard: Arc<RequestGuard>,
    pub tls: Option<Arc<ServerConfig>>,
    slots: Arc<Semaphore>,
}

impl Server {
    pub fn new(
        listener: std::net::TcpListener,
        handler: Handler,
        guard: Arc<RequestGuard>,
        tls: Option<Arc<ServerConfig>>,
    ) -> Server {
        Server {
            listener,
            handler,
            guard,
            tls,
            slots: Arc::new(Semaphore::new(24)),
        }
    }

    pub fn serve_forever(self) -> ! {
        loop {
            let (tcp, addr) = match self.listener.accept() {
                Ok(pair) => pair,
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(10));
                    continue;
                }
            };
            let ip = addr.ip().to_string();
            if !self.guard.acquire_conn(&ip) {
                drop(tcp);
                continue;
            }
            if !self.slots.try_acquire() {
                self.guard.release_conn(&ip);
                drop(tcp);
                continue;
            }
            let handler = self.handler.clone();
            let guard = self.guard.clone();
            let tls = self.tls.clone();
            let slots = self.slots.clone();
            std::thread::spawn(move || {
                let _slot = SlotGuard { slots, guard: guard.clone(), ip: ip.clone() };
                let _ = handle_connection(tcp, ip, handler, guard, tls);
            });
        }
    }
}

struct SlotGuard {
    slots: Arc<Semaphore>,
    guard: Arc<RequestGuard>,
    ip: String,
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        self.slots.release();
        self.guard.release_conn(&self.ip);
    }
}

fn handle_connection(
    tcp: TcpStream,
    ip: String,
    handler: Handler,
    guard: Arc<RequestGuard>,
    tls: Option<Arc<ServerConfig>>,
) -> std::io::Result<()> {
    let timeout = Duration::from_secs_f64(guard.idle_timeout_sec);
    let mut stream = match tls {
        Some(config) => {
            let conn = ServerConnection::new(config)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
            Stream::TlsServer(Box::new(StreamOwned::new(conn, tcp)))
        }
        None => Stream::Plain(tcp),
    };
    stream.set_timeouts(timeout, timeout);
    let mut reader = BufReader::with_capacity(64 * 1024, stream);
    loop {
        let raw_request = match read_request(&mut reader, &ip) {
            Ok(Some(req)) => req,
            Ok(None) => return Ok(()), // peer closed
            Err(_) => return Ok(()),   // malformed / timed out: drop quietly
        };
        let keep_alive = raw_request.keep_alive;
        let request: Request = (&raw_request).into();
        let response = handler(&request);
        let reason = reason_phrase(response.code);
        let head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: application/json; charset=utf-8\r\n\
             X-Content-Type-Options: nosniff\r\nCache-Control: no-store\r\n\
             Content-Length: {}\r\n\r\n",
            response.code,
            reason,
            response.body.len()
        );
        let stream = reader.get_mut();
        stream.write_all(head.as_bytes())?;
        stream.write_all(&response.body)?;
        stream.flush()?;
        if !keep_alive {
            return Ok(());
        }
    }
}

fn reason_phrase(code: u16) -> &'static str {
    match code {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        409 => "Conflict",
        429 => "Too Many Requests",
        _ => "Error",
    }
}

struct RawRequest {
    method: String,
    path: String,
    body: Vec<u8>,
    client_ip: String,
    keep_alive: bool,
}

impl From<&RawRequest> for Request {
    fn from(raw: &RawRequest) -> Request {
        Request {
            method: raw.method.clone(),
            path: raw.path.clone(),
            body: raw.body.clone(),
            client_ip: raw.client_ip.clone(),
        }
    }
}

fn read_line(reader: &mut impl BufRead, cap: usize) -> std::io::Result<Option<String>> {
    let mut line = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if line.is_empty() {
                return Ok(None);
            }
            break;
        }
        if let Some(pos) = available.iter().position(|b| *b == b'\n') {
            let take = pos + 1;
            if line.len() + take > cap {
                return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "line too long"));
            }
            line.extend_from_slice(&available[..take]);
            reader.consume(take);
            break;
        }
        if line.len() + available.len() > cap {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "line too long"));
        }
        let take = available.len();
        line.extend_from_slice(&available[..take]);
        reader.consume(take);
    }
    Ok(Some(String::from_utf8_lossy(&line).trim_end().to_string()))
}

fn read_request(
    reader: &mut impl BufRead,
    ip: &str,
) -> std::io::Result<Option<RawRequest>> {
    let first = match read_line(reader, 64 * 1024)? {
        Some(line) => line,
        None => return Ok(None),
    };
    if first.is_empty() {
        return Ok(None);
    }
    let mut parts = first.splitn(3, ' ');
    let method = parts.next().unwrap_or("").to_string();
    let path = parts.next().unwrap_or("").to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    let mut content_length: usize = 0;
    let mut connection_close = false;
    let mut connection_keep_alive = false;
    loop {
        let line = read_line(reader, 64 * 1024)?
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "eof in headers"))?;
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            let name = name.trim().to_ascii_lowercase();
            let value = value.trim().to_string();
            match name.as_str() {
                "content-length" => {
                    content_length = value.parse().unwrap_or(0);
                }
                "connection" => {
                    let v = value.to_ascii_lowercase();
                    if v.contains("close") {
                        connection_close = true;
                    }
                    if v.contains("keep-alive") {
                        connection_keep_alive = true;
                    }
                }
                _ => {}
            }
        }
    }
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader.read_exact(&mut body)?;
    }
    let keep_alive = if version == "HTTP/1.0" {
        connection_keep_alive && !connection_close
    } else {
        !connection_close
    };
    Ok(Some(RawRequest {
        method,
        path,
        body,
        client_ip: ip.to_string(),
        keep_alive,
    }))
}

// ---------------------------------------------------------------------------
// Client (pooled, mirroring network._pooled_request)
// ---------------------------------------------------------------------------

struct PooledConn {
    stream: Option<Stream>,
    reader: Option<BufReader<Stream>>,
}

pub struct Client {
    tls: Option<Arc<ClientConfig>>,
    pool: Mutex<HashMap<(String, u16), Arc<Mutex<PooledConn>>>>,
}

impl Client {
    pub fn new(tls: Option<Arc<ClientConfig>>) -> Client {
        Client { tls, pool: Mutex::new(HashMap::new()) }
    }

    fn entry(&self, host: &str, port: u16) -> Arc<Mutex<PooledConn>> {
        let mut pool = self.pool.lock().unwrap();
        if pool.len() > 64 {
            pool.clear();
        }
        pool.entry((host.to_string(), port))
            .or_insert_with(|| Arc::new(Mutex::new(PooledConn { stream: None, reader: None })))
            .clone()
    }

    fn connect(&self, host: &str, port: u16) -> std::io::Result<Stream> {
        let addr = (host, port)
            .to_socket_addrs()?
            .next()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "no address"))?;
        let tcp = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
        let mut stream = match &self.tls {
            Some(config) => {
                let name = ServerName::try_from(host.to_string())
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
                let conn = ClientConnection::new(config.clone(), name)
                    .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
                Stream::TlsClient(Box::new(StreamOwned::new(conn, tcp)))
            }
            None => Stream::Plain(tcp),
        };
        stream.set_timeouts(Duration::from_secs(5), Duration::from_secs(5));
        Ok(stream)
    }

    /// `network.request` / `_request_encoded`: canonical-JSON in/out.
    /// `body: None` issues a GET.
    pub fn request(
        &self,
        host: &str,
        port: u16,
        path: &str,
        body: Option<&[u8]>,
        limit: usize,
    ) -> Result<Json, Reject> {
        let entry = self.entry(host, port);
        let mut pooled = entry.lock().unwrap();
        let mut last_error: Option<String> = None;
        for _attempt in 0..2 {
            let reused = pooled.reader.is_some();
            let attempt_result = (|| -> Result<Json, Reject> {
                if pooled.reader.is_none() {
                    let stream = self
                        .connect(host, port)
                        .map_err(|e| Reject::new(format!("connect failed: {e}")))?;
                    pooled.reader = Some(BufReader::with_capacity(64 * 1024, stream));
                }
                let reader = pooled.reader.as_mut().unwrap();
                {
                    let stream = reader.get_mut();
                    let mut head = String::new();
                    if let Some(data) = body {
                        head = format!(
                            "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\n\
                             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                            data.len()
                        );
                        stream.write_all(head.as_bytes()).map_err(io_reject)?;
                        stream.write_all(data).map_err(io_reject)?;
                    } else {
                        head = format!("GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
                        stream.write_all(head.as_bytes()).map_err(io_reject)?;
                    }
                    let _ = head;
                    stream.flush().map_err(io_reject)?;
                }
                let (status, raw) = read_response(reader, limit)?;
                if status != 200 {
                    return Err(Reject::new(format!(
                        "peer {port} rejected {path}: HTTP {status}, {}",
                        String::from_utf8_lossy(&raw[..raw.len().min(250)])
                    )));
                }
                if raw.len() > limit {
                    return Err(Reject::new("peer response too large"));
                }
                sjson::parse_strict(&raw, Limits::network()).map_err(Reject::new)
            })();
            match attempt_result {
                Ok(value) => return Ok(value),
                Err(err) => {
                    let message = err.0.clone();
                    // HTTP-level rejections keep the connection state
                    // unknown; Python drops the connection on every error.
                    pooled.reader = None;
                    if message.starts_with("peer ") && message.contains(" rejected ") {
                        return Err(err);
                    }
                    last_error = Some(message);
                    if !reused {
                        break;
                    }
                }
            }
        }
        Err(Reject::new(format!(
            "peer {port} unavailable: {}",
            last_error.unwrap_or_else(|| "connection failed".to_string())
        )))
    }
}

fn io_reject(e: std::io::Error) -> Reject {
    Reject::new(format!("io: {e}"))
}

/// Read one HTTP response; returns (status, body-bytes capped at limit+1).
fn read_response(
    reader: &mut BufReader<Stream>,
    limit: usize,
) -> Result<(u16, Vec<u8>), Reject> {
    let first = read_line(reader, 64 * 1024)
        .map_err(io_reject)?
        .ok_or_else(|| Reject::new("io: connection closed by peer"))?;
    let mut parts = first.splitn(3, ' ');
    let _version = parts.next();
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Reject::new("io: malformed status line"))?;
    let mut content_length: usize = 0;
    loop {
        let line = read_line(reader, 64 * 1024)
            .map_err(io_reject)?
            .ok_or_else(|| Reject::new("io: eof in response headers"))?;
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
    }
    let want = content_length.min(limit + 1);
    let mut body = vec![0u8; want];
    if want > 0 {
        reader.read_exact(&mut body).map_err(io_reject)?;
    }
    Ok((status, body))
}
