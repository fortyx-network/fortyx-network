//! Small helpers that mirror CPython behaviours the proxy depends on:
//! IMF-fixdate generation, `http.client.responses` phrases, `repr()` of a
//! string, `html.escape(..., quote=False)`, and `ipaddress` normalisation.

use std::net::{Ipv4Addr, Ipv6Addr};

/// `http.client.responses` phrases (shortmsg) exactly as shipped by the
/// CPython 3.12.3 on the VPS. `send_response` raises KeyError for codes
/// missing here; callers treat `None` as "handler dies, connection drops".
pub fn reason_phrase(code: u16) -> Option<&'static str> {
    Some(match code {
        100 => "Continue",
        101 => "Switching Protocols",
        102 => "Processing",
        103 => "Early Hints",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        203 => "Non-Authoritative Information",
        204 => "No Content",
        205 => "Reset Content",
        206 => "Partial Content",
        207 => "Multi-Status",
        208 => "Already Reported",
        226 => "IM Used",
        300 => "Multiple Choices",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        305 => "Use Proxy",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        402 => "Payment Required",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        406 => "Not Acceptable",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        411 => "Length Required",
        412 => "Precondition Failed",
        413 => "Request Entity Too Large",
        414 => "Request-URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Requested Range Not Satisfiable",
        417 => "Expectation Failed",
        418 => "I'm a Teapot",
        421 => "Misdirected Request",
        422 => "Unprocessable Entity",
        423 => "Locked",
        424 => "Failed Dependency",
        425 => "Too Early",
        426 => "Upgrade Required",
        428 => "Precondition Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        451 => "Unavailable For Legal Reasons",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        506 => "Variant Also Negotiates",
        507 => "Insufficient Storage",
        508 => "Loop Detected",
        510 => "Not Extended",
        511 => "Network Authentication Required",
        _ => return None,
    })
}

/// Long explanation used by `send_error` for the codes it can emit.
pub fn error_explain(code: u16) -> Option<&'static str> {
    Some(match code {
        431 => "The server is unwilling to process the request because its header fields are too large",
        501 => "Server does not support this operation",
        _ => return None,
    })
}

const WEEKDAYS: [&str; 7] = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// `email.utils.formatdate(t, usegmt=True)` / `date_time_string()` format.
pub fn http_date(epoch_secs: i64) -> String {
    let days = epoch_secs.div_euclid(86_400);
    let secs = epoch_secs.rem_euclid(86_400);
    let (h, m, s) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    // Civil from days (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    // 1970-01-01 was a Thursday; WEEKDAYS[0] = Monday.
    let wd = (days + 3).rem_euclid(7) as usize;
    format!(
        "{}, {:02} {} {:04} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[wd],
        d,
        MONTHS[(mo - 1) as usize],
        yr,
        h,
        m,
        s
    )
}

/// `html.escape(s, quote=False)`: only &, <, > are escaped.
pub fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(c),
        }
    }
    out
}

/// Python `repr()` of a str (Latin-1 range inputs): quote selection and
/// escaping follow CPython's unicode_repr for the characters that can
/// appear in a request-line token.
pub fn py_repr(s: &str) -> String {
    let contains_single = s.contains('\'');
    let contains_double = s.contains('"');
    let quote = if contains_single && !contains_double { '"' } else { '\'' };
    let mut out = String::with_capacity(s.len() + 2);
    out.push(quote);
    for c in s.chars() {
        let cp = c as u32;
        match c {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ if c == quote => {
                out.push('\\');
                out.push(c);
            }
            _ if (0x20..0x7f).contains(&cp) => out.push(c),
            _ if cp < 0x100 => out.push_str(&format!("\\x{:02x}", cp)),
            _ if cp < 0x10000 => out.push_str(&format!("\\u{:04x}", cp)),
            _ => out.push_str(&format!("\\U{:08x}", cp)),
        }
    }
    out.push(quote);
    out
}

/// Format an IPv6 address the way CPython's `ipaddress` does (hextets only,
/// longest zero run of length >= 2 compressed, first run wins ties).
pub fn format_ipv6(addr: &Ipv6Addr) -> String {
    let seg = addr.segments();
    // Find the longest run of consecutive zero segments (len >= 2).
    let (mut best_start, mut best_len) = (usize::MAX, 0usize);
    let (mut cur_start, mut cur_len) = (usize::MAX, 0usize);
    for i in 0..8 {
        if seg[i] == 0 {
            if cur_start == usize::MAX {
                cur_start = i;
                cur_len = 1;
            } else {
                cur_len += 1;
            }
            if cur_len > best_len {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_start = usize::MAX;
            cur_len = 0;
        }
    }
    let mut out = String::new();
    let mut i = 0;
    while i < 8 {
        if i == best_start && best_len >= 2 {
            if !out.ends_with(':') {
                out.push(':');
            }
            out.push(':');
            i += best_len;
            if i >= 8 {
                break;
            }
            out.push_str(&format!("{:x}", seg[i]));
            i += 1;
        } else {
            if !out.is_empty() && !out.ends_with(':') {
                out.push(':');
            }
            out.push_str(&format!("{:x}", seg[i]));
            i += 1;
        }
    }
    if out.is_empty() {
        out.push_str("::");
    }
    out
}

/// Mirror of the proxy's `_norm_ip`: parse an IP (input is a Latin-1 string
/// whose chars map 1:1 to the header bytes) and return the canonical key:
/// IPv4 dotted string, or the IPv6 /48 network string. `None` if invalid.
pub fn norm_ip(s: &str) -> Option<String> {
    // Reject anything with non-ASCII bytes: ipaddress would reject the
    // Latin-1 characters a raw byte sequence decodes to as well (the only
    // Unicode-digit characters in Latin-1 are the ASCII digits).
    if !s.is_ascii() {
        return None;
    }
    if let Some(v4) = parse_ipv4(s) {
        return Some(v4.to_string());
    }
    let v6: Ipv6Addr = s.parse().ok()?;
    let octets = v6.octets();
    let mut masked = [0u8; 16];
    masked[..6].copy_from_slice(&octets[..6]);
    Some(format!("{}/48", format_ipv6(&Ipv6Addr::from(masked))))
}

fn parse_ipv4(s: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut octets = [0u8; 4];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // ipaddress rejects leading zeros ("010.0.0.1").
        if p.len() > 1 && p.starts_with('0') {
            return None;
        }
        let v: u32 = p.parse().ok()?;
        if v > 255 {
            return None;
        }
        octets[i] = v as u8;
    }
    Some(Ipv4Addr::from(octets))
}

/// Format a peer address the way Python's `client_address[0]` string looks.
pub fn format_ip(ip: &std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => format_ipv6(v6),
    }
}
