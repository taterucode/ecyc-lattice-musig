//! Minimal std-only HTTP/1.1 client for validator-to-validator calls.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

/// POST a JSON body to `http://host:port/path`, return the response
/// body. Returns None on any transport failure.
pub fn post_json(host_port: &str, path: &str, body: &str, timeout_ms: u64) -> Option<String> {
    let host_port = host_port.trim_start_matches("http://");
    let mut addr = host_port.to_string();
    if !addr.contains(':') {
        addr.push_str(":80");
    }
    let stream = TcpStream::connect(&addr).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_millis(timeout_ms)))
        .ok()?;
    stream
        .set_write_timeout(Some(Duration::from_millis(timeout_ms)))
        .ok()?;
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut s = stream;
    s.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf);
    let split = text.find("\r\n\r\n")?;
    Some(text[split + 4..].to_string())
}
