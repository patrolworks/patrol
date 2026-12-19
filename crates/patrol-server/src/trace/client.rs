//! Minimal HTTP/1.1 client on `std::net::TcpStream` for the loopback trace receiver.
//!
//! One request per connection (`Connection: close`). A single total deadline covers connect,
//! write, header read and body read. The target is always the validated literal loopback socket
//! address (no DNS, proxy, TLS or redirects: a 3xx is returned as a status and never followed).
//! Responses are bounded: headers ≤ 8 KiB, body ≤ 64 KiB, by `Content-Length` or by a bounded
//! chunked decoder; both framings at once, malformed framing or oversize bodies are refused.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

use super::config::host_header;

const MAX_HEADER_BYTES: usize = 8 * 1024;
/// Maximum accepted response body.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// Transport failure (static; no addresses, tokens or bodies).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientError {
    /// The total deadline expired (connect, write or read).
    Timeout,
    /// Connection refused/reset or another socket error.
    Network,
    /// Malformed status line, headers or framing.
    Malformed,
    /// Response headers or body exceed their bounds.
    Oversize,
}

/// Parsed bounded response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

fn remaining(deadline: Instant) -> Result<Duration, ClientError> {
    let now = Instant::now();
    if now >= deadline {
        return Err(ClientError::Timeout);
    }
    Ok(deadline - now)
}

fn io_error(error: std::io::Error) -> ClientError {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => ClientError::Timeout,
        _ => ClientError::Network,
    }
}

/// Perform one request. `path_and_query` must start with `/`; `bearer` (when present) is only
/// written to the socket, never returned or formatted elsewhere.
pub fn request(
    addr: SocketAddr,
    method: &str,
    path_and_query: &str,
    bearer: Option<&str>,
    body: Option<(&str, &[u8])>,
    deadline: Instant,
) -> Result<Response, ClientError> {
    if !addr.ip().is_loopback()
        || !path_and_query.starts_with('/')
        || path_and_query.bytes().any(|b| b <= b' ' || b == 0x7f)
    {
        return Err(ClientError::Malformed);
    }
    let mut stream = TcpStream::connect_timeout(&addr, remaining(deadline)?).map_err(io_error)?;
    let _ = stream.set_nodelay(true);
    let mut head = format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n",
        host_header(addr)
    );
    let mut auth_line = zeroize::Zeroizing::new(String::new());
    if let Some(token) = bearer {
        auth_line.push_str("Authorization: Bearer ");
        auth_line.push_str(token);
        auth_line.push_str("\r\n");
    }
    if let Some((content_type, bytes)) = body {
        head.push_str(&format!(
            "Content-Type: {content_type}\r\nContent-Length: {}\r\n",
            bytes.len()
        ));
    }
    let mut wire = zeroize::Zeroizing::new(Vec::with_capacity(
        head.len() + auth_line.len() + 2 + body.map(|b| b.1.len()).unwrap_or(0),
    ));
    wire.extend_from_slice(head.as_bytes());
    wire.extend_from_slice(auth_line.as_bytes());
    wire.extend_from_slice(b"\r\n");
    if let Some((_, bytes)) = body {
        wire.extend_from_slice(bytes);
    }
    let mut written = 0usize;
    while written < wire.len() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(io_error)?;
        match stream.write(&wire[written..]) {
            Ok(0) => return Err(ClientError::Network),
            Ok(n) => written += n,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(io_error(error)),
        }
    }
    let _ = stream.flush();
    read_response(&mut stream, deadline)
}

fn read_some(
    stream: &mut TcpStream,
    buf: &mut [u8],
    deadline: Instant,
) -> Result<usize, ClientError> {
    loop {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(io_error)?;
        match stream.read(buf) {
            Ok(n) => return Ok(n),
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error) => return Err(io_error(error)),
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn read_response(stream: &mut TcpStream, deadline: Instant) -> Result<Response, ClientError> {
    let mut buf: Vec<u8> = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(end) = find_header_end(&buf) {
            break end;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(ClientError::Oversize);
        }
        let n = read_some(stream, &mut chunk, deadline)?;
        if n == 0 {
            return Err(ClientError::Malformed);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    if header_end > MAX_HEADER_BYTES {
        return Err(ClientError::Oversize);
    }
    let head = std::str::from_utf8(&buf[..header_end]).map_err(|_| ClientError::Malformed)?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or(ClientError::Malformed)?;
    let mut parts = status_line.splitn(3, ' ');
    let version = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    if !(version == "HTTP/1.1" || version == "HTTP/1.0")
        || code.len() != 3
        || !code.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(ClientError::Malformed);
    }
    let status: u16 = code.parse().map_err(|_| ClientError::Malformed)?;
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(ClientError::Malformed)?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim();
        if name == "content-length" {
            if content_length.is_some() || value.is_empty() || value.len() > 9 {
                return Err(ClientError::Malformed);
            }
            if !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(ClientError::Malformed);
            }
            let parsed: usize = value.parse().map_err(|_| ClientError::Malformed)?;
            if parsed > MAX_BODY_BYTES {
                return Err(ClientError::Oversize);
            }
            content_length = Some(parsed);
        } else if name == "transfer-encoding" {
            if !value.eq_ignore_ascii_case("chunked") || chunked {
                return Err(ClientError::Malformed);
            }
            chunked = true;
        }
    }
    if chunked && content_length.is_some() {
        return Err(ClientError::Malformed);
    }
    let mut rest = buf[header_end + 4..].to_vec();
    let body = if chunked {
        decode_chunked(stream, rest, deadline)?
    } else if let Some(length) = content_length {
        while rest.len() < length {
            let n = read_some(stream, &mut chunk, deadline)?;
            if n == 0 {
                return Err(ClientError::Malformed);
            }
            rest.extend_from_slice(&chunk[..n]);
            if rest.len() > MAX_BODY_BYTES {
                return Err(ClientError::Oversize);
            }
        }
        rest.truncate(length);
        rest
    } else {
        // Connection: close without framing: read to EOF, bounded.
        loop {
            if rest.len() > MAX_BODY_BYTES {
                return Err(ClientError::Oversize);
            }
            let n = read_some(stream, &mut chunk, deadline)?;
            if n == 0 {
                break rest;
            }
            rest.extend_from_slice(&chunk[..n]);
        }
    };
    Ok(Response { status, body })
}

/// Bounded chunked decoder: hex sizes (no extensions), total body ≤ `MAX_BODY_BYTES`.
fn decode_chunked(
    stream: &mut TcpStream,
    mut buf: Vec<u8>,
    deadline: Instant,
) -> Result<Vec<u8>, ClientError> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 4096];
    let mut fill = |buf: &mut Vec<u8>, stream: &mut TcpStream| -> Result<(), ClientError> {
        if buf.len() > MAX_BODY_BYTES + 1024 {
            return Err(ClientError::Oversize);
        }
        let n = read_some(stream, &mut chunk, deadline)?;
        if n == 0 {
            return Err(ClientError::Malformed);
        }
        buf.extend_from_slice(&chunk[..n]);
        Ok(())
    };
    loop {
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > 32 {
                return Err(ClientError::Malformed);
            }
            fill(&mut buf, stream)?;
        };
        let size_text =
            std::str::from_utf8(&buf[..line_end]).map_err(|_| ClientError::Malformed)?;
        if size_text.is_empty()
            || size_text.len() > 8
            || !size_text.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(ClientError::Malformed);
        }
        let size = usize::from_str_radix(size_text, 16).map_err(|_| ClientError::Malformed)?;
        buf.drain(..line_end + 2);
        if size == 0 {
            // Trailer section must be empty: expect the final CRLF.
            while buf.len() < 2 {
                fill(&mut buf, stream)?;
            }
            if &buf[..2] != b"\r\n" {
                return Err(ClientError::Malformed);
            }
            return Ok(out);
        }
        if out.len() + size > MAX_BODY_BYTES {
            return Err(ClientError::Oversize);
        }
        while buf.len() < size + 2 {
            fill(&mut buf, stream)?;
        }
        if &buf[size..size + 2] != b"\r\n" {
            return Err(ClientError::Malformed);
        }
        out.extend_from_slice(&buf[..size]);
        buf.drain(..size + 2);
    }
}
