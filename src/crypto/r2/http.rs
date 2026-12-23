//! The HTTP of the r2 API, which is small: HTTP/1.1 without TLS, one
//! request per connection, bodies with a Content-Length.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

/// The most a response may hold. The API's own answers are far smaller.
const MAX_RESPONSE: usize = 64 << 20;

/// Where the API listens: `http://host[:port]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Url {
    /// The host as it goes in the `Host` header, with the port if one
    /// was given.
    authority: String,
    host: String,
    port: u16,
}

impl Url {
    pub fn parse(text: &str) -> Result<Url, String> {
        let text = text.trim();
        let rest = match text.split_once("://") {
            Some(("http", rest)) => rest,
            Some(("https", _)) => {
                return Err("r2 speaks plain HTTP: the address starts with http://".to_string());
            }
            Some((scheme, _)) => {
                return Err(format!("{scheme}:// is not an address r2 listens on"));
            }
            None => text,
        };
        let authority = rest.trim_end_matches('/');
        if authority.is_empty()
            || authority.contains(['/', '?', '#', '@'])
            || authority
                .chars()
                .any(|c| c.is_whitespace() || c.is_control())
        {
            return Err("the address is http://host:port, without a path".to_string());
        }
        // `[::1]:7272`, `127.0.0.1:7272`, `localhost`.
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => (host, Some(port)),
            _ => (authority, None),
        };
        let port = match port {
            Some(port) => port
                .parse()
                .map_err(|_| format!("{port:?} is not a port number"))?,
            None => 80,
        };
        let host = host.trim_start_matches('[').trim_end_matches(']');
        if host.is_empty() {
            return Err("the address names no host".to_string());
        }
        Ok(Url {
            authority: authority.to_string(),
            host: host.to_string(),
            port,
        })
    }
}

impl std::fmt::Display for Url {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "http://{}", self.authority)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    pub connect: Duration,
    /// From the request being sent to the whole response being read.
    pub response: Duration,
}

pub struct Request<'a> {
    pub method: &'a str,
    /// The path with its query, already encoded.
    pub target: &'a str,
    pub bearer: Option<&'a str>,
    /// A JSON body.
    pub body: Option<&'a [u8]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Why no response was had.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub message: String,
    /// The request went out, so r2 may still act on it.
    pub sent: bool,
}

fn connect(url: &Url, timeout: Duration) -> Result<TcpStream, String> {
    let addresses = (url.host.as_str(), url.port)
        .to_socket_addrs()
        .map_err(|e| format!("cannot find {}: {e}", url.host))?;
    let mut last = format!("{} has no address", url.host);
    for address in addresses {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = format!("cannot connect to {url}: {e}"),
        }
    }
    Err(last)
}

/// Sends one request on a connection of its own and reads the response.
pub fn send(url: &Url, request: &Request, timeouts: Timeouts) -> Result<Response, Failure> {
    let unsent = |message| Failure {
        message,
        sent: false,
    };
    let mut stream = connect(url, timeouts.connect).map_err(unsent)?;
    let mut head = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nAccept: application/json\r\nConnection: close\r\n",
        request.method, request.target, url.authority
    );
    if let Some(bearer) = request.bearer {
        head.push_str(&format!("Authorization: Bearer {bearer}\r\n"));
    }
    if let Some(body) = request.body {
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    head.push_str("\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(request.body.unwrap_or(&[]));
    stream
        .set_write_timeout(Some(timeouts.connect))
        .and_then(|()| stream.write_all(&bytes))
        .and_then(|()| stream.flush())
        .map_err(|e| Failure {
            message: format!("cannot send the request to {url}: {e}"),
            // Part of it may have arrived.
            sent: true,
        })?;
    let failed = |message| Failure {
        message,
        sent: true,
    };
    let deadline = Instant::now() + timeouts.response;
    let mut received = Vec::new();
    let mut buffer = [0u8; 8192];
    loop {
        if let Some(response) = complete(&received).map_err(failed)? {
            return Ok(response);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(failed(format!(
                "no answer from {url} within {} seconds",
                timeouts.response.as_secs()
            )));
        }
        stream
            .set_read_timeout(Some(left))
            .map_err(|e| failed(e.to_string()))?;
        match stream.read(&mut buffer) {
            // The connection was closed: what came is the response.
            Ok(0) => return finish(&received).map_err(failed),
            Ok(n) => received.extend_from_slice(&buffer[..n]),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(failed(format!("the connection to {url} broke: {e}"))),
        }
        if received.len() > MAX_RESPONSE {
            return Err(failed(format!("the answer from {url} is too large")));
        }
    }
}

struct Head {
    status: u16,
    /// Where the body starts.
    end: usize,
    length: Option<usize>,
}

fn head(received: &[u8]) -> Result<Option<Head>, String> {
    let Some(end) = received.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Ok(None);
    };
    let text = String::from_utf8_lossy(&received[..end]);
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| {
            let mut parts = line.split(' ');
            parts.next()?.starts_with("HTTP/1.").then_some(())?;
            parts.next()?.parse().ok()
        })
        .ok_or("the answer is not HTTP: is this address r2's API?")?;
    let mut length = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.eq_ignore_ascii_case("content-length") {
                length = Some(
                    value
                        .parse()
                        .map_err(|_| "the answer has a Content-Length that is no number")?,
                );
            } else if name.eq_ignore_ascii_case("transfer-encoding") {
                return Err(format!(
                    "the answer uses Transfer-Encoding: {value}, which r2 does not"
                ));
            }
        }
    }
    Ok(Some(Head {
        status,
        end: end + 4,
        length,
    }))
}

/// The response, once everything its Content-Length announces is there.
fn complete(received: &[u8]) -> Result<Option<Response>, String> {
    let Some(head) = head(received)? else {
        return Ok(None);
    };
    let Some(length) = head.length else {
        return Ok(None);
    };
    if length > MAX_RESPONSE {
        return Err("the answer is too large".to_string());
    }
    Ok(received
        .get(head.end..head.end + length)
        .map(|body| Response {
            status: head.status,
            body: body.to_vec(),
        }))
}

/// The response when the connection has closed.
fn finish(received: &[u8]) -> Result<Response, String> {
    if received.is_empty() {
        return Err("the connection was closed without an answer".to_string());
    }
    let head = head(received)?.ok_or("the answer was cut off in its headers")?;
    let body = &received[head.end..];
    if head.length.is_some_and(|length| body.len() < length) {
        return Err("the answer was cut off".to_string());
    }
    Ok(Response {
        status: head.status,
        body: body.to_vec(),
    })
}

/// Text for a query value: everything but unreserved characters is
/// percent-encoded.
pub fn query_value(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_read() {
        let url = Url::parse("http://localhost:7272").unwrap();
        assert_eq!((url.host.as_str(), url.port), ("localhost", 7272));
        assert_eq!(url.authority, "localhost:7272");
        assert_eq!(url.to_string(), "http://localhost:7272");
        let url = Url::parse(" 127.0.0.1:9000/ ").unwrap();
        assert_eq!((url.host.as_str(), url.port), ("127.0.0.1", 9000));
        let url = Url::parse("http://[::1]:7272").unwrap();
        assert_eq!((url.host.as_str(), url.port), ("::1", 7272));
        assert_eq!(url.authority, "[::1]:7272");
        assert_eq!(Url::parse("http://192.168.1.5").unwrap().port, 80);
        for bad in [
            "",
            "https://localhost:7272",
            "ftp://x",
            "http://h:port",
            "http://h/v1",
            "http://:1",
        ] {
            assert!(Url::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn responses_are_cut_at_their_length() {
        let raw = b"HTTP/1.1 409 Conflict\r\ncontent-length: 2\r\nConnection: close\r\n\r\n{}";
        assert_eq!(complete(&raw[..raw.len() - 1]), Ok(None));
        let response = complete(raw).unwrap().unwrap();
        assert_eq!(
            (response.status, response.body.as_slice()),
            (409, &b"{}"[..])
        );
        assert!(finish(&raw[..raw.len() - 1]).is_err());
        // Without a length, the close ends the body.
        assert_eq!(complete(b"HTTP/1.1 200 OK\r\n\r\nab"), Ok(None));
        assert_eq!(finish(b"HTTP/1.1 200 OK\r\n\r\nab").unwrap().body, b"ab");
        assert!(finish(b"").is_err());
        assert!(complete(b"SSH-2.0-OpenSSH\r\n\r\n").is_err());
        assert!(complete(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").is_err());
    }

    #[test]
    fn query_values_are_encoded() {
        assert_eq!(query_value("ca key#1&x=é"), "ca%20key%231%26x%3D%C3%A9");
    }
}
