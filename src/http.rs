//! Minimal std HTTP/1.1 client with optional rustls `X25519MLKEM768` transport
//! for upstream Doppler and GitHub App requests, DK-36 and DK-38.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::Error;

const IO_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_LINE_BYTES: usize = 16 * 1024;
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// A bounded HTTP response whose body stays in zeroizing memory.
pub struct HttpResponse {
    /// HTTP status code returned by the upstream server.
    pub status: u16,
    /// Response body text in zeroizing memory.
    pub body: Zeroizing<String>,
}

struct ParsedUrl {
    https: bool,
    host: String,
    port: u16,
    host_header: String,
    base_path: String,
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "::1" | "[::1]" | "localhost")
}

fn parse_url(raw: &str) -> Result<ParsedUrl, Error> {
    let (https, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(Error::Caller(
            "the upstream URL must start with https:// or loopback http://".to_string(),
        ));
    };

    let (authority, path_raw) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err(Error::Caller(
            "the upstream URL carries an invalid host authority".to_string(),
        ));
    }

    let (host, port) =
        if let Some(bracket_end) = authority.strip_prefix('[').and_then(|s| s.find(']')) {
            let host_inner = &authority[1..1 + bracket_end];
            let after = &authority[1 + bracket_end + 1..];
            let port = if let Some(p) = after.strip_prefix(':') {
                p.parse::<u16>().map_err(|_| {
                    Error::Caller("the upstream URL carries an invalid port".to_string())
                })?
            } else if after.is_empty() {
                if https {
                    443
                } else {
                    80
                }
            } else {
                return Err(Error::Caller(
                    "the upstream URL carries an invalid authority".to_string(),
                ));
            };
            (host_inner.to_string(), port)
        } else if let Some(colon) = authority.rfind(':') {
            let h = &authority[..colon];
            let p = &authority[colon + 1..];
            if h.is_empty() || h.contains(':') {
                return Err(Error::Caller(
                    "the upstream URL carries an invalid host".to_string(),
                ));
            }
            let port = p.parse::<u16>().map_err(|_| {
                Error::Caller("the upstream URL carries an invalid port".to_string())
            })?;
            (h.to_string(), port)
        } else {
            (authority.to_string(), if https { 443 } else { 80 })
        };

    if !https && !is_loopback_host(&host) {
        return Err(Error::Caller(
            "plaintext http:// upstream URLs are refused outside loopback test hosts".to_string(),
        ));
    }

    let base_path = path_raw.trim_end_matches('/').to_string();
    Ok(ParsedUrl {
        https,
        host,
        port,
        host_header: authority.to_string(),
        base_path,
    })
}

fn connect_tcp(host: &str, port: u16) -> Result<TcpStream, Error> {
    let mut addrs = (host, port)
        .to_socket_addrs()
        .map_err(|err| Error::UpstreamUnavailable(format!("upstream DNS lookup failed, {err}")))?;
    let addr = addrs
        .next()
        .ok_or_else(|| Error::UpstreamUnavailable("upstream resolved to no address".to_string()))?;
    let stream = TcpStream::connect_timeout(&addr, IO_TIMEOUT)
        .map_err(|err| Error::UpstreamUnavailable(format!("upstream connect failed, {err}")))?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .map_err(|err| Error::UpstreamUnavailable(format!("socket timeout setup failed, {err}")))?;
    stream
        .set_write_timeout(Some(IO_TIMEOUT))
        .map_err(|err| Error::UpstreamUnavailable(format!("socket timeout setup failed, {err}")))?;
    Ok(stream)
}

#[cfg(feature = "rs256")]
fn pq_aws_lc_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    if let Some(pos) = provider
        .kx_groups
        .iter()
        .position(|g| g.name() == rustls::NamedGroup::X25519MLKEM768)
    {
        if pos != 0 {
            provider.kx_groups.swap(0, pos);
        }
    }
    std::sync::Arc::new(provider)
}

/// Return the top-priority TLS key-exchange group configured when `rs256` is enabled.
#[cfg(feature = "rs256")]
pub fn preferred_tls_kx_group() -> rustls::NamedGroup {
    pq_aws_lc_provider().kx_groups[0].name()
}

fn remaining_timeout(deadline: Instant) -> Result<Duration, Error> {
    let now = Instant::now();
    if now >= deadline {
        return Err(Error::UpstreamUnavailable(
            "upstream request exceeded total timeout".to_string(),
        ));
    }
    Ok(deadline.saturating_duration_since(now))
}

struct DeadlineStream<'a, S> {
    inner: &'a mut S,
    tcp: &'a TcpStream,
    deadline: Instant,
}

impl<'a, S: Read> Read for DeadlineStream<'a, S> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "upstream request exceeded total timeout",
            ));
        }
        let rem = self.deadline.saturating_duration_since(now);
        let _ = self.tcp.set_read_timeout(Some(rem));
        self.inner.read(buf)
    }
}

impl<'a, S: Write> Write for DeadlineStream<'a, S> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "upstream request exceeded total timeout",
            ));
        }
        let rem = self.deadline.saturating_duration_since(now);
        let _ = self.tcp.set_write_timeout(Some(rem));
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    context: &str,
) -> Result<String, Error> {
    let mut out = Vec::new();
    loop {
        let buf = reader
            .fill_buf()
            .map_err(|err| Error::UpstreamUnavailable(format!("{context} read failed, {err}")))?;
        if buf.is_empty() {
            break;
        }
        let newline_pos = buf.iter().position(|b| *b == b'\n');
        let take = newline_pos.map(|idx| idx + 1).unwrap_or(buf.len());
        if out.len().saturating_add(take) > max_bytes {
            return Err(Error::UpstreamUnavailable(format!(
                "{context} exceeded {max_bytes}-byte line limit"
            )));
        }
        out.extend_from_slice(&buf[..take]);
        reader.consume(take);
        if newline_pos.is_some() {
            break;
        }
    }
    String::from_utf8(out)
        .map_err(|_| Error::UpstreamUnavailable(format!("{context} is not valid UTF-8")))
}

fn write_and_read_http<S: Read + Write>(
    mut stream: DeadlineStream<'_, S>,
    method: &str,
    path_and_query: &str,
    host_header: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<HttpResponse, Error> {
    let mut req = Zeroizing::new(format!(
        "{method} {path_and_query} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
    ));
    for (k, v) in headers {
        if k.contains('\r') || k.contains('\n') || v.contains('\r') || v.contains('\n') {
            return Err(Error::Caller(
                "upstream request header contains invalid newline characters".to_string(),
            ));
        }
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    if let Some(payload) = body {
        req.push_str(&format!("Content-Length: {}\r\n", payload.len()));
    }
    req.push_str("\r\n");
    if let Some(payload) = body {
        req.push_str(payload);
    }

    let _ = remaining_timeout(stream.deadline)?;
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.flush())
        .map_err(|err| Error::UpstreamUnavailable(format!("upstream write failed, {err}")))?;

    let mut reader = BufReader::new(stream);
    let status_line = read_bounded_line(&mut reader, MAX_LINE_BYTES, "upstream status line")?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| {
            Error::UpstreamUnavailable("upstream returned a malformed HTTP status line".to_string())
        })?;

    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut header_bytes = 0usize;
    loop {
        let line = read_bounded_line(&mut reader, MAX_LINE_BYTES, "upstream header line")?;
        header_bytes = header_bytes.saturating_add(line.len());
        if header_bytes > MAX_HEADER_BYTES {
            return Err(Error::UpstreamUnavailable(
                "upstream response headers exceeded size limit".to_string(),
            ));
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                content_length = val.trim().parse::<usize>().ok();
            } else if name.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    let raw_body = if chunked {
        read_chunked(&mut reader)?
    } else if let Some(len) = content_length {
        if len > MAX_RESPONSE_BYTES {
            return Err(Error::UpstreamUnavailable(
                "upstream response exceeded size limit".to_string(),
            ));
        }
        let mut buf = Zeroizing::new(vec![0u8; len]);
        reader.read_exact(&mut buf).map_err(|err| {
            Error::UpstreamUnavailable(format!("upstream body read failed, {err}"))
        })?;
        buf
    } else {
        let mut buf = Zeroizing::new(Vec::new());
        let mut limited = reader.take((MAX_RESPONSE_BYTES + 1) as u64);
        limited.read_to_end(&mut buf).map_err(|err| {
            Error::UpstreamUnavailable(format!("upstream body read failed, {err}"))
        })?;
        if buf.len() > MAX_RESPONSE_BYTES {
            return Err(Error::UpstreamUnavailable(
                "upstream response exceeded size limit".to_string(),
            ));
        }
        buf
    };

    let body_str = String::from_utf8(raw_body.to_vec()).map_err(|_| {
        Error::UpstreamUnavailable("upstream response body is not valid UTF-8".to_string())
    })?;
    Ok(HttpResponse {
        status,
        body: Zeroizing::new(body_str),
    })
}

fn read_chunked<R: BufRead>(reader: &mut R) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut out = Zeroizing::new(Vec::new());
    loop {
        let size_line = read_bounded_line(reader, MAX_LINE_BYTES, "upstream chunk header")?;
        let hex_len = size_line.trim().split(';').next().unwrap_or("").trim();
        let len = usize::from_str_radix(hex_len, 16).map_err(|_| {
            Error::UpstreamUnavailable("upstream returned invalid chunk encoding".to_string())
        })?;
        if len == 0 {
            break;
        }
        if out.len().saturating_add(len) > MAX_RESPONSE_BYTES {
            return Err(Error::UpstreamUnavailable(
                "upstream response exceeded size limit".to_string(),
            ));
        }
        let start = out.len();
        out.resize(start + len, 0);
        reader.read_exact(&mut out[start..]).map_err(|err| {
            Error::UpstreamUnavailable(format!("upstream chunk data failed, {err}"))
        })?;
        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf).map_err(|err| {
            Error::UpstreamUnavailable(format!("upstream chunk trailer failed, {err}"))
        })?;
    }
    Ok(out)
}

/// Issue an HTTP/1.1 request to `base_url + rel_path_and_query`.
pub fn request(
    method: &str,
    base_url: &str,
    rel_path_and_query: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<HttpResponse, Error> {
    let parsed = parse_url(base_url)?;
    let full_path = if rel_path_and_query.starts_with('/') {
        format!("{}{}", parsed.base_path, rel_path_and_query)
    } else {
        format!("{}/{}", parsed.base_path, rel_path_and_query)
    };
    let path_and_query = if full_path.is_empty() {
        "/".to_string()
    } else {
        full_path
    };

    let deadline = Instant::now() + IO_TIMEOUT;
    if parsed.https {
        #[cfg(feature = "rs256")]
        {
            let provider = pq_aws_lc_provider();
            let root_store = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|err| Error::UpstreamUnavailable(format!("TLS setup failed, {err}")))?
                .with_root_certificates(root_store)
                .with_no_client_auth();
            let server_name = rustls_pki_types::ServerName::try_from(parsed.host.clone())
                .map_err(|_| Error::Caller("invalid TLS server hostname".to_string()))?;
            let conn = rustls::ClientConnection::new(std::sync::Arc::new(config), server_name)
                .map_err(|err| {
                    Error::UpstreamUnavailable(format!("TLS handshake init failed, {err}"))
                })?;
            let tcp = connect_tcp(&parsed.host, parsed.port)?;
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            let tcp_handle = tls.get_ref().try_clone().map_err(|err| {
                Error::UpstreamUnavailable(format!("socket handle clone failed, {err}"))
            })?;
            write_and_read_http(
                DeadlineStream {
                    inner: &mut tls,
                    tcp: &tcp_handle,
                    deadline,
                },
                method,
                &path_and_query,
                &parsed.host_header,
                headers,
                body,
            )
        }
        #[cfg(not(feature = "rs256"))]
        {
            let _ = (deadline, method, path_and_query, headers, body);
            Err(Error::FeatureUnavailable(
                "https upstream requests require nightlatch built with feature rs256".to_string(),
            ))
        }
    } else {
        let mut tcp = connect_tcp(&parsed.host, parsed.port)?;
        let tcp_handle = tcp.try_clone().map_err(|err| {
            Error::UpstreamUnavailable(format!("socket handle clone failed, {err}"))
        })?;
        write_and_read_http(
            DeadlineStream {
                inner: &mut tcp,
                tcp: &tcp_handle,
                deadline,
            },
            method,
            &path_and_query,
            &parsed.host_header,
            headers,
            body,
        )
    }
}
