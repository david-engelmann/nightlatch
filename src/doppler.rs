//! Doppler service-token secret retrieval for non-interactive CI runs, DK-36.

use std::path::PathBuf;

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{http, io_refusal, Error};

/// Default Doppler API endpoint base URL.
pub const DEFAULT_DOPPLER_API_BASE: &str = "https://api.doppler.com";

/// Where the Doppler service token enters the broker without CLI args.
#[derive(Debug, Clone)]
pub enum TokenSource {
    /// Read token from a regular file path.
    File(PathBuf),
    /// Read token directly from an inherited Unix file descriptor.
    Fd(i32),
    /// Read token from the `DOPPLER_TOKEN` process environment variable.
    Env,
}

fn trim_trailing_newline(mut value: Zeroizing<String>) -> Result<Zeroizing<String>, Error> {
    if value.ends_with("\r\n") {
        let new_len = value.len() - 2;
        value.truncate(new_len);
    } else if value.ends_with('\n') {
        let new_len = value.len() - 1;
        value.truncate(new_len);
    }
    if value.is_empty() || value.contains('\n') || value.contains('\r') {
        return Err(Error::Caller(
            "the Doppler service token is empty or contains newline characters".to_string(),
        ));
    }
    Ok(value)
}

#[cfg(unix)]
pub(crate) fn read_fd_utf8(fd: i32, label: &str) -> Result<Zeroizing<String>, Error> {
    use std::io::Read;
    use std::os::unix::io::FromRawFd;

    if fd < 0 {
        return Err(Error::Caller(format!(
            "the {label} file descriptor must be non-negative"
        )));
    }
    let dup_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    if fd > 2 {
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags >= 0 {
            let _ = unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) };
        }
    }
    let mut file = unsafe { std::fs::File::from_raw_fd(dup_fd) };
    let mut buf = Zeroizing::new(Vec::new());
    file.read_to_end(&mut buf)?;
    let text = String::from_utf8(buf.to_vec())
        .map_err(|_| Error::Caller(format!("the {label} descriptor payload is not valid UTF-8")))?;
    Ok(Zeroizing::new(text))
}

#[cfg(not(unix))]
pub(crate) fn read_fd_utf8(_fd: i32, _label: &str) -> Result<Zeroizing<String>, Error> {
    Err(Error::Caller(
        "reading secrets from numeric file descriptors is supported only on Unix hosts".to_string(),
    ))
}

/// Load the Doppler service token into zeroizing memory without touching disk.
pub fn load_token(source: &TokenSource) -> Result<Zeroizing<String>, Error> {
    let raw = match source {
        TokenSource::File(path) => {
            let bytes = Zeroizing::new(std::fs::read(path).map_err(|err| io_refusal(path, err))?);
            let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
                Error::Caller("the Doppler token file cannot be read as UTF-8 text".to_string())
            })?;
            Zeroizing::new(text)
        }
        TokenSource::Fd(fd) => read_fd_utf8(*fd, "Doppler token")?,
        TokenSource::Env => {
            let val = std::env::var("DOPPLER_TOKEN").map_err(|_| {
                Error::Caller(
                    "a Doppler service token is required via --doppler-token-file, --doppler-token-fd, or DOPPLER_TOKEN"
                        .to_string(),
                )
            })?;
            Zeroizing::new(val)
        }
    };
    trim_trailing_newline(raw)
}

fn percent_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[derive(Deserialize)]
struct DopplerValue {
    raw: Option<String>,
    computed: Option<String>,
}

#[derive(Deserialize)]
struct DopplerSecretResponse {
    value: Option<DopplerValue>,
}

/// Fetch one secret value from Doppler with zero disk writes.
pub fn fetch_secret(
    api_base: &str,
    token: &str,
    secret_name: &str,
    project: Option<&str>,
    config: Option<&str>,
) -> Result<Zeroizing<String>, Error> {
    if secret_name.is_empty() {
        return Err(Error::Caller(
            "the Doppler --secret name must not be empty".to_string(),
        ));
    }
    let mut query = format!(
        "/v3/configs/config/secret?name={}",
        percent_encode(secret_name)
    );
    if let Some(p) = project {
        query.push_str(&format!("&project={}", percent_encode(p)));
    }
    if let Some(c) = config {
        query.push_str(&format!("&config={}", percent_encode(c)));
    }
    let auth = Zeroizing::new(format!("Bearer {token}"));
    let resp = http::request(
        "GET",
        api_base,
        &query,
        &[("Authorization", &*auth), ("Accept", "application/json")],
        None,
    )?;
    match resp.status {
        200 => {
            let parsed: DopplerSecretResponse = serde_json::from_str(&resp.body).map_err(|_| {
                Error::UpstreamUnavailable(
                    "Doppler API returned an unrecognized secret response".to_string(),
                )
            })?;
            let val = parsed
                .value
                .and_then(|v| v.computed.or(v.raw))
                .ok_or_else(|| {
                    Error::Refusal(format!(
                        "Doppler secret {secret_name} returned no value field"
                    ))
                })?;
            if val.is_empty() {
                return Err(Error::Refusal(format!(
                    "Doppler secret {secret_name} is empty"
                )));
            }
            Ok(Zeroizing::new(val))
        }
        401 | 403 => Err(Error::UpstreamAuthFailed(
            "Doppler rejected the supplied service token".to_string(),
        )),
        404 => Err(Error::Refusal(format!(
            "Doppler secret {secret_name} was not found"
        ))),
        500..=599 => Err(Error::UpstreamUnavailable(format!(
            "Doppler API failed with HTTP {}",
            resp.status
        ))),
        other => Err(Error::Refusal(format!(
            "Doppler API refused the request with HTTP {other}"
        ))),
    }
}
