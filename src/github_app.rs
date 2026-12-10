//! Feature-gated (`rs256`) GitHub App installation token minting, narrowing,
//! and revocation helpers for non-interactive CI runs, DK-38.

#[cfg(feature = "rs256")]
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[cfg(feature = "rs256")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "rs256")]
use zeroize::Zeroize;
use zeroize::Zeroizing;

#[cfg(not(feature = "rs256"))]
use crate::doppler;
#[cfg(feature = "rs256")]
use crate::{doppler, envelope, establish_custody, http, unlock_key, Route, State};
use crate::{Error, Unlock};

/// Default GitHub REST API base URL.
pub const DEFAULT_GITHUB_API_BASE: &str = "https://api.github.com";

#[cfg(feature = "rs256")]
const GH_TOKENS_FORMAT: &str = "nightlatch-gh-tokens/1";

/// Where the GitHub App RSA private key enters the broker.
#[derive(Debug, Clone)]
pub enum KeySource {
    /// Read PEM key from a local file path.
    File(PathBuf),
    /// Read PEM key directly from an inherited Unix file descriptor.
    Fd(i32),
    /// Fetch PEM key from Doppler at runtime with zero disk writes.
    Doppler {
        api_base: String,
        token_source: doppler::TokenSource,
        secret: String,
        project: Option<String>,
        config: Option<String>,
    },
    /// Delegate JWT signature bytes to an external KMS signer command (reads signing input on stdin).
    KmsSignerCmd(String),
}

/// Request parameters for minting a narrowed GitHub App installation access token.
#[derive(Debug, Clone)]
pub struct GithubAppRequest {
    /// GitHub API base URL (HTTPS or loopback HTTP for local tests).
    pub api_base: String,
    /// Numeric or string GitHub App issuer ID (`iss` claim).
    pub app_id: String,
    /// GitHub App installation identifier.
    pub installation_id: String,
    /// Non-empty repository allow list (`repositories[]` narrowing body).
    pub repositories: Vec<String>,
    /// Non-empty permission map (`permissions{}` narrowing body, values in read/write/admin).
    pub permissions: Vec<(String, String)>,
    /// Where the App private key (or external KMS signer) comes from.
    pub key_source: KeySource,
}

/// A freshly minted installation token with redacted `Debug` formatting.
pub struct MintedInstallationToken {
    /// Short-lived installation access token held in zeroizing memory.
    pub token: Zeroizing<String>,
    /// Optional expiration timestamp returned by GitHub.
    pub expires_at: Option<String>,
}

impl std::fmt::Debug for MintedInstallationToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MintedInstallationToken")
            .field("token", &"<redacted>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

/// Validate that GitHub App token narrowing parameters are explicit and well formed.
pub fn validate_github_app_scope(
    repositories: &[String],
    permissions: &[(String, String)],
) -> Result<(), Error> {
    if repositories.is_empty() {
        return Err(Error::ScopeDenied(
            "GitHub App token mint requires at least one --repo narrowing entry".to_string(),
        ));
    }
    for repo in repositories {
        if repo.is_empty() || repo.chars().any(char::is_whitespace) {
            return Err(Error::ScopeDenied(
                "GitHub App --repo entry must be non-empty without whitespace".to_string(),
            ));
        }
    }
    if permissions.is_empty() {
        return Err(Error::ScopeDenied(
            "GitHub App token mint requires at least one --permission KEY=LEVEL narrowing entry"
                .to_string(),
        ));
    }
    for (perm, level) in permissions {
        if perm.is_empty() || perm.chars().any(char::is_whitespace) {
            return Err(Error::ScopeDenied(
                "GitHub App --permission key must not be empty".to_string(),
            ));
        }
        if !matches!(level.as_str(), "read" | "write" | "admin") {
            return Err(Error::ScopeDenied(format!(
                "GitHub App permission level for {perm} must be read, write, or admin"
            )));
        }
    }
    Ok(())
}

/// Base64URL without padding (RFC 4648 section 5).
pub fn encode_base64url(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        out.push(TABLE[b0 >> 2] as char);
        out.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[b2 & 0x3f] as char);
        }
    }
    out
}

#[cfg(feature = "rs256")]
enum PemKind {
    Pkcs8,
    Pkcs1Rsa,
}

#[cfg(feature = "rs256")]
fn decode_base64(input: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
    fn val(b: u8) -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' | b'-' => Some(62),
            b'/' | b'_' => Some(63),
            _ => None,
        }
    }
    let clean: Zeroizing<Vec<u8>> =
        Zeroizing::new(input.bytes().filter(|b| !b.is_ascii_whitespace()).collect());
    if clean.is_empty() || !clean.len().is_multiple_of(4) {
        return Err(Error::Caller(
            "invalid base64 payload in PEM key".to_string(),
        ));
    }
    let mut out = Zeroizing::new(Vec::with_capacity((clean.len() / 4) * 3));
    for chunk in clean.as_chunks::<4>().0 {
        let a =
            val(chunk[0]).ok_or_else(|| Error::Caller("invalid base64 character".to_string()))?;
        let b =
            val(chunk[1]).ok_or_else(|| Error::Caller("invalid base64 character".to_string()))?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c = val(chunk[2])
                .ok_or_else(|| Error::Caller("invalid base64 character".to_string()))?;
            out.push(((b & 0x0f) << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])
                    .ok_or_else(|| Error::Caller("invalid base64 character".to_string()))?;
                out.push(((c & 0x03) << 6) | d);
            }
        } else if chunk[3] != b'=' {
            return Err(Error::Caller("malformed base64 padding".to_string()));
        }
    }
    Ok(out)
}

#[cfg(feature = "rs256")]
fn parse_pem_der(pem: &str) -> Result<(PemKind, Zeroizing<Vec<u8>>), Error> {
    let mut kind: Option<PemKind> = None;
    let mut b64 = Zeroizing::new(String::new());
    let mut in_body = false;
    for line in pem.lines() {
        let trimmed = line.trim();
        if !in_body {
            if let Some(label) = trimmed
                .strip_prefix("-----BEGIN ")
                .and_then(|s| s.strip_suffix("-----"))
            {
                if label == "PRIVATE KEY" {
                    kind = Some(PemKind::Pkcs8);
                    in_body = true;
                } else if label == "RSA PRIVATE KEY" {
                    kind = Some(PemKind::Pkcs1Rsa);
                    in_body = true;
                }
            }
        } else if trimmed.starts_with("-----END ") {
            break;
        } else {
            b64.push_str(trimmed);
        }
    }
    let kind = kind.ok_or_else(|| {
        Error::Caller("PEM file did not carry a PRIVATE KEY or RSA PRIVATE KEY block".to_string())
    })?;
    let der = decode_base64(&b64)?;
    Ok((kind, der))
}

#[cfg(feature = "rs256")]
fn sign_jwt_with_pem(
    signing_input: &str,
    pem: Zeroizing<String>,
) -> Result<Zeroizing<String>, Error> {
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::KeyPair;
    use aws_lc_rs::signature::RSA_PKCS1_SHA256;

    let (kind, der) = parse_pem_der(&pem)?;
    drop(pem);
    let key_pair = match kind {
        PemKind::Pkcs8 => KeyPair::from_pkcs8(&der),
        PemKind::Pkcs1Rsa => KeyPair::from_der(&der),
    }
    .map_err(|_| Error::Caller("failed to parse RSA private key material".to_string()))?;
    drop(der);

    let rng = SystemRandom::new();
    let mut sig = Zeroizing::new(vec![0u8; key_pair.public_modulus_len()]);
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, signing_input.as_bytes(), &mut sig)
        .map_err(|_| Error::Caller("RS256 JWT signing failed".to_string()))?;
    let sig_b64 = encode_base64url(&sig);
    Ok(Zeroizing::new(format!("{signing_input}.{sig_b64}")))
}

#[cfg(feature = "rs256")]
fn sign_jwt_with_kms_cmd(signing_input: &str, cmdline: &str) -> Result<Zeroizing<String>, Error> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut parts = cmdline.split_whitespace();
    let prog = parts
        .next()
        .ok_or_else(|| Error::Caller("--kms-signer-cmd must name an executable".to_string()))?;
    let mut cmd = Command::new(prog);
    for arg in parts {
        cmd.arg(arg);
    }
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|err| {
        Error::UpstreamUnavailable(format!("failed to start KMS signer command {prog}, {err}"))
    })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(signing_input.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(Error::UpstreamAuthFailed(
            "KMS signer command returned non-zero status".to_string(),
        ));
    }
    let stdout = Zeroizing::new(output.stdout);
    let sig_part = if let Ok(text) = std::str::from_utf8(&stdout) {
        let trimmed = text.trim();
        if !trimmed.is_empty()
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            trimmed.to_string()
        } else {
            encode_base64url(&stdout)
        }
    } else {
        encode_base64url(&stdout)
    };
    Ok(Zeroizing::new(format!("{signing_input}.{sig_part}")))
}

#[cfg(feature = "rs256")]
fn load_pem_from_source(source: &KeySource) -> Result<Zeroizing<String>, Error> {
    match source {
        KeySource::File(path) => {
            let bytes =
                Zeroizing::new(std::fs::read(path).map_err(|err| crate::io_refusal(path, err))?);
            let text = String::from_utf8(bytes.to_vec()).map_err(|_| {
                Error::Caller("the GitHub App private key file is not valid UTF-8".to_string())
            })?;
            Ok(Zeroizing::new(text))
        }
        KeySource::Fd(fd) => doppler::read_fd_utf8(*fd, "GitHub App private key"),
        KeySource::Doppler {
            api_base,
            token_source,
            secret,
            project,
            config,
        } => {
            let dtoken = doppler::load_token(token_source)?;
            let val = doppler::fetch_secret(
                api_base,
                &dtoken,
                secret,
                project.as_deref(),
                config.as_deref(),
            )?;
            drop(dtoken);
            Ok(val)
        }
        KeySource::KmsSignerCmd(_) => unreachable!("KMS signer does not load PEM"),
    }
}

/// Mint a repository- and permission-narrowed GitHub App installation token (`rs256` feature required).
pub fn mint_installation_token(
    req: &GithubAppRequest,
    now: i64,
) -> Result<MintedInstallationToken, Error> {
    validate_github_app_scope(&req.repositories, &req.permissions)?;
    if req.app_id.trim().is_empty() || req.installation_id.trim().is_empty() {
        return Err(Error::Caller(
            "GitHub App --app-id and --installation-id must not be empty".to_string(),
        ));
    }

    #[cfg(not(feature = "rs256"))]
    {
        let _ = now;
        Err(Error::FeatureUnavailable(
            "GitHub App token minting requires nightlatch built with feature rs256".to_string(),
        ))
    }

    #[cfg(feature = "rs256")]
    {
        let header_b64 = encode_base64url(br#"{"alg":"RS256","typ":"JWT"}"#);
        let claims = serde_json::json!({
            "iat": now.saturating_sub(60),
            "exp": now.saturating_add(540),
            "iss": req.app_id,
        });
        let claims_json = Zeroizing::new(
            serde_json::to_string(&claims)
                .map_err(|err| Error::Caller(format!("failed to serialize JWT claims, {err}")))?,
        );
        let claims_b64 = encode_base64url(claims_json.as_bytes());
        let signing_input = Zeroizing::new(format!("{header_b64}.{claims_b64}"));

        let jwt = match &req.key_source {
            KeySource::KmsSignerCmd(cmd) => sign_jwt_with_kms_cmd(&signing_input, cmd)?,
            other => {
                let pem = load_pem_from_source(other)?;
                sign_jwt_with_pem(&signing_input, pem)?
            }
        };

        let mut perms = BTreeMap::new();
        for (k, v) in &req.permissions {
            perms.insert(k.clone(), v.clone());
        }
        let body = serde_json::json!({
            "repositories": req.repositories,
            "permissions": perms,
        })
        .to_string();

        let auth = Zeroizing::new(format!("Bearer {}", *jwt));
        drop(jwt);

        let path = format!("/app/installations/{}/access_tokens", req.installation_id);
        let resp = http::request(
            "POST",
            &req.api_base,
            &path,
            &[
                ("Authorization", &*auth),
                ("Accept", "application/vnd.github+json"),
                ("Content-Type", "application/json"),
                ("User-Agent", "nightlatch"),
                ("X-GitHub-Api-Version", "2022-11-28"),
            ],
            Some(&body),
        )?;
        drop(auth);

        #[derive(Deserialize)]
        struct AccessTokenResp {
            token: Option<String>,
            expires_at: Option<String>,
        }

        match resp.status {
            200 | 201 => {
                let parsed: AccessTokenResp = serde_json::from_str(&resp.body).map_err(|_| {
                    Error::UpstreamUnavailable(
                        "GitHub API returned an unrecognized installation token payload"
                            .to_string(),
                    )
                })?;
                let tok = parsed.token.filter(|t| !t.is_empty()).ok_or_else(|| {
                    Error::UpstreamUnavailable(
                        "GitHub API installation token response lacked a token field".to_string(),
                    )
                })?;
                Ok(MintedInstallationToken {
                    token: Zeroizing::new(tok),
                    expires_at: parsed.expires_at,
                })
            }
            401 => Err(Error::UpstreamAuthFailed(
                "GitHub rejected the App JWT authentication".to_string(),
            )),
            403 | 422 => Err(Error::ScopeDenied(format!(
                "GitHub rejected the requested installation scope with HTTP {}",
                resp.status
            ))),
            404 => Err(Error::Refusal(
                "GitHub App installation was not found".to_string(),
            )),
            500..=599 => Err(Error::UpstreamUnavailable(format!(
                "GitHub API failed with HTTP {}",
                resp.status
            ))),
            other => Err(Error::Refusal(format!(
                "GitHub API refused token mint with HTTP {other}"
            ))),
        }
    }
}

/// Revoke a GitHub App installation access token via `DELETE /installation/token`.
pub fn revoke_installation_token(api_base: &str, token: &str) -> Result<(), Error> {
    #[cfg(not(feature = "rs256"))]
    {
        let _ = (api_base, token);
        Err(Error::FeatureUnavailable(
            "GitHub App token revocation requires nightlatch built with feature rs256".to_string(),
        ))
    }
    #[cfg(feature = "rs256")]
    {
        let auth = Zeroizing::new(format!("Bearer {token}"));
        let resp = http::request(
            "DELETE",
            api_base,
            "/installation/token",
            &[
                ("Authorization", &*auth),
                ("Accept", "application/vnd.github+json"),
                ("User-Agent", "nightlatch"),
                ("X-GitHub-Api-Version", "2022-11-28"),
            ],
            None,
        )?;
        match resp.status {
            200 | 204 => Ok(()),
            401 | 403 => Err(Error::UpstreamAuthFailed(
                "GitHub rejected token revocation authentication".to_string(),
            )),
            500..=599 => Err(Error::UpstreamUnavailable(format!(
                "GitHub token revocation failed with HTTP {}",
                resp.status
            ))),
            other => Err(Error::Refusal(format!(
                "GitHub token revocation answered HTTP {other}"
            ))),
        }
    }
}

#[cfg(feature = "rs256")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GhTokenRecord {
    id: String,
    run_id: String,
    api_base: String,
    token: String,
}

#[cfg(feature = "rs256")]
impl Drop for GhTokenRecord {
    fn drop(&mut self) {
        self.token.zeroize();
    }
}

#[cfg(feature = "rs256")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct GhTokenLedger {
    format: String,
    records: Vec<GhTokenRecord>,
}

/// Sidecar path holding encrypted active GitHub installation tokens for `--run` cutoff.
pub fn gh_tokens_path(state_path: &Path) -> PathBuf {
    let mut os = state_path.as_os_str().to_os_string();
    os.push(".gh-tokens");
    PathBuf::from(os)
}

#[cfg(feature = "rs256")]
fn infer_ledger_route(state_path: &Path, unlock: &Unlock) -> Result<Option<Route>, Error> {
    if let Some(route) = unlock.route {
        return Ok(Some(route));
    }
    match std::fs::read_to_string(state_path) {
        Ok(text) if envelope::names_envelope(&text) => {
            let sealed = envelope::parse_envelope(&text)?;
            Ok(Some(sealed.header.route))
        }
        Ok(_) | Err(_) => Ok(None),
    }
}

/// Record a live installation token for `run_id` inside an encrypted `<state>.gh-tokens` ledger.
#[cfg(feature = "rs256")]
pub fn register_run_token(
    state_path: &Path,
    unlock: &Unlock,
    run_id: &str,
    api_base: &str,
    token: &str,
) -> Result<String, Error> {
    let ledger_path = gh_tokens_path(state_path);
    let _lock = crate::acquire_lock(&ledger_path)?;
    let mut id_bytes = [0u8; 8];
    crate::fill_random(&mut id_bytes)?;
    let id = crate::hex(&id_bytes);

    let ledger_unlock = Unlock {
        route: None,
        custody: unlock.custody,
        passphrase: unlock.passphrase,
    };

    let (mut ledger, header, key) = if ledger_path.exists() {
        let meta =
            std::fs::metadata(&ledger_path).map_err(|err| crate::io_refusal(&ledger_path, err))?;
        crate::check_state_permissions(&meta)?;
        let raw = Zeroizing::new(
            std::fs::read_to_string(&ledger_path)
                .map_err(|err| crate::io_refusal(&ledger_path, err))?,
        );
        let sealed = envelope::parse_envelope(&raw)?;
        let key = unlock_key(&sealed, &ledger_unlock)?;
        let plain = Zeroizing::new(envelope::open_sealed(&sealed, &key)?);
        let text = std::str::from_utf8(&plain)
            .map_err(|_| Error::Corrupt("the gh-tokens ledger is not valid UTF-8".to_string()))?;
        let parsed: GhTokenLedger = serde_json::from_str(text)
            .map_err(|_| Error::Corrupt("the gh-tokens ledger is corrupt".to_string()))?;
        if parsed.format != GH_TOKENS_FORMAT {
            return Err(Error::Corrupt(
                "the gh-tokens ledger format is invalid".to_string(),
            ));
        }
        (parsed, sealed.header, key)
    } else {
        let route = infer_ledger_route(state_path, unlock)?.ok_or_else(|| {
            Error::Caller(
                "tracking --run GitHub tokens without a standing store requires --route"
                    .to_string(),
            )
        })?;
        let mut dummy = State::empty();
        let (header, key) = establish_custody(
            route,
            &Unlock {
                route: Some(route),
                custody: unlock.custody,
                passphrase: unlock.passphrase,
            },
            &mut dummy,
        )?;
        (
            GhTokenLedger {
                format: GH_TOKENS_FORMAT.to_string(),
                records: Vec::new(),
            },
            header,
            key,
        )
    };

    ledger.records.push(GhTokenRecord {
        id: id.clone(),
        run_id: run_id.to_string(),
        api_base: api_base.to_string(),
        token: token.to_string(),
    });
    let plain = Zeroizing::new(
        serde_json::to_string_pretty(&ledger)
            .map_err(|_| Error::Corrupt("failed to serialize gh-tokens ledger".to_string()))?,
    );
    let sealed_text = envelope::seal(&header, &key, plain.as_bytes())?;
    crate::atomic_write_file(&ledger_path, &sealed_text)?;
    Ok(id)
}

/// Remove one token record from `<state>.gh-tokens` (e.g. after normal child exit revocation).
#[cfg(feature = "rs256")]
pub fn remove_run_token(state_path: &Path, unlock: &Unlock, record_id: &str) -> Result<(), Error> {
    let ledger_path = gh_tokens_path(state_path);
    let _lock = crate::acquire_lock(&ledger_path)?;
    if !ledger_path.exists() {
        return Ok(());
    }
    let meta =
        std::fs::metadata(&ledger_path).map_err(|err| crate::io_refusal(&ledger_path, err))?;
    crate::check_state_permissions(&meta)?;
    let raw = Zeroizing::new(
        std::fs::read_to_string(&ledger_path)
            .map_err(|err| crate::io_refusal(&ledger_path, err))?,
    );
    let sealed = envelope::parse_envelope(&raw)?;
    let ledger_unlock = Unlock {
        route: None,
        custody: unlock.custody,
        passphrase: unlock.passphrase,
    };
    let key = unlock_key(&sealed, &ledger_unlock)?;
    let plain = Zeroizing::new(envelope::open_sealed(&sealed, &key)?);
    let text = std::str::from_utf8(&plain)
        .map_err(|_| Error::Corrupt("the gh-tokens ledger is not valid UTF-8".to_string()))?;
    let mut ledger: GhTokenLedger = serde_json::from_str(text)
        .map_err(|_| Error::Corrupt("the gh-tokens ledger is corrupt".to_string()))?;
    ledger.records.retain(|r| r.id != record_id);
    if ledger.records.is_empty() {
        let _ = std::fs::remove_file(&ledger_path);
        if sealed.header.route == Route::Keychain {
            let _ = unlock.custody.delete_key(&sealed.header.store);
        }
    } else {
        let new_plain = Zeroizing::new(
            serde_json::to_string_pretty(&ledger)
                .map_err(|_| Error::Corrupt("failed to serialize gh-tokens ledger".to_string()))?,
        );
        let sealed_text = envelope::seal(&sealed.header, &key, new_plain.as_bytes())?;
        crate::atomic_write_file(&ledger_path, &sealed_text)?;
    }
    Ok(())
}

/// Revoke every live GitHub installation token tagged with `run_id` in `<state>.gh-tokens`.
pub fn revoke_run_tokens(state_path: &Path, unlock: &Unlock, run_id: &str) -> Result<usize, Error> {
    let ledger_path = gh_tokens_path(state_path);
    if !ledger_path.exists() {
        return Ok(0);
    }
    #[cfg(not(feature = "rs256"))]
    {
        let _ = (unlock, run_id);
        Err(Error::FeatureUnavailable(
            "active GitHub App token ledger requires nightlatch built with feature rs256"
                .to_string(),
        ))
    }
    #[cfg(feature = "rs256")]
    {
        let _lock = crate::acquire_lock(&ledger_path)?;
        if !ledger_path.exists() {
            return Ok(0);
        }
        let meta =
            std::fs::metadata(&ledger_path).map_err(|err| crate::io_refusal(&ledger_path, err))?;
        crate::check_state_permissions(&meta)?;
        let raw = Zeroizing::new(
            std::fs::read_to_string(&ledger_path)
                .map_err(|err| crate::io_refusal(&ledger_path, err))?,
        );
        let sealed = envelope::parse_envelope(&raw)?;
        let ledger_unlock = Unlock {
            route: None,
            custody: unlock.custody,
            passphrase: unlock.passphrase,
        };
        let key = unlock_key(&sealed, &ledger_unlock)?;
        let plain = Zeroizing::new(envelope::open_sealed(&sealed, &key)?);
        let text = std::str::from_utf8(&plain)
            .map_err(|_| Error::Corrupt("the gh-tokens ledger is not valid UTF-8".to_string()))?;
        let mut ledger: GhTokenLedger = serde_json::from_str(text)
            .map_err(|_| Error::Corrupt("the gh-tokens ledger is corrupt".to_string()))?;

        let mut revoked = 0usize;
        let mut remaining = Vec::with_capacity(ledger.records.len());
        let mut first_err: Option<Error> = None;
        for record in ledger.records.drain(..) {
            if record.run_id == run_id {
                match revoke_installation_token(&record.api_base, &record.token) {
                    Ok(()) => revoked += 1,
                    Err(err) => {
                        if first_err.is_none() {
                            first_err = Some(err);
                        }
                        remaining.push(record);
                    }
                }
            } else {
                remaining.push(record);
            }
        }
        ledger.records = remaining;
        if ledger.records.is_empty() {
            let _ = std::fs::remove_file(&ledger_path);
            if sealed.header.route == Route::Keychain {
                let _ = unlock.custody.delete_key(&sealed.header.store);
            }
        } else {
            let new_plain =
                Zeroizing::new(serde_json::to_string_pretty(&ledger).map_err(|_| {
                    Error::Corrupt("failed to serialize gh-tokens ledger".to_string())
                })?);
            let sealed_text = envelope::seal(&sealed.header, &key, new_plain.as_bytes())?;
            crate::atomic_write_file(&ledger_path, &sealed_text)?;
        }
        if let Some(err) = first_err {
            return Err(err);
        }
        Ok(revoked)
    }
}
