//! Zero-secret readiness diagnostics (`doctor`) and grant inspection
//! (`explain`) for nightlatch stores, DK-34.

use std::fs::OpenOptions;
use std::io::Read;
use std::path::Path;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::custody::{CustodyLoad, KeyCustody};
use crate::envelope::{self, ENVELOPE_FORMAT};
use crate::{
    build_store_status, check_instant, check_name, check_scope, check_state_permissions,
    io_refusal, open_document, parse_state, token_hash, transplant_refusal, unlock_key, Error,
    GrantStatus, Route, Scope, StoreStatus, Unlock,
};

/// The format identifier for [`DoctorReport`], DK-34.
pub const DOCTOR_FORMAT: &str = "nightlatch-doctor/1";

/// The format identifier for [`ExplainReport`], DK-34.
pub const EXPLAIN_FORMAT: &str = "nightlatch-explain/1";

const PROBE_STORE_ID: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Non-secret Argon2id header metadata reported by `doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KdfSummary {
    /// The KDF algorithm identifier recorded in the envelope header.
    pub algorithm: String,
    /// The memory cost in kibibytes.
    pub memory: u32,
    /// The iteration time cost.
    pub time: u32,
}

/// Non-secret runtime readiness report returned by [`doctor`], DK-34.
///
/// This structure never includes secret plaintext, passphrase bytes,
/// passphrase length, grant tokens, or token hashes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DoctorReport {
    /// Wire tag naming `nightlatch-doctor/1`.
    pub format: String,
    /// Binary and library crate version.
    pub version: String,
    /// Compiled operating system label.
    pub platform: String,
    /// Platform keychain backend name.
    pub keychain_backend: String,
    /// Whether the platform keychain service answered without service failure.
    pub keychain_reachable: bool,
    /// Whether `NIGHTLATCH_PASSPHRASE` is set in the process environment.
    pub passphrase_env_set: bool,
    /// Inspected store path if one was supplied.
    pub state_path: Option<String>,
    /// Whether `state_path` currently exists on disk.
    pub store_exists: Option<bool>,
    /// Whether Unix `0600` owner-only permissions hold (or non-Unix ACL applies).
    pub permissions_ok: Option<bool>,
    /// Octal Unix mode string when running on Unix against an existing store.
    pub unix_mode: Option<String>,
    /// Detected envelope or state format header without decrypting the payload.
    pub envelope_format: Option<String>,
    /// Custody route named in the envelope header.
    pub route: Option<Route>,
    /// Store identifier from the envelope header or plaintext state document.
    pub store_id: Option<String>,
    /// Non-secret Argon2id parameters when `route` is `passphrase`.
    pub kdf: Option<KdfSummary>,
}

/// Non-secret grant and store diagnostic returned by [`explain`], DK-34.
///
/// Secret credential values, raw tokens, passphrases, and stored token
/// hashes are never emitted in this report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExplainReport {
    /// Wire tag naming `nightlatch-explain/1`.
    pub format: String,
    /// Inspected store path.
    pub state_path: String,
    /// Custody route recorded on the sealed store.
    pub route: Route,
    /// Sealed envelope identifier.
    pub store: String,
    /// Number of enrolled credentials in the store.
    pub credential_count: usize,
    /// Total number of recorded grants in the store.
    pub grant_count: usize,
    /// Count of grants currently live at the inspection instant.
    pub live_grants: usize,
    /// Count of grants currently expired at the inspection instant.
    pub expired_grants: usize,
    /// Count of grants ended by revocation, cutoff, or retirement.
    pub revoked_grants: usize,
    /// Count of audit entries in the store log.
    pub audit_entries: usize,
    /// Whether a token was supplied for dry-run match classification.
    pub token_presented: bool,
    /// Matching or requested grant identifier, if found.
    pub matched_grant_id: Option<String>,
    /// Grant credential name, if matched.
    pub matched_credential: Option<String>,
    /// Grant scope, if matched.
    pub grant_scope: Option<Scope>,
    /// Grant status (`live`, `expired`, or `revoked`), if matched.
    pub grant_status: Option<GrantStatus>,
    /// Reason a grant ended (`revoked`, `cutoff`, or `retired`), if ended.
    pub end_reason: Option<String>,
    /// Optional scope presented alongside `--token` or `--grant-id`.
    pub requested_scope: Option<Scope>,
    /// Whether `requested_scope` matches the matched grant's scope.
    pub scope_matches: Option<bool>,
    /// Deterministic verdict word matching DK-7 taxonomy or `live` / `store`.
    pub verdict: String,
    /// Non-secret human explanation of the diagnostic outcome.
    pub outcome: String,
    /// CLI exit code advisory (`0` when store/grant is live, `1` when refused).
    pub exit_advisory: u8,
}

fn platform_labels() -> (&'static str, &'static str) {
    #[cfg(target_os = "macos")]
    {
        ("macos", "macos-keychain")
    }
    #[cfg(target_os = "windows")]
    {
        ("windows", "windows-credential-manager")
    }
    #[cfg(target_os = "linux")]
    {
        ("linux", "linux-secret-service")
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        ("other", "none")
    }
}

fn read_regular_checked(path: &Path) -> Result<(Option<String>, Zeroizing<String>), Error> {
    let lmeta = std::fs::symlink_metadata(path).map_err(|err| io_refusal(path, err))?;
    if lmeta.file_type().is_symlink() {
        return Err(Error::Permission(
            "the state path is a symlink, and the broker refuses to operate on it".to_string(),
        ));
    }
    check_state_permissions(&lmeta)?;

    let mut file = OpenOptions::new()
        .read(true)
        .open(path)
        .map_err(|err| io_refusal(path, err))?;
    let fmeta = file.metadata().map_err(|err| io_refusal(path, err))?;
    check_state_permissions(&fmeta)?;

    let unix_mode;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        unix_mode = Some(format!("{:04o}", fmeta.mode() & 0o777));
    }
    #[cfg(not(unix))]
    {
        unix_mode = None;
    }

    let mut raw = String::new();
    file.read_to_string(&mut raw).map_err(|err| {
        if err.kind() == std::io::ErrorKind::InvalidData {
            Error::Corrupt("the state file is not valid UTF-8 text".to_string())
        } else {
            io_refusal(path, err)
        }
    })?;
    Ok((unix_mode, Zeroizing::new(raw)))
}

/// Inspect platform keychain readiness and optional store header metadata
/// without decrypting secrets or modifying files on disk, DK-34.
pub fn doctor(
    state_path: Option<&Path>,
    custody: &dyn KeyCustody,
    passphrase_env_set: bool,
) -> Result<DoctorReport, Error> {
    let (platform, keychain_backend) = platform_labels();
    let keychain_reachable = !matches!(
        custody.load_key(PROBE_STORE_ID),
        CustodyLoad::ServiceFailure(_) | CustodyLoad::MalformedEntry(_)
    );

    let mut report = DoctorReport {
        format: DOCTOR_FORMAT.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        platform: platform.to_string(),
        keychain_backend: keychain_backend.to_string(),
        keychain_reachable,
        passphrase_env_set,
        state_path: state_path.map(|p| p.display().to_string()),
        store_exists: None,
        permissions_ok: None,
        unix_mode: None,
        envelope_format: None,
        route: None,
        store_id: None,
        kdf: None,
    };

    let Some(path) = state_path else {
        return Ok(report);
    };

    match std::fs::symlink_metadata(path) {
        Ok(m) => {
            if m.file_type().is_symlink() {
                return Err(Error::Permission(
                    "the state path is a symlink, and the broker refuses to operate on it"
                        .to_string(),
                ));
            }
            report.store_exists = Some(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                report.unix_mode = Some(format!("{:04o}", m.mode() & 0o777));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            report.store_exists = Some(false);
            return Ok(report);
        }
        Err(err) => return Err(io_refusal(path, err)),
    }

    // Fail closed if non-regular or group/world permissions stand open on Unix.
    let (mode, text) = read_regular_checked(path)?;
    if mode.is_some() {
        report.unix_mode = mode;
    }
    report.permissions_ok = Some(true);

    if envelope::names_envelope(&text) {
        let sealed = envelope::parse_envelope(&text)?;
        report.envelope_format = Some(ENVELOPE_FORMAT.to_string());
        report.route = Some(sealed.header.route);
        report.store_id = Some(sealed.header.store.clone());
        report.kdf = sealed.header.kdf.map(|kdf| KdfSummary {
            algorithm: envelope::KDF_ALGORITHM.to_string(),
            memory: kdf.memory,
            time: kdf.time,
        });
    } else {
        let _ = parse_state(&text)
            .map_err(|_| Error::Corrupt("the state file is malformed".to_string()))?;
        report.envelope_format = Some("plaintext-nightlatch-state/1".to_string());
    }

    Ok(report)
}

/// Acquire a read-only check over a standing store without creating
/// or modifying files or adopting plaintext state, DK-34.
fn read_sealed_readonly(
    state_path: &Path,
    unlock: &Unlock,
    now: i64,
) -> Result<(Route, String, crate::State, StoreStatus), Error> {
    match std::fs::symlink_metadata(state_path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(Error::Refusal(
                "explain refused, no store stands at that path".to_string(),
            ));
        }
        Err(err) => return Err(io_refusal(state_path, err)),
    }
    let (_, text) = read_regular_checked(state_path)?;

    if !envelope::names_envelope(&text) {
        let _ = parse_state(&text)
            .map_err(|_| Error::Corrupt("the state file is malformed".to_string()))?;
        return Err(Error::Refusal(
            "explain refused, the store stands in plaintext and must be adopted before inspection"
                .to_string(),
        ));
    }

    let sealed = envelope::parse_envelope(&text)?;
    if let Some(expected) = unlock.route {
        if expected != sealed.header.route {
            return Err(Error::Refusal(format!(
                "explain refused, store route {} does not match requested route {}",
                sealed.header.route.name(),
                expected.name()
            )));
        }
    }
    let key = unlock_key(&sealed, unlock)?;
    let state = open_document(&sealed, &key)?;
    match sealed.header.route {
        Route::Keychain => {
            if state.store_id != sealed.header.store {
                return Err(transplant_refusal());
            }
        }
        Route::Passphrase => {
            if !state.store_id.is_empty() {
                return Err(transplant_refusal());
            }
        }
    }
    let status = build_store_status(
        sealed.header.route,
        sealed.header.store.clone(),
        &state,
        now,
    );
    Ok((sealed.header.route, sealed.header.store, state, status))
}

/// Perform a zero-secret dry-run diagnostic explaining store standing and
/// optional token or grant eligibility without modifying disk state or
/// printing secret values, raw tokens, or token hashes, DK-34.
pub fn explain(
    state_path: &Path,
    unlock: &Unlock,
    token: Option<&str>,
    grant_id: Option<&str>,
    scope: Option<&Scope>,
    now: i64,
) -> Result<ExplainReport, Error> {
    check_instant(now)?;
    if token.is_some() && grant_id.is_some() {
        return Err(Error::Caller(
            "explain accepts at most one of --token or --grant-id".to_string(),
        ));
    }
    if let Some(id) = grant_id {
        check_name("grant id", id)?;
    }
    if let Some(s) = scope {
        check_scope(s)?;
    }

    let (route, store, state, summary) = read_sealed_readonly(state_path, unlock, now)?;
    let mut live_grants = 0usize;
    let mut expired_grants = 0usize;
    let mut revoked_grants = 0usize;
    for g in &summary.grants {
        match g.status {
            GrantStatus::Live => live_grants += 1,
            GrantStatus::Expired => expired_grants += 1,
            GrantStatus::Revoked => revoked_grants += 1,
        }
    }

    let mut report = ExplainReport {
        format: EXPLAIN_FORMAT.to_string(),
        state_path: state_path.display().to_string(),
        route,
        store,
        credential_count: summary.credentials.len(),
        grant_count: summary.grants.len(),
        live_grants,
        expired_grants,
        revoked_grants,
        audit_entries: summary.audit_entries,
        token_presented: token.is_some(),
        matched_grant_id: None,
        matched_credential: None,
        grant_scope: None,
        grant_status: None,
        end_reason: None,
        requested_scope: scope.cloned(),
        scope_matches: None,
        verdict: "store".to_string(),
        outcome: format!(
            "sealed store standing on {} route with {} credentials and {} live grants",
            route.name(),
            summary.credentials.len(),
            live_grants
        ),
        exit_advisory: 0,
    };

    let matched = if let Some(raw_token) = token {
        let digest = token_hash(raw_token);
        state.grants.iter().find(|g| g.token_hash == digest)
    } else if let Some(id) = grant_id {
        state.grants.iter().find(|g| g.id == id)
    } else {
        return Ok(report);
    };

    let Some(grant) = matched else {
        if token.is_some() {
            report.verdict = "unknown token".to_string();
            report.outcome = "refused, unknown token".to_string();
        } else {
            report.verdict = "unknown grant".to_string();
            report.outcome = "refused, unknown grant id".to_string();
        }
        report.exit_advisory = 1;
        return Ok(report);
    };

    report.matched_grant_id = Some(grant.id.clone());
    report.matched_credential = Some(grant.credential.clone());
    report.grant_scope = Some(Scope {
        resource: grant.resource.clone(),
        action: grant.action.clone(),
    });
    report.end_reason = grant.end_reason.clone();

    if let Some(req) = scope {
        report.scope_matches = Some(grant.resource == req.resource && grant.action == req.action);
    }

    let credential_live = state
        .credentials
        .iter()
        .any(|c| c.name == grant.credential && c.incarnation == grant.incarnation);

    if grant.ended_at.is_some() {
        report.grant_status = Some(GrantStatus::Revoked);
        report.verdict = "revoked".to_string();
        report.outcome = format!(
            "refused, grant {} was ended by {}",
            grant.id,
            grant.end_reason.as_deref().unwrap_or("revoked")
        );
        report.exit_advisory = 1;
    } else if now >= grant.expires_at {
        report.grant_status = Some(GrantStatus::Expired);
        report.verdict = "expired".to_string();
        report.outcome = format!(
            "refused, grant {} expired at {}",
            grant.id, grant.expires_at
        );
        report.exit_advisory = 1;
    } else if !credential_live {
        report.grant_status = Some(GrantStatus::Revoked);
        report.verdict = "revoked".to_string();
        report.outcome = format!(
            "refused, credential {} was retired or replaced",
            grant.credential
        );
        report.exit_advisory = 1;
    } else if report.scope_matches == Some(false) {
        report.grant_status = Some(GrantStatus::Live);
        report.verdict = "scope mismatch".to_string();
        report.outcome = format!(
            "refused, scope mismatch against grant {} ({}:{})",
            grant.id, grant.resource, grant.action
        );
        report.exit_advisory = 1;
    } else {
        report.grant_status = Some(GrantStatus::Live);
        report.verdict = "live".to_string();
        report.outcome = format!(
            "grant {} is live for {}:{} until {}",
            grant.id, grant.resource, grant.action, grant.expires_at
        );
        report.exit_advisory = 0;
    }

    Ok(report)
}
