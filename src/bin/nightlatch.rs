//! The nightlatch command line, a thin front end over the library.
//!
//! The value an enrollment registers arrives from a named value file
//! only, never from an argument. The wall clock UTC instant is passed
//! to every operation and no option overrides it. The custody route
//! is a global option standing after the state path, required exactly
//! when an act creates a store or adopts a plaintext one. The
//! passphrase enters through the NIGHTLATCH_PASSPHRASE environment
//! variable, read once at startup, or through a terminal prompt with
//! echo disabled when the variable stands unset (forbidden under
//! `--headless`), and never through an argument or a file. Exits
//! follow DK-13 and DK-39 (`0` success, `1` broker/perm/corrupt refusals,
//! `2` caller/IO errors, `3` interaction_required, `4` upstream_unavailable,
//! `5` upstream_auth_failed, `6` scope_denied, `7` feature_unavailable),
//! with `--format json` emitting `{"error":{"code":...,"message":...}}`.

use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, SystemTimeError, UNIX_EPOCH};

use nightlatch::custody::{CustodyError, CustodyLoad, KeyCustody, StoreKey};
use nightlatch::{Error, PassphraseSource, Route, Scope, Unlock, Zeroizing};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputFormat {
    Text,
    Json,
}

struct RunOutcome {
    stdout: String,
    exit_code: u8,
}

impl RunOutcome {
    fn text(stdout: String) -> Self {
        Self {
            stdout,
            exit_code: 0,
        }
    }

    fn exit(exit_code: u8) -> Self {
        Self {
            stdout: String::new(),
            exit_code,
        }
    }
}

fn sniff_output_format(args: &[String]) -> OutputFormat {
    let limit = args.iter().position(|a| a == "--").unwrap_or(args.len());
    let mut i = 0usize;
    while i < limit {
        if args[i] == "--format" {
            if let Some(val) = args.get(i + 1) {
                if val == "json" {
                    return OutputFormat::Json;
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    OutputFormat::Text
}

fn main() -> ExitCode {
    let args = match collect_args() {
        Ok(args) => args,
        Err(err) => {
            error_line(&format!("{err}"));
            return ExitCode::from(err.exit_code());
        }
    };
    let format = sniff_output_format(&args);
    match run(&args) {
        Ok(outcome) => {
            if !outcome.stdout.is_empty() {
                let stdout = std::io::stdout();
                let mut lock = stdout.lock();
                let written = lock
                    .write_all(outcome.stdout.as_bytes())
                    .and_then(|_| lock.flush());
                if let Err(err) = written {
                    emit_error(
                        format,
                        &caller(&format!("the output could not be written because {err}")),
                    );
                    return ExitCode::from(2);
                }
            }
            ExitCode::from(outcome.exit_code)
        }
        Err(err) => {
            emit_error(format, &err);
            ExitCode::from(err.exit_code())
        }
    }
}

fn emit_error(format: OutputFormat, err: &Error) {
    match format {
        OutputFormat::Text => error_line(&format!("{err}")),
        OutputFormat::Json => {
            let envelope = serde_json::json!({
                "error": {
                    "code": err.code(),
                    "message": err.to_string(),
                }
            });
            let stderr = std::io::stderr();
            let mut lock = stderr.lock();
            let _ = lock.write_all(format!("{envelope}\n").as_bytes());
            let _ = lock.flush();
        }
    }
}

/// Write the one error line of DK-13 to standard error through a
/// fallible write that never panics, audit finding DK-A23.
fn error_line(message: &str) {
    let stderr = std::io::stderr();
    let mut lock = stderr.lock();
    let _ = lock.write_all(format!("error: {message}\n").as_bytes());
    let _ = lock.flush();
}

/// The call's arguments, read through the operating system form
/// and converted strictly, audit finding DK-A9.
fn collect_args() -> Result<Vec<String>, Error> {
    std::env::args_os()
        .skip(1)
        .map(|arg| {
            arg.into_string()
                .map_err(|_| caller("an argument is not valid Unicode text"))
        })
        .collect()
}

fn caller(message: &str) -> Error {
    Error::Caller(message.to_string())
}

fn missing_option_value() -> Error {
    caller("an option that takes a value stands with no value after it")
}

fn unknown_command() -> Error {
    caller("the command is not one of enroll, retire, rotate, replace, grant, redeem, revoke, cutoff, audit, status, rekey")
}

fn now_seconds() -> Result<i64, Error> {
    instant_seconds(SystemTime::now().duration_since(UNIX_EPOCH))
}

fn instant_seconds(read: Result<Duration, SystemTimeError>) -> Result<i64, Error> {
    read.map(|duration| duration.as_secs() as i64)
        .map_err(|_| caller("the system clock stands before the epoch"))
}

struct CliPassphrase {
    from_env: Option<Zeroizing<Vec<u8>>>,
    prompt_label: &'static str,
    prompted: Mutex<Option<Zeroizing<String>>>,
}

impl CliPassphrase {
    fn from_env_var(var_name: &str, prompt_label: &'static str) -> CliPassphrase {
        let from_env = std::env::var_os(var_name).map(|val| {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStringExt;
                Zeroizing::new(val.into_vec())
            }
            #[cfg(not(unix))]
            {
                Zeroizing::new(val.to_string_lossy().as_bytes().to_vec())
            }
        });
        CliPassphrase {
            from_env,
            prompt_label,
            prompted: Mutex::new(None),
        }
    }
}

impl PassphraseSource for CliPassphrase {
    fn passphrase(&self) -> Option<Zeroizing<Vec<u8>>> {
        if let Some(value) = &self.from_env {
            return Some(Zeroizing::new((**value).clone()));
        }
        if !std::io::stdin().is_terminal() {
            return None;
        }
        let mut slot = self.prompted.lock().ok()?;
        if slot.is_none() {
            *slot = rpassword::prompt_password(self.prompt_label)
                .ok()
                .map(Zeroizing::new);
        }
        slot.as_ref()
            .map(|value| Zeroizing::new(value.as_bytes().to_vec()))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
struct NoCustodyService;

#[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
impl KeyCustody for NoCustodyService {
    fn store_key(&self, _store_id: &str, _key: &StoreKey) -> Result<(), CustodyError> {
        Err(CustodyError::new(
            "no keychain backend stands on this platform",
        ))
    }

    fn load_key(&self, _store_id: &str) -> CustodyLoad {
        CustodyLoad::ServiceFailure("no keychain backend stands on this platform".to_string())
    }

    fn delete_key(&self, _store_id: &str) -> Result<(), CustodyError> {
        Err(CustodyError::new(
            "no keychain backend stands on this platform",
        ))
    }
}

/// Custody backend used when `--headless` is set: never touches OS Keychain or Secret Service, DK-37.
struct HeadlessCustody;

impl KeyCustody for HeadlessCustody {
    fn store_key(&self, _store_id: &str, _key: &StoreKey) -> Result<(), CustodyError> {
        Err(CustodyError::new("headless mode forbids keychain custody"))
    }

    fn load_key(&self, _store_id: &str) -> CustodyLoad {
        CustodyLoad::ServiceFailure("headless mode forbids keychain custody".to_string())
    }

    fn delete_key(&self, _store_id: &str) -> Result<(), CustodyError> {
        Err(CustodyError::new("headless mode forbids keychain custody"))
    }
}

fn platform_backend(headless: bool) -> Box<dyn KeyCustody> {
    if headless {
        return Box::new(HeadlessCustody);
    }
    #[cfg(any(target_os = "macos", target_os = "windows", target_os = "linux"))]
    {
        nightlatch::custody::platform_custody()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    {
        Box::new(NoCustodyService)
    }
}

const GLOBAL_OPTIONS: [&str; 3] = ["--state", "--route", "--format"];

struct Options {
    pairs: Vec<(String, String)>,
}

impl Options {
    fn parse(args: &[String], valued: &[&str]) -> Result<Options, Error> {
        let mut options = Options { pairs: Vec::new() };
        let mut index = 0;
        while index < args.len() {
            let arg = &args[index];
            if valued.contains(&arg.as_str()) {
                let value = args.get(index + 1).ok_or_else(missing_option_value)?;
                if valued.contains(&value.as_str()) || GLOBAL_OPTIONS.contains(&value.as_str()) {
                    return Err(missing_option_value());
                }
                options.pairs.push((arg.clone(), value.clone()));
                index += 2;
            } else {
                return Err(caller(
                    "an argument the command does not offer stands in the call",
                ));
            }
        }
        Ok(options)
    }

    fn one(&self, name: &str) -> Result<Option<String>, Error> {
        let found: Vec<&String> = self
            .pairs
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value)
            .collect();
        match found.len() {
            0 => Ok(None),
            1 => Ok(Some(found[0].clone())),
            _ => Err(Error::Caller(format!(
                "the option {name} takes one value and was given more than once"
            ))),
        }
    }

    fn required(&self, name: &str) -> Result<String, Error> {
        self.one(name)?.ok_or_else(|| {
            Error::Caller(format!(
                "the required option {name} is missing from the call"
            ))
        })
    }

    fn many(&self, name: &str) -> Vec<String> {
        self.pairs
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .collect()
    }
}

fn parse_scope(text: &str) -> Result<Scope, Error> {
    Scope::parse(text)
}

fn scopes_option(options: &Options, act: &str) -> Result<Vec<Scope>, Error> {
    let scope_texts = options.many("--scope");
    if scope_texts.is_empty() {
        return Err(caller(&format!("{act} names at least one scope")));
    }
    let mut scopes = Vec::new();
    for text in &scope_texts {
        scopes.push(parse_scope(text)?);
    }
    Ok(scopes)
}

fn read_value_file(path: &str) -> Result<String, Error> {
    let bytes = std::fs::read(path).map_err(|err| nightlatch::io_refusal(Path::new(path), err))?;
    let text =
        String::from_utf8(bytes).map_err(|_| caller("the value file cannot be read as text"))?;
    let stripped = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(&text);
    Ok(stripped.to_string())
}

fn completions_script(shell: &str) -> Option<&'static str> {
    match shell {
        "bash" => Some(
            "_nightlatch_completions() {\n    local cur prev\n    cur=\"${COMP_WORDS[COMP_CWORD]}\"\n    prev=\"${COMP_WORDS[COMP_CWORD-1]}\"\n    if [[ ${COMP_CWORD} -eq 1 ]]; then\n        COMPREPLY=( $(compgen -W \"enroll retire rotate replace grant redeem revoke cutoff audit status rekey doctor explain exec mcp mcp-config completions -h --help -V --version --state --route --headless --format\" -- \"${cur}\") )\n        return 0\n    fi\n    if [[ \"${prev}\" == \"completions\" ]]; then\n        COMPREPLY=( $(compgen -W \"bash zsh fish powershell\" -- \"${cur}\") )\n        return 0\n    fi\n    if [[ \"${prev}\" == \"mcp-config\" ]]; then\n        COMPREPLY=( $(compgen -W \"claude-code codex cursor\" -- \"${cur}\") )\n        return 0\n    fi\n    if [[ \"${prev}\" == \"--format\" ]]; then\n        COMPREPLY=( $(compgen -W \"text json\" -- \"${cur}\") )\n        return 0\n    fi\n    COMPREPLY=( $(compgen -W \"enroll retire rotate replace grant redeem revoke cutoff audit status rekey doctor explain exec mcp mcp-config completions -h --help -V --version --state --route --headless --format\" -- \"${cur}\") )\n}\ncomplete -F _nightlatch_completions nightlatch\n",
        ),
        "zsh" => Some(
            "#compdef nightlatch\n_nightlatch() {\n    local -a subcommands\n    subcommands=('enroll' 'retire' 'rotate' 'replace' 'grant' 'redeem' 'revoke' 'cutoff' 'audit' 'status' 'rekey' 'doctor' 'explain' 'exec' 'mcp' 'mcp-config' 'completions')\n    if (( CURRENT == 2 )); then\n        _describe 'command' subcommands\n    elif [[ ${words[2]} == completions ]]; then\n        compadd bash zsh fish powershell\n    elif [[ ${words[2]} == mcp-config ]]; then\n        compadd claude-code codex cursor\n    else\n        _files\n    fi\n}\ncompdef _nightlatch nightlatch\n",
        ),
        "fish" => Some(
            "complete -c nightlatch -n '__fish_use_subcommand' -a 'enroll'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'retire'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'rotate'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'replace'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'grant'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'redeem'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'revoke'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'cutoff'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'audit'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'status'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'rekey'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'doctor'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'explain'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'exec'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'mcp'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'mcp-config'\ncomplete -c nightlatch -n '__fish_use_subcommand' -a 'completions'\ncomplete -c nightlatch -n '__fish_seen_subcommand_from completions' -a 'bash zsh fish powershell'\ncomplete -c nightlatch -n '__fish_seen_subcommand_from mcp-config' -a 'claude-code codex cursor'\n",
        ),
        "powershell" => Some(
            "Register-ArgumentCompleter -Native -CommandName nightlatch -ScriptBlock {\n    param($wordToComplete, $commandAst, $cursorPosition)\n    $items = @('enroll', 'retire', 'rotate', 'replace', 'grant', 'redeem', 'revoke', 'cutoff', 'audit', 'status', 'rekey', 'doctor', 'explain', 'exec', 'mcp', 'mcp-config', 'completions', '-h', '--help', '-V', '--version', '--state', '--route', '--headless', '--format', 'text', 'json', 'bash', 'zsh', 'fish', 'powershell', 'claude-code', 'codex', 'cursor')\n    $items | Where-Object { $_ -like \"$wordToComplete*\" } | ForEach-Object {\n        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)\n    }\n}\n",
        ),
        _ => None,
    }
}

const COMPLETIONS_USAGE: &str =
    "usage, nightlatch completions with one of bash, zsh, fish, powershell";
const DOCTOR_USAGE: &str = "usage, nightlatch doctor with optional --state PATH and --json";
const EXPLAIN_USAGE: &str =
    "usage, nightlatch explain --state PATH with optional --token, --grant-id, --scope, and --pretty";
const EXEC_USAGE: &str =
    "usage, nightlatch exec --source vault|doppler|github-app [options] -- COMMAND [ARGS...]";
const MCP_CONFIG_USAGE: &str =
    "usage, nightlatch mcp-config with one of claude-code, codex, cursor";
const USAGE_TEXT: &str = "usage, nightlatch --state PATH with an optional --route keychain or passphrase and then one of enroll, retire, rotate, replace, grant, redeem, revoke, cutoff, audit, status, rekey";

struct EnvOnlyPassphrase {
    from_env: Option<Zeroizing<Vec<u8>>>,
}

impl EnvOnlyPassphrase {
    fn from_env_var(var_name: &str) -> Self {
        let from_env = std::env::var_os(var_name).map(|val| {
            #[cfg(unix)]
            {
                use std::os::unix::ffi::OsStringExt;
                Zeroizing::new(val.into_vec())
            }
            #[cfg(not(unix))]
            {
                Zeroizing::new(val.to_string_lossy().as_bytes().to_vec())
            }
        });
        Self { from_env }
    }
}

impl PassphraseSource for EnvOnlyPassphrase {
    fn passphrase(&self) -> Option<Zeroizing<Vec<u8>>> {
        self.from_env
            .as_ref()
            .map(|value| Zeroizing::new((**value).clone()))
    }
}

enum PassphraseProvider {
    Interactive(CliPassphrase),
    EnvOnly(EnvOnlyPassphrase),
}

impl PassphraseSource for PassphraseProvider {
    fn passphrase(&self) -> Option<Zeroizing<Vec<u8>>> {
        match self {
            PassphraseProvider::Interactive(inner) => inner.passphrase(),
            PassphraseProvider::EnvOnly(inner) => inner.passphrase(),
        }
    }
}

fn make_passphrase_provider(
    headless: bool,
    var_name: &str,
    prompt_label: &'static str,
) -> PassphraseProvider {
    if headless {
        PassphraseProvider::EnvOnly(EnvOnlyPassphrase::from_env_var(var_name))
    } else {
        PassphraseProvider::Interactive(CliPassphrase::from_env_var(var_name, prompt_label))
    }
}

fn parse_route_value(value: &str) -> Result<Route, Error> {
    match value {
        "keychain" => Ok(Route::Keychain),
        "passphrase" => Ok(Route::Passphrase),
        _ => Err(caller("the custody route is keychain or passphrase")),
    }
}

fn parse_format_value(value: &str) -> Result<OutputFormat, Error> {
    match value {
        "text" => Ok(OutputFormat::Text),
        "json" => Ok(OutputFormat::Json),
        _ => Err(caller("the output format is text or json")),
    }
}

fn enforce_headless_store(
    headless: bool,
    state_path: Option<&Path>,
    explicit_route: Option<Route>,
    target_route: Option<Route>,
    is_rekey: bool,
) -> Result<(), Error> {
    if !headless {
        return Ok(());
    }
    if explicit_route == Some(Route::Keychain) || target_route == Some(Route::Keychain) {
        return Err(Error::InteractionRequired(
            "headless mode forbids keychain custody".to_string(),
        ));
    }
    if let Some(path) = state_path {
        if let Some(existing_route) = nightlatch::header_route(path)? {
            if existing_route == Route::Keychain {
                return Err(Error::InteractionRequired(
                    "headless mode forbids opening a keychain-routed store".to_string(),
                ));
            }
            if existing_route == Route::Passphrase
                && std::env::var_os("NIGHTLATCH_PASSPHRASE").is_none()
            {
                return Err(Error::InteractionRequired(
                    "headless mode requires NIGHTLATCH_PASSPHRASE for passphrase custody"
                        .to_string(),
                ));
            }
        } else if explicit_route == Some(Route::Passphrase)
            && std::env::var_os("NIGHTLATCH_PASSPHRASE").is_none()
        {
            return Err(Error::InteractionRequired(
                "headless mode requires NIGHTLATCH_PASSPHRASE for passphrase custody".to_string(),
            ));
        }
    }
    if is_rekey
        && target_route == Some(Route::Passphrase)
        && std::env::var_os("NIGHTLATCH_NEW_PASSPHRASE").is_none()
    {
        return Err(Error::InteractionRequired(
            "headless mode requires NIGHTLATCH_NEW_PASSPHRASE for passphrase rekey".to_string(),
        ));
    }
    Ok(())
}

fn format_json<T: serde::Serialize>(value: &T, pretty: bool) -> Result<String, Error> {
    let rendered = if pretty {
        serde_json::to_string_pretty(value)
    } else {
        serde_json::to_string(value)
    }
    .map_err(|err| caller(&format!("failed to serialize output, {err}")))?;
    Ok(format!("{rendered}\n"))
}

fn run_doctor_command(
    default_state: Option<&Path>,
    headless: bool,
    rest: &[String],
) -> Result<String, Error> {
    let mut state: Option<PathBuf> = default_state.map(Path::to_path_buf);
    let mut json_flag = false;
    let mut index = 0usize;
    while index < rest.len() {
        match rest[index].as_str() {
            "-h" | "--help" if rest.len() == 1 && default_state.is_none() => {
                return Ok(format!("{DOCTOR_USAGE}\n"));
            }
            "--json" if !json_flag => {
                json_flag = true;
                index += 1;
            }
            "--state" if default_state.is_none() && state.is_none() => {
                let value = rest.get(index + 1).ok_or_else(missing_option_value)?;
                if matches!(
                    value.as_str(),
                    "--json" | "--state" | "--route" | "--format"
                ) {
                    return Err(missing_option_value());
                }
                state = Some(PathBuf::from(value));
                index += 2;
            }
            _ => {
                return Err(caller(
                    "an argument the command does not offer stands in the call",
                ))
            }
        }
    }
    let backend = platform_backend(headless);
    let passphrase_env_set = std::env::var_os("NIGHTLATCH_PASSPHRASE").is_some();
    let report = nightlatch::doctor(state.as_deref(), &*backend, passphrase_env_set)?;
    format_json(&report, !json_flag)
}

fn run_explain_command(
    default_state: Option<&Path>,
    default_route: Option<Route>,
    headless: bool,
    rest: &[String],
) -> Result<String, Error> {
    let mut state: Option<PathBuf> = default_state.map(Path::to_path_buf);
    let mut route: Option<Route> = default_route;
    let mut token: Option<String> = None;
    let mut grant_id: Option<String> = None;
    let mut scope: Option<String> = None;
    let mut pretty = false;
    let mut index = 0usize;
    while index < rest.len() {
        match rest[index].as_str() {
            "-h" | "--help" if rest.len() == 1 && default_state.is_none() => {
                return Ok(format!("{EXPLAIN_USAGE}\n"));
            }
            "--pretty" if !pretty => {
                pretty = true;
                index += 1;
            }
            "--state" if default_state.is_none() && state.is_none() => {
                let value = rest.get(index + 1).ok_or_else(missing_option_value)?;
                if matches!(
                    value.as_str(),
                    "--state"
                        | "--route"
                        | "--token"
                        | "--grant-id"
                        | "--scope"
                        | "--pretty"
                        | "--format"
                ) {
                    return Err(missing_option_value());
                }
                state = Some(PathBuf::from(value));
                index += 2;
            }
            "--route" if default_state.is_none() && route.is_none() => {
                let value = rest.get(index + 1).ok_or_else(missing_option_value)?;
                route = Some(parse_route_value(value)?);
                index += 2;
            }
            "--token" if token.is_none() => {
                let value = rest.get(index + 1).ok_or_else(missing_option_value)?;
                if matches!(
                    value.as_str(),
                    "--state"
                        | "--route"
                        | "--token"
                        | "--grant-id"
                        | "--scope"
                        | "--pretty"
                        | "--format"
                ) {
                    return Err(missing_option_value());
                }
                token = Some(value.clone());
                index += 2;
            }
            "--grant-id" if grant_id.is_none() => {
                let value = rest.get(index + 1).ok_or_else(missing_option_value)?;
                if matches!(
                    value.as_str(),
                    "--state"
                        | "--route"
                        | "--token"
                        | "--grant-id"
                        | "--scope"
                        | "--pretty"
                        | "--format"
                ) {
                    return Err(missing_option_value());
                }
                grant_id = Some(value.clone());
                index += 2;
            }
            "--scope" if scope.is_none() => {
                let value = rest.get(index + 1).ok_or_else(missing_option_value)?;
                if matches!(
                    value.as_str(),
                    "--state"
                        | "--route"
                        | "--token"
                        | "--grant-id"
                        | "--scope"
                        | "--pretty"
                        | "--format"
                ) {
                    return Err(missing_option_value());
                }
                scope = Some(value.clone());
                index += 2;
            }
            _ => {
                return Err(caller(
                    "an argument the command does not offer stands in the call",
                ))
            }
        }
    }
    let state_path = state.ok_or_else(|| caller(EXPLAIN_USAGE))?;
    enforce_headless_store(headless, Some(&state_path), route, None, false)?;
    let parsed_scope = match scope {
        Some(text) => Some(parse_scope(&text)?),
        None => None,
    };
    let now = now_seconds()?;
    let backend = platform_backend(headless);
    let passphrase = make_passphrase_provider(headless, "NIGHTLATCH_PASSPHRASE", "passphrase: ");
    let unlock = Unlock {
        route,
        custody: &*backend,
        passphrase: &passphrase,
    };
    let report = nightlatch::explain(
        &state_path,
        &unlock,
        token.as_deref(),
        grant_id.as_deref(),
        parsed_scope.as_ref(),
        now,
    )?;
    format_json(&report, pretty)
}

fn parse_doppler_token_source(
    options: &Options,
    headless: bool,
) -> Result<nightlatch::doppler::TokenSource, Error> {
    let file = options.one("--doppler-token-file")?;
    let fd_str = options.one("--doppler-token-fd")?;
    match (file, fd_str) {
        (Some(_), Some(_)) => Err(caller(
            "pass at most one of --doppler-token-file and --doppler-token-fd",
        )),
        (Some(p), None) => Ok(nightlatch::doppler::TokenSource::File(PathBuf::from(p))),
        (None, Some(fd_raw)) => {
            let fd: i32 = fd_raw.parse().map_err(|_| {
                caller("--doppler-token-fd must be a valid file descriptor integer")
            })?;
            if headless && fd == 0 {
                return Err(Error::InteractionRequired(
                    "headless mode refuses reading the Doppler token from standard input (fd 0)"
                        .to_string(),
                ));
            }
            Ok(nightlatch::doppler::TokenSource::Fd(fd))
        }
        (None, None) => Ok(nightlatch::doppler::TokenSource::Env),
    }
}

fn run_exec_command(
    default_state: Option<&Path>,
    default_route: Option<Route>,
    headless: bool,
    rest: &[String],
) -> Result<RunOutcome, Error> {
    if rest.len() == 1 && matches!(rest[0].as_str(), "-h" | "--help") {
        return Ok(RunOutcome::text(format!("{EXEC_USAGE}\n")));
    }
    let split = rest
        .iter()
        .position(|a| a == "--")
        .ok_or_else(|| caller(EXEC_USAGE))?;
    let opt_args = &rest[..split];
    let command = &rest[split + 1..];
    if command.is_empty() {
        return Err(caller(EXEC_USAGE));
    }

    let options = Options::parse(
        opt_args,
        &[
            "--source",
            "--state",
            "--route",
            "--token",
            "--scope",
            "--env",
            "--secret",
            "--project",
            "--config",
            "--api-base",
            "--doppler-token-file",
            "--doppler-token-fd",
            "--doppler-api-base",
            "--app-id",
            "--installation-id",
            "--repo",
            "--permission",
            "--private-key-file",
            "--private-key-fd",
            "--private-key-doppler-secret",
            "--kms-signer-cmd",
            "--run",
        ],
    )?;

    let source_name = match options.one("--source")? {
        Some(s) => s,
        None => {
            if options.one("--app-id")?.is_some() {
                "github-app".to_string()
            } else if options.one("--secret")?.is_some() {
                "doppler".to_string()
            } else if options.one("--token")?.is_some() {
                "vault".to_string()
            } else {
                return Err(caller(EXEC_USAGE));
            }
        }
    };

    let state_opt = match (default_state, options.one("--state")?) {
        (Some(_), Some(_)) => {
            return Err(caller("--state may be passed only once"));
        }
        (Some(p), None) => Some(p.to_path_buf()),
        (None, Some(p)) => Some(PathBuf::from(p)),
        (None, None) => None,
    };
    let route_opt = match (default_route, options.one("--route")?) {
        (Some(_), Some(_)) => {
            return Err(caller("--route may be passed only once"));
        }
        (Some(r), None) => Some(r),
        (None, Some(r)) => Some(parse_route_value(&r)?),
        (None, None) => None,
    };

    match source_name.as_str() {
        "vault" => {
            let state_path = state_opt
                .as_deref()
                .ok_or_else(|| caller("vault exec requires --state PATH"))?;
            enforce_headless_store(headless, Some(state_path), route_opt, None, false)?;
            let token = options.required("--token")?;
            let scope = parse_scope(&options.required("--scope")?)?;
            let env_var = options.required("--env")?;
            let now = now_seconds()?;
            nightlatch::exec::disable_dumpable()?;
            let backend = platform_backend(headless);
            let passphrase =
                make_passphrase_provider(headless, "NIGHTLATCH_PASSPHRASE", "passphrase: ");
            let unlock = Unlock {
                route: route_opt,
                custody: &*backend,
                passphrase: &passphrase,
            };
            let secret = Zeroizing::new(nightlatch::redeem(
                state_path, &unlock, &token, &scope, now,
            )?);
            let code = nightlatch::exec::run_child_with_secret(&env_var, secret, command)?;
            Ok(RunOutcome::exit(code as u8))
        }
        "doppler" => {
            let secret_name = options.required("--secret")?;
            let env_var = options.required("--env")?;
            let project = options.one("--project")?;
            let config = options.one("--config")?;
            let api_base = options
                .one("--api-base")?
                .unwrap_or_else(|| nightlatch::doppler::DEFAULT_DOPPLER_API_BASE.to_string());
            let token_source = parse_doppler_token_source(&options, headless)?;
            nightlatch::exec::disable_dumpable()?;
            let dtoken = nightlatch::doppler::load_token(&token_source)?;
            let secret = nightlatch::doppler::fetch_secret(
                &api_base,
                &dtoken,
                &secret_name,
                project.as_deref(),
                config.as_deref(),
            )?;
            drop(dtoken);
            let code = nightlatch::exec::run_child_with_secret(&env_var, secret, command)?;
            Ok(RunOutcome::exit(code as u8))
        }
        "github-app" => {
            let app_id = options.required("--app-id")?;
            let installation_id = options.required("--installation-id")?;
            let repositories = options.many("--repo");
            let raw_perms = options.many("--permission");
            let mut permissions = Vec::with_capacity(raw_perms.len());
            for entry in &raw_perms {
                let (k, v) = entry.split_once('=').ok_or_else(|| {
                    Error::ScopeDenied(format!(
                        "--permission entry {entry} must have the form KEY=read|write|admin"
                    ))
                })?;
                permissions.push((k.to_string(), v.to_string()));
            }
            nightlatch::github_app::validate_github_app_scope(&repositories, &permissions)?;

            let pk_file = options.one("--private-key-file")?;
            let pk_fd = options.one("--private-key-fd")?;
            let pk_doppler = options.one("--private-key-doppler-secret")?;
            let kms_cmd = options.one("--kms-signer-cmd")?;
            let key_count = usize::from(pk_file.is_some())
                + usize::from(pk_fd.is_some())
                + usize::from(pk_doppler.is_some())
                + usize::from(kms_cmd.is_some());
            if key_count != 1 {
                return Err(caller(
                    "github-app exec requires exactly one of --private-key-file, --private-key-fd, --private-key-doppler-secret, or --kms-signer-cmd",
                ));
            }
            let key_source = if let Some(path) = pk_file {
                nightlatch::github_app::KeySource::File(PathBuf::from(path))
            } else if let Some(fd_raw) = pk_fd {
                let fd: i32 = fd_raw.parse().map_err(|_| {
                    caller("--private-key-fd must be a valid file descriptor integer")
                })?;
                if headless && fd == 0 {
                    return Err(Error::InteractionRequired(
                        "headless mode refuses reading the private key from standard input (fd 0)"
                            .to_string(),
                    ));
                }
                nightlatch::github_app::KeySource::Fd(fd)
            } else if let Some(secret) = pk_doppler {
                let doppler_api_base = options
                    .one("--doppler-api-base")?
                    .unwrap_or_else(|| nightlatch::doppler::DEFAULT_DOPPLER_API_BASE.to_string());
                let token_source = parse_doppler_token_source(&options, headless)?;
                nightlatch::github_app::KeySource::Doppler {
                    api_base: doppler_api_base,
                    token_source,
                    secret,
                    project: options.one("--project")?,
                    config: options.one("--config")?,
                }
            } else {
                nightlatch::github_app::KeySource::KmsSignerCmd(kms_cmd.unwrap())
            };

            let env_var = options
                .one("--env")?
                .unwrap_or_else(|| "GITHUB_TOKEN".to_string());
            let api_base = options
                .one("--api-base")?
                .unwrap_or_else(|| nightlatch::github_app::DEFAULT_GITHUB_API_BASE.to_string());
            let run_opt = options.one("--run")?;
            if let Some(state_path) = state_opt.as_deref() {
                if run_opt.is_some() {
                    enforce_headless_store(headless, Some(state_path), route_opt, None, false)?;
                    #[cfg(feature = "rs256")]
                    {
                        let backend = platform_backend(headless);
                        let passphrase = make_passphrase_provider(
                            headless,
                            "NIGHTLATCH_PASSPHRASE",
                            "passphrase: ",
                        );
                        let unlock = Unlock {
                            route: route_opt,
                            custody: &*backend,
                            passphrase: &passphrase,
                        };
                        nightlatch::github_app::preflight_run_tracking(state_path, &unlock)?;
                    }
                }
            } else if run_opt.is_some() {
                return Err(caller(
                    "tracking --run on github-app exec requires --state PATH",
                ));
            }

            let now = now_seconds()?;
            nightlatch::exec::disable_dumpable()?;
            let req = nightlatch::github_app::GithubAppRequest {
                api_base: api_base.clone(),
                app_id,
                installation_id,
                repositories,
                permissions,
                key_source,
            };
            let minted = nightlatch::github_app::mint_installation_token(&req, now)?;
            let revoke_copy = minted.token.clone();

            #[cfg(feature = "rs256")]
            let tracked_id = if let (Some(state_path), Some(run_id)) =
                (state_opt.as_deref(), run_opt.as_deref())
            {
                let backend = platform_backend(headless);
                let passphrase =
                    make_passphrase_provider(headless, "NIGHTLATCH_PASSPHRASE", "passphrase: ");
                let unlock = Unlock {
                    route: route_opt,
                    custody: &*backend,
                    passphrase: &passphrase,
                };
                match nightlatch::github_app::register_run_token(
                    state_path,
                    &unlock,
                    run_id,
                    &api_base,
                    &revoke_copy,
                ) {
                    Ok(id) => Some(id),
                    Err(reg_err) => {
                        let _ = nightlatch::github_app::revoke_installation_token(
                            &api_base,
                            &revoke_copy,
                        );
                        return Err(reg_err);
                    }
                }
            } else {
                None
            };
            #[cfg(not(feature = "rs256"))]
            let _ = (&state_opt, &run_opt);

            let child_res =
                nightlatch::exec::run_child_with_secret(&env_var, minted.token, command);
            let revoke_res =
                nightlatch::github_app::revoke_installation_token(&api_base, &revoke_copy);
            drop(revoke_copy);

            #[cfg(feature = "rs256")]
            if revoke_res.is_ok() {
                if let (Some(state_path), Some(rec_id)) =
                    (state_opt.as_deref(), tracked_id.as_deref())
                {
                    let backend = platform_backend(headless);
                    let passphrase =
                        make_passphrase_provider(headless, "NIGHTLATCH_PASSPHRASE", "passphrase: ");
                    let unlock = Unlock {
                        route: route_opt,
                        custody: &*backend,
                        passphrase: &passphrase,
                    };
                    nightlatch::github_app::remove_run_token(state_path, &unlock, rec_id)?;
                }
            }

            let code = child_res?;
            revoke_res?;
            Ok(RunOutcome::exit(code as u8))
        }
        _ => Err(caller(
            "the exec --source must be vault, doppler, or github-app",
        )),
    }
}

fn run_mcp_config(client: &str) -> Result<String, Error> {
    let payload = match client {
        "claude-code" | "codex" | "cursor" => serde_json::json!({
            "mcpServers": {
                "nightlatch": {
                    "command": "nightlatch",
                    "args": ["mcp"]
                }
            }
        }),
        _ => return Err(caller(MCP_CONFIG_USAGE)),
    };
    format_json(&payload, true)
}

fn run(args: &[String]) -> Result<RunOutcome, Error> {
    let mut headless = false;
    let mut index = 0usize;
    let mut state: Option<PathBuf> = None;
    let mut route: Option<Route> = None;
    let mut format_seen = false;

    if args.len() == 1 {
        match args[0].as_str() {
            "-h" | "--help" => return Ok(RunOutcome::text(format!("{USAGE_TEXT}\n"))),
            "-V" | "--version" => {
                return Ok(RunOutcome::text(format!(
                    "nightlatch {}\n",
                    env!("CARGO_PKG_VERSION")
                )));
            }
            _ => {}
        }
    }

    while index < args.len() {
        match args[index].as_str() {
            "--headless" if !headless => {
                headless = true;
                index += 1;
            }
            "--format" if !format_seen => {
                let value = args.get(index + 1).ok_or_else(missing_option_value)?;
                let _ = parse_format_value(value)?;
                format_seen = true;
                index += 2;
            }
            "--state" if state.is_none() => {
                let value = args.get(index + 1).ok_or_else(missing_option_value)?;
                if matches!(
                    value.as_str(),
                    "--state" | "--route" | "--format" | "--headless"
                ) {
                    return Err(missing_option_value());
                }
                state = Some(PathBuf::from(value));
                index += 2;
            }
            "--route" if route.is_none() => {
                let value = args.get(index + 1).ok_or_else(missing_option_value)?;
                route = Some(parse_route_value(value)?);
                index += 2;
            }
            _ => break,
        }
    }

    let tail = &args[index..];
    match tail.first().map(String::as_str) {
        Some("completions") if state.is_none() && route.is_none() => {
            return match tail.get(1).map(String::as_str) {
                Some("-h" | "--help") if tail.len() == 2 => {
                    Ok(RunOutcome::text(format!("{COMPLETIONS_USAGE}\n")))
                }
                Some(shell) if tail.len() == 2 => completions_script(shell)
                    .map(|s| RunOutcome::text(s.to_string()))
                    .ok_or_else(|| {
                        caller("the completions shell is bash, zsh, fish, or powershell")
                    }),
                _ => Err(caller(COMPLETIONS_USAGE)),
            };
        }
        Some("doctor") if route.is_none() => {
            return run_doctor_command(state.as_deref(), headless, &tail[1..])
                .map(RunOutcome::text);
        }
        Some("explain") => {
            return run_explain_command(state.as_deref(), route, headless, &tail[1..])
                .map(RunOutcome::text);
        }
        Some("exec") => {
            return run_exec_command(state.as_deref(), route, headless, &tail[1..]);
        }
        Some("mcp") if state.is_none() && route.is_none() => {
            if tail.len() == 2 && matches!(tail[1].as_str(), "-h" | "--help") {
                return Ok(RunOutcome::text(
                    "usage, nightlatch mcp serves JSON-RPC 2.0 over stdio\n".to_string(),
                ));
            }
            if tail.len() != 1 {
                return Err(caller("usage, nightlatch mcp takes no extra arguments"));
            }
            let backend = platform_backend(headless);
            let passphrase = EnvOnlyPassphrase::from_env_var("NIGHTLATCH_PASSPHRASE");
            let env_set = std::env::var_os("NIGHTLATCH_PASSPHRASE").is_some();
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            nightlatch::mcp::serve_stdio(
                stdin.lock(),
                stdout.lock(),
                &*backend,
                &passphrase,
                env_set,
                now_seconds,
            )?;
            return Ok(RunOutcome::text(String::new()));
        }
        Some("mcp-config") if state.is_none() && route.is_none() => {
            return match tail.get(1).map(String::as_str) {
                Some("-h" | "--help") if tail.len() == 2 => {
                    Ok(RunOutcome::text(format!("{MCP_CONFIG_USAGE}\n")))
                }
                Some(client) if tail.len() == 2 => run_mcp_config(client).map(RunOutcome::text),
                _ => Err(caller(MCP_CONFIG_USAGE)),
            };
        }
        _ => {}
    }

    let state = state.ok_or_else(|| caller(USAGE_TEXT))?;
    let command = tail
        .first()
        .map(String::as_str)
        .ok_or_else(unknown_command)?;
    let rest = &tail[1..];

    let is_rekey = command == "rekey";
    let rekey_target = if is_rekey {
        Options::parse(rest, &["--to-route"])
            .ok()
            .and_then(|o| o.one("--to-route").ok().flatten())
            .and_then(|v| parse_route_value(&v).ok())
    } else {
        None
    };

    enforce_headless_store(headless, Some(&state), route, rekey_target, is_rekey)?;

    let now = now_seconds()?;
    let backend = platform_backend(headless);
    let passphrase = make_passphrase_provider(headless, "NIGHTLATCH_PASSPHRASE", "passphrase: ");
    let new_passphrase =
        make_passphrase_provider(headless, "NIGHTLATCH_NEW_PASSPHRASE", "new passphrase: ");
    let unlock = Unlock {
        route,
        custody: &*backend,
        passphrase: &passphrase,
    };
    match command {
        "enroll" => {
            let options = Options::parse(rest, &["--name", "--value-file", "--scope"])?;
            let name = options.required("--name")?;
            let value_file = options.required("--value-file")?;
            let scopes = scopes_option(&options, "enroll")?;
            let value = read_value_file(&value_file)?;
            nightlatch::enroll(&state, &unlock, &name, &value, &scopes, now)?;
            Ok(RunOutcome::text(format!(
                "{}\n",
                serde_json::json!({"enrolled": name})
            )))
        }
        "retire" => {
            let options = Options::parse(rest, &["--name"])?;
            let name = options.required("--name")?;
            let ended = nightlatch::retire(&state, &unlock, &name, now)?;
            Ok(RunOutcome::text(format!(
                "{}\n",
                serde_json::json!({"retired": name, "grants_ended": ended})
            )))
        }
        "rotate" => {
            let options =
                Options::parse(rest, &["--name", "--new-name", "--value-file", "--scope"])?;
            let name = options.required("--name")?;
            let new_name = options.required("--new-name")?;
            let value_file = options.required("--value-file")?;
            let scopes = scopes_option(&options, "rotate")?;
            let value = read_value_file(&value_file)?;
            let ended =
                nightlatch::rotate(&state, &unlock, &name, &new_name, &value, &scopes, now)?;
            Ok(RunOutcome::text(format!(
                "{}\n",
                serde_json::json!({"rotated": name, "successor": new_name, "grants_ended": ended})
            )))
        }
        "replace" => {
            let options = Options::parse(rest, &["--name", "--value-file", "--scope"])?;
            let name = options.required("--name")?;
            let value_file = options.required("--value-file")?;
            let scopes = scopes_option(&options, "replace")?;
            let value = read_value_file(&value_file)?;
            let (ended, incarnation) =
                nightlatch::replace(&state, &unlock, &name, &value, &scopes, now)?;
            Ok(RunOutcome::text(format!(
                "{}\n",
                serde_json::json!({"replaced": name, "incarnation": incarnation, "grants_ended": ended})
            )))
        }
        "grant" => {
            let options = Options::parse(rest, &["--credential", "--scope", "--ttl", "--run"])?;
            let credential = options.required("--credential")?;
            let scope = parse_scope(&options.required("--scope")?)?;
            let ttl_text = options.required("--ttl")?;
            let ttl: u64 = ttl_text.parse().map_err(|_| {
                let digits = ttl_text.strip_prefix('+').unwrap_or(&ttl_text);
                let overflowed =
                    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
                if overflowed {
                    Error::Caller(format!(
                        "the time to live must stand from {} to {} seconds",
                        nightlatch::TTL_MIN,
                        nightlatch::TTL_MAX
                    ))
                } else {
                    caller("the time to live is not a whole number of seconds")
                }
            })?;
            let run = options.one("--run")?;
            let receipt = nightlatch::grant(
                &state,
                &unlock,
                &credential,
                &scope,
                ttl,
                run.as_deref(),
                now,
            )?;
            Ok(RunOutcome::text(format!(
                "{}\n",
                serde_json::json!({
                    "grant_id": receipt.grant_id,
                    "token": receipt.token,
                    "expires_at": receipt.expires_at,
                })
            )))
        }
        "redeem" => {
            let options = Options::parse(rest, &["--token", "--scope"])?;
            let token = options.required("--token")?;
            let scope = parse_scope(&options.required("--scope")?)?;
            let value = nightlatch::redeem(&state, &unlock, &token, &scope, now)?;
            Ok(RunOutcome::text(format!("{value}\n")))
        }
        "revoke" => {
            let options = Options::parse(rest, &["--grant"])?;
            let grant_id = options.required("--grant")?;
            nightlatch::revoke(&state, &unlock, &grant_id, now)?;
            Ok(RunOutcome::text(format!(
                "{}\n",
                serde_json::json!({"revoked": grant_id})
            )))
        }
        "cutoff" => {
            let options = Options::parse(rest, &["--run"])?;
            let run = options.required("--run")?;
            let vault_res = nightlatch::cutoff(&state, &unlock, &run, now);
            let gh_revoked = nightlatch::github_app::revoke_run_tokens(&state, &unlock, &run)?;
            match vault_res {
                Ok(ended) => {
                    if gh_revoked > 0 {
                        Ok(RunOutcome::text(format!(
                            "{}\n",
                            serde_json::json!({"run_id": run, "grants_ended": ended, "github_tokens_revoked": gh_revoked})
                        )))
                    } else {
                        Ok(RunOutcome::text(format!(
                            "{}\n",
                            serde_json::json!({"run_id": run, "grants_ended": ended})
                        )))
                    }
                }
                Err(Error::Refusal(_)) if gh_revoked > 0 => Ok(RunOutcome::text(format!(
                    "{}\n",
                    serde_json::json!({"run_id": run, "grants_ended": 0, "github_tokens_revoked": gh_revoked})
                ))),
                Err(err) => Err(err),
            }
        }
        "audit" => {
            let _options = Options::parse(rest, &[])?;
            let entries = nightlatch::audit(&state, &unlock, now)?;
            let mut out = String::new();
            for entry in &entries {
                out.push_str(&serde_json::to_string(entry).unwrap_or_default());
                out.push('\n');
            }
            Ok(RunOutcome::text(out))
        }
        "status" => {
            let _options = Options::parse(rest, &[])?;
            let summary = nightlatch::status(&state, &unlock, now)?;
            Ok(RunOutcome::text(format!(
                "{}\n",
                serde_json::to_string(&summary).unwrap_or_default()
            )))
        }
        "rekey" => {
            let options = Options::parse(rest, &["--to-route"])?;
            let to_route_text = options.required("--to-route")?;
            let to_route = match to_route_text.as_str() {
                "keychain" => Route::Keychain,
                "passphrase" => Route::Passphrase,
                _ => return Err(caller("the target custody route is keychain or passphrase")),
            };
            let from_route = nightlatch::rekey(&state, &unlock, to_route, &new_passphrase, now)?;
            Ok(RunOutcome::text(format!(
                "{}\n",
                serde_json::json!({
                    "rekeyed": true,
                    "from_route": from_route.name(),
                    "to_route": to_route.name(),
                })
            )))
        }
        "doctor" => {
            if route.is_some() {
                return Err(caller("doctor does not accept --route"));
            }
            run_doctor_command(Some(&state), headless, rest).map(RunOutcome::text)
        }
        "explain" => run_explain_command(Some(&state), route, headless, rest).map(RunOutcome::text),
        _ => Err(unknown_command()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_standing_before_the_epoch_answers_the_caller_error() {
        let before = UNIX_EPOCH - Duration::from_secs(1);
        let read = before.duration_since(UNIX_EPOCH);
        assert!(read.is_err());
        let err = instant_seconds(read).unwrap_err();
        assert!(matches!(err, Error::Caller(_)));
        assert_eq!(format!("{err}"), "the system clock stands before the epoch");
    }

    #[test]
    fn a_clock_at_or_after_the_epoch_builds_its_instant() {
        assert_eq!(instant_seconds(Ok(Duration::ZERO)).unwrap(), 0);
        assert_eq!(instant_seconds(Ok(Duration::from_secs(90))).unwrap(), 90);
    }
}
