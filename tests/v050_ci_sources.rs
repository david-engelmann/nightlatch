//! Integration pins for DK-36 (Doppler source), DK-37 (Headless CI mode),
//! DK-38 (feature-gated rs256 GitHub App token mint + PR_SET_DUMPABLE=0),
//! and DK-39 (structured JSON errors and exit codes 0..7).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use nightlatch::envelope::Header;
use nightlatch::Route;

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("nightlatch-v050-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn find_python() -> &'static str {
    for candidate in ["python3", "python"] {
        if Command::new(candidate)
            .args(["-c", "import sys; assert sys.version_info >= (3, 0)"])
            .status()
            .is_ok_and(|s| s.success())
        {
            return candidate;
        }
    }
    panic!("neither python3 nor python (3.x) is runnable on PATH");
}

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_nightlatch")
}

#[derive(Debug, Clone)]
struct RecordedHttpRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    #[cfg_attr(not(feature = "rs256"), allow(dead_code))]
    body: String,
}

fn spawn_mock_http<F>(handler: F) -> (String, Arc<Mutex<Vec<RecordedHttpRequest>>>)
where
    F: Fn(&RecordedHttpRequest) -> (u16, String) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_bg = Arc::clone(&log);
    let handler = Arc::new(handler);

    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                break;
            };
            let log_ref = Arc::clone(&log_bg);
            let h_ref = Arc::clone(&handler);
            thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().expect("clone tcp"));
                let mut first = String::new();
                if reader.read_line(&mut first).is_err() || first.trim().is_empty() {
                    return;
                }
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("").to_string();
                let path = parts.next().unwrap_or("").to_string();
                let mut headers = Vec::new();
                let mut content_len: usize = 0;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() {
                        break;
                    }
                    let t = line.trim_end_matches(['\r', '\n']);
                    if t.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = t.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                        headers.push((k.to_ascii_lowercase(), v.trim().to_string()));
                    }
                }
                let mut body_bytes = vec![0u8; content_len];
                if content_len > 0 {
                    let _ = reader.read_exact(&mut body_bytes);
                }
                let req = RecordedHttpRequest {
                    method,
                    path,
                    headers,
                    body: String::from_utf8_lossy(&body_bytes).into_owned(),
                };
                log_ref.lock().expect("log lock").push(req.clone());
                let (status, resp_body) = h_ref(&req);
                let reason = match status {
                    200 => "OK",
                    201 => "Created",
                    204 => "No Content",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    404 => "Not Found",
                    422 => "Unprocessable Entity",
                    503 => "Service Unavailable",
                    _ => "OK",
                };
                let reply = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            });
        }
    });

    (format!("http://{addr}"), log)
}

fn dir_entries_snapshot(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir)
        .expect("read dir")
        .filter_map(|e| e.ok().map(|x| x.path()))
        .collect()
}

fn run_bin(args: &[&str], envs: &[(&str, Option<&str>)]) -> Output {
    let mut cmd = Command::new(bin_path());
    cmd.args(args)
        .stdin(Stdio::null())
        .env_remove("NIGHTLATCH_PASSPHRASE")
        .env_remove("NIGHTLATCH_NEW_PASSPHRASE")
        .env_remove("DOPPLER_TOKEN");
    for (k, v) in envs {
        match v {
            Some(val) => {
                cmd.env(k, val);
            }
            None => {
                cmd.env_remove(k);
            }
        }
    }
    cmd.output().expect("run nightlatch")
}

#[test]
fn dk36_doppler_source_file_env_and_fd_inject_secret_with_zero_disk_writes_or_token_leakage() {
    let dir = temp_dir("dk36");
    let token_path = dir.join("doppler.token");
    let doppler_token = "synthetic-doppler-token-dk36";
    std::fs::write(&token_path, format!("{doppler_token}\n")).expect("write token file");
    let secret_value = "SYNTHETIC_DOPPLER_SECRET_VALUE_9876";

    let (base_url, req_log) = spawn_mock_http(move |req| {
        let auth = req
            .headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        if auth != format!("Bearer {doppler_token}") {
            return (401, r#"{"messages":["bad token"]}"#.to_string());
        }
        if req.method == "GET" && req.path.starts_with("/v3/configs/config/secret") {
            let body = serde_json::json!({
                "name": "API_TOKEN",
                "value": { "raw": secret_value }
            })
            .to_string();
            (200, body)
        } else {
            (404, r#"{"messages":["not found"]}"#.to_string())
        }
    });

    let snap_before = dir_entries_snapshot(&dir);
    let py = find_python();
    let child_script = "import os, json; print(json.dumps({'secret': os.environ.get('TARGET_API_KEY'), 'doppler_env': os.environ.get('DOPPLER_TOKEN'), 'nl': [k for k in os.environ if k.startswith('NIGHTLATCH_')]}))";

    // 1. Token from --doppler-token-file
    let out_file = Command::new(bin_path())
        .current_dir(&dir)
        .args([
            "--headless",
            "exec",
            "--source",
            "doppler",
            "--api-base",
            &base_url,
            "--doppler-token-file",
            token_path.to_str().unwrap(),
            "--project",
            "knowledge-ops",
            "--config",
            "ci_prod",
            "--secret",
            "API_TOKEN",
            "--env",
            "TARGET_API_KEY",
            "--",
            py,
            "-c",
            child_script,
        ])
        .env("NIGHTLATCH_PASSPHRASE", "SYNTHETIC-SHOULD-SCRUB")
        .env("DOPPLER_TOKEN", "SYNTHETIC-AMBIENT-SHOULD-SCRUB")
        .stdin(Stdio::null())
        .output()
        .expect("exec doppler file");
    assert_eq!(
        out_file.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out_file.stderr)
    );
    let stdout_file = String::from_utf8_lossy(&out_file.stdout);
    let stderr_file = String::from_utf8_lossy(&out_file.stderr);
    assert!(!stdout_file.contains(doppler_token));
    assert!(!stderr_file.contains(doppler_token));
    assert!(!stderr_file.contains(secret_value));
    let parsed: serde_json::Value = serde_json::from_str(stdout_file.trim()).expect("child json");
    assert_eq!(parsed["secret"], secret_value);
    assert!(parsed["doppler_env"].is_null());
    assert_eq!(parsed["nl"], serde_json::json!([]));

    // Verify query parameters on Doppler HTTP call
    let reqs = req_log.lock().expect("reqs");
    assert_eq!(reqs.len(), 1);
    assert!(reqs[0].path.contains("name=API_TOKEN"));
    assert!(reqs[0].path.contains("project=knowledge-ops"));
    assert!(reqs[0].path.contains("config=ci_prod"));
    drop(reqs);

    // 2. Token from DOPPLER_TOKEN environment variable
    let out_env = run_bin(
        &[
            "--headless",
            "exec",
            "--source",
            "doppler",
            "--api-base",
            &base_url,
            "--secret",
            "API_TOKEN",
            "--env",
            "TARGET_API_KEY",
            "--",
            py,
            "-c",
            child_script,
        ],
        &[("DOPPLER_TOKEN", Some(doppler_token))],
    );
    assert_eq!(out_env.status.code(), Some(0));
    let parsed_env: serde_json::Value =
        serde_json::from_slice(&out_env.stdout).expect("child json env");
    assert_eq!(parsed_env["secret"], secret_value);
    assert!(parsed_env["doppler_env"].is_null());

    // Zero extra temp files left in working directory
    let snap_after = dir_entries_snapshot(&dir);
    assert_eq!(snap_before, snap_after);

    // 3. Token from --doppler-token-fd (Unix pipe FD without CLOEXEC)
    #[cfg(unix)]
    {
        use std::os::unix::io::{FromRawFd, IntoRawFd};
        let (r_fd, w_fd) = {
            let mut fds = [0i32; 2];
            let rc = unsafe { libc::pipe(fds.as_mut_ptr()) };
            assert_eq!(rc, 0);
            (fds[0], fds[1])
        };
        let mut writer = unsafe { std::fs::File::from_raw_fd(w_fd) };
        writer
            .write_all(format!("{doppler_token}\n").as_bytes())
            .expect("pipe write");
        drop(writer);

        let fd_str = r_fd.to_string();
        let out_fd = Command::new(bin_path())
            .current_dir(&dir)
            .args([
                "--headless",
                "exec",
                "--source",
                "doppler",
                "--api-base",
                &base_url,
                "--doppler-token-fd",
                &fd_str,
                "--secret",
                "API_TOKEN",
                "--env",
                "TARGET_API_KEY",
                "--",
                py,
                "-c",
                child_script,
            ])
            .stdin(Stdio::null())
            .output()
            .expect("exec doppler fd");
        unsafe { libc::close(r_fd) };
        let _ = r_fd.into_raw_fd();
        assert_eq!(
            out_fd.status.code(),
            Some(0),
            "fd stderr={}",
            String::from_utf8_lossy(&out_fd.stderr)
        );
        let parsed_fd: serde_json::Value =
            serde_json::from_slice(&out_fd.stdout).expect("child json fd");
        assert_eq!(parsed_fd["secret"], secret_value);
        assert!(parsed_fd["doppler_env"].is_null());
    }
}

#[test]
fn dk37_headless_mode_refuses_keychain_or_missing_passphrase_and_runs_passphrase_with_closed_stdin()
{
    let dir = temp_dir("dk37");
    let kc_state = dir.join("keychain-vault.json");
    let fake_key = nightlatch::custody::StoreKey::new([0x11; 32]);
    let hdr = Header {
        payload: nightlatch::FORMAT.to_string(),
        route: Route::Keychain,
        store: "a".repeat(64),
        kdf: None,
    };
    let sealed_kc = nightlatch::envelope::seal(&hdr, &fake_key, b"{}").expect("seal");
    std::fs::write(&kc_state, sealed_kc).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&kc_state, std::fs::Permissions::from_mode(0o600)).expect("0600");
    }

    // 1. Keychain route creation under --headless -> exit 3 (interaction_required)
    let new_kc = dir.join("new-kc.json");
    let val_file = dir.join("val.txt");
    std::fs::write(&val_file, "SYNTHETIC_VAL\n").expect("val file");
    let out1 = run_bin(
        &[
            "--headless",
            "--format",
            "json",
            "--state",
            new_kc.to_str().unwrap(),
            "--route",
            "keychain",
            "enroll",
            "--name",
            "svc",
            "--value-file",
            val_file.to_str().unwrap(),
            "--scope",
            "api:read",
        ],
        &[],
    );
    assert_eq!(out1.status.code(), Some(3));
    let e1: serde_json::Value = serde_json::from_slice(&out1.stderr).expect("json stderr");
    assert_eq!(e1["error"]["code"], "interaction_required");

    // 2. Existing keychain store open under --headless -> exit 3
    let out2 = run_bin(
        &[
            "--headless",
            "--format",
            "json",
            "--state",
            kc_state.to_str().unwrap(),
            "status",
        ],
        &[],
    );
    assert_eq!(out2.status.code(), Some(3));
    let e2: serde_json::Value = serde_json::from_slice(&out2.stderr).expect("json stderr");
    assert_eq!(e2["error"]["code"], "interaction_required");

    // 3. Passphrase store with closed stdin works end-to-end when NIGHTLATCH_PASSPHRASE is set
    let pp_state = dir.join("pp-vault.json");
    let out_enroll = run_bin(
        &[
            "--headless",
            "--state",
            pp_state.to_str().unwrap(),
            "--route",
            "passphrase",
            "enroll",
            "--name",
            "svc",
            "--value-file",
            val_file.to_str().unwrap(),
            "--scope",
            "api:read",
        ],
        &[("NIGHTLATCH_PASSPHRASE", Some("SYNTHETIC-CI-PASS"))],
    );
    assert_eq!(out_enroll.status.code(), Some(0));

    // 4. Rekey --to-route keychain under --headless -> exit 3
    let out3 = run_bin(
        &[
            "--headless",
            "--format",
            "json",
            "--state",
            pp_state.to_str().unwrap(),
            "rekey",
            "--to-route",
            "keychain",
        ],
        &[("NIGHTLATCH_PASSPHRASE", Some("SYNTHETIC-CI-PASS"))],
    );
    assert_eq!(out3.status.code(), Some(3));
    let e3: serde_json::Value = serde_json::from_slice(&out3.stderr).expect("json stderr");
    assert_eq!(e3["error"]["code"], "interaction_required");

    // 5. Standing passphrase store under --headless with NIGHTLATCH_PASSPHRASE unset -> exit 3
    let out4 = run_bin(
        &[
            "--headless",
            "--format",
            "json",
            "--state",
            pp_state.to_str().unwrap(),
            "status",
        ],
        &[],
    );
    assert_eq!(out4.status.code(), Some(3));
    let e4: serde_json::Value = serde_json::from_slice(&out4.stderr).expect("json stderr");
    assert_eq!(e4["error"]["code"], "interaction_required");

    // 6. Grant + exec --source vault under --headless with stdin closed works cleanly
    let out_grant = run_bin(
        &[
            "--headless",
            "--state",
            pp_state.to_str().unwrap(),
            "grant",
            "--credential",
            "svc",
            "--scope",
            "api:read",
            "--ttl",
            "60",
            "--run",
            "run-ci",
        ],
        &[("NIGHTLATCH_PASSPHRASE", Some("SYNTHETIC-CI-PASS"))],
    );
    assert_eq!(out_grant.status.code(), Some(0));
    let grant_json: serde_json::Value =
        serde_json::from_slice(&out_grant.stdout).expect("grant json");
    let tok = grant_json["token"].as_str().expect("token");
    let py = find_python();
    let out_exec = run_bin(
        &[
            "--headless",
            "--state",
            pp_state.to_str().unwrap(),
            "exec",
            "--source",
            "vault",
            "--token",
            tok,
            "--scope",
            "api:read",
            "--env",
            "SVC_SECRET",
            "--",
            py,
            "-c",
            "import os; assert os.environ['SVC_SECRET']=='SYNTHETIC_VAL'; assert 'NIGHTLATCH_PASSPHRASE' not in os.environ",
        ],
        &[("NIGHTLATCH_PASSPHRASE", Some("SYNTHETIC-CI-PASS"))],
    );
    assert_eq!(out_exec.status.code(), Some(0));
}

#[cfg(feature = "rs256")]
fn wrap_pkcs8_pem(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity((der.len() * 4).div_ceil(3));
    for chunk in der.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = *chunk.get(1).unwrap_or(&0) as usize;
        let b2 = *chunk.get(2).unwrap_or(&0) as usize;
        b64.push(TABLE[b0 >> 2] as char);
        b64.push(TABLE[((b0 & 0x03) << 4) | (b1 >> 4)] as char);
        b64.push(if chunk.len() > 1 {
            TABLE[((b1 & 0x0f) << 2) | (b2 >> 6)] as char
        } else {
            '='
        });
        b64.push(if chunk.len() > 2 {
            TABLE[b2 & 0x3f] as char
        } else {
            '='
        });
    }
    let mut out = format!("-----BEGIN {}-----\n", "PRIVATE KEY");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str(&format!("-----END {}-----\n", "PRIVATE KEY"));
    out
}

#[cfg(feature = "rs256")]
#[test]
fn dk38_tls_prefers_x25519_mlkem768() {
    assert_eq!(
        nightlatch::http::preferred_tls_kx_group(),
        rustls::NamedGroup::X25519MLKEM768
    );
}

#[cfg(feature = "rs256")]
#[test]
fn dk38_github_app_mint_narrowing_child_isolation_and_revocation() {
    use aws_lc_rs::encoding::{AsDer, Pkcs8V1Der};
    use aws_lc_rs::rsa::{KeyPair, KeySize};

    let dir = temp_dir("dk38");
    let kp = KeyPair::generate(KeySize::Rsa2048).expect("ephemeral 2048-bit RSA");
    let der = AsDer::<Pkcs8V1Der<'static>>::as_der(&kp).expect("pkcs8 der");
    let pem = wrap_pkcs8_pem(der.as_ref());

    let doppler_token = "synthetic-gh-app-doppler-token";
    let minted_token = "synthetic_installation_token_dk38";

    let pem_clone = pem.clone();
    let (doppler_url, _d_log) = spawn_mock_http(move |req| {
        let auth = req
            .headers
            .iter()
            .find(|(k, _)| k == "authorization")
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        if auth != format!("Bearer {doppler_token}") {
            return (401, "{}".to_string());
        }
        let body = serde_json::json!({
            "name": "GH_APP_PEM",
            "value": { "raw": pem_clone }
        })
        .to_string();
        (200, body)
    });

    let (gh_url, gh_log) = spawn_mock_http(move |req| {
        if req.method == "POST" && req.path == "/app/installations/999001/access_tokens" {
            let body = serde_json::json!({
                "token": minted_token,
                "expires_at": "2030-01-01T00:00:00Z"
            })
            .to_string();
            (201, body)
        } else if req.method == "DELETE" && req.path == "/installation/token" {
            let auth = req
                .headers
                .iter()
                .find(|(k, _)| k == "authorization")
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            if auth == format!("Bearer {minted_token}") {
                (204, String::new())
            } else {
                (401, String::new())
            }
        } else {
            (404, "{}".to_string())
        }
    });

    // Child asserts it has only minted GITHUB_TOKEN, no PEM/Doppler token in env or args,
    // and on Linux cannot open /proc/$PPID/environ or /proc/$PPID/mem (PR_SET_DUMPABLE=0).
    let py = find_python();
    let check_py = r#"
import os, sys
assert os.environ.get("GITHUB_TOKEN") == sys.argv[1]
assert "DOPPLER_TOKEN" not in os.environ
assert "BEGIN " + "PRIVATE KEY" not in repr(dict(os.environ))
if sys.platform.startswith("linux") and os.geteuid() != 0:
    ppid = os.getppid()
    for p in (f"/proc/{ppid}/environ", f"/proc/{ppid}/mem"):
        try:
            with open(p, "rb") as fh:
                data = fh.read(4096)
            raise AssertionError(f"unexpectedly read {p} ({len(data)} bytes)")
        except PermissionError:
            pass
print("CHILD_ISOLATED_OK")
"#;

    let out = run_bin(
        &[
            "--headless",
            "exec",
            "--source",
            "github-app",
            "--api-base",
            &gh_url,
            "--doppler-api-base",
            &doppler_url,
            "--app-id",
            "424242",
            "--installation-id",
            "999001",
            "--repo",
            "fleet-records",
            "--repo",
            "okf-bundle",
            "--permission",
            "contents=read",
            "--permission",
            "pull_requests=write",
            "--private-key-doppler-secret",
            "GH_APP_PEM",
            "--",
            py,
            "-c",
            check_py,
            minted_token,
        ],
        &[("DOPPLER_TOKEN", Some(doppler_token))],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stdout.contains("CHILD_ISOLATED_OK"));
    assert!(!stdout.contains(concat!("BEGIN ", "PRIVATE KEY")));
    assert!(!stderr.contains(concat!("BEGIN ", "PRIVATE KEY")));
    assert!(!stdout.contains(minted_token));
    assert!(!stderr.contains(minted_token));
    assert!(!stdout.contains(doppler_token));
    assert!(!stderr.contains(doppler_token));

    let reqs = gh_log.lock().expect("gh log");
    assert_eq!(
        reqs.len(),
        2,
        "expected POST mint + DELETE revoke, got {reqs:?}"
    );
    let post = &reqs[0];
    assert_eq!(post.method, "POST");
    let auth_hdr = post
        .headers
        .iter()
        .find(|(k, _)| k == "authorization")
        .map(|(_, v)| v.as_str())
        .expect("bearer jwt");
    let jwt = auth_hdr.strip_prefix("Bearer ").expect("Bearer");
    let jwt_parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(jwt_parts.len(), 3);
    let hdr_bytes = decode_b64url(jwt_parts[0]);
    let hdr_json: serde_json::Value = serde_json::from_slice(&hdr_bytes).expect("jwt header");
    assert_eq!(hdr_json["alg"], "RS256");
    let claims_bytes = decode_b64url(jwt_parts[1]);
    let claims_json: serde_json::Value = serde_json::from_slice(&claims_bytes).expect("jwt claims");
    assert_eq!(claims_json["iss"], "424242");

    let req_body: serde_json::Value = serde_json::from_str(&post.body).expect("narrowing body");
    assert_eq!(
        req_body["repositories"],
        serde_json::json!(["fleet-records", "okf-bundle"])
    );
    assert_eq!(
        req_body["permissions"],
        serde_json::json!({"contents": "read", "pull_requests": "write"})
    );

    assert_eq!(reqs[1].method, "DELETE");
    assert_eq!(reqs[1].path, "/installation/token");
    drop(reqs);

    // Verify cutoff --run revokes active tracked installation token while child is running!
    let pem_path = dir.join("app.pem");
    std::fs::write(&pem_path, &pem).expect("write pem");
    let state_path = dir.join("run-state.json");
    let marker_path = dir.join("child-started");

    let child_wait_py = r#"
import pathlib, time, sys
pathlib.Path(sys.argv[1]).write_text("started")
time.sleep(0.6)
"#;
    let mut running = Command::new(bin_path())
        .args([
            "--headless",
            "--state",
            state_path.to_str().unwrap(),
            "--route",
            "passphrase",
            "exec",
            "--source",
            "github-app",
            "--run",
            "run-cutoff-gh",
            "--api-base",
            &gh_url,
            "--app-id",
            "424242",
            "--installation-id",
            "999001",
            "--repo",
            "fleet-records",
            "--permission",
            "contents=read",
            "--private-key-file",
            pem_path.to_str().unwrap(),
            "--",
            py,
            "-c",
            child_wait_py,
            marker_path.to_str().unwrap(),
        ])
        .env("NIGHTLATCH_PASSPHRASE", "SYNTHETIC-CI-PASS")
        .stdin(Stdio::null())
        .spawn()
        .expect("spawn child gh exec");

    let start = std::time::Instant::now();
    while !marker_path.exists() {
        if let Some(status) = running.try_wait().expect("try_wait") {
            panic!("child exited early with {status} before creating marker_path");
        }
        assert!(
            start.elapsed() < std::time::Duration::from_secs(15),
            "timed out waiting for marker_path"
        );
        thread::sleep(std::time::Duration::from_millis(20));
    }

    let cutoff_out = run_bin(
        &[
            "--headless",
            "--state",
            state_path.to_str().unwrap(),
            "cutoff",
            "--run",
            "run-cutoff-gh",
        ],
        &[("NIGHTLATCH_PASSPHRASE", Some("SYNTHETIC-CI-PASS"))],
    );
    assert_eq!(
        cutoff_out.status.code(),
        Some(0),
        "cutoff stderr={}",
        String::from_utf8_lossy(&cutoff_out.stderr)
    );
    let cutoff_json: serde_json::Value =
        serde_json::from_slice(&cutoff_out.stdout).expect("cutoff json");
    assert_eq!(cutoff_json["github_tokens_revoked"], 1);
    let _ = running.wait();

    let reqs_after = gh_log.lock().expect("gh log after");
    assert!(
        reqs_after
            .iter()
            .filter(|r| r.method == "DELETE" && r.path == "/installation/token")
            .count()
            >= 2
    );
}

#[cfg(feature = "rs256")]
fn decode_b64url(input: &str) -> Vec<u8> {
    fn val(b: u8) -> u8 {
        match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => panic!("bad b64url"),
        }
    }
    let mut padded = input.as_bytes().to_vec();
    while !padded.len().is_multiple_of(4) {
        padded.push(b'=');
    }
    let mut out = Vec::new();
    for c in padded.as_chunks::<4>().0 {
        let a = val(c[0]);
        let b = val(c[1]);
        out.push((a << 2) | (b >> 4));
        if c[2] != b'=' {
            let d = val(c[2]);
            out.push(((b & 0x0f) << 4) | (d >> 2));
            if c[3] != b'=' {
                let e = val(c[3]);
                out.push(((d & 0x03) << 6) | e);
            }
        }
    }
    out
}

#[test]
fn dk39_format_json_envelopes_and_documented_exit_codes_0_through_7() {
    let dir = temp_dir("dk39");

    // Exit 0: doctor --format json (or --version)
    let out0 = run_bin(&["--format", "json", "doctor", "--json"], &[]);
    assert_eq!(out0.status.code(), Some(0));

    // Exit 1: refusal (missing store on status)
    let missing_store = dir.join("missing.json");
    let out1 = run_bin(
        &[
            "--format",
            "json",
            "--state",
            missing_store.to_str().unwrap(),
            "status",
        ],
        &[],
    );
    assert_eq!(out1.status.code(), Some(1));
    let j1: serde_json::Value = serde_json::from_slice(&out1.stderr).expect("json 1");
    assert_eq!(j1["error"]["code"], "refusal");

    // Exit 2: caller error
    let out2 = run_bin(&["--format", "json", "mcp-config", "unknown-client"], &[]);
    assert_eq!(out2.status.code(), Some(2));
    let j2: serde_json::Value = serde_json::from_slice(&out2.stderr).expect("json 2");
    assert_eq!(j2["error"]["code"], "caller_error");

    // Exit 3: interaction_required
    let out3 = run_bin(
        &[
            "--headless",
            "--format",
            "json",
            "--state",
            missing_store.to_str().unwrap(),
            "--route",
            "keychain",
            "enroll",
            "--name",
            "k",
            "--value-file",
            missing_store.to_str().unwrap(),
            "--scope",
            "r:a",
        ],
        &[],
    );
    assert_eq!(out3.status.code(), Some(3));
    let j3: serde_json::Value = serde_json::from_slice(&out3.stderr).expect("json 3");
    assert_eq!(j3["error"]["code"], "interaction_required");

    // Exit 4: upstream_unavailable (unreachable loopback port)
    let dead_port = {
        let l = TcpListener::bind("127.0.0.1:0").expect("ephemeral");
        l.local_addr().unwrap().port()
    };
    let out4 = run_bin(
        &[
            "--format",
            "json",
            "exec",
            "--source",
            "doppler",
            "--api-base",
            &format!("http://127.0.0.1:{dead_port}"),
            "--secret",
            "API_TOKEN",
            "--env",
            "TARGET",
            "--",
            "true",
        ],
        &[("DOPPLER_TOKEN", Some("synthetic-doppler-token"))],
    );
    assert_eq!(out4.status.code(), Some(4));
    let j4: serde_json::Value = serde_json::from_slice(&out4.stderr).expect("json 4");
    assert_eq!(j4["error"]["code"], "upstream_unavailable");

    // Exit 5: upstream_auth_failed (HTTP 401 from Doppler mock)
    let (auth_fail_url, _) =
        spawn_mock_http(|_| (401, r#"{"messages":["unauthorized"]}"#.to_string()));
    let out5 = run_bin(
        &[
            "--format",
            "json",
            "exec",
            "--source",
            "doppler",
            "--api-base",
            &auth_fail_url,
            "--secret",
            "API_TOKEN",
            "--env",
            "TARGET",
            "--",
            "true",
        ],
        &[("DOPPLER_TOKEN", Some("bad-doppler-token"))],
    );
    assert_eq!(out5.status.code(), Some(5));
    let j5: serde_json::Value = serde_json::from_slice(&out5.stderr).expect("json 5");
    assert_eq!(j5["error"]["code"], "upstream_auth_failed");

    // Exit 6: scope_denied (github-app missing --permission)
    let out6 = run_bin(
        &[
            "--format",
            "json",
            "exec",
            "--source",
            "github-app",
            "--app-id",
            "1",
            "--installation-id",
            "2",
            "--repo",
            "r",
            "--private-key-file",
            missing_store.to_str().unwrap(),
            "--",
            "true",
        ],
        &[],
    );
    assert_eq!(out6.status.code(), Some(6));
    let j6: serde_json::Value = serde_json::from_slice(&out6.stderr).expect("json 6");
    assert_eq!(j6["error"]["code"], "scope_denied");

    // Exit 7: feature_unavailable when built without rs256
    #[cfg(not(feature = "rs256"))]
    {
        let out7 = run_bin(
            &[
                "--format",
                "json",
                "exec",
                "--source",
                "github-app",
                "--app-id",
                "1",
                "--installation-id",
                "2",
                "--repo",
                "r",
                "--permission",
                "contents=read",
                "--private-key-file",
                missing_store.to_str().unwrap(),
                "--",
                "true",
            ],
            &[],
        );
        assert_eq!(out7.status.code(), Some(7));
        let j7: serde_json::Value = serde_json::from_slice(&out7.stderr).expect("json 7");
        assert_eq!(j7["error"]["code"], "feature_unavailable");
    }
}
