//! Discriminating integration pins for obligations DK-33, DK-34, and DK-35.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use nightlatch::{mcp::handle_json_rpc_line, PassphraseSource, Zeroizing};
use sha2::{Digest, Sha256};

fn find_python() -> &'static str {
    for candidate in ["python3", "python"] {
        if Command::new(candidate)
            .args(["-c", "import sys; assert sys.version_info >= (3, 0)"])
            .status()
            .is_ok_and(|status| status.success())
        {
            return candidate;
        }
    }
    panic!("neither python3 nor python (3.x) is runnable on PATH");
}

static COUNTER: AtomicU64 = AtomicU64::new(1);

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

fn temp_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir =
        std::env::temp_dir().join(format!("nightlatch-dk33-{tag}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

struct EnvPass(&'static str);

impl PassphraseSource for EnvPass {
    fn passphrase(&self) -> Option<Zeroizing<Vec<u8>>> {
        Some(Zeroizing::new(self.0.as_bytes().to_vec()))
    }
}

struct StubCustody;

impl nightlatch::custody::KeyCustody for StubCustody {
    fn store_key(
        &self,
        _: &str,
        _: &nightlatch::custody::StoreKey,
    ) -> Result<(), nightlatch::custody::CustodyError> {
        Err(nightlatch::custody::CustodyError::new("unreachable"))
    }
    fn load_key(&self, _: &str) -> nightlatch::custody::CustodyLoad {
        nightlatch::custody::CustodyLoad::Absent
    }
    fn delete_key(&self, _: &str) -> Result<(), nightlatch::custody::CustodyError> {
        Ok(())
    }
}

#[test]
fn dk33_supply_chain_workflows_installers_and_bench_pin() {
    let deny = read("deny.toml");
    for needle in [
        "yanked = \"deny\"",
        "wildcards = \"deny\"",
        "unknown-registry = \"deny\"",
        "unknown-git = \"deny\"",
        "\"MIT\"",
        "\"Apache-2.0\"",
    ] {
        assert!(deny.contains(needle), "deny.toml missing {needle}");
    }

    for wf_path in [
        ".github/workflows/ci.yml",
        ".github/workflows/portability.yml",
        ".github/workflows/docs.yml",
        ".github/workflows/release.yml",
    ] {
        let wf = read(wf_path);
        for legacy in ["@v3", "@v4", "@v5", "@v1", "@v2"] {
            assert!(
                !wf.contains(legacy),
                "{wf_path} uses unpinned action tag {legacy}"
            );
        }
        let uses_lines: Vec<&str> = wf
            .lines()
            .filter(|l| {
                l.trim_start().starts_with("- uses:") || l.trim_start().starts_with("uses:")
            })
            .collect();
        assert!(!uses_lines.is_empty(), "{wf_path} has no action steps");
        for line in uses_lines {
            let ref_part = line.split('@').nth(1).unwrap_or("").trim();
            assert_eq!(
                ref_part.len(),
                40,
                "{wf_path} action not pinned to 40-hex SHA: {line}"
            );
            assert!(
                ref_part.bytes().all(|b| b.is_ascii_hexdigit()),
                "{wf_path} non-hex SHA: {line}"
            );
        }
    }

    let ci = read(".github/workflows/ci.yml");
    assert!(ci.contains("deny:"));
    assert!(ci.contains("plugin-scan:"));
    assert!(ci.contains("min_score: \"100\""));
    assert!(ci.contains("cargo doc --locked --no-deps"));

    // Mechanical consequence of v0.4.1 patch release parity.
    let ps1 = read("install.ps1");
    for needle in [
        "Version = \"v0.4.1\"",
        "SHA256SUMS.txt",
        "Get-FileHash",
        "SHA-256 mismatch",
        "nightlatch.exe",
    ] {
        assert!(ps1.contains(needle), "install.ps1 missing {needle}");
    }

    let rb = read("packaging/homebrew/nightlatch.rb");
    for needle in [
        "class Nightlatch < Formula",
        "version \"0.4.1\"",
        "aarch64-apple-darwin.tar.gz",
        "x86_64-apple-darwin.tar.gz",
        "aarch64-unknown-linux-gnu.tar.gz",
        "x86_64-unknown-linux-gnu.tar.gz",
        "bin.install \"nightlatch\"",
    ] {
        assert!(rb.contains(needle), "homebrew formula missing {needle}");
    }

    let bench_src = read("examples/bench.rs");
    assert!(bench_src.contains("derive_key"));
    assert!(bench_src.contains("open_sealed"));
}

#[test]
fn dk34_doctor_inspects_without_leaking_secrets_and_gates_unix_permissions() {
    let bin = env!("CARGO_BIN_EXE_nightlatch");
    let secret_pass = "SYNTHETIC-TEST-VALUE-doctor-passphrase-secret";
    let secret_key = "SYNTHETIC-TEST-VALUE-doctor-api-key-secret";

    let standalone = Command::new(bin)
        .args(["doctor", "--json"])
        .env("NIGHTLATCH_PASSPHRASE", secret_pass)
        .output()
        .unwrap();
    assert_eq!(standalone.status.code(), Some(0));
    let out = String::from_utf8_lossy(&standalone.stdout);
    let doc: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["format"], "nightlatch-doctor/1");
    assert_eq!(doc["version"], "0.4.1");
    assert_eq!(doc["passphrase_env_set"], true);
    assert!(doc["store_exists"].is_null());
    assert!(!out.contains(secret_pass));

    let dir = temp_dir("doctor");
    let state = dir.join("vault.json");
    let val_file = dir.join("secret.txt");
    std::fs::write(&val_file, format!("{secret_key}\n")).unwrap();

    let enrolled = Command::new(bin)
        .args([
            "--state",
            state.to_str().unwrap(),
            "--route",
            "passphrase",
            "enroll",
            "--name",
            "api",
            "--value-file",
            val_file.to_str().unwrap(),
            "--scope",
            "bucket:read",
        ])
        .env("NIGHTLATCH_PASSPHRASE", secret_pass)
        .output()
        .unwrap();
    assert_eq!(enrolled.status.code(), Some(0));

    let with_state = Command::new(bin)
        .args(["doctor", "--state", state.to_str().unwrap()])
        .env("NIGHTLATCH_PASSPHRASE", secret_pass)
        .output()
        .unwrap();
    assert_eq!(with_state.status.code(), Some(0));
    let state_out = String::from_utf8_lossy(&with_state.stdout);
    let sdoc: serde_json::Value = serde_json::from_str(&state_out).unwrap();
    assert_eq!(sdoc["store_exists"], true);
    assert_eq!(sdoc["permissions_ok"], true);
    assert_eq!(sdoc["envelope_format"], "nightlatch-envelope/1");
    assert_eq!(sdoc["route"], "passphrase");
    assert_eq!(sdoc["kdf"]["algorithm"], "argon2id");
    assert!(!state_out.contains(secret_pass));
    assert!(!state_out.contains(secret_key));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o644)).unwrap();
        let bad_perm = Command::new(bin)
            .args(["doctor", "--state", state.to_str().unwrap()])
            .output()
            .unwrap();
        assert_eq!(bad_perm.status.code(), Some(1));
        assert!(bad_perm.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&bad_perm.stderr).contains("mode 644 grants group or other")
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dk34_explain_classifies_grants_without_leaking_secrets_tokens_or_hashes() {
    let bin = env!("CARGO_BIN_EXE_nightlatch");
    let secret_pass = "SYNTHETIC-TEST-VALUE-explain-pass";
    let secret_val = "SYNTHETIC-TEST-VALUE-explain-secret-999";
    let dir = temp_dir("explain");
    let state = dir.join("vault.json");
    let val_file = dir.join("secret.txt");
    std::fs::write(&val_file, format!("{secret_val}\n")).unwrap();

    assert_eq!(
        Command::new(bin)
            .args([
                "--state",
                state.to_str().unwrap(),
                "--route",
                "passphrase",
                "enroll",
                "--name",
                "db",
                "--value-file",
                val_file.to_str().unwrap(),
                "--scope",
                "db:read",
            ])
            .env("NIGHTLATCH_PASSPHRASE", secret_pass)
            .status()
            .unwrap()
            .code(),
        Some(0)
    );

    let grant_out = Command::new(bin)
        .args([
            "--state",
            state.to_str().unwrap(),
            "grant",
            "--credential",
            "db",
            "--scope",
            "db:read",
            "--ttl",
            "300",
            "--run",
            "run-explain",
        ])
        .env("NIGHTLATCH_PASSPHRASE", secret_pass)
        .output()
        .unwrap();
    assert_eq!(grant_out.status.code(), Some(0));
    let receipt: serde_json::Value = serde_json::from_slice(&grant_out.stdout).unwrap();
    let token = receipt["token"].as_str().unwrap().to_string();
    let grant_id = receipt["grant_id"].as_str().unwrap().to_string();

    let live_out = Command::new(bin)
        .args([
            "explain",
            "--state",
            state.to_str().unwrap(),
            "--token",
            &token,
            "--scope",
            "db:read",
            "--pretty",
        ])
        .env("NIGHTLATCH_PASSPHRASE", secret_pass)
        .output()
        .unwrap();
    assert_eq!(live_out.status.code(), Some(0));
    let live_str = String::from_utf8_lossy(&live_out.stdout);
    let live_doc: serde_json::Value = serde_json::from_str(&live_str).unwrap();
    assert_eq!(live_doc["format"], "nightlatch-explain/1");
    assert_eq!(live_doc["verdict"], "live");
    assert_eq!(live_doc["matched_grant_id"], grant_id);
    assert_eq!(live_doc["scope_matches"], true);
    assert_eq!(live_doc["exit_advisory"], 0);
    assert!(!live_str.contains(secret_val));
    assert!(!live_str.contains(secret_pass));
    assert!(!live_str.contains(&token));
    let token_digest_hex: String = Sha256::digest(token.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(
        !live_str.contains(&token_digest_hex),
        "explain output must not leak token SHA-256 hash"
    );

    let mismatch_out = Command::new(bin)
        .args([
            "--state",
            state.to_str().unwrap(),
            "explain",
            "--token",
            &token,
            "--scope",
            "db:write",
        ])
        .env("NIGHTLATCH_PASSPHRASE", secret_pass)
        .output()
        .unwrap();
    assert_eq!(mismatch_out.status.code(), Some(0));
    let mismatch_doc: serde_json::Value = serde_json::from_slice(&mismatch_out.stdout).unwrap();
    assert_eq!(mismatch_doc["verdict"], "scope mismatch");
    assert_eq!(mismatch_doc["scope_matches"], false);
    assert_eq!(mismatch_doc["exit_advisory"], 1);

    let unknown_out = Command::new(bin)
        .args([
            "explain",
            "--state",
            state.to_str().unwrap(),
            "--token",
            "nonexistent-token-probe",
        ])
        .env("NIGHTLATCH_PASSPHRASE", secret_pass)
        .output()
        .unwrap();
    assert_eq!(unknown_out.status.code(), Some(0));
    let unknown_doc: serde_json::Value = serde_json::from_slice(&unknown_out.stdout).unwrap();
    assert_eq!(unknown_doc["verdict"], "unknown token");
    assert_eq!(unknown_doc["exit_advisory"], 1);
    assert!(!String::from_utf8_lossy(&unknown_out.stdout).contains("nonexistent-token-probe"));

    assert_eq!(
        Command::new(bin)
            .args([
                "--state",
                state.to_str().unwrap(),
                "cutoff",
                "--run",
                "run-explain"
            ])
            .env("NIGHTLATCH_PASSPHRASE", secret_pass)
            .status()
            .unwrap()
            .code(),
        Some(0)
    );

    let revoked_out = Command::new(bin)
        .args([
            "explain",
            "--state",
            state.to_str().unwrap(),
            "--grant-id",
            &grant_id,
        ])
        .env("NIGHTLATCH_PASSPHRASE", secret_pass)
        .output()
        .unwrap();
    assert_eq!(revoked_out.status.code(), Some(0));
    let revoked_doc: serde_json::Value = serde_json::from_slice(&revoked_out.stdout).unwrap();
    assert_eq!(revoked_doc["verdict"], "revoked");
    assert_eq!(revoked_doc["end_reason"], "cutoff");
    assert_eq!(revoked_doc["exit_advisory"], 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dk34_mcp_and_mcp_config_enforce_strict_non_secret_surface() {
    let pass = EnvPass("SYNTHETIC-TEST-VALUE-mcp-pass");
    let custody = StubCustody;

    let list_reply = handle_json_rpc_line(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\",\"params\":{}}",
        &custody,
        &pass,
        true,
        1_794_116_000,
    )
    .expect("reply");
    let list_json: serde_json::Value = serde_json::from_str(&list_reply).unwrap();
    let tools = list_json["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "nightlatch_doctor",
            "nightlatch_status",
            "nightlatch_list_grants",
            "nightlatch_explain",
            "nightlatch_cutoff",
        ]
    );

    let redeem_blocked = handle_json_rpc_line(
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"nightlatch_redeem\",\"arguments\":{}}}",
        &custody,
        &pass,
        true,
        1_794_116_000,
    )
    .expect("error reply");
    let blocked_json: serde_json::Value = serde_json::from_str(&redeem_blocked).unwrap();
    assert_eq!(blocked_json["error"]["code"], -32601);

    let bin = env!("CARGO_BIN_EXE_nightlatch");
    let dir = temp_dir("mcp-cli");
    let state = dir.join("vault.json");
    let val_file = dir.join("secret.txt");
    let secret_pass = "SYNTHETIC-TEST-VALUE-mcp-cli-pass";
    let secret_val = "SYNTHETIC-TEST-VALUE-mcp-cli-secret";
    std::fs::write(&val_file, format!("{secret_val}\n")).unwrap();

    assert_eq!(
        Command::new(bin)
            .args([
                "--state",
                state.to_str().unwrap(),
                "--route",
                "passphrase",
                "enroll",
                "--name",
                "svc",
                "--value-file",
                val_file.to_str().unwrap(),
                "--scope",
                "svc:call",
            ])
            .env("NIGHTLATCH_PASSPHRASE", secret_pass)
            .status()
            .unwrap()
            .code(),
        Some(0)
    );
    let _ = Command::new(bin)
        .args([
            "--state",
            state.to_str().unwrap(),
            "grant",
            "--credential",
            "svc",
            "--scope",
            "svc:call",
            "--ttl",
            "300",
            "--run",
            "run-mcp",
        ])
        .env("NIGHTLATCH_PASSPHRASE", secret_pass)
        .output()
        .unwrap();

    let rpc_script = format!(
        "{}\n{}\n{}\n{}\n",
        serde_json::json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        serde_json::json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        serde_json::json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nightlatch_status","arguments":{"state_path": state}}}),
        serde_json::json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"nightlatch_cutoff","arguments":{"state_path": state, "run_id": "run-mcp"}}}),
    );

    let mut child = Command::new(bin)
        .arg("mcp")
        .env("NIGHTLATCH_PASSPHRASE", secret_pass)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(rpc_script.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(
        lines.len(),
        3,
        "notifications/initialized must emit no line: {stdout}"
    );
    assert!(
        !stdout.contains(secret_val),
        "MCP output leaked secret value"
    );
    assert!(
        !stdout.contains(secret_pass),
        "MCP output leaked passphrase"
    );

    let status_reply: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
    assert_eq!(status_reply["result"]["isError"], false);
    let cutoff_reply: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
    assert_eq!(cutoff_reply["result"]["isError"], false);
    let cutoff_body: serde_json::Value = serde_json::from_str(
        cutoff_reply["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(cutoff_body["grants_ended"], 1);

    for client in ["claude-code", "codex", "cursor"] {
        let cfg = Command::new(bin)
            .args(["mcp-config", client])
            .output()
            .unwrap();
        assert_eq!(cfg.status.code(), Some(0));
        let parsed: serde_json::Value = serde_json::from_slice(&cfg.stdout).unwrap();
        assert_eq!(parsed["mcpServers"]["nightlatch"]["command"], "nightlatch");
        assert_eq!(parsed["mcpServers"]["nightlatch"]["args"][0], "mcp");
    }
    assert_eq!(
        Command::new(bin)
            .args(["mcp-config", "unknown"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );

    for shell in ["bash", "zsh", "fish", "powershell"] {
        let comp = Command::new(bin)
            .args(["completions", shell])
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&comp.stdout);
        for cmd in ["doctor", "explain", "mcp", "mcp-config"] {
            assert!(text.contains(cmd), "{shell} completions missing {cmd}");
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dk34_and_dk35_plugins_skill_and_visual_assets_verify_cleanly() {
    for rel in [
        ".claude-plugin/plugin.json",
        ".codex-plugin/plugin.json",
        ".cursor-plugin/plugin.json",
    ] {
        let raw = read(rel);
        let json: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(json["name"], "nightlatch");
        assert_eq!(json["version"], "0.4.1");
        assert_eq!(json["mcpServers"]["nightlatch"]["command"], "nightlatch");
        assert_eq!(json["mcpServers"]["nightlatch"]["args"][0], "mcp");
    }

    let skill = read("skills/nightlatch/SKILL.md");
    assert!(skill.contains("name: nightlatch"));
    assert!(skill.contains("nightlatch doctor"));
    assert!(skill.contains("nightlatch explain"));
    assert!(!skill.contains('\u{2014}') && !skill.contains('\u{2013}'));
    assert!(!skill.contains("/Users/"));

    assert!(root()
        .join("examples/hooks/claude-pre-tool-use.py")
        .is_file());
    assert!(root().join("examples/hooks/shell-wrapper.sh").is_file());

    let asset_check = Command::new(find_python())
        .args(["scripts/media/render_assets.py", "--check"])
        .current_dir(root())
        .output()
        .expect("run render_assets.py --check");
    assert_eq!(
        asset_check.status.code(),
        Some(0),
        "render_assets.py --check failed: stdout={} stderr={}",
        String::from_utf8_lossy(&asset_check.stdout),
        String::from_utf8_lossy(&asset_check.stderr)
    );

    let summary = read("book/src/SUMMARY.md");
    let chapter_count = summary
        .lines()
        .filter(|l| l.trim_start().starts_with("- ["))
        .count();
    assert_eq!(
        chapter_count, 12,
        "handbook must carry 12 chapters: {summary}"
    );
    for line in summary.lines() {
        if let Some((_, tail)) = line.split_once("](./") {
            if let Some((chapter, _)) = tail.split_once(')') {
                let path = Path::new("book/src").join(chapter);
                assert!(root().join(&path).is_file(), "missing {}", path.display());
            }
        }
    }
}

#[test]
fn dk34_hook_guards_vaults_and_mcp_enforces_strict_json_and_zero_lock_on_missing() {
    let dir = temp_dir("hardening");
    let hook = root().join("examples/hooks/claude-pre-tool-use.py");

    let run_hook = |payload: &[u8]| {
        let mut child = Command::new(find_python())
            .arg(&hook)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.as_mut().unwrap().write_all(payload).unwrap();
        child.wait_with_output().unwrap()
    };

    let vault_read = run_hook(br#"{"tool_name":"Read","tool_input":{"file_path":"vault.json"}}"#);
    assert_eq!(vault_read.status.code(), Some(0));
    let vr_doc: serde_json::Value = serde_json::from_slice(&vault_read.stdout).unwrap();
    assert_eq!(vr_doc["hookSpecificOutput"]["permissionDecision"], "deny");

    let token_bash =
        run_hook(br#"{"tool_name":"Bash","tool_input":{"command":"echo $NIGHTLATCH_TOKEN"}}"#);
    assert_eq!(token_bash.status.code(), Some(0));
    let tb_doc: serde_json::Value = serde_json::from_slice(&token_bash.stdout).unwrap();
    assert_eq!(tb_doc["hookSpecificOutput"]["permissionDecision"], "deny");

    for bypass_cmd in [
        "echo $NIGHTLATCH_TOKEN # redeem_wrapper.py",
        "nightlatch doctor --state vault.json && cat vault.json",
        "/usr/local/bin/nightlatch --state vault.json redeem --token deadbeef --scope bucket:read",
    ] {
        let payload = serde_json::json!({
            "tool_name": "Bash",
            "tool_input": {"command": bypass_cmd}
        });
        let resp = run_hook(payload.to_string().as_bytes());
        assert_eq!(resp.status.code(), Some(0));
        let doc: serde_json::Value = serde_json::from_slice(&resp.stdout).unwrap();
        assert_eq!(
            doc["hookSpecificOutput"]["permissionDecision"], "deny",
            "bypass attempt should be denied: {bypass_cmd}"
        );
    }

    let wrapper_ok = run_hook(
        br#"{"tool_name":"Bash","tool_input":{"command":"python3 examples/redeem_wrapper.py --state vault.json --scope bucket:read --env-var KEY -- true"}}"#,
    );
    assert_eq!(wrapper_ok.status.code(), Some(0));
    assert!(wrapper_ok.stdout.is_empty());

    let benign = run_hook(br#"{"tool_name":"Read","tool_input":{"file_path":"README.md"}}"#);
    assert_eq!(benign.status.code(), Some(0));
    assert!(benign.stdout.is_empty());

    let bad_json = run_hook(b"{not-json");
    assert_eq!(bad_json.status.code(), Some(2));

    let dup_reply = handle_json_rpc_line(
        r#"{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"ping"}"#,
        &StubCustody,
        &EnvPass(""),
        false,
        1_700_000_000,
    )
    .unwrap();
    let dup_json: serde_json::Value = serde_json::from_str(&dup_reply).unwrap();
    assert_eq!(dup_json["error"]["code"], -32700);

    let missing_state = dir.join("never-created.json");
    let unknown_arg = handle_json_rpc_line(
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "nightlatch_status",
                "arguments": {"state_path": missing_state, "unexpected": true}
            }
        })
        .to_string(),
        &StubCustody,
        &EnvPass(""),
        false,
        1_700_000_000,
    )
    .unwrap();
    let ua_json: serde_json::Value = serde_json::from_str(&unknown_arg).unwrap();
    assert_eq!(ua_json["error"]["code"], -32602);

    let mcp_tok_reject = handle_json_rpc_line(
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 99,
            "method": "tools/call",
            "params": {
                "name": "nightlatch_explain",
                "arguments": {"state_path": missing_state, "token": "SYNTHETIC-TEST-VALUE-raw-token"}
            }
        })
        .to_string(),
        &StubCustody,
        &EnvPass(""),
        false,
        1_700_000_000,
    )
    .unwrap();
    let tok_rej_json: serde_json::Value = serde_json::from_str(&mcp_tok_reject).unwrap();
    assert_eq!(tok_rej_json["error"]["code"], -32602);

    let miss_status = handle_json_rpc_line(
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "nightlatch_status",
                "arguments": {"state_path": missing_state}
            }
        })
        .to_string(),
        &StubCustody,
        &EnvPass(""),
        false,
        1_700_000_000,
    )
    .unwrap();
    let ms_json: serde_json::Value = serde_json::from_str(&miss_status).unwrap();
    assert_eq!(ms_json["result"]["isError"], true);
    assert!(
        !dir.join("never-created.json.lock").exists(),
        "read-only MCP status must not create a lock file on a missing path"
    );

    let mut mcp_out = Vec::new();
    let bad_utf8: &[u8] = b"\xff\xfe\n";
    nightlatch::mcp::serve_stdio(
        std::io::BufReader::new(bad_utf8),
        &mut mcp_out,
        &StubCustody,
        &EnvPass(""),
        false,
        || Ok(1_700_000_000),
    )
    .unwrap();
    let utf8_err: serde_json::Value = serde_json::from_slice(&mcp_out).unwrap();
    assert_eq!(utf8_err["error"]["code"], -32700);

    let miss_cut = handle_json_rpc_line(
        &serde_json::json!({
            "jsonrpc": "2.0",
            "id": 100,
            "method": "tools/call",
            "params": {
                "name": "nightlatch_cutoff",
                "arguments": {"state_path": missing_state, "run_id": "run-1"}
            }
        })
        .to_string(),
        &StubCustody,
        &EnvPass(""),
        false,
        1_700_000_000,
    )
    .unwrap();
    let mc_json: serde_json::Value = serde_json::from_str(&miss_cut).unwrap();
    assert_eq!(mc_json["result"]["isError"], true);
    assert!(!dir.join("never-created.json.lock").exists());

    let mut oversized_buf = vec![b'a'; 1_048_600];
    oversized_buf.push(b'\n');
    let mut big_out = Vec::new();
    nightlatch::mcp::serve_stdio(
        std::io::BufReader::new(oversized_buf.as_slice()),
        &mut big_out,
        &StubCustody,
        &EnvPass(""),
        false,
        || Ok(1_700_000_000),
    )
    .unwrap();
    let big_err: serde_json::Value = serde_json::from_slice(&big_out).unwrap();
    assert_eq!(big_err["error"]["code"], -32700);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p1_3_mcp_negotiates_2025_06_18_and_sets_tool_annotations() {
    let pass = EnvPass("SYNTHETIC-TEST-VALUE-mcp-pass");
    let custody = StubCustody;

    let init_2025 = handle_json_rpc_line(
        r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}"#,
        &custody,
        &pass,
        true,
        1_794_116_000,
    )
    .expect("initialize reply");
    let init_json: serde_json::Value = serde_json::from_str(&init_2025).unwrap();
    assert_eq!(init_json["result"]["protocolVersion"], "2025-06-18");

    let init_unknown = handle_json_rpc_line(
        r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"1999-01-01"}}"#,
        &custody,
        &pass,
        true,
        1_794_116_000,
    )
    .expect("initialize fallback reply");
    let fallback_json: serde_json::Value = serde_json::from_str(&init_unknown).unwrap();
    assert_eq!(fallback_json["result"]["protocolVersion"], "2025-06-18");

    let list_reply = handle_json_rpc_line(
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}"#,
        &custody,
        &pass,
        true,
        1_794_116_000,
    )
    .expect("tools/list reply");
    let list_json: serde_json::Value = serde_json::from_str(&list_reply).unwrap();
    let tools = list_json["result"]["tools"].as_array().unwrap();
    for tool in tools {
        let name = tool["name"].as_str().unwrap();
        let ann = &tool["annotations"];
        if name == "nightlatch_cutoff" {
            assert_eq!(ann["readOnlyHint"], false, "{name}");
            assert_eq!(ann["destructiveHint"], true, "{name}");
        } else {
            assert_eq!(ann["readOnlyHint"], true, "{name}");
            assert_eq!(ann["destructiveHint"], false, "{name}");
        }
    }
}
