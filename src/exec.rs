//! Process isolation (`PR_SET_DUMPABLE=0`) and scoped child execution, DK-36 and DK-38.

use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::Error;

/// On Linux, clear dumpable attribute so same-user children cannot read `/proc/$PPID/environ` or `mem`.
pub fn disable_dumpable() -> Result<(), Error> {
    #[cfg(target_os = "linux")]
    {
        let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        if rc != 0 {
            return Err(Error::Permission(
                "failed to clear process dumpability via PR_SET_DUMPABLE".to_string(),
            ));
        }
    }
    Ok(())
}

/// Spawn `command` with only `env_var` holding `secret`, scrubbing broker/Doppler env vars and zeroizing immediately.
pub fn run_child_with_secret(
    env_var: &str,
    secret: Zeroizing<String>,
    command: &[String],
) -> Result<i32, Error> {
    if env_var.is_empty()
        || env_var.contains('=')
        || env_var == "DOPPLER_TOKEN"
        || env_var.starts_with("NIGHTLATCH_")
    {
        return Err(Error::Caller(format!(
            "target env variable {env_var} is invalid or reserved"
        )));
    }
    if command.is_empty() {
        return Err(Error::Caller(
            "exec requires a child command after --".to_string(),
        ));
    }

    disable_dumpable()?;

    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    for (key, _) in std::env::vars_os() {
        let key_lossy = key.to_string_lossy();
        if key_lossy == "DOPPLER_TOKEN" || key_lossy.starts_with("NIGHTLATCH_") {
            cmd.env_remove(&key);
        }
    }
    cmd.env(env_var, &*secret);

    let mut child = cmd.spawn().map_err(|err| {
        Error::Io(std::io::Error::new(
            err.kind(),
            format!("failed to spawn child command {}, {err}", command[0]),
        ))
    })?;
    drop(secret);
    drop(cmd);

    let status = child.wait()?;
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(code) = status.code() {
            return Ok(code);
        }
        if let Some(sig) = status.signal() {
            return Ok(128 + sig);
        }
        Ok(1)
    }
    #[cfg(not(unix))]
    {
        Ok(status.code().unwrap_or(1))
    }
}
