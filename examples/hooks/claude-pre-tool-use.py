#!/usr/bin/env python3
"""Claude Code PreToolUse / harness wrapper gating child commands via nightlatch.

Reads a JSON hook event on stdin, redeems one short-lived scoped grant via
nightlatch into a child subprocess environment variable, strips all broker
variables (`NIGHTLATCH_TOKEN`, `NIGHTLATCH_PASSPHRASE`), and exits cleanly.
"""

from __future__ import annotations

import os
import subprocess
import sys


def run_with_scoped_secret(
    state_path: str,
    scope: str,
    env_var: str,
    cmd: list[str],
    nightlatch_bin: str = "nightlatch",
) -> int:
    token = os.environ.get("NIGHTLATCH_TOKEN")
    if not token:
        print("error: NIGHTLATCH_TOKEN must be set before invoking hook", file=sys.stderr)
        return 2

    redeemed = subprocess.run(
        [nightlatch_bin, "--state", state_path, "redeem", "--token", token, "--scope", scope],
        capture_output=True,
        text=True,
        check=False,
    )
    if redeemed.returncode != 0:
        sys.stderr.write(redeemed.stderr or "error: redeem refused\n")
        return 1

    secret_value = redeemed.stdout.rstrip("\r\n")
    child_env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("NIGHTLATCH_")
    }
    child_env[env_var] = secret_value
    proc = subprocess.run(cmd, env=child_env, check=False)
    return proc.returncode


if __name__ == "__main__":
    if len(sys.argv) < 5:
        print(
            "usage: claude-pre-tool-use.py <state_path> <scope> <env_var> <cmd>...",
            file=sys.stderr,
        )
        sys.exit(2)
    sys.exit(run_with_scoped_secret(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]))
