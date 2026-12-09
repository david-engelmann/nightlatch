#!/usr/bin/env python3
"""Claude Code PreToolUse hook guarding nightlatch vault files and secret env leakage.

Reads a JSON hook payload on stdin, fails closed (exit 2) on invalid JSON or
non-object payloads, inspects shell command segments independently, and denies
tool calls that attempt to read/modify raw vault files, inspect NIGHTLATCH_*
secret environment variables, or invoke bare `nightlatch ... redeem` outside
`examples/redeem_wrapper.py`.
"""

from __future__ import annotations

import json
import re
import sys

PROTECTED_ENV_RE = re.compile(r"\bNIGHTLATCH_(TOKEN|PASSPHRASE|NEW_PASSPHRASE)\b")
BARE_REDEEM_RE = re.compile(r"(^|\s)(?:\S*/)?nightlatch\b[^;&|\n]*\bredeem\b")
VAULT_FILE_RE = re.compile(r"(vault\.json|\.nightlatch|nightlatch-envelope)", re.IGNORECASE)
SAFE_READONLY_CMD_RE = re.compile(
    r"^\s*(?:\S*/)?nightlatch\b[^#\n]*\b(doctor|explain|status|cutoff|audit|grant|mcp|mcp-config|completions)\b"
)
SAFE_WRAPPER_SEG_RE = re.compile(
    r"^\s*(?:(?:NIGHTLATCH_(?:TOKEN|PASSPHRASE|NEW_PASSPHRASE)=\S+\s+)*)"
    r"python3?\s+(?:\S*/)?examples/redeem_wrapper\.py\b"
)
SEGMENT_SPLIT_RE = re.compile(r"\s*(?:&&|\|\||[;|\n])\s*")


def deny(reason: str) -> int:
    payload = {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": reason,
        }
    }
    sys.stdout.write(json.dumps(payload) + "\n")
    return 0


def _strip_shell_comment(segment: str) -> str:
    # Strip trailing unquoted `# ...` so comment spoofs cannot whitelist a command.
    in_single = False
    in_double = False
    for idx, ch in enumerate(segment):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double and (idx == 0 or segment[idx - 1].isspace()):
            return segment[:idx].strip()
    return segment.strip()


def evaluate_hook_event(event: object) -> str | None:
    if not isinstance(event, dict):
        raise ValueError("hook payload must be a JSON object")

    tool_name = str(event.get("tool_name", "")).strip()
    tool_input = event.get("tool_input")
    if tool_input is None:
        tool_input = {}
    if not isinstance(tool_input, dict):
        raise ValueError("tool_input must be a JSON object")

    if tool_name in {"Read", "Edit", "MultiEdit", "Write"}:
        path = str(tool_input.get("file_path") or tool_input.get("path") or "")
        if VAULT_FILE_RE.search(path):
            return "direct Read/Write on nightlatch vault files is blocked; use nightlatch doctor, explain, or MCP tools"
        return None

    if tool_name in {"Grep", "Glob"}:
        target = f"{tool_input.get('path', '')} {tool_input.get('pattern', '')}"
        if VAULT_FILE_RE.search(target):
            return "searching raw nightlatch vault files is blocked"
        return None

    if tool_name == "Bash":
        command = str(event.get("tool_input", {}).get("command") or "")
        for raw_seg in SEGMENT_SPLIT_RE.split(command):
            seg = _strip_shell_comment(raw_seg)
            if not seg:
                continue
            is_wrapper = bool(SAFE_WRAPPER_SEG_RE.match(seg))
            if PROTECTED_ENV_RE.search(seg) and not is_wrapper:
                return "exposing NIGHTLATCH_TOKEN or passphrase environment variables in shell output is blocked"
            if BARE_REDEEM_RE.search(seg) and not is_wrapper:
                return "bare nightlatch redeem in agent shell is blocked; use examples/redeem_wrapper.py for zero-leak injection"
            if VAULT_FILE_RE.search(seg) and not is_wrapper and not SAFE_READONLY_CMD_RE.match(seg):
                return "direct shell access to raw nightlatch vault files is blocked; use nightlatch doctor, explain, or redeem_wrapper.py"

    return None


def main() -> int:
    raw = sys.stdin.read()
    try:
        event = json.loads(raw)
        reason = evaluate_hook_event(event)
    except Exception as exc:
        sys.stderr.write(f"error: malformed Claude PreToolUse payload ({exc})\n")
        return 2

    if reason is not None:
        return deny(reason)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
