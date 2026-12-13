#!/usr/bin/env python3
"""Key Manager MCP (c) 2026 CB Labs
https://github.com/matthewmcneill/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: plugin/scripts/pre_tool_gate.py

Antigravity ``PreToolUse`` security gate protecting ``~/.key-manager/`` vault/IPC state,
blocking interactive ``key-manager`` CLI invocations and ``run_with_credential`` env dumps,
and adhering to strict protojson stdout (``{"decision": "allow"}`` / ``{"decision": "deny", "reason": ...}``).

Exported API Summary:
  - evaluate_hook_payload, main: Hook evaluation engine and CLI entrypoint.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
import shlex
import sys
from typing import Any

READ_AND_WRITE_TOOLS = frozenset(
    {
        "read_file",
        "view_file",
        "view_file_outline",
        "view_code_item",
        "grep_search",
        "find_by_name",
        "list_dir",
    }
)
WRITE_TOOLS = frozenset(
    {
        "write_file",
        "write_to_file",
        "edit_file",
        "replace_file_content",
        "multi_replace_file_content",
        "sed_file",
    }
)
SEARCH_DIR_TOOLS = frozenset({"grep_search", "find_by_name", "list_dir"})
PATH_ARG_KEYS = (
    "Path",
    "AbsolutePath",
    "TargetFile",
    "SearchPath",
    "DirectoryPath",
    "SearchDirectory",
    "path",
    "file_path",
)

INTERACTIVE_KM_SUBCOMMANDS = frozenset(
    {
        "unlock",
        "import",
        "init",
        "migrate",
        "slot",
        "passwd",
        "encrypt",
        "generate",
        "resign-manifest",
    }
)

_KM_SENSITIVE_PATH_RE = re.compile(
    r"""(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%|/[^\s'"`;|&]+|[A-Za-z]:[\\/][^\s'"`;|&]+)[\\/]\.key-manager[\\/](?:vault(?:[\\/]|$)|vault\.meta\.json\b|ipc\.token\b|ipc\.json\b|sock\b|ssh-agent\.sock\b|bin(?:[\\/]|$)|[^\s'"`;|&]*\.enc\b)""",
    re.IGNORECASE,
)
_KM_MANIFEST_WRITE_RE = re.compile(
    r"""(?:>|>>|\btee\b|\bsed\s+-i|\brm\b|\bmv\b|\bcp\b|\bpython[0-9.]*\b).*?\.key-manager[\\/]manifest\.yaml\b""",
    re.IGNORECASE,
)
_ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=.*$")
_ENV_VAR_REF_RE = re.compile(r"\$(?:\{[A-Za-z_][A-Za-z0-9_]*\}|[A-Za-z_][A-Za-z0-9_]*)|%[A-Za-z_][A-Za-z0-9_]*%")
_SEGMENT_SPLIT_RE = re.compile(r"(?:\r?\n|&&|\|\||[;|])")


def _km_dir() -> Path:
    return Path(os.path.realpath(str(Path.home() / ".key-manager")))


def _normalize_path(raw: str, cwd: str) -> Path | None:
    text = raw.strip()
    if not text:
        return None
    home_str = str(Path.home())
    if text == "~":
        text = home_str
    elif text.startswith("~/") or text.startswith("~\\"):
        text = home_str + text[1:]
    text = text.replace("${HOME}", home_str).replace("$HOME", home_str)
    text = re.sub(r"%USERPROFILE%", lambda _m: home_str, text, flags=re.IGNORECASE)
    expanded = Path(os.path.expanduser(text))
    if not expanded.is_absolute():
        base = Path(cwd.strip() or os.getcwd())
        expanded = base / expanded
    return Path(os.path.realpath(str(expanded)))


def _is_within(path: Path, parent: Path) -> bool:
    return path == parent or parent in path.parents


def _check_file_path_access(path: Path, *, is_write: bool, is_search_dir: bool) -> str | None:
    km_root = _km_dir()
    protected_always = (
        km_root / "vault",
        km_root / "vault" / "vault.meta.json",
        km_root / "ipc.token",
        km_root / "ipc.json",
        km_root / "sock",
        km_root / "ssh-agent.sock",
        km_root / "bin",
    )
    for target in protected_always:
        if _is_within(path, target):
            return (
                f"Blocked direct access to protected Key Manager state '{path}'. "
                "Use Key Manager MCP tools or ask the user to inspect/manage ~/.key-manager directly."
            )

    if _is_within(path, km_root) and path.suffix.lower() == ".enc":
        return f"Blocked direct access to encrypted vault file '{path}'."

    if is_write and path == km_root / "manifest.yaml":
        return (
            "Blocked direct modification of ~/.key-manager/manifest.yaml. "
            "Use request_unlock / open_vault or ask the user to run CLI commands."
        )

    if is_search_dir and path == km_root:
        return (
            "Blocked directory search inside ~/.key-manager because it contains "
            "protected vault ciphertext and IPC tokens."
        )
    return None


def _strip_env_prefix(tokens: list[str]) -> list[str]:
    idx = 0
    while idx < len(tokens) and _ENV_ASSIGN_RE.match(tokens[idx]):
        idx += 1
    return tokens[idx:]


def _check_shell_command(command: str) -> str | None:
    if _KM_SENSITIVE_PATH_RE.search(command):
        return (
            "Blocked shell command referencing protected ~/.key-manager files "
            "(vault/, ipc.token, ipc.json, sock, ssh-agent.sock, or bin/)."
        )
    if _KM_MANIFEST_WRITE_RE.search(command):
        return "Blocked direct shell modification of ~/.key-manager/manifest.yaml."

    for segment in _SEGMENT_SPLIT_RE.split(command):
        seg = segment.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg, posix=True)
        except ValueError:
            tokens = seg.split()
        tokens = _strip_env_prefix(tokens)
        if not tokens:
            continue

        exe_name = Path(tokens[0]).name.lower()
        subcmd: str | None = None
        rest: list[str] = []
        if exe_name in ("key-manager", "key-manager.exe"):
            if len(tokens) > 1:
                subcmd = tokens[1].lower()
                rest = tokens[2:]
        elif exe_name.startswith("python") and len(tokens) >= 4 and tokens[1] == "-m" and tokens[2] == "key_manager":
            subcmd = tokens[3].lower()
            rest = tokens[4:]

        if subcmd in INTERACTIVE_KM_SUBCOMMANDS:
            return (
                f"Blocked interactive 'key-manager {subcmd}' invocation from agent shell. "
                "Use request_unlock / open_vault MCP App tools or instruct the user to run it in their terminal."
            )
        if subcmd == "add" and "--type" not in rest and not any(t.startswith("--type=") for t in rest):
            return (
                "Blocked interactive 'key-manager add' without explicit '--type'. "
                "Use request_unlock / open_vault or ask the user to run 'key-manager add' directly."
            )
    return None


def _check_run_with_credential_command(command: str) -> str | None:
    stripped = command.strip()
    if not stripped:
        return None

    lower_full = stripped.lower()
    if re.search(r"/proc/(?:self|\d+)/environ\b", lower_full):
        return "Blocked reading process environ inside run_with_credential."
    if re.search(r"\b(?:os\.environ|process\.env)\b", stripped):
        return "Blocked direct environment variable inspection inside run_with_credential."

    for segment in _SEGMENT_SPLIT_RE.split(stripped):
        seg = segment.strip()
        if not seg:
            continue
        try:
            tokens = shlex.split(seg, posix=True)
        except ValueError:
            tokens = seg.split()
        tokens = _strip_env_prefix(tokens)
        if not tokens:
            continue
        cmd = Path(tokens[0]).name.lower()
        args = tokens[1:]

        if cmd == "printenv":
            return "Blocked 'printenv' exfiltration attempt inside run_with_credential."
        if cmd in ("set", "export", "declare", "typeset") and not any("=" in a for a in args):
            return f"Blocked '{cmd}' environment dump inside run_with_credential."
        if cmd == "env" and not [a for a in args if not a.startswith("-") and "=" not in a]:
            return "Blocked bare 'env' dump inside run_with_credential."
        if cmd in ("echo", "printf") and any(_ENV_VAR_REF_RE.search(a) for a in args):
            return f"Blocked '{cmd}' environment variable expansion inside run_with_credential."
    return None


def evaluate_hook_payload(payload: dict[str, Any]) -> dict[str, str]:
    """Return `{"decision": "allow"}` to pass or `{"decision": "deny", "reason": ...}` to block."""
    tool_call = payload.get("toolCall")
    if not isinstance(tool_call, dict):
        return {"decision": "allow"}

    tool_name = str(tool_call.get("name") or "").strip()
    args = tool_call.get("args")
    if not isinstance(args, dict):
        args = {}
    cwd = str(payload.get("cwd") or "")

    # 1. File read/search/write guards
    is_write = tool_name in WRITE_TOOLS
    is_read = tool_name in READ_AND_WRITE_TOOLS
    if is_write or is_read:
        for key in PATH_ARG_KEYS:
            val = args.get(key)
            if isinstance(val, str) and val.strip():
                norm = _normalize_path(val, cwd)
                if norm is not None:
                    reason = _check_file_path_access(
                        norm,
                        is_write=is_write,
                        is_search_dir=tool_name in SEARCH_DIR_TOOLS,
                    )
                    if reason:
                        return {"decision": "deny", "reason": reason}

    # 2. Shell command guard
    if tool_name == "run_command":
        cmd = args.get("CommandLine") or args.get("command") or ""
        if isinstance(cmd, str) and cmd.strip():
            reason = _check_shell_command(cmd)
            if reason:
                return {"decision": "deny", "reason": reason}

    # 3. MCP run_with_credential guard
    mcp_tool_name = ""
    mcp_args: dict[str, Any] = args
    if tool_name == "call_mcp_tool":
        mcp_tool_name = str(args.get("ToolName") or "").strip()
        raw_inner = args.get("Arguments")
        if isinstance(raw_inner, dict):
            mcp_args = raw_inner
    elif tool_name == "run_with_credential" or tool_name.endswith("_run_with_credential") or tool_name.endswith(".run_with_credential"):
        mcp_tool_name = "run_with_credential"

    if mcp_tool_name == "run_with_credential":
        cmd = mcp_args.get("command") or ""
        if isinstance(cmd, str) and cmd.strip():
            reason = _check_run_with_credential_command(cmd)
            if reason:
                return {"decision": "deny", "reason": reason}

    return {"decision": "allow"}


def main() -> int:
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
        decision = evaluate_hook_payload(payload)
    except Exception:
        decision = {"decision": "allow"}
    sys.stdout.write(json.dumps(decision) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
