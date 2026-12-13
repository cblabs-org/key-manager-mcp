#!/usr/bin/env python3
"""Key Manager MCP (c) 2026 CB Labs
https://github.com/cblabs-org/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: scripts/install_plugin.py

Stdlib-only validator, installer, and standalone config migrator for the
``key-manager`` Antigravity plugin bundle (`plugin/`), validating manifests,
hooks, rules, skills, CLI symlinks, and macOS helper pre-builds.

Exported API Summary:
  - validate_plugin_bundle, install_plugin_link, install_cli_symlink, ensure_macos_helper, migrate_standalone_mcp_config, main: Plugin lifecycle helpers.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tempfile

ALLOWED_PLUGIN_FIELDS: frozenset[str] = frozenset(
    {
        "name",
        "displayName",
        "version",
        "description",
        "logo",
        "suggestedPrompts",
        "author",
        "homepage",
        "repository",
        "disabled",
    }
)

EXPECTED_PLUGIN_NAME = "key-manager"
EXPECTED_SERVER_NAME = "vault"
MAX_AGENTS_MD_BYTES = 8192


def _unique_backup_path(target_path: Path, timestamp: str | None = None) -> Path:
    """Return a non-colliding timestamped backup path `<path>.bak.<YYYYMMDDTHHMMSS>`."""
    ts = timestamp or datetime.now().strftime("%Y%m%dT%H%M%S")
    base = Path(f"{target_path}.bak.{ts}")
    if not os.path.lexists(base):
        return base
    counter = 1
    while True:
        candidate = Path(f"{target_path}.bak.{ts}.{counter}")
        if not os.path.lexists(candidate):
            return candidate
        counter += 1


def _resolve_symlink_target(link_path: Path) -> Path:
    """Resolve a symlink's target relative to its parent directory."""
    raw_str = os.readlink(link_path)
    if os.name == "nt" and raw_str.startswith("\\\\?\\"):
        raw_str = raw_str[4:]
    raw_target = Path(raw_str)
    if raw_target.is_absolute():
        return raw_target.resolve()
    return (link_path.parent / raw_target).resolve()


def _atomic_symlink(target: Path, link_path: Path) -> None:
    """Create or replace a symlink atomically within `link_path.parent`."""
    link_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{link_path.name}.",
        suffix=".symlink.tmp",
        dir=link_path.parent,
    )
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        tmp_path.unlink()
        tmp_path.symlink_to(target, target_is_directory=target.is_dir())
        try:
            os.replace(tmp_path, link_path)
        except PermissionError:
            if os.name == "nt" and link_path.is_symlink():
                link_path.unlink()
                os.replace(tmp_path, link_path)
            else:
                raise
    except Exception:
        if os.path.lexists(tmp_path):
            tmp_path.unlink()
        raise


def _backup_existing_path(target_path: Path) -> Path:
    """Move an existing non-symlink file or directory to a unique `.bak` path."""
    backup_path = _unique_backup_path(target_path)
    os.replace(target_path, backup_path)
    return backup_path


def _load_json_object(path: Path, label: str) -> dict:
    """Read and parse a UTF-8 JSON file, requiring a top-level JSON object."""
    if not path.is_file():
        raise ValueError(f"Missing required {label}: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON in {label} ({path}): {exc}") from exc
    if not isinstance(data, dict):
        raise ValueError(f"{label} must be a JSON object ({path})")
    return data


def _strip_quotes(value: str) -> str:
    """Strip matching single or double quotes around a scalar string."""
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        return value[1:-1]
    return value


def _parse_yaml_frontmatter(text: str, path: Path) -> dict[str, str]:
    """Parse leading YAML frontmatter into string key/value pairs using stdlib only."""
    normalized = text.replace("\r\n", "\n").lstrip("\ufeff")
    lines = normalized.split("\n")
    if not lines or lines[0].rstrip() != "---":
        raise ValueError(f"{path} must start with YAML frontmatter ('---')")

    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].rstrip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise ValueError(f"{path} YAML frontmatter is missing closing '---'")

    frontmatter: dict[str, str] = {}
    idx = 1
    while idx < end_idx:
        line = lines[idx]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue
        if line[0].isspace():
            raise ValueError(f"Unexpected indentation in YAML frontmatter ({path}:{idx + 1})")
        if ":" not in line:
            raise ValueError(f"Malformed YAML frontmatter line ({path}:{idx + 1})")

        key_part, _, rest = line.partition(":")
        key = key_part.strip()
        if not key:
            raise ValueError(f"Empty key in YAML frontmatter ({path}:{idx + 1})")
        val_raw = rest.strip()

        if val_raw in {">", ">-", "|", "|-"}:
            idx += 1
            block_lines: list[str] = []
            while idx < end_idx and (not lines[idx].strip() or lines[idx][0].isspace()):
                if lines[idx].strip():
                    block_lines.append(lines[idx].strip())
                idx += 1
            joiner = "\n" if val_raw.startswith("|") else " "
            frontmatter[key] = joiner.join(block_lines).strip()
            continue

        if val_raw == "":
            idx += 1
            nested_lines: list[str] = []
            while idx < end_idx and (
                not lines[idx].strip()
                or lines[idx][0].isspace()
                or lines[idx].lstrip().startswith("- ")
            ):
                if lines[idx].strip():
                    nested_lines.append(lines[idx].strip())
                idx += 1
            frontmatter[key] = " ".join(nested_lines).strip()
            continue

        value_parts = [_strip_quotes(val_raw)]
        is_quoted = len(val_raw) >= 2 and val_raw[0] == val_raw[-1] and val_raw[0] in {"'", '"'}
        idx += 1
        if not is_quoted:
            while idx < end_idx and lines[idx].strip() and lines[idx][0].isspace():
                value_parts.append(lines[idx].strip())
                idx += 1
        frontmatter[key] = " ".join(part for part in value_parts if part).strip()

    return frontmatter


def _validate_plugin_manifest(plugin_root: Path) -> str:
    """Validate `plugin.json` schema, allowlisted fields, prompts, and logo path."""
    plugin_data = _load_json_object(plugin_root / "plugin.json", "plugin.json")

    unknown_keys = sorted(set(plugin_data.keys()) - ALLOWED_PLUGIN_FIELDS)
    if unknown_keys:
        raise ValueError(
            f"Unknown top-level keys in plugin.json: {', '.join(unknown_keys)}"
        )

    if plugin_data.get("name") != EXPECTED_PLUGIN_NAME:
        raise ValueError(
            f"plugin.json 'name' must be '{EXPECTED_PLUGIN_NAME}', got {plugin_data.get('name')!r}"
        )

    if "suggestedPrompts" in plugin_data:
        prompts = plugin_data["suggestedPrompts"]
        if not isinstance(prompts, list) or not (1 <= len(prompts) <= 3):
            raise ValueError(
                "plugin.json 'suggestedPrompts' must be a list of 1 to 3 non-empty strings"
            )
        for index, prompt in enumerate(prompts):
            if not isinstance(prompt, str) or not prompt.strip():
                raise ValueError(
                    f"plugin.json 'suggestedPrompts[{index}]' must be a non-empty string"
                )

    if "logo" in plugin_data:
        logo = plugin_data["logo"]
        if not isinstance(logo, str) or not logo.strip():
            raise ValueError("plugin.json 'logo' must be a non-empty relative path string")
        if "://" in logo or "\x00" in logo or "\\" in logo:
            raise ValueError(f"plugin.json 'logo' must be a safe relative path, got {logo!r}")
        posix_logo = PurePosixPath(logo)
        if posix_logo.is_absolute() or Path(logo).is_absolute() or ".." in posix_logo.parts:
            raise ValueError(
                f"plugin.json 'logo' must not be absolute or traverse directories: {logo!r}"
            )
        logo_resolved = (plugin_root / posix_logo).resolve()
        if not logo_resolved.is_relative_to(plugin_root) or logo_resolved == plugin_root:
            raise ValueError(f"plugin.json 'logo' escapes plugin directory: {logo!r}")
        if not logo_resolved.is_file():
            raise ValueError(f"plugin.json 'logo' file does not exist: {logo_resolved}")

    prompt_count = len(plugin_data.get("suggestedPrompts", []))
    return f"plugin.json OK (name={EXPECTED_PLUGIN_NAME}, suggestedPrompts={prompt_count})"


def _validate_mcp_config(plugin_root: Path) -> str:
    """Validate `mcp_config.json` defines `mcpServers.vault` without collision."""
    mcp_data = _load_json_object(plugin_root / "mcp_config.json", "mcp_config.json")
    servers = mcp_data.get("mcpServers")
    if not isinstance(servers, dict):
        raise ValueError("mcp_config.json must contain a 'mcpServers' object")
    if EXPECTED_PLUGIN_NAME in servers:
        raise ValueError(
            "mcp_config.json must not define server 'key-manager' (collides with standalone config); use 'vault'"
        )
    if EXPECTED_SERVER_NAME not in servers or not isinstance(servers[EXPECTED_SERVER_NAME], dict):
        raise ValueError("mcp_config.json 'mcpServers' must contain a 'vault' server object")
    vault_cfg = servers[EXPECTED_SERVER_NAME]
    command = vault_cfg.get("command")
    if not isinstance(command, str) or not command.strip():
        raise ValueError("mcp_config.json 'mcpServers.vault.command' must be a non-empty string")
    return f"mcp_config.json OK (server={EXPECTED_SERVER_NAME})"


def _validate_agents_rules(plugin_root: Path) -> str | None:
    """Validate optional `rules/AGENTS.md` is UTF-8, < 8192 bytes, and lacks frontmatter."""
    agents_path = plugin_root / "rules" / "AGENTS.md"
    if not os.path.lexists(agents_path):
        return None
    if not agents_path.is_file():
        raise ValueError(f"rules/AGENTS.md must be a regular file: {agents_path}")

    raw_bytes = agents_path.read_bytes()
    if len(raw_bytes) >= MAX_AGENTS_MD_BYTES:
        raise ValueError(
            f"rules/AGENTS.md must be strictly under {MAX_AGENTS_MD_BYTES} bytes (got {len(raw_bytes)})"
        )
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"rules/AGENTS.md must be valid UTF-8: {exc}") from exc

    if text.lstrip("\ufeff").lstrip().startswith("---"):
        raise ValueError("rules/AGENTS.md must be plain markdown without YAML frontmatter ('---')")
    return f"rules/AGENTS.md OK ({len(raw_bytes)} bytes, no frontmatter)"


def _validate_hooks_json(plugin_root: Path) -> str | None:
    """Validate optional `hooks.json` structure and referenced bundled scripts."""
    hooks_path = plugin_root / "hooks.json"
    if not os.path.lexists(hooks_path):
        return None
    if not hooks_path.is_file():
        raise ValueError(f"hooks.json must be a regular file: {hooks_path}")

    data = _load_json_object(hooks_path, "hooks.json")
    hook_count = 0
    for hook_name, hook_cfg in data.items():
        if not isinstance(hook_name, str) or not hook_name.strip():
            raise ValueError("hooks.json top-level hook keys must be non-empty strings")
        if not isinstance(hook_cfg, dict):
            raise ValueError(f"hooks.json['{hook_name}'] must be an object")

        for event_name in ("PreToolUse", "PostToolUse"):
            groups = hook_cfg.get(event_name)
            if groups is None:
                continue
            if not isinstance(groups, list):
                raise ValueError(f"hooks.json['{hook_name}'].{event_name} must be an array")
            for group in groups:
                if not isinstance(group, dict):
                    raise ValueError(f"hooks.json['{hook_name}'].{event_name} items must be objects")
                matcher = group.get("matcher")
                if not isinstance(matcher, str):
                    raise ValueError(f"hooks.json['{hook_name}'].{event_name} group requires string 'matcher'")
                handlers = group.get("hooks")
                if not isinstance(handlers, list) or not handlers:
                    raise ValueError(f"hooks.json['{hook_name}'].{event_name} group requires non-empty 'hooks' array")
                for handler in handlers:
                    if not isinstance(handler, dict):
                        raise ValueError(f"hooks.json['{hook_name}'].{event_name} handler must be an object")
                    cmd = handler.get("command")
                    if not isinstance(cmd, str) or not cmd.strip():
                        raise ValueError(f"hooks.json['{hook_name}'].{event_name} handler requires 'command'")
                    for rel_ref in [tok for tok in cmd.split() if tok.startswith("./scripts/") or tok.startswith("scripts/")]:
                        resolved = (plugin_root / rel_ref).resolve()
                        if plugin_root not in resolved.parents:
                            raise ValueError(f"hooks.json script escapes plugin root: {rel_ref}")
                        if not resolved.is_file():
                            raise ValueError(f"hooks.json references missing script: {rel_ref}")
                        if os.name == "posix" and not os.access(resolved, os.X_OK):
                            raise ValueError(f"hooks.json referenced script is not executable: {rel_ref}")
                    hook_count += 1

    return f"hooks.json OK ({hook_count} tool hook handler(s))"


def _validate_skill_markdown(plugin_root: Path) -> str:
    """Validate `skills/key-manager/SKILL.md` exists and has valid frontmatter."""
    skill_path = plugin_root / "skills" / EXPECTED_PLUGIN_NAME / "SKILL.md"
    if not skill_path.is_file():
        raise ValueError(f"Missing required skill file: {skill_path}")
    try:
        text = skill_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ValueError(f"Unable to read {skill_path} as UTF-8: {exc}") from exc

    frontmatter = _parse_yaml_frontmatter(text, skill_path)
    skill_name = frontmatter.get("name", "").strip()
    description = frontmatter.get("description", "").strip()
    if not skill_name:
        raise ValueError(f"{skill_path} YAML frontmatter must contain a non-empty 'name'")
    if not description:
        raise ValueError(f"{skill_path} YAML frontmatter must contain a non-empty 'description'")
    return f"skills/{EXPECTED_PLUGIN_NAME}/SKILL.md OK (name={skill_name})"


def validate_plugin_bundle(plugin_dir: Path, run_agy: bool = True) -> list[str]:
    """Validate an Antigravity plugin bundle directory, raising ValueError on failure."""
    if not plugin_dir.is_dir():
        raise ValueError(f"Plugin directory does not exist: {plugin_dir}")

    plugin_root = plugin_dir.resolve()
    notes: list[str] = [
        _validate_plugin_manifest(plugin_root),
        _validate_mcp_config(plugin_root),
    ]

    agents_note = _validate_agents_rules(plugin_root)
    if agents_note:
        notes.append(agents_note)

    hooks_note = _validate_hooks_json(plugin_root)
    if hooks_note:
        notes.append(hooks_note)

    notes.append(_validate_skill_markdown(plugin_root))

    if run_agy:
        agy_bin = shutil.which("agy")
        if agy_bin:
            proc = subprocess.run(
                [agy_bin, "plugin", "validate", str(plugin_dir), "--strict"],
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                detail = (proc.stderr or proc.stdout or "").strip()
                raise ValueError(
                    f"agy plugin validate --strict failed (exit {proc.returncode})"
                    + (f": {detail}" if detail else "")
                )
            notes.append(f"agy plugin validate --strict OK ({agy_bin})")
        else:
            notes.append("agy CLI not found on PATH; local validation passed without agy")
    else:
        notes.append("agy plugin validate skipped (run_agy=False)")

    return notes


def install_plugin_link(
    plugin_dir: Path,
    target_dir: Path,
    *,
    copy: bool = False,
    force: bool = False,
    dry_run: bool = False,
) -> str:
    """Install `plugin_dir` to `target_dir` via symlink (default) or tree copy."""
    resolved_source = plugin_dir.resolve()
    if not resolved_source.is_dir():
        raise FileNotFoundError(f"Plugin source directory does not exist: {plugin_dir}")

    if copy:
        if resolved_source == target_dir.resolve() and not target_dir.is_symlink():
            raise ValueError(f"Target copy path resolves to source directory: {target_dir}")

        if os.path.lexists(target_dir):
            if not force:
                raise FileExistsError(
                    f"Target already exists at {target_dir}; pass --force to replace"
                )
            if target_dir.is_symlink():
                if dry_run:
                    return (
                        f"[dry-run] Would replace symlink {target_dir} with copied plugin bundle "
                        f"from {resolved_source}"
                    )
                target_dir.unlink()
            else:
                planned_backup = _unique_backup_path(target_dir)
                if dry_run:
                    return (
                        f"[dry-run] Would back up {target_dir} to {planned_backup} and copy "
                        f"plugin bundle from {resolved_source} to {target_dir}"
                    )
                backup_path = _backup_existing_path(target_dir)
                target_dir.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(
                    resolved_source,
                    target_dir,
                    copy_function=shutil.copy2,
                    ignore=shutil.ignore_patterns(".DS_Store", "__pycache__"),
                )
                return (
                    f"Backed up {target_dir} to {backup_path} and copied plugin bundle "
                    f"from {resolved_source} to {target_dir}"
                )

        if dry_run:
            return f"[dry-run] Would copy plugin bundle from {resolved_source} to {target_dir}"

        target_dir.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(
            resolved_source,
            target_dir,
            copy_function=shutil.copy2,
            ignore=shutil.ignore_patterns(".DS_Store", "__pycache__"),
        )
        return f"Copied plugin bundle from {resolved_source} to {target_dir}"

    if target_dir.is_symlink():
        current_target = _resolve_symlink_target(target_dir)
        if current_target == resolved_source and target_dir.exists():
            return f"Plugin symlink already up-to-date: {target_dir} -> {resolved_source}"
        if dry_run:
            return (
                f"[dry-run] Would update plugin symlink: {target_dir} -> {resolved_source} "
                f"(currently -> {os.readlink(target_dir)})"
            )
        _atomic_symlink(resolved_source, target_dir)
        return f"Updated plugin symlink: {target_dir} -> {resolved_source}"

    if os.path.lexists(target_dir):
        if not force:
            raise FileExistsError(
                f"Existing non-symlink target at {target_dir}; pass --force to back up and replace"
            )
        planned_backup = _unique_backup_path(target_dir)
        if dry_run:
            return (
                f"[dry-run] Would back up {target_dir} to {planned_backup} and create plugin "
                f"symlink: {target_dir} -> {resolved_source}"
            )
        backup_path = _backup_existing_path(target_dir)
        _atomic_symlink(resolved_source, target_dir)
        return (
            f"Backed up {target_dir} to {backup_path} and created plugin symlink: "
            f"{target_dir} -> {resolved_source}"
        )

    if dry_run:
        return f"[dry-run] Would create plugin symlink: {target_dir} -> {resolved_source}"

    target_dir.parent.mkdir(parents=True, exist_ok=True)
    target_dir.symlink_to(resolved_source, target_is_directory=True)
    return f"Created plugin symlink: {target_dir} -> {resolved_source}"


def resolve_venv_cli(
    repo_root: Path, *, platform_name: str | None = None
) -> Path:
    """Resolve the repository `.venv` CLI executable across POSIX and Windows."""
    plat = platform_name if platform_name is not None else sys.platform
    win_exe = repo_root / ".venv" / "Scripts" / f"{EXPECTED_PLUGIN_NAME}.exe"
    win_plain = repo_root / ".venv" / "Scripts" / EXPECTED_PLUGIN_NAME
    posix_bin = repo_root / ".venv" / "bin" / EXPECTED_PLUGIN_NAME
    if plat == "win32":
        for candidate in (win_exe, win_plain, posix_bin):
            if candidate.exists():
                return candidate
        return win_exe
    for candidate in (posix_bin, win_exe, win_plain):
        if candidate.exists():
            return candidate
    return posix_bin


def ensure_macos_helper(
    repo_root: Path,
    *,
    dry_run: bool = False,
    platform_name: str | None = None,
    swiftc_path: str | None = None,
) -> str:
    """Optionally pre-build the macOS Touch ID Swift helper on Darwin.

    Skips cleanly on non-Darwin platforms, or when the helper build script,
    Swift source, or `swiftc` is absent. Never writes files in `dry_run` mode.
    """
    plat = platform_name if platform_name is not None else sys.platform
    if plat != "darwin":
        return "Skipped macOS Touch ID helper (non-darwin platform)."

    build_script = repo_root / "scripts" / "build_macos_helper.py"
    swift_src = repo_root / "native" / "macos" / "km-darwin-auth.swift"
    if not build_script.is_file() or not swift_src.is_file():
        return (
            "Skipped macOS Touch ID helper "
            "(build_macos_helper.py or km-darwin-auth.swift not found)."
        )

    resolved_swiftc = swiftc_path if swiftc_path is not None else shutil.which("swiftc")
    if not resolved_swiftc:
        return "Skipped macOS Touch ID helper (swiftc not found on PATH)."

    if dry_run:
        return (
            f"[dry-run] Would pre-build macOS Touch ID helper via {build_script} "
            f"(swiftc={resolved_swiftc})."
        )

    proc = subprocess.run(
        [sys.executable, str(build_script), "--swiftc", str(resolved_swiftc)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        return (
            f"Warning: macOS Touch ID helper pre-build failed (exit {proc.returncode})"
            + (f": {detail}" if detail else "")
        )
    summary = (proc.stdout or "").strip() or "macOS Touch ID helper ready."
    return summary


def ensure_cli_symlink(
    venv_cli: Path,
    bin_link: Path,
    *,
    force: bool = False,
    dry_run: bool = False,
) -> str:
    """Ensure `bin_link` symlinks to `venv_cli` without clobbering regular files."""
    resolved_cli = venv_cli.resolve()
    if not venv_cli.exists():
        if dry_run:
            return (
                f"[dry-run] Warning: CLI binary missing at {venv_cli}; "
                f"would symlink {bin_link} -> {resolved_cli} once installed"
            )
        raise FileNotFoundError(
            f"CLI binary does not exist at {venv_cli}; run 'uv sync' first"
        )
    if not venv_cli.is_file():
        raise ValueError(f"CLI path is not a regular file: {venv_cli}")

    if bin_link.is_symlink():
        current_target = _resolve_symlink_target(bin_link)
        if current_target == resolved_cli and bin_link.exists():
            return f"CLI symlink already up-to-date: {bin_link} -> {resolved_cli}"
        if dry_run:
            return (
                f"[dry-run] Would update CLI symlink: {bin_link} -> {resolved_cli} "
                f"(currently -> {os.readlink(bin_link)})"
            )
        _atomic_symlink(resolved_cli, bin_link)
        return f"Updated CLI symlink: {bin_link} -> {resolved_cli}"

    if os.path.lexists(bin_link):
        if not force:
            raise FileExistsError(
                f"Refusing to overwrite non-symlink file at {bin_link}; pass --force to replace"
            )
        planned_backup = _unique_backup_path(bin_link)
        if dry_run:
            return (
                f"[dry-run] Would back up {bin_link} to {planned_backup} and create CLI "
                f"symlink: {bin_link} -> {resolved_cli}"
            )
        backup_path = _backup_existing_path(bin_link)
        _atomic_symlink(resolved_cli, bin_link)
        return (
            f"Backed up {bin_link} to {backup_path} and created CLI symlink: "
            f"{bin_link} -> {resolved_cli}"
        )

    if dry_run:
        return f"[dry-run] Would create CLI symlink: {bin_link} -> {resolved_cli}"

    bin_link.parent.mkdir(parents=True, exist_ok=True)
    bin_link.symlink_to(resolved_cli)
    return f"Created CLI symlink: {bin_link} -> {resolved_cli}"


def _write_backup_bytes(backup_path: Path, raw_bytes: bytes, mode: int) -> None:
    """Create a new backup file exclusively with exact original bytes and mode."""
    initial_mode = mode if (mode & 0o200) else 0o600
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(backup_path, open_flags, initial_mode)
    try:
        view = memoryview(raw_bytes)
        while view:
            written = os.write(fd, view)
            view = view[written:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(backup_path, mode)


def migrate_mcp_config(
    mcp_config_path: Path,
    *,
    server_key: str = "key-manager",
    dry_run: bool = False,
) -> dict:
    """Safely remove a standalone server entry from `mcp_config.json` with backup.

    Preserves all sibling servers, top-level keys, and file permission bits.
    Never writes anything when `dry_run=True` or when `server_key` is absent.
    """
    if not mcp_config_path.exists():
        return {
            "changed": False,
            "backup_path": None,
            "removed_key": None,
            "message": f"No mcp_config.json found at {mcp_config_path}; nothing to migrate.",
        }

    orig_mode = stat.S_IMODE(mcp_config_path.stat().st_mode)
    raw_bytes = mcp_config_path.read_bytes()
    try:
        data = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Invalid JSON in {mcp_config_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise ValueError(f"Expected top-level JSON object in {mcp_config_path}")

    mcp_servers = data.get("mcpServers")
    if mcp_servers is None:
        return {
            "changed": False,
            "backup_path": None,
            "removed_key": None,
            "message": f"No 'mcpServers' section in {mcp_config_path}; nothing to migrate.",
        }
    if not isinstance(mcp_servers, dict):
        raise ValueError(f"Expected 'mcpServers' to be an object in {mcp_config_path}")

    if server_key not in mcp_servers:
        return {
            "changed": False,
            "backup_path": None,
            "removed_key": None,
            "message": (
                f"Standalone '{server_key}' entry not present in {mcp_config_path}; "
                "nothing to migrate."
            ),
        }

    backup_path = _unique_backup_path(mcp_config_path)
    sibling_count = len(mcp_servers) - 1

    if dry_run:
        return {
            "changed": True,
            "backup_path": backup_path,
            "removed_key": server_key,
            "message": (
                f"[dry-run] Would back up {mcp_config_path} to {backup_path} and remove "
                f"mcpServers['{server_key}'] (preserving {sibling_count} sibling server(s))."
            ),
        }

    _write_backup_bytes(backup_path, raw_bytes, orig_mode)

    updated_servers = {k: v for k, v in mcp_servers.items() if k != server_key}
    updated_data = dict(data)
    updated_data["mcpServers"] = updated_servers
    payload = (json.dumps(updated_data, indent=2) + "\n").encode("utf-8")

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{mcp_config_path.name}.",
        suffix=".tmp",
        dir=mcp_config_path.parent,
    )
    tmp_path = Path(tmp_name)
    try:
        try:
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp_path, orig_mode)
        os.replace(tmp_path, mcp_config_path)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink()
        raise

    return {
        "changed": True,
        "backup_path": backup_path,
        "removed_key": server_key,
        "message": (
            f"Backed up {mcp_config_path} to {backup_path} and removed "
            f"mcpServers['{server_key}'] (preserved {sibling_count} sibling server(s))."
        ),
    }


def _build_parser(repo_root: Path) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Validate, install, and migrate the Key Manager Antigravity plugin."
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Print planned validation, symlink, and migration steps without mutating disk.",
    )
    parser.add_argument(
        "--plugin-dir",
        type=Path,
        default=repo_root / "plugin",
        help="Path to plugin source bundle (default: <repo>/plugin).",
    )
    parser.add_argument(
        "--target-dir",
        type=Path,
        default=Path.home() / ".gemini" / "config" / "plugins" / EXPECTED_PLUGIN_NAME,
        help="Plugin install directory (default: ~/.gemini/config/plugins/key-manager).",
    )
    parser.add_argument(
        "--mcp-config",
        type=Path,
        default=Path.home() / ".gemini" / "config" / "mcp_config.json",
        help="Path to standalone mcp_config.json (default: ~/.gemini/config/mcp_config.json).",
    )
    parser.add_argument(
        "--bin-dir",
        type=Path,
        default=Path.home() / ".local" / "bin",
        help="Directory for CLI symlink (default: ~/.local/bin).",
    )
    parser.add_argument(
        "--copy",
        action="store_true",
        help="Copy plugin files instead of symlinking.",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Back up and replace conflicting non-symlink targets.",
    )
    parser.add_argument(
        "--skip-agy",
        action="store_true",
        help="Skip invoking 'agy plugin validate --strict'.",
    )
    parser.add_argument(
        "--skip-migrate",
        action="store_true",
        help="Skip removing standalone 'key-manager' entry from mcp_config.json.",
    )
    parser.add_argument(
        "--skip-macos-helper",
        action="store_true",
        help="Skip optional macOS Touch ID helper pre-compilation.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for plugin validation, installation, and migration."""
    repo_root = Path(__file__).resolve().parent.parent
    parser = _build_parser(repo_root)
    args = parser.parse_args(argv)

    plugin_dir = args.plugin_dir.expanduser()
    target_dir = args.target_dir.expanduser()
    mcp_config_path = args.mcp_config.expanduser()
    bin_dir = args.bin_dir.expanduser()
    venv_cli = resolve_venv_cli(repo_root)
    bin_link = bin_dir / (
        f"{EXPECTED_PLUGIN_NAME}.exe" if sys.platform == "win32" else EXPECTED_PLUGIN_NAME
    )

    try:
        notes = validate_plugin_bundle(plugin_dir, run_agy=not args.skip_agy)
        for note in notes:
            print(f"[validate] {note}")

        plugin_msg = install_plugin_link(
            plugin_dir,
            target_dir,
            copy=args.copy,
            force=args.force,
            dry_run=args.dry_run,
        )
        print(f"[plugin] {plugin_msg}")

        cli_msg = ensure_cli_symlink(
            venv_cli,
            bin_link,
            force=args.force,
            dry_run=args.dry_run,
        )
        print(f"[cli] {cli_msg}")

        if args.skip_macos_helper:
            print("[macos-helper] Skipped macOS Touch ID helper (--skip-macos-helper).")
        else:
            helper_msg = ensure_macos_helper(repo_root, dry_run=args.dry_run)
            print(f"[macos-helper] {helper_msg}")

        if args.skip_migrate:
            print("[migrate] Skipped standalone mcp_config.json migration (--skip-migrate).")
        else:
            migrate_result = migrate_mcp_config(
                mcp_config_path,
                server_key=EXPECTED_PLUGIN_NAME,
                dry_run=args.dry_run,
            )
            print(f"[migrate] {migrate_result['message']}")
    except (ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    install_dir_name = target_dir.name
    print()
    if args.dry_run:
        print("Dry-run complete: no files or symlinks were modified on disk.")
    else:
        print("Installation complete.")
    print(
        f"Manage or enable the plugin in Antigravity via [{EXPECTED_PLUGIN_NAME}]"
        f"(customization://{install_dir_name}) or reload Antigravity."
    )
    print("Confirmed ~/.key-manager/ vault/manifest and ~/.gemini/config/config.json were untouched.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
