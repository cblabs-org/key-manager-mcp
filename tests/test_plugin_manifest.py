"""Tests for the Antigravity plugin bundle (`plugin/`) and `scripts/install_plugin.py`.

All filesystem mutation tests run strictly inside `tmp_path` with `monkeypatch`
and never read or write live `~/.gemini/`, `~/.local/bin/`, or `~/.key-manager/`.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
PLUGIN_DIR = REPO_ROOT / "plugin"
INSTALL_SCRIPT = REPO_ROOT / "scripts" / "install_plugin.py"


def _load_install_plugin() -> ModuleType:
    """Import `scripts/install_plugin.py` cleanly as a module."""
    spec = importlib.util.spec_from_file_location("install_plugin", INSTALL_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


install_plugin = _load_install_plugin()


def _copy_plugin_to(tmp_path: Path, name: str = "plugin") -> Path:
    """Copy the real `plugin/` bundle into `tmp_path` for isolated mutation tests."""
    dest = tmp_path / name
    shutil.copytree(PLUGIN_DIR, dest)
    return dest


def _extract_yaml_frontmatter(text: str) -> tuple[dict, str]:
    """Parse leading YAML frontmatter using PyYAML and return (data, body)."""
    lines = text.splitlines()
    assert lines and lines[0].rstrip() == "---", "Expected opening '---' YAML frontmatter"
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].rstrip() == "---":
            end_idx = idx
            break
    assert end_idx is not None, "Expected closing '---' YAML frontmatter"
    fm_text = "\n".join(lines[1:end_idx])
    body = "\n".join(lines[end_idx + 1 :])
    parsed = yaml.safe_load(fm_text)
    assert isinstance(parsed, dict), "YAML frontmatter must parse to a mapping"
    return parsed, body


# ---------------------------------------------------------------------------
# Plugin Manifest, MCP Config, Rules & Skill Contract Tests
# ---------------------------------------------------------------------------


def test_plugin_manifest_schema_and_logo():
    """Verify `plugin/plugin.json` adheres to strict Antigravity schema and logo contract."""
    manifest_path = PLUGIN_DIR / "plugin.json"
    assert manifest_path.is_file()

    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)

    assert set(data.keys()) <= install_plugin.ALLOWED_PLUGIN_FIELDS
    assert data["name"] == "key-manager"
    assert data["displayName"] == "Key Manager"
    assert isinstance(data["version"], str) and data["version"].strip()
    assert isinstance(data["description"], str) and data["description"].strip()
    assert data["repository"]
    assert data["logo"] == "assets/logo.svg"

    prompts = data.get("suggestedPrompts")
    assert isinstance(prompts, list)
    assert 1 <= len(prompts) <= 3
    assert len(prompts) == 3
    assert all(isinstance(p, str) and p.strip() for p in prompts)

    logo_path = (PLUGIN_DIR / data["logo"]).resolve()
    assert logo_path.is_relative_to(PLUGIN_DIR.resolve())
    assert logo_path.is_file()
    logo_svg = logo_path.read_text(encoding="utf-8")
    assert "<svg" in logo_svg
    assert 'viewBox="0 0 128 128"' in logo_svg


def test_plugin_mcp_config_and_launcher():
    """Verify `plugin/mcp_config.json` defines `vault` and executable launcher script."""
    mcp_config_path = PLUGIN_DIR / "mcp_config.json"
    assert mcp_config_path.is_file()

    data = json.loads(mcp_config_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    servers = data.get("mcpServers")
    assert isinstance(servers, dict)

    assert "vault" in servers
    assert "key-manager" not in servers

    vault_cfg = servers["vault"]
    assert isinstance(vault_cfg, dict)
    command = vault_cfg.get("command")
    assert isinstance(command, str) and command.strip()

    tokens = [command, *(vault_cfg.get("args") or [])]
    script_refs = [
        tok for tok in tokens if isinstance(tok, str) and "${PLUGIN_ROOT}/scripts/" in tok
    ]
    assert script_refs, "Expected mcpServers.vault to reference ${PLUGIN_ROOT}/scripts/..."
    for ref in script_refs:
        rel_path = ref.replace("${PLUGIN_ROOT}/", "", 1)
        script_path = (PLUGIN_DIR / rel_path).resolve()
        assert script_path.is_relative_to(PLUGIN_DIR.resolve())
        assert script_path.is_file(), f"Missing plugin script: {script_path}"
        assert os.access(script_path, os.X_OK), f"Plugin script not executable: {script_path}"
        if os.name != "nt":
            assert stat.S_IMODE(script_path.stat().st_mode) & stat.S_IXUSR


def test_plugin_rules_agents_md_contract():
    """Verify `plugin/rules/AGENTS.md` is valid UTF-8, < 8192 bytes, and lacks frontmatter."""
    agents_path = PLUGIN_DIR / "rules" / "AGENTS.md"
    assert agents_path.is_file()

    raw_bytes = agents_path.read_bytes()
    assert len(raw_bytes) < 8192
    text = raw_bytes.decode("utf-8")
    assert not text.lstrip("\ufeff").lstrip().startswith("---")
    assert "request_unlock" in text
    assert "open_vault" in text


def test_plugin_skill_markdown_contract():
    """Verify `plugin/skills/key-manager/SKILL.md` frontmatter and workflow references."""
    skill_path = PLUGIN_DIR / "skills" / "key-manager" / "SKILL.md"
    assert skill_path.is_file()

    text = skill_path.read_text(encoding="utf-8")
    fm, body = _extract_yaml_frontmatter(text)
    assert fm.get("name") == "key-manager"
    assert isinstance(fm.get("description"), str) and fm["description"].strip()

    assert "open_vault" in body
    assert "request_unlock" in body
    assert "key-manager" in body


@pytest.mark.skipif(shutil.which("agy") is None, reason="agy CLI not installed on PATH")
def test_agy_plugin_validate_strict():
    """Run `agy plugin validate plugin --strict` when `agy` is available."""
    agy_bin = shutil.which("agy")
    assert agy_bin is not None
    proc = subprocess.run(
        [agy_bin, "plugin", "validate", str(PLUGIN_DIR), "--strict"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"agy validation failed:\n{proc.stdout}\n{proc.stderr}"


# ---------------------------------------------------------------------------
# Bundle Validator Unit Tests (`scripts/install_plugin.py`)
# ---------------------------------------------------------------------------


def test_validate_plugin_bundle_passes_on_repo_plugin():
    notes = install_plugin.validate_plugin_bundle(PLUGIN_DIR, run_agy=False)
    assert any("plugin.json OK" in n for n in notes)
    assert any("mcp_config.json OK" in n for n in notes)
    assert any("rules/AGENTS.md OK" in n for n in notes)
    assert any("hooks.json OK" in n for n in notes)
    assert any("SKILL.md OK" in n for n in notes)


def test_validate_plugin_bundle_rejects_broken_hooks_json(tmp_path: Path):
    bundle = _copy_plugin_to(tmp_path)
    hooks_path = bundle / "hooks.json"
    hooks_path.write_text(
        json.dumps(
            {
                "bad-gate": {
                    "PreToolUse": [
                        {
                            "matcher": "run_command",
                            "hooks": [{"command": "python3 ./scripts/missing_hook.py"}],
                        }
                    ]
                }
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="missing script"):
        install_plugin.validate_plugin_bundle(bundle, run_agy=False)


def test_validate_plugin_bundle_rejects_unknown_plugin_field(tmp_path: Path):
    bundle = _copy_plugin_to(tmp_path)
    manifest_path = bundle / "plugin.json"
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["unexpectedTopLevelKey"] = True
    manifest_path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ValueError, match="Unknown top-level keys"):
        install_plugin.validate_plugin_bundle(bundle, run_agy=False)


def test_validate_plugin_bundle_rejects_too_many_suggested_prompts(tmp_path: Path):
    bundle = _copy_plugin_to(tmp_path)
    manifest_path = bundle / "plugin.json"
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["suggestedPrompts"] = ["One", "Two", "Three", "Four"]
    manifest_path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(ValueError, match="suggestedPrompts"):
        install_plugin.validate_plugin_bundle(bundle, run_agy=False)


def test_validate_plugin_bundle_rejects_missing_vault_server(tmp_path: Path):
    bundle = _copy_plugin_to(tmp_path)
    mcp_path = bundle / "mcp_config.json"
    mcp_path.write_text(
        json.dumps({"mcpServers": {"other": {"command": "echo"}}}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="vault"):
        install_plugin.validate_plugin_bundle(bundle, run_agy=False)


def test_validate_plugin_bundle_rejects_key_manager_server_collision(tmp_path: Path):
    bundle = _copy_plugin_to(tmp_path)
    mcp_path = bundle / "mcp_config.json"
    mcp_path.write_text(
        json.dumps({"mcpServers": {"key-manager": {"command": "echo"}}}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="key-manager"):
        install_plugin.validate_plugin_bundle(bundle, run_agy=False)


def test_validate_plugin_bundle_rejects_agents_frontmatter_and_oversize(tmp_path: Path):
    bundle = _copy_plugin_to(tmp_path)
    agents_path = bundle / "rules" / "AGENTS.md"
    agents_path.write_text("---\nname: bad\n---\n# Rules\n", encoding="utf-8")

    with pytest.raises(ValueError, match="frontmatter"):
        install_plugin.validate_plugin_bundle(bundle, run_agy=False)

    agents_path.write_text("x" * 8192, encoding="utf-8")
    with pytest.raises(ValueError, match="8192"):
        install_plugin.validate_plugin_bundle(bundle, run_agy=False)


# ---------------------------------------------------------------------------
# Symlink / Copy Installer Unit Tests (strictly in `tmp_path`)
# ---------------------------------------------------------------------------


def test_install_plugin_link_symlink_lifecycle(tmp_path: Path):
    source = _copy_plugin_to(tmp_path, "source_plugin")
    target = tmp_path / "plugins" / "key-manager"

    # Dry-run does not create anything
    dry_msg = install_plugin.install_plugin_link(source, target, dry_run=True)
    assert "[dry-run]" in dry_msg
    assert not os.path.lexists(target)

    # Initial symlink creation
    create_msg = install_plugin.install_plugin_link(source, target)
    assert "Created plugin symlink" in create_msg
    assert target.is_symlink()
    assert target.resolve() == source.resolve()

    # Idempotent re-run
    idem_msg = install_plugin.install_plugin_link(source, target)
    assert "already up-to-date" in idem_msg
    assert target.is_symlink()
    assert target.resolve() == source.resolve()

    # Stale symlink replacement
    other_dir = tmp_path / "stale_target"
    other_dir.mkdir()
    target.unlink()
    target.symlink_to(other_dir, target_is_directory=True)
    assert target.resolve() == other_dir.resolve()

    dry_update_msg = install_plugin.install_plugin_link(source, target, dry_run=True)
    assert "[dry-run]" in dry_update_msg
    assert target.resolve() == other_dir.resolve()

    update_msg = install_plugin.install_plugin_link(source, target)
    assert "Updated plugin symlink" in update_msg
    assert target.is_symlink()
    assert target.resolve() == source.resolve()


def test_install_plugin_link_non_symlink_collision_and_force_and_copy(tmp_path: Path):
    source = _copy_plugin_to(tmp_path, "source_plugin")
    target = tmp_path / "plugins" / "key-manager"
    target.mkdir(parents=True)
    sentinel = target / "existing.txt"
    sentinel.write_text("keep-me", encoding="utf-8")

    # Collision without force raises and preserves directory
    with pytest.raises(FileExistsError):
        install_plugin.install_plugin_link(source, target, force=False)
    assert not target.is_symlink()
    assert sentinel.read_text(encoding="utf-8") == "keep-me"

    # Collision with force backs up existing dir and installs symlink
    force_msg = install_plugin.install_plugin_link(source, target, force=True)
    assert "Backed up" in force_msg
    assert target.is_symlink()
    assert target.resolve() == source.resolve()
    backups = list(target.parent.glob("key-manager.bak.*"))
    assert len(backups) == 1
    assert (backups[0] / "existing.txt").read_text(encoding="utf-8") == "keep-me"

    # Copy mode: replace symlink with force=True
    copy_msg = install_plugin.install_plugin_link(source, target, copy=True, force=True)
    assert "Copied plugin bundle" in copy_msg or "Backed up" in copy_msg
    assert target.is_dir() and not target.is_symlink()
    assert (target / "plugin.json").is_file()

    # Copy mode refuses overwrite without force=True
    with pytest.raises(FileExistsError):
        install_plugin.install_plugin_link(source, target, copy=True, force=False)

    # Copy mode with force=True on existing copied dir backs up and re-copies
    copy_force_msg = install_plugin.install_plugin_link(source, target, copy=True, force=True)
    assert "Backed up" in copy_force_msg
    assert target.is_dir() and not target.is_symlink()
    assert len(list(target.parent.glob("key-manager.bak.*"))) == 2


def test_ensure_cli_symlink_lifecycle_and_non_symlink_guard(tmp_path: Path):
    mock_venv_bin = tmp_path / "repo" / ".venv" / "bin"
    mock_venv_bin.mkdir(parents=True)
    mock_cli = mock_venv_bin / "key-manager"
    mock_cli.write_text("#!/bin/sh\necho mock\n", encoding="utf-8")
    mock_cli.chmod(0o755)

    bin_link = tmp_path / "local" / "bin" / "key-manager"

    # Creates symlink
    msg = install_plugin.ensure_cli_symlink(mock_cli, bin_link)
    assert "Created CLI symlink" in msg
    assert bin_link.is_symlink()
    assert bin_link.resolve() == mock_cli.resolve()

    # Idempotent
    assert "already up-to-date" in install_plugin.ensure_cli_symlink(mock_cli, bin_link)

    # Updates stale symlink
    other_cli = tmp_path / "other-cli"
    other_cli.write_text("#!/bin/sh\n", encoding="utf-8")
    bin_link.unlink()
    bin_link.symlink_to(other_cli)
    update_msg = install_plugin.ensure_cli_symlink(mock_cli, bin_link)
    assert "Updated CLI symlink" in update_msg
    assert bin_link.resolve() == mock_cli.resolve()

    # Non-symlink guard preserves regular file unless force=True
    bin_link.unlink()
    bin_link.write_text("custom-user-script", encoding="utf-8")
    with pytest.raises(FileExistsError):
        install_plugin.ensure_cli_symlink(mock_cli, bin_link, force=False)
    assert not bin_link.is_symlink()
    assert bin_link.read_text(encoding="utf-8") == "custom-user-script"

    force_msg = install_plugin.ensure_cli_symlink(mock_cli, bin_link, force=True)
    assert "Backed up" in force_msg
    assert bin_link.is_symlink()
    assert bin_link.resolve() == mock_cli.resolve()
    backups = list(bin_link.parent.glob("key-manager.bak.*"))
    assert len(backups) == 1
    assert backups[0].read_text(encoding="utf-8") == "custom-user-script"

    # Missing CLI binary: dry-run warns, live raises
    missing_cli = tmp_path / "missing" / "key-manager"
    warn_msg = install_plugin.ensure_cli_symlink(missing_cli, bin_link, dry_run=True)
    assert "[dry-run]" in warn_msg
    with pytest.raises(FileNotFoundError):
        install_plugin.ensure_cli_symlink(missing_cli, bin_link, dry_run=False)


# ---------------------------------------------------------------------------
# mcp_config.json Migration Tests (strictly in `tmp_path`)
# ---------------------------------------------------------------------------


def test_migrate_mcp_config_dry_run_makes_no_writes_or_backups(tmp_path: Path):
    mcp_cfg = tmp_path / "mcp_config.json"
    original_obj = {
        "mcpServers": {
            "key-manager": {"command": "python", "args": ["-m", "key_manager.server"]},
            "github": {"command": "npx", "args": ["-y", "github-mcp"]},
        },
        "customTopLevel": {"keep": True},
    }
    original_bytes = (json.dumps(original_obj, indent=4) + "\n").encode("utf-8")
    mcp_cfg.write_bytes(original_bytes)
    mcp_cfg.chmod(0o600)

    result = install_plugin.migrate_mcp_config(mcp_cfg, dry_run=True)

    assert result["changed"] is True
    assert result["removed_key"] == "key-manager"
    assert result["backup_path"] is not None
    assert "[dry-run]" in result["message"]
    assert mcp_cfg.read_bytes() == original_bytes
    assert list(tmp_path.glob("mcp_config.json.bak.*")) == []


def test_migrate_mcp_config_removes_key_manager_preserves_siblings_and_mode(tmp_path: Path):
    mcp_cfg = tmp_path / "mcp_config.json"
    original_obj = {
        "mcpServers": {
            "github": {"command": "npx", "args": ["-y", "github-mcp"]},
            "key-manager": {"command": "python", "args": ["-m", "key_manager.server"]},
            "postgres": {"command": "uvx", "args": ["mcp-server-postgres"]},
        },
        "customSetting": "preserve-me",
    }
    original_bytes = json.dumps(original_obj, indent=2).encode("utf-8")
    mcp_cfg.write_bytes(original_bytes)
    mcp_cfg.chmod(0o600)

    result = install_plugin.migrate_mcp_config(mcp_cfg, dry_run=False)

    assert result["changed"] is True
    assert result["removed_key"] == "key-manager"
    backup_path = result["backup_path"]
    assert isinstance(backup_path, Path)
    assert backup_path.is_file()
    assert backup_path.name.startswith("mcp_config.json.bak.")
    assert backup_path.read_bytes() == original_bytes
    if os.name != "nt":
        assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600

        assert stat.S_IMODE(mcp_cfg.stat().st_mode) == 0o600
    updated = json.loads(mcp_cfg.read_text(encoding="utf-8"))
    assert updated["customSetting"] == "preserve-me"
    assert "key-manager" not in updated["mcpServers"]
    assert updated["mcpServers"]["github"] == original_obj["mcpServers"]["github"]
    assert updated["mcpServers"]["postgres"] == original_obj["mcpServers"]["postgres"]


def test_migrate_mcp_config_noop_when_absent_or_missing(tmp_path: Path):
    missing_cfg = tmp_path / "nonexistent_mcp_config.json"
    missing_res = install_plugin.migrate_mcp_config(missing_cfg, dry_run=False)
    assert missing_res["changed"] is False
    assert missing_res["backup_path"] is None
    assert missing_res["removed_key"] is None
    assert list(tmp_path.glob("*.bak.*")) == []

    no_km_cfg = tmp_path / "mcp_config.json"
    original = {"mcpServers": {"github": {"command": "npx"}}}
    no_km_cfg.write_text(json.dumps(original), encoding="utf-8")
    no_km_res = install_plugin.migrate_mcp_config(no_km_cfg, dry_run=False)
    assert no_km_res["changed"] is False
    assert no_km_res["backup_path"] is None
    assert no_km_res["removed_key"] is None
    assert list(tmp_path.glob("*.bak.*")) == []

    no_servers_cfg = tmp_path / "empty_mcp_config.json"
    no_servers_cfg.write_text(json.dumps({"other": 1}), encoding="utf-8")
    no_servers_res = install_plugin.migrate_mcp_config(no_servers_cfg, dry_run=False)
    assert no_servers_res["changed"] is False
    assert no_servers_res["backup_path"] is None
    assert list(tmp_path.glob("*.bak.*")) == []


# ---------------------------------------------------------------------------
# End-to-End `main()` CLI Tests (strictly in `tmp_path`)
# ---------------------------------------------------------------------------


def test_main_dry_run_and_isolated_install(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
):
    fake_home = tmp_path / "home"
    fake_home.mkdir()
    monkeypatch.setenv("HOME", str(fake_home))

    fake_repo = tmp_path / "fake_repo"
    (fake_repo / "scripts").mkdir(parents=True)
    (fake_repo / ".venv" / "bin").mkdir(parents=True)
    fake_cli = fake_repo / ".venv" / "bin" / "key-manager"
    fake_cli.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    fake_cli.chmod(0o755)
    fake_bundle = _copy_plugin_to(fake_repo, "plugin")

    monkeypatch.setattr(
        install_plugin, "__file__", str(fake_repo / "scripts" / "install_plugin.py")
    )

    target_dir = fake_home / ".gemini" / "config" / "plugins" / "key-manager"
    bin_dir = fake_home / ".local" / "bin"
    mcp_cfg = fake_home / ".gemini" / "config" / "mcp_config.json"
    mcp_cfg.parent.mkdir(parents=True)
    orig_payload = json.dumps(
        {
            "mcpServers": {
                "key-manager": {"command": "python"},
                "postgres": {"command": "uvx"},
            }
        }
    ).encode("utf-8")
    mcp_cfg.write_bytes(orig_payload)
    mcp_cfg.chmod(0o600)

    expected_bin_link = bin_dir / (
        "key-manager.exe" if sys.platform == "win32" else "key-manager"
    )

    rc_dry = install_plugin.main(
        [
            "--dry-run",
            "--plugin-dir",
            str(fake_bundle),
            "--target-dir",
            str(target_dir),
            "--mcp-config",
            str(mcp_cfg),
            "--bin-dir",
            str(bin_dir),
            "--skip-agy",
        ]
    )
    assert rc_dry == 0
    out_dry = capsys.readouterr().out
    assert "Dry-run complete" in out_dry
    assert not os.path.lexists(target_dir)
    assert not os.path.lexists(expected_bin_link)
    assert mcp_cfg.read_bytes() == orig_payload
    assert list(mcp_cfg.parent.glob("mcp_config.json.bak.*")) == []

    rc_live = install_plugin.main(
        [
            "--plugin-dir",
            str(fake_bundle),
            "--target-dir",
            str(target_dir),
            "--mcp-config",
            str(mcp_cfg),
            "--bin-dir",
            str(bin_dir),
            "--skip-agy",
        ]
    )
    assert rc_live == 0
    out_live = capsys.readouterr().out
    assert "Installation complete." in out_live
    assert target_dir.is_symlink() and target_dir.resolve() == fake_bundle.resolve()
    assert expected_bin_link.is_symlink()
    assert expected_bin_link.resolve() == fake_cli.resolve()
    migrated = json.loads(mcp_cfg.read_text(encoding="utf-8"))
    assert "key-manager" not in migrated["mcpServers"]
    assert "postgres" in migrated["mcpServers"]
    assert len(list(mcp_cfg.parent.glob("mcp_config.json.bak.*"))) == 1


# ---------------------------------------------------------------------------
# Cross-Platform Launcher (`launch_vault.py`) & macOS Helper Installer Tests
# ---------------------------------------------------------------------------


def _load_launch_vault() -> ModuleType:
    launcher_path = PLUGIN_DIR / "scripts" / "launch_vault.py"
    spec = importlib.util.spec_from_file_location("launch_vault", launcher_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_plugin_version_and_v2_rules_and_launcher_executable():
    """Verify plugin.json v1.0.0, launch_vault.py executable bit, and v2 rules contract."""
    data = json.loads((PLUGIN_DIR / "plugin.json").read_text(encoding="utf-8"))
    assert data["version"] == "1.0.0"

    launcher = PLUGIN_DIR / "scripts" / "launch_vault.py"
    assert launcher.is_file()
    assert os.access(launcher, os.X_OK)
    if os.name != "nt":
        assert stat.S_IMODE(launcher.stat().st_mode) & stat.S_IXUSR

    sh_launcher = PLUGIN_DIR / "scripts" / "launch-vault.sh"
    assert sh_launcher.is_file()
    assert os.access(sh_launcher, os.X_OK)

    agents_bytes = (PLUGIN_DIR / "rules" / "AGENTS.md").read_bytes()
    assert len(agents_bytes) < 8192
    agents_text = agents_bytes.decode("utf-8")
    assert not agents_text.lstrip("\ufeff").lstrip().startswith("---")
    for token in ("vault.meta.json", "ipc.token", "ssh-agent.sock", "key-manager init"):
        assert token in agents_text


def test_launch_vault_resolves_posix_and_windows_venv_paths(tmp_path: Path):
    """Verify launch_vault.py resolves POSIX & Windows .venv paths cleanly."""
    lv = _load_launch_vault()

    # POSIX repo root via KEY_MANAGER_REPO_ROOT
    posix_repo = tmp_path / "posix_repo"
    posix_py = posix_repo / ".venv" / "bin" / "python"
    posix_py.parent.mkdir(parents=True)
    posix_py.write_text("", encoding="utf-8")

    cmd_posix = lv.resolve_launch_command(
        env={"KEY_MANAGER_REPO_ROOT": str(posix_repo)},
        script_path=tmp_path / "isolated" / "plugin" / "scripts" / "launch_vault.py",
        home_dir=tmp_path / "empty_home",
        platform_name="darwin",
        check_python=lambda p: p == posix_py,
        which=lambda _name: None,
        current_python=tmp_path / "no_km_python",
    )
    assert cmd_posix == [str(posix_py), "-m", "key_manager.server"]

    # Windows repo root via KEY_MANAGER_REPO_ROOT
    win_repo = tmp_path / "win_repo"
    win_py = win_repo / ".venv" / "Scripts" / "python.exe"
    win_py.parent.mkdir(parents=True)
    win_py.write_text("", encoding="utf-8")

    cmd_win = lv.resolve_launch_command(
        env={"KEY_MANAGER_REPO_ROOT": str(win_repo)},
        script_path=tmp_path / "isolated" / "plugin" / "scripts" / "launch_vault.py",
        home_dir=tmp_path / "empty_home",
        platform_name="win32",
        check_python=lambda p: p == win_py,
        which=lambda _name: None,
        current_python=tmp_path / "no_km_python",
    )
    assert cmd_win == [str(win_py), "-m", "key_manager.server"]

    # Sibling .venv via PLUGIN_ROOT requires valid key-manager-mcp pyproject.toml
    sibling_repo = tmp_path / "sibling_repo"
    sibling_plugin = sibling_repo / "plugin"
    sibling_plugin.mkdir(parents=True)
    sibling_py = sibling_repo / ".venv" / "bin" / "python"
    sibling_py.parent.mkdir(parents=True)
    sibling_py.write_text("", encoding="utf-8")

    # Without matching pyproject.toml, Step 2 refuses to trust sibling .venv
    fallback_py = tmp_path / "fallback_km_python"
    fallback_py.write_text("", encoding="utf-8")
    cmd_untrusted = lv.resolve_launch_command(
        env={"PLUGIN_ROOT": str(sibling_plugin)},
        script_path=tmp_path / "other" / "launch_vault.py",
        home_dir=tmp_path / "empty_home",
        platform_name="linux",
        check_python=lambda p: p in (sibling_py, fallback_py),
        which=lambda _name: None,
        current_python=fallback_py,
    )
    assert cmd_untrusted == [str(fallback_py), "-m", "key_manager.server"]

    (sibling_repo / "pyproject.toml").write_text(
        '[project]\nname = "key-manager-mcp"\n', encoding="utf-8"
    )
    cmd_sibling = lv.resolve_launch_command(
        env={"PLUGIN_ROOT": str(sibling_plugin)},
        script_path=tmp_path / "other" / "launch_vault.py",
        home_dir=tmp_path / "empty_home",
        platform_name="linux",
        check_python=lambda p: p == sibling_py,
        which=lambda _name: None,
        current_python=tmp_path / "no_km_python",
    )
    assert cmd_sibling == [str(sibling_py), "-m", "key_manager.server"]


def test_pre_tool_gate_protects_vault_cli_and_run_with_credential(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Verify plugin/scripts/pre_tool_gate.py strict protojson output and blocks."""
    gate_path = PLUGIN_DIR / "scripts" / "pre_tool_gate.py"
    assert gate_path.is_file()
    spec = importlib.util.spec_from_file_location("km_pre_tool_gate", gate_path)
    assert spec and spec.loader
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)

    monkeypatch.setattr(gate.Path, "home", staticmethod(lambda: tmp_path))
    km_dir = tmp_path / ".key-manager"
    (km_dir / "vault").mkdir(parents=True)

    # Normal read & non-exfil command return strictly `{"decision": "allow"}`
    assert gate.evaluate_hook_payload(
        {"toolCall": {"name": "read_file", "args": {"Path": str(tmp_path / "README.md")}}}
    ) == {"decision": "allow"}
    assert gate.evaluate_hook_payload(
        {"toolCall": {"name": "run_command", "args": {"CommandLine": "key-manager status"}}}
    ) == {"decision": "allow"}
    assert gate.evaluate_hook_payload(
        {
            "toolCall": {
                "name": "call_mcp_tool",
                "args": {
                    "ToolName": "run_with_credential",
                    "Arguments": {"service": "gh", "command": "gh issue list"},
                },
            }
        }
    ) == {"decision": "allow"}

    # Subprocess CLI contract check (stdout is strictly valid JSON with "decision")
    proc_allow = subprocess.run(
        [sys.executable, "./scripts/pre_tool_gate.py"],
        cwd=PLUGIN_DIR,
        input=json.dumps(
            {"toolCall": {"name": "read_file", "args": {"Path": str(tmp_path / "README.md")}}}
        ),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_allow.returncode == 0
    assert json.loads(proc_allow.stdout) == {"decision": "allow"}

    proc_deny = subprocess.run(
        [sys.executable, "./scripts/pre_tool_gate.py"],
        cwd=PLUGIN_DIR,
        input=json.dumps(
            {"toolCall": {"name": "read_file", "args": {"Path": "~/.key-manager/ipc.token"}}}
        ),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_deny.returncode == 0
    deny_json = json.loads(proc_deny.stdout)
    assert deny_json["decision"] == "deny"
    assert set(deny_json.keys()) == {"decision", "reason"}

    # Protected files & manifest write are denied
    for blocked_read in (
        str(km_dir / "vault" / "stripe.enc"),
        str(km_dir / "vault" / "vault.meta.json"),
        "~/.key-manager/ipc.token",
        "~/.key-manager/ipc.json",
        "~/.key-manager/ssh-agent.sock",
    ):
        res = gate.evaluate_hook_payload(
            {"toolCall": {"name": "read_file", "args": {"Path": blocked_read}}}
        )
        assert res["decision"] == "deny"

    manifest_write = gate.evaluate_hook_payload(
        {"toolCall": {"name": "write_file", "args": {"Path": str(km_dir / "manifest.yaml")}}}
    )
    assert manifest_write["decision"] == "deny"

    # Interactive CLI & shell path reads are denied
    for bad_cmd in (
        "cat ~/.key-manager/ipc.token",
        "key-manager unlock stripe 4h",
        "python3 -m key_manager init",
        "key-manager add stripe",
    ):
        res = gate.evaluate_hook_payload(
            {"toolCall": {"name": "run_command", "args": {"CommandLine": bad_cmd}}}
        )
        assert res["decision"] == "deny"

    # Exfil via run_with_credential is denied
    for exfil_cmd in ("env", "printenv", "echo $STRIPE_KEY", "set"):
        res = gate.evaluate_hook_payload(
            {
                "toolCall": {
                    "name": "call_mcp_tool",
                    "args": {
                        "ToolName": "run_with_credential",
                        "Arguments": {"service": "stripe", "command": exfil_cmd},
                    },
                }
            }
        )
        assert res["decision"] == "deny"


def test_resolve_venv_cli_and_ensure_macos_helper_behaviors(tmp_path: Path):
    """Verify cross-platform CLI resolution and dry-run/skip behavior of ensure_macos_helper."""
    repo = tmp_path / "repo"
    win_cli = repo / ".venv" / "Scripts" / "key-manager.exe"
    win_cli.parent.mkdir(parents=True)
    win_cli.write_text("", encoding="utf-8")
    assert install_plugin.resolve_venv_cli(repo, platform_name="win32") == win_cli

    posix_cli = repo / ".venv" / "bin" / "key-manager"
    posix_cli.parent.mkdir(parents=True)
    posix_cli.write_text("", encoding="utf-8")
    assert install_plugin.resolve_venv_cli(repo, platform_name="darwin") == posix_cli

    # Non-darwin skips cleanly
    msg_linux = install_plugin.ensure_macos_helper(repo, platform_name="linux")
    assert "Skipped" in msg_linux and "non-darwin" in msg_linux

    # Missing build_macos_helper.py / Swift source skips cleanly on darwin
    msg_missing = install_plugin.ensure_macos_helper(repo, platform_name="darwin")
    assert "Skipped" in msg_missing

    # Present source + missing swiftc skips cleanly
    (repo / "scripts").mkdir(parents=True)
    (repo / "scripts" / "build_macos_helper.py").write_text("", encoding="utf-8")
    (repo / "native" / "macos").mkdir(parents=True)
    (repo / "native" / "macos" / "km-darwin-auth.swift").write_text("", encoding="utf-8")
    msg_no_swiftc = install_plugin.ensure_macos_helper(
        repo, platform_name="darwin", swiftc_path=""
    )
    assert "Skipped" in msg_no_swiftc and "swiftc" in msg_no_swiftc

    # Dry-run logs only and creates no files
    msg_dry = install_plugin.ensure_macos_helper(
        repo, dry_run=True, platform_name="darwin", swiftc_path="/usr/bin/swiftc"
    )
    assert "[dry-run]" in msg_dry
    assert not (tmp_path / ".key-manager").exists()
