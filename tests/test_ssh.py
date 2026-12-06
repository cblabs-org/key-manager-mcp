"""Tests for key_manager.ssh — SSH agent lifecycle and ephemeral askpass helper."""

from __future__ import annotations

import stat
import subprocess
from pathlib import Path

import pytest

from key_manager import ssh


class TestRemoveSshKey:
    """Tests for remove_ssh_key."""

    def test_calls_ssh_add_d_with_expanded_path(self, monkeypatch: pytest.MonkeyPatch):
        calls: list[tuple[list[str], dict]] = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(ssh.subprocess, "run", fake_run)

        assert ssh.remove_ssh_key("~/.ssh/test_ed25519") is True
        assert len(calls) == 1
        cmd, kwargs = calls[0]
        assert cmd == ["ssh-add", "-d", str(Path("~/.ssh/test_ed25519").expanduser())]
        assert kwargs["capture_output"] is True
        assert kwargs["text"] is True
        assert kwargs["timeout"] == 5

    def test_returns_false_on_empty_path(self, monkeypatch: pytest.MonkeyPatch):
        called = False

        def fake_run(*args, **kwargs):
            nonlocal called
            called = True
            return subprocess.CompletedProcess([], 0)

        monkeypatch.setattr(ssh.subprocess, "run", fake_run)
        assert ssh.remove_ssh_key("") is False
        assert ssh.remove_ssh_key("   ") is False
        assert called is False

    def test_handles_nonzero_exit_and_errors_gracefully(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setattr(
            ssh.subprocess,
            "run",
            lambda *a, **kw: subprocess.CompletedProcess(a[0], 1, stderr="agent error"),
        )
        assert ssh.remove_ssh_key("/tmp/id_ed25519") is False

        def raise_oserror(*args, **kwargs):
            raise OSError("ssh-add not found")

        monkeypatch.setattr(ssh.subprocess, "run", raise_oserror)
        assert ssh.remove_ssh_key("/tmp/id_ed25519") is False

        def raise_timeout(*args, **kwargs):
            raise subprocess.TimeoutExpired(cmd="ssh-add", timeout=5)

        monkeypatch.setattr(ssh.subprocess, "run", raise_timeout)
        assert ssh.remove_ssh_key("/tmp/id_ed25519") is False


class TestAddSshKeyWithAskpass:
    """Tests for add_ssh_key_with_askpass."""

    def test_validates_ttl_and_passphrase_and_missing_key(self, tmp_path: Path):
        key_file = tmp_path / "id_ed25519"
        key_file.write_text("PRIVATE KEY")

        for bad_ttl in (0, -10, True):
            ok, msg = ssh.add_ssh_key_with_askpass(key_file, "secret-pass", bad_ttl)  # type: ignore[arg-type]
            assert ok is False
            assert "TTL" in msg
            assert "secret-pass" not in msg

        ok, msg = ssh.add_ssh_key_with_askpass(key_file, "", 3600)
        assert ok is False
        assert "passphrase" in msg.lower()

        missing = tmp_path / "missing_key"
        ok, msg = ssh.add_ssh_key_with_askpass(missing, "secret-pass", 3600)
        assert ok is False
        assert f"SSH key not found: {missing}" == msg

    def test_passes_env_permissions_and_cleans_up_on_success(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        key_file = tmp_path / "id_ed25519"
        key_file.write_text("ENCRYPTED KEY")
        passphrase = "my-ultra-secret-passphrase"
        observed: dict[str, object] = {}

        def fake_run(cmd, **kwargs):
            env = kwargs["env"]
            script_path = Path(env["SSH_ASKPASS"])
            tmp_dir = script_path.parent
            observed["cmd"] = cmd
            observed["stdin"] = kwargs["stdin"]
            observed["askpass_require"] = env.get("SSH_ASKPASS_REQUIRE")
            observed["passphrase_env"] = env.get("KM_SSH_PASSPHRASE")
            observed["display"] = env.get("DISPLAY")
            observed["script_path"] = script_path
            observed["tmp_dir"] = tmp_dir
            observed["dir_mode"] = stat.S_IMODE(tmp_dir.stat().st_mode)
            observed["script_mode"] = stat.S_IMODE(script_path.stat().st_mode)
            observed["script_text"] = script_path.read_text(encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(ssh.subprocess, "run", fake_run)

        ok, msg = ssh.add_ssh_key_with_askpass(key_file, passphrase, 14400)
        assert ok is True
        assert msg == ""
        assert observed["cmd"] == ["ssh-add", "-t", "14400", str(key_file)]
        assert observed["stdin"] is subprocess.DEVNULL
        assert observed["askpass_require"] == "force"
        assert observed["passphrase_env"] == passphrase
        assert observed["display"]
        assert observed["dir_mode"] == 0o700
        assert observed["script_mode"] == 0o700
        assert passphrase not in str(observed["script_text"])
        assert "$KM_SSH_PASSPHRASE" in str(observed["script_text"])

        # Cleaned up in finally
        assert not Path(observed["script_path"]).exists()  # type: ignore[arg-type]
        assert not Path(observed["tmp_dir"]).exists()  # type: ignore[arg-type]

    def test_cleans_up_and_redacts_passphrase_on_failure_and_exception(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        key_file = tmp_path / "id_ed25519"
        key_file.write_text("ENCRYPTED KEY")
        passphrase = "do-not-leak-this-passphrase"
        created_dirs: list[Path] = []

        def fake_run_fail(cmd, **kwargs):
            created_dirs.append(Path(kwargs["env"]["SSH_ASKPASS"]).parent)
            return subprocess.CompletedProcess(
                cmd,
                1,
                stdout="",
                stderr=f"Bad passphrase: {passphrase}",
            )

        monkeypatch.setattr(ssh.subprocess, "run", fake_run_fail)
        ok, msg = ssh.add_ssh_key_with_askpass(key_file, passphrase, 60)
        assert ok is False
        assert passphrase not in msg
        assert "[REDACTED]" in msg
        assert len(created_dirs) == 1
        assert not created_dirs[0].exists()

        def fake_run_exc(cmd, **kwargs):
            created_dirs.append(Path(kwargs["env"]["SSH_ASKPASS"]).parent)
            raise OSError(f"boom {passphrase}")

        monkeypatch.setattr(ssh.subprocess, "run", fake_run_exc)
        ok2, msg2 = ssh.add_ssh_key_with_askpass(key_file, passphrase, 60)
        assert ok2 is False
        assert passphrase not in msg2
        assert "[REDACTED]" in msg2
        assert len(created_dirs) == 2
        assert not created_dirs[1].exists()
