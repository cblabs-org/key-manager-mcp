"""Tests for key_manager.ssh — SSH agent lifecycle and ephemeral askpass helper."""

from __future__ import annotations

import os
import shutil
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
        assert "env" not in kwargs

    def test_uses_isolated_env_when_auth_sock_given(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        calls: list[tuple[list[str], dict]] = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/global.sock")
        monkeypatch.setenv("SSH_AGENT_PID", "4242")
        monkeypatch.setattr(ssh.subprocess, "run", fake_run)

        assert ssh.remove_ssh_key("/tmp/test_key", auth_sock="/tmp/private.sock") is True
        assert len(calls) == 1
        _, kwargs = calls[0]
        assert kwargs["env"]["SSH_AUTH_SOCK"] == "/tmp/private.sock"
        assert "SSH_AGENT_PID" not in kwargs["env"]

        # Empty explicit auth_sock refuses without invoking subprocess
        assert ssh.remove_ssh_key("/tmp/test_key", auth_sock="  ") is False
        assert len(calls) == 1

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


class TestRemoveAllSshKeys:
    """Tests for remove_all_ssh_keys."""

    def test_refuses_empty_or_missing_auth_sock(self, monkeypatch: pytest.MonkeyPatch):
        called = False

        def fake_run(*args, **kwargs):
            nonlocal called
            called = True
            return subprocess.CompletedProcess([], 0)

        monkeypatch.setattr(ssh.subprocess, "run", fake_run)

        assert ssh.remove_all_ssh_keys() is False
        assert ssh.remove_all_ssh_keys(auth_sock=None) is False
        assert ssh.remove_all_ssh_keys(auth_sock="") is False
        assert ssh.remove_all_ssh_keys(auth_sock="   ") is False
        assert called is False

    def test_runs_ssh_add_D_with_isolated_env(self, monkeypatch: pytest.MonkeyPatch):
        calls: list[tuple[list[str], dict]] = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/global.sock")
        monkeypatch.setenv("SSH_AGENT_PID", "999")
        monkeypatch.setattr(ssh.subprocess, "run", fake_run)

        assert ssh.remove_all_ssh_keys(auth_sock="/tmp/private.sock") is True
        assert len(calls) == 1
        cmd, kwargs = calls[0]
        assert cmd == ["ssh-add", "-D"]
        assert kwargs["env"]["SSH_AUTH_SOCK"] == "/tmp/private.sock"
        assert "SSH_AGENT_PID" not in kwargs["env"]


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
        if os.name != "nt":
            assert observed["dir_mode"] == 0o700
            assert observed["script_mode"] == 0o700
        assert passphrase not in str(observed["script_text"])
        expected_var_ref = "!KM_SSH_PASSPHRASE!" if os.name == "nt" else "$KM_SSH_PASSPHRASE"
        assert expected_var_ref in str(observed["script_text"])

        # Cleaned up in finally
        assert not Path(observed["script_path"]).exists()  # type: ignore[arg-type]
        assert not Path(observed["tmp_dir"]).exists()  # type: ignore[arg-type]

    def test_isolated_auth_sock_and_windows_askpass_bat(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        key_file = tmp_path / "id_ed25519"
        key_file.write_text("ENCRYPTED KEY")
        passphrase = "win-secret-passphrase"
        observed: dict[str, object] = {}
        native_path = type(tmp_path)

        def fake_run(cmd, **kwargs):
            env = kwargs["env"]
            script_path = native_path(env["SSH_ASKPASS"])
            observed["auth_sock"] = env.get("SSH_AUTH_SOCK")
            observed["agent_pid"] = env.get("SSH_AGENT_PID")
            observed["script_name"] = script_path.name
            observed["script_text"] = script_path.read_text(encoding="utf-8")
            observed["tmp_dir"] = script_path.parent
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/global.sock")
        monkeypatch.setenv("SSH_AGENT_PID", "1111")
        with monkeypatch.context() as mp:
            mp.setattr(ssh.os, "name", "nt")
            mp.setattr(ssh.subprocess, "run", fake_run)

            ok, msg = ssh.add_ssh_key_with_askpass(
                key_file,
                passphrase,
                300,
                auth_sock=r"\\.\pipe\km-ssh-agent-test",
            )
        assert ok is True
        assert msg == ""
        assert observed["auth_sock"] == r"\\.\pipe\km-ssh-agent-test"
        assert observed["agent_pid"] is None
        assert observed["script_name"] == "askpass.bat"
        assert "EnableDelayedExpansion" in str(observed["script_text"])
        assert "!KM_SSH_PASSPHRASE!" in str(observed["script_text"])
        assert "%KM_SSH_PASSPHRASE%" not in str(observed["script_text"])
        assert passphrase not in str(observed["script_text"])
        assert not native_path(observed["tmp_dir"]).exists()  # type: ignore[arg-type]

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


class TestAddSshKeyFromMemory:
    """Tests for add_ssh_key_from_memory."""

    def test_validates_auth_sock_ttl_and_key_bytes(self):
        ok, msg = ssh.add_ssh_key_from_memory(b"KEYDATA", 60, auth_sock="")
        assert ok is False
        assert "socket" in msg.lower()

        ok, msg = ssh.add_ssh_key_from_memory(b"KEYDATA", 0, auth_sock="/tmp/a.sock")
        assert ok is False
        assert "TTL" in msg

        ok, msg = ssh.add_ssh_key_from_memory(b"", 60, auth_sock="/tmp/a.sock")
        assert ok is False
        assert "non-empty" in msg.lower()

    def test_pipes_key_bytes_via_stdin_without_temp_key_files(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        key_bytes = (
            b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
            b"b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n"
            b"-----END OPENSSH PRIVATE KEY-----\n"
        )
        observed: dict[str, object] = {}
        mkdtemp_called = False

        def fail_mkdtemp(*args, **kwargs):
            nonlocal mkdtemp_called
            mkdtemp_called = True
            raise AssertionError("No temp dir should be created without passphrase")

        def fake_run(cmd, **kwargs):
            observed["cmd"] = cmd
            observed["input"] = kwargs["input"]
            observed["env"] = kwargs["env"]
            return subprocess.CompletedProcess(cmd, 0, stdout=b"", stderr=b"")

        monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/global.sock")
        monkeypatch.setenv("SSH_AGENT_PID", "777")
        monkeypatch.setattr(ssh.tempfile, "mkdtemp", fail_mkdtemp)
        monkeypatch.setattr(ssh.subprocess, "run", fake_run)

        ok, msg = ssh.add_ssh_key_from_memory(
            bytearray(key_bytes),
            900,
            auth_sock=tmp_path / "private.sock",
        )
        assert ok is True
        assert msg == ""
        assert mkdtemp_called is False
        assert observed["cmd"] == ["ssh-add", "-t", "900", "-"]
        assert observed["input"] == key_bytes
        env = observed["env"]
        assert isinstance(env, dict)
        assert env["SSH_AUTH_SOCK"] == str(tmp_path / "private.sock")
        assert "SSH_AGENT_PID" not in env
        assert env["SSH_ASKPASS_REQUIRE"] == "never"
        assert "SSH_ASKPASS" not in env

    def test_windows_askpass_bat_and_redaction_on_failure(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        key_bytes = (
            b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
            b"supersecretkeyline123456\n"
            b"-----END OPENSSH PRIVATE KEY-----\n"
        )
        passphrase = "memory-secret-passphrase"
        native_path = type(Path("."))
        observed: dict[str, object] = {}

        def fake_run(cmd, **kwargs):
            env = kwargs["env"]
            script_path = native_path(env["SSH_ASKPASS"])
            observed["script_name"] = script_path.name
            observed["script_text"] = script_path.read_text(encoding="utf-8")
            observed["tmp_dir"] = script_path.parent
            observed["auth_sock"] = env["SSH_AUTH_SOCK"]
            return subprocess.CompletedProcess(
                cmd,
                1,
                stdout=b"",
                stderr=(
                    f"Bad passphrase {passphrase} for:\n"
                    "-----BEGIN OPENSSH PRIVATE KEY-----\n"
                    "supersecretkeyline123456\n"
                    "-----END OPENSSH PRIVATE KEY-----"
                ).encode("utf-8"),
            )

        with monkeypatch.context() as mp:
            mp.setattr(ssh.os, "name", "nt")
            mp.setattr(ssh.subprocess, "run", fake_run)

            ok, msg = ssh.add_ssh_key_from_memory(
                key_bytes,
                60,
                passphrase=passphrase,
                auth_sock=r"\\.\pipe\km-ssh-agent-win",
            )
        assert ok is False
        assert observed["script_name"] == "askpass.bat"
        assert "EnableDelayedExpansion" in str(observed["script_text"])
        assert "!KM_SSH_PASSPHRASE!" in str(observed["script_text"])
        assert observed["auth_sock"] == r"\\.\pipe\km-ssh-agent-win"
        assert passphrase not in msg
        assert "supersecretkeyline123456" not in msg
        assert "BEGIN OPENSSH PRIVATE KEY" not in msg
        assert "[REDACTED]" in msg
        assert not native_path(observed["tmp_dir"]).exists()  # type: ignore[arg-type]


class TestPrivateSshAgentUnit:
    """Mocked unit tests for PrivateSshAgent isolation and guardrails."""

    @pytest.mark.skipif(
        os.name == "nt",
        reason="Unix domain socket overwrite guard is POSIX-only",
    )
    def test_refuses_to_overwrite_non_socket_regular_file(self, tmp_path: Path):
        # Test both a short (<100 byte) path and a deep (>100 byte) path
        with ssh.tempfile.TemporaryDirectory(prefix="km-test-", dir="/tmp") as short_dir:
            short_non_sock = Path(short_dir) / "agent.sock"
            short_non_sock.write_text("precious data", encoding="utf-8")
            assert len(str(short_non_sock).encode("utf-8")) <= 100

            agent = ssh.PrivateSshAgent(socket_path=short_non_sock)
            with pytest.raises(RuntimeError, match="Refusing to overwrite non-socket path"):
                agent.ensure_started()
            agent.stop()
            assert short_non_sock.exists()
            assert short_non_sock.read_text(encoding="utf-8") == "precious data"

        long_non_sock = tmp_path / ("a" * 90) / "not-a-socket"
        long_non_sock.parent.mkdir(parents=True, exist_ok=True)
        long_non_sock.write_text("keep me", encoding="utf-8")
        agent_long = ssh.PrivateSshAgent(socket_path=long_non_sock)
        with pytest.raises(RuntimeError, match="Refusing to overwrite non-socket path"):
            agent_long.ensure_started()
        agent_long.stop()
        assert long_non_sock.read_text(encoding="utf-8") == "keep me"

    def test_windows_uses_isolated_named_pipe_not_global_openssh_pipe(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        popen_cmds: list[list[str]] = []
        probe_envs: list[dict[str, str]] = []

        class FakeProc:
            def __init__(self) -> None:
                self.stderr = None
                self.terminated = False

            def poll(self):
                return 0 if self.terminated else None

            def terminate(self):
                self.terminated = True

            def wait(self, timeout=None):
                return 0

        def fake_popen(cmd, **kwargs):
            popen_cmds.append(cmd)
            return FakeProc()

        def fake_run(cmd, **kwargs):
            if cmd == ["ssh-add", "-l"]:
                probe_envs.append(kwargs["env"])
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
            if cmd == ["ssh-add", "-D"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            raise AssertionError(f"Unexpected command: {cmd}")

        monkeypatch.setenv("SSH_AUTH_SOCK", r"\\.\pipe\openssh-ssh-agent")
        monkeypatch.setenv("SSH_AGENT_PID", "5555")

        with monkeypatch.context() as mp:
            mp.setattr(ssh.os, "name", "nt")
            mp.setattr(ssh.subprocess, "Popen", fake_popen)
            mp.setattr(ssh.subprocess, "run", fake_run)

            agent = ssh.PrivateSshAgent()
            try:
                sock = agent.ensure_started()
                sock_str = str(sock)
                assert sock_str.startswith(r"\\.\pipe\km-ssh-agent-")
                assert sock_str != r"\\.\pipe\openssh-ssh-agent"
                assert popen_cmds == [["ssh-agent", "-D", "-a", sock_str]]
                assert probe_envs and probe_envs[0]["SSH_AUTH_SOCK"] == sock_str
                assert "SSH_AGENT_PID" not in probe_envs[0]

                env = agent.build_ssh_env()
                assert env["SSH_AUTH_SOCK"] == sock_str
                assert "SSH_AGENT_PID" not in env
                # Global environment remains untouched
                assert os.environ["SSH_AUTH_SOCK"] == r"\\.\pipe\openssh-ssh-agent"
                assert os.environ["SSH_AGENT_PID"] == "5555"
            finally:
                agent.stop()

    def test_build_ssh_env_strips_agent_pid_and_overrides_auth_sock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        sock_path = tmp_path / "agent.sock"
        agent = ssh.PrivateSshAgent(socket_path=sock_path)
        monkeypatch.setattr(agent, "ensure_started", lambda: sock_path)

        base = {
            "PATH": "/usr/bin",
            "SSH_AUTH_SOCK": "/tmp/user-global.sock",
            "SSH_AGENT_PID": "12345",
        }
        env = agent.build_ssh_env(base_env=base)
        assert env["SSH_AUTH_SOCK"] == str(sock_path)
        assert "SSH_AGENT_PID" not in env
        assert env["PATH"] == "/usr/bin"
        # Input mapping was not mutated
        assert base["SSH_AUTH_SOCK"] == "/tmp/user-global.sock"
        assert base["SSH_AGENT_PID"] == "12345"

    def test_unencrypted_load_key_file_and_unload_fallbacks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        key_file = tmp_path / "id_ed25519"
        key_file.write_text("UNENCRYPTED", encoding="utf-8")
        sock_path = tmp_path / "agent.sock"
        sock_path.write_text("", encoding="utf-8")  # just for exists() if needed

        class FakeProc:
            stderr = None

            def poll(self):
                return None

            def terminate(self):
                pass

            def wait(self, timeout=None):
                return 0

        agent = ssh.PrivateSshAgent(socket_path=sock_path)
        agent._proc = FakeProc()  # type: ignore[assignment]
        agent._effective_sock = sock_path
        monkeypatch.setattr(agent, "ensure_started", lambda: sock_path)

        run_calls: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            run_calls.append(cmd)
            if cmd == ["ssh-add", "-L"]:
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(ssh.subprocess, "run", fake_run)

        ok, err = agent.load_key_file("svc-a", key_file, "", 120)
        assert ok is True
        assert err == ""
        assert ["ssh-add", "-t", "120", str(key_file)] in run_calls

        # Since pubkey list was empty, unload_service falls back to ssh-add -d <tracked_path>
        assert agent.unload_service("svc-a") is True
        assert ["ssh-add", "-d", str(key_file)] in run_calls

        # unload_all issues ssh-add -D on isolated socket
        assert agent.unload_all() is True
        assert ["ssh-add", "-D"] in run_calls

        agent._proc = None
        assert agent.unload_all() is False
        assert agent.unload_service("svc-a") is False

    def test_early_agent_exit_raises_runtime_error_and_cleans_up(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        import io

        class DeadProc:
            stderr = io.BytesIO(b"bind failed")

            def poll(self):
                return 2

        monkeypatch.setattr(ssh.subprocess, "Popen", lambda *a, **kw: DeadProc())

        long_sock = tmp_path / ("x" * 90) / "agent.sock"
        agent = ssh.PrivateSshAgent(socket_path=long_sock)
        with pytest.raises(RuntimeError, match="Failed to start private ssh-agent: bind failed"):
            agent.ensure_started()

        assert agent.is_running is False
        assert agent._temp_runtime_dir is None


@pytest.mark.skipif(
    os.name == "nt" or shutil.which("ssh-agent") is None or shutil.which("ssh-keygen") is None,
    reason="ssh-agent or ssh-keygen not available",
)
class TestPrivateSshAgentIntegration:
    """Real ssh-agent integration tests for isolation, in-memory loading, and cleanup."""

    def test_isolated_agent_in_memory_and_file_key_lifecycle(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        # Generate an unencrypted ed25519 key, read into memory, then delete from disk
        mem_key_path = tmp_path / "mem_ed25519"
        subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-C", "mem-svc", "-f", str(mem_key_path)],
            check=True,
            capture_output=True,
            text=True,
        )
        mem_key_bytes = bytearray(mem_key_path.read_bytes())
        mem_pub_key = (tmp_path / "mem_ed25519.pub").read_text(encoding="utf-8").strip()
        mem_key_path.unlink()
        (tmp_path / "mem_ed25519.pub").unlink()

        # Generate a passphrase-protected ed25519 key on disk
        file_key_path = tmp_path / "file_ed25519"
        passphrase = "integration-passphrase-!@#"
        subprocess.run(
            [
                "ssh-keygen",
                "-t",
                "ed25519",
                "-N",
                passphrase,
                "-C",
                "file-svc",
                "-f",
                str(file_key_path),
            ],
            check=True,
            capture_output=True,
            text=True,
        )
        file_pub_key = (tmp_path / "file_ed25519.pub").read_text(encoding="utf-8").strip()

        dummy_global_sock = "/tmp/km-dummy-global-agent.sock"
        monkeypatch.setenv("SSH_AUTH_SOCK", dummy_global_sock)
        monkeypatch.setenv("SSH_AGENT_PID", "88888")

        configured_sock = tmp_path / "nested" / "ssh-agent.sock"
        agent = ssh.PrivateSshAgent(socket_path=configured_sock)

        try:
            ok_mem, err_mem = agent.load_key_bytes("mem-svc", mem_key_bytes, 300)
            assert ok_mem is True, f"load_key_bytes failed: {err_mem}"

            ok_file, err_file = agent.load_key_file("file-svc", file_key_path, passphrase, 300)
            assert ok_file is True, f"load_key_file failed: {err_file}"

            assert agent.is_running is True
            active_sock = agent.auth_sock
            assert active_sock.exists()
            if os.name != "nt":
                assert stat.S_IMODE(active_sock.stat().st_mode) == 0o600

            # Global SSH_AUTH_SOCK was never mutated
            assert os.environ["SSH_AUTH_SOCK"] == dummy_global_sock
            assert os.environ["SSH_AGENT_PID"] == "88888"

            # Isolated env lists both keys
            ssh_env = agent.build_ssh_env()
            assert ssh_env["SSH_AUTH_SOCK"] == str(active_sock)
            assert "SSH_AGENT_PID" not in ssh_env

            listed = subprocess.run(
                ["ssh-add", "-L"],
                env=ssh_env,
                capture_output=True,
                text=True,
                check=True,
            )
            assert mem_pub_key in listed.stdout
            assert file_pub_key in listed.stdout

            # Unload only the in-memory service; file-svc must remain loaded
            assert agent.unload_service("mem-svc") is True

            listed_after = subprocess.run(
                ["ssh-add", "-L"],
                env=ssh_env,
                capture_output=True,
                text=True,
                check=True,
            )
            assert mem_pub_key not in listed_after.stdout
            assert file_pub_key in listed_after.stdout
        finally:
            agent.stop()

        assert agent.is_running is False
        assert not agent.auth_sock.exists()
        assert os.environ["SSH_AUTH_SOCK"] == dummy_global_sock
