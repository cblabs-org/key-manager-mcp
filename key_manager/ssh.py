"""Key Manager MCP (c) 2026 CB Labs
https://github.com/matthewmcneill/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: key_manager/ssh.py

Isolated SSH agent lifecycle helpers managing a dedicated ``PrivateSshAgent``
(``~/.key-manager/ssh-agent.sock`` or Windows named pipe), in-memory key loading,
ephemeral ``SSH_ASKPASS`` prompts, and service-key public-key lookup.

Exported API Summary:
  - PrivateSshAgent: Dedicated SSH agent process lifecycle and key tracking manager.
  - add_ssh_key_with_askpass, add_ssh_key_from_memory, remove_ssh_key, scrub_ssh_text: Key loading/scrubbing helpers.
"""

from __future__ import annotations

import contextlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from key_manager.platform_sec import secure_chmod_file, secure_mkdir

_NATIVE_PATH_CLS = type(Path("."))

DEFAULT_PRIVATE_SSH_SOCKET = Path.home() / ".key-manager" / "ssh-agent.sock"

_ASKPASS_SCRIPT = "#!/bin/sh\nprintf '%s\\n' \"$KM_SSH_PASSPHRASE\"\n"
_WIN_ASKPASS_SCRIPT = "@echo off\r\nsetlocal EnableDelayedExpansion\r\necho(!KM_SSH_PASSPHRASE!\r\n"
_PEM_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [^\r\n]*PRIVATE KEY-----.*?-----END [^\r\n]*PRIVATE KEY-----",
    re.DOTALL,
)


def _as_path(path: str | Path) -> Path:
    """Coerce ``path`` to the host OS ``Path`` class (safe when ``os.name`` is mocked)."""
    return path if isinstance(path, Path) else _NATIVE_PATH_CLS(path)


def _isolated_agent_env(
    auth_sock: str | Path,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return an environment copy pinned exclusively to ``auth_sock``."""
    env = dict(base_env if base_env is not None else os.environ)
    env.pop("SSH_AGENT_PID", None)
    env["SSH_AUTH_SOCK"] = str(auth_sock)
    return env


def _sanitize_error(
    message: str,
    passphrase: str = "",
    private_key_bytes: bytes | bytearray | None = None,
) -> str:
    """Ensure SSH passphrases and private key material never appear in error strings."""
    cleaned = message.strip() if message else ""
    if passphrase and passphrase in cleaned:
        cleaned = cleaned.replace(passphrase, "[REDACTED]")
    if private_key_bytes:
        cleaned = _PEM_PRIVATE_KEY_BLOCK_RE.sub("[REDACTED]", cleaned)
        decoded = bytes(private_key_bytes).decode("utf-8", errors="ignore")
        lines = sorted(
            {line.strip() for line in decoded.splitlines() if len(line.strip()) >= 6},
            key=len,
            reverse=True,
        )
        for line in lines:
            if line in cleaned:
                cleaned = cleaned.replace(line, "[REDACTED]")
    return cleaned or "ssh-add failed"


def _format_ssh_add_error(
    returncode: int,
    stderr: str | bytes | None,
    stdout: str | bytes | None,
    passphrase: str = "",
    private_key_bytes: bytes | bytearray | None = None,
) -> str:
    """Normalize and redact ``ssh-add`` failure output."""
    raw = stderr or stdout or ""
    if isinstance(raw, (bytes, bytearray)):
        text = bytes(raw).decode("utf-8", errors="replace").strip()
    else:
        text = str(raw).strip()
    if not text:
        text = f"ssh-add exited with code {returncode}"
    return _sanitize_error(
        text,
        passphrase=passphrase,
        private_key_bytes=private_key_bytes,
    )


def _validate_ttl(ttl_seconds: int) -> str | None:
    """Return an error string if ``ttl_seconds`` is not a positive non-bool int."""
    if (
        isinstance(ttl_seconds, bool)
        or not isinstance(ttl_seconds, int)
        or ttl_seconds <= 0
    ):
        return "TTL must be a positive integer"
    return None


@contextlib.contextmanager
def _ephemeral_askpass_script() -> Iterator[Path]:
    """Create and clean up an ephemeral 0o700 ``SSH_ASKPASS`` helper script."""
    tmp_dir = tempfile.mkdtemp(prefix="km-askpass-", dir=None)
    tmp_path = _as_path(tmp_dir)
    try:
        secure_mkdir(tmp_path, 0o700)
        if os.name == "nt":
            script_name = "askpass.bat"
            script_body = _WIN_ASKPASS_SCRIPT
        else:
            script_name = "askpass.sh"
            script_body = _ASKPASS_SCRIPT

        script_path = tmp_path / script_name
        fd = os.open(script_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
        try:
            os.write(fd, script_body.encode("utf-8"))
        finally:
            os.close(fd)
        secure_chmod_file(script_path, 0o700)
        yield script_path
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def remove_ssh_key(
    key_path: str | Path,
    *,
    auth_sock: str | Path | None = None,
) -> bool:
    """Best-effort remove an SSH key from ssh-agent via ``ssh-add -d``."""
    if not key_path or (isinstance(key_path, str) and not key_path.strip()):
        return False

    expanded = _as_path(key_path).expanduser()
    run_kwargs: dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "timeout": 5,
    }
    if auth_sock is not None:
        if not str(auth_sock).strip():
            return False
        run_kwargs["env"] = _isolated_agent_env(auth_sock)

    try:
        result = subprocess.run(["ssh-add", "-d", str(expanded)], **run_kwargs)
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def remove_all_ssh_keys(*, auth_sock: str | Path | None = None) -> bool:
    """Remove all keys from an explicit isolated ssh-agent via ``ssh-add -D``."""
    if not auth_sock or not str(auth_sock).strip():
        return False

    try:
        result = subprocess.run(
            ["ssh-add", "-D"],
            env=_isolated_agent_env(auth_sock),
            capture_output=True,
            text=True,
            timeout=5,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def add_ssh_key_with_askpass(
    key_path: str | Path,
    passphrase: str,
    ttl_seconds: int,
    *,
    auth_sock: str | Path | None = None,
) -> tuple[bool, str]:
    """Load an encrypted SSH key into ssh-agent using an ephemeral 0o700 askpass helper.

    The passphrase is passed exclusively via the ``KM_SSH_PASSPHRASE`` environment
    variable and is never written to disk or echoed in returned error messages.
    """
    ttl_err = _validate_ttl(ttl_seconds)
    if ttl_err:
        return False, ttl_err

    if not isinstance(passphrase, str) or not passphrase:
        return False, "SSH passphrase must be non-empty"

    if not key_path or (isinstance(key_path, str) and not key_path.strip()):
        return False, "SSH key path is required"

    if auth_sock is not None and not str(auth_sock).strip():
        return False, "Isolated SSH agent socket is required"

    expanded = _as_path(key_path).expanduser()
    if not expanded.exists():
        return False, f"SSH key not found: {expanded}"

    with _ephemeral_askpass_script() as script_path:
        env = (
            _isolated_agent_env(auth_sock)
            if auth_sock is not None
            else dict(os.environ)
        )
        env["SSH_ASKPASS"] = str(script_path)
        env["SSH_ASKPASS_REQUIRE"] = "force"
        env.setdefault("DISPLAY", "dummy:0")
        env["KM_SSH_PASSPHRASE"] = passphrase

        try:
            result = subprocess.run(
                ["ssh-add", "-t", str(ttl_seconds), str(expanded)],
                env=env,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, _sanitize_error(str(exc), passphrase=passphrase)

        if result.returncode == 0:
            return True, ""

        return False, _format_ssh_add_error(
            result.returncode,
            result.stderr,
            result.stdout,
            passphrase=passphrase,
        )


def add_ssh_key_from_memory(
    private_key_bytes: bytes | bytearray,
    ttl_seconds: int,
    *,
    passphrase: str = "",
    auth_sock: str | Path,
) -> tuple[bool, str]:
    """Pipe decrypted SSH private key bytes into an isolated ssh-agent via stdin."""
    if not auth_sock or not str(auth_sock).strip():
        return False, "Isolated SSH agent socket is required"

    ttl_err = _validate_ttl(ttl_seconds)
    if ttl_err:
        return False, ttl_err

    if not isinstance(private_key_bytes, (bytes, bytearray)) or not private_key_bytes:
        return False, "SSH private key must be non-empty"

    env = _isolated_agent_env(auth_sock)
    with contextlib.ExitStack() as stack:
        if passphrase:
            script_path = stack.enter_context(_ephemeral_askpass_script())
            env["SSH_ASKPASS"] = str(script_path)
            env["SSH_ASKPASS_REQUIRE"] = "force"
            env.setdefault("DISPLAY", "dummy:0")
            env["KM_SSH_PASSPHRASE"] = passphrase
        else:
            env["SSH_ASKPASS_REQUIRE"] = "never"

        try:
            result = subprocess.run(
                ["ssh-add", "-t", str(ttl_seconds), "-"],
                input=bytes(private_key_bytes),
                env=env,
                capture_output=True,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, _sanitize_error(
                str(exc),
                passphrase=passphrase,
                private_key_bytes=private_key_bytes,
            )

    if result.returncode == 0:
        return True, ""

    return False, _format_ssh_add_error(
        result.returncode,
        result.stderr,
        result.stdout,
        passphrase=passphrase,
        private_key_bytes=private_key_bytes,
    )


class PrivateSshAgent:
    """Thread-safe lifecycle manager for an isolated ``ssh-agent`` subprocess."""

    def __init__(self, socket_path: Path | str = DEFAULT_PRIVATE_SSH_SOCKET) -> None:
        self._configured_socket_path = _as_path(socket_path).expanduser()
        self._lock = threading.RLock()
        self._proc: subprocess.Popen | None = None
        self._effective_sock: Path | None = None
        self._temp_runtime_dir: Path | None = None
        self._service_pubkeys: dict[str, list[str]] = {}
        self._service_key_paths: dict[str, str] = {}

    @property
    def socket_path(self) -> Path:
        """Return the configured socket path."""
        return self._configured_socket_path

    @property
    def auth_sock(self) -> Path:
        """Return the active isolated socket/pipe path (or configured path before start)."""
        return self._effective_sock or self._configured_socket_path

    @property
    def is_running(self) -> bool:
        """Return True when the private ssh-agent subprocess is alive."""
        return self._proc is not None and self._proc.poll() is None

    def get_service_pubkeys(self, service: str) -> list[str]:
        """Return a snapshot of public key lines tracked for ``service``."""
        with self._lock:
            return list(self._service_pubkeys.get(service, ()))

    def _cleanup_dead_state(self) -> None:
        """Clean up dead subprocess handles and stale temporary socket directories."""
        if self._proc is not None:
            if self._proc.poll() is None:
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        self._proc.kill()
                        self._proc.wait(timeout=2)
                    except (OSError, subprocess.SubprocessError):
                        pass
                except OSError:
                    pass
            if self._proc.stderr is not None:
                try:
                    self._proc.stderr.close()
                except OSError:
                    pass
            self._proc = None

        if os.name != "nt":
            self._unlink_if_socket(self._effective_sock)
        if self._temp_runtime_dir is not None:
            shutil.rmtree(self._temp_runtime_dir, ignore_errors=True)
            self._temp_runtime_dir = None
        self._effective_sock = None
        self._service_pubkeys.clear()
        self._service_key_paths.clear()

    @staticmethod
    def _unlink_if_socket(candidate: Path | None) -> None:
        """Remove ``candidate`` only if it is an existing Unix socket."""
        if candidate is None:
            return
        try:
            st = candidate.lstat()
        except FileNotFoundError:
            return
        except OSError:
            return
        if stat.S_ISSOCK(st.st_mode):
            candidate.unlink(missing_ok=True)

    def ensure_started(self) -> Path:
        """Lazily start the isolated ``ssh-agent`` subprocess and return its socket path."""
        with self._lock:
            if self.is_running and (
                os.name == "nt"
                or (self._effective_sock is not None and self._effective_sock.exists())
            ):
                assert self._effective_sock is not None
                return self._effective_sock

            self._cleanup_dead_state()

            if os.name == "nt":
                # Use a private per-process named pipe; never touch global OpenSSH pipe.
                bind_sock = _as_path(
                    rf"\\.\pipe\km-ssh-agent-{os.getpid()}-{os.urandom(4).hex()}"
                )
            else:
                secure_mkdir(self._configured_socket_path.parent, 0o700)
                if (
                    self._configured_socket_path.exists()
                    or self._configured_socket_path.is_symlink()
                ):
                    cfg_st = self._configured_socket_path.lstat()
                    if not stat.S_ISSOCK(cfg_st.st_mode):
                        raise RuntimeError(
                            f"Refusing to overwrite non-socket path: {self._configured_socket_path}"
                        )
                if len(str(self._configured_socket_path).encode("utf-8")) > 100:
                    temp_dir = _as_path(tempfile.mkdtemp(prefix="km-ssh-", dir="/tmp"))
                    secure_chmod_file(temp_dir, 0o700)
                    self._temp_runtime_dir = temp_dir
                    bind_sock = temp_dir / "agent.sock"
                else:
                    bind_sock = self._configured_socket_path

                if bind_sock.exists() or bind_sock.is_symlink():
                    st = bind_sock.lstat()
                    if not stat.S_ISSOCK(st.st_mode):
                        if self._temp_runtime_dir is not None:
                            shutil.rmtree(self._temp_runtime_dir, ignore_errors=True)
                            self._temp_runtime_dir = None
                        raise RuntimeError(
                            f"Refusing to overwrite non-socket path: {bind_sock}"
                        )
                    bind_sock.unlink(missing_ok=True)

            try:
                proc = subprocess.Popen(
                    ["ssh-agent", "-D", "-a", str(bind_sock)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
            except OSError as exc:
                if self._temp_runtime_dir is not None:
                    shutil.rmtree(self._temp_runtime_dir, ignore_errors=True)
                    self._temp_runtime_dir = None
                raise RuntimeError(f"Failed to start private ssh-agent: {exc}") from exc

            self._proc = proc
            deadline = time.monotonic() + 3.0
            ready = False
            while time.monotonic() < deadline:
                rc = proc.poll()
                if rc is not None:
                    err = ""
                    if proc.stderr is not None:
                        try:
                            err = (
                                proc.stderr.read()
                                .decode("utf-8", errors="replace")
                                .strip()
                            )
                        except OSError:
                            err = ""
                    self._cleanup_dead_state()
                    raise RuntimeError(
                        f"Failed to start private ssh-agent: {err or f'exited with code {rc}'}"
                    )

                if os.name == "nt":
                    try:
                        probe = subprocess.run(
                            ["ssh-add", "-l"],
                            env=_isolated_agent_env(bind_sock),
                            capture_output=True,
                            text=True,
                            timeout=1,
                        )
                        if probe.returncode in (0, 1):
                            ready = True
                            break
                    except (OSError, subprocess.SubprocessError):
                        pass
                else:
                    if bind_sock.exists():
                        secure_chmod_file(bind_sock, 0o600)
                        ready = True
                        break

                time.sleep(0.025)

            if not ready:
                self._cleanup_dead_state()
                raise RuntimeError(
                    "Timed out waiting for private ssh-agent to become ready"
                )

            self._effective_sock = bind_sock
            return bind_sock

    def build_ssh_env(
        self,
        base_env: Mapping[str, str] | None = None,
    ) -> dict[str, str]:
        """Return an environment dictionary wired to this isolated ssh-agent."""
        sock = self.ensure_started()
        return _isolated_agent_env(sock, base_env=base_env)

    def _list_pubkeys(self, sock: Path) -> list[str]:
        """Return public key lines currently held in the agent at ``sock``."""
        try:
            result = subprocess.run(
                ["ssh-add", "-L"],
                env=_isolated_agent_env(sock),
                capture_output=True,
                text=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            return []
        if result.returncode != 0:
            return []
        return [line.strip() for line in result.stdout.splitlines() if line.strip()]

    def load_key_file(
        self,
        service: str,
        key_path: str | Path,
        passphrase: str,
        ttl_seconds: int,
    ) -> tuple[bool, str]:
        """Load an on-disk SSH key file (with optional passphrase) into the private agent."""
        ttl_err = _validate_ttl(ttl_seconds)
        if ttl_err:
            return False, ttl_err

        if not key_path or (isinstance(key_path, str) and not key_path.strip()):
            return False, "SSH key path is required"

        expanded = _as_path(key_path).expanduser()
        if not expanded.exists():
            return False, f"SSH key not found: {expanded}"

        with self._lock:
            sock = self.ensure_started()
            before = set(self._list_pubkeys(sock))

            if passphrase:
                ok, err = add_ssh_key_with_askpass(
                    expanded,
                    passphrase,
                    ttl_seconds,
                    auth_sock=sock,
                )
            else:
                env = _isolated_agent_env(sock)
                env["SSH_ASKPASS_REQUIRE"] = "never"
                try:
                    result = subprocess.run(
                        ["ssh-add", "-t", str(ttl_seconds), str(expanded)],
                        env=env,
                        stdin=subprocess.DEVNULL,
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    if result.returncode == 0:
                        ok, err = True, ""
                    else:
                        ok = False
                        err = _format_ssh_add_error(
                            result.returncode,
                            result.stderr,
                            result.stdout,
                        )
                except (OSError, subprocess.SubprocessError) as exc:
                    ok, err = False, _sanitize_error(str(exc))

            if ok:
                after = self._list_pubkeys(sock)
                added = [k for k in after if k not in before]
                if added:
                    self._service_pubkeys[service] = added
                else:
                    self._service_pubkeys.setdefault(service, [])
                self._service_key_paths[service] = str(expanded)

            return ok, err

    def load_key_bytes(
        self,
        service: str,
        private_key_bytes: bytes | bytearray,
        ttl_seconds: int,
        *,
        passphrase: str = "",
    ) -> tuple[bool, str]:
        """Load decrypted SSH private key bytes into the private agent via stdin."""
        ttl_err = _validate_ttl(ttl_seconds)
        if ttl_err:
            return False, ttl_err

        if not isinstance(private_key_bytes, (bytes, bytearray)) or not private_key_bytes:
            return False, "SSH private key must be non-empty"

        with self._lock:
            sock = self.ensure_started()
            before = set(self._list_pubkeys(sock))
            ok, err = add_ssh_key_from_memory(
                private_key_bytes,
                ttl_seconds,
                passphrase=passphrase,
                auth_sock=sock,
            )
            if ok:
                after = self._list_pubkeys(sock)
                added = [k for k in after if k not in before]
                if added:
                    self._service_pubkeys[service] = added
                else:
                    self._service_pubkeys.setdefault(service, [])
            return ok, err

    def unload_service(
        self,
        service: str,
        key_path: str | Path | None = None,
    ) -> bool:
        """Unload only the identities associated with ``service`` from the private agent."""
        with self._lock:
            pubkeys = self._service_pubkeys.pop(service, [])
            tracked_path = self._service_key_paths.pop(service, None)
            if not self.is_running or self._effective_sock is None:
                return False

            sock = self._effective_sock
            removed = False
            for pub in pubkeys:
                try:
                    result = subprocess.run(
                        ["ssh-add", "-d", "-"],
                        input=(pub + "\n").encode("utf-8"),
                        env=_isolated_agent_env(sock),
                        capture_output=True,
                        timeout=5,
                    )
                    removed = removed or (result.returncode == 0)
                except (OSError, subprocess.SubprocessError):
                    pass

            candidate = key_path or tracked_path
            if not removed and candidate:
                removed = remove_ssh_key(candidate, auth_sock=sock)
            return removed

    def unload_all(self) -> bool:
        """Remove all loaded identities from the private ssh-agent."""
        with self._lock:
            self._service_pubkeys.clear()
            self._service_key_paths.clear()
            if not self.is_running or self._effective_sock is None:
                return False
            return remove_all_ssh_keys(auth_sock=self._effective_sock)

    def stop(self) -> None:
        """Flush all keys, terminate the private ssh-agent, and remove socket files."""
        with self._lock:
            self._service_pubkeys.clear()
            self._service_key_paths.clear()
            if self._proc is not None:
                if self.is_running and self._effective_sock is not None:
                    remove_all_ssh_keys(auth_sock=self._effective_sock)
                try:
                    self._proc.terminate()
                    self._proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    try:
                        self._proc.kill()
                        self._proc.wait(timeout=2)
                    except (OSError, subprocess.SubprocessError):
                        pass
                except OSError:
                    pass
                if self._proc.stderr is not None:
                    try:
                        self._proc.stderr.close()
                    except OSError:
                        pass
                self._proc = None

            if os.name != "nt":
                self._unlink_if_socket(self._effective_sock)
                self._unlink_if_socket(self._configured_socket_path)

            if self._temp_runtime_dir is not None:
                shutil.rmtree(self._temp_runtime_dir, ignore_errors=True)
                self._temp_runtime_dir = None

            self._effective_sock = None
