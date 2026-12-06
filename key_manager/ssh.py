"""Shared SSH agent lifecycle helpers for key-manager.

Provides best-effort key removal (``ssh-add -d``) and ephemeral ``SSH_ASKPASS``
key loading without ever writing the SSH passphrase to disk.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

_ASKPASS_SCRIPT = "#!/bin/sh\nprintf '%s\\n' \"$KM_SSH_PASSPHRASE\"\n"


def _sanitize_error(message: str, passphrase: str) -> str:
    """Ensure the SSH passphrase never appears in returned error strings."""
    cleaned = message.strip() if message else ""
    if passphrase and passphrase in cleaned:
        cleaned = cleaned.replace(passphrase, "[REDACTED]")
    return cleaned or "ssh-add failed"


def remove_ssh_key(key_path: str | Path) -> bool:
    """Best-effort remove an SSH key from ssh-agent via ``ssh-add -d``."""
    if not key_path or (isinstance(key_path, str) and not key_path.strip()):
        return False

    expanded = Path(key_path).expanduser()
    try:
        result = subprocess.run(
            ["ssh-add", "-d", str(expanded)],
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
) -> tuple[bool, str]:
    """Load an encrypted SSH key into ssh-agent using an ephemeral 0o700 askpass helper.

    The passphrase is passed exclusively via the ``KM_SSH_PASSPHRASE`` environment
    variable and is never written to disk or echoed in returned error messages.
    """
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0:
        return False, "TTL must be a positive integer"

    if not isinstance(passphrase, str) or not passphrase:
        return False, "SSH passphrase must be non-empty"

    if not key_path or (isinstance(key_path, str) and not key_path.strip()):
        return False, "SSH key path is required"

    expanded = Path(key_path).expanduser()
    if not expanded.exists():
        return False, f"SSH key not found: {expanded}"

    tmp_dir = tempfile.mkdtemp(prefix="km-askpass-", dir=None)
    try:
        os.chmod(tmp_dir, 0o700)
        script_path = Path(tmp_dir) / "askpass.sh"
        fd = os.open(script_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
        try:
            os.write(fd, _ASKPASS_SCRIPT.encode("utf-8"))
        finally:
            os.close(fd)
        os.chmod(script_path, 0o700)

        env = dict(os.environ)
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
            return False, _sanitize_error(str(exc), passphrase)

        if result.returncode == 0:
            return True, ""

        err_text = (result.stderr or result.stdout or "").strip()
        if not err_text:
            err_text = f"ssh-add exited with code {result.returncode}"
        return False, _sanitize_error(err_text, passphrase)
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
