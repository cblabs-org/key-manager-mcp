"""Key Manager MCP (c) 2026 CB Labs
https://github.com/matthewmcneill/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: key_manager/platform_sec.py

Cross-platform OS security primitives: mutable secret buffer zeroing, best-effort POSIX
core-dump suppression, restrictive POSIX permissions / Windows SID-based ``icacls`` ACLs,
and crash-safe atomic file writes.

Exported API Summary:
  - zero_bytes, disable_core_dumps: Memory wiping and process dump hardening.
  - secure_mkdir, secure_chmod_file, atomic_write_bytes: Cross-platform ACL and atomic I/O helpers.
"""

from __future__ import annotations

import getpass
import os
from pathlib import Path
import subprocess
import tempfile

_NATIVE_PATH_CLS = type(Path("."))


def _as_path(path: Path | str) -> Path:
    """Coerce ``path`` to the host OS ``Path`` class (safe when ``os.name`` is mocked)."""
    return path if isinstance(path, Path) else _NATIVE_PATH_CLS(path)


def zero_bytes(buf: bytearray | memoryview | None) -> None:
    """Overwrite every byte of a mutable secret buffer with zeros in place.

    Args:
        buf: Mutable ``bytearray``, writable ``memoryview``, or ``None``.

    Raises:
        TypeError: If ``buf`` is immutable ``bytes``, a read-only
            ``memoryview``, or an unsupported buffer type.
    """
    if buf is None:
        return
    if isinstance(buf, bytes):
        raise TypeError(
            "Cannot zero immutable bytes; pass bytearray or writable memoryview"
        )
    if isinstance(buf, (bytearray, memoryview)):
        if getattr(buf, "readonly", False):
            raise TypeError(
                "Cannot zero immutable bytes; pass bytearray or writable memoryview"
            )
        length = len(buf)
        if length > 0:
            buf[:] = b"\x00" * length
        return
    raise TypeError(
        f"Expected bytearray, writable memoryview, or None; got {type(buf).__name__}"
    )


def disable_core_dumps() -> bool:
    """Best-effort suppression of process core dumps on POSIX (`RLIMIT_CORE = 0`).

    Returns:
        ``True`` if ``RLIMIT_CORE`` was set to ``(0, 0)``, ``False`` on Windows
        or restricted sandboxes where ``setrlimit`` is unavailable/denied.
    """
    if os.name == "nt":
        return False
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        return True
    except (ImportError, AttributeError, ValueError, OSError):
        return False


def _resolve_windows_sid() -> str | None:
    """Resolve the current process user SID via ``whoami /user`` (immune to USERNAME env spoofing)."""
    try:
        res = subprocess.run(
            ["whoami", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        stdout = getattr(res, "stdout", None)
        if res.returncode == 0 and isinstance(stdout, str) and stdout:
            for line in stdout.splitlines():
                parts = [p.strip().strip('"') for p in line.strip().split(",")]
                if len(parts) >= 2 and parts[-1].startswith("S-1-"):
                    return parts[-1]
    except (OSError, subprocess.SubprocessError):
        pass
    return None


def _apply_windows_acl(path: Path, *, is_dir: bool) -> bool:
    """Restrict a Windows file or directory ACL strictly to the current user."""
    try:
        sid = _resolve_windows_sid()
        principal = f"*{sid}" if sid else getpass.getuser()
        if not principal:
            return False
        grant = f"{principal}:(OI)(CI)F" if is_dir else f"{principal}:F"
        result = subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", grant],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return result.returncode == 0
    except (OSError, KeyError, subprocess.SubprocessError):
        return False


def secure_mkdir(path: Path, mode: int = 0o700) -> Path:
    """Create ``path`` (with parents) and restrict access to the current user."""
    target = _as_path(path)
    target.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        _apply_windows_acl(target, is_dir=True)
    elif not hasattr(os, "getuid") or target.stat().st_uid == os.getuid():
        os.chmod(target, mode)
    return target


def secure_chmod_file(path: Path, mode: int = 0o600) -> None:
    """Apply user-only permissions to ``path`` (POSIX chmod / Windows icacls)."""
    target = _as_path(path)
    if os.name == "nt":
        try:
            os.chmod(target, mode)
        except OSError:
            pass
        _apply_windows_acl(target, is_dir=False)
    else:
        os.chmod(target, mode)


def atomic_write_bytes(
    path: Path, data: bytes | bytearray, mode: int = 0o600
) -> Path:
    """Atomically write ``data`` to ``path`` via fsynced temp file + replace."""
    target = _as_path(path)
    if not target.parent.exists():
        secure_mkdir(target.parent, 0o700)
    raw = bytes(data)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=".tmp-",
            suffix=target.suffix or ".tmp",
            delete=False,
        ) as tmp:
            tmp_path = _as_path(tmp.name)
            secure_chmod_file(tmp_path, mode)
            tmp.write(raw)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_path, target)
        secure_chmod_file(target, mode)
    except Exception:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise
    return target
