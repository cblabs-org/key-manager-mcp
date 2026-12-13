"""Key Manager MCP (c) 2026 CB Labs
https://github.com/matthewmcneill/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: key_manager/macos_helper.py

On-demand compiler, ``codesign`` runtime signer, SHA-256 integrity verifier, and
stdin/stdout JSON runner for the native macOS Touch ID helper (``km-darwin-auth``).

Security properties:

* Key shares travel exclusively over stdin/stdout JSON pipes with ``argv == [helper_path]``.
* Compiled binaries in ``~/.key-manager/bin`` (``0o700``) carry a ``km-darwin-auth.sha256``
  sidecar (``0o600``) recording source + binary digests so stale or tampered binaries rebuild.
* Atomic ``os.replace()`` on fresh temp inodes prevents Apple Silicon ``amfid`` vnode cache crashes.
* Error messages never include key shares or raw helper stdout.

Exported API Summary:
  - HelperBuildError, HelperExecutionError, HelperTimeoutError: Helper build and IPC exceptions.
  - ensure_macos_helper, invoke_macos_helper: Build/verify and execute the native Swift helper.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

__all__ = [
    "DEFAULT_CODESIGN_PATH",
    "DEFAULT_SWIFTC_PATH",
    "HELPER_BINARY_NAME",
    "HELPER_SHA256_NAME",
    "HelperBuildError",
    "HelperInvocationError",
    "compute_file_sha256",
    "default_bin_dir",
    "ensure_macos_helper",
    "invoke_macos_helper",
    "resolve_swift_source_path",
    "verify_helper_integrity",
]

HELPER_BINARY_NAME = "km-darwin-auth"
HELPER_SHA256_NAME = "km-darwin-auth.sha256"
DEFAULT_SWIFTC_PATH = Path("/usr/bin/swiftc")
DEFAULT_CODESIGN_PATH = Path("/usr/bin/codesign")
_MACHO_MAGICS = (
    b"\xcf\xfa\xed\xfe",
    b"\xfe\xed\xfa\xcf",
    b"\xca\xfe\xba\xbe",
    b"\xbe\xba\xfe\xca",
)
SWIFT_SOURCE_ENV = "KEY_MANAGER_DARWIN_SWIFT_SRC"
_MAX_STDERR_CHARS = 2000
_SECRET_KEYS = ("share_b64",)


class HelperBuildError(RuntimeError):
    """Raised when the native helper cannot be located, compiled or installed."""


class HelperInvocationError(RuntimeError):
    """Raised when the native helper cannot be executed or returns unusable output."""


# ---------------------------------------------------------------------------
# Paths & hashing
# ---------------------------------------------------------------------------


def default_bin_dir() -> Path:
    """Return ``$KEY_MANAGER_DIR/bin`` (default ``~/.key-manager/bin``)."""
    return Path(os.environ.get("KEY_MANAGER_DIR", str(Path.home() / ".key-manager"))) / "bin"


def resolve_swift_source_path(source_path: Path | None = None) -> Path:
    """Locate ``km-darwin-auth.swift`` (explicit path, env override, repo default)."""
    candidates: list[Path] = []
    if source_path is not None:
        candidates.append(Path(source_path))
    else:
        env_src = os.environ.get(SWIFT_SOURCE_ENV)
        if env_src:
            candidates.append(Path(env_src))
        else:
            candidates.append(
                Path(__file__).resolve().parent.parent / "native" / "macos" / "km-darwin-auth.swift"
            )
    for cand in candidates:
        if cand.is_file():
            return cand
    raise HelperBuildError(
        f"macOS helper Swift source not found (looked at: {', '.join(str(c) for c in candidates)})"
    )


def compute_file_sha256(path: Path) -> str:
    """Return the lowercase hex SHA-256 digest of ``path`` (streamed)."""
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _parse_sidecar(sha_path: Path) -> tuple[str, str] | None:
    try:
        text = sha_path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        return None
    if not text:
        return None
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        data = None
    if isinstance(data, dict):
        src = data.get("source_sha256")
        binary = data.get("binary_sha256")
        if isinstance(src, str) and isinstance(binary, str):
            return src.lower(), binary.lower()
        return None
    parts = text.split()
    if len(parts) == 2:
        return parts[0].lower(), parts[1].lower()
    return None


def _is_private_executable(path: Path) -> bool:
    if path.is_symlink() or not path.is_file():
        return False
    if os.name == "posix" and (path.stat().st_mode & 0o077) != 0:
        return False
    return os.access(path, os.X_OK)


def verify_helper_integrity(bin_dir: Path, source_path: Path) -> bool:
    """True iff the installed helper is private, executable and matches both digests."""
    bin_dir = Path(bin_dir)
    bin_path = bin_dir / HELPER_BINARY_NAME
    sha_path = bin_dir / HELPER_SHA256_NAME
    try:
        if bin_path.is_symlink() or sha_path.is_symlink():
            return False
        if not bin_path.exists() or not sha_path.exists():
            return False
        if not _is_private_executable(bin_path):
            return False
        recorded = _parse_sidecar(sha_path)
        if recorded is None:
            return False
        source_sha, binary_sha = recorded
        return source_sha == compute_file_sha256(Path(source_path)) and binary_sha == compute_file_sha256(
            bin_path
        )
    except OSError:
        return False


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------


def _secure_dir(path: Path) -> None:
    try:
        os.chmod(path, 0o700)
    except OSError as exc:  # pragma: no cover - filesystem specific
        raise HelperBuildError(f"Unable to secure directory {path}: {exc}") from exc


def _prepare_bin_dir(bin_dir: Path) -> None:
    parent = bin_dir.parent
    parent_existed = parent.exists()
    bin_dir.mkdir(parents=True, exist_ok=True)
    _secure_dir(bin_dir)
    if parent.name == ".key-manager" or not parent_existed:
        _secure_dir(parent)


def _sanitize_stderr(text: str | bytes | None) -> str:
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    text = text.strip()
    if len(text) > _MAX_STDERR_CHARS:
        text = text[:_MAX_STDERR_CHARS] + "…"
    return text


def _write_sidecar(sha_path: Path, source_sha: str, binary_sha: str) -> None:
    fd, tmp_str = tempfile.mkstemp(prefix=".km-darwin-auth-sha-", dir=sha_path.parent)
    tmp = Path(tmp_str)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"source_sha256": source_sha, "binary_sha256": binary_sha}))
        os.replace(tmp, sha_path)
        os.chmod(sha_path, 0o600)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _is_macho_binary(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
        return magic in _MACHO_MAGICS
    except OSError:
        return False


def ensure_macos_helper(
    bin_dir: Path | None = None,
    *,
    source_path: Path | None = None,
    swiftc_path: Path | None = None,
    codesign_path: Path | None = None,
    force: bool = False,
    timeout: float = 90.0,
) -> Path:
    """Return a verified helper binary path, compiling it with ``swiftc -O`` if needed."""
    bin_dir = Path(bin_dir) if bin_dir is not None else default_bin_dir()
    bin_path = bin_dir / HELPER_BINARY_NAME
    sha_path = bin_dir / HELPER_SHA256_NAME

    if sys.platform != "darwin":
        raise HelperBuildError("macOS Touch ID helper requires Darwin")

    src = resolve_swift_source_path(source_path)
    _prepare_bin_dir(bin_dir)

    if not force and verify_helper_integrity(bin_dir, src):
        return bin_path

    swiftc = Path(swiftc_path) if swiftc_path is not None else DEFAULT_SWIFTC_PATH
    if not swiftc.is_file() or not os.access(swiftc, os.X_OK):
        raise HelperBuildError(
            f"Swift compiler not available at {swiftc}; install Xcode Command Line Tools "
            "(xcode-select --install)"
        )

    module_cache = bin_dir / ".swift-module-cache"
    module_cache.mkdir(parents=True, exist_ok=True)
    _secure_dir(module_cache)

    fd, tmp_str = tempfile.mkstemp(prefix=".km-darwin-auth-", dir=bin_dir)
    os.close(fd)
    tmp_bin = Path(tmp_str)
    tmp_bin.unlink(missing_ok=True)  # let swiftc create a brand-new inode

    cmd = [str(swiftc), "-O", "-module-cache-path", str(module_cache), str(src), "-o", str(tmp_bin)]
    try:
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise HelperBuildError(f"swiftc timed out after {timeout:.0f}s") from exc
        except OSError as exc:
            raise HelperBuildError(f"Failed to execute swiftc: {exc}") from exc
        if result.returncode != 0:
            raise HelperBuildError(
                f"swiftc failed (exit {result.returncode}): {_sanitize_stderr(result.stderr)}"
            )
        if not tmp_bin.is_file():
            raise HelperBuildError("swiftc reported success but produced no binary")
        os.chmod(tmp_bin, 0o700)

        codesign = Path(codesign_path) if codesign_path is not None else DEFAULT_CODESIGN_PATH
        if (codesign_path is not None or _is_macho_binary(tmp_bin)) and codesign.is_file() and os.access(codesign, os.X_OK):
            sign_cmd = [
                str(codesign),
                "--force",
                "--sign",
                "-",
                "--options",
                "runtime",
                str(tmp_bin),
            ]
            try:
                sign_res = subprocess.run(sign_cmd, capture_output=True, text=True, timeout=15.0)
            except subprocess.TimeoutExpired as exc:
                raise HelperBuildError("codesign timed out after 15s") from exc
            except OSError as exc:
                raise HelperBuildError(f"Failed to execute codesign: {exc}") from exc
            if sign_res.returncode != 0:
                raise HelperBuildError(
                    f"codesign failed (exit {sign_res.returncode}): {_sanitize_stderr(sign_res.stderr)}"
                )
            os.chmod(tmp_bin, 0o700)

        source_sha = compute_file_sha256(src)
        binary_sha = compute_file_sha256(tmp_bin)
        os.replace(tmp_bin, bin_path)
        os.chmod(bin_path, 0o700)
        _write_sidecar(sha_path, source_sha, binary_sha)
    except HelperBuildError:
        tmp_bin.unlink(missing_ok=True)
        raise
    except OSError as exc:
        tmp_bin.unlink(missing_ok=True)
        raise HelperBuildError(f"Failed to install macOS helper: {exc}") from exc
    return bin_path


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


def _zero(buf: bytearray) -> None:
    for i in range(len(buf)):
        buf[i] = 0


def _scrub(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        if secret:
            text = text.replace(secret, "[REDACTED]")
    return text


def invoke_macos_helper(
    payload: dict[str, Any],
    *,
    helper_path: Path | None = None,
    bin_dir: Path | None = None,
    timeout: float = 60.0,
) -> dict[str, Any]:
    """Send ``payload`` as JSON on stdin to the helper and return its JSON response.

    The helper is executed with zero CLI arguments. Structured helper failures
    (``{"ok": false, ...}``) are returned, not raised; transport failures raise
    :class:`HelperInvocationError` with sanitized messages.
    """
    if not isinstance(payload, dict):
        raise HelperInvocationError("Helper payload must be a dict")
    resolved = Path(helper_path) if helper_path is not None else ensure_macos_helper(bin_dir=bin_dir)
    try:
        if not _is_private_executable(resolved):
            raise HelperInvocationError(
                f"Helper {resolved} must be a regular, owner-only (0o700) executable file"
            )
    except OSError as exc:
        raise HelperInvocationError(f"Helper {resolved} is not accessible: {exc}") from exc

    secrets = [str(payload.get(k)) for k in _SECRET_KEYS if payload.get(k)]
    req_buf = bytearray(json.dumps(payload).encode("utf-8"))
    out_buf = bytearray()
    try:
        try:
            result = subprocess.run(
                [str(resolved)],
                input=bytes(req_buf),
                capture_output=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise HelperInvocationError(f"macOS helper timed out after {timeout:.0f}s") from None
        except OSError as exc:
            raise HelperInvocationError(f"Failed to execute macOS helper: {exc.strerror or exc}") from None

        out_buf = bytearray(result.stdout or b"")
        try:
            parsed = json.loads(out_buf.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            stderr = _scrub(_sanitize_stderr(result.stderr), secrets)
            raise HelperInvocationError(
                f"macOS helper returned malformed output (exit {result.returncode})"
                + (f": {stderr}" if stderr else "")
            ) from None
        if not isinstance(parsed, dict):
            raise HelperInvocationError(
                f"macOS helper returned a non-object JSON response (exit {result.returncode})"
            )
        return parsed
    finally:
        _zero(req_buf)
        _zero(out_buf)
