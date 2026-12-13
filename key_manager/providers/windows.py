"""Key Manager MCP (c) 2026 CB Labs
https://github.com/matthewmcneill/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: key_manager/providers/windows.py

Windows Hello WinRT ``UserConsentVerifier`` + Win32 DPAPI unlock provider (``windows_hello``).
Uses stdlib ``ctypes`` DPAPI with domain-separated entropy and a static PowerShell WinRT
script with environment-passed prompts (safe to import on non-Windows platforms).

Exported API Summary:
  - WindowsHelloProvider: Split-key UnlockProvider backed by Windows Hello and DPAPI.
  - dpapi_protect, dpapi_unprotect: Cross-platform-safe Win32 DPAPI helpers.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
import ctypes
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

from key_manager import platform_sec
from key_manager.providers.base import (
    ProviderError,
    ProviderStatus,
    UnlockProvider,
    UserCancelledError,
)

__all__ = [
    "CRYPTPROTECT_UI_FORBIDDEN",
    "DATA_BLOB",
    "SHARE_LEN",
    "SLOT_ID_RE",
    "SLOT_TYPE",
    "WindowsHelloProvider",
    "dpapi_delete_share",
    "dpapi_load_share",
    "dpapi_protect",
    "dpapi_store_share",
    "dpapi_unprotect",
]

SLOT_TYPE = "windows_hello"
CRYPTPROTECT_UI_FORBIDDEN = 0x01
SHARE_LEN = 32
SLOT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

_VALID_PURPOSES = frozenset({"session", "tap"})
_DEFAULT_PROBE_REASON = "Authenticate Key Manager operation"
_MAX_REASON_LEN = 200

# 100% static PowerShell WinRT bridge scripts — zero runtime string interpolation.
_PS_CHECK_AVAILABILITY = (
    "$ErrorActionPreference = 'Stop'\n"
    "Add-Type -AssemblyName System.Runtime.WindowsRuntime\n"
    "$null = [Windows.Security.Credentials.UI.UserConsentVerifier, "
    "Windows.Security.Credentials.UI, ContentType=WindowsRuntime]\n"
    "$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {\n"
    "    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and "
    "$_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'\n"
    "})[0]\n"
    "$op = [Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()\n"
    "$asTask = $asTaskGeneric.MakeGenericMethod("
    "[Windows.Security.Credentials.UI.UserConsentVerifierAvailability])\n"
    "$task = $asTask.Invoke($null, @($op))\n"
    "$task.Wait() | Out-Null\n"
    "Write-Output $task.Result.ToString()\n"
)

_PS_REQUEST_VERIFICATION = (
    "$ErrorActionPreference = 'Stop'\n"
    "Add-Type -AssemblyName System.Runtime.WindowsRuntime\n"
    "$null = [Windows.Security.Credentials.UI.UserConsentVerifier, "
    "Windows.Security.Credentials.UI, ContentType=WindowsRuntime]\n"
    "$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {\n"
    "    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and "
    "$_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'\n"
    "})[0]\n"
    "$reason = [string]$env:KM_HELLO_REASON\n"
    "if ([string]::IsNullOrWhiteSpace($reason)) { $reason = 'Unlock Key Manager credential' }\n"
    "$op = [Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($reason)\n"
    "$asTask = $asTaskGeneric.MakeGenericMethod("
    "[Windows.Security.Credentials.UI.UserConsentVerificationResult])\n"
    "$task = $asTask.Invoke($null, @($op))\n"
    "$task.Wait() | Out-Null\n"
    "Write-Output $task.Result.ToString()\n"
)


class DATA_BLOB(ctypes.Structure):
    """Win32 DPAPI ``CRYPTOAPI_BLOB`` structure (64-bit safe, POSIX-importable)."""

    _fields_ = [
        ("cbData", ctypes.c_uint32),
        ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
    ]


def _clean_text(value: Any, fallback: str) -> str:
    """Return a short single-line non-secret string for error/detail messages."""
    if value is None:
        return fallback
    text = " ".join(str(value).split())
    if not text:
        return fallback
    return text[:300]


def _validate_slot_id(slot_id: Any) -> str:
    """Validate ``slot_id`` against ``SLOT_ID_RE``."""
    if not isinstance(slot_id, str) or not SLOT_ID_RE.fullmatch(slot_id):
        raise ValueError(
            "Invalid slot_id: must be 1-64 characters matching "
            "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$"
        )
    return slot_id


def _validate_vault_id(vault_id: Any) -> str:
    """Validate that ``vault_id`` is a non-empty string."""
    if not isinstance(vault_id, str) or not vault_id.strip():
        raise ValueError("vault_id must be a non-empty string")
    return vault_id


def _validate_purpose(purpose: str) -> str:
    if purpose not in _VALID_PURPOSES:
        raise ValueError(f"Unsupported DPAPI share purpose: {purpose!r}")
    return purpose


def _dpapi_entropy(vault_id: str, slot_id: str, *, purpose: str) -> bytes:
    """Return deterministic domain-separated DPAPI entropy."""
    return f"km:v2:dpapi:{purpose}:{vault_id}:{slot_id}".encode("utf-8")


def _dpapi_share_path(vault_dir: Path, slot_id: str, *, purpose: str) -> Path:
    """Return the DPAPI file path for ``slot_id`` and ``purpose``."""
    filename = (
        f".dpapi-{slot_id}.bin"
        if purpose == "session"
        else f".dpapi-{slot_id}-tap.bin"
    )
    return Path(vault_dir) / filename


def _sanitize_reason(reason: str) -> str:
    """Strip ASCII control characters, collapse whitespace edges, and bound length."""
    raw = "" if reason is None else str(reason)
    chars: list[str] = []
    for ch in raw:
        code = ord(ch)
        if ch in ("\n", "\r", "\t"):
            chars.append(" ")
        elif code < 0x20 or code == 0x7F:
            continue
        else:
            chars.append(ch)
    cleaned = "".join(chars).strip()
    if not cleaned:
        return _DEFAULT_PROBE_REASON
    if len(cleaned) > _MAX_REASON_LEN:
        cleaned = cleaned[:_MAX_REASON_LEN].strip()
    return cleaned or _DEFAULT_PROBE_REASON


def _resolve_win32_libs(
    crypt32: Any | None, kernel32: Any | None
) -> tuple[Any, Any]:
    """Resolve ``crypt32`` and ``kernel32`` DLL handles or raise ``ProviderError``."""
    if crypt32 is not None and kernel32 is not None:
        return crypt32, kernel32
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        raise ProviderError("Win32 DPAPI is only available on Windows")
    return (
        crypt32 if crypt32 is not None else windll.crypt32,
        kernel32 if kernel32 is not None else windll.kernel32,
    )


def _configure_dpapi_signatures(crypt32: Any, kernel32: Any) -> None:
    """Configure 64-bit-safe ``argtypes`` and ``restype`` for DPAPI and ``LocalFree``."""
    crypt32.CryptProtectData.argtypes = [
        ctypes.POINTER(DATA_BLOB),
        ctypes.c_wchar_p,
        ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptProtectData.restype = ctypes.c_int

    crypt32.CryptUnprotectData.argtypes = [
        ctypes.POINTER(DATA_BLOB),
        ctypes.POINTER(ctypes.c_wchar_p),
        ctypes.POINTER(DATA_BLOB),
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(DATA_BLOB),
    ]
    crypt32.CryptUnprotectData.restype = ctypes.c_int

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p


def dpapi_protect(
    plaintext: bytes | bytearray,
    entropy: bytes,
    *,
    crypt32: Any | None = None,
    kernel32: Any | None = None,
) -> bytes:
    """Encrypt ``plaintext`` with Win32 DPAPI (``CRYPTPROTECT_UI_FORBIDDEN`` + entropy)."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise ValueError("plaintext must be bytes or bytearray")
    if not isinstance(entropy, (bytes, bytearray)) or len(entropy) == 0:
        raise ValueError("entropy must be non-empty bytes")

    c32, k32 = _resolve_win32_libs(crypt32, kernel32)
    _configure_dpapi_signatures(c32, k32)

    pt_len = len(plaintext)
    pt_buf = (
        (ctypes.c_ubyte * pt_len).from_buffer_copy(plaintext)
        if pt_len > 0
        else (ctypes.c_ubyte * 1)()
    )
    ent_len = len(entropy)
    ent_buf = (ctypes.c_ubyte * ent_len).from_buffer_copy(entropy)

    in_blob = DATA_BLOB(pt_len, ctypes.cast(pt_buf, ctypes.POINTER(ctypes.c_ubyte)))
    ent_blob = DATA_BLOB(ent_len, ctypes.cast(ent_buf, ctypes.POINTER(ctypes.c_ubyte)))
    out_blob = DATA_BLOB()

    try:
        ok = c32.CryptProtectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise ProviderError("Win32 DPAPI CryptProtectData failed")
        if not bool(out_blob.pbData) or out_blob.cbData == 0:
            raise ProviderError("Win32 DPAPI CryptProtectData returned empty output")
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        if pt_len > 0:
            ctypes.memset(ctypes.addressof(pt_buf), 0, pt_len)
        ctypes.memset(ctypes.addressof(ent_buf), 0, ent_len)
        if bool(out_blob.pbData):
            k32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


def dpapi_unprotect(
    ciphertext: bytes,
    entropy: bytes,
    *,
    crypt32: Any | None = None,
    kernel32: Any | None = None,
) -> bytes:
    """Decrypt Win32 DPAPI ``ciphertext`` and zero-wipe Win32 heap output before ``LocalFree``."""
    if not isinstance(ciphertext, (bytes, bytearray)) or len(ciphertext) == 0:
        raise ProviderError("DPAPI ciphertext is empty or invalid")
    if not isinstance(entropy, (bytes, bytearray)) or len(entropy) == 0:
        raise ValueError("entropy must be non-empty bytes")

    c32, k32 = _resolve_win32_libs(crypt32, kernel32)
    _configure_dpapi_signatures(c32, k32)

    ct_len = len(ciphertext)
    ct_buf = (ctypes.c_ubyte * ct_len).from_buffer_copy(ciphertext)
    ent_len = len(entropy)
    ent_buf = (ctypes.c_ubyte * ent_len).from_buffer_copy(entropy)

    in_blob = DATA_BLOB(ct_len, ctypes.cast(ct_buf, ctypes.POINTER(ctypes.c_ubyte)))
    ent_blob = DATA_BLOB(ent_len, ctypes.cast(ent_buf, ctypes.POINTER(ctypes.c_ubyte)))
    out_blob = DATA_BLOB()

    try:
        ok = c32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise ProviderError("Win32 DPAPI CryptUnprotectData failed")
        if not bool(out_blob.pbData) or out_blob.cbData == 0:
            raise ProviderError("Win32 DPAPI CryptUnprotectData returned empty output")
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        ctypes.memset(ctypes.addressof(ent_buf), 0, ent_len)
        if bool(out_blob.pbData):
            if out_blob.cbData > 0:
                ctypes.memset(out_blob.pbData, 0, out_blob.cbData)
            k32.LocalFree(ctypes.cast(out_blob.pbData, ctypes.c_void_p))


def dpapi_store_share(
    vault_dir: Path,
    vault_id: str,
    slot_id: str,
    share: bytes | bytearray,
    *,
    purpose: str = "session",
    crypt32: Any | None = None,
    kernel32: Any | None = None,
) -> Path:
    """Protect a 32-byte key share with DPAPI and atomically write it under ``vault_dir``."""
    _validate_vault_id(vault_id)
    _validate_slot_id(slot_id)
    _validate_purpose(purpose)
    if not isinstance(share, (bytes, bytearray)) or len(share) != SHARE_LEN:
        raise ValueError(f"share must be {SHARE_LEN} bytes")

    vault_path = Path(vault_dir)
    platform_sec.secure_mkdir(vault_path, 0o700)

    entropy = _dpapi_entropy(vault_id, slot_id, purpose=purpose)
    ciphertext = dpapi_protect(share, entropy, crypt32=crypt32, kernel32=kernel32)
    target_path = _dpapi_share_path(vault_path, slot_id, purpose=purpose)

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=vault_path,
            prefix=".tmp-dpapi-",
            suffix=".bin",
            delete=False,
        ) as tmp:
            tmp_path = Path(tmp.name)
            platform_sec.secure_chmod_file(tmp_path, 0o600)
            tmp.write(ciphertext)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_path, target_path)
        platform_sec.secure_chmod_file(target_path, 0o600)
        return target_path
    except Exception:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


def dpapi_load_share(
    vault_dir: Path,
    vault_id: str,
    slot_id: str,
    *,
    purpose: str = "session",
    crypt32: Any | None = None,
    kernel32: Any | None = None,
) -> bytes:
    """Read and DPAPI-unprotect a 32-byte key share from ``vault_dir``."""
    _validate_vault_id(vault_id)
    _validate_slot_id(slot_id)
    _validate_purpose(purpose)

    target_path = _dpapi_share_path(Path(vault_dir), slot_id, purpose=purpose)
    if not target_path.is_file():
        raise ProviderError(f"DPAPI {purpose} share not found for slot '{slot_id}'")
    try:
        ciphertext = target_path.read_bytes()
    except OSError as exc:
        raise ProviderError(
            f"Unable to read DPAPI {purpose} share for slot '{slot_id}': "
            f"{_clean_text(exc, type(exc).__name__)}"
        ) from None

    entropy = _dpapi_entropy(vault_id, slot_id, purpose=purpose)
    raw = dpapi_unprotect(ciphertext, entropy, crypt32=crypt32, kernel32=kernel32)
    if len(raw) != SHARE_LEN:
        raise ProviderError(
            f"DPAPI {purpose} share has invalid length ({len(raw)} bytes, expected {SHARE_LEN})"
        )
    return raw


def dpapi_delete_share(
    vault_dir: Path,
    slot_id: str,
    *,
    purpose: str = "session",
) -> None:
    """Best-effort zero-overwrite and delete a DPAPI share file (idempotent)."""
    _validate_slot_id(slot_id)
    _validate_purpose(purpose)

    target_path = _dpapi_share_path(Path(vault_dir), slot_id, purpose=purpose)
    if target_path.is_file():
        try:
            size = target_path.stat().st_size
            if size > 0:
                with target_path.open("r+b") as fh:
                    fh.write(b"\x00" * size)
                    fh.flush()
                    os.fsync(fh.fileno())
        except OSError:
            pass
    target_path.unlink(missing_ok=True)


class WindowsHelloProvider:
    """Presence-enforcing split-key unlock provider backed by Windows Hello + DPAPI."""

    slot_type: str = SLOT_TYPE
    label: str = "Windows Hello"
    enforces_user_presence: bool = True

    def __init__(
        self,
        vault_dir: Path | None = None,
        *,
        platform_name: str | None = None,
        runner: Callable[..., Any] | None = None,
        which_fn: Callable[[str], str | None] | None = None,
        crypt32: Any | None = None,
        kernel32: Any | None = None,
        probe_timeout: float = 10.0,
        verify_timeout: float = 60.0,
    ) -> None:
        self._vault_dir = (
            Path(vault_dir)
            if vault_dir is not None
            else Path.home() / ".key-manager" / "vault"
        )
        self._platform = platform_name if platform_name is not None else sys.platform
        self._runner = runner if runner is not None else subprocess.run
        self._which = which_fn if which_fn is not None else shutil.which
        self._crypt32 = crypt32
        self._kernel32 = kernel32
        self._probe_timeout = probe_timeout
        self._verify_timeout = verify_timeout

    # ------------------------------------------------------------------
    # WinRT PowerShell bridge helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _status(available: bool, detail: str) -> ProviderStatus:
        return ProviderStatus(
            slot_type=SLOT_TYPE,
            available=available,
            label="Windows Hello",
            enforces_user_presence=True,
            detail=detail,
        )

    @staticmethod
    def _parse_token(stdout: Any) -> str:
        if not isinstance(stdout, str):
            return ""
        lines = [line.strip() for line in stdout.splitlines() if line.strip()]
        return lines[-1] if lines else ""

    def _run_powershell(
        self,
        script: str,
        *,
        timeout: float,
        reason_env: str | None = None,
    ) -> Any:
        env = dict(os.environ)
        env.pop("KM_HELLO_REASON", None)
        if reason_env is not None:
            env["KM_HELLO_REASON"] = reason_env
        cmd = [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ]
        return self._runner(
            cmd,
            shell=False,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
            check=False,
        )

    def _verify_user_consent(self, reason: str) -> None:
        if self._platform != "win32":
            raise ProviderError("Windows Hello is only supported on Windows")
        if not self._which("powershell.exe"):
            raise ProviderError(
                "powershell.exe not found for Windows Hello WinRT bridge"
            )

        sanitized_reason = _sanitize_reason(reason)
        try:
            res = self._run_powershell(
                _PS_REQUEST_VERIFICATION,
                timeout=self._verify_timeout,
                reason_env=sanitized_reason,
            )
        except subprocess.TimeoutExpired:
            raise UserCancelledError(
                "Windows Hello verification timed out waiting for user presence"
            ) from None
        except (OSError, subprocess.SubprocessError) as exc:
            raise ProviderError(
                f"Windows Hello verification failed: {_clean_text(exc, type(exc).__name__)}"
            ) from None

        token = self._parse_token(getattr(res, "stdout", ""))
        returncode = getattr(res, "returncode", 1)
        if returncode == 0 and token == "Verified":
            return
        if token == "Canceled":
            raise UserCancelledError(
                "Windows Hello verification was cancelled by the user"
            )
        detail = token or _clean_text(getattr(res, "stderr", ""), f"exit {returncode}")
        raise ProviderError(f"Windows Hello verification failed: {detail}")

    # ------------------------------------------------------------------
    # UnlockProvider protocol
    # ------------------------------------------------------------------

    def probe(self) -> ProviderStatus:
        """Report Windows Hello WinRT availability without prompting the user."""
        try:
            if self._platform != "win32":
                return self._status(False, "Windows Hello is only supported on Windows")
            if not self._which("powershell.exe"):
                return self._status(
                    False,
                    "powershell.exe not found for Windows Hello WinRT bridge",
                )
            try:
                res = self._run_powershell(
                    _PS_CHECK_AVAILABILITY, timeout=self._probe_timeout
                )
            except subprocess.TimeoutExpired:
                return self._status(
                    False, "Windows Hello unavailable: availability check timed out"
                )
            except (OSError, subprocess.SubprocessError) as exc:
                return self._status(
                    False,
                    f"Windows Hello unavailable: {_clean_text(exc, type(exc).__name__)}",
                )

            token = self._parse_token(getattr(res, "stdout", ""))
            returncode = getattr(res, "returncode", 1)
            if returncode == 0 and token in ("Available", "0"):
                return self._status(
                    True,
                    "Windows Hello ready (recommended: password_session_plus_tap mode for cryptographic session isolation)",
                )
            detail_token = token or _clean_text(
                getattr(res, "stderr", ""), f"exit {returncode}"
            )
            return self._status(False, f"Windows Hello unavailable: {detail_token}")
        except Exception as exc:  # pragma: no cover - defensive: never crash startup
            return self._status(
                False, f"Windows Hello probe failed: {type(exc).__name__}"
            )

    def enroll(
        self, vault_id: str, slot_id: str, label: str, reason: str
    ) -> tuple[bytes, dict[str, Any]]:
        """Verify live Windows Hello consent, generate ``Share_tap``, and DPAPI-protect it."""
        _validate_vault_id(vault_id)
        _validate_slot_id(slot_id)
        prompt_reason = (reason or "").strip() or f"Enroll Windows Hello ({label or slot_id})"
        self._verify_user_consent(prompt_reason)

        share_tap = bytearray(os.urandom(SHARE_LEN))
        try:
            dpapi_store_share(
                self._vault_dir,
                vault_id,
                slot_id,
                share_tap,
                purpose="tap",
                crypt32=self._crypt32,
                kernel32=self._kernel32,
            )
            provider_params: dict[str, Any] = {
                "mode": "dpapi_plus_hello",
                "dpapi_session_file": f".dpapi-{slot_id}.bin",
                "dpapi_tap_file": f".dpapi-{slot_id}-tap.bin",
            }
            return bytes(share_tap), provider_params
        finally:
            platform_sec.zero_bytes(share_tap)

    def request_tap_share(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
        reason: str,
    ) -> bytes:
        """Require live Windows Hello verification before DPAPI-unprotecting ``Share_tap``."""
        _validate_vault_id(vault_id)
        _validate_slot_id(slot_id)
        del provider_params
        self._verify_user_consent(reason)
        return dpapi_load_share(
            self._vault_dir,
            vault_id,
            slot_id,
            purpose="tap",
            crypt32=self._crypt32,
            kernel32=self._kernel32,
        )

    def store_session_share(
        self,
        vault_id: str,
        slot_id: str,
        share_session: bytes,
        provider_params: dict[str, Any],
    ) -> None:
        """Persist 32-byte ``Share_session`` protected by Win32 DPAPI."""
        _validate_vault_id(vault_id)
        _validate_slot_id(slot_id)
        del provider_params
        if not isinstance(share_session, (bytes, bytearray)) or len(share_session) != SHARE_LEN:
            raise ProviderError(f"share_session must be {SHARE_LEN} bytes")
        dpapi_store_share(
            self._vault_dir,
            vault_id,
            slot_id,
            share_session,
            purpose="session",
            crypt32=self._crypt32,
            kernel32=self._kernel32,
        )

    def load_session_share(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
    ) -> bytes:
        """Load 32-byte ``Share_session`` from Win32 DPAPI storage."""
        _validate_vault_id(vault_id)
        _validate_slot_id(slot_id)
        del provider_params
        return dpapi_load_share(
            self._vault_dir,
            vault_id,
            slot_id,
            purpose="session",
            crypt32=self._crypt32,
            kernel32=self._kernel32,
        )

    def revoke(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
    ) -> None:
        """Securely delete both tap and session DPAPI shares for ``slot_id``."""
        _validate_vault_id(vault_id)
        _validate_slot_id(slot_id)
        del provider_params
        dpapi_delete_share(self._vault_dir, slot_id, purpose="tap")
        dpapi_delete_share(self._vault_dir, slot_id, purpose="session")


# Static conformance check (Protocol is runtime_checkable).
_PROTOCOL_CHECK: type[UnlockProvider] = WindowsHelloProvider  # type: ignore[assignment]
