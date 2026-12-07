"""FIDO2 CTAP2 ``hmac-secret`` unlock provider for Google Titan & YubiKey (``fido2_hmac``).

Supports dual transports without requiring Administrator privileges on Windows:
- **Windows (``win32`` non-Admin):** routes through native ``webauthn.dll`` via
  :class:`fido2.client.windows.WindowsClient` with ``allow_hmac_secret=True``.
- **macOS / Linux / elevated fallback:** enumerates USB/NFC authenticators via
  :class:`fido2.hid.CtapHidDevice` and :class:`fido2.client.Fido2Client` with
  :class:`fido2.ctap2.extensions.HmacSecretExtension(allow_hmac_secret=True)`.

Never uses ``fido2``'s stdin-reading ``CliInteraction`` (which would corrupt the
headless MCP ``stdio`` JSON-RPC transport) and never logs or persists secret key
shares in plaintext exceptions or status strings.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import closing
import ctypes
import ctypes.wintypes
from dataclasses import dataclass
import hashlib
import importlib
import inspect
import logging
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from typing import Any

from key_manager import macos_helper
from key_manager.platform_sec import atomic_write_bytes, secure_mkdir, zero_bytes
from key_manager.providers.base import (
    ProviderError,
    ProviderStatus,
    UnlockProvider,
    UserCancelledError,
)

try:
    from fido2.client import (
        ClientError as _FidoClientError,
        Fido2Client as _Fido2Client,
        PinRequiredError as _FidoPinRequiredError,
        UserInteraction as _FidoUserInteraction,
    )
    from fido2.ctap import CtapError as _FidoCtapError
    from fido2.ctap2.extensions import HmacSecretExtension as _HmacSecretExtension
    from fido2.hid import CtapHidDevice as _CtapHidDevice

    try:
        from fido2.client import DefaultClientDataCollector as _DefaultClientDataCollector
    except ImportError:  # python-fido2 1.x
        _DefaultClientDataCollector = None  # type: ignore[assignment]

    _FIDO2_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised when fido2 is absent
    _FidoClientError = None  # type: ignore[assignment,misc]
    _Fido2Client = None  # type: ignore[assignment,misc]
    _FidoPinRequiredError = None  # type: ignore[assignment,misc]
    _FidoUserInteraction = object  # type: ignore[assignment,misc]
    _FidoCtapError = None  # type: ignore[assignment,misc]
    _HmacSecretExtension = None  # type: ignore[assignment,misc]
    _CtapHidDevice = None  # type: ignore[assignment,misc]
    _DefaultClientDataCollector = None  # type: ignore[assignment,misc]
    _FIDO2_AVAILABLE = False

__all__ = [
    "DEFAULT_RP_ID",
    "DEFAULT_RP_NAME",
    "HMAC_SALT_LEN",
    "SHARE_LEN",
    "SLOT_ID_RE",
    "SLOT_TYPE",
    "Fido2HmacProvider",
]

logger = logging.getLogger(__name__)

SLOT_TYPE = "fido2_hmac"
DEFAULT_RP_ID = "key-manager.local"
DEFAULT_RP_NAME = "Key Manager MCP"
HMAC_SALT_LEN = 32
SHARE_LEN = 32
SLOT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

KEYCHAIN_SERVICE_PREFIX = "com.antigravity.key-manager"
CRYPTPROTECT_UI_FORBIDDEN = 0x01
_KEYCHAIN_TIMEOUT = 15.0
_SECRET_TOOL_TIMEOUT = 10.0

_CTAP_NO_CREDENTIALS = 0x2E
_CTAP_UNSUPPORTED_OPTION = 0x2B
_CTAP_PUAT_REQUIRED = 0x36
_CTAP_CANCEL_OR_TIMEOUT_CODES = frozenset({0x27, 0x2D, 0x2F, 0x3A})
_WIN_CANCEL_WINERRORS = frozenset({1223, -2147023673, -2146893770})
_WIN_CANCEL_MARKERS = (
    "error_cancelled",
    "nte_user_cancelled",
    "0x800704c7",
    "0x80090036",
    "user cancelled",
    "user canceled",
    "operation was canceled",
    "operation was cancelled",
)


class _DATA_BLOB(ctypes.Structure):
    """Win32 DPAPI ``CRYPTOAPI_BLOB`` structure (64-bit safe)."""

    _fields_ = [
        ("cbData", ctypes.wintypes.DWORD),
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


def _validate_vault_and_slot(vault_id: Any, slot_id: Any) -> tuple[str, str]:
    """Validate ``vault_id`` and ``slot_id`` against ``SLOT_ID_RE``."""
    if not isinstance(vault_id, str) or not vault_id.strip():
        raise ValueError("vault_id must be a non-empty string")
    if not isinstance(slot_id, str) or not SLOT_ID_RE.fullmatch(slot_id):
        raise ValueError(
            "Invalid slot_id: must be 1-64 characters matching "
            "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$"
        )
    return vault_id, slot_id


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii")


def _b64url_decode(value: Any, field_name: str) -> bytes:
    """Decode URL-safe base64 with missing-``=`` padding tolerance."""
    if not isinstance(value, str) or not value.strip():
        raise ProviderError(f"Missing or invalid {field_name} in FIDO2 provider metadata")
    token = value.strip()
    token += "=" * (-len(token) % 4)
    try:
        return base64.urlsafe_b64decode(token.encode("ascii"))
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise ProviderError(
            f"Corrupt base64 in {field_name} ({type(exc).__name__})"
        ) from None


def _ctap_code_int(code: Any) -> int | None:
    if isinstance(code, int):
        return int(code)
    val = getattr(code, "value", None)
    return int(val) if isinstance(val, int) else None


def _ctap_code_name(code: Any) -> str:
    return str(getattr(code, "name", "") or "")


def _is_ctap_error(exc: BaseException) -> bool:
    return (_FidoCtapError is not None and isinstance(exc, _FidoCtapError)) or (
        type(exc).__name__ == "CtapError" and hasattr(exc, "code")
    )


def _is_client_error(exc: BaseException) -> bool:
    return (_FidoClientError is not None and isinstance(exc, _FidoClientError)) or (
        type(exc).__name__ == "ClientError" and hasattr(exc, "code")
    )


def _is_pin_required_error(exc: BaseException) -> bool:
    return (_FidoPinRequiredError is not None and isinstance(exc, _FidoPinRequiredError)) or (
        type(exc).__name__ == "PinRequiredError"
    )


def _is_no_credentials_error(exc: BaseException) -> bool:
    if _is_ctap_error(exc):
        code = getattr(exc, "code", None)
        return _ctap_code_int(code) == _CTAP_NO_CREDENTIALS or _ctap_code_name(code) == "NO_CREDENTIALS"
    if _is_client_error(exc):
        cause = getattr(exc, "cause", None)
        if isinstance(cause, BaseException) and _is_no_credentials_error(cause):
            return True
        code = getattr(exc, "code", None)
        return _ctap_code_name(code) == "DEVICE_INELIGIBLE" or _ctap_code_int(code) == 4
    return False


def _is_uv_required_error(exc: BaseException) -> bool:
    if _is_pin_required_error(exc):
        return True
    if _is_ctap_error(exc):
        code = getattr(exc, "code", None)
        code_int = _ctap_code_int(code)
        code_name = _ctap_code_name(code)
        return code_int in (_CTAP_UNSUPPORTED_OPTION, _CTAP_PUAT_REQUIRED) or code_name in {
            "UNSUPPORTED_OPTION",
            "PIN_REQUIRED",
            "PUAT_REQUIRED",
            "UV_REQUIRED",
        }
    if _is_client_error(exc):
        cause = getattr(exc, "cause", None)
        if isinstance(cause, BaseException) and _is_ctap_error(cause):
            return _is_uv_required_error(cause)
        code = getattr(exc, "code", None)
        return _ctap_code_name(code) in {"CONFIGURATION_UNSUPPORTED", "BAD_REQUEST"} or _ctap_code_int(
            code
        ) in {2, 3}
    return False


def _is_user_cancelled_error(exc: BaseException) -> bool:
    if isinstance(exc, UserCancelledError):
        return True
    if _is_ctap_error(exc):
        code = getattr(exc, "code", None)
        return _ctap_code_int(code) in _CTAP_CANCEL_OR_TIMEOUT_CODES or _ctap_code_name(code) in {
            "KEEPALIVE_CANCEL",
            "OPERATION_DENIED",
            "USER_ACTION_TIMEOUT",
            "ACTION_TIMEOUT",
        }
    if _is_client_error(exc):
        code = getattr(exc, "code", None)
        code_name = _ctap_code_name(code)
        code_int = _ctap_code_int(code)
        if code_name == "TIMEOUT" or code_int == 5:
            return True
        cause = getattr(exc, "cause", None)
        if isinstance(cause, BaseException) and _is_user_cancelled_error(cause):
            return True
        if code_name == "OTHER_ERROR" or code_int == 1:
            msg = str(exc).lower()
            if any(marker in msg for marker in _WIN_CANCEL_MARKERS) or "timeout" in msg:
                return True
    if isinstance(exc, OSError):
        winerror = getattr(exc, "winerror", None)
        if isinstance(winerror, int) and winerror in _WIN_CANCEL_WINERRORS:
            return True
    msg = str(exc).lower()
    return any(marker in msg for marker in _WIN_CANCEL_MARKERS)


def _translate_fido_error(exc: BaseException, *, context: str) -> ProviderError:
    """Translate FIDO2/CTAP/transport exceptions into ``UserCancelledError`` or ``ProviderError``."""
    if isinstance(exc, UserCancelledError):
        return exc
    if isinstance(exc, ProviderError):
        return exc
    if _is_user_cancelled_error(exc):
        return UserCancelledError(f"{context}: cancelled or timed out waiting for FIDO2 key touch")
    if _is_no_credentials_error(exc):
        return ProviderError("No connected FIDO2 security key matched the enrolled credential")
    return ProviderError(f"{context}: {_clean_text(exc, type(exc).__name__)}")


def _device_label(dev: Any, fallback: str = "Google Titan / FIDO2 Key") -> str:
    desc = getattr(dev, "descriptor", None)
    candidate = (
        getattr(desc, "product_name", None)
        or getattr(dev, "product_name", None)
        or getattr(desc, "path", None)
    )
    return _clean_text(candidate, fallback)


def _extract_hmac_create_secret(reg_result: Any) -> bool | None:
    ext = getattr(reg_result, "client_extension_results", None)
    if ext is None:
        return None
    if isinstance(ext, Mapping) and "hmacCreateSecret" in ext:
        val = ext["hmacCreateSecret"]
        return bool(val) if val is not None else None
    attr = getattr(ext, "hmac_create_secret", None)
    return bool(attr) if attr is not None else None


def _extract_reg_credential_id(reg_result: Any) -> bytes:
    """Extract ``credential_id`` bytes from a ``RegistrationResponse`` across fido2 versions."""
    candidates: list[Any] = []
    resp = getattr(reg_result, "response", None)
    att_obj = getattr(resp, "attestation_object", None) or getattr(
        reg_result, "attestation_object", None
    )
    auth_data = getattr(att_obj, "auth_data", None)
    cred_data = getattr(auth_data, "credential_data", None)
    if cred_data is not None:
        candidates.append(getattr(cred_data, "credential_id", None))
    candidates.append(getattr(reg_result, "raw_id", None))
    for item in candidates:
        if isinstance(item, (bytes, bytearray)) and len(item) > 0:
            return bytes(item)
    raise ProviderError("FIDO2 registration response is missing credential_id")


def _extract_assertion_response(result: Any) -> Any:
    if hasattr(result, "get_response") and callable(result.get_response):
        return result.get_response(0)
    return result


def _extract_assertion_credential_id(result: Any, resp: Any) -> bytes | None:
    raw_id = getattr(resp, "raw_id", None)
    if isinstance(raw_id, (bytes, bytearray)) and len(raw_id) > 0:
        return bytes(raw_id)
    for target in (resp, result):
        cred = getattr(target, "credential", None)
        if isinstance(cred, Mapping) and isinstance(cred.get("id"), (bytes, bytearray)):
            return bytes(cred["id"])
        if cred is not None and isinstance(getattr(cred, "id", None), (bytes, bytearray)):
            return bytes(cred.id)
    if hasattr(result, "get_assertions") and callable(result.get_assertions):
        try:
            assertions = result.get_assertions()
            if assertions:
                cred = getattr(assertions[0], "credential", None)
                if isinstance(cred, Mapping) and isinstance(cred.get("id"), (bytes, bytearray)):
                    return bytes(cred["id"])
        except Exception:
            pass
    resp_id = getattr(resp, "id", None)
    if isinstance(resp_id, str) and resp_id:
        try:
            return _b64url_decode(resp_id, "assertion.id")
        except ProviderError:
            return None
    return None


def _extract_hmac_output1(result: Any, resp: Any) -> bytes:
    """Extract and validate 32-byte ``hmacGetSecret.output1`` from an assertion response."""
    ext = getattr(resp, "client_extension_results", None)
    if ext is None:
        ext = getattr(result, "client_extension_results", None)
    if ext is None:
        raise ProviderError("Authenticator assertion did not include extension results")

    raw_output1: Any = None
    hmac_out = getattr(ext, "hmac_get_secret", None)
    if hmac_out is not None:
        raw_output1 = (
            hmac_out.get("output1")
            if isinstance(hmac_out, Mapping)
            else getattr(hmac_out, "output1", None)
        )
    if raw_output1 is None and isinstance(ext, Mapping):
        hmac_dict = ext.get("hmacGetSecret")
        if isinstance(hmac_dict, Mapping):
            raw_output1 = hmac_dict.get("output1")
        elif hmac_dict is not None:
            raw_output1 = getattr(hmac_dict, "output1", None)

    if isinstance(raw_output1, (bytes, bytearray)):
        out = bytes(raw_output1)
    elif isinstance(raw_output1, str) and raw_output1:
        out = _b64url_decode(raw_output1, "hmacGetSecret.output1")
    else:
        raise ProviderError("Authenticator did not return hmac-secret output1")

    if len(out) != SHARE_LEN:
        raise ProviderError(
            f"Authenticator returned invalid hmac-secret output1 length ({len(out)} bytes)"
        )
    return out


class _HeadlessFidoInteraction(_FidoUserInteraction):
    """Non-interactive ``UserInteraction`` safe for headless MCP ``stdio`` transport.

    Never reads from ``sys.stdin`` and never writes prompts to ``sys.stdout``.
    """

    def __init__(
        self,
        *,
        on_prompt: Callable[[str], None] | None = None,
        pin_provider: Callable[[], str | None] | None = None,
    ) -> None:
        self._on_prompt = on_prompt
        self._pin_provider = pin_provider

    def _emit_prompt(self, message: str) -> None:
        if self._on_prompt is not None:
            self._on_prompt(message)
        else:
            logger.info("%s", message)
            print(message, file=sys.stderr, flush=True)

    def prompt_up(self) -> None:
        """Notify stderr/callback when the FIDO2 key awaits physical touch."""
        self._emit_prompt("Touch your FIDO2 security key to verify user presence.")

    def request_uv(self, permissions: Any = None, rd_id: str | None = None) -> bool:
        """Allow on-device biometric verification (e.g. YubiKey Bio) without stdin."""
        self._emit_prompt("Complete user verification on your FIDO2 security key.")
        return True

    def request_pin(self, permissions: Any = None, rd_id: str | None = None) -> str | None:
        """Return an injected PIN or fail cleanly without blocking ``sys.stdin``."""
        if self._pin_provider is not None:
            return self._pin_provider()
        raise ProviderError(
            "FIDO2 security key requires a PIN, which cannot be read interactively over "
            "headless MCP stdio; use Windows WebAuthn UI or Master Password fallback"
        )


@dataclass(frozen=True)
class _ParsedSlot:
    slot_id: str
    provider_params: dict[str, Any]
    credential_id: bytes
    hmac_salt: bytes
    rp_id: str
    user_verification: str


class Fido2HmacProvider:
    """Presence-enforcing split-key provider backed by FIDO2 CTAP2 ``hmac-secret``."""

    slot_type: str = SLOT_TYPE
    label: str = "FIDO2 Security Key"
    enforces_user_presence: bool = True

    def __init__(
        self,
        vault_dir: Path | None = None,
        *,
        rp_id: str = DEFAULT_RP_ID,
        rp_name: str = DEFAULT_RP_NAME,
        platform_name: str | None = None,
        hid_device_lister: Callable[[], Iterable[Any]] | None = None,
        fido2_client_factory: Callable[[Any, str], Any] | None = None,
        windows_client_factory: Callable[[str], Any] | None = None,
        windows_client_available: Callable[[], bool] | None = None,
        is_windows_admin: Callable[[], bool] | None = None,
        session_store_backend: Any | None = None,
        on_prompt: Callable[[str], None] | None = None,
        pin_provider: Callable[[], str | None] | None = None,
        macos_helper_ensurer: Callable[..., Path] | None = None,
        macos_helper_invoker: Callable[..., dict[str, Any]] | None = None,
        secret_tool_runner: Callable[..., Any] | None = None,
        secret_tool_which: Callable[[str], str | None] | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self._vault_dir = (
            Path(vault_dir) if vault_dir is not None else Path.home() / ".key-manager" / "vault"
        )
        self._rp_id = rp_id or DEFAULT_RP_ID
        self._rp_name = rp_name or DEFAULT_RP_NAME
        self._platform = platform_name if platform_name is not None else sys.platform
        self._hid_device_lister = hid_device_lister
        self._fido2_client_factory = fido2_client_factory
        self._windows_client_factory = windows_client_factory
        self._windows_client_available = windows_client_available
        self._is_windows_admin = is_windows_admin
        self._session_store_backend = session_store_backend
        self._on_prompt = on_prompt
        self._pin_provider = pin_provider
        self._macos_helper_ensurer = macos_helper_ensurer
        self._macos_helper_invoker = macos_helper_invoker
        self._secret_tool_runner = secret_tool_runner
        self._secret_tool_which = secret_tool_which
        self._environ: Mapping[str, str] = environ if environ is not None else os.environ

    # ------------------------------------------------------------------
    # Transport selection & client factories
    # ------------------------------------------------------------------

    @staticmethod
    def _has_fido2() -> bool:
        if not _FIDO2_AVAILABLE:
            return False
        try:
            importlib.import_module("fido2")
        except ImportError:
            return False
        return True

    @staticmethod
    def _default_is_windows_admin() -> bool:
        try:
            windll = getattr(ctypes, "windll", None)
            if windll is None:
                return False
            return bool(windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False

    @staticmethod
    def _import_windows_client_cls() -> Any:
        from fido2.client.windows import WindowsClient

        return WindowsClient

    def _check_windows_client_available(self) -> bool:
        if self._windows_client_available is not None:
            return bool(self._windows_client_available())
        try:
            win_cls = self._import_windows_client_cls()
            return bool(win_cls.is_available())
        except (ImportError, AttributeError, OSError):
            return False

    def _should_use_windows_client(self) -> bool:
        if self._platform != "win32":
            return False
        if not self._check_windows_client_available():
            return False
        admin_fn = self._is_windows_admin or self._default_is_windows_admin
        return not bool(admin_fn())

    def _build_windows_client(self, rp_id: str) -> Any:
        if self._windows_client_factory is not None:
            return self._windows_client_factory(rp_id)
        try:
            win_cls = self._import_windows_client_cls()
        except (ImportError, AttributeError, OSError) as exc:
            raise ProviderError(
                f"Windows WebAuthn client unavailable: {_clean_text(exc, type(exc).__name__)}"
            ) from None
        origin = f"https://{rp_id}"
        if _DefaultClientDataCollector is not None:
            try:
                return win_cls(
                    client_data_collector=_DefaultClientDataCollector(origin),
                    allow_hmac_secret=True,
                )
            except TypeError:
                pass
        return win_cls(origin, allow_hmac_secret=True)

    def _build_hid_client(self, dev: Any, rp_id: str) -> Any:
        if self._fido2_client_factory is not None:
            return self._fido2_client_factory(dev, rp_id)
        if not self._has_fido2() or _Fido2Client is None or _HmacSecretExtension is None:
            raise ProviderError("python-fido2 dependency is not installed")
        origin = f"https://{rp_id}"
        interaction = _HeadlessFidoInteraction(
            on_prompt=self._on_prompt,
            pin_provider=self._pin_provider,
        )
        extensions = [_HmacSecretExtension(allow_hmac_secret=True)]
        if _DefaultClientDataCollector is not None:
            try:
                return _Fido2Client(
                    dev,
                    client_data_collector=_DefaultClientDataCollector(origin),
                    user_interaction=interaction,
                    extensions=extensions,
                )
            except TypeError:
                pass
        return _Fido2Client(
            dev,
            origin,
            user_interaction=interaction,
            extensions=extensions,
        )

    def _list_hid_devices(self) -> Iterable[Any]:
        if self._hid_device_lister is not None:
            return self._hid_device_lister()
        if _CtapHidDevice is None:
            raise ProviderError("python-fido2 HID transport is unavailable")
        return _CtapHidDevice.list_devices()

    @staticmethod
    def _close_device(dev: Any) -> None:
        close_fn = getattr(dev, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass

    def _iter_hmac_hid_clients(
        self, rp_id: str | None = None
    ) -> Iterator[tuple[Any, Any]]:
        """Yield ``(dev, client)`` pairs for connected HID keys supporting ``hmac-secret``."""
        target_rp = rp_id or self._rp_id
        for dev in self._list_hid_devices():
            try:
                client = self._build_hid_client(dev, target_rp)
                info = getattr(client, "info", None)
                exts = getattr(info, "extensions", None) or ()
                if "hmac-secret" not in exts:
                    continue
                yield dev, client
            finally:
                self._close_device(dev)

    # ------------------------------------------------------------------
    # UnlockProvider.probe()
    # ------------------------------------------------------------------

    def _status(self, available: bool, detail: str) -> ProviderStatus:
        return ProviderStatus(
            slot_type=SLOT_TYPE,
            available=available,
            label=self.label,
            enforces_user_presence=True,
            detail=detail,
        )

    def probe(self) -> ProviderStatus:
        """Report FIDO2 ``hmac-secret`` availability without prompting for user touch."""
        if not self._has_fido2():
            return self._status(False, "python-fido2 dependency is not installed")
        try:
            if self._should_use_windows_client():
                return self._status(
                    True,
                    "Windows WebAuthn (webauthn.dll) ready for FIDO2 security key",
                )
            total_devices = 0
            hmac_labels: list[str] = []
            last_transport_error: str | None = None

            for dev in self._list_hid_devices():
                total_devices += 1
                try:
                    client = self._build_hid_client(dev, self._rp_id)
                    info = getattr(client, "info", None)
                    exts = getattr(info, "extensions", None) or ()
                    if "hmac-secret" in exts:
                        hmac_labels.append(_device_label(dev))
                except Exception as exc:
                    if _is_ctap_error(exc) or isinstance(exc, (OSError, ProviderError)):
                        last_transport_error = _clean_text(exc, type(exc).__name__)
                    else:
                        last_transport_error = type(exc).__name__
                finally:
                    self._close_device(dev)

            if hmac_labels:
                summary = ", ".join(hmac_labels)
                return self._status(
                    True,
                    f"Detected {len(hmac_labels)} FIDO2 security key(s) with hmac-secret ({summary})",
                )
            if total_devices > 0:
                if last_transport_error is not None:
                    return self._status(
                        False,
                        f"FIDO2 HID transport error while probing device: {last_transport_error}",
                    )
                return self._status(
                    False,
                    "Connected FIDO2 authenticator does not support CTAP2 hmac-secret",
                )
            return self._status(False, "No FIDO2 security key detected over USB/HID")
        except Exception as exc:
            return self._status(
                False,
                f"FIDO2 probe failed: {_clean_text(exc, type(exc).__name__)}",
            )

    # ------------------------------------------------------------------
    # Enrollment & Assertion Ceremonies
    # ------------------------------------------------------------------

    @staticmethod
    def _make_credential_with_uv_retry(
        client: Any, create_options: dict[str, Any]
    ) -> tuple[Any, str]:
        """Call ``client.make_credential``, retrying once with ``preferred`` if UV is required."""
        effective_uv = "discouraged"
        try:
            return client.make_credential(create_options), effective_uv
        except Exception as exc:
            if not _is_uv_required_error(exc):
                raise
            retry_options = dict(create_options)
            retry_selection = dict(create_options["authenticatorSelection"])
            retry_selection["userVerification"] = "preferred"
            retry_options["authenticatorSelection"] = retry_selection
            effective_uv = "preferred"
            return client.make_credential(retry_options), effective_uv

    @staticmethod
    def _get_assertion_with_uv_retry(
        client: Any,
        *,
        rp_id: str,
        allow_credentials: list[dict[str, Any]],
        hmac_salt: bytes,
        uv: str,
    ) -> Any:
        """Call ``client.get_assertion`` with ``hmacGetSecret``, retrying UV once if needed."""
        options: dict[str, Any] = {
            "rpId": rp_id,
            "challenge": os.urandom(32),
            "allowCredentials": allow_credentials,
            "userVerification": uv,
            "extensions": {"hmacGetSecret": {"salt1": hmac_salt}},
        }
        try:
            return client.get_assertion(options)
        except Exception as exc:
            if uv == "discouraged" and _is_uv_required_error(exc):
                retry_options = dict(options)
                retry_options["userVerification"] = "preferred"
                return client.get_assertion(retry_options)
            raise

    def _assertion_hmac_secret(
        self,
        client: Any,
        *,
        rp_id: str,
        credential_id: bytes,
        hmac_salt: bytes,
        user_verification: str,
    ) -> bytes:
        """Perform an assertion ceremony on ``client`` and return 32-byte ``Share_tap``."""
        try:
            result = self._get_assertion_with_uv_retry(
                client,
                rp_id=rp_id,
                allow_credentials=[{"type": "public-key", "id": credential_id}],
                hmac_salt=hmac_salt,
                uv=user_verification,
            )
        except Exception as exc:
            raise _translate_fido_error(exc, context="FIDO2 assertion failed") from None
        resp = _extract_assertion_response(result)
        return _extract_hmac_output1(result, resp)

    def enroll(
        self, vault_id: str, slot_id: str, label: str, reason: str
    ) -> tuple[bytes, dict[str, Any]]:
        """Enroll a Google Titan / YubiKey credential and derive initial ``Share_tap``."""
        _validate_vault_and_slot(vault_id, slot_id)
        del reason  # presence is enforced physically by the hardware key / WebAuthn UI

        user_id = hashlib.sha256(
            f"km:v2:fido2-user:{vault_id}:{slot_id}".encode("utf-8")
        ).digest()[:32]
        create_options: dict[str, Any] = {
            "rp": {"id": self._rp_id, "name": self._rp_name},
            "user": {
                "id": user_id,
                "name": f"key-manager:{slot_id}",
                "displayName": (label or "").strip() or f"Key Manager ({slot_id})",
            },
            "challenge": os.urandom(32),
            "pubKeyCredParams": [
                {"type": "public-key", "alg": -7},
                {"type": "public-key", "alg": -8},
                {"type": "public-key", "alg": -257},
            ],
            "authenticatorSelection": {
                "residentKey": "discouraged",
                "requireResidentKey": False,
                "userVerification": "discouraged",
            },
            "attestation": "none",
            "extensions": {"hmacCreateSecret": True},
        }

        hmac_salt = os.urandom(HMAC_SALT_LEN)
        share_buf = bytearray()
        try:
            if self._should_use_windows_client():
                client = self._build_windows_client(self._rp_id)
                try:
                    reg_result, effective_uv = self._make_credential_with_uv_retry(
                        client, create_options
                    )
                except Exception as exc:
                    raise _translate_fido_error(
                        exc, context="FIDO2 Windows WebAuthn enrollment failed"
                    ) from None

                approved = _extract_hmac_create_secret(reg_result)
                if approved is False:
                    raise ProviderError(
                        "Authenticator did not enable hmac-secret for the enrolled credential"
                    )
                credential_id = _extract_reg_credential_id(reg_result)
                share_buf = bytearray(
                    self._assertion_hmac_secret(
                        client,
                        rp_id=self._rp_id,
                        credential_id=credential_id,
                        hmac_salt=hmac_salt,
                        user_verification=effective_uv,
                    )
                )
                device_label = "Windows WebAuthn Security Key"
            else:
                with closing(self._iter_hmac_hid_clients(self._rp_id)) as clients:
                    pair = next(clients, None)
                    if pair is None:
                        raise ProviderError(
                            "No FIDO2 security key supporting hmac-secret is connected"
                        )
                    dev, client = pair
                    try:
                        reg_result, effective_uv = self._make_credential_with_uv_retry(
                            client, create_options
                        )
                    except Exception as exc:
                        raise _translate_fido_error(
                            exc, context="FIDO2 HID enrollment failed"
                        ) from None

                    approved = _extract_hmac_create_secret(reg_result)
                    if approved is not True:
                        raise ProviderError(
                            "Authenticator did not enable hmac-secret for the enrolled credential"
                        )
                    credential_id = _extract_reg_credential_id(reg_result)
                    share_buf = bytearray(
                        self._assertion_hmac_secret(
                            client,
                            rp_id=self._rp_id,
                            credential_id=credential_id,
                            hmac_salt=hmac_salt,
                            user_verification=effective_uv,
                        )
                    )
                    device_label = _device_label(dev)

            provider_params: dict[str, Any] = {
                "credential_id_b64": _b64url_encode(credential_id),
                "hmac_salt_b64": _b64url_encode(hmac_salt),
                "rp_id": self._rp_id,
                "user_verification": effective_uv,
                "device_label": device_label,
            }
            return bytes(share_buf), provider_params
        finally:
            zero_bytes(share_buf)

    @staticmethod
    def _parse_slot(
        slot_id: str,
        provider_params: Mapping[str, Any] | None,
        *,
        default_rp_id: str,
    ) -> _ParsedSlot:
        if not isinstance(provider_params, Mapping):
            raise ProviderError("FIDO2 provider_params must be a mapping")
        cred_id = _b64url_decode(provider_params.get("credential_id_b64"), "credential_id_b64")
        if not cred_id:
            raise ProviderError("credential_id_b64 decoded to empty bytes")
        hmac_salt = _b64url_decode(provider_params.get("hmac_salt_b64"), "hmac_salt_b64")
        if len(hmac_salt) != HMAC_SALT_LEN:
            raise ProviderError(
                f"hmac_salt_b64 must decode to {HMAC_SALT_LEN} bytes (got {len(hmac_salt)})"
            )
        rp_id = str(provider_params.get("rp_id") or default_rp_id)
        uv = str(provider_params.get("user_verification") or "discouraged")
        return _ParsedSlot(
            slot_id=slot_id,
            provider_params=dict(provider_params),
            credential_id=cred_id,
            hmac_salt=hmac_salt,
            rp_id=rp_id,
            user_verification=uv,
        )

    def _build_allow_list_entries(
        self,
        primary: _ParsedSlot,
        extra_descriptors: Any,
    ) -> tuple[list[dict[str, Any]], dict[bytes, _ParsedSlot]]:
        entries: list[dict[str, Any]] = [{"type": "public-key", "id": primary.credential_id}]
        by_cred_id: dict[bytes, _ParsedSlot] = {primary.credential_id: primary}
        if isinstance(extra_descriptors, Sequence) and not isinstance(
            extra_descriptors, (str, bytes, bytearray)
        ):
            for item in extra_descriptors:
                if not isinstance(item, Mapping):
                    continue
                extra_slot_id = str(item.get("slot_id") or primary.slot_id)
                parsed = self._parse_slot(
                    extra_slot_id,
                    item,
                    default_rp_id=primary.rp_id,
                )
                if parsed.credential_id not in by_cred_id:
                    by_cred_id[parsed.credential_id] = parsed
                    entries.append({"type": "public-key", "id": parsed.credential_id})
        return entries, by_cred_id

    def request_tap_share(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
        reason: str,
    ) -> bytes:
        """Prompt for FIDO2 touch and deterministically derive 32-byte ``Share_tap``."""
        _validate_vault_and_slot(vault_id, slot_id)
        del reason
        primary = self._parse_slot(slot_id, provider_params, default_rp_id=self._rp_id)
        allow_list, by_cred_id = self._build_allow_list_entries(
            primary, provider_params.get("allow_credentials") if isinstance(provider_params, Mapping) else None
        )

        if self._should_use_windows_client():
            client = self._build_windows_client(primary.rp_id)
            try:
                result = self._get_assertion_with_uv_retry(
                    client,
                    rp_id=primary.rp_id,
                    allow_credentials=allow_list,
                    hmac_salt=primary.hmac_salt,
                    uv=primary.user_verification,
                )
            except Exception as exc:
                raise _translate_fido_error(
                    exc, context="FIDO2 Windows WebAuthn unlock failed"
                ) from None
            resp = _extract_assertion_response(result)
            matched_id = _extract_assertion_credential_id(result, resp)
            if (
                matched_id is not None
                and matched_id in by_cred_id
                and by_cred_id[matched_id].hmac_salt != primary.hmac_salt
            ):
                matched = by_cred_id[matched_id]
                return self._assertion_hmac_secret(
                    client,
                    rp_id=matched.rp_id,
                    credential_id=matched.credential_id,
                    hmac_salt=matched.hmac_salt,
                    user_verification=matched.user_verification,
                )
            return _extract_hmac_output1(result, resp)

        matched_any_device = False
        with closing(self._iter_hmac_hid_clients(primary.rp_id)) as clients:
            for _dev, client in clients:
                matched_any_device = True
                try:
                    result = self._get_assertion_with_uv_retry(
                        client,
                        rp_id=primary.rp_id,
                        allow_credentials=allow_list,
                        hmac_salt=primary.hmac_salt,
                        uv=primary.user_verification,
                    )
                except Exception as exc:
                    if _is_no_credentials_error(exc):
                        continue
                    raise _translate_fido_error(
                        exc, context="FIDO2 HID unlock failed"
                    ) from None

                resp = _extract_assertion_response(result)
                matched_id = _extract_assertion_credential_id(result, resp)
                if (
                    matched_id is not None
                    and matched_id in by_cred_id
                    and by_cred_id[matched_id].hmac_salt != primary.hmac_salt
                ):
                    matched = by_cred_id[matched_id]
                    return self._assertion_hmac_secret(
                        client,
                        rp_id=matched.rp_id,
                        credential_id=matched.credential_id,
                        hmac_salt=matched.hmac_salt,
                        user_verification=matched.user_verification,
                    )
                return _extract_hmac_output1(result, resp)

        if not matched_any_device:
            raise ProviderError("No FIDO2 security key supporting hmac-secret is connected")
        raise ProviderError("No connected FIDO2 security key matched the enrolled credential")

    @staticmethod
    def _precheck_hid_matching_slot(
        client: Any,
        rp_id: str,
        slots: Sequence[_ParsedSlot],
        by_cred_id: Mapping[bytes, _ParsedSlot],
    ) -> tuple[bool, _ParsedSlot | None]:
        """Run non-interactive ``up=False`` CTAP2 check when exposed by ``client``.

        Returns ``(checked, matched_slot)``. When ``checked`` is ``True`` and
        ``matched_slot`` is ``None``, the connected key confirmed it holds none
        of ``slots`` and can be skipped without prompting for touch.
        """
        ctap2 = getattr(getattr(client, "_backend", None), "ctap2", None) or getattr(
            client, "ctap2", None
        )
        if ctap2 is None or not hasattr(ctap2, "get_assertions"):
            return False, None

        allow_cbor = [{"type": "public-key", "id": s.credential_id} for s in slots]
        try:
            assertions = ctap2.get_assertions(
                rp_id,
                b"\x00" * 32,
                allow_cbor,
                None,
                {"up": False},
            )
            if assertions:
                cred = getattr(assertions[0], "credential", None)
                cred_id = cred.get("id") if isinstance(cred, Mapping) else getattr(cred, "id", None)
                if isinstance(cred_id, (bytes, bytearray)):
                    matched = by_cred_id.get(bytes(cred_id))
                    if matched is not None:
                        return True, matched
            return False, None
        except Exception as exc:
            if _is_no_credentials_error(exc):
                return True, None
            return False, None

    def request_tap_for_enrolled_slots(
        self,
        vault_id: str,
        enrolled_slots: Sequence[Mapping[str, Any] | Any],
        reason: str,
    ) -> tuple[str, bytes]:
        """Match any enrolled FIDO2 key via ``allowList`` and return ``(slot_id, Share_tap)``."""
        if not isinstance(vault_id, str) or not vault_id.strip():
            raise ValueError("vault_id must be a non-empty string")
        if not enrolled_slots:
            raise ProviderError("No enrolled fido2_hmac slots provided")

        parsed_slots: list[_ParsedSlot] = []
        for entry in enrolled_slots:
            if isinstance(entry, Mapping):
                s_id = entry.get("slot_id")
                params = entry.get("provider_params")
            else:
                s_id = getattr(entry, "slot_id", None)
                params = getattr(entry, "provider_params", None)
            _, valid_slot_id = _validate_vault_and_slot(vault_id, s_id)
            parsed_slots.append(
                self._parse_slot(valid_slot_id, params, default_rp_id=self._rp_id)
            )

        if len(parsed_slots) == 1:
            only = parsed_slots[0]
            share = self.request_tap_share(
                vault_id, only.slot_id, only.provider_params, reason
            )
            return only.slot_id, share

        by_cred_id: dict[bytes, _ParsedSlot] = {s.credential_id: s for s in parsed_slots}
        allow_list = [{"type": "public-key", "id": s.credential_id} for s in parsed_slots]
        lead = parsed_slots[0]

        if self._should_use_windows_client():
            client = self._build_windows_client(lead.rp_id)
            try:
                result = self._get_assertion_with_uv_retry(
                    client,
                    rp_id=lead.rp_id,
                    allow_credentials=allow_list,
                    hmac_salt=lead.hmac_salt,
                    uv=lead.user_verification,
                )
            except Exception as exc:
                raise _translate_fido_error(
                    exc, context="FIDO2 Windows WebAuthn multi-key unlock failed"
                ) from None
            resp = _extract_assertion_response(result)
            matched_id = _extract_assertion_credential_id(result, resp)
            matched = by_cred_id.get(matched_id) if matched_id is not None else lead
            if matched is None:
                raise ProviderError("Windows WebAuthn returned an unrecognized credential_id")
            if matched.hmac_salt == lead.hmac_salt:
                return matched.slot_id, _extract_hmac_output1(result, resp)
            share = self.request_tap_share(
                vault_id, matched.slot_id, matched.provider_params, reason
            )
            return matched.slot_id, share

        any_device = False
        with closing(self._iter_hmac_hid_clients(lead.rp_id)) as clients:
            for _dev, client in clients:
                any_device = True
                checked, pre_matched = self._precheck_hid_matching_slot(
                    client, lead.rp_id, parsed_slots, by_cred_id
                )
                if checked and pre_matched is None:
                    continue
                if pre_matched is not None:
                    share = self._assertion_hmac_secret(
                        client,
                        rp_id=pre_matched.rp_id,
                        credential_id=pre_matched.credential_id,
                        hmac_salt=pre_matched.hmac_salt,
                        user_verification=pre_matched.user_verification,
                    )
                    return pre_matched.slot_id, share

                try:
                    result = self._get_assertion_with_uv_retry(
                        client,
                        rp_id=lead.rp_id,
                        allow_credentials=allow_list,
                        hmac_salt=lead.hmac_salt,
                        uv=lead.user_verification,
                    )
                except Exception as exc:
                    if _is_no_credentials_error(exc):
                        continue
                    raise _translate_fido_error(
                        exc, context="FIDO2 HID multi-key unlock failed"
                    ) from None

                resp = _extract_assertion_response(result)
                matched_id = _extract_assertion_credential_id(result, resp)
                matched = by_cred_id.get(matched_id) if matched_id is not None else lead
                if matched is None:
                    raise ProviderError("FIDO2 key returned an unrecognized credential_id")
                if matched.hmac_salt == lead.hmac_salt:
                    return matched.slot_id, _extract_hmac_output1(result, resp)
                share = self._assertion_hmac_secret(
                    client,
                    rp_id=matched.rp_id,
                    credential_id=matched.credential_id,
                    hmac_salt=matched.hmac_salt,
                    user_verification=matched.user_verification,
                )
                return matched.slot_id, share

        if not any_device:
            raise ProviderError("No FIDO2 security key supporting hmac-secret is connected")
        raise ProviderError("No connected FIDO2 security key matched any enrolled credential")

    # ------------------------------------------------------------------
    # Cross-platform Share_session persistence & revocation
    # ------------------------------------------------------------------

    def _macos_invoke(self, payload: dict[str, Any], *, context: str) -> dict[str, Any]:
        ensurer = self._macos_helper_ensurer or macos_helper.ensure_macos_helper
        invoker = self._macos_helper_invoker or macos_helper.invoke_macos_helper
        try:
            helper_path = ensurer()
            resp = invoker(payload, helper_path=helper_path, timeout=_KEYCHAIN_TIMEOUT)
        except (
            macos_helper.HelperBuildError,
            macos_helper.HelperInvocationError,
            OSError,
            ValueError,
        ) as exc:
            raise ProviderError(
                f"{context}: macOS helper unavailable ({type(exc).__name__}: "
                f"{_clean_text(exc, 'unknown error')})"
            ) from None
        if not isinstance(resp, dict):
            raise ProviderError(f"{context}: macOS helper returned an invalid response")
        return resp

    def _dpapi_path(self, slot_id: str) -> Path:
        return self._vault_dir / f".dpapi-{slot_id}.bin"

    @staticmethod
    def _dpapi_entropy(vault_id: str, slot_id: str) -> bytes:
        return f"km:v2:dpapi:session:{vault_id}:{slot_id}".encode("utf-8")

    @staticmethod
    def _load_windows_dpapi_module() -> Any | None:
        try:
            return importlib.import_module("key_manager.providers.windows")
        except ImportError:
            return None

    @staticmethod
    def _call_windows_dpapi_helper(
        fn: Any,
        *,
        vault_dir: Path,
        vault_id: str,
        slot_id: str,
        share: bytes | None = None,
    ) -> Any:
        params = set(inspect.signature(fn).parameters)
        kwargs: dict[str, Any] = {}
        if "vault_dir" in params:
            kwargs["vault_dir"] = vault_dir
        if "vault_id" in params:
            kwargs["vault_id"] = vault_id
        if "slot_id" in params:
            kwargs["slot_id"] = slot_id
        if share is not None:
            for key in ("share", "share_session", "data"):
                if key in params:
                    kwargs[key] = share
                    break
        return fn(**kwargs)

    @staticmethod
    def _dpapi_crypt_protect(plaintext: bytes, entropy: bytes) -> bytes:
        windll = getattr(ctypes, "windll", None)
        if windll is None:
            raise ProviderError("Windows DPAPI (ctypes.windll) is unavailable on this host")
        crypt32 = windll.crypt32
        kernel32 = windll.kernel32
        crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(_DATA_BLOB),
            ctypes.c_wchar_p,
            ctypes.POINTER(_DATA_BLOB),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.wintypes.DWORD,
            ctypes.POINTER(_DATA_BLOB),
        ]
        crypt32.CryptProtectData.restype = ctypes.wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        pt_buf = (ctypes.c_ubyte * len(plaintext)).from_buffer_copy(plaintext)
        ent_buf = (ctypes.c_ubyte * len(entropy)).from_buffer_copy(entropy)
        in_blob = _DATA_BLOB(len(plaintext), pt_buf)
        ent_blob = _DATA_BLOB(len(entropy), ent_buf)
        out_blob = _DATA_BLOB()

        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        ctypes.memset(ctypes.addressof(pt_buf), 0, len(plaintext))
        if not ok:
            raise ProviderError("Windows DPAPI CryptProtectData failed")
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                kernel32.LocalFree(out_blob.pbData)

    @staticmethod
    def _dpapi_crypt_unprotect(ciphertext: bytes, entropy: bytes) -> bytearray:
        windll = getattr(ctypes, "windll", None)
        if windll is None:
            raise ProviderError("Windows DPAPI (ctypes.windll) is unavailable on this host")
        crypt32 = windll.crypt32
        kernel32 = windll.kernel32
        crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(_DATA_BLOB),
            ctypes.POINTER(ctypes.c_wchar_p),
            ctypes.POINTER(_DATA_BLOB),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.wintypes.DWORD,
            ctypes.POINTER(_DATA_BLOB),
        ]
        crypt32.CryptUnprotectData.restype = ctypes.wintypes.BOOL
        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        ct_buf = (ctypes.c_ubyte * len(ciphertext)).from_buffer_copy(ciphertext)
        ent_buf = (ctypes.c_ubyte * len(entropy)).from_buffer_copy(entropy)
        in_blob = _DATA_BLOB(len(ciphertext), ct_buf)
        ent_blob = _DATA_BLOB(len(entropy), ent_buf)
        out_blob = _DATA_BLOB()

        ok = crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            ctypes.byref(ent_blob),
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            ctypes.byref(out_blob),
        )
        if not ok:
            raise ProviderError("Windows DPAPI CryptUnprotectData failed")
        try:
            return bytearray(ctypes.string_at(out_blob.pbData, out_blob.cbData))
        finally:
            if out_blob.pbData:
                ctypes.memset(out_blob.pbData, 0, out_blob.cbData)
                kernel32.LocalFree(out_blob.pbData)

    def _linux_secret_tool_cmd(self) -> str | None:
        which_fn = self._secret_tool_which or shutil.which
        tool_path = which_fn("secret-tool")
        dbus_addr = self._environ.get("DBUS_SESSION_BUS_ADDRESS")
        if not tool_path or not dbus_addr:
            return None
        return tool_path

    def _linux_run(self, args: list[str], *, input_text: str | None = None) -> subprocess.CompletedProcess[str]:
        runner = self._secret_tool_runner or subprocess.run
        try:
            return runner(
                args,
                input=input_text,
                text=True,
                capture_output=True,
                timeout=_SECRET_TOOL_TIMEOUT,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ProviderError(
                f"Linux secret-tool invocation failed: {_clean_text(exc, type(exc).__name__)}"
            ) from None

    @staticmethod
    def _decode_share_b64(raw: Any, *, context: str) -> bytes:
        if not isinstance(raw, str) or not raw.strip():
            raise ProviderError(f"{context}: OS keystore response is missing the session share")
        buf = bytearray()
        try:
            try:
                buf = bytearray(base64.b64decode(raw.strip().encode("ascii"), validate=True))
            except (binascii.Error, ValueError, UnicodeEncodeError):
                raise ProviderError(
                    f"{context}: OS keystore returned an invalid session share encoding"
                ) from None
            if len(buf) != SHARE_LEN:
                raise ProviderError(
                    f"{context}: OS keystore returned a session share of invalid length "
                    f"({len(buf)} bytes, expected {SHARE_LEN})"
                )
            return bytes(buf)
        finally:
            zero_bytes(buf)

    def store_session_share(
        self,
        vault_id: str,
        slot_id: str,
        share_session: bytes,
        provider_params: dict[str, Any],
    ) -> None:
        """Persist 32-byte ``Share_session`` in the host OS keystore or DPAPI store."""
        _validate_vault_and_slot(vault_id, slot_id)
        if not isinstance(share_session, (bytes, bytearray)) or len(share_session) != SHARE_LEN:
            raise ProviderError(f"share_session must be {SHARE_LEN} bytes")

        if self._session_store_backend is not None:
            self._session_store_backend.store_session_share(
                vault_id, slot_id, bytes(share_session), provider_params
            )
            return

        if self._platform == "darwin":
            payload = {
                "action": "store-share",
                "keychain_service": f"{KEYCHAIN_SERVICE_PREFIX}.{vault_id}",
                "account": f"fido2-session:{slot_id}",
                "label": "Key Manager FIDO2 Session Share",
                "share_b64": base64.b64encode(bytes(share_session)).decode("ascii"),
            }
            try:
                resp = self._macos_invoke(
                    payload, context="Storing FIDO2 session share failed"
                )
            finally:
                payload["share_b64"] = ""
            if resp.get("ok") is not True:
                raise ProviderError(
                    "Storing FIDO2 session share failed: "
                    f"{_clean_text(resp.get('error') or resp.get('error_code'), 'unknown error')}"
                )
            return

        if self._platform == "win32":
            win_mod = self._load_windows_dpapi_module()
            store_fn = getattr(win_mod, "dpapi_store_share", None) if win_mod is not None else None
            if callable(store_fn):
                try:
                    self._call_windows_dpapi_helper(
                        store_fn,
                        vault_dir=self._vault_dir,
                        vault_id=vault_id,
                        slot_id=slot_id,
                        share=bytes(share_session),
                    )
                    return
                except TypeError:
                    pass
            secure_mkdir(self._vault_dir, 0o700)
            encrypted = self._dpapi_crypt_protect(
                bytes(share_session), self._dpapi_entropy(vault_id, slot_id)
            )
            atomic_write_bytes(self._dpapi_path(slot_id), encrypted, 0o600)
            return

        tool_path = self._linux_secret_tool_cmd()
        if tool_path is None:
            raise ProviderError(
                "OS keystore unavailable on headless Linux; configure vault "
                "session_mode='password_session_plus_tap'"
            )
        share_b64 = base64.b64encode(bytes(share_session)).decode("ascii")
        try:
            res = self._linux_run(
                [
                    tool_path,
                    "store",
                    "--label",
                    f"Key Manager FIDO2 Session ({vault_id}/{slot_id})",
                    "service",
                    KEYCHAIN_SERVICE_PREFIX,
                    "vault_id",
                    vault_id,
                    "slot_id",
                    slot_id,
                    "share_kind",
                    "session",
                ],
                input_text=share_b64,
            )
        finally:
            share_b64 = ""
        if res.returncode != 0:
            raise ProviderError(
                "Storing FIDO2 session share via secret-tool failed: "
                f"{_clean_text(res.stderr, f'exit {res.returncode}')}"
            )

    def load_session_share(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
    ) -> bytes:
        """Load 32-byte ``Share_session`` from the host OS keystore or DPAPI store."""
        _validate_vault_and_slot(vault_id, slot_id)

        if self._session_store_backend is not None:
            loaded = self._session_store_backend.load_session_share(
                vault_id, slot_id, provider_params
            )
            if not isinstance(loaded, (bytes, bytearray)) or len(loaded) != SHARE_LEN:
                raise ProviderError("Session store backend returned an invalid share")
            return bytes(loaded)

        if self._platform == "darwin":
            resp = self._macos_invoke(
                {
                    "action": "load-session",
                    "keychain_service": f"{KEYCHAIN_SERVICE_PREFIX}.{vault_id}",
                    "account": f"fido2-session:{slot_id}",
                },
                context="Loading FIDO2 session share failed",
            )
            try:
                if resp.get("ok") is not True:
                    raise ProviderError(
                        "Loading FIDO2 session share failed: "
                        f"{_clean_text(resp.get('error') or resp.get('error_code'), 'not found')}"
                    )
                return self._decode_share_b64(
                    resp.get("share_b64"), context="Loading FIDO2 session share failed"
                )
            finally:
                resp.pop("share_b64", None)

        if self._platform == "win32":
            win_mod = self._load_windows_dpapi_module()
            load_fn = getattr(win_mod, "dpapi_load_share", None) if win_mod is not None else None
            if callable(load_fn):
                try:
                    loaded = self._call_windows_dpapi_helper(
                        load_fn,
                        vault_dir=self._vault_dir,
                        vault_id=vault_id,
                        slot_id=slot_id,
                    )
                    if not isinstance(loaded, (bytes, bytearray)) or len(loaded) != SHARE_LEN:
                        raise ProviderError("DPAPI session share has invalid length")
                    return bytes(loaded)
                except TypeError:
                    pass
            dpapi_path = self._dpapi_path(slot_id)
            if not dpapi_path.is_file():
                raise ProviderError(
                    f"DPAPI session share not found for slot '{slot_id}'"
                )
            raw_ct = dpapi_path.read_bytes()
            buf = self._dpapi_crypt_unprotect(raw_ct, self._dpapi_entropy(vault_id, slot_id))
            try:
                if len(buf) != SHARE_LEN:
                    raise ProviderError(
                        f"DPAPI session share has invalid length ({len(buf)} bytes, expected {SHARE_LEN})"
                    )
                return bytes(buf)
            finally:
                zero_bytes(buf)

        tool_path = self._linux_secret_tool_cmd()
        if tool_path is None:
            raise ProviderError(
                "OS keystore unavailable on headless Linux; configure vault "
                "session_mode='password_session_plus_tap'"
            )
        res = self._linux_run(
            [
                tool_path,
                "lookup",
                "service",
                KEYCHAIN_SERVICE_PREFIX,
                "vault_id",
                vault_id,
                "slot_id",
                slot_id,
                "share_kind",
                "session",
            ]
        )
        if res.returncode != 0:
            raise ProviderError(
                "Loading FIDO2 session share via secret-tool failed: "
                f"{_clean_text(res.stderr, f'exit {res.returncode}')}"
            )
        return self._decode_share_b64(
            res.stdout, context="Loading FIDO2 session share failed"
        )

    def revoke(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
    ) -> None:
        """Delete stored ``Share_session`` state for ``slot_id`` (idempotent)."""
        _validate_vault_and_slot(vault_id, slot_id)

        if self._session_store_backend is not None:
            if hasattr(self._session_store_backend, "revoke"):
                self._session_store_backend.revoke(vault_id, slot_id, provider_params)
            elif hasattr(self._session_store_backend, "delete_session_share"):
                self._session_store_backend.delete_session_share(
                    vault_id, slot_id, provider_params
                )
            return

        if self._platform == "darwin":
            resp = self._macos_invoke(
                {
                    "action": "delete",
                    "keychain_service": f"{KEYCHAIN_SERVICE_PREFIX}.{vault_id}",
                    "accounts": [f"fido2-session:{slot_id}"],
                },
                context="Revoking FIDO2 slot failed",
            )
            if resp.get("ok") is not True and resp.get("error_code") != "item_not_found":
                raise ProviderError(
                    "Revoking FIDO2 slot failed: "
                    f"{_clean_text(resp.get('error') or resp.get('error_code'), 'unknown error')}"
                )
            return

        if self._platform == "win32":
            win_mod = self._load_windows_dpapi_module()
            del_fn = getattr(win_mod, "dpapi_delete_share", None) if win_mod is not None else None
            if callable(del_fn):
                try:
                    self._call_windows_dpapi_helper(
                        del_fn,
                        vault_dir=self._vault_dir,
                        vault_id=vault_id,
                        slot_id=slot_id,
                    )
                    return
                except TypeError:
                    pass
            self._dpapi_path(slot_id).unlink(missing_ok=True)
            return

        tool_path = self._linux_secret_tool_cmd()
        if tool_path is None:
            return
        res = self._linux_run(
            [
                tool_path,
                "clear",
                "service",
                KEYCHAIN_SERVICE_PREFIX,
                "vault_id",
                vault_id,
                "slot_id",
                slot_id,
                "share_kind",
                "session",
            ]
        )
        if res.returncode not in (0, 1):
            raise ProviderError(
                "Revoking FIDO2 session share via secret-tool failed: "
                f"{_clean_text(res.stderr, f'exit {res.returncode}')}"
            )


_PROTOCOL_CHECK: type[UnlockProvider] = Fido2HmacProvider  # type: ignore[assignment]
