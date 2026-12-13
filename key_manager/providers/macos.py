"""Key Manager MCP (c) 2026 CB Labs
https://github.com/matthewmcneill/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: key_manager/providers/macos.py

macOS Touch ID / Keychain split-key ``UnlockProvider`` (``macos_touchid``).
Delegates hardware presence and Keychain share operations to ``km-darwin-auth`` via
:mod:`key_manager.macos_helper` without compiling on import or leaking shares.

Exported API Summary:
  - MacOSTouchIDProvider: Touch ID biometric and Keychain session-share UnlockProvider.
  - KEYCHAIN_SERVICE_PREFIX, SHARE_LEN: macOS Keychain namespace and split-share constants.
"""

from __future__ import annotations

import base64
import binascii
import os
from pathlib import Path
import sys
from typing import Any, Callable, Mapping

from key_manager.macos_helper import (
    HelperBuildError,
    HelperInvocationError,
    ensure_macos_helper,
    invoke_macos_helper,
)
from key_manager.platform_sec import zero_bytes
from key_manager.providers.base import (
    ProviderError,
    ProviderStatus,
    UnlockProvider,
    UserCancelledError,
)

__all__ = [
    "KEYCHAIN_SERVICE_PREFIX",
    "SHARE_LEN",
    "MacOSTouchIDProvider",
]

KEYCHAIN_SERVICE_PREFIX = "com.antigravity.key-manager"
SHARE_LEN = 32

_SLOT_TYPE = "macos_touchid"
_DEFAULT_HELPER_MODE = "la_keychain"
_SSH_ENV_KEYS = ("SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY")
_SSH_OVERRIDE_ENV = "KM_ALLOW_TOUCHID_OVER_SSH"

_PROBE_TIMEOUT = 10.0
_INTERACTIVE_TIMEOUT = 60.0
_KEYCHAIN_TIMEOUT = 15.0

_HELPER_FAILURES = (HelperBuildError, HelperInvocationError, OSError, ValueError)


def _clean_text(value: Any, fallback: str) -> str:
    """Return a short single-line non-secret string for error/detail messages."""
    if value is None:
        return fallback
    text = " ".join(str(value).split())
    if not text:
        return fallback
    return text[:300]


class MacOSTouchIDProvider:
    """Presence-enforcing split-key unlock provider backed by macOS Touch ID + Keychain."""

    slot_type: str = _SLOT_TYPE
    label: str = "Touch ID"
    enforces_user_presence: bool = True

    def __init__(
        self,
        *,
        bin_dir: Path | None = None,
        helper_ensurer: Callable[..., Path] | None = None,
        helper_invoker: Callable[..., dict[str, Any]] | None = None,
        platform_name: str | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> None:
        self._bin_dir = Path(bin_dir) if bin_dir is not None else None
        self._helper_ensurer = helper_ensurer if helper_ensurer is not None else ensure_macos_helper
        self._helper_invoker = helper_invoker if helper_invoker is not None else invoke_macos_helper
        self._platform = platform_name if platform_name is not None else sys.platform
        self._environ: Mapping[str, str] = environ if environ is not None else os.environ

    # ------------------------------------------------------------------
    # Environment & helper plumbing
    # ------------------------------------------------------------------

    def _check_environment(self) -> str | None:
        """Return a human-readable reason Touch ID is ineligible, or ``None``."""
        if self._platform != "darwin":
            return "Touch ID is only available on macOS"
        env = self._environ
        if any(env.get(k) for k in _SSH_ENV_KEYS) and env.get(_SSH_OVERRIDE_ENV) != "1":
            return (
                "Touch ID unavailable in headless/remote SSH session; "
                "unlock with Master Password"
            )
        return None

    def _require_environment(self) -> None:
        reason = self._check_environment()
        if reason is not None:
            raise ProviderError(reason)

    def _status(self, available: bool, detail: str) -> ProviderStatus:
        return ProviderStatus(
            slot_type=_SLOT_TYPE,
            available=available,
            label=self.label,
            enforces_user_presence=True,
            detail=detail,
        )

    def _invoke(self, payload: dict[str, Any], *, timeout: float, context: str) -> dict[str, Any]:
        """Ensure + invoke the helper, translating transport failures to ``ProviderError``."""
        try:
            helper_path = self._helper_ensurer(bin_dir=self._bin_dir)
            resp = self._helper_invoker(
                payload, helper_path=helper_path, bin_dir=self._bin_dir, timeout=timeout
            )
        except (HelperBuildError, HelperInvocationError, OSError, ValueError) as exc:
            raise ProviderError(
                f"{context}: macOS helper unavailable ({type(exc).__name__}: "
                f"{_clean_text(exc, 'unknown error')})"
            ) from None
        if not isinstance(resp, dict):
            raise ProviderError(f"{context}: macOS helper returned an invalid response")
        return resp

    @staticmethod
    def _raise_for_helper_error(resp: Mapping[str, Any], *, default_context: str) -> None:
        """Translate a structured helper failure into provider exceptions (never secrets)."""
        if resp.get("ok") is True:
            return
        code = resp.get("error_code")
        if code == "user_cancelled":
            raise UserCancelledError("Touch ID authentication was cancelled by the user.")
        if code == "biometry_lockout":
            raise ProviderError(
                "Touch ID is locked out after too many failed attempts; "
                "unlock macOS or use your Master Password."
            )
        if code == "interactive_not_allowed":
            raise ProviderError(
                "Interactive Touch ID prompt is not allowed in this session "
                "(headless/locked UI); use your Master Password."
            )
        if code == "item_not_found":
            raise ProviderError(
                "Keychain share not found for this Touch ID slot; "
                "re-enroll Touch ID or unlock with your Master Password."
            )
        code_text = _clean_text(code, "unknown_error")
        detail = resp.get("error") or resp.get("detail")
        msg = f"{default_context} ({code_text})"
        if detail:
            msg += f": {_clean_text(detail, '')}"
        raise ProviderError(msg)

    @staticmethod
    def _decode_share(resp: Mapping[str, Any], *, context: str) -> bytes:
        """Decode ``share_b64`` through a zero-filled temporary buffer; validate length."""
        raw = resp.get("share_b64")
        if not isinstance(raw, str) or not raw:
            raise ProviderError(f"{context}: macOS helper response is missing the key share")
        buf = bytearray()
        try:
            try:
                buf = bytearray(base64.b64decode(raw.encode("ascii"), validate=True))
            except (binascii.Error, ValueError, UnicodeEncodeError):
                raise ProviderError(
                    f"{context}: macOS helper returned an invalid key share encoding"
                ) from None
            if len(buf) != SHARE_LEN:
                raise ProviderError(
                    f"{context}: macOS helper returned a key share of invalid length "
                    f"({len(buf)} bytes, expected {SHARE_LEN})"
                )
            return bytes(buf)
        finally:
            zero_bytes(buf)

    @staticmethod
    def _validate_ids(vault_id: Any, slot_id: Any) -> None:
        if not isinstance(vault_id, str) or not vault_id.strip():
            raise ProviderError("vault_id must be a non-empty string")
        if not isinstance(slot_id, str) or not slot_id.strip():
            raise ProviderError("slot_id must be a non-empty string")

    @staticmethod
    def _params(provider_params: Mapping[str, Any] | None) -> Mapping[str, Any]:
        return provider_params if isinstance(provider_params, Mapping) else {}

    def _keychain_service(self, vault_id: str, params: Mapping[str, Any]) -> str:
        value = params.get("keychain_service")
        return value if isinstance(value, str) and value else f"{KEYCHAIN_SERVICE_PREFIX}.{vault_id}"

    @staticmethod
    def _account(params: Mapping[str, Any], key: str, default: str) -> str:
        value = params.get(key)
        return value if isinstance(value, str) and value else default

    # ------------------------------------------------------------------
    # UnlockProvider protocol
    # ------------------------------------------------------------------

    def probe(self) -> ProviderStatus:
        """Report availability; never raises (degrades to ``available=False``)."""
        try:
            reason = self._check_environment()
            if reason is not None:
                return self._status(False, reason)
            try:
                helper_path = self._helper_ensurer(bin_dir=self._bin_dir)
                resp = self._helper_invoker(
                    {"action": "probe"},
                    helper_path=helper_path,
                    bin_dir=self._bin_dir,
                    timeout=_PROBE_TIMEOUT,
                )
            except _HELPER_FAILURES as exc:
                return self._status(False, _clean_text(exc, "macOS helper unavailable"))
            if not isinstance(resp, dict):
                return self._status(False, "macOS helper returned an invalid probe response")
            if (
                not resp.get("ok")
                or resp.get("error_code") == "interactive_not_allowed"
                or not resp.get("can_evaluate_device_owner")
            ):
                return self._status(
                    False,
                    _clean_text(
                        resp.get("detail") or resp.get("error"),
                        "macOS user presence authentication unavailable",
                    ),
                )
            return self._status(True, _clean_text(resp.get("detail"), "Touch ID ready"))
        except Exception as exc:  # pragma: no cover - defensive: never crash startup
            return self._status(False, f"Touch ID probe failed: {type(exc).__name__}")

    def enroll(
        self, vault_id: str, slot_id: str, label: str, reason: str
    ) -> tuple[bytes, dict[str, Any]]:
        """Generate ``Share_tap``, protect it in Keychain behind user presence, return it."""
        self._validate_ids(vault_id, slot_id)
        self._require_environment()

        keychain_service = f"{KEYCHAIN_SERVICE_PREFIX}.{vault_id}"
        tap_account = f"{slot_id}:tap"
        session_account = f"{slot_id}:session"
        prompt_reason = (reason or "").strip() or f"Enroll '{label or self.label}' in Key Manager"

        share_tap_buf = bytearray(os.urandom(SHARE_LEN))
        try:
            payload = {
                "action": "enroll",
                "keychain_service": keychain_service,
                "account": tap_account,
                "label": label or "Mac Touch ID",
                "reason": prompt_reason,
                "share_b64": base64.b64encode(share_tap_buf).decode("ascii"),
            }
            try:
                resp = self._invoke(
                    payload, timeout=_INTERACTIVE_TIMEOUT, context="Touch ID enrollment failed"
                )
            finally:
                payload["share_b64"] = ""
            self._raise_for_helper_error(resp, default_context="Touch ID enrollment failed")

            if resp.get("share_b64"):
                share_tap = self._decode_share(resp, context="Touch ID enrollment failed")
                if share_tap != bytes(share_tap_buf):
                    raise ProviderError(
                        "Touch ID enrollment failed: macOS helper stored a mismatched key share"
                    )
            else:
                share_tap = bytes(share_tap_buf)

            provider_params: dict[str, Any] = {
                "mode": "keychain_plus_tap",
                "keychain_service": keychain_service,
                "tap_account": tap_account,
                "session_account": session_account,
                "helper_mode": str(resp.get("helper_mode") or _DEFAULT_HELPER_MODE),
            }
            return share_tap, provider_params
        finally:
            zero_bytes(share_tap_buf)

    def request_tap_share(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
        reason: str,
    ) -> bytes:
        """Prompt for Touch ID / device-owner auth and return the 32-byte ``Share_tap``."""
        self._require_environment()
        params = self._params(provider_params)
        keychain_service = self._keychain_service(vault_id, params)
        tap_account = self._account(params, "tap_account", f"{slot_id}:tap")
        helper_mode = self._account(params, "helper_mode", _DEFAULT_HELPER_MODE)
        prompt_reason = (reason or "").strip() or "Authenticate in Key Manager"

        resp = self._invoke(
            {
                "action": "request-tap",
                "keychain_service": keychain_service,
                "account": tap_account,
                "helper_mode": helper_mode,
                "reason": prompt_reason,
            },
            timeout=_INTERACTIVE_TIMEOUT,
            context="Touch ID unlock failed",
        )
        try:
            self._raise_for_helper_error(resp, default_context="Touch ID unlock failed")
            return self._decode_share(resp, context="Touch ID unlock failed")
        finally:
            if isinstance(resp, dict):
                resp.pop("share_b64", None)

    def store_session_share(
        self,
        vault_id: str,
        slot_id: str,
        share_session: bytes,
        provider_params: dict[str, Any],
    ) -> None:
        """Persist ``Share_session`` in the login Keychain (no user-presence ACL)."""
        self._require_environment()
        if not isinstance(share_session, (bytes, bytearray)) or len(share_session) != SHARE_LEN:
            raise ProviderError(f"share_session must be {SHARE_LEN} bytes")
        params = self._params(provider_params)
        keychain_service = self._keychain_service(vault_id, params)
        session_account = self._account(params, "session_account", f"{slot_id}:session")

        payload = {
            "action": "store-share",
            "keychain_service": keychain_service,
            "account": session_account,
            "label": "Key Manager Session Share",
            "share_b64": base64.b64encode(bytes(share_session)).decode("ascii"),
        }
        try:
            resp = self._invoke(
                payload, timeout=_KEYCHAIN_TIMEOUT, context="Storing Touch ID session share failed"
            )
        finally:
            payload["share_b64"] = ""
        self._raise_for_helper_error(resp, default_context="Storing Touch ID session share failed")

    def load_session_share(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
    ) -> bytes:
        """Load ``Share_session`` from the login Keychain."""
        if self._platform != "darwin":
            raise ProviderError("Touch ID is only available on macOS")
        params = self._params(provider_params)
        keychain_service = self._keychain_service(vault_id, params)
        session_account = self._account(params, "session_account", f"{slot_id}:session")

        resp = self._invoke(
            {
                "action": "load-session",
                "keychain_service": keychain_service,
                "account": session_account,
            },
            timeout=_KEYCHAIN_TIMEOUT,
            context="Loading Touch ID session share failed",
        )
        try:
            if resp.get("ok") is not True and resp.get("error_code") == "interactive_not_allowed":
                # Typically a helper rebuild changed the code signature (cdhash) so the
                # Keychain ACL no longer trusts it without an interactive prompt.
                raise ProviderError(
                    "Keychain refused non-interactive access to the Touch ID session share "
                    "(the macOS helper may have been rebuilt); re-enroll Touch ID or unlock "
                    "with your Master Password."
                )
            self._raise_for_helper_error(
                resp, default_context="Loading Touch ID session share failed"
            )
            return self._decode_share(resp, context="Loading Touch ID session share failed")
        finally:
            resp.pop("share_b64", None)

    def revoke(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
    ) -> None:
        """Delete both Keychain shares for ``slot_id`` (idempotent; no-op off-Darwin)."""
        if self._platform != "darwin":
            return
        params = self._params(provider_params)
        keychain_service = self._keychain_service(vault_id, params)
        tap_account = self._account(params, "tap_account", f"{slot_id}:tap")
        session_account = self._account(params, "session_account", f"{slot_id}:session")

        resp = self._invoke(
            {
                "action": "delete",
                "keychain_service": keychain_service,
                "accounts": [tap_account, session_account],
            },
            timeout=_KEYCHAIN_TIMEOUT,
            context="Revoking Touch ID slot failed",
        )
        if resp.get("ok") is not True and resp.get("error_code") == "item_not_found":
            return
        self._raise_for_helper_error(resp, default_context="Revoking Touch ID slot failed")


# Static conformance check (Protocol is runtime_checkable).
_PROTOCOL_CHECK: type[UnlockProvider] = MacOSTouchIDProvider  # type: ignore[assignment]
