"""Key Manager MCP (c) 2026 CB Labs
https://github.com/matthewmcneill/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: key_manager/providers/base.py

Pluggable ``UnlockProvider`` protocol, provider availability/error types, and zeroable
in-RAM workday session share holder (``VaultSessionStore``).

Exported API Summary:
  - UnlockProvider, ProviderStatus, VaultSessionStore: Core provider interface and RAM session store.
  - ProviderError, ProviderUnavailableError, UserCancelledError, VMK_BYTES, DEFAULT_SESSION_TTL_SECONDS: Exceptions and constants.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import threading
from typing import Any, Protocol, runtime_checkable

from key_manager.platform_sec import zero_bytes

VMK_BYTES = 32
DEFAULT_SESSION_TTL_SECONDS = 28800


class ProviderError(RuntimeError):
    """Base error raised by unlock providers and registry checks."""


class ProviderUnavailableError(ProviderError):
    """Raised when a requested unlock provider is not registered or unavailable."""


class UserCancelledError(ProviderError):
    """Raised when the user cancels a biometric or hardware presence prompt."""


@dataclass(frozen=True)
class ProviderStatus:
    """Non-secret availability and capability descriptor for an unlock provider."""

    slot_type: str
    available: bool
    label: str
    enforces_user_presence: bool
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize status into a JSON-safe dictionary."""
        return {
            "slot_type": self.slot_type,
            "available": self.available,
            "label": self.label,
            "enforces_user_presence": self.enforces_user_presence,
            "detail": self.detail,
        }


@runtime_checkable
class UnlockProvider(Protocol):
    """Protocol for hardware or OS presence-enforcing split-key unlock providers."""

    slot_type: str

    def probe(self) -> ProviderStatus:
        """Check whether this provider is currently usable on the host."""
        ...

    def enroll(
        self, vault_id: str, slot_id: str, label: str, reason: str
    ) -> tuple[bytes, dict[str, Any]]:
        """Enroll a new tap slot, returning ``(share_tap, provider_params)``."""
        ...

    def request_tap_share(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
        reason: str,
    ) -> bytes:
        """Prompt for user presence and return the 32-byte ``Share_tap``."""
        ...

    def store_session_share(
        self,
        vault_id: str,
        slot_id: str,
        share_session: bytes,
        provider_params: dict[str, Any],
    ) -> None:
        """Persist ``Share_session`` in the provider's platform backing store."""
        ...

    def load_session_share(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
    ) -> bytes:
        """Load ``Share_session`` from the provider's platform backing store."""
        ...

    def revoke(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
    ) -> None:
        """Remove any provider-stored state associated with ``slot_id``."""
        ...


class VaultSessionStore:
    """Thread-safe RAM holder for ``Share_session`` in ``password_session_plus_tap`` mode."""

    default_ttl: int = DEFAULT_SESSION_TTL_SECONDS

    def __init__(self) -> None:
        self._share: bytearray | None = None
        self._expires_at: datetime | None = None
        self._lock = threading.Lock()

    def unseal(
        self,
        share_session: bytes | bytearray,
        ttl_seconds: int = DEFAULT_SESSION_TTL_SECONDS,
    ) -> datetime:
        """Store a 32-byte ``Share_session`` in mutable RAM with bounded TTL."""
        if not isinstance(share_session, (bytes, bytearray)) or len(share_session) != VMK_BYTES:
            raise ValueError(f"share_session must be {VMK_BYTES} bytes")
        if (
            isinstance(ttl_seconds, bool)
            or not isinstance(ttl_seconds, int)
            or ttl_seconds <= 0
        ):
            raise ValueError("ttl_seconds must be a positive integer")

        with self._lock:
            zero_bytes(self._share)
            self._share = bytearray(share_session)
            self._expires_at = datetime.now(timezone.utc) + timedelta(seconds=ttl_seconds)
            return self._expires_at

    def seal(self) -> bool:
        """Zero and discard the cached ``Share_session`` if currently unsealed."""
        with self._lock:
            if self._share is not None:
                zero_bytes(self._share)
                self._share = None
                self._expires_at = None
                return True
            self._expires_at = None
            return False

    def _clear_if_expired_locked(self) -> bool:
        """Wipe and clear ``_share`` if unset or expired; caller holds ``_lock``."""
        if self._share is None:
            self._expires_at = None
            return True
        if self._expires_at is not None and datetime.now(timezone.utc) >= self._expires_at:
            zero_bytes(self._share)
            self._share = None
            self._expires_at = None
            return True
        return False

    def get_share(self) -> bytearray | None:
        """Return a fresh mutable copy of ``Share_session``, or ``None`` if sealed/expired."""
        with self._lock:
            if self._clear_if_expired_locked():
                return None
            assert self._share is not None
            return bytearray(self._share)

    @property
    def is_unsealed(self) -> bool:
        """Return ``True`` if a live, unexpired ``Share_session`` is cached."""
        copy = self.get_share()
        if copy is None:
            return False
        try:
            return True
        finally:
            zero_bytes(copy)

    @property
    def expires_at_iso(self) -> str | None:
        """Return ISO-8601 expiration timestamp if unsealed and unexpired, else ``None``."""
        with self._lock:
            if self._clear_if_expired_locked():
                return None
            return self._expires_at.isoformat() if self._expires_at is not None else None
