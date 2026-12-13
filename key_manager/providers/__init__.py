"""Key Manager MCP (c) 2026 CB Labs
https://github.com/matthewmcneill/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: key_manager/providers/__init__.py

Unlock provider registry, discovery helpers, and shared provider abstractions.

Exported API Summary:
  - ProviderRegistry, build_default_registry: Platform provider discovery and registration.
  - UnlockProvider, ProviderStatus, ProviderError, ProviderUnavailableError, UserCancelledError, VaultSessionStore: Re-exported base types.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
import importlib
import inspect
from pathlib import Path
import sys
from typing import Any

from key_manager.providers.base import (
    ProviderError,
    ProviderStatus,
    ProviderUnavailableError,
    UnlockProvider,
    UserCancelledError,
    VaultSessionStore,
)
from key_manager.providers.fido2_provider import Fido2HmacProvider
from key_manager.providers.macos import MacOSTouchIDProvider
from key_manager.providers.windows import WindowsHelloProvider
from key_manager.slots import TAP_SLOT_TYPES

__all__ = [
    "DEFAULT_TAP_PRIORITY",
    "Fido2HmacProvider",
    "MacOSTouchIDProvider",
    "ProviderError",
    "ProviderRegistry",
    "ProviderStatus",
    "ProviderUnavailableError",
    "UnlockProvider",
    "UserCancelledError",
    "VaultSessionStore",
    "WindowsHelloProvider",
]

DEFAULT_TAP_PRIORITY: tuple[str, ...] = (
    "macos_touchid",
    "fido2_hmac",
    "windows_hello",
)

# (module, class, required sys.platform or None for any platform), in priority order.
# On Darwin, ``MacOSTouchIDProvider`` is registered first as the primary default
# presence provider; ``Fido2HmacProvider`` is cross-platform; ``WindowsHelloProvider``
# is registered on Windows.
_DEFAULT_PROVIDER_IMPORTS: tuple[tuple[str, str, str | None], ...] = (
    ("key_manager.providers.macos", "MacOSTouchIDProvider", "darwin"),
    ("key_manager.providers.fido2_provider", "Fido2HmacProvider", None),
    ("key_manager.providers.windows", "WindowsHelloProvider", "win32"),
)


class ProviderRegistry:
    """Registry of presence-enforcing hardware/OS unlock providers."""

    def __init__(
        self,
        providers: Iterable[UnlockProvider] | None = None,
        *,
        vault_dir: Path | None = None,
    ) -> None:
        self._providers: dict[str, UnlockProvider] = {}
        self._vault_dir = Path(vault_dir) if vault_dir is not None else None
        if providers is not None:
            for provider in providers:
                self.register(provider)

    def register(self, provider: UnlockProvider, *, probe: bool = True) -> None:
        """Register an ``UnlockProvider`` after verifying slot type and user presence.

        With ``probe=False`` (used for built-in default discovery) the provider is
        not probed at registration time, so server startup never executes or
        compiles native helpers; instead its declared ``enforces_user_presence``
        class attribute must be ``True``. Live availability is still checked on
        every :meth:`get_available` / :meth:`probe_all` call.
        """
        if provider.slot_type not in TAP_SLOT_TYPES:
            raise ValueError(f"Unsupported tap slot_type: {provider.slot_type!r}")
        if probe:
            status = provider.probe()
            if status.available and not status.enforces_user_presence:
                raise ValueError(
                    f"Provider '{provider.slot_type}' must enforce user presence"
                )
        elif getattr(provider, "enforces_user_presence", False) is not True:
            raise ValueError(
                f"Provider '{provider.slot_type}' must enforce user presence"
            )
        self._providers[provider.slot_type] = provider

    def unregister(self, slot_type: str) -> None:
        """Remove a registered provider for ``slot_type`` if present."""
        self._providers.pop(slot_type, None)

    def get(self, slot_type: str) -> UnlockProvider:
        """Return the registered provider for ``slot_type`` or raise ``ProviderUnavailableError``."""
        if slot_type not in self._providers:
            raise ProviderUnavailableError(
                f"No unlock provider registered for '{slot_type}'"
            )
        return self._providers[slot_type]

    def get_available(self, slot_type: str) -> UnlockProvider:
        """Return a registered provider after confirming live availability and presence."""
        provider = self.get(slot_type)
        status = provider.probe()
        if not status.available:
            raise ProviderUnavailableError(
                status.detail or f"Provider '{slot_type}' is not available"
            )
        if not status.enforces_user_presence:
            raise ProviderError(
                f"Provider '{slot_type}' does not enforce user presence"
            )
        return provider

    def probe_all(self) -> list[ProviderStatus]:
        """Probe all registered providers in registration order."""
        statuses: list[ProviderStatus] = []
        for slot_type, provider in self._providers.items():
            try:
                statuses.append(provider.probe())
            except Exception as exc:
                statuses.append(
                    ProviderStatus(
                        slot_type=slot_type,
                        available=False,
                        label=slot_type,
                        enforces_user_presence=False,
                        detail=str(exc),
                    )
                )
        return statuses

    @staticmethod
    def _normalize_tap_slots(slots: Iterable[Any] | Any) -> list[Any]:
        """Extract split-key tap slots from a ``VaultMetadata`` or iterable of ``KeySlot``."""
        if hasattr(slots, "tap_slots") and callable(slots.tap_slots):
            return list(slots.tap_slots())
        return [s for s in slots if getattr(s, "slot_type", None) in TAP_SLOT_TYPES]

    def select_default_tap_slot(
        self,
        slots: Iterable[Any] | Any,
        *,
        priority: Sequence[str] = DEFAULT_TAP_PRIORITY,
    ) -> Any | None:
        """Select the highest-priority enrolled tap slot whose provider is available.

        Evaluates ``priority`` (default ``('macos_touchid', 'fido2_hmac',
        'windows_hello')``) against enrolled non-password slots, requiring both
        ``status.available`` and ``status.enforces_user_presence`` to be ``True``.
        """
        enrolled = self._normalize_tap_slots(slots)
        if not enrolled:
            return None

        by_type: dict[str, list[Any]] = {}
        for slot in enrolled:
            by_type.setdefault(slot.slot_type, []).append(slot)

        for slot_type in priority:
            candidates = by_type.get(slot_type)
            if not candidates:
                continue
            provider = self._providers.get(slot_type)
            if provider is None:
                continue
            try:
                status = provider.probe()
            except Exception:
                continue
            if status.available and status.enforces_user_presence:
                return candidates[0]
        return None

    def request_auto_tap_share(
        self,
        vault_id: str,
        slots: Iterable[Any] | Any,
        reason: str,
        *,
        slot_id: str | None = None,
        priority: Sequence[str] = DEFAULT_TAP_PRIORITY,
    ) -> tuple[Any, bytes]:
        """Dispatch tap verification for an explicit ``slot_id`` or ``'auto'`` priority.

        When ``slot_id is None``, selects the highest-priority available tap
        provider via :meth:`select_default_tap_slot` and, when multiple slots of
        that ``slot_type`` are enrolled and the provider exposes
        ``request_tap_for_enrolled_slots`` (e.g. multiple Titan/YubiKey slots on
        :class:`Fido2HmacProvider`), dispatches across all enrolled slots of that
        type so tapping any connected key unlocks the vault.
        """
        enrolled = self._normalize_tap_slots(slots)
        if not enrolled:
            raise ProviderUnavailableError(
                "No hardware or biometric tap slot is enrolled."
            )

        if slot_id is not None:
            target = next((s for s in enrolled if s.slot_id == slot_id), None)
            if target is None:
                raise ProviderError(f"Tap slot '{slot_id}' not found")
            provider = self.get_available(target.slot_type)
            share_tap = provider.request_tap_share(
                vault_id, target.slot_id, target.provider_params, reason
            )
            return target, share_tap

        selected = self.select_default_tap_slot(enrolled, priority=priority)
        if selected is None:
            raise ProviderUnavailableError(
                "No available hardware or biometric tap provider for enrolled slots"
            )

        matching_slots = [s for s in enrolled if s.slot_type == selected.slot_type]
        provider = self.get(selected.slot_type)
        if len(matching_slots) > 1 and hasattr(provider, "request_tap_for_enrolled_slots"):
            matched_slot_id, share_tap = provider.request_tap_for_enrolled_slots(
                vault_id, matching_slots, reason
            )
            matched_slot = next(
                (s for s in matching_slots if s.slot_id == matched_slot_id),
                selected,
            )
            return matched_slot, share_tap

        share_tap = provider.request_tap_share(
            vault_id, selected.slot_id, selected.provider_params, reason
        )
        return selected, share_tap

    def discover_default_providers(
        self,
        *,
        platform_name: str | None = None,
        vault_dir: Path | None = None,
    ) -> None:
        """Conditionally import and register built-in platform providers if installed.

        Providers are registered without probing (no helper execution or
        compilation at startup) and only on their supported platform. On Darwin
        ``MacOSTouchIDProvider`` is registered first as the primary default,
        followed by cross-platform ``Fido2HmacProvider``, and ``WindowsHelloProvider``
        on Win32.
        """
        platform = platform_name if platform_name is not None else sys.platform
        effective_vault_dir = (
            Path(vault_dir) if vault_dir is not None else self._vault_dir
        )
        for module_name, class_name, required_platform in _DEFAULT_PROVIDER_IMPORTS:
            if required_platform is not None and platform != required_platform:
                continue
            try:
                module = importlib.import_module(module_name)
                provider_cls = getattr(module, class_name)
            except (ImportError, AttributeError):
                continue
            try:
                kwargs: dict[str, Any] = {}
                try:
                    sig_params = inspect.signature(provider_cls).parameters
                except (TypeError, ValueError):
                    sig_params = {}
                if effective_vault_dir is not None and "vault_dir" in sig_params:
                    kwargs["vault_dir"] = effective_vault_dir
                if platform_name is not None and "platform_name" in sig_params:
                    kwargs["platform_name"] = platform
                provider = provider_cls(**kwargs)
                self.register(provider, probe=False)
            except Exception:  # never crash server startup on a broken provider
                continue
