"""Unlock provider registry and shared provider abstractions."""

from __future__ import annotations

from collections.abc import Iterable
import importlib
import sys

from key_manager.providers.base import (
    ProviderError,
    ProviderStatus,
    ProviderUnavailableError,
    UnlockProvider,
    UserCancelledError,
    VaultSessionStore,
)
from key_manager.providers.macos import MacOSTouchIDProvider
from key_manager.slots import TAP_SLOT_TYPES

__all__ = [
    "MacOSTouchIDProvider",
    "ProviderError",
    "ProviderRegistry",
    "ProviderStatus",
    "ProviderUnavailableError",
    "UnlockProvider",
    "UserCancelledError",
    "VaultSessionStore",
]

# (module, class, required sys.platform or None for any platform), in priority order.
# On Darwin, ``MacOSTouchIDProvider`` is registered first as the primary default
# presence provider.
_DEFAULT_PROVIDER_IMPORTS: tuple[tuple[str, str, str | None], ...] = (
    ("key_manager.providers.macos", "MacOSTouchIDProvider", "darwin"),
    ("key_manager.providers.fido2_hmac", "Fido2HmacProvider", None),
    ("key_manager.providers.windows_hello", "WindowsHelloProvider", "win32"),
)


class ProviderRegistry:
    """Registry of presence-enforcing hardware/OS unlock providers."""

    def __init__(self, providers: Iterable[UnlockProvider] | None = None) -> None:
        self._providers: dict[str, UnlockProvider] = {}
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

    def discover_default_providers(self, *, platform_name: str | None = None) -> None:
        """Conditionally import and register built-in platform providers if installed.

        Providers are registered without probing (no helper execution or
        compilation at startup) and only on their supported platform. On Darwin
        ``MacOSTouchIDProvider`` is registered first as the primary default.
        """
        platform = platform_name if platform_name is not None else sys.platform
        for module_name, class_name, required_platform in _DEFAULT_PROVIDER_IMPORTS:
            if required_platform is not None and platform != required_platform:
                continue
            try:
                module = importlib.import_module(module_name)
                provider_cls = getattr(module, class_name)
            except (ImportError, AttributeError):
                continue
            try:
                provider = provider_cls()
                self.register(provider, probe=False)
            except Exception:  # never crash server startup on a broken provider
                continue
