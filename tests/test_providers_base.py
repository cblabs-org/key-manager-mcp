"""Tests for key_manager.providers — UnlockProvider protocol, ProviderRegistry, and VaultSessionStore."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from key_manager.platform_sec import zero_bytes
from key_manager.providers import (
    ProviderError,
    ProviderRegistry,
    ProviderStatus,
    ProviderUnavailableError,
    UnlockProvider,
    UserCancelledError,
    VaultSessionStore,
)


class MockUnlockProvider:
    """In-memory mock UnlockProvider for deterministic registry tests."""

    def __init__(
        self,
        slot_type: str = "macos_touchid",
        *,
        available: bool = True,
        enforces_user_presence: bool = True,
        label: str = "Mock Tap",
        detail: str = "ready",
        probe_exc: Exception | None = None,
    ) -> None:
        self.slot_type = slot_type
        self.available = available
        self.enforces_user_presence = enforces_user_presence
        self.label = label
        self.detail = detail
        self.probe_exc = probe_exc
        self.session_shares: dict[tuple[str, str], bytes] = {}
        self.revoked: list[tuple[str, str]] = []

    def probe(self) -> ProviderStatus:
        if self.probe_exc is not None:
            raise self.probe_exc
        return ProviderStatus(
            slot_type=self.slot_type,
            available=self.available,
            label=self.label,
            enforces_user_presence=self.enforces_user_presence,
            detail=self.detail,
        )

    def enroll(
        self, vault_id: str, slot_id: str, label: str, reason: str
    ) -> tuple[bytes, dict[str, Any]]:
        return b"\x11" * 32, {"mock": True, "label": label}

    def request_tap_share(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
        reason: str,
    ) -> bytes:
        return b"\x11" * 32

    def store_session_share(
        self,
        vault_id: str,
        slot_id: str,
        share_session: bytes,
        provider_params: dict[str, Any],
    ) -> None:
        self.session_shares[(vault_id, slot_id)] = share_session

    def load_session_share(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
    ) -> bytes:
        return self.session_shares[(vault_id, slot_id)]

    def revoke(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
    ) -> None:
        self.session_shares.pop((vault_id, slot_id), None)
        self.revoked.append((vault_id, slot_id))


class TestProviderStatusAndProtocol:
    """Tests for ProviderStatus serialization, exceptions, and UnlockProvider protocol."""

    def test_provider_status_to_dict_and_immutability(self):
        status = ProviderStatus(
            slot_type="fido2_hmac",
            available=True,
            label="FIDO2 Security Key",
            enforces_user_presence=True,
            detail="Titan key ready",
        )
        assert status.to_dict() == {
            "slot_type": "fido2_hmac",
            "available": True,
            "label": "FIDO2 Security Key",
            "enforces_user_presence": True,
            "detail": "Titan key ready",
        }
        with pytest.raises(AttributeError):
            status.available = False  # type: ignore[misc]

    def test_mock_provider_conforms_to_protocol(self):
        mock = MockUnlockProvider()
        assert isinstance(mock, UnlockProvider)
        share_tap, params = mock.enroll("v1", "s1", "Touch ID", "Enroll")
        assert len(share_tap) == 32
        assert params["mock"] is True
        mock.store_session_share("v1", "s1", b"\x22" * 32, params)
        assert mock.load_session_share("v1", "s1", params) == b"\x22" * 32
        assert mock.request_tap_share("v1", "s1", params, "Unlock") == b"\x11" * 32
        mock.revoke("v1", "s1", params)
        assert ("v1", "s1") in mock.revoked

    def test_exception_hierarchy(self):
        assert issubclass(ProviderUnavailableError, ProviderError)
        assert issubclass(UserCancelledError, ProviderError)
        assert issubclass(ProviderError, RuntimeError)


class TestProviderRegistry:
    """Tests for ProviderRegistry registration, lookup, presence checks, and discovery."""

    def test_register_lookup_and_unregister(self):
        touch = MockUnlockProvider(slot_type="macos_touchid")
        fido = MockUnlockProvider(slot_type="fido2_hmac")
        registry = ProviderRegistry([touch, fido])

        assert registry.get("macos_touchid") is touch
        assert registry.get_available("fido2_hmac") is fido

        registry.unregister("macos_touchid")
        with pytest.raises(ProviderUnavailableError, match="No unlock provider registered"):
            registry.get("macos_touchid")

    def test_rejects_invalid_slot_type(self):
        bad = MockUnlockProvider(slot_type="password")
        registry = ProviderRegistry()
        with pytest.raises(ValueError, match="Unsupported tap slot_type"):
            registry.register(bad)

    def test_rejects_available_provider_without_user_presence(self):
        silent = MockUnlockProvider(
            slot_type="macos_touchid",
            available=True,
            enforces_user_presence=False,
        )
        registry = ProviderRegistry()
        with pytest.raises(ValueError, match="must enforce user presence"):
            registry.register(silent)

    def test_unavailable_provider_registers_but_get_available_fails(self):
        unavailable = MockUnlockProvider(
            slot_type="windows_hello",
            available=False,
            enforces_user_presence=False,
            detail="Windows Hello requires Windows",
        )
        registry = ProviderRegistry([unavailable])
        assert registry.get("windows_hello") is unavailable
        with pytest.raises(ProviderUnavailableError, match="Windows Hello requires Windows"):
            registry.get_available("windows_hello")

    def test_get_available_rejects_runtime_presence_downgrade(self):
        provider = MockUnlockProvider(
            slot_type="fido2_hmac",
            available=True,
            enforces_user_presence=True,
        )
        registry = ProviderRegistry([provider])
        provider.enforces_user_presence = False
        with pytest.raises(ProviderError, match="does not enforce user presence"):
            registry.get_available("fido2_hmac")

    def test_probe_all_preserves_order_and_handles_probe_errors(self):
        ok_provider = MockUnlockProvider(slot_type="macos_touchid", label="Touch ID")
        broken_provider = MockUnlockProvider(slot_type="fido2_hmac")
        registry = ProviderRegistry([ok_provider, broken_provider])
        broken_provider.probe_exc = RuntimeError("USB HID error")

        statuses = registry.probe_all()
        assert [s.slot_type for s in statuses] == ["macos_touchid", "fido2_hmac"]
        assert statuses[0].available is True
        assert statuses[1].available is False
        assert statuses[1].enforces_user_presence is False
        assert "USB HID error" in statuses[1].detail

    def test_discover_default_providers_ignores_missing_modules(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        import key_manager.providers as providers_pkg

        # On Linux, Fido2HmacProvider is discovered without probing real USB/HID hardware.
        linux_registry = ProviderRegistry()
        linux_registry.discover_default_providers(platform_name="linux")
        assert isinstance(
            linux_registry.get("fido2_hmac"), providers_pkg.Fido2HmacProvider
        )
        with pytest.raises(ProviderUnavailableError):
            linux_registry.get("macos_touchid")
        with pytest.raises(ProviderUnavailableError):
            linux_registry.get("windows_hello")

        # Missing provider modules are skipped cleanly without raising or probing.
        monkeypatch.setattr(
            providers_pkg,
            "_DEFAULT_PROVIDER_IMPORTS",
            (
                ("key_manager.providers._nonexistent_provider", "NoSuchProvider", None),
            ),
        )
        registry = ProviderRegistry()
        registry.discover_default_providers(platform_name="linux")
        assert registry.probe_all() == []


class TestVaultSessionStore:
    """Tests for zeroable RAM Share_session holder."""

    def test_unseal_get_share_copy_and_seal_zeroing(self):
        store = VaultSessionStore()
        assert store.default_ttl == 28800
        assert store.is_unsealed is False
        assert store.get_share() is None
        assert store.expires_at_iso is None
        assert store.seal() is False

        share = b"\xAB" * 32
        expires_at = store.unseal(share, ttl_seconds=600)
        assert expires_at > datetime.now(timezone.utc)
        assert store.is_unsealed is True
        assert store.expires_at_iso == expires_at.isoformat()

        # Caller receives a fresh bytearray copy; zeroing it must not wipe the store.
        copy = store.get_share()
        assert isinstance(copy, bytearray)
        assert bytes(copy) == share
        zero_bytes(copy)
        assert store.is_unsealed is True

        internal_ref = store._share
        assert internal_ref is not None
        assert store.seal() is True
        assert bytes(internal_ref) == b"\x00" * 32
        assert store.is_unsealed is False
        assert store.get_share() is None
        assert store.expires_at_iso is None
        assert store.seal() is False

    def test_unseal_replaces_and_zeros_previous_share(self):
        store = VaultSessionStore()
        store.unseal(b"\x11" * 32, ttl_seconds=300)
        first_ref = store._share
        assert first_ref is not None

        store.unseal(b"\x22" * 32, ttl_seconds=300)
        assert bytes(first_ref) == b"\x00" * 32
        second_copy = store.get_share()
        assert second_copy == bytearray(b"\x22" * 32)
        zero_bytes(second_copy)

    def test_expired_session_auto_wipes_on_access(self):
        store = VaultSessionStore()
        store.unseal(b"\xCD" * 32, ttl_seconds=10)
        internal_ref = store._share
        assert internal_ref is not None

        # Force expiration in the past
        store._expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
        assert store.get_share() is None
        assert bytes(internal_ref) == b"\x00" * 32
        assert store.is_unsealed is False
        assert store.expires_at_iso is None

    def test_unseal_validation(self):
        store = VaultSessionStore()
        with pytest.raises(ValueError, match="32 bytes"):
            store.unseal(b"too-short", ttl_seconds=60)
        for bad_ttl in (0, -5, True, "60"):
            with pytest.raises(ValueError, match="positive integer"):
                store.unseal(b"\x01" * 32, ttl_seconds=bad_ttl)  # type: ignore[arg-type]
