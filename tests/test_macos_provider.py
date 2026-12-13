"""Hermetic tests for ``MacOSTouchIDProvider`` (all helper IPC is mocked).

No test in this module ever compiles the Swift helper, executes a real
``km-darwin-auth`` binary, pops a Touch ID dialog, or touches the login Keychain.
"""

from __future__ import annotations

import base64
import os
from pathlib import Path
from typing import Any

import pytest

from key_manager import providers as providers_pkg
from key_manager.macos_helper import HelperBuildError, HelperInvocationError
from key_manager.platform_sec import zero_bytes
from key_manager.providers import (
    MacOSTouchIDProvider,
    ProviderError,
    ProviderRegistry,
    ProviderStatus,
    UnlockProvider,
    UserCancelledError,
)
from key_manager.providers.macos import KEYCHAIN_SERVICE_PREFIX, SHARE_LEN
from key_manager.vault import Vault

FAKE_HELPER = Path("/nonexistent/km-darwin-auth")
VAULT_ID = "11111111-2222-3333-4444-555555555555"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class FakeHelper:
    """In-memory stand-in for ``km-darwin-auth`` with a mock Keychain dict."""

    def __init__(self, *, probe_resp: dict[str, Any] | None = None) -> None:
        self.keychain: dict[tuple[str, str], str] = {}
        self.calls: list[dict[str, Any]] = []
        self.timeouts: list[float] = []
        self.probe_resp = probe_resp or {
            "ok": True,
            "can_evaluate_biometrics": True,
            "can_evaluate_device_owner": True,
            "preferred_helper_mode": "la_keychain",
            "detail": "Touch ID ready",
        }
        self.next_error: dict[str, Any] | None = None
        self.next_exception: Exception | None = None
        self.override_share_b64: str | None = None
        self.enroll_helper_mode: str | None = None

    def ensurer(self, bin_dir: Path | None = None, **_: Any) -> Path:
        return FAKE_HELPER

    def __call__(
        self,
        payload: dict[str, Any],
        *,
        helper_path: Path | None = None,
        bin_dir: Path | None = None,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        assert helper_path == FAKE_HELPER
        self.calls.append(dict(payload))
        self.timeouts.append(timeout)
        if self.next_exception is not None:
            exc, self.next_exception = self.next_exception, None
            raise exc
        if self.next_error is not None:
            err, self.next_error = self.next_error, None
            return dict(err)
        action = payload["action"]
        if action == "probe":
            return dict(self.probe_resp)
        if action in ("enroll", "store-share"):
            key = (payload["keychain_service"], payload["account"])
            self.keychain[key] = payload["share_b64"]
            resp: dict[str, Any] = {"ok": True}
            if action == "enroll":
                resp["helper_mode"] = self.enroll_helper_mode or payload.get(
                    "helper_mode", "la_keychain"
                )
            return resp
        if action in ("request-tap", "load-session"):
            key = (payload["keychain_service"], payload["account"])
            if self.override_share_b64 is not None:
                return {"ok": True, "share_b64": self.override_share_b64}
            if key not in self.keychain:
                return {"ok": False, "error_code": "item_not_found", "error": "not found"}
            return {"ok": True, "share_b64": self.keychain[key]}
        if action == "delete":
            for account in payload["accounts"]:
                self.keychain.pop((payload["keychain_service"], account), None)
            return {"ok": True}
        return {"ok": False, "error_code": "invalid_request", "error": "unknown action"}


def make_provider(
    helper: FakeHelper | None = None,
    *,
    platform_name: str = "darwin",
    environ: dict[str, str] | None = None,
) -> tuple[MacOSTouchIDProvider, FakeHelper]:
    helper = helper or FakeHelper()
    provider = MacOSTouchIDProvider(
        bin_dir=Path("/nonexistent/bin"),
        helper_ensurer=helper.ensurer,
        helper_invoker=helper,
        platform_name=platform_name,
        environ=environ if environ is not None else {},
    )
    return provider, helper


def _forbidden(*_: Any, **__: Any) -> Any:
    raise AssertionError("helper must not be ensured/invoked")


# ---------------------------------------------------------------------------
# Protocol & attributes
# ---------------------------------------------------------------------------


def test_protocol_conformance_and_attributes() -> None:
    provider, _ = make_provider()
    assert isinstance(provider, UnlockProvider)
    assert provider.slot_type == "macos_touchid"
    assert provider.label == "Touch ID"
    assert provider.enforces_user_presence is True
    assert KEYCHAIN_SERVICE_PREFIX == "com.antigravity.key-manager"
    assert SHARE_LEN == 32


def test_import_and_construction_have_no_side_effects(monkeypatch) -> None:
    import key_manager.providers.macos as macos_mod

    monkeypatch.setattr(macos_mod, "ensure_macos_helper", _forbidden)
    monkeypatch.setattr(macos_mod, "invoke_macos_helper", _forbidden)
    MacOSTouchIDProvider()  # default wiring must not ensure/compile/invoke


# ---------------------------------------------------------------------------
# probe()
# ---------------------------------------------------------------------------


def test_probe_available_with_biometrics() -> None:
    provider, helper = make_provider()
    status = provider.probe()
    assert isinstance(status, ProviderStatus)
    assert status.available is True
    assert status.enforces_user_presence is True
    assert status.slot_type == "macos_touchid"
    assert status.label == "Touch ID"
    assert helper.calls == [{"action": "probe"}]
    assert helper.timeouts == [10.0]


def test_probe_available_device_owner_without_biometrics() -> None:
    helper = FakeHelper(
        probe_resp={
            "ok": True,
            "can_evaluate_biometrics": False,
            "can_evaluate_device_owner": True,
        }
    )
    provider, _ = make_provider(helper)
    status = provider.probe()
    assert status.available is True
    assert status.enforces_user_presence is True
    assert status.detail == "Touch ID ready"


def test_probe_non_darwin_makes_no_helper_calls() -> None:
    provider = MacOSTouchIDProvider(
        helper_ensurer=_forbidden,
        helper_invoker=_forbidden,
        platform_name="linux",
        environ={},
    )
    status = provider.probe()
    assert status.available is False
    assert status.enforces_user_presence is True
    assert "only available on macOS" in status.detail


@pytest.mark.parametrize("key", ["SSH_CONNECTION", "SSH_CLIENT", "SSH_TTY"])
def test_probe_headless_ssh_unavailable(key: str) -> None:
    provider = MacOSTouchIDProvider(
        helper_ensurer=_forbidden,
        helper_invoker=_forbidden,
        platform_name="darwin",
        environ={key: "10.0.0.2 54321 10.0.0.1 22"},
    )
    status = provider.probe()
    assert status.available is False
    assert "SSH" in status.detail
    assert "Master Password" in status.detail


def test_probe_ssh_override_allows_helper() -> None:
    provider, helper = make_provider(
        environ={
            "SSH_CONNECTION": "10.0.0.2 54321 10.0.0.1 22",
            "KM_ALLOW_TOUCHID_OVER_SSH": "1",
        }
    )
    assert provider.probe().available is True
    assert helper.calls == [{"action": "probe"}]


@pytest.mark.parametrize(
    "resp",
    [
        {"ok": False, "error_code": "interactive_not_allowed", "error": "no UI"},
        {"ok": True, "can_evaluate_biometrics": False, "can_evaluate_device_owner": False},
        {"ok": True, "error_code": "interactive_not_allowed", "can_evaluate_device_owner": True},
    ],
)
def test_probe_helper_reports_unavailable(resp: dict[str, Any]) -> None:
    provider, _ = make_provider(FakeHelper(probe_resp=resp))
    status = provider.probe()
    assert status.available is False
    assert status.detail


@pytest.mark.parametrize(
    "exc",
    [
        HelperBuildError("swiftc missing"),
        HelperInvocationError("timeout"),
        OSError("boom"),
        ValueError("bad"),
    ],
)
def test_probe_helper_failures_never_raise(exc: Exception) -> None:
    def failing_ensurer(**_: Any) -> Path:
        raise exc

    provider = MacOSTouchIDProvider(
        helper_ensurer=failing_ensurer,
        helper_invoker=_forbidden,
        platform_name="darwin",
        environ={},
    )
    status = provider.probe()
    assert status.available is False
    assert str(exc) in status.detail


def test_probe_invoker_failure_never_raises() -> None:
    helper = FakeHelper()
    helper.next_exception = HelperInvocationError("macOS helper timed out after 10s")
    provider, _ = make_provider(helper)
    status = provider.probe()
    assert status.available is False
    assert "timed out" in status.detail


# ---------------------------------------------------------------------------
# enroll()
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("helper_mode", ["la_keychain", "se_data_protection"])
def test_enroll_round_trip(helper_mode: str) -> None:
    helper = FakeHelper()
    helper.enroll_helper_mode = helper_mode
    provider, _ = make_provider(helper)

    share_tap, params = provider.enroll(VAULT_ID, "macos-touchid", "Mac Touch ID", "Enroll it")

    assert isinstance(share_tap, bytes) and len(share_tap) == 32
    call = helper.calls[-1]
    assert call["action"] == "enroll"
    assert call["keychain_service"] == f"com.antigravity.key-manager.{VAULT_ID}"
    assert call["account"] == "macos-touchid:tap"
    assert call["label"] == "Mac Touch ID"
    assert call["reason"] == "Enroll it"
    assert base64.b64decode(call["share_b64"]) == share_tap
    assert helper.timeouts[-1] == 60.0
    assert params == {
        "mode": "keychain_plus_tap",
        "keychain_service": f"com.antigravity.key-manager.{VAULT_ID}",
        "tap_account": "macos-touchid:tap",
        "session_account": "macos-touchid:session",
        "helper_mode": helper_mode,
    }
    # The enrolled tap share is retrievable via request_tap_share with the params.
    assert provider.request_tap_share(VAULT_ID, "macos-touchid", params, "Unlock") == share_tap


def test_enroll_default_reason_and_fresh_shares() -> None:
    provider, helper = make_provider()
    a, _ = provider.enroll(VAULT_ID, "slot-a", "", "")
    assert helper.calls[-1]["reason"] == "Enroll 'Touch ID' in Key Manager"
    assert helper.calls[-1]["label"] == "Mac Touch ID"
    b, _ = provider.enroll(VAULT_ID, "slot-b", "My Mac", "  ")
    assert helper.calls[-1]["reason"] == "Enroll 'My Mac' in Key Manager"
    assert a != b


def test_enroll_user_cancelled() -> None:
    helper = FakeHelper()
    helper.next_error = {"ok": False, "error_code": "user_cancelled", "error": "cancel"}
    provider, _ = make_provider(helper)
    with pytest.raises(UserCancelledError):
        provider.enroll(VAULT_ID, "macos-touchid", "Mac Touch ID", "Enroll")


@pytest.mark.parametrize("vault_id,slot_id", [("", "s"), ("v", ""), (None, "s")])
def test_enroll_validates_ids(vault_id: Any, slot_id: Any) -> None:
    provider = MacOSTouchIDProvider(
        helper_ensurer=_forbidden, helper_invoker=_forbidden, platform_name="darwin", environ={}
    )
    with pytest.raises(ProviderError):
        provider.enroll(vault_id, slot_id, "x", "y")


def test_enroll_refused_off_darwin_and_over_ssh() -> None:
    for kwargs in (
        {"platform_name": "linux", "environ": {}},
        {"platform_name": "darwin", "environ": {"SSH_TTY": "/dev/ttys001"}},
    ):
        provider = MacOSTouchIDProvider(
            helper_ensurer=_forbidden, helper_invoker=_forbidden, **kwargs
        )
        with pytest.raises(ProviderError):
            provider.enroll(VAULT_ID, "macos-touchid", "x", "y")


def test_enroll_mismatched_echo_rejected_without_leaking() -> None:
    helper = FakeHelper()
    bogus = _b64(os.urandom(32))

    def invoker(payload: dict[str, Any], **kw: Any) -> dict[str, Any]:
        helper(payload, **kw)
        return {"ok": True, "share_b64": bogus, "helper_mode": "la_keychain"}

    provider = MacOSTouchIDProvider(
        helper_ensurer=helper.ensurer, helper_invoker=invoker, platform_name="darwin", environ={}
    )
    with pytest.raises(ProviderError) as excinfo:
        provider.enroll(VAULT_ID, "macos-touchid", "x", "y")
    assert bogus not in str(excinfo.value)
    assert helper.calls[-1]["share_b64"] not in str(excinfo.value)


# ---------------------------------------------------------------------------
# request_tap_share()
# ---------------------------------------------------------------------------


def _enrolled() -> tuple[MacOSTouchIDProvider, FakeHelper, bytes, dict[str, Any]]:
    provider, helper = make_provider()
    share_tap, params = provider.enroll(VAULT_ID, "macos-touchid", "Mac Touch ID", "Enroll")
    return provider, helper, share_tap, params


def test_request_tap_share_sends_reason_and_returns_share() -> None:
    provider, helper, share_tap, params = _enrolled()
    got = provider.request_tap_share(
        VAULT_ID, "macos-touchid", params, "Unlock 'pi' for 4h in Key Manager"
    )
    assert got == share_tap and len(got) == 32
    assert helper.calls[-1] == {
        "action": "request-tap",
        "keychain_service": f"com.antigravity.key-manager.{VAULT_ID}",
        "account": "macos-touchid:tap",
        "helper_mode": "la_keychain",
        "reason": "Unlock 'pi' for 4h in Key Manager",
    }
    assert helper.timeouts[-1] == 60.0


def test_request_tap_share_param_fallbacks_and_default_reason() -> None:
    provider, helper, share_tap, _ = _enrolled()
    assert provider.request_tap_share(VAULT_ID, "macos-touchid", {}, "") == share_tap
    call = helper.calls[-1]
    assert call["keychain_service"] == f"com.antigravity.key-manager.{VAULT_ID}"
    assert call["account"] == "macos-touchid:tap"
    assert call["helper_mode"] == "la_keychain"
    assert call["reason"] == "Authenticate in Key Manager"


def test_request_tap_share_user_cancelled() -> None:
    provider, helper, _, params = _enrolled()
    helper.next_error = {"ok": False, "error_code": "user_cancelled"}
    with pytest.raises(UserCancelledError):
        provider.request_tap_share(VAULT_ID, "macos-touchid", params, "Unlock")


@pytest.mark.parametrize(
    "error,match",
    [
        ({"ok": False, "error_code": "biometry_lockout"}, "locked out"),
        ({"ok": False, "error_code": "interactive_not_allowed"}, "not allowed"),
        ({"ok": False, "error_code": "item_not_found"}, "re-enroll"),
        ({"ok": False, "error_code": "keychain_error", "error": "OSStatus -25293"}, "keychain_error"),
    ],
)
def test_request_tap_share_error_codes(error: dict[str, Any], match: str) -> None:
    provider, helper, _, params = _enrolled()
    helper.next_error = error
    with pytest.raises(ProviderError, match=match) as excinfo:
        provider.request_tap_share(VAULT_ID, "macos-touchid", params, "Unlock")
    assert not isinstance(excinfo.value, UserCancelledError)


def test_request_tap_share_helper_timeout() -> None:
    provider, helper, _, params = _enrolled()
    helper.next_exception = HelperInvocationError("timeout")
    with pytest.raises(ProviderError, match="timeout"):
        provider.request_tap_share(VAULT_ID, "macos-touchid", params, "Unlock")


def test_request_tap_share_helper_build_error() -> None:
    def failing_ensurer(**_: Any) -> Path:
        raise HelperBuildError("swiftc missing")

    provider = MacOSTouchIDProvider(
        helper_ensurer=failing_ensurer, helper_invoker=_forbidden, platform_name="darwin", environ={}
    )
    with pytest.raises(ProviderError, match="swiftc missing"):
        provider.request_tap_share(VAULT_ID, "macos-touchid", {}, "Unlock")


@pytest.mark.parametrize("bad", [_b64(os.urandom(16)), _b64(os.urandom(48)), "!!not-base64!!", ""])
def test_request_tap_share_invalid_share_never_leaks(bad: str) -> None:
    provider, helper, _, params = _enrolled()
    helper.override_share_b64 = bad
    with pytest.raises(ProviderError) as excinfo:
        provider.request_tap_share(VAULT_ID, "macos-touchid", params, "Unlock")
    if bad:
        assert bad not in str(excinfo.value)


def test_request_tap_share_refused_off_darwin_and_over_ssh() -> None:
    for kwargs in (
        {"platform_name": "win32", "environ": {}},
        {"platform_name": "darwin", "environ": {"SSH_CLIENT": "10.0.0.2 1 22"}},
    ):
        provider = MacOSTouchIDProvider(
            helper_ensurer=_forbidden, helper_invoker=_forbidden, **kwargs
        )
        with pytest.raises(ProviderError):
            provider.request_tap_share(VAULT_ID, "macos-touchid", {}, "Unlock")


def test_secret_shares_never_in_error_messages() -> None:
    provider, helper, share_tap, params = _enrolled()
    secret = _b64(share_tap)
    for err in (
        {"ok": False, "error_code": "biometry_lockout"},
        {"ok": False, "error_code": "weird", "error": "details"},
        {"ok": False, "error_code": "user_cancelled"},
    ):
        helper.next_error = err
        with pytest.raises(ProviderError) as excinfo:
            provider.request_tap_share(VAULT_ID, "macos-touchid", params, "Unlock")
        assert secret not in str(excinfo.value)
        assert secret not in repr(excinfo.value)


# ---------------------------------------------------------------------------
# store/load session share & revoke
# ---------------------------------------------------------------------------


def test_session_share_round_trip_and_revoke_idempotent() -> None:
    provider, helper, _, params = _enrolled()
    share_session = os.urandom(32)
    provider.store_session_share(VAULT_ID, "macos-touchid", share_session, params)
    store_call = helper.calls[-1]
    assert store_call["action"] == "store-share"
    assert store_call["account"] == "macos-touchid:session"
    assert store_call["label"] == "Key Manager Session Share"
    assert helper.timeouts[-1] == 15.0

    assert provider.load_session_share(VAULT_ID, "macos-touchid", params) == share_session
    assert helper.calls[-1] == {
        "action": "load-session",
        "keychain_service": f"com.antigravity.key-manager.{VAULT_ID}",
        "account": "macos-touchid:session",
    }

    service = f"com.antigravity.key-manager.{VAULT_ID}"
    assert set(helper.keychain) == {
        (service, "macos-touchid:tap"),
        (service, "macos-touchid:session"),
    }
    provider.revoke(VAULT_ID, "macos-touchid", params)
    assert helper.calls[-1] == {
        "action": "delete",
        "keychain_service": service,
        "accounts": ["macos-touchid:tap", "macos-touchid:session"],
    }
    assert helper.keychain == {}
    provider.revoke(VAULT_ID, "macos-touchid", params)  # idempotent

    with pytest.raises(ProviderError, match="re-enroll"):
        provider.load_session_share(VAULT_ID, "macos-touchid", params)


def test_bytearray_session_share_accepted() -> None:
    provider, _, _, params = _enrolled()
    buf = bytearray(os.urandom(32))
    provider.store_session_share(VAULT_ID, "macos-touchid", buf, params)
    assert provider.load_session_share(VAULT_ID, "macos-touchid", params) == bytes(buf)


def test_revoke_item_not_found_is_success() -> None:
    provider, helper = make_provider()
    helper.next_error = {"ok": False, "error_code": "item_not_found"}
    provider.revoke(VAULT_ID, "macos-touchid", {})


def test_revoke_other_errors_raise() -> None:
    provider, helper = make_provider()
    helper.next_error = {"ok": False, "error_code": "keychain_error", "error": "-25293"}
    with pytest.raises(ProviderError):
        provider.revoke(VAULT_ID, "macos-touchid", {})


def test_revoke_noop_off_darwin() -> None:
    provider = MacOSTouchIDProvider(
        helper_ensurer=_forbidden, helper_invoker=_forbidden, platform_name="linux", environ={}
    )
    provider.revoke(VAULT_ID, "macos-touchid", {})


@pytest.mark.parametrize("bad", [b"short", os.urandom(33), "x" * 32, None])
def test_store_session_share_validates_length(bad: Any) -> None:
    provider = MacOSTouchIDProvider(
        helper_ensurer=_forbidden, helper_invoker=_forbidden, platform_name="darwin", environ={}
    )
    with pytest.raises(ProviderError):
        provider.store_session_share(VAULT_ID, "macos-touchid", bad, {})


def test_session_share_refused_off_darwin() -> None:
    provider = MacOSTouchIDProvider(
        helper_ensurer=_forbidden, helper_invoker=_forbidden, platform_name="linux", environ={}
    )
    with pytest.raises(ProviderError):
        provider.store_session_share(VAULT_ID, "s", os.urandom(32), {})
    with pytest.raises(ProviderError):
        provider.load_session_share(VAULT_ID, "s", {})


def test_load_session_interactive_not_allowed_maps_to_reenroll() -> None:
    """After a helper rebuild the cdhash changes and Keychain refuses silent access."""
    provider, helper, _, params = _enrolled()
    helper.next_error = {"ok": False, "error_code": "interactive_not_allowed"}
    with pytest.raises(ProviderError, match="re-enroll") as excinfo:
        provider.load_session_share(VAULT_ID, "macos-touchid", params)
    assert not isinstance(excinfo.value, UserCancelledError)


def test_load_session_wrong_length_rejected() -> None:
    provider, helper, _, params = _enrolled()
    helper.override_share_b64 = _b64(os.urandom(16))
    with pytest.raises(ProviderError, match="invalid length"):
        provider.load_session_share(VAULT_ID, "macos-touchid", params)


# ---------------------------------------------------------------------------
# End-to-end split-key vault integration
# ---------------------------------------------------------------------------


def test_split_key_vault_end_to_end(tmp_path: Path) -> None:
    vault = Vault(
        vault_dir=tmp_path / "vault",
        argon2_memory_kib=8192,
        argon2_iterations=1,
        argon2_lanes=1,
    )
    meta = vault.init_v2("master-pw")
    vault.store("pi", b"raspberry-secret", "master-pw")

    provider, helper = make_provider()
    slot_id = "macos-touchid"

    share_tap, params = provider.enroll(meta.vault_id, slot_id, "Mac Touch ID", "Enroll Touch ID")
    share_session = bytearray(os.urandom(32))
    try:
        vault.enroll_split_slot(
            "master-pw",
            slot_id=slot_id,
            slot_type="macos_touchid",
            label="Mac Touch ID",
            share_session=share_session,
            share_tap=share_tap,
            provider_params=params,
        )
        provider.store_session_share(meta.vault_id, slot_id, share_session, params)
    finally:
        zero_bytes(share_session)

    loaded = vault.load_metadata()
    assert {s.slot_type for s in loaded.slots} >= {"password", "macos_touchid"}
    slot = loaded.get_slot(slot_id)
    stored_params = slot.provider_params

    # Unlock via Share_session (Keychain) XOR Share_tap (Touch ID)
    sess = provider.load_session_share(meta.vault_id, slot_id, stored_params)
    tap = provider.request_tap_share(
        meta.vault_id, slot_id, stored_params, "Unlock 'pi' for 4h in Key Manager"
    )
    vmk = vault.unlock_vmk_with_split_slot(slot_id, sess, tap)
    try:
        pt = vault.load_with_vmk("pi", vmk)
        assert bytes(pt) == b"raspberry-secret"
        zero_bytes(pt)
    finally:
        zero_bytes(vmk)

    # Revoke the Touch ID slot: Keychain shares wiped and slot removed
    vault.revoke_slot(slot_id, "master-pw")
    provider.revoke(meta.vault_id, slot_id, stored_params)
    assert helper.keychain == {}
    assert all(s.slot_id != slot_id for s in vault.load_metadata().slots)
    with pytest.raises(ProviderError):
        provider.request_tap_share(meta.vault_id, slot_id, stored_params, "Unlock")

    # Master Password fallback still unlocks
    assert vault.load("pi", "master-pw") == b"raspberry-secret"


# ---------------------------------------------------------------------------
# ProviderRegistry wiring
# ---------------------------------------------------------------------------


def test_registry_default_discovery_registers_touchid_first_on_darwin(monkeypatch) -> None:
    import key_manager.providers.macos as macos_mod

    # Discovery must never ensure/compile/invoke the helper.
    monkeypatch.setattr(macos_mod, "ensure_macos_helper", _forbidden)
    monkeypatch.setattr(macos_mod, "invoke_macos_helper", _forbidden)

    registry = ProviderRegistry()
    registry.discover_default_providers(platform_name="darwin")
    provider = registry.get("macos_touchid")
    assert isinstance(provider, MacOSTouchIDProvider)
    assert list(registry._providers)[0] == "macos_touchid"


def test_registry_default_discovery_skips_touchid_off_darwin() -> None:
    for platform_name in ("linux", "win32"):
        registry = ProviderRegistry()
        registry.discover_default_providers(platform_name=platform_name)
        assert "macos_touchid" not in registry._providers


def test_registry_probe_and_get_available_with_injected_provider() -> None:
    provider, _ = make_provider()
    registry = ProviderRegistry([provider])
    assert registry.get_available("macos_touchid") is provider
    statuses = registry.probe_all()
    assert [s.slot_type for s in statuses] == ["macos_touchid"]
    assert statuses[0].available is True


def test_registry_degrades_when_unavailable() -> None:
    provider = MacOSTouchIDProvider(
        helper_ensurer=_forbidden, helper_invoker=_forbidden, platform_name="linux", environ={}
    )
    registry = ProviderRegistry([provider])
    assert registry.probe_all()[0].available is False
    with pytest.raises(ProviderError):
        registry.get_available("macos_touchid")


def test_register_without_probe_requires_presence_attribute() -> None:
    class NoPresence:
        slot_type = "macos_touchid"
        enforces_user_presence = False

        def probe(self) -> ProviderStatus:  # pragma: no cover - must not be called
            raise AssertionError("must not probe")

    with pytest.raises(ValueError, match="user presence"):
        ProviderRegistry().register(NoPresence(), probe=False)  # type: ignore[arg-type]


def test_package_exports_touchid_provider() -> None:
    assert "MacOSTouchIDProvider" in providers_pkg.__all__
    for name in (
        "ProviderStatus",
        "UnlockProvider",
        "ProviderError",
        "UserCancelledError",
        "ProviderRegistry",
    ):
        assert name in providers_pkg.__all__
