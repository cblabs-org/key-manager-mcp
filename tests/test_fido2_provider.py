"""Hardware-free unit tests for ``Fido2HmacProvider`` (HID + Windows WebAuthn).

All tests mock USB HID devices, ``Fido2Client``, ``WindowsClient``, macOS
Keychain helper IPC, Win32 DPAPI ``ctypes`` calls, and Linux ``secret-tool`` so
no physical security key or interactive OS dialog is ever touched.
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import io
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace
from typing import Any

import pytest
from fido2.client import ClientError, PinRequiredError
from fido2.ctap import CtapError
from fido2.ctap2.extensions import HMACGetSecretOutput
from fido2.webauthn import AuthenticationExtensionsClientOutputs

from key_manager.providers import base as providers_base
from key_manager.providers.base import (
    ProviderError,
    ProviderStatus,
    UnlockProvider,
    UserCancelledError,
)
from key_manager.providers import fido2_provider as fido2_mod
from key_manager.providers.fido2_provider import (
    CRYPTPROTECT_UI_FORBIDDEN,
    DEFAULT_RP_ID,
    DEFAULT_RP_NAME,
    SHARE_LEN,
    SLOT_TYPE,
    Fido2HmacProvider,
    _HeadlessFidoInteraction,
)
from key_manager.vault import Vault

VAULT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def _deterministic_hmac_secret(key_secret: bytes, salt: bytes) -> bytes:
    """Simulate an authenticator's per-credential CTAP2 hmac-secret PRF."""
    return hmac.new(key_secret, salt, hashlib.sha256).digest()


class FakeHidDevice:
    """Mock ``CtapHidDevice`` tracking close() lifecycle."""

    def __init__(self, product_name: str = "Google Titan Security Key") -> None:
        self.descriptor = SimpleNamespace(product_name=product_name, path=b"/dev/hidraw0")
        self.closed = False

    def close(self) -> None:
        self.closed = True


class FakeCtap2:
    """Mock CTAP2 low-level interface supporting ``get_assertions(..., {'up': False})``."""

    def __init__(self, key: FakeAuthenticator) -> None:
        self._key = key
        self.precheck_calls: list[dict[str, Any]] = []

    def get_assertions(
        self,
        rp_id: str,
        client_data_hash: bytes,
        allow_list: list[dict[str, Any]] | None,
        extensions: Any = None,
        options: dict[str, Any] | None = None,
    ) -> list[Any]:
        self.precheck_calls.append(
            {
                "rp_id": rp_id,
                "allow_list": allow_list,
                "options": options,
            }
        )
        for desc in allow_list or []:
            cred_id = desc["id"]
            if cred_id in self._key.credentials and self._key.credentials[cred_id]["rp_id"] == rp_id:
                return [SimpleNamespace(credential={"type": "public-key", "id": cred_id})]
        raise CtapError(CtapError.ERR.NO_CREDENTIALS)


class FakeAuthenticator:
    """In-memory FIDO2 CTAP2 authenticator supporting ``hmac-secret`` and UV/error injection."""

    def __init__(
        self,
        *,
        product_name: str = "Google Titan Security Key",
        extensions: tuple[str, ...] = ("hmac-secret",),
        key_secret: bytes | None = None,
        require_uv: bool = False,
        grant_hmac_create: bool | None = True,
        raise_on_make: Exception | None = None,
        raise_on_assert: Exception | None = None,
        enable_ctap2_precheck: bool = False,
        use_fido2_extension_objects: bool = True,
    ) -> None:
        self.product_name = product_name
        self.extensions = extensions
        self.key_secret = key_secret or hashlib.sha256(product_name.encode("utf-8")).digest()
        self.require_uv = require_uv
        self.grant_hmac_create = grant_hmac_create
        self.raise_on_make = raise_on_make
        self.raise_on_assert = raise_on_assert
        self.use_fido2_extension_objects = use_fido2_extension_objects
        self.credentials: dict[bytes, dict[str, Any]] = {}
        self.make_calls: list[dict[str, Any]] = []
        self.assert_calls: list[dict[str, Any]] = []
        self.info = SimpleNamespace(extensions=list(extensions))
        self.ctap2 = FakeCtap2(self) if enable_ctap2_precheck else None
        self._backend = SimpleNamespace(ctap2=self.ctap2) if enable_ctap2_precheck else None

    def make_credential(self, options: dict[str, Any]) -> Any:
        self.make_calls.append(options)
        if self.raise_on_make is not None:
            raise self.raise_on_make
        uv = options.get("authenticatorSelection", {}).get("userVerification", "discouraged")
        if self.require_uv and uv == "discouraged":
            raise CtapError(CtapError.ERR.PUAT_REQUIRED)

        cred_id = hashlib.sha256(
            self.key_secret + options["user"]["id"] + str(len(self.credentials)).encode("ascii")
        ).digest()[:16]
        self.credentials[cred_id] = {
            "rp_id": options["rp"]["id"],
            "resident_key": options["authenticatorSelection"]["residentKey"],
        }

        if self.grant_hmac_create is None:
            ext_out: Any = AuthenticationExtensionsClientOutputs({}) if self.use_fido2_extension_objects else {}
        elif self.use_fido2_extension_objects:
            ext_out = AuthenticationExtensionsClientOutputs(
                {"hmacCreateSecret": self.grant_hmac_create}
            )
        else:
            ext_out = {"hmacCreateSecret": self.grant_hmac_create}

        return SimpleNamespace(
            raw_id=cred_id,
            response=SimpleNamespace(
                attestation_object=SimpleNamespace(
                    auth_data=SimpleNamespace(
                        credential_data=SimpleNamespace(credential_id=cred_id)
                    )
                )
            ),
            client_extension_results=ext_out,
        )

    def get_assertion(self, options: dict[str, Any]) -> Any:
        self.assert_calls.append(options)
        if self.raise_on_assert is not None:
            raise self.raise_on_assert
        uv = options.get("userVerification", "discouraged")
        if self.require_uv and uv == "discouraged":
            raise CtapError(CtapError.ERR.PUAT_REQUIRED)

        rp_id = options["rpId"]
        matched_cred_id: bytes | None = None
        for desc in options.get("allowCredentials") or []:
            cid = desc["id"]
            if cid in self.credentials and self.credentials[cid]["rp_id"] == rp_id:
                matched_cred_id = cid
                break
        if matched_cred_id is None:
            raise CtapError(CtapError.ERR.NO_CREDENTIALS)

        salt1 = options["extensions"]["hmacGetSecret"]["salt1"]
        output1 = _deterministic_hmac_secret(self.key_secret + matched_cred_id, salt1)

        if self.use_fido2_extension_objects:
            ext_out: Any = AuthenticationExtensionsClientOutputs(
                {"hmacGetSecret": HMACGetSecretOutput(output1=output1)}
            )
        else:
            ext_out = {"hmacGetSecret": {"output1": output1}}

        resp = SimpleNamespace(
            raw_id=matched_cred_id,
            credential={"type": "public-key", "id": matched_cred_id},
            client_extension_results=ext_out,
        )
        return SimpleNamespace(
            get_assertions=lambda: [SimpleNamespace(credential={"type": "public-key", "id": matched_cred_id})],
            get_response=lambda idx=0: resp,
        )


def _make_hid_provider(
    keys: list[FakeAuthenticator],
    *,
    tmp_path: Path,
    platform_name: str = "darwin",
    is_windows_admin: bool = False,
    windows_available: bool = False,
    on_prompt: Any = None,
    pin_provider: Any = None,
) -> tuple[Fido2HmacProvider, list[FakeHidDevice]]:
    devices: list[FakeHidDevice] = []
    client_by_dev: dict[int, FakeAuthenticator] = {}

    def lister() -> list[FakeHidDevice]:
        devices.clear()
        client_by_dev.clear()
        for key in keys:
            dev = FakeHidDevice(product_name=key.product_name)
            devices.append(dev)
            client_by_dev[id(dev)] = key
        return list(devices)

    def factory(dev: Any, rp_id: str) -> FakeAuthenticator:
        del rp_id
        return client_by_dev[id(dev)]

    provider = Fido2HmacProvider(
        vault_dir=tmp_path,
        platform_name=platform_name,
        hid_device_lister=lister,
        fido2_client_factory=factory,
        windows_client_available=lambda: windows_available,
        is_windows_admin=lambda: is_windows_admin,
        on_prompt=on_prompt,
        pin_provider=pin_provider,
    )
    return provider, devices


# ---------------------------------------------------------------------------
# Protocol & Probe Tests
# ---------------------------------------------------------------------------


def test_protocol_conformance(tmp_path: Path) -> None:
    provider = Fido2HmacProvider(vault_dir=tmp_path)
    assert isinstance(provider, UnlockProvider)
    assert provider.slot_type == SLOT_TYPE == "fido2_hmac"
    assert provider.enforces_user_presence is True


def test_probe_hid_titan_and_yubikey_available(tmp_path: Path) -> None:
    titan = FakeAuthenticator(product_name="Google Titan Security Key USB-C")
    yubi = FakeAuthenticator(product_name="YubiKey 5C NFC")
    provider, devices = _make_hid_provider([titan, yubi], tmp_path=tmp_path)

    status = provider.probe()
    assert isinstance(status, ProviderStatus)
    assert status.slot_type == "fido2_hmac"
    assert status.available is True
    assert status.label == "FIDO2 Security Key"
    assert status.enforces_user_presence is True
    assert "Google Titan" in status.detail
    assert "YubiKey 5C NFC" in status.detail
    assert all(d.closed for d in devices)


def test_probe_hid_legacy_u2f_lacking_hmac_secret(tmp_path: Path) -> None:
    legacy = FakeAuthenticator(product_name="Legacy U2F Token", extensions=())
    provider, devices = _make_hid_provider([legacy], tmp_path=tmp_path)

    status = provider.probe()
    assert status.available is False
    assert status.enforces_user_presence is True
    assert "hmac-secret" in status.detail
    assert all(d.closed for d in devices)


def test_probe_hid_no_devices(tmp_path: Path) -> None:
    provider, _ = _make_hid_provider([], tmp_path=tmp_path)

    status = provider.probe()
    assert status.available is False
    assert "No FIDO2 security key" in status.detail


def test_probe_hid_transport_error_handled_cleanly(tmp_path: Path) -> None:
    dev = FakeHidDevice("Broken Key")

    def failing_factory(_dev: Any, _rp_id: str) -> Any:
        raise OSError("HID read timeout")

    provider = Fido2HmacProvider(
        vault_dir=tmp_path,
        platform_name="linux",
        hid_device_lister=lambda: [dev],
        fido2_client_factory=failing_factory,
    )
    status = provider.probe()
    assert status.available is False
    assert "HID read timeout" in status.detail
    assert dev.closed is True


def test_probe_missing_fido2_dependency(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(fido2_mod, "_FIDO2_AVAILABLE", False)
    provider = Fido2HmacProvider(vault_dir=tmp_path, platform_name="darwin")
    status = provider.probe()
    assert status.available is False
    assert status.enforces_user_presence is True
    assert "python-fido2 dependency is not installed" in status.detail


def test_probe_windows_non_admin_uses_webauthn_without_hid(tmp_path: Path) -> None:
    hid_called = False

    def fail_if_hid_called() -> list[Any]:
        nonlocal hid_called
        hid_called = True
        return []

    provider = Fido2HmacProvider(
        vault_dir=tmp_path,
        platform_name="win32",
        hid_device_lister=fail_if_hid_called,
        windows_client_available=lambda: True,
        is_windows_admin=lambda: False,
    )
    status = provider.probe()
    assert status.available is True
    assert status.enforces_user_presence is True
    assert "webauthn.dll" in status.detail
    assert hid_called is False


def test_probe_windows_admin_falls_back_to_hid(tmp_path: Path) -> None:
    titan = FakeAuthenticator(product_name="Google Titan USB-A")
    provider, devices = _make_hid_provider(
        [titan],
        tmp_path=tmp_path,
        platform_name="win32",
        is_windows_admin=True,
        windows_available=True,
    )
    status = provider.probe()
    assert status.available is True
    assert "Google Titan USB-A" in status.detail
    assert all(d.closed for d in devices)


# ---------------------------------------------------------------------------
# Enrollment Tests (HID & Windows WebAuthn)
# ---------------------------------------------------------------------------


def test_enroll_hid_titan_preserves_rk_discouraged_and_derives_deterministic_share(
    tmp_path: Path,
) -> None:
    titan = FakeAuthenticator(product_name="Google Titan Security Key")
    provider, devices = _make_hid_provider([titan], tmp_path=tmp_path)

    share_tap, params = provider.enroll(VAULT_ID, "fido2-titan-1", "Primary Titan", "Enroll key")
    assert isinstance(share_tap, bytes)
    assert len(share_tap) == SHARE_LEN
    assert params["rp_id"] == DEFAULT_RP_ID
    assert params["user_verification"] == "discouraged"
    assert params["device_label"] == "Google Titan Security Key"
    assert "credential_id_b64" in params
    assert "hmac_salt_b64" in params
    assert all(d.closed for d in devices)

    assert len(titan.make_calls) == 1
    opts = titan.make_calls[0]
    assert opts["rp"] == {"id": DEFAULT_RP_ID, "name": DEFAULT_RP_NAME}
    assert opts["authenticatorSelection"] == {
        "residentKey": "discouraged",
        "requireResidentKey": False,
        "userVerification": "discouraged",
    }
    assert opts["attestation"] == "none"
    assert opts["extensions"] == {"hmacCreateSecret": True}
    assert [p["alg"] for p in opts["pubKeyCredParams"]] == [-7, -8, -257]

    # Deterministic re-derivation matches enrollment Share_tap.
    re_tap = provider.request_tap_share(VAULT_ID, "fido2-titan-1", params, "Unlock")
    assert re_tap == share_tap


def test_enroll_windows_client_success(tmp_path: Path) -> None:
    win_auth = FakeAuthenticator(product_name="Windows Hello / Titan WebAuthn")
    seen_rp_ids: list[str] = []

    def win_factory(rp_id: str) -> FakeAuthenticator:
        seen_rp_ids.append(rp_id)
        return win_auth

    provider = Fido2HmacProvider(
        vault_dir=tmp_path,
        platform_name="win32",
        windows_client_available=lambda: True,
        is_windows_admin=lambda: False,
        windows_client_factory=win_factory,
    )
    share_tap, params = provider.enroll(VAULT_ID, "fido2-win", "Titan Win", "Enroll")
    assert len(share_tap) == SHARE_LEN
    assert seen_rp_ids == [DEFAULT_RP_ID, DEFAULT_RP_ID] or seen_rp_ids == [DEFAULT_RP_ID]
    assert params["device_label"] == "Windows WebAuthn Security Key"
    assert params["user_verification"] == "discouraged"

    re_tap = provider.request_tap_share(VAULT_ID, "fido2-win", params, "Unlock")
    assert re_tap == share_tap


@pytest.mark.parametrize(
    "uv_error",
    [
        CtapError(CtapError.ERR.PUAT_REQUIRED),
        CtapError(CtapError.ERR.UNSUPPORTED_OPTION),
        ClientError(ClientError.ERR.CONFIGURATION_UNSUPPORTED, "UV required"),
        PinRequiredError(),
    ],
)
def test_enroll_uv_required_auto_retries_with_preferred(
    tmp_path: Path, uv_error: Exception
) -> None:
    class RetryUvAuthenticator(FakeAuthenticator):
        def make_credential(self, options: dict[str, Any]) -> Any:
            uv = options["authenticatorSelection"]["userVerification"]
            if uv == "discouraged":
                self.make_calls.append(options)
                raise uv_error
            return super().make_credential(options)

    bio_key = RetryUvAuthenticator(product_name="YubiKey Bio", require_uv=True)
    provider, _ = _make_hid_provider([bio_key], tmp_path=tmp_path)

    share_tap, params = provider.enroll(VAULT_ID, "fido2-bio", "YubiKey Bio", "Enroll")
    assert len(share_tap) == SHARE_LEN
    assert params["user_verification"] == "preferred"
    assert len(bio_key.make_calls) == 2
    assert bio_key.make_calls[0]["authenticatorSelection"]["userVerification"] == "discouraged"
    assert bio_key.make_calls[1]["authenticatorSelection"]["userVerification"] == "preferred"

    # Subsequent tap share uses persisted "preferred" UV directly on first call.
    re_tap = provider.request_tap_share(VAULT_ID, "fido2-bio", params, "Unlock")
    assert re_tap == share_tap
    assert bio_key.assert_calls[-1]["userVerification"] == "preferred"


@pytest.mark.parametrize("grant_value", [False, None])
def test_enroll_hid_rejects_missing_or_denied_hmac_create_secret(
    tmp_path: Path, grant_value: bool | None
) -> None:
    key = FakeAuthenticator(grant_hmac_create=grant_value)
    provider, _ = _make_hid_provider([key], tmp_path=tmp_path)

    with pytest.raises(ProviderError, match="hmac-secret"):
        provider.enroll(VAULT_ID, "fido2-bad", "Bad Key", "Enroll")


def test_enroll_windows_rejects_explicit_false_hmac_create_secret(tmp_path: Path) -> None:
    win_auth = FakeAuthenticator(grant_hmac_create=False)
    provider = Fido2HmacProvider(
        vault_dir=tmp_path,
        platform_name="win32",
        windows_client_available=lambda: True,
        is_windows_admin=lambda: False,
        windows_client_factory=lambda _rp: win_auth,
    )
    with pytest.raises(ProviderError, match="hmac-secret"):
        provider.enroll(VAULT_ID, "fido2-bad-win", "Bad Win", "Enroll")


def test_enroll_and_vault_split_slot_integration(tmp_path: Path) -> None:
    titan = FakeAuthenticator(product_name="Google Titan Security Key")
    provider, _ = _make_hid_provider([titan], tmp_path=tmp_path)

    vault = Vault(vault_dir=tmp_path, argon2_memory_kib=64, argon2_iterations=1, argon2_lanes=1)
    vault.init_v2("correct-horse-battery-staple")
    meta = vault.load_metadata()

    share_tap, params = provider.enroll(meta.vault_id, "titan-main", "Titan USB-C", "Enroll")
    share_session = b"\x42" * SHARE_LEN

    vault.enroll_split_slot(
        "correct-horse-battery-staple",
        slot_id="titan-main",
        slot_type="fido2_hmac",
        label="Titan USB-C",
        share_session=share_session,
        share_tap=share_tap,
        provider_params=params,
    )

    re_tap = provider.request_tap_share(meta.vault_id, "titan-main", params, "Unlock")
    vmk = vault.unlock_vmk_with_split_slot("titan-main", share_session, re_tap)
    try:
        assert len(vmk) == SHARE_LEN
    finally:
        from key_manager.platform_sec import zero_bytes

        zero_bytes(vmk)


# ---------------------------------------------------------------------------
# Multi-Key allowList & Deterministic Tap Share Tests
# ---------------------------------------------------------------------------


def test_request_tap_share_unpadded_b64_and_multi_hid_skip_no_credentials(
    tmp_path: Path,
) -> None:
    key_a = FakeAuthenticator(product_name="Unrelated YubiKey")
    key_b = FakeAuthenticator(product_name="Enrolled Titan Key")

    # Enroll on key_b only.
    enroll_provider, _ = _make_hid_provider([key_b], tmp_path=tmp_path)
    expected_share, params = enroll_provider.enroll(VAULT_ID, "titan-b", "Titan B", "Enroll")

    # Strip trailing '=' padding to verify padding-tolerant base64url decoding.
    unpadded_params = dict(params)
    unpadded_params["credential_id_b64"] = params["credential_id_b64"].rstrip("=")
    unpadded_params["hmac_salt_b64"] = params["hmac_salt_b64"].rstrip("=")

    # Now connect BOTH keys (key_a first, key_b second).
    unlock_provider, devices = _make_hid_provider([key_a, key_b], tmp_path=tmp_path)
    share = unlock_provider.request_tap_share(VAULT_ID, "titan-b", unpadded_params, "Unlock")
    assert share == expected_share
    assert all(d.closed for d in devices)


def test_request_tap_share_no_matching_key_raises(tmp_path: Path) -> None:
    key_a = FakeAuthenticator(product_name="Key A")
    key_b = FakeAuthenticator(product_name="Key B")
    enroll_provider, _ = _make_hid_provider([key_a], tmp_path=tmp_path)
    _, params = enroll_provider.enroll(VAULT_ID, "titan-a", "Titan A", "Enroll")

    unlock_provider, _ = _make_hid_provider([key_b], tmp_path=tmp_path)
    with pytest.raises(ProviderError, match="matched the enrolled credential"):
        unlock_provider.request_tap_share(VAULT_ID, "titan-a", params, "Unlock")


def test_multi_titan_allowlist_hid_ctap2_precheck_single_touch_on_backup(
    tmp_path: Path,
) -> None:
    primary = FakeAuthenticator(
        product_name="Primary Titan USB-C",
        key_secret=b"primary-secret-11111111111111111",
        enable_ctap2_precheck=True,
    )
    backup = FakeAuthenticator(
        product_name="Backup Titan USB-A",
        key_secret=b"backup-secret-222222222222222222",
        enable_ctap2_precheck=True,
    )

    p1, _ = _make_hid_provider([primary], tmp_path=tmp_path)
    share_1, params_1 = p1.enroll(VAULT_ID, "titan-primary", "Primary Titan", "Enroll")
    p2, _ = _make_hid_provider([backup], tmp_path=tmp_path)
    share_2, params_2 = p2.enroll(VAULT_ID, "titan-backup", "Backup Titan", "Enroll")

    enrolled_slots = [
        {"slot_id": "titan-primary", "provider_params": params_1},
        SimpleNamespace(slot_id="titan-backup", provider_params=params_2),
    ]

    # Plug in unrelated/primary-missing? Plug in another key first + backup second.
    other = FakeAuthenticator(
        product_name="Other Unenrolled Key",
        key_secret=b"other-secret-3333333333333333333",
        enable_ctap2_precheck=True,
    )
    other.assert_calls.clear()
    backup.assert_calls.clear()

    unlock_provider, _ = _make_hid_provider([other, backup], tmp_path=tmp_path)
    matched_slot_id, matched_share = unlock_provider.request_tap_for_enrolled_slots(
        VAULT_ID, enrolled_slots, "Unlock vault"
    )
    assert matched_slot_id == "titan-backup"
    assert matched_share == share_2
    assert matched_share != share_1
    # Unenrolled key was filtered by up=False pre-check without prompting for touch!
    assert len(other.assert_calls) == 0
    assert len(other.ctap2.precheck_calls) == 1
    assert other.ctap2.precheck_calls[0]["options"] == {"up": False}
    # Backup key needed only ONE interactive assertion with its exact hmac_salt.
    assert len(backup.assert_calls) == 1


def test_multi_titan_allowlist_hid_without_precheck_matches_backup(tmp_path: Path) -> None:
    primary = FakeAuthenticator(
        product_name="Primary Titan",
        key_secret=b"primary-secret-11111111111111111",
        enable_ctap2_precheck=False,
    )
    backup = FakeAuthenticator(
        product_name="Backup Titan",
        key_secret=b"backup-secret-222222222222222222",
        enable_ctap2_precheck=False,
    )

    p1, _ = _make_hid_provider([primary], tmp_path=tmp_path)
    _, params_1 = p1.enroll(VAULT_ID, "titan-primary", "Primary Titan", "Enroll")
    p2, _ = _make_hid_provider([backup], tmp_path=tmp_path)
    share_2, params_2 = p2.enroll(VAULT_ID, "titan-backup", "Backup Titan", "Enroll")

    enrolled_slots = [
        {"slot_id": "titan-primary", "provider_params": params_1},
        {"slot_id": "titan-backup", "provider_params": params_2},
    ]

    # Only backup key is plugged in (alongside an unrelated key).
    other = FakeAuthenticator(product_name="Other Key", enable_ctap2_precheck=False)
    unlock_provider, _ = _make_hid_provider([other, backup], tmp_path=tmp_path)
    matched_slot_id, matched_share = unlock_provider.request_tap_for_enrolled_slots(
        VAULT_ID, enrolled_slots, "Unlock vault"
    )
    assert matched_slot_id == "titan-backup"
    assert matched_share == share_2


def test_multi_titan_allowlist_windows_client_matches_backup_only(tmp_path: Path) -> None:
    win_auth = FakeAuthenticator(
        product_name="Windows WebAuthn",
        key_secret=b"shared-win-key-secret-0000000000",
    )
    provider = Fido2HmacProvider(
        vault_dir=tmp_path,
        platform_name="win32",
        windows_client_available=lambda: True,
        is_windows_admin=lambda: False,
        windows_client_factory=lambda _rp: win_auth,
    )
    share_1, params_1 = provider.enroll(VAULT_ID, "titan-primary", "Primary", "Enroll 1")
    share_2, params_2 = provider.enroll(VAULT_ID, "titan-backup", "Backup", "Enroll 2")

    # Simulate only backup Titan key plugged in on Windows by removing primary's cred_id.
    cred_1 = base64.urlsafe_b64decode(params_1["credential_id_b64"] + "==")
    del win_auth.credentials[cred_1]
    win_auth.assert_calls.clear()

    matched_slot_id, matched_share = provider.request_tap_for_enrolled_slots(
        VAULT_ID,
        [
            {"slot_id": "titan-primary", "provider_params": params_1},
            {"slot_id": "titan-backup", "provider_params": params_2},
        ],
        "Unlock",
    )
    assert matched_slot_id == "titan-backup"
    assert matched_share == share_2
    assert matched_share != share_1
    assert len(win_auth.assert_calls[0]["allowCredentials"]) == 2


# ---------------------------------------------------------------------------
# Cancellation, Timeout, Headless UserInteraction & Secret Hygiene Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "exc",
    [
        ClientError(ClientError.ERR.TIMEOUT),
        CtapError(CtapError.ERR.KEEPALIVE_CANCEL),
        CtapError(CtapError.ERR.OPERATION_DENIED),
        CtapError(CtapError.ERR.USER_ACTION_TIMEOUT),
        CtapError(CtapError.ERR.ACTION_TIMEOUT),
        ClientError(ClientError.ERR.OTHER_ERROR, OSError(1223, "ERROR_CANCELLED")),
    ],
)
def test_user_cancel_and_timeout_map_to_user_cancelled_error(
    tmp_path: Path, exc: Exception
) -> None:
    titan = FakeAuthenticator(product_name="Google Titan")
    provider, _ = _make_hid_provider([titan], tmp_path=tmp_path)
    _, params = provider.enroll(VAULT_ID, "titan-1", "Titan", "Enroll")

    titan.raise_on_assert = exc
    with pytest.raises(UserCancelledError):
        provider.request_tap_share(VAULT_ID, "titan-1", params, "Unlock")


def test_headless_interaction_never_touches_stdin_or_stdout(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    def fail_stdin(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("sys.stdin must never be touched")

    monkeypatch.setattr(sys, "stdin", SimpleNamespace(read=fail_stdin, readline=fail_stdin))

    prompts: list[str] = []
    interaction = _HeadlessFidoInteraction(on_prompt=prompts.append)
    interaction.prompt_up()
    assert interaction.request_uv() is True
    assert len(prompts) == 2

    with pytest.raises(ProviderError, match="requires a PIN"):
        interaction.request_pin()

    # Without callback, prompts go strictly to stderr, never stdout.
    default_interaction = _HeadlessFidoInteraction()
    default_interaction.prompt_up()
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "FIDO2 security key" in captured.err

    # Injected pin_provider works when explicitly supplied.
    pin_interaction = _HeadlessFidoInteraction(pin_provider=lambda: "123456")
    assert pin_interaction.request_pin() == "123456"


def test_fido2_client_factory_defaults_pass_allow_hmac_secret(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    captured_hid: dict[str, Any] = {}
    captured_win: dict[str, Any] = {}

    class SpyFido2Client:
        def __init__(self, device: Any, **kwargs: Any) -> None:
            captured_hid["device"] = device
            captured_hid.update(kwargs)
            self.info = SimpleNamespace(extensions=["hmac-secret"])

    class SpyWindowsClient:
        def __init__(self, **kwargs: Any) -> None:
            captured_win.update(kwargs)

        @staticmethod
        def is_available() -> bool:
            return True

    monkeypatch.setattr(fido2_mod, "_Fido2Client", SpyFido2Client)
    provider = Fido2HmacProvider(vault_dir=tmp_path, platform_name="darwin")
    dev = FakeHidDevice("Spy")
    provider._build_hid_client(dev, DEFAULT_RP_ID)

    assert isinstance(captured_hid["user_interaction"], _HeadlessFidoInteraction)
    exts = captured_hid["extensions"]
    assert len(exts) == 1
    assert exts[0]._allow_hmac_secret is True

    monkeypatch.setattr(
        Fido2HmacProvider,
        "_import_windows_client_cls",
        staticmethod(lambda: SpyWindowsClient),
    )
    provider_win = Fido2HmacProvider(vault_dir=tmp_path, platform_name="win32")
    provider_win._build_windows_client(DEFAULT_RP_ID)
    assert captured_win["allow_hmac_secret"] is True


def test_secret_hygiene_never_leaks_shares_in_errors(tmp_path: Path) -> None:
    bad_key = FakeAuthenticator(product_name="Short Output Key")
    bad_key.get_assertion = lambda _opts: SimpleNamespace(  # type: ignore[method-assign]
        client_extension_results={"hmacGetSecret": {"output1": b"short-secret-leak"}}
    )
    provider, _ = _make_hid_provider([bad_key], tmp_path=tmp_path)
    with pytest.raises(ProviderError) as exc_info:
        provider.enroll(VAULT_ID, "titan-1", "Titan", "Enroll")
    assert "short-secret-leak" not in str(exc_info.value)


# ---------------------------------------------------------------------------
# Cross-Platform Share_session Persistence & Revocation Tests
# ---------------------------------------------------------------------------


def test_session_share_custom_backend_delegation(tmp_path: Path) -> None:
    store: dict[tuple[str, str], bytes] = {}

    class Backend:
        def store_session_share(
            self, vault_id: str, slot_id: str, share: bytes, params: dict[str, Any]
        ) -> None:
            del params
            store[(vault_id, slot_id)] = share

        def load_session_share(
            self, vault_id: str, slot_id: str, params: dict[str, Any]
        ) -> bytes:
            del params
            return store[(vault_id, slot_id)]

        def revoke(self, vault_id: str, slot_id: str, params: dict[str, Any]) -> None:
            del params
            store.pop((vault_id, slot_id), None)

    provider = Fido2HmacProvider(vault_dir=tmp_path, session_store_backend=Backend())
    share = b"\xaa" * SHARE_LEN
    provider.store_session_share(VAULT_ID, "titan-1", share, {})
    assert provider.load_session_share(VAULT_ID, "titan-1", {}) == share
    provider.revoke(VAULT_ID, "titan-1", {})
    assert (VAULT_ID, "titan-1") not in store


def test_session_share_darwin_keychain_helper(tmp_path: Path) -> None:
    keychain: dict[tuple[str, str], str] = {}
    calls: list[dict[str, Any]] = []

    def fake_ensurer() -> Path:
        return Path("/fake/km-darwin-auth")

    def fake_invoker(
        payload: dict[str, Any], *, helper_path: Path | None = None, timeout: float = 15.0
    ) -> dict[str, Any]:
        del helper_path, timeout
        calls.append(dict(payload))
        action = payload["action"]
        if action == "store-share":
            keychain[(payload["keychain_service"], payload["account"])] = payload["share_b64"]
            return {"ok": True}
        if action == "load-session":
            key = (payload["keychain_service"], payload["account"])
            if key not in keychain:
                return {"ok": False, "error_code": "item_not_found"}
            return {"ok": True, "share_b64": keychain[key]}
        if action == "delete":
            for acct in payload["accounts"]:
                keychain.pop((payload["keychain_service"], acct), None)
            return {"ok": True}
        return {"ok": False, "error_code": "unknown"}

    provider = Fido2HmacProvider(
        vault_dir=tmp_path,
        platform_name="darwin",
        macos_helper_ensurer=fake_ensurer,
        macos_helper_invoker=fake_invoker,
    )
    share = b"\x55" * SHARE_LEN
    provider.store_session_share(VAULT_ID, "titan-mac", share, {})
    assert calls[-1]["keychain_service"] == f"com.antigravity.key-manager.{VAULT_ID}"
    assert calls[-1]["account"] == "fido2-session:titan-mac"
    assert provider.load_session_share(VAULT_ID, "titan-mac", {}) == share

    provider.revoke(VAULT_ID, "titan-mac", {})
    with pytest.raises(ProviderError, match="Loading FIDO2 session share failed"):
        provider.load_session_share(VAULT_ID, "titan-mac", {})
    # Idempotent revoke when already missing:
    provider.revoke(VAULT_ID, "titan-mac", {})


def test_session_share_windows_dpapi_ctypes_roundtrip_and_revoke(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    protect_calls: list[dict[str, Any]] = []
    unprotect_calls: list[dict[str, Any]] = []
    freed_ptrs: list[int] = []
    allocated_buffers: list[Any] = []

    def fake_crypt_protect(
        p_in: Any,
        descr: Any,
        p_ent: Any,
        reserved: Any,
        prompt: Any,
        flags: int,
        p_out: Any,
    ) -> int:
        del descr, reserved, prompt
        in_blob = p_in._obj
        ent_blob = p_ent._obj
        pt = ctypes.string_at(in_blob.pbData, in_blob.cbData)
        ent = ctypes.string_at(ent_blob.pbData, ent_blob.cbData)
        protect_calls.append({"flags": flags, "entropy": ent})
        # Deterministic reversible mock envelope: entropy_sha256 XOR plaintext
        mask = hashlib.sha256(ent).digest()
        ct = bytes(a ^ b for a, b in zip(pt, mask))
        buf = (ctypes.c_ubyte * len(ct))(*ct)
        allocated_buffers.append(buf)
        p_out._obj.cbData = len(ct)
        p_out._obj.pbData = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
        return 1

    def fake_crypt_unprotect(
        p_in: Any,
        p_descr: Any,
        p_ent: Any,
        reserved: Any,
        prompt: Any,
        flags: int,
        p_out: Any,
    ) -> int:
        del p_descr, reserved, prompt
        in_blob = p_in._obj
        ent_blob = p_ent._obj
        ct = ctypes.string_at(in_blob.pbData, in_blob.cbData)
        ent = ctypes.string_at(ent_blob.pbData, ent_blob.cbData)
        unprotect_calls.append({"flags": flags, "entropy": ent})
        mask = hashlib.sha256(ent).digest()
        pt = bytes(a ^ b for a, b in zip(ct, mask))
        buf = (ctypes.c_ubyte * len(pt))(*pt)
        allocated_buffers.append(buf)
        p_out._obj.cbData = len(pt)
        p_out._obj.pbData = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
        return 1

    def fake_local_free(ptr: int) -> int:
        freed_ptrs.append(ptr)
        return 0

    fake_crypt32 = SimpleNamespace(
        CryptProtectData=SimpleNamespace(side_effect=None),
        CryptUnprotectData=SimpleNamespace(side_effect=None),
    )

    class _Fn:
        def __init__(self, impl: Any) -> None:
            self._impl = impl
            self.argtypes: Any = None
            self.restype: Any = None

        def __call__(self, *args: Any) -> Any:
            return self._impl(*args)

    fake_crypt32 = SimpleNamespace(
        CryptProtectData=_Fn(fake_crypt_protect),
        CryptUnprotectData=_Fn(fake_crypt_unprotect),
    )
    fake_kernel32 = SimpleNamespace(LocalFree=_Fn(fake_local_free))
    fake_windll = SimpleNamespace(crypt32=fake_crypt32, kernel32=fake_kernel32)
    monkeypatch.setattr(ctypes, "windll", fake_windll, raising=False)

    provider = Fido2HmacProvider(vault_dir=tmp_path, platform_name="win32")
    share = os.urandom(SHARE_LEN)
    provider.store_session_share(VAULT_ID, "titan-win", share, {})

    dpapi_file = tmp_path / ".dpapi-titan-win.bin"
    assert dpapi_file.is_file()
    assert dpapi_file.read_bytes() != share
    assert protect_calls[0]["flags"] == CRYPTPROTECT_UI_FORBIDDEN
    expected_entropy = f"km:v2:dpapi:session:{VAULT_ID}:titan-win".encode("utf-8")
    assert protect_calls[0]["entropy"] == expected_entropy

    loaded = provider.load_session_share(VAULT_ID, "titan-win", {})
    assert loaded == share
    assert unprotect_calls[0]["flags"] == CRYPTPROTECT_UI_FORBIDDEN
    assert unprotect_calls[0]["entropy"] == expected_entropy
    assert len(freed_ptrs) == 2

    provider.revoke(VAULT_ID, "titan-win", {})
    assert not dpapi_file.exists()
    with pytest.raises(ProviderError, match="not found"):
        provider.load_session_share(VAULT_ID, "titan-win", {})


def test_session_share_linux_secret_tool_and_headless_fallback(tmp_path: Path) -> None:
    secret_store: dict[tuple[str, ...], str] = {}
    commands: list[list[str]] = []

    def fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        commands.append(list(args))
        cmd = args[1]
        if cmd == "store":
            attrs = tuple(args[args.index("service") :])
            secret_store[attrs] = kwargs["input"]
            return subprocess.CompletedProcess(args, 0, "", "")
        if cmd == "lookup":
            attrs = tuple(args[args.index("service") :])
            if attrs not in secret_store:
                return subprocess.CompletedProcess(args, 1, "", "not found")
            return subprocess.CompletedProcess(args, 0, secret_store[attrs] + "\n", "")
        if cmd == "clear":
            attrs = tuple(args[args.index("service") :])
            secret_store.pop(attrs, None)
            return subprocess.CompletedProcess(args, 0, "", "")
        return subprocess.CompletedProcess(args, 1, "", "bad command")

    provider = Fido2HmacProvider(
        vault_dir=tmp_path,
        platform_name="linux",
        secret_tool_which=lambda name: "/usr/bin/secret-tool" if name == "secret-tool" else None,
        secret_tool_runner=fake_run,
        environ={"DBUS_SESSION_BUS_ADDRESS": "unix:path=/run/user/1000/bus"},
    )
    share = b"\x99" * SHARE_LEN
    share_b64 = base64.b64encode(share).decode("ascii")

    provider.store_session_share(VAULT_ID, "titan-linux", share, {})
    # Secret passed via stdin only, never in CLI argv:
    assert all(share_b64 not in arg for arg in commands[0])
    assert provider.load_session_share(VAULT_ID, "titan-linux", {}) == share

    provider.revoke(VAULT_ID, "titan-linux", {})
    with pytest.raises(ProviderError, match="secret-tool failed"):
        provider.load_session_share(VAULT_ID, "titan-linux", {})

    # Headless Linux (no D-Bus or no secret-tool):
    headless = Fido2HmacProvider(
        vault_dir=tmp_path,
        platform_name="linux",
        secret_tool_which=lambda _name: None,
        environ={},
    )
    with pytest.raises(ProviderError, match="password_session_plus_tap"):
        headless.store_session_share(VAULT_ID, "titan-linux", share, {})
    with pytest.raises(ProviderError, match="password_session_plus_tap"):
        headless.load_session_share(VAULT_ID, "titan-linux", {})
    # Revoke on headless Linux is a clean no-op:
    headless.revoke(VAULT_ID, "titan-linux", {})


@pytest.mark.parametrize("bad_slot_id", ["../evil", "a/b", "", ".dotstart", "x" * 65])
def test_invalid_slot_id_rejected_across_operations(
    tmp_path: Path, bad_slot_id: str
) -> None:
    titan = FakeAuthenticator()
    provider, _ = _make_hid_provider([titan], tmp_path=tmp_path)

    with pytest.raises(ValueError):
        provider.enroll(VAULT_ID, bad_slot_id, "Bad", "Enroll")
    with pytest.raises(ValueError):
        provider.request_tap_share(VAULT_ID, bad_slot_id, {}, "Unlock")
    with pytest.raises(ValueError):
        provider.store_session_share(VAULT_ID, bad_slot_id, b"\x01" * SHARE_LEN, {})
    with pytest.raises(ValueError):
        provider.load_session_share(VAULT_ID, bad_slot_id, {})
    with pytest.raises(ValueError):
        provider.revoke(VAULT_ID, bad_slot_id, {})


def test_request_tap_share_with_allow_credentials_and_uv_retry(tmp_path: Path) -> None:
    class AssertRetryKey(FakeAuthenticator):
        def get_assertion(self, options: dict[str, Any]) -> Any:
            if options.get("userVerification") == "discouraged" and len(self.assert_calls) == 1:
                self.assert_calls.append(options)
                raise CtapError(CtapError.ERR.PUAT_REQUIRED)
            return super().get_assertion(options)

    key_a = FakeAuthenticator(product_name="Titan A", key_secret=b"a" * 32)
    key_b = AssertRetryKey(product_name="Titan B", key_secret=b"b" * 32)

    p_a, _ = _make_hid_provider([key_a], tmp_path=tmp_path)
    _, params_a = p_a.enroll(VAULT_ID, "titan-a", "Titan A", "Enroll A")
    p_b, _ = _make_hid_provider([key_b], tmp_path=tmp_path)
    share_b, params_b = p_b.enroll(VAULT_ID, "titan-b", "Titan B", "Enroll B")

    combined_params = dict(params_a)
    combined_params["allow_credentials"] = [
        {"slot_id": "titan-b", **params_b},
    ]

    # Only key_b is connected; request_tap_share matches allow_credentials entry and retries UV.
    p_unlock, _ = _make_hid_provider([key_b], tmp_path=tmp_path)
    share = p_unlock.request_tap_share(VAULT_ID, "titan-a", combined_params, "Unlock")
    assert share == share_b


def test_request_tap_for_enrolled_slots_single_slot(tmp_path: Path) -> None:
    titan = FakeAuthenticator(product_name="Solo Titan")
    provider, _ = _make_hid_provider([titan], tmp_path=tmp_path)
    expected_share, params = provider.enroll(VAULT_ID, "titan-solo", "Solo", "Enroll")

    slot_id, share = provider.request_tap_for_enrolled_slots(
        VAULT_ID, [{"slot_id": "titan-solo", "provider_params": params}], "Unlock"
    )
    assert slot_id == "titan-solo"
    assert share == expected_share


def test_fido2_v1_fallback_without_default_client_data_collector(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    hid_args: list[tuple[Any, ...]] = []
    win_args: list[tuple[Any, ...]] = []

    class V1Fido2Client:
        def __init__(self, device: Any, origin: str, **kwargs: Any) -> None:
            hid_args.append((device, origin, kwargs))
            self.info = SimpleNamespace(extensions=["hmac-secret"])

    class V1WindowsClient:
        def __init__(self, origin: str, allow_hmac_secret: bool = False) -> None:
            win_args.append((origin, allow_hmac_secret))

    monkeypatch.setattr(fido2_mod, "_DefaultClientDataCollector", None)
    monkeypatch.setattr(fido2_mod, "_Fido2Client", V1Fido2Client)
    monkeypatch.setattr(
        Fido2HmacProvider,
        "_import_windows_client_cls",
        staticmethod(lambda: V1WindowsClient),
    )

    p_mac = Fido2HmacProvider(vault_dir=tmp_path, platform_name="darwin")
    p_mac._build_hid_client(FakeHidDevice("V1"), DEFAULT_RP_ID)
    assert hid_args[0][1] == f"https://{DEFAULT_RP_ID}"

    p_win = Fido2HmacProvider(vault_dir=tmp_path, platform_name="win32")
    p_win._build_windows_client(DEFAULT_RP_ID)
    assert win_args == [(f"https://{DEFAULT_RP_ID}", True)]


def test_windows_dpapi_lazy_module_delegation(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    calls: list[tuple[str, str]] = []

    fake_win_mod = SimpleNamespace(
        dpapi_store_share=lambda vault_dir, vault_id, slot_id, share: calls.append(("store", slot_id)),
        dpapi_load_share=lambda vault_dir, vault_id, slot_id: (calls.append(("load", slot_id)) or (b"\x77" * SHARE_LEN)),
        dpapi_delete_share=lambda vault_dir, vault_id, slot_id: calls.append(("delete", slot_id)),
    )
    monkeypatch.setattr(
        Fido2HmacProvider, "_load_windows_dpapi_module", staticmethod(lambda: fake_win_mod)
    )

    provider = Fido2HmacProvider(vault_dir=tmp_path, platform_name="win32")
    provider.store_session_share(VAULT_ID, "titan-1", b"\x77" * SHARE_LEN, {})
    assert provider.load_session_share(VAULT_ID, "titan-1", {}) == b"\x77" * SHARE_LEN
    provider.revoke(VAULT_ID, "titan-1", {})
    assert calls == [("store", "titan-1"), ("load", "titan-1"), ("delete", "titan-1")]

