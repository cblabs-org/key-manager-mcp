"""Hardware-free cross-platform tests for Windows Hello, Win32 DPAPI, and ProviderRegistry."""

from __future__ import annotations

import ctypes
import hashlib
import os
from pathlib import Path
import subprocess
from types import SimpleNamespace
from typing import Any

import pytest

import key_manager.providers as providers_pkg
from key_manager.providers import (
    DEFAULT_TAP_PRIORITY,
    Fido2HmacProvider,
    MacOSTouchIDProvider,
    ProviderError,
    ProviderRegistry,
    ProviderStatus,
    ProviderUnavailableError,
    UnlockProvider,
    UserCancelledError,
    WindowsHelloProvider,
)
from key_manager.providers import windows as windows_mod
from key_manager.providers.windows import (
    CRYPTPROTECT_UI_FORBIDDEN,
    DATA_BLOB,
    SHARE_LEN,
    dpapi_delete_share,
    dpapi_load_share,
    dpapi_protect,
    dpapi_store_share,
    dpapi_unprotect,
)
from key_manager.slots import KeySlot, WrappedKeyBlob
from key_manager.vault import Vault

VAULT_ID = "vault-win-test-0001"


class _MockCtypesFn:
    """Callable wrapper mimicking ctypes DLL function ``argtypes``/``restype`` attributes."""

    def __init__(self, impl: Any) -> None:
        self._impl = impl
        self.argtypes: Any = None
        self.restype: Any = None

    def __call__(self, *args: Any) -> Any:
        return self._impl(*args)


class _DpapiHarness:
    """In-memory 64-bit-safe ctypes mock for Win32 ``crypt32`` + ``kernel32`` DPAPI."""

    def __init__(
        self,
        *,
        fail_protect: bool = False,
        fail_unprotect: bool = False,
    ) -> None:
        self.fail_protect = fail_protect
        self.fail_unprotect = fail_unprotect
        self.protect_calls: list[dict[str, Any]] = []
        self.unprotect_calls: list[dict[str, Any]] = []
        self.freed_ptrs: list[int] = []
        self.buffers_at_free: list[bytes] = []
        self._allocations: dict[int, Any] = {}

        self.crypt32 = SimpleNamespace(
            CryptProtectData=_MockCtypesFn(self._crypt_protect),
            CryptUnprotectData=_MockCtypesFn(self._crypt_unprotect),
        )
        self.kernel32 = SimpleNamespace(
            LocalFree=_MockCtypesFn(self._local_free),
        )

    @staticmethod
    def _mask(entropy: bytes, length: int) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < length:
            out.extend(hashlib.sha256(entropy + counter.to_bytes(4, "big")).digest())
            counter += 1
        return bytes(out[:length])

    def _crypt_protect(
        self,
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
        self.protect_calls.append({"flags": flags, "entropy": ent, "pt_len": len(pt)})
        if self.fail_protect:
            return 0
        mac = hashlib.sha256(b"dpapi-mac:" + ent + pt).digest()
        mask = self._mask(ent, len(pt))
        ct = mac + bytes(a ^ b for a, b in zip(pt, mask))
        buf = (ctypes.c_ubyte * len(ct))(*ct)
        addr = ctypes.addressof(buf)
        self._allocations[addr] = buf
        p_out._obj.cbData = len(ct)
        p_out._obj.pbData = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
        return 1

    def _crypt_unprotect(
        self,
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
        self.unprotect_calls.append({"flags": flags, "entropy": ent, "ct_len": len(ct)})
        if self.fail_unprotect or len(ct) < 32:
            return 0
        mac, body = ct[:32], ct[32:]
        mask = self._mask(ent, len(body))
        pt = bytes(a ^ b for a, b in zip(body, mask))
        expected_mac = hashlib.sha256(b"dpapi-mac:" + ent + pt).digest()
        if mac != expected_mac:
            return 0
        buf = (ctypes.c_ubyte * len(pt))(*pt)
        addr = ctypes.addressof(buf)
        self._allocations[addr] = buf
        p_out._obj.cbData = len(pt)
        p_out._obj.pbData = ctypes.cast(buf, ctypes.POINTER(ctypes.c_ubyte))
        return 1

    def _local_free(self, ptr: Any) -> int:
        addr = ptr.value if isinstance(ptr, ctypes.c_void_p) else int(ptr)
        self.freed_ptrs.append(addr)
        buf = self._allocations.get(addr)
        if buf is not None:
            self.buffers_at_free.append(bytes(buf))
        return 0


def _make_hello_provider(
    tmp_path: Path,
    *,
    platform_name: str = "win32",
    stdout: str = "Available",
    returncode: int = 0,
    stderr: str = "",
    run_exc: Exception | None = None,
    has_powershell: bool = True,
    harness: _DpapiHarness | None = None,
    runner_calls: list[dict[str, Any]] | None = None,
) -> tuple[WindowsHelloProvider, _DpapiHarness, list[dict[str, Any]]]:
    dpapi = harness if harness is not None else _DpapiHarness()
    calls = runner_calls if runner_calls is not None else []

    def fake_runner(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append({"args": list(args), **kwargs})
        if run_exc is not None:
            raise run_exc
        return subprocess.CompletedProcess(
            args=args, returncode=returncode, stdout=stdout, stderr=stderr
        )

    def fake_which(name: str) -> str | None:
        if name == "powershell.exe" and has_powershell:
            return "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        return None

    provider = WindowsHelloProvider(
        vault_dir=tmp_path,
        platform_name=platform_name,
        runner=fake_runner,
        which_fn=fake_which,
        crypt32=dpapi.crypt32,
        kernel32=dpapi.kernel32,
    )
    return provider, dpapi, calls


# ---------------------------------------------------------------------------
# Win32 DPAPI ctypes & file-backed helper tests
# ---------------------------------------------------------------------------


def test_dpapi_protect_unprotect_roundtrip_argtypes_and_heap_zeroing() -> None:
    harness = _DpapiHarness()
    secret = os.urandom(SHARE_LEN)
    entropy = b"km:v2:dpapi:session:v1:hello-1"

    ct = dpapi_protect(
        secret,
        entropy,
        crypt32=harness.crypt32,
        kernel32=harness.kernel32,
    )
    assert ct != secret
    assert harness.protect_calls == [
        {"flags": CRYPTPROTECT_UI_FORBIDDEN, "entropy": entropy, "pt_len": SHARE_LEN}
    ]
    assert harness.crypt32.CryptProtectData.restype is ctypes.c_int
    assert harness.crypt32.CryptUnprotectData.restype is ctypes.c_int
    assert harness.kernel32.LocalFree.argtypes == [ctypes.c_void_p]
    assert harness.kernel32.LocalFree.restype is ctypes.c_void_p

    recovered = dpapi_unprotect(
        ct,
        entropy,
        crypt32=harness.crypt32,
        kernel32=harness.kernel32,
    )
    assert recovered == secret
    assert harness.unprotect_calls[0]["flags"] == CRYPTPROTECT_UI_FORBIDDEN
    assert harness.unprotect_calls[0]["entropy"] == entropy
    # Every allocation freed, and decrypted Win32 heap buffer was memset-zeroed before LocalFree.
    assert len(harness.freed_ptrs) == 2
    assert harness.buffers_at_free[1] == b"\x00" * SHARE_LEN


def test_dpapi_wrong_entropy_or_failure_raises_provider_error_without_leak() -> None:
    harness = _DpapiHarness()
    secret = b"\xAB" * SHARE_LEN
    ct = dpapi_protect(
        secret,
        b"km:v2:dpapi:session:v1:slot-a",
        crypt32=harness.crypt32,
        kernel32=harness.kernel32,
    )
    with pytest.raises(ProviderError, match="CryptUnprotectData failed"):
        dpapi_unprotect(
            ct,
            b"km:v2:dpapi:tap:v1:slot-a",
            crypt32=harness.crypt32,
            kernel32=harness.kernel32,
        )

    failing = _DpapiHarness(fail_protect=True)
    with pytest.raises(ProviderError, match="CryptProtectData failed") as exc_info:
        dpapi_protect(
            secret,
            b"entropy",
            crypt32=failing.crypt32,
            kernel32=failing.kernel32,
        )
    assert secret.hex() not in str(exc_info.value)


def test_dpapi_requires_windows_when_mocks_not_injected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delattr(ctypes, "windll", raising=False)
    with pytest.raises(ProviderError, match="only available on Windows"):
        dpapi_protect(b"\x01" * SHARE_LEN, b"entropy")
    with pytest.raises(ProviderError, match="only available on Windows"):
        dpapi_unprotect(b"\x01" * 16, b"entropy")


def test_dpapi_store_load_delete_atomic_and_purpose_isolation(tmp_path: Path) -> None:
    harness = _DpapiHarness()
    sess_share = os.urandom(SHARE_LEN)
    tap_share = os.urandom(SHARE_LEN)

    sess_path = dpapi_store_share(
        tmp_path,
        VAULT_ID,
        "hello-main",
        sess_share,
        purpose="session",
        crypt32=harness.crypt32,
        kernel32=harness.kernel32,
    )
    tap_path = dpapi_store_share(
        tmp_path,
        VAULT_ID,
        "hello-main",
        tap_share,
        purpose="tap",
        crypt32=harness.crypt32,
        kernel32=harness.kernel32,
    )

    assert sess_path == tmp_path / ".dpapi-hello-main.bin"
    assert tap_path == tmp_path / ".dpapi-hello-main-tap.bin"
    assert sess_path.is_file()
    assert tap_path.is_file()
    assert list(tmp_path.glob(".tmp-dpapi-*")) == []

    assert (
        dpapi_load_share(
            tmp_path,
            VAULT_ID,
            "hello-main",
            purpose="session",
            crypt32=harness.crypt32,
            kernel32=harness.kernel32,
        )
        == sess_share
    )
    assert (
        dpapi_load_share(
            tmp_path,
            VAULT_ID,
            "hello-main",
            purpose="tap",
            crypt32=harness.crypt32,
            kernel32=harness.kernel32,
        )
        == tap_share
    )

    # Cross-vault / cross-slot entropy mismatch fails cleanly.
    with pytest.raises(ProviderError, match="CryptUnprotectData failed"):
        dpapi_load_share(
            tmp_path,
            "other-vault",
            "hello-main",
            purpose="session",
            crypt32=harness.crypt32,
            kernel32=harness.kernel32,
        )

    dpapi_delete_share(tmp_path, "hello-main", purpose="tap")
    dpapi_delete_share(tmp_path, "hello-main", purpose="session")
    # Idempotent second delete.
    dpapi_delete_share(tmp_path, "hello-main", purpose="session")
    assert not tap_path.exists()
    assert not sess_path.exists()

    with pytest.raises(ProviderError, match="not found"):
        dpapi_load_share(
            tmp_path,
            VAULT_ID,
            "hello-main",
            purpose="session",
            crypt32=harness.crypt32,
            kernel32=harness.kernel32,
        )


def test_dpapi_atomic_write_cleans_up_temp_on_replace_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    harness = _DpapiHarness()
    monkeypatch.setattr(
        windows_mod.os, "replace", lambda _src, _dst: (_ for _ in ()).throw(OSError("disk full"))
    )
    with pytest.raises(OSError, match="disk full"):
        dpapi_store_share(
            tmp_path,
            VAULT_ID,
            "hello-1",
            b"\x11" * SHARE_LEN,
            crypt32=harness.crypt32,
            kernel32=harness.kernel32,
        )
    assert list(tmp_path.glob(".tmp-dpapi-*")) == []


@pytest.mark.parametrize(
    "bad_slot",
    ["../evil", "/etc/passwd", "", ".dotstart", "-dash", "x" * 65],
)
def test_dpapi_rejects_invalid_slot_ids(tmp_path: Path, bad_slot: str) -> None:
    harness = _DpapiHarness()
    with pytest.raises(ValueError, match="Invalid slot_id"):
        dpapi_store_share(
            tmp_path,
            VAULT_ID,
            bad_slot,
            b"\x22" * SHARE_LEN,
            crypt32=harness.crypt32,
            kernel32=harness.kernel32,
        )
    with pytest.raises(ValueError, match="Invalid slot_id"):
        dpapi_load_share(
            tmp_path,
            VAULT_ID,
            bad_slot,
            crypt32=harness.crypt32,
            kernel32=harness.kernel32,
        )
    with pytest.raises(ValueError, match="Invalid slot_id"):
        dpapi_delete_share(tmp_path, bad_slot)


# ---------------------------------------------------------------------------
# WindowsHelloProvider probe, consent, lifecycle, and zero-injection tests
# ---------------------------------------------------------------------------


def test_windows_hello_protocol_and_non_windows_probe(tmp_path: Path) -> None:
    for plat in ("darwin", "linux"):
        provider, _, calls = _make_hello_provider(tmp_path, platform_name=plat)
        assert isinstance(provider, UnlockProvider)
        status = provider.probe()
        assert status.slot_type == "windows_hello"
        assert status.label == "Windows Hello"
        assert status.available is False
        assert status.enforces_user_presence is True
        assert "only supported on Windows" in status.detail
        assert calls == []


@pytest.mark.parametrize(
    ("stdout", "returncode", "has_ps", "run_exc", "expected_avail"),
    [
        ("Available\r\n", 0, True, None, True),
        ("0", 0, True, None, True),
        ("NotConfiguredForUser", 0, True, None, False),
        ("DeviceNotPresent", 0, True, None, False),
        ("DisabledByPolicy", 0, True, None, False),
        ("", 0, False, None, False),
        ("", 0, True, subprocess.TimeoutExpired(cmd="powershell.exe", timeout=10), False),
        ("", 1, True, None, False),
    ],
)
def test_windows_hello_probe_states(
    tmp_path: Path,
    stdout: str,
    returncode: int,
    has_ps: bool,
    run_exc: Exception | None,
    expected_avail: bool,
) -> None:
    provider, _, _ = _make_hello_provider(
        tmp_path,
        platform_name="win32",
        stdout=stdout,
        returncode=returncode,
        has_powershell=has_ps,
        run_exc=run_exc,
    )
    status = provider.probe()
    assert status.slot_type == "windows_hello"
    assert status.enforces_user_presence is True
    assert status.available is expected_avail


def test_windows_hello_full_lifecycle_and_vault_integration(tmp_path: Path) -> None:
    provider, harness, calls = _make_hello_provider(
        tmp_path, platform_name="win32", stdout="Verified"
    )
    share_tap, params = provider.enroll(
        VAULT_ID, "win-hello", "Surface Hello", "Enroll Windows Hello"
    )
    assert len(share_tap) == SHARE_LEN
    assert params == {
        "mode": "dpapi_plus_hello",
        "dpapi_session_file": ".dpapi-win-hello.bin",
        "dpapi_tap_file": ".dpapi-win-hello-tap.bin",
    }
    assert (tmp_path / ".dpapi-win-hello-tap.bin").is_file()
    assert len(calls) == 1
    assert calls[0]["env"]["KM_HELLO_REASON"] == "Enroll Windows Hello"

    share_session = os.urandom(SHARE_LEN)
    provider.store_session_share(VAULT_ID, "win-hello", share_session, params)
    assert (tmp_path / ".dpapi-win-hello.bin").is_file()
    assert provider.load_session_share(VAULT_ID, "win-hello", params) == share_session

    recovered_tap = provider.request_tap_share(
        VAULT_ID, "win-hello", params, "Unlock GitHub token"
    )
    assert recovered_tap == share_tap
    assert len(harness.unprotect_calls) == 2

    # Integrate end-to-end with Vault v2 split-slot envelope.
    vault = Vault(vault_dir=tmp_path, argon2_memory_kib=64, argon2_iterations=1, argon2_lanes=1)
    meta = vault.init_v2("MasterPass!123")
    vault.enroll_split_slot(
        "MasterPass!123",
        slot_id="win-hello",
        slot_type="windows_hello",
        label="Surface Hello",
        share_session=share_session,
        share_tap=share_tap,
        provider_params=params,
    )
    sess_loaded = provider.load_session_share(VAULT_ID, "win-hello", params)
    tap_loaded = provider.request_tap_share(VAULT_ID, "win-hello", params, "Unlock")
    vmk = vault.unlock_vmk_with_split_slot("win-hello", sess_loaded, tap_loaded)
    assert len(vmk) == 32
    assert meta.vault_id != ""

    provider.revoke(VAULT_ID, "win-hello", params)
    assert not (tmp_path / ".dpapi-win-hello.bin").exists()
    assert not (tmp_path / ".dpapi-win-hello-tap.bin").exists()


@pytest.mark.parametrize(
    ("stdout", "run_exc", "expected_exc"),
    [
        ("Canceled", None, UserCancelledError),
        ("", subprocess.TimeoutExpired(cmd="powershell.exe", timeout=60), UserCancelledError),
        ("RetriesExhausted", None, ProviderError),
        ("DisabledByPolicy", None, ProviderError),
        ("DeviceNotPresent", None, ProviderError),
    ],
)
def test_windows_hello_consent_failure_never_touches_dpapi_tap_file(
    tmp_path: Path,
    stdout: str,
    run_exc: Exception | None,
    expected_exc: type[Exception],
) -> None:
    harness = _DpapiHarness()
    enroll_provider, _, _ = _make_hello_provider(
        tmp_path, platform_name="win32", stdout="Verified", harness=harness
    )
    _, params = enroll_provider.enroll(VAULT_ID, "hello-1", "Hello", "Enroll")
    unprotect_count_before = len(harness.unprotect_calls)

    unlock_provider, _, _ = _make_hello_provider(
        tmp_path,
        platform_name="win32",
        stdout=stdout,
        run_exc=run_exc,
        harness=harness,
    )
    with pytest.raises(expected_exc):
        unlock_provider.request_tap_share(VAULT_ID, "hello-1", params, "Unlock")
    # CryptUnprotectData must NEVER be called if UserConsentVerifier did not return Verified.
    assert len(harness.unprotect_calls) == unprotect_count_before


@pytest.mark.parametrize(
    "hostile_reason",
    [
        '"; Start-Process calc.exe; #',
        "$(Remove-Item -Recurse C:\\)",
        "`n`r$env:USERNAME",
        "Line1\nLine2\r\t'\"\x00\x1b\x7fEnd",
        "A" * 350,
    ],
)
def test_windows_hello_reason_sanitization_prevents_powershell_injection(
    tmp_path: Path, hostile_reason: str
) -> None:
    provider, _, calls = _make_hello_provider(
        tmp_path, platform_name="win32", stdout="Verified"
    )
    provider.enroll(VAULT_ID, "hello-sec", "Hello", hostile_reason)
    assert len(calls) == 1
    call = calls[0]
    assert call["shell"] is False
    assert call["stdin"] is subprocess.DEVNULL
    assert call["args"] == [
        "powershell.exe",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        windows_mod._PS_REQUEST_VERIFICATION,
    ]
    # Static script must never contain user-supplied reason text.
    assert "calc.exe" not in call["args"][-1]
    assert "Remove-Item" not in call["args"][-1]
    assert "A" * 50 not in call["args"][-1]

    env_reason = call["env"]["KM_HELLO_REASON"]
    assert 1 <= len(env_reason) <= 200
    assert all(ord(ch) >= 0x20 and ord(ch) != 0x7F for ch in env_reason)
    assert "KM_HELLO_REASON" not in os.environ


# ---------------------------------------------------------------------------
# ProviderRegistry registration, auto-tap priority & FIDO2 DPAPI integration
# ---------------------------------------------------------------------------


def _dummy_slot(slot_id: str, slot_type: str, params: dict[str, Any] | None = None) -> KeySlot:
    return KeySlot(
        slot_id=slot_id,
        slot_type=slot_type,
        label=slot_id,
        created_at="2026-12-07T00:00:00+00:00",
        kdf=None,
        wrapped_vmk=WrappedKeyBlob(
            nonce_b64="AAECAwQFBgcICQoL",
            ct_b64="AAECAwQFBgcICQoLDA0ODxAREhMUFRYX",
        ),
        provider_params=params or {},
    )


class _StubProvider:
    def __init__(
        self,
        slot_type: str,
        *,
        available: bool,
        share: bytes,
        multi_match: tuple[str, bytes] | None = None,
    ) -> None:
        self.slot_type = slot_type
        self.enforces_user_presence = True
        self._available = available
        self._share = share
        self._multi_match = multi_match
        self.tap_calls: list[str] = []
        self.multi_calls: list[list[str]] = []

    def probe(self) -> ProviderStatus:
        return ProviderStatus(
            slot_type=self.slot_type,
            available=self._available,
            label=self.slot_type,
            enforces_user_presence=True,
            detail="ready" if self._available else "unavailable",
        )

    def enroll(
        self, vault_id: str, slot_id: str, label: str, reason: str
    ) -> tuple[bytes, dict[str, Any]]:
        return self._share, {}

    def request_tap_share(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
        reason: str,
    ) -> bytes:
        self.tap_calls.append(slot_id)
        return self._share

    def request_tap_for_enrolled_slots(
        self, vault_id: str, enrolled_slots: list[Any], reason: str
    ) -> tuple[str, bytes]:
        self.multi_calls.append([s.slot_id for s in enrolled_slots])
        assert self._multi_match is not None
        return self._multi_match

    def store_session_share(
        self,
        vault_id: str,
        slot_id: str,
        share_session: bytes,
        provider_params: dict[str, Any],
    ) -> None:
        return None

    def load_session_share(
        self, vault_id: str, slot_id: str, provider_params: dict[str, Any]
    ) -> bytes:
        return b"\x00" * SHARE_LEN

    def revoke(
        self, vault_id: str, slot_id: str, provider_params: dict[str, Any]
    ) -> None:
        return None


def test_registry_exports_and_platform_discovery(tmp_path: Path) -> None:
    assert DEFAULT_TAP_PRIORITY == ("macos_touchid", "fido2_hmac", "windows_hello")
    for sym in (
        "DEFAULT_TAP_PRIORITY",
        "Fido2HmacProvider",
        "MacOSTouchIDProvider",
        "WindowsHelloProvider",
    ):
        assert sym in providers_pkg.__all__

    darwin_reg = ProviderRegistry(vault_dir=tmp_path)
    darwin_reg.discover_default_providers(platform_name="darwin")
    assert list(darwin_reg._providers) == ["macos_touchid", "fido2_hmac"]
    assert isinstance(darwin_reg.get("macos_touchid"), MacOSTouchIDProvider)
    assert isinstance(darwin_reg.get("fido2_hmac"), Fido2HmacProvider)
    assert darwin_reg.get("fido2_hmac")._vault_dir == tmp_path

    win_reg = ProviderRegistry(vault_dir=tmp_path)
    win_reg.discover_default_providers(platform_name="win32")
    assert list(win_reg._providers) == ["fido2_hmac", "windows_hello"]
    assert isinstance(win_reg.get("fido2_hmac"), Fido2HmacProvider)
    assert isinstance(win_reg.get("windows_hello"), WindowsHelloProvider)
    assert win_reg.get("windows_hello")._vault_dir == tmp_path


def test_registry_auto_tap_priority_darwin_windows_linux() -> None:
    touch_slot = _dummy_slot("touch-1", "macos_touchid")
    fido_slot = _dummy_slot("titan-1", "fido2_hmac")
    hello_slot = _dummy_slot("hello-1", "windows_hello")

    # Darwin: macos_touchid wins over fido2_hmac; falls back to fido2_hmac in clamshell mode.
    touch = _StubProvider("macos_touchid", available=True, share=b"\x01" * SHARE_LEN)
    fido = _StubProvider("fido2_hmac", available=True, share=b"\x02" * SHARE_LEN)
    darwin_reg = ProviderRegistry([fido, touch])
    selected = darwin_reg.select_default_tap_slot([fido_slot, touch_slot])
    assert selected is touch_slot

    touch._available = False
    assert darwin_reg.select_default_tap_slot([touch_slot, fido_slot]) is fido_slot

    # Windows: fido2_hmac wins over windows_hello when plugged in; falls back when unplugged.
    hello = _StubProvider("windows_hello", available=True, share=b"\x03" * SHARE_LEN)
    win_reg = ProviderRegistry([hello, fido])
    assert win_reg.select_default_tap_slot([hello_slot, fido_slot]) is fido_slot

    fido._available = False
    assert win_reg.select_default_tap_slot([fido_slot, hello_slot]) is hello_slot

    # Linux: fido2_hmac selected when available.
    fido._available = True
    linux_reg = ProviderRegistry([fido])
    assert linux_reg.select_default_tap_slot([touch_slot, fido_slot, hello_slot]) is fido_slot


def test_registry_auto_tap_dispatches_multi_key_fido2_slots() -> None:
    titan_primary = _dummy_slot("titan-primary", "fido2_hmac")
    titan_backup = _dummy_slot("titan-backup", "fido2_hmac")
    hello_slot = _dummy_slot("hello-1", "windows_hello")

    fido = _StubProvider(
        "fido2_hmac",
        available=True,
        share=b"\x02" * SHARE_LEN,
        multi_match=("titan-backup", b"\x99" * SHARE_LEN),
    )
    hello = _StubProvider("windows_hello", available=True, share=b"\x03" * SHARE_LEN)
    registry = ProviderRegistry([hello, fido])

    matched_slot, share_tap = registry.request_auto_tap_share(
        VAULT_ID,
        [hello_slot, titan_primary, titan_backup],
        "Unlock secret",
    )
    assert matched_slot is titan_backup
    assert share_tap == b"\x99" * SHARE_LEN
    assert fido.multi_calls == [["titan-primary", "titan-backup"]]


def test_fido2_provider_uses_windows_dpapi_module_seamlessly(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    harness = _DpapiHarness()
    monkeypatch.setattr(
        ctypes,
        "windll",
        SimpleNamespace(crypt32=harness.crypt32, kernel32=harness.kernel32),
        raising=False,
    )

    fido = Fido2HmacProvider(vault_dir=tmp_path, platform_name="win32")
    session_share = os.urandom(SHARE_LEN)
    fido.store_session_share(VAULT_ID, "titan-win", session_share, {})

    dpapi_file = tmp_path / ".dpapi-titan-win.bin"
    assert dpapi_file.is_file()
    assert harness.protect_calls[0]["entropy"] == (
        f"km:v2:dpapi:session:{VAULT_ID}:titan-win".encode("utf-8")
    )
    assert fido.load_session_share(VAULT_ID, "titan-win", {}) == session_share

    fido.revoke(VAULT_ID, "titan-win", {})
    assert not dpapi_file.exists()
    with pytest.raises(ProviderError, match="not found"):
        fido.load_session_share(VAULT_ID, "titan-win", {})
