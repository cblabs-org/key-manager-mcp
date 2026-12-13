"""Unit tests for key_manager.platform_sec and key_manager.slots."""

from __future__ import annotations

import base64
import os
from pathlib import Path
import stat
import subprocess
from types import SimpleNamespace

import pytest

from key_manager.platform_sec import (
    atomic_write_bytes,
    disable_core_dumps,
    secure_chmod_file,
    secure_mkdir,
    zero_bytes,
)
from key_manager.slots import (
    ARGON2_SALT_BYTES,
    DEFAULT_ARGON2_ITERATIONS,
    DEFAULT_ARGON2_LANES,
    DEFAULT_ARGON2_MEMORY_KIB,
    GCM_NONCE_BYTES,
    SLOT_TYPE_PASSWORD,
    VMK_BYTES,
    Argon2KdfParams,
    KeySlot,
    VaultMetadata,
    WrappedKeyBlob,
    create_password_slot,
    create_split_slot,
    derive_ram_session_share,
    make_vmk_check,
    unwrap_password_slot,
    unwrap_split_slot,
    validate_slot_id,
    verify_vmk_check,
)

FAST_MEMORY_KIB = 8192
FAST_ITERATIONS = 1
FAST_LANES = 1


class TestPlatformSec:
    """Tests for zero_bytes, disable_core_dumps, and POSIX/Windows file permissions."""

    def test_zero_bytes_wipes_bytearray_and_memoryview_in_place(self) -> None:
        buf = bytearray(b"super-secret-32-byte-vmk-material")
        original_id = id(buf)
        zero_bytes(buf)
        assert id(buf) == original_id
        assert buf == bytearray(len(buf))

        backing = bytearray(b"0123456789abcdef")
        mv = memoryview(backing)[4:12]
        zero_bytes(mv)
        assert backing == bytearray(b"0123\x00\x00\x00\x00\x00\x00\x00\x00cdef")

        empty = bytearray()
        zero_bytes(empty)
        assert empty == bytearray()

    def test_zero_bytes_ignores_none_and_rejects_immutable_bytes(self) -> None:
        assert zero_bytes(None) is None

        with pytest.raises(TypeError, match="Cannot zero immutable bytes"):
            zero_bytes(b"immutable-secret")  # type: ignore[arg-type]

        with pytest.raises(TypeError, match="Cannot zero immutable bytes"):
            zero_bytes(memoryview(b"readonly-view"))

        with pytest.raises(TypeError):
            zero_bytes("not-a-buffer")  # type: ignore[arg-type]

    def test_disable_core_dumps_posix_and_mocked_windows(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        if os.name != "nt":
            # Mock resource.setrlimit so we don't permanently alter pytest's own process limits if restricted
            import resource

            calls: list[tuple[int, tuple[int, int]]] = []

            def fake_setrlimit(res: int, limits: tuple[int, int]) -> None:
                calls.append((res, limits))

            monkeypatch.setattr(resource, "setrlimit", fake_setrlimit)
            assert disable_core_dumps() is True
            assert calls == [(resource.RLIMIT_CORE, (0, 0))]

            def denied_setrlimit(res: int, limits: tuple[int, int]) -> None:
                raise OSError("sandbox denied setrlimit")

            monkeypatch.setattr(resource, "setrlimit", denied_setrlimit)
            assert disable_core_dumps() is False

        with monkeypatch.context() as mp:
            mp.setattr(os, "name", "nt")
            assert disable_core_dumps() is False

    def test_secure_mkdir_and_chmod_posix_and_windows_icacls(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sec_dir = secure_mkdir(tmp_path / "secure_dir", 0o700)
        assert sec_dir.is_dir()
        if os.name != "nt":
            assert stat.S_IMODE(sec_dir.stat().st_mode) == 0o700

        sec_file = sec_dir / "secret.bin"
        atomic_write_bytes(sec_file, bytearray(b"payload"), 0o600)
        assert sec_file.read_bytes() == b"payload"
        if os.name != "nt":
            assert stat.S_IMODE(sec_file.stat().st_mode) == 0o600

        # Simulate Windows (`os.name == "nt"`) and verify `icacls` invocations use resolved SID
        icacls_calls: list[list[str]] = []

        def fake_run(cmd: list[str], **kwargs):
            if cmd[:2] == ["whoami", "/user"]:
                return SimpleNamespace(
                    returncode=0,
                    stdout='"DOMAIN\\AliceTest","S-1-5-21-1000-2000-3000-1001"\n',
                )
            icacls_calls.append(cmd)
            return SimpleNamespace(returncode=0, stdout="")

        win_dir_target = tmp_path / "win_dir"
        win_file_target = win_dir_target / "token.txt"

        with monkeypatch.context() as mp:
            mp.setattr(os, "name", "nt")
            mp.setenv("USERNAME", "SpoofedAdmin")
            mp.setattr(subprocess, "run", fake_run)

            win_dir = secure_mkdir(win_dir_target, 0o700)
            win_file_target.write_bytes(b"tok")
            secure_chmod_file(win_file_target, 0o600)
            win_file = win_file_target

        assert icacls_calls == [
            [
                "icacls",
                str(win_dir),
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-21-1000-2000-3000-1001:(OI)(CI)F",
            ],
            [
                "icacls",
                str(win_file),
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-21-1000-2000-3000-1001:F",
            ],
        ]

    def test_atomic_write_bytes_cleans_up_temp_on_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "meta.json"
        atomic_write_bytes(target, b'{"v":1}', 0o600)

        def fail_replace(src, dst) -> None:
            raise OSError("disk full during replace")

        monkeypatch.setattr(os, "replace", fail_replace)
        with pytest.raises(OSError, match="disk full during replace"):
            atomic_write_bytes(target, b'{"v":2}', 0o600)

        assert target.read_bytes() == b'{"v":1}'
        assert list(tmp_path.glob(".tmp-*")) == []


class TestSlotSchemaAndMetadata:
    """Tests for PROGRAM.md §2.A JSON schema, invariants, and validation."""

    def test_production_argon2id_defaults(self) -> None:
        assert DEFAULT_ARGON2_MEMORY_KIB == 65536
        assert DEFAULT_ARGON2_ITERATIONS == 3
        assert DEFAULT_ARGON2_LANES == 4

        salt_b64 = base64.b64encode(b"\x01" * ARGON2_SALT_BYTES).decode("ascii")
        params = Argon2KdfParams(salt_b64=salt_b64)
        assert params.algorithm == "argon2id"
        assert params.memory_kib == 65536
        assert params.iterations == 3
        assert params.lanes == 4

    @pytest.mark.parametrize(
        "kwargs",
        [
            {"memory_kib": 2_000_000},
            {"iterations": 128},
            {"lanes": 32},
        ],
    )
    def test_argon2_kdf_params_rejects_excessive_bounds(self, kwargs: dict[str, int]) -> None:
        salt_b64 = base64.b64encode(b"\x01" * ARGON2_SALT_BYTES).decode("ascii")
        with pytest.raises(ValueError):
            Argon2KdfParams(salt_b64=salt_b64, **kwargs)

    @pytest.mark.parametrize(
        "valid_id",
        ["master-password", "macos-touchid", "fido2.key_1", "a", "x" * 64],
    )
    def test_validate_slot_id_accepts_valid_slugs(self, valid_id: str) -> None:
        assert validate_slot_id(valid_id) == valid_id

    @pytest.mark.parametrize(
        "bad_id",
        ["", "../escape", ".leading-dot", "-leading-dash", "has space", "a" * 65],
    )
    def test_validate_slot_id_rejects_invalid_slugs(self, bad_id: str) -> None:
        with pytest.raises(ValueError, match="Invalid slot_id"):
            validate_slot_id(bad_id)

    def test_metadata_round_trip_and_public_summary_omits_secrets(self) -> None:
        vault_id = "d290f1ee-6c54-4b01-90e6-d701748f0851"
        vmk = bytearray(os.urandom(VMK_BYTES))
        share_session = os.urandom(VMK_BYTES)
        share_tap = os.urandom(VMK_BYTES)

        pw_slot = create_password_slot(
            vmk,
            vault_id,
            "correct-horse-battery-staple",
            memory_kib=FAST_MEMORY_KIB,
            iterations=FAST_ITERATIONS,
            lanes=FAST_LANES,
        )
        tap_slot = create_split_slot(
            vmk,
            vault_id,
            slot_id="macos-touchid",
            slot_type="macos_touchid",
            label="Mac Touch ID",
            share_session=share_session,
            share_tap=share_tap,
            provider_params={
                "mode": "keychain_plus_tap",
                "keychain_service": f"com.antigravity.key-manager.{vault_id}",
            },
        )
        meta = VaultMetadata(
            schema_version=2,
            vault_id=vault_id,
            created_at="2026-12-07T12:00:00+00:00",
            updated_at="2026-12-07T12:05:00+00:00",
            session_mode="keychain_plus_tap",
            auto_lock_on_system_sleep=True,
            vmk_check=make_vmk_check(vmk, vault_id),
            manifest_mac="ab" * 32,
            slots=[pw_slot, tap_slot],
        )

        raw = meta.to_dict()
        assert set(raw.keys()) == {
            "schema_version",
            "vault_id",
            "created_at",
            "updated_at",
            "session_mode",
            "auto_lock_on_system_sleep",
            "vmk_check",
            "manifest_mac",
            "slots",
        }
        restored = VaultMetadata.from_dict(raw)
        assert restored.to_dict() == raw
        assert restored.get_slot("master-password").slot_type == SLOT_TYPE_PASSWORD
        assert restored.default_tap_slot() is not None
        assert restored.default_tap_slot().slot_id == "macos-touchid"

        with pytest.raises(KeyError):
            restored.get_slot("nonexistent-slot")

        for slot in restored.slots:
            summary = slot.public_summary()
            assert set(summary.keys()) == {
                "slot_id",
                "slot_type",
                "label",
                "created_at",
            }
            assert "wrapped_vmk" not in summary
            assert "kdf" not in summary
            assert "provider_params" not in summary

    def test_metadata_rejects_missing_password_slot_and_bad_schemas(self) -> None:
        vault_id = "d290f1ee-6c54-4b01-90e6-d701748f0851"
        vmk = os.urandom(VMK_BYTES)
        tap_only = create_split_slot(
            vmk,
            vault_id,
            slot_id="fido2-hmac",
            slot_type="fido2_hmac",
            label="Security Key",
            share_session=os.urandom(VMK_BYTES),
            share_tap=os.urandom(VMK_BYTES),
        )

        with pytest.raises(ValueError, match="at least one 'password' slot"):
            VaultMetadata(
                schema_version=2,
                vault_id=vault_id,
                created_at="2026-12-07T12:00:00+00:00",
                updated_at="2026-12-07T12:00:00+00:00",
                session_mode="keychain_plus_tap",
                auto_lock_on_system_sleep=True,
                vmk_check=make_vmk_check(vmk, vault_id),
                slots=[tap_only],
            )

        # Password slot without kdf or tap slot with kdf must be rejected
        blob = WrappedKeyBlob(
            nonce_b64=base64.b64encode(b"\x02" * GCM_NONCE_BYTES).decode("ascii"),
            ct_b64=base64.b64encode(b"\x03" * 48).decode("ascii"),
        )
        with pytest.raises(ValueError, match="requires Argon2KdfParams"):
            KeySlot(
                slot_id="pw",
                slot_type="password",
                label="PW",
                created_at="2026-12-07T12:00:00+00:00",
                kdf=None,
                wrapped_vmk=blob,
            )


class TestSlotCryptography:
    """Tests for Argon2id password slots, split-key XOR+HKDF slots, and VMK checks."""

    def test_password_slot_wrap_unwrap_and_aad_binding(self) -> None:
        vault_id = "11111111-2222-4333-8444-555555555555"
        vmk = bytearray(os.urandom(VMK_BYTES))
        slot = create_password_slot(
            vmk,
            vault_id,
            "master-secret-pw",
            slot_id="master-password",
            memory_kib=FAST_MEMORY_KIB,
            iterations=FAST_ITERATIONS,
            lanes=FAST_LANES,
        )

        unwrapped = unwrap_password_slot(slot, vault_id, "master-secret-pw")
        assert isinstance(unwrapped, bytearray)
        assert unwrapped == vmk

        with pytest.raises(ValueError, match="Wrong credentials"):
            unwrap_password_slot(slot, vault_id, "wrong-password")

        # Wrong vault_id breaks AAD (`km:v2:slot:{vault_id}:{slot_id}`)
        with pytest.raises(ValueError, match="Wrong credentials"):
            unwrap_password_slot(
                slot, "99999999-2222-4333-8444-555555555555", "master-secret-pw"
            )

        # Tampered slot_id breaks AAD
        renamed_slot = KeySlot.from_dict({**slot.to_dict(), "slot_id": "other-slot"})
        with pytest.raises(ValueError, match="Wrong credentials"):
            unwrap_password_slot(renamed_slot, vault_id, "master-secret-pw")

    def test_split_slot_xor_hkdf_requires_both_shares_and_matching_aad(self) -> None:
        vault_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"
        vmk = bytearray(os.urandom(VMK_BYTES))
        share_session = bytearray(os.urandom(VMK_BYTES))
        share_tap = bytearray(os.urandom(VMK_BYTES))

        slot = create_split_slot(
            vmk,
            vault_id,
            slot_id="fido2-hmac",
            slot_type="fido2_hmac",
            label="Titan Key",
            share_session=share_session,
            share_tap=share_tap,
            provider_params={"cred_id": "abc"},
        )

        unwrapped = unwrap_split_slot(slot, vault_id, share_session, share_tap)
        assert isinstance(unwrapped, bytearray)
        assert unwrapped == vmk

        # Wrong Share_session fails
        bad_session = bytearray(share_session)
        bad_session[0] ^= 0xFF
        with pytest.raises(ValueError, match="Wrong credentials"):
            unwrap_split_slot(slot, vault_id, bad_session, share_tap)

        # Wrong Share_tap fails
        bad_tap = bytearray(share_tap)
        bad_tap[-1] ^= 0x01
        with pytest.raises(ValueError, match="Wrong credentials"):
            unwrap_split_slot(slot, vault_id, share_session, bad_tap)

        # Wrong vault_id or slot_id fails AAD / HKDF salt+info binding
        with pytest.raises(ValueError, match="Wrong credentials"):
            unwrap_split_slot(slot, "wrong-vault-id", share_session, share_tap)

        relabeled = KeySlot.from_dict({**slot.to_dict(), "slot_id": "windows-hello"})
        with pytest.raises(ValueError, match="Wrong credentials"):
            unwrap_split_slot(relabeled, vault_id, share_session, share_tap)

        # Invalid share length rejected
        with pytest.raises(ValueError, match="32 bytes"):
            unwrap_split_slot(slot, vault_id, b"short", share_tap)

    def test_derive_ram_session_share_and_vmk_check(self) -> None:
        vault_id = "12345678-1234-4123-8123-123456789abc"
        vmk = bytearray(os.urandom(VMK_BYTES))

        s1 = derive_ram_session_share(vmk, vault_id)
        s2 = derive_ram_session_share(vmk, vault_id)
        s_other = derive_ram_session_share(vmk, "other-vault-id")

        assert isinstance(s1, bytearray)
        assert len(s1) == VMK_BYTES
        assert s1 == s2
        assert s1 != vmk
        assert s1 != s_other

        chk = make_vmk_check(vmk, vault_id)
        verify_vmk_check(vmk, vault_id, chk)

        wrong_vmk = bytearray(vmk)
        wrong_vmk[0] ^= 0x80
        with pytest.raises(ValueError, match="VMK verification check failed"):
            verify_vmk_check(wrong_vmk, vault_id, chk)

        with pytest.raises(ValueError, match="VMK verification check failed"):
            verify_vmk_check(vmk, "different-vault-id", chk)
