"""Tests for key_manager.vault — Fernet encryption/decryption."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from key_manager.vault import Vault, validate_service_name


@pytest.fixture
def vault(tmp_path):
    """Create a Vault using a temporary directory."""
    return Vault(vault_dir=tmp_path / "vault")


class TestEncryptDecrypt:
    """Low-level encrypt/decrypt round-trips."""

    def test_round_trip(self, vault: Vault):
        plaintext = b"super-secret-api-key-12345"
        password = "my-password"
        encrypted = vault.encrypt(plaintext, password)
        decrypted = vault.decrypt(encrypted, password)
        assert decrypted == plaintext

    def test_wrong_password_raises(self, vault: Vault):
        plaintext = b"secret"
        encrypted = vault.encrypt(plaintext, "correct-password")
        with pytest.raises(ValueError, match="Wrong password"):
            vault.decrypt(encrypted, "wrong-password")

    def test_different_passwords_produce_different_output(self, vault: Vault):
        plaintext = b"same-data"
        enc1 = vault.encrypt(plaintext, "password-1")
        enc2 = vault.encrypt(plaintext, "password-2")
        # Different passwords (and random salts) → different ciphertext
        assert enc1 != enc2

    def test_same_password_different_salt(self, vault: Vault):
        """Two encryptions with the same password produce different output (random salt)."""
        plaintext = b"same-data"
        enc1 = vault.encrypt(plaintext, "same-password")
        enc2 = vault.encrypt(plaintext, "same-password")
        assert enc1 != enc2
        # But both decrypt to the same thing
        assert vault.decrypt(enc1, "same-password") == plaintext
        assert vault.decrypt(enc2, "same-password") == plaintext

    def test_empty_plaintext(self, vault: Vault):
        encrypted = vault.encrypt(b"", "password")
        assert vault.decrypt(encrypted, "password") == b""

    def test_corrupted_data_raises(self, vault: Vault):
        plaintext = b"secret"
        encrypted = vault.encrypt(plaintext, "password")
        # Corrupt the token portion
        corrupted = encrypted[:16] + b"corrupted" + encrypted[25:]
        with pytest.raises(ValueError):
            vault.decrypt(corrupted, "password")

    def test_data_too_short_raises(self, vault: Vault):
        with pytest.raises(ValueError, match="too short"):
            vault.decrypt(b"short", "password")


class TestStoreLoad:
    """File-based store/load operations."""

    def test_store_and_load(self, vault: Vault):
        plaintext = b"hermes-api-key-abc123"
        password = "vault-pass"
        path = vault.store("hermes", plaintext, password)
        assert path.exists()
        assert path.suffix == ".enc"
        loaded = vault.load("hermes", password)
        assert loaded == plaintext

    def test_load_nonexistent_raises(self, vault: Vault):
        with pytest.raises(FileNotFoundError, match="no-such-service"):
            vault.load("no-such-service", "password")

    def test_load_wrong_password_raises(self, vault: Vault):
        vault.store("svc", b"secret", "correct")
        with pytest.raises(ValueError, match="Wrong password"):
            vault.load("svc", "incorrect")

    def test_store_overwrites(self, vault: Vault):
        vault.store("svc", b"old-secret", "pass1")
        vault.store("svc", b"new-secret", "pass2")
        # New password required
        assert vault.load("svc", "pass2") == b"new-secret"
        with pytest.raises(ValueError):
            vault.load("svc", "pass1")

    def test_multiple_services(self, vault: Vault):
        vault.store("svc-a", b"secret-a", "pass-a")
        vault.store("svc-b", b"secret-b", "pass-b")
        assert vault.load("svc-a", "pass-a") == b"secret-a"
        assert vault.load("svc-b", "pass-b") == b"secret-b"
        # Per-service passwords: can't cross-decrypt
        with pytest.raises(ValueError):
            vault.load("svc-a", "pass-b")


class TestExistsDelete:
    """exists() and delete() operations."""

    def test_exists_false_initially(self, vault: Vault):
        assert not vault.exists("nope")

    def test_exists_true_after_store(self, vault: Vault):
        vault.store("svc", b"data", "pass")
        assert vault.exists("svc")

    def test_delete_returns_true(self, vault: Vault):
        vault.store("svc", b"data", "pass")
        assert vault.delete("svc") is True
        assert not vault.exists("svc")

    def test_delete_nonexistent_returns_false(self, vault: Vault):
        assert vault.delete("nope") is False

    def test_load_after_delete_raises(self, vault: Vault):
        vault.store("svc", b"data", "pass")
        vault.delete("svc")
        with pytest.raises(FileNotFoundError):
            vault.load("svc", "pass")


class TestVaultHardening:
    """Tests for permissions, atomic writes, and service slug validation."""

    def test_vault_dir_and_file_permissions(self, tmp_path: Path):
        km_dir = tmp_path / ".key-manager"
        km_dir.mkdir()
        os.chmod(km_dir, 0o755)
        v = Vault(vault_dir=km_dir / "vault")

        if os.name != "nt":
            assert stat.S_IMODE(v.vault_dir.stat().st_mode) == 0o700
            assert stat.S_IMODE(km_dir.stat().st_mode) == 0o700

        enc_path = v.store("svc", b"secret", "pass")
        if os.name != "nt":
            assert stat.S_IMODE(enc_path.stat().st_mode) == 0o600

    def test_atomic_store_preserves_existing_on_failure(
        self, vault: Vault, monkeypatch: pytest.MonkeyPatch
    ):
        enc_path = vault.store("svc", b"original-secret", "pass1")

        def boom(src, dst):
            raise OSError("simulated replace failure")

        monkeypatch.setattr(os, "replace", boom)
        with pytest.raises(OSError, match="simulated replace failure"):
            vault.store("svc", b"new-secret", "pass2")

        # Original file must remain intact and no .tmp-* files left behind
        assert vault.load("svc", "pass1") == b"original-secret"
        leftover = list(vault.vault_dir.glob(".tmp-*"))
        assert leftover == []
        assert enc_path.exists()

    @pytest.mark.parametrize(
        "bad_name",
        ["", "../foo", "/etc/passwd", ".hidden", "-dash", "bad name", "a" * 65],
    )
    def test_invalid_service_names_rejected(self, vault: Vault, bad_name: str):
        with pytest.raises(ValueError, match="Invalid service name"):
            validate_service_name(bad_name)
        with pytest.raises(ValueError, match="Invalid service name"):
            vault.store(bad_name, b"secret", "pass")
        with pytest.raises(ValueError, match="Invalid service name"):
            vault.load(bad_name, "pass")
        with pytest.raises(ValueError, match="Invalid service name"):
            vault.exists(bad_name)
        with pytest.raises(ValueError, match="Invalid service name"):
            vault.delete(bad_name)

    def test_valid_service_names_accepted(self, vault: Vault):
        assert validate_service_name("a") == "a"
        max_len = "a" * 64
        assert validate_service_name(max_len) == max_len
        assert validate_service_name("svc.prod_1-key") == "svc.prod_1-key"


@pytest.fixture
def v2_vault(tmp_path: Path) -> Vault:
    """Create a Vault configured with fast Argon2id parameters for unit tests."""
    return Vault(
        vault_dir=tmp_path / "vault_v2",
        argon2_memory_kib=8192,
        argon2_iterations=1,
        argon2_lanes=1,
    )


class TestVaultV2Envelope:
    """Tests for Vault v2 envelope cryptography, slots, AAD, MAC, and v1 migration."""

    def test_production_argon2_defaults_on_vault(self, tmp_path: Path) -> None:
        prod_vault = Vault(vault_dir=tmp_path / "prod_vault")
        assert prod_vault.argon2_memory_kib == 65536
        assert prod_vault.argon2_iterations == 3
        assert prod_vault.argon2_lanes == 4

    def test_init_v2_permissions_and_version_state_transitions(
        self, tmp_path: Path
    ) -> None:
        v = Vault(
            vault_dir=tmp_path / "state_vault",
            argon2_memory_kib=8192,
            argon2_iterations=1,
            argon2_lanes=1,
        )
        assert not v.is_v2_initialized()
        assert v.vault_version_state() == "uninitialized"

        # Storing a legacy v1 file before init_v2 transitions state to "v1_legacy"
        v.store("legacy-svc", b"v1-secret", "v1-pass")
        assert v.detect_version("legacy-svc") == "v1"
        assert v.vault_version_state() == "v1_legacy"

        meta = v.init_v2("master-pass-123")
        assert v.is_v2_initialized()
        assert v.vault_version_state() == "v2"
        if os.name != "nt":
            assert stat.S_IMODE(v.meta_path.stat().st_mode) == 0o600
        assert meta.schema_version == 2
        assert len(meta.password_slots()) == 1
        assert meta.password_slots()[0].slot_id == "master-password"

        # Re-initializing an already initialized v2 vault raises FileExistsError
        with pytest.raises(FileExistsError):
            v.init_v2("master-pass-123")

        # Unmigrated v1 file remains readable via password even after init_v2
        assert v.load("legacy-svc", "v1-pass") == b"v1-secret"

    def test_store_load_with_vmk_and_detect_version(self, v2_vault: Vault) -> None:
        from key_manager.platform_sec import zero_bytes
        from key_manager.vault import V2_MAGIC

        meta = v2_vault.init_v2("master-pw")
        assert v2_vault.detect_version("api-token") == "missing"

        vmk = v2_vault.unlock_vmk_with_password("master-pw")
        try:
            enc_path = v2_vault.store_with_vmk(
                "api-token", b"sk-live-secret-999", vmk, vault_id=meta.vault_id
            )
            assert enc_path.read_bytes().startswith(V2_MAGIC)
            if os.name != "nt":
                assert stat.S_IMODE(enc_path.stat().st_mode) == 0o600
            assert v2_vault.detect_version("api-token") == "v2"

            loaded_buf = v2_vault.load_with_vmk("api-token", vmk)
            assert isinstance(loaded_buf, bytearray)
            assert bytes(loaded_buf) == b"sk-live-secret-999"
            zero_bytes(loaded_buf)
        finally:
            zero_bytes(vmk)

        # Unified store/load in v2 mode uses master password -> VMK envelope
        v2_vault.store("second-svc", b"second-payload", "master-pw")
        assert v2_vault.detect_version("second-svc") == "v2"
        assert v2_vault.load("second-svc", "master-pw") == b"second-payload"
        assert v2_vault.list_encrypted_services() == {
            "api-token": "v2",
            "second-svc": "v2",
        }

        with pytest.raises(ValueError, match="Wrong password"):
            v2_vault.load("second-svc", "wrong-master-pw")

    def test_cross_service_enc_file_swap_rejected_by_service_aad(
        self, v2_vault: Vault
    ) -> None:
        from key_manager.platform_sec import zero_bytes

        v2_vault.init_v2("master-pw")
        path_a = v2_vault.store("svc-a", b"token-for-a", "master-pw")
        path_b = v2_vault.store("svc-b", b"token-for-b", "master-pw")

        # Attacker swaps svc-a.enc onto svc-b.enc on disk
        path_b.write_bytes(path_a.read_bytes())

        vmk = v2_vault.unlock_vmk_with_password("master-pw")
        try:
            with pytest.raises(ValueError, match="service AAD mismatch"):
                v2_vault.load_with_vmk("svc-b", vmk)
        finally:
            zero_bytes(vmk)

        with pytest.raises(ValueError, match="service AAD mismatch"):
            v2_vault.load("svc-b", "master-pw")

    def test_split_slot_enrollment_unlock_and_last_password_slot_invariant(
        self, v2_vault: Vault
    ) -> None:
        from key_manager.platform_sec import zero_bytes

        v2_vault.init_v2("master-pw")
        v2_vault.store("pi-ssh-pass", b"raspberry-secret", "master-pw")

        share_session = os.urandom(32)
        share_tap = os.urandom(32)

        # Wrong master password cannot enroll a tap slot
        with pytest.raises(ValueError, match="Wrong password"):
            v2_vault.enroll_split_slot(
                "wrong-pw",
                slot_id="macos-touchid",
                slot_type="macos_touchid",
                label="Mac Touch ID",
                share_session=share_session,
                share_tap=share_tap,
            )

        # Cannot overwrite password slot ID with a tap slot
        with pytest.raises(ValueError, match="Cannot overwrite password slot"):
            v2_vault.enroll_split_slot(
                "master-pw",
                slot_id="master-password",
                slot_type="macos_touchid",
                label="Bad Slot",
                share_session=share_session,
                share_tap=share_tap,
            )

        enrolled = v2_vault.enroll_split_slot(
            "master-pw",
            slot_id="macos-touchid",
            slot_type="macos_touchid",
            label="Mac Touch ID",
            share_session=share_session,
            share_tap=share_tap,
            provider_params={"helper_mode": "la_keychain"},
        )
        assert enrolled.slot_id == "macos-touchid"

        # Unlock VMK via split-key shares (no password!) and decrypt service secret
        vmk = v2_vault.unlock_vmk_with_split_slot(
            "macos-touchid", share_session, share_tap
        )
        try:
            pt = v2_vault.load_with_vmk("pi-ssh-pass", vmk)
            assert bytes(pt) == b"raspberry-secret"
            zero_bytes(pt)
        finally:
            zero_bytes(vmk)

        # Mechanical invariant: cannot revoke the last "password" slot even when a tap slot exists
        with pytest.raises(ValueError, match="Cannot revoke the last password slot"):
            v2_vault.revoke_slot("master-password", "master-pw")

        # Revoking tap slot with wrong master password fails and keeps slot intact
        with pytest.raises(ValueError, match="Wrong password"):
            v2_vault.revoke_slot("macos-touchid", "wrong-pw")
        assert len(v2_vault.load_metadata().tap_slots()) == 1

        # Revoking tap slot with valid master password removes it cleanly
        removed = v2_vault.revoke_slot("macos-touchid", "master-pw")
        assert removed.slot_id == "macos-touchid"
        assert v2_vault.load_metadata().tap_slots() == []
        with pytest.raises(KeyError):
            v2_vault.unlock_vmk_with_split_slot(
                "macos-touchid", share_session, share_tap
            )

    def test_change_master_password_rewraps_vmk_without_reencrypting_enc_files(
        self, v2_vault: Vault
    ) -> None:
        from key_manager.platform_sec import zero_bytes

        v2_vault.init_v2("old-master-pw")
        enc_path = v2_vault.store("prod-db", b"postgres://secret", "old-master-pw")
        original_enc_bytes = enc_path.read_bytes()

        share_session = os.urandom(32)
        share_tap = os.urandom(32)
        v2_vault.enroll_split_slot(
            "old-master-pw",
            slot_id="fido2-hmac",
            slot_type="fido2_hmac",
            label="Security Key",
            share_session=share_session,
            share_tap=share_tap,
        )

        with pytest.raises(ValueError, match="Wrong password"):
            v2_vault.change_master_password("wrong-old-pw", "new-master-pw")

        v2_vault.change_master_password("old-master-pw", "new-master-pw")

        # Service .enc bytes on disk MUST remain bit-for-bit identical
        assert enc_path.read_bytes() == original_enc_bytes

        # Old master password rejected; new master password and existing tap slot succeed
        with pytest.raises(ValueError, match="Wrong password"):
            v2_vault.load("prod-db", "old-master-pw")
        assert v2_vault.load("prod-db", "new-master-pw") == b"postgres://secret"

        vmk = v2_vault.unlock_vmk_with_split_slot(
            "fido2-hmac", share_session, share_tap
        )
        try:
            pt = v2_vault.load_with_vmk("prod-db", vmk)
            assert bytes(pt) == b"postgres://secret"
            zero_bytes(pt)
        finally:
            zero_bytes(vmk)

    def test_sign_and_verify_manifest_bytes_detects_tampering(
        self, v2_vault: Vault
    ) -> None:
        from key_manager.platform_sec import zero_bytes

        v2_vault.init_v2("master-pw")
        canonical = b'{"services":{"github":{"base_url":"https://api.github.com","type":"secret"}}}'

        vmk = v2_vault.unlock_vmk_with_password("master-pw")
        try:
            # Fail closed: before signing, manifest_mac is None -> verify returns False
            assert v2_vault.verify_manifest_bytes(canonical, vmk) is False

            mac = v2_vault.sign_manifest_bytes(canonical, vmk)
            assert len(mac) == 64
            assert v2_vault.load_metadata().manifest_mac == mac
            assert v2_vault.verify_manifest_bytes(canonical, vmk) is True

            tampered = b'{"services":{"github":{"base_url":"https://evil.example","type":"secret"}}}'
            assert v2_vault.verify_manifest_bytes(tampered, vmk) is False
        finally:
            zero_bytes(vmk)

    def test_migrate_v1_service_and_all_or_nothing_migrate_all_v1(
        self, tmp_path: Path
    ) -> None:
        # Case 1: Single shared v1 password -> migrate_all_v1 initializes v2 & migrates all
        v_shared = Vault(
            vault_dir=tmp_path / "mig_shared",
            argon2_memory_kib=8192,
            argon2_iterations=1,
            argon2_lanes=1,
        )
        v_shared.store("svc-1", b"alpha", "shared-pw")
        v_shared.store("svc-2", b"beta", "shared-pw")
        assert v_shared.vault_version_state() == "v1_legacy"

        res = v_shared.migrate_all_v1("new-v2-master", default_v1_password="shared-pw")
        assert res["ok"] is True
        assert res["migrated"] == ["svc-1", "svc-2"]
        assert res["failed"] == {}
        assert v_shared.is_v2_initialized()
        assert v_shared.detect_version("svc-1") == "v2"
        assert v_shared.detect_version("svc-2") == "v2"
        assert v_shared.load("svc-1", "new-v2-master") == b"alpha"
        assert v_shared.load("svc-2", "new-v2-master") == b"beta"

        # Case 2: All-or-nothing pre-validation failure leaves vault uninitialized and v1 files untouched
        v_rollback = Vault(
            vault_dir=tmp_path / "mig_rollback",
            argon2_memory_kib=8192,
            argon2_iterations=1,
            argon2_lanes=1,
        )
        p_ok = v_rollback.store("good-svc", b"good-data", "pw-good")
        p_bad = v_rollback.store("bad-svc", b"bad-data", "pw-actual-secret")
        raw_ok_before = p_ok.read_bytes()
        raw_bad_before = p_bad.read_bytes()

        fail_res = v_rollback.migrate_all_v1(
            "master-pw",
            per_service_passwords={
                "good-svc": "pw-good",
                "bad-svc": "wrong-guess-do-not-echo",
            },
        )
        assert fail_res["ok"] is False
        assert fail_res["vault_id"] is None
        assert fail_res["migrated"] == []
        assert set(fail_res["failed"].keys()) == {"bad-svc"}
        assert "wrong-guess-do-not-echo" not in str(fail_res)
        assert "pw-actual-secret" not in str(fail_res)
        assert not v_rollback.is_v2_initialized()
        assert p_ok.read_bytes() == raw_ok_before
        assert p_bad.read_bytes() == raw_bad_before
        assert v_rollback.detect_version("good-svc") == "v1"
        assert v_rollback.detect_version("bad-svc") == "v1"

        # Fixing per_service_passwords now succeeds atomically
        ok_res = v_rollback.migrate_all_v1(
            "master-pw",
            per_service_passwords={
                "good-svc": "pw-good",
                "bad-svc": "pw-actual-secret",
            },
        )
        assert ok_res["ok"] is True
        assert ok_res["migrated"] == ["bad-svc", "good-svc"]
        assert v_rollback.load("good-svc", "master-pw") == b"good-data"
        assert v_rollback.load("bad-svc", "master-pw") == b"bad-data"

