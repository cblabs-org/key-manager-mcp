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

        assert stat.S_IMODE(v.vault_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(km_dir.stat().st_mode) == 0o700

        enc_path = v.store("svc", b"secret", "pass")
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
