"""Encrypted credential storage using Fernet (AES-128-CBC + HMAC-SHA256).

Each credential is encrypted with its own password via PBKDF2 key derivation.
Encrypted blobs are stored as files in the vault directory.

File format: salt (16 bytes) || fernet_token (remaining bytes)
"""

from __future__ import annotations

import base64
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

SALT_LENGTH = 16
PBKDF2_ITERATIONS = 480_000
SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


def validate_service_name(name: str) -> str:
    """Validate that a service name is a safe slug (no path traversal).

    Args:
        name: Service identifier to validate.

    Returns:
        The validated service name unchanged.

    Raises:
        ValueError: If the name is not a valid slug.
    """
    if not isinstance(name, str) or not SERVICE_NAME_RE.fullmatch(name):
        raise ValueError(
            "Invalid service name: must be 1-64 characters matching "
            "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$"
        )
    return name


@dataclass
class Vault:
    """Encrypted credential storage using Fernet (AES + HMAC).

    Each credential is encrypted with its own password via PBKDF2 key
    derivation. Encrypted blobs are stored as files in the vault directory.
    """

    vault_dir: Path = field(
        default_factory=lambda: Path.home() / ".key-manager" / "vault"
    )

    def __post_init__(self) -> None:
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.vault_dir, 0o700)
        if self.vault_dir.parent.name == ".key-manager":
            os.chmod(self.vault_dir.parent, 0o700)

    def _derive_key(self, password: str, salt: bytes) -> bytes:
        """Derive a 32-byte Fernet key from password + salt using PBKDF2."""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=PBKDF2_ITERATIONS,
        )
        raw = kdf.derive(password.encode("utf-8"))
        return base64.urlsafe_b64encode(raw)

    def encrypt(self, plaintext: bytes, password: str) -> bytes:
        """Encrypt plaintext with a password.

        Returns:
            salt (16 bytes) + fernet_token (remaining bytes).
        """
        salt = os.urandom(SALT_LENGTH)
        key = self._derive_key(password, salt)
        token = Fernet(key).encrypt(plaintext)
        return salt + token

    def decrypt(self, data: bytes, password: str) -> bytes:
        """Decrypt salt + fernet_token with a password.

        Returns:
            The original plaintext bytes.

        Raises:
            ValueError: If the password is wrong or data is corrupted.
        """
        if len(data) < SALT_LENGTH + 1:
            raise ValueError("Data too short to contain salt + token")
        salt = data[:SALT_LENGTH]
        token = data[SALT_LENGTH:]
        key = self._derive_key(password, salt)
        try:
            return Fernet(key).decrypt(token)
        except InvalidToken:
            raise ValueError("Wrong password or corrupted data")

    def _enc_path(self, service: str) -> Path:
        """Return the .enc file path for a service."""
        validate_service_name(service)
        return self.vault_dir / f"{service}.enc"

    def store(self, service: str, plaintext: bytes, password: str) -> Path:
        """Encrypt and store a credential for a service.

        Args:
            service: Service identifier (used as filename).
            plaintext: The secret value to encrypt.
            password: The password to encrypt with.

        Returns:
            Path to the created .enc file.
        """
        path = self._enc_path(service)
        data = self.encrypt(plaintext, password)
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=path.parent,
                prefix=".tmp-",
                suffix=".enc",
                delete=False,
            ) as tmp:
                tmp_path = Path(tmp.name)
                os.chmod(tmp_path, 0o600)
                tmp.write(data)
                tmp.flush()
            os.replace(tmp_path, path)
            os.chmod(path, 0o600)
        except Exception:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
            raise
        return path

    def load(self, service: str, password: str) -> bytes:
        """Load and decrypt a credential for a service.

        Args:
            service: Service identifier.
            password: The password to decrypt with.

        Returns:
            The decrypted secret as bytes.

        Raises:
            FileNotFoundError: If no encrypted credential exists for this service.
            ValueError: If the password is wrong or data is corrupted.
        """
        path = self._enc_path(service)
        if not path.exists():
            raise FileNotFoundError(
                f"No encrypted credential found for '{service}' "
                f"(expected: {path})"
            )
        data = path.read_bytes()
        return self.decrypt(data, password)

    def exists(self, service: str) -> bool:
        """Check if an encrypted credential exists for a service."""
        return self._enc_path(service).exists()

    def delete(self, service: str) -> bool:
        """Delete the encrypted credential file for a service.

        Returns:
            True if the file was deleted, False if it didn't exist.
        """
        path = self._enc_path(service)
        if path.exists():
            path.unlink()
            return True
        return False
