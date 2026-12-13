"""Encrypted credential storage supporting Vault v2 Envelope AEAD and legacy v1 Fernet.

Vault v2 (`vault.meta.json` + `b"KMV2\\x02"` service files):
- Two-tier envelope encryption around an ephemeral 256-bit random Vault Master Key
  (`VMK`), reconstructed in zeroable `bytearray(32)` buffers only during active
  vault operations.
- Multi-slot key wrapping (`Argon2id` Master Password universal fallback +
  `Share_session XOR Share_tap` -> `HKDF-SHA256` -> `AES-256-GCM` tap slots).
- Per-service `AES-256-GCM` AEAD under `HKDF-SHA256(VMK, salt=vault_id,
  info=f"km:v2:dek:{service}")` with `AAD = f"km:v2:secret:{vault_id}:{service}"`.
- `HMAC-SHA256` manifest integrity tag (`manifest_mac`) and atomic v1 -> v2 migration.

Vault v1 legacy compatibility (`salt (16 bytes) || fernet_token`):
- Preserved seamlessly when `vault.meta.json` is absent, and readable on unmigrated
  `.enc` files even after v2 initialization.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
from typing import Any
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from key_manager.platform_sec import atomic_write_bytes, secure_mkdir, zero_bytes
from key_manager.slots import (
    DEFAULT_ARGON2_ITERATIONS,
    DEFAULT_ARGON2_LANES,
    DEFAULT_ARGON2_MEMORY_KIB,
    GCM_MIN_CT_BYTES,
    GCM_NONCE_BYTES,
    SESSION_MODES,
    SLOT_TYPE_PASSWORD,
    TAP_SLOT_TYPES,
    VMK_BYTES,
    KeySlot,
    VaultMetadata,
    create_password_slot,
    create_split_slot,
    make_vmk_check,
    unwrap_password_slot,
    unwrap_split_slot,
    validate_slot_id,
    verify_vmk_check,
)

SALT_LENGTH = 16
PBKDF2_ITERATIONS = 480_000
SERVICE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")

V2_MAGIC = b"KMV2\x02"
META_FILENAME = "vault.meta.json"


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
    """Two-tier envelope credential vault (v2) with v1 Fernet backward compatibility."""

    vault_dir: Path = field(
        default_factory=lambda: Path.home() / ".key-manager" / "vault"
    )
    argon2_memory_kib: int = DEFAULT_ARGON2_MEMORY_KIB
    argon2_iterations: int = DEFAULT_ARGON2_ITERATIONS
    argon2_lanes: int = DEFAULT_ARGON2_LANES

    def __post_init__(self) -> None:
        self.vault_dir = Path(self.vault_dir)
        secure_mkdir(self.vault_dir, 0o700)
        if self.vault_dir.parent.name == ".key-manager":
            secure_mkdir(self.vault_dir.parent, 0o700)

    # ------------------------------------------------------------------
    # Metadata & format detection
    # ------------------------------------------------------------------

    @property
    def meta_path(self) -> Path:
        """Return path to `vault.meta.json`."""
        return self.vault_dir / META_FILENAME

    def is_v2_initialized(self) -> bool:
        """Return True if `vault.meta.json` exists."""
        return self.meta_path.is_file()

    def load_metadata(self) -> VaultMetadata:
        """Load and validate `vault.meta.json`."""
        if not self.meta_path.is_file():
            raise FileNotFoundError(
                f"Vault v2 metadata not found (expected: {self.meta_path})"
            )
        try:
            raw = json.loads(self.meta_path.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Invalid vault.meta.json: {exc}") from exc
        if not isinstance(raw, dict):
            raise ValueError("vault.meta.json root must be a JSON object")
        return VaultMetadata.from_dict(raw)

    def save_metadata(self, meta: VaultMetadata) -> Path:
        """Validate and atomically persist `vault.meta.json` (`0o600`)."""
        if not isinstance(meta, VaultMetadata):
            raise ValueError("meta must be a VaultMetadata instance")
        if meta.session_mode not in SESSION_MODES:
            raise ValueError(f"Invalid session_mode: {meta.session_mode!r}")
        if len(meta.password_slots()) < 1:
            raise ValueError(
                "VaultMetadata must contain at least one 'password' slot"
            )
        meta.updated_at = datetime.now(timezone.utc).isoformat()
        payload = (json.dumps(meta.to_dict(), indent=2) + "\n").encode("utf-8")
        return atomic_write_bytes(self.meta_path, payload, 0o600)

    def detect_version(self, service: str) -> str:
        """Detect encrypted file format for ``service`` (`'v2' | 'v1' | 'missing'`)."""
        path = self._enc_path(service)
        if not path.is_file():
            return "missing"
        with path.open("rb") as fh:
            header = fh.read(len(V2_MAGIC))
        return "v2" if header == V2_MAGIC else "v1"

    def list_encrypted_services(self) -> dict[str, str]:
        """Return `{service_name: 'v2' | 'v1'}` for all valid `.enc` files."""
        services: dict[str, str] = {}
        for path in sorted(self.vault_dir.glob("*.enc")):
            if not path.is_file() or path.name.startswith("."):
                continue
            stem = path.stem
            if not SERVICE_NAME_RE.fullmatch(stem):
                continue
            ver = self.detect_version(stem)
            if ver in ("v1", "v2"):
                services[stem] = ver
        return services

    def vault_version_state(self) -> str:
        """Return overall vault lifecycle state (`'v2' | 'v1_legacy' | 'uninitialized'`)."""
        if self.is_v2_initialized():
            return "v2"
        if self.list_encrypted_services():
            return "v1_legacy"
        return "uninitialized"

    # ------------------------------------------------------------------
    # v2 Initialization, VMK Unlock, Slot Management & Password Rotation
    # ------------------------------------------------------------------

    def init_v2(
        self,
        master_password: str,
        *,
        session_mode: str = "keychain_plus_tap",
        auto_lock_on_system_sleep: bool = True,
    ) -> VaultMetadata:
        """Initialize a new v2 envelope vault (`vault.meta.json`) with Slot 1."""
        if self.is_v2_initialized():
            raise FileExistsError(
                f"Vault v2 is already initialized at {self.meta_path}"
            )
        if not isinstance(master_password, str) or not master_password:
            raise ValueError("Master password must not be empty")
        if session_mode not in SESSION_MODES:
            raise ValueError(f"Unsupported session_mode: {session_mode!r}")

        vault_id = str(uuid.uuid4())
        now = datetime.now(timezone.utc).isoformat()
        vmk = bytearray(os.urandom(VMK_BYTES))
        try:
            vmk_check = make_vmk_check(vmk, vault_id)
            pw_slot = create_password_slot(
                vmk,
                vault_id,
                master_password,
                memory_kib=self.argon2_memory_kib,
                iterations=self.argon2_iterations,
                lanes=self.argon2_lanes,
            )
            meta = VaultMetadata(
                schema_version=2,
                vault_id=vault_id,
                created_at=now,
                updated_at=now,
                session_mode=session_mode,
                auto_lock_on_system_sleep=bool(auto_lock_on_system_sleep),
                vmk_check=vmk_check,
                manifest_mac=None,
                slots=[pw_slot],
            )
            self.save_metadata(meta)
            return meta
        finally:
            zero_bytes(vmk)

    def unlock_vmk_with_password(
        self, password: str, slot_id: str | None = None
    ) -> bytearray:
        """Unwrap and verify the 32-byte mutable ``VMK`` using a password slot."""
        meta = self.load_metadata()
        if not isinstance(password, str) or not password:
            raise ValueError("Password must not be empty")

        if slot_id is not None:
            target = meta.get_slot(slot_id)
            if target.slot_type != SLOT_TYPE_PASSWORD:
                raise ValueError(f"Slot '{slot_id}' is not a password slot")
            candidates = [target]
        else:
            candidates = meta.password_slots()

        for slot in candidates:
            vmk: bytearray | None = None
            try:
                vmk = unwrap_password_slot(slot, meta.vault_id, password)
                verify_vmk_check(vmk, meta.vault_id, meta.vmk_check)
                return vmk
            except ValueError:
                zero_bytes(vmk)
                continue
            except Exception:
                zero_bytes(vmk)
                raise

        raise ValueError("Wrong password or corrupted slot")

    def unlock_vmk_with_split_slot(
        self,
        slot_id: str,
        share_session: bytes | bytearray,
        share_tap: bytes | bytearray,
    ) -> bytearray:
        """Unwrap and verify the 32-byte mutable ``VMK`` using a split-key tap slot."""
        meta = self.load_metadata()
        slot = meta.get_slot(slot_id)
        if slot.slot_type not in TAP_SLOT_TYPES:
            raise ValueError(f"Slot '{slot_id}' is not a split-key tap slot")

        vmk: bytearray | None = None
        try:
            vmk = unwrap_split_slot(
                slot, meta.vault_id, share_session, share_tap
            )
            verify_vmk_check(vmk, meta.vault_id, meta.vmk_check)
            return vmk
        except Exception:
            zero_bytes(vmk)
            raise

    def enroll_split_slot(
        self,
        master_password: str,
        *,
        slot_id: str,
        slot_type: str,
        label: str,
        share_session: bytes | bytearray,
        share_tap: bytes | bytearray,
        provider_params: dict[str, Any] | None = None,
        session_mode: str | None = None,
    ) -> KeySlot:
        """Authorize with ``master_password`` and enroll/replace a split-key tap slot."""
        if slot_type not in TAP_SLOT_TYPES:
            raise ValueError(f"Invalid split-key slot_type: {slot_type!r}")
        if session_mode is not None and session_mode not in SESSION_MODES:
            raise ValueError(f"Unsupported session_mode: {session_mode!r}")
        validate_slot_id(slot_id)

        vmk = self.unlock_vmk_with_password(master_password)
        try:
            meta = self.load_metadata()
            new_slot = create_split_slot(
                vmk,
                meta.vault_id,
                slot_id=slot_id,
                slot_type=slot_type,
                label=label,
                share_session=share_session,
                share_tap=share_tap,
                provider_params=provider_params,
            )
            replaced = False
            for idx, existing in enumerate(meta.slots):
                if existing.slot_id == slot_id:
                    if existing.slot_type == SLOT_TYPE_PASSWORD:
                        raise ValueError(
                            f"Cannot overwrite password slot '{slot_id}' with a tap slot"
                        )
                    meta.slots[idx] = new_slot
                    replaced = True
                    break
            if not replaced:
                meta.slots.append(new_slot)
            if session_mode is not None:
                meta.session_mode = session_mode
            self.save_metadata(meta)
            return new_slot
        finally:
            zero_bytes(vmk)

    def revoke_slot(self, slot_id: str, master_password: str) -> KeySlot:
        """Authorize with ``master_password`` and revoke ``slot_id`` (never last password slot)."""
        vmk = self.unlock_vmk_with_password(master_password)
        zero_bytes(vmk)

        meta = self.load_metadata()
        target = meta.get_slot(slot_id)
        if target.slot_type == SLOT_TYPE_PASSWORD and len(meta.password_slots()) <= 1:
            raise ValueError("Cannot revoke the last password slot")
        meta.slots = [s for s in meta.slots if s.slot_id != slot_id]
        self.save_metadata(meta)
        return target

    def change_master_password(
        self,
        current_password: str,
        new_password: str,
        slot_id: str = "master-password",
    ) -> KeySlot:
        """Re-wrap `VMK` under `new_password` without re-encrypting service `.enc` files."""
        if not isinstance(new_password, str) or not new_password:
            raise ValueError("New master password must not be empty")

        vmk = self.unlock_vmk_with_password(current_password)
        try:
            meta = self.load_metadata()
            target = meta.get_slot(slot_id)
            if target.slot_type != SLOT_TYPE_PASSWORD:
                raise ValueError(f"Slot '{slot_id}' is not a password slot")
            rotated = create_password_slot(
                vmk,
                meta.vault_id,
                new_password,
                slot_id=target.slot_id,
                label=target.label,
                memory_kib=self.argon2_memory_kib,
                iterations=self.argon2_iterations,
                lanes=self.argon2_lanes,
            )
            meta.slots = [
                rotated if s.slot_id == slot_id else s for s in meta.slots
            ]
            self.save_metadata(meta)
            return rotated
        finally:
            zero_bytes(vmk)

    # ------------------------------------------------------------------
    # v2 Per-Service AEAD (`b"KMV2\x02"`) & Manifest MAC
    # ------------------------------------------------------------------

    def encrypt_v2_blob(
        self,
        plaintext: bytes | bytearray,
        vmk: bytes | bytearray,
        vault_id: str,
        service: str,
    ) -> bytes:
        """Encrypt ``plaintext`` for ``service`` with service-bound HKDF DEK & AAD."""
        validate_service_name(service)
        if len(vmk) != VMK_BYTES:
            raise ValueError("vmk must be 32 bytes")
        if not isinstance(vault_id, str) or not vault_id.strip():
            raise ValueError("vault_id must be a non-empty string")

        dek = bytearray(
            HKDF(
                algorithm=hashes.SHA256(),
                length=VMK_BYTES,
                salt=vault_id.encode("utf-8"),
                info=f"km:v2:dek:{service}".encode("utf-8"),
            ).derive(bytes(vmk))
        )
        try:
            nonce = os.urandom(GCM_NONCE_BYTES)
            aad = f"km:v2:secret:{vault_id}:{service}".encode("utf-8")
            ct = AESGCM(bytes(dek)).encrypt(nonce, bytes(plaintext), aad)
            return V2_MAGIC + nonce + ct
        finally:
            zero_bytes(dek)

    def decrypt_v2_blob(
        self,
        data: bytes,
        vmk: bytes | bytearray,
        vault_id: str,
        service: str,
    ) -> bytearray:
        """Decrypt a v2 ``b"KMV2\\x02"`` blob for ``service`` into a mutable ``bytearray``."""
        validate_service_name(service)
        if len(vmk) != VMK_BYTES:
            raise ValueError("vmk must be 32 bytes")
        if not isinstance(vault_id, str) or not vault_id.strip():
            raise ValueError("vault_id must be a non-empty string")
        min_len = len(V2_MAGIC) + GCM_NONCE_BYTES + GCM_MIN_CT_BYTES
        if (
            not isinstance(data, (bytes, bytearray))
            or bytes(data[: len(V2_MAGIC)]) != V2_MAGIC
            or len(data) < min_len
        ):
            raise ValueError("Invalid or truncated v2 encrypted blob")

        dek = bytearray(
            HKDF(
                algorithm=hashes.SHA256(),
                length=VMK_BYTES,
                salt=vault_id.encode("utf-8"),
                info=f"km:v2:dek:{service}".encode("utf-8"),
            ).derive(bytes(vmk))
        )
        try:
            nonce_offset = len(V2_MAGIC)
            ct_offset = nonce_offset + GCM_NONCE_BYTES
            nonce = bytes(data[nonce_offset:ct_offset])
            ct = bytes(data[ct_offset:])
            aad = f"km:v2:secret:{vault_id}:{service}".encode("utf-8")
            try:
                pt = AESGCM(bytes(dek)).decrypt(nonce, ct, aad)
            except InvalidTag as exc:
                raise ValueError(
                    "Corrupted v2 secret or service AAD mismatch"
                ) from exc
            return bytearray(pt)
        finally:
            zero_bytes(dek)

    def store_with_vmk(
        self,
        service: str,
        plaintext: bytes | bytearray,
        vmk: bytes | bytearray,
        vault_id: str | None = None,
    ) -> Path:
        """Encrypt and atomically write a v2 `.enc` file using an unlocked ``vmk``."""
        path = self._enc_path(service)
        vid = vault_id or self.load_metadata().vault_id
        blob = self.encrypt_v2_blob(plaintext, vmk, vid, service)
        return atomic_write_bytes(path, blob, 0o600)

    def load_with_vmk(
        self,
        service: str,
        vmk: bytes | bytearray,
        vault_id: str | None = None,
    ) -> bytearray:
        """Load and decrypt a v2 `.enc` file into a mutable ``bytearray``."""
        path = self._enc_path(service)
        if not path.exists():
            raise FileNotFoundError(
                f"No encrypted credential found for '{service}' "
                f"(expected: {path})"
            )
        ver = self.detect_version(service)
        if ver != "v2":
            raise ValueError(
                f"Service '{service}' uses legacy v1 encryption; migrate to v2 first"
            )
        vid = vault_id or self.load_metadata().vault_id
        return self.decrypt_v2_blob(path.read_bytes(), vmk, vid, service)

    def compute_manifest_mac(
        self,
        vmk: bytes | bytearray,
        vault_id: str,
        canonical_manifest_bytes: bytes,
    ) -> str:
        """Compute hex `HMAC-SHA256` over ``canonical_manifest_bytes`` under HKDF MAC key."""
        if len(vmk) != VMK_BYTES:
            raise ValueError("vmk must be 32 bytes")
        if not isinstance(vault_id, str) or not vault_id.strip():
            raise ValueError("vault_id must be a non-empty string")
        mac_key = bytearray(
            HKDF(
                algorithm=hashes.SHA256(),
                length=VMK_BYTES,
                salt=vault_id.encode("utf-8"),
                info=b"km:v2:manifest-mac",
            ).derive(bytes(vmk))
        )
        try:
            return hmac.new(
                bytes(mac_key), canonical_manifest_bytes, hashlib.sha256
            ).hexdigest()
        finally:
            zero_bytes(mac_key)

    def sign_manifest_bytes(
        self, canonical_manifest_bytes: bytes, vmk: bytes | bytearray
    ) -> str:
        """Sign ``canonical_manifest_bytes`` and persist `manifest_mac` in `vault.meta.json`."""
        meta = self.load_metadata()
        meta.manifest_mac = self.compute_manifest_mac(
            vmk, meta.vault_id, canonical_manifest_bytes
        )
        self.save_metadata(meta)
        return meta.manifest_mac

    def verify_manifest_bytes(
        self, canonical_manifest_bytes: bytes, vmk: bytes | bytearray
    ) -> bool:
        """Verify ``canonical_manifest_bytes`` against `vault.meta.json` `manifest_mac`."""
        meta = self.load_metadata()
        if meta.manifest_mac is None:
            return False
        expected = self.compute_manifest_mac(
            vmk, meta.vault_id, canonical_manifest_bytes
        )
        return hmac.compare_digest(meta.manifest_mac, expected)

    # ------------------------------------------------------------------
    # Atomic v1 -> v2 Migration
    # ------------------------------------------------------------------

    def migrate_v1_service(
        self,
        service: str,
        v1_password: str,
        vmk: bytes | bytearray,
        vault_id: str | None = None,
    ) -> Path:
        """Atomically re-encrypt a single legacy v1 `.enc` service into v2 format."""
        ver = self.detect_version(service)
        path = self._enc_path(service)
        if ver == "missing":
            raise FileNotFoundError(
                f"No encrypted credential found for '{service}' "
                f"(expected: {path})"
            )
        if ver == "v2":
            return path

        pt_buf = bytearray(self.decrypt(path.read_bytes(), v1_password))
        try:
            return self.store_with_vmk(service, pt_buf, vmk, vault_id=vault_id)
        finally:
            zero_bytes(pt_buf)

    def migrate_all_v1(
        self,
        master_password: str,
        *,
        default_v1_password: str = "",
        per_service_passwords: dict[str, str] | None = None,
        session_mode: str = "keychain_plus_tap",
        auto_lock_on_system_sleep: bool = True,
    ) -> dict[str, Any]:
        """All-or-nothing batch migration of legacy v1 `.enc` files into Vault v2."""
        if not isinstance(master_password, str) or not master_password:
            raise ValueError("Master password must not be empty")
        if session_mode not in SESSION_MODES:
            raise ValueError(f"Unsupported session_mode: {session_mode!r}")

        enc_map = self.list_encrypted_services()
        v1_services = [svc for svc, ver in enc_map.items() if ver == "v1"]
        already_v2 = [svc for svc, ver in enc_map.items() if ver == "v2"]

        pw_overrides = per_service_passwords or {}
        resolved_passwords: dict[str, str] = {}
        failed: dict[str, str] = {}

        for svc in v1_services:
            resolved_pw = (
                pw_overrides.get(svc) or default_v1_password or master_password
            )
            resolved_passwords[svc] = resolved_pw
            tmp_buf: bytearray | None = None
            try:
                tmp_buf = bytearray(
                    self.decrypt(self._enc_path(svc).read_bytes(), resolved_pw)
                )
            except ValueError:
                failed[svc] = "Wrong v1 password or corrupted file"
            finally:
                zero_bytes(tmp_buf)

        if failed:
            return {
                "ok": False,
                "vault_id": (
                    self.load_metadata().vault_id
                    if self.is_v2_initialized()
                    else None
                ),
                "migrated": [],
                "already_v2": already_v2,
                "failed": failed,
            }

        if not self.is_v2_initialized():
            self.init_v2(
                master_password,
                session_mode=session_mode,
                auto_lock_on_system_sleep=auto_lock_on_system_sleep,
            )

        vmk = self.unlock_vmk_with_password(master_password)
        try:
            meta = self.load_metadata()
            for svc in v1_services:
                self.migrate_v1_service(
                    svc,
                    resolved_passwords[svc],
                    vmk,
                    vault_id=meta.vault_id,
                )
            return {
                "ok": True,
                "vault_id": meta.vault_id,
                "migrated": v1_services,
                "already_v2": already_v2,
                "failed": {},
            }
        finally:
            zero_bytes(vmk)

    # ------------------------------------------------------------------
    # Legacy v1 Fernet & unified password-based store/load API
    # ------------------------------------------------------------------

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
        """Encrypt plaintext with a password using v1 Fernet.

        Returns:
            salt (16 bytes) + fernet_token (remaining bytes).
        """
        salt = os.urandom(SALT_LENGTH)
        key = self._derive_key(password, salt)
        token = Fernet(key).encrypt(plaintext)
        return salt + token

    def decrypt(self, data: bytes, password: str) -> bytes:
        """Decrypt v1 salt + fernet_token with a password.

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

        Uses Vault v2 envelope encryption when `vault.meta.json` is initialized,
        or legacy v1 Fernet otherwise.
        """
        path = self._enc_path(service)
        if self.is_v2_initialized():
            vmk = self.unlock_vmk_with_password(password)
            try:
                return self.store_with_vmk(service, plaintext, vmk)
            finally:
                zero_bytes(vmk)
        return atomic_write_bytes(path, self.encrypt(plaintext, password), 0o600)

    def load(self, service: str, password: str) -> bytes:
        """Load and decrypt a credential for a service (v2 envelope or v1 Fernet)."""
        path = self._enc_path(service)
        if not path.exists():
            raise FileNotFoundError(
                f"No encrypted credential found for '{service}' "
                f"(expected: {path})"
            )
        if self.detect_version(service) == "v2":
            vmk = self.unlock_vmk_with_password(password)
            try:
                pt_buf = self.load_with_vmk(service, vmk)
                try:
                    return bytes(pt_buf)
                finally:
                    zero_bytes(pt_buf)
            finally:
                zero_bytes(vmk)
        return self.decrypt(path.read_bytes(), password)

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
