"""Key Manager MCP (c) 2026 CB Labs
https://github.com/matthewmcneill/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: key_manager/slots.py

Multi-slot Vault Master Key (VMK) wrapping and ``vault.meta.json`` metadata models.
Supports bounded ``Argon2id`` Master Password slots, split-key tap slots
(``Share_session XOR Share_tap``), one-way RAM session share derivation, and VMK checks.

Exported API Summary:
  - Argon2KdfParams, KeySlot, VaultMetadata: Vault v2 metadata schemas and slot structures.
  - create_password_slot, unwrap_password_slot, create_split_slot, unwrap_split_slot: VMK wrap/unwrap helpers.
  - derive_ram_session_share, make_vmk_check, verify_vmk_check, validate_slot_id: Session/integrity helpers.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hmac
import os
import re
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from key_manager.platform_sec import zero_bytes

SLOT_TYPE_PASSWORD = "password"
TAP_SLOT_TYPES: frozenset[str] = frozenset(
    {"macos_touchid", "fido2_hmac", "windows_hello"}
)
VALID_SLOT_TYPES: frozenset[str] = frozenset({SLOT_TYPE_PASSWORD}) | TAP_SLOT_TYPES
SESSION_MODES: frozenset[str] = frozenset(
    {"keychain_plus_tap", "password_session_plus_tap"}
)

DEFAULT_ARGON2_MEMORY_KIB = 65536
DEFAULT_ARGON2_ITERATIONS = 3
DEFAULT_ARGON2_LANES = 4
MAX_ARGON2_MEMORY_KIB = 1_048_576  # 1 GiB
MAX_ARGON2_ITERATIONS = 64
MAX_ARGON2_LANES = 16
ARGON2_SALT_BYTES = 16

GCM_NONCE_BYTES = 12
GCM_MIN_CT_BYTES = 16
VMK_BYTES = 32
VMK_CHECK_PLAINTEXT = b"km:v2:vmk-verify"

SLOT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")


def validate_slot_id(slot_id: str) -> str:
    """Validate that ``slot_id`` is a safe slug identifier."""
    if not isinstance(slot_id, str) or not SLOT_ID_RE.fullmatch(slot_id):
        raise ValueError(
            "Invalid slot_id: must be 1-64 characters matching "
            "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$"
        )
    return slot_id


def _decode_b64(value: Any, field_name: str) -> bytes:
    """Decode strict base64 string or raise ``ValueError``."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field_name} must be a non-empty base64 string")
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"Invalid base64 in {field_name}") from exc


def _is_int(value: Any) -> bool:
    """Return True if ``value`` is an ``int`` and not a ``bool``."""
    return isinstance(value, int) and not isinstance(value, bool)


@dataclass(frozen=True)
class Argon2KdfParams:
    """Argon2id key-derivation parameters stored on a password slot."""

    algorithm: str = "argon2id"
    salt_b64: str = ""
    memory_kib: int = DEFAULT_ARGON2_MEMORY_KIB
    iterations: int = DEFAULT_ARGON2_ITERATIONS
    lanes: int = DEFAULT_ARGON2_LANES

    def __post_init__(self) -> None:
        if self.algorithm != "argon2id":
            raise ValueError(
                f"Unsupported KDF algorithm '{self.algorithm}'; expected 'argon2id'"
            )
        salt = _decode_b64(self.salt_b64, "salt_b64")
        if len(salt) != ARGON2_SALT_BYTES:
            raise ValueError(
                f"salt_b64 must decode to {ARGON2_SALT_BYTES} bytes (got {len(salt)})"
            )
        if not _is_int(self.memory_kib) or self.memory_kib < 8 or self.memory_kib > MAX_ARGON2_MEMORY_KIB:
            raise ValueError(
                f"memory_kib must be an integer between 8 and {MAX_ARGON2_MEMORY_KIB}"
            )
        if not _is_int(self.iterations) or self.iterations < 1 or self.iterations > MAX_ARGON2_ITERATIONS:
            raise ValueError(
                f"iterations must be an integer between 1 and {MAX_ARGON2_ITERATIONS}"
            )
        if not _is_int(self.lanes) or self.lanes < 1 or self.lanes > MAX_ARGON2_LANES:
            raise ValueError(
                f"lanes must be an integer between 1 and {MAX_ARGON2_LANES}"
            )
        if self.memory_kib < 8 * self.lanes:
            raise ValueError("memory_kib must be >= 8 * lanes for Argon2id")

    def to_dict(self) -> dict[str, Any]:
        return {
            "algorithm": self.algorithm,
            "salt_b64": self.salt_b64,
            "memory_kib": self.memory_kib,
            "iterations": self.iterations,
            "lanes": self.lanes,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Argon2KdfParams:
        if not isinstance(data, Mapping):
            raise ValueError("Argon2KdfParams must be a JSON object")
        return cls(
            algorithm=data.get("algorithm", ""),
            salt_b64=data.get("salt_b64", ""),
            memory_kib=data.get("memory_kib", 0),
            iterations=data.get("iterations", 0),
            lanes=data.get("lanes", 0),
        )


@dataclass(frozen=True)
class WrappedKeyBlob:
    """AES-256-GCM nonce + ciphertext/tag envelope."""

    nonce_b64: str
    ct_b64: str

    def __post_init__(self) -> None:
        nonce = _decode_b64(self.nonce_b64, "nonce_b64")
        if len(nonce) != GCM_NONCE_BYTES:
            raise ValueError(
                f"nonce_b64 must decode to {GCM_NONCE_BYTES} bytes (got {len(nonce)})"
            )
        ct = _decode_b64(self.ct_b64, "ct_b64")
        if len(ct) < GCM_MIN_CT_BYTES:
            raise ValueError(
                f"ct_b64 must decode to at least {GCM_MIN_CT_BYTES} bytes (got {len(ct)})"
            )

    def to_dict(self) -> dict[str, str]:
        return {
            "nonce_b64": self.nonce_b64,
            "ct_b64": self.ct_b64,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> WrappedKeyBlob:
        if not isinstance(data, Mapping):
            raise ValueError("WrappedKeyBlob must be a JSON object")
        return cls(
            nonce_b64=data.get("nonce_b64", ""),
            ct_b64=data.get("ct_b64", ""),
        )


@dataclass
class KeySlot:
    """A single VMK key-wrapping slot in `vault.meta.json`."""

    slot_id: str
    slot_type: str
    label: str
    created_at: str
    kdf: Argon2KdfParams | None
    wrapped_vmk: WrappedKeyBlob
    provider_params: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        validate_slot_id(self.slot_id)
        if self.slot_type not in VALID_SLOT_TYPES:
            raise ValueError(f"Unsupported slot_type: {self.slot_type!r}")
        if not isinstance(self.label, str) or not self.label.strip():
            raise ValueError("label must be a non-empty string")
        if not isinstance(self.created_at, str) or not self.created_at.strip():
            raise ValueError("created_at must be a non-empty ISO-8601 string")
        if not isinstance(self.wrapped_vmk, WrappedKeyBlob):
            raise ValueError("wrapped_vmk must be a WrappedKeyBlob")
        if self.slot_type == SLOT_TYPE_PASSWORD:
            if not isinstance(self.kdf, Argon2KdfParams):
                raise ValueError("Password slot requires Argon2KdfParams")
        elif self.kdf is not None:
            raise ValueError(f"Non-password slot '{self.slot_type}' must have kdf=None")
        if not isinstance(self.provider_params, dict):
            raise ValueError("provider_params must be a dict")

    def public_summary(self) -> dict[str, str]:
        """Return non-secret UI/API metadata for this slot."""
        return {
            "slot_id": self.slot_id,
            "slot_type": self.slot_type,
            "label": self.label,
            "created_at": self.created_at,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "slot_id": self.slot_id,
            "slot_type": self.slot_type,
            "label": self.label,
            "created_at": self.created_at,
            "kdf": self.kdf.to_dict() if self.kdf is not None else None,
            "wrapped_vmk": self.wrapped_vmk.to_dict(),
            "provider_params": dict(self.provider_params),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> KeySlot:
        if not isinstance(data, Mapping):
            raise ValueError("KeySlot must be a JSON object")
        raw_kdf = data.get("kdf")
        kdf = Argon2KdfParams.from_dict(raw_kdf) if raw_kdf is not None else None
        raw_wrapped = data.get("wrapped_vmk")
        if not isinstance(raw_wrapped, Mapping):
            raise ValueError("KeySlot.wrapped_vmk must be a JSON object")
        raw_params = data.get("provider_params", {})
        if raw_params is None:
            raw_params = {}
        if not isinstance(raw_params, Mapping):
            raise ValueError("KeySlot.provider_params must be a JSON object")
        return cls(
            slot_id=data.get("slot_id", ""),
            slot_type=data.get("slot_type", ""),
            label=data.get("label", ""),
            created_at=data.get("created_at", ""),
            kdf=kdf,
            wrapped_vmk=WrappedKeyBlob.from_dict(raw_wrapped),
            provider_params=dict(raw_params),
        )


@dataclass
class VaultMetadata:
    """Top-level `vault.meta.json` (`schema_version: 2`) envelope descriptor."""

    schema_version: int
    vault_id: str
    created_at: str
    updated_at: str
    session_mode: str
    auto_lock_on_system_sleep: bool
    vmk_check: WrappedKeyBlob
    manifest_mac: str | None = None
    slots: list[KeySlot] = field(default_factory=list)

    def __post_init__(self) -> None:
        if not _is_int(self.schema_version) or self.schema_version != 2:
            raise ValueError(
                f"Unsupported VaultMetadata schema_version: {self.schema_version!r} (expected 2)"
            )
        if not isinstance(self.vault_id, str) or not self.vault_id.strip():
            raise ValueError("vault_id must be a non-empty string")
        if not isinstance(self.created_at, str) or not self.created_at.strip():
            raise ValueError("created_at must be a non-empty ISO-8601 string")
        if not isinstance(self.updated_at, str) or not self.updated_at.strip():
            raise ValueError("updated_at must be a non-empty ISO-8601 string")
        if self.session_mode not in SESSION_MODES:
            raise ValueError(f"Unsupported session_mode: {self.session_mode!r}")
        if not isinstance(self.auto_lock_on_system_sleep, bool):
            raise ValueError("auto_lock_on_system_sleep must be a bool")
        if not isinstance(self.vmk_check, WrappedKeyBlob):
            raise ValueError("vmk_check must be a WrappedKeyBlob")
        if self.manifest_mac is not None and (
            not isinstance(self.manifest_mac, str) or not self.manifest_mac.strip()
        ):
            raise ValueError("manifest_mac must be None or a non-empty hex string")
        if not isinstance(self.slots, list) or not all(
            isinstance(s, KeySlot) for s in self.slots
        ):
            raise ValueError("slots must be a list of KeySlot instances")
        seen_ids: set[str] = set()
        for slot in self.slots:
            if slot.slot_id in seen_ids:
                raise ValueError(f"Duplicate slot_id in VaultMetadata: {slot.slot_id!r}")
            seen_ids.add(slot.slot_id)
        if len(self.password_slots()) < 1:
            raise ValueError(
                "VaultMetadata must contain at least one 'password' slot"
            )

    def get_slot(self, slot_id: str) -> KeySlot:
        """Look up a slot by ``slot_id`` or raise ``KeyError``."""
        for slot in self.slots:
            if slot.slot_id == slot_id:
                return slot
        raise KeyError(f"Slot '{slot_id}' not found")

    def password_slots(self) -> list[KeySlot]:
        """Return all slots with ``slot_type == 'password'``."""
        return [s for s in self.slots if s.slot_type == SLOT_TYPE_PASSWORD]

    def tap_slots(self) -> list[KeySlot]:
        """Return all hardware/OS split-key tap slots in enrollment order."""
        return [s for s in self.slots if s.slot_type in TAP_SLOT_TYPES]

    def default_tap_slot(self) -> KeySlot | None:
        """Return the first enrolled tap slot, or ``None`` if none exist."""
        taps = self.tap_slots()
        return taps[0] if taps else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "vault_id": self.vault_id,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "session_mode": self.session_mode,
            "auto_lock_on_system_sleep": self.auto_lock_on_system_sleep,
            "vmk_check": self.vmk_check.to_dict(),
            "manifest_mac": self.manifest_mac,
            "slots": [s.to_dict() for s in self.slots],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VaultMetadata:
        if not isinstance(data, Mapping):
            raise ValueError("VaultMetadata must be a JSON object")
        raw_check = data.get("vmk_check")
        if not isinstance(raw_check, Mapping):
            raise ValueError("VaultMetadata.vmk_check must be a JSON object")
        raw_slots = data.get("slots")
        if not isinstance(raw_slots, list):
            raise ValueError("VaultMetadata.slots must be a JSON array")
        return cls(
            schema_version=data.get("schema_version", 0),
            vault_id=data.get("vault_id", ""),
            created_at=data.get("created_at", ""),
            updated_at=data.get("updated_at", ""),
            session_mode=data.get("session_mode", ""),
            auto_lock_on_system_sleep=data.get("auto_lock_on_system_sleep"),  # type: ignore[arg-type]
            vmk_check=WrappedKeyBlob.from_dict(raw_check),
            manifest_mac=data.get("manifest_mac"),
            slots=[KeySlot.from_dict(s) for s in raw_slots],
        )


def derive_password_wrapping_key(
    password: str, kdf_params: Argon2KdfParams
) -> bytearray:
    """Derive a 32-byte mutable wrapping key from ``password`` via Argon2id."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must not be empty")
    if not isinstance(kdf_params, Argon2KdfParams):
        raise ValueError("kdf_params must be an Argon2KdfParams instance")
    salt = _decode_b64(kdf_params.salt_b64, "salt_b64")
    kdf = Argon2id(
        salt=salt,
        length=VMK_BYTES,
        iterations=kdf_params.iterations,
        lanes=kdf_params.lanes,
        memory_cost=kdf_params.memory_kib,
    )
    return bytearray(kdf.derive(password.encode("utf-8")))


def derive_split_wrapping_key(
    vault_id: str,
    slot_id: str,
    share_session: bytes | bytearray,
    share_tap: bytes | bytearray,
) -> bytearray:
    """Derive a 32-byte wrapping key from ``Share_session XOR Share_tap`` via HKDF."""
    if not isinstance(vault_id, str) or not vault_id.strip():
        raise ValueError("vault_id must be a non-empty string")
    validate_slot_id(slot_id)
    if len(share_session) != VMK_BYTES or len(share_tap) != VMK_BYTES:
        raise ValueError("share_session and share_tap must each be 32 bytes")
    ikm = bytearray(a ^ b for a, b in zip(share_session, share_tap))
    try:
        derived = HKDF(
            algorithm=hashes.SHA256(),
            length=VMK_BYTES,
            salt=vault_id.encode("utf-8"),
            info=f"km:v2:slot-wrap:{slot_id}".encode("utf-8"),
        ).derive(bytes(ikm))
        return bytearray(derived)
    finally:
        zero_bytes(ikm)


def derive_ram_session_share(vmk: bytes | bytearray, vault_id: str) -> bytearray:
    """Derive a one-way 32-byte RAM session share for ``password_session_plus_tap``."""
    if len(vmk) != VMK_BYTES:
        raise ValueError("vmk must be 32 bytes")
    if not isinstance(vault_id, str) or not vault_id.strip():
        raise ValueError("vault_id must be a non-empty string")
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=VMK_BYTES,
        salt=vault_id.encode("utf-8"),
        info=b"km:v2:ram-session-share",
    ).derive(bytes(vmk))
    return bytearray(derived)


def wrap_vmk(
    vmk: bytes | bytearray,
    wrapping_key: bytes | bytearray,
    vault_id: str,
    slot_id: str,
) -> WrappedKeyBlob:
    """Wrap 32-byte ``vmk`` under ``AES-256-GCM(wrapping_key)`` with slot AAD."""
    if len(vmk) != VMK_BYTES:
        raise ValueError("vmk must be 32 bytes")
    if len(wrapping_key) != VMK_BYTES:
        raise ValueError("wrapping_key must be 32 bytes")
    if not isinstance(vault_id, str) or not vault_id.strip():
        raise ValueError("vault_id must be a non-empty string")
    validate_slot_id(slot_id)

    nonce = os.urandom(GCM_NONCE_BYTES)
    aad = f"km:v2:slot:{vault_id}:{slot_id}".encode("utf-8")
    ct = AESGCM(bytes(wrapping_key)).encrypt(nonce, bytes(vmk), aad)
    return WrappedKeyBlob(
        nonce_b64=base64.b64encode(nonce).decode("ascii"),
        ct_b64=base64.b64encode(ct).decode("ascii"),
    )


def unwrap_vmk(
    blob: WrappedKeyBlob,
    wrapping_key: bytes | bytearray,
    vault_id: str,
    slot_id: str,
) -> bytearray:
    """Unwrap 32-byte ``vmk`` from ``blob`` under ``AES-256-GCM(wrapping_key)``."""
    if not isinstance(blob, WrappedKeyBlob):
        raise ValueError("blob must be a WrappedKeyBlob")
    if len(wrapping_key) != VMK_BYTES:
        raise ValueError("wrapping_key must be 32 bytes")
    if not isinstance(vault_id, str) or not vault_id.strip():
        raise ValueError("vault_id must be a non-empty string")
    validate_slot_id(slot_id)

    nonce = _decode_b64(blob.nonce_b64, "nonce_b64")
    ct = _decode_b64(blob.ct_b64, "ct_b64")
    aad = f"km:v2:slot:{vault_id}:{slot_id}".encode("utf-8")
    try:
        pt = AESGCM(bytes(wrapping_key)).decrypt(nonce, ct, aad)
    except InvalidTag as exc:
        raise ValueError("Wrong credentials or corrupted slot") from exc
    if len(pt) != VMK_BYTES:
        raise ValueError("Unwrapped VMK has invalid length")
    return bytearray(pt)


def make_vmk_check(vmk: bytes | bytearray, vault_id: str) -> WrappedKeyBlob:
    """Create an authenticated ``vmk_check`` blob verifying ``vmk`` integrity."""
    if len(vmk) != VMK_BYTES:
        raise ValueError("vmk must be 32 bytes")
    if not isinstance(vault_id, str) or not vault_id.strip():
        raise ValueError("vault_id must be a non-empty string")

    chk_key = bytearray(
        HKDF(
            algorithm=hashes.SHA256(),
            length=VMK_BYTES,
            salt=vault_id.encode("utf-8"),
            info=b"km:v2:vmk-check",
        ).derive(bytes(vmk))
    )
    try:
        nonce = os.urandom(GCM_NONCE_BYTES)
        aad = f"km:v2:vmk-check:{vault_id}".encode("utf-8")
        ct = AESGCM(bytes(chk_key)).encrypt(nonce, VMK_CHECK_PLAINTEXT, aad)
        return WrappedKeyBlob(
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            ct_b64=base64.b64encode(ct).decode("ascii"),
        )
    finally:
        zero_bytes(chk_key)


def verify_vmk_check(
    vmk: bytes | bytearray, vault_id: str, check_blob: WrappedKeyBlob
) -> None:
    """Verify ``vmk`` against ``check_blob`` or raise ``ValueError``."""
    if len(vmk) != VMK_BYTES:
        raise ValueError("vmk must be 32 bytes")
    if not isinstance(vault_id, str) or not vault_id.strip():
        raise ValueError("vault_id must be a non-empty string")
    if not isinstance(check_blob, WrappedKeyBlob):
        raise ValueError("check_blob must be a WrappedKeyBlob")

    chk_key = bytearray(
        HKDF(
            algorithm=hashes.SHA256(),
            length=VMK_BYTES,
            salt=vault_id.encode("utf-8"),
            info=b"km:v2:vmk-check",
        ).derive(bytes(vmk))
    )
    try:
        nonce = _decode_b64(check_blob.nonce_b64, "nonce_b64")
        ct = _decode_b64(check_blob.ct_b64, "ct_b64")
        aad = f"km:v2:vmk-check:{vault_id}".encode("utf-8")
        try:
            pt = AESGCM(bytes(chk_key)).decrypt(nonce, ct, aad)
        except InvalidTag as exc:
            raise ValueError("VMK verification check failed") from exc
        if not hmac.compare_digest(pt, VMK_CHECK_PLAINTEXT):
            raise ValueError("VMK verification check failed")
    finally:
        zero_bytes(chk_key)


def create_password_slot(
    vmk: bytes | bytearray,
    vault_id: str,
    password: str,
    *,
    slot_id: str = "master-password",
    label: str = "Master Password",
    memory_kib: int = DEFAULT_ARGON2_MEMORY_KIB,
    iterations: int = DEFAULT_ARGON2_ITERATIONS,
    lanes: int = DEFAULT_ARGON2_LANES,
) -> KeySlot:
    """Wrap ``vmk`` under an Argon2id-derived password slot."""
    if not isinstance(password, str) or not password:
        raise ValueError("Password must not be empty")
    validate_slot_id(slot_id)
    salt_b64 = base64.b64encode(os.urandom(ARGON2_SALT_BYTES)).decode("ascii")
    kdf_params = Argon2KdfParams(
        algorithm="argon2id",
        salt_b64=salt_b64,
        memory_kib=memory_kib,
        iterations=iterations,
        lanes=lanes,
    )
    wrapping_key = derive_password_wrapping_key(password, kdf_params)
    try:
        wrapped = wrap_vmk(vmk, wrapping_key, vault_id, slot_id)
    finally:
        zero_bytes(wrapping_key)
    return KeySlot(
        slot_id=slot_id,
        slot_type=SLOT_TYPE_PASSWORD,
        label=label,
        created_at=datetime.now(timezone.utc).isoformat(),
        kdf=kdf_params,
        wrapped_vmk=wrapped,
        provider_params={},
    )


def unwrap_password_slot(
    slot: KeySlot, vault_id: str, password: str
) -> bytearray:
    """Unwrap ``vmk`` from a password ``KeySlot``."""
    if slot.slot_type != SLOT_TYPE_PASSWORD or slot.kdf is None:
        raise ValueError(f"Slot '{slot.slot_id}' is not a password slot")
    wrapping_key = derive_password_wrapping_key(password, slot.kdf)
    try:
        return unwrap_vmk(slot.wrapped_vmk, wrapping_key, vault_id, slot.slot_id)
    finally:
        zero_bytes(wrapping_key)


def create_split_slot(
    vmk: bytes | bytearray,
    vault_id: str,
    *,
    slot_id: str,
    slot_type: str,
    label: str,
    share_session: bytes | bytearray,
    share_tap: bytes | bytearray,
    provider_params: dict[str, Any] | None = None,
) -> KeySlot:
    """Wrap ``vmk`` under a split-key (`Share_session XOR Share_tap`) tap slot."""
    if slot_type not in TAP_SLOT_TYPES:
        raise ValueError(f"Invalid split-key slot_type: {slot_type!r}")
    validate_slot_id(slot_id)
    wrapping_key = derive_split_wrapping_key(
        vault_id, slot_id, share_session, share_tap
    )
    try:
        wrapped = wrap_vmk(vmk, wrapping_key, vault_id, slot_id)
    finally:
        zero_bytes(wrapping_key)
    return KeySlot(
        slot_id=slot_id,
        slot_type=slot_type,
        label=label,
        created_at=datetime.now(timezone.utc).isoformat(),
        kdf=None,
        wrapped_vmk=wrapped,
        provider_params=dict(provider_params) if provider_params is not None else {},
    )


def unwrap_split_slot(
    slot: KeySlot,
    vault_id: str,
    share_session: bytes | bytearray,
    share_tap: bytes | bytearray,
) -> bytearray:
    """Unwrap ``vmk`` from a split-key tap ``KeySlot``."""
    if slot.slot_type not in TAP_SLOT_TYPES:
        raise ValueError(f"Slot '{slot.slot_id}' is not a split-key tap slot")
    wrapping_key = derive_split_wrapping_key(
        vault_id, slot.slot_id, share_session, share_tap
    )
    try:
        return unwrap_vmk(slot.wrapped_vmk, wrapping_key, vault_id, slot.slot_id)
    finally:
        zero_bytes(wrapping_key)
