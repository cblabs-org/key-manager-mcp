---
schema_version: 1
wo_id: WO-05.1
pr_id: PR-05
title: Platform Security Helpers, Multi-Slot Key Wrapping & Vault v2 Envelope Core
complexity: architect
status: COMPLETED
allowed_files:
- key_manager/platform_sec.py
- key_manager/slots.py
- key_manager/vault.py
- tests/test_slots.py
- tests/test_vault.py
forbidden_files:
- key_manager/manifest.py
- key_manager/store.py
- key_manager/ssh.py
- key_manager/server.py
- key_manager/cli.py
- pyproject.toml
- .gitignore
required_skills: []
verification_command: /Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
  -m pytest -v
max_attempts: 5
max_structural_failures: 2
spec_hash: 4b11eded9dba3926b7919c64947b00ca514d156b3b08844484ed50ed255c12e6
completion:
  status: COMPLETED
  attempt_num: 3
  receipt_id: rcpt_b7ea8f590d43
  commit_sha: 8a7e93aff91f6ee585fa86e286e4c574695a4c1b
  files_modified:
  - key_manager/platform_sec.py
  - key_manager/slots.py
  - key_manager/vault.py
  - tests/test_slots.py
  - tests/test_vault.py
  verification_summary: '/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python
    -m pytest -v: ============================= 324 passed in 19.10s ============================='
  out_of_scope_findings: []
  escalation_request: null
  decisions_made: []
  dead_ends: []
---

# WO-05.1 — Platform Security Helpers, Multi-Slot Key Wrapping & Vault v2 Envelope Core

## 1. Role & Objective

Build the cross-platform OS security primitives (`key_manager/platform_sec.py`), multi-slot key-wrapping & `vault.meta.json` data/crypto models (`key_manager/slots.py`), and two-tier **Vault v2 Envelope Cryptography** (`key_manager/vault.py`) with 256-bit zeroable `VMK` buffers, `Argon2id` Master Password slot (`Slot 1`), split-key (`Share_session XOR Share_tap` -> `HKDF-SHA256` -> `AES-256-GCM`) hardware/biometric slot wrapping, v2 `AES-256-GCM` per-service AEAD with service AAD (`b"KMV2\x02"`), `manifest_mac` (`HMAC-SHA256`), seamless v1 Fernet backward compatibility, and atomic v1 -> v2 migration.

## 2. Strict Boundary Box & Constraints

- **Allowed files:** `key_manager/platform_sec.py`, `key_manager/slots.py`, `key_manager/vault.py`, `tests/test_slots.py`, `tests/test_vault.py`.
- **Forbidden files:** `key_manager/manifest.py`, `key_manager/store.py`, `key_manager/ssh.py`, `key_manager/server.py`, `key_manager/cli.py`, `pyproject.toml`, `.gitignore`, and any file outside `allowed_files`.
- **Zero new package dependencies:** Use `cryptography` (`>=44.0`, `.venv` has `50.0.1`), which natively provides `cryptography.hazmat.primitives.kdf.argon2.Argon2id`, `cryptography.hazmat.primitives.kdf.hkdf.HKDF`, and `cryptography.hazmat.primitives.ciphers.aead.AESGCM`.
- **System invariants (non-negotiable):**
  - **Ephemeral zeroed VMK & intermediates (`PROGRAM.md` §1 Invariant 2):** Reconstruct 32-byte `VMK`, wrapping keys, DEKs, MAC keys, and XOR intermediate buffers inside mutable `bytearray` buffers and zero-fill them (`zero_bytes(buf)`) in `finally:` blocks—never retain `VMK` on `self` or in module state.
  - **Slot 1 Master Password invariant (`PROGRAM.md` §1 Invariant 4):** Every initialized v2 vault (`vault.meta.json`) MUST maintain at least one `"password"` slot. Revoking the last `"password"` slot MUST raise `ValueError`.
  - **100% v1 backward compatibility:** When `vault.meta.json` does not exist (`is_v2_initialized() == False`), all existing `Vault` methods (`encrypt`, `decrypt`, `store`, `load`, `exists`, `delete`) MUST continue operating in v1 Fernet mode so all existing tests in `tests/test_vault.py` and `tests/test_server.py` pass without modification.

## 3. Line-Item Instructions

1. **Create `key_manager/platform_sec.py`:**
   - `zero_bytes(buf: bytearray | memoryview | None) -> None`:
     - If `buf is None`, return.
     - If `isinstance(buf, bytes)`, raise `TypeError("Cannot zero immutable bytes; pass bytearray or writable memoryview")`.
     - If `isinstance(buf, (bytearray, memoryview))` and not `getattr(buf, "readonly", False)`, overwrite every byte in place (`buf[:] = b"\x00" * len(buf)`).
   - `disable_core_dumps() -> bool`:
     - Best-effort `resource.setrlimit(resource.RLIMIT_CORE, (0, 0))` on POSIX. Catch `(ImportError, AttributeError, ValueError, OSError)` and return `False` on Windows or restricted sandboxes; return `True` when `RLIMIT_CORE` is set to `(0, 0)`.
   - `_apply_windows_acl(path: Path, *, is_dir: bool) -> bool`:
     - Helper invoked when `os.name == "nt"` (testable on macOS/Linux via `monkeypatch`). Resolves `username = os.environ.get("USERNAME") or getpass.getuser()`, builds `grant = f"{username}:(OI)(CI)F" if is_dir else f"{username}:F"`, and runs `subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", grant], capture_output=True, text=True, timeout=5, check=False)`, returning `returncode == 0` (catching `OSError`/`SubprocessError` -> `False`).
   - `secure_mkdir(path: Path, mode: int = 0o700) -> Path`:
     - `path.mkdir(parents=True, exist_ok=True)`.
     - On `os.name == "nt"`, call `_apply_windows_acl(path, is_dir=True)`.
     - Else if `not hasattr(os, "getuid") or path.stat().st_uid == os.getuid()`, call `os.chmod(path, mode)`.
     - Return `path`.
   - `secure_chmod_file(path: Path, mode: int = 0o600) -> None`:
     - On `os.name == "nt"`, best-effort `os.chmod(path, mode)` followed by `_apply_windows_acl(path, is_dir=False)`.
     - Else `os.chmod(path, mode)`.
   - `atomic_write_bytes(path: Path, data: bytes | bytearray, mode: int = 0o600) -> Path`:
     - Write `bytes(data)` into `tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, prefix=".tmp-", suffix=path.suffix or ".tmp", delete=False)`, call `secure_chmod_file(tmp_path, mode)`, `tmp.write(...)`, `tmp.flush()`, `os.fsync(tmp.fileno())`, close, `os.replace(tmp_path, path)`, `secure_chmod_file(path, mode)`. Unlink `tmp_path` (`missing_ok=True`) if any step raises.

2. **Create `key_manager/slots.py` (`PROGRAM.md` §2.A Schema & Slot Cryptography):**
   - Constants:
     - `SLOT_TYPE_PASSWORD = "password"`
     - `TAP_SLOT_TYPES = frozenset({"macos_touchid", "fido2_hmac", "windows_hello"})`
     - `VALID_SLOT_TYPES = frozenset({SLOT_TYPE_PASSWORD}) | TAP_SLOT_TYPES`
     - `SESSION_MODES = frozenset({"keychain_plus_tap", "password_session_plus_tap"})`
     - `DEFAULT_ARGON2_MEMORY_KIB = 65536`
     - `DEFAULT_ARGON2_ITERATIONS = 3`
     - `DEFAULT_ARGON2_LANES = 4`
     - `ARGON2_SALT_BYTES = 16`
     - `GCM_NONCE_BYTES = 12`
     - `VMK_BYTES = 32`
     - `VMK_CHECK_PLAINTEXT = b"km:v2:vmk-verify"`
     - `SLOT_ID_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$")` and `validate_slot_id(slot_id: str) -> str`.
   - Schema dataclasses (`to_dict()` / `from_dict(...)` matching `PROGRAM.md` §2.A JSON keys verbatim):
     - `@dataclass(frozen=True) class Argon2KdfParams`: `algorithm: str = "argon2id"`, `salt_b64: str = ""`, `memory_kib: int = DEFAULT_ARGON2_MEMORY_KIB`, `iterations: int = DEFAULT_ARGON2_ITERATIONS`, `lanes: int = DEFAULT_ARGON2_LANES` (validating `algorithm == "argon2id"`, 16-byte base64 salt, `memory_kib >= 8`, `iterations >= 1`, `lanes >= 1`).
     - `@dataclass(frozen=True) class WrappedKeyBlob`: `nonce_b64: str`, `ct_b64: str` (validating 12-byte base64 nonce and `>= 16`-byte ciphertext+tag).
     - `@dataclass class KeySlot`: `slot_id: str`, `slot_type: str`, `label: str`, `created_at: str`, `kdf: Argon2KdfParams | None`, `wrapped_vmk: WrappedKeyBlob`, `provider_params: dict[str, Any] = field(default_factory=dict)`.
       - Validate `slot_id` via `validate_slot_id`, `slot_type in VALID_SLOT_TYPES`, `kdf is not None` iff `slot_type == "password"`.
       - Add `public_summary(self) -> dict[str, str]` returning `{"slot_id": self.slot_id, "slot_type": self.slot_type, "label": self.label, "created_at": self.created_at}` (never exposing `wrapped_vmk`, `kdf`, or `provider_params`).
     - `@dataclass class VaultMetadata`: `schema_version: int`, `vault_id: str`, `created_at: str`, `updated_at: str`, `session_mode: str`, `auto_lock_on_system_sleep: bool`, `vmk_check: WrappedKeyBlob`, `manifest_mac: str | None = None`, `slots: list[KeySlot] = field(default_factory=list)`.
       - Validate `schema_version == 2`, non-empty `vault_id`, `session_mode in SESSION_MODES`, and `len(self.password_slots()) >= 1` (`ValueError` if no `"password"` slot exists).
       - Helpers: `get_slot(slot_id: str) -> KeySlot` (`KeyError` if not found), `password_slots() -> list[KeySlot]`, `tap_slots() -> list[KeySlot]`, `default_tap_slot() -> KeySlot | None` (first slot in `tap_slots()`, or `None`).
   - Slot cryptographic functions (wiping all intermediate `bytearray` buffers in `finally:`):
     - `derive_password_wrapping_key(password: str, kdf_params: Argon2KdfParams) -> bytearray`:
       - Reject empty `password` (`ValueError`). Decode `salt = base64.b64decode(kdf_params.salt_b64, validate=True)`.
       - Derive 32 bytes using `Argon2id(salt=salt, length=32, iterations=kdf_params.iterations, lanes=kdf_params.lanes, memory_cost=kdf_params.memory_kib).derive(password.encode("utf-8"))` and return as `bytearray`.
     - `derive_split_wrapping_key(vault_id: str, slot_id: str, share_session: bytes | bytearray, share_tap: bytes | bytearray) -> bytearray`:
       - Require `len(share_session) == 32` and `len(share_tap) == 32` (`ValueError` otherwise).
       - Compute `ikm = bytearray(a ^ b for a, b in zip(share_session, share_tap))`.
       - In `try ... finally: zero_bytes(ikm)`, derive 32 bytes via `HKDF(algorithm=hashes.SHA256(), length=32, salt=vault_id.encode("utf-8"), info=f"km:v2:slot-wrap:{slot_id}".encode("utf-8")).derive(bytes(ikm))` and return as `bytearray`.
     - `derive_ram_session_share(vmk: bytes | bytearray, vault_id: str) -> bytearray`:
       - One-way 32-byte RAM session share for `"password_session_plus_tap"` mode: `bytearray(HKDF(algorithm=hashes.SHA256(), length=32, salt=vault_id.encode("utf-8"), info=b"km:v2:ram-session-share").derive(bytes(vmk)))`.
     - `wrap_vmk(vmk: bytes | bytearray, wrapping_key: bytes | bytearray, vault_id: str, slot_id: str) -> WrappedKeyBlob` and `unwrap_vmk(blob: WrappedKeyBlob, wrapping_key: bytes | bytearray, vault_id: str, slot_id: str) -> bytearray`:
       - Require `len(vmk) == 32` and `len(wrapping_key) == 32`.
       - `aad = f"km:v2:slot:{vault_id}:{slot_id}".encode("utf-8")`.
       - Encrypt/decrypt with 12-byte random nonce and `AESGCM(bytes(wrapping_key))`. Catch `InvalidTag` in `unwrap_vmk` and raise `ValueError("Wrong credentials or corrupted slot")`. Return decrypted 32-byte `VMK` as `bytearray`.
     - `make_vmk_check(vmk: bytes | bytearray, vault_id: str) -> WrappedKeyBlob` and `verify_vmk_check(vmk: bytes | bytearray, vault_id: str, check_blob: WrappedKeyBlob) -> None`:
       - Derive 32-byte check key via `HKDF-SHA256(ikm=vmk, salt=vault_id.encode("utf-8"), info=b"km:v2:vmk-check", length=32)` into `chk_key = bytearray(...)`, zeroed in `finally:`.
       - Encrypt/decrypt `VMK_CHECK_PLAINTEXT` under `AESGCM(bytes(chk_key))` with `aad = f"km:v2:vmk-check:{vault_id}".encode("utf-8")`; raise `ValueError("VMK verification check failed")` on `InvalidTag` or plaintext mismatch.
     - High-level slot constructors/unwrappers:
       - `create_password_slot(vmk, vault_id, password, *, slot_id="master-password", label="Master Password", memory_kib=DEFAULT_ARGON2_MEMORY_KIB, iterations=DEFAULT_ARGON2_ITERATIONS, lanes=DEFAULT_ARGON2_LANES) -> KeySlot`
       - `unwrap_password_slot(slot: KeySlot, vault_id: str, password: str) -> bytearray`
       - `create_split_slot(vmk, vault_id, *, slot_id: str, slot_type: str, label: str, share_session: bytes | bytearray, share_tap: bytes | bytearray, provider_params: dict[str, Any] | None = None) -> KeySlot`
       - `unwrap_split_slot(slot: KeySlot, vault_id: str, share_session: bytes | bytearray, share_tap: bytes | bytearray) -> bytearray`

3. **Upgrade `key_manager/vault.py` to Two-Tier Envelope Vault v2 with Full v1 Compatibility:**
   - Constants: `V2_MAGIC = b"KMV2\x02"`, `META_FILENAME = "vault.meta.json"`.
   - Extend `@dataclass class Vault` with optional Argon2id tuning fields for fast deterministic unit tests while preserving production defaults:
     - `argon2_memory_kib: int = DEFAULT_ARGON2_MEMORY_KIB`
     - `argon2_iterations: int = DEFAULT_ARGON2_ITERATIONS`
     - `argon2_lanes: int = DEFAULT_ARGON2_LANES`
   - Update `__post_init__` to use `secure_mkdir(self.vault_dir, 0o700)` (and `secure_mkdir(self.vault_dir.parent, 0o700)` when `self.vault_dir.parent.name == ".key-manager"`).
   - Metadata & format detection methods:
     - `meta_path` property -> `self.vault_dir / META_FILENAME`
     - `is_v2_initialized(self) -> bool` -> `self.meta_path.is_file()`
     - `load_metadata(self) -> VaultMetadata` (reads UTF-8 JSON, calls `VaultMetadata.from_dict`; raises `FileNotFoundError` if absent, `ValueError` if invalid JSON/schema)
     - `save_metadata(self, meta: VaultMetadata) -> Path` (updates `meta.updated_at = datetime.now(timezone.utc).isoformat()`, writes indented UTF-8 JSON via `atomic_write_bytes(self.meta_path, ..., 0o600)`)
     - `detect_version(self, service: str) -> str`: validates `service` via `validate_service_name`; returns `"missing"` if `.enc` file does not exist, `"v2"` if its leading 5 bytes equal `V2_MAGIC`, else `"v1"`.
     - `list_encrypted_services(self) -> dict[str, str]`: iterates sorted `self.vault_dir.glob("*.enc")` (skipping hidden `.tmp-*` or invalid slugs) and returns `{stem: "v2" | "v1"}`.
     - `vault_version_state(self) -> str`: returns `"v2"` if `self.is_v2_initialized()`, `"v1_legacy"` if `self.list_encrypted_services()` is non-empty, else `"uninitialized"`.
   - v2 Initialization, VMK Unlock, Slot Management & Master Password Rotation:
     - `init_v2(self, master_password: str, *, session_mode: str = "keychain_plus_tap", auto_lock_on_system_sleep: bool = True) -> VaultMetadata`:
       - Raise `FileExistsError` if `self.is_v2_initialized()`, `ValueError` if `master_password` is empty or `session_mode not in SESSION_MODES`.
       - Generate `vault_id = str(uuid.uuid4())` and `vmk = bytearray(os.urandom(VMK_BYTES))`.
       - In `try ... finally: zero_bytes(vmk)`: compute `vmk_check = make_vmk_check(vmk, vault_id)`, build `pw_slot = create_password_slot(vmk, vault_id, master_password, memory_kib=self.argon2_memory_kib, iterations=self.argon2_iterations, lanes=self.argon2_lanes)`, construct `VaultMetadata`, persist via `self.save_metadata(meta)`, and return `meta`.
     - `unlock_vmk_with_password(self, password: str, slot_id: str | None = None) -> bytearray`:
       - Load `meta = self.load_metadata()`. Validate non-empty `password`.
       - Candidate slots: `[meta.get_slot(slot_id)]` if `slot_id` is given (requiring `slot.slot_type == "password"`), else `meta.password_slots()`.
       - For each slot, attempt `vmk = unwrap_password_slot(slot, meta.vault_id, password)`; verify `verify_vmk_check(vmk, meta.vault_id, meta.vmk_check)` (zeroing `vmk` if verification raises), and return `vmk` (`bytearray(32)`). If none succeed, raise `ValueError("Wrong password or corrupted slot")`.
     - `unlock_vmk_with_split_slot(self, slot_id: str, share_session: bytes | bytearray, share_tap: bytes | bytearray) -> bytearray`:
       - Load `meta = self.load_metadata()`, look up `slot = meta.get_slot(slot_id)` (require `slot.slot_type in TAP_SLOT_TYPES`), unwrap `vmk = unwrap_split_slot(slot, meta.vault_id, share_session, share_tap)`, verify `verify_vmk_check` (zeroing `vmk` on failure), and return `vmk`.
     - `enroll_split_slot(self, master_password: str, *, slot_id: str, slot_type: str, label: str, share_session: bytes | bytearray, share_tap: bytes | bytearray, provider_params: dict[str, Any] | None = None, session_mode: str | None = None) -> KeySlot`:
       - Validate `slot_type in TAP_SLOT_TYPES` and `session_mode is None or session_mode in SESSION_MODES`.
       - Unlock `vmk = self.unlock_vmk_with_password(master_password)`; in `try ... finally: zero_bytes(vmk)`: load `meta`, build `new_slot = create_split_slot(vmk, meta.vault_id, slot_id=slot_id, slot_type=slot_type, label=label, share_session=share_session, share_tap=share_tap, provider_params=provider_params)`, replace existing `slot_id` in `meta.slots` or append, update `meta.session_mode` if `session_mode` provided, save metadata, and return `new_slot`.
     - `revoke_slot(self, slot_id: str, master_password: str) -> KeySlot`:
       - Verify `master_password` via `vmk = self.unlock_vmk_with_password(master_password)` and immediately `zero_bytes(vmk)` in `finally:`.
       - Load `meta = self.load_metadata()`, find `target = meta.get_slot(slot_id)` (`KeyError` if missing).
       - If `target.slot_type == "password"` and `len(meta.password_slots()) <= 1`, raise `ValueError("Cannot revoke the last password slot")`.
       - Remove `target` from `meta.slots`, save metadata, and return `target`.
     - `change_master_password(self, current_password: str, new_password: str, slot_id: str = "master-password") -> KeySlot`:
       - Require non-empty `new_password` (`ValueError`).
       - Unlock `vmk = self.unlock_vmk_with_password(current_password)`; in `try ... finally: zero_bytes(vmk)`: load `meta`, verify `target = meta.get_slot(slot_id)` has `slot_type == "password"`, build `rotated = create_password_slot(vmk, meta.vault_id, new_password, slot_id=target.slot_id, label=target.label, memory_kib=self.argon2_memory_kib, iterations=self.argon2_iterations, lanes=self.argon2_lanes)`, replace in `meta.slots` (without re-encrypting any `.enc` files!), save metadata, and return `rotated`.
   - v2 Service AEAD (`PROGRAM.md` §1 Invariant 8) & Manifest MAC (`PROGRAM.md` §1 Invariant 5):
     - `encrypt_v2_blob(self, plaintext: bytes | bytearray, vmk: bytes | bytearray, vault_id: str, service: str) -> bytes`:
       - Validate `service` slug and `len(vmk) == 32`.
       - Derive `dek = bytearray(HKDF(algorithm=hashes.SHA256(), length=32, salt=vault_id.encode("utf-8"), info=f"km:v2:dek:{service}".encode("utf-8")).derive(bytes(vmk)))`.
       - In `try ... finally: zero_bytes(dek)`: `nonce = os.urandom(12)`, `aad = f"km:v2:secret:{vault_id}:{service}".encode("utf-8")`, `ct = AESGCM(bytes(dek)).encrypt(nonce, bytes(plaintext), aad)`, return `V2_MAGIC + nonce + ct`.
     - `decrypt_v2_blob(self, data: bytes, vmk: bytes | bytearray, vault_id: str, service: str) -> bytearray`:
       - Validate `service` slug, `len(vmk) == 32`, `data.startswith(V2_MAGIC)`, and `len(data) >= len(V2_MAGIC) + 12 + 16` (`ValueError` otherwise).
       - Derive `dek` as above; in `try ... finally: zero_bytes(dek)`: decrypt `data[5+12:]` with `nonce = data[5:17]` and `aad = f"km:v2:secret:{vault_id}:{service}".encode("utf-8")` (catching `InvalidTag` -> `ValueError("Corrupted v2 secret or service AAD mismatch")`), returning `bytearray(pt)`.
     - `store_with_vmk(self, service: str, plaintext: bytes | bytearray, vmk: bytes | bytearray, vault_id: str | None = None) -> Path`:
       - Resolve `vid = vault_id or self.load_metadata().vault_id`, encrypt via `encrypt_v2_blob`, write atomically to `self._enc_path(service)` via `atomic_write_bytes(..., 0o600)`.
     - `load_with_vmk(self, service: str, vmk: bytes | bytearray, vault_id: str | None = None) -> bytearray`:
       - Check `path = self._enc_path(service)` (`FileNotFoundError` if missing). Require `self.detect_version(service) == "v2"` (raise `ValueError(f"Service '{service}' uses legacy v1 encryption; migrate to v2 first")` if `"v1"`). Resolve `vid = vault_id or self.load_metadata().vault_id` and return `self.decrypt_v2_blob(path.read_bytes(), vmk, vid, service)`.
     - Update `Vault.store(self, service: str, plaintext: bytes, password: str) -> Path` and `Vault.load(self, service: str, password: str) -> bytes`:
       - In `store`: if `self.is_v2_initialized()`, unwrap `vmk = self.unlock_vmk_with_password(password)` and in `try ... finally: zero_bytes(vmk)` call `return self.store_with_vmk(service, plaintext, vmk)`; else run existing v1 Fernet atomic write (`atomic_write_bytes(path, self.encrypt(plaintext, password), 0o600)`).
       - In `load`: verify `path.exists()` (`FileNotFoundError` if missing); if `self.detect_version(service) == "v2"`, unwrap `vmk = self.unlock_vmk_with_password(password)` and in `try ... finally: zero_bytes(vmk)` decrypt `pt_buf = self.load_with_vmk(service, vmk)`, extract `out = bytes(pt_buf)`, `zero_bytes(pt_buf)`, return `out`; else run `self.decrypt(path.read_bytes(), password)` (allowing v1 files to be read even after `vault.meta.json` exists).
     - Manifest HMAC helpers:
       - `compute_manifest_mac(self, vmk: bytes | bytearray, vault_id: str, canonical_manifest_bytes: bytes) -> str`:
         - Derive `mac_key = bytearray(HKDF(algorithm=hashes.SHA256(), length=32, salt=vault_id.encode("utf-8"), info=b"km:v2:manifest-mac").derive(bytes(vmk)))`; in `try ... finally: zero_bytes(mac_key)`: return `hmac.new(bytes(mac_key), canonical_manifest_bytes, hashlib.sha256).hexdigest()`.
       - `sign_manifest_bytes(self, canonical_manifest_bytes: bytes, vmk: bytes | bytearray) -> str`:
         - Load `meta = self.load_metadata()`, set `meta.manifest_mac = self.compute_manifest_mac(vmk, meta.vault_id, canonical_manifest_bytes)`, `self.save_metadata(meta)`, return `meta.manifest_mac`.
       - `verify_manifest_bytes(self, canonical_manifest_bytes: bytes, vmk: bytes | bytearray) -> bool`:
         - Load `meta = self.load_metadata()`; if `meta.manifest_mac is None`, return `True`; return `hmac.compare_digest(meta.manifest_mac, self.compute_manifest_mac(vmk, meta.vault_id, canonical_manifest_bytes))`.
   - Atomic v1 -> v2 Migration:
     - `migrate_v1_service(self, service: str, v1_password: str, vmk: bytes | bytearray, vault_id: str | None = None) -> Path`:
       - Check `ver = self.detect_version(service)`: raise `FileNotFoundError` if `"missing"`, return `self._enc_path(service)` no-op if `"v2"`.
       - Decrypt v1 `.enc` into `pt_buf = bytearray(self.decrypt(self._enc_path(service).read_bytes(), v1_password))`; in `try ... finally: zero_bytes(pt_buf)` write v2 `.enc` atomically via `self.store_with_vmk(service, pt_buf, vmk, vault_id=vault_id)`.
     - `migrate_all_v1(self, master_password: str, *, default_v1_password: str = "", per_service_passwords: dict[str, str] | None = None, session_mode: str = "keychain_plus_tap", auto_lock_on_system_sleep: bool = True) -> dict[str, Any]`:
       - Require non-empty `master_password` (`ValueError`).
       - Discover `enc_map = self.list_encrypted_services()`, partitioning `v1_services` and `already_v2`.
       - Pre-validate decryption of every `svc` in `v1_services` using `(per_service_passwords or {}).get(svc) or default_v1_password or master_password` (immediately zeroing each temporary plaintext `bytearray`!). Record any failed services in `failed: dict[str, str]` (`"Wrong v1 password or corrupted file"` — NEVER echoing passwords).
       - If `failed` is non-empty, return `{"ok": False, "vault_id": self.load_metadata().vault_id if self.is_v2_initialized() else None, "migrated": [], "already_v2": already_v2, "failed": failed}` without initializing `vault.meta.json` or modifying any `.enc` file!
       - Otherwise, if `not self.is_v2_initialized()`, call `self.init_v2(master_password, session_mode=session_mode, auto_lock_on_system_sleep=auto_lock_on_system_sleep)`.
       - Unwrap `vmk = self.unlock_vmk_with_password(master_password)`; in `try ... finally: zero_bytes(vmk)`: load `meta = self.load_metadata()`, call `self.migrate_v1_service(svc, resolved_pw, vmk, vault_id=meta.vault_id)` for each `svc` in `v1_services`, and return `{"ok": True, "vault_id": meta.vault_id, "migrated": v1_services, "already_v2": already_v2, "failed": {}}`.

4. **Unit Tests (`tests/test_slots.py` and `tests/test_vault.py`):**
   - Use fast Argon2id parameters in v2 test fixtures (`argon2_memory_kib=8192, argon2_iterations=1, argon2_lanes=1`) while keeping at least one assertion verifying the production defaults (`65536`, `3`, `4`).
   - In `tests/test_slots.py`:
     - Test `zero_bytes` (wipes `bytearray` and `memoryview` in place, ignores `None`, raises `TypeError` on `bytes`), `disable_core_dumps`, and `secure_mkdir` / `secure_chmod_file` (POSIX `0o700`/`0o600` + mocked `os.name == "nt"` `icacls` invocation).
     - Test `VaultMetadata` & `KeySlot` JSON round-trip matching `PROGRAM.md` §2.A, `public_summary()` secret omission, rejection of metadata lacking a `"password"` slot, and `validate_slot_id`.
     - Test `create_password_slot`/`unwrap_password_slot`, `create_split_slot`/`unwrap_split_slot` (`Share_session XOR Share_tap` -> wrong `Share_session` fails, wrong `Share_tap` fails, wrong `slot_id`/`vault_id` AAD fails), `derive_ram_session_share`, and `make_vmk_check`/`verify_vmk_check`.
   - In `tests/test_vault.py`:
     - Keep all existing v1 tests untouched and passing.
     - Add `TestVaultV2Envelope`: `init_v2` (`0o600` `vault.meta.json`, `vault_version_state()` transitions `"uninitialized" -> "v1_legacy" -> "v2"`), `store_with_vmk`/`load_with_vmk` round-trip, `detect_version` (`"missing"`, `"v1"`, `"v2"`), **cross-service `.enc` file-swap rejection** (copying `svc-a.enc` to `svc-b.enc` fails `load_with_vmk("svc-b", vmk)` due to service AAD mismatch!), split-slot enrollment + VMK unlock, **mechanical rejection of revoking the last `"password"` slot**, revoking a tap slot with wrong vs. right `master_password`, `change_master_password` re-wrapping `VMK` while existing `svc.enc` remains decryptable under the new password without re-encrypting `.enc`, `sign_manifest_bytes` / `verify_manifest_bytes` tamper detection, and `migrate_v1_service` + all-or-nothing `migrate_all_v1` (single shared password, `per_service_passwords`, and pre-validation rollback when one v1 password is wrong).

## 4. Verification, Cryptographic Receipt & Issue Surfacing

- Run `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v` and confirm all tests pass with zero regressions.
- Run `pa wo verify WO-05.1` to stamp the cryptographic verification receipt and commit `WO-05.1: Platform Security Helpers, Multi-Slot Key Wrapping & Vault v2 Envelope Core`.
- If any blocker requires editing files outside `allowed_files`, stop and escalate via `pa escalate --to-pa --wo-id WO-05.1 --summary "..."`.

## Completion Report
<!-- Written by the Tier 3 Worker at task completion -->

### Summary of Changes
1. **Cross-Platform OS Security Primitives (`key_manager/platform_sec.py`):**
   - Implemented `zero_bytes` (in-place zeroing of `bytearray` and writable `memoryview`, no-op on `None`, `TypeError` on immutable `bytes` / read-only `memoryview`), `disable_core_dumps` (best-effort POSIX `RLIMIT_CORE = (0, 0)`), `_apply_windows_acl` (`icacls` user-only ACLs), `secure_mkdir` (`0o700` / `(OI)(CI)F`), `secure_chmod_file` (`0o600` / `:F`), and fsynced crash-safe `atomic_write_bytes`.
2. **Multi-Slot Key Wrapping & `vault.meta.json` Schema (`key_manager/slots.py`):**
   - Implemented `PROGRAM.md` §2.A schema models (`Argon2KdfParams`, `WrappedKeyBlob`, `KeySlot` with non-secret `public_summary()`, and `VaultMetadata` enforcing `schema_version == 2` and at least one `"password"` slot) plus `validate_slot_id`.
   - Implemented `Argon2id` password slot derivation/wrapping (`create_password_slot`, `unwrap_password_slot` with `65536 KiB / 3 iterations / 4 lanes` production defaults), split-key (`Share_session XOR Share_tap` -> `HKDF-SHA256` -> `AES-256-GCM`) hardware/biometric slot wrapping (`create_split_slot`, `unwrap_split_slot`) with slot AAD (`km:v2:slot:{vault_id}:{slot_id}`), one-way `derive_ram_session_share`, and `make_vmk_check` / `verify_vmk_check`, zeroing all mutable intermediate buffers in `finally:` blocks.
3. **Two-Tier Envelope Vault v2 Core (`key_manager/vault.py`):**
   - Upgraded `Vault` with `init_v2`, `unlock_vmk_with_password`, `unlock_vmk_with_split_slot`, `enroll_split_slot`, `revoke_slot` (mechanically rejecting revocation of the last `"password"` slot), and `change_master_password` (re-wrapping `VMK` without re-encrypting `.enc` files).
   - Implemented per-service v2 AEAD (`b"KMV2\x02"` + 12B nonce + `AES-256-GCM` under HKDF DEK `km:v2:dek:{service}` with AAD `km:v2:secret:{vault_id}:{service}`), `compute_manifest_mac` / `sign_manifest_bytes` / `verify_manifest_bytes` (`HMAC-SHA256`), `detect_version` / `list_encrypted_services` / `vault_version_state`, full v1 Fernet backward compatibility, and atomic `migrate_v1_service` / all-or-nothing `migrate_all_v1`.
4. **Unit Tests (`tests/test_slots.py`, `tests/test_vault.py`):**
   - Added 30 new unit tests across `tests/test_slots.py` and `TestVaultV2Envelope` in `tests/test_vault.py` while keeping all 294 existing tests untouched and passing.

### Verification Results
- `/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/python -m pytest -v`: **324 passed** (0 failures, 0 regressions).

### Distillation Notes
- **decisions_made:**
  - Captured `_NATIVE_PATH_CLS = type(Path("."))` at module import time in `key_manager/platform_sec.py` (`_as_path`) so `secure_mkdir`, `secure_chmod_file`, and `atomic_write_bytes` remain safe when POSIX unit tests monkeypatch `os.name = "nt"` to verify Windows `icacls` invocations (avoiding Python `pathlib.Path.__new__` dispatching to `WindowsPath` on POSIX hosts).
  - Pre-validated every legacy v1 `.enc` service password (immediately zeroing temporary plaintext `bytearray` buffers) before initializing `vault.meta.json` or writing any v2 `.enc` file in `Vault.migrate_all_v1`, guaranteeing strict all-or-nothing migration rollback.
  - Guarded `Vault.enroll_split_slot` against overwriting an existing `"password"` slot ID with a split-key tap slot in addition to blocking revocation of the last `"password"` slot in `Vault.revoke_slot` and `VaultMetadata`.
- **dead_ends:**
  - Calling `Path(path)` directly inside `platform_sec.py` while `os.name` was monkeypatched to `"nt"` on macOS triggered `NotImplementedError: cannot instantiate 'WindowsPath' on your system` in Python 3.11 `pathlib`; resolved cleanly via `_NATIVE_PATH_CLS` and scoped `monkeypatch.context()` blocks in `tests/test_slots.py`.
