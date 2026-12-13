"""Key Manager MCP (c) 2026 CB Labs
https://github.com/matthewmcneill/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: key_manager/cli.py

User-facing terminal CLI for `key-manager`. All password and secret prompts use
``getpass`` directly on the user's terminal and communicate with the running MCP server
over authenticated local IPC.

Exported API Summary:
  - build_parser, main: CLI argument parser and entrypoint.
  - cmd_init, cmd_migrate, cmd_slot, cmd_passwd, cmd_resign_manifest: Vault v2 lifecycle commands.
  - cmd_status, cmd_add, cmd_import, cmd_unlock, cmd_lock, cmd_encrypt, cmd_generate, cmd_remove: Daily credential commands.
"""

from __future__ import annotations

import argparse
import getpass
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

from key_manager.manifest import (
    AuthConfig,
    Manifest,
    ServiceConfig,
    ServiceType,
    validate_service_name,
)
from key_manager.platform_sec import zero_bytes
from key_manager.providers import (
    ProviderError,
    ProviderRegistry,
    UserCancelledError,
)
from key_manager.slots import (
    SESSION_MODES,
    SLOT_TYPE_PASSWORD,
    TAP_SLOT_TYPES,
    KeySlot,
    VaultMetadata,
    derive_ram_session_share,
    validate_slot_id,
)
from key_manager.ssh import remove_ssh_key
from key_manager.store import SocketClient, parse_duration
from key_manager.vault import Vault

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
KEY_MANAGER_DIR = Path(
    os.environ.get("KEY_MANAGER_DIR", str(Path.home() / ".key-manager"))
)
MANIFEST_PATH = KEY_MANAGER_DIR / "manifest.yaml"
VAULT_DIR = KEY_MANAGER_DIR / "vault"
SOCKET_PATH = KEY_MANAGER_DIR / "sock"

IPC_UNLOCK_TIMEOUT = 65.0
TAP_SLOT_CHOICES = ("macos_touchid", "fido2_hmac", "windows_hello")
SESSION_MODE_CHOICES = ("keychain_plus_tap", "password_session_plus_tap")


def _vault() -> Vault:
    return Vault(vault_dir=VAULT_DIR)


def _manifest() -> Manifest:
    m = Manifest(path=MANIFEST_PATH)
    m.load()
    return m


def _client() -> SocketClient:
    return SocketClient(socket_path=SOCKET_PATH)


def _provider_registry() -> ProviderRegistry:
    registry = ProviderRegistry(vault_dir=VAULT_DIR)
    registry.discover_default_providers(vault_dir=VAULT_DIR)
    return registry


def _is_headless_ssh() -> bool:
    """Return True when running inside a remote SSH session without local GUI/biometrics."""
    return bool(
        os.environ.get("SSH_CONNECTION")
        or os.environ.get("SSH_CLIENT")
        or os.environ.get("SSH_TTY")
    )


def _validate_service(service: str) -> str:
    """Validate service slug or exit with a clear CLI error."""
    try:
        return validate_service_name(service)
    except ValueError as exc:
        print(f"❌ {exc}")
        sys.exit(1)


def _parse_ttl(ttl_str: str) -> int:
    """Parse duration string or exit with a clear CLI error."""
    try:
        return parse_duration(ttl_str)
    except ValueError as exc:
        print(f"❌ {exc}")
        sys.exit(1)


def _allocate_slot_id(meta: VaultMetadata, slot_type: str) -> str:
    """Allocate a slot_id, generating unique suffixed IDs for multi-key ``fido2_hmac``."""
    base = slot_type.replace("_", "-")
    if slot_type != "fido2_hmac":
        return base
    existing = {s.slot_id for s in meta.slots}
    if base not in existing:
        return base
    counter = 2
    while f"{base}-{counter}" in existing:
        counter += 1
    return f"{base}-{counter}"


def _sign_manifest_if_present(vault: Vault, manifest: Manifest, vmk: bytearray) -> None:
    """Sign manifest.yaml with ``vmk`` if Vault v2 is initialized."""
    if vault.is_v2_initialized():
        vault.sign_manifest_bytes(manifest.canonical_bytes(), vmk)


def _acquire_verified_v2_vmk(
    vault: Vault,
    manifest: Manifest,
    *,
    reason: str,
    use_password: bool = False,
    slot_id: str | None = None,
) -> bytearray:
    """Acquire VMK and verify existing manifest_mac (exits cleanly on mismatch/missing)."""
    vmk = _acquire_cli_v2_vmk(
        vault,
        reason=reason,
        use_password=use_password,
        slot_id=slot_id,
    )
    if not vault.verify_manifest_bytes(manifest.canonical_bytes(), vmk):
        zero_bytes(vmk)
        print(
            "❌ Manifest integrity check failed (manifest_mac missing or mismatch).\n"
            "   Review ~/.key-manager/manifest.yaml and run `key-manager resign-manifest` to re-sign."
        )
        sys.exit(1)
    return vmk


def _enroll_tap_slot(
    vault: Vault,
    registry: ProviderRegistry,
    master_password: str,
    slot_type: str,
    label: str = "",
) -> KeySlot:
    """Enroll a hardware/biometric tap slot into Vault v2."""
    meta = vault.load_metadata()
    provider = registry.get_available(slot_type)
    slot_id = _allocate_slot_id(meta, slot_type)
    explicit_label = (label or "").strip()
    effective_label = explicit_label or provider.probe().label

    share_tap: bytearray | None = None
    share_sess: bytearray | None = None
    vmk: bytearray | None = None
    try:
        raw_tap, params = provider.enroll(
            meta.vault_id,
            slot_id,
            effective_label,
            f"Enroll {effective_label} for Key Manager",
        )
        share_tap = bytearray(raw_tap)
        if not explicit_label and isinstance(params, dict):
            dev_label = params.get("device_label")
            if isinstance(dev_label, str) and dev_label.strip():
                effective_label = dev_label.strip()

        if meta.session_mode == "password_session_plus_tap":
            vmk = vault.unlock_vmk_with_password(master_password)
            share_sess = derive_ram_session_share(vmk, meta.vault_id)
        else:
            share_sess = bytearray(os.urandom(32))
            provider.store_session_share(
                meta.vault_id,
                slot_id,
                bytes(share_sess),
                params,
            )

        return vault.enroll_split_slot(
            master_password,
            slot_id=slot_id,
            slot_type=slot_type,
            label=effective_label,
            share_session=share_sess,
            share_tap=share_tap,
            provider_params=params,
            session_mode=meta.session_mode,
        )
    finally:
        zero_bytes(vmk)
        zero_bytes(share_tap)
        zero_bytes(share_sess)


def _ipc_unlock(
    client: Any,
    service: str,
    ttl_str: str,
    *,
    auth_method: str,
    slot_id: str | None = None,
    password: str = "",
    allow_empty_ssh_passphrase: bool = False,
) -> dict[str, Any]:
    """Send an authenticated server-side unlock request over local IPC."""
    if hasattr(client, "timeout"):
        client.timeout = IPC_UNLOCK_TIMEOUT

    payload: dict[str, Any] = {
        "action": "unlock",
        "service": service,
        "ttl": ttl_str,
        "auth_method": auth_method,
        "slot_id": slot_id,
        "password": password,
    }
    if allow_empty_ssh_passphrase:
        payload["allow_empty_ssh_passphrase"] = True
    token_path = getattr(client, "token_path", None)
    if isinstance(token_path, Path) and token_path.is_file():
        payload["token"] = token_path.read_text(encoding="utf-8").strip()

    if hasattr(client, "unlock_credential"):
        return client.unlock_credential(
            service,
            ttl_str,
            auth_method=auth_method,
            slot_id=slot_id,
            password=password,
        )
    return client._send_request(payload)


def _prompt_new_master_password() -> str:
    """Prompt via getpass for a new Master Password and confirmation."""
    password = getpass.getpass("🔐 Set Vault v2 Master Password: ")
    if not password:
        print("❌ Master Password cannot be empty.")
        sys.exit(1)
    confirm = getpass.getpass("🔐 Confirm Master Password: ")
    if password != confirm:
        print("❌ Master Passwords do not match.")
        sys.exit(1)
    return password


# ---------------------------------------------------------------------------
# Vault v2 Commands: init, migrate, slot, passwd
# ---------------------------------------------------------------------------


def cmd_init(args: argparse.Namespace) -> None:
    """Initialize a new Vault v2 envelope (`vault.meta.json`) and optional tap slot."""
    vault = _vault()
    if vault.is_v2_initialized():
        print(f"❌ Vault v2 is already initialized at {vault.meta_path}")
        sys.exit(1)

    session_mode = getattr(args, "session_mode", "keychain_plus_tap") or "keychain_plus_tap"
    if session_mode not in SESSION_MODES:
        print(f"❌ Unsupported session_mode: {session_mode}")
        sys.exit(1)

    master_password = _prompt_new_master_password()
    try:
        meta = vault.init_v2(master_password, session_mode=session_mode)
    except (FileExistsError, ValueError) as exc:
        print(f"❌ {exc}")
        sys.exit(1)

    vmk = vault.unlock_vmk_with_password(master_password)
    try:
        manifest = _manifest()
        _sign_manifest_if_present(vault, manifest, vmk)
    finally:
        zero_bytes(vmk)

    print(f"✅ Vault v2 initialized (id={meta.vault_id}, mode={meta.session_mode})")

    enroll_type = getattr(args, "enroll", None)
    if enroll_type:
        slot_label = getattr(args, "slot_label", "") or ""
        try:
            slot = _enroll_tap_slot(
                vault, _provider_registry(), master_password, enroll_type, slot_label
            )
            print(f"✅ Enrolled tap slot '{slot.slot_id}' ({slot.label})")
        except (ProviderError, UserCancelledError, ValueError) as exc:
            print(f"❌ Failed to enroll '{enroll_type}' slot: {exc}")
            sys.exit(1)


def cmd_migrate(args: argparse.Namespace) -> None:
    """Migrate legacy v1 `.enc` secrets atomically into Vault v2."""
    vault = _vault()
    enc_map = vault.list_encrypted_services()
    v1_services = [svc for svc, ver in enc_map.items() if ver == "v1"]

    if vault.is_v2_initialized():
        master_password = getpass.getpass("🔐 Existing Vault v2 Master Password: ")
        try:
            vmk_check = vault.unlock_vmk_with_password(master_password)
            zero_bytes(vmk_check)
        except ValueError:
            print("❌ Wrong Master Password.")
            sys.exit(1)
    else:
        master_password = _prompt_new_master_password()

    if v1_services:
        print(f"🔎 Found {len(v1_services)} legacy v1 service(s): {', '.join(v1_services)}")
        shared_pw = getpass.getpass(
            "🔐 Legacy v1 password (shared; leave blank to enter per service): "
        )
        per_service_passwords: dict[str, str] = {}
        for svc in v1_services:
            if shared_pw:
                tmp_buf: bytearray | None = None
                try:
                    tmp_buf = bytearray(
                        vault.decrypt(vault._enc_path(svc).read_bytes(), shared_pw)
                    )
                    continue
                except ValueError:
                    pass
                finally:
                    zero_bytes(tmp_buf)
            svc_pw = getpass.getpass(f"🔐 Legacy v1 password for '{svc}': ")
            per_service_passwords[svc] = svc_pw

        res = vault.migrate_all_v1(
            master_password,
            default_v1_password=shared_pw,
            per_service_passwords=per_service_passwords,
        )
        if not res.get("ok"):
            print("❌ Migration failed (vault left unchanged):")
            for svc, err in res.get("failed", {}).items():
                print(f"   - {svc}: {err}")
            sys.exit(1)
        migrated = res.get("migrated", [])
        already_v2 = res.get("already_v2", [])
    else:
        if not vault.is_v2_initialized():
            vault.init_v2(master_password)
        migrated = []
        already_v2 = [svc for svc, ver in enc_map.items() if ver == "v2"]

    vmk = vault.unlock_vmk_with_password(master_password)
    try:
        manifest = _manifest()
        _sign_manifest_if_present(vault, manifest, vmk)
    finally:
        zero_bytes(vmk)

    print(
        f"✅ Migration complete: {len(migrated)} migrated to v2"
        + (f", {len(already_v2)} already v2" if already_v2 else "")
    )

    enroll_type = getattr(args, "enroll", None)
    if enroll_type:
        slot_label = getattr(args, "slot_label", "") or ""
        try:
            slot = _enroll_tap_slot(
                vault, _provider_registry(), master_password, enroll_type, slot_label
            )
            print(f"✅ Enrolled tap slot '{slot.slot_id}' ({slot.label})")
        except (ProviderError, UserCancelledError, ValueError) as exc:
            print(f"❌ Failed to enroll '{enroll_type}' slot: {exc}")
            sys.exit(1)


def cmd_slot(args: argparse.Namespace) -> None:
    """Manage Vault v2 key slots (`list`, `add`, `remove`)."""
    action = getattr(args, "slot_action", None)
    if action == "list":
        _cmd_slot_list()
    elif action == "add":
        _cmd_slot_add(args)
    elif action == "remove":
        _cmd_slot_remove(args)
    else:
        print("❌ Specify a slot action: list, add, or remove")
        sys.exit(1)


def _cmd_slot_list() -> None:
    vault = _vault()
    registry = _provider_registry()
    state = vault.vault_version_state()

    print()
    if state == "v2":
        meta = vault.load_metadata()
        print(f"  Vault: v2 (id={meta.vault_id}, session_mode={meta.session_mode})")
        print()
        print(f"  {'Slot ID':<20} {'Type':<16} {'Label':<28} Created")
        print(f"  {'─' * 20} {'─' * 16} {'─' * 28} {'─' * 25}")
        for slot in meta.slots:
            dev_label = slot.provider_params.get("device_label")
            display_label = slot.label
            if (
                isinstance(dev_label, str)
                and dev_label.strip()
                and dev_label.strip() != slot.label
            ):
                display_label = f"{slot.label} [{dev_label.strip()}]"
            print(
                f"  {slot.slot_id:<20} {slot.slot_type:<16} "
                f"{display_label:<28} {slot.created_at}"
            )
    elif state == "v1_legacy":
        print("  Vault: Legacy v1 (run `key-manager migrate` to upgrade to Vault v2)")
    else:
        print("  Vault: Uninitialized (run `key-manager init` to initialize Vault v2)")

    print()
    print("  Available Unlock Providers:")
    statuses = registry.probe_all()
    if not statuses:
        print("    (no hardware/biometric providers registered on this platform)")
    else:
        for st in statuses:
            icon = "🟢" if st.available else "⚪"
            detail = f" — {st.detail}" if st.detail else ""
            print(f"    {icon} {st.label} ({st.slot_type}){detail}")
    print()


def _cmd_slot_add(args: argparse.Namespace) -> None:
    vault = _vault()
    if not vault.is_v2_initialized():
        print("❌ Vault v2 is not initialized. Run `key-manager init` first.")
        sys.exit(1)

    slot_type = args.slot_type
    if slot_type not in TAP_SLOT_TYPES:
        print(f"❌ Unsupported slot type: '{slot_type}'")
        sys.exit(1)

    master_password = getpass.getpass("🔐 Vault v2 Master Password: ")
    try:
        vmk_check = vault.unlock_vmk_with_password(master_password)
        zero_bytes(vmk_check)
    except ValueError:
        print("❌ Wrong Master Password.")
        sys.exit(1)

    try:
        slot = _enroll_tap_slot(
            vault,
            _provider_registry(),
            master_password,
            slot_type,
            getattr(args, "label", "") or "",
        )
    except (ProviderError, UserCancelledError, ValueError) as exc:
        print(f"❌ Failed to enroll slot: {exc}")
        sys.exit(1)

    print(f"✅ Enrolled slot '{slot.slot_id}' ({slot.slot_type}: {slot.label})")


def _cmd_slot_remove(args: argparse.Namespace) -> None:
    vault = _vault()
    if not vault.is_v2_initialized():
        print("❌ Vault v2 is not initialized.")
        sys.exit(1)

    slot_id = args.slot_id
    try:
        validate_slot_id(slot_id)
    except ValueError as exc:
        print(f"❌ {exc}")
        sys.exit(1)

    meta = vault.load_metadata()
    try:
        target = meta.get_slot(slot_id)
    except KeyError:
        print(f"❌ Slot '{slot_id}' not found.")
        sys.exit(1)

    if target.slot_type == SLOT_TYPE_PASSWORD and len(meta.password_slots()) <= 1:
        print("❌ Cannot remove the last 'password' slot (Master Password fallback is required).")
        sys.exit(1)

    master_password = getpass.getpass("🔐 Vault v2 Master Password: ")
    try:
        removed = vault.revoke_slot(slot_id, master_password)
    except (KeyError, ValueError) as exc:
        print(f"❌ {exc}")
        sys.exit(1)

    if removed.slot_type in TAP_SLOT_TYPES:
        try:
            provider = _provider_registry().get(removed.slot_type)
            provider.revoke(meta.vault_id, removed.slot_id, removed.provider_params)
        except Exception:
            pass

    print(f"✅ Removed slot '{removed.slot_id}' ({removed.slot_type})")


def cmd_passwd(args: argparse.Namespace) -> None:
    """Rotate the Vault v2 Master Password without re-encrypting service `.enc` files."""
    del args
    vault = _vault()
    if not vault.is_v2_initialized():
        print("❌ Vault v2 is not initialized. Run `key-manager init` first.")
        sys.exit(1)

    current_pw = getpass.getpass("🔐 Current Master Password: ")
    new_pw = getpass.getpass("🔐 New Master Password: ")
    if not new_pw:
        print("❌ New Master Password cannot be empty.")
        sys.exit(1)
    confirm_pw = getpass.getpass("🔐 Confirm New Master Password: ")
    if new_pw != confirm_pw:
        print("❌ New Master Passwords do not match.")
        sys.exit(1)

    try:
        vault.change_master_password(current_pw, new_pw)
    except (KeyError, ValueError) as exc:
        print(f"❌ {exc}")
        sys.exit(1)

    print("✅ Master Password rotated (service .enc files were not re-encrypted).")


# ---------------------------------------------------------------------------
# Existing Commands (Upgraded for Vault v2)
# ---------------------------------------------------------------------------


def cmd_unlock(args: argparse.Namespace) -> None:
    """Unlock a credential — decrypt and load into the running server."""
    service = _validate_service(args.service)
    ttl_str = args.ttl or "4h"
    ttl_seconds = _parse_ttl(ttl_str)
    use_password = bool(getattr(args, "password", False))
    slot_id = getattr(args, "slot", None)
    if slot_id is not None:
        try:
            validate_slot_id(slot_id)
        except ValueError as exc:
            print(f"❌ {exc}")
            sys.exit(1)

    manifest = _manifest()
    try:
        svc = manifest.get_service(service)
    except KeyError:
        print(f"❌ Unknown service: '{service}'")
        print(f"   Available: {', '.join(s.name for s in manifest.list_services())}")
        sys.exit(1)

    vault = _vault()
    is_v2_file = vault.is_v2_initialized() and vault.detect_version(svc.name) == "v2"

    # Handle different credential types
    if svc.type == ServiceType.OAUTH:
        _unlock_oauth(svc, ttl_seconds)
    elif svc.type == ServiceType.SSH and not is_v2_file:
        _unlock_ssh(svc, ttl_seconds, ttl_str)
    elif is_v2_file:
        _unlock_v2_service(
            svc,
            ttl_seconds,
            ttl_str,
            use_password=use_password,
            slot_id=slot_id,
        )
    else:
        _unlock_secret(svc, ttl_seconds, ttl_str)


def _unlock_v2_service(
    svc: ServiceConfig,
    ttl_seconds: int,
    ttl_str: str,
    *,
    use_password: bool = False,
    slot_id: str | None = None,
) -> None:
    """Unlock a Vault v2 service via server-side IPC tap or Master Password fallback."""
    vault = _vault()
    client = _client()

    if not client.ping():
        print("⚠️  Key-manager MCP server is not running.")
        print("   Start the MCP server first, then try again.")
        sys.exit(1)

    meta = vault.load_metadata()
    try_tap = (
        not use_password
        and (slot_id is not None or (bool(meta.tap_slots()) and not _is_headless_ssh()))
    )

    if try_tap:
        resp = _ipc_unlock(
            client,
            svc.name,
            ttl_str,
            auth_method="tap",
            slot_id=slot_id,
        )
        if resp.get("ok"):
            print(f"✅ {svc.name} unlocked (expires in {ttl_str})")
            return

        err_msg = str(resp.get("error", ""))
        if resp.get("retry_after_seconds"):
            print(f"❌ {err_msg}")
            sys.exit(1)

        if resp.get("cancelled"):
            print("ℹ️  Tap cancelled; falling back to Master Password.")
        elif resp.get("session_sealed"):
            print("ℹ️  Vault session is sealed; falling back to Master Password.")
        else:
            print(f"ℹ️  Tap unlock unavailable ({err_msg}); falling back to Master Password.")

    password = getpass.getpass(f"🔐 Master Password for '{svc.name}': ")
    if not password:
        print("❌ Empty password. Aborting.")
        sys.exit(1)

    resp = _ipc_unlock(
        client,
        svc.name,
        ttl_str,
        auth_method="password",
        password=password,
    )
    if resp.get("ok"):
        print(f"✅ {svc.name} unlocked (expires in {ttl_str})")
        return

    # Graceful fallback if connected to an older IPC server without "unlock" action
    if "Unknown action: unlock" in str(resp.get("error", "")) and svc.type == ServiceType.SECRET:
        try:
            pt_buf = bytearray(vault.load(svc.name, password))
        except ValueError:
            print("❌ Wrong Master Password.")
            sys.exit(1)
        try:
            fallback_resp = client.load_credential(svc.name, pt_buf, ttl_seconds)
        finally:
            zero_bytes(pt_buf)
        if fallback_resp.get("ok"):
            print(f"✅ {svc.name} unlocked (expires in {ttl_str})")
            return
        print(f"❌ Failed to load credential: {fallback_resp.get('error', 'unknown error')}")
        sys.exit(1)

    print(f"❌ {resp.get('error', 'Unlock failed')}")
    sys.exit(1)


def _unlock_secret(svc: ServiceConfig, ttl_seconds: int, ttl_str: str) -> None:
    """Unlock a legacy v1 secret-type credential from the vault."""
    vault = _vault()
    client = _client()

    if not vault.exists(svc.name):
        print(f"❌ No encrypted credential found for '{svc.name}'")
        print(f"   Run: key-manager import {svc.name}")
        sys.exit(1)

    # Prompt for password
    password = getpass.getpass(f"🔐 Password for '{svc.name}': ")

    try:
        pt_buf = bytearray(vault.load(svc.name, password))
    except ValueError:
        print("❌ Wrong password.")
        sys.exit(1)

    try:
        # Send to the running MCP server
        if not client.ping():
            print("⚠️  Key-manager MCP server is not running.")
            print("   The credential was decrypted but can't be loaded into the server.")
            print("   Start the MCP server first, then try again.")
            sys.exit(1)

        resp = client.load_credential(svc.name, pt_buf, ttl_seconds)
    finally:
        zero_bytes(pt_buf)

    if resp.get("ok"):
        print(f"✅ {svc.name} unlocked (expires in {ttl_str})")
    else:
        print(f"❌ Failed to load credential: {resp.get('error', 'unknown error')}")
        sys.exit(1)


def _unlock_ssh(svc: ServiceConfig, ttl_seconds: int, ttl_str: str) -> None:
    """Unlock a linked SSH key into the isolated PrivateSshAgent via authenticated IPC."""
    del ttl_seconds
    key_path = Path(svc.key_path).expanduser()

    if not key_path.exists():
        print(f"❌ SSH key not found: {key_path}")
        print(f"   Generate it with: ssh-keygen -t ed25519 -f {key_path}")
        sys.exit(1)

    client = _client()
    if not client.ping():
        print("⚠️  Key-manager MCP server is not running.")
        print("   Start the MCP server first, then try again.")
        sys.exit(1)

    passphrase = getpass.getpass(
        f"🔐 SSH passphrase for '{svc.name}' (leave blank if unprotected): "
    )
    resp = _ipc_unlock(
        client,
        svc.name,
        ttl_str,
        auth_method="password",
        password=passphrase,
        allow_empty_ssh_passphrase=True,
    )
    if resp.get("ok"):
        print(f"✅ {svc.name} unlocked in isolated PrivateSshAgent (expires in {ttl_str})")
    else:
        print(f"❌ {resp.get('error', 'Failed to load SSH key into PrivateSshAgent.')}")
        sys.exit(1)


def _unlock_oauth(svc: ServiceConfig, ttl_seconds: int) -> None:
    """Unlock an OAuth credential by running the external auth command."""
    if svc.unlock_command:
        print(f"🔐 Running: {svc.unlock_command}")
        result = subprocess.run(svc.unlock_command, shell=True)
        if result.returncode == 0:
            # Notify MCP server
            client = _client()
            if client.ping():
                client.load_credential(svc.name, b"__oauth__", ttl_seconds)
            print(f"✅ {svc.name} authenticated")
        else:
            print(f"❌ OAuth command failed (exit code {result.returncode})")
            sys.exit(1)
    else:
        print(f"❌ No unlock_command configured for OAuth service '{svc.name}'")
        sys.exit(1)


def cmd_lock(args: argparse.Namespace) -> None:
    """Lock a credential — remove from memory."""
    service: str | None = None
    if not args.all:
        if not args.service:
            print("❌ Specify a service name or use --all")
            sys.exit(1)
        service = _validate_service(args.service)

    client = _client()

    if not client.ping():
        print("⚠️  Key-manager MCP server is not running.")
        sys.exit(1)

    if args.all:
        manifest = _manifest()
        resp = client.unload_all()
        if resp.get("ok"):
            for svc in manifest.list_services():
                if svc.type == ServiceType.SSH and svc.key_path:
                    remove_ssh_key(svc.key_path)
            print(f"🔒 All credentials locked ({resp.get('count', 0)} removed)")
        else:
            print(f"❌ {resp.get('error', 'unknown error')}")
    else:
        assert service is not None
        resp = client.unload_credential(service)
        if resp.get("ok"):
            manifest = _manifest()
            if service in manifest:
                svc = manifest.get_service(service)
                if svc.type == ServiceType.SSH and svc.key_path:
                    remove_ssh_key(svc.key_path)
            if resp.get("removed"):
                print(f"🔒 {service} locked")
            else:
                print(f"ℹ️  {service} was not unlocked")
        else:
            print(f"❌ {resp.get('error', 'unknown error')}")


def cmd_status(args: argparse.Namespace) -> None:
    """Show Vault security summary and status of all credential services."""
    del args
    manifest = _manifest()
    vault = _vault()
    client = _client()

    server_running = client.ping()
    server_status = {}
    if server_running:
        resp = client.status()
        if resp.get("ok"):
            for cred in resp.get("credentials", []):
                server_status[cred["service"]] = cred

    vault_state = vault.vault_version_state()
    server_label = "running" if server_running else "stopped"
    if vault_state == "v2":
        meta = vault.load_metadata()
        vault_summary = (
            f"Vault v2 ({len(meta.slots)} slot(s), mode={meta.session_mode}) | "
            f"MCP server: {server_label}"
        )
    elif vault_state == "v1_legacy":
        vault_summary = f"Legacy v1 | MCP server: {server_label}"
    else:
        vault_summary = f"Uninitialized | MCP server: {server_label}"

    print()
    print(f"  🔐 {vault_summary}")

    if not manifest.list_services():
        print("  ℹ️  No services configured.")
        print("     Run: key-manager add <service-name> --type secret")
        print()
        return

    # Header
    print()
    print(f"  {'Service':<20} {'Type':<8} {'Status':<12} {'TTL':<15} Description")
    print(f"  {'─' * 20} {'─' * 8} {'─' * 12} {'─' * 15} {'─' * 30}")

    for svc in manifest.list_services():
        status_info = server_status.get(svc.name)
        if status_info:
            status = "🟢 open"
            ttl = status_info.get("ttl_remaining", "")
        else:
            status = "🔴 locked"
            ttl = "—"

        print(f"  {svc.name:<20} {svc.type.value:<8} {status:<12} {ttl:<15} {svc.description}")

    print()
    if not server_running:
        print("  ⚠️  MCP server is not running. Status may be incomplete.")
        print()


def cmd_add(args: argparse.Namespace) -> None:
    """Add a new service to the manifest."""
    name = _validate_service(args.service)
    if args.ttl is not None:
        _parse_ttl(args.ttl)

    use_password = bool(getattr(args, "password", False))
    slot_id = getattr(args, "slot", None)
    if slot_id is not None:
        try:
            validate_slot_id(slot_id)
        except ValueError as exc:
            print(f"❌ {exc}")
            sys.exit(1)

    manifest = _manifest()
    vault = _vault()
    force = bool(getattr(args, "force", False))
    if (name in manifest or vault.exists(name)) and not force:
        print(f"❌ Service '{name}' already exists. Pass --force to replace it.")
        sys.exit(1)

    svc_type = ServiceType(args.type)
    allowed_commands = list(getattr(args, "allow_cmd", None) or [])
    allow_shell_flag = getattr(args, "allow_shell", False)
    allow_shell: bool | None = True if allow_shell_flag else None
    lock_on_sleep = bool(getattr(args, "lock_on_sleep", False))
    confirm_each_use = bool(getattr(args, "confirm_each_use", False))

    try:
        config = ServiceConfig(
            name=name,
            type=svc_type,
            description=args.description or "",
            default_ttl=args.ttl or "4h",
            allowed_commands=allowed_commands,
            allow_shell=allow_shell,
            lock_on_sleep=lock_on_sleep,
            confirm_each_use=confirm_each_use,
        )
    except ValueError as exc:
        print(f"❌ {exc}")
        sys.exit(1)

    if svc_type == ServiceType.SECRET:
        if args.env_var:
            try:
                from key_manager.manifest import validate_env_var_name

                validate_env_var_name(args.env_var)
            except ValueError as exc:
                print(f"❌ {exc}")
                sys.exit(1)
            config.env_var = args.env_var
        if args.base_url:
            config.auth = AuthConfig(
                base_url=args.base_url,
                header=args.auth_header or "Authorization",
                prefix=args.auth_prefix if args.auth_prefix is not None else "Bearer ",
            )
        config.vault_file = f"{name}.enc"

    elif svc_type == ServiceType.SSH:
        if args.link:
            config.key_path = args.link
        if args.ssh_host:
            config.ssh_host = args.ssh_host

    elif svc_type == ServiceType.OAUTH:
        if args.unlock_command:
            config.unlock_command = args.unlock_command

    if vault.is_v2_initialized():
        vmk = _acquire_verified_v2_vmk(
            vault,
            manifest,
            reason=f"Add service '{name}' to manifest",
            use_password=use_password,
            slot_id=slot_id,
        )
        try:
            manifest.add_service(config)
            manifest.save()
            vault.sign_manifest_bytes(manifest.canonical_bytes(), vmk)
        finally:
            zero_bytes(vmk)
    else:
        manifest.add_service(config)
        manifest.save()
    print(f"✅ Service '{name}' added to manifest")


def _acquire_cli_v2_vmk(
    vault: Vault,
    *,
    reason: str,
    use_password: bool = False,
    slot_id: str | None = None,
) -> bytearray:
    """Acquire an ephemeral VMK locally in CLI via tap slot or Master Password."""
    meta = vault.load_metadata()
    try_tap = (
        not use_password
        and meta.session_mode == "keychain_plus_tap"
        and (slot_id is not None or (bool(meta.tap_slots()) and not _is_headless_ssh()))
    )

    if try_tap:
        registry = _provider_registry()
        share_session: bytearray | None = None
        share_tap: bytearray | None = None
        try:
            matched_slot, raw_tap = registry.request_auto_tap_share(
                meta.vault_id,
                meta,
                reason,
                slot_id=slot_id,
            )
            share_tap = bytearray(raw_tap)
            provider = registry.get(matched_slot.slot_type)
            share_session = bytearray(
                provider.load_session_share(
                    meta.vault_id,
                    matched_slot.slot_id,
                    matched_slot.provider_params,
                )
            )
            return vault.unlock_vmk_with_split_slot(
                matched_slot.slot_id, share_session, share_tap
            )
        except UserCancelledError:
            print("ℹ️  Tap cancelled; falling back to Master Password.")
        except (ProviderError, ValueError, KeyError) as exc:
            print(f"ℹ️  Tap unavailable ({exc}); falling back to Master Password.")
        finally:
            zero_bytes(share_session)
            zero_bytes(share_tap)

    master_pw = getpass.getpass("🔐 Vault v2 Master Password: ")
    if not master_pw:
        print("❌ Empty Master Password. Aborting.")
        sys.exit(1)
    try:
        return vault.unlock_vmk_with_password(master_pw)
    except ValueError:
        print("❌ Wrong Master Password.")
        sys.exit(1)


def cmd_import(args: argparse.Namespace) -> None:
    """Import a plaintext secret into the encrypted vault."""
    service = _validate_service(args.service)
    use_password = bool(getattr(args, "password", False))
    slot_id = getattr(args, "slot", None)
    if slot_id is not None:
        try:
            validate_slot_id(slot_id)
        except ValueError as exc:
            print(f"❌ {exc}")
            sys.exit(1)

    manifest = _manifest()
    vault = _vault()

    # Check if service exists in manifest, if not prompt to add
    if service not in manifest:
        print(f"⚠️  Service '{service}' is not in the manifest.")
        print(f"   Add it first with: key-manager add {service} --type secret")
        sys.exit(1)

    svc = manifest.get_service(service)
    if svc.type != ServiceType.SECRET:
        print(f"❌ Service '{service}' is type '{svc.type.value}', not 'secret'.")
        print("   Only secret-type credentials are stored in the vault.")
        sys.exit(1)

    # Get the secret value
    secret = getpass.getpass(f"📝 Paste the secret for '{service}' (input hidden): ")
    if not secret:
        print("❌ Empty secret. Aborting.")
        sys.exit(1)

    secret_buf = bytearray(secret.encode("utf-8"))
    try:
        if vault.is_v2_initialized():
            vmk = _acquire_cli_v2_vmk(
                vault,
                reason=f"Import secret for '{service}'",
                use_password=use_password,
                slot_id=slot_id,
            )
            try:
                meta = vault.load_metadata()
                path = vault.store_with_vmk(service, secret_buf, vmk, meta.vault_id)
                if not svc.vault_file:
                    svc.vault_file = f"{service}.enc"
                    manifest.save()
                _sign_manifest_if_present(vault, manifest, vmk)
            finally:
                zero_bytes(vmk)
        else:
            # Legacy v1 per-file encryption password + confirm
            password = getpass.getpass(f"🔐 Set a password to encrypt '{service}': ")
            password_confirm = getpass.getpass("🔐 Confirm password: ")

            if password != password_confirm:
                print("❌ Passwords don't match.")
                sys.exit(1)

            if not password:
                print("❌ Empty password. Aborting.")
                sys.exit(1)

            path = vault.store(service, bytes(secret_buf), password)
            if not svc.vault_file:
                svc.vault_file = f"{service}.enc"
                manifest.save()
    finally:
        zero_bytes(secret_buf)

    print(f"✅ {service} encrypted and stored in vault")
    print(f"   File: {path}")


def cmd_encrypt(args: argparse.Namespace) -> None:
    """Encrypt an existing unprotected SSH key."""
    service = _validate_service(args.service)
    manifest = _manifest()

    try:
        svc = manifest.get_service(service)
    except KeyError:
        print(f"❌ Unknown service: '{service}'")
        sys.exit(1)

    if svc.type != ServiceType.SSH:
        print(f"❌ Service '{service}' is not an SSH key.")
        sys.exit(1)

    key_path = Path(svc.key_path).expanduser()
    if not key_path.exists():
        print(f"❌ Key file not found: {key_path}")
        sys.exit(1)

    # Check if key is already encrypted
    key_content = key_path.read_text()
    if "ENCRYPTED" in key_content:
        print(f"ℹ️  Key at {key_path} appears to already be encrypted.")
        return

    print(f"⚠️  Key at {key_path} is currently UNPROTECTED")

    # Use ssh-keygen to add a passphrase
    result = subprocess.run(
        ["ssh-keygen", "-p", "-f", str(key_path)],
    )

    if result.returncode == 0:
        print(f"✅ Key encrypted: {key_path}")
    else:
        print("❌ Failed to encrypt key.")
        sys.exit(1)


def cmd_generate(args: argparse.Namespace) -> None:
    """Generate a new SSH key pair."""
    service = _validate_service(args.service)
    if args.ttl is not None:
        _parse_ttl(args.ttl)

    use_password = bool(getattr(args, "password", False))
    slot_id = getattr(args, "slot", None)
    if slot_id is not None:
        try:
            validate_slot_id(slot_id)
        except ValueError as exc:
            print(f"❌ {exc}")
            sys.exit(1)

    manifest = _manifest()
    vault = _vault()
    algorithm = args.algorithm or "ed25519"
    key_path = (
        Path(args.path).expanduser()
        if args.path
        else Path.home() / ".ssh" / f"{service}_ed25519"
    )

    if key_path.exists():
        print(f"❌ Key already exists: {key_path}")
        print("   Remove it first or choose a different path.")
        sys.exit(1)

    vmk: bytearray | None = None
    if vault.is_v2_initialized():
        vmk = _acquire_verified_v2_vmk(
            vault,
            manifest,
            reason=f"Register generated SSH service '{service}'",
            use_password=use_password,
            slot_id=slot_id,
        )

    try:
        print(f"🔑 Generating {algorithm} key pair...")
        result = subprocess.run(
            ["ssh-keygen", "-t", algorithm, "-f", str(key_path), "-C", f"key-manager:{service}"],
        )

        if result.returncode != 0:
            print("❌ Key generation failed.")
            sys.exit(1)

        config = ServiceConfig(
            name=service,
            type=ServiceType.SSH,
            description=args.description or f"SSH key ({algorithm})",
            key_path=str(key_path),
            ssh_host=args.ssh_host or "",
            default_ttl=args.ttl or "4h",
        )
        manifest.add_service(config)
        manifest.save()
        if vmk is not None:
            vault.sign_manifest_bytes(manifest.canonical_bytes(), vmk)
    finally:
        zero_bytes(vmk)

    print("✅ Key pair generated:")
    print(f"   Private: {key_path}")
    print(f"   Public:  {key_path}.pub")
    print(f"   Added to manifest as '{service}'")


def cmd_remove(args: argparse.Namespace) -> None:
    """Remove a service from the manifest."""
    service = _validate_service(args.service)
    use_password = bool(getattr(args, "password", False))
    slot_id = getattr(args, "slot", None)
    if slot_id is not None:
        try:
            validate_slot_id(slot_id)
        except ValueError as exc:
            print(f"❌ {exc}")
            sys.exit(1)

    manifest = _manifest()
    vault = _vault()

    if service not in manifest:
        print(f"❌ Unknown service: '{service}'")
        sys.exit(1)

    if vault.is_v2_initialized():
        vmk = _acquire_verified_v2_vmk(
            vault,
            manifest,
            reason=f"Remove service '{service}' from manifest",
            use_password=use_password,
            slot_id=slot_id,
        )
        try:
            svc = manifest.remove_service(service)
            manifest.save()
            vault.sign_manifest_bytes(manifest.canonical_bytes(), vmk)
        finally:
            zero_bytes(vmk)
    else:
        svc = manifest.remove_service(service)
        manifest.save()
    print(f"✅ Service '{service}' removed from manifest")

    # Offer to delete vault file
    if svc.vault_file:
        vault_path = VAULT_DIR / svc.vault_file
        if vault_path.exists():
            print(f"   ℹ️  Encrypted vault file still exists: {vault_path}")
            print("   Delete it manually if you no longer need it.")

    # Note: linked key files are never deleted
    if svc.key_path:
        print(f"   ℹ️  SSH key file NOT deleted: {svc.key_path}")


def cmd_resign_manifest(args: argparse.Namespace) -> None:
    """Verify Master Password and re-sign manifest.yaml with HMAC-SHA256."""
    del args
    vault = _vault()
    if not vault.is_v2_initialized():
        print("❌ Vault v2 is not initialized.")
        sys.exit(1)

    manifest = _manifest()
    print(f"🔎 Manifest services ({len(manifest)}): {', '.join(s.name for s in manifest.list_services()) or '(none)'}")
    master_pw = getpass.getpass("🔐 Vault v2 Master Password to sign manifest.yaml: ")
    if not master_pw:
        print("❌ Empty Master Password. Aborting.")
        sys.exit(1)

    try:
        vmk = vault.unlock_vmk_with_password(master_pw)
    except ValueError:
        print("❌ Wrong Master Password.")
        sys.exit(1)

    try:
        mac = vault.sign_manifest_bytes(manifest.canonical_bytes(), vmk)
    finally:
        zero_bytes(vmk)

    print(f"✅ Signed manifest.yaml (manifest_mac={mac[:16]}...)")


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="key-manager",
        description="Credential vault and door manager for AI agents",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # init
    p_init = subparsers.add_parser("init", help="Initialize Vault v2 envelope encryption")
    p_init.add_argument(
        "--session-mode",
        choices=SESSION_MODE_CHOICES,
        default="keychain_plus_tap",
        help="Split-key session mode (default: keychain_plus_tap)",
    )
    p_init.add_argument(
        "--enroll",
        choices=TAP_SLOT_CHOICES,
        default=None,
        help="Optionally enroll an immediate biometric/hardware tap slot",
    )
    p_init.add_argument(
        "--slot-label",
        default="",
        help="Custom label for the enrolled tap slot",
    )

    # migrate
    p_migrate = subparsers.add_parser(
        "migrate", help="Migrate legacy v1 .enc secrets into Vault v2"
    )
    p_migrate.add_argument(
        "--enroll",
        choices=TAP_SLOT_CHOICES,
        default=None,
        help="Optionally enroll a biometric/hardware tap slot after migration",
    )
    p_migrate.add_argument(
        "--slot-label",
        default="",
        help="Custom label for the enrolled tap slot",
    )

    # slot
    p_slot = subparsers.add_parser("slot", help="Manage Vault v2 unlock key slots")
    slot_sub = p_slot.add_subparsers(dest="slot_action", help="Slot operations")
    slot_sub.add_parser("list", help="List enrolled key slots and available providers")
    p_slot_add = slot_sub.add_parser("add", help="Enroll a new hardware/biometric tap slot")
    p_slot_add.add_argument(
        "slot_type",
        choices=TAP_SLOT_CHOICES,
        help="Tap slot provider type",
    )
    p_slot_add.add_argument("--label", default="", help="Custom display label for the slot")
    p_slot_rm = slot_sub.add_parser("remove", help="Revoke a non-last key slot")
    p_slot_rm.add_argument("slot_id", help="Slot ID to remove")

    # passwd
    subparsers.add_parser(
        "passwd", help="Rotate Vault v2 Master Password without re-encrypting secrets"
    )

    # unlock
    p_unlock = subparsers.add_parser("unlock", help="Unlock a credential service")
    p_unlock.add_argument("service", help="Service name")
    p_unlock.add_argument("ttl", nargs="?", default="4h", help="Time-to-live (default: 4h)")
    p_unlock.add_argument(
        "--password",
        action="store_true",
        help="Force interactive Master Password prompt instead of tap unlock",
    )
    p_unlock.add_argument(
        "--slot",
        default=None,
        help="Explicit tap slot ID to use for Vault v2 unlock",
    )

    # lock
    p_lock = subparsers.add_parser("lock", help="Lock a credential (remove from memory)")
    p_lock.add_argument("service", nargs="?", help="Service name")
    p_lock.add_argument("--all", action="store_true", help="Lock all services")

    # status
    subparsers.add_parser("status", help="Show status of all services")

    # add
    p_add = subparsers.add_parser("add", help="Add a new service")
    p_add.add_argument("service", help="Service name")
    p_add.add_argument(
        "--type",
        required=True,
        choices=["secret", "ssh", "oauth"],
        help="Credential type",
    )
    p_add.add_argument("--description", help="Human-readable description")
    p_add.add_argument("--ttl", help="Default TTL (e.g. 4h, 30m)")
    p_add.add_argument("--env-var", help="Env var name for run_with_credential")
    p_add.add_argument("--base-url", help="Base URL for authenticated_request")
    p_add.add_argument("--auth-header", help="Auth header name (default: Authorization)")
    p_add.add_argument("--auth-prefix", help="Auth header prefix (default: 'Bearer ')")
    p_add.add_argument("--link", help="Path to existing key file (SSH)")
    p_add.add_argument("--ssh-host", help="SSH host alias")
    p_add.add_argument("--unlock-command", help="External auth command (OAuth)")
    p_add.add_argument(
        "--lock-on-sleep",
        action="store_true",
        help="Auto-lock this service when the host sleeps",
    )
    p_add.add_argument(
        "--confirm-each-use",
        action="store_true",
        help="Require a live tap confirmation before every proxy invocation",
    )
    p_add.add_argument(
        "--allow-cmd",
        action="append",
        default=None,
        help="Restrict run_with_credential to an allowlisted executable (repeatable)",
    )
    p_add.add_argument(
        "--allow-shell",
        action="store_true",
        help="Opt into unrestricted shell=True execution for run_with_credential (weakens isolation)",
    )
    p_add.add_argument(
        "--force",
        action="store_true",
        help="Overwrite an existing service entry in manifest.yaml",
    )
    p_add.add_argument(
        "--password",
        action="store_true",
        help="Use Master Password instead of tap slot to sign manifest on Vault v2",
    )
    p_add.add_argument(
        "--slot",
        default=None,
        help="Explicit tap slot ID to use when signing manifest on Vault v2",
    )

    # import
    p_import = subparsers.add_parser("import", help="Import a secret into the vault")
    p_import.add_argument("service", help="Service name")
    p_import.add_argument(
        "--password",
        action="store_true",
        help="Use Master Password instead of tap slot on Vault v2",
    )
    p_import.add_argument(
        "--slot",
        default=None,
        help="Explicit tap slot ID to use when encrypting on Vault v2",
    )

    # encrypt
    p_encrypt = subparsers.add_parser("encrypt", help="Encrypt an unprotected SSH key")
    p_encrypt.add_argument("service", help="Service name")

    # generate
    p_gen = subparsers.add_parser("generate", help="Generate a new SSH key pair")
    p_gen.add_argument("service", help="Service name")
    p_gen.add_argument(
        "--algorithm",
        choices=["ed25519", "rsa"],
        default="ed25519",
        help="Key algorithm (default: ed25519)",
    )
    p_gen.add_argument("--path", help="Key file path (default: ~/.ssh/<service>_ed25519)")
    p_gen.add_argument("--ssh-host", help="SSH host alias")
    p_gen.add_argument("--description", help="Human-readable description")
    p_gen.add_argument("--ttl", help="Default TTL (e.g. 4h)")
    p_gen.add_argument(
        "--password",
        action="store_true",
        help="Use Master Password instead of tap slot to sign manifest on Vault v2",
    )
    p_gen.add_argument(
        "--slot",
        default=None,
        help="Explicit tap slot ID to use when signing manifest on Vault v2",
    )

    # remove
    p_remove = subparsers.add_parser("remove", help="Remove a service from the manifest")
    p_remove.add_argument("service", help="Service name")
    p_remove.add_argument(
        "--password",
        action="store_true",
        help="Use Master Password instead of tap slot to sign manifest on Vault v2",
    )
    p_remove.add_argument(
        "--slot",
        default=None,
        help="Explicit tap slot ID to use when signing manifest on Vault v2",
    )

    # resign-manifest
    subparsers.add_parser(
        "resign-manifest",
        help="Re-sign manifest.yaml with Master Password after manual editing",
    )

    return parser


def main() -> None:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    commands = {
        "init": cmd_init,
        "migrate": cmd_migrate,
        "slot": cmd_slot,
        "passwd": cmd_passwd,
        "unlock": cmd_unlock,
        "lock": cmd_lock,
        "status": cmd_status,
        "add": cmd_add,
        "import": cmd_import,
        "encrypt": cmd_encrypt,
        "generate": cmd_generate,
        "remove": cmd_remove,
        "resign-manifest": cmd_resign_manifest,
    }

    cmd_fn = commands.get(args.command)
    if cmd_fn:
        cmd_fn(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
