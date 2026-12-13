"""Key Manager MCP (c) 2026 CB Labs
https://github.com/cblabs-org/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: key_manager/server.py

MCP server for Key Manager providing model-facing credential discovery and
zero-leakage proxy execution tools, capability-gated ``km_app_*`` tools, and
``ui://`` HTML resource handlers for interactive Vault Console and unlock cards.

Exported API Summary:
  - mcp, list_credentials, credential_status, request_unlock, open_vault: Core MCP discovery/UI tools.
  - authenticated_request, run_with_credential, ssh_command: Proxy execution tools.
  - km_app_state, km_app_unlock, km_app_lock, km_app_add_service, km_app_import_secret, km_app_remove_service, km_app_resign_manifest, km_app_vault_init, km_app_vault_migrate, km_app_vault_session, km_app_slot_enroll, km_app_slot_revoke, km_app_change_master_password: App-only tools.
"""

from __future__ import annotations

import asyncio
import base64
import hmac
import json
import logging
import os
from pathlib import Path
import posixpath
import re
import shlex
import shutil
import stat
import subprocess
import tempfile
from typing import Any
import urllib.parse
from urllib.parse import urlparse

import httpx

try:
    from mcp.server.fastmcp import Context, FastMCP as MCPServer
except ModuleNotFoundError:
    from mcp.server.mcpserver import Context, MCPServer

from mcp.types import CallToolResult, TextContent

from key_manager.manifest import (
    AuthConfig,
    Manifest,
    PinnedPolicy,
    ServiceConfig,
    ServiceType,
)
from key_manager.platform_sec import (
    disable_core_dumps,
    secure_chmod_file,
    secure_mkdir,
    zero_bytes,
)
from key_manager.providers import (
    ProviderError,
    ProviderRegistry,
    UserCancelledError,
    VaultSessionStore,
)
from key_manager.slots import (
    SESSION_MODES,
    TAP_SLOT_TYPES,
    KeySlot,
    VaultMetadata,
    derive_ram_session_share,
    validate_slot_id,
)
from key_manager.sleep_monitor import SleepMonitor, SleepWakeEvent
from key_manager.ssh import PrivateSshAgent, remove_ssh_key
from key_manager.store import (
    AuditLog,
    CredentialEntry,
    CredentialStore,
    SocketServer,
    UnlockRateLimiter,
    parse_duration,
    sanitize_command_target,
    sanitize_http_target,
)
from key_manager.ui_assets import (
    UI_MIME_TYPE,
    UNLOCK_CARD_RESOURCE_URI,
    VAULT_RESOURCE_URI,
    load_ui_html,
)
from key_manager.vault import Vault, validate_service_name

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration & Constants
# ---------------------------------------------------------------------------
KEY_MANAGER_DIR = Path(
    os.environ.get("KEY_MANAGER_DIR", str(Path.home() / ".key-manager"))
)
MANIFEST_PATH = KEY_MANAGER_DIR / "manifest.yaml"
VAULT_DIR = KEY_MANAGER_DIR / "vault"
SOCKET_PATH = KEY_MANAGER_DIR / "sock"
PRIVATE_SSH_SOCKET_PATH = KEY_MANAGER_DIR / "ssh-agent.sock"

MAX_RESPONSE_BYTES = 512 * 1024  # 512 KiB
ALLOWED_HTTP_METHODS = frozenset(
    {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"}
)
MARKER_SECRETS = frozenset({b"__ssh_agent__", b"__oauth__"})
UI_EXTENSION_ID = "io.modelcontextprotocol/ui"
_UI_CLIENT_REQUIRED_ERROR = (
    "UI client required: this tool can only be called from an MCP Apps UI client "
    "supporting 'io.modelcontextprotocol/ui'. Use the `key-manager` CLI in your "
    "terminal instead."
)
_VAULT_MASTER_RATE_KEY = "__vault_master__"

# ---------------------------------------------------------------------------
# Shared state
# ---------------------------------------------------------------------------
vault = Vault(vault_dir=VAULT_DIR)
manifest = Manifest(path=MANIFEST_PATH)
store = CredentialStore()
private_ssh_agent = PrivateSshAgent(socket_path=PRIVATE_SSH_SOCKET_PATH)
provider_registry = ProviderRegistry()
provider_registry.discover_default_providers()
vault_session_store = VaultSessionStore()
_verified_manifest_state: tuple[str, str] | None = None


def _resolve_policy_for_ipc(service_name: str) -> PinnedPolicy | None:
    """Reload manifest and return a frozen PinnedPolicy snapshot for IPC loads."""
    manifest.load()
    if service_name in manifest:
        return manifest.get_service(service_name).policy_snapshot()
    return None


class _ServerSocketServer(SocketServer):
    """SocketServer subclass adding authenticated server-side v2 unlock IPC."""

    def _dispatch(self, request: dict[str, Any]) -> dict[str, Any]:
        if isinstance(request, dict) and request.get("action") == "unlock":
            token = request.get("token")
            if (
                not isinstance(token, str)
                or not self._ipc_token
                or not hmac.compare_digest(token, self._ipc_token)
            ):
                return {
                    "ok": False,
                    "error": "Unauthorized: invalid or missing IPC token",
                }
            service = request.get("service")
            if not isinstance(service, str):
                return {"ok": False, "error": "Invalid service: expected string"}
            raw_ttl = request.get("ttl", "4h")
            if isinstance(raw_ttl, bool):
                return {"ok": False, "error": "Invalid ttl"}
            ttl_str = str(raw_ttl) if isinstance(raw_ttl, int) else raw_ttl
            if not isinstance(ttl_str, str):
                return {"ok": False, "error": "Invalid ttl: expected duration string or seconds"}
            auth_method = request.get("auth_method", "auto")
            if not isinstance(auth_method, str):
                return {"ok": False, "error": "Invalid auth_method: expected string"}
            slot_id = request.get("slot_id")
            if slot_id is not None and not isinstance(slot_id, str):
                return {"ok": False, "error": "Invalid slot_id: expected string or null"}
            password = request.get("password", "")
            if not isinstance(password, str):
                return {"ok": False, "error": "Invalid password: expected string"}
            allow_empty_ssh = bool(request.get("allow_empty_ssh_passphrase", False))
            return asyncio.run(
                _unlock_service_internal(
                    service=service,
                    password=password,
                    ttl=ttl_str,
                    auth_method=auth_method,
                    slot_id=slot_id,
                    tool_name="cli_unlock",
                    allow_empty_ssh_passphrase=allow_empty_ssh,
                )
            )

        resp = super()._dispatch(request)
        if isinstance(request, dict) and resp.get("ok"):
            action = request.get("action")
            if action == "unload_all":
                private_ssh_agent.unload_all()
            elif action == "unload" and isinstance(request.get("service"), str):
                svc_name = request["service"]
                manifest.load()
                key_path = (
                    manifest.get_service(svc_name).key_path
                    if svc_name in manifest
                    else None
                )
                private_ssh_agent.unload_service(svc_name, key_path or None)
        return resp


socket_server = _ServerSocketServer(
    store,
    socket_path=SOCKET_PATH,
    policy_provider=_resolve_policy_for_ipc,
)
audit_log = AuditLog(maxlen=100, log_path=KEY_MANAGER_DIR / "audit.jsonl")
rate_limiter = UnlockRateLimiter(max_attempts=5, cooldown_seconds=60)

# ---------------------------------------------------------------------------
# MCP Server
# ---------------------------------------------------------------------------
SERVER_INSTRUCTIONS = """\
Key Manager manages encrypted credentials (~/.key-manager/vault/) and a service
manifest (~/.key-manager/manifest.yaml) with time-bounded in-memory unlocks.
Agents never see raw secrets or passwords; `import` and `unlock` prompt
interactively via getpass and must always be run by the user in their own
terminal (never via agent shell tools).

Agent workflow:
1. Call `list_credentials` to discover configured services and lock status, or
   `open_vault` to open the interactive Key Manager MCP App UI.
2. Call `request_unlock(service, ttl)` when a service is locked (renders an
   inline unlock card in UI clients and returns the terminal command fallback).
3. Use `authenticated_request`, `run_with_credential`, or `ssh_command` once
   unlocked.

User CLI (`key-manager`, on $PATH at ~/.local/bin/key-manager):
- Vault v2 setup, legacy v1 migration, hardware/biometric slots, and Master Password:
    key-manager init [--session-mode keychain_plus_tap|password_session_plus_tap] [--enroll macos_touchid|fido2_hmac|windows_hello] [--slot-label "<label>"]
    key-manager migrate [--enroll macos_touchid|fido2_hmac|windows_hello] [--slot-label "<label>"]
    key-manager slot list
    key-manager slot add <macos_touchid|fido2_hmac|windows_hello> [--label "<label>"]
    key-manager slot remove <slot_id>
    key-manager passwd
- Add + import + unlock an env-var secret (for `run_with_credential`):
    key-manager add <service> --type secret --env-var <ENV_VAR> --description "<desc>" [--ttl 4h] [--lock-on-sleep] [--confirm-each-use] [--allow-cmd <executable>]
    key-manager import <service> [--password | --slot <slot_id>]
    key-manager unlock <service> [4h] [--password | --slot <slot_id>]
- Add + import + unlock an HTTP API secret (for `authenticated_request`):
    key-manager add <service> --type secret --base-url <URL> [--auth-header Authorization] [--auth-prefix "Bearer "] [--env-var <ENV_VAR>] --description "<desc>" [--ttl 4h] [--lock-on-sleep] [--confirm-each-use]
    key-manager import <service> [--password | --slot <slot_id>]
    key-manager unlock <service> [4h] [--password | --slot <slot_id>]
- Add or generate an SSH key (for `ssh_command`):
    key-manager add <service> --type ssh --link <path/to/key> --ssh-host <host> --description "<desc>" [--ttl 4h] [--lock-on-sleep] [--confirm-each-use]
    key-manager generate <service> [--algorithm ed25519|rsa] [--path <path>] [--ssh-host <host>] [--description "<desc>"] [--ttl 4h]
    key-manager unlock <service> [4h] [--password | --slot <slot_id>]
- Add an OAuth service:
    key-manager add <service> --type oauth --unlock-command "<cmd>" --description "<desc>" [--ttl 4h]
    key-manager unlock <service> [4h]
- Other commands:
    key-manager status
    key-manager lock <service> | key-manager lock --all
    key-manager remove <service>
    key-manager encrypt <ssh-service>
"""

mcp = MCPServer(
    "Key Manager",
    description=(
        "Credential vault and secure execution proxy. "
        "Manages encrypted credentials with time-bounded access. "
        "The agent can discover available services, request the user "
        "to unlock them, and make authenticated requests — without "
        "ever seeing the key material."
    ),
    instructions=SERVER_INSTRUCTIONS,
)


# ---------------------------------------------------------------------------
# Security & UI Helpers
# ---------------------------------------------------------------------------
def _collect_secret_pattern(
    cred_store: CredentialStore | None = None,
) -> re.Pattern[str] | None:
    """Build a compiled longest-first regex matching active unlocked secret encodings."""
    active_store = cred_store if cred_store is not None else store
    needles: set[str] = set()

    for entry_info in active_store.status():
        name = entry_info.get("service")
        if not name:
            continue
        val = active_store.get_value(name)
        if val is None or val in MARKER_SECRETS or len(val) < 4:
            continue

        candidates: list[str] = []
        raw_str = val.decode("utf-8", errors="ignore")
        if raw_str:
            candidates.append(raw_str)
            candidates.append(urllib.parse.quote(raw_str, safe=""))
            candidates.append(urllib.parse.quote_plus(raw_str))
        candidates.append(base64.b64encode(val).decode("ascii"))
        candidates.append(base64.urlsafe_b64encode(val).decode("ascii"))

        for candidate in candidates:
            if candidate and len(candidate) >= 4:
                needles.add(candidate)

    if not needles:
        return None

    ordered = sorted(needles, key=len, reverse=True)
    return re.compile("|".join(re.escape(item) for item in ordered))


def _scrub_with_pattern(obj: Any, pattern: re.Pattern[str]) -> Any:
    """Recursively replace secret patterns inside strings, dicts, lists, and tuples."""
    if isinstance(obj, str):
        return pattern.sub("[REDACTED]", obj)
    if isinstance(obj, dict):
        return {k: _scrub_with_pattern(v, pattern) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_scrub_with_pattern(item, pattern) for item in obj]
    if isinstance(obj, tuple):
        return tuple(_scrub_with_pattern(item, pattern) for item in obj)
    return obj


def scrub_secrets(text: str, cred_store: CredentialStore | None = None) -> str:
    """Redact all active unlocked secret variants from *text*."""
    if not isinstance(text, str) or not text:
        return text
    pattern = _collect_secret_pattern(cred_store)
    if pattern is None:
        return text
    return pattern.sub("[REDACTED]", text)


def _scrub_obj(obj: Any, cred_store: CredentialStore | None = None) -> Any:
    """Recursively redact active unlocked secret variants inside JSON structures."""
    pattern = _collect_secret_pattern(cred_store)
    if pattern is None:
        return obj
    return _scrub_with_pattern(obj, pattern)


def _require_ui_client(ctx: Context | None) -> str | None:
    """Ensure the caller declared MCP Apps UI capability; return JSON error or None."""
    try:
        caps = getattr(ctx, "client_capabilities", None)
    except (ValueError, AttributeError):
        caps = None

    if caps is not None:
        extensions = getattr(caps, "extensions", None)
        if isinstance(extensions, dict) and UI_EXTENSION_ID in extensions:
            return None
        experimental = getattr(caps, "experimental", None)
        if isinstance(experimental, dict) and UI_EXTENSION_ID in experimental:
            return None

    return json.dumps({"ok": False, "error": _UI_CLIENT_REQUIRED_ERROR})


def _service_vault_status(svc: ServiceConfig) -> tuple[bool, str]:
    """Return ``(has_vault_file, vault_format)`` for ``svc``."""
    ver = (
        vault.detect_version(svc.name)
        if svc.type in (ServiceType.SECRET, ServiceType.SSH)
        else "missing"
    )
    has_vault_file = (
        ver != "missing"
        if (
            svc.type == ServiceType.SECRET
            or (
                svc.type == ServiceType.SSH
                and (svc.ssh_managed_in_vault or ver != "missing")
            )
        )
        else False
    )
    vault_format = ver if (has_vault_file and ver in ("v1", "v2")) else "none"
    return has_vault_file, vault_format


def _service_summary(svc: ServiceConfig) -> dict[str, Any]:
    """Build a non-secret ``ServiceSummary`` matching PROGRAM.md §2."""
    cred = store.get(svc.name)
    default_ttl = svc.default_ttl or "4h"
    has_vault_file, vault_format = _service_vault_status(svc)
    return {
        "service": svc.name,
        "type": svc.type.value,
        "description": svc.description,
        "status": "unlocked" if cred is not None else "locked",
        "ttl_remaining": cred.ttl_display if cred is not None else None,
        "ttl_seconds": cred.ttl_remaining if cred is not None else None,
        "loaded_at": cred.loaded_at.isoformat() if cred is not None else None,
        "expires_at": cred.expires_at.isoformat() if cred is not None else None,
        "default_ttl": default_ttl,
        "env_var": svc.env_var or None,
        "base_url": svc.auth.base_url if (svc.auth and svc.auth.base_url) else None,
        "auth_header": svc.auth.header if (svc.auth and svc.auth.header) else None,
        "ssh_host": svc.ssh_host or None,
        "key_path": svc.key_path or None,
        "unlock_command": svc.unlock_command or None,
        "has_vault_file": has_vault_file,
        "cli_unlock_command": f"key-manager unlock {svc.name} {default_ttl}",
        "vault_format": vault_format,
        "allowed_commands": list(svc.allowed_commands),
        "allow_shell": bool(svc.allow_shell),
        "lock_on_sleep": bool(svc.lock_on_sleep),
        "confirm_each_use": bool(svc.confirm_each_use),
        "ssh_managed_in_vault": bool(svc.ssh_managed_in_vault),
    }


def _vault_security_summary() -> dict[str, Any]:
    """Build a non-secret ``VaultSecuritySummary`` matching PROGRAM.md §2.C.2."""
    vault_version = vault.vault_version_state()
    enc_services = vault.list_encrypted_services()
    legacy_v1_services = sorted(
        svc_name for svc_name, ver in enc_services.items() if ver == "v1"
    )
    providers = [p.to_dict() for p in provider_registry.probe_all()]

    if vault.is_v2_initialized():
        meta = vault.load_metadata()
        default_tap = provider_registry.select_default_tap_slot(meta)
        if meta.session_mode == "keychain_plus_tap":
            session_unsealed = True
            session_expires_at = None
        else:
            session_unsealed = vault_session_store.is_unsealed
            session_expires_at = vault_session_store.expires_at_iso
        return {
            "vault_version": vault_version,
            "vault_id": meta.vault_id,
            "legacy_v1_services": legacy_v1_services,
            "session_mode": meta.session_mode,
            "session_unsealed": session_unsealed,
            "session_expires_at": session_expires_at,
            "auto_lock_on_system_sleep": meta.auto_lock_on_system_sleep,
            "default_tap_slot_id": (
                default_tap.slot_id if default_tap is not None else None
            ),
            "manifest_mac_present": bool(meta.manifest_mac),
            "providers": providers,
            "slots": [s.public_summary() for s in meta.slots],
        }

    return {
        "vault_version": vault_version,
        "vault_id": None,
        "legacy_v1_services": legacy_v1_services,
        "session_mode": "keychain_plus_tap",
        "session_unsealed": False,
        "session_expires_at": None,
        "auto_lock_on_system_sleep": True,
        "default_tap_slot_id": None,
        "manifest_mac_present": False,
        "providers": providers,
        "slots": [],
    }


def _build_vault_state(
    filter: str | None = None,
    focus_service: str | None = None,
) -> dict[str, Any]:
    """Build the non-secret vault state payload for ``open_vault`` and ``km_app_state``."""
    del filter, focus_service
    services = [_service_summary(svc) for svc in manifest.list_services()]
    unlocked_count = sum(1 for item in services if item["status"] == "unlocked")
    manifest_yaml = (
        manifest.path.read_text(encoding="utf-8") if manifest.path.is_file() else ""
    )
    return {
        "services": services,
        "audit_log": audit_log.recent(),
        "manifest_path": str(manifest.path),
        "manifest_yaml": manifest_yaml,
        "unlocked_count": unlocked_count,
        "total_count": len(services),
        "vault_security": _vault_security_summary(),
    }


def _sync_active_entries_manifest_mac(mac: str) -> None:
    """Update active unlocked CredentialEntries after an authorized manifest_mac re-sign."""
    for item in store.status():
        svc_name = item.get("service")
        if svc_name:
            entry = store.get(svc_name)
            if entry is not None:
                entry.pinned_manifest_mac = mac


async def _clear_v2_manifest_mac() -> None:
    """Clear manifest_mac after an authorized UI manifest edit without VMK unwrap."""
    global _verified_manifest_state
    if vault.is_v2_initialized():
        meta = vault.load_metadata()
        if meta.manifest_mac is not None:
            meta.manifest_mac = None
            await asyncio.to_thread(vault.save_metadata, meta)
        _verified_manifest_state = None
        store.clear_pinned_manifest_mac()


async def _acquire_vmk(
    *,
    password: str = "",
    auth_method: str = "auto",
    slot_id: str | None = None,
    reason: str,
    rate_limit_key: str,
) -> tuple[bytearray | None, dict[str, Any] | None]:
    """Ephemerally unwrap the 32-byte VMK via Master Password or split-key tap slot.

    Callers MUST ``zero_bytes(vmk)`` in a ``finally:`` block.
    """
    if auth_method not in ("auto", "tap", "password"):
        return None, {
            "ok": False,
            "error": (
                f"Invalid auth_method: {auth_method!r}. "
                "Expected 'auto', 'tap', or 'password'."
            ),
        }

    retry_after = rate_limiter.check(
        _VAULT_MASTER_RATE_KEY if vault.is_v2_initialized() else rate_limit_key
    )
    if retry_after > 0:
        return None, {
            "ok": False,
            "error": (
                "Too many failed attempts. "
                f"Try again in {retry_after}s."
            ),
            "retry_after_seconds": retry_after,
        }

    if not vault.is_v2_initialized():
        return None, {"ok": False, "error": "Vault v2 is not initialized."}

    try:
        meta = vault.load_metadata()
    except (FileNotFoundError, ValueError) as exc:
        return None, {"ok": False, "error": str(exc)}

    if auth_method == "auto":
        if isinstance(password, str) and password:
            effective_method = "password"
        elif meta.tap_slots():
            effective_method = "tap"
        else:
            return None, {"ok": False, "error": "Password is required."}
    else:
        effective_method = auth_method

    if effective_method == "password":
        if not isinstance(password, str) or not password:
            return None, {"ok": False, "error": "Password is required."}
        if slot_id is not None:
            try:
                validate_slot_id(slot_id)
            except ValueError as exc:
                return None, {"ok": False, "error": str(exc)}
        try:
            vmk = await asyncio.to_thread(
                vault.unlock_vmk_with_password, password, slot_id
            )
        except KeyError as exc:
            err_msg = exc.args[0] if exc.args else str(exc)
            return None, {"ok": False, "error": str(err_msg)}
        except ValueError:
            cooldown = rate_limiter.record_failure(_VAULT_MASTER_RATE_KEY)
            err_msg = (
                f"Wrong Master Password. Too many failed attempts; "
                f"try again in {cooldown}s."
                if cooldown > 0
                else "Wrong Master Password."
            )
            return None, {
                "ok": False,
                "error": err_msg,
                "retry_after_seconds": cooldown,
            }

        rate_limiter.record_success(_VAULT_MASTER_RATE_KEY)
        return vmk, None

    # effective_method == "tap"
    if slot_id is not None:
        try:
            validate_slot_id(slot_id)
            explicit_slot = meta.get_slot(slot_id)
        except KeyError as exc:
            err_msg = exc.args[0] if exc.args else str(exc)
            return None, {"ok": False, "error": str(err_msg)}
        except ValueError as exc:
            return None, {"ok": False, "error": str(exc)}
        if explicit_slot.slot_type not in TAP_SLOT_TYPES:
            return None, {
                "ok": False,
                "error": f"Slot '{explicit_slot.slot_id}' is not a split-key tap slot.",
            }
    elif not meta.tap_slots():
        return None, {
            "ok": False,
            "error": "No hardware or biometric tap slot is enrolled.",
        }

    share_session: bytearray | None = None
    share_tap: bytearray | None = None
    try:
        if meta.session_mode == "password_session_plus_tap":
            share_session = vault_session_store.get_share()
            if share_session is None:
                return None, {
                    "ok": False,
                    "error": (
                        "Vault session is sealed. Unseal with Master Password first."
                    ),
                    "session_sealed": True,
                }

        matched_slot, raw_tap = await asyncio.to_thread(
            provider_registry.request_auto_tap_share,
            meta.vault_id,
            meta,
            reason,
            slot_id=slot_id,
        )
        share_tap = bytearray(raw_tap)

        if meta.session_mode != "password_session_plus_tap":
            matched_provider = provider_registry.get(matched_slot.slot_type)
            raw_sess = await asyncio.to_thread(
                matched_provider.load_session_share,
                meta.vault_id,
                matched_slot.slot_id,
                matched_slot.provider_params,
            )
            share_session = bytearray(raw_sess)

        assert share_session is not None
        vmk = await asyncio.to_thread(
            vault.unlock_vmk_with_split_slot,
            matched_slot.slot_id,
            share_session,
            share_tap,
        )
        rate_limiter.record_success(_VAULT_MASTER_RATE_KEY)
        return vmk, None
    except UserCancelledError as exc:
        return None, {
            "ok": False,
            "error": str(exc) or "Authentication cancelled.",
            "cancelled": True,
        }
    except KeyError as exc:
        err_msg = exc.args[0] if exc.args else str(exc)
        return None, {"ok": False, "error": str(err_msg)}
    except (ProviderError, ValueError) as exc:
        return None, {"ok": False, "error": str(exc)}
    finally:
        zero_bytes(share_session)
        zero_bytes(share_tap)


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


async def _enroll_slot_for_v2(
    *,
    slot_type: str,
    master_password: str,
    vmk: bytearray,
    label: str = "",
    session_mode: str | None = None,
) -> tuple[KeySlot | None, dict[str, Any] | None]:
    """Enroll a presence-enforcing split-key tap slot using an unlocked ``vmk``."""
    if slot_type not in TAP_SLOT_TYPES:
        return None, {
            "ok": False,
            "error": f"Unsupported tap slot_type: {slot_type!r}",
        }

    meta = vault.load_metadata()
    effective_mode = session_mode or meta.session_mode
    if effective_mode not in SESSION_MODES:
        return None, {
            "ok": False,
            "error": f"Unsupported session_mode: {effective_mode!r}",
        }

    other_taps = [s for s in meta.tap_slots() if s.slot_type != slot_type]
    if effective_mode != meta.session_mode and other_taps:
        return None, {
            "ok": False,
            "error": (
                "Revoke existing tap slots before switching session_mode, "
                "then re-enroll."
            ),
        }

    share_tap: bytearray | None = None
    share_sess: bytearray | None = None
    try:
        provider = provider_registry.get_available(slot_type)
        slot_id = _allocate_slot_id(meta, slot_type)
        explicit_label = (label or "").strip()
        effective_label = explicit_label or provider.probe().label

        raw_tap, params = await asyncio.to_thread(
            provider.enroll,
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

        if effective_mode == "password_session_plus_tap":
            share_sess = derive_ram_session_share(vmk, meta.vault_id)
            vault_session_store.unseal(share_sess)
        else:
            share_sess = bytearray(os.urandom(32))
            await asyncio.to_thread(
                provider.store_session_share,
                meta.vault_id,
                slot_id,
                bytes(share_sess),
                params,
            )

        slot = await asyncio.to_thread(
            vault.enroll_split_slot,
            master_password,
            slot_id=slot_id,
            slot_type=slot_type,
            label=effective_label,
            share_session=share_sess,
            share_tap=share_tap,
            provider_params=params,
            session_mode=effective_mode,
        )
        return slot, None
    except UserCancelledError as exc:
        return None, {
            "ok": False,
            "error": str(exc) or "Enrollment cancelled.",
            "cancelled": True,
        }
    except KeyError as exc:
        err_msg = exc.args[0] if exc.args else str(exc)
        return None, {"ok": False, "error": str(err_msg)}
    except (ProviderError, ValueError) as exc:
        return None, {"ok": False, "error": str(exc)}
    finally:
        zero_bytes(share_tap)
        zero_bytes(share_sess)


async def _load_v2_ssh_material(
    service: str,
    svc: ServiceConfig,
    pt_buf: bytearray,
    ttl_seconds: int,
) -> tuple[bool, str]:
    """Load vault-decrypted SSH key bytes or key_path passphrase into PrivateSshAgent."""
    if svc.ssh_managed_in_vault or not svc.key_path:
        key_buf: bytearray | None = None
        key_pass = ""
        try:
            stripped = bytes(pt_buf).lstrip()
            parsed_envelope = False
            if stripped.startswith(b"{"):
                try:
                    envelope = json.loads(bytes(pt_buf).decode("utf-8"))
                    if isinstance(envelope, dict) and isinstance(
                        envelope.get("private_key"), str
                    ):
                        key_buf = bytearray(envelope["private_key"].encode("utf-8"))
                        raw_pass = envelope.get("passphrase")
                        key_pass = str(raw_pass) if raw_pass else ""
                        parsed_envelope = True
                except (UnicodeDecodeError, json.JSONDecodeError):
                    parsed_envelope = False
            if not parsed_envelope:
                key_buf = bytearray(pt_buf)

            assert key_buf is not None
            return await asyncio.to_thread(
                private_ssh_agent.load_key_bytes,
                service,
                key_buf,
                ttl_seconds,
                passphrase=key_pass,
            )
        finally:
            zero_bytes(key_buf)

    try:
        passphrase_str = bytes(pt_buf).decode("utf-8")
    except UnicodeDecodeError:
        return False, "Stored SSH passphrase is not valid UTF-8"
    return await asyncio.to_thread(
        private_ssh_agent.load_key_file,
        service,
        svc.key_path,
        passphrase_str,
        ttl_seconds,
    )


def _force_lock_service(svc: ServiceConfig | str) -> None:
    """Immediately unload a service from CredentialStore and PrivateSshAgent."""
    if isinstance(svc, ServiceConfig):
        svc_name = svc.name
        svc_cfg: ServiceConfig | None = svc
    else:
        svc_name = svc
        svc_cfg = manifest.get_service(svc_name) if svc_name in manifest else None

    entry = store.get(svc_name)
    is_ssh = (svc_cfg is not None and svc_cfg.type == ServiceType.SSH) or (
        entry is not None
        and entry.pinned_policy is not None
        and entry.pinned_policy.type == ServiceType.SSH.value
    )
    if is_ssh:
        key_path = (
            entry.pinned_policy.key_path
            if (entry is not None and entry.pinned_policy is not None)
            else ""
        ) or (svc_cfg.key_path if svc_cfg is not None else "")
        private_ssh_agent.unload_service(svc_name, key_path or None)
        if not private_ssh_agent.is_running and key_path:
            remove_ssh_key(key_path)
    store.unload(svc_name)


def _verify_active_policy(
    svc: ServiceConfig, tool_name: str
) -> tuple[CredentialEntry | None, str | None]:
    """Verify pinned service policy and v2 manifest_mac before proxy execution."""
    if sleep_monitor.is_running:
        sleep_monitor.check_once()

    entry = store.get(svc.name)
    if entry is None:
        return None, None

    policy_drift = (
        entry.pinned_policy is not None
        and svc.policy_snapshot() != entry.pinned_policy
    )

    mac_drift = False
    if vault.is_v2_initialized():
        try:
            meta = vault.load_metadata()
        except (FileNotFoundError, ValueError):
            mac_drift = True
        else:
            if meta.manifest_mac is None:
                mac_drift = True
            elif (
                entry.pinned_manifest_mac is not None
                and meta.manifest_mac != entry.pinned_manifest_mac
            ):
                mac_drift = True
            else:
                if _verified_manifest_state is None or _verified_manifest_state != (
                    meta.manifest_mac,
                    manifest.canonical_sha256(),
                ):
                    mac_drift = True

    if policy_drift or mac_drift:
        _force_lock_service(svc)
        audit_log.record(
            service=svc.name,
            tool=tool_name,
            target="policy_mismatch",
            ok=False,
            detail="policy_mismatch: manifest or service policy modified since unlock",
        )
        return None, json.dumps({
            "error": (
                f"Security policy mismatch for '{svc.name}': manifest changed since "
                "unlock. Service has been locked; review manifest.yaml and unlock again."
            )
        })

    return entry, None


async def _enforce_confirm_each_use(
    svc: ServiceConfig, entry: CredentialEntry, tool_name: str
) -> str | None:
    """Enforce per-invocation presence tap verification when confirm_each_use=True."""
    confirm = (
        entry.pinned_policy.confirm_each_use
        if entry.pinned_policy is not None
        else bool(svc.confirm_each_use)
    )
    if not confirm:
        return None

    if not vault.is_v2_initialized():
        audit_log.record(
            service=svc.name,
            tool=tool_name,
            target="confirm_each_use",
            ok=False,
            detail="confirm_each_use denied",
        )
        return json.dumps({
            "error": (
                f"Service '{svc.name}' requires confirm_each_use presence "
                "verification, but Vault v2 is not initialized."
            )
        })

    vmk: bytearray | None = None
    try:
        vmk, err_dict = await _acquire_vmk(
            auth_method="tap",
            reason=f"Confirm {tool_name} for '{svc.name}'",
            rate_limit_key=svc.name,
        )
        if err_dict is not None or vmk is None:
            err_msg = (
                err_dict.get("error", "Presence confirmation denied.")
                if err_dict
                else "Presence confirmation denied."
            )
            audit_log.record(
                service=svc.name,
                tool=tool_name,
                target="confirm_each_use",
                ok=False,
                detail="confirm_each_use denied",
            )
            return json.dumps({"error": err_msg})
        return None
    finally:
        zero_bytes(vmk)


def _is_untrusted_exec_path(resolved: Path) -> bool:
    """Return True if *resolved* resides in a temp/cwd directory or is world-writable."""
    try:
        resolved_str = os.path.normcase(os.path.realpath(str(resolved)))
        raw_roots = [tempfile.gettempdir()]
        if os.name != "nt":
            raw_roots.extend(["/tmp", "/var/tmp"])
        tmp_roots = {os.path.normcase(os.path.realpath(root)) for root in raw_roots}
        cwd_real = os.path.normcase(os.path.realpath(os.getcwd()))
        for root in tmp_roots:
            if resolved_str == root or resolved_str.startswith(root + os.sep):
                return True
        if resolved_str.startswith(cwd_real + os.sep):
            return True
        if os.name != "nt" and resolved.exists():
            mode = resolved.stat().st_mode
            if mode & stat.S_IWOTH:
                return True
            parent_mode = resolved.parent.stat().st_mode
            if parent_mode & stat.S_IWOTH:
                return True
    except OSError:
        return True
    return False


def _resolve_allowed_command(exe: str, allowed_cmds: list[str]) -> str | None:
    """Verify leading executable token against ``allowed_commands`` patterns."""
    exe_path = Path(exe)
    for pattern in allowed_cmds:
        if "/" in pattern or "\\" in pattern:
            try:
                resolved_exe = exe_path.expanduser().resolve()
                resolved_pat = Path(pattern).expanduser().resolve()
            except OSError:
                continue
            if os.path.normcase(str(resolved_exe)) == os.path.normcase(str(resolved_pat)):
                return str(resolved_exe)
        else:
            resolved_which = shutil.which(pattern)
            if resolved_which is not None:
                try:
                    trusted_path = Path(resolved_which).resolve()
                except OSError:
                    continue
                if _is_untrusted_exec_path(trusted_path):
                    continue
                if exe == pattern:
                    return str(trusted_path)
                if exe_path.is_absolute():
                    try:
                        if os.path.normcase(
                            str(exe_path.expanduser().resolve())
                        ) == os.path.normcase(str(trusted_path)):
                            return str(trusted_path)
                    except OSError:
                        continue
            elif exe == pattern:
                return exe
    return None


def _command_is_allowed(exe: str, allowed_cmds: list[str]) -> bool:
    """Verify leading executable token against ``allowed_commands`` patterns."""
    return _resolve_allowed_command(exe, allowed_cmds) is not None


def _has_control_chars(value: str) -> bool:
    """Return True if *value* contains ASCII control characters (including CR/LF/NUL)."""
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _normalized_url_path(raw_path: str) -> str:
    """Collapse `.` and `..` segments in a URL path safely."""
    if not raw_path or raw_path == "/":
        return "/"
    norm = posixpath.normpath(raw_path)
    if not norm.startswith("/"):
        norm = f"/{norm}"
    if raw_path.endswith("/") and not norm.endswith("/"):
        norm += "/"
    return norm


def _resolve_pinned_url(base_url: str, path: str) -> str:
    """Validate and resolve *path* strictly against *base_url*'s scheme, netloc, and path prefix."""
    base_clean = (base_url or "").strip()
    if not base_clean:
        raise ValueError("Service auth.base_url must be non-empty")

    base_parsed = urlparse(base_clean)
    if (
        base_parsed.scheme.lower() not in ("http", "https")
        or not base_parsed.netloc
        or "@" in base_parsed.netloc
        or base_parsed.username is not None
    ):
        raise ValueError("Service auth.base_url is invalid or contains userinfo")

    if not isinstance(path, str):
        raise ValueError("Invalid path: must be a string")
    if _has_control_chars(path):
        raise ValueError("Invalid path: control characters are not allowed")

    lstripped = path.lstrip()
    if (
        lstripped.startswith("//")
        or lstripped.startswith("\\\\")
        or path.startswith("\\\\")
    ):
        raise ValueError("Invalid path: protocol-relative URLs are not allowed")

    parsed = urlparse(path)
    if lstripped != path and urlparse(lstripped).scheme:
        raise ValueError("Invalid path: leading whitespace before URL scheme")

    base_origin = (base_parsed.scheme.lower(), base_parsed.netloc.lower())
    base_prefix = _normalized_url_path(base_parsed.path or "/").rstrip("/")

    if parsed.scheme or path.lower().startswith(("http://", "https://")):
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme: '{parsed.scheme}'")
        if "@" in parsed.netloc or parsed.username is not None:
            raise ValueError("URL userinfo (@) is not allowed")
        if (parsed.scheme.lower(), parsed.netloc.lower()) != base_origin:
            raise ValueError(
                "SSRF blocked: URL origin does not match service base_url"
            )
        target_norm = _normalized_url_path(parsed.path or "/")
        if base_prefix and target_norm != base_prefix and not target_norm.startswith(f"{base_prefix}/"):
            raise ValueError(
                "SSRF blocked: URL path escapes service base_url path prefix"
            )
        return path

    rel = path if path.startswith("/") else f"/{path}"
    url = f"{base_clean.rstrip('/')}{rel}"
    final_parsed = urlparse(url)
    if (
        final_parsed.scheme.lower() not in ("http", "https")
        or "@" in final_parsed.netloc
        or final_parsed.username is not None
        or (final_parsed.scheme.lower(), final_parsed.netloc.lower()) != base_origin
    ):
        raise ValueError("SSRF blocked: resolved URL origin mismatch")
    target_norm = _normalized_url_path(final_parsed.path or "/")
    if base_prefix and target_norm != base_prefix and not target_norm.startswith(f"{base_prefix}/"):
        raise ValueError(
            "SSRF blocked: resolved URL path escapes service base_url path prefix"
        )
    return url


def _validate_ssh_host(host: str) -> str:
    """Reject empty hosts, leading dashes (option injection), and whitespace/control chars."""
    if not isinstance(host, str) or not host:
        raise ValueError("Invalid SSH host: must be a non-empty string")
    if host.startswith("-"):
        raise ValueError("Invalid SSH host: cannot start with '-'")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in host):
        raise ValueError(
            "Invalid SSH host: whitespace and control characters are not allowed"
        )
    return host


def _validate_timeout(timeout: int) -> int:
    """Enforce integer timeout within 1..300 seconds (excluding bool)."""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, int)
        or not (1 <= timeout <= 300)
    ):
        raise ValueError(
            "Invalid timeout: must be an integer between 1 and 300 seconds"
        )
    return timeout


def _response_exceeds_limit(response: Any) -> bool:
    """Return True if *response* payload exceeds MAX_RESPONSE_BYTES."""
    raw_content = getattr(response, "content", None)
    if isinstance(raw_content, (bytes, bytearray)):
        return len(raw_content) > MAX_RESPONSE_BYTES
    raw_text = getattr(response, "text", None)
    if isinstance(raw_text, str):
        return len(raw_text.encode("utf-8")) > MAX_RESPONSE_BYTES
    return False


# ---------------------------------------------------------------------------
# MCP App ui:// Resources
# ---------------------------------------------------------------------------
@mcp.resource(
    VAULT_RESOURCE_URI,
    name="Key Manager Vault",
    mime_type=UI_MIME_TYPE,
    meta={"ui": {"prefersBorder": False}},
)
def vault_ui_resource() -> str:
    """Serve the interactive Key Manager Vault MCP App HTML bundle."""
    return load_ui_html("vault.html")


@mcp.resource(
    UNLOCK_CARD_RESOURCE_URI,
    name="Key Manager Unlock Card",
    mime_type=UI_MIME_TYPE,
    meta={"ui": {"prefersBorder": False}},
)
def unlock_card_ui_resource() -> str:
    """Serve the inline Key Manager Unlock Card MCP App HTML bundle."""
    return load_ui_html("unlock-card.html")


# ---------------------------------------------------------------------------
# Model-Facing Tools
# ---------------------------------------------------------------------------
@mcp.tool(
    title="Key Manager",
    structured_output=False,
    meta={
        "ui": {"resourceUri": VAULT_RESOURCE_URI},
        "com.google.antigravity/ui": {
            "entrypoints": [
                {"type": "aux_pane", "title": "Key Manager"},
                {"type": "global", "title": "Key Manager"},
            ]
        },
    },
)
async def open_vault(
    filter: str | None = None,
    focus_service: str | None = None,
) -> CallToolResult:
    """Open the interactive Key Manager Vault UI and return a non-secret summary."""
    manifest.load()
    state = _build_vault_state(filter=filter, focus_service=focus_service)
    structured = {
        **state,
        "filter": filter,
        "focus_service": focus_service,
    }
    summary = {
        "unlocked_count": state["unlocked_count"],
        "total_count": state["total_count"],
        "filter": filter,
        "focus_service": focus_service,
        "services": [
            {
                "service": s["service"],
                "type": s["type"],
                "status": s["status"],
                "ttl_remaining": s["ttl_remaining"],
            }
            for s in state["services"]
        ],
    }
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(summary, indent=2))],
        structured_content=structured,
    )


@mcp.tool()
async def list_credentials() -> str:
    """List all configured credential services and their lock/unlock status.

    Returns information about each service including:
    - Service name and description
    - Credential type (secret, ssh, oauth)
    - Current status (locked/unlocked)
    - Remaining TTL if unlocked
    - Relevant metadata (base_url, ssh_host, etc.)

    No secret values are ever included in the response.
    """
    manifest.load()
    result = []

    for svc in manifest.list_services():
        entry: dict[str, Any] = {
            "service": svc.name,
            "type": svc.type.value,
            "description": svc.description,
            "status": "unlocked" if store.is_unlocked(svc.name) else "locked",
        }

        cred = store.get(svc.name)
        if cred:
            entry["ttl_remaining"] = cred.ttl_display

        if svc.auth and svc.auth.base_url:
            entry["base_url"] = svc.auth.base_url
        if svc.ssh_host:
            entry["ssh_host"] = svc.ssh_host
        if svc.env_var:
            entry["env_var"] = svc.env_var
        if svc.metadata:
            entry["metadata"] = svc.metadata

        result.append(entry)

    return json.dumps({"credentials": result}, indent=2)


@mcp.tool(
    title="Request Credential Unlock",
    structured_output=False,
    meta={"ui": {"resourceUri": UNLOCK_CARD_RESOURCE_URI}},
)
async def request_unlock(
    service: str,
    ttl: str = "4h",
    suggested_env_var: str | None = None,
    suggested_description: str | None = None,
) -> CallToolResult:
    """Request the user to unlock a credential service.

    Renders an inline unlock card in MCP App clients and returns the terminal
    command fallback in text content. Never exposes secret values.

    Args:
        service: Name of the service to unlock (from list_credentials).
        ttl: How long the credential should remain available.
             Supports: "4h", "30m", "2h30m", "90s", or seconds as integer string.
        suggested_env_var: Optional suggested env var name when registering an unknown service.
        suggested_description: Optional suggested description for an unknown service.
    """
    try:
        validate_service_name(service)
        ttl_seconds = parse_duration(ttl)
        if ttl_seconds <= 0:
            raise ValueError("TTL must be positive")
    except ValueError as exc:
        err_msg = str(exc)
        return CallToolResult(
            content=[TextContent(type="text", text=json.dumps({"error": err_msg}))],
            structured_content={"state": "error", "error": err_msg},
            is_error=True,
        )

    manifest.load()
    vault_security = _vault_security_summary()

    try:
        svc = manifest.get_service(service)
    except KeyError:
        available = [s.name for s in manifest.list_services()]
        env_arg = suggested_env_var or "<ENV_VAR>"
        desc_arg = suggested_description or "<description>"
        cli_hint = (
            f"To register and unlock '{service}' in your terminal:\n"
            f"  key-manager add {service} --type secret --env-var {env_arg} "
            f'--description "{desc_arg}" --ttl {ttl}\n'
            f"  key-manager import {service}\n"
            f"  key-manager unlock {service} {ttl}"
        )
        payload = {
            "error": f"Unknown service: '{service}'",
            "available": available,
            "hint": cli_hint,
        }
        structured = {
            "state": "unknown",
            "service": service,
            "requested_ttl": ttl,
            "suggested_env_var": suggested_env_var,
            "suggested_description": suggested_description,
            "available": available,
            "cli_hint": cli_hint,
            "vault_security": vault_security,
        }
        return CallToolResult(
            content=[TextContent(type="text", text=json.dumps(payload, indent=2))],
            structured_content=structured,
        )

    summary = _service_summary(svc)
    cred = store.get(service)
    if cred is not None:
        payload = {
            "status": "already_unlocked",
            "service": service,
            "ttl_remaining": cred.ttl_display,
            "message": f"'{service}' is already unlocked.",
        }
        structured = {
            "state": "already_unlocked",
            "service": service,
            "entry": summary,
            "vault_security": vault_security,
        }
        return CallToolResult(
            content=[TextContent(type="text", text=json.dumps(payload))],
            structured_content=structured,
        )

    if svc.type == ServiceType.OAUTH and svc.unlock_command:
        command = svc.unlock_command
        note = "This will open an external authentication flow."
    else:
        command = f"key-manager unlock {service} {ttl}"
        note = (
            f"This will prompt for the password to decrypt '{service}'. "
            f"The credential will be available for {ttl}."
        )

    payload = {
        "status": "locked",
        "service": service,
        "message": f"🔐 Please run this command in your terminal to unlock '{service}':",
        "command": command,
        "note": note,
    }
    structured = {
        "state": "locked",
        "service": service,
        "requested_ttl": ttl,
        "entry": summary,
        "vault_security": vault_security,
    }
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(payload, indent=2))],
        structured_content=structured,
    )


@mcp.tool()
async def credential_status(service: str) -> str:
    """Check the current status of a specific credential service.

    Args:
        service: Name of the service to check.

    Returns status including whether it's locked/unlocked, TTL remaining,
    and whether an encrypted vault file exists. No secret values are included.
    """
    try:
        validate_service_name(service)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})

    manifest.load()

    try:
        svc = manifest.get_service(service)
    except KeyError:
        return json.dumps({"error": f"Unknown service: '{service}'"})

    has_vault_file, vault_format = _service_vault_status(svc)
    cred = store.get(service)
    if cred:
        return json.dumps({
            "service": service,
            "status": "unlocked",
            "ttl_remaining": cred.ttl_display,
            "expires_at": cred.expires_at.isoformat(),
            "type": svc.type.value,
            "has_vault_file": has_vault_file,
            "vault_format": vault_format,
        })
    return json.dumps({
        "service": service,
        "status": "locked",
        "type": svc.type.value,
        "description": svc.description,
        "has_vault_file": has_vault_file,
        "vault_format": vault_format,
    })


@mcp.tool()
async def authenticated_request(
    service: str,
    method: str,
    path: str,
    body: dict | None = None,
    headers: dict | None = None,
    timeout: int = 60,
) -> str:
    """Make an HTTP request with credentials injected automatically.

    The credential is injected as an HTTP header (e.g. Authorization: Bearer <token>).
    The agent never sees the token — only the redacted response.

    Args:
        service: Name of the credential service (must have auth config with base_url).
        method: HTTP method (GET, POST, PUT, DELETE, PATCH, HEAD, OPTIONS).
        path: URL path (appended to the service's base_url) or matching-origin full URL.
        body: Optional JSON body for the request.
        headers: Optional additional headers (auth header cannot be overridden).
        timeout: Request timeout in seconds (1..300, default: 60).
    """
    try:
        validate_service_name(service)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})

    if not isinstance(method, str) or method.upper() not in ALLOWED_HTTP_METHODS:
        return json.dumps({
            "error": (
                f"Invalid HTTP method: {method!r}. "
                f"Allowed methods: {', '.join(sorted(ALLOWED_HTTP_METHODS))}"
            )
        })
    normalized_method = method.upper()

    try:
        timeout = _validate_timeout(timeout)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})

    if headers is not None and not isinstance(headers, dict):
        return json.dumps({"error": "Invalid headers: must be a JSON object"})

    manifest.load()

    try:
        svc = manifest.get_service(service)
    except KeyError:
        return json.dumps({"error": f"Unknown service: '{service}'"})

    entry, policy_err = _verify_active_policy(svc, "authenticated_request")
    if policy_err is not None:
        return policy_err

    if not svc.auth:
        return json.dumps({
            "error": (
                f"Service '{service}' has no HTTP auth configuration. "
                "Use run_with_credential for env-var-based credentials."
            ),
        })

    try:
        url = _resolve_pinned_url(svc.auth.base_url, path)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})

    if entry is None:
        return json.dumps({
            "error": f"Service '{service}' is locked. Ask the user to unlock it first.",
            "command": f"key-manager unlock {service}",
        })

    confirm_err = await _enforce_confirm_each_use(svc, entry, "authenticated_request")
    if confirm_err is not None:
        return confirm_err

    cred_value = entry.value
    auth_header_name = svc.auth.header or "Authorization"
    req_headers: dict[str, Any] = {
        k: v
        for k, v in (headers or {}).items()
        if str(k).lower() != auth_header_name.lower()
    }
    token_str = cred_value.decode("utf-8")
    auth_value = f"{svc.auth.prefix}{token_str}" if svc.auth.prefix else token_str
    req_headers[auth_header_name] = auth_value
    req_headers.setdefault("Content-Type", "application/json")

    audit_target = sanitize_http_target(normalized_method, url)

    try:
        async with httpx.AsyncClient(
            timeout=timeout, follow_redirects=False
        ) as client:
            if hasattr(client, "stream"):
                async with client.stream(
                    method=normalized_method,
                    url=url,
                    json=body,
                    headers=req_headers,
                ) as response:
                    chunks = bytearray()
                    too_large = False
                    async for chunk in response.aiter_bytes():
                        chunks.extend(chunk)
                        if len(chunks) > MAX_RESPONSE_BYTES:
                            too_large = True
                            break
                    if too_large:
                        audit_log.record(
                            service=service,
                            tool="authenticated_request",
                            target=audit_target,
                            ok=False,
                            detail="response exceeds 512 KiB",
                        )
                        return json.dumps({
                            "error": (
                                "Response body exceeds maximum size of "
                                f"{MAX_RESPONSE_BYTES} bytes"
                            )
                        })
                    raw_bytes = bytes(chunks)
                    encoding = getattr(response, "encoding", None) or "utf-8"
                    raw_text = raw_bytes.decode(encoding, errors="replace")
                    status_code = response.status_code
            else:
                response = await client.request(
                    method=normalized_method,
                    url=url,
                    json=body,
                    headers=req_headers,
                )

                if _response_exceeds_limit(response):
                    audit_log.record(
                        service=service,
                        tool="authenticated_request",
                        target=audit_target,
                        ok=False,
                        detail="response exceeds 512 KiB",
                    )
                    return json.dumps({
                        "error": (
                            "Response body exceeds maximum size of "
                            f"{MAX_RESPONSE_BYTES} bytes"
                        )
                    })
                raw_text = response.text
                status_code = response.status_code

            try:
                response_body = json.loads(raw_text)
            except (json.JSONDecodeError, ValueError):
                response_body = raw_text

            scrubbed_body = _scrub_obj(response_body, store)
            audit_log.record(
                service=service,
                tool="authenticated_request",
                target=audit_target,
                ok=(200 <= status_code < 400),
                detail=f"HTTP {status_code}",
            )
            return json.dumps(
                {
                    "status_code": status_code,
                    "body": scrubbed_body,
                },
                indent=2,
                default=str,
            )

    except httpx.TimeoutException:
        detail = f"Request timed out after {timeout}s"
        audit_log.record(
            service=service,
            tool="authenticated_request",
            target=audit_target,
            ok=False,
            detail=detail,
        )
        return json.dumps({"error": detail})
    except httpx.ConnectError as exc:
        safe_exc = scrub_secrets(str(exc), store)
        audit_log.record(
            service=service,
            tool="authenticated_request",
            target=audit_target,
            ok=False,
            detail=f"Connection failed: {safe_exc}",
        )
        return json.dumps({"error": f"Connection failed: {safe_exc}"})
    except Exception as exc:
        safe_exc = scrub_secrets(str(exc), store)
        audit_log.record(
            service=service,
            tool="authenticated_request",
            target=audit_target,
            ok=False,
            detail=f"Request failed: {safe_exc}",
        )
        return json.dumps({"error": f"Request failed: {safe_exc}"})


@mcp.tool()
async def run_with_credential(
    service: str,
    command: str,
    timeout: int = 30,
) -> str:
    """Run a command with a credential injected as an environment variable.

    The credential is set as an env var in the subprocess environment.
    The agent sees only redacted stdout/stderr — never the credential value.

    Args:
        service: Name of the credential service (must have env_var configured).
        command: Command to run.
        timeout: Command timeout in seconds (1..300, default: 30).
    """
    try:
        validate_service_name(service)
        timeout = _validate_timeout(timeout)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})

    manifest.load()

    try:
        svc = manifest.get_service(service)
    except KeyError:
        return json.dumps({"error": f"Unknown service: '{service}'"})

    entry, policy_err = _verify_active_policy(svc, "run_with_credential")
    if policy_err is not None:
        return policy_err

    if not svc.env_var:
        return json.dumps({
            "error": (
                f"Service '{service}' has no env_var configured. "
                "Use authenticated_request for HTTP-based credentials."
            ),
        })

    if entry is None:
        return json.dumps({
            "error": f"Service '{service}' is locked. Ask the user to unlock it first.",
            "command": f"key-manager unlock {service}",
        })

    allowed_cmds = (
        list(entry.pinned_policy.allowed_commands)
        if entry.pinned_policy is not None
        else list(svc.allowed_commands)
    )
    allow_shell = (
        entry.pinned_policy.allow_shell
        if entry.pinned_policy is not None
        else bool(svc.allow_shell)
    )

    run_args: str | list[str] = command
    use_shell = True
    if allowed_cmds or not allow_shell:
        if not isinstance(command, str) or not command.strip():
            return json.dumps({"error": "Invalid command: must be a non-empty string"})
        try:
            tokens = shlex.split(command)
        except ValueError as exc:
            return json.dumps({"error": f"Invalid command syntax: {exc}"})
        if not tokens:
            return json.dumps({"error": "Invalid command: must be a non-empty string"})

        exe = tokens[0]
        if allowed_cmds:
            resolved_exe = _resolve_allowed_command(exe, allowed_cmds)
            if resolved_exe is None:
                audit_log.record(
                    service=service,
                    tool="run_with_credential",
                    target=sanitize_command_target(command),
                    ok=False,
                    detail=f"command_not_allowed: {exe}",
                )
                return json.dumps({
                    "error": (
                        f"Command '{exe}' is not in allowed_commands "
                        f"for service '{service}'."
                    )
                })
            tokens[0] = resolved_exe
        elif exe.startswith(("~/", "~\\")):
            tokens[0] = str(Path(exe).expanduser())
        run_args = tokens
        use_shell = False

    confirm_err = await _enforce_confirm_each_use(svc, entry, "run_with_credential")
    if confirm_err is not None:
        return confirm_err

    env = dict(os.environ)
    env_var_name = (
        entry.pinned_policy.env_var
        if (entry.pinned_policy is not None and entry.pinned_policy.env_var)
        else svc.env_var
    )
    env[env_var_name] = entry.value.decode("utf-8")
    audit_target = sanitize_command_target(command)

    try:
        result = await asyncio.to_thread(
            subprocess.run,
            run_args,
            shell=use_shell,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )

        safe_stdout = scrub_secrets(result.stdout, store)
        safe_stderr = scrub_secrets(result.stderr, store)
        audit_log.record(
            service=service,
            tool="run_with_credential",
            target=audit_target,
            ok=(result.returncode == 0),
            detail=f"exit {result.returncode}",
        )
        return json.dumps(
            {
                "exit_code": result.returncode,
                "stdout": safe_stdout,
                "stderr": safe_stderr,
            },
            indent=2,
        )

    except subprocess.TimeoutExpired:
        detail = f"Command timed out after {timeout}s"
        audit_log.record(
            service=service,
            tool="run_with_credential",
            target=audit_target,
            ok=False,
            detail=detail,
        )
        return json.dumps({"error": detail})
    except Exception as exc:
        safe_exc = scrub_secrets(str(exc), store)
        audit_log.record(
            service=service,
            tool="run_with_credential",
            target=audit_target,
            ok=False,
            detail=f"Command failed: {safe_exc}",
        )
        return json.dumps({"error": f"Command failed: {safe_exc}"})


@mcp.tool()
async def ssh_command(
    host: str,
    command: str,
    timeout: int = 30,
    service: str | None = None,
) -> str:
    """Run a command on a remote host over SSH using the isolated PrivateSshAgent.

    Resolves ``host`` against a registered unlocked SSH service in
    ``manifest.yaml`` and authenticates strictly through Key Manager's isolated
    ``ssh-agent`` without exposing SSH private keys or passphrases.

    Args:
        host: Registered SSH host alias or hostname.
        command: Command to execute on the remote host.
        timeout: Command timeout in seconds (1..300, default: 30).
        service: Optional SSH service name when multiple services share a host.
    """
    try:
        _validate_ssh_host(host)
        timeout = _validate_timeout(timeout)
        if service is not None:
            validate_service_name(service)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})

    audit_target = f"{host}: {sanitize_command_target(command)}".strip(": ")
    manifest.load()

    try:
        svc = manifest.resolve_ssh_service(host, service=service)
    except (KeyError, ValueError) as exc:
        err_msg = exc.args[0] if (isinstance(exc, KeyError) and exc.args) else str(exc)
        audit_log.record(
            service=service or host,
            tool="ssh_command",
            target=audit_target,
            ok=False,
            detail="unregistered_ssh_host",
        )
        return json.dumps({"error": str(err_msg)})

    entry, policy_err = _verify_active_policy(svc, "ssh_command")
    if policy_err is not None:
        return policy_err

    if entry is None:
        return json.dumps({
            "error": (
                f"SSH service '{svc.name}' for host '{host}' is locked. "
                "Ask the user to unlock it first."
            ),
            "service": svc.name,
            "command": f"key-manager unlock {svc.name}",
        })

    if entry.pinned_policy is not None and entry.pinned_policy.ssh_host != host:
        _force_lock_service(svc)
        audit_log.record(
            service=svc.name,
            tool="ssh_command",
            target="policy_mismatch",
            ok=False,
            detail="policy_mismatch: ssh_host does not match pinned_policy",
        )
        return json.dumps({
            "error": (
                f"Security policy mismatch for '{svc.name}': SSH host '{host}' "
                "does not match pinned policy. Service has been locked."
            )
        })

    confirm_err = await _enforce_confirm_each_use(svc, entry, "ssh_command")
    if confirm_err is not None:
        return confirm_err

    tmp_pub_path: Path | None = None
    try:
        ssh_env = await asyncio.to_thread(private_ssh_agent.build_ssh_env)
        auth_sock = str(private_ssh_agent.auth_sock)
        ssh_cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            f"ConnectTimeout={min(timeout, 10)}",
            "-o",
            f"IdentityAgent={auth_sock}",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ClearAllForwardings=yes",
        ]
        pubkeys = private_ssh_agent.get_service_pubkeys(svc.name)
        if pubkeys:
            fd, tmp_name = tempfile.mkstemp(prefix="km-ssh-pub-", suffix=".pub")
            try:
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(pubkeys) + "\n")
                tmp_pub_path = Path(tmp_name)
                if os.name == "nt":
                    secure_chmod_file(tmp_pub_path, 0o600)
                ssh_cmd.extend(["-o", "IdentitiesOnly=yes", "-i", str(tmp_pub_path)])
            except Exception:
                try:
                    os.close(fd)
                except OSError:
                    pass
                Path(tmp_name).unlink(missing_ok=True)
                tmp_pub_path = None
        ssh_cmd.extend(["--", host, command])

        result = await asyncio.to_thread(
            subprocess.run,
            ssh_cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=ssh_env,
        )

        safe_stdout = scrub_secrets(result.stdout, store)
        safe_stderr = scrub_secrets(result.stderr, store)
        audit_log.record(
            service=svc.name,
            tool="ssh_command",
            target=audit_target,
            ok=(result.returncode == 0),
            detail=f"exit {result.returncode}",
        )
        return json.dumps(
            {
                "exit_code": result.returncode,
                "stdout": safe_stdout,
                "stderr": safe_stderr,
            },
            indent=2,
        )

    except subprocess.TimeoutExpired:
        detail = f"SSH command timed out after {timeout}s"
        audit_log.record(
            service=svc.name,
            tool="ssh_command",
            target=audit_target,
            ok=False,
            detail=detail,
        )
        return json.dumps({"error": detail})
    except Exception as exc:
        safe_exc = scrub_secrets(str(exc), store)
        audit_log.record(
            service=svc.name,
            tool="ssh_command",
            target=audit_target,
            ok=False,
            detail=f"SSH command failed: {safe_exc}",
        )
        return json.dumps({"error": f"SSH command failed: {safe_exc}"})
    finally:
        if tmp_pub_path is not None:
            tmp_pub_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# App-Only Tools (Capability-Gated to io.modelcontextprotocol/ui)
# ---------------------------------------------------------------------------
@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_state(ctx: Context | None = None) -> str:
    """Return full non-secret vault state and audit log for the MCP App UI."""
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    manifest.load()
    return json.dumps(_build_vault_state(), indent=2)


async def _unlock_service_internal(
    service: str,
    password: str = "",
    ttl: str = "4h",
    auth_method: str = "auto",
    slot_id: str | None = None,
    *,
    tool_name: str = "km_app_unlock",
    allow_empty_ssh_passphrase: bool = False,
) -> dict[str, Any]:
    """Shared server-side unlock implementation for MCP App UI and local CLI IPC."""
    global _verified_manifest_state

    try:
        validate_service_name(service)
        ttl_seconds = parse_duration(ttl)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}

    if auth_method not in ("auto", "tap", "password"):
        return {
            "ok": False,
            "error": (
                f"Invalid auth_method: {auth_method!r}. "
                "Expected 'auto', 'tap', or 'password'."
            ),
        }

    manifest.load()
    try:
        svc = manifest.get_service(service)
    except KeyError:
        return {"ok": False, "error": f"Unknown service: '{service}'"}

    if svc.type == ServiceType.OAUTH:
        cmd_hint = svc.unlock_command or f"key-manager unlock {service} {ttl}"
        return {
            "ok": False,
            "error": (
                f"Service '{service}' uses an external OAuth flow. "
                f"Run `{cmd_hint}` in your terminal."
            ),
        }

    ver = vault.detect_version(service)

    # Vault v2 envelope unlock (v2 secret or v2 vault-stored SSH key/passphrase)
    if vault.is_v2_initialized() and ver == "v2":
        vmk, err = await _acquire_vmk(
            password=password,
            auth_method=auth_method,
            slot_id=slot_id,
            reason=f"Unlock '{service}' for {ttl}",
            rate_limit_key=service,
        )
        if err is not None or vmk is None:
            return err or {"ok": False, "error": "Unlock failed."}

        try:
            meta = vault.load_metadata()
            canonical = manifest.canonical_bytes()
            valid_mac = await asyncio.to_thread(
                vault.verify_manifest_bytes, canonical, vmk
            )
            if not valid_mac:
                audit_log.record(
                    service=service,
                    tool=tool_name,
                    target="policy_mismatch",
                    ok=False,
                    detail="policy_mismatch: manifest_mac missing or verification failed",
                )
                return {
                    "ok": False,
                    "error": (
                        "Manifest integrity check failed "
                        "(manifest_mac missing or mismatch). Review manifest.yaml "
                        "and re-sign with your Master Password."
                    ),
                    "manifest_tampered": True,
                }
            assert meta.manifest_mac is not None
            mac = meta.manifest_mac
            _verified_manifest_state = (mac, manifest.canonical_sha256())

            try:
                pt_buf = await asyncio.to_thread(
                    vault.load_with_vmk, service, vmk, meta.vault_id
                )
            except (FileNotFoundError, ValueError) as exc:
                return {"ok": False, "error": str(exc)}

            try:
                if svc.type == ServiceType.SECRET:
                    store.load(
                        service,
                        pt_buf,
                        ttl_seconds,
                        pinned_policy=svc.policy_snapshot(),
                        pinned_manifest_mac=mac,
                    )
                else:
                    ok, ssh_err = await _load_v2_ssh_material(
                        service, svc, pt_buf, ttl_seconds
                    )
                    if not ok:
                        return {
                            "ok": False,
                            "error": ssh_err or "SSH unlock failed",
                        }
                    store.load(
                        service,
                        b"__ssh_agent__",
                        ttl_seconds,
                        pinned_policy=svc.policy_snapshot(),
                        pinned_manifest_mac=mac,
                    )
            finally:
                zero_bytes(pt_buf)

            audit_log.record(
                service=service,
                tool=tool_name,
                target=auth_method,
                ok=True,
                detail=f"ttl={ttl}",
            )
            return {"ok": True, "entry": _service_summary(svc)}
        finally:
            zero_bytes(vmk)

    # Vault-managed service missing its .enc file on an initialized v2 vault
    if (
        vault.is_v2_initialized()
        and ver == "missing"
        and (
            svc.type == ServiceType.SECRET
            or (svc.type == ServiceType.SSH and svc.ssh_managed_in_vault)
        )
    ):
        return {
            "ok": False,
            "error": (
                f"No encrypted vault file found for '{service}'. "
                "Import a secret first."
            ),
        }

    # Legacy v1 .enc secret or direct-passphrase linked SSH key
    if auth_method == "tap":
        return {
            "ok": False,
            "error": (
                f"Service '{service}' uses legacy v1 or passphrase authentication; "
                "migrate to Vault v2 to enable tap unlock."
            ),
        }

    if not isinstance(password, str) or (
        not password and not (allow_empty_ssh_passphrase and svc.type == ServiceType.SSH)
    ):
        return {"ok": False, "error": "Password is required."}

    retry_after = rate_limiter.check(service)
    if retry_after > 0:
        return {
            "ok": False,
            "error": (
                f"Too many failed attempts for '{service}'. "
                f"Try again in {retry_after}s."
            ),
            "retry_after_seconds": retry_after,
        }

    if svc.type == ServiceType.SECRET:
        try:
            plaintext = await asyncio.to_thread(vault.load, service, password)
        except FileNotFoundError:
            return {
                "ok": False,
                "error": (
                    f"No encrypted vault file found for '{service}'. "
                    "Import a secret first."
                ),
            }
        except ValueError:
            cooldown = rate_limiter.record_failure(service)
            err_msg = (
                f"Wrong password for '{service}'. Too many failed attempts; "
                f"try again in {cooldown}s."
                if cooldown > 0
                else f"Wrong password for '{service}'."
            )
            return {
                "ok": False,
                "error": err_msg,
                "retry_after_seconds": cooldown,
            }

        pt_buf = bytearray(plaintext)
        try:
            rate_limiter.record_success(service)
            store.load(
                service,
                pt_buf,
                ttl_seconds,
                pinned_policy=svc.policy_snapshot(),
            )
        finally:
            zero_bytes(pt_buf)
        return {"ok": True, "entry": _service_summary(svc)}

    # svc.type == ServiceType.SSH (direct passphrase against linked key_path)
    ok, err = await asyncio.to_thread(
        private_ssh_agent.load_key_file,
        service,
        svc.key_path,
        password,
        ttl_seconds,
    )
    if not ok:
        cooldown = rate_limiter.record_failure(service)
        safe_err = (err or "SSH unlock failed").replace(password, "[REDACTED]")
        return {
            "ok": False,
            "error": safe_err,
            "retry_after_seconds": cooldown,
        }

    rate_limiter.record_success(service)
    store.load(
        service,
        b"__ssh_agent__",
        ttl_seconds,
        pinned_policy=svc.policy_snapshot(),
    )
    return {"ok": True, "entry": _service_summary(svc)}


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_unlock(
    service: str,
    password: str = "",
    ttl: str = "4h",
    auth_method: str = "auto",
    slot_id: str | None = None,
    ctx: Context | None = None,
) -> str:
    """Unlock or refresh TTL of a service credential from the MCP App UI."""
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    result = await _unlock_service_internal(
        service=service,
        password=password,
        ttl=ttl,
        auth_method=auth_method,
        slot_id=slot_id,
        tool_name="km_app_unlock",
    )
    return json.dumps(result)


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_lock(
    service: str | None = None,
    all: bool = False,
    ctx: Context | None = None,
) -> str:
    """Lock one or all credentials from memory and unload isolated SSH keys."""
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    manifest.load()

    if all:
        await asyncio.to_thread(private_ssh_agent.unload_all)
        count = store.unload_all()
        return json.dumps({"ok": True, "removed": count > 0, "count": count})

    if service is None:
        return json.dumps({
            "ok": False,
            "error": "Service name is required unless all=True.",
        })

    try:
        validate_service_name(service)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    if service in manifest:
        svc = manifest.get_service(service)
        if svc.type == ServiceType.SSH:
            await asyncio.to_thread(
                private_ssh_agent.unload_service, svc.name, svc.key_path
            )
    else:
        entry = store.get(service)
        if (
            entry is not None
            and entry.pinned_policy is not None
            and entry.pinned_policy.type == ServiceType.SSH.value
        ):
            await asyncio.to_thread(
                private_ssh_agent.unload_service,
                service,
                entry.pinned_policy.key_path or None,
            )

    removed = store.unload(service)
    return json.dumps({
        "ok": True,
        "removed": removed,
        "count": 1 if removed else 0,
    })


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_add_service(
    service: str,
    type: str,
    description: str = "",
    ttl: str = "4h",
    env_var: str = "",
    base_url: str = "",
    auth_header: str = "Authorization",
    auth_prefix: str = "Bearer ",
    key_path: str = "",
    ssh_host: str = "",
    unlock_command: str = "",
    secret_value: str | None = None,
    vault_password: str | None = None,
    unlock_immediately: bool = False,
    auth_method: str = "auto",
    slot_id: str | None = None,
    allowed_commands: list[str] | None = None,
    allow_shell: bool | None = None,
    lock_on_sleep: bool = False,
    confirm_each_use: bool = False,
    ssh_managed_in_vault: bool = False,
    overwrite: bool = False,
    ctx: Context | None = None,
) -> str:
    """Register a service in the manifest and optionally encrypt/unlock its secret."""
    global _verified_manifest_state
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    try:
        validate_service_name(service)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    try:
        svc_type = ServiceType(type)
    except ValueError:
        return json.dumps({
            "ok": False,
            "error": (
                f"Invalid service type: {type!r}. Expected secret, ssh, or oauth."
            ),
        })

    try:
        ttl_seconds = parse_duration(ttl)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    can_store_vault_secret = svc_type == ServiceType.SECRET or (
        svc_type == ServiceType.SSH and bool(ssh_managed_in_vault)
    )
    if can_store_vault_secret:
        if secret_value is not None:
            if not isinstance(secret_value, str) or not secret_value:
                return json.dumps({
                    "ok": False,
                    "error": "secret_value must be non-empty when provided.",
                })
            if not vault.is_v2_initialized() and (
                not isinstance(vault_password, str) or not vault_password
            ):
                return json.dumps({
                    "ok": False,
                    "error": "vault_password is required when saving secret_value.",
                })
        elif unlock_immediately:
            return json.dumps({
                "ok": False,
                "error": (
                    "secret_value is required when unlock_immediately=True."
                ),
            })
    elif secret_value is not None:
        return json.dumps({
            "ok": False,
            "error": (
                "Only 'secret' services (or 'ssh' with ssh_managed_in_vault=True) "
                f"can store a secret_value (got '{svc_type.value}')."
            ),
        })

    auth = (
        AuthConfig(
            base_url=base_url,
            header=auth_header or "Authorization",
            prefix=auth_prefix if auth_prefix is not None else "Bearer ",
        )
        if base_url
        else None
    )

    try:
        config = ServiceConfig(
            name=service,
            type=svc_type,
            description=description or "",
            default_ttl=ttl,
            vault_file=f"{service}.enc" if can_store_vault_secret else "",
            env_var=env_var,
            auth=auth,
            key_path=key_path,
            ssh_host=ssh_host,
            unlock_command=unlock_command,
            allowed_commands=(
                list(allowed_commands) if allowed_commands is not None else []
            ),
            allow_shell=allow_shell,
            lock_on_sleep=bool(lock_on_sleep),
            confirm_each_use=bool(confirm_each_use),
            ssh_managed_in_vault=(
                bool(ssh_managed_in_vault) if svc_type == ServiceType.SSH else False
            ),
        )
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    manifest.load()

    if (service in manifest or vault.exists(service)) and not overwrite:
        return json.dumps({
            "ok": False,
            "error": (
                f"Service '{service}' already exists. "
                "Remove it first or pass overwrite=True to replace it."
            ),
        })

    if vault.is_v2_initialized():
        vmk, err = await _acquire_vmk(
            password=vault_password or "",
            auth_method=auth_method,
            slot_id=slot_id,
            reason=(
                f"Encrypt secret for '{service}'"
                if can_store_vault_secret and secret_value is not None
                else f"Save service '{service}' in manifest"
            ),
            rate_limit_key=_VAULT_MASTER_RATE_KEY,
        )
        if err is not None or vmk is None:
            return json.dumps(err)

        secret_buf: bytearray | None = None
        try:
            meta = vault.load_metadata()
            valid_mac = await asyncio.to_thread(
                vault.verify_manifest_bytes,
                manifest.canonical_bytes(),
                vmk,
            )
            if not valid_mac:
                audit_log.record(
                    service=service,
                    tool="km_app_add_service",
                    target="policy_mismatch",
                    ok=False,
                    detail="policy_mismatch: manifest_mac missing or verification failed",
                )
                return json.dumps({
                    "ok": False,
                    "error": (
                        "Manifest integrity check failed "
                        "(manifest_mac missing or mismatch). Review manifest.yaml "
                        "and re-sign with your Master Password."
                    ),
                    "manifest_tampered": True,
                })

            if can_store_vault_secret and secret_value is not None:
                secret_buf = bytearray(secret_value.encode("utf-8"))
                await asyncio.to_thread(
                    vault.store_with_vmk, service, secret_buf, vmk, meta.vault_id
                )

            manifest.add_service(config)
            manifest.save()
            mac = await asyncio.to_thread(
                vault.sign_manifest_bytes, manifest.canonical_bytes(), vmk
            )
            _verified_manifest_state = (mac, manifest.canonical_sha256())
            _sync_active_entries_manifest_mac(mac)

            if can_store_vault_secret and secret_value is not None and unlock_immediately:
                assert secret_buf is not None
                if svc_type == ServiceType.SECRET:
                    store.load(
                        service,
                        secret_buf,
                        ttl_seconds,
                        pinned_policy=config.policy_snapshot(),
                        pinned_manifest_mac=mac,
                    )
                else:
                    ok, ssh_err = await _load_v2_ssh_material(
                        service, config, secret_buf, ttl_seconds
                    )
                    if not ok:
                        return json.dumps({
                            "ok": False,
                            "error": ssh_err or "SSH unlock failed",
                        })
                    store.load(
                        service,
                        b"__ssh_agent__",
                        ttl_seconds,
                        pinned_policy=config.policy_snapshot(),
                        pinned_manifest_mac=mac,
                    )
        finally:
            zero_bytes(secret_buf)
            zero_bytes(vmk)
    elif can_store_vault_secret and secret_value is not None:
        assert vault_password is not None
        secret_buf = bytearray(secret_value.encode("utf-8"))
        try:
            await asyncio.to_thread(
                vault.store, service, bytes(secret_buf), vault_password
            )
            manifest.add_service(config)
            manifest.save()
            if unlock_immediately:
                if svc_type == ServiceType.SECRET:
                    store.load(
                        service,
                        secret_buf,
                        ttl_seconds,
                        pinned_policy=config.policy_snapshot(),
                    )
                else:
                    ok, ssh_err = await _load_v2_ssh_material(
                        service, config, secret_buf, ttl_seconds
                    )
                    if not ok:
                        return json.dumps({
                            "ok": False,
                            "error": ssh_err or "SSH unlock failed",
                        })
                    store.load(
                        service,
                        b"__ssh_agent__",
                        ttl_seconds,
                        pinned_policy=config.policy_snapshot(),
                    )
        finally:
            zero_bytes(secret_buf)
    else:
        manifest.add_service(config)
        manifest.save()

    return json.dumps({"ok": True, "entry": _service_summary(config)})


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_import_secret(
    service: str,
    secret_value: str,
    vault_password: str = "",
    unlock_immediately: bool = False,
    ttl: str = "4h",
    auth_method: str = "auto",
    slot_id: str | None = None,
    ctx: Context | None = None,
) -> str:
    """Encrypt or rotate the vault secret for a secret or vault-managed SSH service."""
    global _verified_manifest_state
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    try:
        validate_service_name(service)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    if not isinstance(secret_value, str) or not secret_value:
        return json.dumps({"ok": False, "error": "secret_value must be non-empty."})

    if not vault.is_v2_initialized() and (
        not isinstance(vault_password, str) or not vault_password
    ):
        return json.dumps({"ok": False, "error": "vault_password must be non-empty."})

    try:
        ttl_seconds = parse_duration(ttl)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    manifest.load()
    try:
        svc = manifest.get_service(service)
    except KeyError:
        return json.dumps({"ok": False, "error": f"Unknown service: '{service}'"})

    can_store = svc.type == ServiceType.SECRET or (
        svc.type == ServiceType.SSH and svc.ssh_managed_in_vault
    )
    if not can_store:
        return json.dumps({
            "ok": False,
            "error": (
                f"Service '{service}' is type '{svc.type.value}', not 'secret'. "
                "Only secret-type (or ssh_managed_in_vault) credentials are stored "
                "in the vault."
            ),
        })

    if vault.is_v2_initialized():
        vmk, err = await _acquire_vmk(
            password=vault_password or "",
            auth_method=auth_method,
            slot_id=slot_id,
            reason=f"Import secret for '{service}'",
            rate_limit_key=service,
        )
        if err is not None or vmk is None:
            return json.dumps(err)

        secret_buf: bytearray | None = None
        try:
            meta = vault.load_metadata()
            valid_mac = await asyncio.to_thread(
                vault.verify_manifest_bytes, manifest.canonical_bytes(), vmk
            )
            if not valid_mac:
                audit_log.record(
                    service=service,
                    tool="km_app_import_secret",
                    target="policy_mismatch",
                    ok=False,
                    detail="policy_mismatch: manifest_mac missing or verification failed",
                )
                return json.dumps({
                    "ok": False,
                    "error": (
                        "Manifest integrity check failed "
                        "(manifest_mac missing or mismatch). Review manifest.yaml "
                        "and re-sign with your Master Password."
                    ),
                    "manifest_tampered": True,
                })

            secret_buf = bytearray(secret_value.encode("utf-8"))
            await asyncio.to_thread(
                vault.store_with_vmk, service, secret_buf, vmk, meta.vault_id
            )
            if not svc.vault_file:
                svc.vault_file = f"{service}.enc"
                manifest.save()

            mac = await asyncio.to_thread(
                vault.sign_manifest_bytes, manifest.canonical_bytes(), vmk
            )
            _verified_manifest_state = (mac, manifest.canonical_sha256())
            _sync_active_entries_manifest_mac(mac)

            if unlock_immediately:
                if svc.type == ServiceType.SECRET:
                    store.load(
                        service,
                        secret_buf,
                        ttl_seconds,
                        pinned_policy=svc.policy_snapshot(),
                        pinned_manifest_mac=mac,
                    )
                else:
                    ok, ssh_err = await _load_v2_ssh_material(
                        service, svc, secret_buf, ttl_seconds
                    )
                    if not ok:
                        return json.dumps({
                            "ok": False,
                            "error": ssh_err or "SSH unlock failed",
                        })
                    store.load(
                        service,
                        b"__ssh_agent__",
                        ttl_seconds,
                        pinned_policy=svc.policy_snapshot(),
                        pinned_manifest_mac=mac,
                    )
        finally:
            zero_bytes(secret_buf)
            zero_bytes(vmk)
    else:
        secret_buf = bytearray(secret_value.encode("utf-8"))
        try:
            await asyncio.to_thread(
                vault.store, service, bytes(secret_buf), vault_password
            )
            if not svc.vault_file:
                svc.vault_file = f"{service}.enc"
                manifest.save()
            if unlock_immediately:
                if svc.type == ServiceType.SECRET:
                    store.load(
                        service,
                        secret_buf,
                        ttl_seconds,
                        pinned_policy=svc.policy_snapshot(),
                    )
                else:
                    ok, ssh_err = await _load_v2_ssh_material(
                        service, svc, secret_buf, ttl_seconds
                    )
                    if not ok:
                        return json.dumps({
                            "ok": False,
                            "error": ssh_err or "SSH unlock failed",
                        })
                    store.load(
                        service,
                        b"__ssh_agent__",
                        ttl_seconds,
                        pinned_policy=svc.policy_snapshot(),
                    )
        finally:
            zero_bytes(secret_buf)

    return json.dumps({"ok": True, "entry": _service_summary(svc)})


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_remove_service(
    service: str,
    delete_vault_file: bool = False,
    vault_password: str = "",
    auth_method: str = "auto",
    slot_id: str | None = None,
    ctx: Context | None = None,
) -> str:
    """Unload, unregister from manifest, and optionally delete a service's vault file."""
    global _verified_manifest_state
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    try:
        validate_service_name(service)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    manifest.load()
    if service not in manifest:
        return json.dumps({"ok": False, "error": f"Unknown service: '{service}'"})

    if vault.is_v2_initialized():
        vmk, err = await _acquire_vmk(
            password=vault_password or "",
            auth_method=auth_method,
            slot_id=slot_id,
            reason=f"Remove service '{service}' from manifest",
            rate_limit_key=_VAULT_MASTER_RATE_KEY,
        )
        if err is not None or vmk is None:
            return json.dumps(err)

        try:
            valid_mac = await asyncio.to_thread(
                vault.verify_manifest_bytes, manifest.canonical_bytes(), vmk
            )
            if not valid_mac:
                audit_log.record(
                    service=service,
                    tool="km_app_remove_service",
                    target="policy_mismatch",
                    ok=False,
                    detail="policy_mismatch: manifest_mac missing or verification failed",
                )
                return json.dumps({
                    "ok": False,
                    "error": (
                        "Manifest integrity check failed "
                        "(manifest_mac missing or mismatch). Review manifest.yaml "
                        "and re-sign with your Master Password."
                    ),
                    "manifest_tampered": True,
                })

            svc = manifest.remove_service(service)
            if svc.type == ServiceType.SSH:
                await asyncio.to_thread(
                    private_ssh_agent.unload_service, svc.name, svc.key_path
                )

            store.unload(service)
            manifest.save()
            mac = await asyncio.to_thread(
                vault.sign_manifest_bytes, manifest.canonical_bytes(), vmk
            )
            _verified_manifest_state = (mac, manifest.canonical_sha256())
            _sync_active_entries_manifest_mac(mac)
            deleted_vault_file = vault.delete(service) if delete_vault_file else False
        finally:
            zero_bytes(vmk)
    else:
        svc = manifest.remove_service(service)
        if svc.type == ServiceType.SSH:
            await asyncio.to_thread(
                private_ssh_agent.unload_service, svc.name, svc.key_path
            )
        store.unload(service)
        manifest.save()
        deleted_vault_file = vault.delete(service) if delete_vault_file else False

    return json.dumps({
        "ok": True,
        "service": service,
        "deleted_vault_file": deleted_vault_file,
    })


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_resign_manifest(
    master_password: str,
    ctx: Context | None = None,
) -> str:
    """Verify Master Password and re-sign manifest.yaml after an out-of-band edit."""
    global _verified_manifest_state
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    if not vault.is_v2_initialized():
        return json.dumps({"ok": False, "error": "Vault v2 is not initialized."})
    if not isinstance(master_password, str) or not master_password:
        return json.dumps({"ok": False, "error": "Master password is required."})

    vmk, err = await _acquire_vmk(
        password=master_password,
        auth_method="password",
        reason="Re-sign manifest.yaml",
        rate_limit_key=_VAULT_MASTER_RATE_KEY,
    )
    if err is not None or vmk is None:
        return json.dumps(err)

    try:
        manifest.load()
        mac = await asyncio.to_thread(
            vault.sign_manifest_bytes, manifest.canonical_bytes(), vmk
        )
        _verified_manifest_state = (mac, manifest.canonical_sha256())
        _sync_active_entries_manifest_mac(mac)
        audit_log.record(
            service="vault",
            tool="km_app_resign_manifest",
            target="manifest.yaml",
            ok=True,
            detail="resigned",
        )
        return json.dumps({"ok": True, "vault_security": _vault_security_summary()})
    finally:
        zero_bytes(vmk)


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_vault_init(
    master_password: str,
    enroll_slot_type: str | None = None,
    slot_label: str = "",
    session_mode: str = "keychain_plus_tap",
    auto_lock_on_system_sleep: bool = True,
    ctx: Context | None = None,
) -> str:
    """Initialize a new Vault v2 envelope (`vault.meta.json`) and optionally enroll a tap slot."""
    global _verified_manifest_state
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    if not isinstance(master_password, str) or not master_password:
        return json.dumps({"ok": False, "error": "Master password is required."})
    if session_mode not in SESSION_MODES:
        return json.dumps({
            "ok": False,
            "error": f"Unsupported session_mode: {session_mode!r}",
        })
    if enroll_slot_type is not None and enroll_slot_type not in TAP_SLOT_TYPES:
        return json.dumps({
            "ok": False,
            "error": f"Unsupported tap slot_type: {enroll_slot_type!r}",
        })

    manifest.load()
    try:
        await asyncio.to_thread(
            vault.init_v2,
            master_password,
            session_mode=session_mode,
            auto_lock_on_system_sleep=bool(auto_lock_on_system_sleep),
        )
    except (FileExistsError, ValueError) as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    vmk = await asyncio.to_thread(vault.unlock_vmk_with_password, master_password)
    try:
        mac = await asyncio.to_thread(
            vault.sign_manifest_bytes, manifest.canonical_bytes(), vmk
        )
        _verified_manifest_state = (mac, manifest.canonical_sha256())
        _sync_active_entries_manifest_mac(mac)

        if enroll_slot_type is not None:
            _, enroll_err = await _enroll_slot_for_v2(
                slot_type=enroll_slot_type,
                master_password=master_password,
                vmk=vmk,
                label=slot_label,
                session_mode=session_mode,
            )
            if enroll_err is not None:
                return json.dumps(enroll_err)
    finally:
        zero_bytes(vmk)

    audit_log.record(
        service="vault",
        tool="km_app_vault_init",
        target=session_mode,
        ok=True,
        detail=f"enrolled={enroll_slot_type or 'none'}",
    )
    return json.dumps({"ok": True, "vault_security": _vault_security_summary()})


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_vault_migrate(
    master_password: str,
    default_v1_password: str = "",
    per_service_passwords: dict[str, str] | None = None,
    enroll_slot_type: str | None = None,
    slot_label: str = "",
    session_mode: str = "keychain_plus_tap",
    ctx: Context | None = None,
) -> str:
    """All-or-nothing migration of legacy v1 `.enc` files into Vault v2."""
    global _verified_manifest_state
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    if not isinstance(master_password, str) or not master_password:
        return json.dumps({"ok": False, "error": "Master password is required."})
    if session_mode not in SESSION_MODES:
        return json.dumps({
            "ok": False,
            "error": f"Unsupported session_mode: {session_mode!r}",
        })
    if enroll_slot_type is not None and enroll_slot_type not in TAP_SLOT_TYPES:
        return json.dumps({
            "ok": False,
            "error": f"Unsupported tap slot_type: {enroll_slot_type!r}",
        })

    manifest.load()
    try:
        res = await asyncio.to_thread(
            vault.migrate_all_v1,
            master_password,
            default_v1_password=default_v1_password,
            per_service_passwords=per_service_passwords,
            session_mode=session_mode,
        )
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    if not res.get("ok"):
        return json.dumps({
            "ok": False,
            "error": "Failed to decrypt one or more legacy v1 services.",
            "failed": res.get("failed", {}),
        })

    try:
        vmk = await asyncio.to_thread(vault.unlock_vmk_with_password, master_password)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    try:
        mac = await asyncio.to_thread(
            vault.sign_manifest_bytes, manifest.canonical_bytes(), vmk
        )
        _verified_manifest_state = (mac, manifest.canonical_sha256())
        _sync_active_entries_manifest_mac(mac)

        if enroll_slot_type is not None:
            _, enroll_err = await _enroll_slot_for_v2(
                slot_type=enroll_slot_type,
                master_password=master_password,
                vmk=vmk,
                label=slot_label,
                session_mode=session_mode,
            )
            if enroll_err is not None:
                return json.dumps(enroll_err)
    finally:
        zero_bytes(vmk)

    audit_log.record(
        service="vault",
        tool="km_app_vault_migrate",
        target=session_mode,
        ok=True,
        detail=f"migrated={len(res.get('migrated', []))}",
    )
    return json.dumps({
        "ok": True,
        "migrated": res.get("migrated", []),
        "already_v2": res.get("already_v2", []),
        "vault_security": _vault_security_summary(),
    })


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_vault_session(
    action: str,
    master_password: str = "",
    ttl: str = "8h",
    session_mode: str | None = None,
    ctx: Context | None = None,
) -> str:
    """Manage RAM session share (`seal`, `unseal`, or `set_mode`) for Vault v2."""
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    if action == "seal":
        vault_session_store.seal()
        audit_log.record(
            service="vault",
            tool="km_app_vault_session",
            target="seal",
            ok=True,
            detail="sealed",
        )
        return json.dumps({"ok": True, "vault_security": _vault_security_summary()})

    if action not in ("unseal", "set_mode"):
        return json.dumps({
            "ok": False,
            "error": (
                f"Invalid action: {action!r}. "
                "Expected 'unseal', 'seal', or 'set_mode'."
            ),
        })

    if not vault.is_v2_initialized():
        return json.dumps({"ok": False, "error": "Vault v2 is not initialized."})

    if action == "set_mode" and session_mode not in SESSION_MODES:
        return json.dumps({
            "ok": False,
            "error": f"Unsupported session_mode: {session_mode!r}",
        })

    if not isinstance(master_password, str) or not master_password:
        return json.dumps({"ok": False, "error": "Master password is required."})

    ttl_seconds = VaultSessionStore.default_ttl
    if action == "unseal":
        try:
            ttl_seconds = parse_duration(ttl)
        except ValueError as exc:
            return json.dumps({"ok": False, "error": str(exc)})

    vmk, err = await _acquire_vmk(
        password=master_password,
        auth_method="password",
        reason=f"Vault session {action}",
        rate_limit_key=_VAULT_MASTER_RATE_KEY,
    )
    if err is not None or vmk is None:
        return json.dumps(err)

    try:
        meta = vault.load_metadata()
        if action == "unseal":
            share_sess = derive_ram_session_share(vmk, meta.vault_id)
            try:
                vault_session_store.unseal(share_sess, ttl_seconds)
            finally:
                zero_bytes(share_sess)
            audit_log.record(
                service="vault",
                tool="km_app_vault_session",
                target="unseal",
                ok=True,
                detail=f"ttl={ttl}",
            )
            return json.dumps({
                "ok": True,
                "vault_security": _vault_security_summary(),
            })

        # action == "set_mode"
        assert session_mode is not None
        if meta.tap_slots() and session_mode != meta.session_mode:
            return json.dumps({
                "ok": False,
                "error": (
                    "Revoke existing tap slots before switching session_mode, "
                    "then re-enroll."
                ),
            })
        meta.session_mode = session_mode
        await asyncio.to_thread(vault.save_metadata, meta)
        if session_mode != "password_session_plus_tap":
            vault_session_store.seal()
        audit_log.record(
            service="vault",
            tool="km_app_vault_session",
            target="set_mode",
            ok=True,
            detail=f"mode={session_mode}",
        )
        return json.dumps({"ok": True, "vault_security": _vault_security_summary()})
    finally:
        zero_bytes(vmk)


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_slot_enroll(
    slot_type: str,
    master_password: str,
    label: str = "",
    session_mode: str | None = None,
    ctx: Context | None = None,
) -> str:
    """Enroll a hardware or biometric split-key tap slot in Vault v2."""
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    if slot_type not in TAP_SLOT_TYPES:
        return json.dumps({
            "ok": False,
            "error": f"Unsupported tap slot_type: {slot_type!r}",
        })
    if session_mode is not None and session_mode not in SESSION_MODES:
        return json.dumps({
            "ok": False,
            "error": f"Unsupported session_mode: {session_mode!r}",
        })
    if not vault.is_v2_initialized():
        return json.dumps({"ok": False, "error": "Vault v2 is not initialized."})
    if not isinstance(master_password, str) or not master_password:
        return json.dumps({"ok": False, "error": "Master password is required."})

    vmk, err = await _acquire_vmk(
        password=master_password,
        auth_method="password",
        reason=f"Enroll {slot_type} slot",
        rate_limit_key=_VAULT_MASTER_RATE_KEY,
    )
    if err is not None or vmk is None:
        return json.dumps(err)

    try:
        slot, enroll_err = await _enroll_slot_for_v2(
            slot_type=slot_type,
            master_password=master_password,
            vmk=vmk,
            label=label,
            session_mode=session_mode,
        )
        if enroll_err is not None or slot is None:
            return json.dumps(enroll_err)
    finally:
        zero_bytes(vmk)

    audit_log.record(
        service="vault",
        tool="km_app_slot_enroll",
        target=slot.slot_id,
        ok=True,
        detail=f"type={slot_type}",
    )
    return json.dumps({
        "ok": True,
        "slot": slot.public_summary(),
        "vault_security": _vault_security_summary(),
    })


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_slot_revoke(
    slot_id: str,
    master_password: str,
    ctx: Context | None = None,
) -> str:
    """Revoke a non-last key slot from Vault v2 and clean up provider state."""
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    try:
        validate_slot_id(slot_id)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    if not vault.is_v2_initialized():
        return json.dumps({"ok": False, "error": "Vault v2 is not initialized."})
    if not isinstance(master_password, str) or not master_password:
        return json.dumps({"ok": False, "error": "Master password is required."})

    retry_after = rate_limiter.check(_VAULT_MASTER_RATE_KEY)
    if retry_after > 0:
        return json.dumps({
            "ok": False,
            "error": (
                "Too many failed attempts. "
                f"Try again in {retry_after}s."
            ),
            "retry_after_seconds": retry_after,
        })

    try:
        removed = await asyncio.to_thread(
            vault.revoke_slot, slot_id, master_password
        )
    except KeyError as exc:
        err_msg = exc.args[0] if exc.args else str(exc)
        return json.dumps({"ok": False, "error": str(err_msg)})
    except ValueError as exc:
        msg = str(exc)
        if "Wrong password" in msg or "Wrong credentials" in msg:
            cooldown = rate_limiter.record_failure(_VAULT_MASTER_RATE_KEY)
            return json.dumps({
                "ok": False,
                "error": msg,
                "retry_after_seconds": cooldown,
            })
        return json.dumps({"ok": False, "error": msg})

    rate_limiter.record_success(_VAULT_MASTER_RATE_KEY)

    if removed.slot_type in TAP_SLOT_TYPES:
        try:
            meta = vault.load_metadata()
            provider = provider_registry.get(removed.slot_type)
            await asyncio.to_thread(
                provider.revoke,
                meta.vault_id,
                removed.slot_id,
                removed.provider_params,
            )
        except Exception:
            pass

    audit_log.record(
        service="vault",
        tool="km_app_slot_revoke",
        target=slot_id,
        ok=True,
        detail=f"type={removed.slot_type}",
    )
    return json.dumps({
        "ok": True,
        "revoked_slot_id": slot_id,
        "vault_security": _vault_security_summary(),
    })


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_change_master_password(
    current_password: str,
    new_password: str,
    ctx: Context | None = None,
) -> str:
    """Rotate the Vault v2 Master Password slot without re-encrypting service files."""
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    if not vault.is_v2_initialized():
        return json.dumps({"ok": False, "error": "Vault v2 is not initialized."})
    if not isinstance(current_password, str) or not current_password:
        return json.dumps({"ok": False, "error": "Current password is required."})
    if not isinstance(new_password, str) or not new_password:
        return json.dumps({"ok": False, "error": "New master password is required."})

    retry_after = rate_limiter.check(_VAULT_MASTER_RATE_KEY)
    if retry_after > 0:
        return json.dumps({
            "ok": False,
            "error": (
                "Too many failed attempts. "
                f"Try again in {retry_after}s."
            ),
            "retry_after_seconds": retry_after,
        })

    try:
        rotated = await asyncio.to_thread(
            vault.change_master_password, current_password, new_password
        )
    except KeyError as exc:
        err_msg = exc.args[0] if exc.args else str(exc)
        return json.dumps({"ok": False, "error": str(err_msg)})
    except ValueError as exc:
        msg = str(exc)
        if "Wrong password" in msg or "Wrong credentials" in msg:
            cooldown = rate_limiter.record_failure(_VAULT_MASTER_RATE_KEY)
            return json.dumps({
                "ok": False,
                "error": msg,
                "retry_after_seconds": cooldown,
            })
        return json.dumps({"ok": False, "error": msg})

    rate_limiter.record_success(_VAULT_MASTER_RATE_KEY)
    audit_log.record(
        service="vault",
        tool="km_app_change_master_password",
        target=rotated.slot_id,
        ok=True,
        detail="rotated",
    )
    return json.dumps({
        "ok": True,
        "slot": rotated.public_summary(),
        "vault_security": _vault_security_summary(),
    })


# ---------------------------------------------------------------------------
# Lifecycle & System Sleep Hook
# ---------------------------------------------------------------------------
def handle_system_sleep() -> dict[str, Any]:
    """Unload sleep-sensitive services and optionally seal the RAM session share."""
    manifest.load()
    unloaded = store.unload_sleep_sensitive()
    for svc_name in unloaded:
        if svc_name in manifest:
            svc = manifest.get_service(svc_name)
            if svc.type == ServiceType.SSH:
                private_ssh_agent.unload_service(svc_name, svc.key_path)
        else:
            private_ssh_agent.unload_service(svc_name)

    if vault.is_v2_initialized() and vault.load_metadata().auto_lock_on_system_sleep:
        sealed = vault_session_store.seal()
    else:
        sealed = False

    audit_log.record(
        service="vault",
        tool="system_sleep",
        target="sleep",
        ok=True,
        detail=f"unloaded={len(unloaded)} session_sealed={sealed}",
    )
    return {"unloaded": unloaded, "session_sealed": sealed}


def _auto_lock_on_system_sleep_enabled() -> bool:
    """Return v2 ``auto_lock_on_system_sleep`` (default ``True`` when unconfigured)."""
    try:
        if not vault.is_v2_initialized():
            return True
        return vault.load_metadata().auto_lock_on_system_sleep is not False
    except (OSError, ValueError):
        logger.warning("Unable to read vault metadata; sealing session on wake")
        return True


def _handle_system_sleep_wake(event: SleepWakeEvent) -> dict[str, Any]:
    """Selectively auto-lock after a genuine full system sleep wake.

    Only services with ``lock_on_sleep == True`` are unloaded (plus SSH key
    removal from the private agent); everything else stays unlocked until its
    normal TTL. The RAM ``Share_session`` is sealed when
    ``auto_lock_on_system_sleep`` is enabled. Returns a non-secret summary.
    """
    try:
        manifest.load()
    except Exception:  # noqa: BLE001 - fall back to pinned policies only
        logger.warning("Manifest reload failed during system wake auto-lock")

    locked_services: list[str] = []
    for status_row in store.status():
        service_name = status_row["service"]
        entry = store.get(service_name)
        if entry is None:
            continue
        svc_cfg = manifest.services.get(service_name)
        policy = entry.pinned_policy
        if policy is not None:
            should_lock_on_sleep = policy.lock_on_sleep is True
        elif svc_cfg is not None:
            should_lock_on_sleep = bool(svc_cfg.lock_on_sleep)
        else:
            should_lock_on_sleep = False
        if not should_lock_on_sleep:
            continue

        is_ssh = (
            policy is not None and policy.type == ServiceType.SSH.value
        ) or (svc_cfg is not None and svc_cfg.type == ServiceType.SSH)
        if is_ssh:
            key_path = (policy.key_path if policy is not None else "") or (
                svc_cfg.key_path if svc_cfg is not None else ""
            )
            try:
                private_ssh_agent.unload_service(service_name, key_path or None)
            except Exception:  # noqa: BLE001 - best-effort key removal
                logger.warning(
                    "Failed to unload SSH key for %s on system wake", service_name
                )
        store.unload(service_name)
        locked_services.append(service_name)
        audit_log.record(
            service=service_name,
            tool="system_sleep_lock",
            target="system_wake",
            ok=True,
            detail=f"Auto-locked on system sleep wake ({event.reason})",
        )

    session_sealed = False
    if _auto_lock_on_system_sleep_enabled() and vault_session_store.is_unsealed:
        session_sealed = vault_session_store.seal()
        if session_sealed:
            audit_log.record(
                service="vault_session",
                tool="system_sleep_lock",
                target="system_wake",
                ok=True,
                detail=(
                    f"Sealed RAM vault session on system sleep wake ({event.reason})"
                ),
            )

    return {
        "locked_services": locked_services,
        "session_sealed": session_sealed,
        "reason": event.reason,
    }


sleep_monitor = SleepMonitor(_handle_system_sleep_wake)


def _startup() -> None:
    """Initialize the key-manager MCP server."""
    disable_core_dumps()
    secure_mkdir(KEY_MANAGER_DIR, 0o700)
    manifest.load()
    store.start_reaper()
    socket_server.start()
    sleep_monitor.start()
    logger.info(
        "Key Manager MCP server started (%d services configured)",
        len(manifest.services),
    )


def _shutdown() -> None:
    """Clean up resources."""
    socket_server.stop()
    private_ssh_agent.stop()
    vault_session_store.seal()
    sleep_monitor.stop()
    store.stop_reaper()
    store.unload_all()
    logger.info("Key Manager MCP server stopped")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import atexit

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    )

    _startup()
    atexit.register(_shutdown)
    mcp.run()
