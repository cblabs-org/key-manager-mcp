"""MCP server for key-manager — agent-facing and MCP App tools.

Exposes tools that let the agent discover, check, and use credentials
without ever seeing the key material, plus capability-gated MCP App tools
and ``ui://`` HTML resources for interactive vault management.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import re
import subprocess
import urllib.parse
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import httpx

try:
    from mcp.server.fastmcp import Context, FastMCP as MCPServer
except ModuleNotFoundError:
    from mcp.server.mcpserver import Context, MCPServer

from mcp.types import CallToolResult, TextContent

from key_manager.manifest import AuthConfig, Manifest, ServiceConfig, ServiceType
from key_manager.ssh import add_ssh_key_with_askpass, remove_ssh_key
from key_manager.store import (
    AuditLog,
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

# ---------------------------------------------------------------------------
# Shared state
# ---------------------------------------------------------------------------
vault = Vault(vault_dir=VAULT_DIR)
manifest = Manifest(path=MANIFEST_PATH)
store = CredentialStore()
socket_server = SocketServer(store, socket_path=SOCKET_PATH)
audit_log = AuditLog(maxlen=100)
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

User CLI (`key-manager`, on $PATH at ~/.local/bin/key-manager or
/Users/mcneillm/Documents/Projects/key-manager-mcp/.venv/bin/key-manager):
- Add + import + unlock an env-var secret (for `run_with_credential`):
    key-manager add <service> --type secret --env-var <ENV_VAR> --description "<desc>" [--ttl 4h]
    key-manager import <service>
    key-manager unlock <service> [4h]
- Add + import + unlock an HTTP API secret (for `authenticated_request`):
    key-manager add <service> --type secret --base-url <URL> [--auth-header Authorization] [--auth-prefix "Bearer "] [--env-var <ENV_VAR>] --description "<desc>" [--ttl 4h]
    key-manager import <service>
    key-manager unlock <service> [4h]
- Add or generate an SSH key (for `ssh_command`):
    key-manager add <service> --type ssh --link <path/to/key> --ssh-host <host> --description "<desc>" [--ttl 4h]
    key-manager generate <service> [--algorithm ed25519|rsa] [--path <path>] [--ssh-host <host>] [--description "<desc>"] [--ttl 4h]
    key-manager unlock <service> [4h]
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


def _service_summary(svc: ServiceConfig) -> dict[str, Any]:
    """Build a non-secret ``ServiceSummary`` matching PROGRAM.md §2."""
    cred = store.get(svc.name)
    default_ttl = svc.default_ttl or "4h"
    has_vault_file = vault.exists(svc.name) if svc.type == ServiceType.SECRET else False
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
    }


def _build_vault_state(
    filter: str | None = None,
    focus_service: str | None = None,
) -> dict[str, Any]:
    """Build the non-secret vault state payload for ``open_vault`` and ``km_app_state``."""
    del filter, focus_service
    services = [_service_summary(svc) for svc in manifest.list_services()]
    unlocked_count = sum(1 for item in services if item["status"] == "unlocked")
    return {
        "services": services,
        "audit_log": audit_log.recent(),
        "manifest_path": str(manifest.path),
        "unlocked_count": unlocked_count,
        "total_count": len(services),
    }


def _has_control_chars(value: str) -> bool:
    """Return True if *value* contains ASCII control characters (including CR/LF/NUL)."""
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _resolve_pinned_url(base_url: str, path: str) -> str:
    """Validate and resolve *path* strictly against *base_url*'s scheme and netloc."""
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
    if lstripped.startswith("//") or lstripped.startswith("\\\\") or path.startswith("\\\\"):
        raise ValueError("Invalid path: protocol-relative URLs are not allowed")

    parsed = urlparse(path)
    if lstripped != path and urlparse(lstripped).scheme:
        raise ValueError("Invalid path: leading whitespace before URL scheme")

    base_origin = (base_parsed.scheme.lower(), base_parsed.netloc.lower())

    if parsed.scheme or path.lower().startswith(("http://", "https://")):
        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(f"Unsupported URL scheme: '{parsed.scheme}'")
        if "@" in parsed.netloc or parsed.username is not None:
            raise ValueError("URL userinfo (@) is not allowed")
        if (parsed.scheme.lower(), parsed.netloc.lower()) != base_origin:
            raise ValueError(
                "SSRF blocked: URL origin does not match service base_url"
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
    if isinstance(timeout, bool) or not isinstance(timeout, int) or not (1 <= timeout <= 300):
        raise ValueError("Invalid timeout: must be an integer between 1 and 300 seconds")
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

    has_vault_file = vault.exists(svc.name) if svc.type == ServiceType.SECRET else False
    cred = store.get(service)
    if cred:
        return json.dumps({
            "service": service,
            "status": "unlocked",
            "ttl_remaining": cred.ttl_display,
            "expires_at": cred.expires_at.isoformat(),
            "type": svc.type.value,
            "has_vault_file": has_vault_file,
        })
    return json.dumps({
        "service": service,
        "status": "locked",
        "type": svc.type.value,
        "description": svc.description,
        "has_vault_file": has_vault_file,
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

    if not svc.auth:
        return json.dumps({
            "error": f"Service '{service}' has no HTTP auth configuration. "
                     "Use run_with_credential for env-var-based credentials.",
        })

    try:
        url = _resolve_pinned_url(svc.auth.base_url, path)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})

    cred_value = store.get_value(service)
    if cred_value is None:
        return json.dumps({
            "error": f"Service '{service}' is locked. Ask the user to unlock it first.",
            "command": f"key-manager unlock {service}",
        })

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
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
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
                    "error": f"Response body exceeds maximum size of {MAX_RESPONSE_BYTES} bytes"
                })

            try:
                response_body = response.json()
            except (json.JSONDecodeError, ValueError):
                response_body = response.text

            scrubbed_body = _scrub_obj(response_body, store)
            audit_log.record(
                service=service,
                tool="authenticated_request",
                target=audit_target,
                ok=(200 <= response.status_code < 400),
                detail=f"HTTP {response.status_code}",
            )
            return json.dumps({
                "status_code": response.status_code,
                "body": scrubbed_body,
            }, indent=2, default=str)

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
    """Run a shell command with a credential injected as an environment variable.

    The credential is set as an env var in the subprocess environment.
    The agent sees only redacted stdout/stderr — never the credential value.

    Args:
        service: Name of the credential service (must have env_var configured).
        command: Shell command to run.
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

    if not svc.env_var:
        return json.dumps({
            "error": f"Service '{service}' has no env_var configured. "
                     "Use authenticated_request for HTTP-based credentials.",
        })

    cred_value = store.get_value(service)
    if cred_value is None:
        return json.dumps({
            "error": f"Service '{service}' is locked. Ask the user to unlock it first.",
            "command": f"key-manager unlock {service}",
        })

    env = dict(os.environ)
    env[svc.env_var] = cred_value.decode("utf-8")
    audit_target = sanitize_command_target(command)

    try:
        result = await asyncio.to_thread(
            subprocess.run,
            command,
            shell=True,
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
        return json.dumps({
            "exit_code": result.returncode,
            "stdout": safe_stdout,
            "stderr": safe_stderr,
        }, indent=2)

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
) -> str:
    """Run a command on a remote host over SSH.

    Uses ssh-agent for authentication — the agent never sees the SSH key
    or passphrase. The key must be loaded into ssh-agent first (via
    `key-manager unlock <ssh-service>`).

    Args:
        host: SSH host alias or hostname.
        command: Command to execute on the remote host.
        timeout: Command timeout in seconds (1..300, default: 30).
    """
    try:
        _validate_ssh_host(host)
        timeout = _validate_timeout(timeout)
    except ValueError as exc:
        return json.dumps({"error": str(exc)})

    audit_target = f"{host}: {sanitize_command_target(command)}".strip(": ")

    try:
        result = await asyncio.to_thread(
            subprocess.run,
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                f"ConnectTimeout={min(timeout, 10)}",
                "--",
                host,
                command,
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        safe_stdout = scrub_secrets(result.stdout, store)
        safe_stderr = scrub_secrets(result.stderr, store)
        audit_log.record(
            service=host,
            tool="ssh_command",
            target=audit_target,
            ok=(result.returncode == 0),
            detail=f"exit {result.returncode}",
        )
        return json.dumps({
            "exit_code": result.returncode,
            "stdout": safe_stdout,
            "stderr": safe_stderr,
        }, indent=2)

    except subprocess.TimeoutExpired:
        detail = f"SSH command timed out after {timeout}s"
        audit_log.record(
            service=host,
            tool="ssh_command",
            target=audit_target,
            ok=False,
            detail=detail,
        )
        return json.dumps({"error": detail})
    except Exception as exc:
        safe_exc = scrub_secrets(str(exc), store)
        audit_log.record(
            service=host,
            tool="ssh_command",
            target=audit_target,
            ok=False,
            detail=f"SSH command failed: {safe_exc}",
        )
        return json.dumps({"error": f"SSH command failed: {safe_exc}"})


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


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_unlock(
    service: str,
    password: str,
    ttl: str = "4h",
    ctx: Context | None = None,
) -> str:
    """Unlock or refresh TTL of a service credential from the MCP App UI.

    Always requires the vault password or SSH passphrase, even when the
    credential is already unlocked.
    """
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    try:
        validate_service_name(service)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    if not isinstance(password, str) or not password:
        return json.dumps({"ok": False, "error": "Password is required."})

    try:
        ttl_seconds = parse_duration(ttl)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    retry_after = rate_limiter.check(service)
    if retry_after > 0:
        return json.dumps({
            "ok": False,
            "error": (
                f"Too many failed attempts for '{service}'. "
                f"Try again in {retry_after}s."
            ),
            "retry_after_seconds": retry_after,
        })

    manifest.load()
    try:
        svc = manifest.get_service(service)
    except KeyError:
        return json.dumps({"ok": False, "error": f"Unknown service: '{service}'"})

    if svc.type == ServiceType.SECRET:
        try:
            plaintext = await asyncio.to_thread(vault.load, service, password)
        except FileNotFoundError:
            return json.dumps({
                "ok": False,
                "error": (
                    f"No encrypted vault file found for '{service}'. "
                    "Import a secret first."
                ),
            })
        except ValueError:
            cooldown = rate_limiter.record_failure(service)
            err_msg = (
                f"Wrong password for '{service}'. Too many failed attempts; "
                f"try again in {cooldown}s."
                if cooldown > 0
                else f"Wrong password for '{service}'."
            )
            return json.dumps({
                "ok": False,
                "error": err_msg,
                "retry_after_seconds": cooldown,
            })

        rate_limiter.record_success(service)
        store.load(service, plaintext, ttl_seconds)
        return json.dumps({"ok": True, "entry": _service_summary(svc)})

    if svc.type == ServiceType.SSH:
        ok, err = await asyncio.to_thread(
            add_ssh_key_with_askpass, svc.key_path, password, ttl_seconds
        )
        if not ok:
            cooldown = rate_limiter.record_failure(service)
            safe_err = (err or "SSH unlock failed").replace(password, "[REDACTED]")
            return json.dumps({
                "ok": False,
                "error": safe_err,
                "retry_after_seconds": cooldown,
            })

        rate_limiter.record_success(service)
        store.load(service, b"__ssh_agent__", ttl_seconds)
        return json.dumps({"ok": True, "entry": _service_summary(svc)})

    cmd_hint = svc.unlock_command or f"key-manager unlock {service} {ttl}"
    return json.dumps({
        "ok": False,
        "error": (
            f"Service '{service}' uses an external OAuth flow. "
            f"Run `{cmd_hint}` in your terminal."
        ),
    })


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_lock(
    service: str | None = None,
    all: bool = False,
    ctx: Context | None = None,
) -> str:
    """Lock one or all credentials from memory (and unload SSH keys via ssh-add -d)."""
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    manifest.load()

    if all:
        for svc in manifest.list_services():
            if svc.type == ServiceType.SSH and svc.key_path:
                await asyncio.to_thread(remove_ssh_key, svc.key_path)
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
        if svc.type == ServiceType.SSH and svc.key_path:
            await asyncio.to_thread(remove_ssh_key, svc.key_path)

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
    ctx: Context | None = None,
) -> str:
    """Register a service in the manifest and optionally encrypt/unlock its secret."""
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
            "error": f"Invalid service type: {type!r}. Expected secret, ssh, or oauth.",
        })

    try:
        ttl_seconds = parse_duration(ttl)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    if svc_type == ServiceType.SECRET:
        if secret_value is not None:
            if not isinstance(secret_value, str) or not secret_value:
                return json.dumps({
                    "ok": False,
                    "error": "secret_value must be non-empty when provided.",
                })
            if not isinstance(vault_password, str) or not vault_password:
                return json.dumps({
                    "ok": False,
                    "error": "vault_password is required when saving secret_value.",
                })
        elif unlock_immediately:
            return json.dumps({
                "ok": False,
                "error": "secret_value and vault_password are required when unlock_immediately=True.",
            })
    elif secret_value is not None:
        return json.dumps({
            "ok": False,
            "error": f"Only 'secret' services can store a secret_value (got '{svc_type.value}').",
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

    config = ServiceConfig(
        name=service,
        type=svc_type,
        description=description or "",
        default_ttl=ttl,
        vault_file=f"{service}.enc" if svc_type == ServiceType.SECRET else "",
        env_var=env_var,
        auth=auth,
        key_path=key_path,
        ssh_host=ssh_host,
        unlock_command=unlock_command,
    )

    manifest.load()

    if svc_type == ServiceType.SECRET and secret_value is not None:
        assert vault_password is not None
        secret_bytes = secret_value.encode("utf-8")
        await asyncio.to_thread(vault.store, service, secret_bytes, vault_password)

    manifest.add_service(config)
    manifest.save()

    if svc_type == ServiceType.SECRET and secret_value is not None and unlock_immediately:
        store.load(service, secret_value.encode("utf-8"), ttl_seconds)

    return json.dumps({"ok": True, "entry": _service_summary(config)})


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_import_secret(
    service: str,
    secret_value: str,
    vault_password: str,
    unlock_immediately: bool = False,
    ttl: str = "4h",
    ctx: Context | None = None,
) -> str:
    """Encrypt or rotate the vault secret for an existing secret-type service."""
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    try:
        validate_service_name(service)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    if not isinstance(secret_value, str) or not secret_value:
        return json.dumps({"ok": False, "error": "secret_value must be non-empty."})
    if not isinstance(vault_password, str) or not vault_password:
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

    if svc.type != ServiceType.SECRET:
        return json.dumps({
            "ok": False,
            "error": (
                f"Service '{service}' is type '{svc.type.value}', not 'secret'. "
                "Only secret-type credentials are stored in the vault."
            ),
        })

    secret_bytes = secret_value.encode("utf-8")
    await asyncio.to_thread(vault.store, service, secret_bytes, vault_password)

    if not svc.vault_file:
        svc.vault_file = f"{service}.enc"
        manifest.save()

    if unlock_immediately:
        store.load(service, secret_bytes, ttl_seconds)

    return json.dumps({"ok": True, "entry": _service_summary(svc)})


@mcp.tool(structured_output=False, meta={"ui": {"visibility": ["app"]}})
async def km_app_remove_service(
    service: str,
    delete_vault_file: bool = False,
    ctx: Context | None = None,
) -> str:
    """Unload, unregister from manifest, and optionally delete a service's vault file."""
    denied = _require_ui_client(ctx)
    if denied is not None:
        return denied

    try:
        validate_service_name(service)
    except ValueError as exc:
        return json.dumps({"ok": False, "error": str(exc)})

    manifest.load()
    try:
        svc = manifest.remove_service(service)
    except KeyError:
        return json.dumps({"ok": False, "error": f"Unknown service: '{service}'"})

    if svc.type == ServiceType.SSH and svc.key_path:
        await asyncio.to_thread(remove_ssh_key, svc.key_path)

    store.unload(service)
    manifest.save()

    deleted_vault_file = vault.delete(service) if delete_vault_file else False
    return json.dumps({
        "ok": True,
        "service": service,
        "deleted_vault_file": deleted_vault_file,
    })


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------
def _startup() -> None:
    """Initialize the key-manager MCP server."""
    KEY_MANAGER_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(KEY_MANAGER_DIR, 0o700)
    manifest.load()
    store.start_reaper()
    socket_server.start()
    logger.info(
        "Key Manager MCP server started (%d services configured)",
        len(manifest.services),
    )


def _shutdown() -> None:
    """Clean up resources."""
    socket_server.stop()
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
