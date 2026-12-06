"""MCP server for key-manager — agent-facing tools.

Exposes tools that let the agent discover, check, and use credentials
without ever seeing the key material. The agent says *what* to do;
this server handles *how* to authenticate.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
from pathlib import Path
from typing import Any

import httpx

try:
    from mcp.server.fastmcp import FastMCP as MCPServer
except ModuleNotFoundError:
    from mcp.server.mcpserver import MCPServer

from key_manager.manifest import Manifest, ServiceType
from key_manager.store import CredentialStore, SocketServer, parse_duration
from key_manager.vault import Vault

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
KEY_MANAGER_DIR = Path(os.environ.get(
    "KEY_MANAGER_DIR", str(Path.home() / ".key-manager")
))
MANIFEST_PATH = KEY_MANAGER_DIR / "manifest.yaml"
VAULT_DIR = KEY_MANAGER_DIR / "vault"
SOCKET_PATH = KEY_MANAGER_DIR / "sock"

# ---------------------------------------------------------------------------
# Shared state
# ---------------------------------------------------------------------------
vault = Vault(vault_dir=VAULT_DIR)
manifest = Manifest(path=MANIFEST_PATH)
store = CredentialStore()
socket_server = SocketServer(store, socket_path=SOCKET_PATH)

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
1. Call `list_credentials` to discover configured services and lock status.
2. Call `request_unlock(service, ttl)` when a service is locked (returns the
   terminal command for the user to run).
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

        # Add TTL if unlocked
        cred = store.get(svc.name)
        if cred:
            entry["ttl_remaining"] = cred.ttl_display

        # Add non-secret metadata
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


@mcp.tool()
async def request_unlock(service: str, ttl: str = "4h") -> str:
    """Request the user to unlock a credential service.

    Returns the terminal command the user needs to run. The user will
    be prompted for their password in the terminal — the agent never
    sees the password.

    Args:
        service: Name of the service to unlock (from list_credentials).
        ttl: How long the credential should remain available.
             Supports: "4h", "30m", "2h30m", "90s", or seconds as integer string.
    """
    manifest.load()

    try:
        svc = manifest.get_service(service)
    except KeyError:
        return json.dumps({
            "error": f"Unknown service: '{service}'",
            "available": [s.name for s in manifest.list_services()],
            "hint": (
                f"To register and unlock '{service}' in your terminal:\n"
                f"  key-manager add {service} --type secret --env-var <ENV_VAR> --description \"<description>\" --ttl {ttl}\n"
                f"  key-manager import {service}\n"
                f"  key-manager unlock {service} {ttl}"
            ),
        }, indent=2)

    # Check if already unlocked
    if store.is_unlocked(service):
        cred = store.get(service)
        return json.dumps({
            "status": "already_unlocked",
            "service": service,
            "ttl_remaining": cred.ttl_display if cred else "unknown",
            "message": f"'{service}' is already unlocked.",
        })

    # Build the command for the user
    if svc.type == ServiceType.OAUTH and svc.unlock_command:
        command = svc.unlock_command
        note = "This will open an external authentication flow."
    else:
        command = f"key-manager unlock {service} {ttl}"
        note = (
            f"This will prompt for the password to decrypt '{service}'. "
            f"The credential will be available for {ttl}."
        )

    return json.dumps({
        "status": "locked",
        "service": service,
        "message": f"🔐 Please run this command in your terminal to unlock '{service}':",
        "command": command,
        "note": note,
    }, indent=2)


@mcp.tool()
async def credential_status(service: str) -> str:
    """Check the current status of a specific credential service.

    Args:
        service: Name of the service to check.

    Returns status including whether it's locked/unlocked and TTL remaining.
    No secret values are included.
    """
    manifest.load()

    try:
        svc = manifest.get_service(service)
    except KeyError:
        return json.dumps({"error": f"Unknown service: '{service}'"})

    cred = store.get(service)
    if cred:
        return json.dumps({
            "service": service,
            "status": "unlocked",
            "ttl_remaining": cred.ttl_display,
            "expires_at": cred.expires_at.isoformat(),
            "type": svc.type.value,
        })
    else:
        return json.dumps({
            "service": service,
            "status": "locked",
            "type": svc.type.value,
            "description": svc.description,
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
    The agent never sees the token — only the response.

    Args:
        service: Name of the credential service (must have auth config with base_url).
        method: HTTP method (GET, POST, PUT, DELETE, PATCH).
        path: URL path (appended to the service's base_url). Can also be a full URL.
        body: Optional JSON body for the request.
        headers: Optional additional headers (auth header is added automatically).
        timeout: Request timeout in seconds (default: 60).
    """
    manifest.load()

    # Validate service
    try:
        svc = manifest.get_service(service)
    except KeyError:
        return json.dumps({"error": f"Unknown service: '{service}'"})

    if not svc.auth:
        return json.dumps({
            "error": f"Service '{service}' has no HTTP auth configuration. "
                     "Use run_with_credential for env-var-based credentials.",
        })

    # Check credential is unlocked
    cred_value = store.get_value(service)
    if cred_value is None:
        return json.dumps({
            "error": f"Service '{service}' is locked. Ask the user to unlock it first.",
            "command": f"key-manager unlock {service}",
        })

    # Build URL
    if path.startswith("http://") or path.startswith("https://"):
        url = path
    else:
        base = svc.auth.base_url.rstrip("/")
        path = path if path.startswith("/") else f"/{path}"
        url = f"{base}{path}"

    # Build headers with injected auth
    req_headers = dict(headers or {})
    token_str = cred_value.decode("utf-8")
    auth_value = f"{svc.auth.prefix}{token_str}" if svc.auth.prefix else token_str
    req_headers[svc.auth.header] = auth_value
    req_headers.setdefault("Content-Type", "application/json")

    # Make the request
    try:
        async with httpx.AsyncClient(timeout=timeout) as client:
            response = await client.request(
                method=method.upper(),
                url=url,
                json=body,
                headers=req_headers,
            )

            # Try to parse as JSON
            try:
                response_body = response.json()
            except (json.JSONDecodeError, ValueError):
                response_body = response.text

            return json.dumps({
                "status_code": response.status_code,
                "body": response_body,
            }, indent=2, default=str)

    except httpx.TimeoutException:
        return json.dumps({"error": f"Request timed out after {timeout}s"})
    except httpx.ConnectError as exc:
        return json.dumps({"error": f"Connection failed: {exc}"})
    except Exception as exc:
        return json.dumps({"error": f"Request failed: {exc}"})


@mcp.tool()
async def run_with_credential(
    service: str,
    command: str,
    timeout: int = 30,
) -> str:
    """Run a shell command with a credential injected as an environment variable.

    The credential is set as an env var in the subprocess environment.
    The agent sees only stdout/stderr — never the credential value.

    Args:
        service: Name of the credential service (must have env_var configured).
        command: Shell command to run.
        timeout: Command timeout in seconds (default: 30).
    """
    manifest.load()

    # Validate service
    try:
        svc = manifest.get_service(service)
    except KeyError:
        return json.dumps({"error": f"Unknown service: '{service}'"})

    if not svc.env_var:
        return json.dumps({
            "error": f"Service '{service}' has no env_var configured. "
                     "Use authenticated_request for HTTP-based credentials.",
        })

    # Check credential is unlocked
    cred_value = store.get_value(service)
    if cred_value is None:
        return json.dumps({
            "error": f"Service '{service}' is locked. Ask the user to unlock it first.",
            "command": f"key-manager unlock {service}",
        })

    # Build environment with the credential injected
    env = dict(os.environ)
    env[svc.env_var] = cred_value.decode("utf-8")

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

        return json.dumps({
            "exit_code": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }, indent=2)

    except subprocess.TimeoutExpired:
        return json.dumps({"error": f"Command timed out after {timeout}s"})
    except Exception as exc:
        return json.dumps({"error": f"Command failed: {exc}"})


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

    Note: The agent can also just use its own run_command tool with
    `ssh <host> '<command>'` directly — ssh-agent makes this transparent.
    This tool is a convenience wrapper.

    Args:
        host: SSH host alias or hostname.
        command: Command to execute on the remote host.
        timeout: Command timeout in seconds (default: 30).
    """
    try:
        result = await asyncio.to_thread(
            subprocess.run,
            ["ssh", "-o", "BatchMode=yes", "-o", f"ConnectTimeout={min(timeout, 10)}", host, command],
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        return json.dumps({
            "exit_code": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
        }, indent=2)

    except subprocess.TimeoutExpired:
        return json.dumps({"error": f"SSH command timed out after {timeout}s"})
    except Exception as exc:
        return json.dumps({"error": f"SSH command failed: {exc}"})


# ---------------------------------------------------------------------------
# Lifecycle
# ---------------------------------------------------------------------------
def _startup() -> None:
    """Initialize the key-manager MCP server."""
    KEY_MANAGER_DIR.mkdir(parents=True, exist_ok=True)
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
