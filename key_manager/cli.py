"""User-facing CLI for key-manager.

All password prompts use getpass — passwords never echo to terminal,
never pass through the agent. This CLI communicates with the running
MCP server via a Unix domain socket.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import NoReturn

from key_manager.manifest import (
    AuthConfig,
    Manifest,
    ServiceConfig,
    ServiceType,
    validate_service_name,
)
from key_manager.platform_sec import zero_bytes
from key_manager.ssh import remove_ssh_key
from key_manager.store import SocketClient, parse_duration, format_duration
from key_manager.vault import Vault

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------
KEY_MANAGER_DIR = Path(os.environ.get(
    "KEY_MANAGER_DIR", str(Path.home() / ".key-manager")
))
MANIFEST_PATH = KEY_MANAGER_DIR / "manifest.yaml"
VAULT_DIR = KEY_MANAGER_DIR / "vault"
SOCKET_PATH = KEY_MANAGER_DIR / "sock"


def _vault() -> Vault:
    return Vault(vault_dir=VAULT_DIR)


def _manifest() -> Manifest:
    m = Manifest(path=MANIFEST_PATH)
    m.load()
    return m


def _client() -> SocketClient:
    return SocketClient(socket_path=SOCKET_PATH)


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


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_unlock(args: argparse.Namespace) -> None:
    """Unlock a credential — decrypt and load into the running server."""
    service = _validate_service(args.service)
    ttl_str = args.ttl or "4h"
    ttl_seconds = _parse_ttl(ttl_str)

    manifest = _manifest()
    try:
        svc = manifest.get_service(service)
    except KeyError:
        print(f"❌ Unknown service: '{service}'")
        print(f"   Available: {', '.join(s.name for s in manifest.list_services())}")
        sys.exit(1)

    # Handle different credential types
    if svc.type == ServiceType.SSH:
        _unlock_ssh(svc, ttl_seconds, ttl_str)
    elif svc.type == ServiceType.OAUTH:
        _unlock_oauth(svc, ttl_seconds)
    else:
        _unlock_secret(svc, ttl_seconds, ttl_str)


def _unlock_secret(svc: ServiceConfig, ttl_seconds: int, ttl_str: str) -> None:
    """Unlock a secret-type credential from the vault."""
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
    """Unlock an SSH key by loading it into ssh-agent."""
    key_path = Path(svc.key_path).expanduser()

    if not key_path.exists():
        print(f"❌ SSH key not found: {key_path}")
        print(f"   Generate it with: ssh-keygen -t ed25519 -f {key_path}")
        sys.exit(1)

    print(f"🔐 Loading SSH key into ssh-agent (expires in {ttl_str})...")
    result = subprocess.run(
        ["ssh-add", "-t", str(ttl_seconds), str(key_path)],
    )

    if result.returncode == 0:
        # Also notify the MCP server so it can track status
        client = _client()
        if client.ping():
            # Store a marker value (not the key itself!) so status works
            client.load_credential(svc.name, b"__ssh_agent__", ttl_seconds)
        print(f"✅ {svc.name} unlocked via ssh-agent (expires in {ttl_str})")
    else:
        print("❌ Failed to load SSH key into ssh-agent.")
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
    """Show status of all credential services."""
    manifest = _manifest()
    client = _client()

    server_running = client.ping()
    server_status = {}
    if server_running:
        resp = client.status()
        if resp.get("ok"):
            for cred in resp.get("credentials", []):
                server_status[cred["service"]] = cred

    if not manifest.list_services():
        print("ℹ️  No services configured.")
        print("   Run: key-manager add <service-name>")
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

    manifest = _manifest()
    svc_type = ServiceType(args.type)

    config = ServiceConfig(
        name=name,
        type=svc_type,
        description=args.description or "",
        default_ttl=args.ttl or "4h",
    )

    if svc_type == ServiceType.SECRET:
        if args.env_var:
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

    manifest.add_service(config)
    manifest.save()
    print(f"✅ Service '{name}' added to manifest")


def cmd_import(args: argparse.Namespace) -> None:
    """Import a plaintext secret into the encrypted vault."""
    service = _validate_service(args.service)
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

    # Get the encryption password
    password = getpass.getpass(f"🔐 Set a password to encrypt '{service}': ")
    password_confirm = getpass.getpass("🔐 Confirm password: ")

    if password != password_confirm:
        print("❌ Passwords don't match.")
        sys.exit(1)

    if not password:
        print("❌ Empty password. Aborting.")
        sys.exit(1)

    # Store encrypted
    path = vault.store(service, secret.encode("utf-8"), password)

    # Update manifest with vault_file if not set
    if not svc.vault_file:
        svc.vault_file = f"{service}.enc"
        manifest.save()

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

    manifest = _manifest()
    algorithm = args.algorithm or "ed25519"
    key_path = Path(args.path).expanduser() if args.path else Path.home() / ".ssh" / f"{service}_ed25519"

    if key_path.exists():
        print(f"❌ Key already exists: {key_path}")
        print("   Remove it first or choose a different path.")
        sys.exit(1)

    print(f"🔑 Generating {algorithm} key pair...")
    result = subprocess.run(
        ["ssh-keygen", "-t", algorithm, "-f", str(key_path), "-C", f"key-manager:{service}"],
    )

    if result.returncode != 0:
        print("❌ Key generation failed.")
        sys.exit(1)

    # Add to manifest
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

    print(f"✅ Key pair generated:")
    print(f"   Private: {key_path}")
    print(f"   Public:  {key_path}.pub")
    print(f"   Added to manifest as '{service}'")


def cmd_remove(args: argparse.Namespace) -> None:
    """Remove a service from the manifest."""
    service = _validate_service(args.service)
    manifest = _manifest()

    try:
        svc = manifest.remove_service(service)
    except KeyError:
        print(f"❌ Unknown service: '{service}'")
        sys.exit(1)

    manifest.save()
    print(f"✅ Service '{service}' removed from manifest")

    # Offer to delete vault file
    if svc.vault_file:
        vault_path = VAULT_DIR / svc.vault_file
        if vault_path.exists():
            print(f"   ℹ️  Encrypted vault file still exists: {vault_path}")
            print(f"   Delete it manually if you no longer need it.")

    # Note: linked key files are never deleted
    if svc.key_path:
        print(f"   ℹ️  SSH key file NOT deleted: {svc.key_path}")


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="key-manager",
        description="Credential vault and door manager for AI agents",
    )
    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # unlock
    p_unlock = subparsers.add_parser("unlock", help="Unlock a credential service")
    p_unlock.add_argument("service", help="Service name")
    p_unlock.add_argument("ttl", nargs="?", default="4h", help="Time-to-live (default: 4h)")

    # lock
    p_lock = subparsers.add_parser("lock", help="Lock a credential (remove from memory)")
    p_lock.add_argument("service", nargs="?", help="Service name")
    p_lock.add_argument("--all", action="store_true", help="Lock all services")

    # status
    subparsers.add_parser("status", help="Show status of all services")

    # add
    p_add = subparsers.add_parser("add", help="Add a new service")
    p_add.add_argument("service", help="Service name")
    p_add.add_argument("--type", required=True, choices=["secret", "ssh", "oauth"],
                       help="Credential type")
    p_add.add_argument("--description", help="Human-readable description")
    p_add.add_argument("--ttl", help="Default TTL (e.g. 4h, 30m)")
    p_add.add_argument("--env-var", help="Env var name for run_with_credential")
    p_add.add_argument("--base-url", help="Base URL for authenticated_request")
    p_add.add_argument("--auth-header", help="Auth header name (default: Authorization)")
    p_add.add_argument("--auth-prefix", help="Auth header prefix (default: 'Bearer ')")
    p_add.add_argument("--link", help="Path to existing key file (SSH)")
    p_add.add_argument("--ssh-host", help="SSH host alias")
    p_add.add_argument("--unlock-command", help="External auth command (OAuth)")

    # import
    p_import = subparsers.add_parser("import", help="Import a secret into the vault")
    p_import.add_argument("service", help="Service name")

    # encrypt
    p_encrypt = subparsers.add_parser("encrypt", help="Encrypt an unprotected SSH key")
    p_encrypt.add_argument("service", help="Service name")

    # generate
    p_gen = subparsers.add_parser("generate", help="Generate a new SSH key pair")
    p_gen.add_argument("service", help="Service name")
    p_gen.add_argument("--algorithm", choices=["ed25519", "rsa"], default="ed25519",
                       help="Key algorithm (default: ed25519)")
    p_gen.add_argument("--path", help="Key file path (default: ~/.ssh/<service>_ed25519)")
    p_gen.add_argument("--ssh-host", help="SSH host alias")
    p_gen.add_argument("--description", help="Human-readable description")
    p_gen.add_argument("--ttl", help="Default TTL (e.g. 4h)")

    # remove
    p_remove = subparsers.add_parser("remove", help="Remove a service from the manifest")
    p_remove.add_argument("service", help="Service name")

    return parser


def main() -> None:
    """CLI entry point."""
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    commands = {
        "unlock": cmd_unlock,
        "lock": cmd_lock,
        "status": cmd_status,
        "add": cmd_add,
        "import": cmd_import,
        "encrypt": cmd_encrypt,
        "generate": cmd_generate,
        "remove": cmd_remove,
    }

    cmd_fn = commands.get(args.command)
    if cmd_fn:
        cmd_fn(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
