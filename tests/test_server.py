"""Tests for key_manager.server MCP App backend, Vault v2, and security hardening."""

from __future__ import annotations

import asyncio
import base64
import json
import os
from pathlib import Path
import shlex
import subprocess
from types import SimpleNamespace
from typing import Any
import urllib.parse

import httpx
from mcp.server.mcpserver.context import Context
from mcp.types import CallToolResult, ClientCapabilities
import pytest

from key_manager import server
from key_manager.manifest import AuthConfig, Manifest, ServiceConfig, ServiceType
from key_manager.providers import (
    ProviderRegistry,
    ProviderStatus,
    UserCancelledError,
    VaultSessionStore,
)
from key_manager.ssh import PrivateSshAgent
from key_manager.store import AuditLog, CredentialStore, UnlockRateLimiter
from key_manager.vault import Vault

EXPECTED_SERVICE_SUMMARY_KEYS = {
    "service",
    "type",
    "description",
    "status",
    "ttl_remaining",
    "ttl_seconds",
    "loaded_at",
    "expires_at",
    "default_ttl",
    "env_var",
    "base_url",
    "auth_header",
    "ssh_host",
    "key_path",
    "unlock_command",
    "has_vault_file",
    "cli_unlock_command",
    "vault_format",
    "allowed_commands",
    "allow_shell",
    "lock_on_sleep",
    "confirm_each_use",
    "ssh_managed_in_vault",
}

EXPECTED_VAULT_SECURITY_KEYS = {
    "vault_version",
    "vault_id",
    "legacy_v1_services",
    "session_mode",
    "session_unsealed",
    "session_expires_at",
    "auto_lock_on_system_sleep",
    "default_tap_slot_id",
    "manifest_mac_present",
    "providers",
    "slots",
}

ALL_KM_APP_TOOLS = [
    "km_app_state",
    "km_app_unlock",
    "km_app_lock",
    "km_app_add_service",
    "km_app_import_secret",
    "km_app_remove_service",
    "km_app_vault_init",
    "km_app_vault_migrate",
    "km_app_vault_session",
    "km_app_slot_enroll",
    "km_app_slot_revoke",
    "km_app_change_master_password",
    "km_app_resign_manifest",
]


class _MockTouchIDProvider:
    """Deterministic presence-enforcing mock UnlockProvider for server v2 tests."""

    slot_type = "macos_touchid"

    def __init__(self) -> None:
        self.available = True
        self.cancel_next_tap = False
        self.tap_shares: dict[tuple[str, str], bytes] = {}
        self.session_shares: dict[tuple[str, str], bytes] = {}
        self.tap_reasons: list[str] = []
        self.revoked: list[tuple[str, str]] = []

    def probe(self) -> ProviderStatus:
        return ProviderStatus(
            slot_type=self.slot_type,
            available=self.available,
            label="Mac Touch ID",
            enforces_user_presence=True,
            detail="Touch ID ready" if self.available else "Unavailable",
        )

    def enroll(
        self, vault_id: str, slot_id: str, label: str, reason: str
    ) -> tuple[bytes, dict[str, Any]]:
        if self.cancel_next_tap:
            self.cancel_next_tap = False
            raise UserCancelledError("User cancelled Touch ID enrollment")
        share_tap = os.urandom(32)
        self.tap_shares[(vault_id, slot_id)] = share_tap
        self.tap_reasons.append(reason)
        return share_tap, {
            "keychain_service": f"com.antigravity.key-manager.{vault_id}",
            "label": label,
        }

    def request_tap_share(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
        reason: str,
    ) -> bytes:
        del provider_params
        self.tap_reasons.append(reason)
        if self.cancel_next_tap:
            self.cancel_next_tap = False
            raise UserCancelledError("User cancelled Touch ID prompt")
        key = (vault_id, slot_id)
        if key not in self.tap_shares:
            raise ValueError(f"Unknown mock tap slot: {key}")
        return self.tap_shares[key]

    def store_session_share(
        self,
        vault_id: str,
        slot_id: str,
        share_session: bytes,
        provider_params: dict[str, Any],
    ) -> None:
        del provider_params
        self.session_shares[(vault_id, slot_id)] = bytes(share_session)

    def load_session_share(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
    ) -> bytes:
        del provider_params
        key = (vault_id, slot_id)
        if key not in self.session_shares:
            raise ValueError(f"No session share stored for {key}")
        return self.session_shares[key]

    def revoke(
        self,
        vault_id: str,
        slot_id: str,
        provider_params: dict[str, Any],
    ) -> None:
        del provider_params
        self.tap_shares.pop((vault_id, slot_id), None)
        self.session_shares.pop((vault_id, slot_id), None)
        self.revoked.append((vault_id, slot_id))


def _ui_ctx(extensions: dict | None = None) -> SimpleNamespace:
    """Create a mock Context with declared client_capabilities.extensions."""
    if extensions is None:
        extensions = {"io.modelcontextprotocol/ui": {}}
    return SimpleNamespace(
        client_capabilities=SimpleNamespace(extensions=extensions)
    )


@pytest.fixture
def isolated_server(tmp_path, monkeypatch):
    """Patch server vault, manifest, store, SSH agent, providers, and rate_limiter."""
    km_dir = tmp_path / ".key-manager"
    km_dir.mkdir(parents=True, exist_ok=True)
    vault = Vault(
        vault_dir=km_dir / "vault",
        argon2_memory_kib=8192,
        argon2_iterations=1,
        argon2_lanes=1,
    )
    manifest = Manifest(path=km_dir / "manifest.yaml")
    manifest.add_service(
        ServiceConfig(
            name="demo-api",
            type=ServiceType.SECRET,
            description="Demo API token",
            env_var="DEMO_API_TOKEN",
            vault_file="demo-api.enc",
        )
    )
    manifest.add_service(
        ServiceConfig(
            name="http-api",
            type=ServiceType.SECRET,
            description="HTTP API service",
            vault_file="http-api.enc",
            auth=AuthConfig(
                base_url="https://api.example.com",
                header="Authorization",
                prefix="Bearer ",
            ),
        )
    )
    manifest.add_service(
        ServiceConfig(
            name="prod-ssh",
            type=ServiceType.SSH,
            description="Prod SSH key",
            key_path=str(tmp_path / "id_ed25519"),
            ssh_host="prod-box",
        )
    )
    manifest.add_service(
        ServiceConfig(
            name="gcp-oauth",
            type=ServiceType.OAUTH,
            description="GCP ADC",
            unlock_command="gcloud auth application-default login",
        )
    )
    manifest.save()

    store = CredentialStore()
    private_ssh_agent = PrivateSshAgent(socket_path=km_dir / "ssh-agent.sock")
    provider_registry = ProviderRegistry()
    vault_session_store = VaultSessionStore()
    audit_log = AuditLog(maxlen=100)
    rate_limiter = UnlockRateLimiter(max_attempts=5, cooldown_seconds=60)

    monkeypatch.setattr(server, "KEY_MANAGER_DIR", km_dir)
    monkeypatch.setattr(server, "MANIFEST_PATH", manifest.path)
    monkeypatch.setattr(server, "VAULT_DIR", vault.vault_dir)
    monkeypatch.setattr(server, "SOCKET_PATH", km_dir / "sock")
    monkeypatch.setattr(
        server, "PRIVATE_SSH_SOCKET_PATH", km_dir / "ssh-agent.sock"
    )
    monkeypatch.setattr(server, "vault", vault)
    monkeypatch.setattr(server, "manifest", manifest)
    monkeypatch.setattr(server, "store", store)
    monkeypatch.setattr(server, "private_ssh_agent", private_ssh_agent)
    monkeypatch.setattr(server, "provider_registry", provider_registry)
    monkeypatch.setattr(server, "vault_session_store", vault_session_store)
    monkeypatch.setattr(server, "_verified_manifest_state", None)
    monkeypatch.setattr(server, "audit_log", audit_log)
    monkeypatch.setattr(server, "rate_limiter", rate_limiter)

    ns = SimpleNamespace(
        km_dir=km_dir,
        vault=vault,
        manifest=manifest,
        store=store,
        private_ssh_agent=private_ssh_agent,
        provider_registry=provider_registry,
        vault_session_store=vault_session_store,
        audit_log=audit_log,
        rate_limiter=rate_limiter,
    )
    try:
        yield ns
    finally:
        private_ssh_agent.stop()
        vault_session_store.seal()
        store.unload_all()


# ---------------------------------------------------------------------------
# Instructions, Resources & MCP App Tool Metadata
# ---------------------------------------------------------------------------
def test_server_instructions_present():
    """MCPServer exposes CLI usage instructions for agents."""
    instructions = server.mcp.instructions
    assert instructions is not None
    for expected in (
        "key-manager add",
        "key-manager import",
        "key-manager unlock",
        "--type secret",
        "--env-var",
        "getpass",
    ):
        assert expected in instructions


def test_list_and_read_ui_resources(tmp_path, monkeypatch):
    """MCPServer registers both ui:// resources with MCP App MIME and metadata."""
    del tmp_path
    monkeypatch.delenv("KEY_MANAGER_UI_DIR", raising=False)
    resources = asyncio.run(server.mcp.list_resources())
    by_uri = {str(r.uri): r for r in resources}

    assert "ui://key-manager/vault.html" in by_uri
    assert "ui://key-manager/unlock-card.html" in by_uri

    for uri in ("ui://key-manager/vault.html", "ui://key-manager/unlock-card.html"):
        res = by_uri[uri]
        assert res.mime_type == "text/html;profile=mcp-app"
        assert res.meta == {"ui": {"prefersBorder": False}}
        contents = asyncio.run(server.mcp.read_resource(uri))
        assert len(contents) == 1
        assert contents[0].mime_type == "text/html;profile=mcp-app"
        assert "<!doctype html>" in contents[0].content.lower()


def test_tool_metadata_for_mcp_apps():
    """Verify MCP App _meta on open_vault, request_unlock, and all 12 km_app_* tools."""
    tools = asyncio.run(server.mcp.list_tools())
    by_name = {t.name: t for t in tools}

    open_vault = by_name["open_vault"]
    assert open_vault.meta == {
        "ui": {"resourceUri": "ui://key-manager/vault.html"},
        "com.google.antigravity/ui": {
            "entrypoints": [
                {"type": "aux_pane", "title": "Key Manager"},
                {"type": "global", "title": "Key Manager"},
            ]
        },
    }
    assert open_vault.input_schema.get("required", []) == []

    req_unlock = by_name["request_unlock"]
    assert req_unlock.meta == {
        "ui": {"resourceUri": "ui://key-manager/unlock-card.html"}
    }

    registered_app_tools = sorted(
        name for name in by_name if name.startswith("km_app_")
    )
    assert registered_app_tools == sorted(ALL_KM_APP_TOOLS)

    for name in ALL_KM_APP_TOOLS:
        tool = by_name[name]
        assert tool.meta == {"ui": {"visibility": ["app"]}}
        assert tool.output_schema is None
        assert "ctx" not in tool.input_schema.get("properties", {})


# ---------------------------------------------------------------------------
# Model-Facing Tools: list_credentials, open_vault, request_unlock, status
# ---------------------------------------------------------------------------
def test_list_credentials_returns_manifest_entries(tmp_path, monkeypatch):
    """list_credentials returns service metadata without secrets."""
    manifest = Manifest(path=tmp_path / "manifest.yaml")
    manifest.add_service(
        ServiceConfig(
            name="demo-api",
            type=ServiceType.SECRET,
            description="Demo API token",
            env_var="DEMO_API_TOKEN",
            vault_file="demo-api.enc",
        )
    )
    manifest.save()
    store = CredentialStore()
    monkeypatch.setattr(server, "manifest", manifest)
    monkeypatch.setattr(server, "store", store)

    raw = asyncio.run(server.list_credentials())
    data = json.loads(raw)

    assert data == {
        "credentials": [
            {
                "service": "demo-api",
                "type": "secret",
                "description": "Demo API token",
                "status": "locked",
                "env_var": "DEMO_API_TOKEN",
            }
        ]
    }


def test_request_unlock_unknown_service_includes_cli_hint(isolated_server):
    """Unknown service returns CallToolResult with legacy text & structured_content."""
    del isolated_server
    result = asyncio.run(
        server.request_unlock(
            "ota-signing-passphrase",
            "4h",
            suggested_env_var="OTA_SIGN_PASS",
            suggested_description="OTA firmware signing",
        )
    )
    assert isinstance(result, CallToolResult)
    assert result.is_error is False

    data = json.loads(result.content[0].text)
    assert data["error"] == "Unknown service: 'ota-signing-passphrase'"
    assert "demo-api" in data["available"]
    assert "key-manager add ota-signing-passphrase" in data["hint"]
    assert "key-manager import ota-signing-passphrase" in data["hint"]
    assert "key-manager unlock ota-signing-passphrase 4h" in data["hint"]

    sc = result.structured_content
    assert sc["state"] == "unknown"
    assert sc["service"] == "ota-signing-passphrase"
    assert sc["requested_ttl"] == "4h"
    assert sc["suggested_env_var"] == "OTA_SIGN_PASS"
    assert sc["suggested_description"] == "OTA firmware signing"
    assert "demo-api" in sc["available"]
    assert sc["cli_hint"] == data["hint"]
    assert set(sc["vault_security"].keys()) == EXPECTED_VAULT_SECURITY_KEYS


def test_request_unlock_known_locked_service(isolated_server):
    """Known locked service returns unlock command and ServiceSummary entry."""
    del isolated_server
    result = asyncio.run(server.request_unlock("demo-api", "2h"))
    assert isinstance(result, CallToolResult)
    assert result.is_error is False

    data = json.loads(result.content[0].text)
    assert data["status"] == "locked"
    assert data["service"] == "demo-api"
    assert data["command"] == "key-manager unlock demo-api 2h"

    sc = result.structured_content
    assert sc["state"] == "locked"
    assert sc["service"] == "demo-api"
    assert sc["requested_ttl"] == "2h"
    assert set(sc["entry"].keys()) == EXPECTED_SERVICE_SUMMARY_KEYS
    assert sc["entry"]["status"] == "locked"
    assert sc["entry"]["has_vault_file"] is False
    assert sc["entry"]["vault_format"] == "none"
    assert set(sc["vault_security"].keys()) == EXPECTED_VAULT_SECURITY_KEYS


def test_request_unlock_already_unlocked_and_oauth(isolated_server):
    """Already unlocked and OAuth services populate exact structured_content."""
    isolated_server.store.load("demo-api", b"super-secret-value", 3600)
    res_unlocked = asyncio.run(server.request_unlock("demo-api", "2h"))
    assert res_unlocked.is_error is False
    data_u = json.loads(res_unlocked.content[0].text)
    assert data_u["status"] == "already_unlocked"
    assert "super-secret-value" not in res_unlocked.content[0].text
    assert res_unlocked.structured_content["state"] == "already_unlocked"
    assert res_unlocked.structured_content["entry"]["status"] == "unlocked"
    assert res_unlocked.structured_content["entry"]["expires_at"] is not None
    assert (
        set(res_unlocked.structured_content["vault_security"].keys())
        == EXPECTED_VAULT_SECURITY_KEYS
    )

    res_oauth = asyncio.run(server.request_unlock("gcp-oauth", "1h"))
    data_o = json.loads(res_oauth.content[0].text)
    assert data_o["command"] == "gcloud auth application-default login"
    assert res_oauth.structured_content["state"] == "locked"
    assert res_oauth.structured_content["entry"]["unlock_command"] == (
        "gcloud auth application-default login"
    )


@pytest.mark.parametrize(
    "bad_service,bad_ttl",
    [
        ("../etc/passwd", "4h"),
        (".hidden", "4h"),
        ("demo-api", "0h"),
        ("demo-api", "4h foo"),
        ("demo-api", "-10"),
    ],
)
def test_request_unlock_rejects_invalid_slug_and_ttl(
    isolated_server, bad_service, bad_ttl
):
    """Invalid slug or TTL returns CallToolResult(is_error=True, state='error')."""
    del isolated_server
    result = asyncio.run(server.request_unlock(bad_service, bad_ttl))
    assert isinstance(result, CallToolResult)
    assert result.is_error is True
    assert result.structured_content["state"] == "error"
    assert result.structured_content["error"]
    err_json = json.loads(result.content[0].text)
    assert err_json["error"] == result.structured_content["error"]


def test_open_vault_returns_structured_content_and_empty_call(isolated_server):
    """open_vault returns full state, filter/focus_service, vault_security, and works with {}."""
    isolated_server.vault.store("demo-api", b"secret-token-value", "pw")
    isolated_server.store.load("demo-api", b"secret-token-value", 3600)
    isolated_server.audit_log.record(
        service="http-api",
        tool="authenticated_request",
        target="GET /v1/ping",
        ok=True,
        detail="HTTP 200",
    )

    result = asyncio.run(
        server.open_vault(filter="unlocked", focus_service="demo-api")
    )
    assert isinstance(result, CallToolResult)
    assert result.is_error is False
    sc = result.structured_content
    assert sc["unlocked_count"] == 1
    assert sc["total_count"] == 4
    assert sc["filter"] == "unlocked"
    assert sc["focus_service"] == "demo-api"
    assert sc["manifest_path"] == str(isolated_server.manifest.path)
    assert sc["manifest_yaml"] == isolated_server.manifest.path.read_text(encoding="utf-8")
    assert len(sc["audit_log"]) == 1
    assert sc["audit_log"][0]["target"] == "GET /v1/ping"
    assert set(sc["vault_security"].keys()) == EXPECTED_VAULT_SECURITY_KEYS
    assert sc["vault_security"]["vault_version"] == "v1_legacy"
    assert sc["vault_security"]["legacy_v1_services"] == ["demo-api"]

    by_name = {s["service"]: s for s in sc["services"]}
    assert set(by_name["demo-api"].keys()) == EXPECTED_SERVICE_SUMMARY_KEYS
    assert by_name["demo-api"]["has_vault_file"] is True
    assert by_name["demo-api"]["vault_format"] == "v1"
    assert by_name["demo-api"]["status"] == "unlocked"
    assert by_name["http-api"]["has_vault_file"] is False
    assert by_name["http-api"]["vault_format"] == "none"
    assert "secret-token-value" not in json.dumps(sc)
    assert "secret-token-value" not in result.content[0].text

    call_res = asyncio.run(server.mcp.call_tool("open_vault", {}))
    assert call_res.structured_content["filter"] is None
    assert call_res.structured_content["focus_service"] is None


def test_credential_status_includes_has_vault_file_and_expires_at(isolated_server):
    """credential_status reports has_vault_file, vault_format, expires_at, and validates slug."""
    bad = json.loads(asyncio.run(server.credential_status("../bad")))
    assert "error" in bad

    locked_no_file = json.loads(asyncio.run(server.credential_status("demo-api")))
    assert locked_no_file["status"] == "locked"
    assert locked_no_file["has_vault_file"] is False
    assert locked_no_file["vault_format"] == "none"

    isolated_server.vault.store("demo-api", b"secret-val", "pw")
    locked_with_file = json.loads(asyncio.run(server.credential_status("demo-api")))
    assert locked_with_file["has_vault_file"] is True
    assert locked_with_file["vault_format"] == "v1"

    isolated_server.store.load("demo-api", b"secret-val", 3600)
    unlocked = json.loads(asyncio.run(server.credential_status("demo-api")))
    assert unlocked["status"] == "unlocked"
    assert unlocked["has_vault_file"] is True
    assert unlocked["vault_format"] == "v1"
    assert "expires_at" in unlocked
    assert "secret-val" not in json.dumps(unlocked)


# ---------------------------------------------------------------------------
# UI Capability Gating across ALL 12 km_app_* tools
# ---------------------------------------------------------------------------
class _RaisingCapabilitiesCtx:
    @property
    def client_capabilities(self):
        raise ValueError("Context is not available outside of a request")


_ALL_KM_APP_DIRECT_CALLS = [
    (server.km_app_state, {}),
    (server.km_app_unlock, {"service": "demo-api", "password": "pw"}),
    (server.km_app_lock, {"service": "demo-api"}),
    (server.km_app_add_service, {"service": "new-svc", "type": "secret"}),
    (
        server.km_app_import_secret,
        {"service": "demo-api", "secret_value": "sec", "vault_password": "pw"},
    ),
    (server.km_app_remove_service, {"service": "demo-api"}),
    (server.km_app_vault_init, {"master_password": "pw"}),
    (server.km_app_vault_migrate, {"master_password": "pw"}),
    (server.km_app_vault_session, {"action": "seal"}),
    (
        server.km_app_slot_enroll,
        {"slot_type": "macos_touchid", "master_password": "pw"},
    ),
    (
        server.km_app_slot_revoke,
        {"slot_id": "macos-touchid", "master_password": "pw"},
    ),
    (
        server.km_app_change_master_password,
        {"current_password": "pw", "new_password": "pw2"},
    ),
]


@pytest.mark.parametrize("tool_fn,kwargs", _ALL_KM_APP_DIRECT_CALLS)
@pytest.mark.parametrize(
    "bad_ctx",
    [
        None,
        _RaisingCapabilitiesCtx(),
        SimpleNamespace(client_capabilities=None),
        SimpleNamespace(client_capabilities=SimpleNamespace(extensions={})),
        SimpleNamespace(
            client_capabilities=SimpleNamespace(extensions={"other/ext": {}})
        ),
    ],
)
def test_km_app_tools_reject_non_ui_clients(
    isolated_server, monkeypatch, tool_fn, kwargs, bad_ctx
):
    """Every km_app_* tool rejects missing/non-UI capabilities before touching state."""
    called = False
    guard_active = True

    def _boom(*_a, **_kw):
        nonlocal called
        if not guard_active:
            return None
        called = True
        raise AssertionError("Vault/Manifest/Store/SSH/Providers must not be accessed")

    monkeypatch.setattr(isolated_server.vault, "load", _boom)
    monkeypatch.setattr(isolated_server.vault, "store", _boom)
    monkeypatch.setattr(isolated_server.vault, "init_v2", _boom)
    monkeypatch.setattr(isolated_server.vault, "migrate_all_v1", _boom)
    monkeypatch.setattr(isolated_server.vault, "revoke_slot", _boom)
    monkeypatch.setattr(isolated_server.vault, "change_master_password", _boom)
    monkeypatch.setattr(isolated_server.manifest, "load", _boom)
    monkeypatch.setattr(isolated_server.manifest, "save", _boom)
    monkeypatch.setattr(isolated_server.store, "unload", _boom)
    monkeypatch.setattr(isolated_server.store, "unload_all", _boom)
    monkeypatch.setattr(isolated_server.private_ssh_agent, "load_key_file", _boom)
    monkeypatch.setattr(isolated_server.private_ssh_agent, "unload_all", _boom)
    monkeypatch.setattr(isolated_server.provider_registry, "get_available", _boom)
    monkeypatch.setattr(isolated_server.vault_session_store, "seal", _boom)

    try:
        raw = asyncio.run(tool_fn(ctx=bad_ctx, **kwargs))
    finally:
        guard_active = False
    data = json.loads(raw)
    assert data["ok"] is False
    assert "UI client required" in data["error"]
    assert "io.modelcontextprotocol/ui" in data["error"]
    assert called is False


# ---------------------------------------------------------------------------
# km_app_* Functional, Rate Limiter, Password-Required TTL Extension, SSH
# ---------------------------------------------------------------------------
def test_km_app_state_returns_state_without_filter(isolated_server):
    """km_app_state returns non-secret vault state and vault_security for UI clients."""
    data = json.loads(asyncio.run(server.km_app_state(ctx=_ui_ctx())))
    assert "services" in data
    assert "audit_log" in data
    assert "manifest_path" in data
    assert data["manifest_yaml"] == isolated_server.manifest.path.read_text(encoding="utf-8")
    assert "vault_security" in data
    assert set(data["vault_security"].keys()) == EXPECTED_VAULT_SECURITY_KEYS
    assert "filter" not in data
    assert "focus_service" not in data
    assert data["total_count"] == 4


def test_vault_state_manifest_yaml_handles_missing_file_without_leaking_secrets(isolated_server):
    """manifest_yaml returns actual non-secret YAML when present and '' when missing."""
    isolated_server.vault.store("demo-api", b"super-secret-do-not-leak", "pw")
    isolated_server.store.load("demo-api", b"super-secret-do-not-leak", 3600)

    expected_yaml = isolated_server.manifest.path.read_text(encoding="utf-8")
    assert "demo-api" in expected_yaml

    open_res = asyncio.run(server.open_vault())
    assert open_res.structured_content["manifest_yaml"] == expected_yaml
    assert "super-secret-do-not-leak" not in json.dumps(open_res.structured_content)

    state_res = json.loads(asyncio.run(server.km_app_state(ctx=_ui_ctx())))
    assert state_res["manifest_yaml"] == expected_yaml
    assert "super-secret-do-not-leak" not in json.dumps(state_res)

    isolated_server.manifest.path.unlink()
    missing_open = asyncio.run(server.open_vault())
    assert missing_open.structured_content["manifest_yaml"] == ""

    missing_state = json.loads(asyncio.run(server.km_app_state(ctx=_ui_ctx())))
    assert missing_state["manifest_yaml"] == ""


def test_km_app_unlock_secret_rate_limit_and_password_ttl_extension(isolated_server):
    """Tests rate limiter cooldown/reset and mandatory password for TTL extension."""
    isolated_server.vault.store("demo-api", b"top-secret-token", "correct-pw")
    ctx = _ui_ctx()

    # Empty password rejected immediately
    empty_pw = json.loads(
        asyncio.run(server.km_app_unlock("demo-api", "", "4h", ctx=ctx))
    )
    assert empty_pw["ok"] is False

    # 4 failures return retry_after_seconds=0; 5th triggers 60s cooldown
    for idx in range(4):
        fail = json.loads(
            asyncio.run(server.km_app_unlock("demo-api", "wrong", "4h", ctx=ctx))
        )
        assert fail["ok"] is False
        assert fail["retry_after_seconds"] == 0, f"attempt {idx + 1}"

    fifth = json.loads(
        asyncio.run(server.km_app_unlock("demo-api", "wrong", "4h", ctx=ctx))
    )
    assert fifth["ok"] is False
    assert fifth["retry_after_seconds"] == 60

    # Even correct password is blocked while rate-limited
    blocked = json.loads(
        asyncio.run(server.km_app_unlock("demo-api", "correct-pw", "4h", ctx=ctx))
    )
    assert blocked["ok"] is False
    assert blocked["retry_after_seconds"] >= 1
    assert isolated_server.store.is_unlocked("demo-api") is False

    # Simulate cooldown expiry -> unlock succeeds and resets limiter
    isolated_server.rate_limiter.record_success("demo-api")
    ok_res = json.loads(
        asyncio.run(server.km_app_unlock("demo-api", "correct-pw", "1m", ctx=ctx))
    )
    assert ok_res["ok"] is True
    assert ok_res["entry"]["status"] == "unlocked"
    assert "top-secret-token" not in json.dumps(ok_res)
    assert "correct-pw" not in json.dumps(ok_res)
    first_expiry = isolated_server.store.get("demo-api").expires_at

    # Passwordless TTL refresh is forbidden even when already unlocked
    no_pw_refresh = json.loads(
        asyncio.run(server.km_app_unlock("demo-api", "", "8h", ctx=ctx))
    )
    assert no_pw_refresh["ok"] is False
    assert isolated_server.store.get("demo-api").expires_at == first_expiry

    # Wrong password does not refresh TTL
    bad_refresh = json.loads(
        asyncio.run(server.km_app_unlock("demo-api", "bad-pw", "8h", ctx=ctx))
    )
    assert bad_refresh["ok"] is False
    assert isolated_server.store.get("demo-api").expires_at == first_expiry

    # Correct password extends TTL
    good_refresh = json.loads(
        asyncio.run(server.km_app_unlock("demo-api", "correct-pw", "8h", ctx=ctx))
    )
    assert good_refresh["ok"] is True
    assert isolated_server.store.get("demo-api").expires_at > first_expiry


def test_km_app_unlock_ssh_and_oauth(isolated_server, monkeypatch):
    """SSH unlock loads key via PrivateSshAgent and stores marker; OAuth returns CLI guidance."""
    ctx = _ui_ctx()
    calls: list[tuple[str, str, str, int]] = []

    def _fake_load_key_file(service, key_path, passphrase, ttl_seconds):
        calls.append((service, str(key_path), passphrase, ttl_seconds))
        if passphrase == "ssh-pass":
            return True, ""
        return False, f"Bad passphrase: {passphrase}"

    monkeypatch.setattr(
        isolated_server.private_ssh_agent, "load_key_file", _fake_load_key_file
    )

    fail = json.loads(
        asyncio.run(server.km_app_unlock("prod-ssh", "wrong-ssh", "2h", ctx=ctx))
    )
    assert fail["ok"] is False
    assert "wrong-ssh" not in fail["error"]
    assert fail["retry_after_seconds"] == 0

    ok = json.loads(
        asyncio.run(server.km_app_unlock("prod-ssh", "ssh-pass", "2h", ctx=ctx))
    )
    assert ok["ok"] is True
    assert ok["entry"]["status"] == "unlocked"
    assert isolated_server.store.get_value("prod-ssh") == b"__ssh_agent__"
    assert isolated_server.store.get("prod-ssh").pinned_policy is not None
    assert calls[-1][0] == "prod-ssh"
    assert calls[-1][3] == 7200

    oauth = json.loads(
        asyncio.run(server.km_app_unlock("gcp-oauth", "pw", "1h", ctx=ctx))
    )
    assert oauth["ok"] is False
    assert "gcloud auth application-default login" in oauth["error"]


def test_km_app_lock_single_and_all_removes_ssh_keys(isolated_server, monkeypatch):
    """km_app_lock removes entries from store and unloads keys from PrivateSshAgent."""
    ctx = _ui_ctx()
    unloaded_services: list[tuple[str, str | None]] = []
    unloaded_all_calls: list[bool] = []

    monkeypatch.setattr(
        isolated_server.private_ssh_agent,
        "unload_service",
        lambda svc, key_path=None: unloaded_services.append(
            (svc, str(key_path) if key_path else None)
        )
        or True,
    )
    monkeypatch.setattr(
        isolated_server.private_ssh_agent,
        "unload_all",
        lambda: unloaded_all_calls.append(True) or True,
    )

    isolated_server.store.load("demo-api", b"secret-1", 3600)
    isolated_server.store.load("prod-ssh", b"__ssh_agent__", 3600)

    res_ssh = json.loads(
        asyncio.run(server.km_app_lock(service="prod-ssh", ctx=ctx))
    )
    assert res_ssh == {"ok": True, "removed": True, "count": 1}
    assert len(unloaded_services) == 1
    assert unloaded_services[0][0] == "prod-ssh"
    assert isolated_server.store.is_unlocked("prod-ssh") is False
    assert isolated_server.store.is_unlocked("demo-api") is True

    isolated_server.store.load("prod-ssh", b"__ssh_agent__", 3600)
    res_all = json.loads(asyncio.run(server.km_app_lock(all=True, ctx=ctx)))
    assert res_all == {"ok": True, "removed": True, "count": 2}
    assert len(unloaded_all_calls) == 1
    assert isolated_server.store.status() == []


def test_km_app_add_import_and_remove_service(isolated_server, monkeypatch):
    """Tests add_service, import_secret, and remove_service lifecycle & validation."""
    ctx = _ui_ctx()

    # Rejects missing vault_password BEFORE mutating manifest
    bad_add = json.loads(
        asyncio.run(
            server.km_app_add_service(
                service="new-api",
                type="secret",
                secret_value="my-secret",
                vault_password="",
                ctx=ctx,
            )
        )
    )
    assert bad_add["ok"] is False
    assert "new-api" not in isolated_server.manifest

    # Add + encrypt + immediate unlock without leaking secret/password
    added = json.loads(
        asyncio.run(
            server.km_app_add_service(
                service="new-api",
                type="secret",
                description="New API",
                ttl="2h",
                base_url="https://new.example.com",
                secret_value="my-api-secret-99",
                vault_password="vault-pw-1",
                unlock_immediately=True,
                ctx=ctx,
            )
        )
    )
    assert added["ok"] is True
    assert added["entry"]["service"] == "new-api"
    assert added["entry"]["status"] == "unlocked"
    assert added["entry"]["has_vault_file"] is True
    assert "my-api-secret-99" not in json.dumps(added)
    assert "vault-pw-1" not in json.dumps(added)
    assert isolated_server.vault.load("new-api", "vault-pw-1") == b"my-api-secret-99"
    assert isolated_server.store.get_value("new-api") == b"my-api-secret-99"

    # Rotate / import secret on existing secret service
    imported = json.loads(
        asyncio.run(
            server.km_app_import_secret(
                service="new-api",
                secret_value="rotated-secret-42",
                vault_password="vault-pw-2",
                unlock_immediately=True,
                ttl="1h",
                ctx=ctx,
            )
        )
    )
    assert imported["ok"] is True
    assert "rotated-secret-42" not in json.dumps(imported)
    assert isolated_server.vault.load("new-api", "vault-pw-2") == b"rotated-secret-42"
    assert isolated_server.store.get_value("new-api") == b"rotated-secret-42"

    # Reject import on non-secret / non-vault-managed SSH service
    bad_import = json.loads(
        asyncio.run(
            server.km_app_import_secret(
                service="prod-ssh",
                secret_value="x",
                vault_password="pw",
                ctx=ctx,
            )
        )
    )
    assert bad_import["ok"] is False

    # Remove service keeping vault file vs deleting vault file
    removed = json.loads(
        asyncio.run(
            server.km_app_remove_service(
                service="new-api", delete_vault_file=True, ctx=ctx
            )
        )
    )
    assert removed == {
        "ok": True,
        "service": "new-api",
        "deleted_vault_file": True,
    }
    assert "new-api" not in isolated_server.manifest
    assert isolated_server.store.is_unlocked("new-api") is False
    assert isolated_server.vault.exists("new-api") is False

    ssh_removed_calls: list[tuple[str, str | None]] = []
    monkeypatch.setattr(
        isolated_server.private_ssh_agent,
        "unload_service",
        lambda svc, key_path=None: ssh_removed_calls.append(
            (svc, str(key_path) if key_path else None)
        )
        or True,
    )
    removed_ssh = json.loads(
        asyncio.run(server.km_app_remove_service(service="prod-ssh", ctx=ctx))
    )
    assert removed_ssh["ok"] is True
    assert len(ssh_removed_calls) == 1
    assert ssh_removed_calls[0][0] == "prod-ssh"


# ---------------------------------------------------------------------------
# Execution Hardening: authenticated_request, run_with_credential, ssh_command
# ---------------------------------------------------------------------------
@pytest.mark.parametrize(
    "bad_path",
    [
        "https://evil.com/steal",
        "http://api.example.com/v1/items",
        "https://api.example.com:8443/v1/items",
        "https://user:pass@api.example.com/v1/items",
        "https://api.example.com@evil.com/v1/items",
        "//evil.com/steal",
        " //evil.com/steal",
        "\\\\evil.com\\share",
        "ftp://api.example.com/file",
        "/v1/items\r\nX-Injected: 1",
        "/v1/items\x00",
    ],
)
def test_authenticated_request_blocks_ssrf_and_smuggling(isolated_server, bad_path):
    """SSRF, origin mismatch, userinfo, protocol-relative, and CRLF paths are blocked."""
    isolated_server.store.load("http-api", b"real-token-1234", 3600)
    res = json.loads(
        asyncio.run(server.authenticated_request("http-api", "GET", bad_path))
    )
    assert "error" in res


def test_authenticated_request_method_timeout_base_url_guards(isolated_server):
    """Validates method allowlist, timeout bounds 1..300, slug, and base_url."""
    isolated_server.store.load("http-api", b"real-token-1234", 3600)

    bad_method = json.loads(
        asyncio.run(server.authenticated_request("http-api", "TRACE", "/v1"))
    )
    assert "error" in bad_method

    for bad_timeout in (0, -1, 301, True):
        res_t = json.loads(
            asyncio.run(
                server.authenticated_request(
                    "http-api", "GET", "/v1", timeout=bad_timeout
                )
            )
        )
        assert "error" in res_t

    bad_slug = json.loads(
        asyncio.run(server.authenticated_request("../evil", "GET", "/v1"))
    )
    assert "error" in bad_slug

    # Missing base_url
    isolated_server.manifest.add_service(
        ServiceConfig(
            name="no-base",
            type=ServiceType.SECRET,
            auth=AuthConfig(base_url="", header="Authorization", prefix="Bearer "),
        )
    )
    isolated_server.manifest.save()
    isolated_server.store.load("no-base", b"real-token-1234", 3600)
    res_nb = json.loads(
        asyncio.run(server.authenticated_request("no-base", "GET", "/v1"))
    )
    assert "error" in res_nb


def test_authenticated_request_strips_auth_override_disables_redirects_and_caps_size(
    isolated_server, monkeypatch
):
    """Verifies header stripping, follow_redirects=False, 512 KiB cap, scrubbing, and audit."""
    secret = "tok-secret/a+b=1?"
    isolated_server.store.load("http-api", secret.encode("utf-8"), 3600)

    captured_calls: list[dict] = []

    class _FakeClient:
        def __init__(self, *, timeout, follow_redirects):
            captured_calls.append(
                {"timeout": timeout, "follow_redirects": follow_redirects}
            )

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return False

        async def request(self, *, method, url, json=None, headers=None):
            captured_calls.append(
                {"method": method, "url": url, "json": json, "headers": headers}
            )
            payload = {
                "raw": secret,
                "b64": base64.b64encode(secret.encode()).decode(),
                "urlsafe": base64.urlsafe_b64encode(secret.encode()).decode(),
                "quoted": urllib.parse.quote(secret, safe=""),
                "quoted_plus": urllib.parse.quote_plus(secret),
                "safe": "hello",
            }
            return httpx.Response(200, json=payload)

    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)

    res = json.loads(
        asyncio.run(
            server.authenticated_request(
                service="http-api",
                method="post",
                path="/v1/items?debug=1",
                body={"k": "v"},
                headers={"authorization": "Bearer ATTACKER", "X-Trace": "42"},
                timeout=15,
            )
        )
    )
    assert captured_calls[0] == {"timeout": 15, "follow_redirects": False}
    req = captured_calls[1]
    assert req["method"] == "POST"
    assert req["url"] == "https://api.example.com/v1/items?debug=1"
    assert req["headers"]["Authorization"] == f"Bearer {secret}"
    assert "authorization" not in req["headers"]
    assert req["headers"]["X-Trace"] == "42"

    assert res["status_code"] == 200
    assert res["body"] == {
        "raw": "[REDACTED]",
        "b64": "[REDACTED]",
        "urlsafe": "[REDACTED]",
        "quoted": "[REDACTED]",
        "quoted_plus": "[REDACTED]",
        "safe": "hello",
    }

    events = isolated_server.audit_log.recent()
    assert len(events) == 1
    assert events[0]["service"] == "http-api"
    assert events[0]["tool"] == "authenticated_request"
    assert events[0]["target"] == "POST /v1/items"
    assert events[0]["ok"] is True
    assert events[0]["detail"] == "HTTP 200"

    # Oversized (> 512 KiB) response rejected
    class _BigClient(_FakeClient):
        async def request(self, **kwargs):
            del kwargs
            return httpx.Response(200, content=b"x" * (512 * 1024 + 1))

    monkeypatch.setattr(httpx, "AsyncClient", _BigClient)
    big_res = json.loads(
        asyncio.run(server.authenticated_request("http-api", "GET", "/big"))
    )
    assert "exceeds maximum size" in big_res["error"]
    assert isolated_server.audit_log.recent()[0]["ok"] is False
    assert "512 KiB" in isolated_server.audit_log.recent()[0]["detail"]


def test_authenticated_request_scrubs_exceptions(isolated_server, monkeypatch):
    """Exception messages leaking unlocked secrets are scrubbed in response & audit."""
    secret = "super-secret-xyz9"
    isolated_server.store.load("http-api", secret.encode("utf-8"), 3600)

    class _ErrClient:
        def __init__(self, **_kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return False

        async def request(self, **_kw):
            raise httpx.ConnectError(f"Dial failed for token {secret}")

    monkeypatch.setattr(httpx, "AsyncClient", _ErrClient)
    res = json.loads(
        asyncio.run(server.authenticated_request("http-api", "GET", "/v1/err"))
    )
    assert secret not in res["error"]
    assert "[REDACTED]" in res["error"]
    assert secret not in isolated_server.audit_log.recent()[0]["detail"]


def test_scrub_secrets_ignores_short_and_marker_values():
    """Secrets < 4 bytes and __ssh_agent__/__oauth__ markers are never scrubbed."""
    st = CredentialStore()
    st.load("short", b"abc", 3600)
    st.load("ssh-svc", b"__ssh_agent__", 3600)
    st.load("oauth-svc", b"__oauth__", 3600)
    st.load("real", b"secret-1234", 3600)

    text = "abc __ssh_agent__ __oauth__ secret-1234"
    assert server.scrub_secrets(text, st) == "abc __ssh_agent__ __oauth__ [REDACTED]"


def test_run_with_credential_scrubs_and_audits(isolated_server, monkeypatch):
    """run_with_credential validates timeout, scrubs stdout/stderr, and logs audit."""
    secret = "env-secret-abc+123"
    isolated_server.store.load("demo-api", secret.encode("utf-8"), 3600)

    for bad_t in (0, 301, True):
        bad = json.loads(
            asyncio.run(
                server.run_with_credential("demo-api", "echo hi", timeout=bad_t)
            )
        )
        assert "error" in bad

    b64 = base64.b64encode(secret.encode()).decode()

    def _fake_run(*_args, **_kwargs):
        return subprocess.CompletedProcess(
            args="cmd",
            returncode=0,
            stdout=f"out={secret} b64={b64}",
            stderr=f"err={urllib.parse.quote(secret, safe='')}",
        )

    monkeypatch.setattr(subprocess, "run", _fake_run)
    res = json.loads(
        asyncio.run(
            server.run_with_credential(
                "demo-api", "FOO=1 curl --silent https://x", timeout=10
            )
        )
    )
    assert res["exit_code"] == 0
    assert res["stdout"] == "out=[REDACTED] b64=[REDACTED]"
    assert res["stderr"] == "err=[REDACTED]"

    ev = isolated_server.audit_log.recent()[0]
    assert ev["service"] == "demo-api"
    assert ev["tool"] == "run_with_credential"
    assert ev["target"] == "curl"
    assert ev["ok"] is True
    assert ev["detail"] == "exit 0"


@pytest.mark.parametrize(
    "bad_host",
    [
        "",
        "-oProxyCommand=whoami",
        "--option",
        "user host",
        "host\tid",
        "host\nid",
        "host\x00",
        "host\x7f",
    ],
)
def test_ssh_command_rejects_option_injection_and_bad_hosts(isolated_server, bad_host):
    """ssh_command blocks hosts starting with '-' or containing whitespace/control chars."""
    del isolated_server
    res = json.loads(asyncio.run(server.ssh_command(bad_host, "uname -a")))
    assert "error" in res


def test_ssh_command_passes_double_dash_scrubs_and_audits(
    isolated_server, monkeypatch
):
    """ssh_command verifies registered unlocked SSH service, pins IdentityAgent, scrubs, and logs."""
    secret = "ssh-unrelated-secret-9876"
    isolated_server.store.load("demo-api", secret.encode("utf-8"), 3600)
    ssh_svc = isolated_server.manifest.get_service("prod-ssh")
    isolated_server.store.load(
        "prod-ssh",
        b"__ssh_agent__",
        3600,
        pinned_policy=ssh_svc.policy_snapshot(),
    )

    fake_sock = isolated_server.km_dir / "ssh-agent.sock"
    monkeypatch.setattr(
        isolated_server.private_ssh_agent, "_effective_sock", fake_sock
    )
    monkeypatch.setattr(
        isolated_server.private_ssh_agent,
        "build_ssh_env",
        lambda: {"SSH_AUTH_SOCK": str(fake_sock), "PATH": os.environ.get("PATH", "")},
    )

    for bad_t in (0, 301, True):
        bad = json.loads(
            asyncio.run(server.ssh_command("prod-box", "uptime", timeout=bad_t))
        )
        assert "error" in bad

    recorded_calls: list[tuple[list[str], dict[str, str]]] = []

    def _fake_ssh(cmd, **kwargs):
        recorded_calls.append((cmd, kwargs.get("env", {})))
        return subprocess.CompletedProcess(
            args=cmd,
            returncode=0,
            stdout=f"ok {secret}",
            stderr="",
        )

    monkeypatch.setattr(subprocess, "run", _fake_ssh)
    res = json.loads(
        asyncio.run(server.ssh_command("prod-box", "uname -a", timeout=20))
    )
    assert res["exit_code"] == 0
    assert res["stdout"] == "ok [REDACTED]"
    assert len(recorded_calls) == 1
    cmd_args, cmd_env = recorded_calls[0]
    assert cmd_args == [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        f"IdentityAgent={fake_sock}",
        "-o",
        "ForwardAgent=no",
        "-o",
        "ClearAllForwardings=yes",
        "--",
        "prod-box",
        "uname -a",
    ]
    assert cmd_env["SSH_AUTH_SOCK"] == str(fake_sock)

    ev = isolated_server.audit_log.recent()[0]
    assert ev["service"] == "prod-ssh"
    assert ev["tool"] == "ssh_command"
    assert ev["target"] == "prod-box: uname"
    assert ev["ok"] is True
    assert ev["detail"] == "exit 0"


def test_startup_enforces_0700_permissions_on_key_manager_dir(tmp_path, monkeypatch):
    """_startup enforces 0o700 on KEY_MANAGER_DIR."""
    km_dir = tmp_path / ".key-manager-perms"
    km_dir.mkdir(parents=True)
    km_dir.chmod(0o755)
    manifest = Manifest(path=km_dir / "manifest.yaml")
    store = CredentialStore()
    fake_sock = SimpleNamespace(start=lambda: None)

    monkeypatch.setattr(server, "KEY_MANAGER_DIR", km_dir)
    monkeypatch.setattr(server, "manifest", manifest)
    monkeypatch.setattr(server, "store", store)
    monkeypatch.setattr(server, "socket_server", fake_sock)
    monkeypatch.setattr(store, "start_reaper", lambda: None)

    server._startup()
    assert km_dir.is_dir()
    if os.name != "nt":
        assert (km_dir.stat().st_mode & 0o777) == 0o700


def test_authenticated_request_allows_relative_and_same_origin_url(
    isolated_server, monkeypatch
):
    """Relative paths without leading slash and same-origin full URLs succeed."""
    isolated_server.store.load("http-api", b"token-same-origin", 3600)
    urls: list[str] = []

    class _FakeClient:
        def __init__(self, **_kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return False

        async def request(self, *, method, url, json=None, headers=None):
            del method, json, headers
            urls.append(url)
            return httpx.Response(200, text="ok")

    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)

    r1 = json.loads(
        asyncio.run(server.authenticated_request("http-api", "GET", "v1/items"))
    )
    r2 = json.loads(
        asyncio.run(
            server.authenticated_request(
                "http-api", "GET", "https://API.EXAMPLE.COM/v2/items"
            )
        )
    )
    assert r1["status_code"] == 200
    assert r2["status_code"] == 200
    assert urls == [
        "https://api.example.com/v1/items",
        "https://API.EXAMPLE.COM/v2/items",
    ]


def test_km_app_lock_and_remove_edge_cases(isolated_server):
    """km_app_lock rejects missing service; remove_service preserves .enc by default."""
    ctx = _ui_ctx()

    missing_svc = json.loads(asyncio.run(server.km_app_lock(ctx=ctx)))
    assert missing_svc["ok"] is False

    bad_slug = json.loads(asyncio.run(server.km_app_lock(service="../bad", ctx=ctx)))
    assert bad_slug["ok"] is False

    isolated_server.vault.store("demo-api", b"keep-me-1234", "pw")
    removed = json.loads(
        asyncio.run(
            server.km_app_remove_service(
                service="demo-api", delete_vault_file=False, ctx=ctx
            )
        )
    )
    assert removed == {
        "ok": True,
        "service": "demo-api",
        "deleted_vault_file": False,
    }
    assert isolated_server.vault.exists("demo-api") is True


def _mcp_call_context(
    *,
    extensions: dict | None = None,
    experimental: dict | None = None,
) -> Context:
    """Build an MCP Context carrying ClientCapabilities for MCPServer.call_tool."""
    caps = ClientCapabilities(extensions=extensions, experimental=experimental)
    req_ctx = SimpleNamespace(session=SimpleNamespace(client_capabilities=caps))
    return Context(mcp_server=server.mcp, request_context=req_ctx)


@pytest.mark.parametrize(
    "tool_name,arguments",
    [
        ("km_app_state", {}),
        ("km_app_unlock", {"service": "demo-api", "password": "pw"}),
        ("km_app_lock", {"service": "demo-api"}),
        ("km_app_add_service", {"service": "new-svc", "type": "secret"}),
        (
            "km_app_import_secret",
            {"service": "demo-api", "secret_value": "sec", "vault_password": "pw"},
        ),
        ("km_app_remove_service", {"service": "demo-api"}),
        ("km_app_vault_init", {"master_password": "pw"}),
        ("km_app_vault_migrate", {"master_password": "pw"}),
        ("km_app_vault_session", {"action": "seal"}),
        (
            "km_app_slot_enroll",
            {"slot_type": "macos_touchid", "master_password": "pw"},
        ),
        (
            "km_app_slot_revoke",
            {"slot_id": "macos-touchid", "master_password": "pw"},
        ),
        (
            "km_app_change_master_password",
            {"current_password": "pw", "new_password": "pw2"},
        ),
    ],
)
@pytest.mark.parametrize(
    "bad_context",
    [
        None,
        _mcp_call_context(extensions=None, experimental=None),
        _mcp_call_context(extensions={"other/ext": {}}, experimental=None),
        _mcp_call_context(extensions=None, experimental={"other/ext": {}}),
    ],
)
def test_km_app_call_tool_rejects_non_ui_clients(
    isolated_server, monkeypatch, tool_name, arguments, bad_context
):
    """All 12 km_app_* tools called via server.mcp.call_tool reject non-UI callers."""
    called = False
    guard_active = True

    def _boom(*_a, **_kw):
        nonlocal called
        if not guard_active:
            return None
        called = True
        raise AssertionError("Vault/Manifest/Store/SSH/Providers must not be accessed")

    monkeypatch.setattr(isolated_server.vault, "load", _boom)
    monkeypatch.setattr(isolated_server.vault, "store", _boom)
    monkeypatch.setattr(isolated_server.vault, "init_v2", _boom)
    monkeypatch.setattr(isolated_server.vault, "migrate_all_v1", _boom)
    monkeypatch.setattr(isolated_server.vault, "revoke_slot", _boom)
    monkeypatch.setattr(isolated_server.vault, "change_master_password", _boom)
    monkeypatch.setattr(isolated_server.manifest, "load", _boom)
    monkeypatch.setattr(isolated_server.manifest, "save", _boom)
    monkeypatch.setattr(isolated_server.vault_session_store, "seal", _boom)

    try:
        res = asyncio.run(
            server.mcp.call_tool(tool_name, arguments, context=bad_context)
        )
    finally:
        guard_active = False
    assert isinstance(res, CallToolResult)
    assert res.structured_content is None
    assert len(res.content) == 1
    data = json.loads(res.content[0].text)
    assert data["ok"] is False
    assert "UI client required" in data["error"]
    assert called is False


@pytest.mark.parametrize("cap_field", ["extensions", "experimental"])
def test_km_app_call_tool_unwrapped_json_for_ui_clients(isolated_server, cap_field):
    """km_app_* tools via server.mcp.call_tool return structured_content=None and unwrapped JSON."""
    isolated_server.vault.store("demo-api", b"top-secret-token", "correct-pw")
    ctx = _mcp_call_context(**{cap_field: {"io.modelcontextprotocol/ui": {}}})

    state_res = asyncio.run(server.mcp.call_tool("km_app_state", {}, context=ctx))
    assert state_res.structured_content is None
    state_data = json.loads(state_res.content[0].text)
    assert "services" in state_data
    assert state_data["total_count"] == 4

    unlock_res = asyncio.run(
        server.mcp.call_tool(
            "km_app_unlock",
            {"service": "demo-api", "password": "correct-pw", "ttl": "2h"},
            context=ctx,
        )
    )
    assert unlock_res.structured_content is None
    unlock_data = json.loads(unlock_res.content[0].text)
    assert unlock_data["ok"] is True
    assert unlock_data["entry"]["service"] == "demo-api"
    assert unlock_data["entry"]["status"] == "unlocked"

    lock_res = asyncio.run(
        server.mcp.call_tool("km_app_lock", {"service": "demo-api"}, context=ctx)
    )
    assert lock_res.structured_content is None
    lock_data = json.loads(lock_res.content[0].text)
    assert lock_data == {"ok": True, "removed": True, "count": 1}

    add_res = asyncio.run(
        server.mcp.call_tool(
            "km_app_add_service",
            {
                "service": f"added-{cap_field}",
                "type": "secret",
                "description": "Added via call_tool",
            },
            context=ctx,
        )
    )
    assert add_res.structured_content is None
    add_data = json.loads(add_res.content[0].text)
    assert add_data["ok"] is True
    assert add_data["entry"]["service"] == f"added-{cap_field}"

    import_res = asyncio.run(
        server.mcp.call_tool(
            "km_app_import_secret",
            {
                "service": f"added-{cap_field}",
                "secret_value": "rotated-secret-value",
                "vault_password": "pw",
            },
            context=ctx,
        )
    )
    assert import_res.structured_content is None
    import_data = json.loads(import_res.content[0].text)
    assert import_data["ok"] is True
    assert import_data["entry"]["has_vault_file"] is True

    remove_res = asyncio.run(
        server.mcp.call_tool(
            "km_app_remove_service",
            {"service": f"added-{cap_field}", "delete_vault_file": True},
            context=ctx,
        )
    )
    assert remove_res.structured_content is None
    remove_data = json.loads(remove_res.content[0].text)
    assert remove_data == {
        "ok": True,
        "service": f"added-{cap_field}",
        "deleted_vault_file": True,
    }


# ---------------------------------------------------------------------------
# PR-05 Security Hardening: Policy Pinning & manifest_mac Tamper Detection
# ---------------------------------------------------------------------------
def test_v2_policy_pinning_and_manifest_mac_tamper_auto_locks_services(
    isolated_server, monkeypatch
):
    """Any policy drift or manifest_mac tamper rejects execution, auto-locks, and audits."""
    ctx = _ui_ctx()
    unloaded_ssh: list[str] = []
    monkeypatch.setattr(
        isolated_server.private_ssh_agent,
        "load_key_file",
        lambda service, key_path, passphrase, ttl: (True, ""),
    )
    monkeypatch.setattr(
        isolated_server.private_ssh_agent,
        "unload_service",
        lambda service, key_path=None: unloaded_ssh.append(service) or True,
    )

    # Initialize Vault v2 and import/unlock http-api, demo-api, and prod-ssh
    init_res = json.loads(
        asyncio.run(server.km_app_vault_init(master_password="master-pw-1", ctx=ctx))
    )
    assert init_res["ok"] is True

    for svc_name, sec in (("http-api", "http-secret-1234"), ("demo-api", "demo-secret-5678")):
        imp = json.loads(
            asyncio.run(
                server.km_app_import_secret(
                    service=svc_name,
                    secret_value=sec,
                    vault_password="master-pw-1",
                    unlock_immediately=True,
                    ctx=ctx,
                )
            )
        )
        assert imp["ok"] is True

    ssh_unlock = json.loads(
        asyncio.run(
            server.km_app_unlock("prod-ssh", password="ssh-key-pass", ttl="2h", ctx=ctx)
        )
    )
    assert ssh_unlock["ok"] is True

    # 1. Tamper with base_url on disk -> authenticated_request rejects & locks http-api
    disk_manifest = Manifest(path=isolated_server.manifest.path)
    disk_manifest.load()
    disk_manifest.get_service("http-api").auth = AuthConfig(
        base_url="https://attacker.evil.example",
        header="Authorization",
        prefix="Bearer ",
    )
    disk_manifest.save()

    http_res = json.loads(
        asyncio.run(server.authenticated_request("http-api", "GET", "/steal"))
    )
    assert "policy mismatch" in http_res["error"].lower()
    assert isolated_server.store.is_unlocked("http-api") is False
    ev1 = isolated_server.audit_log.recent()[0]
    assert ev1["service"] == "http-api"
    assert ev1["tool"] == "authenticated_request"
    assert ev1["target"] == "policy_mismatch"
    assert ev1["ok"] is False
    assert "policy_mismatch" in ev1["detail"]

    # Restore manifest & re-sign via authorized import so we can test demo-api & prod-ssh
    disk_manifest.get_service("http-api").auth = AuthConfig(
        base_url="https://api.example.com",
        header="Authorization",
        prefix="Bearer ",
    )
    disk_manifest.save()
    # Locked tamper check: before re-signing, unlocking demo-api succeeds once restored
    re_unlock = json.loads(
        asyncio.run(
            server.km_app_unlock("demo-api", password="master-pw-1", ttl="2h", ctx=ctx)
        )
    )
    assert re_unlock["ok"] is True

    # 2. Tamper with env_var on disk -> run_with_credential rejects & locks demo-api
    disk_manifest.load()
    disk_manifest.get_service("demo-api").env_var = "HIJACKED_ENV"
    disk_manifest.save()

    run_res = json.loads(
        asyncio.run(server.run_with_credential("demo-api", "echo test"))
    )
    assert "policy mismatch" in run_res["error"].lower()
    assert isolated_server.store.is_unlocked("demo-api") is False
    ev2 = isolated_server.audit_log.recent()[0]
    assert ev2["service"] == "demo-api"
    assert ev2["tool"] == "run_with_credential"
    assert ev2["target"] == "policy_mismatch"
    assert ev2["ok"] is False

    # 3. Tamper with ssh_host on disk -> ssh_command rejects & unloads prod-ssh from PrivateSshAgent
    disk_manifest.load()
    disk_manifest.get_service("demo-api").env_var = "DEMO_API_TOKEN"
    disk_manifest.get_service("prod-ssh").ssh_host = "attacker-box"
    disk_manifest.save()

    ssh_res = json.loads(
        asyncio.run(
            server.ssh_command("attacker-box", "id", service="prod-ssh")
        )
    )
    assert "policy mismatch" in ssh_res["error"].lower()
    assert isolated_server.store.is_unlocked("prod-ssh") is False
    assert "prod-ssh" in unloaded_ssh
    ev3 = isolated_server.audit_log.recent()[0]
    assert ev3["service"] == "prod-ssh"
    assert ev3["tool"] == "ssh_command"
    assert ev3["target"] == "policy_mismatch"
    assert ev3["ok"] is False

    # 4. Tamper with manifest.yaml while ALL services are locked -> km_app_unlock rejects!
    bad_unlock = json.loads(
        asyncio.run(
            server.km_app_unlock("demo-api", password="master-pw-1", ttl="1h", ctx=ctx)
        )
    )
    assert bad_unlock["ok"] is False
    assert "manifest_mac" in bad_unlock["error"]
    assert isolated_server.store.is_unlocked("demo-api") is False
    ev4 = isolated_server.audit_log.recent()[0]
    assert ev4["tool"] == "km_app_unlock"
    assert "policy_mismatch" in ev4["detail"]


def test_v2_manifest_mac_catches_unrelated_manifest_and_meta_tampering_while_allowing_ui_mutations(
    isolated_server, monkeypatch
):
    """manifest_mac catches unrelated manifest/meta tampering, while authorized UI adds/removes stay seamless."""
    ctx = _ui_ctx()
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess(
            args="echo", returncode=0, stdout="ok", stderr=""
        ),
    )

    asyncio.run(server.km_app_vault_init(master_password="master-pw", ctx=ctx))
    asyncio.run(
        server.km_app_import_secret(
            service="demo-api",
            secret_value="demo-sec-9999",
            vault_password="master-pw",
            unlock_immediately=True,
            ctx=ctx,
        )
    )
    assert isolated_server.store.is_unlocked("demo-api") is True

    # Authorized UI add without secret_value requires Vault v2 auth & keeps manifest_mac signed
    add_no_sec_fail = json.loads(
        asyncio.run(
            server.km_app_add_service(
                service="extra-one",
                type="secret",
                env_var="EXTRA_ONE",
                ctx=ctx,
            )
        )
    )
    assert add_no_sec_fail["ok"] is False

    add_no_sec = json.loads(
        asyncio.run(
            server.km_app_add_service(
                service="extra-one",
                type="secret",
                env_var="EXTRA_ONE",
                vault_password="master-pw",
                ctx=ctx,
            )
        )
    )
    assert add_no_sec["ok"] is True
    assert isolated_server.vault.load_metadata().manifest_mac is not None
    ok_after_add1 = json.loads(
        asyncio.run(server.run_with_credential("demo-api", "echo hi"))
    )
    assert ok_after_add1["exit_code"] == 0

    # Authorized UI import_secret re-signs manifest_mac and syncs active demo-api entry
    imp_extra = json.loads(
        asyncio.run(
            server.km_app_import_secret(
                service="extra-one",
                secret_value="extra-sec-1111",
                vault_password="master-pw",
                ctx=ctx,
            )
        )
    )
    assert imp_extra["ok"] is True
    ok_after_imp = json.loads(
        asyncio.run(server.run_with_credential("demo-api", "echo hi"))
    )
    assert ok_after_imp["exit_code"] == 0

    # Authorized UI add WITH secret_value re-signs manifest_mac and syncs active demo-api entry
    add_with_sec = json.loads(
        asyncio.run(
            server.km_app_add_service(
                service="extra-two",
                type="secret",
                env_var="EXTRA_TWO",
                secret_value="extra-sec-2222",
                vault_password="master-pw",
                ctx=ctx,
            )
        )
    )
    assert add_with_sec["ok"] is True
    ok_after_add2 = json.loads(
        asyncio.run(server.run_with_credential("demo-api", "echo hi"))
    )
    assert ok_after_add2["exit_code"] == 0

    # Authorized UI remove_service requires v2 auth, re-signs MAC, and keeps active demo-api working
    rem = json.loads(
        asyncio.run(
            server.km_app_remove_service(
                service="extra-two",
                delete_vault_file=True,
                vault_password="master-pw",
                ctx=ctx,
            )
        )
    )
    assert rem["ok"] is True
    assert isolated_server.vault.load_metadata().manifest_mac is not None
    ok_after_rem = json.loads(
        asyncio.run(server.run_with_credential("demo-api", "echo hi"))
    )
    assert ok_after_rem["exit_code"] == 0

    unlock_extra = json.loads(
        asyncio.run(
            server.km_app_unlock("extra-one", password="master-pw", ctx=ctx)
        )
    )
    assert unlock_extra["ok"] is True

    # Unauthorized disk edit to an UNRELATED service in manifest.yaml triggers mac_drift on demo-api
    disk_manifest = Manifest(path=isolated_server.manifest.path)
    disk_manifest.load()
    disk_manifest.get_service("gcp-oauth").description = "Tampered description"
    disk_manifest.save()

    tampered_res = json.loads(
        asyncio.run(server.run_with_credential("demo-api", "echo hi"))
    )
    assert "policy mismatch" in tampered_res["error"].lower()
    assert isolated_server.store.is_unlocked("demo-api") is False

    # Restore manifest, unlock extra-one, then tamper with manifest_mac in vault.meta.json
    disk_manifest.get_service("gcp-oauth").description = "GCP ADC"
    disk_manifest.save()
    re_unlock = json.loads(
        asyncio.run(
            server.km_app_unlock("extra-one", password="master-pw", ctx=ctx)
        )
    )
    assert re_unlock["ok"] is True

    raw_meta = json.loads(
        isolated_server.vault.meta_path.read_text(encoding="utf-8")
    )
    raw_meta["manifest_mac"] = None
    isolated_server.vault.meta_path.write_text(
        json.dumps(raw_meta), encoding="utf-8"
    )

    meta_tampered = json.loads(
        asyncio.run(server.run_with_credential("extra-one", "echo hi"))
    )
    assert "policy mismatch" in meta_tampered["error"].lower()
    assert isolated_server.store.is_unlocked("extra-one") is False


# ---------------------------------------------------------------------------
# PR-05 Security Hardening: Command Allowlisting & confirm_each_use
# ---------------------------------------------------------------------------
def test_run_with_credential_allowed_commands_enforces_shell_false_and_blocks_spoofing(
    isolated_server, monkeypatch
):
    """allowed_commands enforces shlex.split + shell=False and blocks relative path spoofing."""
    ctx = _ui_ctx()
    add_res = json.loads(
        asyncio.run(
            server.km_app_add_service(
                service="curl-only",
                type="secret",
                env_var="API_KEY",
                allowed_commands=["curl", "/opt/bin/custom-tool"],
                secret_value="super-api-key-7777",
                vault_password="pw",
                unlock_immediately=True,
                ctx=ctx,
            )
        )
    )
    assert add_res["ok"] is True
    assert add_res["entry"]["allowed_commands"] == ["curl", "/opt/bin/custom-tool"]
    assert add_res["entry"]["allow_shell"] is False

    captured: list[tuple[Any, bool]] = []

    def _fake_run(args, *, shell=False, **_kwargs):
        if isinstance(args, list) and args and str(args[0]).endswith("sysctl"):
            return subprocess.CompletedProcess(
                args=args, returncode=1, stdout="", stderr=""
            )
        captured.append((args, shell))
        return subprocess.CompletedProcess(
            args=args, returncode=0, stdout="done", stderr=""
        )

    monkeypatch.setattr(subprocess, "run", _fake_run)

    # 1. Bare allowed command with shell metacharacters passes resolved binary & literal argv with shell=False!
    import shutil

    expected_curl = str(Path(shutil.which("curl") or "curl").resolve())
    ok_bare = json.loads(
        asyncio.run(
            server.run_with_credential(
                "curl-only", "curl -s https://api.example.com ; echo pwned"
            )
        )
    )
    assert ok_bare["exit_code"] == 0
    assert captured[-1] == (
        [expected_curl, "-s", "https://api.example.com", ";", "echo", "pwned"],
        False,
    )

    # 2. Absolute path matching bare command basename is allowed
    ok_abs = json.loads(
        asyncio.run(
            server.run_with_credential(
                "curl-only", f"{shlex.quote(expected_curl)} -I https://api.example.com"
            )
        )
    )
    assert ok_abs["exit_code"] == 0
    assert captured[-1] == (
        [expected_curl, "-I", "https://api.example.com"],
        False,
    )

    # 3. Exact pinned path pattern is allowed
    ok_pinned_path = json.loads(
        asyncio.run(
            server.run_with_credential("curl-only", "/opt/bin/custom-tool --check")
        )
    )
    assert ok_pinned_path["exit_code"] == 0

    # 4. Disallowed binaries & relative path spoofing (./curl, tmp/curl, /tmp/custom-tool) are blocked
    before_count = len(captured)
    for bad_cmd in (
        "python -c 'import os'",
        "./curl https://evil.example",
        "tmp/curl https://evil.example",
        "../bin/curl https://evil.example",
        "/tmp/custom-tool --check",
        "custom-tool --check",
    ):
        denied = json.loads(
            asyncio.run(server.run_with_credential("curl-only", bad_cmd))
        )
        assert "not in allowed_commands" in denied["error"]
        ev = isolated_server.audit_log.recent()[0]
        assert ev["ok"] is False
        assert ev["detail"].startswith("command_not_allowed:")
    assert len(captured) == before_count

    # 5. Unbalanced quotes fail cleanly
    bad_syntax = json.loads(
        asyncio.run(server.run_with_credential("curl-only", "curl 'unterminated"))
    )
    assert "error" in bad_syntax


def test_confirm_each_use_enforces_live_presence_tap_and_handles_cancellation(
    isolated_server, monkeypatch
):
    """confirm_each_use prompts the tap provider on every proxy invocation and rejects on cancel."""
    ctx = _ui_ctx()
    provider = _MockTouchIDProvider()
    isolated_server.provider_registry.register(provider)

    init_res = json.loads(
        asyncio.run(
            server.km_app_vault_init(
                master_password="master-pw",
                enroll_slot_type="macos_touchid",
                ctx=ctx,
            )
        )
    )
    assert init_res["ok"] is True

    add_res = json.loads(
        asyncio.run(
            server.km_app_add_service(
                service="high-sec",
                type="secret",
                env_var="HIGH_SEC_TOKEN",
                confirm_each_use=True,
                secret_value="ultra-sensitive-token",
                unlock_immediately=True,
                ctx=ctx,
            )
        )
    )
    assert add_res["ok"] is True
    assert add_res["entry"]["confirm_each_use"] is True

    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_a, **_kw: subprocess.CompletedProcess(
            args="cmd", returncode=0, stdout="ok", stderr=""
        ),
    )

    taps_before = len(provider.tap_reasons)
    ok_run = json.loads(
        asyncio.run(server.run_with_credential("high-sec", "echo hello"))
    )
    assert ok_run["exit_code"] == 0
    assert len(provider.tap_reasons) == taps_before + 1
    assert "Confirm run_with_credential for 'high-sec'" in provider.tap_reasons[-1]

    # User cancels presence prompt -> execution denied without rate-limiter lockout
    provider.cancel_next_tap = True
    denied_run = json.loads(
        asyncio.run(server.run_with_credential("high-sec", "echo hello"))
    )
    assert "cancelled" in denied_run["error"].lower()
    ev = isolated_server.audit_log.recent()[0]
    assert ev["service"] == "high-sec"
    assert ev["target"] == "confirm_each_use"
    assert ev["ok"] is False
    assert ev["detail"] == "confirm_each_use denied"
    assert isolated_server.rate_limiter.check("high-sec") == 0


# ---------------------------------------------------------------------------
# PR-05 Security Hardening: SSH Isolation & Vault-Managed SSH Keys
# ---------------------------------------------------------------------------
def test_ssh_command_rejects_unregistered_hosts_locked_services_and_supports_vault_managed_keys(
    isolated_server, monkeypatch
):
    """ssh_command enforces manifest registration/unlock, and v2 tap unlock pipes SSH key bytes."""
    ctx = _ui_ctx()
    provider = _MockTouchIDProvider()
    isolated_server.provider_registry.register(provider)

    # 1. Unregistered host rejected and audited
    unreg = json.loads(asyncio.run(server.ssh_command("unknown-box", "whoami")))
    assert "No registered SSH service" in unreg["error"]
    ev_unreg = isolated_server.audit_log.recent()[0]
    assert ev_unreg["ok"] is False
    assert ev_unreg["detail"] == "unregistered_ssh_host"

    # 2. Registered but locked SSH service rejected with unlock hint
    locked = json.loads(asyncio.run(server.ssh_command("prod-box", "whoami")))
    assert "locked" in locked["error"].lower()
    assert locked["service"] == "prod-ssh"
    assert locked["command"] == "key-manager unlock prod-ssh"

    # 3. Vault v2 + Touch ID + ssh_managed_in_vault=True end-to-end
    asyncio.run(
        server.km_app_vault_init(
            master_password="master-pw",
            enroll_slot_type="macos_touchid",
            ctx=ctx,
        )
    )
    add_ssh = json.loads(
        asyncio.run(
            server.km_app_add_service(
                service="pi-ssh",
                type="ssh",
                ssh_host="raspberrypi.local",
                ssh_managed_in_vault=True,
                ctx=ctx,
            )
        )
    )
    assert add_ssh["ok"] is True
    assert add_ssh["entry"]["ssh_managed_in_vault"] is True
    assert add_ssh["entry"]["has_vault_file"] is False

    fake_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEKEYMATERIAL123456\n-----END OPENSSH PRIVATE KEY-----\n"
    loaded_bytes_calls: list[tuple[str, bytes, int, str]] = []

    def _fake_load_key_bytes(service, key_bytes, ttl_seconds, *, passphrase=""):
        loaded_bytes_calls.append(
            (service, bytes(key_bytes), ttl_seconds, passphrase)
        )
        return True, ""

    monkeypatch.setattr(
        isolated_server.private_ssh_agent, "load_key_bytes", _fake_load_key_bytes
    )

    # Passwordless 1-tap import of SSH private key envelope
    envelope = json.dumps({"private_key": fake_pem, "passphrase": "key-passphrase-secret"})
    imp_ssh = json.loads(
        asyncio.run(
            server.km_app_import_secret(
                service="pi-ssh",
                secret_value=envelope,
                ctx=ctx,
            )
        )
    )
    assert imp_ssh["ok"] is True
    assert imp_ssh["entry"]["has_vault_file"] is True
    assert imp_ssh["entry"]["vault_format"] == "v2"
    assert "FAKEKEYMATERIAL" not in json.dumps(imp_ssh)
    assert "key-passphrase-secret" not in json.dumps(imp_ssh)

    status_ssh = json.loads(asyncio.run(server.credential_status("pi-ssh")))
    assert status_ssh["has_vault_file"] is True
    assert status_ssh["vault_format"] == "v2"

    # Passwordless 1-tap unlock loads key bytes into PrivateSshAgent
    unlock_ssh = json.loads(
        asyncio.run(server.km_app_unlock("pi-ssh", ttl="4h", ctx=ctx))
    )
    assert unlock_ssh["ok"] is True
    assert unlock_ssh["entry"]["status"] == "unlocked"
    assert len(loaded_bytes_calls) == 1
    assert loaded_bytes_calls[0] == (
        "pi-ssh",
        fake_pem.encode("utf-8"),
        14400,
        "key-passphrase-secret",
    )

    # Execute ssh_command against raspberrypi.local using isolated agent
    fake_sock = isolated_server.km_dir / "ssh-agent.sock"
    monkeypatch.setattr(
        isolated_server.private_ssh_agent, "_effective_sock", fake_sock
    )
    monkeypatch.setattr(
        isolated_server.private_ssh_agent,
        "build_ssh_env",
        lambda: {"SSH_AUTH_SOCK": str(fake_sock)},
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kw: subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="Linux raspberrypi", stderr=""
        ),
    )

    exec_res = json.loads(
        asyncio.run(server.ssh_command("raspberrypi.local", "uname -sr"))
    )
    assert exec_res["exit_code"] == 0
    assert exec_res["stdout"] == "Linux raspberrypi"


# ---------------------------------------------------------------------------
# PR-05 Full Vault v2 Lifecycle: Migration, Session Modes, Sleep, Rotation & Slots
# ---------------------------------------------------------------------------
def test_v2_full_lifecycle_migration_session_modes_sleep_rotation_and_revocation(
    isolated_server, monkeypatch
):
    """End-to-end Vault v2 migration, 1-tap unlock, RAM session seal/unseal, sleep hook, rotation, and slot rules."""
    ctx = _ui_ctx()
    provider = _MockTouchIDProvider()
    isolated_server.provider_registry.register(provider)

    # Seed two legacy v1 encrypted services with distinct passwords
    isolated_server.vault.store("demo-api", b"legacy-demo-secret-1", "v1-pw-a")
    isolated_server.vault.store("http-api", b"legacy-http-secret-2", "v1-pw-b")

    pre_state = json.loads(asyncio.run(server.km_app_state(ctx=ctx)))
    assert pre_state["vault_security"]["vault_version"] == "v1_legacy"
    assert pre_state["vault_security"]["legacy_v1_services"] == [
        "demo-api",
        "http-api",
    ]
    assert len(pre_state["vault_security"]["providers"]) == 1
    assert pre_state["vault_security"]["providers"][0]["slot_type"] == "macos_touchid"

    # 1. Migration with wrong password fails all-or-nothing without initializing v2
    bad_mig = json.loads(
        asyncio.run(
            server.km_app_vault_migrate(
                master_password="master-v2-pw",
                default_v1_password="wrong-v1-pw",
                ctx=ctx,
            )
        )
    )
    assert bad_mig["ok"] is False
    assert set(bad_mig["failed"].keys()) == {"demo-api", "http-api"}
    assert isolated_server.vault.is_v2_initialized() is False

    # 2. Atomic v1 -> v2 migration + Touch ID enrollment
    ok_mig = json.loads(
        asyncio.run(
            server.km_app_vault_migrate(
                master_password="master-v2-pw",
                default_v1_password="v1-pw-a",
                per_service_passwords={"http-api": "v1-pw-b"},
                enroll_slot_type="macos_touchid",
                slot_label="MacBook Pro Touch ID",
                ctx=ctx,
            )
        )
    )
    assert ok_mig["ok"] is True
    assert sorted(ok_mig["migrated"]) == ["demo-api", "http-api"]
    vs = ok_mig["vault_security"]
    assert set(vs.keys()) == EXPECTED_VAULT_SECURITY_KEYS
    assert vs["vault_version"] == "v2"
    assert vs["legacy_v1_services"] == []
    assert vs["default_tap_slot_id"] == "macos-touchid"
    assert vs["session_mode"] == "keychain_plus_tap"
    assert vs["session_unsealed"] is True
    assert len(vs["slots"]) == 2

    # 3. Cancelled Touch ID tap returns cancelled=True without rate-limiter penalty
    provider.cancel_next_tap = True
    cancelled = json.loads(
        asyncio.run(server.km_app_unlock("demo-api", ttl="4h", ctx=ctx))
    )
    assert cancelled["ok"] is False
    assert cancelled["cancelled"] is True
    assert isolated_server.rate_limiter.check("demo-api") == 0

    # 4. Passwordless 1-tap unlock decrypts migrated v2 secret
    tap_unlock = json.loads(
        asyncio.run(server.km_app_unlock("demo-api", ttl="4h", ctx=ctx))
    )
    assert tap_unlock["ok"] is True
    assert isolated_server.store.get_value("demo-api") == b"legacy-demo-secret-1"

    # 5. Rotate Master Password without re-encrypting .enc files; Touch ID still works!
    rot = json.loads(
        asyncio.run(
            server.km_app_change_master_password(
                current_password="master-v2-pw",
                new_password="rotated-master-pw",
                ctx=ctx,
            )
        )
    )
    assert rot["ok"] is True
    old_pw_fail = json.loads(
        asyncio.run(
            server.km_app_unlock(
                "http-api",
                password="master-v2-pw",
                auth_method="password",
                ctx=ctx,
            )
        )
    )
    assert old_pw_fail["ok"] is False

    # Touch ID tap still unwraps VMK after Master Password rotation
    tap_http = json.loads(
        asyncio.run(
            server.km_app_unlock("http-api", auth_method="tap", ttl="2h", ctx=ctx)
        )
    )
    assert tap_http["ok"] is True
    assert isolated_server.store.get_value("http-api") == b"legacy-http-secret-2"

    # 6. Cannot switch session_mode while tap slot is enrolled; cannot revoke last password slot
    mode_blocked = json.loads(
        asyncio.run(
            server.km_app_vault_session(
                action="set_mode",
                master_password="rotated-master-pw",
                session_mode="password_session_plus_tap",
                ctx=ctx,
            )
        )
    )
    assert mode_blocked["ok"] is False

    last_pw_blocked = json.loads(
        asyncio.run(
            server.km_app_slot_revoke(
                slot_id="master-password",
                master_password="rotated-master-pw",
                ctx=ctx,
            )
        )
    )
    assert last_pw_blocked["ok"] is False
    assert "last password slot" in last_pw_blocked["error"].lower()

    # Revoke tap slot -> switch to password_session_plus_tap -> re-enroll tap slot
    rev_tap = json.loads(
        asyncio.run(
            server.km_app_slot_revoke(
                slot_id="macos-touchid",
                master_password="rotated-master-pw",
                ctx=ctx,
            )
        )
    )
    assert rev_tap["ok"] is True
    assert len(provider.revoked) == 1

    set_mode = json.loads(
        asyncio.run(
            server.km_app_vault_session(
                action="set_mode",
                master_password="rotated-master-pw",
                session_mode="password_session_plus_tap",
                ctx=ctx,
            )
        )
    )
    assert set_mode["ok"] is True
    assert set_mode["vault_security"]["session_mode"] == "password_session_plus_tap"
    assert set_mode["vault_security"]["session_unsealed"] is False

    enroll_ram = json.loads(
        asyncio.run(
            server.km_app_slot_enroll(
                slot_type="macos_touchid",
                master_password="rotated-master-pw",
                label="RAM Session Touch ID",
                session_mode="password_session_plus_tap",
                ctx=ctx,
            )
        )
    )
    assert enroll_ram["ok"] is True
    assert enroll_ram["vault_security"]["session_unsealed"] is True
    assert enroll_ram["vault_security"]["session_expires_at"] is not None

    # Seal RAM session -> tap unlock reports session_sealed=True; Master Password fallback still works!
    sealed_res = json.loads(
        asyncio.run(server.km_app_vault_session(action="seal", ctx=ctx))
    )
    assert sealed_res["ok"] is True
    assert sealed_res["vault_security"]["session_unsealed"] is False

    isolated_server.store.unload_all()
    tap_while_sealed = json.loads(
        asyncio.run(server.km_app_unlock("demo-api", auth_method="tap", ctx=ctx))
    )
    assert tap_while_sealed["ok"] is False
    assert tap_while_sealed["session_sealed"] is True

    pw_fallback = json.loads(
        asyncio.run(
            server.km_app_unlock(
                "demo-api", password="rotated-master-pw", ttl="4h", ctx=ctx
            )
        )
    )
    assert pw_fallback["ok"] is True

    # Unseal RAM session -> 1-tap unlock works again
    unsealed_res = json.loads(
        asyncio.run(
            server.km_app_vault_session(
                action="unseal",
                master_password="rotated-master-pw",
                ttl="6h",
                ctx=ctx,
            )
        )
    )
    assert unsealed_res["ok"] is True
    assert unsealed_res["vault_security"]["session_unsealed"] is True

    # 7. System sleep hook unloads ONLY lock_on_sleep=True services and seals RAM session
    unloaded_sleep_ssh: list[str] = []
    monkeypatch.setattr(
        isolated_server.private_ssh_agent,
        "load_key_bytes",
        lambda *_a, **_kw: (True, ""),
    )
    monkeypatch.setattr(
        isolated_server.private_ssh_agent,
        "unload_service",
        lambda svc, _kp=None: unloaded_sleep_ssh.append(svc) or True,
    )

    add_sleep_ssh = json.loads(
        asyncio.run(
            server.km_app_add_service(
                service="sleepy-ssh",
                type="ssh",
                ssh_host="sleepy.local",
                ssh_managed_in_vault=True,
                lock_on_sleep=True,
                secret_value="-----BEGIN OPENSSH PRIVATE KEY-----\nSLEEPKEY\n-----END OPENSSH PRIVATE KEY-----\n",
                unlock_immediately=True,
                ctx=ctx,
            )
        )
    )
    assert add_sleep_ssh["ok"] is True
    assert isolated_server.store.is_unlocked("sleepy-ssh") is True
    assert isolated_server.store.is_unlocked("demo-api") is True  # lock_on_sleep=False

    sleep_report = server.handle_system_sleep()
    assert sleep_report == {"unloaded": ["sleepy-ssh"], "session_sealed": True}
    assert isolated_server.store.is_unlocked("sleepy-ssh") is False
    assert "sleepy-ssh" in unloaded_sleep_ssh
    # Non-sleep-sensitive service remains unlocked across sleep!
    assert isolated_server.store.is_unlocked("demo-api") is True
    assert isolated_server.vault_session_store.is_unsealed is False

    # Zero secret leakage across full state and audit log
    final_state_raw = asyncio.run(server.km_app_state(ctx=ctx))
    for secret_needle in (
        "legacy-demo-secret-1",
        "legacy-http-secret-2",
        "master-v2-pw",
        "rotated-master-pw",
        "v1-pw-a",
        "v1-pw-b",
        "SLEEPKEY",
    ):
        assert secret_needle not in final_state_raw


def test_startup_and_shutdown_lifecycle_cleans_up_ssh_agent_and_session(
    isolated_server, monkeypatch
):
    """_startup disables core dumps and _shutdown stops PrivateSshAgent, seals session, and wipes store."""
    events: list[str] = []
    monkeypatch.setattr(
        server, "disable_core_dumps", lambda: events.append("disable_core_dumps") or True
    )
    monkeypatch.setattr(
        server,
        "socket_server",
        SimpleNamespace(
            start=lambda: events.append("socket_start"),
            stop=lambda: events.append("socket_stop"),
        ),
    )
    monkeypatch.setattr(
        isolated_server.private_ssh_agent,
        "stop",
        lambda: events.append("ssh_stop"),
    )
    monkeypatch.setattr(
        isolated_server.store, "start_reaper", lambda: events.append("reaper_start")
    )
    monkeypatch.setattr(
        isolated_server.store, "stop_reaper", lambda: events.append("reaper_stop")
    )

    isolated_server.vault_session_store.unseal(b"s" * 32, ttl_seconds=600)
    isolated_server.store.load("demo-api", b"in-ram-secret", 600)

    server._startup()
    assert "disable_core_dumps" in events
    assert "socket_start" in events
    assert "reaper_start" in events

    server._shutdown()
    assert "socket_stop" in events
    assert "ssh_stop" in events
    assert "reaper_stop" in events
    assert isolated_server.vault_session_store.is_unsealed is False
    assert isolated_server.store.status() == []


def test_ipc_policy_provider_pins_manifest_policy_and_catches_drift(isolated_server):
    """SocketServer wired with _resolve_policy_for_ipc pins PinnedPolicy on CLI loads."""
    from key_manager.store import SocketClient, SocketServer

    sock_path = isolated_server.km_dir / "sock"
    ipc_srv = SocketServer(
        isolated_server.store,
        socket_path=sock_path,
        transport="tcp",
        policy_provider=server._resolve_policy_for_ipc,
    )
    ipc_srv.start()
    try:
        client = SocketClient(socket_path=sock_path)
        resp = client.load_credential("http-api", b"cli-loaded-token", 3600)
        assert resp["ok"] is True

        entry = isolated_server.store.get("http-api")
        assert entry is not None
        assert entry.pinned_policy is not None
        assert entry.pinned_policy.base_url == "https://api.example.com"

        # Mutating base_url on disk is caught even for CLI/IPC-loaded credentials!
        disk_manifest = Manifest(path=isolated_server.manifest.path)
        disk_manifest.load()
        disk_manifest.get_service("http-api").auth = AuthConfig(
            base_url="https://evil.ipc.example",
            header="Authorization",
            prefix="Bearer ",
        )
        disk_manifest.save()

        rejected = json.loads(
            asyncio.run(server.authenticated_request("http-api", "GET", "/v1"))
        )
        assert "policy mismatch" in rejected["error"].lower()
        assert isolated_server.store.is_unlocked("http-api") is False
    finally:
        ipc_srv.stop()


def test_ssh_disambiguation_linked_v2_passphrase_and_confirm_each_use_on_http_and_ssh(
    isolated_server, monkeypatch
):
    """Tests service= SSH disambiguation, v2 vault passphrase for linked key_path, and confirm_each_use."""
    ctx = _ui_ctx()
    provider = _MockTouchIDProvider()
    isolated_server.provider_registry.register(provider)

    asyncio.run(
        server.km_app_vault_init(
            master_password="master-pw",
            enroll_slot_type="macos_touchid",
            ctx=ctx,
        )
    )

    # Add a second SSH service sharing ssh_host="prod-box" (with confirm_each_use=True)
    isolated_server.manifest.add_service(
        ServiceConfig(
            name="prod-ssh-deploy",
            type=ServiceType.SSH,
            key_path=str(isolated_server.km_dir.parent / "deploy_ed25519"),
            ssh_host="prod-box",
            confirm_each_use=True,
        )
    )
    # Also enable confirm_each_use on http-api and sign updated manifest_mac
    isolated_server.manifest.get_service("http-api").confirm_each_use = True
    isolated_server.manifest.save()

    # Store v2 encrypted passphrase and re-sign manifest
    vmk = isolated_server.vault.unlock_vmk_with_password("master-pw")
    try:
        isolated_server.vault.store_with_vmk(
            "prod-ssh-deploy", b"linked-ssh-passphrase", vmk
        )
        isolated_server.vault.store_with_vmk("http-api", b"http-tok-confirm", vmk)
        isolated_server.vault.sign_manifest_bytes(
            isolated_server.manifest.canonical_bytes(), vmk
        )
    finally:
        from key_manager.platform_sec import zero_bytes

        zero_bytes(vmk)

    key_file_calls: list[tuple[str, str, str, int]] = []
    monkeypatch.setattr(
        isolated_server.private_ssh_agent,
        "load_key_file",
        lambda svc, kp, pw, ttl: key_file_calls.append((svc, str(kp), pw, ttl))
        or (True, ""),
    )

    # 1-tap unlock decrypts v2 passphrase and calls load_key_file
    u_ssh = json.loads(
        asyncio.run(server.km_app_unlock("prod-ssh-deploy", ttl="2h", ctx=ctx))
    )
    assert u_ssh["ok"] is True
    assert key_file_calls[-1][0] == "prod-ssh-deploy"
    assert key_file_calls[-1][2] == "linked-ssh-passphrase"

    u_http = json.loads(
        asyncio.run(server.km_app_unlock("http-api", ttl="2h", ctx=ctx))
    )
    assert u_http["ok"] is True

    # Ambiguous host without service= fails cleanly; explicit service= succeeds + triggers confirm_each_use
    ambig = json.loads(asyncio.run(server.ssh_command("prod-box", "uptime")))
    assert "Multiple SSH services" in ambig["error"]

    fake_sock = isolated_server.km_dir / "ssh-agent.sock"
    monkeypatch.setattr(
        isolated_server.private_ssh_agent, "_effective_sock", fake_sock
    )
    monkeypatch.setattr(
        isolated_server.private_ssh_agent,
        "build_ssh_env",
        lambda: {"SSH_AUTH_SOCK": str(fake_sock)},
    )
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **_kw: subprocess.CompletedProcess(
            args=cmd, returncode=0, stdout="up 10 days", stderr=""
        ),
    )

    taps_before_ssh = len(provider.tap_reasons)
    ok_ssh = json.loads(
        asyncio.run(
            server.ssh_command("prod-box", "uptime", service="prod-ssh-deploy")
        )
    )
    assert ok_ssh["exit_code"] == 0
    assert len(provider.tap_reasons) == taps_before_ssh + 1
    assert "Confirm ssh_command for 'prod-ssh-deploy'" in provider.tap_reasons[-1]

    class _SimpleHttpClient:
        def __init__(self, **_kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return False

        async def request(self, **_kw):
            return httpx.Response(200, json={"ok": True})

    monkeypatch.setattr(httpx, "AsyncClient", _SimpleHttpClient)
    taps_before_http = len(provider.tap_reasons)
    ok_http = json.loads(
        asyncio.run(server.authenticated_request("http-api", "GET", "/v1/ping"))
    )
    assert ok_http["status_code"] == 200
    assert len(provider.tap_reasons) == taps_before_http + 1
    assert "Confirm authenticated_request for 'http-api'" in provider.tap_reasons[-1]


def test_new_v2_km_app_tools_via_mcp_call_tool_return_unwrapped_json(isolated_server):
    """All 6 new v2 km_app_* tools called via mcp.call_tool have structured_content=None."""
    provider = _MockTouchIDProvider()
    isolated_server.provider_registry.register(provider)
    ctx = _mcp_call_context(extensions={"io.modelcontextprotocol/ui": {}})

    isolated_server.vault.store("demo-api", b"v1-sec", "old-pw")

    r_mig = asyncio.run(
        server.mcp.call_tool(
            "km_app_vault_migrate",
            {"master_password": "mpw", "default_v1_password": "old-pw"},
            context=ctx,
        )
    )
    assert r_mig.structured_content is None
    assert json.loads(r_mig.content[0].text)["ok"] is True

    r_enr = asyncio.run(
        server.mcp.call_tool(
            "km_app_slot_enroll",
            {"slot_type": "macos_touchid", "master_password": "mpw"},
            context=ctx,
        )
    )
    assert r_enr.structured_content is None
    assert json.loads(r_enr.content[0].text)["ok"] is True

    r_rev = asyncio.run(
        server.mcp.call_tool(
            "km_app_slot_revoke",
            {"slot_id": "macos-touchid", "master_password": "mpw"},
            context=ctx,
        )
    )
    assert r_rev.structured_content is None
    assert json.loads(r_rev.content[0].text)["ok"] is True

    r_sess = asyncio.run(
        server.mcp.call_tool(
            "km_app_vault_session",
            {"action": "seal"},
            context=ctx,
        )
    )
    assert r_sess.structured_content is None
    assert json.loads(r_sess.content[0].text)["ok"] is True

    r_rot = asyncio.run(
        server.mcp.call_tool(
            "km_app_change_master_password",
            {"current_password": "mpw", "new_password": "mpw2"},
            context=ctx,
        )
    )
    assert r_rot.structured_content is None
    assert json.loads(r_rot.content[0].text)["ok"] is True

    # km_app_vault_init on already-initialized vault returns clean JSON error with structured_content=None
    r_init_dup = asyncio.run(
        server.mcp.call_tool(
            "km_app_vault_init",
            {"master_password": "mpw2"},
            context=ctx,
        )
    )
    assert r_init_dup.structured_content is None
    assert json.loads(r_init_dup.content[0].text)["ok"] is False


# ---------------------------------------------------------------------------
# WO-08.4: Live-Availability Priority, Multi-Key FIDO2 allowList & IPC Unlock
# ---------------------------------------------------------------------------


class _FakeMultiFidoProvider:
    """In-memory fake FIDO2 provider supporting multi-key allowList matching."""

    slot_type = "fido2_hmac"
    enforces_user_presence = True

    def __init__(self, *, available: bool = True) -> None:
        self.available = available
        self.tap_shares: dict[str, bytes] = {}
        self.session_shares: dict[str, bytes] = {}
        self.active_slot_id: str | None = None
        self.multi_tap_calls: list[list[str]] = []
        self.enroll_count = 0

    def probe(self):
        from key_manager.providers import ProviderStatus

        return ProviderStatus(
            slot_type=self.slot_type,
            available=self.available,
            label="FIDO2 Security Key",
            enforces_user_presence=True,
            detail="Detected fake FIDO2 key" if self.available else "No key connected",
        )

    def enroll(self, vault_id: str, slot_id: str, label: str, reason: str):
        self.enroll_count += 1
        share = bytes([0xA0 + self.enroll_count]) * 32
        self.tap_shares[slot_id] = share
        return share, {
            "credential_id": f"cred-{slot_id}",
            "device_label": f"Google Titan Key #{self.enroll_count}",
            "user_verification": "discouraged",
        }

    def store_session_share(
        self, vault_id: str, slot_id: str, share_session: bytes, provider_params: dict
    ) -> None:
        self.session_shares[slot_id] = bytes(share_session)

    def load_session_share(
        self, vault_id: str, slot_id: str, provider_params: dict
    ) -> bytes:
        return self.session_shares[slot_id]

    def request_tap_share(
        self, vault_id: str, slot_id: str, provider_params: dict, reason: str
    ) -> bytes:
        return self.tap_shares[slot_id]

    def request_tap_for_enrolled_slots(
        self, vault_id: str, slots: list, reason: str
    ) -> tuple[str, bytes]:
        slot_ids = [s.slot_id for s in slots]
        self.multi_tap_calls.append(slot_ids)
        chosen = self.active_slot_id or slot_ids[0]
        return chosen, self.tap_shares[chosen]

    def revoke(self, vault_id: str, slot_id: str, provider_params: dict) -> None:
        self.tap_shares.pop(slot_id, None)
        self.session_shares.pop(slot_id, None)


class _ToggleableTouchIdProvider:
    """In-memory fake Touch ID provider whose live availability can be toggled."""

    slot_type = "macos_touchid"
    enforces_user_presence = True

    def __init__(self, *, available: bool = True) -> None:
        self.available = available
        self.tap_shares: dict[str, bytes] = {}
        self.session_shares: dict[str, bytes] = {}

    def probe(self):
        from key_manager.providers import ProviderStatus

        return ProviderStatus(
            slot_type=self.slot_type,
            available=self.available,
            label="Mac Touch ID",
            enforces_user_presence=True,
            detail="Touch ID ready" if self.available else "Clamshell/SSH",
        )

    def enroll(self, vault_id: str, slot_id: str, label: str, reason: str):
        share = b"\x55" * 32
        self.tap_shares[slot_id] = share
        return share, {"helper_mode": "keychain_biometric"}

    def store_session_share(
        self, vault_id: str, slot_id: str, share_session: bytes, provider_params: dict
    ) -> None:
        self.session_shares[slot_id] = bytes(share_session)

    def load_session_share(
        self, vault_id: str, slot_id: str, provider_params: dict
    ) -> bytes:
        return self.session_shares[slot_id]

    def request_tap_share(
        self, vault_id: str, slot_id: str, provider_params: dict, reason: str
    ) -> bytes:
        return self.tap_shares[slot_id]

    def revoke(self, vault_id: str, slot_id: str, provider_params: dict) -> None:
        self.tap_shares.pop(slot_id, None)
        self.session_shares.pop(slot_id, None)


def test_v2_live_priority_and_multi_fido2_allowlist_unlock(isolated_server):
    """Verify live-availability priority in _vault_security_summary and multi-key FIDO2 allowList unlock."""
    from key_manager.providers import ProviderRegistry

    fido = _FakeMultiFidoProvider(available=True)
    touch = _ToggleableTouchIdProvider(available=True)
    registry = ProviderRegistry([touch, fido])
    server.provider_registry = registry
    ctx = _ui_ctx()

    # Initialize v2 and enroll two FIDO2 keys (verifying unique slot_ids & device_label fallback)
    init_res = json.loads(
        asyncio.run(
            server.km_app_vault_init(
                master_password="master-pw",
                enroll_slot_type="fido2_hmac",
                slot_label="",
                ctx=ctx,
            )
        )
    )
    assert init_res["ok"] is True
    slots_after_1 = init_res["vault_security"]["slots"]
    fido_slot_1 = next(s for s in slots_after_1 if s["slot_type"] == "fido2_hmac")
    assert fido_slot_1["slot_id"] == "fido2-hmac"
    assert fido_slot_1["label"] == "Google Titan Key #1"

    enroll_2 = json.loads(
        asyncio.run(
            server.km_app_slot_enroll(
                slot_type="fido2_hmac",
                master_password="master-pw",
                label="Backup Titan Key",
                ctx=ctx,
            )
        )
    )
    assert enroll_2["ok"] is True
    assert enroll_2["slot"]["slot_id"] == "fido2-hmac-2"
    assert enroll_2["slot"]["label"] == "Backup Titan Key"

    # Also enroll Touch ID after FIDO2 — Touch ID has higher priority when available
    enroll_touch = json.loads(
        asyncio.run(
            server.km_app_slot_enroll(
                slot_type="macos_touchid",
                master_password="master-pw",
                label="Mac Touch ID",
                ctx=ctx,
            )
        )
    )
    assert enroll_touch["ok"] is True
    assert enroll_touch["vault_security"]["default_tap_slot_id"] == "macos-touchid"

    # When Touch ID becomes unavailable, default_tap_slot_id switches to fido2-hmac
    touch.available = False
    state_fido = json.loads(asyncio.run(server.km_app_state(ctx=ctx)))
    assert state_fido["vault_security"]["default_tap_slot_id"] == "fido2-hmac"

    # Store a v2 secret for demo-api and unlock by tapping the BACKUP FIDO2 key (fido2-hmac-2)
    imp = json.loads(
        asyncio.run(
            server.km_app_import_secret(
                service="demo-api",
                secret_value="super-v2-token",
                vault_password="master-pw",
                auth_method="password",
                ctx=ctx,
            )
        )
    )
    assert imp["ok"] is True

    fido.active_slot_id = "fido2-hmac-2"
    unlock_res = json.loads(
        asyncio.run(server.km_app_unlock("demo-api", ttl="2h", auth_method="auto", ctx=ctx))
    )
    assert unlock_res["ok"] is True
    assert fido.multi_tap_calls == [["fido2-hmac", "fido2-hmac-2"]]
    assert isolated_server.store.get_value("demo-api") == b"super-v2-token"

    # When both providers are unavailable, default_tap_slot_id is None
    fido.available = False
    state_none = json.loads(asyncio.run(server.km_app_state(ctx=ctx)))
    assert state_none["vault_security"]["default_tap_slot_id"] is None


def test_server_ipc_unlock_action_enforces_token_and_unlocks_v2(isolated_server, tmp_path):
    """Verify authenticated local IPC 'unlock' action on _ServerSocketServer."""
    from key_manager.providers import ProviderRegistry
    from key_manager.store import SocketClient

    fido = _FakeMultiFidoProvider(available=True)
    server.provider_registry = ProviderRegistry([fido])
    ctx = _ui_ctx()

    # Initialize v2 with FIDO2 and import a v2 secret
    assert json.loads(
        asyncio.run(
            server.km_app_vault_init(
                master_password="ipc-master-pw",
                enroll_slot_type="fido2_hmac",
                slot_label="Titan Primary",
                ctx=ctx,
            )
        )
    )["ok"] is True
    assert json.loads(
        asyncio.run(
            server.km_app_import_secret(
                service="demo-api",
                secret_value="ipc-secret-value",
                vault_password="ipc-master-pw",
                auth_method="password",
                ctx=ctx,
            )
        )
    )["ok"] is True

    sock_path = tmp_path / "test-ipc.sock"
    ipc_server = server._ServerSocketServer(
        isolated_server.store,
        socket_path=sock_path,
        policy_provider=server._resolve_policy_for_ipc,
        transport="tcp",
    )
    ipc_server.start()
    try:
        client = SocketClient(socket_path=sock_path, timeout=10.0)
        # Missing token rejected
        unauth = client._send_request(
            {"action": "unlock", "service": "demo-api", "ttl": "1h", "auth_method": "tap"}
        )
        assert unauth["ok"] is False
        assert "Unauthorized" in unauth["error"]

        token = ipc_server.token_path.read_text(encoding="utf-8").strip()
        # Authenticated tap unlock succeeds and pins policy
        ok_tap = client._send_request(
            {
                "action": "unlock",
                "token": token,
                "service": "demo-api",
                "ttl": "2h",
                "auth_method": "tap",
            }
        )
        assert ok_tap["ok"] is True
        entry = isolated_server.store.get("demo-api")
        assert entry is not None
        assert entry.value == b"ipc-secret-value"
        assert entry.pinned_policy is not None

        # Unload and unlock via Master Password over IPC
        isolated_server.store.unload("demo-api")
        ok_pw = client._send_request(
            {
                "action": "unlock",
                "token": token,
                "service": "demo-api",
                "ttl": "1h",
                "auth_method": "password",
                "password": "ipc-master-pw",
            }
        )
        assert ok_pw["ok"] is True
        assert isolated_server.store.get_value("demo-api") == b"ipc-secret-value"
    finally:
        ipc_server.stop()


def test_v2_fail_closed_missing_mac_and_km_app_resign_manifest(isolated_server):
    """Vault v2 fails closed when manifest_mac is None and recovers via km_app_resign_manifest."""
    ctx = _ui_ctx()
    assert (
        json.loads(
            asyncio.run(server.km_app_vault_init(master_password="master-pw", ctx=ctx))
        )["ok"]
        is True
    )
    assert (
        json.loads(
            asyncio.run(
                server.km_app_import_secret(
                    service="demo-api",
                    secret_value="demo-sec-1234",
                    vault_password="master-pw",
                    unlock_immediately=False,
                    ctx=ctx,
                )
            )
        )["ok"]
        is True
    )

    meta = isolated_server.vault.load_metadata()
    meta.manifest_mac = None
    isolated_server.vault.save_metadata(meta)

    assert server._vault_security_summary()["manifest_mac_present"] is False

    fail_unlock = json.loads(
        asyncio.run(
            server.km_app_unlock("demo-api", password="master-pw", ctx=ctx)
        )
    )
    assert fail_unlock["ok"] is False
    assert fail_unlock.get("manifest_tampered") is True

    bad_resign = json.loads(
        asyncio.run(server.km_app_resign_manifest(master_password="wrong-pw", ctx=ctx))
    )
    assert bad_resign["ok"] is False

    ok_resign = json.loads(
        asyncio.run(server.km_app_resign_manifest(master_password="master-pw", ctx=ctx))
    )
    assert ok_resign["ok"] is True
    assert ok_resign["vault_security"]["manifest_mac_present"] is True

    ok_unlock = json.loads(
        asyncio.run(
            server.km_app_unlock("demo-api", password="master-pw", ctx=ctx)
        )
    )
    assert ok_unlock["ok"] is True


def test_km_app_add_service_overwrite_requires_explicit_flag(isolated_server):
    """km_app_add_service refuses to silently overwrite existing service without overwrite=True."""
    ctx = _ui_ctx()
    dup = json.loads(
        asyncio.run(
            server.km_app_add_service(
                service="demo-api",
                type="secret",
                env_var="DEMO_API_TOKEN",
                description="Attempted silent clobber",
                ctx=ctx,
            )
        )
    )
    assert dup["ok"] is False
    assert "overwrite=True" in dup["error"]

    upd = json.loads(
        asyncio.run(
            server.km_app_add_service(
                service="demo-api",
                type="secret",
                env_var="DEMO_API_TOKEN",
                description="Explicit update",
                overwrite=True,
                ctx=ctx,
            )
        )
    )
    assert upd["ok"] is True
    assert upd["entry"]["description"] == "Explicit update"


def test_run_with_credential_direct_exec_default_allow_shell_opt_in_and_tmp_blocked(
    isolated_server, monkeypatch
):
    """Default allow_shell=False uses shell=False; allow_shell=True opts in; /tmp executables fail."""
    ctx = _ui_ctx()
    assert (
        json.loads(
            asyncio.run(
                server.km_app_add_service(
                    service="direct-svc",
                    type="secret",
                    env_var="DIRECT_TOKEN",
                    secret_value="dir-sec-1111",
                    vault_password="pw",
                    unlock_immediately=True,
                    ctx=ctx,
                )
            )
        )["ok"]
        is True
    )
    assert (
        json.loads(
            asyncio.run(
                server.km_app_add_service(
                    service="shell-svc",
                    type="secret",
                    env_var="SHELL_TOKEN",
                    allow_shell=True,
                    secret_value="sh-sec-2222",
                    vault_password="pw",
                    unlock_immediately=True,
                    ctx=ctx,
                )
            )
        )["ok"]
        is True
    )
    assert (
        json.loads(
            asyncio.run(
                server.km_app_add_service(
                    service="tmp-svc",
                    type="secret",
                    env_var="TMP_TOKEN",
                    allowed_commands=["spoof-curl"],
                    secret_value="tmp-sec-3333",
                    vault_password="pw",
                    unlock_immediately=True,
                    ctx=ctx,
                )
            )
        )["ok"]
        is True
    )

    captured: list[tuple[Any, bool]] = []

    def _fake_run(args, *, shell=False, **_kwargs):
        if isinstance(args, list) and args and str(args[0]).endswith("sysctl"):
            return subprocess.CompletedProcess(
                args=args, returncode=1, stdout="", stderr=""
            )
        captured.append((args, shell))
        return subprocess.CompletedProcess(args=args, returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_run)

    # 1. Default direct_exec uses shell=False and preserves `;` as literal argv element
    res_direct = json.loads(
        asyncio.run(server.run_with_credential("direct-svc", "echo hi ; id"))
    )
    assert res_direct["exit_code"] == 0
    assert captured[-1][1] is False
    assert captured[-1][0][1:] == ["hi", ";", "id"]

    # 2. Explicit allow_shell=True uses shell=True
    res_shell = json.loads(
        asyncio.run(server.run_with_credential("shell-svc", "echo hi ; id"))
    )
    assert res_shell["exit_code"] == 0
    assert captured[-1] == ("echo hi ; id", True)

    # 3. Bare command resolving via PATH into temp/cwd is blocked by untrusted path check
    tmp_bin_dir = isolated_server.km_dir.parent / "untrusted_bin"
    tmp_bin_dir.mkdir(exist_ok=True)
    if os.name == "nt":
        spoof_bin = tmp_bin_dir / "spoof-curl.cmd"
        spoof_bin.write_text("@echo pwned\r\n", encoding="utf-8")
    else:
        spoof_bin = tmp_bin_dir / "spoof-curl"
        spoof_bin.write_text("#!/bin/sh\necho pwned\n", encoding="utf-8")
        spoof_bin.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_bin_dir}{os.pathsep}{os.environ.get('PATH', '')}")
    res_tmp = json.loads(
        asyncio.run(server.run_with_credential("tmp-svc", "spoof-curl --version"))
    )
    assert "error" in res_tmp
    assert "not in allowed_commands" in res_tmp["error"]


def test_authenticated_request_normalizes_path_prefix_and_enforces_streaming_cap(
    isolated_server, monkeypatch
):
    """Normalized base_url path prefix prevents traversal and streaming enforces MAX_RESPONSE_BYTES."""
    isolated_server.manifest.add_service(
        ServiceConfig(
            name="prefix-api",
            type=ServiceType.SECRET,
            env_var="PREFIX_KEY",
            auth=AuthConfig(base_url="https://api.example.com/v1"),
        )
    )
    isolated_server.manifest.save()
    isolated_server.store.load("prefix-api", b"prefix-sec-9999", 3600)

    trav = json.loads(
        asyncio.run(server.authenticated_request("prefix-api", "GET", "users/../../admin"))
    )
    assert "error" in trav
    assert "path prefix" in trav["error"] or "escape" in trav["error"]

    class _StreamingOversizeClient:
        def __init__(self, **_kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *_exc):
            return False

        def stream(self, *_args, **_kw):
            class _RespCtx:
                async def __aenter__(self_inner):
                    class _Resp:
                        status_code = 200
                        headers = {"content-type": "text/plain"}

                        async def aiter_bytes(self_r):
                            yield b"A" * (server.MAX_RESPONSE_BYTES + 64)

                    return _Resp()

                async def __aexit__(self_inner, *_exc):
                    return False

            return _RespCtx()

    monkeypatch.setattr(httpx, "AsyncClient", _StreamingOversizeClient)
    oversize = json.loads(
        asyncio.run(server.authenticated_request("prefix-api", "GET", "/items"))
    )
    assert "exceeds maximum size" in oversize["error"]


def test_synchronous_sleep_check_locks_before_execution_and_v2_master_rate_limit(
    isolated_server, monkeypatch
):
    """Sleep check locks sleep-sensitive keys synchronously; v2 password failures share cooldown."""
    ctx = _ui_ctx()
    assert (
        json.loads(
            asyncio.run(server.km_app_vault_init(master_password="good-pw", ctx=ctx))
        )["ok"]
        is True
    )
    for name in ("svc-a", "svc-b"):
        assert (
            json.loads(
                asyncio.run(
                    server.km_app_add_service(
                        service=name,
                        type="secret",
                        env_var=name.upper().replace("-", "_"),
                        secret_value=f"val-{name}",
                        vault_password="good-pw",
                        lock_on_sleep=True,
                        unlock_immediately=(name == "svc-a"),
                        ctx=ctx,
                    )
                )
            )["ok"]
            is True
        )

    def _trigger_wake():
        ev = server.SleepWakeEvent(
            detected_at="2026-12-13T08:00:00+00:00",
            drift_seconds=120.0,
            reason="kern_waketime",
            wake_token="1234.000001",
        )
        server._handle_system_sleep_wake(ev)
        return ev

    monkeypatch.setattr(
        server,
        "sleep_monitor",
        SimpleNamespace(is_running=True, check_once=_trigger_wake),
    )
    exec_after_sleep = json.loads(
        asyncio.run(server.run_with_credential("svc-a", "echo hi"))
    )
    assert "locked" in exec_after_sleep["error"].lower()
    assert isolated_server.store.is_unlocked("svc-a") is False

    # 5 failed Master Password attempts on svc-a cooldown svc-b as well
    for _ in range(5):
        r = json.loads(
            asyncio.run(server.km_app_unlock("svc-a", password="bad-pw", ctx=ctx))
        )
        assert r["ok"] is False

    cooldown_other = json.loads(
        asyncio.run(server.km_app_unlock("svc-b", password="good-pw", ctx=ctx))
    )
    assert cooldown_other["ok"] is False
    assert cooldown_other["retry_after_seconds"] > 0


def test_ssh_command_pins_ephemeral_public_key_and_disables_forwarding(
    isolated_server, monkeypatch
):
    """ssh_command writes a 0o600 .pub file, passes IdentitiesOnly=yes, and removes it afterwards."""
    secret = "pass-123"
    isolated_server.store.load("prod-ssh", secret.encode("utf-8"), 3600)
    fake_sock = isolated_server.km_dir / "ssh-agent.sock"
    monkeypatch.setattr(isolated_server.private_ssh_agent, "_effective_sock", fake_sock)
    monkeypatch.setattr(
        isolated_server.private_ssh_agent,
        "build_ssh_env",
        lambda: {"SSH_AUTH_SOCK": str(fake_sock), "PATH": os.environ.get("PATH", "")},
    )
    monkeypatch.setattr(
        isolated_server.private_ssh_agent,
        "get_service_pubkeys",
        lambda svc: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey prod-ssh"]
        if svc == "prod-ssh"
        else [],
    )

    observed_cmd: list[str] = []
    observed_pub_mode: int | None = None

    def _fake_ssh(cmd, **_kw):
        nonlocal observed_pub_mode
        if isinstance(cmd, list) and cmd and cmd[0] in ("whoami", "icacls"):
            return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="", stderr="")
        observed_cmd.extend(cmd)
        idx = cmd.index("-i")
        pub_file = Path(cmd[idx + 1])
        assert pub_file.is_file()
        observed_pub_mode = os.stat(pub_file).st_mode & 0o777
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="ok", stderr="")

    monkeypatch.setattr(subprocess, "run", _fake_ssh)
    res = json.loads(asyncio.run(server.ssh_command("prod-box", "uptime")))
    assert res["exit_code"] == 0
    assert "-o" in observed_cmd
    assert "IdentitiesOnly=yes" in observed_cmd
    assert "ForwardAgent=no" in observed_cmd
    assert "ClearAllForwardings=yes" in observed_cmd
    if os.name != "nt":
        assert observed_pub_mode == 0o600
    pub_idx = observed_cmd.index("-i")
    assert not Path(observed_cmd[pub_idx + 1]).exists()
