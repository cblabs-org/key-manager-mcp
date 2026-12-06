"""Tests for key_manager.server MCP App backend, hardening, and tools."""

from __future__ import annotations

import asyncio
import base64
import json
import subprocess
import urllib.parse
from types import SimpleNamespace

import httpx
import pytest
from mcp.server.mcpserver.context import Context
from mcp.types import CallToolResult, ClientCapabilities

from key_manager import server
from key_manager.manifest import AuthConfig, Manifest, ServiceConfig, ServiceType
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
}


def _ui_ctx(extensions: dict | None = None) -> SimpleNamespace:
    """Create a mock Context with declared client_capabilities.extensions."""
    if extensions is None:
        extensions = {"io.modelcontextprotocol/ui": {}}
    return SimpleNamespace(
        client_capabilities=SimpleNamespace(extensions=extensions)
    )


@pytest.fixture
def isolated_server(tmp_path, monkeypatch):
    """Patch server vault, manifest, store, audit_log, and rate_limiter."""
    km_dir = tmp_path / ".key-manager"
    km_dir.mkdir(parents=True, exist_ok=True)
    vault = Vault(vault_dir=km_dir / "vault")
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
    audit_log = AuditLog(maxlen=100)
    rate_limiter = UnlockRateLimiter(max_attempts=5, cooldown_seconds=60)

    monkeypatch.setattr(server, "KEY_MANAGER_DIR", km_dir)
    monkeypatch.setattr(server, "MANIFEST_PATH", manifest.path)
    monkeypatch.setattr(server, "VAULT_DIR", vault.vault_dir)
    monkeypatch.setattr(server, "vault", vault)
    monkeypatch.setattr(server, "manifest", manifest)
    monkeypatch.setattr(server, "store", store)
    monkeypatch.setattr(server, "audit_log", audit_log)
    monkeypatch.setattr(server, "rate_limiter", rate_limiter)
    return SimpleNamespace(
        km_dir=km_dir,
        vault=vault,
        manifest=manifest,
        store=store,
        audit_log=audit_log,
        rate_limiter=rate_limiter,
    )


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
    """Verify MCP App _meta on open_vault, request_unlock, and km_app_* tools."""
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

    app_tools = [
        "km_app_state",
        "km_app_unlock",
        "km_app_lock",
        "km_app_add_service",
        "km_app_import_secret",
        "km_app_remove_service",
    ]
    for name in app_tools:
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


def test_request_unlock_known_locked_service(isolated_server):
    """Known locked service returns unlock command and ServiceSummary entry."""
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
    result = asyncio.run(server.request_unlock(bad_service, bad_ttl))
    assert isinstance(result, CallToolResult)
    assert result.is_error is True
    assert result.structured_content["state"] == "error"
    assert result.structured_content["error"]
    err_json = json.loads(result.content[0].text)
    assert err_json["error"] == result.structured_content["error"]


def test_open_vault_returns_structured_content_and_empty_call(isolated_server):
    """open_vault returns full state, filter/focus_service, and works with {}."""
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
    assert len(sc["audit_log"]) == 1
    assert sc["audit_log"][0]["target"] == "GET /v1/ping"

    by_name = {s["service"]: s for s in sc["services"]}
    assert set(by_name["demo-api"].keys()) == EXPECTED_SERVICE_SUMMARY_KEYS
    assert by_name["demo-api"]["has_vault_file"] is True
    assert by_name["demo-api"]["status"] == "unlocked"
    assert by_name["http-api"]["has_vault_file"] is False
    assert "secret-token-value" not in json.dumps(sc)
    assert "secret-token-value" not in result.content[0].text

    call_res = asyncio.run(server.mcp.call_tool("open_vault", {}))
    assert call_res.structured_content["filter"] is None
    assert call_res.structured_content["focus_service"] is None


def test_credential_status_includes_has_vault_file_and_expires_at(isolated_server):
    """credential_status reports has_vault_file, expires_at, and validates slug."""
    bad = json.loads(asyncio.run(server.credential_status("../bad")))
    assert "error" in bad

    locked_no_file = json.loads(asyncio.run(server.credential_status("demo-api")))
    assert locked_no_file["status"] == "locked"
    assert locked_no_file["has_vault_file"] is False

    isolated_server.vault.store("demo-api", b"secret-val", "pw")
    locked_with_file = json.loads(asyncio.run(server.credential_status("demo-api")))
    assert locked_with_file["has_vault_file"] is True

    isolated_server.store.load("demo-api", b"secret-val", 3600)
    unlocked = json.loads(asyncio.run(server.credential_status("demo-api")))
    assert unlocked["status"] == "unlocked"
    assert unlocked["has_vault_file"] is True
    assert "expires_at" in unlocked
    assert "secret-val" not in json.dumps(unlocked)


# ---------------------------------------------------------------------------
# UI Capability Gating across ALL 6 km_app_* tools
# ---------------------------------------------------------------------------
class _RaisingCapabilitiesCtx:
    @property
    def client_capabilities(self):
        raise ValueError("Context is not available outside of a request")


@pytest.mark.parametrize(
    "tool_fn,kwargs",
    [
        (server.km_app_state, {}),
        (server.km_app_unlock, {"service": "demo-api", "password": "pw"}),
        (server.km_app_lock, {"service": "demo-api"}),
        (server.km_app_add_service, {"service": "new-svc", "type": "secret"}),
        (
            server.km_app_import_secret,
            {"service": "demo-api", "secret_value": "sec", "vault_password": "pw"},
        ),
        (server.km_app_remove_service, {"service": "demo-api"}),
    ],
)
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

    def _boom(*_a, **_kw):
        nonlocal called
        called = True
        raise AssertionError("Vault/Manifest/Store must not be accessed")

    monkeypatch.setattr(isolated_server.vault, "load", _boom)
    monkeypatch.setattr(isolated_server.vault, "store", _boom)
    monkeypatch.setattr(isolated_server.manifest, "save", _boom)

    raw = asyncio.run(tool_fn(ctx=bad_ctx, **kwargs))
    data = json.loads(raw)
    assert data["ok"] is False
    assert "UI client required" in data["error"]
    assert "io.modelcontextprotocol/ui" in data["error"]
    assert called is False


# ---------------------------------------------------------------------------
# km_app_* Functional, Rate Limiter, Password-Required TTL Extension, SSH
# ---------------------------------------------------------------------------
def test_km_app_state_returns_state_without_filter(isolated_server):
    """km_app_state returns non-secret vault state for UI clients."""
    data = json.loads(asyncio.run(server.km_app_state(ctx=_ui_ctx())))
    assert "services" in data
    assert "audit_log" in data
    assert "manifest_path" in data
    assert "filter" not in data
    assert "focus_service" not in data
    assert data["total_count"] == 4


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
    """SSH unlock invokes askpass helper and stores marker; OAuth returns CLI guidance."""
    ctx = _ui_ctx()
    calls: list[tuple[str, str, int]] = []

    def _fake_askpass(key_path, passphrase, ttl_seconds):
        calls.append((key_path, passphrase, ttl_seconds))
        if passphrase == "ssh-pass":
            return True, ""
        return False, f"Bad passphrase: {passphrase}"

    monkeypatch.setattr(server, "add_ssh_key_with_askpass", _fake_askpass)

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
    assert calls[-1][2] == 7200

    oauth = json.loads(
        asyncio.run(server.km_app_unlock("gcp-oauth", "pw", "1h", ctx=ctx))
    )
    assert oauth["ok"] is False
    assert "gcloud auth application-default login" in oauth["error"]


def test_km_app_lock_single_and_all_removes_ssh_keys(isolated_server, monkeypatch):
    """km_app_lock removes entries from store and invokes remove_ssh_key."""
    ctx = _ui_ctx()
    removed_paths: list[str] = []
    monkeypatch.setattr(
        server, "remove_ssh_key", lambda p: removed_paths.append(p) or True
    )

    isolated_server.store.load("demo-api", b"secret-1", 3600)
    isolated_server.store.load("prod-ssh", b"__ssh_agent__", 3600)

    res_ssh = json.loads(
        asyncio.run(server.km_app_lock(service="prod-ssh", ctx=ctx))
    )
    assert res_ssh == {"ok": True, "removed": True, "count": 1}
    assert len(removed_paths) == 1
    assert isolated_server.store.is_unlocked("prod-ssh") is False
    assert isolated_server.store.is_unlocked("demo-api") is True

    isolated_server.store.load("prod-ssh", b"__ssh_agent__", 3600)
    res_all = json.loads(asyncio.run(server.km_app_lock(all=True, ctx=ctx)))
    assert res_all == {"ok": True, "removed": True, "count": 2}
    assert len(removed_paths) == 2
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

    # Reject import on non-secret service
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

    ssh_removed_calls: list[str] = []
    monkeypatch.setattr(
        server, "remove_ssh_key", lambda p: ssh_removed_calls.append(p) or True
    )
    removed_ssh = json.loads(
        asyncio.run(server.km_app_remove_service(service="prod-ssh", ctx=ctx))
    )
    assert removed_ssh["ok"] is True
    assert len(ssh_removed_calls) == 1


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
            server.run_with_credential("demo-api", "FOO=1 curl --silent https://x", timeout=10)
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
    res = json.loads(asyncio.run(server.ssh_command(bad_host, "uname -a")))
    assert "error" in res


def test_ssh_command_passes_double_dash_scrubs_and_audits(isolated_server, monkeypatch):
    """ssh_command bounds timeout, passes '--' before host, scrubs output, and logs."""
    secret = "ssh-unrelated-secret-9876"
    isolated_server.store.load("demo-api", secret.encode("utf-8"), 3600)

    for bad_t in (0, 301, True):
        bad = json.loads(
            asyncio.run(server.ssh_command("prod-box", "uptime", timeout=bad_t))
        )
        assert "error" in bad

    recorded_cmds: list[list[str]] = []

    def _fake_ssh(cmd, **_kwargs):
        recorded_cmds.append(cmd)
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
    assert recorded_cmds == [
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "--", "prod-box", "uname -a"]
    ]

    ev = isolated_server.audit_log.recent()[0]
    assert ev["service"] == "prod-box"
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
    """All 6 km_app_* tools called via server.mcp.call_tool reject non-UI callers."""
    called = False

    def _boom(*_a, **_kw):
        nonlocal called
        called = True
        raise AssertionError("Vault/Manifest/Store must not be accessed")

    monkeypatch.setattr(isolated_server.vault, "load", _boom)
    monkeypatch.setattr(isolated_server.vault, "store", _boom)
    monkeypatch.setattr(isolated_server.manifest, "save", _boom)

    res = asyncio.run(
        server.mcp.call_tool(tool_name, arguments, context=bad_context)
    )
    assert isinstance(res, CallToolResult)
    assert res.structured_content is None
    assert len(res.content) == 1
    data = json.loads(res.content[0].text)
    assert data["ok"] is False
    assert "UI client required" in data["error"]
    assert called is False


@pytest.mark.parametrize("cap_field", ["extensions", "experimental"])
def test_km_app_call_tool_unwrapped_json_for_ui_clients(isolated_server, cap_field):
    """All 6 km_app_* tools via server.mcp.call_tool return structured_content=None and unwrapped JSON."""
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
