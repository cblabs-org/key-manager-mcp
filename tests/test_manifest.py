"""Tests for key_manager.manifest — service registry."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
import os
import stat
from pathlib import Path

import pytest

from key_manager.manifest import (
    SERVICE_NAME_RE,
    AuthConfig,
    Manifest,
    PinnedPolicy,
    ServiceConfig,
    ServiceType,
    validate_service_name,
)

SAMPLE_YAML = """\
services:
  hermes:
    type: secret
    description: "Hermes Agent API key"
    vault_file: hermes.enc
    default_ttl: 4h
    env_var: HERMES_API_KEY
    auth:
      base_url: "http://192.168.51.2:8642"
      header: "Authorization"
      prefix: "Bearer "

  copperdock-ssh:
    type: ssh
    description: "Copperdock server SSH key"
    key_path: ~/.ssh/copperdock_ed25519
    ssh_host: copperdock
    default_ttl: 4h

  gcloud-oauth:
    type: oauth
    description: "Google Cloud auth"
    unlock_command: "gcloud auth application-default login"
    token_path: ~/.config/gcloud/application_default_credentials.json
    default_ttl: 1h
"""


class TestLoadFromYamlString:
    """Tests loading manifests from YAML strings."""

    def test_load_from_yaml_string_fields(self):
        manifest = Manifest.from_yaml(SAMPLE_YAML)
        assert len(manifest.services) == 3

        hermes = manifest.get_service("hermes")
        assert hermes.name == "hermes"
        assert hermes.type == ServiceType.SECRET
        assert hermes.description == "Hermes Agent API key"
        assert hermes.vault_file == "hermes.enc"
        assert hermes.default_ttl == "4h"
        assert hermes.env_var == "HERMES_API_KEY"
        assert hermes.auth is not None
        assert hermes.auth.base_url == "http://192.168.51.2:8642"
        assert hermes.auth.header == "Authorization"
        assert hermes.auth.prefix == "Bearer "

        ssh = manifest.get_service("copperdock-ssh")
        assert ssh.name == "copperdock-ssh"
        assert ssh.type == ServiceType.SSH
        assert ssh.description == "Copperdock server SSH key"
        assert ssh.key_path == str(Path.home() / ".ssh/copperdock_ed25519")
        assert ssh.ssh_host == "copperdock"
        assert ssh.default_ttl == "4h"

        oauth = manifest.get_service("gcloud-oauth")
        assert oauth.name == "gcloud-oauth"
        assert oauth.type == ServiceType.OAUTH
        assert oauth.description == "Google Cloud auth"
        assert oauth.unlock_command == "gcloud auth application-default login"
        assert oauth.token_path == str(
            Path.home() / ".config/gcloud/application_default_credentials.json"
        )
        assert oauth.default_ttl == "1h"

    def test_load_method_with_string_argument(self):
        manifest = Manifest()
        manifest.load(SAMPLE_YAML)
        assert "hermes" in manifest
        assert "copperdock-ssh" in manifest
        assert "gcloud-oauth" in manifest


class TestRoundTrip:
    """Tests save -> load -> verify equality round-trip."""

    def test_round_trip_save_and_load(self, tmp_path: Path):
        manifest_path = tmp_path / "manifest.yaml"
        manifest1 = Manifest(path=manifest_path)

        hermes = ServiceConfig(
            name="hermes",
            type=ServiceType.SECRET,
            description="Hermes Agent API key",
            vault_file="hermes.enc",
            default_ttl="4h",
            env_var="HERMES_API_KEY",
            auth=AuthConfig(
                base_url="http://192.168.51.2:8642",
                header="Authorization",
                prefix="Bearer ",
            ),
        )
        ssh = ServiceConfig(
            name="copperdock-ssh",
            type=ServiceType.SSH,
            description="Copperdock server SSH key",
            key_path=str(Path.home() / ".ssh/copperdock_ed25519"),
            ssh_host="copperdock",
            default_ttl="4h",
        )
        oauth = ServiceConfig(
            name="gcloud-oauth",
            type=ServiceType.OAUTH,
            description="Google Cloud auth",
            unlock_command="gcloud auth login",
            token_path=str(Path.home() / ".config/gcloud/credentials.json"),
            default_ttl="1h",
            metadata={"project": "my-project"},
        )

        manifest1.add_service(hermes)
        manifest1.add_service(ssh)
        manifest1.add_service(oauth)
        manifest1.save()

        assert manifest_path.exists()

        manifest2 = Manifest(path=manifest_path)
        manifest2.load()

        assert len(manifest2.services) == 3
        assert manifest2.get_service("hermes") == hermes
        assert manifest2.get_service("copperdock-ssh") == ssh
        assert manifest2.get_service("gcloud-oauth") == oauth
        assert manifest2.services == manifest1.services

    def test_round_trip_nested_directory_creation(self, tmp_path: Path):
        manifest_path = tmp_path / "subdir" / "nested" / "manifest.yaml"
        manifest = Manifest(path=manifest_path)
        manifest.add_service(
            ServiceConfig(name="test", type=ServiceType.SECRET)
        )
        manifest.save()
        assert manifest_path.exists()

        loaded = Manifest(path=manifest_path)
        loaded.load()
        assert loaded.get_service("test").name == "test"


class TestServiceOperations:
    """Tests add, remove, get, list operations on Manifest."""

    def test_add_and_get_service(self):
        manifest = Manifest()
        svc = ServiceConfig(
            name="my-service",
            type=ServiceType.SECRET,
            description="A test service",
        )
        manifest.add_service(svc)

        assert manifest.get_service("my-service") == svc
        assert "my-service" in manifest
        assert manifest["my-service"] == svc
        assert len(manifest) == 1

    def test_add_overwrites_existing_service(self):
        manifest = Manifest()
        svc1 = ServiceConfig(name="svc", type=ServiceType.SECRET, description="v1")
        svc2 = ServiceConfig(name="svc", type=ServiceType.SECRET, description="v2")

        manifest.add_service(svc1)
        assert manifest.get_service("svc").description == "v1"

        manifest.add_service(svc2)
        assert manifest.get_service("svc").description == "v2"
        assert len(manifest) == 1

    def test_get_nonexistent_raises_key_error(self):
        manifest = Manifest()
        with pytest.raises(KeyError, match="nonexistent"):
            manifest.get_service("nonexistent")

    def test_remove_service(self):
        manifest = Manifest()
        svc = ServiceConfig(name="to-remove", type=ServiceType.SECRET)
        manifest.add_service(svc)
        assert "to-remove" in manifest

        removed = manifest.remove_service("to-remove")
        assert removed == svc
        assert "to-remove" not in manifest
        assert len(manifest) == 0

    def test_remove_nonexistent_raises_key_error(self):
        manifest = Manifest()
        with pytest.raises(KeyError, match="nonexistent"):
            manifest.remove_service("nonexistent")

    def test_list_services(self):
        manifest = Manifest()
        assert manifest.list_services() == []

        svc1 = ServiceConfig(name="svc1", type=ServiceType.SECRET)
        svc2 = ServiceConfig(name="svc2", type=ServiceType.SSH)
        manifest.add_service(svc1)
        manifest.add_service(svc2)

        services = manifest.list_services()
        assert len(services) == 2
        assert services[0] == svc1
        assert services[1] == svc2


class TestPathExpansion:
    """Tests tilde path expansion for key_path and token_path."""

    def test_key_path_expansion_in_config(self):
        svc = ServiceConfig(
            name="ssh_test",
            type=ServiceType.SSH,
            key_path="~/.ssh/my_key",
        )
        assert svc.key_path == str(Path.home() / ".ssh/my_key")
        assert not svc.key_path.startswith("~")

    def test_token_path_expansion_in_config(self):
        svc = ServiceConfig(
            name="oauth_test",
            type=ServiceType.OAUTH,
            token_path="~/.config/app/token.json",
        )
        assert svc.token_path == str(Path.home() / ".config/app/token.json")
        assert not svc.token_path.startswith("~")

    def test_key_path_expansion_on_yaml_load(self):
        yaml_content = """\
services:
  copperdock:
    type: ssh
    key_path: ~/.ssh/copperdock_ed25519
    token_path: ~/.tokens/auth.json
"""
        manifest = Manifest.from_yaml(yaml_content)
        svc = manifest.get_service("copperdock")
        assert svc.key_path == str(Path.home() / ".ssh/copperdock_ed25519")
        assert svc.token_path == str(Path.home() / ".tokens/auth.json")

    def test_empty_paths_not_expanded(self):
        svc = ServiceConfig(name="no_paths", type=ServiceType.SECRET)
        assert svc.key_path == ""
        assert svc.token_path == ""


class TestMissingAndEmptyFile:
    """Tests graceful handling of missing or empty manifest files."""

    def test_missing_file_creates_empty_manifest(self, tmp_path: Path):
        nonexistent = tmp_path / "does_not_exist.yaml"
        manifest = Manifest(path=nonexistent)
        manifest.load()

        assert len(manifest.services) == 0
        assert manifest.list_services() == []

    def test_empty_file_creates_empty_manifest(self, tmp_path: Path):
        empty_file = tmp_path / "empty.yaml"
        empty_file.write_text("")
        manifest = Manifest(path=empty_file)
        manifest.load()

        assert len(manifest.services) == 0

    def test_whitespace_only_file_creates_empty_manifest(self, tmp_path: Path):
        ws_file = tmp_path / "whitespace.yaml"
        ws_file.write_text("   \n\n  \n")
        manifest = Manifest(path=ws_file)
        manifest.load()

        assert len(manifest.services) == 0

    def test_services_empty_in_yaml(self, tmp_path: Path):
        content_file = tmp_path / "empty_services.yaml"
        content_file.write_text("services: {}\n")
        manifest = Manifest(path=content_file)
        manifest.load()

        assert len(manifest.services) == 0


class TestAuthConfig:
    """Tests AuthConfig defaults and serialization."""

    def test_auth_config_defaults(self):
        auth = AuthConfig()
        assert auth.base_url == ""
        assert auth.header == "Authorization"
        assert auth.prefix == "Bearer "

    def test_auth_config_custom(self):
        auth = AuthConfig(
            base_url="https://api.example.com",
            header="X-API-Key",
            prefix="",
        )
        d = auth.to_dict()
        assert d["base_url"] == "https://api.example.com"
        assert d["header"] == "X-API-Key"
        assert d["prefix"] == ""

        loaded = AuthConfig.from_dict(d)
        assert loaded.base_url == auth.base_url
        assert loaded.header == auth.header
        assert loaded.prefix == auth.prefix

    def test_service_config_accepts_auth_dict(self):
        svc = ServiceConfig(
            name="test",
            type=ServiceType.SECRET,
            auth={"base_url": "http://localhost:8080", "header": "Token"},  # type: ignore
        )
        assert isinstance(svc.auth, AuthConfig)
        assert svc.auth.base_url == "http://localhost:8080"
        assert svc.auth.header == "Token"
        assert svc.auth.prefix == "Bearer "


class TestManifestHardening:
    """Tests for permissions, atomic saves, and slug validation."""

    def test_reexports_slug_validator(self):
        assert SERVICE_NAME_RE.fullmatch("valid-svc_1.0")
        assert validate_service_name("valid-svc_1.0") == "valid-svc_1.0"

    def test_save_sets_permissions(self, tmp_path: Path):
        km_dir = tmp_path / ".key-manager"
        manifest_path = km_dir / "manifest.yaml"
        manifest = Manifest(path=manifest_path)
        manifest.add_service(ServiceConfig(name="svc", type=ServiceType.SECRET))
        manifest.save()

        if os.name != "nt":
            assert stat.S_IMODE(km_dir.stat().st_mode) == 0o700
            assert stat.S_IMODE(manifest_path.stat().st_mode) == 0o600
        assert manifest_path.is_file()

        nested_path = tmp_path / "fresh-sub" / "manifest.yaml"
        nested = Manifest(path=nested_path)
        nested.add_service(ServiceConfig(name="svc", type=ServiceType.SECRET))
        nested.save()
        if os.name != "nt":
            assert stat.S_IMODE(nested_path.parent.stat().st_mode) == 0o700
            assert stat.S_IMODE(nested_path.stat().st_mode) == 0o600
        assert nested_path.is_file()

    def test_atomic_save_preserves_existing_on_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        manifest_path = tmp_path / "manifest.yaml"
        m1 = Manifest(path=manifest_path)
        m1.add_service(ServiceConfig(name="first", type=ServiceType.SECRET))
        m1.save()

        m1.add_service(ServiceConfig(name="second", type=ServiceType.SECRET))

        def boom(src, dst):
            raise OSError("simulated replace failure")

        monkeypatch.setattr(os, "replace", boom)
        with pytest.raises(OSError, match="simulated replace failure"):
            m1.save()

        # Existing manifest must remain intact and no .tmp-* files left behind
        m2 = Manifest(path=manifest_path)
        m2.load()
        assert "first" in m2
        assert "second" not in m2
        assert list(tmp_path.glob(".tmp-*")) == []

    @pytest.mark.parametrize(
        "bad_name",
        ["", "../foo", "/etc/passwd", ".hidden", "-dash", "has space", "a" * 65],
    )
    def test_slug_validation_everywhere(self, bad_name: str):
        with pytest.raises(ValueError, match="Invalid service name"):
            ServiceConfig(name=bad_name, type=ServiceType.SECRET)

        manifest = Manifest()
        with pytest.raises(ValueError, match="Invalid service name"):
            manifest.get_service(bad_name)
        with pytest.raises(ValueError, match="Invalid service name"):
            manifest.remove_service(bad_name)

        bad_yaml = f"services:\n  {bad_name!r}:\n    type: secret\n"
        with pytest.raises(ValueError, match="Invalid service name"):
            Manifest.from_yaml(bad_yaml)

    def test_add_service_validates_mutated_name(self):
        manifest = Manifest()
        svc = ServiceConfig(name="good", type=ServiceType.SECRET)
        svc.name = "../bad"
        with pytest.raises(ValueError, match="Invalid service name"):
            manifest.add_service(svc)


class TestVaultV2PolicyAndCanonicalManifest:
    """Tests for v2 ServiceConfig policy fields, PinnedPolicy, canonical bytes, and SSH resolution."""

    def test_service_config_v2_defaults_and_allow_shell_rules(self):
        default_svc = ServiceConfig(name="plain", type=ServiceType.SECRET)
        assert default_svc.allowed_commands == []
        assert default_svc.allow_shell is False
        assert default_svc.execution_mode == "direct_exec"
        assert default_svc.lock_on_sleep is False
        assert default_svc.confirm_each_use is False
        assert default_svc.ssh_managed_in_vault is False
        assert "allowed_commands" not in default_svc.to_dict()
        assert "allow_shell" not in default_svc.to_dict()

        restricted = ServiceConfig(
            name="restricted",
            type=ServiceType.SECRET,
            allowed_commands=["  curl  ", "/usr/bin/jq"],
        )
        assert restricted.allowed_commands == ["curl", "/usr/bin/jq"]
        assert restricted.allow_shell is False
        assert restricted.execution_mode == "allowlisted"
        assert restricted.to_dict()["allowed_commands"] == ["curl", "/usr/bin/jq"]
        assert "allow_shell" not in restricted.to_dict()

        shell_opt_in = ServiceConfig(
            name="yesshell",
            type=ServiceType.SECRET,
            allow_shell=True,
        )
        assert shell_opt_in.allow_shell is True
        assert shell_opt_in.execution_mode == "unrestricted_shell"
        assert shell_opt_in.to_dict()["allow_shell"] is True

        with pytest.raises(ValueError, match="allow_shell cannot be True"):
            ServiceConfig(
                name="bad-combo",
                type=ServiceType.SECRET,
                allowed_commands=["curl"],
                allow_shell=True,
            )

    @pytest.mark.parametrize(
        "bad_env",
        [
            "LD_PRELOAD",
            "LD_LIBRARY_PATH",
            "DYLD_INSERT_LIBRARIES",
            "PATH",
            "PYTHONPATH",
            "NODE_OPTIONS",
            "BASH_ENV",
            "ENV",
            "GIT_SSH_COMMAND",
            "SSH_AUTH_SOCK",
            "KEY_MANAGER_IPC_TOKEN",
            "1INVALID",
            "BAD-NAME",
        ],
    )
    def test_dangerous_or_invalid_env_var_rejected(self, bad_env: str):
        with pytest.raises(ValueError, match="env_var"):
            ServiceConfig(
                name="bad-env-svc",
                type=ServiceType.SECRET,
                env_var=bad_env,
            )

    @pytest.mark.parametrize(
        "bad_commands",
        [
            "curl",
            [123],
            [""],
            ["   "],
            ["curl\x00"],
            ["curl\nrm"],
            ["curl\x7f"],
        ],
    )
    def test_allowed_commands_validation_rejects_invalid_entries(self, bad_commands):
        with pytest.raises(ValueError, match="allowed_commands"):
            ServiceConfig(
                name="bad-cmds",
                type=ServiceType.SECRET,
                allowed_commands=bad_commands,  # type: ignore[arg-type]
            )

    def test_v2_policy_yaml_round_trip(self, tmp_path: Path):
        manifest_path = tmp_path / "manifest.yaml"
        m1 = Manifest(path=manifest_path)
        svc = ServiceConfig(
            name="deploy-api",
            type=ServiceType.SECRET,
            vault_file="deploy-api.enc",
            env_var="DEPLOY_TOKEN",
            auth=AuthConfig(base_url="https://api.example.com", header="X-Api-Key", prefix=""),
            allowed_commands=["deploy-cli", "/usr/local/bin/check"],
            lock_on_sleep=True,
            confirm_each_use=True,
            ssh_managed_in_vault=False,
            metadata={"env": "prod"},
        )
        ssh_svc = ServiceConfig(
            name="pi-ssh",
            type=ServiceType.SSH,
            ssh_host="pi-build",
            ssh_managed_in_vault=True,
            lock_on_sleep=True,
        )
        m1.add_service(svc)
        m1.add_service(ssh_svc)
        m1.save()

        m2 = Manifest(path=manifest_path)
        m2.load()
        loaded_svc = m2.get_service("deploy-api")
        assert loaded_svc == svc
        assert loaded_svc.metadata == {"env": "prod"}
        assert loaded_svc.allow_shell is False
        assert loaded_svc.lock_on_sleep is True
        assert loaded_svc.confirm_each_use is True

        loaded_ssh = m2.get_service("pi-ssh")
        assert loaded_ssh == ssh_svc
        assert loaded_ssh.ssh_managed_in_vault is True

    def test_pinned_policy_snapshot_is_frozen(self):
        svc = ServiceConfig(
            name="hermes",
            type=ServiceType.SECRET,
            env_var="HERMES_KEY",
            auth=AuthConfig(base_url="http://127.0.0.1:8642", header="Authorization", prefix="Bearer "),
            allowed_commands=["curl"],
            lock_on_sleep=True,
            confirm_each_use=True,
        )
        snap = svc.policy_snapshot()
        assert isinstance(snap, PinnedPolicy)
        assert snap.type == "secret"
        assert snap.base_url == "http://127.0.0.1:8642"
        assert snap.auth_header == "Authorization"
        assert snap.auth_prefix == "Bearer "
        assert snap.env_var == "HERMES_KEY"
        assert snap.allowed_commands == ("curl",)
        assert snap.allow_shell is False
        assert snap.lock_on_sleep is True
        assert snap.confirm_each_use is True
        assert snap.ssh_managed_in_vault is False

        with pytest.raises(FrozenInstanceError):
            snap.allow_shell = True  # type: ignore[misc]

    def test_canonical_bytes_and_sha256_order_independent(self):
        svc_a = ServiceConfig(name="alpha", type=ServiceType.SECRET, env_var="A_KEY")
        svc_b = ServiceConfig(
            name="beta",
            type=ServiceType.SSH,
            ssh_host="pi",
            lock_on_sleep=True,
        )

        m1 = Manifest()
        m1.add_service(svc_a)
        m1.add_service(svc_b)

        m2 = Manifest()
        m2.add_service(svc_b)
        m2.add_service(svc_a)

        assert m1.canonical_bytes() == m2.canonical_bytes()
        assert m1.canonical_sha256() == m2.canonical_sha256()

        m2.add_service(
            ServiceConfig(
                name="beta",
                type=ServiceType.SSH,
                ssh_host="pi",
                lock_on_sleep=False,
            )
        )
        assert m1.canonical_bytes() != m2.canonical_bytes()
        assert m1.canonical_sha256() != m2.canonical_sha256()

    def test_resolve_ssh_service(self):
        m = Manifest()
        pi1 = ServiceConfig(name="pi-one", type=ServiceType.SSH, ssh_host="pi")
        pi2 = ServiceConfig(name="pi-two", type=ServiceType.SSH, ssh_host="pi")
        nas = ServiceConfig(name="nas-ssh", type=ServiceType.SSH, ssh_host="nas")
        api = ServiceConfig(name="api-svc", type=ServiceType.SECRET, env_var="API")
        no_host_ssh = ServiceConfig(name="unconfigured-ssh", type=ServiceType.SSH)
        m.add_service(pi1)
        m.add_service(nas)
        m.add_service(api)
        m.add_service(no_host_ssh)

        # Unique host match
        assert m.resolve_ssh_service("nas") == nas

        # Unknown host -> KeyError
        with pytest.raises(KeyError, match="unknown-host"):
            m.resolve_ssh_service("unknown-host")

        # Empty host -> KeyError (must not match unconfigured-ssh)
        with pytest.raises(KeyError):
            m.resolve_ssh_service("")

        # Ambiguous host -> ValueError
        m.add_service(pi2)
        with pytest.raises(ValueError, match="Multiple SSH services"):
            m.resolve_ssh_service("pi")

        # Explicit service resolves ambiguity
        assert m.resolve_ssh_service("pi", service="pi-two") == pi2

        # Explicit service validation errors
        with pytest.raises(KeyError):
            m.resolve_ssh_service("pi", service="missing")
        with pytest.raises(ValueError, match="expected 'ssh'"):
            m.resolve_ssh_service("pi", service="api-svc")
        with pytest.raises(ValueError, match="configured for host"):
            m.resolve_ssh_service("wrong-host", service="pi-one")
        with pytest.raises(ValueError, match="configured for host"):
            m.resolve_ssh_service("", service="unconfigured-ssh")
