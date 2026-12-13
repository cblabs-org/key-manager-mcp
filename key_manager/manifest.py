"""Key Manager MCP (c) 2026 CB Labs
https://github.com/matthewmcneill/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: key_manager/manifest.py

Service registry module for ``key-manager-mcp`` managing ``~/.key-manager/manifest.yaml``.
Persists only non-secret metadata, HTTP/SSH endpoints, execution policies, and canonical bytes
for Vault v2 HMAC verification.

Exported API Summary:
  - ServiceType, AuthConfig, PinnedPolicy, ServiceConfig, Manifest: Registry models and persistence.
  - validate_env_var_name, FORBIDDEN_ENV_VARS, FORBIDDEN_ENV_VAR_PREFIXES: Safe env var validation.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
import hashlib
import json
from pathlib import Path
import re
from typing import Any

import yaml

from key_manager.platform_sec import atomic_write_bytes, secure_mkdir
from key_manager.vault import SERVICE_NAME_RE, validate_service_name

ENV_VAR_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
FORBIDDEN_ENV_VAR_PREFIXES: tuple[str, ...] = ("LD_", "DYLD_", "KEY_MANAGER_")
FORBIDDEN_ENV_VARS: frozenset[str] = frozenset(
    {
        "PATH",
        "PYTHONPATH",
        "PYTHONSTARTUP",
        "PYTHONHOME",
        "NODE_OPTIONS",
        "BASH_ENV",
        "ENV",
        "PROMPT_COMMAND",
        "GIT_SSH_COMMAND",
        "GIT_ASKPASS",
        "SSH_ASKPASS",
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
        "HOME",
        "SHELL",
        "IFS",
        "CDPATH",
        "CURL_CA_BUNDLE",
        "SSLKEYLOGFILE",
        "KEY_MANAGER_DIR",
        "KEY_MANAGER_UI_DIR",
        "KEY_MANAGER_DARWIN_SWIFT_SRC",
        "KEY_MANAGER_REPO_ROOT",
    }
)


def validate_env_var_name(name: str) -> str:
    """Validate that an env_var name is a safe POSIX identifier and not linker/runtime-sensitive."""
    if not isinstance(name, str) or not ENV_VAR_NAME_RE.fullmatch(name):
        raise ValueError(
            "Invalid env_var: must match ^[A-Za-z_][A-Za-z0-9_]{0,127}$"
        )
    upper = name.upper()
    if upper in FORBIDDEN_ENV_VARS or upper.startswith(FORBIDDEN_ENV_VAR_PREFIXES):
        raise ValueError(
            f"Forbidden env_var '{name}': cannot override runtime, shell, or linker variables"
        )
    return name


class ServiceType(str, Enum):
    """Supported service credential types."""

    SECRET = "secret"  # API key, bearer token, password
    SSH = "ssh"  # SSH key (managed via ssh-agent)
    OAUTH = "oauth"  # OAuth token (external auth flow)


@dataclass
class AuthConfig:
    """HTTP authentication configuration for a service."""

    base_url: str = ""  # e.g. "http://192.168.51.2:8642"
    header: str = "Authorization"  # HTTP header name
    prefix: str = "Bearer "  # Prefix before the token value

    def to_dict(self) -> dict[str, Any]:
        """Convert auth configuration to dictionary for serialization."""
        d: dict[str, Any] = {}
        if self.base_url:
            d["base_url"] = self.base_url
        if self.header:
            d["header"] = self.header
        if self.prefix is not None:
            d["prefix"] = self.prefix
        return d

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AuthConfig:
        """Create AuthConfig from dictionary."""
        return cls(
            base_url=data.get("base_url", ""),
            header=data.get("header", "Authorization"),
            prefix=data.get("prefix", "Bearer "),
        )


@dataclass(frozen=True)
class PinnedPolicy:
    """Immutable policy snapshot pinned inside ``CredentialEntry`` at unlock time."""

    type: str
    base_url: str = ""
    auth_header: str = ""
    auth_prefix: str = ""
    env_var: str = ""
    ssh_host: str = ""
    key_path: str = ""
    allowed_commands: tuple[str, ...] = ()
    allow_shell: bool = True
    confirm_each_use: bool = False
    lock_on_sleep: bool = False
    ssh_managed_in_vault: bool = False


@dataclass
class ServiceConfig:
    """Configuration for a single managed service."""

    name: str
    type: ServiceType
    description: str = ""
    default_ttl: str = "4h"  # Human-readable duration

    # For type=secret: which vault file holds the encrypted credential
    vault_file: str = ""  # e.g. "hermes.enc"

    # For type=secret with run_with_credential: env var name
    env_var: str = ""  # e.g. "HERMES_API_KEY"

    # For type=secret with authenticated_request: HTTP auth config
    auth: AuthConfig | None = None

    # For type=ssh: path to the key file and ssh host alias
    key_path: str = ""  # e.g. "~/.ssh/copperdock_ed25519"
    ssh_host: str = ""  # e.g. "copperdock"

    # For type=oauth: external command to run for auth
    unlock_command: str = ""  # e.g. "gcloud auth application-default login"
    token_path: str = ""  # e.g. "~/.config/gcloud/..."

    # Arbitrary metadata visible to the agent
    metadata: dict[str, Any] = field(default_factory=dict)

    # Vault v2 policy & lifecycle controls
    allowed_commands: list[str] = field(default_factory=list)
    allow_shell: bool | None = None
    lock_on_sleep: bool = False
    confirm_each_use: bool = False
    ssh_managed_in_vault: bool = False

    def __post_init__(self) -> None:
        """Validate and normalize configuration fields."""
        validate_service_name(self.name)
        if not isinstance(self.type, ServiceType):
            self.type = ServiceType(self.type)
        if isinstance(self.auth, dict):
            self.auth = AuthConfig.from_dict(self.auth)
        if self.env_var:
            validate_env_var_name(self.env_var)
        if self.key_path:
            self.key_path = str(Path(self.key_path).expanduser())
        if self.token_path:
            self.token_path = str(Path(self.token_path).expanduser())

        if not isinstance(self.allowed_commands, (list, tuple)):
            raise ValueError("allowed_commands must be a list of non-empty strings")
        normalized_commands: list[str] = []
        for entry in self.allowed_commands:
            if not isinstance(entry, str):
                raise ValueError("allowed_commands entries must be strings")
            stripped = entry.strip()
            if not stripped:
                raise ValueError("allowed_commands entries must be non-empty strings")
            if any(ord(ch) < 32 or ord(ch) == 127 for ch in stripped):
                raise ValueError(
                    "allowed_commands entries must not contain control characters"
                )
            normalized_commands.append(stripped)
        self.allowed_commands = normalized_commands

        if self.allow_shell is None:
            self.allow_shell = False
        else:
            self.allow_shell = bool(self.allow_shell)
            if self.allowed_commands and self.allow_shell is True:
                raise ValueError(
                    "allow_shell cannot be True when allowed_commands is non-empty"
                )

        self.lock_on_sleep = bool(self.lock_on_sleep)
        self.confirm_each_use = bool(self.confirm_each_use)
        self.ssh_managed_in_vault = bool(self.ssh_managed_in_vault)

    @property
    def execution_mode(self) -> str:
        """Return effective execution isolation mode for ``run_with_credential``."""
        if self.allowed_commands:
            return "allowlisted"
        if self.allow_shell:
            return "unrestricted_shell"
        return "direct_exec"

    def to_dict(self) -> dict[str, Any]:
        """Convert service configuration to dictionary for YAML serialization."""
        d: dict[str, Any] = {
            "type": self.type.value if isinstance(self.type, ServiceType) else str(self.type),
        }
        if self.description:
            d["description"] = self.description
        if self.default_ttl:
            d["default_ttl"] = self.default_ttl
        if self.vault_file:
            d["vault_file"] = self.vault_file
        if self.env_var:
            d["env_var"] = self.env_var
        if self.auth is not None:
            d["auth"] = self.auth.to_dict()
        if self.key_path:
            d["key_path"] = self.key_path
        if self.ssh_host:
            d["ssh_host"] = self.ssh_host
        if self.unlock_command:
            d["unlock_command"] = self.unlock_command
        if self.token_path:
            d["token_path"] = self.token_path
        if self.metadata:
            d["metadata"] = self.metadata
        if self.allowed_commands:
            d["allowed_commands"] = list(self.allowed_commands)
        if self.allow_shell:
            d["allow_shell"] = True
        if self.lock_on_sleep:
            d["lock_on_sleep"] = True
        if self.confirm_each_use:
            d["confirm_each_use"] = True
        if self.ssh_managed_in_vault:
            d["ssh_managed_in_vault"] = True
        return d

    def policy_snapshot(self) -> PinnedPolicy:
        """Return an immutable ``PinnedPolicy`` snapshot for unlock-time pinning."""
        svc_type = (
            self.type.value if isinstance(self.type, ServiceType) else str(self.type)
        )
        return PinnedPolicy(
            type=svc_type,
            base_url=self.auth.base_url if self.auth is not None else "",
            auth_header=self.auth.header if self.auth is not None else "",
            auth_prefix=self.auth.prefix if self.auth is not None else "",
            env_var=self.env_var,
            ssh_host=self.ssh_host,
            key_path=self.key_path,
            allowed_commands=tuple(self.allowed_commands),
            allow_shell=bool(self.allow_shell),
            confirm_each_use=self.confirm_each_use,
            lock_on_sleep=self.lock_on_sleep,
            ssh_managed_in_vault=self.ssh_managed_in_vault,
        )

    @classmethod
    def from_dict(cls, name: str, data: dict[str, Any]) -> ServiceConfig:
        """Create a ServiceConfig from a service name and property dictionary."""
        data_copy = dict(data)
        data_copy.pop("name", None)

        raw_type = data_copy.pop("type", "secret")
        service_type = ServiceType(raw_type) if not isinstance(raw_type, ServiceType) else raw_type

        auth_data = data_copy.pop("auth", None)
        auth: AuthConfig | None = None
        if auth_data is not None:
            if isinstance(auth_data, AuthConfig):
                auth = auth_data
            elif isinstance(auth_data, dict):
                auth = AuthConfig.from_dict(auth_data)

        description = data_copy.pop("description", "")
        default_ttl = data_copy.pop("default_ttl", "4h")
        vault_file = data_copy.pop("vault_file", "")
        env_var = data_copy.pop("env_var", "")
        key_path = data_copy.pop("key_path", "")
        ssh_host = data_copy.pop("ssh_host", "")
        unlock_command = data_copy.pop("unlock_command", "")
        token_path = data_copy.pop("token_path", "")
        allowed_commands = data_copy.pop("allowed_commands", [])
        if allowed_commands is None:
            allowed_commands = []
        allow_shell = data_copy.pop("allow_shell", None)
        lock_on_sleep = data_copy.pop("lock_on_sleep", False)
        confirm_each_use = data_copy.pop("confirm_each_use", False)
        ssh_managed_in_vault = data_copy.pop("ssh_managed_in_vault", False)
        metadata = data_copy.pop("metadata", {})
        if not isinstance(metadata, dict):
            metadata = {}

        if data_copy:
            metadata = {**metadata, **data_copy}

        return cls(
            name=name,
            type=service_type,
            description=description,
            default_ttl=default_ttl,
            vault_file=vault_file,
            env_var=env_var,
            auth=auth,
            key_path=key_path,
            ssh_host=ssh_host,
            unlock_command=unlock_command,
            token_path=token_path,
            metadata=metadata,
            allowed_commands=allowed_commands,
            allow_shell=allow_shell,
            lock_on_sleep=lock_on_sleep,
            confirm_each_use=confirm_each_use,
            ssh_managed_in_vault=ssh_managed_in_vault,
        )


@dataclass
class Manifest:
    """Service registry — reads/writes ~/.key-manager/manifest.yaml."""

    path: Path = field(
        default_factory=lambda: Path.home() / ".key-manager" / "manifest.yaml"
    )
    services: dict[str, ServiceConfig] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Normalize path to an expanded Path."""
        if isinstance(self.path, str):
            self.path = Path(self.path)
        self.path = self.path.expanduser()

    def _load_from_data(self, data: Any) -> None:
        """Populate services from parsed YAML data."""
        self.services = {}
        if not isinstance(data, dict):
            return
        services_dict = data.get("services")
        if not isinstance(services_dict, dict):
            return
        for name, svc_data in services_dict.items():
            if isinstance(svc_data, dict):
                validate_service_name(name)
                self.services[name] = ServiceConfig.from_dict(name, svc_data)

    def load(self, content: str | None = None) -> None:
        """Load manifest from YAML file or string. Creates empty manifest if file doesn't exist."""
        if content is not None:
            raw_data = yaml.safe_load(content)
        else:
            if not self.path.exists():
                self.services = {}
                return
            text = self.path.read_text(encoding="utf-8")
            raw_data = yaml.safe_load(text)
        self._load_from_data(raw_data)

    def load_string(self, content: str) -> None:
        """Load manifest from a YAML string."""
        self.load(content=content)

    @classmethod
    def from_yaml(cls, content: str, path: Path | None = None) -> Manifest:
        """Create a Manifest instance populated from a YAML string."""
        manifest = cls(path=path) if path is not None else cls()
        manifest.load_string(content)
        return manifest

    def to_dict(self) -> dict[str, Any]:
        """Convert manifest to a dictionary representation."""
        return {
            "services": {
                name: config.to_dict()
                for name, config in self.services.items()
            }
        }

    def to_yaml(self) -> str:
        """Serialize manifest to a YAML string."""
        return yaml.safe_dump(self.to_dict(), sort_keys=False, default_flow_style=False)

    def save(self) -> None:
        """Save manifest to YAML file."""
        parent = self.path.parent
        if parent.name == ".key-manager" or not parent.exists():
            secure_mkdir(parent, 0o700)
        atomic_write_bytes(self.path, self.to_yaml().encode("utf-8"), 0o600)

    def canonical_bytes(self) -> bytes:
        """Return deterministic canonical JSON bytes for ``manifest_mac`` signing."""
        payload = {
            "services": {
                name: self.services[name].to_dict()
                for name in sorted(self.services)
            }
        }
        return json.dumps(
            payload, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")

    def canonical_sha256(self) -> str:
        """Return SHA-256 hex digest of :meth:`canonical_bytes`."""
        return hashlib.sha256(self.canonical_bytes()).hexdigest()

    def resolve_ssh_service(
        self, host: str, service: str | None = None
    ) -> ServiceConfig:
        """Resolve an SSH ``host`` (and optional ``service``) against registered SSH services."""
        if service is not None:
            validate_service_name(service)
            svc = self.get_service(service)
            if svc.type != ServiceType.SSH:
                raise ValueError(
                    f"Service '{service}' is type '{svc.type.value}', expected 'ssh'"
                )
            if not svc.ssh_host or svc.ssh_host != host:
                raise ValueError(
                    f"SSH service '{service}' is configured for host "
                    f"{svc.ssh_host!r}, not {host!r}"
                )
            return svc

        matches = [
            s
            for s in self.list_services()
            if s.type == ServiceType.SSH and s.ssh_host and s.ssh_host == host
        ]
        if not matches:
            raise KeyError(f"No registered SSH service configured for host '{host}'")
        if len(matches) > 1:
            raise ValueError(
                f"Multiple SSH services match host '{host}'; pass service explicitly"
            )
        return matches[0]

    def add_service(self, config: ServiceConfig) -> None:
        """Add or update a service in the manifest."""
        validate_service_name(config.name)
        self.services[config.name] = config

    def remove_service(self, name: str) -> ServiceConfig:
        """Remove a service. Returns the removed config. Raises KeyError if not found."""
        validate_service_name(name)
        if name not in self.services:
            raise KeyError(f"Service not found in manifest: '{name}'")
        return self.services.pop(name)

    def get_service(self, name: str) -> ServiceConfig:
        """Get a service config. Raises KeyError if not found."""
        validate_service_name(name)
        if name not in self.services:
            raise KeyError(f"Service not found in manifest: '{name}'")
        return self.services[name]

    def list_services(self) -> list[ServiceConfig]:
        """List all configured services."""
        return list(self.services.values())

    def __contains__(self, name: str) -> bool:
        """Check if a service is in the manifest."""
        return name in self.services

    def __len__(self) -> int:
        """Return the number of services."""
        return len(self.services)

    def __getitem__(self, name: str) -> ServiceConfig:
        """Get a service config by name."""
        return self.get_service(name)
