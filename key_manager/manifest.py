"""Service registry module for key-manager-mcp.

Reads and writes ~/.key-manager/manifest.yaml which defines what services
exist and how their credentials are used. The manifest contains ZERO secrets —
only metadata.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

import yaml

from key_manager.vault import SERVICE_NAME_RE, validate_service_name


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

    def __post_init__(self) -> None:
        """Validate and normalize configuration fields."""
        validate_service_name(self.name)
        if not isinstance(self.type, ServiceType):
            self.type = ServiceType(self.type)
        if isinstance(self.auth, dict):
            self.auth = AuthConfig.from_dict(self.auth)
        if self.key_path:
            self.key_path = str(Path(self.key_path).expanduser())
        if self.token_path:
            self.token_path = str(Path(self.token_path).expanduser())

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
        return d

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
        parent_existed = parent.exists()
        parent.mkdir(parents=True, exist_ok=True)
        if (
            parent.name == ".key-manager"
            or not parent_existed
            or parent.stat().st_uid == os.getuid()
        ):
            os.chmod(parent, 0o700)

        dumped = self.to_yaml()
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=parent,
                prefix=".tmp-",
                suffix=".yaml",
                delete=False,
            ) as tmp:
                tmp_path = Path(tmp.name)
                os.chmod(tmp_path, 0o600)
                tmp.write(dumped)
                tmp.flush()
            os.replace(tmp_path, self.path)
            os.chmod(self.path, 0o600)
        except Exception:
            if tmp_path is not None:
                tmp_path.unlink(missing_ok=True)
            raise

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
