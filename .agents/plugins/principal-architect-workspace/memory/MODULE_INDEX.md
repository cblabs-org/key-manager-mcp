# Module Index

<!-- Cross-cutting domain index mapping modules/subsystems to projects. -->

| Project | Scope | Context |
|---|---|---|
| `PR-01` | `key_manager/**`, `tests/**`, `pyproject.toml`, `.gitignore` | Hardening, rate limiting, audit log, SSH lifecycle, `ui://` resources & `km_app_*` tools |
| `PR-02` | `ui/**`, `key_manager/ui_dist/**`, `key_manager/ui_assets.py`, `tests/**` | Vite single-file MCP Apps (`vault.html`, `unlock-card.html`) & CSP verification |
| `PR-03` | `plugin/**`, `scripts/**`, `README.md`, `tests/test_plugin_manifest.py` | Antigravity plugin bundle (`key-manager_vault`), `install_plugin.py` migration, docs |

## key_manager/**

| Project | Scope | Context |
|---|---|---|
| [pr-01-hardening-and-backend](../pr-01-hardening-and-backend/PROJECT.md) | Core Security Hardening, Audit Log, SSH Lock/Unlock & MCP App Backend | [PROJECT.md](../pr-01-hardening-and-backend/PROJECT.md) |

## tests/**

| Project | Scope | Context |
|---|---|---|
| [pr-01-hardening-and-backend](../pr-01-hardening-and-backend/PROJECT.md) | Core Security Hardening, Audit Log, SSH Lock/Unlock & MCP App Backend | [PROJECT.md](../pr-01-hardening-and-backend/PROJECT.md) |
| [pr-02-mcp-app-ui](../pr-02-mcp-app-ui/PROJECT.md) | Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card) | [PROJECT.md](../pr-02-mcp-app-ui/PROJECT.md) |

## pyproject.toml

| Project | Scope | Context |
|---|---|---|
| [pr-01-hardening-and-backend](../pr-01-hardening-and-backend/PROJECT.md) | Core Security Hardening, Audit Log, SSH Lock/Unlock & MCP App Backend | [PROJECT.md](../pr-01-hardening-and-backend/PROJECT.md) |
| [pr-02-mcp-app-ui](../pr-02-mcp-app-ui/PROJECT.md) | Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card) | [PROJECT.md](../pr-02-mcp-app-ui/PROJECT.md) |

## .gitignore

| Project | Scope | Context |
|---|---|---|
| [pr-01-hardening-and-backend](../pr-01-hardening-and-backend/PROJECT.md) | Core Security Hardening, Audit Log, SSH Lock/Unlock & MCP App Backend | [PROJECT.md](../pr-01-hardening-and-backend/PROJECT.md) |
| [pr-02-mcp-app-ui](../pr-02-mcp-app-ui/PROJECT.md) | Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card) | [PROJECT.md](../pr-02-mcp-app-ui/PROJECT.md) |

## ui/**

| Project | Scope | Context |
|---|---|---|
| [pr-02-mcp-app-ui](../pr-02-mcp-app-ui/PROJECT.md) | Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card) | [PROJECT.md](../pr-02-mcp-app-ui/PROJECT.md) |
| [pr-04-fix-mcp-app-structured-output](../pr-04-fix-mcp-app-structured-output/PROJECT.md) | Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping | [PROJECT.md](../pr-04-fix-mcp-app-structured-output/PROJECT.md) |

## key_manager/ui_dist/**

| Project | Scope | Context |
|---|---|---|
| [pr-02-mcp-app-ui](../pr-02-mcp-app-ui/PROJECT.md) | Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card) | [PROJECT.md](../pr-02-mcp-app-ui/PROJECT.md) |
| [pr-04-fix-mcp-app-structured-output](../pr-04-fix-mcp-app-structured-output/PROJECT.md) | Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping | [PROJECT.md](../pr-04-fix-mcp-app-structured-output/PROJECT.md) |

## key_manager/ui_assets.py

| Project | Scope | Context |
|---|---|---|
| [pr-02-mcp-app-ui](../pr-02-mcp-app-ui/PROJECT.md) | Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card) | [PROJECT.md](../pr-02-mcp-app-ui/PROJECT.md) |

## plugin/**

| Project | Scope | Context |
|---|---|---|
| [pr-03-antigravity-plugin](../pr-03-antigravity-plugin/PROJECT.md) | Antigravity Plugin Packaging, Skill, Logo, Docs & Install Script | [PROJECT.md](../pr-03-antigravity-plugin/PROJECT.md) |

## scripts/**

| Project | Scope | Context |
|---|---|---|
| [pr-03-antigravity-plugin](../pr-03-antigravity-plugin/PROJECT.md) | Antigravity Plugin Packaging, Skill, Logo, Docs & Install Script | [PROJECT.md](../pr-03-antigravity-plugin/PROJECT.md) |

## README.md

| Project | Scope | Context |
|---|---|---|
| [pr-03-antigravity-plugin](../pr-03-antigravity-plugin/PROJECT.md) | Antigravity Plugin Packaging, Skill, Logo, Docs & Install Script | [PROJECT.md](../pr-03-antigravity-plugin/PROJECT.md) |

## tests/test_plugin_manifest.py

| Project | Scope | Context |
|---|---|---|
| [pr-03-antigravity-plugin](../pr-03-antigravity-plugin/PROJECT.md) | Antigravity Plugin Packaging, Skill, Logo, Docs & Install Script | [PROJECT.md](../pr-03-antigravity-plugin/PROJECT.md) |

## key_manager/server.py

| Project | Scope | Context |
|---|---|---|
| [pr-04-fix-mcp-app-structured-output](../pr-04-fix-mcp-app-structured-output/PROJECT.md) | Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping | [PROJECT.md](../pr-04-fix-mcp-app-structured-output/PROJECT.md) |

## tests/test_server.py

| Project | Scope | Context |
|---|---|---|
| [pr-04-fix-mcp-app-structured-output](../pr-04-fix-mcp-app-structured-output/PROJECT.md) | Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping | [PROJECT.md](../pr-04-fix-mcp-app-structured-output/PROJECT.md) |

## tests/test_ui_assets.py

| Project | Scope | Context |
|---|---|---|
| [pr-04-fix-mcp-app-structured-output](../pr-04-fix-mcp-app-structured-output/PROJECT.md) | Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping | [PROJECT.md](../pr-04-fix-mcp-app-structured-output/PROJECT.md) |
