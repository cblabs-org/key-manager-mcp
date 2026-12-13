# Module Index

<!-- Cross-cutting domain index mapping modules/subsystems to projects. -->

| Project | Scope | Context |
|---|---|---|
| `PR-01` | `key_manager/**`, `tests/**`, `pyproject.toml`, `.gitignore` | Hardening, rate limiting, audit log, SSH lifecycle, `ui://` resources & `km_app_*` tools |
| `PR-02` | `ui/**`, `key_manager/ui_dist/**`, `key_manager/ui_assets.py`, `tests/**` | Vite single-file MCP Apps (`vault.html`, `unlock-card.html`) & CSP verification |
| `PR-03` | `plugin/**`, `scripts/**`, `README.md`, `tests/test_plugin_manifest.py` | Antigravity plugin bundle (`key-manager_vault`), `install_plugin.py` migration, docs |
| `PR-05` | `key_manager/**`, `tests/**`, `pyproject.toml`, `.gitignore` | Vault v2 Envelope Core, Policy Pinning, Private SSH Agent & Cross-Platform Base |
| `PR-06` | `key_manager/**`, `native/macos/**`, `scripts/**`, `tests/**` | macOS Touch ID + Keychain Split-Key Unlock & Sleep Lifecycle Provider |
| `PR-07` | `key_manager/**`, `tests/**`, `pyproject.toml`, `uv.lock` | FIDO2 Hardware Key (`hmac-secret` for Titan/YubiKey) & Windows Hello Unlock Providers |
| `PR-08` | `ui/**`, `key_manager/ui_dist/**`, `key_manager/cli.py`, `plugin/**`, `README.md`, `tests/**` | MCP App UI v2 (Setup, Tap-to-Unlock, Slot Manager), CLI v2 & Plugin Docs |

## key_manager/**

| Project | Scope | Context |
|---|---|---|
| [pr-01-hardening-and-backend](../pr-01-hardening-and-backend/PROJECT.md) | Core Security Hardening, Audit Log, SSH Lock/Unlock & MCP App Backend | [PROJECT.md](../pr-01-hardening-and-backend/PROJECT.md) |
| [pr-05-vault-v2-core-and-hardening](../pr-05-vault-v2-core-and-hardening/PROJECT.md) | Vault v2 Envelope Core, Policy Pinning, Private SSH Agent & Cross-Platform Base | [PROJECT.md](../pr-05-vault-v2-core-and-hardening/PROJECT.md) |
| [pr-06-macos-touchid-keychain](../pr-06-macos-touchid-keychain/PROJECT.md) | macOS Touch ID + Keychain Split-Key Unlock & Sleep Lifecycle Provider | [PROJECT.md](../pr-06-macos-touchid-keychain/PROJECT.md) |
| [pr-07-fido2-and-windows-hello](../pr-07-fido2-and-windows-hello/PROJECT.md) | FIDO2 Hardware Key (hmac-secret for Titan/YubiKey) & Windows Hello Unlock Providers | [PROJECT.md](../pr-07-fido2-and-windows-hello/PROJECT.md) |

## tests/**

| Project | Scope | Context |
|---|---|---|
| [pr-01-hardening-and-backend](../pr-01-hardening-and-backend/PROJECT.md) | Core Security Hardening, Audit Log, SSH Lock/Unlock & MCP App Backend | [PROJECT.md](../pr-01-hardening-and-backend/PROJECT.md) |
| [pr-02-mcp-app-ui](../pr-02-mcp-app-ui/PROJECT.md) | Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card) | [PROJECT.md](../pr-02-mcp-app-ui/PROJECT.md) |
| [pr-05-vault-v2-core-and-hardening](../pr-05-vault-v2-core-and-hardening/PROJECT.md) | Vault v2 Envelope Core, Policy Pinning, Private SSH Agent & Cross-Platform Base | [PROJECT.md](../pr-05-vault-v2-core-and-hardening/PROJECT.md) |
| [pr-06-macos-touchid-keychain](../pr-06-macos-touchid-keychain/PROJECT.md) | macOS Touch ID + Keychain Split-Key Unlock & Sleep Lifecycle Provider | [PROJECT.md](../pr-06-macos-touchid-keychain/PROJECT.md) |
| [pr-07-fido2-and-windows-hello](../pr-07-fido2-and-windows-hello/PROJECT.md) | FIDO2 Hardware Key (hmac-secret for Titan/YubiKey) & Windows Hello Unlock Providers | [PROJECT.md](../pr-07-fido2-and-windows-hello/PROJECT.md) |
| [pr-08-ui-and-cli-v2](../pr-08-ui-and-cli-v2/PROJECT.md) | MCP App UI v2 (Setup, Tap-to-Unlock, Slot Manager), CLI v2 & Plugin Docs | [PROJECT.md](../pr-08-ui-and-cli-v2/PROJECT.md) |

## pyproject.toml

| Project | Scope | Context |
|---|---|---|
| [pr-01-hardening-and-backend](../pr-01-hardening-and-backend/PROJECT.md) | Core Security Hardening, Audit Log, SSH Lock/Unlock & MCP App Backend | [PROJECT.md](../pr-01-hardening-and-backend/PROJECT.md) |
| [pr-02-mcp-app-ui](../pr-02-mcp-app-ui/PROJECT.md) | Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card) | [PROJECT.md](../pr-02-mcp-app-ui/PROJECT.md) |
| [pr-05-vault-v2-core-and-hardening](../pr-05-vault-v2-core-and-hardening/PROJECT.md) | Vault v2 Envelope Core, Policy Pinning, Private SSH Agent & Cross-Platform Base | [PROJECT.md](../pr-05-vault-v2-core-and-hardening/PROJECT.md) |
| [pr-06-macos-touchid-keychain](../pr-06-macos-touchid-keychain/PROJECT.md) | macOS Touch ID + Keychain Split-Key Unlock & Sleep Lifecycle Provider | [PROJECT.md](../pr-06-macos-touchid-keychain/PROJECT.md) |
| [pr-07-fido2-and-windows-hello](../pr-07-fido2-and-windows-hello/PROJECT.md) | FIDO2 Hardware Key (hmac-secret for Titan/YubiKey) & Windows Hello Unlock Providers | [PROJECT.md](../pr-07-fido2-and-windows-hello/PROJECT.md) |

## .gitignore

| Project | Scope | Context |
|---|---|---|
| [pr-01-hardening-and-backend](../pr-01-hardening-and-backend/PROJECT.md) | Core Security Hardening, Audit Log, SSH Lock/Unlock & MCP App Backend | [PROJECT.md](../pr-01-hardening-and-backend/PROJECT.md) |
| [pr-02-mcp-app-ui](../pr-02-mcp-app-ui/PROJECT.md) | Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card) | [PROJECT.md](../pr-02-mcp-app-ui/PROJECT.md) |
| [pr-05-vault-v2-core-and-hardening](../pr-05-vault-v2-core-and-hardening/PROJECT.md) | Vault v2 Envelope Core, Policy Pinning, Private SSH Agent & Cross-Platform Base | [PROJECT.md](../pr-05-vault-v2-core-and-hardening/PROJECT.md) |
| [pr-06-macos-touchid-keychain](../pr-06-macos-touchid-keychain/PROJECT.md) | macOS Touch ID + Keychain Split-Key Unlock & Sleep Lifecycle Provider | [PROJECT.md](../pr-06-macos-touchid-keychain/PROJECT.md) |

## ui/**

| Project | Scope | Context |
|---|---|---|
| [pr-02-mcp-app-ui](../pr-02-mcp-app-ui/PROJECT.md) | Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card) | [PROJECT.md](../pr-02-mcp-app-ui/PROJECT.md) |
| [pr-04-fix-mcp-app-structured-output](../pr-04-fix-mcp-app-structured-output/PROJECT.md) | Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping | [PROJECT.md](../pr-04-fix-mcp-app-structured-output/PROJECT.md) |
| [pr-08-ui-and-cli-v2](../pr-08-ui-and-cli-v2/PROJECT.md) | MCP App UI v2 (Setup, Tap-to-Unlock, Slot Manager), CLI v2 & Plugin Docs | [PROJECT.md](../pr-08-ui-and-cli-v2/PROJECT.md) |
| [pr-09-one-click-unlock-ux](../pr-09-one-click-unlock-ux/PROJECT.md) | One-Click Least-Friction Unlock UX (Google Auth Pattern & Tap State Fix) | [PROJECT.md](../pr-09-one-click-unlock-ux/PROJECT.md) |
| [pr-10-compact-unlock-cards-and-ui-polish](../pr-10-compact-unlock-cards-and-ui-polish/PROJECT.md) | Compact Unlock-Ready Cards, [hidden] CSS Fix & Read-Only Manifest Modal | [PROJECT.md](../pr-10-compact-unlock-cards-and-ui-polish/PROJECT.md) |

## key_manager/ui_dist/**

| Project | Scope | Context |
|---|---|---|
| [pr-02-mcp-app-ui](../pr-02-mcp-app-ui/PROJECT.md) | Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card) | [PROJECT.md](../pr-02-mcp-app-ui/PROJECT.md) |
| [pr-04-fix-mcp-app-structured-output](../pr-04-fix-mcp-app-structured-output/PROJECT.md) | Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping | [PROJECT.md](../pr-04-fix-mcp-app-structured-output/PROJECT.md) |
| [pr-08-ui-and-cli-v2](../pr-08-ui-and-cli-v2/PROJECT.md) | MCP App UI v2 (Setup, Tap-to-Unlock, Slot Manager), CLI v2 & Plugin Docs | [PROJECT.md](../pr-08-ui-and-cli-v2/PROJECT.md) |
| [pr-09-one-click-unlock-ux](../pr-09-one-click-unlock-ux/PROJECT.md) | One-Click Least-Friction Unlock UX (Google Auth Pattern & Tap State Fix) | [PROJECT.md](../pr-09-one-click-unlock-ux/PROJECT.md) |
| [pr-10-compact-unlock-cards-and-ui-polish](../pr-10-compact-unlock-cards-and-ui-polish/PROJECT.md) | Compact Unlock-Ready Cards, [hidden] CSS Fix & Read-Only Manifest Modal | [PROJECT.md](../pr-10-compact-unlock-cards-and-ui-polish/PROJECT.md) |

## key_manager/ui_assets.py

| Project | Scope | Context |
|---|---|---|
| [pr-02-mcp-app-ui](../pr-02-mcp-app-ui/PROJECT.md) | Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card) | [PROJECT.md](../pr-02-mcp-app-ui/PROJECT.md) |

## plugin/**

| Project | Scope | Context |
|---|---|---|
| [pr-03-antigravity-plugin](../pr-03-antigravity-plugin/PROJECT.md) | Antigravity Plugin Packaging, Skill, Logo, Docs & Install Script | [PROJECT.md](../pr-03-antigravity-plugin/PROJECT.md) |
| [pr-08-ui-and-cli-v2](../pr-08-ui-and-cli-v2/PROJECT.md) | MCP App UI v2 (Setup, Tap-to-Unlock, Slot Manager), CLI v2 & Plugin Docs | [PROJECT.md](../pr-08-ui-and-cli-v2/PROJECT.md) |

## scripts/**

| Project | Scope | Context |
|---|---|---|
| [pr-03-antigravity-plugin](../pr-03-antigravity-plugin/PROJECT.md) | Antigravity Plugin Packaging, Skill, Logo, Docs & Install Script | [PROJECT.md](../pr-03-antigravity-plugin/PROJECT.md) |
| [pr-06-macos-touchid-keychain](../pr-06-macos-touchid-keychain/PROJECT.md) | macOS Touch ID + Keychain Split-Key Unlock & Sleep Lifecycle Provider | [PROJECT.md](../pr-06-macos-touchid-keychain/PROJECT.md) |
| [pr-08-ui-and-cli-v2](../pr-08-ui-and-cli-v2/PROJECT.md) | MCP App UI v2 (Setup, Tap-to-Unlock, Slot Manager), CLI v2 & Plugin Docs | [PROJECT.md](../pr-08-ui-and-cli-v2/PROJECT.md) |

## README.md

| Project | Scope | Context |
|---|---|---|
| [pr-03-antigravity-plugin](../pr-03-antigravity-plugin/PROJECT.md) | Antigravity Plugin Packaging, Skill, Logo, Docs & Install Script | [PROJECT.md](../pr-03-antigravity-plugin/PROJECT.md) |
| [pr-08-ui-and-cli-v2](../pr-08-ui-and-cli-v2/PROJECT.md) | MCP App UI v2 (Setup, Tap-to-Unlock, Slot Manager), CLI v2 & Plugin Docs | [PROJECT.md](../pr-08-ui-and-cli-v2/PROJECT.md) |

## tests/test_plugin_manifest.py

| Project | Scope | Context |
|---|---|---|
| [pr-03-antigravity-plugin](../pr-03-antigravity-plugin/PROJECT.md) | Antigravity Plugin Packaging, Skill, Logo, Docs & Install Script | [PROJECT.md](../pr-03-antigravity-plugin/PROJECT.md) |

## key_manager/server.py

| Project | Scope | Context |
|---|---|---|
| [pr-04-fix-mcp-app-structured-output](../pr-04-fix-mcp-app-structured-output/PROJECT.md) | Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping | [PROJECT.md](../pr-04-fix-mcp-app-structured-output/PROJECT.md) |
| [pr-08-ui-and-cli-v2](../pr-08-ui-and-cli-v2/PROJECT.md) | MCP App UI v2 (Setup, Tap-to-Unlock, Slot Manager), CLI v2 & Plugin Docs | [PROJECT.md](../pr-08-ui-and-cli-v2/PROJECT.md) |
| [pr-10-compact-unlock-cards-and-ui-polish](../pr-10-compact-unlock-cards-and-ui-polish/PROJECT.md) | Compact Unlock-Ready Cards, [hidden] CSS Fix & Read-Only Manifest Modal | [PROJECT.md](../pr-10-compact-unlock-cards-and-ui-polish/PROJECT.md) |

## tests/test_server.py

| Project | Scope | Context |
|---|---|---|
| [pr-04-fix-mcp-app-structured-output](../pr-04-fix-mcp-app-structured-output/PROJECT.md) | Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping | [PROJECT.md](../pr-04-fix-mcp-app-structured-output/PROJECT.md) |
| [pr-10-compact-unlock-cards-and-ui-polish](../pr-10-compact-unlock-cards-and-ui-polish/PROJECT.md) | Compact Unlock-Ready Cards, [hidden] CSS Fix & Read-Only Manifest Modal | [PROJECT.md](../pr-10-compact-unlock-cards-and-ui-polish/PROJECT.md) |

## tests/test_ui_assets.py

| Project | Scope | Context |
|---|---|---|
| [pr-04-fix-mcp-app-structured-output](../pr-04-fix-mcp-app-structured-output/PROJECT.md) | Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping | [PROJECT.md](../pr-04-fix-mcp-app-structured-output/PROJECT.md) |
| [pr-09-one-click-unlock-ux](../pr-09-one-click-unlock-ux/PROJECT.md) | One-Click Least-Friction Unlock UX (Google Auth Pattern & Tap State Fix) | [PROJECT.md](../pr-09-one-click-unlock-ux/PROJECT.md) |
| [pr-10-compact-unlock-cards-and-ui-polish](../pr-10-compact-unlock-cards-and-ui-polish/PROJECT.md) | Compact Unlock-Ready Cards, [hidden] CSS Fix & Read-Only Manifest Modal | [PROJECT.md](../pr-10-compact-unlock-cards-and-ui-polish/PROJECT.md) |

## native/macos/**

| Project | Scope | Context |
|---|---|---|
| [pr-06-macos-touchid-keychain](../pr-06-macos-touchid-keychain/PROJECT.md) | macOS Touch ID + Keychain Split-Key Unlock & Sleep Lifecycle Provider | [PROJECT.md](../pr-06-macos-touchid-keychain/PROJECT.md) |

## uv.lock

| Project | Scope | Context |
|---|---|---|
| [pr-07-fido2-and-windows-hello](../pr-07-fido2-and-windows-hello/PROJECT.md) | FIDO2 Hardware Key (hmac-secret for Titan/YubiKey) & Windows Hello Unlock Providers | [PROJECT.md](../pr-07-fido2-and-windows-hello/PROJECT.md) |

## key_manager/cli.py

| Project | Scope | Context |
|---|---|---|
| [pr-08-ui-and-cli-v2](../pr-08-ui-and-cli-v2/PROJECT.md) | MCP App UI v2 (Setup, Tap-to-Unlock, Slot Manager), CLI v2 & Plugin Docs | [PROJECT.md](../pr-08-ui-and-cli-v2/PROJECT.md) |

## ui/src/vault/main.ts

| Project | Scope | Context |
|---|---|---|
| [pr-11-rename-activity-log](../pr-11-rename-activity-log/PROJECT.md) | Rename UI Audit Log Tab to Activity Log (Session-Scoped) | [PROJECT.md](../pr-11-rename-activity-log/PROJECT.md) |

## ui/src/vault/audit-table.ts

| Project | Scope | Context |
|---|---|---|
| [pr-11-rename-activity-log](../pr-11-rename-activity-log/PROJECT.md) | Rename UI Audit Log Tab to Activity Log (Session-Scoped) | [PROJECT.md](../pr-11-rename-activity-log/PROJECT.md) |

## key_manager/ui_dist/vault.html

| Project | Scope | Context |
|---|---|---|
| [pr-11-rename-activity-log](../pr-11-rename-activity-log/PROJECT.md) | Rename UI Audit Log Tab to Activity Log (Session-Scoped) | [PROJECT.md](../pr-11-rename-activity-log/PROJECT.md) |
