# Principal Architect Memory

<!-- Last updated: 2026-12-07 -->
<!-- memory_mode: builtin -->

## Active Programs

| Program | Plan | Status |
|---|---|---|
| `prog-vault-v2-system-auth` | [PROGRAM.md](../programme-vault-v2-system-auth/PROGRAM.md) | `ACTIVE` |

## Active Projects

| Project | Status | Modules | Context |
|---|---|---|---|
| [pr-05-vault-v2-core-and-hardening](../pr-05-vault-v2-core-and-hardening/PROJECT.md) | `APPROVED` | `key_manager/**`, `tests/**`, `pyproject.toml`, `.gitignore` | Vault v2 Envelope Core, Policy Pinning, Private SSH Agent & Cross-Platform Base |
| [pr-06-macos-touchid-keychain](../pr-06-macos-touchid-keychain/PROJECT.md) | `APPROVED` | `key_manager/**`, `native/macos/**`, `scripts/**`, `tests/**`, `pyproject.toml`, `.gitignore` | macOS Touch ID + Keychain Split-Key Unlock & Sleep Lifecycle Provider |
| [pr-07-fido2-and-windows-hello](../pr-07-fido2-and-windows-hello/PROJECT.md) | `APPROVED` | `key_manager/**`, `tests/**`, `pyproject.toml`, `uv.lock` | FIDO2 Hardware Key (hmac-secret for Titan/YubiKey) & Windows Hello Unlock Providers |
| [pr-08-ui-and-cli-v2](../pr-08-ui-and-cli-v2/PROJECT.md) | `APPROVED` | `ui/**`, `key_manager/ui_dist/**`, `key_manager/cli.py`, `key_manager/server.py`, `plugin/**`, `scripts/**`, `README.md`, `tests/**` | MCP App UI v2 (Setup, Tap-to-Unlock, Slot Manager), CLI v2 & Plugin Docs |

## Recently Completed (last 5)

| Project | Completed | Modules | Key Outcome |
|---|---|---|---|
| [pr-04-fix-mcp-app-structured-output](../pr-04-fix-mcp-app-structured-output/PROJECT.md) | 2026-12-06 | key_manager/server.py, ui/**, key_manager/ui_dist/**, tests/test_server.py, tests/test_ui_assets.py | Fix km_app_* structured_output Envelope Wrapping & Client Unwrapping |
| [pr-03-antigravity-plugin](../pr-03-antigravity-plugin/PROJECT.md) | 2026-12-06 | plugin/**, scripts/**, README.md, tests/test_plugin_manifest.py | Antigravity Plugin Packaging, Skill, Logo, Docs & Install Script |
| [pr-02-mcp-app-ui](../pr-02-mcp-app-ui/PROJECT.md) | 2026-12-06 | ui/**, key_manager/ui_dist/**, key_manager/ui_assets.py, tests/**, pyproject.toml, .gitignore | Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card) |
| [pr-01-hardening-and-backend](../pr-01-hardening-and-backend/PROJECT.md) | 2026-12-06 | key_manager/**, tests/**, pyproject.toml, .gitignore | Core Security Hardening, Audit Log, SSH Lock/Unlock & MCP App Backend |

## Older Projects

Refer to [PROJECT_INDEX.md](PROJECT_INDEX.md) and [MODULE_INDEX.md](MODULE_INDEX.md).
