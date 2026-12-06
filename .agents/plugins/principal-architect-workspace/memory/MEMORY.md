# Principal Architect Memory

<!-- Last updated: 2026-12-06 -->
<!-- memory_mode: builtin -->

## Active Programs

| Program | Plan | Status |
|---|---|---|
| `prog-mcp-apps` | [PROGRAM.md](../programme-mcp-apps/PROGRAM.md) | `ACTIVE` (Chartered PR-01..PR-03) |

## Active Projects

| Project | Status | Modules | Context |
|---|---|---|---|
| `PR-01` (`pr-01-hardening-and-backend`) | `PLANNED` | `key_manager/**`, `tests/**`, `pyproject.toml`, `.gitignore` | Security hardening, AuditLog, SSH lock/unlock, MCP App backend (`WO-01.1`–`WO-01.4`) |
| `PR-02` (`pr-02-mcp-app-ui`) | `PLANNED` | `ui/**`, `key_manager/ui_dist/**`, `key_manager/ui_assets.py`, `tests/**`, `pyproject.toml`, `.gitignore` | Single-file Vite UI bundles `vault.html` & `unlock-card.html` (`WO-02.1`–`WO-02.4`) |
| `PR-03` (`pr-03-antigravity-plugin`) | `PLANNED` | `plugin/**`, `scripts/**`, `README.md`, `tests/test_plugin_manifest.py` | Antigravity plugin bundle, installer/migration script, docs (`WO-03.1`–`WO-03.3`) |

## Recently Completed (last 5)

| Project | Completed | Modules | Key Outcome |
|---|---|---|---|
| [pr-03-antigravity-plugin](../pr-03-antigravity-plugin/PROJECT.md) | 2026-12-06 | plugin/**, scripts/**, README.md, tests/test_plugin_manifest.py | Antigravity Plugin Packaging, Skill, Logo, Docs & Install Script |
| [pr-02-mcp-app-ui](../pr-02-mcp-app-ui/PROJECT.md) | 2026-12-06 | ui/**, key_manager/ui_dist/**, key_manager/ui_assets.py, tests/**, pyproject.toml, .gitignore | Interactive MCP App UI Bundles (Vault Dashboard & Inline Unlock Card) |
| [pr-01-hardening-and-backend](../pr-01-hardening-and-backend/PROJECT.md) | 2026-12-06 | key_manager/**, tests/**, pyproject.toml, .gitignore | Core Security Hardening, Audit Log, SSH Lock/Unlock & MCP App Backend |

## Older Projects

Refer to [PROJECT_INDEX.md](PROJECT_INDEX.md) and [MODULE_INDEX.md](MODULE_INDEX.md).
