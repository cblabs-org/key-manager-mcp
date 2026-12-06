# Module Index

<!-- Cross-cutting domain index mapping modules/subsystems to projects. -->

| Project | Scope | Context |
|---|---|---|
| `PR-01` | `key_manager/**`, `tests/**`, `pyproject.toml`, `.gitignore` | Hardening, rate limiting, audit log, SSH lifecycle, `ui://` resources & `km_app_*` tools |
| `PR-02` | `ui/**`, `key_manager/ui_dist/**`, `key_manager/ui_assets.py`, `tests/**` | Vite single-file MCP Apps (`vault.html`, `unlock-card.html`) & CSP verification |
| `PR-03` | `plugin/**`, `scripts/**`, `README.md`, `tests/test_plugin_manifest.py` | Antigravity plugin bundle (`key-manager_vault`), `install_plugin.py` migration, docs |
