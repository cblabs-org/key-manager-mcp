"""Key Manager MCP (c) 2026 CB Labs
https://github.com/matthewmcneill/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: key_manager/ui_assets.py

UI asset resolution for Key Manager MCP Apps, loading single-file HTML bundles
from ``KEY_MANAGER_UI_DIR`` or packaged ``key_manager/ui_dist/`` with a
zero-network diagnostic fallback when bundles are absent.

Exported API Summary:
  - VAULT_UI_URI, UNLOCK_CARD_UI_URI, UI_ASSET_FILENAMES: Canonical ``ui://`` URIs and asset names.
  - load_ui_html, list_ui_assets: Safe asset loader and diagnostics helpers.
"""

from __future__ import annotations

import html
import importlib.resources
import os
from pathlib import Path

VAULT_RESOURCE_URI = "ui://key-manager/vault.html"
UNLOCK_CARD_RESOURCE_URI = "ui://key-manager/unlock-card.html"
UI_MIME_TYPE = "text/html;profile=mcp-app"
ALLOWED_UI_FILES = frozenset({"vault.html", "unlock-card.html"})


def _is_safe_filename(filename: str) -> bool:
    """Return True if *filename* is an allowlisted single-component UI bundle name."""
    return (
        isinstance(filename, str)
        and bool(filename)
        and filename in ALLOWED_UI_FILES
        and filename not in (".", "..")
        and "/" not in filename
        and "\\" not in filename
        and Path(filename).name == filename
    )


def _fallback_html(filename: str) -> str:
    """Return a clean, zero-network diagnostic fallback HTML document."""
    safe_name = html.escape(str(filename), quote=True)
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Key Manager — UI Bundle Unavailable</title>
  <style>
    :root {{
      color-scheme: light dark;
      font-family: var(--font-sans, system-ui, -apple-system, sans-serif);
    }}
    body {{
      margin: 0;
      padding: 20px;
      background: var(--color-background-primary, #ffffff);
      color: var(--color-text-primary, #1f2328);
    }}
    .card {{
      max-width: 560px;
      padding: 16px 20px;
      border-radius: 10px;
      background: var(--color-background-secondary, #f6f8fa);
      border: 1px solid var(--color-border-primary, #d0d7de);
    }}
    h1 {{
      margin: 0 0 8px;
      font-size: 16px;
      font-weight: 600;
    }}
    p {{
      margin: 8px 0 0;
      font-size: 13px;
      line-height: 1.5;
      color: var(--color-text-secondary, #57606a);
    }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 12px;
      padding: 1px 5px;
      border-radius: 4px;
      background: var(--color-background-tertiary, #eaeef2);
      color: var(--color-text-primary, #1f2328);
    }}
  </style>
</head>
<body>
  <main class="card">
    <h1>Key Manager MCP App</h1>
    <p>
      Requested UI bundle <code>{safe_name}</code> is not available because the
      PR-02 Vite UI bundle has not been built yet.
    </p>
    <p>
      Use the <code>key-manager</code> CLI in your terminal, or set
      <code>KEY_MANAGER_UI_DIR</code> to a built bundle directory.
    </p>
  </main>
</body>
</html>
"""


def load_ui_html(filename: str) -> str:
    """Load an MCP App HTML bundle by filename using the canonical lookup order.

    Resolution order:
    1. ``KEY_MANAGER_UI_DIR/<filename>`` if ``KEY_MANAGER_UI_DIR`` is set and file exists.
    2. Packaged ``key_manager/ui_dist/<filename>`` via ``importlib.resources``.
    3. Clean self-contained diagnostic fallback HTML.
    """
    if _is_safe_filename(filename):
        env_dir = os.environ.get("KEY_MANAGER_UI_DIR", "").strip()
        if env_dir:
            candidate = Path(env_dir).expanduser() / filename
            if candidate.is_file():
                return candidate.read_text(encoding="utf-8")

        try:
            resource = importlib.resources.files("key_manager").joinpath(
                "ui_dist", filename
            )
            if resource.is_file():
                return resource.read_text(encoding="utf-8")
        except (FileNotFoundError, ModuleNotFoundError, TypeError, OSError):
            pass

    return _fallback_html(filename)
