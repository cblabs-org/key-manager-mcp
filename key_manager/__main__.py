"""Key Manager MCP (c) 2026 CB Labs
https://github.com/matthewmcneill/key-manager-mcp
SPDX-License-Identifier: Apache-2.0
Module: key_manager/__main__.py

Module execution entrypoint allowing ``python -m key_manager`` / ``key_manager.server``
startup with logging configuration, lifecycle startup, and shutdown cleanup.

Exported API Summary:
  - Script entrypoint initializing ``_startup``, registering ``_shutdown``, and calling ``mcp.run()``.
"""
from key_manager.server import _startup, _shutdown, mcp

import atexit
import logging

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
)

_startup()
atexit.register(_shutdown)
mcp.run()
