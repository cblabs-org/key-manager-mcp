"""Allow running key-manager MCP server as: python -m key_manager.server"""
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
