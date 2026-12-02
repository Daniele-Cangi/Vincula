# SPDX-FileCopyrightText: 2026 Daniele Cangi
# SPDX-License-Identifier: GPL-3.0-or-later
"""Isolated packaged MCP stdio entrypoint (Python -I -B)."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import server

if __name__ == '__main__':
    server.local_node()
    server.mcp.run(transport='stdio')
