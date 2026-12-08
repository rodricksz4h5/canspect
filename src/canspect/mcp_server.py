"""MCP server exposing the canspect tools over stdio.

Run ``uvx canspect-mcp`` (or ``python -m canspect.mcp_server`` with ``canspect[mcp]``) from any MCP
client: Claude Code, Claude Desktop, Cursor, VS Code, Codex, Hermes and others.
"""

from __future__ import annotations

import asyncio
import json
from typing import Any, Dict, List, Optional, Union

from . import __version__, tools
from .paths import CanSpectError

try:
    from mcp.server.mcpserver import MCPServer
    from mcp.server.mcpserver.exceptions import ToolError
    from mcp.types import ToolAnnotations
except ImportError as exc:  # pragma: no cover - depends on the optional extra
    raise SystemExit("canspect-mcp needs the MCP SDK 2.x: pip install canspect-mcp") from exc

Ref = Union[str, int]


def _run(name: str, args: Dict[str, Any]) -> str:
    """Run a tool; a request it cannot serve becomes an MCP tool error (isError) with the reason."""
    try:
        return json.dumps(tools.call(name, {k: v for k, v in args.items() if v is not None}), allow_nan=False)
    except CanSpectError as exc:
        raise ToolError(str(exc)) from None


def build() -> "MCPServer":
    server = MCPServer(
        name="canspect", version=__version__,
        instructions=("Inspect CAN bus logs (candump, Vector ASC, BLF) with or without a DBC. Call can_info "
                      "first for the IDs and messages on the bus, then can_stats for exact statistics and "
                      "can_decode for signal values over time."),
    )
    ro = ToolAnnotations(read_only_hint=True, destructive_hint=False, idempotent_hint=True,
                         open_world_hint=False)
    # writes a file, and with overwrite=true replaces one
    rw = ToolAnnotations(read_only_hint=False, destructive_hint=True, idempotent_hint=True,
                         open_world_hint=False)

    @server.tool(name="can_info", description=tools.INFO["description"], annotations=ro)
    async def can_info(path: str, dbc: Optional[str] = None, channel: Optional[str] = None,
                       start_s: Optional[float] = None, stop_s: Optional[float] = None,
                       bitrate: Optional[int] = None, offset: int = 0, limit: int = 100) -> str:
        return await asyncio.to_thread(_run, "can_info", dict(
            path=path, dbc=dbc, channel=channel, start_s=start_s, stop_s=stop_s, bitrate=bitrate,
            offset=offset, limit=limit))

    @server.tool(name="can_decode", description=tools.DECODE["description"], annotations=ro)
    async def can_decode(path: str, dbc: str, message: Ref, signals: Optional[List[str]] = None,
                         channel: Optional[str] = None, start_s: Optional[float] = None,
                         stop_s: Optional[float] = None, max_points: int = 500, mode: str = "minmax") -> str:
        return await asyncio.to_thread(_run, "can_decode", dict(
            path=path, dbc=dbc, message=message, signals=signals, channel=channel, start_s=start_s,
            stop_s=stop_s, max_points=max_points, mode=mode))

    @server.tool(name="can_stats", description=tools.STATS["description"], annotations=ro)
    async def can_stats(path: str, dbc: str, messages: Optional[List[Ref]] = None,
                        channel: Optional[str] = None, start_s: Optional[float] = None,
                        stop_s: Optional[float] = None, offset: int = 0, limit: int = 20) -> str:
        return await asyncio.to_thread(_run, "can_stats", dict(
            path=path, dbc=dbc, messages=messages, channel=channel, start_s=start_s, stop_s=stop_s,
            offset=offset, limit=limit))

    @server.tool(name="can_export", description=tools.EXPORT["description"], annotations=rw)
    async def can_export(path: str, out: str, dbc: Optional[str] = None, message: Optional[Ref] = None,
                         signals: Optional[List[str]] = None, ids: Optional[List[Ref]] = None,
                         channel: Optional[str] = None, start_s: Optional[float] = None,
                         stop_s: Optional[float] = None, max_rows: int = 1_000_000,
                         overwrite: bool = False) -> str:
        return await asyncio.to_thread(_run, "can_export", dict(
            path=path, out=out, dbc=dbc, message=message, signals=signals, ids=ids, channel=channel,
            start_s=start_s, stop_s=stop_s, max_rows=max_rows, overwrite=overwrite))

    return server


def main() -> None:
    build().run("stdio")


if __name__ == "__main__":
    main()
