"""canspect plugin: inspect CAN bus logs with or without a DBC.

Registers three read-only tools (``can_info``, ``can_decode``, ``can_stats``) and
``can_export``, which writes only the CSV file it is given. The work is the
canspect package's; this plugin adds Hermes' read and write denylists.
"""

from __future__ import annotations

from . import canspect_tools as _t


def register(ctx) -> None:
    """Called once by the plugin loader."""
    for schema in _t.SCHEMAS:
        ctx.register_tool(name=schema["name"], toolset="canspect", schema=schema,
                          handler=_t.handler(schema["name"]))
