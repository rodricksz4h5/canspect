# canspect-mcp

The MCP server of [canspect](https://github.com/rodricksz4h5/canspect): four tools that let an
AI agent inspect CAN bus logs (candump `-l`, Vector ASC, Vector BLF), with or without a DBC.

- `can_info`: channels, error frames and every CAN ID with its rate, period, jitter and gaps;
  with a DBC, message names, DBC messages missing from the log and IDs the DBC does not know.
- `can_stats`: exact statistics over every frame: gaps against the DBC cycle time, frames that
  do not decode, and per signal min and max with their times, mean, std, changes, stuck runs,
  values outside the DBC range and enum counts.
- `can_decode`: a message's signals over time, reduced to a bounded number of points so spikes
  stay visible.
- `can_export`: decoded signals or raw frames to a new CSV file.

It reads files only: it never opens a CAN interface and never sends frames.

This package contains no code of its own; it installs `canspect` with the MCP SDK and
provides the `canspect-mcp` command.

```console
claude mcp add canspect -- uvx canspect-mcp
```

Or in a client's JSON configuration:

```json
{"mcpServers": {"canspect": {"command": "uvx", "args": ["canspect-mcp"]}}}
```

Documentation: https://github.com/rodricksz4h5/canspect

<!-- mcp-name: io.github.rodricksz4h5/canspect -->
