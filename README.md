# canspect

Inspect CAN bus logs from the command line or from an AI agent over MCP. canspect reads
candump (`candump -l`), Vector ASC and Vector BLF logs, decodes them with a DBC, and
returns compact JSON: what is on the bus, the timing of every message, exact statistics of
every signal, and bounded slices of a signal over time. It can also write frames or decoded
signals to CSV. It reads files only: it never opens a CAN interface and never sends a frame.

A language model cannot read a 400 MB log, and given a preview it will guess. canspect
streams the whole file and says where things happen. For example, a capture from the
[ROAD dataset](#how-it-is-tested) in which an attacker injected frames that set the
engine-coolant gauge to its maximum:

```console
$ canspect stats coolant.log --dbc road.dbc --messages MSG_0x4e7
```
```json
{
  "name": "MSG_0x4e7", "id": "0x4E7", "channel": "can0", "frames": 302,
  "period_ms": {"mean": 85.715, "min": 2.062, "max": 101.986, "std": 27.199},
  "signals": [
    {"name": "Unknown_1", "count": 302,
     "min": {"value": 137, "t": 0.068144}, "max": {"value": 255, "t": 19.979078},
     "changes": 86,
     "longest_constant_run": {"value": 137, "frames": 200, "from_t": 0.068144, "to_t": 19.968341}}
  ]
}
```
(Output shortened.) The signal sat at 137 for 20 seconds, then reached 255 at 19.979078 s,
the moment the dataset's labels give for the start of the injection; the 2 ms minimum
period of a message that normally comes every 100 ms shows the extra frames.

## Tools

| Tool | What it returns |
|---|---|
| `can_info` | Frame counts (data, remote, error, CAN FD), each channel with its bus load (when `bitrate` is given), and every CAN ID per channel: frames, period, jitter, rate, gaps, DLC. With a DBC: message names and cycle times, DBC messages missing from the log, and IDs the DBC does not know. Paged. |
| `can_stats` | Over every frame of DBC messages, one entry per message and channel. **Timing:** period, jitter and gaps against the DBC cycle time (or the usual period), frames with an unexpected length or that do not decode, and why. **Per signal:** min and max with the time they occur, mean, standard deviation, number of changes, the longest run of one value (a stuck signal), values outside the DBC range with the first and the worst, and counts per value label. Paged. |
| `can_decode` | One message's signals as `[t, value]` points, at most `max_points` per signal (default 500, fewer when many signals are asked for). Longer windows are reduced to the lowest and highest value of each bucket, so spikes survive (`minmax`), or to every k-th value (`decimate`). Value labels come with the numbers. |
| `can_export` | Decoded signals of one message (a column per signal, plus a label column for signals with value labels) or raw frames (time, channel, ID, flags, DLC, data) to a new `.csv` or `.tsv` file. |

Every tool takes `channel`, `start_s` and `stop_s`. Times are seconds from the log's first
frame (`t`); `start_time` gives that frame's wall-clock time when the log records one. A
message seen on more than one channel (forwarded by a gateway, say) is reported per
channel, and `can_decode` asks which channel to use, so values from two buses are never
mixed. A `channel` the log does not have is an error that lists the channels it does have.

## Install

```console
pip install canspect            # CLI and Python API
pip install canspect-mcp        # plus the MCP server (the canspect-mcp command)
```

Python 3.10 or newer. Dependencies: [cantools](https://github.com/cantools/cantools) (MIT)
for DBC files and [python-can](https://github.com/hardbyte/python-can) (LGPL-3.0) for ASC
files. candump and BLF files are read by canspect itself.

### Claude Code, Cursor and other MCP clients

```console
claude mcp add canspect -- uvx canspect-mcp
```

The first `uvx` launch downloads the server and its dependencies, which can take longer
than a client's startup timeout (30 seconds in Claude Code). If the server does not connect
the first time, start it again, or install it once so it starts at once:

```console
uv tool install canspect-mcp
claude mcp add canspect -- canspect-mcp
```

Or in a client's JSON configuration:

```json
{"mcpServers": {"canspect": {"command": "uvx", "args": ["canspect-mcp"]}}}
```

The three reading tools are marked read-only; `can_export` is marked as writing.

### Hermes Agent

The `hermes/` folder is a Hermes plugin with the same four tools. It applies Hermes' read
denylist to every file it reads (the log, the DBC, and the file a link leads to) and Hermes'
write denylist to every export.

### Python

```python
import canspect
canspect.info("drive.log", dbc="car.dbc", bitrate=500_000)
canspect.stats("drive.blf", "car.dbc", messages=["EngineData"], channel="1")
canspect.decode("drive.asc", "car.dbc", "EngineData", signals=["RPM"], max_points=1000)
canspect.export_csv("drive.log", "engine.csv", dbc="car.dbc", message="EngineData")
```

## What it handles

- **candump** `-l` logs: 11- and 29-bit IDs, remote frames, CAN FD (`##`), error frames,
  and classic frames with a DLC above 8 (`_9` to `_F`). CAN XL lines are counted as
  unreadable.
- **Vector BLF**: compressed and uncompressed files, CAN and CAN FD message objects (types
  1, 86, 100, 101) and error frames (types 2 and 73). Other objects are skipped. A file cut
  off by a crash is read up to the cut and marked `incomplete`.
- **Vector ASC**, read with python-can, in the Windows code page Vector tools write.
- **DBC** through cantools: multiplexed messages, value tables, float signals and cycle
  times (`GenMsgCycleTime`). Some DBCs, several in commaai/opendbc among them, give 29-bit
  IDs without the extended flag, which cantools refuses; canspect reads those IDs as 29-bit
  and says so in `dbc_note`.
- Channels: interface names for candump (`can0`), 1-based channel numbers for ASC and BLF,
  as Vector tools show them.
- `dlc` is the DLC code on the wire (0 to 15), so a 12-byte CAN FD frame has DLC 9.

A line that is not a frame is counted, with its line number and the reason (for example
`11-bit ID above 0x7FF`), and never echoed: a file that is not a CAN log is not quoted back.
A file that is not a DBC is reported by line and column only.

## Limits

Every result is size-capped: 100 IDs per `can_info` page (up to 1000), 20 messages per
`can_stats` page (up to 200), 64 signals and 5000 points per signal per decode (8000
points over all signals by default, 40,000 at most), 10 listed gaps per message, 30 value
labels per signal, and 1,000,000 characters per result. `can_info` tracks up to 50,000
channel and ID pairs and 64 channels; frames beyond those are counted and said to be. The
reading tools stop after 120 seconds and say where; `can_export` stops at `max_rows`
(default 1,000,000), or after 600 seconds, and says so. Lines longer than 4096 characters
are skipped without being held in memory; BLF containers are checked against the file size
and limited to 16 MiB before they are read or decompressed. DBC files are read up to 16 MB.

Speed, on a laptop CPU (i7-1260P) at its sustained clock: `can_info` reads about 60,000
frames a second and `can_stats` with a DBC of 105 messages about 26,000. A one-hour drive
at 50% bus load (8.3 million frames) therefore takes about 2 and 5 minutes; for logs that
long, name the `messages` you need or pass a window (`start_s`, `stop_s`).

An export is written to a temporary file in the destination folder and moved into place
when complete; it never replaces a file unless `overwrite` is true (not even one created
while the export ran), and never the log or DBC it reads. Text cells (channel names, value
labels, signal names) that start with `=`, `+`, `-`, `@`, a tab or a carriage return get a
leading `'`, so a spreadsheet shows them as text instead of running them as formulas.

BLF files store the logger's clock without a time zone, so their `start_time` has no `Z`
and comes with `start_time_zone`. candump times are UTC. ASC times are relative to the
start of the measurement.

## Network paths (Windows)

Opening a path on a network server (`\\server\share\...`) makes Windows sign in to that
server with your credentials, so a path that came from a prompt could hand them to a
stranger. The MCP server, the Hermes plugin and the Python API therefore refuse network
paths unless the server is listed in `CANSPECT_UNC_HOSTS`. The same applies to a local
symbolic link or junction that leads to a share; links are read without being followed, so
Windows does not connect while the path is checked. To allow your servers:

```console
CANSPECT_UNC_HOSTS=labserver1,nas2
```

Set it in the environment the server runs in (for an MCP client, in its `env` setting).
Mapped drive letters such as `Z:\Logs` are ordinary paths and always work, and the
`canspect` command line accepts any path you type.

## How it is tested

- **A brute-force oracle** (`bench/oracle.py`) loads every DBC in
  [commaai/opendbc](https://github.com/commaai/opendbc) that cantools can read (54 of 58),
  generates random traffic for each with dropouts, out-of-range values and stuck signals,
  writes it as candump, ASC and BLF, and compares every frame count, period, gap, extreme,
  mean, standard deviation, run and range count from canspect with a direct computation:
  about 330,000 frames and 3,400 signals per run, no mismatches.
- **canspect' BLF reader against python-can's**: the same frames, times, channels and flags
  on python-can's own BLF test files and the oracle's BLF files (60 files, 333,000 frames).
  Hostile BLF files (impossible header and object sizes, containers that inflate past what
  they declare, oversized objects) stop with a note instead of exhausting memory.
- **Real vehicle data**: the [ROAD dataset](https://doi.org/10.5281/zenodo.10462796)
  (Verma et al., PLoS ONE 2024, CC BY 4.0), CAN captures from one car on a dynamometer and
  on the road with physically verified attacks and labelled injection times. canspect finds
  each attack checked, at the labelled time:

  | Capture | What canspect reports | Labelled injection |
  |---|---|---|
  | coolant temperature | signal max 255 at t = 19.979078 s; minimum period 2 ms against 100 ms | from 19.979078 s |
  | speedometer | signal max 16383 at t = 49.48 s; minimum period 1 ms against 10 ms | 42.0 to 66.4 s |
  | speedometer, masquerade (real frames removed) | the same maximum; 10 gaps, all between 49.3 and 62.5 s | 42.0 to 66.4 s |
  | fuzzing | 556 IDs the DBC does not know, first at 4.622975 s, last at 7.958234 s | 4.622975 to 7.958234 s |

  The dataset is not included here.
- The MCP server is tested over stdio with the MCP client SDK, and the Hermes plugin passes
  `hermes plugins validate` and runs against Hermes' own denylists.

The server is listed in the [MCP Registry](https://registry.modelcontextprotocol.io) as
`io.github.rodricksz4h5/canspect`; `canspect-mcp` is a small package that installs
`canspect[mcp]` and provides the command.

<!-- mcp-name: io.github.rodricksz4h5/canspect -->

## License

MIT. python-can, which canspect depends on for ASC files, is LGPL-3.0; cantools is MIT.
