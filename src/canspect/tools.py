"""The four agent tools: names, descriptions, JSON schemas and argument checking.

Both front ends (the MCP server and the Hermes plugin) use these, so an agent sees
the same tools and the same answers in either. ``call`` returns a dict; it raises
``CanSpectError`` for a request it cannot serve.
"""

from __future__ import annotations

import json
import math
from typing import Any, Callable, Dict, List, Optional

from . import core, paths
from .paths import CanSpectError, clean_path

PathCheck = Callable[[str], None]

_PATH = {"type": "string", "description": "CAN log: candump -l (.log), Vector ASC (.asc) or Vector BLF (.blf)."}
_DBC = {"type": "string", "description": "DBC file describing the messages and signals."}
_CHANNEL = {"type": "string", "description": "Only this channel: the interface name for candump (can0), "
                                             "the channel number for ASC and BLF (1, 2, ...)."}
_START = {"type": "number", "description": "Start of the window, in seconds from the log's first frame."}
_STOP = {"type": "number", "description": "End of the window, in seconds from the log's first frame."}
_ID = {"type": ["string", "integer"], "description": "A CAN ID: hex as \"0x123\", or a decimal number. "
                                                     "IDs above 0x7FF, or written with more than three hex "
                                                     "digits (0x00000123), are 29-bit."}
_MESSAGE = {"type": ["string", "integer"], "description": "Message name from the DBC, or its CAN ID."}

INFO = {
    "name": "can_info",
    "description": (
        "Summarise a local CAN bus log (candump, Vector ASC or BLF): frame counts, channels, error frames, "
        "and every CAN ID with its frame count, rate, period (mean, min, max, jitter), gaps and DLC. With a "
        "DBC, each ID gets its message name, gaps are judged against the DBC cycle time, and the result "
        "lists DBC messages missing from the log and IDs the DBC does not know. With bitrate, estimated bus "
        "load per channel. Use it first. IDs are listed a page at a time."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "path": _PATH,
            "dbc": _DBC,
            "channel": _CHANNEL,
            "start_s": _START,
            "stop_s": _STOP,
            "bitrate": {"type": "integer", "minimum": 1000, "maximum": 10_000_000,
                        "description": "Bus bit rate in bit/s (e.g. 500000), for the bus load estimate."},
            "offset": {"type": "integer", "minimum": 0, "description": "First ID of the page (default 0)."},
            "limit": {"type": "integer", "minimum": 1, "maximum": core.MAX_PAGE,
                      "description": f"IDs per page (default {core.DEFAULT_PAGE})."},
        },
        "required": ["path"],
        "additionalProperties": False,
    },
}

DECODE = {
    "name": "can_decode",
    "description": (
        "Decode one DBC message's signals from a CAN log and return their values over time as [t, value] "
        "points, t in seconds from the log's first frame. A long window is reduced to max_points per "
        "signal: by default each bucket keeps its lowest and highest value (mode 'minmax', so spikes stay "
        "visible), or every k-th value (mode 'decimate'). Enum signals return numbers plus their labels. "
        "Frames the DBC cannot decode are counted with the reason. A message logged on more than one "
        "channel needs 'channel'."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "path": _PATH,
            "dbc": _DBC,
            "message": _MESSAGE,
            "signals": {"type": "array", "items": {"type": "string"}, "maxItems": core.MAX_SIGNALS,
                        "description": "Signals of that message (default: all of them)."},
            "channel": _CHANNEL,
            "start_s": _START,
            "stop_s": _STOP,
            "max_points": {"type": "integer", "minimum": core.MIN_POINTS, "maximum": core.MAX_POINTS,
                           "description": (f"Most points per signal (default {core.DEFAULT_POINTS}, fewer when "
                                           f"many signals are decoded: {core.POINT_BUDGET} in all)."),},
            "mode": {"type": "string", "enum": ["minmax", "decimate"],
                     "description": "How to reduce a long window (default minmax)."},
        },
        "required": ["path", "dbc", "message"],
        "additionalProperties": False,
    },
}

STATS = {
    "name": "can_stats",
    "description": (
        "Exact statistics over every frame of DBC messages in a CAN log (not a preview). Per message and "
        "channel (a message on two buses is two entries): frame "
        "count, period and jitter, gaps longer than 1.5x the DBC cycle time (or the usual period), frames "
        "with an unexpected length or that do not decode. Per signal: min and max with the time they "
        "occur, mean, std, number of changes, the longest run of one value (stuck signal), values outside "
        "the DBC range with the first and worst, and counts per enum label. Without messages, every DBC "
        "message present in the log, a page at a time."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "path": _PATH,
            "dbc": _DBC,
            "messages": {"type": "array", "items": _MESSAGE, "maxItems": core.MAX_STATS_MESSAGES,
                         "description": "Messages to summarise (default: all DBC messages in the log)."},
            "channel": _CHANNEL,
            "start_s": _START,
            "stop_s": _STOP,
            "offset": {"type": "integer", "minimum": 0, "description": "First message of the page (default 0)."},
            "limit": {"type": "integer", "minimum": 1, "maximum": core.MAX_STATS_MESSAGES,
                      "description": f"Messages per page (default {core.DEFAULT_STATS_MESSAGES})."},
        },
        "required": ["path", "dbc"],
        "additionalProperties": False,
    },
}

EXPORT = {
    "name": "can_export",
    "description": (
        "Write frames from a CAN log to a new CSV (or .tsv) file. With dbc and message: one row per frame "
        "of that message and a column per decoded signal (plus a _label column for enum signals). Without "
        "them: raw frames (time, channel, ID, flags, DLC, data hex), optionally only some ids. Will not "
        "replace an existing file unless overwrite is true, and never writes over the log or DBC. "
        f"Stops at max_rows (default {core.DEFAULT_EXPORT_ROWS:,})."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "path": _PATH,
            "out": {"type": "string", "description": "CSV file to write (.csv or .tsv)."},
            "dbc": _DBC,
            "message": _MESSAGE,
            "signals": {"type": "array", "items": {"type": "string"}, "maxItems": core.MAX_SIGNALS,
                        "description": "Signals of that message (default: all of them)."},
            "ids": {"type": "array", "items": _ID, "maxItems": 1000,
                    "description": "Raw export only: keep only these CAN IDs."},
            "channel": _CHANNEL,
            "start_s": _START,
            "stop_s": _STOP,
            "max_rows": {"type": "integer", "minimum": 1, "maximum": core.MAX_EXPORT_ROWS},
            "overwrite": {"type": "boolean", "description": "Replace out if it exists (default false)."},
        },
        "required": ["path", "out"],
        "additionalProperties": False,
    },
}

SCHEMAS = [INFO, DECODE, STATS, EXPORT]
READ_ONLY = {"can_info", "can_decode", "can_stats"}


# --- Argument checking -------------------------------------------------------------
def _check_args(args: Dict[str, Any], schema: Dict[str, Any]) -> None:
    extra = sorted(set(args) - set(schema["parameters"]["properties"]), key=str)
    if extra:
        shown = ", ".join(core._label(k) for k in extra[:10])
        more = f" and {len(extra) - 10} more" if len(extra) > 10 else ""
        raise CanSpectError(f"Unknown argument(s) for {schema['name']}: {shown}{more}")
    missing = [k for k in schema["parameters"]["required"] if args.get(k) is None]
    if missing:
        raise CanSpectError(f"{schema['name']} needs: {', '.join(missing)}")


def _int(args: Dict[str, Any], key: str, default: Optional[int] = None) -> Optional[int]:
    v = args.get(key)
    if v is None:
        return default
    if isinstance(v, bool) or not isinstance(v, (int, float)) or (isinstance(v, float) and not v.is_integer()):
        raise CanSpectError(f"'{key}' must be an integer")
    return int(v)


def _seconds(args: Dict[str, Any], key: str) -> Optional[float]:
    v = args.get(key)
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        raise CanSpectError(f"'{key}' must be a number of seconds")
    try:
        f = float(v)
    except OverflowError:
        raise CanSpectError(f"'{key}' must be a finite number") from None
    if not math.isfinite(f) or f < 0:
        raise CanSpectError(f"'{key}' must be a finite number, 0 or more")
    return f


def _str(args: Dict[str, Any], key: str) -> Optional[str]:
    v = args.get(key)
    if v is None:
        return None
    if not isinstance(v, str):
        raise CanSpectError(f"'{key}' must be a string")
    return v


def _channel(args: Dict[str, Any]) -> Optional[str]:
    v = args.get("channel")
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, (str, int)):
        raise CanSpectError("'channel' must be a string such as can0 or 1")
    return str(v).strip()


def _strs(args: Dict[str, Any], key: str, limit: int) -> Optional[List[str]]:
    v = args.get(key)
    if v is None:
        return None
    if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
        raise CanSpectError(f"'{key}' must be a list of strings")
    if len(v) > limit:
        raise CanSpectError(f"'{key}' has {len(v)} entries; at most {limit}")
    return v


def _refs(args: Dict[str, Any], key: str, limit: int) -> Optional[List[Any]]:
    v = args.get(key)
    if v is None:
        return None
    if not isinstance(v, list) or not all(isinstance(x, (str, int)) and not isinstance(x, bool) for x in v):
        raise CanSpectError(f"'{key}' must be a list of names or IDs")
    if len(v) > limit:
        raise CanSpectError(f"'{key}' has {len(v)} entries; at most {limit}")
    return v


def _ref(args: Dict[str, Any], key: str) -> Any:
    v = args.get(key)
    if v is None:
        return None
    if isinstance(v, bool) or not isinstance(v, (str, int)):
        raise CanSpectError(f"'{key}' must be a message name or a CAN ID")
    return v


def _bool(args: Dict[str, Any], key: str) -> bool:
    v = args.get(key, False)
    if not isinstance(v, bool):
        raise CanSpectError(f"'{key}' must be true or false")
    return v


def call(name: str, args: Dict[str, Any], check_read: Optional[PathCheck] = None,
         check_write: Optional[PathCheck] = None) -> Dict[str, Any]:
    """Run tool ``name``. ``check_read``/``check_write`` may refuse a path by raising.

    The checks run on the absolute path before canspect touches the file or follows a link.
    """
    try:
        result = _call(name, args, check_read, check_write)
    except CanSpectError:
        raise
    except MemoryError:
        raise CanSpectError("Out of memory reading the file; try a smaller window (start_s, stop_s)") from None
    except Exception as exc:  # a bug: say what kind, never the message, which could quote a file
        raise CanSpectError(f"canspect failed unexpectedly ({type(exc).__name__}); please report it") from None
    size = len(json.dumps(result, allow_nan=False))
    if size > core.MAX_RESULT_CHARS:
        raise CanSpectError(f"The result is {size:,} characters, over the {core.MAX_RESULT_CHARS:,} limit; "
                           "ask for fewer signals, messages or points, or a smaller page")
    return result


def _call(name: str, args: Dict[str, Any], check_read: Optional[PathCheck],
          check_write: Optional[PathCheck]) -> Dict[str, Any]:
    if not isinstance(args, dict):
        raise CanSpectError("Arguments must be an object")
    schema = {s["name"]: s for s in SCHEMAS}.get(name)
    if schema is None:
        raise CanSpectError(f"Unknown tool {core._label(name)!r}")
    _check_args(args, schema)
    path = clean_path(args["path"])
    dbc = clean_path(args["dbc"], "dbc") if args.get("dbc") is not None else None
    if check_read:
        # the path as given, then the file a link leads to (links are checked before followed)
        for given in (path, dbc):
            if given:
                check_read(given)
                real = paths.followed(given)
                if real != given:
                    check_read(real)
    common = dict(channel=_channel(args), start_s=_seconds(args, "start_s"), stop_s=_seconds(args, "stop_s"))
    if name == "can_info":
        return core.info(path, dbc=dbc, bitrate=_int(args, "bitrate"), offset=_int(args, "offset", 0),
                         limit=_int(args, "limit", core.DEFAULT_PAGE), **common)
    if name == "can_decode":
        return core.decode(path, dbc, _ref(args, "message"), signals=_strs(args, "signals", core.MAX_SIGNALS),
                           max_points=_int(args, "max_points"),
                           mode=_str(args, "mode") or "minmax", **common)
    if name == "can_stats":
        return core.stats(path, dbc, messages=_refs(args, "messages", core.MAX_STATS_MESSAGES),
                          offset=_int(args, "offset", 0), limit=_int(args, "limit", core.DEFAULT_STATS_MESSAGES),
                          **common)
    overwrite = _bool(args, "overwrite")
    out = clean_path(args["out"], "out")
    if check_write:
        check_write(out)
    return core.export_csv(path, out, dbc=dbc, message=_ref(args, "message"),
                           signals=_strs(args, "signals", core.MAX_SIGNALS), ids=_refs(args, "ids", 1000),
                           max_rows=_int(args, "max_rows", core.DEFAULT_EXPORT_ROWS), overwrite=overwrite,
                           **common)
