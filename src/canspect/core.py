"""Read-only analysis of CAN logs, with or without a DBC: summary, decoded signals,
statistics and CSV export.

Every function takes paths and returns plain JSON-ready data. Sizes are capped, so a
result is safe to hand to a language model whatever the log holds.

Times are seconds from the first frame of the log (``t``). When the log stores
wall-clock timestamps (candump, BLF), ``start_time`` gives the first frame's UTC time.
"""

from __future__ import annotations

import csv
import datetime as _dt
import math
import os
import re
import stat
import time
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from .logs import LOG_SUFFIXES, Frame, LogScan, id_text
from .paths import CanSpectError, admit_input, admit_output, os_reason, text

# --- Limits ------------------------------------------------------------------------
DBC_SUFFIXES = (".dbc",)
EXPORT_SUFFIXES = (".csv", ".tsv")
MAX_DBC_BYTES = 16 * 1024 * 1024   # cantools needs about 80 bytes of memory per DBC byte
DEFAULT_PAGE = 100
MAX_PAGE = 1000
DEFAULT_POINTS = 500           # per signal; lowered when many signals would pass POINT_BUDGET
POINT_BUDGET = 8000            # default points over all signals of one decode
MIN_POINTS = 2
MAX_POINTS = 5000
MAX_TOTAL_POINTS = 40_000      # points over all signals of one decode
MAX_SIGNALS = 64               # signals one decode call returns
DEFAULT_STATS_MESSAGES = 20
MAX_STATS_MESSAGES = 200
MAX_EVENTS = 10                # gaps or excursions listed per message or signal
MAX_LABELS = 30                # enum values counted per signal
MAX_NAMES_LISTED = 30
MAX_RESULT_CHARS = 1_000_000
MAX_IDS = 50_000               # (channel, ID) pairs can_info tracks; frames of more are counted only
MAX_CHANNELS = 64              # channels tracked; frames on more are counted only
MAX_STATS_KEYS = 2_000         # (channel, message) pairs can_stats keeps statistics for
SCAN_SECONDS = 120.0
EXPORT_SECONDS = 600.0
DEFAULT_EXPORT_ROWS = 1_000_000
MAX_EXPORT_ROWS = 50_000_000
GAP_FACTOR = 1.5               # an interval this many times the expected one is a gap
NOMINAL_SAMPLE = 1000          # intervals used to estimate a message's usual period
ABSOLUTE_AFTER = 1e8           # timestamps above this are seconds since 1970


# --- Small helpers -----------------------------------------------------------------
def _num(x: Optional[float], digits: int = 9) -> Optional[float]:
    """A JSON-safe float: None for NaN or infinity, rounded to strip float noise."""
    if x is None:
        return None
    x = float(x)
    if not math.isfinite(x):
        return None
    return float(f"{x:.{digits}g}")


def _ms(seconds: Optional[float]) -> Optional[float]:
    """Milliseconds to the microsecond, the resolution of candump and BLF timestamps."""
    if seconds is None or not math.isfinite(seconds):
        return None
    return round(seconds * 1000.0, 3)


def _t(x: float) -> float:
    return round(x, 6)


def _iso(ts: float, clock: str = "utc") -> Optional[str]:
    """The wall-clock time of ``ts``: UTC with a Z for candump; for BLF the time the file
    records, without a zone, since BLF does not store one."""
    if clock == "relative" or ts < ABSOLUTE_AFTER:
        return None
    try:
        when = _dt.datetime.fromtimestamp(ts, _dt.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    out = when.isoformat()
    return out.replace("+00:00", "Z") if clock == "utc" else out.replace("+00:00", "")


def _label(name: Any) -> str:
    return text(name)


def _names(names: Iterable[str]) -> str:
    names = list(names)
    shown = ", ".join(_label(n) for n in names[:MAX_NAMES_LISTED])
    more = f" and {len(names) - MAX_NAMES_LISTED} more" if len(names) > MAX_NAMES_LISTED else ""
    return shown + more


def _deadline(seconds: float) -> float:
    return time.monotonic() + max(float(seconds), 1.0)


def parse_id(value: Any) -> int:
    """An arbitration ID from a number or a 0x-prefixed hex string."""
    if isinstance(value, bool):
        raise CanSpectError("A CAN ID must be a number or a hex string like 0x123")
    if isinstance(value, int):
        frame_id = value
    elif isinstance(value, str) and re.fullmatch(r"\s*0[xX][0-9A-Fa-f]{1,8}\s*", value):
        frame_id = int(value.strip(), 16)
    elif isinstance(value, str) and re.fullmatch(r"\s*\d{1,10}\s*", value):
        frame_id = int(value.strip())
    else:
        raise CanSpectError(f"{_label(value)!r} is not a CAN ID: write hex as 0x123, or a decimal number")
    if not 0 <= frame_id <= 0x1FFFFFFF:
        raise CanSpectError(f"{_label(value)!r} is outside the 29-bit CAN ID range")
    return frame_id


def parse_key(value: Any) -> Tuple[int, bool]:
    """An ID and whether it is 29-bit, written the way canspect prints them: 0x123 is 11-bit,
    0x00000123 (more than three hex digits) or anything above 0x7FF is 29-bit."""
    frame_id = parse_id(value)
    digits = value.strip()[2:] if isinstance(value, str) and value.strip()[:2].lower() == "0x" else ""
    return frame_id, frame_id > 0x7FF or len(digits) > 3


# --- Inputs ------------------------------------------------------------------------
def admit_log(path: Any) -> str:
    return admit_input(path, LOG_SUFFIXES, "path")


def admit_dbc(path: Any) -> str:
    return admit_input(path, DBC_SUFFIXES, "dbc")


_SYNTAX_AT = re.compile(r"line (\d+), column (\d+)")
_WIDE_STANDARD = re.compile(r"Standard frame id 0x[0-9a-fA-F]+ is more than 11 bits")
# Places a DBC names a message by its ID: BO_ and the references from CM_, BA_, BA_REL_,
# VAL_, SG_MUL_VAL_, BO_TX_BU_, SIG_VALTYPE_, SIG_GROUP_ and SIG_TYPE_REF_.
_ID_REFS = re.compile(r"(\b(?:BO_|BO_TX_BU_|SG_MUL_VAL_|VAL_|SG_|SIG_VALTYPE_|SIG_GROUP_|SIG_TYPE_REF_)\s+"
                      r"|\bBU_BO_REL_\s+\S+\s+)(\d+)(?=[\s:;])")
_DBC_STRING = re.compile(r'("(?:[^"\\]|\\.)*")')   # capturing: split() keeps the strings
DBC_EXTENDED_FLAG = 0x80000000


def load_dbc(path: str) -> Tuple[Any, Optional[str]]:
    """Load a DBC with cantools: the database and a note on anything canspect had to adjust.

    A syntax error is reported by line and column only, so a file that is not a DBC is
    never quoted. Some DBCs (several in commaai/opendbc) give 29-bit IDs without the
    extended flag, which cantools refuses; those IDs are read as 29-bit, with a note.
    """
    import cantools

    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise CanSpectError(f"Cannot access {text(path)}: {os_reason(exc)}") from None
    if size > MAX_DBC_BYTES:
        raise CanSpectError(f"{text(path)} is {size:,} bytes; DBC files are read up to {MAX_DBC_BYTES:,}")
    try:
        with open(path, "r", encoding="cp1252", errors="replace") as fh:  # cantools' own default
            source = fh.read()
    except OSError as exc:
        raise CanSpectError(f"Cannot read {text(path)}: {os_reason(exc)}") from None
    try:
        return cantools.database.load_string(source, database_format="dbc", strict=False), None
    except Exception as exc:
        first = exc
    if _WIDE_STANDARD.search(str(first)):
        widened = len({int(x) for x in re.findall(r"(?m)^\s*BO_\s+(\d+)\s", source)
                       if 0x7FF < int(x) < DBC_EXTENDED_FLAG})

        def widen(m: "re.Match[str]") -> str:
            frame_id = int(m.group(2))
            if 0x7FF < frame_id < DBC_EXTENDED_FLAG:
                return m.group(1) + str(frame_id | DBC_EXTENDED_FLAG)
            return m.group(0)

        # rewrite references only outside quoted strings (comments, attribute values)
        parts = _DBC_STRING.split(source)
        fixed = "".join(p if i % 2 else _ID_REFS.sub(widen, p) for i, p in enumerate(parts))
        try:
            db = cantools.database.load_string(fixed, database_format="dbc", strict=False)
        except Exception as exc:
            first = exc
        else:
            return db, (f"{widened} message ID(s) above 0x7FF were not marked extended in the DBC; "
                        "they were read as 29-bit IDs")
    raise CanSpectError(f"{text(path)} is not a DBC file cantools can read{_dbc_reason(first)}") from None


def _dbc_reason(exc: BaseException) -> str:
    msg = str(exc)
    where = _SYNTAX_AT.search(msg)
    if where:
        return f" (syntax error at line {where.group(1)}, column {where.group(2)})"
    # Not a syntax error: the file parsed as a DBC, so cantools' reason names DBC content only.
    msg = re.sub(r'^DBC: "|"$', "", msg.strip())
    return f" ({text(msg)})" if msg else ""


class Dbc:
    """A loaded DBC, indexed by (frame ID, extended)."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.db, self.note = load_dbc(path)
        self.by_key: Dict[Tuple[int, bool], Any] = {}
        for m in self.db.messages:
            self.by_key[(m.frame_id, bool(m.is_extended_frame))] = m

    def get(self, frame: Frame):
        return self.by_key.get((frame.id, frame.ext))

    def find(self, ref: Any):
        """A message by name, or by ID (number or 0x hex)."""
        if isinstance(ref, str):
            for m in self.db.messages:
                if m.name == ref:
                    return m
            lower = [m for m in self.db.messages if m.name.lower() == ref.lower()]
            if len(lower) == 1:
                return lower[0]
        try:
            frame_id = parse_id(ref)
        except CanSpectError:
            frame_id = None
        if frame_id is not None:
            hits = [m for m in self.db.messages if m.frame_id == frame_id]
            if len(hits) == 1:
                return hits[0]
        names = sorted(m.name for m in self.db.messages)
        close = [n for n in names if isinstance(ref, str) and ref.lower() in n.lower()]
        hint = f" Similar: {_names(close)}." if close else f" Messages: {_names(names)}."
        raise CanSpectError(f"No message {_label(ref)!r} in the DBC.{hint}")


def _message_summary(m) -> Dict[str, Any]:
    return {"name": m.name, "id": id_text(m.frame_id, m.is_extended_frame), "length": m.length,
            "cycle_ms": m.cycle_time, "signals": len(m.signals)}


def _signal_meta(s) -> Dict[str, Any]:
    meta: Dict[str, Any] = {"unit": s.unit or None}
    if s.minimum is not None or s.maximum is not None:
        meta["range"] = [_num(s.minimum), _num(s.maximum)]
    if s.choices:
        meta["has_labels"] = True
    if s.multiplexer_ids:
        meta["multiplexed_on"] = list(s.multiplexer_ids)[:20]
    return meta


def _choice(s, value: Any) -> Optional[str]:
    if not s.choices:
        return None
    try:
        key = int(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if key != value:
        return None
    label = s.choices.get(key)
    return None if label is None else str(label)


# --- Timing ------------------------------------------------------------------------
class Timing:
    """Streaming interval statistics for one message, with gaps against an expected period.

    The expected period is the DBC cycle time when there is one, otherwise the median of
    the first intervals seen.
    """

    def __init__(self, cycle_s: Optional[float] = None) -> None:
        self.cycle_s = cycle_s if cycle_s and cycle_s > 0 else None
        self.count = 0
        self.first: Optional[float] = None
        self.last: Optional[float] = None
        self.n = 0
        self.mean = 0.0
        self.m2 = 0.0
        self.min: Optional[float] = None
        self.max: Optional[float] = None
        self.backwards = 0
        self.pending: Optional[List[Tuple[float, float]]] = [] if self.cycle_s is None else None
        self.expected: Optional[float] = self.cycle_s
        self.gaps = 0
        self.gap_list: List[Dict[str, Any]] = []
        self.longest: Optional[Tuple[float, float]] = None

    def add(self, t: float) -> None:
        self.count += 1
        if self.first is None:
            self.first = t
        prev = self.last
        self.last = t
        if prev is None:
            return
        dt = t - prev
        if dt < 0:
            self.backwards += 1
            return
        self.n += 1
        d = dt - self.mean
        self.mean += d / self.n
        self.m2 += d * (dt - self.mean)
        self.min = dt if self.min is None or dt < self.min else self.min
        self.max = dt if self.max is None or dt > self.max else self.max
        if self.pending is not None:
            self.pending.append((prev, dt))
            if len(self.pending) >= NOMINAL_SAMPLE:
                self._settle()
            return
        self._gap(prev, dt)

    def _settle(self) -> None:
        pending, self.pending = self.pending or [], None
        dts = sorted(dt for _, dt in pending)
        self.expected = dts[len(dts) // 2] if dts else None
        for prev, dt in pending:
            self._gap(prev, dt)

    def _gap(self, prev: float, dt: float) -> None:
        if not self.expected or dt <= self.expected * GAP_FACTOR:
            return
        self.gaps += 1
        if len(self.gap_list) < MAX_EVENTS:
            self.gap_list.append({"t": _t(prev), "length_ms": _ms(dt)})
        if self.longest is None or dt > self.longest[1]:
            self.longest = (prev, dt)

    def result(self, t0: float) -> Dict[str, Any]:
        if self.pending is not None:
            self._settle()
        out: Dict[str, Any] = {"frames": self.count}
        if self.n:
            std = math.sqrt(self.m2 / self.n) if self.n > 1 else 0.0
            out["period_ms"] = {"mean": _ms(self.mean), "min": _ms(self.min), "max": _ms(self.max),
                                "std": _ms(std)}
            if self.mean > 0:
                out["rate_hz"] = _num(1.0 / self.mean, 6)
        if self.cycle_s:
            out["dbc_cycle_ms"] = _ms(self.cycle_s)
        if self.expected:
            out["expected_period_ms"] = _ms(self.expected)
            out["expected_from"] = "dbc" if self.cycle_s else "median of the first intervals"
            out["gaps"] = {"count": self.gaps, "threshold_ms": _ms(self.expected * GAP_FACTOR)}
            if self.longest:
                out["gaps"]["longest"] = {"t": _t(self.longest[0] - t0), "length_ms": _ms(self.longest[1])}
                out["gaps"]["first"] = [dict(g, t=_t(g["t"] - t0)) for g in self.gap_list]
        if self.backwards:
            out["timestamps_backwards"] = self.backwards
        if self.first is not None:
            out["first_t"] = _t(self.first - t0)
            out["last_t"] = _t((self.last or self.first) - t0)
        return out


# --- Scanning ----------------------------------------------------------------------
class _Window:
    """Filters frames by channel and time window (seconds from the log's first frame)."""

    def __init__(self, channel: Optional[str], start: Optional[float], stop: Optional[float]) -> None:
        if start is not None and stop is not None and stop <= start:
            raise CanSpectError("'stop_s' must be greater than 'start_s'")
        self.channel = channel
        self.start = start
        self.stop = stop
        self.t0: Optional[float] = None
        self.channels: Dict[str, int] = {}   # frames per channel, for the first MAX_CHANNELS channels
        self.other_channel_frames = 0        # frames on channels past MAX_CHANNELS (not analysed)

    def admit(self, f: Frame) -> bool:
        if self.t0 is None:
            self.t0 = f.t
        seen = self.channels.get(f.channel)
        if seen is None:
            if len(self.channels) >= MAX_CHANNELS and f.channel != self.channel:
                self.other_channel_frames += 1
                return False
            seen = 0
        self.channels[f.channel] = seen + 1
        if self.channel is not None and f.channel != self.channel:
            return False
        if self.start is None and self.stop is None:
            return True
        rel = round(f.t - self.t0, 6)  # to the microsecond: absolute timestamps carry float noise
        if self.start is not None and rel < self.start:
            return False
        if self.stop is not None and rel >= self.stop:
            return False
        return True

    def describe(self) -> Optional[Dict[str, Any]]:
        out = {k: v for k, v in (("channel", self.channel), ("start_s", self.start), ("stop_s", self.stop))
               if v is not None}
        return out or None


def _scan(path: str, window: _Window, seconds: float, scan: Optional[LogScan] = None
          ) -> Iterator[Frame]:
    """Frames in the window, stopping when the time budget is used (scan.stopped says so).

    The budget is checked inside the reader, so lines or objects that hold no frame count
    against it too. A ``channel`` the log does not have is an error, not an empty result.
    """
    scan = scan or LogScan(path)
    scan.deadline = _deadline(seconds)
    scan.budget = seconds
    for f in scan:
        if window.admit(f):
            yield f
        if scan.frames_read & 0x3FFF == 0 and scan.out_of_time():
            return
    # only after the whole log: a scan cut short by the budget or by damage proves nothing
    if (window.channel is not None and not scan.stopped and window.channels
            and window.channel not in window.channels):
        raise CanSpectError(f"No frames on channel {_label(window.channel)!r}. "
                           f"Channels in the log: {_names(sorted(window.channels))}")


def _file_block(path: str, scan: LogScan, window: _Window, first: Optional[float],
                last: Optional[float]) -> Dict[str, Any]:
    out: Dict[str, Any] = {"path": path, "format": scan.format, "bytes": os.path.getsize(path)}
    if window.t0 is not None:
        iso = _iso(window.t0, scan.clock)
        if iso:
            out["start_time"] = iso
            if scan.clock == "file":
                out["start_time_zone"] = "not stored in BLF files: the logger's clock as recorded"
    if window.other_channel_frames:
        out["frames_on_untracked_channels"] = {
            "count": window.other_channel_frames,
            "note": f"the log has more than {MAX_CHANNELS} channels; frames on the others were not analysed"}
    if first is not None and last is not None and window.t0 is not None:
        out["first_t"] = _t(first - window.t0)
        out["last_t"] = _t(last - window.t0)
        out["duration_s"] = _t(last - first)
    out.update(scan.notes())
    w = window.describe()
    if w:
        out["window"] = w
    return out


# --- can_info ----------------------------------------------------------------------
class _IdStats:
    __slots__ = ("timing", "dlc_min", "dlc_max", "remote", "fd", "short", "msg")

    def __init__(self, msg) -> None:
        self.msg = msg
        self.timing = Timing(msg.cycle_time / 1000.0 if msg is not None and msg.cycle_time else None)
        self.dlc_min = 1 << 30
        self.dlc_max = -1
        self.remote = 0
        self.fd = 0
        self.short = 0


def info(path: str, dbc: Optional[str] = None, channel: Optional[str] = None,
         start_s: Optional[float] = None, stop_s: Optional[float] = None, bitrate: Optional[int] = None,
         offset: int = 0, limit: int = DEFAULT_PAGE, seconds: float = SCAN_SECONDS) -> Dict[str, Any]:
    """What is on the bus: frame counts, channels, every ID with its rate and timing, error
    frames, bus load (when ``bitrate`` is given) and, with a DBC, which IDs it names."""
    path = admit_log(path)
    db = Dbc(admit_dbc(dbc)) if dbc is not None else None
    if offset < 0 or not 1 <= limit <= MAX_PAGE:
        raise CanSpectError(f"'offset' must be 0 or more and 'limit' between 1 and {MAX_PAGE}")
    if bitrate is not None and not 1_000 <= bitrate <= 10_000_000:
        raise CanSpectError("'bitrate' must be between 1000 and 10000000 bits per second")
    window = _Window(channel, start_s, stop_s)
    scan = LogScan(path)
    ids: Dict[Tuple[str, int, bool], _IdStats] = {}
    channels: Dict[str, Dict[str, Any]] = {}
    totals = {"frames": 0, "data": 0, "remote": 0, "error": 0, "fd": 0}
    untracked = 0   # frames of IDs past MAX_IDS
    first = last = None
    for f in _scan(path, window, seconds, scan):
        totals["frames"] += 1
        first = f.t if first is None else first
        last = f.t
        ch = channels.get(f.channel)
        if ch is None:
            ch = channels[f.channel] = {"frames": 0, "error_frames": 0, "bits": 0, "fd": 0, "ids": 0,
                                        "first": f.t, "last": f.t}
        ch["frames"] += 1
        ch["last"] = f.t
        if f.error:
            totals["error"] += 1
            ch["error_frames"] += 1
            continue
        if f.fd:
            totals["fd"] += 1
            ch["fd"] += 1
        else:  # bits without stuffing: 47 + 8n for 11-bit IDs, 67 + 8n for 29-bit
            ch["bits"] += (67 if f.ext else 47) + (0 if f.remote else 8 * min(len(f.data), 8))
        if f.remote:
            totals["remote"] += 1
        else:
            totals["data"] += 1
        key = (f.channel, f.id, f.ext)
        st = ids.get(key)
        if st is None:
            if len(ids) >= MAX_IDS:
                untracked += 1
                continue
            st = ids[key] = _IdStats(db.get(f) if db else None)
            ch["ids"] += 1
        st.timing.add(f.t)
        if f.remote:
            st.remote += 1
        if f.fd:
            st.fd += 1
        dlc = f.dlc
        if dlc < st.dlc_min:
            st.dlc_min = dlc
        if dlc > st.dlc_max:
            st.dlc_max = dlc
        if st.msg is not None and not f.remote and len(f.data) < st.msg.length:
            st.short += 1
    t0 = window.t0 if window.t0 is not None else 0.0
    out = _file_block(path, scan, window, first, last)
    out["frames"] = totals
    ch_out = {}
    for name, ch in sorted(channels.items()):
        c: Dict[str, Any] = {"frames": ch["frames"], "error_frames": ch["error_frames"], "ids": ch["ids"]}
        span = ch["last"] - ch["first"]
        if bitrate and span > 0:
            c["bus_load_pct"] = _num(100.0 * ch["bits"] / (bitrate * span), 4)
            if ch["fd"]:
                c["fd_frames_not_in_load"] = ch["fd"]
        ch_out[name] = c
    out["channels"] = ch_out
    if bitrate:
        out["bus_load_note"] = ("Approximate: bits without stuffing over the time between a channel's first "
                                f"and last frame at {bitrate} bit/s; real load is up to about 20% higher.")
    keys = sorted(ids)
    page = keys[offset:offset + limit]
    rows = []
    for key in page:
        st = ids[key]
        row: Dict[str, Any] = {"channel": key[0], "id": id_text(key[1], key[2]), "extended": key[2]}
        row.update(st.timing.result(t0))
        row["dlc"] = st.dlc_min if st.dlc_min == st.dlc_max else [st.dlc_min, st.dlc_max]
        if st.remote:
            row["remote_frames"] = st.remote
        if st.fd:
            row["fd_frames"] = st.fd
        if db is not None:
            msg = db.by_key.get((key[1], key[2]))
            if msg is not None:
                row["message"] = msg.name
                if st.short:
                    row["shorter_than_dbc"] = {"frames": st.short, "dbc_length": msg.length}
            else:
                row["message"] = None
        rows.append(row)
    out["ids"] = {"total": len(keys), "offset": offset, "returned": len(rows), "items": rows}
    if offset + len(rows) < len(keys):
        out["ids"]["next_offset"] = offset + len(rows)
    if untracked:
        out["ids"]["not_tracked"] = {"frames": untracked,
                                     "note": f"more than {MAX_IDS:,} channel and ID pairs; frames of the "
                                             "others are counted in the totals only"}
    if db is not None:
        seen = {(k[1], k[2]) for k in ids}
        missing = [m.name for m in db.db.messages if (m.frame_id, bool(m.is_extended_frame)) not in seen]
        unknown = sorted({k for k in seen if k not in db.by_key})
        out["dbc"] = {"path": db.path, "messages": len(db.db.messages),
                      "messages_seen": len(db.db.messages) - len(missing),
                      "messages_not_seen": {"count": len(missing), "names": missing[:MAX_NAMES_LISTED]},
                      "ids_not_in_dbc": {"count": len(unknown),
                                         "ids": [id_text(i, e) for i, e in unknown[:MAX_NAMES_LISTED]]}}
        if db.note:
            out["dbc"]["note"] = db.note
    return out


# --- Decoding ----------------------------------------------------------------------
def _decode(msg, data: bytes) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Decoded signals, or None and the reason ('short frame', 'unknown multiplexer value', ...)."""
    if len(data) < msg.length:
        return None, "frame shorter than the DBC length"
    try:
        return msg.decode(data, decode_choices=False, scaling=True, allow_truncated=False,
                          allow_excess=True), None
    except Exception as exc:
        reason = str(exc)
        if "multiplexer" in reason:
            return None, "multiplexer value not in the DBC"
        return None, f"cantools could not decode it ({type(exc).__name__})"


def _pick_signals(msg, signals: Optional[Sequence[str]]) -> List[Any]:
    if signals is None:
        chosen = list(msg.signals)
    else:
        by_name = {s.name: s for s in msg.signals}
        missing = [n for n in signals if n not in by_name]
        if missing:
            raise CanSpectError(f"Message {msg.name} has no signal {_label(missing[0])!r}. "
                               f"Signals: {_names(s.name for s in msg.signals)}")
        chosen = [by_name[n] for n in dict.fromkeys(signals)]
    if len(chosen) > MAX_SIGNALS:
        raise CanSpectError(f"{msg.name} has {len(chosen)} signals; name at most {MAX_SIGNALS} in 'signals'")
    return chosen


class _Reducer:
    """Keeps at most ``max_points`` (t, value) points of one signal.

    minmax: each bucket of consecutive frames keeps its lowest and highest value, in
    time order, so spikes and dropouts stay visible. decimate: every k-th value.
    """

    def __init__(self, total: int, max_points: int, mode: str) -> None:
        self.mode = mode
        self.max_points = max_points
        self.points: List[Tuple[float, Any]] = []
        if total <= max_points:
            self.size = 1
        elif mode == "minmax":
            self.size = math.ceil(total / max(1, max_points // 2))
        else:
            self.size = math.ceil(total / max_points)
        self.bucket: List[Tuple[float, Any]] = []
        self.k = 0

    def add(self, t: float, v: Any) -> None:
        if self.size == 1:
            self.points.append((t, v))
            return
        if self.mode == "decimate":
            if self.k % self.size == 0:
                self.points.append((t, v))
            self.k += 1
            return
        self.bucket.append((t, v))
        if len(self.bucket) >= self.size:
            self._flush()

    def _flush(self) -> None:
        if not self.bucket:
            return
        numeric = [p for p in self.bucket if isinstance(p[1], (int, float)) and p[1] is not None
                   and math.isfinite(p[1])]
        if not numeric:
            self.points.append(self.bucket[0])
        else:
            lo = min(numeric, key=lambda p: p[1])
            hi = max(numeric, key=lambda p: p[1])
            self.points.extend([lo] if lo is hi else sorted((lo, hi), key=lambda p: p[0]))
        self.bucket = []

    def finish(self) -> List[Tuple[float, Any]]:
        self._flush()
        if len(self.points) > self.max_points:  # the counting pass stopped early: never exceed the limit
            step = math.ceil(len(self.points) / self.max_points)
            self.points = self.points[::step]
        return self.points


def decode(path: str, dbc: str, message: Any, signals: Optional[Sequence[str]] = None,
           channel: Optional[str] = None, start_s: Optional[float] = None, stop_s: Optional[float] = None,
           max_points: Optional[int] = None, mode: str = "minmax",
           seconds: float = SCAN_SECONDS) -> Dict[str, Any]:
    """Decoded values of one message's signals over time, reduced to ``max_points`` per signal.

    Without ``max_points`` each signal gets up to DEFAULT_POINTS, fewer when many signals
    are asked for, so the result stays readable. A message logged on more than one channel
    (a gateway, say) needs ``channel``: values from two buses are never interleaved.
    """
    path = admit_log(path)
    db = Dbc(admit_dbc(dbc))
    msg = db.find(message)
    chosen = _pick_signals(msg, signals)
    if max_points is None:
        max_points = max(MIN_POINTS, min(DEFAULT_POINTS, POINT_BUDGET // len(chosen))) if chosen else DEFAULT_POINTS
    if not MIN_POINTS <= max_points <= MAX_POINTS:
        raise CanSpectError(f"'max_points' must be between {MIN_POINTS} and {MAX_POINTS}")
    if max_points * len(chosen) > MAX_TOTAL_POINTS:
        raise CanSpectError(f"{len(chosen)} signals x {max_points} points is over {MAX_TOTAL_POINTS:,} points; "
                           "name fewer 'signals' or lower 'max_points'")
    if mode not in ("minmax", "decimate"):
        raise CanSpectError("'mode' must be 'minmax' or 'decimate'")
    key = (msg.frame_id, bool(msg.is_extended_frame))
    deadline = _deadline(seconds)

    # pass 1: how many values of each signal the window holds, to size the buckets
    # (a multiplexed signal is only in the frames that carry its multiplexer value)
    w1 = _Window(channel, start_s, stop_s)
    scan1 = LogScan(path)
    on_channel: Dict[str, int] = {}
    per_signal = {s.name: 0 for s in chosen}
    for f in _scan(path, w1, seconds, scan1):
        if (f.id, f.ext) != key or f.remote or f.error:
            continue
        on_channel[f.channel] = on_channel.get(f.channel, 0) + 1
        if len(on_channel) > 1 and channel is None:
            break
        values, _why = _decode(msg, f.data)
        if values:
            for name in per_signal:
                if name in values:
                    per_signal[name] += 1
    if channel is None and len(on_channel) > 1:
        raise CanSpectError(f"{msg.name} is on more than one channel ({_names(sorted(on_channel))}); "
                           "pass 'channel' to decode one of them")
    remaining = max(1.0, deadline - time.monotonic())

    window = _Window(channel, start_s, stop_s)
    scan = LogScan(path)
    reducers = {s.name: _Reducer(per_signal[s.name], max_points, mode) for s in chosen}
    counts = {s.name: 0 for s in chosen}
    labels_seen: Dict[str, Dict[str, str]] = {s.name: {} for s in chosen}
    failures: Dict[str, int] = {}
    first_failure: Optional[float] = None
    non_finite = 0
    frames = 0
    first = last = None
    for f in _scan(path, window, remaining, scan):
        first = f.t if first is None else first
        last = f.t
        if (f.id, f.ext) != key or f.remote or f.error:
            continue
        frames += 1
        values, why = _decode(msg, f.data)
        if values is None:
            failures[why or "unknown"] = failures.get(why or "unknown", 0) + 1
            if first_failure is None:
                first_failure = f.t
            continue
        t = _t(f.t - (window.t0 or 0.0))
        for s in chosen:
            if s.name not in values:
                continue  # a multiplexed signal not carried by this frame
            v = values[s.name]
            if isinstance(v, float) and not math.isfinite(v):
                non_finite += 1
                v = None
            counts[s.name] += 1
            reducers[s.name].add(t, v)
            lab = _choice(s, v)
            if lab is not None and len(labels_seen[s.name]) < MAX_LABELS:
                labels_seen[s.name].setdefault(str(int(v)), lab)
    out = _file_block(path, scan, window, first, last)
    if scan1.stopped and "incomplete" not in out:
        out["incomplete"] = f"counting pass: {scan1.stopped}; points were bucketed by the frames counted"
    out["message"] = _message_summary(msg)
    if on_channel:
        out["message"]["channel"] = next(iter(on_channel))
    if db.note:
        out["dbc_note"] = db.note
    out["frames_decoded"] = frames - sum(failures.values())
    if failures:
        out["frames_not_decoded"] = {"count": sum(failures.values()), "reasons": failures,
                                     "first_t": _t(first_failure - (window.t0 or 0.0))}
    if non_finite:
        out["non_finite_values"] = {"count": non_finite, "shown_as": None}
    sigs = []
    for s in chosen:
        pts = reducers[s.name].finish()
        entry: Dict[str, Any] = {"name": s.name}
        entry.update(_signal_meta(s))
        entry["count"] = counts[s.name]
        entry["points"] = [[p[0], _value(p[1])] for p in pts]
        if counts[s.name] > len(pts):
            entry["reduced"] = {"mode": mode, "frames_per_bucket": reducers[s.name].size}
        if labels_seen[s.name]:
            entry["labels"] = labels_seen[s.name]
        sigs.append(entry)
    out["signals"] = sigs
    out["point_format"] = ["t", "value"]
    return out


def _value(v: Any) -> Any:
    if v is None or isinstance(v, bool):
        return v
    if isinstance(v, int):
        return v
    if isinstance(v, float):
        return _num(v, 12)
    return text(v)


# --- can_stats ---------------------------------------------------------------------
class _SignalStats:
    __slots__ = ("sig", "count", "mean", "m2", "lo", "hi", "non_finite", "below", "above", "first_out",
                 "worst", "changes", "last", "run_value", "run_start", "run_len", "best_run", "labels",
                 "other_labels", "run_t_last")

    def __init__(self, sig) -> None:
        self.sig = sig
        self.count = 0
        self.mean = 0.0
        self.m2 = 0.0
        self.lo: Optional[Tuple[float, float, Any]] = None   # (value as float, t, value as decoded)
        self.hi: Optional[Tuple[float, float, Any]] = None
        self.non_finite = 0
        self.below = 0
        self.above = 0
        self.first_out: Optional[Tuple[float, float]] = None
        self.worst: Optional[Tuple[float, float, float]] = None   # (distance, t, value)
        self.changes = 0
        self.last: Any = None
        self.run_value: Any = None
        self.run_start = 0.0
        self.run_t_last = 0.0
        self.run_len = 0
        self.best_run: Optional[Tuple[int, Any, float, float]] = None
        self.labels: Dict[str, int] = {}
        self.other_labels = 0

    def add(self, t: float, v: Any) -> None:
        if isinstance(v, float) and not math.isfinite(v):
            self.non_finite += 1
            return
        self.count += 1
        x = float(v)
        d = x - self.mean
        self.mean += d / self.count
        self.m2 += d * (x - self.mean)
        if self.lo is None or x < self.lo[0]:
            self.lo = (x, t, v)
        if self.hi is None or x > self.hi[0]:
            self.hi = (x, t, v)
        lo, hi = self.sig.minimum, self.sig.maximum
        dist = 0.0
        if lo is not None and x < lo:
            self.below += 1
            dist = lo - x
        elif hi is not None and x > hi:
            self.above += 1
            dist = x - hi
        if dist > 0:
            if self.first_out is None:
                self.first_out = (t, v)
            if self.worst is None or dist > self.worst[0]:
                self.worst = (dist, t, v)
        if self.count > 1 and v != self.last:
            self.changes += 1
        self.last = v
        if self.run_len and v == self.run_value:
            self.run_len += 1
            self.run_t_last = t
        else:
            self._close_run()
            self.run_value, self.run_start, self.run_t_last, self.run_len = v, t, t, 1
        lab = _choice(self.sig, v)
        if lab is not None:
            if lab in self.labels or len(self.labels) < MAX_LABELS:
                self.labels[lab] = self.labels.get(lab, 0) + 1
            else:
                self.other_labels += 1

    def _close_run(self) -> None:
        if self.run_len and (self.best_run is None or self.run_len > self.best_run[0]):
            self.best_run = (self.run_len, self.run_value, self.run_start, self.run_t_last)

    def result(self, t0: float) -> Dict[str, Any]:
        self._close_run()
        out: Dict[str, Any] = {"name": self.sig.name}
        out.update(_signal_meta(self.sig))
        out["count"] = self.count
        if self.non_finite:
            out["non_finite"] = self.non_finite
        if not self.count:
            return out
        std = math.sqrt(self.m2 / self.count) if self.count > 1 else 0.0
        out["min"] = {"value": _value(self.lo[2]), "t": _t(self.lo[1] - t0)}
        out["max"] = {"value": _value(self.hi[2]), "t": _t(self.hi[1] - t0)}
        out["mean"] = _num(self.mean, 12)
        out["std"] = _num(std, 12)
        out["changes"] = self.changes
        if self.best_run and self.best_run[0] > 1:
            n, v, a, b = self.best_run
            out["longest_constant_run"] = {"value": _value(v), "frames": n, "from_t": _t(a - t0),
                                           "to_t": _t(b - t0)}
        if self.sig.minimum is not None or self.sig.maximum is not None:
            out_of = {"below": self.below, "above": self.above}
            if self.first_out:
                out_of["first"] = {"t": _t(self.first_out[0] - t0), "value": _value(self.first_out[1])}
                out_of["worst"] = {"t": _t(self.worst[1] - t0), "value": _value(self.worst[2])}
            out["outside_dbc_range"] = out_of
        if self.labels:
            out["label_counts"] = self.labels
            if self.other_labels:
                out["label_counts_not_listed"] = self.other_labels
        return out


def stats(path: str, dbc: str, messages: Optional[Sequence[Any]] = None, channel: Optional[str] = None,
          start_s: Optional[float] = None, stop_s: Optional[float] = None, offset: int = 0,
          limit: int = DEFAULT_STATS_MESSAGES, seconds: float = SCAN_SECONDS) -> Dict[str, Any]:
    """Exact statistics for DBC messages over the whole window: timing against the DBC cycle
    time (gaps, jitter), frames the DBC cannot decode, and per signal min/max with times,
    mean, std, changes, the longest constant run, values outside the DBC range and enum counts."""
    path = admit_log(path)
    db = Dbc(admit_dbc(dbc))
    if offset < 0 or not 1 <= limit <= MAX_STATS_MESSAGES:
        raise CanSpectError(f"'offset' must be 0 or more and 'limit' between 1 and {MAX_STATS_MESSAGES}")
    explicit = messages is not None
    if explicit:
        picked = list(dict.fromkeys(db.find(m) for m in messages))
        if len(picked) > MAX_STATS_MESSAGES:
            raise CanSpectError(f"{len(picked)} messages named; at most {MAX_STATS_MESSAGES} per call")
    else:
        picked = list(db.db.messages)
    wanted = {(m.frame_id, bool(m.is_extended_frame)): m for m in picked}
    window = _Window(channel, start_s, stop_s)
    scan = LogScan(path)
    # keyed by (channel, ID, extended): a message forwarded onto two buses is two entries,
    # so a dropout on one bus is not hidden by the other
    Key = Tuple[str, int, bool]
    timing: Dict[Key, Timing] = {}
    sig_stats: Dict[Key, Dict[str, _SignalStats]] = {}
    failures: Dict[Key, Dict[str, int]] = {}
    lengths: Dict[Key, int] = {}
    stats_untracked = 0   # frames of (channel, message) pairs past MAX_STATS_KEYS
    first = last = None
    for f in _scan(path, window, seconds, scan):
        first = f.t if first is None else first
        last = f.t
        if f.remote or f.error:
            continue
        msg = wanted.get((f.id, f.ext))
        if msg is None:
            continue
        key = (f.channel, f.id, f.ext)
        tm = timing.get(key)
        if tm is None:
            if len(timing) >= MAX_STATS_KEYS:
                stats_untracked += 1
                continue
            tm = timing[key] = Timing(msg.cycle_time / 1000.0 if msg.cycle_time else None)
            sig_stats[key] = {s.name: _SignalStats(s) for s in msg.signals}
        tm.add(f.t)
        if len(f.data) != msg.length:
            lengths[key] = lengths.get(key, 0) + 1
        values, why = _decode(msg, f.data)
        if values is None:
            per = failures.setdefault(key, {})
            per[why or "unknown"] = per.get(why or "unknown", 0) + 1
            continue
        ss = sig_stats[key]
        for name, v in values.items():
            st = ss.get(name)
            if st is not None and v is not None:
                st.add(f.t, v)
    t0 = window.t0 if window.t0 is not None else 0.0
    out = _file_block(path, scan, window, first, last)
    if db.note:
        out["dbc_note"] = db.note
    by_message: Dict[Tuple[int, bool], List[str]] = {}
    for ch, frame_id, ext in sorted(timing):
        by_message.setdefault((frame_id, ext), []).append(ch)
    order: List[Tuple[Any, Optional[str]]] = []
    not_seen = []
    for m in picked:
        chans = by_message.get((m.frame_id, bool(m.is_extended_frame)))
        if chans:
            order.extend((m, ch) for ch in chans)
        else:
            not_seen.append(m.name)
            if explicit:
                order.append((m, None))
    page = order[offset:offset + limit]
    items = []
    for m, ch in page:
        entry: Dict[str, Any] = _message_summary(m)
        if ch is None:
            entry["frames"] = 0
            entry["note"] = "not in the log (or not in this window or channel)"
            items.append(entry)
            continue
        key = (ch, m.frame_id, bool(m.is_extended_frame))
        entry["channel"] = ch
        if len(by_message[(m.frame_id, bool(m.is_extended_frame))]) > 1:
            entry["also_on_channels"] = [c for c in by_message[(m.frame_id, bool(m.is_extended_frame))]
                                         if c != ch][:MAX_NAMES_LISTED]
        entry.update(timing[key].result(t0))
        if key in lengths:
            entry["frames_with_other_length"] = lengths[key]
        if key in failures:
            entry["frames_not_decoded"] = failures[key]
        entry["signals"] = [sig_stats[key][s.name].result(t0) for s in m.signals]
        items.append(entry)
    out["messages"] = {"total": len(order), "offset": offset, "returned": len(items), "items": items}
    if stats_untracked:
        out["messages"]["not_tracked"] = {
            "frames": stats_untracked,
            "note": f"more than {MAX_STATS_KEYS:,} channel and message pairs; name 'messages' or a 'channel'"}
    if offset + len(items) < len(order):
        out["messages"]["next_offset"] = offset + len(items)
    if not explicit:
        out["messages"]["listed"] = "DBC messages present in the log, in DBC order, one entry per channel"
        out["dbc_messages_not_in_log"] = {"count": len(not_seen), "names": not_seen[:MAX_NAMES_LISTED]}
    return out


# --- can_export --------------------------------------------------------------------
def export_csv(path: str, out: str, dbc: Optional[str] = None, message: Any = None,
               signals: Optional[Sequence[str]] = None, ids: Optional[Sequence[Any]] = None,
               channel: Optional[str] = None, start_s: Optional[float] = None, stop_s: Optional[float] = None,
               max_rows: int = DEFAULT_EXPORT_ROWS, overwrite: bool = False,
               seconds: float = EXPORT_SECONDS) -> Dict[str, Any]:
    """Write frames to a new CSV file.

    With ``dbc`` and ``message``: one row per frame of that message, a column per signal
    (and a ``<signal>_label`` column for signals with value labels). Without them: the raw
    frames (time, channel, ID, flags, DLC, data as hex), optionally only ``ids``.
    The file is written next to its destination and moved into place when complete.
    """
    src = admit_log(path)
    dbc_path = admit_dbc(dbc) if dbc is not None else None
    dest = admit_output(out, (src, dbc_path), bool(overwrite), EXPORT_SUFFIXES)
    if not 1 <= max_rows <= MAX_EXPORT_ROWS:
        raise CanSpectError(f"'max_rows' must be between 1 and {MAX_EXPORT_ROWS:,}")
    if message is not None and dbc_path is None:
        raise CanSpectError("Decoding 'message' needs a 'dbc'")
    if signals is not None and message is None:
        raise CanSpectError("'signals' needs a 'message'")
    msg = chosen = None
    if message is not None:
        if ids is not None:
            raise CanSpectError("Give either 'message' (decoded export) or 'ids' (raw export), not both")
        db = Dbc(dbc_path)
        msg = db.find(message)
        chosen = _pick_signals(msg, signals)
    id_filter = None
    if ids is not None:
        id_filter = {parse_key(i) for i in ids}
    window = _Window(channel, start_s, stop_s)
    scan = LogScan(src)
    delim = "\t" if dest.lower().endswith(".tsv") else ","
    tmp = _new_temp(dest)
    written = 0
    skipped: Dict[str, int] = {}
    more = False
    first = last = None
    try:
        with open(tmp, "w", newline="", encoding="utf-8") as fh:
            w = csv.writer(fh, delimiter=delim)
            if msg is not None:
                labelled = [s for s in chosen if s.choices]
                header = ["t", "channel"] + [_safe_text(s.name) for s in chosen]
                header += [_safe_text(s.name + "_label") for s in labelled]
                w.writerow(header)
                key = (msg.frame_id, bool(msg.is_extended_frame))
                for f in _scan(src, window, seconds, scan):
                    first = f.t if first is None else first
                    last = f.t
                    if (f.id, f.ext) != key or f.remote or f.error:
                        continue
                    if written >= max_rows:
                        more = True
                        break
                    values, why = _decode(msg, f.data)
                    if values is None:
                        skipped[why or "unknown"] = skipped.get(why or "unknown", 0) + 1
                        continue
                    row = [repr(_t(f.t - window.t0)), _safe_text(f.channel)]
                    row += [_cell(values.get(s.name)) for s in chosen]
                    row += [_safe_text(_choice(s, values.get(s.name)) or "") for s in labelled]
                    w.writerow(row)
                    written += 1
            else:
                w.writerow(["t", "channel", "id", "extended", "flags", "dlc", "data"])
                for f in _scan(src, window, seconds, scan):
                    first = f.t if first is None else first
                    last = f.t
                    if id_filter is not None and (f.error or (f.id, f.ext) not in id_filter):
                        continue
                    if written >= max_rows:
                        more = True
                        break
                    flags = "".join(c for c, on in (("E", f.error), ("R", f.remote), ("F", f.fd)) if on)
                    w.writerow([repr(_t(f.t - window.t0)), _safe_text(f.channel), id_text(f.id, f.ext),
                                "1" if f.ext else "0", flags, f.dlc, f.data.hex().upper()])
                    written += 1
        if overwrite:
            if os.path.exists(dest):
                try:
                    os.chmod(tmp, stat.S_IMODE(os.stat(dest).st_mode))
                except OSError:
                    pass
            os.replace(tmp, dest)
        else:
            _move_new(tmp, dest)
    except CanSpectError:
        raise
    except (OSError, ValueError) as exc:  # ValueError: a name Windows will not accept
        raise CanSpectError(f"Could not write {text(dest)}: {os_reason(exc)}"
                           + (" (is it open in another program?)" if os.name == "nt"
                              and isinstance(exc, PermissionError) else "")) from None
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    result = _file_block(src, scan, window, first, last)
    result.update({"out": dest, "rows": written, "bytes": os.path.getsize(dest)})
    if msg is not None:
        result["message"] = _message_summary(msg)
        if db.note:
            result["dbc_note"] = db.note
        result["columns"] = ["t", "channel"] + [s.name for s in chosen] + [
            s.name + "_label" for s in chosen if s.choices]
        if skipped:
            result["frames_not_decoded"] = skipped
    else:
        result["columns"] = ["t", "channel", "id", "extended", "flags", "dlc", "data"]
    if more:
        result["truncated"] = f"stopped at max_rows ({max_rows:,}); more frames match"
    return result


def _move_new(tmp: str, dest: str) -> None:
    """Move the finished export to ``dest`` only if nothing has been created there meanwhile."""
    exists = CanSpectError(f"{text(dest)} was created while exporting; it was left as it is. "
                          "Pass overwrite=true to replace it.")
    if os.name == "nt":
        try:
            os.rename(tmp, dest)  # Windows: fails if dest exists
        except FileExistsError:
            raise exists from None
        return
    try:
        os.link(tmp, dest)  # POSIX: fails if dest exists; the caller removes tmp
    except FileExistsError:
        raise exists from None
    except OSError:  # no hard links on this file system: the check below leaves a short window
        if os.path.lexists(dest):
            raise exists from None
        os.rename(tmp, dest)


def _new_temp(dest: str) -> str:
    """Create an empty file next to ``dest``; created like any new file, so the umask applies."""
    folder = os.path.dirname(dest)
    for _ in range(100):
        tmp = os.path.join(folder, f".canspect-{os.urandom(6).hex()}.partial")
        try:
            os.close(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666))
            return tmp
        except FileExistsError:
            continue
        except (OSError, ValueError) as exc:
            raise CanSpectError(f"Could not write in {text(folder)}: {os_reason(exc)}") from None
    raise CanSpectError(f"Could not create a temporary file in {text(folder)}")


def _cell(v: Any) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, float):
        return repr(v) if math.isfinite(v) else ("nan" if math.isnan(v) else ("inf" if v > 0 else "-inf"))
    if isinstance(v, int):
        return str(v)
    return _safe_text(str(v))


_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
# A formula character right after a separator: a spreadsheet that splits on ; or tab (many
# locales) would start a cell there.
_SEPARATED_FORMULA = re.compile(r"""([,;\t]\s*"?)([=+\-@])""")


def _safe_text(value: str) -> str:
    """Text a spreadsheet will not run as a formula."""
    value = _SEPARATED_FORMULA.sub(r"\1'\2", value)
    return "'" + value if value.startswith(_FORMULA_START) else value
