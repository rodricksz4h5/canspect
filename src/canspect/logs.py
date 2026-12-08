"""Reading CAN log files: candump (-l), Vector ASC and Vector BLF.

Frames come out as :class:`Frame` objects in file order. Nothing a file contains is
ever put into an error message: a line that cannot be read is counted and its line
number kept, so a file that is not a CAN log is never echoed back to the caller.

Every reader is bounded: lines longer than ``MAX_LINE`` are skipped without being held
in memory, BLF objects and containers are size-checked against the file before they are
read or decompressed, and reading stops at the caller's deadline (``stopped`` says so).
"""

from __future__ import annotations

import datetime as _dt
import io
import math
import os
import re
import struct
import time
import zlib
from typing import Dict, Iterator, List, Optional

from .paths import CanSpectError, text

LOG_SUFFIXES = (".log", ".asc", ".blf")
FORMATS = {".log": "candump", ".asc": "asc", ".blf": "blf"}
MAX_BAD_LINES_LISTED = 5
SNIFF_BYTES = 4096
MAX_LINE = 4096                # characters; a CAN FD line with 64 bytes is under 500
MAX_CHANNEL_NAME = 64
CHECK_EVERY = 4096             # lines between deadline checks
BLF_MAGIC = b"LOGG"
CAN_ERR_FLAG = 0x20000000      # set in the ID of a SocketCAN error frame
FD_LENGTHS = (0, 1, 2, 3, 4, 5, 6, 7, 8, 12, 16, 20, 24, 32, 48, 64)

# BLF limits. Vector's containers hold about 128 KiB; CAN objects are under 200 bytes.
BLF_MAX_HEADER = 1 << 20
BLF_MAX_CONTAINER = 16 << 20   # compressed or uncompressed size of one container
BLF_MAX_OBJECT = 1 << 20       # larger objects that are not CAN frames are skipped unread


class Frame:
    """One frame of a log.

    ``channel`` is the interface name (candump) or the 1-based channel (ASC, BLF).
    ``dlc`` is the DLC code on the wire (0 to 15); ``data`` holds the payload bytes.
    """

    __slots__ = ("t", "channel", "id", "ext", "error", "remote", "fd", "dlc", "data")

    def __init__(self, t: float, channel: str, id: int, ext: bool, error: bool, remote: bool, fd: bool,
                 dlc: int, data: bytes) -> None:
        self.t = t
        self.channel = channel
        self.id = id
        self.ext = ext
        self.error = error
        self.remote = remote
        self.fd = fd
        self.dlc = dlc
        self.data = data


def id_text(frame_id: int, ext: bool) -> str:
    """0x123 for an 11-bit ID, 0x18FEF100 (eight digits) for a 29-bit one."""
    return f"0x{frame_id:08X}" if ext else f"0x{frame_id:03X}"


def _valid_id(frame_id: int, ext: bool) -> bool:
    return 0 <= frame_id <= (0x1FFFFFFF if ext else 0x7FF)


class LogScan:
    """One pass over a log. After iterating, ``bad_lines`` and ``stopped`` say what was skipped.

    ``clock`` says what the timestamps are: ``utc`` (candump: seconds since 1970),
    ``file`` (BLF: the wall-clock time the file records; BLF does not store a time zone)
    or ``relative`` (ASC: seconds from the start of the measurement).
    """

    def __init__(self, path: str, deadline: Optional[float] = None, budget: Optional[float] = None) -> None:
        self.path = path
        self.format = FORMATS[os.path.splitext(path)[1].lower()]
        self.clock = {"candump": "utc", "blf": "file", "asc": "relative"}[self.format]
        self.deadline = deadline
        self.budget = budget
        self.bad_lines = 0
        self.bad_line_numbers: List[int] = []
        self.bad_reasons: Dict[str, int] = {}
        self.bad_frames = 0            # frames with an impossible ID, timestamp or layout
        self.skipped_objects = 0       # BLF objects too large to read that were not CAN frames
        self.stopped: Optional[str] = None   # why reading ended before the end of the file
        self.frames_read = 0
        _sniff(path, self.format)

    def notes(self) -> dict:
        out: dict = {}
        if self.bad_lines:
            out["unreadable_lines"] = {"count": self.bad_lines, "first_line_numbers": self.bad_line_numbers,
                                       "reasons": dict(self.bad_reasons)}
        if self.bad_frames:
            out["unreadable_frames"] = self.bad_frames
        if self.skipped_objects:
            out["large_non_can_objects_skipped"] = self.skipped_objects
        if self.stopped:
            out["incomplete"] = self.stopped
        return out

    def __iter__(self) -> Iterator[Frame]:
        if self.format == "candump":
            yield from self._candump()
        elif self.format == "blf":
            yield from self._blf()
        else:
            yield from self._asc()

    # --- shared ------------------------------------------------------------------
    def _bad(self, line_no: int, reason: str) -> None:
        self.bad_lines += 1
        self.bad_reasons[reason] = self.bad_reasons.get(reason, 0) + 1
        if len(self.bad_line_numbers) < MAX_BAD_LINES_LISTED:
            self.bad_line_numbers.append(line_no)

    def out_of_time(self) -> bool:
        if self.deadline is not None and time.monotonic() > self.deadline:
            budget = f"of {self.budget:g} s " if self.budget is not None else ""
            self.stopped = f"time budget {budget}used after {self.frames_read:,} frames"
            return True
        return False

    def _open_text(self, encoding: str):
        try:
            return open(self.path, "r", encoding=encoding, errors="replace", newline=None)
        except OSError as exc:
            raise CanSpectError(f"Cannot open {text(self.path)}: {exc.strerror or type(exc).__name__}") from None

    def lines(self, fh) -> Iterator[tuple]:
        """(line number, line). A line over MAX_LINE characters is counted as unreadable and
        skipped without being held whole; reading stops at the deadline."""
        n = 0
        while True:
            line = fh.readline(MAX_LINE + 1)
            if not line:
                return
            n += 1
            if n % CHECK_EVERY == 0 and self.out_of_time():
                return
            if len(line) > MAX_LINE and not line.endswith("\n"):
                self._bad(n, f"longer than {MAX_LINE} characters")
                while True:  # drop the rest of the long line
                    more = fh.readline(MAX_LINE + 1)
                    if not more or more.endswith("\n"):
                        break
                continue
            yield n, line

    # --- candump -----------------------------------------------------------------
    def _candump(self) -> Iterator[Frame]:
        with self._open_text("utf-8") as fh:
            for n, line in self.lines(fh):
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                frame = parse_candump_line(line)
                if frame is None:
                    self._bad(n, _candump_reason(line))
                    continue
                self.frames_read += 1
                yield frame

    # --- ASC (python-can) --------------------------------------------------------
    def _asc(self) -> Iterator[Frame]:
        import can  # imported here: python-can is slow to import and candump does not need it

        # Vector tools write ASC in the Windows code page; cp1252 decodes every byte, so a
        # German month name in the header reads the same on every system.
        fh = self._open_text("cp1252")
        try:
            reader = can.ASCReader(_BoundedText(fh, self))
        except Exception as exc:  # python-can raises many types for a damaged file
            fh.close()
            raise CanSpectError(f"{text(self.path)} is not an ASC file python-can can read "
                               f"({type(exc).__name__})") from None
        try:
            it = iter(reader)
            while True:
                try:
                    msg = next(it)
                except StopIteration:
                    break
                except Exception as exc:
                    # the reader cannot go on; what was read so far is still reported
                    self.stopped = (f"reading stopped after frame {self.frames_read:,}: python-can could not "
                                    f"read the rest of the file ({type(exc).__name__})")
                    break
                frame = _from_python_can(msg)
                if frame is None:
                    self.bad_frames += 1
                    continue
                self.frames_read += 1
                yield frame
        finally:
            fh.close()

    # --- BLF ---------------------------------------------------------------------
    def _blf(self) -> Iterator[Frame]:
        try:
            fh = open(self.path, "rb")
        except OSError as exc:
            raise CanSpectError(f"Cannot open {text(self.path)}: {exc.strerror or type(exc).__name__}") from None
        with fh:
            yield from _BlfReader(fh, self).frames()


class _BoundedText(io.TextIOBase):
    """The text python-can's ASCReader reads: long lines dropped, reading ends at the deadline."""

    def __init__(self, fh, scan: LogScan) -> None:
        self._it = (line for _, line in scan.lines(fh))

    def __iter__(self):
        return self._it

    def __next__(self):
        return next(self._it)

    def readline(self, size: int = -1) -> str:
        return next(self._it, "")

    def readable(self) -> bool:
        return True


def _sniff(path: str, fmt: str) -> None:
    """Refuse a file that is plainly not of its format, without saying what it holds."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(SNIFF_BYTES)
    except OSError as exc:
        raise CanSpectError(f"Cannot open {text(path)}: {exc.strerror or type(exc).__name__}") from None
    if fmt == "blf":
        if not head.startswith(BLF_MAGIC):
            raise CanSpectError(f"{text(path)} is not a BLF file (it does not start with LOGG)")
    elif b"\x00" in head:
        raise CanSpectError(f"{text(path)} is not a text {'candump' if fmt == 'candump' else 'ASC'} log")


# --- candump -------------------------------------------------------------------------
# (1700000000.123456) can0 123#DEADBEEF   classic; R for remote; ## for CAN FD; optional trailing flag
_CANDUMP = re.compile(r"^\((\d{1,12}(?:\.\d{0,12})?)\)\s+(\S{1,%d})\s+([0-9A-Fa-f]{1,8})(#{1,3})(\S*)(?:\s+\S+)?$"
                      % MAX_CHANNEL_NAME)
_HEX = re.compile(r"^(?:[0-9A-Fa-f]{2})*$")
_REMOTE = re.compile(r"^[Rr](?:([0-8])(?:_([9A-Fa-f]))?)?$")


def parse_candump_line(line: str) -> Optional[Frame]:
    """A Frame for one candump -l line, or None if the line is not one."""
    m = _CANDUMP.match(line)
    if not m:
        return None
    ts, iface, ident, hashes, payload = m.groups()
    t = float(ts)
    frame_id = int(ident, 16)
    ext = len(ident) > 3
    if hashes == "###":
        return None  # CAN XL: not supported
    if ext and frame_id & CAN_ERR_FLAG:
        data = _hex(payload)
        if data is None or len(data) > 8:
            return None
        return Frame(t, iface, frame_id & 0x1FFFFFFF, True, True, False, False, len(data), data)
    if not _valid_id(frame_id, ext):
        return None
    if hashes == "##":
        if not payload:
            return None
        data = _hex(payload[1:])  # the first nibble is the FD flags (BRS, ESI)
        if data is None or len(data) not in FD_LENGTHS:
            return None
        return Frame(t, iface, frame_id, ext, False, False, True, FD_LENGTHS.index(len(data)), data)
    if payload[:1] in ("R", "r"):
        r = _REMOTE.match(payload)
        if not r:
            return None
        length, raw_dlc = r.groups()
        if raw_dlc and length != "8":
            return None
        dlc = int(raw_dlc, 16) if raw_dlc else int(length or 0)
        return Frame(t, iface, frame_id, ext, False, True, False, dlc, b"")
    # classic data, optionally followed by _<dlc> for a DLC 9..15 frame
    data_part, _, dlc_part = payload.partition("_")
    data = _hex(data_part)
    if data is None or len(data) > 8:
        return None
    dlc = len(data)
    if dlc_part:
        if not (len(dlc_part) == 1 and dlc_part in "9ABCDEFabcdef" and len(data) == 8):
            return None
        dlc = int(dlc_part, 16)
    return Frame(t, iface, frame_id, ext, False, False, False, dlc, data)


def _candump_reason(line: str) -> str:
    """Why a line is not a frame, in words that never quote the line."""
    m = _CANDUMP.match(line)
    if not m:
        return "not a candump frame line"
    ident, hashes = m.group(3), m.group(4)
    if hashes == "###":
        return "CAN XL frame (not supported)"
    if len(ident) <= 3 and int(ident, 16) > 0x7FF:
        return "11-bit ID above 0x7FF"
    if len(ident) > 3 and int(ident, 16) > 0x1FFFFFFF and not int(ident, 16) & CAN_ERR_FLAG:
        return "29-bit ID out of range"
    return "malformed data or length"


def _hex(s: str) -> Optional[bytes]:
    if not _HEX.match(s):
        return None
    return bytes.fromhex(s)


# --- python-can (ASC) ----------------------------------------------------------------
def _dlc_code(length: int) -> int:
    """python-can gives a length (12 for DLC 9 and so on); the DLC code is what Vector shows."""
    if length > 8 and length in FD_LENGTHS:
        return FD_LENGTHS.index(length)
    return min(max(length, 0), 15)


def _from_python_can(msg) -> Optional[Frame]:
    ch = msg.channel
    if isinstance(ch, int):
        ch = str(ch + 1)  # python-can numbers Vector channels from 0; Vector tools from 1
    elif ch is None:
        ch = "1"
    else:
        ch = text(ch)[:MAX_CHANNEL_NAME]
    try:
        t = float(msg.timestamp)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(t):
        return None
    frame_id = int(msg.arbitration_id)
    ext = bool(msg.is_extended_id)
    error = bool(msg.is_error_frame)
    if not error and not _valid_id(frame_id, ext):
        return None
    data = bytes(msg.data or b"")[:64]
    return Frame(t, ch, frame_id & 0x1FFFFFFF, ext, error, bool(msg.is_remote_frame), bool(msg.is_fd),
                 _dlc_code(int(msg.dlc)), data)


# --- BLF -----------------------------------------------------------------------------
# Object layouts as in Vector's binlog headers (python-can, the test oracle, reads the same).
_FILE_HEADER = struct.Struct("<4sL8BQQLL8H8H")
_OBJ_BASE = struct.Struct("<4sHHLL")           # LOBJ, header size, header version, object size, type
_OBJ_V1 = struct.Struct("<LHHQ")               # flags, client index, object version, timestamp
_OBJ_V2 = struct.Struct("<LBxHQ8x")            # flags, timestamp status, object version, timestamp
_CONTAINER = struct.Struct("<H6xL4x")          # compression method, uncompressed size
_CAN_MSG = struct.Struct("<HBBL8s")            # channel, flags, dlc, id, data
_CAN_ERROR = struct.Struct("<HH")              # channel, length
_CAN_ERROR_EXT = struct.Struct("<HHLBBBxLLH2x8s")
_CAN_FD_MSG = struct.Struct("<HBBLLBBB5x64s")  # channel, flags, dlc, id, length, bits, fd flags, valid bytes
_CAN_FD_64 = struct.Struct("<BBBBLLLLLLLHBBL")

_T_CAN_MESSAGE, _T_CAN_ERROR, _T_CONTAINER, _T_CAN_ERROR_EXT = 1, 2, 10, 73
_T_CAN_MESSAGE2, _T_CAN_FD, _T_CAN_FD_64 = 86, 100, 101
_CAN_TYPES = (_T_CAN_MESSAGE, _T_CAN_ERROR, _T_CAN_ERROR_EXT, _T_CAN_MESSAGE2, _T_CAN_FD, _T_CAN_FD_64)
_CAN_EXT_FLAG = 0x80000000


def _systemtime(fields) -> float:
    """The BLF header's SYSTEMTIME as seconds, its fields taken as they are (no time zone)."""
    year, month, _weekday, day, hour, minute, second, ms = fields
    try:
        return _dt.datetime(year, month, day, hour, minute, second, ms * 1000,
                            tzinfo=_dt.timezone.utc).timestamp()
    except (ValueError, OverflowError):
        return 0.0


class _BlfReader:
    """A BLF reader that checks every size against the file before reading or inflating."""

    def __init__(self, fh, scan: LogScan) -> None:
        self.fh = fh
        self.scan = scan
        self.size = os.fstat(fh.fileno()).st_size
        self.buf = bytearray()   # inner objects not yet complete
        self.skip = 0            # bytes still to drop of a large non-CAN object
        self.start = 0.0

    def _stop(self, why: str) -> None:
        self.scan.stopped = f"reading stopped after frame {self.scan.frames_read:,}: {why}"

    def frames(self) -> Iterator[Frame]:
        head = self.fh.read(_FILE_HEADER.size)
        if len(head) < _FILE_HEADER.size:
            raise CanSpectError(f"{text(self.scan.path)} is not a BLF file (the header is cut off)")
        fields = _FILE_HEADER.unpack(head)
        header_size = fields[1]
        if not _FILE_HEADER.size <= header_size <= min(BLF_MAX_HEADER, self.size):
            raise CanSpectError(f"{text(self.scan.path)} is not a BLF file (impossible header size)")
        self.start = _systemtime(fields[14:22])
        pos = header_size
        self.fh.seek(pos)
        objects = 0
        while True:
            objects += 1
            if objects % 16 == 0 and self.scan.out_of_time():
                return
            base = self.fh.read(_OBJ_BASE.size)
            if not base:
                break
            if len(base) < _OBJ_BASE.size or base[:4] != b"LOBJ":
                # zero padding at the end of a file is normal; anything else after it is damage
                if base.strip(b"\x00") or not self._zeros_to_end():
                    self._stop(f"no object at byte {pos:,} (damaged file)")
                break
            sig, _hsize, _hver, obj_size, obj_type = _OBJ_BASE.unpack(base)
            if obj_size < _OBJ_BASE.size:
                self._stop(f"impossible object size at byte {pos:,} (damaged file)")
                return
            body_len = obj_size - _OBJ_BASE.size
            if pos + obj_size > self.size:
                # a file cut off by a crash: read the frames the last container still holds
                if obj_type == _T_CONTAINER and obj_size <= BLF_MAX_CONTAINER:
                    data = self._inflate(self.fh.read(body_len), pos)
                    if data:
                        yield from self._inner(data)
                if not self.scan.stopped:
                    self._stop(f"the file ends inside an object at byte {pos:,} (cut off)")
                return
            if obj_type == _T_CONTAINER:
                if obj_size > BLF_MAX_CONTAINER:
                    self._stop(f"a container at byte {pos:,} is larger than {BLF_MAX_CONTAINER:,} bytes")
                    return
                data = self._inflate(self.fh.read(body_len), pos)
                if data is None:
                    return
                yield from self._inner(data)
                if self.scan.stopped:
                    return
            elif obj_type in _CAN_TYPES and obj_size <= BLF_MAX_OBJECT:
                # an object outside any container
                frame = self._object(base + self.fh.read(body_len), 0)
                if frame is not None:
                    yield frame
            pos += obj_size + obj_size % 4
            self.fh.seek(pos)
        # what is left in the buffer may be the padding after the last object
        if self.skip or (self.buf and bytes(self.buf).strip(b"\x00")):
            self._stop("the last object is cut off")

    def _zeros_to_end(self) -> bool:
        """True if the rest of the file is zero bytes (read in blocks, within the deadline)."""
        while True:
            block = self.fh.read(1 << 20)
            if not block:
                return True
            if block.strip(b"\x00"):
                return False
            if self.scan.out_of_time():
                return True

    def _inflate(self, body: bytes, pos: int) -> Optional[bytes]:
        head = _CONTAINER.size
        if len(body) < head:
            self._stop(f"a damaged container at byte {pos:,}")
            return None
        method, declared = _CONTAINER.unpack_from(body, 0)
        payload = body[head:]
        if method == 0:
            return payload
        if method != 2:
            self._stop(f"a container at byte {pos:,} uses an unknown compression ({method})")
            return None
        if declared > BLF_MAX_CONTAINER:
            self._stop(f"a container at byte {pos:,} declares {declared:,} bytes of data")
            return None
        z = zlib.decompressobj()
        try:
            data = z.decompress(payload, declared + 1)
        except zlib.error:
            self._stop(f"a container at byte {pos:,} does not decompress (damaged file)")
            return None
        if len(data) > declared or z.unconsumed_tail:
            self._stop(f"a container at byte {pos:,} holds more data than it declares (damaged file)")
            return None
        return data

    def _inner(self, data: bytes) -> Iterator[Frame]:
        if self.skip:
            drop = min(self.skip, len(data))
            self.skip -= drop
            data = data[drop:]
        buf = self.buf
        buf += data
        p = 0
        n = len(buf)
        seen = 0
        while n - p >= _OBJ_BASE.size:
            seen += 1
            if seen % CHECK_EVERY == 0 and self.scan.out_of_time():
                del buf[:]
                return
            if buf[p:p + 4] != b"LOBJ":
                # objects in a container may be padded; the next one starts within 8 bytes
                q = buf.find(b"LOBJ", p, p + 8)
                if q < 0:
                    if n - p >= 8:
                        del buf[:]
                        self._stop("an object inside a container is damaged")
                        return
                    break
                p = q
                continue
            _sig, _hsize, _hver, obj_size, obj_type = _OBJ_BASE.unpack_from(buf, p)
            if obj_size < _OBJ_BASE.size:
                del buf[:]
                self._stop("an object inside a container has an impossible size")
                return
            if obj_size > BLF_MAX_OBJECT:
                if obj_type in _CAN_TYPES:
                    del buf[:]
                    self._stop("a CAN object inside a container has an impossible size")
                    return
                self.scan.skipped_objects += 1
                if n - p >= obj_size:
                    p += obj_size
                    continue
                self.skip = obj_size - (n - p)
                p = n
                break
            if n - p < obj_size:
                break  # continues in the next container
            if obj_type in _CAN_TYPES:
                frame = self._object(buf, p)
                if frame is not None:
                    yield frame
            p += obj_size
        del buf[:p]

    def _object(self, data, p: int) -> Optional[Frame]:
        _sig, _hsize, hver, obj_size, obj_type = _OBJ_BASE.unpack_from(data, p)
        end = p + obj_size
        q = p + _OBJ_BASE.size
        try:
            if hver == 1:
                flags, _ci, _ov, stamp = _OBJ_V1.unpack_from(data, q)
                q += _OBJ_V1.size
            elif hver == 2:
                flags, _ts, _ov, stamp = _OBJ_V2.unpack_from(data, q)
                q += _OBJ_V2.size
            else:
                self.scan.bad_frames += 1
                return None
            t = self.start + stamp * (1e-5 if flags == 1 else 1e-9)

            def body(layout: struct.Struct):
                if q + layout.size > end:
                    raise struct.error("object shorter than its layout")
                return layout.unpack_from(data, q)

            if obj_type in (_T_CAN_MESSAGE, _T_CAN_MESSAGE2):
                ch, mflags, dlc, raw_id, payload = body(_CAN_MSG)
                remote = bool(mflags & 0x80)
                return self._frame(t, ch, raw_id, False, remote, False, dlc,
                                   b"" if remote else payload[:min(dlc, 8)])
            if obj_type == _T_CAN_ERROR:
                ch, _length = body(_CAN_ERROR)
                return self._frame(t, ch, 0, True, False, False, 0, b"")
            if obj_type == _T_CAN_ERROR_EXT:
                m = body(_CAN_ERROR_EXT)
                ch, dlc, raw_id, payload = m[0], m[5], m[7], m[9]
                return self._frame(t, ch, raw_id, True, False, False, dlc, payload[:min(dlc, 8)])
            if obj_type == _T_CAN_FD:
                ch, mflags, dlc, raw_id, _fl, _bits, fd_flags, valid, payload = body(_CAN_FD_MSG)
                remote = bool(mflags & 0x80)
                return self._frame(t, ch, raw_id, False, remote, bool(fd_flags & 0x1), dlc,
                                   b"" if remote else payload[:min(valid, 64)])
            if obj_type == _T_CAN_FD_64:
                m = body(_CAN_FD_64)
                ch, dlc, valid, raw_id, fd_flags, ext_off = m[0], m[1], min(m[2], 64), m[4], m[6], m[13]
                remote = bool(fd_flags & 0x0010)
                start = q + _CAN_FD_64.size
                room = (p + ext_off if ext_off else end) - start
                payload = bytes(data[start:start + max(0, min(valid, room))]).ljust(valid, b"\x00")
                return self._frame(t, ch, raw_id, False, remote, bool(fd_flags & 0x1000), dlc,
                                   b"" if remote else payload)
        except struct.error:
            self.scan.bad_frames += 1
        return None

    def _frame(self, t: float, ch: int, raw_id: int, error: bool, remote: bool, fd: bool, dlc: int,
               data: bytes) -> Optional[Frame]:
        ext = bool(raw_id & _CAN_EXT_FLAG)
        frame_id = raw_id & 0x1FFFFFFF
        if not error and not _valid_id(frame_id, ext):
            self.scan.bad_frames += 1
            return None
        self.scan.frames_read += 1
        return Frame(t, str(ch), frame_id, ext, error, remote, fd, min(dlc, 15), bytes(data))
