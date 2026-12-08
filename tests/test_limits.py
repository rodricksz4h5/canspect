"""Regression tests for the independent review: channels, hostile files, budgets and caps."""

import csv
import os
import struct
import time
import zlib

import can
import pytest

from canspect import core, tools
from canspect.logs import LogScan
from canspect.paths import CanSpectError

from conftest import engine_data, engine_frames, write_candump, write_python_can


# --- one message on two buses ---------------------------------------------------------
def _two_buses(tmp_path):
    frames = []
    for i in range(1000):      # Engine's DBC cycle is 10 ms
        if not 400 <= i < 600:   # can0 drops out for 2 s; can1 keeps going
            frames.append((i * 0.01, 0x123, False, engine_data(10, 0, 20), "can0"))
        frames.append((i * 0.01 + 0.0005, 0x123, False, engine_data(90, 3, 20), "can1"))
    return write_candump(tmp_path / "two.log", frames)


def test_stats_keeps_channels_apart(tmp_path, dbc):
    out = core.stats(_two_buses(tmp_path), dbc, messages=["Engine"])
    items = {m["channel"]: m for m in out["messages"]["items"]}
    assert set(items) == {"can0", "can1"} and items["can0"]["also_on_channels"] == ["can1"]
    assert items["can0"]["gaps"]["count"] == 1 and items["can0"]["gaps"]["longest"]["length_ms"] == 2010.0
    assert items["can1"]["gaps"]["count"] == 0
    speed0 = next(s for s in items["can0"]["signals"] if s["name"] == "Speed")
    assert speed0["min"]["value"] == speed0["max"]["value"] == 10.0


def test_decode_needs_channel_when_on_two_buses(tmp_path, dbc):
    p = _two_buses(tmp_path)
    with pytest.raises(CanSpectError, match="more than one channel"):
        core.decode(p, dbc, "Engine")
    out = core.decode(p, dbc, "Engine", signals=["Speed"], channel="can1")
    assert out["message"]["channel"] == "can1"
    assert {v for _, v in out["signals"][0]["points"]} == {90.0}


def test_unknown_channel_is_an_error(tmp_path, dbc):
    p = _two_buses(tmp_path)
    with pytest.raises(CanSpectError, match="Channels in the log: can0, can1"):
        core.info(p, channel="CAN0")
    with pytest.raises(CanSpectError, match="No frames on channel '1'"):
        core.stats(p, dbc, channel="1")


# --- decode points ------------------------------------------------------------------
def test_multiplexed_signals_get_their_own_points(tmp_path, dbc):
    frames = [(i * 0.01, 0x18FEF100, True, bytes([1 + i % 2, (i // 2) % 2, 0, 0, 0, 0, 0, 0])) for i in range(4000)]
    out = core.decode(write_candump(tmp_path / "m.log", frames), dbc, "Body", max_points=100)
    sigs = {s["name"]: s for s in out["signals"]}
    assert sigs["DoorFL"]["count"] == 2000
    assert 90 <= len(sigs["DoorFL"]["points"]) <= 100   # not a third of the budget


def test_default_points_shrink_with_many_signals(tmp_path):
    names = [f"S{i}" for i in range(40)]
    d = tmp_path / "many.dbc"
    d.write_text('VERSION ""\nNS_ :\nBS_:\nBU_: X\nBO_ 1 M: 8 X\n' + "".join(
        f' SG_ {n} : {i}|1@1+ (1,0) [0|1] "" X\n' for i, n in enumerate(names)), encoding="ascii")
    frames = [(i * 0.001, 1, False, os.urandom(8)) for i in range(20000)]
    p = write_candump(tmp_path / "a.log", frames)
    out = core.decode(p, str(d), "M")
    assert all(len(s["points"]) <= core.POINT_BUDGET // 40 for s in out["signals"])
    with pytest.raises(CanSpectError, match="name fewer 'signals'"):
        core.decode(p, str(d), "M", max_points=5000)


# --- DBC IDs ------------------------------------------------------------------------
def test_widened_ids_keep_float_signals(tmp_path):
    d = tmp_path / "f.dbc"
    d.write_text('VERSION ""\nNS_ :\nBS_:\nBU_: X\nBO_ 419430400 M: 4 X\n SG_ F : 0|32@1- (1,0) [0|0] "" X\n'
                 'SIG_VALTYPE_ 419430400 F : 1;\n', encoding="ascii")
    p = write_candump(tmp_path / "a.log", [(0.0, 419430400, True, struct.pack("<f", 3.5))])
    out = core.decode(p, str(d), "M")
    assert out["signals"][0]["points"] == [[0.0, 3.5]]


# --- export ID filter ---------------------------------------------------------------
def test_export_ids_tell_11_from_29_bit(tmp_path):
    frames = [(0.0, 0x123, False, b"\x01"), (0.1, 0x123, True, b"\x02")]
    p = write_candump(tmp_path / "a.log", frames)
    for ref, want in (("0x123", "0x123"), ("0x00000123", "0x00000123")):
        out = tmp_path / f"{want}.csv"
        core.export_csv(p, str(out), ids=[ref])
        rows = list(csv.reader(open(out, encoding="utf-8")))
        assert [r[2] for r in rows[1:]] == [want]


# --- text files: long lines, the time budget, encodings -------------------------------
def test_long_line_is_skipped_not_held(tmp_path):
    p = tmp_path / "a.log"
    with open(p, "w", encoding="ascii") as fh:
        fh.write("(1.0) can0 123#11\n" + "x" * 3_000_000 + "\n(2.0) can0 123#22\n")
    out = core.info(str(p))
    assert out["frames"]["frames"] == 2
    assert out["unreadable_lines"] == {"count": 1, "first_line_numbers": [2],
                                       "reasons": {"longer than 4096 characters": 1}}


def test_unreadable_reasons(tmp_path):
    p = tmp_path / "a.log"
    p.write_text("(1.0) can0 FFF#00\n(1.0) can0 123###11\nhello\n(1.0) can0 123#1\n(2.0) can0 123#22\n",
                 encoding="ascii")
    out = core.info(str(p))
    assert out["frames"]["frames"] == 1
    assert out["unreadable_lines"]["reasons"] == {"11-bit ID above 0x7FF": 1, "CAN XL frame (not supported)": 1,
                                                  "not a candump frame line": 1, "malformed data or length": 1}


def test_budget_counts_lines_without_frames(tmp_path, monkeypatch):
    p = tmp_path / "notes.log"
    p.write_text("not a frame\n" * 20000, encoding="ascii")
    monkeypatch.setattr(core, "_deadline", lambda seconds: time.monotonic() - 1)
    out = core.info(str(p))
    assert "time budget" in out["incomplete"]
    assert out["unreadable_lines"]["count"] < 20000


def test_asc_in_windows_code_page(tmp_path):
    p = tmp_path / "de.asc"
    body = ("date Mo Mär 4 10:00:00.000 2024\nbase hex  timestamps absolute\nno internal events logged\n"
            "Begin Triggerblock Mo Mär 4 10:00:00.000 2024\n"
            + "".join(f"   {i * 0.01:.6f} 1  123             Rx   d 2 11 22\n" for i in range(50))
            + "End TriggerBlock\n")
    p.write_bytes(body.encode("cp1252"))
    out = core.info(str(p))
    assert out["frames"]["frames"] == 50 and "incomplete" not in out


def test_asc_impossible_id_is_counted(tmp_path):
    p = tmp_path / "bad.asc"
    p.write_text("date Mon Mar 4 10:00:00.000 2024\nbase hex  timestamps absolute\nno internal events logged\n"
                 "Begin Triggerblock Mon Mar 4 10:00:00.000 2024\n"
                 "   0.010000 1  123             Rx   d 1 11\n"
                 "   0.020000 1  FFF             Rx   d 1 11\n"
                 "End TriggerBlock\n", encoding="ascii")
    out = core.info(str(p))
    assert out["frames"]["frames"] == 1 and out["unreadable_frames"] == 1


# --- BLF ----------------------------------------------------------------------------
def _blf_header(tmp_path):
    good = write_python_can(tmp_path / "one.blf", [(0.0, 0x123, False, b"\x01")])
    raw = open(good, "rb").read()
    return raw[:struct.unpack_from("<L", raw, 4)[0]]


def _obj(obj_type, body, size=None, version=1):
    size = size if size is not None else 16 + len(body)
    return struct.pack("<4sHHLL", b"LOBJ", 32 if version == 1 else 48, version, size, obj_type) + body


def _container(raw, declared=None, compress=True):
    payload = zlib.compress(raw) if compress else raw
    body = struct.pack("<H6xL4x", 2 if compress else 0, len(raw) if declared is None else declared) + payload
    return _obj(10, body) + b"\x00" * ((16 + len(body)) % 4)


def _can_msg(channel, can_id, data, stamp_ns=0):
    body = struct.pack("<LHHQ", 2, 0, 0, stamp_ns) + struct.pack("<HBBL8s", channel, 0, len(data), can_id, data)
    return _obj(1, body)


def _write(tmp_path, name, blob):
    p = tmp_path / name
    p.write_bytes(blob)
    return str(p)


@pytest.mark.parametrize("make, expect", [
    (lambda h: bytearray(h[:4]) + struct.pack("<L", 0xFFFFFF00) + h[8:], "impossible header size"),
    (lambda h: h + _obj(10, b"\x00" * 64, size=0xFFFFFF00), "ends inside an object"),
    (lambda h: h + _container(b"\x00" * 100, declared=0xFFFFFF00), "declares"),
    (lambda h: h + _container(b"\x00" * 1000, declared=100), "more data than it declares"),
    (lambda h: h + _container(_obj(1, b"\x00" * 16, size=0xFFFFFF00), compress=False), "impossible size"),
    (lambda h: h + _container(b"junkjunkjunkjunkjunk"), "damaged"),
])
def test_hostile_blf_stops_cleanly(tmp_path, make, expect):
    blob = bytes(make(_blf_header(tmp_path)))
    try:
        out = core.info(_write(tmp_path, "x.blf", blob))
    except CanSpectError as exc:
        assert expect in str(exc)
        return
    assert expect in out["incomplete"] and out["frames"]["frames"] == 0


def test_blf_skips_huge_non_can_object(tmp_path):
    h = _blf_header(tmp_path)
    big = _obj(65, b"\x00" * 16, size=2 << 20)  # 2 MiB claimed, then the rest arrives in containers
    tail = b"\x00" * ((2 << 20) - len(big))
    blob = h + _container(big, compress=False) + _container(tail) + _container(_can_msg(1, 0x123, b"\x05"))
    out = core.info(_write(tmp_path, "skip.blf", blob))
    assert out["frames"]["frames"] == 1 and out["large_non_can_objects_skipped"] == 1
    assert "incomplete" not in out


def test_blf_old_error_frames_and_channels(tmp_path):
    h = _blf_header(tmp_path)
    err = _obj(2, struct.pack("<LHHQ", 2, 0, 0, 5_000_000) + struct.pack("<HH", 2, 6))
    blob = h + _container(_can_msg(1, 0x123, b"\x01") + err + _can_msg(2, 0x80000123, b"\x02", 10_000_000))
    frames = list(LogScan(_write(tmp_path, "e.blf", blob)))
    assert [(f.channel, f.error, f.ext, f.id) for f in frames] == [
        ("1", False, False, 0x123), ("2", True, False, 0), ("2", False, True, 0x123)]
    assert frames[1].t - frames[0].t == pytest.approx(0.005, abs=1e-6)


def test_blf_start_time_has_no_zone(tmp_path):
    p = write_python_can(tmp_path / "a.blf", engine_frames(5))
    out = core.info(p)
    assert not out["start_time"].endswith("Z") and "not stored" in out["start_time_zone"]
    assert core.info(write_candump(tmp_path / "a.log", engine_frames(5)))["start_time"].endswith("Z")


def test_blf_matches_python_can(tmp_path):
    frames = sorted(engine_frames(2000) + [(i * 0.05, 0x18FEF100, True, bytes([1, 2, 3])) for i in range(400)])
    p = write_python_can(tmp_path / "a.blf", frames)
    ref = [(round(m.timestamp, 6), m.arbitration_id, m.is_extended_id, bytes(m.data)) for m in can.BLFReader(p)]
    mine = [(round(f.t, 6), f.id, f.ext, f.data) for f in LogScan(p)]
    assert mine == ref and len(mine) == 2400


# --- caps ---------------------------------------------------------------------------
def test_id_and_channel_caps(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "MAX_IDS", 5)
    monkeypatch.setattr(core, "MAX_CHANNELS", 3)
    frames = [(i * 0.001, i, False, b"\x00", f"can{i % 4}") for i in range(40)]
    out = core.info(write_candump(tmp_path / "a.log", frames))
    assert out["ids"]["total"] == 5 and out["ids"]["not_tracked"]["frames"] == 25
    assert len(out["channels"]) == 3 and out["frames_on_untracked_channels"]["count"] == 10


# --- errors never carry file content --------------------------------------------------
def test_unexpected_errors_name_the_type_only(tmp_path, monkeypatch):
    p = write_candump(tmp_path / "a.log", engine_frames(3))

    def boom(*a, **k):
        raise ValueError("SECRET from a file")
    monkeypatch.setattr(core, "info", boom)
    with pytest.raises(CanSpectError) as e:
        tools.call("can_info", {"path": p})
    assert "SECRET" not in str(e.value) and "ValueError" in str(e.value)


def test_link_to_other_file_type_is_refused(tmp_path):
    target = tmp_path / "secrets.txt"
    target.write_text("(1.0) can0 123#11\n", encoding="ascii")
    link = tmp_path / "drive.log"
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError):
        pytest.skip("cannot create symbolic links here")
    with pytest.raises(CanSpectError, match="link to a file that does not end in"):
        core.info(str(link))
    checked = []
    with pytest.raises(CanSpectError):
        tools.call("can_info", {"path": str(link)}, check_read=checked.append)
    assert os.path.realpath(target) in [os.path.realpath(c) for c in checked]


# --- second review ------------------------------------------------------------------
def _can_fd64(channel, can_id, data):
    body = struct.pack("<LHHQ", 2, 0, 0, 0) + struct.pack("<BBBBLLLLLLLHBBL", channel, len(data), len(data), 0,
                                                            can_id, 0, 0x1000, 0, 0, 0, 0, 0, 0, 0, 0) + data
    return _obj(101, body)


def test_blf_padding_after_last_object_is_not_damage(tmp_path):
    h = _blf_header(tmp_path)
    obj = _can_fd64(1, 0x123, b"\x01\x02\x03")          # object size not a multiple of 4
    blob = h + _container(obj + b"\x00" * (-len(obj) % 4))
    out = core.info(_write(tmp_path, "pad.blf", blob))
    assert out["frames"]["frames"] == 1 and "incomplete" not in out


def test_blf_zeros_then_data_is_damage(tmp_path):
    h = _blf_header(tmp_path)
    part = _container(_can_msg(1, 0x123, b"\x01"))
    out = core.info(_write(tmp_path, "z.blf", h + part + b"\x00" * 64 + part))
    assert out["frames"]["frames"] == 1 and "damaged" in out["incomplete"]
    out = core.info(_write(tmp_path, "zt.blf", h + part + b"\x00" * 64))
    assert out["frames"]["frames"] == 1 and "incomplete" not in out


def test_budget_stop_is_not_an_unknown_channel(tmp_path, monkeypatch):
    p = write_candump(tmp_path / "long.log", engine_frames(10000))  # past the first deadline check
    monkeypatch.setattr(core, "_deadline", lambda seconds: time.monotonic() - 1)
    out = core.info(p, channel="nope")
    assert "time budget" in out["incomplete"]


def test_stats_key_cap(tmp_path, dbc, monkeypatch):
    monkeypatch.setattr(core, "MAX_STATS_KEYS", 2)
    frames = [(i * 0.01, 0x123, False, engine_data(1, 0, 20), f"can{i % 4}") for i in range(40)]
    out = core.stats(write_candump(tmp_path / "a.log", frames), dbc)
    assert len(out["messages"]["items"]) == 2 and out["messages"]["not_tracked"]["frames"] == 20


def test_widening_leaves_quoted_strings_alone(tmp_path):
    d = tmp_path / "q.dbc"
    d.write_text('VERSION ""\nNS_ :\nBS_:\nBU_: X\nBO_ 419430400 M: 1 X\n SG_ S : 0|8@1+ (1,0) [0|0] "" X\n'
                 'CM_ BO_ 419430400 "see BO_ 2048 in the spec";\n', encoding="ascii")
    db = core.Dbc(str(d))
    assert db.db.messages[0].comment == "see BO_ 2048 in the spec"
    assert db.db.messages[0].is_extended_frame


@pytest.mark.skipif(os.name != "nt", reason="Windows link targets")
@pytest.mark.parametrize("target", [r"\\?\GLOBALROOT\Device\Mup\host\share\x.log",
                                    r"\??\GLOBALROOT\Device\LanmanRedirector\host\share\x.log"])
def test_link_to_device_path_is_refused(tmp_path, monkeypatch, target):
    import stat as st
    from canspect import paths
    link = str(tmp_path / "x.log")
    real_lstat = os.lstat

    class Fake:
        st_file_attributes = st.FILE_ATTRIBUTE_REPARSE_POINT
        st_mode = st.S_IFLNK

    monkeypatch.setattr(os, "lstat", lambda p: Fake() if os.path.normcase(p) == os.path.normcase(link)
                        else real_lstat(p))
    monkeypatch.setattr(os, "readlink", lambda p: target)
    with pytest.raises(CanSpectError, match="device path"):
        paths.followed(link)
