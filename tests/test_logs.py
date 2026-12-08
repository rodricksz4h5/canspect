import pytest

from canspect import core
from canspect.logs import LogScan, parse_candump_line
from canspect.paths import CanSpectError

from conftest import engine_frames, write_candump, write_python_can


@pytest.mark.parametrize("line, expect", [
    ("(1.000000) can0 123#1122", dict(id=0x123, ext=False, dlc=2, data=b"\x11\x22")),
    ("(1.5) vcan0 12345678#AA", dict(id=0x12345678, ext=True, dlc=1)),
    ("(1.0) can0 7FF#", dict(id=0x7FF, dlc=0, data=b"")),
    ("(1.0) can0 123#R", dict(remote=True, dlc=0)),
    ("(1.0) can0 123#R5", dict(remote=True, dlc=5)),
    ("(1.0) can0 123##1" + "AB" * 12, dict(fd=True, dlc=9, data=bytes([0xAB]) * 12)),
    ("(1.0) can0 123#R8_9", dict(remote=True, dlc=9)),
    ("(1.0) can0 20000080#0000000000000000", dict(error=True, id=0x80)),
    ("(1.0) can0 123#1122334455667788_C", dict(dlc=12, data=bytes.fromhex("1122334455667788"))),
    ("(1.0) can0 123#1122 R", dict(id=0x123)),
])
def test_candump_lines(line, expect):
    f = parse_candump_line(line)
    assert f is not None
    for k, v in expect.items():
        assert getattr(f, k) == v, k


@pytest.mark.parametrize("line", [
    "garbage", "(x) can0 123#11", "(1.0) can0 800#11", "(1.0) can0 123#1", "(1.0) can0 123#112233445566778899",
    "(1.0) can0 123##", "(1.0) can0 123##1" + "AB" * 9, "(1.0) can0 123###1122", "(1.0) can0 123#R9",
    "(1.0) can0 1FFFFFFFF#11", "(1.0) can0 123#11_9", "(1.0) can0 123#R7_9",
    "(" + "9" * 400 + ".0) can0 123#11", "(1.0) " + "c" * 65 + " 123#11",
])
def test_candump_rejects(line):
    assert parse_candump_line(line) is None


def test_bad_lines_are_counted_not_echoed(tmp_path):
    p = tmp_path / "mixed.log"
    p.write_text("(1.0) can0 123#11\nSECRET_TOKEN=abc123\n(2.0) can0 123#22\n# comment\n\n", encoding="utf-8")
    out = core.info(str(p))
    assert out["frames"]["frames"] == 2
    assert out["unreadable_lines"] == {"count": 1, "first_line_numbers": [2],
                                       "reasons": {"not a candump frame line": 1}}
    assert "SECRET" not in str(out)


def test_binary_file_refused(tmp_path):
    p = tmp_path / "x.log"
    p.write_bytes(b"\x00\x01SECRET\x00")
    with pytest.raises(CanSpectError) as e:
        core.info(str(p))
    assert "SECRET" not in str(e.value)


def test_blf_magic(tmp_path):
    p = tmp_path / "x.blf"
    p.write_bytes(b"PK\x03\x04 not a blf")
    with pytest.raises(CanSpectError, match="LOGG"):
        core.info(str(p))


def test_damaged_blf_keeps_what_was_read(tmp_path):
    good = write_python_can(tmp_path / "a.blf", engine_frames(3000))
    raw = open(good, "rb").read()
    p = tmp_path / "cut.blf"
    p.write_bytes(raw[: len(raw) * 2 // 3])
    out = core.info(str(p))
    assert 0 < out["frames"]["frames"] < 3000
    assert "cut off" in out["incomplete"]


@pytest.mark.parametrize("suffix", [".log", ".asc", ".blf"])
def test_formats_agree(tmp_path, suffix):
    frames = engine_frames(500) + [(i * 0.1 + 0.005, 0x18FEF100, True, bytes([1, 1, 0, 0, 0, 0, 0, 0]))
                                   for i in range(50)]
    frames.sort()
    p = tmp_path / f"x{suffix}"
    if suffix == ".log":
        write_candump(p, frames)
    else:
        write_python_can(p, frames)
    out = core.info(str(p))
    assert out["frames"]["frames"] == 550
    ids = {i["id"]: i for i in out["ids"]["items"]}
    assert ids["0x123"]["frames"] == 500 and ids["0x18FEF100"]["frames"] == 50
    assert ids["0x123"]["period_ms"]["mean"] == pytest.approx(10.0, abs=0.01)
    assert ids["0x18FEF100"]["extended"] is True


def test_asc_channels_are_one_based(tmp_path):
    p = write_python_can(tmp_path / "x.asc", engine_frames(5))
    out = core.info(p)
    assert list(out["channels"]) == ["1"]


def test_scan_reports_python_can_stop(tmp_path, monkeypatch):
    p = write_python_can(tmp_path / "x.asc", engine_frames(10))
    scan = LogScan(p)
    import can

    real = can.ASCReader.__iter__

    def broken(self):
        for i, m in enumerate(real(self)):
            if i == 4:
                raise ValueError("bad 'SECRET' token")
            yield m

    monkeypatch.setattr(can.ASCReader, "__iter__", broken)
    frames = list(scan)
    assert len(frames) == 4
    assert "after frame 4" in scan.stopped and "SECRET" not in scan.stopped
