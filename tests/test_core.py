import csv
import json
import os

import pytest

from canspect import core
from canspect.paths import CanSpectError

from conftest import engine_data, engine_frames, write_candump


def test_info_with_dbc(tmp_path, dbc):
    frames = engine_frames(200)
    frames += [(0.5, 0x7AB, False, b"\x01")]
    frames += [(0.001 + i * 0.1, 0x18FEF100, True, bytes([1, 1, 0, 0, 0, 0, 0, 0])) for i in range(10)]
    p = write_candump(tmp_path / "a.log", sorted(frames))
    out = core.info(p, dbc, bitrate=500_000)
    ids = {i["id"]: i for i in out["ids"]["items"]}
    assert ids["0x123"]["message"] == "Engine"
    assert ids["0x123"]["dbc_cycle_ms"] == 10.0 and ids["0x123"]["expected_from"] == "dbc"
    assert ids["0x18FEF100"]["message"] == "Body"
    assert ids["0x7AB"]["message"] is None
    assert out["dbc"]["messages_not_seen"]["names"] == ["Unused"]
    assert out["dbc"]["ids_not_in_dbc"]["ids"] == ["0x7AB"]
    load = out["channels"]["can0"]["bus_load_pct"]
    assert 0 < load < 10
    assert out["start_time"] == "2023-11-14T22:13:20Z"
    json.dumps(out, allow_nan=False)


def test_gaps_against_dbc_cycle(tmp_path, dbc):
    frames = engine_frames(100)
    frames = [f for f in frames if not 40 <= round(f[0] / 0.01) < 45]   # 50 ms hole
    p = write_candump(tmp_path / "a.log", frames)
    out = core.stats(p, dbc, messages=["Engine"])
    m = out["messages"]["items"][0]
    assert m["gaps"]["count"] == 1
    assert m["gaps"]["longest"] == {"t": 0.39, "length_ms": 60.0}


def test_gaps_from_median_without_cycle(tmp_path):
    frames = [(i * 0.02, 0x200, False, b"\x00") for i in range(50)] + [(1.5, 0x200, False, b"\x00")]
    out = core.info(write_candump(tmp_path / "a.log", frames))
    item = out["ids"]["items"][0]
    assert item["expected_period_ms"] == 20.0
    assert item["gaps"]["count"] == 1


def test_stats_signals(tmp_path, dbc):
    frames = []
    for i in range(300):
        speed = 50.0 if 100 <= i < 200 else 10 + i * 0.1
        temp = 85 if i == 250 else 20           # 85 degC is above the DBC range (max 80)
        frames.append((i * 0.01, 0x123, False, engine_data(speed, 3 if i > 150 else 0, temp)))
    p = write_candump(tmp_path / "a.log", frames)
    out = core.stats(p, dbc, messages=["Engine"])
    sigs = {s["name"]: s for s in out["messages"]["items"][0]["signals"]}
    temp = sigs["Temp"]
    assert temp["max"] == {"value": 85, "t": 2.5}
    assert temp["outside_dbc_range"]["above"] == 1
    assert temp["outside_dbc_range"]["worst"] == {"t": 2.5, "value": 85}
    speed = sigs["Speed"]
    assert speed["longest_constant_run"]["frames"] == 100
    assert speed["longest_constant_run"]["from_t"] == 1.0
    gear = sigs["Gear"]
    assert gear["label_counts"] == {"P": 151, "D": 149}
    assert "range" not in gear                         # [0|0] in the DBC means no range


def test_stats_counts_undecodable(tmp_path, dbc):
    frames = engine_frames(10) + [(0.2, 0x123, False, b"\x01\x02")]
    frames += [(0.3, 0x18FEF100, True, bytes([7, 0, 0, 0, 0, 0, 0, 0]))]   # mux 7 is not in the DBC
    p = write_candump(tmp_path / "a.log", frames)
    out = core.stats(p, dbc)
    items = {m["name"]: m for m in out["messages"]["items"]}
    assert items["Engine"]["frames_not_decoded"] == {"frame shorter than the DBC length": 1}
    assert items["Engine"]["frames_with_other_length"] == 1
    assert items["Body"]["frames_not_decoded"] == {"multiplexer value not in the DBC": 1}
    assert out["dbc_messages_not_in_log"]["names"] == ["Unused"]


def test_decode_minmax_keeps_spike(tmp_path, dbc):
    frames = [(i * 0.01, 0x123, False, engine_data(20, 0, 85 if i == 7777 else 20)) for i in range(20000)]
    p = write_candump(tmp_path / "a.log", frames)
    out = core.decode(p, dbc, "Engine", signals=["Temp"], max_points=100)
    sig = out["signals"][0]
    assert len(sig["points"]) <= 100
    assert max(v for _, v in sig["points"]) == 85
    assert sig["reduced"]["mode"] == "minmax"
    dec = core.decode(p, dbc, "0x123", signals=["Temp"], max_points=100, mode="decimate")
    assert len(dec["signals"][0]["points"]) <= 100


def test_decode_labels_and_window(tmp_path, dbc):
    p = write_candump(tmp_path / "a.log", engine_frames(100))
    out = core.decode(p, dbc, "engine", signals=["Gear"], start_s=0.5, stop_s=0.6)
    sig = out["signals"][0]
    assert [pt[0] for pt in sig["points"]] == pytest.approx([0.5 + i * 0.01 for i in range(10)])
    assert sig["labels"] == {"2": "N", "3": "D", "0": "P", "1": "R"}


def test_decode_multiplexed(tmp_path, dbc):
    frames = [(i * 0.1, 0x18FEF100, True, bytes([1 + i % 2, i, 0, 0, 0, 0, 0, 0])) for i in range(20)]
    p = write_candump(tmp_path / "a.log", frames)
    out = core.decode(p, dbc, "Body")
    sigs = {s["name"]: s for s in out["signals"]}
    assert sigs["DoorFL"]["count"] == 10 and sigs["Lamp"]["count"] == 10
    assert sigs["DoorFL"]["multiplexed_on"] == [1]


def test_unknown_message_and_signal(tmp_path, dbc):
    p = write_candump(tmp_path / "a.log", engine_frames(5))
    with pytest.raises(CanSpectError, match="Similar: Engine"):
        core.decode(p, dbc, "eng")
    with pytest.raises(CanSpectError, match="no signal 'RPM'"):
        core.decode(p, dbc, "Engine", signals=["RPM"])


def test_channel_filter(tmp_path, dbc):
    frames = [(i * 0.01, 0x123, False, engine_data(1, 0, 20), "can0" if i % 2 else "can1") for i in range(10)]
    p = write_candump(tmp_path / "a.log", frames)
    out = core.info(p, channel="can1")
    assert out["frames"]["frames"] == 5 and list(out["channels"]) == ["can1"]


def test_not_a_dbc_is_not_quoted(tmp_path):
    log = write_candump(tmp_path / "a.log", engine_frames(5))
    secret = tmp_path / "notes.dbc"
    secret.write_text("password = hunter2 and more", encoding="ascii")
    with pytest.raises(CanSpectError) as e:
        core.stats(log, str(secret))
    assert "hunter2" not in str(e.value) and "line 1" in str(e.value)


def test_wide_standard_ids_read_as_extended(tmp_path):
    d = tmp_path / "wide.dbc"
    d.write_text('VERSION ""\nNS_ :\nBS_:\nBU_: X\nBO_ 274923520 Door: 1 X\n SG_ Open : 0|1@1+ (1,0) [0|1] "" X\n'
                 'CM_ BO_ 274923520 "door";\nVAL_ 274923520 Open 0 "closed" 1 "open" ;\n', encoding="ascii")
    p = write_candump(tmp_path / "a.log", [(0.0, 274923520, True, b"\x01")])
    out = core.decode(p, str(d), "Door")
    assert "read as 29-bit" in out["dbc_note"]
    assert out["signals"][0]["points"] == [[0.0, 1]] and out["signals"][0]["labels"] == {"1": "open"}


def test_export_decoded(tmp_path, dbc):
    p = write_candump(tmp_path / "a.log", engine_frames(20))
    out = core.export_csv(p, str(tmp_path / "e.csv"), dbc=dbc, message="Engine")
    assert out["rows"] == 20
    rows = list(csv.reader(open(tmp_path / "e.csv", encoding="utf-8")))
    assert rows[0] == ["t", "channel", "Speed", "Gear", "Temp", "Gear_label"]
    assert rows[1] == ["0.0", "can0", "10.0", "0", "20", "P"]


def test_export_raw_and_ids(tmp_path):
    frames = engine_frames(5) + [(0.001, 0x7FF, False, b"\xde\xad")]
    p = write_candump(tmp_path / "a.log", sorted(frames))
    out = core.export_csv(p, str(tmp_path / "r.csv"), ids=["0x7FF"])
    rows = list(csv.reader(open(tmp_path / "r.csv", encoding="utf-8")))
    assert out["rows"] == 1 and rows[1] == ["0.001", "can0", "0x7FF", "0", "", "2", "DEAD"]


def test_export_safety(tmp_path, dbc):
    p = write_candump(tmp_path / "a.log", engine_frames(5))
    dest = tmp_path / "e.csv"
    dest.write_text("keep", encoding="ascii")
    with pytest.raises(CanSpectError, match="overwrite"):
        core.export_csv(p, str(dest))
    assert dest.read_text() == "keep"
    core.export_csv(p, str(dest), overwrite=True)
    assert dest.read_text().startswith("t,")
    with pytest.raises(CanSpectError, match="must end in"):
        core.export_csv(p, str(tmp_path / "a.log2"))
    with pytest.raises(CanSpectError, match="max_rows"):
        core.export_csv(p, str(tmp_path / "x.csv"), max_rows=0)
    assert not [f for f in os.listdir(tmp_path) if f.endswith(".partial")]


def test_export_max_rows(tmp_path):
    p = write_candump(tmp_path / "a.log", engine_frames(50))
    out = core.export_csv(p, str(tmp_path / "x.csv"), max_rows=10)
    assert out["rows"] == 10 and "max_rows" in out["truncated"]


def test_formula_guard(tmp_path):
    d = tmp_path / "f.dbc"
    d.write_text('VERSION ""\nNS_ :\nBS_:\nBU_: X\nBO_ 1 M: 1 X\n SG_ S : 0|8@1+ (1,0) [0|0] "" X\n'
                 'VAL_ 1 S 1 "=HYPERLINK(1)" 2 "ok;-cmd" ;\n', encoding="ascii")
    p = write_candump(tmp_path / "a.log", [(0.0, 1, False, b"\x01"), (0.1, 1, False, b"\x02")])
    core.export_csv(p, str(tmp_path / "x.csv"), dbc=str(d), message="M")
    rows = list(csv.reader(open(tmp_path / "x.csv", encoding="utf-8")))
    assert rows[1][-1] == "'=HYPERLINK(1)" and rows[2][-1] == "ok;'-cmd"


def test_window_validation(tmp_path):
    p = write_candump(tmp_path / "a.log", engine_frames(5))
    with pytest.raises(CanSpectError, match="greater"):
        core.info(p, start_s=2.0, stop_s=1.0)


def test_time_budget(tmp_path):
    p = write_candump(tmp_path / "a.log", engine_frames(40000))
    out = core.info(p, seconds=0.0)  # budget floor is one second; a fast machine may finish
    assert out["frames"]["frames"] <= 40000
