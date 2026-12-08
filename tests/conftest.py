import os

import can
import pytest

DBC = '''VERSION ""
NS_ :
BS_:
BU_: ECU
BO_ 291 Engine: 8 ECU
 SG_ Speed : 0|16@1+ (0.01,0) [0|250] "km/h" Vector__XXX
 SG_ Gear : 16|4@1+ (1,0) [0|0] "" Vector__XXX
 SG_ Temp : 24|8@1- (1,-40) [-40|80] "degC" Vector__XXX
BO_ 2566844672 Body: 8 ECU
 SG_ Mux M : 0|8@1+ (1,0) [0|0] "" Vector__XXX
 SG_ DoorFL m1 : 8|1@1+ (1,0) [0|1] "" Vector__XXX
 SG_ Lamp m2 : 8|8@1+ (1,0) [0|0] "" Vector__XXX
BO_ 1024 Unused: 2 ECU
 SG_ X : 0|8@1+ (1,0) [0|0] "" Vector__XXX
BA_DEF_ BO_ "GenMsgCycleTime" INT 0 65535;
BA_ "GenMsgCycleTime" BO_ 291 10;
VAL_ 291 Gear 0 "P" 1 "R" 2 "N" 3 "D" ;
'''


@pytest.fixture(autouse=True)
def _isolate(tmp_path, monkeypatch):
    """Keep every test away from the real home folder."""
    home = tmp_path / "home"
    home.mkdir()
    for var in ("HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "HERMES_HOME"):
        monkeypatch.setenv(var, str(home))
    monkeypatch.delenv("CANSPECT_UNC_HOSTS", raising=False)


@pytest.fixture
def dbc(tmp_path):
    p = tmp_path / "car.dbc"
    p.write_text(DBC, encoding="ascii")
    return str(p)


def engine_data(speed_kmh: float, gear: int, temp_c: int) -> bytes:
    raw = round(speed_kmh / 0.01)
    t = (temp_c + 40) & 0xFF
    return bytes([raw & 0xFF, raw >> 8, gear & 0x0F, t, 0, 0, 0, 0])


def write_candump(path, frames, iface="can0", base=1_700_000_000.0):
    """frames: (t, id, ext, data) or (t, id, ext, data, iface)."""
    with open(path, "w", encoding="ascii") as fh:
        for f in frames:
            t, fid, ext, data = f[:4]
            ch = f[4] if len(f) > 4 else iface
            ident = f"{fid:08X}" if ext else f"{fid:03X}"
            fh.write(f"({base + t:.6f}) {ch} {ident}#{data.hex().upper()}\n")
    return str(path)


def write_python_can(path, frames, base=1_700_000_000.0):
    writer = can.ASCWriter if str(path).endswith(".asc") else can.BLFWriter
    w = writer(str(path))
    for t, fid, ext, data in frames:
        w.on_message_received(can.Message(timestamp=base + t, arbitration_id=fid, is_extended_id=ext,
                                          data=data, channel=0))
    w.stop()
    return str(path)


def engine_frames(n=100, period=0.01, start=0.0):
    return [(start + i * period, 0x123, False, engine_data(10 + i % 50, i % 4, 20)) for i in range(n)]


@pytest.fixture
def data_dir():
    return os.path.join(os.path.dirname(__file__), "data")
