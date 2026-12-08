"""Check canspect against brute force on real DBCs.

For every DBC in a folder (commaai/opendbc's opendbc/dbc), generate traffic for its
messages from random raw signal values at the DBC cycle time (or a random period), with
dropped frames to make gaps, and write it as candump, Vector ASC and Vector BLF with
python-can's writers. Then compare canspect's can_stats and can_info with statistics
computed directly from the generated frames and cantools' own decode.

usage: python bench/oracle.py <dbc-folder> <work-folder> [--messages N] [--seconds S]
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import sys
import time
from collections import defaultdict

import can
import cantools

from canspect import core

GAP_FACTOR = core.GAP_FACTOR


def frames_for(db, rng, n_messages, seconds):
    """(t, frame_id, ext, data, msg) for up to n_messages messages, in time order."""
    out = []
    msgs = [m for m in db.messages if m.length <= 8 and not m.is_container]
    rng.shuffle(msgs)
    for m in msgs[:n_messages]:
        period = (m.cycle_time or rng.choice([10, 20, 50, 100])) / 1000.0
        t = rng.uniform(0, period)
        k = 0
        while t < seconds:
            k += 1
            if rng.random() < 0.01:          # a dropped frame: a gap of two periods
                t += period
                continue
            data = bytes(rng.getrandbits(8) for _ in range(m.length))
            if rng.random() < 0.003:          # a short frame the DBC cannot decode
                data = data[:max(0, m.length - 1)]
            out.append((round(t, 6), m.frame_id, bool(m.is_extended_frame), data, m))
            t += period * rng.uniform(0.98, 1.02)
    out.sort(key=lambda r: r[0])
    return out


def write_logs(frames, base):
    paths = {}
    p = base + ".log"
    with open(p, "w", encoding="ascii") as fh:
        for t, fid, ext, data, _ in frames:
            ident = f"{fid:08X}" if ext else f"{fid:03X}"
            fh.write(f"({1_700_000_000 + t:.6f}) can0 {ident}#{data.hex().upper()}\n")
    paths["candump"] = p
    for suffix, writer in ((".asc", can.ASCWriter), (".blf", can.BLFWriter)):
        p = base + suffix
        w = writer(p)
        for t, fid, ext, data, _ in frames:
            w.on_message_received(can.Message(timestamp=1_700_000_000 + t, arbitration_id=fid,
                                              is_extended_id=ext, data=data, channel=0))
        w.stop()
        paths[suffix[1:]] = p
    return paths


def truth(frames):
    """Per message: frame count, gaps against the expected period, decode failures and per
    signal count/min/max/mean/changes/below/above, straight from cantools."""
    per = {}
    for t, fid, ext, data, m in frames:
        e = per.setdefault(m.name, {"frames": 0, "times": [], "fail": 0, "sig": defaultdict(list)})
        e["frames"] += 1
        e["times"].append(t)
        if len(data) < m.length:
            e["fail"] += 1
            continue
        try:
            vals = m.decode(data, decode_choices=False, scaling=True, allow_truncated=False, allow_excess=True)
        except Exception:
            e["fail"] += 1
            continue
        for k, v in vals.items():
            e["sig"][k].append(v)
    out = {}
    for name, e in per.items():
        m = next(x for x in frames if x[4].name == name)[4]
        ts = e["times"]
        dts = [b - a for a, b in zip(ts, ts[1:])]
        if m.cycle_time:
            expected = m.cycle_time / 1000.0
        else:
            sample = sorted(dts[:core.NOMINAL_SAMPLE])
            expected = sample[len(sample) // 2] if sample else None
        gaps = sum(1 for d in dts if expected and d > expected * GAP_FACTOR)
        sigs = {}
        for s in m.signals:
            vs = [v for v in e["sig"].get(s.name, []) if not (isinstance(v, float) and not math.isfinite(v))]
            if not vs:
                sigs[s.name] = {"count": 0}
                continue
            sigs[s.name] = {
                "count": len(vs), "min": min(vs), "max": max(vs), "mean": math.fsum(vs) / len(vs),
                "changes": sum(1 for a, b in zip(vs, vs[1:]) if a != b),
                "below": sum(1 for v in vs if s.minimum is not None and v < s.minimum),
                "above": sum(1 for v in vs if s.maximum is not None and v > s.maximum
                             and not (s.minimum is not None and v < s.minimum)),
            }
        out[name] = {"frames": e["frames"], "gaps": gaps, "fail": e["fail"], "signals": sigs}
    return out


def close(a, b, rel=1e-9):
    if a is None or b is None:
        return a is b
    return math.isclose(float(a), float(b), rel_tol=rel, abs_tol=1e-9)


def compare(name, fmt, expect, got):
    problems = []
    items = {m["name"]: m for m in got["messages"]["items"]}
    for mname, e in expect.items():
        g = items.get(mname)
        if g is None:
            problems.append(f"{mname}: missing from canspect")
            continue
        if g["frames"] != e["frames"]:
            problems.append(f"{mname}: frames {g['frames']} != {e['frames']}")
        gg = g.get("gaps", {}).get("count", 0)
        if gg != e["gaps"]:
            problems.append(f"{mname}: gaps {gg} != {e['gaps']}")
        gf = sum(g.get("frames_not_decoded", {}).values())
        if gf != e["fail"]:
            problems.append(f"{mname}: not decoded {gf} != {e['fail']}")
        gs = {s["name"]: s for s in g["signals"]}
        for sname, es in e["signals"].items():
            s = gs[sname]
            if s["count"] != es["count"]:
                problems.append(f"{mname}.{sname}: count {s['count']} != {es['count']}")
                continue
            if not es["count"]:
                continue
            checks = [("min", s["min"]["value"], es["min"]), ("max", s["max"]["value"], es["max"]),
                      ("mean", s["mean"], es["mean"]), ("changes", s["changes"], es["changes"])]
            rng = s.get("outside_dbc_range")
            if rng is not None:
                checks += [("below", rng["below"], es["below"]), ("above", rng["above"], es["above"])]
            for what, a, b in checks:
                if not close(a, b, 1e-6 if what == "mean" else 1e-9):
                    problems.append(f"{mname}.{sname}: {what} {a} != {b}")
    return problems


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("dbc_folder")
    ap.add_argument("work")
    ap.add_argument("--messages", type=int, default=12)
    ap.add_argument("--seconds", type=float, default=20.0)
    ap.add_argument("--seed", type=int, default=1)
    a = ap.parse_args()
    os.makedirs(a.work, exist_ok=True)
    rng = random.Random(a.seed)
    totals = defaultdict(int)
    failures = []
    for fn in sorted(os.listdir(a.dbc_folder)):
        if not fn.endswith(".dbc"):
            continue
        dbc = os.path.join(a.dbc_folder, fn)
        try:
            db = core.load_dbc(dbc)[0]
        except Exception as exc:
            print(f"skip {fn}: cantools cannot load it ({type(exc).__name__})")
            totals["dbc_skipped"] += 1
            continue
        frames = frames_for(db, rng, a.messages, a.seconds)
        if not frames:
            continue
        expect = truth(frames)
        logs = write_logs(frames, os.path.join(a.work, fn[:-4]))
        totals["dbcs"] += 1
        totals["frames"] += len(frames)
        totals["signals"] += sum(len(e["signals"]) for e in expect.values())
        for fmt, path in logs.items():
            t0 = time.perf_counter()
            got = core.stats(path, dbc, messages=list(expect), limit=core.MAX_STATS_MESSAGES)
            totals[f"seconds_{fmt}"] += time.perf_counter() - t0
            info = core.info(path, dbc, limit=core.MAX_PAGE)
            if info["frames"]["frames"] != len(frames):
                failures.append(f"{fn} {fmt}: info frames {info['frames']['frames']} != {len(frames)}")
            json.dumps(got, allow_nan=False)
            probs = compare(fn, fmt, expect, got)
            failures += [f"{fn} {fmt}: {p}" for p in probs]
            totals["comparisons"] += 1
    print(json.dumps(dict(totals), indent=1))
    print("mismatches:", len(failures))
    for f in failures[:40]:
        print("  ", f)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
