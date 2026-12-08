"""Command line: ``canspect info|decode|stats|export ...``, printing the tools' JSON."""

from __future__ import annotations

import argparse
import json
import sys
from typing import List, Optional

from . import __version__, paths, tools
from .paths import CanSpectError


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="canspect", description="Inspect CAN bus logs (candump, ASC, BLF) "
                                "with or without a DBC. Prints JSON.")
    p.add_argument("--version", action="version", version=f"canspect {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def common(sp, dbc_required: bool = False):
        sp.add_argument("path", help="CAN log (.log candump, .asc, .blf)")
        sp.add_argument("--dbc", required=dbc_required, help="DBC file")
        sp.add_argument("--channel", help="only this channel (can0, 1, ...)")
        sp.add_argument("--start", type=float, dest="start_s", help="window start, seconds from the first frame")
        sp.add_argument("--stop", type=float, dest="stop_s", help="window end, seconds from the first frame")

    sp = sub.add_parser("info", help="frame counts, channels, IDs with rates and gaps")
    common(sp)
    sp.add_argument("--bitrate", type=int, help="bus bit rate for the load estimate, e.g. 500000")
    sp.add_argument("--offset", type=int)
    sp.add_argument("--limit", type=int)

    sp = sub.add_parser("decode", help="one message's signals over time")
    common(sp, dbc_required=True)
    sp.add_argument("message", help="message name or ID (0x123)")
    sp.add_argument("--signals", nargs="+")
    sp.add_argument("--max-points", type=int, dest="max_points")
    sp.add_argument("--mode", choices=["minmax", "decimate"])

    sp = sub.add_parser("stats", help="exact message timing and signal statistics")
    common(sp, dbc_required=True)
    sp.add_argument("--messages", nargs="+")
    sp.add_argument("--offset", type=int)
    sp.add_argument("--limit", type=int)

    sp = sub.add_parser("export", help="write frames or decoded signals to CSV")
    common(sp)
    sp.add_argument("out", help="CSV file to write")
    sp.add_argument("--message")
    sp.add_argument("--signals", nargs="+")
    sp.add_argument("--ids", nargs="+")
    sp.add_argument("--max-rows", type=int, dest="max_rows")
    sp.add_argument("--overwrite", action="store_true", default=None)
    return p


def main(argv: Optional[List[str]] = None) -> int:
    args = vars(_parser().parse_args(argv))
    command = args.pop("command")
    paths.allow_all_unc = True  # a person typed these paths
    if command == "export" and args.get("overwrite") is None:
        args.pop("overwrite")
    try:
        result = tools.call(f"can_{command}", {k: v for k, v in args.items() if v is not None})
    except CanSpectError as exc:
        print(f"canspect: {exc}", file=sys.stderr)
        return 2
    json.dump(result, sys.stdout, indent=2, ensure_ascii=False, allow_nan=False)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
