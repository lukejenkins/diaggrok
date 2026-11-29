# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""Which (log code, version) pairs a capture holds, and whether diaggrok decodes them.

    from diaggrok import coverage
    res = coverage.check("cap.hdlc", on_progress=lambda done, total, line: print(line))
    for p in res["pairs"]:
        print(p["code"], p["version"], p["status"])     # "parsed", "no parser", ...
    coverage.log_name(0x1234)                           # display name, "" if unknown

    python -m diaggrok.coverage cap.hdlc [--out FILE.json] [--sample N]
    python -m diaggrok.coverage --names                 # every known code -> name, JSON

For each LOG record the registry says which parser would take it
(:func:`diaggrok.registry.resolve`), the version is read the way that parser
declares it (byte 0 when no parser exists, marked ``version_assumed``), and the
first ``sample`` records of every (code, version) are parsed to say whether the
parser actually decodes that version. A parser that raises is a finding, not a
stop: the error text goes into the pair's ``errors``.

The answer covers the parsers installed with this diaggrok, so a subset install
reports "no parser" for codes it was built without.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections import defaultdict
from functools import lru_cache

__all__ = ["check", "log_names", "log_name", "STATUSES", "main"]

SCHEMA = "diaggrok.coverage/1"
#: Every value a pair's ``status`` can take.
STATUSES = ("parsed", "parsed some", "parser does not decode this version", "no parser")
_CHUNK = 1 << 20


@lru_cache(maxsize=1)
def log_names() -> dict[int, str]:
    """Every log code diaggrok knows a name for → that name (``LOG_…`` constant
    names keep their prefix; :func:`log_name` drops it)."""
    from diaggrok import codes
    out: dict[int, str] = {}
    for k, v in vars(codes).items():
        if k.startswith("LOG_") and isinstance(v, int) and 0 < v <= 0xFFFF and v not in out:
            try:
                out[v] = codes.display_name(v)
            except Exception:
                out[v] = k[4:]
    return dict(sorted(out.items()))


def log_name(code: int) -> str:
    """Display name for ``code`` without a ``LOG_`` prefix, or ``""``."""
    name = log_names().get(code, "")
    return name[4:] if name.startswith("LOG_") else name


def _status(rec: dict) -> str:
    if rec["parser"] is None:
        return "no parser"
    if rec["parsed"] == 0:
        return "parser does not decode this version"
    if rec["parsed"] < rec["tried"]:
        return "parsed some"
    return "parsed"


def _pair_name(code: int, parser: str | None) -> str:
    from diaggrok import codes, registry
    try:
        name = codes.display_name(code)
    except Exception:
        name = ""
    if (not name or name.upper() == f"0X{code:04X}") and parser:
        ent = registry.resolve(code, b"\x00" * 8)
        name = (ent.description.split(" — ")[0].split(" (")[0] if ent else "") or name
    return name


def check(capture: str | os.PathLike, sample: int = 3, on_progress=None) -> dict:
    """Per (log code, version) in a raw HDLC capture: count, bytes, parser, status.

    Returns ``{"schema", "capture", "seconds", "hdlc": {...}, "pairs": [...]}``.
    Pairs are sorted busiest first. ``on_progress(done, total, line)`` is called
    after each 1 MiB read with bytes read, the file size, and a one-line summary.
    """
    from diaggrok import registry
    from diaggrok.hdlc import HdlcStats, iter_log_records_stream

    path = os.fspath(capture)
    total = os.path.getsize(path)
    emit = on_progress or (lambda *a: None)
    pairs: dict = defaultdict(lambda: {"count": 0, "bytes": 0, "tried": 0, "parsed": 0})

    def chunks():
        done = 0
        with open(path, "rb") as fh:
            while True:
                b = fh.read(_CHUNK)
                if not b:
                    return
                done += len(b)
                yield b
                emit(done, total, f"{done}/{total} bytes, {len(pairs)} (code, version) pairs")

    t0 = time.monotonic()
    stats = HdlcStats()
    for code, ts, data in iter_log_records_stream(chunks(), verify_crc=True, stats=stats):
        entry = registry.resolve(code, data)
        if entry is not None:
            v = registry.version_of(entry.version_field, data)
            assumed = False
        else:
            v = data[0] if data else None
            assumed = True
        rec = pairs[(code, v)]
        rec["count"] += 1
        rec["bytes"] += len(data)
        rec["parser"] = entry.name if entry is not None else None
        rec["version_assumed"] = assumed
        if entry is not None and rec["tried"] < sample:
            rec["tried"] += 1
            try:
                if registry.parse(code, ts, data) is not None:
                    rec["parsed"] += 1
            except Exception as exc:
                rec.setdefault("errors", []).append(f"{type(exc).__name__}: {exc}"[:120])
    rows = []
    for (code, v), rec in sorted(pairs.items(), key=lambda kv: (-kv[1]["count"], kv[0][0])):
        rows.append({"code": f"0x{code:04X}", "version": v,
                     "name": _pair_name(code, rec["parser"]), "status": _status(rec),
                     **{k: rec[k] for k in ("count", "bytes", "parser", "version_assumed",
                                            "tried", "parsed")},
                     **({"errors": rec["errors"]} if "errors" in rec else {})})
    hdlc = {k: getattr(stats, k) for k in dir(stats)
            if not k.startswith("_") and isinstance(getattr(stats, k), int)}
    return {"schema": SCHEMA, "capture": path,
            "seconds": round(time.monotonic() - t0, 1), "hdlc": hdlc, "pairs": rows}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="python -m diaggrok.coverage",
        description="Which (log code, version) pairs a raw HDLC capture holds, "
                    "and whether diaggrok decodes them.")
    ap.add_argument("capture", nargs="?", help="raw HDLC capture file")
    ap.add_argument("--out", help="write the JSON here instead of stdout")
    ap.add_argument("--sample", type=int, default=3,
                    help="records parsed per (code, version) (default 3)")
    ap.add_argument("--names", action="store_true",
                    help="print every known log code and its name as JSON, and exit")
    a = ap.parse_args(argv)
    if a.names:
        res = {f"0x{c:04X}": n for c, n in log_names().items()}
    elif not a.capture:
        ap.error("give a CAPTURE, or --names")
    elif not os.path.isfile(a.capture):
        print(f"no such file: {a.capture}", file=sys.stderr)
        return 2
    else:
        res = check(a.capture, a.sample)
    text = json.dumps(res, indent=1)
    if a.out:
        with open(a.out, "w") as fh:
            fh.write(text + "\n")
    else:
        sys.stdout.write(text + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
