# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""Which (log code, version) pairs a capture holds, and whether diaggrok decodes them.

    from diaggrok import coverage
    res = coverage.check("cap.hdlc", on_progress=lambda done, total, line: print(line))
    for p in res["pairs"]:
        print(p["code"], p["version"], p["status"])     # "parsed", "no parser", ...
    coverage.log_name(0x1234)                           # display name, "" if unknown
    coverage.pair_name(0x1234)                          # that, or the parser's own words
    coverage.version_label(0x1234, 2)                   # "v0x02"
    capture_stats.Stats(log_version=coverage.version_reader())   # the same pairs, live

    python -m diaggrok.coverage cap.hdlc [--out FILE.json] [--sample N]
    python -m diaggrok.coverage --names                 # every known code -> name, JSON

For each LOG record the registry says which parser would take it
(:func:`diaggrok.registry.resolve`), the version is read the way that parser
declares it (byte 0 when no parser exists, marked ``version_assumed``), and the
first ``sample`` records of every (code, version) are parsed to say whether the
parser actually decodes that version. A parser that raises is a finding, not a
stop: the error text goes into the pair's ``errors``.

A code the registry marks version-less (``version_less``, or the version field
``"none"``) has no version: its first byte is something else, a type number or
a counter, say. Its records are one pair with ``version`` ``None``, not one pair
per first-byte value, and :func:`version_label` prints that as ``v-``. That
byte still decides what is tried: the first ``sample`` records of each
first-byte value are parsed, since a parser may take one type and refuse the
next, and the pair's ``tried`` and ``parsed`` are the sums. So ``parsed some``
on such a pair can mean that one first-byte value decodes and another does not.
A pair with no version whose parser decodes none of the records tried has the
status ``parser does not decode these records``.

The answer covers the parsers installed with this diaggrok, so a subset install
reports "no parser" for codes it was built without.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections import defaultdict
from functools import lru_cache

__all__ = ["check", "log_names", "log_name", "pair_name", "version_reader",
           "version_label", "STATUSES", "main"]

SCHEMA = "diaggrok.coverage/1"
#: Every value a pair's ``status`` can take.
STATUSES = ("parsed", "parsed some", "parser does not decode this version",
            "parser does not decode these records", "no parser")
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


def _status(rec: dict, version: int | None) -> str:
    if rec["parser"] is None:
        return "no parser"
    if rec["parsed"] == 0:      # a pair with no version cannot be "this version"
        return ("parser does not decode these records" if version is None
                else "parser does not decode this version")
    if rec["parsed"] < rec["tried"]:
        return "parsed some"
    return "parsed"


def pair_name(code: int) -> str:
    """The name to show for a log code: :func:`log_name`, else the first clause of
    its parser's description (without a leading ``0xXXXX —`` or ``LOG_``), else ``""``.

    A clause that says the parser is a stub, or that opens with a bracket or with
    another hex number, is about the parser and names nothing: ``""`` as well.
    """
    from diaggrok import registry
    name = log_name(code)
    if name:
        return name
    ents = registry.entries_for(code)
    desc = " ".join((ents[0].description or "").split()) if ents else ""
    desc = re.sub(rf"^0x{code:04X}\b[\s:—–-]*", "", desc, flags=re.I)
    const = re.match(r"LOG_(\w+)", desc)
    if const:
        return const.group(1)
    name = re.split(r" — | -- | - |[:;] | \(", desc)[0].strip()
    return "" if re.search(r"^\(|^0x[0-9a-f]|\bstub\b", name, re.I) else name


def _field(entry) -> str:
    """Where the record ``entry`` takes keeps its version: its ``version_field``,
    or ``"none"`` when the registry marks the code version-less.

    The mark is read on the parser that takes every version of the code. A
    parser registered for one version was picked by reading that version, so its
    record has one, whatever the mark says."""
    return "none" if entry.version_less and entry.log_version is None else entry.version_field


def version_reader():
    """A ``read(code, data) -> (version, assumed)`` for one log payload, for
    ``capture_stats.Stats(log_version=...)``.

    It reads what :func:`check` reads: the version where the code's parser
    declares it, or byte 0 with ``assumed`` true when no parser takes the record
    (the pair :func:`check` reports as ``no parser``). A code the registry marks
    version-less gives ``(None, False)``: it has no version, and that is not a
    guess. The registry is asked once per code and the answer kept, since this
    runs on every LOG frame of a live capture; make a new reader to see parsers
    registered later.
    """
    from diaggrok import registry
    fields: dict[int, str | None] = {}
    version_of = registry.version_of

    def read(code: int, data: bytes) -> tuple[int | None, bool]:
        try:
            field = fields[code]
        except KeyError:
            entry = registry.parser_info(code)
            split = len(registry.entries_for(code)) > (entry is not None)
            if split and (entry is None or _field(entry) == "none"):
                # Parsers for some versions only, or for some versions next to a
                # version-less one: which takes a record, if any, depends on the
                # record, so nothing is kept for this code.
                entry = registry.resolve(code, data)
                field = _field(entry) if entry is not None else None
            else:
                field = fields[code] = _field(entry) if entry is not None else None
        if field is None:
            return (data[0] if data else None), True
        return version_of(field, data), False

    return read


def version_label(code: int, version: int | None, assumed: bool = False) -> str:
    """A version as text: ``v0x02``, ``v0x00030000`` for a code whose version is
    a u32, a trailing ``?`` when it is assumed, ``v-`` when there is none."""
    if version is None:
        return "v-"
    from diaggrok import registry
    ents = registry.entries_for(code)
    wide = version > 0xFF or (bool(ents) and ents[0].version_field == "u32le")
    return f"v0x{version:0{8 if wide else 2}X}" + ("?" if assumed else "")


def check(capture: str | os.PathLike, sample: int = 3, on_progress=None) -> dict:
    """Per (log code, version) in a raw HDLC capture: count, bytes, parser, status.

    Returns ``{"schema", "capture", "seconds", "hdlc": {...}, "pairs": [...]}``.
    Pairs are sorted busiest first. ``on_progress(done, total, line)`` is called
    after each 1 MiB read with bytes read, the file size, and a one-line summary.

    A code the registry marks version-less is one pair, ``version`` ``None`` and
    ``version_assumed`` false, counting all its records. Its ``tried`` and
    ``parsed`` add up the first ``sample`` records of each first-byte value, so
    ``tried`` can be more than ``sample`` and the answer does not depend on which
    records come first.
    """
    from diaggrok import registry
    from diaggrok.hdlc import HdlcStats, iter_log_records_stream

    path = os.fspath(capture)
    total = os.path.getsize(path)
    emit = on_progress or (lambda *a: None)
    pairs: dict = defaultdict(lambda: {"count": 0, "bytes": 0, "tried": 0, "parsed": 0})
    tries: dict = defaultdict(int)      # records parsed so far, per thing sampled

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
            field = _field(entry)
            v = registry.version_of(field, data)
            assumed = False
        else:
            field = None
            v = data[0] if data else None
            assumed = True
        rec = pairs[(code, v)]
        rec["count"] += 1
        rec["bytes"] += len(data)
        rec["parser"] = entry.name if entry is not None else None
        rec["version_assumed"] = assumed
        # ``sample`` records of each pair are parsed. A code with no version is
        # one pair, so there it is ``sample`` of each first byte.
        key = (code, v, data[:1]) if field == "none" else (code, v)
        if entry is not None and tries[key] < sample:
            tries[key] += 1
            rec["tried"] += 1
            try:
                if registry.parse(code, ts, data) is not None:
                    rec["parsed"] += 1
            except Exception as exc:
                rec.setdefault("errors", []).append(f"{type(exc).__name__}: {exc}"[:120])
    rows = []
    for (code, v), rec in sorted(pairs.items(), key=lambda kv: (-kv[1]["count"], kv[0][0])):
        rows.append({"code": f"0x{code:04X}", "version": v,
                     "name": pair_name(code), "status": _status(rec, v),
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
                    help="records parsed per (code, version), or per first byte "
                         "of a code with no version (default 3)")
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
