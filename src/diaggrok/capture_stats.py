# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""Statistics of a raw DIAG HDLC capture, live (a growing file) or after the fact.

    from diaggrok.capture_stats import scan_file, Stats, Tail
    st = scan_file("cap.hdlc", on_progress=lambda done, total, line: print(line))
    st.total.count, st.bad_crc, st.log_codes, st.f3_share(window_s=1e9)
    st = Stats(log_version=reader)      # also count LOG frames per (code, version)

    python -m diaggrok.capture_stats cap.hdlc

The input is what a modem's DIAG port emits and what a logger writes to disk:
HDLC frames back to back, each ended by a 0x7E flag, with 0x7D escaping and a
CRC-16/X.25 trailer. Nothing here talks to a modem. The module imports only the
stdlib (no other diaggrok module), so it ships in every diaggrok carve; the
package import itself still loads the parser registry once.

Every good frame is sorted twice:

* by **category**: the DIAG command code, the payload's first byte. A
  DIAG_MULTI_RADIO_CMD_F (0x98) envelope is opened first: its inner frame starts
  at offset 8 (``[0]=0x98 [1]=version [2:4] [4:8]=u32 id [8:]=inner frame``,
  with no inner CRC) and the frame is counted under the inner command code;
  ``Stats.wrapped`` counts the envelopes.
* by **code**, inside the categories whose header says what the frame is:

  ======  =========  ========================================================
  kind    category   key
  ======  =========  ========================================================
  log     0x10 LOG   log code, u16 LE at offset 6. The LOG_F header is
                     ``[0]=0x10 [1]=pending [2:4]=len [4:6]=len [6:8]=code
                     [8:16]=timestamp [16:]=log payload``.
  event   0x60       event id. The body is ``[0]=0x60 [1:3]=u16 length`` and
                     then that many bytes of self-delimiting items: a u16 word
                     (id = bits 0-12, payload-size selector = bits 13-14,
                     bit 15 = 2-byte rather than 8-byte timestamp), the
                     timestamp, then the payload: 0, 1 or 2 bytes, or for
                     selector 3 a length byte and that many bytes. A body whose
                     items do not use up the stated length exactly is counted
                     as a frame only (``Stats.event_unparsed``).
  f3_ss   0x79, 0x92 F3 subsystem id (ss_id), u16 LE at offset 14 in both:
                     0x79 is ``[0]=0x79 [1]=ts_type [2]=num_args [3]=drop
                     [4:12]=ts [12:14]=line [14:16]=ss_id [16:20]=ss_mask
                     [20:]=args, format, file``; 0x92 carries the same
                     line/ss_id/ss_mask block at the same offsets, and its
                     length is exactly ``24 + 4 * num_args`` (u16 at offset 2),
                     which is checked before ss_id is believed.
  qsh     0x9D       QSH trace subsystem id: bits 6-13 of the u16 LE at
                     offset 2 (16-byte header).
  ======  =========  ========================================================

0x99 (QSR4 terse F3) carries a message hash but no subsystem id, so its frames
are counted by category only; so are 0x9C (small message) and everything else.

**The LOG packet version is not read here.** Where a log packet keeps its
version differs per log code (byte 0 of the log payload for most codes, a u32 for
some, another byte offset for others, none at all for a few), and only the parser
registry knows which. A caller that wants LOG frames counted per (code, version)
passes a reader: ``Stats(log_version=reader)``, where ``reader(code, payload)``
returns ``(version, assumed)`` for one log payload (``version`` an int or None;
``assumed`` true when the version is a guess). ``diaggrok.coverage.version_reader()``
makes one from the registry. The counts are in ``Stats.log_versions``, keyed
``(code, version)``, and the guessed pairs in ``Stats.version_assumed``; read them
with ``rows(LOG_VERSION)`` / ``top_codes(kind=LOG_VERSION)``. A reader that raises
costs that one frame its version (``Stats.version_errors``), never its count.
Without a reader nothing is counted by version.

"bytes" means bytes on the wire (the escaped frame plus its 0x7E), so the
category byte counts add up to the file, except for event ids: one 0x60 frame
holds several events, and each event is credited with its own decoded item length.

Times are host ``time.monotonic()`` seconds of the read that saw a frame. Rates
come from per-second buckets kept for ``HORIZON_S`` seconds per counter.
"""
from __future__ import annotations

import argparse
import binascii
import os
import sys
import time
from collections import deque
from typing import NamedTuple

__all__ = [
    "Stats", "Tail", "Counter", "Row", "scan_file", "walk_events",
    "decode_frame", "encode_frame", "crc16", "category_name", "code_name",
    "LOG", "EVENT", "F3_SS", "QSH", "KINDS", "LOG_VERSION", "F3_CMDS", "HORIZON_S",
]

HORIZON_S = 120               # rate buckets kept per counter (seconds)
MAX_READ = 8 << 20            # bytes read per Tail.poll()
MAX_PARTIAL = 1 << 20         # longest run without a 0x7E before it is dropped

LOG, EVENT, F3_SS, QSH = "log", "event", "f3_ss", "qsh"
KINDS = (LOG, EVENT, F3_SS, QSH)
#: ``rows`` / ``top_codes`` kind for the per (log code, version) table. It is not
#: in KINDS: the table exists only when ``Stats`` was given a version reader.
LOG_VERSION = "log_version"

CATEGORY_NAMES = {
    0x10: "LOG",
    0x60: "event report",
    0x79: "F3 ext msg",
    0x7E: "F3 ext msg terse",
    0x92: "F3 QSR terse",
    0x99: "F3 QSR4 terse",
    0x9C: "F3 small msg",
    0x9D: "QSH trace",
    0x9E: "secure log",
    0x98: "multi-radio (short)",
}

MULTI_RADIO = 0x98
#: The F3 debug-message planes: plaintext, legacy QSR, QSR4 terse.
F3_CMDS = (0x79, 0x92, 0x99)
MULTI_RADIO_INNER = 8


def category_name(cmd: int) -> str:
    return CATEGORY_NAMES.get(cmd, f"response 0x{cmd:02X}")


# ── HDLC framing ──────────────────────────────────────────────────────────────
# A bit-at-a-time CRC is the whole cost of a capture scan. The same CRC-16/X.25 is
# binascii.crc_hqx (the unreflected CRC-CCITT, in C) run over bit-reversed bytes,
# with the result reversed back. Escapes are undone with bytes.replace; a frame
# with any escape other than 7D 5E / 7D 5D takes the byte-at-a-time path.

_REV = bytes(int(f"{i:08b}"[::-1], 2) for i in range(256))


def crc16(data: bytes) -> int:
    """CRC-16/X.25 (reflected 0x1021, init 0xFFFF, final xor 0xFFFF), in C."""
    c = binascii.crc_hqx(data.translate(_REV), 0xFFFF)
    return ((_REV[c & 0xFF] << 8) | _REV[c >> 8]) ^ 0xFFFF


def encode_frame(payload: bytes) -> bytes:
    """Payload → one HDLC frame: CRC appended (LE), 0x7E / 0x7D escaped, 0x7E flag."""
    c = crc16(payload)
    raw = payload + bytes([c & 0xFF, c >> 8])
    return raw.replace(b"\x7d", b"\x7d\x5d").replace(b"\x7e", b"\x7d\x5e") + b"\x7e"


def _decode_slow(raw: bytes) -> bytes | None:
    """Byte-at-a-time unescape (``7D X`` → ``X ^ 0x20``; a trailing lone 0x7D is
    dropped), then the CRC check."""
    out, esc = bytearray(), False
    for b in raw:
        if esc:
            out.append(b ^ 0x20)
            esc = False
        elif b == 0x7D:
            esc = True
        else:
            out.append(b)
    if len(out) < 3:
        return None
    payload = bytes(out[:-2])
    return payload if crc16(payload) == (out[-2] | (out[-1] << 8)) else None


def decode_frame(raw: bytes) -> bytes | None:
    """One raw frame (between flags) → payload, or None on a bad CRC / runt."""
    if b"\x7d" in raw:
        d = raw.replace(b"\x7d\x5e", b"\x7e")
        if d.count(b"\x7d") != d.count(b"\x7d\x5d"):
            return _decode_slow(raw)
        d = d.replace(b"\x7d\x5d", b"\x7d")
    else:
        d = raw
    if len(d) < 3:
        return None
    payload = d[:-2]
    if crc16(payload) != (d[-2] | (d[-1] << 8)):
        return None
    return payload


# ── counters ──────────────────────────────────────────────────────────────────

class Counter:
    """Count, bytes, first/last seen and per-second buckets for one thing."""

    __slots__ = ("count", "bytes", "first_seen", "last_seen",
                 "_sec", "_n", "_b", "_hist")

    def __init__(self) -> None:
        self.count = 0
        self.bytes = 0
        self.first_seen: float | None = None
        self.last_seen: float | None = None
        self._sec = -1            # current bucket's second
        self._n = 0               # current bucket's messages
        self._b = 0               # current bucket's bytes
        self._hist: deque = deque()   # closed buckets: (sec, n, bytes)

    def add(self, nbytes: int, now: float, sec: int) -> None:
        self.count += 1
        self.bytes += nbytes
        if self.first_seen is None:
            self.first_seen = now
        self.last_seen = now
        if sec != self._sec:
            self._roll(sec)
        self._n += 1
        self._b += nbytes

    def _roll(self, sec: int) -> None:
        if self._n:
            self._hist.append((self._sec, self._n, self._b))
        self._sec, self._n, self._b = sec, 0, 0
        hist = self._hist
        while hist and hist[0][0] <= sec - HORIZON_S:
            hist.popleft()

    def window(self, lo_sec: int) -> tuple[int, int]:
        """Messages and bytes in buckets with second >= lo_sec."""
        n = b = 0
        if self._sec >= lo_sec:
            n, b = self._n, self._b
        for s, bn, bb in reversed(self._hist):
            if s < lo_sec:
                break
            n += bn
            b += bb
        return n, b

    def __repr__(self) -> str:
        return f"Counter(count={self.count}, bytes={self.bytes})"


class Row(NamedTuple):
    kind: str            # "category", one of KINDS, or LOG_VERSION
    key: int | tuple[int, int | None]   # LOG_VERSION: (code, version), version may be None
    name: str
    count: int
    bytes: int
    rate: float          # messages/s over the window
    byte_rate: float     # bytes/s over the window
    first_seen: float | None
    last_seen: float | None


def code_name(kind: str, key: int | tuple[int, int | None]) -> str:
    if kind == "category":
        return category_name(key)
    if kind == LOG:
        return f"0x{key:04X}"
    if kind == LOG_VERSION:      # the code only: how wide a version prints is the registry's
        return f"0x{key[0]:04X}"
    return str(key)


def _order(key):
    """A sort key for a Row key. In a (code, version) key, None (no version), or
    anything else a reader gave that is not an int, sorts before every version."""
    return key if isinstance(key, int) else tuple(x if isinstance(x, int) else -1 for x in key)


class Stats:
    """Everything counted so far. Fed by :class:`Tail` or :func:`scan_file`.

    ``log_version(code, payload) -> (version, assumed)``, when given, is called
    for every LOG frame, and the frame is also counted in :attr:`log_versions`.
    """

    def __init__(self, log_version=None) -> None:
        self.total = Counter()
        self.categories: dict[int, Counter] = {}
        self.codes: dict[str, dict[int, Counter]] = {k: {} for k in KINDS}
        self.bad_crc = 0          # frames failing the CRC (or too short)
        self.bad_bytes = 0
        self.dropped_bytes = 0    # bytes skipped: resync after a mid-file start,
                                  # runs too long to be a frame, truncation
        self.wrapped = 0          # 0x98 envelopes opened
        self.event_unparsed = 0   # 0x60 frames whose items did not walk
        self.started: float | None = None   # time of the first read
        self.log_version = log_version
        self.log_versions: dict[tuple[int, int | None], Counter] = {}
        self.version_assumed: set[tuple[int, int | None]] = set()   # the guessed pairs
        self.version_errors = 0   # LOG frames whose version the reader failed on

    # convenience views
    @property
    def log_codes(self) -> dict[int, Counter]:
        return self.codes[LOG]

    @property
    def events(self) -> dict[int, Counter]:
        return self.codes[EVENT]

    @property
    def f3_ss(self) -> dict[int, Counter]:
        return self.codes[F3_SS]

    @property
    def qsh_subsys(self) -> dict[int, Counter]:
        return self.codes[QSH]

    # ── feeding ──
    def add_buffer(self, buf: bytes, now: float) -> bytes:
        """Count every complete frame in ``buf``; return the trailing partial frame."""
        if self.started is None:
            self.started = now
        parts = buf.split(b"\x7e")
        tail = parts.pop()
        sec = int(now)
        cats = self.categories
        total = self.total
        logs, events, f3ss, qsh = (self.codes[LOG], self.codes[EVENT],
                                   self.codes[F3_SS], self.codes[QSH])
        read, versions = self.log_version, self.log_versions
        for raw in parts:
            if not raw:
                continue
            wire = len(raw) + 1
            p = decode_frame(raw)
            if p is None:
                self.bad_crc += 1
                self.bad_bytes += wire
                continue
            total.add(wire, now, sec)
            cmd = p[0]
            if cmd == MULTI_RADIO and len(p) > MULTI_RADIO_INNER:
                self.wrapped += 1
                p = p[MULTI_RADIO_INNER:]
                cmd = p[0]
            c = cats.get(cmd)
            if c is None:
                c = cats[cmd] = Counter()
            c.add(wire, now, sec)
            n = len(p)
            if cmd == 0x10:
                if n < 16:
                    continue
                key, table = p[6] | (p[7] << 8), logs
                if read is not None:
                    try:                  # a reader's fault must not cost the frame
                        version, assumed = read(key, p[16:])
                        pair = (key, version)
                        k = versions.get(pair)
                        if k is None:
                            k = versions[pair] = Counter()
                            if assumed:
                                self.version_assumed.add(pair)
                        k.add(wire, now, sec)
                    except Exception:
                        self.version_errors += 1
            elif cmd == 0x99:
                continue
            elif cmd == 0x9D:
                if n < 16:
                    continue
                key, table = ((p[2] | (p[3] << 8)) >> 6) & 0xFF, qsh
            elif cmd == 0x79:
                if n < 20:
                    continue
                key, table = p[14] | (p[15] << 8), f3ss
            elif cmd == 0x92:
                if n < 24 or n != 24 + 4 * (p[2] | (p[3] << 8)):
                    continue
                key, table = p[14] | (p[15] << 8), f3ss
            elif cmd == 0x60:
                items = walk_events(p)
                if items is None:
                    self.event_unparsed += 1
                    continue
                for eid, size in items:
                    e = events.get(eid)
                    if e is None:
                        e = events[eid] = Counter()
                    e.add(size, now, sec)
                continue
            else:
                continue
            k = table.get(key)
            if k is None:
                k = table[key] = Counter()
            k.add(wire, now, sec)
        return tail

    # ── reading ──
    def _span(self, window_s: float, now: float) -> tuple[int, float]:
        lo_sec = int(now) - int(window_s) + 1
        start = lo_sec if self.started is None else max(lo_sec, self.started)
        return lo_sec, max(1.0, now - start)

    def rates(self, window_s: float = 10, now: float | None = None) -> dict:
        """Messages/s and bytes/s over the last ``window_s`` seconds.

        ``{"total": (msg_s, byte_s), "category": {cmd: (msg_s, byte_s)},
        "log": {code: ...}, "event": {...}, "f3_ss": {...}, "qsh": {...}}``.
        Only counters with traffic inside the window appear. The divisor is the
        window, cut short when counting started less than ``window_s`` ago.
        """
        now = time.monotonic() if now is None else now
        lo, span = self._span(window_s, now)

        def per(table: dict[int, Counter]) -> dict[int, tuple[float, float]]:
            out = {}
            for key, c in table.items():
                n, b = c.window(lo)
                if n:
                    out[key] = (n / span, b / span)
            return out

        n, b = self.total.window(lo)
        out: dict = {"total": (n / span, b / span), "category": per(self.categories)}
        for kind in KINDS:
            out[kind] = per(self.codes[kind])
        return out

    def f3_share(self, window_s: float = 10, now: float | None = None) -> float | None:
        """Fraction of the bytes in the last ``window_s`` seconds that are F3 debug
        text (0x79, 0x92, 0x99, counted inside 0x98 envelopes too). ``None`` when
        nothing arrived in the window."""
        now = time.monotonic() if now is None else now
        lo, _ = self._span(window_s, now)
        _, total = self.total.window(lo)
        if not total:
            return None
        f3 = sum(self.categories[c].window(lo)[1] for c in F3_CMDS if c in self.categories)
        return f3 / total

    def rows(self, kind: str = "category", window_s: float = 10,
             now: float | None = None) -> list[Row]:
        """One :class:`Row` per counter of ``kind`` ("category", a KINDS entry, or
        LOG_VERSION: one row per (log code, version), empty without a reader)."""
        now = time.monotonic() if now is None else now
        lo, span = self._span(window_s, now)
        table = (self.categories if kind == "category" else
                 self.log_versions if kind == LOG_VERSION else self.codes[kind])
        out = []
        for key, c in table.items():
            n, b = c.window(lo)
            out.append(Row(kind, key, code_name(kind, key), c.count, c.bytes,
                           n / span, b / span, c.first_seen, c.last_seen))
        return out

    def top_codes(self, n: int = 10, by: str = "rate", kind: str = LOG,
                  window_s: float = 10, now: float | None = None) -> list[Row]:
        """The ``n`` busiest counters of ``kind``, by window rate or by total count.

        Ties break on the other measure, then on the key, so the order is stable.
        """
        if by not in ("rate", "total"):
            raise ValueError(f"by must be 'rate' or 'total', not {by!r}")
        rows = self.rows(kind, window_s, now)
        if by == "rate":
            rows.sort(key=lambda r: (-r.rate, -r.count, _order(r.key)))
        else:
            rows.sort(key=lambda r: (-r.count, -r.rate, _order(r.key)))
        return rows[:n]


def walk_events(p: bytes) -> list[tuple[int, int]] | None:
    """Walk one 0x60 event-report payload → [(event_id, item_bytes)], or None.

    None when the items do not use up the stated length exactly.
    """
    if len(p) < 3:
        return None
    end = 3 + (p[1] | (p[2] << 8))
    if end != len(p):
        return None
    out = []
    o = 3
    while o < end:
        if o + 2 > end:
            return None
        start = o
        raw = p[o] | (p[o + 1] << 8)
        o += 4 if raw & 0x8000 else 10
        spec = (raw >> 13) & 3
        if spec == 3:
            if o + 1 > end:
                return None
            o += 1 + p[o]
        else:
            o += spec
        if o > end:
            return None
        out.append((raw & 0x1FFF, o - start))
    return out


# ── reading a file ────────────────────────────────────────────────────────────

class Tail:
    """Follow a capture file that is still being written.

    Each :meth:`poll` reads what was appended since the last one (at most
    ``max_read`` bytes), counts the complete frames into :attr:`stats` and keeps
    the unfinished last frame for the next poll. ``start`` > 0 begins mid-file;
    the bytes up to the first 0x7E there are dropped, since they are the end of
    a frame whose start was not read. ``end`` stops reading at that offset.
    If the file shrinks (replaced or truncated), reading restarts at 0.
    """

    def __init__(self, path: str | os.PathLike, stats: Stats | None = None,
                 max_read: int = MAX_READ, start: int = 0,
                 end: int | None = None) -> None:
        self.path = os.fspath(path)
        self.stats = stats if stats is not None else Stats()
        self.max_read = max_read
        self.offset = start
        self.end = end
        self._partial = b""
        self._resync = start > 0

    def poll(self, now: float | None = None) -> int:
        """Read and count new bytes; return how many were read (0 = nothing new)."""
        now = time.monotonic() if now is None else now
        try:
            size = os.path.getsize(self.path)
        except OSError:
            return 0
        if size < self.offset:
            self.stats.dropped_bytes += len(self._partial)
            self.offset, self._partial, self._resync = 0, b"", False
        want = min(size, self.end if self.end is not None else size) - self.offset
        if want <= 0:
            return 0
        want = min(want, self.max_read)
        with open(self.path, "rb") as f:
            f.seek(self.offset)
            data = f.read(want)
        if not data:
            return 0
        nread = len(data)
        self.offset += nread
        if self._resync:
            cut = data.find(b"\x7e")
            if cut < 0:
                self.stats.dropped_bytes += nread
                return nread
            self.stats.dropped_bytes += cut + 1
            data = data[cut + 1:]
            self._resync = False
        buf = self._partial + data if self._partial else data
        self._partial = self.stats.add_buffer(buf, now)
        if len(self._partial) > MAX_PARTIAL:
            self.stats.dropped_bytes += len(self._partial)
            self._partial = b""
        return nread

    @property
    def pending(self) -> int:
        """Bytes held as an unfinished frame."""
        return len(self._partial)


def scan_file(path: str | os.PathLike, max_bytes: int | None = None,
              chunk: int = MAX_READ, on_progress=None) -> Stats:
    """Count a whole capture (or its first ``max_bytes``) in bounded memory.

    ``on_progress(done, total, line)`` is called after each chunk with bytes
    read so far, bytes to read, and a one-line summary.
    """
    try:
        size = os.path.getsize(path)
    except OSError:
        size = 0
    total = size if max_bytes is None else min(size, max_bytes)
    tail = Tail(path, max_read=chunk, end=max_bytes)
    while tail.poll():
        if on_progress is not None:
            st = tail.stats
            on_progress(tail.offset, total,
                        f"{tail.offset}/{total} bytes, {st.total.count} frames, "
                        f"{st.bad_crc} bad CRC")
    return tail.stats


# ── command line ──────────────────────────────────────────────────────────────

def summary_lines(st: Stats, top: int = 10) -> list[str]:
    """A plain-text summary of a finished scan (what ``python -m`` prints)."""
    span = 1e12
    f3 = st.f3_share(window_s=span, now=st.total.last_seen or 0.0)
    out = [f"frames {st.total.count}  bytes {st.total.bytes}  bad CRC {st.bad_crc} "
           f"({st.bad_bytes} bytes)  dropped {st.dropped_bytes} bytes  "
           f"0x98-wrapped {st.wrapped}",
           "F3 share of bytes: " + ("-" if f3 is None else f"{100 * f3:.1f}%"),
           "", "by category:"]
    cats = sorted(st.categories.items(), key=lambda kv: -kv[1].count)
    out += [f"  0x{k:02X} {category_name(k):<22} {c.count:>10} frames {c.bytes:>12} bytes"
            for k, c in cats]
    for kind, title in ((LOG, "log codes"), (EVENT, "event ids"), (F3_SS, "F3 subsystems"),
                        (QSH, "QSH subsystems")):
        rows = sorted(st.codes[kind].items(), key=lambda kv: (-kv[1].count, kv[0]))[:top]
        if rows:
            out += ["", f"top {title}:"]
            out += [f"  {code_name(kind, k):<10} {c.count:>10}" for k, c in rows]
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="python -m diaggrok.capture_stats",
                                 description="Count the frames in a raw DIAG HDLC capture.")
    ap.add_argument("capture", help="raw HDLC capture file (may still be growing)")
    ap.add_argument("--max-bytes", type=int, help="read only the first N bytes")
    ap.add_argument("--top", type=int, default=10, help="rows per code table (default 10)")
    a = ap.parse_args(argv)
    if not os.path.isfile(a.capture):
        print(f"no such file: {a.capture}", file=sys.stderr)
        return 2
    for line in summary_lines(scan_file(a.capture, max_bytes=a.max_bytes), a.top):
        print(line)
    return 0


if __name__ == "__main__":
    sys.exit(main())
