# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""Identity-free census of DIAG log records, for pinning an unknown wire version.

When a modem emits a DIAG log record at a wire version the decoder has never
seen, the decoder refuses it, and the person holding the modem usually cannot
share the raw capture: its records carry real cell identities. ``diagcensus``
turns those records into **counts only**, which can be pasted into a public
issue:

1. records per version byte, with a bucketed length histogram;
2. **header-length fit** for each candidate header layout
   (``len(payload) - hdr == u16 @ len_off``), plus an open search over every
   length-slot offset, for a header shape that is in no table;
3. **header-byte cardinality**: per header offset, the number of distinct
   values and whether the byte is constant. A byte's *value* is printed only
   at offsets known to carry no identity (version, RRC release / version,
   radio bearer, channel type);
4. records per **channel-type byte**, at the offset of the layout that fits;
5. optional ``--oracle-pcap``: join each record's PDU to a black-box oracle's GSMTAP
   pcap of the same capture and count ``(channel byte, GSMTAP subtype)``;
6. optional ``--tshark``: per channel byte, dissect the PDUs as each candidate
   stock ``lte-rrc`` channel and count clean / malformed decodes and message
   type **names**.

It never prints payload bytes, PCI, EARFCN, TAC, cell ID, PLMN, IMSI or IMEI.
Every output line passes a gate that withholds anything that is not a count,
an offset, an allowlisted header-byte value or a message-type name; see
:func:`gate_line`. ``--self-check`` adds a stricter pass that also withholds a
line holding any number equal to an identity-field value from the capture.

Usage (installed with diaggrok as the ``diagcensus`` command)::

    diagcensus capture.dlf.zst --code 0xB0C0 [--version 0x06]
        [--oracle-pcap capture.gsmtap.pcap] [--tshark] [--self-check]
    diagcensus oracles status | setup [--only NAME ...]
    python -m diaggrok.census ...          # the same, without the entry point

    from diaggrok import census
    c = census.census("capture.dlf", 0xB0C0)
    lines, withheld = census.gated(census.render(c))

Dependency contract: the standard library plus ``diaggrok.dlf`` for record
framing. ``tshark`` is needed only for ``--tshark``.
"""
from __future__ import annotations

import argparse
import gzip
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Sequence

from diaggrok.dlf import iter_records

__all__ = [
    "Layout",
    "LAYOUTS",
    "Census",
    "census",
    "render",
    "gate_line",
    "read_gsmtap_lte_rrc",
    "main",
]

# ---------------------------------------------------------------------------
# Candidate header layouts
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Layout:
    """One candidate header shape.

    ``hdr`` is the PDU's offset in the record payload, ``len_off`` the offset
    of the ``u16`` PDU length, ``ct_off`` the channel-type byte. ``id_offs``
    lists ``(offset, width)`` of the identity fields (PCI, EARFCN) the shape
    carries: they are never printed, and ``--self-check`` withholds any line
    holding a number equal to one of their values.
    """

    name: str
    hdr: int
    len_off: int
    ct_off: int
    id_offs: tuple[tuple[int, int], ...]
    versions: tuple[int, ...] = ()

    def fits(self, payload: bytes) -> bool:
        if len(payload) < self.hdr:
            return False
        (n,) = struct.unpack_from("<H", payload, self.len_off)
        return len(payload) - self.hdr == n

    def pdu(self, payload: bytes) -> bytes:
        (n,) = struct.unpack_from("<H", payload, self.len_off)
        return payload[self.hdr:self.hdr + n]


# LTE RRC OTA (0xB0C0). The versions each shape is pinned to are listed so
# the census can say whether a known version still fits its known shape (a
# check of the tool itself); they play no part in the fit test.
_B0C0_LAYOUTS = (
    Layout("narrow", 13, 11, 10, ((4, 2), (6, 2)), (0x02,)),
    Layout("narrow_rb", 17, 15, 10, ((4, 2), (6, 2)), (0x07,)),
    Layout("wide", 19, 17, 12, ((4, 2), (6, 4)),
           (0x09, 0x0C, 0x0D, 0x0E, 0x0F, 0x14, 0x18)),
    Layout("bearer", 21, 19, 14, ((6, 2), (8, 4)), (0x1A, 0x1B)),
    Layout("bearer_pad", 24, 19, 14, ((6, 2), (8, 4)), (0x1E,)),
)

LAYOUTS: dict[int, tuple[Layout, ...]] = {0xB0C0: _B0C0_LAYOUTS}

# Header offsets whose value carries no identity on any 0xB0C0 shape:
# version, RRC release, packed RRC version, radio bearer / NR release.
# The channel-type byte of the winning layout is added at run time.
_SAFE_VALUE_OFFSETS: dict[int, frozenset[int]] = {
    0xB0C0: frozenset({0, 1, 2, 3}),
}
_DEFAULT_SAFE_OFFSETS = frozenset({0})

# A layout "wins" when it fits at least this share of a version's records.
WIN_SHARE = 0.99
# How many header bytes the cardinality table covers.
CARD_BYTES = 24
# Bucket width for the length histogram.
LEN_BUCKET = 16

# GSMTAP LTE RRC subtypes, named from stock tshark's dissection of each
# subtype's frames (the value strings alone drop the direction).
GSMTAP_LTE_RRC_SUBTYPES = {
    0: "DL-CCCH",
    1: "DL-DCCH",
    2: "UL-CCCH",
    3: "UL-DCCH",
    4: "BCCH-BCH",
    5: "BCCH-DL-SCH",
    6: "PCCH",
    7: "MCCH",
}
GSMTAP_UDP_PORT = 4729
GSMTAP_TYPE_LTE_RRC = 0x0D

# Stock tshark lte-rrc channel dissectors tried for each channel byte.
TSHARK_CHANNELS = (
    "lte-rrc.bcch.bch",
    "lte-rrc.bcch.dl.sch",
    "lte-rrc.pcch",
    "lte-rrc.dl.ccch",
    "lte-rrc.dl.dcch",
    "lte-rrc.ul.ccch",
    "lte-rrc.ul.dcch",
)
# User DLT 152 ("User 5"): a host profile may bind the usual 147 elsewhere.
_USER_DLT = 152
_UAT = 'uat:user_dlts:"User 5 (DLT=152)","{proto}","0","","0",""'


# ---------------------------------------------------------------------------
# Capture reading
# ---------------------------------------------------------------------------


def read_capture_bytes(path: str | Path) -> bytes:
    """Read a capture, decompressing ``.zst`` / ``.gz`` by suffix."""
    path = Path(path)
    name = str(path)
    if name.endswith(".gz"):
        return gzip.decompress(path.read_bytes())
    if name.endswith(".zst"):
        try:
            import zstandard

            return zstandard.ZstdDecompressor().decompress(
                path.read_bytes(), max_output_size=1 << 34)
        except ImportError:
            return subprocess.run(["zstd", "-dc", str(path)], check=True,
                                  capture_output=True).stdout
    return path.read_bytes()


def iter_payloads(path: str | Path, code: int) -> Iterator[bytes]:
    """Yield the payload (bytes after the log header) of every ``code`` record."""
    for log_code, _ts, payload in iter_records(read_capture_bytes(path)):
        if log_code == code and payload:
            yield payload


# ---------------------------------------------------------------------------
# The census
# ---------------------------------------------------------------------------


@dataclass
class VersionCensus:
    version: int
    n: int
    len_hist: Counter
    fit: dict[str, int]
    search: list[tuple[int, int, int]]  # (len_off, hdr, n_fit), best first
    card: list[tuple[int, int, int]]    # (offset, distinct, n_with_byte)
    values: dict[int, Counter]          # offset -> value -> n (safe offsets)
    winner: Layout | None
    channels: Counter
    id_values: set[int]


@dataclass
class Census:
    code: int
    total: int
    versions: dict[int, VersionCensus]
    oracle_join: dict[int, Counter] | None = None        # version -> (ct, st) -> n
    oracle_unmatched: dict[int, int] | None = None  # version -> records
    oracle_frames: int = 0
    tshark: dict[int, dict] | None = None            # version -> ct -> chan -> stats
    tshark_error: str | None = None


def _search_fits(payloads: Sequence[bytes], max_hdr: int = 32) -> list[tuple[int, int, int]]:
    """Every (len_off, hdr) with ``hdr - len_off - 2`` in 0..4 (a length slot
    and up to 4 pad bytes before the PDU), ranked by records that fit."""
    out = []
    for len_off in range(1, max_hdr - 1):
        for pad in range(0, 5):
            hdr = len_off + 2 + pad
            if hdr > max_hdr:
                continue
            n = 0
            for p in payloads:
                if len(p) >= hdr and struct.unpack_from("<H", p, len_off)[0] == len(p) - hdr:
                    n += 1
            if n:
                out.append((len_off, hdr, n))
    out.sort(key=lambda t: (-t[2], t[1]))
    return out


def _census_version(code: int, version: int, payloads: list[bytes]) -> VersionCensus:
    layouts = LAYOUTS.get(code, ())
    n = len(payloads)
    len_hist = Counter((len(p) // LEN_BUCKET) * LEN_BUCKET for p in payloads)
    fit = {lay.name: sum(1 for p in payloads if lay.fits(p)) for lay in layouts}

    winner = None
    if n:
        best = max(layouts, key=lambda lay: fit[lay.name], default=None)
        if best is not None and fit[best.name] / n >= WIN_SHARE:
            # Two shapes that fit equally well are a tie, not a winner.
            if sum(1 for lay in layouts if fit[lay.name] == fit[best.name]) == 1:
                winner = best

    safe = set(_SAFE_VALUE_OFFSETS.get(code, _DEFAULT_SAFE_OFFSETS))
    if winner is not None:
        safe.add(winner.ct_off)

    card = []
    values: dict[int, Counter] = {}
    for off in range(min(CARD_BYTES, max((len(p) for p in payloads), default=0))):
        vals = Counter(p[off] for p in payloads if len(p) > off)
        card.append((off, len(vals), sum(vals.values())))
        if off in safe:
            values[off] = vals

    channels = Counter()
    if winner is not None:
        channels = Counter(p[winner.ct_off] for p in payloads if winner.fits(p))

    # Identity values the --self-check pass withholds: the winning layout's
    # identity fields, or every known layout's when none fits.
    id_values: set[int] = set()
    for lay in ([winner] if winner else list(layouts)):
        for off, width in lay.id_offs:
            fmt = "<H" if width == 2 else "<I"
            for p in payloads:
                if len(p) >= off + width:
                    id_values.add(struct.unpack_from(fmt, p, off)[0])

    return VersionCensus(version, n, len_hist, fit, _search_fits(payloads),
                         card, values, winner, channels, id_values)


def census(path: str | Path, code: int, versions: Iterable[int] | None = None,
           oracle_pcap: str | Path | None = None,
           tshark: bool = False) -> Census:
    """Build a :class:`Census` of every ``code`` record in ``path``."""
    want = set(versions) if versions else None
    by_ver: dict[int, list[bytes]] = defaultdict(list)
    total = 0
    for p in iter_payloads(path, code):
        total += 1
        if want is None or p[0] in want:
            by_ver[p[0]].append(p)

    c = Census(code, total, {v: _census_version(code, v, ps)
                             for v, ps in sorted(by_ver.items())})
    if oracle_pcap is not None:
        _join_oracle(c, by_ver, oracle_pcap)
    if tshark:
        _tshark_pass(c, by_ver)
    return c


# ---------------------------------------------------------------------------
# Oracle pcap join (output-only oracle: its GSMTAP pcap, never its code)
# ---------------------------------------------------------------------------


def _iter_pcap(data: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield ``(linktype, frame)`` from a classic pcap (either byte order)."""
    if len(data) < 24:
        return
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        e = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        e = ">"
    elif magic == b"\x0a\x0d\x0d\x0a":
        raise ValueError("pcapng is not supported; convert with "
                         "'editcap -F pcap in.pcapng out.pcap'")
    else:
        raise ValueError("not a pcap file")
    (linktype,) = struct.unpack_from(e + "I", data, 20)
    pos = 24
    while pos + 16 <= len(data):
        incl = struct.unpack_from(e + "I", data, pos + 8)[0]
        pos += 16
        yield linktype, data[pos:pos + incl]
        pos += incl


def _udp_payload(linktype: int, frame: bytes) -> tuple[int, int, bytes] | None:
    """Return ``(sport, dport, payload)`` of an IPv4/IPv6 UDP frame, else None."""
    if linktype == 1:            # Ethernet
        if len(frame) < 14:
            return None
        et = struct.unpack_from(">H", frame, 12)[0]
        ip = frame[14:]
    elif linktype == 113:        # Linux cooked v1
        if len(frame) < 16:
            return None
        et = struct.unpack_from(">H", frame, 14)[0]
        ip = frame[16:]
    elif linktype == 276:        # Linux cooked v2
        if len(frame) < 20:
            return None
        et = struct.unpack_from(">H", frame, 0)[0]
        ip = frame[20:]
    elif linktype in (101, 228, 229, 12, 14):  # raw IP
        ip = frame
        et = 0x0800 if ip[:1] and ip[0] >> 4 == 4 else 0x86DD
    else:
        return None
    if et == 0x0800 and len(ip) >= 20 and ip[0] >> 4 == 4:
        ihl = (ip[0] & 0x0F) * 4
        if ip[9] != 17:
            return None
        udp = ip[ihl:]
    elif et == 0x86DD and len(ip) >= 40 and ip[0] >> 4 == 6:
        if ip[6] != 17:
            return None
        udp = ip[40:]
    else:
        return None
    if len(udp) < 8:
        return None
    sport, dport, ulen = struct.unpack_from(">HHH", udp, 0)
    return sport, dport, udp[8:ulen] if ulen >= 8 else udp[8:]


def read_gsmtap_lte_rrc(pcap: str | Path) -> Iterator[tuple[int, bytes]]:
    """Yield ``(subtype, rrc_pdu)`` for every GSMTAP v2 LTE RRC frame in ``pcap``."""
    for lt, frame in _iter_pcap(Path(pcap).read_bytes()):
        u = _udp_payload(lt, frame)
        if u is None or GSMTAP_UDP_PORT not in (u[0], u[1]):
            continue
        g = u[2]
        if len(g) < 16 or g[0] != 2 or g[2] != GSMTAP_TYPE_LTE_RRC:
            continue
        hlen = g[1] * 4
        yield g[12], g[hlen:]


def _join_oracle(c: Census, by_ver: dict[int, list[bytes]], pcap) -> None:
    frames = Counter(read_gsmtap_lte_rrc(pcap))   # (subtype, pdu) -> n
    c.oracle_frames = sum(frames.values())
    st_by_pdu: dict[bytes, Counter] = defaultdict(Counter)
    for (st, pdu), k in frames.items():
        st_by_pdu[pdu][st] += k
    c.oracle_join, c.oracle_unmatched = {}, {}
    for v, vc in c.versions.items():
        joined, unmatched = Counter(), 0
        if vc.winner is not None:
            for p in by_ver[v]:
                if not vc.winner.fits(p):
                    continue
                sts = st_by_pdu.get(vc.winner.pdu(p))
                if not sts:
                    unmatched += 1
                elif len(sts) > 1:
                    joined[(p[vc.winner.ct_off], -1)] += 1   # ambiguous
                else:
                    joined[(p[vc.winner.ct_off], next(iter(sts)))] += 1
        c.oracle_join[v] = joined
        c.oracle_unmatched[v] = unmatched


# ---------------------------------------------------------------------------
# tshark pass (stock lte-rrc dissectors; message-type names only)
# ---------------------------------------------------------------------------

_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,63}$")


def _write_user_dlt_pcap(path: str, pdus: Sequence[bytes]) -> None:
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, _USER_DLT))
        for i, pdu in enumerate(pdus):
            f.write(struct.pack("<IIII", i, 0, len(pdu), len(pdu)))
            f.write(pdu)


def _tshark_channel(pdus: Sequence[bytes], proto: str, tmp: str) -> dict:
    pcap = os.path.join(tmp, "pdus.pcap")
    _write_user_dlt_pcap(pcap, pdus)
    r = subprocess.run(
        ["tshark", "-n", "-o", _UAT.format(proto=proto), "-r", pcap, "-T", "fields",
         "-E", "occurrence=f", "-e", "_ws.malformed", "-e", "_ws.col.info"],
        capture_output=True, text=True, timeout=600)
    clean = malformed = 0
    names: Counter = Counter()
    for line in r.stdout.splitlines():
        mal, _, info = line.partition("\t")
        if mal or "Malformed" in info:
            malformed += 1
            continue
        clean += 1
        first = re.split(r"[\s,(\[]", info.strip(), maxsplit=1)[0] if info.strip() else ""
        names[first if _NAME_RE.match(first) else "<other>"] += 1
    return {"clean": clean, "malformed": malformed, "names": names}


def _tshark_pass(c: Census, by_ver: dict[int, list[bytes]]) -> None:
    if shutil.which("tshark") is None:
        c.tshark_error = "tshark not found on PATH"
        return
    c.tshark = {}
    with tempfile.TemporaryDirectory(prefix="diagcensus-") as tmp:
        for v, vc in c.versions.items():
            if vc.winner is None:
                continue
            per_ct: dict[int, list[bytes]] = defaultdict(list)
            for p in by_ver[v]:
                if vc.winner.fits(p):
                    per_ct[p[vc.winner.ct_off]].append(vc.winner.pdu(p))
            c.tshark[v] = {ct: {ch: _tshark_channel(pdus, ch, tmp)
                                for ch in TSHARK_CHANNELS}
                           for ct, pdus in sorted(per_ct.items())}


# ---------------------------------------------------------------------------
# Rendering and the output gate
# ---------------------------------------------------------------------------

# Every number in the output carries one of these tags. A bare number left
# after they are stripped means a line printed something it should not.
_TAGGED = re.compile(
    r"\bn=\d+"                     # a count
    r"|\b(?:of|total)=\d+"         # a total
    r"|\bpct=\d+(?:\.\d+)?"        # a share
    r"|@\d+"                       # a header offset
    r"|\bhdr=\d+"                  # a header length
    r"|\blen=\d+(?:-\d+)?"         # a length or length bucket
    r"|\bdistinct=\d+"             # a cardinality
    r"|\bct=0x[0-9A-F]{2}\b"       # a channel-type byte
    r"|\bst=-?\d\b"                # a GSMTAP subtype (0..7, -1 ambiguous)
    r"|\bv=0x[0-9A-F]{2}\b"        # a version byte
    r"|\bval=0x[0-9A-F]{2}\b"      # an allowlisted header-byte value
    r"|\bcode=0x[0-9A-F]{4}\b"     # the log code
)
_STRUCTURAL = re.compile(
    r"\bpct=\d+(?:\.\d+)?|@\d+|\bhdr=\d+|\b(?:ct|v|val)=0x[0-9A-F]{2}\b"
    r"|\bst=-?\d\b|\bcode=0x[0-9A-F]{4}\b")
# Words that start with a letter may contain digits (SystemInformationBlockType1).
_WORD = re.compile(r"\b[A-Za-z][A-Za-z0-9_.-]*")
_HEXRUN = re.compile(r"[0-9A-Fa-f]{6,}")


def gate_line(line: str, id_values: set[int] | None = None) -> bool:
    """Return True if ``line`` may be printed.

    A line passes when, after removing tagged numbers and letter-led words,
    no digit is left and no long hex run appears. With ``id_values`` (the
    ``--self-check`` pass) a line also fails when any number in it, tagged
    counts included, equals an identity-field value of 10 or more.
    """
    untagged = _TAGGED.sub(" ", line)
    # Payload bytes as hex: a run of 6+ hex digits holding at least one digit
    # (a letter-led run like "a1b2c3" would otherwise pass as a word).
    for run in _HEXRUN.findall(untagged):
        if re.search(r"\d", run):
            return False
    rest = _WORD.sub(" ", untagged)
    if re.search(r"\d", rest):
        return False
    if id_values:
        # Counts and lengths can coincide with an identity value; shares,
        # offsets, header lengths and byte values are structural and cannot.
        scan = _STRUCTURAL.sub(" ", line)
        for tok in re.findall(r"(?<![0-9A-Za-z])\d+(?![0-9A-Za-z])", scan):
            v = int(tok)
            if v >= 10 and v in id_values:
                return False
    return True


def _pct(k: int, n: int) -> str:
    return f"pct={100.0 * k / n:.1f}" if n else "pct=0.0"


def render(c: Census) -> list[str]:
    """Render a census as text lines (before the gate)."""
    L = [f"# diagcensus code=0x{c.code:04X} total={c.total}"]
    for v, vc in c.versions.items():
        L.append("")
        L.append(f"## v=0x{v:02X} n={vc.n}")
        L.append("length histogram:")
        for b, k in sorted(vc.len_hist.items()):
            L.append(f"  len={b}-{b + LEN_BUCKET - 1} n={k}")
        if vc.fit:
            L.append("header-length fit (len - hdr == u16 at the length slot):")
            for lay in LAYOUTS.get(c.code, ()):
                k = vc.fit[lay.name]
                known = " (pinned shape of this version)" if v in lay.versions else ""
                L.append(f"  {lay.name} hdr={lay.hdr} len@{lay.len_off} "
                         f"n={k} of={vc.n} {_pct(k, vc.n)}{known}")
            L.append(f"  winner: {vc.winner.name if vc.winner else 'none'}")
        L.append("open search, best length slots (len@ / hdr=):")
        for len_off, hdr, k in vc.search[:5]:
            L.append(f"  len@{len_off} hdr={hdr} n={k} {_pct(k, vc.n)}")
        L.append("header-byte cardinality:")
        for off, d, k in vc.card:
            tag = "constant" if d == 1 else "varies"
            line = f"  @{off} distinct={d} n={k} {tag}"
            if off in vc.values:
                vals = " ".join(f"val=0x{x:02X}:n={m}"
                                for x, m in sorted(vc.values[off].items()))
                line += f"  {vals}"
            L.append(line)
        if vc.winner is not None:
            L.append(f"channel-type byte (@{vc.winner.ct_off}, {vc.winner.name}):")
            for ct, k in sorted(vc.channels.items()):
                L.append(f"  ct=0x{ct:02X} n={k}")
        else:
            L.append("channel-type byte: not reported (no layout fits)")

        if c.oracle_join is not None:
            L.append(f"oracle join (GSMTAP LTE RRC frames n={c.oracle_frames}):")
            for (ct, st), k in sorted(c.oracle_join.get(v, Counter()).items()):
                name = GSMTAP_LTE_RRC_SUBTYPES.get(st, "ambiguous" if st == -1 else "other")
                L.append(f"  ct=0x{ct:02X} st={st if -1 <= st <= 9 else -1} {name} n={k}")
            L.append(f"  unmatched n={c.oracle_unmatched.get(v, 0)}")

        if c.tshark is not None and v in c.tshark:
            L.append("tshark (stock lte-rrc, per channel byte x dissector):")
            for ct, chans in c.tshark[v].items():
                for ch, s in chans.items():
                    names = " ".join(f"{nm}:n={k}" for nm, k in s["names"].most_common(4))
                    L.append(f"  ct=0x{ct:02X} {ch} clean:n={s['clean']} "
                             f"malformed:n={s['malformed']}  {names}")
    if c.tshark_error:
        L.append(f"tshark: skipped ({c.tshark_error})")
    return L


def gated(lines: Iterable[str], id_values: set[int] | None = None) -> tuple[list[str], int]:
    """Apply :func:`gate_line`; return the printable lines and the count withheld."""
    out, withheld = [], 0
    for line in lines:
        if gate_line(line, id_values):
            out.append(line)
        else:
            withheld += 1
            out.append("  [line withheld by the identity gate]")
    return out, withheld


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args[:1] == ["oracles"]:
        try:
            from diaggrok import oracles
        except ImportError:
            print("diagcensus oracles: not included in this build of diaggrok",
                  file=sys.stderr)
            return 2
        return oracles.main(args[1:])
    ap = argparse.ArgumentParser(
        prog="diagcensus",
        epilog="diagcensus oracles status|setup: show or set up the "
               "black-box oracles (see diaggrok.oracles).",
        description="Identity-free counts over one DIAG log code, for pinning "
                    "an unknown wire version without sharing the capture.")
    ap.add_argument("capture", help="flat-DLF / HDLC / QMDL2 capture, optionally .zst/.gz")
    ap.add_argument("--code", required=True, type=lambda s: int(s, 0),
                    help="DIAG log code, e.g. 0xB0C0")
    ap.add_argument("--version", action="append", type=lambda s: int(s, 0),
                    help="only this wire version byte (repeatable); default all")
    ap.add_argument("--oracle-pcap", help="black-box oracle GSMTAP pcap of the same capture")
    ap.add_argument("--tshark", action="store_true",
                    help="dissect each channel's PDUs with stock tshark lte-rrc")
    ap.add_argument("--self-check", action="store_true",
                    help="also withhold any line holding a number equal to an "
                         "identity-field value in the capture")
    ns = ap.parse_args(args)

    c = census(ns.capture, ns.code, ns.version, ns.oracle_pcap, ns.tshark)
    ids = None
    if ns.self_check:
        ids = set()
        for vc in c.versions.values():
            ids |= vc.id_values
    lines, withheld = gated(render(c), ids)
    for line in lines:
        print(line)
    print(f"# identity gate: {withheld} line(s) withheld"
          if withheld else "# identity gate: clean")
    return 3 if withheld else 0


if __name__ == "__main__":
    raise SystemExit(main())
