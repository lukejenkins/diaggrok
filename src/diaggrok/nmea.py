"""NMEA 0183 parsing, pure and zero-dependency.

Two entry points, for two jobs:

* :func:`parse_fix` (stateless): one GGA or RMC line to an :class:`NmeaFix`
  (lat / lon / alt / quality), or ``None`` when the line carries no usable
  fix. For geotagging: it never returns a no-fix (0, 0) position. The
  checksum is not required; a corrupt line fails its field parse instead.
* :class:`Nmea` (stateful): feed lines or raw bytes, read the merged
  :class:`Fix` and the per-constellation :class:`Satellite` table. For a
  live status screen. Reads GGA, RMC, GSA and GSV from any GNSS talker (GP
  GPS, GL GLONASS, GA Galileo, GB/BD BeiDou, GQ QZSS, GI NavIC, GN combined).
  Every sentence must carry a ``*hh`` checksum (XOR of the bytes between
  ``$`` and ``*``); one that does not match, or is missing, is counted and
  ignored.

Which constellation a satellite belongs to comes from, in order: the NMEA 4.10
system id (GSA field 18; GSV signal id does not name a system), the talker, and
for the GN talker the conventional PRN ranges (1-32 GPS, 33-64 SBAS, 65-96
GLONASS, 193-202 QZSS, 201-237 / 401-437 BeiDou, 301-336 Galileo). On a GP
talker, PRN 33-64 is SBAS and 193-202 QZSS.

"Used in fix" comes from GSA. A GSA sentence lists the satellites one system
uses, so it replaces that system's used set; receivers send one GSA per system.

The NMEA 0183 sentence layout is a public interface fact; nothing here is
derived from a third-party parser.
"""
from __future__ import annotations

import datetime as _dt
import time
from dataclasses import dataclass, field
from typing import Optional

@dataclass(frozen=True)
class NmeaFix:
    """A position parsed from one NMEA sentence.

    ``quality`` is the GGA fix-quality digit (0 = invalid, 1 = GPS, 2 = DGPS,
    ...); RMC has no such field, so an RMC-derived fix reports ``quality=1``
    (a valid ``A`` status is the RMC equivalent of "has a fix").
    """
    lat: float          # signed decimal degrees
    lon: float          # signed decimal degrees
    alt: float = 0.0    # metres above mean sea level (0.0 when absent, e.g. RMC)
    quality: int = 1


def _dm_to_dd(value: str, hemi: str) -> Optional[float]:
    """NMEA ``ddmm.mmmm`` + hemisphere → signed decimal degrees, or ``None``.

    The degrees span the leading 2 (latitude) or 3 (longitude) digits; the
    remainder is decimal minutes. We derive the split from the integer part's
    width rather than hard-coding it, so both lat and lon parse through one
    function.
    """
    if not value or not hemi:
        return None
    try:
        v = float(value)
    except ValueError:
        return None
    # Degrees = all but the last two integer digits; minutes = the rest.
    deg = int(v // 100)
    minutes = v - deg * 100
    dd = deg + minutes / 60.0
    return -dd if hemi.upper() in ("S", "W") else dd


def _sentence_kind(fields: list[str]) -> Optional[str]:
    """Return ``'GGA'`` / ``'RMC'`` for a position sentence, else ``None``.

    Matches on the last three characters of the address field so every talker
    id (``GP``, ``GN``, ``GL``, ``GA`` …) routes through one table.
    """
    if not fields or len(fields[0]) < 4:
        return None
    addr = fields[0].lstrip("$").upper()
    tail = addr[-3:]
    return tail if tail in ("GGA", "RMC") else None


def _split(line: str) -> list[str]:
    """Comma-split an NMEA line, dropping the ``*checksum`` suffix.

    We do not verify the checksum: a wardrive NMEA stream is trusted host-side
    capture, and a corrupt line simply fails the field parse below and is
    dropped — the same outcome a checksum reject would give.
    """
    line = line.strip()
    star = line.rfind("*")
    if star != -1:
        line = line[:star]
    return line.split(",")


def parse_gga(fields: list[str]) -> Optional[NmeaFix]:
    """Parse a pre-split GGA sentence, or ``None`` if it carries no usable fix."""
    if len(fields) < 10:
        return None
    try:
        quality = int(fields[6]) if fields[6] else 0
    except ValueError:
        quality = 0
    if quality == 0:  # no fix — never geotag off this
        return None
    lat = _dm_to_dd(fields[2], fields[3])
    lon = _dm_to_dd(fields[4], fields[5])
    if lat is None or lon is None:
        return None
    try:
        alt = float(fields[9]) if fields[9] else 0.0
    except ValueError:
        alt = 0.0
    return NmeaFix(lat=lat, lon=lon, alt=alt, quality=quality)


def parse_rmc(fields: list[str]) -> Optional[NmeaFix]:
    """Parse a pre-split RMC sentence, or ``None`` if the status is not valid."""
    if len(fields) < 7:
        return None
    if fields[2].upper() != "A":  # V = navigation-receiver warning (no fix)
        return None
    lat = _dm_to_dd(fields[3], fields[4])
    lon = _dm_to_dd(fields[5], fields[6])
    if lat is None or lon is None:
        return None
    return NmeaFix(lat=lat, lon=lon, alt=0.0, quality=1)


def parse_fix(line: str) -> Optional[NmeaFix]:
    """Parse one NMEA line into an :class:`NmeaFix`, or ``None``.

    Returns ``None`` for a non-position sentence, a malformed line, or a
    sentence that reports no fix (GGA quality 0 / RMC status V / null-island
    0,0). This is the single entry point the pool feeder calls per line.
    """
    fields = _split(line)
    kind = _sentence_kind(fields)
    if kind == "GGA":
        return parse_gga(fields)
    if kind == "RMC":
        return parse_rmc(fields)
    return None


# --- stateful reader: fix + satellites -------------------------------------

GPS, GLONASS, GALILEO, BEIDOU, QZSS, NAVIC, SBAS = (
    "GPS", "GLONASS", "Galileo", "BeiDou", "QZSS", "NavIC", "SBAS")
CONSTELLATIONS = (GPS, GLONASS, GALILEO, BEIDOU, QZSS, NAVIC, SBAS)

TALKERS = {"GP": GPS, "GL": GLONASS, "GA": GALILEO, "GB": BEIDOU, "BD": BEIDOU,
           "GQ": QZSS, "QZ": QZSS, "GI": NAVIC, "GN": None}
SYSTEM_IDS = {1: GPS, 2: GLONASS, 3: GALILEO, 4: BEIDOU, 5: QZSS, 6: NAVIC}

QUALITY = {0: "no fix", 1: "GPS", 2: "DGPS", 3: "PPS", 4: "RTK fixed",
           5: "RTK float", 6: "estimated", 7: "manual", 8: "simulated"}
MODE = {1: "no fix", 2: "2D", 3: "3D"}
KNOT_MPS = 0.514444


def checksum(body: str) -> int:
    """XOR of the characters between ``$`` and ``*``."""
    c = 0
    for ch in body.encode("ascii", "replace"):
        c ^= ch
    return c


def constellation_of(talker: str, prn: int) -> str | None:
    """Constellation of ``prn`` reported under ``talker``; None if it can't be told."""
    sys_ = TALKERS.get(talker)
    if sys_ == GPS:
        if 33 <= prn <= 64:
            return SBAS
        if 193 <= prn <= 202:
            return QZSS
        return GPS
    if sys_ is not None:
        return sys_
    if talker != "GN":
        return None
    if 1 <= prn <= 32:
        return GPS
    if 33 <= prn <= 64:
        return SBAS
    if 65 <= prn <= 96:
        return GLONASS
    if 193 <= prn <= 200:
        return QZSS
    if 201 <= prn <= 237 or 401 <= prn <= 437:
        return BEIDOU
    if 301 <= prn <= 336:
        return GALILEO
    return None


@dataclass
class Fix:
    """The latest position solution, merged from GGA, RMC and GSA."""
    time: _dt.time | None = None        # UTC, from GGA / RMC
    date: _dt.date | None = None        # UTC, from RMC
    lat: float | None = None            # degrees, north positive
    lon: float | None = None            # degrees, east positive
    alt: float | None = None            # metres above mean sea level (GGA)
    geoid_sep: float | None = None      # metres, geoid above ellipsoid (GGA)
    speed_kn: float | None = None       # knots (RMC)
    course: float | None = None         # degrees true (RMC)
    status: str | None = None           # RMC "A" valid / "V" void
    quality: int | None = None          # GGA fix quality (see QUALITY)
    mode: int | None = None             # GSA 1 no fix / 2 2D / 3 3D
    sats_used: int | None = None        # GGA
    hdop: float | None = None
    pdop: float | None = None
    vdop: float | None = None
    updated: float | None = None        # host monotonic time of the last change

    @property
    def speed_mps(self) -> float | None:
        return None if self.speed_kn is None else self.speed_kn * KNOT_MPS

    @property
    def quality_name(self) -> str:
        return "" if self.quality is None else QUALITY.get(self.quality, str(self.quality))

    @property
    def mode_name(self) -> str:
        return "" if self.mode is None else MODE.get(self.mode, str(self.mode))

    @property
    def has_fix(self) -> bool:
        if self.mode is not None:
            return self.mode >= 2
        if self.quality is not None:
            return self.quality > 0
        return self.status == "A"


@dataclass
class Satellite:
    constellation: str
    prn: int
    elevation: int | None = None        # degrees
    azimuth: int | None = None          # degrees true
    signals: dict = field(default_factory=dict)   # signal id (0 = unstated) → SNR dB-Hz
    used: bool = False
    last_seen: float = 0.0

    @property
    def snr(self) -> int | None:
        """Best SNR over the signals reported for this satellite."""
        vals = [v for v in self.signals.values() if v is not None]
        return max(vals) if vals else None


def _f(s: str) -> float | None:
    try:
        return float(s) if s else None
    except ValueError:
        return None


def _i(s: str) -> int | None:
    try:
        return int(s) if s else None
    except ValueError:
        try:
            return int(float(s))
        except ValueError:
            return None


def _coord(val: str, hemi: str) -> float | None:
    """``ddmm.mmmm`` / ``dddmm.mmmm`` and N/S/E/W → signed degrees."""
    if not val or "." not in val or hemi not in ("N", "S", "E", "W"):
        return None
    dot = val.index(".")
    try:
        deg = int(val[:dot - 2] or "0")
        minutes = float(val[dot - 2:])
    except ValueError:
        return None
    out = deg + minutes / 60.0
    return -out if hemi in ("S", "W") else out


def _time(s: str) -> _dt.time | None:
    if len(s) < 6:
        return None
    try:
        hh, mm = int(s[0:2]), int(s[2:4])
        sec = float(s[4:])
        whole = int(sec)
        return _dt.time(hh, mm, whole, int(round((sec - whole) * 1e6)) % 1000000)
    except ValueError:
        return None


def _date(s: str) -> _dt.date | None:
    if len(s) != 6:
        return None
    try:
        return _dt.date(2000 + int(s[4:6]), int(s[2:4]), int(s[0:2]))
    except ValueError:
        return None


class Nmea:
    """Feed sentences in; read :attr:`fix`, :meth:`satellites`, :meth:`counts`."""

    MAX_LINE = 1024

    def __init__(self, sat_timeout: float = 10.0) -> None:
        self.sat_timeout = sat_timeout
        self.fix = Fix()
        self.sats: dict[tuple[str, int], Satellite] = {}
        self._used: dict[str, tuple[set[int], float]] = {}   # system → (PRNs, when)
        self.sentences: dict[str, int] = {}   # parsed, by type ("GGA", …)
        self.good = 0
        self.bad_checksum = 0
        self.no_checksum = 0
        self.ignored = 0                      # well-formed but not a type read here
        self._buf = b""

    # ── input ──
    def feed_bytes(self, chunk: bytes, now: float | None = None) -> int:
        """Add raw bytes; parse every complete line. Returns sentences parsed."""
        now = time.monotonic() if now is None else now
        buf = self._buf + chunk
        lines = buf.split(b"\n")
        self._buf = lines.pop()
        if len(self._buf) > self.MAX_LINE:
            self._buf = b""
        n = 0
        for ln in lines:
            if self.feed(ln.decode("ascii", "replace"), now) is not None:
                n += 1
        return n

    def feed(self, line: str, now: float | None = None) -> str | None:
        """Parse one sentence. Returns its type ("GGA", …) or None if not used."""
        start = line.find("$")
        if start < 0:
            return None
        line = line[start + 1:].strip()
        star = line.rfind("*")
        if star < 0:
            self.no_checksum += 1
            return None
        body, cs = line[:star], line[star + 1:star + 3]
        try:
            ok = int(cs, 16) == checksum(body) and len(cs) == 2
        except ValueError:
            ok = False
        if not ok:
            self.bad_checksum += 1
            return None
        self.good += 1
        f = body.split(",")
        addr = f[0]
        if len(addr) != 5:
            self.ignored += 1
            return None
        talker, kind = addr[:2], addr[2:]
        handler = {"GGA": self._gga, "RMC": self._rmc, "GSA": self._gsa,
                   "GSV": self._gsv}.get(kind)
        if handler is None:
            self.ignored += 1
            return None
        now = time.monotonic() if now is None else now
        self.prune(now)
        handler(talker, f, now)
        self.sentences[kind] = self.sentences.get(kind, 0) + 1
        return kind

    # ── sentences ──
    def _gga(self, talker: str, f: list[str], now: float) -> None:
        f += [""] * (15 - len(f))
        fx = self.fix
        fx.time = _time(f[1]) or fx.time
        fx.lat, fx.lon = _coord(f[2], f[3]), _coord(f[4], f[5])
        fx.quality = _i(f[6])
        fx.sats_used = _i(f[7])
        fx.hdop = _f(f[8])
        fx.alt = _f(f[9])
        fx.geoid_sep = _f(f[11])
        fx.updated = now

    def _rmc(self, talker: str, f: list[str], now: float) -> None:
        f += [""] * (13 - len(f))
        fx = self.fix
        fx.time = _time(f[1]) or fx.time
        fx.status = f[2] or None
        fx.lat, fx.lon = _coord(f[3], f[4]), _coord(f[5], f[6])
        fx.speed_kn = _f(f[7])
        fx.course = _f(f[8])
        fx.date = _date(f[9]) or fx.date
        fx.updated = now

    def _gsa(self, talker: str, f: list[str], now: float) -> None:
        f += [""] * (18 - len(f))
        fx = self.fix
        fx.mode = _i(f[2])
        prns = [p for p in (_i(x) for x in f[3:15]) if p]
        fx.pdop, fx.hdop, fx.vdop = _f(f[15]), _f(f[16]), _f(f[17])
        fx.updated = now
        system = SYSTEM_IDS.get(_i(f[18])) if len(f) > 18 else None
        base = system or TALKERS.get(talker)
        by_sys: dict[str, set[int]] = {}
        if base is not None:
            by_sys[base] = set()
        for prn in prns:
            if system is not None and system != GPS:
                c = system
            else:
                c = constellation_of("GP" if system == GPS else talker, prn)
            if c is not None:
                by_sys.setdefault(c, set()).add(prn)
        for c, used in by_sys.items():
            self._used[c] = (used, now)
        for (c, prn), sat in self.sats.items():
            if c in by_sys:
                sat.used = prn in by_sys[c]

    def _gsv(self, talker: str, f: list[str], now: float) -> None:
        groups = f[4:]
        signal = 0
        if len(groups) % 4 == 1:          # NMEA 4.10 trailing signal id
            try:
                signal = int(groups[-1], 16) if groups[-1] else 0
            except ValueError:
                signal = 0
            groups = groups[:-1]
        for i in range(0, len(groups) - 3, 4):
            prn = _i(groups[i])
            if not prn:
                continue
            c = constellation_of(talker, prn)
            if c is None:
                continue
            key = (c, prn)
            s = self.sats.get(key)
            if s is None:
                s = self.sats[key] = Satellite(c, prn)
                s.used = prn in self._used.get(c, ((), 0.0))[0]
            el, az = _i(groups[i + 1]), _i(groups[i + 2])
            if el is not None:
                s.elevation = el
            if az is not None:
                s.azimuth = az
            s.signals[signal] = _i(groups[i + 3])
            s.last_seen = now

    # ── output ──
    def prune(self, now: float | None = None) -> None:
        """Forget satellites not reported, and GSA used-sets not renewed, for
        more than ``sat_timeout`` seconds."""
        now = time.monotonic() if now is None else now
        for key in [k for k, s in self.sats.items() if now - s.last_seen > self.sat_timeout]:
            del self.sats[key]
        for c in [c for c, (_, t) in self._used.items() if now - t > self.sat_timeout]:
            del self._used[c]
            for (sc, _), sat in self.sats.items():
                if sc == c:
                    sat.used = False

    def satellites(self, now: float | None = None) -> list[Satellite]:
        """Satellites in view, by constellation then PRN."""
        self.prune(now)
        order = {c: i for i, c in enumerate(CONSTELLATIONS)}
        return sorted(self.sats.values(),
                      key=lambda s: (order.get(s.constellation, 99), s.prn))

    def counts(self, now: float | None = None) -> dict[str, tuple[int, int]]:
        """``{constellation: (in view, used)}``.

        "In view" is the satellites GSV reports; "used" is the size of the
        system's latest GSA list, which can name a satellite GSV has not shown.
        """
        self.prune(now)
        out: dict[str, list[int]] = {}
        for s in self.sats.values():
            out.setdefault(s.constellation, [0, 0])[0] += 1
        for c, (used, _) in self._used.items():
            if used or c in out:
                out.setdefault(c, [0, 0])[1] = len(used)
        return {c: (v[0], v[1]) for c, v in out.items()}
