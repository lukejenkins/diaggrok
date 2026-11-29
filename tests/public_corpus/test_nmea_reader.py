"""diaggrok.nmea reader (synthetic sentences only): checksums, the fix, the satellite table, constellation counts."""
from __future__ import annotations

import datetime as dt

import pytest

from diaggrok import nmea
from diaggrok.nmea import BEIDOU, GALILEO, GLONASS, GPS, QZSS, SBAS, Nmea


def s(body: str) -> str:
    """A sentence with its checksum (synthetic positions only)."""
    c = 0
    for ch in body.encode():
        c ^= ch
    return f"${body}*{c:02X}"


GGA = s("GPGGA,123519.50,0030.00,N,00045.00,E,1,08,0.9,545.4,M,46.9,M,,")
RMC = s("GNRMC,123519.50,A,0030.00,N,00045.00,E,022.4,084.4,050126,,,A")


def test_checksum_against_a_known_sentence():
    # a fixed synthetic sentence and its checksum (XOR of the bytes between
    # "$" and "*"), pinned so a change to checksum() cannot go unnoticed
    assert nmea.checksum("GPGGA,123519,0100.00,N,00200.00,E,1,08,0.9,545.4,M,46.9,M,,") == 0x46


def test_bad_and_missing_checksums_are_counted():
    n = Nmea()
    assert n.feed(GGA[:-2] + "00", now=1.0) is None
    assert n.feed("$GPGGA,123519,,,,,0,00,,,M,,M,,", now=1.0) is None
    assert n.feed("$GPGGA,1*Z1", now=1.0) is None
    assert n.bad_checksum == 2 and n.no_checksum == 1 and n.good == 0
    assert n.fix.lat is None
    assert n.feed(s("GPZDA,123519,05,01,2026,00,00"), now=1.0) is None
    assert n.ignored == 1 and n.good == 1


def test_gga_rmc_fix():
    n = Nmea()
    assert n.feed(GGA, now=5.0) == "GGA"
    assert n.feed(RMC, now=5.0) == "RMC"
    f = n.fix
    assert f.lat == pytest.approx(0.5) and f.lon == pytest.approx(0.75)
    assert f.alt == pytest.approx(545.4) and f.geoid_sep == pytest.approx(46.9)
    assert f.quality == 1 and f.quality_name == "GPS"
    assert f.sats_used == 8 and f.hdop == pytest.approx(0.9)
    assert f.time == dt.time(12, 35, 19, 500000)
    assert f.date == dt.date(2026, 1, 5)
    assert f.status == "A" and f.has_fix
    assert f.speed_kn == pytest.approx(22.4)
    assert f.speed_mps == pytest.approx(22.4 * 0.514444)
    assert f.course == pytest.approx(84.4)
    assert f.updated == 5.0
    assert n.sentences == {"GGA": 1, "RMC": 1}


def test_south_west_and_no_fix():
    n = Nmea()
    n.feed(s("GNGGA,000001.00,1230.50,S,04515.25,W,2,05,1.5,10.0,M,,M,,"), now=1.0)
    assert n.fix.lat == pytest.approx(-(12 + 30.5 / 60))
    assert n.fix.lon == pytest.approx(-(45 + 15.25 / 60))
    assert n.fix.quality_name == "DGPS"
    n.feed(s("GNGGA,000002.00,,,,,0,00,99.9,,,,,,"), now=2.0)
    n.feed(s("GNRMC,000002.00,V,,,,,,,050126,,,N"), now=2.0)
    assert n.fix.lat is None and n.fix.lon is None and n.fix.alt is None
    assert n.fix.status == "V" and not n.fix.has_fix


def gsv(talker, total, num, inview, sats, signal=None):
    fields = [f"{talker}GSV", str(total), str(num), str(inview)]
    for prn, el, az, snr in sats:
        fields += [f"{prn:02d}", "" if el is None else str(el),
                   "" if az is None else str(az), "" if snr is None else str(snr)]
    if signal is not None:
        fields.append(signal)
    return s(",".join(fields))


def test_gsv_gsa_satellite_table():
    n = Nmea()
    n.feed(gsv("GP", 2, 1, 5, [(3, 45, 120, 40), (7, 10, 300, None),
                               (12, 80, 10, 35), (46, 30, 200, 33)]), now=10.0)
    n.feed(gsv("GP", 2, 2, 5, [(193, 60, 170, 38)]), now=10.0)
    n.feed(gsv("GL", 1, 1, 2, [(70, 20, 50, 30), (81, 5, 90, None)]), now=10.0)
    n.feed(gsv("GA", 1, 1, 1, [(11, 33, 33, 31)], signal="7"), now=10.0)
    n.feed(gsv("GB", 1, 1, 1, [(23, 50, 250, 29)]), now=10.0)
    # one GSA per system, NMEA 4.10 system id at the end
    n.feed(s("GNGSA,A,3,03,12,,,,,,,,,,,1.8,0.9,1.5,1"), now=10.0)
    n.feed(s("GNGSA,A,3,70,,,,,,,,,,,,1.8,0.9,1.5,2"), now=10.0)
    n.feed(s("GNGSA,A,3,11,,,,,,,,,,,,1.8,0.9,1.5,3"), now=10.0)
    f = n.fix
    assert f.mode == 3 and f.mode_name == "3D"
    assert (f.pdop, f.hdop, f.vdop) == (1.8, 0.9, 1.5)

    sats = {(x.constellation, x.prn): x for x in n.satellites(now=10.0)}
    assert set(sats) == {(GPS, 3), (GPS, 7), (GPS, 12), (SBAS, 46), (QZSS, 193),
                         (GLONASS, 70), (GLONASS, 81), (GALILEO, 11), (BEIDOU, 23)}
    g3 = sats[(GPS, 3)]
    assert (g3.elevation, g3.azimuth, g3.snr, g3.used) == (45, 120, 40, True)
    assert sats[(GPS, 7)].snr is None and not sats[(GPS, 7)].used
    assert sats[(GALILEO, 11)].used and sats[(GALILEO, 11)].signals == {7: 31}
    assert not sats[(BEIDOU, 23)].used
    order = [(x.constellation, x.prn) for x in n.satellites(now=10.0)]
    assert order[0] == (GPS, 3) and order.index((GLONASS, 70)) < order.index((GALILEO, 11))

    counts = n.counts(now=10.0)
    assert counts[GPS] == (3, 2)
    assert counts[GLONASS] == (2, 1)
    assert counts[GALILEO] == (1, 1)
    assert counts[BEIDOU] == (1, 0)
    assert counts[SBAS] == (1, 0) and counts[QZSS] == (1, 0)


def test_gsa_replaces_only_its_own_system():
    n = Nmea()
    n.feed(gsv("GP", 1, 1, 2, [(1, 10, 10, 30), (2, 20, 20, 30)]), now=1.0)
    n.feed(gsv("GL", 1, 1, 1, [(66, 10, 10, 30)]), now=1.0)
    n.feed(s("GPGSA,A,3,01,02,,,,,,,,,,,2.0,1.0,1.7"), now=1.0)
    n.feed(s("GLGSA,A,3,66,,,,,,,,,,,,2.0,1.0,1.7"), now=1.0)
    n.feed(s("GPGSA,A,3,02,,,,,,,,,,,,2.0,1.0,1.7"), now=2.0)
    used = {(x.constellation, x.prn): x.used for x in n.satellites(now=2.0)}
    assert used == {(GPS, 1): False, (GPS, 2): True, (GLONASS, 66): True}


def test_gn_talker_uses_prn_ranges():
    n = Nmea()
    n.feed(gsv("GN", 1, 1, 4, [(5, 1, 1, 20), (40, 1, 1, 20), (75, 1, 1, 20), (305, 1, 1, 20)]),
           now=1.0)
    # legacy GNGSA without a system id: PRNs sorted into systems by range
    n.feed(s("GNGSA,A,2,05,75,,,,,,,,,,,3.0,2.0,2.2"), now=1.0)
    by = {(x.constellation, x.prn): x.used for x in n.satellites(now=1.0)}
    assert by == {(GPS, 5): True, (SBAS, 40): False, (GLONASS, 75): True, (GALILEO, 305): False}
    assert n.fix.mode_name == "2D"
    assert nmea.constellation_of("GN", 500) is None
    assert nmea.constellation_of("BD", 3) == BEIDOU


def test_satellites_expire():
    n = Nmea(sat_timeout=5.0)
    n.feed(gsv("GP", 1, 1, 1, [(9, 10, 10, 30)]), now=100.0)
    n.feed(s("GPGSA,A,3,09,,,,,,,,,,,,2.0,1.0,1.7"), now=100.0)
    n.feed(gsv("GL", 1, 1, 1, [(80, 10, 10, 30)]), now=104.0)
    assert {x.prn for x in n.satellites(now=104.0)} == {9, 80}
    assert {x.prn for x in n.satellites(now=106.0)} == {80}
    assert GPS not in n.counts(now=106.0)
    n.feed(gsv("GP", 1, 1, 1, [(9, 10, 10, 30)]), now=106.0)
    # the GPS used-set expired too, so the returning satellite is not "used"
    assert not n.satellites(now=106.0)[0].used


def test_feed_bytes_assembles_lines_across_chunks():
    n = Nmea()
    data = (GGA + "\r\n" + "garbage\r\n" + RMC + "\r\n").encode()
    parsed = 0
    for i in range(0, len(data), 7):
        parsed += n.feed_bytes(data[i:i + 7], now=1.0)
    assert parsed == 2 and n.good == 2
    assert n.fix.date == dt.date(2026, 1, 5)
    assert n.feed_bytes(b"$GPGGA,unterminated", now=1.0) == 0
    assert n.feed_bytes(b"x" * 5000, now=1.0) == 0      # runaway line dropped
    assert n._buf == b""


def test_junk_before_dollar_is_skipped():
    n = Nmea()
    assert n.feed("OK\x00" + GGA, now=1.0) == "GGA"


def test_stateless_parse_fix_agrees_with_the_reader():
    # One module, two entry points: they must read the same position.
    n = Nmea()
    n.feed(GGA, now=1.0)
    f = nmea.parse_fix(GGA)
    assert f is not None
    assert (f.lat, f.lon, f.alt, f.quality) == pytest.approx(
        (n.fix.lat, n.fix.lon, n.fix.alt, n.fix.quality))
