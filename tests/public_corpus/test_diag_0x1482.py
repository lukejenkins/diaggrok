"""Public zero-PII fixture for 0x1482 (PDSM position report callback).

Tier 1 (synthetic-only): the record is a position report, so this frame is
built entirely from fabricated values via public_corpus.support.synthetic --
no bytes are copied from any capture, private test, or real DIAG log.

Targets the 107-byte and 115-byte layouts documented at the top of
diaggrok.parsers.diag_0x1482.
"""
import pytest

from public_corpus.support.synthetic import pack
from diaggrok.parsers.diag_0x1482 import parse_0x1482

# Fabricated values (not from any real capture).
_CLIENT_ID = 3491
_LAT_DEG = 12.345
_LON_DEG = -67.89
_ALT_M = 123
_WEEK = 2400
_TOW_MS = 345_678_000
_LEAP_S = 18
_DOPS_X10 = (9, 15, 12)            # H, P, V: 0.9^2 + 1.2^2 = 1.5^2
_TGDOP_X10 = (8, 17)               # T, G: 1.5^2 + 0.8^2 = 1.7^2


def _synthetic_1482(size: int) -> bytes:
    """Build a 107-byte or 115-byte record in field order."""
    out = pack('<BIiiI', 0, _CLIENT_ID, round(_LAT_DEG * 2**25 / 180),
               round(_LON_DEG * 2**25 / 180), _WEEK * 604_800 + _TOW_MS // 1000)
    out += pack('<BBBB', 0, 5, 5, 0x3F)            # uncertainty codes, mask
    out += pack('<hHH', _ALT_M, 256, 40)           # altitude, 90 deg, 10 m/s
    out += pack('<BBBBBBBB', 0, 0, 5, 2, 0, 0, 39, _LEAP_S)
    out += pack('<iiHH', round(_LAT_DEG * 2**32 / 180),
                round(_LON_DEG * 2**31 / 180), 4, 3)
    out += pack('<iiIHB', 1000, -20, _TOW_MS, _WEEK, 0)
    out += pack('<II', 30, 25) + pack('<III', *_DOPS_X10)
    if size == 115:
        out += pack('<II', *_TGDOP_X10)
    # Week 2400 + 345,678 s, less 18 leap seconds.
    out += pack('<BBHI', 0, 1, 0, 8_01_2026) + bytes(17)
    assert len(out) == size
    return out


@pytest.mark.parametrize('size', [107, 115])
def test_1482_decodes_synthetic_frame(size):
    rec = parse_0x1482(1000, _synthetic_1482(size))
    assert rec is not None
    d = rec.to_dict()
    assert (rec.version, rec.client_id) == (0, _CLIENT_ID)
    assert d['lat_deg'] == pytest.approx(_LAT_DEG, abs=1e-7)
    assert d['lon_deg'] == pytest.approx(_LON_DEG, abs=1e-7)
    assert d['altitude_hae_m'] == _ALT_M
    assert (d['gps_week'], d['gps_tow_ms']) == (_WEEK, _TOW_MS)
    assert d['gps_time_consistent'] is True
    assert d['utc_time_iso'] == '2026-01-08T00:01:00.00Z'
    assert (d['heading_deg'], d['velocity_hor_mps'], d['speed_hor_mps']) == (90.0, 10.0, 10.0)
    assert (d['hdop'], d['pdop'], d['vdop']) == (0.9, 1.5, 1.2)
    assert (d['tdop'], d['gdop']) == ((0.8, 1.7) if size == 115 else (None, None))
    assert rec.payload_size == size


def test_1482_other_sizes_are_refused():
    assert parse_0x1482(1000, _synthetic_1482(115)[:-1]) is None
    assert parse_0x1482(1000, _synthetic_1482(107)[:-1]) is None
