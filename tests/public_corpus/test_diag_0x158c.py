"""Public zero-PII fixture for 0x158C (PMIC ADC conversion result).

Tier 1 (public_corpus.risk_tiers.RISK_TIER[0x158C] == 1): the frame is built
from made-up values via public_corpus.support.synthetic. No bytes are copied
from a capture, a private test, or a real DIAG log.

The record is a fixed 49 bytes: version @0 (gated to 0x01), sub_version @1,
adc_channel @5, the conversion result @9..@24, four calibration reference codes
@25..@40, flags @41 and cal_present @45.
"""
from public_corpus.support.synthetic import diag_frame, pack
from diaggrok.parsers.diag_0x158c import parse_0x158c

# Made-up reference codes near the converter's nominal ones.
_GND, _VDD, _V625, _V1250 = 24600, 43000, 30990, 37380
_CODE = 33800
_PERCENT = (_CODE - _GND) * 65535 // (_VDD - _GND)
_MICROVOLTS = _PERCENT * 1_800_000 // 65535


def _synthetic_158c(*, calibrated: bool) -> bytes:
    refs = (_GND, _VDD, _V625, _V1250) if calibrated else (0, 0, 0, 0)
    body = (
        pack('<B', 0x01) + bytes(3)                      # sub_version, zero
        + pack('<I', 8)                                  # adc_channel
        + pack('<iiII', 30000, _PERCENT, _MICROVOLTS, _CODE)
        + pack('<4I', *refs)
        + pack('<II', 1 if calibrated else 2, int(calibrated))
    )
    frame = diag_frame(0x158C, 0x01, body)
    assert len(frame) == 49
    return frame


def test_158c_decodes_a_calibrated_record():
    rec = parse_0x158c(1000, _synthetic_158c(calibrated=True))
    assert (rec.version, rec.sub_version, rec.adc_channel) == (1, 1, 8)
    assert (rec.physical, rec.percent) == (30000, _PERCENT)
    assert (rec.microvolts, rec.adc_code) == (_MICROVOLTS, _CODE)
    assert (rec.ref_gnd_code, rec.ref_vdd_code) == (_GND, _VDD)
    assert (rec.ref_625mv_code, rec.ref_1250mv_code) == (_V625, _V1250)
    assert (rec.flags, rec.cal_present) == (1, 1)


def test_158c_decodes_a_record_without_a_calibration_block():
    rec = parse_0x158c(1000, _synthetic_158c(calibrated=False))
    assert (rec.flags, rec.cal_present) == (2, 0)
    assert rec.ref_gnd_code == rec.ref_vdd_code == 0
