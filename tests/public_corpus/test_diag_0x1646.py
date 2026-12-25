"""Public zero-PII fixture for 0x1646 (TCXO-manager RGS retrievals).

Tier-1 (public_corpus.risk_tiers.RISK_TIER[0x1646] == 1): some slot bytes have
no established meaning, so this frame is built entirely from fabricated values
via public_corpus.support.synthetic -- no bytes are copied from any capture,
private test, or real DIAG log.

Targets the v=3, subtype-1 (449 B) path: a 9-byte header (version, subtype,
u16 counter, slot count, u32 uptime ms) and ten 44-byte slots.
"""
from public_corpus.support.synthetic import diag_frame, pack
from diaggrok.parsers.diag_0x1646 import parse_0x1646

_COUNTER = 42
_UPTIME_MS = 100_000


def _slot(i: int) -> bytes:
    slot = (
        pack('<I', 90_000 + 1000 * i)   # timestamp, ms
        + pack('<i', 31_000 + i)        # crystal temperature, 0.001 degC
        + pack('<i', -0x80000000)       # PMIC temperature: none
        + pack('<I', 512 + i)           # uncertainty
        + pack('<I', 0)
        + pack('<iii', -100, -101, -100 - i)  # WWAN curve, second curve, rot
        + pack('<i', -i)                # rot_change
        + bytes([13, 11, 1, 0, 3, 1])   # system, VCO type, uncertainty type, from-curve flag, curve states
        + pack('<bB', -1, 1)            # AS id: none, client retrieval
    )
    assert len(slot) == 44
    return slot


def _synthetic_1646() -> bytes:
    header = pack('<B', 1) + pack('<H', _COUNTER) + pack('<B', 10) + pack('<I', _UPTIME_MS)
    frame = diag_frame(0x1646, 3, header + b''.join(_slot(i) for i in range(10)))
    assert len(frame) == 449
    return frame


def test_1646_decodes_synthetic_frame():
    rec = parse_0x1646(1000, _synthetic_1646())
    assert rec is not None
    assert (rec.version, rec.subtype, rec.record_counter) == (3, 1, _COUNTER)
    assert (rec.slot_count, rec.timestamp_ms) == (10, _UPTIME_MS)
    assert (rec.header_size, rec.slot_stride, rec.trailing_bytes) == (9, 44, 0)
    assert len(rec.slots) == 10
    last = rec.slots[9]
    assert last.timestamp == 99_000
    assert last.xo_temp_mdegc == 31_009
    assert last.pmic_temp_mdegc is None
    assert last.rot_uncertainty == 521
    assert (last.wwan_curve_rot, last.curve_2_rot, last.rot) == (-100, -101, -109)
    assert (last.rot_from_curve, last.wwan_curve_state, last.curve_2_state) == (0, 3, 1)
    assert last.rot_change == -9
    assert (last.system, last.vco_type, last.uncertainty_type) == (13, 11, 1)
    assert (last.as_id, last.retrieval_api_name) == (-1, 'client')
