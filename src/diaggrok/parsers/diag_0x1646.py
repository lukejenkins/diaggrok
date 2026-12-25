"""TCXO-manager rotator (RGS) retrieval log parser (0x1646).

Each record is a batch of ten retrievals from the modem's TCXO manager: the
crystal temperature, the rotator value (the crystal's frequency error) handed
back to the caller, and which client asked. It is emitted whenever ten
retrievals have accumulated, with or without a GNSS session.

The code used to be labelled a GLONASS RF bandpass report. That reading is
refuted: the slot values equal the TCXO manager's own debug prints.

## Framing

```
+0  u8   version
+1  u8   subtype       selects the slot layout (1 or 2)
+2  u16  record_counter
+4  u8   slot_count    10 in every record seen
+5  u32  timestamp_ms  v3 only: uptime in ms when the record was written
then slot_count identical slots, to the last byte of the record
```

| version | subtype | header | slot | record |
|---------|---------|-------:|-----:|-------:|
| `0x01`  | 1       |  5 B   | 42 B |  425 B |
| `0x02`  | 1       |  5 B   | 44 B |  445 B |
| `0x02`  | 2       |  5 B   | 50 B |  505 B |
| `0x03`  | 1       |  9 B   | 44 B |  449 B |
| `0x03`  | 2       |  9 B   | 50 B |  509 B |

The v2 and v3 slots are the same; only the header differs. Parser versions up
to 7 read a 13-byte header, nine slots and a trailer that "contained a tenth
marker". That slot origin was wrong (by 4 bytes on v3, 8 on v2), which is
also why v2 appeared to have a shifted slot without a temperature.

## Slot

```
sub 1  sub 2
 +0     +0    u32  timestamp        v3: ms of uptime; v1/v2: whole seconds
 +4     +4    i32  xo_temp_mdegc    crystal temperature, 0.001 degC
 +8     +8    i32  pmic_temp_mdegc  PMIC temperature, 0.001 degC; 0x80000000 = none
 +12    +12   u32  rot_uncertainty  2^-10 ppm
 +16    +16   u32  raw_16           0, rarely 0xFFFFFFFF
 +20    +20   i32  wwan_curve_rot   WWAN calibration curve at xo_temp, 2^-10 ppm
 +24    +24   i32  curve_2_rot      second calibration curve at xo_temp, 2^-10 ppm
 -      +28   u32  raw_28           0, 5718 or 7168
 +28    +32   i32  rot              rotator returned to the caller, 2^-10 ppm
 +32    -     i32  rot_change       WWAN curve now minus at the last push
 -      +36   u32  raw_36           0
 -      +40   u32  raw_40           0
 +36    +44   u8   system           client system id (13 most often)
 +37    +45   u8   vco_type
 +38    +46   u8   uncertainty_type
 +39    +47   u8   rot_from_curve   1 = rot is wwan_curve_rot, no client
 +40    -     u8   wwan_curve_state 0, 1, 3, 4 or 5
 +41    -     u8   curve_2_state    same scale; both 1 = curves are equal
 -      +48   u8   raw_48           leftover bytes, any value
 -      +49   u8   raw_49           leftover bytes, any value
 +42    -     i8   as_id            subscription id, -1 = none (v2/v3)
 +43    -     u8   retrieval_api    0 direct, 1 client, 2 subscription (v2/v3)
```

## F3 grounding

Slots were joined to the TCXO manager's prints (``Temp``, ``Rot``, ``VCO
Type``, ``Uncertainty``, ``system``, ``AS_ID``) within 1.5 ms, on twelve
captures.

- v3 subtype 1: on every slot with ``retrieval_api`` 1 and a
  ``tcxomgr_get_client_rgs`` print beside it, all six printed values
  (temperature, ``rot``, ``vco_type``, ``uncertainty_type``, ``system``,
  ``as_id``) are equal: 10,860/10,860 slots over nine captures. Paired with a
  randomly chosen other slot, 38 match.
- v3 subtype 2, ``Retrieve RGS``: temperature 954/954 (580 distinct), ``rot``
  954/954 (467 distinct). ``rot_uncertainty`` equals the ``unc`` of ``Retrieve
  aging RGS`` on 954/954, though with only 6 distinct values.
- v1: the ``(Temp, Rot, VCO Type, Uncertainty, system)`` tuple of a print
  equals a slot on 286/290 slots of two captures (60 distinct pairs);
  temperature with a shuffled ``rot`` matches 16 times.
- v2, both subtypes: ``(Temp, Rot)`` equals a print on 180/180 slots;
  shuffled, 6.
- ``pmic_temp_mdegc`` equals ``temp_pmic`` of the ``update RGS`` print on
  177/183 slots, 13 distinct values.
- ``retrieval_api`` is 0, 1 or 2 according to which of the three functions
  printed the matching values.

## Calibration curves

The TCXO manager holds the crystal's frequency error as a function of
temperature, and each slot carries two such curves evaluated at the slot's
own temperature. The counts below are for v3 subtype 1 unless stated.

- The debug print ``freq_err / ft_uncertainty / temp / ... / state`` gives one
  of the two curve values. Joined to a slot of equal temperature within 2 s,
  it equals ``wwan_curve_rot`` on 1,646/1,646 prints of one FX3100 capture
  (of 1,714; 19 with the slots shuffled) and ``curve_2_rot`` on 557/557 prints
  of three R562L5 captures (of 705; 16 shuffled). The prints left out have no
  slot at their temperature. The printed ``state`` is always 3, as is the
  state byte of the curve that matched; only the FX3100 slots (states 3 and 1)
  can tell the two bytes apart.
- ``wwan_curve_rot`` is the WWAN curve. It steps, by one unit, in six captures,
  each time at an ``Attempting WWAN field Cal`` print whose calibration
  completed (6 of 9 completed attempts, 0 of 17 rejected ones that can be
  checked), with the sign
  of the printed C0 change on the five that print one. ``curve_2_rot`` does
  not move there.
- ``curve_2_rot`` is probably the GPS curve, the only other one the firmware
  names, but none of the captures searched holds a completed GPS
  calibration, so the field keeps a neutral name. It is updated on its own:
  one RM500Q capture, which has no debug prints, shows three steps of -1
  about 30 s apart in which ``wwan_curve_rot`` does not move.
- While both states are 1 the two curves are equal: 23,682/23,682 slots, and
  45,090/45,090 on v2. With any other pair they normally differ, though 1,076
  slots still have equal values. One state at 1 is not enough.
- Every slot with ``system`` 0 has ``rot`` equal to ``wwan_curve_rot``: no
  client value stands behind it. ``rot_from_curve`` 1 occurs only there, but
  some MDM9250 and Wistron 81UMV91 builds leave the flag at 0 on such slots,
  so test ``system`` as well. All v3 subtype 2 slots seen have ``system`` 0.
- ``rot_change`` is the shift of the WWAN curve since the last ``update RGS``
  print of the same system, so ``rot`` is the last pushed value corrected for
  the temperature change since. With a print accepted up to 1 ms after the
  slot (the slot clock is in whole ms) this holds on 7,265/7,678 slots where
  either curve shifted (752 shuffled). Of the 413 misses, 292 are in one
  RM520N capture that also lacks many retrieval prints; without it,
  6,750/6,871. Where the two shifts differ, 3,386 slots then follow the WWAN
  curve and 3 the second one.
- On slots with a client, ``rot_uncertainty`` depends on
  ``wwan_curve_state``. In state 1 it is 512 (22,298/22,582; v2
  44,833/44,833). In states 0, 3 and 4 it is 512 + |rot - wwan_curve_rot| on
  about 98% of the slots (v2 57,030/57,030). In state 5 (2,066/7,920) and on
  v1 (68/289) that mostly fails, and it never holds with ``system`` 0.

## Unit

One unit is 2^-10 ppm of the crystal frequency. The WCDMA print ``Rot from
RGS`` gives the negated rotator in Hz together with the carrier it was
computed for: Hz * 1024 / MHz is an integer on 6,088/6,088 prints (nine
captures, 1,153 carriers from 871 to 2168 MHz; 305 when read as parts per
billion) and equals minus the ``rot`` of an adjacent slot within one unit on
5,862 (116 shuffled). The LTE frequency-control print, also negated, agrees:
the ratio is the serving downlink carrier on 676/677 prints of one capture.
WCDMA format strings in the firmware name the unit, though no such print was
captured.

This was measured on ``rot`` in v3 subtype 1. The other layouts share the
slot fields, and the curves, ``rot_change`` and ``rot_uncertainty`` are sums
and differences of ``rot`` values, so the unit is carried over to them.

The GNSS engine converts with 1540/1024 Hz per unit, 2.25% below what this
unit gives at GPS L1. The reason is not known.

## Open questions

- Whether ``curve_2_rot`` belongs to GPS.
- What selects the curve in the ``freq_err`` print: the build, or
  ``curve_2_state`` (1 on the FX3100, 3 on the R562L5).
- What tells the states 0, 3, 4 and 5 apart.
- ``raw_28``.
- ``as_id`` holds leftover bytes when ``retrieval_api`` is 0.
- On some builds a slot has ``system`` 0 while the ``Retrieve RGS`` print
  beside it says 13 or 17.
- Whether byte 1 is a layout selector or a count that adds 6 bytes per slot;
  only 1 and 2 have been seen.

Log name: LOG_TCXOMGR_RGS_RETRIEVAL_LOG
Also seen applied to this code, but belonging to a different log: LOG_WCDMA_RLC_CONFIG
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from struct import unpack_from
from typing import Any

from diaggrok.registry import register


LOG_TCXOMGR_RGS_RETRIEVAL_LOG = 0x1646

# (version, subtype) -> (header bytes, slot bytes)
_LAYOUTS = {
    (1, 1): (5, 42),
    (2, 1): (5, 44),
    (2, 2): (5, 50),
    (3, 1): (9, 44),
    (3, 2): (9, 50),
}

_TEMP_NONE = -0x80000000

_RETRIEVAL_APIS = {0: 'direct', 1: 'client', 2: 'subscription'}


@dataclass
class TcxoRgsSlot:
    """One retrieval of the crystal's temperature and rotator value."""
    index: int
    timestamp: int                 # v3: uptime ms; v1/v2: whole seconds
    xo_temp_mdegc: int
    pmic_temp_mdegc: int | None    # None when the record carries 0x80000000
    rot_uncertainty: int           # 2^-10 ppm, like every rot field
    raw_16: int
    wwan_curve_rot: int            # WWAN calibration curve at xo_temp
    curve_2_rot: int               # second calibration curve at xo_temp
    rot: int                       # value returned to the caller
    rot_change: int | None         # subtype 1 only
    system: int
    vco_type: int
    uncertainty_type: int
    rot_from_curve: int            # 1: rot is wwan_curve_rot
    wwan_curve_state: int | None = None  # subtype 1 only
    curve_2_state: int | None = None     # subtype 1 only
    as_id: int | None = None          # v2/v3 subtype 1 only
    retrieval_api: int | None = None  # v2/v3 subtype 1 only
    raw_28: int | None = None         # subtype 2 only
    raw_36: int | None = None         # subtype 2 only
    raw_40: int | None = None         # subtype 2 only
    raw_48: int | None = None         # subtype 2 only
    raw_49: int | None = None         # subtype 2 only

    @property
    def retrieval_api_name(self) -> str | None:
        """Which retrieval function filled the slot, or None if unknown."""
        if self.retrieval_api is None:
            return None
        return _RETRIEVAL_APIS.get(self.retrieval_api)

    def to_dict(self) -> dict[str, Any]:
        return {**asdict(self), 'retrieval_api_name': self.retrieval_api_name}


def _decode_slot(data: bytes, start: int, index: int, version: int,
                 subtype: int) -> TcxoRgsSlot:
    timestamp, xo_temp, pmic_temp, uncertainty, raw_16, wwan_curve, curve_2 = (
        unpack_from('<IiiIIii', data, start))
    common = dict(
        index=index,
        timestamp=timestamp,
        xo_temp_mdegc=xo_temp,
        pmic_temp_mdegc=None if pmic_temp == _TEMP_NONE else pmic_temp,
        rot_uncertainty=uncertainty,
        raw_16=raw_16,
        wwan_curve_rot=wwan_curve,
        curve_2_rot=curve_2,
    )
    if subtype == 1:
        rot, common['rot_change'] = unpack_from('<ii', data, start + 28)
        tail = start + 36
        common['wwan_curve_state'], common['curve_2_state'] = data[tail + 4:tail + 6]
        if version > 1:
            common['as_id'], common['retrieval_api'] = unpack_from('<bB', data, tail + 6)
    else:
        common['raw_28'], rot, common['raw_36'], common['raw_40'] = (
            unpack_from('<IiII', data, start + 28))
        common['rot_change'] = None
        tail = start + 44
        common['raw_48'], common['raw_49'] = data[tail + 4:tail + 6]
    system, vco_type, uncertainty_type, rot_from_curve = data[tail:tail + 4]
    return TcxoRgsSlot(
        rot=rot,
        system=system,
        vco_type=vco_type,
        uncertainty_type=uncertainty_type,
        rot_from_curve=rot_from_curve,
        **common,
    )


@dataclass
class Diag0x1646:
    """A batch of TCXO-manager rotator retrievals (0x1646)."""
    log_time: int
    version: int
    subtype: int               # slot layout: 1 or 2
    record_counter: int
    slot_count: int
    timestamp_ms: int | None   # v3 only: uptime ms at record write
    payload_size: int
    header_size: int
    slot_stride: int
    trailing_bytes: int        # bytes after the last slot; 0 in every record seen
    slots: list[TcxoRgsSlot] = field(default_factory=list)
    raw: bytes = b''

    def to_dict(self) -> dict[str, Any]:
        return {
            'type': 'Diag0x1646',
            'log_time': self.log_time,
            'version': self.version,
            'subtype': self.subtype,
            'record_counter': self.record_counter,
            'slot_count': self.slot_count,
            'timestamp_ms': self.timestamp_ms,
            'payload_size': self.payload_size,
            'header_size': self.header_size,
            'slot_stride': self.slot_stride,
            'trailing_bytes': self.trailing_bytes,
            'slots': [s.to_dict() for s in self.slots],
            'parser_status': 'partial',
            'parser_note': (
                'all bytes framed; raw_* fields, the owner of curve_2_rot '
                'and the meaning of the curve states are open'
            ),
        }


# --- Ground-truth recipe ----------------------------------------------------
# The anchor is the firmware's own debug print: match (Temp, Rot) of the
# TCXO-manager retrieval prints to (xo_temp_mdegc, rot) of a slot. A GNSS fix
# or GLONASS reception is not needed.

@register(
    # Undomained: TCXO-manager samples are not GNSS evidence.
    LOG_TCXOMGR_RGS_RETRIEVAL_LOG,
    name="0x1646",
    description=(
        "TCXO-manager rotator (RGS) retrievals: ten slots of crystal / PMIC "
        "temperature, rotator value, calibration curves, uncertainty and "
        "requesting client (v1, v2, v3)"
    ),
    version=9,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    # METRONOME: the v3 header timestamp_ms is a 1 kHz uptime counter, linear
    # in the record ts64 (52428.8 ts64 units per tick) on every v3 build
    # checked. It carries no mapping to wall or GPS time, so it is not a
    # ts-anchor.
    timebase_roles=("metronome",),
    source_detail=(
        "Structural RE plus F3 joins. Header (5 B on v1/v2, 9 B on v3) and "
        "ten identical slots account for every byte of all five record "
        "sizes (425 / 445 / 449 / 505 / 509 B). Slot temperature, rotator, "
        "VCO type, uncertainty type, system and AS id equal the arguments of "
        "the tcxomgr_rot_client_handling.c / tcxomgr_data.c retrieval prints "
        "on v1, v2 and v3 (all six on 10,860/10,860 v3 client "
        "retrievals). Calibration curves equal the tcxomgr_temp.c freq_err "
        "print on 2,203/2,203 joined prints; rotator unit 2^-10 ppm from the "
        "WCDMA and LTE rotator prints in Hz. timestamp_ms is a 1 kHz uptime tick, hence "
        "timebase_roles=(metronome,). Replaces the GLONASS bandpass reading, "
        "whose nine-slot framing started 4 (v3) or 8 (v2) bytes late."
    ),
    source_url="",
    field_invariants={"version": {"enum": [1, 2, 3]}},
    # 5 header + 22 slot fields over both slot layouts. All are exposed; those
    # whose meaning is open are listed in the module docstring.
    fields_parsed=27,
    fields_identified=27,
    issues=(),
)
def parse_0x1646(log_time: int, data: bytes) -> Diag0x1646 | None:
    """Parse a TCXO-manager RGS retrieval (0x1646) log payload.

    Returns None for an undeclared (version, subtype) and for a payload
    shorter than its header and slot count require.
    """
    if len(data) < 5:
        return None
    version, subtype = data[0], data[1]
    if version not in (0x01, 0x02, 0x03):
        return None
    layout = _LAYOUTS.get((version, subtype))
    if layout is None:
        return None
    header_size, slot_stride = layout
    slot_count = data[4]
    end = header_size + slot_count * slot_stride
    if len(data) < end:
        return None
    return Diag0x1646(
        log_time=log_time,
        version=version,
        subtype=subtype,
        record_counter=unpack_from('<H', data, 2)[0],
        slot_count=slot_count,
        timestamp_ms=unpack_from('<I', data, 5)[0] if version == 3 else None,
        payload_size=len(data),
        header_size=header_size,
        slot_stride=slot_stride,
        trailing_bytes=len(data) - end,
        slots=[
            _decode_slot(data, header_size + i * slot_stride, i, version, subtype)
            for i in range(slot_count)
        ],
        raw=bytes(data),
    )
