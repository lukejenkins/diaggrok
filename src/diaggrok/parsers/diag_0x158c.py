"""PMIC ADC conversion result parser (0x158C, ``LOG_XO_ADC``).

One fixed 49-byte record per conversion of one PMIC ADC channel: the XO
thermistor, the PMIC die temperature, board and power-amplifier thermistors,
and the supply voltage. The record says nothing about GNSS signals; earlier
versions of this parser used GNSS names for the same bytes.

The first result block equals the firmware's own debug print ``VADC conv
result for <CHANNEL>: eStatus, nPhysical, uPercent, uMicrovolts, uCode`` field
for field on 41,342 records.

## Layout (49 bytes, little-endian)

    off  type   field              meaning
    0    u8     version            0x01
    1    u8     sub_version        0x01
    2    u8[3]  -                  zero
    5    u32    adc_channel        ADC channel index; the map is build-specific
    9    i32    physical           value in the channel's own unit (see below)
    13   i32    percent            input as a fraction of full scale, x 65535
    17   u32    microvolts         input voltage
    21   u32    adc_code           raw converter code
    25   u32    ref_gnd_code       calibration: code read for ground
    29   u32    ref_vdd_code       calibration: code read for full scale (1.8 V)
    33   u32    ref_625mv_code     calibration: code read for 0.625 V
    37   u32    ref_1250mv_code    calibration: code read for 1.25 V
    41   u32    flags              bit 0 = the calibration block is present
    45   u32    cal_present        equals flags bit 0

## Units

- ``physical`` is degrees C on some thermistor channels, millidegrees C or a
  similar scaled temperature on others, and millivolts on the supply channel.
  The record does not say which, so the parser does not convert it. ``-56`` and
  ``-50``, once read as an "inactive" marker, and ``125`` look like the ends of
  the thermistor tables: they are constant on the channels that report them.
- ``percent``: ``microvolts / percent`` is 28.611 on newer parts (1.875 V full
  scale) and 27.466 on older ones (1.8 V), times 3 on the supply channel, and
  slightly off that on a channel calibrated against the fixed voltages.

## The calibration block

Older converters (the MDM9x07, MDM9x25, MDM9x30 and MDM9x35 families) are
calibrated in software, and the record carries the four reference codes in use.
Newer converters calibrate themselves: the block is zero and flags bit 0 is
clear. The block is grounded by arithmetic on the record itself:

- ``percent == (adc_code - ref_gnd_code) * 65535 // (ref_vdd_code -
  ref_gnd_code)`` on 9,936 of 10,470 records (38 captures, 18 modem models).
  With the nominal codes 24576 and 43008 in place of the recorded ones it holds
  on none.
- The other 534 records are all channel 1 of one model (EP06-A), which is
  calibrated against the two fixed voltages instead: ``microvolts == 625000 +
  (adc_code - ref_625mv_code) * 625000 / (ref_1250mv_code - ref_625mv_code)``
  to within 1 uV on all 534, and ``percent`` follows ``microvolts`` / 1.8 V.
- The same fixed-voltage formula gives ``microvolts`` to within 0.6 of a
  converter step on 600 records of one channel of another model, and on the
  supply channel after its divide-by-3. The full-scale formula misses those by
  17 to 63 steps.

## Open

- The meaning of ``flags`` above bit 0. ``0x02`` is the only other value on
  newer parts except one MDM9205 build, which sends ``0xa4`` on one channel;
  older parts set bit 1 on one channel and not on others in the same capture.
- The channel map. Names such as ``XO_THERM`` and ``PMIC_THERM`` are only in
  the debug print, and the index for each differs between builds.

Log name: LOG_XO_ADC
"""
from __future__ import annotations

from dataclasses import dataclass
from struct import calcsize, unpack_from
from typing import Any

from diaggrok.registry import register

LOG_XO_ADC = 0x158C

_VERSION = 0x01
_RECORD_FMT = '<BB3xIiiIIIIIIII'
_RECORD_SZ = calcsize(_RECORD_FMT)
assert _RECORD_SZ == 49, f"Expected 49, got {_RECORD_SZ}"


@dataclass
class Diag0x158C:
    """One PMIC ADC conversion result (0x158C). See the module docstring."""

    log_time: int
    version: int
    sub_version: int
    adc_channel: int      # build-specific channel index, not a constellation
    physical: int         # channel's own unit: degrees C, scaled degrees C, mV
    percent: int          # fraction of full scale, x 65535
    microvolts: int
    adc_code: int
    ref_gnd_code: int     # the four reference codes are 0 unless flags & 1
    ref_vdd_code: int
    ref_625mv_code: int
    ref_1250mv_code: int
    flags: int            # bit 0 = calibration block present; the rest is open
    cal_present: int      # u32 @45, equals flags & 1

    def to_dict(self) -> dict[str, Any]:
        return {
            'type': 'Diag0x158C',
            'log_time': self.log_time,
            'version': self.version,
            'sub_version': self.sub_version,
            'adc_channel': self.adc_channel,
            'physical': self.physical,
            'percent': self.percent,
            'microvolts': self.microvolts,
            'adc_code': self.adc_code,
            'ref_gnd_code': self.ref_gnd_code,
            'ref_vdd_code': self.ref_vdd_code,
            'ref_625mv_code': self.ref_625mv_code,
            'ref_1250mv_code': self.ref_1250mv_code,
            'flags': self.flags,
            'cal_present': self.cal_present,
        }


@register(
    # Undomained: PMIC ADC data, not GNSS evidence.
    LOG_XO_ADC,
    name="0x158C",
    primary_issue=None,
    description="PMIC ADC conversion result, one channel per record (0x158C)",
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    version=8,
    source_type="re",
    source_detail=(
        "Clean-room reverse engineering. The first result block equals the "
        "firmware's VADC conversion debug print (nPhysical, uPercent, "
        "uMicrovolts, uCode) on 41,342 records. The calibration block is "
        "grounded by arithmetic over 10,470 records from 18 modem models: "
        "percent follows exactly from adc_code and the ground and full-scale "
        "codes on 9,936, and microvolts follows from the 0.625 V and 1.25 V "
        "codes to within 1 uV on the other 534 (one channel of EP06-A). Known "
        "gaps: flags above bit 0, and the build-specific channel map."
    ),
    source_url="",
    fields_identified=13,
    fields_parsed=13,
    field_invariants={
        "version": {"enum": [_VERSION]},
        "sub_version": {"enum": [0x01]},
    },
    # Decided none: PMIC ADC data carries nothing a WiGLE record needs.
    wigle_direct=False,
    wigle_roles=(),
)
def parse_0x158c(log_time: int, data: bytes) -> Diag0x158C | None:
    """Parse a PMIC ADC conversion result (0x158C).

    Returns None for a version other than 0x01 and for a short payload.
    """
    if not data or data[0] != _VERSION:
        return None
    if len(data) < _RECORD_SZ:
        return None
    return Diag0x158C(log_time, *unpack_from(_RECORD_FMT, data))
