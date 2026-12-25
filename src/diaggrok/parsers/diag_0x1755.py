"""0x1755 — oscillator and PMIC temperature sampling log.

Each record is a batch of up to five timestamped events from the modem task
that samples the crystal-oscillator thermistor and the PMIC die temperature:
"a sampling timer fired" and "a sensor was read". The temperatures equal the
ADC results of 0x158C. Earlier versions of this parser called the code an LTE
PHY measurement; that was inferred only from LTE debug prints that happened at
the same time, and the evidence below refutes it.

Five (size, version) forms are accepted. Only the 414-byte form is decoded past
the version and size. The others have the same frame, but their entries differ
and are not decoded yet.

  size / version | form                      | example modems
  ---------------+---------------------------+-----------------------------
  614 / 0x04     | 9 + 5 x 121 bytes         | Inseego M2000, Telit FN980,
                 |                           | Sierra EM9190, Quectel RM500Q
  414 / 0x02     | 9 + 5 x 81, decoded       | Quectel BG95-M1 (MDM9205)
  394 / 0x02     | 9 + 5 x 77                | Quectel EG25-G
  390 / 0x01     | 5 + 5 x 77                | Sierra MC7455
  534 / 0x03     | 9 + 5 x 105               | Quectel EP06-A

Two forms share version 0x02, so the version alone does not select a layout and
the parser dispatches on size and version together. Every other size is refused.
Single records of 286, 1221 and 3523 bytes are frames joined or cut by a lost
delimiter; a single 188-byte one comes from a capture that lost data in transit.

## The 414-byte form (little-endian)

4,135 records from 3 captures of one BG95-M1 unit, 20,675 entries.

Record header, 9 bytes:

    off  type  field          evidence
    0    u8    version        0x02
    1    u8    header_byte_1  0x01 on every record; meaning open
    2    u16   sequence       +1 per record on 4,132/4,132 steps
    4    u32   tick_ms        millisecond tick, 0 or 1 ms after the last entry
    8    u8    entry_count    5 on every record

Then five 81-byte slots, of which ``entry_count`` are filled. Every entry
starts with:

    0    u32   tick_ms        millisecond tick of the event, never decreasing
    4    u8    entry_type     3 = timer, 4 = sensor read; no other value seen

Type 3, a sampling timer fired (6,892 entries):

    5    u32   sensors_due    sensor bit mask, 0x03
    9    u32   word_9         zero; meaning open
    13   u32   elapsed_ms     time since the previous type 3 entry: equal to the
                              tick difference on 6,889/6,889 pairs, across records
    17   u32   client_sensors sensor bit mask of the client, 0x03
    21   u32   client_ms_21   100
    25   u32   client_ref     one constant firmware address
    29   u16   client_ms_29   100
    31   u16   client_word_31 1; meaning open

``client_ms_21`` and ``client_ms_29`` are the client's sampling period and the
time left on its timer. Both are always 100, so which is which is open. In the
394-byte form an entry can list two clients; here the bytes after the first
client are zero on every entry.

Type 4, a sensor was read (13,783 entries):

    5    u32   sensors_pending  sensors still to read in this cycle
    9    u32   sensors_done     sensors read so far in this cycle
    13   i32   oscillator_temp  last oscillator thermistor result
    17   i32   pmic_temp_mc     last PMIC die temperature, millidegrees C

Sensor bits: 0x01 = PMIC die temperature, 0x02 = oscillator thermistor. A cycle
is a (pending 2, done 1) entry followed by a (pending 0, done 3) entry.

``raw`` holds, as hex, whatever the fields above do not cover: the bytes past
the last field of a type 3 or 4 entry if any is nonzero, else None, and the
whole 76-byte body of any other entry type.

## Evidence for the temperatures

- Same captures, 0x158C: the entry that marks a sensor as just read carries the
  ``physical`` value of the 0x158C record written within 3.5 ms of it, channel 1
  for the PMIC bit and channel 8 for the oscillator bit. 13,779 of 13,783
  entries match; the other 4 are at a capture edge with no 0x158C record, and
  none differs. The sensor not marked keeps its previous value.
- Unit of ``pmic_temp_mc``: channel 1 of 0x158C reads microvolts / 2 - 273,150
  to within 1 on 6,893/6,893 records, which is 2 mV per kelvin.
- ``oscillator_temp`` is the same number 0x158C reports. Its scale is not
  proven, so it is not converted.
- Sensor names: the ADC debug print names its channel. In an SDX62 capture of
  the 614-byte form, the entries for bit 0x01 match the ``PMIC_THERM`` prints on
  2,163/2,163 and those for bit 0x02 match ``XO_THERM_GPS_HIGH`` on 2,195/2,195.
  Those counts cover the entries with a print within 10 ms (of 2,331 and 2,335).
  Two of the three BG95-M1 captures carry the print in hashed form, with the
  same channel number and values as 0x158C; its text is not resolved here, so on
  that modem the names rest on the shared layout and the PMIC conversion above.
- The BG95-M1 captures hold GNSS and housekeeping logs and no LTE log at all,
  and still carry 6 of these records per second.

## The other forms

The frame above was checked on 54 modem models (81 captures): five slots of the listed size,
each starting with a non-decreasing millisecond tick, and (except on version
0x01) an entry type that is almost always 3 or 4. A short record holds fewer
entries at the same total size. In the 394 and 534-byte forms the temperatures
match 0x158C the same way (14,293 of 14,295 and 3,377 of 3,377 entries). In the
614-byte form the PMIC value matches, but on several models the oscillator value
does not. Those entries stay undecoded here.

The ``lte_phy_*`` variant strings of these forms are kept as labels so existing
output does not change. They do not describe the content.

Log name: LOG_EVENT_DS_HPLMN_TIMER_EXPIRED
"""
from __future__ import annotations

from dataclasses import dataclass
from struct import calcsize, unpack_from
from typing import Any

from diaggrok.registry import register

# The four lte_phy_* labels predate the finding that this is a temperature
# sampling log. They are kept so existing output does not change.
_1755_VARIANTS: dict[tuple[int, int], str] = {
    (614, 0x04): "lte_phy_614_v04",   # SDX55+ — M2000 / FN980 / EM9190 / RM500Q
    (394, 0x02): "lte_phy_394_v02",   # MDM9207 — Quectel EG25-G
    (390, 0x01): "lte_phy_390_v01",   # MDM9x30 — Sierra MC7455
    (534, 0x03): "lte_phy_534_v03",   # MDM9240 — Quectel EP06-A
    (414, 0x02): "temp_sampling_414_v02",   # MDM9205 — Quectel BG95-M1
}

_DECODED_VARIANT = "temp_sampling_414_v02"
_HEADER_FMT = '<BBHIB'
_HEADER_SZ = calcsize(_HEADER_FMT)
_ENTRY_SZ = 81
_ENTRY_SLOTS = 5
_ENTRY_HEAD_FMT = '<IB'
_ENTRY_HEAD_SZ = calcsize(_ENTRY_HEAD_FMT)
_TIMER_FMT = '<6I2H'
_READ_FMT = '<2I2i'
assert _HEADER_SZ + _ENTRY_SLOTS * _ENTRY_SZ == 414

ENTRY_TIMER = 3
ENTRY_SENSOR_READ = 4

# "No value" marker for a temperature. Seen in the 394, 534 and 614-byte forms
# when a client does not sample that sensor; not seen at 414 bytes.
_TEMP_NONE = -0x80000000


@dataclass
class Diag0x1755Entry:
    """One event of the 414-byte form. Fields of the other type are None."""

    tick_ms: int
    entry_type: int                       # 3 = timer fired, 4 = sensor read
    # type 3
    sensors_due: int | None = None        # bit 0 PMIC, bit 1 oscillator
    word_9: int | None = None             # always 0; open
    elapsed_ms: int | None = None         # since the previous type 3 entry
    client_sensors: int | None = None     # same bits as sensors_due
    client_ms_21: int | None = None       # period or time left; always 100
    client_ref: int | None = None         # firmware address
    client_ms_29: int | None = None       # period or time left; always 100
    client_word_31: int | None = None     # always 1; open
    # type 4
    sensors_pending: int | None = None    # bits still to read in this cycle
    sensors_done: int | None = None       # bits read so far in this cycle
    oscillator_temp: int | None = None    # as 0x158C ``physical``; scale open
    pmic_temp_mc: int | None = None       # millidegrees C
    raw: str | None = None                # hex of undecoded bytes, see docstring

    def to_dict(self) -> dict[str, Any]:
        """The fields of this entry's type, plus ``raw``."""
        out: dict[str, Any] = {
            'tick_ms': self.tick_ms,
            'entry_type': self.entry_type,
        }
        if self.entry_type == ENTRY_TIMER:
            out.update(
                sensors_due=self.sensors_due,
                word_9=self.word_9,
                elapsed_ms=self.elapsed_ms,
                client_sensors=self.client_sensors,
                client_ms_21=self.client_ms_21,
                client_ref=self.client_ref,
                client_ms_29=self.client_ms_29,
                client_word_31=self.client_word_31,
            )
        elif self.entry_type == ENTRY_SENSOR_READ:
            out.update(
                sensors_pending=self.sensors_pending,
                sensors_done=self.sensors_done,
                oscillator_temp=self.oscillator_temp,
                pmic_temp_mc=self.pmic_temp_mc,
            )
        out['raw'] = self.raw
        return out


@dataclass
class Diag0x1755:
    """Oscillator and PMIC temperature sampling log (0x1755).

    ``entries`` and the header fields after ``payload_size`` are set only on the
    414-byte form, and only that form's ``to_dict()`` carries them.
    """
    log_time: int
    version: int
    variant: str
    payload_size: int
    header_byte_1: int | None = None
    sequence: int | None = None
    tick_ms: int | None = None
    entry_count: int | None = None
    entries: list[Diag0x1755Entry] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            'type': 'Diag0x1755',
            'log_time': self.log_time,
            'version': self.version,
            'variant': self.variant,
            'payload_size': self.payload_size,
        }
        if self.entries is not None:
            out.update(
                header_byte_1=self.header_byte_1,
                sequence=self.sequence,
                tick_ms=self.tick_ms,
                entry_count=self.entry_count,
                entries=[e.to_dict() for e in self.entries],
            )
        return out


def _temp(value: int) -> int | None:
    return None if value == _TEMP_NONE else value


def _parse_entry(slot: bytes) -> Diag0x1755Entry:
    """Decode one 81-byte slot of the 414-byte form."""
    tick_ms, entry_type = unpack_from(_ENTRY_HEAD_FMT, slot)
    entry = Diag0x1755Entry(tick_ms=tick_ms, entry_type=entry_type)
    end = _ENTRY_HEAD_SZ
    if entry_type == ENTRY_TIMER:
        (entry.sensors_due, entry.word_9, entry.elapsed_ms,
         entry.client_sensors, entry.client_ms_21, entry.client_ref,
         entry.client_ms_29, entry.client_word_31,
         ) = unpack_from(_TIMER_FMT, slot, end)
        end += calcsize(_TIMER_FMT)
    elif entry_type == ENTRY_SENSOR_READ:
        (entry.sensors_pending, entry.sensors_done, oscillator, pmic,
         ) = unpack_from(_READ_FMT, slot, end)
        entry.oscillator_temp = _temp(oscillator)
        entry.pmic_temp_mc = _temp(pmic)
        end += calcsize(_READ_FMT)
    else:
        entry.raw = slot[end:].hex()
        return entry
    rest = slot[end:]
    entry.raw = rest.hex() if any(rest) else None
    return entry


@register(
    0x1755,
    name="0x1755",
    description="Oscillator and PMIC temperature sampling log (0x1755): batches of five timestamped timer / sensor-read events; entries decoded on the 414-byte MDM9205 form, version and size only on the four other forms",
    version=9,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    # METRONOME: the header field u32 @offset 4 (offset 2..3 is a record counter)
    # is a monotonic system tick, a clean linear function of the record ts64 —
    # R²=1.0 with Δts64/Δtick == 52428.8 on BOTH a Wistron LV55 (SDX55, n=37) and a
    # Casa CFW-3212 (SDX62, n=1403) capture, in the 614B/v04 form. 52428.8
    # ts64-units == exactly 1 ms (ts64 unit = 1/52428800 s), so it is a 1 kHz /
    # 1 ms hardware clock (same family as 0x1646). On the 414 B form it stays
    # within 2.1 ms of ts64/52428.8 over each of the 3 captures. The ticks at
    # offsets 130 and 493 of the 614 B form are those of its entries 1 and 4.
    # Metronome only (no wall/GPS-time mapping → not ts-anchor).
    timebase_roles=("metronome",),
    source_detail=(
        "Clean-room reverse engineering. The record is a header and five "
        "timestamped slots. On the 414-byte form (4,135 records, one BG95-M1 "
        "unit) the temperature an entry marks as just read equals the 0x158C "
        "ADC result written within 3.5 ms of it on 13,779 of 13,783 entries; "
        "the other 4 have no 0x158C record to compare. The PMIC value is in "
        "millidegrees C (2 mV per kelvin, 6,893 of 6,893 ADC records). The "
        "sensor names come from the firmware's ADC debug prints in an SDX62 "
        "capture of the 614-byte form: PMIC_THERM on 2,163 of 2,163 entries "
        "and XO_THERM_GPS_HIGH on 2,195 of 2,195. The earlier LTE PHY identity "
        "rested on debug prints that were only simultaneous and is withdrawn. "
        "Header tick at offset 4 is a 1 ms system tick, usable as a metronome. "
        "Known gaps: the scale of oscillator_temp, header byte 1, two constant "
        "words of the timer entry, which of two equal times is the period, and "
        "the entries of the 390, 394, 534 and 614-byte forms."
    ),
    source_url="",
    fields_identified=18,  # header_byte_1, word_9 and client_word_31 are open
    fields_parsed=21,
    issues=(),
    field_invariants={
        "version": {"enum": [0x04, 0x02, 0x01, 0x03]},
        "payload_size": {"enum": [614, 394, 390, 534, 414]},
        # The next two are present on the 414-byte form only.
        "header_byte_1": {"enum": [0x01]},
        "entry_count": {"range": [0, _ENTRY_SLOTS]},
    },
)
def parse_0x1755(log_time: int, data: bytes) -> Diag0x1755 | None:
    """Parse one 0x1755 record.

    Returns None for a (size, version) pair outside ``_1755_VARIANTS``, and for
    a 414-byte record whose entry count exceeds its five slots.
    """
    if len(data) < 1:
        return None
    key = (len(data), data[0])
    variant = _1755_VARIANTS.get(key)
    if variant is None:
        return None
    result = Diag0x1755(
        log_time=log_time,
        version=data[0],
        variant=variant,
        payload_size=len(data),
    )
    if variant != _DECODED_VARIANT:
        return result
    _, header_byte_1, sequence, tick_ms, count = unpack_from(_HEADER_FMT, data)
    if count > _ENTRY_SLOTS:
        return None
    result.header_byte_1 = header_byte_1
    result.sequence = sequence
    result.tick_ms = tick_ms
    result.entry_count = count
    result.entries = [
        _parse_entry(data[start:start + _ENTRY_SZ])
        for start in range(_HEADER_SZ, _HEADER_SZ + count * _ENTRY_SZ, _ENTRY_SZ)
    ]
    return result
