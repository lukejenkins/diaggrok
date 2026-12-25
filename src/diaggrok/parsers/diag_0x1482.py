"""0x1482 — PDSM position report callback (107 B / 111 B / 115 B).

One record per position the gpsOne PD layer hands to its client. The body is
the position report 0x1383 also carries, behind a version byte of 0x00, so the
two codes share their field order.

Layout (offsets for 107 B and 115 B; see below for 111 B):

  [ 0]     version            u8   0x00
  [ 1- 4]  client_id          u32  PDSM client handle (_pdsm_client_ids.py)
  [ 5- 8]  lat_is801          i32  LSB 180/2^25 deg
  [ 9-12]  lon_is801          i32  LSB 180/2^25 deg
  [13-16]  time_stamp_s       u32  GPS seconds since 1980-01-06
  [17]     loc_unc_ang        u8   CANDIDATE (uncertainty-ellipse angle)
  [18]     loc_unc_a          u8   IS-801 uncertainty index, along-axis
  [19]     loc_unc_p          u8   IS-801 uncertainty index, perpendicular
  [20]     opt_field_mask     u8   0x01 altitude, 0x02 velocity, 0x04 leap
                                   seconds, 0x20 GPS time (0x1383 bit names)
  [21-22]  altitude_hae_m     i16  metres above the ellipsoid, no offset
                                   (0x1383 adds 500 to the same value)
  [23-24]  heading_raw        u16  LSB 360/1024 deg
  [25-26]  velocity_hor_raw   u16  LSB 0.25 m/s
  [27]     byte_27            u8   0 or 1, meaning open
  [28]     byte_28            u8   raw: not a vertical speed (non-zero on
                                   stationary records)
  [29]     loc_unc_v          u8   CANDIDATE IS-801 vertical-uncertainty index
  [30-33]  byte_30..byte_33   raw, meaning open
  [34]     utc_leap_s         u8   GPS-UTC leap seconds
  [35-38]  lat_ext            i32  LSB 180/2^32 deg
  [39-42]  lon_ext            i32  LSB 180/2^31 deg
  [43-44]  ext_unc_a_m        u16  along-axis uncertainty, metres
  [45-46]  ext_unc_p_m        u16  perpendicular uncertainty, metres
  [47-50]  speed_hor_cms      i32  horizontal speed, cm/s
  [51-54]  vel_ver_cms        i32  vertical velocity, cm/s
  [55-58]  gps_tow_ms         u32  GPS time of week, ms
  [59-60]  gps_week           u16  as sent: MC7700 is 1024 weeks low
  [61]     byte_61            u8   0 on every record
  [62-65]  vel_unc_hor_cms    u32  horizontal velocity uncertainty, cm/s
  [66-69]  vel_unc_ver_cms    u32  vertical velocity uncertainty, cm/s
  [70-73]  hdop_x10           u32  DOP x10; 5000 and up = no DOP
  [74-77]  pdop_x10           u32
  [78-81]  vdop_x10           u32
  115 B only: [82-85] tdop_x10 u32, [86-89] gdop_x10 u32
  then     utc                8B   hour u8, minute u8, seconds x100 u16,
                                   date u32 as a decimal ddmmyyyy number
  then     tail_raw           17B  meaning open; only bytes 0, 1 and 4 seen non-zero

111 B (MC7700, SWI9200X_03.05.20.03AP) is the 107 B layout with four more bytes
at [21:25] (word_21, meaning open); everything from the altitude on sits 4
bytes later. The later MC7700 build sends plain 107 B records.

Grounding, over 327,786 records in 594 captures (35 modem models):

  - time_stamp_s is within 1 s of gps_week / gps_tow_ms on every record, and
    gives the capture date (to the day, or the next day in UTC) on 583
    captures. The other 11 are 1024 weeks low, as is their gps_week.
  - The UTC struct plus the leap seconds is that same time to 0.01 s on 327,305
    records, to 0.1 s on 478 and one second off on 3.
  - The two position encodings agree on every record. For the 274,112 records
    with a 0x1476 report of the same week and time of week, lat_ext / lon_ext
    match one such report to 0.02 m in position and to rounding in altitude
    (an epoch can hold several 0x1476 reports, which need not agree).
  - PDOP^2 = HDOP^2 + VDOP^2 on all 325,039 records with DOPs, and
    GDOP^2 = PDOP^2 + TDOP^2 on all 322,269 of the 115 B ones.
  - velocity_hor_raw agrees with speed_hor_cms to its 0.25 m/s step on every
    record. The speeds, heading and velocity uncertainties were compared with
    0x1476 on 1,704 records from 16 modem models: vertical speed and both
    uncertainties agree to about 1 cm/s, heading to 0.18 deg above 1 m/s, and
    horizontal speed to 1 cm/s except at walking pace and below (15 cm/s).
  - loc_unc_a / loc_unc_p are the IS-801 index of the metre uncertainties
    beside them on 99.9 % of records.

Byte 16 was read as a fixed signature. It is the top byte of time_stamp_s and
steps by one about every 194 days, so no list of its values stays complete.
gps_time_consistent replaces that check: time_stamp_s must equal gps_week and
gps_tow_ms, whatever the date.

Some older keys are named after readings that no longer hold. They keep their
values so existing consumers work, and each is only a slice of a decoded field:

  subtype            low half of client_id; byte_3 and byte_4 the high half
  tick_counter_lo    low 24 bits of lat_is801
  counter_b9         low byte of lon_is801
  varying_counter    low 24 bits of time_stamp_s
  header_signature   top byte of time_stamp_s
  byte_17..byte_21   loc_unc_ang, loc_unc_a, loc_unc_p, opt_field_mask, and the
                     byte at 21
  sig_1227_ok        byte_33 == 39 and utc_leap_s == 18 (107 / 115 B)
  sub_counter        low half of lat_ext (107 / 115 B)
  meas_tag_0009_ok   [60:62] == 9: the top byte of a gps_week in 2304..2559
  meas_counts        low bytes of vel_unc_hor_cms, vel_unc_ver_cms and the DOPs
                     (then the UTC bytes on 107 B): not satellite counts

They keep their old fixed offsets on 111 B too, where those offsets fall in
other fields. Read the decoded fields instead.

Log name: LOG_GNSS_PDSM_POSITION_REPORT_CALLBACK_C
Also known as: LOG_GAN_SMS_START
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from struct import unpack_from
from typing import Any

from diaggrok.parsers._pdsm_client_ids import PDSM_CLIENT_IDS
from diaggrok.registry import register

# Attested record sizes: 107 B base, 115 B with T/GDOP, 111 B MC7700 with four
# more bytes at 21. The DOPs and the UTC time move with the size, so any other
# length has no known layout and is refused.
_SIZE_107 = 107
_SIZE_111 = 111
_SIZE_115 = 115
_SIZE_CLASS = {_SIZE_107: '107_mdm9x', _SIZE_111: '111_mdm9200',
               _SIZE_115: '115_sdx55'}

OPT_ALTITUDE = 0x01
OPT_UTC_LEAP = 0x04

_GPS_WEEK_UNKNOWN = 0xFFFF
_IS801_DEG = 180.0 / (1 << 25)


@dataclass
class Diag0x1482:
    """PDSM position report callback (0x1482). Field map: module docstring."""
    log_time: int
    version: int
    client_id: int
    lat_is801: int
    lon_is801: int
    time_stamp_s: int
    loc_unc_ang: int
    loc_unc_a: int
    loc_unc_p: int
    opt_field_mask: int
    word_21: int | None       # 111 B only
    altitude_raw: int         # metres HAE; valid with opt_field_mask bit 0x01
    heading_raw: int
    velocity_hor_raw: int
    byte_27: int
    byte_28: int
    loc_unc_v: int
    byte_30: int
    byte_31: int
    byte_32: int
    byte_33: int
    utc_leap_s: int
    lat_ext: int
    lon_ext: int
    ext_unc_a_m: int
    ext_unc_p_m: int
    speed_hor_cms: int
    vel_ver_cms: int
    gps_tow_ms: int
    gps_week: int
    byte_61: int
    vel_unc_hor_cms: int
    vel_unc_ver_cms: int
    hdop_x10: int
    pdop_x10: int
    vdop_x10: int
    tdop_x10: int | None      # 115 B only
    gdop_x10: int | None      # 115 B only
    utc_hour: int
    utc_minute: int
    utc_sec_x100: int
    utc_date: int
    tail_raw: bytes
    size_class: str           # '107_mdm9x' | '111_mdm9200' | '115_sdx55' (a size label)
    payload_size: int
    # Older names, each a slice of a field above (see the module docstring).
    subtype: int
    byte_3: int
    byte_4: int
    tick_counter_lo: int
    counter_b9: int
    varying_counter: int
    header_signature: int
    sig_1227_ok: bool
    sub_counter: int
    meas_tag_0009_ok: bool
    meas_count_0: int
    meas_count_1: int
    meas_count_2: int
    meas_count_3: int
    meas_count_4: int
    meas_count_5: int
    meas_count_6: int
    byte_17: int
    byte_18: int
    byte_19: int
    byte_20: int
    byte_21: int
    body_raw: bytes           # the record from byte 16

    @property
    def meas_counts(self) -> list[int]:
        """The seven ``meas_count_N`` bytes as a list."""
        return [self.meas_count_0, self.meas_count_1, self.meas_count_2,
                self.meas_count_3, self.meas_count_4, self.meas_count_5,
                self.meas_count_6]

    @property
    def lat_deg(self) -> float:
        return self.lat_ext * 180.0 / (1 << 32)

    @property
    def lon_deg(self) -> float:
        return self.lon_ext * 180.0 / (1 << 31)

    @property
    def altitude_hae_m(self) -> int | None:
        return self.altitude_raw if self.opt_field_mask & OPT_ALTITUDE else None

    @property
    def gps_time_consistent(self) -> bool | None:
        """time_stamp_s equals gps_week / gps_tow_ms; None without a week."""
        if self.gps_week == _GPS_WEEK_UNKNOWN:
            return None
        ms = self.gps_week * 604_800_000 + self.gps_tow_ms
        return abs(self.time_stamp_s * 1000 - ms) <= 1000

    @property
    def utc_time_iso(self) -> str | None:
        """ISO-8601 UTC from the struct; None when all-zero or impossible."""
        if not (self.utc_hour or self.utc_minute or self.utc_sec_x100 or self.utc_date):
            return None
        day, month, year = (self.utc_date // 1_000_000,
                            self.utc_date // 10_000 % 100, self.utc_date % 10_000)
        sec, centi = divmod(self.utc_sec_x100, 100)
        try:
            datetime(year, month, day, self.utc_hour, self.utc_minute, sec)
        except ValueError:
            return None
        return (f"{year:04d}-{month:02d}-{day:02d}T{self.utc_hour:02d}:"
                f"{self.utc_minute:02d}:{sec:02d}.{centi:02d}Z")

    def to_dict(self) -> dict[str, Any]:
        def dop(v: int | None) -> float | None:
            return None if v is None or v == 0 or v >= 5000 else v / 10.0
        week_known = self.gps_week != _GPS_WEEK_UNKNOWN
        return {
            'type': 'Diag0x1482',
            'log_time': self.log_time,
            'version': self.version,
            'client_id': self.client_id,
            'lat_deg': self.lat_deg,
            'lon_deg': self.lon_deg,
            'lat_is801_deg': self.lat_is801 * _IS801_DEG,
            'lon_is801_deg': self.lon_is801 * _IS801_DEG,
            'altitude_hae_m': self.altitude_hae_m,
            'time_stamp_s': self.time_stamp_s,
            'gps_week': self.gps_week if week_known else None,
            'gps_tow_ms': self.gps_tow_ms if week_known else None,
            'gps_time_consistent': self.gps_time_consistent,
            'utc_leap_s': (self.utc_leap_s
                           if self.opt_field_mask & OPT_UTC_LEAP else None),
            'utc_time_iso': self.utc_time_iso,
            'loc_unc_ang': self.loc_unc_ang,
            'loc_unc_a': self.loc_unc_a,
            'loc_unc_p': self.loc_unc_p,
            'loc_unc_v': self.loc_unc_v,
            'ext_unc_a_m': None if self.ext_unc_a_m == 0xFFFF else self.ext_unc_a_m,
            'ext_unc_p_m': None if self.ext_unc_p_m == 0xFFFF else self.ext_unc_p_m,
            'opt_field_mask': self.opt_field_mask,
            'heading_deg': self.heading_raw * 360.0 / 1024,
            'velocity_hor_mps': self.velocity_hor_raw * 0.25,
            'speed_hor_mps': self.speed_hor_cms / 100.0,
            'vel_ver_cms': self.vel_ver_cms,
            'vel_unc_hor_cms': self.vel_unc_hor_cms,
            'vel_unc_ver_cms': self.vel_unc_ver_cms,
            'hdop': dop(self.hdop_x10),
            'pdop': dop(self.pdop_x10),
            'vdop': dop(self.vdop_x10),
            'tdop': dop(self.tdop_x10),
            'gdop': dop(self.gdop_x10),
            'byte_27': self.byte_27,
            'byte_28': self.byte_28,
            'byte_30': self.byte_30,
            'byte_31': self.byte_31,
            'byte_32': self.byte_32,
            'byte_33': self.byte_33,
            'byte_61': self.byte_61,
            'word_21': self.word_21,
            'tail_raw': self.tail_raw.hex(),
            'size_class': self.size_class,
            'payload_size': self.payload_size,
            # Older names (see the module docstring).
            'subtype': self.subtype,
            'byte_3': self.byte_3,
            'byte_4': self.byte_4,
            'tick_counter_lo': self.tick_counter_lo,
            'counter_b9': self.counter_b9,
            'varying_counter': self.varying_counter,
            'header_signature': self.header_signature,
            'sig_1227_ok': self.sig_1227_ok,
            'sub_counter': self.sub_counter,
            'meas_tag_0009_ok': self.meas_tag_0009_ok,
            'meas_counts': self.meas_counts,
            'byte_17': self.byte_17,
            'byte_18': self.byte_18,
            'byte_19': self.byte_19,
            'byte_20': self.byte_20,
            'byte_21': self.byte_21,
        }


@register(
    0x1482, domain="gnss",
    name="0x1482",
    description=(
        "PDSM position report callback (0x1482), 107 B / 111 B / 115 B: "
        "position (two encodings), GPS seconds, week / TOW, UTC time, "
        "altitude, heading, speed, position and velocity uncertainty, "
        "H/P/V(/T/G) DOP, PDSM client_id"
    ),
    version=13,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "Clean-room RE over our own captures: 327,786 records, 594 captures, "
        "35 modem models. The body is the 0x1383 position report behind a 0x00 "
        "version byte, 107 B, 115 B (with TDOP / GDOP) or 111 B (MC7700, four "
        "more bytes at 21). GPS seconds equal gps_week / gps_tow_ms on every "
        "record; position and altitude equal the same-epoch 0x1476 report on "
        "274,112 of 274,112; the PDOP and GDOP identities hold on every record "
        "that has DOPs. byte_27, byte_28, byte_30..33, byte_61, word_21 and the "
        "17-byte tail are exposed raw"
    ),
    source_url="",
    issues=(),
    # Every wire field, version to tail_raw; nine of them are raw (word_21,
    # byte_27, byte_28, byte_30..33, byte_61, tail_raw).
    fields_parsed=42,
    fields_identified=42,
    field_invariants={
        "version": {"enum": [0]},
        # Low half of the PDSM client_id (see _pdsm_client_ids.py).
        "subtype": {"enum": sorted(PDSM_CLIENT_IDS)},
        "payload_size": {"enum": [_SIZE_107, _SIZE_111, _SIZE_115]},
        # Date-independent: time_stamp_s against gps_week / gps_tow_ms.
        "gps_time_consistent": {"enum": [True]},
        "lat_deg": {"range": (-90.0, 90.0)},
        "lon_deg": {"range": (-180.0, 180.0)},
        "byte_27": {"enum": [0x00, 0x01]},
    },
)
def parse_0x1482(log_time: int, data: bytes) -> Diag0x1482 | None:
    n = len(data)
    if n not in _SIZE_CLASS:
        return None
    if data[0] != 0x00:
        return None
    client_id = unpack_from('<I', data, 1)[0]
    if client_id not in PDSM_CLIENT_IDS:
        return None
    # s: how far the fields from the altitude on are shifted (111 B).
    s = 4 if n == _SIZE_111 else 0
    has_tgdop = n == _SIZE_115
    utc = (90 if has_tgdop else 82) + s
    time_stamp_s = unpack_from('<I', data, 13)[0]
    return Diag0x1482(
        log_time=log_time,
        version=data[0],
        client_id=client_id,
        lat_is801=unpack_from('<i', data, 5)[0],
        lon_is801=unpack_from('<i', data, 9)[0],
        time_stamp_s=time_stamp_s,
        loc_unc_ang=data[17],
        loc_unc_a=data[18],
        loc_unc_p=data[19],
        opt_field_mask=data[20],
        word_21=unpack_from('<I', data, 21)[0] if s else None,
        altitude_raw=unpack_from('<h', data, 21 + s)[0],
        heading_raw=unpack_from('<H', data, 23 + s)[0],
        velocity_hor_raw=unpack_from('<H', data, 25 + s)[0],
        byte_27=data[27 + s],
        byte_28=data[28 + s],
        loc_unc_v=data[29 + s],
        byte_30=data[30 + s],
        byte_31=data[31 + s],
        byte_32=data[32 + s],
        byte_33=data[33 + s],
        utc_leap_s=data[34 + s],
        lat_ext=unpack_from('<i', data, 35 + s)[0],
        lon_ext=unpack_from('<i', data, 39 + s)[0],
        ext_unc_a_m=unpack_from('<H', data, 43 + s)[0],
        ext_unc_p_m=unpack_from('<H', data, 45 + s)[0],
        speed_hor_cms=unpack_from('<i', data, 47 + s)[0],
        vel_ver_cms=unpack_from('<i', data, 51 + s)[0],
        gps_tow_ms=unpack_from('<I', data, 55 + s)[0],
        gps_week=unpack_from('<H', data, 59 + s)[0],
        byte_61=data[61 + s],
        vel_unc_hor_cms=unpack_from('<I', data, 62 + s)[0],
        vel_unc_ver_cms=unpack_from('<I', data, 66 + s)[0],
        hdop_x10=unpack_from('<I', data, 70 + s)[0],
        pdop_x10=unpack_from('<I', data, 74 + s)[0],
        vdop_x10=unpack_from('<I', data, 78 + s)[0],
        tdop_x10=unpack_from('<I', data, 82)[0] if has_tgdop else None,
        gdop_x10=unpack_from('<I', data, 86)[0] if has_tgdop else None,
        utc_hour=data[utc],
        utc_minute=data[utc + 1],
        utc_sec_x100=unpack_from('<H', data, utc + 2)[0],
        utc_date=unpack_from('<I', data, utc + 4)[0],
        tail_raw=bytes(data[utc + 8:]),
        size_class=_SIZE_CLASS[n],
        payload_size=n,
        # Older names, at their old fixed offsets on every size.
        subtype=client_id & 0xFFFF,
        byte_3=data[3],
        byte_4=data[4],
        tick_counter_lo=int.from_bytes(data[5:8], 'little'),
        counter_b9=data[9],
        varying_counter=time_stamp_s & 0xFFFFFF,
        header_signature=time_stamp_s >> 24,
        sig_1227_ok=data[33] == 39 and data[34] == 18,
        sub_counter=unpack_from('<H', data, 35)[0],
        meas_tag_0009_ok=unpack_from('<H', data, 60)[0] == 9,
        meas_count_0=data[62],
        meas_count_1=data[66],
        meas_count_2=data[70],
        meas_count_3=data[74],
        meas_count_4=data[78],
        meas_count_5=data[82],
        meas_count_6=data[86],
        byte_17=data[17],
        byte_18=data[18],
        byte_19=data[19],
        byte_20=data[20],
        byte_21=data[21],
        body_raw=bytes(data[16:]),
    )
