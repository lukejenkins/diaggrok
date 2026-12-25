"""GNSS Client-API location report parser (0x1C8F).

Canonical log name: ``LOG_GNSS_CLIENT_API_LOCATION_REPORT``.

Full decode: every byte of the 2240-byte v=0x0A payload is assigned to a
named field.  The record is a flat, packed (unaligned) little-endian GNSS
position-fix struct — not a TLV / QMI-IDL descriptor table, and not an
AT-forwarder state beacon despite the embedded ``atfwd_daemon`` string.
Reverse-engineered from 8,061 records across 26 RM520N-GL captures on two
firmware builds (23 + 3); the layout is byte-identical across both.
Cross-validated against the 0x1476 position stream (lat/lon/alt
r=1.0000000) and against AT+QGPSLOC=2 polls (HDOP / MSL-alt / nsat / lat /
lon all matched 100 % on 1,735 time-aligned epochs).

F3 grounding (v0x0a)
--------------------
The GNSS engine prints each fix it produces: ``gm_core.c`` ``Got position
update, :Lat:%f Long:%f Alt: %f Heading: %f FixTime %u`` (lat/lon in RADIANS,
FixTime = GPS TOW ms). The join key is ``gps_tow_ms == FixTime``, not DIAG
time: this client-API stream can run minutes behind the engine (a ~765 s
backlog on one survey capture). All **8** F3-bearing captures were joined
capture-wide (3,232 records). On 5 RM520N-GL GNSS edge-case captures
(warm/cold start, driven via AT and QMI), **671** records join a same-TOW fix
print (111/112, 124/124, 261/261, 6/6, and 169/2,184 on the cold-start AT run
whose records mostly predate the F3 window). For every one,
``latitude_deg`` / ``longitude_deg`` agree to <= 2.9e-5 deg (the print's own
6-decimal-radian resolution is 5.7e-5 deg) and ``altitude_ellipsoid_m`` to
<= 6.1e-5 m. The record lands a median ~10 ms after the print. The other 3
captures have no same-TOW print because their record stream lags the engine
(uninformative, not contradictory). The firmware's own fix print is thus a
per-epoch oracle alongside the AT+QGPSLOC / 0x1476 validation.

Struct map (payload offsets, all little-endian)
-----------------------------------------------

===== record + time header =====
* 0x000 u8  version              = 0x0A (Layer-1 gate).
* 0x001 u8  motion_fix_state     3-way iff 8,061/8,061: 0x77 stationary
  (speed==0), 0xFF moving (speed>0), 0x33 velocity-solution-invalid
  (velocity/vel-unc/speed-unc all zeroed; the ``velocity_solution_marker``
  at 0x03D also flips).  Nibble-mirrored bit mask; only {0011,0111,1111}
  observed.  This is not a session id; the session key is
  ``engine_start_monotonic_ns`` at 0x8B4.
* 0x002 u8  const_0x07           = 0x07 (Layer-1 gate).
* 0x003 u64 utc_timestamp_ms     UTC milliseconds since the Unix epoch,
  GPS-derived.  Exact identity in 8,061/8,061:
  ``== 315964800000 + gps_week*604800000 + gps_tow_ms - 18000`` (18000 ms =
  GPS-UTC leap seconds).  When ``gps_week`` is stored mod-1024 (time not yet
  resolved — see ``time_week_confidence``), this value is 1024 weeks in the
  past; add 1024*604800000 ms to recover wall time.  This is one u64; it
  is not a token + counter + constant split.

===== position (packed f64 triplet, unaligned) =====
* 0x00B f64 latitude_deg         WGS84 degrees.
* 0x013 f64 longitude_deg        WGS84 degrees.
* 0x01B f64 altitude_ellipsoid_m height above the WGS84 ellipsoid.

===== motion + horizontal accuracy =====
* 0x023 f32 speed_2d_mps         Horizontal speed.  An INDEPENDENT firmware
  output (truncated to 0.01 m/s with a 0.15 m/s zero-clamp) — NOT
  ``hypot(vel_n, vel_e)``; do not derive it.
* 0x027 f32 heading_deg          Course over ground, 0.1°-quantised, 0..360.
  Independent filtered estimate; tracks ``atan2(vel_e, vel_n)`` to a median
  0.03° but deviates during dynamics (forced 0 when stationary).
* 0x02B f32 horizontal_unc_m     Circular horizontal position uncertainty.
* 0x02F f32 vertical_unc_m       Vertical position uncertainty.
* 0x033 f32 speed_unc_mps        == f32-pipeline ``hypot(vel_unc_n,
  vel_unc_e)`` bit-exact 8,061/8,061.
* 0x037 f32 heading_unc_deg      == 0 iff speed == 0 (8,061/8,061).

===== small constant/marker block =====
* 0x03B u16 const_1_0x3b         = 1.
* 0x03D f32 velocity_solution_marker  4.88e-4 normally; 3.68e-4 in exactly
  the 45 ``motion_fix_state==0x33`` (velocity-invalid) records.
* 0x041 u32 const_6              = 6.

===== altitude MSL + DOPs + declination =====
* 0x045 f32 altitude_msl_m       Height above mean sea level.  ==
  ``AT+QGPSLOC=2`` altitude 100 % of joined polls; altitude_ellipsoid_m minus
  the geoid undulation at the fix.
* 0x049 f32 pdop / 0x04D f32 hdop / 0x051 f32 vdop / 0x055 f32 gdop /
  0x059 f32 tdop.  0.1-quantised.  Assignment is the UNIQUE survivor of all
  120 label permutations under (HDOP==AT-hdop, H<=P<=G, hypot(H,V)~P,
  hypot(P,T)~G).
* 0x05D f32 magnetic_deviation_deg  Magnetic declination at the fix, degrees;
  0 on the velocity-invalid rows and on every v0x12 report without a GNSS fix.

===== fix reliability + uncertainty ellipse =====
* 0x061 u32 horizontal_reliability / 0x065 u32 vertical_reliability
  enum {2,3,4}; equal to each other in 8,061/8,061.
* 0x069 f32 horiz_unc_semi_major_m / 0x06D f32 horiz_unc_semi_minor_m
  (semi_major >= semi_minor 8,061/8,061).
* 0x071 f32 horiz_unc_azimuth_deg   Azimuth of the ellipse major axis;
  5.625°-quantised (=180/32; 32 distinct values).
* 0x075 f32 horiz_unc_north_m / 0x079 f32 horiz_unc_east_m  FIRMWARE-DERIVED
  from (semi_major, semi_minor, azimuth) via ``hypot(smaj*cos(a),
  smin*sin(a))`` — but the firmware feeds the azimuth DEGREE value to
  sin/cos AS RADIANS (a units bug), so these equal the true North/East
  uncertainties only when azimuth==0 (or the ellipse is circular).
  Consumers wanting real N/E uncertainty should recompute from the ellipse.

===== velocity (NEU) + velocity uncertainty (NEU) =====
* 0x07D f32 vel_north_mps / 0x081 f32 vel_east_mps / 0x085 f32 vel_up_mps.
  vel_north == 0x1476 vel_n, vel_east == 0x1476 vel_e (bit-exact).
* 0x089 f32 vel_unc_north_mps / 0x08D f32 vel_unc_east_mps /
  0x091 f32 vel_unc_up_mps.

===== SVs-used bitmasks (three packed u64) =====
* 0x095 u64 gps_svs_used_mask      bit i set  <=> GPS PRN (i+1) used in fix.
* 0x09D u64 glonass_svs_used_mask  bit i set  <=> GLONASS slot (i+1) used
  (unified sv_id = slot + 64, so bit = sv_id - 65).
* 0x0A5 u64 galileo_svs_used_mask  bit i set  <=> Galileo E(i+1) used
  (unified sv_id = 300 + E-PRN, so bit = sv_id - 301).
  Each mask reproduces its constellation's SVs in the ``sv_signals`` table
  exactly (both directions), and ``popcount`` over the three ==
  ``n_svs_used_in_fix`` == AT nsat.  (A nonzero byte at 0x0A9 is Galileo
  bit 32 = E33, not a separate flag.)

===== reserved + week/tow + clock-bias =====
* 0x0AD u64 beidou_svs_used_mask  bit i set  <=> BeiDou C(i+1) used (unified
  sv_id = 200 + PRN, so bit = sv_id - 201). 0 on every v0x0a record; populated
  on v0x12 GNSS fixes (parser v7), see below.
* 0x0B5..0x0C8  reserved (0 on every record of both versions).
* 0x0C9 u32 const_1_0xc9 = 1.  0x0CD..0x118 reserved (0).
* 0x119 u32 const_1_0x119 = 1.  0x11D u32 const_0x0f = 0x0F.
* 0x121 u16 gps_week    Raw; mod-1024 when time is unresolved.
* 0x123 u32 gps_tow_ms  GPS time-of-week ms (< 604 800 000).
* 0x127 f32 receiver_clock_bias_ms  Session-quasi-constant, |value| < 0.5 ms
  in steady state; jumps by an integer 6..8 ms during time-uncertainty
  spikes (millisecond-ambiguity).
* 0x12B f32 time_unc    Time uncertainty; byte-identical to the copy at
  0x81A (8,061/8,061).
* 0x12F..0x136 reserved (0).

===== SV/signal used-in-fix table =====
* 0x137 u8 stale_pad_byte    Uninitialised (leftover heap/NMEA text).
* 0x138 u8 n_sv_signal_entries   Count of table entries below (3..30
  observed; capacity 176).
* 0x139 sv_signals[176], 10 bytes each, packed:
  ``{u32 signal_mask, u32 sv_system, u16 sv_id}``.
  signal_mask is always a single bit ∈ {0x01 GPS L1 C/A, 0x08 GPS L5,
  0x10 GLONASS G1, 0x40 Galileo E1, 0x80 Galileo E5a}, plus on v0x12
  {0x10000 BeiDou B1I, 0x20000 BeiDou B1C, 0x200000 BeiDou B2a}; sv_system ∈
  {1 GPS, 2 Galileo, 5 GLONASS, 6 BeiDou}; sv_id is the unified GNSS SV number.
  Entries beyond ``n_sv_signal_entries`` are zero-filled through 0x818
  (8,061/8,061).  A dual-signal SV (e.g. GPS L1+L5) appears as two entries
  but one mask bit — so ``n_sv_signal_entries`` >= ``n_svs_used_in_fix``.

===== time / clock status block =====
* 0x819 u8 gps_utc_leap_s = 18.
* 0x81A f32 time_unc_dup   == 0x12B.
* 0x81E u32 n_svs_used_in_fix  Unique SVs used in the fix (see masks/table).
* 0x822 u8 pad (0).
* 0x823 u64 time_since_boot_ns   ~1 GHz monotonic ns since boot; locked to
  ``qtimer_ticks`` (ratio 1e9/19.2e6 = 52.083).
* 0x82B u32 const_1_0x82b = 1.  0x82F u32 const_1_0x82f = 1.
* 0x833 f32 time_week_confidence  [0.01..0.99]; 0.01 whenever the GPS week
  is mod-1024-ambiguous, ramps to 0.99 once time is resolved.
* 0x837..0x856 reserved (0).
* 0x857 u64 qtimer_ticks_19p2mhz  19.2 MHz QTimer since power-on.
* 0x85F..0x866 reserved (0).

===== LOC client name + report tail =====
* 0x867 char[32] loc_client_name  ``atfwd_daemon<NNN>`` + NUL (16 bytes),
  the registered GNSS-LOC client (the AT+QGPS* forwarder daemon).  <NNN> is
  a small per-registration id (survives warm GNSS restart, changes on
  reboot, NOT unique).  Bytes 16..31 of this buffer (payload 0x877..0x886)
  are UNINITIALISED heap residue — frequently recycled bytes of the modem's
  own recent NMEA stream (verbatim-matched to the modem NMEA within ~15 s;
  a minor privacy leak).  It is surfaced as ``nmea_fragments`` for audit
  only and carries no report semantics.
* 0x887 u8 report_class_flag   1 = steady-state 1 Hz tracking fix (8,034);
  0 = provisional / asynchronous fix (27: 60 s single-shot, week-resync, or
  pre-convergence).  Same struct layout either way.
* 0x888 u8 const_0xff = 0xFF.  0x889..0x8A3 reserved (0).
* 0x8A4 u64 report_monotonic_ns   Monotonic ns latched at report assembly.
  On one firmware build it leads ``time_since_boot_ns`` by ~19 ms; on the
  other it is a separate suspend-halting clock domain that can lag by hours — do NOT
  assume a fixed offset.
* 0x8AC u64 clock_unc_ns   65 ns steady state; 5,000,000 (5 ms) once, right
  after an airplane-mode clock re-init.  (u32+pad indistinguishable in
  corpus; u64 by analogy with the neighbours.)
* 0x8B4 u64 engine_start_monotonic_ns   The GNSS session key: monotonic ns
  latched at the most recent GNSS engine/session start.  Constant within a
  session, steps at a warm GNSS restart, resets on reboot.
* 0x8BC u32 const_2 = 2.

Fields added in parser v5, decoded on both versions
---------------------------------------------------
* 0x001 u16 location_flags   A validity bitmask, next section.
  ``motion_fix_state`` is its low byte; v0x0a's high byte is the 0x07 Layer-1
  byte (0x0733 / 0x0777 / 0x07FF). v0x12: 0x4F77 (GNSS fix), 0x4F73 (coarse
  position, no speed) or 0x4600 (no position).
* 0x03B u16 tech_mask        (CANDIDATE name) A bitmask of what produced the
  position. Bit 0 is set on exactly the records with SVs used in the fix, bit 1
  on exactly the records with a position and no SV used (16,249 / 16,249, both
  versions). Bit 11 is seen only together with bit 1 (0x802, 286 records in two
  v0x12 captures) and is unnamed. 0 on the no-position reports.
* 0x03D u32 info_flags_raw   The bytes v0x0a reads as the f32
  ``velocity_solution_marker``. They behave as a bitmask: the v0x12 value
  0x187FE4FB is a strict bit-subset of v0x0a's 0x39FFE5FF (it clears bits
  2/8/23/24/29). The f32 view is kept on v0x0a for compatibility. Two
  groups hold on all 16,249 records: bit 2 is set exactly when
  ``magnetic_deviation_deg`` is non-zero, and bits 16..21 are all set exactly
  when the NEU velocity uncertainties are populated.
* 0x041 u32 u32_0x41         Raw (v0x0a 6; v0x12 0xC06 on a GNSS fix, 0xC04 on a
  coarse position, 4 with no position).
* 0x0C9 u32 pos_tech_mask    (CANDIDATE) Equal to tech_mask on every record
  (v0x0a ``const_1_0xc9``).

location_flags is a validity bitmask (parser v7)
------------------------------------------------
Each low bit says whether one field of the report is valid. Measured over
13,193 v0x0a and 3,056 v0x12 records, with no exception:

  bit  field                     clear => zero   set => non-zero
  ---  ------------------------  --------------  -------------------------
   0   latitude / longitude      yes             yes
   1   altitude_ellipsoid_m      yes             no (0 on a coarse position)
   2   speed_2d_mps              yes             no (0 when stationary)
   3   heading_deg               yes             no (one moving record at 0)
   4   horizontal_unc_m          yes             yes
   5   vertical_unc_m            yes             yes
   6   speed_unc_mps             yes             yes
   7   heading_unc_deg           yes             yes
   8   utc_timestamp_ms          yes             yes

The six values seen separate some of these bits and not others. 0x0733 clears
2 and 6 (and 3 and 7), 0x4F73 clears 2 but not 6, and 0x0777 clears 3 and 7
together. Bits 0, 1, 4, 5 and 8 clear only on the no-position reports, so which
of those five is which rests on the low byte following the public Android GNSS
HAL location-flag order, which every separated bit fits. Bits 9 and 10 are set
on every record, bit 14 on every v0x12 record, and bit 11 on every v0x12 record
with a position: they are unnamed.

``location_flags_mismatch`` is the check: the bits that contradict their field
under the table, plus any set bit never seen in the corpus. It is 0 on all
16,249 records. A new flag combination that agrees with its own fields passes;
one that does not is reported. ``tech_mask_mismatch`` does the same for
``tech_mask`` (bit 0 against ``n_svs_used_in_fix``, and unseen bits).

v0x12 (Inseego FX4200 SDX72, HLA-2.27.1_App-1.079.6) — 2287 B
-------------------------------------------------------------
3,056 records in 20 captures of one modem. Offsets 0x000..0x81D are
the v0x0a layout, unchanged. Every tail field from ``time_since_boot_ns`` on
sits **2 bytes later** (0x825, 0x82D/0x831, 0x835, 0x859, name 0x869,
report_class 0x889, 0xFF marker 0x88A, 0x8A6, 0x8AE, 0x8B6, const 2 0x8BE).
n_svs_used_in_fix stays at 0x81E (it equals the SV table's distinct SVs on
1,128 / 1,128 fixes), so the 2 inserted bytes are zero padding after it.
New in v6: u8 0x892, raw ``u8_0x892``. It is 0 on the 1,128 GNSS fixes, 1 on the
1,922 coarse positions and 2 on the 6 no-position reports.
v5 read it as part of a zero run. Also new: u8 0x88B, raw ``u8_after_ff``
(0x0E on every record), and a 45 B
extension at 0x8C2..0x8EE (raw ``v12_extension``; only 0x8EA is ever non-zero,
=0x0E on 90 records). The client name is ``location_client_api_testapp<NNNN>``
and fills the whole char[32] (31 chars + NUL), so there is no residue window.

Three kinds of report:

* **GNSS fix** (location_flags 0x4F77, tech_mask 1; 1,128 records, 9 captures,
  all stationary: speed 0). 13..22 SVs used, HDOP 0.5..0.9, horizontal_unc
  ~10 m, reliability 3 or 4, report_class_flag 1, time_unc 1.7e-5..4.5e-5. The
  v0x0a identities hold on 1,128 / 1,128: H<=P<=G and both DOP hypot laws, the
  used-SV masks equal the SV table both ways, and popcount over the four masks
  == n_svs_used_in_fix. clock_unc_ns reads 131,072,000,000 on all of them
  (5,000,000 on the other two kinds); unexplained.
* **Coarse position** (0x4F73, tech_mask 2 on 1,636 records and 0x802 on 286).
  One static position: lat/lon f64 with the 3 low mantissa bytes zero,
  ellipsoid altitude 0, MSL altitude 17.0 m, horizontal_unc ~605 km and up, a
  circular ellipse (semi-major == semi-minor == N == E), vertical_unc 6000 m,
  reliability 3, report_class_flag 0, empty SV table, n_sv 0. The uncertainty
  climbs by ~23 m per record on both 0x802 captures, but it climbs the same way
  on tech_mask 2 captures, so that is not what bit 11 marks.
* **No position** (0x4600; 6 records): reliability 0, every position field 0.

The time and speed identities hold on all 3,050 reports with a position:
``utc_timestamp_ms == GPS-epoch + week*604800000 + tow - 18000`` and
``speed_unc == hypot(vel_unc_n, vel_unc_e)``. time_week_confidence is 0 on every
v0x12 record. Reports are 1 Hz.

BeiDou (parser v7): 9,074 table entries carry sv_system 6 with sv_id 211..237,
and the u64 at 0x0AD reproduces them exactly on 1,128 / 1,128 fixes (bit =
sv_id - 201). Joined by SV and signal to the latest preceding 0x1C90 SV report
(1,127 fixes have one), all 29,143 entries of the four systems match, none
missing: sv_system 6 is that report's BeiDou, and signal bits 0x10000 / 0x20000
/ 0x200000 sit on 1561.098 / 1575.42 / 1176.45 MHz (B1I / B1C / B2a). Up to
parser v6 system 6 was named "QZSS" from convention, which was wrong.

Ground truth (v0x12):

* **F3 1:1 (record boundary).** ``LocationClientApiDiag.cpp:1571`` ``onReceive
  Rcvd msg id: 13 E_LOCAPI_LOCATION_INFO_MSG_ID, sockname: locapiservice``.
  The count equals the record count on 9/9 sessions checked (1,641 = 1,641). An
  order-preserving zip pairs every print with a record a median 0 DIAG ticks
  away (max 16). ``payload size: 6896`` is the IPC struct size, constant, so
  it is not a join key.
* **APPS text dump (value join).** On 232 0x1C90 v0x07 records the stale tail
  holds the client's text dump of a location report. Joined on
  ``systemMsec == gps_tow_ms``, 232/232 agree exactly: ``systemWeek`` ==
  gps_week; ``systemClkTimeUncMs`` == time_unc; ``leapSeconds`` ==
  gps_utc_leap_s; ``elapsedRealTimeNs`` == report_monotonic_ns (0x8A6, which
  confirms the +2 shift); ``elapsedRealTimeUncNs`` == clock_unc_ns (0x8AE); and
  ``conformityIndex`` == the f32 at 0x835 (named ``time_week_confidence`` here
  from v0x0a; that field is probably the conformity index, CANDIDATE). The
  dump's ``leapSecondsUnc`` (0) is not 0x88B (0x0E).
* ``0x60`` events: GNSS session lifecycle only, no position field. The
  black-box oracle ran on ``04_sim_power_cycle`` and printed
  nothing for this code.

Log name: LOG_GNSS_CLIENT_API_LOCATION_REPORT
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from struct import unpack_from
from typing import Any

from diaggrok.registry import register


GNSS_LOC_REPORT_1C8F_SIZE = 2240
QMI_ATFWD_1C8F_SIZE = 2240  # legacy alias (kept for back-compat with v1 callers)
_VERSION_BYTE = 0x0A
_SPEC_BYTE = 0x07

# v0x12 (Inseego FX4200 SDX72): 2287 B. Offsets 0x000..0x81D are the
# v0x0a layout unchanged; every tail field from time_since_boot_ns on sits
# TAIL_SHIFT_V12 bytes later, and 0x8C2..0x8EE is new (45 B, raw).
V12_VERSION_BYTE = 0x12
V12_SIZE = 2287
TAIL_SHIFT_V12 = 2
_V12_EXTENSION_OFFSET = 0x8C2
# v0x12 u8 @0x892, live inside the run v5 read as zero padding (found by the
# diagspec per-version byte audit). Raw: no oracle names it yet.
_V12_U8_0X892_OFFSET = 0x892
# version byte -> (payload size, tail shift)
_LAYOUTS = {_VERSION_BYTE: (GNSS_LOC_REPORT_1C8F_SIZE, 0), V12_VERSION_BYTE: (V12_SIZE, TAIL_SHIFT_V12)}

# SV/signal used-in-fix table (0x139): 176 slots × 10 bytes, packed.
_SV_TABLE_OFFSET = 0x139
_SV_TABLE_STRIDE = 10
_SV_TABLE_CAPACITY = 176
_SV_TABLE_END = _SV_TABLE_OFFSET + _SV_TABLE_STRIDE * _SV_TABLE_CAPACITY  # 0x819

# LOC-client name buffer (0x867): char[32] = 16 B name + 16 B residue.
_NAME_OFFSET = 0x867
_NAME_LEN = 16
_RESIDUE_OFFSET = _NAME_OFFSET + _NAME_LEN  # 0x877
_RESIDUE_LEN = 16
_NAME_PREFIX = "atfwd_daemon"

# sv_system enum: observed values only; any other value prints as its number.
# 6 is BeiDou on 9,074 / 9,074 entries (sv_id range and used-SV mask, and the
# 0x1C90 SV report's constellation and carrier for the same SV and signal).
_SV_SYSTEM_NAMES = {
    1: "GPS",
    2: "GALILEO",
    5: "GLONASS",
    6: "BEIDOU",
}
# signal_mask single-bit enum: observed values only.
_SIGNAL_NAMES = {
    0x01: "GPS_L1CA",
    0x08: "GPS_L5",
    0x10: "GLONASS_G1",
    0x40: "GALILEO_E1",
    0x80: "GALILEO_E5A",
    0x10000: "BEIDOU_B1I",    # 1561.098 MHz (v0x12)
    0x20000: "BEIDOU_B1C",    # 1575.42 MHz (v0x12)
    0x200000: "BEIDOU_B2A",   # 1176.45 MHz (v0x12)
}
# Per-constellation unified-sv_id → mask-bit base (bit = sv_id - base).
_MASK_BASE = {1: 1, 5: 65, 2: 301, 6: 201}

# location_flags validity bits: (bit, fields, set => non-zero). A clear bit
# always means zero fields. See "location_flags is a validity bitmask" above.
_LOCATION_FLAG_FIELDS = (
    (0, ("latitude_deg", "longitude_deg"), True),
    (1, ("altitude_ellipsoid_m",), False),
    (2, ("speed_2d_mps",), False),
    (3, ("heading_deg",), False),
    (4, ("horizontal_unc_m",), True),
    (5, ("vertical_unc_m",), True),
    (6, ("speed_unc_mps",), True),
    (7, ("heading_unc_deg",), True),
    (8, ("utc_timestamp_ms",), True),
)
# Union of every location_flags value seen (0x0733 / 0x0777 / 0x07FF / 0x4600 /
# 0x4F73 / 0x4F77): bits 12, 13 and 15 have never been set.
_LOCATION_FLAGS_SEEN = 0x4FFF
# Union of every tech_mask value seen (0 / 1 / 2 / 0x802).
_TECH_MASK_GNSS = 0x0001
_TECH_MASK_SEEN = 0x0803

# Embedded NMEA sentence-fragment marker inside the residue window. These are
# uninitialised-heap leakage, NOT a report field — surfaced only for the ASCII
# audit + privacy documentation. Truncated (16-byte window), never checksum-
# valid.
_NMEA_FRAGMENT = re.compile(rb"\$G[A-Z]{4},[\x20-\x7e]*")

# Unix-epoch ms of the GPS epoch (1980-01-06) and the GPS-UTC leap offset used
# by the on-wire utc_timestamp_ms identity.
_GPS_EPOCH_UNIX_MS = 315964800000
_WEEK_MS = 604800000
_LEAP_MS = 18000


@dataclass
class SvSignal:
    """One (SV, signal) entry from the used-in-fix table at 0x139."""

    signal_mask: int
    sv_system: int
    sv_id: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "signal_mask": self.signal_mask,
            "signal": _SIGNAL_NAMES.get(self.signal_mask, f"0x{self.signal_mask:02x}"),
            "sv_system": self.sv_system,
            "system": _SV_SYSTEM_NAMES.get(self.sv_system, str(self.sv_system)),
            "sv_id": self.sv_id,
        }


@dataclass
class Diag0x1C8F:
    """0x1C8F GNSS Client-API location report (v0x0a 2240 B, v0x12 2287 B)."""

    log_time: int
    version: int
    motion_fix_state: int | None   # v0x0a only (low byte of location_flags)
    utc_timestamp_ms: int
    latitude_deg: float
    longitude_deg: float
    altitude_ellipsoid_m: float
    speed_2d_mps: float
    heading_deg: float
    horizontal_unc_m: float
    vertical_unc_m: float
    speed_unc_mps: float
    heading_unc_deg: float
    velocity_solution_marker: float | None   # v0x0a only; see info_flags_raw
    altitude_msl_m: float
    pdop: float
    hdop: float
    vdop: float
    gdop: float
    tdop: float
    magnetic_deviation_deg: float
    horizontal_reliability: int
    vertical_reliability: int
    horiz_unc_semi_major_m: float
    horiz_unc_semi_minor_m: float
    horiz_unc_azimuth_deg: float
    horiz_unc_north_m: float
    horiz_unc_east_m: float
    vel_north_mps: float
    vel_east_mps: float
    vel_up_mps: float
    vel_unc_north_mps: float
    vel_unc_east_mps: float
    vel_unc_up_mps: float
    gps_svs_used_mask: int
    glonass_svs_used_mask: int
    galileo_svs_used_mask: int
    gps_week: int
    gps_tow_ms: int
    receiver_clock_bias_ms: float
    time_unc: float
    n_sv_signal_entries: int
    sv_signals: list[SvSignal]
    gps_utc_leap_s: int
    n_svs_used_in_fix: int
    time_since_boot_ns: int
    time_week_confidence: float
    qtimer_ticks_19p2mhz: int
    loc_client_name: str
    loc_client_instance: int
    name_buffer_residue: bytes
    nmea_fragments: list[str]
    report_class_flag: int
    report_monotonic_ns: int
    clock_unc_ns: int
    engine_start_monotonic_ns: int
    payload_size: int
    # --- added for v0x12; populated on both versions ---
    location_flags: int = 0         # u16 @0x01, validity bitmask (_LOCATION_FLAG_FIELDS)
    tech_mask: int = 0              # u16 @0x3B, bitmask: bit 0 GNSS fix, bit 1 coarse position (CANDIDATE)
    info_flags_raw: int = 0         # u32 @0x3D, raw bitmask (v0x12 value is a bit-subset of v0x0a's)
    u32_0x41: int = 0               # u32 @0x41, raw (v0x0a 6, v0x12 0xC06 / 0xC04 / 4)
    pos_tech_mask: int = 0          # u32 @0xC9: equals tech_mask on every record (CANDIDATE)
    u8_after_ff: int = 0            # u8 right after the 0xFF marker (v0x0a 0, v0x12 0x0E)
    v12_extension: bytes = b""      # v0x12 0x8C2..0x8EE (45 B, raw; only byte 0x8EA ever non-zero)
    # --- added in v6: a live v0x12 byte v5 dropped inside a zero run ---
    u8_0x892: int | None = None     # v0x12 u8 @0x892, raw (None on v0x0a)
    # --- added in v7: BeiDou SVs used, live on v0x12 GNSS fixes ---
    beidou_svs_used_mask: int = 0   # u64 @0xAD, bit i <=> sv_id 201+i (0 on every v0x0a record)

    # --- derived checks --------------------------------------------------
    @property
    def location_flags_mismatch(self) -> int:
        """location_flags bits that contradict the record; 0 when it is consistent.

        A clear bit whose field is non-zero, a set bit whose field is zero where
        zero is not a valid reading, or a set bit never seen in the corpus.
        """
        bad = self.location_flags & ~_LOCATION_FLAGS_SEEN
        for bit, fields, set_means_nonzero in _LOCATION_FLAG_FIELDS:
            populated = any(getattr(self, f) != 0 for f in fields)
            if self.location_flags >> bit & 1:
                if set_means_nonzero and not populated:
                    bad |= 1 << bit
            elif populated:
                bad |= 1 << bit
        return bad

    @property
    def tech_mask_mismatch(self) -> int:
        """tech_mask bits that contradict the record; 0 when it is consistent.

        Bit 0 (GNSS) must be set exactly when SVs were used in the fix; any other
        reported bit is one never seen in the corpus.
        """
        bad = self.tech_mask & ~_TECH_MASK_SEEN
        if bool(self.tech_mask & _TECH_MASK_GNSS) != (self.n_svs_used_in_fix > 0):
            bad |= _TECH_MASK_GNSS
        return bad

    # --- derived helpers -------------------------------------------------
    def used_prns(self) -> dict[str, list[int]]:
        """Unified sv_ids used in the fix, per constellation, from the masks."""
        out: dict[str, list[int]] = {}
        for name, mask, base in (
            ("GPS", self.gps_svs_used_mask, 1),
            ("GLONASS", self.glonass_svs_used_mask, 65),
            ("GALILEO", self.galileo_svs_used_mask, 301),
            ("BEIDOU", self.beidou_svs_used_mask, 201),
        ):
            svs = [base + i for i in range(64) if (mask >> i) & 1]
            if svs:
                out[name] = svs
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Diag0x1C8F",
            "log_time": self.log_time,
            "version": self.version,
            "motion_fix_state": self.motion_fix_state,
            "utc_timestamp_ms": self.utc_timestamp_ms,
            "latitude_deg": self.latitude_deg,
            "longitude_deg": self.longitude_deg,
            "altitude_ellipsoid_m": self.altitude_ellipsoid_m,
            "altitude_msl_m": self.altitude_msl_m,
            "speed_2d_mps": self.speed_2d_mps,
            "heading_deg": self.heading_deg,
            "horizontal_unc_m": self.horizontal_unc_m,
            "vertical_unc_m": self.vertical_unc_m,
            "speed_unc_mps": self.speed_unc_mps,
            "heading_unc_deg": self.heading_unc_deg,
            "velocity_solution_marker": self.velocity_solution_marker,
            "pdop": self.pdop,
            "hdop": self.hdop,
            "vdop": self.vdop,
            "gdop": self.gdop,
            "tdop": self.tdop,
            "magnetic_deviation_deg": self.magnetic_deviation_deg,
            "horizontal_reliability": self.horizontal_reliability,
            "vertical_reliability": self.vertical_reliability,
            "horiz_unc_semi_major_m": self.horiz_unc_semi_major_m,
            "horiz_unc_semi_minor_m": self.horiz_unc_semi_minor_m,
            "horiz_unc_azimuth_deg": self.horiz_unc_azimuth_deg,
            "horiz_unc_north_m": self.horiz_unc_north_m,
            "horiz_unc_east_m": self.horiz_unc_east_m,
            "vel_north_mps": self.vel_north_mps,
            "vel_east_mps": self.vel_east_mps,
            "vel_up_mps": self.vel_up_mps,
            "vel_unc_north_mps": self.vel_unc_north_mps,
            "vel_unc_east_mps": self.vel_unc_east_mps,
            "vel_unc_up_mps": self.vel_unc_up_mps,
            "gps_svs_used_mask": self.gps_svs_used_mask,
            "glonass_svs_used_mask": self.glonass_svs_used_mask,
            "galileo_svs_used_mask": self.galileo_svs_used_mask,
            "used_prns": self.used_prns(),
            "gps_week": self.gps_week,
            "gps_tow_ms": self.gps_tow_ms,
            "receiver_clock_bias_ms": self.receiver_clock_bias_ms,
            "time_unc": self.time_unc,
            "n_sv_signal_entries": self.n_sv_signal_entries,
            "sv_signals": [sv.to_dict() for sv in self.sv_signals],
            "gps_utc_leap_s": self.gps_utc_leap_s,
            "n_svs_used_in_fix": self.n_svs_used_in_fix,
            "time_since_boot_ns": self.time_since_boot_ns,
            "time_week_confidence": self.time_week_confidence,
            "qtimer_ticks_19p2mhz": self.qtimer_ticks_19p2mhz,
            "loc_client_name": self.loc_client_name,
            "loc_client_instance": self.loc_client_instance,
            "name_buffer_residue": self.name_buffer_residue.hex(),
            "nmea_fragments": list(self.nmea_fragments),
            "report_class_flag": self.report_class_flag,
            "report_monotonic_ns": self.report_monotonic_ns,
            "clock_unc_ns": self.clock_unc_ns,
            "engine_start_monotonic_ns": self.engine_start_monotonic_ns,
            "payload_size": self.payload_size,
            "location_flags": self.location_flags,
            "tech_mask": self.tech_mask,
            "info_flags_raw": self.info_flags_raw,
            "u32_0x41": self.u32_0x41,
            "pos_tech_mask": self.pos_tech_mask,
            "u8_after_ff": self.u8_after_ff,
            "v12_extension": self.v12_extension.hex(),
            "u8_0x892": self.u8_0x892,
            "beidou_svs_used_mask": self.beidou_svs_used_mask,
            "location_flags_mismatch": self.location_flags_mismatch,
            "tech_mask_mismatch": self.tech_mask_mismatch,
        }


_NAME_INSTANCE = re.compile(r"(\d+)$")


def _read_name(data: bytes, offset: int = _NAME_OFFSET,
               length: int = _NAME_LEN) -> tuple[str, int]:
    """Return (client name, small instance id) from the client-name buffer.

    v0x0a: ``atfwd_daemon<NNN>`` in the first 16 B of a char[32] at 0x867.
    v0x12: ``location_client_api_testapp<NNNN>`` fills the whole char[32] at
    0x869 (31 chars + NUL). The instance id is the trailing decimal run.
    """
    raw = data[offset : offset + length]
    null = raw.find(b"\x00")
    name = raw[: null if null != -1 else length].decode("ascii", errors="replace")
    m = _NAME_INSTANCE.search(name)
    instance = int(m.group(1)) if m and len(name) > len(m.group(1)) else -1
    return name, instance


def _extract_nmea_fragments(residue: bytes) -> list[str]:
    """Embedded NMEA fragments inside the 16-byte name-buffer residue window.

    These are uninitialised heap leakage (recycled NMEA text), not a report
    field — always truncated, never checksum-valid. Surfaced for the ASCII
    audit + privacy documentation only.
    """
    return [m.group().decode("ascii", errors="replace")
            for m in _NMEA_FRAGMENT.finditer(residue)]


# --- Ground-truth recipe ------------------------------------------------
# Built offline from the corpus RE + the paired AT+QGPSLOC / LG290P streams
# in the GNSS comparison captures. Field statuses are `partial` where a
# corpus AT/anchor cross-check already holds, `hypothesis` otherwise; only a
# fresh hardware run may promote these to `verified`. Keyed to the RM520N-GL
# (the only modem that emits v0x0a; the Inseego FX4200 emits v0x12 and has no
# recipe yet).

@register(
    0x1C8F, domain="gnss",
    name="0x1C8F",
    description=(
        "GNSS Client-API location report (LOG_GNSS_CLIENT_API_LOCATION_"
        "REPORT) — 2240 B fixed, v=0x0A. Full flat little-endian position-fix "
        "struct: UTC-ms timestamp, f64 lat/lon/ellipsoidal-alt, MSL altitude, "
        "2D speed + course, five DOPs, position/velocity uncertainty ellipse, "
        "NEU velocity, four per-constellation used-SV u64 bitmasks (GPS/"
        "GLONASS/Galileo/BeiDou), a 176-slot SV/signal used-in-fix table, GPS "
        "week/TOW, boot/QTimer/session clocks, and the registered LOC-client "
        "name. v0x0a (2240 B): Quectel RM520N-GL SDX62, two firmware builds, "
        "client `atfwd_daemon<NNN>`. v0x12 (2287 B): Inseego FX4200 SDX72 — "
        "v0x0a offsets through 0x81D, tail +2 B, 45 B raw extension; client "
        "`location_client_api_testapp<NNNN>`."
    ),
    version=7,
    # v6: v0x12 u8 @0x892 exposed raw (u8_0x892), a live byte v5 dropped inside the 0x88C..0x8A5 zero run; found by the diagspec per-version byte audit.
    # v5: v0x12 (FX4200 SDX72, 2287 B) — v0x0a layout + 2 B tail shift; location_flags u16, tech_mask, info_flags_raw (the v0x0a "f32 marker" is a u32 bitmask), pos_tech_mask, raw extension. F3 1:1 vs LocationClientApiDiag.cpp:1571 msg id 13.
    # v4: FULL DECODE — every byte named; 3 u64 SV masks (was 5 u32+bool); u64 UTC-ms timestamp (was record_token+counter); motion_fix_state (was session_id); NMEA "fragments" reclassified as uninitialised name-buffer residue.
    author="Claude Code",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "Reverse-engineered from 8,061 records / 26 RM520N-GL captures (two "
        "firmware builds, 100% parse): every byte of the 2240 B v=0x0A payload "
        "assigned. Key results (all 8,061/8,061 unless noted): u64 UTC-ms "
        "timestamp @0x03 (== GPS-epoch + week*604800000 + tow - 18000); f64 "
        "lat/lon @0x0B/0x13 (r=1.0000000 vs 0x1476 and vs AT+QGPSLOC 5 dp); "
        "altitude_msl @0x45 == AT altitude and hdop @0x4D == AT hdop and "
        "n_svs_used @0x81E == AT nsat, each 100% on 1,735 joins; three u64 "
        "used-SV masks @0x95/0x9D/0xA5 (bit=sv_id-{1,65,301}) reproducing the "
        "on-record SV table both directions; DOP quintet assignment the unique "
        "survivor of 120 permutations; uncertainty ellipse with a firmware "
        "deg-as-rad quirk on the N/E components; motion_fix_state 0x77 "
        "stationary / 0xFF moving / 0x33 velocity-invalid. The 16-byte tail of "
        "the char[32] client-name buffer at 0x867 is uninitialised heap residue "
        "(recycled NMEA text, a privacy leak, not a report field). F3-grounded "
        "v0x0a: 671 records on 5 RM520N-GL captures join gm_core.c 'Got "
        "position update ... FixTime' on gps_tow_ms == FixTime; lat/lon agree "
        "<= 2.9e-5 deg, ellipsoid alt <= 6.1e-5 m; 3 captures lag the engine "
        "(no same-TOW print). v0x12 (FX4200 SDX72, 3,056 records / 20 captures "
        "of one modem): on the 9 sessions checked every record matches one "
        "LocationClientApiDiag.cpp:1571 "
        "'onReceive Rcvd msg id: 13 E_LOCAPI_LOCATION_INFO_MSG_ID' receive "
        "(count exact 9/9, order-preserving zip within <=16 DIAG ticks, median "
        "0); utc_timestamp_ms identity and speed_unc == hypot(vel_unc_n, "
        "vel_unc_e) on 3,050/3,050 reports with a position. 1,128 are GNSS fixes "
        "(location_flags 0x4F77, tech_mask 1, 13..22 SVs, ~10 m "
        "horizontal_unc): DOP laws, used-SV masks == SV table and popcount of the "
        "four masks == n_svs_used hold on all; 29,143/29,143 table entries match "
        "the latest 0x1C90 SV report on SV, signal and carrier, which grounds "
        "sv_system 6 = BeiDou and its three signal bits. 1,922 are one static "
        "coarse position with no SVs (tech_mask 2 or 0x802, >= ~605 km "
        "horizontal_unc, circular ellipse); 6 carry no position. location_flags "
        "is a validity bitmask: a clear bit means a zero field on 16,249/16,249 "
        "records of both versions."
    ),
    issues=(),
    fields_identified=69,
    fields_parsed=69,
    field_invariants={
        "version": {"enum": [_VERSION_BYTE, V12_VERSION_BYTE]},
        # Bitmasks, checked against the record's own fields rather than by a
        # list of values: 0 = every flag agrees with the field it describes.
        "location_flags_mismatch": {"const": 0},
        "tech_mask_mismatch": {"const": 0},
        "motion_fix_state": {"enum": [0x33, 0x77, 0xFF]},
        # 0 = not set: only on the 6 v0x12 reports with no position
        # (location_flags 0x4600, lat/lon bit clear, every field zero).
        "horizontal_reliability": {"enum": [0, 2, 3, 4]},
        "vertical_reliability": {"enum": [0, 2, 3, 4]},
        "report_class_flag": {"enum": [0, 1]},
        "loc_client_name": {"required_populated": True},
    },
    # ASCII audit: the embedded LOC-client C-string `atfwd_daemon<NNN>`
    # (decoded as `loc_client_name`) is a fixed diagnostic label (frac 1.0);
    # plus `nmea` — recycled NMEA text in the uninitialised name-buffer residue
    # window (0x877), surfaced as `nmea_fragments` for the audit + privacy note.
    ascii_kinds=("label", "nmea"),
)
def parse_0x1c8f(log_time: int, data: bytes) -> Diag0x1C8F | None:
    # Layer-1 gate: the version byte selects the (size, tail shift) layout.
    if not data or data[0] not in _LAYOUTS:
        return None
    size, t = _LAYOUTS[data[0]]
    if len(data) != size:
        return None
    is_v0a = data[0] == _VERSION_BYTE
    # v0x0a: the high byte of location_flags is corpus-invariant 0x07, and
    # with the version byte it rejects foreign 2240-byte payloads. v0x12's
    # high byte varies (0x4F / 0x46), so its gate is version + exact size.
    if is_v0a and data[2] != _SPEC_BYTE:
        return None

    # --- record + time header ---
    (location_flags,) = unpack_from("<H", data, 0x01)
    motion_fix_state = data[1] if is_v0a else None
    utc_timestamp_ms = int.from_bytes(data[3:11], "little")

    (latitude_deg, longitude_deg, altitude_ellipsoid_m) = unpack_from("<3d", data, 0x0B)

    (speed_2d_mps, heading_deg, horizontal_unc_m, vertical_unc_m,
     speed_unc_mps, heading_unc_deg) = unpack_from("<6f", data, 0x23)

    (tech_mask,) = unpack_from("<H", data, 0x3B)
    (info_flags_raw,) = unpack_from("<I", data, 0x3D)
    (u32_0x41,) = unpack_from("<I", data, 0x41)
    velocity_solution_marker = unpack_from("<f", data, 0x3D)[0] if is_v0a else None
    (pos_tech_mask,) = unpack_from("<I", data, 0xC9)
    altitude_msl_m = unpack_from("<f", data, 0x45)[0]
    (pdop, hdop, vdop, gdop, tdop) = unpack_from("<5f", data, 0x49)
    magnetic_deviation_deg = unpack_from("<f", data, 0x5D)[0]
    (horizontal_reliability, vertical_reliability) = unpack_from("<2I", data, 0x61)
    (horiz_unc_semi_major_m, horiz_unc_semi_minor_m, horiz_unc_azimuth_deg,
     horiz_unc_north_m, horiz_unc_east_m) = unpack_from("<5f", data, 0x69)
    (vel_north_mps, vel_east_mps, vel_up_mps,
     vel_unc_north_mps, vel_unc_east_mps, vel_unc_up_mps) = unpack_from("<6f", data, 0x7D)

    (gps_svs_used_mask,) = unpack_from("<Q", data, 0x95)
    (glonass_svs_used_mask,) = unpack_from("<Q", data, 0x9D)
    (galileo_svs_used_mask,) = unpack_from("<Q", data, 0xA5)
    (beidou_svs_used_mask,) = unpack_from("<Q", data, 0xAD)

    (gps_week,) = unpack_from("<H", data, 0x121)
    (gps_tow_ms,) = unpack_from("<I", data, 0x123)
    receiver_clock_bias_ms = unpack_from("<f", data, 0x127)[0]
    time_unc = unpack_from("<f", data, 0x12B)[0]

    # --- SV/signal used-in-fix table ---
    n_sv_signal_entries = data[0x138]
    n = min(n_sv_signal_entries, _SV_TABLE_CAPACITY)
    sv_signals: list[SvSignal] = []
    for i in range(n):
        off = _SV_TABLE_OFFSET + i * _SV_TABLE_STRIDE
        mask, system = unpack_from("<2I", data, off)
        (sv_id,) = unpack_from("<H", data, off + 8)
        sv_signals.append(SvSignal(signal_mask=mask, sv_system=system, sv_id=sv_id))

    # --- time / clock status block ---
    gps_utc_leap_s = data[0x819]
    (n_svs_used_in_fix,) = unpack_from("<I", data, 0x81E)
    # From here on every field sits ``t`` bytes later on v0x12.
    (time_since_boot_ns,) = unpack_from("<Q", data, 0x823 + t)
    time_week_confidence = unpack_from("<f", data, 0x833 + t)[0]
    (qtimer_ticks_19p2mhz,) = unpack_from("<Q", data, 0x857 + t)

    # --- LOC client name + report tail ---
    if is_v0a:
        loc_client_name, loc_client_instance = _read_name(data)
        name_buffer_residue = bytes(data[_RESIDUE_OFFSET : _RESIDUE_OFFSET + _RESIDUE_LEN])
        nmea_fragments = _extract_nmea_fragments(name_buffer_residue)
    else:
        # v0x12: the name fills the whole char[32]; there is no residue window.
        loc_client_name, loc_client_instance = _read_name(
            data, _NAME_OFFSET + t, _NAME_LEN + _RESIDUE_LEN)
        name_buffer_residue = b""
        nmea_fragments = []

    report_class_flag = data[0x887 + t]
    u8_after_ff = data[0x889 + t]
    (report_monotonic_ns,) = unpack_from("<Q", data, 0x8A4 + t)
    (clock_unc_ns,) = unpack_from("<Q", data, 0x8AC + t)
    (engine_start_monotonic_ns,) = unpack_from("<Q", data, 0x8B4 + t)
    v12_extension = b"" if is_v0a else bytes(data[_V12_EXTENSION_OFFSET:])
    u8_0x892 = None if is_v0a else data[_V12_U8_0X892_OFFSET]

    return Diag0x1C8F(
        log_time=log_time,
        version=data[0],
        motion_fix_state=motion_fix_state,
        utc_timestamp_ms=utc_timestamp_ms,
        latitude_deg=latitude_deg,
        longitude_deg=longitude_deg,
        altitude_ellipsoid_m=altitude_ellipsoid_m,
        speed_2d_mps=speed_2d_mps,
        heading_deg=heading_deg,
        horizontal_unc_m=horizontal_unc_m,
        vertical_unc_m=vertical_unc_m,
        speed_unc_mps=speed_unc_mps,
        heading_unc_deg=heading_unc_deg,
        velocity_solution_marker=velocity_solution_marker,
        altitude_msl_m=altitude_msl_m,
        pdop=pdop,
        hdop=hdop,
        vdop=vdop,
        gdop=gdop,
        tdop=tdop,
        magnetic_deviation_deg=magnetic_deviation_deg,
        horizontal_reliability=horizontal_reliability,
        vertical_reliability=vertical_reliability,
        horiz_unc_semi_major_m=horiz_unc_semi_major_m,
        horiz_unc_semi_minor_m=horiz_unc_semi_minor_m,
        horiz_unc_azimuth_deg=horiz_unc_azimuth_deg,
        horiz_unc_north_m=horiz_unc_north_m,
        horiz_unc_east_m=horiz_unc_east_m,
        vel_north_mps=vel_north_mps,
        vel_east_mps=vel_east_mps,
        vel_up_mps=vel_up_mps,
        vel_unc_north_mps=vel_unc_north_mps,
        vel_unc_east_mps=vel_unc_east_mps,
        vel_unc_up_mps=vel_unc_up_mps,
        gps_svs_used_mask=gps_svs_used_mask,
        glonass_svs_used_mask=glonass_svs_used_mask,
        galileo_svs_used_mask=galileo_svs_used_mask,
        gps_week=gps_week,
        gps_tow_ms=gps_tow_ms,
        receiver_clock_bias_ms=receiver_clock_bias_ms,
        time_unc=time_unc,
        n_sv_signal_entries=n_sv_signal_entries,
        sv_signals=sv_signals,
        gps_utc_leap_s=gps_utc_leap_s,
        n_svs_used_in_fix=n_svs_used_in_fix,
        time_since_boot_ns=time_since_boot_ns,
        time_week_confidence=time_week_confidence,
        qtimer_ticks_19p2mhz=qtimer_ticks_19p2mhz,
        loc_client_name=loc_client_name,
        loc_client_instance=loc_client_instance,
        name_buffer_residue=name_buffer_residue,
        nmea_fragments=nmea_fragments,
        report_class_flag=report_class_flag,
        report_monotonic_ns=report_monotonic_ns,
        clock_unc_ns=clock_unc_ns,
        engine_start_monotonic_ns=engine_start_monotonic_ns,
        payload_size=len(data),
        location_flags=location_flags,
        tech_mask=tech_mask,
        info_flags_raw=info_flags_raw,
        u32_0x41=u32_0x41,
        pos_tech_mask=pos_tech_mask,
        u8_after_ff=u8_after_ff,
        v12_extension=v12_extension,
        u8_0x892=u8_0x892,
        beidou_svs_used_mask=beidou_svs_used_mask,
    )
