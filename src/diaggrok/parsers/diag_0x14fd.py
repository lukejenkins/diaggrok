"""0x14FD — GNSS data report: two version-specific TLE serving-cell records.

The full byte map is in the comment block below the imports.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from struct import unpack_from
from typing import Any

from diaggrok.registry import register


# ---------------------------------------------------------------------------
# 0x14FD — two version-specific payloads that share only the log code
# ---------------------------------------------------------------------------
# Cross-corpus structural decomposition (one walk over all 364 bearing captures):
#
#   (size|version) is a perfect 1:1 across 89,567 records / 364 captures and no
#   capture mixes the two:
#     218B / v=0x08 (56,221 rec): SDX20 / MDM9x07 / MDM9x30-era parts — Quectel
#       EG25-G / EG18-NA / EG95-NA / EP06-A / EG12-GT, Telit LM960, Sierra
#       MC7455 / EM7455, SIMCom SIM7600NA, Fibocom NL668-AM.
#     391B / v=0x0a (33,346 rec): 5G-NR SDX silicon (SDX55/SDX62/SDX65/SDX72).
#   The two versions are DIFFERENT STRUCTS, not a grown layout. Both are
#   Terrestrial Location Engine (TLE) serving-cell records: v0x08 carries the
#   serving cell's LEARNED (cell-database) position; v0x0a carries the GNSS fix
#   the TLE received, tagged with the serving cell it was taken in. Never read
#   one through the other's offsets.
#   A third, older version — 197B / v=0x03 (236 rec / 4 caps, MDM9625: HP X5 /
#   Foxconn T77W595) — is v0x08's struct with three cuts; see the
#   v0x03 block below.
#   A fourth, oldest version — 194B / v=0x01 (1,672 rec / 16 caps, MDM9615:
#   Sierra EM7355 SWI9X15C) — is v0x03's struct with three more single-byte
#   cuts; see the v0x01 block below.
#
# byte1 (`state`) is an RF/session-state discriminator, not a counter (0x05 /
#   0x02 dominant, 0x01 / 0x03 trace, intra-capture variance). byte2/byte3 mean
#   different things per version: on v0x0a they are the MCC (u16 [2:4] — 310 /
#   311 / 315, see the v0x0a block; the 0x36/0x37/0x3b byte2 values are MCC's
#   low byte, not a chipset/GNSS-config discriminator); on v0x08 byte2 is 0x00..0x2c,
#   copied verbatim at body [40] in 100% and at [112] in 99.9% of records —
#   meaning still unknown, left as `byte2` — and byte3 is 0x00.
#
# --- 218B / v0x08 body: TLE/TLM SERVING-CELL RECORD ------------------------
# What emits it: the Terrestrial Location Engine / Manager (`tle_log.c`,
#   `tlm_ptm.c`, `ale_getpt.c`) on each cell / position / time update; every
#   record is co-emitted (<= 10 ms) with a 0x1476 position report. It is NOT a
#   device fix: no varying field tracks the live 0x1476 fix (the same finder
#   locates v0x0a's live lat/lon as a positive control).
#
#   [4:6]    u16  mcc              \
#   [6:8]    u16  mnc               | F3 `tle_log.c:669` "MCC, MNC, CellId,
#   [8:10]   u16  tac_lac           | Physical CellId, TAC, DL Freq" byte-join
#   [10]     u8   rat  1=GSM 3=LTE  | 36/36 (LM960 SDX20 LTE); GSM form "MCC,
#   [11]     u8   0x07 (const, raw) | MNC, LAC, CellId, Band, BsIc, Arfcn" 6-7/7
#   [12:16]  u32  cell_id           | (EG25-G MDM9607). WiGLE cross-check: 4/5
#   RAT-specific [30:38]:           | SIB1-derived WiGLE cells (one drive) have
#     LTE: [30:34] u32 pci          | the exact MCCMNC_TAC_ECI key. 0x60
#          [34:38] u32 earfcn       | EVENT_GNSS_TLE_TIME_TAG_C payload [3:5]=PCI,
#     GSM: [30:32] u16 arfcn        | [5:7]=EARFCN 55/55. `tlm_ptm.c:2779` "LTE
#          [32]    u8  bsic         | EARFCN: (%u) set to (%u)" -> [34] 30/36.
#          [33]    u8  gsm_band    /  EARFCN is u32 (Band-66/71 values > 65535).
#   [16:26] zero; [26:30] u32 == 220 in every record (raw).
#
#   Block A — time-transfer anchor (GPS time <-> 32.768 kHz slow clock):
#   [45:49]  u32  time_anchor_gps_ms    GPS ms-of-week \ == 0x1476 GPS week 100%,
#   [49:51]  u16  time_anchor_gps_week  GPS week        / lags emission p50 15.5 s
#   [74:78]  u32  time_anchor_slow_clock  sleep-clock tick count ("Tk"): corpus
#            dTk/dms median 32.7646 (n=1,658); the firmware's own "TkMs .. Tk ..
#            GMs" (tick, GPS-ms) pairs predict it within p50 4.8 ticks.
#   [55:59]  u32  time_anchor_unc_ns  time uncertainty of the anchor, ns: joined
#            on the exact time-update identity ([49]/[45] == the print's Week /
#            GPSMsec), F3 `mc_clock.c:5151` "TimeEstPut. FCount Week GPSMsec Bias
#            Unc SrcID" Unc (ms) == [55:59] / 1e6 in 344/346 (EG25-G MDM9607).
#            Non-zero iff A is valid, every record.
#   A is all-zero (time_anchor_valid False) in ~48% of records; [43:45] is then
#   0xffff (a small u16, 0..14, when A is valid — raw). Raw: [42] (0x04/0x44 —
#   NOT an anchor-valid flag, 0x44 occurs on both), [51:55] i32 (always within
#   +/-500,000 when A is valid — sub-millisecond-residual-shaped, ns; no
#   labelling print found).
#
#   Block B — serving-cell position from the TLM cell database:
#   [88:92]  i32  cell_lat_deg  LSB = 180/2^32 deg
#   [92:96]  i32  cell_lon_deg  LSB = 360/2^32 deg
#   [96:98]  i16  cell_alt_m
#            F3 "Serving cell position updated. Lat, Long, Alt, Punc" < 1 m in
#            155/161 (Alt exact); 0x60 EVENT_GNSS_TLE_POS_UPDATE_C (f32 radians)
#            == B within 0.29 m (f32 quantization) 56/56; negative control: the
#            "TPC: ALE position" (device) line matches B 0/133. On mobile drives B
#            steps at serving-cell changes (22/23, 10/13) and is only refined
#            within a cell — it is a per-cell learned position, NOT the device's
#            location, so it must never be used as an observation position.
#            An MCC-level default (38.000, -117.000) with a ~2,300-4,900 km Punc
#            appears when the cell is unknown.
#   [98:101] raw — uncertainty-like, not a function of the printed Punc alone.
#   [101]    u8  cell_pos_time_type — selects what [102:106] holds:
#            1 -> GPS ms-of-week, [106:108] week set (55,563 rec); 2 -> week zero
#            (558); 0 -> no time (100). Same scheme as the aux block's [187].
#   [102:106] u32 cell_pos_time_ms — type 1: GPS ms-of-week of the cell-position
#            update: (week, ms) is a PAST GPS time vs the co-emitted 0x1476 clock
#            in 51,738/51,766 records (lag p50 742 s, p95 14 h); on EG25-G it
#            equals a `ale_proc.c:7648` "PE: Deliver PQWP1 at [GpsWk, GpsMs]"
#            GpsMs exactly in 61/463. Type 2: the modem millisecond tick — on
#            LM960 every exact hit of an `ale_getpt.c:1201` "TLE/Cell-DB time.
#            TimeTickMsec" value is a type-2 record (6/241 type 2, 0/11,509
#            type 1). (Formerly named `cell_pos_time_tick_ms`, before the type
#            byte was identified.)
#   [106:108] u16 cell_pos_gps_week  == `tlm_ptm.c:6346` "GPS_WK" 366/366.
#   B is all-zero (cell_pos_valid False) in 100 of 56,221 records.
#
# --- 197B / v0x03 body: the MDM9625 ancestor of v0x08 ----------------------
# Same TLE serving-cell record as v0x08, three cuts (218 - 197 = 2 + 8 + 11):
#   [0:38]   byte-identical to v0x08 — mcc [4:6], mnc [6:8], tac_lac [8:10],
#            rat [10] (3 in every record), 0x07 [11], cell_id [12:16], 220
#            [26:30], LTE pci [30:34] / earfcn [34:38]. All six equal the
#            nearest-before F3 `tle_log.c:627` "MCC, MNC, CellId, Physical
#            CellId, TAC, DL Freq" in 225/228 and are a printed tuple in
#            228/228 (T77W595 PLMN-scan capture). 0x60
#            EVENT_GNSS_TLE_CELL_CHANGE_C (1947) `00 00 | 04 | MCC | MNC | TAC |
#            ECI` equals the identity in 236/236 (4/4 captures).
#   cut -2   v0x08 [38:40] is absent; [38] = copy of byte2 (236/236, as v0x08
#            [40]), [40] = 0x04 (v0x08 [42]), [41:43] = 0xffff (v0x08 [43:45]).
#   [43:84]  Block A at v0x08 -2 — zero in every record (TLE "TimeValid:0"),
#            so its offsets are UNVERIFIED and it is not decoded.
#   [84:86]  u16 raw — 0x0001 with a cell position, 0xffff without (236/236).
#   [86:90] / [90:94] / [94:96] cell_lat_deg / cell_lon_deg / cell_alt_m
#            (v0x08 [88:98] encoding) — F3 "Serving cell position updated" Lat/
#            Long/Alt, and the 230 "TPC: SendPosReport" Lat/Lon; the co-emitted
#            (<= 10 ms, 228/228) 0x1476 lat/lon equal it in 227/228 (the miss is
#            the no-position record); 0x60 EVENT_GNSS_TLE_POS_UPDATE_C (1948) f32
#            radians [2:10] == it to 0.0 m. All on one TZ-seeded cell position
#            (the 1948 tail f32 is its Punc); [96:99] raw, as v0x08 [98:101].
#   [99]     cell_pos_time_type — 2 (227) / 0 with no position (9).
#   [100:104] cell_pos_time_ms — type 2 modem ms tick: == the tick at the F3
#            "Serving cell position updated" print to 0.3 ms. [104:106] week (0).
#   cut -8   somewhere in the [106:173] zero run (zero in both versions, so it
#            cannot be placed); the aux lat/lon slots are never populated and
#            are not decoded.
#   [173:177] v0x08 [183:187]; [177] aux_time_type (2, as v0x08 [187]);
#   [178:182] aux_time_ms — modem ms tick == the co-emitted F3 "TPC:
#            SendPosReport: TimeTickMsec" within 1 ms in 226/228 (126 exact);
#            [182:184] aux_time_gps_week (0); [186:188] 0xffff (v0x08 [196:198]).
#   cut -11  v0x08 [207:218] (incl. aux_tac_lac) is absent.
#   Raw: byte2 (0 / 3, per cell), [1] state (2; 1 on one empty boot record).
#
#   Block C/D — auxiliary positions + area record (CANDIDATE semantics):
#   [157:161]/[165:169] i32 aux1_lat_deg / aux1_lon_deg  (same encoding as B)
#   [161:165]/[169:173] i32 aux2_lat_deg / aux2_lon_deg  (== the MCC default
#            38.000/-117.000 in 45,183 records)
#   [187] u8 aux_time_type: 1 -> [188:194] ms+week both set (30,488/30,488),
#            2 -> week zero (25,733/25,733).
#   [188:192] u32 aux_time_ms — type 1: GPS ms-of-week (a past GPS time vs
#            0x1476 in 27,621/27,626, lag p50 20 s); type 2: modem ms tick.
#            (Formerly named `aux_time_tick_ms`.)
#   [192:194] u16 aux_time_gps_week
#   [207:209] u16 aux_tac_lac  == tac_lac in 56,206/56,221.
#   Raw: [173:187], [196:198] (0xffff const), [198], [209] (== 1 iff state 0x05),
#   [210], [212:214] (0xffff const).
#
# --- 194B / v0x01 body: the MDM9615 ancestor of v0x03 ----------------------
# Ground truth: 1,672 records / 16 captures, all one Sierra EM7355 (MDM9615,
#   SWI9X15C_05.05.58.01). Same TLE serving-
#   cell record as v0x03 (197 - 194 = 3 single-byte cuts):
#   [0:38]   byte-identical to v0x03 / v0x08 — mcc [4:6], mnc [6:8], tac_lac
#            [8:10], rat [10] (3 in every record), 0x07 [11], cell_id [12:16],
#            220 [26:30], LTE pci [30:34] / earfcn [34:38]. The six equal the
#            nearest-before F3 `tle_log.c:562` "MCC, MNC, CellId, Physical
#            CellId, TAC, DL Freq" in 1,648/1,659 and are a printed tuple in
#            1,657/1,659 (13 records precede any print). 0x60
#            EVENT_GNSS_TLE_CELL_CHANGE_C (1947) mcc/mnc/tac/eci is a record
#            identity 11/11 (within +/-1 s 10/11).
#   cut -1   v0x03 [40] (the 0x04 byte) is absent: [38] = byte2 copy, [39] 0,
#            [40:42] 0xffff (v0x03 [41:43]).
#   [42:82]  Block A, zero in every record — offsets unverified, not decoded.
#   cut -1   somewhere in that zero run (cannot be placed).
#   [82:84]  u16 raw — v0x03 [84:86]; here 1 / 2 / 4, a function of byte2.
#   [84:88] / [88:92] / [92:94] cell_lat_deg / cell_lon_deg / cell_alt_m
#            (v0x08 encoding, v0x03 -2) — the co-emitted (<= 10 ms) 0x1476
#            carries the same lat/lon as f64 radians at its [36:52] in
#            1,597/1,597; F3 "Serving cell position updated" Lat/Long/Alt in
#            every capture that prints it (1,110 records); 0x60
#            EVENT_GNSS_TLE_POS_UPDATE_C (1948) f32 radians == it 16/16.
#   [94:97]  raw — per-cell (a function of byte2), NOT the printed Punc
#            (one Punc across cells whose [94:97] differ).
#   [97]     cell_pos_time_type — 2 in every record (modem ms tick).
#   [98:102] cell_pos_time_ms — a past tick in 1,672/1,672, constant per cell
#            (the cell-DB entry's learn time; no print in-window labels it);
#            [102:104] week (0).
#   [104:152] zero.
#   [152:168] aux1_lat / aux2_lat / aux1_lon / aux2_lon (v0x08 [157:173]
#            order and encoding) — the first version that populates them:
#            1,009 records (all byte2 0), each slot == the cell position
#            exactly in 1,009/1,009; zero otherwise. Semantics stay CANDIDATE.
#   [168]    raw — 1 iff the aux slots are populated; [170:174] raw.
#   [174]    aux_time_type (2 in every record).
#   cut -1   between [168] and [174] relative to v0x03's aux time at 177.
#   [175:179] aux_time_ms — modem ms tick: on state-2 records the next F3
#            "TPC: SendPosReport: TimeTickMsec" is +1 ms (1,220) or +2 ms (371)
#            later, 1,591/1,644; [179:181] aux_time_gps_week (0);
#            [183:185] 0xffff (v0x03 [186:188]); [185] raw (9 with aux, else 1).
#   Raw: byte2 (0 / 1 / 3 / 5 — selects the cell-DB entry: [82], [94:97],
#   [168], [185] are all functions of it), [1] state (2; 5 on the first copy
#   after a cell print, whose aux_time_ms is the previous one; 1 once).
#
# --- 391B / v0x0a body: TLE FIX-TAGGED SERVING-CELL RECORD -------------------
# What it is: the GNSS fix handed to the Terrestrial Location Engine, tagged
#   with the serving cell it was taken in. Emission is co-timed with the
#   `sm_api.c "Fix report for SM"` F3 print (96% nearest-print co-emission).
#   The record carries the serving-cell key, the fix's GPS time,
#   uncertainties, velocity and a leap-second block. On a bench it re-emits
#   the TLE's last stored fix (one FN980 run: 638 records, one payload, a fix
#   older than the whole NMEA log).
#
#   Serving-cell identity (mirrors v0x08's [4:16]/[30:38] content):
#   [2:4]    u16  mcc        \  F3 `tle_base.cpp:104` "MCC, MNC, TAC, CellId,
#   [4:6]    u16  mnc         | PhyId, EARFCN, Freq" (FN980 SDX55 mobile drive):
#   [6:8]    u16  tac_lac     | MCC/MNC/TAC/EARFCN 89/89 on the nearest print;
#   [8:12]   u32  cell_id     | (cell_id, pci) is one of the printed cells' pairs
#   [35:37]  u16  pci         | 83/89 (the record trails the latest print on a
#   [37:39]  u16  == tac_lac  | moving drive). Independent parser cross-check:
#   [39:43]  u32  earfcn     /  the co-emitted 0x1748 (SDX62 v01 serving TAC /
#            ECI / EARFCN) agrees on all three in 2,040/2,216 (the rest are ECIs
#            present elsewhere in the same capture — handover lag). Full walk:
#            all three agree in 30,522/33,343 latest-before joins; the ECI is a
#            0x1748 cell of the same capture in 32,516. 0x60
#            EVENT_GNSS_TLE_CELL_CHANGE_C (1947) payload is
#            `01 00 | 04 | MCC | MNC | TAC | ECI` — the same fields in v0x0a's
#            order; the whole 5-field tuple recurs as a v0x0a record's identity
#            within +/-1 s for 14/31 events (the rest: cells with no fix to tag).
#   [12] u8 == 0x04 in every record (raw; the same byte precedes MCC in the
#   event-1947 payload — a RAT code in the TLE's enum, but constant, so no
#   non-LTE value exists to test it); [13:35] all zero (raw).
#
#   The fix:
#   [43:47] / [47:51] / [51:55] f32 latitude_deg / longitude_deg / altitude_m —
#            LG290P RTCM MSM7 ground truth on two SDX55 modems; and the
#            0x1476 carrying the IDENTICAL (week, TOW) fix time has equal lat
#            11,826 / lon 11,827 / alt 11,673 of 11,832 joins (full walk).
#   [55:59]  f32  hor_unc_m  — the TLE's "Serving cell position updated" print
#            (same lat/lon) has Punc == 20000 + [55] in 1,257/1,563 (RM500Q
#            drive: the fix seeds the cell position with a 20 km inflation); the
#            "PTM:ALE pos .. PUNC, AltUnc" print carrying the same lat/lon has
#            PUNC == [55] 225/373 and
#   [59:63]  f32  vert_unc_m — AltUnc == [59] 230/373 (to 0.01 m).
#   [63]     u8   fix_valid_mask — bit0 = position block set, bit1 = velocity
#            block [65:81] set, bit2 = time/leap block [103:112] set; each bit
#            tracks its block with no exception in all 33,346 records (7: 17,669
#            / 5: 9,949 / 1: 4,407 / 0: 1,321).
#   [65:69]  f32  speed_mps  \  == the same-fixtime 0x1476 speed_mps / heading
#   [73:77]  f32  heading_rad /  (radians) in 7,422/7,575 bit1-set joins; with
#            bit1 clear the block is zero. [69:73] / [77:81] f32 raw
#            (speed-unc- / heading-unc-shaped; no decoded oracle field matches).
#   [81:83]  u16  fix_gps_week \ the fix's GPS time — the join key above; F3 TPC
#   [83:87]  u32  fix_gps_ms   / "Wk" 161/188. Trails emission (stored fix).
#   [87] / [88] u8 raw — 0/2/3/4 (horizontal/vertical-reliability-shaped; the
#            only reliability prints found are constant, so not grounded).
#   [89:103] u8[14] contrib_pct — sums to EXACTLY 100 in every position-valid
#            record (32,025) and to 0 in every no-position record (1,321): a
#            per-source percentage split of the fix. CANDIDATE slot names
#            (docstring only): [91] tracks GPS use (modem NMEA GSA, 1,473/1,473),
#            [92] GLONASS (1,416/1,473), [99] is 100 for cell-only fixes (mask 1).
#   [103]    u8   leap_seconds — 18 (GPS-UTC since 2017) whenever bit2 is set;
#            F3 `lm_tm.c:370` "LeapSec: 18" (RM520N-GL). [105] u8 == 1 with it.
#   [106:110] / [110:112] a second copy of fix_gps_ms / fix_gps_week, present
#            iff bit2 (raw — not re-exposed).
#   [114] == 2, [115] == 1 on every non-empty record (raw; 3,627/3,627 in a
#   16-capture walk). [116:383] zero.
#   [383:] raw tail word — differs between otherwise-identical back-to-back
#   copies; [385] is non-zero in 92 of 3,755 records, so it is wider than u16.
#
#   390 B form (SDX24 EM120R-GL / EM160R-GL, SDX50M Inseego M1000): every v0x0a
#   record those modems emit is 390 B, never beside a 391 B copy. It is the
#   same layout with ONE BYTE FEWER AT [112:114], before the 02 01 marker
#   (v8 correction; v7 placed it inside the [116:383] zero run): the marker
#   sits at [113:115] in 19/19 non-empty records and the tail word at [382:],
#   followed by the same zero bytes, so it is not a 391 B record with its last
#   byte cut. [0:112] decodes unchanged on all 35 corpus records: [12] ==
#   0x04, [37:39] == tac_lac, and the PCI/EARFCN pairs are those modems' own
#   0xB193 serving cells. The 19 position-valid records are cell-only fixes
#   (mask 1, contrib_pct [99] == 100); no record sets the velocity or time bit.
#   Nothing in an all-zero no-fix record tells the two forms apart, so the
#   Kaitai mirror keeps [112:] as one raw `tail_112`.
#   No-fix record (mask 0): the serving-cell identity [2:13]/[35:43] is still
#   present (every such record) and [43:383] is zero — the cell is known, the
#   TLE has no fix to tag it with.
#
# Oracles:
#   0x60: LABELED for both — v0x08 via TLE_POS_UPDATE_C /
#   TLE_TIME_TAG_C (1948/1949, MDM9x07/SDX20 builds), v0x0a via
#   TLE_CELL_CHANGE_C (1947; a 4-capture SDX55/SDX62/SDX65/SDX72 event census
#   shows 1947 + TLE_TIME_UPDATE_C 1951 and no 1948/1949).

_LAT_SCALE = 180.0 / 2**32   # deg per LSB, v0x08 i32 latitude
_LON_SCALE = 360.0 / 2**32   # deg per LSB, v0x08 i32 longitude
_RAT_GSM = 1
_RAT_LTE = 3
# version -> minimum record size. v0x0a is 391 B on SDX55..SDX72 and 390 B on
# SDX24 / SDX50M (see the v0x0a block); both decode through the same offsets.
_RECORD_LEN = {0x01: 194, 0x03: 197, 0x08: 218, 0x0a: 390}
# version -> the byte runs this parser does not name, as (.ksy field, start,
# end); end None = to the end of the payload. With the named fields they tile
# each payload exactly (the 0x14FD Kaitai layout). cell_head's
# reserved_16 / v0x0a's reserved_13 (zero corpus-wide) are not surfaced; the
# RAT-specific raw_30 / raw_34 are added by _decode_identity.
_RAW_SPANS: dict[int, tuple[tuple[str, int, int | None], ...]] = {
    0x08: (("raw_11", 11, 12), ("raw_26", 26, 30), ("raw_38", 38, 45),
           ("raw_51", 51, 55), ("raw_59", 59, 74), ("raw_78", 78, 88),
           ("raw_98", 98, 101), ("raw_108", 108, 157), ("raw_173", 173, 187),
           ("raw_194", 194, 207), ("raw_209", 209, 218), ("trailing", 218, None)),
    0x03: (("raw_11", 11, 12), ("raw_26", 26, 30), ("raw_38", 38, 43),
           ("raw_43", 43, 84), ("raw_84", 84, 86), ("raw_96", 96, 99),
           ("raw_106", 106, 173), ("raw_173", 173, 177), ("raw_184", 184, 197),
           ("trailing", 197, None)),
    0x01: (("raw_11", 11, 12), ("raw_26", 26, 30), ("raw_38", 38, 42),
           ("raw_42", 42, 82), ("raw_82", 82, 84), ("raw_94", 94, 97),
           ("raw_104", 104, 152), ("raw_168", 168, 174), ("raw_181", 181, 194),
           ("trailing", 194, None)),
    0x0a: (("raw_12", 12, 13), ("raw_37", 37, 39), ("raw_64", 64, 65),
           ("raw_69", 69, 73), ("raw_77", 77, 81), ("raw_87", 87, 89),
           ("raw_104", 104, 112), ("tail_112", 112, None)),
}
_V0A_MARKER = b"\x02\x01"   # [114:116] (391 B) / [113:115] (390 B), every non-empty record


@dataclass
class Diag0x14FD:
    """GNSS data report (0x14FD) — two version-specific TLE serving-cell records.

    218B variant (v=0x08): serving-cell identity (MCC/MNC/TAC-or-LAC/RAT/cell id
    + LTE PCI/EARFCN or GSM ARFCN/BSIC/band), a GPS-time <-> slow-clock anchor,
    and the serving cell's learned position (``cell_lat_deg`` / ``cell_lon_deg``
    / ``cell_alt_m``, a cell-database estimate — NOT the device location).
    391B variant (v=0x0a): the GNSS fix handed to the TLE, tagged with the
    serving cell (MCC/MNC/TAC/cell id/PCI/EARFCN) — ``latitude_deg`` /
    ``longitude_deg`` / ``altitude_m`` (the device fix), its uncertainties,
    velocity, GPS time and a per-source contribution split.
    197B variant (v=0x03, MDM9625): v0x08's record with three cuts — the same
    serving-cell identity (LTE), cell position and its time, and the aux time;
    its time anchor and aux positions are never populated and stay undecoded.
    194B variant (v=0x01, MDM9615): v0x03's record with three more cuts — the
    same identity, cell position + time and aux time, plus the aux positions
    (populated on this silicon).
    Fields that do not apply to a record's version are ``None``; undecoded bytes
    stay in ``body_raw``.
    """
    log_time: int
    version: int       # byte 0 — 0x01 194B / 0x03 197B / 0x08 218B / 0x0a 391B variant
    state: int         # byte 1 — RF/session-state discriminator (0x05/0x02/0x01/0x03)
    byte2: int         # byte 2 — v0x0a: MCC low byte; v0x08: unknown (copied at [40])
    byte3: int         # byte 3 — v0x0a: MCC high byte; v0x08: 0x00
    payload_size: int
    body_raw: bytes
    # 391B / v0x0a only (None on the 218B variant) — the fix:
    latitude_deg: float | None = None
    longitude_deg: float | None = None
    altitude_m: float | None = None
    position_valid: bool | None = None
    hor_unc_m: float | None = None
    vert_unc_m: float | None = None
    fix_valid_mask: int | None = None   # bit0 position, bit1 velocity, bit2 time/leap
    speed_mps: float | None = None      # bit1 set only
    heading_rad: float | None = None    # bit1 set only
    fix_gps_week: int | None = None
    fix_gps_ms: int | None = None
    leap_seconds: int | None = None     # bit2 set only
    contrib_pct: list[int] | None = None
    # Serving-cell identity — both versions (v0x08 [4:16]/[30:38], v0x0a
    # [2:12]/[35:43]); rat and the GSM fields are v0x08 only:
    mcc: int | None = None
    mnc: int | None = None
    tac_lac: int | None = None
    rat: int | None = None
    cell_id: int | None = None
    pci: int | None = None          # LTE (v0x08 rat 3; every v0x0a record)
    earfcn: int | None = None       # LTE (v0x08 rat 3; every v0x0a record)
    arfcn: int | None = None        # GSM (rat 1)
    bsic: int | None = None         # GSM (rat 1)
    gsm_band: int | None = None     # GSM (rat 1)
    # v0x08 block A — GPS-time <-> slow-clock anchor:
    time_anchor_gps_week: int | None = None
    time_anchor_gps_ms: int | None = None
    time_anchor_slow_clock: int | None = None
    time_anchor_unc_ns: int | None = None
    time_anchor_valid: bool | None = None
    # v0x08 block B — serving cell's learned (cell-database) position:
    cell_lat_deg: float | None = None
    cell_lon_deg: float | None = None
    cell_alt_m: int | None = None
    cell_pos_valid: bool | None = None
    cell_pos_time_type: int | None = None   # 1 GPS ms-of-week, 2 modem ms tick
    cell_pos_time_ms: int | None = None
    cell_pos_gps_week: int | None = None
    # v0x08 block C/D — auxiliary positions + area record (CANDIDATE semantics):
    aux1_lat_deg: float | None = None
    aux1_lon_deg: float | None = None
    aux2_lat_deg: float | None = None
    aux2_lon_deg: float | None = None
    aux_time_type: int | None = None        # 1 GPS ms-of-week, 2 modem ms tick
    aux_time_ms: int | None = None
    aux_time_gps_week: int | None = None
    aux_tac_lac: int | None = None
    # The i32 behind each scaled lat/lon (v0x08 / v0x03 / v0x01; the aux pair
    # v0x08 / v0x01 only).
    cell_lat_raw: int | None = None
    cell_lon_raw: int | None = None
    aux1_lat_raw: int | None = None
    aux1_lon_raw: int | None = None
    aux2_lat_raw: int | None = None
    aux2_lon_raw: int | None = None
    # Every byte run this parser does not name, keyed by its .ksy field name
    # (`raw_<offset>`; v0x0a's length-forked rest is `tail_112`). F3 confirms
    # the TLE subsystem but labels none of them, so they are surfaced raw.
    raw: dict[str, bytes] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            'type': 'Diag0x14FD',
            'log_time': self.log_time,
            'version': self.version,
            'state': self.state,
            'byte2': self.byte2,
            'byte3': self.byte3,
            'payload_size': self.payload_size,
        }
        if self.version == 0x0a and self.mcc is not None:
            d['mcc'] = self.mcc
            d['mnc'] = self.mnc
            d['tac_lac'] = self.tac_lac
            d['cell_id'] = self.cell_id
            d['pci'] = self.pci
            d['earfcn'] = self.earfcn
            d['fix_valid_mask'] = self.fix_valid_mask
            d['latitude_deg'] = self.latitude_deg
            d['longitude_deg'] = self.longitude_deg
            d['altitude_m'] = self.altitude_m
            d['position_valid'] = self.position_valid
            d['hor_unc_m'] = self.hor_unc_m
            d['vert_unc_m'] = self.vert_unc_m
            d['speed_mps'] = self.speed_mps
            d['heading_rad'] = self.heading_rad
            d['fix_gps_week'] = self.fix_gps_week
            d['fix_gps_ms'] = self.fix_gps_ms
            d['leap_seconds'] = self.leap_seconds
            d['contrib_pct'] = self.contrib_pct
        elif self.version == 0x08 and self.mcc is not None:
            d['mcc'] = self.mcc
            d['mnc'] = self.mnc
            d['tac_lac'] = self.tac_lac
            d['rat'] = self.rat
            d['cell_id'] = self.cell_id
            if self.rat == _RAT_LTE:
                d['pci'] = self.pci
                d['earfcn'] = self.earfcn
            elif self.rat == _RAT_GSM:
                d['arfcn'] = self.arfcn
                d['bsic'] = self.bsic
                d['gsm_band'] = self.gsm_band
            d['time_anchor_valid'] = self.time_anchor_valid
            d['time_anchor_gps_week'] = self.time_anchor_gps_week
            d['time_anchor_gps_ms'] = self.time_anchor_gps_ms
            d['time_anchor_slow_clock'] = self.time_anchor_slow_clock
            d['time_anchor_unc_ns'] = self.time_anchor_unc_ns
            d['cell_pos_valid'] = self.cell_pos_valid
            d['cell_lat_deg'] = self.cell_lat_deg
            d['cell_lon_deg'] = self.cell_lon_deg
            d['cell_alt_m'] = self.cell_alt_m
            d['cell_pos_time_type'] = self.cell_pos_time_type
            d['cell_pos_time_ms'] = self.cell_pos_time_ms
            d['cell_pos_gps_week'] = self.cell_pos_gps_week
            d['aux1_lat_deg'] = self.aux1_lat_deg
            d['aux1_lon_deg'] = self.aux1_lon_deg
            d['aux2_lat_deg'] = self.aux2_lat_deg
            d['aux2_lon_deg'] = self.aux2_lon_deg
            d['aux_time_type'] = self.aux_time_type
            d['aux_time_ms'] = self.aux_time_ms
            d['aux_time_gps_week'] = self.aux_time_gps_week
            d['aux_tac_lac'] = self.aux_tac_lac
        elif self.version in (0x03, 0x01) and self.mcc is not None:
            d['mcc'] = self.mcc
            d['mnc'] = self.mnc
            d['tac_lac'] = self.tac_lac
            d['rat'] = self.rat
            d['cell_id'] = self.cell_id
            if self.rat == _RAT_LTE:
                d['pci'] = self.pci
                d['earfcn'] = self.earfcn
            d['cell_pos_valid'] = self.cell_pos_valid
            d['cell_lat_deg'] = self.cell_lat_deg
            d['cell_lon_deg'] = self.cell_lon_deg
            d['cell_alt_m'] = self.cell_alt_m
            d['cell_pos_time_type'] = self.cell_pos_time_type
            d['cell_pos_time_ms'] = self.cell_pos_time_ms
            d['cell_pos_gps_week'] = self.cell_pos_gps_week
            if self.version == 0x01:
                d['aux1_lat_deg'] = self.aux1_lat_deg
                d['aux1_lon_deg'] = self.aux1_lon_deg
                d['aux2_lat_deg'] = self.aux2_lat_deg
                d['aux2_lon_deg'] = self.aux2_lon_deg
            d['aux_time_type'] = self.aux_time_type
            d['aux_time_ms'] = self.aux_time_ms
            d['aux_time_gps_week'] = self.aux_time_gps_week
        if self.raw:
            d['raw'] = {k: v.hex() for k, v in self.raw.items()}
        return d


def _decode_identity(rec: Diag0x14FD, data: bytes, *, gsm: bool) -> None:
    """Serving-cell identity [4:16] + RAT-specific [30:38] — shared by v0x08
    and v0x03 (byte-identical heads). ``gsm`` is False for v0x03, where no
    GSM record has been seen, so its GSM fields stay in body_raw."""
    rec.mcc, rec.mnc, rec.tac_lac = unpack_from('<HHH', data, 4)
    rec.rat = data[10]
    rec.cell_id = unpack_from('<I', data, 12)[0]
    if rec.rat == _RAT_LTE:
        rec.pci, rec.earfcn = unpack_from('<II', data, 30)
    elif rec.rat == _RAT_GSM and gsm:
        rec.arfcn = unpack_from('<H', data, 30)[0]
        rec.bsic = data[32]
        rec.gsm_band = data[33]
        rec.raw['raw_34'] = bytes(data[34:38])
    else:
        # Unrecognised RAT values: identity header still decoded; RAT-specific
        # [30:38] kept raw rather than guessed.
        rec.raw['raw_30'] = bytes(data[30:38])


def _decode_cell_pos(rec: Diag0x14FD, data: bytes, off: int) -> None:
    """Block B — cell-DB position + its time, starting at ``off`` (v0x08 88,
    v0x03 86, v0x01 84); the same layout in every version."""
    lat_i, lon_i, alt = unpack_from('<iih', data, off)
    rec.cell_lat_raw, rec.cell_lon_raw = lat_i, lon_i
    rec.cell_lat_deg = lat_i * _LAT_SCALE
    rec.cell_lon_deg = lon_i * _LON_SCALE
    rec.cell_alt_m = alt
    rec.cell_pos_valid = not (lat_i == 0 and lon_i == 0)
    rec.cell_pos_time_type = data[off + 13]
    rec.cell_pos_time_ms = unpack_from('<I', data, off + 14)[0]
    rec.cell_pos_gps_week = unpack_from('<H', data, off + 18)[0]


def _decode_aux_time(rec: Diag0x14FD, data: bytes, off: int) -> None:
    """Aux time type + ms + week at ``off`` (v0x08 187, v0x03 177, v0x01 174)."""
    rec.aux_time_type = data[off]
    rec.aux_time_ms = unpack_from('<I', data, off + 1)[0]
    rec.aux_time_gps_week = unpack_from('<H', data, off + 5)[0]


def _decode_aux_pos(rec: Diag0x14FD, data: bytes, off: int) -> None:
    """Block C/D aux positions — four i32 (lat1, lat2, lon1, lon2) at ``off``
    (v0x08 157, v0x01 152); v0x03 never populates them, so does not read them."""
    a1_lat, a2_lat, a1_lon, a2_lon = unpack_from('<iiii', data, off)
    rec.aux1_lat_raw, rec.aux2_lat_raw = a1_lat, a2_lat
    rec.aux1_lon_raw, rec.aux2_lon_raw = a1_lon, a2_lon
    rec.aux1_lat_deg = a1_lat * _LAT_SCALE
    rec.aux1_lon_deg = a1_lon * _LON_SCALE
    rec.aux2_lat_deg = a2_lat * _LAT_SCALE
    rec.aux2_lon_deg = a2_lon * _LON_SCALE


def _decode_v01(rec: Diag0x14FD, data: bytes) -> None:
    """Fill the 194B / v0x01 (MDM9615) fields — the shared head, Block B at 84,
    the aux positions at 152 and the aux time at 174. Block A is zero in every
    corpus record, so its offsets are unverified and it stays raw."""
    _decode_identity(rec, data, gsm=False)
    _decode_cell_pos(rec, data, 84)
    _decode_aux_pos(rec, data, 152)
    _decode_aux_time(rec, data, 174)


def _decode_v03(rec: Diag0x14FD, data: bytes) -> None:
    """Fill the 197B / v0x03 (MDM9625) fields — v0x08's identity, Block B at
    -2 and the aux time at -10. Block A (time anchor) and the aux positions
    are zero in every corpus record, so their shifted offsets are unverified
    and they are left in body_raw (fields stay None)."""
    _decode_identity(rec, data, gsm=False)
    _decode_cell_pos(rec, data, 86)
    _decode_aux_time(rec, data, 177)


def _decode_v08(rec: Diag0x14FD, data: bytes) -> None:
    """Fill the 218B / v0x08 serving-cell record fields (offsets per the
    field map above; fixed across every v0x08 chipset in the corpus)."""
    _decode_identity(rec, data, gsm=True)

    rec.time_anchor_gps_ms = unpack_from('<I', data, 45)[0]
    rec.time_anchor_gps_week = unpack_from('<H', data, 49)[0]
    rec.time_anchor_unc_ns = unpack_from('<I', data, 55)[0]
    rec.time_anchor_slow_clock = unpack_from('<I', data, 74)[0]
    rec.time_anchor_valid = not (rec.time_anchor_gps_ms == 0
                                 and rec.time_anchor_gps_week == 0)

    _decode_cell_pos(rec, data, 88)
    _decode_aux_pos(rec, data, 157)
    _decode_aux_time(rec, data, 187)
    rec.aux_tac_lac = unpack_from('<H', data, 207)[0]


_V0A_POS_VALID = 0x01   # fix_valid_mask bit0 — position block [43:63]
_V0A_VEL_VALID = 0x02   # bit1 — velocity block [65:81]
_V0A_TIME_VALID = 0x04  # bit2 — time/leap block [103:112]


def _decode_v0a(rec: Diag0x14FD, data: bytes) -> None:
    """Fill the 391B / v0x0a fix-tagged serving-cell record fields (offsets per
    the field map above). Velocity and leap seconds are only exposed when their
    ``fix_valid_mask`` bit is set — with the bit clear the bytes are zero, not a
    measured 0 m/s. The cell identity is decoded unconditionally: a no-fix
    record (mask 0) still names its serving cell."""
    rec.mcc, rec.mnc, rec.tac_lac = unpack_from('<HHH', data, 2)
    rec.cell_id = unpack_from('<I', data, 8)[0]
    rec.pci = unpack_from('<H', data, 35)[0]
    rec.earfcn = unpack_from('<I', data, 39)[0]
    lat, lon, alt, hunc, vunc = unpack_from('<fffff', data, 43)
    rec.latitude_deg = lat
    rec.longitude_deg = lon
    rec.altitude_m = alt
    # No-fix sentinel: the whole position block is zero-filled.
    rec.position_valid = not (lat == 0.0 and lon == 0.0)
    rec.hor_unc_m = hunc
    rec.vert_unc_m = vunc
    mask = data[63]
    rec.fix_valid_mask = mask
    if mask & _V0A_VEL_VALID:
        rec.speed_mps = unpack_from('<f', data, 65)[0]
        rec.heading_rad = unpack_from('<f', data, 73)[0]
    rec.fix_gps_week, rec.fix_gps_ms = unpack_from('<HI', data, 81)
    rec.contrib_pct = list(data[89:103])
    if mask & _V0A_TIME_VALID:
        rec.leap_seconds = data[103]


# --- Ground-truth recipe ---------------------------------------------------
# The 391B / v0x0a body position block (latitude/longitude/altitude) is grounded
# offline against LG290P RTCM MSM7 reference truth; its cell identity, fix time,
# uncertainty and velocity are byte-joined to in-capture F3 and co-emitted logs
# (0x1476, 0x1748). The 218B / v0x08 serving-cell record is grounded by
# in-capture F3 + 0x60 event oracles.

@register(
    0x14FD, domain="gnss",
    name="0x14FD",
    description=("GNSS data report (0x14FD) — TLE serving-cell records: v0x08 218B "
                 "(cell identity + time anchor + cell-DB position) / v0x03 197B "
                 "(its MDM9625 ancestor: identity + cell-DB position + times) / "
                 "v0x01 194B (the MDM9615 ancestor of v0x03, + aux positions) / "
                 "v0x0a 391B / 390B (the GNSS fix tagged with the serving cell: identity + "
                 "position + uncertainty + velocity + fix time)"),
    version=9,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=("Clean-room RE from FN980m SDX55 + EG18-NA SDX20 V2; 391B position "
                   "block cross-validated vs LG290P RTCM MSM7 and byte-joined to the "
                   "same-fixtime 0x1476, its cell identity to F3 tle_base.cpp and the "
                   "co-emitted 0x1748; 218B serving-cell record byte-joined to F3 "
                   "tle_log.c/tlm_ptm.c/ale_getpt.c/mc_clock.c prints and 0x60 "
                   "EVENT_GNSS_TLE_POS_UPDATE_C / EVENT_GNSS_TLE_TIME_TAG_C payloads; 197B "
                   "v0x03 (T77W595 MDM9625) byte-joined to F3 tle_log.c, the co-emitted "
                   "0x1476 and 0x60 TLE_CELL_CHANGE_C / TLE_POS_UPDATE_C. The 390 B "
                   "v0x0a form (SDX24, SDX50M) is the 391 B layout with one byte fewer "
                   "in its zero run; identity and position decode at the same offsets. "
                   "194B v0x01 (EM7355 MDM9615, v9) byte-joined to F3 tle_log.c "
                   "identity / SendPosReport TimeTickMsec, the co-emitted 0x1476 f64 "
                   "position and 0x60 TLE_CELL_CHANGE_C / TLE_POS_UPDATE_C. "
                   "v8 surfaces every unnamed byte run raw (`raw`, keyed by "
                   "the .ksy field name) and refuses a 390 B record whose 02 01 "
                   "marker sits at the 391 B position [114:116]. "
                   "A payload shorter than its version's minimum record (v0x01 194 B / "
                   "v0x03 197 B / "
                   "v0x08 218 B / v0x0a 390 B) returns None (registry WARN)."),
    source_url="",
    issues=(),
    primary_issue=None,
    # Both versions carry the serving-cell key (MCC/MNC/TAC/cell id) and its
    # RAT/EARFCN context; v0x0a also carries the device fix. v0x08's
    # cell_lat/lon is a cell-DB estimate, not an observation position.
    wigle_direct=True,
    wigle_roles=("identity", "position", "rat-context"),
    # Completeness metadata. Identified+parsed fields: the 4-byte
    # header (version, state, byte2, byte3) shared by both variants; the cell
    # identity (mcc, mnc, tac_lac, rat, cell_id, pci, earfcn, arfcn, bsic,
    # gsm_band — the non-GSM subset on both versions); v0x0a's fix
    # (latitude_deg, longitude_deg, altitude_m, hor_unc_m, vert_unc_m,
    # fix_valid_mask, speed_mps, heading_rad, fix_gps_week, fix_gps_ms,
    # leap_seconds, contrib_pct); v0x08's time anchor
    # (time_anchor_gps_week/_gps_ms/_slow_clock/_unc_ns), cell position
    # (cell_lat_deg/_lon_deg/_alt_m, cell_pos_time_type, cell_pos_time_ms,
    # cell_pos_gps_week) and auxiliary block (aux1/aux2 lat/lon, aux_time_type,
    # aux_time_ms, aux_time_gps_week, aux_tac_lac). The *_valid flags are
    # derived (not on-wire fields, so not counted). v0x03 adds no new names (it
    # reuses v0x08's identity / cell_pos_* / aux_time_* fields), and neither
    # does v0x01 (it adds v0x08's aux1/aux2 lat/lon). Raw/unnamed
    # bytes of all variants stay in body_raw and are NOT in the denominator — 44/44 means
    # "everything identified is parsed", not "100% of bytes decoded".
    fields_identified=44,
    fields_parsed=44,
    # byte3 is NOT pinned: on v0x0a it is the MCC high byte (0x01 for US MCCs
    # 310-316, 0x02 for e.g. 724), so an enum [0x00, 0x01] would reject every
    # MCC outside 256..511.
    field_invariants={
        "version": {"enum": [0x01, 0x03, 0x08, 0x0a]},
        "payload_size": {"enum": [194, 197, 218, 390, 391]},
    },
)
def parse_0x14fd(log_time: int, data: bytes) -> Diag0x14FD | None:
    if len(data) < 4:
        return None
    # Layer-1 enforcement of field_invariants version=[0x01, 0x03, 0x08, 0x0a].
    # Clean 1:1 (version, payload_size): v=0x01 @ 194B (MDM9615), v=0x03 @
    # 197B (MDM9625), v=0x08 @
    # 218B (SDX20/MDM9x07/MDM9x30 era), v=0x0a @ 391B (SDX55/SDX62 5G-NR era).
    min_len = _RECORD_LEN.get(data[0])
    if min_len is None:
        return None
    # Each version is a fixed-offset record. A shorter payload is truncated and
    # returns None (registry WARN) rather than degrading to a header-only
    # record. Longer payloads are accepted (body offsets are fixed).
    if len(data) < min_len:
        return None
    # A 391 B v0x0a record cut by one byte is 390 B long. The native 390 B form
    # carries its raw tail u16 at [382:384]; the 391 B form keeps [382] zero and
    # its u16 at [383:385]. So a 390 B record with [382] == 0 and a non-zero
    # [383:385] is a cut 391 B record and returns None. When the u16 is zero the
    # two differ only by a dropped trailing zero, and no decoded field changes.
    if (data[0] == 0x0a and len(data) == 390 and data[382] == 0
            and (data[383] or data[384])):
        return None
    # v8: the 390 B form drops its byte at [112:114], so its 02 01 marker sits
    # at [113:115]; a cut 391 B record keeps it at [114:116]. This catches the
    # cut whatever the tail word holds. Only an all-zero no-fix record (no
    # marker) stays undetectable, and its cut loses one zero byte.
    if (data[0] == 0x0a and len(data) == 390 and data[113] == 0
            and data[114:116] == _V0A_MARKER):
        return None
    rec = Diag0x14FD(
        log_time=log_time,
        version=data[0],
        state=data[1],
        byte2=data[2],
        byte3=data[3],
        payload_size=len(data),
        body_raw=data[4:],
    )
    for key, start, end in _RAW_SPANS[data[0]]:
        rec.raw[key] = bytes(data[start:end])
    # Version-dispatched body decode. Offsets are fixed per version; the full
    # record length was validated above.
    if data[0] == 0x0a:
        _decode_v0a(rec, data)
    elif data[0] == 0x03:
        _decode_v03(rec, data)
    elif data[0] == 0x01:
        _decode_v01(rec, data)
    else:
        _decode_v08(rec, data)
    return rec
