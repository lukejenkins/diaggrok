"""0x1807 — GNSS position-engine multiplexed measurement log, full per-(version,subtype) decode.

**Subsystem: GNSS, not LTE ML1** (F3-grounded on every F3-bearing capture).
The record's GPS time is printed, as an exact argument, by the GNSS position
engine's own F3 at the same epoch (≤ 1 ms), on every version:

  * subtype 4 (heartbeat) ``tick_ms`` @[5:9] = GPS ms-of-week —
    ``nf_navsolution.c "L1 band jamming detected …"`` args (…, week, msec),
    ``nf_navsolution.c "UpdEnvDetector: [Fcount=%lu, GpsMsec=%lu …"`` arg1,
    ``gile_proc.c "GILE: Virgo Integral not found for GpsMsec %u"`` arg0,
    ``tle_ptm_mgr.cpp`` / ``tlm_ptm.c`` arg2.
  * subtypes 1/2/3 ``ts0_gps_ms mod 604800000`` = the same ms-of-week —
    ``ple_proc.c`` (PLE propagation / de-weighting prints) and ``ale_proc.c``.

A control (the value + 500 ms, still inside the live time range) scores 0 at
≤ 1 ms on every version. Co-temporal ``lte_ml1_*`` F3 in a single capture can
suggest an LTE ML1 log, but those prints are not co-emitted with the record.
Consequences: ``cell_id_cand`` (subtype 2) is NOT an LTE PCI — it stays a raw
u16 with unknown GNSS meaning, and v0b records carry values above 503; the
subtype-1/2 floats are GNSS-engine internals. The full decoder rests on a 6,379-record
cross-generation corpus walk (12 captures, MDM9x07 / MDM9x30 /
MDM9x40 / SDX20 / SDX55 / X55 / SDX62 / SDX65) with adversarial verification of
every structural claim.

=== The dispatch model — (version byte0, subtype byte2) ===

0x1807 is a MULTIPLEXED log: one wire code carries four distinct message layouts,
selected by **byte 2 (subtype)**, at a **byte 0 (version)** that tracks the header
format generation. The corpus holds these profiles, and any other (version,
subtype, size) is refused (see "The size rule"):

  version subtype size  class          emitting chips (generations)
  ------- ------- ----  -------------  ---------------------------------------
  0x01    4        40   heartbeat      em9190/fn980/rm500q/sim8202/lm960/em7511/eg18na
  0x0b    4        40   heartbeat      rm520ngl/em9291                     (SDX62/65)
  0x03    3       248   medium         lm960/em7511/em7455/mc7455/eg18na
  0x04    3       284   medium         em9190/fn980/rm500q/sim8202         (SDX55/X55)
  0x05    3       368   medium         SDX55 builds that also send 2828 / 2905
  0x0b    3       368   medium         rm520ngl/em9291/fx4200              (SDX62/65/72)
  0x04    1      2021   large type-1   lm960/em7511/em7455/mc7455/eg18na
  0x05    1      2708   large type-1   em9190/fn980/rm500q/sim8202         (SDX55)
  0x05    1      2828   large type-1   newer SDX55 builds (the v0b row layout)
  0x0b    1      2828   large type-1   rm520ngl/em9291/fx4200              (SDX62/65/72)
  0x05    2      1767   fine  type-2   em7455/mc7455                       (MDM9x30)
  0x06    2      1900   fine  type-2   lm960/em7511/eg18na
  0x09    2      2614   fine  type-2   sim8202                             (X55)
  0x0a    2      2593   fine  type-2   em9190/fn980/rm500q                 (SDX55)
  0x0a    2      2905   fine  type-2   newer SDX55 builds
  0x0b    2      2939   fine  type-2   rm520ngl/em9291                     (SDX62/65)
  0x0b    2      3095   fine  type-2   fx4200                              (SDX72)

`version` is a layout/format tag, NOT a silicon id (0x04 spans 5 generations); do
not read generation from it. **0x09 is a real, corpus-attested version** (SIM8202
X55, 150 records).

=== Universal header (subtypes 1/2/3 share bytes 0..28) ===

  off    field           grnd  meaning
  -----  --------------  ----  --------------------------------------------------
  0      version         ✅    format enum {01,03,04,05,06,09,0a,0b}
  1      hdr_subtag      ❌    minor header tag: 0x03 on MDM9x30 (em7455/mc7455),
                               0x04 everywhere else. Not a physical quantity.
  2      subtype         ✅    message discriminator {1,2,3,4} (size-class above)
  3:5    valid_len (u16) ✅    valid-data length, counted from byte 13: the data
                               ends at 13 + valid_len and the rest of the buffer
                               is padding. That gives the entry count of subtypes
                               1 / 2 (``valid_entries``, below) and 40 for the
                               heartbeat (27); const 4 on subtype-3.
  5:13   ts0_gps_ms (u64)✅    GPS time, ms since 1980-01-06 (NO leap correction);
                               usually on a whole second, but not always (some
                               firmware logs at 100 ms steps); newest of the
                               three. Decoding it reproduces each
                               capture's wall-clock date (+18 s GPS-UTC leap in
                               2026). High dword is constant within a capture and
                               identical across every profile of that capture —
                               proving a single shared clock.
  13:21  ts1_gps_ms (u64)✅    GPS measurement timestamp (oldest). subtype-1/2 ONLY.
  21:29  ts2_gps_ms (u64)✅    GPS measurement timestamp (middle). subtype-1/2 ONLY.
                               Ordering ts1 <= ts2 <= ts0 holds 100%; ts2-ts1 ~ 1 s.

subtype-3 reuses [13:17] as a local +1000/record ms counter (NOT ts1) and
[17:33] as its own header (v6, below). subtype-4 (40B) has no 48-byte header at
all (see below).

fmt region [29:33] is subtype-specific:
  subtype-1: phase_flag@29 (✅ 0x01 when ts0>ts2, 0x03 when ts0==ts2, alternates),
             fmt_b30@30, fw_fmt_flag@31 (0x0a on a minority of em9190/rm520ngl
             firmware records, else 0x01), then hdr_tail_raw [32:header].
  subtype-2: 00 00 00 00 (the first bytes of `preamble`).
  subtype-3: medium_b27_raw [27:31] + medium_fmt_b31@31 + medium_fmt_b32@32 (v6).

=== subtype-1 (large type-1) — fixed block, then measurement rows ===
Bytes [0:713] are a fixed block on every version. From byte 713 come the rows,
each { u8 row_flag ; f32 lane[(stride-1)//4] }, and
``13 + valid_len == 713 + stride * N`` gives the number of live rows N:

  version  size  stride  row slots from 713   header fields end at
  0x04     2021  109     12                   59
  0x05     2708  133     15                   48
  0x05     2828  141     15                   48
  0x0b     2828  141     15                   48

row_flag is a row id: unique within a record, 0 and 1 first, then 4 / 5 / 6 / 7 on
v04 and 8 / 9 / 10 / 11 on v05 / v0b. (Do NOT read "flag==0 => empty".) One v04
form has no live row: valid_len 321 ends inside the fixed block at byte 334, and
the rows after it are stale leftovers.

The header is the universal [0:29], the fmt bytes [29:32], then hdr_tail_raw
[32:header] (v6): 16 B on the 48-byte-header versions, 27 B on v04 (whose
[48:57] on the committed fixture opens like the other versions' byte 48: 0x00,
0.1f, 1.0f). Corpus (1,443,910 records): fmt_b30 is 0x02 or 0x00, and tail[0] is
0x02 or 0x06 in the same counts on every version; tail[2:4] is constant per
version (10 10 on v04, 04 00 on v05 / v0b); tail[4:9] is zero on every record;
tail[9:13] is non-zero on every record.

``meas_rows`` tiles the record at the row stride from the first row-aligned
offset at or after the header, so its first slots read the fixed block, not
rows; ``MeasRow.valid`` marks the live rows and only those lanes are floats by
construction. The slot that holds byte 713 is 6 on v04, 5 on v05 / 2708 B and 4
on the 141-byte stride, where the tiling starts at 149 and ``pre_rows_raw``
holds [48:149].

⛔ Up to parser v7 the 2828 B records were cut wrongly: v0b from byte 48, which
is not row-aligned (713 - 48 is not a multiple of 141), and v05 / 2828 B at the
2708 B form's 133-byte stride. Every row crossed two real ones, one byte off the
float grid. The "101-byte all-zero trailer" that reading left over was the end of
the last empty row; ``array_trailer`` is now always empty.

A live row opens with the receiver position: three f64 at row byte 1, ECEF X / Y /
Z in metres (``MeasRow.ecef_m``). On every version its length is an Earth radius
on every live row sampled, and on SDX72 v0b it matches the 0x1C8F fix of the same
GPS second to a median under 0.1 m. ``lanes`` 0..5 are the halves of those doubles,
not floats. On the 133- and 141-byte strides lanes 15..17 are a second ECEF triple,
as f32, at a median under 0.2 m from the first but sometimes far from it; what tells
the two apart is not known.

A subtype-1 or subtype-3 record therefore discloses where the receiver is, in
``ecef_m`` / ``medium_ecef_m`` and again in the raw lanes. Subtypes 2 and 4 showed
no position.

The other lane floats are engine-internal measurement values, NOT dBm RSRP —
shipped as structural `lanes`, with no invented semantic labels.

=== subtype-3 (medium) — 248/284/368 ===
  5:13   ts0_gps_ms (u64)       ✅ GPS time, as on subtypes 1/2
  13:17  local_ms_ctr (u32)     ✅ local +1000/record ms counter
  17:19  gps_week (u16)         ✅ ts0_gps_ms // 604800000 (v6)
  19:23  gps_ms_of_week (u32)   ✅ ts0_gps_ms %  604800000 (v6)
  23:27  medium_word_23 (u32)   ❌ local_ms_ctr's magnitude, unlabelled (v6)
  27:31  medium_b27_raw (raw)   ❌ 01 00 00 00 on 1,166 / 19,103 v0b records, zero on
                                 every v03 / v04 / v05 one (v6)
  31     medium_fmt_b31 (u8)    ❌ 0x08; 0x03 on 1,774 v0b records (v6)
  32     medium_fmt_b32 (u8)    ❌ 66 values on v03, few per capture (v6)
  33:    medium_body / medium_tail — a config/measurement body containing an
         8-byte-stride default table whose empty entries are filled with the
         sentinel float 599584.9375 (0x4912620f) — 16,974 occurrences
         corpus-wide, all in subtype-3. Shipped as f32 lanes (structural).
  176 / 212 / 292 (size 248 / 284 / 368)
         medium_ecef_m (3 x f64) ✅ receiver position, ECEF metres; all zero on
         some records (None). It sits off the f32 lane grid, so the lanes that
         cross it are not floats.
[17:33] is either all zero (4,216 of 602,156 corpus records) or populated, and
gps_week * 604800000 + gps_ms_of_week == ts0_gps_ms on 597,937 of them: the
pair is the record's GPS time written a second way, F3-grounded with it.

=== subtype-4 (heartbeat) — 40 bytes ===
  0 version ✅ / 1 subtag / 2 subtype=4 ✅ / 3:5 valid_len=27 ✅ /
  5:9 tick_ms(u32,+1000/rec ✅) / 9:13 reserved, zero on all 137,560 corpus records /
  13:21 sys_time_a(u64 ✅) / 21:24 marker_a / 24:32 sys_time_b(u64, == a in
  ~99.7% ✅) / 32:36 marker_b / 36:40 hb_trailer_f (f32, structural).

=== The size rule ===
A record is a fixed-size buffer whose size is not on the wire. It is accepted when
its size is one seen in the corpus for its (version, subtype) and, on the two
array subtypes, when its live data fits (13 + valid_len <= size). Everything else
returns None. The two versions of the fine subtype seen at two sizes grew by whole
26-byte cells, but a new size is still refused until it is seen. A record cut by whole empty cells to
another attested size is the one truncation that still parses, and it loses
nothing but padding.

Every byte of every profile is decoded into a typed field, a raw field or a
typed measurement array, except the heartbeat's reserved [9:13], zero on all
137,560 corpus heartbeats. Until v6 that claim was made without a check:
subtype-3 [17:33] and subtype-1 [30] / [32:header] carried live bytes on no
field. The per-version Kaitai spec reads every byte
sequentially, which is what found them; ``tests/test_diag_0x1807.py`` now
rebuilds every fixture from its dataclass. fields_parsed counts only the
semantically GROUNDED fields; fields_identified counts every distinct typed or
raw field. Every structural claim was adversarially verified.

Log name: LOG_EVENT_LTE_RRC_IRAT_REDIR_FROM_EUTRAN_START
"""
from __future__ import annotations

from dataclasses import dataclass
from struct import pack, unpack_from
from typing import Any

from diaggrok.registry import register

# Version enum (byte 0). 0x09 (SIM8202 / X55) is a corpus-attested value.
_1807_VERSIONS: tuple[int, ...] = (0x01, 0x03, 0x04, 0x05, 0x06, 0x09, 0x0a, 0x0b)
_1807_SUBTYPES: frozenset[int] = frozenset({0x01, 0x02, 0x03, 0x04})

# subtype-1 (large type-1): where the header fields end, keyed by version byte.
_ST1_HEADER = {0x04: 59, 0x05: 48, 0x0b: 48}
_ST1_DEFAULT_HEADER = 48
# subtype-1 row tiling, keyed by (version, size): (first row-aligned offset at or
# after the header, stride). The live rows start at byte 713 on every version.
_ST1_ROWS_START = 713
_ST1_TILING = {(0x04, 2021): (59, 109), (0x05, 2708): (48, 133),
               (0x05, 2828): (149, 141), (0x0b, 2828): (149, 141)}
# subtype-3: where the receiver ECEF position (three f64) sits, keyed by size.
_ST3_ECEF_START = {248: 176, 284: 212, 368: 292}
# subtype-2 (fine type-2): where the live cells start, keyed by version byte.
_ST2_CELLS_START = {0x05: 155, 0x06: 158, 0x09: 300, 0x0a: 279, 0x0b: 313}
_ST2_STRIDE = 26
_FINE_CONSTELLATIONS = {0: "GPS", 1: "GLONASS", 2: "BEIDOU", 3: "GALILEO"}   # flag0
# valid_len counts from this byte: the live data ends at 13 + valid_len.
_VALID_LEN_ORIGIN = 13

_SENTINEL_MEDIUM = 0x4912620F     # 599584.9375f — subtype-3 empty-table-slot fill

# Record sizes seen in the corpus, per (version, subtype). The size is not on the
# wire, and the subtype-2 cell tiling is END-aligned, so a record short by even one
# padding byte would shift every cell. See "The size rule" in the module docstring.
_KNOWN_SIZES: dict[tuple[int, int], frozenset[int]] = {
    (0x01, 0x04): frozenset({40}),                 # heartbeat
    (0x0b, 0x04): frozenset({40}),
    (0x03, 0x03): frozenset({248}),                # medium
    (0x04, 0x03): frozenset({284}),
    (0x05, 0x03): frozenset({368}),
    (0x0b, 0x03): frozenset({368}),
    (0x04, 0x01): frozenset({2021}),               # large type-1
    (0x05, 0x01): frozenset({2708, 2828}),
    (0x0b, 0x01): frozenset({2828}),
    (0x05, 0x02): frozenset({1767}),               # fine type-2
    (0x06, 0x02): frozenset({1900}),
    (0x09, 0x02): frozenset({2614}),
    (0x0a, 0x02): frozenset({2593, 2905}),
    (0x0b, 0x02): frozenset({2939, 3095}),
}


def _u16(d: bytes, o: int) -> int:
    return unpack_from("<H", d, o)[0]


def _u32(d: bytes, o: int) -> int:
    return unpack_from("<I", d, o)[0]


def _u64(d: bytes, o: int) -> int:
    return unpack_from("<Q", d, o)[0]


def _f32(d: bytes, o: int) -> float:
    return unpack_from("<f", d, o)[0]


def _ecef(d: bytes, off: int) -> tuple[float, float, float] | None:
    """Three f64 as an ECEF position in metres; None if all zero (no position)."""
    x, y, z = unpack_from("<3d", d, off)
    return (x, y, z) if (x or y or z) else None


def _entries(valid_end: int, start: int, stride: int) -> int | None:
    """Live entries in an array at `start`: 0 if the live data ends before it,
    None if it does not end on an entry boundary."""
    if valid_end <= start:
        return 0
    n, rem = divmod(valid_end - start, stride)
    return None if rem else n


def _size_ok(version: int, subtype: int, d: bytes) -> bool:
    """The size rule: an attested size, whose live data fits in the record."""
    if len(d) not in _KNOWN_SIZES.get((version, subtype), ()):
        return False
    return subtype not in (0x01, 0x02) or _VALID_LEN_ORIGIN + _u16(d, 3) <= len(d)


def _f32_lanes(d: bytes, start: int, end: int
               ) -> tuple[tuple[float, ...], tuple[int, ...], tuple[int, ...]]:
    """Decode [start:end] as float32 lanes, their u32 words, and the trailing
    (<4) bytes as ints."""
    n = (end - start) // 4
    words = unpack_from(f"<{n}I", d, start)
    lanes = unpack_from(f"<{n}f", d, start)
    tail = tuple(d[start + 4 * n:end])
    return lanes, words, tail


@dataclass
class Diag0x1807FineCell:
    """subtype-2 fine measurement cell (26 bytes) — fully field-decoded.

    `valid` marks a live cell, one inside the count the header's valid_len
    declares. A slot that is not valid is either part of the fixed block before the
    cells or empty padding after them. present is 0x01 or 0x81 on every live cell.
    cell_id_cand is a raw u16 of unknown meaning; the name is historical.
    meas_a/meas_b are structural engine-internal measurement floats (no dBm label).
    """
    flag0: int
    present: int
    pad2: int
    type_a: int
    type_b: int
    subrec_id: int
    word6: int
    cell_id_cand: int
    meas_a: float
    word14: int
    word16: int
    meas_b: float
    word22: int
    word24: int
    # meas_a / meas_b as u32 bit patterns: the byte-exact raw view.
    meas_a_word: int = 0
    meas_b_word: int = 0
    valid: bool = False

    @property
    def populated(self) -> bool:
        return self.valid

    @property
    def sv_id(self) -> int | None:
        """Unified GNSS SV number, the u16 at +5; None on a slot that is not live."""
        return self.subrec_id | (self.word6 & 0xFF) << 8 if self.valid else None

    @property
    def constellation(self) -> str | None:
        """flag0 by name; None on a slot that is not live or for an unseen value."""
        return _FINE_CONSTELLATIONS.get(self.flag0) if self.valid else None

    def to_dict(self) -> dict[str, Any]:
        return {
            "flag0": self.flag0, "present": self.present, "pad2": self.pad2,
            "type_a": self.type_a, "type_b": self.type_b, "subrec_id": self.subrec_id,
            "word6": self.word6, "cell_id_cand": self.cell_id_cand,
            "meas_a": self.meas_a, "word14": self.word14, "word16": self.word16,
            "meas_b": self.meas_b, "word22": self.word22, "word24": self.word24,
            "populated": self.populated, "valid": self.valid,
            "sv_id": self.sv_id, "constellation": self.constellation,
        }


@dataclass
class Diag0x1807MeasRow:
    """subtype-1 large-type-1 measurement row: u8 row_flag + f32 lane vector.

    row_flag is a row id, unique within a record's live rows. `lanes` are
    structural engine-internal measurement floats, NOT dBm. `valid` marks a live
    row; a slot that is not valid reads the fixed block before the rows, or what an
    older record left after them (`populated` is only "not all zero").
    `lane_words` are the same lanes as their u32 bit patterns: a Python float
    cannot carry a signaling NaN's payload on CPython 3.13, so the
    words are the byte-exact raw view and `lanes` is the float view of them.
    """
    row_flag: int
    lanes: tuple[float, ...]
    lane_words: tuple[int, ...] = ()
    valid: bool = False

    @property
    def populated(self) -> bool:
        return self.row_flag != 0 or any(x != 0.0 for x in self.lanes)

    @property
    def ecef_m(self) -> tuple[float, float, float] | None:
        """Receiver position, ECEF X / Y / Z in metres: the three f64 at row byte 1
        (lane words 0..5). None on a slot that is not a live row, or if all zero."""
        if not self.valid or len(self.lane_words) < 6:
            return None
        return _ecef(pack("<6I", *self.lane_words[:6]), 0)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "row_flag": self.row_flag, "lanes": list(self.lanes),
            "populated": self.populated, "valid": self.valid}
        if self.ecef_m is not None:
            d["ecef_m"] = list(self.ecef_m)
        return d


@dataclass
class Diag0x1807:
    """GNSS 0x1807 — multiplexed measurement log, decoded per (version, subtype).

    Common fields are always set. Subtype-specific fields are None / empty for the
    other subtypes (mirrors the multiplexed wire format). Every payload byte is
    on a field (since v6) except the heartbeat's [9:13], which is zero on every
    corpus heartbeat; ``tests/test_diag_0x1807.py`` rebuilds each
    fixture from its dataclass to keep that true.
    """
    log_time: int
    version: int
    subtag: int
    subtype: int
    valid_len: int
    payload_size: int
    # --- universal timestamps (subtypes 1/2/3 carry ts0; 1/2 also carry ts1/ts2) ---
    ts0_gps_ms: int | None = None
    ts1_gps_ms: int | None = None
    ts2_gps_ms: int | None = None
    # --- subtype-1 (large type-1) ---
    phase_flag: int | None = None
    fw_fmt_flag: int | None = None
    # [30] and [32:header] (16 B; 27 B on v04): live header bytes no field held
    # until v6, from the Kaitai audit, surfaced verbatim, semantics unknown.
    fmt_b30: int | None = None
    hdr_tail_raw: bytes | None = None
    pre_rows_raw: bytes = b""          # [48:149] on the 141-byte stride, else empty (v8)
    meas_rows: tuple[Diag0x1807MeasRow, ...] = ()
    array_trailer: tuple[int, ...] = ()     # always empty since v8: every size tiles exactly
    # --- subtype-2 (fine type-2) ---
    preamble: tuple[int, ...] = ()
    fine_cells: tuple[Diag0x1807FineCell, ...] = ()
    # --- subtype-3 (medium) ---
    local_ms_ctr: int | None = None
    # [17:33], from the v6 Kaitai audit: until v6 on no field. [17:23] is the GPS
    # time as week + ms-of-week (== ts0_gps_ms whenever the block is populated,
    # 597,937 / 602,156 corpus records); the rest is surfaced unlabelled. [27:31]
    # is zero on v03 / v04 / v05 and 01 00 00 00 on 6% of v0b (SDX62/65) records.
    gps_week: int | None = None
    gps_ms_of_week: int | None = None
    medium_word_23: int | None = None
    medium_fmt_b31: int | None = None
    medium_fmt_b32: int | None = None
    medium_b27_raw: bytes | None = None
    medium_body: tuple[float, ...] = ()
    # medium_body as u32 bit patterns since v7. A float cannot carry a
    # signaling NaN's payload on CPython 3.13: f32 -> double sets the quiet bit,
    # so packing `medium_body` back changes the record. The words are the
    # byte-exact raw view; `medium_body` is the float view of them.
    medium_body_words: tuple[int, ...] = ()
    medium_tail: tuple[int, ...] = ()
    medium_ecef_m: tuple[float, float, float] | None = None  # receiver position, ECEF metres (v8)
    # --- subtype-4 (40B heartbeat) ---
    tick_ms: int | None = None
    sys_time_a: int | None = None
    # [21:24] / [32:36] — 3+4 raw bytes trailing each sys_time. A 25,444-record
    # corpus walk found these vary in ~14.5% of records (uniq=2..4), so they are
    # not constant markers despite looking constant in small samples. They stay
    # undecoded and NOT pinned as invariants, but they are live per-record bytes, so
    # they are surfaced verbatim (as with 0x158C reserved2 / 0x1C8F residue) rather
    # than discarded — brought into the 3-way diff as raw byte fields.
    marker_a: bytes | None = None
    sys_time_b: int | None = None
    marker_b: bytes | None = None
    hb_trailer_f: float | None = None
    hb_trailer_word: int | None = None      # hb_trailer_f's u32 bits
    # --- derived ---
    num_populated: int = 0
    # Live rows (subtype 1) or cells (subtype 2) by the header's valid_len; None on
    # the other subtypes, or if the live data does not end on an entry boundary.
    valid_entries: int | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "type": "Diag0x1807",
            "log_time": self.log_time,
            "version": self.version,
            "subtag": self.subtag,
            "subtype": self.subtype,
            "valid_len": self.valid_len,
            "payload_size": self.payload_size,
            "num_populated": self.num_populated,
        }
        if self.valid_entries is not None:
            d["valid_entries"] = self.valid_entries
        if self.ts0_gps_ms is not None:
            d["ts0_gps_ms"] = self.ts0_gps_ms
        if self.ts1_gps_ms is not None:
            d["ts1_gps_ms"] = self.ts1_gps_ms
            d["ts2_gps_ms"] = self.ts2_gps_ms
        if self.subtype == 0x01:
            d["phase_flag"] = self.phase_flag
            d["fmt_b30"] = self.fmt_b30
            d["fw_fmt_flag"] = self.fw_fmt_flag
            if self.hdr_tail_raw is not None:
                d["hdr_tail_raw"] = self.hdr_tail_raw.hex()
            if self.pre_rows_raw:
                d["pre_rows_raw"] = self.pre_rows_raw.hex()
            d["meas_rows"] = [r.to_dict() for r in self.meas_rows]
            if self.array_trailer:
                d["array_trailer"] = list(self.array_trailer)
        elif self.subtype == 0x02:
            if self.preamble:
                d["preamble"] = list(self.preamble)
            d["fine_cells"] = [c.to_dict() for c in self.fine_cells]
        elif self.subtype == 0x03:
            d["local_ms_ctr"] = self.local_ms_ctr
            d["gps_week"] = self.gps_week
            d["gps_ms_of_week"] = self.gps_ms_of_week
            d["medium_word_23"] = self.medium_word_23
            d["medium_fmt_b31"] = self.medium_fmt_b31
            d["medium_fmt_b32"] = self.medium_fmt_b32
            if self.medium_b27_raw is not None:
                d["medium_b27_raw"] = self.medium_b27_raw.hex()
            d["medium_body"] = list(self.medium_body)
            if self.medium_ecef_m is not None:
                d["medium_ecef_m"] = list(self.medium_ecef_m)
            if self.medium_tail:
                d["medium_tail"] = list(self.medium_tail)
        elif self.subtype == 0x04:
            d["tick_ms"] = self.tick_ms
            d["sys_time_a"] = self.sys_time_a
            if self.marker_a is not None:
                d["marker_a"] = self.marker_a.hex()
            d["sys_time_b"] = self.sys_time_b
            if self.marker_b is not None:
                d["marker_b"] = self.marker_b.hex()
            d["hb_trailer_f"] = self.hb_trailer_f
        return d


def _parse_heartbeat(log_time: int, d: bytes, ver: int) -> Diag0x1807:
    """subtype 4 — 40-byte heartbeat (no 48-byte universal header)."""
    tick_ms = _u32(d, 5) if len(d) >= 9 else None
    sys_a = _u64(d, 13) if len(d) >= 21 else None
    mk_a = bytes(d[21:24]) if len(d) >= 24 else None
    sys_b = _u64(d, 24) if len(d) >= 32 else None
    mk_b = bytes(d[32:36]) if len(d) >= 36 else None
    trailer_f = _f32(d, 36) if len(d) >= 40 else None
    trailer_w = _u32(d, 36) if len(d) >= 40 else None
    return Diag0x1807(
        log_time=log_time, version=ver, subtag=d[1], subtype=d[2],
        valid_len=_u16(d, 3), payload_size=len(d),
        tick_ms=tick_ms, sys_time_a=sys_a, marker_a=mk_a,
        sys_time_b=sys_b, marker_b=mk_b, hb_trailer_f=trailer_f,
        hb_trailer_word=trailer_w,
    )


def _parse_medium(log_time: int, d: bytes, ver: int) -> Diag0x1807:
    """subtype 3 — medium (248/284/368): header + structural f32 body."""
    ts0 = _u64(d, 5) if len(d) >= 13 else None
    local_ms = _u32(d, 13) if len(d) >= 17 else None
    body_lanes, body_words, body_tail = (_f32_lanes(d, 33, len(d)) if len(d) > 33
                                         else ((), (), ()))
    return Diag0x1807(
        log_time=log_time, version=ver, subtag=d[1], subtype=d[2],
        valid_len=_u16(d, 3), payload_size=len(d), ts0_gps_ms=ts0,
        local_ms_ctr=local_ms,
        gps_week=_u16(d, 17) if len(d) >= 19 else None,
        gps_ms_of_week=_u32(d, 19) if len(d) >= 23 else None,
        medium_word_23=_u32(d, 23) if len(d) >= 27 else None,
        medium_fmt_b31=d[31] if len(d) > 31 else None,
        medium_fmt_b32=d[32] if len(d) > 32 else None,
        medium_b27_raw=bytes(d[27:31]) if len(d) >= 31 else None,
        medium_body=body_lanes, medium_body_words=body_words, medium_tail=body_tail,
        medium_ecef_m=_ecef(d, _ST3_ECEF_START[len(d)]),
    )


def _parse_large_type1(log_time: int, d: bytes, ver: int) -> Diag0x1807:
    """subtype 1 — fixed block, then rows from byte 713, tiled at the row stride."""
    header = _ST1_HEADER.get(ver, _ST1_DEFAULT_HEADER)
    start, stride = _ST1_TILING[ver, len(d)]
    first = (_ST1_ROWS_START - start) // stride
    live = _entries(_VALID_LEN_ORIGIN + _u16(d, 3), _ST1_ROWS_START, stride)
    nlanes = (stride - 1) // 4
    count = (len(d) - start) // stride
    rows = tuple(
        Diag0x1807MeasRow(
            row_flag=d[base], lanes=unpack_from(f"<{nlanes}f", d, base + 1),
            lane_words=unpack_from(f"<{nlanes}I", d, base + 1),
            valid=live is not None and first <= k < first + live)
        for k, base in ((k, start + k * stride) for k in range(count)))
    return Diag0x1807(
        log_time=log_time, version=ver, subtag=d[1], subtype=d[2],
        valid_len=_u16(d, 3), payload_size=len(d),
        ts0_gps_ms=_u64(d, 5), ts1_gps_ms=_u64(d, 13), ts2_gps_ms=_u64(d, 21),
        phase_flag=d[29], fmt_b30=d[30], fw_fmt_flag=d[31],
        hdr_tail_raw=bytes(d[32:header]), pre_rows_raw=bytes(d[header:start]),
        meas_rows=rows, array_trailer=tuple(d[start + count * stride:]),
        num_populated=sum(1 for r in rows if r.populated), valid_entries=live,
    )


def _parse_fine_type2(log_time: int, d: bytes, ver: int) -> Diag0x1807:
    """subtype 2 — fixed block, then 26-byte cells, tiled from the end."""
    count = (len(d) - 29) // _ST2_STRIDE
    start = len(d) - count * _ST2_STRIDE       # the first cell-aligned offset >= 29
    first = (_ST2_CELLS_START[ver] - start) // _ST2_STRIDE
    live = _entries(_VALID_LEN_ORIGIN + _u16(d, 3), _ST2_CELLS_START[ver], _ST2_STRIDE)
    cells: list[Diag0x1807FineCell] = []
    for k in range(count):
        b = start + k * _ST2_STRIDE
        cells.append(Diag0x1807FineCell(
            flag0=d[b], present=d[b + 1], pad2=d[b + 2],
            type_a=d[b + 3], type_b=d[b + 4], subrec_id=d[b + 5],
            word6=_u16(d, b + 6), cell_id_cand=_u16(d, b + 8),
            meas_a=_f32(d, b + 10), word14=_u16(d, b + 14),
            word16=_u16(d, b + 16), meas_b=_f32(d, b + 18),
            word22=_u16(d, b + 22), word24=_u16(d, b + 24),
            meas_a_word=_u32(d, b + 10), meas_b_word=_u32(d, b + 18),
            valid=live is not None and first <= k < first + live,
        ))
    return Diag0x1807(
        log_time=log_time, version=ver, subtag=d[1], subtype=d[2],
        valid_len=_u16(d, 3), payload_size=len(d),
        ts0_gps_ms=_u64(d, 5), ts1_gps_ms=_u64(d, 13), ts2_gps_ms=_u64(d, 21),
        preamble=tuple(d[29:start]), fine_cells=tuple(cells),
        num_populated=sum(1 for c in cells if c.populated), valid_entries=live,
    )


# --- Ground-truth recipe — keyed to RM520N-GL (SDX62), version 0x0b. ---
# See the module docstring for the full field grounding. Not yet run on hardware
# (hw_run_performed stays False until it is).

@register(
    0x1807, domain="gnss",
    name="0x1807",
    description="GNSS position-engine 0x1807 — multiplexed measurement log (GPS-time F3-grounded), full per-(version,subtype) decode",
    version=8,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "Subsystem: GNSS position engine (not LTE ML1). tick_ms (subtype 4) and ts0_gps_ms mod 1 week (subtypes 1/2/3) "
        "equal the GPS ms-of-week argument of co-emitted (<=1 ms) nf_navsolution/"
        "gile_proc/ple_proc/ale_proc F3 on every version (control 0); "
        "cell_id_cand is not an LTE PCI. The header's valid_len counts from byte 13 "
        "and gives the live entry count exactly: rows from byte 713 on subtype 1 "
        "(stride 109/133/141), 26-byte cells from byte 155/158/300/279/313 "
        "(v05/v06/v09/v0a/v0b) on subtype 2. A size that is not attested for its "
        "(version, subtype) returns None, and so does one whose live data does not fit. "
        "Full per-(version,subtype) decode from a 6,379-record cross-generation "
        "corpus walk (MDM9x07/9x30/9x40, SDX20, SDX55, X55, "
        "SDX62/65), adversarially verified. byte2=subtype selects 4 layouts "
        "(4=40B heartbeat, 3=medium, 1=large measurement rows, 2=fine cell array). "
        "Universal header: version, subtag, subtype, valid_len (u16), "
        "ts0/ts1/ts2 = GPS-time ms since 1980. subtype-1 rows = u8 row id + f32 lanes, each "
        "live row opening with the receiver's ECEF position as 3 x f64; subtype-3 "
        "carries it at byte 176/212/292 (both under 0.1 m median from the 0x1C8F fix "
        "of the same second on SDX72). "
        "subtype-2 = 26B cells, one per satellite signal (sv_id u16 @+5 and flag0 = "
        "constellation, against the 0x1C8F used-SV table), present marker, "
        "cell_id_cand of unknown meaning, two measurement floats. Version "
        "enum includes 0x09 (SIM8202/X55). subtype-3 [17:23] = gps_week + "
        "gps_ms_of_week (== ts0_gps_ms whenever populated). v6 (Kaitai "
        "audit) puts every byte on a field: subtype-3 [17:33] and subtype-1 [30] / "
        "[32:header] were live and unexposed; only the corpus-wide-zero heartbeat "
        "[9:13] is not a field."
    ),
    source_url="",
    # fields_parsed = semantically GROUNDED fields (version, subtype, valid_len,
    # ts0/ts1/ts2, subtype-3 local_ms_ctr, subtype-1 phase_flag + row_flag + the
    # 1.0f/0.1f config constants, subtype-4 tick/sys_time_a/sys_time_b, subtype-2
    # present-marker). fields_identified = every distinct typed field across all
    # subtypes (grounded + structural measurement lanes) — 100% byte coverage but
    # the L1-internal measurement floats are structurally decoded, not semantically
    # labelled (no oracle; idle corpus). Not a full semantic decode.
    # v6: +8 identified (gps_week, gps_ms_of_week, medium_word_23, medium_b27_raw,
    # medium_fmt_b31, medium_fmt_b32, fmt_b30, hdr_tail_raw), +2 grounded (the GPS
    # week / ms-of-week pair, equal to ts0_gps_ms whenever populated).
    # v8: +4 identified (pre_rows_raw, ecef_m, medium_ecef_m, sv_id), +4 grounded
    # (ecef_m, medium_ecef_m, sv_id, flag0 as the constellation).
    fields_identified=60,
    fields_parsed=19,
    issues=(),
    field_invariants={
        "version": {"enum": list(_1807_VERSIONS)},
    },
)
def parse_0x1807(log_time: int, data: bytes) -> Diag0x1807 | None:
    # Layer-1 version gate: reject any byte-0 outside the enum before
    # any structural decode.
    if len(data) < 5:
        return None
    version = data[0]
    if version not in _1807_VERSIONS:
        return None
    subtype = data[2]
    if subtype not in _1807_SUBTYPES:
        return None
    # Truncated / unknown-length records fail loudly.
    if not _size_ok(version, subtype, data):
        return None
    if subtype == 0x04:
        return _parse_heartbeat(log_time, data, version)
    if subtype == 0x03:
        return _parse_medium(log_time, data, version)
    if subtype == 0x01:
        return _parse_large_type1(log_time, data, version)
    return _parse_fine_type2(log_time, data, version)
