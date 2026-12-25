"""0xB368 — SDX72 NR5G/LTE serving-cell-identity + measurement record.

Observed on a T99W640 (Dell DW5934e, **SDX72**) during a DIAG-only
stationary cell-site survey, camped NR5G-SA on T-Mobile n41. Fixed 1768-byte payload; the first dword is the **4-byte
version** ``0x0000003B`` (byte-0 == 0x3B, bytes [1:4] == 0) — the 0xBxxx
outer-version convention, not a u8 version.

Header layout (first 28 bytes), grounded across all 6 corpus records
(a cell-site survey plus a bring-up capture on the same modem):

    [0:4]    u32le  version    == 0x0000003B (59) — byte-0 gate
    [4:8]    u32le  arfcn      channel number — NR-ARFCN when rat==2,
                               EARFCN when rat==1
    [8:12]   u32le  pci        physical cell id
    [12:16]  u32le  rat        RAT enum: 1 = LTE, 2 = NR5G
    [16:20]  u32le  band       band number (n<band> for NR, B<band> for LTE)
    [20:24]  u32le  word_14    {0,1} — 1 on both n41 records (candidate
                               serving-cell / FR flag, not asserted; n=6)
    [24:28]  u32le  word_18    free-running per-record counter/timestamp
    [28:1768] bytes body_raw   1740-byte body: structured front (abs 28:256)
                               + dense dynamic tail (abs ~348:1768), see below

### Cell-identity grounding

The header's ``arfcn``/``pci``/``rat``/``band`` fields are asserted on
three independent ground-truth legs below (the first two 0xB368-bearing
captures carried no in-capture F3, so the grounding was cross-capture and
cross-decoder; the later F3-bearing captures add a fourth, in-capture leg for
``rat`` + ``pci``: see F3-VERDICT v0x3b further down):

1. **Internal arfcn↔band↔rat consistency, 6/6 records across BOTH RATs.**
   Every record's ``arfcn`` decodes to a frequency inside the band named
   by the separate ``band`` field, with ``rat`` selecting the numbering:

       arfcn   pci    rat  band   reads as
       501390  <pci>  2    41    NR-ARFCN 501390 ∈ n41 (2496 MHz)  ×2
       521310  <pci>  2    41    NR-ARFCN 521310 ∈ n41 (2606 MHz)
       387170  <pci>  2    25    NR-ARFCN 387170 ∈ n25 (1936 MHz)  ×2
       5035    <pci>  1    12    LTE EARFCN 5035 ∈ B12             ×1

   A timestamp cannot land inside the band a *different* field names in
   6/6 records; and ``rat==1`` occurs *exactly* on the LTE-EARFCN record.

2. **External QMI serving-cell match.** A later survey on the same modem
   and firmware build reports via QMI
   ``nas-get-cell-location-info`` a serving NR-ARFCN of **501390** on
   n41 — byte-identical to the ``arfcn`` of the serving-cell record.

3. **Independent decode of the same capture.** An independent decoder,
   reading the *standard* LTE/NR ML1 log codes (never the 0xB368 payload),
   reports exactly these cell triples in the bringup capture:
   PCI <pci> / NR-ARFCN 501390 / Band 41, PCI <pci> / NR-ARFCN 387170 /
   Band 25, PCI <pci> / EARFCN 5035, NR-ARFCN 521310.

``rat`` is left **unpinned** (a legitimate RAT can take other values on a
future capture) — decoded, not gated. Only ``version``/``payload_size``
are field-invariant gates.

### Body structure — a 32-slot cell-history array

Earlier passes split the body into a "structured front" and a "dense dynamic
tail" that no TLV grammar tiled. The tail is not data: it is the unused slots
of a fixed array, and they hold stale memory (bit-damaged EFS path strings,
``lpe_rpc_spm.c``). The layout, measured on all 30 corpus v0x3B records:

    [28:100]   bytes   prefix_raw  incl. the static ``04 02|chan|value`` x5
                               table (abs 60:100), not decoded
    [100]      u8      cell_count  1..32 (seen 2..32); bytes 101:104 other
    [104:1768] 32 x 52 B cell slots, the first ``cell_count`` live:
        +0  u32 idx   == slot number (0..31)
        +4  u32 arfcn / +8 u32 pci / +12 u32 rat / +16 u32 band
                       same encoding as the record header
        +20 32 B raw   not decoded

``104 + 32 * 52 == 1768`` exactly. Evidence: ``u8 @100`` is the only offset
equal to the run of valid ``idx == k`` entries on 30/30 records; no slot past
the count parses as an entry (0 records); every live entry's ``arfcn`` falls in
the band its own ``band`` names (267/267, both RATs, 10 distinct cells). The
header cell is in the list on 30/30, and while the list is filling
(``cell_count < 32``) it is the **last** entry (27/27): the list is an
append-ordered history of cell updates (the same cell recurs), and the header
names the newest.

The words after each entry's cell identity are exposed raw, named by their
entry offset (``word_14`` .. ``word_30``; F3 labels none of them). One of them
orders the list, which places the newest entry on a full list too
(``newest_slot``). Measured on all 30 corpus v0x3B records:

- ``word_28`` is a stamp in the header ``word_18`` timebase: ``word_18`` minus
  the largest live ``word_28`` is 0 on 29/30 records and 1 on the other;
- the entry with the largest ``word_28`` is the header cell on 29/30;
- ``word_28`` never decreases along a partial list (27/27), nor around a full
  ring read from the slot after the newest (3/3);
- ``word_1c`` is 0x7FFF7FFF and ``word_2c`` is 0 on every live entry.

``prefix_raw`` (28:100) and ``count_pad_raw`` (101:104) are the regions of
``body_raw`` between the header and the array. Byte 33 is the only live prefix
byte; ``count_pad_raw`` takes 18 distinct values on 30 records.

v0x3D keeps the 32-slot design with a different entry and prefix:
``cell_count`` u8 @84, 32 x 48 B slots @88 (``cgi_raw`` u64 | arfcn | pci |
rat | band | 24 B raw), array end 1624, then a 620 B ``trailer_raw``. On all
90 corpus v0x3D records every live entry is in band (2391/2391), no count
exceeds 32 and no slot >= 32 is ever valid; the header cell is the last entry
on 21/21 records with a partial list. One live LTE entry carries an all-``FF``
CGI (cell identity not known).

v0x3D entry ``word_1c`` is an age. Over the 90 records, the entry with the
smallest ``word_1c`` is the header cell on 90/90, and that age is 0 on 83 of
them. Ages never increase along a partial list (21/21) and are non-increasing
around a full ring read from the slot after the newest on 68/69. ``word_20`` is
signed (negative on real entries). ``word_28`` is 0 on every live entry.
``prefix_raw`` is 36:84 (live bytes 76-78 and 80-81) and ``count_pad_raw`` is
85:88 (68 distinct values on 90 records).

The 7272 B v0x3B form (WCG-King, SM8650) is still refused. ``7272 - 104 =
7168 = 2**10 * 7`` is not a multiple of 52, so it is not this layout with more
of the same entries; candidates are 32 slots x 224 B, another capacity x width
with product 7168, or the 1768 B form plus a v0x3D-style trailer (5504 B). A
census of ``u8 @100`` and ``u32 @104 + E`` (== 1 for E = the entry size) would
pick between them.

Per the log-code version policy this parser pins
``field_invariants={"version": {"enum": [0x3B, 0x3D]}}`` and enforces it at a
Layer-1 byte gate (byte-0). Each version is bound to its one size (v0x3B =
1768 B, v0x3D = 2244 B), so a version byte on the other version's size, or any
other version, is rejected rather than silently mis-parsed.

F3-VERDICT 0xB368 v0x3b: GROUND.
A symmetric ±200 ms value scan over every print near a record finds nothing
above chance; the print → preceding-record join below does. Whole corpus: 30 v0x3B records over 12 T99W640 captures, 30/30 parse. The
firmware's ``CM updating NR CellDB`` (``tm_umts_up_supl_no_ship.c:724``) and
``CM updating LTE CellDB`` (``:701``) prints carry MCC, MNC, GlbCellID and
PhyCellID. Joined print → nearest preceding same-RAT record within 10 ms, over
the 10 F3-bearing captures (26 prints):

- 13/26 prints are preceded 0.68-1.92 ms (about one tick) by a same-RAT
  record, and ``pci`` equals the printed PhyCellID on all 13 (0 disagree);
- the same prints shifted ±5-60 s find a record within 10 ms 0/312 times;
- all 13 unpaired prints fall before the first record of their capture (no
  record had been logged yet), so none is a counter-example;
- each of the 5 paired cells ``(rat, arfcn, band)`` maps to one printed
  ``(MCC, MNC, cell id)``.

Same record-then-print order (one tick) as v0x3D on the FX4200. v0x3B has no
cell-id field, so the join keys on ``rat`` + ``pci``; ``arfcn`` / ``band`` are
not printed and stay grounded on the three non-F3 legs above.

### v0x3D — FX4200 / RM4210 (SDX72), 2244 B

A second SDX72 build emits version dword ``0x0000003D`` at a fixed 2244 bytes.
It is the v0x3B record with an **8-byte Cell Global ID inserted after the
version**: every v0x3B header field keeps its order, shifted by +8.

    [0:4]    u32le  version    == 0x0000003D (61) — byte-0 gate
    [4:12]   u64le  cgi_raw    Cell Global ID, PLMN << w | cell_id
                               rat==2: w=36, NR CGI (PLMN ‖ 36-bit NCI)
                               rat==1: w=28, E-UTRAN CGI (PLMN ‖ 28-bit ECI)
                               PLMN = 3-octet TS 24.008 TBCD (MCC/MNC)
    [12:16]  u32le  arfcn      as v0x3B @4
    [16:20]  u32le  pci        as v0x3B @8
    [20:24]  u32le  rat        as v0x3B @12 (1 = LTE, 2 = NR5G)
    [24:28]  u32le  band       as v0x3B @16
    [28:32]  u32le  word_14    0x0208_40x2 bitfield — NOT v0x3B's {0,1}; raw
    [32:36]  u32le  word_18    free-running per-record counter
    [36:2244] bytes body_raw   2208-byte body, not decoded; the v0x3B
                               ``04 02|chan|value`` static table is absent

The packing is the bit-string concatenation of TS 38.413 ``NR-CGI`` /
TS 36.413 ``EUTRAN-CGI`` read as one integer: nothing is set above the PLMN
(``cgi_raw >> (w + 24) == 0``) on any record.

Measured on all 82 corpus v0x3D records (8 FX4200 captures, one unit):

- 82/82 parse; 82/82 ``arfcn`` fall inside the band named by ``band``, across
  both RATs (71 NR on n25/n41/n71, 11 LTE on B2/B4/B66).
- Each of the 9 distinct cell ids maps to exactly one ``(arfcn, pci, band)``;
  the PLMN decodes to MCC 310 / MNC 260 on all 82. Adjacent sectors of one gNB
  differ only in the low NCI bits, as an NCI must.
- A same-session cell-site survey's AT ``+C5GREG`` NCI and SIB1 ECIs equal the
  decoded ``cell_id`` of the serving NR cell and two LTE cells; a third LTE ECI
  matches the survey's PCI but was read there on a different carrier.

**In-capture F3:** the firmware's paired ``CM updating NR CellDB`` /
``CM updating LTE CellDB`` prints carry the MCC, MNC, cell id (truncated to 32
bits by the firmware's ``%lu`` / ``%lx``) and PCI. Across the 4 F3-bearing
v0x3D captures, 54 of 57 such prints are preceded 0-2.5 ms (median one tick)
by a same-RAT 0xB368 record, and on all 54 the record's decoded ``plmn``,
``cell_id`` and ``pci`` equal the printed values (0 disagree; the same prints
shifted ±5-60 s match 0/330 times). The pairing runs print → record: the
record is also re-logged for an unchanged cell with no new CellDB print.

``word_14`` takes several bit patterns that do not track RAT or band; it stays
raw. ``word_18`` keeps v0x3B's counter behaviour. ``nci`` / ``eci`` /
``plmn`` are derived from ``cgi_raw`` by ``rat`` and are ``None`` for an
unknown rat and on every v0x3B record.
"""
from __future__ import annotations

from dataclasses import dataclass
from struct import unpack_from
from typing import Any

from diaggrok.parsers._nas_l3 import _decode_plmn_tbcd
from diaggrok.registry import register

# v0x3B (T99W640): fixed 1768-byte payload; 4-byte version dword 0x0000003B.
_B368_SIZE = 1768
_B368_VERSION = 0x3B
# v0x3D (FX4200 / RM4210): fixed 2244-byte payload; an 8-byte NR CGI is
# inserted after the version dword, so the v0x3B header shifts by +8.
_B368_V3D_SIZE = 2244
_B368_V3D_VERSION = 0x3D
# Per-version (payload size, header offset of the arfcn field). Every
# header field after the version keeps its v0x3B order, shifted.
_LAYOUTS = {
    _B368_VERSION: (_B368_SIZE, 4),
    _B368_V3D_VERSION: (_B368_V3D_SIZE, 12),
}

# Cell-history array, per version: (count u8 offset, array start,
# entry size). 32 slots on both; v0x3B entries lead with a u32 slot idx,
# v0x3D entries with the u64 CGI. Slots past the count hold stale memory.
_CELL_SLOTS = 32
_CELL_ARRAYS = {
    _B368_VERSION: (100, 104, 52),
    _B368_V3D_VERSION: (84, 88, 48),
}

# Entry word offsets (u32 each) after the cell identity, per version. v0x3D
# word_20 is signed.
_ENTRY_WORD_OFFS = (0x14, 0x18, 0x1C, 0x20, 0x24, 0x28, 0x2C, 0x30)
_ENTRY_WORDS = {
    _B368_VERSION: (0x14, 0x18, 0x1C, 0x20, 0x24, 0x28, 0x2C, 0x30),
    _B368_V3D_VERSION: (0x18, 0x1C, 0x20, 0x24, 0x28, 0x2C),
}

# rat enum (grounded; see module docstring): 1 = LTE (arfcn is an EARFCN), 2 = NR5G (NR-ARFCN).
_RAT_NAMES = {1: "LTE", 2: "NR5G"}

# Cell-identity width inside the v0x3D CGI, per rat: NR CGI carries a 36-bit
# NCI (TS 38.413), E-UTRAN CGI a 28-bit ECI (TS 36.413). The PLMN sits
# directly above it in both.
_CELL_ID_BITS = {1: 28, 2: 36}


@dataclass(frozen=True)
class B368Cell:
    """One slot of the 0xB368 cell-history array.

    v0x3B: ``idx`` u32 @+0 (equals the slot number), then arfcn/pci/rat/band
    at +4..+20, 32 B raw. v0x3D: ``cgi_raw`` u64 @+0 (same packing as the
    record header's), then arfcn/pci/rat/band at +8..+24, 24 B raw.
    """
    idx: int | None
    cgi_raw: int | None
    arfcn: int
    pci: int
    rat: int
    band: int
    raw: bytes
    # ``raw`` as u32 words, named by their offset in the entry (no oracle labels
    # them). v0x3B carries word_14..word_30, v0x3D word_18..word_2c; a word the
    # version lacks is None. v0x3D word_20 is signed (negative on real entries).
    word_14: int | None = None
    word_18: int | None = None
    word_1c: int | None = None
    word_20: int | None = None
    word_24: int | None = None
    word_28: int | None = None
    word_2c: int | None = None
    word_30: int | None = None

    @property
    def rat_name(self) -> str:
        return _RAT_NAMES.get(self.rat, f"rat{self.rat}")

    def to_dict(self) -> dict[str, Any]:
        return {
            "idx": self.idx,
            "cgi_raw": self.cgi_raw,
            "arfcn": self.arfcn,
            "pci": self.pci,
            "rat": self.rat,
            "rat_name": self.rat_name,
            "band": self.band,
            "raw": self.raw,
            **{f"word_{o:02x}": getattr(self, f"word_{o:02x}") for o in _ENTRY_WORD_OFFS},
        }


@dataclass
class Diag0xB368:
    """0xB368 — SDX72 serving-cell-identity + measurement record (v0x3B / v0x3D).

    Offsets below are v0x3B's; v0x3D shifts every field after ``version``
    by +8 to make room for ``cgi_raw`` @4.
    """
    log_time: int
    version: int
    arfcn: int         # u32le @4  — NR-ARFCN (rat==2) or EARFCN (rat==1)
    pci: int           # u32le @8  — physical cell id
    rat: int           # u32le @12 — RAT enum: 1=LTE, 2=NR5G
    band: int          # u32le @16 — band number (n<band> NR / B<band> LTE)
    word_14: int       # u32le @20 — v0x3B {0,1}; v0x3D 0x0208409x (raw, differs)
    word_18: int       # u32le @24 — free-running counter
    body_raw: bytes    # @28:end — raw body; ``cells`` decodes its array
    payload_size: int
    # v0x3D only (None on v0x3B): u64le @4 = Cell Global ID,
    # PLMN(24b TBCD) << w | cell_id(w), w = 36 (NR NCI) or 28 (LTE ECI).
    cgi_raw: int | None = None
    # Cell-history array: u8 count (v0x3B @100, v0x3D @84) and the
    # first ``cell_count`` of 32 slots. Empty when the count exceeds 32.
    cell_count: int | None = None
    cells: tuple[B368Cell, ...] = ()
    # Bytes after the 32-slot array: 620 B on v0x3D, empty on v0x3B.
    trailer_raw: bytes = b""
    # Raw regions of ``body_raw`` between the header and the array, kept as
    # their own fields so each sits at a fixed offset: ``prefix_raw`` (v0x3B
    # 28:100, v0x3D 36:84) and the 3 bytes after ``cell_count``
    # (``count_pad_raw``), which are live. Not decoded.
    prefix_raw: bytes = b""
    count_pad_raw: bytes = b""

    @property
    def rat_name(self) -> str:
        return _RAT_NAMES.get(self.rat, f"rat{self.rat}")

    def _cgi_width(self) -> int | None:
        if self.cgi_raw is None:
            return None
        return _CELL_ID_BITS.get(self.rat)

    @property
    def cell_id(self) -> int | None:
        """NCI (rat==2, 36 bit) or ECI (rat==1, 28 bit); v0x3D only."""
        w = self._cgi_width()
        return None if w is None else self.cgi_raw & ((1 << w) - 1)

    @property
    def nci(self) -> int | None:
        return self.cell_id if self.rat == 2 else None

    @property
    def eci(self) -> int | None:
        return self.cell_id if self.rat == 1 else None

    @property
    def newest_slot(self) -> int | None:
        """Index in ``cells`` of the newest entry, or None with no live cells.

        v0x3B: the entry with the largest ``word_28`` (a stamp in the header
        ``word_18`` timebase). v0x3D: the entry with the smallest ``word_1c``
        (an age). A tie goes to the later slot. This also places the newest
        entry on a full list, where slot order alone does not.
        """
        if not self.cells:
            return None
        if self.cgi_raw is None:
            key = [c.word_28 for c in self.cells]
            best = max(key)
        else:
            key = [-c.word_1c for c in self.cells]
            best = max(key)
        return max(k for k, v in enumerate(key) if v == best)

    @property
    def plmn(self) -> dict[str, str] | None:
        """PLMN {'mcc','mnc'} from the CGI's 3-octet TBCD; v0x3D only."""
        w = self._cgi_width()
        if w is None:
            return None
        return _decode_plmn_tbcd(((self.cgi_raw >> w) & 0xFFFFFF).to_bytes(3, "big"))

    def to_dict(self) -> dict[str, Any]:
        plmn = self.plmn
        return {
            "type": "Diag0xB368",
            "log_time": self.log_time,
            "version": self.version,
            "cgi_raw": self.cgi_raw,
            "nci": self.nci,
            "eci": self.eci,
            "mcc": plmn["mcc"] if plmn else None,
            "mnc": plmn["mnc"] if plmn else None,
            "arfcn": self.arfcn,
            "pci": self.pci,
            "rat": self.rat,
            "rat_name": self.rat_name,
            "band": self.band,
            "word_14": self.word_14,
            "word_18": self.word_18,
            "body_raw": self.body_raw,
            "payload_size": self.payload_size,
            "cell_count": self.cell_count,
            "cells": [c.to_dict() for c in self.cells],
            "newest_slot": self.newest_slot,
            "trailer_raw": self.trailer_raw,
            "prefix_raw": self.prefix_raw,
            "count_pad_raw": self.count_pad_raw,
        }


@register(
    0xB368,
    name="0xB368",
    wigle_direct=False,
    wigle_roles=("pci-earfcn-bridge", "rat-context"),
    description="0xB368 — SDX72 NR5G/LTE serving-cell record. v0x3D (FX4200, fixed 2244 B) inserts an 8-byte Cell Global ID @4 (PLMN TBCD << 36|NCI for NR, << 28|ECI for LTE) ahead of the v0x3B header, shifted +8; grounded by arfcn<->band consistency (82/82) and the firmware's 'CM updating NR/LTE CellDB' F3 prints: 54/57 are preceded within 2.5 ms by a record whose MCC/MNC/cell id/PCI equal them (0 disagree, 0/330 time-shifted). v0x3B (T99W640) fixed 1768 B, 4-byte version dword 0x3B. Header = cell identity {arfcn@4 (NR-ARFCN/EARFCN), pci@8, rat@12 (1=LTE/2=NR5G), band@16} grounded 6/6 via arfcn<->band<->rat internal consistency + QMI serving-cell match (NR-ARFCN 501390 n41) + independent ML1 decode; rat+pci also F3-grounded on 30 records / 12 captures: 13/26 'CM updating NR/LTE CellDB' prints are preceded 0.7-1.9 ms by a same-RAT record with equal PCI (0 disagree, 0/312 time-shifted; the 13 unpaired prints precede their capture's first record). Body = a 32-slot cell-history array bounded by a u8 count (v0x3B: count @100, 32 x 52 B slots @104 = idx|arfcn|pci|rat|band|32 B, ends exactly at 1768; v0x3D: count @84, 32 x 48 B slots @88 = cgi|arfcn|pci|rat|band|24 B, then a 620 B trailer). Live entries are in band 267/267 (v0x3B) and 2391/2391 (v0x3D); the header cell is the last entry while the list fills (48/48). Slots past the count are stale memory, which is the old 'dense dynamic tail'.",
    version=8,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail="Clean-room reverse engineering from a T99W640 (SDX72) cell-site survey plus a bring-up capture: 6 records (1768 B fixed; 4-byte version dword 0x0000003B). Header cell-identity fields are asserted: arfcn@4 = NR-ARFCN (rat==2) / EARFCN (rat==1); pci@8; rat@12 = 1 LTE / 2 NR5G; band@16. The 0xB368-bearing captures carry no in-capture F3, so grounding rests on 3 independent legs: (1) arfcn->band internal consistency 6/6 across both RATs (501390/521310->n41, 387170->n25, EARFCN 5035->B12, with rat==1 exactly on the LTE record); (2) a QMI nas-get-cell-location serving NR-ARFCN 501390 n41 from a later survey on the same modem and build; (3) an independent decoder's ML1 decode of the bring-up capture reproducing the three PCIs, NR-ARFCN 501390/387170/521310, EARFCN 5035, Band 41/25. Later F3-bearing captures (30 v0x3B records over 12 T99W640 captures) add an in-capture leg: 13 of 26 'CM updating NR/LTE CellDB' prints (tm_umts_up_supl_no_ship.c:724/:701) are preceded 0.68-1.92 ms by a same-RAT record whose pci equals the printed PhyCellID (0 disagree; 0/312 at a +/-5-60 s shift), and the 13 unpaired prints all precede their capture's first record. rat is decoded, not gated. The 1740-byte body is a 72 B prefix (incl. a static 8B '04 02|chan(u16)|val(u32)' x5 table), a u8 cell count @100 and 32 x 52 B cell slots @104 (idx|arfcn|pci|rat|band|32 B raw); slots past the count hold stale memory, which is why no TLV grammar tiled the old 'dense dynamic tail'. Measured on 30/30 records: the count equals the run of idx==k entries, every live entry is in band (267/267), the header cell is the newest entry while the list fills (27/27). v0x3D: 82 records from one FX4200 (SDX72) unit, 2244 B fixed; an 8-byte u64 Cell Global ID sits @4 and shifts the v0x3B header by +8. The CGI is PLMN (3-octet TBCD) << 36 | NCI on NR records and << 28 | ECI on LTE records, with no bits above the PLMN. arfcn falls in band on 82/82 records across both RATs, each cell id maps to one (arfcn, pci, band), and 54 of 57 'CM updating NR/LTE CellDB' F3 prints across 4 captures follow a same-RAT record by 0-2.5 ms, with MCC, MNC, cell id and PCI equal to the decoded values on all 54 (0 disagree; 0/330 at a +/-5-60 s time shift). The record is also re-logged for an unchanged cell without a new print.",
    source_url="",
    issues=(),
    primary_issue=None,
    # version, arfcn, pci, rat, band, word_14, word_18, body_raw — 8 fields
    # covering all 1768 bytes; the 4 cell-identity fields are semantically
    # grounded (arfcn/pci/rat/band), word_14/word_18 wire-typed, body_raw
    # a known-size opaque region (dynamic tail not yet semantically decoded).
    # v0x3D adds cgi_raw (9 fields; nci/eci/plmn are derived properties).
    # v7 adds cell_count, cells (count-bounded) and trailer_raw.
    # v8 adds prefix_raw, count_pad_raw and the per-entry words.
    fields_identified=14,
    fields_parsed=14,
    field_invariants={
        "version": {"enum": [_B368_VERSION, _B368_V3D_VERSION]},
        "payload_size": {"enum": [_B368_SIZE, _B368_V3D_SIZE]},
    },
)
def parse_0xb368(log_time: int, data: bytes) -> Diag0xB368 | None:
    # Layer-1 version gate (version byte first): byte-0 of the
    # 4-byte version dword. The upper 3 bytes are 0 in the corpus.
    if not data:
        return None
    layout = _LAYOUTS.get(data[0])
    if layout is None:
        return None
    size, off = layout
    # Each version has exactly one size: a v0x3B-sized v0x3D (or the
    # reverse) is a layout we have never seen, so reject it.
    if len(data) != size:
        return None
    arfcn, pci, rat, band, word_14, word_18 = unpack_from("<6I", data, off)
    count_off, start, esize = _CELL_ARRAYS[data[0]]
    cell_count = data[count_off]
    cells: list[B368Cell] = []
    if cell_count <= _CELL_SLOTS:
        id_fmt = "<I" if data[0] == _B368_VERSION else "<Q"
        id_len = 4 if data[0] == _B368_VERSION else 8
        for k in range(cell_count):
            o = start + k * esize
            ident = unpack_from(id_fmt, data, o)[0]
            c_arfcn, c_pci, c_rat, c_band = unpack_from("<4I", data, o + id_len)
            words = {}
            for w in _ENTRY_WORDS[data[0]]:
                fmt = "<i" if (data[0] == _B368_V3D_VERSION and w == 0x20) else "<I"
                words[f"word_{w:02x}"] = unpack_from(fmt, data, o + w)[0]
            cells.append(B368Cell(
                idx=ident if id_len == 4 else None,
                cgi_raw=ident if id_len == 8 else None,
                arfcn=c_arfcn,
                pci=c_pci,
                rat=c_rat,
                band=c_band,
                raw=data[o + id_len + 16:o + esize],
                **words,
            ))
    array_end = start + _CELL_SLOTS * esize
    return Diag0xB368(
        log_time=log_time,
        version=unpack_from("<I", data, 0)[0],
        arfcn=arfcn,
        pci=pci,
        rat=rat,
        band=band,
        word_14=word_14,
        word_18=word_18,
        body_raw=data[off + 24:size],
        payload_size=len(data),
        cgi_raw=unpack_from("<Q", data, 4)[0] if off == 12 else None,
        cell_count=cell_count,
        cells=tuple(cells),
        trailer_raw=data[array_end:size],
        prefix_raw=data[off + 24:count_off],
        count_pad_raw=data[count_off + 1:start],
    )
