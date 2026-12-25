"""0xB12B — LTE LL1 VPE scheduler record, 13 (size, version) variants.

Registry name "0xB12B", class `Diag0xB12B`. The code belongs to LTE LL1
(the physical layer), not to LTE MAC or RLC. Its index name is
`LOG_LTE_LL1_VPE_SCHEDULER`; its 0xB1xx neighbours are all LL1 records
(0xB113 PSS results, 0xB114 serving-cell frame timing, 0xB12C PHICH
decoding, 0xB12E PBCH decoding); and the F3 prints that come with it are
from LL1 source files. "VPE" is the Vector Processing Engine, a PHY / DSP
block. The variant labels were `lte_mac_*` before v8 and are `lte_ll1_*`
since.

=== Version and size ===

Each (size, version) pair below is its own variant. Any other pair returns
None, so the registry reports it instead of dropping it silently. The
version byte follows the chipset generation and the size can follow the
firmware: v0xa3 is 684 B on most SDX55 builds and 544 B on one Foxconn
T99W175 build, and v0x65 is 284 B on MDM9240 and 204 B on SDX24.

  size / version   | chipset       | example modems
  -----------------+---------------+-------------------------------------
  172 / 0x16       | MDM9625       | Foxconn T77W595
  172 / 0x17       | MDM9207       | Quectel EG25-G, EC25
   84 / 0x29       | MDM9x30       | Sierra MC7455
  284 / 0x65       | MDM9240       | Quectel EP06-A
  204 / 0x65       | SDX24         | Quectel EM160R-GL, EM120R-GL
   96 / 0x79       | MDM9250       | Sierra EM7511
   96 / 0x7a       | SDX20, older  | Telit LM960A18, Quectel EG12-GT, EG18-NA
  684 / 0xa3       | SDX55         | Telit FN980, Sierra EM9190, Quectel RM500Q
  544 / 0xa3       | SDX55         | Foxconn T99W175 (one firmware build)
  548 / 0xa4       | SDX62         | Quectel RM520N-GL
  548 / 0xa5       | SDX62         | Quectel RM520N-GL
  548 / 0xa6       | SDX72, SDX62  | Foxconn T99W640, Orbic R562L5
  100..292 / 0xac  | SDX72         | Inseego FX4200 (36 + 64 * N B, N = 1..4)

The 172 B v0x16 and v0x17 forms share one layout: the same zero lanes and
the same live bytes, with only the version byte different. The SDX55 and
later forms (v0xa3 at both sizes, v0xa4 / a5 / a6) carry 0x10 0x28 at bytes
4..5, which the older forms lack. Single records at other sizes (163 B and
549 B v0xa3, 110 B v0x8a, 1933 B) have been seen only in captures with
framing faults; they are torn frames, not variants.

The body of every version is split into named fields (v10, last section).

=== The per-subframe header (v9), decoded on every version but v0x29 ===

The record is a per-subframe (or, on v0x29 / v0x65, per-frame) LTE LL1
log, and u16 @1 carries the cell's SFN and subframe. The bit packing
changes with the version:

    version          sfn              subframe        low bits
    v0x16 / v0x17    bits 4..13       bits 0..3       bit 14 toggles
    v0x79 / v0x7a    bits 0..9        bits 10..13     -
    v0xa3 / v0xa4    bits 1..10       bits 11..14     bit 0 tag
    v0xa5/a6/ac      bits 2..11       bits 12..15     bits 0..1 tag
    v0x65            bits 0..9        (per frame)     -

v0x29 (MDM9x30, 84 B, one record per 10 ms) counts frames without tracking
the cell SFN on every capture, so it keeps sfn and subframe as None. The
544 B v0xa3 form (T99W175) uses the v0xa3 packing, since v10: subframe is
0..9 on all 1,196 records, and the header advances with the 19.2 MHz
``sf_bound`` clock on 1,182 of 1,185 steps. No capture of that build carries
a record to check the absolute SFN against.

F3 grounding. Each join pairs an F3 print with the nearest 0xB12B record
within 200 ms and advances the record by the elapsed log time; the
control shifts every print by +777 ms and puts 0 in the window each time.

- v0x17: EG25-G ``lte_ml1_pos_timexfer.c`` absolute-subframe print,
  997 / 997 within 1 sf (976 exact).
- v0x16: T77W595 ``lte_ml1_schdlr2_stm.c`` "Current Subframe sfn/sf",
  5,787 / 5,855 within 5 sf (5,605 exact); ``lte_ml1_dlm_stm.c``
  ``sf_now`` 85 / 86.
- v0x79: MC7411 ``lte_ml1_common_paging_drx.c`` ``cur_sf`` 2,465 / 2,465
  within 5 sf; ``dlm_stm.c`` ``sf_now`` 308 / 308.
- v0x7a: EG18-NA ``common_paging_drx.c`` ``cur_sf`` 2,778 / 2,786, at +3 / +4.
- v0xa6: T99W640 ``lte_LL1_ftl_proc.c`` / ``ttl_proc.c`` "frame,
  subframe" 74 / 74 within 2 sf; ``lte_ml1_dlm_ard_new.c`` ``sf_now``
  191 / 228.
- v0xac: FX4200 ``lte_LL1_ldemback_intr.c`` PDCCH IRQ ``fr`` / ``subfn``
  5,650 / 5,650 (5,648 exact).
- v0x65: EP06-A ``lte_ml1_hp.c`` "RACH detected" absolute subframe at a
  constant +12 sf, 5,281 / 5,285 within 11..13 sf.

v0xa3 / v0xa4 / v0xa5 are F3-silent: the SDX55 / SDX62 / SDX65 builds
checked (RM500Q-AE, M2100, M3100, EM9291, FX3100, RM520N-GL, RG520N)
print NR and WCDMA frame numbers but no LTE subframe. Their header is
corroborated against the 0xB14A header (u16 @1 = SFN << 4 | subframe,
itself F3-grounded), nearest record within 3 ms:
v0xa3 182,258 / 182,258 at -1 sf (FX2000), v0xa4 93,916 / 93,916 within
2 sf (M3100), v0xa5 9,598 / 9,598 within 2 sf (RM520N-GL); v0x65 204 B
21,214 / 22,453 in the same frame (EM160R-GL). Control 0 each time.

v0xac (Inseego FX4200, SDX72) is admitted in v9 at 100 / 164 / 228 /
292 B, a 36 + 64 * N ladder (N = 1..4). Its u24 @8 is ``stmr_sf``, the
19.2 MHz STMR at the subframe: the PDCCH IRQ ``curr_stmr`` for the same
subframe is a median +248 ticks later, 5,650 / 5,650 within one subframe
(control: 0). u24 @4 runs about one subframe earlier and is not named.

=== v10: the body, every byte of every version ===

v0xa3 to v0xac are a per-carrier timing record. A clock slot is a 24-bit
value of the 19.2 MHz STMR, with bit 24 set for "no time". Some words shift
the slot left by 2 or 4 bits and put flags or the carrier index below it, so
0x01000000, 0x04000000 and 0x10000000 are one empty slot at three shifts.

Fixed arrays, v0xa3 / a4 / a5 / a6 (544, 548 or 684 B):

    @4    7 x 16 B  carrier_config   bits 0-3 of the first word = index
    @116  4 x u32   reserved_116     zero on every record measured
    @132  8 x 12 B  carrier_timers   timer_a_raw, timer_b_raw, sf_bound_raw
    @228  2 x 28 B  spans            start_raw, end_raw, flag_word, 16 marks
    @284  8 x u32   carrier_start_raw
    @316  u32       flags_word
    @320  2 x 56 B  blocks           8 carrier_ts_raw, two timers, 16 marks
    @432  7 x 16 B  carrier_status   bits 0-3 of the first word = index
    @544  u32 ...   tail_words       zero on every record measured

v0xac holds the same quantities for N carriers only. The top 7 bits of the
u32 @32 are N, and 36 + 64 * N is the record size on every record measured:

    @4 / @8        blocks[1] timers (@8 is ``stmr_sf``)
    @12 / 16 / 20  spans[0]
    @24            flags_word
    @28 / @32      blocks[0] timers (@32 low 25 bits)
    @36            N x 16 B carrier_config, N x u32 carrier_marks,
                   N x 12 B carrier_timers, N x 16 B carrier_status,
                   N x (index, carrier_start_raw), N x blocks[0] ts,
                   N x blocks[1] ts

The two forms were matched slot by slot: each slot sits at about the same
distance from ``sf_bound`` in both.

``sf_bound`` is F3-grounded on v0xac (FX4200): it is the ``sf_bound`` of the
``lte_LL1_macrosleep_sched.c`` print for the same SFN and subframe plus
19,582 ticks (one subframe plus 382), within 4 ticks on 92 / 92 prints. On
v0xa3 to v0xa6 no print carries it. There it advances 19,200 ticks per header
subframe on 99 % of 84,000 steps. No print names the other slots, the flags
or the marks, so they keep neutral names and wire values.

The array position is the LTE serving-cell index (0 = PCell), grounded by the
0x60 event ``EVENT_SCELL_STATE_CHANGE`` (index, new state, old state) on
v0xa3 and v0xa4. While the event stream has SCell i active, entry i has an
``sf_bound`` time (4,907 / 4,907 checks). Bit 4 of the ``carrier_config``
first word (``enabled_carriers``) is set on 80 % of those and never while the
SCell is inactive (0 / 40,660). Shifting the events by 3 s breaks both. An
inactive SCell keeps an ``sf_bound`` time on 4 % of checks, so
``live_carriers`` alone does not mean active.

The older versions have no carrier arrays:

- v0x65: ten 20 B (204 B record) or 28 B (284 B record) ``subframes``, one
  per subframe of the frame. ``code_word`` holds a small code in its top
  byte; ``word8`` and ``word12`` go negative on some records.
- v0x29: ten 8 B ``subframes``, ``code_word`` and a zero word.
- v0x79 / v0x7a: ``mask_word``, one such entry, seven (valid, value) pairs in
  ``slots`` and four ``tail_words``.
- v0x16 / v0x17: ``head_words`` (@4), ``word_32``, ``word_36`` and
  ``tail_words`` (@40). On v0x16 the first three are 19.2 MHz clock values.

``header_byte3`` is zero on every version but v0xac, where it is 0 or 1.

Log name: LTE LL1 VPE Scheduler
Also known as: LOG_LTE_LL1_VPE_SCHEDULER
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from struct import unpack_from
from typing import Any

from diaggrok.registry import register


# (size, version) → variant label. `lte_ll1_*` since v8; before that
# the keys carried the legacy `lte_mac_*` misnomer (this code is LTE LL1 / PHY —
# LOG_LTE_LL1_VPE_SCHEDULER — not MAC; see module docstring).
_B12B_VARIANTS: dict[tuple[int, int], str] = {
    (172, 0x17): "lte_ll1_172_v17",   # MDM9207 — EG25-G, EC25
    (684, 0xa3): "lte_ll1_684_va3",   # SDX55 — FN980, EM9190, RM500Q, LV55, M2000, T99W175 VZ.009
    (544, 0xa3): "lte_ll1_544_va3",   # SDX55 — Foxconn T99W175 F0.0.0.5.1.GC.003, a firmware-specific size
    (96, 0x7a):  "lte_ll1_96_v7a",    # SDX20 / older LTE — LM960, EG12-GT, EG18-NA
    (84, 0x29):  "lte_ll1_84_v29",    # MDM9x30 — Sierra MC7455
    (96, 0x79):  "lte_ll1_96_v79",    # MDM9250 — Sierra EM7511
    (284, 0x65): "lte_ll1_284_v65",   # MDM9240 — Quectel EP06-A
    (548, 0xa4): "lte_ll1_548_va4",   # SDX62 — Quectel RM520NGL
    (548, 0xa5): "lte_ll1_548_va5",   # SDX62 — Quectel RM520NGL (XTRA inject)
    (548, 0xa6): "lte_ll1_548_va6",   # SDX72 T99W640 + SDX62 Orbic R562L5
    (204, 0x65): "lte_ll1_204_v65",   # SDX24 — Quectel EM160R-GL / EM120R-GL
    (172, 0x16): "lte_ll1_172_v16",   # MDM9625 — Foxconn T77W595; the 172/0x17 layout
    # SDX72 — Inseego FX4200; 36 + 64*N ladder, N = 1..4, since v9
    (100, 0xac): "lte_ll1_vac",
    (164, 0xac): "lte_ll1_vac",
    (228, 0xac): "lte_ll1_vac",
    (292, 0xac): "lte_ll1_vac",
}

# u16 @1 bit packing per version, since v9: (sfn_shift,
# subframe_shift) or a None subframe_shift for a per-frame record.
# v0x29 is absent, so it keeps sfn/subframe None.
_HEADER_PACKING: dict[int, tuple[int, int | None]] = {
    0x16: (4, 0),
    0x17: (4, 0),
    0x79: (0, 10),
    0x7a: (0, 10),
    0xa3: (1, 11),
    0xa4: (1, 11),
    0xa5: (2, 12),
    0xa6: (2, 12),
    0xac: (2, 12),
    0x65: (0, None),
}


def _decode_header(data: bytes) -> tuple[int | None, int | None]:
    """(sfn, subframe) from u16 @1, or (None, None) where not decoded."""
    packing = _HEADER_PACKING.get(data[0])
    if packing is None:
        return None, None
    word = int.from_bytes(data[1:3], "little")
    sfn_shift, sf_shift = packing
    sfn = (word >> sfn_shift) & 0x3FF
    if sf_shift is None:
        return sfn, None
    subframe = (word >> sf_shift) & 0xF
    if subframe > 9:
        return None, None
    return sfn, subframe


_NO_TIME = 1 << 24   # bit 24 of a clock slot: no time recorded


def _stmr(slot: int) -> int | None:
    """A 24-bit clock slot, or None where its "no time" bit is set."""
    return None if slot & _NO_TIME else slot & 0xFFFFFF


@dataclass
class B12BWords:
    """One carrier's 16 B entry (carrier_config / carrier_status)."""
    word0: int               # bits 0-3: carrier index where the entry is in use
    word4: int
    word8: int
    word12: int


@dataclass
class B12BCarrierTimers:
    """One carrier's clock words, 12 B."""
    timer_a_raw: int         # slot << 4 | carrier index; flag in bit 29
    timer_b_raw: int         # slot in bits 0-23, flags above
    sf_bound_raw: int        # slot

    @property
    def sf_bound(self) -> int | None:
        """STMR at the subframe boundary, F3-grounded on v0xac."""
        return _stmr(self.sf_bound_raw)


@dataclass
class B12BSpan:
    """start / end clock pair. ``marks`` is empty on v0xac."""
    start_raw: int           # slot << 2 | two flag bits
    end_raw: int             # slot
    flag_word: int
    marks: list[int] = field(default_factory=list)


@dataclass
class B12BBlock:
    """One clock per carrier and two for the block. ``marks`` is empty on v0xac."""
    carrier_ts_raw: list[int]    # slot << 4 | carrier index
    timer_a_raw: int             # slot
    timer_b_raw: int             # slot
    marks: list[int] = field(default_factory=list)


@dataclass
class B12BSubframe:
    """One subframe entry of v0x29 / v0x65, or the single entry of v0x79 / v0x7a."""
    code_word: int
    word4: int
    word8: int | None = None     # signed; None on v0x29
    word12: int | None = None    # signed; None on v0x29
    tail_words: list[int] = field(default_factory=list)

    @property
    def code(self) -> int:
        return self.code_word >> 24


@dataclass
class B12BSlot:
    """One (valid, value) pair of v0x79 / v0x7a."""
    valid: int
    value: int


@dataclass
class Diag0xB12B:
    """LTE LL1 VPE Scheduler (0xB12B): per-subframe, per-carrier timing record.

    Physical-layer (LL1) code, `LOG_LTE_LL1_VPE_SCHEDULER`, not MAC or RLC.
    The module docstring has the layout of each version. A field that a
    version does not carry is None or empty.
    """
    log_time: int
    version: int
    variant: str
    payload_size: int
    header_word: int = 0            # u16 @1, raw
    sfn: int | None = None          # from header_word, per-version packing (v9)
    subframe: int | None = None     # None on per-frame v0x65 and on v0x29
    stmr_sf: int | None = None      # v0xac only: u24 @8, 19.2 MHz STMR at the subframe
    header_byte3: int = 0
    # v0xa3 .. v0xac
    num_carriers: int | None = None         # v0xac only: N
    count_word: int | None = None           # v0xac only: N << 25 | blocks[0].timer_b_raw
    carrier_config: list[B12BWords] = field(default_factory=list)
    carrier_marks: list[int] = field(default_factory=list)       # v0xac only
    carrier_timers: list[B12BCarrierTimers] = field(default_factory=list)
    spans: list[B12BSpan] = field(default_factory=list)
    carrier_start_idx: list[int] = field(default_factory=list)   # v0xac only
    carrier_start_raw: list[int] = field(default_factory=list)   # slot, flags from bit 25
    flags_word: int | None = None
    blocks: list[B12BBlock] = field(default_factory=list)
    carrier_status: list[B12BWords] = field(default_factory=list)
    reserved_116: list[int] = field(default_factory=list)
    # older versions
    mask_word: int | None = None
    subframes: list[B12BSubframe] = field(default_factory=list)
    slots: list[B12BSlot] = field(default_factory=list)
    head_words: list[int] = field(default_factory=list)
    word_32: int | None = None
    word_36: int | None = None
    tail_words: list[int] = field(default_factory=list)

    @property
    def live_carriers(self) -> list[int]:
        """Indexes of the carriers with a subframe-boundary time."""
        return [i for i, t in enumerate(self.carrier_timers) if t.sf_bound is not None]

    @property
    def enabled_carriers(self) -> list[int]:
        """Serving-cell indexes whose carrier_config bit 4 is set."""
        return [i for i, c in enumerate(self.carrier_config) if c.word0 >> 4 & 1]

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {'type': 'Diag0xB12B', **asdict(self)}
        for t, d in zip(self.carrier_timers, out['carrier_timers'], strict=True):
            d['sf_bound'] = t.sf_bound
        for sf, d in zip(self.subframes, out['subframes'], strict=True):
            d['code'] = sf.code
        out['live_carriers'] = self.live_carriers
        out['enabled_carriers'] = self.enabled_carriers
        return out


def _u32s(data: bytes, off: int, n: int) -> list[int]:
    return list(unpack_from(f"<{n}I", data, off))


def _entries16(data: bytes, off: int, n: int) -> list[B12BWords]:
    return [B12BWords(*unpack_from("<4I", data, off + 16 * i)) for i in range(n)]


def _timers(data: bytes, off: int, n: int) -> list[B12BCarrierTimers]:
    return [B12BCarrierTimers(*unpack_from("<3I", data, off + 12 * i)) for i in range(n)]


def _body_fixed(rec: Diag0xB12B, data: bytes) -> None:
    """v0xa3 / a4 / a5 / a6: fixed arrays, whatever the carrier count."""
    rec.carrier_config = _entries16(data, 4, 7)
    rec.reserved_116 = _u32s(data, 116, 4)
    rec.carrier_timers = _timers(data, 132, 8)
    rec.spans = [B12BSpan(*unpack_from("<3I", data, o), marks=list(data[o + 12:o + 28]))
                 for o in (228, 256)]
    rec.carrier_start_raw = _u32s(data, 284, 8)
    rec.flags_word = _u32s(data, 316, 1)[0]
    rec.blocks = [B12BBlock(_u32s(data, o, 8), *unpack_from("<2I", data, o + 32),
                            marks=list(data[o + 40:o + 56])) for o in (320, 376)]
    rec.carrier_status = _entries16(data, 432, 7)
    rec.tail_words = _u32s(data, 544, (len(data) - 544) // 4)


def _body_vac(rec: Diag0xB12B, data: bytes) -> bool:
    """v0xac: the same quantities for N carriers. False if N does not give the size."""
    b1a, b1b, start, end, flag, rec.flags_word, b0a, count = unpack_from("<8I", data, 4)
    n = count >> 25
    if len(data) != 36 + 64 * n:
        return False
    rec.num_carriers, rec.count_word = n, count
    rec.spans = [B12BSpan(start, end, flag)]
    rec.carrier_config = _entries16(data, 36, n)
    rec.carrier_marks = _u32s(data, 36 + 16 * n, n)
    rec.carrier_timers = _timers(data, 36 + 20 * n, n)
    rec.carrier_status = _entries16(data, 36 + 32 * n, n)
    pairs = _u32s(data, 36 + 48 * n, 2 * n)
    rec.carrier_start_idx, rec.carrier_start_raw = pairs[::2], pairs[1::2]
    rec.blocks = [B12BBlock(_u32s(data, 36 + 56 * n, n), b0a, count & 0x1FFFFFF),
                  B12BBlock(_u32s(data, 36 + 60 * n, n), b1a, b1b)]
    rec.stmr_sf = b1b & 0xFFFFFF
    return True


def _body_older(rec: Diag0xB12B, data: bytes) -> None:
    """v0x16 / 17 / 29 / 65 / 79 / 7a."""
    if rec.version == 0x29:
        rec.subframes = [B12BSubframe(*unpack_from("<2I", data, 4 + 8 * i)) for i in range(10)]
    elif rec.version == 0x65:
        stride = (len(data) - 4) // 10
        rec.subframes = [
            B12BSubframe(*unpack_from("<2I2i", data, o), _u32s(data, o + 16, (stride - 16) // 4))
            for o in range(4, len(data), stride)]
    elif rec.version in (0x79, 0x7A):
        rec.mask_word = _u32s(data, 4, 1)[0]
        rec.subframes = [B12BSubframe(*unpack_from("<2I2i", data, 8))]
        rec.slots = [B12BSlot(*unpack_from("<2I", data, 24 + 8 * i)) for i in range(7)]
        rec.tail_words = _u32s(data, 80, 4)
    else:  # 0x16, 0x17
        rec.head_words = _u32s(data, 4, 7)
        rec.word_32, rec.word_36 = _u32s(data, 32, 2)
        rec.tail_words = _u32s(data, 40, 33)


# Ground-truth recipe — Foxconn T99W175 (SDX55) target. Authored OFFLINE.
# hw_run_performed=False → hypotheses pending a paired DIAG+QMI/MBIM run.
#
# 0xB12B is an internal LTE-LL1 (PHY) VPE-scheduler dump keyed by chipset gen
# (and firmware, for the v0xa3 544-vs-684 split). At authoring its only decoded
# fields were version/variant/payload_size, so — like 0xB110 — the honest grounding is a
# chipset fingerprint plus traffic correlation, NOT a value match. The real
# T99W175 capture (t99w175_diag VZ.009) carries 272 records all at 684B →
# variant (684, 0xa3), the SDX55 profile. AT plane locked → QMI/MBIM only.

@register(
    0xB12B,
    name="0xB12B",
    description="LTE LL1 VPE Scheduler (0xB12B, LOG_LTE_LL1_VPE_SCHEDULER) — 13 chipset/firmware-keyed variants spanning MDM9625..SDX72, per-version SFN/subframe header, per-carrier STMR timing body",
    version=10,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "Corpus RE plus F3. An LTE LL1 scheduler record with 13 "
        "(size, version) variants from MDM9625 to SDX72, each held to "
        "its own size. u16 @1 is decoded to sfn / subframe with a "
        "per-version bit packing on every version except v0x29. It is grounded by F3 SFN / subframe prints on "
        "v0x16, v0x17, v0x65, v0x79, v0x7a, v0xa6 and v0xac, and joined "
        "to the F3-grounded 0xB14A header on the F3-silent v0xa3, v0xa4 "
        "and v0xa5. On v0xac (FX4200) stmr_sf, u24 @8, is the 19.2 MHz "
        "STMR at the subframe. v10 splits every body byte into named "
        "fields. sf_bound, the per-carrier subframe-boundary STMR, is grounded "
        "by the LL1 macrosleep sf_bound print on v0xac (92 / 92). The carrier "
        "index is the serving-cell index, grounded by the 0x60 SCell state "
        "event on v0xa3 / v0xa4 (4,907 / 4,907). The other "
        "clock slots, flags and marks are unlabeled wire values."
    ),
    source_url="",
    fields_identified=11,
    fields_parsed=27,
    issues=(),
    field_invariants={
        "version": {"enum": [0x17, 0xa3, 0x7a, 0x29, 0x79, 0x65, 0xa4, 0xa5, 0xa6, 0x16, 0xac]},
        "payload_size": {"enum": [172, 684, 544, 96, 84, 284, 204, 548, 100, 164, 228, 292]},
        "sfn": {"range": [0, 1023]},
        "subframe": {"range": [0, 9]},
    },
)
def parse_0xb12b(log_time: int, data: bytes) -> Diag0xB12B | None:
    if len(data) < 1:
        return None
    key = (len(data), data[0])
    variant = _B12B_VARIANTS.get(key)
    if variant is None:
        return None
    sfn, subframe = _decode_header(data)
    rec = Diag0xB12B(
        log_time=log_time,
        version=data[0],
        variant=variant,
        payload_size=len(data),
        header_word=int.from_bytes(data[1:3], "little"),
        sfn=sfn,
        subframe=subframe,
        header_byte3=data[3],
    )
    if rec.version == 0xAC:
        return rec if _body_vac(rec, data) else None
    if rec.version >= 0xA3:
        _body_fixed(rec, data)
    else:
        _body_older(rec, data)
    return rec
