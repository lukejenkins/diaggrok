"""0xB11C — LTE LL1 per-subframe firmware timeline (XO/Ts timestamps, subframe, O_STMR).

Every size class is one record per LTE subframe (1 ms cadence) of **hardware-timer
stamps** of LL1 firmware processing for that subframe, plus the subframe number.
The 1,060 B layout differs from the other six: it has a version byte, and most of it
is a delay profile (see ``ts1060`` below).

## What the record is

On the six layouts without a version byte, consecutive records advance word 0 by exactly one millisecond of a timer:
**19,200 ticks** (19.2 MHz XO / VSTMR) on the 632 B and 760 B layouts,
**30,720 ticks** (30.72 MHz, LTE ``Ts``) on the 264 / 272 / 400 / 416 B
layouts.
Byte 0 — the legacy ``counter`` — is therefore the **low byte of that timer
stamp**, which is why it takes all 256 values uniformly; it was never an
SFN or transaction id and never a DIAG version (``version_less=True``
stands; the real layout key is ``payload_size``).

Seven sizes, dispatched on ``payload_size``:

  ======  ===========  ========  =============================================
  size    layout       timebase  observed on (2,445,651-record corpus)
  ======  ===========  ========  =============================================
  760 B   ``xo``       19.2 MHz  LM960 (SDX20), EG12-GT, EG18-NA  1,316,537
  632 B   ``xo``       19.2 MHz  EM7565/EM7511 (MDM9x50), MC7411, FM101 771,636
  416 B   ``ts416``    30.72     MC7455/EM7455 (MDM9x30)               335,972
  400 B   ``ts400``    30.72     EP06-A, AC791L, RM520N-class          3,535
  272 B   ``ts272``    30.72     SC200E                               17,887
  264 B   ``ts264``    30.72     Foxconn T77W595 (MDM9625)           172,427
  1,060 B ``ts1060``   30.72     EM7355 (MDM9615)                  1,420,071
  ======  ===========  ========  =============================================

Whole-corpus check (2,445,750 records / 164 sessions): across every
layout the subframe index advances by exactly +1 on 100% of the 2,385,100
record pairs 1 ms apart, and on ``xo`` the O_STMR word advances +30,720 on
99.65% of them.

Field captures also contain 84 one-off sizes (HDLC misframes); the parser
returns None for them, so the registry warns instead of the
``payload_size`` invariant dropping them silently.

### ``xo`` layout (632 B / 760 B) — F3-GROUNDED

  off   field               ground
  ===   ==================  ==================================================
  0     timeline_ts         u32 low word of the 19.2 MHz XO counter.
                            **F3-GROUND** (``vstmr_epoch.c:183`` "VSTMR epoch
                            update at 0x%06x%08x"): the printed XO low word
                            leads the co-timed record's word 0 by 2.9-4.4 ms
                            on 1,509/1,509 events (EM7565) and 1,157/1,157
                            (LM960) — same clock.
  12    frame_subframe_idx  LTE subframe 0-9. **F3-GROUND**
                            (``lte_LL1_cmd_proc_sys.c`` "Doppler Init req :
                            subframe_num=%d"): record subframe == F3
                            subframe_num + 6 (mod 10) on 210/210 (EM7565)
                            and 147/165 (LM960; the rest ±1, nearest-record
                            jitter) co-timed events.
  16    state_flag          {0,1,2}, ≥98% zero (CANDIDATE, unlabelled).
  72    ustmr24_ts          24-bit XO-domain stamp == (word0 + ~12,750) mod
                            2^24 on every record (structural).
  80    o_stmr_ts           LTE O_STMR in Ts (30.72 MHz): +30,720/record.
                            **F3-GROUND** (``gts.c`` "GTS: OstmrDiff SysFN
                            ( %lu ) ..."): the printed SysFN O_STMR sits a
                            constant ~2.67 subframes after the co-timed
                            record's word @80 (98.5% of 325 EM7565 / 99.6%
                            of 248 LM960 events).
  408+  task_slots          16-byte slots to end of record (22 in 760 B, 14 in
                            632 B), each all-zero or ``{kind, xo_ts, a, b}``.
                            Corpus (8,236,714 populated slots): kind 1-3
                            dominate, kind 4/5 ~5%; ``xo_ts`` lies within
                            ±2 subframes of word 0 on >99.5% (a small tail
                            of stale stamps). ``a``/``b`` small (CANDIDATE
                            durations, unlabelled — exposed raw).

Every other word between 4 and 404 is either a word-0-relative XO stamp or
a small duration/count; they are left in ``body_raw`` (no F3 site labels
them).

### ``ts264`` (264 B) — F3-GROUNDED

Seen only on Foxconn T77W595 (MDM9625) ``T77W595.F0.0.0.6.5.VZ.017``
(cellular edge-case suite capture). v6 dropped every one of these records,
79% of the NEW drops in a runtime census.

  off   field               ground
  ===   ==================  ==================================================
  0     timeline_ts         **22-bit** 30.72 MHz Ts stamp (max 0x3FFFFF; it
                            wraps every ~136.5 ms). It steps +30,720 ±64 on
                            99.05% of subframe-advancing pairs. The jitter is
                            processing time; u32 @32 is the clean copy
                            (+30,720 ±8 on 99.8%), left in ``body_raw``.
  16    frame_subframe_idx  LTE subframe 0-9, duplicated @156 (172,424 of
                            172,427). **F3-GROUND**
                            (``lte_ml1_schdlr2_stm.c:1287`` "Current Subframe:
                            %d/%d"): F3 subframe == @16 + 3 (mod 10) on
                            166,392/166,469 co-timed (±0.5 ms) events in 3
                            captures.
  152   sfn                 LTE SFN 0-1023, +1 once per 10 records.
                            **F3-GROUND** (same site, first argument): F3
                            ``SFN*10+subframe`` == ``@152*10 + @16 + 3`` (mod
                            10240) on 165,966/166,469 (99.70%). A record-index
                            control does not match (gaps break it).

### ``ts1060`` (1,060 B, version byte 0x02) — F3-GROUNDED

Seen only on Sierra EM7355 (MDM9615) ``SWI9X15C_05.05.58.01``: one unit, one
firmware, 22 captures. This layout has a real version byte: byte 0 is 0x02 on
all 1,420,071 records, and the parser requires it. All stamps are 22-bit
30.72 MHz Ts values (they wrap every ~136.5 ms).

  off   field               ground
  ===   ==================  ==================================================
  0     record_version      u32 bits 0-7, always 2.
        frame_subframe_idx  bits 8-11, 0-9 on every record.
        sfn                 bits 12-21. **F3-GROUND**
                            (``lte_LL1_cmd_proc_ul.c:1252`` "CIQ report sent at
                            (%d, %d)"): the printed (SFN, subframe) equals the
                            record's, advanced by the elapsed time, on 54/54
                            events that have a record within 100 ms; the same
                            join shifted by 777 ms matches none.
        subframe_counter    bits 22-28, a counter modulo 125 (+1 per subframe on
                            1,394,921 of 1,396,287 one-subframe pairs).
        hdr_flags_raw       bits 29-31. The lowest (bit 29) is set exactly when
                            ``tap_profile`` is not all zero: on all 182,553
                            records with a profile and on none without. The other
                            two have no label.
  12    timeline_ts         +30,720 per subframe. **F3-GROUND**
                            (``lte_LL1_tx_grfc_toggling.c:1700`` "@STMR=%d"):
                            advanced by the elapsed time, the stamp is within
                            half a subframe of the print on 3,922 of 3,925 events
                            joined within 20 ms. That grounds the clock; @16 is
                            never more than 95 ticks away, so the print cannot
                            tell the two apart.
  16    subframe_clock_ts   equals u32 @20 of the 0xB117 record for the same
                            SFN and subframe on 1,352,177 of 1,352,191 joins
                            within 20 ms.
  20    ref_delta_ts        s32. ``ref_ts == timeline_ts - ref_delta_ts`` on
                            every record.
  24    ref_ts              the stamp that a step is applied to (next row).
  32    ref_step_ts         s16. When non-zero it is the amount by which
                            ``ref_ts`` moved beyond 30,720 per subframe since the
                            previous record (3,537 of 3,592 cases).
  28    window_ts           ``window_ts == ref_ts - window_lead_ts`` modulo
  34    window_lead_ts      2^22 on every record; u16, one of 0, 32, 48, 64.
  36    tap_profile         512 x u16 to the end of the record. All zero except
                            on 182,553 records (12.9%); None when all zero. In
                            the same SFN and subframe its log2 lines up tap for
                            tap with the 0xB135 profile: best alignment at shift
                            0 on 99.9% of 3,792 pairs whose 0xB135 record has
                            bit 31 clear, but on 54.8% of 3,701 pairs where it is
                            set. Records of the same cell at another time give
                            25% and 19%.

Bytes 4-11 are not labelled and stay in ``body_raw``: an s16, a u16 that is 72
when the profile is present and 0 otherwise, an s8 that is non-zero only with a
profile, and three bytes that take two or three small values.

### ``ts400`` (400 B), ``ts272`` (272 B), ``ts416`` (416 B) — STRUCTURAL

word 0 is the 30.72 MHz stamp (+30,720/record); the subframe index is u32 @16
(``ts400`` / ``ts272``) or @116 (``ts416``), each duplicated later in the
record (@212 / @164 / @176 respectively). No F3 site in the 416 B corpus (0 F3-bearing
captures); these layouts are structurally grounded only.

## Name

The canonical log name is ``LOG_LTE_LL1_SERVING_CELL_TTL_RESULTS``; a
newer item-type list calls it ``LOG_LTE_LL1_FAP_UL_TIMING``. The content (a
per-subframe LL1 processing timeline) fits a timing/profiling log. On the
``ts1060`` layout the first name fits as well: a stepped reference stamp plus a
delay profile is what a time-tracking loop produces. The other layouts show no
timing-offset estimate.

Log name: LOG_LTE_LL1_SERVING_CELL_TTL_RESULTS
Also known as: LOG_SERVING_CELL_TTL_RESULTS, LOG_LTE_LL1_FAP_UL_TIMING
"""
from __future__ import annotations

from dataclasses import dataclass
from struct import unpack_from
from typing import Any

from diaggrok.registry import register


#: ``payload_size`` -> layout key. Byte 0 is a timer LSB on all but ``ts1060``.
_LAYOUT = {760: "xo", 632: "xo", 400: "ts400", 272: "ts272", 416: "ts416",
           264: "ts264", 1060: "ts1060"}
#: The 1,060 B layout is the only one with a version byte.
_TS1060_VERSION = 0x02
#: Tick rate of word 0 per layout (measured: +19,200 / +30,720 per 1 ms record).
_TIMEBASE_HZ = {"xo": 19_200_000, "ts400": 30_720_000, "ts272": 30_720_000,
                "ts416": 30_720_000, "ts264": 30_720_000,
                "ts1060": 30_720_000}
#: Offset of the u32 LTE subframe index per layout (``ts1060`` packs it in word 0).
_SUBFRAME_OFF = {"xo": 12, "ts400": 16, "ts272": 16, "ts416": 116, "ts264": 16}
#: Offset of the u32 LTE SFN (0-1023), on the layouts known to carry it.
_SFN_OFF = {"ts264": 152}
#: ``xo`` layout: 16-byte task slots run from here to the end of the record.
_XO_SLOT_BASE = 408


@dataclass
class Diag0xB11C:
    """LTE LL1 per-subframe firmware timeline (see the module docstring).

    ``layout`` is ``"xo"`` (632/760 B, 19.2 MHz XO stamps), ``"ts400"``
    (400 B), ``"ts272"`` (272 B), ``"ts416"`` (416 B), ``"ts264"`` (264 B) or
    ``"ts1060"`` (1,060 B), all 30.72 MHz. Any other size is not decoded: the
    parser returns None. ``sfn`` is set only on ``ts264`` and ``ts1060``. The
    fields after ``sfn`` are set only on ``ts1060``.
    ``timeline_ts`` ticks at ``timebase_hz``. Stamps in ``task_slots`` are
    given relative to ``timeline_ts`` (``xo_ts_rel``, signed XO ticks).
    """
    log_time: int
    counter: int            # byte[0] == timeline_ts & 0xFF (timer LSB), kept for
                            # back-compat; NOT an SFN and NOT a DIAG version
                            # (on "ts1060" byte[0] is record_version instead)
    config_word: int        # legacy u32 @4 (a word-0-relative stamp on "xo")
    data_density: float
    payload_size: int
    body_raw: bytes
    frame_subframe_idx: int | None = None
    state_flag: int | None = None
    layout: str | None = None
    timebase_hz: int | None = None
    timeline_ts: int | None = None
    ustmr24_ts: int | None = None
    o_stmr_ts: int | None = None
    task_slots: list[dict[str, int]] | None = None
    sfn: int | None = None
    # --- "ts1060" only ---
    record_version: int | None = None
    subframe_counter: int | None = None   # modulo 125
    hdr_flags_raw: int | None = None      # word 0 bits 29-31
    subframe_clock_ts: int | None = None
    ref_delta_ts: int | None = None       # signed
    ref_ts: int | None = None
    ref_step_ts: int | None = None        # signed
    window_ts: int | None = None
    window_lead_ts: int | None = None
    tap_profile: list[int] | None = None  # 512 taps; None when all zero

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Diag0xB11C",
            "log_time": self.log_time,
            "counter": self.counter,
            "config_word": self.config_word,
            "data_density": self.data_density,
            "payload_size": self.payload_size,
            "body_raw": self.body_raw,
            "frame_subframe_idx": self.frame_subframe_idx,
            "state_flag": self.state_flag,
            "layout": self.layout,
            "timebase_hz": self.timebase_hz,
            "timeline_ts": self.timeline_ts,
            "ustmr24_ts": self.ustmr24_ts,
            "o_stmr_ts": self.o_stmr_ts,
            "task_slots": self.task_slots,
            "sfn": self.sfn,
            "record_version": self.record_version,
            "subframe_counter": self.subframe_counter,
            "hdr_flags_raw": self.hdr_flags_raw,
            "subframe_clock_ts": self.subframe_clock_ts,
            "ref_delta_ts": self.ref_delta_ts,
            "ref_ts": self.ref_ts,
            "ref_step_ts": self.ref_step_ts,
            "window_ts": self.window_ts,
            "window_lead_ts": self.window_lead_ts,
            "tap_profile": self.tap_profile,
        }


def _decode_ts1060(out: Diag0xB11C, data: bytes) -> None:
    """Fill the 1,060 B layout (see the module docstring for the evidence)."""
    word0 = unpack_from('<I', data, 0)[0]
    out.layout = "ts1060"
    out.timebase_hz = _TIMEBASE_HZ["ts1060"]
    out.record_version = word0 & 0xFF
    out.frame_subframe_idx = (word0 >> 8) & 0x0F
    out.sfn = (word0 >> 12) & 0x3FF
    out.subframe_counter = (word0 >> 22) & 0x7F
    out.hdr_flags_raw = word0 >> 29
    (out.timeline_ts, out.subframe_clock_ts, out.ref_delta_ts, out.ref_ts,
     out.window_ts, out.ref_step_ts, out.window_lead_ts) = unpack_from(
        '<IIiIIhH', data, 12)
    if any(data[36:]):
        out.tap_profile = list(unpack_from('<512H', data, 36))


@register(
    0xB11C,
    name="0xB11C",
    description=(
        "LTE LL1 per-subframe FW timeline — timer stamp (19.2 MHz XO on "
        "632/760 B, 30.72 MHz Ts on 264/272/400/416/1060 B), subframe index, "
        "SFN, O_STMR, task slots, 512-tap delay profile (F3-grounded)"
    ),
    version=8,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "Seven sizes keyed on payload_size (264/272/400/416/632/760/1060 B); on "
        "all but the last, word 0 "
        "is a hardware timer stamp stepping +19,200 (632/760 B, XO) or "
        "+30,720 (264/272/400/416 B, Ts) per 1 ms record, so byte 0 (`counter`) "
        "is its LSB and the log is version-less. F3-grounded on the xo "
        "layout in two F3-armed captures (EM7565 632 B, LM960 760 B): "
        "vstmr_epoch.c VSTMR XO leads word 0 by 2-4.4 ms on 2,666/2,666 "
        "events; gts.c O_STMR SysFN sits 2.67 subframes after word @80 on "
        "98.5-99.6%; lte_LL1_cmd_proc_sys.c Doppler Init subframe_num + 6 == "
        "word @12 (mod 10) on 357/375. The 264 B T77W595 (MDM9625) layout "
        "is F3-grounded by lte_ml1_schdlr2_stm.c 'Current Subframe: %d/%d': "
        "SFN*10+subframe == @152*10 + @16 + 3 on 165,966/166,469 co-timed "
        "events in 3 captures. The 1,060 B EM7355 (MDM9615) layout has a real "
        "version byte (0x02 on 1,420,071/1,420,071) and a packed SFN/subframe "
        "that equals the lte_LL1_cmd_proc_ul.c 'CIQ report sent at' print on "
        "54/54 joined events (0 with a 777 ms shift). The 272/400/416 B layouts are "
        "structurally grounded only. Any other size (e.g. a truncated "
        "record) returns None (registry warning)."
    ),
    source_url="",
    issues=(),
    primary_issue=None,
    fields_identified=23,
    fields_parsed=23,
    field_invariants={
        "payload_size": {"enum": [264, 272, 400, 416, 632, 760, 1060]},
        "frame_subframe_idx": {"range": [0, 9]},
        "sfn": {"range": [0, 1023]},
        "state_flag": {"enum": [0, 1, 2]},
        "record_version": {"enum": [2]},
        "subframe_counter": {"range": [0, 124]},
    },
    # byte-0 is the LSB of a free-running timer stamp (NOT a DIAG version) on six of
    # the seven layouts, so payload_size is the layout key. The 1,060 B layout does
    # have a version byte; the parser checks it itself.
    version_less=True,
    wigle_direct=False,
    wigle_roles=("rat-context",),
)
def parse_0xb11c(log_time: int, data: bytes) -> Diag0xB11C | None:
    # The layout is keyed purely on payload_size, so
    # a size outside _LAYOUT (a truncated record, an HDLC misframe, or a new
    # layout) cannot be decoded — return None (registry WARN) instead of a
    # size-agnostic stub that layer-2's payload_size enum would drop silently.
    if len(data) not in _LAYOUT:
        return None
    # The 1,060 B layout has a version byte and packs its SFN/subframe in word 0.
    # Another version or an impossible subframe means another layout.
    if len(data) == 1060 and (data[0] != _TS1060_VERSION or data[1] & 0x0F > 9):
        return None
    counter = data[0]  # timer-stamp LSB, NOT a version (see docstring)
    if len(data) >= 8:
        config_word = unpack_from('<I', data, 4)[0]
    elif len(data) >= 2:
        config_word = data[1]
    else:
        config_word = 0
    if len(data) > 2:
        nonzero = sum(1 for b in data[2:] if b != 0)
        total = max(len(data) - 2, 1)
        density = round(nonzero / total, 2)
    else:
        density = 0.0

    out = Diag0xB11C(
        log_time=log_time,
        counter=counter,
        config_word=config_word,
        data_density=density,
        payload_size=len(data),
        body_raw=data[1:],
    )
    layout = _LAYOUT.get(len(data))
    if layout is None:
        return out
    if layout == "ts1060":
        _decode_ts1060(out, data)
        return out
    ts0 = unpack_from('<I', data, 0)[0]
    out.layout = layout
    out.timebase_hz = _TIMEBASE_HZ[layout]
    out.timeline_ts = ts0
    sfi = unpack_from('<I', data, _SUBFRAME_OFF[layout])[0]
    if layout == "xo":
        sf = unpack_from('<I', data, 16)[0]
        if sfi <= 9 and sf <= 2:
            out.frame_subframe_idx = sfi
            out.state_flag = sf
        out.ustmr24_ts = unpack_from('<I', data, 72)[0]
        out.o_stmr_ts = unpack_from('<I', data, 80)[0]
        slots = []
        for i, off in enumerate(range(_XO_SLOT_BASE, len(data) - 15, 16)):
            kind, xo_ts, a, b = unpack_from('<4I', data, off)
            if kind == xo_ts == a == b == 0:
                continue
            rel = (xo_ts - ts0) & 0xFFFFFFFF
            slots.append({
                "slot": i,
                "kind": kind,
                "xo_ts_rel": rel - (1 << 32) if rel >= 1 << 31 else rel,
                "a": a,
                "b": b,
            })
        out.task_slots = slots
    elif sfi <= 9:
        out.frame_subframe_idx = sfi
    sfn_off = _SFN_OFF.get(layout)
    if sfn_off is not None:
        sfn = unpack_from('<I', data, sfn_off)[0]
        if sfn <= 1023:
            out.sfn = sfn
    return out
