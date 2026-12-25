"""0xB30A — per-subframe LTE LL1 timing record (legacy `CodeB30A`, _final_codes batch).

Registry name "0xB30A", class `Diag0xB30A`. The only names-index entry is
RESERVED; the content below is measured from the records and from F3.

=== Version and size ===

Each version has exactly one size, and the pairing is enforced:

    v0x8e  28 B   SDX20 / SDX55 / SDX62 / SDX65 builds (most of the corpus)
    v0x8f  28 B   Orbic R562L5 (SDX62) and TCL MW513U builds
    v0x90  56 B   SDX72 builds (Foxconn T99W640, Inseego FX4200)

A wrong version, or a known version at another size, returns None, so the
registry reports it instead of dropping it silently. The version tracks
firmware, not chipset: the Quectel RG520N (also SDX62) emits v0x8e.
``config_word`` (u32 @4), ``data_density`` and ``body_raw`` are structural
passthrough fields with no meaning claimed.

=== Fields, F3-grounded on all three versions ===

The record is a per-subframe LTE LL1 timing log: byte 1 (``record_counter``)
is a u8 that steps by 1 per record, and records arrive about one per
millisecond. It is a u8, not the low half of a u16 with byte 2: on T99W640 and
R562L5 the u16 reading jumps by 0x8001 whenever bit 7 of byte 2 toggles.

**v0x8f (28 B) has the layout of the first 28 B of v0x90 (56 B).** Shared
layout:

    @1  u8    record_counter
    @2  2 B   hdr_raw; not named
    @4  u32   config_word (@6 u16 is 0x2EE0 = 12,000 on 93-97 % of records)
    @8  u16   sf_word: SFN*10 + subframe when 1..10,239; 0 = not filled
    @10 6 B   mid_raw; not named
    @16 u24   timer_xo24: low 24 bits of the 19.2 MHz XO / QTimer
    @19 u8    timer_flags: the byte above the timer (0x10 / 0x20 / ...)
    @20 8 B   aux_raw; not named (@20 a second, sometimes-present u24)

The v0x90-only bytes:

    @28 4 B   tail_raw; not named
    @32 24 B  zero on every corpus record

On v0x8f, @25..27 is zero on every corpus record. On v0x90 it is live on
about two thirds of the records, on FX4200 and T99W640 builds alike. Where it
is live it pairs with ``tail_raw``: @29 is @25 shifted left by one bit, the
u16 at @30 is the u16 at @26 shifted right by one bit, and @28 is zero (3,276
of 3,277 live records on two captures). The pair holds its value over long
runs of records. No F3 print labels it, so both stay raw.

**v0x8e (28 B)** has no subframe word. ``mid_raw`` is @8..11, the timer sits
at @12 with its flag byte at @15, and ``aux_raw`` is @16..27.

F3 grounding. Each join pairs an F3 print with the nearest 0xB30A record
within 200 ms and advances the record by the elapsed time. The control
shifts the print by +777 ms.

- v0x90 sf_word: FX4200 HLA-2.27.1 ``lte_LL1_ldemback_intr.c`` (PDCCH subframe
  IRQ, ``fr`` / ``subfn``), 5,067 / 5,649 prints within 5 sf, nearly all at
  +0 / +1; control peak at -776 / -777, 0 within 5 sf. T99W640 ``lte_LL1_ftl_proc.c`` /
  ``ttl_proc.c`` "frame, subframe": 314 / 489 at +0..+2 plus 34 one frame
  late; control 0 / 365.
- v0x8f sf_word: R562L5 ``lte_ml1_dlm_ard_new.c`` ``sf_now``, 497 / 891 at
  +1 / +2; control peak at -775 / -776, 0 within 5 sf.
- v0x90 timer_xo24: FX4200 ``mqcsi_log.c`` ``XO=0x%x_%08x`` 164 / 171 and
  ``gts.c`` "U" 185 / 186 (control 0); the PDCCH IRQ ``curr_stmr`` agrees,
  median +1,958 ticks after removing the subframe lead.
- v0x8f timer_xo24: R562L5 ``dcvsq_monitor.c`` ``ts 0x%x%08x`` low word,
  13,135 / 14,413 (control 0). On v0x8f / v0x90 the print runs a median of
  about +19,300 ticks (one subframe) ahead of the record's timer.
- v0x8e timer_xo24: RM500Q-AE (SDX55) MCPM ``begin time = 0x%x%08x`` low
  word 538 / 538, MCVS timestamps 350 / 350, ``rflte_mc_tx_disable`` time
  98 / 98, all control 0, residual median 16..539 ticks.

Not explained: sf_word is >= 10,240 on about 3 % of v0x8f / v0x90 records
(max 58,011), and the join shows minority clusters at +311 and +2,048 sf on
both FX4200 and R562L5. Those words are kept raw; sfn / subframe are None.
``hdr_raw``, ``mid_raw``, ``aux_raw`` and ``tail_raw`` are the unnamed regions
at fixed offsets, so each can be compared on its own; ``body_raw`` is still
the whole record after the version byte.
"""
from __future__ import annotations

from dataclasses import dataclass
from struct import unpack_from
from typing import Any

from diaggrok.registry import register


@dataclass
class Diag0xB30A:
    """0xB30A — LL1 timing record: XO timer (all versions), SFN word (v0x8f/v0x90)."""
    log_time: int
    version: int
    config_word: int
    data_density: float
    payload_size: int
    body_raw: bytes
    timer_xo24: int = 0
    timer_flags: int = 0
    sf_word: int | None = None
    sfn: int | None = None
    subframe: int | None = None
    record_counter: int = 0
    hdr_raw: bytes = b""
    mid_raw: bytes = b""
    aux_raw: bytes = b""
    tail_raw: bytes | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Diag0xB30A",
            "log_time": self.log_time,
            "version": self.version,
            "config_word": self.config_word,
            "data_density": self.data_density,
            "payload_size": self.payload_size,
            "body_raw": self.body_raw,
            "timer_xo24": self.timer_xo24,
            "timer_flags": self.timer_flags,
            "sf_word": self.sf_word,
            "sfn": self.sfn,
            "subframe": self.subframe,
            "record_counter": self.record_counter,
            "hdr_raw": self.hdr_raw.hex(),
            "mid_raw": self.mid_raw.hex(),
            "aux_raw": self.aux_raw.hex(),
            "tail_raw": None if self.tail_raw is None else self.tail_raw.hex(),
        }


# Coupled (version -> payload_size) pairing. A crossed pair, an unknown version
# or another size returns None, and the registry reports it.
_CB30A_VERSION_OBSERVED = 0x8e
_CB30A_PAYLOAD_SIZE_OBSERVED = 28
_CB30A_VERSION_SIZE = {0x8e: 28, 0x8f: 28, 0x90: 56}
# Where the 24-bit XO timer and its flag byte sit, per version.
_CB30A_TIMER_OFFSET = {0x8e: 12, 0x8f: 16, 0x90: 16}
_CB30A_SF_WORD_VERSIONS = frozenset({0x8f, 0x90})
# The unnamed regions, (start, end) per version.
_CB30A_MID = {0x8e: (8, 12), 0x8f: (10, 16), 0x90: (10, 16)}
_CB30A_AUX = {0x8e: (16, 28), 0x8f: (20, 28), 0x90: (20, 28)}
_CB30A_TAIL = {0x90: (28, 32)}
_SUBFRAMES_PER_HYPERFRAME = 10240

@register(
    0xB30A,
    name="0xB30A",
    description="0xB30A — per-subframe LTE LL1 timing record: 24-bit 19.2 MHz XO timer on all versions, SFN*10+subframe word on v0x8f/v0x90 (F3-grounded). Coupled version→size: v0x8e=28B, v0x8f=28B, v0x90=56B.",
    version=6,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail="Corpus RE plus F3. A per-subframe LTE LL1 timing record with a coupled version-to-size gate (v0x8e 28 B, v0x8f 28 B, v0x90 56 B; v0x8f is the first 28 B of v0x90). timer_xo24 is the low 24 bits of the 19.2 MHz XO timer on every version, and sf_word is SFN*10 + subframe on v0x8f / v0x90; byte 1 is a u8 record counter, and the unnamed regions are exposed raw at fixed offsets. The timer and SFN word are grounded by F3 XO-timestamp and subframe prints on FX4200, T99W640, R562L5 and RM500Q-AE.",
    source_url="",
    issues=(),
    primary_issue=None,
    field_invariants={
        "version": {"enum": sorted(_CB30A_VERSION_SIZE)},
        "payload_size": {"enum": sorted(set(_CB30A_VERSION_SIZE.values()))},
    },
    fields_identified=7,
    fields_parsed=7,
)
def parse_0xb30a(log_time: int, data: bytes) -> Diag0xB30A | None:
    if not data:
        return None
    version = data[0]
    expected_size = _CB30A_VERSION_SIZE.get(version)
    if expected_size is None or len(data) != expected_size:
        return None
    config_word = unpack_from('<I', data, 4)[0]
    nonzero = sum(1 for b in data[2:] if b != 0)
    density = round(nonzero / (len(data) - 2), 2)
    toff = _CB30A_TIMER_OFFSET[version]
    timer_xo24 = int.from_bytes(data[toff:toff + 3], "little")
    timer_flags = data[toff + 3]
    sf_word = sfn = subframe = None
    if version in _CB30A_SF_WORD_VERSIONS:
        sf_word = unpack_from('<H', data, 8)[0]
        if 0 < sf_word < _SUBFRAMES_PER_HYPERFRAME:
            sfn, subframe = divmod(sf_word, 10)
    m0, m1 = _CB30A_MID[version]
    a0, a1 = _CB30A_AUX[version]
    tail = _CB30A_TAIL.get(version)
    return Diag0xB30A(
        log_time=log_time,
        version=version,
        config_word=config_word,
        data_density=density,
        payload_size=len(data),
        body_raw=data[1:],
        timer_xo24=timer_xo24,
        timer_flags=timer_flags,
        sf_word=sf_word,
        sfn=sfn,
        subframe=subframe,
        record_counter=data[1],
        hdr_raw=data[2:4],
        mid_raw=data[m0:m1],
        aux_raw=data[a0:a1],
        tail_raw=None if tail is None else data[tail[0]:tail[1]],
    )
