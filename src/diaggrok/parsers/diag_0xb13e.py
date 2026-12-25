"""0xB13E — LTE LL1 per-carrier, per-subframe timing log (registry name ``LOG_LTE_LL1_PUCCH_POWER_CONTROL_REPORT``).

Promoted from the "EG18-NA SDX20 V2 remaining" `_simple_parser` tuple loop.
Primary tracker.

Layout
------

Every version is a 4 B header followed by N fixed-size entries, one per subframe::

    [0]     u8   version
    [1]     u8   bits 4..7 num_entries N (1..10), bits 0..3 carrier_idx
    [2:4]   u16  reserved_2, 0 on every record
    [4:]    N x entry, stride 40 B (v0x7A, v0xA2, v0xA3, v0xA4, v0xA9),
                      44 B (v0x8E) or 36 B (v0x6B)

    entry +0  u16  sf_word: bits 0..9 SFN, bits 10..13 subframe (0..9), bits 14..15 flags
    entry +2  u16  word2, unlabeled
    entry +4  u32  word4, unlabeled
    entry +8  u32  word8 (v0x8E / v0x6B only), unlabeled
    entry +8  u32  (v0xA2/A3/A4/A9) ts_ref, reference timestamp, 19.2 MHz counter, 24-bit
    entry +12 u32  (v0x8E / v0x6B)  ts_ref, same clock
    then          tail_words, u32 words to the end of the entry (7 / 8 / 5)

Every entry byte is a wire word on the entry since v7: sf_word, word2, word4,
word8, ts_ref_raw and tail_words rebuild ``raw`` exactly. word2 and word4 are
non-zero on every version. No firmware print labels them, so they are exposed
raw, not named. sfn / subframe / flags are masks of sf_word, and ts_ref is
ts_ref_raw with 0 read as None.

Evidence:

* **Size ladder.** size == 4 + stride * (byte1 >> 4) on 5,044,857 of 5,045,317
  corpus records from 1,279 captures. The 460 misses are one-off sizes
  (315, 3512, 1203 B, ...): HDLC misframes, not a layout. Since v6 a
  record off the ladder returns None (a loud drop) instead of a header-only
  record: the sidecars list 468 off-ladder records over 407 distinct (size,
  version) pairs in 20 captures. Re-read through the session-aware reader, those
  20 captures yield 188,308 records (v0x7A, v0x8E, v0xA2), every one on the
  ladder, so the off-ladder sizes are torn frames.
* **SFN / subframe: GROUNDED.** Each record's last entry sits 2-3 subframes behind
  the nearest 0xB133 record in stream order. 0xB133's SFN is cross-checked against
  0xB0C0 RRC-OTA. Within 10 subframes on: v0xA3 RM520N-GL 42,449/42,459,
  v0xA2 SIM8202G-M2 25,615/25,615, v0x8E EM160R-GL 66,829/66,835, v0xA9 FX4200
  1,699/1,701, v0xA4 T99W640 1,677/1,686, v0x7A EM7511 420/423. On every version
  consecutive entries step by exactly one subframe (99.4 % on v0xA3, 100 % on
  v0x8E / v0x6B).
* **SFN / subframe: GROUNDED by F3 on four versions.** Firmware prints that carry
  the absolute subframe (SFN * 10 + sf) land at a constant +0..+4 sf from the last
  entry plus the elapsed time, and a +777 ms control moves the peak by 777 sf:
  v0x6B EP06-A ``lte_ml1_gm_rach.c`` ``curr_sfn`` 5,201/5,283; v0x7A EM7511
  ``lte_ml1_common_paging_drx.c`` ``cur_sf`` 7,653/7,705 and
  ``lte_ml1_sm_conn_wb_stm.c`` 37,353/37,354; v0xA9 FX4200
  ``lte_LL1_ldemback_intr.c`` 4,284/4,284; v0xA4 T99W640 ``lte_LL1_ftl_proc.c``
  245/245 and ``lte_LL1_ttl_proc.c`` 244/244. The SDX24 / SDX55 / SDX62 builds
  print no LTE subframe, so v0x8E / v0xA2 / v0xA3 rest on the 0xB133 join.
* **Timestamp: the 19.2 MHz STMR.** The reference slot steps by 19,200 +- 4 ticks
  between consecutive entries (19.2 MHz x 1 ms) and its top byte is 0 on every
  live value: a 24-bit counter that wraps every ~0.87 s. On v0xA9 the firmware's
  PDCCH subframe interrupt print (``lte_LL1_ldemback_intr.c``, ``curr_stmr``)
  reads the same clock: for the entry with the same SFN and subframe,
  ``ts_ref - curr_stmr`` has a median of +12,000 ticks (+625 us) over 3,343
  pairs, and the next subframe's entry sits at +31,203 (one subframe later).
  Other slots of the entry carry more of the same clock about 400-700 us
  earlier in the subframe; their meaning is unknown and they stay in ``raw``.
  v0x7A carries no such slot, so its ``ts_ref`` is None.
* **carrier_idx: CORROBORATED, not grounded.** Per capture, the set of byte-1 low
  nibbles equals the set of 0xB133 F3-grounded carrier_idx values: EM160R-GL
  {0,1,2}, RM520N-GL LTE {0..3}, SIM8202G-M2 {0}. The SFN join cannot tell carriers
  apart, so this rests on the set match only. Corpus range 0..4 (4 on v0xA2 / v0xA3 /
  v0x8E, ~77k records): five LTE component carriers, the CA maximum. 0xB133's
  field is only 2 bits wide, so it cannot show carrier 4.

Name: the content fits the registry alias ``LOG_LTE_LL1_USLEEP_INFORMATION`` (a
timing log) better than the canonical PUCCH power-control name. No PUCCH power
value has been located, so the question stays open.

Log name: LOG_LTE_LL1_PUCCH_POWER_CONTROL_REPORT
Also known as: LOG_PUCCH_POWER_CONTROL_REPORT, LOG_LTE_LL1_USLEEP_INFORMATION
"""
from __future__ import annotations

from dataclasses import dataclass, field
from struct import unpack_from
from typing import Any

from diaggrok.registry import register


@dataclass
class B13EEntry:
    """One subframe of a 0xB13E record."""
    sfn: int | None          # bits 0..9 of entry+0; None if subframe > 9
    subframe: int | None     # bits 10..13
    flags: int               # bits 14..15, meaning unknown
    ts_ref: int | None       # 19.2 MHz 24-bit counter; None if the version has no slot or it is 0
    raw: bytes               # the whole entry
    # Wire words (v7): together they are exactly ``raw``.
    sf_word: int = 0         # u16 @+0; sfn / subframe / flags are its masks
    word2: int = 0           # u16 @+2, unlabeled
    word4: int = 0           # u32 @+4, unlabeled
    word8: int | None = None       # u32 @+8 on v0x8E / v0x6B; None where +8 is ts_ref or a tail word
    ts_ref_raw: int | None = None  # the ts_ref slot as read (0 kept); None on v0x7A
    tail_words: list[int] = field(default_factory=list)  # u32 words after the last named slot

    def to_dict(self) -> dict[str, Any]:
        return {
            "sfn": self.sfn,
            "subframe": self.subframe,
            "flags": self.flags,
            "ts_ref": self.ts_ref,
            "raw": self.raw.hex(),
            "sf_word": self.sf_word,
            "word2": self.word2,
            "word4": self.word4,
            "word8": self.word8,
            "ts_ref_raw": self.ts_ref_raw,
            "tail_words": list(self.tail_words),
        }


@dataclass
class Diag0xB13E:
    """0xB13E — per-carrier, per-subframe LL1 timing log."""
    log_time: int
    version: int
    config_word: int
    data_density: float
    payload_size: int
    body_raw: bytes
    num_entries: int | None = None      # 1..10; always set since v6 (off-ladder sizes return None)
    carrier_idx: int | None = None      # CORROBORATED, see module docstring
    reserved_2: int | None = None       # u16 @2, zero on every record measured
    entries: list[B13EEntry] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Diag0xB13E",
            "log_time": self.log_time,
            "version": self.version,
            "config_word": self.config_word,
            "data_density": self.data_density,
            "payload_size": self.payload_size,
            "body_raw": self.body_raw,
            "num_entries": self.num_entries,
            "carrier_idx": self.carrier_idx,
            "reserved_2": self.reserved_2,
            "entries": [e.to_dict() for e in self.entries],
        }


# Byte 0 is the version: it selects the entry stride (36 / 40 / 44 B), and every
# version fits its own size ladder. v0x6B is MDM9x50 (EP06-A, MiFi 7730L), v0x7A
# MDM9x50 (EM7511, EM7565, LM960, MR1100), v0x8E SDX24 (EM160R-GL / EM120R-GL,
# T99W175), v0xA2 SDX55, v0xA3 SDX62 / SDX65, v0xA4 T99W640 (SDX72) and v0xA9
# the Inseego FX4200 (SDX72).
_B13E_VERSIONS_OBSERVED = (0x6B, 0x7A, 0x8E, 0xA2, 0xA3, 0xA4, 0xA9)

# Entry stride per version: measured on the corpus ladder.
_STRIDE = {0x6B: 36, 0x8E: 44}
_STRIDE_DEFAULT = 40

# Offset of the 19.2 MHz reference timestamp inside an entry. v0x7A has none.
_TS_REF_OFF = {0xA2: 8, 0xA3: 8, 0xA4: 8, 0xA9: 8, 0x8E: 12, 0x6B: 12}


def _entries(version: int, data: bytes) -> tuple[int, int, list[B13EEntry]] | None:
    """Return (num_entries, carrier_idx, entries), or None if the size does not fit."""
    if len(data) < 5:
        return None
    stride = _STRIDE.get(version, _STRIDE_DEFAULT)
    n = data[1] >> 4
    if n < 1 or len(data) != 4 + stride * n:
        return None
    ts_off = _TS_REF_OFF.get(version)
    out: list[B13EEntry] = []
    for i in range(n):
        e = data[4 + i * stride: 4 + (i + 1) * stride]
        word = unpack_from("<H", e, 0)[0]
        subframe = (word >> 10) & 0xF
        ok = subframe <= 9
        ts = unpack_from("<I", e, ts_off)[0] if ts_off is not None else None
        # Named words end at ts_ref (+12 or +8), or at word4 on v0x7A (no slot).
        tail_off = ts_off + 4 if ts_off is not None else 8
        out.append(B13EEntry(
            sfn=(word & 0x3FF) if ok else None,
            subframe=subframe if ok else None,
            flags=word >> 14,
            ts_ref=ts or None,
            raw=bytes(e),
            sf_word=word,
            word2=unpack_from("<H", e, 2)[0],
            word4=unpack_from("<I", e, 4)[0],
            word8=unpack_from("<I", e, 8)[0] if ts_off == 12 else None,
            ts_ref_raw=ts,
            tail_words=list(unpack_from(f"<{(stride - tail_off) // 4}I", e, tail_off)),
        ))
    return n, data[1] & 0xF, out


@register(
    0xB13E,
    name="0xB13E",
    description="0xB13E — LTE LL1 per-carrier, per-subframe timing log: header N + carrier_idx, N entries of SFN/subframe + 19.2 MHz reference timestamp",
    version=7,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "4 B header (byte1 = N<<4 | carrier_idx) + N entries; "
        "stride 40 B (v0x7A/A2/A3/A4/A9), 44 B (v0x8E), 36 B (v0x6B); ladder fits 5,044,857 of "
        "5,045,317 corpus records. Entry u16@0 SFN bits0..9 / subframe bits10..13 GROUNDED by "
        "stream-adjacent join to 0xB133, itself cross-checked against RRC, on 6 of 7 versions, 99.3-100%. "
        "ts_ref (u32 @+8 on A-series, @+12 on v0x8E/v0x6B) steps 19,200+-4 per entry: 19.2 MHz "
        "24-bit counter. carrier_idx CORROBORATED by per-capture set match to 0xB133 carrier_idx. "
        "v6: a size off the ladder returns None (torn frame), never a header-only record. "
        "v7: every entry byte as a wire word (sf_word, word2, word4, word8, ts_ref_raw, "
        "tail_words) and header reserved_2; word2 / word4 are live and unlabeled."
    ),
    source_url="",
    issues=(),
    primary_issue=None,
    fields_identified=6,
    fields_parsed=14,
    field_invariants={
        "version": {"enum": [0x6B, 0x7A, 0x8E, 0xA2, 0xA3, 0xA4, 0xA9]},
        "num_entries": {"min": 1, "max": 10},
        "carrier_idx": {"min": 0, "max": 4},
        # The three ladders 4 + stride*N, N = 1..10 (stride 36 / 40 / 44 B).
        "payload_size": {"enum": sorted({4 + s * n for s in (36, 40, 44) for n in range(1, 11)})},
    },
)
def parse_0xb13e(log_time: int, data: bytes) -> Diag0xB13E | None:
    if len(data) < 1:
        return None
    version = data[0]
    if version not in _B13E_VERSIONS_OBSERVED:
        return None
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
    rec = Diag0xB13E(
        log_time=log_time,
        version=version,
        config_word=config_word,
        data_density=density,
        payload_size=len(data),
        body_raw=data[1:],
    )
    decoded = _entries(version, data)
    if decoded is None:
        # Off the 4 + stride*N ladder: a torn frame, never a real record, since v6.
        # Returning a header-only record here was the carve hygiene
        # silent_truncation finding (payload[:-1] still parsed).
        return None
    rec.num_entries, rec.carrier_idx, rec.entries = decoded
    rec.reserved_2 = unpack_from("<H", data, 2)[0]
    return rec
