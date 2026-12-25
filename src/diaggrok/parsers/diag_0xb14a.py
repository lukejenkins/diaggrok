"""0xB14A — LTE LL1 per-subframe CSF spectral-efficiency record (legacy stub name ``LteMacB14A``).

Public log-code lists name this code ``RESERVED``. It is one of a per-subframe
triplet with 0xB149 and 0xB14C: all three carry the same ``u16@1`` header, and
on every version measured they are emitted together at the same SFN and
subframe. Byte 0 is the version. Any (size, version) pair not listed here
returns None:

* ``v0x01`` 616 B — MDM9600 (Bandluxe C525 / C505)
* ``v0x01`` 808 B — MDM9x15 (Sierra EM7355)
* ``v0x16`` 808 B — MDM9x07 / MDM9x30 (RC400L, EG25-G, MC7455, Franklin T9, IK41US)
* ``v0x65`` 808 B — MDM9x50 / EG120K (MR1100, EG120K-NA)
* ``v0x8E`` 312 B — SDX24 class (EM120R-GL / EM160R-GL, Inseego M1000)
* ``v0xA1`` 316 B — SDX55 / SDX62 / SDX72 (about 96 % of all records)

Rank form, v0x8E and v0xA1::

    @0    u8       version
    @1    u16      bits 0-3 ``subframe``, bits 4-13 ``sfn``, bits 14-15 the low
                   two bits of ``carrier_idx``
    @3    u8       the high part of ``carrier_idx`` (0 or 1)
    @4    u32      ``config_word``, 0xFFFFFFFF on real records
    @8    4 x u8   ``rank_valid``: is the rank 1 / 2 / 3 / 4 hypothesis filled
    @12   7 x u16  ``wideband_raw``, one word per (rank, codeword)
    @26   14 B     ``aux_raw``, not named
    @40   7 x 13 x u16  ``csf_tables``, one 13-slot table per (rank, codeword)
    @222  90 / 94 B     ``tail_raw``, not named

The seven words and the seven tables share one order: rank 1; rank 2 codeword
0, 1; rank 3 codeword 0, 1; rank 4 codeword 0, 1 (``RANK_CODEWORDS``). Each
word is the mean of its table's ``subband_count`` slots, over 20,832 records
and all seven pairs. At 25 and 50 RB the mean is weighted by the resource
blocks in each subband (the last one is partial: 1 of 4, and 2 of 6) and agrees
within 4 counts, where a plain mean is off by up to 1,280. At 100 RB equal
weights agree within 5 counts. With a rank's ``rank_valid`` byte clear, its
words read 0 (9 exceptions) and its tables hold **stale memory**, so read
``csf_tables`` through ``rank_valid``, or use ``spectral_efficiency``. In
``aux_raw`` only the u16 at @28 and @32 are ever live, @28 on records with rank
2 filled and @32 on records with rank 4 filled.

The unit is bits per symbol x 4096. v0x8E tops out near 0x6000 (6.0, 64QAM)
and v0xA1 at 0x8000 (8.0, 256QAM). Looked up in the 36.213 CQI efficiency
tables, the word was compared with the CQI fields of the 0xB14D report that
follows it, on 12 captures and over every report, including the types that
carry no wideband CQI. Within one CQI step:

* rank 2, both codewords: 56 of 62 (FX3100) and 40 of 42 (M1000). The rank 1
  word in their place agrees on none.
* rank 1: 312 of 378 (M1000), 99 of 131 (RM520N-GL), 249 of 332 (M3100, 256QAM
  table), 144 of 216 (RM520N-GL, 256QAM table).
* weaker: 40 to 55 % on an EM120R-GL, an M2000, an FX2000 and a second M3100
  capture, and 16 of 96 on a second M1000 capture. Not explained.

4096 gives more exact matches than 2048 or 8192 on 11 of the 12. On the other,
an EM9190, the CQI is constant and the scales tie. Ranks 3 and 4 rest on the
layout and the table means, not on a CQI match.

``subband_count`` is the fill of table 0. It equals the CSI subband count of
36.213 Table 7.2.1-3 for the cell bandwidth in 0xB0C2: 7 / 9 / 13 at 25 / 50 /
100 RB. It is the last non-zero slot plus one, so a last subband that reads 0
undercounts it, and it lags a cell change by up to about 1 s.

``carrier_idx`` takes byte 3 as its high part: on a five-carrier RM520N-GL
capture, bits 14-15 alone give 0, 1, 2, 3, 0 at one subframe, and with byte 3
they give 0..4.

Row form, v0x01, v0x16 and v0x65::

    @0    u8       version
    @1    u16      bits 0-3 ``subframe``, bits 4-13 ``sfn`` (bits 14-15 read 0)
    @3    u8       ``num_rb_raw``: 24 / 50 / 100 on v0x16 and v0x65 at 25 / 50 /
                   100 RB; 53 / 101 on v0x01
    @4    u32      ``config_word``. On modems from MDM9x15 up one bit of it
                   alternates between records. Not named
    @8    N x 16 x u16  ``rbg_rows``, 19 rows on 616 B, 25 rows on 808 B

There is one row per resource block group. The rows the firmware refreshes are
the RBG count of 36.213 Table 7.1.6.1-1: 13 / 17 / 25 at 25 / 50 / 100 RB
(0xB0C2). Rows past ``live_row_count`` are zero or left over from a wider
cell. The 16 columns and the unit of the values are not named.

Header grounding: ``u16@1`` joins 0xB14C and 0xB149 at the same subframe on
every version, and a +777 ms control moves the join to -777. On v0x16 and
v0x65 the firmware's ``lte_ml1_pos_timexfer.c`` print carries the same absolute
subframe (53/53 and 4,216/4,256 within 1 subframe). On v0x01 808 B the header
advances by exactly the elapsed milliseconds between records, and 0xB149 joins
at delta 0 on 87 of 88 records (the other has no 0xB149 beside it).

F3 does not label the body. The SDX5x / SDX6x builds carry no LTE LL1 source
file in their message database, and the EG120K and M1000 captures checked
print CSF configuration but no spectral-efficiency value.
"""
from __future__ import annotations

from dataclasses import dataclass
from struct import unpack_from
from typing import Any

from diaggrok.registry import register


# Table / wideband-word order of the rank form: (rank, codeword).
RANK_CODEWORDS = ((1, 0), (2, 0), (2, 1), (3, 0), (3, 1), (4, 0), (4, 1))
SPECTRAL_EFFICIENCY_SCALE = 4096  # bits per symbol


@dataclass
class Diag0xB14A:
    """0xB14A — LTE LL1 per-subframe CSF spectral-efficiency record."""
    log_time: int
    version: int
    config_word: int
    data_density: float
    payload_size: int
    body_raw: bytes
    sfn: int | None = None           # u16@1 bits 4-13
    subframe: int | None = None      # u16@1 bits 0-3
    # rank form (v0x8E, v0xA1)
    carrier_idx: int | None = None   # u16@1 bits 14-15, plus byte 3 << 2
    subband_count: int | None = None  # filled slots of csf_tables[0]
    csf_tables: list[list[int]] | None = None  # 7 x 13 u16 @40; stale where rank_valid is 0
    rank_valid: list[int] | None = None        # 4 x u8 @8
    wideband_raw: list[int] | None = None      # 7 x u16 @12
    aux_raw: bytes | None = None               # @26..39, not named
    tail_raw: bytes | None = None              # @222.., not named
    # row form (v0x01, v0x16, v0x65)
    num_rb_raw: int | None = None              # u8 @3
    rbg_rows: list[list[int]] | None = None    # 19 or 25 rows x 16 u16 @8
    live_row_count: int | None = None          # rows the firmware refreshes

    @property
    def spectral_efficiency(self) -> list[dict[str, Any]] | None:
        """The filled rank hypotheses in bits per symbol; None on the row form."""
        if self.rank_valid is None:
            return None
        n = self.subband_count
        return [
            {
                "rank": rank,
                "codeword": cw,
                "wideband": round(word / SPECTRAL_EFFICIENCY_SCALE, 4),
                "subbands": [round(v / SPECTRAL_EFFICIENCY_SCALE, 4) for v in table[:n]],
            }
            for (rank, cw), word, table in zip(
                RANK_CODEWORDS, self.wideband_raw, self.csf_tables, strict=True)
            if self.rank_valid[rank - 1]
        ]

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Diag0xB14A",
            "log_time": self.log_time,
            "version": self.version,
            "config_word": self.config_word,
            "data_density": self.data_density,
            "payload_size": self.payload_size,
            "body_raw": self.body_raw,
            "sfn": self.sfn,
            "subframe": self.subframe,
            "carrier_idx": self.carrier_idx,
            "subband_count": self.subband_count,
            "csf_tables": self.csf_tables,
            "rank_valid": self.rank_valid,
            "wideband_raw": self.wideband_raw,
            "aux_raw": None if self.aux_raw is None else self.aux_raw.hex(),
            "tail_raw": None if self.tail_raw is None else self.tail_raw.hex(),
            "spectral_efficiency": self.spectral_efficiency,
            "num_rb_raw": self.num_rb_raw,
            "rbg_rows": self.rbg_rows,
            "live_row_count": self.live_row_count,
        }


# Byte 0 is the version, and each version is bound to its measured sizes. v0x00
# is not a version: its few records are torn frames that only the sidecar census
# lists, and so is every other size.
_B14A_SIZES = {0x01: (616, 808), 0x16: (808,), 0x65: (808,), 0x8E: (312,), 0xA1: (316,)}
_RANK_FORM_VERSIONS = (0x8E, 0xA1)
_CSF_TABLES_OFF = 40
_CSF_SLOTS = 13
_TAIL_OFF = _CSF_TABLES_OFF + 2 * _CSF_SLOTS * len(RANK_CODEWORDS)
_ROWS_OFF = 8
_ROW_COLS = 16
# num_rb_raw -> resource block groups (36.213 Table 7.1.6.1-1: 25 / 50 / 100 RB).
_RBG_COUNT = {24: 13, 53: 13, 50: 17, 100: 25, 101: 25}


def _rank_form(data: bytes) -> dict[str, Any]:
    tables = [
        list(unpack_from(f'<{_CSF_SLOTS}H', data, _CSF_TABLES_OFF + 2 * _CSF_SLOTS * i))
        for i in range(len(RANK_CODEWORDS))
    ]
    return {
        'carrier_idx': (data[2] >> 6) | (data[3] << 2),
        'rank_valid': list(data[8:12]),
        'wideband_raw': list(unpack_from(f'<{len(RANK_CODEWORDS)}H', data, 12)),
        'aux_raw': data[26:_CSF_TABLES_OFF],
        'csf_tables': tables,
        'subband_count': max((i + 1 for i, v in enumerate(tables[0]) if v), default=0),
        'tail_raw': data[_TAIL_OFF:],
    }


def _row_form(data: bytes) -> dict[str, Any]:
    rows = [
        list(unpack_from(f'<{_ROW_COLS}H', data, off))
        for off in range(_ROWS_OFF, len(data), 2 * _ROW_COLS)
    ]
    rbgs = _RBG_COUNT.get(data[3])
    return {
        'num_rb_raw': data[3],
        'rbg_rows': rows,
        'live_row_count': None if rbgs is None else min(rbgs, len(rows)),
    }


@register(
    0xB14A,
    name="0xB14A",
    description="0xB14A — LTE LL1 CSF spectral efficiency (legacy stub LteMacB14A)",
    version=8,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail="Byte 0 is the version; each version is bound to its measured sizes. u16@1 holds SFN and subframe, grounded on every version by the 0xB149 / 0xB14C join and on v0x16 / v0x65 by an F3 absolute-subframe print. v0x8E / v0xA1: four rank-valid flags, seven wideband words and seven 13-slot subband tables in (rank, codeword) order, in bits per symbol x 4096; each word is the mean of its table. The scale and the rank 1 and rank 2 words are grounded by the CQI reported in 0xB14D through the 36.213 efficiency tables (strong on most captures, weak on some); ranks 3 and 4 follow from the layout and the table means. Tables of a rank whose flag is clear are stale. carrier_idx is u16@1 bits 14-15 plus byte 3 as the high part. v0x01 / v0x16 / v0x65: 19 or 25 rows of 16 u16, one row per resource block group, with the refreshed rows equal to the 36.213 RBG count for the 0xB0C2 bandwidth; the columns and unit are not named. F3 carries no label for the body.",
    source_url="",
    issues=(),
    primary_issue=None,
    fields_identified=15,
    fields_parsed=15,
    field_invariants={
        "version": {"enum": [0x01, 0x16, 0x65, 0x8E, 0xA1]},
        "payload_size": {"enum": [312, 316, 616, 808]},
        "sfn": {"range": [0, 1023]},
        "subframe": {"range": [0, 9]},
        "carrier_idx": {"range": [0, 4]},
        "subband_count": {"range": [0, 13]},
        "live_row_count": {"range": [13, 25]},
    },
)
def parse_0xb14a(log_time: int, data: bytes) -> Diag0xB14A | None:
    if len(data) < 1:
        return None
    version = data[0]
    if version not in _B14A_SIZES:
        return None
    if len(data) not in _B14A_SIZES[version]:
        return None
    header, config_word = unpack_from('<HxI', data, 1)
    nonzero = sum(1 for b in data[2:] if b != 0)
    density = round(nonzero / (len(data) - 2), 2)
    body = _rank_form(data) if version in _RANK_FORM_VERSIONS else _row_form(data)
    return Diag0xB14A(
        log_time=log_time,
        version=version,
        config_word=config_word,
        data_density=density,
        payload_size=len(data),
        body_raw=data[1:],
        sfn=(header >> 4) & 0x3FF,
        subframe=header & 0xF,
        **body,
    )
