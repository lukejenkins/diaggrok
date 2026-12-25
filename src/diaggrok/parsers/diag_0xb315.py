"""0xB315 — per-slot event record with a USTMR start / end interval.

Registry name "0xB315", class ``Diag0xB315``. ``config_word`` (u32@4) and
``data_density`` are kept from the earlier structural decode.

Since v3 the 56 B record, every v0xB6 / v0xB7 record in the
corpus, is decoded as a per-slot event with a USTMR start / end interval. Since
v4 any other size is refused (returns ``None``) instead of passed through::

    @0   u8    version
    @1   u16   bits 0-1 ``hdr_tag`` (1 on v0xB7, 0 on v0xB6), bits 2-10 ``sfn``
               (9 bits, SFN mod 512), bits 11-15 ``slot`` (0.5 ms slot, 0..19)
    @3   u8    ``category``
    @4   u24   ``start_ustmr`` (@7 = 0)
    @8   u24   ``end_ustmr``   (@11 = 0)
    @12  u32   ``duration_raw``: end - start in u32 over the 24-bit values, so
               a counter wrap reads 0xFFxxxxxx. ``duration_ticks`` is its low 24
               bits and equals (end - start) mod 2^24 on every record.
    @16  u32   ``event_type``
    @20..55    the tail, chosen by ``category``:

    category 3, the LTE LL1 conditional-sleep record (``is_cond_sleep``):
    @1..15 are zero (no slot, interval or duration) and the tail is
    ``sleep_args_raw`` (4 B) then eight u32 words, each a 24-bit USTMR with a
    zero top byte::

        @24 ``req_proc_ustmr``             @28 ``last_pdcch_ustmr``
        @32 ``non_crtcl_teardown_ustmr``   @36 ``ss_stop_ustmr``
        @40 ``ss_ind_sent_ustmr``          @44 ``tx_lm_dcfg_ustmr``
        @48 ``sf_bound_ustmr``             @52 ``cnf_ustmr``

    any other category: ``event_args`` (@20, 6 B raw), then @26..55 zero.

``sfn`` / ``slot`` are GROUNDED: ``sfn * 10 + slot // 2`` joins the 0xB14A
v0xA1 header (SFN, subframe) at +0..+3 ms on 48,584 / 48,948 records over 7
captures (RM520N-GL, M3100 v0xB6, FX4200, EM9291, T99W640, R562L5, MW513U), and
the +777 ms control lands at -774..-777. bit 10 is SFN bit 8: masking it out
breaks the mod-512 join. ``start_ustmr`` advances at 19,200.0 ticks/ms within
each event type, and the F3 print ``rflm_qlnk_thread.cpp:3786`` "STMR Read:
MDM=%u" sits at the same offset from the log time as ``start_ustmr`` to within
0.058 ms over a whole RM520N-GL capture, so start / end are the modem's 19.2 MHz
USTMR. Typical durations are 35-240 us.

The category-3 words are the LTE LL1 conditional-sleep timeline. Each is
named by a plaintext ``cond_sleep_dbg`` F3 print that carries the same 24-bit
value in the same 100 ms: 48 / 48 words over six RM520N-GL records and 4 / 4
on an Inseego FX4200 record, whose build leaves @32..47 zero. The prints are
the scheduler's ``req_proc_ustmr`` / ``sf_bound_ustmr``, "sleep
succeeded|failed ... last_pdcch_ustmr ... ss_stop_ustmr", "NON_CRTCL tear down
ustmr", "ss_ind_sent ustmr", "tx_lm_dcfg ustmr" and "cond sleep CNF sent
ustmr". ``sleep_args_raw`` is not the print's ``[monit | tx_lm_imm | num_cc]``
word, so it stays raw. Before v5 this tail was read as a 6 B ``event_args``
plus padding, which cut ``req_proc_ustmr`` in half and dropped the other seven
words.

NOT named: ``category`` / ``event_type`` / ``event_args`` / ``sleep_args_raw``.
Types 1, 0x19 and 0x1E carry category 4; types 2 and 4 category 0 with bitmask-like args; type 3
category 2; type 5 category 1 and often repeats an earlier record's interval.
Rare types (0x85 | n<<8, 0xC9, 0xE2, 0xE6, 0xEE ...) carry category 5. No F3
print labels them.
"""
from __future__ import annotations

from dataclasses import dataclass
from struct import unpack_from
from typing import Any

from diaggrok.registry import register


@dataclass
class Diag0xB315:
    """0xB315 — 56 B per-slot event record (fields below are set on every record)."""
    log_time: int
    version: int
    config_word: int
    data_density: float
    payload_size: int
    body_raw: bytes
    # Set on the 56 B record only
    hdr_tag: int | None = None         # u16@1 bits 0-1
    sfn: int | None = None             # u16@1 bits 2-10, SFN mod 512 (GROUNDED)
    slot: int | None = None            # u16@1 bits 11-15, 0..19 (GROUNDED)
    category: int | None = None        # u8@3
    start_ustmr: int | None = None     # u24@4, 19.2 MHz USTMR (GROUNDED)
    end_ustmr: int | None = None       # u24@8
    duration_raw: int | None = None    # u32@12 as written
    duration_ticks: int | None = None  # low 24 bits of duration_raw
    event_type: int | None = None      # u32@16
    event_args: bytes | None = None    # @20..25 raw (None on category 3)
    # Category 3 (the cond-sleep record) only
    sleep_args_raw: bytes | None = None    # @20..23 raw
    req_proc_ustmr: int | None = None      # u32@24 (F3-named)
    last_pdcch_ustmr: int | None = None    # u32@28 (F3-named)
    non_crtcl_teardown_ustmr: int | None = None  # u32@32 (F3-named)
    ss_stop_ustmr: int | None = None       # u32@36 (F3-named)
    ss_ind_sent_ustmr: int | None = None   # u32@40 (F3-named)
    tx_lm_dcfg_ustmr: int | None = None    # u32@44 (F3-named)
    sf_bound_ustmr: int | None = None      # u32@48 (F3-named)
    cnf_ustmr: int | None = None           # u32@52 (F3-named)

    @property
    def is_cond_sleep(self) -> bool:
        """True for the category-3 LTE LL1 conditional-sleep record."""
        return self.category == _B315_COND_SLEEP_CATEGORY

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Diag0xB315",
            "log_time": self.log_time,
            "version": self.version,
            "config_word": self.config_word,
            "data_density": self.data_density,
            "payload_size": self.payload_size,
            "body_raw": self.body_raw,
            "hdr_tag": self.hdr_tag,
            "sfn": self.sfn,
            "slot": self.slot,
            "category": self.category,
            "start_ustmr": self.start_ustmr,
            "end_ustmr": self.end_ustmr,
            "duration_raw": self.duration_raw,
            "duration_ticks": self.duration_ticks,
            "event_type": self.event_type,
            "event_args": self.event_args,
            "is_cond_sleep": self.is_cond_sleep,
            "sleep_args_raw": self.sleep_args_raw,
            "req_proc_ustmr": self.req_proc_ustmr,
            "last_pdcch_ustmr": self.last_pdcch_ustmr,
            "non_crtcl_teardown_ustmr": self.non_crtcl_teardown_ustmr,
            "ss_stop_ustmr": self.ss_stop_ustmr,
            "ss_ind_sent_ustmr": self.ss_ind_sent_ustmr,
            "tx_lm_dcfg_ustmr": self.tx_lm_dcfg_ustmr,
            "sf_bound_ustmr": self.sf_bound_ustmr,
            "cnf_ustmr": self.cnf_ustmr,
        }


# BYTE0-VERSION-ASSUMPTION: byte-0 is assumed to be the version field (the
# usual DIAG log convention); it was not separately verified to be a version
# rather than a subtype, counter or flag. enum = every byte-0 value observed at
# size>4: {0xB6, 0xB7}. CHALLENGING THIS IS WELCOME — if byte-0 isn't the
# version here, revert this gate. See docs/byte0-version-assumption.md.
_B315_VERSIONS_OBSERVED = (0xB6, 0xB7)
_B315_EVENT_SIZE = 56
# Category 3 carries the cond-sleep tail: eight u32 USTMR words at @24..55.
_B315_COND_SLEEP_CATEGORY = 3
_B315_SLEEP_WORDS = (
    ('req_proc_ustmr', 24), ('last_pdcch_ustmr', 28),
    ('non_crtcl_teardown_ustmr', 32), ('ss_stop_ustmr', 36),
    ('ss_ind_sent_ustmr', 40), ('tx_lm_dcfg_ustmr', 44),
    ('sf_bound_ustmr', 48), ('cnf_ustmr', 52),
)


def _event_fields(data: bytes) -> dict[str, Any]:
    """Decode the 56 B event record (the caller has checked the size)."""
    w = unpack_from('<H', data, 1)[0]
    start = unpack_from('<I', data, 4)[0] & 0xFFFFFF
    end = unpack_from('<I', data, 8)[0] & 0xFFFFFF
    dur = unpack_from('<I', data, 12)[0]
    if data[3] == _B315_COND_SLEEP_CATEGORY:
        tail: dict[str, Any] = {'sleep_args_raw': bytes(data[20:24])}
        for name, off in _B315_SLEEP_WORDS:
            tail[name] = unpack_from('<I', data, off)[0]
    else:
        tail = {'event_args': bytes(data[20:26])}
    return {
        'hdr_tag': w & 0x3,
        'sfn': (w >> 2) & 0x1FF,
        'slot': w >> 11,
        'category': data[3],
        'start_ustmr': start,
        'end_ustmr': end,
        'duration_raw': dur,
        'duration_ticks': dur & 0xFFFFFF,
        'event_type': unpack_from('<I', data, 16)[0],
        **tail,
    }


@register(
    0xB315,
    name="0xB315",
    description="0xB315 — per-slot event record: SFN/slot, USTMR start/end interval, raw event type and args",
    version=5,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail="Byte 0 is the version and gates the record: enum {0xB6, 0xB7}, every byte-0 value observed at size>4. The 56 B record (every record seen) is a per-slot event: u16@1 = slot<<11 | sfn9<<2 | tag, u8@3 category, a 24-bit USTMR start/end at @4/@8, duration u32@12, event_type u32@16 and 6 B args @20. sfn/slot are grounded by the 0xB14A v0xA1 header join (48,584/48,948 records, 7 captures, +777 ms control at -775). start/end are grounded as the 19.2 MHz USTMR by 19,200 ticks/ms per event type and by the F3 rflm_qlnk_thread.cpp STMR Read: MDM print, whose offset from log time agrees within 0.058 ms. Category 3 is the LTE LL1 conditional-sleep record: a zero head and eight u32 USTMR words at @24..55, each named by a plaintext LTE LL1 cond_sleep_dbg F3 print carrying the same 24-bit value (48/48 words on six RM520N-GL records, 4/4 on FX4200). category/event_type/event_args are raw.",
    source_url="",
    issues=(),
    primary_issue=None,
    fields_identified=20,
    fields_parsed=20,
    field_invariants={
        "version": {"enum": [0xB6, 0xB7]},
        # Declared so the loudness ratchet can measure the 56 B-only
        # parser.
        "payload_size": {"enum": [56]},
        "hdr_tag": {"range": [0, 3]},
        "sfn": {"range": [0, 511]},
        "slot": {"range": [0, 19]},
        "start_ustmr": {"range": [0, 0xFFFFFF]},
        "end_ustmr": {"range": [0, 0xFFFFFF]},
        "duration_ticks": {"range": [0, 0xFFFFFF]},
    },
)
def parse_0xb315(log_time: int, data: bytes) -> Diag0xB315 | None:
    if len(data) < 1:
        return None
    version = data[0]
    if version not in _B315_VERSIONS_OBSERVED:
        return None
    # v4: every attested record of both versions is 56 B, so any other size
    # (a truncated one above all) is refused rather than half-decoded.
    if len(data) != _B315_EVENT_SIZE:
        return None
    config_word = unpack_from('<I', data, 4)[0]
    density = round(sum(1 for b in data[2:] if b != 0) / (len(data) - 2), 2)
    return Diag0xB315(
        log_time=log_time,
        version=version,
        config_word=config_word,
        data_density=density,
        payload_size=len(data),
        body_raw=data[1:],
        **_event_fields(data),
    )
