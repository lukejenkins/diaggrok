"""NR5G firmware per-slot record, type 0x03 (0xB8C8); nested TLV.

Working name "NR5G L1 Measurement Trigger" is historical. The record is a
list of type 0x03 elements, one per 0.5 ms slot, each stamped with an SFN and
slot. What the element body holds is not grounded, so its words stay raw.

## Framing

    [0:4]   u32  header word: byte 0 = version, byte 2 = ``companion``
                 v0x02 (SDX55 class)          0x00000002
                 v0x00 (SDX62 / SDX65 class)  0x00020000
    v0x00 only:
    [4:12]  u64  ``timestamp``: a free-running 19.2 MHz counter
    then the TLV body, at [4] on v0x02 and [12] on v0x00

The body is one 0xFC container holding elements and 4-byte 0xFE markers, or,
on the rare multi-kilobyte record, a 0xFD-led flat list (``spill``). Every TLV
opens with a u32 header (length INCLUDES the header):

    bits  0..7   type
    bits  8..19  length
    bits 20..31  tag    the previous TLV's length in u32 words (1 after the
                        container header or a marker)

The idle record is a container holding two tag-1 markers (16 B on v0x02,
24 B on v0x00). Corpus-wide (621 captures) all 5,010,096 records tile:
5,010,018 containers and 78 spills.

## Element (type 0x03)

    word 0  elem_rev     0x00 on v0x02; on v0x00 0x10 (M3100, M3000B,
                         RM520N-GL R01 firmware) or 0x30 (later firmware)
    word 1  timing word  -- F3-GROUNDED
              bits  0..4   timing_lo  raw (2 or 3)
              bits  5..9   slot       0..19, never above: the place in the
                                      10 ms frame in 0.5 ms units
              bits 10..19  sfn        0..1023
              bits 20..31  timing_hi  raw
    word 2  descriptor   bits 0..2 = S, bits 3..5 = G, rest raw
    v0x00 only:
    word 3  raw (0 or 1)
    then S single words, then G groups of 8 words

The element length is always ``4 * (4 + S + 8 * G)`` bytes on v0x02 and four
bytes more on v0x00 (all 8,124,479 corpus elements). The S and group words are
not grounded; ``words`` carries everything after the timing word, raw.

## Legacy header fields

``record_descriptor`` and ``trigger_config`` are the raw u32s at [4] and [8].
On v0x02 they are the container's TLV header and the first child's TLV
header; on v0x00 they are the two halves of ``timestamp``. ``num_triggers``
is ``(size - 16) // 8``, a size quotient and not a count. All three are kept
for compatibility; use ``num_elements``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from struct import unpack_from
from typing import Any

from diaggrok.parsers._nr5g_fw_tlv import FwTlvElement, body_overruns, walk_fw_tlv
from diaggrok.registry import register

_V00_HEADER_WORD = 0x00020000


# ── Ground-truth recipe — WiGLE-indirect (rat-context) ───────────────────────
# 0xB8C8 is a per-slot NR5G firmware log. It carries no cell identity; its SFN
# and slot place the neighbouring NR5G L1 records in frame time.
#
# Timing word, both versions: the firmware's own ``nrfw_iu_cfg.c`` print
# "cmd id = N, sfn = M, fr_unit_slotn = K" (plaintext 0x79) is matched by an
# element logged within 20 ms of it. fr_unit_slotn counts 120 kHz slots, so
# K = 4 * slot. Of every other ten-bit window of the first three element
# words, the best matches 264 of 1,500 prints (M3000B) and under a tenth of
# them on the other modems.
#
#   SFN     prints whose SFN equals that of an element logged within 20 ms,
#           of the prints with any element that close
#   null    the same count for SFN + 37
#   slot    of the SFN matches, prints whose slot is among those elements
#   early   the same count for the slot two before it. The logged run starts
#           at the printed slot, so a right bit position leaves this near zero.
#           (On the FX3100 it more often starts two slots after it: 643.)
#
#   ver    modem      print site          SFN          null  slot   early
#   v0x00  RM520N-GL  nrfw_iu_cfg.c:5846  4,786/4,954  0     4,656  16
#   v0x00  M3000B     nrfw_iu_cfg.c:5014  1,500/1,500  0     1,500  0
#   v0x00  FX3100     nrfw_iu_cfg.c:5846  652/662      0     325    14
#   v0x02  M2000      nrfw_iu_cfg.c:4425  438/502      0     378    4
#   v0x02  RM500Q-AE  nrfw_iu_cfg.c:4423  222/230      0     216    6
#
#   The same prints moved 3.7 s match no SFN (0 of 497; the M3000B logs
#   nothing that much later).
#   On MW513U and R562L5 the print comes 6 to 12 slots ahead of the logged
#   run, so it grades the SFN there (10/78 and 18/52, null 0) but not the slot.
#
# F3-VERDICT v0x00: GROUND. Framing and timing word (above).
# F3-VERDICT v0x02: GROUND. Framing and timing word (above).
# Other oracles:
#   * The element body (S single words, G groups of eight) is not grounded,
#     and F3 has not been searched for those words.
#   * ``trigger_config`` once looked signal-like against AT-side RSRP on a
#     v0x02 capture. On v0x02 it is the first child's TLV header (type, length,
#     tag), so it varies only with the first element's length.
#   * 0x60 events: none seen in the F3-bearing captures (earlier check). They
#     report state changes, not per-slot values.

@dataclass
class Diag0xB8C8:
    """NR5G firmware per-slot record, type 0x03 (0xB8C8)."""

    log_time: int
    version: int
    companion: int  # raw [2]: 0x00 on v0x02, 0x02 on v0x00
    record_descriptor: int
    trigger_config: int
    payload_size: int
    num_triggers: int
    timestamp: int | None = None  # v0x00: u64 [4:12], 19.2 MHz counter
    tiled: bool = False  # the TLV walk covered the payload exactly
    spill: bool = False  # 0xFD-led flat list instead of a 0xFC container
    num_elements: int = 0
    num_markers: int = 0
    elements: list[FwTlvElement] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "type": "Diag0xB8C8",
            "log_time": self.log_time,
            "version": self.version,
            "companion": self.companion,
            "record_descriptor": self.record_descriptor,
            "trigger_config": self.trigger_config,
            "payload_size": self.payload_size,
            "num_triggers": self.num_triggers,
            "tiled": self.tiled,
            "spill": self.spill,
            "num_elements": self.num_elements,
            "num_markers": self.num_markers,
            "elements": [
                {
                    "elem_type": e.elem_type,
                    "length": e.length,
                    "tag": e.tag,
                    "elem_rev": e.elem_rev,
                    "timing_word": e.timing_word,
                    "sfn": e.sfn,
                    "slot": e.slot,
                    "timing_lo": e.timing_lo,
                    "timing_hi": e.timing_hi,
                    "words": e.words,
                }
                for e in self.elements
            ],
        }
        if self.timestamp is not None:
            d["timestamp"] = self.timestamp
        return d


@register(
    0xB8C8,
    name="0xB8C8",
    description="NR5G firmware per-slot record (nested TLV, type 0x03 elements): F3-grounded SFN/slot per element; v=0x02 (SDX55 class), v=0x00 (SDX62 / SDX65 class, with a 19.2 MHz timestamp)",
    version=8,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "Both versions are one nested TLV after the record header (4 bytes on "
        "v0x02, 12 on v0x00, which adds a u64 19.2 MHz counter): a 0xFC "
        "container, or on rare multi-kilobyte records a 0xFD-led flat list, of "
        "type 0x03 elements and 0xFE markers (u32 type:8|length:12|tag:12, "
        "length incl. header, tag = the previous TLV's length in words). All "
        "5,010,096 corpus records tile (621 captures, 78 of them flat "
        "lists). Each element opens with a revision word and a timing word "
        "whose SFN and slot match the firmware's F3 print on RM520N-GL, M3000B "
        "and FX3100 (v0x00) and on M2000 and RM500Q-AE (v0x02). The element "
        "length follows from two counts in the next word; the body words are "
        "raw. A body that overruns the payload (truncated record) returns None "
        "(registry WARN), as does any v0x00 record that does not tile or lacks "
        "its header word; an untiled v0x02 body keeps the header-only decode "
        "with tiled=False. record_descriptor, trigger_config and num_triggers "
        "are kept for compatibility: they are TLV headers (v0x02), counter "
        "halves (v0x00) and a size quotient."
    ),
    source_url="",
    fields_identified=16,
    fields_parsed=16,
    issues=(),
    field_invariants={
        "version": {"enum": [0x00, 0x02]},
    },
    wigle_direct=False,
    wigle_roles=("rat-context",),
)
def parse_0xb8c8(log_time: int, data: bytes) -> Diag0xB8C8 | None:
    if len(data) < 16:
        return None
    version = data[0]
    if version not in (0x00, 0x02):
        return None
    start = 4 if version == 0x02 else 12
    # A body that declares more bytes than the record holds was cut short:
    # fail loud (registry WARN) on both versions.
    if body_overruns(data, start):
        return None
    walk = walk_fw_tlv(data, start)
    # A zero version byte is weak evidence on its own, so v0x00 must also
    # carry its full header word and tile. A v0x02 record that does not tile
    # keeps the header-only decode, with ``tiled`` False.
    if version == 0x00 and (
        walk is None or unpack_from("<I", data, 0)[0] != _V00_HEADER_WORD
    ):
        return None
    extra = len(data) - 16
    return Diag0xB8C8(
        log_time=log_time,
        version=version,
        companion=data[2],
        record_descriptor=unpack_from("<I", data, 4)[0],
        trigger_config=unpack_from("<I", data, 8)[0],
        payload_size=len(data),
        num_triggers=max(0, extra // 8) if extra > 0 else 0,
        timestamp=unpack_from("<Q", data, 4)[0] if version == 0x00 else None,
        tiled=walk is not None,
        spill=walk.spill if walk else False,
        num_elements=len(walk.elements) if walk else 0,
        num_markers=walk.num_markers if walk else 0,
        elements=walk.elements if walk else [],
    )
