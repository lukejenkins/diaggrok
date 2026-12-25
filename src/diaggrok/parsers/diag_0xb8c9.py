"""NR5G firmware per-slot receive-chain record (0xB8C9); nested TLV.

Working name "NR5G L1 Measurement Results" is historical. The record is a
list of type 0x04 elements, one per 0.5 ms slot, each stamped with an SFN and
slot and holding one block per active receive chain. The block carries that
chain's RSSI; the rest of the block is raw.

## Framing

    [0:4]   u32  header word: byte 0 = version, byte 2 = ``companion``
                 v0x02 (SDX55 class)          0x00000002
                 v0x00 (SDX62 / SDX65 class)  0x00020000
                 v0x00 (Foxconn T99W640)      0x00030000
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
24 B on v0x00). Corpus-wide (655 captures) all 10,890,944 records tile:
10,890,852 containers and 92 spills.

## Element (type 0x04)

    word 0  elem_rev     raw; names the block layout (table below)
    word 1  timing word  -- F3-GROUNDED
              bits  0..4   timing_lo  raw (2 or 3)
              bits  5..9   slot       0..19, never above: the place in the
                                      10 ms frame in 0.5 ms units
              bits 10..19  sfn        0..1023
              bits 20..31  timing_hi  raw
    word 2  bits 28..31  chain_mask: one block follows per set bit
            bits  0..27  raw
    then one block per chain, 7 or 8 words each

    elem_rev  block words  seen on
    0x04      7            v0x02: RM500Q-AE, R500L5, M2000, FX2000, LV55,
                           SIM8202G-M2, EM9190, RXM-G1, T99W175
    0x20      7            v0x00: M3100, M3000B, RM520N-GL (R01 firmware)
    0x30      8            v0x00: MW513U
    0x50      8            v0x00: RM520N-GL (R03 firmware), FX3100, EM9291,
                           T99W373, CFW-3212
    0x60      8            v0x00: R562L5
    0x70      8            v0x00, header word 0x00030000: T99W640

Block word 1, bits 8..23, is the chain's RSSI as a signed Q7 value
(dBm * 128) -- F3-GROUNDED against the firmware's RSSI print on element
revisions 0x04 to 0x60. The T99W640 (0x70) prints no RSSI, so the position is
carried over there, not joined. ``rssi_q7`` is the raw value and ``rssi_dbm``
the same in dBm. The blocks are listed in wire order: the first is the
firmware's chain 0 and the second its chain 1 on masks 0x3 and 0xF. Which
chain the blocks of mask 0x9, or the third and fourth of mask 0xF, stand for
is not grounded. The other block words are raw.

## Legacy header fields

``record_descriptor`` and ``meas_config`` are the raw u32s at [4] and [8]. On
v0x02 they are the container's TLV header and the first child's TLV header;
on v0x00 they are the two halves of ``timestamp``. ``num_cells`` is the low
nibble of [12] (a TLV type byte on v0x00, so always 12 or 13 there), and
``entries`` are format-blind 12-byte strides from [16]. All are kept for
compatibility; use ``num_elements`` and ``elements``.

Log name: LOG_NR5G_LL1_FW_RX_CONTROL_AGC
Also known as: NR5G LL1 FW RX Control AGC
"""
from __future__ import annotations

from dataclasses import dataclass, field
from struct import unpack_from
from typing import Any

from diaggrok.parsers._nr5g_fw_tlv import body_overruns, walk_fw_tlv
from diaggrok.registry import register

ELEM_RX_AGC = 0x04
_V00_HEADER_WORDS = (0x00020000, 0x00030000)
_BLOCK_WORDS = (7, 8)


# ── Ground-truth recipe — WiGLE-indirect (rat-context) ───────────────────────
# 0xB8C9 is a per-slot NR5G firmware log of the receive chains. It carries no
# cell identity; its SFN and slot place the neighbouring NR5G L1 records in
# frame time, and its per-chain RSSI is the firmware's own receive-level
# figure, not an RSRP.
#
# Timing word, every header form: the firmware's own ``nrfw_iu_cfg.c`` print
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
#           at or one before the printed slot, so a right bit position leaves
#           this low.
#
#   header word  modem      print site          SFN          null  slot   early
#   0x00020000   RM520N-GL  nrfw_iu_cfg.c:5846  5,036/5,112  0     4,700  70
#   0x00020000   M3000B     nrfw_iu_cfg.c:5014  1,500/1,500  0     1,500  0
#   0x00020000   FX3100     nrfw_iu_cfg.c:5846  656/672      0     650    58
#   0x00020000   MW513U     nrfw_iu_cfg.c:5377  578/886      0     -      -
#   0x00020000   R562L5     nrfw_iu_cfg.c:5970  222/366      0     -      -
#   0x00030000   T99W640    coex_algos.c:1813   32/32        0     -      -
#   0x00000002   M2000      nrfw_iu_cfg.c:4425  452/508      0     398    98
#   0x00000002   RM500Q-AE  nrfw_iu_cfg.c:4423  224/232      0     216    6
#
#   The same prints moved 3.7 s match no SFN (0 of 1,811; the M3000B logs
#   nothing that much later).
#   On MW513U and R562L5 the print comes 6 to 12 slots ahead of the logged
#   run, so it grades the SFN but not the slot. The T99W640 print is another
#   site ("NR5G page status ... slot: K, sfn: M"); its records log every slot
#   of the frame around it, so it cannot grade the slot either.
#
# Per-chain RSSI: the firmware's ``nrfw_rx_iu_tasks.c`` print
# "RX_IU_RSSI_UPDATE payload: rssi_0 q7 A rssi_1 q7 B" is matched by bits
# 8..23 of word 1 of the first and second block of an element logged within
# 20 ms of it.
#
#   close   prints whose value is within 1/8 dB (16 counts) of the block's
#           value, chain 0 / chain 1. The print and the log sample one running
#           filter a few ms apart, so most are close and few are equal.
#   moved   the same prints moved 3.7 s: how many are still within 3 dB,
#           chain 0 / chain 1 ("-" where no element is logged that much later)
#
#   elem_rev  blocks  modem      prints  close      moved
#   0x04      7 w     M2000      791     791 / 791  178 / 174 of 235
#   0x04      7 w     RM500Q-AE  163     163 / 163  0 / 0 of 7
#   0x20      7 w     M3000B     188     188 / 188  -
#   0x30      8 w     MW513U     61      61 / 61    0 / 0 of 61
#   0x50      8 w     RM520N-GL  476     476 / 476  1 / 0 of 12
#   0x50      8 w     FX3100     257     257 / 255  98 / 67 of 117
#   0x60      8 w     R562L5     214     214 / 214  0 / 0 of 214
#
#   2,150 prints on seven modems, none more than 0.5 dB off. The moved null is
#   decisive where the level changed (MW513U, R562L5, RM500Q-AE, RM520N-GL)
#   and weak on the two stationary captures. Print site: nrfw_rx_iu_tasks.c
#   "RX_IU_RSSI_UPDATE payload". Its gain_0 / gain_1 values were 0 on every
#   print, so they ground nothing. The T99W640 (elem_rev 0x70) prints no RSSI:
#   the field is read at the same position there, and all 766,718 of its
#   values lie between -100 and -40 dBm, but that is not an F3 join.
#
# F3-VERDICT v0x00: GROUND. Framing, timing word and per-chain RSSI (above).
# F3-VERDICT v0x02: GROUND. Framing, timing word and per-chain RSSI (above).
# Other oracles:
#   * The log-code index name for this code is an RX AGC control log, which
#     agrees with a per-chain receive level.
#   * F3 "RX_IU_FREQ_UPDATE ... freq_err = N" equals no 32-bit window of an
#     element logged within 20 ms (491 prints, RM520N-GL), so no frequency
#     error field is identified.
#   * ``num_cells`` reads the low nibble of [12]. On v0x00 that byte is the
#     container type 0xFC, which is why it reads 12 there (13 on a spill);
#     ``meas_config`` on v0x00 is the upper half of ``timestamp``.
#   * Black-box decoders: no decode. 0x60 events: none seen in the F3-bearing
#     captures (both earlier checks).

@dataclass
class Nr5gL1MeasResultEntry:
    """Legacy format-blind u32 triplet read from [16:] (kept for compatibility)."""

    cell_word: int
    meas_a: int
    meas_b: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "cell_word": self.cell_word,
            "meas_a": self.meas_a,
            "meas_b": self.meas_b,
        }


@dataclass
class B8c9ChainBlock:
    """One receive chain's block of a type 0x04 element."""

    rssi_q7: int  # s16, dBm * 128: word 1 bits 8..23
    words: list[int]  # the block's 7 or 8 raw u32s

    @property
    def rssi_dbm(self) -> float:
        return self.rssi_q7 / 128.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "rssi_q7": self.rssi_q7,
            "rssi_dbm": round(self.rssi_dbm, 3),
            "words": self.words,
        }


@dataclass
class B8c9Element:
    """One per-slot element of the TLV body."""

    elem_type: int
    length: int
    tag: int
    elem_rev: int
    timing_word: int
    sfn: int
    slot: int
    timing_lo: int
    timing_hi: int
    words: list[int]  # raw u32s after the timing word
    chain_mask: int | None = None  # type 0x04: word 2 bits 28..31
    blocks: list[B8c9ChainBlock] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "elem_type": self.elem_type,
            "length": self.length,
            "tag": self.tag,
            "elem_rev": self.elem_rev,
            "timing_word": self.timing_word,
            "sfn": self.sfn,
            "slot": self.slot,
            "timing_lo": self.timing_lo,
            "timing_hi": self.timing_hi,
            "words": self.words,
        }
        if self.chain_mask is not None:
            d["chain_mask"] = self.chain_mask
            d["blocks"] = [b.to_dict() for b in self.blocks]
        return d


def _chain_blocks(words: list[int]) -> tuple[int, list[B8c9ChainBlock]] | None:
    """Split a type 0x04 element's words into one block per set mask bit."""
    if not words:
        return None
    mask = words[0] >> 28
    count = mask.bit_count()
    body = len(words) - 1
    if not count or body % count or body // count not in _BLOCK_WORDS:
        return None
    size = body // count
    blocks = []
    for i in range(count):
        block = words[1 + i * size:1 + (i + 1) * size]
        raw = (block[1] >> 8) & 0xFFFF
        blocks.append(B8c9ChainBlock(
            rssi_q7=raw - 0x10000 if raw & 0x8000 else raw, words=block,
        ))
    return mask, blocks


@dataclass
class Diag0xB8C9:
    """NR5G firmware per-slot receive-chain record (0xB8C9)."""

    log_time: int
    version: int
    companion: int  # raw [2]: 0x00 on v0x02; 0x02 or 0x03 on v0x00
    record_descriptor: int
    meas_config: int
    num_cells: int
    payload_size: int
    entries: list[Nr5gL1MeasResultEntry] = field(default_factory=list)
    timestamp: int | None = None  # v0x00: u64 [4:12], 19.2 MHz counter
    tiled: bool = False  # the TLV walk covered the payload exactly
    spill: bool = False  # 0xFD-led flat list instead of a 0xFC container
    num_elements: int = 0
    num_markers: int = 0
    elements: list[B8c9Element] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "type": "Diag0xB8C9",
            "log_time": self.log_time,
            "version": self.version,
            "companion": self.companion,
            "record_descriptor": self.record_descriptor,
            "meas_config": self.meas_config,
            "num_cells": self.num_cells,
            "payload_size": self.payload_size,
            "tiled": self.tiled,
            "spill": self.spill,
            "num_elements": self.num_elements,
            "num_markers": self.num_markers,
            "elements": [e.to_dict() for e in self.elements],
        }
        if self.timestamp is not None:
            d["timestamp"] = self.timestamp
        if self.entries:
            d["entries"] = [e.to_dict() for e in self.entries[:8]]
        return d


@register(
    0xB8C9,
    name="0xB8C9",
    description="NR5G firmware per-slot receive-chain record (nested TLV, type 0x04 elements): F3-grounded SFN/slot per element and RSSI per chain; v=0x02 (SDX55 class), v=0x00 (SDX62 / SDX65 class and T99W640, with a 19.2 MHz timestamp)",
    version=9,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "Both versions are one nested TLV after the record header (4 bytes on "
        "v0x02, 12 on v0x00, which adds a u64 19.2 MHz counter): a 0xFC "
        "container, or on rare multi-kilobyte records a 0xFD-led flat list, of "
        "type 0x04 elements and 0xFE markers (u32 type:8|length:12|tag:12, "
        "length incl. header, tag = the previous TLV's length in words). All "
        "10,890,944 corpus records tile (655 captures, 92 of them flat "
        "lists). Each element opens with a revision word and a timing word "
        "whose SFN matches the firmware's F3 print on eight modems across the "
        "three header words, and whose slot matches on five. A 4-bit mask then "
        "gives the number of 7- or 8-word blocks, one per receive chain; bits "
        "8..23 of block word 1 are that chain's RSSI in Q7 dBm, within 1/8 dB "
        "of the firmware's RSSI print on 2,150 (chain 0) and 2,148 (chain 1) "
        "of 2,150 prints (seven modems, five element revisions; not printed "
        "on T99W640). The other block "
        "words are raw. A body that overruns the payload (truncated record) "
        "returns None (registry WARN), as does any v0x00 record that does not "
        "tile or lacks its header word; an untiled v0x02 body keeps the "
        "header-only decode with tiled=False. record_descriptor, meas_config, "
        "num_cells and entries are kept for compatibility: they are TLV "
        "headers or counter halves, a type-byte nibble, and format-blind "
        "12-byte strides."
    ),
    source_url="",
    fields_identified=19,
    fields_parsed=19,
    issues=(),
    field_invariants={
        "version": {"enum": [0x00, 0x02]},
    },
    wigle_direct=False,
    wigle_roles=("rat-context",),
)
def parse_0xb8c9(log_time: int, data: bytes) -> Diag0xB8C9 | None:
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
    # carry one of its two header words and tile. A v0x02 record that does
    # not tile keeps the header-only decode, with ``tiled`` False.
    if version == 0x00 and (
        walk is None or unpack_from("<I", data, 0)[0] not in _V00_HEADER_WORDS
    ):
        return None

    elements: list[B8c9Element] = []
    for e in walk.elements if walk else ():
        el = B8c9Element(
            elem_type=e.elem_type, length=e.length, tag=e.tag,
            elem_rev=e.elem_rev, timing_word=e.timing_word, sfn=e.sfn,
            slot=e.slot, timing_lo=e.timing_lo, timing_hi=e.timing_hi,
            words=e.words,
        )
        split = _chain_blocks(e.words) if e.elem_type == ELEM_RX_AGC else None
        if split:
            el.chain_mask, el.blocks = split
        elements.append(el)

    # Legacy fields, kept for compatibility. ``num_cells`` reads the low
    # nibble of a TLV type byte and ``entries`` are 12-byte strides from [16]
    # that ignore the TLV framing: neither is a decode.
    extra = len(data) - 16
    num_cells = data[12] & 0x0F
    if num_cells == 0 and extra > 0:
        num_cells = max(1, extra // 36)
    entries: list[Nr5gL1MeasResultEntry] = []
    off = 16
    while off + 12 <= len(data):
        cell_word, meas_a, meas_b = unpack_from("<III", data, off)
        if cell_word or meas_a or meas_b:
            entries.append(Nr5gL1MeasResultEntry(cell_word, meas_a, meas_b))
        off += 12

    return Diag0xB8C9(
        log_time=log_time,
        version=version,
        companion=data[2],
        record_descriptor=unpack_from("<I", data, 4)[0],
        meas_config=unpack_from("<I", data, 8)[0],
        num_cells=num_cells,
        payload_size=len(data),
        entries=entries,
        timestamp=unpack_from("<Q", data, 4)[0] if version == 0x00 else None,
        tiled=walk is not None,
        spill=walk.spill if walk else False,
        num_elements=len(elements),
        num_markers=walk.num_markers if walk else 0,
        elements=elements,
    )
