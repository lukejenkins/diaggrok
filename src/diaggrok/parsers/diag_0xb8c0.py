"""NR5G L1 per-slot receive configuration (0xB8C0); nested TLV.

Working name "NR5G L1 Measurement Configuration" is historical. The record is
a list of per-slot elements, each stamped with an NR SFN and slot; the rare
type 0x03 element carries a PDSCH scrambling seed (RNTI + scrambling ID).

## Framing (all three versions)

    [0:4]   u32  header word: byte 0 = version, byte 2 = ``companion``
                 v0x08 (SDX55/SDX65)      0x00000008
                 v0x07 (SDX62/SDX65)      0x00020007
                 v0x00 (SDX62, TCL MW513U) 0x00030000
    [4:]    one or two 0xFC containers, back to back (or a spill, below)

v0x00 opens its container at [4], NOT at [12]: the 12-byte preamble that
0xB8C5 / 0xB8CB / 0xB8C8 / 0xB8C9 v0x00 records carry is absent here.

Every TLV opens with a u32 header (length INCLUDES the header):

    bits  0..7   type   0xFC container, 0xFE marker, else an element
    bits  8..19  length
    bits 20..31  tag    the length, in u32 words, of the TLV before this one
                        in its container; 1 on a container's first child
                        (the container header is one word); 0 on a container

The tag is a back-link on every child TLV, marker or element: a marker after
a 48 B element has tag 12, and so has an element that follows a 48 B element
with no marker between them. Checked on 755,098 TLVs in 55,473 records of 43
captures (ten device models, all three versions) with no exception. Every
0xFE marker there is a bare 4 B header, and every container tag is 0.

Markers are kept, in wire order, in ``containers``. They cannot be rebuilt
from the elements alone: a container closes with two markers on v0x00 and
v0x07, and with one (96,790 containers) or two (6,471) on v0x08. What a marker
delimits is not grounded.

The 16 B sentinel is one container holding two tag-1 markers. Corpus-wide
(279 captures) the walk covers the payload exactly on 13,956 / 13,956 v0x00,
89,185 / 89,185 v0x07 and 1,712,172 / 1,712,176 v0x08 records. The other four
are spill records.

Spill form (v0x08, 4,088 B): no container. One 0xFD TLV at [4] leads a flat
run of the same elements and markers that ends at the end of the payload with
a marker. All 4 such records found (RM500Q and R500L5, both SDX55) decode this
way. The lead is the cut-off tail of earlier data and is not decoded.
Each element has ``container`` -1, ``containers`` is empty, and ``spill_tlvs``
lists the TLV headers in wire order. The framing is shared with 0xB8C5, 0xB8C8,
0xB8C9 and 0xB8CB (see ``_nr5g_fw_tlv.py``).

## Element timing word (first u32 of every element) -- F3-GROUNDED

    bits  0..1   zero on every corpus element
    bits  2..6   slot  0..19, never above (30 kHz SCS)
    bits  7..16  sfn   0..1023
    bits 17..19  timing_hi  raw (2 or 3)
    bits 20..23  elem_rev   raw; one value per (version, element type),
                            except v0x08 type 0x02, which uses 3 and 4
    bits 24..31  seq        raw; on types 0x02/0x07/0x0A a mod-16 (v0x00)
                            counter that steps once per slot element

## Element types

    type  length           note
    0x01  40..136          raw; 44 on v0x00
    0x02  12               one per slot; the slot count of the record
    0x03  52               PDSCH: word 3 is the scrambling seed (below)
    0x04  28..88           raw; 28 on v0x00
    0x05  16               raw (not seen on v0x00)
    0x06  16               raw (not seen on v0x00)
    0x07  48               one per slot; 14-symbol masks (below)
    0x08  44               raw; accompanies 0x03
    0x09  52 (v0x08) / 132 raw; 0xAB fill or zero on v0x00
    0x0A  20               one per slot on v0x00 / v0x07; raw

Type 0x03, word index 3 (timing word = index 0) is the 3GPP TS 38.211
section 7.3.1.1 PDSCH scrambling seed ``n_RNTI * 2^15 + q * 2^14 + n_ID``,
exposed as ``rnti`` / ``codeword`` / ``n_id``. For a broadcast PDSCH
(SI-RNTI 0xFFFF, P-RNTI 0xFFFE) n_ID is the physical cell ID. For a
C-RNTI the network may configure another scrambling ID, so ``n_id`` is not
a PCI there. Bits 10..13 of the seed are zero and n_ID is at most 1007 on all
20,900 corpus elements. Bits 7..16 of word index 11 repeat n_ID on every
broadcast element (9,284 / 9,284) and seldom otherwise (637 / 11,616).

Type 0x07 on v0x00: words 2..10 are three 3-word groups of u16 halves
``(0, a, b, x, code, c)`` where a, b, c are 14-bit symbol masks. Only three
states occur in 132,243 groups: a=0 b=0x3FFF c=0; a=0x3FFF b=0x2666
c=0x1999 (b and c complementary); a=0x3FFF b=0 c=0. The roles of the masks
are not grounded, so the words stay raw.

## Legacy header fields

``record_descriptor`` / ``content_descriptor`` are the first container's TLV
header / length, ``meas_config_flags`` is the first child's TLV header and
``record_id`` is that child's first word. They are kept, raw, for
compatibility. ``num_cell_configs`` is body size // 40: it is NOT a cell
count. Use ``num_slots``.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from struct import unpack_from
from typing import Any

from diaggrok.parsers._nr5g_fw_tlv import TLV_SPILL, walk_fw_spill
from diaggrok.registry import register


TLV_CONTAINER = 0xFC
TLV_MARKER = 0xFE
ELEM_SLOT = 0x02
ELEM_PDSCH = 0x03
_PDSCH_LEN = 52
_V00_HEADER_WORD = 0x00030000


@dataclass
class B8c0Element:
    """One per-slot element of a 0xFC container or a spill list."""

    container: int  # index of the enclosing 0xFC container; -1 on a spill
    elem_type: int
    length: int
    tag: int
    timing_word: int
    sfn: int
    slot: int
    timing_hi: int
    elem_rev: int
    seq: int
    words: list[int]  # raw u32s after the timing word
    # type 0x03 only: the TS 38.211 7.3.1.1 PDSCH scrambling seed
    rnti: int | None = None
    codeword: int | None = None
    n_id: int | None = None  # equals the PCI for SI-/P-RNTI

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "container": self.container,
            "elem_type": self.elem_type,
            "length": self.length,
            "tag": self.tag,
            "timing_word": self.timing_word,
            "sfn": self.sfn,
            "slot": self.slot,
            "timing_hi": self.timing_hi,
            "elem_rev": self.elem_rev,
            "seq": self.seq,
            "words": self.words,
        }
        if self.rnti is not None:
            d.update(rnti=self.rnti, codeword=self.codeword, n_id=self.n_id)
        return d


@dataclass
class B8c0Marker:
    """A 0xFE marker TLV: a bare 4 B header on every corpus record."""

    container: int  # index of the enclosing 0xFC container; -1 on a spill
    length: int
    tag: int
    body: bytes = b""  # the bytes after the header; empty on the corpus
    elem_type: int = TLV_MARKER

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "elem_type": self.elem_type, "length": self.length, "tag": self.tag,
        }
        if self.body:
            d["body"] = self.body.hex()
        return d


@dataclass
class B8c0Container:
    """One 0xFC container: its header and its child TLVs in wire order."""

    length: int  # TLV length in bytes, the 4 B header included
    tag: int  # 0 on every corpus container
    tlvs: list[B8c0Element | B8c0Marker] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"length": self.length, "tag": self.tag,
                "tlvs": _tlv_headers(self.tlvs)}


def _tlv_headers(tlvs: list[B8c0Element | B8c0Marker]) -> list[dict[str, Any]]:
    # Headers only: the full decode of each element is in ``elements``, which
    # lists the same elements in the same order.
    return [
        t.to_dict() if isinstance(t, B8c0Marker)
        else {"elem_type": t.elem_type, "length": t.length, "tag": t.tag}
        for t in tlvs
    ]


def _decode_element(data: bytes, off: int, etype: int, length: int, tag: int,
                    container: int) -> B8c0Element:
    """Decode the element whose TLV header is at ``off``."""
    t, *words = unpack_from(f"<{length // 4 - 1}I", data, off + 4)
    el = B8c0Element(
        container=container, elem_type=etype, length=length, tag=tag,
        timing_word=t, sfn=(t >> 7) & 0x3FF, slot=(t >> 2) & 0x1F,
        timing_hi=(t >> 17) & 0x7, elem_rev=(t >> 20) & 0xF, seq=t >> 24,
        words=words,
    )
    if etype == ELEM_PDSCH and length == _PDSCH_LEN:
        seed = words[2]
        el.rnti = (seed >> 15) & 0xFFFF
        el.codeword = (seed >> 14) & 1
        el.n_id = seed & 0x3FF
    return el


def _walk_spill(data: bytes) -> tuple[int, list[B8c0Element | B8c0Marker]] | None:
    """(lead length, TLVs after the lead) of a complete 0xFD-led flat list."""
    walk = walk_fw_spill(data, 4)
    if walk is None:
        return None
    lead_len, frames = walk
    return lead_len, [
        B8c0Marker(container=-1, length=length, tag=tag) if etype == TLV_MARKER
        else _decode_element(data, off, etype, length, tag, -1)
        for off, etype, length, tag in frames
    ]


def _walk_containers(data: bytes) -> list[B8c0Container] | None:
    """Decode the container run at [4]; None unless the TLVs tile exactly."""
    containers: list[B8c0Container] = []
    off, size = 4, len(data)
    while off < size:
        if off + 4 > size:
            return None
        hdr = unpack_from("<I", data, off)[0]
        end = off + ((hdr >> 8) & 0xFFF)
        if hdr & 0xFF != TLV_CONTAINER or end < off + 4 or end > size:
            return None
        cont = B8c0Container(length=end - off, tag=hdr >> 20)
        index = len(containers)
        child = off + 4
        while child < end:
            if child + 4 > end:
                return None
            w = unpack_from("<I", data, child)[0]
            etype, length = w & 0xFF, (w >> 8) & 0xFFF
            if length < 4 or child + length > end:
                return None
            if etype == TLV_MARKER:
                cont.tlvs.append(B8c0Marker(
                    container=index, length=length, tag=w >> 20,
                    body=bytes(data[child + 4:child + length]),
                ))
            else:
                if length < 8 or length % 4:
                    return None
                cont.tlvs.append(_decode_element(
                    data, child, etype, length, w >> 20, index))
            child += length
        containers.append(cont)
        off = end
    return containers


@dataclass
class Diag0xB8C0:
    """NR5G L1 Measurement Configuration (0xB8C0)."""

    log_time: int
    version: int
    record_descriptor: int
    meas_config_flags: int
    payload_size: int
    num_cell_configs: int
    num_body_words: int = 0  # count of non-zero u32 words in body
    content_descriptor: int = 0  # u16 [5:7] — exact raw read (size-class tracker)
    record_id: int = 0  # u32 [12:16] — exact raw read (per-config id)
    companion: int = 0  # raw [2]: 0x00 v0x08, 0x02 v0x07, 0x03 v0x00
    tiled: bool = False  # the TLV walk covered the payload exactly
    num_containers: int = 0
    num_slots: int = 0  # type 0x02 elements, one per slot
    elements: list[B8c0Element] = field(default_factory=list)
    # every container with its TLVs in wire order, markers included
    containers: list[B8c0Container] = field(default_factory=list)
    spill: bool = False  # 0xFD-led flat list instead of 0xFC containers
    spill_lead_len: int | None = None  # bytes in the undecoded 0xFD lead
    # the TLVs after the lead in wire order, markers included
    spill_tlvs: list[B8c0Element | B8c0Marker] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "type": "Diag0xB8C0",
            "log_time": self.log_time,
            "version": self.version,
            "record_descriptor": self.record_descriptor,
            "meas_config_flags": self.meas_config_flags,
            "payload_size": self.payload_size,
            "num_cell_configs": self.num_cell_configs,
            "num_body_words": self.num_body_words,
            "content_descriptor": self.content_descriptor,
            "record_id": self.record_id,
            "companion": self.companion,
            "tiled": self.tiled,
            "num_containers": self.num_containers,
            "num_slots": self.num_slots,
            "elements": [e.to_dict() for e in self.elements],
            "containers": [c.to_dict() for c in self.containers],
        }
        if self.spill:
            d.update(spill=True, spill_lead_len=self.spill_lead_len,
                     spill_tlvs=_tlv_headers(self.spill_tlvs))
        return d


# ── Ground-truth recipe — WiGLE-indirect (rat-context) ───────────────────────
# 0xB8C0 is the NR5G L1 Measurement Configuration — the active measurement set
# (which NR cells/beams L1 is told to measure). WiGLE-indirect (rat-context):
# it bounds the NR neighbour set whose per-cell measurements (0xB8C8 trigger /
# 0xB8C9 results) feed WiGLE observations.
#
# Timing word, all versions: the firmware's own ``nrfw_iu_cfg.c`` print
# "cmd id = N, sfn = M, fr_unit_slotn = K" (plaintext 0x79) is matched by an
# element logged within 20 ms of it. fr_unit_slotn counts 120 kHz slots, so
# K = 4 * slot. A sweep of all 23 ten-bit windows finds no other position.
#
#   version / modem       site    sfn exact   null (sfn+37)   slot, given sfn
#   v0x00  MW513U         :5377   140/140     0/140           140/140
#   v0x08  RXM-G1         :4423   352/352     0/352           352/352
#   v0x07  RM520N-GL (a)  :5014   230/232     0/232           228/230
#   v0x07  RM520N-GL (b)  :5014   242/242     0/242           242/242
#
# F3-VERDICT v0x00: GROUND. Framing, timing word (above) and the type 0x03
#   scrambling seed. Seed n_ID equals the cell ID of an NR RRC record (0xB821 /
#   0xB822) logged within 60 ms on 502/503 elements (null, the cell ID of an
#   unrelated RRC record: 51/503); no other window of the element does. RNTI is
#   0xFFFF (SI-RNTI) on all 515.
# F3-VERDICT v0x07: GROUND. Same framing and timing word.
# F3-VERDICT v0x08: GROUND. Same framing and timing word.
#   On v0x07 / v0x08 the seed also equals the RRC cell ID (15/15 and 124/124),
#   but those captures sat on one cell, so that join alone proves little.
# Other oracles (v0x00):
#   * A second F3 site agrees on the SFN: ``nrfw_rx_iu_tasks.c:1943``
#     "sysframe = N" equals bits 7..16 on 235 of 727 nearest prints, against
#     0 for the shifted null.
#   * F3 names none of the remaining words of types 0x01 / 0x03 / 0x04 / 0x08:
#     every 6..16-bit slice of them was joined to every printed value within
#     20 ms, and only chance-level hits on unrelated RF driver prints came
#     back. 91 records, one capture. No file prints near every record.
#   * 0x60 events: present, no label. n_ID in a payload within 60 ms 14 times
#     (null 8), SFN within 20 ms 20 times of 5,205 (null 6).
#   * Black-box oracles do not process this code.

@register(
    0xB8C0,
    name="0xB8C0",
    description="NR5G L1 per-slot receive configuration (nested TLV): F3-grounded SFN/slot per element, PDSCH RNTI + scrambling ID; v=0x08 (SDX55/SDX65), v=0x07 + v=0x00 (SDX62)",
    version=10,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "All three versions are a run of 0xFC containers from [4] holding "
        "typed TLV elements (u32 type:8|length:12|tag:12, length incl. "
        "header); they tile 1,815,313 of 1,815,317 corpus records exactly, and "
        "the other four are 0xFD-led flat lists of the same elements. "
        "A TLV's tag is the length in u32 words of the TLV before it "
        "(755,098 of 755,098 checked); the 0xFE markers are kept in wire "
        "order. "
        "Each element opens with a timing word whose SFN and slot match the "
        "firmware's F3 print on MW513U (v0x00), RM520N-GL (v0x07) and RXM-G1 "
        "(v0x08). Type 0x03 carries the TS 38.211 PDSCH scrambling seed: RNTI "
        "plus scrambling ID, which is the cell ID for SI-/P-RNTI (502/503 "
        "against RRC records on v0x00). A container whose length overruns the "
        "payload (truncated record) returns None (registry WARN), as does any "
        "v0x00 record that does not tile; an untiled v0x07/v0x08 body keeps "
        "the header-only decode with tiled=False. The other element words are "
        "raw. num_cell_configs is a size quotient, not a cell count."
    ),
    source_url="",
    fields_identified=22,
    fields_parsed=22,
    issues=(),
    primary_issue=None,
    field_invariants={
        "version": {"enum": [0x00, 0x07, 0x08]},
    },
    wigle_direct=False,
    wigle_roles=("rat-context",),
    # Ground-truth recipe: WiGLE-indirect rat-context validation for v0x07
    # (RM520N-GL SDX62). Offline recipe; not hardware-run.
)
def parse_0xb8c0(log_time: int, data: bytes) -> Diag0xB8C0 | None:
    if len(data) < 16:
        return None
    version = data[0]
    if version not in (0x00, 0x07, 0x08):
        return None
    walked = _walk_containers(data)
    # A zero version byte is weak evidence on its own, so v0x00 must also carry
    # its full header word and tile. v0x07 / v0x08 records that do not tile
    # keep the header-only decode, with ``tiled`` False.
    if version == 0x00 and (
        walked is None or unpack_from("<I", data, 0)[0] != _V00_HEADER_WORD
    ):
        return None
    containers = walked or []
    # Only v0x08 has ever shown the 0xFD-led form.
    spill = _walk_spill(data) if version == 0x08 and data[4] == TLV_SPILL else None
    spill_lead_len, spill_tlvs = spill or (None, [])
    tlvs = spill_tlvs or [t for c in containers for t in c.tlvs]
    elements = [t for t in tlvs if isinstance(t, B8c0Element)]
    # A 0xFC container that declares more bytes than the record holds means the
    # record was truncated: fail loud (registry WARN) on every version.
    off = 4
    while off + 4 <= len(data) and data[off] == 0xFC:
        clen = (unpack_from("<I", data, off)[0] >> 8) & 0xFFF
        if clen < 4:
            break
        if off + clen > len(data):
            return None
        off += clen
    record_descriptor = unpack_from("<I", data, 4)[0]
    meas_config_flags = unpack_from("<I", data, 8)[0]
    content_descriptor = unpack_from("<H", data, 5)[0]  # exact raw [5:7]
    record_id = unpack_from("<I", data, 12)[0]  # exact raw [12:16]

    # Body size // 40, kept for compatibility: not a cell count.
    extra = len(data) - 16
    num_cell_configs = max(0, extra // 40) if extra > 0 else 0

    # Count non-zero u32 words in the body for data richness signal
    num_body_words = 0
    for off in range(16, len(data) - 3, 4):
        if unpack_from("<I", data, off)[0] != 0:
            num_body_words += 1

    return Diag0xB8C0(
        log_time=log_time,
        version=version,
        record_descriptor=record_descriptor,
        meas_config_flags=meas_config_flags,
        payload_size=len(data),
        num_cell_configs=num_cell_configs,
        num_body_words=num_body_words,
        content_descriptor=content_descriptor,
        record_id=record_id,
        companion=data[2],
        tiled=walked is not None or spill is not None,
        num_containers=len(containers),
        num_slots=sum(e.elem_type == ELEM_SLOT for e in elements),
        elements=elements,
        containers=containers,
        spill=spill is not None,
        spill_lead_len=spill_lead_len,
        spill_tlvs=spill_tlvs,
    )
