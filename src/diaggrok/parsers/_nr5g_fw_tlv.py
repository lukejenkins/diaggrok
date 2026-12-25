# diaggrok-provenance: re
"""Shared TLV walk for the NR5G firmware per-slot logs.

0xB8C5, 0xB8C8, 0xB8C9 and 0xB8CB carry the same framing after their record
header (4 bytes on v0x02, 12 bytes on v0x00). 0xB8C0 shares the framing but
not the element head below, so it uses only ``walk_fw_spill``.

Every TLV opens with a u32 header whose length INCLUDES the header:

    bits  0..7   type    0xFC container, 0xFD spill lead, 0xFE marker,
                         else an element
    bits  8..19  length  bytes, a multiple of 4
    bits 20..31  tag     the PREVIOUS TLV's length in u32 words: 1 after the
                         container header or a marker, else the previous
                         sibling's length / 4. A back-link, so the list can
                         be checked in both directions.

Two record shapes occur:

    container   one 0xFC TLV whose length reaches the end of the payload,
                holding elements and markers. The 16 B / 24 B idle record is
                a container holding two tag-1 markers.
    spill       no container: a flat run of TLVs to the end of the payload,
                led by one 0xFD TLV and closed by a marker. These are the
                rare multi-kilobyte records (the 12-bit length cannot
                describe a container that large). The 0xFD TLV is the cut-off
                tail of an element and is not decoded.

Every element body (0xB8C0 excepted) opens with the same two words:

    word 0       elem_rev     raw; one value per firmware layout revision
    word 1       timing word
                   bits  0..4   timing_lo   raw (2 or 3)
                   bits  5..9   slot        0..19, never above: the place in
                                            the 10 ms frame in 0.5 ms units
                   bits 10..19  sfn         0..1023
                   bits 20..31  timing_hi   raw

``slot`` and ``sfn`` match the firmware's own "sfn = M, fr_unit_slotn = K"
print (K counts 120 kHz slots, so K = 4 * slot) on 0xB8C8 and 0xB8C9. The unit is the
slot of a 30 kHz carrier; the count advances 2,000 times a second.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from struct import unpack_from
from typing import NamedTuple

TLV_CONTAINER = 0xFC
TLV_SPILL = 0xFD
TLV_MARKER = 0xFE
_MIN_ELEMENT_LEN = 12  # TLV header + elem_rev + timing word


class FwTlvFrame(NamedTuple):
    """The header of one child TLV."""

    offset: int  # payload offset of the TLV header
    tlv_type: int
    length: int
    tag: int


@dataclass
class FwTlvElement:
    """One typed element: the common two-word head plus its raw words."""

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
    offset: int = 0  # payload offset of the TLV header


@dataclass
class FwTlvWalk:
    """Result of a walk that covered the payload exactly."""

    spill: bool  # True: 0xFD-led flat list, False: one 0xFC container
    num_markers: int = 0
    elements: list[FwTlvElement] = field(default_factory=list)
    # every child in wire order, markers included
    tlvs: list[FwTlvFrame] = field(default_factory=list)
    lead_len: int | None = None  # length of the 0xFD lead; None on a container


def _walk_frames(data: bytes, off: int, prev_words: int) -> list[FwTlvFrame] | None:
    """Headers of the TLVs from ``off``; None unless they tile the payload."""
    frames: list[FwTlvFrame] = []
    end = len(data)
    while off < end:
        if off + 4 > end:
            return None
        hdr = unpack_from("<I", data, off)[0]
        etype, length, tag = hdr & 0xFF, (hdr >> 8) & 0xFFF, hdr >> 20
        if length < 4 or length % 4 or off + length > end or tag != prev_words:
            return None
        if length != 4 if etype == TLV_MARKER else length < _MIN_ELEMENT_LEN:
            return None
        frames.append(FwTlvFrame(off, etype, length, tag))
        prev_words = length // 4
        off += length
    return frames


def walk_fw_spill(data: bytes, start: int) -> tuple[int, list[FwTlvFrame]] | None:
    """Walk a 0xFD-led flat list: (lead length, the TLVs after the lead).

    Framing only: element bodies are left to the caller. None unless the list
    tiles the payload and closes with a marker. A spill has no outer length, so
    the closing marker is the only sign that the list is complete.
    """
    if start + 4 > len(data):
        return None
    hdr = unpack_from("<I", data, start)[0]
    length = (hdr >> 8) & 0xFFF
    if hdr & 0xFF != TLV_SPILL or length < 4 or length % 4 or start + length > len(data):
        return None
    frames = _walk_frames(data, start + length, length // 4)
    if not frames or frames[-1].tlv_type != TLV_MARKER:
        return None
    return length, frames


def _element(data: bytes, frame: FwTlvFrame) -> FwTlvElement:
    off, etype, length, tag = frame
    rev, timing, *words = unpack_from(f"<{length // 4 - 1}I", data, off + 4)
    return FwTlvElement(
        elem_type=etype, length=length, tag=tag, elem_rev=rev,
        timing_word=timing, sfn=(timing >> 10) & 0x3FF,
        slot=(timing >> 5) & 0x1F, timing_lo=timing & 0x1F,
        timing_hi=timing >> 20, words=words, offset=off,
    )


def walk_fw_tlv(data: bytes, start: int) -> FwTlvWalk | None:
    """Walk the TLV body at ``start``; None unless it tiles the payload.

    Accepts one 0xFC container that ends exactly at the end of ``data``, or a
    0xFD-led flat list that does. Every tag must be the previous TLV's length
    in words.
    """
    if start + 4 > len(data):
        return None
    hdr = unpack_from("<I", data, start)[0]
    lead_len = None
    if hdr & 0xFF == TLV_CONTAINER:
        if hdr >> 20 or start + ((hdr >> 8) & 0xFFF) != len(data):
            return None
        frames = _walk_frames(data, start + 4, 1)
        if frames is None:
            return None
    else:
        spill = walk_fw_spill(data, start)
        if spill is None:
            return None
        lead_len, frames = spill
    elements = [_element(data, f) for f in frames if f.tlv_type != TLV_MARKER]
    return FwTlvWalk(
        spill=lead_len is not None, num_markers=len(frames) - len(elements),
        elements=elements, tlvs=frames, lead_len=lead_len,
    )


def body_overruns(data: bytes, start: int) -> bool:
    """True when the TLV body at ``start`` declares more bytes than exist.

    A 0xFC container longer than the rest of the payload, or a 0xFD-led list
    that runs out of bytes before its closing marker, means the record was cut
    short.
    """
    if start + 4 > len(data):
        return False
    hdr = unpack_from("<I", data, start)[0]
    lead, length = hdr & 0xFF, (hdr >> 8) & 0xFFF
    if lead == TLV_CONTAINER:
        return start + length > len(data)
    if lead != TLV_SPILL:
        return False
    off, last = start, lead
    while off + 4 <= len(data):
        hdr = unpack_from("<I", data, off)[0]
        length = (hdr >> 8) & 0xFFF
        if length < 4:
            return False  # not a TLV list at all: unknown, not cut short
        if off + length > len(data):
            return True
        last = hdr & 0xFF
        off += length
    return off != len(data) or last != TLV_MARKER
