"""NR5G downlink receive configuration parser (0xB8FF).

Each record gives the NR receive setup at one moment: the cell (PCI), the time
(SFN / subframe), the scrambling sequence in use and, on all but the 2944 B
format, the tuned carrier. The older name "beam measurement" stuck
from the first capture; no measurement has been found in the record.

The header is ``u16 minor, u16 major``. ``version`` is the minor (byte 0) and
``byte_2`` the low byte of the major. Five (minor, major, size) formats are
decoded, all built on the same receive struct:

    | minor | major | size   | records | silicon                             | struct at |
    |-------|-------|--------|---------|-------------------------------------|-----------|
    | 0x01  | 0     | 2944 B | 136,851 | SDX55: RM500Q-AE, RXM-G1, SIM8202G, | 368 x n   |
    |       |       |        |         | M2000, FX2000, LV55                 |           |
    | 0x01  | 2     | 420 B  | 74,578  | SDX55: EM9190, FT980m, R500L5       | +8        |
    | 0x01  | 3     | 480 B  | 8,672   | SDX62 RM520N-GL, M3000B; SDX65      | +8        |
    |       |       |        |         | M3100                               |           |
    | 0x01  | 3     | 948 B  | 1       | SDX62 RM520N-GL (see below)         | +8        |
    | 0x08  | 3     | 1000 B | 3,079   | SDX62: MW513U                       | +528      |

Any other combination returns None, so a new format is reported by the
dispatch warning instead of being read with the wrong offsets. The v0x08
record is the 480 B one with 520 bytes inserted after the header.

The 948 B form (``compact_948_r3``) rests on **one record**: the first 0xB8FF
record of one RM520N-GL capture, where the 366 after it are 480 B. Its first
480 bytes are a 480 B record and are decoded as one. They give the same cell,
scrambling state and carrier as the records that follow, and 11 of the 480
bytes differ from the next record, where neighbouring 480 B records differ in
3 to 9. Every byte that is constant on the 480 B format has its usual value
except byte 10, which is 3 here and 1 on all 83,250 records of the 420 / 480 B
formats. The configuration time is in the record's own frame, two subframes
before the record. The 468 bytes after offset 480 are returned raw as
``extension_raw`` and nothing in them is named. A 480 B record is 12 bytes
plus 468, so the extension has the size of a second receive struct counted
from its configuration-time word, and read that way its PCI slot, scrambling
state and carrier slot hold a second cell on another carrier. That reading is
untested: no firmware message in the capture mentions a second carrier, and
one record cannot confirm a layout.

Header (all formats):
    [0:2]   u16  minor version
    [2:4]   u16  major version
    [4:8]   u32  time: bits 0-9 SFN, bits 10-13 subframe. In the 2944 B
                 format bits 14+ are the block index; elsewhere they are raw.
    [8]     u8   config_mask (420 / 480 B)
    [8:12]  u32  event_mask (v0x08)
    [12:16] u32  config_mask (v0x08)

Receive struct, relative to its base:
    [4:8]     u32  time the receive configuration was last applied: bits 4-13
                   SFN, bits 16-20 time in the frame in 0.5 ms units (420 /
                   480 / 1000 B, so u32@12 or u32@532; on 2944 B these bytes
                   are the block's own time word)
    [56:58]   u16  PCI
    [58:60]   u16  word_58, raw
    [62]      u8   bandwidth index of the cell (420 / 480 / 1000 B)
    [64:68]   u32  meas_word, raw
    [100:104] u32  scrambling state (repeated at +112)
    [104:108] u32  word_104, raw
    [116:120] u32  word_116, raw
    [180]     u8   raw
    [181]     u8   bandwidth index of the tuned carrier (420 / 480 / 1000 B)
    [184:188] u32  centre frequency of the tuned carrier, kHz (420 / 480 /
                   1000 B; 0 = none)

Grounding of the fields shared by the formats:

- **Scrambling state.** +100 is the x2 register of the 3GPP TS 38.211
  section 5.2.1 Gold sequence after its Nc = 1600 warm-up. Running the
  register backwards gives ``scrambling_c_init``, which equals the PCI in
  3,078 of 3,079 v0x08 records (16 cells). It is a second, independent copy
  of the PCI: when the two differ the record was taken during a cell switch.
  The same holds on 15 v0x01 captures from 10 modem models.
- **Centre frequency and bandwidth index.** The RF driver's own print,
  ``rf_nr5g_cfg_cc.c:252`` ``c_khz %d bw %d scs %d``, carries the same pair on
  all 8 carriers seen on v0x08. On the 480 B format the SDX65 M3100 prints
  ``DL center frequency (3750090) ... bw_rx_bw(12)`` for the logged 3750090 / 12.
  Independently, the value follows from each cell's MIB: the lowest CORESET#0
  resource block (from k_SSB and controlResourceSetZero, TS 38.213 section 13)
  is the low edge of a 52 RB (10 MHz, 15 kHz SCS) or 51 RB (20 MHz, 30 kHz
  SCS) channel whose centre is the logged frequency, exactly, on every cell
  with a decoded MIB. It is **not** the SSB frequency, so do not convert it to
  the cell's NR-ARFCN. While the modem reads SIB1 it is also not the cell's
  deployed carrier, only the 10 or 20 MHz channel placed on CORESET#0.
- **Bandwidth index.** Prints pair 1, 2 and 3 with 10, 15 and 20 MHz on the
  MW513U, and 3 with 20 MHz on the M3100 too; other modems log index 1 on the
  same carriers. Larger indices depend on the firmware: 12 is 80 MHz on the
  MW513U and 100 MHz on the M3100. ``rx_bandwidth_khz`` is therefore given for
  1-3 only.
- **Time.** SFN and subframe advance in step with the record timestamp on every
  capture checked, apart from the first one or two records of a few captures.
  The 2944 B block word was once read as a beam identifier
  "incrementing by 0x4000"; that increment is the block index in bits 14+.

Two traps for anyone pairing PCI with frequency:

- **v0x08:** in a record with ``config_mask`` bit 0 set the carrier fields are
  not updated yet (``rx_carrier_stale`` is True). The PCI is already the new
  cell's, while the carrier is normally the last one tuned, or none. With those
  records left out, each PCI maps to its own carriers in 2,600 of 2,601 records.
- **v0x01:** the same mask does not identify these records reliably, so
  ``rx_carrier_stale`` is None and the caller has to filter on repetition.

v0x08 configuration time: the word at +532 equals the record's own time exactly
when ``config_mask & 6`` is non-zero (3,079 of 3,079 records) and keeps an older
value otherwise.

The 420 / 480 B formats carry the same word at u32@12, under the same rule but
less strictly: with the bits set it is in the record's own subframe in 73,924
of 74,314 records (78 captures), and most of the rest are one subframe away.
With the bits clear it is in the record's subframe once in 474 records and
repeats the previous record's word in 451 of 472. No other bit of the word is
set on any record.

``word_104`` and ``word_116`` are raw: no firmware message names them. They are
not noise, though. Over 77,001 records ``word_116`` is zero exactly when
``word_58`` is zero. Otherwise it is a second scrambling state, and running it
backwards gives a seed whose low 16 bits are ``word_58`` (17,509 of 17,509);
the remaining high bits are non-zero in 16,324 of those. ``word_104`` is then
the scrambling state again in all but eleven records, where it is another
cell's state. Records with ``event_mask`` bit 5 open, and those with bit 6
close, the SIB1 control-channel monitoring window. Of 820 opening records on
cells with a known MIB and SSB index, 819 fall on the slot TS 38.213 section 13
gives for them. Of 1,011 opens followed by a close, 1,010 close exactly two
slots later. The slot
rule is also the only support for reading bit 16 as the half subframe. The
remaining mask bits are raw.

The compact formats hold one beam struct that is the 368 B block shifted
+8 bytes: PCI at +56→+64, ``word_58`` at +58→+66, ``meas_word`` at +64→+72. The
match ends at struct +132: the compact formats then insert the carrier fields,
which is why the 2944 B block has none. ``body_raw`` keeps the whole record on
every format, since most of it is undecoded.

Compact-format PCI grounding:

- **480 B (SDX62/SDX65):** an Inseego M3100 (SDX65) capture with full F3 resolution.
  ``gts.c:2769`` — the same ``Proc NR5G ... PCI %u %lu`` format as
  ``gts.c:2660``, at a different line in this build — prints PCI <pci>,
  NR-ARFCN 647328; u16@+64 == that PCI in **4,221/4,221** co-temporal records
  (5,843 total). An independent decoder's output reads ``NR-ARFCN 647328, SCell PCI
  <pci>``. The capture is single-cell (no handover), so the cross-capture
  spread backs it up: RM520N-GL captures carry two other PCIs.
- **420 B (SDX55-Sierra):** the EM9190 drive captures carry no F3, so the black-box
  oracle output is the reference. On one EM9190 drive the run-length PCI sequence of u16@+64
  over 2,176 records is identical to the oracle's NR serving-PCI sequence on NR-ARFCN
  521310 — 11 cells / 10 handovers, in order. A second drive matches too (6
  steps, incl. an A→B→A return), apart from the oracle's leading 65535 invalid-cell
  sentinel before the first record.
- The NR-ARFCN printed by F3 / decoded by the oracle does not appear as a u32
  anywhere in the record (F3-silent): no ARFCN field is named.
- ``word_58`` (all formats) is 0 on every record of some captures and on every
  v0x08 record. Otherwise it is 1008 plus a PCI: normally the one at +56, but
  it can lag it or stay on another cell of the drive. Raw; semantics undecoded.
- ``meas_word`` analogue (u32@+72): same kind of value as in the 2944 B format
  (see the RSRP note below). Raw; no oracle names it.

Per-beam block layout (368 bytes):
    [0:4]   u32  marker (0x00000001 across every observed beam block)
    [4:8]   u32  block_id: SFN, subframe and block index (see Header above)
    [8:36]  28B  config/timing data
    [36:56] 20B  measurement config
    [56:58] u16  PCI (PhysCellId, 0..1007) — F3-grounded (see below)
    [58:60] u16  word_58 — 0 or 1008 + a PCI, semantics undecoded
    [60:64] u32  reserved
    [64:68] u32  meas_word — raw, semantics undecoded (see the RSRP note)
    [68:368] 300B per-beam measurement body (undecoded)

F3 grounding — ``gts.c:2660`` prints the serving PCI outright::

    "Proc NR5G. Sub %u Val %u %u BS %u TA %ld PCI %u %lu QT 0x%lx%08lx"

On a Compal RXM-G1 drive capture (full F3 resolution, 4,194 × 2944 B records)
the F3 stream reports exactly six distinct PCIs over the drive, and ``u16@+56``
of beam block 0 reproduces that set **exactly, with no extra values, in
4,164/4,164 co-temporally-matched records (100%)**. This is a varying,
multi-cell oracle, which is what makes it a real validation.

PCI is u16, not u32. On RM500Q-AE ``u16@+58`` is 0 in all 62,408 observed
beam blocks, so a little-endian u32 at +56 happens to equal the u16 PCI
there. On Compal RXM-G1 ``u16@+58`` is 1248, so a u32 read yields
``1248<<16 | pci`` (over 81 million), which fails the ``pci <= 1007`` sanity
guard and drops every beam. Reading +56 as u16 is correct on every
observed chipset.

This parser decodes no RSRP. ``rsrp = (meas_word & 0x3FF) * 0.0625 - 156``
looks plausible against a single AT reading (-104.1 dBm) but is not a
measurement:

- ``meas_word`` takes about ten values in the captures checked, such as ``0x18413f3f`` and
  ``0x4744433f``. Its low 10 bits are nearly always ``0x33F``, which the formula
  turns into -104.1 dBm on any modem, cell and date. The one other value
  seen gives -152.1 dBm.
- Agreement with an AT reading of -104 dBm is therefore coincidence.
- No F3 site in any 0xB8FF-bearing capture prints an NR5G RSRP next to these
  records, so there is no oracle to derive a real RSRP offset from.
  ``meas_word`` is kept raw and unnamed rather than guessed.

Reverse-engineered from RM500Q-AE (SDX55) live captures; PCI grounded
against Compal RXM-G1 F3; compact-format PCI grounded against M3100 F3 +
the black-box oracle and EM9190 black-box oracle output.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from struct import unpack_from
from typing import Any

from diaggrok.registry import register

_BLOCK_SIZE = 368
_NUM_BEAMS = 8  # 8 × 368 = 2944
_COMPACT_R3_SIZE = 480  # the 948 B form is this record plus a raw extension

# (version, size, byte_2) -> (format_layout, offset of the receive struct): the
# only payloads this parser decodes. Anything not listed returns None (surfaced
# loudly by the dispatch WARN). See the module docstring for the counts.
_LAYOUTS = {
    (0x01, 2944, 0): ("beams_8x368", 0),  # SDX55: RM500Q-AE, Compal, SIM8202G, M2000
    (0x01, 420, 2): ("compact_420_r2", 8),  # SDX55: EM9190, FT980m, R500L5
    (0x01, 480, 3): ("compact_480_r3", 8),  # SDX62 RM520N-GL, SDX65 M3100
    (0x01, 948, 3): ("compact_948_r3", 8),  # SDX62 RM520N-GL: one record seen
    (0x08, 1000, 3): ("ext_1000_r3", 528),  # SDX62 MW513U
}

# Offsets inside the receive struct.
_PCI = 56
_WORD_58 = 58
_CELL_BW = 62
_MEAS_WORD = 64
_SCRAMBLING = 100
_WORD_104 = 104
_WORD_116 = 116
_RX_BW = 181
_RX_CENTER = 184

# In the struct's own first 8 bytes on the 420 / 480 / 1000 B formats (u32@12
# and u32@532). The 2944 B block has its header there instead.
_CONFIG_TIME = 4
_V8_STALE_CARRIER = 0x1  # config_mask bit 0

# Larger indices mean different widths on different firmware builds.
_BANDWIDTH_KHZ = {1: 10_000, 2: 15_000, 3: 20_000}

_GOLD_NC = 1600  # TS 38.211 section 5.2.1


@lru_cache(maxsize=1024)
def _gold_c_init(state: int) -> int | None:
    """Return the c_init whose x2 register reads ``state`` after Nc steps.

    x2(n+31) = x2(n+3) ^ x2(n+2) ^ x2(n+1) ^ x2(n), run backwards. Bit k of
    ``state`` is x2(Nc + k). None for 0 (no sequence) and for a value wider
    than the 31-bit register.
    """
    if state == 0 or state >> 31:
        return None
    for _ in range(_GOLD_NC):
        newest = state >> 30
        state = (state << 1) & 0x7FFFFFFF
        state |= newest ^ (state >> 1 & 1) ^ (state >> 2 & 1) ^ (state >> 3 & 1)
    return state


@dataclass
class Nr5gBeamEntry:
    """A single SSB beam block.

    ``pci`` is the only semantically-decoded field — F3-ground-truthed
    against ``gts.c:2660`` (see the module docstring). ``word_58`` and
    ``meas_word`` are exposed raw with offset-derived names because their
    semantics are undecoded; naming them would be a guess.

    There is deliberately no ``rsrp`` field: the candidate RSRP formula on
    ``meas_word`` yields one of two fixed values. See the module docstring.
    """

    beam_index: int
    block_id: int | None  # raw time word incl. block index; None unless 2944 B
    pci: int
    word_58: int  # u16@+58, 0 or 1008 + a PCI, semantics undecoded
    meas_word: int  # u32@+64, raw, undecoded
    has_data: bool  # True when measurement body is non-zero

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "beam_index": self.beam_index,
            "block_id": self.block_id,
            "pci": self.pci,
            "word_58": self.word_58,
            "meas_word": self.meas_word,
            "has_data": self.has_data,
        }
        return d


@dataclass
class Diag0xB8FF:
    """NR5G ML1 Beam Measurement (0xB8FF).

    ``beams`` holds up to 8 blocks on the 2944 B format and exactly one entry
    on the others. ``body_raw`` is the whole record as hex, on every format. An
    unlisted (version, size, byte_2) parses to ``None``.

    ``extension_raw`` is set on the 948 B form only: the 468 bytes after the
    480 B record, as hex. That form is known from one record, so nothing in
    the extension is decoded. ``to_dict()`` has the key only when it is set.

    ``scrambling_c_init`` is the PCI recovered from the scrambling state; it
    differs from ``beams[0].pci`` only in records taken during a cell switch.
    ``rx_center_khz`` is the tuned channel centre, not the SSB frequency. Check
    ``rx_carrier_stale`` before pairing it with the PCI: True means it is not
    updated for this cell yet, None means the format cannot tell.
    ``config_sfn`` / ``config_half_ms`` give the time the receive configuration
    was last applied (not on 2944 B); ``config_time`` is the word they come from.
    ``time_word``, ``scrambling_state``, ``word_104`` and ``word_116`` are raw.

    ``format_layout`` names which path was taken so downstream consumers
    don't confuse an empty beam list on the 2944 B format (all beams idle)
    with an unparsed record.
    """

    log_time: int
    version: int
    num_active_beams: int
    payload_size: int
    beams: list[Nr5gBeamEntry] = field(default_factory=list)
    format_layout: str = "beams_8x368"
    body_raw: str | None = None
    byte_2: int | None = None  # low byte of version_major; tells formats apart
    version_major: int | None = None
    sfn: int | None = None
    subframe: int | None = None
    scrambling_c_init: int | None = None
    event_mask: int | None = None  # v0x08; raw apart from bits 5 / 6
    config_mask: int | None = None  # not on 2944 B; raw apart from v0x08 bit 0
    config_sfn: int | None = None  # not on 2944 B
    config_half_ms: int | None = None  # not on 2944 B; time in the frame, 0.5 ms units
    cell_bw_index: int | None = None
    rx_bw_index: int | None = None
    rx_bandwidth_khz: int | None = None
    rx_center_khz: int | None = None
    rx_carrier_stale: bool | None = None
    time_word: int | None = None  # u32@4, raw; sfn / subframe are its low 14 bits
    config_time: int | None = None  # raw word behind config_sfn / config_half_ms
    scrambling_state: int | None = None  # u32@+100, raw; see scrambling_c_init
    word_104: int | None = None  # u32@+104, raw: 0, the state again, or another cell's
    word_116: int | None = None  # u32@+116, raw: 0 or a second state (see docstring)
    extension_raw: str | None = None  # 948 B only: bytes 480 onward, hex, undecoded

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "type": "Diag0xB8FF",
            "log_time": self.log_time,
            "version": self.version,
            "num_active_beams": self.num_active_beams,
            "payload_size": self.payload_size,
            "beams": [b.to_dict() for b in self.beams],
            "format_layout": self.format_layout,
            "body_raw": self.body_raw,
            "byte_2": self.byte_2,
            "version_major": self.version_major,
            "sfn": self.sfn,
            "subframe": self.subframe,
            "scrambling_c_init": self.scrambling_c_init,
            "event_mask": self.event_mask,
            "config_mask": self.config_mask,
            "config_sfn": self.config_sfn,
            "config_half_ms": self.config_half_ms,
            "cell_bw_index": self.cell_bw_index,
            "rx_bw_index": self.rx_bw_index,
            "rx_bandwidth_khz": self.rx_bandwidth_khz,
            "rx_center_khz": self.rx_center_khz,
            "rx_carrier_stale": self.rx_carrier_stale,
            "time_word": self.time_word,
            "config_time": self.config_time,
            "scrambling_state": self.scrambling_state,
            "word_104": self.word_104,
            "word_116": self.word_116,
        }
        if self.extension_raw is not None:
            d["extension_raw"] = self.extension_raw
        return d


@register(
    0xB8FF,
    name="0xB8FF",
    wigle_direct=False,
    wigle_roles=("pci-earfcn-bridge",),
    issues=(),
    description="NR downlink receive configuration: serving PCI, SFN/subframe and scrambling seed on all formats (v0x01 2944/420/480/948 B, v0x08 1000 B), plus tuned channel centre, bandwidth index and the time the configuration was applied on all but 2944 B. rx_center_khz is not the SSB frequency. No RSRP.",
    version=8,
    author="Claude Code",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail="Reverse-engineered from live captures. PCI: F3 gts.c:2660 on RXM-G1 (4164/4164, 6 cells) and gts.c:2769 on M3100, the black-box oracle's handover sequences on 2 EM9190 drives, and the TS 38.211 scrambling state in the record itself (3078/3079 on v0x08). Centre frequency and bandwidth index: F3 rf_nr5g_cfg_cc.c:252 on MW513U (8 carriers) and the M3100 carrier print, and the CORESET#0 position derived from each cell's MIB. No RSRP is decoded: the only RSRP-like formula yields one of two fixed values.",
    source_url="https://github.com/lukejenkins",
    # Gated together with size and byte_2 below: size invariance is not format
    # invariance.
    field_invariants={"version": {"enum": [0x01, 0x08]}},
)
def parse_0xb8ff(
    log_time: int, data: bytes
) -> Diag0xB8FF | None:
    """Parse 0xB8FF — NR5G downlink receive configuration.

    2944 B: 8 blocks x 368 bytes. 420 / 480 / 1000 B: one receive struct at a
    per-format base. 948 B: a 480 B record plus 468 raw bytes. No RSRP
    anywhere; see the module docstring.
    """
    if len(data) < 4 or data[0] not in (0x01, 0x08):
        return None

    version, version_major = unpack_from("<HH", data, 0)
    # Layout gate. Neither the minor version nor the size pins the layout on
    # its own, so only the grounded (version, size, major) combinations decode.
    # Anything else (a new revision, a new size, an HDLC misframe) returns None
    # so the dispatch WARN and unhandled tally fire.
    layout = _LAYOUTS.get((version, len(data), version_major))
    if layout is None:
        return None
    format_layout, base = layout

    time_word = unpack_from("<I", data, 4)[0]
    scrambling_state = unpack_from("<I", data, base + _SCRAMBLING)[0]
    common: dict[str, Any] = {
        "log_time": log_time,
        "version": version,
        "payload_size": len(data),
        "format_layout": format_layout,
        # Every byte, on every format: most of the record is undecoded.
        "body_raw": data.hex(),
        "byte_2": data[2],
        "version_major": version_major,
        "time_word": time_word,
        "sfn": time_word & 0x3FF,
        "subframe": time_word >> 10 & 0xF,
        "scrambling_state": scrambling_state,
        "scrambling_c_init": _gold_c_init(scrambling_state),
        "word_104": unpack_from("<I", data, base + _WORD_104)[0],
        "word_116": unpack_from("<I", data, base + _WORD_116)[0],
    }

    if format_layout != "beams_8x368":
        # One receive struct at a per-format base.
        pci = unpack_from("<H", data, base + _PCI)[0]
        single: list[Nr5gBeamEntry] = []
        if pci <= 1007:
            single.append(
                Nr5gBeamEntry(
                    beam_index=0,
                    block_id=None,
                    pci=pci,
                    word_58=unpack_from("<H", data, base + _WORD_58)[0],
                    meas_word=unpack_from("<I", data, base + _MEAS_WORD)[0],
                    has_data=True,
                )
            )
        # A centre frequency of 0 means no carrier is set; the index is 0 too.
        center = unpack_from("<I", data, base + _RX_CENTER)[0] or None
        rx_bw = data[base + _RX_BW] if center else None
        # The same word on all three formats: the struct's own +4.
        config_time = unpack_from("<I", data, base + _CONFIG_TIME)[0]
        common.update(
            config_time=config_time,
            config_sfn=config_time >> 4 & 0x3FF,
            config_half_ms=config_time >> 16 & 0x1F,
        )
        if version == 0x08:
            event_mask, config_mask = unpack_from("<II", data, 8)
            common.update(
                event_mask=event_mask,
                config_mask=config_mask,
                rx_carrier_stale=bool(config_mask & _V8_STALE_CARRIER),
            )
        else:
            common["config_mask"] = data[8]
        if format_layout == "compact_948_r3":
            common["extension_raw"] = data[_COMPACT_R3_SIZE:].hex()
        return Diag0xB8FF(
            **common,
            num_active_beams=len(single),
            beams=single,
            cell_bw_index=data[base + _CELL_BW],
            rx_bw_index=rx_bw,
            rx_bandwidth_khz=_BANDWIDTH_KHZ.get(rx_bw),
            rx_center_khz=center,
        )

    num_beams = min(_NUM_BEAMS, len(data) // _BLOCK_SIZE)

    beams: list[Nr5gBeamEntry] = []
    num_active = 0

    for i in range(num_beams):
        base = i * _BLOCK_SIZE
        if base + 68 > len(data):
            break

        marker = unpack_from("<I", data, base)[0]
        block_id = unpack_from("<I", data, base + 4)[0]

        # Check if beam has measurement data (non-zero beyond header)
        has_data = any(b != 0 for b in data[base + 8 : base + min(_BLOCK_SIZE, len(data) - base)])

        # PCI is u16 (F3-grounded). A u32 read would merge the unrelated
        # u16 at +58 into the high half; on any chipset where +58 != 0
        # (e.g. Compal RXM-G1, word_58=1248) that yields
        # 1248<<16|pci (over 81 million), which the <=1007 guard below drops,
        # silently emitting zero beams for the whole capture.
        pci = unpack_from("<H", data, base + 56)[0]
        word_58 = unpack_from("<H", data, base + 58)[0]
        meas_word = unpack_from("<I", data, base + 64)[0]

        if has_data and pci <= 1007:
            num_active += 1
            beams.append(
                Nr5gBeamEntry(
                    beam_index=i,
                    block_id=block_id,
                    pci=pci,
                    word_58=word_58,
                    meas_word=meas_word,
                    has_data=True,
                )
            )

    return Diag0xB8FF(**common, num_active_beams=num_active, beams=beams)
