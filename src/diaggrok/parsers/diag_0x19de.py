"""GNSS Measurement Engine Fix Report (0x19DE) — GNSS_ME_GNSS_FIX_REPORT.

Despite the name, this log code does NOT carry a best-available position
(lat/lon/alt).  Empirical analysis of 199 records across four captures
spanning SDX55 and SDX65 chipsets shows that 0x19DE is a per-channel
Measurement Engine tracking state report — it enumerates the ME's per-SV
tracking slots (channels) and their status flags.  No f64 position values
and no plausible velocity f32s are present; payload is dominated by byte
flags / small counters.

## F3 grounding of ``tick`` (v0x01)

``tick`` (header u32 @8) is the **19.2 MHz QTimer**, low 32 bits, not a "~1 us"
counter. All 128 F3-bearing captures were joined (up to 6 records each;
kismetdb streams split; 755 records):

* Against the QTimer implied by the record's own DIAG timestamp (24,000
  QTimer counts per 1.25 ms DIAG unit), ``tick`` keeps a constant offset:
  median spread 0.21 ms over records seconds-to-minutes apart, within 10 ms
  on 118 of 126 multi-record capture streams (the 8 others show a capture-level
  discontinuity). Any other unit drifts by orders of magnitude over that span.
* Against the firmware's own 64-bit ``Qtime`` print (``gts.c``
  ``CalcUstmrAtFCount - FCount:%d,Qtime:%llu``), extrapolated to the record at
  19.2 counts/us: **570** records in 98 capture streams join, offset spread
  median 1.3 ms, max 7 ms.

The per-slot bodies are NOT F3-labelled: no print carries their values (the
generic value-match only hits small slot ids by coincidence), and the record
co-fires with sleep/resume housekeeping (``fws_sleep.c`` "FWS resume",
``slpc.c``, ``tcxomgr``), not per-SV tracking prints.

## Captures used for the initial layout

- EM9190 (SDX55) ................................. 70 × 536 B
- RM500Q (SDX55) ................................. 69 × 536 B
- RM520N-GL (SDX65), firmware build a05 .......... 4  × 848 B
- RM520N-GL (SDX65), firmware build a03 .......... 56 × 1136 B

## Size variants (all version byte = 1)

All sizes share the same 16-byte header followed by ``total_slots``
per-slot sub-records.  Each slot's size is fixed by its 2-byte signature
(offset 2), and on all four observed types the low byte is
**(body_len - 1)**:

    sig     slot  body   seen on
    0xA163  104   100    GPS            (all chipsets)
    0xA10B   16    12    GLONASS        (SDX65, SDX7x)
    0xA113   24    20    unknown, slot_id 30   (SDX7x only)
    0xA127   44    40    unknown, slot_id 31/32 (SDX7x only, last)

The record is zero-padded to a multiple of 8 bytes.  Only the 0xA127 slot
is not a multiple of 8, so the pad shows only on a record with an odd
number of them: the T99W640 1208 B record has one, so its slot walk ends at
1204 and 4 zero bytes follow.  The Inseego FX4200 728 B record settles
the slot size.  It carries two 0xA127 slots (slot_id 31 and 32), and the
second slot header sits exactly 44 B after the first, with the record
ending 44 B after that and no pad.  So the slot is 44 B and the low-byte
rule holds for it too.

  - **120 B** = 16 + 1×104                 — SDX7x (Inseego FX4200): one GPS
    slot (total_slots = 1)
  - **536 B** = 16 + 5×104                 — SDX55 baseline (5 GPS slots)
  - **728 B** = 16 + 3×104 + 18×16 + 24 + 2×44 — SDX7x (Inseego FX4200):
    3 GPS + 18 GLONASS + 0xA113 + two 0xA127 (total_slots = 24)
  - **848 B** = 16 + 8×104                 — SDX65 GPS-only (8 GPS slots)
  - **1136 B** = 16 + 8×104 + 18×16        — SDX65 GPS + GLONASS
  - **1208 B** = 16 + 8×104 + 18×16 + 24 + 44 + 4 pad — SDX7x (Foxconn
    T99W640): the 1136 B layout plus two new slot types (total_slots = 28).
    2,154 records / 20+ captures, 100% T99W640.  The two extra slot bodies
    are all-zero on the sampled 491-record survey; their constellation is
    NOT identified — exposed as ``unknown_0xa113`` / ``unknown_0xa127``.

The FX4200 forms are ~36,000 × 120 B and ~8,500 × 728 B across its captures;
it emits no other 0x19DE size.

The parser walks ``total_slots`` slots, sizing each from its signature,
and requires the walk plus its zero pad to end **exactly** at
``len(data)``.  An unknown signature, a ``total_slots`` that disagrees with
the wire, a non-zero pad, or trailing / missing bytes returns None, which
the registry turns into a WARN and an unhandled-record tally (a LOUD drop)
rather than a silent one.

## Header layout (16 B, bytes 0..15)

    off  type  name           notes
    0    u8    version        always 1 on all observed records
    1    u8    total_slots    total per-slot sub-records following the header
                              (1 / 5 / 8 / 24 / 26 / 28 on the six observed sizes)
    2    u16   reserved1      always 0
    4    u32   reserved2      always 0
    8    u32   tick           19.2 MHz QTimer, low 32 bits (F3-grounded,
                              see above) — wraps every ~223.7 s.
                              Mean delta between adjacent records ≈ 12.3M
                              counts = ≈ 0.64 s at 19.2 MHz (not 12.3 s:
                              the counter is not a 1 µs tick).  Monotonic
                              between wraps.
    12   u32   header_word3   Per-capture constant on 3 of 4 RE corpus
                              captures (em9190=27, rm500q=1, rm520ngl
                              A05=1).  On rm520ngl A03 it varies 8..9
                              across the 56 records.  Likely a config
                              bitmask or enabled-constellation bitfield
                              — semantics unverified, left named as
                              ``header_word3`` to avoid false claims.

## Per-slot sub-record — GPS (104 B, signature 0xA163 at offset 2)

    off  type    name                 notes
    0    u8      slot_id              ME tracking channel ID (1-based).
                                      NOT the PRN.  On rm520ngl_a03, the
                                      8 GPS slots are always
                                      [1,2,3,4,8,6,7,9] across all 56
                                      records — fixed channel layout.
    1    u8      reserved             always 0
    2    u16     signature            0xA163 for GPS (confirmed across
                                      1175 GPS slots in the 199-record
                                      corpus)
    4..103 u8[100] (body region)      See body layout below

### GPS body layout (100 B, body_raw offsets [0..99])

    off  type  name                   notes
    99   u8    slot_state             Last byte of the 100-B body
                                      (body_raw[99], absolute slot
                                      offset 103).  Per-capture-stable
                                      tracking-slot state enum.  Active
                                      slot counts observed across the 4
                                      RE rec0 / rec33 fixtures:

                                        em9190 536B (SDX55) : 1 active
                                          → slot_id=1 state=2
                                        rm500q 536B (SDX55) : 1 active
                                          → slot_id=1 state=2
                                        rm520ngl a05 848B (SDX65) :
                                          4 active, (slot_id,state) =
                                          [(1,2),(6,1),(7,1),(9,8)]
                                        rm520ngl a03 1136B (SDX65) :
                                          4 active, (slot_id,state) =
                                          [(1,5),(6,1),(7,2),(9,2)]

                                      So SDX55 runs with a single active
                                      tracking channel per 0x19DE record
                                      while SDX65 runs with four — likely
                                      a measurement-engine configuration
                                      difference worth validating against
                                      additional SDX55 and SDX65 captures.

                                      slot_state enum values observed:
                                      {0, 1, 2, 5, 8}.  State 8 is
                                      SDX65-only so far and tracks the
                                      single densest slot (nz=51 on
                                      rm520ngl a05 slot_id=9) — the
                                      "primary" tracking channel.  States
                                      1/2 are both "secondary tracking"
                                      states.  State 5 appears once on
                                      rm520ngl a03 slot_id=1 and is
                                      currently unverified.
    (remaining 99 body bytes)  body_raw
                                      Held as body_raw because the
                                      *active-slot* populated-byte layout
                                      differs between rm520ngl_a03
                                      (densest at [7]/[14..15]/[34]/
                                      [38..41]/[42..45]/[46..48]) and
                                      rm520ngl_a05 (densest at [32..95]
                                      contiguously).  A single cross-
                                      capture offset map does not hold.

Consumers can call ``is_active`` or check ``slot_state != 0`` to filter
to the tracking channel(s) that are actually populated, which is the
fundamental "data density" distinction for this log.

## Per-slot sub-record — GLONASS (16 B, signature 0xA10B at offset 2)

    off  type    name           notes
    0    u8      slot_id        ME tracking channel ID.  On rm520ngl_a03
                                the 18 GLO slots are [10..18, 20..28]
                                across all records (fixed layout).
    1    u8      reserved       always 0
    2    u16     signature      0xA10B for GLONASS
    4    u8[12]  body_raw       Per-channel state — even sparser than
                                the GPS block.  Typically 1-2 non-zero
                                flag bytes per slot on the RE corpus.

GLONASS slot body last byte (body_raw[11]) behaves as a state enum on
at least one slot: on the 1136 B rm520ngl_a03 rec33 fixture, slot_id=15
has body_raw[11]=2 while every other slot is 0.  Consumers should
therefore treat the "last body byte = slot_state" convention as applying
to GLONASS slots too, though the enum semantics are unverified with only
one observed non-zero sample.

## Notes on signature bytes

    0xA163 = byte pattern "63 a1"  — GPS channel type
    0xA10B = byte pattern "0B a1"  — GLONASS channel type

The high byte (0xA1) appears to be a "channel type" namespace byte; the
low byte tracks the slot size ((body_len - 1) on 3 of 4 types — see
the size table above) and doubles as a slot-type identifier.
**On SDX55/SDX65, 0x19DE structurally carries only GPS+GLONASS slots**
(SDX7x adds the two unidentified 0xA113 / 0xA127 slots above).  This holds
on 6 splitter-paired LG290P captures (5,381 records / 12,475 slots) where
the LG290P MSM7 mask confirmed the modem antenna was simultaneously
receiving Galileo (E1+E5a+E5b+**E6**) and BeiDou (B1I+B3I+B2a+B1C) — yet
not a single non-GPS / non-GLONASS slot signature appeared in any 0x19DE
payload.  Multi-constellation tracking surfaces in different DIAG codes
(e.g. 0x1634 ``GnssMeas1634`` or 0x14B0 ``GnssRfSiteMgmt``), not here.

## Status

- 536 B variant: header + 5 GPS slots — **decoded** (header fields named,
  slot array walked, per-slot signature verified).
- 848 B variant: header + 8 GPS slots — **decoded** (same structure).
- 1136 B variant: header + 8 GPS slots + 18 GLONASS slots — **decoded**.
- 1208 B variant: the 1136 B layout + 0xA113 / 0xA127 slots — **decoded**
  structurally (extra slot bodies raw).
- 120 B / 728 B variants (Inseego FX4200): **decoded** by the same walk.
- Per-slot body bytes (100 B GPS / 12 B GLONASS): **held as body_raw**
  pending a denser capture.  The body field layout is open.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from struct import unpack_from
from typing import Any

from diaggrok.registry import register


# ---------------------------------------------------------------------------
# Layout constants
# ---------------------------------------------------------------------------

HEADER_SIZE = 16
GPS_SLOT_SIZE = 104
GLO_SLOT_SIZE = 16

SIG_GPS = 0xA163
SIG_GLONASS = 0xA10B

SIG_A113 = 0xA113   # SDX7x slot_id 30 — constellation unidentified
SIG_A127 = 0xA127   # SDX7x slot_id 31 (and 32) — constellation unidentified

# Slot signature -> total slot size (4 B slot header + body).  The sizes
# follow the (body_len - 1) low-byte rule on all four types, but the table
# stays explicit: an unseen slot type must be rejected loudly instead of
# walked on a guess.  0xA127 is 44 B: on the FX4200 728 B record a second
# 0xA127 slot header begins exactly 44 B after the first (module docstring).
SLOT_SIZE_BY_SIG: dict[int, int] = {
    SIG_GPS: GPS_SLOT_SIZE,
    SIG_GLONASS: GLO_SLOT_SIZE,
    SIG_A113: 24,
    SIG_A127: 44,
}

# The record is zero-padded to a multiple of this many bytes after the last
# slot (only a record with an odd number of 44 B 0xA127 slots needs any).
RECORD_ALIGN = 8


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------


@dataclass
class GnssFixReportSlot:
    """One per-channel tracking slot in a 0x19DE record.

    Body bytes other than ``slot_state`` and ``prn_like`` are preserved
    raw pending further RE — see module docstring for the active/inactive
    slot classification and why a single cross-capture body offset map
    has not held yet.
    """
    slot_id: int          # 1-based ME tracking channel number (NOT a PRN)
    signature: int        # 0xA163 = GPS, 0xA10B = GLONASS
    body_raw: bytes       # 100 B for GPS, 12 B for GLONASS
    # Last byte of the body.  For GPS slots this is the tracking-slot
    # state enum (body_raw[99]); observed values {0, 1, 2, 5, 8} across
    # the 4-capture RE corpus.  For GLONASS slots this is body_raw[11]
    # — in the current corpus always 0 so the "state enum" role is
    # unverified for GLONASS.
    slot_state: int = 0
    # First byte of the body (body_raw[0] for GPS, [0] for GLONASS).
    # **Firmware-specific semantics.**  On RM520N-GL a08 firmware records,
    # body[0] carries PRN-magnitude values {22, 25, 31, 37, 43, 50, 52} on
    # active states {3, 4, 6}.  On every other firmware checked against
    # splitter-paired LG290P MSM7 truth (5,381 records / 9,476 active GPS
    # slots) — rm520ngl_a03, em9190 17.04 + 17.09, rm500q, and fn980m —
    # body[0] holds small-integer values (range {0..6}) that do **not**
    # correlate with the LG290P-visible GPS PRN set during the same capture
    # window.  On one rm520ngl_a03 capture, ``(state=3, body[0]=6)``
    # appeared in 638/638 records — a per-record constant masquerading as
    # a slot field.
    #
    # ``prn_like`` is therefore a faithful copy of ``body[0]`` whose
    # interpretation as a satellite identifier is **only valid on
    # RM520NGL a08 firmware** in this corpus.  Consumers must not treat
    # this field as a PRN without first verifying the firmware-specific
    # encoding.  The name is kept for backward-compatibility; treat it as
    # the raw byte until a firmware-aware decoder exists.
    prn_like: int = 0
    # Count of non-zero body bytes.  Cheap "data density" proxy used by
    # the active-slot classifier and by offline RE tooling.
    body_nonzero_count: int = 0
    # body[0:4] interpreted as u32 LE — per-chipset "body sub-type"
    # prefix that clusters cleanly on a 776-record / 949-active-slot
    # corpus scan.  Observed top equivalence classes on dense GPS slots
    # (body_nonzero_count >= 10, 470 records):
    #
    #   0x00000000  236×  em9190 17.04 (all-zero prefix;
    #                     slot populated only in later bytes)
    #   0x00020206   56×  rm520ngl_a03  (bytes 06 02 02 00)
    #   0x00050334   36×  rm520ngl_a08  (bytes 34 03 05 00)
    #   0x00030116   23×  rm520ngl_a08  (bytes 16 01 03 00)
    #   0x38..3a010000  7× each  em9190 17.09
    #                     (bytes 00 00 01 0x38/0x39/0x3a — byte[3]
    #                     is monotonic, consistent with a rolling
    #                     counter rather than a type tag)
    #
    # The u32 is 0 on dormant / non-tracking slots (body_nonzero_count
    # < 10), so consumers should check ``is_active`` first before
    # interpreting this field.  Exact semantics (signal ID, band mask,
    # measurement type) are **unverified** — exposed as an integer to let
    # downstream code cluster records without making unjustified naming
    # claims.
    body_subtype_prefix_u32: int = 0

    # Slot states under which the original (a08-firmware-specific)
    # ``prn_like`` heuristic deemed body[0] a plausible PRN.  Retained
    # for backward-compatibility but **does not generalize** — see the
    # ``prn_like`` field comment: body[0] is firmware-dependent and only
    # encodes PRN-magnitude values on RM520NGL a08 firmware in this corpus.
    PRN_ACTIVE_STATES = frozenset({3, 4, 6, 8})

    @property
    def constellation(self) -> str:
        if self.signature == SIG_GPS:
            return 'gps'
        if self.signature == SIG_GLONASS:
            return 'glonass'
        return f'unknown_0x{self.signature:04x}'

    @property
    def is_active(self) -> bool:
        """Whether this slot is an 'active' tracking channel on this record.

        A slot is active iff ``slot_state != 0`` (body_raw's last byte,
        offset 99 for GPS / 11 for GLONASS).  SDX55 GPS captures exhibit
        a single active slot per record; SDX65 GPS captures exhibit four.
        GLONASS slots follow the same state-byte convention with a single
        observed non-zero sample (slot_id=15, state=2) — see module
        docstring.
        """
        return self.slot_state != 0

    @property
    def prn_like_is_plausible(self) -> bool:
        """**Firmware-conditional, not universal.**  Returns True iff
        ``slot_state`` is in the original ``PRN_ACTIVE_STATES`` set
        {3, 4, 6, 8}.  This heuristic only predicts a PRN-magnitude
        ``prn_like`` on RM520NGL a08 firmware; on a03, em9190 17.04+17.09,
        rm500q, and fn980m the same active states emit small-integer
        body[0] values (0..6) that LG290P MSM7 truth confirms are NOT GPS
        PRNs.  Consumers should treat the field as advisory pending a
        firmware-aware decoder.
        """
        return self.slot_state in self.PRN_ACTIVE_STATES

    def to_dict(self) -> dict[str, Any]:
        return {
            'slot_id': self.slot_id,
            'signature': self.signature,
            'constellation': self.constellation,
            'body_len': len(self.body_raw),
            'slot_state': self.slot_state,
            'prn_like': self.prn_like,
            'prn_like_is_plausible': self.prn_like_is_plausible,
            'body_nonzero_count': self.body_nonzero_count,
            'body_subtype_prefix_u32': self.body_subtype_prefix_u32,
            'is_active': self.is_active,
        }


@dataclass
class Diag0x19DE:
    """Parsed 0x19DE ME per-channel tracking-state array.

    Older name tables label this code ``GNSS_ME_GNSS_FIX_REPORT``, which is
    misleading — the payload carries no lat/lon/alt; it is a per-channel
    tracking-state array from the Measurement Engine.  The label is kept
    here so searches for it still resolve.  See the module docstring for
    the layout.
    """
    log_time: int
    version: int               # header byte 0 — always 1 on observed data
    total_slots: int           # header byte 1
    tick: int                  # header u32 @8 — free-running 32-bit tick
    header_word3: int          # header u32 @12 — per-capture constant on
                               # 3/4 RE corpus captures (27, 1, 1) and
                               # varies 8..9 on rm520ngl_a03.  Likely a
                               # config/bitfield word; semantics unverified.
    payload_size: int
    num_gps_slots: int
    num_glo_slots: int
    slots: list[GnssFixReportSlot] = field(default_factory=list)
    # Slots that are neither GPS nor GLONASS (SDX7x 0xA113 / 0xA127).
    num_other_slots: int = 0

    @property
    def size_variant(self) -> str:
        return f'{self.payload_size}B'

    @property
    def active_gps_slots(self) -> list[GnssFixReportSlot]:
        """Return GPS slots with ``slot_state != 0``.

        Empirically the RE corpus shows at most one active GPS slot per
        record, but the parser does not enforce that invariant — the
        property returns a list to remain honest about what might be in
        future captures.
        """
        return [s for s in self.slots if s.signature == SIG_GPS and s.is_active]

    @property
    def active_glonass_slots(self) -> list[GnssFixReportSlot]:
        """Return GLONASS slots with ``slot_state != 0``.

        Uses the same rule as ``active_gps_slots`` — body_raw's last byte
        is a state enum.  In the current RE corpus only slot_id=15 on
        rm520ngl_a03 exhibits a non-zero state (state=2).
        """
        return [s for s in self.slots
                if s.signature == SIG_GLONASS and s.is_active]

    def to_dict(self) -> dict[str, Any]:
        # Segregate GPS and GLONASS slot lists for easier consumer traversal.
        gps_slots = [s.to_dict() for s in self.slots if s.signature == SIG_GPS]
        glo_slots = [s.to_dict() for s in self.slots if s.signature == SIG_GLONASS]
        unknown_slots = [s.to_dict() for s in self.slots
                         if s.signature not in (SIG_GPS, SIG_GLONASS)]
        out: dict[str, Any] = {
            'type': 'Diag0x19DE',
            'log_time': self.log_time,
            'version': self.version,
            'total_slots': self.total_slots,
            'tick': self.tick,
            'header_word3': self.header_word3,
            'payload_size': self.payload_size,
            'size_variant': self.size_variant,
            'num_gps_slots': self.num_gps_slots,
            'num_glo_slots': self.num_glo_slots,
            'num_other_slots': self.num_other_slots,
            'num_active_gps_slots': len(self.active_gps_slots),
            'num_active_glonass_slots': len(self.active_glonass_slots),
            'gps_slots': gps_slots,
            'glonass_slots': glo_slots,
        }
        if unknown_slots:
            out['unknown_slots'] = unknown_slots
        return out


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------


def _parse_slot(data: bytes, off: int, slot_size: int) -> GnssFixReportSlot:
    slot_id = data[off]
    signature = unpack_from('<H', data, off + 2)[0]
    body = bytes(data[off + 4:off + slot_size])
    slot_state = body[-1] if body else 0
    prn_like = body[0] if body else 0
    nz = sum(1 for b in body if b)
    subtype_prefix = unpack_from('<I', body, 0)[0] if len(body) >= 4 else 0
    return GnssFixReportSlot(
        slot_id=slot_id,
        signature=signature,
        body_raw=body,
        slot_state=slot_state,
        prn_like=prn_like,
        body_nonzero_count=nz,
        body_subtype_prefix_u32=subtype_prefix,
    )


# Validation notes. RM520N-GL emits v=1 (both a05 848B GPS-only and a03
# 1136B GPS+GLONASS). Three traps: (1) slot_id is an ME channel number, NOT a
# PRN; (2) prn_like only encodes a real GPS PRN on RM520NGL a08 firmware —
# on a03 and every other firmware checked, LG290P MSM7 truth rules the PRN
# reading out; (3) slot_state is an unverified enum. The cleanly-checkable
# surface is the COUNT of active tracking channels vs the GSV/GSA tracked-SV
# count.

@register(
    0x19DE, domain="gnss",
    name="0x19DE",
    description=(
        "ME per-channel tracking state array (16B header + N×GPS[104B] + "
        "M×GLONASS[16B]).  Supports the 536B (5 GPS), 848B (8 GPS), and "
        "1136B (8 GPS + 18 GLO), and SDX7x 1208B (+0xA113/0xA127 slots), "
        "120B and 728B variants via a self-describing signature-sized slot walk.  Exposes slot_state (GPS body "
        "last byte) + body_nonzero_count + is_active to drive the "
        "active-slot / inactive-slot classification; the rest "
        "of the body is held as body_raw pending denser, cross-capture "
        "corpus.  Older name-table label: GNSS_ME_GNSS_FIX_REPORT "
        "(misleading: no position fix is carried)."
    ),
    version=9,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "Clean-room RE from EM9190, RM500Q and RM520N-GL captures, extended "
        "to a 9-capture corpus (776 records / 949 active slots) and checked "
        "against splitter-paired LG290P MSM7 truth (5,381 records / 9,476 "
        "active GPS slots). 16B header + a self-describing slot walk (slot "
        "size from signature; the walk must consume the payload exactly), "
        "covering 536/848/1136 B, the SDX7x T99W640 1208B form and the SDX7x "
        "Inseego FX4200 120 B (1 GPS slot) and 728 B (3 GPS + 18 GLONASS + "
        "0xA113 + two 0xA127) forms; the record is zero-padded to 8 bytes, and "
        "the 0xA127 slot is 44 B (two consecutive 0xA127 headers 44 B apart on "
        "the 728 B form). Misframes are rejected loudly. tick u32@8 is F3-grounded as the 19.2 MHz "
        "QTimer low 32 bits — constant offset to the DIAG-timestamp QTimer "
        "(median spread 0.21 ms, 118/126 capture streams) and to gts.c "
        "'CalcUstmrAtFCount ... Qtime' (570 records / 98 streams, spread <= "
        "7 ms); slot bodies are not F3-labelled. prn_like (body[0]) is a PRN "
        "only on RM520NGL a08 firmware — LG290P truth rules it out on every "
        "other firmware; body_subtype_prefix_u32 (body[0:4] LE) exposes "
        "per-chipset equivalence classes. 0x19DE carries only GPS+GLONASS "
        "slots (plus the unidentified SDX7x types) even with Galileo+BeiDou+E6 "
        "RF active in the same window."
    ),
    source_url="",
    issues=(),
    primary_issue=None,
    # Top-level structural fields parsed from the 16B header + slot
    # dispatcher: version, total_slots, tick, header_word3, payload_size,
    # num_gps_slots, num_glo_slots, num_other_slots, slots. Per-slot fields (slot_id,
    # signature, slot_state, prn_like, body_nonzero_count,
    # body_subtype_prefix_u32, body_raw) are tracked under the slots[]
    # array but not double-counted at the record level.
    fields_identified=9,
    fields_parsed=9,
    field_invariants={
        # version byte is 1 across the entire RE corpus; non-1 records
        # would land in the registry's no-parser fallback.
        "version": {"enum": [1]},
        # Corpus-attested payload sizes.  The executable gate is the
        # self-describing slot walk (not this enum); a new composition of
        # known slot types parses and surfaces here as invariant drift.
        "payload_size": {"enum": [120, 536, 728, 848, 1136, 1208]},
        # total_slots is cross-checked against the wire by the slot walk
        # (it must consume the payload exactly).
        "total_slots": {"enum": [1, 5, 8, 24, 26, 28]},
        # GPS-slot array is always populated for valid records — the size
        # table guarantees ≥5 GPS slots on every accepted size variant.
        # NOTE: the invariant name must match a to_dict() key, NOT the
        # dataclass field name. The dataclass has a single `slots` field
        # that to_dict() segregates into `gps_slots` and `glonass_slots`
        # arrays for downstream consumer convenience; the invariant checker
        # uses to_dict() output, where `slots` doesn't exist, so declaring
        # this against `slots` would flag every record.
        "gps_slots": {"required_populated": True},
    },
)
def parse_0x19de(log_time: int, data: bytes) -> Diag0x19DE | None:
    """Parse a 0x19DE ME tracking-state payload (older label: LOG_GNSS_ME_GNSS_FIX_REPORT).

    Returns ``None`` on malformed input (too short, non-v1, an unknown
    slot signature, or a slot walk that does not consume the payload
    exactly) — the registry reports that drop loudly.  See module docstring for
    the full layout.
    """
    sz = len(data)
    if sz < HEADER_SIZE:
        return None

    # Explicit version gate — every byte-offset, size dispatch, and slot
    # signature in this parser assumes the v=1 layout. A future v=2
    # record could ship a different struct under the same 536/848/1136
    # payload size; without this gate it would silently mis-parse.
    # Layer-2 field_invariants surface the drift in audit reports but
    # don't return None at parse time (see registry.check_invariants).
    if data[0] != 1:
        return None

    version = data[0]
    total_slots = data[1]
    tick = unpack_from('<I', data, 8)[0]
    header_word3 = unpack_from('<I', data, 12)[0]

    # Self-describing walk: each slot's size comes from its signature; the
    # walk plus its zero pad to RECORD_ALIGN must consume the payload exactly.
    # Any mismatch returns None so the registry WARNs + tallies the drop.

    slots: list[GnssFixReportSlot] = []
    off = HEADER_SIZE
    for _ in range(total_slots):
        if off + 4 > sz:
            return None
        slot_size = SLOT_SIZE_BY_SIG.get(unpack_from('<H', data, off + 2)[0])
        if slot_size is None:
            return None
        if off + slot_size > sz:
            return None
        slots.append(_parse_slot(data, off, slot_size))
        off += slot_size
    end = -(-off // RECORD_ALIGN) * RECORD_ALIGN
    if end != sz or any(data[off:sz]):
        return None

    num_gps_slots = sum(1 for s in slots if s.signature == SIG_GPS)
    num_glo_slots = sum(1 for s in slots if s.signature == SIG_GLONASS)

    return Diag0x19DE(
        log_time=log_time,
        version=version,
        total_slots=total_slots,
        tick=tick,
        header_word3=header_word3,
        payload_size=sz,
        num_gps_slots=num_gps_slots,
        num_glo_slots=num_glo_slots,
        slots=slots,
        num_other_slots=total_slots - num_gps_slots - num_glo_slots,
    )
