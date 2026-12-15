"""0xB180 — LTE ML1 Neighbor Measurements packet (legacy mislabel `LtePdcpB180`).

A fixed header carrying the measured-carrier EARFCN, followed by a
variable-length array of fixed-stride per-neighbour measurement blocks.

### Naming

The legacy `LtePdcpB180` label was a band-wide guess from an early bulk
stub import ("LTE MAC/RLC/PDCP"). The canonical log name (listed below) is
**`LOG_LTE_ML1_NEIGHBOR_MEASUREMENTS_PACKET`** — an LTE **ML1** (layer-1
measurement) record, *not* a PDCP cipher log. The decoded structure (fixed
header + fixed-stride per-neighbour-cell entry array) matches the
ML1-neighbour-measurement name.

### Record structure (version 5; verified cross-vendor, cross-corpus)

A 12-byte header followed by `N` fixed 32-byte measurement blocks:

```
offset  0 : u8       version = 0x05
offset  1 : u8       subtag = 0x01 (736,295 of 736,296 corpus records)
offset  2 : u8[2]    reserved (zero)
offset  4 : u32 LE  earfcn       MEASURED-carrier EARFCN of this record's neighbours (see below)
offset  8 : u16 LE  cell_count_field = (N << 6) | low6
offset 10 : u8[2]    reserved (zero)
offset 12 : N x 32B  per-NEIGHBOUR blocks (pci/rssi/rsrp/rsrq/ttl/ftl_off — F3-GROUNDED, see below)
```

`N = (payload_size - 12) // 32`. Observed size classes 44/76/108/140/172/204/236 B
(N = 1..7). The count word at offset 8 is a **u16**: bits [15:6] hold `N` and
bits [5:0] a separate small value (6, 7, 8, 9 or 17 in the corpus, no F3 label,
kept raw). Byte 9 is non-zero on exactly the N >= 4 records, and `word >> 6 == N`
held on every record of a 72,449-record walk (738 of them with N >= 4). Read as
a u8 it looked like a count that wraps modulo 4, which is how earlier versions
read it. The gate is now exact: a record whose count word disagrees with its
size-derived N, by any number of blocks, is truncated and returns None.
`num_cells`/`cells` are the mechanical block count/slices; `neighbors` is
their F3-grounded decode, with unpopulated padding slots flagged
`populated=False`.

### Record structure (version 4 — older MDM9200 / Sierra MC7700 packing)

**v0x04 sub-layout byte 1 = 0x00 is a structurally distinct layout, seen only on the Sierra MC7700
(SWI9200X, MDM9200-era firmware)** — 276 records across 9 captures, three
firmware builds. (A second v0x04 sub-layout, byte 1 = 0x01, comes from the Foxconn
T77W595; see below.) Like the sibling 0xB17F
v0x03, it uses **16-bit identity fields where v0x05 uses 32-bit**, with an
8-byte header and a 28-byte (not 32-byte) block stride:

```
offset  0 : u32 LE  0x00000004   header tag (version=0x04; bytes 1..3 = 0)
offset  4 : u16 LE  earfcn       serving-frequency EARFCN (grounded below) — NOT the u32 v0x05 uses
offset  6 : u8       cell_count_field (raw; hi bits[7:6] track the neighbour count, low nibble a flag)
offset  7 : u8       reserved — 0x00 on 276/276 records
offset  8 : N x 28B  fixed-stride measurement blocks (trailing blocks may be zero-padding)
```

`N = (payload_size - 8) // 28`. Observed size classes 36/64/92/120 B (N = 1..4);
the 92/120 B records carry a single populated block plus zero-padding, so
`num_cells` (size-derived) over-counts real neighbours — a *mechanical* slice
count, exactly as for v0x05. Each 28-byte block ends in a duplicated 4-byte word
(`ff??????  ff??????`), the same signature v0x05 shows in its 32-byte blocks —
that pair is w5 == w6 (per-antenna ttl_ref_time), see below; v0x04 blocks share
the v0x05 word layout minus w7 (structural transfer).

Reading `earfcn` as v0x05's `u32@4` on a v0x04 frame yields a 7-digit garbage
channel number (e.g. 4,720,892 / 8,915,196) on all 276 v0x04 records, so every
field is version-gated.

#### v0x04 with 32-byte blocks (Foxconn T77W595) — sub-layout tag byte 1 = 0x01

Version 0x04 has **two** wire forms, told apart by byte 1 (the second byte of
the header tag, which v0x05 carries as a constant 0x01):

```
byte 1 = 0x00 : MC7700 / SWI9200X  8B header + N x 28B blocks (above)       284/284 corpus records
byte 1 = 0x01 : Foxconn T77W595    8B header + N x 32B blocks (v0x05 blocks) ~920 corpus records
```

The T77W595 (F0.0.0.6.5.VZ.017) form keeps the v0x04 header (u16 EARFCN @4 —
2300 on every record, count byte @6 = `(8 + 64*N) & 0xFF`, byte 7 = 0) but its
blocks are the full 32-byte v0x05 block, w7 trailer included (low byte
0x45/0xC5 on every block). Sizes 40/72 B (N = 1/2). Unlike the MC7700 form, its
count byte agrees with N on every record, so it gets the v0x05 `N mod 4` check.
Before parser v9 all of these records failed the 28B-stride gate and were
dropped.

Block fields transfer structurally from the F3-grounded v0x05 decode. On a
698-block sample, every block was in range (pci ≤ 503, rsrp in [-144,-40], rsrq in
(-30,0], rssi plausible), and w5 == w6 held on every block. The T77W595 plaintext F3 has no `Ngbr Cell` print
(those sites are legacy-QSR hashed). The serving cell's PCI is known
(`lte_ml1_cdb.c` `CDB get status [ LTE: pci <pci> fcn 2300 ]`), so on this
firmware the blocks are **measured** cells and can include the serving cell. Its block RSRP was compared with the nearest
`ML1 ASDiv: Filtered RSRP0` print, which comes within ~9 ms: 183 of 209 blocks fall within 3 dB, and the difference is centred near 0. That corroborates the scale but is not a 1:1 ground: RSRP0 is a
filtered rx0 value.

#### v0x04 byte 1 = 0x00 with 32-byte blocks (BandLuxe C505) — size-picked stride

The BandLuxe C505 (MDM9200, `QC_0_00016749_0_001_0030`) keeps the MC7700 header
tag `04 00 00 00` but sizes `8 + N x 32` (40/72/104 B). Each 32B block is the
MC7700 28B block (w0..w6: w0[9:20] = const 0x640, w4 = 0, w5 == w6, the pair
copies all hold) plus a 4B w7 that is uninitialised memory on the last block
(`dead00`, ASCII `LTE`, ...). Byte 1 cannot tell 28B from 32B, so the **size**
picks the stride; the two collide only at 232 B (8 x 28 = 7 x 32), which drops
with a WARN instead of guessing. The count byte @6 differs from the T77W595 form:
bits [7:6] count **populated** blocks mod 4 (`0x07`/`0x08` none, `0x47`/`0x48`
one) on every C505 record, so that is the gate.

**F3-grounded (PCI).** A stationary C505 correlation capture (Verizon B4, EARFCN 2050 == `$BREARFCN`,
serving PCI 221) carries plaintext `lte_ml1_cdb.c` `CDB get status [ LTE: pci %d
fcn 2050 ]` prints. All 19 populated blocks' PCIs match a same-PCI CDB print
within **<= 6 ms**; the shifted-PCI (+7) null matches **0/19** even at 20 s. The
serving PCI never appears in a block. RSRP -112..-120 dBm and RSRQ -18.6..-26.8 dB
are plausible weak neighbours (the build prints no `Ngbr Cell` RSRP line, so the
scales remain a structural transfer).

#### v0x04 grounding: in-capture 0xB0C0 (no F3 plane on MC7700)

The MC7700 / SWI9200X capture set carries no usable F3 plane, so no F3 oracle exists
for the MC7700 v0x04 form. The EARFCN is instead grounded on the **co-temporal 0xB0C0 (LTE RRC
Serving Cell Info)** record: across all 7 v0x04 captures that also carry 0xB0C0,
the 0xB180 v0x04 `u16@4` EARFCN equals the 0xB0C0 serving EARFCN in **100 %** of
captures — 2175 in five captures, 2300 in one. On the 2300 capture the sibling
0xB17F v0x03 decode gives cell `(2300, <pci>)` (earfcn 2300 == AT!GSTATUS), and
0xB0C0's own `pci` agrees.

### Record structure (version 2 — MDM9600 / Pantech UML290, parser v12)

```
offset 0 : u32 LE  0x00000002   header tag (version=0x02; bytes 1..3 = 0)
offset 4 : u16 LE  earfcn       measured carrier (== the F3 serving / "Adding layer" earfcn)
offset 6 : u16 LE  count word   N << 6 | low6 (low6 = 6 on every corpus record)
offset 8 : slots x 20B          the first N populated, the rest padding
```

637 records / 9 captures / two firmware builds, sizes 28..148 B, every one
`8 + 20 x slots`. Slots past N have w0..w3 zero and a w4 holding uninitialised
memory (417 of them); they decode as `populated=False`. The populated
slots are exactly the first N on 637/637. Block layout: see
`_decode_block_v2`.

Grounding:
- **Identity.** On the same tick, the PCI set of the N blocks equals the
  neighbour set of the co-emitted 0xB181 v0x01 record (its serving PCI
  removed) on 637/637. Counting the padding slots as cells breaks the match on
  417. The serving PCI never appears in a block. The F3 `lte_ml1_cdb.c` "Adding
  cell [ LTE: pci %d fcn %d ]" prints on this build name only one neighbour,
  and it appears in the blocks.
- **Measurements.** No print on this build carries neighbour RSRP or RSRQ.
  The co-emitted 0xB196 v0x01 record (not yet decoded by diaggrok) carries the
  serving cell and its neighbours as 24-byte rows at 1/16 dB. Its serving rows
  match the F3/CM-grounded 0xB17F v0x01 within a mean 0.10 dB (rsrp) and
  0.09 dB (rsrq). Its same-PCI neighbour rows, against these blocks on 1,295
  blocks:
  `rsrp = w1[0:9]/2 - 141`: median +0.25 dB, mean abs 1.18, 975 within 1 dB.
  `rsrq = w1[9:16]/4 - 30`: median +0.06 dB, mean abs 1.02, 959 within 1 dB.
  The ~1 dB spread is a filtered value against an instantaneous one. A 1/4-dB
  rsrp reading is off by 17 dB.
- `w1[23:28]` is a coarse copy of rsrp, `(rsrp_raw - 29) // 2` on 1284/1295.
  It is surfaced raw. It is not a second quantity.
- `ttl_ref_time_ant0/1` (w3/w4[11:30]) carry v0x05's w5/w6 signature: low 11
  bits 0x7FF and the two words equal on 1243/1295. This build prints no
  ttl_ref_time, so the names are a structural transfer.

The black-box oracle declines this version ("Unknown LTE ML1 Neighbor Meas packet version
0x02").

### Neighbour blocks — F3-GROUNDED on v0x05

Each block is one *neighbour* cell (the serving cell is never in it),
bit-packed in u32 words:

```
w0[0:9]   pci                       w0[9:20]  rssi  /16-110 dBm   w0[20:32] rsrp /16-180 dBm
w1[0:12]  == rsrp (copy)            w1[12:24] rsrp_alt_raw (CANDIDATE)   w2[0:12] == rsrp_alt
w2[12:22] rsrq /16-30 dB            w2[22:32] == rsrq (copy)
w3[0:10]  rsrq_alt_raw (CANDIDATE)  w3[10:20] == rsrq_alt        w3[20:32] RAW
w4[0:16]  ftl_off (s16)             w4[16:32] zero                w5[11:30] ttl_ref_time_ant0
w6[11:30] ttl_ref_time_ant1         w5/w6 [0:11]=0x7FF, [30:32] RAW flag bits;  w7 (v0x05 only) RAW trailer
```

**`ftl_off` (w4[0:16], s16).** Earlier versions read w4 as reserved; it is
zero on most blocks, but its low half is live on about 0.3 % of v0x05 records
(and on v0x04 too). It equals the `ftl_off` argument of the per-neighbour
`lte_ml1_md.c` print `Ngbr meas req (earfcn,pci) cp %d num tx %d ttl_ref_time
ant0 %d ant1 %d ftl_off %d` for the same `(earfcn, pci)`, which comes just before
the record: 663 of 663 blocks over five F3-bearing sessions on four chipset
families (LM960 SDX20, MC7411 MDM9250, CT2MHS01, EG18NA), with all five non-zero
values matched (29, -12, 435, -125, 133). F3 prints the value sign-extended to
32 bits (`4294967284` for -12); the record carries only the s16, and w4's high
half is zero on every corpus block. The same cell's `ftl_off` changes between
measurements (0, 29, 435 for one PCI), and each block matched its own co-temporal
print. The name is the firmware's own; the unit is not stated.

**Oracle — F3 co-emission, 1:1, same diag tick.** `lte_ml1_md.c` prints, per
neighbour per measurement, `Ngbr Cell %d LL RSRP (used=%d rx0 rx1) RSRQ (used=rx%d
rx0)` + `Ngbr Cell %d LL RSRQ (rx1) RSSI (comb rx0 rx1)` at the *same* diag
timestamp as the 0xB180 record; `Ngbr meas req (earfcn,pci) … ttl_ref_time ant0 ant1`
precedes it. Matched by format string (line numbers move across builds):

| capture (chipset) | blocks | pci | rsrp(used) | rsrq(used) | rssi(comb) |
|---|---|---|---|---|---|
| MC7411 (MDM9250, Sierra) | 203 | 203 | 203 (≤0.03 dB) | 203 | 203 |
| LM960 drive capture (SDX20, Telit) | 287 | 287 | 287 | 287 | 287 |
| T77W968 (SDX55, Foxconn) | 48 | 48 | 48 | 48 | 48 |

`rsrp`/`rsrq` follow the F3 `used=` chain (a `used=1` block carries rx1's value).
`ttl_ref_time_ant0` == F3 on 203/203 MC7411 blocks (19-bit; bits 30..31 are a
separate flag). Pair-B (`rsrp_alt_raw` / `rsrq_alt_raw`) is on the same scale and
equals pair-A on ~93 % of blocks but drifts ≤~1 dB on the rest with no F3 print
matching it (likely a filtered value) → CANDIDATE, surfaced raw.
Corpus: 31,946 populated v0x05 blocks / 20 modem families — pci ≤ 503 on 100 %,
rsrp ∈ [-144,-40] on 31,945, rssi plausible on 31,945, rsrq ∈ (-30,0] on 31,903.
In-capture `0x60` events: absent on the F3 capture.

**v0x04 (MC7700, 28 B = words 0..6, no w7):** pci / rsrp / rsrq / ttl fields and the
pair-copy invariants transfer *structurally* (no F3 plane on MDM9200), but
w0[9:20] sits at a constant 0x640 — not RSSI-shaped — so v0x04 surfaces it as
`w0_mid_raw`, not `rssi_dbm`. v0x04 block names are a structural transfer.

Because the blocks are neighbours, no single offset carries the serving PCI
alongside a neighbour PCI. The apparent "block-type tag" `byte[0]` (two
values) is the low byte of the two neighbour PCIs (and the order swaps between
records), and the duplicated
word-pair `[20:24] == [24:28]` is w5 == w6, the per-antenna ttl_ref_time pair.

### Header EARFCN is the MEASURED carrier, not the serving one

In idle-mode intra-frequency samples the measured and serving EARFCNs
coincide, but they need not: on an LM960 per-channel survey the header hops
2300 → 900 → 66911 within ~1 s — no serving cell changes that fast — and
**30/30** F3-joined blocks (9/9 distinct `(earfcn, pci)` pairs, six EARFCNs)
carry the same EARFCN in the co-temporal `Ngbr meas req (earfcn,pci)` print,
with 29/30 same-tick `Ngbr Cell %d LL RSRP` positive controls matching ≤0.07 dB.
One PCI appears on both 975 and 2050 (co-sited) and each block is attributed to
the right carrier. So `(pci, header earfcn)` is the correct neighbour identity
key (`wigle_direct=True`).

### EARFCN attribution

The u32 at byte-offset 4 was first identified as the **EARFCN** by DIAG×AT
correlation on an LM960A18 (SDX20, 180/185 = 97.3%) and re-validated
cross-modem (Sierra MC7411/EM7511 + Telit LM960). `to_dict()` emits an
`earfcn` key (never `config_word`).

Log name: LOG_LTE_ML1_NEIGHBOR_MEASUREMENTS_PACKET
Also known as: LOG_LTE_ML1_NEIGHBOR_MEASUREMENTS
"""
from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass
from struct import unpack_from
from typing import Any

from diaggrok.registry import register

# Structural constants for the version-5 neighbor-measurement array form.
_HEADER_LEN = 12
_ENTRY_STRIDE = 32
_STRUCT_VERSION = 0x05
# v0x04 — older MDM9200 / Sierra MC7700 packing: 8B header + 28B block stride,
# and a u16 EARFCN where v0x05 uses u32 (sibling-consistent with 0xB17F v0x03).
_HEADER_LEN_V4 = 8
_ENTRY_STRIDE_V4 = 28
_STRUCT_VERSION_V4 = 0x04
# v0x04 sub-layout tag (byte 1). 0x01 = Foxconn T77W595 32B (v0x05-shaped)
# blocks. 0x00 = MC7700-shaped blocks at a SIZE-picked stride: 28B (Sierra
# MC7700 / SWI9200X) or 32B (BandLuxe C505, the 28B block + a raw w7).
_V4_TAG_MC7700 = 0x00
_V4_TAG_T77W595 = 0x01
# v0x02 — MDM9600 / Pantech UML290: 8B header (u16 EARFCN @4, u16 count word
# @6 = N << 6 | low6) + 20B blocks (five u32 words). Slots past N are padding.
_STRUCT_VERSION_V2 = 0x02
_ENTRY_STRIDE_V2 = 20

logger = logging.getLogger(__name__)
_LAYOUT_ALARMS: Counter = Counter()


def _layout_alarm(data: bytes, why: str) -> None:
    """WARN on a dropped record, naming its layout and the reason. The
    registry's own WARN fires once per (code, version), so a new sub-layout of
    an already-seen version would otherwise go unreported."""
    key = (data[0], data[1] if len(data) > 1 else None, len(data), why)
    _LAYOUT_ALARMS[key] += 1
    n = _LAYOUT_ALARMS[key]
    if str(n).rstrip("0") != "1":   # log the 1st, 10th, 100th, ... per key
        return
    logger.warning(
        "diaggrok 0xB180 layout issue #%d: version=0x%02X len=%d — %s; "
        "dropping", n, data[0], len(data), why,
    )


def _bits(word: int, lo: int, width: int) -> int:
    return (word >> lo) & ((1 << width) - 1)


def _decode_block(block: bytes, rssi: bool) -> dict[str, Any]:
    """Decode one neighbour block (F3-grounded, see module docstring).

    Shared word layout (v0x05 32 B = 8 u32 words; v0x04 28 B = words 0..6):
      w0[0:9]   pci                  GROUND (F3 ``Ngbr Cell %d``)
      w0[9:20]  rssi  /16 - 110 dBm  GROUND on v0x05 (F3 ``RSSI comb``); RAW on v0x04
      w0[20:32] rsrp  /16 - 180 dBm  GROUND (F3 ``LL RSRP`` of the *used* rx chain); == w1[0:12]
      w1[12:24] rsrp_alt_raw         CANDIDATE (same scale, ≤~1 dB off; no F3 match) == w2[0:12]
      w2[12:22] rsrq  /16 - 30 dB    GROUND (F3 ``LL RSRQ`` of the *used* rx chain); == w2[22:32]
      w3[0:10]  rsrq_alt_raw         CANDIDATE (same scale; no F3 match) == w3[10:20]
      w3[20:32] w3_hi_raw            RAW (tracks RSRQ on an integer scale; unnamed)
      w4[0:16]  ftl_off (s16)        GROUND (F3 ``Ngbr meas req … ftl_off``); w4[16:32] zero
      w5[11:30] ttl_ref_time_ant0    GROUND (F3 ``Ngbr meas req … ttl_ref_time ant0``)
      w6[11:30] ttl_ref_time_ant1    GROUND (F3 ``… ant1``)
      w5/w6[0:11], [30:32]           RAW (0x7FF / 2-bit flag)
      w7 (32B blocks only)           RAW trailer (v0x05 / T77W595: low byte 0x45/0xC5;
                                     C505: uninitialised memory on the last block)
    ``rssi`` is False for MC7700-shaped blocks (28B MC7700 and 32B C505), whose
    w0[9:20] is a constant 0x640 -> surfaced as ``w0_mid_raw``, never ``rssi_dbm``.
    An all-zero leading 24 bytes marks an unpopulated (padding) slot -> ``populated=False``.
    """
    n = len(block) // 4
    w = unpack_from("<%dI" % n, block, 0)
    populated = _populated(block)
    out: dict[str, Any] = {"populated": populated}
    if not populated:
        return out
    out.update(
        pci=_bits(w[0], 0, 9),
        rsrp_dbm=_bits(w[0], 20, 12) / 16 - 180,
        rsrq_db=_bits(w[2], 12, 10) / 16 - 30,
        rsrp_alt_raw=_bits(w[1], 12, 12),
        rsrq_alt_raw=_bits(w[3], 0, 10),
        w3_hi_raw=_bits(w[3], 20, 12),
        ftl_off=unpack_from("<h", block, 16)[0],
        ttl_ref_time_ant0=_bits(w[5], 11, 19),
        ttl_ref_time_ant1=_bits(w[6], 11, 19),
        w5_flags_raw=(_bits(w[5], 0, 11), _bits(w[5], 30, 2)),
        w6_flags_raw=(_bits(w[6], 0, 11), _bits(w[6], 30, 2)),
    )
    if rssi:  # v0x05, and v0x04 sub-layout 0x01 (T77W595)
        out["rssi_dbm"] = _bits(w[0], 9, 11) / 16 - 110
    else:  # MC7700-shaped v0x04: bits 9..19 sit at a constant 0x640 — not RSSI-shaped
        out["w0_mid_raw"] = _bits(w[0], 9, 11)
    if n == 8:  # 32B block
        out["w7_raw"] = w[7]
    return out


def _populated(block: bytes) -> bool:
    return any(block[:24])


def _decode_block_v2(block: bytes) -> dict[str, Any]:
    """Decode one v0x02 (MDM9600) 20-byte neighbour block, since v12.

      w0[0:9]   pci                   == 0xB181 v0x01 neighbour set, same tick
      w0[15:17] w0_flags_raw          0b11 on every corpus block
      w0[17:24]                       == rsrp_raw (low 7 bits; a copy)
      w1[0:9]   rsrp  /2 - 141 dBm    vs 0xB196 v0x01 neighbour rows (see docstring)
      w1[9:16]  rsrq  /4 - 30 dB      == w1[16:23] (copy)
      w1[23:28] rsrp_coarse_raw       == (rsrp_raw - 29) // 2 on 1284/1295
      w1[28:32] w1_hi_raw             1 on every corpus block
      w2        w2_raw                0 except 3 blocks
      w3[11:30] ttl_ref_time_ant0     structural transfer from v0x05 w5
      w4[11:30] ttl_ref_time_ant1     structural transfer from v0x05 w6
      w3/w4[0:11], [30:32]            RAW (0x7FF / 0)

    A padding slot (past the count word's N) has w0..w3 zero. Its w4 holds
    uninitialised memory, so it is returned as ``populated=False`` with that
    word raw.
    """
    w = unpack_from("<5I", block, 0)
    if not any(block[:16]):
        return {"populated": False, "w4_raw": w[4]}
    rsrp_raw = _bits(w[1], 0, 9)
    return {
        "populated": True,
        "pci": _bits(w[0], 0, 9),
        "rsrp_dbm": rsrp_raw / 2 - 141,
        "rsrq_db": _bits(w[1], 9, 7) / 4 - 30,
        "rsrp_coarse_raw": _bits(w[1], 23, 5),
        "w0_flags_raw": _bits(w[0], 15, 2),
        "w1_hi_raw": _bits(w[1], 28, 4),
        "w2_raw": w[2],
        "ttl_ref_time_ant0": _bits(w[3], 11, 19),
        "ttl_ref_time_ant1": _bits(w[4], 11, 19),
        "w3_flags_raw": (_bits(w[3], 0, 11), _bits(w[3], 30, 2)),
        "w4_flags_raw": (_bits(w[4], 0, 11), _bits(w[4], 30, 2)),
    }


@dataclass
class Diag0xB180:
    """0xB180 — LTE ML1 Neighbor Measurements packet.

    `earfcn` is the u32-LE at byte-offset 4 (u16 on v0x04; DIAG×AT-validated).

    For version-5 records sized `12 + 32*N`, the body is split into `N`
    fixed 32-byte measurement blocks (`cells`); `num_cells` is the
    authoritative block count `(payload_size - 12) // 32`. `neighbors` is the
    per-block decode — one F3-grounded NEIGHBOUR cell per block, all on the
    header `earfcn` (the measured carrier); padding slots are
    `populated=False`. A short or non-aligned payload — or a v0x05 one whose
    u16 count word @8 (bits [15:6]) disagrees with N — is truncated, so the
    parser returns None. `subtag` is header byte 1 (0x01 on v0x05; the
    v0x04 sub-layout tag). `cell_count_field` is the u16 @8 on v0x05 and the
    u8 @6 on v0x04, raw.
    """
    log_time: int
    version: int
    subtag: int
    earfcn: int
    num_cells: int
    cell_count_field: int
    cells: list[bytes]
    neighbors: list[dict[str, Any]]
    data_density: float
    payload_size: int
    body_raw: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Diag0xB180",
            "log_time": self.log_time,
            "version": self.version,
            "subtag": self.subtag,
            "earfcn": self.earfcn,
            "num_cells": self.num_cells,
            "cell_count_field": self.cell_count_field,
            "cells": self.cells,
            "neighbors": self.neighbors,
            "data_density": self.data_density,
            "payload_size": self.payload_size,
            "body_raw": self.body_raw,
        }


# Emission hardware-validated on a connected EG25-G.

@register(
    0xB180,
    name="0xB180",
    # WiGLE-direct: per-neighbour rsrp/rssi are F3-grounded, i.e. a WiGLE
    # `signal` (RSSI column); identity joins via (pci, header earfcn) ->
    # 0xB0C0 SIB1 exactly like siblings 0xB192/0xB195 (v0x05 only).
    wigle_direct=True,
    wigle_roles=("signal", "pci-earfcn-bridge", "rat-context"),
    description="0xB180 — LTE ML1 Neighbor Measurements packet (per-neighbour pci/rsrp/rsrq/rssi blocks, F3-grounded; v0x05: 12B header + N×32B blocks; v0x04: 8B header + N×28B blocks (MC7700, byte 1 = 0x00), N×32B MC7700-shaped blocks (C505, byte 1 = 0x00, size-picked) or N×32B blocks (T77W595, byte 1 = 0x01), u16 earfcn)",
    version=12,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "Three versions keyed on byte 0. v0x05: 12B header (u32@4 earfcn, first "
        "attributed by LM960A18 DIAG×AT correlation, 180/185) + N×32B blocks. "
        "v0x04 byte 1 = 0x00 (older MDM9200 / Sierra MC7700 packing, exclusively MC7700 / "
        "SWI9200X, 276 records / 9 captures): 8B header with a u16@4 EARFCN + "
        "N×28B blocks; a second v0x04 sub-layout (byte 1 = 0x01, Foxconn "
        "T77W595, ~920 records) has the same 8B header with v0x05-shaped 32B "
        "blocks and the N-mod-4 count bits at byte 6; a third (byte 1 = 0x00 at "
        "8 + N×32, BandLuxe C505 MDM9200) is the 28B MC7700 block + a raw w7, "
        "its PCI F3-grounded 19/19 within 6 ms on lte_ml1_cdb.c 'CDB get status "
        "[ LTE: pci %d ]' (PCI+7 null 0/19). Each block is one NEIGHBOUR cell: pci w0[0:9], rssi "
        "w0[9:20]/16-110, rsrp w0[20:32]/16-180, rsrq w2[12:22]/16-30, "
        "ttl_ref_time w5/w6[11:30]; on v0x05 these are F3-grounded 1:1 on the "
        "same diag tick against lte_ml1_md.c 'Ngbr Cell' prints on MC7411 "
        "(203/203), LM960 (287/287) and T77W968 SDX55 (48/48). The header "
        "EARFCN is the measured carrier: on an LM960 per-channel survey 30/30 "
        "F3-joined blocks carry the EARFCN of the co-temporal 'Ngbr meas req "
        "(earfcn,pci)' print. v0x04 has no F3 plane (pre-QSH), so its EARFCN is "
        "grounded on the co-temporal 0xB0C0 serving-cell record: u16@4 == the "
        "0xB0C0 serving EARFCN in 100% of the 7 shared captures (2175 x5, 2300 "
        "x1), consistent with the sibling 0xB17F v0x03 decode (2300 == "
        "AT!GSTATUS); v0x04 block fields are a structural transfer. "
        "The v0x05 count @8 is a u16 (N << 6 | low6): "
        "byte 9 is non-zero on exactly the N >= 4 records and word >> 6 == N on "
        "72,449/72,449 walked records. w4[0:16] is an s16 equal to the ftl_off "
        "of the co-temporal 'Ngbr meas req (earfcn,pci) ... ftl_off %d' print "
        "for the same cell on 663/663 blocks (five sessions, four chipset "
        "families, every non-zero value). v0x02 (v12, MDM9600 Pantech UML290, "
        "637 records / 9 captures): 8B header (u16@4 earfcn, u16@6 = N << 6 | 6) "
        "+ slots of 20B; the first N are populated, the rest padding. Block "
        "pci w0[0:9]: each record's set == the 0xB181 v0x01 neighbour set of "
        "the same tick 637/637. rsrp w1[0:9]/2-141 and rsrq w1[9:16]/4-30 vs the "
        "same-PCI 0xB196 v0x01 neighbour row (scale anchored on the serving row, "
        "which matches the F3/CM-grounded 0xB17F v0x01 within 0.1 dB): median "
        "+0.25 / +0.06 dB, mean abs 1.18 / 1.02 dB over 1,295 blocks (filtered "
        "vs instantaneous). The black-box oracle declines v0x02. Payloads that are not exactly "
        "header + N whole blocks, or whose count word disagrees with N, return "
        "None (registry warning)."
    ),
    source_url="",
    issues=(),
    primary_issue=None,
    fields_identified=13,
    fields_parsed=13,
    # byte-0 is the version (low byte of the u32 header tag 0x0000VVVV).
    # Corpus byte-0 at size>4 = {0x04, 0x05}; v0x05 decodes as the 12B header
    # + N×32B cell array, v0x04 as the 8B header + N×28B array with a u16@4
    # earfcn. Both gated below.
    field_invariants={"version": {"enum": [0x02, 0x04, 0x05]}},
)
def parse_0xb180(log_time: int, data: bytes) -> Diag0xB180 | None:
    if len(data) < 1:
        return None
    version = data[0]
    if version not in (0x02, 0x04, 0x05):
        return None
    if version == _STRUCT_VERSION_V2:
        return _parse_v2(log_time, data)

    # The payload must be exactly header + N whole
    # blocks (v0x05 12 + 32*N, v0x04 8 + 28*N). The block count has no explicit
    # length field, so a short or non-aligned payload is truncated (the last
    # block would be cut) — return None (registry warning) instead of a stub
    # record with num_cells=0. v0x05 additionally packs N mod 4 in bits [7:6]
    # of byte 8; a disagreement means whole blocks are missing -> None.
    # v0x04 byte 1 selects the block stride (28B MC7700 / 32B T77W595); the
    # 32B form carries the same N-mod-4 count bits as v0x05, at byte 6.
    # v0x04 byte 1 = 0x00 (MC7700-shaped blocks) picks its stride from the
    # size: 8 + N x 28 (MC7700) or 8 + N x 32 (C505). The two collide only at
    # 232 B (N = 8 / 7), which drops loudly rather than guess. The C505 count
    # byte's bits [7:6] count POPULATED blocks (mod 4), checked below.
    # count_rule: "exact" = the v0x05 u16 count word @8, bits [15:6] == N;
    # "n" = u8 bits [7:6] == N mod 4; "populated" = == populated mod 4.
    count_at: int | None = None
    count_rule = "n"
    rssi = True
    if version == _STRUCT_VERSION:
        hdr_len, stride, count_at, count_rule = _HEADER_LEN, _ENTRY_STRIDE, 8, "exact"
    else:
        hdr_len = _HEADER_LEN_V4
        tag = data[1] if len(data) > 1 else None
        if tag == _V4_TAG_T77W595:
            stride, count_at = _ENTRY_STRIDE, 6
        elif tag == _V4_TAG_MC7700:
            rssi = False
            body = len(data) - hdr_len
            fits = [s for s in (_ENTRY_STRIDE_V4, _ENTRY_STRIDE)
                    if body >= 0 and body % s == 0]
            if body > 0 and len(fits) == 2:
                _layout_alarm(data, "v0x04 byte 1 = 0x00 size is ambiguous: tiles as both "
                                    f"8 + {body // 28} x 28B (MC7700) and 8 + {body // 32} x 32B (C505)")
                return None
            stride = fits[0] if fits else _ENTRY_STRIDE_V4
            if stride == _ENTRY_STRIDE:
                count_at, count_rule = 6, "populated"
        else:
            shown = "missing" if tag is None else f"0x{tag:02X}"
            _layout_alarm(data, f"unknown v0x04 sub-layout tag {shown} (byte 1; known 0x00 = "
                                "28B or 32B MC7700-shaped blocks, 0x01 = 32B blocks)")
            return None
    if len(data) < hdr_len or (len(data) - hdr_len) % stride:
        strides = "28B or 32B" if not rssi else f"{stride}B"
        _layout_alarm(data, f"len is not {hdr_len} + N x {strides} blocks (truncated or unknown size)")
        return None
    num_cells = (len(data) - hdr_len) // stride
    if count_at is not None and count_rule == "exact":
        word = unpack_from("<H", data, count_at)[0]
        if (word >> 6) != num_cells:
            _layout_alarm(data, f"count word @{count_at} = 0x{word:04X} claims N={word >> 6}, "
                                f"size gives N={num_cells} (bits [15:6])")
            return None
    elif count_at is not None:
        if count_rule == "n":
            want, what = num_cells, f"N={num_cells}"
        else:
            want = sum(_populated(data[hdr_len + stride * k: hdr_len + stride * (k + 1)])
                       for k in range(num_cells))
            what = f"{want} populated of N={num_cells} blocks"
        if (data[count_at] >> 6) != want % 4:
            _layout_alarm(data, f"count byte @{count_at} = 0x{data[count_at]:02X} disagrees "
                                f"with {what} (bits [7:6] mod 4)")
            return None

    # EARFCN — version-specific width. v0x05 (modern silicon) reads the
    # DIAG×AT-validated u32@4; v0x04 (older MDM9200 / Sierra MC7700 packing)
    # reads a u16@4. Applying v0x05's u32@4 to a v0x04 frame yields a 7-digit
    # garbage channel number on all 276 v0x04 corpus records (cf. the sibling
    # 0xB17F v0x03 layout).
    if version == _STRUCT_VERSION_V4:
        earfcn = unpack_from('<H', data, 4)[0]
    else:
        earfcn = unpack_from('<I', data, 4)[0]

    nonzero = sum(1 for b in data[2:] if b != 0)
    density = round(nonzero / max(len(data) - 2, 1), 2)

    # Structural decode. v0x05: 12B header + N×32B blocks. v0x04: 8B header
    # + N×28B blocks. `cell_count_field` is the redundant/derived
    # count, surfaced RAW — the u16 word at offset 8 for v0x05, the u8 at
    # offset 6 for v0x04's shorter header (byte 7 is zero on every v0x04
    # corpus record, none of which counts 4 or more blocks, so a v0x04 u16
    # read cannot be told from a u8 one). The authoritative block count is
    # size-derived (a MECHANICAL slice count — for v0x04 the 92/120 B records
    # zero-pad, so it can over-count real neighbours; see docstring).
    if version == _STRUCT_VERSION:
        cell_count_field = unpack_from("<H", data, 8)[0]
    else:
        cell_count_field = data[6]
    cells: list[bytes] = [
        data[hdr_len + stride * k : hdr_len + stride * (k + 1)]
        for k in range(num_cells)
    ]

    neighbors = [_decode_block(c, rssi) for c in cells]

    return Diag0xB180(
        log_time=log_time,
        version=version,
        subtag=data[1],
        earfcn=earfcn,
        num_cells=num_cells,
        cell_count_field=cell_count_field,
        cells=cells,
        neighbors=neighbors,
        data_density=density,
        payload_size=len(data),
        body_raw=data[1:],
    )


def _parse_v2(log_time: int, data: bytes) -> Diag0xB180 | None:
    """v0x02 (MDM9600): 8B header + slots x 20B; the count word gives N (v12).

    The size gives the slot count. The u16 count word @6 holds N << 6 | low6
    (low6 = 6 on every corpus record), and N is the number of populated
    leading slots. A size that does not tile, or an N that disagrees with the
    populated slots, drops with a WARN.
    """
    hdr_len, stride = _HEADER_LEN_V4, _ENTRY_STRIDE_V2
    if len(data) < hdr_len or (len(data) - hdr_len) % stride:
        _layout_alarm(data, f"len is not {hdr_len} + N x {stride}B blocks (truncated or unknown size)")
        return None
    num_cells = (len(data) - hdr_len) // stride
    cell_count_field = unpack_from("<H", data, 6)[0]
    cells = [data[hdr_len + stride * k: hdr_len + stride * (k + 1)] for k in range(num_cells)]
    neighbors = [_decode_block_v2(c) for c in cells]
    live = cell_count_field >> 6
    flags = [n["populated"] for n in neighbors]
    if live > num_cells or flags != [True] * live + [False] * (num_cells - live):
        _layout_alarm(data, f"count word @6 = 0x{cell_count_field:04X} claims N={live}, "
                            f"populated slots are {flags}")
        return None
    nonzero = sum(1 for b in data[2:] if b != 0)
    return Diag0xB180(
        log_time=log_time,
        version=_STRUCT_VERSION_V2,
        subtag=data[1],
        earfcn=unpack_from("<H", data, 4)[0],
        num_cells=num_cells,
        cell_count_field=cell_count_field,
        cells=cells,
        neighbors=neighbors,
        data_density=round(nonzero / max(len(data) - 2, 1), 2),
        payload_size=len(data),
        body_raw=data[1:],
    )
