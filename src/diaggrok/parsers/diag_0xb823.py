"""0xB823 — LOG_NR5G_RRC_SERVING_CELL_INFO (NR5G RRC serving-cell snapshot).

Layout from a corpus body-walk: 326 records over 51 captures / 5 models (rm520,
em9291, em9190, rm500q, one unidentified drive). The versions are
distinguished by byte-0, with different field *presence* (not just offsets):

    byte-0   size   records
    0x04     38     127
    0x02     49     199

**Version 4 (38 bytes):**

    [0]      u8     version (4)
    [1]             minor high byte (0x00 corpus-wide)
    [2:4]    u16le  version_major    (MAJOR version; 0 on v4)
    [4:6]    u16le  pci          (physical cell id, 0..1007)
    [6:10]   u32le  nr_arfcn     (carrier / DL NR-ARFCN)
    [10:14]  u32le  nr_arfcn_2   (second frequency — UL or SSB ARFCN; the
                                  spacing from nr_arfcn varies across the
                                  corpus (~3 MHz .. ~400 MHz), so the exact
                                  DL/UL/SSB role is not pinned — value kept raw)
    [14:16]  u16le  dl_bandwidth (raw; {10,15,100} match NR channel BW in MHz)
    [16:18]  u16le  ul_bandwidth (symmetric with dl_bandwidth across corpus)
    [18:22]  u32le  nci          (NR Cell Identity low word)
    [22:26]  u32le  word_22      ({0, 1, 3, 4} across corpus — unlabelled, left raw)
    [26:38]  bytes  tail_raw     (12-byte trailer — see "Trailer" below):
      [26:32]  bytes  tail_0_5_raw (unlabelled)
      [32:36]  u32le  tac          (NR Tracking Area Code, 24-bit)
      [36:38]  u16le  nr_band      (NR operating band number)

**Version 2 (49 bytes):** the same logical record with an NCGI block inserted
and a wider front header. v2 = v4 + 11 bytes:

    [0]      u8     version (2)
    [1:7]           sub-header (00 03 00 01 01 00 in-corpus): [1] minor high
                    byte, [2:4] u16le version_major (3), [4:7] 01 01 00 (unlabelled)
    [7:9]    u16le  pci
    [9:17]   u64le  cell_global_id  (60-bit NR Cell Global Identity, the same
                                  field and packing as sibling 0xB821 v17+:
                                  bits [59:36] PLMN-Identity (TS 24.008 TBCD),
                                  bits [35:0] the 36-bit NCI; decoded into
                                  ncgi_mcc / ncgi_mnc / ncgi_nci)
      [9:13]   u32le  (low dword  — NCI bits [31:0]; equals the late nci below)
      [13:17]  u32le  ncgi_marker (high dword = PLMN << 4 | NCI bits [35:32];
                                  kept raw for back-compat. It is NOT a format
                                  marker: its value is the carrier's PLMN plus
                                  one NCI nibble, so it changes with operator
                                  and NCI prefix — see "NCGI" below.)
    [17:21]  u32le  nr_arfcn
    [21:25]  u32le  nr_arfcn_2
    [25:27]  u16le  dl_bandwidth
    [27:29]  u16le  ul_bandwidth
    [29:33]  u32le  nci          (canonical late copy — present in both versions)
    [33:37]  u32le  word_22      (the v2 analogue of v4's word_22)
    [37:49]  bytes  tail_raw     (the same 12-byte trailer as v4: tail_0_5_raw,
                                  tac @43, nr_band @47)

**Version 0 (46 bytes) — TCL MW513U (SDX62):** the 49 B layout without the
3-byte sub-header, so every field after ``version_major`` sits 3 bytes earlier.
The version tuple is (major 3, minor 0). Two records / 2 captures, one cell.

    [0]      u8     version (0)
    [2:4]    u16le  version_major (3; gated, so a zero-filled buffer is refused)
    [4:6]    u16le  pci
    [6:14]   u64le  cell_id_merged  (PLMN << 36 ORed with NCI << 28; see below)
    [14:18]  u32le  nr_arfcn
    [18:22]  u32le  nr_arfcn_2
    [22:24]  u16le  dl_bandwidth
    [24:26]  u16le  ul_bandwidth
    [26:30]  u32le  nci          (NR Cell Identity low word)
    [30:34]  u32le  word_22
    [34:46]  bytes  tail_raw     (the same 12-byte trailer)

``cell_id_merged`` is **not** a 60-bit NCGI. This firmware places the 36-bit NCI
left-aligned (``<< 28``) over the PLMN (``<< 36``), so the two overlap and the
PLMN cannot be read back. The same u64 in 0xB821 on this modem matches
``PLMN << 36 | NCI << 28`` bit for bit against the SIB1 PLMN and cellIdentity on
both cells that carry one, and never matches the normal packing. The top nibble
lies above the PLMN, so with the late ``nci`` it gives the full 36-bit NCI:
``ncgi_nci``, emitted only when all its bits are set in the merged word. No
PLMN is emitted on this version. (On v0x02 / v0x03 the shared ``decode_ncgi``
refuses a word packed this way; none has been seen there.)

Cross-checks that anchor the layout: (1) the same physical cell (one PCI) is
logged as v4 by RM500Q and v2 by EM9291 with byte-identical nr_arfcn /
nr_arfcn_2 / nci; (2) in every v2 record the early nci (@9) equals the late nci
(@29); (3) the per-version size gate ({v0:46, v4:38, v2/v3:49}) rejects cross-version
residue. The detector keys on byte-0 + size only — never on any NCGI / cell
value — so it recognises every cell, not one operator's.

**NCGI.** ``[9:17]`` is one little-endian u64, the 60-bit NCGI. Earlier
prose read its high dword as an "NCGI marker" whose upper 16 bits (``0x0130``)
were "stable" and lower 16 "cell-specific". The high dword is in fact
``PLMN << 4 | NCI[35:32]``: ``0x0130`` is TBCD octet ``0x13`` (MCC digits 3, 1)
plus MNC digit 3 = 0, stable only because every capture is a US 31x carrier
with a 3-digit MNC ending in 0. The "cell-specific" low half is the rest of the
MNC plus MCC digit 3 and one NCI nibble. Grounding: a full corpus walk
(117 captures, all 502 v2/v3 records) found 0 records with bits
63:60 set, 0 with non-BCD PLMN nibbles and 0 whose low dword differs from the
late nci. The four observed high dwords decode to PLMNs 310-260 (272 records /
44 cells), 310-410 (87 / 28), 311-480 (142 / 6) and 313-100 (1 / 1): one value
per PLMN across 79 cells, never one per cell. The 311-480 cell's co-temporal F3
``5G-NR CID Update`` prints ``MCC=[3 1 1]``, and the black-box oracle's 36-bit cell id for the
v0x03 n41 carriers carries the NCI nibble that sits in the high dword's low
4 bits.

**Version 3 (49 bytes) — SDX72 (Foxconn T99W640):** byte-for-byte the same
49 B layout as v2; only byte-0 (the release minor) differs (3 vs 2). The
modem reports its own chipset id as ``qcom-sdx75m``, but that is the firmware's
build-family string. The silicon is SDX72, per the vendor hardware design guide
of its FN990B twin. One v3 record is
byte-identical to the in-corpus v2 EM9291 record except byte-0, and another
carries PCI <pci> / NR-ARFCN 521310 / NCI <nci> — the exact T-Mobile n41
cell hardware-verified on the v4 path (RXM-G1). All hold the structural
invariants (early-nci == late-nci, sub-header ``00 03 00 01 01 00``); they
share one ncgi_marker because they share a PLMN and NCI prefix, not because the
field is a corpus constant (see "NCGI" above).

**Version-tuple note:** byte-0 is not the only version field. The record opens
with two little-endian 16-bit fields — ``u16@0`` = release MINOR (what this
module calls ``version``) and ``u16@2`` = the MAJOR version, surfaced as
``version_major``. It is derived from the bytes: ``u16@2`` changes
exactly when the layout changes (0 on the 38 B layout, 3 on the 49 B one),
while byte-0 changes 2 -> 3 inside the same 49 B layout. So v4 = (0,4),
v0 = (3,0), v2 = (3,2), v3 = (3,3) as (major, minor). This module keys on the minor (byte-0), which disambiguates
all observed layouts; if a future record ever shows a major-0 49 B form (a
hypothetical (0,2) colliding with v2's (3,2) on byte-0), the gate should
become a ``(major, minor)`` pair key.

**F3-VERDICT v0x02: GROUND (pci, nr_arfcn) — SDX62.** An RM520N-GL capture
with 100%-resolved F3 prints, co-temporal with **every** v0x02 record (Δ sub-ms
at 17.24 ns/tick), the CM-layer site ``tm_cm_iface_nonship.c:293  5G-NR CID
Update: … Freq=<nr_arfcn> PSC=<pci>`` for both cells in the capture::

    pci=<pci> nr_arfcn=501390  <->  "CID Update: TAC=<tac> Freq=501390 PSC=<pci> MCC=[3 1 0]"  (Δ~0.42 ms)
    pci=<pci> nr_arfcn=647328  <->  "CID Update: TAC=<tac> Freq=647328 PSC=<pci> MCC=[3 1 1]"  (Δ~0.98 ms)

The firmware's own ``Freq``/``PSC`` args match the v0x02 decode exactly.
Independently corroborated by the black-box oracle's NR-RRC ASN.1 decode of the
same capture, which reports serving ``physCellId <pci>`` (the other two decoded PCIs
are measurement-report neighbours). F3 contradicts no field. The CM layer
reports the NR cell id as the ``CID=0xFFFFFFFF`` sentinel (see the co-temporal
``tm_cm_iface_nonship.c:147 … CID=4294967295``), so F3 does not print the NCI
integer; ``nci`` is verified by AT/oracle/QMI and the sibling 0xB825. A numeric
F3-correlation ranking on this capture surfaced only coincidental matches on
tail offsets, so the plaintext co-temporal text is the real witness.

**F3-VERDICT v0x00: GROUND (pci, nr_arfcn, tac top octet) — SDX62 MW513U.**
Under 1 ms after the one record whose capture carries F3, the CM layer prints
``tm_cm_iface_nonship.c:293  5G-NR CID Update: TAC=<tac top octet>
Freq=<nr_arfcn> PSC=<pci> MCC=[...]``, equal to the decode on all three. On both
records the co-captured 0xB825 gives the same PCI, NR-ARFCN and band, and the
cell's SIB1 (black-box oracle) gives the same TAC, band, low 32 bits of the NCI
and, as its UL point A, ``nr_arfcn_2``. ``word_22`` (4) and tail[0:6] stay raw.

**F3-VERDICT v0x04: GROUND (pci, nr_arfcn) — SDX55.** An RXM-G1 capture with
100%-resolved F3 prints, co-temporal with every v0x04 record (delta < 0.5 s;
158 prints bracket the 2 records), the NR5G ML1 site ``gts.c:2660``
(subsystem 85 = NR5G)::

    Proc NR5G. Sub %u Val %u %u BS %u TA %ld PCI %u %lu QT 0x%lx%08lx
    -> "Proc NR5G. Sub 0 Val 0 0 BS 0 TA 0 PCI <pci> 521310 QT 0x..."

The firmware's own ``PCI %u %lu`` args are ``<pci>`` and ``521310`` — matching
the v0x04 decode ``pci=<pci>`` / ``nr_arfcn=521310`` exactly. Independently
corroborated by the black-box oracle's NR-RRC ASN.1 decode of the same capture, which
reports serving ``physCellId <pci>`` (the other two decoded PCIs are
measurement-report neighbours). As on v0x02, F3 does not witness ``nci`` (the
ML1/CM layers print the CID sentinel, not the NCI integer) — ``nci`` is
verified by AT/oracle/QMI and the sibling 0xB825. The v0x04 F3 site is the
ML1-layer ``gts.c``, distinct from the v0x02 CM-layer ``tm_cm_iface_nonship.c``
witness above — same fields, different print sites on different silicon, which
is why each version is grounded on its own.

**F3-VERDICT v0x03: GROUND (pci, nr_arfcn, nr_arfcn_2=UL, dl/ul_bw, nci)
via the black-box oracle + an AT survey; no F3 in the v0x03 captures.** The two available
v0x03 captures (SDX72 Foxconn T99W640 on T-Mobile — a cell-site survey and a
bring-up run) hold five v0x03 records over three distinct cells, every one on
PLMN 310-260. Two independent sources agree on every field:

* **The black-box oracle's NR-RRC ASN.1 SCell Info** decodes, from the survey capture, the
  serving cell's two aggregated n41 carriers::

      NR RRC SCell Info: NR-ARFCN 501390/499374  BW 100/100  Band 41  PCI <pci>  xCID <nci>
      NR RRC SCell Info: NR-ARFCN 521310/519324  BW  90/90   Band 41  PCI <pci>  xCID <nci>

  matching the v0x03 decode exactly — carrier[0] ↔ record {pci=<pci>,
  nr_arfcn=501390, nr_arfcn_2=499374, dl/ul_bw=100, nci=<nci>} and
  carrier[1] ↔ {pci=<pci>, nr_arfcn=521310, nr_arfcn_2=519324, dl/ul_bw=90,
  nci=<nci>}. The oracle's cell id low-32 == the decoded ``nci`` on both.
* **The AT cell-site survey** run alongside independently reports the same n41
  serving cell — ``pci=<pci>``, two carriers ``nr_arfcn_dl/ul =
  501390/499374`` and ``521310/519324`` — matching pci / nr_arfcn (DL) /
  nr_arfcn_2 (UL) exactly.

Two consequences specific to v0x03:

* ``nr_arfcn_2`` is **the UL NR-ARFCN** — pinned by the oracle's SCell DL/UL pair
  and the AT survey's ``nr_arfcn_ul`` (exact on both carriers). The generic
  "role not pinned (DL/UL/SSB)" note applies to v0x02/v0x04, whose captures
  have no UL cross-check; on v0x03 it is UL. (The field is still decoded raw
  and named ``nr_arfcn_2``.)
* ``nci`` is **witnessed on v0x03** (the oracle's cell id), unlike v0x02/v0x04 where
  the CM/ML1 layers print the ``0xFFFFFFFF`` CID sentinel.

**F3 (0x79/0x99/0x92) is absent** in both v0x03 captures — they were
survey/bring-up runs with no QSH F3 maskset armed. The survey shows 40003
``0x98 DIAG_MULTI_RADIO`` frames, none wrapping F3 (0x79 / 0x99 / 0x92 counts
are all 0); the bring-up capture has no F3 at all. A future F3-armed T99W640
capture could pin the firmware print site (CM ``tm_cm_iface_nonship.c`` as on
v0x02, or ML1 ``gts.c`` as on v0x04), but the oracle's RRC ASN.1 decode already
grounds every field.

**Trailer.** The 12-byte ``tail_raw`` (``rr rr rr rr rr rr | tt tt tt 00 |
bb 00``) has the same shape in every version, and two of its fields have labels:

* ``tac`` = u32le tail[6:10], the 24-bit NR Tracking Area Code. On an RXM-G1
  v0x04 n41 cell the field equals, as an integer, both the firmware's own F3
  ``TAC: … TAC=<tac>; TAC_str=<tac>`` and the TAC that ``AT+C5GREG`` returns
  in the same capture. The RM520N-GL CM-layer print ``5G-NR CID Update:
  TAC=%d`` shows only the TAC's top octet, which agrees with this field on both
  cells of its capture.
* ``nr_band`` = u16le tail[10:12], the NR operating band (41 / 77 / 25 / 5 …).
  It sits in the 3GPP band whose DL NR-ARFCN range holds ``nr_arfcn`` on every
  record, and the oracle's v0x03 SCell Info prints the same ``Band 41``.
* ``tail_0_5_raw`` = tail[0:6] has no label in F3, 0x60 (absent in both
  F3-armed captures) or AT, so it stays raw.

``tail_raw`` is kept whole for back-compat. ``word_22`` (live, {0, 1, 3, 4}) and
``version_major`` are surfaced raw as well; earlier versions of this parser read
past all four. A shared size
does not imply a shared format, so layout is dispatched on byte-0 (the version)
and size is gated to the per-version length as corroboration.

Log name: NR5G RRC Serving Cell Info
Also known as: LOG_NR5G_RRC_SERVING_CELL_INFO
"""
from __future__ import annotations

from dataclasses import dataclass
from struct import unpack_from
from typing import Any, Optional

from diaggrok.parsers.diag_0xb821 import decode_ncgi
from diaggrok.registry import register

# byte-0 (release MINOR; see version-tuple note below) → exact payload size
# observed in-corpus (used as a gate). v0x02 (SDX62/SDX65) and v0x03 (SDX72
# Foxconn T99W640) share the same 49 B layout — only the minor version byte differs.
# This gate is the whole detector: no NCGI / cell value is ever matched.
# v0x00 (SDX62 TCL MW513U) is the 49 B layout minus its 3-byte sub-header.
_B823_SIZE_BY_VERSION = {0x00: 46, 0x04: 38, 0x02: 49, 0x03: 49}
# v0x00 also needs its MAJOR version: byte-0 == 0 alone matches a zeroed buffer.
_B823_V0_MAJOR = 3


def _nci_from_merged(merged: int, nci_low: int) -> Optional[int]:
    """36-bit NCI from v0x00's merged u64 (PLMN << 36 | NCI << 28) + the late nci.

    Bits 63:60 of the merged word are the NCI's top nibble, clear of the PLMN.
    ``None`` when the word does not contain the NCI it should (another packing).
    """
    nci = ((merged >> 60) << 32) | nci_low
    return nci if merged & (nci << 28) == nci << 28 else None


# --- Ground-truth recipe --------------------------------------------------
# v2 is the RM520N-GL (SDX62) emission: a corpus body-walk of RM520N-GL
# captures shows byte-0 == 0x02 (49 B) on every record (50/50 sampled).
# v4 (RM500Q SDX55) is the same logical record minus the NCGI block.

@dataclass
class Diag0xB823:
    """0xB823 — LOG_NR5G_RRC_SERVING_CELL_INFO."""
    log_time: int
    version: int
    pci: int
    nr_arfcn: int
    nr_arfcn_2: int            # second frequency (UL on v0x03; role not pinned on v0x02/v0x04)
    dl_bandwidth: int
    ul_bandwidth: int
    nci: int                   # NR Cell Identity low word (canonical late copy)
    tail_raw: bytes            # the 12-byte trailer, whole (back-compat); its pieces below
    payload_size: int
    # Surfaced in v11 (bytes earlier versions read past).
    version_major: int = 0         # u16@2, MAJOR version (0 on v0x04, 3 on v0x02/v0x03)
    word_22: int = 0           # u32 (v4 @22 / v2,v3 @33): live {0,1,3,4}, unlabelled -> raw
    tac: int = 0               # u32 tail[6:10]: NR Tracking Area Code (F3 + AT+C5GREG)
    nr_band: int = 0           # u16 tail[10:12]: NR operating band (41, 77, 25, ...)
    # v2/v3 only (None / "" on v4): the 60-bit NCGI at [9:17] and its decode
    # (PLMN + full 36-bit NCI, via 0xB821's decode_ncgi). ncgi_marker is the
    # u64's high dword (PLMN << 4 | NCI[35:32]), kept raw for back-compat.
    ncgi_marker: Optional[int] = None
    cell_global_id: Optional[int] = None
    ncgi_mcc: str = ""
    ncgi_mnc: str = ""
    ncgi_nci: Optional[int] = None
    # v0x00 only: the u64 at [6:14], PLMN << 36 ORed with NCI << 28. The two
    # overlap, so it is not a cell_global_id and yields no PLMN.
    cell_id_merged: Optional[int] = None

    @property
    def tail_0_5_raw(self) -> bytes:
        """tail[0:6], the part of the trailer no oracle labels (kept raw)."""
        return self.tail_raw[:6]

    def to_dict(self) -> dict[str, Any]:
        d = {
            "type": "Diag0xB823",
            "log_time": self.log_time,
            "version": self.version,
            "pci": self.pci,
            "nr_arfcn": self.nr_arfcn,
            "nr_arfcn_2": self.nr_arfcn_2,
            "dl_bandwidth": self.dl_bandwidth,
            "ul_bandwidth": self.ul_bandwidth,
            "nci": self.nci,
            "tail_raw": self.tail_raw,
            "payload_size": self.payload_size,
            "version_major": self.version_major,
            "word_22": self.word_22,
            "tac": self.tac,
            "nr_band": self.nr_band,
        }
        if self.ncgi_marker is not None:
            d["ncgi_marker"] = self.ncgi_marker
            d["cell_global_id"] = self.cell_global_id
        if self.cell_id_merged is not None:
            d["cell_id_merged"] = self.cell_id_merged
            if self.ncgi_nci is not None:
                d["ncgi_nci"] = self.ncgi_nci
        elif self.ncgi_nci is not None:
            d["ncgi_mcc"] = self.ncgi_mcc
            d["ncgi_mnc"] = self.ncgi_mnc
            d["ncgi_nci"] = self.ncgi_nci
        return d


@register(
    0xB823,
    name="0xB823",
    wigle_direct=True,
    wigle_roles=("identity", "pci-earfcn-bridge", "rat-context"),
    description="0xB823 — LOG_NR5G_RRC_SERVING_CELL_INFO {pci, nr_arfcn x2, bandwidth, nci, NCGI (PLMN + 36-bit NCI), TAC, NR band}",
    version=13,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail="LOG_NR5G_RRC_SERVING_CELL_INFO. Layout from a corpus body-walk (326 records / 51 captures / 5 models). Four minor versions: v0=46B (SDX62 TCL MW513U, 2 records: the 49B layout minus its 3-byte sub-header, F3 + 0xB825 + SIB1 grounded; its cell-id u64 is PLMN << 36 ORed with NCI << 28, kept raw as cell_id_merged, with ncgi_nci but no PLMN), v4=38B (SDX55), v2=49B (SDX62/SDX65), v3=49B (SDX72 T99W640 — same 49B layout as v2, only the minor byte differs). v2/v3 = v4 + a 60-bit NCGI u64 @[9:17] (PLMN TBCD << 36 | 36-bit NCI, decoded to ncgi_mcc/ncgi_mnc/ncgi_nci; its high dword, kept raw as ncgi_marker, is PLMN << 4 | NCI[35:32], not a format marker) + wider front header. Decodes pci/nr_arfcn/nr_arfcn_2/dl_bw/ul_bw/nci/word_22/version_major per version, plus tac (u32 tail[6:10], the 24-bit NR TAC, equal on an RXM-G1 v0x04 cell to the F3 'TAC=<tac>; TAC_str=<tac>' print and the AT+C5GREG TAC) and nr_band (u16 tail[10:12]). Anchored by one PCI logged as v4 (RM500Q) and v2 (EM9291) with identical nr_arfcn/nci, and v2/v3 early-nci==late-nci. Grounding per version: v0x02 pci/nr_arfcn/nci verified on an RM520N-GL Verizon n5-SA cell (pci=<pci>/nr_arfcn=177150/nci=<nci>) by exact equality across AT+QENG, oracle RRC SIB1 NCGI and QMI, nci cross-confirmed by co-captured 0xB825; v0x02 pci/nr_arfcn F3-grounded on tm_cm_iface_nonship.c:293 '5G-NR CID Update: Freq=<nr_arfcn> PSC=<pci>' for both cells of an RM520N-GL capture (<pci>/501390, <pci>/647328), corroborated by the oracle's NR-RRC physCellId. v0x04 pci/nr_arfcn F3-grounded on an RXM-G1 capture's NR5G ML1 site gts.c:2660 'Proc NR5G ... PCI <pci> 521310', corroborated by the oracle's NR-RRC physCellId. On v0x02/v0x04 F3 prints only the CID sentinel, so nci rests on AT/oracle/QMI + 0xB825. v0x03 grounded by the oracle's NR-RRC SCell Info on both aggregated n41 carriers ('NR-ARFCN 501390/499374 BW 100/100 PCI <pci> xCID <nci>', '521310/519324 BW 90/90 PCI <pci> xCID <nci>'), matching pci/nr_arfcn/nr_arfcn_2/dl_bw/ul_bw/nci exactly (xCID low-32 == nci), plus an AT cell-site survey; nr_arfcn_2 is the UL ARFCN on v0x03. The v0x03 captures carry no F3. tail[0:6] kept raw.",
    source_url="",
    issues=(),
    primary_issue=None,
    fields_identified=16,
    fields_parsed=16,
    field_invariants={
        # byte0 is the release MINOR (u16@0); see the version-tuple note in the
        # module docstring. v3 is the SDX72 (T99W640) minor.
        "version": {"enum": [0x00, 0x02, 0x03, 0x04]},
    },
)
def parse_0xb823(log_time: int, data: bytes) -> Diag0xB823 | None:
    if len(data) < 1:
        return None
    version = data[0]
    expected_size = _B823_SIZE_BY_VERSION.get(version)
    if expected_size is None or len(data) != expected_size:
        return None

    cell_id_merged: Optional[int] = None
    if version == 0x00:
        if unpack_from('<H', data, 2)[0] != _B823_V0_MAJOR:
            return None
        pci = unpack_from('<H', data, 4)[0]
        cell_id_merged = unpack_from('<Q', data, 6)[0]
        ncgi_marker = None
        cell_global_id = None
        (nr_arfcn, nr_arfcn_2, dl_bandwidth, ul_bandwidth,
         nci, word_22) = unpack_from('<IIHHII', data, 14)
        tail_raw = data[34:]
    elif version == 0x04:
        pci = unpack_from('<H', data, 4)[0]
        nr_arfcn = unpack_from('<I', data, 6)[0]
        nr_arfcn_2 = unpack_from('<I', data, 10)[0]
        dl_bandwidth = unpack_from('<H', data, 14)[0]
        ul_bandwidth = unpack_from('<H', data, 16)[0]
        nci = unpack_from('<I', data, 18)[0]
        word_22 = unpack_from('<I', data, 22)[0]
        tail_raw = data[26:]
        ncgi_marker = None
        cell_global_id = None
    else:  # version == 0x02 (SDX62/SDX65) or 0x03 (SDX72) — shared 49 B layout
        pci = unpack_from('<H', data, 7)[0]
        cell_global_id = unpack_from('<Q', data, 9)[0]
        ncgi_marker = cell_global_id >> 32
        nr_arfcn = unpack_from('<I', data, 17)[0]
        nr_arfcn_2 = unpack_from('<I', data, 21)[0]
        dl_bandwidth = unpack_from('<H', data, 25)[0]
        ul_bandwidth = unpack_from('<H', data, 27)[0]
        nci = unpack_from('<I', data, 29)[0]
        word_22 = unpack_from('<I', data, 33)[0]
        tail_raw = data[37:]

    version_major = unpack_from('<H', data, 2)[0]
    tac, nr_band = unpack_from('<IH', tail_raw, 6)

    ncgi = decode_ncgi(cell_global_id)
    mcc, mnc, ncgi_nci = ncgi if ncgi else ("", "", None)
    if cell_id_merged is not None:
        ncgi_nci = _nci_from_merged(cell_id_merged, nci)

    return Diag0xB823(
        log_time=log_time,
        version=version,
        pci=pci,
        nr_arfcn=nr_arfcn,
        nr_arfcn_2=nr_arfcn_2,
        dl_bandwidth=dl_bandwidth,
        ul_bandwidth=ul_bandwidth,
        nci=nci,
        tail_raw=tail_raw,
        payload_size=len(data),
        version_major=version_major,
        word_22=word_22,
        tac=tac,
        nr_band=nr_band,
        ncgi_marker=ncgi_marker,
        cell_global_id=cell_global_id,
        ncgi_mcc=mcc,
        ncgi_mnc=mnc,
        ncgi_nci=ncgi_nci,
        cell_id_merged=cell_id_merged,
    )
