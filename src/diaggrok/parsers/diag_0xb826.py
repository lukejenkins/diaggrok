"""0xB826 — NR5G RRC Supported CA Combos: paginated band-combination table.

Layout
------

0xB826 is not a UPER-packed UE-capability blob. It is the modem's internal RF
band-combination table, dumped as a **paginated array of C structs**, up to
100 combos per record:

    [0]     u8   version            0x07 SDX55 · 0x09 Inseego M3100 · 0x0a TCL MW513U · 0x0d SDX6x · 0x0e Orbic R562L5 · 0x11 T99W640
    [1:4]   u24  reserved           0x000000 on every record
    [4:6]   u16  total_combos       size of the whole table
    [6:8]   u16  start_index        index of this page's first combo (0,100,200…)
    [8:10]  u16  num_combos         combos in this page (100, or the remainder)
    [10]    u8   table_kind         raw (see below)
    [11:]        num_combos × combo, then (v0x0d/v0x0e/v0x11) a num_combos-byte trailer

Per-version combo struct (each found by exact-closure brute force, then checked
for content):

    version  combo head  band count            entry  band field
    v0x11    29 B        (head[3] >> 3) & 0xF  9 B    u8  entry[0]
    v0x0e    29 B        (head[3] >> 3) & 0xF  8 B    9-bit entry[0] | (entry[1]&1)<<8  (trailer)
    v0x0d    13 B        (head[3] >> 3) & 0xF  8 B    u8  entry[0]
    v0x09    13 B        (head[3] >> 3) & 0xF  8 B    9-bit entry[0] | (entry[1]&1)<<8  (no trailer)
    v0x0a    13 B        (head[3] >> 3) & 0xF  8 B    as v0x09 (no trailer)
    v0x07     4 B        (head[0] >> 1) & 0xF  10 B   u16 entry[0:2] (n257–n261 > 255)

v0x09 / v0x0a / v0x0d / v0x11 band entry flags (entry[1], entry[2]):

    entry[1] bit 0      band bit 8 -- v0x09 and v0x0a, FR2 n257/n260/n261
    entry[1] bit 1      RAT (1 = NR, 0 = LTE)
    entry[1] bits 2-6   DL bandwidth class (1 = A, 2 = B, 3 = C, 4 = D, 5 = E;
                        FR2 multi-CC G/H/I/M = 7/8/9/13 on v0x09/v0x0a)
    entry[2] bit 6      UL configured on this carrier
    everything else     exposed raw (``entry_raw``), not named

v0x07 band entries carry the band only; their RAT/class/UL bits use a different
encoding that is not resolved, so the entry is exposed raw (``rat`` /
``dl_bw_class`` / ``ul`` are None).

v0x09 (Inseego M3100): v0x0d's combo struct
without the trailer. Exact closure on 337/337 combos over the 4 distinct pages
(a 273-combo EN-DC table in 3 pages + a 64-combo NR-only table; the pair is
re-emitted byte-identically), pages summing to total_combos. head[3] bit 2 is 0
on all 337, which is what lets the degenerate (>>2, 4 B entry) twin also close;
it starts entries on non-band bytes (0x88), so the 8 B reading stands. Reading
entry[1]/entry[2] with the v0x0d flags gives one LTE UL + one NR UL on 273/273
EN-DC combos, but also "NR n4" / "NR n1" and DL-class codes 7/8/9/13, and
207/1201 entries have entry[1] bit 0 set (0x07/0x1f/0x23/0x27/0x37) with
high-entropy bytes after it. Those bytes are explained: entry[1] bit 0 is
**band bit 8**. The bit-0 entries are FR2: 0x04|0x100 = n260, 0x05|0x100 = n261,
0x01|0x100 = n257, which are exactly the M3100's three mmWave bands. Their
"classes" 7/8/9/13 are the FR2 multi-CC classes G/H/I/M. With that one bit, the
v0x0d flags hold, checked against the M3100's own band list
(outputs/radio_state.md, modem2_cli): 0/1201 entries fall outside the band set
for their RAT. The EN-DC table gets one LTE UL + one NR UL on 273/273 combos.
The NR-only table is 64/64 SA bands (no FR2, matching the SA band list) with one
UL each. FR2 appears only in the EN-DC table, as the band list's NSA-only mmWave
predicts.

v0x0a (TCL MW513U, SDX62, MPSS.DE.2.0 OLYMPIC, firmware _68 and _72; parser v9):
v0x09's struct and flags exactly. Brute force over head
length / entry length / band-count byte+shift+mask / trailer closes all 5 pages
(235-combo EN-DC table in 3 pages + 50- and 10-combo NR-only tables, all
table_kind 0) only as 13 B head + (head[3] >> 3) & 0xF + 8 B entries, no
trailer, plus the same >>2 / >>1 degenerate twins as v0x09. The pages are
byte-identical across the 5 captures and both firmware builds. Content:

* EN-DC table: one LTE UL + one NR UL on 235/235 combos. NR-only tables: no LTE
  entry, 1-2 NR ULs. FR2 classes G / I sit only on n257/n260/n261, which exist
  only through entry[1] bit 0, so band bit 8 carries over from v0x09.
* The modem's own UE-capability report (uecapabilityparser, same unit,
  outputs/uecap_2026-10-31): all 66 reported EN-DC combos are in the 235-combo
  table, matching band, DL class and UL placement on every carrier (66/66).
  The table is wider than the report: it also lists LTE 1/3/7 and NR n48/n78/
  n257, which the carrier-filtered report omits, and it lacks LTE 4/12, which
  appear only in LTE-only CA.

v0x0e (Orbic R562L5, SDX62, R562L5_v1.0.90_BVZ; parser v10): a hybrid of
known parts -- v0x11's 29 B combo head, v0x0d's 8 B entry and trailer, and
v0x09's band bit 8. The four distinct pages (a 269-combo EN-DC table in 3
pages + a 5-combo NR-only table, each dump emitted twice) close only as a
29 B head with a trailer. Of the closing entry readings, 8 B at >> 3 is the
content-coherent one (the 4 B >> 2 and 2 B >> 1 twins are the degenerate kind
v0x09 also has):

* The NR-flagged band set is exactly the unit's own NR band list, n2 / n5 /
  n66 / n77 / n260 / n261 (6/6, nothing else). n260 / n261 exist only through
  entry[1] bit 0, so band bit 8 carries over; all 130 bit-0 entries are FR2.
* EN-DC table_kind 3: one LTE UL + one NR UL on 269/269 combos. table_kind 4:
  5/5 combos NR-only with one NR UL.
* Class limits hold: LTE C/D/E only on B48, NR C only on n77, FR2 classes G / I
  only on n260 / n261. The trailer is all zero.

Grounding (no F3 / 0x60 in the v0x11 capture; see F3-VERDICT below):

* **Page closure.** Every table's pages close: T99W640 2800+14 = 2814 and
  2000+42 = 2042; RM520N-GL 100+94 = 194; RXM-G1 1300+44 = 1344.
* **Segment closure.** The per-version struct walk lands exactly on the end of
  the combos (plus the num_combos-byte trailer) on 55/55 v0x11, 111/111 v0x0d and
  30/30 v0x07 records. On v0x11, combo-head bytes [7:9] and [11:13] are ``24 8e``
  on 5356/5356 combos.
* **3GPP structure (v0x11 and v0x0d).** table_kind 3: 2814/2814 (v0x11) and
  1658/1658 (v0x0d) combos mix LTE and NR with exactly one LTE UL + one NR UL,
  the EN-DC rule. table_kind 4: every entry is NR (NR-CA), with 1–2 NR ULs. The
  NR-only bands n77/n78/n79/n91–n94 are never LTE-flagged. Class C/D/E appears
  only on bands that define them (LTE C on 1/2/3/7/40/41/42/46/48/66, D/E only on
  41/42/46/48; NR C only on n41/n48/n77/n78/n79), and narrow bands are A only.
* **Modem's own band list (v0x11).** The NR-flagged band set is a subset of the
  T99W640's QMI ``NR5G NSA band preference`` (all but n76), and the LTE-flagged
  set is a subset of its QMI LTE band list.

* **Whole corpus (57 captures).** Every accepted record segments exactly
  (0 left raw, 0 invariant violations): RM520N-GL, EM9291, T99W373, RXM-G1,
  RM500Q-AE, LV55, T99W175, T99W640, and the Inseego M2000. The M2000's two
  263/1063 B v0x07 records, which look like DLF misframing at first sight,
  close as complete single-page 28- and 18-combo tables. EN-DC table_kind 3: 242,198 of 242,228
  combos have one LTE UL + one NR UL. The 30 exceptions all come from one
  T99W373 firmware build. Each has an NR n1/n2 entry with
  class field 5 and no UL, so on that entry the class bits probably carry
  something else (unresolved; such an entry reports ``dl_bw_class`` "E").
  The Inseego M3100's **v0x09** (8 records) is admitted; see the v0x09
  section above and its F3-VERDICT below.

table_kind is exposed raw. Observed: 3 = EN-DC table, 4 = NR-CA table (v0x0d,
v0x11); 1 = a small mixed table on RM520N-GL (194 EN-DC + 45 NR-only combos);
5 = an NR-only table with 2 NR ULs (282 combos, v0x0d); 0 on v0x07. The combo-head bytes beyond the band count are exposed raw.

F3-VERDICT 0xB826 v0x11: F3 N/A. The only v0x11 capture (a T99W640 bring-up)
carries 0 F3 frames (0x79/0x99 top-level or 0x98-wrapped) and 0 ``0x60``
events. QCSuper and SCAT are silent (SCAT 0 mentions; QCSuper NAS-only). The decode is grounded by closure,
3GPP structure and the modem's QMI band list, as above.

F3-VERDICT 0xB826 v0x0a: GROUND (trigger) -- F3 and 0x60 co-emit 2/2. In the
MW513U uecap-bounce capture (0x79 plaintext + 100%-resolved 0x99) the 10 v0x0a
records are the 5-page table twice. Each set starts ~0.03 ms after an
``lte_rrc_irat_utils.c:3831`` "IRAT->TO NR5G deadlock timer stopped for
procedure->LTE_RRC_IRAT_CAP_NR" print, and the capture holds exactly two such
procedures. 0x60 brackets both: ``1609 EVENT_LTE_RRC_DL_MSG`` 04 87
(DCCH ueCapabilityEnquiry) at -2.8 / +0.9 ms, then ``1610 EVENT_LTE_RRC_UL_MSG``
06 87 (ueCapabilityInformation) at +0.9 / +2.2 ms. The capture's first enquiry
(-38 ms, after ``lte_rrc_cap_debug.c:817`` "CAP: LTE Band 1/1:[ 5 13 2 4 48 66
42 49 ]", the same LTE filter the uecap report records) carries no NR RAT and
dumps no table. So v0x0a is emitted when NR5G RRC answers LTE RRC's NR
capability request. No print labels individual combos; the combo content is
grounded by the 66/66 match above. QCSuper and SCAT carry no 0xB826 output.

F3-VERDICT 0xB826 v0x0e: GROUND (trigger) -- F3 and 0x60 co-emit 2/2, as on
v0x0a. In the R562L5 SIM-power-cycle capture (0x79 + 100%-resolved 0x99) each
of the two dumps starts 0.03-0.05 ms after an ``lte_rrc_irat_utils.c:3912``
"deadlock timer stopped for procedure->LTE_RRC_IRAT_CAP_NR" print, ~30 ms after
``LTE_RRC_CAPABILITIES_SM`` takes ``LTE_RRC_UE_CAPABILITY_ENQUIRY_DLM``. 0x60
brackets both: ``1609 EVENT_LTE_RRC_DL_MSG`` 04 87 (DCCH ueCapabilityEnquiry)
at -2.2 / +0.3 ms, then ``1610 EVENT_LTE_RRC_UL_MSG`` 06 87
(ueCapabilityInformation) at +0.3 / +2.8 ms. No print labels individual
combos; the content is grounded by the band list and the EN-DC rule above.

F3-VERDICT 0xB826 v0x09: F3 SILENT. The only v0x09 capture (an M3100, 8
records = 4 pages emitted twice, 4.98 s apart, each burst 0.45 ms) carries
189,790 F3 frames (100% resolved) across -101 s..+101 s, and none labels the
table:

* The UE-capability sites that ground v0x07 are present, but 91 s after the
  second burst, at RRC CONNECTING -> CONNECTED: ``lte_misc.c:316/323/331``
  "RRC CAP: ... ue_cat=16" and ``LTE_RRC_CAPABILITIES_SM`` (INITIAL only, no
  capability enquiry). v0x09 is not emitted by a capability enquiry.
* An F3 file census of +-3 s around both bursts against a matched 6 s baseline
  finds no capability, band or combo print. The files seen only near the bursts
  are XO field cal, antenna tuner, ``rr_multi_sim`` counters and an Inseego
  ``qmi_nvtl`` ``GET_NR5G_SYS_INFO`` request at +6.16 s, which also fires at
  -89.9 s and +76.2 s with no 0xB826 near it.
* No capability-plane LOG code co-emits within +-200 ms (only the periodic LTE
  ML1/MAC codes). ``0x60`` is absent (outer opcodes 0x10/0x79/0x98/0x99/0x9D).
  QCSuper and SCAT produce no 0xB826 output.

The decode stands on exact page and segment closure (above). Band sets per
table: the 64-combo table uses {2, 5, 48, 66, 77, 78}, all defined NR bands; the
273-combo table adds {1, 3, 4, 7, 13, 46}. There is no M3100 band list on file
to check these against (no QMI or AT band dump for this build).

F3-VERDICT 0xB826 v0x0d: CO-EMIT (RF-driver scouting plane)
-----------------------------------------------------------

On an RM520N-GL NR capture (111 × 0xB826 v0x0d, F3 100% resolved), the
RF-driver active-scouting prints that name the CA-combo fields fire inside the
0xB826 emission window (both are products of the same NR capability-scouting
activity):

    rfm_scouting_data.c:1917  rfm_scouting_get_nr_combo_band_info: idx N carrier
        mask dl 0x.. ul 0x.. band N dl_bw_class N ul_bw_class N @@@
        ul_bw_per_cc N dl_bw_per_cc N            (×14)
    rfm_scouting_data.c:1932  … start idx 0 nr_combo_size 2 rf_combo_size 2 (×7)
    rfm_scouting_data.c:2794  rfm_scouting_get_nr5g_tx_mimo_mask: nr_band:N,
        mimo_chain_mask_nr5g[..], nr5g_sub_band[..], nr_ant_switch_path[..] (×3)

These label field semantics (band / DL and UL bandwidth class / MIMO) and give
active-combo values for cross-checks; they are not a byte-offset map. QCSuper
emits a header-only pcap for this code and SCAT does not translate it.

F3-VERDICT 0xB826 v0x07: CO-EMIT (RRC-capability plane)
-------------------------------------------------------

v0x07 is a real, deterministic report on SDX55 silicon: the RXM-G1 emits
30 records at 15 coherent sizes (179–6881 B) ×2, byte-identical across five
independent UE-capability captures; it is also coherent on RM500Q-AE (18
records) and LV55/T99W175. A triggered UE-capability dump is driven by the
RRC-capability subsystem rather than RF scouting, so the RF-scouting prints
above do not fire (also absent on LV55 and T99W175 F3 captures). On the RXM-G1
UE-capability F3 capture (128,921 F3, 100% resolved), the RRC-capability plane
is co-temporal with the 30 v0x07 records:

    lte_rrc_cap_debug.c:813  CAP: LTE Band N/M:[ 2 4 12 66 ]   (inside the
        window — the EUTRA band-capability list; EUTRA bands feed the EN-DC
        combos 0xB826 carries)
    lte_rrc_stm.c:866        LTE_RRC_CAPABILITIES_SM state machine (×63, brackets)
    lte_misc.c:316/323/331   RRC CAP: ue_cat=16 (UE category)
    nr5g_misc.c:320          RRC CAP: use computed ue_cat (NR side, 44 ms prior)
    rfe_nr5g_txpl.c:387/585  nr_band 41 (NR band capability)

As for v0x0d, this is subsystem-attributed co-emission that labels field
semantics, not a byte map. QCSuper emits a header-only pcap and SCAT emits
GSMTAP only for adjacent RRC/NAS OTA codes, not for 0xB826.

Log name: NR5G RRC Supported CA Combos
Also known as: LOG_NR5G_RRC_SUPPORTED_CA_COMBOS
"""
from __future__ import annotations

from dataclasses import dataclass
from struct import unpack_from
from typing import Any

from diaggrok.registry import register

#: Per-version combo struct: (band-count byte offset in the combo head, its
#: shift, combo-head length, band-entry length, band-field width). See docstring.
_LAYOUTS: dict[int, tuple[int, int, int, int, int]] = {
    0x07: (0, 1, 4, 10, 2),
    0x09: (3, 3, 13, 8, 1),
    0x0a: (3, 3, 13, 8, 1),
    0x0d: (3, 3, 13, 8, 1),
    0x0e: (3, 3, 29, 8, 1),
    0x11: (3, 3, 29, 9, 1),
}
#: Versions that carry a num_combos-byte trailer after the combos.
_TRAILER = frozenset({0x0d, 0x0e, 0x11})
#: Versions whose entry[1]/entry[2] flags (RAT, DL class, UL) are grounded.
_FLAGS = frozenset({0x09, 0x0a, 0x0d, 0x0e, 0x11})
#: Versions where entry[1] bit 0 is band bit 8 (9-bit band: FR2 n257/n260/n261).
#: Grounded on v0x09, v0x0a (MW513U n257/n260/n261 + FR2 classes G/I)
#: and v0x0e (R562L5 n260/n261); SDX62 v0x0d parts carry no FR2 band.
_BAND_HI = frozenset({0x09, 0x0a, 0x0e})
_HDR = 11
_BW_CLASS = "?ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def _band_entry(version: int, e: bytes, band_width: int) -> dict[str, Any]:
    band = unpack_from('<H', e, 0)[0] if band_width == 2 else e[0]
    if version in _BAND_HI:
        band |= (e[1] & 0x01) << 8
    if version in _FLAGS:
        cls = (e[1] >> 2) & 0x1F
        return {
            "band": band,
            "rat": "NR" if e[1] & 0x02 else "LTE",
            "dl_bw_class": _BW_CLASS[cls] if 0 < cls < len(_BW_CLASS) else None,
            "ul": bool(e[2] & 0x40),
            "entry_raw": e,
        }
    return {"band": band, "rat": None, "dl_bw_class": None, "ul": None, "entry_raw": e}


#: Sentinel: the payload ends before the header-declared structure does.
_SHORT = "short"


def _walk(version: int, data: bytes, n: int) -> tuple[list[dict[str, Any]], bytes] | str | None:
    """Segment ``n`` combos.

    Returns ``(combos, trailer)`` when the walk closes exactly on the record,
    ``_SHORT`` when the payload ends before the ``n`` declared combos (+ the
    n-byte trailer, where the version carries one) are complete, and None when
    the walk completes but leaves unexplained extra bytes.
    """
    kpos, shift, head_len, entry_len, band_width = _LAYOUTS[version]
    off, combos = _HDR, []
    for _ in range(n):
        if off + head_len > len(data):
            return _SHORT
        k = (data[off + kpos] >> shift) & 0xF
        end = off + head_len + entry_len * k
        if end > len(data):
            return _SHORT
        bands = [
            _band_entry(version, data[p:p + entry_len], band_width)
            for p in range(off + head_len, end, entry_len)
        ]
        combos.append({"num_bands": k, "head_raw": data[off:off + head_len], "bands": bands})
        off = end
    trailer = data[off:]
    want = n if version in _TRAILER else 0
    if len(trailer) < want:
        return _SHORT
    if len(trailer) != want:
        return None
    return combos, trailer


@dataclass
class Diag0xB826:
    """0xB826 — NR5G RRC Supported CA Combos, one page of the combo table."""
    log_time: int
    version: int
    payload_size: int
    total_combos: int | None
    start_index: int | None
    num_combos: int | None
    table_kind: int | None
    layout_ok: bool
    combos: list[dict[str, Any]] | None
    trailer_raw: bytes
    body_raw: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Diag0xB826",
            "log_time": self.log_time,
            "version": self.version,
            "payload_size": self.payload_size,
            "total_combos": self.total_combos,
            "start_index": self.start_index,
            "num_combos": self.num_combos,
            "table_kind": self.table_kind,
            "layout_ok": self.layout_ok,
            "combos": self.combos,
            "trailer_raw": self.trailer_raw,
            "body_raw": self.body_raw,
        }


@register(
    0xB826,
    name="0xB826",
    description="0xB826 — NR5G RRC Supported CA Combos: paginated band-combination table (v0x07 SDX55, v0x09 Inseego M3100, v0x0a TCL MW513U, v0x0d SDX6x, v0x0e Orbic R562L5, v0x11 T99W640)",
    version=10,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail="Clean-room reverse engineering: exact-closure struct walk per version, checked against 3GPP EN-DC/NR-CA rules and the modems' QMI band lists. "
    "Every accepted record over 57 captures segments exactly (0 invariant violations); pages sum to total_combos. "
    "v0x0d/v0x11 entry flags (RAT, DL bandwidth class, UL) grounded by the EN-DC one-LTE-UL + one-NR-UL rule and per-band class limits. "
    "v0x09 (Inseego M3100): v0x0d's 13 B head + 8 B entries, no trailer; exact closure 337/337 combos (273-combo EN-DC table in 3 pages + 64-combo NR table); "
    "entry flags are v0x0d's plus entry[1] bit0 = band bit 8 (FR2 n257/n260/n261), grounded against the M3100's own band list: 0/1201 entries outside it, EN-DC UL rule 273/273, NR-SA table 64/64 one UL. "
    "v0x0a (TCL MW513U SDX62, parser v9): v0x09's struct and flags incl. band bit 8; unique brute-force closure on 5/5 pages; EN-DC UL rule 235/235; "
    "all 66 EN-DC combos of the unit's own UE-capability report found in the table (band, DL class, UL placement); "
    "emitted 2/2 right after F3 LTE_RRC_IRAT_CAP_NR completes, bracketed by 0x60 1609/1610 ueCapabilityEnquiry/Information. "
    "v0x0e (Orbic R562L5 SDX62, parser v10): v0x11's 29 B head + v0x0d's 8 B entries and trailer + v0x09's band bit 8; "
    "4/4 pages close; NR band set = the unit's own list n2/n5/n66/n77/n260/n261 (6/6); EN-DC UL rule 269/269; "
    "emitted 2/2 right after F3 LTE_RRC_IRAT_CAP_NR completes, bracketed by 0x60 1609/1610. "
    "v0x07 band entries are u16 with flags left raw. "
    "F3 co-emits on the RF-scouting plane (v0x0d) and the RRC-capability plane (v0x07, v0x0a, v0x0e); it is absent on v0x11 and silent on v0x09. "
    "Truncated payloads (header < 11 B, or num_combos combos + trailer overrunning the record) return None (registry WARN); extra trailing bytes yield layout_ok=False.",
    issues=(),
    fields_identified=12,
    fields_parsed=12,
    field_invariants={"version": {"enum": [0x07, 0x09, 0x0a, 0x0d, 0x0e, 0x11]}},
)
def parse_0xb826(log_time: int, data: bytes) -> Diag0xB826 | None:
    if len(data) < 1 or data[0] not in _LAYOUTS:
        return None
    version = data[0]
    if len(data) < _HDR:
        return None  # truncated header: registry WARN, not a hollow record
    total, start, n = unpack_from('<HHH', data, 4)
    kind = data[10]
    walked = _walk(version, data, n)
    if walked == _SHORT:
        return None  # num_combos overruns the payload (truncated): registry WARN
    combos, trailer = walked if walked is not None else (None, b"")
    return Diag0xB826(
        log_time=log_time,
        version=version,
        payload_size=len(data),
        total_combos=total,
        start_index=start,
        num_combos=n,
        table_kind=kind,
        layout_ok=walked is not None,
        combos=combos,
        trailer_raw=trailer,
        body_raw=data[1:],
    )
