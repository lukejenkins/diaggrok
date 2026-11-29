"""0x1980 — 4 B RF state word, plus an SDX-era large DPD job-result form.

Sibling pair with 0x197F — both codes emit an identical 4-byte payload
during airplane-mode and SIM power-cycle transitions. All 39 observed
records (30 airplane + 9 SIM per code) carry the same constant u32 value
0xC002F2A0. The two codes appear in the same events with the same
counts, suggesting they are the same state word reported by two
different subsystems simultaneously.

Layout (4 B fixed):
    [0:4]  u32 LE  state_word — observed constant 0xC002F2A0 across all records

## byte-0 is not a version

Same determination as the 0x197F sibling: byte-0 is **not** a DIAG version
field — it is the **low byte of the constant u32 `state_word`** (0xC002F2A0
LE ⇒ byte-0 == 0xA0). The whole 4-byte payload is one all-constant state
word across 39/39 records; there is no version axis. The strict `state_word`
enum gate already rejects every foreign payload, so a
`field_invariants["version"]={enum:[0xA0]}` declaration would be semantically
false while adding no protection. The parser is declared `version_less=True`
(like 0x117B).

## SDX-era large structured form

The 4-byte `0xC002F2A0` constant above is the **MDM9x50-era** form (Sierra
MC7411 / MC7455 / EM7565 / EM7511). Across the corpus (697 records) there is
a **second, entirely distinct 0x1980 payload** on newer chipsets. The parser
frames all four large versions (see "Every large form" below). The early
observation notes follow, kept for provenance:

    byte0 = version, first read as a chipset ladder:  0x03 = SDX20 (LM960)
                                         0x05 = SDX55 (RXM-G1, LV55, RM500Q,
                                                       SIM8202G-M2, M2000)
                                         0x06 = EM9291 (SDX62)
    byte1 ∈ {0x0b (SDX55, EM9291), 0x0f (SDX20)},  bytes[2:4] = 0x0000
    size  = variable, 336 B → 3964 B (NOT the 4 B legacy form)

⚠️ Correction: byte0 is **not** a per-chipset ladder. EM9291
is SDX62; its SWIX65C firmware family was misread as SDX65 silicon. In the
corpus byte0 0x06 also occurs on T99W373 (SDX62) and T99W640 (SDX72)
captures, 0x03 on M3100 (SDX65) and SIM8202G-M2 (SDX55) beside LM960, and
RM520N-GL / M3100 captures carry dozens of distinct byte0 values. Read byte0 as
a wire-format version only.

Both RXM-G1 (SDX55) records share an **identical fixed 14-byte header**
(`05 0b 00 00 0a 00 00 00 c6 94 0d 01 00 0e`) across a 1084 B and a 3604 B
record — a real structured record, not capture mis-framing (mis-framing gives
random byte0). Multi-capture, multi-modem, per-chipset-consistent
(e.g. an M2000 drive capture with 20×3964 B all `05 0b`, LM960 32×3904 B all
`03 0f`).

**This form is almost certainly NOT GNSS.** Co-temporal F3 (RXM-G1, resolution
100%) around both large records is exclusively RF-measurement / FTM:
`rfmeas_mdsp.c`, `rfcommon_core.c` (RB thresholds), `ftm_qlnk_cmd.c` (FTM
RF-script), `rflm_lte_txagc.c`, `rflm_lte_rx.c` — **zero** GNSS source files
in-window. This aligns with the name table's `RESERVED` (not a GNSS name)
and the `codes.py` "RF state flag" label, and argues against a "GNSS State
Flag" reading for the modern form.

### Header structure — the layout itself is versioned

The header is **re-laid-out across chipset generations** — this is a versioned
RF record, not one format. Per-version field maps (corpus-attested; LE u32):

    v05 (SDX55) — RXM-G1/LV55/M2000/T99W175, gate byte1=0x0b, byte2:4=0x0000
      [0]     0x05        version (chipset-gen)
      [1]     0x0b        subtype
      [2:4]   0x0000      reserved
      [4:8]   0x0000000a  INVARIANT constant = 10  (record-type / subsystem id)
      [8:12]  ~0x010d94c6 config/session tag — near-constant within a capture,
                          steps rarely (+0x40); NOT the record timebase
                          (log_time is separate). High half 0x010d invariant.
      [12]    0x00
      [13]    ∈{0x0e,0x0f,0x01}   per-record small state/subtype
      [14]    ∈{0x01,0x02,0x03}   per-record small count
      … then a nested body (see below); trailer ends ~`03 07 XX 00`.

    v03 (SDX20) — LM960: DECODED, see "v03: a batch of 15 DPD job results" below.

    v06 (SDX62) — EM9291, gate byte1=0x0b, byte2:4=0x0000 (layout ~v05; thin sample)

## v03: a batch of 15 DPD job results (decoded)

The v03 record is ``03 0f 00 00`` followed by **15 entries of 260 B**
(4 + 15 × 260 = 3904 B; one 4-job 1044 B record also exists, see "Every large
form" below). Each entry is the result of
one digital-predistortion (DPD) power-amplifier sampling job: the firmware's
``fw_psamp_volterra.c`` prints the same job's values as F3, and they land at
fixed entry offsets. Grounding, LM960 firmware 32.01.120: in a 300 s capture
(94 records, 1415 DPD jobs) every decoded field matches its own job's F3 value
on 1395/1395 entries (93 records), including every value that changes from job
to job (timing offset, SNR, APIN error, Tx max/rms, Rx DC I/Q, Rx
max/peak/rms, NLSE row 0). Each record is emitted as DPD job k starts and holds
jobs k-15 … k-1; at record time a DPD job sits within 2 ms, against a
0.7–2.3 % random-time control.

Each entry carries a job sequence number at +4. It is contiguous within every
record (126/126 records over three sessions), and successive records advance it by
15, so a record is emitted once per 15 jobs (about every 3.2 s with jobs every
~213 ms). Entry layout (LE; ``_x100`` / ``_e4`` / ``_e6`` = the divisor the F3
format string prints the raw value with):

    +0    u32  tag                  varies per job, meaning unknown (raw)
    +4    u32  job_seq              +1 per job
    +8    u32  context              3 or 4, constant within a session (raw)
    +12   u32  signature            0x00C994C0 in every entry (raw)
    +16   s32  offset_e4            F3 ``offset N/1e4``
    +22   s16  snr_x100             F3 ``snr``
    +28   s16  apin_err_e6          F3 ``apin err``
    +68   u16  qfactor              F3 ``qfactor`` (14 or 15 seen)
    +112  s16  max_tx_x100          F3 ``maxTx`` (9500)
    +116  u16  num_samples          F3 ``len`` (2018)
    +118  u16  search_width         F3 ``searchWidth`` (30)
    +122  s16  nlse_row0_x100       F3 the second ``row0`` of the snr/nlse group
    +136  s16  tx_max_x100          F3 ``Tx (… max …)``
    +138  s16  tx_rms_x100          F3 ``Tx (… rms …)``
    +140  s16  rx_dc_i_x100         F3 ``Rx (DC I …)``
    +142  s16  rx_dc_q_x100         F3 ``Rx (… Q …)``
    +144  s16  rx_max_x100          F3 ``Rx (… max …)``
    +146  s16  rx_peak_x100         F3 ``Rx (… peak …)``
    +148  s16  rx_rms_x100          F3 ``Rx (… rms …)``
    +152  4×u32 ref_coeffs          F3 ``ref x… x… x… x…`` (fifth word, +168, is 0)

Not located in the entry (no fixed offset under a ±2-job shift either): the Tx
DC I/Q and align values, the Rx full/align/scale values, ``flat``, the first
``row0``, and the ``row0 weights`` words. The bytes outside the table above are
not decoded.

The v04 (SDX50M), v05 (SDX55) and v06 (SDX62) large forms point at the same
DPD/XPT family (v04: 3/3 records within 2 ms of DPD F3, control 0 %; v06: 3/3,
control 0.7 %; DPD-printed values appear in v04/v05/v06 bodies at 22–43 %
against a 1–10 % other-F3 control).

## Every large form: ``[ver, capacity, 0, 0]`` + n × stride

A walk of every 0x1980 record in the 110 captures whose sidecar shows a
> 4 B form (1,191 records, 519 large) finds that **all 519 large records tile
one rule**:

    [0]    u8  version
    [1]    u8  capacity — the batch size, constant per version
    [2:4]  u16 0
    [4:]   n entries of a per-version stride, 1 <= n <= capacity

    version  capacity  stride  n seen           sources
    v03      15        260     4, 15            LM960 (SDX20)
    v04      14        292     9, 11, 13        EM160R-GL, M1000 (SDX50M)
    v05      11        360     1..11            23 sources: RM500Q, RXM-G1, LV55,
                                                SIM8202G-M2, T99W175, MiFiOS2
                                                FX2000 / M2000 / M2100, FT980M
    v06      11        332     1..11            13 sources: EM9291, T99W373,
                                                T99W640, FX3100

So byte 1 is not an entry count: a record holds the jobs completed when it
is flushed, the full ``capacity`` in steady state and fewer at a Tx
session's end (the 1-entry v05 records are the ones the v0x05 F3 join below
places on RF front-end sleep).

Entry decode per version:

* **v03:** the full entry above, at any n (the 4-job 1044 B record decodes
  with the same F3-grounded job config). Gate: ``job_seq`` +1 per entry.
  Across consecutive records of a capture, the next record starts at the
  previous record's last job + 1 on 132/132.
* **v04:** the v03 entry prefix at the same offsets: ``tag`` / ``job_seq`` /
  ``context`` / ``signature`` (u32 at +0/+4/+8/+12). ``job_seq`` is +1 per entry in
  48/48 multi-entry records and continues across records on 45/46. The +12
  word is not constant here (three values on one EM160R-GL), so
  ``signature`` is a name by analogy only. Gate: ``job_seq`` +1 per entry.
* **v05:** a per-Tx-session job counter at +108 (u32). It starts at 1 with a
  session (181 of 238 records open with 1) and runs on across that session's
  records (1..11, 12..22, ...). It is strictly increasing in 166/166
  multi-entry records, +1 in 165; the RXM-G1 ``f3_radio_gnss`` record skips
  job 3. Gate: strictly increasing.
* **v06:** framed only. No per-job counter was located: the +248 word runs
  +1 in 65/82 records, but the others interleave ``0, X, X`` triples, so the
  entries look heterogeneous. No entry gate beyond the framing.

Everything outside those fields stays in ``DpdRawEntry.raw`` until a
per-build F3 join pins it the way v03's was. The job-config constants
(v03 ``len 2018`` / ``searchWidth 30`` / ``maxTx 9500``) do not appear at a
fixed offset in v05 / v06 and only partly in v04, so they are per build.

Every rejection (unknown version, capacity mismatch, non-zero reserved,
non-tiling size, n > capacity, job counter break, < 4 B) returns ``None`` and
WARNs via ``_layout_alarm`` (1st, 10th, 100th ... per (byte 0, len, reason)).
The registry's version WARN does not fire for a ``version_less`` parser, so
without it these drops were silent.

The body is a flat entry array, not a nested / TLV structure. A
single-record stride search with an unknown header length cannot see the
tiling; the sizes across records show it at once (3604 = 4 + 10 × 360).

## F3 evidence per byte-0 key

Every F3-bearing capture (``0x79`` / ``0x99`` / ``0x98``-wrapped) of each
byte-0 key was joined, comparing co-emission within ±1 / ±10 ms of each
record against the same rate at record time ±5 s:

* **v0x00: real event-locked records, not HDLC tail-fragment residue.** 279
  records / 88 captures, overwhelmingly ``00 00 00 00`` (the 4 B state word
  holding 0, rejected by the ``0xC002F2A0`` gate). 175 records on all 63
  F3-bearing captures. Within ±10 ms, 95 % of records sit on the LTE **Tx
  de-init** sequence (``rfcommon_xpt_deinit_tx``, 58 captures;
  ``rfcommon_fbrx_mc_deinit``, ``rfcommon_vswr_deinit_tx``,
  ``rflte_core_xpt_deinit_tx``, 55 captures); within ±1 ms, 58 %. The
  control rate is 0. A residue fragment cannot be event-locked, so these are
  real 4 B state-word records emitted at Tx teardown, even though 4 B
  byte0=0x00 payloads in survey/drive captures look like the size-4 residue
  seen on other codes (e.g. 0x192A).
* **v0x05: inconclusive.** The SDX55 large form (parser rejects it): 26
  records on all 13 F3-bearing captures. 85 % sit within ±1 ms of RF
  front-end **sleep** (``[ASM] sleep()``, ``[FEM] physical_sleep()``,
  ``[PA]/[PAPM] sleep()``, 13/13 captures, control 0). That corroborates the
  RF (not GNSS) attribution above; no print carries the body's values.
* **v0xa0: inconclusive.** The canonical ``0xC002F2A0`` records sit on
  MDM9x50 captures with no F3. Only 2 v0xa0 records are on F3-bearing captures
  (M3100, RM520N-GL; neither is the canonical word, the parser rejects both).
  Both co-fire with RF FEM/ELNA configuration prints. n = 2 grounds nothing.
* **v0x1c / v0x54 / v0xc8: event grounded, LTE Tx de-init.**
  Each key is one per-build word, the same word 0x197F carries on that
  build: v0x1c ``0xD801861C`` (R500L5 V2.0.4.3) / ``0xD801841C``
  (RM500Q-AE), 58/63; v0x54 ``0xD8018354`` (Inseego MiFiOS2 FX2000 /
  M2000), 140/142; v0xc8 ``0xC002F4C8`` (Quectel EM060K-GL), 104/107.
  Every record on every F3-bearing capture was joined, against the same
  sites at record time +/-5 s. Within +/-1 ms ``rfcommon_xpt_deinit_tx``
  co-fires on v0x54 142/142 (control 0.014) and v0xc8 105/107 (control 0),
  ``rflm_vswr_capt_deinit`` on v0x54 142/142 (control 0). On v0x1c the
  rate is 49/62 (control 0.008); the 13 misses are captures whose ``0x99``
  F3 has no matching qdb, where ML1 ``FW_EXEC -> INACTIVE`` still co-fires
  (51/62 within 10 ms, control 0).

Log name: RFLM XPT IQ Processing Results
"""
from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass
from struct import unpack_from
from typing import Any

from diaggrok.parsers._short_form_4b import ShortForm4B, parse_short_form_4b
from diaggrok.registry import register


@dataclass
class Diag0x1980:
    """0x1980 — GNSS/RF state flag, 4B fixed, constant state word."""
    log_time: int
    state_word: int

    def to_dict(self) -> dict[str, Any]:
        return {
            'type': 'Diag0x1980',
            'log_time': self.log_time,
            'state_word': self.state_word,
            'state_word_hex': f'{self.state_word:08x}',
        }


logger = logging.getLogger(__name__)
_LAYOUT_ALARMS: Counter = Counter()


def _layout_alarm(data: bytes, reason: str, detail: str = "") -> None:
    """WARN on a 0x1980 record this parser cannot decode, naming its form and
    the reason.

    The parser is ``version_less`` (byte 0 of the 4 B form is data), so the
    registry's version WARN never fires for it and a dropped large form would
    otherwise be silent. Logs the 1st, 10th, 100th, ... per
    (byte 0, len, reason).
    """
    b0 = data[0] if data else -1
    key = (b0, len(data), reason)
    _LAYOUT_ALARMS[key] += 1
    n = _LAYOUT_ALARMS[key]
    if str(n).rstrip("0") != "1":
        return
    logger.warning(
        "diaggrok 0x1980 layout issue #%d: byte0=0x%02X len=%d head=%s — %s%s "
        "", n, b0 & 0xFF, len(data), data[:8].hex(), reason,
        f": {detail}" if detail else "",
    )


#: Large DPD job-result forms: version byte 0 -> (capacity byte 1, entry
#: stride). A record is ``[ver, capacity, 0, 0]`` + n entries,
#: ``len == 4 + stride * n``, 1 <= n <= capacity. 519/519 large records in
#: the corpus tile this way.
_LARGE_FORMS: dict[int, tuple[int, int]] = {
    0x03: (15, 260),   # LM960 (SDX20); n = 4, 15
    0x04: (14, 292),   # EM160R-GL, M1000 (SDX50M era); n = 9, 11, 13
    0x05: (11, 360),   # SDX55 family (RM500Q, RXM-G1, LV55, MiFiOS2, ...); n = 1..11
    0x06: (11, 332),   # SDX62/SDX72 family (EM9291, T99W373, T99W640, FX3100); n = 1..11
}
_V3_ENTRY_LEN = _LARGE_FORMS[0x03][1]
_V3_ENTRIES = _LARGE_FORMS[0x03][0]
_V3_SIZE = 4 + _V3_ENTRIES * _V3_ENTRY_LEN  # 3904, the full 15-job batch
#: v0x05 job counter offset inside a 360 B entry (structural: increasing
#: within 166/166 multi-entry records, +1 on 165).
_V5_JOB_SEQ_OFF = 108


@dataclass
class DpdJobEntry:
    """One 260 B v03 entry: the result of one DPD PA-sampling job."""
    tag: int
    job_seq: int
    context: int
    signature: int
    offset_e4: int
    snr_x100: int
    apin_err_e6: int
    qfactor: int
    max_tx_x100: int
    num_samples: int
    search_width: int
    nlse_row0_x100: int
    tx_max_x100: int
    tx_rms_x100: int
    rx_dc_i_x100: int
    rx_dc_q_x100: int
    rx_max_x100: int
    rx_peak_x100: int
    rx_rms_x100: int
    ref_coeffs: tuple[int, int, int, int]

    @classmethod
    def from_bytes(cls, e: bytes) -> DpdJobEntry:
        tag, job_seq, context, signature, offset_e4 = unpack_from('<IIIIi', e, 0)
        (tx_max, tx_rms, rx_i, rx_q, rx_max, rx_peak, rx_rms) = unpack_from('<7h', e, 136)
        return cls(
            tag=tag, job_seq=job_seq, context=context, signature=signature,
            offset_e4=offset_e4,
            snr_x100=unpack_from('<h', e, 22)[0],
            apin_err_e6=unpack_from('<h', e, 28)[0],
            qfactor=unpack_from('<H', e, 68)[0],
            max_tx_x100=unpack_from('<h', e, 112)[0],
            num_samples=unpack_from('<H', e, 116)[0],
            search_width=unpack_from('<H', e, 118)[0],
            nlse_row0_x100=unpack_from('<h', e, 122)[0],
            tx_max_x100=tx_max, tx_rms_x100=tx_rms,
            rx_dc_i_x100=rx_i, rx_dc_q_x100=rx_q,
            rx_max_x100=rx_max, rx_peak_x100=rx_peak, rx_rms_x100=rx_rms,
            ref_coeffs=unpack_from('<4I', e, 152),
        )

    def to_dict(self) -> dict[str, Any]:
        d = {k: getattr(self, k) for k in self.__dataclass_fields__}
        d['ref_coeffs'] = [f'{w:08x}' for w in self.ref_coeffs]
        return d


@dataclass
class Diag0x1980V3:
    """0x1980 v03 — batch of 1..15 DPD PA-sampling job results (4 + 260·n B)."""
    log_time: int
    version: int
    entries: list[DpdJobEntry]

    def to_dict(self) -> dict[str, Any]:
        return {
            'type': 'Diag0x1980V3',
            'log_time': self.log_time,
            'version': self.version,
            'num_entries': len(self.entries),
            'entries': [e.to_dict() for e in self.entries],
        }


@dataclass
class DpdRawEntry:
    """One v04 / v05 / v06 DPD job-result entry: framed, mostly undecoded.

    ``job_seq`` is the per-job counter where one is located (v04 +4, the v03
    offset; v05 +108), else ``None`` (v06). v04 also carries the v03 entry
    prefix (``tag`` / ``context`` / ``signature``). The rest stays raw until a
    per-build F3 join pins it the way v03's was.
    """
    job_seq: int | None
    raw: bytes
    tag: int | None = None
    context: int | None = None
    signature: int | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {'job_seq': self.job_seq}
        if self.tag is not None:
            d['tag'] = self.tag
            d['context'] = self.context
            d['signature'] = self.signature
        d['raw_hex'] = self.raw.hex()
        return d


@dataclass
class Diag0x1980DpdBatch:
    """0x1980 v04 / v05 / v06 — batch of DPD job results, entries kept raw."""
    log_time: int
    version: int
    capacity: int
    entry_len: int
    entries: list[DpdRawEntry]

    def to_dict(self) -> dict[str, Any]:
        return {
            'type': 'Diag0x1980DpdBatch',
            'log_time': self.log_time,
            'version': self.version,
            'capacity': self.capacity,
            'entry_len': self.entry_len,
            'num_entries': len(self.entries),
            'entries': [e.to_dict() for e in self.entries],
        }


def _frame_large(data: bytes) -> tuple[int, int, int] | None:
    """Validate the large-form header and size; return (version, stride, n)."""
    form = _LARGE_FORMS.get(data[0])
    if form is None:
        _layout_alarm(data, "unknown large-form version")
        return None
    capacity, stride = form
    if data[1] != capacity:
        _layout_alarm(data, "capacity byte mismatch",
                      f"byte1={data[1]} expected {capacity}")
        return None
    if data[2:4] != b"\x00\x00":
        _layout_alarm(data, "reserved bytes [2:4] non-zero")
        return None
    body = len(data) - 4
    if body % stride:
        _layout_alarm(data, "size does not tile",
                      f"(len-4) % {stride} = {body % stride}")
        return None
    n = body // stride
    if n > capacity:
        _layout_alarm(data, "entry count exceeds capacity", f"n={n} > {capacity}")
        return None
    return data[0], stride, n


def _entries(data: bytes, stride: int, n: int) -> list[bytes]:
    return [data[4 + i * stride:4 + (i + 1) * stride] for i in range(n)]


def _parse_v3(log_time: int, raw: list[bytes]) -> Diag0x1980V3 | None:
    entries = [DpdJobEntry.from_bytes(e) for e in raw]
    return Diag0x1980V3(log_time=log_time, version=0x03, entries=entries)


def _parse_raw_batch(
    log_time: int, version: int, stride: int, raw: list[bytes],
) -> Diag0x1980DpdBatch:
    entries = []
    for e in raw:
        if version == 0x04:
            tag, job_seq, context, signature = unpack_from('<4I', e, 0)
            entries.append(DpdRawEntry(job_seq=job_seq, raw=e, tag=tag,
                                       context=context, signature=signature))
        elif version == 0x05:
            entries.append(DpdRawEntry(
                job_seq=unpack_from('<I', e, _V5_JOB_SEQ_OFF)[0], raw=e))
        else:
            entries.append(DpdRawEntry(job_seq=None, raw=e))
    return Diag0x1980DpdBatch(log_time=log_time, version=version,
                              capacity=_LARGE_FORMS[version][0],
                              entry_len=stride, entries=entries)


def _job_seq_ok(data: bytes, seqs: list[int], contiguous: bool) -> bool:
    """v03 / v04: +1 per entry in every attested record. v05: strictly
    increasing (one RXM-G1 record skips a job: 1, 2, 4, ...)."""
    pairs = list(zip(seqs, seqs[1:]))
    ok = all(b - a == 1 for a, b in pairs) if contiguous else all(b > a for a, b in pairs)
    if not ok:
        _layout_alarm(data, "job_seq not contiguous" if contiguous
                      else "job_seq not increasing", f"{seqs}")
    return ok


def _parse_large(
    log_time: int, data: bytes,
) -> Diag0x1980V3 | Diag0x1980DpdBatch | None:
    framed = _frame_large(data)
    if framed is None:
        return None
    version, stride, n = framed
    raw = _entries(data, stride, n)
    if version == 0x03:
        rec = _parse_v3(log_time, raw)
        if not _job_seq_ok(data, [e.job_seq for e in rec.entries], True):
            return None
        return rec
    batch = _parse_raw_batch(log_time, version, stride, raw)
    if version in (0x04, 0x05) and not _job_seq_ok(
            data, [e.job_seq for e in batch.entries], version == 0x04):
        return None
    return batch


@register(
    0x1980, domain="gnss",
    name="0x1980",
    description=(
        "0x1980 — 4 B state word (MDM9x50 era); large form = batch of DPD "
        "PA-sampling job results (v03 decoded, v04/v05/v06 framed)"
    ),
    version=4,
    issues=(),
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "Clean-room RE from 39 EM7511 MDM9250 records (airplane + SIM cycle): "
        "all-constant payload 0xC002F2A0, same as 0x197F. F3 by byte-0 key: "
        "the v0x00 (all-zero) form is event-locked to LTE Tx de-init (95% vs "
        "0% control, 58/63 captures), so it is not tail-fragment residue; the "
        "v0x05 SDX55 large form sits on RF front-end sleep (inconclusive); "
        "v0xa0 has n=2 on F3-bearing captures (inconclusive); the v0x1c / "
        "v0x54 / v0xc8 keys are per-build words (the same word 0x197F carries) "
        "on the LTE Tx de-init (0.79-1.00 within 1 ms, control <= 0.014). The v03 large "
        "form (LM960) is 15 x 260 B DPD job-result entries, field offsets "
        "grounded against the same jobs' fw_psamp_volterra F3 prints "
        "(1395/1395 entries over 93 records on every decoded F3 field). "
        "v4: every large form is [ver, capacity, 0, 0] + n x stride "
        "(v03 15x260, v04 14x292, v05 11x360, v06 11x332), 519/519 records; "
        "job counters located structurally on v04 (+4) and v05 (+108)."
    ),
    # 4 B form: state_word. v03: 20 per-entry fields — 16 F3-grounded, plus
    # job_seq (structural counter); tag / context / signature stay raw.
    # v04-v06 add the header capacity byte and the structural job_seq.
    fields_identified=19,
    fields_parsed=22,
    field_invariants={"state_word": {"enum": [0xC002F2A0]}},
    # Version-less: in the 4 B form byte-0 is the low byte of the constant u32
    # state_word (0xA0), NOT a DIAG version. The state_word enum gate below
    # already rejects every foreign payload; gating byte-0 would be redundant
    # and semantically wrong. The large form does carry a version at byte 0;
    # it is gated on _LARGE_FORMS (version, capacity, reserved zero, exact
    # tiling), and every rejection WARNs via _layout_alarm because the
    # registry's version WARN does not fire for a version_less parser.

    version_less=True,
)
def parse_0x1980(
    log_time: int, data: bytes,
) -> Diag0x1980 | Diag0x1980V3 | Diag0x1980DpdBatch | ShortForm4B | None:
    if len(data) < 4:
        _layout_alarm(data, "short record (< 4 B)")
        return None
    if len(data) > 4:
        return _parse_large(log_time, data)
    state_word = unpack_from('<I', data, 0)[0]
    if state_word != 0xC002F2A0:
        # Any other 4 B word is the shared short form, a real teardown
        # event record.
        return parse_short_form_4b(0x1980, log_time, data)
    return Diag0x1980(
        log_time=log_time,
        state_word=state_word,
    )
