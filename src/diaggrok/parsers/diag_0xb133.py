"""0xB133 — LTE LL1 Doppler-estimation accumulator, one record per (subframe, carrier).

Public log-code lists name this code ``RESERVED`` (legacy diaggrok stub name
``LteMacB133``). Since v3 the parser decodes the whole 32 B body of both
on-wire versions. The two versions share one layout:

* ``v0x79`` — MDM9250 / SDX24 / SDX12 (EM7565, EM7511, MC7411 / EM160R-GL, EM120R-GL / FM101-GL)
* ``v0xa1`` — SDX55 / SDX62 (RM520N-GL, RM500Q, EM9291, EM9190, LV55, m2000, m3100, r500l5 …)

Every record observed is exactly 32 B (6,256,106 of them across 342 captures).
The other ~30 sizes in the sidecars are lone HDLC misframes (one record each, on
r500l5 or stress captures), so this parser accepts only 32 B.

Layout (little-endian)::

    +0   u32 header bitfield
           bits  0..7   version (0x79 | 0xA1)
           bits  8..11  subframe (0..9)                       GROUNDED (RRC SFN)
           bits 12..21  SFN (0..1023)                         GROUNDED (RRC SFN)
           bits 22..29  hdr_bits22_29 — raw; values {0,36,72,108,144} (nonzero on ~10 % of v0xa1)
           bits 30..31  carrier_idx (0..3)                    GROUNDED (F3 carrier_idx)
    +4   u8   status — raw; bit 3 (0x08) = accum_valid CANDIDATE (set ⇔ count>0 on 99.9 %).
              Reset-class values {0x22, 0x41, 0x02, 0x20, 0x40, 0x62, 0x43, 0x23, 0x01}
              carry accum_count=0 and acc_a=0 on every v0x79 record walked.
    +5   u8   accum_count — samples accumulated since the last Doppler init (u8). In the
              0x29/0x21 regime it steps +2 per record and wraps 126→0 at a 128-sample
              window, with the accumulators zeroed and status 0x21. Values >127 occur in
              other regimes (~1 % of v0x79, ~1.5 % of v0xa1 sidecar records), so the
              window length is not a field invariant.
    +6   u16  word6 — raw, {0,1}
    +8   u48  acc_a — non-negative accumulator, grows ∝ accum_count (CANDIDATE: Rx-power sum)
    +14  s16  s16_14 — raw small signed value (-10..+11 typical)
    +16  u48  acc_b — second non-negative accumulator, tracks acc_a closely (CANDIDATE)
    +22  u16  word22 — raw; 2048±d on v0x79, 0x1800 / ≈0xF7FF on v0xa1
    +24  s46  acc_xcorr — signed 46-bit accumulator in bytes 24..29 (top 2 bits of
              byte 29 always 0); sign flips record to record (CANDIDATE: time-lag
              autocorrelation real part, i.e. the Doppler discriminator).
              ``acc_xcorr_raw`` is the unmasked u48 wire word it is derived from.
    +30  u16  tail — always 0 in the corpus

Ground truth:

* **F3 (v0x79).** EM7565 SWI9X50C_01.08.04.00 prints
  ``lte_LL1_doppler_est_algo.c:2418  Doppler DMS: carrier_idx=0, res_buf_sf_num = N:
  First non-DMS after DMS;``. In one EM7565 F3 capture each print
  sits within 1 ms of a ``carrier_idx=0`` 0xB133 record whose subframe is N+1.
  That holds for 1891/1975 prints with N=1 (record sf=2) and 1995/2084 with N=6
  (record sf=7). ``Doppler Init : carrier_idx=0 … doppler_init_value = 70/80``
  (lte_LL1_doppler_est_algo.c:1975) lands at dt=0 on an all-zero reset record with
  accum_count=0 in 10 of 10 cases. ``= 20`` inits do not reset the count (14/14).
* **F3 Init → window restart (v0x79).** Over the 21
  captures that carry both 0xB133 and lte_LL1_doppler_est_algo F3 (EM7565, MC7411,
  MR1100, CT2MHS01), take the next same-carrier record after each ``Doppler Init``
  print. ``doppler_init_value`` 5/70/80/150/230/300 restarts the window (next count
  ≤ 2, acc_a dropped) in 215 of 260 cases. ``= 20`` (the ~1.5 s ML1 eval-timer
  re-init) never does: 0 of 248. On EM7565 the count steps +100 mod 128 between
  consecutive ``= 20`` inits, which is 153 frames × 4 counts per frame mod 128.
* **SFN/subframe (both versions).** The header frame number was checked against the
  ``sfn*10+subfn`` of co-temporal 0xB0C0 RRC-OTA DL PDUs (PCCH / BCCH-DL-SCH / DL-DCCH
  / DL-CCCH). After subtracting the timestamp gap, 993 of 999 pairs in 7 captures and
  5 chipsets have a residual of +2..+4 subframes; the rest fall at +1 or +5. A
  non-SFN field would spread over ±5120. v0xa1: RM520N-GL ×2, EM9291, RM500Q-AE
  (290/290). v0x79: EM7565, MC7411, EM160R-GL (703/709).
* **No F3 Doppler site fires on any SDX55/SDX62 build** in the 24 v0xa1 captures with
  F3 extracts. A later sweep of 620 F3 extracts found 52 with
  lte_LL1_doppler_est_algo prints, and every one whose capture also logs 0xB133 is
  v0x79. The two Doppler-printing captures without 0xB133 (T77W968 and MiFi 8000,
  both SDX20, sites ``:2845 Doppler Init`` and ``:2519 Inital Reset Done``) do not
  show the site on an SDX55/SDX62 build either. The v0xa1 carrier_idx is a structural transfer: up to 4 values, one
  record per carrier per subframe.
* **0x60:** absent (event_defs.h defines no Doppler event).

``acc_xcorr_raw`` keeps bytes 24..29 unmasked; ``acc_xcorr`` is its low 46 bits,
sign-extended. Bits 46..47 (the top of byte 29) are 0 on every corpus record, since
byte 29 is only ever 0x00 or 0x3F (the sign extension), and the raw word keeps them
should a firmware set them. The ``*_lo`` / ``*_hi`` properties are the
native u32 / u16 wire words of the three 48-bit accumulators, the form a layout
mirror compares, since a composed 48-bit value overflows a 32-bit expression domain.

An early observation was that 0xB133 vanished once an RM500Q-AE registered. The corpus shows it in
connected-mode captures too, so it is not idle-only. It follows whichever LL1
Doppler-estimation loop is running.
"""
from __future__ import annotations

from dataclasses import dataclass
from struct import unpack_from
from typing import Any

from diaggrok.registry import register

_B133_VERSIONS = (0x79, 0xA1)
_B133_SIZE = 32


@dataclass
class Diag0xB133:
    """0xB133 — LTE LL1 Doppler-estimation accumulator (one carrier, one subframe)."""
    log_time: int
    version: int
    subframe: int
    sfn: int
    hdr_bits22_29: int
    carrier_idx: int
    status: int
    accum_valid: bool
    accum_count: int
    word6: int
    acc_a: int
    s16_14: int
    acc_b: int
    word22: int
    acc_xcorr: int
    acc_xcorr_raw: int
    tail: int
    payload_size: int

    # Native wire words of the three 48-bit accumulators (u32 @ +0, u16 @ +4 of
    # each). These are what the Kaitai spec reads and the equivalence diff
    # compares; the composed values above are the canonical decode.
    @property
    def acc_a_lo(self) -> int:
        return self.acc_a & 0xFFFFFFFF

    @property
    def acc_a_hi(self) -> int:
        return self.acc_a >> 32

    @property
    def acc_b_lo(self) -> int:
        return self.acc_b & 0xFFFFFFFF

    @property
    def acc_b_hi(self) -> int:
        return self.acc_b >> 32

    @property
    def acc_xcorr_lo(self) -> int:
        return self.acc_xcorr_raw & 0xFFFFFFFF

    @property
    def acc_xcorr_hi(self) -> int:
        """Raw u16 @ +28, bits 46..47 included (always 0 in the corpus)."""
        return self.acc_xcorr_raw >> 32

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Diag0xB133",
            "log_time": self.log_time,
            "version": self.version,
            "subframe": self.subframe,
            "sfn": self.sfn,
            "hdr_bits22_29": self.hdr_bits22_29,
            "carrier_idx": self.carrier_idx,
            "status": self.status,
            "accum_valid": self.accum_valid,
            "accum_count": self.accum_count,
            "word6": self.word6,
            "acc_a": self.acc_a,
            "s16_14": self.s16_14,
            "acc_b": self.acc_b,
            "word22": self.word22,
            "acc_xcorr": self.acc_xcorr,
            "acc_xcorr_raw": self.acc_xcorr_raw,
            "tail": self.tail,
            "payload_size": self.payload_size,
        }


@register(
    0xB133,
    name="0xB133",
    description="0xB133 — LTE LL1 Doppler-estimation accumulator (per subframe, per carrier): SFN/subframe/carrier_idx + accumulators",
    version=4,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail="Full 32 B body for v0x79 + v0xa1. carrier_idx/subframe F3-grounded on v0x79 (lte_LL1_doppler_est_algo.c Doppler DMS / Doppler Init, EM7565 SWI9X50C_01.08.04.00). SFN/subframe cross-checked on both versions against 0xB0C0 RRC-OTA sfn/subfn (993/999 pairs at +2..+4 sf, 7 captures). Accumulator semantics CANDIDATE. acc_xcorr_raw keeps the unmasked u48; *_lo/*_hi are the accumulators' wire words.",
    source_url="",
    issues=(),
    primary_issue=None,
    fields_identified=17,
    fields_parsed=17,
    field_invariants={
        "version": {"enum": [0x79, 0xA1]},
        "subframe": {"range": [0, 9]},
    },
)
def parse_0xb133(log_time: int, data: bytes) -> Diag0xB133 | None:
    if len(data) != _B133_SIZE or data[0] not in _B133_VERSIONS:
        return None
    hdr = unpack_from('<I', data, 0)[0]
    xcorr_raw = int.from_bytes(data[24:30], 'little')
    xcorr = xcorr_raw & ((1 << 46) - 1)
    if xcorr & (1 << 45):
        xcorr -= 1 << 46
    return Diag0xB133(
        log_time=log_time,
        version=hdr & 0xFF,
        subframe=(hdr >> 8) & 0xF,
        sfn=(hdr >> 12) & 0x3FF,
        hdr_bits22_29=(hdr >> 22) & 0xFF,
        carrier_idx=hdr >> 30,
        status=data[4],
        accum_valid=bool(data[4] & 0x08),
        accum_count=data[5],
        word6=unpack_from('<H', data, 6)[0],
        acc_a=int.from_bytes(data[8:14], 'little'),
        s16_14=unpack_from('<h', data, 14)[0],
        acc_b=int.from_bytes(data[16:22], 'little'),
        word22=unpack_from('<H', data, 22)[0],
        acc_xcorr=xcorr,
        acc_xcorr_raw=xcorr_raw,
        tail=unpack_from('<H', data, 30)[0],
        payload_size=len(data),
    )
