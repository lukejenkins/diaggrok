"""0xB8DD — NR5G LL1 FW Serving FTL (frequency-tracking-loop state).

One record per NR FW frequency-tracking-loop (FTL) update of the serving
carrier. Three corpus layouts, one per version byte:

    v0x07  544 B  SDX55 (RM500Q, EM9190, SIM8202G-M2, RXM-G1, M2000, LV55,
                  R500L5)
    v0x06  588 B  SDX62 RM520N-GL R01A08, SDX65 Inseego M3100
    v0x0b  644 B  SDX62 TCL MW513U

The length must match exactly. Any other size, including one byte short
(587 / 543 B) or the 101/332/361/761/951 B misframe singletons in the corpus,
is rejected (None) and a throttled WARN names the size.

Common header:
    [0]      u8   version
    [2]      u8   hdr_b2 — 0x00 on v0x07, 0x03 on v0x06 / v0x0b (raw)
    [4:8]    u32  one packed word, the same on all three versions:
               bits  0..9   SFN. Equals the firmware's own ``RX_IU_TIME_UPDATE
                            … sysframe`` F3 print: RXM-G1 v0x07 339/790,
                            RM520N v0x06 32/195, MW513U v0x0b 45/190, shifted
                            control 0 each.
               bits 10..13  raw. {0, 4, 5} on v0x06 / v0x07, {0, 1} on
                            v0x0b, equal to 0xB8D8's same bits on 812/812
                            v0x0b records. Consistent with a subframe number,
                            which no print confirms, so it is not named.
               bits 14..23  ``pci``, the cell the loop tracks. Equals the
                            same-SFN 0xB8D8 PCI on 812/812 v0x0b, 2,683/2,683
                            v0x06 and 2,498/2,498 v0x07 records, and the
                            serving PCI of the preceding 0xB97F on
                            12,591/12,613 records of 7 v0x06 / v0x07 modems
                            (PCI + 1 control: 0).
               bits 24..31  raw, per-version flags.
             The two u16 halves stay exposed raw as ``sfn_word_hi6`` (bits
             10..15) and ``hdr_word6`` (bits 16..31). The PCI straddles them,
             which is why a search over aligned u16 slots reported no PCI here
             up to parser v5.

Body (offsets per version):
                       v0x07    v0x06     v0x0b
    ftl_snr[0..3]      @76 +4k  @80 +12k  @80 +12k  u32, per-chain FTL SNR,
                                          linear, 1024 = 0 dB (see SNR scale).
                                          BIT-EXACT == the 0xB8D8
                                          u32@12/16/20/24 of the same SFN.
    ftl_snr_filt[0..3] —        @84 +12k  —         u32, filtered SNR, linear.
    ftl_snr_filt_q23   —        —         @84 +12k  s32, filtered SNR in dB,
                                          Q23. ``ftl_snr_filt_db`` is this
                                          word / 2**23.
    chain_rsrp[0..3]   —        @88 +12k  @88 +12k  s32 / 128, per-chain RSRP
                                          in dBm. 0 (v0x06) and -19200
                                          (-150 dBm) mean not measured.
    xo_freq_error_q45  @104     @72       @72       s32, fractional frequency
                                          error ("ferr_by_flo_q45") in Q45.
    nr_arfcn           @92      @128      @136      u32, == 0xB97F nr_arfcn.
    rf_freq_khz        @96      —         @128      u32, tuned RF frequency in
                                          kHz.
    rf_freq_khz_dup    @100     —         @132      u32, the next word. It
                                          repeats rf_freq_khz on every corpus
                                          record (56,410 v0x07, 842 v0x0b), so
                                          what it would hold when the two differ
                                          is not known. Raw.
    rx_blocks          @160     @204      @260      4 x 96 B, raw.

The vendor log viewer's parsed text for this code carries "Carrier Index = N"
and "FTL SNR =" (a community customized view). The FTL SNR words are
located above. The carrier index is NOT located: no byte tracks a CC index on
this corpus, which is single-carrier throughout.

Grounding:

* ``xo_freq_error_q45``, v0x06: equals a ``ferr_by_flo_q45`` value printed in
  the preceding 2 s by ``nrfw_traffic.c:1897`` / ``nrfw_xo_util.c`` ("freq err
  debug sFW/rxiu"). M3100 12,022/12,296 (control 761), RM520N 117/195
  (control 0). The record holds the loop's INPUT, the correction in effect,
  so the same-tick print, which is that iteration's output, does not equal it.
  The firmware prints the same raw value as ``xo_freq_error_ppm``. The Q45
  reading is the print's own name, and the arithmetic closes:
  ``ferr_by_flo_q45 == total_freq_error_q8 * dl_carr_freq_lo_inv >> 15``.
* ``xo_freq_error_q45`` + ``rf_freq_khz``, v0x07: the SDX55 builds do not
  print ferr_by_flo. Instead, ``s32@104 * (u32@96 * 1000) / 2**37`` predicts
  the ``RX_IU_FREQ_UPDATE … freq_err`` (Q8 Hz) print with nothing fitted.
  Within 0.1 % on 704/790 (RXM-G1 f3_enumerate), 621/638 (f3_radio_gnss),
  23/24 (f3_proof) and 216/566 (SIM8202G-M2 drive). A 7 s shifted control
  gets 14 / 16 / 6 / 21.
* ``ftl_snr``: equals the same-tick, same-SFN 0xB8D8 (LL1 Serving SNR)
  words with no tolerance. EM9190 v0x07 2723/2723 + 2694/2694. M3100
  v0x06 12,276/12,276 + 12,276/12,276 + 9,779/9,779 + 9,779/9,779, control 0.
  MW513U v0x0b 812/812 records, all four words, next-SFN control 0.
* SNR scale, v0x0b: the record carries the SNR twice, and the second word is
  the firmware's own filter of the first. With ``x = 10*log10(ftl_snr/1024)``,
  ``filt += 0.05 * (x - filt)`` from one record of a cell to the next. The
  coefficient reads 0.05 on 337 of the 352 steps where the two differ by more
  than 3 dB, so 1024 is 0 dB. v0x06 runs the same 0.05 filter on the
  linear word (M3100: 5,985 of 9,314 steps at 0.05, 2,497 at 1.0, a reset).
  The dB form is derived from v0x0b only, so ``ftl_snr`` itself stays raw.
* ``chain_rsrp``: tracks 0xB97F of the same cell, chain by chain. M3100 v0x06,
  median difference and r against the beam ``rsrp_a`` / ``rsrp_b`` and the
  carrier's ``serving_rsrp`` / ``serving_rsrp_b`` words, in chain order 0..3:
  0.59 dB / 0.951, 0.20 / 0.934, 0.06 / 0.983, 0.05 / 0.982 (851 / 752
  records). MW513U v0x0b, chains 0 and 1: 0.87 dB / 0.945 and 0.89 / 0.933. A
  mismatched chain is 1 to 10 dB off.
* v0x0b ``xo_freq_error_q45``: equals the latest ``nrfw_xo_util.c:681``
  "ferr_by_flo_q45" print before the record on 178/190 (staler-print control 0).
  ``rf_freq_khz``: the same-tick ``nrfw_traffic.c:1156`` print gives
  ``total_freq_error_q8 * 2**37 / ferr_by_flo_q45``, which is this frequency
  within 0.1 % on 177/177.
* ``nr_arfcn``: equals the nearest preceding 0xB97F CC0 nr_arfcn. RXM-G1
  788/788, EM9190 2793/2816, SIM8202G-M2 564/566, RM520N 183/193. A control
  shifted by one raster step gets 0.

The words @24..@72 (v0x07 @28..@76) and those between ``nr_arfcn`` and
``rx_blocks`` are F3-silent and stay in ``body_raw``. The F3
``RX_IU_RSSI_UPDATE`` levels are not in the v0x0b record (best r 0.77, no
equality). The 4 x 96 B rx_blocks hold s16 pairs and are populated on 2 of 4
blocks on these 2-Rx captures. That suggests per-Rx-chain blocks, which is not
grounded, so they are not named.

Log name: NR5G LL1 FW Serving FTL
"""
from __future__ import annotations

import logging
from collections import Counter
from dataclasses import dataclass
from struct import unpack_from
from typing import Any, Optional

from diaggrok.registry import register

V06_VERSION = 0x06
V07_VERSION = 0x07
V0B_VERSION = 0x0B

# (version) -> (payload size, body offsets). A record of another size is
# rejected.
_LAYOUTS: dict[int, dict[str, int]] = {
    V07_VERSION: {"size": 544, "snr": 76, "snr_stride": 4, "ferr": 104,
                  "arfcn": 92, "freq_khz": 96, "rx_blocks": 160},
    V06_VERSION: {"size": 588, "snr": 80, "snr_stride": 12, "ferr": 72,
                  "arfcn": 128, "freq_khz": -1, "rx_blocks": 204},
    V0B_VERSION: {"size": 644, "snr": 80, "snr_stride": 12, "ferr": 72,
                  "arfcn": 136, "freq_khz": 128, "rx_blocks": 260},
}
_RX_BLOCK_SIZE = 96
_NUM_RX_BLOCKS = 4
_NUM_SNR = 4
_Q45 = float(1 << 45)
_Q23 = float(1 << 23)
# Per-chain RSRP words that mean "not measured": 0 (v0x06 records of the other
# kind) and the -150 dBm floor.
_RSRP_NOT_MEASURED = (0, -19200)

logger = logging.getLogger(__name__)
_LAYOUT_ALARMS: Counter = Counter()


def _layout_alarm(data: bytes, want: int) -> None:
    """WARN on a known-version record whose size is not the layout's, so a
    rejected record (e.g. 588 -> 587 B, 544 -> 543 B) is not dropped silently.
    Logs the 1st, 10th, 100th, ... per (version, len): the registry's own WARN
    fires once per (code, version) only."""
    key = (data[0], len(data))
    _LAYOUT_ALARMS[key] += 1
    n = _LAYOUT_ALARMS[key]
    if str(n).rstrip("0") != "1":
        return
    logger.warning(
        "diaggrok 0xB8DD layout issue #%d: version=0x%02X len=%d, layout wants "
        "%d B (%s) — record rejected", n, data[0],
        len(data), want, "short" if len(data) < want else "long",
    )


@dataclass
class Diag0xB8DD:
    """0xB8DD — NR5G LL1 FW Serving FTL record."""
    log_time: int
    version: int
    hdr_b2: int
    sfn: int
    sfn_word_hi6: int  # bits 10..15 of u16@4, raw (was mis-modelled as `slot` in v3/v4)
    hdr_word6: int
    pci: int  # bits 14..23 of u32@4
    payload_size: int
    nr_arfcn: int
    rf_freq_khz: Optional[int]  # v0x07 / v0x0b
    rf_freq_khz_dup: Optional[int]  # v0x07 / v0x0b: the next u32, raw
    xo_freq_error_q45: int
    xo_freq_error_ppm: float
    ftl_snr: list[int]  # linear, 1024 = 0 dB
    ftl_snr_filt: Optional[list[int]]  # v0x06: linear
    ftl_snr_filt_q23: Optional[list[int]]  # v0x0b: s32, dB * 2**23
    ftl_snr_filt_db: Optional[list[float]]  # v0x0b: dB
    chain_rsrp_raw: Optional[list[int]]  # v0x06 / v0x0b: s32, dBm * 128
    chain_rsrp_dbm: Optional[list[Optional[float]]]
    rx_blocks: list[bytes]
    body_raw: bytes

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": "Diag0xB8DD",
            "log_time": self.log_time,
            "version": self.version,
            "hdr_b2": self.hdr_b2,
            "sfn": self.sfn,
            "sfn_word_hi6": self.sfn_word_hi6,
            "hdr_word6": self.hdr_word6,
            "pci": self.pci,
            "payload_size": self.payload_size,
            "nr_arfcn": self.nr_arfcn,
            "rf_freq_khz": self.rf_freq_khz,
            "rf_freq_khz_dup": self.rf_freq_khz_dup,
            "xo_freq_error_q45": self.xo_freq_error_q45,
            "xo_freq_error_ppm": self.xo_freq_error_ppm,
            "ftl_snr": self.ftl_snr,
            "ftl_snr_filt": self.ftl_snr_filt,
            "ftl_snr_filt_q23": self.ftl_snr_filt_q23,
            "ftl_snr_filt_db": self.ftl_snr_filt_db,
            "chain_rsrp_raw": self.chain_rsrp_raw,
            "chain_rsrp_dbm": self.chain_rsrp_dbm,
            "rx_blocks": self.rx_blocks,
            "body_raw": self.body_raw,
        }


@register(
    0xB8DD,
    name="0xB8DD",
    description=(
        "0xB8DD — NR5G LL1 FW Serving FTL: SFN, PCI, NR-ARFCN, per-chain FTL SNR "
        "(== 0xB8D8) and RSRP, XO frequency error Q45, RF kHz; F3-grounded "
        "v0x06/v0x07/v0x0b"
    ),
    version=7,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "v7: two words the layout names are exposed raw, so every decoder leg "
        "compares them: `ftl_snr_filt_q23` (v0x0b, the s32 that "
        "`ftl_snr_filt_db` is scaled from) and `rf_freq_khz_dup` (v0x07 / "
        "v0x0b, the u32 after `rf_freq_khz`, equal to it on every corpus "
        "record). No decoded value changes. "
        "v6: v0x0b (644 B, SDX62 MW513U) body decode, F3-grounded; `pci` (bits "
        "14..23 of u32@4) on all versions, == 0xB8D8 / 0xB97F PCI; per-chain "
        "RSRP (Q7 dBm) and filtered FTL SNR on v0x06 / v0x0b. "
        "v5: `slot` (u16@4 >> 10) replaced by the raw `sfn_word_hi6`: the value "
        "is {0, 5} on 3 modems incl. an FR2 mmWave camp, {16, 32} on the EM9190, "
        "20 on the M2000, 48 on the LV55 and 37 on the M3100 (8 modems) - a flag / "
        "record-kind field, not a slot index "
        "(the Kaitai layout audit). "
        "v4: exact length per version; any other size is rejected (None + WARN), "
        "no header-only record. v3: v0x07 544 B (SDX55) + v0x06 588 B "
        "(SDX62/SDX65) body decode. sfn == F3 RX_IU_TIME_UPDATE sysframe; "
        "xo_freq_error_q45 == F3 ferr_by_flo_q45 in effect (M3100 12,022/12,296) "
        "and predicts RX_IU_FREQ_UPDATE freq_err via rf_freq_khz within 0.1% "
        "(RXM-G1 704/790, ctl 14); ftl_snr == same-tick 0xB8D8 words bit-exact "
        "(EM9190, RM520N, M3100); nr_arfcn == 0xB97F CC0. v2: version gate "
        "{0x06,0x07}; v1: RM500Q NR5G _simple_parser "
        "stub."
    ),
    source_url="",
    supported_versions=(V06_VERSION, V07_VERSION, V0B_VERSION),
    issues=(),
    primary_issue=None,
    fields_identified=15,
    fields_parsed=15,
    field_invariants={
        "version": {"enum": [V06_VERSION, V07_VERSION, V0B_VERSION]},
    },
    # Signal: per-chain RSRP in dBm on v0x06 / v0x0b, and the FTL SNR. The
    # record names its own cell (PCI + NR-ARFCN), so no join is needed to key it.
    wigle_direct=True,
    wigle_roles=("signal",),
)
def parse_0xb8dd(log_time: int, data: bytes) -> Diag0xB8DD | None:
    if len(data) < 8:
        return None
    version = data[0]
    lay = _LAYOUTS.get(version)
    if lay is None:  # Layer-1 version gate
        return None
    word4, word6 = unpack_from("<HH", data, 4)
    if len(data) != lay["size"]:  # exact length: no partial records
        _layout_alarm(data, lay["size"])
        return None
    nr_arfcn = unpack_from("<I", data, lay["arfcn"])[0]
    rf_freq_khz = rf_freq_khz_dup = None
    if lay["freq_khz"] >= 0:
        rf_freq_khz, rf_freq_khz_dup = unpack_from("<II", data, lay["freq_khz"])
    ferr = unpack_from("<i", data, lay["ferr"])[0]
    snr = [unpack_from("<I", data, lay["snr"] + k * lay["snr_stride"])[0]
           for k in range(_NUM_SNR)]
    base = lay["rx_blocks"]
    snr_filt = snr_filt_q23 = snr_filt_db = rsrp_raw = rsrp_dbm = None
    if lay["snr_stride"] == 12:  # {ftl_snr, filtered ftl_snr, rsrp} per chain
        words = [unpack_from("<Iii", data, lay["snr"] + 12 * k)
                 for k in range(_NUM_SNR)]
        if version == V06_VERSION:
            snr_filt = [w[1] & 0xFFFFFFFF for w in words]
        else:
            snr_filt_q23 = [w[1] for w in words]
            snr_filt_db = [v / _Q23 for v in snr_filt_q23]
        rsrp_raw = [w[2] for w in words]
        rsrp_dbm = [None if v in _RSRP_NOT_MEASURED else v / 128.0
                    for v in rsrp_raw]
    blocks = [data[base + k * _RX_BLOCK_SIZE:base + (k + 1) * _RX_BLOCK_SIZE]
              for k in range(_NUM_RX_BLOCKS)]
    return Diag0xB8DD(
        log_time=log_time,
        version=version,
        hdr_b2=data[2],
        sfn=word4 & 0x3FF,
        sfn_word_hi6=word4 >> 10,
        hdr_word6=word6,
        pci=(word6 & 0xFF) << 2 | word4 >> 14,
        payload_size=len(data),
        nr_arfcn=nr_arfcn,
        rf_freq_khz=rf_freq_khz,
        rf_freq_khz_dup=rf_freq_khz_dup,
        xo_freq_error_q45=ferr,
        xo_freq_error_ppm=ferr * 1e6 / _Q45,
        ftl_snr=snr,
        ftl_snr_filt=snr_filt,
        ftl_snr_filt_q23=snr_filt_q23,
        ftl_snr_filt_db=snr_filt_db,
        chain_rsrp_raw=rsrp_raw,
        chain_rsrp_dbm=rsrp_dbm,
        rx_blocks=blocks,
        body_raw=data[1:],
    )
