# diaggrok-provenance: re
"""Flat DLF iterator + canonical DIAG-stream format dispatcher.

diaggrok already provides :mod:`diaggrok.hdlc` for raw HDLC byte streams
(0x7E-delimited, CRC-terminated, typically produced by ``diaggulp``).
Many captures, however, use the flat DLF layout (as written by
black-box offline capture tools) where each record is already unframed:

    u16 rec_len        total record length incl. header (>= 12)
    u16 log_code
    u64 ts64           1.25 ms DIAG ticks — OUTER file-format
                       timestamp; do NOT confuse with the INNER DIAG
                       frame ``log_time`` (parsed by
                       :func:`diaggrok.frame.parse_outer_frame`),
                       which is a chipset-dependent high-frequency
                       counter (~17.24 ns/tick on SDX62, etc. — see
                       ``frame.py`` docstring).
    bytes payload[rec_len - 12]

This module exposes:

* :func:`iter_log_records` — flat-DLF walker.
* :func:`detect_format` — content-only classifier returning a
  :data:`DiagFormat` label. Answers *"which framing is this capture?"*,
  **not** *"is this a capture?"* — its ``"hdlc"`` arm is a last-resort
  default that nearly every binary file satisfies.
* :func:`is_probably_capture` — the *other* question: a structural
  gate for callers holding an arbitrary file. Use this before walking
  anything that wasn't already known to be a capture.
* :func:`iter_records` — canonical "give me records, figure out the
  format yourself" entry point. Replaces :func:`detect_and_iter`,
  which is deprecated.

**Why this matters:** :func:`diaggrok.hdlc.iter_log_records` applied to
a flat DLF file yields a near-empty result — and the *converse* is
also true. Picking the wrong walker silently produces wrong records.
The older :func:`detect_and_iter` API required callers to pass a
``registered_codes`` set, and passing a too-small set silently flipped the
detection result. :func:`iter_records` always uses the full diaggrok
parser registry, so that misroute cannot happen.

Format classification — see :data:`DiagFormat`:

* ``"dlf"`` — flat DLF.
* ``"hdlc"`` — raw HDLC (0x7E-delimited).
* ``"qmdl2-v2"`` — QMDL2 capture carrying the QSHRINK4 binding
  **prologue**: ``[u32 header_length][header_length - 4 bytes of
  binding table][ordinary HDLC to EOF]``. Detected **structurally**
  (see :func:`qmdl2_prologue_length`) and walked by skipping the
  prologue and handing the remainder to the HDLC walker.
* ``"pcap"`` — a pcap / pcapng container (see :data:`DiagFormat`).
* ``"unknown"`` — content matched no known format. Raises
  :class:`UnknownFormatError` rather than silently misrouting.

Detection is content-only; file extensions are never consulted. The
RM520N capture container variant is handled by the flat-DLF walker
(covered by ``TestRm520nRegression``).
"""
from __future__ import annotations

import struct
import warnings
from typing import Iterable, Iterator, Literal

from diaggrok.hdlc import iter_log_records as _iter_hdlc_log_records

_HEADER_LEN = 12  # u16 rec_len + u16 log_code + u64 ts64

DiagFormat = Literal["dlf", "hdlc", "qmdl2-v2", "pcap", "unknown"]
"""Format labels emitted by :func:`detect_format`.

``"pcap"`` covers **both** container variants — pcapng and the four classic
libpcap magics. They are one verdict because the only walker that reads either
is the DGE1-over-UDP deframe (``diagmunge.diag_source.iter_dge1_payloads``),
which sniffs the container itself; a caller routing on the label needs a single
"carry this through the pcap deframer" branch, not two.
"""

# --- pcap / pcapng container magics ---------------------------------------
#
# A capture-container magic sits at byte 0 and is unambiguous, so it is tested
# FIRST in _classify — before the flat-DLF / qmdl2 / hdlc arms. It MUST win over
# the "hdlc" arm in particular: a pcap carrying DGE1 DIAG datagrams has raw
# 0x7E-delimited HDLC frames in its packet payloads, so its head window trivially
# clears the four-0x7E "hdlc" threshold and would otherwise be mislabeled "hdlc"
# and fed to the raw-HDLC walker over the pcap framing bytes, silently
# under-reading it. The set is exactly the containers the DGE1 deframer can
# read, so a "pcap" verdict is a promise the deframer can honor.
_PCAPNG_SHB = b"\x0a\x0d\x0d\x0a"          # pcapng Section Header Block type
_PCAP_CLASSIC_MAGICS = (
    b"\xd4\xc3\xb2\xa1",   # classic libpcap, little-endian, microsecond
    b"\xa1\xb2\xc3\xd4",   # classic libpcap, big-endian, microsecond
    b"\x4d\x3c\xb2\xa1",   # classic libpcap, little-endian, nanosecond
    b"\xa1\xb2\x3c\x4d",   # classic libpcap, big-endian, nanosecond
)

# The diagbarf firehose datagram magic (see diag_source.parse_dge1_header). It
# rides UDP payloads verbatim, so it is present in a DIAG pcap's raw bytes — the
# structural signal is_probably_capture keys its "pcap" arm on.
_DGE1_MAGIC = b"DGE1"


def _looks_like_pcap(data: bytes) -> bool:
    """True if ``data`` starts with a pcapng SHB or a classic-pcap magic."""
    # Slice first: an ``mmap.mmap`` has no ``startswith`` but its slices are
    # ``bytes``.
    head = data[:8]
    return head.startswith(_PCAPNG_SHB) or head.startswith(_PCAP_CLASSIC_MAGICS)


class UnknownFormatError(ValueError):
    """Raised by :func:`iter_records` when content matches no known format."""


class UnsupportedFormatError(ValueError):
    """Raised by :func:`iter_records` when format is recognized but no
    iterator is implemented.

    Raised for ``"pcap"``, which :func:`iter_records` recognizes but does
    not deframe. Callers catch it as their "framing I can't walk" signal,
    and it is part of the public API.
    """


# --- QMDL2 prologue detection ---------------------------------------------
#
# Do not detect QMDL2 by sniffing a byte pattern such as ``10 5f 02`` in the
# head of the file. That triple is not structure: it occurs by coincidence
# inside HDLC frame payloads (mostly inside 0x9D QSH-trace frames), so a
# needle test misses a genuine QMDL2 capture whose first coincidental hit
# lands past the window, and can flag a bare-HDLC capture whose hit lands
# early. Classifying the prologue matters even though the HDLC walker would
# tolerate it as one bad segment: the binding table naming the capture's
# protection domains is only addressable once the prologue is recognized.
#
# The test is structural, from the QMDL2 file layout (``diag_qmdl2_file.ksy``):
#
#     [ u32 LE header_length ][ header_length - 4 bytes ][ HDLC to EOF ]
#
# Two independent conditions, both cheap:
#   1. byte 0 holds a *plausibly small* u32 (a bare HDLC stream's first
#      four bytes read as a huge garbage number — ``7e 4b 12 22`` is
#      0x22124B7E), and
#   2. file offset ``header_length`` is the start of a **CRC-valid** DIAG
#      frame.
#
# Condition 2 is the load-bearing one: a random 16-bit CRC agreeing is a
# 1-in-65536 event, and it must agree at the *exact* offset condition 1
# predicted. Across a 165-file set of QMDL / QMDL2 captures it matched
# exactly the one file that carries a prologue, with zero false positives;
# the other 164 are bare HDLC streams, which is the correct answer for them.
#
# NOTE THE ``- 4``: header_length is measured from file offset 0 and
# therefore counts its own u32. Reading it as "header_length bytes AFTER
# the u32" steals the first four bytes of the following frame — an
# off-by-four that *parses without throwing*, which is exactly why the
# CRC check and not a length check is the discriminator here.
_QMDL2_HL_MIN = 8  # u32 + at least 4 bytes of binding table
_QMDL2_HL_MAX = 4096  # observed 77; the bound only has to exclude garbage u32s
# Cap the 0x7E search after the prologue. A real first frame is tens of
# bytes; without a cap a pathological input costs a full-file scan.
_QMDL2_FRAME_SCAN_LIMIT = 4096
# Shortest thing that can be a CRC-valid DIAG frame: opcode + u16 CRC.
_MIN_DIAG_FRAME_LEN = 3

# HDLC delimiter-density heuristic. The window is sized to catch HDLC
# captures whose initial record is unusually long — observed on the
# Inseego M2000 (MiFiOS2-2.302.1.24): zero ``0x7E`` delimiters in the
# first 4 KB, but 236 k delimiters total across a 118 MB capture (one
# per ~500 bytes on average). 64 KB comfortably finds delimiters in
# that case while still rejecting non-HDLC binary streams.
_HDLC_HEAD_WINDOW = 65536
_HDLC_MIN_DELIMS = 4

# Leading all-zero run skipped before re-classifying an otherwise-`unknown`
# stream. Observed on a Sierra EM9190 capture: 158,157,306 bytes of 0x00
# (76% of the decompressed stream) ahead of ~30 MB of genuine HDLC. Without
# the skip, every head-window test above sees only zeros and returns
# "unknown".
#
# A zero prefix carries no framing information by definition, so skipping it
# cannot change a CORRECT verdict — it can only rescue a wrong one. That is
# why the retry is unconditional in length rather than threshold-gated: any
# stream whose head-window classification already succeeded never reaches it.
_ZERO_PREFIX_SCAN_LIMIT = 1 << 31  # 2 GiB — bound the scan on a pathological file

# --- is_probably_capture --------------------------------------------------
#
# Leading magics that positively identify a file as something OTHER than a
# DIAG capture. Anchored at offset 0 (tar's `ustar` at 257 is handled
# separately). Drawn from what a sweep of extracted modem filesystems had to
# reject: those are overwhelmingly ELF, and `libdiag.so`, a `data.tar.gz` and
# a NAND dump all pass a bare delimiter-count gate.
_NON_CAPTURE_MAGICS: tuple[bytes, ...] = (
    b"\x7fELF",              # ELF executable / shared object
    b"\x1f\x8b",             # gzip
    b"BZh",                  # bzip2
    b"\xfd7zXZ\x00",         # xz
    b"\x28\xb5\x2f\xfd",     # zstd
    b"PK\x03\x04",           # ZIP / jar / apk
    b"hsqs", b"sqsh",        # squashfs LE / BE
    b"UBI#",                 # UBI volume table
    b"\x31\x18\x10\x06",     # UBI erase-count block
    b"\x85\x19", b"\x19\x85",  # JFFS2 LE / BE
    b"\xd1\xdc\x4b\x84",     # MBN firmware-image codeword (0x844BDCD1)
    b"QCDT",                 # QCDT device tree blob
    b"<?xml",                # XML manifest
    b"\x89PNG",              # PNG (dumps carry vendor web assets)
    b"SQLite format 3\x00",  # sqlite db
)

# Bound on the CRC probe. A real capture hits a valid frame within the
# first handful of segments; this only stops a pathological input (a file
# that is largely 0x7E) from turning the probe into a long scan.
_CAPTURE_PROBE_MAX_SEGMENTS = 256


def iter_log_records(data: bytes) -> Iterator[tuple[int, int, bytes]]:
    """Yield ``(log_code, ts64, payload)`` for every record in a flat DLF stream.

    The iterator stops at the first malformed record header (``rec_len <
    12`` or overrun) rather than raising. Captures that end
    mid-record (truncated downloads) still yield every complete record
    up to the truncation point.
    """
    offset = 0
    n = len(data)
    while offset + _HEADER_LEN <= n:
        rec_len = struct.unpack_from("<H", data, offset)[0]
        if rec_len < _HEADER_LEN or offset + rec_len > n:
            return
        log_code = struct.unpack_from("<H", data, offset + 2)[0]
        ts64 = struct.unpack_from("<Q", data, offset + 4)[0]
        payload = data[offset + _HEADER_LEN : offset + rec_len]
        yield log_code, ts64, payload
        offset += rec_len


def pack_records(records: Iterable[tuple[int, int, bytes]]) -> bytes:
    """Inverse of :func:`iter_log_records` — pack ``(log_code, ts64, payload)``
    tuples into a flat-DLF byte stream.

    Used by test-fixture builders so test fixtures live
    in one place and the framing definition isn't duplicated across
    tests/. Mirrors iter_log_records' header layout exactly:
    ``<H rec_len><H log_code><Q ts64><payload>``.

    Raises ValueError if any record's payload pushes rec_len above 65535
    (the uint16 limit), since the iterator would reject such a record.
    """
    out = bytearray()
    for log_code, ts64, payload in records:
        rec_len = _HEADER_LEN + len(payload)
        if rec_len > 65535:
            raise ValueError(
                f"pack_records: rec_len={rec_len} exceeds uint16 max; "
                f"log_code=0x{log_code:04X} payload={len(payload)}B"
            )
        out += struct.pack("<HHQ", rec_len, log_code, ts64)
        out += payload
    return bytes(out)


def _looks_like_flat_dlf(data: bytes, registered_codes: set[int]) -> bool:
    """Walk first 8 records and check every log_code is in ``registered_codes``.

    Requiring registered-parser codes drops the false-positive rate from
    ~1% per record to ~10^-16 across 8 records (with ~700 parsers
    registered).
    """
    MIN_OK = 8
    offset = 0
    ok = 0
    n = len(data)
    while offset + _HEADER_LEN <= n and ok < MIN_OK:
        rec_len = struct.unpack_from("<H", data, offset)[0]
        log_code = struct.unpack_from("<H", data, offset + 2)[0]
        if not (_HEADER_LEN <= rec_len <= 65535):
            return False
        if offset + rec_len > n:
            return False
        if log_code not in registered_codes:
            return False
        ok += 1
        offset += rec_len
    return ok >= MIN_OK


# A build that registers only a subset of parsers would make the registry
# test above refuse any flat DLF that opens with an unregistered code. The
# length chain alone separates the two populations: 247/247 flat DLFs vs
# 0/3,615 negatives (captures in other framings, system
# binaries, random bytes), whose longest chain was 19 records. Periodic data
# chains forever (``b"\x7e\x00" * N`` reads as one valid 126-byte record
# over and over), so the chained records must also be mostly DISTINCT: every
# positive had >= 59 of 64 distinct, periodic data has a handful. Timestamps
# are NOT usable instead: real DLFs carry junk ts64 values, multi-day jumps,
# and one LM960 capture has a single ts64 across its first 64 records.
_DLF_CHAIN_MIN = 64
_DLF_CHAIN_MIN_WHOLE = 16


def _looks_like_flat_dlf_by_chain(data: bytes) -> bool:
    """Registry-independent flat-DLF test: an unbroken record-length chain.

    True when ``_DLF_CHAIN_MIN`` consecutive records chain from byte 0, or
    when at least ``_DLF_CHAIN_MIN_WHOLE`` records chain exactly to the end
    of ``data``. A ``rec_len`` below the header size, a zero log code, or a
    record that runs past the end of ``data`` before the chain is long
    enough (a truncated head window) all return False, as does a chain in
    which fewer than 3/4 of the records are distinct (periodic data).
    High-entropy bytes pass this test; see :func:`_mostly_crc_valid_hdlc`.
    """
    offset = 0
    ok = 0
    n = len(data)
    seen: set[bytes] = set()
    while offset + _HEADER_LEN <= n:
        rec_len, log_code = struct.unpack_from("<HH", data, offset)
        if rec_len < _HEADER_LEN or log_code == 0:
            return False
        if offset + rec_len > n:
            return False
        seen.add(data[offset : offset + rec_len])
        ok += 1
        offset += rec_len
        if ok >= _DLF_CHAIN_MIN:
            return 4 * len(seen) >= 3 * ok
    return offset == n and ok >= _DLF_CHAIN_MIN_WHOLE and 4 * len(seen) >= 3 * ok


def qmdl2_prologue_length(data: bytes) -> int | None:
    """Return the QMDL2 prologue length, or ``None`` if this isn't QMDL2.

    Implements the structural test described in the module comment above:
    a plausibly-small ``u32`` at offset 0 **and** a CRC-valid
    DIAG frame beginning at exactly that offset.

    The returned value is the offset at which the ordinary HDLC stream
    starts — i.e. it is inclusive of its own 4-byte length field, per
    ``diag_qmdl2_file.ksy``. Callers skip exactly this many
    bytes; there is no ``+ 4``.

    Returns
    -------
    int | None
        Offset of the HDLC stream, or ``None`` when the stream is not a
        QMDL2 capture with a binding prologue.
    """
    from diaggrok.hdlc import crc16_ccitt, hdlc_unescape

    if len(data) < _QMDL2_HL_MIN:
        return None
    (header_length,) = struct.unpack_from("<I", data, 0)
    if not (_QMDL2_HL_MIN <= header_length <= _QMDL2_HL_MAX):
        return None
    if header_length >= len(data):
        return None

    end = data.find(b"\x7e", header_length, header_length + _QMDL2_FRAME_SCAN_LIMIT)
    if end < 0:
        return None
    frame = hdlc_unescape(data[header_length:end])
    if len(frame) < _MIN_DIAG_FRAME_LEN:
        return None
    (crc_expected,) = struct.unpack_from("<H", frame, len(frame) - 2)
    if crc16_ccitt(frame[:-2]) != crc_expected:
        return None
    return header_length


def detect_format(
    data: bytes, registered_codes: set[int] | None = None
) -> DiagFormat:
    """Classify a DIAG byte stream by content.

    Pure content-based — no extension or filename heuristics.

    Parameters
    ----------
    data:
        Bytes to classify.
    registered_codes:
        Set of log_codes the diaggrok parser registry knows about.
        Used during flat-DLF detection to drop the false-positive rate.
        **If ``None`` (the recommended default), the full diaggrok
        registry is loaded and used.** Passing a too-small set silently
        changes the verdict; new code should leave this as ``None`` or use
        :func:`iter_records`.

    **The arms are not peers, and ``"hdlc"`` is not a positive
    identification.** ``"pcap"`` (a container magic at byte 0),
    ``"dlf"`` and ``"qmdl2-v2"`` are structural tests (a known magic /
    8 registered log codes / a CRC-valid frame at a predicted offset).
    ``"hdlc"`` is the **last-resort default**: four ``0x7E``
    bytes anywhere in a 64 KB window, which essentially every binary
    file on disk satisfies — ELF executables, tarballs and NAND dumps
    all classify as ``"hdlc"``. ``"pcap"`` is tested first precisely
    because a DGE1-carrying pcap would otherwise trip that ``"hdlc"``
    arm and be walked as raw HDLC over its own container bytes.

    That is correct for this function's contract, which is *"this file
    is already known to be a capture — which framing is it?"*. It is
    **wrong as a gate deciding whether an arbitrary file is a capture
    at all**: used that way it admits ``libdiag.so``, a ``data.tar.gz``
    and a NAND dump. Callers who need that question answered want
    :func:`is_probably_capture`, not this.

    **A non-``"unknown"`` verdict does not imply the framing starts at
    byte 0.** When every head-window arm fails, the arms are re-run past a
    leading all-zero run, so a stream can classify as ``"hdlc"``
    while its first frame sits 158 MB in. Callers that *walk* the stream
    must ask :func:`zero_prefix_length` and trim, exactly as they already
    do for :func:`qmdl2_prologue_length`; callers that only want the label
    can ignore it.
    """
    if registered_codes is None:
        from diaggrok.registry import registered_codes as _full

        registered_codes = set(_full())

    fmt = _classify(data, registered_codes)
    if fmt != "unknown":
        return fmt

    # Last resort: the framing may be hidden behind a leading all-zero run.
    # Only reached when every head-window test already failed, so
    # this can rescue a wrong verdict but never overturn a right one.
    skip = _leading_zero_run(data)
    if skip:
        return _classify(data[skip:], registered_codes)

    return "unknown"


def _classify(data: bytes, registered_codes: set[int]) -> DiagFormat:
    """The head-window arms of :func:`detect_format`, without the
    zero-prefix retry. Split out so the retry can re-run them at an offset
    without recursing through the registry load."""
    # Container magic at byte 0 is the most specific signal and must be tested
    # before the 0x7E-density "hdlc" arm, which a DGE1-carrying pcap would
    # otherwise trip.
    if _looks_like_pcap(data):
        return "pcap"

    if _looks_like_flat_dlf(data, registered_codes):
        return "dlf"
    # Random bytes chain too, so CRC-valid frames overrule the chain arm.
    if _looks_like_flat_dlf_by_chain(data) and not _mostly_crc_valid_hdlc(
            data[:_HDLC_HEAD_WINDOW]):
        return "dlf"

    if qmdl2_prologue_length(data) is not None:
        return "qmdl2-v2"

    if data[:_HDLC_HEAD_WINDOW].count(b"\x7e") >= _HDLC_MIN_DELIMS:
        return "hdlc"

    if _looks_like_short_hdlc(data[:_HDLC_HEAD_WINDOW]):
        return "hdlc"

    return "unknown"


def _mostly_crc_valid_hdlc(head: bytes) -> bool:
    """True if at least 4, and at least half, of the frames in ``head`` pass CRC.

    The length chain rejects only a length under 12, so it holds for 64 records
    of random bytes about 99 % of the time: an R562L5 HDLC capture with large
    high-entropy frames read as flat-DLF. A random fragment passes the
    CRC 1 time in 65536. "Half" keeps a flat-DLF whose payloads carry a few whole
    HDLC frames. The first and last fragments may be cut, so they are not counted.
    """
    from diaggrok.hdlc import crc16_ccitt, hdlc_unescape

    frames = [f for f in head.split(b"\x7e")[1:-1] if len(f) >= _MIN_DIAG_FRAME_LEN]
    ok = 0
    for raw in frames:
        frame = hdlc_unescape(raw)
        if (len(frame) >= _MIN_DIAG_FRAME_LEN and crc16_ccitt(frame[:-2])
                == struct.unpack_from("<H", frame, len(frame) - 2)[0]):
            ok += 1
    return ok >= _HDLC_MIN_DELIMS and 2 * ok >= len(frames)


def _looks_like_short_hdlc(head: bytes) -> bool:
    """True if ``head`` is a whole HDLC capture too short for the density arm.

    A recording that is started and stopped around one or two RRC
    messages holds 1–3 frames, so fewer than ``_HDLC_MIN_DELIMS`` delimiters
    . Accept it only on structure: **every** ``0x7E``-terminated
    segment de-escapes into a CRC-valid frame whose opcode is a known DIAG
    opcode. Leading bytes that are not a frame fuse into the first segment
    and fail its CRC, so the stream must start with a frame. Bytes after the last
    delimiter are a truncated tail and are not checked. A random body passes
    one segment's CRC 1 time in 65536, and must also land on a known opcode,
    so this keeps the density threshold's guard against misframes.
    """
    from diaggrok.hdlc import OPCODE_NAMES, crc16_ccitt, hdlc_unescape

    if head.startswith(b"\x7e"):
        head = head[1:]  # an opening flag (``7E body 7E``) is also framing
    segments = head.split(b"\x7e")[:-1]  # drop the unterminated tail
    if not segments:
        return False
    frames = 0
    for segment in segments:
        if not segment:
            continue  # back-to-back delimiters (idle fill)
        frame = hdlc_unescape(segment)
        if len(frame) < _MIN_DIAG_FRAME_LEN or frame[0] not in OPCODE_NAMES:
            return False
        (crc_expected,) = struct.unpack_from("<H", frame, len(frame) - 2)
        if crc16_ccitt(frame[:-2]) != crc_expected:
            return False
        frames += 1
    return frames > 0


def _leading_zero_run(data: bytes) -> int:
    """Length of the run of ``0x00`` bytes at the start of ``data``.

    Returns 0 when ``data`` does not start with a zero byte, and never
    returns ``len(data)`` — an all-zero stream has no framing to rescue, so
    reporting a prefix for it would only hand callers an empty tail.
    """
    if not data or data[0] != 0:
        return 0
    n = min(len(data), _ZERO_PREFIX_SCAN_LIMIT)
    # `lstrip` is a C-level scan; the alternative (a Python loop or repeated
    # slicing) takes minutes rather than milliseconds on a 158 MB run.
    run = n - len(data[:n].lstrip(b"\x00"))
    return 0 if run >= len(data) else run


def zero_prefix_length(data: bytes, registered_codes: set[int] | None = None) -> int:
    """Bytes of leading ``0x00`` padding that :func:`detect_format` had to skip.

    Returns 0 unless **both** hold: the stream's head classifies as
    ``"unknown"``, and skipping the leading zero run makes it classify as
    something walkable. So a nonzero result means *"the framing starts here,
    not at byte 0"* — and callers that walk records must trim exactly this
    many bytes, or every record's file offset is wrong by this amount.

    This is the same shape as :func:`qmdl2_prologue_length`: classification
    reports an offset, and the caller trims before walking.
    """
    if registered_codes is None:
        from diaggrok.registry import registered_codes as _full

        registered_codes = set(_full())

    if _classify(data, registered_codes) != "unknown":
        return 0

    skip = _leading_zero_run(data)
    if skip and _classify(data[skip:], registered_codes) != "unknown":
        return skip
    return 0


def is_probably_capture(
    data: bytes,
    registered_codes: set[int] | None = None,
    window: int = _HDLC_HEAD_WINDOW,
) -> bool:
    """Positively answer *"is this arbitrary file a DIAG capture at all?"*.

    This is the question :func:`detect_format` does **not** answer — see
    its docstring. ``detect_format`` classifies a stream already known to
    be a capture, and its ``"hdlc"`` arm is a last-resort default that
    essentially every binary file passes.

    The test is deliberately **structural**, like the ``"dlf"`` and
    ``"qmdl2-v2"`` arms. Byte-needle gates do not work: ``4B`` is ASCII
    ``'K'`` and rejects nothing;
    ``7E 4B`` is two bytes and a random 64 KB window holds ~65 000
    positions, so a random binary contains the pair more often than not.

    Three steps, cheapest first:

    1. **Magic-byte reject.** A file that opens with a container/archive/
       executable magic is that thing, whatever else its bytes contain.
    2. **Structural accept.** ``"dlf"`` and ``"qmdl2-v2"`` are already
       structural verdicts; take them.
    3. **CRC gate for the ``"hdlc"`` arm.** Require at least one
       genuinely CRC-valid DIAG frame in the window, rather than a count
       of delimiters. A 16-bit CRC agreeing by chance is a 1-in-65536
       event per candidate segment, so this rejects the arbitrary
       binaries that a delimiter count admits — and unlike a delimiter
       *density* floor it needs no tuned constant, which matters because
       the Inseego M2000 case (see :data:`_HDLC_HEAD_WINDOW`) shows
       real captures can be arbitrarily delimiter-sparse at the head.

    4. **DGE1 gate for the ``"pcap"`` arm.** A container magic at
       byte 0 makes ``detect_format`` say ``"pcap"``, but the container
       alone does not make it a DIAG capture. Accept iff a diagbarf
       firehose ``b"DGE1"`` datagram is present in the window
       (:func:`_pcap_carries_dge1`) — the structural analogue of the CRC
       gate, keeping a non-DIAG pcap (HTTP, DNS) out.

    Parameters
    ----------
    data:
        Bytes to test. A head prefix is fine; ``window`` bounds the work.
    registered_codes:
        Passed through to :func:`detect_format`. Sweep callers should
        enumerate the registry **once** and pass it explicitly —
        left ``None`` the registry is re-enumerated per call, which is
        negligible for one file and a hard stall across 100 000.
    window:
        Bytes of ``data`` to examine. Raise it for captures whose first
        frame is known to sit deep in the file.

    Returns
    -------
    bool
        ``True`` if ``data`` is positively identifiable as a DIAG
        capture. ``False`` is the safe answer: it means "not shown to be
        a capture", not "proven not to be one".
    """
    head = data[:window]
    if not head:
        return False

    if any(head.startswith(m) for m in _NON_CAPTURE_MAGICS):
        return False
    # tar's `ustar` magic is at offset 257, not 0.
    if head[257:262] == b"ustar":
        return False

    fmt = detect_format(head, registered_codes=registered_codes)
    if fmt in ("dlf", "qmdl2-v2"):
        return True
    if fmt == "pcap":
        return _pcap_carries_dge1(head)
    if fmt != "hdlc":
        return False

    # _has_crc_valid_frame skips the bytes before the first 0x7E, so a
    # one-frame ``body 7E`` capture needs the whole-stream test.
    return _has_crc_valid_frame(head) or _looks_like_short_hdlc(head)


def _pcap_carries_dge1(head: bytes) -> bool:
    """True if a pcap/pcapng ``head`` carries a diagbarf firehose datagram.

    The pcap arm's structural accept, the analogue of :func:`_has_crc_valid_frame`
    for the ``"hdlc"`` arm. This module does not deframe a pcap — the DGE1
    deframer (:func:`diagmunge.diag_source.iter_dge1_payloads`) reads from a
    path — but it does not need to: every firehose datagram is prefixed with
    the literal ``b"DGE1"`` magic (:func:`~diagmunge.diag_source.parse_dge1_header`),
    and a UDP payload is copied verbatim into the pcap's raw bytes, so the magic
    survives into ``head``. A single ``in`` scan therefore distinguishes a
    DGE1-over-UDP DIAG capture from an arbitrary non-DIAG pcap (HTTP, DNS, syslog)
    that a blind magic-accept would wrongly admit — the same false-positive
    discipline the CRC gate enforces for the HDLC arm.

    Bounded like the rest of the probe: it only examines ``head`` (the caller's
    ``window``), so a firehose that starts streaming past the window is the same
    documented head-window tradeoff the ``"hdlc"`` arm already carries.
    """
    return _DGE1_MAGIC in head


def _has_crc_valid_frame(head: bytes) -> bool:
    """True if ``head`` contains at least one CRC-valid HDLC DIAG frame.

    Walks ``0x7E``-delimited segments and stops at the first one whose
    trailing u16 matches ``crc16_ccitt`` over its body. Bounded by
    :data:`_CAPTURE_PROBE_MAX_SEGMENTS` so a pathological input (a file
    that is mostly ``0x7E``) can't turn the probe into a long scan.
    """
    from diaggrok.hdlc import crc16_ccitt, hdlc_unescape

    checked = 0
    start = head.find(b"\x7e")
    if start < 0:
        return False
    start += 1
    while checked < _CAPTURE_PROBE_MAX_SEGMENTS:
        end = head.find(b"\x7e", start)
        if end < 0:
            return False
        segment = head[start:end]
        start = end + 1
        if not segment:
            continue  # back-to-back delimiters (idle fill)
        checked += 1
        frame = hdlc_unescape(segment)
        if len(frame) < _MIN_DIAG_FRAME_LEN:
            continue
        (crc_expected,) = struct.unpack_from("<H", frame, len(frame) - 2)
        if crc16_ccitt(frame[:-2]) == crc_expected:
            return True
    return False


# Slice size for walking an HDLC stream held in a non-``bytes`` buffer.
_BUFFER_CHUNK = 1 << 20


def _iter_hdlc_buffer(data, start: int = 0) -> Iterator[tuple[int, int, bytes]]:
    """Walk an HDLC stream from ``data[start:]`` without copying all of it.

    ``bytes`` / ``bytearray`` go straight to the split-based walker (its
    behaviour is unchanged). Any other buffer -- an ``mmap.mmap`` above all --
    has no ``split`` and should not be materialised whole, so it is fed to
    :func:`diaggrok.hdlc.iter_log_records_stream` in ``_BUFFER_CHUNK`` slices,
    which reassembles frames that straddle a slice edge.
    """
    if isinstance(data, (bytes, bytearray)):
        yield from _iter_hdlc_log_records(data[start:] if start else data)
        return
    from diaggrok.hdlc import iter_log_records_stream

    n = len(data)
    step = _BUFFER_CHUNK
    yield from iter_log_records_stream(
        data[i : i + step] for i in range(start, n, step)
    )


def iter_records(data: bytes) -> Iterator[tuple[int, int, bytes]]:
    """Detect format and dispatch to the correct iterator.

    ``data`` may be ``bytes``, ``bytearray`` or an ``mmap.mmap``. An
    mmap is the memory-safe way to walk a large capture: flat-DLF records are
    sliced one at a time, and HDLC / QMDL2 streams are walked in bounded
    slices, so the file is never read into memory whole::

        with open(path, "rb") as fh, mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            for log_code, ts64, payload in iter_records(mm):
                ...

    The canonical "give me records, figure out the format yourself"
    entry point. Replaces the deprecated :func:`detect_and_iter`. Uses
    the full diaggrok parser registry for detection — no caller-side
    hint required, so a too-small code set cannot misroute the walker.

    Yields
    ------
    ``(log_code, ts64, payload)`` tuples — same shape as
    :func:`iter_log_records` and :func:`diaggrok.hdlc.iter_log_records`.

    Raises
    ------
    UnknownFormatError
        If the byte stream cannot be classified as any known format.
    UnsupportedFormatError
        If the format is recognized but no iterator is implemented here
        (currently ``"pcap"``, and a kismetdb / SQLite container).
    """
    # A `.kismet` is a SQLite container whose celldiag blobs are full of 0x7E,
    # so detect_format's last-resort "hdlc" arm claims it and the walk deframes
    # container bytes: wrong records (30 codes where a kismetdb reader finds
    # 63) and, on a 3.8 GB file, more than 6 GiB of deframer copies.
    # Refuse it like pcap; a kismetdb reader walks it by path instead.
    if data[:16] == b"SQLite format 3\x00":
        raise UnsupportedFormatError(
            "kismetdb (SQLite) container recognized, but iter_records does not "
            "read it. Use tools/_kismetdb_io.iter_kismetdb_records(path).")
    fmt = detect_format(data)
    if fmt == "dlf":
        yield from iter_log_records(data)
    elif fmt == "hdlc":
        yield from _iter_hdlc_buffer(data)
    elif fmt == "qmdl2-v2":
        # The container is [prologue][ordinary HDLC] — once the boundary
        # is *read* from header_length rather than guessed from payload
        # content, there is nothing left to implement. Skipping
        # the prologue matters: the binding table is not HDLC-framed, so
        # feeding it to the HDLC walker costs a desync at the head of
        # the file.
        prologue = qmdl2_prologue_length(data)
        assert prologue is not None  # detect_format only says so if it isn't
        yield from _iter_hdlc_buffer(data, prologue)
    elif fmt == "pcap":
        # This reader stays dependency-free. Deframing a pcap needs the DGE1
        # deframer (diagmunge.diag_source), which reads from a *path* and
        # decompresses .zst parts one at a time — a dependency dlf.py does not
        # take. So pcap is "recognized but not walkable here":
        # UnsupportedFormatError, which callers already catch alongside
        # UnknownFormatError, naming the reader to use rather than the opaque
        # "matched no known format" (a pcap IS a known format).
        # Capture tooling outside this library (iter_capture_records) is the
        # pcap-capable superset of this reader.
        raise UnsupportedFormatError(
            "pcap/pcapng container recognized, but iter_records does not "
            "deframe pcap captures. Extract the DIAG stream from the pcap first."
        )
    else:
        head = data[:32].hex() if data else "<empty>"
        raise UnknownFormatError(
            f"Byte stream did not match any known format "
            f"(flat-DLF, HDLC, QMDL2 v2). First 32 bytes: {head}"
        )


def detect_and_iter(
    data: bytes, registered_codes: set[int] | None = None
) -> Iterator[tuple[int, int, bytes]]:
    """**Deprecated** — use :func:`iter_records`.

    Kept as a backward-compatibility shim. The original signature took a
    mandatory ``registered_codes`` set whose contents controlled format
    detection, silently misrouting when a small/wrong set was passed.
    This shim ignores ``registered_codes`` and always uses the full
    diaggrok registry. It also emits
    a :class:`DeprecationWarning` so callers migrate to
    :func:`iter_records`.

    Behavioral changes vs. the old shim:

    * Callers passing a small/wrong set used to get a misrouted walker
      (silent wrong data). They now get correct data via the full
      registry, plus a deprecation warning.
    * Callers passing the full registry continue to work identically.
    * Unknown formats now raise :class:`UnknownFormatError` instead of
      silently routing to the HDLC walker.
    """
    warnings.warn(
        "diaggrok.dlf.detect_and_iter is deprecated; use iter_records "
        "(content-based detection, no codes-set hint required).",
        DeprecationWarning,
        stacklevel=2,
    )
    yield from iter_records(data)
