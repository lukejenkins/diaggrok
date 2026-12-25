"""F3 decode: the firmware's own debug prints, read from a raw DIAG capture.

F3 messages are the modem firmware's printf-style trace lines. They reach the
host in three carriers this module decodes:

* ``0x79`` ``DIAG_EXT_MSG_F``: plaintext. The format string and source file
  travel on the wire, so these decode with no extra input.
* ``0x99`` ``DIAG_QSR4_EXT_MSG_TERSE_F``: QSR4 terse. The wire carries only a
  32-bit hash plus the argument words; the format string comes from the
  build's message database (``qdsp6m.qdb``), loaded with
  :class:`diaggrok.qsr4.QdbHashDb`.
* ``0x9D`` ``DIAG_QSH_TRACE_PAYLOAD_F``: QSH trace. Also hashed, resolved
  through the same qdb's Qtrace section (opt-in on the sample iterators,
  on by default in :func:`decode`).

A fourth carrier, legacy ``0x92`` (pre-QSR4 terse), is *recognised* but not
rendered: its format strings need a per-build index this library does not
ship. Its frames are still yielded (``kind="qsr_legacy"``, empty ``fmt``), so a
caller can count them rather than lose them.

Any of these can also arrive wrapped one level inside a ``0x98``
``DIAG_MULTI_RADIO_CMD_F`` envelope; that envelope is unwrapped here.

Three layers, lowest first:

* :func:`iter_f3_samples` / :func:`iter_f3_samples_stream` yield typed
  :class:`F3Sample` frames (whole buffer, or any chunking of a live stream).
* :func:`iter_f3_records` turns samples into plain dicts, the one-JSON-object
  per-line schema :func:`decode` and ``python -m diaggrok.f3`` emit.
* :func:`decode` opens a capture file (raw HDLC, optionally ``.gz`` / ``.bz2``
  / ``.xz``, or ``.zst`` when the ``zstandard`` package is installed) and
  streams records with an ``on_progress(done, total, line)`` callback.

Decoded output is as sensitive as the capture. The firmware prints what it is
working on: subscriber identities (IMSI, GUTI / TMSI), the cells it camps on
and measures, and GNSS fixes. Treat a ``.jsonl`` from this module like the
capture itself, and do not post one publicly. There is deliberately no
``--redact``. Identities are often raw printf arguments (an IMSI split across
``%x`` words, a fix as scaled integers) with no textual shape to match, and
``args`` keeps the raw values whatever ``rendered`` says, so a masking pass
would mark a file "redacted" that is not. Share format strings, counts or
hand-checked excerpts instead.

Stdlib only, plus :mod:`diaggrok.hdlc`, :mod:`diaggrok.dlf`,
:mod:`diaggrok.logclock` and :mod:`diaggrok.qsr4`.
"""
from __future__ import annotations

import bisect
import os
from dataclasses import dataclass, replace
from struct import unpack_from
from typing import (
    IO, Callable, Dict, Iterable, Iterator, Optional, Sequence, Tuple, Union,
)

from diaggrok import hdlc
from diaggrok.logclock import PRIME_BYTES, LogClock
from diaggrok.qsr4 import (
    QSH_TRACE_CMD,
    QdbHashDb,
    _qsh_arg_specs,
    format_qsh,
    format_qsr4,
    parse_qsh_trace_frame,
    parse_qsr4_terse_frame,
    peek_qsr4_terse_hash,
    qsh_trace_args,
)

__all__ = [
    "F3Sample",
    "iter_f3_samples",
    "iter_f3_samples_stream",
    "iter_f3_records",
    "f3_record",
    "argc_delta",
    "argc_ok",
    "render",
    "decode",
    "open_capture_chunks",
    "iter_jsonl_lines",
    "read_records",
    "KIND_PLAINTEXT",
    "KIND_QSR4",
    "KIND_QSH",
    "KIND_QSR_LEGACY",
]

_QSR4_TERSE_CMD = 0x99
_EXT_MSG_F_CMD = 0x79
_QSR_LEGACY_TERSE_CMD = 0x92  # DIAG_QSR_EXT_MSG_TERSE_F, pre-QSR4 terse F3
_QSH_TRACE_CMD = QSH_TRACE_CMD  # 0x9D
_MULTI_RADIO_CMD = 0x98       # DIAG_MULTI_RADIO_CMD_F wrapper
_MULTI_RADIO_HDR_LEN = 8      # [0]=0x98 [1]=version (always 1) [2:4]=pad [4:8]=u32 id [8:]=inner frame

KIND_PLAINTEXT = "plaintext"   # 0x79
KIND_QSR4 = "qsr4"             # 0x99
KIND_QSH = "qsh"               # 0x9D
KIND_QSR_LEGACY = "qsr_legacy"  # 0x92, recognised, not rendered

#: Where a record's ``file`` and ``fmt`` came from, per kind. ``"wire"``: the
#: frame carried it. ``"qdb"``: the message database supplied it. ``""``: no
#: source could name it (a legacy ``0x92`` frame without its build index).
_KIND_FILE_SOURCE = {KIND_PLAINTEXT: "wire", KIND_QSR4: "qdb", KIND_QSH: "qdb"}
_KIND_FMT_SOURCE = {KIND_PLAINTEXT: "wire", KIND_QSR4: "qdb", KIND_QSH: "qdb"}


@dataclass(frozen=True)
class F3Sample:
    """One decoded F3 print: its DIAG timestamp, source site and argument words.

    ``kind`` is ``"plaintext"`` (``0x79``), ``"qsr4"`` (``0x99`` resolved
    against a qdb), ``"qsh"`` (``0x9D`` resolved against a qdb) or
    ``"qsr_legacy"`` (``0x92``, hash identity only).

    ``ss_id`` / ``ss_mask`` are the message site's subsystem id and level mask.
    On ``0x79`` and ``0x92`` they are a runtime readback from the wire; on
    ``0x99`` they are the build-time values from the qdb row (the terse frame
    does not carry them). On ``0x9D`` ``ss_id`` is the QSH subsystem id from the
    frame header and ``ss_mask`` is ``0``. ``0`` on both means "not carried by
    this path", which a qdb row with an empty mask column also produces.

    ``ts`` is the frame's DIAG timestamp. ``0x79``, ``0x99`` and ``0x92`` share
    one u64 tick scale; ``0x9D`` carries only a u32 and is reported as-is.

    With a :class:`~diaggrok.logclock.LogClock`, ``ts`` is always on the log time
    base. ``ts_raw`` is then the wire value wherever the two differ: a stamp the
    log records contradict, or a ``0x9D`` counter. ``None`` means ``ts`` is the
    wire value.
    """

    ts: int
    site: str  # "file:line"
    file: str
    line: int
    fmt: str
    args: Tuple[int, ...]
    kind: str
    ss_id: int = 0
    ss_mask: int = 0
    wire_ts: Optional[int] = None  # host wire-arrival ns, when the transport stamps it
    #: ``0x99`` on a protection-domain companion stack only: which domain's qdb
    #: resolved the hash, ``"modem"`` / ``"modem_oem"``. ``""`` otherwise.
    qdb_layer: str = ""
    #: ``0x99`` hash claimed by both companion qdbs with different records:
    #: ``"argc-confirmed"`` (the wire arg count fits only the winning fmt),
    #: ``"argc-override"`` (fits only the companion fmt, which is rendered), or
    #: ``"undecidable"`` (fits both or neither; the primary is kept).
    qdb_collision: str = ""
    ts_raw: Optional[int] = None

    @classmethod
    def from_jsonl_record(cls, rec: dict) -> "F3Sample":
        """Rebuild a sample from one record of :func:`iter_f3_records`.

        The record schema is a superset of these fields (it adds ``rendered``,
        ``file_source`` and ``fmt_source``, which a sample does not hold).
        ``wire_ts`` is not in the record, so it stays ``None``.
        """
        return cls(
            ts=int(rec["ts"]),
            site=str(rec.get("site", "")),
            file=str(rec.get("file", "")),
            line=int(rec.get("line", 0)),
            fmt=str(rec.get("fmt", "")),
            args=tuple(rec.get("args") or ()),
            kind=str(rec.get("kind", "")),
            ss_id=int(rec.get("ss_id", 0)),
            ss_mask=int(rec.get("ss_mask", 0)),
            qdb_layer=str(rec.get("qdb_layer", "")),
            qdb_collision=str(rec.get("qdb_collision", "")),
            ts_raw=rec.get("ts_raw"),
        )


def _cotemporal_pred(
    cotemporal_ts: Optional[Sequence[int]], delta: int,
    stats: Optional[Dict[str, int]] = None,
) -> Optional[Callable[[int], bool]]:
    """Build a ``ts -> bool`` "is within ``delta`` of a target ts" predicate.

    ``cotemporal_ts`` is a list of timestamps of interest (typically the binary
    log packets a caller wants F3 near). Returns ``None`` (keep everything) when
    no list is given. The predicate bisects the sorted list, so it is
    O(log n) per frame however many targets there are.

    When ``stats`` is given, every call also tallies ``f3_ts_seen`` and
    ``f3_ts_in_span`` (the F3 timestamp falls inside the targets' span widened
    by ``delta``): the F3-vs-target clock overlap, measured in the same pass.
    """
    if cotemporal_ts is None:
        return None
    ts_list = sorted(cotemporal_ts)
    if not ts_list:
        return lambda _ts: False
    lo, hi = ts_list[0] - delta, ts_list[-1] + delta

    def near(ts: int) -> bool:
        if stats is not None:
            stats["f3_ts_seen"] = stats.get("f3_ts_seen", 0) + 1
            if lo <= ts <= hi:
                stats["f3_ts_in_span"] = stats.get("f3_ts_in_span", 0) + 1
        i = bisect.bisect_left(ts_list, ts)
        for j in (i - 1, i):
            if 0 <= j < len(ts_list) and abs(ts_list[j] - ts) <= delta:
                return True
        return False

    return near


def iter_f3_samples(
    data: bytes,
    qdb: Optional[QdbHashDb] = None,
    *,
    cotemporal_ts: Optional[Sequence[int]] = None,
    delta: int = 0,
    stats: Optional[Dict[str, int]] = None,
    qsh: bool = False,
    file_pred: Optional[Callable[[str], bool]] = None,
    clock: Optional[LogClock] = None,
) -> Iterator[F3Sample]:
    """Yield :class:`F3Sample` for every decodable F3 frame in a raw HDLC capture.

    ``clock`` (see :mod:`diaggrok.logclock`) puts every ``ts`` on the log time
    base and keeps a replaced wire value in ``ts_raw``. Co-temporal filtering
    then uses the corrected time.

    Tokenizes the ``0x7E``-delimited stream, unescapes each frame and strips the
    trailing 2-byte CRC. ``0x99`` (and, with ``qsh=True``, ``0x9D``) frames are
    resolved against ``qdb`` and skipped when ``qdb`` is ``None`` or the hash is
    absent; ``0x79`` plaintext frames self-decode; ``0x92`` frames are yielded
    at hash level.

    **Co-temporal filtering.** When ``cotemporal_ts`` is given, a frame is only
    yielded if its timestamp is within ``delta`` ticks of one of those
    timestamps. Filtering inside the scan keeps a sparse target from building
    the whole F3 sample list first.

    When ``stats`` (a dict) is given it is updated in place with
    ``f3_0x99_total`` / ``f3_0x99_resolved`` over every ``0x99`` frame (and
    ``f3_0x9d_total`` / ``f3_0x9d_resolved`` with ``qsh=True``), co-temporal or
    not: the qdb resolution rate, from the same single pass.

    **Source-file prefilter.** ``file_pred`` (when given) is called with the
    qdb-resolved source file of each ``0x99`` frame, BEFORE the frame's
    arguments are decoded; a frame it rejects is dropped there. It only skips
    work: every sample it would drop is one whose ``file`` fails the same
    predicate, so ``[s for s in samples if file_pred(s.file)]`` is unchanged.
    The resolution counters still cover every frame, and the rejected ones are
    also counted as ``f3_0x99_prefiltered``. A hash that two companion qdbs
    share is never prefiltered, because which site it renders is decided by the
    decoded argument count. Other opcodes are not prefiltered.
    """
    keep_ts = _cotemporal_pred(cotemporal_ts, delta, stats)
    for frag in hdlc.iter_raw_fragments(data):
        # Decode the frame hidden behind a replay seam, as the log walkers do.
        yield from _f3_samples_from_frag(hdlc.resolve_replay_seam(frag), qdb,
                                         keep_ts=keep_ts, stats=stats, qsh=qsh,
                                         file_pred=file_pred, clock=clock)


def _f3_samples_from_frag(
    frag: bytes,
    qdb: Optional[QdbHashDb],
    *,
    keep_ts: Optional[Callable[[int], bool]] = None,
    stats: Optional[Dict[str, int]] = None,
    qsh: bool = False,
    file_pred: Optional[Callable[[str], bool]] = None,
    clock: Optional[LogClock] = None,
) -> Iterator[F3Sample]:
    """Decode one ``0x7E``-delimited fragment to F3 samples (shared core).

    The whole-buffer and streaming iterators both route every fragment through
    here, which is what makes their output identical for any chunking.
    """
    if len(frag) < 3:
        return
    try:
        body = hdlc.hdlc_unescape(frag)
    except Exception:
        return
    if len(body) < 3:
        return
    # Unwrap a 0x98 DIAG_MULTI_RADIO_CMD_F envelope one level. On many chipsets
    # it carries a mix of inner types (0x10 LOG, which the log walkers handle,
    # but also 0x79 / 0x99 F3), so classifying only the top-level opcode would
    # drop the wrapped F3. The 8-byte wrapper carries one outer CRC and no inner
    # CRC, so the inner frame is body[8:], whose last 2 bytes are that outer CRC.
    if body[0] == _MULTI_RADIO_CMD and len(body) > _MULTI_RADIO_HDR_LEN + 2:
        yield from _classify_f3_frame(
            body[_MULTI_RADIO_HDR_LEN:], qdb, keep_ts=keep_ts, stats=stats, qsh=qsh,
            file_pred=file_pred, clock=clock,
        )
        return
    yield from _classify_f3_frame(body, qdb, keep_ts=keep_ts, stats=stats, qsh=qsh,
                                  file_pred=file_pred, clock=clock)


def iter_f3_samples_stream(
    chunks: "Iterable[bytes]",
    qdb: Optional[QdbHashDb] = None,
    *,
    flush_tail: bool = True,
    cotemporal_ts: Optional[Sequence[int]] = None,
    delta: int = 0,
    stats: Optional[Dict[str, int]] = None,
    qsh: bool = False,
    file_pred: Optional[Callable[[str], bool]] = None,
    clock: Optional[LogClock] = None,
) -> Iterator[F3Sample]:
    """Streaming twin of :func:`iter_f3_samples` for a live or chunked source.

    Consumes an iterable of raw HDLC byte chunks (successive ``os.read`` results
    from a live DIAG pipe, or fixed-size reads of a file) and yields each
    :class:`F3Sample` as soon as its terminating ``0x7E`` arrives.

    Slicing on a raw ``0x7E`` mid-stream is safe: HDLC byte-stuffs any in-frame
    ``0x7E`` as ``0x7D 0x5E``, so a literal ``0x7E`` is always a delimiter. The
    trailing partial fragment is held between chunks; it never grows past one
    in-flight frame, so memory is bounded.

    Equivalence contract::

        list(iter_f3_samples_stream(chunks, qdb, flush_tail=True))
            == list(iter_f3_samples(b"".join(chunks), qdb))

    for any chunking of the same bytes. ``cotemporal_ts`` / ``delta`` /
    ``stats`` / ``qsh`` / ``file_pred`` / ``clock`` mean what they do on
    :func:`iter_f3_samples`.
    """
    keep_ts = _cotemporal_pred(cotemporal_ts, delta, stats)
    residual = b""
    for chunk in chunks:
        if not chunk:
            continue
        buf = residual + chunk
        parts = buf.split(b"\x7e")
        residual = parts.pop()  # possibly-incomplete trailing frame
        for frag in parts:
            yield from _f3_samples_from_frag(hdlc.resolve_replay_seam(frag), qdb,
                                             keep_ts=keep_ts, stats=stats, qsh=qsh,
                                             file_pred=file_pred, clock=clock)

    if flush_tail and residual:
        yield from _f3_samples_from_frag(hdlc.resolve_replay_seam(residual), qdb,
                                         keep_ts=keep_ts, stats=stats, qsh=qsh,
                                         file_pred=file_pred, clock=clock)


def _bump(stats: Optional[Dict[str, int]], key: str) -> None:
    if stats is not None:
        stats[key] = stats.get(key, 0) + 1


def _placed(ts: int, clock: Optional[LogClock], kind: str,
            stats: Optional[Dict[str, int]]) -> Tuple[int, Optional[int]]:
    """``(ts, ts_raw)`` for a 64-bit stamp, counting the replaced ones per kind."""
    if clock is None:
        return ts, None
    ts, raw = clock.place(ts)
    if raw is not None:
        _bump(stats, f"f3_ts_replaced_{kind}")
    return ts, raw


def _classify_f3_frame(
    body: bytes,
    qdb: Optional[QdbHashDb],
    *,
    keep_ts: Optional[Callable[[int], bool]] = None,
    stats: Optional[Dict[str, int]] = None,
    qsh: bool = False,
    file_pred: Optional[Callable[[str], bool]] = None,
    clock: Optional[LogClock] = None,
) -> Iterator[F3Sample]:
    """Yield :class:`F3Sample`(s) for a single unescaped frame whose opcode is at
    ``body[0]`` and whose trailing 2 bytes are the (outer) CRC.

    Handles ``0x99`` (qdb-gated), ``0x79`` plaintext, ``0x92`` legacy at hash
    level and, with ``qsh=True``, ``0x9D`` (qdb-gated). Any other opcode,
    including an inner ``0x10`` LOG frame, yields nothing.

    ``0x92`` needs no qdb: its envelope carries ts / line / ss_id / ss_mask /
    args on the wire, and only its format string is database-gated.

    ``keep_ts`` (when given) drops a frame whose timestamp fails the co-temporal
    predicate before it is yielded, but resolution counting in ``stats`` is done
    first, so the rate reflects every hashed frame.
    """
    if len(body) < 3:
        return
    cmd = body[0]
    if clock is not None:
        clock.see(body)
    if cmd == _QSH_TRACE_CMD:
        if qsh and qdb is not None:
            # The splitter works on a CRC-stripped frame.
            bodies = hdlc.split_qsh_trace_frame(body[:-2])
            times = clock.place_prints(bodies) if clock is not None else [None] * len(bodies)
            for one, ts64 in zip(bodies, times):
                yield from _qsh_sample(one, ts64, qdb, keep_ts, stats)
    elif cmd == _QSR4_TERSE_CMD and qdb is not None:
        frame = body[:-2]
        if file_pred is not None:
            # Resolve on the bare hash and drop a rejected site before its
            # arguments are decoded. The peek rejects exactly the frames the
            # full parse rejects, so the counters match the unfiltered path.
            h = peek_qsr4_terse_hash(frame)
            if h is None:
                return
            rec = qdb.resolve(h)
            _bump(stats, "f3_0x99_total")
            if rec is None:
                return
            _bump(stats, "f3_0x99_resolved")
            shared = hasattr(qdb, "shadowed") and qdb.shadowed(h) is not None
            if not shared and not file_pred(rec.file):
                _bump(stats, "f3_0x99_prefiltered")
                return
            fr = parse_qsr4_terse_frame(frame)
        else:
            try:
                fr = parse_qsr4_terse_frame(frame)
            except ValueError:
                return
            rec = qdb.resolve(fr.hash)
            _bump(stats, "f3_0x99_total")
            if rec is not None:
                _bump(stats, "f3_0x99_resolved")
            if rec is None:
                return
        ts, ts_raw = _placed(fr.timestamp, clock, KIND_QSR4, stats)
        if keep_ts is not None and not keep_ts(ts):
            return
        # getattr: a duck-typed qdb (test fakes, key-set views) has no PD book.
        layer = qdb.pd_of(fr.hash) if hasattr(qdb, "pd_of") else ""
        collision = ""
        shadow = qdb.shadowed(fr.hash) if hasattr(qdb, "shadowed") else None
        if shadow is not None:
            # Both companion qdbs claim this hash. The wire arg count is the
            # per-frame referee: render the site whose fmt it fits, and record
            # which way the decision went.
            observed = len(fr.args)
            win_fits = len(_qsh_arg_specs(rec.fmt)) == observed
            alt_fits = len(_qsh_arg_specs(shadow[0].fmt)) == observed
            if alt_fits and not win_fits:
                rec, layer, collision = shadow[0], shadow[1], "argc-override"
            elif win_fits and not alt_fits:
                collision = "argc-confirmed"
            else:
                collision = "undecidable"
        yield F3Sample(
            ts=ts,
            ts_raw=ts_raw,
            site=f"{rec.file}:{rec.line}",
            file=rec.file,
            line=rec.line,
            fmt=rec.fmt,
            args=fr.args,
            kind=KIND_QSR4,
            # The qdb row carries the site's ss_mask / ss_id; the terse frame
            # does not, so on this path they are the build-time declared values.
            ss_id=getattr(rec, "ss_id", 0) or 0,
            ss_mask=getattr(rec, "ss_mask", 0) or 0,
            qdb_layer=layer,
            qdb_collision=collision,
        )
    elif cmd == _EXT_MSG_F_CMD:
        parsed = _parse_ext_msg_f(body[:-2])
        if parsed is not None:
            ts, ts_raw = _placed(parsed.ts, clock, KIND_PLAINTEXT, stats)
            if ts_raw is not None:
                parsed = replace(parsed, ts=ts, ts_raw=ts_raw)
            if keep_ts is not None and not keep_ts(parsed.ts):
                return
            yield parsed
    elif cmd == _QSR_LEGACY_TERSE_CMD:
        env = hdlc.parse_qsr_terse_0x92_envelope(body[:-2])
        if env is None:
            return
        # ``timestamp64``, never ``timestamp``: the latter is the low u32 of the
        # wire's u56 clock, and comparing a u32 against u64 timestamps matches
        # nothing (or something unrelated). ``timestamp64`` is that u56 shifted
        # back onto the 0x79 / 0x99 u64 scale.
        ts, ts_raw = _placed(env.timestamp64, clock, KIND_QSR_LEGACY, stats)
        if keep_ts is not None and not keep_ts(ts):
            return
        yield F3Sample(
            ts=ts,
            ts_raw=ts_raw,
            # The hash IS the message identity. The source file is recoverable
            # only from the emitting build's on-device index, not from the wire,
            # so the site reports the key it actually holds.
            site=f"0x92:{env.hash:08x}",
            file="",
            line=env.line,
            fmt="",  # text needs the legacy string database: empty, never a stand-in
            args=env.args,
            kind=KIND_QSR_LEGACY,
            ss_id=env.ss_id,
            ss_mask=env.ss_mask,
        )


def _qsh_sample(
    frame: bytes, ts64: Optional[int], qdb: QdbHashDb,
    keep_ts: Optional[Callable[[int], bool]], stats: Optional[Dict[str, int]],
) -> Iterator[F3Sample]:
    """The sample for one single-print ``0x9D`` body, if its hash resolves.

    ``ts64`` is its time on the log time base, if known.
    """
    try:
        fr = parse_qsh_trace_frame(frame)
    except ValueError:
        return
    _bump(stats, "f3_0x9d_total")
    rec = qdb.resolve(fr.hash)
    # A large share of 0x9D hashes "resolve" to qdb rows with an empty fmt
    # AND file. Those are not a decode, so they count as unresolved.
    if rec is None or not rec.fmt or not rec.file:
        return
    _bump(stats, "f3_0x9d_resolved")
    ts = fr.timestamp if ts64 is None else ts64
    if keep_ts is not None and not keep_ts(ts):
        return
    yield F3Sample(
        ts=ts,
        ts_raw=None if ts64 is None else fr.timestamp,
        site=f"{rec.file}:{rec.line}",
        file=rec.file,
        line=rec.line,
        fmt=rec.fmt,
        args=tuple(qsh_trace_args(fr.payload)),
        kind=KIND_QSH,
        ss_id=fr.subsys_id,
    )


def _parse_ext_msg_f(body: bytes) -> Optional[F3Sample]:
    """Decode a plaintext ``0x79 DIAG_EXT_MSG_F`` frame (CRC already stripped).

    Layout: ``[0]=0x79 [1]=ts_type [2]=num_args [3]=drop`` then ``ts:u64`` @4,
    ``line:u16`` @12, ``ss_id:u16`` @14, ``ss_mask:u32`` @16, ``num_args`` u32
    args @20, then NUL-terminated ``fmt`` and ``file`` strings.
    """
    if len(body) < 20:
        return None
    num_args = body[2]
    args_end = 20 + 4 * num_args
    if args_end > len(body):
        return None
    ts = unpack_from("<Q", body, 4)[0]
    line = unpack_from("<H", body, 12)[0]
    ss_id = unpack_from("<H", body, 14)[0]
    ss_mask = unpack_from("<I", body, 16)[0]
    args = tuple(unpack_from("<I", body, 20 + 4 * i)[0] for i in range(num_args))
    parts = body[args_end:].split(b"\x00")
    fmt = parts[0].decode("latin1", "replace") if parts else ""
    file = parts[1].decode("latin1", "replace") if len(parts) > 1 else ""
    return F3Sample(
        ts=ts,
        site=f"{file}:{line}",
        file=file,
        line=line,
        fmt=fmt,
        args=args,
        kind=KIND_PLAINTEXT,
        # On this path the mask IS a runtime readback: the firmware emitted the
        # frame because the site's mask intersected the armed runtime mask.
        ss_id=ss_id,
        ss_mask=ss_mask,
    )


# --- records: the JSONL schema ---------------------------------------------

def render(kind: str, fmt: str, args: Sequence[int]) -> str:
    """Printf-substitute ``args`` into ``fmt`` the way ``kind`` needs.

    ``0x9D`` QSH arguments are C ``int`` words (RF telemetry is mostly negative
    dBm), so ``%d`` is read signed there. The other kinds keep the raw unsigned
    word, as the firmware passed it; a consumer that needs signed semantics
    re-interprets ``args``.
    """
    if kind == KIND_QSH:
        return format_qsh(fmt, args)
    return format_qsr4(fmt, args)


def argc_delta(kind: str, fmt: str, args: Sequence[int]) -> Optional[int]:
    """Arguments the frame carried minus arguments a looked-up ``fmt`` takes.

    A hashed frame (``0x99``, ``0x9D``) names its text only through the message
    database, and hashes shift between builds: a sibling build's database, or a
    wrong sub-build of the right one, still resolves the hash but to another
    message. The argument count is on the wire, so it can contradict the text.

    Negative (short): the text needs arguments the frame does not have. Firmware
    almost never does that, so ``fmt`` (and the ``file:line`` that came with it)
    very likely belongs to another message.
    Positive (spare): weak evidence on its own. Firmware often passes more
    arguments than the text uses, through log macros with a fixed count. In
    ``0x79`` frames, whose text is on the wire, 4.6% of 2.86 million rows do
    that and 0.01% are short.
    Zero: the counts agree. Consistent with the right text, not proof of it.
    ``None``: no opinion. The text came on the wire (``0x79``), there is no text,
    or the format has a specifier whose argument count is not one plain word
    (``%s``, ``%*d``, 64-bit ``%lld``) or that does not parse.
    """
    if kind not in (KIND_QSR4, KIND_QSH) or not fmt:
        return None
    specs = _qsh_arg_specs(fmt)
    for spec in specs:
        # "% d" is legal printf but is far more often prose ("100% done").
        if spec[-1] in "sn" or "ll" in spec or "j" in spec or " " in spec:
            return None
    left = fmt.replace("%%", "")
    for spec in specs:
        left = left.replace(spec, "", 1)
    if "%" in left:
        return None
    return len(args) - len(specs)


def argc_ok(kind: str, fmt: str, args: Sequence[int]) -> Optional[bool]:
    """Do the frame's argument count and the text's agree? ``None``: no opinion.

    ``False`` covers both directions of :func:`argc_delta`, which carry very
    different weight. The argument words are real either way.
    """
    delta = argc_delta(kind, fmt, args)
    return None if delta is None else delta == 0


def f3_record(
    s: F3Sample,
    *,
    site: Optional[str] = None,
    file: Optional[str] = None,
    file_source: Optional[str] = None,
    fmt: Optional[str] = None,
    fmt_source: Optional[str] = None,
) -> dict:
    """One sample as a plain dict, in the stable key order.

    The keyword overrides let a caller that knows more than the wire (a build
    index naming a legacy ``0x92`` frame's file, say) substitute its own site /
    file / fmt and their provenance, while keeping the schema and the render
    rule in one place. ``rendered`` is always computed from the final ``fmt``.

    Keys: ``ts, site, file, line, fmt, args, rendered, kind, ss_id, ss_mask,
    file_source, fmt_source, argc_ok``, then ``qdb_layer`` / ``qdb_collision``
    only when set (a ``0x99`` frame on a companion qdb stack), and ``ts_raw``
    only when ``ts`` is not the wire value (:class:`F3Sample`). ``argc_ok`` is
    :func:`argc_ok` of the final ``fmt``: ``False`` means the counts differ, so
    the text may be another message's. :func:`argc_delta` says which way.
    """
    args = list(s.args)
    fmt_v = s.fmt if fmt is None else fmt
    rec = {
        "ts": s.ts,
        "site": s.site if site is None else site,
        "file": s.file if file is None else file,
        "line": s.line,
        "fmt": fmt_v,
        "args": args,
        "rendered": render(s.kind, fmt_v, args),
        "kind": s.kind,
        "ss_id": s.ss_id,
        "ss_mask": s.ss_mask,
        "file_source": (_KIND_FILE_SOURCE.get(s.kind, "")
                        if file_source is None else file_source),
        "fmt_source": (_KIND_FMT_SOURCE.get(s.kind, "")
                       if fmt_source is None else fmt_source),
        "argc_ok": argc_ok(s.kind, fmt_v, args),
    }
    if s.qdb_layer:
        rec["qdb_layer"] = s.qdb_layer
    if s.qdb_collision:
        rec["qdb_collision"] = s.qdb_collision
    if s.ts_raw is not None:
        rec["ts_raw"] = s.ts_raw
    return rec


#: Raw-HDLC input to :func:`iter_f3_records`: the whole capture as one buffer,
#: or an iterable of byte chunks (any chunking).
HdlcInput = Union[bytes, bytearray, memoryview, Iterable[bytes]]


def iter_f3_records(
    data: HdlcInput,
    qdb: Optional[QdbHashDb] = None,
    *,
    qsh: bool = False,
    stats: Optional[Dict[str, int]] = None,
    clock: Optional[LogClock] = None,
) -> Iterator[dict]:
    """Yield one :func:`f3_record` dict per decodable F3 frame in ``data``.

    ``data`` is the whole raw-HDLC capture as ``bytes``, or an iterable of byte
    chunks; the chunk form holds one in-flight frame at a time, so it scales to
    any capture size. Both forms yield identical records for the same bytes.

    ``stats``, when given, is updated in place: the resolution counters from
    :func:`iter_f3_samples` plus ``records_<kind>`` per kind yielded.
    ``clock`` puts each ``ts`` on the log time base, as it does there.
    """
    if isinstance(data, (bytes, bytearray, memoryview)):
        samples = iter_f3_samples(bytes(data), qdb, stats=stats, qsh=qsh,
                                  clock=clock)
    else:
        samples = iter_f3_samples_stream(data, qdb, flush_tail=True, stats=stats,
                                         qsh=qsh, clock=clock)
    for s in samples:
        _bump(stats, f"records_{s.kind}")
        yield f3_record(s)


# --- capture files ---------------------------------------------------------

#: Read size for :func:`open_capture_chunks`.
CHUNK_BYTES = 1 << 20

_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_GZIP_MAGIC = b"\x1f\x8b"
_BZ2_MAGIC = b"BZh"
_XZ_MAGIC = b"\xfd7zXZ\x00"

#: ``on_progress(done, total, line)``: ``done`` / ``total`` are bytes of the
#: file on disk (compressed bytes, for a compressed capture); ``line`` is a
#: one-line human summary. Called every :data:`PROGRESS_BYTES` and once at the end.
ProgressFn = Callable[[int, int, str], None]
PROGRESS_BYTES = 16 << 20


def _open_decompressed(raw: IO[bytes], head: bytes) -> IO[bytes]:
    """Wrap ``raw`` in the decompressor ``head``'s magic names, if any."""
    if head.startswith(_GZIP_MAGIC):
        import gzip
        return gzip.GzipFile(fileobj=raw)
    if head.startswith(_BZ2_MAGIC):
        import bz2
        return bz2.BZ2File(raw)
    if head.startswith(_XZ_MAGIC):
        import lzma
        return lzma.LZMAFile(raw)
    if head.startswith(_ZSTD_MAGIC):
        try:
            import zstandard
        except ImportError as e:  # optional dependency
            raise RuntimeError(
                "this capture is zstd-compressed; install the 'zstandard' "
                "package, or decompress it first (zstd -d)") from e
        return zstandard.ZstdDecompressor().stream_reader(raw)
    return raw


def open_capture_chunks(
    path: Union[str, "os.PathLike[str]"],
    *,
    chunk_bytes: int = CHUNK_BYTES,
    on_bytes: Optional[Callable[[int], None]] = None,
) -> Iterator[bytes]:
    """Stream a capture file's raw HDLC bytes in ``chunk_bytes`` pieces.

    Accepts a raw HDLC file (``.hdlc`` / ``.bin``), a QMDL2 file (its binding
    prologue is skipped) and any of those compressed with gzip, bzip2, xz or,
    when the optional ``zstandard`` package is installed, zstd. The container
    is sniffed from the bytes, not the file name.

    Refuses, with :class:`diaggrok.dlf.UnsupportedFormatError`:

    * a pcap / pcapng file: deframe the DIAG stream out of it first;
    * a flat DLF file: that container holds only binary log records, so it
      carries no F3 frames at all.

    ``on_bytes(n)`` is called with the running count of on-disk bytes read.
    """
    from diaggrok import dlf

    with open(path, "rb") as raw:
        magic = raw.read(8)
        raw.seek(0)
        counted = _CountingReader(raw, on_bytes)
        stream = _open_decompressed(counted, magic)
        first = stream.read(chunk_bytes)
        if dlf._looks_like_pcap(first):
            raise dlf.UnsupportedFormatError(
                f"{path}: a pcap/pcapng container; extract the DIAG stream "
                f"from it first (F3 decode reads a raw HDLC stream)")
        if first and b"\x7e" not in first[:65536]:
            try:
                fmt = dlf.detect_format(first)
            except Exception:
                fmt = ""
            if fmt == "dlf":
                raise dlf.UnsupportedFormatError(
                    f"{path}: a flat DLF file holds binary log records only, "
                    f"so it carries no F3 frames")
        prologue = dlf.qmdl2_prologue_length(first) if first else None
        if prologue:
            first = first[prologue:]
        while first:
            yield first
            first = stream.read(chunk_bytes)


class _CountingReader:
    """A read-only file wrapper that reports bytes read to ``on_bytes``."""

    def __init__(self, raw: IO[bytes], on_bytes: Optional[Callable[[int], None]]):
        self._raw = raw
        self._on = on_bytes
        self.count = 0

    def read(self, n: int = -1) -> bytes:
        b = self._raw.read(n)
        self.count += len(b)
        if self._on is not None:
            self._on(self.count)
        return b

    def readinto(self, buf) -> int:
        n = self._raw.readinto(buf)
        self.count += n or 0
        if self._on is not None:
            self._on(self.count)
        return n

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return False

    def tell(self) -> int:
        return self.count

    @property
    def closed(self) -> bool:
        return self._raw.closed

    def close(self) -> None:  # the caller owns the underlying file
        pass

    def flush(self) -> None:
        pass


def _summary(stats: Dict[str, int]) -> str:
    """One human line for the progress callback and the CLI."""
    n = sum(v for k, v in stats.items() if k.startswith("records_"))
    parts = [f"records={n}"]
    for key, label in (("f3_0x99", "0x99"), ("f3_0x9d", "0x9D")):
        tot = stats.get(f"{key}_total", 0)
        if tot:
            res = stats.get(f"{key}_resolved", 0)
            parts.append(f"{label} resolved {res}/{tot} ({100.0 * res / tot:.1f}%)")
    leg = stats.get(f"records_{KIND_QSR_LEGACY}", 0)
    if leg:
        parts.append(f"0x92 legacy {leg} not decoded (needs a legacy index)")
    return "  ".join(parts)


def decode(
    capture: Union[str, "os.PathLike[str]", bytes, bytearray, Iterable[bytes]],
    qdb: Union[QdbHashDb, str, "os.PathLike[str]", None] = None,
    *,
    qsh: bool = True,
    on_progress: Optional[ProgressFn] = None,
    stats: Optional[Dict[str, int]] = None,
) -> Iterator[dict]:
    """Decode every F3 frame in ``capture`` to :func:`f3_record` dicts.

    ``capture`` is a file path (see :func:`open_capture_chunks` for the
    containers it reads), raw HDLC ``bytes``, or an iterable of raw HDLC
    chunks (a live source). ``qdb`` is the build's message database: a
    :class:`~diaggrok.qsr4.QdbHashDb`, a path to a ``.qdb`` file, or ``None``.
    Without it only ``0x79`` plaintext and ``0x92`` hash-level frames come
    out; ``0x99`` / ``0x9D`` need the database built for the same firmware.

    ``on_progress(done, total, line)`` is called every
    :data:`PROGRESS_BYTES` of a file read and once at the end (for an
    in-memory or streamed source, ``done`` / ``total`` are bytes consumed and
    ``0`` when unknown). ``line`` is a one-line summary: record count, qdb
    resolution rates, and how many legacy ``0x92`` frames were left undecoded.

    ``stats`` (a dict) is filled in place with the counters behind that line.

    Every ``ts`` is put on the capture's log time base, and ``ts_raw`` keeps a
    wire value that was replaced (:class:`F3Sample`). A streamed source is held
    back until its log time is known, but for 1 MiB at most. To decode a live
    source without that wait, use :func:`iter_f3_records`.

    A generator: nothing is read until it is iterated.
    """
    if stats is None:
        stats = {}
    if isinstance(qdb, (str, os.PathLike)):
        qdb = QdbHashDb.from_file(os.fspath(qdb))

    total = 0
    done = [0]
    next_beat = [PROGRESS_BYTES]

    def _on_bytes(n: int) -> None:
        done[0] = n

    clock = LogClock()
    if isinstance(capture, (bytes, bytearray, memoryview)):
        total = len(capture)
        source: HdlcInput = bytes(capture)
        done[0] = total
        clock.prime([source[:PRIME_BYTES]], counters=qsh)
    elif isinstance(capture, (str, os.PathLike)):
        total = os.path.getsize(capture)
        clock.prime(open_capture_chunks(capture), counters=qsh)
        source = open_capture_chunks(capture, on_bytes=_on_bytes)
    else:
        def _metered(chunks: Iterable[bytes]) -> Iterator[bytes]:
            for c in chunks:
                done[0] += len(c)
                yield c
        source = clock.primed(_metered(capture), counters=qsh, max_bytes=1 << 20)

    for rec in iter_f3_records(source, qdb, qsh=qsh, stats=stats, clock=clock):
        if on_progress is not None and done[0] >= next_beat[0]:
            on_progress(done[0], total, _summary(stats))
            next_beat[0] = (done[0] // PROGRESS_BYTES + 1) * PROGRESS_BYTES
        yield rec
    if on_progress is not None:
        on_progress(done[0], total or done[0], _summary(stats))


# --- reading decoded output back -------------------------------------------

def iter_jsonl_lines(path: Union[str, "os.PathLike[str]"]) -> Iterator[str]:
    """Yield text lines of a decoded ``.jsonl``, decompressing by suffix.

    ``.zst`` (needs the optional ``zstandard`` package), ``.gz``, ``.bz2`` and
    ``.xz`` are read through their decompressor; anything else as plain text.
    Streams line by line, so a multi-GB file is never held whole.
    """
    import io

    p = os.fspath(path)
    sfx = os.path.splitext(p)[1]
    if sfx == ".zst":
        try:
            import zstandard
        except ImportError as e:  # optional dependency
            raise RuntimeError(
                f"{p} is zstd-compressed; install the 'zstandard' package") from e
        with open(p, "rb") as fh:
            reader = zstandard.ZstdDecompressor().stream_reader(fh)
            yield from io.TextIOWrapper(reader, encoding="utf-8")
    elif sfx in (".gz", ".bz2", ".xz"):
        import bz2
        import gzip
        import lzma

        opener = {".gz": gzip.open, ".bz2": bz2.open, ".xz": lzma.open}[sfx]
        with opener(p, "rt", encoding="utf-8") as fh:
            yield from fh
    else:
        with open(p, "r", encoding="utf-8") as fh:
            yield from fh


def read_records(path: Union[str, "os.PathLike[str]"]) -> Iterator[dict]:
    """Yield the record dicts of a decoded ``.jsonl`` (see :func:`iter_jsonl_lines`).

    Blank lines are skipped. Pass a record to
    :meth:`F3Sample.from_jsonl_record` to get the typed sample back.
    """
    import json

    for line in iter_jsonl_lines(path):
        if line.strip():
            yield json.loads(line)


# --- command line ----------------------------------------------------------

def main(argv: Optional[Sequence[str]] = None) -> int:
    """``python -m diaggrok.f3 CAPTURE [--qdb FILE] [-o OUT]``: write JSONL.

    One JSON object per decoded F3 frame, to ``OUT`` (default stdout). A
    progress line and a final summary go to stderr. Exit 0 on success, 2 on a
    file the decoder cannot read.
    """
    import argparse
    import json
    import sys

    from diaggrok.dlf import UnsupportedFormatError
    from diaggrok.qsr4 import InvalidQdbError

    ap = argparse.ArgumentParser(
        prog="python -m diaggrok.f3",
        description="Decode F3 debug messages (0x79 plaintext, 0x99 QSR4, 0x9D "
                    "QSH) from a raw DIAG capture to JSON lines.",
        epilog="The output is as sensitive as the capture: it can hold "
               "subscriber identities (IMSI, GUTI), the cells the modem saw and "
               "GNSS fixes, often as raw arguments that no text filter can "
               "find. There is no redaction option. Do not post decoded output "
               "publicly.")
    ap.add_argument("capture", help="raw HDLC / QMDL2 capture, optionally "
                    "gz / bz2 / xz / zst compressed")
    ap.add_argument("--qdb", help="the firmware build's message database "
                    "(qdsp6m.qdb); without it only 0x79 plaintext decodes")
    ap.add_argument("-o", "--out", help="output .jsonl (default: stdout)")
    ap.add_argument("--no-qsh", action="store_true",
                    help="skip 0x9D QSH trace frames")
    ap.add_argument("-q", "--quiet", action="store_true",
                    help="no progress lines, summary only")
    args = ap.parse_args(argv)

    def _progress(done: int, total: int, line: str) -> None:
        if args.quiet:
            return
        pct = f"{100.0 * done / total:5.1f}%" if total else "     "
        print(f"[{pct}] {line}", file=sys.stderr, flush=True)

    stats: Dict[str, int] = {}
    out = open(args.out, "w", encoding="utf-8") if args.out else sys.stdout
    try:
        for rec in decode(args.capture, args.qdb, qsh=not args.no_qsh,
                          on_progress=_progress, stats=stats):
            out.write(json.dumps(rec, separators=(",", ":")) + "\n")
    except (UnsupportedFormatError, InvalidQdbError, RuntimeError, OSError) as e:
        print(f"diaggrok.f3: {e}", file=sys.stderr)
        return 2
    finally:
        if out is not sys.stdout:
            out.close()
    print(f"diaggrok.f3: {_summary(stats)}", file=sys.stderr)
    if args.qdb is None and not stats.get("records_plaintext") and \
            not stats.get(f"records_{KIND_QSR_LEGACY}"):
        print("diaggrok.f3: no plaintext F3 found; hashed 0x99 / 0x9D frames "
              "need --qdb", file=sys.stderr)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
