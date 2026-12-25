# diaggrok-provenance: re
"""Clean-room QSR4 (QShrink 4.0) hash-database reader + terse-F3 resolution.

Background
----------
The modem's ``0x99`` ``DIAG_QSR4_EXT_MSG_TERSE_F`` debug messages ship only a
**hash** of the printf format string (plus the args); the human-readable text
is recovered by looking that hash up in the build's ``qdsp6m.qdb`` hash
database. Historically diaggrok could only do this by shelling out to a
GPL-2.0-or-later tool, which is license-firewalled into
``.venv-blackbox/`` and cannot be imported by Apache-2.0-licensed diaggrok.

This module is a **clean-room, GPL-free** reimplementation. The ``qdsp6m.qdb``
format was reversed from the on-disk bytes plus the file's own
self-documenting banner — no GPL/LGPL source was read as a derivation source.

The ``qdsp6m.qdb`` container, reversed clean-room
--------------------------------------------------------
::

    off 0   u8[4]  magic = b"\\x7fQDB"      (0x7F + "QDB", ELF-style)
    off 4   u8[60] header — version/GUID words at 4..19, then zero pad
    off 64  ...     zlib stream (RFC-1950, 0x78 0xDA) of the text database

The decompressed payload is a newline-delimited **text** table. Its banner
documents the column layout authoritatively::

    # Qshrink 4.0 Hash Database File
    # Hash File Format : <hash>:<ss_mask>:<ssid>:<line>:<file>:<string>
    # Qtrace Format    : <hash>:<line>:<level>:<client>:<file>:<tag>:<string>

Each data line is six colon-separated fields (``split(":", 5)`` — the format
string itself may contain colons, so only the first five colons delimit). A
handful of section-marker / ``<MtraceContent>`` lines have a non-integer first
field and are skipped. The same DB also backs the ``0x1FE8``
``LOG_QTRACE_MESSAGES`` path via the second (Qtrace) layout.

Licensing
---------
Apache-2.0 — lives in the primary ``.venv``. Imports nothing beyond the stdlib
(``zlib``, ``struct``). The GPL path (``tools/blackbox/qsr4_decode.py``)
is retained only as an offline cross-check oracle, never a runtime dependency.

The ``0x1FE8`` Qtrace log path reads the same database
.
"""
from __future__ import annotations

import re
import zlib
from dataclasses import dataclass
from pathlib import Path
from struct import unpack_from
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

QDB_MAGIC = b"\x7fQDB"
QDB_HEADER_LEN = 64

# --- 0x98 framing, clean-room reversed ------------------------------
# ⛔ CORRECTION: the "0x98 == QSR4 terse bundle"
# model below is a MISIDENTIFICATION. On the field captures it was reversed
# from (6143 of 6143 0x98 frames in one capture), a 0x98 frame is
# ``DIAG_MULTI_RADIO_CMD_F`` wrapping an ordinary ``DIAG_LOG_F`` (0x10) BINARY
# LOG record (inner log codes 0xB1DC / 0xB193 / 0xB18B … — LTE ML1, not QSR4).
# What this code reads as ``QSR4_BUNDLE_SUBTYPE = 0x0010 @ offset 8`` is simply
# the inner ``0x10`` DIAG_LOG_F opcode; the "payload length @ 10" is the inner
# LOG length field (echoed at @12 — the DIAG_LOG_F double-length signature).
# Consequently ``parse_qsr4_bundle`` does NOT carve QSR4 terse records from
# these frames: it skims small integers out of binary LOG payloads, and the
# fabled "61% hash resolution" is SPURIOUS — those integers (0x0, 0x100, 0xC7…)
# collide with the dense low-hash region of the qdb (hash 0x0 is the ubiquitous
# ``aprv2_ipc_glink_link_state_cb`` line). A single inner code (0xB1DC) maps to
# multiple unrelated format strings; the real 0xB193 resolves to none. See
# ``is_multi_radio_log_frame`` (the correct discriminator). There is no separate "QSR4 bundle" structure in these captures.
# The genuine QSR4 terse path is the STANDALONE 0x99 frame handled by
# ``parse_qsr4_terse_frame``; it validates directly on a ``--ext-msg-f3`` /
# standalone-0x99 capture (none in the corpus yet). ``parse_qsr4_bundle`` is
# retained only for the two RE scratch tools that import it; do not trust its
# output on real 0x98 field frames.
QSR4_BUNDLE_CMD = 0x98
QSR4_BUNDLE_SUBTYPE = 0x0010  # NB: this is the inner DIAG_LOG_F opcode, not a subtype
QSR4_BUNDLE_HEADER_LEN = 12  # body == 12 + (u16 length @ offset 10), exactly
_QSR4_REC_TS_OFF = 4         # u64 DIAG timestamp within each terse record
_QSR4_REC_HASH_OFF = 16      # u32 qdb hash within each terse record
_QSR4_REC_ARGS_OFF = 20      # raw arg region begins here (precise word layout TBD)
_QSR4_REC_MIN_LEN = 20       # smallest record that still carries a hash
# Multi-radio (0x98) DIAG_LOG_F discriminator offsets, see above.
_MR_INNER_CMD_OFF = 8        # inner DIAG cmd (0x10 == DIAG_LOG_F when LOG-wrapped)
_MR_INNER_LEN_OFF = 10       # inner LOG length
_MR_INNER_LEN_ECHO_OFF = 12  # ...echoed (DIAG_LOG_F duplicated-length signature)
DIAG_LOG_F_CMD = 0x10

# --- standalone 0x99 DIAG_QSR4_EXT_MSG_TERSE_F frame -------------------------
# The terse F3 frame as it appears *unwrapped* (i.e. a ``--ext-msg-f3`` /
# standalone-0x99 capture, or the inner frame once the 0x98 multi-radio
# wrapper is removed). Header model (behaviour-spec, not a GPL derivation)::
#
#     <BBBBQLH>  (18 bytes)
#       [0]  cmd            = 0x99
#       [1]  ts_type
#       [2]  num_size_args  -> arg_num = low nibble, arg_size = high nibble
#       [3]  drop_count
#       [4]  timestamp      u64
#       [12] hash           u32
#       [16] unk            u16
#     [18:]  args           = arg_num * arg_size packed little-endian ints
#
# The HARD invariant ``len(extra) == arg_num * arg_size`` is what makes this
# self-validating: a correctly-identified frame satisfies it exactly, so a
# mismatch is a reliable "this isn't a clean 0x99 frame" signal. (The 0x98
# field frames are not terse frames at all — they are multi-radio-wrapped
# DIAG_LOG_F binary LOG; see the correction above ``parse_qsr4_bundle``.)
QSR4_TERSE_CMD = 0x99
_QSR4_TERSE_HEADER = "<BBBBQLH"
_QSR4_TERSE_HEADER_LEN = 18

__all__ = [
    "QDB_MAGIC",
    "QdbRecord",
    "QdbHashDb",
    "Qsr4TerseRecord",
    "Qsr4Frame",
    "QshTraceFrame",
    "format_qsh",
    "format_qsr4",
    "is_multi_radio_log_frame",
    "parse_qsr4_bundle",
    "parse_qsr4_terse_frame",
    "parse_qsh_trace_frame",
    "qsh_trace_args",
    "render_qsh_trace",
    "resolve_and_format",
    "InvalidQdbError",
]


class InvalidQdbError(ValueError):
    """Raised when a file does not look like a QShrink 4.0 hash database."""


@dataclass(frozen=True)
class QdbRecord:
    """One resolved hash-database entry.

    Fields ``hash``/``ss_mask``/``ss_id``/``line``/``file``/``fmt`` come from the
    6-field **Hash-File** layout (the ``<Content>`` section — F3 ``0x99``/``0x92``
    sites). The trailing ``level``/``client``/``tag`` fields are populated only
    for records parsed from the **Qtrace** layout in a ``<MtraceContent>`` section
    (the runtime QSH/QTrace text sites that ``0x9D`` / ``0x1FE8`` resolve
    against); Hash-File records leave them at their defaults. For a Qtrace
    record ``ss_mask``/``ss_id`` are not meaningful (the layout has no such
    columns) and stay 0 — ``line``/``file``/``fmt`` carry the source coordinates
    and the **tag-free** format string.
    """

    hash: int
    ss_mask: int
    ss_id: int
    line: int
    file: str
    fmt: str
    level: int = 0
    client: str = ""
    tag: str = ""


def _coerce_int(raw: bytes) -> Optional[int]:
    """Parse a qdb numeric field. Returns None when the field is blank/garbage.

    Fields are normally plain decimal; tolerate ``0x``-prefixed hex and an
    empty field (some rows carry empty ss_mask/ssid/line, e.g. the
    ``<MtraceContent>`` section) without raising.
    """
    raw = raw.strip()
    if not raw:
        return None
    try:
        return int(raw, 0)
    except ValueError:
        return None


class QdbHashDb:
    """In-memory ``hash -> QdbRecord`` map parsed from a ``qdsp6m.qdb``.

    Build with :meth:`from_file` (or :meth:`from_bytes` for an in-memory blob).
    Lookups are O(1) dict access; the whole DB (~300k rows) loads in well under
    a second and costs ~tens of MB resident.
    """

    def __init__(self, records: Dict[int, QdbRecord], *, source: str = "",
                 source_of: Optional[Dict[int, str]] = None,
                 pd: str = "") -> None:
        self._records = records
        self.source = source
        # Per-hash provenance: which layer's `source` a hash resolved from.
        # Empty for a single (non-stacked) DB — see source_of().
        self._source_of: Dict[int, str] = source_of or {}
        # Protection-domain label ("modem" / "modem_oem") — set only on the
        # layers of a PD companion stack, so every other DB keeps "".
        self.pd = pd
        # PD stacks only: hash -> winning layer's pd, and hash -> the LOSING
        # (record, pd) for a shared hash whose records differ — the collision
        # book f3correlate consults to argc-check a frame.
        self._pd_of: Dict[int, str] = {}
        self._shadowed: Dict[int, Tuple[QdbRecord, str]] = {}

    # -- construction --------------------------------------------------------
    @classmethod
    def from_file(cls, path: Union[str, Path]) -> "QdbHashDb":
        path = Path(path)
        return cls.from_bytes(path.read_bytes(), source=str(path))

    @classmethod
    def from_bytes(cls, data: bytes, *, source: str = "") -> "QdbHashDb":
        # Two on-disk containers carry the SAME colon-delimited hash table:
        #   1. The compiled ``qdsp6m.qdb`` — ``\x7fQDB`` magic + 64-byte header +
        #      a zlib stream of the text DB. (The packaged form on most parts.)
        #   2. The source-side ``msg_hash_<guid>.qsr4`` — RAW PLAINTEXT, no magic
        #      and no compression, prefixed by a ``####…`` "Qshrink 4.0 Hash
        #      Database File" comment banner. Shipped by MDM9205-class
        #      parts (BG95/BG96) that DON'T package a ``.qdb``. Validated as
        #      byte-for-byte equivalent to the compiled qdb on RM520N-GL GUID
        #      6552b4be (407917 hashes, 100% fmt agreement) — the two forms are
        #      interchangeable F3 oracles, so both decode through _parse_text_db.
        if data[:4] == QDB_MAGIC:
            try:
                text = zlib.decompress(data[QDB_HEADER_LEN:])
            except zlib.error as exc:  # pragma: no cover - corrupt-input guard
                raise InvalidQdbError(f"zlib decompress failed: {exc}") from exc
            return cls(_parse_text_db(text), source=source)
        if cls._is_text_hash_db(data):
            return cls(_parse_text_db(data), source=source)
        raise InvalidQdbError(
            f"bad magic {data[:4]!r}: expected {QDB_MAGIC!r} (compiled qdb) "
            f"or a '#'-bannered Qshrink text hash DB (msg_hash_*.qsr4)"
        )

    @staticmethod
    def _is_text_hash_db(data: bytes) -> bool:
        """True if ``data`` is a raw plaintext Qshrink hash DB (msg_hash_*.qsr4).

        Keys on the ``####…`` banner + the self-describing "Qshrink … Hash
        Database File" title the format stamps at the top, so a stray
        ``#``-leading file is not misclassified.
        """
        if data[:1] != b"#":
            return False
        return b"Qshrink" in data[:512] and b"Hash Database File" in data[:512]

    @staticmethod
    def guid_from_text_db(data: bytes) -> Optional[str]:
        """Extract the ``<GUID> … <\\GUID>`` value a text hash DB stamps in its
        header, or ``None`` if absent. The filename UUID and this tag
        agree in practice, but the in-file tag is authoritative for the corpus
        GUID scheme."""
        i = data.find(b"<GUID>")
        if i < 0:
            return None
        j = data.find(b"<", i + 6)
        if j < 0:
            return None
        return data[i + 6:j].strip().decode("latin1", "replace") or None

    # -- header introspection (clean-room reversed fields) -------------------
    @staticmethod
    def header_words(data: bytes) -> Tuple[int, int, int, int]:
        """Return the four 32-bit header words at offsets 4/8/12/16.

        These encode a build version + GUID-ish identity; their exact split is
        not needed to resolve hashes, but they're surfaced for provenance
        cross-checks between a capture's firmware and a candidate qdb.
        """
        return tuple(unpack_from("<I", data, off)[0] for off in (4, 8, 12, 16))  # type: ignore[return-value]

    # -- lookup --------------------------------------------------------------
    def resolve(self, hash_: int) -> Optional[QdbRecord]:
        return self._records.get(hash_)

    def __contains__(self, hash_: int) -> bool:
        return hash_ in self._records

    def __len__(self) -> int:
        return len(self._records)

    def __iter__(self) -> Iterable[QdbRecord]:
        return iter(self._records.values())

    # -- layering / stacking -----------------------------------------
    @classmethod
    def stacked(cls, layers: Iterable["QdbHashDb"]) -> "QdbHashDb":
        """Merge ``layers`` into one DB; **LATER layers override earlier** for a
        shared hash (last-wins, matching the ``_parse_text_db`` last-line-wins
        rule a pre-merged qdb would have — so a stacked DB and an author-time
        merged qdb resolve identically).

        Per-hash provenance is preserved: :meth:`source_of` returns the
        ``source`` of the winning layer for a given hash, so "why did this
        render as JSON" is answerable. Non-shared hashes from every layer
        resolve.
        """
        layers = list(layers)
        merged: Dict[int, QdbRecord] = {}
        prov: Dict[int, str] = {}
        # PD bookkeeping only when a layer is PD-labelled, so a plain
        # `--qdb A --qdb B` stack costs and reports exactly what it did before.
        pd_stack = any(db.pd for db in layers)
        pd_of: Dict[int, str] = {}
        shadowed: Dict[int, Tuple[QdbRecord, str]] = {}
        for db in layers:
            for h, rec in db._records.items():
                if pd_stack:
                    prev = merged.get(h)
                    if prev is not None and prev != rec:
                        shadowed[h] = (prev, pd_of.get(h, ""))
                    elif prev is not None:
                        shadowed.pop(h, None)        # identical: benign overlap
                    pd_of[h] = db.pd
                merged[h] = rec
                prov[h] = db.source or db._source_of.get(h, "")
        src = "stacked([" + ", ".join(db.source for db in layers) + "])"
        out = cls(merged, source=src, source_of=prov)
        out._pd_of = pd_of
        out._shadowed = shadowed
        return out

    def overlay(self, other: "QdbHashDb") -> "QdbHashDb":
        """Return a DB with ``other`` layered on top of ``self`` (other wins for
        shared hashes). Sugar for ``QdbHashDb.stacked([self, other])``."""
        return type(self).stacked([self, other])

    def pd_of(self, hash_: int) -> str:
        """The protection domain whose layer a hash resolved from.

        ``"modem"`` / ``"modem_oem"`` on a PD companion stack; ``""`` for any
        other DB (single, or stacked from unlabelled layers) and for an absent
        hash. A single PD-labelled DB answers with its own ``pd``.
        """
        if self._pd_of:
            return self._pd_of.get(hash_, "")
        return self.pd if (self.pd and hash_ in self._records) else ""

    def shadowed(self, hash_: int) -> Optional[Tuple[QdbRecord, str]]:
        """The ``(record, pd)`` a PD stack's winning layer HID for ``hash_``.

        Only a genuine collision — a shared hash whose records differ — is
        recorded; a byte-identical record in both layers is not. ``None``
        otherwise, including on every non-PD DB.
        """
        return self._shadowed.get(hash_)

    @property
    def collisions(self) -> int:
        """How many shared hashes carry DIFFERENT records across PD layers."""
        return len(self._shadowed)

    def source_of(self, hash_: int) -> str:
        """The ``source`` of the layer a hash resolved from, for provenance.

        For a stacked DB this is the winning layer's source; for a single DB it
        is this DB's own ``source`` when the hash is present, else ``""``.
        """
        if hash_ in self._source_of:
            return self._source_of[hash_]
        return self.source if hash_ in self._records else ""


def _parse_hashfile_line(line: bytes) -> Optional[QdbRecord]:
    """Parse one 6-field Hash-File row ``<hash>:<ss_mask>:<ssid>:<line>:<file>:<string>``.

    Returns ``None`` for a row whose first field is not an integer (section
    marker / continuation / malformed). Only the first five colons delimit, so a
    format string containing colons survives intact.
    """
    parts = line.split(b":", 5)
    if len(parts) < 6:
        return None
    h = _coerce_int(parts[0])
    if h is None:
        return None
    return QdbRecord(
        hash=h,
        ss_mask=_coerce_int(parts[1]) or 0,
        ss_id=_coerce_int(parts[2]) or 0,
        line=_coerce_int(parts[3]) or 0,
        file=parts[4].decode("latin1", "replace"),
        fmt=parts[5].decode("latin1", "replace"),
    )


def _parse_qtrace_line(line: bytes) -> Optional[QdbRecord]:
    """Parse one ``<MtraceContent>`` row in the 7-field **Qtrace** layout
    ``<hash>:<line>[|<mtracehash>]:<level>:<client>:<file>:<tag>:<string>``.

    The runtime QSH/QTrace text sites live here (validated on the RM520N-GL
    ``qdsp6m.qdb``); ``0x9D`` and ``0x1FE8`` hashes resolve to
    them. Two sub-shapes occur: a **map-only** row ``<hash>:|<mtracehash>:::::``
    (no text — kept resolvable with an empty ``fmt``) and a **full text** row.
    The ``line`` field may carry a trailing ``|<mtracehash>``; only the integer
    prefix is the source line. ``<tag>`` is a separate column (often empty) and
    is kept OUT of ``fmt`` — the flat Hash-File parse used to prepend it (or a
    bare ``:`` for an empty tag), corrupting the very format string this section
    exists to render.
    """
    parts = line.split(b":", 6)
    if len(parts) < 7:
        return None
    h = _coerce_int(parts[0])
    if h is None:
        return None
    line_field = parts[1]
    if b"|" in line_field:                       # <line>|<mtracehash>
        line_field = line_field.split(b"|", 1)[0]
    return QdbRecord(
        hash=h,
        ss_mask=0,                               # not present in the Qtrace layout
        ss_id=0,
        line=_coerce_int(line_field) or 0,
        file=parts[4].decode("latin1", "replace"),
        fmt=parts[6].decode("latin1", "replace"),
        level=_coerce_int(parts[2]) or 0,
        client=parts[3].decode("latin1", "replace"),
        tag=parts[5].decode("latin1", "replace"),
    )


# Section markers that switch the active line grammar. The compiled qdb opens
# each block with one of these; a closing ``<\...>`` marker (and the implicit
# pre-<Content> region, e.g. the synthetic test fixtures and MDM9205 text DBs)
# falls back to the Hash-File default.
_SECTION_GRAMMAR = {
    b"<Content>": "hashfile",
    b"<MtraceContent>": "qtrace",
    b"<QtraceStrContent>": "qtracestr",
}


def _parse_text_db(text: bytes) -> Dict[int, QdbRecord]:
    """Parse the decompressed colon-delimited hash table, **section-aware**.

    The QShrink 4.0 DB is a multi-grammar file: ``<Content>`` uses the 6-field
    Hash-File layout, ``<MtraceContent>`` the 7-field Qtrace layout (runtime
    QSH/QTrace text), and ``<QtraceStrContent>`` a 2-field
    ``<hash>:<shortname>`` argument-string table. The active grammar defaults to
    Hash-File and switches on an explicit opening marker, so the implicit
    pre-``<Content>`` region and marker-less text DBs parse exactly as before.

    Comment (``#``) lines, blanks, non-section ``<...>`` markers, and rows the
    active grammar rejects are skipped. ``<QtraceStrContent>`` rows are
    intentionally skipped (short arg-name table, not printf format sites — no
    consumer yet; folding them into the format-site namespace would mislabel
    ``%s`` renders). Last-line-wins on a duplicate hash (matches ``stacked``).
    """
    records: Dict[int, QdbRecord] = {}
    grammar = "hashfile"
    for line in text.split(b"\n"):
        stripped = line.strip()
        if stripped[:1] == b"<":
            marker = _SECTION_GRAMMAR.get(stripped)
            if marker is not None:
                grammar = marker
            elif stripped[:2] == b"<\\":        # closing marker -> default
                grammar = "hashfile"
            continue                            # every <...> line is structural
        if not line or line[:1] == b"#":
            continue
        if grammar == "qtracestr":
            continue                            # arg-name table — not loaded
        rec = (_parse_qtrace_line(line) if grammar == "qtrace"
               else _parse_hashfile_line(line))
        if rec is not None:
            records[rec.hash] = rec
    return records


def format_qsr4(fmt: str, args: Iterable[int]) -> str:
    """Apply printf-style substitution of ``args`` into a QSR4 ``fmt``.

    The firmware passes every argument as a raw 32-bit word; Python's ``%``
    operator handles the common ``%d/%u/%x/%X/%c`` specifiers directly. Two
    pragmatic concessions keep this robust against the long tail of real
    format strings without copying any GPL formatter:

    * ``%s``/``%p`` can't be satisfied from an int word alone, so when the
      format contains them (or arg-count disagreement raises) we fall back to
      appending the raw args rather than guessing pointer-target memory.
    * width/precision/length-modifier forms (``%08x``, ``%lld``, ``%.2f`` …)
      are left to Python's own ``%`` engine, which accepts them.
    * a raw u32 word routed to ``%c`` can exceed Unicode's ``0x110000``
      ceiling, which CPython raises as ``OverflowError`` (not a ``ValueError``
      subclass) — caught below so a single firehose record can't abort the
      whole decode.
    * the firmware routinely passes **more** arg words than the format
      consumes (trailing context / alignment padding, ~3% of resolved
      standalone-0x99 records). When the exact-count substitution
      fails, the leading prefix the format *does* consume is substituted and
      the unconsumed extras are surfaced as context, rather than leaving every
      specifier unrendered. ``%`` is strict on arg count both ways, so it is
      itself the authoritative specifier counter — correct even for the
      width-from-arg ``%*d`` form a regex would miscount, and a genuinely
      *short* arg list (no valid prefix) still falls back to raw.
    """
    args = list(args)
    if not args or "%" not in fmt:
        return fmt
    if "%s" in fmt or "%p" in fmt:
        return f"{fmt}  {args!r}"
    try:
        return fmt % tuple(args)
    except (TypeError, ValueError, OverflowError):
        # Exact-count substitution failed. Find the largest valid arg prefix
        # the format accepts — CPython's ``%`` admits exactly one prefix length
        # (== the true specifier count), so the first ``k`` that formats is
        # unambiguous — then append the unconsumed extras as context. A
        # too-short arg list, a ``%``-type mismatch, or an in-range ``%c``
        # overflow yields no valid prefix and drops to the raw fallback below.
        for k in range(len(args) - 1, -1, -1):
            try:
                head = fmt % tuple(args[:k])
            except (TypeError, ValueError, OverflowError):
                continue
            extra = args[k:]
            return f"{head}  {extra!r}" if extra else head
        return f"{fmt}  {args!r}"


def resolve_and_format(db: QdbHashDb, hash_: int, args: Iterable[int]) -> Optional[str]:
    """Convenience: resolve ``hash_`` and printf-substitute ``args``.

    Returns ``None`` when the hash is absent from ``db`` (build mismatch or a
    code-segment the DB doesn't cover).
    """
    rec = db.resolve(hash_)
    if rec is None:
        return None
    return format_qsr4(rec.fmt, args)


_QSH_ARG_SPEC = re.compile(
    r"%[-+ 0#]*[0-9]*(?:\.[0-9]+)?(?:hh|h|ll|l|z|j|t|L)?[diuoxXeEfgGaAcspn%]"
)


def _qsh_arg_specs(fmt: str) -> List[str]:
    """The printf specifiers in ``fmt`` that actually consume an argument."""
    return [m.group(0) for m in _QSH_ARG_SPEC.finditer(fmt or "") if m.group(0) != "%%"]


def qsh_trace_args(payload: bytes) -> List[int]:
    """Unpack a ``0x9D`` QSH-trace :attr:`QshTraceFrame.payload` into arg words.

    Validated on a live Quectel RM520N-GL (SDX62, ``RM520NGLAAR01A08M4G_11.200``)
    against its exact-build ``qdsp6m.qdb``: across
    5,585 frames that resolved to a **non-empty** Qtrace site, 5,584 satisfied
    ``len(payload) == 4 * argcount`` exactly — i.e. the post-header block is a
    flat array of little-endian **32-bit** words, one per printf specifier, with
    no size descriptor and no padding. (The lone outlier was a 2-specifier site
    carrying an 800-byte buffer dump.) This closes the "word layout is not yet
    verified" caveat on :class:`QshTraceFrame`.

    Trailing bytes that don't fill a whole word are dropped rather than raising —
    a truncated firehose record shouldn't abort a whole-capture decode.
    """
    n = len(payload) // 4
    return list(unpack_from(f"<{n}I", payload, 0)) if n else []


def render_qsh_trace(
    db: QdbHashDb, frame: QshTraceFrame
) -> Optional[Tuple[QdbRecord, str]]:
    """Resolve + render one :class:`QshTraceFrame`; ``None`` if not decodable.

    Returns ``(record, rendered_message)``.

    Two QSH-specific behaviours make this distinct from
    :func:`resolve_and_format`, and both were established empirically on the
    RM520N-GL corpus:

    * **Signed args.** QSH-trace ``%d`` arguments are C ``int``, and RF
      telemetry is dominated by *negative* values (RSRP/RSRQ/RSSI in dBm).
      :func:`format_qsr4` passes raw u32 words, so it renders ``-108`` as
      ``4294967188`` — plausible-looking garbage on precisely the fields that
      matter. Here ``%d``/``%i`` words are reinterpreted as ``int32`` first,
      while ``%u``/``%x``/``%o`` keep their unsigned reading.
    * **Empty-record rejection.** A large share of ``0x9D`` hashes "resolve" to
      qdb entries with an empty ``fmt`` *and* empty ``file`` (14,465 of 22,814
      frames on the reference capture). Counting those as hits reports a 99.8%
      resolution rate where the true decode yield is ~24%, so they are treated
      as unresolved and return ``None``.
    """
    return render_qsh_words(db, frame.hash, qsh_trace_args(frame.payload))


def render_qsh_words(
    db: QdbHashDb, hash_: int, words: Sequence[int]
) -> Optional[Tuple[QdbRecord, str]]:
    """Render a QSH trace record given as a site hash plus its u32 arg words.

    The core of :func:`render_qsh_trace`, for QSH trace records that do not
    arrive as a ``0x9D`` frame. The ``0x1D63`` / ``0x1D64`` / ``0x1D65``
    trace-buffer log packets carry the same record
    (``words[0]`` = site hash, ``words[1:]`` = one u32 per conversion) packed
    into a log payload; ``diaggrok.parsers._xo_trace_entries`` splits them into
    ``site_hash`` + ``args``, which go straight in here. Same signed-``%d`` and
    empty-record rules as :func:`render_qsh_trace`.
    """
    rec = db.resolve(hash_)
    if rec is None or not rec.fmt or not rec.file:
        return None
    return rec, format_qsh(rec.fmt, words)


def format_qsh(fmt: str, words: Sequence[int]) -> str:
    """Printf-substitute QSH trace ``words`` into ``fmt``.

    ``%d`` / ``%i`` words are read as signed ``int32`` (QSH arguments are C
    ``int``); ``%u`` / ``%x`` / ``%o`` keep the unsigned reading; ``%s`` / ``%p``
    print the word as hex, since a pointer target cannot be chased. A short arg
    list leaves the unfilled specifiers visible.
    """
    out: List[str] = []
    pos = 0
    i = 0
    for m in _QSH_ARG_SPEC.finditer(fmt):
        out.append(fmt[pos:m.start()])
        pos = m.end()
        spec = m.group(0)
        if spec == "%%":
            out.append("%")
            continue
        if i >= len(words):
            out.append(spec)   # short arg list — leave the specifier visible
            continue
        val = words[i]
        i += 1
        conv = spec[-1]
        try:
            if conv in "di":
                signed = unpack_from("<i", val.to_bytes(4, "little"), 0)[0]
                out.append(("%" + spec[1:]) % signed)
            elif conv in "uoxX":
                out.append(("%" + spec[1:]) % val)
            elif conv == "c":
                out.append(chr(val & 0xFF))
            elif conv in "sp":
                out.append(f"0x{val:08x}")   # can't chase a pointer target
            else:
                out.append(str(val))
        except (TypeError, ValueError, OverflowError):
            out.append(str(val))
    out.append(fmt[pos:])
    return "".join(out)


@dataclass(frozen=True)
class Qsr4TerseRecord:
    """One terse ``DIAG_QSR4_EXT_MSG_TERSE_F`` record carved from a 0x98 bundle.

    The fields that are *validated* (clean-room reversed and confirmed against a
    GUID-matched ``qdsp6m.qdb`` — coherent, monotonic-timestamp firmware traces)
    are :attr:`timestamp` and :attr:`hash`, plus the record's self-described
    length. :attr:`arg_bytes` is the raw post-hash region: the precise word
    layout (and which fixed fields, if any, precede the printf args) is not yet
    pinned, so it is surfaced verbatim rather than substituted into the format
    string. Resolve the hash with :meth:`QdbHashDb.resolve` to recover the
    format string, file and line.
    """

    timestamp: int
    hash: int
    arg_bytes: bytes
    raw: bytes

    def arg_words(self) -> Tuple[int, ...]:
        """The post-hash region read as little-endian u32 words (best-effort)."""
        n = len(self.arg_bytes) // 4
        return tuple(unpack_from("<I", self.arg_bytes, 4 * i)[0] for i in range(n))


@dataclass(frozen=True)
class Qsr4Frame:
    """A fully-decoded standalone ``0x99`` terse-F3 frame, args included.

    Unlike :class:`Qsr4TerseRecord` (carved from a 0x98 bundle, where the args
    are not at a recoverable coordinate — see ``parse_qsr4_bundle``), this is
    the unwrapped per-message frame whose ``num_size_args`` header byte makes
    the args self-delimiting and substitutable. Resolve :attr:`hash` against a
    :class:`QdbHashDb` and pass :attr:`args` to :func:`format_qsr4`.
    """

    timestamp: int
    hash: int
    args: Tuple[int, ...]
    arg_size: int
    drop_count: int
    ts_type: int


def parse_qsr4_terse_frame(frame: bytes) -> Qsr4Frame:
    """Decode one standalone ``0x99`` ``DIAG_QSR4_EXT_MSG_TERSE_F`` frame.

    ``frame`` is the de-HDLC'd terse message (CRC already stripped) whose first
    byte is :data:`QSR4_TERSE_CMD` (0x99). The args are recovered via the
    ``num_size_args`` nibble pair (arg_num = low nibble, arg_size = high nibble,
    bytes each) and validated by ``len(extra) == arg_num * arg_size`` — a
    mismatch raises :class:`ValueError` rather than emit a plausible-but-wrong
    parse. Each arg is read as an ``arg_size``-byte little-endian unsigned int.

    Note: field captures deliver terse records inside a 0x98 multi-radio bundle,
    where ``parse_qsr4_bundle`` recovers the hash but **not** the args (the
    carved record is header-only — reclen pins to the 20-byte minimum regardless
    of the format's arg count). This decoder is for the unwrapped frame: a
    ``--ext-msg-f3`` / standalone-0x99 capture, or the inner frame once the 0x98
    sub-framing is reconciled.
    """
    if len(frame) < _QSR4_TERSE_HEADER_LEN:
        raise ValueError(
            f"runt 0x99 frame: {len(frame)} < {_QSR4_TERSE_HEADER_LEN}"
        )
    if frame[0] != QSR4_TERSE_CMD:
        raise ValueError(f"not a 0x99 terse frame: cmd=0x{frame[0]:02x}")
    _cmd, ts_type, num_size_args, drop_cnt, ts, h, _unk = unpack_from(
        _QSR4_TERSE_HEADER, frame, 0
    )
    arg_num = num_size_args & 0x0F
    arg_size = (num_size_args >> 4) & 0x0F
    extra = frame[_QSR4_TERSE_HEADER_LEN:]
    if arg_size == 0:
        if arg_num != 0 or extra:
            raise ValueError(
                f"arg descriptor 0x{num_size_args:02x} says size 0 but "
                f"arg_num={arg_num}, tail={len(extra)}B"
            )
        args: Tuple[int, ...] = ()
    else:
        if len(extra) != arg_num * arg_size:
            raise ValueError(
                f"arg length mismatch: tail {len(extra)}B != "
                f"arg_num {arg_num} * arg_size {arg_size}"
            )
        args = tuple(
            int.from_bytes(extra[i * arg_size : (i + 1) * arg_size], "little")
            for i in range(arg_num)
        )
    return Qsr4Frame(
        timestamp=ts,
        hash=h,
        args=args,
        arg_size=arg_size,
        drop_count=drop_cnt,
        ts_type=ts_type,
    )


def peek_qsr4_terse_hash(frame: bytes) -> Optional[int]:
    """The format hash of a ``0x99`` terse frame, or ``None`` if it is malformed.

    Applies exactly the checks :func:`parse_qsr4_terse_frame` applies, and
    returns ``None`` precisely where that function raises, but builds no
    argument tuple. A caller that drops most frames by their hash (a source-file
    filter, say) can decide before paying for the full decode, and still count
    the same frames the full decode would.
    """
    if len(frame) < _QSR4_TERSE_HEADER_LEN or frame[0] != QSR4_TERSE_CMD:
        return None
    _cmd, _ts_type, num_size_args, _drop, _ts, h, _unk = unpack_from(
        _QSR4_TERSE_HEADER, frame, 0
    )
    arg_num = num_size_args & 0x0F
    arg_size = (num_size_args >> 4) & 0x0F
    tail = len(frame) - _QSR4_TERSE_HEADER_LEN
    if arg_size == 0:
        return h if arg_num == 0 and tail == 0 else None
    return h if tail == arg_num * arg_size else None


@dataclass(frozen=True)
class QshTraceFrame:
    """A decoded ``0x9D DIAG_QSH_TRACE_PAYLOAD_F`` (QSH trace) frame header.

    QSH is the firmware's health telemetry: periodic thermal / CPU / NPA /
    resource telemetry. Each frame carries a printf-format **hash at offset 12**
    (the same coordinate as :class:`Qsr4Frame`'s hash), localized empirically by
    the offset-spike method (the hash offset is where resolution against a
    matched qdb spikes to near 100%) and
    confirmed against a build-base-matched qdb: the hash resolves through the
    qdb's **Qtrace** section (``<hash>:<line>:<level>:<client>:<file>:<tag>:
    <string>``), not the Hash-File section that backs 0x99. Resolve :attr:`hash`
    with :meth:`QdbHashDb.resolve` to recover the trace site + format string.

    The post-header :attr:`payload` (everything after the 16-byte header) holds
    the trace args. Unlike 0x99 there is no self-delimiting ``num_size_args``
    descriptor, so the layout had to be established externally, and now is
    : it is a flat array of little-endian **u32** words, one
    per printf specifier, confirmed on 5,584 of 5,585 non-empty-fmt frames from
    a live RM520N-GL decoded against its exact-build qdb. Use
    :func:`qsh_trace_args` to unpack and :func:`render_qsh_trace` to substitute
    (the latter also handles the signed-``%d`` and empty-record traps that make
    :func:`format_qsr4` the wrong tool here).

    :attr:`subtype` is 0x45 for a frame that holds one print, which is nearly
    every frame. 0x49 is a **bundle** of prints: split it with
    :func:`diaggrok.hdlc.split_qsh_trace_frame` before parsing, or its header
    fields are read as the timestamp and the hash. (An earlier revision of this
    docstring briefly claimed the RM520N-GL banked "0x69"; that was a decimal
    ``69`` misread as hex: 69 decimal **is** 0x45.)

    The u16 at offset 2 is a **packed pair**, not one field::

        bits [13:6]  subsys_id   — the qsh_cat_e subsystem id
        bits  [5:1]  sub_stream  — which of the subsystem's trace sub-streams
        bit      0   always 0 in every corpus frame inspected

    :attr:`subsys_id` is the **same namespace** as the ``0x9001`` arming SSID and
    the ``qsh_cat_e`` category enum recovered from firmware (see
    :data:`QSH_SUBSYS_NAMES`). RF is 73/0x49 in all three
    because they are one id space, not the three the earlier write-up claimed.
    Evidence:

    * 38,832/40,174 exact agreement with the build-matched qdb ``client`` column
      on RM520N-GL ``RM520NGLAAR01A08M4G`` (6 captures pooled). Every residual is
      the qdb being *less* precise than the wire — ``subsys_id`` 76 (QSH) / 89
      (IMS) / 52 (DS) / 97 (RTP) against a qdb ``client`` of the coarse bucket
      ``OTHER``.
    * **qdb-free cross-vendor check:** on the Casa cfw3212
      (``RG520NNADAR03A03M4G``, 711,674 frames) 29 distinct ``subsys_id`` values
      appear and **100.00%** are members of ``GOLDEN_QSH_TRACE_PAIRS`` — the
      maskset the modem was actually armed with. The old ``>>8`` boundary scores
      26.5% on the same test, so the field split is not a matter of taste.
    * :attr:`sub_stream` indexes the per-subsystem **level bitmask**: under the
      golden maskset, zero frames carry a sub-stream whose level bit is clear;
      under "golden-full" (every bit set) exactly two extra sub-streams appear —
      LML1 bit 0 and RF bit 2 — which are precisely the two ``diag_mdlog``
      leaves off. The mask and the wire agree bit-for-bit.

    Practical consequence: ``subsys_id`` names subsystems the qdb cannot, because
    the naming no longer depends on a surviving format string. It resolved the
    two subsystems that are 100% QSHRINK-stripped — ``subsys_id`` 113 = L2ULFW
    and 98 = ENL2DL — which the truncated field had merged into the opaque
    ``ss_id`` 0x1c and 0x18.

    :attr:`ss_id` is retained as ``(w2 >> 8) & 0xFF`` for back-compat. It is
    ``subsys_id >> 2`` and therefore **lossy** — it merges distinct subsystems
    (0x0d = DS+IPA+TRM, 0x14 = WMS+NR5GML1, 0x18 = RTP+ENL2DL). Prefer
    :attr:`subsys_id` for all new code.

    :attr:`marker` is **NOT** stable — 0x0001 on the RM520N-GL vs 0x3306 on the
    cfw3212 — so treat it as a build/session-local client handle, not an id.
    """

    subtype: int
    ss_id: int
    marker: int
    timestamp: int
    hash: int
    payload: bytes
    subsys_id: int = 0
    sub_stream: int = 0


QSH_TRACE_CMD = 0x9D

# ``qsh_cat_e`` — the firmware's QSH subsystem-category enum, recovered from the
# ``const char *qsh_subsys_name[]`` pointer array in a modem firmware image
# and cross-validated 20/20 against the DECIMAL keys of the firmware's
# QSH event index. Byte-identical across 8 recovered SDX55/62/65 builds, so it
# is safe to embed rather than load. This is the namespace of BOTH the ``0x9001`` arming SSID and the
# ``0x9D`` wire :attr:`QshTraceFrame.subsys_id`.
QSH_SUBSYS_NAMES: Dict[int, str] = {
    0: "NONE", 1: "DSM", 2: "HEAP", 3: "CRASH", 4: "QURT", 5: "IMAGE",
    6: "MPOWER", 7: "A2", 8: "LFW", 9: "LML1", 10: "LMAC", 11: "LRLC",
    12: "LPDCP", 13: "LRRC", 14: "WFW", 15: "WL1", 16: "WMAC",
    17: "WRLC", 18: "WRRC", 19: "TFW", 20: "TL1", 21: "TRLC",
    22: "TMAC", 23: "TRRC", 24: "GFW", 25: "GSNDCP", 26: "GLLC",
    27: "GRLCUL", 28: "GRLCDL", 29: "GRR", 30: "GMAC", 31: "GL1",
    32: "ONEXL1", 33: "ONEXL2", 34: "ONEXL3", 35: "ONEXMSC",
    36: "ONEXFW", 37: "HMC", 38: "HDEC", 39: "HRX", 40: "HTX",
    41: "HSRCH", 42: "CM", 43: "SD", 44: "MMOC", 45: "PM", 46: "REG",
    47: "MM", 48: "CNM", 49: "MN", 50: "SM", 51: "PS", 52: "DS",
    53: "IPA", 54: "TRM", 55: "TCXOMGR", 56: "SLPC", 57: "VSTMR",
    58: "FWS", 59: "MSGR", 60: "HWIO", 61: "CFCM", 62: "SMS",
    63: "MEDIA", 64: "USIM", 65: "UTLKIT", 66: "UDRVRS", 67: "UPBM",
    68: "UQMI", 69: "AP", 70: "HOST", 71: "EMBMS", 72: "VOLTE",
    73: "RF", 74: "OTHER", 75: "ALL", 76: "QSH", 77: "QRARB",
    78: "CAFI", 79: "MPERF", 80: "WMS", 81: "NR5GRF", 82: "NR5GFW",
    83: "NR5GML1", 84: "NR5GMAC", 85: "NR5GL2UL", 86: "NR5GL2DL",
    87: "NR5GRRC", 88: "PLT", 89: "IMS", 90: "LOC_SM", 91: "LOC_ME",
    92: "LOC_PE", 93: "LOC_AON", 94: "BSI", 95: "LSM", 96: "SPARQ",
    97: "RTP", 98: "ENL2DL", 99: "ENL2UL", 100: "CMAPI", 101: "LMTSMGR",
    102: "MCS", 103: "MCFG", 104: "V2XL1", 105: "MSF", 106: "MACE",
    107: "THERMAL", 108: "ENL1", 109: "SSGCCS", 110: "SSGSCA",
    111: "V2XRRC", 112: "V2XL2", 113: "L2ULFW", 114: "SOS", 115: "QMCT",
    116: "COEX",
}


def qsh_subsys_name(subsys_id: int) -> str:
    """Name a ``0x9D`` :attr:`QshTraceFrame.subsys_id` / ``0x9001`` arming SSID.

    Returns the ``qsh_cat_e`` mnemonic, or ``"SUBSYS_<n>"`` for an id outside the
    recovered enum (a newer chipset generation may extend the tail). Unlike the
    qdb ``client`` column this works with **no qdb at all** and keeps working on
    the QSHRINK-stripped subsystems whose format strings are simply gone.
    """
    return QSH_SUBSYS_NAMES.get(subsys_id, f"SUBSYS_{subsys_id}")


_QSH_TRACE_HEADER = "<BBHHHII"   # cmd, subtype, h2(u16), h4(u16), marker, ts, hash
_QSH_TRACE_HEADER_LEN = 16
_QSH_TRACE_HASH_OFF = 12         # u32 qdb (Qtrace-section) hash — offset-spike pinned


def parse_qsh_trace_frame(frame: bytes) -> QshTraceFrame:
    """Decode one ``0x9D DIAG_QSH_TRACE_PAYLOAD_F`` QSH-trace frame.

    ``frame`` is the de-HDLC'd message (CRC already stripped) whose first byte is
    :data:`QSH_TRACE_CMD` (0x9D). Extracts the QSH-specific 16-byte header —
    ``subtype`` (byte 1), ``marker`` (u16 @6), ``timestamp`` (u32 @8) and the
    printf-format ``hash`` (u32 @ :data:`_QSH_TRACE_HASH_OFF`) — and surfaces the
    remaining bytes as the raw :attr:`~QshTraceFrame.payload`. Raises
    :class:`ValueError` on a non-0x9D opcode or a frame too short to hold the
    header (size≠format discipline — reject rather than mis-parse).

    Conservative by design: the hash is the **validated** field (it resolves to
    coherent QSH Qtrace sites against a build-matched qdb); the payload's arg
    layout is unverified, so it is not substituted into the format string here.
    """
    if len(frame) < _QSH_TRACE_HEADER_LEN:
        raise ValueError(
            f"runt 0x9D frame: {len(frame)} < {_QSH_TRACE_HEADER_LEN}"
        )
    if frame[0] != QSH_TRACE_CMD:
        raise ValueError(f"not a 0x9D QSH-trace frame: cmd=0x{frame[0]:02x}")
    _cmd, subtype, w2, _h4, marker, ts, h = unpack_from(
        _QSH_TRACE_HEADER, frame, 0
    )
    return QshTraceFrame(
        subtype=subtype,
        # Lossy legacy view, kept for back-compat: == subsys_id >> 2.
        ss_id=(w2 >> 8) & 0xFF,
        subsys_id=(w2 >> 6) & 0xFF,   # qsh_cat_e / 0x9001 arming SSID
        sub_stream=(w2 >> 1) & 0x1F,  # index into that SSID's level bitmask
        marker=marker,
        timestamp=ts,
        hash=h,
        payload=frame[_QSH_TRACE_HEADER_LEN:],
    )


def is_multi_radio_log_frame(body: bytes) -> bool:
    """True if ``body`` is a ``DIAG_MULTI_RADIO_CMD_F`` (0x98) frame wrapping a
    ``DIAG_LOG_F`` (0x10) binary LOG record — NOT a QSR4 terse bundle.

    ``body`` is the de-HDLC'd frame (CRC may or may not be stripped — only the
    leading header is inspected). On every 0x98 field capture inspected
    (6143 of 6143 frames in one capture) the inner DIAG_LOG_F double-length
    field is echoed — ``u16 @10 == u16 @12`` — and the body is exactly
    ``12 + that length``. That signature distinguishes a real multi-radio LOG
    wrapper from anything the (misidentified) ``parse_qsr4_bundle`` would carve.

    RE callers should skip these frames rather than feed them to the QSR4 hash
    resolver: the inner bytes are binary LOG payload (LTE ML1 codes 0xB1xx),
    and resolving them yields only spurious low-integer hash collisions.
    """
    if len(body) < QSR4_BUNDLE_HEADER_LEN + 2:
        return False
    if body[0] != QSR4_BUNDLE_CMD or body[_MR_INNER_CMD_OFF] != DIAG_LOG_F_CMD:
        return False
    length = unpack_from("<H", body, _MR_INNER_LEN_OFF)[0]
    length_echo = unpack_from("<H", body, _MR_INNER_LEN_ECHO_OFF)[0]
    if length != length_echo:
        return False
    # Exact body == 12 + inner length, allowing an optional trailing 2-byte
    # HDLC CRC (so the check holds whether or not the caller stripped it).
    return len(body) in (
        QSR4_BUNDLE_HEADER_LEN + length,
        QSR4_BUNDLE_HEADER_LEN + length + 2,
    )


def parse_qsr4_bundle(body: bytes) -> List[Qsr4TerseRecord]:
    """Carve terse QSR4 records out of one de-HDLC'd ``0x98`` bundle body.

    ``body`` is a single HDLC frame after unescaping and **with the trailing
    2-byte CRC already stripped** (i.e. ``hdlc_unescape(frag)[:-2]``), whose
    first byte is :data:`QSR4_BUNDLE_CMD` (0x98).

    Bundle layout, clean-room reversed from raw bytes::

        off 0   u8    cmd     = 0x98
        off 1   u8    version = 0x01
        off 2   u16   reserved
        off 4   u32   flags / drop-count   (0 or 1 observed)
        off 8   u16   subtype = 0x0010     (constant across every bundle seen)
        off 10  u16   payload_len L        (body == 12 + L, exactly)
        off 12  ...    L bytes of chained terse records

    Each terse record is self-delimiting via a ``u16`` length at its own
    offset 0; records are walked back-to-back until the payload is consumed.
    Within a record, the timestamp is a ``u64`` at +4 and the qdb hash a
    ``u32`` at +16 (both validated). A record whose hash does not resolve in a
    candidate DB usually means the bundle mixed in a non-terse message type or
    the DB is not GUID-matched — callers should resolve-and-filter rather than
    trust every carved record blindly.

    Returns the list of carved records (possibly empty). Raises
    :class:`ValueError` only on a structurally invalid outer header so callers
    can distinguish "not a QSR4 bundle" from "an empty one".
    """
    if len(body) < QSR4_BUNDLE_HEADER_LEN:
        raise ValueError(f"runt 0x98 bundle: {len(body)} < {QSR4_BUNDLE_HEADER_LEN}")
    if body[0] != QSR4_BUNDLE_CMD:
        raise ValueError(f"not a 0x98 bundle: cmd=0x{body[0]:02x}")
    subtype = unpack_from("<H", body, 8)[0]
    payload_len = unpack_from("<H", body, 10)[0]
    if subtype != QSR4_BUNDLE_SUBTYPE:
        raise ValueError(f"unexpected 0x98 subtype 0x{subtype:04x}")
    payload = body[QSR4_BUNDLE_HEADER_LEN : QSR4_BUNDLE_HEADER_LEN + payload_len]

    records: List[Qsr4TerseRecord] = []
    off = 0
    end = len(payload)
    while off + _QSR4_REC_MIN_LEN <= end:
        rec_len = unpack_from("<H", payload, off)[0]
        # A record must be at least big enough to hold its hash and must not run
        # past the payload; a violation means we've fallen out of sync with the
        # record stream (mixed message type), so stop rather than emit garbage.
        if rec_len < _QSR4_REC_MIN_LEN or off + rec_len > end:
            break
        rec = payload[off : off + rec_len]
        records.append(
            Qsr4TerseRecord(
                timestamp=unpack_from("<Q", rec, _QSR4_REC_TS_OFF)[0],
                hash=unpack_from("<I", rec, _QSR4_REC_HASH_OFF)[0],
                arg_bytes=rec[_QSR4_REC_ARGS_OFF:],
                raw=rec,
            )
        )
        off += rec_len
    return records
