# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Luke Jenkins
"""Reassemble a file served over the DIAG_SERV (0x12) file-read protocol.

``0x80`` / ``DIAG_SUBSYS_CMD_VER_2_F`` frames on subsystem ``0x12`` are not
telemetry: they are ``diag_qshrink4_daemon`` streaming a file — in every capture
seen so far the build's ``qdsp6m.qdb`` QShrink hash database — to the host. The
transfer is a four-record protocol (see :mod:`diaggrok.hdlc`):

===========  ==========================================================
record_type  meaning
===========  ==========================================================
0 FILE_LIST  lists the file(s): ``guid_count``, then 16-byte GUID + total size
1 OPEN       binds that GUID to a small integer handle
2 READ       one ``(offset, len, bytes)`` chunk; 4000 B until the tail
3 CLOSE      releases the handle
===========  ==========================================================

The record_type names were corrected on live hardware + MPSS RE: the
passive-capture pass called rec-0 "OPEN" and rec-1 "OPEN_ACK", but rec-0 is the
File List and rec-1 the actual OPEN — no missing fifth record type.

Why this matters beyond tidy labelling: the GUID in the FILE_LIST frame is the same
GUID ``diaggrok.f3correlate`` uses to pick a build-matched qdb, so a capture
that catches a *complete* transfer yields the hash DB needed to render that
build's ``0x99`` QSR4-terse F3 messages **from the wire alone** — no firmware
dump required. The FILE_LIST frame names that GUID even when the
transfer is *refused* (``size=0``, ``handle=0``), so a capture can name a qdb
that nobody holds yet.

Usage::

    r = DiagServFileReassembler()
    for frame in iter_outer_frames(data):
        hdr = parse_subsys_v2_header(frame.body)
        if hdr is not None:
            r.add(hdr)
    if r.complete:
        Path("qdsp6m.qdb").write_bytes(r.contiguous_bytes())
"""
from __future__ import annotations

from .hdlc import (
    DIAG_SERV_CLOSE,
    DIAG_SERV_FILE_LIST,
    DIAG_SERV_OPEN,
    DIAG_SERV_READ,
    DiagServTransfer,
    Subsys0x80Header,
)

__all__ = [
    "DiagServRecordType",
    "DiagServFileReassembler",
]


class DiagServRecordType:
    """The ``record_type`` @[14:16] values, as an importable namespace.

    The names were corrected on live hardware: rec-0 is ``FILE_LIST``
    (once called ``OPEN``) and rec-1 is ``OPEN`` (once called ``OPEN_ACK``).
    """

    FILE_LIST = DIAG_SERV_FILE_LIST
    OPEN = DIAG_SERV_OPEN
    READ = DIAG_SERV_READ
    CLOSE = DIAG_SERV_CLOSE



class DiagServFileReassembler(DiagServTransfer):
    """Accumulate READ chunks by file offset and rebuild the served file.

    Chunks are stored by offset rather than appended in arrival order, so a
    capture that starts mid-transfer, or drops frames, produces a *reported
    hole* instead of a silently-shifted file — the failure that would make a
    reconstructed qdb subtly wrong rather than obviously absent.

    The geometry (``gaps`` / ``complete`` / ``bytes_held`` / …) is inherited
    from :class:`~diaggrok.hdlc.DiagServTransfer`, which the scan path uses
    without payload retention. This subclass adds only the served
    bytes and :meth:`contiguous_bytes` — so a sidecar saying a transfer is
    complete and a ``--verify`` run saying so are the *same* computation.
    """

    def __init__(self) -> None:
        super().__init__()
        self._chunks: dict[int, bytes] = {}

    def _store(self, header: Subsys0x80Header) -> None:
        super()._store(header)
        self._chunks[header.file_offset] = header.payload

    def contiguous_bytes(self) -> bytes:
        """The unbroken run of file bytes starting at the lowest offset held.

        ⚠️ The walk advances ``cursor`` by each chunk's own length, so a
        **zero-length** chunk would leave it standing still while
        ``cursor in self._chunks`` stayed true — an infinite loop that adds
        nothing, so it does not even crash. :meth:`add` makes that unreachable
        (it skips ``read_len == 0`` probes and rejects a body that disagrees
        with its declared length), but a loop whose termination depends on a
        caller's invariant should say so rather than hang: a hang gives you no
        stack, no assertion and no failing test name, only a suite that looks
        slow. Found by mutation M6, which spun for 9m28s at 100% CPU.
        """
        if not self._chunks:
            return b""
        out = bytearray()
        cursor = min(self._chunks)
        while cursor in self._chunks:
            chunk = self._chunks[cursor]
            if not chunk:
                raise ValueError(
                    f"zero-length chunk stored at offset 0x{cursor:x}: the "
                    "reassembler's no-empty-chunk invariant is broken, and "
                    "walking it would not terminate"
                )
            out += chunk
            cursor += len(chunk)
        return bytes(out)
