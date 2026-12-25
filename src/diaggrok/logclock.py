"""Put F3 timestamps on the capture's LOG time base.

A DIAG stream carries log records and F3 prints in one sequence, so the log
record just before a print says when the print was sent. That matters because an
F3 timestamp is not always usable:

* Some builds leave the ``0x79`` / ``0x99`` time field unset. It then holds zero
  or stale memory, while the rest of the frame is good.
* Prints from the application processor can carry a clock of their own.
* ``0x9D`` (QSH trace) carries only a 32-bit 19.2 MHz counter, which wraps every
  223.7 seconds.

:class:`LogClock` follows the log time through a stream and answers two
questions: is this 64-bit stamp on the log time base (:meth:`LogClock.place`),
and what 64-bit time is this 32-bit counter (:meth:`LogClock.place_counter`).

Log stamps can be bad as well. Some log codes repeat one wrong stamp over many
records, so stamps that agree prove little when they come from one code. A jump
to a new time needs different log codes to agree, or a code that has been right
before. A code whose stamps keep being contradicted by the others has no say,
until its new time clearly outvotes everything else.

Stdlib only.
"""
from __future__ import annotations

import itertools
from struct import unpack_from
from typing import Dict, Iterable, Iterator, List, Optional, Tuple

from diaggrok import hdlc

__all__ = ["LogClock", "newest_counter", "print_ages", "TICKS_PER_SECOND", "DEFAULT_TOLERANCE"]

#: The 64-bit DIAG time counts 1.25 ms units in its upper 48 bits.
TICKS_PER_SECOND = 800 << 16

#: How far a stamp may be from the log time and still be believed. Log records
#: and prints leave the modem through different buffers, and on good captures
#: they are up to about 100 seconds apart.
DEFAULT_TOLERANCE = 120 * TICKS_PER_SECOND

#: A 19.2 MHz counter advances 375 for every 1024 ticks of DIAG time, exactly.
_COUNTER_NUM, _COUNTER_DEN = 375, 1024
_COUNTER_MOD = 1 << 32
_COUNTER_HZ = 19_200_000

_LOG_CMD = 0x10
_QSH_TRACE_CMD = 0x9D

#: Evidence needed before the clock jumps: this many agreeing stamps in a row,
#: from at least two log codes ...
_JUMP_RECORDS = 3
#: ... or, whatever the codes, this lead over all other rejected stamps with no
#: log record agreeing with the clock in between. Runs of one repeated bad stamp
#: are common, so the number is large. Before the clock is set, 64 will do.
_JUMP_VOTES = 256
_FIRST_VOTES = 64
#: A code is ignored once its contradicted stamps outnumber its good ones by
#: more than this.
_GRACE = 3
#: A forward step up to this size is an ordinary quiet gap: _JUMP_RECORDS
#: agreeing stamps are enough from such a code.
_QUIET_GAP = 24 * 3600 * TICKS_PER_SECOND

#: Priming stops at this many log stamps (and, when counters are wanted, this many
#: log records with a counter right after them).
_PRIME_STAMPS = 64
_PRIME_PAIRS = 9
#: With fewer log stamps than this, priming also looks at the F3 stamps.
_FEW_STAMPS = 8
_PRIME_F3 = 4096
#: Priming gives up after this many bytes of input.
PRIME_BYTES = 16 << 20

#: The counter offset is fitted again when this many counters in a row, each the
#: first after a log record, are off by more than _REFIT_COUNTS and agree.
_REFIT_RUN = 64
_REFIT_COUNTS = _COUNTER_HZ // 4
#: Neighbouring prints in a bundle may be this much out of order.
_BUNDLE_SLACK = 20 * _COUNTER_HZ
#: A counter step up to this size is followed at once. A larger one can also be
#: an old frame that arrives late, so _JUMP_RECORDS frames have to agree on it.
_COUNTER_STEP = 30 * TICKS_PER_SECOND
#: Half a counter wrap, in ticks of the 64-bit time.
_HALF_WRAP = (_COUNTER_MOD // 2) * _COUNTER_DEN // _COUNTER_NUM


def _signed32(value: int) -> int:
    return (value + (1 << 31)) % _COUNTER_MOD - (1 << 31)


def newest_counter(body: bytes) -> Optional[int]:
    """The last counter in a ``0x9D`` frame that is not zero, or ``None``."""
    for one in reversed(hdlc.split_qsh_trace_frame(body)):
        counter = _counter_of(one)
        if counter:
            return counter
    return None


def _counter_of(body: bytes) -> int:
    return unpack_from("<I", body, 8)[0] if len(body) >= 12 else 0


def print_ages(bodies: List[bytes]) -> List[int]:
    """How much older each print of one frame is than its last one.

    ``bodies`` is what :func:`diaggrok.hdlc.split_qsh_trace_frame` returns. A
    bundle can hold prints from many counter wraps, so the ages are summed from
    neighbour to neighbour. In ticks of the 64-bit time; a print without a
    counter gets 0.
    """
    ages: List[int] = []
    later, age = 0, 0
    for body in reversed(bodies):
        counter = _counter_of(body)
        if counter and later:
            step = (later - counter) % _COUNTER_MOD
            age += step - _COUNTER_MOD if step > _COUNTER_MOD - _BUNDLE_SLACK else step
        ages.append(age * _COUNTER_DEN // _COUNTER_NUM if counter else 0)
        later = counter or later
    return ages[::-1]


def _to_counter(ts: int) -> int:
    return ts * _COUNTER_NUM // _COUNTER_DEN


class LogClock:
    """Follow a stream's log time, and place other timestamps on it.

    Feed every frame, in stream order, to :meth:`see`; ask :meth:`place` /
    :meth:`place_counter` between frames. Until :attr:`now` is set the clock
    knows no time and changes nothing, so prime it from the head of the stream
    (:meth:`prime`, :meth:`primed`) to cover prints that precede the first log
    record.
    """

    def __init__(self, tolerance: int = DEFAULT_TOLERANCE) -> None:
        if tolerance <= 0:
            raise ValueError(f"tolerance must be positive, got {tolerance}")
        self.tolerance = tolerance
        #: The last believed log timestamp, or ``None``.
        self.now: Optional[int] = None
        #: Newest believed F3 stamp. It keeps the clock moving while no log
        #: record arrives, and it never moves the clock back.
        self._f3_now: Optional[int] = None
        # Agreeing stamps that are not believed yet: the last one, and how many
        # each log code sent.
        self._run_ts = 0
        self._run: Dict[int, int] = {}
        # Majority vote over the rejected stamps since a record last agreed.
        self._vote_ts = 0
        self._votes = 0
        # Per log code: stamps that agreed with the clock, and stamps that were
        # rejected and then contradicted.
        self._agreed: Dict[int, int] = {}
        self._strikes: Dict[int, int] = {}
        self._offset: Optional[int] = None       # counter = to_counter(ts) + offset
        self._off_run: List[int] = []
        self._log_is_fresh = False               # no 0x9D frame since the log record
        #: Time of the last 0x9D frame since the last log record. It carries
        #: the unwrap through a gap in the log records longer than one wrap.
        self._counter_now: Optional[int] = None
        self._far_ts = 0            # a large counter step, not followed yet ...
        self._far = 0               # ... and how many frames agree on it
        self._behind = 0            # log records in a row far behind _counter_now
        self.jumps = 0
        self.log_rejected = 0

    # --- log records -------------------------------------------------------

    def see(self, body: bytes) -> None:
        """Take one unescaped frame of any type, in stream order.

        Log records move the clock. ``0x9D`` frames fit the counter offset.
        """
        if len(body) < 16:
            return
        if body[0] == _QSH_TRACE_CMD:
            counter = newest_counter(body)
            if self.now is not None and counter:
                self._see_counter(counter)
            return
        if body[0] != _LOG_CMD:
            return
        code, ts = unpack_from("<HQ", body, 6)
        if self.now is not None and self._near(ts):
            self.now = ts
            self._log_is_fresh = not self._counter_is_far_ahead(ts)
            self._agreed[code] = self._agreed.get(code, 0) + 1
            self._votes = 0
            if self._run:
                self._drop_run()
            return
        self._consider_jump(ts, code)

    def _near(self, ts: int) -> bool:
        if abs(ts - self.now) <= self.tolerance:
            return True
        return self._f3_now is not None and abs(ts - self._f3_now) <= self.tolerance

    def _counter_is_far_ahead(self, ts: int) -> bool:
        """Is this log record a late one, more than half a wrap behind the counter?

        If so the counter keeps the time, unless _JUMP_RECORDS of them say so.
        """
        if self._counter_now is not None and self._counter_now - ts > _HALF_WRAP:
            self._behind += 1
            if self._behind < _JUMP_RECORDS:
                return True
        self._counter_now = None
        self._far = self._behind = 0
        return False

    def _consider_jump(self, ts: int, code: int) -> None:
        self.log_rejected += 1
        if not ts:
            return
        if self._votes and abs(ts - self._vote_ts) > self.tolerance:
            self._votes -= 1
        else:
            self._vote_ts = ts
            self._votes += 1
            if self._votes >= (_FIRST_VOTES if self.now is None else _JUMP_VOTES):
                self._set(ts)
                return
        if self._strikes.get(code, 0) > self._agreed.get(code, 0) + _GRACE:
            return
        if self._run and abs(ts - self._run_ts) > self.tolerance:
            self._drop_run()
        self._run_ts = ts
        self._run[code] = self._run.get(code, 0) + 1
        if len(self._run) > 1:
            if sum(self._run.values()) >= _JUMP_RECORDS:
                self._set(ts)
        elif (self._run[code] >= _JUMP_RECORDS and self._is_known(code)
                and self._is_quiet_gap(ts)):
            self._set(ts)

    def _is_known(self, code: int) -> bool:
        """Has this code been right, and hardly ever wrong?"""
        return self._agreed.get(code, 0) > 8 * self._strikes.get(code, 0)

    def _drop_run(self) -> None:
        """Forget the stamps that were waiting for support, and count them."""
        for code, n in self._run.items():
            self._strikes[code] = self._strikes.get(code, 0) + n
        self._run = {}

    def _is_quiet_gap(self, ts: int) -> bool:
        return self.now is not None and 0 < ts - self.now <= _QUIET_GAP

    def _set(self, ts: int) -> None:
        if self.now is not None:
            self.jumps += 1
        if not self._is_quiet_gap(ts):
            # The log time was set anew, and the counter runs on through that.
            self._offset = None
            self._off_run = []
        self.now = ts
        self._f3_now = None
        self._log_is_fresh = True
        self._counter_now = None
        self._far = self._behind = 0
        self._run = {}
        self._votes = 0

    # --- F3 timestamps -----------------------------------------------------

    def place(self, ts: int) -> Tuple[int, Optional[int]]:
        """``(time, raw)`` for a 64-bit F3 stamp.

        A stamp on the log time base comes back as ``(ts, None)``. Any other is
        replaced by the time of the last log record, and ``raw`` is the wire
        value. With no log time yet, the stamp is returned unchanged.
        """
        if self.now is None:
            return ts, None
        if self._near(ts):
            if ts > (self._f3_now if self._f3_now is not None else self.now):
                self._f3_now = ts
            return ts, None
        if (self._run and abs(ts - self._run_ts) <= self.tolerance
                and (self._is_quiet_gap(self._run_ts)
                     or any(self._is_known(c) for c in self._run))):
            return ts, None     # agrees with the first log records of a new time
        return self.now, ts

    def place_prints(self, bodies: List[bytes]) -> List[Optional[int]]:
        """The 64-bit time of each print of one ``0x9D`` frame.

        ``bodies`` is what :func:`diaggrok.hdlc.split_qsh_trace_frame` returns.
        The last print is placed by :meth:`place_counter`, and the others by how
        much older they are (:func:`print_ages`).
        """
        counters = [_counter_of(b) for b in bodies]
        newest = next((c for c in reversed(counters) if c), 0)
        last = self.place_counter(newest)
        return [self.now if not c else None if last is None else last - age
                for c, age in zip(counters, print_ages(bodies))]

    def place_counter(self, counter: int) -> Optional[int]:
        """The 64-bit time of a 32-bit 19.2 MHz counter, or ``None`` when there is
        no log time, or no ``0x9D`` frame yet to relate the two.

        The log time only decides which wrap the counter belongs to. The result
        depends on the unwrapped counter alone, so it rises whenever the counter
        does, across a wrap too. A counter of zero is an unset field, and gets
        the time of the last log record.
        """
        if self.now is None:
            return None
        if not counter:
            return self.now
        if self._offset is None:
            return None
        expected = _to_counter(self.now if self._counter_now is None
                               else self._counter_now)
        off = _signed32(counter - expected - self._offset)
        # Round to nearest, so a counter maps back to the tick it came from.
        return ((expected + off) * _COUNTER_DEN + _COUNTER_NUM // 2) // _COUNTER_NUM

    def _see_counter(self, counter: int) -> None:
        if not counter:
            return
        if self._log_is_fresh:
            self._log_is_fresh = False
            self._check_fit(counter)
        ts = self.place_counter(counter)
        if ts is None:
            return
        last = self.now if self._counter_now is None else self._counter_now
        if abs(ts - last) > _COUNTER_STEP:
            if not self._far or abs(ts - self._far_ts) > _COUNTER_STEP:
                self._far = 0
            self._far_ts = ts
            self._far += 1
            if self._far < _JUMP_RECORDS:
                return
        self._counter_now = ts
        self._far = 0

    def _check_fit(self, counter: int) -> None:
        """Compare a counter with the log record just before it."""
        expected = _to_counter(self.now)
        if self._offset is None:
            self._offset = _signed32(counter - expected)
            return
        off = _signed32(counter - expected - self._offset)
        run = self._off_run
        if abs(off) <= _REFIT_COUNTS:
            if run:
                self._off_run = []
            return
        if run and abs(off - run[-1]) > _REFIT_COUNTS:
            run.clear()
        run.append(off)
        if len(run) >= _REFIT_RUN:
            self._offset = _signed32(self._offset + sorted(run)[len(run) // 2])
            self._off_run = []

    # --- priming -----------------------------------------------------------

    def prime(self, chunks: Iterable[bytes], *, counters: bool = False,
              max_bytes: int = PRIME_BYTES) -> "LogClock":
        """Set the clock from the head of a raw-HDLC stream; returns ``self``.

        Consumes only as much of ``chunks`` as it needs. When there are hardly any
        log records, the F3 stamps have a say too: many prints that agree are
        better evidence than one log record. ``counters=True`` also
        fits the ``0x9D`` counter offset, from the first frame after each of the
        first log records.
        """
        for _ in self._prime_steps(chunks, counters, max_bytes):
            pass
        return self

    def primed(self, chunks: Iterable[bytes], *, counters: bool = False,
               max_bytes: int = PRIME_BYTES) -> Iterator[bytes]:
        """Prime from ``chunks`` and return an iterator over all of them.

        For a source that can be read only once: the head is held in memory
        until the clock is set, then handed on.
        """
        source = iter(chunks)
        head = list(self._prime_steps(source, counters, max_bytes))
        return itertools.chain(head, source)

    def _prime_steps(self, chunks: Iterable[bytes], counters: bool,
                     max_bytes: int) -> Iterator[bytes]:
        stamps: List[Tuple[int, int]] = []      # (log ts, log code)
        # (0x9D counter, log ts before it, number of that log record)
        pairs: List[Tuple[int, int, int]] = []
        f3: List[Tuple[int, int]] = []          # (F3 ts, minus its opcode)
        taken = 0
        residual = b""
        for chunk in chunks:
            yield chunk
            taken += len(chunk)
            parts = (residual + chunk).split(b"\x7e")
            residual = parts.pop()
            self._collect(parts, stamps, pairs, f3)
            if taken >= max_bytes or (
                    len(stamps) >= _PRIME_STAMPS
                    and (not counters or len(pairs) >= _PRIME_PAIRS)):
                break
        else:
            self._collect([residual], stamps, pairs, f3)
        if stamps and len(stamps) < _FEW_STAMPS:
            stamps += f3
        first = _first_of_largest_cluster(stamps, self.tolerance)
        if first is None:
            return
        self._set(first)
        for ts, code in stamps:
            if code >= 0 and abs(ts - first) <= self.tolerance:
                self._agreed[code] = self._agreed.get(code, 0) + 1
        if counters:
            offs = [c - _to_counter(t) for c, t, _ in pairs
                    if abs(t - first) <= self.tolerance]
            if offs:
                ref = offs[0]
                near = sorted(_signed32(o - ref) for o in offs)
                self._offset = _signed32(ref + near[len(near) // 2])

    @staticmethod
    def _collect(frags: Iterable[bytes], stamps: List[Tuple[int, int]],
                 pairs: List[Tuple[int, int, int]], f3: List[Tuple[int, int]]) -> None:
        for frag in frags:
            body = _inner_body(frag)
            if body is None or len(body) < 16:
                continue
            if body[0] == _LOG_CMD:
                code, ts = unpack_from("<HQ", body, 6)
                if ts:
                    stamps.append((ts, code))
            elif body[0] == _QSH_TRACE_CMD and stamps:
                # Only the first one after a log record: a later one can be any
                # time after it.
                if pairs and pairs[-1][2] == len(stamps):
                    continue
                counter = newest_counter(body)
                if counter:
                    pairs.append((counter, stamps[-1][0], len(stamps)))
            elif body[0] in (0x79, 0x99) and len(f3) < _PRIME_F3:
                ts = unpack_from("<Q", body, 4)[0]
                if ts > TICKS_PER_SECOND:       # less is an unset field
                    f3.append((ts, -body[0]))


def _inner_body(frag: bytes) -> Optional[bytes]:
    """One fragment unescaped, with a ``0x98`` multi-radio envelope removed."""
    if len(frag) < 3:
        return None
    try:
        body = hdlc.hdlc_unescape(hdlc.resolve_replay_seam(frag))
    except Exception:
        return None
    if len(body) > 10 and body[0] == 0x98:
        return body[8:]
    return body


def _first_of_largest_cluster(stamps: List[Tuple[int, int]], gap: int) -> Optional[int]:
    """The earliest-arriving stamp of the best group of ``(ts, code)`` pairs.

    Stamps within ``gap`` of the next one form a group. The best group has the
    most different codes, then the most stamps.
    """
    groups: List[List[Tuple[int, int]]] = []
    for ts, code in sorted(stamps):
        if not groups or ts - groups[-1][-1][0] > gap:
            groups.append([])
        groups[-1].append((ts, code))
    if not groups:
        return None
    best = max(groups, key=lambda g: (len({c for _, c in g}), len(g)))
    return next(ts for ts, _ in stamps if best[0][0] <= ts <= best[-1][0])
