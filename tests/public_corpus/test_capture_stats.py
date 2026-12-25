"""Public zero-PII tests for diaggrok.capture_stats: frame counting, code
extraction, rates, the F3 share and the growing-file tail.

Every frame is hand-built from the documented header layouts and HDLC-framed
with a real CRC. No byte comes from a capture.
"""
from __future__ import annotations

import os
import random
import struct

import pytest

from diaggrok import capture_stats as ds
from diaggrok.hdlc import crc16_ccitt, hdlc_unescape

hdlc_encode = ds.encode_frame


# ── synthetic DIAG payloads ──────────────────────────────────────────────────

def log_f(code: int, body: bytes = b"\x01\x02\x03") -> bytes:
    n = 12 + len(body)
    return struct.pack("<BBHHHQ", 0x10, 0, n, n, code, 0x1122334455) + body


def ext_msg(ss_id: int, nargs: int = 1) -> bytes:
    return (struct.pack("<BBBBQHHI", 0x79, 0, nargs, 0, 7, 123, ss_id, 4)
            + b"\x05\x00\x00\x00" * nargs + b"fmt %d\x00file.c\x00")


def qsr_terse(ss_id: int, nargs: int = 2) -> bytes:
    return (struct.pack("<BBHB", 0x92, 0, nargs, 9) + b"\x00" * 7
            + struct.pack("<HHII", 55, ss_id, 4, 0xDEADBEEF) + b"\x01\x00\x00\x00" * nargs)


def qsh(subsys: int, sub_stream: int = 3) -> bytes:
    w2 = (subsys << 6) | (sub_stream << 1)
    return struct.pack("<BBHHHII", 0x9D, 0x45, w2, 0, 1, 99, 0xCAFE) + b"\x00" * 8


def event_item(eid: int, payload: bytes = b"", short_ts: bool = False) -> bytes:
    spec = len(payload) if len(payload) <= 2 else 3
    raw = eid | (spec << 13) | (0x8000 if short_ts else 0)
    out = struct.pack("<H", raw) + (struct.pack("<H", 1) if short_ts else struct.pack("<Q", 1))
    if spec == 3:
        out += bytes([len(payload)])
    return out + payload


def event_report(*items: bytes) -> bytes:
    region = b"".join(items)
    return struct.pack("<BH", 0x60, len(region)) + region


def wrap(inner: bytes) -> bytes:
    return bytes([0x98, 1, 0, 0, 1, 0, 0, 0]) + inner


def frames(*payloads: bytes) -> bytes:
    return b"".join(hdlc_encode(p) for p in payloads)


# ── decode ───────────────────────────────────────────────────────────────────

def test_crc16_check_value_and_agrees_with_diaggrok_hdlc():
    assert ds.crc16(b"123456789") == 0x906E           # the published CRC-16/X.25 check
    rnd = random.Random(1)
    for n in (0, 1, 2, 7, 64, 300):
        for _ in range(20):
            data = bytes(rnd.randrange(256) for _ in range(n))
            assert ds.crc16(data) == crc16_ccitt(data)


def test_encode_decode_round_trip_and_agree_with_diaggrok_hdlc():
    rnd = random.Random(2)
    for _ in range(300):
        p = bytes(rnd.choice((0x7E, 0x7D, 0x5E, 0x5D, rnd.randrange(256)))
                  for _ in range(rnd.randrange(1, 40)))
        frame = hdlc_encode(p)
        assert frame.endswith(b"\x7e") and b"\x7e" not in frame[:-1]
        raw = frame[:-1]
        assert ds.decode_frame(raw) == p
        assert hdlc_unescape(raw)[:-2] == p


@pytest.mark.parametrize("raw", [
    b"\x10\x00\x00", b"\x7d\x23\x01\x02\x03", b"\x01\x02\x7d", b"\x01", b"",
])
def test_runts_and_bad_crcs_decode_to_none(raw):
    assert ds.decode_frame(raw) is None


def test_odd_escape_takes_the_slow_path_with_the_same_answer():
    p = b"\x10\x01\x02"
    c = ds.crc16(p)
    good = p + bytes([c & 0xFF, c >> 8])
    raw = b"\x7d" + bytes([good[0] ^ 0x20]) + good[1:]   # 7D 30: legal, not 5E/5D
    assert ds.decode_frame(raw) == p


def test_bad_crc_is_rejected():
    frame = bytearray(hdlc_encode(b"\x00abc")[:-1])
    frame[1] ^= 0x01
    assert ds.decode_frame(bytes(frame)) is None


# ── categorisation ──────────────────────────────────────────────────────────

def test_categories_and_codes():
    st = ds.Stats()
    blob = frames(
        log_f(0xB0C0), log_f(0xB0C0), log_f(0x1526),
        ext_msg(47), ext_msg(47, nargs=0), qsr_terse(89),
        qsh(9), qsh(61, 0),
        event_report(event_item(2243), event_item(1609, b"\x01\x02\x03\x04", short_ts=True),
                     event_item(2243, b"\x07")),
        b"\x99\x00\x00\x00" + b"\x00" * 14,
        b"\x4b\x12\x00\x00",
        wrap(log_f(0xB821)), wrap(ext_msg(65)),
    )
    rest = st.add_buffer(blob, now=50.0)
    assert rest == b""
    cats = {k: c.count for k, c in st.categories.items()}
    assert cats == {0x10: 4, 0x79: 3, 0x92: 1, 0x9D: 2, 0x60: 1, 0x99: 1, 0x4B: 1}
    assert st.wrapped == 2
    assert {k: c.count for k, c in st.log_codes.items()} == {0xB0C0: 2, 0x1526: 1, 0xB821: 1}
    assert {k: c.count for k, c in st.f3_ss.items()} == {47: 2, 89: 1, 65: 1}
    assert {k: c.count for k, c in st.qsh_subsys.items()} == {9: 1, 61: 1}
    assert {k: c.count for k, c in st.events.items()} == {2243: 2, 1609: 1}
    # long-ts item with no payload: 2 + 8 bytes; short-ts with a 4-byte payload: 2+2+1+4
    assert st.events[1609].bytes == 9
    assert st.events[2243].bytes == 10 + 11
    assert st.total.count == 13
    assert sum(c.bytes for c in st.categories.values()) == len(blob)
    assert st.bad_crc == 0
    assert ds.category_name(0x4B) == "response 0x4B"
    assert ds.category_name(0x10) == "LOG"


def test_bad_crc_and_malformed_bodies():
    st = ds.Stats()
    good = hdlc_encode(log_f(0x1234))
    broken = bytearray(good)
    broken[3] ^= 0xFF
    bad92 = qsr_terse(5)[:-4]            # length no longer 24 + 4*num_args
    bad60 = event_report(event_item(7))[:-1]
    st.add_buffer(bytes(broken) + good + frames(bad92, bad60, b"\x10\x00"), now=1.0)
    assert st.bad_crc == 1
    assert st.bad_bytes == len(broken)
    assert st.categories[0x10].count == 2      # the short 0x10 frame counts, no code
    assert list(st.log_codes) == [0x1234]
    assert st.categories[0x92].count == 1 and not st.f3_ss
    assert st.categories[0x60].count == 1 and not st.events
    assert st.event_unparsed == 1


def test_walk_events_rejects_overrun():
    assert ds.walk_events(event_report(event_item(1, b"abc"))) == [(1, 2 + 8 + 1 + 3)]
    p = bytearray(event_report(event_item(1, b"abc")))
    p[13] = 200                     # item length byte: payload runs past the end
    assert ds.walk_events(bytes(p)) is None


# ── rates ────────────────────────────────────────────────────────────────────

def test_rates_over_window():
    st = ds.Stats()
    for sec in range(100, 110):
        st.add_buffer(frames(*[log_f(0x1000)] * 5, log_f(0x2000)), now=sec + 0.5)
    r = st.rates(window_s=10, now=110.0)
    # buckets 101..109 inside the window; started at 100.5 is before it
    assert r["log"][0x1000][0] == pytest.approx(45 / 9)
    assert r["log"][0x2000][0] == pytest.approx(1.0)
    assert r["total"][0] == pytest.approx(54 / 9)
    one = len(hdlc_encode(log_f(0x1000)))
    assert r["log"][0x1000][1] == pytest.approx(45 * one / 9)
    assert r["category"][0x10][0] == pytest.approx(54 / 9)
    # long after: nothing in the window
    later = st.rates(window_s=10, now=500.0)
    assert later["log"] == {} and later["total"] == (0.0, 0.0)


def test_rates_short_history_uses_elapsed_time():
    st = ds.Stats()
    st.add_buffer(frames(*[ext_msg(3)] * 8), now=1000.0)
    r = st.rates(window_s=10, now=1004.0)
    assert r["f3_ss"][3][0] == pytest.approx(8 / 4)


def test_bucket_memory_is_bounded():
    c = ds.Counter()
    for sec in range(5000):
        c.add(10, float(sec), sec)
    assert len(c._hist) <= ds.HORIZON_S
    assert c.count == 5000 and c.first_seen == 0.0 and c.last_seen == 4999.0


def test_top_codes():
    st = ds.Stats()
    st.add_buffer(frames(*[log_f(0xA)] * 10), now=10.0)      # old burst
    st.add_buffer(frames(*[log_f(0xB)] * 3), now=100.0)      # recent
    st.add_buffer(frames(log_f(0xC)), now=100.0)
    by_total = st.top_codes(2, by="total", now=100.5)
    assert [r.key for r in by_total] == [0xA, 0xB]
    by_rate = st.top_codes(3, by="rate", now=100.5)
    assert [r.key for r in by_rate] == [0xB, 0xC, 0xA]
    assert by_rate[2].rate == 0.0 and by_rate[2].count == 10
    assert by_rate[0].name == "0x000B"
    with pytest.raises(ValueError):
        st.top_codes(1, by="size")
    assert {r.key for r in st.rows("category", now=100.5)} == {0x10}


# ── Tail / scan_file ─────────────────────────────────────────────────────────

def test_tail_follows_growing_file(tmp_path):
    path = tmp_path / "cap.hdlc"
    blob = frames(log_f(0x1), ext_msg(2), qsh(3), log_f(0x1))
    path.write_bytes(b"")
    t = ds.Tail(path)
    assert t.poll(now=1.0) == 0
    cut = len(hdlc_encode(log_f(0x1))) + 5       # mid second frame
    with open(path, "ab") as f:
        f.write(blob[:cut])
    assert t.poll(now=2.0) == cut
    assert t.stats.total.count == 1 and t.pending == 5
    with open(path, "ab") as f:
        f.write(blob[cut:])
    t.poll(now=3.0)
    st = t.stats
    assert st.total.count == 4 and t.pending == 0 and t.offset == len(blob)
    assert st.log_codes[0x1].count == 2
    assert st.log_codes[0x1].first_seen == 2.0 and st.log_codes[0x1].last_seen == 3.0
    assert st.f3_ss[2].first_seen == 3.0


def test_tail_bounded_reads_and_start_mid_file(tmp_path):
    path = tmp_path / "cap.hdlc"
    one = hdlc_encode(log_f(0x77))
    path.write_bytes(one * 100)
    t = ds.Tail(path, max_read=len(one) * 7 + 3)
    polls = 0
    while t.poll(now=1.0):
        polls += 1
    assert polls == -(-len(one) * 100 // (len(one) * 7 + 3))
    assert t.stats.log_codes[0x77].count == 100
    mid = ds.Tail(path, start=len(one) * 10 + 4)
    mid.poll(now=1.0)
    assert mid.stats.log_codes[0x77].count == 89
    assert mid.stats.dropped_bytes == len(one) - 4
    assert mid.stats.bad_crc == 0


def test_tail_restarts_when_file_shrinks(tmp_path):
    path = tmp_path / "cap.hdlc"
    path.write_bytes(frames(log_f(1), log_f(1), log_f(1)))
    t = ds.Tail(path)
    t.poll(now=1.0)
    path.write_bytes(frames(log_f(2)))
    t.poll(now=2.0)
    assert t.offset == os.path.getsize(path)
    assert t.stats.log_codes[2].count == 1 and t.stats.log_codes[1].count == 3


def test_tail_missing_file(tmp_path):
    assert ds.Tail(tmp_path / "nope.hdlc").poll() == 0


def test_tail_drops_runaway_partial(tmp_path, monkeypatch):
    monkeypatch.setattr(ds, "MAX_PARTIAL", 100)
    path = tmp_path / "cap.hdlc"
    path.write_bytes(b"\x01" * 500)
    t = ds.Tail(path)
    t.poll(now=1.0)
    assert t.pending == 0 and t.stats.dropped_bytes == 500


def test_scan_file_with_limit(tmp_path):
    path = tmp_path / "cap.hdlc"
    one = hdlc_encode(qsh(9))
    path.write_bytes(one * 50)
    assert ds.scan_file(path, chunk=64).qsh_subsys[9].count == 50
    part = ds.scan_file(path, max_bytes=len(one) * 20 + 1)
    assert part.qsh_subsys[9].count == 20


def test_scan_file_reports_progress(tmp_path):
    path = tmp_path / "cap.hdlc"
    one = hdlc_encode(log_f(0x42))
    path.write_bytes(one * 40)
    seen = []
    st = ds.scan_file(path, chunk=len(one) * 10,
                      on_progress=lambda done, total, line: seen.append((done, total, line)))
    assert st.log_codes[0x42].count == 40
    assert [d for d, _, _ in seen] == [len(one) * 10 * k for k in (1, 2, 3, 4)]
    assert {t for _, t, _ in seen} == {len(one) * 40}
    assert seen[-1][2].endswith("40 frames, 0 bad CRC")


def test_f3_share_counts_wrapped_f3():
    st = ds.Stats()
    f3 = wrap(ext_msg(3))
    st.add_buffer(frames(log_f(0x10), f3, f3), now=10.0)
    share = st.f3_share(window_s=10, now=10.5)
    one_f3 = len(hdlc_encode(f3))
    assert share == pytest.approx(2 * one_f3 / st.total.bytes)
    assert ds.Stats().f3_share(now=1.0) is None


def test_command_line(tmp_path, capsys):
    path = tmp_path / "cap.hdlc"
    path.write_bytes(frames(log_f(0xB0C0), log_f(0xB0C0), ext_msg(47), qsh(9)))
    assert ds.main([str(path)]) == 0
    out = capsys.readouterr().out
    assert out.startswith("frames 4 ")
    assert "0x10 LOG" in out and "0xB0C0" in out and "top F3 subsystems:" in out
    assert ds.main([str(tmp_path / "missing.hdlc")]) == 2


# ── per (log code, version), through an injected reader ─────────────────────

V8, V8AT3, V32, UNREG = 0xFE11, 0xFE12, 0xFE13, 0xFE14


@pytest.fixture
def versioned():
    """Toy parsers that keep their version in three different places. They are
    removed afterwards, so the result does not depend on the installed parsers."""
    from diaggrok import registry
    fields = {V8: "u8", V8AT3: "u8@3", V32: "u32le"}
    saved = {c: (registry._registry.get(c),
                 dict(registry._overrides[c]) if c in registry._overrides else None)
             for c in fields}

    def toy(log_time, data):
        return {"n": len(data)}

    for c, vf in fields.items():
        registry.register(c, name=f"Toy{c:04X}", version=1, author="test", source_type="re",
                          source_detail="test fixture", replace=True, version_field=vf)(toy)
    yield
    for c, (entry, ovr) in saved.items():
        if entry is None:
            registry._registry.pop(c, None)
        else:
            registry._registry[c] = entry
        if ovr is None:
            registry._overrides.pop(c, None)
        else:
            registry._overrides[c] = ovr


def test_log_frames_are_counted_per_code_and_version(versioned):
    from diaggrok import coverage
    st = ds.Stats(log_version=coverage.version_reader())
    two = log_f(V8, b"\x02" + b"\x00" * 7)
    blob = frames(
        two, two, log_f(V8, b"\x05" + b"\x00" * 7),             # two versions of one code
        log_f(V8AT3, b"\xAA\xBB\xCC\x0A" + b"\x00" * 4),        # the version is byte 3
        wrap(log_f(V32, struct.pack("<I", 0x00030000) + b"\x00" * 4)),
        log_f(UNREG, b"\x07\x00"),                              # no parser: byte 0, a guess
        log_f(V8AT3, b"\x01\x02"),                              # too short to hold byte 3
        ext_msg(47),
    )
    assert st.add_buffer(blob, now=50.0) == b""
    assert {k: c.count for k, c in st.log_versions.items()} == {
        (V8, 2): 2, (V8, 5): 1, (V8AT3, 0x0A): 1, (V32, 0x00030000): 1, (UNREG, 7): 1,
        (V8AT3, None): 1}
    assert st.version_assumed == {(UNREG, 7)}
    assert st.version_errors == 0
    assert st.log_versions[V8, 2].bytes == 2 * len(hdlc_encode(two))
    # the per-code table still holds every LOG frame
    assert {k: c.count for k, c in st.log_codes.items()} == {V8: 3, V8AT3: 2, V32: 1, UNREG: 1}


def test_rows_and_top_codes_per_version(versioned):
    from diaggrok import coverage
    st = ds.Stats(log_version=coverage.version_reader())
    st.add_buffer(frames(*[log_f(V8, b"\x02")] * 3, log_f(V8, b"\x05"),
                         log_f(V8AT3, b"\x01"), log_f(V8AT3, b"\x00\x00\x00\x09")), now=100.0)
    top = st.top_codes(4, by="total", kind=ds.LOG_VERSION, now=100.5)
    # ties break on the key; a record too short to hold its version sorts first
    assert [(r.key, r.count) for r in top] == [
        ((V8, 2), 3), ((V8, 5), 1), ((V8AT3, None), 1), ((V8AT3, 9), 1)]
    assert top[0].kind == ds.LOG_VERSION and top[0].name == f"0x{V8:04X}"
    assert top[0].rate == pytest.approx(3.0)
    assert {r.key for r in st.rows(ds.LOG_VERSION, now=100.5)} == set(st.log_versions)
    assert [r.key for r in st.top_codes(1, kind=ds.LOG_VERSION, now=100.5)] == [(V8, 2)]


def test_a_u32_version_on_a_real_code():
    from diaggrok import coverage, registry
    entry = registry.parser_info(0xB8B5)
    if entry is None:
        pytest.skip("this install carries no 0xB8B5 parser")
    assert entry.version_field == "u32le"
    st = ds.Stats(log_version=coverage.version_reader())
    st.add_buffer(frames(log_f(0xB8B5, struct.pack("<I", 0x00030000) + b"\x00" * 8)), now=1.0)
    assert list(st.log_versions) == [(0xB8B5, 0x00030000)]
    assert not st.version_assumed


def test_without_a_reader_nothing_changes():
    blob = frames(log_f(0xB0C0), log_f(0x1526), ext_msg(47), qsh(9), wrap(log_f(0xB821)),
                  event_report(event_item(2243)))
    plain = ds.Stats()
    read = ds.Stats(log_version=lambda code, data: (data[0], False))
    plain.add_buffer(blob, now=50.0)
    read.add_buffer(blob, now=50.0)
    assert plain.log_versions == {} and plain.version_assumed == set()
    assert plain.version_errors == 0
    assert plain.rows(ds.LOG_VERSION, now=50.5) == []
    assert ds.KINDS == ("log", "event", "f3_ss", "qsh")
    assert set(plain.rates(now=50.5)) == {"total", "category", *ds.KINDS}
    # a reader adds one table and changes no other count
    assert len(read.log_versions) == 3
    assert read.rates(now=50.5) == plain.rates(now=50.5)
    assert ds.summary_lines(read) == ds.summary_lines(plain)
    for kind in ("category", *ds.KINDS):
        assert read.rows(kind, now=50.5) == plain.rows(kind, now=50.5)


@pytest.mark.parametrize("answer", [None, 5, ([], False)])
def test_a_reader_that_fails_does_not_stop_the_count(answer):
    def reader(code, data):
        if code == 0xBAD:
            if answer is None:
                raise ValueError("no")
            return answer                   # not a (version, assumed) pair, or unhashable
        return data[0], False

    st = ds.Stats(log_version=reader)
    blob = frames(log_f(0x1, b"\x02"), log_f(0xBAD), log_f(0xBAD), log_f(0x1, b"\x02"),
                  ext_msg(47)) + b"\x10par"
    assert st.add_buffer(blob, now=50.0) == b"\x10par"
    assert st.total.count == 5 and st.log_codes[0xBAD].count == 2
    assert st.version_errors == 2
    assert {k: c.count for k, c in st.log_versions.items()} == {(0x1, 2): 2}


def test_top_codes_orders_whatever_version_a_reader_gave():
    st = ds.Stats(log_version=lambda code, data: (("odd", None, 3)[data[0]], False))
    st.add_buffer(frames(log_f(0x1, b"\x00"), log_f(0x1, b"\x01"), log_f(0x1, b"\x02")),
                  now=10.0)
    top = st.top_codes(5, kind=ds.LOG_VERSION, now=10.5)       # all tied: the key decides
    assert [r.key for r in top][-1] == (0x1, 3) and len(top) == 3


def test_tail_counts_versions_with_a_reader(tmp_path):
    path = tmp_path / "cap.hdlc"
    path.write_bytes(frames(log_f(0x1, b"\x02"), log_f(0x1, b"\x03")))
    t = ds.Tail(path, stats=ds.Stats(log_version=lambda code, data: (data[0], True)))
    t.poll(now=1.0)
    assert set(t.stats.log_versions) == {(0x1, 2), (0x1, 3)}
    assert t.stats.version_assumed == {(0x1, 2), (0x1, 3)}
