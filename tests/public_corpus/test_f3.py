"""Public zero-PII tests for diaggrok.f3 (F3 debug-message decode).

Everything here is fabricated: a tiny message database built in memory in the
documented ``qdsp6m.qdb`` container (magic + 64-byte header + zlib text), and
hand-built ``0x79`` / ``0x99`` / ``0x9D`` / ``0x92`` frames, bare and inside a
``0x98`` wrapper, each HDLC-framed with a real CRC. No byte comes from a
capture or a firmware build; the file names and format strings are invented.
"""
from __future__ import annotations

import gzip
import json
import zlib
from struct import pack

import pytest

from diaggrok import f3
from diaggrok.hdlc import crc16_ccitt
from diaggrok.qsr4 import QDB_HEADER_LEN, QDB_MAGIC, QdbHashDb

# --- fabricated message database -------------------------------------------

H_MEAS = 0x0000_1000      # 0x99 site, two %d args
H_STATE = 0x0000_2000     # 0x99 site, one %u arg
H_ABSENT = 0x0BAD_BEEF    # never in the database
H_QSH = 0x0000_3000       # 0x9D site in the Qtrace section, signed %d
H_QSH_EMPTY = 0x0000_4000  # 0x9D map-only row: resolves, but has no text

_QDB_TEXT = b"\n".join([
    b"# Qshrink 4.0 Hash Database File",
    b"# fabricated for the public test suite",
    b"<Content>",
    b"%d:%d:%d:%d:%s:%s" % (H_MEAS, 0x4, 7, 120, b"synth_meas.c",
                             b"meas: level=%d quality=%d"),
    b"%d:%d:%d:%d:%s:%s" % (H_STATE, 0x2, 9, 45, b"synth_state.c",
                             b"state -> %u"),
    b"<\\Content>",
    b"<MtraceContent>",
    b"%d:%d:%d:%s:%s:%s:%s" % (H_QSH, 300, 2, b"SYNTH", b"synth_trace.c", b"",
                                b"trace power=%d dBm idx=%u"),
    b"%d:|77:::::" % H_QSH_EMPTY,
    b"<\\MtraceContent>",
]) + b"\n"


def _qdb_bytes() -> bytes:
    header = bytearray(QDB_MAGIC) + pack("<IIII", 1, 2, 3, 4)
    header += b"\x00" * (QDB_HEADER_LEN - len(header))
    return bytes(header) + zlib.compress(_QDB_TEXT)


@pytest.fixture(scope="module")
def qdb() -> QdbHashDb:
    return QdbHashDb.from_bytes(_qdb_bytes(), source="synthetic")


# --- fabricated frames ------------------------------------------------------

def _hdlc(body: bytes) -> bytes:
    """One HDLC frame: body + CRC-16, byte-stuffed, 0x7E-terminated."""
    raw = body + pack("<H", crc16_ccitt(body))
    esc = bytearray()
    for b in raw:
        if b in (0x7D, 0x7E):
            esc += bytes((0x7D, b ^ 0x20))
        else:
            esc.append(b)
    return bytes(esc) + b"\x7e"


def _ext_msg_0x79(ts: int, line: int, args, fmt: bytes, file: bytes,
                  ss_id: int = 5, ss_mask: int = 0x8) -> bytes:
    head = pack("<BBBBQHHI", 0x79, 0, len(args), 0, ts, line, ss_id, ss_mask)
    return head + b"".join(pack("<I", a & 0xFFFFFFFF) for a in args) \
        + fmt + b"\x00" + file + b"\x00"


def _terse_0x99(ts: int, hash_: int, args, arg_size: int = 4) -> bytes:
    nsa = ((arg_size & 0xF) << 4) | (len(args) & 0xF)
    head = pack("<BBBBQLH", 0x99, 0, nsa, 0, ts, hash_, 0)
    return head + b"".join((a & 0xFFFFFFFF).to_bytes(arg_size, "little")
                           for a in args)


def _qsh_0x9d(ts: int, hash_: int, words, subsys_id: int = 73) -> bytes:
    w2 = (subsys_id & 0xFF) << 6
    head = pack("<BBHHHII", 0x9D, 0x45, w2, 0, 1, ts, hash_)
    return head + b"".join(pack("<I", w & 0xFFFFFFFF) for w in words)


def _legacy_0x92(ts: int, hash_: int, args, line: int = 50, ss_id: int = 3,
                 ss_mask: int = 0x4) -> bytes:
    head = pack("<BBHB", 0x92, 0, len(args), 0x09)
    head += (ts >> 8).to_bytes(7, "little")
    head += pack("<HHI", line, ss_id, ss_mask) + pack("<I", hash_)
    return head + b"".join(pack("<I", a) for a in args)


def _wrap_0x98(inner: bytes) -> bytes:
    return pack("<BBHI", 0x98, 1, 0, 0xFFFFFFFF) + inner


def _log_0x10(code: int, ts: int, payload: bytes) -> bytes:
    n = len(payload) + 12
    return pack("<BBHHHQ", 0x10, 0, n, n, code, ts) + payload


def _capture() -> bytes:
    """One of every carrier, plus frames the decoder must skip."""
    return b"\x7e" + b"".join(_hdlc(b) for b in (
        _ext_msg_0x79(1000, 77, [42], b"plain value %d", b"synth_plain.c"),
        _terse_0x99(2000, H_MEAS, [(-90) & 0xFFFFFFFF, 12]),
        _terse_0x99(2100, H_ABSENT, [1]),
        _wrap_0x98(_terse_0x99(2200, H_STATE, [3])),
        _qsh_0x9d(3000, H_QSH, [(-101) & 0xFFFFFFFF, 7]),
        _qsh_0x9d(3100, H_QSH_EMPTY, [1]),
        _legacy_0x92(0x5000, 0x00C0FFEE, [9, 10]),
        _log_0x10(0x1234, 4000, b"\x01\x02\x03\x04"),   # a binary log: not F3
    ))


# --- sample layer -----------------------------------------------------------

def test_plaintext_decodes_without_a_qdb():
    samples = list(f3.iter_f3_samples(_capture()))
    kinds = [s.kind for s in samples]
    assert kinds == ["plaintext", "qsr_legacy"]
    p = samples[0]
    assert (p.ts, p.file, p.line, p.fmt, p.args) == \
        (1000, "synth_plain.c", 77, "plain value %d", (42,))
    assert (p.ss_id, p.ss_mask) == (5, 0x8)


def test_qsr4_resolves_against_the_qdb_and_counts_misses(qdb):
    stats: dict = {}
    samples = [s for s in f3.iter_f3_samples(_capture(), qdb, stats=stats)
               if s.kind == "qsr4"]
    assert [(s.ts, s.site) for s in samples] == [
        (2000, "synth_meas.c:120"),
        (2200, "synth_state.c:45"),   # the 0x98-wrapped one
    ]
    assert samples[0].ss_id == 7 and samples[0].ss_mask == 0x4
    # The absent hash is counted, never yielded.
    assert stats["f3_0x99_total"] == 3
    assert stats["f3_0x99_resolved"] == 2


def test_qsh_is_opt_in_on_the_sample_iterators(qdb):
    assert not [s for s in f3.iter_f3_samples(_capture(), qdb) if s.kind == "qsh"]
    stats: dict = {}
    qsh = [s for s in f3.iter_f3_samples(_capture(), qdb, qsh=True, stats=stats)
           if s.kind == "qsh"]
    assert len(qsh) == 1
    assert qsh[0].site == "synth_trace.c:300" and qsh[0].ss_id == 73
    # The map-only row "resolves" but carries no text: not a decode.
    assert stats["f3_0x9d_total"] == 2 and stats["f3_0x9d_resolved"] == 1


def test_legacy_0x92_is_kept_at_hash_level():
    leg = [s for s in f3.iter_f3_samples(_capture()) if s.kind == "qsr_legacy"]
    assert len(leg) == 1
    s = leg[0]
    assert s.site == "0x92:00c0ffee" and s.fmt == "" and s.file == ""
    assert s.args == (9, 10) and s.line == 50
    assert s.ts == 0x5000   # u56 on the wire, shifted back onto the u64 scale


@pytest.mark.parametrize("size", [1, 2, 3, 7, 64, 10_000])
def test_stream_matches_whole_buffer_for_any_chunking(qdb, size):
    data = _capture()
    whole = list(f3.iter_f3_samples(data, qdb, qsh=True))
    chunks = [data[i:i + size] for i in range(0, len(data), size)]
    assert list(f3.iter_f3_samples_stream(chunks, qdb, qsh=True)) == whole


def test_stream_flushes_a_last_frame_with_no_closing_delimiter(qdb):
    # A capture cut off mid-stream ends without the final 0x7E. The whole
    # buffer path sees that last frame; the stream must flush it too.
    data = _capture() + _hdlc(_terse_0x99(9000, H_STATE, [8]))[:-1]
    whole = list(f3.iter_f3_samples(data, qdb))
    assert whole[-1].ts == 9000
    chunks = [data[i:i + 16] for i in range(0, len(data), 16)]
    assert list(f3.iter_f3_samples_stream(chunks, qdb)) == whole
    assert list(f3.iter_f3_samples_stream(chunks, qdb, flush_tail=False)) == whole[:-1]


def test_cotemporal_filter_keeps_only_frames_near_targets(qdb):
    near = list(f3.iter_f3_samples(_capture(), qdb, cotemporal_ts=[2010], delta=50))
    assert [s.ts for s in near] == [2000]


# --- record layer -----------------------------------------------------------

def test_record_schema_and_key_order(qdb):
    recs = list(f3.iter_f3_records(_capture(), qdb, qsh=True))
    assert [r["kind"] for r in recs] == \
        ["plaintext", "qsr4", "qsr4", "qsh", "qsr_legacy"]
    assert list(recs[0]) == ["ts", "site", "file", "line", "fmt", "args",
                             "rendered", "kind", "ss_id", "ss_mask",
                             "file_source", "fmt_source", "argc_ok"]
    assert recs[0]["rendered"] == "plain value 42"
    assert (recs[0]["file_source"], recs[0]["fmt_source"]) == ("wire", "wire")
    assert (recs[1]["file_source"], recs[1]["fmt_source"]) == ("qdb", "qdb")
    assert (recs[4]["file_source"], recs[4]["fmt_source"]) == ("", "")
    assert recs[4]["rendered"] == ""
    json.dumps(recs)   # plain JSON-serialisable values only


def test_qsr4_renders_unsigned_and_qsh_renders_signed(qdb):
    recs = {r["kind"] + str(r["ts"]): r for r in
            f3.iter_f3_records(_capture(), qdb, qsh=True)}
    # 0x99 keeps the raw word, as the firmware passed it.
    assert recs["qsr42000"]["rendered"] == "meas: level=4294967206 quality=12"
    # 0x9D %d is C int: read signed.
    assert recs["qsh3000"]["rendered"] == "trace power=-101 dBm idx=7"


def test_record_overrides_keep_schema_and_rerender():
    s = next(x for x in f3.iter_f3_samples(_capture()) if x.kind == "qsr_legacy")
    rec = f3.f3_record(s, site="synth_legacy.c:50", file="synth_legacy.c",
                       file_source="index", fmt="pair %u %u", fmt_source="strings")
    assert rec["rendered"] == "pair 9 10"
    assert (rec["site"], rec["file_source"], rec["fmt_source"]) == \
        ("synth_legacy.c:50", "index", "strings")


def test_from_jsonl_record_round_trips(qdb):
    for s in f3.iter_f3_samples(_capture(), qdb, qsh=True):
        assert f3.F3Sample.from_jsonl_record(f3.f3_record(s)) == s


# --- decode(): files, progress, CLI -----------------------------------------

def test_decode_reads_a_file_and_a_qdb_path(tmp_path):
    cap = tmp_path / "synthetic.hdlc"
    cap.write_bytes(_capture())
    qdb_path = tmp_path / "synthetic.qdb"
    qdb_path.write_bytes(_qdb_bytes())
    beats = []
    stats: dict = {}
    recs = list(f3.decode(cap, qdb_path, stats=stats,
                          on_progress=lambda d, t, line: beats.append((d, t, line))))
    assert [r["kind"] for r in recs] == \
        ["plaintext", "qsr4", "qsr4", "qsh", "qsr_legacy"]
    done, total, line = beats[-1]
    assert done == total == cap.stat().st_size
    assert "records=5" in line and "0x99 resolved 2/3" in line
    assert "0x92 legacy 1 not decoded (needs a legacy index)" in line


def test_decode_reads_gzip_and_matches_raw(tmp_path):
    raw = tmp_path / "a.hdlc"
    raw.write_bytes(_capture())
    gz = tmp_path / "a.hdlc.gz"
    gz.write_bytes(gzip.compress(_capture()))
    assert list(f3.decode(gz)) == list(f3.decode(raw))


def test_decode_accepts_bytes_and_chunk_iterables(qdb):
    data = _capture()
    from_bytes = list(f3.decode(data, qdb))
    from_chunks = list(f3.decode(iter([data[:5], data[5:]]), qdb))
    assert from_bytes == from_chunks and len(from_bytes) == 5


def test_decode_refuses_a_pcap(tmp_path):
    from diaggrok.dlf import UnsupportedFormatError
    p = tmp_path / "x.pcap"
    p.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 60)
    with pytest.raises(UnsupportedFormatError):
        list(f3.decode(p))


def test_cli_writes_jsonl(tmp_path, capsys):
    cap = tmp_path / "c.hdlc"
    cap.write_bytes(_capture())
    q = tmp_path / "c.qdb"
    q.write_bytes(_qdb_bytes())
    out = tmp_path / "c.f3.jsonl"
    assert f3.main([str(cap), "--qdb", str(q), "-o", str(out), "-q"]) == 0
    lines = [json.loads(x) for x in out.read_text().splitlines()]
    assert len(lines) == 5
    err = capsys.readouterr().err
    assert "records=5" in err


def test_cli_without_qdb_decodes_plaintext_only(tmp_path, capsys):
    cap = tmp_path / "c.hdlc"
    cap.write_bytes(_capture())
    assert f3.main([str(cap), "-q"]) == 0
    kinds = [json.loads(x)["kind"] for x in capsys.readouterr().out.splitlines()]
    assert kinds == ["plaintext", "qsr_legacy"]


def test_cli_reports_an_unreadable_file(tmp_path, capsys):
    p = tmp_path / "x.pcap"
    p.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 60)
    assert f3.main([str(p), "-q"]) == 2
    assert "pcap" in capsys.readouterr().err


def test_help_warns_that_output_is_sensitive(capsys):
    """Decoded F3 can carry subscriber and location data, and there is no
    redaction option; the CLI says so where every user sees it."""
    with pytest.raises(SystemExit):
        f3.main(["--help"])
    text = " ".join(capsys.readouterr().out.split())
    assert "as sensitive as the capture" in text
    assert "no redaction option" in text
    assert "Do not post decoded output publicly" in text


def test_there_is_no_redact_flag(capsys):
    """Declined on purpose: a text mask cannot reach identities carried as
    raw printf arguments, and would mark an unsafe file 'redacted'."""
    with pytest.raises(SystemExit) as e:
        f3.main(["c.hdlc", "--redact"])
    assert e.value.code == 2
