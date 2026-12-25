"""Public zero-PII tests for diaggrok.coverage.

The capture is fabricated: LOG_F frames for synthetic log codes (0xFExx, a
range no real parser uses) built from the documented header layout and
HDLC-framed with a real CRC. A toy parser is registered for one code for the
length of a test and removed afterwards, so the result does not depend on
which parsers a given install carries.
"""
from __future__ import annotations

import contextlib
import json
import re
import struct

import pytest

from diaggrok import coverage, registry
from diaggrok.capture_stats import encode_frame

TOY, BROKEN, NONE = 0xFE01, 0xFE02, 0xFE03


def log_f(code: int, version: int, body: bytes = b"\x00" * 7) -> bytes:
    data = bytes([version]) + body
    n = 12 + len(data)
    return encode_frame(struct.pack("<BBHHHQ", 0x10, 0, n, n, code, 0x1122334455) + data)


@pytest.fixture(autouse=True)
def _no_drops_left_behind():
    """check() sends records through registry.parse, which keeps every record it
    drops for the life of the process. Clear that after each test here, so a
    later test finds none of it."""
    yield
    registry.reset_unhandled_warn_cache()


@pytest.fixture
def toys():
    saved = {c: (registry._registry.get(c),
                 dict(registry._overrides[c]) if c in registry._overrides else None)
             for c in (TOY, BROKEN)}

    def toy(log_time, data):            # decodes version 1 only
        return {"v": data[0]} if data[0] == 1 else None

    calls = {"n": 0}

    def broken(log_time, data):         # every other call raises
        calls["n"] += 1
        if calls["n"] % 2 == 0:
            raise ValueError("bad field")
        return {"ok": True}

    meta = dict(version=1, author="test", source_type="re", source_detail="test fixture",
                replace=True)
    registry.register(TOY, name="ToyFE01", description="Toy report — test", **meta)(toy)
    registry.register(BROKEN, name="BrokenFE02", **meta)(broken)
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


@pytest.fixture
def capture(tmp_path):
    p = tmp_path / "cap.hdlc"
    p.write_bytes(log_f(TOY, 1) * 5 + log_f(TOY, 2) * 2 + log_f(BROKEN, 1) * 4
                  + log_f(NONE, 7) * 3)
    return p


def _pairs(res):
    return {(p["code"], p["version"]): p for p in res["pairs"]}


def test_status_per_code_and_version(toys, capture):
    res = coverage.check(capture, sample=3)
    assert res["schema"] == coverage.SCHEMA and res["capture"] == str(capture)
    got = _pairs(res)
    assert set(got) == {("0xFE01", 1), ("0xFE01", 2), ("0xFE02", 1), ("0xFE03", 7)}
    assert got["0xFE01", 1]["status"] == "parsed"
    assert (got["0xFE01", 1]["count"], got["0xFE01", 1]["tried"]) == (5, 3)
    assert got["0xFE01", 2]["status"] == "parser does not decode this version"
    assert (got["0xFE01", 2]["count"], got["0xFE01", 2]["tried"]) == (2, 2)     # its own sample
    assert got["0xFE02", 1]["status"] == "parsed some"
    assert got["0xFE02", 1]["errors"] == ["ValueError: bad field"]
    nop = got["0xFE03", 7]
    assert (nop["status"], nop["parser"], nop["version_assumed"]) == ("no parser", None, True)
    assert got["0xFE01", 1]["version_assumed"] is False
    assert {p["status"] for p in res["pairs"]} <= set(coverage.STATUSES)
    assert [p["count"] for p in res["pairs"]] == sorted((p["count"] for p in res["pairs"]),
                                                        reverse=True)


def test_name_falls_back_to_the_parser_description(toys, capture):
    assert _pairs(coverage.check(capture))["0xFE01", 1]["name"] == "Toy report"


def test_progress_reports_bytes(toys, capture):
    seen = []
    coverage.check(capture, on_progress=lambda d, t, line: seen.append((d, t, line)))
    size = capture.stat().st_size
    assert seen and seen[-1][:2] == (size, size)


def test_log_names_and_log_name():
    names = coverage.log_names()
    assert names and all(isinstance(c, int) and 0 < c <= 0xFFFF for c in names)
    code, name = next((c, n) for c, n in names.items() if n.startswith("LOG_"))
    assert coverage.log_name(code) == name[4:]
    assert coverage.log_name(0xFE03) == ""


def test_command_line(toys, capture, tmp_path, capsys):
    out = tmp_path / "res.json"
    assert coverage.main([str(capture), "--out", str(out)]) == 0
    assert {(p["code"], p["version"]) for p in json.loads(out.read_text())["pairs"]} == \
        {("0xFE01", 1), ("0xFE01", 2), ("0xFE02", 1), ("0xFE03", 7)}
    assert coverage.main(["--names"]) == 0
    assert json.loads(capsys.readouterr().out)
    assert coverage.main([str(tmp_path / "missing.hdlc")]) == 2


# ── the version reader, the version label and the pair name ──────────────────

def _payload(frame: bytes) -> tuple[int, bytes]:
    from diaggrok.capture_stats import decode_frame
    p = decode_frame(frame[:-1])
    return p[6] | (p[7] << 8), p[16:]


def test_version_reader_agrees_with_check(toys, capture):
    from diaggrok import capture_stats
    st = capture_stats.Stats(log_version=coverage.version_reader())
    st.add_buffer(capture.read_bytes(), now=1.0)
    pairs = coverage.check(capture)["pairs"]
    assert {(f"0x{c:04X}", v): k.count for (c, v), k in st.log_versions.items()} == \
        {(p["code"], p["version"]): p["count"] for p in pairs}
    # an assumed version is exactly a pair with no parser
    assert {(f"0x{c:04X}", v) for c, v in st.version_assumed} == \
        {(p["code"], p["version"]) for p in pairs if p["status"] == "no parser"}
    assert st.version_errors == 0


def test_version_reader_reads_the_declared_field_and_guesses_byte_0(toys):
    read = coverage.version_reader()
    assert read(TOY, b"\x02\x00") == (2, False)
    assert read(NONE, b"\x07\x00") == (7, True)
    assert read(NONE, b"") == (None, True)
    assert read(TOY, b"") == (None, False)


def test_version_reader_asks_the_registry_once_per_code(toys, monkeypatch):
    asked = []
    real = registry.parser_info
    monkeypatch.setattr(registry, "parser_info", lambda c: asked.append(c) or real(c))
    read = coverage.version_reader()
    for _ in range(50):
        read(TOY, b"\x01")
        read(NONE, b"\x07")
    assert sorted(asked) == [TOY, NONE]
    # each reader keeps its own answers, so a later registration is seen by a new one
    coverage.version_reader()(TOY, b"\x01")
    assert asked.count(TOY) == 2


def test_version_reader_with_per_version_parsers_only():
    code = 0xFE04                      # one parser, for version 1; nothing takes version 2
    assert not registry.entries_for(code)
    registry.register(code, name="OnlyV1", version=1, author="test", source_type="re",
                      source_detail="test fixture", replace=True,
                      log_version=1)(lambda log_time, data: {"v": 1})
    try:
        read = coverage.version_reader()
        assert read(code, b"\x01") == (1, False)
        assert read(code, b"\x02") == (2, True)
        assert read(code, b"\x01") == (1, False)
    finally:
        registry._overrides.pop(code, None)


# ── a code the registry says has no version ──────────────────────────────────
#
# The registry marks such a code in one of two ways: ``version_less=True`` (its
# version_field then stays the default, "u8") or ``version_field="none"``. Its
# first byte is something else, so it is not read as a version.

FLAGGED, FIELD_NONE, MIXED = 0xFE07, 0xFE08, 0xFE09
NO_VERSION = [(FLAGGED, dict(version_less=True)), (FIELD_NONE, dict(version_field="none"))]


@contextlib.contextmanager
def _toy(code: int, func=None, **how):
    """A toy parser on ``code`` (it decodes every record unless ``func`` is given),
    removed afterwards."""
    how.setdefault("name", f"Toy{code:04X}")
    registry.register(code, description="Toy state report — test", version=1, author="test",
                      source_type="re", source_detail="test fixture", replace=True,
                      **how)(func or (lambda log_time, data: {"n": len(data)}))
    try:
        yield code
    finally:
        registry._registry.pop(code, None)
        registry._overrides.pop(code, None)


def _no_version(code: int) -> bool:
    entry = registry.parser_info(code)
    return entry is not None and (entry.version_less or entry.version_field == "none")


def _capture(tmp_path, *frames: bytes):
    p = tmp_path / "cap.hdlc"
    p.write_bytes(b"".join(frames))
    return p


@pytest.mark.parametrize("code,how", NO_VERSION)
def test_version_reader_gives_a_version_less_code_no_version(code, how, monkeypatch):
    assert not registry.entries_for(code)
    with _toy(code, **how):
        assert _no_version(code)
        asked = []
        real = registry.parser_info
        monkeypatch.setattr(registry, "parser_info", lambda c: asked.append(c) or real(c))
        read = coverage.version_reader()
        # no version, and not a guess: the registry says so
        assert {read(code, bytes([b]) + b"\x00" * 7) for b in range(256)} == {(None, False)}
        assert read(code, b"") == (None, False)
        assert asked == [code]                          # asked once, not once per record


@pytest.mark.parametrize("code,how", NO_VERSION)
def test_check_gives_a_version_less_code_one_pair(code, how, toys, tmp_path):
    # Ten different first bytes, four times each, on a code with no version: one pair.
    frames = [log_f(code, b, bytes(b + 1)) * 4 for b in range(10)]
    cap = _capture(tmp_path, *frames, log_f(TOY, 1) * 5, log_f(TOY, 2) * 2, log_f(NONE, 7) * 3)
    with _toy(code, **how):
        res = coverage.check(cap, sample=3)
    got = _pairs(res)
    c = f"0x{code:04X}"
    assert set(got) == {(c, None), ("0xFE01", 1), ("0xFE01", 2), ("0xFE03", 7)}
    p = got[c, None]
    assert (p["count"], p["bytes"]) == (40, 4 * sum(1 + b + 1 for b in range(10)))
    assert (p["parser"], p["version_assumed"], p["status"]) == (f"Toy{code:04X}", False, "parsed")
    assert (p["tried"], p["parsed"]) == (30, 30)        # three records of each first byte
    assert p["name"] == "Toy state report" and "errors" not in p
    assert res["pairs"][0] is p                         # the busiest pair, so listed first
    # a code with a version, and a code with no parser, read as before
    assert (got["0xFE01", 1]["count"], got["0xFE01", 1]["version_assumed"]) == (5, False)
    assert (got["0xFE03", 7]["status"], got["0xFE03", 7]["version_assumed"]) == ("no parser", True)
    assert json.loads(json.dumps(res))["pairs"][0]["version"] is None


def test_a_pair_with_no_version_is_never_said_to_be_an_undecoded_version(tmp_path):
    calls = {"n": 0}

    def refuses(log_time, data):
        return None

    def breaks(log_time, data):         # every other call raises
        calls["n"] += 1
        if calls["n"] % 2 == 0:
            raise ValueError("bad field")
        return {"ok": True}

    cap = _capture(tmp_path, *[log_f(FLAGGED, b) for b in range(6)],
                   *[log_f(FIELD_NONE, b) for b in range(4)])
    with _toy(FLAGGED, refuses, version_less=True), _toy(FIELD_NONE, breaks, version_field="none"):
        got = _pairs(coverage.check(cap, sample=4))
    assert set(got) == {("0xFE07", None), ("0xFE08", None)}
    no = got["0xFE07", None]
    assert (no["count"], no["tried"], no["parsed"]) == (6, 6, 0)    # six first bytes
    assert no["status"] == "parser does not decode these records"
    assert no["status"] in coverage.STATUSES and "version" not in no["status"]
    some = got["0xFE08", None]
    assert (some["count"], some["tried"], some["parsed"]) == (4, 4, 2)
    assert (some["status"], some["errors"]) == ("parsed some", ["ValueError: bad field"] * 2)


def test_a_short_record_of_a_code_with_a_version_is_not_an_undecoded_version(toys, tmp_path):
    # Too short to hold the version byte: version None, and the words say records.
    n = 12
    short = encode_frame(struct.pack("<BBHHHQ", 0x10, 0, n, n, TOY, 0x1122334455))
    got = _pairs(coverage.check(_capture(tmp_path, short * 2, log_f(TOY, 2))))
    assert got["0xFE01", None]["status"] == "parser does not decode these records"
    assert got["0xFE01", 2]["status"] == "parser does not decode this version"


def test_a_version_less_code_with_a_parser_for_one_version(tmp_path):
    # The registry takes this: a version-less parser for the code, and one more
    # for version 1. A record that the second takes was picked by its version, so
    # it has one; every other record has none.
    assert not registry.entries_for(MIXED)
    cap = _capture(tmp_path, log_f(MIXED, 1) * 4, *[log_f(MIXED, b) for b in range(2, 9)])
    with _toy(MIXED, version_less=True), _toy(MIXED, name="ToyV1", log_version=1):
        assert _no_version(MIXED) and len(registry.entries_for(MIXED)) == 2
        read = coverage.version_reader()
        for _ in range(2):              # nothing kept from the first answer
            assert read(MIXED, b"\x01\x00") == (1, False)
            assert read(MIXED, b"\x02\x00") == (None, False)
        got = _pairs(coverage.check(cap))
    assert {k: (p["count"], p["parser"], p["version_assumed"]) for k, p in got.items()} == {
        ("0xFE09", 1): (4, "ToyV1", False), ("0xFE09", None): (7, "ToyFE09", False)}


def test_version_less_on_a_parser_for_one_version_does_not_hide_that_version(tmp_path):
    # The registry takes this too, though it contradicts itself: the parser is
    # for version 1 and says the code has no version. The version it was picked
    # by stands, and any other record is still a guess.
    assert not registry.entries_for(MIXED)
    cap = _capture(tmp_path, log_f(MIXED, 1) * 3, log_f(MIXED, 2) * 2)
    with _toy(MIXED, log_version=1, version_less=True):
        assert registry.resolve(MIXED, b"\x01").version_less
        read = coverage.version_reader()
        assert read(MIXED, b"\x01") == (1, False)
        assert read(MIXED, b"\x02") == (2, True)
        got = _pairs(coverage.check(cap))
    assert {k: (p["count"], p["status"]) for k, p in got.items()} == {
        ("0xFE09", 1): (3, "parsed"), ("0xFE09", 2): (2, "no parser")}


@pytest.mark.parametrize("code,how", NO_VERSION)
@pytest.mark.parametrize("first", [1, 2], ids=["decoded first", "refused first"])
def test_a_version_less_code_is_sampled_per_first_byte(first, code, how, tmp_path):
    # The first byte of such a code is often a type, and this parser takes type 1
    # and refuses type 2. The one pair says so whichever comes first in the
    # capture, and however many records of the other follow: ``sample`` records of
    # each first byte are tried. A record with no first byte is tried as well.
    def type_1_only(log_time, data):
        return {"type": 1} if data[:1] == b"\x01" else None

    empty = encode_frame(struct.pack("<BBHHHQ", 0x10, 0, 12, 12, code, 0x1122334455))
    cap = _capture(tmp_path, log_f(code, first) * 5, log_f(code, 3 - first) * 400, empty * 2)
    with _toy(code, type_1_only, **how):
        got = _pairs(coverage.check(cap, sample=3))
    assert set(got) == {(f"0x{code:04X}", None)}
    p = got[f"0x{code:04X}", None]
    assert (p["count"], p["tried"], p["parsed"]) == (407, 3 + 3 + 2, 3)
    assert p["status"] == "parsed some"


def test_a_code_with_a_version_is_sampled_per_version_not_per_first_byte(tmp_path):
    # Its version is byte 3 here, so byte 0 is free to vary: still ``sample``
    # records of the version, not of each first byte.
    assert not registry.entries_for(MIXED)
    cap = _capture(tmp_path, *[log_f(MIXED, b, b"\x00\x00\x05" + b"\x00" * 4) for b in range(9)])
    with _toy(MIXED, version_field="u8@3"):
        got = _pairs(coverage.check(cap, sample=3))
    assert {k: (p["count"], p["tried"], p["parsed"]) for k, p in got.items()} == {
        ("0xFE09", 5): (9, 3, 3)}


def test_a_short_record_of_a_code_with_a_version_is_sampled_per_pair(tmp_path):
    # Two bytes do not reach the version at byte 3, so these records have none,
    # but the code has one: they are one pair with ``sample`` records tried,
    # whatever their first bytes. Only a code with no version is sampled per
    # first byte.
    assert not registry.entries_for(MIXED)
    cap = _capture(tmp_path, *[log_f(MIXED, b, b"\x00") for b in range(7)])
    with _toy(MIXED, version_field="u8@3"):
        got = _pairs(coverage.check(cap, sample=3))
    assert {k: (p["count"], p["tried"], p["parsed"], p["status"]) for k, p in got.items()} == {
        ("0xFE09", None): (7, 3, 3, "parsed")}


def test_a_code_with_a_version_and_a_parser_for_one_version_is_asked_once(tmp_path, monkeypatch):
    # A parser for every version next to one for version 1: both read the version
    # in the same place, so the reader keeps that and asks the registry once.
    code = 0xFE0A
    assert not registry.entries_for(code)
    cap = _capture(tmp_path, log_f(code, 1) * 4, log_f(code, 2) * 3)
    with _toy(code), _toy(code, name="ToyV1", log_version=1):
        got = _pairs(coverage.check(cap))
        asked = []
        real = registry.parser_info
        monkeypatch.setattr(registry, "parser_info", lambda c: asked.append(c) or real(c))
        read = coverage.version_reader()
        for _ in range(20):
            assert read(code, b"\x01\x00") == (1, False)
            assert read(code, b"\x02\x00") == (2, False)
        assert asked == [code]
    assert {k: (p["count"], p["parser"]) for k, p in got.items()} == {
        ("0xFE0A", 1): (4, "ToyV1"), ("0xFE0A", 2): (3, "ToyFE0A")}


def test_version_reader_agrees_with_check_for_every_registered_code(toys, tmp_path):
    # Three records of every code this install has a parser for, their first four
    # bytes differing, plus the toy codes above: the live reader and the check
    # must make the same pairs, and a version-less code must be one pair.
    from diaggrok import capture_stats
    with _toy(FLAGGED, version_less=True), _toy(FIELD_NONE, version_field="none"), \
            _toy(MIXED, version_less=True), _toy(MIXED, name="ToyV1", log_version=1):
        codes = registry.registered_codes()
        assert {TOY, FLAGGED, FIELD_NONE, MIXED} <= set(codes)
        frames = [log_f(c, v, bytes([v, 0, v]) + b"\x00" * 4)
                  for c in codes + [NONE] for v in (1, 2, 3)]
        cap = _capture(tmp_path, *frames)
        st = capture_stats.Stats(log_version=coverage.version_reader())
        st.add_buffer(cap.read_bytes(), now=1.0)
        pairs = coverage.check(cap, sample=1)["pairs"]
        versionless = {c for c in codes if _no_version(c)}
        split = set(registry._overrides)
    assert st.version_errors == 0
    assert {(f"0x{c:04X}", v): k.count for (c, v), k in st.log_versions.items()} == \
        {(p["code"], p["version"]): p["count"] for p in pairs}
    assert {(f"0x{c:04X}", v) for c, v in st.version_assumed} == \
        {(p["code"], p["version"]) for p in pairs if p["version_assumed"]} == \
        {(p["code"], p["version"]) for p in pairs if p["status"] == "no parser"}
    assert {FLAGGED, FIELD_NONE, MIXED} <= versionless
    for c in versionless - split:       # one pair, all three records, no version
        assert [(v, k.count) for (code, v), k in st.log_versions.items() if code == c] == \
            [(None, 3)], f"0x{c:04X}"
    assert {v: k.count for (code, v), k in st.log_versions.items() if code == MIXED} == \
        {1: 1, None: 2}
    # and a code with a version still has one pair per version
    assert {v for (code, v) in st.log_versions if code == TOY} == {1, 2, 3}


def test_version_label(toys):
    assert coverage.version_label(TOY, 2) == "v0x02"
    assert coverage.version_label(TOY, 0xAB) == "v0xAB"
    assert coverage.version_label(NONE, 7, assumed=True) == "v0x07?"
    assert coverage.version_label(TOY, None) == "v-"
    assert coverage.version_label(NONE, None, assumed=True) == "v-"
    assert coverage.version_label(NONE, 0x00030000) == "v0x00030000"   # too big for a byte


def test_version_label_is_eight_digits_for_a_u32_version():
    code = 0xFE05
    registry.register(code, name="ToyU32", version=1, author="test", source_type="re",
                      source_detail="test fixture", replace=True,
                      version_field="u32le")(lambda log_time, data: {})
    try:
        assert coverage.version_label(code, 0x00030000) == "v0x00030000"
        assert coverage.version_label(code, 3) == "v0x00000003"
        assert coverage.version_reader()(code, b"\x00\x00\x03\x00\xff") == (0x00030000, False)
    finally:
        registry._registry.pop(code, None)


@pytest.mark.parametrize("description,name", [
    ("Toy report — test", "Toy report"),
    ("0xFE06 — LOG_TOY_RX_AGC (RF Rx AGC), 3016B fixed record", "TOY_RX_AGC"),
    ("0xFE06 -- Toy searcher (canonical name LOG_TOY)", "Toy searcher"),
    ("0xFE06 - Toy demod tracking (per-PRN dwell)", "Toy demod tracking"),
    ("0xFE06: Toy clock report", "Toy clock report"),
    ("0xFE06 LOG_TOY_WARMUP_C — v0x01 warm-up profile", "TOY_WARMUP_C"),
    ("Toy   summary (0xFE06) — 324 B fixed", "Toy summary"),
    ("Toy RACH attempt: preamble counter / root u; 3 slots", "Toy RACH attempt"),
    ("Toy snapshot -- 106B; a sub-struct", "Toy snapshot"),
    ("Toy sleep entry - time to wake-up", "Toy sleep entry"),
    ("Per-(SV, band) toy path report", "Per-(SV, band) toy path report"),
    # words about the parser, not a name for the record
    ("0xFE06 — structural-header stub (legacy CodeFE06, 12 B)", ""),
    ("Toy ML1 structural stub: u8 version", ""),
    ("0xFE06 (UNIDENTIFIED — a guess) — 12 B", ""),
    ("0xFE06 (0xFExx range) -- 12B = 3 x u32", ""),
    ("0xFE06 — 0xFE00–0xFEFF toy range (seen with F3)", ""),
    ("0xFE06", ""),
    ("", ""),
])
def test_pair_name_from_the_parser_description(description, name):
    code = 0xFE06
    registry.register(code, name="0xFE06", description=description, version=1, author="test",
                      source_type="re", source_detail="test fixture",
                      replace=True)(lambda log_time, data: {})
    try:
        assert coverage.pair_name(code) == name
    finally:
        registry._registry.pop(code, None)


def test_pair_name_prefers_the_code_constant_and_is_empty_when_nothing_is_known():
    code, name = next((c, n) for c, n in coverage.log_names().items() if n.startswith("LOG_"))
    assert coverage.pair_name(code) == coverage.log_name(code) == name[4:]
    assert coverage.pair_name(0xFE03) == ""


def test_pair_name_is_a_name_for_every_installed_parser():
    for code in registry.registered_codes():
        name = coverage.pair_name(code)
        where = f"0x{code:04X}: {name!r}"
        assert name == name.strip() and "\n" not in name, where
        assert not re.match(r"\(|0x[0-9a-f]", name, re.I), where
        assert not re.search(r"\bstub\b", name, re.I), where
        assert name.count("(") == name.count(")"), where


def test_check_names_its_pairs_with_pair_name(toys, capture):
    got = _pairs(coverage.check(capture))
    assert got["0xFE01", 1]["name"] == coverage.pair_name(TOY) == "Toy report"
    assert got["0xFE03", 7]["name"] == ""
