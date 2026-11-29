"""Public zero-PII tests for diaggrok.coverage.

The capture is fabricated: LOG_F frames for synthetic log codes (0xFExx, a
range no real parser uses) built from the documented header layout and
HDLC-framed with a real CRC. A toy parser is registered for one code for the
length of a test and removed afterwards, so the result does not depend on
which parsers a given install carries.
"""
from __future__ import annotations

import json
import struct

import pytest

from diaggrok import coverage, registry
from diaggrok.capture_stats import encode_frame

TOY, BROKEN, NONE = 0xFE01, 0xFE02, 0xFE03


def log_f(code: int, version: int, body: bytes = b"\x00" * 7) -> bytes:
    data = bytes([version]) + body
    n = 12 + len(data)
    return encode_frame(struct.pack("<BBHHHQ", 0x10, 0, n, n, code, 0x1122334455) + data)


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
