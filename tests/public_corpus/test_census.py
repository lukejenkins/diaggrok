"""Public zero-PII tests for diaggrok.census (the diagcensus command).

Every identity value here is synthetic (see the constants below). The records are
packed with :func:`diaggrok.dlf.pack_records`, so the flat-DLF framing lives in
the library only.
"""
from __future__ import annotations

import struct

import pytest

from diaggrok.dlf import pack_records
from diaggrok.census import (
    GSMTAP_LTE_RRC_SUBTYPES,
    census,
    gate_line,
    gated,
    main,
    read_gsmtap_lte_rrc,
    render,
)

CODE = 0xB0C0
PCI = 7
EARFCN = 100


def _narrow(ver: int, ct: int, pdu: bytes, sfn: int = 0) -> bytes:
    """13-byte header, no sib_mask (the v0x02 shape)."""
    return (struct.pack("<BBBBHHHB", ver, 0x08, 0x51, 0, PCI, EARFCN, sfn, ct)
            + struct.pack("<H", len(pdu)) + pdu)


def _narrow_rb(ver: int, ct: int, pdu: bytes, sfn: int = 0) -> bytes:
    """17-byte header, u32 sib_mask before msg_length (the v0x07 shape)."""
    return (struct.pack("<BBBBHHHB", ver, 0x0A, 0x71, 0, PCI, EARFCN, sfn, ct)
            + struct.pack("<I", 0) + struct.pack("<H", len(pdu)) + pdu)


def _capture(tmp_path, payloads: list[bytes]):
    # 16+ distinct records: flat-DLF detection then holds by the record-length
    # chain alone, whatever parsers the installed diaggrok registers.
    assert len(payloads) >= 16
    p = tmp_path / "cap.dlf"
    p.write_bytes(pack_records([(CODE, i, pl) for i, pl in enumerate(payloads)]))
    return p


def _pcap_gsmtap(tmp_path, frames: list[tuple[int, bytes]]):
    """A raw-IP (linktype 101) pcap of GSMTAP v2 LTE RRC frames."""
    out = [struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101)]
    for i, (st, pdu) in enumerate(frames):
        gsmtap = bytes([2, 4, 0x0D, 0, 0, 0, 0, 0, 0, 0, 0, 0, st, 0, 0, 0]) + pdu
        udp = struct.pack(">HHHH", 4729, 4729, 8 + len(gsmtap), 0) + gsmtap
        ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                         bytes(4), bytes(4)) + udp
        out.append(struct.pack("<IIII", i, 0, len(ip), len(ip)) + ip)
    p = tmp_path / "q.pcap"
    p.write_bytes(b"".join(out))
    return p


PCCH = b"\x40\x01\x02"
SIB = b"\x00\x80\x10\x20\x30"


@pytest.fixture
def v2_cap(tmp_path):
    return _capture(tmp_path, [_narrow(0x02, 4, PCCH, s) for s in range(12)]
                    + [_narrow(0x02, 2, SIB, s) for s in range(4)])


@pytest.fixture
def v7_cap(tmp_path):
    return _capture(tmp_path, [_narrow_rb(0x07, 4, PCCH, s) for s in range(14)]
                    + [_narrow_rb(0x07, 2, SIB, s) for s in range(2)])


class TestLengthFit:
    def test_narrow_wins_on_v2(self, v2_cap):
        vc = census(v2_cap, CODE).versions[0x02]
        assert vc.winner is not None and vc.winner.name == "narrow"
        assert vc.fit["narrow"] == vc.n == 16
        assert vc.fit["narrow_rb"] == 0
        assert vc.search[0][:2] == (11, 13)

    def test_narrow_rb_wins_on_v7(self, v7_cap):
        vc = census(v7_cap, CODE).versions[0x07]
        assert vc.winner is not None and vc.winner.name == "narrow_rb"
        assert vc.fit["narrow_rb"] == vc.n == 16
        assert vc.fit["narrow"] == 0
        assert vc.search[0][:2] == (15, 17)

    def test_unknown_version_picked_by_shape_not_by_byte(self, tmp_path):
        # A version no table lists still gets its shape from the length fit.
        cap = _capture(tmp_path, [_narrow_rb(0x06, 4, PCCH, s) for s in range(16)])
        vc = census(cap, CODE).versions[0x06]
        assert vc.winner is not None and vc.winner.name == "narrow_rb"

    def test_no_winner_means_no_channel_values(self, tmp_path):
        junk = [bytes([0x06, i]) + bytes(range(1, 30)) for i in range(16)]
        cap = _capture(tmp_path, junk)
        c = census(cap, CODE, versions=[0x06])
        vc = c.versions[0x06]
        assert vc.winner is None and not vc.channels
        assert 10 not in vc.values   # ct byte is not allowlisted without a winner
        assert any("not reported (no layout fits)" in ln for ln in render(c))


class TestChannels:
    def test_channel_counts(self, v7_cap):
        vc = census(v7_cap, CODE).versions[0x07]
        assert dict(vc.channels) == {4: 14, 2: 2}

    def test_version_filter(self, tmp_path):
        cap = _capture(tmp_path, [_narrow(0x02, 4, PCCH, s) for s in range(8)]
                       + [_narrow_rb(0x07, 4, PCCH, s) for s in range(8)])
        c = census(cap, CODE, versions=[0x07])
        assert list(c.versions) == [0x07] and c.total == 16


class TestQcsuperJoin:
    def test_read_gsmtap(self, tmp_path):
        p = _pcap_gsmtap(tmp_path, [(6, PCCH), (5, SIB)])
        assert list(read_gsmtap_lte_rrc(p)) == [(6, PCCH), (5, SIB)]

    def test_join_maps_ct_to_subtype(self, tmp_path, v7_cap):
        q = _pcap_gsmtap(tmp_path, [(6, PCCH)] * 14 + [(5, SIB)] * 2)
        c = census(v7_cap, CODE, qcsuper_pcap=q)
        assert dict(c.qcsuper[0x07]) == {(4, 6): 14, (2, 5): 2}
        assert c.qcsuper_unmatched[0x07] == 0
        assert GSMTAP_LTE_RRC_SUBTYPES[6] == "PCCH"

    def test_unmatched_counted(self, tmp_path, v7_cap):
        q = _pcap_gsmtap(tmp_path, [(6, PCCH)])
        c = census(v7_cap, CODE, qcsuper_pcap=q)
        assert c.qcsuper_unmatched[0x07] == 2   # the two SIB records

    def test_pcapng_refused(self, tmp_path, v7_cap):
        p = tmp_path / "x.pcapng"
        p.write_bytes(b"\x0a\x0d\x0d\x0a" + bytes(40))
        with pytest.raises(ValueError, match="pcapng"):
            census(v7_cap, CODE, qcsuper_pcap=p)


class TestGate:
    @pytest.mark.parametrize("line", [
        "## v=0x06 n=123456",
        "  narrow hdr=13 len@11 n=24 of=24 pct=100.0",
        "  @10 distinct=2 n=90 varies  val=0x02:n=15 val=0x04:n=46",
        "  ct=0x04 st=6 PCCH n=17",
        "  ct=0x02 lte-rrc.bcch.dl.sch clean:n=7 malformed:n=0  SystemInformationBlockType1:n=3",
        "  len=16-31 n=17",
    ])
    def test_passes_tagged_lines(self, line):
        assert gate_line(line)

    @pytest.mark.parametrize("line", [
        "  pci 7",                    # bare number
        "  earfcn=100",               # untagged value
        "  payload 400102a1b2c3",     # hex run
        "  a1b2c3d4e5",               # letter-led hex run
        "  val=0x1234",               # a value wider than one byte
    ])
    def test_refuses_untagged(self, line):
        assert not gate_line(line)

    def test_self_check_withholds_identity_valued_count(self):
        assert gate_line("  ct=0x04 n=100")
        assert not gate_line("  ct=0x04 n=100", id_values={EARFCN})
        assert gate_line("  ct=0x04 n=7", id_values={PCI})   # below 10: kept
        # A share of 100.0 is structural, not a count: it survives.
        assert gate_line("  narrow hdr=13 len@11 n=24 of=24 pct=100.0",
                         id_values={EARFCN})

    def test_rendered_output_never_holds_identity(self, v7_cap):
        lines, withheld = gated(render(census(v7_cap, CODE)), id_values={PCI, EARFCN})
        assert withheld == 0
        # No number in the output, other than a share, equals the EARFCN.
        import re
        text = re.sub(r"pct=\d+\.\d+", "", "\n".join(lines))
        assert str(EARFCN) not in re.findall(r"\d+", text)


class TestCli:
    def test_main_clean(self, v2_cap, capsys):
        assert main([str(v2_cap), "--code", "0xB0C0", "--self-check"]) == 0
        out = capsys.readouterr().out
        assert "winner: narrow" in out and "identity gate: clean" in out

    def test_main_self_check_withholds(self, tmp_path, capsys):
        # 100 PCCH records: the count n=100 equals the synthetic EARFCN 100.
        cap = _capture(tmp_path, [_narrow(0x02, 4, PCCH, s % 1024) for s in range(100)])
        assert main([str(cap), "--code", "0xB0C0", "--self-check"]) == 3
        out = capsys.readouterr().out
        assert "withheld" in out
        assert "n=100" not in out
