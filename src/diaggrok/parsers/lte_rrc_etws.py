# diaggrok-provenance: re
"""LTE RRC SIB10 / SIB11 decoder: ETWS primary and secondary notification.

``SystemInformationBlockType10`` and ``…Type11`` carry the Earthquake and
Tsunami Warning System notifications: SIB10 is the primary notification, a
short "something is happening" message, and SIB11 the secondary one, the
segmented warning text. A cell broadcasts them only while a public-warning
activation is under way.

From-scratch UPER decoder. It has no pycrate or other ASN.1 library dependency:
pycrate is LGPL-2.1+ and serves only as the offline oracle that encoded the test
vectors.

ASN.1 (3GPP TS 36.331 §6.3.1):

    SystemInformationBlockType10 ::= SEQUENCE {
        messageIdentifier           BIT STRING (SIZE (16)),
        serialNumber                BIT STRING (SIZE (16)),
        warningType                 OCTET STRING (SIZE (2)),
        dummy                       OCTET STRING (SIZE (50))    OPTIONAL,
        ...,
        lateNonCriticalExtension    OCTET STRING                OPTIONAL
    }

    SystemInformationBlockType11 ::= SEQUENCE {
        messageIdentifier           BIT STRING (SIZE (16)),
        serialNumber                BIT STRING (SIZE (16)),
        warningMessageSegmentType   ENUMERATED {notLastSegment, lastSegment},
        warningMessageSegmentNumber INTEGER (0..63),
        warningMessageSegment       OCTET STRING,
        dataCodingScheme            OCTET STRING (SIZE (1))     OPTIONAL,
        ...,
        lateNonCriticalExtension    OCTET STRING                OPTIONAL
    }

Wire layout (UPER, bit-packed, never octet-aligned):

    SIB10  ext(1) dummy?(1) messageIdentifier(16) serialNumber(16)
           warningType(16) [dummy(400)] [extension additions]
    SIB11  ext(1) dataCodingScheme?(1) messageIdentifier(16) serialNumber(16)
           segmentType(1) segmentNumber(6) segment: length determinant + octets
           [dataCodingScheme(8)] [extension additions]

``warningMessageSegment`` is the only unconstrained field, so it carries a
general X.691 length determinant: 8 bits below 128 octets, 16 bits up to 16K.

**Why these exist when no corpus cell broadcasts them.** SIB10 and SIB11 are the
base-CHOICE alternatives at ``sib-TypeAndInfo`` indices 8 and 9. A base
alternative has no open-type length prefix (the extension-series SIB12+ do), so
an SI walker can only get past one by decoding it. Before this module, index 8
or 9 hit ``SIB_DECODERS.get(idx) is None -> break`` in all three walkers of
``lte_rrc_sib_time`` and dropped every SIB scheduled after it, including the
WiGLE neighbour path in ``decode_si_neighbors``. That is the SIB9 defect
for index 7, on its two remaining siblings.

It is **latent**. The SIB9 census over 597 ``0xB0C0`` captures and 48,549 records saw
no SIB10 or SIB11, and ``lte_rrc_sib.c``'s F3 scheduling masks set the SIB10 and
SIB11 bits on 0 of 3,336 reads (10 captures, 4 modules, 2 vendors). That is
what to expect: ETWS fires during a real warning. So the decoders follow the
SIB6/SIB7 pattern, written against oracle vectors and wired for a future
capture.

The derived fields below follow 3GPP TS 23.041 (§9.4.1.2.1 serial number,
§9.4.1.2.2 message identifier, §9.3.24 warning type). They come from the spec
and are not grounded on a capture; the raw 16-bit values stay authoritative.

Reference: 3GPP TS 36.331, TS 23.041, ITU-T X.691 (UPER).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from diaggrok.parsers.asn1_helpers import skip_extension_additions
from diaggrok.parsers.uper import UperReader

SIB10_DUMMY_OCTETS = 50
SEGMENT_NUMBER_MAX = 63

# TS 23.041 §9.3.24: warning-type value, bits 15..9 of warningType.
ETWS_WARNING_TYPES = {
    0: "earthquake",
    1: "tsunami",
    2: "earthquake-and-tsunami",
    3: "test",
    4: "other",
}


def _read_octets(r: UperReader, n: int, what: str) -> bytes:
    # UperReader.read_bits zero-PADS past the end of the buffer instead of
    # raising, so a truncated body would decode as NUL bytes that look like a
    # good parse and let the walk run on into garbage. Check the bound first.
    if r.bit_pos + n * 8 > len(r.data) * 8:
        raise ValueError(f"{what} of {n} octets runs past the payload")
    return bytes(r.read_bits(8) for _ in range(n))


def _serial_fields(serial: int) -> dict[str, int]:
    """TS 23.041 §9.4.1.2.1: GS(2) | message code(10) | update number(4)."""
    return {
        "geographical_scope": (serial >> 14) & 0x3,
        "message_code": (serial >> 4) & 0x3FF,
        "update_number": serial & 0xF,
    }


@dataclass
class LteSIB10:
    """Decoded SIB10: ETWS primary notification."""
    log_time: int = 0
    message_identifier: int = 0
    serial_number: int = 0
    warning_type_raw: bytes = b""
    # Present only when the OPTIONAL `dummy` field (Rel-8 warningSecurityInfo,
    # renamed in later releases) is broadcast.
    dummy_raw: bytes | None = None

    @property
    def warning_type_value(self) -> int:
        return int.from_bytes(self.warning_type_raw, "big") >> 9

    @property
    def emergency_user_alert(self) -> bool:
        return bool(int.from_bytes(self.warning_type_raw, "big") & 0x100)

    @property
    def popup(self) -> bool:
        return bool(int.from_bytes(self.warning_type_raw, "big") & 0x80)

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "type": "LteSIB10",
            "log_time": self.log_time,
            "message_identifier": self.message_identifier,
            "serial_number": self.serial_number,
            **_serial_fields(self.serial_number),
            "warning_type_hex": self.warning_type_raw.hex(),
            "warning_type_value": self.warning_type_value,
            "warning_type": ETWS_WARNING_TYPES.get(self.warning_type_value,
                                                   f"0x{self.warning_type_value:02x}"),
            "emergency_user_alert": self.emergency_user_alert,
            "popup": self.popup,
        }
        if self.dummy_raw is not None:
            d["dummy_hex"] = self.dummy_raw.hex()
        return d


@dataclass
class LteSIB11:
    """Decoded SIB11: one segment of an ETWS secondary notification."""
    log_time: int = 0
    message_identifier: int = 0
    serial_number: int = 0
    last_segment: bool = False
    segment_number: int = 0
    segment_raw: bytes = b""
    # TS 36.331: present in the first segment only (Cond Segment1).
    data_coding_scheme: int | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "type": "LteSIB11",
            "log_time": self.log_time,
            "message_identifier": self.message_identifier,
            "serial_number": self.serial_number,
            **_serial_fields(self.serial_number),
            "last_segment": self.last_segment,
            "segment_number": self.segment_number,
            "segment_hex": self.segment_raw.hex(),
        }
        if self.data_coding_scheme is not None:
            d["data_coding_scheme"] = self.data_coding_scheme
        return d


def extract_sib10(r: UperReader, log_time: int = 0) -> LteSIB10:
    """Decode a SIB10 body from a reader positioned at its first bit.

    On return the reader sits immediately after the body, so an SI walker can
    continue into the next scheduled SIB. Raises ``ValueError`` when the body
    runs past the payload (callers catch it and stop the walk).
    """
    has_ext = r.read_bool()
    has_dummy = r.read_bool()
    res = LteSIB10(log_time=log_time)
    res.message_identifier = r.read_bitstring(16)
    res.serial_number = r.read_bitstring(16)
    res.warning_type_raw = _read_octets(r, 2, "warningType")
    if has_dummy:
        res.dummy_raw = _read_octets(r, SIB10_DUMMY_OCTETS, "dummy")
    if has_ext:
        skip_extension_additions(r)
    return res


def extract_sib11(r: UperReader, log_time: int = 0) -> LteSIB11:
    """Decode a SIB11 body from a reader positioned at its first bit.

    Same contract as :func:`extract_sib10`.
    """
    has_ext = r.read_bool()
    has_dcs = r.read_bool()
    res = LteSIB11(log_time=log_time)
    res.message_identifier = r.read_bitstring(16)
    res.serial_number = r.read_bitstring(16)
    res.last_segment = r.read_enum(2) == 1
    res.segment_number = r.read_constrained_int(0, SEGMENT_NUMBER_MAX)
    n = r.read_length()
    res.segment_raw = _read_octets(r, n, "warningMessageSegment")
    if has_dcs:
        res.data_coding_scheme = _read_octets(r, 1, "dataCodingScheme")[0]
    if has_ext:
        skip_extension_additions(r)
    return res


def decode_sib10(log_time: int, data: bytes) -> LteSIB10 | None:
    """Decode a bare SIB10 body; ``None`` if empty or malformed."""
    if not data:
        return None
    try:
        return extract_sib10(UperReader(data), log_time)
    except (IndexError, ValueError):
        return None


def decode_sib11(log_time: int, data: bytes) -> LteSIB11 | None:
    """Decode a bare SIB11 body; ``None`` if empty or malformed."""
    if not data:
        return None
    try:
        return extract_sib11(UperReader(data), log_time)
    except (IndexError, ValueError):
        return None
