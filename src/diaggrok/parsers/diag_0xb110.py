"""0xB110 — LTE ML1 MSGR message log: 8 B log prefix + 16 B MSGR header + message.

What the record is (firmware xref of the writer and of the message-header
initialiser on SDX55 and SDX62 builds): a log of the modem's internal
message-router (MSGR) messages. The writer emits
``[u32 log QTimer & 0xFFFFFF][u32 0][the message, len bytes]``, and the
message starts with the 16 B MSGR header, so the "24 B header" below is the
8 B log prefix plus that header:

  [8:12]  UMID: [8] id (``sub_id``), [9] type in the low nibble and the
          instance in the high nibble (``version``), [10] module
          (``flag_a``), [11] tech (the cohort discriminator)
  [12:14] sender (``field_b``: module, tech)
  [14]    a per-processor byte (0 on cohort A, 1 on cohort B)
  [15]    0          [16] priority 0x7f (``sub_record_tag``)
  [17]    0          [18] an initialiser argument (``flag18``)   [19] 0
  [20:24] the send QTimer, stamped before logging (``field_c``); 0 on
          builds that do not stamp it (below)
  [24:]   the message payload

The cross-cohort invariants ([15] = 0, [16] = 0x7f, [17] = [19] = 0) are the
constants the header initialiser writes. On 4,010,140 non-pointer records of
an RM520N-GL / M3100 walk, 4,010,137 carry them. The field names predate this
reading and are kept for API stability.

The record has no version byte. Byte 0 is the low byte of the log QTimer and
data[9] is the UMID type nibble, which changes from record to record inside
one capture, so the code is registered version-less. The message layout is
keyed by the UMID; the message bodies are not decoded.

Header families (``cohort``). The MSGR header bytes split the corpus into
firmware families; over 1,046,987 records from 16 chipset families:

  A  data[9] in {0x02, 0x08}, [11] = 0x04, [13] in {0x04, 0x06}, [14] = 0:
     EG25-G, EG18-NA, EG95-NA, EG12-GT, EP06-A, EM7511, MC7411, MC7455,
     EM7355, SIM7600, LM960, SC200E. [13] is the sender's tech byte: 0x04
     (an LTE module) everywhere except EM7355, where message 0x040a020f
     also arrives from sender 0x0607 (1,989 records on 17 captures, each
     co-emitted with the debug print "[LTE_ML1_DLM_SM]
     LTE_ML1_DLM_IDLE_DRX_STATE -> LTE_ML1_DLM_RX_CONFIG_STATE").
  B  data[9] in {0x01, 0x02, 0x03, 0x04, 0x08}, [11] = 0x04,
     [13] in {0x00, 0x04}, [14] = 1: FN980, EM9190, RM500Q, RM520N-GL,
     LV55, T99W175
  C  data[9] = 0x02, [11] = [13] = 0x1f, [14] = 0: one MDM9250 build
     (byte-identical on two units).
  P  the pointer form, below.
  U  the header is unset: every byte from [15] to the end of the record is
     zero, so priority [16] is 0 and the payload is empty. Bytes [8:15] are
     either zero too, or a cohort-B UMID, sender and processor byte. Seen on
     FX4200 and M3100 at 32 / 48 / 56 B, with four UMIDs (0x040a032c,
     0x040a0418, 0x040a0300, 0x040a0108): 12 records in a walk of eight
     captures (1,107,308 records). Each is within 1 ms of its neighbours on
     the log QTimer, so these are emissions and not misframes. The header
     fields are read as the bytes stand; ``sub_record_tag`` is 0.

Clock fields. ``seq_id`` (u64 @0) is not a counter: it is the low bits of
the 19.2 MHz QTimer at log time, a u32 at [0:4] followed by a zero u32. The
width depends on the build. Most builds mask it to 24 bits, so byte [3] is
0. MDM9x07-family builds mask it to 27 bits: byte [3] takes 0..7 evenly
(478,831 of 39,296,789 sidecar-counted records, on 17 models: EG25-G, T9,
RC400L, MW41TM, IK41US, IK42UC, T77W595, SIM7600, EG95-NA, K779HSDL,
NL668-AM, SC200E, R11e-LTE-US, MW43TM, CARCOM-G1, LE910Cx). On SC200E the
27-bit value follows ``field_c`` by under 20,000 ticks on 2,236 / 2,236
records; read as 24 bits, 329 do. Bytes [4:8] are 0 on all but 11 records.
``seq_id`` keeps a fixed offset from the DIAG timestamp
(ts64 * 24000 / 65536) on every record checked: LM960 33,804, EG25-G 6,563,
MC7411 11,420, MC7455 4,737 and EM7511 49,614. ``field_c`` (u32 @20) is the
full 32-bit QTimer of the same clock, 50-600 us earlier (send time vs log
time). Older builds leave it 0: every record of an EG25-G, RC400L, NL668-AM,
MC7455 and EM7355 capture checked (960, 496, 1,535, 5,455 and 514 records).

Frame number. On four cohort-A message types, ``(sub_id, field_b & 0xFF)``
in ``_SFN_EVENT_TYPES``, body u16 @+26 is the LTE ``SFN << 4 | subframe`` of
the message's action time. Each type matches a co-emitted firmware debug
print:

  (0x10, 0x02)  "WB meas req sent at SFN %d to run at %d": the run-at value
                is sfn * 10 + subframe on 25,167 / 26,426 LM960 records and
                on 37,362 / 37,362 EM7511 prints
  (0x03, 0x02)  "Nbr srch Req ... act time SFN %d subfn %d": 1,232 / 1,232
                (LM960)
  (0x02, 0x03)  "PDCCH RNTI CHANGE REQ", SFN and subfn arguments:
                1,414 / 1,580 (LM960)
  (0x1D, 0x1B)  the CSF report "tx_time" is sfn * 10 + subframe + 2 on
                3,503 / 3,503 (EM7511)

Pairing each record with the print 777 ms later matches 0 times. The same
field also tracks the co-emitted 0xB116 SFN at a constant +2..+5 subframes
on four cohort-A modems. Other message types and cohorts B / C leave
``sfn`` / ``subframe`` None. Every co-emitted debug print is LTE ML1 / LL1,
never MAC, so the historical "LTE MAC" name is a family-range guess.

Byte [18] (``flag18``) is 0 except on cohort-B sub_id 0x31 (0 or 1 at the
same 40 B size), 0x35 (always 1) and 0x33 (1 on its 64 B form). Any other
non-zero value is refused.

Cohort "P" is the pointer form. It shares only the 8 B QTimer
prefix; u32@8 is a 0x8-aligned data pointer, constant per (build, record
form), and [12:48) holds at least two more pointers. The firmware logs it
by mistake: one sender of two static messages (UMID 0x0408041a, 216 B, and
0x0408041c, 32 B) passes the address of its local message pointer instead
of the pointer. Each record is therefore 216 or 32 bytes of the sender's
stack, starting at that local: u32@8 is the message's address, and the
rest is spilled registers and stale locals. The two prefix layouts are
two stack-frame layouts, not two struct versions: S1 on SDX62-class builds
(RM520N-GL, M3100) and S2 on SDX55 builds (Orbic R500L5, EM9190, FT980M).
Within a build, msg B directly follows msg A, so the 224 B form's
pointer + 216 is the 40 B form's pointer. RM520N-GL logs the 216 B message
correctly, so there it appears as an ordinary cohort-B record (sub_id 0x1a,
UMID 0x0408041a, sender 0x0408: 1,381 records on 16 captures) and only the
40 B pointer form remains. ``seq_id`` and ``obj_ptr`` are decoded raw, and
the 24 B-header fields are None.
"""
from __future__ import annotations

from dataclasses import dataclass
from struct import unpack_from
from typing import Any

from diaggrok.registry import register


@dataclass
class Diag0xB110:
    """0xB110 MSGR message log record: 24 B header + undecoded message body.

    ``cohort`` names the header family (A, B, C); see the module docstring.

    Cohort "U" is a message logged with its header unset: the fields are
    read as the bytes stand, and ``sub_record_tag`` is 0 instead of 0x7f.

    Cohort "P" (the pointer form) has no MSGR header: only ``seq_id`` and
    ``obj_ptr`` are read, and the header fields are None.
    """
    log_time: int
    seq_id: int
    sub_id: int | None
    version: int | None
    flag_a: int | None
    field_b: int | None
    sub_record_tag: int | None
    field_c: int | None
    body_size: int
    payload_size: int
    cohort: str  # "A" / "B" / "C" header family, "P" (pointer form), "U" (header unset)
    # LTE frame clock at body u16@+26, (SFN<<4)|subframe. Decoded only on the
    # cohort-A message types in _SFN_EVENT_TYPES; None elsewhere.
    sfn: int | None = None
    subframe: int | None = None
    # byte [18]: a flag on cohort-B sub_id 0x31 / 0x33 / 0x35 (0 elsewhere);
    # semantics unknown, kept raw.
    flag18: int = 0
    # Cohort "P" only. u32@8, the address of a static message (the firmware
    # logs the address of its pointer). Constant per (build, record form). Raw.
    obj_ptr: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            'type': 'Diag0xB110',
            'log_time': self.log_time,
            'seq_id': self.seq_id,
            'sub_id': self.sub_id,
            'version': self.version,
            'flag_a': self.flag_a,
            'field_b': self.field_b,
            'sub_record_tag': self.sub_record_tag,
            'field_c': self.field_c,
            'body_size': self.body_size,
            'payload_size': self.payload_size,
            'cohort': self.cohort,
            'sfn': self.sfn,
            'subframe': self.subframe,
            'flag18': self.flag18,
            'obj_ptr': self.obj_ptr,
        }


# Ground-truth recipe: Foxconn T99W175 (SDX55) target, authored offline
# with no paired hardware run yet. No decoded field maps to a value an AT, QMI or
# MBIM command returns, so grounding is indirect: the cohort fingerprint is
# checked against the modem's chipset and firmware identity. On a real T99W175
# capture (500 records): cohort B, data[9] in {3 (dominant), 1, 4},
# sub_record_tag 0x7f. The AT plane is locked on that unit, so QMI / MBIM only.
#
# The message bodies are not decoded. On an EG18-NA capture (1,307 records,
# debug prints fully resolved) no MAC-subsystem print fires near 0xB110, so the
# prints cannot label body slots such as a candidate (LCID, BSR) pair.

# Cohort-B sub_ids on which byte [18] = 1 is attested: 0x31 and 0x35 at 40 B,
# and 0x33 on every data[9] = 1 / 64 B record (36 records on M2000, RM520N-GL,
# LV55, EM9190).
_FLAG18_SUB_IDS = frozenset({0x31, 0x33, 0x35})

# data[9] values attested per cohort (UMID type nibble | instance << 4). The
# 0x08 on cohort A is SC200E (sub_id 0x07 @ 616 B, 747 records); 0x02 / 0x08
# on cohort B are T99W175.
_COHORT_A_B9 = frozenset({0x02, 0x08})
# Sender tech byte [13] attested on cohort A. 0x04 is an LTE sender. 0x06 is
# EM7355 sender 0x0607 on message 0x040a020f (1,989 records, 17 captures).
_COHORT_A_SENDER_TECH = frozenset({0x04, 0x06})
_COHORT_B_B9 = frozenset({0x01, 0x02, 0x03, 0x04, 0x08})

# (sub_id = data[8], field_b low byte = data[12]) message types on which body
# u16@+26 is the LTE sfn_subfn (cohort A).
_SFN_EVENT_TYPES = frozenset({(0x10, 0x02), (0x1D, 0x1B), (0x02, 0x03), (0x03, 0x02)})


def _is_qdsp6_ptr(v: int) -> bool:
    return 0xC0000000 <= v < 0xD0000000


def _is_pointer_struct(data: bytes) -> bool:
    """The pointer-struct shape, cohort "P".

    The 8 B QTimer prefix is shared with cohorts A/B/C (bytes 3..7 zero),
    but u32@8 is a 0x8-aligned QDSP6 data pointer and the following words
    carry at least two more pointers. Disjoint from A/B/C by construction:
    their byte [11] is 0x04 or 0x1f, so their u32@8 can never be 0xCxxxxxxx.
    Two prefix layouts are attested (S1: RM520N-GL, M3100; S2: R500L5,
    EM9190, FT980M); both are a 40 B or 224 B prefix, and longer records
    (304 / 4430 / 7593 / 7664 / 7824 B) are that prefix plus a tail.
    """
    if len(data) < 40 or any(data[3:8]):
        return False
    base = unpack_from('<I', data, 8)[0]
    if not _is_qdsp6_ptr(base) or base & 0x7:
        return False
    end = 48 if len(data) >= 48 else 40
    anchors = sum(_is_qdsp6_ptr(unpack_from('<I', data, o)[0])
                  for o in range(12, end, 4))
    return anchors >= 2


def _is_unset_header(data: bytes) -> bool:
    """The unset-header shape, cohort "U".

    Every byte from [15] on is zero, where an initialised header has 0x7f at
    [16]. Bytes [8:15] are all zero, or carry the cohort-B fingerprint; no
    other header family has been seen in this state. Disjoint from A/B/C
    (their [16] is 0x7f) and from P (its [11] is 0xCx).
    """
    if any(data[4:8]) or any(data[15:]):
        return False
    if not any(data[8:15]):
        return True
    return (data[11] == 0x04 and data[9] in _COHORT_B_B9
            and data[13] in (0x00, 0x04) and data[14] == 0x01)


@register(
    0xB110,
    name="0xB110",
    description="LTE ML1 MSGR message log (0xB110, historically 'LTE MAC'): 8 B log prefix + the logged message's 16 B MSGR header (UMID, sender, priority 0x7f, send QTimer) + payload. Parser view: 24B header (seq_id = 19.2 MHz QTimer low 24 bits, 27 on MDM9x07-family builds; field_c = QTimer u32, 0 where the build does not stamp it) + variable body across 3 firmware-family header cohorts, no version byte; cohort-A body u16@+26 = LTE sfn_subfn on four message types, F3-grounded",
    version=11,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "Record = [log QTimer, 24 or 27 bits][zero pad][MSGR message]; [8:24] is the "
        "16 B MSGR header (UMID at [8:12], sender at [12:14], priority 0x7f "
        "at [16], send QTimer at [20:24]), from a firmware xref of the writer "
        "and the header initialiser on SDX55 and SDX62 builds; the [15:20] "
        "constants hold on 4,010,137 / 4,010,140 non-pointer RM520N-GL / "
        "M3100 records. No version byte: byte 0 is the QTimer LSB and "
        "data[9] is the UMID type nibble | instance << 4, which changes "
        "record to record inside one capture, so the code is version-less. "
        "Header families A / B / C split on bytes 9, 11, 13 and 14 over "
        "1,046,987 records from 16 chipset families; C is one MDM9250 "
        "build, byte-identical on two units. Cohort P is the same log called "
        "with the address of the sender's local message pointer (UMIDs "
        "0x0408041a 216 B, 0x0408041c 32 B), so its bytes are stack residue; "
        "S1 / S2 are the SDX62 / SDX55 frame layouts. 9,493 of 9,508 "
        "previously refused records from 64 captures have that shape, with "
        "0 regressions on 5,714,981 accepted records. Cohort A also accepts "
        "sender tech 0x06: EM7355 (MDM9615) message 0x040a020f from sender "
        "0x0607, 1,989 records on 17 captures, co-emitted with the "
        "'[LTE_ML1_DLM_SM] ... IDLE_DRX_STATE -> ... RX_CONFIG_STATE' debug "
        "print on 190 / 192 records of one capture (+777 ms control: 0). "
        "RM520N-GL logs the "
        "216 B message correctly (1,381 cohort-B records, sub_id 0x1a, "
        "sender 0x0408). seq_id is the low 24 bits of the 19.2 MHz QTimer "
        "(27 bits on MDM9x07-family builds: byte [3] is 0..7 on 478,831 "
        "records of 17 models, and SC200E follows field_c on 2,236 / 2,236 "
        "at 27 bits): "
        "a fixed offset to ts64 * 24000 / 65536 on LM960 (33,804 records), "
        "EG25-G (6,563), MC7411 (11,420), MC7455 (4,737) and EM7511 "
        "(49,614); field_c is the same clock 50-600 us earlier. sfn / "
        "subframe (cohort-A body u16@+26) against co-emitted debug prints: "
        "(0x10,2) 'WB meas req ... to run at %d' = sfn*10+sf on 25,167 / "
        "26,426 LM960 records and 37,362 / 37,362 EM7511 prints; (0x03,2) "
        "'Nbr srch Req ... act time SFN %d subfn %d' 1,232 / 1,232; (0x02,3) "
        "'PDCCH RNTI CHANGE REQ' SFN and subfn 1,414 / 1,580; (0x1D,0x1B) "
        "CSF 'tx_time' = sfn*10+sf + 2 on 3,503 / 3,503 EM7511 prints. A "
        "+777 ms control matches 0. Against the co-emitted 0xB116 SFN: "
        "31,642 / 31,658 LM960 records within one subframe of a constant "
        "+4/+5 offset, and +2..+5 on EG25-G, MC7411 and MC7455. Message "
        "bodies are not decoded."
    ),
    source_url="",
    fields_identified=13,  # +cohort, +sfn/subframe (v6), +flag18 (v7), +obj_ptr (v9)
    fields_parsed=13,
    issues=(),
    primary_issue=None,
    field_invariants={
        # No "version" enum: data[9] is the MSGR UMID type nibble |
        # instance << 4, not a version, since v10. The parser still
        # refuses an unattested data[9] in code (_COHORT_A_B9 / _B_B9).
        # 0x00 only on cohort "U" (header unset); the parser refuses any
        # other record whose [16] is not 0x7f.
        "sub_record_tag": {"enum": [0x00, 0x7f]},
        "cohort": {"enum": ["A", "B", "C", "P", "U"]},
    },
    # v10: the record has no version byte. It is
    # [u24 QTimer][pad][MSGR message] (firmware xref of the writer), byte 0
    # is the QTimer LSB and data[9] is the UMID type nibble | instance << 4,
    # which changes record to record inside one capture. Declaring u8@9 made
    # the F3 sweep mint message types as versions.
    version_less=True,
)
def parse_0xb110(log_time: int, data: bytes) -> Diag0xB110 | None:
    if len(data) < 24:
        return None
    # Byte 0 is the QTimer LSB, not a version byte. seq_id is read first,
    # so byte-0 access precedes the structural checks below.
    seq_id = unpack_from('<Q', data, 0)[0]

    # The pointer form carries no MSGR header, so it is recognised before
    # the data[9] / [15:20] gates that would refuse it.
    if _is_pointer_struct(data):
        return Diag0xB110(
            log_time=log_time,
            seq_id=seq_id,
            sub_id=None,
            version=None,
            flag_a=None,
            field_b=None,
            sub_record_tag=None,
            field_c=None,
            body_size=len(data) - 12,
            payload_size=len(data),
            cohort="P",
            obj_ptr=unpack_from('<I', data, 8)[0],
        )

    # A header the firmware never finished: read the bytes as they stand.
    # Checked before the [16] = 0x7f gate, which would refuse it.
    if _is_unset_header(data):
        return Diag0xB110(
            log_time=log_time,
            seq_id=seq_id,
            sub_id=data[8],
            version=data[9],
            flag_a=data[10],
            field_b=unpack_from('<H', data, 12)[0],
            sub_record_tag=data[16],
            field_c=unpack_from('<I', data, 20)[0],
            body_size=len(data) - 24,
            payload_size=len(data),
            cohort="U",
        )

    # data[9] (UMID type nibble | instance << 4) must be an attested value.
    if data[9] not in _COHORT_A_B9 | _COHORT_B_B9:
        return None

    # Constants the MSGR header initialiser writes; they hold across cohorts
    # A, B and C over 1,046,987 records from 16 chipset families. data[11] is
    # not one of them: A and B carry 0x04 there, C carries 0x1f.
    if data[15] != 0x00:
        return None
    if data[16] != 0x7f:
        return None
    # [18] sits inside this magic but is a flag on two cohort-B event types;
    # it is checked after the cohort is known, below.
    if data[17] != 0x00 or data[19] != 0x00:
        return None

    # Header family. Each family shares the [15:20] constants above and
    # differs at bytes 9, 11, 13 and 14.
    b9, b11, b13, b14 = data[9], data[11], data[13], data[14]
    if (b11 == 0x04 and b9 in _COHORT_A_B9 and b13 in _COHORT_A_SENDER_TECH
            and b14 == 0x00):
        cohort = "A"
    elif b11 == 0x04 and b9 in _COHORT_B_B9 and b13 in (0x00, 0x04) and b14 == 0x01:
        cohort = "B"
    elif b11 == 0x1f and b9 == 0x02 and b13 == 0x1f and b14 == 0x00:
        # Cohort C, one MDM9250 build. The 0x1f pair at bytes 11 and
        # 13 is the fingerprint; byte-identical on two units.
        cohort = "C"
    else:
        return None

    sub_id = data[8]
    version = b9
    # Byte [18]: 0 on every event type except cohort-B sub_id 0x31 (0 or 1 at
    # the same 40 B size, 3,102 / 627 records), 0x35 (always 1, 763 records)
    # and 0x33 (1 on its 64 B data[9] = 1 form). Any other non-zero [18] is
    # unattested and rejected loudly.
    flag18 = data[18]
    if flag18 != 0x00 and not (cohort == "B" and sub_id in _FLAG18_SUB_IDS
                               and flag18 == 0x01):
        return None
    # Body u16@+26 = (SFN<<4)|subframe on the cohort-A message types in
    # _SFN_EVENT_TYPES (see the module docstring for the evidence).
    sfn = subframe = None
    if cohort == "A" and len(data) >= 28 and (data[8], data[12]) in _SFN_EVENT_TYPES:
        raw = unpack_from('<H', data, 26)[0]
        if raw and raw < 0x4000 and (raw & 0xF) <= 9:
            sfn, subframe = raw >> 4, raw & 0xF
    flag_a = data[10]
    field_b = unpack_from('<H', data, 12)[0]
    sub_record_tag = data[16]
    field_c = unpack_from('<I', data, 20)[0]
    return Diag0xB110(
        log_time=log_time,
        seq_id=seq_id,
        sub_id=sub_id,
        version=version,
        flag_a=flag_a,
        field_b=field_b,
        sub_record_tag=sub_record_tag,
        field_c=field_c,
        body_size=len(data) - 24,
        payload_size=len(data),
        cohort=cohort,
        sfn=sfn,
        subframe=subframe,
        flag18=flag18,
    )
