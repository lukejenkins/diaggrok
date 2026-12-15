"""Zero-PII leak scanner for public diaggrok artifacts (Chunk 5, D11).

The single source of truth for "what counts as a PII leak" in a published
carve. Extends the historical proof-clean token set (capture paths, session
stamps, IMEI) to the four classes found leaking through the shipped proof
tree: cell-dumps/home paths, firmware SHA-256, and geographic coordinates.

Cell identity (cell-ID/ECI/TAC) and *decimal* geographic coordinates are
deliberately NOT free-text-matched here — both are indistinguishable from
legitimate values by pattern alone. A fabricated synthetic cell-ID looks
identical to a real one, and a bare decimal like ``0.514444`` (1 knot in m/s)
or a GNSS C/N0 ratio is indistinguishable from a latitude. So these two
classes are handled STRUCTURALLY on the proof tree (scrub by field-key:
``latitude``/``longitude``, ``serving_cellid``/``eci``/``tac``) and, for the
public corpus, by the risk-tier policy (tier-1 codes ship synthetic values).
Only the *unambiguous* NMEA coordinate form (a direction letter is present)
is free-text-matched here. See the spec's Risk-tier section and Task 3.

One carve-out (cell identity): cell identity is still never matched *bare*, but its
**labeled prose forms** are (``TAC=…``, ``nci=0x…``, a Home-eNB site name, an
EARFCN written next to a PCI). F3-grounding docstrings quote the firmware's own
labels, which is exactly how the maintainer's TACs, NCIs and CBRS cell names
reached the public tree while the structural scrub stayed green. Report-only,
like the subscriber shapes. Altitude has no label-anchored shape and is not
matched; fixtures carry synthetic altitudes by convention.
"""
import re

#: The synthetic IMEIs fixtures standardise on. ``123456789012345`` is
#: not Luhn-valid so it would pass the checksum anyway; ``000000000000000`` IS
#: Luhn-valid, so for that one this allowlist is genuinely load-bearing.
#:
#: ``123456789012347`` is the first one's **Luhn-valid twin** (same 14 digits,
#: correct check digit) — what a fixture reaches for when the code under test
#: validates the IMEI, so the canonical placeholder cannot be used.
IMEI_PLACEHOLDERS = frozenset({"123456789012345", "123456789012347",
                               "000000000000000"})

# A placeholder is synthetic by definition, so the LABELED rule must skip it
# too: ``LEAK_RES`` is the redacting set, and before this the carve
# rewrote ``imei 123456789012345`` in a fixture to ``<redacted-pii>``,
# changing the value the test expected. ``(?!\d)`` keeps a longer run that
# merely starts with a placeholder's digits in scope.
_IMEI_PLACEHOLDER_LOOKAHEAD = (
    "(?!(?:" + "|".join(sorted(IMEI_PLACEHOLDERS)) + r")(?!\d))")


LEAK_RES: list[re.Pattern] = [
    # capture / dump / home filesystem paths
    re.compile(r"~?/?(?:Users/[\w.-]+/)?cell-captures/[\w./-]+"),
    re.compile(r"~?/?(?:Users/[\w.-]+/)?cell-dumps/[\w./-]+"),
    re.compile(r"/(?:root|home/[\w.-]+|Users/[\w.-]+)/[\w./-]+"),
    # firmware SHA-256: a STANDALONE ``sha256`` marker word immediately
    # followed by a hex run. Marker-anchored on purpose — a bare 64-hex run
    # over-blocked legit constants (e.g. the baseline public-key hash in
    # diag_0x1d15.py's _PUBKEY_SHA256), and a bare ``sha256\b`` matched inside
    # identifiers like ``_PUBKEY_SHA256`` (word-char before). The ``(?<![\w])``
    # / ``(?![\w])`` boundaries require ``sha256`` to be its own word, so a
    # firmware-provenance SHA is still caught while code identifiers are not.
    re.compile(r"(?<![\w])sha256(?![\w])[\s:=]*[0-9a-f]{6,}", re.I),
    # geographic coordinates: ONLY the unambiguous direction-letter form (the
    # trailing N/S/E/W disambiguates it from an ordinary decimal). Real
    # sentences comma-separate the hemisphere (``4045.648,N``), so allow an
    # optional comma/whitespace.
    # Bare decimal lat/long is handled structurally by field-key in the proof-tree
    # scrub (Task 3) — a free-text \d+.\d{4,} regex false-positives on GNSS
    # constants/measurements like 0.514444 (knots->m/s) and C/N0 ratios.
    #
    # The integer part is ``\d{1,5}``, not the NMEA ``ddmm`` width ``\d{3,5}``:
    # latitude is bounded at ±90°, so a decimal-degree latitude has only 1-2
    # integer digits, and the narrower width could never match one. The
    # direction letter is what makes this rule safe to auto-redact at all.
    #
    # The case-insensitive form is split in two. Case-insensitively, ``[NSEW]``
    # also matches the SI **second** suffix and the scientific-notation ``e``:
    # ``0.000 s``, ``65.536 s``, ``1.205e-7`` would all read as hemispheres.
    #
    # The discriminator is **spacing, not case** — which matters, because
    # lowercase NMEA is a real, separately-tested finding (``4045.648n``), not a
    # speculative allowance, so dropping ``re.I`` outright would discard a known
    # leak class. Every lowercase unit or exponent match has **whitespace**
    # before the letter or is an exponent continuation; the real NMEA forms are
    # letter-ADJACENT
    # (``4045.648n``, ``4045.648,n``). So:
    #   - whitespace allowed  -> hemisphere must be UPPERCASE
    #   - lowercase allowed   -> letter must be adjacent (optional comma, no space)
    # The ``(?![+-]?\d)`` tail on both kills the exponent form (``1.205e-7``,
    # ``1.205E-7``), which is the one adjacent-lowercase false positive.
    re.compile(r"\b\d{1,5}\.\d{3,}\s*,?\s*[NSEW]\b(?![+-]?\d)"),
    re.compile(r"\b\d{1,5}\.\d{3,},?[nsew]\b(?![+-]?\d)"),
    # session stamps + IMEI (retained from proof_leak_tokens). Only the LABELED
    # IMEI form is matched — a bare ``\d{15}`` over-blocked any 15-digit literal
    # (e.g. ``earfcn=123456789012345``); a real IMEI leak carries its label.
    # (The *unlabeled* Luhn-valid IMEI is handled report-only below — see
    # ``_unlabeled_imeis`` — because a bare digit run is also a legal integer
    # literal and MUST NOT be rewritten by the carve redactor.)
    re.compile(r"\b\d{8}T\d{6}Z-[\w.-]+"),
    re.compile(r"\bIMEI(?:SV)?\b[:\s=-]*" + _IMEI_PLACEHOLDER_LOOKAHEAD
               + r"\d{14,16}", re.I),
    # capture-artifact PATH FRAGMENTS. The rules above anchor on *absolute*
    # roots (``/root``/``cell-captures``/…); a bare RELATIVE capture path, e.g.
    # ``wardriving/<date>_<modem>_<carrier>/capture.dlf.zst``, needs its own
    # rule. These fragments leak survey/session stamps, carrier
    # names, firmware strings, and any IMEI riding inside a capture filename. Two
    # forms, both requiring a ``/`` (a real path, never a bare ``.dlf`` format
    # mention) or a distinctive corpus-dir marker, so a legit identifier/literal
    # can never match:
    #   (a) any path component ending in a capture-artifact extension
    re.compile(r"[\w.-]+/[\w./-]*\."
               r"(?:normalized\.)?(?:dlf|hdlc|qmdl2?|isf|bin)"
               r"(?:\.zst|\.gz|\.xz)?", re.I),
    #   (b) a known private corpus session directory + anything under it
    re.compile(r"\b(?:wardriving|surveys|edge_cases|gnss_comparison)"
               r"[\w-]*/[\w./-]+", re.I),
]


# ── Internal workflow-provenance refs — CARVE-BOUNDARY, not leak_tokens ──────
# Validation-command slugs (``/5gov*``) and ``session <hex>`` lab refs are
# stripped from a public carve but are deliberately NOT a ``leak_tokens`` /
# ``LEAK_RES`` class: private ground-truth proof records legitimately keep them
# as the provenance audit trail, and treating them as PII would force-scrub
# that trail. They live here as a shared pattern set that the carve redactor
# and the publish gate both import, applied only at the public-carve boundary.
# ``session`` requires a following 4+ hex run so the plain English word
# (``RRC session``, ``session establishment cause``) never trips.
SESSION_REF_RES: list[re.Pattern] = [
    re.compile(r"/5go\w*"),
    # Canonical 4+-hex session IDs, incl. all-letter-hex (``session beef``). The
    # trailing ``\b`` is what spares legit prose: ``session cadence`` matches the
    # hex run ``cade`` but the following ``nce`` (word chars) denies the ``\b``,
    # so no match.
    # ``re.I`` because a sentence-initial ``Session 5a3c`` is the most common
    # way the ref is written in prose.
    re.compile(r"\bsession\s+[0-9a-f]{4,}\b", re.I),
    # Compound run-tags — ``session b113xsrc`` — where a non-hex
    # suffix (``xsrc``) denies the ``\b`` on the rule above and the tag slips by.
    # Match the hex core + alphanumeric suffix, but ONLY when the tag contains a
    # digit (the ``(?=[0-9a-z]*\d)`` lookahead). That gate is what keeps
    # ``session cadence`` (all-letter, no digit) from tripping, while all-letter-
    # hex IDs like ``session beef`` stay covered by the boundary rule above.
    re.compile(r"\bsession\s+(?=[0-9a-z]*\d)[0-9a-f]{4,}[0-9a-z]*\b"),
    # ``session``-prefixed capture timestamps — a bare
    # ``YYYYMMDDTHHMMSSZ`` with no trailing ``-``, so LEAK_RES's capture-stamp
    # rule (``\d{8}T\d{6}Z-[\w.-]+``, which requires the ``-``) also misses it.
    re.compile(r"\bsession\s+\d{8}T\d{6}Z\b"),
]


def session_refs(text: str) -> list[str]:
    """Internal workflow-provenance refs (``/5gov*`` slugs, ``session <hex>``)
    present in ``text`` — deduped, order-preserving. Used by the carve redactor
    and publish gate to keep these out of PUBLIC artifacts. Deliberately NOT part
    of ``leak_tokens`` (see the SESSION_REF_RES rationale above)."""
    out: list[str] = []
    for rx in SESSION_REF_RES:
        for m in rx.findall(text):
            if m not in out:
                out.append(m)
    return out


def _luhn_ok(digits: str) -> bool:
    """True if ``digits`` (a run of decimal chars) satisfies the Luhn checksum.
    Every valid IMEI/IMEISV is Luhn-valid; a random 15-digit value (an EARFCN,
    a cell-id, a timestamp) is only ~10% likely to pass by chance, so Luhn is a
    clean discriminator that avoids the ``earfcn=...`` false positive the labeled
    IMEI rule was narrowed to dodge."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# Exactly-15-digit runs (canonical IMEI length), not part of a longer number.
_IMEI15_RE = re.compile(r"(?<!\d)\d{15}(?!\d)")



def _embedded_in_hex_run(text: str, start: int, end: int) -> bool:
    """True if a digit run is a slice of a LONGER hex token (a payload blob).

    This is the main false-positive class for the IMEI rule: a test vector such
    as ``...8ea607000101040100ff...`` contains ``607000101040100``, a 15-digit
    run that is **also Luhn-valid**, and parser tests are full of wire-format
    hex.

    ``_IMEI15_RE``'s ``(?<!\\d)(?!\\d)`` boundaries only exclude adjacent
    *decimal* digits; the neighbours here are ``a`` and ``f``. An IMEI is
    exactly 15 digits and is never a substring of a longer hex token, so
    expanding over ``[0-9a-fA-F]`` and requiring the expansion to be the match
    itself is exact — no length heuristic, no tuning knob.
    """
    s, e = start, end
    while s > 0 and text[s - 1] in "0123456789abcdefABCDEF":
        s -= 1
    while e < len(text) and text[e] in "0123456789abcdefABCDEF":
        e += 1
    return (s, e) != (start, end)


def _unlabeled_imeis(text: str) -> list[str]:
    """Unlabeled but Luhn-valid 15-digit runs — a bare IMEI with no ``IMEI:``
    label (e.g. embedded in a capture filename). REPORT-ONLY: surfaced by
    ``leak_tokens`` so the fail-closed gate refuses, but deliberately NOT in
    ``LEAK_RES`` — the carve redactor rewrites ``LEAK_RES`` hits in place, and a
    bare digit run is a legal integer literal that must not be corrupted into a
    ``<redacted-pii>`` marker. So this class fails the gate for a human to
    resolve rather than being silently auto-rewritten. Two filters keep it
    quiet on non-identifiers: the placeholder allowlist and the hex-run guard."""
    return [m.group() for m in _IMEI15_RE.finditer(text)
            if _luhn_ok(m.group())
            and m.group() not in IMEI_PLACEHOLDERS
            and not _embedded_in_hex_run(text, m.start(), m.end())]


# ── Subscriber identifiers — shapes shared with other carve gates ────────────
# One definition, imported by every gate that needs them, so the scanners
# cannot drift in which classes they know about.
#
# They are REPORT-ONLY for the same reason ``_unlabeled_imeis`` is: each is a
# bare digit run, and a bare digit run is a legal integer literal. Putting them
# in ``LEAK_RES`` would let the carve redactor rewrite source in place.

#: ITU: ``89`` + issuer/account digits. 19-20 total is the shipped range.
_ICCID_RE = re.compile(r"(?<!\d)89\d{17,18}(?!\d)")
#: North-American MCCs (310-316).
_IMSI_RE = re.compile(r"(?<!\d)31[0-6]\d{12}(?!\d)")
#: E.164 restricted to the NANP form with an explicit ``+``. A bare 10-digit run
#: is indistinguishable from an EARFCN/cell-id and would be pure noise.
_E164_RE = re.compile(r"(?<![\w+])\+1[2-9]\d{2}[2-9]\d{6}(?!\d)")

#: ``(rule, regex, why)`` — iterated by this module and by other gates, so
#: they cannot drift in *which* classes they know about.
SUBSCRIBER_RULES = (
    ("iccid", _ICCID_RE, "ITU ICCID shape (89 + 17-18 digits)"),
    ("imsi", _IMSI_RE, "IMSI shape with a North-American MCC (310-316)"),
    ("phone", _E164_RE, "E.164 NANP subscriber number"),
)


# ── Inline credential shape ───────────────────────────────────────────────────
# A credential printed next to its label, as device logs do: a hotspot's
# connection manager writes ``Password: <ddns-password> Hostname: …`` to its
# debug-message stream. A password the user typed into the device is known to
# no exact-value rule, so only the label can catch it.
#
# The value must mix letters and digits. That drops the code shapes that make a
# bare ``password:`` label noisy (``password: &str``, ``password =
# encoded_password``, ``pass: check``) and keeps the usual password shape. An
# all-letter password is missed: this rule narrows the gap, it does not close it.
# Report-only, like the subscriber shapes: the gate refuses, a human scrubs.
_CREDENTIAL_RE = re.compile(
    r"(?i)\b(?:password|passwd|passphrase|pwd|psk|wpa_?key)\b\s*[:=]\s*"
    r"[\"']?(?=[^\s\"',;)]*[A-Za-z])(?=[^\s\"',;)]*\d)(?![%{<$(\[&])"
    r"([^\s\"',;)]{4,})")

#: ``(rule, regex, why)``; the secret is group 1. Iterated by the other gates.
CREDENTIAL_RULES = (
    ("inline-credential", _CREDENTIAL_RE,
     "a value printed after a password/PSK label (e.g. a device log line)"),
)


def credential_tokens(text: str) -> list[str]:
    """Inline credential values in ``text``, deduped and order-preserving."""
    out: list[str] = []
    for _rule, rx, _why in CREDENTIAL_RULES:
        for m in rx.finditer(text):
            if m.group(1) not in out:
                out.append(m.group(1))
    return out


# ── Cell identity in prose ───────────────────────────────────────────────────────────
# A cell identity names where the modem was. A 36-bit NCI with its PLMN is one
# gNB sector; a TAC is a paging area; a Home-eNB name is a CBRS site code; an
# EARFCN by itself is a frequency, but written next to a PCI it is one cell.
# None of these is separable from a legitimate integer by shape alone, which is
# why the bare forms stay out (see the module docstring). What IS separable is
# the LABEL the firmware prints beside the value and the grounding prose copies:
# ``TAC=<digits>``, ``nci=0x<hex>``, ``earfcn <n> pci <n>``. Report-only, like
# the subscriber shapes: the gate refuses, a human replaces the value with a
# placeholder (``<tac>``, ``<nci>``, ``<pci>``, ``<henb-name>``). A hex PCI
# (``pci=0x64``) is deliberately not a pair hit: that is the fixture convention
# for a synthetic cell in a test.
_CELL_ID_LABEL_RE = re.compile(
    # ``Cell ID`` with a space is how Sierra ``!GSTATUS`` / ``!NRINFO`` print it.
    # Only ``cell id``: ``cell identity`` with a space is prose
    # (``cell identity 0xB0C0`` names a log code). A ``phys``/``physical``
    # prefix makes it a PCI, which the pair rules below own (an NR PCI of
    # 1000-1007 is four digits).
    r"(?i)(?<!phy )(?<!phys )(?<!physical )"
    r"\b(?:tac|lac|nci|eci|ecgi|ncgi|cgi|cell_?id(?:entity)?|cellid|cell id|"
    r"serving_cell_?id|global_cell_?id|henb[_ ]?name)(?:_[a-z0-9]+)?"
    # The label ends at a word end, so the suffix cannot stop inside a word and
    # hand the rest to the value: ``tac_off96`` is a field name, not
    # ``tac_o`` + ``ff96`` (a lower-case hex value made that reachable).
    r"(?![a-z0-9])"
    # ``Cell ID (cell 1): <hex>`` — a short qualifier between label and value.
    r"(?:\s*\([^()\n]{1,16}\))?"
    # ``TAC=<digits>``, ``TAC: <HEX>`` (bare hex as the firmware prints it),
    # ``TAC 0x<hex>`` (prose, no separator). The all-F word is the firmware's
    # "no cell" sentinel, not an identity, and so is all-zero (``TAC: 0000``,
    # ``Cell ID: 00000000``); FFFE is the 3GPP "TAC deleted" value
    # (TS 31.102 EF_EPSLOCI), reserved, so it never names a real paging area.
    r"\s*[:=]?\s*(?!(?:0x)?(?:f+|0+)\b)(?!(?:0x)?fffe\b)"
    # Bare hex in either case (several Sierra firmwares print lower
    # case). The lower-case form needs a digit, so an English word (``face``,
    # ``added``) is not a value; an all-digit run is taken by ``\d{4,}`` first.
    # Up to 9 hex digits: a 36-bit NR NCI prints as 9.
    r"(0x[0-9a-f]{3,}|\d{4,}|(?-i:[0-9A-F]{4,9})"
    r"|(?-i:(?=[0-9a-f]{0,8}[0-9])[0-9a-f]{4,9}))\b")
_HENB_NAME_RE = re.compile(
    r"(?i)\b([a-z]{2,4}-(?:\d{1,4}-)?(?:outdoor-|indoor-)?cbs\d{1,2}(?:-[a-z])?)\b")
# LTE ``EARFCN … PCI`` and NR ``NR-ARFCN … NRPCI`` alike (an NR PCI runs to
# 1007, an NR-ARFCN to 7 digits), the AT prose form ``AT!NRPCI?=<n>``, and the
# firmware's own print spellings: ``Physical CellId:<n> … DL Freq:<n>``,
# ``Pcid =<n>``, ``Physical Cell ID <n>``.
_PCI_LABEL = r"(?:(?:NR)?PCI\??|PCID|phys(?:ical)?[ _]?cell[ _]?id)"
_FREQ_LABEL = r"(?:(?:E|NR[-_ ]?)?ARFCN|DL[ _]?Freq)"
_EARFCN_PCI_RE = re.compile(
    r"(?i)\b(" + _FREQ_LABEL + r"\s*[:=]?\s*\d{3,7}\b[^\n]{0,30}?"
    r"\b" + _PCI_LABEL + r"\s*[:=]?\s*\d{1,4})\b")
_PCI_EARFCN_RE = re.compile(
    r"(?i)\b(" + _PCI_LABEL + r"\s*[:=]?\s*\d{1,4}\b[^\n]{0,30}?"
    r"\b" + _FREQ_LABEL + r"\s*[:=]?\s*\d{3,7})\b")

# A BARE ``(earfcn, pci)`` tuple, as the F3 format ``"Serv cell (%d,%d)"``
# prints it and as it gets copied into grounding prose with no label.
# A bare tuple alone is usually an offset, a size or a version pair, so it
# counts only with a cell word within 40 characters on the same line. EARFCN /
# NR-ARFCN: 3-7 digits; PCI: 0..1007 (NR's range). Both orders, since some
# grounding prose writes ``(pci, earfcn)``.
_CELL_WORD = r"(?:\bcells?\b|NEW_CELL_IND|\bMIB\b|\bserving\b|\bcamped\b|\bneighbou?rs?\b)"
_PCI_NUM = r"(?:100[0-7]|[1-9]\d{0,2}|0)"
# ``range=(0,503)`` is the PCI range, not a cell: no tuple straight after "range".
_BARE_PAIR = (r"(?<!range=)(?<!range )(?<!range: )"
              r"(\(\s*(?:\d{3,7}\s*,\s*" + _PCI_NUM + r"|" + _PCI_NUM
              + r"\s*,\s*\d{3,7})\s*\))(?![\d.])")
_CTX_BEFORE_PAIR_RE = re.compile(r"(?i)" + _CELL_WORD + r"[^\n]{0,40}?" + _BARE_PAIR)
_PAIR_BEFORE_CTX_RE = re.compile(r"(?i)" + _BARE_PAIR + r"[^\n]{0,40}?" + _CELL_WORD)

#: ``(rule, regex, why)``; the identity (or the pair text) is group 1.
CELL_IDENTITY_RULES = (
    ("labeled-cell-identity", _CELL_ID_LABEL_RE,
     "a TAC/LAC/NCI/ECI/cell-id value printed after its label"),
    ("henb-name", _HENB_NAME_RE,
     "a broadcast Home-eNB (CBRS small-cell) site name"),
    ("earfcn-pci-pair", _EARFCN_PCI_RE,
     "an EARFCN written next to a PCI (one cell)"),
    ("earfcn-pci-pair", _PCI_EARFCN_RE,
     "a PCI written next to an EARFCN (one cell)"),
    ("earfcn-pci-tuple", _CTX_BEFORE_PAIR_RE,
     "a bare (EARFCN, PCI) tuple beside a cell word (one cell)"),
    ("earfcn-pci-tuple", _PAIR_BEFORE_CTX_RE,
     "a bare (EARFCN, PCI) tuple beside a cell word (one cell)"),
)


def cell_identity_tokens(text: str) -> list[str]:
    """Labeled cell identities / HeNB names / EARFCN+PCI pairs in ``text`` —
    deduped, order-preserving. Report-only; folded into ``leak_tokens``."""
    out: list[str] = []
    for _rule, rx, _why in CELL_IDENTITY_RULES:
        for m in rx.finditer(text):
            if m.group(1) not in out:
                out.append(m.group(1))
    return out


def subscriber_tokens(text: str) -> list[str]:
    """ICCID / IMSI / E.164 tokens in ``text`` — deduped, order-preserving.
    Report-only (see the note above); folded into ``leak_tokens``."""
    out: list[str] = []
    for _rule, rx, _why in SUBSCRIBER_RULES:
        for m in rx.finditer(text):
            if m.group() not in out:
                out.append(m.group())
    return out


# ── High-precision coordinate shape ───────────────────────────────────────────
# Only the SHAPE rule lives here. A value denylist of known positions must not:
# this module ships with the library, so any value written here would be
# published by the leak detector itself.

#: A decimal in plausible degree range. On its own this is unusable — see the
#: two structural filters below, which are what make it precise.
_DECIMAL_RE = re.compile(r"(?<![\w.])(-?\d{1,3}\.\d{4,})(?![\w.])")

_PI = 3.141592653589793


def _is_dyadic(literal: str) -> bool:
    """True if the decimal literal is exactly ``k / 2**n``.

    This is what makes a coordinate rule usable in a DIAG tree at all. Every
    RSRP/RSRQ/RSSI value a fixed-point DIAG field produces is a dyadic rational
    by construction of the encoding (``-115.515625`` = -115 - 33/64), and those
    values sit squarely inside longitude range. In a typical tree about four
    fifths of the in-range decimals are dyadic, so one predicate removes most of
    the noise structurally rather than by threshold-tuning. A GPS double is
    dyadic only by accident.
    """
    from fractions import Fraction
    denom = Fraction(literal).denominator
    return denom & (denom - 1) == 0


def _is_round_radian(value: float) -> bool:
    """True if the value is a round radian count converted to degrees.

    The second false-positive family: synthetic GNSS fixtures are built
    as ``rad * 180 / PI`` from round radian values, so ``28.64788975654116``
    (0.5 rad) and ``-57.29577951308232`` (1 rad) are full-precision non-dyadic
    decimals in degree range — and entirely synthetic. Recognising the
    *construction* keeps a tree's own synthetic-coordinate idiom out of the
    report without allowlisting any file or any literal.
    """
    rad = value * _PI / 180.0
    return abs(rad - round(rad, 4)) < 1e-9


def high_precision_coordinates(text: str) -> list[str]:
    """Decimal literals with the shape of a real GPS double — deduped.

    In degree range, >= 10 fractional digits, non-dyadic, not a round-radian
    conversion, not pi. Report-only: a bare decimal is a legal float literal and
    must never be auto-rewritten by the carve redactor.
    """
    out: list[str] = []
    for m in _DECIMAL_RE.finditer(text):
        literal = m.group(1)
        if len(literal.split(".")[1]) < 10:
            continue
        value = float(literal)
        if not (-180.0 <= value <= 180.0):
            continue
        # π is compared with a TOLERANCE, not ``==``: a hand-typed π literal is
        # often truncated (``3.14159265358979``). Any literal within 1e-9 of π
        # is π.
        if (_is_dyadic(literal) or _is_round_radian(value)
                or abs(abs(value) - _PI) < 1e-9):
            continue
        if literal not in out:
            out.append(literal)
    return out


def leak_tokens(text: str) -> list[str]:
    """All PII leak tokens present in ``text`` (empty list = clean).
    Deduped, order-preserving. Note: this is a SUPERSET of the ``LEAK_RES``
    regex hits — it also reports unlabeled Luhn-valid IMEIs (``_unlabeled_imeis``),
    which are intentionally absent from ``LEAK_RES`` (report-only, never
    redacted — see that helper). The carve gate keys off ``leak_tokens``, so the
    stricter side is the gate, which is the fail-closed-correct direction.

    The report-only set also covers subscriber identifiers and GPS-shaped
    decimals: ICCID, IMSI, E.164, high-precision coordinates, and labeled cell
    identities. All are bare digit runs or free prose, so all stay OUT of
    ``LEAK_RES`` for the ``_unlabeled_imeis`` reason — the gate refuses and a
    human scrubs, rather than the redactor rewriting a legal literal in place."""
    out: list[str] = []
    for rx in LEAK_RES:
        for m in rx.findall(text):
            if m not in out:
                out.append(m)
    for report_only in (_unlabeled_imeis(text), subscriber_tokens(text),
                        high_precision_coordinates(text), credential_tokens(text),
                        cell_identity_tokens(text)):
        for tok in report_only:
            if tok not in out:
                out.append(tok)
    return out
