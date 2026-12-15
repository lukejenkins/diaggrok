"""GNSS search-strategy task-allocation parser (0x148A) — one record per constellation.

Canonical name ``LOG_GNSS_SEARCH_STRATEGY_TASK_ALLOCATION_C``; emitted by the
firmware's ``mc_gnsssearchstrategy.c`` once per constellation per strategy cycle
(4 records / cycle on a GPS+GLO+BDS+GAL engine). Every on-wire version shares ONE
family layout:

    +0        u8   version (format discriminator; size is fixed per version)
    +1..+3    raw  per-cycle counter (increments by 1-3 per cycle; raw)
    +4        raw  0 on 80% of records; takes dozens of values on v0x07/6a/79/7b
    +5        u8   constellation id — 0=GPS 1=GLO 2=BDS 3=GAL
    +6, +7    raw  two small per-constellation counts (raw)
    +8..+103  u64[12] SV-category bitmask block (bit i = PRN i+1, LE u64)
              (v0x00 only: u32[12] at +8..+55 — same slot order, GPS PRN 1..32)
    ...       version-specific task-allocation counters + SrchStrategySelect lists

    Size  Ver   Silicon                                                    grounding
    ────  ────  ─────────────────────────────────────────────────────────  ───────────────────
    114B  0x00  MDM9600-era Pantech UML290 (L0290VWBB12F.248 / B522F.242) F3 plaintext, 5 units
                — GPS-only, u32 mask slots (see the v0x00 section)
    182B  0x02  MDM9600 (Sierra MC7700) — GPS (+GLONASS, 151 recs)          AT!GPSSATINFO elev
    199B  0x03  MDM9615 (Sierra EM7355, SWI9X15C_05.05.58.01)               F3 legacy-QSR 0x92 + plaintext
    258B  0x07  MDM9607 (Quectel EG25-G)                                    F3 plaintext
    288B  0x04  MDM9x35 (Netgear AirCard 791L, NTG9X35C_02.08.59.00)       F3 plaintext + legacy-QSR 0x92
    288B  0x05  MDM9230 (Sierra EM7455/MC7455)                              F3 legacy-QSR 0x92
    329B  0x68  MDM9150 (WNC 81UMV91M21 — incl. the same modem inside the    F3 plaintext, 2 devices
                Kapsch RIS-9260), MDM9250 (Ficosa Carcom-G1),
                MDM9250 (Sierra EM7511/MC7411/EM7565)
    334B  0x6a  SDX20 V2 (Quectel EG18-NA)                                  F3 plaintext
    387B  0x79  SDX55/SDX62 (RM500Q-AE, FN980m, …)                          F3 plaintext
    388B  0x7a  SDX65 (Inseego M3100)                                       in-capture 0x1477
    397B  0x7b  SDX72 (Foxconn T99W640)                                     F3 plaintext
    379B  0x78  SDX24 (Quectel EM160R, 2 firmware builds)                   F3 plaintext, 4 captures
    382B  0x7c  SDX72 (Inseego FX4200, MPSS.DE.7.0, HLA-2.27.1)              0x1477 + F3 t_L5/t_L1Sec

=== MASK WORD ORDER =======================================================
The firmware prints each mask as ``0x%08x 0x%08x`` = (HIGH word, LOW word) —
shown by the BDS/GAL complements (BDS ``t_SvAssignNever 0xffffffff 0xc0000000``
+ ``t_SvUnknown 0x00000000 0x3fffffff`` partition PRN 1..64 only when read hi,lo).
The record stores the mask as a little-endian u64 (low word FIRST). Searching
for ``hi@o, lo@o+4`` — the print order — matches GPS/GLO masks (high word 0)
4 bytes EARLY, giving ``(lo << 32) | junk`` at +52/+84/+92/+168/+176/+192/+216
instead of the true slots 4 bytes later.

=== F3 / ORACLE GROUND TRUTH ===============================================
Method: pair each F3 print with the co-temporal (±800k ticks, measured lag 0 ms)
record of ITS OWN constellation (stream-order state machine over
``Strategylist - GNSS : X`` / ``X Task Allocation`` headers; SDX72 prints the
constellation as an arg). Masks: 64-bit (hi,lo) value searched as LE u64;
order-proof when both words ≠ 0. Counters: value tracked across ≥3 distinct
values at 100% hit rate.

Mask block (identical offsets on EVERY version):
    +8   t_SvAssignNever      F3 order-proof: v0x68 (2 devices), v0x79, v0x6a, v0x05
    +16  t_SvNoExist          F3: v0x68, v0x79, v0x6a, v0x05 (GPS: 0x1000 = PRN 13)
    +24  t_SvKnownNotVisible  F3: v0x68, v0x79, v0x6a, v0x05
    +32  t_SvKnownVisible     F3 pair w/ +56 (values coincide on every F3 capture);
                              resolved on v0x7a: +32 ⊋ +56, +56 == 0x1477 tracked set 45/45
    +40  t_SvUnhealthy        F3 v0x05 legacy site 6147 (low word, 2 distinct values)
    +48  raw                  {t_SvUnknown | t_ShallowUnKnown} coincide on v0x68/v0x05;
                              SDX72 "ShallowUnknown Svs" == +48 885/885 + 371/371;
                              v0x78 SEPARATES them: +48 == t_SvUnknown (see below)
    +56  t_Dedicated          == tracked SVs (0x1477, v0x7a, 45/45); see +32
    +64, +72, +80  raw        (Deep / DeepMfs / ShallowKnown candidates; on v0x7a
                              +64 == +80 == +32 minus +56)
    +88  raw                  {t_SvUnknown | t_ShallowUnKnown} (see +48);
                              v0x78: +88 == t_ShallowUnKnown
    +96  t_SvAbove5Degrees    F3: v0x68, v0x79, v0x6a, v0x05; AT elevation on v0x02:
                              0<e<=5 deg SVs in +96 7/152 vs in +32 150/152
Structural invariants — measured on EVERY record of a single corpus walk
(676 captures, 1,053,850 records, all 8 pre-v0x78 versions):
    100% on every version: Above5 ⊆ KnownVisible; KnownNotVisible ⊆ AssignNever
      (GPS lo word); AssignNever ∪ NoExist ∪ KnownVisible ∪ Unknown(+48) = all 32
      GPS PRNs (a cold engine parks PRNs in Unknown); constellation byte ∈ {0..3};
      acq-run DedicatedCount == popcount(t_Dedicated) (v0x05 + v0x68, 376,297 recs).
    93–99.99% (transient mid-update states): Dedicated ⊆ KnownVisible,
      Unknown ∩ KnownVisible = ∅, KnownVisible disjoint from AssignNever/NoExist.
    NoExist vs AssignNever: neither disjoint nor nested on any version (NoExist ⊆
      AssignNever on 0–90% of GPS records per version) — not asserted.

SrchStrategySelect lists: ShouldRunList/RunningList at +172/+180 (v0x68, v0x6a,
v0x79 F3; v0x7a 0x1477 tracked ⊆ both; v0x7b raw) and +208/+216 on v0x05 (F3
legacy sites 1135/1137).

Task-allocation counters (u8 unless noted; per-version table ``_COUNTERS``):
    v0x07  +132 Allocated, +133 u32 Requested, +234 Search      (F3, EG25-G)
           Requested is u32, not u16: 6,919 GAL records (9.9%) carry
           138240 = 0x21C00, which a u16 read truncates to 7168 — same bytes as the
           F3-grounded v0x05 GAL record (``0c 00 1c 02 00``).
    v0x05  +164 Allocated, +165 u32 Requested, +169 Dedicated, +187 Search,
           +195..+199 AcqCount/DedicatedCount/FirstSvCount/TSwCount/SvAssignable (F3)
    v0x68  +132 Total, +137 Dedicated, +150 ShallowUnknown, +230 Search,
           +159..+163 AcqCount/DedicatedCount/FirstSvCount/TSwCount/SvAssignable (F3, 2 devices)
    v0x6a/v0x79/v0x7b  +132 Total/Alloc, +230 Search (+150 ShallowUnknown on 6a/7b) (F3)
    v0x02/v0x7a  +148/+132 Allocated, +153/+137 Dedicated, +171/+230 Search —
           no F3 exists: v0x02 shares v0x05's F3-grounded sub-struct geometry
           (base+0 Allocated, +5 Dedicated, +23 Search); v0x7a shares v0x68's.
The Dedicated byte is always followed by an equal twin (+138 / +170 / +154) —
100% of records on every version; surfaced raw via ``body_raw``.
Allocated == Dedicated + Search is STATE-DEPENDENT, not an identity: corpus
walk 100% on v0x79/7a/7b, 99.99% v0x68, 98.6% v0x07, 95.9% v0x02, 94.2% v0x6a,
67.6% v0x05 (it holds 1504/1504 on the F3-paired EM7455 capture; tracking
states allocate other task classes). On v0x6a the +137 byte is NOT Dedicated
(F3 tied +133/+138 with 3 values), so v0x6a exposes no task_dedicated.

v0x78 (379B, SDX24 Quectel EM160R) — F3-grounded. Four EM160R captures hold
744 v0x78 records with plaintext F3 (2 firmware builds). Burst-exact pairing (each ``Strategylist - GNSS : X`` burst against the
co-temporal record of constellation X, lag p50 ~56k ticks), 744 bursts:
    +8 AssignNever, +32 KnownVisible, +40 Unhealthy, +48 t_SvUnknown,
    +56 Dedicated, +64 t_Deep, +80 t_ShallowKnown, +88 t_ShallowUnKnown,
    +172 ShouldRunList, +180 RunningList — 100% on all 4 captures.
SDX24 is the first chipset whose F3 tells +48 from +88 (they agree on only
41–81% of bursts) and +64 from +80 (49–88%), so v0x78 names them
(``_VERSION_MASKS``). +16 NoExist, +24 KnownNotVisible, +72 DeepMfs and +96
Above5 were all-zero on every burst: the family offsets are consistent with the
F3 but not proven by it, so they keep the family names without new evidence.
Counters, each matched by its own ``X Task Allocation`` prefix (100%, ≥3
distinct values on every capture unless noted): +132 Total, +137 Dedicated (=
+138 twin), +140 Deep (2–3 distinct only), +145 Shallow, +150 ShallowUnknown,
+230 Search; acq run ``AcqCnt/DedCnt/TSwCnt/SvAssignCnt`` at +159/+160/+162/
+163 (Acq and TSw are equal on every record, so +159/+162 follow v0x68's order;
FSvCnt was always 0 and is not exposed).
Two odd-size v0x78 records stay rejected: the 341B one is a splice artifact
(its tail is the F3 string ``PE2ME: AlmNeed … RcvrInUSA 2\0mc_srchstrategy.c``
glued onto a truncated record), and the 365B one comes from one of the same
firmware builds.

v0x7c (382B, SDX72 Inseego FX4200 / RM4210, MPSS.DE.7.0) — a second SDX72
layout, distinct from the T99W640's v0x7b. Grounded on two FX4200
sessions (gnss_xtra 17,720 records / 4,430 cycles, gnss_skycheck 3,272 / 818):
    - same family mask block: +5 constellation is an exact 4-way split, and
      +8 AssignNever / +32 KnownVisible partition the GPS PRNs.
    - +56 t_Dedicated == the co-temporal 0x1477 tracked GPS set on 4,380/4,386
      (xtra) + 817/817 (skycheck) GPS records, over 4 distinct sets (none, PRN 8,
      PRN 9, PRN 8+30). The 6 misses are first-track cycles, where Dedicated
      leads 0x1477 by one record, plus one PRN-30 drop. The FX4200 F3 prints
      ``%u Band5 StrategyList - t_L5`` and ``GPS L1 Sec StrategyList - t_L1Sec``,
      and both equal +56 except in ~10-cycle runs at each acquisition, where
      +56 already holds the SV and t_L5/t_L1Sec are still 0: the L1 dedicated
      track comes first and the L5 / L1-secondary selection follows. So +56
      keeps the family name, not t_L5.
    - the task sub-struct sits 16 bytes lower than v0x68's (base +116):
      +116 Allocated, +121 task Dedicated (== popcount(+56), 20,992/20,992)
      with its +122 twin, +215 Search (== +116 - +121, 20,992/20,992, 7
      distinct values), and acq-run +144 AcqCount == +147 TSwCount (100%) and
      +145 DedicatedCount (== popcount(+56), 100%). +117 (u32, Requested
      geometry on v0x05/v0x07) and the run-list slots stay raw: here the
      tracked SV is NOT inside +180, so the v0x68 run-list names do not
      carry over.
    - the F3 ``GNSS_ME Tasks:100 Alloc: 95`` total does not reproduce from the
      per-constellation +116 values (sum 87; 92 with SBAS 2 + LUCKY 3), so it
      is not used.
    The bench sky held one or two tracked SVs (an L5-only multiband NV
    setting), so the F3 mask sites printed 2 values each. The 0x1477 join and
    the cross-byte identities carry the grounding.
    Corpus walk (probes.diag_148a_family, all 34 FX4200 captures, 72,583
    v0x7c records): parse 100%, 0 invariant violations; 100% on Search ==
    Allocated - Dedicated, the Dedicated twin, DedicatedCount == popcount,
    Dedicated ⊆ KnownVisible, AssignNever / KnownNotVisible disjoint from
    KnownVisible, and the GPS 4-way cover. Above5 ⊆ KnownVisible holds on
    only 92.5%: every exception is a GLONASS record whose extra Above5 slot
    sits in AssignNever ∩ KnownNotVisible (588/588 in the two F3 sessions),
    so on this firmware +96 is horizon geometry that does not drop an
    excluded slot. The subset is not asserted.

v0x00 (114B, Pantech UML290, Verizon LTE, L0290VWBB12F.248 and L0290VWB522F.242)
— F3-grounded on its own plaintext prints. The oldest layout: GPS only (+5 is 0
on every record; the F3 prints ``GLO Search Strategy Disabled`` every cycle),
and the firmware prints every mask as ONE ``0x%08x`` with a ``q_`` (u32) name
instead of the later ``t_`` (u64) pair. So the 12-slot mask block is u32[12]
at +8..+55, in the family's slot order. Six captures, five units, both builds:
1,145 records; the burst is ``mc_gnsssearchstrategy.c:3851 Strategylist - GNSS
: GPS`` then 11 mask prints 3853..3863 and the acq-run print 3866, one burst
per record (233/233, 236/236, 204/204, 133/133, 156/156, 183/183). Each burst
is paired with its nearest record (lag p50 ~100k ticks). Over 1,101 burst
groups:
    +20 KnownVisible / +32 Dedicated  separate on 333 bursts (3 captures with a
                      fix, both builds): +20/+32 333/333, swapped 0
    +28 Unknown / +48 Shallow         separate on the same 333: 333/333,
                      swapped 0. F3 ``ShallowUnknown Svs`` (2492) is +28, not +48.
    +44 ShallowKnown  29 distinct values on the B522F unit, unique offset 204/204
    +24 Unhealthy     always 0x1 (PRN 1), the only slot holding 1
    +8 / +12 / +16 / +36 / +52  AssignNever / NoExist / KnownNotVisible / Deep /
                      Above5: zero on every print and record — consistent with
                      the family slot order, not proven. +40 (DeepMfs slot) raw.
Every grounded slot sits at its family slot index (3, 4, 5, 6, 9, 10), which
supports the order for the zero slots. Whole-corpus identities, 1145/1145:
+28 == ~+20, and +20 == +32 | +44 with +32 & +44 == 0 (KnownVisible =
Dedicated ⊔ ShallowKnown). Shallow ⊆ Unknown holds on only 807/1145: not
asserted.
Task sub-struct: v0x78's per-class {u8 allocated, u32 requested} run, at base
+80 (v0x78: +132). F3 sites 2632 ``Total/Dedicated/Search Tasks``, 2636
``Deep/Shallow/Shallow Unknown``, 2492 ``ShallowUnknown Allocated`` and 941
``Total Shallow Requested`` (printed once per class with requests):
    +80  task_allocated        F3 Total, but 90 on every record: consistent
    +81  task_requested u32    == u16 +86 + u32 +89 + u32 +94 + u32 +99,
                               1145/1145 (the classes' requested sum)
    +85  task_dedicated        1099/1101 (lag-1 587); +86 u16 == +85, 100%
    +88  deep_allocated, +89 u32 deep_requested — zero everywhere: consistent
    +93  shallow_allocated     1100/1101 (lag-1 1004)
    +94  shallow_requested u32 the first 941 print, 313/314 two-print cycles;
                               0 on all 787 one-print cycles
    +98  shallow_unknown_allocated  1100/1101 (2492 and 2636 agree)
    +99  shallow_unknown_requested u32  the last 941 print, 1099/1101 (lag-1 814)
    +103 task_remainder        == Total - Dedicated - Deep - Shallow, 1099/1101
                               F3 groups and 1145/1145 records (+80 == +85 + +88
                               + +93 + +103). It is NOT F3 ``Search Tasks``
                               (834/1101; Search == Total - Dedicated), so the
                               v0x05 ``task_search`` name does not carry over.
F3 acq-run ``DedicatedCount`` (3866) == popcount(+32) on 1100/1101 groups, but
the acq-run values themselves are not in the record (15 distinct AcqModeCount
values match no offset), nor are the SrchStrategySelect lists (832): neither
fits in 114 B. +1..+3 (cycle counter), +6/+7, +78 (0x40) and +79 (0x5a) stay
raw. Oracles: 0x60 events silent (40 IDs incl. GPS PD/LM session events; none
carries an SV list).

v0x03 (199B, MDM9615 Sierra EM7355, SWI9X15C_05.05.58.01) — F3-grounded on its
own legacy-QSR 0x92 prints (hash-only: no qdb or INDEX for this build, but each
frame carries its source line and raw args). Capture
``em7355_..._2026-12-08_gnss_diag.bin`` (142 cycles, GPS+GLO, 283 records). The
burst is v0x04's shape: plaintext ``mc_gnsssearchstrategy.c:4919 Strategylist -
GNSS : X``, then 11 mask prints at lines 4921..4941 (step 2, ``(hi, lo)``) and an
acq-run print at 4944. Pairing is by wire order (the extract's order: a plaintext
0x79 timestamp runs ~3 ticks behind the 0x92 frames beside it, so a ts sort files
the GLO 4921 under the GPS header). Each record goes with the last burst of its
own constellation. Every mask print hits its slot 283/283:
    +8 AssignNever    4921 (idx 0, as AC791L 5437), order-proof: GPS
                      0xffffffe0_00000000, GLO 0xffffffff_ffffc000; no other slot
    +40 Unhealthy     4925 (idx 2, as v0x05 6147 = 6143+4): GPS 0x1, GLO 0x8;
                      no other slot
    +48 / +88         4931 / 4935 (idx 5 / 7, as AC791L 5447 / 5451); they
                      coincide, 4 values
    +32 / +56         4927 / 4939; they coincide (GLO 0x0 / 0x4 / 0x6). +56
                      popcount == acq-run DedicatedCount (4944 a1) on 141/141 GLO
                      records, and the set is plaintext GLO tracking-job SVs 2+3
    +16/+24/+64/+72   zero prints: consistent, not proven
Counters (per-cycle prints; 100% at lag 0, 62–94% at lag ±1):
    +164 Allocated     2479.a1 / 3313.a0 (GPS 63..67), 2483.a1 / 3336.a0 (GLO 13..17)
    +165 u32 Requested 2479.a0 (GPS, 7 values, 141/142), 2483.a0 (GLO, 10 values)
    +169 Dedicated     3313.a1 / 3336.a1 (+170 twin)
    +187 Search        3313.a2 / 3336.a2
    +182 / +183 u32    the second (Allocated, Requested) snapshot, == the
                       ``[cid, requested, 0]`` print 1054 (v0x04's 1232); left raw
The single GPS miss on each counter is one mid-update cycle. The acq-run values
(GPS 37/0/0/37/37/0) are NOT in the record (bytes +188..+198 stay zero), and
neither v0x04 run-list slot (+208/+216) fits in 199 B: the SrchStrategySelect
prints 913/915 match no slot. +104..+127 hold stale scratch (``0x00dead00``,
the SBAS activelist ``0x06a3d1``) and stay raw. No fix (BLIND_SEARCH, no sky).

v0x04 (288B, MDM9x35 Netgear AirCard 791L, NTG9X35C_02.08.59.00) — F3-grounded.
Same size as v0x05, and the same geometry, measured on v0x04's own records (not
transferred). Two sessions with F3 (diag_capture 756 cycles, seg2b 187 cycles,
GPS+GLO only: 2 records per cycle). Each ``Strategylist - GNSS : X`` (plaintext,
site 5435) is followed by 11 legacy-QSR mask prints (sites 5437..5457, (hi, lo)
words), the acq-run print 5460, the select line 7031 and the SrchStrategySelect
prints 1082/1084; both records follow the GLO burst. Ordinal pairing (k-th X
burst with the k-th record of constellation X; counts equal on both sessions):
    +8 AssignNever        site 5437 order-proof: GPS 0xffffffe0_00000000 and GLO
                          0xffffffff_ffffc000 at +8 on 943/943 each
    +48 / +88             sites 5447 / 5451 (Unknown | ShallowUnknown coincide)
    +208 / +216           sites 1082 / 1084 ShouldRunList / RunningList (v0x05 slots)
    +195 / +198 / +199    site 5460 AcqCount / TSwCount / SvAssignable (37 GPS, 14 GLO)
    +164 Allocated, +165 u32 Requested, +169 Dedicated (+170 twin), +187 Search:
        the per-cycle task-allocation prints (3626/3649 [alloc, ded, search],
        2733/2737 [requested, alloc, search]) hit these slots on 943/943 per
        constellation at lag 0 and fall to 91–97% at lag ±1, because Requested
        (8560/9584 GPS) and Search vary.
    +182 / +183 u32       a second (Allocated, Requested) snapshot that equals the
                          earlier site-1232 print on 943/943 (it differs from
                          +164/+165 on ~3% of cycles); left raw.
The session had no fix (BLIND_SEARCH, 0 tracked SVs), so the mask slots other
than +8/+48/+88 were zero on every burst: the family offsets are consistent
with the F3 but not proven by it. +266 (≈ Allocated, drifts independently)
stays raw.

Size-invariance ≠ format-invariance: each version's size is fixed across the
current corpus, but a future firmware may ship a new layout in the same length
under a new version byte — ``field_invariants`` pins the version enum.

Log name: LOG_GNSS_SEARCH_STRATEGY_TASK_ALLOCATION_C
"""
from __future__ import annotations

from dataclasses import dataclass, field
from struct import unpack_from
from typing import Any

from diaggrok.registry import register

LOG_GNSS_SEARCH_STRATEGY = 0x148A

# version -> fixed payload size (every record of that version in the corpus).
_PROFILES: dict[int, int] = {
    0x00: 114,   # Pantech UML290 (MDM9600 era), GPS-only, u32 mask slots, F3-grounded
    0x02: 182,   # MDM9600 (MC7700)
    0x03: 199,   # MDM9615 (Sierra EM7355), F3-grounded (v0x04 sub-struct, no acq run)
    0x04: 288,   # MDM9x35 (Netgear AC791L), F3-grounded (v0x05 geometry)
    0x05: 288,   # MDM9230 (EM7455/MC7455)
    0x07: 258,   # MDM9607 (EG25-G)
    0x68: 329,   # MDM9150 / MDM9250 / MDM9650
    0x6a: 334,   # SDX20 V2 (EG18-NA)
    0x79: 387,   # SDX55 / SDX62
    0x7a: 388,   # SDX65 (M3100)
    0x7b: 397,   # SDX72 (T99W640)
    0x78: 379,   # SDX24 (EM160R), F3-grounded
    0x7c: 382,   # SDX72 (Inseego FX4200, MPSS.DE.7.0), 0x1477 + F3-grounded
}
_VERSIONS = tuple(sorted(_PROFILES))

_CONSTELLATION_OFF = 5
_CONSTELLATIONS = {0: "GPS", 1: "GLO", 2: "BDS", 3: "GAL"}

# The 12-slot u64 SV-category mask block — same offsets on every version.
_MASK_BLOCK: tuple[int, ...] = tuple(range(8, 104, 8))
# Named (F3 / oracle-grounded) slots; +48/+64/+72/+80/+88 stay raw in sv_masks.
_NAMED_MASKS: dict[int, str] = {
    8: "sv_assign_never",
    16: "sv_no_exist",
    24: "sv_known_not_visible",
    32: "sv_known_visible",
    40: "sv_unhealthy",
    56: "sv_dedicated",
    96: "sv_above_5_degrees",
}
# v0x00 (UML290): the same 12 slots as u32 at +8..+52 (GPS PRN 1..32 only).
_MASK_BLOCK_V00: tuple[int, ...] = tuple(range(8, 56, 4))
_NAMED_MASKS_V00: dict[int, str] = {
    8: "sv_assign_never",
    12: "sv_no_exist",
    16: "sv_known_not_visible",
    20: "sv_known_visible",
    24: "sv_unhealthy",
    32: "sv_dedicated",
    52: "sv_above_5_degrees",
}
# version -> (mask-block offsets, struct fmt, named slots); default = the u64 family.
_MASK_LAYOUT: dict[int, tuple[tuple[int, ...], str, dict[int, str]]] = {
    0x00: (_MASK_BLOCK_V00, "<I", _NAMED_MASKS_V00),
}
_DEFAULT_MASK_LAYOUT = (_MASK_BLOCK, "<Q", _NAMED_MASKS)

# Per-version extra named masks, where that version's own F3 separates slots the
# family leaves raw (v0x78: SDX24 tells Unknown from ShallowUnknown, Deep from
# ShallowKnown). Exposed in ``extra_masks`` / to_dict.
_VERSION_MASKS: dict[int, dict[int, str]] = {
    0x78: {48: "sv_unknown", 64: "sv_deep", 80: "sv_shallow_known", 88: "sv_shallow_unknown"},
    # UML290 F3 prints q_SvUnknown / q_ShallowKnown / q_Shallow (u32 slots 5, 9, 10).
    0x00: {28: "sv_unknown", 44: "sv_shallow_known", 48: "sv_shallow"},
}
# SrchStrategySelect (ShouldRunList, RunningList) u64 slots.
_RUN_LISTS: dict[int, tuple[int, int]] = {
    0x04: (208, 216),
    0x05: (208, 216),
    0x68: (172, 180),
    0x6a: (172, 180),
    0x79: (172, 180),
    0x7a: (172, 180),
    0x78: (172, 180),
}
# Raw-only run-list slots (present, not grounded on this version's own oracle).
_RAW_RUN_LISTS: dict[int, tuple[int, int]] = {0x7b: (172, 180)}

# Per-version task-allocation counters: name -> (offset, struct fmt).
_ACQ_RUN = ("acq_count", "dedicated_count", "first_sv_count", "tsw_count", "sv_assignable")
_COUNTERS: dict[int, dict[str, tuple[int, str]]] = {
    # UML290: v0x78's per-class {u8 allocated, u32 requested} run at base +80.
    0x00: {"task_allocated": (80, "B"), "task_requested": (81, "<I"),
           "task_dedicated": (85, "B"), "dedicated_requested": (86, "<H"),
           "deep_allocated": (88, "B"), "deep_requested": (89, "<I"),
           "shallow_allocated": (93, "B"), "shallow_requested": (94, "<I"),
           "shallow_unknown_allocated": (98, "B"), "shallow_unknown_requested": (99, "<I"),
           "task_remainder": (103, "B")},
    0x02: {"task_allocated": (148, "B"), "task_dedicated": (153, "B"), "task_search": (171, "B")},
    # MDM9615 EM7355: v0x04's +164 sub-struct in a 199 B record (no acq run, no
    # run lists: both fall past the end). Re-measured on v0x03's own F3.
    0x03: {"task_allocated": (164, "B"), "task_requested": (165, "<I"),
           "task_dedicated": (169, "B"), "task_search": (187, "B")},
    0x05: {"task_allocated": (164, "B"), "task_requested": (165, "<I"),
           "task_dedicated": (169, "B"), "task_search": (187, "B"),
           **{n: (195 + i, "B") for i, n in enumerate(_ACQ_RUN)}},
    # MDM9x35 AC791L: v0x05's sub-struct, re-measured on v0x04's own F3.
    0x04: {"task_allocated": (164, "B"), "task_requested": (165, "<I"),
           "task_dedicated": (169, "B"), "task_search": (187, "B"),
           **{n: (195 + i, "B") for i, n in enumerate(_ACQ_RUN)}},
    0x07: {"task_allocated": (132, "B"), "task_requested": (133, "<I"), "task_search": (234, "B")},
    0x68: {"task_allocated": (132, "B"), "task_dedicated": (137, "B"),
           "shallow_unknown_allocated": (150, "B"), "task_search": (230, "B"),
           **{n: (159 + i, "B") for i, n in enumerate(_ACQ_RUN)}},
    0x6a: {"task_allocated": (132, "B"), "shallow_unknown_allocated": (150, "B"),
           "task_search": (230, "B")},
    0x79: {"task_allocated": (132, "B"), "task_search": (230, "B")},
    0x7a: {"task_allocated": (132, "B"), "task_dedicated": (137, "B"), "task_search": (230, "B")},
    0x7b: {"task_allocated": (132, "B"), "shallow_unknown_allocated": (150, "B"),
           "task_search": (230, "B")},
    0x78: {"task_allocated": (132, "B"), "task_dedicated": (137, "B"),
           "deep_allocated": (140, "B"), "shallow_allocated": (145, "B"),
           "shallow_unknown_allocated": (150, "B"), "task_search": (230, "B"),
           "acq_count": (159, "B"), "dedicated_count": (160, "B"),
           "tsw_count": (162, "B"), "sv_assignable": (163, "B")},
    # SDX72 FX4200: v0x68's sub-struct 16 B lower (base 116); acq run at +144.
    0x7c: {"task_allocated": (116, "B"), "task_dedicated": (121, "B"),
           "task_search": (215, "B"), "acq_count": (144, "B"),
           "dedicated_count": (145, "B"), "tsw_count": (147, "B")},
}


@dataclass
class Diag0x148A:
    """GNSS search-strategy task-allocation record (0x148A) — one constellation.

    ``sv_masks`` maps every mask-block slot (+8..+96) and the version's
    SrchStrategySelect slots to its raw LE u64 (bit i = PRN i+1; on v0x00 the
    slots are LE u32 at +8..+52, GPS PRN 1..32); the grounded
    slots are also exposed by name. Counters are per-version (``_COUNTERS``);
    a counter not grounded for this version is None.
    """
    log_time: int
    version: int
    size: int
    constellation_id: int
    constellation: str | None
    sv_masks: dict[int, int] = field(default_factory=dict)
    sv_assign_never: int = 0
    sv_no_exist: int = 0
    sv_known_not_visible: int = 0
    sv_known_visible: int = 0
    sv_unhealthy: int = 0
    sv_dedicated: int = 0
    sv_above_5_degrees: int = 0
    should_run_list: int | None = None
    running_list: int | None = None
    counters: dict[str, int] = field(default_factory=dict)
    extra_masks: dict[str, int] = field(default_factory=dict)
    body_raw: bytes = b""

    @property
    def task_requested(self) -> int | None:
        return self.counters.get("task_requested")

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            'type': 'Diag0x148A',
            'log_time': self.log_time,
            'version': self.version,
            'payload_size': self.size,
            'constellation_id': self.constellation_id,
            'constellation': self.constellation,
        }
        for name in _NAMED_MASKS.values():
            d[name] = getattr(self, name)
        if self.should_run_list is not None:
            d['should_run_list'] = self.should_run_list
            d['running_list'] = self.running_list
        d.update(self.counters)
        d.update(self.extra_masks)
        d['sv_masks'] = {f'+{o}': v for o, v in self.sv_masks.items()}
        return d


@register(
    LOG_GNSS_SEARCH_STRATEGY,
    domain="gnss",
    name="0x148A",
    description=(
        "GNSS search-strategy task-allocation (0x148A) — one record per "
        "constellation (+5); 13-version family (0x00/02/03/04/05/07/68/6a/78/79/7a/7b/7c) sharing a "
        "u64 (v0x00: u32) SV-category mask block at +8..+96 (AssignNever/NoExist/KnownNotVisible/"
        "KnownVisible/Unhealthy/Dedicated/Above5Degrees named) + per-version task "
        "counters and SrchStrategySelect run lists; F3/AT/0x1477-grounded"
    ),
    version=9,
    author="Luke Jenkins",
    author_url="https://github.com/lukejenkins",
    source_type="re",
    source_detail=(
        "Clean-room RE. One per-constellation family layout across 12 "
        "versions (MDM9600 through SDX72): a u64 SV-category mask block at "
        "+8..+96 (F3 prints masks hi,lo; the record stores LE u64) plus "
        "per-version task counters and run lists. Grounded on each version's "
        "own F3 where it exists (v0x07, v0x6a, v0x79, v0x7b plaintext; v0x05 "
        "legacy-QSR 0x92 sites; v0x68 plaintext on 2 devices: the 81UMV91M21 "
        "unit, also seen inside the Kapsch RIS-9260, and the MDM9250 "
        "Carcom-G1; v0x78 burst-exact on 4 SDX24 EM160R captures / 2 firmware "
        "builds, whose F3 separates +48 Unknown / +88 ShallowUnknown and +64 "
        "Deep / +80 ShallowKnown, named per version in extra_masks). v0x02 "
        "(MC7700) is grounded by an AT!GPSSATINFO elevation witness and v0x7a "
        "(M3100) by in-capture 0x1477 tracked-SV sets. v0x7c (SDX72 FX4200) "
        "is grounded by the 0x1477 tracked set (+56 Dedicated, 5,197/5,203 "
        "GPS records, 2 sessions), F3 t_L5/t_L1Sec, and 100% cross-byte "
        "identities of a task sub-struct 16 B below v0x68's. v0x04 (MDM9x35 "
        "AC791L) is grounded on its own plaintext + legacy-QSR F3 (2 sessions, "
        "943 cycles): +8 AssignNever order-proof, and the v0x05 task "
        "sub-struct (+164/+165/+169/+187, acq run +195) lag-exact. v0x03 "
        "(MDM9615 EM7355, 199 B) is grounded on its own legacy-QSR F3 (142 "
        "cycles): all 11 mask prints hit their slot 283/283, +8 AssignNever "
        "order-proof, +40 Unhealthy, and the v0x04 task sub-struct "
        "(+164/+165/+169/+187, +182/+183 snapshot) lag-exact; no acq run or "
        "run lists fit in 199 B. v0x00 (Pantech UML290, 114 B, GPS-only) is "
        "grounded on its own plaintext F3 (6 captures, 5 units, 2 builds, "
        "1,101 bursts): a u32[12] mask block in the family slot order "
        "(+20 KnownVisible / +32 Dedicated and +28 Unknown / +48 Shallow "
        "separated on 333 bursts, 0 swaps) and v0x78's per-class task "
        "run at base +80. Structural invariants "
        "hold on all 1,053,850 records of a 676-capture corpus walk. Raw "
        "slots: +48/+64/+72/+80/+88 outside v0x78, and v0x7b run lists."
    ),
    source_url="",
    issues=(),
    primary_issue=None,
    field_invariants={
        "version": {"enum": list(_VERSIONS)},
        # corpus walk: every one of 1,053,850 records has +5 in 0..3
        "constellation_id": {"enum": [0, 1, 2, 3]},
    },
)
def parse_0x148a(log_time: int, data: bytes) -> Diag0x148A | None:
    """Parse a GNSS search-strategy task-allocation (0x148A) payload.

    byte[0] is the version; each version has one fixed size. Returns None for an
    unknown version or a size that doesn't match the version's profile (the
    registry WARNs on that drop).
    """
    if len(data) < 56:
        return None
    version = data[0]
    size = len(data)
    if _PROFILES.get(version) != size:
        return None

    cid = data[_CONSTELLATION_OFF]
    rec = Diag0x148A(
        log_time=log_time,
        version=version,
        size=size,
        constellation_id=cid,
        constellation=_CONSTELLATIONS.get(cid),
        body_raw=data[1:],
    )
    block, mfmt, named = _MASK_LAYOUT.get(version, _DEFAULT_MASK_LAYOUT)
    for off in block:
        rec.sv_masks[off] = unpack_from(mfmt, data, off)[0]
    for off, name in named.items():
        setattr(rec, name, rec.sv_masks[off])
    run = _RUN_LISTS.get(version)
    for off in run or _RAW_RUN_LISTS.get(version, ()):
        rec.sv_masks[off] = unpack_from("<Q", data, off)[0]
    if run:
        rec.should_run_list = rec.sv_masks[run[0]]
        rec.running_list = rec.sv_masks[run[1]]
    for name, (off, fmt) in _COUNTERS.get(version, {}).items():
        rec.counters[name] = unpack_from(fmt, data, off)[0]
    for off, name in _VERSION_MASKS.get(version, {}).items():
        rec.extra_masks[name] = rec.sv_masks[off]
    return rec
