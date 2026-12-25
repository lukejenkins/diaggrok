# diaggrok-provenance: re
"""Log code constants for the DIAG protocol."""

# GNSS log codes
# Canonical names cross-checked against an external MIT-licensed reference.
# 0x1478 is CLOCK_REPORT and 0x147B is CD_DB_REPORT (not "GPS RF Status" /
# "GPS SV Health"); the older names are kept below as legacy aliases so
# existing code keeps working.
LOG_GNSS_POSITION_REPORT            = 0x1476
LOG_GNSS_GPS_MEASUREMENT_REPORT     = 0x1477
LOG_GNSS_CLOCK_REPORT               = 0x1478
LOG_GNSS_CD_DB_REPORT               = 0x147B
LOG_GNSS_COUNTER_1455               = 0x1455
LOG_GNSS_HEARTBEAT_1456             = 0x1456
LOG_GNSS_DEMOD_TRACKING             = 0x1479
LOG_GNSS_NAV_DB_147C                = 0x147C
LOG_GNSS_NAV_DB_147D                = 0x147D
LOG_GNSS_PRX_RF_HW_STATUS_REPORT    = 0x147E
LOG_GNSS_GLONASS_MEASUREMENT_REPORT = 0x1480
LOG_GNSS_DATA_1482                  = 0x1482
LOG_GNSS_CONFIG_1488                = 0x1488
LOG_GNSS_STATUS_148E                = 0x148E
LOG_GNSS_STATE_1490                 = 0x1490
LOG_GNSS_NAV_DATA_1494              = 0x1494
LOG_GNSS_DATA_14A6                  = 0x14A6
LOG_GNSS_DATA_14B0                  = 0x14B0
# 0x14D8 is NOT a GNSS code — see LOG_TEMPERATURE_MONITOR_LOG (thermal section below).
LOG_GNSS_OEMDRE_MEASUREMENT_REPORT  = 0x14DE
LOG_GNSS_OEMDRE_EXT_14E0           = 0x14E0
LOG_GNSS_OEMDRE_SVPOLY_REPORT      = 0x14E1
# 0x14E2: name tables list both LOG_GNSS_OEMDRE_SVPOLY_REPORT (which collides
# with 0x14E1's confirmed 259-byte SVPoly, above) and LOG_GNSS_OEMDRE_SYNC. The
# observed 40-byte / version=0x00 record does not fit SVPoly, so SYNC is used.
LOG_GNSS_OEMDRE_SYNC               = 0x14E2
LOG_GNSS_BDS_MEASUREMENT_REPORT     = 0x1756
LOG_GNSS_GAL_MEASUREMENT_REPORT_C   = 0x1886  # Galileo Measurement Report (Compact, per a public log-name table)
LOG_GNSS_ME_GAL_E6                  = 0x1843  # Galileo E6 measurement
LOG_CM_SS_MSIM_EVENT                = 0x184E  # CM Serving-System MSIM event — not GNSS; F3-grounded
LOG_GNSS_ME_BDS_B2B                 = LOG_CM_SS_MSIM_EVENT  # legacy alias: the "BDS B2b" name has no source and does not fit the data
LOG_IPA_FLT_RULE_TABLE_DUMP         = 0x1855  # IPA filter-rule table dump; not GNSS L1C
LOG_IPA_RT_RULE_TABLE_DUMP          = 0x1856  # IPA routing-rule table dump; not GNSS B1C
LOG_IMS_DPL_SIP_REG_STATUS_TICK_1858 = 0x1858  # IMS data-path tick marker, 7B v=0x03 constant; index name GSM->WCDMA reselect end does not fit
LOG_ATUNER_CLOSED_LOOP_DATA         = 0x19B8  # RF antenna-tuner closed-loop measurement, 227B v=0x03, F3-grounded
LOG_RF_DEVICE_TABLE_B990            = 0xB990  # RF device table dump, N x 20B elements id 0x80+k; v0x00 SDX55 / v0x01 SDX65
LOG_PAIRED_INTERVAL_RING_B85C       = 0xB85C  # periodic 500ms report, 9B hdr + 28B elems or 50-slot ring dump, v0x01 SDX65
# Deprecated aliases: the GNSS names below have no source.
LOG_GNSS_ME_GPS_L1C                 = LOG_IPA_FLT_RULE_TABLE_DUMP
LOG_GNSS_ME_BDS_B1C                 = LOG_IPA_RT_RULE_TABLE_DUMP
LOG_GNSS_SEARCH_STRATEGY_TASK_ALLOCATION = 0x148A  # canonical LOG_GNSS_SEARCH_STRATEGY_TASK_ALLOCATION_C, not LOG_GNSS_SV_STATUS
LOG_GNSS_DATA_14FD                  = 0x14FD
LOG_GNSS_PE_STATUS_14FE             = 0x14FE  # GNSS Position-Engine status report
LOG_SENSORS_SDP_SSD                 = 0x1509  # GNSS SDP static-state-detector decision, GPS-time stamped
LOG_GNSS_INIT_1516                  = 0x1516
LOG_GNSS_NAV_MEAS_VALIDITY          = 0x1526
LOG_QMI_MCS_QCSI_PKT                = 0x1544  # QMI CSI packet log; QMI_LOC dominates, so GNSS content
LOG_GNSS_TRACKING_1587              = 0x1587
LOG_XO_ADC                          = 0x158C  # PMIC VADC conversion results per F3 VAdcLog.c, not GNSS RF stats
LOG_GNSS_NMEA_OVER_DIAG             = 0x1384
LOG_GNSS_PDSM_BEST_AVAILABLE_INFO   = 0x15B1
LOG_GNSS_PDSM_EXT_STATUS_BEST_AVAILABLE_INFO = 0x15B2
LOG_GNSS_RARE_15BD                  = 0x15BD
LOG_GNSS_CONFIG_1596                = 0x1596

# HDR (1xEV-DO) RF / searcher records, MDM9625 / MDM9x35
LOG_HDR_RF_WARMUP                   = 0x15BF
LOG_HDR_RF_RX_QUALITY               = 0x15C9
LOG_HDR_AGC                         = 0x15CE
LOG_HDR_AFC                         = 0x15CF
LOG_HDR_DLNA                        = 0x15D1

# CDMA 1X firmware searcher records, MDM9625 / MDM9x35.
# Names from the 2025 item-type list; 0x1608 / 0x1609 corroborated by record span
# (16 vs 8 power-control groups per record at the same 97 samples).
LOG_FW_CDMA1X_DEMFRONT_FINGER_CONFIGURATION = 0x1605
LOG_FW_CDMA1X_RXAGC_1_6_PCG         = 0x1608
LOG_FW_CDMA1X_RXAGC_1_12_PCG        = 0x1609

# Thermal monitor log codes
# 0x14D8 is the modem thermal monitor's per-sensor temperature reading, NOT a
# GNSS "ME Position Fix". The canonical log name is LOG_TEMPERATURE_MONITOR_LOG:
# F3 ground truth (DALTsens.c "TSENS: Sensor = %u, DeciDegC = %i", VAdcLog.c
# thermistor conversions, rfdevice_therm reads) co-emits 1:1 with the records,
# value-exact, and AT+QTEMP readings join per named sensor. The GNSS
# name is retained only as a deprecated alias so no import breaks.
LOG_TEMPERATURE_MONITOR_LOG         = 0x14D8

# Legacy aliases: older diaggrok names that do not match the log's content.
# They point at the correct constants so importers keep working. Code that
# reports a single canonical name for a log code consults `_LEGACY_ALIASES`
# below to skip these names in favour of the canonical one.
LOG_GNSS_GPS_RF_STATUS              = LOG_GNSS_CLOCK_REPORT             # 0x1478
LOG_GNSS_GPS_SV_HEALTH              = LOG_GNSS_CD_DB_REPORT             # 0x147B
LOG_GNSS_GAL_MEASUREMENT_REPORT     = LOG_GNSS_GAL_MEASUREMENT_REPORT_C # 0x1886
LOG_GNSS_ME_POSITION_FIX            = LOG_TEMPERATURE_MONITOR_LOG       # 0x14D8 — deprecated; not GNSS per F3
LOG_GNSS_INIT_1509                  = LOG_SENSORS_SDP_SSD               # 0x1509 — deprecated; an SSD decision log, not init, per F3
LOG_GNSS_RF_STATS                   = LOG_XO_ADC                        # 0x158C — deprecated; PMIC ADC per F3
LOG_GNSS_SV_AGGREGATE               = LOG_QMI_MCS_QCSI_PKT              # 0x1544 — deprecated; a QMI CSI packet log

_LEGACY_ALIASES: frozenset[str] = frozenset({
    "LOG_GNSS_GPS_RF_STATUS",
    "LOG_GNSS_GPS_SV_HEALTH",
    "LOG_GNSS_GAL_MEASUREMENT_REPORT",
    "LOG_GNSS_ME_POSITION_FIX",
    "LOG_GNSS_INIT_1509",
    "LOG_GNSS_RF_STATS",
    "LOG_GNSS_SV_AGGREGATE",
    "LOG_GNSS_ME_GPS_L1C",
    "LOG_GNSS_ME_BDS_B1C",
    "LOG_LTE_CELL_SEARCH_RESULTS",
})

# 0x4801 is a WCDMA code, not LTE: equipment id 4 (the 0x4xxx nibble), every
# record follows EVENT_WCDMA_RRCCSP_SCAN_START, and its channel field equals the
# firmware's own F3 WCDMA tune UARFCN set. The canonical name is the WCDMA RRC
# acquisition summary; the LTE name stays only as a deprecated alias.
LOG_WCDMA_RRC_ACQ_SUMMARY_INFORMATION = 0x4801
LOG_LTE_CELL_SEARCH_RESULTS         = LOG_WCDMA_RRC_ACQ_SUMMARY_INFORMATION  # deprecated alias

# LTE log codes
LOG_LTE_ML1_MEASUREMENT             = 0x41BC
# 0x18AE is GNSS Global Time Services (GTS), NOT an LTE ML1 measurement report.
# The canonical log name is LOG_GNSS_GLOBAL_TIME_SERVICES_EVENTS, and F3
# ground truth (gts.c / lte_ml1_pos_gts.c prints, co-temporal with the records
# over the identical tick window) confirms it. The "LTE ML1 Measurement
# Report" name is retained only as a deprecated alias so no import breaks.
LOG_GNSS_GLOBAL_TIME_SERVICES_EVENTS = 0x18AE
LOG_LTE_ML1_MEAS_REPORT             = LOG_GNSS_GLOBAL_TIME_SERVICES_EVENTS  # deprecated; GNSS GTS per F3
LOG_LTE_ML1_NEIGHBOR_MEAS           = 0x187B
LOG_LTE_ML1_SYSTEM_SCAN             = 0x1900
LOG_LTE_MAC_DL_TB                   = 0x1950
# 0x1945: WLAN over-the-air probe request received by the device's own Wi-Fi AP
#. Inseego M1000 SM8150 integrated WLAN, logged on the AP DIAG router.
# 6 B header (channel, SNR) + the raw 802.11 MPDU, no FCS. See diag_0x1945.py.
LOG_WLAN_OTA_RX_PROBE_REQUEST       = 0x1945
# 0x1C6B: LTE connected-mode per-ms RX-path timing batch. EM120R-GL
# (SDX24) 30.030 only; LTE content despite the 0x1Cxx range. v0x02
# 1,460 B = 12 x 121 B kind-0/kind-1 elements in 24-bit 19.2 MHz ticks, with
# per-path slots whose rfm_device is F3-joined; plus a 4 B 0xF8 idle stub.
# See diag_0x1c6b.py.
LOG_LTE_RX_PATH_TIMING_1C6B           = 0x1C6B  # per-ms RX-path timing batch (1460 B) / idle stub (4 B)

LOG_LTE_ML1_DL_STATS                = 0x18E8
LOG_LTE_ML1_SERVING_CELL_TIMING     = 0x1875
LOG_LTE_ML1_COMPOSITE_LOG_BUFFER    = 0x1841
# 0x1D19 — MCPM (Modem Clock/Power Manager) LTE-ML1 client vote-table snapshot;
# payload embeds the full MCPM_LTE_ML1_CLIENT_* roster inline as ASCII (75
# clients on SDX72 T99W640). Structural self-labeling dump. See diag_0x1d19.py.
LOG_LTE_ML1_MCPM_CLIENT_TABLE_1D19  = 0x1D19
# 0x1807 — multiplexed ML1 measurement log; byte2=subtype selects 4 layouts
# (heartbeat / medium / large per-cell grid / fine cell array). See diag_0x1807.py.
LOG_LTE_ML1_MEAS_MULTIPLEX          = 0x1807
LOG_LTE_RRC_OTA_SDX20               = 0x7001
LOG_LTE_RRC_OTA_MSG                 = 0xB0C0

# LTE ML1 serving cell measurement
LOG_LTE_ML1_SERVING_CELL_MEAS_RSP   = 0xB193
LOG_LTE_ML1_NEIGHBOR_CELL_MEAS      = 0xB192
LOG_LTE_ML1_CONNECTED_NEIGHBOR_MEAS = 0xB195
LOG_LTE_ML1_SYSTEM_SCAN_RESULTS     = 0xB18E
LOG_LTE_ML1_INIT_ACQ_RESULTS        = 0xB176  # 16B hdr + black-cell PCIs + detected cells + PBCH/MIB decodes; v0x03/0x10/0x20 F3-grounded. See diag_0xb176.py
LOG_LTE_ML1_MTPL_FLOW_CONTROL       = 0xB1FB  # 8B v0x30 structural stub; body raw. See diag_0xb1fb.py

# LTE ML1 measurement pair
LOG_LTE_ML1_INTRA_FREQ_MEAS         = 0x18AB
LOG_LTE_ML1_INTER_FREQ_MEAS         = 0x18AC  # legacy misnomer — see LOG_GNSS_GTS_TIME_UPDATE
# 0x18AC is the GNSS GTS time update (gts.c F3-grounded).
# 0x18AB's canonical name is "GNSS GTS log"; not yet verified against data.
LOG_GNSS_GTS_TIME_UPDATE            = 0x18AC

# LTE LL1 / DCI / PDCCH
LOG_LTE_LL1_DCI_INFO_REPORT         = 0xB16C
LOG_LTE_LL1_PDCCH_DECODING_RESULT   = 0xB130

# LTE RRC CA band combinations
LOG_LTE_RRC_SUPPORTED_CA_COMBOS     = 0xB0CD

# LTE NAS OTA log codes (plain, unencrypted)
LOG_LTE_NAS_ESM_PLAIN_OTA_IN_MSG    = 0xB0E2
LOG_LTE_NAS_ESM_PLAIN_OTA_OUT_MSG   = 0xB0E3
LOG_LTE_NAS_EMM_PLAIN_OTA_IN_MSG    = 0xB0EC
LOG_LTE_NAS_EMM_PLAIN_OTA_OUT_MSG   = 0xB0ED
LOG_LTE_NAS_EMM_USIM_CARD_MODE      = 0xB0EF  # IMSI + EF_EPSLOCI snapshot

# Log codes observed on an EM7511 (MDM9250) during airplane-mode and
# SIM power-cycle transitions.
LOG_MISC_18F8                       = 0x18F8  # v0x01 20B + v0x02 dual-shape; subsystem is not GNSS per F3
LOG_GNSS_STATE_197F                 = 0x197F  # 4B fixed, RF state flag
LOG_GNSS_STATE_1980                 = 0x1980  # 4B RF state word; v03 = DPD job-result batch
LOG_CODE_7150                       = 0x7150  # 19B fixed, range/misc
LOG_LTE_NAS_ESM_B0E0                = 0xB0E0  # variable, NAS/ESM OTA incoming twin of 0xB0E1
LOG_LTE_NAS_ESM_B0E1                = 0xB0E1  # 33B fixed, NAS/ESM sibling
LOG_LTE_NAS_ESM_EPS_QOS_B0E5        = 0xB0E5  # 20B v=0x01 NAS/ESM EPS-QoS/bearer-ctx; recognition only
LOG_LTE_NAS_EMM_FORBIDDEN_TAI_LIST  = 0xB0F6  # var 3+5N: EMM forbidden-TAI list; [ver=1][count][tag][count x 5B TAI]. Not ESM; smgmm.c is the shared GMM/EMM forbidden-list helper
LOG_LTE_NAS_ESM_B0F6                = LOG_LTE_NAS_EMM_FORBIDDEN_TAI_LIST  # deprecated alias — the wire structure is EMM, not ESM
LOG_LTE_ML1_B190                    = 0xB190  # 264B (v=0x01) / 260B (v=0x36), LTE ML1/L1 measurement report; not NAS — the 0xB18C-0xB1Bx block is uniformly LTE ML1
LOG_LTE_ML1_B19A                    = 0xB19A  # 24B fixed, LTE ML1/L1 report; F3-grounded ML1 not NAS
LOG_LTE_ML1_B1C5                    = 0xB1C5  # 92B prefix + N×36B NR-cell entries + 8B trailer (fmt byte14=0x03); LTE ML1 NR meas results enhanced (public log-name table); T99W640 SDX72
LOG_LTE_ML1_B1C6                    = 0xB1C6  # 4B hdr + N entries, LTE ML1 GM CSF TX report; F3-grounded ML1 not NAS
LOG_LTE_ML1_B1DA                    = 0xB1DA  # 32B fixed, LTE ML1 antenna-switch diversity; F3-grounded ML1 not NAS
LOG_LTE_B1B0                        = 0xB1B0  # 2B fixed, byte0=0x01 version, byte1 ∈ {0x71,0x72} two-valued sub-state enum; seen on SIM8202G-M2 (SDX55) only

# LTE/RRC boundary code seen once on an Inseego M2000B (SDX55). The layout
# decomposes as a 16B header + 18 × 24B entries (entry count is byte[1]).
# Single sample; structural hypothesis only.
LOG_LTE_RRC_186B                    = 0x186B  # 448B fixed, 18×24B entry table; layout-only parser from one sample

# QShrink / QTrace runtime telemetry
# 0x1FE8 carries runtime-text trace records from the modem firmware's QShrink
# F3-message channel (also known as LOG_QSH_QTRACE_TEXT_F3_C, LOG_QTRACE_MSG).
# A vendor decoder renders these as human-readable function/file/line/severity +
# format-resolved messages using the SILK descriptor blocks; the raw wire format
# is not yet decoded (no raw records available, only rendered output).
LOG_QTRACE_MESSAGES                 = 0x1FE8

# 2G / GPRS signalling
LOG_GPRS_MAC_SIGNALLING_MESSAGE     = 0x5226  # GPRS MAC-layer signalling (PACCH/PBCCH/PCCCH)

# WMS cell broadcast (logged in the GSM range on every RAT)
LOG_GSM_WMS_CB_RECEIVE              = 0x5384  # received TS 23.041 CBS page, 88B (CMAS/WEA, ETWS)

# 2G / GSM-GPRS (equipment-ID 0x5). The subsystem is identified by the
# The vendor log-name list: the 0x5xxx range is
# not in diaggrok's standard family map, but equip-id 0x5 is the legacy GSM/GPRS stack. On 5G-only parts
# (SDX55/SDX72) the GSM/GPRS
# subsystem is compiled in but inert, so these fire with all-zero / poison /
# idle-marker payloads; a GSM/GPRS-capable part (EG25-G MDM9607) populates at
# least one struct field (0x5202 @32==0x14, 213/213) confirming the layer is
# real, just not exercised here.
LOG_GSM_L2_STATE                    = 0x50C8  # GSM L2 (LAPDm) state; byte0 marker {0,3} = L2 state
LOG_GSM_RR_SIGNALING_MESSAGE        = 0x512F  # GSM RR L3 on BCCH/CCCH: byte0 channel (0x81 BCCH, 0x83 CCCH), byte1 RR msg type, byte2 L3 len
LOG_GPRS_RLC_UL_STATS               = 0x5202  # GPRS RLC uplink statistics (46B)
LOG_GPRS_DSDS_AIR_INTERFACE_SUMMARY = 0x5C31  # 51B v1: GSM TDMA FN @1 (clock-fit verified), state @5
LOG_GPRS_RLC_DL_STATS               = 0x520A  # GPRS RLC downlink statistics (47B)
LOG_GPRS_LLC_ME_INFO                = 0x5212  # GPRS LLC ME info (TLLI, encryption); poison 0xFFFFFFFF@2 = unassigned TLLI
LOG_GPRS_LLC_5213                   = 0x5213  # GPRS LLC per-SAPI state (0x5213–0x521A LLC block); index 1/3/5/7/9/11 = LLC SAPIs
LOG_GPRS_LLC_5214                   = 0x5214  # GPRS LLC per-SAPI record (37B); index = LLC SAPI, body = per-SAPI LLC params
# GSM multi-subscription mirror block (0x5Axx/0x5Bxx = classic 0x50xx/0x51xx + 0xA00).
LOG_GSM_DSDS_L1_NEIGHBOR_CELL_ACQUISITION = 0x5A75  # per-ARFCN FCCH/SCH acquisition: status start/success/fail, ARFCN word, rx power 1/16 dBm
LOG_GSM_DSDS_CXM                    = 0x5A94  # GL1 coexistence-manager frame timeline: GSM FN + N x 30B RX-activity windows
LOG_GSM_DSDS_L1_MONITOR_BURSTS      = 0x5A82  # power-scan batch: count + 16 x 13B (FN, ARFCN word, rx 1/16 dBm, energy, gain state)
LOG_GSM_L1_NEW_FCCH_DECODE_METRICS  = 0x5413  # 36B per FCCH attempt: freq offset + decode metric (F3-grounded), AFC word
# Prefix mirrors: 0x01 version byte + the base code's payload, decoded by the base parser.
LOG_GSM_DSDS_L1_FCCH_ACQUISITION    = 0x5A65  # mirror of 0x5065
LOG_GSM_DSDS_L1_SCH_ACQUISITION     = 0x5A66  # mirror of 0x5066
LOG_GSM_DSDS_NEW_BURST_METRICS      = 0x5A6A  # mirror of 0x506A
LOG_GSM_DSDS_L1_BURST_METRICS       = 0x5A6C  # mirror of 0x506C
LOG_GSM_DSDS_SURROUND_CELL_BA_LIST  = 0x5A71  # mirror of 0x5071
LOG_GSM_DSDS_L1_SERVING_AUX_MEAS    = 0x5A7A  # mirror of 0x507A
LOG_GSM_DSDS_L1_NEIGHBOR_AUX_MEAS   = 0x5A7B  # mirror of 0x507B
LOG_GSM_DSDS_RR_SIGNALING_MESSAGE   = 0x5B2F  # mirror of 0x512F
LOG_GSM_DSDS_L2_STATES              = 0x5AC8  # mirror of 0x50C8
LOG_GPRS_DSDS_RLC_UL_STATS          = 0x5C02  # mirror of 0x5202
LOG_GPRS_DSDS_RLC_DL_STATS          = 0x5C0A  # mirror of 0x520A

# 3G / WCDMA signalling
LOG_WCDMA_SIGNALLING_MESSAGE        = 0x412F  # WCDMA RRC/RLC/MAC signalling PDU
LOG_WCDMA_RXD_FILTER_HISTORY        = 0x41A5  # WCDMA RxD filter history, 2 + 30*N entry table
LOG_MARB_REQUEST_FAILED_1C89        = 0x1C89  # MDM9205 MARB (radio arbiter) request failed

# 3G / UMTS NAS OTA
LOG_UMTS_NAS_OTA_MESSAGE            = 0x713A  # UMTS NAS MM/GMM/SM OTA

# High-volume codes seen in RM520N-GL (SDX62) drive captures, plus related
# GNSS / NR5G codes.
LOG_LTE_ML1_18EA                    = 0x18EA  # 64B LTE ML1 paired subframe
LOG_NR5G_ML1_1C07                   = 0x1C07  # LOG_NR5G_SUB6_TXAGC — NR5G Sub-6 Tx AGC/UL power ctrl, F3-identified; not ML1 beam/RSRP. Const name kept for import stability.
LOG_GNSS_CLIENT_API_LOCATION_REPORT = 0x1C8F  # 2240B GNSS Client-API location report, full v4 decode — canonical log name; not NR5G ML1 despite the 0x1C00 range
LOG_NR5G_ML1_1C8F                   = 0x1C8F  # legacy alias (misnomer: this is a GNSS code, see above) — kept for back-compat
LOG_GNSS_LOCENG_1C90                = 0x1C90  # 6693B GNSS Client API SV report: 176 x 38B GnssSv slots
LOG_GNSS_CLIENT_API_MEAS_REPORT_1CB7 = 0x1CB7  # 16118B v8 GNSS Client API measurement report: 86B receiver clock + u8 count @3 + 100 x 160B raw-measurement slots @106; baseband C/N0 == same-epoch 0x1477 536/540
LOG_GNSS_NMEA_BATCH_1CB2            = 0x1CB2  # variable-size NMEA burst, full decode
LOG_UIM_APDU_PARSE_1CC8             = 0x1CC8  # 11316B UICC/SIM APDU-parse F3 trace, v=0x03 — not NR5G ML1
LOG_NR5G_ML1_1D24                   = 0x1D24  # 144B NR5G ML1 short
# Codes first observed together on an EM9291 (SDX65).
LOG_NR5G_ML1_1CE2                   = 0x1CE2  # 608B v=0x05 NR5G ML1 (range-inferred) structural stub, R562L5 SDX62
LOG_1CD9                            = 0x1CD9  # 24B v=0x07 (SDX62) / v=0x0A (SDX72) structural stub
LOG_NR5G_ML1_1CE5                   = 0x1CE5  # 24B v=0x01 NR5G ML1 sleep-state event
LOG_NR5G_ML1_1D1E                   = 0x1D1E  # 117B v=0x00 NR5G ML1, length-prefixed APN @78
LOG_NR5G_ML1_1D31                   = 0x1D31  # 31B v=0x01 NR5G ML1 boot/cycle state
LOG_FRAME_TELEMETRY_1D3D            = 0x1D3D  # 18+79k v=0x02 per-frame telemetry array, 10 Hz; range is NR5G ML1 but emitter unpinned
LOG_1D63                            = 0x1D63  # trace-buffer packet: 16B envelope + packed entries w/ 48-bit 19.2 MHz tick, v=0x00 (FX3100 SDX62)
LOG_1D64                            = 0x1D64  # trace-buffer packet, sibling of 0x1D63
LOG_1D65                            = 0x1D65  # trace-buffer packet, sibling of 0x1D63
LOG_ML1_1DD9                        = 0x1DD9  # 16+88*N v=0x00 ML1 count-prefixed entry array (EM9291 SDX62); F3 co-temporal output is GNSS ML1, not NR5G
LOG_NR5G_ML1_1DDF                   = 0x1DDF  # 317B v=0x00 NR5G ML1 RAT-switch report
LOG_LTE_NR5G_SIG_B364               = 0xB364  # var 4+N*16 freq-measurement container, marker=0x4000
LOG_LTE_NR5G_SIG_B06E               = 0xB06E  # 52B v=0x30 LTE/NR5G sig measurement; u16 seq @2, var payload [9:24]
LOG_LTE_ML1_B070                    = 0xB070  # v=0x02 LTE ML1 (range-inferred) structural: 28B hdr + n x 56B elements, R562L5 SDX62
LOG_LTE_ML1_B0A9                    = 0xB0A9  # v=0/1 LTE ML1 (range-inferred) structural: 12B hdr + n x 164B (v0) / 204B (v1) elements
LOG_LTE_ML1_CONN_TX_STATE_B08E      = 0xB08E  # SDX72 (FX4200) LTE connection / UL-Tx state, 16B ver dword 1; state u8@4: 0 = connected (2.5-5 ms before F3 RRCC CONNECTING->CONNECTED 13/13), 2 = UL Tx off (F3 'WWAN Tx 0' within 1.3 ms 13/13)
LOG_GNSS_POS_EPOCH_1E4D             = 0x1E4D  # SDX72 (FX4200) GNSS per-epoch position-report companion, 52B ver dword 1, 1 Hz; co-fires with F3 loc_pd position report 418/418; float32@5 (0.5 default), flag u8@40; body raw
LOG_APPS_QMS_LOG_LINE_1E15          = 0x1E15  # SDX72 (FX4200) apps-side QMS daemon logcat line, 516B: u32 zero prefix + NUL-terminated text; UTC stamp tracks ts64 to 0.3 ms and GNSS UTC to <1 s
LOG_SDX72_ALLOC_SNAPSHOT_1E64       = 0x1E64  # SDX72 (FX4200) 16-slot block-allocator usage snapshot, 274B @10 Hz: b = a + 8*blocks, c 16-aligned
LOG_SDX72_DS_IFACE_EVENT_1E6D       = 0x1E6D  # SDX72 (FX4200) data-services PS-iface event, 221B: ip_family @108, iface 0x8004 @112, event @116 (12 = IPv6 up after RA); tail is stale memory
LOG_SDX72_RF_GAP_LOG_1E7B           = 0x1E7B  # SDX72 (FX4200) RF measurement-gap log container: one sub-packet {id 1 meas_enter .. 8 meas_exit, size = len-4, duration_us @12, start/end @16/@20 on 19.2 MHz}; F3-grounded vs rf_gap_logpkt_flush 114/114
LOG_SDX72_RF_TX_REPORT_1E5C        = 0x1E5C  # SDX72 (FX4200) RF transmit report, 304B: tx_freq_khz @24 (F3-grounded), candidate TX power @20 / max TX power @32 (0.1 dBm); or a 4B short word
LOG_RF_TRM_ASDIV_STATE_1E1D          = 0x1E1D  # SDX72 (FX4200/T99W640) RF/TRM antenna-state (ASDIV) update, 7557B v0; packed band u32@9 + DL/UL channel (LTE EARFCN / NR kHz) + bw code, F3-grounded vs lmtsmgr/NLIC/mc_msgr
LOG_DS_QMI_WDS_CALL_INFO_1E27        = 0x1E27  # SDX72 (FX4200) data-services QMI WDS call-info, 313B v0; kind u8@1: 1 = call connected (PKT_SRVC_STATUS_IND), 3 = GET_RUNTIME_SETTINGS response (F3-grounded 4/4); kind 3 u32@298 = IPv4 MTU
LOG_LTE_NR5G_SIG_B093               = 0xB093  # 16B v=0x38 LTE/NR5G sig; u16 idx@10, u16 metric@12, flag u16@14
LOG_LTE_NR5G_SIG_B0D3               = 0xB0D3  # 75B v=0x01 LTE/NR5G sig; corpus-invariant 0101+zeros snapshot
LOG_LTE_NR5G_SIG_B0D4               = 0xB0D4  # 294B v=0x01 LTE/NR5G sig frame; marker@20, u16 trailer@292
LOG_LTE_NR5G_SIG_B0D5               = 0xB0D5  # 17B v=0x01 LTE/NR5G sig; corpus-invariant 01+16 zeros

# MDM9600 (Sierra SWI9200X / MC7700) subsystem/client name-table family.
# Fixed 56B header + count-prefixed list of null-terminated ASCII client
# names (DIAG/GPS/ADC/FWS/LTE ML1 on 0x125E; Q6SW/DIAG/HS-USB/SDCC1 on
# 0x1263). Not WCDMA codes — the ASCII names self-identify a registered-client
# snapshot, the same kind as the SDX-era CMAPI table 0x19EC
LOG_MDM9600_SUBSYS_TABLE_125E       = 0x125E  # var 56+N names, v=0x38
LOG_MDM9600_SUBSYS_TABLE_1263       = 0x1263  # var 56+N names, v=0x38

# MDM9600 (Sierra SWI9200X / MC7700) gpsOne/PDS GNSS time-state record.
# Fixed 40B, v=0x0101: two LE-u32 clocks (clock_a @4, clock_b @10) ticking
# in lockstep at 1 Hz with a constant bias clock_b-clock_a == 0x0916ED07
# (local-tick vs GPS-referenced time); 26B zero tail. GPS-active only.
# Sibling gpsOne records 0x13BA/0x1440 share the same fix clock.
LOG_MDM9600_GNSS_TIMESTATE_150B     = 0x150B  # fixed 40B v0x01: uptime_ms + GPS week/TOW time-sync

# MDM9600 (Sierra SWI9200X / MC7700) gpsOne/PDS GNSS measurement records that
# share ONE millisecond time-of-week (TOW) clock during a live standalone fix:
# 0x13BA TOW @+0x0B and 0x1440 TOW @+0x35 carry 27 exact shared values in the
# discovery capture — co-emitted from the same measurement engine. byte+0 type
# tags 0x33 / 0x32 are adjacent. Conservative parsers decode version + TOW +
# well-understood fields; the per-SV array (0x1440) and float metric (0x13BA)
# semantics await multi-epoch hardware ground-truth.
LOG_MDM9600_GNSS_MEAS_13BA          = 0x13BA  # CGPS ME job info, fixed 15B, v=0x33
LOG_MDM9600_GNSS_MEAS_1440          = 0x1440  # fixed 102B, v=0x32; TOW @+0x35

# MC7750 (Sierra SWI9600M MDM9600) equip-0 log group (0x0000-0x000D). Sierra-only
# DSP2 code (cnlogging.c / hplog.c); absent on the BandRich MDM9600 build, whose
# equip 0 is empty. Firmware-grounded, no wire version byte. Two wire layouts:
# HIP (0x0007/0x0008) = fixed 12B: u16 len@0, 2 pad, u32 id@4, u8 usp@8, 3 pad
#   (+2..3 / +9..11 are uninitialised heap residue, confirmed differing across
#   two captures of the same semantic record — do NOT decode).
# CnS (0x0001/0x0002/0x000D and siblings) = u16 obj_id@0, u8 optype@2, u8 flags@3,
#   u32 app_id@4, u8 len_hi@8, u8 len_lo@9, then len_lo param bytes (only the low
#   byte counts; payload = 10 + len_lo). Firmware RE.
LOG_SIERRA_CNS_REQUEST_0001         = 0x0001  # Sierra CnS GET/SET request (optype 1/3), CnS layout
LOG_SIERRA_CNS_RESPONSE_0002        = 0x0002  # Sierra CnS GET/SET response (optype 2/4), CnS layout
LOG_SIERRA_HIP_RX_0007              = 0x0007  # Sierra Rx HIP (host->modem), fixed 12B HIP layout
LOG_SIERRA_HIP_TX_0008              = 0x0008  # Sierra Tx HIP (modem->host), fixed 12B HIP layout
LOG_SIERRA_CNS_OPTYPE_10_11_000D    = 0x000D  # Sierra CnS optype 10/11 (group top item), CnS layout

# IMS-signaling ASCII cluster (seen on a registered RM520N-GL SDX62). These
# carry the subscriber IMS identity; the parsers decode it faithfully and
# never withhold content.
LOG_IMS_REGISTRATION_1832           = 0x1832  # IMS registration identity, 148/149B v=0x01
LOG_IMS_SIP_MESSAGE_156E            = 0x156E  # full SIP message text, var 697-4109B v=0x01, byte1=MO/MT
LOG_IMS_MESSAGING_IDENTITY_1C9C     = 0x1C9C  # IMS messaging-identity (NAI/MSISDN/ICCID), v=0x02
LOG_IMS_ICS_LOGGING_1C40            = 0x1C40  # IMS ICS logging-utility packet (index RESERVED): function + u16 + 17 i32 words, 196B v=0x00
LOG_IMS_ICS_USER_SETTINGS           = 0x1C41  # IMS ICS user settings: function + raw settings + eOPRT_MODE_* ASCII, 298B v=0x00
LOG_IMS_ICS_PM_CONFIG               = 0x1C42  # IMS ICS PM config: ICS service value/name + RATs + per-unit config list ASCII, 529B v=0x00
LOG_IMS_ICS_NETWORK_CONDITIONS      = 0x1C43  # IMS ICS network conditions: function + WLAN/ICS service, RAT, srv status ASCII, 205B v=0x00
LOG_IMS_ICS_TRM                     = 0x1C44  # IMS ICS TRM state change: function-name + TRM-state ASCII, 129B v=0x00
LOG_IMS_ICS_CALL_STATES             = 0x1C48  # IMS ICS call states: function + call-region strings + SRVCC state ASCII, 428B v=0x00
LOG_IMS_ICS_PDN_STATE               = 0x1C49  # IMS ICS registration/PDN status: function + PDN state/RATs + reg state/cause ASCII slots, 4172B v=0x00
LOG_DS_MUX_CHANNEL_EVENT_19C1       = 0x19C1  # DS MUX (TS 27.010) channel event: DLCI + channel/event names + detail ASCII, 34B+ v=0x01

# NR5G log codes
LOG_NR5G_ML1_MEAS_B897              = 0xB897  # structural
LOG_NR5G_ML1_MEAS_B8AE              = 0xB8AE  # structural
LOG_NR5G_ML1_MEAS_B8B5              = 0xB8B5  # structural
LOG_NR5G_ML1_MEAS_B95B              = 0xB95B  # structural
LOG_NR5G_L1_MEAS_STATUS             = 0xB8C5
LOG_NR5G_ML1_MEAS_DB                = 0xB8CB
LOG_NR5G_ML1_MEAS_DB_UPDATE         = 0xB97F
LOG_NR5G_ML1_ACQ_TIMELINE_B9A6      = 0xB9A6  # NR cell acq timeline: config_id + 7 stage frame/USTMR stamps + target SSB/UL-centre ARFCN, v1 256/272B, v2 264/280B
LOG_NR5G_ML1_HANDOVER_B952          = 0xB952  # PSCell add/change: target C-RNTI+ARFCN+PCI / target cell config, v6/v9, SDX55/65
LOG_NR5G_ML1_ACQ_REQ_B9BE           = 0xB9BE  # NR cell acq request: SSB ARFCN+PCI+band, 32B v1/v2/v4, SDX55/65/72
LOG_NR5G_ML1_ACQ_CONFIRM_B9BF       = 0xB9BF  # NR cell acq confirm: ARFCN+PCI+RSRP/RSRQ, 48B v5/v6, SDX55/65
LOG_NR5G_RX_IU_BINS_B8E6            = 0xB8E6  # RX-IU per-frame: SFN@4 + prev_frame bit15 + 384xu16 bins, 792B v0, SDX62/65
LOG_NR5G_RX_IU_SLAM_CFG_B8C2        = 0xB8C2  # RX-IU slam config snapshot: seq u8@4 + static cfg, 320B v0, SDX62/65
LOG_NR5G_RX_IU_B8B1                 = 0xB8B1  # RX-IU 48B v0: SFN in u16@10 bits 0..9, SDX62/65
LOG_NR5G_RX_IU_SYSTIME_B99B         = 0xB99B  # RX-IU 24B: NR sys_time u32@4 + ref SFN|subframe u16@8, SDX62/65
LOG_NR5G_RX_IU_HISTORY_B87C         = 0xB87C  # RX-IU 15-deep history: 12B hdr + 15x40B + 15x16B, 852B v0, SDX62/65
LOG_NR5G_RRC_OTA_MSG                = 0xB821
LOG_NR5G_RRC_FUNC_TRACE_B82D        = 0xB82D  # RRC function-trace dump at power-down: 105B hdr + Nx59B (name, depth, enter/exit 19.2 MHz ticks), v1, SDX62
LOG_LTE_NR5G_SIGNALLING_ARRAY_B8E5  = 0xB8E5  # 16B hdr + Nx32B block array, v=0x02, SDX55
LOG_LTE_NR5G_SIGNALLING_B8E2        = 0xB8E2  # fixed 232B, v=0x06, seq+marker+tail, SDX55
LOG_LTE_NR5G_SIGNALLING_B843        = 0xB843  # chipset-split: SDX55 78B/v4, SDX62 82B/v5
LOG_LTE_NR5G_SIGNALLING_B89B        = 0xB89B  # hdr+N elements: SDX55 v2/16B, SDX62 v0/8B
LOG_LTE_NR5G_SIGNALLING_B89C        = 0xB89C  # chipset-split fixed: SDX62 36B/v0, SDX55 44B/v1
LOG_LTE_NR5G_SIGNALLING_B8E8        = 0xB8E8  # 12B hdr + N*16B blocks; block_count==(len-12)//16, SDX55
LOG_LTE_NR5G_SIGNALLING_B896        = 0xB896  # byte0=v0, byte2 marker 2/3; 8B hdr + N var sub-records
LOG_LTE_NR5G_SIGNALLING_B868        = 0xB868  # byte0=v4; size split SDX55 36/140 b2=0, SDX62 172/444 b2=3
LOG_LTE_NR5G_SIGNALLING_B8E7        = 0xB8E7  # 8B hdr + N*16B blocks; (len-8)%16==0; flag6/7 size class, SDX55
LOG_LTE_NR5G_SIGNALLING_B860        = 0xB860  # NR5G PDCP UL stats: 76B hdr + num_rb x 128/208B entries, by (minor@0, major@2) version
LOG_LTE_NR5G_SIGNALLING_B812        = 0xB812  # v=0x01; 6B hdr (count@4 u8) + count*6B entries; len==6+count*6, SDX62
LOG_LTE_NR5G_SIGNALLING_B844        = 0xB844  # variable container, byte0 {0x00,0x01}; v0 32 sizes / v1 fixed 1076B; hdr+raw, SDX55+SDX62+SDX65
LOG_LTE_NR5G_SIGNALLING_B84B        = 0xB84B  # variable TLV container, byte0 {0x02,0x04,0x05}; no hdr length field; hdr+raw, SDX55+SDX62+SDX65
LOG_LTE_NR5G_SIGNALLING_B84D        = 0xB84D  # entry array, byte0 {0x00,0x03,0x04}; count@4 u32; len==hdr[v]+count*stride[v], SDX55+SDX62+SDX65
LOG_LTE_NR5G_SIGNALLING_B84E        = 0xB84E  # entry array, byte0 {0x00,0x01}; count@4 u32; len==8+count*11, SDX55+SDX62+SDX65
LOG_NR5G_PDCP_DL_DATA_PDU           = 0xB840  # NR5G PDCP DL Data PDU; 10B hdr(ver/minor/N/M/seq) + M*16B blocks + N*39B elements; size==10+16*M+39*N; byte0 {0x00 RM520N-GL,0x06 RXM-G1/M2000}, SDX6x
LOG_DIAG_1DA2                       = 0x1DA2  # multi-kind report v=0x01; subsystem unresolved (NR5G-ML1 range vs a GNSS_CC name in public tables); u32 kind@4 selects size {5->140,6->156,0->662}
LOG_NR5G_ML1_1DDA                   = 0x1DDA  # NR5G ML1 high-rate 146B fixed v=0x04; counter+config+meas
LOG_PDN_APN_CONTEXT_1CB6            = 0x1CB6  # PDN/APN data-context, 230B fixed v=0x00; embeds APN string
LOG_B3XX_B368                       = 0xB368  # SDX72 NR5G/LTE serving-cell record. v0x3D (FX4200, 2244B) = v0x3B hdr shifted +8 by a u64 Cell Global ID @4 (PLMN TBCD<<36|NCI NR, <<28|ECI LTE), F3 CellDB-print grounded 54/57. v0x3B: 1768B fixed, 4-byte ver dword 0x3B; hdr cell-identity {arfcn@4, pci@8, rat@12 (1=LTE/2=NR5G), band@16} GROUNDED 6/6 via arfcn↔band↔rat consistency + QMI serving-cell (NR-ARFCN 501390 n41) + a black-box oracle ML1 decode; structured front (5 const 04 02 entries) + dynamic tail; not TLV. Seen only on SDX72 (T99W640 v0x3B, FX4200 v0x3D; 543 captures incl. RM520N-GL/SDX62 x125, RM500Q x50 — none emit it); the 0xB36x band is generationally split — SDX62 emits 0xB360/0xB364, SDX72 emits 0xB368, never overlapping. Sibling 0xB364=LOG_LTE_NR5G_SIG_B364 (decoded freq-meas) ⇒ 0xB368 ≈ the SDX72-gen LTE/NR5G sig/meas occupant of the same band
LOG_LTE_ML1_CDRX_B36E               = 0xB36E  # SDX72 (FX4200) LTE ML1 connected-DRX cycle record, 116B v=0x04; kind u8@1 {02,12,22}; sys_time u16@2 SFN*10+sf F3-GROUNDED; kind 0x22 cadence = 320/80 ms long/short CDRX
LOG_LTE_ML1_SF_BATCH_B370           = 0xB370  # SDX72 (FX4200) LTE ML1 per-subframe batch, 624B v=0x02; hdr sys_time u16@1 F3-GROUNDED (pdcch_sf_irq fr/subfn), seq u16@4; 10 x 60B 1-ms entries
LOG_GNSS_EPOCH_DETAIL_1DB6          = 0x1DB6  # SDX72 (FX4200) GNSS measurement-epoch per-signal detail, v3; 17B shared hdr (fcount/gps_week/gps_tow_ms F3-GROUNDED) + n x {112B sub0 | 37B sub1}; NOT NR5G ML1 despite the range
LOG_GNSS_EPOCH_SCALAR_1DB7          = 0x1DB7  # SDX72 (FX4200) GNSS measurement-epoch per-signal scalar, v3; 17B shared hdr + 32B local_ms block (== 0x60 EVENT_GNSS_TLE_TIME_UPDATE_C +5 ms) + n x {sig id, f32}
LOG_GNSS_EPOCH_VALUES_1E03          = 0x1E03  # SDX72 (FX4200) GNSS measurement-epoch per-signal 8 x f32, v1; 17B shared hdr + n x 36B; sub_id {1,2}
LOG_LTE_ML1_PAGING_OCCASION_B373    = 0xB373  # SDX72 (FX4200) LTE ML1 idle paging-occasion/DRX-wake, 68B ver dword 1; sys_time u32@4 F3-GROUNDED; kind 0x0010 = one record per PO (640 ms = SIB2 rf64, PO+4 ms vs 0xB0C0 PCCH)
LOG_NR5G_ML1_B835                   = 0xB835  # NR5G ML1 var record v=0x00; 20B hdr, slot_value@16 keyed by (subtype,freq/slot)
LOG_NR5G_ML1_B834                   = 0xB834  # NR5G ML1 large var meas-dump v=0x00; 16B hdr, up to 8226B
LOG_RF_ATUNER_B8A6                  = 0xB8A6  # RF antenna-tuner / RF-front-end (F3: rfcommon_atuner_*/rfdevice_asm/fem, NOT NR5G ML1); fixed 36B v=0x00; marker 0x02 + sig 01 01 62; state@18 + two (id,flag,u16 counter) tuner-param entries @28/@32, SDX55 rxm-g1/m2000/lv55
LOG_FTM_VER_2_C                     = 0x117C  # 8B header 0x1125 + 3 u16 words; pairs per LTE measurement gap, T77W595 MDM9625
LOG_QMI_LINK_12_RX_PDU              = 0x13A4  # QMUX-framed QMI requests, link 12, shared _qmux_helpers
LOG_QMI_LINK_12_TX_PDU              = 0x13A5  # QMUX-framed QMI responses, link 12, shared _qmux_helpers
LOG_LTE_GRANT_MANAGER_DEDICATED_CONFIGURATION = 0xB165  # ML1 Grant Manager dedicated config (SR / periodic CQI / codebook); the 2017 list's RANDOM_ACCESS_RESPONSE_MSG2_REPORT is refuted in the name index, the RAR is 0xB168
LOG_LTE_ML1_INTRA_FREQ_CELL         = 0xB191  # v=0x01 108B; EARFCN u16@4 F3-grounded, cell-array tail opaque
LOG_SECURITY_SSL_HSP_CLIENT_HELLO   = 0x10B0  # TLS ClientHello struct, 91B v=0x00; 10-slot u16-LE suite array + count; F3 10/10
LOG_SECURITY_SSL_HSP_SERVER_HELLO   = 0x10B1  # TLS ServerHello struct, 71B v=0x00; F3 10/10
LOG_RESERVED_BOOT_1C84              = 0x1C84  # name table: RESERVED; boot-time record 540B v0x02 / 10B v0x05, body all zero 21/21; NOT NR5G ML1


# ── Name resolution (single-sourced for every generated diag-log list) ──
#
# Every tool that emits a list or table of DIAG log codes resolves the log's
# human name through ``display_name()`` below, so the rule "the canonical /
# Android source-code name, or the parser's own name if it is more specific"
# is applied identically everywhere.
#
# This module is intentionally dependency-free (pure constants, no imports),
# so these helpers can even be loaded in ISOLATION (importlib from this file
# path) by text-scan tools that deliberately avoid importing the parser
# registry; they still get the canonical ``LOG_*`` names.


def _hex_forms(log_code: int) -> frozenset[str]:
    """Lowercased spellings of a code that count as "just the bare code".

    A parser whose registered ``name`` is literally its own hex code (the
    common default) is NOT treated as a "more specific" name; these are the
    forms it is matched against.
    """
    return frozenset({
        f"0x{log_code:04x}", f"0x{log_code:x}",
        f"{log_code:04x}", f"{log_code:x}", str(log_code),
    })


def constant_name(log_code: int) -> str:
    """The canonical / Android DIAG constant for ``log_code``, or ``''``.

    Returns the ``LOG_*`` symbol used by the vendor log viewer and the
    Android diag headers (e.g. ``LOG_LTE_ML1_DL_STATS``). When several constants map to the same
    code (a canonical name plus a legacy alias — see ``_LEGACY_ALIASES``),
    the canonical name wins; an alias is returned only when it is the sole
    mapping.
    """
    fallback = ""
    for name, value in globals().items():
        if (name.startswith("LOG_")
                and isinstance(value, int)
                and value == log_code):
            if name in _LEGACY_ALIASES:
                fallback = fallback or name
                continue
            return name
    return fallback


def _short_label(log_code: int, description: str) -> str:
    """A concise human label pulled from a parser ``description``.

    Most parsers carry no ``LOG_*`` constant and default their ``name`` to the
    bare hex code, but their ``description`` gives the parser's own label.
    Descriptions in this codebase conventionally open ``0xXXXX — <label> …``
    or ``LOG_FOO (0xXXXX) — <label> …``; this strips that leading code token
    and returns the label up to the next separator, length-capped.
    """
    s = (description or "").strip()
    if not s:
        return ""
    # Strip a leading code / LOG_ token followed by a separator.
    for sep in (" — ", " -- ", " - ", ": ", " "):
        idx = s.find(sep)
        if idx == -1 or idx > 40:
            continue
        head = s[:idx]
        hl = head.lower()
        if hl.startswith("0x") or head.upper().startswith("LOG_") or f"0x{log_code:04x}" in hl:
            rest = s[idx + len(sep):].strip()
            if rest:
                s = rest
            break
    # Cut the label at the first downstream boundary.
    cuts = [i for i in (s.find(c) for c in (" — ", " -- ", " (", "; ", ". ")) if i != -1]
    if cuts:
        s = s[:min(cuts)].strip()
    s = s.rstrip(" ;:.,")
    if len(s) > 60:
        s = s[:59].rstrip() + "…"
    return s


def display_name(log_code: int, entry=None) -> str:
    """Human-facing name for ``log_code`` in any auto-generated list.

    Resolution prefers the parser's own name when it is more specific, else
    the canonical / Android source-code name:

      1. The parser's own ``name`` (``entry.name``) when it's more specific
         than the bare hex code — the parser's chosen identifier, e.g.
         ``GnssSvInfo163D``, ``MePositionFix14D8``.
      2. The canonical / Android ``LOG_*`` constant (``constant_name``).
      3. A concise label from the parser ``description`` (``_short_label``) —
         covers the majority of codes, which have no constant and a hex
         ``name`` but a meaningful description.
      4. ``0xXXXX`` as a last resort (no name known anywhere).

    ``entry`` is any object exposing ``.name`` / ``.description`` attributes
    (e.g. a ``registry.ParserEntry`` or a lightweight shim built from a
    text scan) or ``None`` when the caller has only the code.
    """
    name = (getattr(entry, "name", "") or "") if entry is not None else ""
    if name and name.strip().lower() not in _hex_forms(log_code):
        return name
    const = constant_name(log_code)
    if const:
        return const
    desc = (getattr(entry, "description", "") or "") if entry is not None else ""
    label = _short_label(log_code, desc)
    if label:
        return label
    return f"0x{log_code:04X}"
