# Changelog

Changes to diaggrok's public decoders that can affect code reading their output.
A parser's record shape is part of the public interface: renamed, removed or
re-typed fields are listed here, even when the new decode is more correct.

Releases are tagged `vYYYY.M.D` from `v2026.11.8` on (earlier tags are
zero-padded, `vYYYY.MM.DD`), so a tag reads exactly like the version PyPI
shows. Releases before this file existed (`v2026.08.05`, `v2026.08.23`) carry
no entries.

## v2026.12.23

204 log codes: seven LTE L1 parsers are added (six LL1, one ML1).

| record | what it decodes |
|---|---|
| `Diag0x1850` | Parser `v8`. A version `0x04`, `0x05`, `0x06` or `0x0F` record that was cut short is now refused in every case. Before, one whose table entries had moved out could still parse with bytes missing. |
| `Diag0x163F` | Parser `v8`. New field `slot_fcn`: the GLONASS frequency channel (-7 to +6, -8 for an unused slot) of each of the twelve slots that `meas_block_a` / `meas_block_b` measure. Records with all twelve slots in use are now decoded; their measurement blocks were `None`. |
| `Diag0x1350` | Parser `v11`. Two more layouts of version `0x06` are decoded; both returned `None` before. `Diag0x1350V6Hdr` (85 B, byte 1 = `0x07`; AirCard 791L, MiFi 6620L) is logged during 1xEV-DO acquisition and carries the oscillator temperature in 0.001 °C (`temp_mdegc`); its entry words are raw. `Diag0x1350V6Mdm9600` (Sierra MC7750) carries the temperature in °C, the CDMA band class, channel and downlink MHz, and per slot the VCO value and the rotator accumulator times 4 (`rot_q2`). `Diag0x1350V6` gains `sys_time_ticks`, a clock in 1.25 ms ticks; its other fields are unchanged except `consts_ok` (see Breaking). |
| `Diag0xB133` | 32 B record, versions `0x79` and `0xA1`: per-carrier, per-subframe accumulator words. The field meanings are candidate, not confirmed. |
| `Diag0xB315` | 56 B record, versions `0xB6` and `0xB7`: a per-slot event with SFN / slot, a 19.2 MHz USTMR start / end interval and its duration. The event type, category and arguments are raw. Any size other than 56 B is refused. |
| `Diag0xB14A` | Versions `0x01` (616 B and 808 B), `0x16` / `0x65` (808 B), `0x8E` (312 B) and `0xA1` (316 B); any other size is refused. All carry SFN and subframe. `0x8E` / `0xA1` decode LTE CSF spectral efficiency: which of ranks 1 to 4 are filled (`rank_valid`), a wideband word and a 13-slot subband table per rank and codeword (`spectral_efficiency`, bits per symbol), the CSI subband count and a carrier index of 0 to 4. `0x01` / `0x16` / `0x65` expose one row of 16 raw values per resource block group (`rbg_rows`, `live_row_count`); the columns are not named. |
| `Diag0xB13E` | Versions `0x6B`, `0x7A`, `0x8E`, `0xA2`, `0xA3`, `0xA4` and `0xA9`: a 4 B header (entry count and carrier index) and one entry per subframe (36, 40 or 44 B by version) with its SFN, subframe and a 24-bit 19.2 MHz reference timestamp (`ts_ref`, absent on `0x7A`). The carrier index and two flag bits are not confirmed; the rest of each entry is raw. A record whose size does not match its entry count is refused. |
| `Diag0xB30A` | Versions `0x8E` and `0x8F` (28 B) and `0x90` (56 B), each at its one size: a per-subframe timing record. Every version carries the low 24 bits of the 19.2 MHz XO timer (`timer_xo24`) and the flag byte above it (`timer_flags`). `0x8F` and `0x90` also carry the subframe word (`sf_word`), decoded to `sfn` / `subframe` when it is 1..10,239. `0x8F` is the first 28 B of `0x90`. Other words are not named. New fields; the existing ones are unchanged. |
| `Diag0xB12B` | Versions `0x16` / `0x17` (172 B), `0x29` (84 B), `0x65` (204 / 284 B), `0x79` / `0x7A` (96 B), `0xA3` (544 / 684 B), `0xA4` / `0xA5` / `0xA6` (548 B) and `0xAC` (100, 164, 228 or 292 B): the LTE LL1 scheduler record. The 16-bit word after the version byte (`header_word`) is decoded to `sfn` and `subframe`, with a bit packing that depends on the version. `0x65` gives `sfn` only and `0x29` neither. On `0xAC` the 24-bit 19.2 MHz timer value at the subframe is `stmr_sf`. The body is split into fields on every version. `0xA3` to `0xAC` carry one entry per LTE serving cell: the timer value at the subframe boundary (`carrier_timers[].sf_bound`), the cells that have one (`live_carriers`) and the cells whose configuration word is enabled (`enabled_carriers`). The other timer slots, flags and marks are raw values with neutral names. Any other (size, version) pair is refused. |
| `Diag0xB110` | Any record of at least 24 B; there is no version byte. It is the LTE ML1 message-router log: a log prefix with the low 24 bits of the 19.2 MHz QTimer (`seq_id`), then the logged message's 16 B header with its message ID (`sub_id`, the type nibble in `version`, `flag_a`), sender (`field_b`), priority (`sub_record_tag`, always `0x7F`), a flag (`flag18`) and the 32-bit send QTimer (`field_c`), plus a header family (`cohort` A, B or C). On four family-A message types the LTE `sfn` and `subframe` of the message's action time are decoded. A form that logs a pointer instead of the message is `cohort` P with `obj_ptr`. The message bodies are raw (`body_size`). An unattested header is refused. |
| `Diag0x5066` | Parser `v4`. The 30 B record of MDM9x15 modems (Foxconn T77W595, Sierra EM7355) is decoded; it returned `None` before. It is the 26 B layout plus one word, `metric`, which is the SCH SNR on the T77W595 and always 0 on the EM7355. Every 30 B record seen is a failed decode, so BSIC and frame number are untested on this size. |
| `Diag0xB823` | Parser `v13`. Version `0x00` (46 B, TCL MW513U, SDX62) is decoded: PCI, both NR-ARFCNs, bandwidths, NCI, TAC and band. This firmware overlaps the PLMN and the NCI in one 64-bit word, so the word is given raw as the new field `cell_id_merged`. `ncgi_nci` holds the full 36-bit NCI and no PLMN is reported. Only two records of one cell have been seen. |
| `Diag0xB8B5` | Parser `v8`. The 140 B record of the TCL MW513U (SDX62) is accepted: the version 3 header with no entries, then 128 bytes given raw as the new field `slots_raw`. All five records seen are idle, so nothing in those bytes is named. |
| `Diag0xB9B9` | Parser `v5`. Version `0x03` (64 B, TCL MW513U, SDX62) is decoded with the same fields as the 64 B version `0x02` record. |
| `Diag0xB8C8` | Parser `v8`. The body is read as a nested TLV on both versions (`0x00` and `0x02`). New fields: `elements` (one per 0.5 ms slot, each with `sfn`, `slot`, `elem_rev`, the raw parts of the timing word and the raw body `words`), `num_elements`, `num_markers`, `tiled`, `spill` and, on version `0x00`, `timestamp` (a 19.2 MHz counter). A version `0x00` record whose body does not tile, or whose header word is not `0x00020000`, is refused. The old fields stay but are not what their names say: `record_descriptor` and `trigger_config` are TLV headers (`0x02`) or the two halves of `timestamp` (`0x00`), and `num_triggers` is a size quotient. Use `num_elements`. |
| `Diag0xB8C9` | Parser `v9`. The body is read as the same nested TLV. New fields: `elements` (one per 0.5 ms slot, each with `sfn`, `slot`, `elem_rev`, `chain_mask` and one entry in `blocks` per active receive chain, carrying that chain's RSSI as `rssi_q7` and `rssi_dbm`), `num_elements`, `num_markers`, `tiled`, `spill` and, on version `0x00`, `timestamp`. A version `0x00` record whose body does not tile, or whose header word is neither `0x00020000` nor `0x00030000`, is refused. The old fields stay but are not what their names say: `record_descriptor` and `meas_config` are TLV headers (`0x02`) or the two halves of `timestamp` (`0x00`), `num_cells` is the low nibble of a TLV type byte, and `entries` are fixed 12-byte strides that ignore the TLV framing. Use `num_elements` and `elements`. |
| `Diag0x1482` | Parser `v13`. The record is now decoded in full: it is the same PDSM position report as `0x1383`, so it carries a position (two encodings), GPS and UTC time, altitude, speeds, heading, uncertainties and DOPs. See the Breaking table for the fields that went away. |
| `Diag0x1755` | Parser `v9`. The 414 B version `0x02` record (MDM9205, Quectel BG95-M1) is decoded into `entries`: timestamped oscillator and PMIC temperature sampling events. **The code's description was wrong**: it is a temperature sampling log, not an LTE physical-layer measurement. The other sizes still give version, variant and size only, and keep their old `lte_phy_*` variant labels. |
| `Diag0x1544` | Parser `v14`. The 22 B version `0x01` record is decoded: it marks a QMI client opening or closing (`client_event`, `client_event_raw`, `open_client_count`). |
| `Diag0x147B` | Parser `v12`. The 304 B version `0x06` record (MDM9x35) and the 850 B version `0x0E` record (MDM9205) are decoded. Version `0x06` has only been seen before a first fix, with week `0xFFFF`: its other values are then not readings. |
| `Diag0x1587` | Parser `v9`. Version `0x03` (1218 B, MDM9615) is decoded. It carries the modem's millisecond tick count (`timetick_ms`), not GPS time, so the GPS time fields stay unset. |
| `Diag0x1885` | Parser `v9`. The 30 B form (Inseego FX4200 and M1000) is decoded: header and `slim_time_ms`, the rest raw. |
| `Diag0x1476` | Parser `v31`. A 797 B version `0x02` report sent before the receiver knows the time (week `0xFFFF`, or an empty report) is returned; it raised `ValueError` before. Its position is not a fix, and `gnss_gate` declines it. |
| `Diag0xB8C0` | Parser `v10`. The body is read as a nested TLV on versions `0x00` (new: TCL MW513U, SDX62), `0x07` and `0x08`. `containers` holds everything in wire order. `elements` lists the typed elements, each with `sfn` and `slot`; PDSCH elements also carry `rnti`, `codeword` and the scrambling ID `n_id`, which is the PCI for SI-RNTI and P-RNTI. `num_slots` is the real slot count. `num_cell_configs` keeps its value but is not a count of cells. The rare 4,088 B version `0x08` record that has no container (RM500Q, R500L5) is decoded: `spill` is true, its elements are in `elements` with `container` -1, and `spill_tlvs` keeps the wire order. The record opens with the cut-off tail of earlier data, which is not decoded; `spill_lead_len` is its length. |
| `Diag0xB8C5` | Parser `v9`. The rare 2,568 B version `0x02` record that has no container (RM500Q, R500L5) gives its 79 entries, with `spill` true and `spill_lead_len`; it gave the header only before. On such a record `record_descriptor`, `meas_config` and `num_entries` are read from inside the undecoded lead and mean nothing. |
| `Diag0xB8CB` | Parser `v7`. The rare 2,056 B version `0x02` record that has no container (RM500Q, R500L5) is decoded, with `spill` true and `spill_lead_len`; it returned `None` before. |
| `Diag0xB8DD` | Parser `v7`. Version `0x0B` (644 B, TCL MW513U, SDX62) is decoded. New fields: `pci` on every version, per-chain RSRP (`chain_rsrp_raw`, `chain_rsrp_dbm`) and filtered SNR on versions `0x06` and `0x0B`, and `rf_freq_khz_dup`. `ftl_snr` is linear, with 1024 = 0 dB. |
| `Diag0xB8FF` | Parser `v8`. **The code's description was wrong**: it is the NR downlink receive configuration, not a beam measurement. Version `0x08` (1000 B, TCL MW513U, SDX62) is decoded. New fields: `sfn`, `subframe` and `scrambling_c_init` on every format; on all but the 2944 B format, the tuned carrier (`rx_center_khz`, `rx_bw_index`, `rx_bandwidth_khz`) and the time the configuration was applied (`config_sfn`, `config_half_ms`). The raw words behind them are new fields too: `time_word`, `config_time`, `scrambling_state`, `word_104` and `word_116`. `body_raw` holds the whole record on every format. A 948 B record (Quectel RM520N-GL, SDX62) is accepted; it returned `None` before. It is a 480 B record followed by 468 bytes: the 480 B fields are decoded, `format_layout` is `compact_948_r3`, and the 468 bytes are given raw as the new field `extension_raw`, which `to_dict()` carries on this form only. Only one such record has been seen, so nothing in those bytes is named. |
| `Diag0xB368` | Parser `v8`. The body is decoded: `cells` lists up to 32 recent cells with NR-ARFCN / EARFCN, PCI, RAT and band, and `cell_count` says how many are filled. The other words of each entry are raw. |
| `Diag0xB11C` | Parser `v8`. The 1,060 B record of the Sierra EM7355 (MDM9615) is decoded: SFN, subframe, timing stamps and a 512-tap delay profile (`tap_profile`). It returned `None` before. |
| `Diag0x1D2E` | Parser `v6`. The version `0x02` records of the Inseego FX4200 (SDX72), whose two marker words are 0, are decoded. They returned `None` before. |
| `Diag0xB0C0` | Parser `v44`. Version `0x02` channel type 7 is named `UL-CCCH`. The record had no channel name before, so it could not be framed as GSMTAP. |

### Breaking: removed, renamed, re-typed or re-valued fields

| record | change |
|---|---|
| `Diag0x1350` | Parser `v11`. **Earlier releases could report `consts_ok` False on good records.** On version `0x06` records (`Diag0x1350V6`) the check also required bytes 10 to 12 to be zero, but they are the top of a 48-bit clock and are zero only while it counts from start-up. The check now covers only bytes that are constant, so `consts_ok` changes from False to True on those records. No other field changes value. |
| `Diag0x1482` | Parser `v13`. The three `sig_*_ok` signature flags are removed: they compared bytes that are not format constants. Use `gps_time_consistent`. The other older fields keep their names and values. Records that are not 107, 111 or 115 B now return `None`. |
| `Diag0x1807` | Parser `v8`. **Earlier releases gave wrong rows on 2828 B records** (versions `0x05` and `0x0B`): `meas_rows` was cut on the wrong grid. It is now right, the bytes before it are `pre_rows_raw`, and `array_trailer` is empty. `num_populated` no longer misses live cells. The 3095 B form is accepted, and any size not seen for its version and subtype returns `None`. New: `valid_entries`, `sv_id`, `constellation`, and the receiver's position as `ecef_m` / `medium_ecef_m`. |
| `Diag0x1C8F` | Parser `v7`. **BeiDou satellites and signals were labelled QZSS**; they are now named BeiDou and included in `used_prns`. New: `beidou_svs_used_mask`, `location_flags_mismatch`, `tech_mask_mismatch`. |
| `Diag0x158C` | Parser `v8`. The record is one PMIC ADC conversion result, not GNSS signal statistics. `seq_num` becomes `adc_channel` and `metric_a` / `metric_b` / `metric_c` / `metric_d` become `physical` / `percent` / `microvolts` / `adc_code`. The raw `reserved2` bytes are now four calibration codes: `ref_gnd_code`, `ref_vdd_code`, `ref_625mv_code` and `ref_1250mv_code`. `aux_b45_raw` becomes `cal_present`. `constellation` and `active` are removed: neither described anything in the record. |
| `Diag0xB821` | Parser `v34`. **Earlier releases could report a wrong cell identity.** `ncgi_mcc` / `ncgi_mnc` / `ncgi_nci` are now unset, and absent from `to_dict()`, on two kinds of record. (1) The word holds a PLMN with NCI 0: that PLMN is usually left over from the last SIB1 the modem read and may not belong to the record's cell. Earlier releases gave it with `ncgi_nci` 0, on several SDX62, SDX65 and SDX72 modems. (2) The TCL MW513U (SDX62) overlaps the PLMN and the NCI in the word, and earlier releases could read a non-existent network and a wrong NCI from it. `cell_global_id` still gives the raw word. `Diag0xB823` uses the same rule; no record of it is known to change. |
| `Diag0x163F` | Parser `v8`. `to_dict()` drops `parser_status` and `parser_note`, whose text described the old reading. Every dataclass field stays. |
| `Diag0x1646` | Parser `v9`. The record is a batch of ten TCXO-manager retrievals (crystal and PMIC temperature, rotator value, requesting client), not a GLONASS bandpass report. The old nine-slot framing began 4 bytes late (`0x03`) or 8 bytes late (`0x02`). `GnssRfGloBpSlot` is replaced by `TcxoRgsSlot`: `metric_a` / `state_flag` become `xo_temp_mdegc`, `sentinel` becomes `pmic_temp_mdegc` (`None` when absent), `const1` becomes `rot_uncertainty`, `rf_metric_1` / `rf_metric_2` / `rf_metric_3` become `wwan_curve_rot` / `curve_2_rot` / `rot` (unit 2^-10 ppm), and `slot_marker` is split into `system`, `vco_type`, `uncertainty_type` and `rot_from_curve`. The two calibration-curve states are new: `wwan_curve_state` and `curve_2_state`. On the record, `marker` is now `slot_count`, `timestamp_a` is `timestamp_ms` (`None` before `0x03`), and `timestamp_b`, `size_variant`, `trailer_size`, `constellation` and `band` are removed. `LOG_GNSS_ME_RF_GLO_BP` is now `LOG_TCXOMGR_RGS_RETRIEVAL_LOG`. Version `0x01` (425 B) and the 505 / 509 B records are decoded; an unknown second byte gives `None`. |
| `Diag0xB8CB` | Parser `v7`. `raw_tail` is removed from the child TLVs. It could only be filled by a TLV whose length is not a multiple of 4; a record that holds one, or whose TLV tags do not chain, is now refused. |
| `Diag0xB061` | Parser `v5`. `time_u16` is renamed `c_rnti`: it is the new C-RNTI given at a handover, never a time. |
| `Diag0x1516` | Parser `v6`. In `v00_config` the key `u32_5` becomes `f32_5`, because the value is a float. Versions `0x02` (56 B, MDM9615) and `0x05` (64 B, MDM9x35) are now decoded, as `v02_config` and `v05_config`; they returned `None` before. |
| `Diag0x4179` | Parser `v14`. `tasks_capped` is now true only at exactly 20 tasks. It was also true above 20, but some MDM9600 records hold up to 24. Version `0x04` (MDM9630, AirCard 791L) is decoded, and the new `rx_agc_raw` gives the receiver AGC word on versions `0x04`, `0x05` and `0x08`. |

### New wire versions decoded

- `0xB192` response `v1`, `0xB195` response `v1` and `v2`, `0xB193` subpacket
  `v2` (all MDM9600 generation: Pantech UML290, plus BandLuxe C525 / C505 and
  Sierra EM7355 for `0xB195` `v2`), and `0xB193` subpacket `v57` (SDX62, TCL
  MW513U). **Earlier releases returned wrong values here, not just missing
  ones.** The `0xB192` / `0xB195` forms were read with a newer header, so the
  EARFCN and the cell PCIs were wrong. `0xB193` `v2` gave a wrong EARFCN and no
  cell, and `v57` gave the right EARFCN and no cell.
- `0xB193` `v2` decodes the serving cell's PCI, RSRP, RSRQ and RSSI. Each equals
  the `0xB17F` record beside it on 2,886 of 2,892 pairs. `v57` is `v56`'s layout.
- The `0xB192` / `0xB195` `v1` cell is 40 bytes, not 52, and carries four packed
  measurement words. They are exposed raw as `packed_word4`, `packed_word8`,
  `packed_word12` and `packed_word16` (new fields, `None` on every other
  version), and the `energy*` fields are `None` there. No dBm is claimed.

### Other changed modules

- `hdlc`: a `0x92` frame that reports lost messages is now parsed.
  `parse_qsr_terse_0x92_envelope` read the argument count as two bytes, but the
  second is a count of messages lost since the previous frame, so every frame
  that reported a loss was refused. `Qsr0x92Header` gains `drop_count`. Frames
  that report no loss are unchanged.
- `capture_stats`: `Stats(log_version=reader)` also counts LOG frames per (log
  code, version). `reader(code, payload)` returns `(version, assumed)` for one
  log payload. The counts are in `Stats.log_versions`, the pairs whose version
  is a guess in `Stats.version_assumed`, and `rows(LOG_VERSION)` /
  `top_codes(kind=LOG_VERSION)` read them. A reader that raises is counted in
  `Stats.version_errors` and the frame is still counted everywhere else. The
  module still imports only the stdlib, and without a reader nothing changes.
- `coverage`: three new functions. `version_reader()` makes a reader for
  `capture_stats.Stats` that gives the same pairs as `check`.
  `version_label()` prints a version in hex: `v0x02`, `v0x00030000` for a code
  whose version is a u32, `v0x07?` for an assumed one, `v-` for none.
  `pair_name()` names a log code. ⚠️ `check()` now takes each pair's `name` from
  `pair_name()`: a `LOG_` prefix is dropped (`LTE_RRC_OTA_MSG`), a parser
  description that starts with the code in hex gives its name where it gave
  the hex, and a code with no name gives `""` where it gave `0xXXXX`. A name
  from a description now ends at the first `: `, `; `, ` - ` or ` (`, so it is
  the record's name without its field list (`LTE MAC RACH Trigger`), and a
  description that only says its parser is a stub gives `""`.
- `coverage`: ⚠️ `check()` gives a code the registry marks version-less
  (`version_less`, or the version field `none`) no version, where it read its
  first byte as one. 25 of this release's 204 codes are marked so, `0x117E`
  and `0xB110` among them; `check()` read 23 of the 25 by their first byte. In
  its output such a code is now one pair with `version` `null` and
  `version_assumed` false, where it was one pair per first-byte value. The
  pair's `count` and `bytes` are the code's. `sample` records of each
  first-byte value are parsed, as before, and the pair's `tried`, `parsed` and
  `errors` add them up: `tried` can be more than `sample`, and `parsed some`
  can mean that one first-byte value decodes and another does not. The new
  `version_reader()` returns `(None, False)` for such a code, and
  `version_label()` prints `v-`. A parser registered for one version of a code
  keeps that version. At least two of the 25, `0xB11C` and `0x1980`, have one
  layout that does start with a version; that version is no longer shown, and
  a version of it that the parser refuses now counts against the code's one
  pair (`parsed some`), where it was a pair of its own. ⚠️ `STATUSES` has a
  fifth value, `parser does not decode these records`: the status of a pair
  with no version whose parser decodes none of the records tried. Such a pair
  read `parser does not decode this version`.

## v2026.12.14

197 log codes, the same set as `v2026.12.5.1`: no parser was added or removed.
Twenty-one parsers change their decode. Several records change shape in ways
that can break code reading them (see Breaking). Most of the rest add wire
versions from older chipsets: MDM9600 (Pantech UML290), MDM9615 (Sierra
EM7355), MDM9205 (Quectel BG95-M1) and SDX72 (Inseego FX4200).

This release also re-grounds every decode note on evidence from the record
bytes, the firmware's own debug prints and a black-box decoder's output. Field
names that existed only in another decoder's source are gone, and so are channel
ids nobody saw on the wire (see `0xB821` below).

### Breaking: removed, renamed, re-typed or re-valued fields

| record | change |
|---|---|
| `Diag0xB821` | Parser `v32`. `rrc_rel_min` (byte 5) is renamed `rrc_version_raw`. The pdu_id → channel maps are now built only from ids observed on the wire, each pinned by a byte-identical decode against a black-box decoder plus a strict UPER round trip. An id that is no longer mapped gives an empty channel name. See the table below. |
| `Diag0x18AE` | Parser `v15`. Event `0x08` no longer emits `sfn_counter` / `sched_data`. Bytes 3..7 of that event are the GetTic tic count, already emitted as `gettic_tic`. Every other event keeps the split. |
| `Diag0xB823` | `rel_major` is renamed `version_major`. |
| `Diag0x506A` | `dc_offset_i`, `dc_offset_q`, `freq_offset`, `timing_offset` and `snr` become raw `word_12` … `word_20`. `gain_state` is renamed `gain_range_index`, and `snr_coarse` becomes `field_26`. The old names were not grounded on any evidence diaggrok can show. |
| `Diag0x506C` | As `0x506A`: `word_12` … `word_20` and `gain_range_index`. `channel` becomes `header_byte0`. |
| `diaggrok.codes` | `LOG_GNSS_SV_AGGREGATE` (`0x1544`) is renamed `LOG_QMI_MCS_QCSI_PKT`: the record is a QMI CSI packet log. `LOG_GNSS_RF_STATS` (`0x158C`) is renamed `LOG_XO_ADC`: the firmware prints it as PMIC ADC conversion results. |
| `diagcensus` | The capture-join option is now `--oracle-pcap` (the old tool-named option is gone), and the `Census` fields are `oracle_join`, `oracle_unmatched` and `oracle_frames`. `diagcensus oracles` is not part of the public build. |

`Diag0xB821` channel ids, per wire version:

| version | no longer mapped | newly mapped |
|---|---|---|
| `v0x07` | the whole map (1..10) | |
| `v0x09` | 7 `UL-CCCH1`, 9 `RRC-RECONF`, 10 `RRC-RECONF-COMPLETE` | 25 `RADIO-BEARER-CONFIG` |
| `v0x0C` | 3 `DL-CCCH`, 4 `DL-DCCH`, 6 `UL-CCCH`, 7 `UL-CCCH1` | |
| `v0x0E` | 2 `BCCH-DL-SCH`, 3 `DL-CCCH`, 4 `DL-DCCH`, 6 `UL-CCCH`, 7 `UL-CCCH1`, 8 `UL-DCCH` | 28 `RADIO-BEARER-CONFIG` |
| `v0x11` | 7 `UL-CCCH1` | 29 `RADIO-BEARER-CONFIG` |
| `v0x13` | 3, 4, 6, 7, 8, 9, 10 (only 1 `BCCH-BCH`, 2 `BCCH-DL-SCH` and 5 `PCCH` remain) | |
| `v0x17` | 5 `MCCH`, 8 `UL-CCCH1` | 11 `RRC-RECONF`, 36 `RADIO-BEARER-CONFIG` |
| `v0x1A` | 5 `MCCH`, 8 `UL-CCCH1`, 12 `RRC-RECONF-COMPLETE` | 36 `RADIO-BEARER-CONFIG`; standalone SIBs 19..22 (`SIB2`..`SIB5`) |

### New wire versions decoded

Each of these returned `None` before.

| code | version | device / chipset | notes |
|---|---|---|---|
| `0x1476` | `v0x00` | Pantech UML290 (MDM9600) | header; the trailer is kept raw in `v0_trailer_raw`. Every record seen is a no-fix seed report, so no position is emitted as a fix |
| `0x147B` | `v0x03` | Sierra EM7355 (MDM9615) | adds the Cell-DB position, `cd_lat_deg` / `cd_lon_deg` / `cd_alt_m` |
| `0x147C` | `v0x01`, `v0x03` | UML290 (MDM9600), EM7355 (MDM9615) | header |
| `0x147D` | `v0x09` | Inseego FX4200 (SDX72) | 46 B-stride form |
| `0x147E` | `v0x03` | EM7355 (MDM9615) | 321 B |
| `0x148A` | `v0x00`, `v0x03` | UML290 (MDM9600, 114 B), EM7355 (MDM9615) | |
| `0x14FD` | `v0x01` | EM7355 (MDM9615) | 194 B |
| `0x15BD` | `v0x01` | EM7355 (MDM9615) | 10 × 27 B sub-records in `v1_sub_records` |
| `0x1636` | `v0x01` | EM7355 (MDM9615) | a GPS-only notch bank |
| `0x18AB` | `v0x08` | Quectel BG95-M1 (MDM9205) | a FEST record |
| `0x18AE` | `v0x07` | BG95-M1 (MDM9205) | events `0x08` (GetTic) and `0x0C` |
| `0xB0C0` | `v0x01`, `v0x06` | UML290 (MDM9600), Sierra EM7305 / EM7355 (MDM9x15) | `v0x06` on the 17 B header, with its full channel enum |
| `0xB115` | `v0x02` | EM7355 (MDM9615) | |
| `0xB17F` | `v0x01` | UML290 (MDM9600) | |
| `0xB180` | `v0x02` | UML290 (MDM9600) | |
| `0xB196` | `v0x01` | UML290 (MDM9600) | 24 B cell entries |

### Decode changes in existing parsers

| record | change |
|---|---|
| `Diag0xB0C0` | Parser `v43`. `v0x0C` maps channel types 12..15 (`DL-CCCH`, `DL-DCCH`, `UL-CCCH`, `UL-DCCH`). The channel maps are re-derived from wire bytes and agree with the previous tables on every other version. |
| `Diag0xB0C0` / SIB decode | SIB10 and SIB11 (ETWS) are decoded (new module `diaggrok.parsers.lte_rrc_etws`), so a system-information message that carries them no longer ends the SIB walk. They surface as `sib10_etws` / `sib11_etws` on the record. |
| `Diag0x18AE` | `gettic_tic`, `gettic_ms` and `gettic_u32_11` are set on event `0x08` of `v0x04`, `v0x05` and `v0x07`. |
| `Diag0x1CCB` | Accepts any SV count from 1 to 12 (it accepted only three sizes), and warns on every record it drops. |

### Other

- `diaggrok.codes` gains names for log codes seen in the corpus but not yet
  decoded.
- `diaggrok.pii_scan` flags a bare (EARFCN, PCI) pair written beside a cell
  word.

## v2026.12.5.1

A same-day follow-up to `v2026.12.5`: no parser changes, the same 197 log codes.

- **New module and command: `diaggrok.census` / `diagcensus`.** The census tool
  that `v2026.12.5` shipped as `apps/diagcensus` (in the repository only) is now
  part of the package, so `pip install diaggrok` provides the `diagcensus`
  command and `python -m diaggrok.census`. It prints identity-free counts over
  one log code, to help add a wire version diaggrok refuses without sharing the
  capture. See "Helping add a wire version" in the README.
- `apps/diagcensus/` is removed from the repository; its tests are now
  `tests/public_corpus/test_census.py`.

## v2026.12.5

197 log codes, the same set as `v2026.11.28`: no parser was added or removed.
Six parsers change their decode. One record (`0x14DE`) changes shape in ways
that can break code reading it (see Breaking); the other changes add a wire
version, add fields or make the decode more tolerant. The repository also gains
a second app, `apps/diagcensus` (see New app).

### New wire versions decoded

Each of these returned `None` before.

| code | version | device / chipset | notes |
|---|---|---|---|
| `0x1855` | `v0x05` | Orbic R562L5 (SDX62) | IPA filter rules, layout B |
| `0x1856` | `v0x05` | Orbic R562L5 (SDX62) | IPA routing rules, layout B |

### Breaking: removed, renamed, re-typed or re-valued fields

| record | change |
|---|---|
| `Diag0x14DE` | `gps_time_bias` and `gps_clock_time_unc` are `float` (they were `int`): the two slots are float32, like their GLONASS twins. `gps_time_bias` is in ms and `gps_clock_time_unc` in ns. As integers they read as values around 1e9. |
| `OemdreSv` (`0x14DE` 112 B slots) | `direction_valid2` is removed. `reserved_v2` is `bytes \| None` (it was `int \| None`): the 3 raw bytes at +73..+75, which sit *before* `direction_valid`; `to_dict()` emits it as hex. `direction_valid` is now read from +76 (it was +73) and can read differently. 109 B slots are unchanged. |

### Decode changes in existing parsers

| record | change |
|---|---|
| `Diag0x1C6C` | A tag whose `/>` is missing now ends at the next `<`, so the following element is no longer swallowed (290 of 31,021 audited records). A tag cut off by the 511 B text cap is not decoded as an element. The `nam=` spelling of the name attribute is read as `name`. |

### Fields added

| record | added fields |
|---|---|
| `Diag0x158C` | `aux_b45_raw` (u8 at offset 45, raw; equals `flags & 1` on every record seen) |
| `Diag0xB062` | `counter` (the envelope's u16 at [2:4], raw; the name the `0xB192` / `0xB195` siblings use) |
| `Diag0x1C6C` | property `text_bytes` (the body as raw bytes; not a `to_dict()` key) |

### Other changes

- `diaggrok.codes` names more log codes: HDR (1xEV-DO) RF / searcher codes
  `0x15BF`, `0x15C9`, `0x15CE`, `0x15CF`, `0x15D1`; CDMA 1X firmware searcher
  codes `0x1605`, `0x1608`, `0x1609`; NR5G RX-IU codes `0xB87C`, `0xB8B1`,
  `0xB8C2`, `0xB8E6`, `0xB99B`. Names only: none of them has a parser.
- `diaggrok.pii_scan` treats the Luhn-valid synthetic IMEI `123456789012347` as a
  placeholder, like `123456789012345` and `000000000000000`.

### New app

`apps/diagcensus` (in the repository, not the PyPI package) prints identity-free
counts over one log code: header-length fit per candidate layout, channel-byte
counts and optional oracle-pcap / tshark cross-checks. Its output can be pasted into
a public issue to help add a wire version diaggrok refuses, without sharing the
capture. See its README.

## v2026.11.28

197 log codes, the same set as `v2026.11.8`: no parser was added or removed.
More than 50 parsers change their decode, most of them to read the 42 wire
versions that were rejected before (below). A few record shapes change in ways that can break
code reading them (see Breaking); every other shape change adds fields or
record types. Six modules are new outside the parsers (see New modules).

### New wire versions decoded

Each of these returned `None` before.

| code | version | device / chipset | notes |
|---|---|---|---|
| `0x1476` | `v0x1E` | Inseego FX4200 (SDX72) | position report, the `v26` path (1245 B + N x 30 B) |
| `0x1477` | `v0x02` | Inseego FX4200 (SDX72) | GPS L1 measurement, the `v0x00` layout |
| `0x1478` | `v0x06` | Inseego FX4200 (SDX72) | clock state, the `v0x05` offsets; `gal_ms` decoded, `navic_ms` not |
| `0x147B` | `v0x1C` | Inseego FX4200 (SDX72) | 2635 B, the +2-shifted header |
| `0x1480` | `v0x02` | Inseego FX4200 (SDX72) | GLONASS measurement, the `v0x00` layout |
| `0x148A` | `v0x7C` | Inseego FX4200 (SDX72) | 382 B, task block 16 B lower than `v0x68` |
| `0x15BD` | `v0x06` | Inseego FX4200 (SDX72) | 329 B: the `v=3` header + 10 x 32 B sub-records (`v6_sub_records`) |
| `0x1756` | `v0x02` | Inseego FX4200 (SDX72) | BeiDou B1I, the `v0x01` 47 + 118 x N layout (N 0..19) |
| `0x184E` | `v0x07` | Inseego FX4200 (SDX72) | 1905 B: the `v0x05` layout + a 764 B opaque `tail` |
| `0x1850` | `v0x0F` | Inseego FX4200 (SDX72) | the `v4`-`v6` grammar behind an 8 B `hdr_ext` |
| `0x1855` | `v0x0F` | Inseego FX4200 (SDX72) | IPA filter rules, layout B |
| `0x1856` | `v0x0F` | Inseego FX4200 (SDX72) | IPA routing rules, layout B |
| `0x1886` | `v0x02` | Inseego FX4200 (SDX72) | Galileo, 30 B header + N x 71 B slots; `parser_format` `sdx72_gal_v2` |
| `0x18AE` | `v0x09` | Inseego FX4200 (SDX72) | GTS time record grown to 85 B (`gts_raw_75_85`) |
| `0x18F5` | `v0x02` | Inseego FX4200 (SDX72) | QZSS/SBAS, the `v0x00` layout; `variant` ends `_v02` |
| `0x19EB` | `v0x02` | Inseego FX4200 (SDX72) | GPS L5, the `v0x01` layout |
| `0x1C60` | `v0x02` | Inseego FX4200 (SDX72) | Galileo E5a, header only (N = 0); its Tunc is stored in ms and scaled to `clk_tunc_ns` |
| `0x1C8F` | `v0x12` | Inseego FX4200 (SDX72) | 2287 B: the `v0x0a` layout, tail 2 B later, 45 B raw extension |
| `0x1C90` | `v0x07` | Inseego FX4200 (SDX72) | 6693 B, the `v0x06` layout |
| `0x1CB2` | `v0x03` | Inseego FX4200 (SDX72) | 17 B header (`nmea_group` at [9:13]) + NMEA block |
| `0x1CC6` | `v0x02` | Inseego FX4200 (SDX72) | BeiDou B1C, the `v0x01` layout |
| `0x1CCB` | `v0x02` | Inseego FX4200 (SDX72) | QZSS/SBAS L1, the `v0x01` layout |
| `0x1CCC` | `v0x02` | Inseego FX4200 (SDX72) | GPS L1, the `v0x01` layout |
| `0x1CE1` | `v0x02` | Inseego FX4200 (SDX72) | QZSS/SBAS L5, header only (N = 0) |
| `0xB116` | `v0x16` | Inseego FX4200 (SDX72) | the 48 B `v0x15` four-slot grammar |
| `0xB196` | `v0x2A` | Inseego FX4200 (SDX72) | the `v0x29` 40 B cell; only the first `num_cells` slots are decoded |
| `0xB368` | `v0x3D` | Inseego FX4200 (SDX72) | 2244 B: an 8 B Cell Global ID (`cgi_raw`) ahead of the `v0x3B` header |
| `0xB18F` | `v0x39` | Foxconn T99W640 (SDX72) | the `v0x36` layout with a 4 B tail (48 + 28 x n B) |
| `0x1383` | `v0x07` | Foxconn T77W676 (MDM9240) | 142 B, the `v0x05` layout + one tail byte |
| `0x18AB` | `v0x01` | Foxconn T77W676 (MDM9240) | 140 B: subtype 3 FEST window, subtype 1 GNSS-ME time |
| `0x18AC` | `v0x00` | Foxconn T77W676 (MDM9240) | 70 B, byte-identical to `v0x01` (`v1_cells`) |
| `0x192A` | `v0x01` | Foxconn T77W676 (MDM9240) | 2992 B RX-AGC event log, a new struct (`Diag0x192AV01`) |
| `0x1478` | `v0x01` | Netgear AirCard 791L (MDM9x35) | 116 B; `bds_ms` is read at offset 75 on this version |
| `0x147C` | `v0x04` | Netgear AirCard 791L (MDM9x35) | 2329 B, the packed header only (`fcount`, `fcount_ref`) |
| `0x163D` | `v0x02` | Netgear AirCard 791L (MDM9x35) | 59 B, the 60 B `v0x03` form without byte 59 (`metric_59` is `None`) |
| `0x148A` | `v0x04` | Netgear AirCard 791L (MDM9x35) | 288 B, the `v0x05` geometry measured on its own records |
| `0x1587` | `v0x09` | Netgear AirCard 791L (MDM9x35) | 41 B / 85 B pairs at 1 Hz; header only (no 115 B fix-detail record on this version, so HEPE and altitude stay unset) |
| `0x14D8` | `v0x00` | TCL MW513U (SDX62); also Inseego FX4200 (SDX72) | 84 B named-sensor form (`Diag0x14D8V00`) |
| `0x1874` | `v0x0B` | TCL MW513U (SDX62) | 50 B, the `v0x0c` layout (`Diag0x1874V0c`) |
| `0xB826` | `v0x0A` | TCL MW513U (SDX62) | the `v0x09` encoding, no trailer |
| `0xB821` | `v0x13` | Orbic R562L5 (SDX62) | the `v17` header + one byte before the PDU (header 32 B) |
| `0xB826` | `v0x0E` | Orbic R562L5 (SDX62) | 29 B combo head + 8 B entries + trailer |

`0x1980` also decodes its large forms, which were rejected before:
`[version, capacity, 0, 0]` + n entries. `v0x03` (LM960, SDX20) entries are
DPD job results with named fields (`Diag0x1980V3`); `v0x04`, `v0x05` and
`v0x06` (SDX50M to SDX72) are framed into raw entries (`Diag0x1980DpdBatch`).

### Breaking: removed, renamed, re-typed or re-valued fields

| record | change |
|---|---|
| `Diag0xB0C0` | `aux_b3_raw` is removed: the `v20` byte 3 is the radio bearer and is now `radio_bearer_id`. `bearer_word_lo` is removed: on version 25 and up, bytes 3 and 4 are the NR RRC release and version, now `nr_rrc_release`, `nr_rrc_ver_major` and `nr_rrc_ver_minor`. |
| `Diag0xB0C0` | `rrc_ver_major` / `rrc_ver_minor` keep their names and type but not their values: they are now the high and low nibble of byte 2 on every version (e.g. `0x21` reads `2` / `1`). They were the whole bytes 2 and 3 on every version except `v20`, where they were `None`; byte 3 was the radio bearer. `to_dict()` now also emits them on `v20`. |
| `Diag0xB0C0` | `radio_bearer_id` is now set from byte 3 on every version below 25, not only on `v7` and `v24`. |
| `Diag0xB822` | `not_barred`, `dmrs_type_a_pos3` and `scs_common_hi` are `bool \| None`; the `scs_common` and `scs_common_khz` properties and the `to_dict()` key `dmrs_type_a_position` can be `None`. They are `None` when `mib_word` is all zero (a PBCH that carried no MIB; see `mib_present`). |
| `Diag0x1C8F` | `motion_fix_state` is `int \| None` and `velocity_solution_marker` is `float \| None`: `None` on `v0x12`. `v0x0a` values are unchanged; the same bytes are also `location_flags` and `info_flags_raw` on both versions. |
| `0xB826` `v0x09` combo entries | `band` now includes bit 8 from entry byte 1, so the FR2 bands read `257` / `260` / `261` where they read `1` / `4` / `5`. `rat`, `dl_bw_class` and `ul` are decoded (they were `None`). |
| `Diag0xB193` subpacket `v66` | `num_cells` is masked to bits 0-2, as on `v60`: a single-cell record read 9 and now reads 1. Its cells now decode (see below). |
| `Diag0xB180` | `cell_count_field` on `v0x05` is the u16 at offset 8 (it was the u8). It reads differently on records with 4 or more blocks. The block-count check is now `word >> 6 == N`, which every corpus record meets. |
| `Diag0x1859` | `version` is the u8 at offset 0 (it was the u32 at [0:4]). Every record that decoded before reads the same value. |
| `Diag0x19DE` slot `0xA127` | the slot is 44 B (it was read as 48 B). On a 1208 B record the slot's `body_raw` is now 40 B and `body_len` 40 where they were 44: the last 4 bytes are the record's zero padding to a multiple of 8, not slot data. |
| `0x1494` `v0x00` | only the exact 558 B record with the `29 23` header decodes. A longer record returned an empty record before; it now returns `None` and logs a warning. |
| `0x18AE` `v0x09` | the event table is closed: an event type it does not list, or a listed event of the wrong size, returns `None` (it decoded before). Every corpus record still decodes. |
| `Diag0x1383` | `tail_raw` is 8 B shorter on every version: it now starts after the UTC time struct, at [103] on `v0x08` and [95] on the others (it started at [95] / [87]). Those 8 bytes are the new `utc_*` fields. |
| return types | `parse_0x14d8` can return `Diag0x14D8V00`, `parse_0x192a` `Diag0x192AV01`, and `parse_0x1980` `Diag0x1980V3` or `Diag0x1980DpdBatch`. `0x1874` `v0x0B` returns `Diag0x1874V0c` with `version == 0x0B`. Code that dispatches on the record type sees these types. |

### Decode changes in existing parsers

- `0xB0C0`: the `v0x09` channel map adds 12-15 (DL-CCCH, DL-DCCH, UL-CCCH,
  UL-DCCH) and the `v0x0D` map adds 2 and 5-8 (BCCH-DL-SCH, DL-CCCH, DL-DCCH,
  UL-CCCH, UL-DCCH), so those records get a `channel_name` and an RRC decode
  instead of hex. The unmasked header word is kept as `sfn_subfn_raw`.
- `0xB193` subpacket `v66` (Inseego FX4200, SDX72): the cells decode, on the
  `v60` family's 144 B cell. These records decoded before as a header with
  no cells, and `num_cells` now masks off the flag bit as on `v60` (a
  single-cell record read 9, it reads 1).
- `0x1D2E`: the `v0x01` marker bytes [38] / [39] and the `v0x02` tag bytes are
  no longer gated as constants. 24 records that were rejected now decode.
- `0xB821`: `to_dict()` adds `rrc_ver_major`, `rrc_ver_minor` and
  `rrc_version` (the nibbles of `rrc_rel_min`) on every version.
- `0x1C90`: constellations 4 (`QZSS`) and 5 (`BEIDOU`) and signal bits 11
  (`QZSS_L1CA`) and 16 (`BEIDOU_B1I`) have names.
- `0x1859`: records whose byte 2 is `0xFF` decode (they were rejected).
  Bytes 1 and 3 must be zero and byte 2 `0x00` or `0xFF`.
- LTE NAS ESM decode (`0xB0E2`, `0xB0E3` and the ESM containers of `0xB0EC` /
  `0xB0ED`): PCO and ePCO are walked into their TS 24.008 containers, as the
  new keys `pco` / `epco`, beside the existing `pco_hex` / `epco_hex`.
- NR SI decode (`0xB821` BCCH-DL-SCH): an SI message that starts with an
  empty SIB3 no longer stops the walk at `sib3`; the SIBs after it decode,
  and `sib3_empty` is `True`.
- `0x1980`: a large form that does not tile its rule returns `None` and logs
  a warning with the reason.
- `0x1455`: `flags` is a per-firmware constant, not one fleet value; `0x09`
  (Sierra MC7700) and `0x0C` (SIMCom SIM7600NA) records decode, where they
  were rejected. Any other value is still rejected.
- `0x19DE` `v1`: the 120 B single-GPS-slot form and the 728 B two-slot form
  (Inseego FX4200, SDX72) decode, where they were rejected. A record must now
  end in zero padding to a multiple of 8.
- `0x18AE` `v0x09`: events `0x0f` (11 B) and `0x12` (45 B) are size-checked.
- `0x1756` `v0x01` (Sierra EM9291): records with up to 26 SV slots decode
  (the limit was 14). A post-reboot epoch carries 26 direction-only SVs.
- `0xB800`, `0xB80A`, `0xB80B`, `0xB0E2`, `0xB0EC` and `0x14D8` declare
  `ascii_kinds` in their registry entry. Decoding is unchanged.

### Fields added

| record | added fields |
|---|---|
| `Diag0x1478` | `bds_week`, `freq_bias_mps`, `freq_unc_mps`, `glo_n4`, `glo_nt`, `gps_tbias_ms`, `gps_tunc_ms`, `meas_fc_offset` (`v0x01` only, `None` elsewhere) |
| `Diag0x1587` | `meas_fcount`, `gps_msec`, `fcount_2` (the header u32 words at +1, +7, +11; on every version) |
| `Diag0x15BD` | `v6_sub_records` |
| `Diag0x184E` | `tail` |
| `Diag0x1850` | `hdr_ext` |
| `Diag0x1855` / `Diag0x1856` rules | `prio_bit8` (filter rules) / `w2_bit5` (routing rules), on every layout-B rule |
| `Diag0x1859` | `flag_2`, `is_dns_query`, `packet` |
| `Diag0x1886` | `clk_bias_ms`, `clk_tunc_ms`, `freq_bias_mps`, `freq_unc_mps`, `gal_week` |
| `Diag0x1383` | `utc_hour`, `utc_minute`, `utc_sec_x100`, `utc_date` (a decimal `ddmmyyyy` number), property `utc_time_iso`; `to_dict()` keys `utc_hour`, `utc_minute`, `utc_sec`, `utc_date`, `utc_time_iso` (on every version; all zero / `None` when the modem has no time) |
| `Diag0x18AE` | `gts_raw_75_85` |
| `Diag0x1C60` | `clk_tunc_ms` (property and `to_dict()` key) |
| `Diag0x1C8F` | `info_flags_raw`, `location_flags`, `pos_tech_mask`, `tech_mask`, `u32_0x41`, `u8_0x892`, `u8_after_ff`, `v12_extension` |
| `Diag0x1CB2` | `nmea_group` |
| `Diag0x1CE1` | `meas_blk_max` (property and `to_dict()` key) |
| `Diag0x7150` | `rplmn` (property and `to_dict()` key) |
| `Diag0xB0C0` | `nr_rrc_release`, `nr_rrc_ver_major`, `nr_rrc_ver_minor`, `sfn_subfn_raw`; `to_dict()` keys `nr_rrc_version`, `rrc_version` |
| `Diag0xB180` | `subtag`; `neighbors` items: `ftl_off` |
| `Diag0xB368` | `cgi_raw`; properties `cell_id`, `nci`, `eci`, `plmn`; `to_dict()` keys `cgi_raw`, `nci`, `eci`, `mcc`, `mnc` (`None` on `v0x3B`) |
| `Diag0xB822` | `mib_present` (property and `to_dict()` key) |
| `NrSiInfo` | `sib3_empty` |
| LTE NAS ESM decode | `pco`, `epco` |
| `HdlcStats` | `ext_msg_ss_ids_crc_ok` |

New record types: `Diag0x14D8V00`; `Diag0x192AV01`, `RxAgcV01Entry`,
`RxAgcV01Path`; `Diag0x1980V3`, `Diag0x1980DpdBatch`, `DpdJobEntry`,
`DpdRawEntry`.

### Other changed modules

- `codes`: 26 new `LOG_*` constants. None is renamed, removed or re-valued.
- `dlf`: `iter_records` accepts an `mmap.mmap` and walks HDLC and QMDL2
  streams in 1 MiB slices, so a large capture is never read into memory
  whole. pcap detection looks only at the first 8 bytes.
- `hdlc`: `HdlcStats.ext_msg_ss_ids_crc_ok` counts CRC-good `0x79` F3 frames
  per subsystem ID, including those inside a `0x98` envelope.
  `hdlc_unescape` is faster; its output is unchanged.
- `gnss_gate`: a new decline reason, `GPS_DECLINE_FROZEN` (`"frozen_clock"`):
  a record whose own GNSS clock has not advanced over 8 consecutive
  clock-bearing records (`DEFAULT_FROZEN_RUN`), or over more than 3 s of DIAG
  time (`DEFAULT_FROZEN_SPAN_TICKS`), is a re-served position. ⚠️
  `GnssFreshnessTracker` applies it by default, so a stream that only
  re-serves one stale fix is now declined where it was accepted.
  `gps_gate_verdict` takes the new `clock_run`, `frozen_run`,
  `run_span_ticks` and `frozen_span_ticks` keywords; the arm is inert unless
  `clock_run` or `run_span_ticks` is passed.
- `pii_scan`: the reserved TAC value `FFFE` is no longer reported as an
  identifier.

### New modules

- `capture_stats`: statistics of a raw DIAG HDLC capture, finished or still
  growing (`scan_file`, `Tail`, `Stats`, `walk_events`, `encode_frame` /
  `decode_frame`, `crc16`). Stdlib only. `python -m diaggrok.capture_stats`.
- `coverage`: `check(capture)` lists the capture's (log code, version) pairs
  and whether the installed parsers decode each one; `log_name` /
  `log_names`. `python -m diaggrok.coverage`.
- `diag_serv_file`: `DiagServFileReassembler` (and `DiagServRecordType`)
  rebuilds a file the modem serves over the DIAG_SERV (subsystem `0x12`)
  file-read records, such as the build's F3 message hash database.
- `f3`: decodes the firmware's F3 debug messages from a capture: `0x79`
  plaintext, `0x99` terse (with the build's hash database) and `0x9D` trace,
  unwrapping `0x98`; `0x92` frames are counted, not rendered.
  `iter_f3_samples`, `iter_f3_samples_stream`, `iter_f3_records`, `decode`,
  `render`, `read_records`. `python -m diaggrok.f3`.
- `nmea`: dependency-free NMEA 0183: `parse_fix` / `parse_gga` /
  `parse_rmc` for one line (`NmeaFix`), and the stateful `Nmea` for a merged
  `Fix` and a per-constellation `Satellite` table.
- `qsr4`: a reader for the F3 message hash database (`QdbHashDb`) and the
  terse-frame parsers and formatters `f3` uses (`parse_qsr4_terse_frame`,
  `parse_qsh_trace_frame`, `resolve_and_format`, `render_qsh_trace`).

## v2026.11.8.post2

README only. Every link in the README is now a full GitHub URL: PyPI shows the
README as the project page and resolves relative links against pypi.org, so
the `LICENSE` and `CHANGELOG.md` links went nowhere there. The README also
says that `apps/diagreplay/` and `EXTRACT_MANIFEST.json` are in the GitHub
repo and not in the PyPI package. The code is identical to `v2026.11.8`.

## v2026.11.8.post1

README only: the Installation section now says `pip install diaggrok`. The
`v2026.11.8` README still said diaggrok was not on PyPI, and PyPI never lets a
published version's description change, so this post-release carries the fix.
The code is identical to `v2026.11.8`.

## v2026.11.8

First release published to PyPI (`pip install diaggrok`). 197 log codes: the
196 of `v2026.10.31` plus one new parser, `0xB9A6`. No parser was removed.
Three record shapes change in ways that can break code reading them (below);
every other shape change adds fields.

### New log code

| code | name | record type |
|---|---|---|
| `0xB9A6` | NR cell acquisition timeline (per-stage frame and USTMR stamps, RF config id, target cell's SSB and UL-centre NR-ARFCN) | `Diag0xB9A6` |

It is grounded on the firmware's own F3 text for both versions it decodes
(`v0x01`, `v0x02`). Its shared time-word decode ships as
`parsers/_nr_acq_b9be_b9bf.py`, which registers no parser of its own.

### Breaking: removed, renamed or re-typed fields

| record | change |
|---|---|
| `DplRecord` (`0x11EB` and the other DPL codes) | `counter` is removed. The old 24-bit "counter" is two fields: `packet_seq` and `segment`, plus `last_segment` (bool). |
| `Diag0xB8DD` | `slot` is removed: it was mis-modelled. The bits it read are `sfn_word_hi6`. |
| `Diag0x1476` | `num_gps_svs`, `num_glo_svs`, `num_bds_svs`, `total_gps_svs`, `total_glo_svs` and `total_bds_svs` are `int \| None`: `None` on the `v21` form, which does not carry them, instead of a misread number. |
| `Diag0xB825` | `cells` is always a list (`list[dict[str, Any]]`), never `None`; each cell also carries its raw wire words. |
| `Diag0x1886` | `svs` items may also be the new `Sdx55GalSv`. |

### Decode changes in existing parsers

- `0x1886` (GNSS Galileo measurement) decodes the SDX55 variable-length
  variant (`Sdx55GalSv`).
- `0x197F` decodes its 9,244 B capture form (`Diag0x197FCapture`).
- `0xB180` decodes the `v0x04` `8 + N×32` form, picking the stride from the
  record size.
- `0xB063` frames records whose RLC extension the strict layout rejected, and
  marks them `framing_relaxed`.
- `0xB064` decodes subpacket 8 versions 5, 7 and 8.
- `0x18AE` and `0x4177` fix lossy reads: values that were truncated or skipped
  are now exposed (see Fields added).
- `0x1476`: the `v24` / `v26` SV-block tails and the `v21` tail are kept raw.
  A cut MDM9600 record is rejected instead of half-decoded.
- `0x506A`: `to_dict()`'s `tail_raw` is JSON-safe.
- Every record these parsers now drop logs a warning saying why.
- `codes`: `0x4801` is `LOG_WCDMA_RRC_ACQ_SUMMARY_INFORMATION` (it is a WCDMA
  code). `LOG_LTE_CELL_SEARCH_RESULTS` remains as a deprecated alias.

### Fields added

| record | added fields |
|---|---|
| `Diag0x1476` | `sv_block_568_raw`, `sv_block_602_raw`, `sv_block_612_raw`, `sv_pad_566`, `sv_pad_600`, `v21_tail_raw` |
| `Diag0x18AE` | `full_hdr_raw`, `full_trailer_raw`, `gts_raw_25`, `gts_raw_2_6`, `gts_raw_34`, `gts_raw_43`, `gts_raw_52_75`, `gts_raw_u32_48`, `timer_19m2` |
| `Diag0x4177` | `hdr_count`, `hdr_s16`, `hdr_u16_at23`, `hdr_u16_at34`, `hdr_u16_at8`, `hdr_var_raw`, `hdr_word` |
| `Diag0xB063` | `framing_relaxed` |
| `Diag0xB0CD` | `tail_bytes` |
| `Diag0xB0EE` | `guti_plmn_raw` |
| `Diag0xB823` | `tac`, `nr_band`, `rel_major`, `word_22` |
| `Diag0xB825` | `bands`, `blocks` |
| `Diag0xB8DD` | `sfn_word_hi6` |
| `HdlcStats` | `qsh_trace_sub_stream_frames` |

## v2026.10.31

196 log codes: the 191 of `v2026.10.26` plus five new parsers, `0x1377`,
`0x1383`, `0x13C4`, `0x1756` and `0xB181`. No parser was removed, and no
record field was removed, renamed or re-typed: every shape change below adds
fields. One module is new outside the parsers: `ts64_cal.py` (see below).

### New log codes

| code | name | record type |
|---|---|---|
| `0x1377` | CGPS report event log packet (GNSS session events) | `Diag0x1377` |
| `0x1383` | CGPS PDSM extended-status position report (each final, intermediate or seed fix) | `Diag0x1383` |
| `0x13C4` | CGPS measurement-engine time-estimate put (GPS week / ms clock, bias, uncertainty) | `Diag0x13C4` |
| `0x1756` | GNSS BeiDou B1I measurement report (per-SV) | `Diag0x1756` |
| `0xB181` | LTE ML1 intra-frequency cell reselection (serving EARFCN / PCI, per-frequency reselection lists) | `Diag0xB181` |

All five are grounded on the firmware's own F3 text for every version they
decode. `0xB181`'s subpackets must tile the record exactly; a record that does
not is rejected (`None`, with a warning), which no corpus record does.

### `ts64_cal` — capture-clock calibration

`diaggrok.ts64_cal` now ships whenever `0x1476` does. It maps the DIAG ts64
counter to UTC from the capture's own `0x1476` GNSS fixes, fitting the tick rate
rather than assuming it, and applies the GPS-UTC leap-second offset. It is what
`diagmunge-dlf-to-pcap` uses for calibrated pcap timestamps; without it that
tool falls back to a synthetic clock.

### Decode changes in existing parsers

- `0xB18F` (LTE ML1 AdvRx IC cell list) decodes `v0x18` (512 B, MDM9240), which
  was previously rejected: the 34 B head of `v0x20` with 28 B cell slots that
  carry no `dl_bw_rb` / `num_rx_ant_candidate` (both `None` on `v0x18`).
- `0xB18B` (LTE ML1 sleep) decodes the 64 B `v0x01` form (MDM9625) as the 60 B
  form's 16-bit EARFCN + PCI; it previously fell back to an out-of-range 32-bit
  EARFCN. A record one byte short of 64 B is now rejected.
- `0xB0C0` `v0x1e`: connected-mode channels 8..11 decode (the `v26` / `v27` layout).
- `0xB193`: the `v48` / `v59` family uses constant strides.
- `0x1476`: the GLONASS time triplet is decoded on the v13+ and MDM9600 paths too.
- `0x1807`: every f32 site keeps its raw u32 word, so an sNaN lane survives a
  rebuild of the record.
- `0xB823`: bytes [9:17] are a 60-bit NCGI: PLMN (`ncgi_mcc`, `ncgi_mnc`) and
  36-bit `ncgi_nci`, plus `cell_global_id`.

### Fields added

| record | added fields |
|---|---|
| `Diag0x1476` | `clock_block_raw`, `ellipse_sensor_raw`, `failure_code`, `fake_align`, `fix_events`, `hdr_gap_raw`, `pos_count`, `pos_vel_flag`, `pos_vel_flag2`, `post_dop_raw`, `reserved1`; `to_dict()` key `struct_raw` |
| `Diag0x14FD` | `aux1_lat_raw`, `aux1_lon_raw`, `aux2_lat_raw`, `aux2_lon_raw`, `cell_lat_raw`, `cell_lon_raw`, `raw` |
| `Diag0x1526V01` | `aux_b8_27_raw` |
| `Diag0x1807` | `fmt_b30`, `gps_ms_of_week`, `gps_week`, `hb_trailer_word`, `hdr_tail_raw`, `medium_b27_raw`, `medium_body_words`, `medium_fmt_b31`, `medium_fmt_b32`, `medium_word_23` |
| `Diag0x1807FineCell` / `Diag0x1807MeasRow` | `meas_a_word`, `meas_b_word` / `lane_words` |
| `Diag0x1874V0c` | `flag_6`, `flag_11` |
| `Diag0x1C7Cv2Sub*` (8 types) | `entries` (dataclass); `tags` (`to_dict()`) |
| `Diag0xB0C0` | `aux_b3_raw`, `bearer_word_lo` |
| `Diag0xB17F` | `aux_b1_raw`, `aux_word_raw`, `rsrp_avg_word`, `rsrp_word`, `rsrq_word`, `rssi_word`, `squal_word`, `srxlev_word` |
| `Diag0xB18F` cells (`v0x18`) | `raw_10` in place of `raw_14` (the 28 B slot's trailing bytes) |
| `Diag0xB192` | `num_subpackets`, `request_earfcn`, `request_num_cells_flag`, `request_sp_version`; `LteMl1NeighborCellEntry.timing1`; `LteMl1NeighborRequestCell.pci_raw` |
| `Diag0xB193` | `body_raw`, `num_subpackets`, `subpacket_id`, `subpacket_size`; `LteMl1ServingCellMeasEntry.cell_index`, `.pci_word` |
| `Diag0xB195` | `counter`, `request_cells`, `request_header`, `request_sp_version`, `request_trailing`, `response_trailing`; new `LteMl1ConnectedNeighborRequestCell` |
| `Diag0xB821` | `reserved_raw`, `trailing_raw` |
| `Diag0xB823` | `cell_global_id`, `ncgi_mcc`, `ncgi_mnc`, `ncgi_nci` |
| `Diag0xB97F` | `trailing_raw` |

## v2026.10.26

191 log codes: the 187 of `v2026.10.12` plus four new parsers, `0xB169`,
`0xB16A`, `0xB88A` and `0xB8DD`. No parser was removed. Two shared helper
modules are new: `parsers/_pdsm_client_ids.py` and `parsers/_short_form_4b.py`.

### New log codes

| code | name | versions | record type |
|---|---|---|---|
| `0xB169` | LTE ML1 UE Identification Message (MSG3) Report | v0x01 (MDM9x07/9x30), v0x18 (SDX20/24), v0x28 (SDX55 onward); all 12 B | `Diag0xB169` |
| `0xB16A` | LTE ML1 Contention Resolution Message (MSG4) Report | v0x01, 8 B (MDM9x07 to SDX6x) | `Diag0xB16A` |
| `0xB88A` | NR5G MAC RACH Attempt | v0x07 (108 B, SDX55), v0x0a (180 B, SDX62), v0x0e (196 B, T99W640) | `Diag0xB88A` |
| `0xB8DD` | NR5G LL1 FW Serving FTL (frequency-tracking loop) | v0x07 (544 B, SDX55), v0x06 (588 B, SDX62/SDX65) | `Diag0xB8DD` |

`0xB169` / `0xB16A` complete the LTE RACH sequence after `0xB167` (MSG1) and
`0xB168` (RAR). `0xB169` carries the RAR UL grant (TPC, MCS, RIV), the MSG3
PUSCH allocation (start RB, RB count, TBS index, HARQ id) and the MSG3 time.
It is grounded on the RAR transport block in `0xB063`, the TS 36.213 RIV and
TBS tables and the firmware's MSG3 F3 text. `0xB16A` carries the MSG4 time,
the contention-resolution result and the scheduled UL ACK time, grounded on
the firmware's contention-resolution F3 text and FDD HARQ timing.
`modulation_raw`, `grant_flags_raw` and the header bytes stay raw.

`0xB8DD` is one record per NR serving-carrier frequency-tracking-loop update:
SFN/slot, NR-ARFCN, RF frequency in kHz (v0x07), the XO frequency error (Q45
and ppm) and four per-chain FTL SNR words. The frequency error and SFN are
grounded on the firmware's F3 text, the SNR words on `0xB8D8` and the ARFCN on
`0xB97F`. The SNR words are raw: their dB scale is not yet confirmed, so no dB
value is emitted. A record whose size is not its version's exact layout is
rejected (`None`, with a warning).

`0xB88A` is one record per NR random-access attempt, Msg1 through Msg4: preamble, RA-RNTI,
RAR window, the Msg2 RAR (RAPID, TC-RNTI, timing advance), the Msg3 identity
(C-RNTI or the UL-CCCH SDU, decoded as RRC) and the RNTI the UE ends on. The
firmware logs no F3 text for this record, so the layout is grounded on
TS 38.211 / 38.321 identities instead (RA-RNTI, RAR window, cyclic shift, RAPID
echo, Msg3 CCCH against the same capture's `0xB821`). `timing_advance`,
`root_sequence_u` and `rar_ul_grant_raw` are not yet confirmed and are marked
candidate in the module. Fields of a message that never arrived (per
`msg_bitmask`) are `None`, not `0`.

### ⚠️ Breaking: record-shape change in 1 parser

Measured by comparing the dataclass fields of each parser as published in
`v2026.10.12` with this release.

| code | parser | removed | new |
|---|---|---|---|
| `0x1899` | v9 → v10 | `status_byte_2_name` | `sequence` |

`0x1899`: bytes `[1:5]` are one u32 record sequence number. The old reading
treated byte 2 as a small engine-state enum and named it; it is the count's
second byte, so the name map is gone. `counter` and `status_byte_2` are kept
(the sequence's low and second bytes). Long-uptime records that v9 dropped,
because byte 3 was non-zero, now decode.

### Additive field changes

New fields only; no existing field was removed or re-typed.

| code / type | parser | new |
|---|---|---|
| `0x1350` | v8 → v9 | `Diag0x1350V6.cfg_b27` |
| `0x1D2E` | v3 → v4 | `n_groups`, `groups`, `hdr_11_18`; new `TrailerGroup` type |
| `0x4177` | v7 → v8 | `num_peaks`, `peaks_capped`, `freq_word`, `freq_word_prev`, `hdr_i16_at2`, `hdr_const_ok`, `peaks`; new `Diag0x4177Step1Peak` type |
| `0x4179` | v12 → v13 | `freq_word` |
| `0xB0EE` | v3 → v4 | `emm_substate_name` |
| `0xB11C` | v6 → v7 | `sfn` |
| `0xB176` | v11 → v12 | `B176Cell.word8_raw` |
| `0xB17F` | v13 → v14 | `serving_priority`, `srxlev`, `srxlev_raw`, `squal`, `squal_raw` |
| `0xB183` | v12 → v13 | `sfn_tti_start` |
| `0xB193` | v32 → v39 | `LteMl1ServingCellMeasEntry.rssi` |
| `0xB197` | v4 → v5 | `sfn` |

`0xB17F`: the new fields are the cell-reselection (S-criterion) evaluation:
the serving cell's reselection priority and its Srxlev / Squal margins in dB.
`0x1D2E`: records with a trailing group block, which were dropped before, now
decode. `0xB193`: `rssi` is set on the layouts where it is verified and is
`None` elsewhere.

### Decode changes with no shape change

- `0xB193` (v32 → v39): RSRP / RSRQ now decode on subpacket versions 3, 18,
  22, 35 and 41, where they were `None`.
- Older-chipset (MDM9200 / MDM9625) payload versions now decode: `0x14FD`
  (v5 → v6), `0xB0C1` (v3 → v4), `0xB0C2` (v3 → v4), `0xB17C` (v7 → v8),
  `0xB17E` (v6 → v7), `0xB18E` (v16 → v17), and the `0xB197` / `0xB183`
  changes above.
- `0xB180` (v8 → v9): the 32-byte-block sub-layout of payload version `0x04`
  decodes; records it cannot decode are dropped with a logged reason.
- `0x137A` (v1 → v2), `0x1482` (v11 → v12): the record gate is a shared list
  of PDSM client IDs instead of a fixed magic value.
- `0x192A` (v6 → v7), `0x197F` (v1 → v2), `0x1980` (v1 → v2): 4-byte records
  are real events and decode through one shared short-form decoder.
- `0x18AB` (v19 → v24): payload versions 5, 6, 7 and 9 decode as GNSS time
  records.
- `0xB063` (v4 → v5), `0xB064` (v4 → v5): field grounding; same fields.

## v2026.10.12

Same 187 log codes as `v2026.10.04`; no parser was added or removed.

### Added: opt-in lazy parser import

`import diaggrok` imports every parser module up front (about 1.2 s). Set
`DIAGGROK_LAZY_PARSERS=1` before the first import to skip that sweep: only the
parser modules you import yourself are registered. The first lookup of a code
that is not registered, and any listing (`registered_codes()`,
`all_parser_info()`), runs the full sweep then, so results are the same, only
slower on that call. `diaggrok.parsers.load_all()` runs the sweep explicitly.
⚠️ One gap: a per-version override registered in a module you did not import
is not seen, so import every module that registers the codes you decode.
Without the variable nothing changes.

### ⚠️ Breaking: record-shape changes in 2 parsers

Measured by comparing the dataclass fields of each parser as published in
`v2026.10.04` with this release.

| code | parser | removed | new |
|---|---|---|---|
| `0x13C7` | v4 → v5 | `col_peak_value`, `col_peak_value_echo`, `col_peak_energy`, `grid_word12` | `rtc_dwell_ms`, `rtc_dwell_ms_echo`, `code_phase_cx1024`, `doppler_nco_word`, `code_hyp_count`, `noncoh_count`, `threshold`, `cno_x100`, `sv`, `srch_mode`, `grid_cells`, `grid_peak_energy` |
| `0xB821` | v28 → v29 | `slot` | `subframe`, `sfn_stamped` |

`0x13C7`: the old `col_peak_value` / `col_peak_energy` are a dwell RTC in ms and
a Cx1024 code phase, now named `rtc_dwell_ms` / `code_phase_cx1024`. `0xB821`:
the SFN / subframe bit packing was re-derived per payload version against the
DIAG timestamp; the old `sfn << 4 | slot` reading was wrong on every version, so
`sfn` values change too.

### Additive field changes

New fields only; no existing field was removed or re-typed.

| code / type | parser | new |
|---|---|---|
| `0x1526` | v7 → v8 | `aux_b2_raw`, `aux_b8_23_raw` |
| `0x15B2` | v1 → v2 | `heading_raw`, `heading_unc_raw`, `heading_raw_unit` |
| `0x15BD` | v8 → v9 | `V3SubRecord.gps_time_s` |
| `0xB061` | v3 → v4 | `rach_reason_name` |
| `0xB062` | v4 → v5 | `preamble_index`, `preamble_target_power_dbm`, `tc_rnti`, `msg3_grant_bytes`, `msg3_mac_pdu`, `msg3_c_rnti`, `msg3_ccch` |
| `0xB17F` | v12 → v13 | `rsrq_avg` |
| `0xB195` | v6 → v8 | `sp_version`, `num_cells_word`, `sf_counter`; `LteMl1ConnectedNeighborEntry.pci_flags` |
| LTE NAS OTA (`0xB0E2` and siblings) | `0xB0E2` v7 → v8 | `LteNasOtaMsg.esm_message_len`, `attach_accept_tail` |
| LTE RRC SIB2 decode | — | `Sib2AccessParams.ra_response_window_sf`, `max_harq_msg3_tx`, `prach_high_speed_flag`, `prach_zero_correlation_zone_config`, `prach_freq_offset` |

`0xB195`: `num_cells` is now `word & 0x7F` on every layout, replacing a
body-size heuristic, so its value can change on records the old rule misread.

### Decode changes with no shape change

- `0x1476` (v24 → v25): payload versions `0x04` (1151 B) and `0x0B` (2244 B)
  now decode on the compact-header path. They were dropped before.
- `0x14E1` (v5 → v6), `0xB0CD` (v5 → v6): field grounding; same fields.
- `0xB0C0` (v32 → v34): the payload-version `0x07` channel enum is complete.
- `0xB193` (v31 → v32): subpacket version 60 decodes on the v59 layout.
- `registry.check_invariants` uses a `Mapping` result (e.g. `to_dict()`
  output) as the field map. Before, a plain dict passed every invariant
  vacuously. A non-`None` result it cannot convert now raises `TypeError`.

## v2026.10.04

### Added: 124 log codes

New public parsers. These are additive and change no existing record shape:

`0x10BA` `0x11EB` `0x1350` `0x137A` `0x13C6` `0x13C7` `0x1449` `0x1457` `0x1458` `0x145E` `0x1479` `0x1486` `0x148A` `0x14CE` `0x14DE` `0x14E1` `0x156E` `0x15B1` `0x15B2` `0x1755` `0x1807` `0x1832` `0x1850` `0x1851` `0x1852` `0x1874` `0x187B` `0x18AB` `0x18AE` `0x18E8` `0x192A` `0x196E` `0x1C0D` `0x1C46` `0x1C53` `0x1C60` `0x1C6C` `0x1C7C` `0x1CC6` `0x1CC8` `0x1CCB` `0x1CCC` `0x1CE1` `0x1D15` `0x1D20` `0x1D36` `0x4177` `0x5065` `0x5066` `0x506A` `0x506C` `0x5071` `0x507A` `0x507B` `0x512F` `0x7001` `0x7150` `0x7153` `0x7155` `0x7156` `0xB061` `0xB062` `0xB063` `0xB064` `0xB0A3` `0xB0A5` `0xB0B3` `0xB0B5` `0xB0C1` `0xB0C2` `0xB0CD` `0xB0D2` `0xB0E1` `0xB0E2` `0xB0E3` `0xB0EA` `0xB0EB` `0xB0EC` `0xB0ED` `0xB0EE` `0xB114` `0xB115` `0xB116` `0xB11C` `0xB136` `0xB141` `0xB167` `0xB168` `0xB176` `0xB17C` `0xB17E` `0xB17F` `0xB180` `0xB183` `0xB18B` `0xB18E` `0xB18F` `0xB196` `0xB197` `0xB1A7` `0xB1C5` `0xB1F5` `0xB368` `0xB800` `0xB801` `0xB808` `0xB809` `0xB80A` `0xB80B` `0xB80C` `0xB814` `0xB822` `0xB823` `0xB825` `0xB826` `0xB8B5` `0xB8C0` `0xB8C5` `0xB8C8` `0xB8C9` `0xB8CB` `0xB8FD` `0xB8FF` `0xB9B9`

### ⚠️ Breaking: record-shape changes in 21 parsers (`0x4179` is covered separately below)

Measured by comparing the dataclass fields of each parser as published in
`v2026.08.23` with this release. **Removed** fields are gone from the record.
**Re-typed** fields keep their name; `int → int | None` means the field is now
`None` where the record does not carry it. **New** fields are listed so you can
find what replaced a removed one. Most of these parsers moved from a structural
placeholder decode to a grounded one, so a removed field usually has no
one-to-one successor.

| code | parser | removed | re-typed | new |
|---|---|---|---|---|
| `0x117E` | v4 → v6 | `is_compact`, `reserved_2_6`, `len_marker`, `tag`, `timestamp`, `measurement_raw`, `field_52` | — | `fragment_index`, `last_fragment`, `body_len`, `record_kind`, `layout`, `descriptor_tag`, `sv`, `search_mode`, `grid_a`, `grid_n`, `grid_m`, `job_id`, `ms`, `doppler`, `code_phase`, `num_noncoh`, `peak_index`, `peak_bin_idx`, `field_17`, `sample_encoding` |
| `0x1456` | v3 → v4 | `flag`, `state`, `aux6`, `aux7`, `aux8` | — | `tracking_state`, `acq_track_state_change`, `dpo_active`, `dpo_state_change` |
| `0x1478` | v7 → v11 | — | `bds_ms`: `int` → `int | None` | `gal_ms`, `navic_ms` |
| `0x1488` | v3 → v4 | `counter_u32`, `timestamp_u32`, `raw_0`, `raw_1`, `f_measure_0`, `f_variance_0`, `f_hdop_like`, `f_elev_like` | — | `slow_clk_count`, `latch_fcount`, `newl_arg1`, `gps_time_ms`, `gps_time_residual_ms`, `gps_time_unc_ms`, `newl_arg7`, `newl_arg8` |
| `0x1494` | v6 → v9 | — | `type_hi`: `int` → `int | None`, `type_lo`: `int` → `int | None`, `slots`: `list[Slot1494]` → `list[Slot1494 | Slot1494V0]` | — |
| `0x14B0` | v6 → v8 | `counter_block`, `build_marker` | — | `gps_ms`, `gps_week` |
| `0x1589` | v3 → v4 | `vendor_tag`, `record_type`, `variant`, `chunk_3_10`, `marker_10`, `triplet`, `data_density`, `body_raw` | — | `gps_week`, `gps_tow_ms`, `gps_time_valid`, `tick_ms`, `from_state`, `to_state`, `event`, `from_state_name`, `to_state_name` |
| `0x1636` | v2 → v3 | `config_word`, `data_density`, `body_raw` | — | `rtc_ms`, `xo_offset_ppm_q20`, `header_word_5`, `banks`, `trailer_raw` |
| `0x1837` | v4 → v5 | `timestamp`, `session_marker`, `counter_a`, `counter_b`, `reserved_zero_1`, `reserved_zero_2`, `seq_num` | — | `position_report_time_ms`, `report_seq`, `horizontal_confidence_pct_candidate`, `heading_rad`, `gps_week`, `gps_tow_ms`, `v3_byte_53`, `reserved_tail` |
| `0x1843` | v3 → v4 | `constellation`, `band` | — | `record_id`, `header_state`, `newest_ustmr_lo22`, `sentinel_count`, `sentinel_partial_count`, `reserved_nonzero_count`, `events` |
| `0x184E` | v3 → v5 | `sub_version`, `flag_8`, `constellation`, `band` | — | `event`, `asubs_id`, `number_of_stacks`, `stacks`, `subs_block` |
| `0x1855` | v6 → v9 | `session_tag`, `header_marker`, `reserved_4`, `descriptor`, `size_variant`, `constellation`, `band` | `config_word`: `int` → `int | None` | `timetick`, `dump_word`, `table_id`, `table_sub`, `table_word`, `body_len`, `body_len_ok`, `pad14`, `header_len`, `rule_generation`, `rule_count`, `header_layout`, `header_residual_ok`, `walk_status`, `trailer_magic`, `rules` |
| `0x1856` | v5 → v8 | `session_tag`, `header_marker`, `reserved_4`, `size_variant`, `constellation`, `band` | `flags_8`: `int` → `int | None` | `timetick`, `dump_word`, `table_id`, `table_sub`, `table_word`, `body_len`, `body_len_ok`, `pad14`, `header_len`, `rule_generation`, `rule_count`, `header_layout`, `header_residual_ok`, `walk_status`, `trailer_magic`, `rules` |
| `0x188B` | v9 → v12 | `dop_h_like`, `dop_v_like` | — | `h_quality_scalar`, `v_quality_scalar` |
| `0x18F5` | v2 → v4 | `Gnss18F5Block`: `angle_rad_48` | — | `Gnss18F5Block`: `sv_id`, `Gnss18F5Block`: `observation_state`, `Gnss18F5Block`: `observations`, `Gnss18F5Block`: `good_observations`, `Gnss18F5Block`: `parity_error_count`, `Gnss18F5Block`: `filter_stages`, `Gnss18F5Block`: `carrier_noise`, `Gnss18F5Block`: `latency_ms`, `Gnss18F5Block`: `predetect_interval`, `Gnss18F5Block`: `postdetections`, `Gnss18F5Block`: `meas_integral_ms`, `Gnss18F5Block`: `meas_fraction_ms`, `Gnss18F5Block`: `time_unc_ms`, `Gnss18F5Block`: `speed_mps`, `Gnss18F5Block`: `speed_unc_mps`, `Gnss18F5Block`: `measurement_status`, `Gnss18F5Block`: `misc_status`, `Gnss18F5Block`: `multipath_estimate`, `Gnss18F5Block`: `azimuth_rad`, `Gnss18F5Block`: `elevation_rad`, `Gnss18F5Block`: `carrier_phase_integral`, `Gnss18F5Block`: `carrier_phase_fraction`, `Gnss18F5Block`: `fine_speed_mps`, `Gnss18F5Block`: `fine_speed_unc_mps`, `Gnss18F5Block`: `cycle_slip_count`, `Gnss18F5Block`: `pad` |
| `0x19EB` | v6 → v8 | `Gnss19EBL5Entry`: class removed | `entries`: `list[Gnss19EBL5Entry]` → `list[Gnss19EBL5Sv]` | `f_count`, `gps_week`, `gps_milliseconds`, `time_bias`, `clock_time_unc`, `clock_freq_bias`, `clock_freq_unc`, `l5_reserved`, `sv_count` |
| `0x1C90` | v5 → v7 | `seq_counter`, `config_word`, `data_density`, `body_raw` | — | `sv_count`, `svs`, `stale_tail` |
| `0x1D23` | v1 → v2 | `context_block`, `trailer_u32_a`, `trailer_u32_b`, `trailer_u32_c`, `counter_u32_a`, `counter_u32_b`, `trailer_tail`, `body_raw` | — | `reserved_1`, `pwrprf_u8`, `pwrprf_u32_27`, `pwrprf_u16_28`, `dpo_dwell_ms`, `tail_u32_a`, `tail_u32_b`, `tail_u32_c` |
| `0x1D2E` | v2 → v3 | — | `field_pre`: `int` → `int | None`, `magic`: `int` → `int | None`, `field_32`: `int` → `int | None` | `layout`, `hdr_byte18` |
| `0x7160` | v4 → v5 | `body_raw` | — | `entries` |
| `0xB97F` | v12 → v16 | `Nr5gCellMeasurement`: `ssb_index`, `Nr5gComponentCarrier`: `serving_rsrq`, `Nr5gComponentCarrier`: `serving_rsrq_raw` | — | `Nr5gCellMeasurement`: `pbch_sfn`, `Nr5gCellMeasurement`: `beams`, `Nr5gComponentCarrier`: `serving_ssb_index`, `Nr5gComponentCarrier`: `serving_rsrp_b`, `Nr5gComponentCarrier`: `serving_rsrp_b_raw`, `Nr5gComponentCarrier`: `rx_beam_a`, `Nr5gComponentCarrier`: `rx_beam_b`, `Nr5gComponentCarrier`: `serving_rsrp_c`, `Nr5gComponentCarrier`: `serving_rsrp_c_raw`, `Nr5gComponentCarrier`: `serving_rsrp_d`, `Nr5gComponentCarrier`: `serving_rsrp_d_raw` |

### ⚠️ Breaking: `0x4179` re-identified as WCDMA PN search results (parser v9 → v12)

`0x4179` was previously decoded as LTE neighbour-measurement framing. Firmware
debug-message (F3) evidence identifies it as the **WCDMA searcher's PN search
results**, so the record's fields were renamed to what they are. The byte layout
and the accepted payload versions (`0x05`, `0x08`) are unchanged; the meaning of
several fields is not.

Measured by decoding the same records with both parser versions:

| v9 field (removed) | v11 field | note |
|---|---|---|
| `earfcn_or_freq` (list) | `uarfcn` (int) | a WCDMA UARFCN, not an LTE EARFCN |
| `measured_cell_count` | `peaks_reported` | same value |
| `block_count` | `num_tasks` | same value |
| `block_count_mirror_ok` | `num_tasks_mirror_ok` | same value |
| `blocks` (list) | `tasks` (list) | per-search-task entries |
| `measurement_raw` (list) | `peak_energy`, `peak_pos_cx8` (lists) | search-peak energy and position (chip×8) |
| `seq_u16` | `prefix_u16_at3` | same value; no longer claimed to be a sequence number |
| `camp_context_u32` | — | removed |
| `prev_earfcn_or_freq`, `prev_measured_cell_count`, `prev_measurement_raw`, `array_a_prev_raw`, `array_b_prev_raw` | — | removed |
| — | `psc_list`, `results_per_task`, `tasks_capped` | new |

Also changed: `prefix_flag_a` keeps its name but not always its value.

**Migrating:** a consumer that read `earfcn_or_freq` as an LTE channel was reading
a WCDMA UARFCN. Read `uarfcn`, and treat `0x4179` as a 3G search result rather
than an LTE measurement.
