# diagcensus: identity-free counts for an unknown DIAG record version

When your modem sends a DIAG log record at a wire version diaggrok has never
seen, diaggrok refuses the record rather than guess at its layout. To add
the version we need to know two things about it: where its header ends, and
what its channel-type byte means. The raw capture would answer both, but it
holds real cell identities, so please don't post it.

`diagcensus` answers those questions with **counts only**. Its output is meant
to be pasted into a public issue. It never prints payload bytes, PCI, EARFCN,
TAC, cell ID, PLMN, IMSI or IMEI.

## What it reports

For one log code (`--code`), per wire version byte:

- **Length histogram**: record lengths in 16-byte buckets.
- **Header-length fit**: for each known header layout, how many records
  satisfy `len(payload) - header_length == u16 at the length slot`. The right
  layout fits every record. A wrong one fits almost none.
- **Open search**: the same test at every length-slot offset, in case the
  header has a shape no table lists.
- **Header-byte cardinality**: per header offset, how many distinct values
  occur. A value is printed only at offsets that carry no identity (version,
  RRC release and version, radio bearer, channel type).
- **Channel-type byte**: records per channel value, at the offset of the
  layout that fits. Nothing is printed here if no layout fits.
- `--qcsuper-pcap`: joins each record's RRC message to QCSuper's GSMTAP output
  of the same capture and counts `(channel byte, GSMTAP channel)` pairs. This
  is an independent opinion on what each channel byte means.
- `--tshark`: dissects each channel's messages with stock Wireshark `lte-rrc`
  as every candidate channel and counts clean and malformed decodes, plus
  message-type names (`Paging`, `SystemInformationBlockType1`, ...).

Every output line passes an identity gate. It withholds any line holding
something that is not a count, an offset, an allowlisted header-byte value or
a message name. `--self-check` is stricter: it also withholds a line when any
count in it equals a PCI or EARFCN value from your capture. The last line
says whether anything was withheld. The exit status is 3 if something was.

## Helping pin an unknown version

You need Python 3.11+, a clone of this repository, and the modem's DIAG port.

1. **Stop anything else using the DIAG port.** Only one program can hold it.
   If Kismet's `celldiag` source or ModemManager is using it, stop them first.

2. **Capture a few minutes of idle camping** with
   [diaggulp](https://pypi.org/project/diaggulp/):

   ```sh
   pip install "diaggulp[serial]"
   diaggulp /dev/ttyUSB0 -o capture.dlf --disarm-logs-on-exit
   ```

   Idle camping is enough to pin the layout and the broadcast and paging
   channels. If you can also attach (a SIM with service), a second capture
   that includes attach or detach adds the connected-mode channels.

3. **Run the census** from the repository root:

   ```sh
   pip install -e .        # or: export PYTHONPATH=$PWD/src
   python apps/diagcensus/diagcensus.py capture.dlf --code 0xB0C0 --self-check
   ```

   Add `--version 0x06` (or whichever version you see) to report only that
   version.

4. **Optional, and more useful if you can**: add an independent decoder's
   view. With [QCSuper](https://github.com/P1sec/QCSuper) installed and
   Wireshark's `tshark` on your `PATH`:

   diaggulp writes raw HDLC frames (the `.dlf` name is historical), but
   QCSuper's `--dlf-read` expects flat DLF records, so convert first:

   ```sh
   python -c "import sys; from diaggrok.dlf import iter_records, pack_records; \
   open(sys.argv[2], 'wb').write(pack_records(iter_records(open(sys.argv[1], 'rb').read())))" \
       capture.dlf capture.flat.dlf
   qcsuper --dlf-read capture.flat.dlf --pcap-dump capture.qcsuper.pcap
   python apps/diagcensus/diagcensus.py capture.dlf --code 0xB0C0 \
       --qcsuper-pcap capture.qcsuper.pcap --tshark --self-check
   ```

   If QCSuper does not support the version either, the join reports every
   record as `unmatched`. That is still a useful answer.

5. **Read the output before you paste it.** It should hold only counts, tags
   like `ct=0x04`, offsets like `@10`, and message names. Paste it, together
   with the last line (`identity gate: ...`), into the issue.

## Reading the result

For a header layout, look for one row of the fit table at `pct=100.0` and
`winner:` naming it. The open search should rank the same length slot first.
For channels, a channel byte is pinned when the QCSuper join maps it to a
single GSMTAP channel and the matching `tshark` row decodes clean with
coherent names (all `Paging`, or all `SystemInformation*`). A clean decode by
itself proves little: RRC's packed encoding decodes "clean" under several
wrong channels too, so the names and the join count for more than the
clean/malformed totals.

## Tests

```sh
python -m pytest apps/diagcensus/tests
```

The unit tests use synthetic records only.
