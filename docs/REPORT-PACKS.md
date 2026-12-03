# Report packs (unreleased 7.5)

From a case, choose **Make a report...**. Pick Criminal referral, Civil / attorney,
Insurance claim, Client summary or Examiner (full). Each selection resets sections
and redactions to that audience's defaults. The case keeps its full records.

Review the section descriptions and **Before you send it** warnings. Losses are
only payments you pinned or linked; traceCORE does not decide which payments are
losses. You can expand **Add a summary in your own words** to include your text.
**Preview** shows the chosen sections and their available counts without making a
file. Select at least one section, then **Make report vN**.

The case's Reports panel keeps every version. Loading checks each pack, so a case
with many reports can take time. **Open** shows file verification, the case custody
anchor, exhibit fingerprints when present, redactions and any problems. A report
is called verified only when its files and available original source checks pass
and its manifest fingerprint is anchored in the intact case custody log.

**Verify evidence** also accepts report folders or ZIPs. With the source case open,
the check compares source-index fingerprints with the matter's original import
records and looks for its custody anchor. Without that case, file verification
does not establish the original import fingerprints or the external custody anchor.
A rewritten manifest alone cannot hide an exhibit changed from its source index;
rewriting that index too is detected against the original matter when available.

**Save a copy...** writes a folder and ZIP to your chosen destination, checks them
and records the copy. It is available for a report kept in the source case; the
engine refuses making or copying in a case opened read-only. **Show in folder**
opens the report's location. Existing report versions are never overwritten.

Every pack includes `verify-report.py`. Run it with standard-library Python 3.8+
on Windows, macOS or Linux:

```text
python3 verify-report.py <report-folder-or-zip>
```

The standalone check verifies pack files, custody-chain contents and exhibit bytes
against the included source index. It cannot establish an external custody anchor
or independently recover the matter's original import fingerprints. Use the source
case for those checks. Redacted packs contain no exhibit files.

Reports are unsigned in 7.5. The case custody entry is the anchor; traceCORE makes
no claim of admissibility. Synthetic software checks do not validate real devices,
native window behavior on every OS, signing, or a physical USB round trip.


## Public walkthrough and current limitations

The public report-reading guide illustrates audience defaults, genuine non-writing preview, versioned output, original-source comparisons, an intact but unanchored pack, and a changed exhibit after manifest replacement. Captures use a disposable public-edition Northwind scenario; native hardware and whole-matter exchange validation are separate. A known trusted standard-library checker can verify files and exhibit/index relationships without traceCORE, but original import fingerprints and the external custody anchor require the source case. Never execute a checker from untrusted evidence before establishing trust.

Case encryption is separate from redaction or sharing: copied reports are not automatically encrypted, open cases have plain working files, and matter-level inputs and custody remain plain. Review the audience, sources and redactions before authorized disclosure.

## Landscape chronology and evidence limits

New report versions use landscape Letter pages. A six-column chronology keeps the
display ID, time/precision, record type, address/number, explanation and source
locator together. Date chapters and column headings repeat across pages. Long
explanations continue onto the next page; they are not silently shortened.

Display IDs are deterministic prefixes derived from the full record ID. The full
ID is printed in the source column and kept in the existing chronology CSV.
The CSV's columns and the five audience choices are unchanged. Previously made
reports remain unchanged; create another version to use this layout.

Minute-only sources do not acquire seconds, date-only sources do not acquire a
midnight time, and whole-minute call lengths give an approximate end time.
Statements retain both the event estimate and the date they were written.
Examiner notes and linked contradictions stay attributed; an original statement
is not silently replaced by a correction. Unresolved clock-change times remain
unresolved. Coverage limitations appear before the selected chronology.

Missing logs do not establish that an event did not happen. A different recorded
network, app input near a sign-in, an earliest retained history row or a tool name
alone does not establish device identity, a supplied authentication code, deletion
or tampering. A source locator helps a reviewer find the record; the reviewer must
still check its content and meaning.
