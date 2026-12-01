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
