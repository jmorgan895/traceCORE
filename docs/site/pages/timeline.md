# Unified timeline

Every source in one sorted timeline per case: sign-ins, remote sessions, programs, files created, renamed and deleted, startup items, email, bank and phone records.

![Unified timeline](../../screenshot-timeline.png)

## Working with it

- **Incident window** shows the period from the matter; **Everything** shows all records; **One day** zooms in. Click a bar in the chart to zoom into that hour.
- **Filter** by what happened, account, computer and source, or **search** for a file, program, account or address.
- Select a record to see its time in the case zone and in UTC, the account, source file and record ID.
- **Pin to case**, tag it (Key event, Attacker, User, Our IT, Follow up) and write a note for the report. Pins and notes are kept apart from the evidence; the record itself never changes.
- **Make a finding** from one or more records.

## Clock changes and back-dated files

Times that fall in a clock change (a time that did not happen, or happened twice) and files whose dates look set back are flagged, never silently corrected. See [Times and time zones](times-and-zones.md).

## Evidence pack

**Export evidence pack** writes everything police or an insurer need into one folder. See [Evidence pack](evidence-pack.md).

## Diagram 11: Unified timeline

Normalize a representation for comparison while preserving original time, source, precision, assumptions and uncertainty.

![Normalize a representation for comparison while preserving original time, source, precision, assumptions and uncertainty.](../../diagram-11-unified-timeline.svg)

[Open the scalable diagram](../../diagram-11-unified-timeline.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** A common chronology makes records comparable without pretending their clocks were identical. The original representation and precision remain important: a date-only payment must not receive an invented second. Sources whose zone is not known can be held until it is set; Unix package records without a computer zone use the documented case-zone fallback with a note. Pins and analyst wording are maintained apart from the underlying record.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. Time conversion does not repair an inaccurate clock. Clock-change ambiguity, source gaps and case-zone assumptions need review before a sequence is described as established.

**Follow the implementation:** [V74-Timeline.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V74-Timeline.ps1), [V72-Case.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V72-Case.ps1), [V75-MacArtifacts.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-MacArtifacts.ps1), [times-and-zones.md](https://github.com/jmorgan895/traceCORE/blob/main/docs/site/pages/times-and-zones.md).
