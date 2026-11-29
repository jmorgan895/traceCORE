# Times and time zones

Records come from systems that keep time differently: Windows logs in UTC, a bank in its own zone, a phone carrier often in UTC, a person in whatever their clock said. traceCORE keeps every one of them as recorded and converts only for display.

## Every record keeps three times

| Field | Meaning |
| --- | --- |
| RecordedTime | The time exactly as the source showed it. |
| RecordedZone | The time zone that source used (set per file: "Times in this file are"). |
| Utc | The same moment in UTC. |

Reports show times in the case zone, or in another zone you choose when publishing. Where a source recorded in a different zone, its own time is printed under the row time, for example "10:03 AM (15:03 UTC as recorded)". The evidence copies are never changed.

## When the zone is not known

A file whose zone is **Not known yet** is held out of the comparison and the draft, and a final version cannot be published until it is set. traceCORE does not guess.

## Clock changes

- A time that **did not happen** (clocks went forward, for example 2:30 AM on the March change) is held, with a note to check the source.
- A time that **happened twice** (clocks went back) keeps the standard-time reading and says so in the record's notes.

## Clocks that disagree

When two sources record the same event minutes apart (a bank and a computer whose clock was off), both times are kept. Statements are matched to records within 30 minutes (60 when the person said "about"); up to 75 minutes the note says the time was corrected from the record; further away the link waits for the examiner to approve it.

## Rows you edited

If you publish in another zone, rows whose wording you wrote yourself have their clock times converted, and you are asked to check them once per zone before a non-draft version. Who checked them is recorded.
