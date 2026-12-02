# Case timeline

One timeline of events from every source in a case, bank and phone records, statements and the computer's own records, reviewed row by row and published as a PDF for law enforcement and insurers.

![Reviewing a case timeline](../../screenshot-case-timeline.png)

## Start

Open **Case timeline**. It lists the case timelines on the drive (rows that need review, the last version published). **New case timeline** asks for the name, client, period, case time zone, and optionally the accounts, computers and people.

## 1. Case and evidence

- **Add a source:** choose the file (CSV, Excel, text, PDF or a picture), give it a short code (B01, C01, S01), say what it is (sign-in log, calls and texts, dated facts from an email or notice, what a person wrote or said, known numbers, other dated records), **the time zone its times are in**, and for a statement, whose account it is. The file is copied into the case and fingerprinted (SHA-256); the original is not changed.
- A source whose time zone is **Not known yet** is held out of the timeline until you set it. Carriers often use UTC.
- **Read again** re-reads the case's copy. **Bring in collected records** adds an incident trace run from Reports (or any folder, packed or not).
- **Case settings:** the title, client, accounts, computers, people, case zone, period, main period (the days the timeline shows) and what is still to obtain.

## 2. Known numbers and IPs

Each number, address or account gets a label and a trust: Ours, Trusted, Suspicious, Attacker or fake, or Unknown. Labels are used in every row; Attacker rows are highlighted.

## 3. Review the timeline

**Make the first draft** (later **Update the draft**) lines every record up and drafts the rows: bank sign-ins with what the computer did in the same minutes, calls in progress, and each statement against the nearest record. Then for every row:

- read the tool's draft and the **records behind it**, with their source and line;
- keep the draft or write **your wording**; choose **Keep** or **Leave out**;
- approve or turn down a **proposed link** between a statement and a record far from it in time;
- go on with **Next to review**.

New evidence can be added at any time: your decisions and wording are kept, and changed rows are marked for review. Every change is written to `review-log.csv`.

## 4. Publish

![Publishing a case timeline](../../screenshot-publish.png)

- **Show times in** prints the version in the case zone, another zone or UTC. Rows you edited whose times would be converted are shown for checking first.
- **Publish version** is blocked while rows need review or a source has no time zone. **Publish as a draft** works any time and is marked Draft on every page.
- Every version is new, in `published\v<n>_<date>\`: PDF, HTML, the rows as published and an evidence index with SHA-256. Row numbers (T01, T02 ...) never change once published; later rows get letters (T03a).

## Diagram 12: Fraud correlation

Shared indicators suggest reviewable links; the examiner must weigh context, opposition and alternative explanations.

![Shared indicators suggest reviewable links; the examiner must weigh context, opposition and alternative explanations.](../../diagram-12-fraud-correlation.svg)

[Open the scalable diagram](../../diagram-12-fraud-correlation.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** The correlation engine can connect records by explicit indicators and preserve links back to their sources. Those links reduce the search burden; they do not establish who controlled an account or what a person intended. Review original messages, account context, document history, payments and any contradictory statement before drafting a finding. The report should identify which records support or oppose that wording and which questions remain unanswered.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. Shared infrastructure, reused accounts, forged headers and missing records can support competing explanations. Exposure intelligence and correlation scores must not be presented as proof of compromise or attribution.

**Follow the implementation:** [V75-Investigate.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Investigate.ps1), [V75-Reports.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Reports.ps1), [wirefraudcase.ps1](https://github.com/jmorgan895/traceCORE/blob/main/dev/tests/wirefraudcase.ps1).
