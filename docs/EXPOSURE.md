# Exposure and vulnerability lookups (7.5)

traceCORE can check, for a case, whether an address or a domain appears in public breach data, and whether CVE IDs are
known to be exploited. It is offline by default. Engine: `app/exposure/tcexpose.py` (Python standard library);
case side: `app/V75-Exposure.ps1`.

## What is checked, and what each answer means

| Provider | How | What leaves the drive | Key |
| --- | --- | --- | --- |
| Have I Been Pwned breach catalogue | downloaded to the drive when the examiner asks, then checked offline | nothing about the case | none |
| Have I Been Pwned account lookup | one lookup per address | one email address | your own (paid) key |
| Have I Been Pwned domain search | one lookup per domain verified on your HIBP dashboard | one domain | your own (paid) key |
| Mozilla Monitor | a link the examiner opens | nothing | none |
| CISA Known Exploited Vulnerabilities | downloaded, then checked offline | nothing about the case | none |
| FIRST EPSS | downloaded, then checked offline | nothing about the case | none |
| VirusTotal, RDAP | unchanged (email check) | as before | as before |

- **A breach of a site is not something a person did.** Results keep three dates apart: when the site was breached,
  when HIBP added it, and when traceCORE looked it up.
- **"Not found" means no public record at that provider**, never "not exposed".
- **A catalogue match for a domain** means the site at that domain was breached, not that anyone in the case was in it.
- **KEV** means exploited somewhere in the world; **EPSS** is a prediction. Neither shows the case's systems were
  exploited.
- Never: passwords, stealer logs, paste dumps, session tokens, file uploads, mass enumeration.

## The screen

Cases > a case > **Exposure**. Offline checks first (breached sites at a domain, CVE IDs); online lookups after
the case allows them, each with a preview of what is sent; results with the three dates kept apart; Add as a finding
writes a hypothesis citing the saved result. The Have I Been Pwned key is added in Settings > Online lookups.

## Rules

- A lookup that sends case data needs the case to allow it, with a reason; allowing and stopping are recorded in the
  case custody log. Before the first lookup traceCORE shows exactly what is sent and where.
- Keys live in the encrypted key store (Settings > Online lookups). They go to the provider in the request header,
  reach Python on standard input, and are never written to a result, a log or the custody log.
- Each result is saved in the case (`exposure/results/`) read-only, with the provider, scope, lookup time, the case
  policy it ran under and a SHA-256 of the raw answer; the custody log records the result file and both fingerprints.
- Rate limits: one wait for `Retry-After` up to 60 seconds, otherwise "try again later". Server errors are retried
  twice. Every failure is reported by kind (no key, denied, not found, quota, unavailable, unreadable, bad value,
  cancelled) and recorded in the custody log.
- Attribution: Have I Been Pwned data is CC BY 4.0 (name the source with a link to haveibeenpwned.com). EPSS asks for
  attribution to FIRST. CISA KEV is a US government work.

## Tests

`dev/tests/exposure.ps1` runs everything against a fake server on 127.0.0.1 (`fixtures/northwind/exposure/
mock_providers.py`, made-up data only): no live queries in CI.
