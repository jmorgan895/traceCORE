# Compromise check

One click per case answers three questions, each with its confidence and the records behind it:

1. **Was this computer (or account) accessed by someone else?**
2. **How did they get in?**
3. **Are they still here?**

![Compromise check](../../screenshot-compromise.png)

## How to read it

- **The overall answer** sits at the top: Confirmed, Likely, Possible, Unknown (not enough evidence) or Clear, with what it was worked out from (live response, remote access, startup items, the timeline, coverage).
- **Each answer** lists the evidence rows in time order, the MITRE ATT&CK techniques they point to, and the source of every row. Select a row to see why it counts, the tool and instance, and **what a false alarm looks like**, for example a second support company the client did not mention.
- **It never says Clear when the logs did not cover the incident.** Gaps in coverage lower the confidence and are linked from the answer.

## What to do now

The check ends with an ordered list: disconnect from the network but leave the computer on, revoke sessions, reset passwords and sign-in methods, remove the remote tool, call the bank, export the evidence pack, and so on. Tick each item as you do it; who and when is recorded.

## Microsoft 365 cases

For a Microsoft 365 case the same three questions are asked of the account: sign-ins from new places, failed sign-ins before a success, new sign-in methods, apps with mail access, inbox rules, forwarding and mailbox permissions. See [Microsoft 365 collection](../../M365.md).

## Findings

**Make findings from this** turns the answers into findings in the case: statements you can confirm, change or reject, each linked to its records and versioned.

## Diagram 15: Exposure assessment

Offline catalogs and explicitly allowed provider lookups produce dated intelligence to review in context, not proof of an incident.

![Offline catalogs and explicitly allowed provider lookups produce dated intelligence to review in context, not proof of an incident.](../../diagram-15-exposure-assessment.svg)

[Open the scalable diagram](../../diagram-15-exposure-assessment.svg). The illustration is a workflow explanation, not an application screenshot or hardware validation.

**How it works.** Catalog downloads are examiner-initiated and do not send case facts. Offline CVE checks use the saved KEV/EPSS catalogs; a cached breach catalog can describe a site. A case-specific HIBP account/domain lookup has a different boundary: policy must allow it, the exact outbound value is previewed and the examiner's key is used without being written into the result. Saved source and timing make the intelligence reviewable.

**Availability and limits.** Implemented in unreleased 7.5; the stated software evidence does not establish owner hardware validation. A CVE/KEV entry or breach listing does not establish exploitation of this device or account. Provider terms, access, catalog age and asset/version matching matter; this workflow is not an active vulnerability scan.

**Follow the implementation:** [V75-Exposure.ps1](https://github.com/jmorgan895/traceCORE/blob/main/app/V75-Exposure.ps1), [tcexpose.py](https://github.com/jmorgan895/traceCORE/blob/main/app/exposure/tcexpose.py).
