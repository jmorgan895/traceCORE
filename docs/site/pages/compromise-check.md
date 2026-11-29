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
