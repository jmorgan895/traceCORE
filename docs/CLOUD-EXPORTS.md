# Cloud audit exports (7.5)

The Import screen (Cases > a case > Import…) reads audit exports from Okta, Google Workspace and Exchange Online, the
same way it reads Hayabusa or KAPE output: the files are copied into the case unchanged, made read-only and
fingerprinted before anything is read, and the import goes into the custody log.

| Export | How to make it | Times | Becomes |
| --- | --- | --- | --- |
| Okta System Log (JSON) | The System Log API (`GET /api/v1/logs?since=…&until=…`), saved as one JSON list | UTC | Cloud sign-in, Cloud sign-in failed, Cloud risk detection, App sign-in, Cloud account change |
| Google Workspace audit (Reports API JSON) | `activities.list` for an application (login, admin, token), saved as returned (one response or a list of pages) | UTC | Cloud sign-in, Cloud sign-in failed, Cloud risk detection, App consent, Cloud account change |
| Google Workspace audit (admin console CSV) | Reporting > Audit and investigation > the log > Export (CSV with Date, Event, Description, Actor, IP address) | the offset in each time ("GMT-5" too) | as above, by event name |
| Exchange Online message trace (CSV) | `Get-MessageTraceV2 -StartDate … -EndDate … \| Export-Csv message-trace.csv -NoTypeInformation` | UTC | Mail received, Mail sent (to or from the tenant) |
| Exchange Online inbox rules (JSON or CSV) | `Get-InboxRule -Mailbox <address> \| Select-Object * \| ConvertTo-Json -Depth 4 > inbox-rules.json` | none: placed at the export time | Mailbox rule (as exported); a rule forwarding outside the tenant is flagged |

## The case's tenant

Every row is tied to an organisation: the domain of its account, or of the sender and recipients for message trace.
A Microsoft 365 case gives its domain; a mailbox case its mailbox's domain; otherwise the examiner types it on the
Import screen (several domains of one organisation are allowed). Rows for any other organisation are left out and
counted in the import record and the custody log, never mixed into the case. A file with no row for the tenant is not
offered.

## Inbox rules have no times

`Get-InboxRule` says which rules exist, not when they were made. traceCORE places them at the time the file was
exported (the file's own time, or what the examiner enters) and says so on every record. When a rule was created comes
from the Microsoft 365 audit log. A rule exported after the matter's period is outside the case timeline's window like
any other record; it stays in the import.

## Not validated yet

These readers follow the vendors' published formats and were tested on made-up files only
(`fixtures/northwind/cloud`). Real exports may differ (column names in console exports in particular); a file that does
not match is reported as "not read", never guessed.
