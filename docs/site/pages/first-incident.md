# Your first incident

A walk-through of a typical case: an employee took a call from "the bank", read back a code, and money left the account. The steps are the same for any suspected account takeover or remote-access fraud.

## Before you touch the computer

- Do not shut it down, sign out, run antivirus or "clean it up" first. Live evidence (running programs, connections, signed-in users) is gone after a restart.
- Write down who you are, when you arrived and who asked you to look: traceCORE records the same in its custody log, but your own note matters too.
- If the computer is still connected to a remote-control session, note it. The compromise check will tell you whether to disconnect it from the network (leave it on).

## 1. Open a case

Plug in the drive and run `traceCORE.exe`. On the home screen choose **New case**: the client, the matter (for example "Wire fraud") and the computer. Everything you do from now on is filed under that case and recorded in its custody log.

## 2. Run the incident trace

Open **Incident trace**, choose the Windows users to examine and the period, and keep the **Bank fraud** preset. Live response runs first, before anything else touches the computer. Then traceCORE collects sign-ins, remote sessions, browser history, email and Teams traces, deleted files and security software history. Closing the window does not stop the run. See [Incident trace](incident-trace.md).

## 3. Read the compromise check

When the run finishes, open the case and choose **Compromise check**. It answers three questions, each with its confidence and the records behind it, and gives an ordered list of what to do now. See [Compromise check](compromise-check.md).

## 4. Bring in what others give you

The bank's sign-in log, the phone carrier's call records and what the employee says happened go into a **Case timeline**: add each file as a source with the time zone it uses, label the known numbers and IP addresses, and let traceCORE draft the rows. See [Case timeline](case-timeline.md).

## 5. Review and publish

Review every row against the records behind it, then publish a version. Each version is a PDF and HTML with an evidence index; nothing is overwritten. For the unified timeline of everything in the case, **Export evidence pack** writes a pack for police or an insurer. See [Evidence pack](evidence-pack.md).

## 6. Hand it over

Give the published PDF and the evidence pack to the people who need them, with the drive's `Cases\` folder if they ask for the originals. They can check every hash themselves: see [Chain of custody and hashes](custody-and-hashes.md).
