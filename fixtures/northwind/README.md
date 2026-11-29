# Northwind test evidence (made up)

Everything in this folder is invented for testing. Northwind Shelters, its people, addresses and IP addresses
(documentation ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) do not exist. No client or case data may be
added here: tests and CI run only on this set.

| File | What it tests |
| --- | --- |
| `times-eastern.csv` | Times in the case zone (Eastern) around the 2026 clock changes: a normal time, a time that did not happen (8 Mar 02:30, clocks went forward), a time that happened twice (1 Nov 01:30, clocks went back) |
| `times-utc.csv` | The same moments recorded by a system that logs in UTC, to check that both sources land on the same UTC time |
| `times-unknown.csv` | A source whose time zone is not known: its records must be held, never guessed |
| `clock-skew.csv` | One logon seen by two sources whose clocks disagree by 7 minutes (kept for the unified timeline, phase 6) |
| `csv-injection.csv` | Cell values that start with = + - @ and must open as plain text in Excel |
| `windows-artifacts/make_hives.py` | Builds made-up SYSTEM, SOFTWARE and NTUSER.DAT hives, a setupapi.dev.log and Wi-Fi profiles (one with a made-up key that must never be read, one with a DTD that must be refused); MAC addresses use the documentation range 00-00-5E-00-53-xx. Checked by `dev/tests/winartifacts.ps1` |

Expected results are in `expected.json`; `dev/tests/times.ps1` and `dev/tests/csvsafe.ps1` check them.
