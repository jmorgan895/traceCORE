# IT health check

Performance and reliability, security, updates and software, hardware and network, for the last 7 to 90 days.

![IT health check results](../../screenshot-health.png)

## Results

- The verdict (good, fair, needs attention, act now, or only partly checked) and a score per area.
- **Findings**, "Fix first" or "By area": each says what was found, why it matters, what to do and where it comes from, marked In Fix-it script, Needs a decision or Recorded.
- Security software and its on/off history; Windows, Office and program support dates.
- A PDF and HTML report, and the collected data so the report can be rebuilt later without the computer.

## Fix-it script (optional)

A PowerShell script with the fixes that are safe to make automatically. It previews by default; run it with `-Apply` to go item by item: it asks before each change, makes a restore point first and only runs on the computer it was made for. Items that need a decision are listed for you, not changed. While a case is open, no Fix-it script is made: an incident is not the time to change the computer.

## Running it

Choose the areas and the period. Without administrator rights some checks cannot run (the Security log, disk health, BitLocker); the screen says so and the report lists what was not read.
