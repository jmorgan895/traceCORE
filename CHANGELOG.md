# Changelog

## 7.2.2 - first public release

- New app window (`traceCORE.exe`) with a loading screen, the redesigned screens and an icon-rail layout for small
  windows; the classic windows remain for the screens not moved yet and for Windows PE.
- Incident trace progress on one screen: phases, compact steps, what it is working on, what needs attention, a live
  activity log and a **Stop run** button that ends the run cleanly and keeps what was collected.
- Settings > Components: download Sysinternals, Velociraptor, libpff and bulk_extractor from their makers with one
  click; every file is checked on arrival and before every run.
- Evidence is compressed as it is collected into verified ZIPs with a SHA-256 manifest.
- Time limits and live progress for the Sysinternals checks; the computer is kept awake during a run and any sleep
  is recorded.
- Fixes: long paths in browser-tool output, the tamper review from a drive root, fragmented registry hives copying
  as 0 bytes, progress reading under Windows PowerShell 5.1, one preflight at a time.
