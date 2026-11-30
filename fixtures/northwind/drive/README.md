# Drive fixtures (7.5 Phase H1b)

Synthetic, for `dev/tests/drivecopy.ps1`. Nothing here is a real program, disk or release.

- `traceCORE-7.5.0-test.zip.b64` (the ZIP as base64 text; the test decodes it), `update.json`, `update.json.sig`, `test-key.json`: a placeholder 7.5.0 release laid out like
  a universal drive, signed with a throwaway key whose private half was discarded (`make_release_fixture.py`).
- `lsblk.json`, `diskutil-*.plist`, `sp-usb.json`, `win-disks.json`: disk listings in the format of `lsblk -J -b`,
  `diskutil list/info -plist`, `system_profiler SPUSBDataType -json` and Get-Disk/Get-Partition/Get-Volume. Serial
  numbers are made up.
