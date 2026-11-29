# Package manager manifests

Templates for **winget** and **Scoop**, for preparing traceCORE drives from a technician's own workstation. On the
computers you examine, traceCORE runs from the drive and installs nothing.

They are submitted with the **first signed release** (an unsigned `traceCORE.exe` is blocked by some Windows
policies, and winget-pkgs reviewers expect a signed program).

## For a release

```
python3 packaging/fill.py 7.4.0 traceCORE-7.4.0-windows-portable.zip
```

This writes `packaging/out/` (ignored by git):

- `winget/manifests/e/ElementalEnterprise/traceCORE/7.4.0/`: the three manifests, ready for a pull request to
  [microsoft/winget-pkgs](https://github.com/microsoft/winget-pkgs). Check them with `winget validate` and
  `winget install --manifest <folder>` on a test machine first.
- `scoop/tracecore.json`: for a Scoop bucket. It keeps `Reports`, `Cases` and `case` between updates (`persist`).
