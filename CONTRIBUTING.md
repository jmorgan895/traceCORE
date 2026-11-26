# Contributing

Thanks for helping. Bug reports, fixes and ideas are welcome.

## Reporting a problem

Open an issue with the version, the Windows version, what you did and what happened. The quickest way to give us the
details is **Diagnostics > Save diagnostics** in the app: it makes a ZIP of the logs only (never evidence or reports).
**Remove anything private before attaching it to a public issue** - computer names, user names, IP addresses.

## Making a change

1. Fork the repository and create a branch.
2. Scripts are Windows PowerShell 5.1, ASCII only, and must work under `Set-StrictMode -Version 2.0`.
3. The screens are generated: edit `src/ui/Prototype.tpl.html` and `src/ui/app/*.js`, then run
   `python3 src/ui/build_ui.py`. Never edit `app/ui/proto.js` or `app/ui/index.html` by hand.
4. Build and try it: `python3 build/build.py` (see docs/BUILDING.md), then run it on a test computer.
5. Never commit case data, results or third-party binaries.
6. Open a pull request describing what changed and how you tested it.

By contributing you agree that your contribution is licensed under the Apache License 2.0.
