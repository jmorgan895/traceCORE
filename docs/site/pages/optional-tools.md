# Optional tools from their makers

Some programs cannot be shipped in a free download, or are kept out of it on purpose. traceCORE gets them for you, from their makers, when you ask: open **Settings > Components**, accept the maker's license and click **Download**. Every file is checked (signature or published SHA-256) when it arrives and again before every run, and is stored on the drive so it stays portable.

| Tool | Why it is not bundled | Used for |
| --- | --- | --- |
| Microsoft Sysinternals | Microsoft does not allow redistribution | start-up items, signatures, connections |
| Velociraptor | AGPL-3.0 | fallback raw NTFS copies |
| libpff | LGPL-3.0 | reading classic Outlook PST/OST files |
| bulk_extractor | GPL-3.0 | page-file memory remnants |
| WinPmem | Apache-2.0; kept optional because memory capture changes the computer | memory capture (RAM), off by default |
| LOLDrivers rule pack | downloaded on demand from loldrivers.io (Apache-2.0) | known vulnerable and malicious drivers |
| LOLBAS rule pack | GPL-3.0; downloaded on demand from lolbas-project.github.io | Windows programs attackers misuse |

Everything else (Eric Zimmerman's tools, Hindsight, SQLite Dissect, CCL Chromium Reader, YARA, Tesseract, private Python and .NET runtimes) is in the release ZIP under its own license; see `app/THIRD-PARTY-NOTICES.txt` in the release.
