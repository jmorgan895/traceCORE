# Report UI checks

The ordinary PowerShell suite `reportsui.ps1` drives the real window command
dispatcher in a disposable copy of the app. It makes an insurance report, lists
it, verifies its custody anchor, and checks the result after closing the case.
Run it like the other suites, with the app and Northwind fixture directories.

`reportsui.cjs` additionally drives the generated HTML/JS in Playwright against
the real PowerShell native-host bridge. It tests all five audience defaults,
empty-section disabling, a preview without report creation, making/listing a
report, verification, saving a folder/ZIP copy, and the state without a case open.
Network-status detection is fixed offline and the folder picker selects a
disposable test directory. Report results are not mocked. No report-pack code is
executed. App configuration and synthetic cases live in a temporary directory.

Use an already installed Playwright package and compatible browser. From the
repository root, set these environment variables and run Node:

```text
TC_PLAYWRIGHT=/path/to/playwright
TC_CHROMIUM=/path/to/chrome
TC_SCREENSHOTS=/path/outside/the/repository
node dev/tests/reportsui.cjs .
```

Set environment variables using your shell's normal syntax. `TC_CHROMIUM` is
optional when Playwright's matching browser is installed. Screenshots are
1440 x 900 and include a separate view of the lower report options. The browser
result JSON records commands and page errors. This is a software UI test, not
native window, signing, collector or removable-media validation.
