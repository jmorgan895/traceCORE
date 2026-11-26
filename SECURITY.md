# Security

traceCORE runs with administrator rights on computers that may be part of an investigation, so security reports
matter to us.

## Reporting a vulnerability

Please **do not** open a public issue. Use GitHub's **Report a vulnerability** button (Security tab) to send a private
report. Include the version (shown in BUILD.txt and on the Home screen), what you did, what happened and, if you can,
a proof of concept. We aim to reply within five working days.

## How traceCORE protects itself and the evidence

- Every app file is fingerprinted (traceCORE/PACKAGE-SHA256.json); traceCORE.exe will not start if one has changed.
- Third-party programs are checked before every use: Microsoft and other signed programs by their signature, the
  rest by the SHA-256 their maker published.
- Nothing is installed on the examined computer; results and temporary files stay on the traceCORE drive.
- Evidence is hashed as it is collected; ZIPs are read back and verified before loose copies are removed.
- Antivirus exceptions are only added when the examiner approves them with administrator rights, are logged, and
  can be removed after the run.
- Secrets are never decrypted: password stores and authenticator tokens are hashed and listed, not opened.
