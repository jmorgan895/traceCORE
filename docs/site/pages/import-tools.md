# Import tool output

Bring results from other tools into the case: **Hayabusa**, **Chainsaw**, **Plaso** and **KAPE** (Eric Zimmerman's tools).

- Files are recognised by their columns, not their names.
- They are copied into the case read-only and fingerprinted (SHA-256); who ran the tool, and when, is kept in the custody log.
- Rule hits join the [unified timeline](timeline.md) as leads, marked as coming from that tool, for you to confirm against the records.

traceCORE does not run these tools for you; run them as you normally would and import what they write.
