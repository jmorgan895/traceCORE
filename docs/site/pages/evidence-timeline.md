# Evidence timeline

For records other people give you: bank or vendor sign-in logs, phone carrier call and text records, known numbers and statements. Files or screenshots; pictures and PDFs are read with OCR.

1. **Add evidence:** the case name and examiner, then **Add files...**. traceCORE guesses what each file is from its name; set the time zone of its times and, for a statement, whose it is. **Read the files** copies them into a review folder (the originals are not touched), fingerprints them and reads them.
2. **Check what was read:** every record is editable (include, time, what happened, number, IP or user). For a record read from a picture, the picture is shown with the line it came from outlined. The checked copy is saved as `reviewed.csv`; `extracted.csv` stays exactly as read.
3. **Known numbers and IPs:** the drive's list, editable, with "Add values from the records that are not listed".
4. **Build the timeline:** the matching window, optionally this computer's own records from earlier runs, and the combined timeline with Open PDF and Open folder. **Use these records in the incident trace** writes the checked records into the drive's case files, keeping the old ones as `.bak`.

For a full case with review and versioned publishing, use the [Case timeline](case-timeline.md).
