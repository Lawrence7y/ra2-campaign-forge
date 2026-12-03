R304 AUDIT: read-only cross-family audit of two static evidence cards

You are a read-only auditor. Do not modify any file outside _r304/audit/, do not start gamemd.exe, do not enable capstone detail on the whole text section.

Audit targets: _r304/cardA/{evidence.py,result.txt,SUMMARY_A.md} and _r304/cardB/{evidence.py,result.txt,SUMMARY_B.md}. If a target is missing, report MISSING and continue. Ground every check in _r281_lead/insn.tsv and ra2bench/gamemd.exe bytes. Do not accept a card claim merely because it appears in a summary.

Perform exactly these checks in a single self-contained script run that prints all results in one output:
A1. Confirm PE bytes 3df8030000 at 0x7cf76c and 3b3584c58700 at 0x7d0f9a.
A2. Recount direct calls to fake targets 0x7cf769 and 0x7d0f46 in the whole TSV and confirm zero.
A3. Independently recompute the three comparator guard windows and list any cmp of [0x87c584] or immediate 0x3f8 in each.
A4. Recompute sha256 of cardA result.txt and compare with the value printed in that report.
A5. Check cardA SUMMARY_A verdict against the report body and report any label mismatch.
B1. Confirm PE bytes ff05948bb700 at 0x7cfebc and a1948bb700 at 0x7cfe1c.
B2. Recount fake target 0x7cfe1d direct calls and fake global 0xb78b9d window references and confirm zero.
B3. Independently recompute direct calls to exact 0x7cfe1c in the whole TSV and compare with cardB claim.
B4. Recompute sha256 of cardB result.txt and compare with the value printed in that report.
B5. Check cardB SUMMARY_B verdict against the report body and report any label mismatch.
C1. Confirm zero CR bytes and zero backtick characters in all four card result and summary files.
C2. Confirm each evidence.py contains no whole-section Capstone detail call and that each card result.txt contains the two corpus sha256 values.

Print a final AUDIT_FINAL line with PASS count out of 15 and any FAIL labels. All output LF, no CR, no backticks.
