R303 AUDIT: read-only cross-family audit of two static evidence cards

You are a read-only auditor. Do not modify any file outside _r303/audit/, do not start gamemd.exe, and do not enable capstone detail on the whole text section.

Audit targets: _r303/cardA/{evidence.py,result.txt,SUMMARY_A.md} and _r303/cardB/{evidence.py,result.txt,SUMMARY_B.md}. If a target is missing, report that as MISSING and continue with the rest. Ground every check in _r281_lead/insn.tsv and ra2bench/gamemd.exe bytes. Do not accept a card claim merely because it appears in a summary.

Perform exactly these checks in a single self-contained script run that prints all results in one output:
A1. Confirm PE bytes 3df8030000 at 0x7cf76c and 3b3584c58700 at 0x7d0f9a.
A2. Recount decoded direct calls whose target is in 0x7cf768 to 0x7cf84f or 0x7d0f45 to 0x7d107c, and compare the count with card A report.
A3. Recount absolute references to fake 0x87c585 in the whole TSV and confirm zero.
A4. Recompute the sha256 of card A result.txt and compare with the value printed in that report.
A5. Check card A SUMMARY_A verdict against the report body, and report any label mismatch.
B1. Confirm PE bytes a1948bb700 at 0x7cfe1c, 894610 at 0x7cfe80 and ff05948bb700 at 0x7cfebc.
B2. Recount post-write reads of descriptor fields 0, 4 and 0xc in 0x7cfe1c to 0x7cfecc, and compare with card B report.
B3. Recount decoded direct calls to fake 0x7cfe1d in the whole TSV and confirm zero.
B4. Recompute the sha256 of card B result.txt and compare with the value printed in that report.
B5. Check card B SUMMARY_B verdict against the report body, and report any label mismatch.
C1. Confirm zero CR bytes and zero backtick characters in both result files and both summaries.
C2. Confirm each evidence.py contains no whole-section Capstone detail disassembly and no subprocess launch of gamemd.exe.

Write the script to _r303/audit/audit.py and its full report to _r303/audit/AUDIT.md, LF-only. Give each check a PASS, FAIL, MISSING or UNSUPPORTED tag with the cited address or row count. End with AUDIT_FINAL PASS or AUDIT_FINAL PARTIAL. Do not send a final verdict that is not backed by a printed check.
