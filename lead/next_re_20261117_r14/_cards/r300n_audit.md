R300N AUDIT: read-only cross-check of two static evidence cards

You are a read-only auditor. Do not modify any file outside _r300n/audit/. Do not start gamemd.exe. Do not enable Capstone detail on the whole text section. Ground every check in _r281_lead/insn.tsv and ra2bench/gamemd.exe bytes. Do not accept a card claim merely because it appears in a summary.

Audit both targets: _r300n/cardA/{evidence.py,result.txt,SUMMARY_A.md} and _r300n/cardB/{evidence.py,result.txt,SUMMARY_B.md}. If a target is missing, report MISSING and continue.

Perform exactly these checks in one self-contained script run that prints all results in one output:
A1. Confirm PE bytes e882720000 at 0x7c9461, e880f6ffff at 0x7d1063, e804d3ffff at 0x7d33df.
A2. Recount decoded direct calls whose target is 0x7d06e8 and compare with card A report.
A3. Confirm fake target 0x7d06e9 has zero decoded direct calls.
A4. Recompute sha256 of card A result.txt and compare with the value printed in SUMMARY_A.md.
A5. Check card A SUMMARY_A verdict against the report body and report any label mismatch.
B1. Confirm PE bytes c70694957f00 at 0x7c8a93 and 6a13e8604c0000 at 0x7c8d8e.
B2. Recount decoded direct calls whose target is 0x7cd9f5 or 0x7cda56 and compare with card B report.
B3. Confirm fake target 0x7cd9f6 has zero decoded direct calls.
B4. Recompute sha256 of card B result.txt and compare with the value printed in SUMMARY_B.md.
B5. Check card B SUMMARY_B verdict against the report body and report any label mismatch.
C1. Confirm zero CR bytes and zero backtick characters in both result files and both summaries.
C2. Confirm each evidence.py contains no whole-section Capstone detail disassembly and no subprocess launch of gamemd.exe.

Write the script to _r300n/audit/audit.py and its full report to _r300n/audit/AUDIT.md, LF-only. Give each check a PASS, FAIL, MISSING or UNSUPPORTED tag with the cited address or row count. End with AUDIT_FINAL PASS or AUDIT_FINAL PARTIAL. Do not send a final verdict that is not backed by a printed check.
