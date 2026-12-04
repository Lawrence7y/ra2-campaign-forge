R300M AUDIT: read-only cross-check of two static evidence cards

You are a read-only auditor. Do not modify any file outside _r300m/audit/, do not start gamemd.exe, and do not enable capstone detail on the whole text section.

Audit targets: _r300m/cardA/{evidence.py,result.txt,SUMMARY_A.md} and _r300m/cardB/{evidence.py,result.txt,SUMMARY_B.md}. If a target is missing, report MISSING and continue. Ground every check in _r281_lead/insn.tsv and ra2bench/gamemd.exe bytes. Do not accept a card claim merely because it appears in a summary.

Perform exactly these checks in one self-contained script run that prints all results in one output:
A1. Confirm PE bytes 8b35c882b700 at 0x7d06ca and a3c882b700 at 0x7d06d2.
A2. Recount exact operand-token hits on 00b782c8 in the whole TSV and compare with card A report.
A3. Confirm fake token 00b782c9 has zero exact operand hits in the whole TSV.
A4. Recompute sha256 of card A result.txt and compare with the value printed in the report.
A5. Check card A SUMMARY_A verdict against the report body and report any label mismatch.
B1. Confirm PE bytes bea8c28700 at 0x7cd991 and ff3485a8c28700 at 0x7cda5c.
B2. Recount decoded direct calls whose target is 0x7cd9f5 or 0x7cda56 and compare with card B report.
B3. Confirm fake target 0x7cd9f6 has zero decoded direct calls in the whole TSV.
B4. Recompute sha256 of card B result.txt and compare with the value printed in the report.
B5. Check card B SUMMARY_B verdict against the report body and report any label mismatch.
C1. Confirm zero CR bytes and zero backtick characters in both result files and both summaries.
C2. Confirm each evidence.py contains no whole-section Capstone detail disassembly and no subprocess launch of gamemd.exe.

Write the script to _r300m/audit/audit.py and its full report to _r300m/audit/AUDIT.md, LF-only. Give each check a PASS, FAIL, MISSING or UNSUPPORTED tag with the cited address or row count. End with AUDIT_FINAL PASS or AUDIT_FINAL PARTIAL. Do not send a final verdict that is not backed by a printed check.
