R302 AUDIT: read-only cross-family audit of two static evidence cards

You are a read-only auditor. Do not modify any file outside _r302/audit/, do not start gamemd.exe, and do not enable capstone detail on the whole .text section.

Audit targets: _r302/cardA/{evidence.py,result.txt,SUMMARY_A.md} and _r302/cardB/{evidence.py,result.txt,SUMMARY_B.md} once they exist. If a target is missing, report that as MISSING and continue with the rest. Ground every check in _r281_lead/insn.tsv and ra2bench/gamemd.exe bytes; do not accept a card claim merely because it appears in a summary.

Perform exactly these checks in a single self-contained script run that prints all results in one output:
A1. Confirm the writer bytes 3df8030000 at 0x7cf76c and a384c58700 at 0x7cf778 from the PE.
A2. Confirm the raw bytes at 0x7cf768 and 0x7d0f45 match what card A reports.
A3. Recount absolute references to 0x87c585 in the whole TSV and confirm zero.
A4. For card A result.txt, recompute the sha256 and compare with the value printed in the report.
A5. Check card A SUMMARY_A verdict against the report body, and report any label mismatch.
B1. Confirm bytes 3b1d908bb700 at 0x7cfdf5 and a1948bb700 at 0x7cfe1c from the PE.
B2. Decode the jcc at 0x7cfdfb from raw PE bytes, print its target, and confirm it matches card B report.
B3. Recount decoded direct calls to fake 0x7cfe1d in the whole TSV and confirm zero.
B4. For card B result.txt, recompute the sha256 and compare with the value printed in the report.
B5. Check card B SUMMARY_B verdicts against the report body, and report any label mismatch.
C1. Confirm zero CR bytes and zero backtick characters in both result files and both summaries.
C2. Confirm each evidence.py contains no whole-section Capstone detail disassembly and no subprocess launch of gamemd.exe.

Write the script to _r302/audit/audit.py and its full report to _r302/audit/AUDIT.md, LF-only. Give each check a PASS, FAIL, MISSING, or UNSUPPORTED tag with the cited address or row count. End with AUDIT_FINAL PASS or AUDIT_FINAL PARTIAL. Do not send a final verdict that is not backed by a printed check.
