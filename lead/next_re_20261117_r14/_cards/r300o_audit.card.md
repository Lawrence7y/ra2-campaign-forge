R300O AUDIT: independent verification of cards A and B

You are a static audit subagent on t628. Work read-only except inside _r300o/audit/. Do not modify any file outside _r300o/audit/. Never launch gamemd.exe. Never enable Capstone detail on the whole .text section.

You must verify the two executor outputs in _r300o/cardA/result.txt and _r300o/cardB/result.txt against the source corpus _r281_lead/insn.tsv and ra2bench/gamemd.exe, and against claim definitions in lead/next_re_20261117_r14/_cards/r300o_a.card.md and r300o_b.card.md.

Checks to perform in one combined script whose output is saved to _r300o/audit/AUDIT.txt:
C1 TSV and PE sha256 plus line count match the card values.
C2 both executor scripts are present in their card directories, and each result.txt is LF-only with no backtick characters.
C3 recompute the three direct calls to 0x7d06e8 and the negative control 0x7d06e9.
C4 recompute the 126 direct lock-helper calls, the full histogram, and the exact set of 11 none sites.
C5 verify all PE positive-control byte strings from both cards against the PE file.
C6 for card A, verify that the strict body of 0x7c9461 is 0x7c9442..0x7c946d and that [esp+4] at 0x7c945d maps to the body entry argument slot on every enumerated path.
C7 for card B, independently classify each of the 11 none sites using the card definitions and compare with the card B result table.
C8 check verdicts: card A should be H2 and card B should be H2 if and only if your independent recompute supports them; print PASS or FAIL per verdict.
C9 print AUDIT_FINAL PASS only if all checks C1 through C8 pass, otherwise AUDIT_FINAL FAIL with the failing check names.

Also write _r300o/audit/AUDIT_SUMMARY.md with a table of C1 through C9, PASS or FAIL, and the sha256 of AUDIT.txt. Both files LF-only, no CR bytes, no backtick characters. Finish in as few turns as possible; one combined script is preferred.
