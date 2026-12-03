R295 ROUND17 AUDIT CARD: independent recompute of dispatch and shared-constructor claims

Read-only audit role. Do not modify any file except your own report under _r295/round17/audit/. No gamemd.exe launch. No whole-text capstone detail mode.

Inputs: ra2bench/gamemd.exe, _r281_lead/insn.tsv, and any scripts or reports produced by round17 card A and card B under _r295/round17/. Treat card outputs as claims to be verified, not as trusted facts. Rebuild all underlying predicates independently from raw PE bytes and the TSV.

Audit targets:
A. The strict 23 COL table predicate: 23 tables, 161 slot value entries, 121 distinct, 89 out-of-line stores, 55 bodies, 48 callerless stores over 32 bodies, 22 first-slot callerless entries. Verify each number and the RTTI name mapping for at least three cited owner tables.
B. Card A dispatch chain claim: for the 22 first-slot entries, verify that all candidate register-indirect call sites and any claimed qualified chains really have the stated bytes, base register, offset, stack-slot write and same-stack-slot load. Check that weak co-occurrence was not counted as H1. Recompute the count of fully qualified chains.
C. Card B shared-constructor claim: for the 17 cross-type bodies, verify the body ranges, distinct-name counts, and the same-this versus different-this classifications. Check that multiple types in one body were not automatically counted as shared-constructor evidence.
D. Controls: verify positive control 0x5cbd8d, negative control 0x7eeb00, and both synthetic controls in each card. Check that a synthetic success does not leak into real counts.
E. Safety and hygiene: no invariant file edits, no FACT_INDEX or gate edits, no backtick characters in produced files, all files LF only, and no claim of runtime object identity.

Write one reproducible audit script to _r295/round17/audit/recompute_audit.py and its full output to _r295/round17/audit/AUDIT.md. The script must print PASS or FAIL for each numbered check, a final count of PASS and FAIL, and an AUDIT_VERDICT of PASS only if zero FAIL. Include sha256 of inputs and outputs. Include at least 35 checks spanning A through E.

Return a short final report with the script path, report path, sha256 values, PASS/FAIL counts, AUDIT_VERDICT, and a list of any disagreements with card A or card B that the lead must recompute.
