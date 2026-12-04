# R307B Audit - independent check of two static hypotheses

Static reverse-engineering auditor on t628. Requested budget 80 turns. No gamemd.exe launch, no whole-text detail disassembly. You do NOT read the executor result files until after forming your own independent answer from the raw corpus; then you may compare and mark agreement or disagreement.

Your job: independently answer the same two questions using your own one-pass script at /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r307b/audit/audit.py, output audit_out.txt in one run.
Q1 (from Card A): at the 17 reader sites of 0xb78bc4, is there one dominant field-offset profile supporting a uniform object type, or divergent profiles? Define your own explicit predicate for profile and print the histogram.
Q2 (from Card B): does 0x87c2a8 share an index domain with the b78bc4 object table, or is it unrelated? Print the index source and bound evidence from strict bodies.

Requirements: verify the three data hashes; print the 19 b78bc4 rows and four 87c2a8 rows from your own pass; print strict-body evidence for the key sites with your own algorithm; print PE byte anchors; print positive and negative controls; print result CR and backtick counts. Then read SUMMARY_A.md and SUMMARY_B.md and state agreement or disagreement per question with a one-sentence reason. All files LF only, zero CR and zero backticks. Deliver audit.py, audit_out.txt, AUDIT.md with per-question answer, agreement status, controls and actual turn count.
