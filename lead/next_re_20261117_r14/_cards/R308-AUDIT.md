# R308 Audit - independent check of two static questions

Static reverse-engineering auditor on t628. Requested budget 80 turns. No gamemd.exe launch, no whole-text detail disassembly. You do NOT read executor result files until after forming your own independent answer from the raw corpus; then you may compare and mark agreement or disagreement.

Your job: independently answer the same two questions using your own one-pass script at /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_r308/audit/audit.py, output audit_out.txt in one run.

Q1 (Card A): who calls the wrappers 0x7cb416, 0x7cb428, 0x7cb44b and 0x7cb47a, and is there a static data-flow link from the 0xb78bc4 table or the 0x87bf50..0x87c1b0 object range into the 0x87c2a8 companion array? Define your own explicit predicate for a link and print every caller with its argument source.
Q2 (Card B): what writes target field +0x10 of the 0x20-byte object family, and is there one dominant value pattern? Define your own attribution predicate and print the resulting histogram.

Requirements: verify the three data hashes; print all direct call rows to the four wrappers and all attributable +0x10 writes from your own pass; print strict-body evidence for the key sites with your own algorithm; print PE byte anchors; print positive and negative controls; print result CR and backtick counts. Then read SUMMARY_A.md and SUMMARY_B.md and state agreement or disagreement per question with a one-sentence reason. All files LF only, zero CR and zero backticks. Deliver audit.py, audit_out.txt, AUDIT.md with per-question answer, agreement status, controls and actual turn count.
