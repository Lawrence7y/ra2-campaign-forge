# R295 round12 cross-family audit, deepseek family

Read-only. No gamemd.exe launch. No invariant-file write. Capstone with detail is used only on bounded per-function windows of 256 bytes. Full stdout in audit.txt. Every number below was measured in the single run that produced audit.txt.

## Verdict per checkpoint

| checkpoint | scope | verdict |
|---|---|---|
| C1 | PE sha256, corpus sha256, 1392706 lines, ImageBase 0x400000, sections, TSV byte column equals PE image | PASS |
| C2 | per address: function end, complete TSV list, call and jmp row counts | PASS |
| C3 | E8/E9 byte inventory per window, boundary versus operand-embedded | PASS |
| C4 | field displacements from decoded operands against TSV operands | PASS |
| C5 | 23 COL tables, slot mapping, fourth sibling 0x7eeaf4 | PASS |
| C6 | control 0x5d0611 to 0x7c8b3d, control 0x528c13 to 0x7b5440 | PASS |
| C7 | numeric claims of SUMMARY_A.md and SUMMARY_B.md against recomputation | FAIL |
| C8 | overall | FAIL |

C8 is FAIL because C7 is FAIL. Every structural checkpoint C1 to C6 passes, and the two substantive answers Q-A=H1 and Q-B=PASS are confirmed by independent recomputation. The C7 failures are numeric and provenance defects inside the deliverable text, not contradictions of the H1 and PASS conclusions, with one exception: the final_ret column is wrong for four functions, which changes the body instruction counts but not the verdict.

## Substantive answers

- Q-A: H1 holds. No instruction-boundary E8 or E9 exists in any of the eight bodies, and no byte of any of the eight bodies is 0xE8 or 0xE9, so even the operand-embedded false-positive class is empty inside the bodies. All raw E8/E9 bytes inside a 256-byte window belong to neighbouring functions, and most of them are real call boundaries of those neighbours. No shared helper callee exists, so H2 is excluded.
- Q-B: PASS. The corpus call-row listing and an independent raw-byte decode agree on every call site in 0x5d0000..0x5d2000 in both directions: every TSV call or jmp row decodes to the same mnemonic with the same first opcode byte, and every direct E8/E9 boundary found by decoding is present in the TSV with the same target. Indirect ff calls and short eb jmps are counted separately and agree as well. The 23-table scan reproduces with an independent parser, each of the eight functions appears exactly twice, at slot 1 and slot 6 of a VectorClass or DynamicVectorClass table pair, and table 0x7eeaf4 is the fourth sibling with slot1 0x5d1460 and slot6 0x5d07e0, matching its 0x7eea54 pair.

## Claims that fail

- A.row.final_cnt 0x5d07f0: measured 41, reported 35
- A.row.end_is_final_ret 0x5d07f0: measured '0x5d083f', reported '0x5d0836'
- A.row.final_cnt 0x5d0ae0: measured 31, reported 26
- A.row.end_is_final_ret 0x5d0ae0: measured '0x5d0b1b', reported '0x5d0b13'
- A.row.final_cnt 0x5d0d40: measured 31, reported 26
- A.row.end_is_final_ret 0x5d0d40: measured '0x5d0d7b', reported '0x5d0d73'
- A.row.final_cnt 0x5d1460: measured 31, reported 26
- A.row.end_is_final_ret 0x5d1460: measured '0x5d149b', reported '0x5d1493'
- A.prose.533: measured 475, reported 533
- A.prose.533_distinct_union: measured 109, reported 533
- A.prose.533_with_control: measured 534, reported 533
- A.prose.template_26_bytes: measured 11, reported 26
- A.prose.template_27_bytes: measured 52, reported 27
- B.artifact.summary_b_sha: measured 'c5ee7ecdd71f9d680b6f37279e4a2e603048ec81cd015b9f87b1e147760096d3', reported '9c2ac669598da253f450b23cd3ab890c1e6b61dc7411c2387b5808c2dd7dfaba'
- B.artifact.summary_b_selfhash_in_result: measured 'c5ee7ecdd71f9d680b6f37279e4a2e603048ec81cd015b9f87b1e147760096d3', reported '9c2ac669598da253f450b23cd3ab890c1e6b61dc7411c2387b5808c2dd7dfaba'

## Precision notes

- N1 SUMMARY_A.md states 533 byte-level E8/E9 candidates in the eight 4KB windows. The eight windows contain 475 bytes, their distinct union is 109 addresses, and the eight plus the 0x5d0611 control window is 534. No reading reproduces 533.
- N2 SUMMARY_A.md describes the three accessor windows as 26 bytes. The window 0x5d0660..0x5d066a that the shared hash covers is 11 bytes.
- N3 SUMMARY_A.md describes the three comparison windows as 27 bytes. The window 0x5d0ae0..0x5d0b13 is 52 bytes.
- N4 The table end column is the first ret, not the final ret as the prose method states. 0x5d07f0 final ret 0x5d083f, 0x5d0ae0 0x5d0b1b, 0x5d0d40 0x5d0d7b, 0x5d1460 0x5d149b. Row counts 35 and 26 are first-exit window counts; full-body counts are 41 and 31. The excluded tails are pop, xor, pop, ret only, so H1 is unaffected.
- N5 SUMMARY_A.md calls 0x5d07f0 the positive control and 0x5d0611 the negative control; the dispatch card names them the other way round. The measured facts (0 calls versus 1 call to 0x7c8b3d) are correct either way.
- N6 SUMMARY_A.md lists edx+0 and edx+4 as this-pointer-relative offsets for 0x5d05f0. edx holds the vector data pointer loaded from [ecx+4], so only ecx+4 is this-relative. The numeric set +0,+4 is still correct.
- N7 SUMMARY_B.md records its own sha256 as 9c2ac669, the file hashes to c5ee7ecd, and result_b.txt repeats the stale value. SUMMARY_A.md documents result_a.txt as 436fc1c8 which matches the file, while result_a.txt itself prints a different self sha 10ca72c3 because it hashes before the tail is appended.
- N8 Both summaries say the eight bodies contain no call, which is measured correct, but the reason is stronger than stated: no byte in any of the eight bodies is 0xE8 or 0xE9 at all, so there is not even an operand-embedded false positive inside a body. Every raw hit in a window belongs to a neighbouring function.
- N9 The seven-slot tables do contain real shared calls outside the eight slots, for example 0x5d0610 to 0x7c8b3d, so the absence is a property of the eight slot functions, not of the table family.

## Minimal reproduction

Run one command, it prints every check and every claim with got and reported values:

    cd /home/t628/projects/ra2-campaign-forge
    python3 _r295/round12/audit/audit.py > _r295/round12/audit/audit.txt

Independent hash check for the two inputs:

    sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv
    wc -l _r281_lead/insn.tsv

The per-function blocks of audit.txt start with an FN line, list every TSV instruction with the capstone comparison result, then the window hash, the row counts and the E8/E9 classification. Claim lines print the measured and the reported value, so every numeric statement can be re-derived without re-reading this report.
