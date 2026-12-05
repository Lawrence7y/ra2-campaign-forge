# R325 Static Main Attack Evidence

Round R325, date 2026-12-05. Static only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit.

## Questions and verdicts

The lead question is whether any caller body of the three strict owner windows that read the count global 0x87cba4 writes that count global through a non-exact or register-indirect operand. Final verdict: H1-no. Exact count-global writes in all caller windows are zero. The three count rows are the same decoded reads already found in R324: 0x7d48de, 0x7d4b96 and 0x7d5a32, each with bytes 8b0da4cb8700 and operands ecx, dword ptr [0x87cba4].

A separate record-base bounded-write finding exists and must not be confused with a count-global write. Executor A reported H2 for the broader question of record-base writes and cited 0x7d4b2c and dword ptr [edx + eax - 4], 0, 0x7d4b46 and dword ptr [edi], ecx, and 0x7d5971 and dword ptr [ecx + edi - 4], 0. Lead recomputation and audit point A2 agree that the registers are loaded from globals 0x87cb98 and 0x87cb9c, whose PE dwords are 3 and 7, and that the writes address slots in the pointed-to 12-byte record array, not the global count slot 0x87cba4. Therefore executor A answers a different question and its H2 label is not accepted for the lead question.

Q2 verdict: H1. Static PE layout supports the coherent interpretation of globals 0x87cb98, 0x87cb9c, 0x87cba0 and 0x87cba4 as a 12-byte record plus a count field. The 64-byte anchor at VA 0x87cb90 maps to file offset 0x47cb90, first six dwords are 8, 0, 3, 7, 120 and 10, and the four target dwords are 3, 7, 120 and 10. The exact-reference census is 13 rows with distribution 4/4/2/3 across the four targets and five R324 owner windows. The zero direct count writes, the three count reads, the 3 and 7 bounds and the 120 stride are mutually consistent. The decoded lea and shift sequence forms a 12-byte stride in a pointed-to object; it does not by itself prove a runtime record, and no runtime claim is made.

## Executor and auditor cards

Task 2052 executor card r325_a_caller_provenance, magpie-anthropic work/cn:hy4flash-free, 80 requested turns: succeeded, 17 framework turns, 7.25 minutes, no OVERTIME. Delivered _r325/a/evidence.py, result.txt and SUMMARY_A.md. It found exactly three direct caller rows and three bounded register-indirect writes, but its H2 label answers the record-base-write question rather than the count-global-write question.

Task 2053 executor card r325_b_record_layout, magpie-anthropic work/cn:hy4flash-free, 80 requested turns: succeeded, 46 framework turns, 5.03 minutes, no OVERTIME. Delivered _r325/b/evidence.py, result.txt and SUMMARY_B.md. It reported PE anchor mapping, 64-byte hex, dword values, exact-reference census and stride evidence with H1.

Task 2054 audit card r325_audit, magpie-anthropic work/cn:hy4flash-free, 80 requested turns: succeeded, 30 framework turns, 3.60 minutes, no OVERTIME. Delivered _r325/audit/AUDIT.md with final tally AGREE=4, DISAGREE=1, UNSUPPORTED=0. It agreed with A1, A3, B1 and B2 and disagreed with A2, concluding H1-no for the lead count-global question. All three cards were reclaimed in this session; no child remained orphaned.

## Lead rule-D recomputation

Lead script _r325/lead/ruleD_recompute_r325.py performed one bounded-memory streaming pass over the corpus, independently verified both file hashes, row count and monotonic decoded addresses, checked all positive row bytes, the three owner-start calls, five negative tokens, zero exact count writers, 13 exact references and per-target counts, parsed PE32 headers and sections, mapped the anchor, checked the 64-byte hex and dwords, checked four minus-0x100 negative anchors, and checked output hygiene. Positive run: 24/24 PASS, exit 0, output _r325/lead/ruleD_positive.out. Negative control script _r325/lead/ruleD_negative_r325.py altered two expected values and produced 22/24 PASS, exit 1, with exactly the two intended failures in _r325/lead/ruleD_negative.out.

Audit-product recomputation verified _r325/audit/AUDIT.md sha256 270fd0588fca38ff8703137c4400d482362747e9d8c01e34745b2196a5500c62, 166 lines, CR=0, backticks=0, and the five point verdict lines A1 AGREE, A2 DISAGREE, A3 AGREE, B1 AGREE, B2 AGREE with final tally 4/1/0. All six executor outputs are LF-only and contain zero backticks.

## Scope limits

Static byte-level evidence only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference, no gate or FACT_INDEX edit. F23 and F35 remain unraised. No orphan forensic process remained at closeout.
