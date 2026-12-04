# R311 Card B Executor: zero-xref destructor-style body 0x7d1472

Role: executor, family hy4, model work/cn:hy4flash-free. Static only, no game launch. Requested 80 turns, deliver as soon as reproducible.

Question Q2: is the zero direct-call-xref body at 0x7d1472 an orphan dead stub, or is it statically connected to the 0x87c7a8 sentinel lifecycle through shared data references, adjacent wrapper bodies or indirect-call slots? Distinguishing observation: complete direct call and jmp xrefs to 0x7d1472, strict body rows from 0x7d1472 through its first ret, all 0x87c7a8 rows in nearby functions, and any indirect call slot loaded in the same strict bodies.

One-command evidence discipline: write one Python script _r311/cardB/evidence.py and run it once to emit _r311/cardB/result.txt and _r311/cardB/SUMMARY_B.md in a single invocation. Stream _r281_lead/insn.tsv once, never load whole-text md.detail, and use pefile for bounded PE reads.

Verify the same three corpus hashes as Card A and count TSV rows. Under one explicit predicate, report every TSV row whose operand is exactly 0x7d1472 with mnemonic call or jmp, and every row whose operand contains 0x7d1472 as a token. Report the strict body of 0x7d1472 through its first ret, including every call, every sentinel 0x87c7a8 reference and every indirect call slot. Report the strict bodies of 0x7d140b and 0x7d13da for comparison, including all calls and sentinel references. Report all decoded rows between 0x7d1460 and 0x7d1510 so that the adjacency of the body can be checked without inference. For each indirect call slot in those bodies, report the slot address and any decoded operand hits for that slot address in the whole TSV.

Controls: positive control requires the 0x87c7a8 sentinel rows at 0x7d1472 and 0x7d1504 to appear in the decoded rows. Positive control PE bytes at 0x7d1472 and 0x7d1504 must match TSV bytes at computed file offsets. Negative control fake target 0x7d1473 must have zero call or jmp xrefs. State all controls as PASS or FAIL.

Verdict format: H1 means static connection to the sentinel lifecycle under the published predicates; H2 means no such connection and the body remains an unresolved orphan under static evidence. Include VERDICT, counts, xref tables, body rows, adjacency rows, indirect slot census, PE anchors, controls and hash checks. All deliverables LF only with zero CR and zero backticks. Do not modify four-piece files, gates or FACT_INDEX.
