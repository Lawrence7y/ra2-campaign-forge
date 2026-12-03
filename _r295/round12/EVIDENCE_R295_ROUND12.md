# R295 round12 evidence: internal helper calls of shared slot functions

## Questions and discriminating observations

Q-A: do the eight round11 shared slot functions contain real instruction-boundary E8/E9 calls to shared helpers, or are call-like bytes absent from their bodies? H1: leaf bodies with no internal callee. H2: at least one genuine shared helper callee. Discriminator: instruction-boundary decode over the complete body versus raw-byte hits in surrounding windows.

Q-B: do the corpus TSV call rows and independent raw-byte decode agree, and are the eight functions still paired at slot 1 and slot 6 across the 23 COL-prefixed seven-slot tables including the fourth sibling 0x7eeaf4? Discriminator: bidirectional call-row comparison and raw dword table mapping.

## Delivery summary

Free exec #1460 hy4flash-free, 41 turns, 333 seconds, no OVERTIME: _r295/round12/a/evidence_a.py, result_a.txt, SUMMARY_A.md, HELPER_VERDICT=H1.
Free exec #1461 hy4flash-free, 53 turns, 468 seconds, no OVERTIME: _r295/round12/b/evidence_b.py, result_b.txt, SUMMARY_B.md, CALLGRAPH_VERDICT=H1.
DeepSeek audit #1462, 31 turns, 829 seconds, OVERTIME note 13.82 min versus 8 min budget: _r295/round12/audit/audit.py, audit.txt, AUDIT.md. AUDIT_VERDICT=FAIL on claim precision only; C1 to C6 structural checks all PASS; Q-A=H1 and Q-B=PASS.
Lead rule-D recompute: _r295/round12/lead/lead_recompute.py 41 PASS 1 FAIL (the single FAIL is SUMMARY_B stale self-sha); _r295/round12/lead/audit_recompute.py 28 PASS 0 FAIL, independently confirming every audit precision claim.

## Result

Both hypothesis tests return H1. All eight function bodies contain zero instruction-boundary E8/E9 calls. The audit adds a stronger observation: none of the body bytes is 0xE8 or 0xE9 at all. Raw E8/E9 hits in 256-byte and 4096-byte windows belong to neighboring functions, either as their real call boundaries or as operand bytes. The suspected embedded call in 0x5d07f0 is absent; the real call at 0x5d0626 in the non-slot body 0x5d0611 targets 0x7c8b3d and serves as a positive control proving detector sensitivity. The known direct call at 0x528c13 targets 0x7b5440 and is also detected.

Field offsets are recoverable from decoded operands, mainly ecx-relative +0/+4/+8 and esp-relative argument slots, but these are leaf field or comparison operations. No shared internal callee exists among the eight slot functions, so no shared-call-graph explanation is supported. Neighboring non-slot functions in the same table family do contain real calls, such as 0x5d0610 to 0x7c8b3d, so the absence is a property of those eight slots, not of the entire table family.

Table mapping remains consistent: 23 COL-prefixed seven-slot tables in 0x7ee800..0x7eec00, each of the eight functions appears in exactly two tables at slot 1 or slot 6, and the fourth sibling 0x7eeaf4 carries slot1 0x5d1460 and slot6 0x5d07e0.

## Audit precision corrections, independently recomputed by lead

1. SUMMARY_A labels four function ends as final ret but gives the first ret. Final rets are 0x5d083f, 0x5d0b1b, 0x5d0d7b, 0x5d149b; complete-body instruction counts are 41, 31, 31, 31. The excluded tails are only pop, xor, pop and ret with no calls, so H1 is unchanged.
2. The prose figure 533 is not reproducible. Lead measured 475 E8/E9 bytes across the eight 4096-byte windows, 59 in the 0x5d0611 control window, 534 for their sum, and a distinct-union count of 109. The audit N1 note that 475 plus 59 equals 533 is itself arithmetically wrong; lead records 475 and 534 instead.
3. Three accessor windows are 11 bytes, not 26; three comparison windows are 52 bytes, not 27.
4. SUMMARY_B self-sha is stale: reported 9c2ac669598da253f450b23cd3ab890c1e6b61dc7411c2387b5808c2dd7dfaba, actual c5ee7ecdd71f9d680b6f37279e4a2e603048ec81cd015b9f87b1e147760096d3. result_a.txt also prints an older internal self-sha while its actual file sha matches SUMMARY_A.
5. Function 0x5d05f0 uses edx +0/+4 that are not this-pointer-relative; do not promote those operands to object fields.

## Boundaries

This round changes no FACT_INDEX or gate state. No gamemd.exe launch, no whole-text detail disassembly, no invariant edits before the four-piece append, no meta-audit topics, no dynamic claims. All verdicts are static corpus and PE evidence only.
