# R359 Static Evidence Summary

Question 1: for the highest-xref R358 adjacent global pair, is the +8 sibling a companion pointer, a scalar, or an unused tail?
Question 2: are the eight remaining out-of-section E8 targets the same jump-table artifact as 0xf07d1e7e, or a different class?

## Deliverables

- Task 2176 HY4-free, 14 of 80 requested turns, _r359/cardA/result.txt and SUMMARY_A.md. VERDICT H2 under its own threshold: sibling 0x00b76988 has 38 exact 4-byte operand xrefs versus 114 at base 0x00b76980, so it is not an unused tail and not a threshold-equal companion. 16 shared ret-bounded windows, card reported 15 with reads of both; lead recompute confirmed 16. Honest disclosure: fake sibling 0x00b7370c has 3 real corpus rows, so the card fake-zero control fails; selection and verdict do not depend on it.
- Task 2179 HY4-free, 33 harness turns against 8-minute budget, _r359/cardB/result.txt and SUMMARY_B.md. VERDICT H2. Zero of eight sites have a preceding 4-byte jmp-table row with the site address as operand; eight of eight have no import thunk and no non-call exact-operand row; all eight E8 decodes match PE bytes and land outside all sections; zero of eight share the 0x7ca1d8 16-byte prefix; all eight targets are above image range 0x400000..0xb96000. The card's fake-threshold premise was factually wrong, disclosed as CARD_PREMISE_MISMATCH_DISCLOSED; the semantic verdict is unaffected.
- Task 2178 deepseek flash audit, 43 of 65 requested turns, [OVERTIME 14.97 min vs 8 min], returned REJECT 5/9 against the first Card B run and flagged the Card A fake-sibling control issue. Lead replay confirmed: the substantive xref counts, 8-site decodes, jmp 0/8 and prefix/range statistics all agree; the audit's Card B normal-form and H3 findings were against the superseded first run and are fixed in task 2179; the card fake-threshold premise error and Card A fake-sibling issue are real and were disclosed by the executors.
- Lead recompute _r359/lead/lead_recompute.txt: CHECKS 50 PASS 50 FAIL 0, one bounded TSV pass and one PE parse. No whole-text detail disassembly, no gamemd launch, no dynamic inference.

## Facts supported

- F-new candidate: 0x00b76980 and 0x00b76988 form an adjacent global pair in .data with respectively 114 and 38 exact 4-byte operand references in _r281_lead/insn.tsv; 16 ret-bounded windows contain references to both, of which the card counted 15 with reads of both. Evidence: _r359/cardA/result.txt, _r359/lead/lead_recompute.txt.
- F-new candidate: the eight remaining out-of-section E8 call rows at 0x409ff2, 0x52eb58, 0x52ebc1, 0x5a0074, 0x6dfe39, 0x70e915, 0x783b68 and 0x7dcbc8 decode to targets above the PE image range, have no preceding jmp-table row targeting the site, no import thunk, and no non-call exact-operand rows; they are not the 0xf07d1e7e jump-table artifact pattern. Evidence: _r359/cardB/result.txt, _r359/lead/lead_recompute.txt.

No FACT_INDEX, gate or ledger grade edit was made this round. Facts remain in _r359/ pending the version-directory and pointer flow.
