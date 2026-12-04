# R297 Static main attack evidence: calibrated call census and four-vtable PAD chain

Round R297. Static binary main attack on gamemd.exe. Question: after calibrating the direct-call detector on a known e8 call, do the 12 bodies that store vtable head 0x7e5bc4 have direct e8 callers, and can decoded syntax distinguish initialization shape from embedded or temporary placement? Second question: are 0x7e5be4 and 0x7e5c04 canonical PAD hierarchy vtables independent of the two already known, and do all four PAD vtables have cross-references in the decoded corpus?

Corpus hashes: TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706. PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, ImageBase 0x400000. symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, 988 classes. No gamemd launch, no whole-text detail disassembly, no gate or FACT_INDEX edits, no orphan processes.

## Discriminating observations and verdicts

Card A verdict H1. The known e8 positive control at 0x40100a is correctly decoded to target 0x407100; a one-byte fake displacement maps to 0x4070ff and hits nothing. All 12 previously derived body entries and all 12 plus-one fake entries have zero computed-target e8 callers and zero operand-text callers. The 12 bodies cannot be separated into confirmed DynamicVectorClass constructors versus embedded-subobject writes: under the strict definition zero bodies are pure initialization shape and 12 are embedded or temporary placement shape; under the looser card-sentence definition seven bodies have some initialization indicator but none are pure, because all 12 also satisfy the embedded or temporary indicator. The syntactic reason is that every first vptr store is at least 26 rows into the emitted body slice, so no body has the early constructor-store shape.

Card B verdict H1. All four PAD vtables 0x7e5bc4, 0x7e5be4, 0x7e5c04 and 0x7e5c24 have canonical RTTI chains in PE bytes. For each: COL first three LE32 are zero and plus-12 type descriptor pointer equals the symbols.json record; type descriptor plus 8 decodes the corresponding MSVC inline name; seven LE32 vtable slots match JSON vfuncs; plus-one byte controls differ at COL, TD and vtable. Whole-TSV census is 13, 2, 7 and 6 operand hits respectively, with fake plus-one tokens 0x7e5bc5, 0x7e5be5, 0x7e5c05 and 0x7e5c25 all zero. Decoded-syntax classes are 13/2/7/6 total hits, with immediate stores 13/2/4/6, operand reads 0/0/0/0, and other 0/0/3/0. The three other hits at 0x7e5c04 are mov reg, imm into registers, not memory stores or reads.

## Free executor cards

Task 1633, provider magpie-anthropic, model work/cn:hy4flash-free, role exec, requested 80 turns, actual 41 turns and 691 seconds, reported [OVERTIME: 11.52 min versus 8 min budget]. Delivered _r297/static/cardA/evidence.py, result.txt and SUMMARY_A.md. Final artifacts sha256: evidence.py 6eb5bfdc8734c0ca5897f650824905c338c164afec180fc2b2de292d294002a3, result.txt b9ec6d5baffc7177c9fe5bef38546923e9b47992fe2109ac5189ad979b7d6735, SUMMARY_A.md d8ad6032b0c6da1d2c858291ecbc6e2185e4fe22a96e3c4c480466d2416ce873. Result 373 LF, 0 CR, 0 backticks. The card's init-shape wording was internally inconsistent, so the executor emitted both strict and card-sentence interpretations; both yield H1.

Task 1634, provider magpie-anthropic, model work/cn:hy4flash-free, role exec, requested 80 turns, actual 12 turns and 216 seconds, no OVERTIME. Delivered _r297/static/cardB/evidence.py, result.txt and SUMMARY_B.md. Final artifacts sha256: evidence.py 26bc16b5d2c96bba67e295248f5fda18fb62e02e8db0382aa0b2f625c9d10f97, result.txt 8e5361e051468ab3c523743fdac2a7138991e2a567f657d49727c3f99aa9fb63, SUMMARY_B.md 589419563754515f51dfe65b7161b66159677809f209218e13339db639ee2cf9. Result 137 LF, 0 CR, 0 backticks, self-hash verified.

## Lead rule-D recomputation

The lead independently recomputed both cards in _r297/static/lead/lead_recompute.txt. The first pass had three lead-side classifier bugs: wrong PE image-base field offset, treating operand text as a standalone field in a four-column TSV row with no operands for nop rows, and the same field-index issue for destination classes. After correcting those, 62 of 62 independent checks passed, covering corpus hashes, 1392706 rows, four JSON records, 4/4 RTTI chains, seven-slot vtable matches, plus-one controls, the four TSV census counts and four fake-zero controls, positive e8 calibration, 12 zero direct callers, 13 store anchors, destination distribution, PE bytes at every anchor and artifact self-hashes. A separate artifact verification added 20 of 20 PASS, including the six final artifact hashes from the wait_subagents output and both result self-hashes.

## Gate state

Gate baseline was run before new evidence: lead/next_re_20261117_r14/check_disc.py returned rc=1 with 2 FAIL, unchanged from R296Q: C16 hollowed sections 348 and 350, and C16b 85 unpinned sections. No gate or FACT_INDEX files were edited this round. Build/functional tests are not applicable: this is static binary evidence only.

## Scope limits

No runtime object identity, heap state, allocation success, callback target identity or dynamic dispatch target is inferred. The direct-call result is now calibrated by a positive control, but it still covers only direct e8 call rows in the decoded corpus, not indirect dispatch. The body classification is syntactic: it does not name the owning runtime class. All numbers were measured before writing.
