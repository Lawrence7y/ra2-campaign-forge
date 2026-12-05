# R323S2 Static Main Attack Evidence

Round: R323S2, date 2026-12-05.
Question: do the surviving vtable stores and indirect calls name a concrete class and slot target, and do the related constructor bodies establish a base-then-derived vptr write pattern?

## Verdicts

A (slot identity): H1. The PE raw bytes at 0x7e4e78 enumerate seven dwords before the first zero: 0x477b10, 0x477c30, 0x477e10, 0x477840, 0x477f10, 0x477870 and 0x477890. symbols.json class ?$DynamicVectorClass@H has vtable_va 007E4E78, vfunc_count 7 and the exact same vfunc list. The three +8 dispatch calls at 0x59aaaf, 0x59ac02 and 0x7096e4 resolve through this vtable to slot index 2 at 0x477e10, which has a TSV entry row. The fourth call at 0x70975d uses byte offset 0x3c8, which is OUT_OF_RANGE for both 0x7e4e78 (7 slots) and 0x7e4db8 (55 slots); its runtime target is not claimed.

B (constructor body): H1. Constructor 0x477be0 has two rets at 0x477c0e and 0x477c27, with one write of 0x7e4db8 to [esi] at 0x477bf8 before both rets. Two peer bodies containing the other 0x7e4e78 stores are 0x4779d9 to 0x477a65 and 0x477dab to 0x477e0a. Each has an ecx-to-esi prologue, a 0x7e4db8 write before its 0x7e4e78 store, and one ret. This is static body structure only; it does not claim runtime inheritance or execution order.

## Executor cards

Two free HY4 executor cards were dispatched with 80 requested turns and recovered in-session:
- task 1999, card A, work/cn:hy4flash-free, 20 turns, 3.57 min, no OVERTIME. Deliverables: _r323/cardA_slot/evidence.py, result.txt and SUMMARY_A_SLOT.md.
- task 2000, card B, work/cn:hy4flash-free, 12 turns, 2.73 min, no OVERTIME. Deliverables: _r323/cardB_ctor/evidence.py, result.txt and SUMMARY_B_CTOR.md.

The first dispatch attempt used a doubled path and was rejected before any task started; the two tasks above are the only executed cards.

## Lead rule-D recomputation

Lead script _r323/lead/ruleD_recompute_s2.py streamed the TSV once, collected only target rows and body rows, read raw PE bytes at VA minus 0x400000, decoded only target rows with capstone detail=True and recomputed both verdicts. Output: _r323/lead/ruleD_recompute_s2.out and stdout mirror.

Controls:
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e PASS, rows 1392706 PASS.
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 PASS.
- symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 PASS, classes 988 PASS.
- PE first slot 0x7e4e78 is 0x477b10 PASS; PE first slot 0x7e4db8 is 0x478630 PASS; constructor anchors 0x477bf8, 0x477a5a and 0x477df3 match PASS.
- Exact symbol list equality and vfunc_count 7 for 0x7e4e78 PASS; +8 target 0x477e10 and TSV entry PASS; +0x3c8 out of range for both candidate vtables PASS.
- Constructor 0x477be0: two rets 0x477c0e and 0x477c27, one 0x7e4db8 write at 0x477bf8 before both, ecx-to-esi present PASS.
- Peer P1 0x4779d9 to 0x477a65: write 0x7e4db8 at 0x4779fa, write 0x7e4e78 at 0x477a5a, ecx-to-esi PASS.
- Peer P2 0x477dab to 0x477e0a: write 0x7e4db8 at 0x477dcb, write 0x7e4e78 at 0x477df3, ecx-to-esi PASS.
- Fake vtable 0x7eafd has zero exact token hits in TSV and in the three constructor bodies PASS.
- Result and summary files have zero CR and zero backtick bytes PASS.
- Lead artifact hashes: cardA result 1acf40f46e6917785d09ad6fffd66a76f30c5672b9d09cf23da04d3ee00f5928; cardA summary a33617210875abcea8696c09dfc4dbb0141f409e23e642b16d1c5408e5694883; cardB result ab5270f53f520231422ae06a0e398baeb7659ac3382409f277ebb4d7ce406e89; cardB summary c12aadff26454542ce6aca55aa06f74cfb345cb25d88048a28090553b43a6eef.

Two earlier lead recomputation attempts were killed with exit 137 because the script materialized too many Python objects before the streaming rewrite. They produced no accepted verdict and no partial output beyond initial hash rows. The final streaming script completed with no orphan forensic process.

## Scope limits

Static byte-level evidence only. No gamemd.exe launch, no runtime object identity claim, no whole-text detail disassembly, no gate or FACT_INDEX edit, no dynamic sampling. F23 and F35 remain unraised because coverage.tsv and function_atlas.tsv are absent, and the 86.19 historical value is untouched.
