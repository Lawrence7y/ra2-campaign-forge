# R326V Static Main Attack Evidence

Round: R323 (R326V sub-round), date 2026-12-05.
Question A: are the edi and ecx values at the three concrete predicates on the 0x7c9232 to 0x7c9258 path traceable to prior in-scan writes, or external at the measured boundary.
Question B: do the 160 outside vtable stores have same-body dest-to-indirect-base loads, and how many are in strict store-before-load order.

## Verdicts
A: H1. All three target registers have a nearest prior write in the 0x3000-byte predecessor scan, and all three classify as arith-on-reg.
B: H1. There are 16 exact dest-to-base load matches in the same body, of which 9 have the store before the load, giving stricter static construction-to-dispatch candidates.

## Card A exact provenance (executor 1989)
- Predecessor scan 0x7c62d0 through 0x7c92d0: 3910 rows. Window 0x7c91d0 through 0x7c92d0: 112 rows.
- Target 0x7c9235 ecx: nearest prior write 0x7c920b bytes c1e902 shr ecx, 2, class arith-on-reg, 260 writer rows before the target.
- Target 0x7c923c edi: nearest prior write 0x7c9234 bytes 47 inc edi, class arith-on-reg, 245 writer rows before the target.
- Target 0x7c9246 ecx: nearest prior write 0x7c9235 bytes 49 dec ecx, class arith-on-reg, 261 writer rows before the target.
- Predicate controls: dec ecx at 0x7c9235 with prefix 49, test edi,3 at 0x7c923c with prefix f7c703000000, shr ecx,2 at 0x7c9246 with prefix c1e902, all PASS.
- PE byte anchors: 582 cited rows, zero failures. Result format: zero CR, zero backticks.

## Card B exact destination and dispatch evidence (executor 1990)
- Eight vtable outside store counts: 0x7e1afc 53, 0x7e1b04 44, 0x7e4e78 24, 0x7ea5f4 31, 0x7ee184 0, 0x7ee258 0, 0x7ee370 2, 0x7ee390 6. Total 160.
- Distinct normalized destinations 44, distinct ret-bounded bodies 85, register-indirect call or jmp rows in those bodies 124, near misses 2956, exact dest-to-base matches 16.
- The stricter store-before-load subset contains 9 matches. Examples: store 0x58e16c to dword ptr [esp+0x14] then load 0x58e24f mov edx,[esp+0x14] then call 0x58e25c dword ptr [edx+8]; store 0x58f0e8 to dword ptr [esi] then load 0x58f231 mov edx,[esi] then call 0x58f23a dword ptr [edx+8]; store 0x70960d to dword ptr [esp+0x18] then load 0x7096d7 mov edx,[esp+0x18] then call 0x7096e4 dword ptr [edx+8].
- All 300 executor-cited PE anchors (160 stores, 124 indirect sites, 16 exact loads) match raw bytes with file offset equal to VA minus 0x400000.
- Negative control fake vtable 0x7eafd has zero exact-token hits. All eight vtables are present in symbols.json.

## Provenance and rule-D independent recomputation
- Free HY4 executor task 1989, card A, work/cn:hy4flash-free, 80 requested, 13 turns, 2.93 min, no OVERTIME.
- Free HY4 executor task 1990, card B, work/cn:hy4flash-free, 80 requested, 15 turns, 5.12 min, no OVERTIME. Executor text said about 10 turns; harness wait is authoritative.
- Lead script _r326v/lead_verify.py recomputed both cards from PE bytes and TSV with streaming passes. It matched target provenance addresses 0x7c920b, 0x7c9234 and 0x7c9235; counts 3910, 112, 582, 160, 44, 85, 124, 16, 2956 and strict-order 9; and all eight per-vtable counts.
- Controls in lead recomputation: hash TSV, PE and SYM PASS; row count PASS; three predicate decodes and byte anchors PASS; fake source PASS; result format PASS; cited anchor checks 582/582 and 300/300 PASS; all controls PASS after one lead-script prefix-slicing correction.
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- Symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.
- Card A artifact sha256: evidence.py 6f0bfc302c887c478aebff28d7f0a502f9b3dada7372becb187267a75799ae92;
  result.txt 18e839f3e7b162d2ade811577e84be14040d45cbdeace806bdc564012fd570b0;
  SUMMARY_A.md 18909bfcaf1ecf9a592be198c0b7a8fcdc6ae9202da39bccb7ae3ec6ea1147db.
- Card B artifact sha256: evidence.py 913e021355cf1d45c56cb3a3f2b3111baa0886c0be741b7f1a0afeacd4671501;
  result.txt 121d5c17e72d2dda30b5f047381bd954a3599e372b45e175be0a0108cc9639a5;
  SUMMARY_B.md 96c18013f5fe897c0e9b5c24124bbe9ed6499132ea1d5277e14ab72a6c92c207.

## Scope limits
Static decoded-byte and operand evidence only. No gamemd.exe launch, no runtime execution, no object identity, no whole-text detail disassembly, no gate or FACT_INDEX edit. F23 and F35 remain unraised because coverage.tsv and function_atlas.tsv are absent. The 86.19 historical value is untouched. The 16 exact matches support an operand-level chain but do not prove that each store executes before its load at runtime.
