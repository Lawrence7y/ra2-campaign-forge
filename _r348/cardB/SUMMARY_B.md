# S348 R348 Card B Summary

Verdict: H1.

Inputs:
- TSV hash: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, expected match True, physical lines 1392706, parse failures 0, CR 0.
- PE hash: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected match True, image base 0x400000.
- PE sections: .text va 0x1000 rawptr 0x1000; .rdata va 0x3e1000 rawptr 0x3e1000; .data va 0x412000 rawptr 0x412000; .rsrc va 0x77a000 rawptr 0x47e000; .detour va 0x793000 rawptr 0x497000.

Table 0x87c2a8 reference set, 4 rows:
- 0x7cd991 bytes bea8c28700: mov esi, 0x87c2a8; absolute table-base load, read.
- 0x7cd9fc bytes 833c85a8c2870000: cmp dword ptr [eax*4 + 0x87c2a8], 0; scaled-index read.
- 0x7cda04 bytes 8d3485a8c28700: lea esi, [eax*4 + 0x87c2a8]; scaled-index address computation.
- 0x7cda5c bytes ff3485a8c28700: push dword ptr [eax*4 + 0x87c2a8]; scaled-index read.

Guard 0x87c584 reference set, 5 rows:
- 0x7c9473 bytes 3b3584c58700: cmp esi, dword ptr [0x87c584]; absolute read.
- 0x7cf762 bytes a184c58700: mov eax, dword ptr [0x87c584]; absolute read.
- 0x7cf778 bytes a384c58700: mov dword ptr [0x87c584], eax; absolute write.
- 0x7d0f9a bytes 3b3584c58700: cmp esi, dword ptr [0x87c584]; absolute read.
- 0x7d339b bytes 3b1d84c58700: cmp ebx, dword ptr [0x87c584]; absolute read.

Body mapping, 9 ret-bounded or EOF-bounded bodies:
- 0x7c9473 -> body 0x7c946e-0x7c94bb, 30 rows, prev ret 0x7c946d, next ret 0x7c94bb.
- 0x7cd991 -> body 0x7cd989-0x7cd9f4, 34 rows, prev ret 0x7cd988, next ret 0x7cd9f4.
- 0x7cd9fc and 0x7cda04 -> body 0x7cd9f5-0x7cda55, 37 rows, prev ret 0x7cd9f4, next ret 0x7cda55.
- 0x7cda5c -> body 0x7cda56-0x7cda6a, 7 rows, prev ret 0x7cda55, next ret 0x7cda6a.
- 0x7cf762 -> body 0x7cf762-0x7cf767, 2 rows, prev ret 0x7cf761, next ret 0x7cf767.
- 0x7cf778 -> body 0x7cf776-0x7cf77e, 4 rows, prev ret 0x7cf775, next ret 0x7cf77e.
- 0x7d0f9a -> body 0x7d0f45-0x7d107c, 125 rows, prev ret 0x7d0f44, next ret 0x7d107c.
- 0x7d339b -> body 0x7d3374-0x7d33fc, 54 rows, prev ret 0x7d3373, next ret 0x7d33fc.

PE bytes:
- 0x87c2a8 and 0x87c584 are both in .data, va 0x412000, rawptr 0x412000.
- Dword dump: 33 dwords around each target, 16 preceding plus target plus 16 following, file offsets and little-endian values are in result.txt.
- At 0x87c2a8 file offset 0x47c2a8 value 0x00000000.
- At 0x87c584 file offset 0x47c584 value 0x000003f8.
- Nearby fixed-bound dwords among 0x3f8, 0x3f9, 0x1000: count 0 around 0x87c2a8. Nonzero neighbors around 0x87c2a8 include pointer-like values and 0x00b78238, 0x00b78268 and 0x00b78280, but no instruction reference identifies any of them as an index bound.
- 0x87c584 itself is flagged as a fixed-bound constant only because it is the referenced global loaded by visible absolute compare instructions; it is not adjacent to 0x87c2a8.

Compare decoding:
- 0x7cd9fc bytes 833c85a8c2870000: ModRM/SIB memory operand with eax as index and scale 4; from bytes alone the table index is register-sourced, not an immediate.
- 0x7c9473 bytes 3b3584c58700: absolute disp32 memory operand; from bytes alone the limit is loaded from memory at runtime, not encoded as an immediate in the compare instruction.
- The value 0x3f8 exists as data at 0x87c584. No static upper-bound immediate exists in any referenced body compare.

Controls:
- Negative address patterns: 0x87c2a9 refs 0, 0x87c585 refs 0.
- Negative displacement patterns: a9c28700 refs 0, 85c58700 refs 0.
- Negative E8 targets: 0x7cd9f6 operand refs 0 computed E8 refs 0; 0x7cda57 operand refs 0 computed E8 refs 0.
- Positive displacement a8c28700 appears in bodies 0x7cd989, 0x7cd9f5 and 0x7cda56.
- Positive helper presence: 0x7cd9f5 True, 0x7cda56 True.
- Positive guard dword at 0x87c584 equals 0x3f8 True.
- Fixed-bound compares count 0. Absolute-indexed table references count 0. The single absolute row 0x7cd991 is only a table-base load.

Conclusion:
The static corpus shows only eax*4 scaled table accesses inside the two helper bodies 0x7cd9f5 and 0x7cda55; the separate 0x7cda56 body uses the same scaled form for a push. The only visible limit comparison is the runtime-style absolute load from 0x87c584, whose static file value is 0x3f8. No instruction encodes a fixed upper bound on the table index and no adjacent global can be identified as a bound from static bytes. This does not establish any runtime claim about actual index values.

Artifacts:
- evidence.py
- result.txt
- SUMMARY_B.md

Requested-versus-actual turn count: requested 80, actual assistant turns used 26.
