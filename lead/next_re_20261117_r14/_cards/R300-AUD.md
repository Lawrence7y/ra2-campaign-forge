CARD R300-AUD · auditor · work/cn:deepseek-v4.1-flash · 50 turns

You are a READ-ONLY cross-family auditor. Do not edit anything outside _r300/audit/. Do not launch gamemd.exe or dispatch subagents. Recompute every claim below independently in ONE self-contained python3 script over static bytes only and write _r300/audit/AUDIT.md. Never accept a card claim without recomputation; every REFUTED item must include the corrected number. Run your own script from the stated inputs, not by reading executor artifacts first.

V1. Binary sha256 is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; TSV sha256 is 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e; TSV has 1392706 lines; symbols sha256 is 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688; PE image base is 0x400000.

V2. Whole-TSV direct E8 caller counts are exactly: 0x7cf6b1=1, 0x7cf6ed=0, 0x7cf762=0, 0x7cf768=0, 0x7cf77f=1, 0x7cf7bd=3, 0x7cf7e8=3, fake 0x7cf7be=0. The three callers of 0x7cf7e8 are 0x7c9406, 0x7d0fd8, 0x7d101c. Report exact counts and addresses with PASS or REFUTED.

V3. Global reference counts are: 0xb78b8c=4, 0xb78b90=21, 0x87c584=5, 0xb78b84=3, 0xb78b94=16, 0xb78b98=13, 0xb78b9c=17. Verify by scanning all 1392706 TSV rows for the absolute address in operands. For 0xb78b8c, confirm writes at 0x7cf7ac, 0x7cfaf8, 0x7cfc08 and a read at 0x7cfb63. For 0xb78b90, confirm a write at 0x7cf79c and 0x7cfb03 and reads at 0x7cfae7 and 0x7cfdf5. Report PASS or REFUTED with exact addresses.

V4. Function 0x7cf7e8 ends with ret at address 0x7cfb12, and 0x7cfb13 is the next function entry (push ebp). Confirm from the TSV that 0x7cfaf8, 0x7cfb03 and 0x7cfb08 are inside 0x7cf7e8, so the writes to 0xb78b8c and 0xb78b90 at 0x7cfaf8 and 0x7cfb03 belong to the same lifecycle function as the 0x7cf77f init writes. Report PASS or REFUTED.

V5. 0x87c584 is an independent index bound, not the 16-descriptor capacity. Verify bytes: at 0x7cf762 the sequence is a184c58700 c3 8b442404 3df8030000 76 03 33c0 c3 6a01 a384c58700, giving a getter/setter bounded by 0x3f8 (1016). Verify cmp reg,[0x87c584] at 0x7c9473, 0x7d0f9a and 0x7d339b, and that 0x7cfb13 reads [0xb78b94] and [0xb78b98]. Confirm or refute that 0x87c584 differs from the 0x10 capacity. State PASS or REFUTED with exact bytes.

V6. Cleanup function 0x7cf6ed contains a full-table walk with 0x14 stride: lea esi,[eax+0xc] at 0x7cf70c, push [esi] at 0x7cf719, push [esi+4] at 0x7cf728, push [0xb78b9c] at 0x7cf72d, call ebp at 0x7cf733, add esi,0x14 at 0x7cf735, inc ebx at 0x7cf738, cmp ebx,[0xb78b94] at 0x7cf739, jl 0x7cf70f at 0x7cf73f. Verify each cited address against PE bytes via pefile VA mapping and report count and mismatches. Confirm or refute the stride claim.

V7. Free-path function 0x7cf7e8 tail contains push [eax+0xc] at 0x7cfa97, call [0x7e127c] at 0x7cfaac, lea eax,[eax+eax*4] at 0x7cfabd, shl eax,2 at 0x7cfac0, dec [0xb78b94] at 0x7cfae1, cmp eax,[0xb78b90] at 0x7cfae7, sub eax,0x14 at 0x7cfaef, mov [0xb78b8c],ecx at 0x7cfaf8, mov [0xb78b90],eax at 0x7cfb03. Verify each cited address against PE bytes and confirm or refute that together with V6 this is a shared [base+idx*0x14] walk with +0xc/+0x10 fields and HeapFree tail.

V8. IAT import resolution from the PE: 0x7e1190=KERNEL32.dll HeapDestroy, 0x7e1278=HeapAlloc, 0x7e127c=HeapFree, 0x7e1290=VirtualFree, 0x7e1298=HeapCreate. Positive controls: 0x7cf7ac bytes a38c8bb700, 0x7cf7a3 bytes 8325948bb70000, 0x7cf7e8 entry 55, 0x7cf6ed entry 53. Negative controls: fake VA 0xdeadbeef fails PE mapping; fake 0x7cf7be has zero direct E8 callers. Report each result.

Write AUDIT_FINAL as PASS, PARTIAL or REFUTED at the end, with a findings list V1 through V8. No file outside _r300/audit/ may be edited. No gamemd.exe execution, no whole-text capstone detail=True, no orphan processes.
