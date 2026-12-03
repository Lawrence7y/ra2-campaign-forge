CARD R299-AUD · auditor · work/cn:deepseek-v4.1-flash · 50 turns

You are a READ-ONLY cross-family auditor. Do not edit anything outside _r299/audit/. Do not launch gamemd.exe or dispatch subagents. Recompute every claim below independently in ONE self-contained python3 script over static bytes only and write _r299/audit/AUDIT.md. Never accept a card claim without recomputation; every REFUTED item must include the corrected number. Do not try to read executor artifacts before they are complete; run your own script from the stated inputs.

V1. Binary sha256 is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; TSV sha256 is 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e; TSV has 1392706 lines; symbols sha256 is 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

V2. Function 0x7cf77f begins push 0x140 and calls IAT [0x7e1278], then writes eax to 0xb78b98; on success it zeroes 0xb78b90 and 0xb78b94, writes 1 to 0xb78b8c and 0x10 to 0xb78b84. Function 0x7cf6b1 calls IAT [0x7e1298] and stores the heap handle to 0xb78b9c. Verify each cited address against PE bytes with pefile VA mapping; report count and mismatches.

V3. Function 0x7cf7bd is 11 instructions with bytes a1948bb700 8d0c80 a1988bb700 8d0c88 3bc1 7314 8b542404 2b500c 81fa00001000 7207 83c014 ebe8 33c0 c3. It computes base + count*4*5 and treats each element as a 0x14-byte record with pointer field at +0xc; the upper bound is 0x100000. Verify all instruction bytes and state PASS or REFUTED with exact corrected body.

V4. Function 0x7cf7e8 reads [ecx+0x10] and [ecx+0xc], uses a bitfield at [0x44] or [0xc4] with index shr 4 minus 1, and chains descriptor records through fields +4 and +8. Confirm or refute with exact instruction addresses.

V5. The strict-window baseline for direct E8 callers of 0x7c8e17 is 2832 callers, exact_immediate 1681, register_derived 1039, stack_parameter 22, global_memory 2, this_field 9, register_or_call 26, unknown 53, other 0; distinct immediates 136 and unique global 0xabed14 frequency 2. Use the rule in _r298/lead/audit_boundary_recompute.py but re-implement or adapt it independently; report your histogram and any discrepancy.

V6. No strict window of any 0x7c8e17 caller pushes 0x7c8d20; whole-TSV direct E8 callers of 0x7c8d20 number 527; fake 0x7c8e18 and fake 0x7cf7be have zero direct callers. State PASS or REFUTED with exact counts.

V7. Positive controls: 0x5d85b6 and 0x5d8752 are direct call sites of 0x7c8e17; 0x7cf794 writes 0xb78b98; 0x7cf7a3 zeroes 0xb78b94; 0x7cf7e8 entry is push ebp. Negative controls: fake VA 0xdeadbeef fails PE mapping and fake 0x7cf7be has zero callers. Report each control result.

V8. If any top-12 immediate from the strict-window histogram equals a known vtable address in symbols.json or is written as c706/c705 into a register-relative field in a constructor-like body, name that value, address and RTTI. If none, state UNMAPPED. Do not infer runtime identity.

Write AUDIT_FINAL as PASS, PARTIAL or REFUTED at the end, with a findings list V1 through V8. No file outside _r299/audit/ may be edited. No gamemd.exe execution, no whole-text capstone detail=True, no orphan processes.
