CARD R298-AUD · auditor · work/cn:deepseek-v4.1-flash · 50 turns

You are a READ-ONLY cross-family auditor. Do not edit anything outside _r298/audit/. Do not launch gamemd.exe or dispatch subagents. Recompute every claim below independently in ONE self-contained python3 script over static bytes only and write _r298/audit/AUDIT.md. Never accept a card claim without recomputation; every REFUTED item must include the corrected number.

V1. Binary sha256 is 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; TSV sha256 is 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.

V2. Function 0x7c93e8 has a 20-instruction linear body ending in ret at 0x7c9416, raw first bytes 56 8b742408; it has a second ret at 0x7c942f after a branch, with an indirect call at 0x7c9428 to dword ptr [0x7e127c]. Verify each cited instruction address against PE raw bytes via pefile VA mapping; report count and mismatches.

V3. In the linear body the only stack argument read is at 0x7c93e9 mov esi,[esp+8], equivalent to entry [esp+4]; there are four direct E8 calls: 0x7cd9f5, 0x7cf7bd, 0x7cf7e8, 0x7cda56; no indirect call before the first ret.

V4. Whole-TSV direct E8 callers of 0x7c93e8 number 172 unique addresses; the stub instruction 0x7c8b41 is among them; fake 0x7c93e9 has zero callers. Stub 0x7c8b3d bytes are exactly ff742404e8a208000059c3.

V5. The allocator bridge 0x7c9442 holds 14 instructions to its first ret and directly calls 0x7c946e and 0x7d06e8; its callee 0x7c946e also directly calls 0x7cd9f5 and 0x7cda56. Verify whether the shared critical-section helper claim is supported; state PASS or REFUTED with exact addresses.

V6. Whole-TSV decoded E8 callers of 0x7c8e17 number 2832; fake 0x7c8e18 has zero; call sites 0x5d85b6, 0x5d8704, 0x5d8752 are present exactly once each.

V7. The 2832 callers classify into exactly this histogram using a final-argument-establishment window of at most 16 preceding instructions: exact_immediate 1682, register_derived 1032, stack_parameter 33, global_memory 2, this_field 15, register_or_call 31, unknown 37, other 0. If your independent classifier produces a different histogram, explain the classification rule difference and write REFUTED with your exact numbers.

V8. Distinct literal immediate source expressions number 137; the global address set is exactly one address 0xabed14 with frequency 2. Report exact values with top ten and total unique.

V9. No 0x7c8e17 call site has push 0x7c8d20 in its 16-instruction window; whole-TSV push 0x7c8d20 count is 4 and call 0x7c8d20 count is 527. Body 0x7c8e25 has exactly two direct callers 0x4015d2 and 0x734e93; their regions contain no 0x7c8e17 call site.

V10. Reconcile verdicts: card A says 0x7c93e8 is a game-specific allocator; card B says caller arguments of 0x7c8e17 are heterogeneous and the 0x7c8d20 callback pattern does not bind to that shell. Are these compatible under the evidence? State whether static bytes prove a dedicated class-specific interface or only generic utilities used by callers.

METHOD. One command writes and runs one python3 script. Stream TSV once for global counts and windows; use pefile only for cited-address byte checks; no capstone detail over whole text; no gamemd.exe execution. Print controls: positive 0x7c8b3d stub bytes and 0x7c8e17 call count, negative fake 0x7c93e9 and 0x7c8e18 zero. Report cited address count, PE mismatch count and sha256 of script and output.

OUTPUT. _r298/audit/AUDIT.md with a V1..V10 table, exact numbers, controls, and a final line AUDIT_FINAL: PASS or PARTIAL. Do not touch invariants, FACT_INDEX, gate files or four-piece files. No orphan processes.
