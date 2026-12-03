CARD R297-AUD · auditor · work/cn:deepseek-v4.1-flash · 50 turns

You are a READ-ONLY cross-family auditor. Do not edit any file outside _r297/audit/. Do not launch gamemd.exe. Do not dispatch subagents. Use local static bytes only. Audit the following claims about ra2bench/gamemd.exe and _r281_lead/insn.tsv by recomputing each independently with a single self-contained python3 script, then write your verdicts to _r297/audit/AUDIT.md.

CLAIMS TO VERIFY (mark each PASS or REFUTED with exact numbers and the byte evidence):

V1. Binary sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476; TSV sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e.

V2. Function 0x7c8d20 has 85 instructions to and including its only ret at 0x7c8def; raw prologue bytes 55 8bec; reads two byte pointers from [ebp+8] and [ebp+0xc]; contains ASCII case-fold logic with constants 0x41 and 0x1a; calls 0x7cb063 twice and 0x7cd9f5/0x7cda56 once each. It is a real callable case-insensitive string comparison style function, not an opaque constant.

V3. In the whole TSV, direct E8 callers of 0x7c8d20 number 527; operands containing the literal 0x7c8d20 number 531; raw little-endian dword 20 8d 7c 00 appears at exactly two mapped VAs 0x7348d3 and 0x734e8a. Neither 0x4015d2 nor 0x734e93 is itself a call to 0x7c8d20; both are calls to 0x7c8e25 preceded by push 0x7c8d20.

V4. Direct E8 caller counts: 0x7c8e17 has 2832 callers; 0x7c8b3d has 4498; 0x7c8d20 has 527. The three direct caller sets are pairwise disjoint (all overlaps zero).

V5. Function 0x7c8b3d is a 4-instruction tail-ish free stub: ff742404 push [esp+4]; e8a2080000 call 0x7c93e8; 59 pop ecx; c3 ret. It takes one stack argument and pops it with caller cleanup.

V6. Body 0x7c8e25 contains two indirect calls with raw bytes ff5518 and operands call dword ptr [ebp+0x18] at 0x7c8e62 and 0x7c8ea1; first call has arguments pushed at 0x7c8e5e (dword [ebp+8]) and 0x7c8e5f? Verify exact order and addresses; do not assume the order from this card. The slot [ebp+0x18] is the fifth stack argument at body entry (args at +8,+0xc,+0x10,+0x14,+0x18).

V7. In setter 0x5d8730, allocation path is lea eax,[ebp*4] at 0x5d874a, push eax at 0x5d8751, call 0x7c8e17 at 0x5d8752; free path is mov eax,[esi+4] at 0x5d8795, push eax at 0x5d8798, call 0x7c8b3d at 0x5d8799, then mov [esi+4],0 at 0x5d87a1. Base setter 0x5d8590 mirrors this with alloc call at 0x5d85b6 and free call at 0x5d8606.

V8. Destructor 0x5c5990 has two free calls: 0x5c59a8 and 0x5c59cb, both to 0x7c8b3d, with corresponding zeroing of [esi+4] at 0x5c59b0 and [esi+8] at 0x5c59c1. Function length to ret 4 at 0x5c59d6 is 24 instructions ending with c20400.

V9. Symbol table out/reverse/symbols.json is class-based (keys source, image_base, text_sha256, diagnostics, classes) and has no direct flat name for 0x7c8d20, 0x7c8e17 or 0x7c8b3d. Do not infer a name from a vfunc table unless an exact address match exists.

V10. Resolve the executor conflict. Card B verdict is INDEPENDENT_UTILITIES (direct caller-set intersection zero; bodies are generic CRT-like new/delete; no symbol pairing). Lead verdict is PAIRED_INTERFACE at the field level (both setters allocate into [esi+4] via 0x7c8e17 and free [esi+4] via 0x7c8b3d gated by byte flag [esi+0xd]; destructor 0x5c5990 mirrors this). Recompute the exact setter and destructor sequences and state whether these are compatible: generic utilities can still form a caller-level paired interface. Do not infer which runtime caller uses which callback. State clearly if static bytes cannot prove a dedicated type-specific interface.

METHOD. One command that writes and runs one python3 script must emit all evidence at once. Stream TSV once; use pefile VA-to-file mapping for raw bytes; print exact counts, addresses, raw bytes, and PASS/REFUTED for V1..V10. Include positive controls (known addresses 0x7c8e17, 0x7c8b3d, 0x5c59a8) and negative controls (fake 0x7c8d21 not a call target, fake 0x7c8b3e not a call target). Include rule-D note: every REFUTED item must give the corrected number. Do not simply accept the card claims.

OUTPUT. Write _r297/audit/AUDIT.md with a table of V1..V10 verdicts, exact recomputed values, control results, sha256 of your script and output, and one final line AUDIT_FINAL: PASS or PARTIAL. Do not touch invariants, FACT_INDEX, gate files or four-piece files. No gamemd.exe launch. No orphan processes.
