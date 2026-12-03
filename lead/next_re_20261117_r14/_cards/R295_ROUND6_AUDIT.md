# R295 round6 audit: shared operand and callee role conclusions

Role audit, 40 turns maximum. Read only. Verify the round6 A and B conclusions in _r295/round6 by one script and one command.

Question: are the H1 shared operand result, the 84/6/ret0xc and 146/11/ret0x10 callee profiles, and the caller counts 3 and 67 reproducible.

Checks:
1. Recompute raw E8 rel32 at 0x5d766b and 0x5d76a9 from PE bytes.
2. Recount esi writes and push esi in 0x5d7655..0x5d76b2; check no write strictly between 0x5d7662 and 0x5d76a1.
3. Independently count instructions and direct E8 calls in first-ret bodies of 0x526d90 and 0x528c00.
4. Recount callers of both callees with byte-anchored E8 plus disasm_lite confirmation over the whole .text.
5. Verify PE sha256 and the positive negative controls declared in both card summaries.
6. State each claim PASS or REFUTED with exact numbers. Do not edit invariant files. Write _r295/round6/audit/AUDIT_R295_ROUND6.md and end with DONE. Card prose must not use backticks.
