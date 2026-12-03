# R295 round6 evidence: saved-edx provenance refuted, shared esi operand retained

## Question and discriminating observation

Q: at 0x5d7590, does the saved-edx value written at 0x5d759a reach both callees 0x526d90 and 0x528c00, and do the two callees have distinguishable static roles.
Discriminator: ESP-relative absolute slot identity plus branch reachability at 0x5d7655; raw E8 rel32; first-ret callee bodies; whole-text E8 caller sets.

## Lead recompute (15/15 PASS)

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
- 0x5d759a is 8954246c mov [esp+0x6c],edx; 0x5d75aa is 89742468 mov [esp+0x68],esi; 0x5d7598 is 8bf1 mov esi,ecx.
- The two pre-jmp slots are distinct: edx at absolute -0xb0 and esi at -0xb8 relative to entry ESP. The A and B claim that the saved-edx slot feeds both callees is not supported.
- 0x5d7653 is ebp04 jmp 0x5d7659, skipping 0x5d7655; the sole control-flow edge into 0x5d7655 in the whole binary is jl 0x5d7c7a (0f8cd5f9ffff). The A note about first fallthrough is false.
- 0x5d7655 reads [esp+0x6c] into esi. It is entered only from the loop backedge, so a linear ESP accumulation from function entry is path-invalid there; the exact absolute slot identity at 0x5d7655 remains unproven by linear tracing alone, and the saved-edx provenance claim is not established.
- Register transport is confirmed: esi writes in 0x5d7655..0x5d76b2 are only 0x5d7655 and 0x5d76b2; push esi at 0x5d7662 and 0x5d76a1; zero esi writes strictly between the two pushes.
- Raw E8 rel32: e820f7f4ff at 0x5d766b resolves to 0x526d90; e85215f5ff at 0x5d76a9 resolves to 0x528c00.
- Callee profiles: 0x526d90 has 84 instructions, 6 direct E8, ret 0xc; 0x528c00 has 146 instructions, 11 direct E8, ret 0x10. Both have zero FF indirect calls in their bodies.
- Whole-text E8 byte-anchored plus disasm_lite callers: 0x526d90 has 3 callers at 0x5cf479, 0x5d766b, 0x76caab; 0x528c00 has 67 callers including 0x5d76a9.
- Positive control 0x7b4630 bytes 53568b74240c8bd985f6 PASS; negative fabricated address 0x59999999 decodes zero instructions PASS. Loop and slot controls 2/2 PASS.

## Subagent deliverables

- Free exec card A task 1436, 14 turns, 140 s, no OVERTIME: _r295/round6/a/SUMMARY_A.md, evidence.py, result.txt. It proposed H1 same shared operand with saved-edx provenance; the register-transport half is retained, the edx provenance half is refuted.
- Free exec card B task 1437, 12 turns, 106 s, no OVERTIME: _r295/round6/b/SUMMARY_B.md, evidence_b.py, result.txt. Its independent rel32, def-use, body count and caller count numbers match the lead recompute; its edx provenance narrative is refuted.
- DeepSeek audit task 1438, 21 turns, 400 s, no OVERTIME: _r295/round6/audit/AUDIT_R295_ROUND6.md. Rule D lead recompute confirms all numeric PASS items and both REFUTED claims.
- All three cards requested 80 turns for exec and 40 for audit, no card prose contains backticks.

## Verdict

H1 is split: register-transport PASS, saved-edx provenance REFUTED. Static role separation of the two callees is PASS under instruction count, direct call count and stdcall cleanup width; the exact semantic names INI enumeration and INI string retrieval remain unproven and are not promoted to FACT_INDEX.
Gate check_disc and FACT_INDEX are unchanged this round. No gamemd.exe launch, no full-text detail disassembly, no OOM, no orphan processes.

DONE
