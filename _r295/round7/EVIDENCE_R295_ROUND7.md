# R295 round7 evidence: back-edge stack-slot identity and shared-esl argument consumption

## Question and discriminating observation

Q1: when 0x5d7655 is entered via the jl back edge at 0x5d7c7a, which absolute stack slot does it read, and does that slot alias the edx saved at 0x5d759a or the ecx-derived esi stored at 0x5d75aa.
Discriminator: positive-downward ESP depth (entry_esp minus current_esp) with each direct E8 callee first-ret immediate as the caller-side post-call compensation; absolute slot is disp minus depth. The sole control-flow edge into 0x5d7655 is checked across the whole corpus.
Q2: do the two callees 0x526d90 and 0x528c00 consume the shared esi as a section/key string pointer or as an object whose offset-zero field is a string.

## Lead recompute (24/24 PASS)

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, 4825360 bytes.
- 0x5d759a is 8954246c mov [esp+0x6c],edx; depth 0x11c; absolute slot 0x6c-0x11c = -0xb0.
- 0x5d75aa is 89742468 mov [esp+0x68],esi; depth 0x120; absolute slot 0x68-0x120 = -0xb8.
- 0x5d7655 is 8b74246c mov esi,[esp+0x6c]; depth 0x124; absolute slot 0x6c-0x124 = -0xb8. The read slot equals the 0x5d75aa store slot and differs from the saved-edx slot by 8 bytes. H2: saved-edx provenance is refuted; the read aliases the ecx-derived esi slot.
- 0x5d7653 is eb04 jmp 0x5d7659, skipping the 4-byte instruction at 0x5d7655; the sole edge into 0x5d7655 in the whole corpus is jl 0f8cd5f9ffff at 0x5d7c7a.
- Raw E8 rel32: 0x5d766b e820f7f4ff -> 0x526d90; 0x5d76a9 e85215f5ff -> 0x528c00.
- Callee profiles: 0x526d90 = 84 instructions, 6 direct E8, last ret 0xc, zero FF; 0x528c00 = 146, 11, last ret 0x10, zero FF.
- Whole-text per-E8 rel32 scan: 0x526d90 has 3 callers (0x5cf479, 0x5d766b, 0x76caab); 0x528c00 has 67 including 0x5d76a9.
- Positive control 0x7b4630 bytes 53568b74240c8bd9 PASS; negative fabricated address 0x59999999 decodes zero instructions PASS.

## Subagent deliverables

- Free exec card A task 1440, 36 turns, 605 s, OVERTIME 10.08 min vs 8 min budget (registered as required): _r295/round7/a/evidence_a.py, result_a.txt, SUMMARY_A.md. Independent BFS-style depth simulation returns depth 0x11c/0x120/0x124 and slots -0xb0/-0xb8/-0xb8, verdict H2. Lead initially used a different depth sign convention and produced conflicting slots; after aligning to the card convention and using measured first-ret immediates, lead and card A agree exactly.
- Free exec card B task 1441, 31 turns, 341 s, no OVERTIME: _r295/round7/b/evidence_b.py, result_b.txt, SUMMARY_B.md. It reports that both callees pass the shared esi to 0x7b5440, which reads [ecx] with default 0x889f64; the object type name is unproven.
- DeepSeek audit task 1442, 25 turns, 429 s, no OVERTIME: _r295/round7/audit/audit.py, audit.txt, AUDIT.md. P1..P7 give 12 sub-verdicts, all PASS. Rule D lead rerun of audit.py reproduces 12/12 PASS.

## Audit precision caveats (lead verified)

- The shared esi is not passed directly as ecx into 0x7b5440: 0x5d7662 push esi puts it at callee entry arg2; 0x526d9b mov ecx,[esp+0x20] reads arg2 at depth 0x18; then 0x526da0 calls 0x7b5440.
- 0x528c00 has a third 0x7b5440 call at 0x528c35 in addition to 0x528c13 and 0x528c23; the three ecx values come from three distinct stack arguments. Lead verified the bytes: 0x528c28 mov ecx,[esp+0x42c] loads arg1 (shared esi); 0x528c2f mov edi,eax saves arg2's string; 0x528c35 call 0x7b5440 uses ecx=arg1.
- The instruction skipped by eb04 at 0x5d7653 is 4 bytes, not 3; the jump target is unchanged.

## Verdict

Q1 H2 confirmed: the 0x5d7655 read slot is -0xb8, the ecx-derived esi slot, not the saved-edx slot -0xb0. Q2 qualified H1: the shared esi is statically consumed as an object pointer whose offset-zero dword is read as a string pointer with a NULL fallback to 0x889f64; it is not a raw section/key char pointer. The concrete INIClass type name and the contents of 0x889f64 are not promoted to FACT_INDEX. Semantic role names and runtime object identity remain unproven. Gate check_disc and FACT_INDEX are unchanged this round. No gamemd.exe launch, no full-text detail disassembly, no OOM, no orphan processes.

DONE
