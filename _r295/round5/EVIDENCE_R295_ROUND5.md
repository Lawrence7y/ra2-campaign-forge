# R295 round5 evidence: 0x7b4630 helper and 0x5d7590 vptr consumption

## Setup and integrity
- Work dir: /home/t628/projects/ra2-campaign-forge
- PE: ra2bench/gamemd.exe, ImageBase 0x400000, sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Corpus: _r281_lead/insn.tsv, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 lines
- No md.disasm detail=True over .text. Corpus TSV linear scan only; pefile for targeted byte windows. No gamemd.exe launch. All background commands had timeout; no orphan processes at close.

## Question and discriminating observation
Question: does the 0x7b4630 helper write a label string into the same stack slot that later receives the mode vtable immediate, and does 0x5d7590 dereference the passed-in edx as a vptr?
- Card A H1: all six triples use one slot for helper output and vtable, with edx pointing at that slot. H2: at least one triple breaks this alignment.
- Card B H1: edx is dereferenced as a vptr inside 0x5d7590 with an indirect call through it. H2: edx is only an opaque argument, never a vptr.
- Discriminating observations: exact ecx/vtable/edx stack offsets in each triple, helper write set and ret, all indirect-call operands in 0x5d7590, bytes at 0x5d7590 and 0x5d75aa from PE.

## Lead recompute (23/23 PASS, _r295/round5/lead/lead_recalc.py)
- Helper 0x7b4630..0x7b468b: 41 instructions, c20400 ret 4. Five memory writes: 0x7b463b mov [ebx],0; 0x7b465e mov [ebx],eax; 0x7b4662 mov byte [eax],0; 0x7b467d rep movsd; 0x7b4684 rep movsb. Arg string pointer comes from [esp+0xc] at 0x7b4632. Allocation call 0x7c8e17, returns eax=ebx.
- Six E8 calls to 0x5d7590 at 0x5d7d5a/86/db2/dde/e0a/e36, stride 0x2c.
- Triple table (caller, helper ecx slot, vtable store slot, edx slot, vtable imm):
  - 0x5d7d5a: 0xc, 0x10, 0xc, 0x7eeebc
  - 0x5d7d86: 0x8, 0x10, 0x10, 0x7eeeb0
  - 0x5d7db2: 0x8, 0x14, 0x14, 0x7eeea4
  - 0x5d7dde: 0x8, 0x18, 0x18, 0x7eee98
  - 0x5d7e0a: 0x8, 0x1c, 0x1c, 0x7eee8c
  - 0x5d7e36: 0x8, 0x20, 0x20, 0x7eee80
- Verdict card A H2 confirmed: T1 vtable slot 0x10 differs from edx slot 0xc; T2..T6 vtable slot equals edx slot. Helper ecx slot is 0xc for T1 and 0x8 for T2..T6 (inherited from preceding 0x7b46f0 cleanup at caller+9). 0x7b46f0 call is caller+9 in all six.
- Static implication: for T2..T6 the vtable immediate overwrites the same stack slot that held the helper-returned string pointer before 0x5d7590 reads it. For T1, edx points at the string slot (0xc) while the vtable sits at 0x10. No runtime object identity inferred.
- Negative controls: fabricated caller 0x12345670 zero corpus lines; fabricated vtable 0x7eeec0 zero stores; fabricated helper call target 0x7b4632 zero references. All PASS.

## Card B independent recompute by lead
- 0x5d7590 body 0x5d7590..0x5d7cc8: 472 instructions. Entry bytes 81ec14010000 sub esp,0x114. edx saved at 0x5d759a mov [esp+0x6c],edx; reloaded at 0x5d7655 into esi and pushed as an opaque argument at 0x5d7662/0x5d76a1; esi overwritten at 0x5d76b2.
- Three indirect calls: 0x5d79d0 ff5204 [edx+4] with edx from [ecx] / ecx from [esp+0x78]; 0x5d7b16 ff5008 [eax+8] and 0x5d7bcc ff5208 [edx+8] with the global object at 0xabfda0. None sources its target from the saved edx slot. Zero literal ff1x encodings.
- Zero references to any of the six mode vtables anywhere in the 0x5d7590 body. Bytes at 0x5d75aa from PE: 89742468 (mov [esp+0x68],esi), matching corpus.
- 0x830a18 is .data and holds the NUL-terminated string MPModesMD.ini. The immediate 0x7e1afc at 0x5d75e8 is not any of the six mode vtables.
- Verdict card B H2 confirmed: the six mode vtables are not consumed as virtual dispatch inside 0x5d7590.

## Subagents and cross-family audit
- Free exec card A task 1432: 26 turns, 342 s, hy4flash-free, no OVERTIME, DONE-A H2. Deliverables _r295/round5/a/cardA.py|cardA.txt|SUMMARY_A.md.
- Free exec card B task 1433: 15 turns, 238 s, hy4flash-free, no OVERTIME, DONE-B H2. Deliverables _r295/round5/b/cardB.py|cardB.txt|SUMMARY_B.md.
- Deepseek audit task 1434: final audit.py/audit.txt completed after a self-correction pass, no OVERTIME note in output. 8 claims: A1/A2/A3/A4/B2/B3/C1 PASS (7/8); B1 REFUTED; 13/13 selftests PASS.
- Rule D main-session recompute: the sole remaining REFUTED claim B1 is a precision defect, not a data error. The audit claimed a literal mov [esp+0x68],ecx, but corpus and PE both show mov esi,ecx at 0x5d7598 followed by mov [esp+0x68],esi at 0x5d75aa (89742468); MODRM 0x74 stores ESI, not ECX. Semantically ecx is preserved via esi. The audit final run independently confirmed the lead T2..T6 helper-ecx finding in selftest POS8 (re-lea ecx,[esp+8] after each 0x7b46f0 cleanup), and its A4 now PASSes with VSLOT_EQ_EDX N Y Y Y Y Y.
- An earlier audit run had two selftest FAILs from an incorrect PE byte span and an over-broad [esp+0x6c] count; the audit self-corrected, and the final run reports 0 selftest FAILs with PE byte crosscheck equal=True and scoped slot-store count 1. Lead direct PE read independently confirms 81ec14010000 at 0x5d7590 and 89742468 at 0x5d75aa.

## Gate and ledger discipline
- check_disc.py current state is exit 1 with 2 FAIL (C16 348/350, C16b unpinned) — not backfilled this round. No FACT_INDEX promotion: these are context/static classification findings, not new pinned fact rows. V657 not rolled back.
- Runtime object identity, container values and dynamic landing points remain win-main tasks. No meta-audit topics touched; dead lines not revisited.
