# R293CF/CG/CH Static Evidence: Six Initializer subclass vtables and 0x5d7590 saved EDX chain

Questions:

Q1: Do the six caller-installed vptrs 0x7eeebc, 0x7eeeb0, 0x7eeea4, 0x7eee98, 0x7eee8c, 0x7eee80 begin real vtable tables with recoverable slot layout and RTTI identity? Distinguishing observation: contiguous .text pointer slots at each VA matching symbols.json vfuncs and a type descriptor name; negative control at 0x7eee7c/0x7eee78.

Q2: Does 0x5d7590 use its saved entry EDX (0x5d759a mov [esp+0x6c],edx) as a vptr source for indirect dispatch? Distinguishing observation: a normalized-ESP read of the saved slot feeding a vptr load and call [reg+disp] on the same chain.

Inputs (sha256):
- ra2bench/gamemd.exe 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- out/reverse/symbols.json 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- _r293/r293cf/cardA/cardA.txt, cardA/summary.json (free task 1340, 9 turns)
- _r293/r293cf/cardB/cardB.txt, cardB/summary.json (free task 1341, 11 turns)
- _r293/r293cf/audit/audit.txt (deepseek task 1342, cross-family audit)
- _r293/r293cf/lead/lead_recalc_final.txt, lead_norm_trace4.txt, lead_c4_chain.txt (lead Rule D recomputation)

## Q1 result: H1 — six real two-slot vtables, named and byte-confirmed

All six addresses are in .rdata with IMAGE_BASE 0x400000 and begin exactly two consecutive dword pointers into .text; the third dword is not a .text pointer. Each pair equals the vfuncs list in symbols.json, and each COL at the address stored in VA-4 has its type_descriptor_va at COL+12. Decoded type descriptor names at TD+8:

| vtable VA | slot 0 | slot 1 | symbols class | TD name |
|---|---|---|---|---|
| 0x7eeebc | 0x5d7ff0 | 0x5d8170 | ?$Initializer@VMultiplayerBattle@@@MultiplayerGameMode | .?AV?$Initializer@VMultiplayerBattle@@@MultiplayerGameMode@@ |
| 0x7eeeb0 | 0x5d8010 | 0x5d81b0 | ?$Initializer@VMultiplayerManBattle@@@MultiplayerGameMode | .?AV?$Initializer@VMultiplayerManBattle@@@MultiplayerGameMode@@ |
| 0x7eeea4 | 0x5d8030 | 0x5d81f0 | ?$Initializer@VMultiplayerSiege@@@MultiplayerGameMode | .?AV?$Initializer@VMultiplayerSiege@@@MultiplayerGameMode@@ |
| 0x7eee98 | 0x5d8050 | 0x5d8230 | ?$Initializer@VUnholyAlliance@@@MultiplayerGameMode | .?AV?$Initializer@VUnholyAlliance@@@MultiplayerGameMode@@ |
| 0x7eee8c | 0x5d8070 | 0x5d8270 | ?$Initializer@VFreeForAll@@@MultiplayerGameMode | .?AV?$Initializer@VFreeForAll@@@MultiplayerGameMode@@ |
| 0x7eee80 | 0x5d8090 | 0x5d82b0 | ?$Initializer@VMPCooperative@@@MultiplayerGameMode | .?AV?$Initializer@VMPCooperative@@@MultiplayerGameMode@@ |

0x7eee8c is confirmed as the FreeForAll table, not a typo. All 12 slot values decode as valid instruction starts in .text: slot 0 is 8a442404 (mov al,[esp+4]) for five tables; the sixth slot 0 starts 6844030000 (push 0x344). Slot 1 entries are push 0x40 / push 0x344 wrappers. Positive control 0x7eee74 = InitializerBase@MultiplayerGameMode, 2 slots 0x5d7fd0/0x4c9150. Negative controls 0x7eee7c and 0x7eee78 have zero symbols.json vtable_va matches and no two-.text-slot table at the exact VA. Lead recomputation: all six slot/count/RTTI checks PASS, negatives zero.

## Q2 result (corrected by closed-model recount): H1 — saved EDX feeds the 0x5d79d0 indirect dispatch

0x5d759a bytes 8954246c writes entry EDX to normalized slot -176. A linear capstone decode of 0x5d7590..0x5d7cc8 finds:
- The only write to normalized slot -176 is 0x5d759a. The superficially same-slot write at 0x5d75ce (895c2474 mov [esp+0x74],ebx) has esp delta -292 under the card model, giving slot -218, not -176; under the convention-correct ret-N model it is slot -168.
- The literal read 0x5d7655 8b74246c mov esi,[esp+0x6c] normalizes to -204 (card model) or -184 (convention-correct model); it never reads the saved slot.
- Three indirect calls in the function: 0x5d79d0 ff5204 call [edx+4], 0x5d7b16 ff5008 call [eax+8], 0x5d7bcc ff5208 call [edx+8]. Their base-register chains are 0x5d79b5 mov ecx,[esp+0x78] then 0x5d79be mov edx,[ecx]; 0x5d7adb mov eax,[0xabfda8] then 0x5d7b0a mov eax,[0xabfda0]; and 0x5d7bbd mov edx,[0xabfda0]. None uses normalized slot -176, and none has a data-flow chain from the saved EDX write. The 0x5d79be chain includes a vptr-style load from an object, but the object is from slot 0x78 written by 0x5d75d2/0x5d75ce field stores, not the saved EDX slot.

ERRATUM — the first audit-file snapshot was superseded by the final audit (task 1342, 41 turns, 16.0 min, OVERTIME). The final result reports C1/C2/C3/C4/C7/C8 PASS and C5/C6 FAIL. Lead Rule D recount adopts the final audit's closed ESP model: a control-flow-aware worklist credits direct callee ret-N (30/30 homogeneous; 0x4739f0/0x473c50/0x7b4630 all ret 4 at c20400), solves three indirect callee pops by exact closure (unique solution 24/8/8 = 4 times pushed-arg counts 6/2/2), yields delta 0 at ret, loop balance 0x5d7659=0x5d7c7a=-292, and delta 0x5d759a=-284. Under that model 0x5d759a 8954246c (slot -176, write) and 0x5d79b5 8b4c2478 (slot -176, read) alias with no intervening write to -176; 0x5d79be mov edx,[ecx] then 0x5d79d0 ff5204 call [edx+4] is a genuine data-flow chain. Card B's model only credited 0x7b4630 with +4 and left delta@ret=-212, so its -204/-312 numbers were artifacts. Q2 is corrected to H1 for the 0x5d79d0 site; the other two indirect calls (0x5d7b16/0x5d7bcc, globals [0xabfda0]) stay unlinked. 0x5d7655 still does not read the saved slot, but correct normalized values are -184/-292.

Controls: positive — 0x5d759a/0x5d7655/0x5d79d0/0x5d7b16/0x5d7bcc decode to expected bytes; 0x7eee74 positive control matches. Negative — 0x7eee7c/0x7eee78 zero symbol/vtable matches; fake r16 and slot 0x7fffffff queries zero hits. No whole-.text detail=True scan; only small detail windows. No gamemd.exe launch. No orphan processes at close.

Subagent turn accounting: free 1340 (Card A) succeeded, 9 turns, 3.7 min, H1 with six tables and RTTI; free 1341 (Card B) succeeded, 11 turns, 1.87 min, delivered H2 with three indirect-call chains but its ESP model did not close (delta@ret=-212); audit 1342 deepseek succeeded, 41 turns, 16.0 min OVERTIME, final audit.txt 6 PASS / 2 FAIL with a closed ESP model (delta@ret=0, unique indirect pop solution 24/8/8); lead adopted the closed model and corrected Q2 to H1 for 0x5d79d0.
