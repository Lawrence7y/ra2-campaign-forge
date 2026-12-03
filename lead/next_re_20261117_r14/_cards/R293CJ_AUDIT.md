R293CJ Cross-family Audit: verify two executor cards and lead baseline correction

WORKDIR /home/t628/projects/ra2-campaign-forge. Read-only audit; never start gamemd.exe or any GUI. Do not modify invariant files. Request 50 turns. Deliver ALL checks in ONE Python3 script invocation with positive/negative controls; use pefile and capstone disasm_lite for whole-image scans and detail=True only on tiny windows. Do not run commands one by one to save turns.

Read _r293/r293cj/cardA/summary.json and _r293/r293cj/cardB/summary.json and independently recompute the numbered claims. Write results to _r293/r293cj/audit/audit.txt with one PASS/FAIL line per item plus recomputed values, and finish with a JSON block with keys checks, verdict, controls_pass.

A1: cardA verdict is H1. Verify from raw PE bytes at image base 0x400000 that bytes at 0x5d8730 are 53558b6c240c5685ed, decode from 0x5d8730 through the ret at 0x5d87d4 with opcode c20800, count instructions (card says 67), and report the exact set of [esi+off] displacements (card says 0,4,8,0xc,0xd,0x10). Confirm two direct E8 calls: 0x7c8e17 at 0x5d8752 and 0x7c8b3d at 0x5d8799.

A2: cardA says E8 edges to 0x5d8730 = 0 and E9 = 0 over the whole .text. Recompute using disasm_lite over the full .text section and report exact counts; also report total E8 and E9 counts (card says 55424 / 2634).

A3: cardA loop: at 0x5d8784 the source load is mov edx,[edx+eax*4-4] and at 0x5d8788 the destination store is mov [edi+eax*4-4],edx. Verify raw bytes and disassembly at these two addresses; confirm scale 4.

B1: cardB verdict H2, bodies differ materially. Verify instruction counts and ret addresses: 0x5d8590 has 28 instructions with ret 8 at 0x5d85d2; 0x5d8730 has 67 with ret 8 at 0x5d87d4. IMPORTANT CORRECTION TASK: lead baseline decoding of 0x5d8590 stopped at the first ret and reported only field offset 0xc; recompute the FULL function window 0x5d8590..0x5d862e (not stopping at the early ret at 0x5d85d2) and report the complete [esi+off] set and all direct E8 calls. State whether cardB is correct that the base body only touches +0xc and calls 0x7c8e17, and whether the lead baseline needs correction.

B2: cardB reports 10 vptr write sites to 0xabfda0/0xabfda8: 9 c7 05 direct writes (8 of 0x7eed20 plus one at 0x5d5b28 of 0x7eed40) and one mov-imm/store chain 0x5d79f5 -> 0x5d7a05. Recompute all c7 05 imm32 writes whose absolute target is 0xabfda0 or 0xabfda8 and whose imm32 is 0x7eed20 or 0x7eed40 over the full .text via byte-pattern scan, report each address and value, and verify count. Verify the two chain addresses and bytes 0x5d79f5 bf20ed7e00 / 0x5d7a05 893da0fdab00.

B3: cardB B6: from symbols.json and raw .rdata, vtable 0x7eed20 is ?$DynamicVectorClass@PAVMultiplayerGameMode@@ with slot2 (+8) 0x5d8730; vtable 0x7eed40 is ?$VectorClass@PAVMultiplayerGameMode@@ with slot2 0x5d8590. Recompute dwords at 0x7eed28 and 0x7eed48 and find the exact class entries in symbols.json. Report matches.

C1: positive controls: known bytes 8954246c at 0x5d759a and c705a0fdab0020ed7e00 at 0x5d5af1 must be detected by your scanners. Negative controls: fake global 0xabfdfc and fake vptr 0x7eee78 must yield zero c7 imm32 writes.

C2: sha256 of gamemd.exe = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 and symbols.json = 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Output A1,A2,A3,B1,B2,B3,C1,C2 as PASS/FAIL lines. Finish with JSON and verdict CONFIRMED/PARTIAL/REFUTED. If any card claim is wrong, state the corrected measured value explicitly.
