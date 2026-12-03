R293CI Cross-family Audit: verify three executor cards

WORKDIR /home/t628/projects/ra2-campaign-forge. Read-only audit; never start gamemd.exe or any GUI. Do not modify invariant files. Request 50 turns. Deliver all checks in one Python3 script invocation with positive/negative controls; use pefile and capstone disasm_lite for whole-image checks and detail=True only on tiny windows.

Read these three result files and independently recompute the numbered claims. Write results to _r293/r293ci/audit/audit.txt with one PASS/FAIL line per item plus recomputed values and a final JSON block with keys checks, verdict, controls_pass.

A1: In _r293/r293ci/cardA/summary.json, verdict is H2 and writes.total is 0. Verify from raw PE bytes at image base 0x400000 that the bytes at 0x5d759a/0x5d79b5/0x5d79be/0x5d79d0 are 8954246c/8b4c2478/8b11/ff5204. Confirm by a linear byte-pattern scan of .text that none of the six vptr constants 0x7eeebc/0x7eeeb0/0x7eeea4/0x7eee98/0x7eee8c/0x7eee80 appears as an imm32 c7 write inside 0x5d7590..0x5d7cc8. Report any hits.

A2: For the six vtables, recompute slot1 dwords from raw .rdata bytes and confirm they equal the vfuncs[1] values in out/reverse/symbols.json and that each has zero direct E8 call edges in .text. Report all six values and edge counts.

B1: In _r293/r293ci/cardB/summary.json, verdict is H1 with bound_vtable 0x7eed20 and slot8_target 0x5d8730. Recompute from PE: at 0x7eed20 slot2 (+8) is 0x5d8730; symbols.json class ?$DynamicVectorClass@PAVMultiplayerGameMode@@ has vfuncs[2] equal to that. Confirm an E8 direct call edge to 0x5d8730 exists or report the exact count (do not assume nonzero).

B2: Confirm bytes c705a0fdab0020ed7e00 (mov dword [0xabfda0], 0x7eed20) occur at 0x5d5af1, and that at 0x5d79f5/0x5d7a05 there is mov edi,0x7eed20 then mov [0xabfda0],edi. Decode these three addresses with capstone detail on tiny windows and report.

C1: In _r293/r293ci/cardC/summary.json, c16b_ids must be exactly [416,417,418,419,420,421,422,423,424,425,426,427,428] and gate_state.fail_count=2, c11_current must be ok=0 fail=0 frozen-unverifiable=12 claims-none=19. Recompute C11 by running check_disc.py with a 90-second timeout from lead/next_re_20261117_r14 in a read-only manner (do not modify invariant files) and parsing the C11 machine-check line and FAIL count. Report exit code and line.

C2: Recompute the C16 body byte sizes for sections 2.348 and 2.350 in lead/next_re_20261117_r14/R14_COMMON.md by locating section headers and measuring the UTF-8 bytes until the next section header (or EOF). Report sizes and compare to pinned 13708/12676 from cardC. State whether deficit is 2 and 12 bytes.

D1: Controls: positive control must detect known bytes 8954246c at 0x5d759a and c70074ee7e00 at 0x5d7582; negative controls: search for fake vtable 0x7eee78 in symbols.json must be absent, and a fake global 0xabfdfc must have zero c7 imm32 writes in .text.

D2: Confirm sha256 of gamemd.exe = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 and symbols.json = 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Output all of A1,A2,B1,B2,C1,C2,D1,D2 as PASS/FAIL lines. Finish with JSON block and verdict CONFIRMED/PARTIAL/REFUTED.
