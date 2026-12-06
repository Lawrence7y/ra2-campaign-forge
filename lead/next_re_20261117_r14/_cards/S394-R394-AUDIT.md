# S394 R394 Audit - Cross-check allocator chain and count bound

You are a read-only cross-family audit executor on t628. Requested budget: 65 turns. Do not launch gamemd.exe. Do not use whole-text detail=True disassembly. Do not edit anything outside _r394/audit. Your job is to verify or refute the two executor cards using independent bounded Python passes against ra2bench/gamemd.exe, then write _r394/audit/result.json, evidence.txt and SUMMARY_AUDIT.md with the actual harness turn count.

Card A claims (task 2297, verdict H1): 0x7c9430 contains e803000000 call 0x7c9442; 0x7c9442 contains e882720000 call 0x7d06e8; 0x7d06e8 loads eax from global [0xb782c8] then ffd0 call eax, a register-indirect callback thunk not an IAT allocation API; the pushed 0x480 argument is forwarded at 0x7c9430 without being read there; three push-0x480 sites call 0x7c9430; whole-text lite scan produced 1,184,653 instructions, 11 direct callers of 0x7c9430 and zero operand references to 0xb78a80.

Card B claims (task 2298, verdict H1): cmp at 0x7d95c3 reads [0xb78b80] into eax, cmp at 0x7d94c9 reads [0xb78b80] into ecx, guarded by jae 0x7d95ea and jae 0x7d9527; three writes to 0xb78b80 exist at 0x7d318c (mov 0x20), 0x7d3210 (add 0x20), 0x7d9475 (add 0x20); dword census 38 for 0xb78a80 and 21 for 0xb78b80; whole-text lite scan 1,125,407 instructions and 38 hits; Card B additionally claims the Card A control string for 0x7d94c4 was mis-transcribed in the card. The lead session independently computed the card string as 8b 4c 24 04 56 3b 0d 80 8b b7 00 57 73 55 8b c1, exactly matching the card text, so this disputed MISMATCH must be checked against actual file bytes, not accepted from either narrative.

Checklist, each item must be CONFIRMED, REFUTED or QUALIFIED with exact addresses and bytes:
A1 decode 0x7c9430 and verify the direct call target by recomputing start plus 5 plus signed displacement.
A2 decode 0x7c9442 and verify both direct calls (0x7c946e and 0x7d06e8) by recomputation.
A3 decode 0x7d06e8 and verify the global load and register-indirect call; state explicitly whether any IAT or HeapAlloc name is involved.
A4 verify the three push 0x480 sites at 0x7d3164, 0x7d31fc, 0x7d9465 and their recomputed call target; verify 0x7c9430 does not read the pushed argument in its own 18-byte body.
B1 decode 0x7d95bf and 0x7d94c4 windows and verify the cmp operands, the compared registers and the jae guard targets.
B2 verify the three claimed write instructions to 0xb78b80 with exact bytes, and that each is a WRITE not a READ.
B3 independently count raw dwords for 0xb78a80 and 0xb78b80 and report counts.
B4 independently run a 64KB-chunk disasm_lite scan of .text and report instruction count, hits for 0xb78a80 and 0xb78b80 and direct callers of 0x7c9430; if your instruction count differs from either card, report the number and explain the counting basis without declaring a fabricated winner.
B5 read 16 bytes at absolute VA 0x7d94c4 from the file directly and print them; decide whether the card control string or Card B's claimed alternative is correct.

Use pefile for section mapping with ImageBase subtraction, capstone detail=True only on narrow windows and hit instructions, and disasm_lite for broad scans. Resolve any IAT slots by exact pefile import address or state unresolved. Include negative controls for 0xdeadbeef and a fabricated symbol. Do not fabricate runtime facts. Write all artifacts only under _r394/audit. Deliver a concise audit table with one distinguishing sentence per main verdict and the actual turn count.
