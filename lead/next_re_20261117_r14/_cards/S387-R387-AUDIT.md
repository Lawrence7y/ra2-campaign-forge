# S387 R387 Audit Card - independent recheck of cards A and B

You are a short read-only cross-family auditor on t628. Requested budget: 65 turns. Do not write any output file. Do not launch gamemd.exe. Do not use whole-text detail=True disassembly. Your job is to adversarially recheck the two R387 executor results against the raw binary and report PASS/QUALIFIED/FAIL per item.

Artifacts to audit:
- /home/t628/projects/ra2-campaign-forge/_r387/carda/result.json and evidence.txt and SUMMARY_A.md
- /home/t628/projects/ra2-campaign-forge/_r387/cardb/result.json and evidence.txt and SUMMARY_B.md
- cards: /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/S387-R387-A.md and S387-R387-B.md

Audit items (report each with verdict PASS, QUALIFIED or FAIL and one evidence sentence):
A1 Card A positive controls: bytes16 at 0x7d3186 = 8935808ab700c705808bb70020000000, bytes16 at 0x7d3196 = 8d86800400003bf0731e80660400830e, bytes16 at 0x7d31af = a1808ab70083c6240580040000ebde, bytes16 at 0x7d93b1 = 33db59895c2410895c2414bd808ab700, bytes16 at 0x7d9452 = 4381fd808bb700895c24100f8c5effff, bytes16 at 0x7d947c = 8d0c9d808ab7008d908004000089013b; raw dword counts 0xb78a80 = 38 and 0xb78b80 = 21.
A2 Card A 0x7d3186 loop: is the decode from 0x7d3186 to the back-edge at 0x7d31bc jmp 0x7d319c and exit at 0x7d31be byte-accurate, is the step exactly 0x24 each iteration via add esi,0x24 at 0x7d31b4, is the bound loaded from [0xb78a80] plus 0x480 at 0x7d31af/0x7d31b7, and is 0x480 / 0x24 = 32 with zero remainder?
A3 Card A ebx and 0x7d947c: from the 0x7d93a0 ret boundary, is the window 0x7d93b1 xor ebx,ebx through 0x7d9452 inc ebx, 0x7d9454 cmp ebx,0xb78b80, 0x7d947c lea ecx,[ebx*4+0xb78a80] byte-accurate, and is ebx not written by any other instruction in the provenance window?
A4 Card A verdict H1: does the evidence actually prove a complete 32-record init loop, or is H2/H3 better supported given that 0xb78a80 is BSS-only and no runtime value is observable?
B1 Card B positive controls: bytes16 at 0x7cd9f5 = 558bec8b450856833c85a8c28700008d, bytes16 at 0x7cda04 = 8d3485a8c28700753e576a18e81bbaff, bytes16 at 0x7cda2b = 833e005957750aff15f4117e00893eeb, bytes16 at 0x7cda38 = 893eeb06e8a7b9ffff596a11e80d0000, bytes16 at 0x7cda56 = 558bec8b4508ff3485a8c28700ff15; raw dword counts 0x87c2a8 = 4, 0x87c368 = 1, 0x87c4d4 = 4.
B2 Card B initializer decode: is 0x7cd9f5 through ret at 0x7cda55 byte-accurate, is the only memory write into the indexed slot 0x7cda38 mov [esi],edi, are the calls at 0x7cda26/0x7cda44 to 0x7cd9f5/0x7cda56, and do the three IAT slots resolve to the claimed imports?
B3 Card B 48-slot bound: is 0x87c368 - 0x87c2a8 = 0xc0 = 48 dwords correct, and is there a compare against 48 or 0x87c368 inside the 0x7cd9f5 function body, or is the bound only implicit in a caller?
B4 Card B verdict H1: does 'bounded single-writer lazy init with 48-slot boundary' survive scrutiny, or is H2/H3 better supported?

For each item, independently recompute from ra2bench/gamemd.exe with pefile + capstone (ImageBase 0x400000, RVA+ImageBase = VA). Use one bounded Python pass if practical. Do not trust the executor JSON as evidence. Do not write files. Report a compact final table and any corrections in plain text only.
