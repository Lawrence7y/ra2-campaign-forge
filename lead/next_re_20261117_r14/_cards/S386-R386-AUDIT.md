# S386 R386 Audit Card - independent recheck of cards A and B

You are a short read-only cross-family auditor on t628. Requested budget: 65 turns. Do not write any output file. Do not launch gamemd.exe. Do not use whole-text detail=True disassembly. Your job is to adversarially recheck the two R386 executor results against the raw binary and report PASS/QUALIFIED/FAIL per item.

Artifacts to audit:
- /home/t628/projects/ra2-campaign-forge/_r386/carda/result.json and evidence.txt and SUMMARY_A.md
- /home/t628/projects/ra2-campaign-forge/_r386/cardb/result.json and evidence.txt and SUMMARY_B.md
- cards: /home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14/_cards/S386-R386-A.md and S386-R386-B.md

Audit items (report each with verdict PASS, QUALIFIED or FAIL and one evidence sentence):
A1 Card A positive controls: bytes16 at 0x7d86d1 = 5083ec2cdb7c240cdb3c24e8fff7ffff, bytes16 at 0x7cef82 = 833da081b700017404def1eb05e83d97, bytes16 at 0x7ceb0e = 6870987f0050ff1550127e00, raw dword a081b700 count = 2, E8 rel32 count to 0x7d86d1 = 1 at 0x7cef8f.
A2 Card A callee 0x7d86d1 bounded decode: does it reach a ret within 256 bytes, is the instruction list byte-accurate, are there truly zero absolute dword operands and zero indirect calls, and is the only direct call target 0x7d7ee0?
A3 Card A guarded branch claim: 0x7cef70 is a mid-instruction start; decode aligned from 0x7cef00; globals 0xb781a0, 0x87c4f0, 0x87c4fa appear with the claimed raw counts 2, 6, 1; E8 census 0x7ceaff=1 at 0x7c8f4b, 0x7c8f46=0.
A4 Card A verdict H2: does the evidence actually establish that the 0x7d86d1 body has no static reference to the 0xb781a0/0x7ceaff/0x7c8f46 probe chain, or is H1/H3 better supported?
B1 Card B positive controls: bytes16 at 0x7d947c = 8d0c9d808ab7008d908004000089013b, bytes5 at 0x7d94b5 = e89c45ffff, raw dword counts 808ab700=38, a8c28700=4, 68c38700=1.
B2 Card B function boundary: nearest ret c3 at 0x7d93a0; bounded decode from that boundary to 0x7d947c is aligned and byte-accurate; claim that no write to ebx occurs after the last call at 0x7d946b.
B3 Card B hit classification: all 38 0xb78a80 hits are in .text and detail-verified; classification is 28 read / 8 lea / 2 arithmetic read / 0 writer; 0x87c2a8 family has 4 hits including 2 writers; 0x87c368 has 1 hit.
B4 Card B verdict H2: does 'no visible writer in raw .text plus unresolved ebx' justify isolated computation, or is H1/H3 better supported?

For each item, independently recompute from ra2bench/gamemd.exe with pefile + capstone (ImageBase 0x400000, RVA+ImageBase = VA). Use one bounded Python pass if practical. Do not trust the executor JSON as evidence. Do not write files. Report a compact final table and any corrections in plain text only.
