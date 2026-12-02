# R291N Card A (hy4flash-free, exec, 80 rounds)

Round: R291N. Work dir: /home/t628/projects/ra2-campaign-forge.
Request 80 rounds; deliver as soon as results are reproducible.

Goal: determine the shared-call hypothesis for 0x5d5d20 by mapping each of its seven direct call sites to its enclosing function and to the class vtable installed in that function. Question Q1: are the seven 0x5d5d20 call sites each inside a function whose prologue installs a distinct scalar destructor vtable (one per class), or do several share one vtable/function? Discriminating observation: for each of the seven call addresses, find the enclosing function by the nearest preceding ret and the next ret, extract the first mov dword ptr [esi], IMM vtable install, and count distinct installed vtables; map each vtable via symbols.json vtable_va to class name and col_va. If seven distinct classes each with one 0x5d5d20 call, H1 (per-class scalar dtor sharing one proxy body) holds; if fewer or zero, H0 (different structure) holds and report the exact distribution.

Data sources: ra2bench/gamemd.exe (sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476), _r281_lead/insn.tsv (1392706 rows ascending; columns addr raw mnemonic operands), out/reverse/symbols.json. IMAGE_BASE=0x400000.

Deliverable script: _r291/r291n/cardA.py. One command, outputs _r291/r291n/cardA.txt. Must print:
1. PE sha256, insn.tsv row count and ascending-order assertion, symbols class count and vfunc total.
2. All operand-text call targets to 0x5d5d20 in insn.tsv (both call and jmp mnemonic), with address, raw bytes, mnemonic. Include a separate list of exactly the seven direct call addresses known from R291L/M: 0x5c0fe9, 0x5c5e49, 0x5c61a9, 0x5c9449, 0x5cabd9, 0x5cb549, 0x5c179a. Report the exact count of direct call sites and of jmp sites.
3. For each of the seven direct call sites, scan backward and forward in insn.tsv to the nearest ret instruction boundaries, report function lo and hi, function instruction count, and the first mov dword ptr [esi], IMM vtable install within that function with its address. If none, report NONE explicitly.
4. Map each installed vtable via symbols.json vtable_va (zero-padded 8 hex uppercase) to class name; report also col_va and type_descriptor_va and whether the class bases include a VectorClass.
5. Tally distinct vtable constants and distinct classes across the seven functions; print H1 or H0 with the distribution.
6. Controls: wrong-offset addresses 0x5c0fea, 0x5c5e4a, 0x5c61aa, 0x5c944a, 0x5cabda, 0x5cb54a, 0x5c1799, 0x5c179b must have zero operand-text call targets to 0x5d5d20; sensitivity check 0x7ee5f4 must map to class Megawealth in symbols.json.
7. Self-test block prints TEST n PASS/FAIL for at least 14 assertions and a final SUMMARY line with PASS, FAIL counts and verdict.

Discipline: one-shot command only. No capstone md.detail=True on whole .text; use insn.tsv text and raw PE bytes. Do not infer runtime values. Do not modify any file other than cardA.py and cardA.txt. All output ASCII; no backtick characters and no CR bytes in any file. Report task number and actual rounds used in the last line of cardA.txt.
