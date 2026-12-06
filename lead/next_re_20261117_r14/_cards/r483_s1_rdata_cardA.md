# R483 Card A — S1 .rdata immediate content and function-pointer validation

Round: 483. Work dir: /home/t628/projects/ra2-campaign-forge. All output under _r483/cardA/.
Target binary: ra2bench/gamemd.exe. Capstone 5.0.7 + pefile available.
Explicitly request 80 agent turns. Deliver once results are reproducible; do not spend turns on single-point probes.

## Question
The R482 S1 call site at 0x4d101a executes call dword ptr [eax+8] where eax was loaded from [eax] at 0x4d1010.
The 0x128-byte prologue writes four .rdata immediates into an object:
  0x4d0fa5 c707388b7e00  mov dword ptr [edi+0], imm32 0x7e8b38
  0x4d0fab c747041c8b7e00 mov dword ptr [edi+4], imm32 0x7e8b1c
  0x4d0fb2 c74708148b7e00 mov dword ptr [edi+8], imm32 0x7e8b14
  0x4d0fb9 c7470c0c8b7e00 mov dword ptr [edi+0xc], imm32 0x7e8b0c
Are these four addresses function-pointer slots (supporting a compiler-generated vtable / hand-written callback table), or plain data?

## Required single-pass forensic script
Write _r483/cardA/forensic.py (self-contained, stdlib+capstone+pefile) that in one run:
1. Reads ra2bench/gamemd.exe, computes sha256, prints PE section table (name, VA, RVA, raw, vsize, rsize, flags).
2. Maps each of the four VAs 0x7e8b38, 0x7e8b1c, 0x7e8b14, 0x7e8b0c to file offset via section table; dumps 64 bytes of raw hex at each address and decodes every dword as a VA candidate.
3. For each candidate dword, classify section (.text/.rdata/.data/other/out-of-image). For .text candidates, decode the exact dword target with capstone detail=True for one address, and check function-prologue bytes (55 8bec / 53 / 83ec / 6a / 8bff / 57 / 56 / 81ec). Also test word-wise decode at target+1/+2 as a wrong-anchor negative control.
4. Collect all 4-byte little-endian occurrences of each of the four VA values across the whole file (data cross-references) with addresses and section names; plus E8/E9 relative call/jmp inbound counts to each candidate function target across .text using a lite linear scan.
5. Scan .rdata for all dword arrays where consecutive entries point into .text (strict run length >= 2), report how many include any of the four VAs as an entry versus as a table base; this distinguishes table-body from table-pointer.
6. Positive control: count .rdata dwords that equal known import thunk target addresses (from pefile imports IAT VAs); negative controls: wrong-anchor +1/+2 for each of four addresses, last-byte-01, deadbeef sentinel; assert all negative controls return 0 matches at the exact anchors.
7. Print a compact JSON evidence.json with keys: file, sections, four_targets (hex bytes, decoded dwords, classification, prologue tests), xrefs, function_inbound, table_scan, controls, assertions, verdict. Include a human-readable _r483/cardA/summary.md with measured numbers only.

## OOM / one-pass rules
- NEVER open detail=True over the whole .text. Use cs.disasm_lite on 64KB chunks for linear scans; only targeted single addresses use detail=True.
- One command runs the script and prints the full JSON plus self-test results. No iterative single-point probing.
- No dynamic execution, no gamemd.exe launch, no writes outside _r483/cardA/.
- If no function pointers or no table structure, say so plainly; do not force a conclusion.
