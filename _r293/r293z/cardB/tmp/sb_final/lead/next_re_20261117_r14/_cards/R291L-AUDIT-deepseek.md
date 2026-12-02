# R291L Cross-family audit card (deepseek, audit, task 1153, 50 rounds, read-only)

Round: R291L. Work dir: /home/t628/projects/ra2-campaign-forge.
Role: audit only, provider magpie-anthropic, model work/cn:deepseek-v4.1-flash. Request 50 rounds. Do not modify any file except _r291/r291l/audit.txt.

Audit targets: _r291/r291l/cardA.py and cardA.txt, cardB.py and cardB.txt produced by two hy4flash-free execution cards. Recompute each claim independently with one python3 script; do not copy numbers from the cards.

Global discipline: one-shot command that runs one script and emits all evidence. No backtick characters. No CR bytes. No full .text capstone detail=True. Use insn.tsv and raw PE bytes. Each item: ITEM n / CLAIM / VERDICT PASS or FAIL or UNDETERMINED / REASON with measured numbers. Last line SUMMARY with PASS, FAIL, UNDETERMINED counts. Any FAIL must give concrete corrected numbers.

Items:
A1. Recount 0x5d5d20 operand-text references in insn.tsv excluding the entry instruction at 0x5d5d20 itself. Confirm 6 jmp and 7 call and list all 13 addresses.
A2. For each of the 13 sites, independently scan backwards for the nearest mov dword ptr [ecx or esi], IMM vtable install and map IMM to a class via symbols.json vtable_va. Verify the install constant is within 16 bytes before the reference site and report the class for every site. Check for any site with zero or multiple installs.
A3. Classify each site as jmp-stub or scalar-dtor form by the presence of call 0x5d5d20 followed by test byte [esp+8],1 and a call to operator delete 0x7c8b3d. Report the six stub addresses and the six scalar-dtor addresses and the one remaining site, with class attribution.
A4. Check whether any two sites attributed to the same class family disagree in form, and whether all six game-mode Initializer classes plus Megawealth appear. Give the family tally.
A5. Verify the wrong-offset controls for 0x5c0e17, 0x5c0fea, and 0x5c944a have zero operand-text references to 0x5d5d20.
B1. Independently recompute all four channels for 0x5c93e0: insn.tsv operand text, raw E8/E9 rel32 decode across all PE sections, full-file dword scan, symbols.json vfunc entries. Give each count and any hits.
B2. Verify the constructor body from 0x5c93e0 to ret 0x18 at 0x5c9411 has exactly one call (to 0x5d5b60) and installs 0x7ee5f4 at 0x5c9408. List the immediate constants found.
B3. Verify the sensitivity control: 0x5c9440 appears as a class vfunc slot and 0x5c93e0 does not; verify wrong-offset 0x5c93e1 and 0x5c93df channel counts are zero.
B4. Check whether cardB overstates static conclusions by claiming a caller object type, new size, or runtime call target; any such claim is FAIL.
C1. Verify both cards .py and .txt files contain zero backtick characters and zero CR bytes; verify insn.tsv row count and ascending order; verify EXE sha256 equals the baseline.
C2. Confirm the two cards were produced independently: cardB must not read cardA.py or cardA.txt as input.

Deliverable: _r291/r291l/audit.txt with all items and final SUMMARY line.
