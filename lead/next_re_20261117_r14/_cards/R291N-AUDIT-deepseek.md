# R291N Cross-family audit card (deepseek, audit, 50 rounds, read-only)

Round: R291N. Work dir: /home/t628/projects/ra2-campaign-forge.
Role: audit only, provider magpie-anthropic, model work/cn:deepseek-v4.1-flash. Request 50 rounds. Do not modify any file except _r291/r291n/audit.txt.

Audit targets: _r291/r291n/cardA.py and cardA.txt, cardB.py and cardB.txt produced by two independent hy4flash-free execution cards. Recompute each claim independently with one python3 script; do not copy numbers from the cards.

Global discipline: one-shot command that runs one script and emits all evidence. No backtick characters. No CR bytes. No full .text capstone detail=True. Use insn.tsv and raw PE bytes. Each item: ITEM n / CLAIM / VERDICT PASS or FAIL or UNDETERMINED / REASON with measured numbers. Last line SUMMARY with PASS, FAIL, UNDETERMINED counts. Any FAIL must give concrete corrected numbers.

Items:
A1. Recompute PE sha256, insn.tsv row count and ascending order, symbols.json class count and total vfunc count; compare to cardA.txt claims.
A2. Independently locate all operand-text call or jmp targets 0x5d5d20 in insn.tsv; report total count and the seven direct call addresses; verify each of the seven known addresses 0x5c0fe9, 0x5c5e49, 0x5c61a9, 0x5c9449, 0x5cabd9, 0x5cb549, 0x5c179a is a direct call with exact operand 0x5d5d20.
A3. Independently recompute the enclosing function boundaries for each of the seven call sites by nearest preceding and following ret, and the first mov dword ptr [esi], IMM vtable install; compare to cardA.txt per-site rows.
A4. Verify wrong-offset controls 0x5c0fea, 0x5c5e4a, 0x5c61aa, 0x5c944a, 0x5cabda, 0x5cb54a, 0x5c1799, 0x5c179b have zero operand-text call targets to 0x5d5d20; verify sensitivity 0x7ee5f4 maps to Megawealth in symbols.json.
A5. Verify cardA distinct-vtable and distinct-class tally by mapping each installed vtable via symbols.json vtable_va; report the measured distribution and compare to cardA claim and verdict.

B1. Independently confirm zero classes have vfunc 005D5D20 and tally 005D5D21 through 005D5D2F hits; compare to cardB.
B2. Independently verify for each of the seven vtable constants (0x7ee184, 0x7ee424, 0x7ee50c, 0x7ee5f4, 0x7ee6fc, 0x7ee814, 0x7ee390) the class name, bases chain up to three levels, and absence or presence of 005D5D20 in each ancestor; compare to cardB.
B3. Independently read PE dwords at each vtable via section mapping and verify no slot equals 0x5d5d20 and slot lists match cardB.
B4. Independently dump instruction body of 0x5d5d20 until first ret; verify instruction count, indirect call or jmp count, nonzero ecx offset count, and vtable-install count; compare to cardB.
B5. Verify controls 0x5d5d21 and 0x5d5d1f have zero insn call targets and zero vfunc hits; verify 0x7eed60 appears as a vfunc and list its classes.

C1. Verify all four files cardA.py, cardA.txt, cardB.py, cardB.txt contain zero backtick characters and zero CR bytes.
C2. Confirm the two cards are independent: cardB.py must not read cardA.py or cardA.txt as input, and cardA.py must not read cardB.py or cardB.txt.

Deliverable: _r291/r291n/audit.txt with all items and final SUMMARY line.
