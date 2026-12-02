# R291M Cross-family audit card (deepseek, audit, task 1162, 50 rounds, read-only)

Round: R291M. Work dir: /home/t628/projects/ra2-campaign-forge.
Role: audit only, provider magpie-anthropic, model work/cn:deepseek-v4.1-flash. Request 50 rounds. Do not modify any file except _r291/r291m/audit.txt.

Audit targets: _r291/r291m/cardA.py and cardA.txt, cardB.py and cardB.txt produced by two hy4flash-free execution cards. Recompute each claim independently with one python3 script; do not copy numbers from the cards.

Global discipline: one-shot command that runs one script and emits all evidence. No backtick characters. No CR bytes. No full .text capstone detail=True. Use insn.tsv and raw PE bytes. Each item: ITEM n / CLAIM / VERDICT PASS or FAIL or UNDETERMINED / REASON with measured numbers. Last line SUMMARY with PASS, FAIL, UNDETERMINED counts. Any FAIL must give concrete corrected numbers.

Items:
A1. Recompute PE sha256, insn.tsv row count and ascending order, and IMAGE_BASE from PE header.
A2. Independently locate all operand-text occurrences of 0x7ee390 in insn.tsv and all mov dword ptr [reg+offset], 0x7ee390 installs; report addresses and verify the one at 0x5c1775.
A3. Independently dump the function 0x5c163f..0x5c17a2 boundary using nearest ret instructions and verify the 0x5c179a call target is 0x5d5d20; count backward jmp instructions in the function.
A4. Verify the wrong-offset controls 0x5c179b and 0x5c1799 have zero operand-text call-target references to 0x5d5d20.
A5. Verify that 0x7ee5f4 maps to class Megawealth in symbols.json as sensitivity control.
B1. Independently locate JSON records for vtable_va 0x7ee3b0, 0x7e4db8, 0x7ee390; report class names, bases, vfunc_count, and whether they are VectorClass instantiations.
B2. Independently read PE dwords at each vtable address for vfunc_count slots and count exact matches to JSON vfuncs; report mismatches with addresses.
B3. Verify wrong-offset controls 0x7ee3b1, 0x7e4db9, 0x7ee391 have no exact vtable_va match in symbols.json.
B4. Verify whether any vtable slot among the three equals 0x5d5d20 or lies in 0x5c163f..0x5c17a2; report hits or zero.
C1. Verify both cards .py and .txt files contain zero backtick characters and zero CR bytes.
C2. Confirm the two cards were produced independently: cardB must not read cardA.py or cardA.txt as input.

Deliverable: _r291/r291m/audit.txt with all items and final SUMMARY line.
