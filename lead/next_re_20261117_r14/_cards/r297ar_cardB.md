R297AR CARD B STATIC MAIN ATTACK

Role executor. Request 80 turns. Use only read-only PE and corpus analysis on t628. Never launch gamemd.exe, never make dynamic or runtime claims, never write FACT_INDEX or gate files, never edit files outside _r297ar/cardB and the designated card path.

Question to answer: is the static .data address 0x87f7e8, loaded into ECX immediately before the two vptr writer calls at 0x40d195 and 0x67e870, a singleton instance, a global pointer variable, or the root of a table or pool of object pointers.

Distinguishing observations to produce as evidence:
1. Report the PE section that contains 0x87f7e8, its VA range, raw offset, and the first 64 bytes at that VA as a hex dump, decoded as little-endian dwords where aligned.
2. Scan the entire raw image for 32-bit little-endian occurrences of 0x87f7e8. Classify each hit by section: .text immediate or displacement operand, .data or .bss data cell, other. For .text hits, decode the surrounding instruction from _r281_lead/insn.tsv when the address is present and report mnemonic and operands. Count total hits and list the first 30.
3. Search _r281_lead/insn.tsv operand strings for the token 87f7e8 and report every matching row with VA and full instruction, distinguishing a memory displacement operand from an immediate.
4. For the dwords stored in the 64 bytes at 0x87f7e8, check whether any value falls in a known vtable_va from out/reverse/symbols.json or in .text or in writable .data. Report exact matches with class names for any vtable_va hit.
5. Search the corpus for writes to absolute address 0x87f7e8 or to small offsets from it, using mnemonic mov with a destination operand containing the literal 87f7e8 and from known vtable literals 0x7e195c, 0x7edfac and 0x7f108c. Report counts and any candidate rows.
6. PE byte anchors: first 16 bytes at 0x87f7e8, at 0x40d190 and at 0x67e870; verify each VA to raw mapping via section table and report PE sha256.

Write one self-contained script _r297ar/cardB/evidence.py that does ONE full streaming TSV pass plus one bounded full-image byte scan and emits _r297ar/cardB/result.txt with all evidence, corpus row count, sha256 of TSV and PE, and explicit positive and negative controls. Positive control: the corpus contains the row at 0x40d195 with E8 bytes to 0x5bda40. Negative control: a fake address 0x87f7e9 has zero exact dword hits in the raw image. A control failure must be printed as FAIL. Then write _r297ar/cardB/SUMMARY_B.md with a clear H1/H2/H3 verdict where H1 is singleton instance, H2 is global pointer or table or pool root, H3 is undecidable with current static evidence. All output files must be LF with zero CR bytes and zero backtick characters. Finish your final answer with the verdict, the key numbers and the list of deliverables.
