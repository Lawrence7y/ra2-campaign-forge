# R301 Card B: derived interface vtable and hoisted slot evidence

## Question
For the interface pair INoticeSink and INoticeSource with the same slot0 function 0x004C9150, do the derived classes LoadProgressMgr and ProgressScreenClass keep their own vtable slot function while their vtable-4 RTTI COL pointer stays that of the base interface, or do they replace the slot function with their own body?

## Work
Run one Python script that outputs all evidence in one result.txt under _r301/cardB/. Use ra2bench/gamemd.exe, out/reverse/symbols.json and decoded TSV _r281_lead/insn.tsv. No gamemd.exe execution, no whole-text capstone detail mode, bounded PE reads and one streaming TSV pass. Do not run more than 80 turns.

## Required evidence
1. Filter symbols.json classes whose bases include INoticeSink or INoticeSource. Emit full records for LoadProgressMgr and ProgressScreenClass and count the filtered set for each base.
2. Read PE bytes at VAs 0x7ECF64 and 0x7F0064 for four dwords: vtable-4, slot0, slot1, slot2. Compare slot0 with 0x554400 and 0x643E80 from symbols.json. Report file offsets and byte sequences.
3. Read PE bytes at VAs 0x804F10, 0x808180, 0x816B50 and 0x8177E8 for 16 bytes each. Resolve each vtable-4 dword back into symbols.json COL and TD fields; explicitly state whether the derived vtable RTTI is the base interface COL or the derived class COL.
4. In one TSV streaming pass, decode direct E8 or E9 call targets into 0x554400 and 0x643E80 with rel32 from byte fields, count operand-token mentions and count immediate stores of 0x7ECF64 and 0x7F0064. Emit every match with line, address, bytes, mnemonic and operands. Add negative controls 0x554401, 0x643E81, 0x7ECF65 and 0x7F0065 and require zero hits.
5. For each of the two derived slot0 bodies, report the TSV ret-bounded instruction count, byte count, first and last addresses and raw bytes. Confirm they are not byte-identical to 0x4C9150.
6. Positive and negative controls must be explicit. result.txt must be LF only, zero CR, zero backticks, with a final result sha256 of all preceding bytes.

## Deliverable
Write _r301/cardB/SUMMARY_B.md with verdict H1 or H2, all numbers, controls and hashes. Report actual turn count. No runtime dispatch or inheritance-order claim.
