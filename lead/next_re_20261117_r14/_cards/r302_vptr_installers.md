# R302 Card A: vptr installer bodies and COL installation

## Question
Are the INotice vptr stores at 0x00410174, 0x0041017B, 0x004101C2, 0x004101C9, 0x005BE9BD and 0x006CFE3C object constructors or embedded temporaries, and do they install matching RTTI COL pointers alongside the vptr?

## Work
Run one Python script that outputs all evidence in one result.txt under _r302/cardA/. Use ra2bench/gamemd.exe, out/reverse/symbols.json and the decoded TSV at _r281_lead/insn.tsv. Do not start gamemd.exe. Do not use capstone detail mode over the whole text segment. Use bounded PE seeks and stream the TSV once. Do not run more than 80 turns.

## Required evidence
1. Compute sha256 for PE, symbols.json and TSV and count TSV decoded rows. Assert against known hashes PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, symbols 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and 1392706 rows.
2. For each of the six addresses, locate the exact TSV row and print file line, address, bytes, mnemonic, operands. Confirm it is an immediate store of VA 0x007E1FB4 or 0x007E1FBC. Report the instruction bytes.
3. For each store, recover the ret-bounded body by scanning backward to the nearest push esi or push edi style prologue and forward to the first ret or ret imm16, with a hard cap of 64 instructions and 256 bytes. Print instruction count, byte count, first and last addresses and full instruction bytes as hex. State the exact ret form.
4. Within each body, enumerate every immediate write that targets a COL-like VA. Cross-check symbols.json records for COL 0x007FAFC0 and COL 0x007FB160. Count bodies that write a vptr only, a vptr plus COL, or neither, and print every candidate with its address and bytes.
5. In one TSV pass, count decoded E8 or E9 rel32 edges whose computed target equals any body entry. Emit every hit with caller address and bytes. Use plus-one controls at entry+1 and fake COL at 0x007FAFC1 and 0x007FB161 as negative controls.
6. Give an H1 or H2 verdict: H1 means at least one body is a standalone object initializer with both vptr and matching COL; H2 means no such body exists. Only static facts, no runtime dispatch claim.
7. Self-test: result.txt must be LF only, contain zero CR, zero backticks and a final sha256 of all preceding bytes. Report positive and negative control PASS or FAIL explicitly.

## Deliverable
Write _r302/cardA/SUMMARY_A.md with verdict H1 or H2, all numbers, controls and hashes. Report actual turn count. No dynamic claim and no whole-text detail disassembly.
