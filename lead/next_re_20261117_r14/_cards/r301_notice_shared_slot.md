# R301 Card A: shared one-slot vtable function evidence

## Question
Do INoticeSink vtable 0x007E1FBC and INoticeSource vtable 0x007E1FB4 really share slot0 0x004C9150, and can that slot contain two distinct RTTI class identities with one inherited interface implementation?

## Work
Run one Python script that outputs all evidence in one result.txt under _r301/cardA/. Use the local PE at ra2bench/gamemd.exe, out/reverse/symbols.json and the decoded TSV at _r281_lead/insn.tsv. Do not start gamemd.exe. Do not use capstone detail mode over the whole text segment. Read the PE with bounded seeks and stream the TSV once. Do not run more than 80 turns.

## Required evidence
1. Compute sha256 for PE, symbols.json and TSV and count TSV decoded rows. Assert against the known hashes PE 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, symbols 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, TSV 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e and 1392706 rows.
2. Parse the PE section table with image base. Dump 16 bytes at VAs 0x7E1FB4, 0x7E1FBC and 0x4C9150 and give file offsets. Report vtable-4 dwords for both vtables and resolve them to COL pointers for INoticeSink and INoticeSource in symbols.json.
3. For both class records, emit name, kind, type_descriptor_va, col_va, vtable_va, vfunc_count, bases and vfuncs. Check exact equality of the two vfunc arrays and inequality of their type descriptors, COLs and vtable VAs.
4. In one TSV streaming pass, count rows whose address is 0x4C9150, decode direct E8 or E9 edges from all rows into 0x4C9150 using rel32 from the byte field, count operand-token mentions of 0x4C9150 and count immediate stores of 0x7E1FB4 and 0x7E1FBC. Emit every matching row with file line, address, bytes, mnemonic and operands. Include fake targets 0x4C9151, 0x7E1FB5 and 0x7E1FBD as negative controls and positive controls from known real call or store sites when found.
5. Give the ret-bounded body at 0x4C9150 from the TSV until its first ret, with instruction count, byte count and full bytes. State only static facts, not runtime dispatch.
6. Check that vtable-1 dwords at 0x7E1FB0 and 0x7E1FB8 are not COL-like pointers in symbols.json, as a plus-one negative control.
7. Self-test: result.txt must be LF only, contain zero CR, zero backticks and a final sha256 of all preceding bytes. Report positive and negative control PASS or FAIL explicitly.

## Deliverable
Write _r301/cardA/SUMMARY_A.md with verdict H1 or H2, all numbers, controls and hashes. Report actual turn count. No dynamic claim and no whole-text detail disassembly.
