R327W CARD A: strict store-before-load vtable span classification

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use one Python script, one command to emit all evidence. Use only _r281_lead/insn.tsv and ra2bench/gamemd.exe. All output files must be LF only with zero CR bytes and zero backtick characters. Do not modify gates, FACT_INDEX, invariants, four-piece files, or any prior round directory. You may write only inside _r327w/cardA/.

Question Q: for the 9 strict store-before-load dest-to-base matches reported in R326V, does the decoded instruction span from store through load through the register-indirect call establish a genuine construction-to-dispatch chain, or is it defeated by a slot overwrite before the load, a ret or unconditional jump between store and load, or a loaded value used only as an argument instead of the indirect call target.

Context: R326V found 16 exact same-body matches between a 0x7e1afc or 0x7e4e78 vtable store destination and a later or earlier load into the base register of a register-indirect call. Nine were in strict store-before-load order. Examples include store 0x58e16c to dword ptr [esp+0x14], load 0x58e24f into edx, call 0x58e25c dword ptr [edx+8]. Prior rounds rejected looser alias claims that used different registers or wrong-direction moves. This card applies the strict span test with decoded bytes.

Distinguishing observation: decode every instruction row in the TSV between the store row and the load row, and between the load row and each cited indirect site. H1 requires that the exact destination slot is not overwritten before the load, that no ret or unconditional jmp separates store from load, and that the loaded base register is the base of the register-indirect call target operand. H2 is supported if any span contains a same-slot overwrite, an intervening ret or unconditional jmp, or shows the loaded register serving only as a call argument.

Hypotheses:
H1: at least one of the nine strict pairs survives all three tests and is a static construction-to-dispatch candidate.
H2: all nine are defeated by at least one test, so the 160 stores remain assignment evidence only.

Corpus hashes to assert:
TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

The nine strict pairs, each with store VA, destination, load VA, load operands, base register, indirect VA, indirect operands, bytes and body row range, are:
1 store=0x58e16c dest=dword ptr [esp + 0x14] load=0x58e24f base=edx indirect=0x58e25c bytes_store=c7442414784e7e00 bytes_load=8b542414 bytes_indirect=ff5208 body=(561392,562619,1228)
2 store=0x58f0e8 dest=dword ptr [esi] load=0x58f231 base=edx indirect=0x58f23a bytes_store=c706784e7e00 bytes_load=8b16 bytes_indirect=ff5208 body=(563586,563770,185)
3 store=0x59aa1f dest=dword ptr [esp + 0x54] load=0x59aaa2 base=edx indirect=0x59aaaf bytes_store=c7442454784e7e00 bytes_load=8b542454 bytes_indirect=ff5208 body=(577937,578280,344)
4 store=0x59aa1f dest=dword ptr [esp + 0x54] load=0x59aaa2 base=edx indirect=0x59ac02 bytes_store=c7442454784e7e00 bytes_load=8b542454 bytes_indirect=ff5208 body=(577937,578280,344)
5 store=0x66a9d6 dest=dword ptr [ebx] load=0x66b55e base=eax indirect=0x66b560 bytes_store=c703784e7e00 bytes_load=8b03 bytes_indirect=ff500c body=(863849,866575,2727)
6 store=0x66af05 dest=dword ptr [ebx] load=0x66b55e base=eax indirect=0x66b560 bytes_store=c703784e7e00 bytes_load=8b03 bytes_indirect=ff500c body=(863849,866575,2727)
7 store=0x70960d dest=dword ptr [esp + 0x18] load=0x7096d7 base=edx indirect=0x7096e4 bytes_store=c7442418784e7e00 bytes_load=8b542418 bytes_indirect=ff5208 body=(1088879,1089088,210)
8 store=0x70960d dest=dword ptr [esp + 0x18] load=0x7096d7 base=edx indirect=0x70975d bytes_store=c7442418784e7e00 bytes_load=8b542418 bytes_indirect=ff92c8030000 body=(1088879,1089088,210)
9 store=0x59aa1f dest=dword ptr [esp + 0x54] load=0x59aaa2 base=edx indirect=0x59ac02 same as item 4, keep it as a distinct reported match but note duplicate span.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r327w/cardA/evidence.py that streams the TSV once into an address to row map for the nine bodies only, reads raw bytes from the PE at file offset VA minus 0x400000, decodes each instruction in the store to load and load to indirect spans with capstone, and emits all evidence in one file /home/t628/projects/ra2-campaign-forge/_r327w/cardA/result.txt. For each pair print:
1. the exact store, load and indirect rows from TSV with bytes and operands, and assert their bytes equal the PE prefix.
2. every instruction in store-to-load span with address, bytes, mnemonic, operands, and a marker if its decoded write target exactly equals the store destination, if it is ret, or if it is unconditional jmp.
3. count of same-slot overwrites, count of ret rows, count of unconditional jmp rows between store and load.
4. every instruction in load-to-indirect span with address, bytes, mnemonic, operands, and the decoded call target operand. Verify the base register appears in the indirect target operand and that the operand is the call target, not a pushed argument.
5. a verdict line per pair: SURVIVES if overwrite count zero, ret count zero, unconditional jmp count zero and base register is the indirect call target operand; otherwise DEFEATED with the first defeating address.
6. controls: TSV row count 1392706 and hashes pass; every cited PE anchor matches; fake vtable 0x7eafd has zero exact-token hits in these bodies; result file zero CR and zero backticks.
7. final verdict line H1 if at least one SURVIVES, otherwise H2. No runtime claim, no object identity, no claim that a store executes at runtime.

Final files: _r327w/cardA/evidence.py, _r327w/cardA/result.txt, _r327w/cardA/SUMMARY_A.md with verdict, per-pair table, counts, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
