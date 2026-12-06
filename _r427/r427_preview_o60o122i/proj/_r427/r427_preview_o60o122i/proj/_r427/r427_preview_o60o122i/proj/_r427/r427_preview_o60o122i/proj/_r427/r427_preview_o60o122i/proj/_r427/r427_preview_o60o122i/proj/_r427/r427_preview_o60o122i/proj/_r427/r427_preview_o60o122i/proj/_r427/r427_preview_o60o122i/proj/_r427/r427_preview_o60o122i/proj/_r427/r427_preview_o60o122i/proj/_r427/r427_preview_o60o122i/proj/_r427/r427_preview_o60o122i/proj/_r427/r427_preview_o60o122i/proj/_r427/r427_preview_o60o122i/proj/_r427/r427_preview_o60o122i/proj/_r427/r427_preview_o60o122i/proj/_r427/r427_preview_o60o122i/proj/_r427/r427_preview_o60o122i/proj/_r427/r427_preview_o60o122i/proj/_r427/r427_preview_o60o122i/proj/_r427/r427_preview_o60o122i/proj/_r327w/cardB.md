R327W CARD B: load-before-store vtable candidates independent classification

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use one Python script, one command to emit all evidence. Use only _r281_lead/insn.tsv and ra2bench/gamemd.exe. All output files must be LF only with zero CR bytes and zero backtick characters. Do not modify gates, FACT_INDEX, invariants, four-piece files, or any prior round directory. You may write only inside _r327w/cardB/.

Question Q: among the 16 exact dest-to-base matches in R326V, the 7 load-before-store cases read the same destination slot before a later vtable store writes that slot. Does any represent a genuine construction-to-dispatch sequence under row order, or are they stale reads or reads of an earlier initialized value that cannot be attributed to the later store.

Context: R326V found 16 exact same-body pairs between a vtable store destination and a load into the base register of a register-indirect call. Nine were store-before-load and are handled on a separate card. Seven were load-before-store, including store 0x5e52dc to dword ptr [esp+0x7c] with load 0x5e529d into eax and calls at 0x5e541d, 0x5e544c and 0x5e57eb, and store 0x66a9d6 to dword ptr [ebx] with load 0x66b55e into eax and call at 0x66b560. This card applies an independent decoding and prior-write test to decide whether their loads can be attributed to the later vtable store.

Distinguishing observation: for each load-before-store pair, scan backward from the load within the same ret-bounded body for the nearest prior write to the exact same destination slot. H1 construction requires that the load reads a value written by an earlier vtable store to the same slot, so the later store is not the source of the dispatched value but an earlier initialization exists. H2 stale-read or unattributed requires no prior same-slot vtable store, or an intervening overwrite, so the later store cannot explain the load.

Hypotheses:
H1: at least one load-before-store pair has a nearest prior same-slot write that is itself a vtable store, giving an earlier construction-to-dispatch sequence under row order.
H2: none of the seven has such a prior same-slot vtable store, so load-before-store pairs cannot be used as evidence that the later store feeds the indirect call.

Corpus hashes to assert:
TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

The seven load-before-store pairs from R326V result lines 545 through 560 are exactly those where load VA is numerically less than store VA. Identify them programmatically from this set of 16 rows printed here:
1 store=0x58e16c load=0x58df15 dest=dword ptr [esp + 0x14] base=edx indirect=0x58df22 bytes_store=c7442414784e7e00 bytes_load=8b542414 bytes_indirect=ff12
2 store=0x58e16c load=0x58df15 dest=dword ptr [esp + 0x14] base=edx indirect=0x58e0ac bytes_store=c7442414784e7e00 bytes_load=8b542414 bytes_indirect=ff12
3 store=0x58e16c load=0x58df15 dest=dword ptr [esp + 0x14] base=edx indirect=0x58e25c bytes_store=c7442414784e7e00 bytes_load=8b542414 bytes_indirect=ff5208
4 store=0x5e52dc load=0x5e529d dest=dword ptr [esp + 0x7c] base=eax indirect=0x5e541d bytes_store=c744247cfc1a7e00 bytes_load=8b44247c bytes_indirect=ff5024
5 store=0x5e52dc load=0x5e529d dest=dword ptr [esp + 0x7c] base=eax indirect=0x5e544c bytes_store=c744247cfc1a7e00 bytes_load=8b44247c bytes_indirect=ff5020
6 store=0x5e52dc load=0x5e529d dest=dword ptr [esp + 0x7c] base=eax indirect=0x5e57eb bytes_store=c744247cfc1a7e00 bytes_load=8b44247c bytes_indirect=ff5004
7 store=0x66a9d6 load=0x66b55e dest=dword ptr [ebx] base=eax indirect=0x66b560 bytes_store=c703784e7e00 bytes_load=8b03 bytes_indirect=ff500c
Also include store=0x66af05 load=0x66b55e dest=dword ptr [ebx] base=eax indirect=0x66b560 and store=0x70960d load=0x7096d7 dest=dword ptr [esp+0x18] as comparison rows, but exclude store-before-load pairs from the seven count.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r327w/cardB/evidence.py that streams the TSV once into the relevant ret-bounded bodies, decodes each cited row with capstone from PE bytes, and emits all evidence in one file /home/t628/projects/ra2-campaign-forge/_r327w/cardB/result.txt. For each load-before-store pair print:
1. store, load and indirect TSV rows with bytes, mnemonic and operands; assert decoded bytes equal the PE prefix at VA minus 0x400000.
2. the nearest prior write to the exact normalized destination operand before the load in the same body, with address, bytes, mnemonic and operands, using decoded write-target analysis for mov, movzx, movsx, lea, xchg and arithmetic destinations.
3. whether that nearest prior write is itself one of the 160 vtable stores to the same destination, is a non-vtable write to the same destination, or does not exist in the body.
4. every instruction from the nearest prior write through the load and from the load through the indirect call, with ret and unconditional jmp markers.
5. verdict per pair: PRIOR_VTABLE if nearest prior same-slot write is a vtable store; PRIOR_OTHER if it is a non-vtable write; NONE if no prior same-slot write. Only PRIOR_VTABLE can support H1.
6. controls: hash and row count pass; all cited PE anchors match; result file zero CR and zero backticks; the seven load-before-store count is exact.
7. final verdict line H1 if any PRIOR_VTABLE, otherwise H2. No runtime claim, no object identity, no claim that a store executes at runtime.

Final files: _r327w/cardB/evidence.py, _r327w/cardB/result.txt, _r327w/cardB/SUMMARY_B.md with verdict, per-pair table, counts, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
