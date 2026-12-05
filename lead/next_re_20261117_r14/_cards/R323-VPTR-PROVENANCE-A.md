R323 CARD A: vtable constant provenance from the four surviving strict spans

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use one Python script and one command to emit all evidence. Use only _r281_lead/insn.tsv and ra2bench/gamemd.exe. All output files must be LF only with zero CR bytes and zero backtick characters. Do not modify gates, FACT_INDEX, invariants, four-piece files, or any prior round directory. You may write only inside _r323/cardA/.

Question Q: for the four surviving strict spans from R327W, is the stored constant 0x7e4e78 at 0x59aa1f and 0x70960d traceable backward to object construction or an earlier initializer, or is it only a temporary stack local with no object initialization evidence?

Surviving spans: store 0x59aa1f bytes c7442454784e7e00 to dword ptr [esp+0x54], load 0x59aaa2 bytes 8b542454 into edx, indirect calls 0x59aaaf bytes ff5208 and 0x59ac02 bytes ff5208; store 0x70960d bytes c7442418784e7e00 to dword ptr [esp+0x18], load 0x7096d7 bytes 8b542418 into edx, indirect calls 0x7096e4 bytes ff5208 and 0x70975d bytes ff92c8030000.

Distinguishing observation: stream the TSV once and collect all rows in the containing bodies 577937..578280 and 1088879..1089088. For each body, decode with capstone from body start to the store and list every write to the exact destination slot, every nearby write of literal 0x7e4e78 to any location, every call to a function that writes the exact destination slot with literal 0x7e4e78, every write to the stack pointer or frame pointer, prologue and epilogue, every push or mov that establishes an ecx or edx object pointer, and any unconditional jump that skips the store. H1 is supported if the exact slot write occurs on the function-entry path before the dispatch load, with no intervening unconditional jump from entry to the store, and with an object pointer convention or a constructor call in the same body. H2 is supported if the store is only reached through a conditional branch with no object pointer or constructor evidence, or if the slot is repurposed as a temporary stack local without object initialization.

Hypotheses:
H1: at least one surviving span has entry-path vtable-store provenance plus object-pointer or constructor evidence, supporting a real per-object vptr.
H2: both surviving spans lack such provenance and are best classified as temporary stack locals.

Corpus hashes to assert:
TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r323/cardA/evidence.py that streams the TSV once, reads raw PE bytes at file offset VA minus 0x400000, decodes the needed rows with capstone detail=True, and emits all evidence in one file /home/t628/projects/ra2-campaign-forge/_r323/cardA/result.txt. For each of the two store bodies print:
1. exact body start and end rows, addresses, byte hashes, and first ten decoded instructions from body start.
2. every instruction from body start to store with address, bytes, assembly, exact-destination-slot write marker, literal 0x7e4e78 marker, call marker, unconditional jmp marker, ret marker, push or mov ecx or edx marker, and stack or frame pointer adjustment marker.
3. count of exact destination slot writes before store, count of literal 0x7e4e78 writes before store, count of calls before store, count of unconditional jmps before store, count of rets before store, count of object pointer setup candidates before store.
4. for every call before store whose target is a direct address inside the TSV, check whether the target body contains a write of literal 0x7e4e78 to the exact destination slot or any slot, and print the first ten decoded instructions of that target body when it does.
5. verdict line per body: ENTRY_PATH_VPTR if exact slot write is on entry path with object pointer or constructor evidence, TEMPORARY_LOCAL otherwise, with the first defeating or supporting address.
6. controls: TSV row count and hashes pass, PE hash passes, PE anchor bytes for 0x59aa1f and 0x70960d match, fake vtable 0x7eafd has zero exact-token hits in the two bodies, result file zero CR and zero backticks.
7. final verdict line H1 if at least one body is ENTRY_PATH_VPTR, otherwise H2. Static evidence only; do not claim runtime object identity.

Final files: _r323/cardA/evidence.py, _r323/cardA/result.txt, _r323/cardA/SUMMARY_A.md with verdict, per-body table, counts, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
