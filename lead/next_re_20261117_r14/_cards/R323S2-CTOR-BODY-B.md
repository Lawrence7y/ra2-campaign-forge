R323S2 CARD B: constructor 0x477be0 body and sibling vtable stores

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as reproducible evidence exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use one Python script and one command to emit all evidence. Use only _r281_lead/insn.tsv and ra2bench/gamemd.exe. All output files must be LF only with zero CR bytes and zero backtick characters. Do not modify gates, FACT_INDEX, invariants, four-piece files, or any prior round directory. You may write only inside _r323/cardB_ctor/.

Question Q: does constructor 0x477be0 write a vptr on every return path, and are the other two stores of literal 0x7e4e78 at 0x477a5a and 0x477df3 in sibling constructor bodies with the same base 0x7e4db8 behavior?

Known anchors: 0x477be0 starts with mov eax, dword ptr [esp+4], push esi and mov esi, ecx. Prior R323 evidence found writes of literal 0x7e4db8 at 0x477bf8 and 0x477dcb inside this body. The TSV also has writes of literal 0x7e4e78 at 0x477a5a and 0x477df3, which may be sibling constructors setting a derived vptr. H1 is supported if 0x477be0 writes 0x7e4db8 to [esi] before both rets and the two 0x7e4e78 stores occur in separate ret-bounded bodies that also share the ecx-to-es prologue and the 0x7e4db8 base writes. H2 is supported if 0x477be0 has a ret path without the 0x7e4db8 write, or if the other two stores are not in comparable constructor bodies.

Distinguishing observation: stream the TSV once and extract the exact row sequences for body 0x477be0 until its second ret, plus the containing bodies for stores 0x477a5a and 0x477df3 bounded by previous and next ret. Decode with capstone detail=True. Identify all direct calls, all writes to [esi] or [ecx] with literal 0x7e4db8 or 0x7e4e78, all ret instructions, and all conditional branches that skip a vptr write. A vptr write is unconditional only if it precedes every ret on all branch paths in the body by static layout under a simple linear scan; also report explicit branches that can skip it. For each body report the first prologue writes and whether ecx is moved into esi. Peer evidence is static body structure, not a claim that all three constructors execute for the same object.

Hypotheses:
H1: 0x477be0 writes 0x7e4db8 on all ret paths and both 0x7e4e78 sites are in peer constructor bodies with ecx-to-esi prologue and 0x7e4db8 writes.
H2: at least one ret path or peer body lacks the required write pattern.

Corpus hashes to assert:
TSV /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706.
PE /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r323/cardB_ctor/evidence.py that streams the TSV once, reads raw PE bytes at file offset VA minus 0x400000, decodes the three bodies with capstone detail=True, and emits all evidence in one file /home/t628/projects/ra2-campaign-forge/_r323/cardB_ctor/result.txt. For each of the three bodies print:
1. body start address, end address, row range, raw byte hash, and PE byte anchor for the literal store address.
2. all decoded instructions in the body with address, bytes, assembly, explicit reads and writes, memory base registers, call marker, ret marker, branch marker and vptr-write markers.
3. counts of ret, call, conditional branch, unconditional jmp, write 0x7e4db8, write 0x7e4e78, ecx-to-es moves, prologue push.
4. for 0x477be0 list the first ret address and the second ret address, and for each ret the nearest prior vptr write address and value.
5. for 0x477a5a and 0x477df3, identify enclosing body start and nearest prior ret boundary, and report whether the body has an ecx-to-esi prologue and any 0x7e4db8 write before the 0x7e4e78 store.
6. controls: TSV hash and row count pass, PE hash passes, PE anchors for 0x477a5a bytes c706784e7e00, 0x477df3 bytes c706784e7e00 and 0x477bf8 bytes c706b84d7e00 match, fake vtable 0x7eafd has zero exact token hits in the three bodies, result file zero CR and zero backticks.
7. final verdict H1 or H2 with one line per body. Static evidence only; do not claim runtime class relationship beyond the decoded bytes.

Final files: _r323/cardB_ctor/evidence.py, _r323/cardB_ctor/result.txt, _r323/cardB_ctor/SUMMARY_B_CTOR.md with verdict, per-body table, counts, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
