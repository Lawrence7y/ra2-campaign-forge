# R323C Card B - TLS per-thread object and the writer of [obj+0x50]

You are a static reverse-engineering executor on t628. Requested budget: 80 turns. Deliver as soon as a reproducible result exists. Do not launch gamemd.exe. Do not use whole-text detail disassembly. Use bounded PE byte reads, the decoded TSV and symbols.json only.

Game code question: routines 0x7d482c, 0x7d4a10 and 0x7d58f0 call 0x7d140b, which uses TlsGetValue via IAT 0x7e12b8 and TLS index global 0x87c7a8 to return a 0x74-byte per-thread object. 0x7d13f8 sets [obj+0x50] = 0x87cb20 and [obj+0x14] = 1. Which code path allocates and initializes this object, who is the sole writer of [obj+0x50], and is 0x87cb20 really the sentinel table pointer consumed by the three table-walk helpers? Can any named class or facility be bound from RTTI or symbols?

Distinguishing observation: H1 if the allocation call 0x7d3374(1,0x74) is reached from a single TLS initialization routine with a direct caller chain, [obj+0x50] has exactly one writer at 0x7d13f8 and zero other writes, and 0x87cb20 raw bytes equal the sentinel later used as the helper argument; H2 if multiple writers exist, the chain is not bound, or 0x87cb20 cannot be tied to the helper table. INSUFFICIENT if the strict body boundaries cannot be established.

Hypotheses:
H1: a single TLS initialization path allocates the 0x74-byte object, writes [obj+0x50] = 0x87cb20 exactly once, and that dword is the 12-byte-record table sentinel passed as the first argument to helpers 0x7d4b92 and 0x7d5a2e.
H2: the chain or the unique-writer property fails, or no static tie to 0x87cb20 is possible.

Corpus:
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e rows 1392706 columns addr/bytes/mnemonic/operands.
PE:
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 image base 0x400000.
Symbols:
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688.

Method and once-only evidence command: write one Python script at /home/t628/projects/ra2-campaign-forge/_r323c/cardB/evidence.py that performs a single streaming TSV pass plus bounded PE and symbols reads, emitting all evidence in one file /home/t628/projects/ra2-campaign-forge/_r323c/cardB/result.txt. In that one run collect:
1. exact operand-token census for 0x7d140b, 0x7d13f8, 0x7d3374, 0x87c7a8, 0x7e12b8, 0x87cb20: every hit address with bytes, mnemonic and operands; raw-rel32 E8 and E9 in-edges and counts for 0x7d140b, 0x7d13f8 and 0x7d3374; fake neighbors 0x7d140c, 0x87c7a9, 0x87cb21 must be zero.
2. strict ret-delimited bodies for 0x7d140b, 0x7d13f8, 0x7d3374 and 0x7d482c, cap 240 decoded rows each; print all rows and boundaries. Identify where push 1 and push 0x74 precede the call to 0x7c8e17 or 0x7d3374, where TlsGetValue and TlsSetValue are called, and where [obj+0x50] and [obj+0x14] are written.
3. enumerate all writes to displacement +0x50 within the three bodies and the whole TSV operand tokens whose operand text begins with an object register plus 0x50; distinguish real writes from stack or unrelated fields. Determine whether 0x7d13f8 is the sole writer and whether 0x7d482c can overwrite it in its lazy path.
4. bounded PE reads: 4 bytes at 0x87c7a8 and 0x87cb20 file offsets, 32 bytes at 0x7d140b and 0x7d13f8, 16 bytes at IAT 0x7e12b8 and 0x7e12ac; print hex and assert VA minus 0x400000 mapping. Resolve import names for those IAT slots. Decode any immediate 0x87cb20 occurrences in helper argument pushes at 0x7d48b9, 0x7d4a75 and 0x7d58fd.
5. symbols.json exact lookup for 0x7d140b, 0x7d13f8, 0x7d3374, 0x87c7a8 and 0x87cb20; search for any RTTI type descriptor or vtable address within plus or minus 0x400 of these routines and print count and nearest named address. No name claim without an exact or near hit.
6. controls: print PE hash, TSV hash, symbols hash, corpus row count, result CR count and result backtick count. Known edge 0x7d482c to 0x7d140b must be present; fake neighbors must be zero.

Positive controls: TSV decodes the four entries, PE anchors return requested bytes, symbols JSON parses, known edge exists, fake neighbors zero. Negative controls: fake addresses zero, result zero CR and zero backticks. Verdict discipline: choose H1 or H2 only from emitted output. No runtime claim, no dynamic value, no naming beyond static evidence. Final files: _r323c/cardB/result.txt, _r323c/cardB/SUMMARY_B.md with verdict, exact counts, anchors, controls, hashes and requested-versus-actual turn count if available. All files LF only, zero CR and zero backticks.
