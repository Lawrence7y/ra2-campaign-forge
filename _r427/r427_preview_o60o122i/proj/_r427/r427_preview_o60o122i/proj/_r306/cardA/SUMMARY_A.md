# R306 Card A - SUMMARY

Verdict: H2. additional writers or readers of 0x87c584 exist in the corpus.

Hits: 5 total, 1 writes, 4 reads.
0x007c9473 class=R mnemonic=cmp operands=esi, dword ptr [0x87c584]
0x007cf762 class=R mnemonic=mov operands=eax, dword ptr [0x87c584]
0x007cf778 class=W mnemonic=mov operands=dword ptr [0x87c584], eax
0x007d0f9a class=R mnemonic=cmp operands=esi, dword ptr [0x87c584]
0x007d339b class=R mnemonic=cmp operands=ebx, dword ptr [0x87c584]

Direct E8 callers: getter 0x7cf762 = 0, setter 0x7cf768 = 0.
Indirect register call/jmp rows within 16 decoded rows of a hit: 2.
Negative control 0x87c585 operand-token hits: 0.
Positive controls: getter a184c58700 PASS; setter 8b442404 PASS; setter-store a384c58700 PASS.

TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
TSV rows: 1392706
Result txt sha256: ebd7e7ca5db523be87e84aec6e16443302212d0fcb6814c4fcc72450eb51db64

