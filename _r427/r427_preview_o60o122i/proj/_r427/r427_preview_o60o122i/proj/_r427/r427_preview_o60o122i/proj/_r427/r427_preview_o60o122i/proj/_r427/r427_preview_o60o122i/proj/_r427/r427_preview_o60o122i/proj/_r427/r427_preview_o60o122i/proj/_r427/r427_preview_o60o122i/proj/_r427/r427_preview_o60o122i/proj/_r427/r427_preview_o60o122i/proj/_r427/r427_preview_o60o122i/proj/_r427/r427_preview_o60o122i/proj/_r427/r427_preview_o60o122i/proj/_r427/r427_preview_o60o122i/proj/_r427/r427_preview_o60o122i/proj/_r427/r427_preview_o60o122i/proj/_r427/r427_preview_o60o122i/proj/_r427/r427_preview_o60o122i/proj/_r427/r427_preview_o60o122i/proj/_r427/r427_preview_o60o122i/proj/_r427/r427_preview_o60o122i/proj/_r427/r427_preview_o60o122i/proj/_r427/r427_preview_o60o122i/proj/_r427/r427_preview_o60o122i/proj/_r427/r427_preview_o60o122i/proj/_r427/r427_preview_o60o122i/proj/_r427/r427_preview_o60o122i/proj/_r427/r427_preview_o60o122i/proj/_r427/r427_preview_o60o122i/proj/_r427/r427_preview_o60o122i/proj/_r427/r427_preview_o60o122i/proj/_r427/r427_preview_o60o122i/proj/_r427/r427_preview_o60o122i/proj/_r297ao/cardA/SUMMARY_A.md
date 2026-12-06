R297AO CARD A SUMMARY

Verdict: H2
Reason: all three stores are register+disp32 at offset 0x5518 through ECX-derived this pointers, not global absolutes, but no enclosing body derives its base from a heap allocation or new style call and the three writer starts have three distinct exact E8 caller sources, so the H1 single object-local construction family inference fails

Store rows: 0x5bda68 c786 [esi+0x5518]=0x7e195c in body 0x5bda40-0x5bda75; 0x5be0b4 c785 [ebp+0x5518]=0x7e195c in body 0x5bdf70 onwards; 0x6922cb c786 [esi+0x5518]=0x7f108c in body 0x692290-0x6922d8.
All three destination forms are register plus disp32 at the same offset 0x5518 (mod=2 reg=0), not global absolute addresses. The base registers come from ECX (this) at 0x5bda41, 0x5bdf75 and 0x692291; none is produced by a heap allocation or new style call inside its own body.
Exact E8 in-edges into the writer starts are distinct: 0x40d195 to 0x5bda40, 0x67e870 to 0x5bdf70, 0x5bda43 to 0x692290, one per body. Thus the three stores are object-local vptr installs but do not share one exact caller chain, and H1 single-family inference fails.
Exact decoded E8 in-edges and the 256-byte PE reads are enumerated in result.txt. Fake store 0x5bda69 has no row, fake target 0x5bda41 has zero E8 edges, and the 0x692293 to 0x6cfe20 control passes.

TSV rows: 1392706
TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
result.txt sha256: 3f90f1df9032e0d9c9b41312b5bc451f1f9f8569348145f9f161490e4175112e
Reproduce: python3 _r297ao/cardA/evidence.py
