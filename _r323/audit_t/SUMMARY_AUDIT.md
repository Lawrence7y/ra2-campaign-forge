# R323T audit summary

## Verdicts

- A: H1. The writes at 0x665ff9 and 0x66608e are two independently initialized parent slots with distinct vptr-write peers (0x665fe8 and 0x66607d, both calling 0x477be0) inside the same parent function ending at 0x667a26. The downstream body 0x6691ce..0x66b8ee contains 305 direct E8 calls to 22 unique targets; none is a decoded slot write.
- B: H2. The decoded direct-E8-reachable strict ret-bounded closure from roots 0x477be0 and 0x477c15 (depth <= 3) has 4 edges and 6 reached nodes (5 with a strict ret bound), but 0 stores of 0x7e4e78 and 0 same-base pairs with the 0x7e4db8 store at 0x477bf8. The 0x7e4e78 stores at 0x477a5a and 0x477df3 lie outside the reached bodies.

## Exact counts

- TSV rows: 1392706, sha256 matches.
- A: parent writes 0x665ff9 and 0x66608e; base esi; immediates 0x7e4dd8 and 0x7e4dd8; strict parent ret 0x667a26; body rets 0x6691ce and 0x66b8ee; decoded slot writes in corpus: 0x6cc=19, 0x734=3; direct E8 calls in body=305; unique targets=22; call targets that are decoded slot writes=0.
- B: roots 0x477be0 and 0x477c15; edges=4; reached nodes=6; ret-bounded reached nodes=5; 0x7e4e78 stores in reached bodies=0; same-base pairs=0; indirect call/jmp rows=0; PE anchors: 0x477bf8 c706b84d7e00, 0x477c15 e8fd113500, 0x7c8e17 6a01ff742408.

## Controls

- Positive: three input hashes match expected; all seven anchor addresses present; row count matches. Passed.
- Negative: fake addresses 0x477c16 and 0x66a9d7 absent (count 0 each). Passed.
- Output files contain zero CR bytes and zero backticks. Passed.

## Hashes

- insn.tsv: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- gamemd.exe: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- symbols.json: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

## Turns

- Requested: 80. Actual: see session turn counter; evidence emitted after single streaming pass and batched reconnaissance.
