# R302 Card A summary

Verdict: H2

Question: are the six INotice vptr stores object constructors or embedded temporaries, and do they install matching RTTI COL pointers?

## Hashes and row count

- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (match True)
- symbols.json sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 (match True)
- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (match True)
- TSV decoded rows: 1392706 (expected 1392706)

## Store rows

- 00410174: line 24331, bytes c74008bc1f7e00, mov dword ptr [eax + 8], 0x7e1fbc, vptr 007E1FBC
- 0041017B: line 24332, bytes c7400cb41f7e00, mov dword ptr [eax + 0xc], 0x7e1fb4, vptr 007E1FB4
- 004101C2: line 24355, bytes c74008bc1f7e00, mov dword ptr [eax + 8], 0x7e1fbc, vptr 007E1FBC
- 004101C9: line 24356, bytes c7400cb41f7e00, mov dword ptr [eax + 0xc], 0x7e1fb4, vptr 007E1FB4
- 005BE9BD: line 626049, bytes c78618550000bc1f7e00, mov dword ptr [esi + 0x5518], 0x7e1fbc, vptr 007E1FBC
- 006CFE3C: line 1009651, bytes c707bc1f7e00, mov dword ptr [edi], 0x7e1fbc, vptr 007E1FBC

## Bodies

- 00410174: 14 insns, 67 bytes, 00410174..004101B6, ret form ret , ret reached True
- 0041017B: 13 insns, 60 bytes, 0041017B..004101B6, ret form ret , ret reached True
- 004101C2: 7 insns, 44 bytes, 004101C2..004101EB, ret form ret imm16 4, ret reached True
- 004101C9: 6 insns, 37 bytes, 004101C9..004101EB, ret form ret imm16 4, ret reached True
- 005BE9BD: 10 insns, 41 bytes, 005BE9B4..005BE9DA, ret form ret imm16 4, ret reached True
- 006CFE3C: 65 insns, 222 bytes, 006CFE26..006CFF01, ret form NONE (cap reached before ret), ret reached False

## COL installation

- vptr only: 6; vptr plus matching COL: 0; neither: 0
- 00410174 immediate writes: 00410174 imm=007E1FBC bytes=c74008bc1f7e00; 0041017B imm=007E1FB4 bytes=c7400cb41f7e00
- 0041017B immediate writes: 0041017B imm=007E1FB4 bytes=c7400cb41f7e00
- 004101C2 immediate writes: 004101C2 imm=007E1FBC bytes=c74008bc1f7e00; 004101C9 imm=007E1FB4 bytes=c7400cb41f7e00
- 004101C9 immediate writes: 004101C9 imm=007E1FB4 bytes=c7400cb41f7e00
- 005BE9BD immediate writes: 005BE9BD imm=007E1FBC bytes=c78618550000bc1f7e00
- 006CFE3C immediate writes: 006CFE3C imm=007E1FBC bytes=c707bc1f7e00

## Controls

- E8/E9 rel32 edges scanned: 71538
- Function entries: 00410174, 0041017B, 004101C2, 004101C9, 005BE9B4, 006CFE26
- Direct calls to function entries: 0
- Jumps to any body entry: 0
- Positive control (E8 calls to function entries): 0 hits, FAIL
- PE byte cross-check of E8/E9 edges to entries: 0 hits, TSV/PE match True
- Negative control (entry+1): 0 hits, PASS
- Negative control (fake COL 0x007FAFC1/0x007FB161): 0 hits, PASS

## Self-test

- result.txt sha256 (all preceding bytes): c9bcfa51953df35098544d5326d9641a1efc3ed5afd41d7473f4926425a033f3
- CR count: 0; backtick count: 0; LF only: PASS

Actual turns: 9

Static facts only. No runtime dispatch claim, no whole-text detail disassembly.
