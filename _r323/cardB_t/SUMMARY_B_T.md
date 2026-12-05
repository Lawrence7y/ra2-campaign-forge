R323T CARD B SUMMARY - H2

Verdict: H2.

Question: can any later ret-bounded body reached statically from 0x477be0 write 0x7e4e78 to the same object base that receives 0x7e4db8?

Answer: no such write was emitted by one streaming TSV pass over the decoded direct-E8 reachability graph bounded to depth 3. The strict 0x477be0 body writes 0x7e4db8 at 0x477bf8 with syntactic base esi+0x0, but reached bodies contain zero 0x7e4e78 store rows and zero same-base pairs. One indirect call exists in a reached ret-bounded body, but it does not supply a decoded E8 edge or an 0x7e4e78 store. No runtime execution-order claim is made.

Evidence counts:
- TSV rows: 1392706
- Ret rows in 0x476000..0x47a000 and 0x7c8000..0x7ca000: 270
- Corpus rows in 0x477be0..0x477c40: 41
- Decoded direct/vbase E8 edges emitted: 7
- Reached nodes: 8
- Ret-bounded reached nodes: 4
- Unbounded reached nodes from card ret ranges: 4
- Object reference rows in reached bodies: 1
- 0x7e4db8 stores in reached bodies: 1
- 0x7e4e78 stores in reached bodies: 0
- Same-base db8/e78 store pairs: 0
- Indirect call/jmp rows in reached bodies: 1

Key decoded rows:
- 00477bf8 c706b84d7e00 mov dword ptr [esi], 0x7e4db8; classified store, base esi+0x0
- 00477c15 e8fd113500 call 0x7c8e17
- 007c8e17 6a01 push 1
- 007c8e19 ff742408 push dword ptr [esp + 8]
- 007c8e1d e820060000 call 0x7c9442
- 007c8e24 c3 ret
- 007c94b3 ff1578127e00 call dword ptr [0x7e1278]

Reached direct calls:
- 00477c15 -> 007c8e17
- 007c8e1d -> 007c9442
- 007c944d -> 007c946e
- 007c9461 -> 007d06e8
- 007c947e -> 007cd9f5
- 007c9484 -> 007cfb13
- 007c948d -> 007cda56

PE anchors, 64 bytes each, file offset and little-endian dword decode:
- 00477bf8, off=00077bf8, section=.text, first dwords=4db806c7 2474007e 0c244c8b 0974ca3b
- 00477c15, off=00077c15, section=.text, first dwords=3511fde8 04c48300 c6044689 8b010d46
- 007c8e17, off=003c8e17, section=.text, first dwords=74ff016a 20e80824 59000006 8b55c359
- No reached 0x7e4e78 store address exists, so no additional store anchor was emitted.

Symbols mapping only, no object identity claim:
- 007E4DB8 maps to ?$VectorClass@H
- 007E4E78 maps to ?$DynamicVectorClass@H, bases include ?$VectorClass@H

Controls:
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, expected match, rows 1392706
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected match
- symbols sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, expected match
- Anchor addresses present: 00477bf8, 00477c0e, 00477c15, 007c8e17
- Fake address 0x477c16 absent
- evidence.py: 326 lines, 12262 bytes, CR 0, backticks 0, sha256 420ae2dbf3b561dbf0eabe3356054b84d6f03df6a0b6c7e120b565a0a31d8ca2
- result.txt: 239 lines, 14773 bytes, CR 0, backticks 0, sha256 1d231ad39534527e668893e86d5bc7ca1df33e96d7c9703edc200e138870323e

Positive controls: all corpus hashes match, expected anchors present, fake address absent, strict body store recovered with base esi+0x0, all four required PE anchors decoded, symbol mappings recovered.
Negative controls: zero 0x7e4e78 stores, zero same-base pairs, no reached direct E8 body supplies the constructor-pair write.

Turn accounting: requested budget 80 turns. Actual assistant turns available to this executor: 20. This includes script construction, one-pass generation, and verification.
