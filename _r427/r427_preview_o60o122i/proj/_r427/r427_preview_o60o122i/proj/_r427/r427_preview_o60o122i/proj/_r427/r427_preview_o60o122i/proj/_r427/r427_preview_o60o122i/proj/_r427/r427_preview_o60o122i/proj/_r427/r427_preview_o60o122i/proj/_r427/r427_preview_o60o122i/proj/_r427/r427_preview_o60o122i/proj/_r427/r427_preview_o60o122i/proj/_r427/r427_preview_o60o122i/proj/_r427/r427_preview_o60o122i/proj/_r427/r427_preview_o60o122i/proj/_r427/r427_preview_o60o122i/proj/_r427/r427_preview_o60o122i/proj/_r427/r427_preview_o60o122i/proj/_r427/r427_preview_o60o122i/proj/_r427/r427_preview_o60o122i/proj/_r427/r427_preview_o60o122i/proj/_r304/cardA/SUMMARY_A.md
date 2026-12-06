# R304 Card A Summary

Verdict: H2

Reason: The three comparator call sites do not share a single guard source. The last conditional branch before each call differs in both instruction and operand tokens: at 0x7c9745 the predecessor branch is jae 0x7c9772 with cmp eax, esi; at 0x7daaba it is je 0x7daab1 with cmp dword ptr [edi], 0; at 0x7daae2 it is jge 0x7daad9 with test esi, esi. The reentry half of H1 is confirmed: exactly one decoded E8 call to builder 0x7cfe1c exists (from 0x7cfbdf), guarded by the single preceding jne 0x7cfbed at 0x7cfbdd and backed by the test/cmp chain ending at cmp ebx, eax. Because the shared-guard half fails, H2 is selected. No runtime values or object identity are claimed.

Exact call census (single streaming pass over insn.tsv):
- decoded E8 calls to 0x7d0f45: 3 (0x7c9745, 0x7daaba, 0x7daae2)
- decoded E8 calls to 0x7cfe1c: 1 (0x7cfbdf)
- decoded E8 calls to fake 0x7d0f46: 0
- decoded E8 calls to fake 0x7cfe1d: 0
- unparsed call operands: 26531
- TSV rows: 1392706

PE 16-byte anchors (raw bytes, first byte e8, computed rel32 target):
- 0x7c9745: e8fb77000083c40c85c0750433f6eb2c, target 0x7d0f45
- 0x7daaba: e88664ffff5985c059743ceb358b4508, target 0x7d0f45
- 0x7daae2: e85e64ffff5985c0590f8440ffffff8b, target 0x7d0f45
- 0x7cfbdf: e8380200008bd885db895d08741453e8, target 0x7cfe1c

Controls:
- Positive controls: all three comparator calls and the reentry call appear with e8 bytes in result.txt.
- Negative controls: fake targets 0x7d0f46 and 0x7cfe1d each have zero decoded E8 hits.
- result.txt: 581 LF-terminated lines, 0 CR bytes, 0 backtick bytes.

Hashes:
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476

Turn accounting: requested 80 turns; actual main-session tool turns used at delivery = 8 (inspection, boundary discovery, body dump, script write, three fixes/runs, summary). Budget not exhausted.
