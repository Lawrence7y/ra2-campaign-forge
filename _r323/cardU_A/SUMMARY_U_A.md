# R323U Card A Summary

Verdict: H3

## Question
Whether either vptr-write peer call site 0x665fe8 or 0x66607d (both direct E8 calls to 0x477be0 inside parent ret body 0x665647..0x667a26) is reached by a decoded direct E8 caller whose own strict ret body writes slot 0x6cc or 0x734 or calls 0x477be0, and whether the two call sites share a caller.

## Verdict basis
H3 is selected: no decoded direct E8 caller of either peer exists in the corpus, so no caller-set comparison or caller-body qualification is possible. Ret bodies are boundable (1337 ret rows in 0x640000..0x680000), so H3 is selected by the no-caller branch, not by an inability to bound bodies.

## Exact counts
- TSV rows: 1392706 (expected 1392706); parse errors: 0
- Decoded direct E8 calls total: 68245
- Decoded direct E8 calls targeting 0x477be0: 88
- Decoded direct E8 calls targeting 0x665fe8 or 0x66607d: 0
- Callers of 0x665fe8: 0; callers of 0x66607d: 0
- Strict ret rows in 0x640000..0x680000: 1337; first 0x64039c, last 0x67ffee
- Qualified callers with slot write or 0x477be0 call in body: 0
- Parent body 0x665647..0x667a26 evidence rows: 55 (53 direct E8 calls to 0x477be0, 2 slot writes)
- Parent slot writes: 0x665ff9 ESI+0x6cc, 0x66608e ESI+0x734

## Controls
Positive controls: all four known rows present at exact addresses (0x665fe8 line 860939 e8f31be1ff, 0x665ff9 line 860942 c786cc060000d84d7e00, 0x66607d line 860965 e85e1be1ff, 0x66608e line 860968 c78634070000d84d7e00); PE anchor at 0x665fe8 begins e8f31be1ff and matches the TSV row; E8 decoder produces 68245 decoded calls including 88 to 0x477be0.
Negative controls: fake addresses 0x665fe9 and 0x66607e absent (count 0 each); zero decoded E8 calls to either peer target; result.txt and evidence.py have 0 CR and 0 backtick characters.

## Hashes
- insn.tsv: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- gamemd.exe: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- symbols.json: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

## PE anchors (64 bytes, image base 0x400000, .text raw=VA-0x1000)
- 0x665fe8 offset 0x265fe8 dword 0xe11bf3e8 hex e8f31be1ff89bee0060000899edc060000c786cc060000d84d7e0089aee806000089aeec06000089aef006000089aef406000089aef806000089aefc06000089
- 0x665ff9 offset 0x265ff9 dword 0x06cc86c7 hex c786cc060000d84d7e0089aee806000089aeec06000089aef006000089aef406000089aef806000089aefc06000089ae0007000089ae0407000089ae08070000
- 0x66607d offset 0x26607d dword 0xe11b5ee8 hex e85e1be1ff89be48070000899e44070000c78634070000d84d7e0089ae50070000899e58070000c7865c0700000000e03f899e60070000c78664070000000008
- 0x66608e offset 0x26608e dword 0x073486c7 hex c78634070000d84d7e0089ae50070000899e58070000c7865c0700000000e03f899e60070000c7866407000000000840b80000f03f899e6807000089866c0700

## Method and limits
One streaming TSV pass in evidence.py; bounded PE header parse and 64-byte anchor reads; symbols.json read capped and scanned for the five addresses of interest (no hits in the scanned text). No gamemd.exe launch, no whole-text detail disassembly, no runtime execution-order claim, no object identity claim beyond symbols mapping, no dynamic inference.

## Turns
Requested budget: 80. Actual assistant turns used: 10. Delivered before budget.
