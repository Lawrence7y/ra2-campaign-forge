# R323U Card B Summary

Verdict: H1

Question: do the decoded instructions between each constructor call and its following slot store reassign ESI, and do the two stores share opcode and modrm bytes apart from the displacement?

Findings:
- 0x665FE8 call 0x477be0, then 0x665FF9 store with bytes c786cc060000d84d7e00.
- 0x66607D call 0x477be0, then 0x66608E store with bytes c78634070000d84d7e00.
- Decoded ESI writes between call and store: {'0x665FE8': [], '0x66607D': []}.
- Store opcode equal: True; modrm equal: True; equal modulo disp32: True.
- Displacements: 0x6CC versus 0x734; common immediate: 0x7E4DD8.
- ret rows inside either interval: [].

PE anchors (image base 0x400000):
- 0x665FE8 rva 0x265FE8 file offset 0x265FE8 le_dword 0xE11BF3E8 first 16 anchor bytes e8f31be1ff89bee0060000899edc0600
- 0x665FF9 rva 0x265FF9 file offset 0x265FF9 le_dword 0x6CC86C7 first 16 anchor bytes c786cc060000d84d7e0089aee8060000
- 0x66607D rva 0x26607D file offset 0x26607D le_dword 0xE11B5EE8 first 16 anchor bytes e85e1be1ff89be48070000899e440700
- 0x66608E rva 0x26608E file offset 0x26608E le_dword 0x73486C7 first 16 anchor bytes c78634070000d84d7e0089ae50070000

Counts and hashes:
- TSV rows: 1392706 (expected 1392706).
- insn.tsv sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- gamemd.exe sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- symbols.json sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688
- direct E8 calls in body: 106; ret rows in body: 2; body rows: 1628.
- bounded symbols.json chunks read: 9; 7E4DD8 literal hits: 1.

Controls:
- Positive: all four exact rows present True; three hashes and row count match True; PE anchor at 0x665FF9 matches TSV row True; both intervals contiguous True.
- Negative: fake 0x665FE9 and 0x66607E absent True; no ret splits either interval True.
- Requested turns: 80; actual turns: 5.

Limits: static decoded rows only. No claim about runtime execution order, no object identity beyond any literal symbols.json mapping, no dynamic inference.

