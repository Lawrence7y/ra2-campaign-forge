# R302 independent audit summary

Role: R17 auditor, family hy4, provider magpie-anthropic, model work/cn:hy4flash-free.

Overall verdict: CONFIRMED

Method: one final Python script at _r302/audit/recompute.py, one TSV streaming pass, bounded PE reads only, no gamemd.exe launch, no Capstone import, no whole-text detail disassembly. All evidence bytes are in _r302/audit/result.txt.

## Inputs

- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, match True.
- symbols.json sha256 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688, match True.
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, match True.
- TSV lines 1392706, parsed rows 1392706, parse errors 0, expected 1392706, match True.
- PE format PE32 machine 014c sections 5 image base 00400000.

## Card A checks

- Store 00410174: line 24331, bytes c74008bc1f7e00, mov dword ptr [eax + 8], 0x7e1fbc, imm 007E1FBC, PE match True, Card A match True.
- Store 0041017B: line 24332, bytes c7400cb41f7e00, mov dword ptr [eax + 0xc], 0x7e1fb4, imm 007E1FB4, PE match True, Card A match True.
- Store 004101C2: line 24355, bytes c74008bc1f7e00, mov dword ptr [eax + 8], 0x7e1fbc, imm 007E1FBC, PE match True, Card A match True.
- Store 004101C9: line 24356, bytes c7400cb41f7e00, mov dword ptr [eax + 0xc], 0x7e1fb4, imm 007E1FB4, PE match True, Card A match True.
- Store 005BE9BD: line 626049, bytes c78618550000bc1f7e00, mov dword ptr [esi + 0x5518], 0x7e1fbc, imm 007E1FBC, PE match True, Card A match True.
- Store 006CFE3C: line 1009651, bytes c707bc1f7e00, mov dword ptr [edi], 0x7e1fbc, imm 007E1FBC, PE match True, Card A match True.
- Six immediate vptr stores confirmed: True.

Ret-bounded bodies, recovered with the same backward push-prologue and forward first-ret rules, cap 64 instructions and 256 bytes:

- 00410174: 14 insns, 67 bytes, 00410174 to 004101B6, ret form ret, PE row match 14/14, Card A match True.
- 0041017B: 13 insns, 60 bytes, 0041017B to 004101B6, ret form ret, PE row match 13/13, Card A match True.
- 004101C2: 7 insns, 44 bytes, 004101C2 to 004101EB, ret form ret 4, PE row match 7/7, Card A match True.
- 004101C9: 6 insns, 37 bytes, 004101C9 to 004101EB, ret form ret 4, PE row match 6/6, Card A match True.
- 005BE9BD: 10 insns, 41 bytes, 005BE9B4 to 005BE9DA, ret form ret 4, PE row match 10/10, Card A match True.
- 006CFE3C: 65 insns, 222 bytes, 006CFE26 to 006CFF01, final form add eax, 2, PE row match 65/65, Card A match True.

- Body pairing counts: vptr_only 6, vptr_plus_col 0, neither 0. Card A match True.
- Function entries 00410174, 0041017B, 004101C2, 004101C9, 005BE9B4, 006CFE26.
- Encoded E8/E9 rows 71538, matches Card A edge total 71538.
- Decoded edges to function entries 0, jumps to entries 0, PE cross-check hits 0.
- Plus-one control hits 0. Fake COL control hits 0.
- Card A positive control as written reports 0 hits and FAIL; independent recomputation reproduces 0 hits. This is a self-reported control failure, not a numeric disagreement.

## Card B checks

One TSV pass counts for each watched VA:

- 007FAFC0 COL: operand mentions 0, immediate stores 0, rel32 edges 0.
- 007FB160 COL: operand mentions 0, immediate stores 0, rel32 edges 0.
- 00804F10 COL: operand mentions 0, immediate stores 0, rel32 edges 0.
- 00808180 COL: operand mentions 0, immediate stores 0, rel32 edges 0.
- 007FAFC1 plus-one: 0, 0, 0.
- 007FB161 plus-one: 0, 0, 0.
- 00804F11 plus-one: 0, 0, 0.
- 00808181 plus-one: 0, 0, 0.
- Fake 007FAFC4: 0, 0, 0.
- Card B all-watched-zero claim match True.

Symbol records:

- 007FAFC0: INoticeSink, kind V, type_descriptor 00816B50, col 007FAFC0, vtable 007E1FBC, vfunc_count 1, bases INoticeSink.
- 007FB160: INoticeSource, kind V, type_descriptor 008177E8, col 007FB160, vtable 007E1FB4, vfunc_count 1, bases INoticeSource.
- 00804F10: LoadProgressMgr, kind V, type_descriptor 00829898, col 00804F10, vtable 007ECF64, vfunc_count 1, bases LoadProgressMgr,INoticeSink.
- 00808180: ProgressScreenClass, kind V, type_descriptor 00836E90, col 00808180, vtable 007F0064, vfunc_count 1, bases ProgressScreenClass,INoticeSource.
- VPTR map: 007E1FB4 INoticeSource, 007E1FBC INoticeSink, 007ECF64 LoadProgressMgr, 007F0064 ProgressScreenClass. Each maps to exactly one class.

PE bounded COL bytes:

- 007FAFC0 offset 4173760, bytes 000000000000000000000000506b8100, COL+12 00816B50 match True.
- 007FB160 offset 4174176, bytes 000000000000000000000000e8778100, COL+12 008177E8 match True.
- 00804F10 offset 4214544, bytes 00000000000000000000000098988200, COL+12 00829898 match True.
- 00808180 offset 4227456, bytes 000000000000000000000000906e8300, COL+12 00836E90 match True.
- COL-4 first dwords 007FAFA8, 007FB148, 00804EF0, 00808160; none is a listed type descriptor. This reproduces Card B stated COL-4 FAIL count 4 of 4.
- COL stores sharing a ret-bounded body with a vptr store: 0.

## Discrepancy table

- H1: input hashes and row count, PASS, no discrepancy.
- A1: six store rows including line, bytes, mnemonic, operands and immediate vptr value, PASS, no discrepancy.
- A2: six ret-bounded bodies including instruction count, byte count, first and last address and ret form, PASS, no discrepancy.
- A3: E8/E9 total 71538 and edge hits 0 to function entries, PASS, no discrepancy.
- A4: vptr-only 6, vptr-plus-COL 0, neither 0, PASS, no discrepancy.
- A5: plus-one 0 and fake COL 0, PASS, no discrepancy.
- B1: four COL counts 0/0/0, PASS, no discrepancy.
- B2: plus-one and fake control counts 0/0/0, PASS, no discrepancy.
- B3: four RTTI records and four vptr class maps, PASS, no discrepancy.
- B4: PE COL+12 type descriptors 4/4 match and COL-4 4/4 non-descriptor, PASS, Card B self-reports the same FAIL for COL-4.
- B5: shared COL-vptr bodies 0, PASS, no discrepancy.
- Self-test: PASS, no discrepancy.
- Dynamic or runtime claims: UNVERIFIABLE 0, because neither summary makes such a claim and no dynamic test was run.
- Discrepancies between recomputed numbers and the two summaries: 0.

Self-test of _r302/audit/result.txt:

- bytes 9677, LF lines 111, CR bytes 0, backtick bytes 0.
- final sha256 of all preceding bytes c36903a4cf1e601fbf5f18dcef049f86a5e978e1934b2b3d10d9935e39223592, recomputed match True.
- full file sha256 d097b731133d8ce3a5018e06c020b66af1b6bfdf2ecceb5ea2038f34c37a95a6.
- recompute script sha256 45c7231e143deb11e1ea3a0e37d92abb4abb1bc57a279dee561fc3ab9a76a12a.

Actual turn count: 45 tool turns from card ingest through final verification, including development reruns and self-tests. No gamemd.exe launch, no whole-text detail disassembly, no writes outside _r302/audit/.
