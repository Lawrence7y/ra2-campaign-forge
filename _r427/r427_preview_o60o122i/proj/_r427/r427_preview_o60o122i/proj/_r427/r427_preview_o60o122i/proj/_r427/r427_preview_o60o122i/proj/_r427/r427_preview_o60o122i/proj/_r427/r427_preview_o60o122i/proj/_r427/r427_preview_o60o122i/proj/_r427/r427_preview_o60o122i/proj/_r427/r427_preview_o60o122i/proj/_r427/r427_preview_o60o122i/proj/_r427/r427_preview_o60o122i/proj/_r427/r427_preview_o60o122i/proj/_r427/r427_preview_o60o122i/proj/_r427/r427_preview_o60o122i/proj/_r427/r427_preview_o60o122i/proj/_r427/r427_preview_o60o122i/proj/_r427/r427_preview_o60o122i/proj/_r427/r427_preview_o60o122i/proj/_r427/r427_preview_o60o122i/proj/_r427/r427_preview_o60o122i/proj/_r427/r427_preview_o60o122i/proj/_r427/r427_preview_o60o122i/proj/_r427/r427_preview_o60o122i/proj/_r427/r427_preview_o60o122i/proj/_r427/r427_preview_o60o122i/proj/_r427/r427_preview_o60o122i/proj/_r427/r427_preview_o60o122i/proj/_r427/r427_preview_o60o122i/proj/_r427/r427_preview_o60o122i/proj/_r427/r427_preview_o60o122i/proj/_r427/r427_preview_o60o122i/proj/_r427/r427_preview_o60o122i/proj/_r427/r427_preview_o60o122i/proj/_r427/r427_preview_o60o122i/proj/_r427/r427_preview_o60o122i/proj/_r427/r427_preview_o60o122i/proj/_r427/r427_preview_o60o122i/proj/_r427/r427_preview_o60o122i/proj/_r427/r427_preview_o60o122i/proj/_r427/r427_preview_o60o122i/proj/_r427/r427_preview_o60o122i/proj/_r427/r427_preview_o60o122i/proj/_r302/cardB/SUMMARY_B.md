## H2: No code body writes a COL pointer together with a matching vptr immediate

## Verdict

The four RTTI COL pointers 007FAFC0, 007FB160, 00804F10, 00808180 receive no immediate stores and no E8/E9 rel32 edges anywhere in the 1392706 decoded rows. They are referenced only by static RTTI table bytes in the PE. No ret-bounded body exists that writes one of these COLs together with any of the four vptr immediates 007E1FB4, 007E1FBC, 007ECF64, 007F0064. Verdict is H2.

## Hashes and row count

- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (expected, PASS)
- symbols.json sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 (expected, PASS)
- insn.tsv sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (expected, PASS)
- TSV decoded rows: 1392706 (expected, PASS)
- result.txt final sha256 of all preceding bytes: cedd267d6151699adfdb3dabba2b55c8a88fe13eec2f13bbd2f84074e58e3c67
- result.txt full-file sha256: 65b7560bc48850b5c8e10a2274c9b8b4ef577fddc68e6fe06efbfd1057000497

## One-pass TSV scan

Single streaming pass: streamed_lines=1392706, parsed_rows=1392706.

| VA | tag | operand mentions | immediate stores | rel32 edges |
|---|---|---|---|---|
| 007FAFC0 | COL | 0 | 0 | 0 |
| 007FB160 | COL | 0 | 0 | 0 |
| 00804F10 | COL | 0 | 0 | 0 |
| 00808180 | COL | 0 | 0 | 0 |
| 007FAFC1 | PLUS1 | 0 | 0 | 0 |
| 007FB161 | PLUS1 | 0 | 0 | 0 |
| 00804F11 | PLUS1 | 0 | 0 | 0 |
| 00808181 | PLUS1 | 0 | 0 | 0 |
| 007FAFC4 | FAKE | 0 | 0 | 0 |

Zero matching rows were printed for every watched VA. No whole-text detail disassembly was used; no process was started.

## Symbol resolution

- COL 007FAFC0: name INoticeSink, kind V, type_descriptor_va 00816B50, col_va 007FAFC0, vtable_va 007E1FBC, vfunc_count 1, bases [INoticeSink]. Expected INoticeSink: PASS.
- COL 007FB160: name INoticeSource, kind V, type_descriptor_va 008177E8, col_va 007FB160, vtable_va 007E1FB4, vfunc_count 1, bases [INoticeSource]. Expected INoticeSource: PASS.
- COL 00804F10: name LoadProgressMgr, kind V, type_descriptor_va 00829898, col_va 00804F10, vtable_va 007ECF64, vfunc_count 1, bases [LoadProgressMgr, INoticeSink]. Expected LoadProgressMgr: PASS.
- COL 00808180: name ProgressScreenClass, kind V, type_descriptor_va 00836E90, col_va 00808180, vtable_va 007F0064, vfunc_count 1, bases [ProgressScreenClass, INoticeSource]. Expected ProgressScreenClass: PASS.

All four expected mappings confirmed: PASS. Each of the four vptr immediates maps to exactly one class in symbols.json (007E1FB4 INoticeSource, 007E1FBC INoticeSink, 007ECF64 LoadProgressMgr, 007F0064 ProgressScreenClass).

## PE bounded byte reads

PE image base 00400000, 5 sections. Bounded 16-byte seeks:

- COL 007FAFC0, file offset 4173760: 000000000000000000000000506b8100. COL+12 = 00816B50 matches type_descriptor_va (PASS). COL-4 007FAFBC at offset 4173756: a8af7f00000000000000000000000000, first dword 007FAFA8 is not a listed type_descriptor_va (FAIL).
- COL 007FB160, file offset 4174176: 000000000000000000000000e8778100. COL+12 = 008177E8 matches (PASS). COL-4 007FB15C at offset 4174172: 48b17f00000000000000000000000000, first dword 007FB148 is not a listed type_descriptor_va (FAIL).
- COL 00804F10, file offset 4214544: 00000000000000000000000098988200. COL+12 = 00829898 matches (PASS). COL-4 00804F0C at offset 4214540: f04e8000000000000000000000000000, first dword 00804EF0 is not a listed type_descriptor_va (FAIL).
- COL 00808180, file offset 4227456: 000000000000000000000000906e8300. COL+12 = 00836E90 matches (PASS). COL-4 0080817C at offset 4227452: 60818000000000000000000000000000, first dword 00808160 is not a listed type_descriptor_va (FAIL).

All four COL-4 checks FAIL as type-descriptor checks. The type descriptor sits at COL+12 in this COL record layout and matches symbols.json in all four cases; COL-4 is a separate back-pointer and is not a type descriptor.

## Ret-bounded bodies

Immediate stores found in step 2: 0. body_count=0, paired_body_count=0. No instruction count, byte count, or store address applies because no candidate body exists. The ret-bounded recovery with caps of 64 instructions and 256 bytes was therefore vacuous.

## Controls

- PLUS1 007FAFC1: mentions 0, stores 0, edges 0, PASS.
- PLUS1 007FB161: mentions 0, stores 0, edges 0, PASS.
- PLUS1 00804F11: mentions 0, stores 0, edges 0, PASS.
- PLUS1 00808181: mentions 0, stores 0, edges 0, PASS.
- FAKE COL 007FAFC4 (plausible but unlisted, COL+4): mentions 0, stores 0, edges 0, PASS.

Overall controls: PASS.

## Self-test

result.txt: LF only, zero CR, zero backticks, final sha256 of all preceding bytes present. PASS.

## Turn count

18 tool turns used from reading the card through writing this summary (1 card/input inspect, 4 format probes, 1 script write, 5 script runs, 4 script edits, 1 final verification, 1 summary write). No subagents dispatched; work done in main session.
