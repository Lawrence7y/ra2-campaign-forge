S296S Card A SUMMARY

Verdict: H1

Question: vtable 0x7e2198 is written into [esi] by slot0 bodies at 0x4115a0 and 0x411650; its PE first slot is 0x4115d0. Is 0x4115d0 the slot0 dispatch body of the same family, and does the region around 0x4115d0 form one ret-delimited installer run installing 0x7e2198 into [esi] before returning?

Distinguishing observation: In the ret-delimited run bounded by ret at 0x4115c2 and ret at 0x4115ed, there are 13 alignment nop rows 0x4115c3-0x4115cf followed by instructions starting at 0x4115d0. Row 0x4115d9 has bytes c70698217e00 and writes 0x7e2198 into dword ptr [esi]. The run ends at 0x4115ed with bytes c20400 (ret 4). Its ret pair (0x4115c2, 0x4115ed) is disjoint from 0x4115a0 (0x411592, 0x4115bd) and 0x411650 (0x41164d, 0x411675), and the PE first slot of 0x7e2198 is 0x4115d0. Therefore 0x4115d0 is a third distinct ret-delimited slot0 installer body of the same successor family.

Exact body rows and ret boundaries:
- 0x4115d0 body: preceding ret row 4115c2 bytes c3 ret; following ret row 4115ed bytes c20400 ret 4; body rows 4115c3-4115ed inclusive, 25 TSV rows. Known write row 4115d9 c70698217e00 mov dword ptr [esi], 0x7e2198. Ends ret 4 yes.
- 0x4115a0 body: preceding ret row 411592 bytes c3 ret; following ret row 4115bd bytes c20400 ret 4; body rows 411593-4115bd inclusive, 25 TSV rows. Known write row 4115a9 c70698217e00 mov dword ptr [esi], 0x7e2198.
- 0x411650 body: preceding ret row 41164d bytes c3 ret; following ret row 411675 bytes c20400 ret 4; body rows 41164e-411675 inclusive, 16 TSV rows. Known write row 41165f c70698217e00 mov dword ptr [esi], 0x7e2198.

Instruction rows 0x411500 through 0x4116a0 inclusive: 252 TSV rows emitted with address, bytes, mnemonic, operands and markers. Every ret row, every mov into dword ptr [esi] and the three known write rows are marked in result.txt.

Operand reference counts (exact substring in operand text, whole TSV):
- 0x4115d0: total 0; grouped by mnemonic: NONE count 0; direct call/jmp references: none.
- 0x4115a0: total 0; grouped by mnemonic: NONE count 0; direct call/jmp references: none.
- 0x411650: total 0; grouped by mnemonic: NONE count 0; direct call/jmp references: none.

PE anchors (ImageBase 0x400000), 16 bytes each:
- VA 0x4115d0 file offset 0x115d0 bytes 8a442404568bf1a801c70698217e0074
- VA 0x4115d1 file offset 0x115d1 bytes 442404568bf1a801c70698217e007409
- VA 0x4115a0 file offset 0x115a0 bytes 8a442404568bf1a801c70698217e0074
- VA 0x4115a1 file offset 0x115a1 bytes 442404568bf1a801c70698217e007409
- VA 0x411650 file offset 0x11650 bytes 568bf18d4e14e8f59702008a442408c7
- VA 0x411651 file offset 0x11651 bytes 8bf18d4e14e8f59702008a442408c706
- VA 0x7e2198 file offset 0x3e2198 bytes d015410050914c0050914c0050914c00
- VA 0x7e2199 file offset 0x3e2199 bytes 15410050914c0050914c0050914c0050
- VA 0x7e5b88 file offset 0x3e5b88 bytes c09c490050914c0050914c0050914c00
- VA 0x7e5b89 file offset 0x3e5b89 bytes 09c490050914c0050914c0050914c005091

First eight dwords of 0x7e2198 (file offset 0x3e2198):
- 0x7e2198 value 0x4115d0 bytes d0154100
- 0x7e219c value 0x50914c00 bytes 00914c00
- 0x7e21a0 value 0x50914c00 bytes 00914c00
- 0x7e21a4 value 0x50914c00 bytes 00914c00
- 0x7e21a8 value 0x50914c00 bytes 00914c00
- 0x7e21ac value 0x50914c00 bytes 00914c00
- 0x7e21b0 value 0x50914c00 bytes 00914c00
- 0x7e21b4 value 0x50914c00 bytes 00914c00

Controls:
- Positive rows 0x4115a9, 0x4115d9, 0x41165f all contain bytes c70698217e00 and write 0x7e2198 into dword ptr [esi]: all match yes.
- Positive PE first slot of 0x7e2198 equals 0x4115d0: match yes.
- Negative aligned bytes versus address+1 bytes differ for 0x4115d0, 0x4115a0, 0x411650 and 0x7e2198: all yes.
- Negative first slots differ: 0x7e2198 = 0x4115d0, 0x7e5b88 = 0x499cc0: yes.

Hashes:
- TSV sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, rows 1392706, expected match yes.
- PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected match yes.
- result.txt body sha256 56fe068d5b5a5b4f70e69cfefea6cd050a28670cc047f932ea44fee22462d45c, scope all text above the RESULT_TEXT_SHA256 line.
- result.txt whole-file sha256 c3ccd8526c2a30e3604fcca14d4cd727e21eab47c0e9e7e89191221a04dffcce, 16970 bytes.
- evidence.py sha256 bf89bb0f7fb5e6da687183ce6f9ca7e8445caccf7048f14d9cafb5debf845085, 12970 bytes.

Turn count: requested 80; actual main-session tool turns used 9 (including budget/card read, corpus schema probe, script write, evidence run, body inspection, three logic edits, regeneration verification and summary write).

Scope: static evidence only. No gamemd.exe launch, no whole-.text detail disassembly. No claim about runtime call landing points, object identity or allocation results.
