R314 INDEPENDENT AUDIT

Scope: recompute every published numeric claim and all eight controls from the TSV and
gamemd.exe in one script and one invocation. Executor result files were read only as
claim inputs; no executor conclusion was adopted without recomputation.

CORPUS INTEGRITY
insn.tsv sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e MATCH
gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 MATCH
symbols.json sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 expected=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 MATCH
Physical TSV rows: 1392706. CR bytes: 0. ImageBase: 0x400000. Import descriptors: 16. IAT slots: 372.

COUNTS SUMMARY
call_xref:
  xrefs_to_0x7d4b92 = 2  (7d48bd,7d4a7b enclosing=0x7d482c,0x7d4a0e)
  operand_0x7d4b93_call = 0  (fake target direct calls)
  operand_0x7d4b93_any = 0  (fake target any mnemonic)
  direct_call_jmp_0x7d1472 = 0  (NEG-A1 set)
exact_token:
  slot_pointers = 2  (0x7e12ac -> 0x410d58 ; 0x7e12b8 -> 0x410d8c)
  0x410d38 = 0  (operand-field full hex literal match)
  0x410d58 = 0  (operand-field full hex literal match)
  0x410d7c = 0  (operand-field full hex literal match)
  0x410d8c = 0  (operand-field full hex literal match)
  0x410d9a = 0  (operand-field full hex literal match)
  0x410dae = 0  (operand-field full hex literal match)
  0x410dc0 = 0  (operand-field full hex literal match)
  0x7e12ac = 4  (operand-field full hex literal match)
  0x7e12b8 = 3  (operand-field full hex literal match)
  0x87cb20 = 3  (operand-field full hex literal match)
  0x87cba0 = 2  (operand-field full hex literal match)
strict_body:
  A = 38  (start=0x7d140b last_ret=0x7d1471 pre_start_ret=0x7d140a)
  F = 105  (start=0x7d482c last_ret=0x7d4974 pre_start_ret=0x7d482b)
  G = 25  (start=0x7d4b92 last_ret=0x7d4bce pre_start_ret=0x7d4b91)
pe_anchor:
  0x410d38 = 895f0cc70704217e  (source=A section=.text rva=0x10d38 file_offset=68920 raw_avail=3998408 tsv_bytes=895f0c match=MATCH)
  0x410d58 = c98b562c8b462889  (source=A section=.text rva=0x10d58 file_offset=68952 raw_avail=3998376 tsv_bytes=NO_TSV_ROW match=NO_TSV_ROW)
  0x410d7c = 50148b4e1433d233  (source=A section=.text rva=0x10d7c file_offset=68988 raw_avail=3998340 tsv_bytes=NO_TSV_ROW match=NO_TSV_ROW)
  0x410d8c = 8b4e2c8946180faf  (source=A section=.text rva=0x10d8c file_offset=69004 raw_avail=3998324 tsv_bytes=8b4e2c match=MATCH)
  0x410d9a = 4624008000008d14  (source=A section=.text rva=0x10d9a file_offset=69018 raw_avail=3998310 tsv_bytes=NO_TSV_ROW match=NO_TSV_ROW)
  0x410dae = 8bc65f5e5bc21000  (source=A section=.text rva=0x10dae file_offset=69038 raw_avail=3998290 tsv_bytes=8bc6 match=MATCH)
  0x410dba = 9090909090908b44  (source=A section=.text rva=0x10dba file_offset=69050 raw_avail=3998278 tsv_bytes=90 match=MATCH)
  0x410dc0 = 8b44240853558b6c  (source=A section=.text rva=0x10dc0 file_offset=69056 raw_avail=3998272 tsv_bytes=8b442408 match=MATCH)
  0x7d140b = 5657ff1500127e00  (source=A section=.text rva=0x3d140b file_offset=4002827 raw_avail=64501 tsv_bytes=56 match=MATCH)
  0x7d141b = ff15b8127e008bf0  (source=A section=.text rva=0x3d141b file_offset=4002843 raw_avail=64485 tsv_bytes=ff15b8127e00 match=MATCH)
  0x7d143f = ff15ac127e0085c0  (source=A section=.text rva=0x3d143f file_offset=4002879 raw_avail=64449 tsv_bytes=ff15ac127e00 match=MATCH)
  0x7d1467 = ff15b4127e008bc6  (source=A section=.text rva=0x3d1467 file_offset=4002919 raw_avail=64409 tsv_bytes=ff15b4127e00 match=MATCH)
  0x7d4888 = bf20cb8700397e50  (source=B section=.text rva=0x3d4888 file_offset=4016264 raw_avail=51064 tsv_bytes=bf20cb8700 match=MATCH)
  0x7d48a0 = 8946500f84b90000  (source=B section=.text rva=0x3d48a0 file_offset=4016288 raw_avail=51040 tsv_bytes=894650 match=MATCH)
  0x7d48af = 5750e86ac1ffff83  (source=B section=.text rva=0x3d48af file_offset=4016303 raw_avail=51025 tsv_bytes=57 match=MATCH)
  0x7d48b1 = e86ac1ffff83c40c  (source=B section=.text rva=0x3d48b1 file_offset=4016305 raw_avail=51023 tsv_bytes=e86ac1ffff match=MATCH)
  0x7d48bd = e8d00200005985c0  (source=B section=.text rva=0x3d48bd file_offset=4016317 raw_avail=51011 tsv_bytes=e8d0020000 match=MATCH)
  0x7d4a7b = e8120100008bf859  (source=B section=.text rva=0x3d4a7b file_offset=4016763 raw_avail=50565 tsv_bytes=e812010000 match=MATCH)
  0x7d4b92 = 8b5424088b0da4cb  (source=B section=.text rva=0x3d4b92 file_offset=4017042 raw_avail=50286 tsv_bytes=8b542408 match=MATCH)
  0x7dcec2 = ff25ac127e00ff25  (source=A section=.text rva=0x3dcec2 file_offset=4050626 raw_avail=16702 tsv_bytes=ff25ac127e00 match=MATCH)
  0x7dceda = ff25b8127e00ff25  (source=A section=.text rva=0x3dceda file_offset=4050650 raw_avail=16678 tsv_bytes=ff25b8127e00 match=MATCH)
  0x7e12ac = 580d4100380d4100  (source=A section=.rdata rva=0x3e12ac file_offset=4068012 raw_avail=200020 tsv_bytes=NO_TSV_ROW match=NO_TSV_ROW)
  0x7e12b8 = 8c0d41009a0d4100  (source=A section=.rdata rva=0x3e12b8 file_offset=4068024 raw_avail=200008 tsv_bytes=NO_TSV_ROW match=NO_TSV_ROW)

CONTROLS
POS-A1: PASS | row=7d141b	ff15b8127e00	call	dword ptr [0x7e12b8] ; slot 0x7e12b8 IAT=dll=KERNEL32.dll symbol=TlsGetValue ; stored dword=0x410d8c held_section=.text
POS-A2: FAIL | kernel32_present=True ; IAT record for 0x410dae=NONE ; bytes8=8bc65f5e5bc21000
NEG-A1: PASS | direct call/jmp rows with operand exactly 0x7d1472=0
NEG-A2: PASS | published dwords=0x410d38,0x410d58,0x410d7c,0x410d8c,0x410d8c,0x410d9a,0x410dae,0x410dc0 ; forbidden=0x7d1472,0x7dcec2,0x7dceda ; overlap=False
POS-B1: PASS | G_PLUS_50_ROWS=0 ; new_table_arg=True ; F rows present=0x7d48a0,0x7d48b9
POS-B2: FAIL | call1 0x7d48bd operand=True in_F=True ; call2 0x7d4a7b operand=True in_F=False ; F=[0x7d482c,0x7d4974]
NEG-B1: PASS | rows with operand exactly 0x7d4b93: call=0 any=0
NEG-B2: PASS | G_exact_token_rows=0 ; G_87cb20_substring_rows=0

CORE VERDICTS
Q1 (card A, IAT slot resolution): H2
  recomputed: seven distinct dwords resolved=False ; POS-A1=True ; POS-A2=False ; NEG-A1=True ; NEG-A2=True
  decisive bytes: slot 0x7e12b8 IAT=TlsGetValue ; stored dword=0x410d8c section=.text (not an IAT slot) ; 0x410dae IAT record=NONE
Q2 (card B, 0x7d4b92 role): H2
  recomputed: POS-B1=True ; POS-B2=False ; NEG-B1=True ; NEG-B2=True
  decisive rows: 0x7d48bd call in F=True ; 0x7d4a7b call in F=False ; F=[0x7d482c,0x7d4974]
Q1 pairing: 0x410dae equals stored dword at 0x7e12b8 (0x410d8c): False ; seven dwords resolve: False

EXECUTOR CLAIM CROSS-CHECK
claims compared=36 agreed=36 refuted=0
No executor numeric claim or control verdict was refuted.

LIMITATIONS
Static evidence only: no runtime binding, loader fixup or runtime address is observed.
Hint values are on-disk lookup hints, not runtime ordinals. No claim is made about
tables outside the named bodies and anchors.

