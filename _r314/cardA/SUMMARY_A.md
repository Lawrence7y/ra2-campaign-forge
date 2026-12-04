=== R314 CARD A: STATIC IAT SLOT RESOLUTION EVIDENCE ===
Mode: static only. No game launch, no Win32/DirectDraw, no runtime values.

[INTEGRITY]
insn.tsv sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e MATCH
gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 MATCH
symbols.json sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 expected=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 MATCH
TSV physical rows: 1392706
TSV CR bytes: 0
PE ImageBase: 0x400000
PE import descriptors: 16
Dll names: xyr.dll, KERNEL32.dll, USER32.dll, GDI32.dll, ADVAPI32.dll, SHELL32.dll, ole32.dll, OLEAUT32.dll, WINMM.dll, WSOCK32.dll, DDRAW.dll, DSOUND.dll, VERSION.dll, COMCTL32.dll, IMM32.dll, binkw32.dll
IAT slots enumerated: 372

[PE_ANCHORS] VA | section | RVA | file_offset | raw_avail | 8_bytes | TSV_bytes | match
0x410d38 | .text | 0x10d38 | 68920 | 3998408 | 895f0cc70704217e | 895f0c | MATCH
0x410d58 | .text | 0x10d58 | 68952 | 3998376 | c98b562c8b462889 | NO_TSV_ROW | NO_TSV_ROW
0x410d7c | .text | 0x10d7c | 68988 | 3998340 | 50148b4e1433d233 | NO_TSV_ROW | NO_TSV_ROW
0x410d8c | .text | 0x10d8c | 69004 | 3998324 | 8b4e2c8946180faf | 8b4e2c | MATCH
0x410d9a | .text | 0x10d9a | 69018 | 3998310 | 4624008000008d14 | NO_TSV_ROW | NO_TSV_ROW
0x410dae | .text | 0x10dae | 69038 | 3998290 | 8bc65f5e5bc21000 | 8bc6 | MATCH
0x410dba | .text | 0x10dba | 69050 | 3998278 | 9090909090908b44 | 90 | MATCH
0x410dc0 | .text | 0x10dc0 | 69056 | 3998272 | 8b44240853558b6c | 8b442408 | MATCH
0x7d140b | .text | 0x3d140b | 4002827 | 64501 | 5657ff1500127e00 | 56 | MATCH
0x7d141b | .text | 0x3d141b | 4002843 | 64485 | ff15b8127e008bf0 | ff15b8127e00 | MATCH
0x7d143f | .text | 0x3d143f | 4002879 | 64449 | ff15ac127e0085c0 | ff15ac127e00 | MATCH
0x7d1467 | .text | 0x3d1467 | 4002919 | 64409 | ff15b4127e008bc6 | ff15b4127e00 | MATCH
0x7dcec2 | .text | 0x3dcec2 | 4050626 | 16702 | ff25ac127e00ff25 | ff25ac127e00 | MATCH
0x7dceda | .text | 0x3dceda | 4050650 | 16678 | ff25b8127e00ff25 | ff25b8127e00 | MATCH
0x7e12ac | .rdata | 0x3e12ac | 4068012 | 200020 | 580d4100380d4100 | NO_TSV_ROW | NO_TSV_ROW
0x7e12b8 | .rdata | 0x3e12b8 | 4068024 | 200008 | 8c0d41009a0d4100 | NO_TSV_ROW | NO_TSV_ROW
Additional named anchors 0x7e12ac/0x7e12b8 are included above.

[STRICT_BODY_0x7d140B] start=0x7d140b through first ret inclusive
Nearest earlier ret before body start: 7d140a	c3	ret	
Body row count: 38
7d140b	56	push	esi
7d140c	57	push	edi
7d140d	ff1500127e00	call	dword ptr [0x7e1200]   <== INDIRECT CALL SLOT
7d1413	ff35a8c78700	push	dword ptr [0x87c7a8]
7d1419	8bf8	mov	edi, eax
7d141b	ff15b8127e00	call	dword ptr [0x7e12b8]   <== INDIRECT CALL SLOT
7d1421	8bf0	mov	esi, eax
7d1423	85f6	test	esi, esi
7d1425	753f	jne	0x7d1466
7d1427	6a74	push	0x74
7d1429	6a01	push	1
7d142b	e8441f0000	call	0x7d3374
7d1430	8bf0	mov	esi, eax
7d1432	59	pop	ecx
7d1433	85f6	test	esi, esi
7d1435	59	pop	ecx
7d1436	7426	je	0x7d145e
7d1438	56	push	esi
7d1439	ff35a8c78700	push	dword ptr [0x87c7a8]
7d143f	ff15ac127e00	call	dword ptr [0x7e12ac]   <== INDIRECT CALL SLOT
7d1445	85c0	test	eax, eax
7d1447	7415	je	0x7d145e
7d1449	56	push	esi
7d144a	e8a9ffffff	call	0x7d13f8
7d144f	59	pop	ecx
7d1450	ff15d0117e00	call	dword ptr [0x7e11d0]   <== INDIRECT CALL SLOT
7d1456	834e04ff	or	dword ptr [esi + 4], 0xffffffff
7d145a	8906	mov	dword ptr [esi], eax
7d145c	eb08	jmp	0x7d1466
7d145e	6a10	push	0x10
7d1460	e8b2c4ffff	call	0x7cd917
7d1465	59	pop	ecx
7d1466	57	push	edi
7d1467	ff15b4127e00	call	dword ptr [0x7e12b4]   <== INDIRECT CALL SLOT
7d146d	8bc6	mov	eax, esi
7d146f	5f	pop	edi
7d1470	5e	pop	esi
7d1471	c3	ret	   <== FIRST RET (body end)
Indirect call rows in body:
  0x7d140d operand=dword ptr [0x7e1200]
  0x7d141b operand=dword ptr [0x7e12b8]
  0x7d143f operand=dword ptr [0x7e12ac]
  0x7d1450 operand=dword ptr [0x7e11d0]
  0x7d1467 operand=dword ptr [0x7e12b4]

[INDIRECT_JMP_ROWS_AND_ENCLOSING_FUNCTION_STARTS]
0x7dcec2 row: 7dcec2	ff25ac127e00	jmp	dword ptr [0x7e12ac]
0x7dcec2 nearest earlier ret row: 7dce60	c3	ret	
0x7dcec2 enclosing function start (nearest earlier ret + one row): 7dce61	cc	int3	
0x7dcec2 numeric ret_addr+1: 0x7dce61
0x7dceda row: 7dceda	ff25b8127e00	jmp	dword ptr [0x7e12b8]
0x7dceda nearest earlier ret row: 7dce60	c3	ret	
0x7dceda enclosing function start (nearest earlier ret + one row): 7dce61	cc	int3	
0x7dceda numeric ret_addr+1: 0x7dce61

[EXACT_TOKEN_HITS] operands field contains exact hex token, not substring
token 0x410d38 count=0
token 0x410d58 count=0
token 0x410d7c count=0
token 0x410d8c count=0
token 0x410d9a count=0
token 0x410dae count=0
token 0x410dc0 count=0
token 0x7e12ac count=4
  7d13b4	ff15ac127e00	call	dword ptr [0x7e12ac]
  7d143f	ff15ac127e00	call	dword ptr [0x7e12ac]
  7d150a	ff15ac127e00	call	dword ptr [0x7e12ac]
  7dcec2	ff25ac127e00	jmp	dword ptr [0x7e12ac]
token 0x7e12b8 count=3
  7d141b	ff15b8127e00	call	dword ptr [0x7e12b8]
  7d148a	ff15b8127e00	call	dword ptr [0x7e12b8]
  7dceda	ff25b8127e00	jmp	dword ptr [0x7e12b8]

[RDATA_8BYTE_PE_CONTENT]
0x410d38 section=.text rva=0x10d38 file_offset=68920 bytes8=895f0cc70704217e
0x410d58 section=.text rva=0x10d58 file_offset=68952 bytes8=c98b562c8b462889
0x410d7c section=.text rva=0x10d7c file_offset=68988 bytes8=50148b4e1433d233
0x410d8c section=.text rva=0x10d8c file_offset=69004 bytes8=8b4e2c8946180faf
0x410d9a section=.text rva=0x10d9a file_offset=69018 bytes8=4624008000008d14
0x410dae section=.text rva=0x10dae file_offset=69038 bytes8=8bc65f5e5bc21000
0x410dc0 section=.text rva=0x10dc0 file_offset=69056 bytes8=8b44240853558b6c
0x410dba section=.text rva=0x10dba file_offset=69050 bytes8=9090909090908b44

[INDIRECT_SLOT_POINTERS]
dword at 0x7e12ac = 0x410d58 (8 bytes 580d4100380d4100)
dword at 0x7e12b8 = 0x410d8c (8 bytes 8c0d41009a0d4100)

[STRICT_IMPORT_RESOLUTION_TABLE]
dword | in_IAT | dll | symbol | hint | ordinal | IAT_slot_rva | lookup_rva | lookup_val | bytes8_at_dword
0x410d38 | NO | - | - | - | - | - | - | - | 895f0cc70704217e
0x410d58 | NO | - | - | - | - | - | - | - | c98b562c8b462889
0x410d7c | NO | - | - | - | - | - | - | - | 50148b4e1433d233
0x410d8c | NO | - | - | - | - | - | - | - | 8b4e2c8946180faf
0x410d9a | NO | - | - | - | - | - | - | - | 4624008000008d14
0x410dae | NO | - | - | - | - | - | - | - | 8bc65f5e5bc21000
0x410dc0 | NO | - | - | - | - | - | - | - | 8b44240853558b6c
0x410dba | NO | - | - | - | - | - | - | - | 9090909090908b44 (extra anchor)
Duplicate in R312 list: 0x410d8c appears twice (8 published values, 7 distinct).
Note: each listed dword lies in section .text (code), not in an IAT slot range
(recorded as in_IAT=NO). Their 8-byte PE content decodes as ordinary x86
instructions, e.g. 0x410d38 = 89 5f 0c (mov [edi+0xc],ebx), not API pointers.

[IMPORT_BY_NAME_BYTE_EVIDENCE]
Recorded for every IAT slot whose dword is one of the seven published values.
0x7e12ac -> slot_rva=0x3e12ac dll=KERNEL32.dll symbol=TlsSetValue hint=17892 hint_and_name_bytes=a502546c7353657456616c756500 name_bytes=546c7353657456616c7565
0x7e12b8 -> slot_rva=0x3e12b8 dll=KERNEL32.dll symbol=TlsGetValue hint=17938 hint_and_name_bytes=a402546c7347657456616c756500 name_bytes=546c7347657456616c7565
TlsGetValue import-by-name (hint + ASCII) bytes searched in PE:
  dll=KERNEL32.dll lookup_rva_va=0xb94612 bytes=a402546c7347657456616c756500 name=TlsGetValue

[SLOT_CONTENT_TRACE] IAT slot -> held VA -> classification
0x7e11d0: no 8 bytes
0x7e1200: no 8 bytes
0x7e12ac -> 0x410d58 | import=KERNEL32.dll!TlsSetValue | held_section=.text | held_is_IAT=no
0x7e12b4: no 8 bytes
0x7e12b8 -> 0x410d8c | import=KERNEL32.dll!TlsGetValue | held_section=.text | held_is_IAT=no

[CONTROLS]
POS-A1: PASS
  call row at 0x7d141b: 7d141b	ff15b8127e00	call	dword ptr [0x7e12b8]
  operand condition dword ptr [0x7e12b8]: yes
  [0x7e12b8] import record: dll=KERNEL32.dll symbol=TlsGetValue hint=17938 bytes_at_name=7947794
  [0x7e12b8] stored dword=0x410d8c; equals 0x410dae: no
POS-A2: FAIL
  KERNEL32 present: yes
  slot 0x410dae record: NONE
NEG-A1: PASS
  direct call/jmp rows with operand exactly 0x7d1472: 0
NEG-A2: PASS
  eight published dwords: 0x410d38, 0x410d58, 0x410d7c, 0x410d8c, 0x410d8c, 0x410d9a, 0x410dae, 0x410dc0
  forbidden code targets: 0x7d1472, 0x7dcec2, 0x7dceda
  any published dword equal to a code target: no

[VERDICT] H2
all seven distinct dwords resolve to imported API names: no
0x410dae resolves to TlsGetValue for the 0x7d141b slot: no
  slot 0x7e12b8 is a KERNEL32.dll!TlsGetValue IAT entry: yes
  dword stored at slot 0x7e12b8: 0x410d8c (equals 0x410dae: no)
no published dword is a static code target: yes

[WHAT THE EVIDENCE DOES NOT ESTABLISH]
- No runtime binding, loader fixup, or resolved runtime address is observed.
- No claim is made about whether these IAT slots are executed at runtime.
- No code at 0x7d1472 is asserted to exist or to be a callable function.
- No claim is made about tables outside the named bodies and anchors.
- The operand of the indirect call at 0x7d141b is the slot 0x7e12b8. That slot
  is a real KERNEL32.dll!TlsGetValue IAT entry, but its stored dword is
  0x410d8c, which lies in .text code, not an IAT slot. The card-proposed
  pairing of 0x410dae with the 0x7d141b slot is therefore not supported.
- The seven published dwords decode as .text instructions, not pointers to
  imported names; their role (if any) is not established by this evidence.
- Hint values are on-disk lookup hints, not verified runtime ordinals.

