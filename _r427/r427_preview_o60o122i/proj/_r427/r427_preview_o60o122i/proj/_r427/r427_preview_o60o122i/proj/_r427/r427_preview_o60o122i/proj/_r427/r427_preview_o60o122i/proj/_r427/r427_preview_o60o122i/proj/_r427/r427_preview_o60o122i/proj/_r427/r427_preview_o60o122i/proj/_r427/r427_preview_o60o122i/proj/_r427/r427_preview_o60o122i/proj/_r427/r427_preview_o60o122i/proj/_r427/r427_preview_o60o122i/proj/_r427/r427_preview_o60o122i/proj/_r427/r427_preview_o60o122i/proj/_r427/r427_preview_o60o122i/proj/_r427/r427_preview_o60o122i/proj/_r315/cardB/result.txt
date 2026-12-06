R315 CARD B STATIC EVIDENCE: enclosing function of 0x7d4a7b
VERDICT: H1

=== CORPUS INTEGRITY ===
/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv	3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e	expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e	MATCH
/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe	73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476	expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476	MATCH
/home/t628/projects/ra2-campaign-forge/out/reverse/symbols.json	4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688	expected=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688	MATCH
physical TSV rows (wc-style line count): 1392706

=== PUBLISHED PREDICATES APPLIED ===
strict body: decoded rows from function start through its first ret inclusive
direct call xref to X: mnemonic exactly call and operand exactly 0xX
enclosing function start: nearest earlier ret row + 1, else section start 0x401000
exact-token hit: operands contain the exact hex token, not a substring

=== PE ANCHORS (bounded pefile reads) ===
0x7d4a0e	rva=0x3d4a0e	section=.text	delta=0x3d3a0e	file_offset=0x3d4a0e	bytes=0400558bec83ec0c8b45088365fc0048
0x7d4a6e	rva=0x3d4a6e	section=.text	delta=0x3d3a6e	file_offset=0x3d4a6e	bytes=e898c9ffff8bf0ff7650ff7508e81201
0x7d4a75	rva=0x3d4a75	section=.text	delta=0x3d3a75	file_offset=0x3d4a75	bytes=ff7650ff7508e8120100008bf85983c7
0x7d4a7b	rva=0x3d4a7b	section=.text	delta=0x3d3a7b	file_offset=0x3d4a7b	bytes=e8120100008bf85983c708598b1feb1d
0x7d482c	rva=0x3d482c	section=.text	delta=0x3d382c	file_offset=0x3d482c	bytes=558bec53568b750c5783fe040f842401
0x7d4974	rva=0x3d4974	section=.text	delta=0x3d3974	file_offset=0x3d4974	bytes=c38b3de082b7008935e082b700eb1f8b
0x7d140b	rva=0x3d140b	section=.text	delta=0x3d040b	file_offset=0x3d140b	bytes=5657ff1500127e00ff35a8c787008bf8
0x87cb20	rva=0x47cb20	section=.data	delta=0x6ab20	file_offset=0x47cb20	bytes=050000c00b000000000000001d0000c0

=== COMPLETE STRICT BODY OF 0x7d4a0e THROUGH FIRST RET ===
derived start: 0x7d4a0e (preceded by ret 4 at 0x7d4a0d); first decoded row: 0x7d4a10
first ret of body: 0x7d4b91
body row count (decoded rows from 0x7d4a10 through first ret inclusive): 138
last address in body window: 0x7d4b91
--- rows (address bytes mnemonic operands) ---
007d4a10	55	push	ebp
007d4a11	8bec	mov	ebp, esp
007d4a13	83ec0c	sub	esp, 0xc
007d4a16	8b4508	mov	eax, dword ptr [ebp + 8]
007d4a19	8365fc00	and	dword ptr [ebp - 4], 0
007d4a1d	48	dec	eax
007d4a1e	53	push	ebx
007d4a1f	56	push	esi
007d4a20	48	dec	eax
007d4a21	57	push	edi
007d4a22	7467	je	0x7d4a8b
007d4a24	48	dec	eax
007d4a25	48	dec	eax
007d4a26	7446	je	0x7d4a6e
007d4a28	83e804	sub	eax, 4
007d4a2b	7441	je	0x7d4a6e
007d4a2d	83e803	sub	eax, 3
007d4a30	743c	je	0x7d4a6e
007d4a32	83e804	sub	eax, 4
007d4a35	742a	je	0x7d4a61
007d4a37	83e806	sub	eax, 6
007d4a3a	7418	je	0x7d4a54
007d4a3c	48	dec	eax
007d4a3d	7408	je	0x7d4a47
007d4a3f	83c8ff	or	eax, 0xffffffff
007d4a42	e946010000	jmp	0x7d4b8d
007d4a47	8b1de482b700	mov	ebx, dword ptr [0xb782e4]
007d4a4d	bfe482b700	mov	edi, 0xb782e4
007d4a52	eb42	jmp	0x7d4a96
007d4a54	8b1de082b700	mov	ebx, dword ptr [0xb782e0]
007d4a5a	bfe082b700	mov	edi, 0xb782e0
007d4a5f	eb35	jmp	0x7d4a96
007d4a61	8b1de882b700	mov	ebx, dword ptr [0xb782e8]
007d4a67	bfe882b700	mov	edi, 0xb782e8
007d4a6c	eb28	jmp	0x7d4a96
007d4a6e	e898c9ffff	call	0x7d140b
007d4a73	8bf0	mov	esi, eax
007d4a75	ff7650	push	dword ptr [esi + 0x50]
007d4a78	ff7508	push	dword ptr [ebp + 8]
007d4a7b	e812010000	call	0x7d4b92
007d4a80	8bf8	mov	edi, eax
007d4a82	59	pop	ecx
007d4a83	83c708	add	edi, 8
007d4a86	59	pop	ecx
007d4a87	8b1f	mov	ebx, dword ptr [edi]
007d4a89	eb1d	jmp	0x7d4aa8
007d4a8b	8b1ddc82b700	mov	ebx, dword ptr [0xb782dc]
007d4a91	bfdc82b700	mov	edi, 0xb782dc
007d4a96	6a01	push	1
007d4a98	c745fc01000000	mov	dword ptr [ebp - 4], 1
007d4a9f	e8518fffff	call	0x7cd9f5
007d4aa4	8b7508	mov	esi, dword ptr [ebp + 8]
007d4aa7	59	pop	ecx
007d4aa8	83fb01	cmp	ebx, 1
007d4aab	7516	jne	0x7d4ac3
007d4aad	837dfc00	cmp	dword ptr [ebp - 4], 0
007d4ab1	0f84d4000000	je	0x7d4b8b
007d4ab7	53	push	ebx
007d4ab8	e8998fffff	call	0x7cda56
007d4abd	59	pop	ecx
007d4abe	e9c8000000	jmp	0x7d4b8b
007d4ac3	33c9	xor	ecx, ecx
007d4ac5	3bd9	cmp	ebx, ecx
007d4ac7	7514	jne	0x7d4add
007d4ac9	394dfc	cmp	dword ptr [ebp - 4], ecx
007d4acc	7408	je	0x7d4ad6
007d4ace	6a01	push	1
007d4ad0	e8818fffff	call	0x7cda56
007d4ad5	59	pop	ecx
007d4ad6	6a03	push	3
007d4ad8	e81073ffff	call	0x7cbded
007d4add	8b4508	mov	eax, dword ptr [ebp + 8]
007d4ae0	83f808	cmp	eax, 8
007d4ae3	740a	je	0x7d4aef
007d4ae5	83f80b	cmp	eax, 0xb
007d4ae8	7405	je	0x7d4aef
007d4aea	83f804	cmp	eax, 4
007d4aed	751b	jne	0x7d4b0a
007d4aef	8b5654	mov	edx, dword ptr [esi + 0x54]
007d4af2	83f808	cmp	eax, 8
007d4af5	8955f8	mov	dword ptr [ebp - 8], edx
007d4af8	894e54	mov	dword ptr [esi + 0x54], ecx
007d4afb	7549	jne	0x7d4b46
007d4afd	8b5658	mov	edx, dword ptr [esi + 0x58]
007d4b00	c746588c000000	mov	dword ptr [esi + 0x58], 0x8c
007d4b07	8955f4	mov	dword ptr [ebp - 0xc], edx
007d4b0a	83f808	cmp	eax, 8
007d4b0d	7537	jne	0x7d4b46
007d4b0f	8b0d98cb8700	mov	ecx, dword ptr [0x87cb98]
007d4b15	a19ccb8700	mov	eax, dword ptr [0x87cb9c]
007d4b1a	03c1	add	eax, ecx
007d4b1c	3bc8	cmp	ecx, eax
007d4b1e	7d28	jge	0x7d4b48
007d4b20	8d0449	lea	eax, [ecx + ecx*2]
007d4b23	c1e002	shl	eax, 2
007d4b26	8b5650	mov	edx, dword ptr [esi + 0x50]
007d4b29	83c00c	add	eax, 0xc
007d4b2c	836402fc00	and	dword ptr [edx + eax - 4], 0
007d4b31	8b1598cb8700	mov	edx, dword ptr [0x87cb98]
007d4b37	8b3d9ccb8700	mov	edi, dword ptr [0x87cb9c]
007d4b3d	41	inc	ecx
007d4b3e	03fa	add	edi, edx
007d4b40	3bcf	cmp	ecx, edi
007d4b42	7ce2	jl	0x7d4b26
007d4b44	eb02	jmp	0x7d4b48
007d4b46	890f	mov	dword ptr [edi], ecx
007d4b48	837dfc00	cmp	dword ptr [ebp - 4], 0
007d4b4c	7408	je	0x7d4b56
007d4b4e	6a01	push	1
007d4b50	e8018fffff	call	0x7cda56
007d4b55	59	pop	ecx
007d4b56	837d0808	cmp	dword ptr [ebp + 8], 8
007d4b5a	750b	jne	0x7d4b67
007d4b5c	ff7658	push	dword ptr [esi + 0x58]
007d4b5f	6a08	push	8
007d4b61	ffd3	call	ebx
007d4b63	59	pop	ecx
007d4b64	59	pop	ecx
007d4b65	eb12	jmp	0x7d4b79
007d4b67	ff7508	push	dword ptr [ebp + 8]
007d4b6a	ffd3	call	ebx
007d4b6c	837d080b	cmp	dword ptr [ebp + 8], 0xb
007d4b70	59	pop	ecx
007d4b71	7406	je	0x7d4b79
007d4b73	837d0804	cmp	dword ptr [ebp + 8], 4
007d4b77	7512	jne	0x7d4b8b
007d4b79	8b45f8	mov	eax, dword ptr [ebp - 8]
007d4b7c	837d0808	cmp	dword ptr [ebp + 8], 8
007d4b80	894654	mov	dword ptr [esi + 0x54], eax
007d4b83	7506	jne	0x7d4b8b
007d4b85	8b45f4	mov	eax, dword ptr [ebp - 0xc]
007d4b88	894658	mov	dword ptr [esi + 0x58], eax
007d4b8b	33c0	xor	eax, eax
007d4b8d	5f	pop	edi
007d4b8e	5e	pop	esi
007d4b8f	5b	pop	ebx
007d4b90	c9	leave	
007d4b91	c3	ret	

=== ROWS IN BODY CALLING 0x7d140b ===
007d4a6e	e898c9ffff	call	0x7d140b

=== ROWS IN BODY READING OR WRITING [esi+0x50] ===
007d4a75	ff7650	push	dword ptr [esi + 0x50]
007d4b26	8b5650	mov	edx, dword ptr [esi + 0x50]

=== ROWS IN BODY DERIVING esi FROM RETURN VALUE eax ===
007d4a73	8bf0	mov	esi, eax

=== COMPLETE ARGUMENT-SETUP WINDOW 0x7d4a60..0x7d4a85 ===
row count: 11
007d4a61	8b1de882b700	mov	ebx, dword ptr [0xb782e8]
007d4a67	bfe882b700	mov	edi, 0xb782e8
007d4a6c	eb28	jmp	0x7d4a96
007d4a6e	e898c9ffff	call	0x7d140b
007d4a73	8bf0	mov	esi, eax
007d4a75	ff7650	push	dword ptr [esi + 0x50]
007d4a78	ff7508	push	dword ptr [ebp + 8]
007d4a7b	e812010000	call	0x7d4b92
007d4a80	8bf8	mov	edi, eax
007d4a82	59	pop	ecx
007d4a83	83c708	add	edi, 8

=== ALL DIRECT CALL XREFS TO 0x7d4a0e IN WHOLE TSV ===
count: 0
NONE

=== ALL EXACT-TOKEN ROWS FOR 0x7d4a0e IN WHOLE TSV ===
count: 0
NONE

=== COMPARISON WITH 0x7d482c ===
strict-body first ret: 0x7d4974
strict-body row count: 105
contains call to 0x7d140b: YES (1 row(s))
  007d4881	e885cbffff	call	0x7d140b
contains row with address 0x7d4a7b: NO (0 row(s))
contains call to 0x7d4b92: YES (1 row(s))
  007d48bd	e8d0020000	call	0x7d4b92
rows reading/writing [esi+0x50] in 0x7d482c body: 4
  007d488d	397e50	cmp	dword ptr [esi + 0x50], edi
  007d48a0	894650	mov	dword ptr [esi + 0x50], eax
  007d48b9	ff7650	push	dword ptr [esi + 0x50]
  007d48e4	8b5650	mov	edx, dword ptr [esi + 0x50]
are 0x7d4a0e and 0x7d482c separate strict bodies under the predicate: YES
body boundary: 0x7d482c first ret 0x7d4974; 0x7d4a0e first decoded row 0x7d4a10

=== CONTROLS ===
POS-B1: PASS - 007d4a6e	e898c9ffff	call	0x7d140b
POS-B2: PASS - push=007d4a75	ff7650	push	dword ptr [esi + 0x50] ; call=007d4a7b	e812010000	call	0x7d4b92
NEG-B1: PASS - fake start 0x7d4a0f exact-token call xrefs=0; fake exact-token rows=0
NEG-B2: PASS - 0x7d482c body (end 0x7d4974) rows at 0x7d4a7b=0

=== WHAT THIS EVIDENCE DOES NOT ESTABLISH ===
- No runtime values: the actual pointer stored in [esi+0x50], the identity of the table,
  and whether the pushed table was allocated or mutated at runtime are not established.
- No dynamic call trace: that control actually reaches 0x7d4a6e or that the call at
  0x7d4a7b executes with this object is not established; only static decode is reported.
- No semantic proof that the accessor 0x7d140b returns a TLS object beyond the decoded
  call and the subsequent mov esi,eax; symbol names are not inferred from this evidence.
- No xref to 0x7d4a0e was found by the published predicate; how this function is entered
  (direct call, indirect call, or jump table) is not established by exact-token scanning.
- The copied-on-write characterization is a static interpretation; whether it is the
  intended design or a patch artifact is not established by bytes alone.

VERDICT: H1
