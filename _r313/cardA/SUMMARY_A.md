R313 CARD A EVIDENCE: identity of memcpy callee 0x7d0a20 in the copy-on-write chain
Role: executor, family hy4. Static only, no game launch.

=== CORPUS AND HASHES ===
Physical decoded row count: 1392706
_r281_lead/insn.tsv sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e MATCH
ra2bench/gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 MATCH
out/reverse/symbols.json sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 expected=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 MATCH

=== PREDICATES USED ===
Strict function body: decoded rows from a function start address through its first ret inclusive.
Direct call xref to X: a row with mnemonic call and operand exactly 0xX.
Copy loop: any rep movsd row plus its preceding shr or sub or and setup rows within the same strict body.
Enclosing function start: nearest earlier ret row plus one, or section start if none exists.

=== STRICT BODY 0x7d0a20 THROUGH FIRST RET ===
First ret at 0x7d0b7e; total rows in strict body: 121
--- full strict body (address, bytes, mnemonic, operands) ---
7d0a20	55	push	ebp
7d0a21	8bec	mov	ebp, esp
7d0a23	57	push	edi
7d0a24	56	push	esi
7d0a25	8b750c	mov	esi, dword ptr [ebp + 0xc]
7d0a28	8b4d10	mov	ecx, dword ptr [ebp + 0x10]
7d0a2b	8b7d08	mov	edi, dword ptr [ebp + 8]
7d0a2e	8bc1	mov	eax, ecx
7d0a30	8bd1	mov	edx, ecx
7d0a32	03c6	add	eax, esi
7d0a34	3bfe	cmp	edi, esi
7d0a36	7608	jbe	0x7d0a40
7d0a38	3bf8	cmp	edi, eax
7d0a3a	0f8278010000	jb	0x7d0bb8
7d0a40	f7c703000000	test	edi, 3
7d0a46	7514	jne	0x7d0a5c
7d0a48	c1e902	shr	ecx, 2
7d0a4b	83e203	and	edx, 3
7d0a4e	83f908	cmp	ecx, 8
7d0a51	7229	jb	0x7d0a7c
7d0a53	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
7d0a55	ff2495680b7d00	jmp	dword ptr [edx*4 + 0x7d0b68]
7d0a5c	8bc7	mov	eax, edi
7d0a5e	ba03000000	mov	edx, 3
7d0a63	83e904	sub	ecx, 4
7d0a66	720c	jb	0x7d0a74
7d0a68	83e003	and	eax, 3
7d0a6b	03c8	add	ecx, eax
7d0a6d	ff2485800a7d00	jmp	dword ptr [eax*4 + 0x7d0a80]
7d0a74	ff248d780b7d00	jmp	dword ptr [ecx*4 + 0x7d0b78]
7d0a7b	90	nop	
7d0a7c	ff248dfc0a7d00	jmp	dword ptr [ecx*4 + 0x7d0afc]
7d0a83	90	nop	
7d0a84	90	nop	
7d0a85	0a7d00	or	bh, byte ptr [ebp]
7d0a88	bc0a7d00e0	mov	esp, 0xe0007d0a
7d0a8d	0a7d00	or	bh, byte ptr [ebp]
7d0a90	23d1	and	edx, ecx
7d0a92	8a06	mov	al, byte ptr [esi]
7d0a94	8807	mov	byte ptr [edi], al
7d0a96	8a4601	mov	al, byte ptr [esi + 1]
7d0a99	884701	mov	byte ptr [edi + 1], al
7d0a9c	8a4602	mov	al, byte ptr [esi + 2]
7d0a9f	c1e902	shr	ecx, 2
7d0aa2	884702	mov	byte ptr [edi + 2], al
7d0aa5	83c603	add	esi, 3
7d0aa8	83c703	add	edi, 3
7d0aab	83f908	cmp	ecx, 8
7d0aae	72cc	jb	0x7d0a7c
7d0ab0	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
7d0ab2	ff2495680b7d00	jmp	dword ptr [edx*4 + 0x7d0b68]
7d0ab9	8d4900	lea	ecx, [ecx]
7d0abc	23d1	and	edx, ecx
7d0abe	8a06	mov	al, byte ptr [esi]
7d0ac0	8807	mov	byte ptr [edi], al
7d0ac2	8a4601	mov	al, byte ptr [esi + 1]
7d0ac5	c1e902	shr	ecx, 2
7d0ac8	884701	mov	byte ptr [edi + 1], al
7d0acb	83c602	add	esi, 2
7d0ace	83c702	add	edi, 2
7d0ad1	83f908	cmp	ecx, 8
7d0ad4	72a6	jb	0x7d0a7c
7d0ad6	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
7d0ad8	ff2495680b7d00	jmp	dword ptr [edx*4 + 0x7d0b68]
7d0adf	90	nop	
7d0ae0	23d1	and	edx, ecx
7d0ae2	8a06	mov	al, byte ptr [esi]
7d0ae4	8807	mov	byte ptr [edi], al
7d0ae6	46	inc	esi
7d0ae7	c1e902	shr	ecx, 2
7d0aea	47	inc	edi
7d0aeb	83f908	cmp	ecx, 8
7d0aee	728c	jb	0x7d0a7c
7d0af0	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
7d0af2	ff2495680b7d00	jmp	dword ptr [edx*4 + 0x7d0b68]
7d0af9	8d4900	lea	ecx, [ecx]
7d0afc	5f	pop	edi
7d0afd	0b7d00	or	edi, dword ptr [ebp]
7d0b00	4c	dec	esp
7d0b01	0b7d00	or	edi, dword ptr [ebp]
7d0b04	44	inc	esp
7d0b05	0b7d00	or	edi, dword ptr [ebp]
7d0b08	3c0b	cmp	al, 0xb
7d0b0a	7d00	jge	0x7d0b0c
7d0b0c	340b	xor	al, 0xb
7d0b0e	7d00	jge	0x7d0b10
7d0b10	2c0b	sub	al, 0xb
7d0b12	7d00	jge	0x7d0b14
7d0b14	240b	and	al, 0xb
7d0b16	7d00	jge	0x7d0b18
7d0b18	1c0b	sbb	al, 0xb
7d0b1a	7d00	jge	0x7d0b1c
7d0b1c	8b448ee4	mov	eax, dword ptr [esi + ecx*4 - 0x1c]
7d0b20	89448fe4	mov	dword ptr [edi + ecx*4 - 0x1c], eax
7d0b24	8b448ee8	mov	eax, dword ptr [esi + ecx*4 - 0x18]
7d0b28	89448fe8	mov	dword ptr [edi + ecx*4 - 0x18], eax
7d0b2c	8b448eec	mov	eax, dword ptr [esi + ecx*4 - 0x14]
7d0b30	89448fec	mov	dword ptr [edi + ecx*4 - 0x14], eax
7d0b34	8b448ef0	mov	eax, dword ptr [esi + ecx*4 - 0x10]
7d0b38	89448ff0	mov	dword ptr [edi + ecx*4 - 0x10], eax
7d0b3c	8b448ef4	mov	eax, dword ptr [esi + ecx*4 - 0xc]
7d0b40	89448ff4	mov	dword ptr [edi + ecx*4 - 0xc], eax
7d0b44	8b448ef8	mov	eax, dword ptr [esi + ecx*4 - 8]
7d0b48	89448ff8	mov	dword ptr [edi + ecx*4 - 8], eax
7d0b4c	8b448efc	mov	eax, dword ptr [esi + ecx*4 - 4]
7d0b50	89448ffc	mov	dword ptr [edi + ecx*4 - 4], eax
7d0b54	8d048d00000000	lea	eax, [ecx*4]
7d0b5b	03f0	add	esi, eax
7d0b5d	03f8	add	edi, eax
7d0b5f	ff2495680b7d00	jmp	dword ptr [edx*4 + 0x7d0b68]
7d0b66	8bff	mov	edi, edi
7d0b68	780b	js	0x7d0b75
7d0b6a	7d00	jge	0x7d0b6c
7d0b6c	800b7d	or	byte ptr [ebx], 0x7d
7d0b6f	008c0b7d00a00b	add	byte ptr [ebx + ecx + 0xba0007d], cl
7d0b76	7d00	jge	0x7d0b78
7d0b78	8b4508	mov	eax, dword ptr [ebp + 8]
7d0b7b	5e	pop	esi
7d0b7c	5f	pop	edi
7d0b7d	c9	leave	
7d0b7e	c3	ret	

=== PROLOGUE 0x7d0a20..0x7d0a55 (focus rows) ===
7d0a20	55	push	ebp
7d0a21	8bec	mov	ebp, esp
7d0a23	57	push	edi
7d0a24	56	push	esi
7d0a25	8b750c	mov	esi, dword ptr [ebp + 0xc]
7d0a28	8b4d10	mov	ecx, dword ptr [ebp + 0x10]
7d0a2b	8b7d08	mov	edi, dword ptr [ebp + 8]
7d0a2e	8bc1	mov	eax, ecx
7d0a30	8bd1	mov	edx, ecx
7d0a32	03c6	add	eax, esi
7d0a34	3bfe	cmp	edi, esi
7d0a36	7608	jbe	0x7d0a40
7d0a38	3bf8	cmp	edi, eax
7d0a3a	0f8278010000	jb	0x7d0bb8
7d0a40	f7c703000000	test	edi, 3
7d0a46	7514	jne	0x7d0a5c
7d0a48	c1e902	shr	ecx, 2
7d0a4b	83e203	and	edx, 3
7d0a4e	83f908	cmp	ecx, 8
7d0a51	7229	jb	0x7d0a7c
7d0a53	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
7d0a55	ff2495680b7d00	jmp	dword ptr [edx*4 + 0x7d0b68]

=== SETUP ROWS (shr/sub/and) IMMEDIATELY BEFORE rep movsd ===
7d0a48	c1e902	shr	ecx, 2
7d0a4b	83e203	and	edx, 3
7d0a63	83e904	sub	ecx, 4
7d0a68	83e003	and	eax, 3
7d0a90	23d1	and	edx, ecx
7d0a9f	c1e902	shr	ecx, 2
7d0abc	23d1	and	edx, ecx
7d0ac5	c1e902	shr	ecx, 2
7d0ae0	23d1	and	edx, ecx
7d0ae7	c1e902	shr	ecx, 2
7d0b10	2c0b	sub	al, 0xb
7d0b14	240b	and	al, 0xb

=== rep movsd ROWS IN STRICT BODY ===
7d0a53	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
7d0ab0	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
7d0ad6	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
7d0af0	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]

=== BYTE-TAIL ROWS 0x7d0a5c..0x7d0b00 (focus rows) ===
7d0a5c	8bc7	mov	eax, edi
7d0a5e	ba03000000	mov	edx, 3
7d0a63	83e904	sub	ecx, 4
7d0a66	720c	jb	0x7d0a74
7d0a68	83e003	and	eax, 3
7d0a6b	03c8	add	ecx, eax
7d0a6d	ff2485800a7d00	jmp	dword ptr [eax*4 + 0x7d0a80]
7d0a74	ff248d780b7d00	jmp	dword ptr [ecx*4 + 0x7d0b78]
7d0a7b	90	nop	
7d0a7c	ff248dfc0a7d00	jmp	dword ptr [ecx*4 + 0x7d0afc]
7d0a83	90	nop	
7d0a84	90	nop	
7d0a85	0a7d00	or	bh, byte ptr [ebp]
7d0a88	bc0a7d00e0	mov	esp, 0xe0007d0a
7d0a8d	0a7d00	or	bh, byte ptr [ebp]
7d0a90	23d1	and	edx, ecx
7d0a92	8a06	mov	al, byte ptr [esi]
7d0a94	8807	mov	byte ptr [edi], al
7d0a96	8a4601	mov	al, byte ptr [esi + 1]
7d0a99	884701	mov	byte ptr [edi + 1], al
7d0a9c	8a4602	mov	al, byte ptr [esi + 2]
7d0a9f	c1e902	shr	ecx, 2
7d0aa2	884702	mov	byte ptr [edi + 2], al
7d0aa5	83c603	add	esi, 3
7d0aa8	83c703	add	edi, 3
7d0aab	83f908	cmp	ecx, 8
7d0aae	72cc	jb	0x7d0a7c
7d0ab0	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
7d0ab2	ff2495680b7d00	jmp	dword ptr [edx*4 + 0x7d0b68]
7d0ab9	8d4900	lea	ecx, [ecx]
7d0abc	23d1	and	edx, ecx
7d0abe	8a06	mov	al, byte ptr [esi]
7d0ac0	8807	mov	byte ptr [edi], al
7d0ac2	8a4601	mov	al, byte ptr [esi + 1]
7d0ac5	c1e902	shr	ecx, 2
7d0ac8	884701	mov	byte ptr [edi + 1], al
7d0acb	83c602	add	esi, 2
7d0ace	83c702	add	edi, 2
7d0ad1	83f908	cmp	ecx, 8
7d0ad4	72a6	jb	0x7d0a7c
7d0ad6	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
7d0ad8	ff2495680b7d00	jmp	dword ptr [edx*4 + 0x7d0b68]
7d0adf	90	nop	
7d0ae0	23d1	and	edx, ecx
7d0ae2	8a06	mov	al, byte ptr [esi]
7d0ae4	8807	mov	byte ptr [edi], al
7d0ae6	46	inc	esi
7d0ae7	c1e902	shr	ecx, 2
7d0aea	47	inc	edi
7d0aeb	83f908	cmp	ecx, 8
7d0aee	728c	jb	0x7d0a7c
7d0af0	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
7d0af2	ff2495680b7d00	jmp	dword ptr [edx*4 + 0x7d0b68]
7d0af9	8d4900	lea	ecx, [ecx]
7d0afc	5f	pop	edi
7d0afd	0b7d00	or	edi, dword ptr [ebp]
7d0b00	4c	dec	esp

=== EBP PARAMETER REFERENCES INSIDE STRICT BODY ===
7d0a25	8b750c	mov	esi, dword ptr [ebp + 0xc]
7d0a28	8b4d10	mov	ecx, dword ptr [ebp + 0x10]
7d0a2b	8b7d08	mov	edi, dword ptr [ebp + 8]
7d0b78	8b4508	mov	eax, dword ptr [ebp + 8]

=== PARAMETER MAPPING ===
At 0x7d0a25: mov esi, dword ptr [ebp + 0xc] -> esi is the COPY SOURCE pointer.
At 0x7d0a28: mov ecx, dword ptr [ebp + 0x10] -> ecx is the COPY SIZE (dword count).
At 0x7d0a2b: mov edi, dword ptr [ebp + 8]  -> edi is the COPY DESTINATION pointer.
At 0x7d0a48: shr ecx, 2 converts byte size to dword count; 0x7d0a4b and edx, 3 keeps byte tail.
At 0x7d0a53: rep movsd dword ptr es:[edi], dword ptr [esi] bulk-copies source to destination.
Byte-tail rows 0x7d0a92 onward copy the residual 1..3 bytes from [esi] to [edi].
Therefore [ebp+8]=destination, [ebp+0xc]=source, [ebp+0x10]=size in bytes.

=== ALL DIRECT CALL XREFS TO 0x7d0a20 WITH ENCLOSING FUNCTION START ===
Count: 11
7c9549	e8d2740000	call	0x7d0a20 | enclosing_function_start=0x7c94eb
7c9660	e8bb730000	call	0x7d0a20 | enclosing_function_start=0x7c9602
7cc8da	e841410000	call	0x7d0a20 | enclosing_function_start=0x7cc7e7
7cdddb	e8402c0000	call	0x7d0a20 | enclosing_function_start=0x7cdd5a
7cde0c	e80f2c0000	call	0x7d0a20 | enclosing_function_start=0x7cdd5a
7ce014	e8072a0000	call	0x7d0a20 | enclosing_function_start=0x7cdf2e
7ce02c	e8ef290000	call	0x7d0a20 | enclosing_function_start=0x7cdf2e
7d0fcf	e84cfaffff	call	0x7d0a20 | enclosing_function_start=0x7d0f45
7d1013	e808faffff	call	0x7d0a20 | enclosing_function_start=0x7d0f45
7d48b1	e86ac1ffff	call	0x7d0a20 | enclosing_function_start=0x7d482c
7d5edc	e83fabffff	call	0x7d0a20 | enclosing_function_start=0x7d5dc6

=== NEGATIVE CONTROL FAKE TARGET 0x7d0a21 ===
Direct call xrefs to 0x7d0a21: 0

=== 0x7d482c STRICT BODY PUSH WINDOW 0x7d48a0..0x7d48b9 ===
7d48a0	894650	mov	dword ptr [esi + 0x50], eax
7d48a3	0f84b9000000	je	0x7d4962
7d48a9	ff35a0cb8700	push	dword ptr [0x87cba0]
7d48af	57	push	edi
7d48b0	50	push	eax
7d48b1	e86ac1ffff	call	0x7d0a20
7d48b6	83c40c	add	esp, 0xc
7d48b9	ff7650	push	dword ptr [esi + 0x50]

=== PUSH WINDOW ARGUMENT RESOLUTION (cdecl, reverse stack order) ===
0x7d4898 call 0x7c9430 is the allocator; returned pointer in eax.
0x7d48a0 mov [esi + 0x50], eax stores the new private-table pointer into field 0x50.
0x7d48a9 push dword ptr [0x87cba0]  -> third argument = copy size.
0x7d48af push edi (edi=0x87cb20 at 0x7d4888) -> second argument = copy source = old shared table.
0x7d48b0 push eax (newly allocated pointer) -> first argument = copy destination = new private table.
0x7d48b1 call 0x7d0a20 consumes these three stack arguments.
cdecl mapping: [ebp+8]=eax=new private table, [ebp+0xc]=edi=0x87cb20=old shared table, [ebp+0x10]=[0x87cba0]=size.
This matches the callee parameter roles exactly and proves duplication of the old shared table into the new private table.

=== OTHER CALL SITES OF 0x7d0a20 (generic-routine evidence) ===
--- enclosing function start 0x7c94eb (call site xref 0x7c94eb) ---
7c9543	8bf8	mov	edi, eax
7c9545	57	push	edi
7c9546	ff36	push	dword ptr [esi]
7c9548	53	push	ebx
7c9549	e8d2740000	call	0x7d0a20
7c954e	297d08	sub	dword ptr [ebp + 8], edi
Window rows emitted: 128
--- enclosing function start 0x7c9602 (call site xref 0x7c9602) ---
7c9658	8bf8	mov	edi, eax
7c965a	57	push	edi
7c965b	ff7508	push	dword ptr [ebp + 8]
7c965e	ff36	push	dword ptr [esi]
7c9660	e8bb730000	call	0x7d0a20
7c9665	297e04	sub	dword ptr [esi + 4], edi
Window rows emitted: 123
--- enclosing function start 0x7cc7e7 (call site xref 0x7cc7e7) ---
7cc8c8	68ac000000	push	0xac
7cc8cd	8dbbac000000	lea	edi, [ebx + 0xac]
7cc8d3	ff35e0c18700	push	dword ptr [0x87c1e0]
7cc8d9	53	push	ebx
7cc8da	e841410000	call	0x7d0a20
7cc8df	8d461c	lea	eax, [esi + 0x1c]
Window rows emitted: 95
--- enclosing function start 0x7cdd5a (call site xref 0x7cdd5a) ---
7cddd3	8945f8	mov	dword ptr [ebp - 8], eax
7cddd6	50	push	eax
7cddd7	8d45e0	lea	eax, [ebp - 0x20]
7cddda	50	push	eax
7cdddb	e8402c0000	call	0x7d0a20
7cdde0	a1b082b700	mov	eax, dword ptr [0xb782b0]
7cde03	8903	mov	dword ptr [ebx], eax
7cde05	8d45f0	lea	eax, [ebp - 0x10]
7cde08	50	push	eax
7cde09	ff75f8	push	dword ptr [ebp - 8]
7cde0c	e80f2c0000	call	0x7d0a20
7cde11	8b45e8	mov	eax, dword ptr [ebp - 0x18]
Window rows emitted: 107
--- enclosing function start 0x7cdf2e (call site xref 0x7cdf2e) ---
7ce008	7412	je	0x7ce01c
7ce00a	6a06	push	6
7ce00c	68b882b700	push	0xb782b8
7ce011	ff7510	push	dword ptr [ebp + 0x10]
7ce014	e8072a0000	call	0x7d0a20
7ce019	83c40c	add	esp, 0xc
7ce020	7412	je	0x7ce034
7ce022	6a04	push	4
7ce024	68c082b700	push	0xb782c0
7ce029	ff7514	push	dword ptr [ebp + 0x14]
7ce02c	e8ef290000	call	0x7d0a20
7ce031	83c40c	add	esp, 0xc
Window rows emitted: 125
--- enclosing function start 0x7d0f45 (call site xref 0x7d0f45) ---
7d0fca	8bc6	mov	eax, esi
7d0fcc	50	push	eax
7d0fcd	53	push	ebx
7d0fce	57	push	edi
7d0fcf	e84cfaffff	call	0x7d0a20
7d0fd4	53	push	ebx
7d100e	8bc6	mov	eax, esi
7d1010	50	push	eax
7d1011	53	push	ebx
7d1012	57	push	edi
7d1013	e808faffff	call	0x7d0a20
7d1018	53	push	ebx
Window rows emitted: 129
--- enclosing function start 0x7d5dc6 (call site xref 0x7d5dc6) ---
7d5ed7	eb0b	jmp	0x7d5ee4
7d5ed9	55	push	ebp
7d5eda	57	push	edi
7d5edb	56	push	esi
7d5edc	e83fabffff	call	0x7d0a20
7d5ee1	83c40c	add	esp, 0xc
Window rows emitted: 138

=== PE ANCHOR BYTES (8 bytes each, from section table) ===
ImageBase: 0x400000
0x7d0a20 section=.text file_offset=0x3d0a20 bytes=558bec57568b750c tsv_bytes=55 MATCH
0x7d0a52 section=.text file_offset=0x3d0a52 bytes=29f3a5ff2495680b interior_of=7d0a51 byte_offset=0x1 tsv_byte=29 MATCH
0x7d0a53 section=.text file_offset=0x3d0a53 bytes=f3a5ff2495680b7d tsv_bytes=f3a5 MATCH
0x7d48a0 section=.text file_offset=0x3d48a0 bytes=8946500f84b90000 tsv_bytes=894650 MATCH
0x7d48af section=.text file_offset=0x3d48af bytes=5750e86ac1ffff83 tsv_bytes=57 MATCH
0x7d48b0 section=.text file_offset=0x3d48b0 bytes=50e86ac1ffff83c4 tsv_bytes=50 MATCH
0x7d48b1 section=.text file_offset=0x3d48b1 bytes=e86ac1ffff83c40c tsv_bytes=e86ac1ffff MATCH

=== CONTROLS ===
Positive control 1 (rep movsd inside strict body): PASS (count=4)
Positive control 2 (PE bytes at 0x7d0a53 start with f3a5): PASS
Positive control 3 (call row at 0x7d48b1 operand 0x7d0a20): PASS
Negative control 1 (fake target 0x7d0a21 has zero xrefs while 0x7d0a20 has calls): PASS
Negative control 2 (byte at 0x7d0a52 is not f3a5): PASS

=== VERDICT ===
VERDICT: H1
H1: 0x7d0a20 is a generic byte-copy routine (bulk rep movsd plus byte tail), and the three stack arguments at 0x7d48a9/af/b0 map to source=old shared table 0x87cb20, destination=newly allocated private table in eax, size=[0x87cba0], proving duplication into the new private table.
H2: static evidence does not prove duplication (bulk copy missing, push operands unresolved, or controls fail).

=== WHAT THIS EVIDENCE DOES NOT ESTABLISH ===
1. It does not establish runtime behavior, dynamic values of [0x87cba0] or the allocator result; those are static operand identities only.
2. It does not establish that 0x87cb20 is a "table" rather than a raw buffer; the label is from the dispatch card.
3. It does not establish that the copy is the only mutation of the private table; other writes after 0x7d48b9 are outside this window.
4. It does not establish the semantic type of the caller 0x7d482c beyond the observed copy-on-write branch.
5. It does not establish anything about other call sites beyond the emitted windows and their call rows.
