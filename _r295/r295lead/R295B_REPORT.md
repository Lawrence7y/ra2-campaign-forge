===== R295B STATIC EVIDENCE =====
exe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
tsv_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
image_base=0x400000 corpus_insns=1392706

--- 1. FUNC BODY 0x5d7ce0 ---
cfg_count=89 cfg_first=005d7ce0 cfg_last=005d7e49
linear_count=89 linear_first=005d7ce0 linear_last=005d7e49
cfg_eq_linear=True union_count=89 fb_only=[] lin_only=[]
last_ret=005d7e49 bytes=c3 mn=ret
  005d7ce0	83ec1c	sub	esp, 0x1c
  005d7ce3	53	push	ebx
  005d7ce4	56	push	esi
  005d7ce5	33f6	xor	esi, esi
  005d7ce7	bb01000000	mov	ebx, 1
  005d7cec	a070fdab00	mov	al, byte ptr [0xabfd70]
  005d7cf1	84c3	test	bl, al
  005d7cf3	7525	jne	0x5d7d1a
  005d7cf5	8ac8	mov	cl, al
  005d7cf7	6a00	push	0
  005d7cf9	0acb	or	cl, bl
  005d7cfb	6a00	push	0
  005d7cfd	880d70fdab00	mov	byte ptr [0xabfd70], cl
  005d7d03	b9a0fdab00	mov	ecx, 0xabfda0
  005d7d08	e8c3090000	call	0x5d86d0
  005d7d0d	68205b5d00	push	0x5d5b20
  005d7d12	e8731a1f00	call	0x7c978a
  005d7d17	83c404	add	esp, 4
  005d7d1a	3b35b0fdab00	cmp	esi, dword ptr [0xabfdb0]
  005d7d20	7d1a	jge	0x5d7d3c
  005d7d22	e899ddffff	call	0x5d5ac0
  005d7d27	8b4004	mov	eax, dword ptr [eax + 4]
  005d7d2a	8b0cb0	mov	ecx, dword ptr [eax + esi*4]
  005d7d2d	8d04b0	lea	eax, [eax + esi*4]
  005d7d30	85c9	test	ecx, ecx
  005d7d32	7405	je	0x5d7d39
  005d7d34	8b11	mov	edx, dword ptr [ecx]
  005d7d36	53	push	ebx
  005d7d37	ff12	call	dword ptr [edx]
  005d7d39	46	inc	esi
  005d7d3a	ebb0	jmp	0x5d7cec
  005d7d3c	68000c8300	push	0x830c00
  005d7d41	8d4c240c	lea	ecx, [esp + 0xc]
  005d7d45	c7442410bcee7e00	mov	dword ptr [esp + 0x10], 0x7eeebc
  005d7d4d	e8dec81d00	call	0x7b4630
  005d7d52	8d54240c	lea	edx, [esp + 0xc]
  005d7d56	8d4c2408	lea	ecx, [esp + 8]
  005d7d5a	e831f8ffff	call	0x5d7590
  005d7d5f	8d4c2408	lea	ecx, [esp + 8]
  005d7d63	e888c91d00	call	0x7b46f0
  005d7d68	8d4c2408	lea	ecx, [esp + 8]
  005d7d6c	c7442410b0ee7e00	mov	dword ptr [esp + 0x10], 0x7eeeb0
  005d7d74	68f40b8300	push	0x830bf4
  005d7d79	e8b2c81d00	call	0x7b4630
  005d7d7e	8d542410	lea	edx, [esp + 0x10]
  005d7d82	8d4c2408	lea	ecx, [esp + 8]
  005d7d86	e805f8ffff	call	0x5d7590
  005d7d8b	8d4c2408	lea	ecx, [esp + 8]
  005d7d8f	e85cc91d00	call	0x7b46f0
  005d7d94	8d4c2408	lea	ecx, [esp + 8]
  005d7d98	c7442414a4ee7e00	mov	dword ptr [esp + 0x14], 0x7eeea4
  005d7da0	68ec0b8300	push	0x830bec
  005d7da5	e886c81d00	call	0x7b4630
  005d7daa	8d542414	lea	edx, [esp + 0x14]
  005d7dae	8d4c2408	lea	ecx, [esp + 8]
  005d7db2	e8d9f7ffff	call	0x5d7590
  005d7db7	8d4c2408	lea	ecx, [esp + 8]
  005d7dbb	e830c91d00	call	0x7b46f0
  005d7dc0	8d4c2408	lea	ecx, [esp + 8]
  005d7dc4	c744241898ee7e00	mov	dword ptr [esp + 0x18], 0x7eee98
  005d7dcc	68e40b8300	push	0x830be4
  005d7dd1	e85ac81d00	call	0x7b4630
  005d7dd6	8d542418	lea	edx, [esp + 0x18]
  005d7dda	8d4c2408	lea	ecx, [esp + 8]
  005d7dde	e8adf7ffff	call	0x5d7590
  005d7de3	8d4c2408	lea	ecx, [esp + 8]
  005d7de7	e804c91d00	call	0x7b46f0
  005d7dec	8d4c2408	lea	ecx, [esp + 8]
  005d7df0	c744241c8cee7e00	mov	dword ptr [esp + 0x1c], 0x7eee8c
  005d7df8	68d80b8300	push	0x830bd8
  005d7dfd	e82ec81d00	call	0x7b4630
  005d7e02	8d54241c	lea	edx, [esp + 0x1c]
  005d7e06	8d4c2408	lea	ecx, [esp + 8]
  005d7e0a	e881f7ffff	call	0x5d7590
  005d7e0f	8d4c2408	lea	ecx, [esp + 8]
  005d7e13	e8d8c81d00	call	0x7b46f0
  005d7e18	8d4c2408	lea	ecx, [esp + 8]
  005d7e1c	c744242080ee7e00	mov	dword ptr [esp + 0x20], 0x7eee80
  005d7e24	68cc0b8300	push	0x830bcc
  005d7e29	e802c81d00	call	0x7b4630
  005d7e2e	8d542420	lea	edx, [esp + 0x20]
  005d7e32	8d4c2408	lea	ecx, [esp + 8]
  005d7e36	e855f7ffff	call	0x5d7590
  005d7e3b	8d4c2408	lea	ecx, [esp + 8]
  005d7e3f	e8acc81d00	call	0x7b46f0
  005d7e44	5e	pop	esi
  005d7e45	5b	pop	ebx
  005d7e46	83c41c	add	esp, 0x1c
  005d7e49	c3	ret	

--- 2. VPTR STORES ---
branch=1 store=005d7d45 bytes=c7442410bcee7e00 va=007eeebc slot=0x10 cstr=None push_labels=[] push_label=None nearest_push_before={'addr': '005d7d3c', 'bytes': '68000c8300', 'va': '00830c00', 'cstr': 'Battle'}
branch=2 store=005d7d6c bytes=c7442410b0ee7e00 va=007eeeb0 slot=0x10 cstr=None push_labels=[{'addr': '005d7d74', 'bytes': '68f40b8300', 'va': '00830bf4', 'cstr': 'ManBattle'}] push_label={'addr': '005d7d74', 'bytes': '68f40b8300', 'va': '00830bf4', 'cstr': 'ManBattle'} nearest_push_before=None
branch=3 store=005d7d98 bytes=c7442414a4ee7e00 va=007eeea4 slot=0x14 cstr=None push_labels=[{'addr': '005d7da0', 'bytes': '68ec0b8300', 'va': '00830bec', 'cstr': 'Siege'}] push_label={'addr': '005d7da0', 'bytes': '68ec0b8300', 'va': '00830bec', 'cstr': 'Siege'} nearest_push_before=None
branch=4 store=005d7dc4 bytes=c744241898ee7e00 va=007eee98 slot=0x18 cstr=None push_labels=[{'addr': '005d7dcc', 'bytes': '68e40b8300', 'va': '00830be4', 'cstr': 'Unholy'}] push_label={'addr': '005d7dcc', 'bytes': '68e40b8300', 'va': '00830be4', 'cstr': 'Unholy'} nearest_push_before=None
branch=5 store=005d7df0 bytes=c744241c8cee7e00 va=007eee8c slot=0x1c cstr=None push_labels=[{'addr': '005d7df8', 'bytes': '68d80b8300', 'va': '00830bd8', 'cstr': 'FreeForAll'}] push_label={'addr': '005d7df8', 'bytes': '68d80b8300', 'va': '00830bd8', 'cstr': 'FreeForAll'} nearest_push_before=None
branch=6 store=005d7e1c bytes=c744242080ee7e00 va=007eee80 slot=0x20 cstr=None push_labels=[{'addr': '005d7e24', 'bytes': '68cc0b8300', 'va': '00830bcc', 'cstr': 'Cooperative'}] push_label={'addr': '005d7e24', 'bytes': '68cc0b8300', 'va': '00830bcc', 'cstr': 'Cooperative'} nearest_push_before=None

--- 2b. BRANCH 6 CONTEXT (8 before + 8 after store) ---
  005d7df8	68d80b8300	push	0x830bd8
  005d7dfd	e82ec81d00	call	0x7b4630
  005d7e02	8d54241c	lea	edx, [esp + 0x1c]
  005d7e06	8d4c2408	lea	ecx, [esp + 8]
  005d7e0a	e881f7ffff	call	0x5d7590
  005d7e0f	8d4c2408	lea	ecx, [esp + 8]
  005d7e13	e8d8c81d00	call	0x7b46f0
  005d7e18	8d4c2408	lea	ecx, [esp + 8]
  005d7e1c	c744242080ee7e00	mov	dword ptr [esp + 0x20], 0x7eee80 <<< STORE
  005d7e24	68cc0b8300	push	0x830bcc
  005d7e29	e802c81d00	call	0x7b4630
  005d7e2e	8d542420	lea	edx, [esp + 0x20]
  005d7e32	8d4c2408	lea	ecx, [esp + 8]
  005d7e36	e855f7ffff	call	0x5d7590
  005d7e3b	8d4c2408	lea	ecx, [esp + 8]
  005d7e3f	e8acc81d00	call	0x7b46f0
  005d7e44	5e	pop	esi

--- 3.1 BRANCH 1 005d7d45 ---
  calls=[('005d7d4d', '007b4630', 'call', '0x7b4630'), ('005d7d5a', '005d7590', 'call', '0x5d7590'), ('005d7d63', '007b46f0', 'call', '0x7b46f0')]
  arg_7b4630=[]
  arg_5d7590=[{'addr': '005d7d52', 'bytes': '8d54240c', 'ins': 'lea edx, [esp + 0xc]'}, {'addr': '005d7d56', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}]
  arg_7b46f0=[{'addr': '005d7d52', 'bytes': '8d54240c', 'ins': 'lea edx, [esp + 0xc]'}, {'addr': '005d7d56', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7d5f', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}]
  post_7b4630=[{'addr': '005d7d56', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7d5f', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7d68', 'ins': 'lea ecx, [esp + 8]'}] post_5d7590=[{'addr': '005d7d5f', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7d68', 'ins': 'lea ecx, [esp + 8]'}] post_7b46f0=[{'addr': '005d7d68', 'ins': 'lea ecx, [esp + 8]'}]
  pattern=((), (), ('lea edx, [esp + 0xc]', 'lea ecx, [esp + 8]'), ('lea ecx, [esp + 8]', 'lea ecx, [esp + 8]'))

--- 3.2 BRANCH 2 005d7d6c ---
  calls=[('005d7d79', '007b4630', 'call', '0x7b4630'), ('005d7d86', '005d7590', 'call', '0x5d7590'), ('005d7d8f', '007b46f0', 'call', '0x7b46f0')]
  arg_7b4630=[]
  arg_5d7590=[{'addr': '005d7d7e', 'bytes': '8d542410', 'ins': 'lea edx, [esp + 0x10]'}, {'addr': '005d7d82', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}]
  arg_7b46f0=[{'addr': '005d7d7e', 'bytes': '8d542410', 'ins': 'lea edx, [esp + 0x10]'}, {'addr': '005d7d82', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7d8b', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}]
  post_7b4630=[{'addr': '005d7d82', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7d8b', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7d94', 'ins': 'lea ecx, [esp + 8]'}] post_5d7590=[{'addr': '005d7d8b', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7d94', 'ins': 'lea ecx, [esp + 8]'}] post_7b46f0=[{'addr': '005d7d94', 'ins': 'lea ecx, [esp + 8]'}]
  pattern=((), (), ('lea edx, [esp + 0x10]', 'lea ecx, [esp + 8]'), ('lea ecx, [esp + 8]', 'lea ecx, [esp + 8]'))

--- 3.3 BRANCH 3 005d7d98 ---
  calls=[('005d7da5', '007b4630', 'call', '0x7b4630'), ('005d7db2', '005d7590', 'call', '0x5d7590'), ('005d7dbb', '007b46f0', 'call', '0x7b46f0')]
  arg_7b4630=[]
  arg_5d7590=[{'addr': '005d7daa', 'bytes': '8d542414', 'ins': 'lea edx, [esp + 0x14]'}, {'addr': '005d7dae', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}]
  arg_7b46f0=[{'addr': '005d7daa', 'bytes': '8d542414', 'ins': 'lea edx, [esp + 0x14]'}, {'addr': '005d7dae', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7db7', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}]
  post_7b4630=[{'addr': '005d7dae', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7db7', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7dc0', 'ins': 'lea ecx, [esp + 8]'}] post_5d7590=[{'addr': '005d7db7', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7dc0', 'ins': 'lea ecx, [esp + 8]'}] post_7b46f0=[{'addr': '005d7dc0', 'ins': 'lea ecx, [esp + 8]'}]
  pattern=((), (), ('lea edx, [esp + 0x14]', 'lea ecx, [esp + 8]'), ('lea ecx, [esp + 8]', 'lea ecx, [esp + 8]'))

--- 3.4 BRANCH 4 005d7dc4 ---
  calls=[('005d7dd1', '007b4630', 'call', '0x7b4630'), ('005d7dde', '005d7590', 'call', '0x5d7590'), ('005d7de7', '007b46f0', 'call', '0x7b46f0')]
  arg_7b4630=[]
  arg_5d7590=[{'addr': '005d7dd6', 'bytes': '8d542418', 'ins': 'lea edx, [esp + 0x18]'}, {'addr': '005d7dda', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}]
  arg_7b46f0=[{'addr': '005d7dd6', 'bytes': '8d542418', 'ins': 'lea edx, [esp + 0x18]'}, {'addr': '005d7dda', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7de3', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}]
  post_7b4630=[{'addr': '005d7dda', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7de3', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7dec', 'ins': 'lea ecx, [esp + 8]'}] post_5d7590=[{'addr': '005d7de3', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7dec', 'ins': 'lea ecx, [esp + 8]'}] post_7b46f0=[{'addr': '005d7dec', 'ins': 'lea ecx, [esp + 8]'}]
  pattern=((), (), ('lea edx, [esp + 0x18]', 'lea ecx, [esp + 8]'), ('lea ecx, [esp + 8]', 'lea ecx, [esp + 8]'))

--- 3.5 BRANCH 5 005d7df0 ---
  calls=[('005d7dfd', '007b4630', 'call', '0x7b4630'), ('005d7e0a', '005d7590', 'call', '0x5d7590'), ('005d7e13', '007b46f0', 'call', '0x7b46f0')]
  arg_7b4630=[]
  arg_5d7590=[{'addr': '005d7e02', 'bytes': '8d54241c', 'ins': 'lea edx, [esp + 0x1c]'}, {'addr': '005d7e06', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}]
  arg_7b46f0=[{'addr': '005d7e02', 'bytes': '8d54241c', 'ins': 'lea edx, [esp + 0x1c]'}, {'addr': '005d7e06', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7e0f', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}]
  post_7b4630=[{'addr': '005d7e06', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7e0f', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7e18', 'ins': 'lea ecx, [esp + 8]'}] post_5d7590=[{'addr': '005d7e0f', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7e18', 'ins': 'lea ecx, [esp + 8]'}] post_7b46f0=[{'addr': '005d7e18', 'ins': 'lea ecx, [esp + 8]'}]
  pattern=((), (), ('lea edx, [esp + 0x1c]', 'lea ecx, [esp + 8]'), ('lea ecx, [esp + 8]', 'lea ecx, [esp + 8]'))

--- 3.6 BRANCH 6 005d7e1c ---
  calls=[('005d7e29', '007b4630', 'call', '0x7b4630'), ('005d7e36', '005d7590', 'call', '0x5d7590'), ('005d7e3f', '007b46f0', 'call', '0x7b46f0')]
  arg_7b4630=[]
  arg_5d7590=[{'addr': '005d7e2e', 'bytes': '8d542420', 'ins': 'lea edx, [esp + 0x20]'}, {'addr': '005d7e32', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}]
  arg_7b46f0=[{'addr': '005d7e2e', 'bytes': '8d542420', 'ins': 'lea edx, [esp + 0x20]'}, {'addr': '005d7e32', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7e3b', 'bytes': '8d4c2408', 'ins': 'lea ecx, [esp + 8]'}]
  post_7b4630=[{'addr': '005d7e32', 'ins': 'lea ecx, [esp + 8]'}, {'addr': '005d7e3b', 'ins': 'lea ecx, [esp + 8]'}] post_5d7590=[{'addr': '005d7e3b', 'ins': 'lea ecx, [esp + 8]'}] post_7b46f0=[]
  pattern=((), (), ('lea edx, [esp + 0x20]', 'lea ecx, [esp + 8]'), ('lea ecx, [esp + 8]', 'lea ecx, [esp + 8]'))

--- 3.7 SIX-BRANCH TABLE ---
br | vptr_store | push_label | 7b4630 ecx/edx | 5d7590 ecx/edx | 7b46f0 ecx | uses
1 | 005d7d45 | None |  | lea edx, [esp + 0xc];lea ecx, [esp + 8] | lea edx, [esp + 0xc];lea ecx, [esp + 8];lea ecx, [esp + 8] | [{'addr': '005d7d56', 'ins': 'lea ecx, [esp + 8]'}] [{'addr': '005d7d68', 'ins': 'lea ecx, [esp + 8]'}]
2 | 005d7d6c | 00830bf4 |  | lea edx, [esp + 0x10];lea ecx, [esp + 8] | lea edx, [esp + 0x10];lea ecx, [esp + 8];lea ecx, [esp + 8] | [{'addr': '005d7d82', 'ins': 'lea ecx, [esp + 8]'}] [{'addr': '005d7d94', 'ins': 'lea ecx, [esp + 8]'}]
3 | 005d7d98 | 00830bec |  | lea edx, [esp + 0x14];lea ecx, [esp + 8] | lea edx, [esp + 0x14];lea ecx, [esp + 8];lea ecx, [esp + 8] | [{'addr': '005d7dae', 'ins': 'lea ecx, [esp + 8]'}] [{'addr': '005d7dc0', 'ins': 'lea ecx, [esp + 8]'}]
4 | 005d7dc4 | 00830be4 |  | lea edx, [esp + 0x18];lea ecx, [esp + 8] | lea edx, [esp + 0x18];lea ecx, [esp + 8];lea ecx, [esp + 8] | [{'addr': '005d7dda', 'ins': 'lea ecx, [esp + 8]'}] [{'addr': '005d7dec', 'ins': 'lea ecx, [esp + 8]'}]
5 | 005d7df0 | 00830bd8 |  | lea edx, [esp + 0x1c];lea ecx, [esp + 8] | lea edx, [esp + 0x1c];lea ecx, [esp + 8];lea ecx, [esp + 8] | [{'addr': '005d7e06', 'ins': 'lea ecx, [esp + 8]'}] [{'addr': '005d7e18', 'ins': 'lea ecx, [esp + 8]'}]
6 | 005d7e1c | 00830bcc |  | lea edx, [esp + 0x20];lea ecx, [esp + 8] | lea edx, [esp + 0x20];lea ecx, [esp + 8];lea ecx, [esp + 8] | [{'addr': '005d7e32', 'ins': 'lea ecx, [esp + 8]'}] []
ALL_SIX_PATTERN_EQUAL_RAW=False
ALL_SIX_PATTERN_EQUAL_CANONICAL=True
PATTERN_0=((), (), ('lea edx, [esp + 0xc]', 'lea ecx, [esp + 8]'), ('lea ecx, [esp + 8]', 'lea ecx, [esp + 8]'))
PATTERN_CANON=((), (), ('lea edx, [esp + SLOT]', 'lea ecx, [esp + 8]'), ('lea ecx, [esp + 8]', 'lea ecx, [esp + 8]'))

--- 4. HELPER FUNCTION BODIES ---
--- 007b4630 ---
  entry=007b4630
  start=007b4630
  end=007b468b
  insn_count=41
  prologue=[('007b4630', 'push ebx'), ('007b4631', 'push esi'), ('007b4632', 'mov esi, dword ptr [esp + 0xc]'), ('007b4636', 'mov ebx, ecx')]
  epilogue=[('007b4687', 'mov eax, ebx'), ('007b4689', 'pop esi'), ('007b468a', 'pop ebx'), ('007b468b', 'ret 4')]
  rets=[('007b468b', 'c20400', '4')]
  direct_calls=[('007b4656', 'e8bc470100', '0x7c8e17')]
  indirect_calls=[]
  writes_to_ecx_edx=[]
  reads_ecx_edx_plus0=[]
  callers=360
  body:
    007b4630	53	push	ebx
    007b4631	56	push	esi
    007b4632	8b74240c	mov	esi, dword ptr [esp + 0xc]
    007b4636	8bd9	mov	ebx, ecx
    007b4638	85f6	test	esi, esi
    007b463a	57	push	edi
    007b463b	c70300000000	mov	dword ptr [ebx], 0
    007b4641	740d	je	0x7b4650
    007b4643	8bfe	mov	edi, esi
    007b4645	83c9ff	or	ecx, 0xffffffff
    007b4648	33c0	xor	eax, eax
    007b464a	f2ae	repne scasb	al, byte ptr es:[edi]
    007b464c	f7d1	not	ecx
    007b464e	eb05	jmp	0x7b4655
    007b4650	b901000000	mov	ecx, 1
    007b4655	51	push	ecx
    007b4656	e8bc470100	call	0x7c8e17
    007b465b	83c404	add	esp, 4
    007b465e	8903	mov	dword ptr [ebx], eax
    007b4660	85f6	test	esi, esi
    007b4662	c60000	mov	byte ptr [eax], 0
    007b4665	741f	je	0x7b4686
    007b4667	8bfe	mov	edi, esi
    007b4669	83c9ff	or	ecx, 0xffffffff
    007b466c	33c0	xor	eax, eax
    007b466e	f2ae	repne scasb	al, byte ptr es:[edi]
    007b4670	f7d1	not	ecx
    007b4672	2bf9	sub	edi, ecx
    007b4674	8bc1	mov	eax, ecx
    007b4676	8bf7	mov	esi, edi
    007b4678	8b3b	mov	edi, dword ptr [ebx]
    007b467a	c1e902	shr	ecx, 2
    007b467d	f3a5	rep movsd	dword ptr es:[edi], dword ptr [esi]
    007b467f	8bc8	mov	ecx, eax
    007b4681	83e103	and	ecx, 3
    007b4684	f3a4	rep movsb	byte ptr es:[edi], byte ptr [esi]
    007b4686	5f	pop	edi
    007b4687	8bc3	mov	eax, ebx
    007b4689	5e	pop	esi
    007b468a	5b	pop	ebx
    007b468b	c20400	ret	4
--- 007b46f0 ---
  entry=007b46f0
  start=007b46f0
  end=007b4709
  insn_count=11
  prologue=[('007b46f0', 'push esi'), ('007b46f1', 'mov esi, ecx'), ('007b46f3', 'mov eax, dword ptr [esi]'), ('007b46f5', 'test eax, eax')]
  epilogue=[('007b46ff', 'add esp, 4'), ('007b4702', 'mov dword ptr [esi], 0'), ('007b4708', 'pop esi'), ('007b4709', 'ret ')]
  rets=[('007b4709', 'c3', '')]
  direct_calls=[('007b46fa', 'e83e440100', '0x7c8b3d')]
  indirect_calls=[]
  writes_to_ecx_edx=[]
  reads_ecx_edx_plus0=[]
  callers=908
  body:
    007b46f0	56	push	esi
    007b46f1	8bf1	mov	esi, ecx
    007b46f3	8b06	mov	eax, dword ptr [esi]
    007b46f5	85c0	test	eax, eax
    007b46f7	7409	je	0x7b4702
    007b46f9	50	push	eax
    007b46fa	e83e440100	call	0x7c8b3d
    007b46ff	83c404	add	esp, 4
    007b4702	c70600000000	mov	dword ptr [esi], 0
    007b4708	5e	pop	esi
    007b4709	c3	ret	
CTOR_FLAGS={'ret4': True, 'zero_init': True, 'alloc_ret': True, 'call_alloc': True, 'copy_dwords': True, 'copy_bytes': True, 'returns_ecx': True}
ROLE_7b4630=stack/heap-string constructor thin helper
DTOR_FLAGS={'ret': True, 'free_call': True, 'reads_ptr': True, 'zero_write': True, 'thin': True}
ROLE_7b46f0=destructor thin helper

--- 5. CONTROL 007b4630 total=360 main_excluded=6 other=354 sampled=20 ---
  004f1d13	e818292c00	['004f1d00:mov ecx, esi', '004f1d07:lea ecx, [ebp + 0x50]']
  004f34df	e84c112c00	['004f34db:lea ecx, [esp + 0x1c]']
  005cf267	e8c4531e00	['005cf249:lea ecx, [esp + 0x10]', '005cf255:lea ecx, [esp + 0x14]', '005cf263:lea ecx, [esp + 0x1c]']
  005cfbc4	e8674a1e00	['005cfbc0:lea ecx, [esp + 0x24]']
  005cfcd7	e854491e00	['005cfcbc:mov ecx, ebx', '005cfcc5:lea ecx, [esp + 0x24]', '005cfcd3:lea ecx, [esp + 0x28]']
  005cfe33	e8f8471e00	['005cfe21:lea ecx, [esp + 0x24]', '005cfe2f:lea ecx, [esp + 0x28]']
  005e43a8	e883021d00	['005e43a4:lea ecx, [esp + 0x18]']
  0076803c	e8efc50400	[]
  0076893b	e8f0bc0400	['0076892a:mov ecx, ebx', '00768937:lea ecx, [esp + 0x14]']
  00768ac6	e865bb0400	['00768aa3:lea ecx, [esp + 0x10]', '00768ab4:lea ecx, [esp + 0x18]', '00768ac2:lea ecx, [esp + 0x14]']
  00768ca8	e883b90400	['00768c83:lea ecx, [esp + 0x10]', '00768c8e:lea ecx, [esp + 0x18]', '00768ca4:lea ecx, [esp + 0x14]']
  0076cce7	e844790400	['0076ccc9:lea ecx, [esp + 0x28]', '0076ccd2:lea ecx, [esp + 0x10]', '0076ccdd:lea ecx, [esp + 0x2c]']
  0076e09f	e88c650400	['0076e09b:lea ecx, [esp + 8]']
  007703fb	e830420400	['007703dd:lea ecx, [esi + 0x254]', '007703e9:lea ecx, [esp + 0x14]', '007703f7:lea ecx, [esp + 0x18]']
  0077057f	e8ac400400	['00770570:mov ecx, dword ptr [esp + 0x10]', '0077057b:lea ecx, [esp + 0x2c]']
  00779ff1	e83aa60300	['00779fd1:lea ecx, [esp + 0x18]', '00779fda:lea ecx, [esp + 8]', '00779fe8:lea ecx, [esp + 0xc]']
  0077a1b9	e872a40300	['0077a1b5:lea ecx, [esp + 0xc]']
  0077a216	e815a40300	['0077a1fb:lea ecx, [esp + 0x24]', '0077a204:lea ecx, [esp + 8]', '0077a212:lea ecx, [esp + 0xc]']
  007ab03b	e8f0950000	['007ab02b:mov ecx, esi', '007ab037:lea ecx, [esp + 0x14]']
  007af35d	e8ce520000	['007af358:mov ecx, 0xb77ef0']

--- 5. CONTROL 007b46f0 total=908 main_excluded=6 other=902 sampled=20 ---
  004f2d84	e867192c00	['004f2d6a:lea ecx, [esp + 0x14]', '004f2d73:lea ecx, [esp + 0x10]', '004f2d80:lea ecx, [esp + 0x10]']
  004f32fb	e8f0132c00	['004f32e7:mov ecx, esi', '004f32ee:lea ecx, [esp + 0x5c]', '004f32f7:lea ecx, [esp + 0x24]']
  005cfd04	e8e7491e00	['005cfcf0:mov ecx, dword ptr [esp + 0x50]', '005cfcfb:lea ecx, [esp + 0x24]']
  005d00b9	e832461e00	['005d00ad:mov ecx, dword ptr [esi + 0x58]', '005d00b7:mov ecx, edi']
  005d0156	e895451e00	['005d0154:mov ecx, edi']
  0069ac1a	e8d19a1100	['0069ac0d:lea ecx, [esp + 0x24]', '0069ac16:lea ecx, [esp + 0x18]']
  00767869	e882ce0400	['00767852:lea ecx, [esp + 0xc]', '00767857:lea ecx, [esi + 0x18]', '0076785f:lea ecx, [esp + 0xc]']
  00768a33	e8b8bc0400	['00768a1f:mov ecx, ebp', '00768a26:lea ecx, [esp + 0x10]', '00768a2f:lea ecx, [esp + 0x14]']
  0076fad6	e8154c0400	['0076fabf:mov ecx, dword ptr [esp + 0x3c]', '0076fac8:mov ecx, dword ptr [eax]', '0076facf:lea ecx, [esp + 0x34]']
  007703ed	e8fe420400	['007703d9:lea edx, [esp + 0x14]', '007703dd:lea ecx, [esi + 0x254]', '007703e9:lea ecx, [esp + 0x14]']
  00770c7f	e86c3a0400	['00770c69:lea ecx, [esp + 0x1c]', '00770c73:mov ecx, ebx', '00770c7b:lea ecx, [esp + 0x1c]']
  00778b6e	e87dbb0300	['00778b55:lea ecx, [esp + 0x24]', '00778b63:mov ecx, esi', '00778b6a:lea ecx, [esp + 0x10]']
  00779ec6	e825a80300	['00779eb3:lea edx, [esp + 0x18]', '00779eb9:lea ecx, [esp + 0x24]', '00779ec2:lea ecx, [esp + 0x10]']
  0077a442	e8a9a20300	['0077a42f:lea ecx, [esp + 0x10]', '0077a435:lea ecx, [esp + 0x20]', '0077a43e:lea ecx, [esp + 8]']
  0077c854	e8977e0300	['0077c851:lea ecx, [eax + esi*4]']
  0078f14d	e89e550200	['0078f139:mov ecx, eax', '0078f140:lea ecx, [esp + 0xc]', '0078f149:lea ecx, [esp + 0x18]']
  007993c9	e822b30100	['007993ab:mov ecx, dword ptr [esp + 0x40]', '007993b4:lea ecx, [esp + 0x38]', '007993c5:lea ecx, [esp + 0x50]']
  007a15a0	e84b310100	['007a158b:mov ecx, eax', '007a1592:lea ecx, [esp + 0x14]', '007a159c:lea ecx, [esp + 0x24]']
  007a6aa3	e848dc0000	['007a6a9f:lea ecx, [esp + 0x18]']
  007ab021	e8ca960000	['007ab01d:lea ecx, [esp + 0x14]']

MAIN_ARG_FORMS=['lea ecx, [esp + 8]', 'lea edx, [esp + 0x10]', 'lea edx, [esp + 0x14]', 'lea edx, [esp + 0x18]', 'lea edx, [esp + 0x1c]', 'lea edx, [esp + 0x20]', 'lea edx, [esp + 0xc]']
CTRL_ARG_FORM_OVERLAP=['lea ecx, [esp + 8]', 'lea edx, [esp + 0x14]', 'lea edx, [esp + 0x18]']
CTRL_SAME_CLASS=PASS

--- 6. VERDICT ---
H1_conditions=all_six_pattern_equal:True, 7b4630_ctor:True, 7b46f0_dtor:True
VERDICT=H1

===== ELAPSED 7.578s =====
DONE
