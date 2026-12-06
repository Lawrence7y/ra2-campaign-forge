R360_CARD_B_SUMMARY
VERDICT	H1
## 1 verdict rationale
H1_DIRIVER	0x77c940-0x77c95c: xor eax,eax; write 3 adjacent globals with eax; call 0x7c978a; ret
H1_CONSUMER	0x77c960-0x77c99d: read [0xb76980] as signed count via test/jle; read [0xb76988] as dword base; lea [eax+esi*4]; loop back-edge jl 0x77c96c; zero [0xb76980]; ret
H2_FALSE	direct mov imm0 and scale-4 pointer indexing are both present
H3_FALSE	hash/PE/TSV/controls all pass and the distinguishing observations are decidable
## 2 hashes and input controls
tsv_sha256	3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
tsv_expected_sha256	3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
tsv_hash_match	True
pe_sha256	73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
pe_expected_sha256	73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
pe_hash_match	True
prior_sha256	c441ce2662cdf98eb0b2008f5c446c16c3ce2b9f6fd63607a979afee3c725aff
prior_expected_sha256	c441ce2662cdf98eb0b2008f5c446c16c3ce2b9f6fd63607a979afee3c725aff
prior_hash_match	True
pe_parse_failures	NONE
pe_image_base	0x00400000
pe_image_base_match	True
prior_window_line_presence	0077c93e=True	0077c95c=True
tsv_physical_rows	1392706
tsv_expected_rows	1392706
tsv_rows_match	True
tsv_parse_failures	0
## 3 full instruction slices
slice	A	0x0077c930	0x0077c9a5	rows=41
slice	B	0x0077c9a0	0x0077c9d0	rows=17
slice	FAKE	0x0077c92e	0x0077c932	rows=0
address	bytes	mnemonic	operands	section	in_A	in_B
77c933	51	push	ecx	.text	True	False
77c934	e804c20400	call	0x7c8b3d	.text	True	False
77c939	83c404	add	esp, 4	.text	True	False
77c93c	5e	pop	esi	.text	True	False
77c93d	c3	ret		.text	True	False
77c93e	90	nop		.text	True	False
77c93f	90	nop		.text	True	False
77c940	33c0	xor	eax, eax	.text	True	False
77c942	6860c97700	push	0x77c960	.text	True	False
77c947	a38069b700	mov	dword ptr [0xb76980], eax	.text	True	False
77c94c	a38469b700	mov	dword ptr [0xb76984], eax	.text	True	False
77c951	a38869b700	mov	dword ptr [0xb76988], eax	.text	True	False
77c956	e82fce0400	call	0x7c978a	.text	True	False
77c95b	59	pop	ecx	.text	True	False
77c95c	c3	ret		.text	True	False
77c95d	90	nop		.text	True	False
77c95e	90	nop		.text	True	False
77c95f	90	nop		.text	True	False
77c960	a18069b700	mov	eax, dword ptr [0xb76980]	.text	True	False
77c965	56	push	esi	.text	True	False
77c966	33f6	xor	esi, esi	.text	True	False
77c968	85c0	test	eax, eax	.text	True	False
77c96a	7e17	jle	0x77c983	.text	True	False
77c96c	a18869b700	mov	eax, dword ptr [0xb76988]	.text	True	False
77c971	8d0cb0	lea	ecx, [eax + esi*4]	.text	True	False
77c974	e8777d0300	call	0x7b46f0	.text	True	False
77c979	a18069b700	mov	eax, dword ptr [0xb76980]	.text	True	False
77c97e	46	inc	esi	.text	True	False
77c97f	3bf0	cmp	esi, eax	.text	True	False
77c981	7ce9	jl	0x77c96c	.text	True	False
77c983	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	.text	True	False
77c989	c7058069b70000000000	mov	dword ptr [0xb76980], 0	.text	True	False
77c993	51	push	ecx	.text	True	False
77c994	e8a4c10400	call	0x7c8b3d	.text	True	False
77c999	83c404	add	esp, 4	.text	True	False
77c99c	5e	pop	esi	.text	True	False
77c99d	c3	ret		.text	True	False
77c99e	90	nop		.text	True	False
77c99f	90	nop		.text	True	False
77c9a0	33c0	xor	eax, eax	.text	True	True
77c9a2	68c0c97700	push	0x77c9c0	.text	True	True
77c9a7	a3b079b700	mov	dword ptr [0xb779b0], eax	.text	False	True
77c9ac	a3b479b700	mov	dword ptr [0xb779b4], eax	.text	False	True
77c9b1	a3b879b700	mov	dword ptr [0xb779b8], eax	.text	False	True
77c9b6	e8cfcd0400	call	0x7c978a	.text	False	True
77c9bb	59	pop	ecx	.text	False	True
77c9bc	c3	ret		.text	False	True
77c9bd	90	nop		.text	False	True
77c9be	90	nop		.text	False	True
77c9bf	90	nop		.text	False	True
77c9c0	a1b079b700	mov	eax, dword ptr [0xb779b0]	.text	False	True
77c9c5	56	push	esi	.text	False	True
77c9c6	33f6	xor	esi, esi	.text	False	True
77c9c8	85c0	test	eax, eax	.text	False	True
77c9ca	7e17	jle	0x77c9e3	.text	False	True
77c9cc	a1b879b700	mov	eax, dword ptr [0xb779b8]	.text	False	True
## 4 marked globals
global	FAKE	0x00b7697c
global_xrefs_in_slices	FAKE	0
global	0x00b76980	0x00b76980
global_xrefs_in_slices	0x00b76980	4
global_xref	0x00b76980	77c947	line=1251664	bytes=a38069b700	mnemonic=mov	original=dword ptr [0xb76980], eax	normalized=dword ptr [GLOBAL], eax	forms=0xb76980	section=.text	pe_byte_agreement=True
global_xref	0x00b76980	77c960	line=1251673	bytes=a18069b700	mnemonic=mov	original=eax, dword ptr [0xb76980]	normalized=eax, dword ptr [GLOBAL]	forms=0xb76980	section=.text	pe_byte_agreement=True
global_xref	0x00b76980	77c979	line=1251681	bytes=a18069b700	mnemonic=mov	original=eax, dword ptr [0xb76980]	normalized=eax, dword ptr [GLOBAL]	forms=0xb76980	section=.text	pe_byte_agreement=True
global_xref	0x00b76980	77c989	line=1251686	bytes=c7058069b70000000000	mnemonic=mov	original=dword ptr [0xb76980], 0	normalized=dword ptr [GLOBAL], 0	forms=0xb76980	section=.text	pe_byte_agreement=True
global	0x00b76984	0x00b76984
global_xrefs_in_slices	0x00b76984	1
global_xref	0x00b76984	77c94c	line=1251665	bytes=a38469b700	mnemonic=mov	original=dword ptr [0xb76984], eax	normalized=dword ptr [GLOBAL], eax	forms=0xb76984	section=.text	pe_byte_agreement=True
global	0x00b76988	0x00b76988
global_xrefs_in_slices	0x00b76988	3
global_xref	0x00b76988	77c951	line=1251666	bytes=a38869b700	mnemonic=mov	original=dword ptr [0xb76988], eax	normalized=dword ptr [GLOBAL], eax	forms=0xb76988	section=.text	pe_byte_agreement=True
global_xref	0x00b76988	77c96c	line=1251678	bytes=a18869b700	mnemonic=mov	original=eax, dword ptr [0xb76988]	normalized=eax, dword ptr [GLOBAL]	forms=0xb76988	section=.text	pe_byte_agreement=True
global_xref	0x00b76988	77c983	line=1251685	bytes=8b0d8869b700	mnemonic=mov	original=ecx, dword ptr [0xb76988]	normalized=ecx, dword ptr [GLOBAL]	forms=0xb76988	section=.text	pe_byte_agreement=True
observed_global_refs_total	8
## 5 calls, rets, loop, scale and zero write
call_rows	5
call_row	77c934	e804c20400	0x7c8b3d	in_A=True	in_B=False
call_row	77c956	e82fce0400	0x7c978a	in_A=True	in_B=False
call_row	77c974	e8777d0300	0x7b46f0	in_A=True	in_B=False
call_row	77c994	e8a4c10400	0x7c8b3d	in_A=True	in_B=False
call_row	77c9b6	e8cfcd0400	0x7c978a	in_A=False	in_B=True
ret_rows	4
ret_row	77c93d	c3		in_A=True	in_B=False
ret_row	77c95c	c3		in_A=True	in_B=False
ret_row	77c99d	c3		in_A=True	in_B=False
ret_row	77c9bc	c3		in_A=False	in_B=True
jump_rows_with_target_in_slices	2
jump_row	77c96a	7e17	0x77c983	target=0x0077c983	in_A=True	in_B=False
jump_row	77c981	7ce9	0x77c96c	target=0x0077c96c	in_A=True	in_B=False
loop_back_edges	1
loop_back_edge	77c981	0x77c96c	target=0x0077c96c
lea_scaled_index_rows	1
lea_scaled_index	77c971	8d0cb0	ecx, [eax + esi*4]	scale=4	in_A=True	in_B=False
mov_imm0_write	0x00b76980	1
mov_imm0_write_row	0x00b76980	77c989	c7058069b70000000000	dword ptr [0xb76980], 0	in_A=True	in_B=False
mov_imm0_write	0x00b76984	0
mov_imm0_write	0x00b76988	0
## 6 controls
control	hash_match	True
control	row_count_match	True
control	pe_byte_agreement_all_slice	True
control	all_rows_in_text	True
control	fake_global_zero_xrefs	True	count=0	expected=0
control	fake_slice_no_call	True	count=0	expected=0
control	fake_threshold_unreachable	True	observed=8	threshold=10
zero_write_0x00b76980_present	True
mov_eax_to_0x00b76980_present	True
read_0x00b76980_as_count_present	True
read_0x00b76988_as_pointer_present	True
lea_scale4_present	True
controls_all_pass	True
VERDICT	H1
## 7 turn accounting
requested_turns	80
actual_turns	8
note	turn count is count of assistant tool-calling turns visible in this session; requested-versus-actual is informational only
