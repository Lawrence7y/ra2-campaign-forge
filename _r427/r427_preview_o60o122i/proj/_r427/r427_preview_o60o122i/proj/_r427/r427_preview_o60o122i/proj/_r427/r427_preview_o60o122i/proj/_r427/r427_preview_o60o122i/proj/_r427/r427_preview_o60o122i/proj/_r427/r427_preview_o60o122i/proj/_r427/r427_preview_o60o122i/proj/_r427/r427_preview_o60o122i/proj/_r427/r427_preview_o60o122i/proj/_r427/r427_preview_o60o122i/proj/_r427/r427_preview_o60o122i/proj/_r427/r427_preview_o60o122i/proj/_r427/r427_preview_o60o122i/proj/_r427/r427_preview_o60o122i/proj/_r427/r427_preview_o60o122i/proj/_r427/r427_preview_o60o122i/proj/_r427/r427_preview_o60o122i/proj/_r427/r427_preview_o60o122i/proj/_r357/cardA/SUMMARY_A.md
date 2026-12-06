R357 CARD A SUMMARY

VERDICT H1

## Hashes and controls

tsv_sha256	3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
pe_sha256	73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
prior_sha256	2c533dced3b183874cf1428d701cad4c2fc7a00d784bc1c204b51214a064e18a
image_base	00400000
distinct_producer_classes	4
distinct_emitted_global_bases	18
top_producer_class	eax, dword ptr [GLOBAL]	46
top_site_class	esi, eax|eax, dword ptr [GLOBAL]	20
distinct_site_classes	2
sites_with_global_in_chain	26
globals_with_zero_outside_xrefs	0
fake_target_e8_call_rows	0
fake_producer_class_matches	0
site_plus_one_negative_control	True
control	hash_tsv	True
control	hash_pe	True
control	row_count	True
control	parse_failures_zero	True
control	tsv_physical_lines	1392706
control	tsv_parsed_rows	1392706
control	tsv_parse_failures	0
control	image_base	True
control	pe_tsv_bytes_at_all_sites	True
control	fake_target_negative	True
control	fake_producer_class_negative	True
control	site_plus_one_negative	True
control	site_count_exactly_26	True
controls_all_pass	True
h1_top_site_class_count	20
h1_sites_with_global_chain	26
h2_distinct_site_classes	2
VERDICT	H1

## 26-site table (call / key write)

site	call_addr	call_bytes	decoded_target	target_ok	pe_bytes	pe_tsv_match	key_addr	key_bytes	key_mnemonic	key_operands	key_pe_tsv_match
call_addr	call_bytes	decoded_target	target_ok	pe_bytes	pe_tsv_match	key_addr	key_bytes	key_mnemonic	key_operands	key_pe_tsv_match
0077f4b8	e8d3ab0400	007ca090	True	e8d3ab0400	True	0077f4b2	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0077f6a6	e8e5a90400	007ca090	True	e8e5a90400	True	0077f6a0	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0077f89e	e8eda70400	007ca090	True	e8eda70400	True	0077f898	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0078b7a9	e8e2e80300	007ca090	True	e8e2e80300	True	0078b7a3	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0078cb9c	e8efd40300	007ca090	True	e8efd40300	True	0078cb96	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0078cd2c	e85fd30300	007ca090	True	e85fd30300	True	0078cd26	8d44b004	lea	eax, [eax + esi*4 + 4]	True
00797fd0	e8bb200300	007ca090	True	e8bb200300	True	00797fca	8d44b004	lea	eax, [eax + esi*4 + 4]	True
00798058	e833200300	007ca090	True	e833200300	True	00798052	8d44b004	lea	eax, [eax + esi*4 + 4]	True
007980e0	e8ab1f0300	007ca090	True	e8ab1f0300	True	007980da	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0079c6c5	e8c6d90200	007ca090	True	e8c6d90200	True	0079c6bf	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0079c74c	e83fd90200	007ca090	True	e83fd90200	True	0079c746	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0079c7d3	e8b8d80200	007ca090	True	e8b8d80200	True	0079c7cd	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0079c98f	e8fcd60200	007ca090	True	e8fcd60200	True	0079c989	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0079ca16	e875d60200	007ca090	True	e875d60200	True	0079ca10	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0079ca9d	e8eed50200	007ca090	True	e8eed50200	True	0079ca97	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0079cf9c	e8efd00200	007ca090	True	e8efd00200	True	0079cf96	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0079d484	e807cc0200	007ca090	True	e807cc0200	True	0079d47e	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0079e1d1	e8babe0200	007ca090	True	e8babe0200	True	0079e1cb	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0079e258	e833be0200	007ca090	True	e833be0200	True	0079e252	8d44b004	lea	eax, [eax + esi*4 + 4]	True
0079e2df	e8acbd0200	007ca090	True	e8acbd0200	True	0079e2d9	8d44b004	lea	eax, [eax + esi*4 + 4]	True
007a0620	e86b9a0200	007ca090	True	e86b9a0200	True	007a061a	8d44b004	lea	eax, [eax + esi*4 + 4]	True
007a2ccd	e8be730200	007ca090	True	e8be730200	True	007a2cc7	8d44b004	lea	eax, [eax + esi*4 + 4]	True
007a2d54	e837730200	007ca090	True	e837730200	True	007a2d4e	8d44b004	lea	eax, [eax + esi*4 + 4]	True
007a69db	e8b0360200	007ca090	True	e8b0360200	True	007a69d5	8d44b004	lea	eax, [eax + esi*4 + 4]	True
007aabeb	e8a0f40100	007ca090	True	e8a0f40100	True	007aabe5	8d44b004	lea	eax, [eax + esi*4 + 4]	True
007ac305	e886dd0100	007ca090	True	e886dd0100	True	007ac2ff	8d44b004	lea	eax, [eax + esi*4 + 4]	True

## Producer chains (step0 = nearest write in 32-row window; up to two further steps)

site	call_addr	chain	step	addr	bytes	mnemonic	operands	normalized_class	globals
site	0077f4b8	esi	0	0077f477	8b742410	mov	esi, dword ptr [esp + 0x10]	esi, dword ptr [esp + IMM]	none
site	0077f4b8	esi	1	0077f44e	83c404	add	esp, 4	esp, IMM	none
site	0077f4b8	eax	0	0077f4a6	a12865b700	mov	eax, dword ptr [0xb76528]	eax, dword ptr [GLOBAL]	0xb76528
site	0077f6a6	esi	0	0077f667	8b742414	mov	esi, dword ptr [esp + 0x14]	esi, dword ptr [esp + IMM]	none
site	0077f6a6	esi	1	0077f63e	83c404	add	esp, 4	esp, IMM	none
site	0077f6a6	eax	0	0077f694	a12865b700	mov	eax, dword ptr [0xb76528]	eax, dword ptr [GLOBAL]	0xb76528
site	0077f89e	esi	0	0077f860	8b742414	mov	esi, dword ptr [esp + 0x14]	esi, dword ptr [esp + IMM]	none
site	0077f89e	esi	1	0077f837	83c404	add	esp, 4	esp, IMM	none
site	0077f89e	eax	0	0077f88c	a12865b700	mov	eax, dword ptr [0xb76528]	eax, dword ptr [GLOBAL]	0xb76528
site	0078b7a9	esi	0	0078b76c	8b742410	mov	esi, dword ptr [esp + 0x10]	esi, dword ptr [esp + IMM]	none
site	0078b7a9	esi	1	0078b743	83c404	add	esp, 4	esp, IMM	none
site	0078b7a9	eax	0	0078b797	a12865b700	mov	eax, dword ptr [0xb76528]	eax, dword ptr [GLOBAL]	0xb76528
site	0078cb9c	esi	0	0078cb49	8bf0	mov	esi, eax	esi, eax	none
site	0078cb9c	esi	1	0078cb44	a12065b700	mov	eax, dword ptr [0xb76520]	eax, dword ptr [GLOBAL]	0xb76520
site	0078cb9c	eax	0	0078cb8a	a12865b700	mov	eax, dword ptr [0xb76528]	eax, dword ptr [GLOBAL]	0xb76528
site	0078cd2c	esi	0	0078ccd9	8bf0	mov	esi, eax	esi, eax	none
site	0078cd2c	esi	1	0078ccd4	a12065b700	mov	eax, dword ptr [0xb76520]	eax, dword ptr [GLOBAL]	0xb76520
site	0078cd2c	eax	0	0078cd1a	a12865b700	mov	eax, dword ptr [0xb76528]	eax, dword ptr [GLOBAL]	0xb76528
site	00797fd0	esi	0	00797f7f	8bf0	mov	esi, eax	esi, eax	none
site	00797fd0	esi	1	00797f74	a10837b700	mov	eax, dword ptr [0xb73708]	eax, dword ptr [GLOBAL]	0xb73708
site	00797fd0	eax	0	00797fbe	a11037b700	mov	eax, dword ptr [0xb73710]	eax, dword ptr [GLOBAL]	0xb73710
site	00798058	esi	0	00798007	8bf0	mov	esi, eax	esi, eax	none
site	00798058	esi	1	00797ff5	a12078b700	mov	eax, dword ptr [0xb77820]	eax, dword ptr [GLOBAL]	0xb77820
site	00798058	eax	0	00798046	a12878b700	mov	eax, dword ptr [0xb77828]	eax, dword ptr [GLOBAL]	0xb77828
site	007980e0	esi	0	0079808f	8bf0	mov	esi, eax	esi, eax	none
site	007980e0	esi	1	0079807d	a18861b700	mov	eax, dword ptr [0xb76188]	eax, dword ptr [GLOBAL]	0xb76188
site	007980e0	eax	0	007980ce	a19061b700	mov	eax, dword ptr [0xb76190]	eax, dword ptr [GLOBAL]	0xb76190
site	0079c6c5	esi	0	0079c672	8bf0	mov	esi, eax	esi, eax	none
site	0079c6c5	esi	1	0079c66d	a1a83ab700	mov	eax, dword ptr [0xb73aa8]	eax, dword ptr [GLOBAL]	0xb73aa8
site	0079c6c5	eax	0	0079c6b3	a1b03ab700	mov	eax, dword ptr [0xb73ab0]	eax, dword ptr [GLOBAL]	0xb73ab0
site	0079c74c	esi	0	0079c6f9	8bf0	mov	esi, eax	esi, eax	none
site	0079c74c	esi	1	0079c6f4	a18069b700	mov	eax, dword ptr [0xb76980]	eax, dword ptr [GLOBAL]	0xb76980
site	0079c74c	eax	0	0079c73a	a18869b700	mov	eax, dword ptr [0xb76988]	eax, dword ptr [GLOBAL]	0xb76988
site	0079c7d3	esi	0	0079c780	8bf0	mov	esi, eax	esi, eax	none
site	0079c7d3	esi	1	0079c77b	a1b079b700	mov	eax, dword ptr [0xb779b0]	eax, dword ptr [GLOBAL]	0xb779b0
site	0079c7d3	eax	0	0079c7c1	a1b879b700	mov	eax, dword ptr [0xb779b8]	eax, dword ptr [GLOBAL]	0xb779b8
site	0079c98f	esi	0	0079c93c	8bf0	mov	esi, eax	esi, eax	none
site	0079c98f	esi	1	0079c937	a1a83ab700	mov	eax, dword ptr [0xb73aa8]	eax, dword ptr [GLOBAL]	0xb73aa8
site	0079c98f	eax	0	0079c97d	a1b03ab700	mov	eax, dword ptr [0xb73ab0]	eax, dword ptr [GLOBAL]	0xb73ab0
site	0079ca16	esi	0	0079c9c3	8bf0	mov	esi, eax	esi, eax	none
site	0079ca16	esi	1	0079c9be	a18069b700	mov	eax, dword ptr [0xb76980]	eax, dword ptr [GLOBAL]	0xb76980
site	0079ca16	eax	0	0079ca04	a18869b700	mov	eax, dword ptr [0xb76988]	eax, dword ptr [GLOBAL]	0xb76988
site	0079ca9d	esi	0	0079ca4a	8bf0	mov	esi, eax	esi, eax	none
site	0079ca9d	esi	1	0079ca45	a1b079b700	mov	eax, dword ptr [0xb779b0]	eax, dword ptr [GLOBAL]	0xb779b0
site	0079ca9d	eax	0	0079ca8b	a1b879b700	mov	eax, dword ptr [0xb779b8]	eax, dword ptr [GLOBAL]	0xb779b8
site	0079cf9c	esi	0	0079cf49	8bf0	mov	esi, eax	esi, eax	none
site	0079cf9c	esi	1	0079cf44	a18069b700	mov	eax, dword ptr [0xb76980]	eax, dword ptr [GLOBAL]	0xb76980
site	0079cf9c	eax	0	0079cf8a	a18869b700	mov	eax, dword ptr [0xb76988]	eax, dword ptr [GLOBAL]	0xb76988
site	0079d484	esi	0	0079d443	8b742410	mov	esi, dword ptr [esp + 0x10]	esi, dword ptr [esp + IMM]	none
site	0079d484	esi	1	0079d41a	83c404	add	esp, 4	esp, IMM	none
site	0079d484	eax	0	0079d472	a1b879b700	mov	eax, dword ptr [0xb779b8]	eax, dword ptr [GLOBAL]	0xb779b8
site	0079e1d1	esi	0	0079e17e	8bf0	mov	esi, eax	esi, eax	none
site	0079e1d1	esi	1	0079e179	a1a83ab700	mov	eax, dword ptr [0xb73aa8]	eax, dword ptr [GLOBAL]	0xb73aa8
site	0079e1d1	eax	0	0079e1bf	a1b03ab700	mov	eax, dword ptr [0xb73ab0]	eax, dword ptr [GLOBAL]	0xb73ab0
site	0079e258	esi	0	0079e205	8bf0	mov	esi, eax	esi, eax	none
site	0079e258	esi	1	0079e200	a18069b700	mov	eax, dword ptr [0xb76980]	eax, dword ptr [GLOBAL]	0xb76980
site	0079e258	eax	0	0079e246	a18869b700	mov	eax, dword ptr [0xb76988]	eax, dword ptr [GLOBAL]	0xb76988
site	0079e2df	esi	0	0079e28c	8bf0	mov	esi, eax	esi, eax	none
site	0079e2df	esi	1	0079e287	a1b079b700	mov	eax, dword ptr [0xb779b0]	eax, dword ptr [GLOBAL]	0xb779b0
site	0079e2df	eax	0	0079e2cd	a1b879b700	mov	eax, dword ptr [0xb779b8]	eax, dword ptr [GLOBAL]	0xb779b8
site	007a0620	esi	0	007a05e3	8b742410	mov	esi, dword ptr [esp + 0x10]	esi, dword ptr [esp + IMM]	none
site	007a0620	esi	1	007a05ba	83c404	add	esp, 4	esp, IMM	none
site	007a0620	eax	0	007a060e	a1d86ab700	mov	eax, dword ptr [0xb76ad8]	eax, dword ptr [GLOBAL]	0xb76ad8
site	007a2ccd	esi	0	007a2c7a	8bf0	mov	esi, eax	esi, eax	none
site	007a2ccd	esi	1	007a2c75	a18069b700	mov	eax, dword ptr [0xb76980]	eax, dword ptr [GLOBAL]	0xb76980
site	007a2ccd	eax	0	007a2cbb	a18869b700	mov	eax, dword ptr [0xb76988]	eax, dword ptr [GLOBAL]	0xb76988
site	007a2d54	esi	0	007a2d01	8bf0	mov	esi, eax	esi, eax	none
site	007a2d54	esi	1	007a2cfc	a1b079b700	mov	eax, dword ptr [0xb779b0]	eax, dword ptr [GLOBAL]	0xb779b0
site	007a2d54	eax	0	007a2d42	a1b879b700	mov	eax, dword ptr [0xb779b8]	eax, dword ptr [GLOBAL]	0xb779b8
site	007a69db	esi	0	007a6988	8bf0	mov	esi, eax	esi, eax	none
site	007a69db	esi	1	007a6983	a1d06ab700	mov	eax, dword ptr [0xb76ad0]	eax, dword ptr [GLOBAL]	0xb76ad0
site	007a69db	eax	0	007a69c9	a1d86ab700	mov	eax, dword ptr [0xb76ad8]	eax, dword ptr [GLOBAL]	0xb76ad8
site	007aabeb	esi	0	007aab9c	8bf0	mov	esi, eax	esi, eax	none
site	007aabeb	esi	1	007aab8c	a1a077b700	mov	eax, dword ptr [0xb777a0]	eax, dword ptr [GLOBAL]	0xb777a0
site	007aabeb	eax	0	007aabd9	a1a877b700	mov	eax, dword ptr [0xb777a8]	eax, dword ptr [GLOBAL]	0xb777a8
site	007ac305	esi	0	007ac2b2	8bf0	mov	esi, eax	esi, eax	none
site	007ac305	esi	1	007ac2ad	a1b079b700	mov	eax, dword ptr [0xb779b0]	eax, dword ptr [GLOBAL]	0xb779b0
site	007ac305	eax	0	007ac2f3	a1b879b700	mov	eax, dword ptr [0xb779b8]	eax, dword ptr [GLOBAL]	0xb779b8

## Producer class counts

producer_class	sites
producer_class	eax, dword ptr [GLOBAL]	46
producer_class	esi, eax	20
producer_class	esi, dword ptr [esp + IMM]	6
producer_class	esp, IMM	6
site_class	sites
site_class	esi, eax|eax, dword ptr [GLOBAL]	20
site_class	esi, dword ptr [esp + IMM]|eax, dword ptr [GLOBAL]	6

## Concrete global bases: PE memory bytes

global	va	section	dword4_le	qword8_le	read_ok
global	0xb73708	.data:uninit	00000000	0000000000000000	True
global	0xb73710	.data:uninit	00000000	0000000000000000	True
global	0xb73aa8	.data:uninit	00000000	0000000000000000	True
global	0xb73ab0	.data:uninit	00000000	0000000000000000	True
global	0xb76188	.data:uninit	00000000	0000000000000000	True
global	0xb76190	.data:uninit	00000000	0000000000000000	True
global	0xb76520	.data:uninit	00000000	0000000000000000	True
global	0xb76528	.data:uninit	00000000	0000000000000000	True
global	0xb76980	.data:uninit	00000000	0000000000000000	True
global	0xb76988	.data:uninit	00000000	0000000000000000	True
global	0xb76ad0	.data:uninit	00000000	0000000000000000	True
global	0xb76ad8	.data:uninit	00000000	0000000000000000	True
global	0xb777a0	.data:uninit	00000000	0000000000000000	True
global	0xb777a8	.data:uninit	00000000	0000000000000000	True
global	0xb77820	.data:uninit	00000000	0000000000000000	True
global	0xb77828	.data:uninit	00000000	0000000000000000	True
global	0xb779b0	.data:uninit	00000000	0000000000000000	True
global	0xb779b8	.data:uninit	00000000	0000000000000000	True

## Whole-corpus xrefs

global	va	whole_corpus_xrefs	xrefs_outside_site_windows	xrefs_zero_outside
global	0xb73708	17	10	False
global	0xb73710	7	5	False
global	0xb73aa8	89	50	False
global	0xb73ab0	30	20	False
global	0xb76188	17	12	False
global	0xb76190	7	6	False
global	0xb76520	93	63	False
global	0xb76528	50	20	False
global	0xb76980	114	72	False
global	0xb76988	38	28	False
global	0xb76ad0	37	28	False
global	0xb76ad8	20	12	False
global	0xb777a0	31	25	False
global	0xb777a8	10	8	False
global	0xb77820	17	10	False
global	0xb77828	7	5	False
global	0xb779b0	65	36	False
global	0xb779b8	28	16	False

## Turn count

requested 80; actual tool rounds: 22
