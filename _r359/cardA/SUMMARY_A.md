# R359 Card A summary

VERDICT	H2

Selected pair	0x00b76980 (base) / 0x00b76988 (+8 sibling)
Selection rule	highest_whole_corpus_exact_4byte_operand_xref_count_then_lowest_base_va
Counts	base=114 exact 4-byte operand xrefs; sibling=38; shared ret-bounded windows=16; windows with reads of both=15
H1 test	sibling xrefs at least base = False; at least one window reads both = True
H2 test	sibling has fewer xrefs than base = True
Static answer	the +8 sibling is not an unused tail: it has 38 exact operand xrefs including 3 writes and 35 reads. It is not a companion pointer meeting H1 because its xref count is lower than the base; H2 is the card-defined verdict.

Requested turns	80
Actual turns	14

## Hashes and input controls
tsv_sha256	3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
tsv_hash_match	True
pe_sha256	73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
pe_hash_match	True
prior_sha256	283bea289e94d6404f9d18db14414179117f46c352ae5c9cf5e8065e720a4603
prior_hash_match	True
tsv_physical_lines	1392706
tsv_parse_failures	0
control_row_count	True
pe_image_base	0x00400000
pe_section_count	5
result_sha256	c441ce2662cdf98eb0b2008f5c446c16c3ce2b9f6fd63607a979afee3c725aff
result_bytes	36059
result_lines	428
result_cr	0
result_backticks	0

## All 9 cluster base pairs and base xref counts
index	base_a	xrefs_a	base_b(+8)	xrefs_b
0	0x00b73708	17	0x00b73710	7
1	0x00b73aa8	89	0x00b73ab0	30
2	0x00b76188	17	0x00b76190	7
3	0x00b76520	93	0x00b76528	50
4	0x00b76980	114	0x00b76988	38
5	0x00b76ad0	37	0x00b76ad8	20
6	0x00b777a0	31	0x00b777a8	10
7	0x00b77820	17	0x00b77828	7
8	0x00b779b0	65	0x00b779b8	28

## PE backing at selected pair
slot	va	section	raw_file_available	offset_or_marker	first_8_bytes
control_pe_section_membership	True

## Complete xref rows for selected pair
Classification: mov-absolute-read, mov-absolute-write, call-or-lea, other. Normalization: VA as memory operand to GLOBAL; VA as immediate to IMM; nothing else normalized.
slot	addr	bytes	mnemonic	operands	classification	normalized
base	0077c947	a38069b700	mov	dword ptr [0xb76980], eax	mov-absolute-write	dword ptr [GLOBAL], eax
base	0077c960	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0077c979	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0077c989	c7058069b70000000000	mov	dword ptr [0xb76980], 0	mov-absolute-write	dword ptr [GLOBAL], 0
base	00780413	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	00787b7d	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	00787b9c	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	00787bab	891d8069b700	mov	dword ptr [0xb76980], ebx	mov-absolute-write	dword ptr [GLOBAL], ebx
base	0079c3d6	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079c3fc	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079c41e	8b1d8069b700	mov	ebx, dword ptr [0xb76980]	mov-absolute-read	ebx, dword ptr [GLOBAL]
base	0079c447	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079c456	a38069b700	mov	dword ptr [0xb76980], eax	mov-absolute-write	dword ptr [GLOBAL], eax
base	0079c496	8b0d8069b700	mov	ecx, dword ptr [0xb76980]	mov-absolute-read	ecx, dword ptr [GLOBAL]
base	0079c6f4	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079c707	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079c711	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079c71e	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079c728	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079c751	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079c770	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079c776	a38069b700	mov	dword ptr [0xb76980], eax	mov-absolute-write	dword ptr [GLOBAL], eax
base	0079c835	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079c850	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079c9be	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079c9d1	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079c9db	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079c9e8	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079c9f2	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079ca1b	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079ca3a	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079ca40	a38069b700	mov	dword ptr [0xb76980], eax	mov-absolute-write	dword ptr [GLOBAL], eax
base	0079caff	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079cb1a	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079cee1	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079cef9	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079cf0c	c7058069b70000000000	mov	dword ptr [0xb76980], 0	mov-absolute-write	dword ptr [GLOBAL], 0
base	0079cf44	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079cf57	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079cf61	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079cf6e	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079cf78	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079cfa1	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079cfc0	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079cfca	a38069b700	mov	dword ptr [0xb76980], eax	mov-absolute-write	dword ptr [GLOBAL], eax
base	0079d015	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079d034	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079d054	8b3d8069b700	mov	edi, dword ptr [0xb76980]	mov-absolute-read	edi, dword ptr [GLOBAL]
base	0079d07d	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079d086	a38069b700	mov	dword ptr [0xb76980], eax	mov-absolute-write	dword ptr [GLOBAL], eax
base	0079d097	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079d507	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079d526	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079d53b	891d8069b700	mov	dword ptr [0xb76980], ebx	mov-absolute-write	dword ptr [GLOBAL], ebx
base	0079d691	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079d6ab	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079d6be	891d8069b700	mov	dword ptr [0xb76980], ebx	mov-absolute-write	dword ptr [GLOBAL], ebx
base	0079d6df	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079d6ea	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079e200	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079e213	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079e21d	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079e22a	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079e234	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079e25d	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079e27c	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079e282	a38069b700	mov	dword ptr [0xb76980], eax	mov-absolute-write	dword ptr [GLOBAL], eax
base	0079e341	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079e355	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079e365	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079e71e	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079e740	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079e74f	893d8069b700	mov	dword ptr [0xb76980], edi	mov-absolute-write	dword ptr [GLOBAL], edi
base	0079e88a	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079e8a3	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079e8b6	c7058069b70000000000	mov	dword ptr [0xb76980], 0	mov-absolute-write	dword ptr [GLOBAL], 0
base	0079e8ea	8b0d8069b700	mov	ecx, dword ptr [0xb76980]	mov-absolute-read	ecx, dword ptr [GLOBAL]
base	0079e8f6	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079e946	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079e95a	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079e96a	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079eeca	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079eee3	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079eef6	c7058069b70000000000	mov	dword ptr [0xb76980], 0	mov-absolute-write	dword ptr [GLOBAL], 0
base	0079ef29	8b158069b700	mov	edx, dword ptr [0xb76980]	mov-absolute-read	edx, dword ptr [GLOBAL]
base	0079ef35	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079ef85	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079ef95	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079efa5	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	0079fed4	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079fef3	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	0079ff02	893d8069b700	mov	dword ptr [0xb76980], edi	mov-absolute-write	dword ptr [GLOBAL], edi
base	007a2c75	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	007a2c88	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	007a2c92	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	007a2c9f	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	007a2ca9	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	007a2cd2	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	007a2cf1	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	007a2cf7	a38069b700	mov	dword ptr [0xb76980], eax	mov-absolute-write	dword ptr [GLOBAL], eax
base	007a2db6	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	007a2dca	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	007a2dda	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	007aa10b	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	007aa12e	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	007aa150	8b0d8069b700	mov	ecx, dword ptr [0xb76980]	mov-absolute-read	ecx, dword ptr [GLOBAL]
base	007aa179	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	007aa188	a38069b700	mov	dword ptr [0xb76980], eax	mov-absolute-write	dword ptr [GLOBAL], eax
base	007aa1c7	8b0d8069b700	mov	ecx, dword ptr [0xb76980]	mov-absolute-read	ecx, dword ptr [GLOBAL]
base	007ac294	8b0d8069b700	mov	ecx, dword ptr [0xb76980]	mov-absolute-read	ecx, dword ptr [GLOBAL]
base	007ac2a3	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	007ac36a	a18069b700	mov	eax, dword ptr [0xb76980]	mov-absolute-read	eax, dword ptr [GLOBAL]
base	007ac37a	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
base	007ac38a	b98069b700	mov	ecx, 0xb76980	other	ecx, IMM
sibling	0077c951	a38869b700	mov	dword ptr [0xb76988], eax	mov-absolute-write	dword ptr [GLOBAL], eax
sibling	0077c96c	a18869b700	mov	eax, dword ptr [0xb76988]	mov-absolute-read	eax, dword ptr [GLOBAL]
sibling	0077c983	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	00787b8e	a18869b700	mov	eax, dword ptr [0xb76988]	mov-absolute-read	eax, dword ptr [GLOBAL]
sibling	0079c3ec	a18869b700	mov	eax, dword ptr [0xb76988]	mov-absolute-read	eax, dword ptr [GLOBAL]
sibling	0079c410	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	0079c427	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	0079c487	8b358869b700	mov	esi, dword ptr [0xb76988]	mov-absolute-read	esi, dword ptr [GLOBAL]
sibling	0079c4a0	8b358869b700	mov	esi, dword ptr [0xb76988]	mov-absolute-read	esi, dword ptr [GLOBAL]
sibling	0079c4af	892d8869b700	mov	dword ptr [0xb76988], ebp	mov-absolute-write	dword ptr [GLOBAL], ebp
sibling	0079c73a	a18869b700	mov	eax, dword ptr [0xb76988]	mov-absolute-read	eax, dword ptr [GLOBAL]
sibling	0079c759	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	0079c840	a18869b700	mov	eax, dword ptr [0xb76988]	mov-absolute-read	eax, dword ptr [GLOBAL]
sibling	0079ca04	a18869b700	mov	eax, dword ptr [0xb76988]	mov-absolute-read	eax, dword ptr [GLOBAL]
sibling	0079ca23	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	0079cb0a	a18869b700	mov	eax, dword ptr [0xb76988]	mov-absolute-read	eax, dword ptr [GLOBAL]
sibling	0079ceec	a18869b700	mov	eax, dword ptr [0xb76988]	mov-absolute-read	eax, dword ptr [GLOBAL]
sibling	0079cf8a	a18869b700	mov	eax, dword ptr [0xb76988]	mov-absolute-read	eax, dword ptr [GLOBAL]
sibling	0079cfa9	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	0079d024	a18869b700	mov	eax, dword ptr [0xb76988]	mov-absolute-read	eax, dword ptr [GLOBAL]
sibling	0079d044	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	0079d05d	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	0079d518	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	0079d69c	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	0079e246	a18869b700	mov	eax, dword ptr [0xb76988]	mov-absolute-read	eax, dword ptr [GLOBAL]
sibling	0079e265	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	0079e731	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	0079e895	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	0079eed5	8b158869b700	mov	edx, dword ptr [0xb76988]	mov-absolute-read	edx, dword ptr [GLOBAL]
sibling	0079fee5	a18869b700	mov	eax, dword ptr [0xb76988]	mov-absolute-read	eax, dword ptr [GLOBAL]
sibling	007a2cbb	a18869b700	mov	eax, dword ptr [0xb76988]	mov-absolute-read	eax, dword ptr [GLOBAL]
sibling	007a2cda	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	007aa11e	a18869b700	mov	eax, dword ptr [0xb76988]	mov-absolute-read	eax, dword ptr [GLOBAL]
sibling	007aa142	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	007aa162	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	mov-absolute-read	ecx, dword ptr [GLOBAL]
sibling	007aa1b8	8b358869b700	mov	esi, dword ptr [0xb76988]	mov-absolute-read	esi, dword ptr [GLOBAL]
sibling	007aa1d1	8b358869b700	mov	esi, dword ptr [0xb76988]	mov-absolute-read	esi, dword ptr [GLOBAL]
sibling	007aa1e0	891d8869b700	mov	dword ptr [0xb76988], ebx	mov-absolute-write	dword ptr [GLOBAL], ebx

## Ret-bounded windows containing both slots
Window definition: (prev_ret, next_ret] from consecutive ret rows; start=prev_ret+1, end=next_ret.
shared_window_count	16
shared_windows_with_reads_of_both	15
addr_out_of_window_errors	0
WINDOW	start	0077c93e	end	0077c95c	rows	2
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	0077c947	a38069b700	mov	dword ptr [0xb76980], eax	base	mov-absolute-write	dword ptr [GLOBAL], eax
  ROW	0077c951	a38869b700	mov	dword ptr [0xb76988], eax	sibling	mov-absolute-write	dword ptr [GLOBAL], eax
WINDOW	start	0077c95d	end	0077c99d	rows	5
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	0077c960	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0077c96c	a18869b700	mov	eax, dword ptr [0xb76988]	sibling	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0077c979	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0077c983	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0077c989	c7058069b70000000000	mov	dword ptr [0xb76980], 0	base	mov-absolute-write	dword ptr [GLOBAL], 0
WINDOW	start	0078776a	end	0078814f	rows	4
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	00787b7d	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	00787b8e	a18869b700	mov	eax, dword ptr [0xb76988]	sibling	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	00787b9c	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	00787bab	891d8069b700	mov	dword ptr [0xb76980], ebx	base	mov-absolute-write	dword ptr [GLOBAL], ebx
WINDOW	start	0079c395	end	0079c51b	rows	12
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	0079c3d6	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079c3ec	a18869b700	mov	eax, dword ptr [0xb76988]	sibling	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079c3fc	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079c410	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0079c41e	8b1d8069b700	mov	ebx, dword ptr [0xb76980]	base	mov-absolute-read	ebx, dword ptr [GLOBAL]
  ROW	0079c427	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0079c447	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079c456	a38069b700	mov	dword ptr [0xb76980], eax	base	mov-absolute-write	dword ptr [GLOBAL], eax
  ROW	0079c487	8b358869b700	mov	esi, dword ptr [0xb76988]	sibling	mov-absolute-read	esi, dword ptr [GLOBAL]
  ROW	0079c496	8b0d8069b700	mov	ecx, dword ptr [0xb76980]	base	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0079c4a0	8b358869b700	mov	esi, dword ptr [0xb76988]	sibling	mov-absolute-read	esi, dword ptr [GLOBAL]
  ROW	0079c4af	892d8869b700	mov	dword ptr [0xb76988], ebp	sibling	mov-absolute-write	dword ptr [GLOBAL], ebp
WINDOW	start	0079c649	end	0079c8c4	rows	13
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	0079c6f4	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079c707	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	0079c711	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079c71e	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	0079c728	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079c73a	a18869b700	mov	eax, dword ptr [0xb76988]	sibling	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079c751	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079c759	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0079c770	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079c776	a38069b700	mov	dword ptr [0xb76980], eax	base	mov-absolute-write	dword ptr [GLOBAL], eax
  ROW	0079c835	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079c840	a18869b700	mov	eax, dword ptr [0xb76988]	sibling	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079c850	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
WINDOW	start	0079c8c5	end	0079cb98	rows	13
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	0079c9be	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079c9d1	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	0079c9db	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079c9e8	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	0079c9f2	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079ca04	a18869b700	mov	eax, dword ptr [0xb76988]	sibling	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079ca1b	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079ca23	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0079ca3a	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079ca40	a38069b700	mov	dword ptr [0xb76980], eax	base	mov-absolute-write	dword ptr [GLOBAL], eax
  ROW	0079caff	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079cb0a	a18869b700	mov	eax, dword ptr [0xb76988]	sibling	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079cb1a	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
WINDOW	start	0079cee1	end	0079d100	rows	23
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	0079cee1	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079ceec	a18869b700	mov	eax, dword ptr [0xb76988]	sibling	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079cef9	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079cf0c	c7058069b70000000000	mov	dword ptr [0xb76980], 0	base	mov-absolute-write	dword ptr [GLOBAL], 0
  ROW	0079cf44	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079cf57	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	0079cf61	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079cf6e	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	0079cf78	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079cf8a	a18869b700	mov	eax, dword ptr [0xb76988]	sibling	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079cfa1	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079cfa9	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0079cfc0	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079cfca	a38069b700	mov	dword ptr [0xb76980], eax	base	mov-absolute-write	dword ptr [GLOBAL], eax
  ROW	0079d015	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079d024	a18869b700	mov	eax, dword ptr [0xb76988]	sibling	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079d034	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079d044	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0079d054	8b3d8069b700	mov	edi, dword ptr [0xb76980]	base	mov-absolute-read	edi, dword ptr [GLOBAL]
  ROW	0079d05d	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0079d07d	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079d086	a38069b700	mov	dword ptr [0xb76980], eax	base	mov-absolute-write	dword ptr [GLOBAL], eax
  ROW	0079d097	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
WINDOW	start	0079d4db	end	0079d690	rows	4
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	0079d507	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079d518	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0079d526	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079d53b	891d8069b700	mov	dword ptr [0xb76980], ebx	base	mov-absolute-write	dword ptr [GLOBAL], ebx
WINDOW	start	0079d691	end	0079d714	rows	6
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	0079d691	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079d69c	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0079d6ab	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079d6be	891d8069b700	mov	dword ptr [0xb76980], ebx	base	mov-absolute-write	dword ptr [GLOBAL], ebx
  ROW	0079d6df	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079d6ea	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
WINDOW	start	0079e0a2	end	0079e40e	rows	13
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	0079e200	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079e213	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	0079e21d	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079e22a	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	0079e234	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079e246	a18869b700	mov	eax, dword ptr [0xb76988]	sibling	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079e25d	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079e265	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0079e27c	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079e282	a38069b700	mov	dword ptr [0xb76980], eax	base	mov-absolute-write	dword ptr [GLOBAL], eax
  ROW	0079e341	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079e355	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	0079e365	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
WINDOW	start	0079e60a	end	0079e7fe	rows	4
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	0079e71e	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079e731	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0079e740	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079e74f	893d8069b700	mov	dword ptr [0xb76980], edi	base	mov-absolute-write	dword ptr [GLOBAL], edi
WINDOW	start	0079e888	end	0079e9d6	rows	9
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	0079e88a	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079e895	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0079e8a3	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079e8b6	c7058069b70000000000	mov	dword ptr [0xb76980], 0	base	mov-absolute-write	dword ptr [GLOBAL], 0
  ROW	0079e8ea	8b0d8069b700	mov	ecx, dword ptr [0xb76980]	base	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	0079e8f6	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	0079e946	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079e95a	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	0079e96a	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
WINDOW	start	0079ee85	end	0079f024	rows	9
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	0079eeca	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079eed5	8b158869b700	mov	edx, dword ptr [0xb76988]	sibling	mov-absolute-read	edx, dword ptr [GLOBAL]
  ROW	0079eee3	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079eef6	c7058069b70000000000	mov	dword ptr [0xb76980], 0	base	mov-absolute-write	dword ptr [GLOBAL], 0
  ROW	0079ef29	8b158069b700	mov	edx, dword ptr [0xb76980]	base	mov-absolute-read	edx, dword ptr [GLOBAL]
  ROW	0079ef35	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	0079ef85	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079ef95	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	0079efa5	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
WINDOW	start	0079fe44	end	007a042d	rows	4
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	0079fed4	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079fee5	a18869b700	mov	eax, dword ptr [0xb76988]	sibling	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079fef3	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	0079ff02	893d8069b700	mov	dword ptr [0xb76980], edi	base	mov-absolute-write	dword ptr [GLOBAL], edi
WINDOW	start	007a2b64	end	007a2e6c	rows	13
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	007a2c75	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	007a2c88	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	007a2c92	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	007a2c9f	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	007a2ca9	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	007a2cbb	a18869b700	mov	eax, dword ptr [0xb76988]	sibling	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	007a2cd2	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	007a2cda	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	007a2cf1	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	007a2cf7	a38069b700	mov	dword ptr [0xb76980], eax	base	mov-absolute-write	dword ptr [GLOBAL], eax
  ROW	007a2db6	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	007a2dca	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
  ROW	007a2dda	b98069b700	mov	ecx, 0xb76980	base	other	ecx, IMM
WINDOW	start	007a996b	end	007aa25a	rows	12
  ROW	addr	bytes	mnemonic	operands	slot	classification	normalized
  ROW	007aa10b	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	007aa11e	a18869b700	mov	eax, dword ptr [0xb76988]	sibling	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	007aa12e	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	007aa142	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	007aa150	8b0d8069b700	mov	ecx, dword ptr [0xb76980]	base	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	007aa162	8b0d8869b700	mov	ecx, dword ptr [0xb76988]	sibling	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	007aa179	a18069b700	mov	eax, dword ptr [0xb76980]	base	mov-absolute-read	eax, dword ptr [GLOBAL]
  ROW	007aa188	a38069b700	mov	dword ptr [0xb76980], eax	base	mov-absolute-write	dword ptr [GLOBAL], eax
  ROW	007aa1b8	8b358869b700	mov	esi, dword ptr [0xb76988]	sibling	mov-absolute-read	esi, dword ptr [GLOBAL]
  ROW	007aa1c7	8b0d8069b700	mov	ecx, dword ptr [0xb76980]	base	mov-absolute-read	ecx, dword ptr [GLOBAL]
  ROW	007aa1d1	8b358869b700	mov	esi, dword ptr [0xb76988]	sibling	mov-absolute-read	esi, dword ptr [GLOBAL]
  ROW	007aa1e0	891d8869b700	mov	dword ptr [0xb76988], ebx	sibling	mov-absolute-write	dword ptr [GLOBAL], ebx

## Fake controls
fake_base	0x00b73709
fake_sibling	0x00b7370c
fake_sibling_disclosure	VA_has_3_real_exact_4byte_rows_in_this_corpus;zero_expectation_not_met
fake_classification_mode	fake_mov_abs_zzz
control_fake_classification_zero	True
fake_threshold	30
control_fake_threshold_unreachable	True
fake_controls_all_pass	False
control_fake_sibling_zero_expectation	False
control_deviation_note	fake_sibling_zero_expectation_failed;3_real_rows_at_a_different_VA;method_applied_uniformly;selection_and_verdict_unaffected
core_controls_all_pass	True
fake_sibling_exact_rows	3
fake_row	slot	addr	bytes	mnemonic	operands	classification	normalized
fake_row	fake_sibling	0077c82c	a30c37b700	mov	dword ptr [0xb7370c], eax	mov-absolute-write	dword ptr [GLOBAL], eax
fake_row	fake_sibling	00797f81	3b350c37b700	cmp	esi, dword ptr [0xb7370c]	other	esi, dword ptr [GLOBAL]
fake_row	fake_sibling	00797f93	8b150c37b700	mov	edx, dword ptr [0xb7370c]	mov-absolute-read	edx, dword ptr [GLOBAL]

## Controls and verdict basis
control	input_hashes	True
control	row_count	True
control	parse_failures_zero	True
control	pe_section_membership	True
control	fake_base_zero	True
control	fake_classification_zero	True
control	fake_threshold_unreachable	True
control	fake_sibling_zero_expectation	False
VERDICT	H2
verdict_basis	static_xref_rows_and_PE_sections_only;no_runtime_claim;no_branch_taken_claim
h1_sibling_xrefs_at_least_base	False
h1_window_reads_both	True
h2_fewer_sibling_xrefs	True
note	no runtime claim, no branch-taken claim, no invented object or class name; address-based labels only
