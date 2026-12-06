S323 R5 CARD A SUMMARY
VERDICT H1
VERDICT_REASON additional_base_esi_hits_outside_parent_or_base_esi_reads_or_extra_base_esi_hits
QUESTION outside_strict_parent_body_0x665647_0x667a26 base_esi_displacements_0x10_0x14_0x13e8_0x13ec_reads_or_writes
HASH tsv_expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
HASH tsv_actual=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
HASH tsv_match=yes
HASH pe_expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
HASH pe_actual=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
HASH pe_match=yes
HASH result_sha256=f97a9f394e808cae3be8d251fe7b9e4d345ad6cfcd25d71f2d4c2b406a7449c4
HASH summary_sha256=excluded_self_referential
HASH expectations_supplied=2 matched=2 not_applicable=result_and_summary_have_no_supplied_expectation
COUNT physical_lines=1392706 expected=1392706 match=yes parse_failures=0
COUNT esi_hits_total=3769 esi_writes=1623 esi_reads=1939 esi_other=207 esi_outside_parent=3765
COUNT non_esi_hits_total=33643 non_esi_writes=10237 non_esi_reads=15843 non_esi_other=7563
COUNT disp=0x10 esi_write=1226 esi_read=1213 esi_other=105 non_esi_write=5567 non_esi_read=9600 non_esi_other=3583 esi_outside_total=2543
COUNT disp=0x14 esi_write=395 esi_read=724 esi_other=101 non_esi_write=4670 non_esi_read=6243 non_esi_other=3980 esi_outside_total=1219
COUNT disp=0x13e8 esi_write=1 esi_read=1 esi_other=1 non_esi_write=0 non_esi_read=0 non_esi_other=0 esi_outside_total=2
COUNT disp=0x13ec esi_write=1 esi_read=1 esi_other=0 non_esi_write=0 non_esi_read=0 non_esi_other=0 esi_outside_total=1
EXACT_TARGETS
target	va=0x66567c	exp_disp=0x10	found=1	unique=yes	bytes=895e10	mnemonic=mov	operands=dword ptr [esi + 0x10], ebx	class=write	in_parent=yes	esi_bracket_matches=1	expected_prefix=89 46 with modrm c7-mask 46	prefix_ok=yes	match=yes
target	va=0x66567f	exp_disp=0x14	found=1	unique=yes	bytes=895e14	mnemonic=mov	operands=dword ptr [esi + 0x14], ebx	class=write	in_parent=yes	esi_bracket_matches=1	expected_prefix=89 46 with modrm c7-mask 46	prefix_ok=yes	match=yes
target	va=0x66714a	exp_disp=0x13e8	found=1	unique=yes	bytes=899ee8130000	mnemonic=mov	operands=dword ptr [esi + 0x13e8], ebx	class=write	in_parent=yes	esi_bracket_matches=1	expected_prefix=89 86 with modrm c7-mask 86	prefix_ok=yes	match=yes
target	va=0x667157	exp_disp=0x13ec	found=1	unique=yes	bytes=89aeec130000	mnemonic=mov	operands=dword ptr [esi + 0x13ec], ebp	class=write	in_parent=yes	esi_bracket_matches=1	expected_prefix=89 86 with modrm c7-mask 86	prefix_ok=yes	match=yes
PE_ANCHORS
anchor	target	va=0x66567c	file_offset=0x26567c	rva=0x26567c	section=.text	dword0=0x89105e89	bytes=89 5e 10 89 5e 14 89 46 18 89 5e 20 c7 46 24 00 00 f0 3f c7 46 28 11 11 11 11 b8 e8 03 00 00 c7
anchor	target	va=0x66567f	file_offset=0x26567f	rva=0x26567f	section=.text	dword0=0x89145e89	bytes=89 5e 14 89 46 18 89 5e 20 c7 46 24 00 00 f0 3f c7 46 28 11 11 11 11 b8 e8 03 00 00 c7 46 2c 11
anchor	target	va=0x66714a	file_offset=0x26714a	rva=0x26714a	section=.text	dword0=0x13e89e89	bytes=89 9e e8 13 00 00 8d 8e f0 13 00 00 53 89 ae ec 13 00 00 e8 4e 0c e1 ff c7 86 f0 13 00 00 d8 4d
anchor	target	va=0x667157	file_offset=0x267157	rva=0x267157	section=.text	dword0=0x13ecae89	bytes=89 ae ec 13 00 00 e8 4e 0c e1 ff c7 86 f0 13 00 00 d8 4d 7e 00 89 9e 10 14 00 00 89 9e 14 14 00
anchor	negative_control	va=0x66567d	file_offset=0x26567d	rva=0x26567d	section=.text	dword0=0x5e89105e	bytes=5e 10 89 5e 14 89 46 18 89 5e 20 c7 46 24 00 00 f0 3f c7 46 28 11 11 11 11 b8 e8 03 00 00 c7 46
anchor	negative_control	va=0x665680	file_offset=0x265680	rva=0x265680	section=.text	dword0=0x4689145e	bytes=5e 14 89 46 18 89 5e 20 c7 46 24 00 00 f0 3f c7 46 28 11 11 11 11 b8 e8 03 00 00 c7 46 2c 11 11
anchor	negative_control	va=0x66714b	file_offset=0x26714b	rva=0x26714b	section=.text	dword0=0x0013e89e	bytes=9e e8 13 00 00 8d 8e f0 13 00 00 53 89 ae ec 13 00 00 e8 4e 0c e1 ff c7 86 f0 13 00 00 d8 4d 7e
anchor	negative_control	va=0x667158	file_offset=0x267158	rva=0x267158	section=.text	dword0=0x0013ecae	bytes=ae ec 13 00 00 e8 4e 0c e1 ff c7 86 f0 13 00 00 d8 4d 7e 00 89 9e 10 14 00 00 89 9e 14 14 00 00
POSITIVE_CONTROLS tsv_hash=yes pe_hash=yes image_base=yes row_count=yes parse_zero=yes target_unique=yes target_exact=yes pe_anchors=yes
NEGATIVE_CONTROLS fake_absent=yes esi_outside=3765 esi_reads=1939 output_cr_count=0 output_backtick_count=0 check=prewrite_asserted
TURN_BUDGET requested=80 actual=not_available_to_artifact
