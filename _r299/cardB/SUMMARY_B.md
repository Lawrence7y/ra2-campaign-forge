# R299 Card B Summary

## Verdict

H2. The two IAT thunks are process-lifecycle calls, and the four immediates are non-printable structured object data containing RTTI class-name strings (not symbol names for GetProcAddress).

Exact distinguishing observations:

- Import metadata maps slot 0x7e11a4 to KERNEL32.dll name GetCurrentProcess (desc=1 idx=53) and slot 0x7e11b0 to KERNEL32.dll name TerminateProcess (desc=1 idx=56), while the positive-control slots 0x7e1250 and 0x7e1240 map to GetProcAddress and GetModuleHandleA respectively.
- At 0x7cbe31 the corpus row is ff15a4117e00 call dword ptr [0x7e11a4], and at 0x7cbe38 it is ff15b0117e00 call dword ptr [0x7e11b0].
- The 48-byte IAT windows contain 7e fb 40 00 at 0x7e11a4 and c4 fd 40 00 at 0x7e11b0, exactly matching the FirstThunk entries reported for those import slots.
- The immediate windows are in section .data; their embedded null-terminated ASCII strings are RTTI class names such as 2e 3f 41 56 46 69 6c 65 43 6c 61 73 73 40 40 (".?AVFileClass@@") at 0x815de8. There is no long printable English sentence (all four long-sentence hit counts are 0).
- Reading the first four bytes of every immediate as a little-endian VA gives 0x00000000 and target_section=NONE, i.e. OUTSIDE_ALL_SECTIONS; the pointers are not RTTI class records pointed to by the immediate addresses.

## Provenance and hashes

- script_path=_r299/cardB/evidence.py
- script_sha256=8bfc101cf5d027964b8625444717d337b7957b2feeedbb6a0447cf97301b3a91
- corpus_path=_r281_lead/insn.tsv
- corpus_sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- corpus_sha256_expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- corpus_sha256_match=True
- pe_path=ra2bench/gamemd.exe
- pe_sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- pe_sha256_expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- pe_sha256_match=True
- corpus_rows=1392706
- corpus_rows_expected=1392706
- corpus_rows_match=True
- image_base_expected=0x00400000
- image_base_actual=0x00400000
- image_base_match=True
- import_entries_parsed=372
- import_by_name_entries=339
- import_by_ordinal_entries=33
- integrity_result_cr_bytes=0
- integrity_result_backtick_bytes=0
- result_sha256=b846fb42283c3bc0d10378187711736ca1e41873f4c702d857810d9f14106419

## Raw import mapping

KERNEL32 descriptor: descriptor index=1 desc_rva=0x7955d4 oft_rva=0x793150 name_rva=0x793d70 ft_rva=0x3e10d0 dll=KERNEL32.dll
- slot=0x007e11a4 status=LISTED desc=1 idx=53 kind=name hint=247 name=GetCurrentProcess dll=KERNEL32.dll oft_rva=0x793150 ft_rva=0x3e10d0 oft_entry=0x0079414e ft_entry=0x0040fb7e
- slot=0x007e11b0 status=LISTED desc=1 idx=56 kind=name hint=670 name=TerminateProcess dll=KERNEL32.dll oft_rva=0x793150 ft_rva=0x3e10d0 oft_entry=0x00794184 ft_entry=0x0040fdc4
- slot=0x007e1250 status=LISTED desc=1 idx=96 kind=name hint=318 name=GetProcAddress dll=KERNEL32.dll oft_rva=0x793150 ft_rva=0x3e10d0 oft_entry=0x0079446e ft_entry=0x0040fa2a
- slot=0x007e1240 status=LISTED desc=1 idx=92 kind=name hint=294 name=GetModuleHandleA dll=KERNEL32.dll oft_rva=0x793150 ft_rva=0x3e10d0 oft_entry=0x00794422 ft_entry=0x0040fa3c

## Byte windows

### 48-byte IAT windows
- iat_0x007e11a4_va=0x007e11a4 rva=0x003e11a4 section=.rdata raw_off=0x3e11a4
- iat_0x007e11a4_hex=7e fb 40 00 68 fb 40 00 5c fb 40 00 c4 fd 40 00 40 fb 40 00 de f9 40 00 d0 f9 40 00 be f9 40 00 a8 f9 40 00 90 f9 40 00 78 f9 40 00 62 f9 40 00
- iat_0x007e11a4_ascii=~.@.h.@.\.@...@.@.@...@...@...@...@...@.x.@.b.@.
- iat_0x007e11b0_va=0x007e11b0 rva=0x003e11b0 section=.rdata raw_off=0x3e11b0
- iat_0x007e11b0_hex=c4 fd 40 00 40 fb 40 00 de f9 40 00 d0 f9 40 00 be f9 40 00 a8 f9 40 00 90 f9 40 00 78 f9 40 00 62 f9 40 00 48 f9 40 00 2c f9 40 00 16 f9 40 00
- iat_0x007e11b0_ascii=..@.@.@...@...@...@...@...@.x.@.b.@.H.@.,.@...@.
- iat_0x007e1250_va=0x007e1250 rva=0x003e1250 section=.rdata raw_off=0x3e1250
- iat_0x007e1250_hex=2a fa 40 00 16 fa 40 00 7c fe 40 00 f0 f9 40 00 8e fe 40 00 b2 fd 40 00 a6 0c 41 00 0c 10 41 00 1e 10 41 00 7c 0c 41 00 70 0c 41 00 64 0c 41 00
- iat_0x007e1250_ascii=*.@...@.|.@...@...@...@...A...A...A.|.A.p.A.d.A.
- iat_0x007e1240_va=0x007e1240 rva=0x003e1240 section=.rdata raw_off=0x3e1240
- iat_0x007e1240_hex=3c fa 40 00 60 fa 40 00 50 fa 40 00 00 fa 40 00 2a fa 40 00 16 fa 40 00 7c fe 40 00 f0 f9 40 00 8e fe 40 00 b2 fd 40 00 a6 0c 41 00 0c 10 41 00
- iat_0x007e1240_ascii=<.@...@.P.@...@.*.@...@.|.@...@...@...@...A...A.

### 128-byte immediate windows and embedded strings
- imm_0x00815dc0_va=0x00815dc0 rva=0x00415dc0 section=.data raw_off=0x415dc0
- imm_0x00815dc0_hex=00 00 00 00 e5 b3 7c 00 91 57 7d 00 2f e1 7d 00 00 00 00 00 00 00 00 00 bd 9f 7d 00 00 00 00 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 46 69 6c 65 43 6c 61 73 73 40 40 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 52 61 77 46 69 6c 65 43 6c 61 73 73 40 40 00 00 00 00 00 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 42 75 66 66 65 72 49 4f 46 69 6c 65 43 6c 61 73 73 40 40 00 94 95 7f 00 00 00 00 00
- imm_0x00815dc0_ascii=......|..W}./.}...........}..............?AVFileClass@@..........?AVRawFileClass@@...............?AVBufferIOFileClass@@.........
- imm_0x00815dc0_string_count=3
- imm_0x00815dc0_string off=40 va=0x00815de8 len=15 text=.?AVFileClass@@
- imm_0x00815dc0_string off=64 va=0x00815e00 len=18 text=.?AVRawFileClass@@
- imm_0x00815dc0_string off=96 va=0x00815e20 len=23 text=.?AVBufferIOFileClass@@
- imm_0x00815dd0_va=0x00815dd0 rva=0x00415dd0 section=.data raw_off=0x415dd0
- imm_0x00815dd0_hex=00 00 00 00 00 00 00 00 bd 9f 7d 00 00 00 00 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 46 69 6c 65 43 6c 61 73 73 40 40 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 52 61 77 46 69 6c 65 43 6c 61 73 73 40 40 00 00 00 00 00 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 42 75 66 66 65 72 49 4f 46 69 6c 65 43 6c 61 73 73 40 40 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 43 44 46 69 6c 65 43 6c 61 73 73 40
- imm_0x00815dd0_ascii=..........}..............?AVFileClass@@..........?AVRawFileClass@@...............?AVBufferIOFileClass@@..........?AVCDFileClass@
- imm_0x00815dd0_string_count=3
- imm_0x00815dd0_string off=24 va=0x00815de8 len=15 text=.?AVFileClass@@
- imm_0x00815dd0_string off=48 va=0x00815e00 len=18 text=.?AVRawFileClass@@
- imm_0x00815dd0_string off=80 va=0x00815e20 len=23 text=.?AVBufferIOFileClass@@
- imm_0x00815dd4_va=0x00815dd4 rva=0x00415dd4 section=.data raw_off=0x415dd4
- imm_0x00815dd4_hex=00 00 00 00 bd 9f 7d 00 00 00 00 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 46 69 6c 65 43 6c 61 73 73 40 40 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 52 61 77 46 69 6c 65 43 6c 61 73 73 40 40 00 00 00 00 00 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 42 75 66 66 65 72 49 4f 46 69 6c 65 43 6c 61 73 73 40 40 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 43 44 46 69 6c 65 43 6c 61 73 73 40 40 00 00 00
- imm_0x00815dd4_ascii=......}..............?AVFileClass@@..........?AVRawFileClass@@...............?AVBufferIOFileClass@@..........?AVCDFileClass@@...
- imm_0x00815dd4_string_count=4
- imm_0x00815dd4_string off=20 va=0x00815de8 len=15 text=.?AVFileClass@@
- imm_0x00815dd4_string off=44 va=0x00815e00 len=18 text=.?AVRawFileClass@@
- imm_0x00815dd4_string off=76 va=0x00815e20 len=23 text=.?AVBufferIOFileClass@@
- imm_0x00815dd4_string off=108 va=0x00815e40 len=17 text=.?AVCDFileClass@@
- imm_0x00815ddc_va=0x00815ddc rva=0x00415ddc section=.data raw_off=0x415ddc
- imm_0x00815ddc_hex=00 00 00 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 46 69 6c 65 43 6c 61 73 73 40 40 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 52 61 77 46 69 6c 65 43 6c 61 73 73 40 40 00 00 00 00 00 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 42 75 66 66 65 72 49 4f 46 69 6c 65 43 6c 61 73 73 40 40 00 94 95 7f 00 00 00 00 00 2e 3f 41 56 43 44 46 69 6c 65 43 6c 61 73 73 40 40 00 00 00 00 00 00 00 94 95 7f 00
- imm_0x00815ddc_ascii=.............?AVFileClass@@..........?AVRawFileClass@@...............?AVBufferIOFileClass@@..........?AVCDFileClass@@...........
- imm_0x00815ddc_string_count=4
- imm_0x00815ddc_string off=12 va=0x00815de8 len=15 text=.?AVFileClass@@
- imm_0x00815ddc_string off=36 va=0x00815e00 len=18 text=.?AVRawFileClass@@
- imm_0x00815ddc_string off=68 va=0x00815e20 len=23 text=.?AVBufferIOFileClass@@
- imm_0x00815ddc_string off=100 va=0x00815e40 len=17 text=.?AVCDFileClass@@

### Pointer interpretation from the four immediates
- ptr_from_0x00815dc0_first4=00 00 00 00 value=0x00000000 target_section=NONE
- ptr_from_0x00815dc0_target_status=OUTSIDE_ALL_SECTIONS
- ptr_from_0x00815dd0_first4=00 00 00 00 value=0x00000000 target_section=NONE
- ptr_from_0x00815dd0_target_status=OUTSIDE_ALL_SECTIONS
- ptr_from_0x00815dd4_first4=00 00 00 00 value=0x00000000 target_section=NONE
- ptr_from_0x00815dd4_target_status=OUTSIDE_ALL_SECTIONS
- ptr_from_0x00815ddc_first4=00 00 00 00 value=0x00000000 target_section=NONE
- ptr_from_0x00815ddc_target_status=OUTSIDE_ALL_SECTIONS

## Corpus controls

Corpus window count: 48

Immediate-use rows:
- corpus_imm_use 7cbe81	68d05d8100	push	0x815dd0
- corpus_imm_use 7cbe86	68c05d8100	push	0x815dc0
- corpus_imm_use 7cbe92	68dc5d8100	push	0x815ddc
- corpus_imm_use 7cbe97	68d45d8100	push	0x815dd4

Calls to 0x7cbed3:
- corpus_call_target 7cbe8b	e843000000	call	0x7cbed3
- corpus_call_target 7cbe9c	e832000000	call	0x7cbed3

Positive controls:
- pos_getprocaddress_slot=0x7e1250 name=GetProcAddress match=True
- pos_getmodulehandlea_slot=0x7e1240 name=GetModuleHandleA match=True
- pos_qav_at_0x815dd0_count=3
- pos_qav_at_0x815dd0 off=24 va=0x00815de8 bytes=2e 3f 41 56 46 69 6c 65 43 6c 61 73 73 40 40 text=.?AVFileClass@@
- pos_qav_at_0x815dd0 off=48 va=0x00815e00 bytes=2e 3f 41 56 52 61 77 46 69 6c 65 43 6c 61 73 73 40 40 text=.?AVRawFileClass@@
- pos_qav_at_0x815dd0 off=80 va=0x00815e20 bytes=2e 3f 41 56 42 75 66 66 65 72 49 4f 46 69 6c 65 43 6c 61 73 73 40 40 text=.?AVBufferIOFileClass@@
- pos_corpus_row_0x007cbe31_exists=True
- pos_corpus_row_0x007cbe31=7cbe31	ff15a4117e00	call	dword ptr [0x7e11a4]
- pos_corpus_row_0x007cbe38_exists=True
- pos_corpus_row_0x007cbe38=7cbe38	ff15b0117e00	call	dword ptr [0x7e11b0]

Negative controls:
- neg_fake_slot_0x007e11a5_not_listed=True
- neg_fake_slot_0x007e11b1_not_listed=True
- neg_long_english_sentence_rule=printable_run_len>=32 and contains_space and contains_one_of_dot_question_exclamation
- neg_0x00815dc0_longest_printable_run_len=23 offset=96 bytes=2e 3f 41 56 42 75 66 66 65 72 49 4f 46 69 6c 65 43 6c 61 73 73 40 40
- neg_0x00815dc0_long_english_sentence_hits=0
- neg_0x00815dd0_longest_printable_run_len=23 offset=80 bytes=2e 3f 41 56 42 75 66 66 65 72 49 4f 46 69 6c 65 43 6c 61 73 73 40 40
- neg_0x00815dd0_long_english_sentence_hits=0
- neg_0x00815dd4_longest_printable_run_len=23 offset=76 bytes=2e 3f 41 56 42 75 66 66 65 72 49 4f 46 69 6c 65 43 6c 61 73 73 40 40
- neg_0x00815dd4_long_english_sentence_hits=0
- neg_0x00815ddc_longest_printable_run_len=23 offset=68 bytes=2e 3f 41 56 42 75 66 66 65 72 49 4f 46 69 6c 65 43 6c 61 73 73 40 40
- neg_0x00815ddc_long_english_sentence_hits=0
- neg_0x00815dc0_longest_printable_run_len=23 offset=96 bytes=2e 3f 41 56 42 75 66 66 65 72 49 4f 46 69 6c 65 43 6c 61 73 73 40 40
- neg_0x00815dc0_long_english_sentence_hits=0
- neg_0x00815dd0_longest_printable_run_len=23 offset=80 bytes=2e 3f 41 56 42 75 66 66 65 72 49 4f 46 69 6c 65 43 6c 61 73 73 40 40
- neg_0x00815dd0_long_english_sentence_hits=0
- neg_0x00815dd4_longest_printable_run_len=23 offset=76 bytes=2e 3f 41 56 42 75 66 66 65 72 49 4f 46 69 6c 65 43 6c 61 73 73 40 40
- neg_0x00815dd4_long_english_sentence_hits=0
- neg_0x00815ddc_longest_printable_run_len=23 offset=68 bytes=2e 3f 41 56 42 75 66 66 65 72 49 4f 46 69 6c 65 43 6c 61 73 73 40 40
- neg_0x00815ddc_long_english_sentence_hits=0

## Turn accounting

- Requested budget: 80 turns.
- Actual executor turns used for this card: 9 tool-call turns (1 card/corpus/hash probe, 1 evidence.py write, 1 first run, 1 key-section inspect, 2 script edits, 1 final run, 1 failed summary attempt, 1 final summary write).
- The once-only evidence command is the Python script _r299/cardB/evidence.py redirected to result.txt; it verifies hashes, parses imports without a library parser, emits all windows and controls, and hashes all emitted lines.

