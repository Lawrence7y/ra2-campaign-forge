S344 R344 CARD B SUMMARY
verdict=H2

Question: among the three E8 direct callers of 0x7cf7e8, does any caller write the 0xb78b98 array fields with cursor 0xb78b88 before or after the call, and does exactly one caller uniquely write the 0xb78b90 guard?

Answer from static evidence: no. None of the three bounded caller bodies contains a write to 0xb78b88, 0xb78b90 or 0xb78b98, and none contains a memory write attributable to a 0x14-stride record field. The only base-register displacement write at 0/4/8/12/16 in any bounded body is 0x7d0f8e: mov dword ptr [ebp + 0xc], eax, which is a stack-slot write and is explicitly classified as an H1 false positive. H2 therefore applies: the difference is not statically assignable to one of the three callers; it must reside in callee state or dynamic registers.

HYPOTHESIS DISPOSITION
H1: rejected. Zero watched-address writes and zero stride-field writes in all three bodies; the ebp+0xc writes are shared-body stack writes, not 0xb78b98 record fields.
H2: accepted. No caller contains the distinguishing field or guard write; all evidence controls pass.
H3: rejected. Ret boundaries, operands, raw bytes, PE windows and hashes were all recovered.

EXACT COUNTS
physical_line_count=1392706
parsed_rows=1392706
parse_failure_count=0
row_count_match=True
retained_window_rows bounded to VA range 0x7c0000-0x7e0000; whole corpus was still scanned once.
e8_target_count=3
e9_target_count=0
caller 0x7c9406: prev_ret=0x7c93e5, next_ret=0x7c9416, body_start=0x7c93e8, body_end=0x7c9416, instruction_count=20, ret_rows=1, tail_call_rows=0, watch_ref_count=0, watch_write_count=0, stride_field_write_count=0, raw_base_offset_write_count=0.
caller 0x7d0fd8: prev_ret=0x7d0f44, next_ret=0x7d107c, body_start=0x7d0f45, body_end=0x7d107c, instruction_count=125, ret_rows=1, tail_call_rows=5, watch_ref_count=0, watch_write_count=0, stride_field_write_count=0, raw_base_offset_write_count=1.
caller 0x7d101c: prev_ret=0x7d0f44, next_ret=0x7d107c, body_start=0x7d0f45, body_end=0x7d107c, instruction_count=125, ret_rows=1, tail_call_rows=5, watch_ref_count=0, watch_write_count=0, stride_field_write_count=0, raw_base_offset_write_count=1.
shared_body_0x7d0fd8_0x7d101c=True
distinct_writing_body_count=0
result.txt sha256=5b0ef9e10ff4622b1f5d56688858a968ce4d001c7e7cbcdf38c6e43faa8e81fc
result.txt bytes=14235, lines=413, CR=0, backticks=0.

CANDIDATE ADDRESSES AND EXACT CALL ROWS
0x7c9406: bytes=e8dd630000 rel32=25565 target=0x7cf7e8 source_line=1358412
0x7d0fd8: bytes=e80be8ffff rel32=-6133 target=0x7cf7e8 source_line=1370185
0x7d101c: bytes=e8c7e7ffff rel32=-6201 target=0x7cf7e8 source_line=1370213
Expected caller set matches exactly; no E9 row targets 0x7cf7e8.
Only raw displacement write in any body: 0x7d0f8e bytes=89450c mnemonic=mov operands=dword ptr [ebp + 0xc], eax offsets=0xc; present once in each of the two callers that share the same bounded body.

PE ANCHORS (image base 0x400000, 12-byte windows)
0x7c9406 rva=0x3c9406 file_offset=0x3c9406 pe_12=e8dd6300006a09e844460000 tsv_covered_12=e8dd6300006a09e844460000 tsv_rows=3 match=True
0x7d0fd8 rva=0x3d0fd8 file_offset=0x3d0fd8 pe_12=e80be8ffff83c41485ff7540 tsv_covered_12=e80be8ffff83c41485ff7540 tsv_rows=4 match=True
0x7d101c rva=0x3d101c file_offset=0x3d101c pe_12=e8c7e7ffff83c4146a09e82b tsv_covered_12=e8c7e7ffff83c4146a09e82bcaffff tsv_rows=4 match=True
all_pe_windows_match=True

POSITIVE CONTROLS
tsv_hash_matches=True
pe_hash_matches=True
row_count_matches=True
exactly_three_e8_callers=True
expected_callers_present=True
all_classified_mnemonics_nonempty=True
all_bodies_within_window=True

NEGATIVE CONTROLS
fake_0x7c9407_zero_rows=True
fake_0x7d0fd9_zero_rows=True
fake_0x7d101d_zero_rows=True
parse_failures_zero=True
e9_target_count_zero=True

HASHES
TSV expected sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
TSV actual   sha256=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE  expected sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
PE  actual   sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476

TURN ACCOUNTING
Requested turns: 80.
Actual assistant turns used in this run: 16.
Turns saved versus request: 64.
Only one complete TSV streaming pass was used for evidence generation; reruns of the finished script repeated the same single-pass method because the classifier was corrected after the first H3 result.

SCOPE DISCIPLINE
No gamemd.exe execution. No whole-text detail disassembly. No writes to R14_COMMON, LEAD_LOCK, LEDGER, STATUS_BOARD or BOARD_ARCHIVE. Only _r344/cardB/evidence.py, _r344/cardB/result.txt and this summary were written. No runtime execution order, dynamic state, or object identity claim is made.
