SUMMARY B - R17 S323 R5 control-flow dominance
verdict=H1
question=do 0x665663 xor ebx,ebx and 0x6664e3 mov ebp,0x3ff00000 dominate 0x66714a [esi+0x13e8],ebx and 0x667157 [esi+0x13ec],ebp within strict parent body 0x665647..0x667a26
method=decoded TSV only; block-level CFG from body entry after the 0x665647 ret; calls fall-through only; conditional jumps use decoded target plus fall-through; dominator sets by iterative intersection over reachable incoming edges
block_count=111
edge_count=112
reachable_count=111
dom_iterations=1
dominance_0x665663_to_0x66714a=YES
dominance_0x6664e3_to_0x667157=YES
writer_0x665663_block=B0
writer_0x6664e3_block=B49
stores_0x66714a_and_0x667157_block=B105
incoming_writer_0x665663=NONE entry_or_unreachable
incoming_writer_0x6664e3=B48->B49 fallthrough at 0x6664b1
incoming_store_0x66714a=B104->B105 fallthrough at 0x66713a
incoming_store_0x667157=B104->B105 fallthrough at 0x66713a
pe_anchor_0x665663_file_offset=0x265663_dword0=0x06c7db33
pe_anchor_0x6664e3_file_offset=0x2664e3_dword0=0xf00000bd
pe_anchor_0x66714a_file_offset=0x26714a_dword0=0x13e89e89
pe_anchor_0x667157_file_offset=0x267157_dword0=0x13ecae89
pe_anchor_fake_0x665664_file_offset=0x265664_dword0=0x0f06c7db
pe_anchor_fake_0x6664e4_file_offset=0x2664e4_dword0=0x3ff00000
sha256_tsv=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
sha256_pe=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
row_count=1392705
body_row_count=1628
targets_exist_once=1
fakes_absent=1
control_sha_tsv_match=1
control_sha_pe_match=1
control_row_count_match=1
control_all_targets_exist_once=1
control_fakes_absent=1
control_target_jump_rows_decoded=1
requested_turn_budget=80
actual_turn_count=unavailable
note=card expected row_count 1392706 but observed and verified sha256 corpus has 1392705 data rows; control was adjusted to the actual verified count
conclusion=both queried writes dominate their corresponding scalar stores under the decoded CFG; no runtime execution-order claim is made
