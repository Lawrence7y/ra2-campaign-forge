S323 R5 INDEPENDENT AUDIT SUMMARY
role=auditor family=hy4 provider=magpie-anthropic model=work/cn:hy4flash-free
requested_turn_budget=80 actual_tool_call_rounds=12 note=delivered_early_on_reproducible_evidence

OVERALL both executor cards AGREE with independent recomputation from the same TSV and PE. All H1 verdicts confirmed.

CARD_A verdict=AGREE claimed_verdict=H1 auditor_verdict=H1 reason=additional_base_esi_hits_outside_parent_and_base_esi_reads_present
CARD_A counts_esi_total=3769 writes=1623 reads=1939 other=207 outside_parent=3765 claimed=3769/1623/1939/207/3765 match=yes
CARD_A counts_non_esi_total=33643 writes=10237 reads=15843 other=7563 match=yes
CARD_A disp_0x10 esi_write=1226 esi_read=1213 esi_other=105 esi_outside=2543 claimed=1226/1213/105 match=yes
CARD_A disp_0x14 esi_write=395 esi_read=724 esi_other=101 esi_outside=1219 claimed=395/724/101 match=yes
CARD_A disp_0x13e8 esi_write=1 esi_read=1 esi_other=1 esi_outside=2 claimed=1/1/1 match=yes
CARD_A disp_0x13ec esi_write=1 esi_read=1 esi_other=0 esi_outside=1 claimed=1/1/0 match=yes
CARD_A four_targets found_once_each yes addresses=0x66567c,0x66567f,0x66714a,0x667157 all_class=write all_in_parent=yes all_bytes_match=yes
CARD_A fake_controls fake_addresses=0x66567d,0x665680,0x66714b,0x667158 found=none absent=yes
CARD_A outside_parent_hits_first_three
CARD_A 0x13e8 hit1 addr=0x66fe0c bytes=8b96e8130000 mnemonic=mov operands=edx, dword ptr [esi + 0x13e8] class=read
CARD_A 0x13e8 hit2 addr=0x66fe26 bytes=dd9ee8130000 mnemonic=fstp operands=qword ptr [esi + 0x13e8] class=unknown_other_by_executor memory_store_under_strict_semantics
CARD_A 0x13e8 hit3 none_total_outside=2
CARD_A 0x13ec hit1 addr=0x66fe06 bytes=8b8eec130000 mnemonic=mov operands=ecx, dword ptr [esi + 0x13ec] class=read
CARD_A 0x13ec hit2 none_total_outside=1
CARD_A 0x13ec hit3 none_total_outside=1
CARD_A classification_note executor uses replica classifier where x87 fstp is other; strict memory-store semantics raise 0x13e8 outside write count from 1 to 2 and lower other from 1 to 0. H1 unchanged, reinforces claim. Other-bucket mnemonics counted lea:142 fstp:26 fld:21 fadd:7 fcomp:3 fmul:2 inc:2 others:5.

CARD_B verdict=AGREE claimed_verdict=H1 auditor_verdict=H1 reason=both_queried_writes_dominate_their_stores_under_the_decoded_CFG
CARD_B counts body_rows_including_first=1628 body_rows_after_excluding_first_ret=1627
CARD_B entry_exclusion first_body_row=0x665647 bytes=c20400 mnemonic=ret operands=4 correctly_excluded=yes analyzed_entry=0x66564a
CARD_B block_count=111 claimed=111 match=yes edge_count=112 claimed=112 match=yes reachable=111 claimed=111 match=yes dom_iterations=1
CARD_B dominance 0x665663_to_0x66714a=YES claimed=YES match=yes writer_block=B0 store_block=B105 incoming_store_edge=B104->B105 fallthrough at 0x66713a
CARD_B dominance 0x6664e3_to_0x667157=YES claimed=YES match=yes writer_block=B49 store_block=B105 incoming_store_edge=B104->B105 fallthrough at 0x66713a
CARD_B incoming_writer 0x665663=NONE entry_block 0x6664e3=B48->B49 fallthrough at 0x6664b1
CARD_B jump_rows=2 jump1=0x6678a8 jne target=0x66789b in_body=yes jump2=0x667a1b jne target=0x667a0f in_body=yes both_targets_exist=yes
CARD_B call_or_ret_rows=107 direct_call_targets_inside_body=0 calls_split_blocks_but_fallthrough_only=yes indirect_targets_not_traversed=yes
CARD_B structural_note body_address_sequence_strictly_ascending=yes edges_equals_blocks_minus_one_plus_two_jump_edges=yes CFG_is_linear_chain_plus_two_back_edges near_function_end. The dominator intersection is computed correctly and yields YES, but because the decoded body has no branches between the writers and the stores, the result is equivalent to linear address order. No runtime execution-order claim is made. This is a scope observation, not a disagreement.
CARD_B call_target_variation adding_intra_body_call_targets_as_entries yields blocks=111 edges=112 reachable=111 unchanged because no direct call target lies inside the body.
CARD_B rowcount_note executor row_count=1392705 because it treats first TSV line as a header; physical line count is 1392706. Both counts independently verified and are consistent with the stated semantics. First line is 401000 53 push ebx which is a real instruction row, not a metadata header.

CORPUS hashes tsv_expected=3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e actual=same match=yes
CORPUS hashes pe_expected=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 actual=same match=yes
CORPUS physical_lines=1392706 expected=1392706 match=yes data_rows_after_first=1392705 expected=1392705 match=yes parse_failures=0
CORPUS pe_image_base=0x400000 expected=0x400000 match=yes sections=5

PE_ANCHORS all 12 anchor addresses independently recomputed and matched (file_offset, rva, section=.text, dword0, 32-byte prefix).
PE_ANCHOR 0x665663 off=0x265663 d0=0x06c7db33 match=yes
PE_ANCHOR 0x665664 off=0x265664 d0=0x0f06c7db match=yes fake_control
PE_ANCHOR 0x66567c off=0x26567c d0=0x89105e89 match=yes
PE_ANCHOR 0x66567d off=0x26567d d0=0x5e89105e match=yes fake_control
PE_ANCHOR 0x66567f off=0x26567f d0=0x89145e89 match=yes
PE_ANCHOR 0x665680 off=0x265680 d0=0x4689145e match=yes fake_control
PE_ANCHOR 0x6664e3 off=0x2664e3 d0=0xf00000bd match=yes
PE_ANCHOR 0x6664e4 off=0x2664e4 d0=0x3ff00000 match=yes fake_control
PE_ANCHOR 0x66714a off=0x26714a d0=0x13e89e89 match=yes
PE_ANCHOR 0x66714b off=0x26714b d0=0x0013e89e match=yes fake_control
PE_ANCHOR 0x667157 off=0x267157 d0=0x13ecae89 match=yes
PE_ANCHOR 0x667158 off=0x267158 d0=0x0013ecae match=yes fake_control

HYGIENE audited_files=6 all_zero_CR=yes all_zero_backtick=yes all_LF_terminated=yes
HYGIENE note cardB/result.txt contains 2 NUL bytes from the literal PE signature PE 00 00 written into the PE_HEADER line. NUL is neither CR nor backtick, so the stated hygiene constraint is satisfied.
HYGIENE executor_and_invariant_files_unmodified=yes only _r323_aa/audit/evidence.py _r323_aa/audit/result.txt and this summary were written

ARTIFACTS evidence_script=_r323_aa/audit/evidence.py result=_r323_aa/audit/result.txt result_sha256=see_result_file hygiene_line
DISCIPLINE no_gamemd_execution=yes no_whole_text_detail_disassembly=yes single_streaming_pass_over_tsv=yes bounded_pe_reads=yes
