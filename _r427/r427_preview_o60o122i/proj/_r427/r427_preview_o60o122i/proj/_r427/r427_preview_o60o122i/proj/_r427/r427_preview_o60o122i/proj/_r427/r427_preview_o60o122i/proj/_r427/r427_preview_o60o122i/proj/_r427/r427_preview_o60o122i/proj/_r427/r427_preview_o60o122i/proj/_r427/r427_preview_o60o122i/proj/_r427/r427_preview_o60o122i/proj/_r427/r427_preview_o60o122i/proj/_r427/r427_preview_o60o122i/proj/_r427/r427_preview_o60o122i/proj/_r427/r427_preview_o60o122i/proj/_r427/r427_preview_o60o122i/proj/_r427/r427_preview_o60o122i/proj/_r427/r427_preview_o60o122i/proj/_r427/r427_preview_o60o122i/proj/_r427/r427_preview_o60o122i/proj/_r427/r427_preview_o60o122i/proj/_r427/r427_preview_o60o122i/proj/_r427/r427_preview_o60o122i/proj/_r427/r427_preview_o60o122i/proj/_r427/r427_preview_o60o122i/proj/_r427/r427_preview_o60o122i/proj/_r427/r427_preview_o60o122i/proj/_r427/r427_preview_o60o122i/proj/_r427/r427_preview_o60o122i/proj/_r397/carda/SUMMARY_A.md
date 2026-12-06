# S397 R397 Card A - summary

Verdict: **H2**

The last producers are distinct or absent within the bounded window: patterns=['and esi,0xfffffff0', 'and esi,0xfffffff0']; upstream globals=[None, [], []].

## Controls and invariants

- Harness turn count: 8 (requested budget 80).
- Basis: assistant tool-call turns consumed by this card at delivery: 1=card/precheck, 2=first script run aborted on CS_ERR_SKIPDATA, 3=second script run aborted on verdict variable, 4=third script run aborted on unbound verdict_label, 5=fourth script run aborted on summary composite key, 6=fifth script run wrote artifacts but exposed address/operand-detection bugs, 7=combined raw-byte and full-window provenance verification, 8=patched single forensic script run producing final artifacts; no separate final-report tool turn is needed beyond this run
- detail_true_budget: PASS
- global_operand_va_file_backing: NOT_FILE_BACKED
- negative_detail_budget: PASS
- negative_fabricated_token_zero: PASS
- negative_va_offset_roundtrip: PASS
- negative_wrong_thunk_address: PASS
- no_runtime_values_inferred: PASS
- positive_alignment: PASS
- positive_e8_resolution: PASS
- positive_exact_bytes: PASS
- positive_guard_cmp_literal: FAIL
- positive_guard_same_va: PASS
- positive_hash: PASS
- positive_producer_identified: FAIL
- positive_section_mapping: PASS
- INV sha256_matches_lead_precheck: PASS - {"expected": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476", "actual": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"}
- INV image_base_and_text_data_sections_match: PASS - {"image_base": "0x400000", "text": {"name": ".text", "va": 4198400, "raw": 4096, "vsize": 4060045, "rsize": 4063232}, "data": {"name": ".data", "va": 8462336, "raw": 4268032, "vsize": 3570660, "rsize": 442368}}
- INV all_supplied_exact_byte_strings_present: PASS - [{"label": "thunk_7d06e8", "va": "0x7d06e8", "expected_prefix": "a1c882b70085c0740fff742404ffd0", "actual": "a1c882b70085c0740fff742404ffd0", "file_offset": "0x3d06e8", "section": ".text", "status": "PASS"}, {"label": "call_7c9461", "va": "0x7c9461", "expected_prefix": "e882720000", "actual": "e882720000", "file_offset": "0x3c9461", "section": ".text", "status": "PASS"}, {"label": "call_7d1063", "va": "0x7d1063", "expected_prefix": "e880f6ffff", "actual": "e880f6ffff", "file_offset": "0x3d1063",
- INV r394_e803000000_refuted: PASS - {"bytes_at_7c9430": "ff35c482b700", "claim_e803000000": false, "truth_ff35c482b700": true}
- INV three_e8_calls_resolve_to_7d06e8: PASS - [{"call_va": "0x7c9461", "bytes": "e882720000", "displacement": 29314, "resolved_target": "0x7d06e8", "status": "PASS"}, {"call_va": "0x7d1063", "bytes": "e880f6ffff", "displacement": -2432, "resolved_target": "0x7d06e8", "status": "PASS"}, {"call_va": "0x7d33df", "bytes": "e804d3ffff", "displacement": -11516, "resolved_target": "0x7d06e8", "status": "PASS"}]
- INV fabricated_symbol_token_has_zero_hits: PASS - {"token": "ZZZ_NO_SUCH_397_A", "count": 0}
- INV skipdata_alignment_7c9461: PASS - {"seed": "0x7c9261", "end": "0x7c9469", "section": ".text", "instruction_count": 212, "call_decoded_exactly": true, "call_bytes": "e882720000", "crossing_instruction_present": false, "status": "PASS"}
- INV argument_push_7c9461: PASS - {"claimed_va": "0x7c945d", "claimed_status": "PASS", "true_va": "0x7c945d", "expected": "ff742404", "actual": "ff742404"}
- INV skipdata_alignment_7d1063: PASS - {"seed": "0x7d0e63", "end": "0x7d106b", "section": ".text", "instruction_count": 196, "call_decoded_exactly": true, "call_bytes": "e880f6ffff", "crossing_instruction_present": false, "status": "PASS"}
- INV argument_push_7d1063: PASS - {"claimed_va": "0x7d105f", "claimed_status": "FAIL", "true_va": "0x7d1062", "expected": "56", "actual": "56"}
- INV producer_detail_alignment_7d1063: PASS - {"producer": {"address": "0x7d1040", "bytes": "83e6f0", "mnemonic": "and", "operands": "esi, 0xfffffff0", "global_refs": []}, "detail_window": "0x7d1038..0x7d1050"}
- INV guard_detail_alignment_7d1063: PASS - {"guard": {"address": "0x7d1059", "bytes": "833dc482b70000", "mnemonic": "cmp", "operands": "dword ptr [0xb782c4], 0", "global_refs": ["0xb782c4"]}, "detail_window": "0x7d104d..0x7d1069"}
- INV skipdata_alignment_7d33df: PASS - {"seed": "0x7d31df", "end": "0x7d33e7", "section": ".text", "instruction_count": 188, "call_decoded_exactly": true, "call_bytes": "e804d3ffff", "crossing_instruction_present": false, "status": "PASS"}
- INV argument_push_7d33df: PASS - {"claimed_va": "0x7d33db", "claimed_status": "FAIL", "true_va": "0x7d33de", "expected": "56", "actual": "56"}
- INV producer_detail_alignment_7d33df: PASS - {"producer": {"address": "0x7d3391", "bytes": "83e6f0", "mnemonic": "and", "operands": "esi, 0xfffffff0", "global_refs": []}, "detail_window": "0x7d3389..0x7d33a1"}
- INV guard_detail_alignment_7d33df: PASS - {"guard": {"address": "0x7d33d5", "bytes": "833dc482b70000", "mnemonic": "cmp", "operands": "dword ptr [0xb782c4], 0", "global_refs": ["0xb782c4"]}, "detail_window": "0x7d33c9..0x7d33e5"}
- INV card_claim_push_addresses_refuted_for_two_sites: PASS - [{"call_va": "0x7c9461", "claimed_push_address": "0x7c945d", "byte_at_claimed_push_address": "ff", "claim_valid": true, "true_push_address": "0x7c945d", "guard_literal_cmp_present": false, "b782c4_push_present": true, "last_esi_write_before_call": {"last_write_address": "0x7c942e", "instruction": "pop esi", "direct_global_refs": [], "feeding_chain_from_detail": []}}, {"call_va": "0x7d1063", "claimed_push_address": "0x7d105f", "byte_at_claimed_push_address": "00", "claim_valid": false, "true_push
- INV detail_true_total_bytes_le_1024: PASS - {"bytes_used": 228, "limit": 1024, "windows": 8}
- INV all_three_guards_reference_same_va_b782c4: PASS - {"per_site": [null, {"address": "0x7d1059", "bytes": "833dc482b70000", "mnemonic": "cmp", "operands": "dword ptr [0xb782c4], 0", "global_refs": ["0xb782c4"]}, {"address": "0x7d33d5", "bytes": "833dc482b70000", "mnemonic": "cmp", "operands": "dword ptr [0xb782c4], 0", "global_refs": ["0xb782c4"]}], "per_site_b782c4_pushes": [[{"address": "0x7c9430", "bytes": "ff35c482b700", "operands": "dword ptr [0xb782c4]"}], [], []], "unique_referenced_vas": ["0xb782c4"], "all_three_reference_same_va_b782c4": 
- INV all_three_have_literal_cmp_b782c4_0: FAIL - {"cmp_sites": ["0x7d1063", "0x7d33df"], "push_only_sites": ["0x7c9461"]}
- INV card_claim_all_three_cmp_guards_refuted: PASS - {"cmp_sites": ["0x7d1063", "0x7d33df"], "push_only_sites": ["0x7c9461"]}
- INV 7d06e0_is_not_the_thunk: PASS - {"at_7d06e0": "5ec3a1c882b700c3a1c882b70085c0", "thunk": "a1c882b70085c0740fff742404ffd0"}
- INV reported_code_vas_roundtrip_to_file_offset: PASS - {"0x7c9430": {"va": "0x7c9430", "file_backed": true, "section": ".text", "file_offset": "0x3c9430", "roundtrip": true, "reconstructed_va": "0x7c9430"}, "0x7c945d": {"va": "0x7c945d", "file_backed": true, "section": ".text", "file_offset": "0x3c945d", "roundtrip": true, "reconstructed_va": "0x7c945d"}, "0x7c9461": {"va": "0x7c9461", "file_backed": true, "section": ".text", "file_offset": "0x3c9461", "roundtrip": true, "reconstructed_va": "0x7c9461"}, "0x7d06e8": {"va": "0x7d06e8", "file_backed": 
- INV static_only_no_runtime_values_no_gamemd_launch: PASS - {"gamemd_exe_launched": false, "runtime_values_inferred": false}
- INV tokens_not_fabricated: PASS - {"symbol_counts": {"7d06e8": 0, "7c9461": 0, "7d1063": 0, "7d33df": 0, "b782c4": 0}}

## File hash and sections

- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (PASS)
- .text VA=0x401000 raw=0x1000 vsize=0x3df38d rsize=0x3e0000
- .rdata VA=0x7e1000 raw=0x3e1000 vsize=0x30074 rsize=0x31000
- .data VA=0x812000 raw=0x412000 vsize=0x367be4 rsize=0x6c000
- .rsrc VA=0xb7a000 raw=0x47e000 vsize=0x18128 rsize=0x19000
- .detour VA=0xb93000 raw=0x497000 vsize=0x2718 rsize=0x3000

## Per-site producers and guards

- call 0x7c9461: alignment=PASS; push=ff742404 (PASS); last esi write=0x7c942e pop esi; last [esp+4] write=NONE
  - relevant producer: NONE
  - guard: NONE
- call 0x7d1063: alignment=PASS; push=56 (PASS); last esi write=0x7d1040 and esi, 0xfffffff0; last [esp+4] write=NONE
  - relevant producer: {"kind": "esi", "address": "0x7d1040", "bytes": "83e6f0", "instruction": "and esi, 0xfffffff0", "pattern": "and esi,0xfffffff0", "detail_alignment": "PASS", "direct_global_refs": [], "feeding_chain": [], "upstream_global_refs": []}
  - guard: {"address": "0x7d1059", "bytes": "833dc482b70000", "mnemonic": "cmp", "operands": "dword ptr [0xb782c4], 0", "global_refs": ["0xb782c4"]}
- call 0x7d33df: alignment=PASS; push=56 (PASS); last esi write=0x7d3391 and esi, 0xfffffff0; last [esp+4] write=NONE
  - relevant producer: {"kind": "esi", "address": "0x7d3391", "bytes": "83e6f0", "instruction": "and esi, 0xfffffff0", "pattern": "and esi,0xfffffff0", "detail_alignment": "PASS", "direct_global_refs": [], "feeding_chain": [], "upstream_global_refs": []}
  - guard: {"address": "0x7d33d5", "bytes": "833dc482b70000", "mnemonic": "cmp", "operands": "dword ptr [0xb782c4], 0", "global_refs": ["0xb782c4"]}

## Background corrections

- Guard claim: {"per_site": [null, {"address": "0x7d1059", "bytes": "833dc482b70000", "mnemonic": "cmp", "operands": "dword ptr [0xb782c4], 0", "global_refs": ["0xb782c4"]}, {"address": "0x7d33d5", "bytes": "833dc482b70000", "mnemonic": "cmp", "operands": "dword ptr [0xb782c4], 0", "global_refs": ["0xb782c4"]}], "per_site_b782c4_pushes": [[{"address": "0x7c9430", "bytes": "ff35c482b700", "operands": "dword ptr [0xb782c4]"}], [], []], "unique_referenced_vas": ["0xb782c4"], "all_three_reference_same_va_b782c4": true, "all_three_have_cmp_b782c4_0": false, "cmp_sites": ["0x7d1063", "0x7d33df"], "push_only_sites": ["0x7c9461"], "background_claim": "all three call sites guarded by cmp [0xb782c4],0", "status": "FAIL"}
- {"call_va": "0x7c9461", "claimed_push_address": "0x7c945d", "byte_at_claimed_push_address": "ff", "claim_valid": true, "true_push_address": "0x7c945d", "guard_literal_cmp_present": false, "b782c4_push_present": true, "last_esi_write_before_call": {"last_write_address": "0x7c942e", "instruction": "pop esi", "direct_global_refs": [], "feeding_chain_from_detail": []}}
- {"call_va": "0x7d1063", "claimed_push_address": "0x7d105f", "byte_at_claimed_push_address": "00", "claim_valid": false, "true_push_address": "0x7d1062", "guard_literal_cmp_present": true, "b782c4_push_present": false, "last_esi_write_before_call": {"last_write_address": "0x7d1040", "instruction": "and esi, 0xfffffff0", "direct_global_refs": [], "feeding_chain_from_detail": []}}
- {"call_va": "0x7d33df", "claimed_push_address": "0x7d33db", "byte_at_claimed_push_address": "00", "claim_valid": false, "true_push_address": "0x7d33de", "guard_literal_cmp_present": true, "b782c4_push_present": false, "last_esi_write_before_call": {"last_write_address": "0x7d3391", "instruction": "and esi, 0xfffffff0", "direct_global_refs": [], "feeding_chain_from_detail": []}}

## Symbols

- 7d06e8: count=0; first five lines: []
- 7c9461: count=0; first five lines: []
- 7d1063: count=0; first five lines: []
- 7d33df: count=0; first five lines: []
- b782c4: count=0; first five lines: []
- ZZZ_NO_SUCH_397_A: count=0; first five lines: []

## Detail budget

- detail=True bytes used: 228 / 1024 (PASS)
- No gamemd.exe launch and no runtime values were inferred.
