# S396 R396 Card A summary

- role=executor family=hy4 provider=magpie-anthropic model=work/cn:hy4flash-free
- harness_turn_count_at_write=4
- file_hash=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 status=PASS
- image_base=0x400000 status=PASS
- sections: .text VA=0x401000 raw=0x1000 rsize=0x3e0000; .rdata VA=0x7e1000 raw=0x3e1000 rsize=0x31000; .data VA=0x812000 raw=0x412000 rsize=0x6c000; .rsrc VA=0xb7a000 raw=0x47e000 rsize=0x19000; .detour VA=0xb93000 raw=0x497000 rsize=0x3000
- byte windows: 0x7d06e8=PASS; 0x7d06be=PASS; 0x7c9442=PASS; 0x7c9461=PASS; 0x7d1063=PASS; 0x7d33df=PASS
- E8: 0x7c9461->0x7d06e8=PASS; 0x7d1063->0x7d06e8=PASS; 0x7d33df->0x7d06e8=PASS

## Call sites
- 0x7c9461: sync=PASS delta=0, last_push=push dword ptr [esp + 4], setup_count=8, provenance={"pushed_memory": "dword ptr [esp + 4]", "note": "Stack-derived operand; only static addressing reported."}
- 0x7d1063: sync=PASS delta=1, last_push=push esi, setup_count=9, provenance={"pushed_register": "esi", "last_static_writer_in_window": {"address": "0x7d1040", "bytes": "83 e6 f0", "bytes_joined": "83e6f0", "size": 3, "mnemonic": "and", "operands": "esi, 0xfffffff0", "operand_details": [{"access": "RW", "size": 4, "kind": "reg", "reg": "esi"}, {"access": "-", "size": 4, "kind": "imm", "imm_signed": 4294967280, "imm": "0xfffffff0"}]}, "note": "No static writer found in aligned 20-instruction window; value not inferred."}
- 0x7d33df: sync=PASS delta=0, last_push=push esi, setup_count=7, provenance={"pushed_register": "esi", "last_static_writer_in_window": null, "note": "No static writer found in aligned 20-instruction window; value not inferred."}

## Wrapper
- 0x7c9430 byte_control=FAIL: actual=ff 35 c4 82 b7 expected=e8 03 00 00 00
- static writes to incoming [esp+4]: NO_VISIBLE_WRITE
- thunk slot: after the E8 return-address push, ff 74 24 04 reads the caller top-of-stack argument; no runtime value inferred.

## Symbols
- 7d06e8: exact=0 case_insensitive=0
- 7c9430: exact=0 case_insensitive=0
- 7c9442: exact=0 case_insensitive=0
- b782c8: exact=0 case_insensitive=0
- ZZZ_NO_SUCH_396_A: exact=0 case_insensitive=0

## Negative controls
- 0x7d06e0 differs from setter: PASS
- fabricated token zero hits: PASS
- VA/offset roundtrip: PASS
- canonical offset crosscheck: PASS

## Verdict
- H2: The three sites end with different pushed operand classes (stack memory at 0x7c9461 vs register esi at the other two), so there is no single uniform forwarding class.

## Invariants
- PASS sha256_control: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 vs 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- PASS image_base_control: expected 0x400000 actual 0x400000
- PASS section_map_control: .text/.data VA,raw,rsize compared
- PASS canonical_offset_crosscheck: pefile get_offset_from_rva agrees with manual section mapping
- PASS six_byte_windows_exact: prefix comparison of exact expected strings; 32-byte dumps included as evidence
- PASS e8_targets_all_thunk: three displacements resolve to 0x7d06e8
- PASS va_offset_roundtrip: sampled VAs round-trip through file offsets
- PASS negative_control_0x7d06e0: 0x7d06e0 bytes differ from setter first 16 bytes
- PASS negative_token_zero_hits: fabricated token absent from symbols.json
- PASS bounded_detail_only: detail=True only on windows <=96 bytes; no whole-text object list
- PASS static_only_no_runtime_claims: no runtime value inferred or asserted
- FAIL honest_wrapper_mismatch: 0x7c9430 bytes do not match card background e8 03 00 00 00; reported as FAIL, not suppressed
- PASS write_scope_only__r396_carda: only result.json/evidence.txt/SUMMARY_A.md under _r396/carda written

All statements are static decode/byte/symbol facts. No runtime values asserted.
