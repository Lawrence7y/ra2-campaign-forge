# S392 R392 Card B - SUMMARY

## Verdict
**H2** - A single 64KB-chunk disasm_lite pass over .text found exactly 4 instructions mentioning 0x87c2a4, all `cmp dword ptr [0x87c2a4],1` READs, with zero immediate loads and zero write encodings, so no static write path is locatable.

## File hash
- sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- expected: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- match: **True**

## Section mapping proof
- ImageBase `0x400000`
- `.text` VA `0x401000` raw `0x1000` rsize `0x3e0000`
- `.rdata` VA `0x7e1000` raw `0x3e1000` rsize `0x31000`
- `.data` VA `0x812000` raw `0x412000` rsize `0x6c000`
- `.rsrc` VA `0xb7a000` raw `0x47e000` rsize `0x19000`
- `.detour` VA `0xb93000` raw `0x497000` rsize `0x3000`
- control match: **True**

## Raw census (a4 c2 87 00)
- total occurrences: 4
- `0x3d5f08` in `.text` (dword VA `0x7d5f08`)
- `0x3d5f79` in `.text` (dword VA `0x7d5f79`)
- `0x3d94f3` in `.text` (dword VA `0x7d94f3`)
- `0x3d9576` in `.text` (dword VA `0x7d9576`)

## Four detail decodes (READ classification)
- `0x7d5f06`: `83 3d a4 c2 87 00 01` `dword ptr [0x87c2a4], 1` -> **READ**
- `0x7d5f77`: `83 3d a4 c2 87 00 01` `dword ptr [0x87c2a4], 1` -> **READ**
- `0x7d94f1`: `83 3d a4 c2 87 00 01` `dword ptr [0x87c2a4], 1` -> **READ**
- `0x7d9574`: `83 3d a4 c2 87 00 01` `dword ptr [0x87c2a4], 1` -> **READ**

## Full .text chunked scan
- 64KB chunks: 62, decoded instructions: 1150117
- mention instructions: 4; memory-destination: 4; WRITE: 0; READ: 4; immediate loads: 0
- mnemonic counts: `{"cmp": 4}`
- follow-on write test: no immediate hit -> no follow-on write to test
- .rdata dword count: 0; .data dword count: 0

## Positive controls
- `sha256`: True
- `raw_offsets_exact`: True
- `detail_decodes_exact`: True
- `full_scan_VAs_exact`: True
- `immediate_loads_zero`: True

## Negative controls
- `0xdeadbeef_unmapped`: True
- `0xdeadbeef_raw_dword_count`: 0
- `0x87d2a4_plus_0x10000_raw_dword_count`: 0
- `fabricated_symbol_hits_in_symbols_json`: 0
- `all_mentions_decoded_from_instruction_start`: True
- `no_raw_inference_labeled_as_runtime_fact`: True

## Invariants
- `sha256_matches_expected`: PASS
- `section_mapping_matches_control`: PASS
- `raw_census_four_offsets_exact`: PASS
- `detail_decodes_exact_bytes_and_READ`: PASS
- `full_scan_four_mentions_exact_VAs`: PASS
- `immediate_load_count_zero`: PASS
- `write_instruction_count_zero`: PASS
- `rdata_data_dword_count_zero`: PASS
- `chunk_boundaries_do_not_split_targets`: PASS
- `mention_count_equals_raw_text_hit_count`: PASS
- `chunk_instruction_bytes_match_detail_decode`: PASS
- `positive_controls_all_pass`: PASS
- `negative_controls_all_pass`: PASS

- all invariants pass: **True**

## Turn count
- actual harness turn count: **5** (single consolidated Bash forensic pass)

All statements above are static file-image observations; no runtime fact is asserted.
