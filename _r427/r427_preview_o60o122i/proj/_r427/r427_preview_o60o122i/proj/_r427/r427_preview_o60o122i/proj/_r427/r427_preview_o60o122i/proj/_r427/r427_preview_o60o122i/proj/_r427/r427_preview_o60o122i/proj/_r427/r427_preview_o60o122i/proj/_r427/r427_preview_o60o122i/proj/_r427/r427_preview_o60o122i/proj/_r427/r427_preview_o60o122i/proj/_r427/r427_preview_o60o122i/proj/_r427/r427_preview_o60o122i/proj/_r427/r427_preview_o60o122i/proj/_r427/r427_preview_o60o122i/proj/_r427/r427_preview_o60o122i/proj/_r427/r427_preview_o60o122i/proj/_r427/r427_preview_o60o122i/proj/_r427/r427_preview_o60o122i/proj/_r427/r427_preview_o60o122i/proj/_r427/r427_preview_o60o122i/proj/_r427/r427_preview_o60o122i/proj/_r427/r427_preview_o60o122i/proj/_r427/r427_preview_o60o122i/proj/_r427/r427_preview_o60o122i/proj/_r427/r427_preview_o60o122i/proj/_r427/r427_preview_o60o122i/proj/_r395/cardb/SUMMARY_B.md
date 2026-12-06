# S395 R395 Card B Summary

- SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` (match=True)
- PE: ImageBase `0x400000`, .text `0x401000/0x1000/0x3e0000`, .data `0x812000/0x412000/0x6c000`
- Whole-text disasm_lite instructions: `1150117` across `62` 64KiB chunks
- Direct callers to `0x7d06e8`: `2` — 0x7d1063, 0x7d33df
- Known caller `0x7c9442`: forwards stack arg=True, termination=`ret`
- Raw dword hit counts: `0xb782c0`=2, `0xb782c4`=3, `0xb782c8`=4, `0xb782cc`=4
- `0xb782c8` raw offsets: 0x3d06cc, 0x3d06d3, 0x3d06e3, 0x3d06e9
- Thunk control bytes match: `True`
- `.data` dump @ `0xb782b8`: ``
- Symbols: `b782c0`=0, `b782c4`=0, `b782c8`=0, `b782cc`=0, `7d06e8`=0, `ZZZ_NO_SUCH_7D06E8`=0
- Verdict: **H3** — Decoded target slots=[], WRITE slots=['0xb782c0', '0xb782c8', '0xb782cc']; evidence is insufficient to distinguish table from single-slot conclusively.
- Actual harness turns: `0` (source: `sqlite:/home/t628/apps/harness/data/harness.db:tasks.id=2302.num_turns (snapshot at collection start)`)

## Invariants

- PASS: sha256_matches_precheck
- PASS: image_base_matches
- PASS: .text_section_matches
- PASS: .data_section_matches
- PASS: whole_text_scan_is_lite
- PASS: detail_only_bounded_windows
- PASS: direct_targets_recomputed_from_bytes
- PASS: thunk_window_matches_expected_bytes
- PASS: raw_0xb782c8_hit_offsets_match_precheck
- PASS: negative_deadbeef_unmapped
- PASS: negative_deadbeef_zero_raw_hits
- PASS: negative_fake_symbol_zero_hits
- PASS: no_runtime_value_inference_from_raw_bytes
- PASS: writes_only_under_cardb
