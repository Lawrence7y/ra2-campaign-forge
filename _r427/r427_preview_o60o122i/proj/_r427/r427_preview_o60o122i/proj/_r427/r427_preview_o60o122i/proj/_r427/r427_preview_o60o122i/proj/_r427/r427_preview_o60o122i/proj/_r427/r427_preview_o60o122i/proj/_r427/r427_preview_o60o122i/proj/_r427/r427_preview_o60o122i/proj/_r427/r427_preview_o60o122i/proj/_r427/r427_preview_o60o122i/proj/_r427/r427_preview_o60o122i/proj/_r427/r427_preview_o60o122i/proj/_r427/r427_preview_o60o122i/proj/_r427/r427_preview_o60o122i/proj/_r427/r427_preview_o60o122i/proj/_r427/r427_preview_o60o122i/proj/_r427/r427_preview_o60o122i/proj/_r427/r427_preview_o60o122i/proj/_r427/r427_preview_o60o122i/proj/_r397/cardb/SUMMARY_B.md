# S397 R397 Card B Summary

- Harness turns: 7 (argv[1])
- SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (PASS)
- PE mapping: imagebase=0x400000, .text/.data=.text:PASS,.data:PASS
- Raw absolute hits: 0xb782c4=3, 0xb782c8=4
- Skipdata-aligned classifications: 7/7 PASS; detail=True disassemblies=7
- Bounded windows: 5 decodes; guard cmp records=2
- Symbol token line counts: b782c4=0, b782c8=0, 7d06be=0, 7d06e8=0
- Controls: positive=file_hash:PASS,pe_mapping:PASS,supplied_bytes:PASS,raw_absolute_hits:PASS,e8_call_targets:PASS,skipdata_alignment:PASS; negative=zero_pattern:PASS,nonexistent_symbol_token:PASS,bytes_7d06e0_differs_from_7d06e8:PASS,va_offset_roundtrip:PASS
- Invariants: 14/14 PASS
- Verdict: H2
- Distinguishing sentence: Raw references occupy disjoint page buckets (c4=['0x7c9000', '0x7d1000', '0x7d3000'], c8=['0x7d0000']); c4 writes=0, c8 writes=1 at ['0x7d06d3']; the c8 setter and some guard windows both call generic helpers ['0x7cd9f5', '0x7cda56'], but no instruction writes 0xb782c4 and no shared producer chain is visible.

Target VA placement note: 0xb782c4/0xb782c8 are absolute data targets; no file offset is fabricated when a target is virtual-only. Round-trip control applies to reported raw-backed code VAs.
