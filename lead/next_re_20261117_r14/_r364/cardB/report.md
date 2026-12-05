# R364 Card B report

VERDICT: H2

Reason: instruction slices decode and are byte-consistent, but only 0 bases besides 0x00b76988 resolve by exact equality (fewer than three)

Exact observed numbers:
- Independently recomputed exact-operand xrefs: 792 (call=766, jmp=25, push=1).
- Decoded call/jmp sites: 791; classification sum: 791; byte-verified: 791.
- scale4_index_lea_with_global_dword_base: 22; distinct scale-4 bases: 15.
- Bases resolved by exact equality: 0; besides 0x00b76988: 0 ([]).
- Selected slices: ['00b73700', '00b73710', '00b73ab0']; all byte-consistent and cleanly decoded: True.
- Self tests: {"byte_verified_sites": true, "classification_sum": true, "disasm_lite_4tuple": true, "fake_negative_control": true, "map_accept_all": true, "map_reject_one_past": true, "positive_control": true, "roundtrip_and_bytes": true} -> all_pass=True.
- Fake control 5aed33d2 resolved 0 symbols (must be 0).
- gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- symbols.json sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

Artifacts: verify_base_map.py, evidence.txt, base_map.json, report.md.
Requested turns: 80. Actual turns used: 27.
