# R364 Card B report

VERDICT: H3

Reason: site decoding could not be reproduced or self-tests failed

Exact observed numbers:
- Independently recomputed exact-operand xrefs: 792 (call=766, jmp=25, push=1).
- Decoded call/jmp sites: 791; classification sum: 791; byte-verified: 791.
- scale4_index_lea_with_global_dword_base: 22; distinct scale-4 bases: 15.
- Bases resolved by exact equality: 15; besides 0x00b76988: 14 (['00b73700', '00b73710', '00b73ab0', '00b73af0', '00b73be0', '00b76190', '00b76518', '00b76600', '00b76978', '00b76ad8', '00b76b08', '00b777a8', '00b77828', '00b779b8']).
- Selected slices: ['00b73700', '00b73710', '00b73ab0']; all byte-consistent and cleanly decoded: True.
- Self tests: {"byte_verified_sites": true, "classification_sum": true, "disasm_lite_4tuple": true, "fake_negative_control": false, "map_accept_all": true, "map_reject_one_past": true, "positive_control": true, "roundtrip_and_bytes": true} -> all_pass=False.
- Fake control 5aed33d2 resolved 2 symbols (must be 0).
- gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- symbols.json sha256=4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688

Artifacts: verify_base_map.py, evidence.txt, base_map.json, report.md.
Requested turns: 80. Actual turns used: 22.
