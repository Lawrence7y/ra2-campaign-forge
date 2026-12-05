# R363 Card B report

VERDICT: H1

Reason: exact-operand call/jmp sites to 0x7b46f0 span 15 distinct global-array base globals with scale-4 index LEA expressions, and the callee unconditionally clears `dword ptr [argument]` (read at 007b46f3, zero-write at 007b4702). The primitive is generic across multiple object arrays.

Exact observed numbers:
- Recomputed exact operand xrefs to 0x7b46f0: 792 (call=766, jmp=25, push=1); R362 reported 791 (not used as fact).
- Decoded call/jmp sites: 791; classified sum: 791.
- scale4_index_lea_with_global_dword_base: 21
- scale4_index_lea_without_identified_global_base: 1
- other_scale_factor_index_lea: 0
- plain_global_dword_address: 0
- stack_address: 683
- register_or_local_scalar: 72
- undecodable: 14
- Scale-4 global-array sites: 21; distinct scale-4 global bases: 15.
- Base-global frequency: 0xb76980=0, 0xb76988=1.
- Scale-4 base globals: {'0xb777a8': 3, '0xb76600': 4, '0xb73be0': 1, '0xb73700': 1, '0xb76b08': 1, '0xb76518': 1, '0xb73af0': 1, '0xb77828': 1, '0xb73710': 1, '0xb76190': 1, '0xb73ab0': 1, '0xb76988': 1, '0xb779b8': 1, '0xb76ad8': 2, '0xb76978': 1}.
- Callee: read-row=1 at 007b46f3, clear-row=1 at 007b4702, ret=007b4709.
- Controls: byte_scan_E8E9=908, capstone_call_jmp=791, fake=0x3c477acc count=0, positive=0xb76988 count=12, mapping_accept=True, mapping_reject=True, roundtrip=True, sum_ok=True, all_pass=False.
- gamemd.exe sha256=73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476

Artifacts: verify_xref_classes.py, evidence.txt, xref_classes.json, report.md.
Requested turns: 80. Actual turns used: 13.
