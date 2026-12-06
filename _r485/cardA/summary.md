# R485 Card A forensic summary

## Provenance

EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Image base: 0x400000, .text VA: 0x401000, .text raw size: 4063232 bytes.
Linear scan: 62 chunks of at most 65536 bytes, 1150145 instruction boundaries, 5793 E8 targets, 1536 E9 targets.
gamemd.exe was never started. detail=True was used on 1690 individually selected instructions.

## Per-site entry, callers, allocation and use

### Site 0x4d088d
Instruction at site: {"addr": "0x4d088d", "mnemonic": "mov", "op_str": "dword ptr [esi], 0x7e8b38"}
Inferred entry: 0x4d0860, bytes 8b442404568bf150e853f9f3ff33c0c6, reason: first instruction after ret + NOP alignment (function boundary).
Inbound E8 callers: 0; inbound E9: 0; distance entry to site: 45 bytes.
Caller addresses (up to 10): E8 none; E9 none
Unambiguous: yes. Candidate boundaries: 83.
Instruction window entry to site: 14 instructions.
Four slot writes: 0x4d088d writes 0x7e8b38 at base esi disp 0; 0x4d0893 writes 0x7e8b1c at base esi disp 4; 0x4d089a writes 0x7e8b14 at base esi disp 8; 0x4d08a1 writes 0x7e8b0c at base esi disp 12
Base register: esi.
Forward instructions after fourth write: 80.
First branch/return: {"addr": "0x4d08ab", "mnemonic": "ret", "op_str": "4", "target": "0x4"}
Reads of [base+0]/[base+4]/[base+8]/[base+12] after fourth write: 1 at 0x4d08a5.
Allocator calls immediately before writes: none
All direct calls/jumps immediately before writes: 0x4d0868 call 0x4101c0
Local stack init immediately before writes: none

### Site 0x4d0909
Instruction at site: {"addr": "0x4d0909", "mnemonic": "mov", "op_str": "dword ptr [esi], 0x7e8b38"}
Inferred entry: 0x4d08b0, bytes 568bf1e8b8f8f3ff83c9ff33c0894e24, reason: first instruction after ret + NOP alignment (function boundary).
Inbound E8 callers: 0; inbound E9: 0; distance entry to site: 89 bytes.
Caller addresses (up to 10): E8 none; E9 none
Unambiguous: yes. Candidate boundaries: 84.
Instruction window entry to site: 29 instructions.
Four slot writes: 0x4d0909 writes 0x7e8b38 at base esi disp 0; 0x4d090f writes 0x7e8b1c at base esi disp 4; 0x4d0916 writes 0x7e8b14 at base esi disp 8; 0x4d091d writes 0x7e8b0c at base esi disp 12
Base register: esi.
Forward instructions after fourth write: 80.
First branch/return: {"addr": "0x4d0930", "mnemonic": "jl", "op_str": "0x4d095d", "target": "0x4d095d"}
Reads of [base+0]/[base+4]/[base+8]/[base+12] after fourth write: 1 at 0x4d0921.
Allocator calls immediately before writes: none
All direct calls/jumps immediately before writes: none
Local stack init immediately before writes: none

### Site 0x4d0a06
Instruction at site: {"addr": "0x4d0a06", "mnemonic": "mov", "op_str": "dword ptr [esi], 0x7e8b38"}
Inferred entry: 0x4d09d7, bytes 538bcf894650c74654ffffffff895e58, reason: push reg; mov reg,ecx/edx (this-pointer capture prologue).
Inbound E8 callers: 0; inbound E9: 0; distance entry to site: 47 bytes.
Caller addresses (up to 10): E8 none; E9 none
Unambiguous: yes. Candidate boundaries: 86.
Instruction window entry to site: 13 instructions.
Four slot writes: 0x4d0a06 writes 0x7e8b38 at base esi disp 0; 0x4d0a0c writes 0x7e8b1c at base esi disp 4; 0x4d0a13 writes 0x7e8b14 at base esi disp 8; 0x4d0a1a writes 0x7e8b0c at base esi disp 12
Base register: esi.
Forward instructions after fourth write: 80.
First branch/return: {"addr": "0x4d0a21", "mnemonic": "call", "op_str": "0x565730", "target": "0x565730"}
Reads of [base+0]/[base+4]/[base+8]/[base+12] after fourth write: 1 at 0x4d0a1e.
Allocator calls immediately before writes: none
All direct calls/jumps immediately before writes: 0x4d09e7 call 0x4d2db0
Local stack init immediately before writes: none

### Site 0x4d0cb2
Instruction at site: {"addr": "0x4d0cb2", "mnemonic": "mov", "op_str": "dword ptr [esi], 0x7e8b38"}
Inferred entry: 0x4d0c44, bytes 5556578bf1e822f5f3ff8b7c243833db, reason: push register chain (3 pushes).
Inbound E8 callers: 0; inbound E9: 0; distance entry to site: 110 bytes.
Caller addresses (up to 10): E8 none; E9 none
Unambiguous: yes. Candidate boundaries: 76.
Instruction window entry to site: 32 instructions.
Four slot writes: 0x4d0cb2 writes 0x7e8b38 at base esi disp 0; 0x4d0cb8 writes 0x7e8b1c at base esi disp 4; 0x4d0cbf writes 0x7e8b14 at base esi disp 8; 0x4d0cc6 writes 0x7e8b0c at base esi disp 12
Base register: esi.
Forward instructions after fourth write: 80.
First branch/return: {"addr": "0x4d0ccd", "mnemonic": "call", "op_str": "0x565730", "target": "0x565730"}
Reads of [base+0]/[base+4]/[base+8]/[base+12] after fourth write: 1 at 0x4d0cca.
Allocator calls immediately before writes: none
All direct calls/jumps immediately before writes: 0x4d0c6e call 0x565730, 0x4d0c92 call 0x4d2db0
Local stack init immediately before writes: none

### Site 0x4d0fa5
Instruction at site: {"addr": "0x4d0fa5", "mnemonic": "mov", "op_str": "dword ptr [edi], 0x7e8b38"}
Inferred entry: 0x4d0ef4, bytes 5556578bf9e872f2f3ff8b5c2454c747, reason: push register chain (3 pushes).
Inbound E8 callers: 0; inbound E9: 0; distance entry to site: 177 bytes.
Caller addresses (up to 10): E8 none; E9 none
Unambiguous: yes. Candidate boundaries: 79.
Instruction window entry to site: 47 instructions.
Four slot writes: 0x4d0fa5 writes 0x7e8b38 at base edi disp 0; 0x4d0fab writes 0x7e8b1c at base edi disp 4; 0x4d0fb2 writes 0x7e8b14 at base edi disp 8; 0x4d0fb9 writes 0x7e8b0c at base edi disp 12
Base register: edi.
Forward instructions after fourth write: 80.
First branch/return: {"addr": "0x4d0fc5", "mnemonic": "call", "op_str": "dword ptr [eax + 0x12c]", "target": null}
Reads of [base+0]/[base+4]/[base+8]/[base+12] after fourth write: 0.
Allocator calls immediately before writes: none
All direct calls/jumps immediately before writes: 0x4d0f5b call 0x565730, 0x4d0f81 call 0x4d2db0
Local stack init immediately before writes: none

### Site 0x4d140e
Instruction at site: {"addr": "0x4d140e", "mnemonic": "mov", "op_str": "dword ptr [esi], 0x7e8b38"}
Inferred entry: 0x4d13e1, bytes 558bcf895650c74654ffffffff896e58, reason: push reg; mov reg,ecx/edx (this-pointer capture prologue).
Inbound E8 callers: 0; inbound E9: 0; distance entry to site: 45 bytes.
Caller addresses (up to 10): E8 none; E9 none
Unambiguous: yes. Candidate boundaries: 82.
Instruction window entry to site: 12 instructions.
Four slot writes: 0x4d140e writes 0x7e8b38 at base esi disp 0; 0x4d1414 writes 0x7e8b1c at base esi disp 4; 0x4d141b writes 0x7e8b14 at base esi disp 8; 0x4d1422 writes 0x7e8b0c at base esi disp 12
Base register: esi.
Forward instructions after fourth write: 80.
First branch/return: {"addr": "0x4d1431", "mnemonic": "call", "op_str": "dword ptr [eax + 0x12c]", "target": null}
Reads of [base+0]/[base+4]/[base+8]/[base+12] after fourth write: 1 at 0x4d1426.
Allocator calls immediately before writes: none
All direct calls/jumps immediately before writes: 0x4d13f1 call 0x4d2db0
Local stack init immediately before writes: none

### Site 0x4d1663
Instruction at site: {"addr": "0x4d1663", "mnemonic": "mov", "op_str": "dword ptr [edi], 0x7e8b38"}
Inferred entry: 0x4d1654, bytes 5556578bf98d44241050b9103d8b00c7, reason: push register chain (3 pushes).
Inbound E8 callers: 0; inbound E9: 0; distance entry to site: 15 bytes.
Caller addresses (up to 10): E8 none; E9 none
Unambiguous: yes. Candidate boundaries: 85.
Instruction window entry to site: 8 instructions.
Four slot writes: 0x4d1663 writes 0x7e8b38 at base edi disp 0; 0x4d1669 writes 0x7e8b1c at base edi disp 4; 0x4d1670 writes 0x7e8b14 at base edi disp 8; 0x4d1677 writes 0x7e8b0c at base edi disp 12
Base register: edi.
Forward instructions after fourth write: 80.
First branch/return: {"addr": "0x4d1688", "mnemonic": "call", "op_str": "dword ptr [edx + 0x10]", "target": null}
Reads of [base+0]/[base+4]/[base+8]/[base+12] after fourth write: 0.
Allocator calls immediately before writes: none
All direct calls/jumps immediately before writes: none
Local stack init immediately before writes: none

### Site 0x4d255c
Instruction at site: {"addr": "0x4d255c", "mnemonic": "mov", "op_str": "dword ptr [edi], 0x7e8b38"}
Inferred entry: 0x4d2544, bytes 558bcee864080000c706a08b7e00c746, reason: push reg; mov reg,ecx/edx (this-pointer capture prologue).
Inbound E8 callers: 0; inbound E9: 0; distance entry to site: 24 bytes.
Caller addresses (up to 10): E8 none; E9 none
Unambiguous: yes. Candidate boundaries: 119.
Instruction window entry to site: 7 instructions.
Four slot writes: 0x4d255c writes 0x7e8b38 at base edi disp 0; 0x4d2562 writes 0x7e8b1c at base edi disp 4; 0x4d2569 writes 0x7e8b14 at base edi disp 8; 0x4d2570 writes 0x7e8b0c at base edi disp 12
Base register: edi.
Forward instructions after fourth write: 80.
First branch/return: {"addr": "0x4d2580", "mnemonic": "call", "op_str": "0x6cf240", "target": "0x6cf240"}
Reads of [base+0]/[base+4]/[base+8]/[base+12] after fourth write: 0.
Allocator calls immediately before writes: none
All direct calls/jumps immediately before writes: 0x4d2547 call 0x4d2db0
Local stack init immediately before writes: none

## Grouping and conclusion

Distinct inferred entries: 8. Boundary-supported entries: 8.
Sites with an allocator call immediately before the writes: 0.
Sites with a slot read after the fourth write: 5 (total reads 5).
Supported hypothesis: sibling per-class constructors sharing one interface layout. Basis: eight distinct function-boundary entries each installing the same four slots; direct callers are not visible via E8 because these functions are reached indirectly, but the distinct enclosing functions plus identical slot layout support sibling per-class constructors over both a single reused constructor and unrelated snippets.
Strongest discriminating observation: the set of enclosing function entries and their direct E8 callers, cross-checked against allocation calls before the writes and slot reads after them.

## Controls

Positive control entry 0x6b9d00, bytes 81ecac09000053558bd95657, reason sub esp, imm (stack-frame allocation), inbound E8 calls 192, callers 0x61f21f, 0x61f232, 0x61f245, 0x61f258, 0x61f26b, 0x61f27e, 0x61f291, 0x61f2a4, 0x61f2b7, 0x61f2ca.
Negative control seed 0x485, count 8, zero-inbound count 8, addresses 0x604912, 0x4eab77, 0x4b1c6a, 0x78018d, 0x738530, 0x7614af, 0x703d43, 0x67dfd7.

## Self-tests

PASS: image_base_0x400000 (0x400000)
PASS: text_raw_nonempty (size=4063232)
PASS: full_text_coverage (62 chunks)
PASS: site_disassembles_4d088d ({'addr': '0x4d088d', 'mnemonic': 'mov', 'op_str': 'dword ptr [esi], 0x7e8b38'})
PASS: four_constants_found_4d088d (4 writes)
PASS: forward_at_least_20_4d088d (80 insns)
PASS: site_disassembles_4d0909 ({'addr': '0x4d0909', 'mnemonic': 'mov', 'op_str': 'dword ptr [esi], 0x7e8b38'})
PASS: four_constants_found_4d0909 (4 writes)
PASS: forward_at_least_20_4d0909 (80 insns)
PASS: site_disassembles_4d0a06 ({'addr': '0x4d0a06', 'mnemonic': 'mov', 'op_str': 'dword ptr [esi], 0x7e8b38'})
PASS: four_constants_found_4d0a06 (4 writes)
PASS: forward_at_least_20_4d0a06 (80 insns)
PASS: site_disassembles_4d0cb2 ({'addr': '0x4d0cb2', 'mnemonic': 'mov', 'op_str': 'dword ptr [esi], 0x7e8b38'})
PASS: four_constants_found_4d0cb2 (4 writes)
PASS: forward_at_least_20_4d0cb2 (80 insns)
PASS: site_disassembles_4d0fa5 ({'addr': '0x4d0fa5', 'mnemonic': 'mov', 'op_str': 'dword ptr [edi], 0x7e8b38'})
PASS: four_constants_found_4d0fa5 (4 writes)
PASS: forward_at_least_20_4d0fa5 (80 insns)
PASS: site_disassembles_4d140e ({'addr': '0x4d140e', 'mnemonic': 'mov', 'op_str': 'dword ptr [esi], 0x7e8b38'})
PASS: four_constants_found_4d140e (4 writes)
PASS: forward_at_least_20_4d140e (80 insns)
PASS: site_disassembles_4d1663 ({'addr': '0x4d1663', 'mnemonic': 'mov', 'op_str': 'dword ptr [edi], 0x7e8b38'})
PASS: four_constants_found_4d1663 (4 writes)
PASS: forward_at_least_20_4d1663 (80 insns)
PASS: site_disassembles_4d255c ({'addr': '0x4d255c', 'mnemonic': 'mov', 'op_str': 'dword ptr [edi], 0x7e8b38'})
PASS: four_constants_found_4d255c (4 writes)
PASS: forward_at_least_20_4d255c (80 insns)
PASS: positive_control_nonzero ({'entry': '0x6b9d00', 'bytes': '81ecac09000053558bd95657', 'reason': 'sub esp, imm (stack-frame allocation)', 'e8_inbound': 192, 'sample_callers': ['0x61f21f', '0x61f232', '0x61f245', '0x61f258', '0x61f26b', '0x61f27e', '0x61f291', '0x61f2a4', '0x61f2b7', '0x61f2ca']})
PASS: negative_control_count (8 addresses)
PASS: negative_control_zero (all zero)
PASS: negative_control_distinct_from_sites (distinct)
PASS: detail_budget_respected (1690 instructions)
PASS: all_self_tests_pass (32 checks)
