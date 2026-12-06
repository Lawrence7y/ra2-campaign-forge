# R487 Card A · slot 24 target 0x4D28D0 dataflow and indirect call sites

All numbers measured by forensic.py in one consolidated run. EXE SHA-256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.

## 1. Target body (detail=True, first ret)

Entry 0x4D28D0; 18 instructions through ret at 0x4D2904.

| VA | Bytes | Instruction | Memory operands |
|---|---|---|---|
| 0x4D28D0 | 51 | push ecx | - |
| 0x4D28D1 | 8b4134 | mov eax, dword ptr [ecx + 0x34] | 1 [ecx+0x34]  size=4 |
| 0x4D28D4 | 99 | cdq  | - |
| 0x4D28D5 | 81e2ff000000 | and edx, 0xff | - |
| 0x4D28DB | 03c2 | add eax, edx | - |
| 0x4D28DD | c1f808 | sar eax, 8 | - |
| 0x4D28E0 | 6689442400 | mov word ptr [esp], ax | 2 [esp+0x0]  size=2 |
| 0x4D28E5 | 8b4138 | mov eax, dword ptr [ecx + 0x38] | 1 [ecx+0x38]  size=4 |
| 0x4D28E8 | 99 | cdq  | - |
| 0x4D28E9 | 81e2ff000000 | and edx, 0xff | - |
| 0x4D28EF | 03c2 | add eax, edx | - |
| 0x4D28F1 | c1f808 | sar eax, 8 | - |
| 0x4D28F4 | 6689442402 | mov word ptr [esp + 2], ax | 2 [esp+0x2]  size=2 |
| 0x4D28F9 | 8b442408 | mov eax, dword ptr [esp + 8] | 1 [esp+0x8]  size=4 |
| 0x4D28FD | 8b4c2400 | mov ecx, dword ptr [esp] | 1 [esp+0x0]  size=4 |
| 0x4D2901 | 8908 | mov dword ptr [eax], ecx | 2 [eax+0x0]  size=4 |
| 0x4D2903 | 59 | pop ecx | - |
| 0x4D2904 | c20400 | ret 4 | - |

Control flow: linear push ecx; two dword loads from [ecx+0x34]/[ecx+0x38] with rounding; two word writes to local frame; stack-arg load; dword store through stack-arg pointer; pop ecx; ret 4. Branch instructions: 0; call instructions: 0.

Caller-object slot report:

| Displacement | read from ECX | write to ECX |
|---|---|---|
| 0x0 | False | False |
| 0x4 | False | False |
| 0x8 | False | False |
| 0xC | False | False |
| 0x34 | True | False |
| 0x38 | True | False |

The function reads [ecx+0x34] and [ecx+0x38]. It does not read or write [ecx+0], [ecx+4], [ecx+8], or [ecx+0xC]. It writes no field of the caller object; its only dword object store is through the caller's pointer argument in [esp+8], and its two word writes are to its own stack frame. It does not modify a caller object slot.

## 2. Table-target uniqueness and first-12 comparison

The two tables 0x7E8B38 and 0x7E8B1C contribute 31 entries. Unique target VAs: 31. Duplicate targets: none.
Targets byte-identical to 0x4D28D0 across the first 12 instructions: 0x4d28d0.
Targets matching the generic get/set shape in the first 12 instructions: 17 (0x410300, 0x410310, 0x410450, 0x410470, 0x410480, 0x4d27b0, 0x4d27c0, 0x410490, 0x4104a0, 0x4104b0, 0x410440, 0x410520...).
No class names are guessed.

## 3. Full .text linear sweep

disasm_lite, 62 chunks of at most 0x10000 bytes, 1150117 instructions, 4063232 bytes covered (100.0%). Total resync events: 0.

Per-chunk coverage (start VA, end VA exclusive, instructions, resync count):

- 0x401000 .. 0x411000 : 25960 instructions, 0 resync
- 0x411000 .. 0x421000 : 23745 instructions, 0 resync
- 0x421000 .. 0x431000 : 22841 instructions, 0 resync
- 0x431000 .. 0x441000 : 22921 instructions, 0 resync
- 0x441000 .. 0x451000 : 20065 instructions, 0 resync
- 0x451000 .. 0x461000 : 20849 instructions, 0 resync
- 0x461000 .. 0x471000 : 18834 instructions, 0 resync
- 0x471000 .. 0x481000 : 23359 instructions, 0 resync
- 0x481000 .. 0x491000 : 17797 instructions, 0 resync
- 0x491000 .. 0x4A1000 : 25657 instructions, 0 resync
- 0x4A1000 .. 0x4B1000 : 23334 instructions, 0 resync
- 0x4B1000 .. 0x4C1000 : 20966 instructions, 0 resync
- 0x4C1000 .. 0x4D1000 : 10417 instructions, 0 resync
- 0x4D1000 .. 0x4E1000 : 10987 instructions, 0 resync
- 0x4E1000 .. 0x4F1000 : 27065 instructions, 0 resync
- 0x4F1000 .. 0x501000 : 20469 instructions, 0 resync
- 0x501000 .. 0x511000 : 22990 instructions, 0 resync
- 0x511000 .. 0x521000 : 15937 instructions, 0 resync
- 0x521000 .. 0x531000 : 22506 instructions, 0 resync
- 0x531000 .. 0x541000 : 23700 instructions, 0 resync
- 0x541000 .. 0x551000 : 21324 instructions, 0 resync
- 0x551000 .. 0x561000 : 23567 instructions, 0 resync
- 0x561000 .. 0x571000 : 19176 instructions, 0 resync
- 0x571000 .. 0x581000 : 20413 instructions, 0 resync
- 0x581000 .. 0x591000 : 15751 instructions, 0 resync
- 0x591000 .. 0x5A1000 : 18413 instructions, 0 resync
- 0x5A1000 .. 0x5B1000 : 21304 instructions, 0 resync
- 0x5B1000 .. 0x5C1000 : 16283 instructions, 0 resync
- 0x5C1000 .. 0x5D1000 : 25171 instructions, 0 resync
- 0x5D1000 .. 0x5E1000 : 23327 instructions, 0 resync
- 0x5E1000 .. 0x5F1000 : 20382 instructions, 0 resync
- 0x5F1000 .. 0x601000 : 22344 instructions, 0 resync
- 0x601000 .. 0x611000 : 19659 instructions, 0 resync
- 0x611000 .. 0x621000 : 19898 instructions, 0 resync
- 0x621000 .. 0x631000 : 21893 instructions, 0 resync
- 0x631000 .. 0x641000 : 24181 instructions, 0 resync
- 0x641000 .. 0x651000 : 20994 instructions, 0 resync
- 0x651000 .. 0x661000 : 23412 instructions, 0 resync
- 0x661000 .. 0x671000 : 2917 instructions, 0 resync
- 0x671000 .. 0x681000 : 23267 instructions, 0 resync
- 0x681000 .. 0x691000 : 0 instructions, 0 resync
- 0x691000 .. 0x6A1000 : 13401 instructions, 0 resync
- 0x6A1000 .. 0x6B1000 : 10748 instructions, 0 resync
- 0x6B1000 .. 0x6C1000 : 24068 instructions, 0 resync
- 0x6C1000 .. 0x6D1000 : 0 instructions, 0 resync
- 0x6D1000 .. 0x6E1000 : 19572 instructions, 0 resync
- 0x6E1000 .. 0x6F1000 : 4081 instructions, 0 resync
- 0x6F1000 .. 0x701000 : 21280 instructions, 0 resync
- 0x701000 .. 0x711000 : 10047 instructions, 0 resync
- 0x711000 .. 0x721000 : 18769 instructions, 0 resync
- 0x721000 .. 0x731000 : 4312 instructions, 0 resync
- 0x731000 .. 0x741000 : 21029 instructions, 0 resync
- 0x741000 .. 0x751000 : 22344 instructions, 0 resync
- 0x751000 .. 0x761000 : 22570 instructions, 0 resync
- 0x761000 .. 0x771000 : 23588 instructions, 0 resync
- 0x771000 .. 0x781000 : 22897 instructions, 0 resync
- 0x781000 .. 0x791000 : 20860 instructions, 0 resync
- 0x791000 .. 0x7A1000 : 680 instructions, 0 resync
- 0x7A1000 .. 0x7B1000 : 20564 instructions, 0 resync
- 0x7B1000 .. 0x7C1000 : 25312 instructions, 0 resync
- 0x7C1000 .. 0x7D1000 : 7002 instructions, 0 resync
- 0x7D1000 .. 0x7E1000 : 12918 instructions, 0 resync

Direct E8 call sites to 0x4D28D0: 0.
All call [reg+0x60] sites: 211.
call [reg+0x60] whose register was loaded from a dword among the four table pointers (0x7E8B38, 0x7E8B1C, 0x7E8B14, 0x7E8B0C): 0.
call [reg+0x60] with the source register loaded from an absolute dword whose static value is one of the four table pointers or one of the eight installer object-base/entry addresses: 0.
Source register loaded by mov reg,[reg] in the previous 8 instructions: 202.
Source-register distribution: eax=79, ecx=27, edx=105.

## 4. Raw dwords, lite immediates, controls

Raw file dwords equal to 0x4D28D0: 1. Hits: .rdata:0x7E8B98
disasm_lite push/mov/lea immediate or direct call/jmp references to 0x4D28D0: 0.
Positive control 0x7c8b3d: inbound E8 3790, raw dword references 0.
Negative controls: 8 deterministic random .text addresses, each verified zero E8 inbound and zero raw dword references (attempts 29).

## 5. Verdict

0x4D28D0 is a leaf arithmetic/getter helper that reads two caller-object dword fields at +0x34 and +0x38, divides each by 256 with round-to-nearest (cdq; and edx,0xff; add eax,edx; sar eax,8), writes the two resulting words into its own stack frame, then stores the packed dword through the caller's pointer argument ([esp+8] after push ecx) and returns 4. It reads no field at [ecx+0], [ecx+4], [ecx+8], or [ecx+0xC], writes no slot of the caller object, and installs no vtable pointer. It does not depend on the object slots installed by the eight sibling installers except through the two data fields +0x34/+0x38, whose initialization is outside this function.

Reach: Reached only indirectly: the installer at 0x4D2544 writes 0x7E8B38 into the object's slot +0; 0x4D2665 loads edx=[edi]; 0x4D266E executes call [edx+0x60], which selects slot 24 of the 25-entry table 0x7E8B38 and resolves to 0x4D28D0. No direct E8 call to 0x4D28D0 was measured in the full .text sweep.

Undecidable without runtime object identity or alias analysis:

- The concrete dynamic type of the object whose slot +0 is written by the installer is not measured; no class name is asserted.
- Alias analysis is absent: a write to the object's slot +0 through a register alias not visible in the linear window cannot be excluded.
- Whether the values at +0x34/+0x38 were initialized by the sibling installers or by another constructor path is not decidable statically from this function alone.
- The dynamic call path selecting slot 24 at runtime (as opposed to the static installer-to-table binding) cannot be observed without execution.

## Self-tests

16/16 passed.
- exe_sha256: PASS (73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476)
- image_base: PASS (0x400000)
- r486_exe_match: PASS (prior evidence hashes match)
- target_first_is_push_ecx: PASS ({'address': '0x4D28D0', 'bytes': '51', 'mnemonic': 'push', 'op_str': 'ecx', 'operands': [{'type': 1, 'access': 1, 'size': 4, 'reg': 'ecx'}]})
- target_reached_ret: PASS ({'address': '0x4D2904', 'bytes': 'c20400', 'mnemonic': 'ret', 'op_str': '4', 'operands': [{'type': 2, 'access': 0, 'size': 4, 'imm': '0x4'}]})
- reads_ecx_34_38: PASS ({'0x0': {'read_from_ecx': False, 'write_to_ecx': False}, '0x4': {'read_from_ecx': False, 'write_to_ecx': False}, '0x8': {'read_from_ecx': False, 'write_to_ecx': False}, '0xC': {'read_from_ecx': False, 'write_to_ecx': False}, '0x34': {'read_from_ecx': True, 'write_to_ecx': False}, '0x38': {'read_from_ecx': True, 'write_to_ecx': False}})
- no_ecx_writes: PASS ({'0x0': {'read_from_ecx': False, 'write_to_ecx': False}, '0x4': {'read_from_ecx': False, 'write_to_ecx': False}, '0x8': {'read_from_ecx': False, 'write_to_ecx': False}, '0xC': {'read_from_ecx': False, 'write_to_ecx': False}, '0x34': {'read_from_ecx': True, 'write_to_ecx': False}, '0x38': {'read_from_ecx': True, 'write_to_ecx': False}})
- table_count_31: PASS (31)
- target_in_tables: PASS (True)
- target_self_identical: PASS (['0x4d28d0'])
- eight_installers: PASS (8)
- text_chunk_cap: PASS (each chunk <= 64KiB)
- coverage: PASS (4063232/4063232 bytes)
- abs_sourced_scan_complete: PASS (0 sites)
- positive_control_nonzero: PASS (0x7c8b3d inbound_e8=3790 raw_dwords=0)
- eight_negative_controls: PASS (attempts=29)
