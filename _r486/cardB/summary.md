# R486 Card B forensic summary

EXE SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476. Image base 0x400000. Capstone 5.0.7, pefile 2024.8.26. Static analysis only; gamemd.exe was not launched.

## Self-tests

All self-tests passed: True. Failed: none. Text sweep coverage 4063430/4063232 bytes (100.000%), chunk size 65536 bytes, resync events 116.

## 1. Installer dataflow and dispatch

Decoded window 0x4D2544 through 0x4D2690; stop reason: end_va; instructions: 106. Four-slot immediates observed in order: 0x7E8B38, 0x7E8B1C, 0x7E8B14, 0x7E8B0C.

Writes to ESI/EDI up to the last four-slot write:

| address | instruction | source operand | previous instruction |
|---|---|---|---|
| none before the four-slot install | no write to ESI or EDI measured in the window | n/a | n/a |

EDI origin verdict: incoming EDI value at function entry: the window 0x4D2544..0x4D2570 contains no write to EDI before 0x4D255C uses it as the object base; it is not the return value of call 0x4D2DB0 (ECX=ESI is passed, the result is in EAX, and no mov edi,eax occurs) and is not derived from ECX/EDX or a stack local in the window.
Proving instructions: 0x4D2544 push ebp; 0x4D2545 mov ecx,esi; 0x4D2547 call 0x4D2DB0; 0x4D254C..0x4D2559 write through ESI and the stack, not to EDI; 0x4D255C mov dword ptr [edi],0x7E8B38 is the first use of the incoming EDI; no instruction writing EDI appears before 0x4D2570 in the detail-decoded window.
Direct writes to object slot +0 before dispatch: 1; overwrites after the four-slot install and before dispatch: 0.
Dispatch instruction: call dword ptr [edx + 0x60] at 0x4D266E. Linear .text pattern matches: 112.
Pattern match: mov at 0x4220C5 base ecx, call at 0x4220C8, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x425186 base ecx, call at 0x425188, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x426DB4 base ecx, call at 0x426DB6, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x432FE2 base edi, call at 0x432FE6, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x43315B base edi, call at 0x43315F, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x433257 base esi, call at 0x43325B, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x433549 base edi, call at 0x43354D, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x43797E base edi, call at 0x437982, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x437EE4 base ebp, call at 0x437EE9, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4ACEE1 base eax, call at 0x4ACEF8, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4ACEEB base ebp, call at 0x4ACEF8, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4AD9F9 base ecx, call at 0x4AD9FB, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BB69D base eax, call at 0x4BB6A0, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BB6BF base eax, call at 0x4BB6C1, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BBAE6 base ecx, call at 0x4BBAE8, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BC288 base ecx, call at 0x4BC28A, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BC4EC base ecx, call at 0x4BC4EE, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BC732 base ecx, call at 0x4BC734, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BCBE9 base ecx, call at 0x4BCBEB, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BD0B5 base ecx, call at 0x4BD0B7, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BD542 base ecx, call at 0x4BD544, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BDA1B base ecx, call at 0x4BDA1D, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BDED1 base ecx, call at 0x4BDED3, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BE597 base ecx, call at 0x4BE599, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BE799 base ecx, call at 0x4BE79B, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BE9A5 base ecx, call at 0x4BE9A7, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BF136 base ecx, call at 0x4BF138, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BF3A4 base ecx, call at 0x4BF3A6, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BF62A base ecx, call at 0x4BF62C, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BF942 base ebp, call at 0x4BF947, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BFA89 base ebp, call at 0x4BFA8E, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BFBE8 base ebp, call at 0x4BFBEB, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4BFD0C base ebp, call at 0x4BFD11, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4C0362 base ecx, call at 0x4C0364, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4C0546 base ecx, call at 0x4C0548, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4C072A base ecx, call at 0x4C072C, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4C0FB4 base ecx, call at 0x4C0FB6, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4C104B base ecx, call at 0x4C104D, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4C1115 base ecx, call at 0x4C1117, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4C11A9 base ecx, call at 0x4C11AB, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4C1223 base ecx, call at 0x4C1225, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4C12BA base ecx, call at 0x4C12BC, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4C1384 base ecx, call at 0x4C1386, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4C1415 base ecx, call at 0x4C1417, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4C46A3 base ecx, call at 0x4C46A5, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x4D2665 base edi, call at 0x4D266E, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x5390E5 base esi, call at 0x5390E9, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x53C07C base ecx, call at 0x53C07E, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x53D83D base ecx, call at 0x53D83F, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x5BE130 base ebp, call at 0x5BE135, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x5C4165 base eax, call at 0x5C4175, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x5C4171 base esi, call at 0x5C4175, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x5E744E base esi, call at 0x5E7452, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x5FD7A1 base ecx, call at 0x5FD7A3, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x5FD89B base ecx, call at 0x5FD89D, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x5FFF69 base ecx, call at 0x5FFF6B, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x607EFA base ecx, call at 0x607EFC, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x60E0B4 base ecx, call at 0x60E0B6, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x612743 base ecx, call at 0x612745, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6128A7 base ecx, call at 0x6128A9, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6176ED base edi, call at 0x6176F1, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6219B8 base ebp, call at 0x6219BD, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x621D17 base ebp, call at 0x621D1C, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x63052D base esi, call at 0x630531, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x641AAB base ecx, call at 0x641AAD, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x641D2E base ecx, call at 0x641D30, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x641D67 base ecx, call at 0x641D69, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x641D67 base ecx, call at 0x641D7F, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x641D7D base ecx, call at 0x641D7F, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x654E13 base ecx, call at 0x654E15, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6B91FE base ecx, call at 0x6B9200, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6B9334 base ecx, call at 0x6B9336, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6B99F0 base edi, call at 0x6B99FB, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6B9ECA base ebp, call at 0x6B9ECF, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6B9F6C base ebp, call at 0x6B9F71, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6BA565 base ebx, call at 0x6BA569, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6BA64F base esp, call at 0x6BA662, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6BA660 base ecx, call at 0x6BA662, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6BAC05 base ecx, call at 0x6BAC07, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6BAC05 base ecx, call at 0x6BAC1F, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6BAC1D base ecx, call at 0x6BAC1F, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6C8AFD base esi, call at 0x6C8B01, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6C8C2D base esi, call at 0x6C8C31, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6D455C base ecx, call at 0x6D455E, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6D493A base ebx, call at 0x6D493E, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6F59D5 base ecx, call at 0x6F59E4, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x6F5FF8 base ecx, call at 0x6F6002, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x760155 base ecx, call at 0x760157, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7609A5 base ecx, call at 0x7609A7, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x760F1A base ecx, call at 0x760F1C, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7B08C2 base esi, call at 0x7B08C6, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7B0A65 base ebp, call at 0x7B0A78, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7B0A74 base esi, call at 0x7B0A78, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BA71C base ebx, call at 0x7BA720, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BA75A base ebx, call at 0x7BA75E, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BA7C0 base ebx, call at 0x7BA7C4, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BA847 base ebx, call at 0x7BA84B, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BA89E base ebx, call at 0x7BA8A2, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BAD6B base esp, call at 0x7BAD80, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BAD7E base ecx, call at 0x7BAD80, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BAEE2 base esi, call at 0x7BAEE4, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BAEF4 base esi, call at 0x7BAEF8, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BAFEB base edi, call at 0x7BAFED, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BAFFD base edi, call at 0x7BB001, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BB1B9 base edi, call at 0x7BB1BB, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BB21A base edi, call at 0x7BB21E, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BB250 base edi, call at 0x7BB254, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BB2BF base edi, call at 0x7BB2C1, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BB31F base edi, call at 0x7BB323, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BB907 base ecx, call at 0x7BB909, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BC1BA base ecx, call at 0x7BC1CD, distance within 8 prior instructions in linear .text stream.
Pattern match: mov at 0x7BC1C9 base ebx, call at 0x7BC1CD, distance within 8 prior instructions in linear .text stream.

## 2. Called function 0x4D2DB0

Prologue: register-save prologue without ebp frame. First 20 instructions decoded: 20. Call sites in first 40 instructions: 1.

| address | instruction | direct target |
|---|---|---|
| 0x4D2E07 | call 0x7c8e17 | 0x7C8E17 |

EAX-return observation: no single statically visible EAX value reaches every examined return. EAX writes: 1; returns examined: 11.
Raw dword occurrences of 0x4D2DB0: 0 across all sections, 0 in .text. disasm_lite operand references: 5; direct E8 call sites: 5.

## 3. Vtable slot 24

Table 0x7E8B38 has 25 dwords; displacement 0x60 gives index 24. Slot target: 0x4D28D0. Occurrences of that target among the 25 slots: 1.

Target prologue, first 20 instructions:

| address | bytes | instruction |
|---|---|---|
| 0x4D28D0 | 51 | push ecx |
| 0x4D28D1 | 8b4134 | mov eax, dword ptr [ecx + 0x34] |
| 0x4D28D4 | 99 | cdq  |
| 0x4D28D5 | 81e2ff000000 | and edx, 0xff |
| 0x4D28DB | 03c2 | add eax, edx |
| 0x4D28DD | c1f808 | sar eax, 8 |
| 0x4D28E0 | 6689442400 | mov word ptr [esp], ax |
| 0x4D28E5 | 8b4138 | mov eax, dword ptr [ecx + 0x38] |
| 0x4D28E8 | 99 | cdq  |
| 0x4D28E9 | 81e2ff000000 | and edx, 0xff |
| 0x4D28EF | 03c2 | add eax, edx |
| 0x4D28F1 | c1f808 | sar eax, 8 |
| 0x4D28F4 | 6689442402 | mov word ptr [esp + 2], ax |
| 0x4D28F9 | 8b442408 | mov eax, dword ptr [esp + 8] |
| 0x4D28FD | 8b4c2400 | mov ecx, dword ptr [esp] |
| 0x4D2901 | 8908 | mov dword ptr [eax], ecx |
| 0x4D2903 | 59 | pop ecx |
| 0x4D2904 | c20400 | ret 4 |
| 0x4D2907 | 90 | nop  |
| 0x4D2908 | 90 | nop  |

Reads [ecx+0x34]: [{'addr': '0x4D28D1', 'bytes': '8b4134', 'instruction': 'mov eax, dword ptr [ecx + 0x34]'}]; reads [ecx+0x38]: [{'addr': '0x4D28E5', 'bytes': '8b4138', 'instruction': 'mov eax, dword ptr [ecx + 0x38]'}]. Stack-word writes: 2; object-field writes: 1.
Write at 0x4D28E0 bytes 6689442400: mov word ptr [esp], ax classification stack_word.
Write at 0x4D28F4 bytes 6689442402: mov word ptr [esp + 2], ax classification stack_word.
Write at 0x4D2901 bytes 8908: mov dword ptr [eax], ecx classification object_field.

## 4. Inbound references and controls

| target | E8 direct calls | E9 direct jumps | raw dword refs all sections |
|---|---:|---:|---:|
| 0x4101C0 | 44 | 0 | 0 |
| 0x4A1D50 | 460 | 0 | 0 |
| 0x4B1A20 | 0 | 0 | 0 |
| 0x4B3630 | 0 | 0 | 0 |
| 0x4B8DF0 | 0 | 0 | 0 |
| 0x4D088D | 0 | 0 | 0 |
| 0x4D0909 | 0 | 0 | 0 |
| 0x4D0A06 | 0 | 0 | 0 |
| 0x4D0CB2 | 0 | 0 | 0 |
| 0x4D0FA5 | 0 | 0 | 0 |
| 0x4D140E | 0 | 0 | 0 |
| 0x4D1663 | 0 | 0 | 0 |
| 0x4D255C | 0 | 0 | 0 |
| 0x4D2DB0 | 5 | 0 | 0 |
| 0x4E3D10 | 0 | 0 | 0 |
| 0x502790 | 0 | 0 | 0 |
| 0x5F6460 | 0 | 0 | 0 |
| 0x5FF190 | 0 | 0 | 1 |
| 0x7BFA60 | 0 | 0 | 0 |

Positive control: 0x4101C0 selected with E8 inbound 44. Negative controls: 8 deterministic random .text addresses, all with E8/E9 inbound zero: True.
Negative 0x4B1A20: E8 0, E9 0, raw dword 0.
Negative 0x4B3630: E8 0, E9 0, raw dword 0.
Negative 0x5F6460: E8 0, E9 0, raw dword 0.
Negative 0x502790: E8 0, E9 0, raw dword 0.
Negative 0x4B8DF0: E8 0, E9 0, raw dword 0.
Negative 0x4E3D10: E8 0, E9 0, raw dword 0.
Negative 0x7BFA60: E8 0, E9 0, raw dword 0.
Negative 0x5FF190: E8 0, E9 0, raw dword 1.

## 5. Verdict and static limits

EDI is the incoming object pointer; it is not produced by call 0x4D2DB0. The four-slot install writes 0x7E8B38 into object slot +0 and no later direct write to EDI slot +0 is measured before the dispatch at 0x4D266E. Therefore the strongest static identity is EDX = [0x7E8B38], and the target of call [EDX+0x60] is slot 24 of that 25-dword table, namely 0x4D28D0. The first 20 instructions of 0x4D28D0 were measured directly and are recorded above.

Cannot be decided from this static evidence alone:

- The concrete dynamic type of the object returned by 0x4D2DB0 is not measured; no class name is asserted.
- A write to slot +0 through an alias of EDI that is not a direct [edi+0] operand cannot be excluded by this linear scan.
- No direct E8 or E9 inbound to the eight installer entries was measured, so their activation context and callers remain undecided.
- Whether a different vtable pointer is ever placed in the object at runtime cannot be decided from this static window.

No class name is asserted here; only measured addresses, bytes and instructions are used.
