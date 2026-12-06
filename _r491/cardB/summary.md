# R491 Card B forensic summary (80 rounds requested)

Mode: t628 static-only. EXE was never started. All numbers below are measured by one rerunnable Python run.

## 1. PE identity and target mapping

File: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Size: 4825360 bytes
ImageBase: 0x400000; Magic: 0x10b; Machine: 0x14c; SizeOfHeaders: 0x1000
Section count: 5

| Index | Name | VA | VSize | RawPtr | RawSize | Characteristics | R | W | X |
|---:|---|---|---|---|---|---|:-:|:-:|:-:|
| 0 | .text | 0x1000 | 0x3df38d | 0x1000 | 0x3e0000 | 0x60000020 | Y | N | Y |
| 1 | .rdata | 0x3e1000 | 0x30074 | 0x3e1000 | 0x31000 | 0x40000040 | Y | N | N |
| 2 | .data | 0x412000 | 0x367be4 | 0x412000 | 0x6c000 | 0xc0000040 | Y | Y | N |
| 3 | .rsrc | 0x77a000 | 0x18128 | 0x47e000 | 0x19000 | 0x40000040 | Y | N | N |
| 4 | .detour | 0x793000 | 0x2718 | 0x497000 | 0x3000 | 0xc0000040 | Y | Y | N |

VA 0x8007d0 maps to section .rdata (index 1).
Section virtual range: 0x7e1000 to 0x811074; raw file range: 0x3e1000 to 0x412000; delta into section: 0x1f7d0.
Raw backed: True; raw file offset: 4196304; MEM_EXECUTE: False; characteristics: 0x40000040.
64 raw bytes: 00000000000000000000000098248200c0078000800780000000000000000000000000000000000001000000e407800000000000000000000000000058248200
Decode source: raw_file_bytes

## 2. Target byte and prologue comparison

First 12 decoded instructions at 0x8007d0:

 1. 0x8007d0  add byte ptr [eax], al  bytes=0000
 2. 0x8007d2  add byte ptr [eax], al  bytes=0000
 3. 0x8007d4  add byte ptr [eax], al  bytes=0000
 4. 0x8007d6  add byte ptr [eax], al  bytes=0000
 5. 0x8007d8  add byte ptr [eax], al  bytes=0000
 6. 0x8007da  add byte ptr [eax], al  bytes=0000
 7. 0x8007dc  cwde  bytes=98
 8. 0x8007dd  and al, 0x82  bytes=2482
 9. 0x8007df  add al, al  bytes=00c0
10. 0x8007e1  pop es  bytes=07
11. 0x8007e2  add byte ptr [eax], 0x80  bytes=800080
12. 0x8007e5  pop es  bytes=07
Common prologue at target: False
Dwords: 0x0, 0x0, 0x0, 0x822498, 0x8007c0, 0x800780, 0x0, 0x0, 0x0, 0x0, 0x1, 0x8007e4, 0x0, 0x0, 0x0, 0x822458
ASCII view: .............$..............................................X$..

Table 0x7e8b38 raw offset: 0x3e8b38; 32 dwords read; slot 25 = 0x8007d0; slot 29 = 0x4d2930.
Direct byte recheck: the raw dword at 0x7e8b38 + 25 * 4 is 0x8007d0; the R490 card premise that slot 29 holds 0x8007d0 is not reproduced by this PE, so slot 25 is measured as the out-of-.text target here.
Among the other 31 targets, 6 begin with a common prologue by decoded first instructions or known byte prefixes.
Per-target details are in evidence.json under table_0x7e8b38.per_target.

## 3. Global dword occurrences and full .text lite sweep

Searched little-endian dwords: 0x887680, 0x887684, 0x887688.
Total raw occurrences: 6

| Global | Raw offset | Mapped VA | Section |
|---|---|---|---|
| 0x887680 | 0x10113 | 0x410113 | .text |
| 0x887680 | 0x104c6 | 0x4104c6 | .text |
| 0x887684 | 0x10118 | 0x410118 | .text |
| 0x887684 | 0x104d0 | 0x4104d0 | .text |
| 0x887688 | 0x1011d | 0x41011d | .text |
| 0x887688 | 0x104d9 | 0x4104d9 | .text |

Text section .text: raw 0x1000 size 0x3e0000, VA start 0x401000.
Swept with disasm_lite in 62 chunks, limit 65536 bytes per chunk, 1197164 lite instructions recorded.
Maximum detail=True window used: 160 bytes.

Instruction classification for each in-text occurrence:

0x887680 at 0x10113 (0x410113): 0x410112 mov dword ptr [0x887680], eax; refs=0x887680 write; write role=source other=eax=
0x887680 at 0x104c6 (0x4104c6): 0x4104c4 mov edx, dword ptr [0x887680]; refs=0x887680 read; read role=destination other=edx=
0x887684 at 0x10118 (0x410118): 0x410117 mov dword ptr [0x887684], eax; refs=0x887684 write; write role=source other=eax=
0x887684 at 0x104d0 (0x4104d0): 0x4104ce mov edx, dword ptr [0x887684]; refs=0x887684 read; read role=destination other=edx=
0x887688 at 0x1011d (0x41011d): 0x41011c mov dword ptr [0x887688], eax; refs=0x887688 write; write role=source other=eax=
0x887688 at 0x104d9 (0x4104d9): 0x4104d7 mov edx, dword ptr [0x887688]; refs=0x887688 read; read role=destination other=edx=

## 4. Writer provenance

Total writers found: 3
0x887680: 1 writer(s) at 0x410112; origins unresolved; convergent 0.
0x887684: 1 writer(s) at 0x410117; origins unresolved; convergent 0.
0x887688: 1 writer(s) at 0x41011c; origins unresolved; convergent 0.

Writer 0x410112 for 0x887680: 0x410112 mov dword ptr [0x887680], eax
Window 0x410092, 160 bytes, 73 instructions.
Source origin: unresolved
Chain: 0x410110: xor eax, eax
Converges with table family: False

Writer 0x410117 for 0x887684: 0x410117 mov dword ptr [0x887684], eax
Window 0x410097, 160 bytes, 69 instructions.
Source origin: unresolved
Chain: 0x410110: xor eax, eax
Converges with table family: False

Writer 0x41011c for 0x887688: 0x41011c mov dword ptr [0x887688], eax
Window 0x41009c, 160 bytes, 64 instructions.
Source origin: unresolved
Chain: 0x410110: xor eax, eax
Converges with table family: False

## 5. Interface function windows

0x4104c0: 100 instructions decoded, 182 bytes.
Global reads: 0x887680@0x4104c4, 0x887684@0x4104ce, 0x887688@0x4104d7
Global writes: none
Object slot stores (+0,+4,+8): 0x4104cc: mov dword ptr [ecx], edx base=ecx disp=0x0 @0x4104cc, 0x4104d4: mov dword ptr [ecx + 4], edx base=ecx disp=0x4 @0x4104d4, 0x4104dd: mov dword ptr [ecx + 8], edx base=ecx disp=0x8 @0x4104dd, 0x410508: mov dword ptr [edx], esi base=edx disp=0x0 @0x410508, 0x41050d: mov dword ptr [edx + 4], esi base=edx disp=0x4 @0x41050d, 0x410514: mov dword ptr [edx + 8], ecx base=edx disp=0x8 @0x410514, 0x410558: mov dword ptr [edx], esi base=edx disp=0x0 @0x410558, 0x41055d: mov dword ptr [edx + 4], esi base=edx disp=0x4 @0x41055d, 0x410564: mov dword ptr [edx + 8], ecx base=edx disp=0x8 @0x410564
Indirect calls: 0x4104fb: call dword ptr [eax + 0x48] @0x4104fb slot_like=True, 0x41054b: call dword ptr [eax + 0x48] @0x41054b slot_like=True
Immediate/direct refs to 0x7e8b38 or 0x7e8b1c: none

0x4104f0: 100 instructions decoded, 159 bytes.
Global reads: none
Global writes: none
Object slot stores (+0,+4,+8): 0x410508: mov dword ptr [edx], esi base=edx disp=0x0 @0x410508, 0x41050d: mov dword ptr [edx + 4], esi base=edx disp=0x4 @0x41050d, 0x410514: mov dword ptr [edx + 8], ecx base=edx disp=0x8 @0x410514, 0x410558: mov dword ptr [edx], esi base=edx disp=0x0 @0x410558, 0x41055d: mov dword ptr [edx + 4], esi base=edx disp=0x4 @0x41055d, 0x410564: mov dword ptr [edx + 8], ecx base=edx disp=0x8 @0x410564
Indirect calls: 0x4104fb: call dword ptr [eax + 0x48] @0x4104fb slot_like=True, 0x41054b: call dword ptr [eax + 0x48] @0x41054b slot_like=True
Immediate/direct refs to 0x7e8b38 or 0x7e8b1c: none

0x410540: 100 instructions decoded, 186 bytes.
Global reads: none
Global writes: none
Object slot stores (+0,+4,+8): 0x410558: mov dword ptr [edx], esi base=edx disp=0x0 @0x410558, 0x41055d: mov dword ptr [edx + 4], esi base=edx disp=0x4 @0x41055d, 0x410564: mov dword ptr [edx + 8], ecx base=edx disp=0x8 @0x410564, 0x4105a9: mov dword ptr [esi], 0x7e1f50 base=esi disp=0x0 @0x4105a9, 0x4105af: mov dword ptr [esi + 4], 0x7e1f34 base=esi disp=0x4 @0x4105af, 0x4105b6: mov dword ptr [esi + 8], 0x7e1f2c base=esi disp=0x8 @0x4105b6, 0x4105e0: sub dword ptr [esp + 4], 4 base=esp disp=0x4 @0x4105e0, 0x4105f0: sub dword ptr [esp + 4], 4 base=esp disp=0x4 @0x4105f0
Indirect calls: 0x41054b: call dword ptr [eax + 0x48] @0x41054b slot_like=True
Immediate/direct refs to 0x7e8b38 or 0x7e8b1c: none

## 6. Controls, self-tests and verdicts

positive_raw_dword_0x887680_found: PASS ({"match_count": 2, "pass": true})
positive_three_reads_at_0x4104c0: PASS ({"globals_read": ["0x887680", "0x887684", "0x887688"], "pass": true, "required": ["0x887680", "0x887684", "0x887688"]})
negative_shift_plus1_zero_at_known_offsets: PASS ({"match_count": 0, "pass": true})
negative_shift_plus2_zero_at_known_offsets: PASS ({"match_count": 0, "pass": true})
negative_deadbeef_zero_at_known_offsets: PASS ({"match_count": 0, "pass": true})

Self-checks: 11 total, 0 failed.

Target verdict: not_a_direct_code_pointer. Reason: section lacks MEM_EXECUTE; bytes do not establish an executable function prologue
Global convergence verdict: no_static_convergence_observed. Reason: no writer in the measured 160-byte windows sourced from the two table families

All controls pass: True. All self-checks pass: True.
