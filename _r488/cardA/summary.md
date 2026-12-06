# R488 Card A forensic summary

Task header: R488 Card A; 80 rounds explicitly requested; static-only analysis; gamemd.exe never executed.

## PE identity

File: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
Size: 4825360 bytes
SHA256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
ImageBase: 0x400000
Section table: .text VA=0x1000 VS=0x3df38d RAW=0x1000 RS=0x3e0000, .rdata VA=0x3e1000 VS=0x30074 RAW=0x3e1000 RS=0x31000, .data VA=0x412000 VS=0x367be4 RAW=0x412000 RS=0x6c000, .rsrc VA=0x77a000 VS=0x18128 RAW=0x47e000 RS=0x19000, .detour VA=0x793000 VS=0x2718 RAW=0x497000 RS=0x3000
Table 0x7e8b1c maps to RVA 0x3e8b1c, raw offset 0x3e8b1c.

## Vtable dump (25 dwords)

First three targets confirmed: 0x4105e0, 0x4105f0, 0x410600.
Slot 6 target: 0x800768, outside .text (section: .rdata).
All 25 targets: slot0=0x4105e0, slot1=0x4105f0, slot2=0x410600, slot3=0x410210, slot4=0x410220, slot5=0x410230, slot6=0x800768, slot7=0x410260, slot8=0x410300, slot9=0x410310, slot10=0x4d27d0, slot11=0x410450, slot12=0x4d2510, slot13=0x4d24a0, slot14=0x4103e0, slot15=0x4d2910, slot16=0x410470, slot17=0x410480, slot18=0x4d27b0, slot19=0x4d27c0, slot20=0x4d2810, slot21=0x410490, slot22=0x4104a0, slot23=0x4104b0, slot24=0x410440

## Body classification

Each in-.text target was disassembled from its entry through the first ret, capped at 64 instructions or 512 bytes, with detail=True on that single address only. Memory accesses, jumps, esp/stack-arg operations, raw bytes, instruction count, and ending mnemonic were recorded in evidence.json.

Slot 0 target 0x4105e0: thunk; insns=34; end=ret; raw=836c240404e976fcffffcccccccccccc836c240404e906fdffffcccccccccccc...
Slot 1 target 0x4105f0: thunk; insns=26; end=ret; raw=836c240404e906fdffffcccccccccccc836c240404e906fdffffcccccccccccc...
Slot 2 target 0x410600: thunk; insns=18; end=ret; raw=836c240404e906fdffffccccccccccccdd0510177e00dd0508177e00e88f893b...
Slot 3 target 0x410210: reset helper; insns=5; end=ret; raw=8b4424048b50fc8d48fcff522cc20400...
Slot 4 target 0x410220: reset helper; insns=3; end=ret; raw=8b4424048b400cc20400...
Slot 5 target 0x410230: real method; insns=7; end=ret; raw=8b0d30b2a80085c9750c8b4c240433c089410cc20400...
Slot 6 target 0x800768: out_of_text_unclassifiable; insns=None; end=None; raw=...
Slot 7 target 0x410260: real method; insns=7; end=ret; raw=8b44240c5385c07509b8034000805bc20c00...
Slot 8 target 0x410300: constant stub; insns=2; end=ret; raw=b801000000c20400...
Slot 9 target 0x410310: constant stub; insns=2; end=ret; raw=b801000000c20400...
Slot 10 target 0x4d27d0: real method; insns=5; end=ret; raw=8b44240885c07508b803400080c20800...
Slot 11 target 0x410450: reset helper; insns=6; end=ret; raw=8b4c240433c08a512084d20f94c0c20400...
Slot 12 target 0x4d2510: real method; insns=64; end=jl; raw=83ec14538b5c24205556578b7c24285357e85adef3ff33ed3bc50f8c49020000...
Slot 13 target 0x4d24a0: real method; insns=50; end=ret; raw=8b44240c538b5c240855568b74241457505653e868def3ff85c07c488b4b6c8b...
Slot 14 target 0x4103e0: real method; insns=7; end=ret; raw=568b74240c85f67509b8034000805ec20800...
Slot 15 target 0x4d2910: real method; insns=11; end=ret; raw=568bf1e838edfffff644240801740956e818622f0083c4048bc65ec20400...
Slot 16 target 0x410470: unknown; insns=1; end=ret; raw=c3...
Slot 17 target 0x410480: unknown; insns=1; end=ret; raw=c20800...
Slot 18 target 0x4d27b0: constant stub; insns=2; end=ret; raw=b83d000000c3...
Slot 19 target 0x4d27c0: constant stub; insns=2; end=ret; raw=b878000000c3...
Slot 20 target 0x4d2810: reset helper; insns=64; end=pop; raw=56578b7c240c8bf157e8f2dbf3ff8b46248bcf50e827f5fcff8b4e2c518bcfe8...
Slot 21 target 0x410490: constant stub; insns=2; end=ret; raw=83c8ffc3...
Slot 22 target 0x4104a0: constant stub; insns=2; end=ret; raw=33c0c3...
Slot 23 target 0x4104b0: constant stub; insns=2; end=ret; raw=33c0c3...
Slot 24 target 0x410440: constant stub; insns=2; end=ret; raw=b001c3...

## Equivalence classes (first 12 instruction sequences)

Class 0: slots [22, 23] targets 0x4104a0, 0x4104b0
Class 1: slots [0] targets 0x4105e0
Class 2: slots [1] targets 0x4105f0
Class 3: slots [2] targets 0x410600
Class 4: slots [3] targets 0x410210
Class 5: slots [4] targets 0x410220
Class 6: slots [5] targets 0x410230
Class 7: slots [6] targets 0x800768
Class 8: slots [7] targets 0x410260
Class 9: slots [8] targets 0x410300
Class 10: slots [9] targets 0x410310
Class 11: slots [10] targets 0x4d27d0
Class 12: slots [11] targets 0x410450
Class 13: slots [12] targets 0x4d2510
Class 14: slots [13] targets 0x4d24a0
Class 15: slots [14] targets 0x4103e0
Class 16: slots [15] targets 0x4d2910
Class 17: slots [16] targets 0x410470
Class 18: slots [17] targets 0x410480
Class 19: slots [18] targets 0x4d27b0
Class 20: slots [19] targets 0x4d27c0
Class 21: slots [20] targets 0x4d2810
Class 22: slots [21] targets 0x410490
Class 23: slots [24] targets 0x410440

## Shared targets with 0x7e8b38 table

Slot 7 target 0x410260 also at shared slots [0]
Slot 8 target 0x410300 also at shared slots [1]
Slot 9 target 0x410310 also at shared slots [2]
Slot 10 target 0x4d27d0 also at shared slots [3]
Slot 11 target 0x410450 also at shared slots [4]
Slot 12 target 0x4d2510 also at shared slots [5]
Slot 13 target 0x4d24a0 also at shared slots [6]
Slot 14 target 0x4103e0 also at shared slots [7]
Slot 15 target 0x4d2910 also at shared slots [8]
Slot 16 target 0x410470 also at shared slots [9]
Slot 17 target 0x410480 also at shared slots [10]
Slot 18 target 0x4d27b0 also at shared slots [11]
Slot 19 target 0x4d27c0 also at shared slots [12]
Slot 20 target 0x4d2810 also at shared slots [13]
Slot 21 target 0x410490 also at shared slots [14]
Slot 22 target 0x4104a0 also at shared slots [15]
Slot 23 target 0x4104b0 also at shared slots [16]
Slot 24 target 0x410440 also at shared slots [17]

## Controls

positive_known_thunk_0x4105e0: expected=thunk actual=thunk pass=True
positive_known_constant_stub_0x410300: expected=constant stub actual=constant stub pass=True
negative_offsets_plus1_plus2_all_differ_or_invalid: expected=True actual=True pass=True
negative_altered_last_byte_all_invalid_or_differ: expected=True actual=True pass=True
negative_deadbeef_no_valid_classification: expected=True actual=True pass=True

All controls pass: True

## Final verdict

Counts per classification: constant stub=8, out_of_text_unclassifiable=1, real method=7, reset helper=4, thunk=3, unknown=2
Previously unclassified slots (excluding 0,1,2,7,8,9): slot3=reset helper, slot4=reset helper, slot5=real method, slot6=out_of_text_unclassifiable, slot10=real method, slot11=reset helper, slot12=real method, slot13=real method, slot14=real method, slot15=real method, slot16=unknown, slot17=unknown, slot18=constant stub, slot19=constant stub, slot20=reset helper, slot21=constant stub, slot22=constant stub, slot23=constant stub, slot24=constant stub
Undecidable statically: slot 6 target 0x800768 is an out-of-.text outlier; its body cannot be read as code from this PE. Any body whose classification is unknown/unclassifiable is listed in evidence.json final_verdict.undecidable_statically.
No class names were guessed. Reset helper vs real method was decided solely by presence of field accesses and conditional branches in the bounded disassembly.

Artifacts: forensic.py, evidence.json, summary.md in /home/t628/projects/ra2-campaign-forge/_r488/cardA.
