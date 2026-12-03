# R295 round5 card A summary

## Identity

- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- Corpus sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- Corpus lines: 1392706

## Helper 0x7b4630..0x7b468b

- Instruction count: 41
- Memory writes: 3
- Write list: 007b463b c70300000000 mov dword ptr [ebx], 0 | 007b465e 8903 mov dword ptr [ebx], eax | 007b4662 c60000 mov byte ptr [eax], 0
- Prologue has three stack pushes including the call return address; string arg is loaded from esp+0xc.
- Allocation call 0x7c8e17, store to [ebx], rep movsd and rep movsb copy, eax=ebx, ret 4.

## Triple offsets

| caller | helper | ecx arg 7b4630 | vtable store | edx 5d7590 | ecx 5d7590 | cleanup 7b46f0 | all match |
|---|---|---|---|---|---|---|---|
| 005d7d5a | 005d7d4d | 0xc | 0x10 | 0xc | 0xc | 005d7d63 | NO |
| 005d7d86 | 005d7d79 | NONE | 0x10 | 0x10 | NONE | 005d7d8f | NO |
| 005d7db2 | 005d7da5 | NONE | 0x14 | 0x14 | NONE | 005d7dbb | NO |
| 005d7dde | 005d7dd1 | NONE | 0x18 | 0x18 | NONE | 005d7de7 | NO |
| 005d7e0a | 005d7dfd | NONE | 0x1c | 0x1c | NONE | 005d7e13 | NO |
| 005d7e36 | 005d7e29 | NONE | 0x20 | 0x20 | NONE | 005d7e3f | NO |

Match count: 0/6.

## Function and slot lifetime

- Enclosing function: 005d7cd7 .. 005d7e49 (98 instructions).
- Intervening calls between triples: 6 (all 0x7b46f0 cleanups).
- Potential vtable-slot overwrites by those calls: 0.
- Detailed esp+0xc and esp+0x10 reads, writes and address computations are in cardA.txt.

## Verdict

- H2.
- H1 falsified by first triple: helper ecx slot esp+0xc differs from vtable slot esp+0x10.
- Fabricated caller, slot and helper controls: PASS.
- Script sha256: 0901ab0f9715234254a8ad08ad4e549fd731670c9ac58c33e2c39936a1b2d444
- Stdout body sha256: 55b0f8e5e065b8f5176a908b4e63785f3e5f17eb2b2e511d9e459cad3f266ac0
- DONE
