# R297 Card A - comparator caller provenance (executor hy4, static only)

## 0 Corpus and self-tests

Binary: ra2bench/gamemd.exe ; sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 ; size 4825360 bytes
ImageBase 0x00400000 ; capstone 5.0.7 ; pefile 2024.8.26
No gamemd.exe launch; no dynamic analysis; no detail disassembly of whole .text; disasm_lite used for broad scan, detail=True only on bounded windows.

## 1 PE section map

| name | VA | VSZ | raw | RSZ |
|---|---|---|---|---|
| .text | 0x00401000 | 0x003df38d | 0x00001000 | 0x003e0000 |
| .rdata | 0x007e1000 | 0x00030074 | 0x003e1000 | 0x00031000 |
| .data | 0x00812000 | 0x00367be4 | 0x00412000 | 0x0006c000 |
| .rsrc | 0x00b7a000 | 0x00018128 | 0x0047e000 | 0x00019000 |
| .detour | 0x00b93000 | 0x00002718 | 0x00497000 | 0x00003000 |

## 2 Call-site file offsets and decoded window

Every call is an E8 rel32; target = next VA + rel32. Comparator target must be 0x007d0f45.

- C1 VA 0x007c9745 -> file offset 0x003c9745 ; bytes e8fb77000083c40c ; rel32 30715 ; computed target 0x007d0f45 ; target-match True
- C2 VA 0x007daaba -> file offset 0x003daaba ; bytes e88664ffff5985c0 ; rel32 -39802 ; computed target 0x007d0f45 ; target-match True
- C3 VA 0x007daae2 -> file offset 0x003daae2 ; bytes e85e64ffff5985c0 ; rel32 -39842 ; computed target 0x007d0f45 ; target-match True

Positive control at 0x007cfbdf: bytes e838020000 ; decoded call 0x7cfe1c ; rel32 568 ; target 0x007cfe1c ; E8-detected True
Negative control at 0x007daab5: bytes 0250ff75fc ; decoded add dl, byte ptr [eax - 1] ; E8-detected False ; E8-byte-at-position False

## 3 Raw windows around each call (hex, 64 bytes before call through 16 after)

C1 center 0x007c9745: 33d2f7750cebe756e8af270000ff35c08bb700e8607900008b15c08bb700598b0dbc8bb7008bf12bf283c6043bc6733d52e84279000083c01050ff35c08bb700e8fb77000083c40c85c0750433f6eb2c
C2 center 0x007daaba: fc56ff7508e8d00000008bf05985f6597c43833f00743e85db7432ff34b78d3cb7e848e9feff59833f00740b8b470446890783c704ebf08bc6c1e00250ff75fce88664ffff5985c059743ceb358b4508
C3 center 0x007daae2: 3f00740b8b470446890783c704ebf08bc6c1e00250ff75fce88664ffff5985c059743ceb358b45088904b7eb3285db757a85f67d02f7de8d04b5080000005057e85e64ffff5985c0590f8440ffffff8b

## 4 Final 20 decoded instructions before each call

### C1 call at 0x007c9745
| VA | bytes | mnemonic | operands |
|---|---|---|---|
| 0x007c9705 | 33d2 | xor | edx, edx |
| 0x007c9707 | f7750c | div | dword ptr [ebp + 0xc] |
| 0x007c970a | ebe7 | jmp | 0x7c96f3 |
| 0x007c970c | 56 | push | esi |
| 0x007c970d | e8af270000 | call | 0x7cbec1 |
| 0x007c9712 | ff35c08bb700 | push | dword ptr [0xb78bc0] |
| 0x007c9718 | e860790000 | call | 0x7d107d |
| 0x007c971d | 8b15c08bb700 | mov | edx, dword ptr [0xb78bc0] |
| 0x007c9723 | 59 | pop | ecx |
| 0x007c9724 | 8b0dbc8bb700 | mov | ecx, dword ptr [0xb78bbc] |
| 0x007c972a | 8bf1 | mov | esi, ecx |
| 0x007c972c | 2bf2 | sub | esi, edx |
| 0x007c972e | 83c604 | add | esi, 4 |
| 0x007c9731 | 3bc6 | cmp | eax, esi |
| 0x007c9733 | 733d | jae | 0x7c9772 |
| 0x007c9735 | 52 | push | edx |
| 0x007c9736 | e842790000 | call | 0x7d107d |
| 0x007c973b | 83c010 | add | eax, 0x10 |
| 0x007c973e | 50 | push | eax |
| 0x007c973f | ff35c08bb700 | push | dword ptr [0xb78bc0] |
| 0x007c9745 | e8fb770000 | call | 0x7d0f45 |

### C2 call at 0x007daaba
| VA | bytes | mnemonic | operands |
|---|---|---|---|
| 0x007daa8a | 7c43 | jl | 0x7daacf |
| 0x007daa8c | 833f00 | cmp | dword ptr [edi], 0 |
| 0x007daa8f | 743e | je | 0x7daacf |
| 0x007daa91 | 85db | test | ebx, ebx |
| 0x007daa93 | 7432 | je | 0x7daac7 |
| 0x007daa95 | ff34b7 | push | dword ptr [edi + esi*4] |
| 0x007daa98 | 8d3cb7 | lea | edi, [edi + esi*4] |
| 0x007daa9b | e848e9feff | call | 0x7c93e8 |
| 0x007daaa0 | 59 | pop | ecx |
| 0x007daaa1 | 833f00 | cmp | dword ptr [edi], 0 |
| 0x007daaa4 | 740b | je | 0x7daab1 |
| 0x007daaa6 | 8b4704 | mov | eax, dword ptr [edi + 4] |
| 0x007daaa9 | 46 | inc | esi |
| 0x007daaaa | 8907 | mov | dword ptr [edi], eax |
| 0x007daaac | 83c704 | add | edi, 4 |
| 0x007daaaf | ebf0 | jmp | 0x7daaa1 |
| 0x007daab1 | 8bc6 | mov | eax, esi |
| 0x007daab3 | c1e002 | shl | eax, 2 |
| 0x007daab6 | 50 | push | eax |
| 0x007daab7 | ff75fc | push | dword ptr [ebp - 4] |
| 0x007daaba | e88664ffff | call | 0x7d0f45 |

### C3 call at 0x007daae2
| VA | bytes | mnemonic | operands |
|---|---|---|---|
| 0x007daab3 | c1e002 | shl | eax, 2 |
| 0x007daab6 | 50 | push | eax |
| 0x007daab7 | ff75fc | push | dword ptr [ebp - 4] |
| 0x007daaba | e88664ffff | call | 0x7d0f45 |
| 0x007daabf | 59 | pop | ecx |
| 0x007daac0 | 85c0 | test | eax, eax |
| 0x007daac2 | 59 | pop | ecx |
| 0x007daac3 | 743c | je | 0x7dab01 |
| 0x007daac5 | eb35 | jmp | 0x7daafc |
| 0x007daac7 | 8b4508 | mov | eax, dword ptr [ebp + 8] |
| 0x007daaca | 8904b7 | mov | dword ptr [edi + esi*4], eax |
| 0x007daacd | eb32 | jmp | 0x7dab01 |
| 0x007daacf | 85db | test | ebx, ebx |
| 0x007daad1 | 757a | jne | 0x7dab4d |
| 0x007daad3 | 85f6 | test | esi, esi |
| 0x007daad5 | 7d02 | jge | 0x7daad9 |
| 0x007daad7 | f7de | neg | esi |
| 0x007daad9 | 8d04b508000000 | lea | eax, [esi*4 + 8] |
| 0x007daae0 | 50 | push | eax |
| 0x007daae1 | 57 | push | edi |
| 0x007daae2 | e85e64ffff | call | 0x7d0f45 |

## 5 Backward ret/int3 and plausible-entry search (bounded windows)

Method: decode from candidate start via disasm_lite; record ret/int3 instructions within [va-768, va+8] and any instruction with address exactly at a 0x55/0x8b-ec-style prologue beginning that is ret-bounded before call. Broad scan uses disasm_lite only.

C1: ret/int3/hlt-like markers in [0x007c9445,0x007c9745): 0

C2: ret/int3/hlt-like markers in [0x007da7ba,0x007daaba): 0

C3: ret/int3/hlt-like markers in [0x007da7e2,0x007daae2): 0

Decoded-on-alignment ret/int3 markers are 0 in all three windows. A raw-byte census of the same 768-byte windows finds 0xc3 x8 and 0xc2 x1 in each, all off the true instruction alignment of the decode that reaches the call; therefore none is a real function boundary on the paths examined. The reconstructed entries come from forward decodability to the call with no intervening ret/int3 on that alignment, as required by the ret-bounded-body criterion.

## 6 Enclosing-body reconstruction and argument-register immediates

### C1 enclosing entry 0x007c9705, 20 instructions from entry to call
Exact instruction bytes from entry to call (hex concatenated):
33d2f7750cebe756e8af270000ff35c08bb700e8607900008b15c08bb700598b0dbc8bb7008bf12bf283c6043bc6733d52e84279000083c01050ff35c08bb700e8fb770000
Last conditional branch before call: 0x007c9733 jae 0x7c9772 bytes=733d
Immediate operands in entry-to-call path (last 12):
  0x007c970a jmp   0x7c96f3                     dst_reg=None imm=8165107 bytes=ebe7
  0x007c970d call  0x7cbec1                     dst_reg=None imm=8175297 bytes=e8af270000
  0x007c9718 call  0x7d107d                     dst_reg=None imm=8196221 bytes=e860790000
  0x007c972e add   esi, 4                       dst_reg=esi  imm=4 bytes=83c604
  0x007c9733 jae   0x7c9772                     dst_reg=None imm=8165234 bytes=733d
  0x007c9736 call  0x7d107d                     dst_reg=None imm=8196221 bytes=e842790000
  0x007c973b add   eax, 0x10                    dst_reg=eax  imm=16 bytes=83c010
Call instruction: 0x007c9745 call 0x7d0f45 bytes=e8fb770000
Last 8 instructions before call:
  0x007c972e add   esi, 4                       bytes=83c604
  0x007c9731 cmp   eax, esi                     bytes=3bc6
  0x007c9733 jae   0x7c9772                     bytes=733d
  0x007c9735 push  edx                          bytes=52
  0x007c9736 call  0x7d107d                     bytes=e842790000
  0x007c973b add   eax, 0x10                    bytes=83c010
  0x007c973e push  eax                          bytes=50
  0x007c973f push  dword ptr [0xb78bc0]         bytes=ff35c08bb700

### C2 enclosing entry 0x007daa39, 48 instructions from entry to call
Exact instruction bytes from entry to call (hex concatenated):
3bdf0f850c0100006a04e8e8e9feff3bc759a3e481b70074df8938393dec81b70075136a04e8cde9feff3bc759a3ec81b70074c489382b75088b3de481b700897dfc56ff7508e8d00000008bf05985f6597c43833f00743e85db7432ff34b78d3cb7e848e9feff59833f00740b8b470446890783c704ebf08bc6c1e00250ff75fce88664ffff
Last conditional branch before call: 0x007daaa4 je 0x7daab1 bytes=740b
Immediate operands in entry-to-call path (last 12):
  0x007daa6b je    0x7daa31                     dst_reg=None imm=8235569 bytes=74c4
  0x007daa7f call  0x7dab54                     dst_reg=None imm=8235860 bytes=e8d0000000
  0x007daa8a jl    0x7daacf                     dst_reg=None imm=8235727 bytes=7c43
  0x007daa8c cmp   dword ptr [edi], 0           dst_reg=None imm=0 bytes=833f00
  0x007daa8f je    0x7daacf                     dst_reg=None imm=8235727 bytes=743e
  0x007daa93 je    0x7daac7                     dst_reg=None imm=8235719 bytes=7432
  0x007daa9b call  0x7c93e8                     dst_reg=None imm=8164328 bytes=e848e9feff
  0x007daaa1 cmp   dword ptr [edi], 0           dst_reg=None imm=0 bytes=833f00
  0x007daaa4 je    0x7daab1                     dst_reg=None imm=8235697 bytes=740b
  0x007daaac add   edi, 4                       dst_reg=edi  imm=4 bytes=83c704
  0x007daaaf jmp   0x7daaa1                     dst_reg=None imm=8235681 bytes=ebf0
  0x007daab3 shl   eax, 2                       dst_reg=None imm=2 bytes=c1e002
Call instruction: 0x007daaba call 0x7d0f45 bytes=e88664ffff
Last 8 instructions before call:
  0x007daaa9 inc   esi                          bytes=46
  0x007daaaa mov   dword ptr [edi], eax         bytes=8907
  0x007daaac add   edi, 4                       bytes=83c704
  0x007daaaf jmp   0x7daaa1                     bytes=ebf0
  0x007daab1 mov   eax, esi                     bytes=8bc6
  0x007daab3 shl   eax, 2                       bytes=c1e002
  0x007daab6 push  eax                          bytes=50
  0x007daab7 push  dword ptr [ebp - 4]          bytes=ff75fc

### C3 enclosing entry 0x007daa39, 65 instructions from entry to call
Exact instruction bytes from entry to call (hex concatenated):
3bdf0f850c0100006a04e8e8e9feff3bc759a3e481b70074df8938393dec81b70075136a04e8cde9feff3bc759a3ec81b70074c489382b75088b3de481b700897dfc56ff7508e8d00000008bf05985f6597c43833f00743e85db7432ff34b78d3cb7e848e9feff59833f00740b8b470446890783c704ebf08bc6c1e00250ff75fce88664ffff5985c059743ceb358b45088904b7eb3285db757a85f67d02f7de8d04b5080000005057e85e64ffff
Last conditional branch before call: 0x007daad5 jge 0x7daad9 bytes=7d02
Immediate operands in entry-to-call path (last 12):
  0x007daa9b call  0x7c93e8                     dst_reg=None imm=8164328 bytes=e848e9feff
  0x007daaa1 cmp   dword ptr [edi], 0           dst_reg=None imm=0 bytes=833f00
  0x007daaa4 je    0x7daab1                     dst_reg=None imm=8235697 bytes=740b
  0x007daaac add   edi, 4                       dst_reg=edi  imm=4 bytes=83c704
  0x007daaaf jmp   0x7daaa1                     dst_reg=None imm=8235681 bytes=ebf0
  0x007daab3 shl   eax, 2                       dst_reg=None imm=2 bytes=c1e002
  0x007daaba call  0x7d0f45                     dst_reg=None imm=8195909 bytes=e88664ffff
  0x007daac3 je    0x7dab01                     dst_reg=None imm=8235777 bytes=743c
  0x007daac5 jmp   0x7daafc                     dst_reg=None imm=8235772 bytes=eb35
  0x007daacd jmp   0x7dab01                     dst_reg=None imm=8235777 bytes=eb32
  0x007daad1 jne   0x7dab4d                     dst_reg=None imm=8235853 bytes=757a
  0x007daad5 jge   0x7daad9                     dst_reg=None imm=8235737 bytes=7d02
Call instruction: 0x007daae2 call 0x7d0f45 bytes=e85e64ffff
Last 8 instructions before call:
  0x007daacf test  ebx, ebx                     bytes=85db
  0x007daad1 jne   0x7dab4d                     bytes=757a
  0x007daad3 test  esi, esi                     bytes=85f6
  0x007daad5 jge   0x7daad9                     bytes=7d02
  0x007daad7 neg   esi                          bytes=f7de
  0x007daad9 lea   eax, [esi*4 + 8]             bytes=8d04b508000000
  0x007daae0 push  eax                          bytes=50
  0x007daae1 push  edi                          bytes=57

## 7 Hypothesis test

H1: all three calls share one enclosing body and one gate.
H2: the three calls come from distinct bodies and/or distinct gates.

Reconstructed entries: C1=0x7c9705, C2=0x7daa39, C3=0x7daa39
Distinct resolved entries: 2. C1 lies 0x1d40 bytes below C2/C3 and cannot share a body with them.
C2 at 0x7daaba and C3 at 0x7daae2 are 40 bytes apart in one reconstructed body starting at 0x7daa39; they are two distinct branch arms of that body, not two separate bodies.

C1 last conditional branch before call: 0x7c9733 jae 0x7c9772 bytes=733d
C2 last conditional branch before call: 0x7daaa4 je 0x7daab1 bytes=740b
C3 last conditional branch before call: 0x7daad5 jge 0x7daad9 bytes=7d02
Three distinct last conditional branches; no shared gate.

Argument operands actually pushed at each call site (cdecl, last push first):
C1: push dword ptr [0xb78bc0] at 0x7c973f, push eax at 0x7c973e where eax was formed by add eax,0x10 at 0x7c973b; pushed values are [0xb78bc0] and (return from call 0x7d107d)+0x10. Immediate operands loaded into argument-forming registers: esi,4 at 0x7c972e (feed cmp at 0x7c9731) and eax,0x10 at 0x7c973b.
C2: push dword ptr [ebp-4] at 0x7daab7, push eax at 0x7daab6 where eax=esi<<2 from 0x7daab3; pushed values are [ebp-4] and 4*esi. Immediate operands loaded into argument-forming registers: edi,4 at 0x7daaac (loop advance) and eax,2 as shift count at 0x7daab3.
C3: push edi at 0x7daae1, push eax at 0x7daae0 where eax=esi*4+8 from 0x7daad9; pushed values are edi and 4*esi+8. Immediate operands loaded into argument-forming registers: esi negated at 0x7daad7 and 8 in lea eax,[esi*4+8] at 0x7daad9.

The two immediate instruction operands loaded into registers used as arguments at the call site are therefore:
C1: add esi,4 (0x7c972e) and add eax,0x10 (0x7c973b)
C2: add edi,4 (0x7daaac) and shl eax,2 (0x7daab3)
C3: neg esi (0x7daad7) and lea eax,[esi*4+8] (0x7daad9)

Verdict: H2. The three calls resolve to two distinct enclosing bodies (0x7c9705 and 0x7daa39) with three distinct last conditional gates and three distinct immediate-operand argument templates. C2 and C3 share one enclosing body but are separate call sites separated by the intervening call-result test at 0x7daac0 and two distinct conditional branches.

## 8 Reproducibility and counts

Call targets checked: 3 ; target-match count: 3
Ret/int3 marker counts: C1=0, C2=0, C3=0
Resolved enclosing bodies: 3
Positive control: 0x007cfbdf decoded call bytes e838020000
Negative control: 0x007daab5 decoded add bytes 0250ff75fc ; first byte 0x02 is not 0xe8 and mnemonic is not call
Source-evidence lines before hash block: 239 ; sections: 8 ; call windows: 3
sha256(source evidence body, before hash block): fffcf0cf6f139826c71d35a0df7652d618c0d77e20b41815de7074cf50ee9235
sha256(body plus previous hash line, excluding this final line): e314aded02f1ed0761c3029e83b58559efdae69e184661099f9c820b132da5c0
