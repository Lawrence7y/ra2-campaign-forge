# S442-R442-B EVIDENCE - 0xB782C4 slot semantics static forensics

## 0 meta
EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
size: 4825360
sha256(measured): 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
sha256(expected): 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
sha256 match: True
map: raw = VA - 0x400000

## 1 three literal refs, +/-8 bytes
VA 0x7C9432 raw 0x3C9432 before8=[7c 12 7e 00 5e c3 ff 35] after8=[c4 82 b7 00 ff 74 24 08]
VA 0x7D105B raw 0x3D105B before8=[8b f8 85 ff 75 1d 83 3d] after8=[c4 82 b7 00 00 74 14 56]
VA 0x7D33D7 raw 0x3D33D7 before8=[8b f8 85 ff 75 22 83 3d] after8=[c4 82 b7 00 00 74 19 56]
note: cmp insns start 2 bytes before literal (83 3d), imm8=00 at literal+4

## 2 positive control
0x7C9430 first6: ff 35 c4 82 b7 00
expected: ff 35 c4 82 b7 00
match: True

## 3 negative control
fictional 0xB782C5 literal hits: 0

## 4 0xB782C4 global literal hits
count: 3
VAs: 0x7C9432, 0x7D105B, 0x7D33D7

## 5a 0x7C9442 body (0x2C bytes, detail=True)
insn count: 16
first ret: 0x7C946D
  0x7C9442: 837c2404e0             cmp      dword ptr [esp + 4], -0x20
  0x7C9447: 7722                   ja       0x7c946b
  0x7C9449: ff742404               push     dword ptr [esp + 4]
  0x7C944D: e81c000000             call     0x7c946e
  0x7C9452: 85c0                   test     eax, eax
  0x7C9454: 59                     pop      ecx
  0x7C9455: 7516                   jne      0x7c946d
  0x7C9457: 39442408               cmp      dword ptr [esp + 8], eax
  0x7C945B: 7410                   je       0x7c946d
  0x7C945D: ff742404               push     dword ptr [esp + 4]
  0x7C9461: e882720000             call     0x7d06e8
  0x7C9466: 85c0                   test     eax, eax
  0x7C9468: 59                     pop      ecx
  0x7C9469: 75de                   jne      0x7c9449
  0x7C946B: 33c0                   xor      eax, eax
  0x7C946D: c3                     ret      
[esp+4] reads: 0x7C9442:cmp dword ptr [esp + 4], -0x20; 0x7C9449:push dword ptr [esp + 4]; 0x7C945D:push dword ptr [esp + 4]
eax/ecx-based deref (mov/cmp/... [reg+disp]): none
LEA reg,[eax/ecx+disp]: none
cmp/test: 0x7C9442:cmp dword ptr [esp + 4], -0x20; 0x7C9452:test eax, eax; 0x7C9457:cmp dword ptr [esp + 8], eax; 0x7C9466:test eax, eax
notes:
  - 0x7C9442 cmp [esp+4],-0x20 ; 0x7C9447 ja -> 0x7C946B xor eax,eax;ret
    unsigned rejects only 0xFFFFFFE1..0xFFFFFFFF i.e. signed -31..-1;
    this is a scalar range/sentinel check, NOT a pointer null check.
  - [esp+4] is only re-pushed as cdecl args to 0x7C946E and 0x7D06E8;
    no LEA/[reg+disp] deref of the value inside this body.

## 5a-adj 0x7C946E helper (bounded, cross-function, not used for verdict)
  0x7C946E: 56                     push     esi
  0x7C946F: 8b742408               mov      esi, dword ptr [esp + 8]
  0x7C9473: 3b3584c58700           cmp      esi, dword ptr [0x87c584]
  0x7C9479: 57                     push     edi
  0x7C947A: 7721                   ja       0x7c949d
  0x7C947C: 6a09                   push     9
  0x7C947E: e872450000             call     0x7cd9f5
  0x7C9483: 56                     push     esi
  0x7C9484: e88a660000             call     0x7cfb13
  0x7C9489: 6a09                   push     9
  0x7C948B: 8bf8                   mov      edi, eax
eax/ecx deref: none

## 5b 0x7D1059 cmp window (literal at 0x7D105B)
cmp insn bytes: 83 3d c4 82 b7 00 00
decoded: 83 3d <disp32=0xB782C4> <imm8=0x00> = cmp dword ptr [0xB782C4], 0
nearest ret after cmp: 0x7D107C
branches near cmp: 0x7D1060:je 0x7d1076
eax/ecx deref in window: none
  0x7D1059: 833dc482b70000         cmp      dword ptr [0xb782c4], 0  <== CMP
  0x7D1060: 7414                   je       0x7d1076
  0x7D1062: 56                     push     esi
  0x7D1063: e880f6ffff             call     0x7d06e8
  0x7D1068: 85c0                   test     eax, eax
  0x7D106A: 59                     pop      ecx
  0x7D106B: 0f8504ffffff           jne      0x7d0f75
  0x7D1071: e9f8feffff             jmp      0x7d0f6e
  0x7D1076: 8bc7                   mov      eax, edi
  0x7D1078: 5f                     pop      edi
  0x7D1079: 5e                     pop      esi
  0x7D107A: 5b                     pop      ebx
  0x7D107B: 5d                     pop      ebp
  0x7D107C: c3                     ret      
  0x7D107D: 56                     push     esi
  0x7D107E: 6a09                   push     9
  0x7D1080: e870c9ffff             call     0x7cd9f5
  0x7D1085: 8b74240c               mov      esi, dword ptr [esp + 0xc]
  0x7D1089: 56                     push     esi
  0x7D108A: e82ee7ffff             call     0x7cf7bd
  0x7D108F: 59                     pop      ecx
  0x7D1090: 85c0                   test     eax, eax
  0x7D1092: 59                     pop      ecx
  0x7D1093: 7410                   je       0x7d10a5
  0x7D1095: 8b76fc                 mov      esi, dword ptr [esi - 4]
  0x7D1098: 6a09                   push     9
  0x7D109A: 83ee09                 sub      esi, 9
  0x7D109D: e8b4c9ffff             call     0x7cda56
  0x7D10A2: 59                     pop      ecx
  0x7D10A3: eb19                   jmp      0x7d10be
  0x7D10A5: 6a09                   push     9
  0x7D10A7: e8aac9ffff             call     0x7cda56
  0x7D10AC: 59                     pop      ecx
  0x7D10AD: 56                     push     esi
  0x7D10AE: 6a00                   push     0
  0x7D10B0: ff359c8bb700           push     dword ptr [0xb78b9c]
  0x7D10B6: ff15a0127e00           call     dword ptr [0x7e12a0]
  0x7D10BC: 8bf0                   mov      esi, eax
  0x7D10BE: 8bc6                   mov      eax, esi
  0x7D10C0: 5e                     pop      esi
  ... (window truncated in listing; deref/ret scanned over full 0x80)

## 5b 0x7D33D5 cmp window (literal at 0x7D33D7)
cmp insn bytes: 83 3d c4 82 b7 00 00
decoded: 83 3d <disp32=0xB782C4> <imm8=0x00> = cmp dword ptr [0xB782C4], 0
nearest ret after cmp: 0x7D33FC
branches near cmp: 0x7D33DC:je 0x7d33f7
eax/ecx deref in window: 0x7D342A:test byte ptr [eax + 0xc], 0x83
  0x7D33D5: 833dc482b70000         cmp      dword ptr [0xb782c4], 0  <== CMP
  0x7D33DC: 7419                   je       0x7d33f7
  0x7D33DE: 56                     push     esi
  0x7D33DF: e804d3ffff             call     0x7d06e8
  0x7D33E4: 85c0                   test     eax, eax
  0x7D33E6: 59                     pop      ecx
  0x7D33E7: 7414                   je       0x7d33fd
  0x7D33E9: eba9                   jmp      0x7d3394
  0x7D33EB: 53                     push     ebx
  0x7D33EC: 6a00                   push     0
  0x7D33EE: 57                     push     edi
  0x7D33EF: e8ec410000             call     0x7d75e0
  0x7D33F4: 83c40c                 add      esp, 0xc
  0x7D33F7: 8bc7                   mov      eax, edi
  0x7D33F9: 5f                     pop      edi
  0x7D33FA: 5e                     pop      esi
  0x7D33FB: 5b                     pop      ebx
  0x7D33FC: c3                     ret      
  0x7D33FD: 33c0                   xor      eax, eax
  0x7D33FF: ebf8                   jmp      0x7d33f9
  0x7D3401: 53                     push     ebx
  0x7D3402: 57                     push     edi
  0x7D3403: 6a02                   push     2
  0x7D3405: 33db                   xor      ebx, ebx
  0x7D3407: e8e9a5ffff             call     0x7cd9f5
  0x7D340C: 59                     pop      ecx
  0x7D340D: 6a03                   push     3
  0x7D340F: 5f                     pop      edi
  0x7D3410: 393de09bb700           cmp      dword ptr [0xb79be0], edi
  0x7D3416: 7e5d                   jle      0x7d3475
  0x7D3418: 56                     push     esi
  0x7D3419: a1c48bb700             mov      eax, dword ptr [0xb78bc4]
  0x7D341E: 8bf7                   mov      esi, edi
  0x7D3420: c1e602                 shl      esi, 2
  0x7D3423: 8b0406                 mov      eax, dword ptr [esi + eax]
  0x7D3426: 85c0                   test     eax, eax
  0x7D3428: 7441                   je       0x7d346b
  0x7D342A: f6400c83               test     byte ptr [eax + 0xc], 0x83
  0x7D342E: 740d                   je       0x7d343d
  0x7D3430: 50                     push     eax
  ... (window truncated in listing; deref/ret scanned over full 0x80)

## 6 auto verdict (for lead review)
cmp encoding 83 3d c4 82 b7 00 00 at both sites: True
deref inside cmp function (before ret, H1-relevant): none
note: 0x7D342A:[eax+0xc] lies AFTER ret 0x7D33FC (next function), excluded
H1 condition (deref/LEA present before ret): False
H2 condition (83 3d imm8 cmp; int range/sentinel check; no deref before ret): True
auto verdict: H2

## 7 rounds (fill by lead)
rounds used: __FILL_BY_LEAD__
OVERTIME: __FILL_BY_LEAD__
