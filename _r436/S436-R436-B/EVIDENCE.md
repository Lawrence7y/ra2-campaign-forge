=== S436-R436-B ONE-SHOT STATIC FORENSICS ===
EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
EXE size: 4825360
EXE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | expected 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 | MATCH
capstone: 5.0.7
VA->raw: VA - 0x400000 ; detail=True only on 2 x 0x140B windows

## SITE A 0x43AE50
start 0x43AE50 ; start bytes[0x0:0x6]=568bf18a4608 (expected 568bf18a4608)
E8-byte offsets in first 0x40: 0x43AE5D, 0x43AE8D
first E8: VA=0x43AE5D bytes=e8dbdc3800 rel32=3726555 target=0x7C8B3D
positive control: PASS (expect bytes e8dbdc3800 / rel 3726555 / target 0x7C8B3D)
disasm window [0x43AE50,0x43AEA2) = 82 bytes
   0x0043AE50  56                 push esi
   0x0043AE51  8bf1               mov esi, ecx
   0x0043AE53  8a4608             mov al, byte ptr [esi + 8]
   0x0043AE56  84c0               test al, al
   0x0043AE58  740b               je 0x43ae65
   0x0043AE5A  8b06               mov eax, dword ptr [esi]
   0x0043AE5C  50                 push eax
   0x0043AE5D  e8dbdc3800         call 0x7c8b3d
   0x0043AE62  83c404             add esp, 4
   0x0043AE65  c70600000000       mov dword ptr [esi], 0
   0x0043AE6B  c7460400000000     mov dword ptr [esi + 4], 0
   0x0043AE72  c6460800           mov byte ptr [esi + 8], 0
   0x0043AE76  5e                 pop esi
   0x0043AE77  c3                 ret 
   0x0043AE78  90                 nop 
   0x0043AE79  90                 nop 
   0x0043AE7A  90                 nop 
   0x0043AE7B  90                 nop 
   0x0043AE7C  90                 nop 
   0x0043AE7D  90                 nop 
   0x0043AE7E  90                 nop 
   0x0043AE7F  90                 nop 
   0x0043AE80  56                 push esi
   0x0043AE81  8bf1               mov esi, ecx
   0x0043AE83  8a4608             mov al, byte ptr [esi + 8]
   0x0043AE86  84c0               test al, al
   0x0043AE88  740b               je 0x43ae95
   0x0043AE8A  8b06               mov eax, dword ptr [esi]
   0x0043AE8C  50                 push eax
   0x0043AE8D  e8abdc3800         call 0x7c8b3d
   0x0043AE92  83c404             add esp, 4
   0x0043AE95  c70600000000       mov dword ptr [esi], 0
   0x0043AE9B  c7460400000000     mov dword ptr [esi + 4], 0
defs before call: ecx=[]
defs before call: ebx=[]
defs before call: eax=['0x43AE5A mov eax, dword ptr [esi] <- mem[esi]', '0x43AE5C push eax <- implicit']
[esp+X] writes before call: {}
global reads before call: []
0x431b80 direct calls in-window before call: 0
0x431b80 E8-pattern in [call-0x100,call): 0 @ [] (informational, mostly pre-start)
eax->[esp+X] write present before call: False
post-call disasm (to 0x43AEA2):
   0x0043AE5D  e8dbdc3800         call 0x7c8b3d
   0x0043AE62  83c404             add esp, 4
   0x0043AE65  c70600000000       mov dword ptr [esi], 0
   0x0043AE6B  c7460400000000     mov dword ptr [esi + 4], 0
   0x0043AE72  c6460800           mov byte ptr [esi + 8], 0
   0x0043AE76  5e                 pop esi
   0x0043AE77  c3                 ret 
   0x0043AE78  90                 nop 
   0x0043AE79  90                 nop 
   0x0043AE7A  90                 nop 
   0x0043AE7B  90                 nop 
   0x0043AE7C  90                 nop 
   0x0043AE7D  90                 nop 
   0x0043AE7E  90                 nop 
   0x0043AE7F  90                 nop 
   0x0043AE80  56                 push esi
   0x0043AE81  8bf1               mov esi, ecx
   0x0043AE83  8a4608             mov al, byte ptr [esi + 8]
   0x0043AE86  84c0               test al, al
   0x0043AE88  740b               je 0x43ae95
   0x0043AE8A  8b06               mov eax, dword ptr [esi]
   0x0043AE8C  50                 push eax
   0x0043AE8D  e8abdc3800         call 0x7c8b3d
   0x0043AE92  83c404             add esp, 4
   0x0043AE95  c70600000000       mov dword ptr [esi], 0
   0x0043AE9B  c7460400000000     mov dword ptr [esi + 4], 0
post-call re-read of ecx/ebx/[esp+X]: NONE within same function (0x43AE51..0x43AE77). Note: 0x43AE81 'mov esi,ecx' belongs to the NEXT function at 0x43AE80, excluded from same-object re-read.

## SITE B 0x6D0270
start 0x6D0270 ; start bytes[0x0:0x6]=5657e87959fd (expected 5657e8)
E8-byte offsets in first 0x40: 0x6D0272, 0x6D028B
first E8: VA=0x6D0272 bytes=e87959fdff rel32=-173703 target=0x6A5BF0
positive control: PASS (expect bytes e87959fdff / rel -173703 / target 0x6A5BF0)
disasm window [0x6D0270,0x6D02B7) = 71 bytes
   0x006D0270  56                 push esi
   0x006D0271  57                 push edi
   0x006D0272  e87959fdff         call 0x6a5bf0
   0x006D0277  33ff               xor edi, edi
   0x006D0279  be48c1b000         mov esi, 0xb0c148
   0x006D027E  8a87dccbb000       mov al, byte ptr [edi + 0xb0cbdc]
   0x006D0284  84c0               test al, al
   0x006D0286  7412               je 0x6d029a
   0x006D0288  8b06               mov eax, dword ptr [esi]
   0x006D028A  50                 push eax
   0x006D028B  e8ad880f00         call 0x7c8b3d
   0x006D0290  83c404             add esp, 4
   0x006D0293  c687dccbb00000     mov byte ptr [edi + 0xb0cbdc], 0
   0x006D029A  c70600000000       mov dword ptr [esi], 0
   0x006D02A0  83c604             add esi, 4
   0x006D02A3  47                 inc edi
   0x006D02A4  81feacc1b000       cmp esi, 0xb0c1ac
   0x006D02AA  7cd2               jl 0x6d027e
   0x006D02AC  5f                 pop edi
   0x006D02AD  5e                 pop esi
   0x006D02AE  c3                 ret 
   0x006D02AF  90                 nop 
   0x006D02B0  81ec18010000       sub esp, 0x118
   0x006D02B6  55                 push ebp
defs before call: ecx=[]
defs before call: ebx=[]
defs before call: eax=[]
[esp+X] writes before call: {}
global reads before call: []
0x431b80 direct calls in-window before call: 0
0x431b80 E8-pattern in [call-0x100,call): 0 @ [] (informational, mostly pre-start)
eax->[esp+X] write present before call: False
post-call disasm (to 0x6D02B7):
   0x006D0272  e87959fdff         call 0x6a5bf0
   0x006D0277  33ff               xor edi, edi
   0x006D0279  be48c1b000         mov esi, 0xb0c148
   0x006D027E  8a87dccbb000       mov al, byte ptr [edi + 0xb0cbdc]
   0x006D0284  84c0               test al, al
   0x006D0286  7412               je 0x6d029a
   0x006D0288  8b06               mov eax, dword ptr [esi]
   0x006D028A  50                 push eax
   0x006D028B  e8ad880f00         call 0x7c8b3d
   0x006D0290  83c404             add esp, 4
   0x006D0293  c687dccbb00000     mov byte ptr [edi + 0xb0cbdc], 0
   0x006D029A  c70600000000       mov dword ptr [esi], 0
   0x006D02A0  83c604             add esi, 4
   0x006D02A3  47                 inc edi
   0x006D02A4  81feacc1b000       cmp esi, 0xb0c1ac
   0x006D02AA  7cd2               jl 0x6d027e
   0x006D02AC  5f                 pop edi
   0x006D02AD  5e                 pop esi
   0x006D02AE  c3                 ret 
   0x006D02AF  90                 nop 
   0x006D02B0  81ec18010000       sub esp, 0x118
   0x006D02B6  55                 push ebp
post-call re-read of ecx/ebx/[esp+X]: NONE

## NEGATIVE CONTROL
bytes at 0x43AE51: 8bf18a460884c0740b8b0650e8dbdc38
decoded: 0x43AE51 8bf1 mov esi, ecx
negative control (0x43AE51 not call 0x7C8B3D): PASS

## JUDGMENT
controls all pass: True
H1 trigger (0x431b80 in-window before call AND eax->stack): False
H2 conditions (no H1, no post re-read within same function): True
JUDGMENT: H2

## MISSING EVIDENCE
- Callers of 0x43AE50 / 0x6D0270 lie outside the 0x140B window; incoming ecx provenance not traced (static scope limit).
- 0x100-before-call E8-pattern hits fall before function start (previous function tail); not used as constructor-family evidence.
- Runtime object identity/type not inferable statically; no gamemd.exe launch per card.

## ROUNDS / OVERTIME
actual_rounds: 5 (harness num_turns; card self-reported 3)
OVERTIME: 0
