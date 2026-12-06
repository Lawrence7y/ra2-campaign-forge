# S419-R419-A 两虚表写回模板上层链静态取证 EVIDENCE

## 0 输入与完整性
- EXE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
- size: 4825360
- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- expect: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- sha256_match: True
- ImageBase: 0x400000

## 1 节表
name | VA | RVA | VSize | RawOff | RawSize | Chars
.text | 0x401000 | 0x1000 | 0x3df38d | 0x1000 | 0x3e0000 | 0x60000020
.rdata | 0x7e1000 | 0x3e1000 | 0x30074 | 0x3e1000 | 0x31000 | 0x40000040
.data | 0x812000 | 0x412000 | 0x367be4 | 0x412000 | 0x6c000 | 0xc0000040
.rsrc | 0xb7a000 | 0x77a000 | 0x18128 | 0x47e000 | 0x19000 | 0x40000040
.detour | 0xb93000 | 0x793000 | 0x2718 | 0x497000 | 0x3000 | 0xc0000040
- .text VA 0x401000..0x7e038d, raw 0x1000..0x3e1000; blob idx=VA-0x401000 (0x4019a6->c706 verified)
- lite sweep insns=1394186 last=0x7e0fff prologue_candidates=45235

## 2 正控 / 反控
POS 0x4019a6: c706b0167e00 | mov dword ptr [esi], 0x7e16b0 | match=0x7e16b0:True
POS 0x4019ba: c70668167e00 | mov dword ptr [esi], 0x7e1668 | match=0x7e1668:True
POS 0x401953: c70668167e00 | mov dword ptr [esi], 0x7e1668 | match=0x7e1668:True
NEG misalign 0x7e16b1: raw_hits=0 c706/c705_verified=0 (<=2)
NEG misalign 0x7e1669: raw_hits=0 c706/c705_verified=0 (<=2)
NEG random .rdata 0x7e1000: c706/c705 writeback points=0 (expect 0)

## 3 十个写回地址：函数入口 / 逐指令窗口 / 写回与对象指针来源

### 写回 0x473a12 (组A)
- 估计函数入口: 0x4739f0 (前向最近 prologue 启发式)
- 写回指令: c706b0167e00 | mov dword ptr [esi], 0x7e16b0
- 窗口 17 条, 0x4739f0..0x473a27 (首个 ret 截断)
  0x004739f0  56                       push     esi
  0x004739f1  8bf1                     mov      esi, ecx
  0x004739f3  e838700000               call     0x47aa30
  0x004739f8  6a00                     push     0
  0x004739fa  6a00                     push     0
  0x004739fc  8d4e58                   lea      ecx, [esi + 0x58]
  0x004739ff  e8fc72fcff               call     0x43ad00
  0x00473a04  8b442408                 mov      eax, dword ptr [esp + 8]
  0x00473a08  8bce                     mov      ecx, esi
  0x00473a0a  50                       push     eax
  0x00473a0b  c7466400000000           mov      dword ptr [esi + 0x64], 0 [C7-WRITE]
  0x00473a12  c706b0167e00             mov      dword ptr [esi], 0x7e16b0 <==TARGET [C7-WRITE]
  0x00473a18  c7466800000000           mov      dword ptr [esi + 0x68], 0 [C7-WRITE]
  0x00473a1f  e8ec730000               call     0x47ae10
  0x00473a24  8bc6                     mov      eax, esi
  0x00473a26  5e                       pop      esi
  0x00473a27  c20400                   ret      4
- esi 来源: esi <- ecx @0x4739f1

### 写回 0x473a4f (组A)
- 估计函数入口: 0x473a30 (前向最近 prologue 启发式)
- 写回指令: c706b0167e00 | mov dword ptr [esi], 0x7e16b0
- 窗口 19 条, 0x473a30..0x473a73 (首个 ret 截断)
  0x00473a30  56                       push     esi
  0x00473a31  8bf1                     mov      esi, ecx
  0x00473a33  e8f86f0000               call     0x47aa30
  0x00473a38  6a00                     push     0
  0x00473a3a  6a00                     push     0
  0x00473a3c  8d4e58                   lea      ecx, [esi + 0x58]
  0x00473a3f  e8bc72fcff               call     0x43ad00
  0x00473a44  8b4c2408                 mov      ecx, dword ptr [esp + 8]
  0x00473a48  c7466400000000           mov      dword ptr [esi + 0x64], 0 [C7-WRITE]
  0x00473a4f  c706b0167e00             mov      dword ptr [esi], 0x7e16b0 <==TARGET [C7-WRITE]
  0x00473a55  c7466800000000           mov      dword ptr [esi + 0x68], 0 [C7-WRITE]
  0x00473a5c  e8df193400               call     0x7b5440
  0x00473a61  50                       push     eax
  0x00473a62  8bce                     mov      ecx, esi
  0x00473a64  c7466800000000           mov      dword ptr [esi + 0x68], 0 [C7-WRITE]
  0x00473a6b  e8a0730000               call     0x47ae10
  0x00473a70  8bc6                     mov      eax, esi
  0x00473a72  5e                       pop      esi
  0x00473a73  c20400                   ret      4
- esi 来源: esi <- ecx @0x473a31

### 写回 0x473a9b (组A)
- 估计函数入口: 0x473a80 (前向最近 prologue 启发式)
- 写回指令: c706b0167e00 | mov dword ptr [esi], 0x7e16b0
- 窗口 13 条, 0x473a80..0x473aab (首个 ret 截断)
  0x00473a80  56                       push     esi
  0x00473a81  8bf1                     mov      esi, ecx
  0x00473a83  e8a86f0000               call     0x47aa30
  0x00473a88  6a00                     push     0
  0x00473a8a  6a00                     push     0
  0x00473a8c  8d4e58                   lea      ecx, [esi + 0x58]
  0x00473a8f  e86c72fcff               call     0x43ad00
  0x00473a94  c7466400000000           mov      dword ptr [esi + 0x64], 0 [C7-WRITE]
  0x00473a9b  c706b0167e00             mov      dword ptr [esi], 0x7e16b0 <==TARGET [C7-WRITE]
  0x00473aa1  c7466800000000           mov      dword ptr [esi + 0x68], 0 [C7-WRITE]
  0x00473aa8  8bc6                     mov      eax, esi
  0x00473aaa  5e                       pop      esi
  0x00473aab  c3                       ret      
- esi 来源: esi <- ecx @0x473a81

### 写回 0x535a76 (组A)
- 估计函数入口: 0x535a70 (前向最近 prologue 启发式)
- 写回指令: c706b0167e00 | mov dword ptr [esi], 0x7e16b0
- 窗口 11 条, 0x535a70..0x535a96 (首个 ret 截断)
  0x00535a70  56                       push     esi
  0x00535a71  8bf1                     mov      esi, ecx
  0x00535a73  8d4e58                   lea      ecx, [esi + 0x58]
  0x00535a76  c706b0167e00             mov      dword ptr [esi], 0x7e16b0 <==TARGET [C7-WRITE]
  0x00535a7c  c7466400000000           mov      dword ptr [esi + 0x64], 0 [C7-WRITE]
  0x00535a83  e8c853f0ff               call     0x43ae50
  0x00535a88  8bce                     mov      ecx, esi
  0x00535a8a  c70668167e00             mov      dword ptr [esi], 0x7e1668 [C7-WRITE]
  0x00535a90  e8ebc0efff               call     0x431b80
  0x00535a95  5e                       pop      esi
  0x00535a96  c3                       ret      
- esi 来源: esi <- ecx @0x535a71

### 写回 0x75951e (组A)
- 估计函数入口: 0x759510 (前向最近 prologue 启发式)
- 写回指令: c706b0167e00 | mov dword ptr [esi], 0x7e16b0
- 窗口 13 条, 0x759510..0x75953e (首个 ret 截断)
  0x00759510  56                       push     esi
  0x00759511  8bf1                     mov      esi, ecx
  0x00759513  e848eefeff               call     0x748360
  0x00759518  83c604                   add      esi, 4
  0x0075951b  8d4e58                   lea      ecx, [esi + 0x58]
  0x0075951e  c706b0167e00             mov      dword ptr [esi], 0x7e16b0 <==TARGET [C7-WRITE]
  0x00759524  c7466400000000           mov      dword ptr [esi + 0x64], 0 [C7-WRITE]
  0x0075952b  e82019ceff               call     0x43ae50
  0x00759530  8bce                     mov      ecx, esi
  0x00759532  c70668167e00             mov      dword ptr [esi], 0x7e1668 [C7-WRITE]
  0x00759538  e84386cdff               call     0x431b80
  0x0075953d  5e                       pop      esi
  0x0075953e  c3                       ret      
- esi 来源: esi <- ecx @0x759511

### 写回 0x47a9e3 (组B)
- 估计函数入口: 0x47a9d0 (前向最近 prologue 启发式)
- 写回指令: c70668167e00 | mov dword ptr [esi], 0x7e1668
- 窗口 12 条, 0x47a9d0..0x47a9f1 (首个 ret 截断)
  0x0047a9d0  56                       push     esi
  0x0047a9d1  8bf1                     mov      esi, ecx
  0x0047a9d3  e84871fbff               call     0x431b20
  0x0047a9d8  8b442408                 mov      eax, dword ptr [esp + 8]
  0x0047a9dc  8bce                     mov      ecx, esi
  0x0047a9de  50                       push     eax
  0x0047a9df  c6465400                 mov      byte ptr [esi + 0x54], 0
  0x0047a9e3  c70668167e00             mov      dword ptr [esi], 0x7e1668 <==TARGET [C7-WRITE]
  0x0047a9e9  e822040000               call     0x47ae10
  0x0047a9ee  8bc6                     mov      eax, esi
  0x0047a9f0  5e                       pop      esi
  0x0047a9f1  c20400                   ret      4
- esi 来源: esi <- ecx @0x47a9d1

### 写回 0x47aa10 (组B)
- 估计函数入口: 0x47aa00 (前向最近 prologue 启发式)
- 写回指令: c70668167e00 | mov dword ptr [esi], 0x7e1668
- 窗口 13 条, 0x47aa00..0x47aa26 (首个 ret 截断)
  0x0047aa00  56                       push     esi
  0x0047aa01  8bf1                     mov      esi, ecx
  0x0047aa03  e81871fbff               call     0x431b20
  0x0047aa08  8b4c2408                 mov      ecx, dword ptr [esp + 8]
  0x0047aa0c  c6465400                 mov      byte ptr [esi + 0x54], 0
  0x0047aa10  c70668167e00             mov      dword ptr [esi], 0x7e1668 <==TARGET [C7-WRITE]
  0x0047aa16  e825aa3300               call     0x7b5440
  0x0047aa1b  50                       push     eax
  0x0047aa1c  8bce                     mov      ecx, esi
  0x0047aa1e  e8ed030000               call     0x47ae10
  0x0047aa23  8bc6                     mov      eax, esi
  0x0047aa25  5e                       pop      esi
  0x0047aa26  c20400                   ret      4
- esi 来源: esi <- ecx @0x47aa01

### 写回 0x47aa3c (组B)
- 估计函数入口: 0x47aa30 (前向最近 prologue 启发式)
- 写回指令: c70668167e00 | mov dword ptr [esi], 0x7e1668
- 窗口 8 条, 0x47aa30..0x47aa45 (首个 ret 截断)
  0x0047aa30  56                       push     esi
  0x0047aa31  8bf1                     mov      esi, ecx
  0x0047aa33  e8e870fbff               call     0x431b20
  0x0047aa38  c6465400                 mov      byte ptr [esi + 0x54], 0
  0x0047aa3c  c70668167e00             mov      dword ptr [esi], 0x7e1668 <==TARGET [C7-WRITE]
  0x0047aa42  8bc6                     mov      eax, esi
  0x0047aa44  5e                       pop      esi
  0x0047aa45  c3                       ret      
- esi 来源: esi <- ecx @0x47aa31

### 写回 0x535a8a (组B)
- 估计函数入口: 0x535a70 (前向最近 prologue 启发式)
- 写回指令: c70668167e00 | mov dword ptr [esi], 0x7e1668
- 窗口 11 条, 0x535a70..0x535a96 (首个 ret 截断)
  0x00535a70  56                       push     esi
  0x00535a71  8bf1                     mov      esi, ecx
  0x00535a73  8d4e58                   lea      ecx, [esi + 0x58]
  0x00535a76  c706b0167e00             mov      dword ptr [esi], 0x7e16b0 [C7-WRITE]
  0x00535a7c  c7466400000000           mov      dword ptr [esi + 0x64], 0 [C7-WRITE]
  0x00535a83  e8c853f0ff               call     0x43ae50
  0x00535a88  8bce                     mov      ecx, esi
  0x00535a8a  c70668167e00             mov      dword ptr [esi], 0x7e1668 <==TARGET [C7-WRITE]
  0x00535a90  e8ebc0efff               call     0x431b80
  0x00535a95  5e                       pop      esi
  0x00535a96  c3                       ret      
- esi 来源: esi <- ecx @0x535a71

### 写回 0x759532 (组B)
- 估计函数入口: 0x759510 (前向最近 prologue 启发式)
- 写回指令: c70668167e00 | mov dword ptr [esi], 0x7e1668
- 窗口 13 条, 0x759510..0x75953e (首个 ret 截断)
  0x00759510  56                       push     esi
  0x00759511  8bf1                     mov      esi, ecx
  0x00759513  e848eefeff               call     0x748360
  0x00759518  83c604                   add      esi, 4
  0x0075951b  8d4e58                   lea      ecx, [esi + 0x58]
  0x0075951e  c706b0167e00             mov      dword ptr [esi], 0x7e16b0 [C7-WRITE]
  0x00759524  c7466400000000           mov      dword ptr [esi + 0x64], 0 [C7-WRITE]
  0x0075952b  e82019ceff               call     0x43ae50
  0x00759530  8bce                     mov      ecx, esi
  0x00759532  c70668167e00             mov      dword ptr [esi], 0x7e1668 <==TARGET [C7-WRITE]
  0x00759538  e84386cdff               call     0x431b80
  0x0075953d  5e                       pop      esi
  0x0075953e  c3                       ret      
- esi 来源: esi <- ecx @0x759511

## 4 全 .text E8 直接调用点统计
0x473a12: direct_callers=0 none ; 错锚+1调用数=0
0x473a4f: direct_callers=0 none ; 错锚+1调用数=0
0x473a9b: direct_callers=0 none ; 错锚+1调用数=0
0x535a76: direct_callers=0 none ; 错锚+1调用数=0
0x75951e: direct_callers=0 none ; 错锚+1调用数=0
0x47a9e3: direct_callers=0 none ; 错锚+1调用数=0
0x47aa10: direct_callers=0 none ; 错锚+1调用数=0
0x47aa3c: direct_callers=0 none ; 错锚+1调用数=0
0x535a8a: direct_callers=0 none ; 错锚+1调用数=0
0x759532: direct_callers=0 none ; 错锚+1调用数=0

## 5 寄存器中转写形态

0x473a12 (func 0x4739f0): reg-indirect writes=3
  0x00473a0b c7466400000000 mov dword ptr [esi + 0x64], 0 ; base=esi disp=0x64 src=IMM prior_imm=no
  0x00473a12 c706b0167e00 mov dword ptr [esi], 0x7e16b0 ; base=esi disp=0x0 src=IMM prior_imm=no
  0x00473a18 c7466800000000 mov dword ptr [esi + 0x68], 0 ; base=esi disp=0x68 src=IMM prior_imm=no

0x473a4f (func 0x473a30): reg-indirect writes=4
  0x00473a48 c7466400000000 mov dword ptr [esi + 0x64], 0 ; base=esi disp=0x64 src=IMM prior_imm=no
  0x00473a4f c706b0167e00 mov dword ptr [esi], 0x7e16b0 ; base=esi disp=0x0 src=IMM prior_imm=no
  0x00473a55 c7466800000000 mov dword ptr [esi + 0x68], 0 ; base=esi disp=0x68 src=IMM prior_imm=no
  0x00473a64 c7466800000000 mov dword ptr [esi + 0x68], 0 ; base=esi disp=0x68 src=IMM prior_imm=no

0x473a9b (func 0x473a80): reg-indirect writes=3
  0x00473a94 c7466400000000 mov dword ptr [esi + 0x64], 0 ; base=esi disp=0x64 src=IMM prior_imm=no
  0x00473a9b c706b0167e00 mov dword ptr [esi], 0x7e16b0 ; base=esi disp=0x0 src=IMM prior_imm=no
  0x00473aa1 c7466800000000 mov dword ptr [esi + 0x68], 0 ; base=esi disp=0x68 src=IMM prior_imm=no

0x535a76 (func 0x535a70): reg-indirect writes=3
  0x00535a76 c706b0167e00 mov dword ptr [esi], 0x7e16b0 ; base=esi disp=0x0 src=IMM prior_imm=no
  0x00535a7c c7466400000000 mov dword ptr [esi + 0x64], 0 ; base=esi disp=0x64 src=IMM prior_imm=no
  0x00535a8a c70668167e00 mov dword ptr [esi], 0x7e1668 ; base=esi disp=0x0 src=IMM prior_imm=no

0x75951e (func 0x759510): reg-indirect writes=3
  0x0075951e c706b0167e00 mov dword ptr [esi], 0x7e16b0 ; base=esi disp=0x0 src=IMM prior_imm=no
  0x00759524 c7466400000000 mov dword ptr [esi + 0x64], 0 ; base=esi disp=0x64 src=IMM prior_imm=no
  0x00759532 c70668167e00 mov dword ptr [esi], 0x7e1668 ; base=esi disp=0x0 src=IMM prior_imm=no

0x47a9e3 (func 0x47a9d0): reg-indirect writes=2
  0x0047a9df c6465400 mov byte ptr [esi + 0x54], 0 ; base=esi disp=0x54 src=IMM prior_imm=no
  0x0047a9e3 c70668167e00 mov dword ptr [esi], 0x7e1668 ; base=esi disp=0x0 src=IMM prior_imm=no

0x47aa10 (func 0x47aa00): reg-indirect writes=2
  0x0047aa0c c6465400 mov byte ptr [esi + 0x54], 0 ; base=esi disp=0x54 src=IMM prior_imm=no
  0x0047aa10 c70668167e00 mov dword ptr [esi], 0x7e1668 ; base=esi disp=0x0 src=IMM prior_imm=no

0x47aa3c (func 0x47aa30): reg-indirect writes=2
  0x0047aa38 c6465400 mov byte ptr [esi + 0x54], 0 ; base=esi disp=0x54 src=IMM prior_imm=no
  0x0047aa3c c70668167e00 mov dword ptr [esi], 0x7e1668 ; base=esi disp=0x0 src=IMM prior_imm=no

0x535a8a (func 0x535a70): reg-indirect writes=3
  0x00535a76 c706b0167e00 mov dword ptr [esi], 0x7e16b0 ; base=esi disp=0x0 src=IMM prior_imm=no
  0x00535a7c c7466400000000 mov dword ptr [esi + 0x64], 0 ; base=esi disp=0x64 src=IMM prior_imm=no
  0x00535a8a c70668167e00 mov dword ptr [esi], 0x7e1668 ; base=esi disp=0x0 src=IMM prior_imm=no

0x759532 (func 0x759510): reg-indirect writes=3
  0x0075951e c706b0167e00 mov dword ptr [esi], 0x7e16b0 ; base=esi disp=0x0 src=IMM prior_imm=no
  0x00759524 c7466400000000 mov dword ptr [esi + 0x64], 0 ; base=esi disp=0x64 src=IMM prior_imm=no
  0x00759532 c70668167e00 mov dword ptr [esi], 0x7e1668 ; base=esi disp=0x0 src=IMM prior_imm=no

## 6 四段范围 LE32 引用 + c706/c705 写回（按地址排序）

range 0x473a00..0x473b00: rows=6
  0x473a12 C7_WRITE c706b0167e00 | mov dword ptr [esi], 0x7e16b0
  0x473a14 LE32_REF_0x7e16b0 b0167e00
  0x473a4f C7_WRITE c706b0167e00 | mov dword ptr [esi], 0x7e16b0
  0x473a51 LE32_REF_0x7e16b0 b0167e00
  0x473a9b C7_WRITE c706b0167e00 | mov dword ptr [esi], 0x7e16b0
  0x473a9d LE32_REF_0x7e16b0 b0167e00

range 0x47a980..0x47aa80: rows=6
  0x47a9e3 C7_WRITE c70668167e00 | mov dword ptr [esi], 0x7e1668
  0x47a9e5 LE32_REF_0x7e1668 68167e00
  0x47aa10 C7_WRITE c70668167e00 | mov dword ptr [esi], 0x7e1668
  0x47aa12 LE32_REF_0x7e1668 68167e00
  0x47aa3c C7_WRITE c70668167e00 | mov dword ptr [esi], 0x7e1668
  0x47aa3e LE32_REF_0x7e1668 68167e00

range 0x535a60..0x535ad0: rows=5
  0x535a62 LE32_REF_0x7e1668 68167e00
  0x535a76 C7_WRITE c706b0167e00 | mov dword ptr [esi], 0x7e16b0
  0x535a78 LE32_REF_0x7e16b0 b0167e00
  0x535a8a C7_WRITE c70668167e00 | mov dword ptr [esi], 0x7e1668
  0x535a8c LE32_REF_0x7e1668 68167e00

range 0x759500..0x759580: rows=4
  0x75951e C7_WRITE c706b0167e00 | mov dword ptr [esi], 0x7e16b0
  0x759520 LE32_REF_0x7e16b0 b0167e00
  0x759532 C7_WRITE c70668167e00 | mov dword ptr [esi], 0x7e1668
  0x759534 LE32_REF_0x7e1668 68167e00


## 7 函数归属去重表与上层调用族结论（实测复算）
函数入口 | 组 | 本函数内 c706 写回（逐条） | esi 来源 | 入口直接 E8 调用者数 | 调用者前20
0x4739f0 | A | 0x473a12:0x7e16b0 | esi<-ecx | 164 | 0x401262,0x4012db,0x406c51,0x407c04,0x428d04,0x428d3d,0x4339b2,0x45f07f,0x45f0d6,0x45fb3b,0x45fbbf,0x45fd01,0x45fd88,0x4659d8,0x465a04,0x479526,0x4795f5,0x49be70,0x49c28d,0x49c631 截断,total=164
0x473a30 | A | 0x473a4f:0x7e16b0 | esi<-ecx | 19 | 0x4f1b8f,0x4f1de4,0x4f1e74,0x4f2f63,0x4f2f74,0x4f37ba,0x5cb5a6,0x5ccbad,0x5ccdc2,0x5ce54f,0x5ce6ef,0x5d5c35,0x5d683c,0x7687c0,0x7690db,0x76d6a9,0x76d770,0x76fbb4,0x76fc74
0x473a80 | A | 0x473a9b:0x7e16b0 | esi<-ecx | 12 | 0x49c006,0x49c7ef,0x5592a7,0x5595fb,0x5cef04,0x5d2e9c,0x65f53f,0x686c86,0x68cd30,0x690654,0x69726c,0x75926a
0x47a9d0 | B | 0x47a9e3:0x7e1668 | esi<-ecx | 13 | 0x764a33,0x764daa,0x778756,0x778a3d,0x779740,0x779843,0x779950,0x779a53,0x779b63,0x779ca3,0x779de3,0x779f23,0x77a0f7
0x47aa00 | B | 0x47aa10:0x7e1668 | esi<-ecx | 1 | 0x7695e7
0x47aa30 | B | 0x47aa3c:0x7e1668 | esi<-ecx | 13 | 0x4739f3,0x473a33,0x473a83,0x473e93,0x473f49,0x765088,0x76516b,0x765239,0x765326,0x765488,0x76552b,0x765587,0x769567
0x535a70 | A+B | 0x535a76:0x7e16b0; 0x535a8a:0x7e1668 | esi<-ecx | 11 | 0x52c313,0x52c31f,0x52c32b,0x52c985,0x52c99d,0x52c9b2,0x52cb0e,0x52cb26,0x52cb3b,0x598941,0x7afa5e
0x759510 | A+B | 0x75951e:0x7e16b0; 0x759532:0x7e1668 | esi<-ecx | 4 | 0x5bff1b,0x5c0207,0x5c04b6,0x5c09d6

### 跨组直接调用关系（关键）
0x4739f0 (A) 函数内 call: 0x47aa30, 0x43ad00, 0x47ae10
0x473a30 (A) 函数内 call: 0x47aa30, 0x43ad00, 0x7b5440, 0x47ae10
0x473a80 (A) 函数内 call: 0x47aa30, 0x43ad00
结论：0x4739f0/0x473a30/0x473a80 三个 A 组写回函数入口处第一步均 `call 0x47aa30`（B 组写回 0x7e1668 的函数）；0x535a70 与 0x759510 两个函数在同一 [esi] 上先写 0x7e16b0 后写 0x7e1668，且 esi 同源 ecx，与 0x4019a0 模式一致。
两组写回地址本身（非函数入口）直接 E8 调用者均为 0；按函数入口统计则调用者分别为 164/19/12/13/1/13/11/4，故"无上层族"仅在把写回地址当作调用目标时成立，不能据此支持 H1。

## 8 裁定边界与仍缺证据
H1（两个独立类/子类各一张虚表）：**未被实测支持**。若成立，两组应落不同上层族且对象 origins 分离；实测三个 A 组入口直接调用 B 组入口 0x47aa30，且 0x535a70/0x759510 同一函数内同一 [esi] 先后写两表，与独立对象分离相矛盾。
H2（同一对象覆盖，旧表仅短时可达）：**实测显著支持但未完全裁定**。支持=(1) 0x4019a0/0x535a70/0x759510 三处均同一 [esi] 先 0x7e16b0 后 0x7e1668；(2) A 组三个入口首指令 call 0x47aa30，与 0x4019a0 构造序列同构；(3) 四段 byte 模式一致。缺环=无静态证据确认 0x7e16b0 写后再无其它对象以它作为最终 vptr。
H3（静态证据不足）：已从"完全无上层链"收窄为"上层链已见、生命周期未证"。保守结论=H2 优先，但按本卡纪律不强行裁定为 H1 或 H2 定案。
仍缺证据：(1) 精确函数入口（prologue 启发式近邻，非符号表边界）；(2) this 同源的跨对象传播证明（当前仅同一函数内 esi<-ecx）；(3) 对象构造-析构生命周期链与 0x7e16b0 写后可达性；(4) 运行期 vptr 轨迹（本卡禁止）。
取证命令内 sha256 校验=通过；所有计数均由单次 python3 命令对 ra2bench/gamemd.exe 实测产生。
