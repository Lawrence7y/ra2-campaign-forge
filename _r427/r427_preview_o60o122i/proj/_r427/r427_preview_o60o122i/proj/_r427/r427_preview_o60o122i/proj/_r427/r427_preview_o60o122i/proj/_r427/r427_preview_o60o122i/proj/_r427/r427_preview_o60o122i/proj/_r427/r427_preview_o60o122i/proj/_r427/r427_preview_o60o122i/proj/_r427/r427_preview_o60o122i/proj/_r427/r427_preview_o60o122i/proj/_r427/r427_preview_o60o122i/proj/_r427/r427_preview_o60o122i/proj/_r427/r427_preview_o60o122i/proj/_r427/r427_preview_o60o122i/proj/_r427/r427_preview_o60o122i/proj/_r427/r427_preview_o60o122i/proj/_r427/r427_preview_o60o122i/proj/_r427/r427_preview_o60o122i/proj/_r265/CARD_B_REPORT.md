# R265 执行卡 B 证据报告：0x87e28c..0x87e2b4 十一个标量

## 方法与环境
- PE 'ra2bench/gamemd.exe'，ImageBase=0x400000，'.text' VA=0x401000 raw=0x1000 size=0x3e0000，sha256='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
- objdump '/tmp/text_r265_b.txt'，1401556 行，sha256='5935356b2914d90baeaeb0d8ea5198961976118526b37d341ab72f06d4046c70'
- 方法：原始 '.text' 中 'struct.pack("<I",addr)' find 循环；命中按 objdump 指令字节长度对齐，指令文本含该常量记为真操作数，否则误撞。函数名为启发式 'sub_<VA>'，非官方符号。

## 主表（11 行）

| 地址 | 命中数(初值) | 真操作数 | 误撞 | 写点函数 | 读点函数 | 读写比 | 判定 |
|---|---|---|---|---|---|---|---|
| 0x87E28C | 18 (18) | 18 | 0 | sub_403ED0,sub_40404A,sub_4040B5,sub_4042C8,sub_404DD0,sub_404DFF,sub_404FA1,sub_405112,sub_40521D | sub_40404A,sub_4040B5,sub_4042C8,sub_404DD0,sub_404DFF,sub_404FA1,sub_405112,sub_40521D,sub_406760 | 11:11 | G2 真实全局状态 |
| 0x87E290 | 4 (4) | 4 | 0 | sub_403ED0,sub_40521D | sub_40521D,sub_406760 | 2:2 | G2 真实全局状态 |
| 0x87E294 | 14 (14) | 14 | 0 | sub_403ED0 | sub_403ED0,sub_4064B4 | 3:1 | G2 真实全局状态（写点集中） |
| 0x87E298 | 12 (12) | 12 | 0 | sub_403ED0,sub_4040B5 | sub_403ED0,sub_4040B5,sub_4048B0,sub_404A8F,sub_404ACD,sub_406760 | 10:2 | G2 真实全局状态 |
| 0x87E29C | 3 (3) | 3 | 0 | sub_403ED0 | sub_403ED0,sub_405B50 | 2:1 | G2 真实全局状态（写点集中） |
| 0x87E2A0 | 27 (27) | 27 | 0 | sub_403ED0,sub_4040B5 | sub_403FA0,sub_40404A,sub_4041D0,sub_404E70,sub_404FD0,sub_405040,sub_4050C0,sub_405130,sub_405140,sub_405160,sub_405170,sub_405190,sub_4057DC,sub_405C00,sub_405D40,sub_405E80,sub_405FD0,sub_406060,sub_406130,sub_406170,sub_406340,sub_406360,sub_4063B0,sub_4064B4,sub_406670 | 25:2 | G2 真实全局状态 |
| 0x87E2A4 | 3 (3) | 3 | 0 | sub_403ED0,sub_4040B5 | sub_405190 | 1:2 | G2 真实全局状态 |
| 0x87E2A8 | 13 (13) | 13 | 0 | sub_403ED0,sub_4040B5 | sub_403ED0,sub_403FA0,sub_40404A,sub_4040B5,sub_4042C8,sub_404DFF,sub_404E70,sub_4050C0,sub_405190,sub_40521D | 11:2 | G2 真实全局状态 |
| 0x87E2AC | 4 (4) | 4 | 0 | sub_4041D0 | sub_4041D0 | 3:1 | G2 真实全局状态（写点集中） |
| 0x87E2B0 | 3 (3) | 3 | 0 | sub_4042C8 | sub_4042C8 | 2:1 | G2 真实全局状态（写点集中） |
| 0x87E2B4 | 4 (4) | 4 | 0 | sub_4041D0,sub_404580,sub_4046E4 | sub_4041D0 | 1:3 | G2 真实全局状态 |

## 逐地址命中明细

### 0x87E28C

| 命中VA | 类别 | 所在指令VA | 指令原文 | 函数 |
|---|---|---|---|---|
| 0x403F17 | W | 0x403f15 | 'mov    DWORD PTR ds:0x87e28c,esi' | sub_403ED0 |
| 0x40404C | R | 0x40404a | 'mov    ecx,DWORD PTR ds:0x87e28c' | sub_40404A |
| 0x40405B | W | 0x404059 | 'mov    DWORD PTR ds:0x87e28c,ecx' | sub_40404A |
| 0x4040B7 | RW | 0x4040b5 | 'dec    DWORD PTR ds:0x87e28c' | sub_4040B5 |
| 0x40444A | R | 0x404449 | 'mov    eax,ds:0x87e28c' | sub_4042C8 |
| 0x404453 | W | 0x404452 | 'mov    ds:0x87e28c,eax' | sub_4042C8 |
| 0x40446B | RW | 0x404469 | 'dec    DWORD PTR ds:0x87e28c' | sub_4042C8 |
| 0x404DF0 | R | 0x404def | 'mov    eax,ds:0x87e28c' | sub_404DD0 |
| 0x404DF9 | W | 0x404df8 | 'mov    ds:0x87e28c,eax' | sub_404DD0 |
| 0x404E0D | R | 0x404e0c | 'mov    eax,ds:0x87e28c' | sub_404DFF |
| 0x404E14 | W | 0x404e13 | 'mov    ds:0x87e28c,eax' | sub_404DFF |
| 0x404FA3 | R | 0x404fa1 | 'mov    ecx,DWORD PTR ds:0x87e28c' | sub_404FA1 |
| 0x404FB2 | W | 0x404fb0 | 'mov    DWORD PTR ds:0x87e28c,ecx' | sub_404FA1 |
| 0x405114 | RW | 0x405112 | 'dec    DWORD PTR ds:0x87e28c' | sub_405112 |
| 0x40521F | RW | 0x40521d | 'dec    DWORD PTR ds:0x87e28c' | sub_40521D |
| 0x405247 | R | 0x405246 | 'mov    eax,ds:0x87e28c' | sub_40521D |
| 0x405255 | W | 0x405254 | 'mov    ds:0x87e28c,eax' | sub_40521D |
| 0x406779 | R | 0x406777 | 'mov    ecx,DWORD PTR ds:0x87e28c' | sub_406760 |

### 0x87E290

| 命中VA | 类别 | 所在指令VA | 指令原文 | 函数 |
|---|---|---|---|---|
| 0x403F11 | W | 0x403f0f | 'mov    DWORD PTR ds:0x87e290,esi' | sub_403ED0 |
| 0x40524D | R | 0x40524b | 'mov    ecx,DWORD PTR ds:0x87e290' | sub_40521D |
| 0x40525C | W | 0x40525b | 'mov    ds:0x87e290,eax' | sub_40521D |
| 0x406773 | R | 0x406772 | 'mov    eax,ds:0x87e290' | sub_406760 |

### 0x87E294

| 命中VA | 类别 | 所在指令VA | 指令原文 | 函数 |
|---|---|---|---|---|
| 0x403EF1 | W | 0x403eef | 'mov    DWORD PTR ds:0x87e294,esi' | sub_403ED0 |
| 0x403F02 | R | 0x403f00 | 'mov    ecx,DWORD PTR ds:0x87e294' | sub_403ED0 |
| 0x403F67 | R | 0x403f65 | 'mov    ecx,DWORD PTR ds:0x87e294' | sub_403ED0 |
| 0x405811 | PTRID | 0x40580e | 'cmp    DWORD PTR [eax+0xc],0x87e294' | sub_4057DC |
| 0x405BE5 | CONST | 0x405be2 | 'mov    DWORD PTR [ecx+0xc],0x87e294' | sub_405BE0 |
| 0x405C1C | PTRID | 0x405c19 | 'cmp    DWORD PTR [eax+0xc],0x87e294' | sub_405C00 |
| 0x405D5C | PTRID | 0x405d59 | 'cmp    DWORD PTR [eax+0xc],0x87e294' | sub_405D40 |
| 0x405E9D | PTRID | 0x405e9a | 'cmp    DWORD PTR [eax+0xc],0x87e294' | sub_405E80 |
| 0x405FE3 | PTRID | 0x405fe0 | 'cmp    DWORD PTR [edi+0xc],0x87e294' | sub_405FD0 |
| 0x406073 | PTRID | 0x406070 | 'cmp    DWORD PTR [esi+0xc],0x87e294' | sub_406060 |
| 0x4060F3 | PTRID | 0x4060f0 | 'cmp    DWORD PTR [ecx+0xc],0x87e294' | sub_4060F0 |
| 0x40613C | PTRID | 0x406139 | 'cmp    DWORD PTR [ecx+0xc],0x87e294' | sub_406130 |
| 0x40617C | PTRID | 0x406179 | 'cmp    DWORD PTR [ecx+0xc],0x87e294' | sub_406170 |
| 0x4064BF | R | 0x4064bd | 'mov    ecx,DWORD PTR ds:0x87e294' | sub_4064B4 |

### 0x87E298

| 命中VA | 类别 | 所在指令VA | 指令原文 | 函数 |
|---|---|---|---|---|
| 0x403F48 | W | 0x403f47 | 'mov    ds:0x87e298,eax' | sub_403ED0 |
| 0x403F70 | R | 0x403f6e | 'cmp    DWORD PTR ds:0x87e298,esi' | sub_403ED0 |
| 0x4040F9 | R | 0x4040f7 | 'mov    ecx,DWORD PTR ds:0x87e298' | sub_4040B5 |
| 0x404108 | W | 0x404106 | 'mov    DWORD PTR ds:0x87e298,ebp' | sub_4040B5 |
| 0x404929 | R | 0x404927 | 'mov    ecx,DWORD PTR ds:0x87e298' | sub_4048B0 |
| 0x404984 | R | 0x404982 | 'mov    ecx,DWORD PTR ds:0x87e298' | sub_4048B0 |
| 0x4049FF | R | 0x4049fd | 'mov    ecx,DWORD PTR ds:0x87e298' | sub_4048B0 |
| 0x404A34 | R | 0x404a32 | 'mov    ecx,DWORD PTR ds:0x87e298' | sub_4048B0 |
| 0x404A91 | R | 0x404a8f | 'mov    ecx,DWORD PTR ds:0x87e298' | sub_404A8F |
| 0x404B10 | R | 0x404b0e | 'mov    ecx,DWORD PTR ds:0x87e298' | sub_404ACD |
| 0x404B67 | R | 0x404b65 | 'mov    ecx,DWORD PTR ds:0x87e298' | sub_404ACD |
| 0x406761 | R | 0x406760 | 'mov    eax,ds:0x87e298' | sub_406760 |

### 0x87E29C

| 命中VA | 类别 | 所在指令VA | 指令原文 | 函数 |
|---|---|---|---|---|
| 0x403EF7 | W | 0x403ef5 | 'mov    DWORD PTR ds:0x87e29c,edi' | sub_403ED0 |
| 0x403F7C | R | 0x403f7a | 'cmp    DWORD PTR ds:0x87e29c,esi' | sub_403ED0 |
| 0x405B57 | R | 0x405b55 | 'mov    ecx,DWORD PTR ds:0x87e29c' | sub_405B50 |

### 0x87E2A0

| 命中VA | 类别 | 所在指令VA | 指令原文 | 函数 |
|---|---|---|---|---|
| 0x403F1D | W | 0x403f1b | 'mov    DWORD PTR ds:0x87e2a0,edi' | sub_403ED0 |
| 0x403FA1 | R | 0x403fa0 | 'mov    eax,ds:0x87e2a0' | sub_403FA0 |
| 0x40406E | R | 0x40406c | 'cmp    DWORD PTR ds:0x87e2a0,ebp' | sub_40404A |
| 0x40412A | W | 0x404128 | 'mov    DWORD PTR ds:0x87e2a0,ebp' | sub_4040B5 |
| 0x4041D1 | R | 0x4041d0 | 'mov    eax,ds:0x87e2a0' | sub_4041D0 |
| 0x404E72 | R | 0x404e71 | 'mov    eax,ds:0x87e2a0' | sub_404E70 |
| 0x404FD1 | R | 0x404fd0 | 'mov    eax,ds:0x87e2a0' | sub_404FD0 |
| 0x405041 | R | 0x405040 | 'mov    eax,ds:0x87e2a0' | sub_405040 |
| 0x4050C1 | R | 0x4050c0 | 'mov    eax,ds:0x87e2a0' | sub_4050C0 |
| 0x405131 | R | 0x405130 | 'mov    eax,ds:0x87e2a0' | sub_405130 |
| 0x405141 | R | 0x405140 | 'mov    eax,ds:0x87e2a0' | sub_405140 |
| 0x405161 | R | 0x405160 | 'mov    eax,ds:0x87e2a0' | sub_405160 |
| 0x405171 | R | 0x405170 | 'mov    eax,ds:0x87e2a0' | sub_405170 |
| 0x4051D2 | R | 0x4051d0 | 'cmp    DWORD PTR ds:0x87e2a0,ebp' | sub_405190 |
| 0x405808 | R | 0x405806 | 'cmp    DWORD PTR ds:0x87e2a0,ebx' | sub_4057DC |
| 0x405C06 | R | 0x405c04 | 'mov    ecx,DWORD PTR ds:0x87e2a0' | sub_405C00 |
| 0x405D46 | R | 0x405d44 | 'mov    ecx,DWORD PTR ds:0x87e2a0' | sub_405D40 |
| 0x405E86 | R | 0x405e84 | 'mov    ecx,DWORD PTR ds:0x87e2a0' | sub_405E80 |
| 0x405FD1 | R | 0x405fd0 | 'mov    eax,ds:0x87e2a0' | sub_405FD0 |
| 0x406061 | R | 0x406060 | 'mov    eax,ds:0x87e2a0' | sub_406060 |
| 0x406131 | R | 0x406130 | 'mov    eax,ds:0x87e2a0' | sub_406130 |
| 0x406171 | R | 0x406170 | 'mov    eax,ds:0x87e2a0' | sub_406170 |
| 0x406341 | R | 0x406340 | 'mov    eax,ds:0x87e2a0' | sub_406340 |
| 0x406361 | R | 0x406360 | 'mov    eax,ds:0x87e2a0' | sub_406360 |
| 0x4063B1 | R | 0x4063b0 | 'mov    eax,ds:0x87e2a0' | sub_4063B0 |
| 0x4064B5 | R | 0x4064b4 | 'mov    eax,ds:0x87e2a0' | sub_4064B4 |
| 0x406671 | R | 0x406670 | 'mov    eax,ds:0x87e2a0' | sub_406670 |

### 0x87E2A4

| 命中VA | 类别 | 所在指令VA | 指令原文 | 函数 |
|---|---|---|---|---|
| 0x403F8C | W | 0x403f8a | 'mov    DWORD PTR ds:0x87e2a4,edi' | sub_403ED0 |
| 0x404124 | W | 0x404122 | 'mov    DWORD PTR ds:0x87e2a4,ebp' | sub_4040B5 |
| 0x4051AC | R | 0x4051aa | 'cmp    DWORD PTR ds:0x87e2a4,ebp' | sub_405190 |

### 0x87E2A8

| 命中VA | 类别 | 所在指令VA | 指令原文 | 函数 |
|---|---|---|---|---|
| 0x403F52 | W | 0x403f51 | 'mov    ds:0x87e2a8,eax' | sub_403ED0 |
| 0x403F84 | R | 0x403f82 | 'cmp    DWORD PTR ds:0x87e2a8,esi' | sub_403ED0 |
| 0x40403F | R | 0x40403d | 'mov    ecx,DWORD PTR ds:0x87e2a8' | sub_403FA0 |
| 0x4040AA | R | 0x4040a8 | 'mov    ecx,DWORD PTR ds:0x87e2a8' | sub_40404A |
| 0x40410E | R | 0x40410c | 'mov    ecx,DWORD PTR ds:0x87e2a8' | sub_4040B5 |
| 0x40411D | W | 0x40411b | 'mov    DWORD PTR ds:0x87e2a8,ebp' | sub_4040B5 |
| 0x40445E | R | 0x40445c | 'mov    ecx,DWORD PTR ds:0x87e2a8' | sub_4042C8 |
| 0x404E01 | R | 0x404dff | 'mov    ecx,DWORD PTR ds:0x87e2a8' | sub_404DFF |
| 0x404F96 | R | 0x404f94 | 'mov    ecx,DWORD PTR ds:0x87e2a8' | sub_404E70 |
| 0x405107 | R | 0x405105 | 'mov    ecx,DWORD PTR ds:0x87e2a8' | sub_4050C0 |
| 0x4051C1 | R | 0x4051bf | 'mov    ecx,DWORD PTR ds:0x87e2a8' | sub_405190 |
| 0x405212 | R | 0x405210 | 'mov    ecx,DWORD PTR ds:0x87e2a8' | sub_405190 |
| 0x405233 | R | 0x405231 | 'mov    ecx,DWORD PTR ds:0x87e2a8' | sub_40521D |

### 0x87E2AC

| 命中VA | 类别 | 所在指令VA | 指令原文 | 函数 |
|---|---|---|---|---|
| 0x4041EF | R | 0x4041ed | 'mov    ecx,DWORD PTR ds:0x87e2ac' | sub_4041D0 |
| 0x404210 | W | 0x40420e | 'mov    DWORD PTR ds:0x87e2ac,ecx' | sub_4041D0 |
| 0x404221 | R | 0x40421f | 'mov    ecx,DWORD PTR ds:0x87e2ac' | sub_4041D0 |
| 0x404247 | R | 0x404245 | 'mov    ecx,DWORD PTR ds:0x87e2ac' | sub_4041D0 |

### 0x87E2B0

| 命中VA | 类别 | 所在指令VA | 指令原文 | 函数 |
|---|---|---|---|---|
| 0x4043A0 | R | 0x40439e | 'mov    ecx,DWORD PTR ds:0x87e2b0' | sub_4042C8 |
| 0x4043AD | W | 0x4043ab | 'mov    DWORD PTR ds:0x87e2b0,ecx' | sub_4042C8 |
| 0x4044D2 | R | 0x4044d1 | 'mov    eax,ds:0x87e2b0' | sub_4042C8 |

### 0x87E2B4

| 命中VA | 类别 | 所在指令VA | 指令原文 | 函数 |
|---|---|---|---|---|
| 0x4041E1 | R | 0x4041e0 | 'mov    eax,ds:0x87e2b4' | sub_4041D0 |
| 0x404206 | W | 0x404204 | 'mov    DWORD PTR ds:0x87e2b4,0x1' | sub_4041D0 |
| 0x4046D8 | W | 0x4046d6 | 'mov    DWORD PTR ds:0x87e2b4,edi' | sub_404580 |
| 0x4046E8 | W | 0x4046e6 | 'mov    DWORD PTR ds:0x87e2b4,edi' | sub_4046E4 |

## 三条判别

- G1（零引用间隙）：真操作数 105、写点 28 => 否证
- G2（真实全局状态，跨函数写）：写点 28、读点 71、去重写点函数 12 => 成立
- G3（记录 1 伴生标量）：+0x100 平移命中合计 0，且 0x87e2b8 组无同构伴生槽 => 否证

## 负控

- 反控 1 0x87e2bd 命中 0：通过
- 反控 2 +0x100 命中 0,0,0,0,0,0,0,0,0,0,0，合计 0：通过
- 反控 3 基址 0x87e190/0x87e288 指令 6 条：0x403d9c fstp   QWORD PTR ds:0x87e190; 0x403db0 fld    QWORD PTR ds:0x87e190; 0x403ddb mov    ds:0x87e288,eax; 0x403df0 fild   DWORD PTR ds:0x87e288; 0x403e21 mov    eax,ds:0x87e288; 0x403e51 mov    eax,ds:0x87e288

## 缺证清单

- 函数名仅为静态启发式，无官方符号。
- 未做动态数据流，不能仅凭引用确定语义名称。
- 'PTRID' 表示该常量被用作记录类型指针身份比较/存储（如 'cmp DWORD PTR [eax+0xc],0x87e294'），不是对 0x87e294 标量的直接读写，已单列避免误计。
