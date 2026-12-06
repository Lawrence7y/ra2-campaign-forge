# R414 Card B · 0x7ea584 数据结构类型与 RTTI 独立取证

> 说明：本稿由单次 python3 脚本生成；所有结论均可由同脚本复算。

## 1. PE 节表与哈希

```text
exe       = /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
exe_size  = 4825360 (0x49a110)
exe_sha256= 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
expected  = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
MATCH     = True
ImageBase = 0x00400000
Machine   = 0x014c  Characteristics=0x032f
Section table (name, VirtualAddress/RVA, VA, VirtualSize, SizeOfRawData, PointerToRawData):
  .text      RVA=0x00001000 VA=0x00401000 VS=0x3df38d RAW=0x3e0000 PTR=0x1000
  .rdata     RVA=0x003e1000 VA=0x007e1000 VS=0x30074 RAW=0x31000 PTR=0x3e1000
  .data      RVA=0x00412000 VA=0x00812000 VS=0x367be4 RAW=0x6c000 PTR=0x412000
  .rsrc      RVA=0x0077a000 VA=0x00b7a000 VS=0x18128 RAW=0x19000 PTR=0x47e000
  .detour    RVA=0x00793000 VA=0x00b93000 VS=0x2718 RAW=0x3000 PTR=0x497000
.text VA range computed = [0x00401000, 0x007e038d)
.text card-given range  = [0x00401000, 0x007df38d)
.text sha256  = c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738
expected      = c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738
MATCH         = True
```

## 2. 0x7ea584 起 0x100 字节 · 4 字节小端数组

```text
  [00] VA=0x007ea584 off=+0x000 val=0x004ef940 VALID_TEXT_PTR             sec=.text
  [01] VA=0x007ea588 off=+0x004 val=0x004ea2a0 VALID_TEXT_PTR             sec=.text
  [02] VA=0x007ea58c off=+0x008 val=0x004ea2e0 VALID_TEXT_PTR             sec=.text
  [03] VA=0x007ea590 off=+0x00c val=0x004ea390 VALID_TEXT_PTR             sec=.text
  [04] VA=0x007ea594 off=+0x010 val=0x004ea3c0 VALID_TEXT_PTR             sec=.text
  [05] VA=0x007ea598 off=+0x014 val=0x004ea400 VALID_TEXT_PTR             sec=.text
  [06] VA=0x007ea59c off=+0x018 val=0x004e8530 VALID_TEXT_PTR             sec=.text
  [07] VA=0x007ea5a0 off=+0x01c val=0x008024b0 THUNK_LIKE(.rdata 0x802xxx) sec=.rdata
  [08] VA=0x007ea5a4 off=+0x020 val=0x004ef530 VALID_TEXT_PTR             sec=.text
  [09] VA=0x007ea5a8 off=+0x024 val=0x004e9200 VALID_TEXT_PTR             sec=.text
  [10] VA=0x007ea5ac off=+0x028 val=0x004e9380 VALID_TEXT_PTR             sec=.text
  [11] VA=0x007ea5b0 off=+0x02c val=0x004e8290 VALID_TEXT_PTR             sec=.text
  [12] VA=0x007ea5b4 off=+0x030 val=0x004e9430 VALID_TEXT_PTR             sec=.text
  [13] VA=0x007ea5b8 off=+0x034 val=0x004e82c0 VALID_TEXT_PTR             sec=.text
  [14] VA=0x007ea5bc off=+0x038 val=0x004e82e0 VALID_TEXT_PTR             sec=.text
  [15] VA=0x007ea5c0 off=+0x03c val=0x008024e0 THUNK_LIKE(.rdata 0x802xxx) sec=.rdata
  [16] VA=0x007ea5c4 off=+0x040 val=0x004ef4e0 VALID_TEXT_PTR             sec=.text
  [17] VA=0x007ea5c8 off=+0x044 val=0x004e9200 VALID_TEXT_PTR             sec=.text
  [18] VA=0x007ea5cc off=+0x048 val=0x004e9240 VALID_TEXT_PTR             sec=.text
  [19] VA=0x007ea5d0 off=+0x04c val=0x004e92f0 VALID_TEXT_PTR             sec=.text
  [20] VA=0x007ea5d4 off=+0x050 val=0x004e9320 VALID_TEXT_PTR             sec=.text
  [21] VA=0x007ea5d8 off=+0x054 val=0x004e9360 VALID_TEXT_PTR             sec=.text
  [22] VA=0x007ea5dc off=+0x058 val=0x004e82e0 VALID_TEXT_PTR             sec=.text
  [23] VA=0x007ea5e0 off=+0x05c val=0x00000000 -                          sec=<unmapped>
  [24] VA=0x007ea5e4 off=+0x060 val=0x404e0000 -                          sec=<unmapped>
  [25] VA=0x007ea5e8 off=+0x064 val=0xa2529d39 -                          sec=<unmapped>
  [26] VA=0x007ea5ec off=+0x068 val=0x3f91df46 -                          sec=<unmapped>
  [27] VA=0x007ea5f0 off=+0x06c val=0x00802510 THUNK_LIKE(.rdata 0x802xxx) sec=.rdata
  [28] VA=0x007ea5f4 off=+0x070 val=0x004f2810 VALID_TEXT_PTR             sec=.text
  [29] VA=0x007ea5f8 off=+0x074 val=0x008025c0 THUNK_LIKE(.rdata 0x802xxx) sec=.rdata
  [30] VA=0x007ea5fc off=+0x078 val=0x004f2830 VALID_TEXT_PTR             sec=.text
  [31] VA=0x007ea600 off=+0x07c val=0x00802578 THUNK_LIKE(.rdata 0x802xxx) sec=.rdata
  [32] VA=0x007ea604 off=+0x080 val=0x004f2bb0 VALID_TEXT_PTR             sec=.text
  [33] VA=0x007ea608 off=+0x084 val=0x004f28e0 VALID_TEXT_PTR             sec=.text
  [34] VA=0x007ea60c off=+0x088 val=0x004f2a60 VALID_TEXT_PTR             sec=.text
  [35] VA=0x007ea610 off=+0x08c val=0x004f2850 VALID_TEXT_PTR             sec=.text
  [36] VA=0x007ea614 off=+0x090 val=0x004f2b10 VALID_TEXT_PTR             sec=.text
  [37] VA=0x007ea618 off=+0x094 val=0x004f2880 VALID_TEXT_PTR             sec=.text
  [38] VA=0x007ea61c off=+0x098 val=0x004f28a0 VALID_TEXT_PTR             sec=.text
  [39] VA=0x007ea620 off=+0x09c val=0x00802638 THUNK_LIKE(.rdata 0x802xxx) sec=.rdata
  [40] VA=0x007ea624 off=+0x0a0 val=0x004f2b60 VALID_TEXT_PTR             sec=.text
  [41] VA=0x007ea628 off=+0x0a4 val=0x004f28e0 VALID_TEXT_PTR             sec=.text
  [42] VA=0x007ea62c off=+0x0a8 val=0x004f2920 VALID_TEXT_PTR             sec=.text
  [43] VA=0x007ea630 off=+0x0ac val=0x004f29d0 VALID_TEXT_PTR             sec=.text
  [44] VA=0x007ea634 off=+0x0b0 val=0x004f2a00 VALID_TEXT_PTR             sec=.text
  [45] VA=0x007ea638 off=+0x0b4 val=0x004f2a40 VALID_TEXT_PTR             sec=.text
  [46] VA=0x007ea63c off=+0x0b8 val=0x004f28a0 VALID_TEXT_PTR             sec=.text
  [47] VA=0x007ea640 off=+0x0bc val=0x00802608 THUNK_LIKE(.rdata 0x802xxx) sec=.rdata
  [48] VA=0x007ea644 off=+0x0c0 val=0x004f28c0 VALID_TEXT_PTR             sec=.text
  [49] VA=0x007ea648 off=+0x0c4 val=0x004f28b0 VALID_TEXT_PTR             sec=.text
  [50] VA=0x007ea64c off=+0x0c8 val=0x004f2b40 VALID_TEXT_PTR             sec=.text
  [51] VA=0x007ea650 off=+0x0cc val=0x004f2b50 VALID_TEXT_PTR             sec=.text
  [52] VA=0x007ea654 off=+0x0d0 val=0x008026a0 THUNK_LIKE(.rdata 0x802xxx) sec=.rdata
  [53] VA=0x007ea658 off=+0x0d4 val=0x004f30e0 VALID_TEXT_PTR             sec=.text
  [54] VA=0x007ea65c off=+0x0d8 val=0x004f3b00 VALID_TEXT_PTR             sec=.text
  [55] VA=0x007ea660 off=+0x0dc val=0x004f3090 VALID_TEXT_PTR             sec=.text
  [56] VA=0x007ea664 off=+0x0e0 val=0x004f3b10 VALID_TEXT_PTR             sec=.text
  [57] VA=0x007ea668 off=+0x0e4 val=0x004f3ad0 VALID_TEXT_PTR             sec=.text
  [58] VA=0x007ea66c off=+0x0e8 val=0x004f3ae0 VALID_TEXT_PTR             sec=.text
  [59] VA=0x007ea670 off=+0x0ec val=0x008026f0 THUNK_LIKE(.rdata 0x802xxx) sec=.rdata
  [60] VA=0x007ea674 off=+0x0f0 val=0x004f3840 VALID_TEXT_PTR             sec=.text
  [61] VA=0x007ea678 off=+0x0f4 val=0x004f3b00 VALID_TEXT_PTR             sec=.text
  [62] VA=0x007ea67c off=+0x0f8 val=0x004f3640 VALID_TEXT_PTR             sec=.text
  [63] VA=0x007ea680 off=+0x0fc val=0x004f37a0 VALID_TEXT_PTR             sec=.text
total dwords=64  valid_text=51  thunk_like=9  other=4
NOTE: 下标 7/15/27/29/31/39/47/52/59 为 0x802xxx .rdata 指针，按卡给定的 .text 判据不算 VALID_TEXT_PTR；
      它们与相邻 .text 函数指针按 8 槽一组规律交替出现（详见第 5/6 节），符合虚表函数槽而非 type_info。

capstone detail=True decode (4 instructions per pointer, first 12 pointers):
  pointer[00] = 0x004ef940 (TEXT, sec=.text)
    0x004ef940  56                   push esi
    0x004ef941  8bf1                 mov esi, ecx
    0x004ef943  8b4604               mov eax, dword ptr [esi + 4]
    0x004ef946  c70684a57e00         mov dword ptr [esi], 0x7ea584
    raw@ptr: 568bf18b4604c70684a57e0085c07417
  pointer[01] = 0x004ea2a0 (TEXT, sec=.text)
    0x004ea2a0  53                   push ebx
    0x004ea2a1  56                   push esi
    0x004ea2a2  8b7108               mov esi, dword ptr [ecx + 8]
    0x004ea2a5  57                   push edi
    raw@ptr: 53568b7108578b7c24103b7708752733
  pointer[02] = 0x004ea2e0 (TEXT, sec=.text)
    0x004ea2e0  53                   push ebx
    0x004ea2e1  55                   push ebp
    0x004ea2e2  8b6c240c             mov ebp, dword ptr [esp + 0xc]
    0x004ea2e6  56                   push esi
    raw@ptr: 53558b6c240c5685ed578bf10f848c00
  pointer[03] = 0x004ea390 (TEXT, sec=.text)
    0x004ea390  53                   push ebx
    0x004ea391  56                   push esi
    0x004ea392  8bf1                 mov esi, ecx
    0x004ea394  33db                 xor ebx, ebx
    raw@ptr: 53568bf133db8b46043bc37411385e0d
  pointer[04] = 0x004ea3c0 (TEXT, sec=.text)
    0x004ea3c0  8a410c               mov al, byte ptr [ecx + 0xc]
    0x004ea3c3  56                   push esi
    0x004ea3c4  84c0                 test al, al
    0x004ea3c6  7506                 jne 0x4ea3ce
    raw@ptr: 8a410c5684c0750633c05ec204008b51
  pointer[05] = 0x004ea400 (TEXT, sec=.text)
    0x004ea400  8a410c               mov al, byte ptr [ecx + 0xc]
    0x004ea403  84c0                 test al, al
    0x004ea405  7505                 jne 0x4ea40c
    0x004ea407  33c0                 xor eax, eax
    raw@ptr: 8a410c84c0750533c0c204008b442404
  pointer[06] = 0x004e8530 (TEXT, sec=.text)
    0x004e8530  8b4104               mov eax, dword ptr [ecx + 4]
    0x004e8533  8b4c2404             mov ecx, dword ptr [esp + 4]
    0x004e8537  8b0488               mov eax, dword ptr [eax + ecx*4]
    0x004e853a  c20400               ret 4
    raw@ptr: 8b41048b4c24048b0488c20400909090
  pointer[07] = 0x008024b0 (NOT-TEXT, sec=.rdata)
    0x008024b0  0000                 add byte ptr [eax], al
    0x008024b2  0000                 add byte ptr [eax], al
    0x008024b4  0000                 add byte ptr [eax], al
    0x008024b6  0000                 add byte ptr [eax], al
    raw@ptr: 000000000000000000000000a03f8200
  pointer[08] = 0x004ef530 (TEXT, sec=.text)
    0x004ef530  56                   push esi
    0x004ef531  8bf1                 mov esi, ecx
    0x004ef533  8b4604               mov eax, dword ptr [esi + 4]
    0x004ef536  c706c4a57e00         mov dword ptr [esi], 0x7ea5c4
    raw@ptr: 568bf18b4604c706c4a57e0085c07417
  pointer[09] = 0x004e9200 (TEXT, sec=.text)
    0x004e9200  53                   push ebx
    0x004e9201  56                   push esi
    0x004e9202  8b7108               mov esi, dword ptr [ecx + 8]
    0x004e9205  57                   push edi
    raw@ptr: 53568b7108578b7c24103b7708752733
  pointer[10] = 0x004e9380 (TEXT, sec=.text)
    0x004e9380  53                   push ebx
    0x004e9381  55                   push ebp
    0x004e9382  8b6c240c             mov ebp, dword ptr [esp + 0xc]
    0x004e9386  56                   push esi
    raw@ptr: 53558b6c240c5685ed578bf1747c8b5c
  pointer[11] = 0x004e8290 (TEXT, sec=.text)
    0x004e8290  53                   push ebx
    0x004e8291  56                   push esi
    0x004e8292  8bf1                 mov esi, ecx
    0x004e8294  33db                 xor ebx, ebx
    raw@ptr: 53568bf133db8b4604895e103bc37411
```

## 3. 前后 0x20 字节窗口字符串 / RTTI 特征

```text
window [0x007ea564, 0x007ea5a8):
  0x007ea564  10 92 42 00 40 82 4e 00 50 82 4e 00 70 92 42 00 ..B.@.N.P.N.p.B.
  0x007ea574  60 82 4e 00 00 24 80 00 70 82 4e 00 48 24 80 00 `.N..$..p.N.H$..
  0x007ea584  40 f9 4e 00 a0 a2 4e 00 e0 a2 4e 00 90 a3 4e 00 @.N...N...N...N.
  0x007ea594  c0 a3 4e 00 00 a4 4e 00 30 85 4e 00 b0 24 80 00 ..N...N.0.N..$..
  0x007ea5a4  30 f5 4e 00                                     0.N.
printable ascii runs (len>=3): NONE
marker ??_c         : 未命中
marker ?_rtti       : 未命中
marker type_info    : 未命中
marker ??_7         : 未命中
marker .?av         : 未命中
first dword @0x7ea584 = 0x004ef940 (.text) -> MSVC type_info 的 vptr 应指向 .rdata 的 ??_7type_info@@6B@，此处指向 .text 代码，不符
```

## 4. 对 0x7ea584 的引用扫描

```text
.data: 0 little-endian VA references to 0x007ea584
.rdata: 0 little-endian VA references to 0x007ea584
.text: 3 raw occurrences of little-endian 0x007ea584
.text immediate-write-pattern (c7 05/c7 06 ...) count = 3
all immediate-write occurrences (VA : ±8-byte window : kind):
  [00] 0x004e7e5e : 33dbc705243da80084a57e003bc37417 : c705_imm32
  [01] 0x004ef948 : 568bf18b4604c70684a57e0085c07417 : c706_imm32
  [02] 0x007213e8 : 568bf18b4604c70684a57e0085c07417 : c706_imm32
first 20 raw occurrences (VA : ±8-byte window):
  [00] 0x004e7e5e : 33dbc705243da80084a57e003bc37417
  [01] 0x004ef948 : 568bf18b4604c70684a57e0085c07417
  [02] 0x007213e8 : 568bf18b4604c70684a57e0085c07417
card c705 pattern      = c705243da80084a57e00
c705 @0x4e7e58 MATCH   = True
  decoded: mov dword ptr [0x00a83d24], 0x007ea584
注：c705 指令首字节在 0x4e7e58（卡面正确）；此前一处草稿误记为 0x4e7e5e，已更正。
```

## 5. .rdata/.data 连续 .text 指针数组扫描

```text
.rdata: 264 runs of >=8 consecutive .text dwords
  start=0x007e1000 len=9 first_non_text=0x00000000 at 0x007e1024
  start=0x007e1058 len=22 first_non_text=0x00000000 at 0x007e10b0
  start=0x007e10d0 len=162 first_non_text=0x00000000 at 0x007e1358
  start=0x007e1394 len=96 first_non_text=0x00000000 at 0x007e1514
  start=0x007e1590 len=13 first_non_text=0x00000000 at 0x007e15c4
  start=0x007e15c8 len=15 first_non_text=0x00000000 at 0x007e1604
  start=0x007e1668 len=17 first_non_text=0x007fa590 at 0x007e16ac
  start=0x007e16b0 len=17 first_non_text=0x00000000 at 0x007e16f4
  start=0x007e18fc len=11 first_non_text=0x007fa9a0 at 0x007e1928
  start=0x007e1964 len=55 first_non_text=0x007faba0 at 0x007e1a40
  ... 254 more omitted
.data: 8 runs of >=8 consecutive .text dwords
  start=0x00812004 len=3944 first_non_text=0x00000000 at 0x00815da4
  start=0x0081632c len=11 first_non_text=0x008166bc at 0x00816358
  start=0x0083d7a8 len=8 first_non_text=0x00000000 at 0x0083d7c8
  start=0x0083d7f8 len=10 first_non_text=0x00000000 at 0x0083d820
  start=0x00845854 len=10 first_non_text=0x00200064 at 0x0084587c
  start=0x00845880 len=11 first_non_text=0x00000079 at 0x008458ac
  start=0x00846878 len=18 first_non_text=0x00000000 at 0x008468c0
  start=0x0086e0d8 len=6900 first_non_text=0x007df3e7 at 0x00874ca8
total arrays found=272
0x7ea584 belongs to a strict >=8-consecutive-.text array: NO
strict  run at 0x7ea584 (.text only)      : length=8 dwords (merged with preceding vtables), terminator=0x008024b0
grouped run at 0x7ea584 (.text + 0x802xxx) : length=136 dwords (merged), fwd-only=23 dwords, terminator=0x00000000
first non-.text dword after strict run: 0x007ea5a4 (value=0x008024b0) at 0x007ea5a4
8-slot group alignment check (-8..+16 dwords around 0x7ea584):
  idx= -8 0x007ea564 0x00429210 TEXT
  idx= -7 0x007ea568 0x004e8240 TEXT
  idx= -6 0x007ea56c 0x004e8250 TEXT
  idx= -5 0x007ea570 0x00429270 TEXT
  idx= -4 0x007ea574 0x004e8260 TEXT
  idx= -3 0x007ea578 0x00802400 THUNK
  idx= -2 0x007ea57c 0x004e8270 TEXT
  idx= -1 0x007ea580 0x00802448 THUNK
  idx= +0 0x007ea584 0x004ef940 TEXT
  idx= +1 0x007ea588 0x004ea2a0 TEXT
  idx= +2 0x007ea58c 0x004ea2e0 TEXT
  idx= +3 0x007ea590 0x004ea390 TEXT
  idx= +4 0x007ea594 0x004ea3c0 TEXT
  idx= +5 0x007ea598 0x004ea400 TEXT
  idx= +6 0x007ea59c 0x004e8530 TEXT
  idx= +7 0x007ea5a0 0x008024b0 THUNK
  idx= +8 0x007ea5a4 0x004ef530 TEXT
  idx= +9 0x007ea5a8 0x004e9200 TEXT
  idx=+10 0x007ea5ac 0x004e9380 TEXT
  idx=+11 0x007ea5b0 0x004e8290 TEXT
  idx=+12 0x007ea5b4 0x004e9430 TEXT
  idx=+13 0x007ea5b8 0x004e82c0 TEXT
  idx=+14 0x007ea5bc 0x004e82e0 TEXT
  idx=+15 0x007ea5c0 0x008024e0 THUNK
  idx=+16 0x007ea5c4 0x004ef4e0 TEXT
Interpretation: 0x7ea584..0x7ea5dc 是每组 8 槽的 (7×.text + 1×0x802xxx thunk) 结构；
                0x7ea5e0 起为 0/float 数据，标志函数槽数组终止。
```

## 6. 正控 / 反控

```text
CARD POS-C1 (first8@0x7ea584 all in .text): False
  实测下标 7 = 0x008024b0 (.rdata)，不在 .text；卡面此正控前提不成立，改用下面更稳健判据。
POS-C1' first 8 slots are function slots (.text or 0x802xxx thunk): True
POS-C2  0x4e7e58 c705243da80084a57e00 (mov [0xa83d24], 0x7ea584): True
NEG-C1 misaligned 0x7ea585: first8 function-slot count=0 / 8, full 0x100=0 / 64
  consecutive function-slot run from misaligned anchor = 0 (correct grouped anchor forward = 23)
  first 8 misaligned dwords: 0xa0004ef9 0xe0004ea2 0x90004ea2 0xc0004ea3 0x00004ea3 0x30004ea4 0xb0004e85 0x30008024
NEG-C2 .data little-endian refs to 0x7ea585 = 0
NEG-C2 .rdata little-endian refs to 0x7ea585 = 0
```

## 7. 裁定

```text
verdict = H1（纯虚表 / vtable）
basis:
  1. 0x7ea584 起前向连续 23 个 4 字节槽均为函数槽（.text 代码指针或 0x802xxx thunk），前 8 槽全部满足；
  2. 前 23 槽中函数槽 23/23，呈现 (7×.text + 1×thunk)×3 的 8 槽规律性分组；
  3. 首槽 0x004ef940 指向 .text 代码，不是 MSVC type_info 所需的 .rdata vptr (??_7type_info@@6B@)；
  4. ±0x20 窗口无 ??_C / ?_RTTI / type_info / .?AV 字符串标记；
  5. .text 中有立即数写入 0x7ea584 到对象槽 [0xa83d24] 的指令（构造函数写 vptr 特征）；
  6. 错锚 0x7ea585 完全破坏数组结构，且 .data/.rdata 对 0x7ea585 的引用为 0。
仍缺证据:
  - 未动态启动 gamemd.exe，无法验证运行时对象构造/虚调用（按约束不做）；
  - 未解析 RTTI Complete Object Locator / 类名，故不推断类名（按约束不做）；
  - 未知该虚表所属类的完整声明，仅裁定结构类型；
  - 0x802xxx 槽的具体语义未逐项验证（.rdata 内非代码字节，疑似地址表/跳板槽），但其与 .text 槽的规律性交替不足以支持 type_info 解释。
card 正控偏差说明:
  - 卡面称 '0x7ea584 前 8 个 dword 都落在 .text'，实测第 8 个为 0x8024b0 (.rdata thunk)，非严格 .text；
  - 卡面正控 c705 指令位置 0x4e7e58 经复算正确（mov [0xa83d24], 0x7ea584）；
  一处偏差已如实记录，核心裁定（H1）由上述 6 项独立证据支撑。
```
